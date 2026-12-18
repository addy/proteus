#include "tui/tui_app.hpp"

extern "C" {
#include "yyjson.h"
}

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <dirent.h>
#include <sys/stat.h>

namespace proteus::tui {

namespace {

constexpr const char* kSpinnerFrames[] = {
    "⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"
};
constexpr size_t kSpinnerCount = sizeof(kSpinnerFrames) / sizeof(kSpinnerFrames[0]);

std::string to_lower_copy(std::string_view sv) {
    std::string out(sv.size(), '\0');
    for (size_t i = 0; i < sv.size(); ++i) {
        out[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(sv[i])));
    }
    return out;
}

bool fuzzy_contains(std::string_view haystack, std::string_view needle) {
    if (needle.empty()) return true;
    std::string h = to_lower_copy(haystack);
    std::string n = to_lower_copy(needle);
    if (h.find(n) != std::string::npos) return true;
    // Subsequence match
    size_t ni = 0;
    for (char c : h) {
        if (c == n[ni]) {
            ++ni;
            if (ni == n.size()) return true;
        }
    }
    return false;
}

std::string basename_of(std::string_view p) {
    while (!p.empty() && (p.back() == '/' || p.back() == '\\')) p.remove_suffix(1);
    size_t pos = p.find_last_of("/\\");
    return (pos == std::string_view::npos) ? std::string(p) : std::string(p.substr(pos + 1));
}

std::string format_tokens(int64_t n) {
    char buf[32];
    if (n >= 1000000) {
        std::snprintf(buf, sizeof(buf), "%.1fM", static_cast<double>(n) / 1000000.0);
    } else if (n >= 1000) {
        std::snprintf(buf, sizeof(buf), "%.1fk", static_cast<double>(n) / 1000.0);
    } else {
        std::snprintf(buf, sizeof(buf), "%lld", static_cast<long long>(n));
    }
    return buf;
}

std::string summarize_tool_args(const std::string& tool_name, const std::string& args_json) {
    yyjson_doc* d = yyjson_read(args_json.c_str(), args_json.size(), 0);
    if (!d) return args_json;
    yyjson_val* root = yyjson_doc_get_root(d);
    auto get_s = [&](const char* k) -> std::string {
        yyjson_val* v = yyjson_obj_get(root, k);
        return yyjson_is_str(v) ? std::string(yyjson_get_str(v)) : "";
    };
    std::string out;
    if (tool_name == "read" || tool_name == "write" || tool_name == "edit") {
        out = get_s("path");
    } else if (tool_name == "shell") {
        out = get_s("command");
    } else if (tool_name == "glob" || tool_name == "grep" || tool_name == "tool_search") {
        out = get_s("pattern");
        if (out.empty()) out = get_s("query");
    } else if (tool_name == "web_fetch") {
        out = get_s("url");
    } else if (tool_name == "code_exec") {
        std::string code = get_s("code");
        size_t nl = code.find('\n');
        out = (nl == std::string::npos) ? code : code.substr(0, nl) + " …";
    } else if (tool_name == "subagent") {
        std::string role = get_s("role");
        std::string pr = get_s("prompt");
        out = role.empty() ? pr : ("[" + role + "] " + pr);
    } else if (tool_name == "mcp_read_resource") {
        out = get_s("server") + ":" + get_s("uri");
    }
    yyjson_doc_free(d);
    if (out.empty()) out = args_json;
    // Collapse newlines to spaces for header summary
    for (char& c : out) {
        if (c == '\n' || c == '\r' || c == '\t') c = ' ';
    }
    return out;
}

std::string extract_code_exec_script(const std::string& args_json) {
    yyjson_doc* d = yyjson_read(args_json.c_str(), args_json.size(), 0);
    if (!d) return "";
    yyjson_val* v = yyjson_obj_get(yyjson_doc_get_root(d), "code");
    std::string code = yyjson_is_str(v) ? std::string(yyjson_get_str(v)) : "";
    yyjson_doc_free(d);
    return code;
}

void scan_files_bounded(const std::string& base,
                        const std::string& rel,
                        int depth,
                        std::vector<std::string>& out,
                        size_t max_files) {
    if (depth > 4 || out.size() >= max_files) return;
    std::string full = rel.empty() ? base : join_path(base, rel);
    DIR* dir = opendir(full.c_str());
    if (!dir) return;
    struct dirent* ent = nullptr;
    while ((ent = readdir(dir)) != nullptr && out.size() < max_files) {
        std::string name(ent->d_name);
        if (name == "." || name == ".." || name == ".git" || name == "node_modules" ||
            name == "third_party" || name == "build" || name == "dist" || name == "target") {
            continue;
        }
        std::string child_rel = rel.empty() ? name : (rel + "/" + name);
        std::string child_full = join_path(base, child_rel);
        struct stat st{};
        if (stat(child_full.c_str(), &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            scan_files_bounded(base, child_rel, depth + 1, out, max_files);
        } else {
            out.push_back(child_rel);
        }
    }
    closedir(dir);
}

// Computes line/column cursor mapping inside a wrapped or line-split composer.
struct ComposerLayout {
    std::vector<std::string> lines;
    std::vector<size_t> line_starts;
    int cur_line = 0;
    int cur_col = 0;
};

ComposerLayout layout_composer(const std::string& text, size_t cursor) {
    ComposerLayout lay;
    size_t pos = 0;
    while (true) {
        size_t nl = text.find('\n', pos);
        lay.line_starts.push_back(pos);
        if (nl == std::string::npos) {
            lay.lines.push_back(text.substr(pos));
            break;
        }
        lay.lines.push_back(text.substr(pos, nl - pos));
        pos = nl + 1;
    }
    if (lay.lines.empty()) {
        lay.lines.push_back("");
        lay.line_starts.push_back(0);
    }

    size_t c = std::min(cursor, text.size());
    for (size_t i = 0; i < lay.line_starts.size(); ++i) {
        size_t start = lay.line_starts[i];
        size_t end = start + lay.lines[i].size();
        if (c >= start && c <= end) {
            lay.cur_line = static_cast<int>(i);
            lay.cur_col = display_width(std::string_view(lay.lines[i]).substr(0, c - start));
            break;
        }
    }
    return lay;
}

}  // namespace

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

TuiApp::TuiApp(TuiContext ctx) : ctx_(ctx), theme_(Theme::load(ctx.overlay)) {
    sync_from_session();
}

TuiApp::~TuiApp() {
    cancel_requested_.store(true);
    // Unblock any pending modal bridge before joining worker thread
    resolve_permission(UserApproval::Deny);
    resolve_elicitation("cancel");
    join_worker();
}

void TuiApp::sync_from_session() {
    items_.clear();
    if (!ctx_.agent) return;
    for (const auto& msg : ctx_.agent->messages()) {
        if (msg.role == Role::User) {
            TranscriptItem it;
            it.kind = TranscriptItem::Kind::User;
            it.text = msg.text;
            items_.push_back(std::move(it));
        } else if (msg.role == Role::Assistant) {
            if (!msg.text.empty()) {
                TranscriptItem it;
                it.kind = TranscriptItem::Kind::Assistant;
                it.text = msg.text;
                items_.push_back(std::move(it));
            }
            for (const auto& tc : msg.tool_calls) {
                TranscriptItem it;
                it.kind = TranscriptItem::Kind::ToolCard;
                it.tool_id = tc.id;
                it.tool_name = tc.name;
                it.tool_args = tc.args_json;
                items_.push_back(std::move(it));
            }
        } else if (msg.role == Role::Tool) {
            for (const auto& tr : msg.tool_results) {
                bool matched = false;
                for (auto rit = items_.rbegin(); rit != items_.rend(); ++rit) {
                    if (rit->kind == TranscriptItem::Kind::ToolCard && rit->tool_id == tr.tool_call_id) {
                        rit->tool_output = tr.content;
                        rit->is_error = tr.is_error;
                        rit->running = false;
                        matched = true;
                        break;
                    }
                }
                if (!matched) {
                    TranscriptItem it;
                    it.kind = TranscriptItem::Kind::ToolCard;
                    it.tool_id = tr.tool_call_id;
                    it.tool_name = tr.tool_name;
                    it.tool_output = tr.content;
                    it.is_error = tr.is_error;
                    items_.push_back(std::move(it));
                }
            }
        }
    }
    follow_tail_ = true;
    scroll_offset_ = 0;
}

void TuiApp::add_notice(std::string text, bool is_error) {
    TranscriptItem it;
    it.kind = TranscriptItem::Kind::Notice;
    it.text = std::move(text);
    it.is_error = is_error;
    items_.push_back(std::move(it));
    if (follow_tail_) scroll_offset_ = 0;
}

void TuiApp::add_user_item(std::string text) {
    TranscriptItem it;
    it.kind = TranscriptItem::Kind::User;
    it.text = std::move(text);
    items_.push_back(std::move(it));
    follow_tail_ = true;
    scroll_offset_ = 0;
}

void TuiApp::add_assistant_item(std::string text, std::string reasoning) {
    TranscriptItem it;
    it.kind = TranscriptItem::Kind::Assistant;
    it.text = std::move(text);
    it.reasoning = std::move(reasoning);
    items_.push_back(std::move(it));
    if (follow_tail_) scroll_offset_ = 0;
}

void TuiApp::add_tool_item(std::string id, std::string name, std::string args, ToolExecutionResult res) {
    TranscriptItem it;
    it.kind = TranscriptItem::Kind::ToolCard;
    it.tool_id = std::move(id);
    it.tool_name = std::move(name);
    it.tool_args = std::move(args);
    it.tool_output = std::move(res.output);
    it.diff_preview = std::move(res.diff_preview);
    it.decision_label = std::move(res.decision_label);
    it.is_error = res.is_error;
    it.running = false;
    it.expanded = !it.diff_preview.empty() || it.is_error;
    items_.push_back(std::move(it));
    if (follow_tail_) scroll_offset_ = 0;
}

int TuiApp::run() {
    auto st = term_.enter();
    if (!st.ok()) {
        std::fprintf(stderr, "TUI error: %s\n", st.error->message.c_str());
        return 1;
    }

    // Wire interactive TUI modals for PermissionEngine and MCP Elicitation!
    if (ctx_.permissions) {
        ctx_.permissions->set_non_interactive(false);
        ctx_.permissions->set_ask_callback([this](const PermissionRequest& req) {
            return request_permission_blocking(req);
        });
    }
    if (ctx_.mcp && ctx_.agent) {
        ctx_.mcp->set_elicitation_handler(
            ctx_.agent->make_mcp_elicitation_handler([this](const McpElicitationRequest& req) {
                return request_elicitation_blocking(req);
            }));
    }

    term_.query_size(last_cols_, last_rows_);
    CellBuffer buf(last_cols_, last_rows_);
    renderer_.invalidate();
    running_ = true;

    while (running_) {
        drain_ui_events();
        if (busy_.load()) {
            ++spinner_tick_;
        }

        buf.resize(last_cols_, last_rows_);
        render_frame(buf, last_cols_, last_rows_);
        std::string diff = renderer_.render(buf);
        if (!diff.empty()) {
            term_.write_all(diff);
        }

        std::vector<InputEvent> events;
        int wait_ms = busy_.load() ? 80 : 250;
        (void)term_.poll_events(wait_ms, events);
        for (const auto& ev : events) {
            if (!handle_event(ev)) {
                running_ = false;
                break;
            }
        }
    }

    cancel_requested_.store(true);
    resolve_permission(UserApproval::Deny);
    resolve_elicitation("cancel");
    join_worker();
    term_.leave();
    return 0;
}

// ---------------------------------------------------------------------------
// Thread-safe Permission & Elicitation Modal Bridges
// ---------------------------------------------------------------------------

ApprovalResult TuiApp::request_permission_blocking(const PermissionRequest& req) {
    if (!running_ || cancel_requested_.load()) {
        return ApprovalResult{UserApproval::Deny, "cancelled"};
    }
    auto pending = std::make_shared<PendingPermission>();
    pending->req = req;
    {
        std::lock_guard<std::mutex> lk(modal_bridge_mu_);
        pending_perm_ = pending;
    }
    UiEvent ev;
    ev.kind = UiEvent::Kind::RequestPermission;
    push_ui_event(std::move(ev));

    std::unique_lock<std::mutex> lk(pending->mu);
    pending->cv.wait(lk, [&]() { return pending->answered; });
    return pending->result;
}

McpElicitationResponse TuiApp::request_elicitation_blocking(const McpElicitationRequest& req) {
    if (!running_ || cancel_requested_.load()) {
        return McpElicitationResponse{"cancel", "{}"};
    }
    auto pending = std::make_shared<PendingElicitation>();
    pending->req = req;
    {
        std::lock_guard<std::mutex> lk(modal_bridge_mu_);
        pending_elicit_ = pending;
    }
    UiEvent ev;
    ev.kind = UiEvent::Kind::RequestElicitation;
    push_ui_event(std::move(ev));

    std::unique_lock<std::mutex> lk(pending->mu);
    pending->cv.wait(lk, [&]() { return pending->answered; });
    return pending->result;
}

void TuiApp::resolve_permission(UserApproval choice) {
    std::shared_ptr<PendingPermission> p;
    {
        std::lock_guard<std::mutex> lk(modal_bridge_mu_);
        p = std::move(pending_perm_);
    }
    if (p) {
        std::lock_guard<std::mutex> lk(p->mu);
        if (!p->answered) {
            p->result.choice = choice;
            p->answered = true;
        }
        p->cv.notify_all();
    }
    if (modal_kind_ == ModalKind::Permission) modal_kind_ = ModalKind::None;
}

void TuiApp::resolve_elicitation(const std::string& action) {
    McpElicitationResponse resp;
    resp.action = action;
    resp.content_json = (action == "accept") ? serialize_elicitation_fields(elicit_fields_) : "{}";

    std::shared_ptr<PendingElicitation> p;
    {
        std::lock_guard<std::mutex> lk(modal_bridge_mu_);
        p = std::move(pending_elicit_);
    }
    if (p) {
        std::lock_guard<std::mutex> lk(p->mu);
        if (!p->answered) {
            p->result = std::move(resp);
            p->answered = true;
        }
        p->cv.notify_all();
    }
    if (modal_kind_ == ModalKind::Elicitation) modal_kind_ = ModalKind::None;
}

// ---------------------------------------------------------------------------
// Background Agent Worker & Event Queue
// ---------------------------------------------------------------------------

void TuiApp::push_ui_event(UiEvent ev) {
    {
        std::lock_guard<std::mutex> lk(ev_mu_);
        ev_queue_.push_back(std::move(ev));
    }
    term_.wake();
}

void TuiApp::join_worker() {
    if (worker_.joinable()) {
        worker_.join();
    }
    busy_.store(false);
}

void TuiApp::start_turn_worker(std::string prompt) {
    if (busy_.load() || !ctx_.agent) return;
    join_worker();
    cancel_requested_.store(false);
    busy_.store(true);
    transient_status_ = "Thinking…";

    add_user_item(prompt);
    TranscriptItem asst;
    asst.kind = TranscriptItem::Kind::Assistant;
    asst.running = true;
    items_.push_back(std::move(asst));

    worker_ = std::thread([this, p = std::move(prompt)]() {
        AgentCallbacks cbs;
        cbs.should_cancel = [this]() { return cancel_requested_.load(); };
        cbs.on_text_delta = [this](std::string_view d) {
            UiEvent ev;
            ev.kind = UiEvent::Kind::TextDelta;
            ev.text.assign(d.data(), d.size());
            push_ui_event(std::move(ev));
        };
        cbs.on_reasoning_delta = [this](std::string_view d) {
            UiEvent ev;
            ev.kind = UiEvent::Kind::ReasoningDelta;
            ev.text.assign(d.data(), d.size());
            push_ui_event(std::move(ev));
        };
        cbs.on_tool_start = [this](const ToolCall& tc) {
            UiEvent ev;
            ev.kind = UiEvent::Kind::ToolStart;
            ev.tool_call = tc;
            push_ui_event(std::move(ev));
        };
        cbs.on_tool_end = [this](const ToolCall& tc, const ToolExecutionResult& res) {
            UiEvent ev;
            ev.kind = UiEvent::Kind::ToolEnd;
            ev.tool_call = tc;
            ev.tool_result = res;
            push_ui_event(std::move(ev));
        };

        auto res = ctx_.agent->run_turn(p, cbs);
        if (res.ok()) {
            UiEvent ev;
            ev.kind = UiEvent::Kind::TurnDone;
            ev.tokens_in = res.value->total_input_tokens;
            ev.tokens_out = res.value->total_output_tokens;
            push_ui_event(std::move(ev));
        } else {
            UiEvent ev;
            ev.kind = UiEvent::Kind::TurnError;
            ev.text = res.error->message;
            push_ui_event(std::move(ev));
        }
    });
}

void TuiApp::start_compact_worker(std::string focus) {
    if (busy_.load() || !ctx_.agent) return;
    join_worker();
    cancel_requested_.store(false);
    busy_.store(true);
    transient_status_ = "Compacting session…";

    worker_ = std::thread([this, f = std::move(focus)]() {
        auto res = ctx_.agent->compact(f, true);
        if (res.ok()) {
            UiEvent ev;
            ev.kind = UiEvent::Kind::CompactDone;
            ev.compact_before = res.value->messages_before;
            ev.compact_after = res.value->messages_after;
            ev.text = res.value->summary_text;
            push_ui_event(std::move(ev));
        } else {
            UiEvent ev;
            ev.kind = UiEvent::Kind::CompactError;
            ev.text = res.error->message;
            push_ui_event(std::move(ev));
        }
    });
}

void TuiApp::drain_ui_events() {
    std::deque<UiEvent> batch;
    {
        std::lock_guard<std::mutex> lk(ev_mu_);
        batch.swap(ev_queue_);
    }

    auto ensure_streaming_assistant = [&]() -> TranscriptItem& {
        if (!items_.empty() && items_.back().kind == TranscriptItem::Kind::Assistant && items_.back().running) {
            return items_.back();
        }
        TranscriptItem it;
        it.kind = TranscriptItem::Kind::Assistant;
        it.running = true;
        items_.push_back(std::move(it));
        return items_.back();
    };

    for (auto& ev : batch) {
        switch (ev.kind) {
            case UiEvent::Kind::TextDelta: {
                auto& a = ensure_streaming_assistant();
                a.text += ev.text;
                transient_status_ = "Streaming…";
                break;
            }
            case UiEvent::Kind::ReasoningDelta: {
                auto& a = ensure_streaming_assistant();
                a.reasoning += ev.text;
                transient_status_ = "Reasoning…";
                break;
            }
            case UiEvent::Kind::ToolStart: {
                // Close any active streaming assistant block cleanly before tool card
                if (!items_.empty() && items_.back().kind == TranscriptItem::Kind::Assistant) {
                    items_.back().running = false;
                    if (items_.back().text.empty() && items_.back().reasoning.empty()) {
                        items_.pop_back();
                    }
                }
                TranscriptItem card;
                card.kind = TranscriptItem::Kind::ToolCard;
                card.tool_id = ev.tool_call.id;
                card.tool_name = ev.tool_call.name;
                card.tool_args = ev.tool_call.args_json;
                card.running = true;
                card.expanded = all_expanded_;
                items_.push_back(std::move(card));
                transient_status_ = "Running " + ev.tool_call.name + "…";
                break;
            }
            case UiEvent::Kind::ToolEnd: {
                for (auto rit = items_.rbegin(); rit != items_.rend(); ++rit) {
                    if (rit->kind == TranscriptItem::Kind::ToolCard &&
                        (rit->tool_id == ev.tool_call.id || rit->running)) {
                        rit->running = false;
                        rit->tool_output = ev.tool_result.output;
                        rit->diff_preview = ev.tool_result.diff_preview;
                        rit->decision_label = ev.tool_result.decision_label;
                        rit->is_error = ev.tool_result.is_error;
                        if (!rit->diff_preview.empty() || rit->is_error) {
                            rit->expanded = true;
                        }
                        break;
                    }
                }
                transient_status_ = "Thinking…";
                break;
            }
            case UiEvent::Kind::UsageDelta:
                total_tokens_in_ += ev.tokens_in;
                total_tokens_out_ += ev.tokens_out;
                break;
            case UiEvent::Kind::TurnDone:
                for (auto& it : items_) it.running = false;
                total_tokens_in_ += ev.tokens_in;
                total_tokens_out_ += ev.tokens_out;
                busy_.store(false);
                transient_status_.clear();
                break;
            case UiEvent::Kind::TurnError:
                for (auto& it : items_) it.running = false;
                busy_.store(false);
                transient_status_.clear();
                add_notice("Error: " + ev.text, true);
                break;
            case UiEvent::Kind::CompactDone:
                busy_.store(false);
                transient_status_.clear();
                sync_from_session();
                add_notice("Compacted session: " + std::to_string(ev.compact_before) + " → " +
                           std::to_string(ev.compact_after) + " messages.");
                break;
            case UiEvent::Kind::CompactError:
                busy_.store(false);
                transient_status_.clear();
                add_notice("Compact failed: " + ev.text, true);
                break;
            case UiEvent::Kind::RequestPermission: {
                std::lock_guard<std::mutex> lk(modal_bridge_mu_);
                if (pending_perm_) {
                    open_permission_preview(pending_perm_->req);
                }
                break;
            }
            case UiEvent::Kind::RequestElicitation: {
                std::lock_guard<std::mutex> lk(modal_bridge_mu_);
                if (pending_elicit_) {
                    open_elicitation_preview(pending_elicit_->req);
                }
                break;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Modals & Slash Commands
// ---------------------------------------------------------------------------

void TuiApp::open_slash_palette() {
    modal_kind_ = ModalKind::SlashPalette;
    palette_query_.clear();
    palette_selected_ = 0;
    ac_open_ = false;
}

void TuiApp::open_session_switcher() {
    session_list_.clear();
    if (ctx_.store && ctx_.store->is_open()) {
        if (auto res = ctx_.store->list_sessions(30); res.ok()) {
            session_list_ = std::move(*res.value);
        }
    }
    session_selected_ = 0;
    modal_kind_ = ModalKind::SessionSwitcher;
    ac_open_ = false;
}

void TuiApp::open_permission_preview(const PermissionRequest& req) {
    active_perm_req_ = req;
    perm_selected_ = 0;
    modal_kind_ = ModalKind::Permission;
    ac_open_ = false;
}

void TuiApp::open_elicitation_preview(const McpElicitationRequest& req) {
    active_elicit_req_ = req;
    elicit_fields_ = parse_elicitation_schema(req.requested_schema_json);
    elicit_focus_ = 0;
    modal_kind_ = ModalKind::Elicitation;
    ac_open_ = false;
}

void TuiApp::close_modal() {
    if (modal_kind_ == ModalKind::Permission) {
        resolve_permission(UserApproval::Deny);
    } else if (modal_kind_ == ModalKind::Elicitation) {
        resolve_elicitation("cancel");
    } else {
        modal_kind_ = ModalKind::None;
    }
}

std::vector<PaletteEntry> TuiApp::collect_palette_entries() const {
    std::vector<PaletteEntry> out = {
        {"/compact",  "built-in", "Summarize older turns (fires PreCompact hooks)"},
        {"/sessions", "built-in", "Resume or switch SQLite session"},
        {"/new",      "built-in", "Start a brand-new SQLite session"},
        {"/sidebar",  "built-in", "Toggle right context sidebar (Ctrl+B)"},
        {"/expand",   "built-in", "Expand/collapse all tool & reasoning cards (Ctrl+O)"},
        {"/skills",   "built-in", "List discovered skills across /zip/, user, project"},
        {"/hooks",    "built-in", "List active JS/TS plugins and shell hooks"},
        {"/mcp",      "built-in", "List configured & connected MCP servers"},
        {"/clear",    "built-in", "Clear visible transcript view"},
        {"/exit",     "built-in", "Exit Proteus cleanly"},
    };
    if (ctx_.hooks) {
        for (const auto& pc : ctx_.hooks->plugin_commands()) {
            out.push_back(PaletteEntry{
                "/" + pc.name,
                "plugin:" + pc.plugin_name,
                pc.description.empty() ? "Custom plugin command" : pc.description,
            });
        }
    }
    return out;
}

void TuiApp::execute_slash_command(const std::string& raw_cmd) {
    std::string cmd = trim(raw_cmd);
    if (cmd.empty()) return;
    size_t sp = cmd.find(' ');
    std::string name = (sp == std::string::npos) ? cmd : cmd.substr(0, sp);
    std::string arg = (sp == std::string::npos) ? "" : trim(cmd.substr(sp + 1));

    if (name == "/exit" || name == "/quit") {
        running_ = false;
        return;
    }
    if (name == "/sidebar") {
        show_sidebar_ = !show_sidebar_;
        return;
    }
    if (name == "/expand") {
        all_expanded_ = !all_expanded_;
        for (auto& it : items_) {
            if (it.kind == TranscriptItem::Kind::ToolCard ||
                (it.kind == TranscriptItem::Kind::Assistant && !it.reasoning.empty())) {
                it.expanded = all_expanded_;
            }
        }
        return;
    }
    if (name == "/clear") {
        items_.clear();
        scroll_offset_ = 0;
        follow_tail_ = true;
        return;
    }
    if (name == "/sessions") {
        open_session_switcher();
        return;
    }
    if (name == "/new") {
        if (busy_.load()) {
            add_notice("Cannot switch session while a turn is running.", true);
            return;
        }
        if (ctx_.agent) {
            ctx_.agent->close_session();
            auto st = ctx_.agent->init_session();
            if (!st.ok()) {
                add_notice("Failed to create new session: " + st.error->message, true);
            } else {
                total_tokens_in_ = 0;
                total_tokens_out_ = 0;
                sync_from_session();
                add_notice("Started new session " + ctx_.agent->session_id());
            }
        }
        return;
    }
    if (name == "/compact") {
        if (busy_.load()) {
            add_notice("Wait for active turn to finish before compacting.", true);
            return;
        }
        start_compact_worker(arg);
        return;
    }
    if (name == "/skills") {
        if (!ctx_.overlay) return;
        auto skills = ctx_.overlay->list_skills();
        std::string msg = "Discovered " + std::to_string(skills.size()) + " skill(s):";
        for (const auto& s : skills) {
            msg += "\n  [" + std::string(layer_name(s.layer)) + "] " + s.name + " — " + s.description;
        }
        add_notice(std::move(msg));
        return;
    }
    if (name == "/hooks") {
        if (!ctx_.hooks) return;
        auto plugins = ctx_.hooks->loaded_plugins();
        std::string msg = std::to_string(plugins.size()) + " JS/TS plugin(s), " +
                          std::to_string(ctx_.hooks->shell_hook_count()) + " shell hook(s):";
        for (const auto& p : plugins) {
            msg += "\n  [" + std::string(layer_name(p.layer)) + "] " + p.name + " (" + p.path + ")";
        }
        add_notice(std::move(msg));
        return;
    }
    if (name == "/mcp") {
        if (!ctx_.mcp) {
            add_notice("MCP disabled for this session.");
            return;
        }
        std::string msg = "Configured MCP servers (" + std::to_string(ctx_.mcp->configs().size()) + "):";
        for (const auto& [srv, cfg] : ctx_.mcp->configs()) {
            auto* c = ctx_.mcp->get_client(srv);
            bool conn = c && c->is_connected();
            msg += "\n  " + std::string(conn ? "● " : "○ ") + srv +
                   " [" + (cfg.transport == McpTransportKind::Stdio ? "stdio" : "http") +
                   ", " + cfg.expose + "]";
        }
        add_notice(std::move(msg));
        return;
    }

    // Check JS/TS plugin-registered commands
    if (ctx_.hooks && name.size() > 1 && name[0] == '/') {
        std::string bare = name.substr(1);
        if (ctx_.hooks->has_plugin_command(bare)) {
            auto res = ctx_.hooks->invoke_plugin_command(bare, arg);
            if (!res.ok()) {
                add_notice("Plugin command /" + bare + " error: " + res.error->message, true);
            } else {
                add_notice(res.value->empty() ? ("Executed /" + bare) : *res.value);
            }
            return;
        }
    }

    add_notice("Unknown command: " + name + " (press Ctrl+P for command palette)", true);
}

// ---------------------------------------------------------------------------
// Workspace @file & /cmd Autocomplete
// ---------------------------------------------------------------------------

void TuiApp::refresh_workspace_files() {
    if (workspace_files_loaded_) return;
    workspace_files_loaded_ = true;
    std::string ws = ctx_.agent ? ctx_.agent->config().workspace_dir : ".";
    if (ws.empty()) ws = ".";
    scan_files_bounded(ws, "", 0, workspace_files_, 400);
    std::sort(workspace_files_.begin(), workspace_files_.end());
}

void TuiApp::update_autocomplete() {
    ac_open_ = false;
    ac_items_.clear();
    if (composer_.empty() || cursor_ == 0) return;

    // Find start of token before cursor
    size_t tok = cursor_;
    while (tok > 0 && composer_[tok - 1] != ' ' && composer_[tok - 1] != '\n' && composer_[tok - 1] != '\t') {
        --tok;
    }
    if (tok >= cursor_) return;
    std::string_view token(composer_.data() + tok, cursor_ - tok);

    if (tok == 0 && token[0] == '/') {
        for (const auto& pe : collect_palette_entries()) {
            if (fuzzy_contains(pe.command, token)) {
                ac_items_.push_back(AutocompleteItem{pe.command + " ", pe.command, pe.description});
            }
        }
    } else if (token[0] == '@') {
        refresh_workspace_files();
        std::string_view q = token.substr(1);
        for (const auto& f : workspace_files_) {
            if (fuzzy_contains(f, q)) {
                ac_items_.push_back(AutocompleteItem{"@" + f + " ", "@" + f, "file"});
                if (ac_items_.size() >= 12) break;
            }
        }
    }

    if (!ac_items_.empty()) {
        ac_open_ = true;
        ac_token_start_ = tok;
        if (ac_selected_ >= static_cast<int>(ac_items_.size())) ac_selected_ = 0;
    }
}

bool TuiApp::accept_autocomplete() {
    if (!ac_open_ || ac_items_.empty()) return false;
    int idx = std::clamp(ac_selected_, 0, static_cast<int>(ac_items_.size()) - 1);
    const std::string& ins = ac_items_[static_cast<size_t>(idx)].insert_text;
    composer_.replace(ac_token_start_, cursor_ - ac_token_start_, ins);
    cursor_ = ac_token_start_ + ins.size();
    ac_open_ = false;
    ac_items_.clear();
    return true;
}

// ---------------------------------------------------------------------------
// Schema Parser & Serializer for MCP Elicitation Form Modal
// ---------------------------------------------------------------------------

std::vector<ElicitationField> TuiApp::parse_elicitation_schema(const std::string& schema_json) {
    std::vector<ElicitationField> fields;
    yyjson_doc* d = yyjson_read(schema_json.c_str(), schema_json.size(), 0);
    if (!d) return fields;
    yyjson_val* root = yyjson_doc_get_root(d);

    std::vector<std::string> req_keys;
    if (yyjson_val* req = yyjson_obj_get(root, "required"); yyjson_is_arr(req)) {
        size_t i = 0, m = 0;
        yyjson_val* v = nullptr;
        yyjson_arr_foreach(req, i, m, v) {
            if (yyjson_is_str(v)) req_keys.emplace_back(yyjson_get_str(v));
        }
    }

    if (yyjson_val* props = yyjson_obj_get(root, "properties"); yyjson_is_obj(props)) {
        size_t i = 0, m = 0;
        yyjson_val* k = nullptr;
        yyjson_val* v = nullptr;
        yyjson_obj_foreach(props, i, m, k, v) {
            if (!yyjson_is_str(k) || !yyjson_is_obj(v)) continue;
            ElicitationField f;
            f.key = yyjson_get_str(k);
            f.required = std::find(req_keys.begin(), req_keys.end(), f.key) != req_keys.end();
            if (yyjson_val* t = yyjson_obj_get(v, "title"); yyjson_is_str(t)) f.label = yyjson_get_str(t);
            else f.label = f.key;
            if (yyjson_val* desc = yyjson_obj_get(v, "description"); yyjson_is_str(desc)) {
                f.description = yyjson_get_str(desc);
            }
            if (yyjson_val* ty = yyjson_obj_get(v, "type"); yyjson_is_str(ty)) {
                f.type = yyjson_get_str(ty);
            }
            if (yyjson_val* en = yyjson_obj_get(v, "enum"); yyjson_is_arr(en)) {
                size_t ei = 0, em = 0;
                yyjson_val* ev = nullptr;
                yyjson_arr_foreach(en, ei, em, ev) {
                    if (yyjson_is_str(ev)) f.enum_values.emplace_back(yyjson_get_str(ev));
                }
                if (!f.enum_values.empty()) {
                    f.type = "enum";
                    f.value = f.enum_values[0];
                }
            }
            if (yyjson_val* def = yyjson_obj_get(v, "default"); def) {
                if (yyjson_is_str(def)) {
                    f.value = yyjson_get_str(def);
                    for (size_t ei = 0; ei < f.enum_values.size(); ++ei) {
                        if (f.enum_values[ei] == f.value) f.enum_idx = ei;
                    }
                } else if (yyjson_is_bool(def)) {
                    f.bool_val = yyjson_get_bool(def);
                } else if (yyjson_is_int(def)) {
                    f.value = std::to_string(yyjson_get_sint(def));
                } else if (yyjson_is_real(def)) {
                    char buf[64];
                    std::snprintf(buf, sizeof(buf), "%g", yyjson_get_real(def));
                    f.value = buf;
                }
            }
            fields.push_back(std::move(f));
        }
    }
    yyjson_doc_free(d);
    return fields;
}

std::string TuiApp::serialize_elicitation_fields(const std::vector<ElicitationField>& fields) {
    yyjson_mut_doc* md = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* obj = yyjson_mut_obj(md);
    yyjson_mut_doc_set_root(md, obj);
    for (const auto& f : fields) {
        if (f.type == "boolean") {
            yyjson_mut_obj_add_bool(md, obj, f.key.c_str(), f.bool_val);
        } else if (f.type == "integer") {
            yyjson_mut_obj_add_sint(md, obj, f.key.c_str(), std::strtoll(f.value.c_str(), nullptr, 10));
        } else if (f.type == "number") {
            yyjson_mut_obj_add_real(md, obj, f.key.c_str(), std::strtod(f.value.c_str(), nullptr));
        } else if (f.type == "enum" && !f.enum_values.empty()) {
            const std::string& val = f.enum_values[std::min(f.enum_idx, f.enum_values.size() - 1)];
            yyjson_mut_obj_add_strcpy(md, obj, f.key.c_str(), val.c_str());
        } else {
            yyjson_mut_obj_add_strcpy(md, obj, f.key.c_str(), f.value.c_str());
        }
    }
    char* raw = yyjson_mut_write(md, 0, nullptr);
    std::string out = raw ? raw : "{}";
    if (raw) std::free(raw);
    yyjson_mut_doc_free(md);
    return out;
}

// ---------------------------------------------------------------------------
// Input Event Dispatch
// ---------------------------------------------------------------------------

bool TuiApp::handle_event(const InputEvent& ev) {
    if (ev.kind == InputEvent::Kind::Resize) {
        last_cols_ = std::max(20, ev.cols);
        last_rows_ = std::max(8, ev.rows);
        renderer_.invalidate();
        return true;
    }

    // Global Ctrl+C handling: cancel active turn or exit cleanly
    if (ev.kind == InputEvent::Kind::Key && ev.key == KeyCode::Char &&
        (ev.mods & kModCtrl) && ev.text == "c") {
        if (modal_kind_ != ModalKind::None) {
            close_modal();
            return true;
        }
        if (busy_.load()) {
            cancel_requested_.store(true);
            transient_status_ = "Cancelling…";
            return true;
        }
        running_ = false;
        return false;
    }

    // Global Ctrl+L force full repaint
    if (ev.kind == InputEvent::Kind::Key && ev.key == KeyCode::Char &&
        (ev.mods & kModCtrl) && ev.text == "l") {
        renderer_.invalidate();
        return true;
    }

    if (modal_kind_ != ModalKind::None) {
        return handle_modal_event(ev);
    }

    // Mouse scroll & card click inside transcript
    if (ev.kind == InputEvent::Kind::Mouse) {
        if (ev.mouse_kind == MouseKind::WheelUp) {
            follow_tail_ = false;
            int max_scroll = std::max(0, last_total_lines_ - last_transcript_h_);
            scroll_offset_ = std::min(max_scroll, scroll_offset_ + 3);
            return true;
        }
        if (ev.mouse_kind == MouseKind::WheelDown) {
            scroll_offset_ = std::max(0, scroll_offset_ - 3);
            if (scroll_offset_ == 0) follow_tail_ = true;
            return true;
        }
        if (ev.mouse_kind == MouseKind::Press && ev.mouse_button == 0 &&
            last_transcript_rect_.contains(ev.mouse_x, ev.mouse_y)) {
            for (const auto& hb : card_hitboxes_) {
                if (hb.screen_y == ev.mouse_y && hb.item_index < items_.size()) {
                    items_[hb.item_index].expanded = !items_[hb.item_index].expanded;
                    return true;
                }
            }
        }
        return true;
    }

    // Global TUI shortcuts when no modal is open
    if (ev.kind == InputEvent::Kind::Key) {
        if (ev.key == KeyCode::Char && (ev.mods & kModCtrl)) {
            if (ev.text == "b") {
                show_sidebar_ = !show_sidebar_;
                return true;
            }
            if (ev.text == "p") {
                open_slash_palette();
                return true;
            }
            if (ev.text == "o") {
                execute_slash_command("/expand");
                return true;
            }
        }
        if (ev.key == KeyCode::PageUp || (ev.key == KeyCode::Up && (ev.mods & kModAlt))) {
            follow_tail_ = false;
            int step = (ev.key == KeyCode::PageUp) ? std::max(3, last_transcript_h_ - 2) : 2;
            int max_scroll = std::max(0, last_total_lines_ - last_transcript_h_);
            scroll_offset_ = std::min(max_scroll, scroll_offset_ + step);
            return true;
        }
        if (ev.key == KeyCode::PageDown || (ev.key == KeyCode::Down && (ev.mods & kModAlt))) {
            int step = (ev.key == KeyCode::PageDown) ? std::max(3, last_transcript_h_ - 2) : 2;
            scroll_offset_ = std::max(0, scroll_offset_ - step);
            if (scroll_offset_ == 0) follow_tail_ = true;
            return true;
        }
        if (ev.key == KeyCode::Escape) {
            if (ac_open_) {
                ac_open_ = false;
                return true;
            }
            if (busy_.load()) {
                cancel_requested_.store(true);
                transient_status_ = "Cancelling…";
                return true;
            }
            return true;
        }
    }

    return handle_composer_event(ev);
}

bool TuiApp::handle_modal_event(const InputEvent& ev) {
    if (ev.kind != InputEvent::Kind::Key && ev.kind != InputEvent::Kind::Paste) return true;

    if (modal_kind_ == ModalKind::SlashPalette) {
        std::vector<PaletteEntry> all = collect_palette_entries();
        std::vector<PaletteEntry> filtered;
        for (const auto& e : all) {
            if (fuzzy_contains(e.command + " " + e.description, palette_query_)) {
                filtered.push_back(e);
            }
        }
        if (ev.key == KeyCode::Escape) {
            modal_kind_ = ModalKind::None;
            return true;
        }
        if (ev.key == KeyCode::Up && !filtered.empty()) {
            palette_selected_ = (palette_selected_ + static_cast<int>(filtered.size()) - 1) %
                                static_cast<int>(filtered.size());
            return true;
        }
        if (ev.key == KeyCode::Down && !filtered.empty()) {
            palette_selected_ = (palette_selected_ + 1) % static_cast<int>(filtered.size());
            return true;
        }
        if (ev.key == KeyCode::Backspace && !palette_query_.empty()) {
            palette_query_.resize(prev_grapheme_offset(palette_query_, palette_query_.size()));
            palette_selected_ = 0;
            return true;
        }
        if (ev.key == KeyCode::Enter) {
            modal_kind_ = ModalKind::None;
            if (!filtered.empty()) {
                int idx = std::clamp(palette_selected_, 0, static_cast<int>(filtered.size()) - 1);
                execute_slash_command(filtered[static_cast<size_t>(idx)].command);
            }
            return running_;
        }
        if (ev.key == KeyCode::Char && !(ev.mods & (kModCtrl | kModAlt))) {
            palette_query_ += ev.text;
            palette_selected_ = 0;
            return true;
        }
        return true;
    }

    if (modal_kind_ == ModalKind::SessionSwitcher) {
        int total = static_cast<int>(session_list_.size()) + 1;  // +1 for "+ New Session"
        if (ev.key == KeyCode::Escape) {
            modal_kind_ = ModalKind::None;
            return true;
        }
        if (ev.key == KeyCode::Up) {
            session_selected_ = (session_selected_ + total - 1) % total;
            return true;
        }
        if (ev.key == KeyCode::Down) {
            session_selected_ = (session_selected_ + 1) % total;
            return true;
        }
        if (ev.key == KeyCode::Enter) {
            modal_kind_ = ModalKind::None;
            if (session_selected_ == 0) {
                execute_slash_command("/new");
            } else if (ctx_.agent && session_selected_ - 1 < static_cast<int>(session_list_.size())) {
                if (busy_.load()) {
                    add_notice("Cannot switch sessions while a turn is running.", true);
                    return true;
                }
                const auto& rec = session_list_[static_cast<size_t>(session_selected_ - 1)];
                ctx_.agent->close_session();
                auto st = ctx_.agent->init_session(rec.id);
                if (!st.ok()) {
                    add_notice("Failed to resume session: " + st.error->message, true);
                } else {
                    sync_from_session();
                    add_notice("Resumed session " + rec.id);
                }
            }
            return true;
        }
        return true;
    }

    if (modal_kind_ == ModalKind::Permission) {
        if (ev.key == KeyCode::Escape) {
            resolve_permission(UserApproval::Deny);
            return true;
        }
        if (ev.key == KeyCode::Left || ev.key == KeyCode::BackTab) {
            perm_selected_ = (perm_selected_ + 3) % 4;
            return true;
        }
        if (ev.key == KeyCode::Right || ev.key == KeyCode::Tab) {
            perm_selected_ = (perm_selected_ + 1) % 4;
            return true;
        }
        if (ev.key == KeyCode::Enter) {
            constexpr UserApproval kMap[4] = {
                UserApproval::AllowOnce,
                UserApproval::AllowSession,
                UserApproval::AllowAlways,
                UserApproval::Deny,
            };
            resolve_permission(kMap[std::clamp(perm_selected_, 0, 3)]);
            return true;
        }
        if (ev.key == KeyCode::Char && !(ev.mods & (kModCtrl | kModAlt))) {
            std::string lo = to_lower_copy(ev.text);
            if (lo == "y") resolve_permission(UserApproval::AllowOnce);
            else if (lo == "s") resolve_permission(UserApproval::AllowSession);
            else if (lo == "a") resolve_permission(UserApproval::AllowAlways);
            else if (lo == "n") resolve_permission(UserApproval::Deny);
        }
        return true;
    }

    if (modal_kind_ == ModalKind::Elicitation) {
        if (ev.key == KeyCode::Escape) {
            resolve_elicitation("cancel");
            return true;
        }
        if (ev.key == KeyCode::Char && (ev.mods & kModCtrl) && ev.text == "d") {
            resolve_elicitation("decline");
            return true;
        }
        if (ev.key == KeyCode::Char && (ev.mods & kModCtrl) && ev.text == "s") {
            resolve_elicitation("accept");
            return true;
        }
        int n = static_cast<int>(elicit_fields_.size());
        if (n == 0) {
            if (ev.key == KeyCode::Enter) resolve_elicitation("accept");
            return true;
        }
        if (ev.key == KeyCode::Tab || ev.key == KeyCode::Down) {
            elicit_focus_ = (elicit_focus_ + 1) % n;
            return true;
        }
        if (ev.key == KeyCode::BackTab || ev.key == KeyCode::Up) {
            elicit_focus_ = (elicit_focus_ + n - 1) % n;
            return true;
        }
        if (ev.key == KeyCode::Enter) {
            if (elicit_focus_ + 1 < n) {
                ++elicit_focus_;
            } else {
                resolve_elicitation("accept");
            }
            return true;
        }

        ElicitationField& f = elicit_fields_[static_cast<size_t>(std::clamp(elicit_focus_, 0, n - 1))];
        if (f.type == "boolean") {
            if (ev.key == KeyCode::Left || ev.key == KeyCode::Right ||
                (ev.key == KeyCode::Char && (ev.text == " " || ev.text == "y" || ev.text == "n"))) {
                if (ev.text == "y") f.bool_val = true;
                else if (ev.text == "n") f.bool_val = false;
                else f.bool_val = !f.bool_val;
            }
            return true;
        }
        if (f.type == "enum" && !f.enum_values.empty()) {
            if (ev.key == KeyCode::Right || (ev.key == KeyCode::Char && ev.text == " ")) {
                f.enum_idx = (f.enum_idx + 1) % f.enum_values.size();
                f.value = f.enum_values[f.enum_idx];
            } else if (ev.key == KeyCode::Left) {
                f.enum_idx = (f.enum_idx + f.enum_values.size() - 1) % f.enum_values.size();
                f.value = f.enum_values[f.enum_idx];
            }
            return true;
        }
        // Text / number / integer field editing
        if (ev.kind == InputEvent::Kind::Paste) {
            std::string clean = ev.text;
            for (char& c : clean) {
                if (c == '\n' || c == '\r') c = ' ';
            }
            f.value += clean;
            return true;
        }
        if (ev.key == KeyCode::Backspace && !f.value.empty()) {
            f.value.resize(prev_grapheme_offset(f.value, f.value.size()));
            return true;
        }
        if (ev.key == KeyCode::Char && !(ev.mods & (kModCtrl | kModAlt))) {
            f.value += ev.text;
            return true;
        }
    }
    return true;
}

bool TuiApp::handle_composer_event(const InputEvent& ev) {
    if (ev.kind == InputEvent::Kind::Paste) {
        // Normalize CRLF -> LF
        std::string norm;
        norm.reserve(ev.text.size());
        for (size_t i = 0; i < ev.text.size(); ++i) {
            if (ev.text[i] == '\r') {
                norm.push_back('\n');
                if (i + 1 < ev.text.size() && ev.text[i + 1] == '\n') ++i;
            } else {
                norm.push_back(ev.text[i]);
            }
        }
        composer_.insert(cursor_, norm);
        cursor_ += norm.size();
        update_autocomplete();
        return true;
    }

    if (ev.kind != InputEvent::Kind::Key) return true;

    // Autocomplete navigation when popup is visible
    if (ac_open_ && !ac_items_.empty()) {
        if (ev.key == KeyCode::Up) {
            ac_selected_ = (ac_selected_ + static_cast<int>(ac_items_.size()) - 1) %
                           static_cast<int>(ac_items_.size());
            return true;
        }
        if (ev.key == KeyCode::Down) {
            ac_selected_ = (ac_selected_ + 1) % static_cast<int>(ac_items_.size());
            return true;
        }
        if (ev.key == KeyCode::Tab) {
            (void)accept_autocomplete();
            return true;
        }
    }

    // Shift+Enter / Alt+Enter / Ctrl+J -> newline inside multi-line composer
    if ((ev.key == KeyCode::Enter && (ev.mods & (kModShift | kModAlt))) ||
        (ev.key == KeyCode::Char && (ev.mods & kModCtrl) && ev.text == "j")) {
        composer_.insert(cursor_, 1, '\n');
        ++cursor_;
        ac_open_ = false;
        return true;
    }

    // Plain Enter -> accept autocomplete if exact slash prefix wasn't complete, else submit
    if (ev.key == KeyCode::Enter) {
        if (ac_open_ && !ac_items_.empty()) {
            const auto& chosen = ac_items_[static_cast<size_t>(std::clamp(ac_selected_, 0, static_cast<int>(ac_items_.size()) - 1))];
            if (chosen.display.starts_with("@") || trim(composer_) != chosen.display) {
                (void)accept_autocomplete();
                return true;
            }
            ac_open_ = false;
        }
        submit_composer();
        return running_;
    }

    if (ev.key == KeyCode::Backspace) {
        if (cursor_ > 0) {
            size_t prev = prev_grapheme_offset(composer_, cursor_);
            composer_.erase(prev, cursor_ - prev);
            cursor_ = prev;
            update_autocomplete();
        }
        return true;
    }
    if (ev.key == KeyCode::Delete) {
        if (cursor_ < composer_.size()) {
            size_t next = next_grapheme_offset(composer_, cursor_);
            composer_.erase(cursor_, next - cursor_);
            update_autocomplete();
        }
        return true;
    }
    if (ev.key == KeyCode::Left) {
        cursor_ = prev_grapheme_offset(composer_, cursor_);
        update_autocomplete();
        return true;
    }
    if (ev.key == KeyCode::Right) {
        cursor_ = next_grapheme_offset(composer_, cursor_);
        update_autocomplete();
        return true;
    }
    if (ev.key == KeyCode::Home || (ev.key == KeyCode::Char && (ev.mods & kModCtrl) && ev.text == "a")) {
        size_t nl = composer_.rfind('\n', cursor_ > 0 ? cursor_ - 1 : 0);
        cursor_ = (cursor_ == 0 || nl == std::string::npos) ? 0 : (nl + 1);
        return true;
    }
    if (ev.key == KeyCode::End || (ev.key == KeyCode::Char && (ev.mods & kModCtrl) && ev.text == "e")) {
        size_t nl = composer_.find('\n', cursor_);
        cursor_ = (nl == std::string::npos) ? composer_.size() : nl;
        return true;
    }
    if (ev.key == KeyCode::Char && (ev.mods & kModCtrl) && ev.text == "u") {
        composer_.clear();
        cursor_ = 0;
        ac_open_ = false;
        return true;
    }
    if (ev.key == KeyCode::Char && (ev.mods & kModCtrl) && ev.text == "w") {
        if (cursor_ > 0) {
            size_t p = cursor_;
            while (p > 0 && composer_[p - 1] == ' ') --p;
            while (p > 0 && composer_[p - 1] != ' ' && composer_[p - 1] != '\n') --p;
            composer_.erase(p, cursor_ - p);
            cursor_ = p;
            update_autocomplete();
        }
        return true;
    }
    if (ev.key == KeyCode::Up) {
        auto lay = layout_composer(composer_, cursor_);
        if (lay.cur_line > 0) {
            size_t target_line = static_cast<size_t>(lay.cur_line - 1);
            cursor_ = lay.line_starts[target_line] +
                      std::min(lay.lines[target_line].size(),
                               cursor_ - lay.line_starts[static_cast<size_t>(lay.cur_line)]);
        } else if (!history_.empty()) {
            if (history_idx_ < 0) history_idx_ = static_cast<int>(history_.size()) - 1;
            else if (history_idx_ > 0) --history_idx_;
            composer_ = history_[static_cast<size_t>(history_idx_)];
            cursor_ = composer_.size();
        }
        return true;
    }
    if (ev.key == KeyCode::Down) {
        auto lay = layout_composer(composer_, cursor_);
        if (lay.cur_line + 1 < static_cast<int>(lay.lines.size())) {
            size_t target_line = static_cast<size_t>(lay.cur_line + 1);
            cursor_ = lay.line_starts[target_line] +
                      std::min(lay.lines[target_line].size(),
                               cursor_ - lay.line_starts[static_cast<size_t>(lay.cur_line)]);
        } else if (history_idx_ >= 0) {
            ++history_idx_;
            if (history_idx_ >= static_cast<int>(history_.size())) {
                history_idx_ = -1;
                composer_.clear();
            } else {
                composer_ = history_[static_cast<size_t>(history_idx_)];
            }
            cursor_ = composer_.size();
        }
        return true;
    }
    if (ev.key == KeyCode::Char && !(ev.mods & (kModCtrl | kModAlt))) {
        composer_.insert(cursor_, ev.text);
        cursor_ += ev.text.size();
        update_autocomplete();
        return true;
    }

    return true;
}

void TuiApp::submit_composer() {
    std::string text = trim(composer_);
    composer_.clear();
    cursor_ = 0;
    ac_open_ = false;
    history_idx_ = -1;
    if (text.empty()) return;

    history_.push_back(text);
    if (text[0] == '/' && text.find('\n') == std::string::npos) {
        execute_slash_command(text);
        return;
    }
    if (busy_.load()) {
        add_notice("Agent is currently busy — press Esc or Ctrl+C to cancel first.", true);
        return;
    }
    if (!ctx_.agent) {
        add_user_item(text);
        return;
    }
    start_turn_worker(std::move(text));
}

// ---------------------------------------------------------------------------
// Frame Layout & Painting
// ---------------------------------------------------------------------------

void TuiApp::render_frame(CellBuffer& buf, int cols, int rows) {
    last_cols_ = cols;
    last_rows_ = rows;
    buf.resize(cols, rows);
    buf.clear(make_style(theme_.fg, theme_.bg));
    buf.set_cursor(0, 0, false);

    if (cols < 20 || rows < 6) {
        buf.put_text(0, 0, cols, "Proteus TUI (resize terminal)", make_style(theme_.accent, theme_.bg));
        return;
    }

    // Dynamic composer height (3..8 rows including border)
    auto clay = layout_composer(composer_, cursor_);
    int comp_inner_h = std::clamp(static_cast<int>(clay.lines.size()), 1, 6);
    int comp_h = std::min(comp_inner_h + 2, std::max(3, rows / 3));

    int header_h = 1;
    int status_h = 1;
    int body_y = header_h;
    int body_h = std::max(1, rows - header_h - comp_h - status_h);

    bool effective_sidebar = show_sidebar_ && cols >= 92;
    int sidebar_w = effective_sidebar ? std::min(34, std::max(26, cols / 4)) : 0;
    int main_w = cols - sidebar_w;

    draw_header(buf, Rect{0, 0, cols, header_h});
    draw_transcript(buf, Rect{0, body_y, main_w, body_h});
    if (effective_sidebar) {
        draw_sidebar(buf, Rect{main_w, body_y, sidebar_w, body_h});
    }
    Rect composer_rect{0, body_y + body_h, main_w, comp_h};
    // If sidebar is open, fill composer-aligned bottom of sidebar seamlessly
    if (effective_sidebar) {
        buf.fill_rect(Rect{main_w, body_y + body_h, sidebar_w, comp_h},
                      make_style(theme_.fg, theme_.panel_bg));
        buf.draw_vline(main_w, body_y + body_h, comp_h,
                       make_style(theme_.border, theme_.panel_bg));
    }
    draw_composer(buf, composer_rect);
    draw_status_bar(buf, Rect{0, rows - 1, cols, status_h});

    if (ac_open_ && modal_kind_ == ModalKind::None) {
        draw_autocomplete_popup(buf, composer_rect);
    }
    if (modal_kind_ != ModalKind::None) {
        draw_modal(buf, cols, rows);
    }
}

void TuiApp::draw_header(CellBuffer& buf, Rect r) {
    CellStyle bg = make_style(theme_.fg, theme_.panel_bg);
    buf.fill_rect(r, bg);

    int x = r.x + 1;
    x += buf.put_text(x, r.y, r.w - 2, "◆ PROTEUS", make_style(theme_.accent, theme_.panel_bg, kAttrBold));
    x += buf.put_text(x, r.y, r.w - x, " " + ctx_.version, make_style(theme_.muted, theme_.panel_bg));

    if (ctx_.agent) {
        std::string prov = std::string(provider_kind_name(ctx_.agent->config().provider)) +
                           "/" + ctx_.agent->config().model;
        x += buf.put_text(x, r.y, r.w - x, "  │  ", make_style(theme_.border, theme_.panel_bg));
        x += buf.put_text(x, r.y, r.w - x, truncate_display(prov, 34),
                          make_style(theme_.fg, theme_.panel_bg));

        if (!ctx_.agent->session_id().empty()) {
            std::string sid = ctx_.agent->session_id();
            if (sid.size() > 14) sid = sid.substr(0, 14);
            x += buf.put_text(x, r.y, r.w - x, "  ", bg);
            x += buf.put_text(x, r.y, r.w - x, sid, make_style(theme_.muted, theme_.panel_bg));
        }
    }

    // Right side: spinner + tokens + quick keys
    std::string right;
    if (busy_.load()) {
        right += std::string(kSpinnerFrames[spinner_tick_ % kSpinnerCount]) + " ";
    }
    if (total_tokens_in_ > 0 || total_tokens_out_ > 0) {
        right += "↑" + format_tokens(total_tokens_in_) + " ↓" + format_tokens(total_tokens_out_) + "  ";
    }
    right += "^B sidebar  ^P palette  ^O cards";

    int rw = display_width(right);
    if (r.w - rw - 1 > x + 1) {
        buf.put_text(r.x + r.w - rw - 1, r.y, rw, right,
                     make_style(busy_.load() ? theme_.accent : theme_.muted, theme_.panel_bg));
    }
}

void TuiApp::build_transcript_lines(int content_w,
                                    std::vector<StyledLine>& out,
                                    std::vector<int>& card_line_idx_out,
                                    std::vector<size_t>& card_item_idx_out) const {
    auto blank_line = [&]() {
        StyledLine sl;
        sl.has_line_bg = true;
        sl.line_bg = theme_.bg;
        out.push_back(std::move(sl));
    };

    for (size_t idx = 0; idx < items_.size(); ++idx) {
        const auto& it = items_[idx];

        if (it.kind == TranscriptItem::Kind::User) {
            StyledLine hdr;
            hdr.has_line_bg = true;
            hdr.line_bg = theme_.surface;
            hdr.spans.push_back(StyledSpan{"┃ ", make_style(theme_.accent, theme_.surface, kAttrBold)});
            hdr.spans.push_back(StyledSpan{"You", make_style(theme_.accent, theme_.surface, kAttrBold)});
            out.push_back(std::move(hdr));

            auto body = render_plain_wrapped(it.text, std::max(4, content_w - 2),
                                             make_style(theme_.fg, theme_.surface), true, theme_.surface);
            for (auto& bl : body) {
                StyledLine row;
                row.has_line_bg = true;
                row.line_bg = theme_.surface;
                row.spans.push_back(StyledSpan{"┃ ", make_style(theme_.accent, theme_.surface)});
                for (auto& sp : bl.spans) row.spans.push_back(std::move(sp));
                out.push_back(std::move(row));
            }
            blank_line();
            continue;
        }

        if (it.kind == TranscriptItem::Kind::Assistant) {
            StyledLine hdr;
            hdr.has_line_bg = true;
            hdr.line_bg = theme_.bg;
            std::string icon = it.running
                                   ? std::string(kSpinnerFrames[spinner_tick_ % kSpinnerCount]) + " "
                                   : "◆ ";
            hdr.spans.push_back(StyledSpan{icon, make_style(theme_.success, theme_.bg, kAttrBold)});
            hdr.spans.push_back(StyledSpan{"Proteus", make_style(theme_.fg, theme_.bg, kAttrBold)});
            if (it.running) {
                hdr.spans.push_back(StyledSpan{"  streaming…", make_style(theme_.muted, theme_.bg, kAttrItalic)});
            }
            out.push_back(std::move(hdr));

            // Collapsible dimmed reasoning block
            if (!it.reasoning.empty()) {
                card_line_idx_out.push_back(static_cast<int>(out.size()));
                card_item_idx_out.push_back(idx);
                StyledLine rh;
                rh.has_line_bg = true;
                rh.line_bg = theme_.panel_bg;
                rh.spans.push_back(StyledSpan{it.expanded ? "▾ " : "▸ ", make_style(theme_.muted, theme_.panel_bg)});
                rh.spans.push_back(StyledSpan{"Reasoning", make_style(theme_.muted, theme_.panel_bg, kAttrItalic)});
                rh.spans.push_back(StyledSpan{" (" + std::to_string(it.reasoning.size()) + " chars)",
                                              make_style(theme_.border, theme_.panel_bg)});
                out.push_back(std::move(rh));
                if (it.expanded) {
                    auto rlines = render_plain_wrapped(it.reasoning, std::max(4, content_w - 2),
                                                       make_style(theme_.muted, theme_.panel_bg, kAttrItalic),
                                                       true, theme_.panel_bg);
                    for (auto& rl : rlines) {
                        StyledLine row;
                        row.has_line_bg = true;
                        row.line_bg = theme_.panel_bg;
                        row.spans.push_back(StyledSpan{"│ ", make_style(theme_.border, theme_.panel_bg)});
                        for (auto& sp : rl.spans) row.spans.push_back(std::move(sp));
                        out.push_back(std::move(row));
                    }
                }
            }

            if (!it.text.empty()) {
                auto md = render_markdown(it.text, content_w, theme_, theme_.bg);
                for (auto& ml : md) out.push_back(std::move(ml));
            }
            blank_line();
            continue;
        }

        if (it.kind == TranscriptItem::Kind::ToolCard) {
            card_line_idx_out.push_back(static_cast<int>(out.size()));
            card_item_idx_out.push_back(idx);

            Rgb badge_col = it.running ? theme_.warning : (it.is_error ? theme_.error : theme_.success);
            std::string badge = it.running
                                    ? std::string(kSpinnerFrames[spinner_tick_ % kSpinnerCount]) + " RUN"
                                    : (it.is_error ? "✖ ERR" : "✔ OK");
            std::string kind_icon = "⚙ ";
            if (it.tool_name == "code_exec") kind_icon = "⚡ ";
            else if (it.tool_name == "subagent") kind_icon = "◈ ";
            else if (it.tool_name.starts_with("mcp__") || it.tool_name == "mcp_read_resource") kind_icon = "🔌 ";

            std::string arg_sum = summarize_tool_args(it.tool_name, it.tool_args);
            int max_sum = std::max(8, content_w - display_width(it.tool_name) - 18);

            StyledLine hdr;
            hdr.has_line_bg = true;
            hdr.line_bg = theme_.surface;
            hdr.spans.push_back(StyledSpan{it.expanded ? "╭▾ " : "├─▸ ", make_style(theme_.border, theme_.surface)});
            hdr.spans.push_back(StyledSpan{kind_icon + it.tool_name, make_style(theme_.accent, theme_.surface, kAttrBold)});
            hdr.spans.push_back(StyledSpan{"  " + truncate_display(arg_sum, max_sum),
                                           make_style(theme_.muted, theme_.surface)});
            hdr.spans.push_back(StyledSpan{"  [" + badge + "]", make_style(badge_col, theme_.surface, kAttrBold)});
            out.push_back(std::move(hdr));

            if (it.expanded) {
                int inner_w = std::max(4, content_w - 2);
                // Show Code Mode script with TS syntax highlighting!
                if (it.tool_name == "code_exec") {
                    std::string script = extract_code_exec_script(it.tool_args);
                    if (!script.empty()) {
                        SyntaxState st{};
                        size_t p = 0;
                        int line_cap = 0;
                        while (p <= script.size() && line_cap < 18) {
                            size_t nl = script.find('\n', p);
                            std::string_view ln = (nl == std::string::npos)
                                                      ? std::string_view(script).substr(p)
                                                      : std::string_view(script).substr(p, nl - p);
                            auto hl = SyntaxHighlighter::highlight_line("ts", ln, st, theme_, theme_.code_bg);
                            StyledLine row;
                            row.has_line_bg = true;
                            row.line_bg = theme_.code_bg;
                            row.spans.push_back(StyledSpan{"│ ", make_style(theme_.border, theme_.code_bg)});
                            for (auto& sp : hl.spans) row.spans.push_back(std::move(sp));
                            out.push_back(std::move(row));
                            ++line_cap;
                            if (nl == std::string::npos) break;
                            p = nl + 1;
                        }
                    }
                } else if (!it.tool_args.empty() && it.tool_args != "{}") {
                    auto alines = render_plain_wrapped("args: " + it.tool_args, inner_w,
                                                       make_style(theme_.muted, theme_.surface),
                                                       true, theme_.surface);
                    for (size_t k = 0; k < alines.size() && k < 4; ++k) {
                        StyledLine row;
                        row.has_line_bg = true;
                        row.line_bg = theme_.surface;
                        row.spans.push_back(StyledSpan{"│ ", make_style(theme_.border, theme_.surface)});
                        for (auto& sp : alines[k].spans) row.spans.push_back(std::move(sp));
                        out.push_back(std::move(row));
                    }
                }

                // Show inline colored unified diff when present (edit / write tools)
                if (!it.diff_preview.empty()) {
                    auto dlines = render_unified_diff(it.diff_preview, inner_w, theme_);
                    size_t cap = std::min<size_t>(dlines.size(), 24);
                    for (size_t k = 0; k < cap; ++k) {
                        StyledLine row;
                        row.has_line_bg = true;
                        row.line_bg = dlines[k].line_bg;
                        row.spans.push_back(StyledSpan{"│ ", make_style(theme_.border, dlines[k].line_bg)});
                        for (auto& sp : dlines[k].spans) row.spans.push_back(std::move(sp));
                        out.push_back(std::move(row));
                    }
                }

                // Tool output preview
                if (!it.tool_output.empty()) {
                    CellStyle ost = make_style(it.is_error ? theme_.error : theme_.fg, theme_.code_bg);
                    auto olines = render_plain_wrapped(it.tool_output, inner_w, ost, true, theme_.code_bg);
                    size_t cap = std::min<size_t>(olines.size(), 16);
                    for (size_t k = 0; k < cap; ++k) {
                        StyledLine row;
                        row.has_line_bg = true;
                        row.line_bg = theme_.code_bg;
                        row.spans.push_back(StyledSpan{"│ ", make_style(theme_.border, theme_.code_bg)});
                        for (auto& sp : olines[k].spans) row.spans.push_back(std::move(sp));
                        out.push_back(std::move(row));
                    }
                    if (olines.size() > cap) {
                        StyledLine more;
                        more.has_line_bg = true;
                        more.line_bg = theme_.code_bg;
                        more.spans.push_back(StyledSpan{"│ … (+" + std::to_string(olines.size() - cap) + " lines)",
                                                        make_style(theme_.muted, theme_.code_bg, kAttrItalic)});
                        out.push_back(std::move(more));
                    }
                }

                StyledLine ftr;
                ftr.has_line_bg = true;
                ftr.line_bg = theme_.surface;
                std::string bar = "╰";
                for (int k = 1; k < std::min(content_w, 48); ++k) bar += "─";
                ftr.spans.push_back(StyledSpan{bar, make_style(theme_.border, theme_.surface)});
                out.push_back(std::move(ftr));
            }
            blank_line();
            continue;
        }

        // System notice
        if (it.kind == TranscriptItem::Kind::Notice) {
            Rgb col = it.is_error ? theme_.error : theme_.muted;
            auto nlines = render_plain_wrapped(it.text, std::max(4, content_w - 2),
                                               make_style(col, theme_.bg), true, theme_.bg);
            for (size_t k = 0; k < nlines.size(); ++k) {
                StyledLine row;
                row.has_line_bg = true;
                row.line_bg = theme_.bg;
                row.spans.push_back(StyledSpan{k == 0 ? "• " : "  ", make_style(col, theme_.bg)});
                for (auto& sp : nlines[k].spans) row.spans.push_back(std::move(sp));
                out.push_back(std::move(row));
            }
            blank_line();
        }
    }
}

void TuiApp::draw_transcript(CellBuffer& buf, Rect r) {
    last_transcript_rect_ = r;
    last_transcript_h_ = r.h;
    card_hitboxes_.clear();
    buf.fill_rect(r, make_style(theme_.fg, theme_.bg));

    if (items_.empty()) {
        // Sleek centered OpenCode-style welcome panel
        int bw = std::min(r.w - 4, 68);
        int bh = std::min(r.h - 2, 12);
        if (bw >= 30 && bh >= 7) {
            Rect box{r.x + (r.w - bw) / 2, r.y + std::max(1, (r.h - bh) / 2), bw, bh};
            CellStyle bdr = make_style(theme_.border, theme_.surface);
            CellStyle fill = make_style(theme_.fg, theme_.surface);
            CellStyle ttl = make_style(theme_.accent, theme_.surface, kAttrBold);
            buf.draw_box(box, bdr, fill, true, "◆ PROTEUS APE HARNESS", &ttl);

            int y = box.y + 2;
            int iw = box.w - 4;
            std::string ws = ctx_.agent ? ctx_.agent->config().workspace_dir : ".";
            buf.put_text(box.x + 2, y++, iw, "Workspace:  " + truncate_display(ws, iw - 12),
                         make_style(theme_.fg, theme_.surface));
            if (ctx_.agent) {
                std::string pm = std::string(provider_kind_name(ctx_.agent->config().provider)) +
                                 " / " + ctx_.agent->config().model;
                buf.put_text(box.x + 2, y++, iw, "Provider:   " + truncate_display(pm, iw - 12),
                             make_style(theme_.accent, theme_.surface));
            }
            size_t sk_cnt = ctx_.overlay ? ctx_.overlay->list_skills().size() : 0;
            size_t mcp_cnt = ctx_.mcp ? ctx_.mcp->configs().size() : 0;
            size_t pl_cnt = ctx_.hooks ? ctx_.hooks->loaded_plugins().size() : 0;
            buf.put_text(box.x + 2, y++, iw,
                         "Loaded:     " + std::to_string(sk_cnt) + " skill(s) • " +
                             std::to_string(mcp_cnt) + " MCP server(s) • " +
                             std::to_string(pl_cnt) + " JS/TS plugin(s)",
                         make_style(theme_.muted, theme_.surface));
            ++y;
            if (y < box.y + box.h - 1) {
                buf.put_text(box.x + 2, y++, iw,
                             "Enter send  •  Shift+Enter newline  •  @file  •  /commands",
                             make_style(theme_.muted, theme_.surface));
            }
            if (y < box.y + box.h - 1) {
                buf.put_text(box.x + 2, y++, iw,
                             "Ctrl+P palette  •  Ctrl+B sidebar  •  Ctrl+O expand cards",
                             make_style(theme_.muted, theme_.surface));
            }
        }
        last_total_lines_ = 0;
        return;
    }

    int content_w = std::max(8, r.w - 3);
    std::vector<StyledLine> lines;
    std::vector<int> card_line_idx;
    std::vector<size_t> card_item_idx;
    build_transcript_lines(content_w, lines, card_line_idx, card_item_idx);

    last_total_lines_ = static_cast<int>(lines.size());
    int max_scroll = std::max(0, last_total_lines_ - r.h);
    if (follow_tail_) {
        scroll_offset_ = 0;
    } else {
        scroll_offset_ = std::clamp(scroll_offset_, 0, max_scroll);
    }

    int first_line = std::max(0, last_total_lines_ - r.h - scroll_offset_);
    for (int row = 0; row < r.h; ++row) {
        int li = first_line + row;
        if (li >= last_total_lines_) break;
        draw_styled_line(buf, r.x + 1, r.y + row, content_w, lines[static_cast<size_t>(li)], theme_.bg);
        for (size_t ci = 0; ci < card_line_idx.size(); ++ci) {
            if (card_line_idx[ci] == li) {
                card_hitboxes_.push_back(CardHitbox{r.y + row, card_item_idx[ci]});
            }
        }
    }

    // Minimalist scrollbar on right edge when overflowing
    if (last_total_lines_ > r.h && r.h >= 3) {
        int thumb_h = std::max(1, (r.h * r.h) / last_total_lines_);
        int track = std::max(1, r.h - thumb_h);
        int thumb_y = (max_scroll > 0) ? ((max_scroll - scroll_offset_) * track) / max_scroll : track;
        for (int row = 0; row < r.h; ++row) {
            bool on_thumb = (row >= thumb_y && row < thumb_y + thumb_h);
            buf.set_cell(r.x + r.w - 1, r.y + row, on_thumb ? "┃" : "│", 1,
                         make_style(on_thumb ? theme_.accent : theme_.border, theme_.bg));
        }
    }
}

void TuiApp::draw_sidebar(CellBuffer& buf, Rect r) {
    CellStyle bg = make_style(theme_.fg, theme_.panel_bg);
    buf.fill_rect(r, bg);
    buf.draw_vline(r.x, r.y, r.h, make_style(theme_.border, theme_.panel_bg));

    int x = r.x + 2;
    int w = std::max(4, r.w - 3);
    int y = r.y;
    int y_end = r.y + r.h;

    auto section = [&](std::string_view title) {
        if (y >= y_end) return;
        buf.put_text(x, y++, w, title, make_style(theme_.accent, theme_.panel_bg, kAttrBold));
    };

    section("SESSION");
    if (ctx_.agent && y < y_end) {
        buf.put_text(x, y++, w, "dir: " + truncate_display(basename_of(ctx_.agent->config().workspace_dir), w - 5),
                     make_style(theme_.fg, theme_.panel_bg));
    }
    if (y < y_end) {
        bool yolo = ctx_.permissions && ctx_.permissions->yolo();
        buf.put_text(x, y++, w, std::string("mode: ") + (yolo ? "YOLO" : "rules"),
                     make_style(yolo ? theme_.warning : theme_.success, theme_.panel_bg));
    }
    if (y < y_end) {
        bool sb = ctx_.permissions && ctx_.permissions->sandbox_enabled();
        buf.put_text(x, y++, w, std::string("sandbox: ") + os_sandbox_label(sb),
                     make_style(theme_.muted, theme_.panel_bg));
    }
    if (y < y_end) {
        size_t msgs = ctx_.agent ? ctx_.agent->messages().size() : 0;
        buf.put_text(x, y++, w, "msgs: " + std::to_string(msgs) +
                                    "  tok: " + format_tokens(total_tokens_in_ + total_tokens_out_),
                     make_style(theme_.muted, theme_.panel_bg));
    }
    ++y;

    section("MCP SERVERS");
    if (!ctx_.mcp || ctx_.mcp->configs().empty()) {
        if (y < y_end) buf.put_text(x, y++, w, "(none configured)", make_style(theme_.muted, theme_.panel_bg));
    } else {
        for (const auto& [name, cfg] : ctx_.mcp->configs()) {
            if (y >= y_end) break;
            auto* c = ctx_.mcp->get_client(name);
            bool conn = c && c->is_connected();
            buf.put_text(x, y, 2, conn ? "● " : "○ ",
                         make_style(conn ? theme_.success : theme_.muted, theme_.panel_bg));
            buf.put_text(x + 2, y++, w - 2, truncate_display(name + " [" + cfg.expose + "]", w - 2),
                         make_style(conn ? theme_.fg : theme_.muted, theme_.panel_bg));
        }
    }
    ++y;

    section("SKILLS");
    if (ctx_.overlay) {
        auto skills = ctx_.overlay->list_skills();
        if (skills.empty() && y < y_end) {
            buf.put_text(x, y++, w, "(none)", make_style(theme_.muted, theme_.panel_bg));
        }
        int shown = 0;
        for (const auto& s : skills) {
            if (y >= y_end || shown >= 6) break;
            std::string tag = "[" + std::string(layer_name(s.layer)) + "] ";
            int tw = buf.put_text(x, y, w, tag, make_style(theme_.muted, theme_.panel_bg));
            buf.put_text(x + tw, y++, w - tw, truncate_display(s.name, w - tw),
                         make_style(theme_.fg, theme_.panel_bg));
            ++shown;
        }
    }
    ++y;

    section("HOOKS & PLUGINS");
    if (ctx_.hooks && y < y_end) {
        auto plugins = ctx_.hooks->loaded_plugins();
        buf.put_text(x, y++, w,
                     std::to_string(plugins.size()) + " JS/TS • " +
                         std::to_string(ctx_.hooks->shell_hook_count()) + " shell",
                     make_style(theme_.muted, theme_.panel_bg));
        for (const auto& p : plugins) {
            if (y >= y_end) break;
            buf.put_text(x, y++, w, "⚡ " + truncate_display(p.name, w - 2),
                         make_style(theme_.fg, theme_.panel_bg));
        }
    }
    ++y;

    if (ctx_.shell_tasks && y < y_end) {
        auto ids = ctx_.shell_tasks->list_ids();
        if (!ids.empty()) {
            section("BG SHELLS");
            for (const auto& id : ids) {
                if (y >= y_end) break;
                buf.put_text(x, y++, w, "▸ " + truncate_display(id, w - 2),
                             make_style(theme_.warning, theme_.panel_bg));
            }
        }
    }
}

void TuiApp::draw_composer(CellBuffer& buf, Rect r) {
    Rgb bcol = (modal_kind_ == ModalKind::None) ? theme_.accent : theme_.border;
    CellStyle border_st = make_style(bcol, theme_.surface);
    CellStyle fill_st = make_style(theme_.fg, theme_.surface);
    CellStyle title_st = make_style(theme_.muted, theme_.surface);

    std::string hint = busy_.load() ? "Esc cancel" : "Enter send • Shift+Enter newline • / cmd • @ file";
    buf.draw_box(r, border_st, fill_st, true, hint, &title_st);

    int ix = r.x + 2;
    int iy = r.y + 1;
    int iw = std::max(1, r.w - 4);
    int ih = std::max(1, r.h - 2);

    if (composer_.empty()) {
        buf.put_text(ix, iy, iw, "Ask Proteus anything…", make_style(theme_.muted, theme_.surface, kAttrItalic));
        if (modal_kind_ == ModalKind::None) {
            buf.set_cursor(ix, iy, true);
        }
        return;
    }

    auto lay = layout_composer(composer_, cursor_);
    int start_line = 0;
    if (lay.cur_line >= ih) start_line = lay.cur_line - ih + 1;

    for (int row = 0; row < ih && start_line + row < static_cast<int>(lay.lines.size()); ++row) {
        const std::string& ln = lay.lines[static_cast<size_t>(start_line + row)];
        // Horizontal pan if current line exceeds inner width
        std::string_view slice = ln;
        int col_off = 0;
        if (start_line + row == lay.cur_line && lay.cur_col >= iw) {
            col_off = lay.cur_col - iw + 1;
            int skipped = 0;
            size_t b = 0;
            for (const auto& g : split_graphemes(ln)) {
                if (skipped >= col_off) break;
                skipped += g.width;
                b += g.bytes.size();
            }
            slice = std::string_view(ln).substr(std::min(b, ln.size()));
        }
        buf.put_text(ix, iy + row, iw, slice, make_style(theme_.fg, theme_.surface));
        if (start_line + row == lay.cur_line && modal_kind_ == ModalKind::None) {
            int cx = ix + std::clamp(lay.cur_col - col_off, 0, iw - 1);
            buf.set_cursor(cx, iy + row, true);
        }
    }
}

void TuiApp::draw_autocomplete_popup(CellBuffer& buf, Rect composer_rect) {
    if (ac_items_.empty()) return;
    int max_show = std::min<int>(static_cast<int>(ac_items_.size()), 7);
    int ph = max_show + 2;
    int pw = std::min(composer_rect.w - 2, 62);
    if (pw < 16 || composer_rect.y - ph < 1) return;

    Rect pop{composer_rect.x + 1, composer_rect.y - ph, pw, ph};
    buf.draw_box(pop, make_style(theme_.accent, theme_.panel_bg),
                 make_style(theme_.fg, theme_.panel_bg), true, "Complete (Tab / Enter)");

    for (int i = 0; i < max_show; ++i) {
        bool sel = (i == ac_selected_);
        Rgb row_bg = sel ? theme_.selection_bg : theme_.panel_bg;
        buf.fill_rect(Rect{pop.x + 1, pop.y + 1 + i, pop.w - 2, 1}, make_style(theme_.fg, row_bg));
        int dw = buf.put_text(pop.x + 2, pop.y + 1 + i, pop.w / 2,
                              ac_items_[static_cast<size_t>(i)].display,
                              make_style(sel ? theme_.accent : theme_.fg, row_bg, sel ? kAttrBold : kAttrNone));
        int rem = pop.w - 4 - dw - 2;
        if (rem > 4) {
            buf.put_text(pop.x + 2 + dw + 2, pop.y + 1 + i, rem,
                         truncate_display(ac_items_[static_cast<size_t>(i)].hint, rem),
                         make_style(theme_.muted, row_bg));
        }
    }
}

void TuiApp::draw_status_bar(CellBuffer& buf, Rect r) {
    buf.fill_rect(r, make_style(theme_.fg, theme_.panel_bg));
    int x = r.x + 1;

    bool yolo = ctx_.permissions && ctx_.permissions->yolo();
    x += buf.put_text(x, r.y, 12, yolo ? " YOLO " : " RULES ",
                      make_style(theme_.bg, yolo ? theme_.warning : theme_.success, kAttrBold));
    x += buf.put_text(x, r.y, 2, " ", make_style(theme_.fg, theme_.panel_bg));

    std::string st_text = transient_status_.empty() ? "Ready" : transient_status_;
    x += buf.put_text(x, r.y, 28, st_text,
                      make_style(busy_.load() ? theme_.accent : theme_.muted, theme_.panel_bg));

    // Render JS/TS plugin status slots!
    if (ctx_.hooks) {
        for (const auto& [k, v] : ctx_.hooks->status_slots()) {
            if (x + 6 >= r.w - 14) break;
            x += buf.put_text(x, r.y, 3, " │ ", make_style(theme_.border, theme_.panel_bg));
            x += buf.put_text(x, r.y, r.w - x - 14, k + ": " + v,
                              make_style(theme_.accent, theme_.panel_bg));
        }
    }

    std::string right = "^C quit";
    int rw = display_width(right);
    if (r.w - rw - 1 > x) {
        buf.put_text(r.x + r.w - rw - 1, r.y, rw, right, make_style(theme_.muted, theme_.panel_bg));
    }
}

void TuiApp::draw_modal(CellBuffer& buf, int cols, int rows) {
    buf.set_cursor(0, 0, false);

    if (modal_kind_ == ModalKind::SlashPalette) {
        int mw = std::min(cols - 4, 68);
        int mh = std::min(rows - 4, 16);
        Rect mr{(cols - mw) / 2, (rows - mh) / 2, mw, mh};
        CellStyle ttl = make_style(theme_.accent, theme_.panel_bg, kAttrBold);
        buf.draw_box(mr, make_style(theme_.accent, theme_.panel_bg),
                     make_style(theme_.fg, theme_.panel_bg), true, "Command Palette (Ctrl+P)", &ttl);

        // Search input row
        buf.put_text(mr.x + 2, mr.y + 1, mw - 4, "> " + palette_query_,
                     make_style(theme_.fg, theme_.panel_bg, kAttrBold));
        buf.set_cursor(std::min(mr.x + mw - 2, mr.x + 4 + display_width(palette_query_)), mr.y + 1, true);
        buf.draw_hline(mr.x + 1, mr.y + 2, mw - 2, make_style(theme_.border, theme_.panel_bg));

        std::vector<PaletteEntry> filtered;
        for (const auto& e : collect_palette_entries()) {
            if (fuzzy_contains(e.command + " " + e.description, palette_query_)) filtered.push_back(e);
        }
        int list_h = std::max(1, mh - 4);
        for (int i = 0; i < list_h && i < static_cast<int>(filtered.size()); ++i) {
            bool sel = (i == palette_selected_);
            Rgb rbg = sel ? theme_.selection_bg : theme_.panel_bg;
            buf.fill_rect(Rect{mr.x + 1, mr.y + 3 + i, mw - 2, 1}, make_style(theme_.fg, rbg));
            const auto& e = filtered[static_cast<size_t>(i)];
            buf.put_text(mr.x + 2, mr.y + 3 + i, 16, e.command,
                         make_style(theme_.accent, rbg, sel ? kAttrBold : kAttrNone));
            buf.put_text(mr.x + 18, mr.y + 3 + i, mw - 20, truncate_display(e.description, mw - 20),
                         make_style(sel ? theme_.fg : theme_.muted, rbg));
        }
        return;
    }

    if (modal_kind_ == ModalKind::SessionSwitcher) {
        int mw = std::min(cols - 4, 72);
        int mh = std::min(rows - 4, 16);
        Rect mr{(cols - mw) / 2, (rows - mh) / 2, mw, mh};
        CellStyle ttl = make_style(theme_.accent, theme_.panel_bg, kAttrBold);
        buf.draw_box(mr, make_style(theme_.accent, theme_.panel_bg),
                     make_style(theme_.fg, theme_.panel_bg), true, "Sessions (Enter to select, Esc cancel)", &ttl);

        int total = static_cast<int>(session_list_.size()) + 1;
        int list_h = std::max(1, mh - 2);
        for (int i = 0; i < list_h && i < total; ++i) {
            bool sel = (i == session_selected_);
            Rgb rbg = sel ? theme_.selection_bg : theme_.panel_bg;
            buf.fill_rect(Rect{mr.x + 1, mr.y + 1 + i, mw - 2, 1}, make_style(theme_.fg, rbg));
            if (i == 0) {
                buf.put_text(mr.x + 2, mr.y + 1 + i, mw - 4, "+ New Session",
                             make_style(theme_.success, rbg, kAttrBold));
            } else {
                const auto& rec = session_list_[static_cast<size_t>(i - 1)];
                bool current = ctx_.agent && rec.id == ctx_.agent->session_id();
                std::string label = (current ? "● " : "  ") + rec.id + "  [" + rec.model + "]  " + rec.title;
                buf.put_text(mr.x + 2, mr.y + 1 + i, mw - 4, truncate_display(label, mw - 4),
                             make_style(sel ? theme_.fg : theme_.muted, rbg, sel ? kAttrBold : kAttrNone));
            }
        }
        return;
    }

    if (modal_kind_ == ModalKind::Permission) {
        int mw = std::min(cols - 4, 76);
        int mh = std::min(rows - 4, 18);
        Rect mr{(cols - mw) / 2, (rows - mh) / 2, mw, mh};
        CellStyle ttl = make_style(theme_.warning, theme_.panel_bg, kAttrBold);
        buf.draw_box(mr, make_style(theme_.warning, theme_.panel_bg),
                     make_style(theme_.fg, theme_.panel_bg), true, "⚠ Permission Approval", &ttl);

        int x = mr.x + 2;
        int w = mw - 4;
        int y = mr.y + 1;
        buf.put_text(x, y++, w, "Tool:    " + active_perm_req_.tool_name,
                     make_style(theme_.accent, theme_.panel_bg, kAttrBold));
        buf.put_text(x, y++, w, "Target:  " + truncate_display(active_perm_req_.target, w - 9),
                     make_style(theme_.fg, theme_.panel_bg));
        if (!active_perm_req_.summary.empty() && y < mr.y + mh - 3) {
            buf.put_text(x, y++, w, truncate_display(active_perm_req_.summary, w),
                         make_style(theme_.muted, theme_.panel_bg));
        }

        // Details or colored diff preview
        if (!active_perm_req_.details.empty() && y < mr.y + mh - 3) {
            ++y;
            int avail_h = (mr.y + mh - 3) - y;
            bool looks_diff = active_perm_req_.details.find("@@") != std::string::npos ||
                              active_perm_req_.details.starts_with("---");
            auto dlines = looks_diff
                              ? render_unified_diff(active_perm_req_.details, w, theme_)
                              : render_plain_wrapped(active_perm_req_.details, w,
                                                     make_style(theme_.fg, theme_.code_bg), true, theme_.code_bg);
            for (int k = 0; k < avail_h && k < static_cast<int>(dlines.size()); ++k) {
                draw_styled_line(buf, x, y + k, w, dlines[static_cast<size_t>(k)], theme_.code_bg);
            }
        }

        // Action buttons row
        int by = mr.y + mh - 2;
        const char* labels[4] = {" [Y] Once ", " [S] Session ", " [A] Always ", " [N] Deny "};
        Rgb colors[4] = {theme_.success, theme_.accent, theme_.warning, theme_.error};
        int bx = x;
        for (int i = 0; i < 4; ++i) {
            bool sel = (i == perm_selected_);
            CellStyle st = sel ? make_style(theme_.bg, colors[i], kAttrBold)
                               : make_style(colors[i], theme_.surface);
            bx += buf.put_text(bx, by, mr.x + mr.w - bx - 1, labels[i], st) + 2;
        }
        return;
    }

    if (modal_kind_ == ModalKind::Elicitation) {
        int mw = std::min(cols - 4, 74);
        int mh = std::min(rows - 4, std::max(10, static_cast<int>(elicit_fields_.size()) * 2 + 7));
        Rect mr{(cols - mw) / 2, (rows - mh) / 2, mw, mh};
        CellStyle ttl = make_style(theme_.accent, theme_.panel_bg, kAttrBold);
        buf.draw_box(mr, make_style(theme_.accent, theme_.panel_bg),
                     make_style(theme_.fg, theme_.panel_bg), true,
                     "MCP Elicitation (" + active_elicit_req_.server_name + ")", &ttl);

        int x = mr.x + 2;
        int w = mw - 4;
        int y = mr.y + 1;
        auto mlines = render_plain_wrapped(active_elicit_req_.message, w,
                                           make_style(theme_.fg, theme_.panel_bg), true, theme_.panel_bg);
        for (size_t k = 0; k < mlines.size() && k < 2 && y < mr.y + mh - 3; ++k) {
            draw_styled_line(buf, x, y++, w, mlines[k], theme_.panel_bg);
        }
        ++y;

        for (size_t fi = 0; fi < elicit_fields_.size() && y + 1 < mr.y + mh - 2; ++fi) {
            const auto& f = elicit_fields_[fi];
            bool focused = (static_cast<int>(fi) == elicit_focus_);
            std::string lbl = f.label + (f.required ? "*" : "") + " (" + f.type + "):";
            buf.put_text(x, y++, w, truncate_display(lbl, w),
                         make_style(focused ? theme_.accent : theme_.muted, theme_.panel_bg,
                                    focused ? kAttrBold : kAttrNone));

            Rgb fbg = focused ? theme_.selection_bg : theme_.code_bg;
            buf.fill_rect(Rect{x, y, w, 1}, make_style(theme_.fg, fbg));
            if (f.type == "boolean") {
                buf.put_text(x + 1, y, w - 2, f.bool_val ? "[x] true  (Space toggle)" : "[ ] false (Space toggle)",
                             make_style(f.bool_val ? theme_.success : theme_.muted, fbg));
            } else if (f.type == "enum" && !f.enum_values.empty()) {
                std::string cur = f.enum_values[std::min(f.enum_idx, f.enum_values.size() - 1)];
                buf.put_text(x + 1, y, w - 2, "◂ " + cur + " ▸  (Space/Arrows)",
                             make_style(theme_.accent, fbg, kAttrBold));
            } else {
                buf.put_text(x + 1, y, w - 2, truncate_display(f.value, w - 2),
                             make_style(theme_.fg, fbg));
                if (focused) {
                    int cx = std::min(x + w - 1, x + 1 + display_width(f.value));
                    buf.set_cursor(cx, y, true);
                }
            }
            ++y;
        }

        buf.put_text(x, mr.y + mh - 2, w,
                     "Tab next field  •  Enter/Ctrl+S Accept  •  Ctrl+D Decline  •  Esc Cancel",
                     make_style(theme_.muted, theme_.panel_bg));
    }
}

}  // namespace proteus::tui
