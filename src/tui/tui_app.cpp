#include "tui/tui_app.hpp"

#include "core/json_compact.hpp"
#include "core/saved_sessions.hpp"
#include "core/utf8.hpp"
#include "llm/provider_auth.hpp"
#include "tui/clipboard.hpp"
#include "security/project_trust.hpp"
#include "tui/editor.hpp"
#include "tui/key_help_view.hpp"
#include "tui/terminal_guard.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <dirent.h>
#include <sys/stat.h>
#include <optional>
#include <utility>

namespace proteus::tui {

namespace {

// 2x4 (8-dot) Braille clockwise spinner frames
constexpr const char* kSpinnerFrames[] = {
    "⠋", "⠙", "⠸", "⢰", "⣠", "⣄", "⡆", "⠇"
};
constexpr size_t kSpinnerCount = sizeof(kSpinnerFrames) / sizeof(kSpinnerFrames[0]);

constexpr const char* kTypingHint = "Your typing goes to the draft. Pause to answer.";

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

// How well a suggestion fits what was typed: 0 is the same text, 1 begins with it, and 3 doesn't fit.
int suggestion_rank(std::string_view name, std::string_view typed) {
    if (name.starts_with(typed)) return name.size() == typed.size() ? 0 : 1;
    return fuzzy_contains(name, typed) ? 2 : 3;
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

// How long the conversation is, and the length at which it is compacted: "86k/200k".
std::string context_meter(int64_t size, int64_t limit) {
    const auto rounded = [](int64_t n) {
        if (n < 999500) return std::to_string(std::max<int64_t>((n + 500) / 1000, 1)) + "k";
        const int64_t tenths = (n + 50000) / 100000;
        return std::to_string(tenths / 10) + (tenths % 10 > 0 ? "." + std::to_string(tenths % 10) : "") + "M";
    };
    return rounded(size) + "/" + rounded(limit);
}

int cache_hit_percent(int64_t cache_read, int64_t tokens_in) {
    if (cache_read <= 0 || tokens_in <= 0) return 0;
    double pct = (static_cast<double>(cache_read) * 100.0) / static_cast<double>(tokens_in);
    int p = static_cast<int>(pct + 0.5);
    if (p < 0) return 0;
    if (p > 100) return 100;
    return p;
}

std::string format_wall_clock_hms(int64_t epoch_ms) {
    if (epoch_ms <= 0) return "[--:--:--]";
    time_t sec = static_cast<time_t>(epoch_ms / 1000);
    struct tm tm_buf {};
    if (!localtime_r(&sec, &tm_buf)) return "[--:--:--]";
    char buf[16];
    std::snprintf(buf, sizeof(buf), "[%02d:%02d:%02d]",
                  tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec);
    return buf;
}

std::string format_bg_elapsed(int64_t ms) {
    if (ms < 0) ms = 0;
    int64_t sec = ms / 1000;
    if (sec < 60) return std::to_string(sec) + "s";
    int64_t mins = sec / 60;
    sec = sec % 60;
    char buf[32];
    if (mins < 60) {
        std::snprintf(buf, sizeof(buf), "%lldm%02llds",
                      static_cast<long long>(mins), static_cast<long long>(sec));
    } else {
        int64_t hrs = mins / 60;
        mins = mins % 60;
        std::snprintf(buf, sizeof(buf), "%lldh%02lldm",
                      static_cast<long long>(hrs), static_cast<long long>(mins));
    }
    return buf;
}

std::string collapse_ws_one_line(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    bool prev_sp = true;
    for (char c : sv) {
        if (c == '\r' || c == '\n' || c == '\t') c = ' ';
        if (static_cast<unsigned char>(c) < 0x20) continue;
        if (c == ' ') {
            if (prev_sp) continue;
            prev_sp = true;
        } else {
            prev_sp = false;
        }
        out.push_back(c);
    }
    while (!out.empty() && out.back() == ' ') out.pop_back();
    return out;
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
        yyjson_val* bg = yyjson_obj_get(root, "background");
        if (yyjson_is_bool(bg) && yyjson_get_bool(bg)) {
            std::string lbl = get_s("label");
            out = "[bg] " + (lbl.empty() ? out : lbl);
        }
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
        yyjson_val* bg = yyjson_obj_get(root, "background");
        std::string prefix = (yyjson_is_bool(bg) && yyjson_get_bool(bg)) ? "[bg] " : "";
        out = prefix + (role.empty() ? pr : ("[" + role + "] " + pr));
    } else if (tool_name == "watch") {
        std::string wk = get_s("kind");
        std::string tgt = get_s("target");
        std::string pat = get_s("pattern");
        std::string lbl = get_s("label");
        if (!lbl.empty()) out = wk + " · " + lbl;
        else {
            out = wk;
            if (!tgt.empty()) out += " " + tgt;
            if (!pat.empty()) out += " /" + pat + "/";
        }
    } else if (tool_name == "bg_list") {
        std::string k = get_s("kind");
        out = k.empty() ? "all" : k;
    } else if (tool_name == "bg_inspect" || tool_name == "bg_cancel") {
        out = get_s("id");
    } else if (tool_name == "bg_wait") {
        std::string sid = get_s("id");
        if (!sid.empty()) out = sid;
        else {
            yyjson_val* arr = yyjson_obj_get(root, "ids");
            if (yyjson_is_arr(arr)) {
                size_t i = 0, m = 0;
                yyjson_val* v = nullptr;
                yyjson_arr_foreach(arr, i, m, v) {
                    if (yyjson_is_str(v)) {
                        if (!out.empty()) out += ", ";
                        out += yyjson_get_str(v);
                    }
                }
            }
            if (out.empty()) out = "any active";
        }
    } else if (tool_name == "mcp_read_resource") {
        const std::string uri = get_s("uri");
        out = get_s("server") + (uri.empty() ? "" : ":" + uri);
    } else if (tool_name == "verify_pipeline") {
        std::string sc = get_s("script");
        yyjson_val* att = yyjson_obj_get(root, "attempt");
        yyjson_val* mx = yyjson_obj_get(root, "max_attempts");
        out = sc.empty() ? "verify.ts" : sc;
        if (yyjson_is_int(att) && yyjson_is_int(mx) && yyjson_get_sint(mx) > 1) {
            out += " (" + std::to_string(yyjson_get_sint(att)) + "/" +
                   std::to_string(yyjson_get_sint(mx)) + ")";
        }
    }
    yyjson_doc_free(d);
    if (out.empty()) out = args_json;
    // Collapse newlines to spaces for header summary
    for (char& c : out) {
        if (c == '\n' || c == '\r' || c == '\t') c = ' ';
    }
    return out;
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

// The columns that a prompt gets, between the "❯ " and a last one for the cursor behind a full row.
int composer_columns(int width) { return std::max(1, width - 4); }

static std::string strip_matching_quotes(std::string_view sv) {
    std::string s = trim(std::string(sv));
    if (s.size() >= 2 && ((s.front() == '"' && s.back() == '"') ||
                          (s.front() == '\'' && s.back() == '\''))) {
        return s.substr(1, s.size() - 2);
    }
    return s;
}

static bool split_first_token(std::string_view sv, std::string& first, std::string& rest) {
    std::string s = trim(std::string(sv));
    if (s.empty()) return false;
    if (s[0] == '"' || s[0] == '\'') {
        char q = s[0];
        size_t close = s.find(q, 1);
        if (close != std::string::npos) {
            first = s.substr(1, close - 1);
            rest = (close + 1 < s.size()) ? trim(s.substr(close + 1)) : "";
            return !first.empty();
        }
    }
    size_t sp = 0;
    while (sp < s.size() && !std::isspace(static_cast<unsigned char>(s[sp]))) ++sp;
    first = s.substr(0, sp);
    rest = (sp < s.size()) ? trim(s.substr(sp)) : "";
    return !first.empty();
}

static bool token_looks_like_glob(std::string_view tok) {
    if (tok.empty()) return false;
    if (tok.front() == '"' || tok.front() == '\'') return false;
    if (tok.find('*') != std::string_view::npos || tok.find('?') != std::string_view::npos) {
        return true;
    }
    // Only treat bracket expressions as globs when paired with path/extension syntax (e.g.
    // "src/[a-z].ts"), not bare prompt tags like "[urgent]".
    size_t lb = tok.find('[');
    if (lb != std::string_view::npos && tok.find(']', lb + 1) != std::string_view::npos &&
        (tok.find('/') != std::string_view::npos || tok.find('.') != std::string_view::npos)) {
        return true;
    }
    return false;
}

}  // namespace

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

TuiApp::TuiApp(TuiContext ctx) : ctx_(ctx), theme_(Theme::load(ctx.overlay)) {
    if (BackgroundTracker* tr = tracker()) {
        tr->set_auto_turns_deferred(true);
    }
    if (ctx_.agent) {
        ctx_.agent->set_pause_callback([this](const RetryPause& pause) {
            if (pause.of_subagent) return;  // the task tray shows it
            UiEvent ev;
            ev.kind = UiEvent::Kind::Pause;
            ev.text = pause.reason;
            if (pause.ms > 0) ev.pause_until_ms = unix_now_ms() + pause.ms;
            push_ui_event(std::move(ev));
        });
    }
    if (ctx_.hooks) {
        ctx_.hooks->set_report_callback([this](const std::string& text) {
            UiEvent ev;
            ev.kind = UiEvent::Kind::Notice;
            ev.text = text;
            ev.is_error = true;
            push_ui_event(std::move(ev));
        });
    }
    if (ctx_.agent && ctx_.store) {
        prompt_folder_ = path_key(real_path(ctx_.agent->config().workspace_dir).path);
        composer_.keep_history_in({[this]() -> std::optional<std::vector<std::string>> {
                                       auto prompts = ctx_.store->load_prompts(prompt_folder_, 100);
                                       if (prompts.ok()) return std::move(*prompts.value);
                                       brief_hint_ = "The database is in use, so earlier prompts are missing. Try again";
                                       return std::nullopt;
                                   },
                                   [this](const std::string& text) {
                                       if (text == "/exit" || text == "/quit") return;  // Up is for what comes back
                                       unsaved_prompts_.push_back({ctx_.agent->session_id(), text});
                                       save_prompts(100);
                                   }});
    }
    if (ctx_.agent) {
        shell_name_ = resolve_shell_spec(ctx_.agent->config().shell).kind;
        composer_.set_shell_joins_lines(shell_name_ != "powershell" && shell_name_ != "pwsh" && shell_name_ != "cmd" &&
                                        shell_name_ != "nu");
    }
    if (ctx_.mcp) {  // until shutdown() in the destructor
        ctx_.mcp->set_update_handler([this](const std::string&) {
            UiEvent ev;
            ev.kind = UiEvent::Kind::McpUpdated;
            push_ui_event(std::move(ev));
        });
    }
    if (ctx_.overlay) {
        if (const auto cfg = ctx_.overlay->load_config(); cfg.ok()) notifications_ = cfg.value->notifications;
    }
    sync_from_session();
    check_key();
}

TuiApp::~TuiApp() {
    if (ctx_.hooks) ctx_.hooks->set_report_callback(nullptr);
    if (BackgroundTracker* tr = tracker()) {
        tr->set_ui_callback(nullptr);
        tr->set_auto_turns_deferred(false);
    }
    leaving_.store(true);
    cancel_requested_.store(true);
    prewarm_cancel_.store(true);
    mcp_auth_cancel_.store(true);
    plugin_cancel_.store(true);
    models_fetch_gen_.fetch_add(1);
    mcp_auth_gen_.fetch_add(1);
    // Unblock any pending dock/modal bridges before joining worker threads
    resolve_permission(UserApproval::Deny);
    resolve_elicitation("cancel");
    permission_questions_.close();
    forms_.close();
    if (ctx_.mcp) ctx_.mcp->shutdown();
    join_worker();
    if (ctx_.agent) ctx_.agent->set_pause_callback(nullptr);
    join_models_worker();
    join_mcp_auth_worker();
    if (plugin_worker_.joinable()) plugin_worker_.join();
    if (prewarm_worker_.joinable()) prewarm_worker_.join();
    save_prompts(kStoreWaitMs);
}

// The user is writing, so this doesn't wait long for a database that another program has locked. What is left then is
// saved with the next prompt, or at the end.
void TuiApp::save_prompts(int wait_ms) {
    for (; !unsaved_prompts_.empty(); unsaved_prompts_.pop_front()) {
        const UnsavedPrompt& next = unsaved_prompts_.front();
        if (!ctx_.store->add_prompt(next.session_id, prompt_folder_, next.text, wait_ms).ok()) return;
    }
}

// The row below a command that the user ran. It is open, because they want to read the output.
static TranscriptItem tui_command_row() {
    TranscriptItem row;
    row.kind = TranscriptItem::Kind::ToolCard;
    row.tool_name = "shell";
    row.typed = true;
    row.expanded = true;
    return row;
}

void TuiApp::sync_from_session() {
    items_.clear();
    row_view_.close();
    selected_row_ = {};
    expanded_group_starts_.clear();
    steps_.clear();
    steps_started_ms_ = 0;
    steps_finished_ms_ = 0;
    steps_activity_.clear();
    steps_reasoning_tail_.clear();
    if (!ctx_.agent) return;
    std::string cur_sid = ctx_.agent->session_id();
    if (!last_synced_session_id_.empty() && cur_sid != last_synced_session_id_) {
        pending_auto_turns_.clear();
        active_auto_turn_watcher_id_.clear();
        if (BackgroundTracker* tr = tracker()) {
            (void)tr->clear_auto_turn_watchers();
        }
    }
    last_synced_session_id_ = cur_sid;
    steps_ = ctx_.agent->steps();
    bool has_open_step = false;
    for (const auto& s : steps_) {
        if (s.status == StepStatus::Pending || s.status == StepStatus::InProgress) {
            has_open_step = true;
            break;
        }
    }
    if (!steps_.empty() && !has_open_step) {
        steps_.clear();
    } else if (!steps_.empty()) {
        steps_started_ms_ = unix_now_ms();
    }
    for (const auto& msg : ctx_.agent->transcript()) {
        if (msg.checkpoint) {
            add_notice(describe_compaction(*msg.checkpoint));
        } else if (msg.role == Role::User) {
            TranscriptItem it;
            it.kind = TranscriptItem::Kind::User;
            it.text = msg.text;
            for (size_t ii = 0; ii < msg.images.size(); ++ii) {
                const auto& img = msg.images[ii];
                std::string lbl = img.label.empty()
                                      ? ("Image #" + std::to_string(ii + 1))
                                      : img.label;
                if (img.byte_size > 0) lbl += " · " + format_image_size(img.byte_size);
                it.image_labels.push_back("[" + lbl + "]");
            }
            items_.push_back(std::move(it));
            if (auto output = users_command_output(msg)) {
                TranscriptItem row = tui_command_row();
                row.is_error = output->starts_with("Error: ") ||
                               (output->starts_with("exit_code: ") && !output->starts_with("exit_code: 0"));
                row.tool_output = std::move(*output);
                items_.push_back(std::move(row));
            }
        } else if (msg.role == Role::Assistant) {
            if (std::string text = reply_text(msg); !text.empty() || !msg.thinking.empty()) {
                TranscriptItem it;
                it.kind = TranscriptItem::Kind::Assistant;
                it.text = std::move(text);
                it.reasoning = msg.thinking;
                items_.push_back(std::move(it));
            }
            for (const auto& tc : msg.tool_calls) {
                if (tc.name == "update_steps") continue;  // the list of steps shows what it has done
                TranscriptItem it;
                it.kind = TranscriptItem::Kind::ToolCard;
                it.tool_id = tc.id;
                it.tool_name = tc.name;
                it.tool_args = tc.args_json;
                items_.push_back(std::move(it));
            }
        } else if (msg.role == Role::Tool) {
            for (const auto& tr : msg.tool_results) {
                if (tr.tool_name == "update_steps") continue;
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
    scroll_.to_end();
}

void TuiApp::add_notice(std::string text, bool is_error) {
    if (items_.empty()) {
        push_choice();
        push_key_help();
    }
    push_notice(std::move(text), is_error);
}

// What the welcome screen says about the provider that Proteus chose becomes a part of the conversation, before that
// screen goes away, or if nobody gets to see it.
void TuiApp::push_choice() {
    if (!items_.empty() || ctx_.choice.provider.empty()) return;
    const ProviderChoice choice = std::exchange(ctx_.choice, {});
    if (ctx_.agent && ctx_.agent->config().provider_label() == choice.provider) push_notice(choice_notice(choice), false);
}

void TuiApp::push_notice(std::string text, bool is_error) {
    TranscriptItem it;
    it.kind = TranscriptItem::Kind::Notice;
    it.text = std::move(text);
    it.is_error = is_error;
    items_.push_back(std::move(it));
}

void TuiApp::add_error(std::string text, std::string details) {
    add_notice(std::move(text), true);
    items_.back().expanded = all_expanded_ && !details.empty();
    items_.back().details = std::move(details);
}

// Shows what is wrong in config.json. What was wrong when the file was last read isn't shown again.
void TuiApp::show_mistakes(std::vector<std::string> mistakes) {
    for (const std::string& line : mistakes) {
        if (std::find(mistakes_.begin(), mistakes_.end(), line) == mistakes_.end()) add_notice(line, true);
    }
    mistakes_ = std::move(mistakes);
}

// config.json as it is now. The user may have changed it since Proteus started.
AppConfig TuiApp::read_config() {
    const auto loaded = ctx_.overlay ? ctx_.overlay->load_config() : Result<AppConfig>::Err("");
    AppConfig cfg = loaded.ok() ? *loaded.value : AppConfig{};
    show_mistakes(cfg.mistakes);
    return cfg;
}

// Finds out if the provider lacks a key. This reads files, so it isn't for every frame. A key that was missing may be in
// config.json by now. The welcome screen shows the steps to one itself. Without it, they become a part of the
// conversation.
void TuiApp::check_key() {
    key_help_ = {};
    if (!ctx_.agent || ctx_.agent->config().key_source.kind != KeySource::Kind::Missing) return;
    const AppConfig cfg = read_config();
    if (ctx_.overlay && ctx_.agent->find_missing_key(cfg)) {
        const std::string name = ctx_.agent->config().provider_label();
        add_notice(name + " is ready: " + key_note(name, provider_settings(cfg, name), ctx_.agent->config().key_source));
        return;
    }
    key_help_ = key_help(ctx_.agent->config(), ctx_.choice, cfg, ctx_.store, this_key_place(true));
    if (!items_.empty()) push_key_help();
}

void TuiApp::push_key_help() {
    const std::string steps = steps_text(key_help_);
    if (key_help_.missing.empty() || (!items_.empty() && items_.back().text == steps)) return;
    push_notice(key_help_.missing, true);
    push_notice(steps, false);
}

// Before a prompt is sent. If this is true, the prompt stays in the composer, and the hint below it says why.
bool TuiApp::lacks_key() {
    if (!key_help_.missing.empty()) check_key();  // somebody may have logged in from another terminal
    if (key_help_.missing.empty()) return false;
    unsent_text_ = composer_.text();
    unsent_hint_ = "Not sent, because there is no key yet  ·  The steps to one are above";
    return true;
}

void TuiApp::send_initial_prompt() {
    std::string prompt = std::exchange(initial_prompt_, {});
    if (key_help_.missing.empty()) {
        push_choice();
        start_turn_worker(std::move(prompt), composer_.take_images());
        return;
    }
    (void)composer_.put_back({as_prompt(std::move(prompt)), composer_.take_images()});
    if (ac_open_) update_autocomplete();  // what somebody has typed by now has moved
    transient_status_.clear();
    if (term_.active()) term_.set_program_status("idle");
    (void)lacks_key();
}

void TuiApp::add_user_item(std::string text, std::vector<std::string> image_labels,
                           std::string badge) {
    TranscriptItem it;
    it.kind = TranscriptItem::Kind::User;
    it.text = std::move(text);
    it.image_labels = std::move(image_labels);
    it.badge = std::move(badge);
    items_.push_back(std::move(it));
}

void TuiApp::attach_image(ImageAttachment img) {
    size_t seq = next_image_seq_++;
    if (img.label.empty()) {
        img.label = "Image #" + std::to_string(seq);
    } else if (!img.label.starts_with("Image #")) {
        img.label = "Image #" + std::to_string(seq) + " · " + img.label;
    }
    std::string note = "Attached [" + img.label + " · " + format_image_size(img.byte_size) + "]";
    composer_.attach(std::move(img));
    transient_status_ = std::move(note);
}

bool TuiApp::paste_from_clipboard() {
    auto clip = read_os_clipboard(5000);
    if (clip.kind == ClipboardKind::Image) {
        auto img = make_image_attachment_from_bytes(clip.data, clip.label);
        if (!img.ok()) {
            add_notice(img.error->message, true);
            return true;
        }
        attach_image(std::move(*img.value));
        return true;
    }
    if (clip.kind == ClipboardKind::Text) {
        auto img_paths = extract_image_paths_from_paste(clip.data);
        if (!img_paths.empty()) {
            for (const auto& p : img_paths) {
                auto img = load_image_attachment(p);
                if (img.ok()) attach_image(std::move(*img.value));
                else add_notice(img.error->message, true);
            }
            return true;
        }
        composer_.paste(clip.data);
        update_autocomplete();
        return true;
    }
    if (clip.kind == ClipboardKind::Empty) {
        transient_status_ = "Clipboard is empty";
        return true;
    }
    add_notice(clip.error.empty() ? "No image in clipboard." : clip.error, true);
    return true;
}

void TuiApp::add_assistant_item(std::string text, std::string reasoning) {
    TranscriptItem it;
    it.kind = TranscriptItem::Kind::Assistant;
    it.text = std::move(text);
    it.reasoning = std::move(reasoning);
    items_.push_back(std::move(it));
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
    it.only_read = res.only_read;
    it.in_background = res.in_background;
    it.running = false;
    it.expanded = !it.diff_preview.empty() || it.is_error;
    items_.push_back(std::move(it));
}

void TuiApp::notify_tool_start_for_test(const ToolCall& tc) {
    UiEvent ev;
    ev.kind = UiEvent::Kind::ToolStart;
    ev.tool_call = tc;
    push_ui_event(std::move(ev));
    drain_ui_events();
}

void TuiApp::notify_tool_output_for_test(const ToolCall& tc, const std::string& lines) {
    UiEvent ev;
    ev.kind = UiEvent::Kind::ToolOutput;
    ev.tool_call = tc;
    ev.text = lines;
    push_ui_event(std::move(ev));
    drain_ui_events();
}

void TuiApp::notify_tool_end_for_test(const ToolCall& tc, const ToolExecutionResult& res) {
    UiEvent ev;
    ev.kind = UiEvent::Kind::ToolEnd;
    ev.tool_call = tc;
    ev.tool_result = res;
    push_ui_event(std::move(ev));
    drain_ui_events();
}

// Draws what has changed on the screen.
void TuiApp::show_frame() {
    frame_.resize(last_cols_, last_rows_);
    render_frame(frame_, last_cols_, last_rows_);
    std::string diff = renderer_.render(frame_);
    std::string gfx;
    if (kitty_logo_enabled_) {
        if (kitty_want_logo_) {
            if (!kitty_logo_transmitted_) {
                gfx += kitty_encode_transmit_png(kKittyLogoImageId, kitty_logo_png_);
                kitty_logo_transmitted_ = true;
            }
            bool rect_changed = !kitty_logo_placed_ ||
                                kitty_placed_rect_.x != kitty_want_rect_.x ||
                                kitty_placed_rect_.y != kitty_want_rect_.y ||
                                kitty_placed_rect_.w != kitty_want_rect_.w ||
                                kitty_placed_rect_.h != kitty_want_rect_.h;
            if (rect_changed) {
                if (kitty_logo_placed_) {
                    gfx += kitty_encode_delete(kKittyLogoImageId, kKittyLogoPlacementId, false);
                }
                // Omit cols (0) so Kitty/Ghostty preserves exact 119:180 PNG aspect ratio at r=6.
                gfx += kitty_encode_place(kKittyLogoImageId, kKittyLogoPlacementId,
                                          kitty_want_rect_.x, kitty_want_rect_.y,
                                          0, kitty_want_rect_.h);
                kitty_logo_placed_ = true;
                kitty_placed_rect_ = kitty_want_rect_;
            }
        } else if (kitty_logo_placed_) {
            gfx += kitty_encode_delete(kKittyLogoImageId, kKittyLogoPlacementId, false);
            kitty_logo_placed_ = false;
            kitty_placed_rect_ = Rect{};
        }
    }
    if (!diff.empty() || !gfx.empty()) {
        if (!diff.empty() && !gfx.empty()) {
            constexpr std::string_view kSyncEnd = "\x1b[?2026l";
            if (diff.size() >= kSyncEnd.size() &&
                diff.compare(diff.size() - kSyncEnd.size(), kSyncEnd.size(), kSyncEnd) == 0) {
                diff.insert(diff.size() - kSyncEnd.size(), gfx);
                term_.write_all(diff);
            } else {
                term_.write_all(diff + gfx);
            }
        } else if (!diff.empty()) {
            term_.write_all(diff);
        } else {
            term_.write_all("\x1b[?2026h" + gfx + "\x1b[?2026l");
        }
    }
    last_render_ms_ = unix_now_ms();
    dirty_frame_ = false;
}

// Runs something that waits for hooks of the session. Nothing else happens on the screen until they are done, so after a
// moment, the status bar says what it is. Esc and Ctrl+C end the hooks of one event. Other keys count afterwards.
// Returns what to tell the user about that, or "".
std::string TuiApp::wait_for_hooks(const std::function<void(const AgentLoop::EndsHooks&)>& run) {
    constexpr int64_t kSoonMs = 300, kLookMs = 40;
    const auto ui = std::this_thread::get_id();
    std::optional<HookEvent> running;
    std::vector<std::string> ended;
    std::vector<InputEvent> later;
    int64_t start = 0, looked = 0;
    bool ends = false;
    run([&](HookEvent ev) {
        if (std::this_thread::get_id() != ui || !term_.active()) return false;
        const int64_t now = unix_now_ms();
        if (running != ev) {
            running = ev;
            start = looked = now;
            ends = false;
            hooks_status_.clear();
        }
        if (ends || now - looked < kLookMs) return ends;
        looked = now;
        std::vector<InputEvent> events;
        (void)term_.poll_events(0, events);
        for (InputEvent& event : events) {
            const bool ctrl_c = event.key == KeyCode::Char && (event.mods & kModCtrl) && event.text == "c";
            if (event.kind == InputEvent::Kind::Key && (event.key == KeyCode::Escape || ctrl_c)) ends = true;
            else later.push_back(std::move(event));
        }
        if (ends) ended.push_back(hook_event_name(ev));
        if (now - start > kSoonMs && hooks_status_.empty()) {
            hooks_status_ = "waiting for the " + std::string(hook_event_name(ev)) + " hooks · Esc ends them";
            show_frame();
        }
        return ends;
    });
    hooks_status_.clear();
    dirty_frame_ = true;
    term_.put_back(std::move(later));
    std::string stopped;
    for (const auto& name : ended) stopped += (stopped.empty() ? "The " : " and ") + name;
    return stopped.empty() ? "" : stopped + " hooks were stopped before they were done.";
}

int TuiApp::run() {
    const char* pleroma_agent = std::getenv("PLEROMA_AGENT");
    bool in_pleroma = (pleroma_agent && *pleroma_agent);
    auto st = term_.enter(in_pleroma ? "" : "proteus");
    if (!st.ok()) {
        std::fprintf(stderr, "TUI error: %s\n", st.error->message.c_str());
        return 1;
    }

    // Probe terminal capabilities (Kitty Graphics Protocol + OSC 11 light/dark bg, ~2ms via DA1).
    term_.probe_capabilities(80);
    {
        const auto& caps = term_.capabilities();
        notify_by_ = notify_by(terminal_names(), caps.follows_status);
        attention_.user_was_there(now_ms());
        if (caps.reports_focus) attention_.expect_focus_reports();
        kitty_cell_px_w_ = caps.cell_px_w;
        kitty_cell_px_h_ = caps.cell_px_h;
        kitty_logo_enabled_ = false;
        kitty_logo_transmitted_ = false;
        kitty_logo_placed_ = false;
        if (caps.kitty_graphics && ctx_.overlay) {
            bool use_dark_mark = caps.light_bg;
            if (theme_.bg.mode == ColorMode::True) {
                double lum = 0.2126 * static_cast<double>(theme_.bg.r) +
                             0.7152 * static_cast<double>(theme_.bg.g) +
                             0.0722 * static_cast<double>(theme_.bg.b);
                use_dark_mark = (lum > 140.0);
            }
            const char* asset = use_dark_mark ? "icons/mark-black.png" : "icons/mark-white.png";
            auto f = ctx_.overlay->read_overlay_file(asset);
            if (f.ok() && !f.value->content.empty()) {
                kitty_logo_png_ = std::move(f.value->content);
                kitty_logo_enabled_ = true;
            }
        }
    }

    // Wire interactive TUI modals for PermissionEngine and MCP Elicitation!
    if (BackgroundTracker* tr = tracker()) {
        tr->set_ui_callback([this](bool has_wakeup) {
            UiEvent ev;
            ev.kind = has_wakeup ? UiEvent::Kind::BgWakeup : UiEvent::Kind::BgUpdated;
            push_ui_event(std::move(ev));
        });
    }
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
    if (ctx_.mcp) {
        // Route any interactive OAuth URL into the TUI auth wait dock + OS browser (never stderr).
        ctx_.mcp->oauth().set_authorize_handler([this](const std::string& auth_url) {
            UiEvent ev;
            ev.kind = UiEvent::Kind::McpAuthUrl;
            ev.text = auth_url;
            push_ui_event(std::move(ev));
            launch_browser_url(auth_url);
        });
        // Connect configured MCP servers asynchronously in parallel so TUI renders immediately
        // (skipping codemode servers that already have cached schemas in /zip/mcp-schemas.json).
        ctx_.mcp->connect_all_async(
            [this](const std::string&) {
                UiEvent ev;
                ev.kind = UiEvent::Kind::McpUpdated;
                push_ui_event(std::move(ev));
            },
            /*allow_interactive_oauth=*/false,
            /*init_timeout_ms=*/12000,
            /*skip_cached_codemode=*/true);
    }

    // Pre-warm Copilot session token, /models limits cache, and keep-alive TLS socket in the background
    // so Turn 1 starts immediately without paying token-exchange or handshake latency.
    if (ctx_.agent && ctx_.http &&
        ctx_.agent->config().auth_kind == ProviderAuthKind::GitHubCopilot) {
        const AgentConfig acfg = ctx_.agent->config();
        ProviderConfig pcfg;
        pcfg.base_url = acfg.base_url;
        pcfg.api_key = acfg.api_key;
        pcfg.model = acfg.model;
        pcfg.enterprise_domain = acfg.enterprise_domain;
        pcfg.headers = acfg.extra_headers;
        pcfg.auth_mode = "copilot";
        prewarm_cancel_.store(false);
        prewarm_worker_ = std::thread([this, pcfg, insecure = acfg.insecure_skip_verify]() {
            auto cancel_fn = [this]() { return prewarm_cancel_.load(); };
            auto tok = resolve_copilot_token(*ctx_.http, ctx_.store, pcfg.api_key,
                                             pcfg.enterprise_domain, insecure, cancel_fn);
            if (!tok.ok() || prewarm_cancel_.load()) return;
            (void)fetch_provider_models(*ctx_.http, ctx_.store, "copilot", pcfg, insecure,
                                        cancel_fn);
        });
    }

    term_.query_size(last_cols_, last_rows_);
    renderer_.invalidate();
    running_ = true;
    dirty_frame_ = true;
    last_spinner_ms_ = unix_now_ms();
    last_render_ms_ = 0;

    if (!initial_prompt_.empty()) {
        term_.set_program_status("working");
        bool has_enabled_mcp = false;
        if (ctx_.mcp) {
            for (const auto& [name, cfg] : ctx_.mcp->configs()) {
                if (!cfg.disabled && !ctx_.mcp->is_cached_codemode(name)) {
                    has_enabled_mcp = true;
                    break;
                }
            }
        }
        if (has_enabled_mcp || modal_kind_ == ModalKind::SessionSwitcher) {
            initial_prompt_waiting_mcp_ = true;
            initial_prompt_wait_start_ms_ = unix_now_ms();
        } else {
            send_initial_prompt();
        }
    } else {
        term_.set_program_status("idle");
    }

    while (running_ && ending_signal() == 0) {
        bool had_ui = false;
        bool had_non_delta = false;
        {
            std::lock_guard<std::mutex> lk(ev_mu_);
            had_ui = !ev_queue_.empty();
            for (const auto& e : ev_queue_) {
                if (e.kind != UiEvent::Kind::TextDelta &&
                    e.kind != UiEvent::Kind::ReasoningDelta &&
                    e.kind != UiEvent::Kind::ToolOutput) {
                    had_non_delta = true;
                    break;
                }
            }
        }
        if (had_ui) {
            drain_ui_events();
            dirty_frame_ = true;
        }
        tell_about_question();

        if (!initial_prompt_.empty() && initial_prompt_waiting_mcp_ && !busy_.load() && modal_kind_ != ModalKind::SessionSwitcher) {
            bool any_connecting = false;
            bool stdio_connecting = false;
            if (ctx_.mcp) {
                auto snap = ctx_.mcp->status_snapshot();
                for (const auto& [name, cfg] : ctx_.mcp->configs()) {
                    if (cfg.disabled || ctx_.mcp->is_cached_codemode(name)) continue;
                    auto it = snap.find(name);
                    bool pending = (it == snap.end() ||
                                    it->second.state == McpServerState::Connecting ||
                                    it->second.state == McpServerState::Disconnected);
                    if (pending) {
                        any_connecting = true;
                        if (cfg.transport == McpTransportKind::Stdio) {
                            stdio_connecting = true;
                        }
                    }
                }
            }
            int64_t elapsed = unix_now_ms() - initial_prompt_wait_start_ms_;
            if (!any_connecting || (!stdio_connecting && elapsed >= 2500) || elapsed >= 3500) {
                initial_prompt_waiting_mcp_ = false;
                send_initial_prompt();
                dirty_frame_ = true;
            } else {
                transient_status_ = ctx_.mcp->waiting_text();
            }
        }

        int64_t now_ms = unix_now_ms();
        BackgroundTracker* tr_active = tracker();
        bool has_active_bg = tr_active && tr_active->active_count() > 0;
        bool animating = busy_.load() || mcp_auth_busy_.load() ||
                         initial_prompt_waiting_mcp_ || has_active_bg;
        if (animating && (now_ms - last_spinner_ms_) >= 80) {
            ++spinner_tick_;
            last_spinner_ms_ = now_ms;
            dirty_frame_ = true;
        }
        maybe_launch_bg_wakeup();
        if (drawn_waiting_for_pause_ && !waiting_for_typing_pause()) dirty_frame_ = true;
        if (leave_asked_ms_ > 0 && !asked_to_leave()) {
            leave_asked_ms_ = 0;  // the hint about the second Ctrl+C goes away
            dirty_frame_ = true;
        }

        // First fragment paints immediately; coalesce rapid streaming delta bursts up to 12 ms.
        int64_t since_render = now_ms - last_render_ms_;
        bool should_render = dirty_frame_ && (had_non_delta || since_render >= 12 || last_render_ms_ == 0);
        if (should_render) {
            show_frame();
        }

        std::vector<InputEvent> events;
        int wait_ms = dirty_frame_ ? std::max(1, static_cast<int>(12 - (unix_now_ms() - last_render_ms_)))
                                   : (animating || perm_dock_active_ ? 80 : 250);
        (void)term_.poll_events(wait_ms, events);
        for (const auto& ev : events) {
            if (ev.kind == InputEvent::Kind::Resize) {
                int cw = 0, ch = 0;
                term_.query_cell_pixels(cw, ch);
                if (cw > 0 && ch > 0) {
                    kitty_cell_px_w_ = cw;
                    kitty_cell_px_h_ = ch;
                }
                kitty_placed_rect_ = Rect{};  // re-place Kitty logo after resize
            }
            dirty_frame_ = true;
            if (!handle_event(ev)) {
                running_ = false;
                break;
            }
        }
    }
    if (ending_signal() != 0) (void)composer_.clear();  // the history keeps what was typed, as after Ctrl+C

    if (BackgroundTracker* tr = tracker()) {
        tr->set_ui_callback(nullptr);
    }
    leaving_.store(true);
    cancel_requested_.store(true);
    prewarm_cancel_.store(true);
    mcp_auth_cancel_.store(true);
    plugin_cancel_.store(true);
    models_fetch_gen_.fetch_add(1);
    mcp_auth_gen_.fetch_add(1);
    resolve_permission(UserApproval::Deny);
    resolve_elicitation("cancel");
    permission_questions_.close();
    forms_.close();
    if (ctx_.mcp) ctx_.mcp->shutdown();
    join_worker();
    join_models_worker();
    join_mcp_auth_worker();
    if (plugin_worker_.joinable()) plugin_worker_.join();
    if (prewarm_worker_.joinable()) prewarm_worker_.join();
    term_.leave();
    return ending_signal() != 0 ? 128 + ending_signal() : 0;
}

// ---------------------------------------------------------------------------
// Thread-safe Permission & Elicitation Modal Bridges
// ---------------------------------------------------------------------------

ApprovalResult TuiApp::request_permission_blocking(const PermissionRequest& req) {
    // A question that knows what it is for ends with that. Esc can be for something else.
    const auto is_over = [&] { return !running_ || (req.withdrawn ? req.withdrawn() : cancel_requested_.load()); };
    const auto answer = permission_questions_.ask(req, is_over, [this] {
        UiEvent ev;
        ev.kind = UiEvent::Kind::RequestPermission;
        push_ui_event(std::move(ev));
    });
    return answer.value_or(ApprovalResult{UserApproval::Deny, "cancelled"});
}

McpElicitationResponse TuiApp::request_elicitation_blocking(const McpElicitationRequest& req) {
    const auto is_over = [&] { return !running_ || (req.cancelled ? req.cancelled() : cancel_requested_.load()); };
    const auto answer = forms_.ask(req, is_over, [this] {
        UiEvent ev;
        ev.kind = UiEvent::Kind::RequestElicitation;
        push_ui_event(std::move(ev));
    });
    return answer.value_or(McpElicitationResponse{"cancel", "{}"});
}

static std::string tui_who_asks(const PermissionRequest& req) {
    if (req.tool_name.starts_with("mcp_sampling:")) return "The MCP server " + req.target;
    return req.from_script ? "The script" : "The subagent";
}

void TuiApp::show_open_permission_question() {
    const auto open = permission_questions_.open();
    if (open == shown_permission_) return;
    if (shown_permission_) note_unneeded_answer(tui_who_asks(shown_permission_->request), shown_permission_->stopped);
    shown_permission_ = open;
    if (!open) return close_permission_dock();
    open_permission_question(open->request);
    question_opens("permission");
}

void TuiApp::show_open_form() {
    auto open = forms_.open();
    // The approval dialog goes first. Somebody may be typing a reason into it.
    if (perm_dock_active_ && open != shown_form_) open = nullptr;
    if (open == shown_form_) return;
    if (shown_form_) note_unneeded_answer("The MCP server " + shown_form_->request.server_name, shown_form_->stopped);
    shown_form_ = open;
    if (!open) return resolve_elicitation("cancel");
    open_elicitation_preview(open->request);
    form_opened_ = opens_now();
    question_opens("question");
}

// Unless we are leaving or the user has stopped something, only the question of an MCP server, of a script or of a subagent
// in the background ends without an answer.
void TuiApp::note_unneeded_answer(const std::string& who, bool stopped) {
    if (running_ && !stopped && !cancel_requested_.load()) add_notice(who + " doesn't wait for your answer any more.");
}

void TuiApp::resolve_permission(UserApproval choice, std::string feedback) {
    if (const auto shown = std::exchange(shown_permission_, nullptr)) {
        if (!permission_questions_.answer(shown, {choice, std::move(feedback)})) note_unneeded_answer(tui_who_asks(shown->request), shown->stopped);
        last_typed_ms_ = 0;  // done, so the next question interrupts nobody
    }
    close_permission_dock();
}

void TuiApp::close_permission_dock() {
    perm_dock_active_ = false;
    perm_deny_typing_ = false;
    perm_deny_feedback_.clear();
    perm_opened_ = {};
    perm_full_view_ = false;
    question_closes();
    show_open_form();  // one may have waited for this
}

void TuiApp::resolve_elicitation(const std::string& action) {
    McpElicitationResponse resp;
    resp.action = action;
    resp.content_json = (action == "accept") ? serialize_elicitation_fields(elicit_fields_) : "{}";
    if (const auto shown = std::exchange(shown_form_, nullptr)) {
        if (!forms_.answer(shown, std::move(resp))) note_unneeded_answer("The MCP server " + shown->request.server_name, shown->stopped);
        last_typed_ms_ = 0;
    }
    if (modal_kind_ == ModalKind::Elicitation) modal_kind_ = ModalKind::None;
    question_closes();
}

void TuiApp::report_status(std::string_view state, std::string_view kind) {
    last_status_ = state;
    if (term_.active()) term_.set_program_status(state, kind);
}

void TuiApp::begin_work() {
    attention_.work_begins(now_ms());
    report_status("working");
}

void TuiApp::end_work(bool stopped, bool failed) {
    if (busy_.load()) return;
    const bool tell = attention_.work_ends(now_ms()) && !stopped;
    // Terminals that follow the status tell the user about "done". So it obeys the same rule as a notification.
    report_status(failed && !stopped ? "error" : tell ? "done" : "idle");
    if (tell) tell_user(failed ? "Proteus has stopped with an error" : "Proteus has finished");
}

void TuiApp::question_opens(std::string_view kind) {
    attention_.question_opens();
    report_status("blocked", kind);
}

void TuiApp::question_closes() {
    attention_.question_closes();
    report_status(busy_.load() ? "working" : "idle");
}

void TuiApp::tell_about_question() {
    if (attention_.question_is_due(now_ms())) tell_user("Proteus needs your answer");
}

void TuiApp::tell_user(std::string what) {
    if (!notifications_) return;
    const std::string folder = ctx_.agent ? basename_of(ctx_.agent->config().workspace_dir) : "";
    if (!folder.empty()) what += " · " + folder;
    if (term_.active()) term_.write_all(notification(notify_by_, what));
    last_notification_ = std::move(what);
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

void TuiApp::join_models_worker() {
    if (models_worker_.joinable()) {
        models_worker_.join();
    }
}

void TuiApp::launch_next_queued_turn() {
    if (!ctx_.agent) return;
    auto next = waiting_.take();
    if (!next) return;
    steer_requested_ = false;
    waiting_on_screen_ = false;
    start_turn_worker(std::move(next->text), std::move(next->images));
}

// Prompts that weren't sent go back into the input field, before a draft that is there, so that they
// aren't lost.
bool TuiApp::restore_queued_prompts() {
    bool any = false;
    while (auto prompt = waiting_.take_newest()) {
        if (composer_.put_back(std::move(*prompt))) brief_hint_ = "↑ brings your command back";
        any = true;
    }
    if (any) {
        waiting_on_screen_ = false;
        if (ac_open_) update_autocomplete();  // what they belong to has moved
    }
    return any;
}

// Messages that came during a compaction or a verification start a turn, unless the user has stopped that.
bool TuiApp::go_on_after_job() {
    const bool stopped = forget_stop();
    if (stopped && !steer_requested_) (void)restore_queued_prompts();
    else launch_next_queued_turn();
    steer_requested_ = false;
    return stopped;
}

// Esc was for the turn, compaction, command or check that has now ended, and for nothing that comes later.
bool TuiApp::forget_stop() {
    if (!cancel_requested_.exchange(false)) return false;
    // A server may notice only now that nobody waits for these any more.
    if (shown_permission_) shown_permission_->stopped = true;
    if (shown_form_) shown_form_->stopped = true;
    return true;
}

bool TuiApp::esc_was_for_waiting() {
    const int64_t elapsed = now_ms() - waiting_left_ms_;
    const bool late = waiting_on_screen_ || (waiting_left_ms_ > 0 && elapsed >= 0 && elapsed < kLateEscMs);
    waiting_on_screen_ = false;
    waiting_left_ms_ = 0;
    return late;
}

static std::vector<std::string> tui_image_labels(const std::vector<ImageAttachment>& images) {
    std::vector<std::string> labels;
    for (const auto& img : images) {
        std::string label = img.label.empty() ? "Image #" + std::to_string(labels.size() + 1) : img.label;
        if (img.byte_size > 0) label += " · " + format_image_size(img.byte_size);
        labels.push_back("[" + label + "]");
    }
    return labels;
}

void TuiApp::start_turn_worker(std::string prompt, std::vector<ImageAttachment> images,
                               std::string user_badge) {
    if (busy_.load() || !ctx_.agent) return;
    join_worker();
    cancel_requested_.store(false);
    busy_.store(true);
    transient_status_ = "Thinking…";
    steps_activity_.clear();
    steps_reasoning_tail_.clear();
    {
        bool has_open = false;
        for (const auto& s : steps_) {
            if (s.status == StepStatus::Pending || s.status == StepStatus::InProgress) {
                has_open = true;
                break;
            }
        }
        if (!steps_.empty() && !has_open) {
            steps_.clear();
            steps_started_ms_ = 0;
            steps_finished_ms_ = 0;
            steps_force_expanded_ = false;
            steps_hidden_ = false;
        } else if (!steps_.empty() && steps_started_ms_ == 0) {
            steps_started_ms_ = unix_now_ms();
            steps_finished_ms_ = 0;
        }
    }
    begin_work();

    add_user_item(prompt, tui_image_labels(images), std::move(user_badge));
    TranscriptItem asst;
    asst.kind = TranscriptItem::Kind::Assistant;
    asst.running = true;
    items_.push_back(std::move(asst));
    next_text_ = NextText::SameLine;

    worker_ = std::thread([this, p = std::move(prompt), imgs = std::move(images),
                           watcher = active_auto_turn_watcher_id_]() mutable {
        guard_this_thread();
        AgentCallbacks cbs;
        cbs.should_cancel = [this]() { return cancel_requested_.load(); };
        cbs.next_prompt = [this]() {
            auto prompt = waiting_.hand_over(cancel_requested_);
            if (prompt) {
                UiEvent ev;
                ev.kind = UiEvent::Kind::PromptHandedOver;
                ev.text = prompt->text;
                ev.image_labels = tui_image_labels(prompt->images);
                push_ui_event(std::move(ev));
            }
            return prompt;
        };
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
        cbs.on_raw_event = [this](const StreamEvent& raw) {
            if (raw.kind != StreamEventKind::ToolCallStart && raw.kind != StreamEventKind::Done) return;
            UiEvent ev;
            ev.kind = raw.kind == StreamEventKind::Done ? UiEvent::Kind::ReplyEnd : UiEvent::Kind::TextEnd;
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
        cbs.on_tool_output = [this](const ToolCall& tc, const std::string& lines) {
            UiEvent ev;
            ev.kind = UiEvent::Kind::ToolOutput;
            ev.tool_call = tc;
            ev.text = lines;
            push_ui_event(std::move(ev));
        };
        cbs.on_steps_updated = [this](const std::vector<PlanStep>& steps) {
            UiEvent ev;
            ev.kind = UiEvent::Kind::StepsUpdated;
            ev.steps = steps;
            push_ui_event(std::move(ev));
        };
        cbs.on_notice = [this](const std::string& text) {
            UiEvent ev;
            ev.kind = UiEvent::Kind::Notice;
            ev.text = text;
            ev.is_error = true;
            push_ui_event(std::move(ev));
        };
        cbs.on_info = [this](const std::string& text) {
            UiEvent ev;
            ev.kind = UiEvent::Kind::Notice;
            ev.text = text;
            push_ui_event(std::move(ev));
        };

        auto res = ctx_.agent->run_turn(p, cbs, std::move(imgs));
        // What the turn has changed itself isn't news. In a large project, this takes a while.
        if (BackgroundTracker* tr = tracker(); tr && !watcher.empty()) {
            (void)tr->rebaseline_file_watcher(watcher, [this] { return leaving_.load(); });
        }
        if (res.ok()) {
            if (std::string problem = turn_problem(res).message; !problem.empty()) cbs.on_notice(problem);
            UiEvent ev;
            ev.kind = UiEvent::Kind::TurnDone;
            ev.tokens_in = res.value->total_input_tokens;
            ev.tokens_out = res.value->total_output_tokens;
            ev.tokens_cache_read = res.value->total_cache_read_tokens;
            push_ui_event(std::move(ev));
        } else {
            UiEvent ev;
            ev.kind = UiEvent::Kind::TurnError;
            ev.text = res.error->message;
            ev.details = res.error->details;
            if (res.error->code == kErrRefused) {
                ev.text += " (Up: edit the prompt, /model: change the model, /new: start a new session)";
            } else if (res.error->code == kErrRefusedLater) {
                ev.text += " (/model: change the model, /new: start a new session)";
            }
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
    begin_work();

    worker_ = std::thread([this, f = std::move(focus)]() {
        guard_this_thread();
        const auto res = ctx_.agent->compact(f, [this]() { return cancel_requested_.load(); });
        UiEvent ev;
        ev.kind = UiEvent::Kind::CompactDone;
        ev.is_error = !res.ok();
        ev.text = res.ok() ? describe_compaction(*res.value) : res.error->message;
        if (!res.ok()) ev.details = res.error->details;
        if (res.ok()) {
            ev.tokens_in = res.value->input_tokens;
            ev.tokens_out = res.value->output_tokens;
            ev.tokens_cache_read = res.value->cache_read_tokens;
        }
        push_ui_event(std::move(ev));
    });
}

// Runs a command of the user. The model isn't asked, but it gets the output with the next prompt.
void TuiApp::start_command_worker(std::string command) {
    if (busy_.load() || !ctx_.agent) return;
    join_worker();
    cancel_requested_.store(false);
    busy_.store(true);
    transient_status_ = "Running your command…";
    begin_work();
    add_user_item("!" + command);
    items_.push_back(tui_command_row());
    items_.back().running = true;

    worker_ = std::thread([this, command = std::move(command)]() {
        guard_this_thread();
        UiEvent ev;
        ev.kind = UiEvent::Kind::CommandDone;
        ev.tool_result = ctx_.agent->run_users_command(
            command, [this]() { return cancel_requested_.load(); },
            [this](const std::string& lines) {
                UiEvent output;
                output.kind = UiEvent::Kind::ToolOutput;  // of the running row without an ID
                output.text = lines;
                push_ui_event(std::move(output));
            });
        push_ui_event(std::move(ev));
    });
}

void TuiApp::start_verify_worker(std::string script_override) {
    if (busy_.load() || !ctx_.agent) return;
    join_worker();
    script_override = trim(script_override);
    cancel_requested_.store(false);
    busy_.store(true);
    transient_status_ = "Running verification pipeline…";
    begin_work();

    worker_ = std::thread([this, script_override = std::move(script_override)]() {
        guard_this_thread();
        AgentCallbacks cbs;
        cbs.on_tool_start = [this](const ToolCall& tc) {
            UiEvent ev;
            ev.kind = UiEvent::Kind::ToolStart;
            ev.tool_call = tc;
            push_ui_event(std::move(ev));
        };
        cbs.on_tool_end = [this](const ToolCall& tc, const ToolExecutionResult& tr) {
            UiEvent ev;
            ev.kind = UiEvent::Kind::ToolEnd;
            ev.tool_call = tc;
            ev.tool_result = tr;
            push_ui_event(std::move(ev));
        };
        cbs.should_cancel = [this]() { return cancel_requested_.load(); };

        auto mod_files = ctx_.agent->last_modified_files();
        if (mod_files.empty()) {
            mod_files = ctx_.agent->git_modified_files();
        }
        VerifyVerdict v =
            ctx_.agent->run_verify_pipeline(mod_files, "", 1, 1, cbs, script_override);

        UiEvent ev;
        ev.kind = UiEvent::Kind::VerifyDone;
        if (!v.ran) {
            ev.is_error = false;
            const bool withheld =
                ctx_.overlay && ctx_.overlay->project_source() == ProjectSource::Withheld;
            const std::string own = user_file("");
            ev.text = std::string("No verify.ts / verify.js found (checked ") + (withheld ? "" : "./.proteus/, ") + (own.empty() ? "" : own + ", ") +
                      "/zip/)." + (withheld ? " This project's .proteus folder isn't trusted." : "");
        } else if (v.cancelled) {
            ev.is_error = false;
            ev.text = "Verification cancelled.";
        } else if (v.passed) {
            ev.is_error = false;
            ev.text = v.script_error ? ("Verification passed with fail-open warning (" + v.source_path + ").")
                                     : ("Verification passed (" + v.source_path + ").");
        } else {
            ev.is_error = true;
            ev.text = "Verification failed (" + v.source_path + ")" +
                      (v.summary.empty() ? "." : (": " + v.summary));
        }
        push_ui_event(std::move(ev));
    });
}

void TuiApp::join_mcp_auth_worker() {
    if (mcp_auth_worker_.joinable()) mcp_auth_worker_.join();
}

void TuiApp::start_mcp_auth_worker(std::string server_name) {
    if (!ctx_.mcp) return;
    if (mcp_auth_busy_.load()) {
        if (mcp_auth_cancel_.load()) {
            join_mcp_auth_worker();
        } else {
            add_notice("An MCP authentication is already in progress.", true);
            return;
        }
    }
    auto it = ctx_.mcp->configs().find(server_name);
    if (it == ctx_.mcp->configs().end()) {
        add_notice("Unknown MCP server: " + server_name + " (run /mcp to list servers)", true);
        return;
    }
    if (it->second.transport != McpTransportKind::StreamableHttp) {
        add_notice("MCP server '" + server_name + "' uses stdio (no OAuth needed).");
        return;
    }

    join_mcp_auth_worker();
    McpServerConfig cfg = it->second;
    uint64_t gen = mcp_auth_gen_.fetch_add(1) + 1;
    mcp_auth_cancel_.store(false);
    mcp_auth_target_ = server_name;
    mcp_picker_server_ = server_name;
    mcp_auth_url_.clear();
    mcp_auth_status_ = "Discovering OAuth endpoints…";
    picker_kind_ = PickerKind::McpAuthWait;
    picker_title_ = "MCP · " + server_name;
    picker_query_.clear();
    ac_open_ = false;
    mcp_auth_busy_.store(true);
    if (term_.active()) term_.set_program_status("blocked", "auth");

    mcp_auth_worker_ = std::thread([this, gen, srv = std::move(server_name), cfg = std::move(cfg)]() {
        OAuthConfig ocfg = cfg.oauth;
        if (ocfg.extra_headers.empty() && !cfg.headers.empty()) {
            ocfg.extra_headers = cfg.headers;
        }
        ocfg.should_cancel = [this] { return mcp_auth_cancel_.load(); };
        auto auth_res = ctx_.mcp->oauth().authenticate(cfg.oauth_server(), "", ocfg);
        bool cancelled = mcp_auth_cancel_.load();

        UiEvent ev;
        ev.kind = UiEvent::Kind::McpAuthDone;
        ev.fetch_gen = gen;
        if (cancelled) {
            ev.is_error = false;
            ev.text.clear();
        } else if (!auth_res.ok()) {
            ev.is_error = true;
            ev.text = "MCP OAuth failed for '" + srv + "': " + auth_res.error->message;
        } else {
            auto cst = ctx_.mcp->connect_server(srv, false, 15000);
            if (cst.ok()) {
                auto st = ctx_.mcp->server_status(srv);
                ev.text = "Authenticated and connected '" + srv + "' (" +
                          std::to_string(st.tool_count) + " tools ready).";
            } else {
                ev.is_error = true;
                ev.text = "Authenticated '" + srv + "', but connect failed: " + cst.error->message;
            }
        }
        mcp_auth_busy_.store(false);
        push_ui_event(std::move(ev));
        UiEvent upd;
        upd.kind = UiEvent::Kind::McpUpdated;
        push_ui_event(std::move(upd));
    });
}

void TuiApp::start_mcp_reconnect_worker(std::string server_name) {
    if (!ctx_.mcp) return;
    if (ctx_.mcp->configs().find(server_name) == ctx_.mcp->configs().end()) {
        add_notice("Unknown MCP server: " + server_name, true);
        return;
    }
    if (mcp_auth_busy_.load()) {
        add_notice("An MCP auth/connect operation is already in progress.", true);
        return;
    }
    join_mcp_auth_worker();
    mcp_auth_target_ = server_name;
    mcp_auth_busy_.store(true);
    add_notice("Connecting MCP server '" + server_name + "'…");

    mcp_auth_worker_ = std::thread([this, s = std::move(server_name)]() {
        auto st = ctx_.mcp->connect_server(s, false, 15000);
        UiEvent ev;
        ev.kind = UiEvent::Kind::Notice;
        if (st.ok()) {
            auto ms = ctx_.mcp->server_status(s);
            ev.text = "Connected '" + s + "' (" + std::to_string(ms.tool_count) + " tools).";
        } else {
            ev.is_error = true;
            ev.text = s + ": " + st.error->message;
        }
        mcp_auth_busy_.store(false);
        push_ui_event(std::move(ev));
        UiEvent upd;
        upd.kind = UiEvent::Kind::McpUpdated;
        push_ui_event(std::move(upd));
    });
}

// A plugin can take its time, so its command runs next to everything else.
void TuiApp::start_plugin_command(std::string name, std::string arg) {
    if (plugin_busy_.exchange(true)) {
        add_notice("/" + plugin_command_ + " is still running. Esc ends it.", true);
        return;
    }
    if (plugin_worker_.joinable()) plugin_worker_.join();
    plugin_cancel_.store(false);
    plugin_command_ = name;
    plugin_worker_ = std::thread([this, name = std::move(name), arg = std::move(arg)]() {
        const auto res = ctx_.hooks->invoke_plugin_command(name, arg, [this] { return plugin_cancel_.load(); });
        UiEvent ev;
        ev.kind = UiEvent::Kind::Notice;
        if (res.ok()) {
            ev.text = res.value->empty() ? "Executed /" + name : *res.value;
        } else if (plugin_cancel_.load()) {
            ev.text = "Cancelled /" + name;
        } else {
            ev.is_error = true;
            ev.text = "Plugin command /" + name + " error: " + res.error->message;
        }
        plugin_busy_.store(false);
        push_ui_event(std::move(ev));
    });
}

std::string TuiApp::pause_text() const {
    if (pause_until_ms_ == 0) return "";
    const int64_t left_ms = pause_until_ms_ - unix_now_ms();
    return left_ms > 0 ? "Trying again in " + duration_text(left_ms) : "Trying again…";
}

void TuiApp::drain_ui_events() {
    std::deque<UiEvent> batch;
    {
        std::lock_guard<std::mutex> lk(ev_mu_);
        batch.swap(ev_queue_);
    }

    auto ensure_streaming_assistant = [&]() -> TranscriptItem& {
        if (!items_.empty() && items_.back().kind == TranscriptItem::Kind::Assistant && items_.back().running) {
            TranscriptItem& last = items_.back();
            if (next_text_ != NextText::Item || (last.text.empty() && last.reasoning.empty())) return last;
            last.running = false;
        }
        TranscriptItem it;
        it.kind = TranscriptItem::Kind::Assistant;
        it.running = true;
        items_.push_back(std::move(it));
        return items_.back();
    };
    // A reply that hasn't begun yet stays behind what is added.
    auto before_next_reply = [&](const std::function<void()>& add) {
        std::optional<TranscriptItem> next;
        if (!items_.empty() && items_.back().kind == TranscriptItem::Kind::Assistant && items_.back().running &&
            items_.back().text.empty() && items_.back().reasoning.empty()) {
            next = std::move(items_.back());
            items_.pop_back();
        }
        add();
        if (next) items_.push_back(std::move(*next));
    };

    for (auto& ev : batch) {
        switch (ev.kind) {
            case UiEvent::Kind::TextDelta: {
                auto& a = ensure_streaming_assistant();
                if (next_text_ != NextText::Paragraph) a.text += ev.text;
                if (next_text_ != NextText::Paragraph || add_paragraph(a.text, ev.text)) next_text_ = NextText::SameLine;
                transient_status_ = "Streaming…";
                break;
            }
            case UiEvent::Kind::TextEnd:
                if (next_text_ == NextText::SameLine) next_text_ = NextText::Paragraph;
                break;
            case UiEvent::Kind::ReplyEnd:
                next_text_ = NextText::Item;
                break;
            case UiEvent::Kind::ReasoningDelta: {
                auto& a = ensure_streaming_assistant();
                next_text_ = a.text.empty() ? NextText::SameLine : NextText::Paragraph;
                a.reasoning += ev.text;
                transient_status_ = "Reasoning…";
                steps_reasoning_tail_ += ev.text;
                if (steps_reasoning_tail_.size() > 600) {
                    steps_reasoning_tail_ = std::string(utf8_suffix(steps_reasoning_tail_, 600));
                }
                // Extract the latest non-empty paragraph/line for the live step tracker header.
                std::string latest;
                size_t end_p = steps_reasoning_tail_.size();
                while (end_p > 0 && (steps_reasoning_tail_[end_p - 1] == '\n' ||
                                     steps_reasoning_tail_[end_p - 1] == '\r' ||
                                     steps_reasoning_tail_[end_p - 1] == ' ')) {
                    --end_p;
                }
                if (end_p > 0) {
                    size_t nl = steps_reasoning_tail_.rfind('\n', end_p - 1);
                    size_t start_p = (nl == std::string::npos) ? 0 : (nl + 1);
                    latest = collapse_ws_one_line(
                        std::string_view(steps_reasoning_tail_).substr(start_p, end_p - start_p));
                }
                if (!latest.empty()) {
                    steps_activity_ = std::move(latest);
                }
                break;
            }
            case UiEvent::Kind::ToolStart: {
                if (ev.tool_call.name == "update_steps") {
                    break;
                }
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
                if (steps_activity_.empty()) {
                    steps_activity_ = "Running " + ev.tool_call.name + " " +
                                      summarize_tool_args(ev.tool_call.name, ev.tool_call.args_json);
                }
                break;
            }
            case UiEvent::Kind::ToolOutput: {
                const auto card = std::find_if(items_.rbegin(), items_.rend(), [&](const TranscriptItem& it) {
                    return it.kind == TranscriptItem::Kind::ToolCard && it.running &&
                           it.tool_id == ev.tool_call.id && it.tool_args == ev.tool_call.args_json;
                });
                if (card != items_.rend()) {
                    card->live_output = std::move(ev.text);
                    card->cached_width = -1;  // draw it anew
                }
                break;
            }
            case UiEvent::Kind::ToolEnd: {
                if (ev.tool_call.name == "update_steps") {
                    if (ev.tool_result.is_error) {
                        add_notice("update_steps error: " + ev.tool_result.output, true);
                    }
                    break;
                }
                // Match exact tool_id first (preferring a still-running card if IDs collide);
                // only fall back to the oldest running card when tool_id is empty/unmatched.
                // Never OR `tool_id == id || running` in a single reverse pass, or parallel
                // batches steal the tail cards and leave the first floor(N/2) cards spinning.
                TranscriptItem* target = nullptr;
                if (!ev.tool_call.id.empty()) {
                    for (auto rit = items_.rbegin(); rit != items_.rend(); ++rit) {
                        if (rit->kind == TranscriptItem::Kind::ToolCard &&
                            rit->tool_id == ev.tool_call.id) {
                            if (rit->running) {
                                target = &(*rit);
                                break;
                            }
                            if (!target) target = &(*rit);
                        }
                    }
                }
                if (!target) {
                    for (auto& it : items_) {
                        if (it.kind == TranscriptItem::Kind::ToolCard && it.running &&
                            it.tool_name == ev.tool_call.name) {
                            target = &it;
                            break;
                        }
                    }
                }
                if (!target) {
                    for (auto& it : items_) {
                        if (it.kind == TranscriptItem::Kind::ToolCard && it.running) {
                            target = &it;
                            break;
                        }
                    }
                }
                if (target) {
                    target->running = false;
                    target->tool_output = ev.tool_result.output;
                    target->diff_preview = ev.tool_result.diff_preview;
                    target->decision_label = ev.tool_result.decision_label;
                    target->is_error = ev.tool_result.is_error;
                    target->only_read = ev.tool_result.only_read;
                    target->in_background = ev.tool_result.in_background;
                    if (!target->diff_preview.empty() || target->is_error) {
                        target->expanded = true;
                    }
                }
                transient_status_ = "Thinking…";
                break;
            }
            case UiEvent::Kind::UsageDelta:
                total_tokens_in_ += ev.tokens_in;
                total_tokens_out_ += ev.tokens_out;
                total_tokens_cache_read_ += ev.tokens_cache_read;
                break;
            case UiEvent::Kind::TurnDone: {
                for (auto& it : items_) it.running = false;
                total_tokens_in_ += ev.tokens_in;
                total_tokens_out_ += ev.tokens_out;
                total_tokens_cache_read_ += ev.tokens_cache_read;
                busy_.store(false);
                transient_status_.clear();
                const bool stopped = forget_stop();
                if (stopped && !steer_requested_) (void)restore_queued_prompts();
                steer_requested_ = false;
                if (!steps_.empty()) {
                    bool all_done = true;
                    for (const auto& s : steps_) {
                        if (s.status != StepStatus::Done && s.status != StepStatus::Skipped) {
                            all_done = false;
                            break;
                        }
                    }
                    if (all_done) {
                        steps_.clear();
                        steps_started_ms_ = 0;
                        steps_finished_ms_ = 0;
                        steps_activity_.clear();
                        steps_reasoning_tail_.clear();
                        steps_force_expanded_ = false;
                        steps_hidden_ = false;
                    } else if (steps_finished_ms_ == 0) {
                        steps_finished_ms_ = unix_now_ms();
                    }
                }
                active_auto_turn_watcher_id_.clear();
                if (!waiting_.empty()) {
                    launch_next_queued_turn();
                } else {
                    if (ctx_.agent && ctx_.agent->dry_run() &&
                        ctx_.agent->dry_run_overlay().has_changes()) {
                        open_dry_run_dock();
                    }
                    maybe_launch_bg_wakeup();
                }
                end_work(stopped);
                break;
            }
            case UiEvent::Kind::TurnError: {
                for (auto& it : items_) it.running = false;
                busy_.store(false);
                transient_status_.clear();
                active_auto_turn_watcher_id_.clear();
                const bool stopped = forget_stop();
                if (steer_requested_ && !waiting_.empty()) {
                    steer_requested_ = false;
                    add_notice("Interrupted for your message.");
                    launch_next_queued_turn();
                } else {
                    steer_requested_ = false;
                    if (ev.text == "Cancelled by user") {
                        add_notice("Turn cancelled.");
                    } else {
                        add_error("Error: " + ev.text, std::move(ev.details));
                    }
                    (void)restore_queued_prompts();
                }
                end_work(stopped, /*failed=*/true);
                break;
            }
            case UiEvent::Kind::CompactDone: {
                // The older messages stay on the screen: only the model gets the summary instead.
                total_tokens_in_ += ev.tokens_in;
                total_tokens_out_ += ev.tokens_out;
                total_tokens_cache_read_ += ev.tokens_cache_read;
                busy_.store(false);
                transient_status_.clear();
                const bool cancelled = ev.text == "Cancelled by user";
                const bool failed = ev.is_error && !cancelled;
                if (failed) add_error(ev.text, std::move(ev.details));
                else add_notice(cancelled ? "Compaction cancelled. The conversation stays as it was." : ev.text);
                end_work(go_on_after_job(), failed);
                break;
            }
            case UiEvent::Kind::VerifyDone:
                busy_.store(false);
                transient_status_.clear();
                add_notice(ev.text, ev.is_error);
                end_work(go_on_after_job(), ev.is_error);
                break;
            case UiEvent::Kind::CommandDone:
                busy_.store(false);
                transient_status_.clear();
                for (auto& it : items_) {
                    if (!it.typed || !it.running) continue;
                    it.running = false;
                    it.tool_output = std::move(ev.tool_result.output);
                    it.decision_label = std::move(ev.tool_result.decision_label);
                    it.is_error = ev.tool_result.is_error;
                    it.in_background = ev.tool_result.in_background;
                }
                if (std::string notice = ctx_.agent->take_unsaved_notice(); !notice.empty()) add_notice(std::move(notice), true);
                end_work(go_on_after_job());
                break;
            case UiEvent::Kind::RequestPermission:
                show_open_permission_question();
                break;
            case UiEvent::Kind::RequestElicitation:
                show_open_form();
                break;
            case UiEvent::Kind::ModelsLoaded: {
                if (picker_kind_ == PickerKind::Model &&
                    ev.fetch_gen == models_fetch_gen_.load()) {
                    if (!ev.text.empty()) {
                        picker_loading_note_ = "The list didn't load, for the reason above";
                        add_error(ev.text, std::move(ev.details));
                    } else {
                        picker_loading_note_.clear();
                        std::string cur_model = ctx_.agent ? ctx_.agent->config().model : "";
                        std::vector<PickerOption> opts;
                        bool saw_cur = false;
                        for (const auto& m : ev.models) {
                            bool active = (m == cur_model);
                            if (active) saw_cur = true;
                            opts.push_back(PickerOption{m, m, active ? "current" : "", active, ""});
                        }
                        if (!cur_model.empty() && !saw_cur) {
                            opts.insert(opts.begin(),
                                        PickerOption{cur_model, cur_model, "current", true, ""});
                        }
                        if (!opts.empty()) {
                            picker_options_ = std::move(opts);
                            picker_selected_ = 0;  // with something typed, that is the best match
                            for (size_t i = 0; picker_query_.empty() && i < picker_options_.size(); ++i) {
                                if (picker_options_[i].active) {
                                    picker_selected_ = static_cast<int>(i);
                                    break;
                                }
                            }
                        }
                    }
                }
                break;
            }
            case UiEvent::Kind::McpUpdated: {
                if (picker_kind_ == PickerKind::Mcp) {
                    refresh_mcp_picker_options();
                } else if (picker_kind_ == PickerKind::McpAction && !mcp_picker_server_.empty()) {
                    open_mcp_action_picker(mcp_picker_server_);
                }
                break;
            }
            case UiEvent::Kind::McpAuthUrl: {
                mcp_auth_url_ = std::move(ev.text);
                mcp_auth_status_ = "Waiting for browser authorization…";
                if (picker_kind_ != PickerKind::McpAuthWait) {
                    add_notice("Opening browser for MCP OAuth:\n  " + mcp_auth_url_);
                }
                break;
            }
            case UiEvent::Kind::McpAuthDone: {
                bool active_wait = (picker_kind_ == PickerKind::McpAuthWait) &&
                                   (ev.fetch_gen == mcp_auth_gen_.load());
                if (!ev.text.empty()) {
                    add_notice(ev.text, ev.is_error);
                }
                if (active_wait) {
                    if (term_.active()) term_.set_program_status(busy_.load() ? "working" : "idle");
                    std::string srv = mcp_picker_server_;
                    if (ev.is_error) {
                        open_mcp_action_picker(srv);
                        std::string short_err = ev.text;
                        if (short_err.size() > 64) short_err = std::string(utf8_prefix(short_err, 61)) + "…";
                        picker_loading_note_ = short_err + "  ·  Esc back";
                    } else {
                        open_mcp_picker(mcp_picker_auth_only_);
                        for (size_t i = 0; i < picker_options_.size(); ++i) {
                            if (picker_options_[i].id == srv) {
                                picker_selected_ = static_cast<int>(i);
                                break;
                            }
                        }
                    }
                }
                break;
            }
            case UiEvent::Kind::BgUpdated: {
                break;
            }
            case UiEvent::Kind::BgWakeup: {
                maybe_launch_bg_wakeup();
                break;
            }
            case UiEvent::Kind::StepsUpdated: {
                bool prev_had_open = false;
                for (const auto& s : steps_) {
                    if (s.status == StepStatus::Pending || s.status == StepStatus::InProgress) {
                        prev_had_open = true;
                        break;
                    }
                }
                steps_ = std::move(ev.steps);
                if (steps_.empty()) {
                    steps_started_ms_ = 0;
                    steps_finished_ms_ = 0;
                    steps_activity_.clear();
                    steps_force_expanded_ = false;
                    steps_hidden_ = false;
                } else {
                    steps_hidden_ = false;
                    int64_t now = unix_now_ms();
                    bool all_term = true;
                    for (const auto& s : steps_) {
                        if (s.status == StepStatus::Pending || s.status == StepStatus::InProgress) {
                            all_term = false;
                            break;
                        }
                    }
                    if (!all_term && (!prev_had_open || steps_started_ms_ == 0)) {
                        steps_started_ms_ = now;
                        steps_finished_ms_ = 0;
                        steps_force_expanded_ = false;
                    } else if (steps_started_ms_ == 0) {
                        steps_started_ms_ = now;
                    }
                    if (all_term) {
                        if (steps_finished_ms_ == 0) steps_finished_ms_ = now;
                    } else {
                        steps_finished_ms_ = 0;
                    }
                }
                break;
            }
            case UiEvent::Kind::Notice:
                before_next_reply([&] { add_notice(std::move(ev.text), ev.is_error); });
                break;
            case UiEvent::Kind::PromptHandedOver:
                // It stands where the model reads it. Someone who has scrolled up goes on reading there.
                before_next_reply([&] {
                    if (!items_.empty()) items_.back().running = false;
                    TranscriptItem it;
                    it.kind = TranscriptItem::Kind::User;
                    it.text = std::move(ev.text);
                    it.image_labels = std::move(ev.image_labels);
                    items_.push_back(std::move(it));
                });
                break;
            case UiEvent::Kind::Pause: {
                // The pause shows itself in the place of "Thinking…".
                auto is_empty_reply = [](const TranscriptItem& it) {
                    return it.kind == TranscriptItem::Kind::Assistant && it.running && it.text.empty() &&
                           it.reasoning.empty();
                };
                if (ev.pause_until_ms > 0 && (items_.empty() || !is_empty_reply(items_.back()))) {
                    TranscriptItem it;
                    it.kind = TranscriptItem::Kind::Assistant;
                    it.running = true;
                    items_.push_back(std::move(it));
                    pause_has_item_ = true;
                } else if (ev.pause_until_ms == 0 && pause_has_item_) {
                    const auto it = std::find_if(items_.rbegin(), items_.rend(), is_empty_reply);
                    if (it != items_.rend()) items_.erase(std::next(it).base());
                    pause_has_item_ = false;
                }
                if (!items_.empty()) items_.back().cached_width = -1;  // draw it again, also in the same spinner frame
                pause_until_ms_ = ev.pause_until_ms;
                pause_reason_ = std::move(ev.text);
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
    std::vector<SessionRecord> sessions;
    if (ctx_.store && ctx_.store->is_open()) {
        if (auto res = ctx_.store->sessions_to_resume(); res.ok()) sessions = std::move(*res.value);
    }
    const std::string folder = ctx_.agent ? ctx_.agent->config().workspace_dir : "";
    session_list_.show(folder_first(std::move(sessions), folder), folder, ctx_.agent ? ctx_.agent->session_id() : "");
    session_flags_ = {};
    modal_kind_ = ModalKind::SessionSwitcher;
    ac_open_ = false;
}

void TuiApp::choose_session(ModelFlags flags) {
    open_session_switcher();
    session_flags_ = std::move(flags);
}

std::string TuiApp::save_choice(const ModelChoice& picked) {
    ctx_.agent->save_settings();
    SessionModel& next = ctx_.new_sessions;
    if (!picked.provider.empty() && (picked.model.empty() || picked.provider != next.provider)) {
        const std::string effort = next.settings.effort;
        next = {picked.provider, provider_settings(read_config(), picked.provider)};
        next.settings.effort = effort;
    }
    if (!picked.model.empty()) next.settings.model = picked.model;
    if (!picked.effort.empty()) next.settings.effort = picked.effort;
    const bool kept = ctx_.remembers_choices && ctx_.store && ctx_.overlay && remember_choice(*ctx_.store, *ctx_.overlay, picked);
    return kept ? ", also for new sessions" : "";
}

std::string TuiApp::model_in_use() const {
    const AgentConfig& now = ctx_.agent->config();
    return now.provider_label() + "/" + now.model + (now.reasoning_effort.empty() ? "" : " (effort: " + now.reasoning_effort + ")");
}

void TuiApp::resume_session(const std::string& id) {
    if (!ctx_.agent || !ctx_.store || id == ctx_.agent->session_id()) return;
    const auto loaded = ctx_.overlay ? ctx_.overlay->load_config() : Result<AppConfig>::Err("");
    AppConfig cfg = loaded.ok() ? *loaded.value : AppConfig{};
    if (ctx_.overlay) (void)choose_defaults(cfg, *ctx_.overlay, session_flags_, *ctx_.store, true);  // sessions of 0.8.0 have no effort
    auto opened = Result<std::string>::Err("");
    const std::string stopped = wait_for_hooks([&](const AgentLoop::EndsHooks& ends) { opened = open_session(*ctx_.agent, *ctx_.store, cfg, {.id = id, .ends_hooks = ends}, session_flags_); });
    if (!opened.ok()) {
        add_notice("Can't open the session: " + opened.error->message, true);
        return;
    }
    total_tokens_in_ = 0;
    total_tokens_out_ = 0;
    total_tokens_cache_read_ = 0;
    sync_from_session();
    ctx_.choice = {};  // that was for the other session
    key_help_ = {};
    add_notice("Resumed session " + id + " with " + model_in_use());
    if (!opened.value->empty()) add_notice(*opened.value, true);
    if (!stopped.empty()) add_notice(stopped, true);
    show_mistakes(cfg.mistakes);
    check_key();
}

void TuiApp::open_permission_preview(const PermissionRequest& req) {
    active_perm_req_ = req;
    perm_selected_ = 0;
    perm_deny_typing_ = false;
    perm_deny_feedback_.clear();
    perm_opened_ = {};
    perm_full_view_ = false;
    perm_scroll_ = 0;
    perm_dock_active_ = true;
    picker_kind_ = PickerKind::None;
    ac_open_ = false;
}

void TuiApp::open_permission_question(const PermissionRequest& req) {
    if (modal_kind_ == ModalKind::Help) modal_kind_ = ModalKind::None;  // it would cover the question
    open_permission_preview(req);
    perm_opened_ = opens_now();
}

int64_t TuiApp::now_ms() const { return clock_ ? clock_() : unix_now_ms(); }

TuiApp::Opened TuiApp::opens_now() const {
    const int64_t now = now_ms();
    return {now, last_typed_ms_ > 0 && now - last_typed_ms_ < kTypingRecentMs};
}

bool TuiApp::waiting_for_typing_pause() const {
    const bool form = modal_kind_ == ModalKind::Elicitation;
    if (!form && !perm_dock_active_) return false;
    const Opened& opened = form ? form_opened_ : perm_opened_;
    if (opened.at_ms == 0) return false;
    const int64_t now = now_ms();
    // A key this soon after it has appeared was meant for something else.
    if (now - opened.at_ms < kOpenGraceMs) return true;
    return opened.while_typing && now - last_typed_ms_ < kTypingPauseMs;
}

bool TuiApp::type_into_draft(const InputEvent& ev) {
    if (ev.kind == InputEvent::Kind::Key) {
        // These answer or leave the dialog or form, or open something over it.
        if (ev.key == KeyCode::Escape || ev.key == KeyCode::Tab || ev.key == KeyCode::BackTab) return true;
        if (ev.key == KeyCode::Up || ev.key == KeyCode::Down) return true;
        // Sending a message is fine while a turn runs: it waits in the queue. Commands aren't.
        if (ev.key == KeyCode::Enter && !composer_.is_new_line(ev) &&
            (!busy_.load() ||
             read_slash_text(composer_.text(), command_names()).kind != SlashText::Kind::Prompt)) {
            return true;
        }
    }
    ac_open_ = false;
    bool go_on = handle_composer_event(ev);
    ac_open_ = false;
    last_typed_ms_ = now_ms();
    perm_opened_.while_typing = form_opened_.while_typing = true;
    return go_on;
}

void TuiApp::open_elicitation_preview(const McpElicitationRequest& req) {
    active_elicit_req_ = req;
    elicit_fields_ = parse_elicitation_schema(req.requested_schema_json);
    elicit_focus_ = 0;
    form_view_ = {};
    form_opened_ = {};
    modal_kind_ = ModalKind::Elicitation;
    ac_open_ = false;
}

void TuiApp::open_history_picker() {
    picker_kind_ = PickerKind::History;
    picker_title_ = "Earlier Prompts";
    picker_query_.clear();
    picker_loading_note_ = "↑/↓ choose  ·  Enter put it in the composer  ·  Esc back";
    ac_open_ = false;
    search_history();
    history_rows_ = static_cast<int>(picker_options_.size());
}

void TuiApp::search_history() {
    found_prompts_ = composer_.find_earlier(picker_query_);
    picker_options_.assign(found_prompts_.size(), PickerOption{});
    picker_selected_ = 0;
}

void TuiApp::open_model_picker() {
    picker_kind_ = PickerKind::Model;
    picker_title_ = "Select Model";
    picker_query_.clear();
    picker_selected_ = 0;
    picker_options_.clear();
    picker_loading_note_.clear();
    ac_open_ = false;

    std::string cur_model = ctx_.agent ? ctx_.agent->config().model : "";
    if (!cur_model.empty()) {
        picker_options_.push_back(PickerOption{cur_model, cur_model, "current", true, ""});
    }

    if (ctx_.http && ctx_.agent && ctx_.overlay) {
        picker_loading_note_ = "Fetching models…";
        join_models_worker();
        uint64_t gen = models_fetch_gen_.fetch_add(1) + 1;
        auto acfg = ctx_.agent->config();
        std::string pname = acfg.provider_label();
        ProviderConfig pcfg = provider_settings(read_config(), pname);
        if (!acfg.base_url.empty()) pcfg.base_url = acfg.base_url;
        if (!acfg.api_mode.empty()) pcfg.api_mode = acfg.api_mode;
        if (!acfg.api_key.empty()) pcfg.api_key = acfg.api_key;
        pcfg.api_key_from = acfg.key_source.from;
        if (!acfg.aws_profile.empty()) pcfg.aws_profile = acfg.aws_profile;
        if (!acfg.aws_region.empty()) pcfg.aws_region = acfg.aws_region;
        if (!acfg.enterprise_domain.empty()) pcfg.enterprise_domain = acfg.enterprise_domain;
        for (const auto& [k, v] : acfg.extra_headers) pcfg.headers[k] = v;

        models_worker_ = std::thread([this, gen, pname, pcfg, insecure = acfg.insecure_skip_verify]() {
            auto res = fetch_provider_models(*ctx_.http, ctx_.store, pname, pcfg, insecure,
                                             [this] { return leaving_.load(); });
            UiEvent ev;
            ev.kind = UiEvent::Kind::ModelsLoaded;
            ev.fetch_gen = gen;
            if (res.ok()) {
                ev.models = std::move(*res.value);
            } else {
                ev.text = res.error->message;
                ev.details = res.error->details;
            }
            push_ui_event(std::move(ev));
        });
    }
}

void TuiApp::open_provider_picker() {
    picker_kind_ = PickerKind::Provider;
    picker_title_ = "Select Provider";
    picker_query_.clear();
    picker_loading_note_.clear();
    picker_options_.clear();
    picker_selected_ = 0;
    ac_open_ = false;

    std::string cur_prov = ctx_.agent ? ctx_.agent->config().provider_label() : "";
    if (ctx_.overlay) {
        const AppConfig cfg = read_config();
        for (const auto& [name, p] : cfg.providers) {
            bool active = name == cur_prov;
            if (active) picker_selected_ = static_cast<int>(picker_options_.size());
            const ProviderConfig settings = provider_settings(cfg, name);
            KeySource key = find_key_source(name, settings, ctx_.store);
            if (active) {
                // The key of this session can be from the command line. If it has none, Enter takes a new one.
                const AgentConfig& now = ctx_.agent->config();
                if (now.key_source.kind != KeySource::Kind::Missing || now.base_url != settings.base_url) key = now.key_source;
            }
            picker_options_.push_back(PickerOption{
                name, name, p.model.empty() ? p.base_url : p.model, active, "", 0, key_note(name, settings, key)});
        }
    }
}

void TuiApp::open_effort_picker() {
    picker_kind_ = PickerKind::Effort;
    picker_title_ = "Reasoning Effort";
    picker_query_.clear();
    picker_loading_note_.clear();
    picker_options_.clear();
    picker_selected_ = 0;
    ac_open_ = false;

    std::string cur = ctx_.agent ? ctx_.agent->config().reasoning_effort : "";
    const ModelFacts model = ctx_.agent ? ctx_.agent->model() : ModelFacts{};
    std::string default_desc = "The model's default";
    if (model.default_effort) default_desc += std::string(" (") + effort_name(*model.default_effort) + ")";
    struct Choice { const char* id; std::string desc; };
    const Choice choices[] = {
        {"default", default_desc},
        {"off",     model.known && !model.accepts(Effort::Off) ? "As little as possible; this model can't turn it off"
                                                               : "Disable extended thinking / reasoning"},
        {"low",     "Light reasoning (fast, minimal tokens)"},
        {"medium",  "Balanced reasoning depth"},
        {"high",    "Deep reasoning for complex edits & debugging"},
        {"xhigh",   "Deeper reasoning for long, hard tasks"},
        {"max",     "Maximum reasoning budget"},
    };
    for (const auto& c : choices) {
        bool active = (cur.empty() && std::string(c.id) == "default") || (cur == c.id);
        const auto level = parse_effort(c.id);
        if (!active && level && *level != Effort::Off && model.known && !model.accepts(*level)) continue;
        if (active) picker_selected_ = static_cast<int>(picker_options_.size());
        picker_options_.push_back(PickerOption{c.id, c.id, c.desc, active, ""});
    }
}

void TuiApp::open_mode_picker() {
    picker_kind_ = PickerKind::Mode;
    picker_title_ = "Approval Mode";
    picker_query_.clear();
    picker_loading_note_.clear();
    picker_options_.clear();
    picker_selected_ = 0;
    ac_open_ = false;

    ApprovalMode cur = ctx_.permissions ? ctx_.permissions->mode() : ApprovalMode::Auto;
    struct Choice { ApprovalMode mode; const char* id; const char* desc; };
    const Choice choices[] = {
        {ApprovalMode::Auto, "auto", "Auto-allow workspace reads, safe read-only shell & scripts; ask on edits/mutations"},
        {ApprovalMode::Ask,  "ask",  "Prompt before every shell command, file write/edit, and MCP call"},
        {ApprovalMode::Yolo, "yolo", "Auto-approve all Ask rules (explicit Deny rules & Deny hooks still block)"},
    };
    for (const auto& c : choices) {
        bool active = (cur == c.mode);
        if (active) picker_selected_ = static_cast<int>(picker_options_.size());
        picker_options_.push_back(PickerOption{c.id, c.id, c.desc, active, ""});
    }
}

std::string TuiApp::user_file(const std::string& name) const {
    if (!ctx_.overlay || ctx_.overlay->raw_user_root().empty()) return "";
    return printable_path(join_path(ctx_.overlay->raw_user_root(), name));
}

void TuiApp::refresh_mcp_picker_options() {
    std::string prev_id;
    if (!picker_options_.empty() && picker_selected_ >= 0 &&
        picker_selected_ < static_cast<int>(picker_options_.size())) {
        prev_id = picker_options_[static_cast<size_t>(picker_selected_)].id;
    }
    picker_options_.clear();
    if (!ctx_.mcp || ctx_.mcp->configs().empty()) {
        picker_title_ = "MCP Servers (none configured)";
        picker_loading_note_ = "Esc close";
        picker_selected_ = 0;
        return;
    }

    auto snaps = ctx_.mcp->status_snapshot();
    size_t total = ctx_.mcp->configs().size();
    size_t connected = 0;
    size_t pending_auth = 0;
    for (const auto& [srv, cfg] : ctx_.mcp->configs()) {
        if (auto it = snaps.find(srv); it != snaps.end()) {
            if (it->second.state == McpServerState::Connected) ++connected;
            else if (it->second.state == McpServerState::AuthRequired) ++pending_auth;
        }
    }

    if (mcp_picker_auth_only_) {
        picker_title_ = "MCP Auth (" + std::to_string(pending_auth) + " pending)";
    } else {
        picker_title_ = "MCP Servers (" + std::to_string(connected) + "/" +
                        std::to_string(total) + " connected)";
    }

    auto append_servers = [&](bool filter_auth_only) {
        for (const auto& [srv, cfg] : ctx_.mcp->configs()) {
            McpServerStatus ms;
            if (auto it = snaps.find(srv); it != snaps.end()) ms = it->second;
            if (filter_auth_only) {
                if (cfg.transport != McpTransportKind::StreamableHttp) continue;
                if (ms.state == McpServerState::Connected) continue;
            }
            PickerOption opt;
            opt.id = srv;
            opt.label = srv;
            switch (ms.state) {
                case McpServerState::Connected:
                    opt.active = true;
                    opt.icon = "● ";
                    opt.icon_tone = 1;
                    opt.detail = std::to_string(ms.tool_count) + " tools · connected";
                    break;
                case McpServerState::Connecting:
                    opt.icon = "◐ ";
                    opt.icon_tone = 2;
                    opt.detail = "connecting…";
                    break;
                case McpServerState::AuthRequired:
                    opt.icon = "◌ ";
                    opt.icon_tone = 2;
                    opt.detail = "auth required · Enter to sign in";
                    break;
                case McpServerState::Error: {
                    opt.icon = "✕ ";
                    opt.icon_tone = 3;
                    opt.detail = "error · " + (ms.error.empty() ? "connection error" : ms.error);
                    break;
                }
                case McpServerState::Disabled:
                    opt.icon = "○ ";
                    opt.icon_tone = 0;
                    opt.detail = "disabled";
                    break;
                case McpServerState::Disconnected:
                    opt.icon = "○ ";
                    opt.icon_tone = 0;
                    opt.detail = "disconnected";
                    break;
            }
            picker_options_.push_back(std::move(opt));
        }
    };

    append_servers(mcp_picker_auth_only_);
    if (picker_options_.empty() && mcp_picker_auth_only_) {
        append_servers(false);
    }

    if (!mcp_picker_auth_only_) {
        PickerOption rec;
        rec.id = "__reconnect_all__";
        rec.label = "Reconnect all";
        rec.detail = "Retry all configured MCP servers in background";
        rec.icon = "↻ ";
        rec.icon_tone = 0;
        picker_options_.push_back(std::move(rec));
    }

    if (mcp_auth_busy_.load() && !mcp_auth_target_.empty()) {
        picker_loading_note_ = "Authorizing '" + mcp_auth_target_ + "' in browser…  ·  Esc close";
    } else {
        picker_loading_note_ = "↑/↓ select  ·  Enter auth / actions  ·  Esc close";
    }

    picker_selected_ = 0;
    if (!prev_id.empty()) {
        for (size_t i = 0; i < picker_options_.size(); ++i) {
            if (picker_options_[i].id == prev_id) {
                picker_selected_ = static_cast<int>(i);
                break;
            }
        }
    }
}

void TuiApp::open_mcp_picker(bool auth_only) {
    if (!ctx_.mcp) {
        add_notice("MCP disabled for this session.");
        return;
    }
    picker_kind_ = PickerKind::Mcp;
    mcp_picker_auth_only_ = auth_only;
    picker_query_.clear();
    picker_selected_ = 0;
    ac_open_ = false;
    refresh_mcp_picker_options();
}

void TuiApp::sign_out_of_mcp_server(const std::string& name) {
    const auto server = ctx_.mcp->configs().find(name);
    if (server == ctx_.mcp->configs().end()) {
        add_notice("Unknown MCP server: " + name, true);
        return;
    }
    const auto removed = ctx_.mcp->oauth().forget_login(server->second.oauth_server());
    if (!removed.ok()) {
        add_notice("Couldn't sign out of MCP server '" + name + "': " + removed.error->message, true);
    } else if (*removed.value == 0) {
        add_notice("There is no stored login for MCP server '" + name + "'.");
    } else {
        ctx_.mcp->disconnect_server(name, McpServerState::AuthRequired);
        add_notice("Signed out of MCP server '" + name + "'.");
    }
}

void TuiApp::open_permissions_picker() {
    std::vector<SavedRule> rules;
    if (ctx_.permissions) rules = ctx_.permissions->saved_rules();
    if (rules.empty()) {
        picker_kind_ = PickerKind::None;
        add_notice("No saved approvals. Answering a question with \"always\" saves one.");
        return;
    }
    picker_kind_ = PickerKind::Permissions;
    picker_title_ = "Saved Approvals";
    picker_query_.clear();
    picker_loading_note_.clear();
    picker_selected_ = 0;
    picker_options_.clear();
    ac_open_ = false;
    for (const SavedRule& r : rules) {
        const char* where = r.state == SavedRule::State::Project   ? "this project"
                            : r.state == SavedRule::State::Session ? "this session"
                                                                   : "old, no longer applies";
        PickerOption opt{r.id, sanitize_terminal_preview(r.text), r.tool + " · " + where, false, "", 0};
        if (r.state == SavedRule::State::Old) {
            opt.icon = "○ ";
        } else {
            opt.icon = "● ";
            opt.icon_tone = 1;
        }
        picker_options_.push_back(std::move(opt));
    }
}

void TuiApp::open_permission_action_picker(const std::string& rule_id) {
    std::string text;
    bool old = false;
    int old_count = 0;
    for (const PickerOption& o : picker_options_) {
        if (o.id == rule_id) text = o.label;
    }
    if (ctx_.permissions) {
        for (const SavedRule& r : ctx_.permissions->saved_rules()) {
            if (r.state != SavedRule::State::Old) continue;
            ++old_count;
            old = old || r.id == rule_id;
        }
    }
    picker_kind_ = PickerKind::PermissionAction;
    permission_picker_id_ = rule_id;
    picker_title_ = text;
    picker_query_.clear();
    picker_selected_ = 0;
    picker_options_.clear();
    picker_options_.push_back(PickerOption{
        "remove", "Remove", old ? "It no longer applies" : "Proteus will ask again", false, "✕ ", 3});
    if (old && old_count > 1) {
        picker_options_.push_back(PickerOption{
            "remove-old", "Remove all " + std::to_string(old_count) + " old ones", "None of them applies",
            false, "✕ ", 3});
    }
    picker_options_.push_back(PickerOption{"back", "Back", "", false, "", 0});
}

void TuiApp::open_mcp_action_picker(const std::string& server_name) {
    if (!ctx_.mcp) return;
    auto it = ctx_.mcp->configs().find(server_name);
    if (it == ctx_.mcp->configs().end()) {
        open_mcp_picker(mcp_picker_auth_only_);
        return;
    }
    const auto& cfg = it->second;
    McpServerStatus ms = ctx_.mcp->server_status(server_name);
    bool is_http = (cfg.transport == McpTransportKind::StreamableHttp);
    bool has_tok = is_http && ctx_.mcp->oauth().find_login(cfg.oauth_server()).has_value();

    // If it is open already, it only shows what is new.
    const bool is_open = picker_kind_ == PickerKind::McpAction && mcp_picker_server_ == server_name;
    const size_t at = static_cast<size_t>(std::max(picker_selected_, 0));
    const std::string selected = is_open && at < picker_options_.size() ? picker_options_[at].id : "";

    picker_kind_ = PickerKind::McpAction;
    mcp_picker_server_ = server_name;
    picker_title_ = "MCP · " + server_name;
    picker_query_.clear();
    picker_selected_ = 0;
    picker_options_.clear();
    ac_open_ = false;

    if (is_http) {
        bool needs_auth = (ms.state == McpServerState::AuthRequired) ||
                          (ms.state != McpServerState::Connected && !has_tok);
        if (needs_auth) {
            picker_options_.push_back(PickerOption{
                "auth", "Sign in (OAuth)", "Open browser to authorize " + server_name, false, "→ ", 2});
            picker_options_.push_back(PickerOption{
                "reconnect", "Reconnect", "Retry connection", false, "↻ ", 0});
            if (has_tok) {
                picker_options_.push_back(PickerOption{
                    "logout", "Sign out", "Clear cached OAuth token", false, "✕ ", 3});
            }
        } else {
            picker_options_.push_back(PickerOption{
                "reconnect", "Reconnect & refresh tools", "Reload tools from " + server_name, false, "↻ ", 1});
            picker_options_.push_back(PickerOption{
                "auth", "Re-authenticate (OAuth)", "Start a fresh OAuth sign-in in browser", false, "→ ", 2});
            picker_options_.push_back(PickerOption{
                "logout", "Sign out", "Clear stored OAuth token and disconnect", false, "✕ ", 3});
        }
    } else {
        picker_options_.push_back(PickerOption{
            "reconnect", "Reconnect & refresh tools", "Restart stdio server (" + cfg.command + ")", false, "↻ ", 1});
    }
    if (ms.state == McpServerState::Error) {
        picker_options_.push_back(PickerOption{"output", "Show error", ms.error, false, "✕ ", 3});
    } else if (!ctx_.mcp->server_output(server_name).empty()) {
        picker_options_.push_back(PickerOption{
            "output", "Show messages", "What the server has printed", false, "≡ ", 0});
    }
    picker_options_.push_back(PickerOption{
        "back", "Back to MCP servers", "Return to server list", false, "← ", 0});
    for (size_t i = 0; i < picker_options_.size(); ++i) {
        if (picker_options_[i].id == selected) picker_selected_ = static_cast<int>(i);
    }

    std::string state_lbl = (ms.state == McpServerState::Connected)
                                ? (std::to_string(ms.tool_count) + " tools connected")
                            : (ms.state == McpServerState::AuthRequired) ? "auth required"
                            : (ms.state == McpServerState::Connecting)   ? "connecting…"
                            : (ms.state == McpServerState::Error)        ? "error"
                                                                         : "disconnected";
    picker_loading_note_ = state_lbl + "  ·  Enter run  ·  Esc back";
}

void TuiApp::close_modal() {
    if (perm_dock_active_) {
        resolve_permission(UserApproval::Deny);
    } else if (picker_kind_ == PickerKind::McpAuthWait) {
        std::string srv = mcp_picker_server_;
        mcp_auth_cancel_.store(true);
        mcp_auth_gen_.fetch_add(1);
        open_mcp_picker(mcp_picker_auth_only_);
        for (size_t i = 0; i < picker_options_.size(); ++i) {
            if (picker_options_[i].id == srv) {
                picker_selected_ = static_cast<int>(i);
                break;
            }
        }
    } else if (picker_kind_ != PickerKind::None) {
        picker_kind_ = PickerKind::None;
        models_fetch_gen_.fetch_add(1);
    } else if (modal_kind_ == ModalKind::Elicitation) {
        resolve_elicitation("cancel");
    } else {
        modal_kind_ = ModalKind::None;
    }
}

std::vector<PaletteEntry> TuiApp::collect_palette_entries() const {
    std::vector<PaletteEntry> out = {
        {"/model",    "built-in", "Switch active LLM model (fetches provider /models)"},
        {"/provider", "built-in", "Switch the provider, and see which ones have a key"},
        {"/effort",   "built-in", "Set reasoning effort (default, off, minimal, low, medium, high, xhigh, max)"},
        {"/mode",     "built-in", "Switch approval mode (auto, ask, yolo)"},
        {"/permissions", "built-in", "List and remove saved approvals"},
        {"/paste",    "built-in", "Paste image from OS clipboard (Ctrl+V / Alt+V)"},
        {"/image",    "built-in", "Attach an image file (/image <path> or /image clear)"},
        {"/compact",  "built-in", "Summarize older messages to make room (Esc cancels)"},
        {"/copy",     "built-in", "Copy the last answer (/copy 2 copies its second code block)"},
        {"/verify",   "built-in", "Run verify.ts verification pipeline on demand"},
        {"/dry-run",  "built-in", "Preview edits without modifying disk (/dry-run [on|off|diff|apply|discard|save <path>])"},
        {"/sessions", "built-in", "Go on with a saved session"},
        {"/new",      "built-in", "Start a new session"},
        {"/sidebar",  "built-in", "Toggle right context sidebar (Ctrl+B)"},
        {"/tasks",    "built-in", "Inspect background agents, shells & watchers (Ctrl+T, alias /bg)"},
        {"/on-fail",  "built-in", "Auto-run prompt on task failure (/on-fail <bg_id> <prompt>)"},
        {"/on-change","built-in", "Auto-run prompt on file change (/on-change <path> [glob] <prompt>)"},
        {"/every",    "built-in", "Auto-run prompt on interval (/every <interval> <prompt>)"},
        {"/triggers", "built-in", "List or control auto-turn triggers (/triggers [pause|resume|clear])"},
        {"/steps",    "built-in", "Toggle or clear the above-the-prompt live step checklist (Ctrl+G)"},
        {"/expand",   "built-in", "Expand/collapse all tool, reasoning & error rows (Ctrl+O)"},
        {"/skills",   "built-in", "List discovered skills across /zip/, user, project"},
        {"/promoted", "built-in", "List promoted Code Mode micro-tools (session/project/user/zip)"},
        {"/hooks",    "built-in", "List active JS/TS plugins and shell hooks"},
        {"/mcp",      "built-in", "Manage MCP servers (/mcp, /mcp auth <name>, /mcp reconnect)"},
        {"/clear",    "built-in", "Clear visible transcript view"},
        {"/help",     "built-in", "List all commands and keys"},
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

// The names decide by the same rule as for the suggestions in the composer. The "/" can be left out here.
std::vector<PaletteEntry> TuiApp::palette_matches() const {
    const std::string typed = (palette_query_.starts_with('/') ? "" : "/") + palette_query_;
    std::vector<PaletteEntry> matches;
    for (auto& entry : collect_palette_entries()) {
        if (fuzzy_contains(entry.command + " " + entry.description, palette_query_)) matches.push_back(std::move(entry));
    }
    std::stable_sort(matches.begin(), matches.end(), [&](const PaletteEntry& a, const PaletteEntry& b) {
        return suggestion_rank(a.command, typed) < suggestion_rank(b.command, typed);
    });
    return matches;
}

// Every word that Enter takes for a command.
std::vector<std::string> TuiApp::command_names() const {
    std::vector<std::string> names;
    for (auto& entry : collect_palette_entries()) names.push_back(std::move(entry.command));
    names.insert(names.end(), {"/quit", "/img", "/bg"});  // other names of /exit, /image and /tasks
    return names;
}

void TuiApp::execute_slash_command(const std::string& raw_cmd) {
    std::string cmd = trim(raw_cmd);
    if (cmd.empty()) return;
    size_t sp = cmd.find_first_of(" \t\n");
    std::string name = (sp == std::string::npos) ? cmd : cmd.substr(0, sp);
    std::string arg = (sp == std::string::npos) ? "" : trim(cmd.substr(sp + 1));

    if (name == "/exit" || name == "/quit") {
        running_ = false;
        return;
    }
    if (name == "/help") {
        help_view_.show(collect_palette_entries());
        modal_kind_ = ModalKind::Help;
        return;
    }
    if (name == "/model") {
        if (busy_.load()) {
            add_notice("Wait for active turn to finish before switching model.", true);
            return;
        }
        if (arg.empty()) {
            open_model_picker();
            return;
        }
        if (ctx_.agent) {
            ctx_.agent->set_model(arg);
            const std::string kept = save_choice({.provider = ctx_.agent->config().provider_label(), .model = arg});
            add_notice("Switched model to " + ctx_.agent->config().provider_label() + "/" +
                       ctx_.agent->config().model + kept);
        }
        return;
    }
    if (name == "/provider") {
        if (busy_.load()) {
            add_notice("Wait for active turn to finish before switching provider.", true);
            return;
        }
        if (arg.empty()) {
            open_provider_picker();
            return;
        }
        if (ctx_.agent && ctx_.overlay) {
            const AppConfig cfg = read_config();
            const auto found = find_provider(cfg, arg);
            if (!found.ok()) {
                add_notice(found.error->message, true);
                return;
            }
            ctx_.agent->set_provider(*found.value, provider_settings(cfg, *found.value));
            const std::string kept = save_choice({.provider = *found.value});
            ctx_.choice = {};  // now the user has named one
            key_help_ = {};
            add_notice("Switched provider to " + ctx_.agent->config().provider_label() + "/" +
                       ctx_.agent->config().model + kept);
            check_key();
        }
        return;
    }
    if (name == "/copy") {
        const auto copied = text_to_copy(items_, arg);
        if (!copied.ok()) {
            add_notice(copied.error->message, true);
        } else if (copy_to_clipboard(copied.value->text)) {
            add_notice("Copied " + copied.value->name + ".");
        } else {
            if (term_.active()) term_.write_all(terminal_copy_request(copied.value->text));
            add_notice("Asked the terminal to copy " + copied.value->name + ". Some terminals don't do that.");
        }
        return;
    }
    if (name == "/effort") {
        if (busy_.load()) {
            add_notice("Wait for active turn to finish before changing the effort.", true);
            return;
        }
        if (arg.empty()) {
            open_effort_picker();
            return;
        }
        std::string lo = to_lower_copy(arg);
        if (lo != "default" && lo != "none" && !parse_effort(lo)) {
            add_notice("Invalid effort '" + arg + "' (use: default, off, minimal, low, medium, high, xhigh, max)", true);
            return;
        }
        if (ctx_.agent) {
            ctx_.agent->set_reasoning_effort(lo);
            std::string eff = ctx_.agent->config().reasoning_effort;
            std::string note = "Reasoning effort set to " + (eff.empty() ? std::string("default") : eff);
            note += save_choice({.effort = eff.empty() ? "default" : eff});
            const auto sent = effort_to_send(ctx_.agent->model(), eff);
            if (!eff.empty() && !sent) note += " (no such level is known for this model, so none is sent)";
            else if (sent && eff != effort_name(*sent)) note += " (this model gets " + std::string(effort_name(*sent)) + ")";
            add_notice(note);
        }
        return;
    }
    if (name == "/mode") {
        if (arg.empty()) {
            open_mode_picker();
            return;
        }
        auto parsed = parse_approval_mode(arg);
        if (!parsed.ok()) {
            add_notice(parsed.error->message, true);
            return;
        }
        if (ctx_.permissions) {
            auto mst = ctx_.permissions->try_set_mode(*parsed.value);
            if (!mst.ok()) {
                add_notice(mst.error->message, true);
            } else {
                add_notice("Approval mode set to " + std::string(approval_mode_name(*parsed.value)));
            }
        }
        return;
    }
    if (name == "/permissions") {
        if (!ctx_.permissions) return;
        if (arg.empty()) {
            open_permissions_picker();
            return;
        }
        auto res = ctx_.permissions->permissions_command(arg);
        add_notice(res.ok() ? *res.value : res.error->message, !res.ok());
        return;
    }
    if (name == "/paste") {
        (void)paste_from_clipboard();
        return;
    }
    if (name == "/image" || name == "/img") {
        if (arg.empty()) {
            add_notice("Usage: /image <path>  (or /image clear, or press Ctrl+V / Alt+V / drag-and-drop)");
            return;
        }
        if (arg == "clear") {
            size_t n = composer_.take_images().size();
            add_notice("Cleared " + std::to_string(n) + " pending image attachment(s).");
            return;
        }
        auto img = load_image_attachment(arg);
        if (!img.ok()) {
            add_notice(img.error->message, true);
            return;
        }
        attach_image(std::move(*img.value));
        return;
    }
    if (name == "/dry-run") {
        if (!ctx_.agent) {
            add_notice("Agent unavailable.", true);
            return;
        }
        std::string raw_arg = trim(arg);
        size_t sp = raw_arg.find_first_of(" \t");
        std::string sub = to_lower(sp == std::string::npos ? raw_arg : raw_arg.substr(0, sp));
        std::string rest = (sp == std::string::npos) ? "" : trim(raw_arg.substr(sp + 1));
        if (sub.empty()) {
            bool next = !ctx_.agent->dry_run();
            ctx_.agent->set_dry_run(next);
            if (!next && ctx_.agent->dry_run_overlay().has_changes()) {
                add_notice("Dry-run disabled. " +
                           std::to_string(ctx_.agent->dry_run_overlay().staged_file_count()) +
                           " staged file(s) remain — use /dry-run apply, /dry-run save <path>, /dry-run discard, or /dry-run diff.");
                open_dry_run_dock();
            } else {
                add_notice(next ? "Dry-run mode enabled (writes staged in memory; mutating shell/MCP skipped)."
                                : "Dry-run mode disabled.");
            }
            return;
        }
        if (sub == "on") {
            ctx_.agent->set_dry_run(true);
            add_notice("Dry-run mode enabled (writes staged in memory; mutating shell/MCP skipped).");
            return;
        }
        if (sub == "off") {
            ctx_.agent->set_dry_run(false);
            if (ctx_.agent->dry_run_overlay().has_changes()) {
                add_notice("Dry-run disabled. Staged changes remain — use /dry-run apply, /dry-run save <path>, /dry-run discard, or /dry-run diff.");
            } else {
                add_notice("Dry-run mode disabled.");
            }
            return;
        }
        if (sub == "review" || sub == "diff") {
            if (!ctx_.agent->dry_run_overlay().has_changes() &&
                ctx_.agent->dry_run_overlay().skipped_commands().empty()) {
                add_notice("No staged dry-run changes or skipped commands.");
                return;
            }
            open_dry_run_dock();
            return;
        }
        if (sub == "save") {
            if (!ctx_.agent->dry_run_overlay().has_changes()) {
                add_notice("No staged dry-run file changes to save.");
                return;
            }
            std::string target = rest.empty() ? "dry-run.patch" : rest;
            std::string saved_path;
            Status st = ctx_.agent->dry_run_overlay().save_patch_to_workspace(
                ctx_.agent->config().workspace_dir, target, &saved_path);
            if (!st.ok()) {
                add_notice("Dry-run save failed: " + st.error->message, true);
            } else {
                add_notice("Saved dry-run patch to " + sanitize_terminal_preview(saved_path));
            }
            return;
        }
        if (sub == "apply") {
            if (!ctx_.agent->dry_run_overlay().has_changes()) {
                add_notice("No staged dry-run file changes to apply.");
                return;
            }
            size_t n = ctx_.agent->dry_run_overlay().staged_file_count();
            Status st = ctx_.agent->apply_dry_run_changes();
            dry_run_dock_active_ = false;
            if (!st.ok()) {
                add_notice("Dry-run apply aborted: " + st.error->message, true);
            } else {
                add_notice("Applied " + std::to_string(n) + " staged file(s) to disk.");
            }
            return;
        }
        if (sub == "discard" || sub == "clear") {
            size_t n = ctx_.agent->dry_run_overlay().staged_file_count();
            ctx_.agent->dry_run_overlay().clear();
            dry_run_dock_active_ = false;
            add_notice("Discarded " + std::to_string(n) + " staged dry-run file(s).");
            return;
        }
        add_notice("Usage: /dry-run [on|off|diff|apply|discard|save <path>]", true);
        return;
    }
    if (name == "/sidebar") {
        show_sidebar_ = !show_sidebar_;
        return;
    }
    if (name == "/tasks" || name == "/bg") {
        BackgroundTracker* tr = tracker();
        if (arg == "clear" || arg == "dismiss") {
            if (tr) {
                size_t n = tr->dismiss_finished();
                add_notice("Dismissed " + std::to_string(n) + " finished background item(s).");
            }
            return;
        }
        if (arg.starts_with("cancel ")) {
            std::string target = trim(arg.substr(7));
            if (tr) {
                if (target == "all") {
                    size_t n = tr->cancel_all();
                    pending_auto_turns_.clear();
                    add_notice("Cancelled " + std::to_string(n) + " active background item(s).");
                } else {
                    auto st = tr->cancel_item(target);
                    if (!st.ok()) {
                        add_notice(st.error->message, true);
                    } else {
                        pending_auto_turns_.erase(
                            std::remove_if(pending_auto_turns_.begin(), pending_auto_turns_.end(),
                                           [&](const PendingAutoTurn& pt) {
                                               return pt.watcher_id == target;
                                           }),
                            pending_auto_turns_.end());
                        add_notice("Cancelled " + target);
                    }
                }
            }
            return;
        }
        if (arg == "agents" || arg == "subagents") {
            bg_tray_filter_ = BgTrayFilter::Subagents;
            toggle_bg_tray(/*force_open=*/true);
            return;
        }
        if (arg == "shells") {
            bg_tray_filter_ = BgTrayFilter::Shells;
            toggle_bg_tray(/*force_open=*/true);
            return;
        }
        if (arg == "watchers" || arg == "watch") {
            bg_tray_filter_ = BgTrayFilter::Watchers;
            toggle_bg_tray(/*force_open=*/true);
            return;
        }
        toggle_bg_tray(/*force_open=*/false);
        return;
    }
    if (name == "/on-fail") {
        BackgroundTracker* tr = tracker();
        if (!tr) {
            add_notice("Background tracker unavailable.", true);
            return;
        }
        std::string bg_id, rest;
        if (!split_first_token(arg, bg_id, rest) || strip_matching_quotes(rest).empty()) {
            add_notice("Usage: /on-fail <bg_id> <prompt>", true);
            return;
        }
        std::string prompt = strip_matching_quotes(rest);
        if (auto_turn_denied_by_policy("exit:" + bg_id, "Bind /on-fail auto-turn on " + bg_id, prompt)) {
            add_notice("Auto-turn denied by permission policy.", true);
            return;
        }
        WatchRequest wreq;
        wreq.kind = WatcherKind::ProcessExit;
        wreq.target = bg_id;
        wreq.trigger.action = WatchTriggerAction::WakeTurn;
        wreq.trigger.only_on_failure = true;
        wreq.trigger.prompt_template = prompt;
        wreq.trigger.max_auto_turns = 5;
        wreq.trigger.cooldown_ms = 5000;
        auto wid = tr->add_watcher(wreq);
        if (!wid.ok()) {
            add_notice("Failed to add /on-fail trigger: " + wid.error->message, true);
        } else {
            add_notice("Bound /on-fail trigger " + *wid.value + " on " + bg_id + " [AUTO 0/5].");
        }
        return;
    }
    if (name == "/on-change") {
        BackgroundTracker* tr = tracker();
        if (!tr) {
            add_notice("Background tracker unavailable.", true);
            return;
        }
        std::string path, rest;
        if (!split_first_token(arg, path, rest) || rest.empty()) {
            add_notice("Usage: /on-change <path> [glob] <prompt>", true);
            return;
        }
        std::string glob_pat, prompt_raw = rest;
        std::string maybe_glob, after_glob;
        if (split_first_token(rest, maybe_glob, after_glob) &&
            token_looks_like_glob(maybe_glob) && !after_glob.empty()) {
            glob_pat = std::move(maybe_glob);
            prompt_raw = std::move(after_glob);
        }
        std::string prompt = strip_matching_quotes(prompt_raw);
        if (prompt.empty()) {
            add_notice("Usage: /on-change <path> [glob] <prompt>", true);
            return;
        }
        if (auto_turn_denied_by_policy("file:" + path, "Bind /on-change auto-turn on " + path, prompt)) {
            add_notice("Auto-turn denied by permission policy.", true);
            return;
        }
        WatchRequest wreq;
        wreq.kind = WatcherKind::FileChange;
        wreq.target = path;
        wreq.pattern = glob_pat;
        wreq.workspace_dir = ctx_.agent ? ctx_.agent->config().workspace_dir : "";
        if (ctx_.permissions) wreq.name_rules = name_rules(*ctx_.permissions, wreq.workspace_dir);
        wreq.repeat = true;
        wreq.max_triggers = 50;
        wreq.interval_ms = 500;
        wreq.trigger.action = WatchTriggerAction::WakeTurn;
        wreq.trigger.prompt_template = prompt;
        wreq.trigger.max_auto_turns = 5;
        wreq.trigger.cooldown_ms = 2000;
        auto wid = tr->add_watcher(wreq);
        if (!wid.ok()) {
            add_notice("Failed to add /on-change trigger: " + wid.error->message, true);
        } else {
            const auto snap = tr->get_snapshot(*wid.value);
            const std::string status = snap.ok() ? ": " + snap.value->detail : "";
            const std::string notes = snap.ok() && !snap.value->notes.empty() ? "\n" + snap.value->notes : "";
            add_notice("Bound /on-change trigger " + *wid.value + " on " + path +
                       (glob_pat.empty() ? "" : (" (" + glob_pat + ")")) + " [AUTO 0/5]" +
                       sanitize_terminal_preview(status + "." + notes));
        }
        return;
    }
    if (name == "/every") {
        BackgroundTracker* tr = tracker();
        if (!tr) {
            add_notice("Background tracker unavailable.", true);
            return;
        }
        std::string dur_tok, rest;
        if (!split_first_token(arg, dur_tok, rest) || strip_matching_quotes(rest).empty()) {
            add_notice("Usage: /every <interval> <prompt>", true);
            return;
        }
        auto dur_ms = parse_duration_ms(dur_tok);
        if (!dur_ms.ok()) {
            add_notice(dur_ms.error->message, true);
            return;
        }
        std::string prompt = strip_matching_quotes(rest);
        if (auto_turn_denied_by_policy("timer:" + dur_tok, "Bind /every auto-turn (" + dur_tok + ")", prompt)) {
            add_notice("Auto-turn denied by permission policy.", true);
            return;
        }
        WatchRequest wreq;
        wreq.kind = WatcherKind::Timer;
        wreq.delay_ms = *dur_ms.value;
        wreq.interval_ms = *dur_ms.value;
        wreq.repeat = true;
        wreq.max_triggers = 50;
        wreq.trigger.action = WatchTriggerAction::WakeTurn;
        wreq.trigger.prompt_template = prompt;
        wreq.trigger.max_auto_turns = 5;
        wreq.trigger.cooldown_ms = 250;
        auto wid = tr->add_watcher(wreq);
        if (!wid.ok()) {
            add_notice("Failed to add /every trigger: " + wid.error->message, true);
        } else {
            add_notice("Bound /every " + dur_tok + " trigger " + *wid.value + " [AUTO 0/5].");
        }
        return;
    }
    if (name == "/triggers") {
        BackgroundTracker* tr = tracker();
        std::string sub = to_lower(trim(arg));
        if (sub == "pause") {
            auto_turns_paused_ = true;
            add_notice("Auto-turns paused. Use /triggers resume to re-enable.");
            return;
        }
        if (sub == "resume") {
            auto_turns_paused_ = false;
            add_notice("Auto-turns resumed.");
            maybe_launch_bg_wakeup();
            return;
        }
        if (sub == "clear") {
            size_t cancelled = tr ? tr->clear_auto_turn_watchers() : 0;
            size_t dropped = pending_auto_turns_.size();
            pending_auto_turns_.clear();
            auto_turns_paused_ = false;
            add_notice("Cleared " + std::to_string(cancelled) + " auto-turn trigger(s) and " +
                       std::to_string(dropped) + " queued auto-turn(s).");
            return;
        }
        std::string msg = std::string("Auto-turns: ") + (auto_turns_paused_ ? "PAUSED" : "active");
        if (!pending_auto_turns_.empty()) {
            msg += " · " + std::to_string(pending_auto_turns_.size()) + " queued";
        }
        size_t found = 0;
        if (tr) {
            for (const auto& s : tr->list_snapshots(/*include_dismissed=*/false)) {
                if (s.kind != BgItemKind::Watcher ||
                    s.trigger_action != WatchTriggerAction::WakeTurn) {
                    continue;
                }
                ++found;
                msg += "\n  " + s.id + " [" + watcher_kind_name(s.watcher_kind) + "] " +
                       "[AUTO " + std::to_string(s.auto_turns_dispatched) + "/" +
                       std::to_string(s.max_auto_turns) + "] " +
                       bg_item_state_name(s.state) + " · " + s.title;
                if (s.only_on_failure) msg += " (only_on_failure)";
                if (!s.detail.empty()) msg += " — " + s.detail;
            }
        }
        if (found == 0) {
            msg += "\n  (no auto-turn triggers configured)";
        }
        add_notice(std::move(msg));
        return;
    }
    if (name == "/steps") {
        if (arg == "clear") {
            steps_.clear();
            steps_started_ms_ = 0;
            steps_finished_ms_ = 0;
            steps_activity_.clear();
            if (ctx_.agent) ctx_.agent->set_steps({});
            return;
        }
        toggle_steps_strip();
        return;
    }
    if (name == "/expand") {
        all_expanded_ = !all_expanded_;
        expanded_group_starts_.clear();
        for (auto& it : items_) {
            if (it.kind == TranscriptItem::Kind::ToolCard || !it.details.empty() ||
                (it.kind == TranscriptItem::Kind::Assistant && !it.reasoning.empty())) {
                it.expanded = all_expanded_;
            }
        }
        return;
    }
    if (name == "/clear") {
        items_.clear();
        expanded_group_starts_.clear();
        scroll_.to_end();
        add_notice("View cleared. The conversation goes on; /new starts a fresh one.");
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
            Status st;
            const auto choose_model = [&] {
                const SessionModel& own = ctx_.new_sessions;
                if (own.provider.empty()) return;  // not that of the session before
                ctx_.agent->set_provider(own.provider, own.settings);
                ctx_.agent->set_reasoning_effort(own.settings.effort);
            };
            const std::string stopped = wait_for_hooks([&](const AgentLoop::EndsHooks& ends) { st = ctx_.agent->init_session("", "", false, ends, choose_model); });
            if (!st.ok()) {
                add_notice("Failed to create new session: " + st.error->message, true);
            } else {
                total_tokens_in_ = 0;
                total_tokens_out_ = 0;
                total_tokens_cache_read_ = 0;
                sync_from_session();
                key_help_ = {};
                add_notice("Started new session " + ctx_.agent->session_id() + " with " + model_in_use());
                if (!stopped.empty()) add_notice(stopped, true);
                check_key();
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
    if (name == "/verify") {
        if (busy_.load()) {
            add_notice("Wait for active turn to finish before running verification.", true);
            return;
        }
        start_verify_worker(arg);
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
    if (name == "/promoted") {
        if (!ctx_.agent) {
            add_notice("Promoted tools unavailable (no active agent session).");
            return;
        }
        auto tools = ctx_.agent->promoted_tools().list();
        std::string msg = "Promoted " + std::to_string(tools.size()) + " micro-tool(s):";
        for (const auto& pt : tools) {
            std::string scope = pt.file_path.empty() ? "session" : std::string(layer_name(pt.layer));
            std::string sha_short = pt.source_sha256.size() > 12
                                        ? pt.source_sha256.substr(0, 12)
                                        : pt.source_sha256;
            msg += "\n  [" + scope + " v" + std::to_string(pt.version) + " " + pt.expose +
                   "] " + pt.name + " (sha256:" + sha_short + ") — " + pt.description;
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
        if (arg.empty()) {
            open_mcp_picker(false);
            return;
        }
        if (arg == "auth") {
            open_mcp_picker(true);
            return;
        }
        if (arg.starts_with("auth ")) {
            std::string srv = trim(arg.substr(5));
            start_mcp_auth_worker(std::move(srv));
            return;
        }
        if (arg.starts_with("logout ")) {
            sign_out_of_mcp_server(trim(arg.substr(7)));
            return;
        }
        if (arg == "reconnect" || arg == "connect" || arg.starts_with("reconnect ") ||
            arg.starts_with("connect ")) {
            std::string srv;
            if (arg.starts_with("reconnect ")) srv = trim(arg.substr(10));
            else if (arg.starts_with("connect ")) srv = trim(arg.substr(8));
            if (srv.empty()) {
                add_notice("Reconnecting MCP servers in background…");
                ctx_.mcp->connect_all_async(
                    [this](const std::string&) {
                        UiEvent ev;
                        ev.kind = UiEvent::Kind::McpUpdated;
                        push_ui_event(std::move(ev));
                    },
                    false, 12000);
            } else {
                start_mcp_reconnect_worker(std::move(srv));
            }
            return;
        }
        if (arg == "status" || arg == "list") {
            auto snaps = ctx_.mcp->status_snapshot();
            std::string msg = "Configured MCP servers (" + std::to_string(ctx_.mcp->configs().size()) + "):";
            std::string printed;
            for (const auto& [srv, cfg] : ctx_.mcp->configs()) {
                McpServerStatus ms;
                if (auto it = snaps.find(srv); it != snaps.end()) ms = it->second;
                const char* icon = "○ ";
                std::string detail = "disconnected";
                switch (ms.state) {
                    case McpServerState::Connected:
                        icon = "● ";
                        detail = "connected, " + std::to_string(ms.tool_count) + " tools";
                        break;
                    case McpServerState::Connecting:
                        icon = "◐ ";
                        detail = "connecting…";
                        break;
                    case McpServerState::AuthRequired:
                        icon = "◌ ";
                        detail = "auth required";
                        break;
                    case McpServerState::Disabled:
                        icon = "○ ";
                        detail = "disabled";
                        break;
                    case McpServerState::Error:
                        icon = "✕ ";
                        detail = ms.error.empty() ? "error" : ms.error;
                        if (const auto report = ctx_.mcp->server_output_report(srv); !report.empty()) {
                            printed += "\n" + report;
                        }
                        break;
                    case McpServerState::Disconnected:
                        break;
                }
                msg += "\n  " + std::string(icon) + srv + " — " + detail;
            }
            add_notice(msg + printed);
            return;
        }
        // Treat `/mcp <server>` as a shortcut directly into that server's action submenu.
        if (ctx_.mcp->configs().count(arg)) {
            open_mcp_action_picker(arg);
            return;
        }
        add_notice("Usage: /mcp | /mcp auth [server] | /mcp reconnect [server] | /mcp logout <server>", true);
        return;
    }

    // Check JS/TS plugin-registered commands
    if (ctx_.hooks && name.size() > 1 && name[0] == '/') {
        std::string bare = name.substr(1);
        if (ctx_.hooks->has_plugin_command(bare)) {
            start_plugin_command(bare, arg);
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
    sort_strings(workspace_files_);
}

void TuiApp::update_autocomplete() {
    ac_open_ = false;
    ac_items_.clear();
    if (shell_command_in(composer_.text())) return;  // the shell knows neither @files nor /commands

    // Find start of token before cursor
    const std::string& text = composer_.text();
    const size_t cursor = composer_.cursor();
    size_t tok = cursor;
    while (tok > 0 && text[tok - 1] != ' ' && text[tok - 1] != '\n' && text[tok - 1] != '\t') {
        --tok;
    }
    if (tok >= cursor) return;
    std::string_view token(text.data() + tok, cursor - tok);

    // The best ones come first.
    if (tok == 0 && token[0] == '/') {
        const auto entries = collect_palette_entries();
        for (int rank = 0; rank < 3; ++rank) {
            for (const auto& pe : entries) {
                if (suggestion_rank(pe.command, token) != rank) continue;
                ac_items_.push_back(AutocompleteItem{pe.command + " ", pe.command, pe.description});
            }
        }
    } else if (token[0] == '@') {
        refresh_workspace_files();
        for (int rank = 0; rank < 3; ++rank) {
            for (const auto& f : workspace_files_) {
                if (ac_items_.size() >= 12) break;
                if (suggestion_rank(f, token.substr(1)) != rank) continue;
                ac_items_.push_back(AutocompleteItem{"@" + f + " ", "@" + f, "file"});
            }
        }
    }

    ac_open_ = !ac_items_.empty();
    ac_token_start_ = tok;
    ac_selected_ = 0;
    ac_chosen_ = false;
}

bool TuiApp::accept_autocomplete() {
    if (!ac_open_ || ac_items_.empty()) return false;
    int idx = std::clamp(ac_selected_, 0, static_cast<int>(ac_items_.size()) - 1);
    composer_.replace(ac_token_start_, ac_items_[static_cast<size_t>(idx)].insert_text);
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
        if (!f.required && f.value.empty() && f.type != "boolean" && f.type != "enum") continue;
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
    std::string out = serialize_mut(md);
    yyjson_mut_doc_free(md);
    return out.empty() ? "{}" : out;
}

// ---------------------------------------------------------------------------
// Input Event Dispatch
// ---------------------------------------------------------------------------

bool TuiApp::handle_event(const InputEvent& ev) {
    if (ev.kind == InputEvent::Kind::Resize) {
        last_cols_ = std::max(1, ev.cols);
        last_rows_ = std::max(1, ev.rows);
        renderer_.invalidate();
        return true;
    }
    if (ev.kind == InputEvent::Kind::Focus) {
        attention_.focus_changed(ev.focused);
        return true;
    }
    attention_.user_was_there(now_ms());

    if (ev.kind != InputEvent::Kind::Mouse) brief_hint_.clear();

    // Someone who writes or moves in the draft, a filter, a form, a reason or the view of a row must not answer a
    // question that opens meanwhile, so every key counts.
    const bool waits_for_pause = waiting_for_typing_pause();  // without this key
    const bool still_in_view = row_view_.is_open() && waits_for_pause;
    if ((!perm_dock_active_ || perm_deny_typing_ || modal_kind_ != ModalKind::None || still_in_view) && ev.kind != InputEvent::Kind::Mouse) {
        last_typed_ms_ = now_ms();
        // For a question that is already open, unless this is its reason. A new one looks at the time.
        perm_opened_.while_typing = !perm_deny_typing_;
        if (still_in_view) form_opened_.while_typing = true;
    }

    // While a question is open below the view of a row, only scrolling belongs to the view, and until the user pauses,
    // all else as well. A form covers the view, so it gets everything after the pause.
    if (row_view_.is_open() && (modal_kind_ == ModalKind::None || still_in_view) && !(perm_dock_active_ && perm_full_view_)) {
        const bool scrolls = ev.kind == InputEvent::Kind::Mouse || ev.key == KeyCode::PageUp || ev.key == KeyCode::PageDown;
        const bool repaints = ev.key == KeyCode::Char && (ev.mods & kModCtrl) && ev.text == "l";
        if (!repaints && (scrolls || still_in_view || !has_dock())) {
            handle_row_view(ev);
            return true;
        }
    }

    if (ev.kind == InputEvent::Kind::Key && ev.key == KeyCode::Char &&
        (ev.mods & kModCtrl) && ev.text == "c") {
        return handle_ctrl_c();
    }
    if (ev.kind != InputEvent::Kind::Mouse) leave_asked_ms_ = late_esc_ms_ = 0;  // the user goes on

    // Global Ctrl+L force full repaint
    if (ev.kind == InputEvent::Kind::Key && ev.key == KeyCode::Char &&
        (ev.mods & kModCtrl) && ev.text == "l") {
        renderer_.invalidate();
        return true;
    }

    if (modal_kind_ == ModalKind::Elicitation && (ev.kind == InputEvent::Kind::Key || ev.kind == InputEvent::Kind::Paste)) {
        if (waits_for_pause) return type_into_draft(ev);
        form_opened_ = {};  // from now on, the form gets everything
    }

    if (modal_kind_ != ModalKind::None) {
        return handle_modal_event(ev);
    }

    if (perm_dock_active_ && perm_full_view_) {
        return handle_permission_dock_event(ev);
    }

    // Mouse scroll & card click inside transcript — works EVEN while inline approval/picker dock is open!
    if (ev.kind == InputEvent::Kind::Mouse) {
        if (ev.mouse_kind == MouseKind::WheelUp || ev.mouse_kind == MouseKind::WheelDown) {
            scroll_.move(ev.mouse_kind == MouseKind::WheelUp ? -3 : 3);
            return true;
        }
        if (ev.mouse_kind == MouseKind::Press && ev.mouse_button == 0 &&
            last_bg_tray_rect_.contains(ev.mouse_x, ev.mouse_y)) {
            for (const auto& hb : bg_tray_hitboxes_) {
                if (hb.screen_y == ev.mouse_y) {
                    if (!hb.item_id.empty()) {
                        bg_tray_selected_id_ = hb.item_id;
                    }
                    if (!bg_tray_expanded_) {
                        bg_tray_expanded_ = true;
                        ac_open_ = false;
                    } else if (!hb.item_id.empty()) {
                        auto items = collect_bg_tray_items(true);
                        for (size_t i = 0; i < items.size(); ++i) {
                            if (items[i].id == hb.item_id) {
                                bg_tray_selected_ = static_cast<int>(i);
                                break;
                            }
                        }
                    }
                    return true;
                }
            }
            if (!bg_tray_expanded_) {
                toggle_bg_tray(/*force_open=*/true);
            }
            return true;
        }
        if (ev.mouse_kind == MouseKind::Press && ev.mouse_button == 0 &&
            last_transcript_rect_.contains(ev.mouse_x, ev.mouse_y)) {
            if (ev.mouse_y == new_output_y_) {
                scroll_.to_end();
                return true;
            }
            for (const auto& hb : card_hitboxes_) {
                if (hb.screen_y == ev.mouse_y && hb.item_index < items_.size()) {
                    if (hb.cut_note) {
                        open_row(CardHitbox(hb));
                    } else if (hb.is_group) {
                        bool was_open = (expanded_group_starts_.count(hb.item_index) > 0);
                        if (!was_open) {
                            for (size_t k = hb.item_index; k < hb.group_end && k < items_.size(); ++k) {
                                if (items_[k].expanded) {
                                    was_open = true;
                                    break;
                                }
                            }
                        }
                        if (was_open) {
                            expanded_group_starts_.erase(hb.item_index);
                            for (size_t k = hb.item_index; k < hb.group_end && k < items_.size(); ++k) {
                                items_[k].expanded = false;
                            }
                        } else {
                            expanded_group_starts_.insert(hb.item_index);
                        }
                    } else {
                        items_[hb.item_index].expanded = !items_[hb.item_index].expanded;
                    }
                    return true;
                }
            }
        }
        return true;
    }

    if (dry_run_dock_active_) {
        return handle_dry_run_dock_event(ev);
    }

    // Transcript PageUp/PageDown / Alt+Up/Down also work while permission dock is active!
    if (ev.kind == InputEvent::Kind::Key) {
        if (ev.key == KeyCode::PageUp || (ev.key == KeyCode::Up && (ev.mods & kModAlt))) {
            scroll_.move(ev.key == KeyCode::PageUp ? -std::max(3, last_transcript_h_ - 2) : -2);
            return true;
        }
        if (ev.key == KeyCode::PageDown || (ev.key == KeyCode::Down && (ev.mods & kModAlt))) {
            scroll_.move(ev.key == KeyCode::PageDown ? std::max(3, last_transcript_h_ - 2) : 2);
            return true;
        }
        // While the newest line is in view, End belongs to the input box.
        if (ev.key == KeyCode::End && !scroll_.at_end()) {
            scroll_.to_end();
            return true;
        }
        if (ev.key == KeyCode::Char && (ev.mods & kModCtrl) && ev.text == "f") {
            open_row();
            return true;
        }
        if ((ev.key == KeyCode::Up || ev.key == KeyCode::Down) && (ev.mods & kModShift) && !ac_open_) {
            select_row(ev.key == KeyCode::Up ? -1 : 1);
            return true;
        }
    }

    if (perm_dock_active_) {
        return handle_permission_dock_event(ev);
    }
    if (picker_kind_ != PickerKind::None) {
        return handle_picker_dock_event(ev);
    }
    if (bg_tray_expanded_) {
        return handle_bg_tray_event(ev);
    }

    // Global TUI shortcuts when composer is active
    if (ev.kind == InputEvent::Kind::Key) {
        if (ev.key == KeyCode::Char && (ev.mods & kModCtrl)) {
            if (ev.text == "b") {
                show_sidebar_ = !show_sidebar_;
                return true;
            }
            if (ev.text == "t") {
                toggle_bg_tray(/*force_open=*/false);
                return true;
            }
            if (ev.text == "g") {
                toggle_steps_strip();
                return true;
            }
            if (ev.text == "p") {
                open_slash_palette();
                return true;
            }
            if (ev.text == "r") {
                open_history_picker();
                return true;
            }
            if (ev.text == "x") {
                edit_in_editor();
                return true;
            }
            if (ev.text == "o") {
                execute_slash_command("/expand");
                return true;
            }
            if (ev.text == "s" && busy_.load()) {
                const SlashText slash = read_slash_text(composer_.text(), command_names());
                if (slash.kind != SlashText::Kind::Prompt) {
                    explain_unsent(slash);
                } else if (shell_command_in(composer_.text())) {
                    // It is no message either, so it stays until this is done.
                } else if (Prompt draft = composer_.take(); !draft.empty()) {
                    waiting_.add(std::move(draft));
                    ac_open_ = false;
                }
                if (waiting_.interrupt(cancel_requested_)) {
                    steer_requested_ = true;
                    transient_status_ = "Interrupting…";
                }
                return true;
            }
        }
        if (ev.key == KeyCode::Escape) {
            if (ac_open_) {
                ac_open_ = false;
                return true;
            }
            if (selected_row_.item != RowId::kNone) {
                selected_row_ = {};
                return true;
            }
            if (busy_.load()) {
                if (restore_queued_prompts()) return true;
                if (esc_was_for_waiting()) {
                    late_esc_ms_ = now_ms();
                    return true;
                }
                plugin_cancel_.store(true);
                steer_requested_ = false;
                cancel_requested_.store(true);
                if (!active_auto_turn_watcher_id_.empty() || !pending_auto_turns_.empty() ||
                    has_active_auto_watcher()) {
                    auto_turns_paused_ = true;
                    transient_status_ = "Cancelling · auto-turns paused…";
                    add_notice("Auto-turns paused (/triggers resume to re-enable).");
                } else {
                    transient_status_ = "Cancelling…";
                }
                return true;
            }
            if (plugin_busy_.load()) {
                plugin_cancel_.store(true);
                return true;
            }
            if (!auto_turns_paused_ && (!pending_auto_turns_.empty() || has_active_auto_watcher())) {
                auto_turns_paused_ = true;
                add_notice("Auto-turns paused (/triggers resume to re-enable).");
                return true;
            }
            return true;
        }
        if (ev.key == KeyCode::Enter && selected_row_.item != RowId::kNone) {
            open_row();
            return true;
        }
    }

    selected_row_ = {};
    return handle_composer_event(ev);
}

// Closes a dialog, stops a turn, or clears the composer. Only the second of two in a row ends the
// program.
bool TuiApp::handle_ctrl_c() {
    if (perm_dock_active_ || picker_kind_ != PickerKind::None || modal_kind_ != ModalKind::None) {
        close_modal();
        return true;
    }
    if (busy_.load()) {
        steer_requested_ = false;
        cancel_requested_.store(true);
        transient_status_ = "Cancelling…";
        return true;
    }
    if (asked_to_leave()) {
        (void)composer_.clear();
        running_ = false;
        return false;
    }
    leave_asked_ms_ = now_ms();
    leave_has_cleared_ = false;
    if (dry_run_dock_active_) {
        keep_dry_run_changes();
    } else {
        leave_has_cleared_ = composer_.clear();
        ac_open_ = false;
    }
    return true;
}

// Opens the prompt in the user's own editor, which has the screen until it ends. A turn goes on meanwhile.
void TuiApp::edit_in_editor() {
    ac_open_ = false;
    if (ctx_.editor.empty()) {
        add_notice("There is no editor to open. Set $VISUAL or $EDITOR to one, as in EDITOR=nano.", true);
        return;
    }
    const std::string before = composer_.text();
    const int64_t opened_ms = now_ms();
    const EditorSignals signals;
    const bool has_window = editor_has_window(ctx_.editor, system_program_places());
    term_.lend("The prompt is open in " + sanitize_terminal_preview(ctx_.editor) +
                   ". Save it and close the editor to come back.",
               has_window);
    const std::string folder = ctx_.agent ? ctx_.agent->config().workspace_dir : "";
    const auto edited = edit_text(before, ctx_.editor, folder, has_window);
    if (term_.active()) {
        term_.take_back();
        kitty_logo_transmitted_ = kitty_logo_placed_ = false;
        InputEvent resize;
        resize.kind = InputEvent::Kind::Resize;
        term_.query_size(resize.cols, resize.rows);
        (void)handle_event(resize);
    }
    last_typed_ms_ = now_ms();  // the last keys can still be on their way
    attention_.user_was_there(last_typed_ms_);  // they have just closed the editor

    if (!edited.ok()) {
        add_notice(edited.error->message, true);
    } else if (*edited.value != before) {
        composer_.rewrite(*edited.value);
    } else {
        brief_hint_ = "Nothing was saved in the editor";
        const bool at_once = last_typed_ms_ - opened_ms < 3000;
        if (at_once) brief_hint_ += "  ·  Still open? Make it wait: code --wait";
    }
}

bool TuiApp::asked_to_leave() const {
    const int64_t elapsed = now_ms() - leave_asked_ms_;
    return leave_asked_ms_ > 0 && elapsed >= 0 && elapsed <= kLeaveAgainMs;
}

std::string TuiApp::composer_hint() const {
    if (busy_.load() && late_esc_ms_ > 0 && now_ms() - late_esc_ms_ <= kLeaveAgainMs) {
        return "The model has your message already  ·  Esc again stops the turn";
    }
    if (!asked_to_leave()) {
        if (!brief_hint_.empty()) return brief_hint_;
        if (const auto command = shell_command_in(composer_.text()); command && ctx_.agent) {
            if (const std::string why = ctx_.agent->why_no_commands(); !why.empty()) return why + "  ·  Start with a space to send it";
            // Before that, Esc takes the messages back that are waiting.
            if (busy_.load()) return std::string("A command can run when this is done") + (waiting_.empty() ? "  ·  Esc stops it" : "");
            return (command->empty() ? "Type a command. It runs in " : "Enter runs it in ") +
                   (shell_name_ == "custom" ? "your shell" : shell_name_) + ", and the model sees the output";
        }
        if (!composer_.text().empty() && composer_.text() == unsent_text_) return unsent_hint_;
        return composer_.text().starts_with(" !") ? "Sent as a prompt  ·  Without the space in front, it runs in the shell" : "";
    }
    std::string hint = "Ctrl+C again to leave";
    const size_t staged = ctx_.agent ? ctx_.agent->dry_run_overlay().staged_file_count() : 0;
    if (staged > 0) {
        hint += " without the changes to " + std::to_string(staged) + (staged == 1 ? " file" : " files");
    }
    return leave_has_cleared_ ? "↑ brings the text back  ·  " + hint : hint;
}

bool TuiApp::handle_modal_event(const InputEvent& ev) {
    if (modal_kind_ == ModalKind::Help) {
        if (!help_view_.handle(ev)) modal_kind_ = ModalKind::None;
        return true;
    }
    if (modal_kind_ == ModalKind::SessionSwitcher) {
        const auto choice = session_list_.handle(ev);
        if (choice == SessionList::Choice::None) return true;
        if (choice == SessionList::Choice::Open && ctx_.store && !ctx_.store->lock_session(session_list_.selected()->id).ok()) {
            session_list_.mark_open_elsewhere();
            return true;
        }
        modal_kind_ = ModalKind::None;
        if (choice == SessionList::Choice::New) {
            execute_slash_command("/new");
        } else if (choice == SessionList::Choice::Open && busy_.load()) {
            add_notice("Cannot switch sessions while a turn is running.", true);
        } else if (choice == SessionList::Choice::Open) {
            resume_session(session_list_.selected()->id);
        }
        return true;
    }
    if (ev.kind == InputEvent::Kind::Mouse && modal_kind_ == ModalKind::Elicitation) {
        if (ev.mouse_kind == MouseKind::WheelUp) form_view_.top -= 3;
        if (ev.mouse_kind == MouseKind::WheelDown) form_view_.top += 3;
    }
    if (ev.kind != InputEvent::Kind::Key && ev.kind != InputEvent::Kind::Paste) return true;

    if (modal_kind_ == ModalKind::SlashPalette) {
        const std::vector<PaletteEntry> filtered = palette_matches();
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

    if (modal_kind_ == ModalKind::Elicitation) {
        if (ev.key == KeyCode::Escape) {
            resolve_elicitation("cancel");
            return true;
        }
        if (ev.key == KeyCode::Char && (ev.mods & kModCtrl) && ev.text == "d") {
            resolve_elicitation("decline");
            return true;
        }
        FormView& view = form_view_;
        if (view.blocks.empty()) return true;  // nobody has seen it yet
        const int n = static_cast<int>(view.blocks.size());
        FormView::Block& block = view.blocks[static_cast<size_t>(elicit_focus_)];
        const int size = block.to - block.from;
        if (ev.key == KeyCode::PageUp || ev.key == KeyCode::PageDown) {
            view.top += ev.key == KeyCode::PageUp ? -view.height : view.height;
            return true;
        }
        if (ev.key == KeyCode::BackTab || ev.key == KeyCode::Up) {
            if (block.from < view.top) view.top -= view.height;
            else elicit_focus_ = (elicit_focus_ + n - 1) % n;
            return true;
        }
        // If a field is too large for the screen, every key first shows more of it, until all of it was there.
        if (block.seen < size && size > view.height && block.to > view.top + view.height) {
            view.top += view.height;
            return true;
        }
        const bool save = ev.key == KeyCode::Char && (ev.mods & kModCtrl) && ev.text == "s";
        if (save || (ev.key == KeyCode::Enter && elicit_focus_ + 1 == n)) {
            const auto hidden = std::find_if(view.blocks.begin(), view.blocks.end(), [](const auto& b) { return b.seen < b.to - b.from; });
            if (hidden == view.blocks.end()) {
                resolve_elicitation("accept");
            } else {
                elicit_focus_ = static_cast<int>(hidden - view.blocks.begin());
                view.top = hidden->from + hidden->seen;
            }
            return true;
        }
        if (ev.key == KeyCode::Tab || ev.key == KeyCode::Down || ev.key == KeyCode::Enter) {
            elicit_focus_ = (elicit_focus_ + 1) % n;
            return true;
        }
        if (elicit_fields_.empty()) return true;

        if (size > view.height) view.top = block.value;  // what the key changes has to be in sight
        ElicitationField& f = elicit_fields_[static_cast<size_t>(elicit_focus_)];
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
            block.seen = std::min(block.seen, block.value - block.from);  // the new one has to be read, too
            return true;
        }
        // Text / number / integer field editing
        view.typed = true;
        if (block.seen >= size) block.seen = 1 << 30;  // what comes now are the user's own words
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

void TuiApp::open_dry_run_dock() {
    if (!ctx_.agent) return;
    dry_run_dock_active_ = true;
    // Default selection to non-destructive "Keep staged" (row 3) so a stray Enter cannot apply.
    dry_run_dock_selected_ = 3;
    dry_run_dock_scroll_ = 0;
    dry_run_dock_summary_ = ctx_.agent->dry_run_overlay().summary();
    dry_run_dock_diff_ =
        ctx_.agent->dry_run_overlay().combined_unified_diff(ctx_.agent->config().workspace_dir);
}

void TuiApp::keep_dry_run_changes() {
    dry_run_dock_active_ = false;
    add_notice("Kept dry-run changes staged (use /dry-run apply, /dry-run save <path>, or /dry-run discard).");
}

bool TuiApp::handle_dry_run_dock_event(const InputEvent& ev) {
    if (ev.kind != InputEvent::Kind::Key) return true;
    auto apply_now = [&]() {
        dry_run_dock_active_ = false;
        if (!ctx_.agent) return;
        size_t n = ctx_.agent->dry_run_overlay().staged_file_count();
        Status st = ctx_.agent->apply_dry_run_changes();
        if (!st.ok()) {
            add_notice("Dry-run apply aborted: " + st.error->message, true);
        } else {
            add_notice("Applied " + std::to_string(n) + " staged file(s) to disk.");
        }
    };
    auto save_patch_now = [&]() {
        if (!ctx_.agent) return;
        if (!ctx_.agent->dry_run_overlay().has_changes()) {
            add_notice("No staged dry-run file changes to save.");
            return;
        }
        std::string saved_path;
        Status st = ctx_.agent->dry_run_overlay().save_patch_to_workspace(
            ctx_.agent->config().workspace_dir, "dry-run.patch", &saved_path);
        if (!st.ok()) {
            add_notice("Dry-run save failed: " + st.error->message, true);
        } else {
            add_notice("Saved dry-run patch to " + sanitize_terminal_preview(saved_path));
        }
    };
    auto discard_now = [&]() {
        dry_run_dock_active_ = false;
        if (!ctx_.agent) return;
        size_t n = ctx_.agent->dry_run_overlay().staged_file_count();
        ctx_.agent->dry_run_overlay().clear();
        add_notice("Discarded " + std::to_string(n) + " staged dry-run file(s).");
    };

    if (ev.key == KeyCode::Escape) {
        keep_dry_run_changes();
        return true;
    }
    if (ev.key == KeyCode::Up) {
        dry_run_dock_selected_ = (dry_run_dock_selected_ + 3) % 4;
        return true;
    }
    if (ev.key == KeyCode::Down) {
        dry_run_dock_selected_ = (dry_run_dock_selected_ + 1) % 4;
        return true;
    }
    if (ev.key == KeyCode::PageUp) {
        dry_run_dock_scroll_ = std::max(0, dry_run_dock_scroll_ - 4);
        return true;
    }
    if (ev.key == KeyCode::PageDown) {
        dry_run_dock_scroll_ += 4;
        return true;
    }
    if (ev.key == KeyCode::Enter) {
        if (dry_run_dock_selected_ == 0) apply_now();
        else if (dry_run_dock_selected_ == 1) save_patch_now();
        else if (dry_run_dock_selected_ == 2) discard_now();
        else keep_dry_run_changes();
        return true;
    }
    if (ev.key == KeyCode::Char && !(ev.mods & (kModCtrl | kModAlt))) {
        std::string lo = to_lower(ev.text);
        if (lo == "1" || lo == "a") { apply_now(); return true; }
        if (lo == "2" || lo == "s") { save_patch_now(); return true; }
        if (lo == "3" || lo == "d") { discard_now(); return true; }
        if (lo == "4" || lo == "k") { keep_dry_run_changes(); return true; }
    }
    return true;
}

int TuiApp::compute_dry_run_dock_height(int width, int max_h) const {
    const int opt_rows = 4;
    const int base_h = 4 + opt_rows;  // top border + header + summary + opt_rows + bottom border
    if (!dry_run_dock_diff_.empty()) {
        std::string safe_diff = sanitize_terminal_preview(dry_run_dock_diff_);
        auto dlines = render_unified_diff(safe_diff, std::max(6, width - 2), theme_);
        int want = base_h + std::min<int>(static_cast<int>(dlines.size()), 10);
        return std::clamp(want, base_h, std::max(base_h, max_h));
    }
    return std::clamp(base_h, base_h, std::max(base_h, max_h));
}

void TuiApp::draw_dry_run_dock(CellBuffer& buf, Rect r) {
    buf.fill_rect(r, make_style(theme_.fg, theme_.panel_bg));
    buf.draw_hline(r.x, r.y, r.w, make_style(theme_.warning, theme_.panel_bg));
    if (r.h >= 2) {
        buf.draw_hline(r.x, r.y + r.h - 1, r.w, make_style(theme_.warning, theme_.panel_bg));
    }
    int x = r.x + 2;
    int max_w = std::max(4, r.w - 4);
    int y = r.y + 1;
    int inner_bottom = r.y + r.h - 1;
    if (y >= inner_bottom) return;

    buf.put_text(x, y, max_w, "Dry-Run Review — staged changes (disk untouched)",
                 make_style(theme_.warning, theme_.panel_bg, kAttrBold));
    ++y;
    if (y < inner_bottom && !dry_run_dock_summary_.empty()) {
        std::string first_line = dry_run_dock_summary_;
        size_t nl = first_line.find('\n');
        if (nl != std::string::npos) first_line.resize(nl);
        buf.put_text(x, y, max_w, sanitize_terminal_preview(first_line),
                     make_style(theme_.muted, theme_.panel_bg));
        ++y;
    }

    const int opt_rows = 4;
    int diff_avail = std::max(0, (inner_bottom - y) - opt_rows);
    if (diff_avail > 0 && !dry_run_dock_diff_.empty()) {
        std::string safe_diff = sanitize_terminal_preview(dry_run_dock_diff_);
        auto dlines = render_unified_diff(safe_diff, std::max(6, max_w), theme_);
        const int total = static_cast<int>(dlines.size());
        const bool cut = total > diff_avail;
        if (cut) --diff_avail;
        int max_scroll = std::max(0, total - diff_avail);
        int start = dry_run_dock_scroll_ = std::clamp(dry_run_dock_scroll_, 0, max_scroll);
        for (int i = 0; i < diff_avail && (start + i) < static_cast<int>(dlines.size()); ++i) {
            int dx = x;
            for (const auto& sp : dlines[static_cast<size_t>(start + i)].spans) {
                if (dx >= r.x + r.w - 1) break;
                dx += buf.put_text(dx, y, (r.x + r.w - 1) - dx, sp.text, sp.style);
            }
            ++y;
        }
        if (cut) {
            const std::string note = "lines " + std::to_string(start + 1) + "–" + std::to_string(start + diff_avail) + " of " +
                                     std::to_string(total) + "  ·  PgUp/PgDn scroll";
            buf.put_text(x, y++, max_w, truncate_display(note, max_w), make_style(theme_.warning, theme_.panel_bg));
        }
    }

    struct Opt { const char* label; const char* key; Rgb color; };
    Opt opts[4] = {
        {"1. Apply all changes",     "[a / Enter]", theme_.success},
        {"2. Save .patch file",      "[s]",         theme_.accent},
        {"3. Discard all changes",   "[d]",         theme_.error},
        {"4. Keep staged",           "[k / Esc]",   theme_.muted},
    };
    for (int i = 0; i < 4 && y < inner_bottom; ++i, ++y) {
        bool sel = (dry_run_dock_selected_ == i);
        CellStyle row_bg = make_style(sel ? opts[i].color : theme_.fg,
                                      sel ? theme_.selection_bg : theme_.panel_bg,
                                      sel ? kAttrBold : 0);
        buf.fill_rect(Rect{r.x + 1, y, std::max(1, r.w - 2), 1}, row_bg);
        int lx = x;
        lx += buf.put_text(lx, y, 2, sel ? "▸ " : "  ", row_bg);
        int lw = buf.put_text(lx, y, std::max(1, max_w - 14), opts[i].label, row_bg);
        int kw = display_width(opts[i].key);
        if (lx + lw + 2 + kw < r.x + r.w - 1) {
            buf.put_text(r.x + r.w - kw - 2, y, kw, opts[i].key,
                         make_style(theme_.muted, sel ? theme_.selection_bg : theme_.panel_bg));
        }
    }
}

void TuiApp::answer_permission(int row) {
    if (row == 3) {
        perm_selected_ = 3;
        perm_deny_typing_ = true;
        perm_deny_feedback_.clear();
        return;
    }
    // Nothing to save: only "once" and "no" are answers.
    if (row != 0 && active_perm_req_.remember.empty()) return;
    constexpr UserApproval kChoices[3] = {
        UserApproval::AllowOnce,
        UserApproval::AllowSession,
        UserApproval::AllowAlways,
    };
    resolve_permission(kChoices[std::clamp(row, 0, 2)]);
}

bool TuiApp::handle_permission_dock_event(const InputEvent& ev) {
    if (ev.kind == InputEvent::Kind::Mouse && perm_full_view_) {
        if (ev.mouse_kind == MouseKind::WheelUp) perm_scroll_ = std::max(0, perm_scroll_ - 3);
        if (ev.mouse_kind == MouseKind::WheelDown) perm_scroll_ = std::min(perm_max_scroll_, perm_scroll_ + 3);
        return true;
    }
    if (ev.kind != InputEvent::Kind::Key && ev.kind != InputEvent::Kind::Paste) return true;

    // "No, tell Proteus what to do"
    if (perm_deny_typing_) {
        if (ev.kind == InputEvent::Kind::Paste) {
            std::string clean = ev.text;
            for (char& c : clean) {
                if (c == '\n' || c == '\r') c = ' ';
            }
            perm_deny_feedback_ += clean;
            return true;
        }
        if (ev.key == KeyCode::Escape) {
            perm_deny_typing_ = false;
            perm_deny_feedback_.clear();
            return true;
        }
        if (ev.key == KeyCode::Enter) {
            resolve_permission(UserApproval::Deny, trim(perm_deny_feedback_));
            return true;
        }
        if (ev.key == KeyCode::Backspace && !perm_deny_feedback_.empty()) {
            perm_deny_feedback_.resize(
                prev_grapheme_offset(perm_deny_feedback_, perm_deny_feedback_.size()));
            return true;
        }
        if (ev.key == KeyCode::Char && !(ev.mods & (kModCtrl | kModAlt))) {
            perm_deny_feedback_ += ev.text;
            return true;
        }
        return true;
    }

    if (waiting_for_typing_pause()) return type_into_draft(ev);
    if (ev.kind != InputEvent::Kind::Key) return true;

    if (perm_full_view_) {
        const int page = std::max(3, last_rows_ - 10);
        int to = perm_scroll_;
        if (ev.key == KeyCode::Up) to -= 1;
        else if (ev.key == KeyCode::Down) to += 1;
        else if (ev.key == KeyCode::PageUp) to -= page;
        else if (ev.key == KeyCode::PageDown) to += page;
        else if (ev.key == KeyCode::Home) to = 0;
        else if (ev.key == KeyCode::End) to = perm_max_scroll_;
        else if (ev.key == KeyCode::Escape) perm_full_view_ = false;
        if (to != perm_scroll_ || ev.key == KeyCode::Escape || ev.key == KeyCode::Up ||
            ev.key == KeyCode::Down || ev.key == KeyCode::PageUp || ev.key == KeyCode::PageDown) {
            perm_scroll_ = std::clamp(to, 0, perm_max_scroll_);
            return true;
        }
    }

    if (ev.key == KeyCode::Escape) {
        resolve_permission(UserApproval::Deny);
        return true;
    }
    const bool can_save = !active_perm_req_.remember.empty();
    if (ev.key == KeyCode::Up || ev.key == KeyCode::Left || ev.key == KeyCode::BackTab) {
        perm_selected_ = can_save ? (perm_selected_ + 3) % 4 : (perm_selected_ == 0 ? 3 : 0);
        return true;
    }
    if (ev.key == KeyCode::Down || ev.key == KeyCode::Right || ev.key == KeyCode::Tab) {
        perm_selected_ = can_save ? (perm_selected_ + 1) % 4 : (perm_selected_ == 0 ? 3 : 0);
        return true;
    }
    if (ev.key == KeyCode::Enter) {
        answer_permission(perm_selected_);
        return true;
    }
    if (ev.key == KeyCode::Char && !(ev.mods & (kModCtrl | kModAlt))) {
        std::string lo = to_lower_copy(ev.text);
        if (lo == "1" || lo == "y") answer_permission(0);
        else if (lo == "2" || lo == "s") answer_permission(1);
        else if ((lo == "3" || lo == "a") && can_save) perm_selected_ = 2;  // Enter confirms
        else if (lo == "4" || lo == "n") answer_permission(3);
        else if (lo == "v") {
            perm_full_view_ = !perm_full_view_;
            perm_scroll_ = 0;
        }
    }
    return true;
}

bool TuiApp::picker_shows(const PickerOption& option) const {
    if (picker_kind_ == PickerKind::History) return true;  // search_history() has chosen them
    return fuzzy_contains(option.label + " " + option.detail, picker_query_);
}

std::vector<TuiApp::PickerOption> TuiApp::picker_matches() const {
    std::vector<PickerOption> matches;
    for (const auto& option : picker_options_) {
        if (picker_shows(option)) matches.push_back(option);
    }
    if (picker_kind_ == PickerKind::History) return matches;  // the newest ones come first
    std::stable_sort(matches.begin(), matches.end(), [&](const PickerOption& a, const PickerOption& b) {
        return suggestion_rank(a.label, picker_query_) < suggestion_rank(b.label, picker_query_);
    });
    return matches;
}

bool TuiApp::handle_picker_dock_event(const InputEvent& ev) {
    const bool pasted = ev.kind == InputEvent::Kind::Paste;
    if (ev.kind != InputEvent::Kind::Key && !pasted) return true;

    if (picker_kind_ == PickerKind::McpAuthWait) {
        if (ev.key == KeyCode::Escape) {
            std::string srv = mcp_picker_server_;
            mcp_auth_cancel_.store(true);
            mcp_auth_gen_.fetch_add(1);
            if (term_.active()) term_.set_program_status(busy_.load() ? "working" : "idle");
            open_mcp_picker(mcp_picker_auth_only_);
            for (size_t i = 0; i < picker_options_.size(); ++i) {
                if (picker_options_[i].id == srv) {
                    picker_selected_ = static_cast<int>(i);
                    break;
                }
            }
        }
        return true;
    }

    const std::vector<PickerOption> filtered = picker_matches();

    if (ev.key == KeyCode::Escape) {
        if (picker_kind_ == PickerKind::PermissionAction) {
            open_permissions_picker();
            return true;
        }
        if (picker_kind_ == PickerKind::McpAction) {
            std::string prev = mcp_picker_server_;
            open_mcp_picker(mcp_picker_auth_only_);
            for (size_t i = 0; i < picker_options_.size(); ++i) {
                if (picker_options_[i].id == prev) {
                    picker_selected_ = static_cast<int>(i);
                    break;
                }
            }
            return true;
        }
        picker_kind_ = PickerKind::None;
        models_fetch_gen_.fetch_add(1);
        return true;
    }
    if (ev.key == KeyCode::Up && !filtered.empty()) {
        picker_selected_ = (picker_selected_ + static_cast<int>(filtered.size()) - 1) %
                           static_cast<int>(filtered.size());
        return true;
    }
    const bool ctrl_r = ev.key == KeyCode::Char && (ev.mods & kModCtrl) && ev.text == "r";
    if ((ev.key == KeyCode::Down || (ctrl_r && picker_kind_ == PickerKind::History)) && !filtered.empty()) {
        picker_selected_ = (picker_selected_ + 1) % static_cast<int>(filtered.size());
        return true;
    }
    if (ev.key == KeyCode::Backspace && !picker_query_.empty()) {
        picker_query_.resize(prev_grapheme_offset(picker_query_, picker_query_.size()));
        picker_selected_ = 0;
        if (picker_kind_ == PickerKind::History) search_history();
        return true;
    }
    if (ev.key == KeyCode::Enter && picker_kind_ == PickerKind::History) {
        if (found_prompts_.empty()) return true;
        composer_.use(found_prompts_[static_cast<size_t>(picker_selected_)]);
        picker_kind_ = PickerKind::None;
        return true;
    }
    if (ev.key == KeyCode::Enter) {
        PickerKind kind = picker_kind_;
        if (!filtered.empty()) {
            int idx = std::clamp(picker_selected_, 0, static_cast<int>(filtered.size()) - 1);
            const std::string chosen = filtered[static_cast<size_t>(idx)].id;
            if (kind == PickerKind::Permissions) {
                open_permission_action_picker(chosen);
                return true;
            }
            if (kind == PickerKind::PermissionAction) {
                if (chosen != "back" && ctx_.permissions) {
                    auto res = ctx_.permissions->permissions_command(
                        "remove " + (chosen == "remove-old" ? std::string("old") : permission_picker_id_));
                    add_notice(res.ok() ? *res.value : res.error->message, !res.ok());
                    if (ctx_.permissions->saved_rules().empty()) {
                        picker_kind_ = PickerKind::None;
                        return true;
                    }
                }
                open_permissions_picker();
                return true;
            }
            if (kind == PickerKind::Mcp) {
                if (chosen == "__reconnect_all__") {
                    if (ctx_.mcp) {
                        ctx_.mcp->connect_all_async(
                            [this](const std::string&) {
                                UiEvent uev;
                                uev.kind = UiEvent::Kind::McpUpdated;
                                push_ui_event(std::move(uev));
                            },
                            false, 12000);
                    }
                    refresh_mcp_picker_options();
                    return true;
                }
                open_mcp_action_picker(chosen);
                return true;
            }
            if (kind == PickerKind::McpAction) {
                std::string srv = mcp_picker_server_;
                if (chosen == "back") {
                    open_mcp_picker(mcp_picker_auth_only_);
                    for (size_t i = 0; i < picker_options_.size(); ++i) {
                        if (picker_options_[i].id == srv) {
                            picker_selected_ = static_cast<int>(i);
                            break;
                        }
                    }
                    return true;
                }
                if (chosen == "auth") {
                    start_mcp_auth_worker(srv);
                    return true;
                }
                if (chosen == "output") {
                    const McpServerStatus ms = ctx_.mcp->server_status(srv);
                    const bool failed = ms.state == McpServerState::Error;
                    const std::string report = ctx_.mcp->server_output_report(srv);
                    std::string msg = failed ? srv + ": " + ms.error : "";
                    if (!report.empty()) msg += (failed ? "\n" : "") + report;
                    add_notice(msg.empty() ? srv + " has printed nothing." : std::move(msg), failed);
                    picker_kind_ = PickerKind::None;
                    return true;
                }
                if (chosen == "reconnect") {
                    start_mcp_reconnect_worker(srv);
                    open_mcp_picker(mcp_picker_auth_only_);
                    for (size_t i = 0; i < picker_options_.size(); ++i) {
                        if (picker_options_[i].id == srv) {
                            picker_selected_ = static_cast<int>(i);
                            break;
                        }
                    }
                    return true;
                }
                if (chosen == "logout") {
                    if (ctx_.mcp) sign_out_of_mcp_server(srv);
                    open_mcp_picker(mcp_picker_auth_only_);
                    for (size_t i = 0; i < picker_options_.size(); ++i) {
                        if (picker_options_[i].id == srv) {
                            picker_selected_ = static_cast<int>(i);
                            break;
                        }
                    }
                    return true;
                }
            }
        }
        picker_kind_ = PickerKind::None;
        models_fetch_gen_.fetch_add(1);
        if (!filtered.empty()) {
            int idx = std::clamp(picker_selected_, 0, static_cast<int>(filtered.size()) - 1);
            const std::string chosen = filtered[static_cast<size_t>(idx)].id;
            if (kind == PickerKind::Model) {
                execute_slash_command("/model " + chosen);
            } else if (kind == PickerKind::Provider && filtered[static_cast<size_t>(idx)].active) {
                check_key();  // nothing changes, but there may be a key by now
            } else if (kind == PickerKind::Provider) {
                execute_slash_command("/provider " + chosen);
            } else if (kind == PickerKind::Effort) {
                execute_slash_command("/effort " + chosen);
            } else if (kind == PickerKind::Mode) {
                execute_slash_command("/mode " + chosen);
            }
        }
        return true;
    }
    if (pasted || (ev.key == KeyCode::Char && !(ev.mods & (kModCtrl | kModAlt)))) {
        std::string text(utf8_prefix(ev.text, 1000));
        text.resize(text.find_last_not_of("\r\n") + 1);  // npos + 1 is 0
        std::replace_if(text.begin(), text.end(), [](char c) { return c == '\r' || c == '\n' || c == '\t'; }, ' ');
        picker_query_ += text;
        picker_selected_ = 0;
        if (picker_kind_ == PickerKind::History) search_history();
        return true;
    }
    return true;
}

bool TuiApp::handle_composer_event(const InputEvent& ev) {
    if (ev.kind == InputEvent::Kind::Paste) {
        // Auto-attach dragged-and-dropped or pasted local image file path(s) like Claude Code.
        auto img_paths = extract_image_paths_from_paste(ev.text);
        if (!img_paths.empty()) {
            for (const auto& p : img_paths) {
                auto img = load_image_attachment(p);
                if (img.ok()) attach_image(std::move(*img.value));
                else add_notice(img.error->message, true);
            }
            return true;
        }
        composer_.paste(ev.text);
        update_autocomplete();
        return true;
    }

    if (ev.kind != InputEvent::Kind::Key) return true;

    // Ctrl+V or Alt+V -> paste image (or text) from OS clipboard (Alt+V works in Windows Terminal too)
    if (ev.key == KeyCode::Char && (ev.mods & (kModCtrl | kModAlt)) &&
        (ev.text == "v" || ev.text == "V")) {
        return paste_from_clipboard();
    }

    // Autocomplete navigation when popup is visible
    if (ac_open_ && !ac_items_.empty()) {
        if (ev.key == KeyCode::Up || ev.key == KeyCode::Down) {
            const int count = static_cast<int>(ac_items_.size());
            ac_selected_ = (ac_selected_ + (ev.key == KeyCode::Up ? count - 1 : 1)) % count;
            ac_chosen_ = true;
            return true;
        }
        if (ev.key == KeyCode::Tab) {
            (void)accept_autocomplete();
            return true;
        }
    }

    // Enter takes the suggestion, unless what was typed is already complete.
    if (ev.key == KeyCode::Enter && !composer_.is_new_line(ev)) {
        if (ac_open_ && !ac_items_.empty()) {
            const std::string& first = ac_items_[0].display;
            const bool complete =
                first.starts_with('/')
                    ? read_slash_text(composer_.text(), command_names()).kind == SlashText::Kind::Command
                    : composer_.text().compare(ac_token_start_, composer_.cursor() - ac_token_start_, first) == 0;
            if (ac_chosen_ || !complete) {
                (void)accept_autocomplete();
                return true;
            }
        }
        submit_composer();
        return running_;
    }

    if (ev.key == KeyCode::Up && composer_.text().empty()) {
        if (auto newest = waiting_.take_newest()) {  // to change it
            (void)composer_.put_back(std::move(*newest));
            if (waiting_.empty()) waiting_on_screen_ = false;
            return true;
        }
    }

    const size_t images = composer_.images().size();
    const std::string last_image = images > 0 ? composer_.images().back().label : "";
    switch (composer_.key(ev)) {
        case Composer::Did::Nothing:
            break;
        case Composer::Did::Moved:
        case Composer::Did::Changed:
            if (ev.key == KeyCode::Up || ev.key == KeyCode::Down) ac_open_ = false;  // they go on through the rows
            else update_autocomplete();
            break;
        case Composer::Did::Recalled:
            ac_open_ = false;  // so that Up and Down go on through the history
            return true;
    }
    if (composer_.images().size() + 1 == images) {
        transient_status_ = "Removed [" + last_image + "]";
    } else if (composer_.images().size() < images) {
        transient_status_ = "Cleared attached images";
    }
    return true;
}

// Says below the composer why a text with a slash is still there. The hint goes away when the text changes.
void TuiApp::explain_unsent(const SlashText& slash) {
    unsent_text_ = composer_.text();
    unsent_hint_ = slash.kind == SlashText::Kind::Command ? "Enter runs " + slash.word
                   : slash.closest.empty()                ? "No command " + slash.word + ". Ctrl+P lists them all"
                                           : "No command " + slash.word + ". Did you mean " + slash.closest + "?";
    unsent_hint_ += "  ·  Start with a space to send it";
}

void TuiApp::submit_composer() {
    ac_open_ = false;
    const SlashText slash = read_slash_text(composer_.text(), command_names());
    if (slash.kind == SlashText::Kind::Typo) {
        explain_unsent(slash);
        return;
    }
    if (const auto command = shell_command_in(composer_.text()); command && ctx_.agent) {
        if (command->empty() || busy_.load() || !ctx_.agent->why_no_commands().empty()) return;  // the hint says why
        last_typed_ms_ = 0;
        scroll_.to_end();
        (void)composer_.take_command();
        start_command_worker(*command);
        return;
    }
    last_typed_ms_ = 0;  // sent, so a question that opens now interrupts nobody
    if (slash.kind == SlashText::Kind::Command) {
        if (!busy_.load()) scroll_.to_end();
        execute_slash_command(composer_.take_command());
        return;
    }
    if (!composer_.empty() && lacks_key()) return;
    Prompt prompt = composer_.take();
    if (prompt.empty()) return;
    if (busy_.load()) {
        waiting_.add(std::move(prompt));
        if (cancel_requested_.load()) steer_requested_ = true;  // for the next turn, because this one stops
        return;
    }
    scroll_.to_end();  // where the answer will be
    if (!ctx_.agent) {
        add_user_item(trim(prompt.text), tui_image_labels(prompt.images));
        return;
    }
    start_turn_worker(trim(prompt.text), std::move(prompt.images));
}

// ---------------------------------------------------------------------------
// Frame Layout & Painting
// ---------------------------------------------------------------------------

// Everything the user should be able to read before answering.
std::vector<StyledLine> TuiApp::permission_preview_lines(int w) const {
    const PermissionRequest& req = active_perm_req_;
    const CellStyle plain = make_style(theme_.fg, theme_.code_bg);
    const std::string target = sanitize_terminal_preview(req.target);
    const std::string summary = sanitize_terminal_preview(req.summary);
    const std::string details = sanitize_terminal_preview(req.details);
    std::vector<StyledLine> out;
    auto add = [&](std::vector<StyledLine> lines) {
        for (auto& l : lines) out.push_back(std::move(l));
    };
    // The header and the line below it are cut at the edge, so repeat here what doesn't fit there.
    const int header_room = w - display_width("⚠ Allow " + sanitize_terminal_preview(req.tool_name)) - 4;
    if (display_width(summary) > w) add(render_plain_wrapped(summary, w, plain, true, theme_.code_bg));
    if (req.details != req.target &&
        (display_width(target) > header_room || target.find('\n') != std::string::npos)) {
        add(render_plain_wrapped(target, w, plain, true, theme_.code_bg));
    }
    if (!details.empty()) {
        const bool diff = details.find("@@") != std::string::npos || details.starts_with("---");
        add(diff ? render_unified_diff(details, w, theme_)
                 : render_plain_wrapped(details, w, plain, true, theme_.code_bg));
    }
    return out;
}

std::vector<std::pair<int, std::string>> TuiApp::permission_answer_rows(int w) const {
    const auto& rules = active_perm_req_.remember;
    std::string rule = sanitize_terminal_preview(describe_rules(rules));
    for (char& c : rule) {
        if (c == '\n' || c == '\t') c = ' ';
    }
    // A rule that is the command itself has already been read above.
    if (rules.size() == 1 && (rules[0].kind == ApprovalRule::Kind::Text ||
                              (rules[0].kind == ApprovalRule::Kind::Command && display_width(rule) > 40))) {
        rule = "exactly this command";
    }
    std::string session = "2. Yes, for this session";
    std::string always = "3. Yes, always in this project";
    if (!rules.empty()) {
        session += ": " + rule;
        always += ": " + rule;
    } else if (!active_perm_req_.cannot_remember.empty()) {
        session += " (not here: " + active_perm_req_.cannot_remember + ")";
        always += " (not here)";
    }
    const std::string texts[4] = {"1. Yes, allow once", session, always, "4. No, tell Proteus what to do"};
    std::vector<std::pair<int, std::string>> rows;
    for (int i = 0; i < 4; ++i) {
        bool first = true;
        for (const auto& line : render_plain_wrapped(texts[i], std::max(12, w), CellStyle{}, false, theme_.bg)) {
            std::string text;
            for (const auto& span : line.spans) text += span.text;
            rows.emplace_back(i, (first ? "" : "   ") + text);
            first = false;
        }
    }
    return rows;
}

int TuiApp::compute_permission_dock_height(int width, int max_h) const {
    if (perm_deny_typing_) {
        // top rule + header + prompt + input + bottom rule
        return std::min(max_h, 6);
    }
    if (perm_full_view_) return max_h;
    const int w = std::max(8, width - 4);
    // Rules above and below, header, answers and the line with the keys.
    int h = 4 + static_cast<int>(permission_answer_rows(w - 8).size());
    if (!active_perm_req_.summary.empty()) ++h;
    if (!composer_.text().empty()) ++h;
    const int lines = static_cast<int>(permission_preview_lines(std::max(6, w - 2)).size());
    const int room = std::min(10, std::max(1, max_h - h));
    h += lines <= room ? lines : room;
    return std::clamp(h, 7, std::max(7, max_h));
}

std::vector<StyledLine> TuiApp::empty_picker_text(int width) const {
    std::string text = "(no matching items)";
    if (picker_kind_ == PickerKind::History && picker_query_.empty()) text = "(none in this folder yet)";
    if (picker_kind_ == PickerKind::Mcp && picker_options_.empty()) {
        const std::string own = user_file("mcp.json");
        text = "Add servers to " + (own.empty() ? "./.proteus/mcp.json" : own);
    }
    return render_plain_wrapped(text, std::max(8, width), make_style(theme_.muted, theme_.panel_bg, kAttrItalic), true, theme_.panel_bg);
}

int TuiApp::compute_picker_dock_height(int max_h, int columns) const {
    if (picker_kind_ == PickerKind::McpAuthWait) {
        return std::clamp(6, 5, std::max(5, max_h));
    }
    int count = 0;
    for (const auto& o : picker_options_) {
        if (picker_shows(o)) ++count;
    }
    if (count == 0) count = static_cast<int>(empty_picker_text(columns - 4).size());
    if (picker_kind_ == PickerKind::History) count = history_rows_;
    int list_h = std::clamp(count, 1, 11);
    // top rule + header/filter + list + footer + bottom rule
    return std::clamp(list_h + 4, 5, std::max(5, max_h));
}

BackgroundTracker* TuiApp::tracker() const {
    if (ctx_.bg_tracker) return ctx_.bg_tracker;
    if (ctx_.agent) return ctx_.agent->bg_tracker();
    return nullptr;
}

bool TuiApp::has_active_auto_watcher() const {
    BackgroundTracker* tr = tracker();
    if (!tr) return false;
    for (const auto& s : tr->list_snapshots(/*include_dismissed=*/false)) {
        if (s.kind == BgItemKind::Watcher &&
            s.trigger_action == WatchTriggerAction::WakeTurn &&
            s.state == BgItemState::Running) {
            return true;
        }
    }
    return false;
}

void TuiApp::enqueue_auto_turn_event(const BgEvent& ev) {
    if (BackgroundTracker* tr = tracker(); tr && !ev.trigger_watcher_id.empty()) {
        auto snap = tr->get_snapshot(ev.trigger_watcher_id);
        if (!snap.ok() || snap.value->state == BgItemState::Cancelled) {
            return;
        }
    }
    if (pending_auto_turns_.size() >= kMaxPendingAutoTurns) {
        std::string dropped_id = pending_auto_turns_.front().watcher_id;
        pending_auto_turns_.pop_front();
        add_notice("Auto-turn queue full (" + std::to_string(kMaxPendingAutoTurns) +
                   "): dropped oldest queued trigger" +
                   (dropped_id.empty() ? "" : (" (" + dropped_id + ")")) + ".");
    }
    PendingAutoTurn pt;
    pt.prompt = ev.auto_turn_prompt;
    pt.watcher_id = ev.trigger_watcher_id;
    pt.session_id = ctx_.agent ? ctx_.agent->session_id() : "";
    pt.trigger_index = ev.trigger_index;
    pt.trigger_max = ev.trigger_max;
    pt.title = ev.title;
    pt.pause_on_user_input = ev.pause_on_user_input;
    pending_auto_turns_.push_back(std::move(pt));
}

bool TuiApp::auto_turn_denied_by_policy(const std::string& target,
                                        const std::string& summary,
                                        const std::string& prompt) const {
    if (ctx_.agent) {
        const auto& dt = ctx_.agent->config().disabled_tools;
        if (std::find(dt.begin(), dt.end(), "watch") != dt.end() ||
            std::find(dt.begin(), dt.end(), "watch:auto_turn") != dt.end()) {
            return true;
        }
    }
    if (!ctx_.permissions) return false;
    PermissionRequest base_req;
    base_req.tool_name = "watch";
    base_req.target = target;
    base_req.summary = "Watch " + target;
    bool base_locked_ask = false;
    PermissionEffect base_eff = ctx_.permissions->evaluate_with_meta(base_req, &base_locked_ask);
    if (base_eff == PermissionEffect::Deny ||
        (base_eff == PermissionEffect::Ask && base_locked_ask)) {
        return true;
    }
    PermissionRequest auto_req;
    auto_req.tool_name = "watch:auto_turn";
    auto_req.target = target + "@" + sha256_hex(prompt).substr(0, 12);
    auto_req.summary = summary;
    auto_req.details = prompt;
    bool auto_locked_ask = false;
    PermissionEffect auto_eff = ctx_.permissions->evaluate_with_meta(auto_req, &auto_locked_ask);
    return auto_eff == PermissionEffect::Deny ||
           (auto_eff == PermissionEffect::Ask && auto_locked_ask);
}

void TuiApp::maybe_launch_bg_wakeup() {
    BackgroundTracker* tr = tracker();
    if (!tr || !ctx_.agent) return;

    // Always drain auto-turn events into the bounded UI queue so they are never lost while
    // composing or streaming, WITHOUT stealing passive background events meant for run_turn().
    auto auto_evs = tr->drain_auto_turn_events();
    for (const auto& ev : auto_evs) {
        enqueue_auto_turn_event(ev);
    }

    bool can_wake_now = !busy_.load() && !perm_dock_active_ && !dry_run_dock_active_ &&
                        picker_kind_ == PickerKind::None &&
                        modal_kind_ == ModalKind::None &&
                        waiting_.empty() && composer_.text().empty();

    // Only drain passive background events when idle and able to wake immediately; otherwise
    // leave them in BackgroundTracker for AgentLoop::run_turn() to inject as <proteus-note>.
    if (can_wake_now && pending_auto_turns_.empty() && tr->has_pending_wakeup()) {
        auto passive_evs = tr->drain_pending_events(/*include_auto_turns=*/false);
        if (!passive_evs.empty()) {
            std::string note = BackgroundTracker::format_events_note(passive_evs);
            std::string headline = (passive_evs.size() == 1)
                                       ? ("⚡ Background update: " + passive_evs.front().title + " (" +
                                          bg_item_state_name(passive_evs.front().state) + ")")
                                       : ("⚡ " + std::to_string(passive_evs.size()) +
                                          " background update(s) ready — waking Proteus");
            add_notice(std::move(headline));
            start_turn_worker("[Reactive Background Notification]\n" + note +
                              "\n\nReview the background update(s) above and continue or report concisely.");
            return;
        }
    }

    // Prune any queued auto-turns from cancelled watchers or prior sessions before launching.
    std::string cur_sid = ctx_.agent->session_id();
    pending_auto_turns_.erase(
        std::remove_if(pending_auto_turns_.begin(), pending_auto_turns_.end(),
                       [&](const PendingAutoTurn& pt) {
                           if (!pt.session_id.empty() && pt.session_id != cur_sid) return true;
                           if (!pt.watcher_id.empty()) {
                               auto snap = tr->get_snapshot(pt.watcher_id);
                               if (!snap.ok() || snap.value->state == BgItemState::Cancelled) {
                                   return true;
                               }
                           }
                           return false;
                       }),
        pending_auto_turns_.end());

    if (auto_turns_paused_ || pending_auto_turns_.empty()) return;
    if (busy_.load() || perm_dock_active_ || dry_run_dock_active_ ||
        picker_kind_ != PickerKind::None ||
        modal_kind_ != ModalKind::None || !waiting_.empty()) {
        return;
    }
    if (pending_auto_turns_.front().pause_on_user_input && !composer_.text().empty()) {
        return;
    }

    PendingAutoTurn pt = std::move(pending_auto_turns_.front());
    pending_auto_turns_.pop_front();
    active_auto_turn_watcher_id_ = pt.watcher_id;
    (void)tr->set_watcher_paused(active_auto_turn_watcher_id_, true);
    std::string badge = "[auto " + std::to_string(pt.trigger_index) + "/" +
                        std::to_string(pt.trigger_max) + " · " + pt.watcher_id + "]";
    start_turn_worker(std::move(pt.prompt), {}, std::move(badge));
}

std::vector<BgItemSnapshot> TuiApp::collect_bg_tray_items(bool apply_filter) const {
    BackgroundTracker* tr = tracker();
    if (!tr) return {};
    auto all = tr->list_snapshots(/*include_dismissed=*/false);
    std::vector<BgItemSnapshot> out;
    out.reserve(all.size());
    for (auto& s : all) {
        if (apply_filter) {
            if (bg_tray_filter_ == BgTrayFilter::Subagents && s.kind != BgItemKind::Subagent) continue;
            if (bg_tray_filter_ == BgTrayFilter::Shells && s.kind != BgItemKind::Shell) continue;
            if (bg_tray_filter_ == BgTrayFilter::Watchers && s.kind != BgItemKind::Watcher) continue;
        }
        out.push_back(std::move(s));
    }
    // Keep active items on top (subagents -> shells -> watchers), newest first within same state.
    std::stable_sort(out.begin(), out.end(), [](const BgItemSnapshot& a, const BgItemSnapshot& b) {
        bool ar = (a.state == BgItemState::Running);
        bool br = (b.state == BgItemState::Running);
        if (ar != br) return ar;
        if (ar) {
            auto rank = [](BgItemKind k) {
                if (k == BgItemKind::Subagent) return 0;
                if (k == BgItemKind::Shell) return 1;
                return 2;
            };
            if (rank(a.kind) != rank(b.kind)) return rank(a.kind) < rank(b.kind);
        }
        return a.updated_at_ms > b.updated_at_ms;
    });
    return out;
}

void TuiApp::toggle_bg_tray(bool force_open) {
    if (force_open) {
        bg_tray_expanded_ = true;
    } else {
        bg_tray_expanded_ = !bg_tray_expanded_;
    }
    if (bg_tray_expanded_) {
        ac_open_ = false;
        auto items = collect_bg_tray_items(true);
        if (!items.empty()) {
            bg_tray_selected_ = std::clamp(bg_tray_selected_, 0, static_cast<int>(items.size()) - 1);
            bg_tray_selected_id_ = items[static_cast<size_t>(bg_tray_selected_)].id;
        }
    }
}

bool TuiApp::handle_bg_tray_event(const InputEvent& ev) {
    if (ev.kind != InputEvent::Kind::Key) return true;
    if (ev.key == KeyCode::Escape ||
        (ev.key == KeyCode::Char && (ev.mods & kModCtrl) && ev.text == "t")) {
        bg_tray_expanded_ = false;
        return true;
    }

    auto items = collect_bg_tray_items(true);
    if (!bg_tray_selected_id_.empty() && !items.empty()) {
        for (size_t i = 0; i < items.size(); ++i) {
            if (items[i].id == bg_tray_selected_id_) {
                bg_tray_selected_ = static_cast<int>(i);
                break;
            }
        }
    }
    if (!items.empty()) {
        bg_tray_selected_ = std::clamp(bg_tray_selected_, 0, static_cast<int>(items.size()) - 1);
    } else {
        bg_tray_selected_ = 0;
    }

    if (ev.key == KeyCode::Tab) {
        int next = (static_cast<int>(bg_tray_filter_) + 1) % 4;
        bg_tray_filter_ = static_cast<BgTrayFilter>(next);
        bg_tray_selected_ = 0;
        bg_tray_selected_id_.clear();
        return true;
    }
    if (ev.key == KeyCode::Up && !items.empty()) {
        bg_tray_selected_ = (bg_tray_selected_ + static_cast<int>(items.size()) - 1) %
                            static_cast<int>(items.size());
        bg_tray_selected_id_ = items[static_cast<size_t>(bg_tray_selected_)].id;
        return true;
    }
    if (ev.key == KeyCode::Down && !items.empty()) {
        bg_tray_selected_ = (bg_tray_selected_ + 1) % static_cast<int>(items.size());
        bg_tray_selected_id_ = items[static_cast<size_t>(bg_tray_selected_)].id;
        return true;
    }
    if (ev.key == KeyCode::Char && !(ev.mods & (kModCtrl | kModAlt))) {
        BackgroundTracker* tr = tracker();
        if (!tr) return true;
        if ((ev.text == "k" || ev.text == "x") && !items.empty()) {
            const auto& sel = items[static_cast<size_t>(bg_tray_selected_)];
            if (sel.state == BgItemState::Running) {
                (void)tr->cancel_item(sel.id);
                pending_auto_turns_.erase(
                    std::remove_if(pending_auto_turns_.begin(), pending_auto_turns_.end(),
                                   [&](const PendingAutoTurn& pt) {
                                       return pt.watcher_id == sel.id;
                                   }),
                    pending_auto_turns_.end());
                transient_status_ = "Cancelled " + sel.id;
            }
            return true;
        }
        if (ev.text == "d" && !items.empty()) {
            const auto& sel = items[static_cast<size_t>(bg_tray_selected_)];
            if (bg_state_is_terminal(sel.state)) {
                (void)tr->dismiss_item(sel.id);
                bg_tray_selected_id_.clear();
            }
            return true;
        }
        if (ev.text == "D") {
            size_t n = tr->dismiss_finished();
            bg_tray_selected_id_.clear();
            if (n > 0) transient_status_ = "Dismissed " + std::to_string(n) + " done";
            return true;
        }
        if (ev.text == "1") { bg_tray_filter_ = BgTrayFilter::All; bg_tray_selected_ = 0; return true; }
        if (ev.text == "2") { bg_tray_filter_ = BgTrayFilter::Subagents; bg_tray_selected_ = 0; return true; }
        if (ev.text == "3") { bg_tray_filter_ = BgTrayFilter::Shells; bg_tray_selected_ = 0; return true; }
        if (ev.text == "4") { bg_tray_filter_ = BgTrayFilter::Watchers; bg_tray_selected_ = 0; return true; }
    }
    return true;
}

void TuiApp::toggle_steps_strip() {
    if (steps_.empty()) return;
    if (steps_hidden_) {
        steps_hidden_ = false;
        steps_force_expanded_ = true;
    } else if (steps_force_expanded_) {
        steps_force_expanded_ = false;
        steps_hidden_ = true;
    } else {
        bool all_term = true;
        for (const auto& s : steps_) {
            if (s.status == StepStatus::Pending || s.status == StepStatus::InProgress) {
                all_term = false;
                break;
            }
        }
        if (all_term && !busy_.load()) {
            steps_force_expanded_ = true;
        } else {
            steps_hidden_ = true;
        }
    }
}

void TuiApp::set_steps_preview(std::vector<PlanStep> steps, std::string activity) {
    steps_ = std::move(steps);
    steps_hidden_ = false;
    steps_activity_ = std::move(activity);
    if (steps_.empty()) {
        steps_started_ms_ = 0;
        steps_finished_ms_ = 0;
    } else {
        if (steps_started_ms_ == 0) steps_started_ms_ = unix_now_ms();
        steps_finished_ms_ = 0;
    }
}

int TuiApp::compute_steps_strip_height(int max_h) const {
    if (max_h <= 0 || steps_.empty() || steps_hidden_) return 0;
    bool all_term = true;
    for (const auto& s : steps_) {
        if (s.status == StepStatus::Pending || s.status == StepStatus::InProgress) {
            all_term = false;
            break;
        }
    }
    if (all_term && !steps_force_expanded_) {
        return 1;  // Collapse to 1-line completion summary once all steps finish (never re-expand)
    }
    int desired = 1 + static_cast<int>(steps_.size());
    return std::clamp(desired, 1, std::min(max_h, 13));
}

int TuiApp::compute_bg_tray_height(int max_h) const {
    if (max_h <= 0) return 0;
    if (bg_tray_expanded_) {
        int desired = std::min(12, max_h);
        return std::max(std::min(7, max_h), desired);
    }
    auto items = collect_bg_tray_items(/*apply_filter=*/false);
    if (items.empty()) return 0;
    int cap = std::min(3, max_h);
    return std::min<int>(static_cast<int>(items.size()), cap);
}

void TuiApp::render_frame(CellBuffer& buf, int cols, int rows) {
    last_cols_ = cols;
    last_rows_ = rows;
    kitty_want_logo_ = false;
    drawn_waiting_for_pause_ = false;
    last_bg_tray_rect_ = Rect{};
    bg_tray_hitboxes_.clear();
    buf.resize(cols, rows);
    buf.clear(make_style(theme_.fg, theme_.bg));
    buf.set_cursor(0, 0, false);

    if (cols < 20 || rows < 6) {
        buf.put_text(0, 0, cols, "Proteus TUI (resize terminal)", make_style(theme_.accent, theme_.bg));
        return;
    }

    // Somebody who looks at a single row sees nothing else, until there is a question to answer.
    if (row_view_.is_open() && !has_dock()) {
        draw_row_view(buf, Rect{0, 0, cols, rows - 1});
        draw_status_bar(buf, Rect{0, rows - 1, cols, 1});
        if (modal_kind_ != ModalKind::None) draw_modal(buf, cols, rows);
        return;
    }

    int header_h = 0;  // Clean Claude Code / Agy layout: no redundant top bar
    int status_h = 1;
    bool effective_sidebar = show_sidebar_ && cols >= 92;
    int sidebar_w = effective_sidebar ? std::min(34, std::max(26, cols / 4)) : 0;
    int main_w = cols - sidebar_w;

    int max_dock_h = std::max(5, (rows - header_h - status_h) * 2 / 3);
    const bool any_waiting = !waiting_.empty();
    int queue_h = (!perm_dock_active_ && !dry_run_dock_active_ &&
                   picker_kind_ == PickerKind::None &&
                   any_waiting)
                      ? 1
                      : 0;
    if (waiting_on_screen_ && !any_waiting) waiting_left_ms_ = now_ms();
    waiting_on_screen_ = queue_h > 0;

    int dock_h = 3;
    if (perm_dock_active_) {
        dock_h = perm_full_view_ ? compute_permission_dock_height(main_w, std::max(7, rows - header_h - status_h - 1))
                                 : compute_permission_dock_height(main_w, std::min(max_dock_h, 24));
    } else if (dry_run_dock_active_) {
        dock_h = compute_dry_run_dock_height(main_w, std::min(max_dock_h, 18));
    } else if (picker_kind_ != PickerKind::None) {
        dock_h = compute_picker_dock_height(std::min(max_dock_h, 16), main_w);
    } else {
        composer_.set_columns(composer_columns(main_w));
        const int attach_h = composer_.images().empty() ? 0 : 1;
        dock_h = std::min(static_cast<int>(composer_.rows().size()) + attach_h + 2, std::max(4, rows / 3));
    }

    int avail_for_tray = std::max(0, rows - header_h - status_h - queue_h - dock_h - 3);
    int bg_tray_h = (!perm_dock_active_ && !dry_run_dock_active_ &&
                     picker_kind_ == PickerKind::None)
                        ? compute_bg_tray_height(std::min(avail_for_tray, bg_tray_expanded_ ? 13 : 3))
                        : 0;

    int avail_for_steps = std::max(0, rows - header_h - status_h - queue_h - dock_h - bg_tray_h - 4);
    int steps_h = (!perm_dock_active_ && !dry_run_dock_active_ &&
                   picker_kind_ == PickerKind::None)
                      ? compute_steps_strip_height(std::min(avail_for_steps, 13))
                      : 0;

    int body_y = header_h;
    int body_h = std::max(1, rows - header_h - steps_h - queue_h - dock_h - bg_tray_h - status_h);

    if (row_view_.is_open()) draw_row_view(buf, Rect{0, body_y, main_w, body_h});
    else draw_transcript(buf, Rect{0, body_y, main_w, body_h});
    if (effective_sidebar) {
        draw_sidebar(buf, Rect{main_w, body_y, sidebar_w, body_h});
    }

    int bottom_y = body_y + body_h;
    if (effective_sidebar) {
        buf.fill_rect(Rect{main_w, bottom_y, sidebar_w, steps_h + queue_h + dock_h + bg_tray_h},
                      make_style(theme_.fg, theme_.panel_bg));
        buf.draw_vline(main_w, bottom_y, steps_h + queue_h + dock_h + bg_tray_h,
                       make_style(theme_.border, theme_.panel_bg));
    }

    if (steps_h > 0) {
        draw_steps_strip(buf, Rect{0, bottom_y, main_w, steps_h});
        bottom_y += steps_h;
    }

    if (queue_h > 0) {
        draw_queue_strip(buf, Rect{0, bottom_y, main_w, queue_h});
        bottom_y += queue_h;
    }

    Rect dock_rect{0, bottom_y, main_w, dock_h};
    if (perm_dock_active_) {
        draw_permission_dock(buf, dock_rect);
    } else if (dry_run_dock_active_) {
        draw_dry_run_dock(buf, dock_rect);
    } else if (picker_kind_ != PickerKind::None) {
        draw_picker_dock(buf, dock_rect);
    } else {
        draw_composer(buf, dock_rect);
    }
    bottom_y += dock_h;

    if (bg_tray_h > 0) {
        Rect tray_rect{0, bottom_y, main_w, bg_tray_h};
        last_bg_tray_rect_ = tray_rect;
        if (bg_tray_expanded_) {
            draw_bg_tray_expanded(buf, tray_rect);
        } else {
            draw_bg_tray_compact(buf, tray_rect);
        }
    }

    draw_status_bar(buf, Rect{0, rows - 1, cols, status_h});

    if (ac_open_ && modal_kind_ == ModalKind::None && !perm_dock_active_ &&
        !dry_run_dock_active_ &&
        picker_kind_ == PickerKind::None) {
        draw_autocomplete_popup(buf, dock_rect);
        // Hide Kitty image if the autocomplete popup could reach the top welcome banner.
        int popup_top = dock_rect.y - std::min<int>(static_cast<int>(ac_items_.size()), 8) - 2;
        if (popup_top <= kitty_want_rect_.y + kitty_want_rect_.h) {
            kitty_want_logo_ = false;
        }
    }
    if (modal_kind_ != ModalKind::None) {
        kitty_want_logo_ = false;
        draw_modal(buf, cols, rows);
    }
}

void TuiApp::draw_header(CellBuffer& buf, Rect r) {
    CellStyle bg = make_style(theme_.fg, theme_.panel_bg);
    buf.fill_rect(r, bg);

    int x = r.x + 1;
    x += buf.put_text(x, r.y, r.w - 2, "◆ proteus", make_style(theme_.accent, theme_.panel_bg, kAttrBold));
    x += buf.put_text(x, r.y, r.w - x, " " + ctx_.version, make_style(theme_.muted, theme_.panel_bg));

    if (ctx_.agent) {
        std::string prov = ctx_.agent->config().provider_label() +
                           "/" + ctx_.agent->config().model;
        x += buf.put_text(x, r.y, r.w - x, "  ·  ", make_style(theme_.border, theme_.panel_bg));
        x += buf.put_text(x, r.y, r.w - x, truncate_display(prov, 36),
                          make_style(theme_.fg, theme_.panel_bg));
        if (!ctx_.agent->config().reasoning_effort.empty()) {
            x += buf.put_text(x, r.y, r.w - x,
                              " [" + ctx_.agent->config().reasoning_effort + "]",
                              make_style(theme_.accent, theme_.panel_bg));
        }
        std::string ws = basename_of(ctx_.agent->config().workspace_dir);
        if (!ws.empty()) {
            x += buf.put_text(x, r.y, r.w - x, "  ·  ", make_style(theme_.border, theme_.panel_bg));
            x += buf.put_text(x, r.y, r.w - x, truncate_display(ws, 20),
                              make_style(theme_.muted, theme_.panel_bg));
        }
    }

    // Right side: spinner + tokens + concise hints
    std::string right;
    if (busy_.load()) {
        right += std::string(kSpinnerFrames[spinner_tick_ % kSpinnerCount]) + " ";
    }
    if (total_tokens_in_ > 0 || total_tokens_out_ > 0) {
        std::string tok_in = "↑" + format_tokens(total_tokens_in_);
        std::string tok_out = " ↓" + format_tokens(total_tokens_out_) + "  ";
        std::string cache_part;
        if (total_tokens_cache_read_ > 0 && total_tokens_in_ > 0) {
            cache_part = " (" +
                         std::to_string(cache_hit_percent(total_tokens_cache_read_, total_tokens_in_)) +
                         "% cache)";
        }
        std::string with_cache = right + tok_in + cache_part + tok_out + "^P cmds  ^B sidebar";
        if (!cache_part.empty() && r.w - display_width(with_cache) - 1 > x + 1) {
            right += tok_in + cache_part + tok_out;
        } else {
            right += tok_in + tok_out;
        }
    }
    right += "^P cmds  ^B sidebar";

    int rw = display_width(right);
    if (r.w - rw - 1 > x + 1) {
        buf.put_text(r.x + r.w - rw - 1, r.y, rw, right,
                     make_style(busy_.load() ? theme_.accent : theme_.muted, theme_.panel_bg));
    }
}

void TuiApp::ensure_item_lines(const TranscriptItem& it, int content_w, bool next_is_tool) const {
    uint32_t spin = it.running ? (spinner_tick_ % kSpinnerCount) : 0;
    if (it.cached_width == content_w &&
        it.cached_expanded == it.expanded &&
        it.cached_running == it.running &&
        it.cached_is_error == it.is_error &&
        it.cached_next_is_tool == next_is_tool &&
        it.cached_text_len == it.text.size() &&
        it.cached_reasoning_len == it.reasoning.size() &&
        it.cached_output_len == it.tool_output.size() &&
        it.cached_diff_len == it.diff_preview.size() &&
        (!it.running || it.cached_spinner_frame == spin)) {
        return;
    }

    it.cached_width = content_w;
    it.cached_expanded = it.expanded;
    it.cached_running = it.running;
    it.cached_is_error = it.is_error;
    it.cached_next_is_tool = next_is_tool;
    it.cached_text_len = it.text.size();
    it.cached_reasoning_len = it.reasoning.size();
    it.cached_output_len = it.tool_output.size();
    it.cached_diff_len = it.diff_preview.size();
    it.cached_spinner_frame = spin;
    it.cached_card_rel_line = -1;
    it.cached_lines.clear();
    it.cached_cut_lines.clear();

    auto& out = it.cached_lines;
    auto blank_line = [&]() {
        StyledLine sl;
        sl.has_line_bg = true;
        sl.line_bg = theme_.bg;
        out.push_back(std::move(sl));
    };

    // Claude Code-style user prompt: subtle surface band (or bold accent prompt on native terminal bg)
    if (it.kind == TranscriptItem::Kind::User) {
        if (!it.badge.empty()) {
            StyledLine badge_row;
            badge_row.has_line_bg = true;
            badge_row.line_bg = theme_.surface;
            badge_row.spans.push_back(StyledSpan{"   ", make_style(theme_.accent, theme_.surface)});
            badge_row.spans.push_back(
                StyledSpan{it.badge, make_style(theme_.accent, theme_.surface, kAttrBold)});
            out.push_back(std::move(badge_row));
        }
        if (!it.image_labels.empty()) {
            StyledLine img_row;
            img_row.has_line_bg = true;
            img_row.line_bg = theme_.surface;
            img_row.spans.push_back(StyledSpan{"   ", make_style(theme_.accent, theme_.surface)});
            for (size_t ii = 0; ii < it.image_labels.size(); ++ii) {
                if (ii > 0) img_row.spans.push_back(StyledSpan{" ", make_style(theme_.muted, theme_.surface)});
                img_row.spans.push_back(
                    StyledSpan{it.image_labels[ii], make_style(theme_.accent, theme_.surface, kAttrBold)});
            }
            out.push_back(std::move(img_row));
        }
        uint8_t user_attr = theme_.surface.is_default() ? kAttrBold : kAttrNone;
        std::string display_text = (!it.text.empty() || it.image_labels.empty())
                                       ? it.text
                                       : "(attached image)";
        auto body = render_plain_wrapped(display_text, std::max(4, content_w - 3),
                                         make_style(theme_.fg, theme_.surface, user_attr),
                                         true, theme_.surface);
        if (body.empty()) body.push_back(StyledLine{});
        for (size_t k = 0; k < body.size(); ++k) {
            StyledLine row;
            row.has_line_bg = true;
            row.line_bg = theme_.surface;
            if (k == 0) {
                row.spans.push_back(StyledSpan{" ❯ ", make_style(theme_.accent, theme_.surface, kAttrBold)});
            } else {
                row.spans.push_back(StyledSpan{"   ", make_style(theme_.accent, theme_.surface)});
            }
            for (auto& sp : body[k].spans) row.spans.push_back(std::move(sp));
            out.push_back(std::move(row));
        }
        blank_line();
        return;
    }

    // Claude Code-style assistant message: inline thinking summary (`● ... · summary`) + clean `● ` prose
    if (it.kind == TranscriptItem::Kind::Assistant) {
        bool emitted_reasoning = false;
        if (!it.reasoning.empty()) {
            std::string_view rsv = it.reasoning;
            while (!rsv.empty() && (rsv.front() == '\n' || rsv.front() == '\r' ||
                                    rsv.front() == ' ' || rsv.front() == '\t')) {
                rsv.remove_prefix(1);
            }
            while (!rsv.empty() && (rsv.back() == '\n' || rsv.back() == '\r' ||
                                    rsv.back() == ' ' || rsv.back() == '\t')) {
                rsv.remove_suffix(1);
            }
            if (!rsv.empty()) {
                int body_w = std::max(6, content_w - 2);
                auto rmd = render_markdown(rsv, body_w, theme_, theme_.bg);
                while (!rmd.empty() && rmd.front().spans.empty()) rmd.erase(rmd.begin());
                while (!rmd.empty() && rmd.back().spans.empty()) rmd.pop_back();
                if (!rmd.empty()) {
                    emitted_reasoning = true;
                    it.cached_card_rel_line = static_cast<int>(out.size());
                    constexpr size_t kMaxCollapsedSummaryLines = 4;
                    bool thinking_now = it.running && it.text.empty();
                    bool truncated = (!it.expanded && rmd.size() > kMaxCollapsedSummaryLines);

                    size_t start_k = 0;
                    size_t end_k = rmd.size();
                    if (truncated) {
                        if (thinking_now) {
                            start_k = rmd.size() - kMaxCollapsedSummaryLines;
                            while (start_k + 1 < end_k && rmd[start_k].spans.empty()) ++start_k;
                        } else {
                            end_k = kMaxCollapsedSummaryLines;
                            while (end_k > start_k + 1 && rmd[end_k - 1].spans.empty()) --end_k;
                        }
                    }

                    std::string rlead = thinking_now
                                            ? std::string(kSpinnerFrames[spin]) + " "
                                            : "● ";
                    Rgb rlead_col = thinking_now ? theme_.accent : theme_.fg;
                    uint8_t rlead_attr = thinking_now ? kAttrBold : kAttrNone;

                    for (size_t k = start_k; k < end_k; ++k) {
                        StyledLine row;
                        row.has_line_bg = rmd[k].has_line_bg;
                        row.line_bg = rmd[k].line_bg;
                        if (k == start_k) {
                            row.spans.push_back(
                                StyledSpan{rlead, make_style(rlead_col, row.line_bg, rlead_attr)});
                        } else {
                            row.spans.push_back(StyledSpan{"  ", make_style(theme_.fg, row.line_bg)});
                        }
                        for (auto& sp : rmd[k].spans) row.spans.push_back(std::move(sp));
                        out.push_back(std::move(row));
                    }

                    std::string suffix;
                    if (thinking_now) {
                        suffix = " · thinking";
                    } else if (truncated) {
                        size_t hidden = rmd.size() - end_k;
                        suffix = "… · summary (+" + std::to_string(hidden) + " lines)";
                    } else {
                        suffix = " · summary";
                    }

                    auto& last_row = out.back();
                    int last_w = 0;
                    for (const auto& sp : last_row.spans) last_w += display_width(sp.text);
                    if (last_w + display_width(suffix) <= content_w) {
                        last_row.spans.push_back(
                            StyledSpan{suffix, make_style(theme_.muted, last_row.line_bg)});
                    } else {
                        StyledLine srow;
                        srow.has_line_bg = true;
                        srow.line_bg = theme_.bg;
                        std::string_view sv = suffix;
                        if (sv.starts_with(" ")) sv.remove_prefix(1);
                        srow.spans.push_back(StyledSpan{"  ", make_style(theme_.fg, theme_.bg)});
                        srow.spans.push_back(
                            StyledSpan{std::string(sv), make_style(theme_.muted, theme_.bg)});
                        out.push_back(std::move(srow));
                    }
                    if (truncated && !thinking_now) it.cached_cut_lines.push_back(static_cast<int>(out.size()) - 1);
                }
            }
        }

        if (!it.text.empty()) {
            if (emitted_reasoning) blank_line();
            // Code starts at the edge of the window, so that selecting it with the mouse copies nothing else.
            auto md = render_markdown(it.text, std::max(6, content_w - 2), theme_, theme_.bg, content_w + 1);
            std::string lead = it.running
                                   ? std::string(kSpinnerFrames[spin]) + " "
                                   : "● ";
            Rgb lead_col = it.running ? theme_.accent : theme_.success;
            for (size_t k = 0; k < md.size(); ++k) {
                StyledLine row;
                row.has_line_bg = md[k].has_line_bg;
                row.line_bg = md[k].line_bg;
                row.is_code = md[k].is_code && k > 0;
                if (k == 0) {
                    row.spans.push_back(StyledSpan{lead, make_style(lead_col, row.line_bg, kAttrBold)});
                } else if (!row.is_code) {
                    row.spans.push_back(StyledSpan{"  ", make_style(theme_.fg, row.line_bg)});
                }
                for (auto& sp : md[k].spans) row.spans.push_back(std::move(sp));
                out.push_back(std::move(row));
            }
        } else if (it.running && !emitted_reasoning) {
            StyledLine waiting;
            waiting.has_line_bg = true;
            waiting.line_bg = theme_.bg;
            waiting.spans.push_back(StyledSpan{
                std::string(kSpinnerFrames[spin]) + " ",
                make_style(theme_.accent, theme_.bg, kAttrBold)});
            const std::string pause = pause_text();
            const std::string status =
                pause.empty() ? "Thinking…" : pause + (waiting_.empty() ? " (Esc cancels) · " : " · ") + pause_reason_;
            waiting.spans.push_back(StyledSpan{truncate_display(status, std::max(6, content_w - 2)),
                                               make_style(theme_.muted, theme_.bg, kAttrItalic)});
            out.push_back(std::move(waiting));
        }
        blank_line();
        return;
    }

    // Clean single-line Claude Code-style tool call row (click or Ctrl+O to expand)
    if (it.kind == TranscriptItem::Kind::ToolCard) {
        it.cached_card_rel_line = static_cast<int>(out.size());

        Rgb dot_col = it.running ? theme_.warning : (it.is_error ? theme_.error : theme_.success);
        std::string glyph = it.running
                                ? std::string(kSpinnerFrames[spin]) + " "
                                : (it.tool_name == "code_exec" ? "⚡ "
                                   : (it.tool_name == "subagent" ? "◈ " : "● "));
        if (!it.running && it.tool_name == "code_exec" && !it.is_error) {
            dot_col = theme_.accent;
        }

        std::string arg_sum = summarize_tool_args(it.tool_name, it.tool_args);
        constexpr const char* kInBackground = "  → background";
        int max_sum = std::max(8, content_w - display_width(it.tool_name) - 12 -
                                      (it.in_background ? display_width(kInBackground) - 3 : 0));

        StyledLine hdr;
        hdr.has_line_bg = true;
        hdr.line_bg = theme_.bg;
        hdr.spans.push_back(StyledSpan{glyph, make_style(dot_col, theme_.bg, kAttrBold)});
        hdr.spans.push_back(StyledSpan{it.tool_name, make_style(theme_.fg, theme_.bg, kAttrBold)});
        if (!arg_sum.empty() && arg_sum != "{}") {
            hdr.spans.push_back(StyledSpan{"(", make_style(theme_.border, theme_.bg)});
            hdr.spans.push_back(StyledSpan{truncate_display(arg_sum, max_sum),
                                           make_style(theme_.muted, theme_.bg)});
            hdr.spans.push_back(StyledSpan{")", make_style(theme_.border, theme_.bg)});
        }
        if (it.in_background) {
            hdr.spans.push_back(StyledSpan{kInBackground, make_style(theme_.muted, theme_.bg)});
        } else if (!it.running) {
            hdr.spans.push_back(StyledSpan{it.is_error ? "  ✖" : "  ✓",
                                           make_style(it.is_error ? theme_.error : theme_.success, theme_.bg)});
        }
        if (it.typed) {
            const char* state = it.running                       ? (waiting_.empty() ? "  Esc stops it" : "")
                                : it.decision_label == "deny" ? "  not run"
                                                              : "  added to the conversation";
            hdr.spans.push_back(StyledSpan{state, make_style(theme_.muted, theme_.bg)});
        }
        hdr.spans.push_back(StyledSpan{it.expanded ? " ▾" : " ▸",
                                       make_style(theme_.border, theme_.bg)});
        out.push_back(std::move(hdr));

        if (it.expanded) {
            for (RowPart& part : tool_row_parts(it, std::max(4, content_w - 4), theme_)) {
                const int note = cut_row_part(part, theme_);
                if (note >= 0) it.cached_cut_lines.push_back(static_cast<int>(out.size()) + note);
                for (auto& line : part.lines) {
                    StyledLine row;
                    row.has_line_bg = true;
                    row.line_bg = line.line_bg;
                    row.spans.push_back(StyledSpan{"  │ ", make_style(theme_.border, line.line_bg)});
                    for (auto& sp : line.spans) row.spans.push_back(std::move(sp));
                    out.push_back(std::move(row));
                }
            }
        }
        if (it.running) {
            for (std::string_view rest = it.live_output; !rest.empty();) {
                const size_t len = std::min(rest.find('\n'), rest.size());
                StyledLine row;
                row.has_line_bg = true;
                row.line_bg = theme_.bg;
                row.spans.push_back(StyledSpan{"  │ ", make_style(theme_.border, theme_.bg)});
                row.spans.push_back(StyledSpan{truncate_display(rest.substr(0, len), std::max(4, content_w - 4)),
                                               make_style(theme_.muted, theme_.bg)});
                out.push_back(std::move(row));
                rest.remove_prefix(std::min(len + 1, rest.size()));
            }
        }
        if (!next_is_tool || it.expanded) {
            blank_line();
        }
        return;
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
        if (!it.details.empty()) {
            const CellStyle style = make_style(theme_.muted, theme_.bg);
            it.cached_card_rel_line = static_cast<int>(out.size());
            StyledLine header{{{it.expanded ? "  ▾ The provider's answer" : "  ▸ The provider's answer  (Ctrl+O)", style}}, true, theme_.bg};
            out.push_back(std::move(header));
            if (it.expanded) {
                for (auto& line : render_plain_wrapped(it.details, std::max(4, content_w - 4), style, true, theme_.bg)) {
                    line.spans.insert(line.spans.begin(), StyledSpan{"    ", style});
                    out.push_back(std::move(line));
                }
            }
        }
        blank_line();
    }
}

namespace {

bool is_exploration_item_kind(const TranscriptItem& it, const ShellContext& shell) {
    if (it.running || it.is_error || it.in_background) return false;
    if (it.kind == TranscriptItem::Kind::Assistant) {
        return it.text.empty() && !it.reasoning.empty();
    }
    if (it.typed) return false;
    if (it.kind == TranscriptItem::Kind::ToolCard) {
        if (it.tool_name == "read" || it.tool_name == "grep" || it.tool_name == "glob" ||
            it.tool_name == "tool_search" || it.tool_name == "web_fetch") {
            return true;
        }
        // A script can write files and call anything, so its row stays in view unless it only read.
        if (it.tool_name == "code_exec") return it.only_read;
        if (it.tool_name == "shell") {
            if (it.only_read) return true;
            std::string cmd;
            if (yyjson_doc* d = yyjson_read(it.tool_args.c_str(), it.tool_args.size(), 0)) {
                yyjson_val* cv = yyjson_obj_get(yyjson_doc_get_root(d), "command");
                if (yyjson_is_str(cv)) cmd = yyjson_get_str(cv);
                yyjson_doc_free(d);
            }
            return !cmd.empty() && is_readonly_shell_command(cmd, shell);
        }
    }
    return false;
}

std::string format_exploration_group_summary(const std::vector<TranscriptItem>& items,
                                             size_t start,
                                             size_t end) {
    int reads = 0, greps = 0, globs = 0, searches = 0, code_execs = 0, fetches = 0, shells = 0,
        thoughts = 0;
    for (size_t i = start; i < end && i < items.size(); ++i) {
        const auto& it = items[i];
        if (it.kind == TranscriptItem::Kind::Assistant) {
            ++thoughts;
        } else if (it.kind == TranscriptItem::Kind::ToolCard) {
            if (it.tool_name == "read") ++reads;
            else if (it.tool_name == "grep") ++greps;
            else if (it.tool_name == "glob") ++globs;
            else if (it.tool_name == "tool_search") ++searches;
            else if (it.tool_name == "code_exec") ++code_execs;
            else if (it.tool_name == "web_fetch") ++fetches;
            else if (it.tool_name == "shell") ++shells;
        }
    }
    std::string out;
    auto append_part = [&](int n, const char* singular, const char* plural) {
        if (n <= 0) return;
        if (!out.empty()) out += " · ";
        out += std::to_string(n) + " " + (n == 1 ? singular : plural);
    };
    append_part(reads, "read", "reads");
    append_part(greps, "grep", "greps");
    append_part(globs, "glob", "globs");
    append_part(searches, "search", "searches");
    append_part(code_execs, "code_exec", "code_exec");
    append_part(fetches, "fetch", "fetches");
    append_part(shells, "shell", "shells");
    append_part(thoughts, "thought", "thoughts");
    return out;
}

}  // namespace

void TuiApp::build_transcript_lines(int content_w,
                                    std::vector<const StyledLine*>& out,
                                    std::vector<CardHitbox>& card_hits_out,
                                    std::vector<TranscriptRow>& rows_out) const {
    group_header_lines_.clear();
    const ShellContext shell =
        ctx_.agent ? shell_context_for("", ctx_.agent->config().shell) : ShellContext{};

    auto emit_single = [&](size_t idx, bool next_is_tool) {
        const auto& it = items_[idx];
        ensure_item_lines(it, content_w, next_is_tool);
        rows_out.push_back(TranscriptRow{idx, false, static_cast<int>(out.size())});
        const int start = static_cast<int>(out.size());
        if (it.cached_card_rel_line >= 0) {
            // Without the empty line at the end
            int count = static_cast<int>(it.cached_lines.size()) - it.cached_card_rel_line;
            if (count > 1 && it.cached_lines.back().spans.empty()) --count;
            card_hits_out.push_back(CardHitbox{start + it.cached_card_rel_line, idx, false, 0, count});
            for (const int line : it.cached_cut_lines) card_hits_out.push_back(CardHitbox{start + line, idx, false, 0, 1, true});
        }
        for (const auto& ln : it.cached_lines) {
            out.push_back(&ln);
        }
    };

    for (size_t idx = 0; idx < items_.size();) {
        if (!all_expanded_ && is_exploration_item_kind(items_[idx], shell)) {
            size_t run_end = idx;
            int tool_count = 0;
            bool any_child_expanded = false;
            while (run_end < items_.size() && is_exploration_item_kind(items_[run_end], shell)) {
                if (items_[run_end].kind == TranscriptItem::Kind::ToolCard) ++tool_count;
                if (items_[run_end].expanded) any_child_expanded = true;
                ++run_end;
            }
            if ((run_end - idx) >= 2 && tool_count >= 1) {
                bool grp_open =
                    any_child_expanded || (expanded_group_starts_.count(idx) > 0);
                std::string summary = format_exploration_group_summary(items_, idx, run_end);

                StyledLine hdr;
                hdr.has_line_bg = true;
                hdr.line_bg = theme_.bg;
                hdr.spans.push_back(
                    StyledSpan{grp_open ? "▾ " : "▸ ", make_style(theme_.accent, theme_.bg, kAttrBold)});
                hdr.spans.push_back(
                    StyledSpan{"Explored", make_style(theme_.fg, theme_.bg, kAttrBold)});
                std::string hint = grp_open ? "" : "  (Ctrl+O)";
                int avail = std::max(8, content_w - 12 - static_cast<int>(hint.size()));
                if (!summary.empty()) {
                    hdr.spans.push_back(StyledSpan{"  ", make_style(theme_.muted, theme_.bg)});
                    hdr.spans.push_back(StyledSpan{truncate_display(summary, avail),
                                                   make_style(theme_.muted, theme_.bg)});
                }
                if (!hint.empty() && content_w >= 36) {
                    hdr.spans.push_back(StyledSpan{hint, make_style(theme_.border, theme_.bg)});
                }

                card_hits_out.push_back(CardHitbox{static_cast<int>(out.size()), idx, true, run_end});
                rows_out.push_back(TranscriptRow{idx, true, static_cast<int>(out.size())});
                group_header_lines_.push_back(std::move(hdr));
                out.push_back(&group_header_lines_.back());

                if (!grp_open) {
                    StyledLine blank;
                    blank.has_line_bg = true;
                    blank.line_bg = theme_.bg;
                    group_header_lines_.push_back(std::move(blank));
                    out.push_back(&group_header_lines_.back());
                } else {
                    for (size_t k = idx; k < run_end; ++k) {
                        bool next_is_tool =
                            (k + 1 < run_end &&
                             items_[k + 1].kind == TranscriptItem::Kind::ToolCard);
                        emit_single(k, next_is_tool);
                    }
                }
                idx = run_end;
                continue;
            }
        }

        bool next_is_tool = (idx + 1 < items_.size() &&
                             items_[idx + 1].kind == TranscriptItem::Kind::ToolCard &&
                             (all_expanded_ || !is_exploration_item_kind(items_[idx + 1], shell)));
        emit_single(idx, next_is_tool);
        ++idx;
    }
}

void TuiApp::draw_transcript(CellBuffer& buf, Rect r) {
    last_transcript_rect_ = r;
    last_transcript_h_ = r.h;
    card_hitboxes_.clear();
    new_output_y_ = -1;
    buf.fill_rect(r, make_style(theme_.fg, theme_.bg));

    if (items_.empty()) {
        // Clean top-anchored welcome banner with folded-ribbon P mark (adapts to dark & light terminals)
        int x = r.x + 2;
        int w = std::max(10, r.w - 4);
        int y = r.y + 1;
        int y_end = r.y + r.h - 1;

        bool show_icon = (w >= 66 && (y_end - y) >= 6);
        int tx = x;
        int tw = w;
        if (show_icon && kitty_logo_enabled_) {
            int logo_rows = 5;
            int logo_cols = 7;
            if (kitty_cell_px_w_ > 0 && kitty_cell_px_h_ > 0) {
                double px_h = static_cast<double>(logo_rows * kitty_cell_px_h_);
                double px_w = px_h * (119.0 / 180.0);
                logo_cols = std::clamp(
                    static_cast<int>(px_w / static_cast<double>(kitty_cell_px_w_) + 0.99), 5, 12);
            }
            if (modal_kind_ == ModalKind::None) {
                kitty_want_logo_ = true;
                kitty_want_rect_ = Rect{x, y, logo_cols, logo_rows};
            }
            tx = x + logo_cols + 2;
            tw = std::max(10, w - (logo_cols + 2));
        } else if (show_icon) {
            // Omit bold so solid ribbon fg matches kAttrReverse crease bg pixel-for-pixel.
            CellStyle ribbon = make_style(theme_.fg, theme_.bg);
            // Reversed (fg=ribbon, bg=muted) draws the crease glyph in muted over a solid ribbon cell,
            // working identically in both default terminal themes (dark/light) and Truecolor themes.
            CellStyle crease = make_style(theme_.fg, theme_.muted, kAttrReverse);
            int ix = x;
            // 8x6 folded-ribbon "P" using only Unicode Block Elements (U+2580–U+259F)
            // so terminals like Windows Terminal render crisp cell-aligned edges with no font fallback.
            // Row 0: top-left bevel, vertical top fold crease, rounded top bar
            buf.put_text(ix + 0, y + 0, 2, "▗█", ribbon);
            buf.put_text(ix + 2, y + 0, 1, "▎", crease);
            buf.put_text(ix + 3, y + 0, 5, "████▖", ribbon);
            // Row 1: slender 2-col stem, open counter, rounded inner & outer right arch
            buf.put_text(ix + 0, y + 1, 2, "██", ribbon);
            buf.put_text(ix + 5, y + 1, 3, "▝█▙", ribbon);
            // Row 2: stem + right arch with horizontal tuck crease along bottom edge
            buf.put_text(ix + 0, y + 2, 2, "██", ribbon);
            buf.put_text(ix + 6, y + 2, 2, "▁▁", crease);
            // Row 3: lower bar with bottom-right bevel
            buf.put_text(ix + 0, y + 3, 8, "███████▘", ribbon);
            // Row 4: lower stem foot with subtle top fold shadow
            buf.put_text(ix + 0, y + 4, 2, "▔▔", crease);
            // Row 5: lower stem foot base
            buf.put_text(ix + 0, y + 5, 2, "██", ribbon);
            tx = x + 11;
            tw = std::max(10, w - 11);
        }

        if (y < y_end) {
            int dx = buf.put_text(tx, y, tw, show_icon ? "proteus" : "◆ proteus",
                                  make_style(theme_.accent, theme_.bg, kAttrBold));
            buf.put_text(tx + dx, y++, tw - dx, " " + ctx_.version + "  ·  universal APE agent harness",
                         make_style(theme_.muted, theme_.bg));
        }
        std::string indent = show_icon ? "" : "  ";
        if (ctx_.agent && y < y_end) {
            std::string pm = ctx_.agent->config().provider_label() + "/" + ctx_.agent->config().model;
            std::string eff = ctx_.agent->config().reasoning_effort.empty()
                                  ? "default"
                                  : ctx_.agent->config().reasoning_effort;
            std::string mode = ctx_.permissions ? approval_mode_name(ctx_.permissions->mode()) : "auto";
            buf.put_text(tx, y++, tw,
                         truncate_display(indent + pm + "  ·  effort: " + eff + "  ·  mode: " + mode, tw),
                         make_style(theme_.fg, theme_.bg));
            if (const std::string note = provider_note(ctx_.choice, ctx_.agent->config()); !note.empty() && y < y_end) {
                buf.put_text(tx, y++, tw, truncate_display(indent + note, tw), make_style(theme_.muted, theme_.bg));
            }
        }
        if (y < y_end) {
            size_t sk_cnt = ctx_.overlay ? ctx_.overlay->list_skills().size() : 0;
            size_t mcp_cnt = ctx_.mcp ? ctx_.mcp->configs().size() : 0;
            size_t mcp_conn = 0;
            if (ctx_.mcp && mcp_cnt > 0) {
                for (const auto& [_, ms] : ctx_.mcp->status_snapshot()) {
                    if (ms.state == McpServerState::Connected) ++mcp_conn;
                }
            }
            size_t pl_cnt = ctx_.hooks ? ctx_.hooks->loaded_plugins().size() : 0;
            size_t inst_cnt = ctx_.agent ? ctx_.agent->instruction_paths().size() : 0;
            std::string ws = ctx_.agent ? ctx_.agent->config().workspace_dir : "";
            std::string mcp_label = mcp_cnt == 0
                                        ? "0 MCP"
                                        : (std::to_string(mcp_conn) + "/" + std::to_string(mcp_cnt) + " MCP");
            std::string meta = indent + (ws.empty() ? std::string("") : (ws + "  ·  ")) +
                               std::to_string(sk_cnt) + " skill(s) · " +
                               std::to_string(inst_cnt) + " AGENTS.md · " +
                               mcp_label + " · " +
                               std::to_string(pl_cnt) + " plugin(s)";
            buf.put_text(tx, y++, tw, truncate_display(meta, tw), make_style(theme_.muted, theme_.bg));
        }
        ++y;
        if (!key_help_.missing.empty()) {
            const int in = static_cast<int>(indent.size());
            draw_key_help(buf, Rect{tx + in, y, tw - in, y_end - y}, key_help_, theme_);
            scroll_ = {};
            return;
        }
        if (y < y_end) {
            buf.put_text(tx, y++, tw,
                         truncate_display(indent + "/help · /model · /provider · /effort · /mode · /mcp · @file", tw),
                         make_style(theme_.accent, theme_.bg));
        }
        if (y < y_end) {
            buf.put_text(tx, y++, tw,
                         truncate_display(indent + "Enter send · Ctrl+J newline · Esc stop · ^P palette · ^B sidebar", tw),
                         make_style(theme_.muted, theme_.bg));
        }
        scroll_ = {};
        return;
    }

    int pad_top = (r.h >= 4) ? 1 : 0;
    int avail_h = std::max(1, r.h - pad_top);
    last_transcript_h_ = avail_h;

    int content_w = std::max(8, r.w - 3);
    std::vector<const StyledLine*> lines;
    std::vector<CardHitbox> card_hits;
    std::vector<TranscriptRow> rows;
    build_transcript_lines(content_w, lines, card_hits, rows);
    const int selected = find_row(card_hits, selected_row_);

    size_t content = items_.size();
    for (const auto& it : items_) {
        content += it.text.size() + it.reasoning.size() + it.tool_output.size() + it.live_output.size();
    }
    const int total_lines = static_cast<int>(lines.size());
    const int first_line = scroll_.place(std::move(rows), total_lines, content_w, avail_h, content);
    int text_h = avail_h;
    if (scroll_.has_new_output() && avail_h >= 3) {
        const std::string marker = "↓ new output · End";
        --text_h;
        new_output_y_ = r.y + pad_top + text_h;
        buf.put_text(r.x + 1 + std::max(0, (content_w - display_width(marker)) / 2), new_output_y_, content_w, marker,
                     make_style(theme_.accent, theme_.bg, kAttrBold));
    }
    for (int row = 0; row < text_h; ++row) {
        int li = first_line + row;
        if (li >= total_lines) break;
        const StyledLine& line = *lines[static_cast<size_t>(li)];
        const int margin = line.is_code ? 0 : 1;
        draw_styled_line(buf, r.x + margin, r.y + pad_top + row, content_w + 1 - margin, line, theme_.bg);
        for (const auto& ch : card_hits) {
            if (ch.screen_y == li) {
                card_hitboxes_.push_back(ch);
                card_hitboxes_.back().screen_y = r.y + pad_top + row;
            }
        }
    }
    bool selection_in_view = false;
    for (int row = 0; selected >= 0 && row < text_h; ++row) {
        const CardHitbox& sel = card_hits[static_cast<size_t>(selected)];
        const int line = first_line + row;
        if (line < sel.screen_y || line >= sel.screen_y + sel.lines) continue;
        selection_in_view = true;
        buf.set_cell(r.x, r.y + pad_top + row, "▌", 1, make_style(theme_.accent, theme_.bg));
    }
    if (!selection_in_view) selected_row_ = {};

    // Where we are, if not everything fits. It's a color without a character, and not next to code, because selecting
    // text with the mouse copies everything up to the last column with something in it.
    if (total_lines > avail_h && avail_h >= 3) {
        const int thumb_h = std::max(1, (avail_h * avail_h) / total_lines);
        const int thumb_y = first_line * std::max(1, avail_h - thumb_h) / scroll_.last_top();
        for (int row = thumb_y; row < std::min(thumb_y + thumb_h, avail_h); ++row) {
            if (row < text_h && lines[static_cast<size_t>(first_line + row)]->is_code) continue;
            buf.set_cell(r.x + r.w - 1, r.y + pad_top + row, " ", 1, make_style(theme_.border, theme_.bg, kAttrReverse));
        }
    }
}

std::vector<TuiApp::CardHitbox> TuiApp::openable_rows() const {
    std::vector<const StyledLine*> lines;
    std::vector<CardHitbox> hits;
    std::vector<TranscriptRow> rows;
    build_transcript_lines(std::max(8, last_transcript_rect_.w - 3), lines, hits, rows);
    std::erase_if(hits, [](const CardHitbox& hit) { return hit.cut_note; });
    return hits;
}

int TuiApp::find_row(const std::vector<CardHitbox>& rows, RowId id) {
    int found = -1;
    for (size_t i = 0; id.item != RowId::kNone && i < rows.size(); ++i) {
        const CardHitbox& row = rows[i];
        if (row.cut_note) continue;
        if (row.item_index == id.item && row.is_group == id.group) return static_cast<int>(i);
        // It has become part of a group, or its group is gone.
        if (row.item_index <= id.item && id.item < (row.is_group ? row.group_end : row.item_index + 1)) found = static_cast<int>(i);
    }
    return found;
}

// If some of them leave something out, the lowest of those.
int TuiApp::row_in_view(const std::vector<CardHitbox>& rows) const {
    int lowest = -1, cut = -1;
    for (size_t i = 0; i < rows.size(); ++i) {
        const CardHitbox& row = rows[i];
        if (row.screen_y >= scroll_.top() + scroll_.height()) break;
        lowest = static_cast<int>(i);
        const bool in_view = row.screen_y + row.lines > scroll_.top();
        if (in_view && !row.is_group && !items_[row.item_index].cached_cut_lines.empty()) cut = lowest;
    }
    return cut >= 0 ? cut : lowest;
}

void TuiApp::select_row(int step) {
    const auto rows = openable_rows();
    int at = find_row(rows, selected_row_);
    at = at < 0 ? row_in_view(rows) : std::clamp(at + step, 0, static_cast<int>(rows.size()) - 1);
    if (at < 0) return;
    const CardHitbox& row = rows[static_cast<size_t>(at)];
    selected_row_ = {row.item_index, row.is_group};
    scroll_.show(row.screen_y, row.lines);
}

// The selected row, or the one that somebody most likely wants to see more of.
void TuiApp::open_row() {
    const auto rows = openable_rows();
    int at = find_row(rows, selected_row_);
    if (at < 0) at = row_in_view(rows);
    if (at >= 0) open_row(rows[static_cast<size_t>(at)]);
}

void TuiApp::open_row(const CardHitbox& row) {
    viewed_row_ = {row.item_index, row.is_group};
    // After a failure, the end is what matters.
    row_view_.open(row.item_index, row.is_group ? row.group_end : row.item_index + 1, !row.is_group && items_[row.item_index].is_error);
}

void TuiApp::handle_row_view(const InputEvent& ev) {
    const RowView::Choice choice = row_view_.handle(ev);
    if (choice == RowView::Choice::None) return;
    const auto rows = openable_rows();
    const int at = find_row(rows, viewed_row_);
    if (choice != RowView::Choice::Close) {
        const int next = at + (choice == RowView::Choice::Previous ? -1 : 1);
        if (at >= 0 && next >= 0 && next < static_cast<int>(rows.size())) open_row(rows[static_cast<size_t>(next)]);
        return;
    }
    row_view_.close();
    // Without a selection, the transcript is where it was.
    if (at >= 0 && selected_row_.item != RowId::kNone) {
        selected_row_ = viewed_row_;
        scroll_.show(rows[static_cast<size_t>(at)].screen_y, rows[static_cast<size_t>(at)].lines);
    }
}

void TuiApp::draw_row_view(CellBuffer& buf, Rect r) {
    const auto rows = openable_rows();
    const int at = find_row(rows, viewed_row_);
    if (at < 0) return;
    const CardHitbox& row = rows[static_cast<size_t>(at)];
    const TranscriptItem& it = items_[row.item_index];
    std::string title = it.kind == TranscriptItem::Kind::Notice ? "The provider's answer" : "Thoughts";
    if (row.is_group) {
        title = "Explored  " + format_exploration_group_summary(items_, row.item_index, row.group_end);
    } else if (it.kind == TranscriptItem::Kind::ToolCard) {
        const std::string arguments = summarize_tool_args(it.tool_name, it.tool_args);
        title = it.tool_name + (arguments.empty() || arguments == "{}" ? "" : "(" + arguments + ")");
    }
    row_view_.draw(buf, r, theme_, items_, title, std::to_string(at + 1) + " of " + std::to_string(rows.size()));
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
        ApprovalMode mode = ctx_.permissions ? ctx_.permissions->mode() : ApprovalMode::Auto;
        Rgb mcol = (mode == ApprovalMode::Yolo) ? theme_.warning
                   : (mode == ApprovalMode::Ask ? theme_.success : theme_.accent);
        buf.put_text(x, y++, w, std::string("mode: ") + approval_mode_name(mode),
                     make_style(mcol, theme_.panel_bg));
    }
    if (ctx_.agent && y < y_end) {
        std::string eff = ctx_.agent->config().reasoning_effort.empty()
                              ? "default"
                              : ctx_.agent->config().reasoning_effort;
        buf.put_text(x, y++, w, "effort: " + eff, make_style(theme_.muted, theme_.panel_bg));
    }
    if (y < y_end) {
        bool sb = ctx_.permissions && ctx_.permissions->sandbox_enabled();
        buf.put_text(x, y++, w, std::string("sandbox: ") + os_sandbox_label(sb),
                     make_style(theme_.muted, theme_.panel_bg));
    }
    if (y < y_end) {
        const size_t msgs = ctx_.agent ? ctx_.agent->message_count() : 0;
        buf.put_text(x, y++, w, "msgs: " + std::to_string(msgs) +
                                    "  tok: " + format_tokens(total_tokens_in_ + total_tokens_out_),
                     make_style(theme_.muted, theme_.panel_bg));
    }
    if (const int64_t size = ctx_.agent ? ctx_.agent->context_size() : 0; size > 0 && y < y_end) {
        buf.put_text(x, y++, w, "ctx: " + context_meter(size, ctx_.agent->context_limit()),
                     make_style(theme_.muted, theme_.panel_bg));
    }
    if (total_tokens_cache_read_ > 0 && total_tokens_in_ > 0 && y < y_end) {
        buf.put_text(x, y++, w,
                     "cache: " +
                         std::to_string(cache_hit_percent(total_tokens_cache_read_, total_tokens_in_)) +
                         "% (" + format_tokens(total_tokens_cache_read_) + ")",
                     make_style(theme_.muted, theme_.panel_bg));
    }
    ++y;

    const std::vector<std::string> instructions = ctx_.agent ? ctx_.agent->instruction_paths() : std::vector<std::string>{};
    if (!instructions.empty() && y < y_end) {
        section("INSTRUCTIONS");
        for (const auto& path : instructions) {
            if (y >= y_end) break;
            buf.put_text(x, y++, w, "• " + truncate_display(basename_of(path), w - 2),
                         make_style(theme_.fg, theme_.panel_bg));
        }
        ++y;
    }

    section("MCP SERVERS");
    if (!ctx_.mcp || ctx_.mcp->configs().empty()) {
        if (y < y_end) buf.put_text(x, y++, w, "(none configured)", make_style(theme_.muted, theme_.panel_bg));
    } else {
        auto snaps = ctx_.mcp->status_snapshot();
        for (const auto& [name, cfg] : ctx_.mcp->configs()) {
            if (y >= y_end) break;
            McpServerStatus ms;
            if (auto it = snaps.find(name); it != snaps.end()) ms = it->second;
            const char* icon = "○ ";
            auto icon_col = theme_.muted;
            auto text_col = theme_.muted;
            std::string suffix;
            switch (ms.state) {
                case McpServerState::Connected:
                    icon = "● ";
                    icon_col = theme_.success;
                    text_col = theme_.fg;
                    suffix = " (" + std::to_string(ms.tool_count) + ")";
                    break;
                case McpServerState::Connecting:
                    icon = "◐ ";
                    icon_col = theme_.warning;
                    suffix = " …";
                    break;
                case McpServerState::AuthRequired:
                    icon = "◌ ";
                    icon_col = theme_.warning;
                    suffix = " [auth]";
                    break;
                case McpServerState::Error:
                    icon = "✕ ";
                    icon_col = theme_.error;
                    suffix = " [err]";
                    break;
                default:
                    break;
            }
            buf.put_text(x, y, 2, icon, make_style(icon_col, theme_.panel_bg));
            buf.put_text(x + 2, y++, w - 2, truncate_display(name + suffix, w - 2),
                         make_style(text_col, theme_.panel_bg));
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

    if (BackgroundTracker* tr = tracker(); tr && y < y_end) {
        auto items = tr->list_snapshots(/*include_dismissed=*/false);
        if (!items.empty()) {
            section("BACKGROUND");
            int shown = 0;
            for (const auto& s : items) {
                if (y >= y_end || shown >= 6) break;
                const char* icon = (s.state == BgItemState::Running) ? "● "
                                   : (s.state == BgItemState::Completed ? "✓ "
                                      : (s.state == BgItemState::Failed ? "✗ " : "⊘ "));
                Rgb col = (s.state == BgItemState::Running)
                              ? (s.kind == BgItemKind::Subagent ? theme_.accent : theme_.warning)
                              : (s.state == BgItemState::Completed ? theme_.success
                                 : (s.state == BgItemState::Failed ? theme_.error : theme_.muted));
                std::string ktag = (s.kind == BgItemKind::Subagent) ? "◈ "
                                   : (s.kind == BgItemKind::Watcher ? "◎ " : "$ ");
                int iw = buf.put_text(x, y, 3, icon, make_style(col, theme_.panel_bg));
                buf.put_text(x + iw, y++, w - iw, truncate_display(ktag + s.title, w - iw),
                             make_style(theme_.fg, theme_.panel_bg));
                ++shown;
            }
        }
    } else if (ctx_.shell_tasks && y < y_end) {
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

void TuiApp::draw_steps_strip(CellBuffer& buf, Rect r) {
    buf.fill_rect(r, make_style(theme_.fg, theme_.bg));
    if (steps_.empty() || r.h <= 0) return;

    size_t total = steps_.size();
    size_t done_n = 0;
    bool has_in_progress = false;
    bool has_pending = false;
    bool has_failed = false;
    int first_active_idx = -1;
    for (size_t i = 0; i < total; ++i) {
        switch (steps_[i].status) {
            case StepStatus::Done:
            case StepStatus::Skipped:
                ++done_n;
                break;
            case StepStatus::InProgress:
                has_in_progress = true;
                if (first_active_idx < 0) first_active_idx = static_cast<int>(i);
                break;
            case StepStatus::Failed:
                has_failed = true;
                if (first_active_idx < 0) first_active_idx = static_cast<int>(i);
                break;
            case StepStatus::Pending:
                has_pending = true;
                if (first_active_idx < 0) first_active_idx = static_cast<int>(i);
                break;
        }
    }

    bool has_open = has_in_progress || has_pending;
    bool active_now = busy_.load() && has_open;
    int64_t now = unix_now_ms();
    int64_t elapsed_ms = 0;
    if (steps_started_ms_ > 0) {
        int64_t end_ms = (active_now || steps_finished_ms_ == 0) ? now : steps_finished_ms_;
        elapsed_ms = std::max<int64_t>(0, end_ms - steps_started_ms_);
    }
    std::string elapsed_str = format_bg_elapsed(elapsed_ms);

    // Header row:
    //   ⣿  4/6 steps · <live thinking/activity>                                      1s
    int y = r.y;
    int x = r.x + 1;
    std::string lead;
    Rgb lead_col = theme_.fg;
    if (active_now) {
        lead = std::string(kSpinnerFrames[spinner_tick_ % kSpinnerCount]) + " ";
        lead_col = theme_.fg;
    } else if (has_failed) {
        lead = "✗ ";
        lead_col = theme_.error;
    } else if (done_n == total) {
        lead = "✓ ";
        lead_col = theme_.success;
    } else {
        lead = "● ";
        lead_col = theme_.warning;
    }

    int ew = display_width(elapsed_str);
    int right_x = std::max(r.x + 14, r.x + r.w - ew - 1);

    x += buf.put_text(x, y, 3, lead, make_style(lead_col, theme_.bg, kAttrBold));
    std::string count_lbl = std::to_string(done_n) + "/" + std::to_string(total) + " steps";
    x += buf.put_text(x, y, std::max(0, right_x - x), count_lbl,
                      make_style(theme_.muted, theme_.bg));

    std::string live;
    if (active_now) {
        live = pause_until_ms_ > 0 ? pause_text() : !steps_activity_.empty() ? steps_activity_ : transient_status_;
    } else if (!has_open && done_n == total) {
        live = "Done";
    } else if (has_failed) {
        live = "Stopped with failure · ^G expand/hide";
    } else if (has_open) {
        live = "Paused · ^G expand/hide";
    }
    if (!live.empty() && right_x - x > 6) {
        x += buf.put_text(x, y, 3, " · ", make_style(theme_.border, theme_.bg));
        int avail = std::max(0, right_x - x - 2);
        buf.put_text(x, y, avail, truncate_display(live, avail),
                     make_style(theme_.muted, theme_.bg));
    }
    if (right_x > r.x + 6) {
        buf.put_text(right_x, y, ew, elapsed_str, make_style(theme_.muted, theme_.bg));
    }

    if (r.h <= 1) return;

    // Checklist rows with `└ ` on the first step row, indented cleanly underneath.
    int max_rows = r.h - 1;
    int start_idx = 0;
    if (static_cast<int>(total) > max_rows && first_active_idx >= 0) {
        int desired_top = first_active_idx - (max_rows / 2);
        start_idx = std::clamp(desired_top, 0, static_cast<int>(total) - max_rows);
    }

    for (int row = 0; row < max_rows && start_idx + row < static_cast<int>(total); ++row) {
        const auto& s = steps_[static_cast<size_t>(start_idx + row)];
        int sy = r.y + 1 + row;
        int sx = r.x + 1;
        if (row == 0) {
            sx += buf.put_text(sx, sy, 3, "└ ", make_style(theme_.border, theme_.bg));
        } else {
            sx += buf.put_text(sx, sy, 3, "  ", make_style(theme_.border, theme_.bg));
        }

        const char* glyph = "○ ";
        Rgb gcol = theme_.muted;
        Rgb tcol = theme_.muted;
        uint8_t tattr = kAttrNone;
        switch (s.status) {
            case StepStatus::Done:
                glyph = "✓ ";
                gcol = theme_.success;
                tcol = theme_.muted;
                break;
            case StepStatus::InProgress:
                glyph = "● ";
                gcol = theme_.warning;
                tcol = theme_.warning;
                tattr = kAttrBold;
                break;
            case StepStatus::Pending:
                glyph = "○ ";
                gcol = theme_.muted;
                tcol = theme_.muted;
                break;
            case StepStatus::Failed:
                glyph = "✗ ";
                gcol = theme_.error;
                tcol = theme_.error;
                tattr = kAttrBold;
                break;
            case StepStatus::Skipped:
                glyph = "⊘ ";
                gcol = theme_.muted;
                tcol = theme_.muted;
                tattr = kAttrDim;
                break;
        }
        sx += buf.put_text(sx, sy, 3, glyph, make_style(gcol, theme_.bg, kAttrBold));
        int tw = std::max(4, r.x + r.w - sx - 1);
        buf.put_text(sx, sy, tw, truncate_display(s.title, tw),
                     make_style(tcol, theme_.bg, tattr));
    }
}

void TuiApp::draw_queue_strip(CellBuffer& buf, Rect r) {
    buf.fill_rect(r, make_style(theme_.fg, theme_.surface));
    const size_t count = waiting_.size();
    const std::string preview = waiting_.preview();
    std::string left = " ↳ Waiting" + (count > 1 ? " (" + std::to_string(count) + ")" : "") + ": ";
    std::string right = "  Esc take back · ^S send now ";
    int rw = display_width(right);
    int lw = buf.put_text(r.x, r.y, r.w, left, make_style(theme_.accent, theme_.surface, kAttrBold));
    int avail = std::max(4, r.w - lw - rw);
    buf.put_text(r.x + lw, r.y, avail, truncate_display(preview, avail),
                 make_style(theme_.fg, theme_.surface));
    if (r.w > lw + rw + 6) {
        buf.put_text(r.x + r.w - rw, r.y, rw, right, make_style(theme_.muted, theme_.surface));
    }
}

// The end of the draft, in a dialog or a form. While that waits for a pause, the cursor is there.
void TuiApp::draw_draft(CellBuffer& buf, int x, int y, int w, bool waiting) const {
    const std::string last = sanitize_terminal_preview(composer_.text().substr(composer_.text().rfind('\n') + 1));
    const int cap = std::max(4, w - 9);
    const int lw = buf.put_text(x, y, 7, "Draft: ", make_style(theme_.muted, theme_.panel_bg));
    const int tw = buf.put_text(x + lw, y, cap, display_end(last, cap), make_style(waiting ? theme_.fg : theme_.muted, theme_.panel_bg));
    if (waiting) buf.set_cursor(std::min(x + w - 1, x + lw + tw), y, true);
}

void TuiApp::draw_permission_dock(CellBuffer& buf, Rect r) {
    buf.fill_rect(r, make_style(theme_.fg, theme_.panel_bg));
    buf.draw_hline(r.x, r.y, r.w, make_style(theme_.warning, theme_.panel_bg));
    if (r.h >= 2) {
        buf.draw_hline(r.x, r.y + r.h - 1, r.w, make_style(theme_.warning, theme_.panel_bg));
    }

    int x = r.x + 2;
    int w = std::max(8, r.w - 4);
    int y = r.y + 1;
    int y_end = r.y + r.h - 1;

    std::string safe_tool = sanitize_terminal_preview(active_perm_req_.tool_name);
    std::string safe_target = sanitize_terminal_preview(active_perm_req_.target);
    std::string safe_summary = sanitize_terminal_preview(active_perm_req_.summary);

    if (y < y_end) {
        int tw = buf.put_text(x, y, w, "⚠ Allow " + safe_tool,
                              make_style(theme_.warning, theme_.panel_bg, kAttrBold));
        if (!safe_target.empty() && tw + 2 < w) {
            buf.put_text(x + tw, y, w - tw, "  " + truncate_display(safe_target, w - tw - 2),
                         make_style(theme_.fg, theme_.panel_bg));
        }
        ++y;
    }

    if (perm_deny_typing_) {
        if (y < y_end) {
            buf.put_text(x, y++, w, "Tell Proteus what to do instead (Enter send · Esc back):",
                         make_style(theme_.muted, theme_.panel_bg));
        }
        if (y < y_end) {
            int pw = buf.put_text(x, y, 4, "❯ ", make_style(theme_.warning, theme_.panel_bg, kAttrBold));
            buf.put_text(x + pw, y, std::max(1, w - pw), truncate_display(perm_deny_feedback_, std::max(1, w - pw)),
                         make_style(theme_.fg, theme_.panel_bg));
            int cx = std::min(x + w - 1, x + pw + display_width(perm_deny_feedback_));
            buf.set_cursor(cx, y, true);
        }
        return;
    }

    const bool waiting = waiting_for_typing_pause();
    drawn_waiting_for_pause_ = waiting;
    const auto answers = permission_answer_rows(w - 8);
    const bool draft = !composer_.text().empty();
    // Kept free at the bottom: the answers, the draft and the line with the keys.
    const int below = static_cast<int>(answers.size()) + (draft ? 1 : 0) + 1;

    if (!safe_summary.empty() && y < y_end - below) {
        buf.put_text(x, y++, w, truncate_display(safe_summary, w),
                     make_style(theme_.muted, theme_.panel_bg));
    }

    // The command, diff or script, and how much of it doesn't fit.
    const auto lines = permission_preview_lines(std::max(6, w - 2));
    const int total = static_cast<int>(lines.size());
    int room = std::max(0, y_end - below - y);
    perm_max_scroll_ = std::max(0, total - std::max(1, room - 1));
    perm_scroll_ = perm_full_view_ ? std::clamp(perm_scroll_, 0, perm_max_scroll_) : 0;
    const bool cut = total > room;
    const int shown = cut ? std::max(0, room - 1) : total;
    for (int k = 0; k < shown && perm_scroll_ + k < total; ++k) {
        const StyledLine& line = lines[static_cast<size_t>(perm_scroll_ + k)];
        buf.put_text(x, y, 2, "│ ", make_style(theme_.border, line.line_bg));
        draw_styled_line(buf, x + 2, y, std::max(4, w - 2), line, line.line_bg);
        ++y;
    }
    if (cut && y < y_end) {
        std::string note;
        if (perm_full_view_) {
            note = "lines " + std::to_string(perm_scroll_ + 1) + "–" +
                   std::to_string(std::min(total, perm_scroll_ + shown)) + " of " + std::to_string(total) +
                   "  ·  ↑/↓ scroll";
        } else {
            const int hidden = total - shown;
            note = "… " + std::to_string(hidden) + (hidden == 1 ? " more line" : " more lines") +
                   "  ·  v shows all of it";
        }
        buf.put_text(x, y++, w, truncate_display(note, w),
                     make_style(theme_.warning, theme_.panel_bg, kAttrBold));
    }
    if (perm_full_view_) y = std::max(y, y_end - below);

    const bool can_save = !active_perm_req_.remember.empty();
    const char* keys[4] = {"[y]", "[s]", "[a]", "[n]"};
    const Rgb colors[4] = {theme_.success, theme_.accent, theme_.warning, theme_.error};
    int previous = -1;
    for (const auto& [i, text] : answers) {
        if (y >= y_end) break;
        const bool available = !waiting && (can_save || i == 0 || i == 3);
        const bool sel = i == perm_selected_ && available;
        const bool use_rev = sel && theme_.selection_bg.is_default();
        const Rgb rbg = sel ? theme_.selection_bg : theme_.panel_bg;
        const Rgb ink = !available ? theme_.muted : sel ? colors[i] : theme_.fg;
        const uint8_t rev = use_rev ? kAttrReverse : kAttrNone;
        const uint8_t weight = available ? kAttrNone : kAttrDim;
        buf.fill_rect(Rect{x - 1, y, w + 2, 1}, make_style(ink, rbg, rev));
        const bool first = i != previous;
        previous = i;
        buf.put_text(x, y, 3, sel && first ? "❯ " : "  ", make_style(colors[i], rbg, kAttrBold | rev));
        buf.put_text(x + 2, y, std::max(4, w - 8), text,
                     make_style(ink, rbg, (sel ? kAttrBold : weight) | rev));
        if (first) {
            buf.put_text(r.x + r.w - 5, y, 3, keys[i],
                         make_style(use_rev ? colors[i] : theme_.muted, rbg, weight | rev));
        }
        ++y;
    }

    if (draft && y < y_end) draw_draft(buf, x, y++, w, waiting);
    if (y < y_end) {
        const char* hint = waiting           ? kTypingHint
                           : perm_full_view_ ? "Esc back  ·  y once  ·  s session  ·  a always  ·  n no, and say what to do"
                           : perm_selected_ == 2 && can_save ? "Enter saves this rule  ·  Esc no"
                                                             : "Enter confirms  ·  Esc no";
        buf.put_text(x, y, w, truncate_display(hint, w), make_style(theme_.muted, theme_.panel_bg));
    }
}

void TuiApp::draw_picker_dock(CellBuffer& buf, Rect r) {
    buf.fill_rect(r, make_style(theme_.fg, theme_.panel_bg));
    buf.draw_hline(r.x, r.y, r.w, make_style(theme_.accent, theme_.panel_bg));
    if (r.h >= 2) {
        buf.draw_hline(r.x, r.y + r.h - 1, r.w, make_style(theme_.accent, theme_.panel_bg));
    }

    int x = r.x + 2;
    int w = std::max(8, r.w - 4);
    int y = r.y + 1;
    int y_end = r.y + r.h - 1;

    if (picker_kind_ == PickerKind::McpAuthWait) {
        if (y < y_end) {
            buf.put_text(x, y++, w, "◆ " + picker_title_,
                         make_style(theme_.accent, theme_.panel_bg, kAttrBold));
        }
        if (y < y_end - 1) {
            const char* sp = kSpinnerFrames[spinner_tick_ % kSpinnerCount];
            std::string status = mcp_auth_status_.empty() ? "Waiting for browser authorization…"
                                                          : mcp_auth_status_;
            int sw = buf.put_text(x, y, 3, std::string(sp) + " ",
                                  make_style(theme_.warning, theme_.panel_bg, kAttrBold));
            buf.put_text(x + sw, y++, std::max(1, w - sw), truncate_display(status, std::max(1, w - sw)),
                         make_style(theme_.fg, theme_.panel_bg));
        }
        if (y < y_end - 1) {
            std::string sub = mcp_auth_url_.empty()
                                  ? "Opening your default browser…"
                                  : mcp_auth_url_;
            buf.put_text(x + 2, y++, std::max(1, w - 2), truncate_display(sub, std::max(1, w - 2)),
                         make_style(theme_.muted, theme_.panel_bg));
        }
        if (y_end - 1 >= r.y + 1) {
            buf.put_text(x, y_end - 1, w,
                         truncate_display("Complete sign-in in your browser  ·  Esc cancel", w),
                         make_style(theme_.muted, theme_.panel_bg));
        }
        return;
    }

    if (y < y_end) {
        int tw = buf.put_text(x, y, w, "◆ " + picker_title_,
                              make_style(theme_.accent, theme_.panel_bg, kAttrBold));
        int qx = x + tw + 2;
        if (qx + 4 < r.x + r.w - 2) {
            int pw = buf.put_text(qx, y, 3, "❯ ", make_style(theme_.muted, theme_.panel_bg));
            if (picker_query_.empty()) {
                buf.put_text(qx + pw, y, std::max(1, r.x + r.w - 2 - (qx + pw)), "type to filter…",
                             make_style(theme_.muted, theme_.panel_bg, kAttrItalic));
                buf.set_cursor(qx + pw, y, true);
            } else {
                buf.put_text(qx + pw, y, std::max(1, r.x + r.w - 2 - (qx + pw)), picker_query_,
                             make_style(theme_.fg, theme_.panel_bg));
                buf.set_cursor(std::min(r.x + r.w - 2, qx + pw + display_width(picker_query_)), y, true);
            }
        }
        ++y;
    }

    const std::vector<PickerOption> filtered = picker_matches();
    const bool history = picker_kind_ == PickerKind::History;

    int list_h = std::max(1, y_end - y - 1);
    int sel_idx = filtered.empty() ? 0 : std::clamp(picker_selected_, 0, static_cast<int>(filtered.size()) - 1);
    int start = 0;
    if (sel_idx >= list_h) start = sel_idx - list_h + 1;

    if (filtered.empty()) {
        for (const auto& line : empty_picker_text(w)) {
            if (y < y_end - 1) draw_styled_line(buf, x, y++, w, line, theme_.panel_bg);
        }
    } else {
        for (int row = 0; row < list_h && start + row < static_cast<int>(filtered.size()) && y < y_end - 1;
             ++row, ++y) {
            int idx = start + row;
            const auto& opt = filtered[static_cast<size_t>(idx)];
            bool sel = (idx == sel_idx);
            bool use_rev = sel && theme_.selection_bg.is_default();
            Rgb rbg = sel ? theme_.selection_bg : theme_.panel_bg;
            uint8_t rev = use_rev ? kAttrReverse : kAttrNone;
            buf.fill_rect(Rect{x - 1, y, w + 2, 1}, make_style(sel ? theme_.accent : theme_.fg, rbg, rev));
            buf.put_text(x, y, 2, sel ? "❯ " : "  ", make_style(theme_.accent, rbg, kAttrBold | rev));
            const std::string& ic = !opt.icon.empty() ? opt.icon : (opt.active ? std::string("● ") : std::string("  "));
            Rgb ic_col = theme_.muted;
            if (use_rev) {
                ic_col = theme_.accent;
            } else if (!opt.icon.empty()) {
                if (opt.icon_tone == 1) ic_col = theme_.success;
                else if (opt.icon_tone == 2) ic_col = theme_.warning;
                else if (opt.icon_tone == 3) ic_col = theme_.error;
                else ic_col = theme_.muted;
            } else {
                ic_col = theme_.success;
            }
            buf.put_text(x + 2, y, 2, ic, make_style(ic_col, rbg, kAttrBold | rev));
            int label_cap = history                                    ? w - 4
                            : picker_kind_ == PickerKind::Permissions ? std::max(12, w - 36)
                                                                      : std::min(34, std::max(12, w / 2));
            const std::string label = history ? composer_.line_of(found_prompts_[static_cast<size_t>(idx)], label_cap)
                                              : truncate_display(opt.label, label_cap);
            int lw = buf.put_text(x + 4, y, label_cap, label,
                                  make_style(sel ? theme_.accent : theme_.fg, rbg,
                                             (sel ? kAttrBold : kAttrNone) | rev));
            int rem = w - 4 - lw - 2;
            const std::string detail = opt.note + (opt.note.empty() || opt.detail.empty() ? "" : " · ") + opt.detail;
            if (rem > 4 && !detail.empty()) {
                buf.put_text(x + 4 + lw + 2, y, rem, truncate_display(detail, rem),
                             make_style(use_rev ? theme_.accent : theme_.muted, rbg, rev));
            }
        }
    }

    if (y_end - 1 >= r.y + 1) {
        std::string hint;
        if (picker_loading_note_.empty()) {
            hint = "↑/↓ navigate  ·  Enter select  ·  Esc cancel";
        } else if (picker_loading_note_.find("Esc") != std::string::npos) {
            hint = picker_loading_note_;
        } else {
            hint = picker_loading_note_ + "  ·  Esc cancel";
        }
        buf.put_text(x, y_end - 1, w, truncate_display(hint, w),
                     make_style(theme_.muted, theme_.panel_bg));
    }
}

void TuiApp::draw_composer(CellBuffer& buf, Rect r) {
    buf.fill_rect(r, make_style(theme_.fg, theme_.bg));
    Rgb rule_col = (modal_kind_ == ModalKind::None) ? theme_.border : theme_.surface;
    buf.draw_hline(r.x, r.y, r.w, make_style(rule_col, theme_.bg));
    if (r.h >= 2) {
        buf.draw_hline(r.x, r.y + r.h - 1, r.w, make_style(rule_col, theme_.bg));
        if (const std::string hint = composer_hint(); !hint.empty()) {
            buf.put_text(r.x + 2, r.y + r.h - 1, r.w - 4, " " + truncate_display(hint, r.w - 6) + " ",
                         make_style(theme_.warning, theme_.bg));
        }
    }

    int px = r.x + 1;
    int ix = r.x + 3;
    int iy = r.y + 1;
    int iw = composer_columns(r.w);
    int ih = std::max(1, r.h - 2);

    const auto& images = composer_.images();
    if (!images.empty() && ih >= 2) {
        int ax = r.x + 3;
        int ax_end = r.x + r.w - 1;
        for (size_t i = 0; i < images.size() && ax < ax_end - 4; ++i) {
            const auto& img = images[i];
            std::string chip = "[" + img.label + " · " + format_image_size(img.byte_size) + "]";
            if (i > 0) ax += buf.put_text(ax, iy, ax_end - ax, " ", make_style(theme_.muted, theme_.bg));
            ax += buf.put_text(ax, iy, ax_end - ax, truncate_display(chip, ax_end - ax),
                               make_style(theme_.accent, theme_.bg, kAttrBold));
        }
        std::string hint = "  Backspace remove";
        if (ax + display_width(hint) < ax_end) {
            buf.put_text(ax, iy, ax_end - ax, hint, make_style(theme_.muted, theme_.bg));
        }
        ++iy;
        --ih;
    }

    buf.put_text(px, iy, 2, "❯ ", make_style(theme_.accent, theme_.bg, kAttrBold));

    if (composer_.text().empty()) {
        std::string ph = busy_.load()
                             ? "Add a message…  (Enter with the next step · ^S right now · Esc stop)"
                             : (images.empty()
                                    ? "Ask Proteus anything…  (/help · /model · @file · !command · ^V/Alt+V paste image)"
                                    : "Add a message for the attached image(s), or press Enter to send…");
        buf.put_text(ix, iy, iw, truncate_display(ph, iw), make_style(theme_.muted, theme_.bg));
        if (modal_kind_ == ModalKind::None && !bg_tray_expanded_) {
            buf.set_cursor(ix, iy, true);
        }
        return;
    }

    const std::string_view text = composer_.text();
    const auto& rows = composer_.rows();
    const Composer::Place at = composer_.cursor_place();
    const size_t room = static_cast<size_t>(ih);
    // Scrolls no further than the cursor needs it.
    if (at.row >= composer_top_ + room) composer_top_ = at.row - room + 1;
    composer_top_ = std::min({composer_top_, at.row, rows.size() - std::min(rows.size(), room)});
    const size_t below = rows.size() - std::min(rows.size(), composer_top_ + room);

    for (size_t i = composer_top_; i < rows.size() - below; ++i) {
        const int y = iy + static_cast<int>(i - composer_top_);
        buf.put_text(ix, y, iw, text.substr(rows[i].start, rows[i].end - rows[i].start),
                     make_style(theme_.fg, theme_.bg));
        if (i == at.row && modal_kind_ == ModalKind::None && !bg_tray_expanded_) buf.set_cursor(ix + at.column, y, true);
    }

    const auto say_more = [&](const char* arrow, size_t count, int y) {
        if (count == 0) return;
        const std::string more =
            " " + std::string(arrow) + " " + std::to_string(count) + (count == 1 ? " more row " : " more rows ");
        buf.put_text(r.x + r.w - 2 - display_width(more), y, r.w, more, make_style(theme_.muted, theme_.bg));
    };
    say_more("↑", composer_top_, r.y);
    say_more("↓", below, r.y + r.h - 1);
}

void TuiApp::draw_bg_tray_compact(CellBuffer& buf, Rect r) {
    buf.fill_rect(r, make_style(theme_.fg, theme_.bg));
    auto items = collect_bg_tray_items(/*apply_filter=*/false);
    if (items.empty() || r.h <= 0) return;

    int64_t now = unix_now_ms();
    size_t max_rows = static_cast<size_t>(r.h);
    bool overflow = items.size() > max_rows;
    size_t show_count = overflow ? (max_rows > 1 ? max_rows - 1 : 1) : items.size();

    BackgroundTracker* tr = tracker();
    size_t pending_ev = tr ? tr->pending_event_count() : 0;

    for (size_t i = 0; i < show_count; ++i) {
        const auto& s = items[i];
        int y = r.y + static_cast<int>(i);
        bg_tray_hitboxes_.push_back(BgTrayHitbox{y, s.id});

        // Agy-style compact below-the-prompt row:
        //   ● [20:57:17] $ command...                                        running
        //   ⠋ [20:57:19] ◈ Researcher · turn 2 · grep src/tui               running · 12s
        //   ◎ [20:57:20] watch output bg_123 /READY/                        watching · 8s
        bool running = (s.state == BgItemState::Running);
        int64_t dur_ms = (running ? now : s.finished_at_ms) - s.started_at_ms;
        std::string dur = format_bg_elapsed(dur_ms);

        std::string dot;
        Rgb dot_col = theme_.warning;
        if (running) {
            if (s.kind == BgItemKind::Subagent) {
                dot = std::string(kSpinnerFrames[spinner_tick_ % kSpinnerCount]) + " ";
                dot_col = theme_.accent;
            } else if (s.kind == BgItemKind::Watcher) {
                dot = "◎ ";
                dot_col = theme_.accent;
            } else {
                dot = "● ";
                dot_col = theme_.warning;
            }
        } else if (s.state == BgItemState::Completed) {
            dot = (s.kind == BgItemKind::Watcher && s.trigger_count > 0) ? "⚡ " : "✓ ";
            dot_col = theme_.success;
        } else if (s.state == BgItemState::Failed) {
            dot = "✗ ";
            dot_col = theme_.error;
        } else {
            dot = "⊘ ";
            dot_col = theme_.muted;
        }

        std::string status_str;
        Rgb status_col = dot_col;
        if (running) {
            if (s.kind == BgItemKind::Watcher) {
                status_str = "watching";
            } else {
                status_str = "running";
            }
            if (dur_ms >= 2000) status_str += " · " + dur;
        } else if (s.state == BgItemState::Completed) {
            if (s.kind == BgItemKind::Watcher && s.trigger_count > 0) {
                status_str = "triggered · " + dur;
            } else {
                status_str = "done · " + dur;
            }
        } else if (s.state == BgItemState::Failed) {
            status_str = (s.kind == BgItemKind::Shell && s.exit_code >= 0)
                             ? ("exit " + std::to_string(s.exit_code))
                             : "failed";
        } else if (s.state == BgItemState::TimedOut) {
            status_str = "timed out";
        } else {
            status_str = "cancelled";
        }

        if (i == 0 && pending_ev > 0) {
            status_str = "● " + std::to_string(pending_ev) + " new · " + status_str;
        }

        std::string ts = format_wall_clock_hms(s.started_at_ms);
        std::string body;
        if (s.kind == BgItemKind::Shell) {
            std::string cmd = collapse_ws_one_line(s.command_or_prompt);
            body = "$" + (cmd.empty() ? s.title : cmd);
        } else if (s.kind == BgItemKind::Subagent) {
            body = "◈ " + s.title;
            if (!s.detail.empty()) body += " · " + collapse_ws_one_line(s.detail);
        } else {
            body = std::string("watch ") + watcher_kind_name(s.watcher_kind);
            if (s.trigger_action == WatchTriggerAction::WakeTurn) {
                body += " [AUTO " + std::to_string(s.auto_turns_dispatched) + "/" +
                        std::to_string(s.max_auto_turns) + "]";
            }
            body += " · " + s.title;
            if (!s.detail.empty()) body += " · " + collapse_ws_one_line(s.detail);
        }

        int sw = display_width(status_str);
        int right_x = std::max(r.x + 12, r.x + r.w - sw - 2);
        int x = r.x + 2;
        x += buf.put_text(x, y, 3, dot, make_style(dot_col, theme_.bg, kAttrBold));
        x += buf.put_text(x, y, 12, ts + " ", make_style(theme_.muted, theme_.bg));
        int body_w = std::max(4, right_x - x - 2);
        buf.put_text(x, y, body_w, truncate_display(body, body_w),
                     make_style(running ? theme_.fg : theme_.muted, theme_.bg));
        if (right_x > x) {
            buf.put_text(right_x, y, sw + 1, status_str,
                         make_style(status_col, theme_.bg, running ? kAttrNone : kAttrDim));
        }
    }

    if (overflow && max_rows >= 2) {
        int y = r.y + static_cast<int>(show_count);
        size_t hidden = items.size() - show_count;
        std::string more = "  … +" + std::to_string(hidden) + " more background item(s)";
        std::string hint = "^T / /tasks to inspect";
        int hw = display_width(hint);
        buf.put_text(r.x + 2, y, std::max(4, r.w - hw - 4), more,
                     make_style(theme_.muted, theme_.bg));
        if (r.w > hw + 10) {
            buf.put_text(r.x + r.w - hw - 2, y, hw, hint,
                         make_style(theme_.accent, theme_.bg));
        }
        bg_tray_hitboxes_.push_back(BgTrayHitbox{y, ""});
    }
}

void TuiApp::draw_bg_tray_expanded(CellBuffer& buf, Rect r) {
    buf.fill_rect(r, make_style(theme_.fg, theme_.panel_bg));
    buf.draw_hline(r.x, r.y, r.w, make_style(theme_.accent, theme_.panel_bg));
    if (r.h < 3) return;

    auto all_items = collect_bg_tray_items(/*apply_filter=*/false);
    auto items = collect_bg_tray_items(/*apply_filter=*/true);
    size_t active_n = 0, agents_n = 0, shells_n = 0, watchers_n = 0;
    for (const auto& s : all_items) {
        if (s.state == BgItemState::Running) ++active_n;
        if (s.kind == BgItemKind::Subagent) ++agents_n;
        else if (s.kind == BgItemKind::Shell) ++shells_n;
        else ++watchers_n;
    }

    // Header row with filter tabs
    int y = r.y + 1;
    int x = r.x + 2;
    x += buf.put_text(x, y, 28, "◈ Background Tasks",
                      make_style(theme_.accent, theme_.panel_bg, kAttrBold));
    x += buf.put_text(x, y, 4, "  ", make_style(theme_.muted, theme_.panel_bg));

    auto draw_tab = [&](BgTrayFilter f, const std::string& lbl) {
        bool sel = (bg_tray_filter_ == f);
        CellStyle st = sel ? make_style(theme_.accent, theme_.panel_bg, kAttrBold | kAttrUnderline)
                           : make_style(theme_.muted, theme_.panel_bg);
        x += buf.put_text(x, y, std::max(0, r.x + r.w - x - 14), lbl + "  ", st);
    };
    draw_tab(BgTrayFilter::All, "All(" + std::to_string(all_items.size()) + ")");
    draw_tab(BgTrayFilter::Subagents, "Agents(" + std::to_string(agents_n) + ")");
    draw_tab(BgTrayFilter::Shells, "Shells(" + std::to_string(shells_n) + ")");
    draw_tab(BgTrayFilter::Watchers, "Watchers(" + std::to_string(watchers_n) + ")");

    std::string hdr_right = std::to_string(active_n) + " active · Esc close";
    int hrw = display_width(hdr_right);
    if (r.x + r.w - hrw - 2 > x) {
        buf.put_text(r.x + r.w - hrw - 2, y, hrw, hdr_right,
                     make_style(theme_.muted, theme_.panel_bg));
    }

    int body_y = r.y + 2;
    int body_h = std::max(1, r.h - 3);
    int footer_y = r.y + r.h - 1;

    if (items.empty()) {
        buf.put_text(r.x + 2, body_y + body_h / 2, r.w - 4,
                     "No background shells, async subagents, or watchers match this filter.",
                     make_style(theme_.muted, theme_.panel_bg, kAttrItalic));
    } else {
        if (!bg_tray_selected_id_.empty()) {
            for (size_t i = 0; i < items.size(); ++i) {
                if (items[i].id == bg_tray_selected_id_) {
                    bg_tray_selected_ = static_cast<int>(i);
                    break;
                }
            }
        }
        int sel_idx = std::clamp(bg_tray_selected_, 0, static_cast<int>(items.size()) - 1);
        const auto& sel = items[static_cast<size_t>(sel_idx)];

        bool side_by_side = (r.w >= 92);
        int list_w = side_by_side ? std::clamp(r.w * 43 / 100, 32, 52) : r.w;
        int list_h = side_by_side ? body_h : std::max(2, body_h / 2);

        int start_idx = 0;
        if (sel_idx >= list_h) start_idx = sel_idx - list_h + 1;
        int64_t now = unix_now_ms();

        for (int row = 0; row < list_h && start_idx + row < static_cast<int>(items.size()); ++row) {
            int idx = start_idx + row;
            const auto& it = items[static_cast<size_t>(idx)];
            int ry = body_y + row;
            bg_tray_hitboxes_.push_back(BgTrayHitbox{ry, it.id});

            bool is_sel = (idx == sel_idx);
            bool use_rev = is_sel && theme_.selection_bg.is_default();
            Rgb rbg = is_sel ? theme_.selection_bg : theme_.panel_bg;
            uint8_t rev = use_rev ? kAttrReverse : kAttrNone;
            buf.fill_rect(Rect{r.x + 1, ry, list_w - 2, 1},
                          make_style(is_sel ? theme_.accent : theme_.fg, rbg, rev));

            bool running = (it.state == BgItemState::Running);
            int64_t dur_ms = (running ? now : it.finished_at_ms) - it.started_at_ms;
            std::string dur = format_bg_elapsed(dur_ms);
            std::string icon = running
                                   ? (it.kind == BgItemKind::Subagent
                                          ? std::string(kSpinnerFrames[spinner_tick_ % kSpinnerCount])
                                          : (it.kind == BgItemKind::Watcher ? "◎" : "●"))
                                   : (it.state == BgItemState::Completed ? "✓"
                                      : (it.state == BgItemState::Failed ? "✗" : "⊘"));
            Rgb icol = running ? (it.kind == BgItemKind::Subagent ? theme_.accent : theme_.warning)
                               : (it.state == BgItemState::Completed ? theme_.success
                                  : (it.state == BgItemState::Failed ? theme_.error : theme_.muted));
            std::string kind_badge = (it.kind == BgItemKind::Subagent) ? "◈ "
                                     : (it.kind == BgItemKind::Watcher ? "◎ " : "$ ");
            if (it.kind == BgItemKind::Watcher &&
                it.trigger_action == WatchTriggerAction::WakeTurn) {
                kind_badge += "[AUTO " + std::to_string(it.auto_turns_dispatched) + "/" +
                              std::to_string(it.max_auto_turns) + "] ";
            }
            int cx = r.x + 2;
            cx += buf.put_text(cx, ry, 2, icon + " ", make_style(icol, rbg, kAttrBold | rev));
            int dw = display_width(dur);
            int title_w = std::max(4, (r.x + list_w - 2) - cx - dw - 2);
            buf.put_text(cx, ry, title_w, truncate_display(kind_badge + it.title, title_w),
                         make_style(is_sel ? theme_.accent : theme_.fg, rbg,
                                    (is_sel ? kAttrBold : kAttrNone) | rev));
            buf.put_text(r.x + list_w - 2 - dw, ry, dw, dur,
                         make_style(use_rev ? theme_.accent : theme_.muted, rbg, rev));
        }

        // Live detail & output tail pane
        int det_x = side_by_side ? (r.x + list_w + 1) : (r.x + 2);
        int det_y = side_by_side ? body_y : (body_y + list_h);
        int det_w = side_by_side ? std::max(10, r.w - list_w - 2) : std::max(10, r.w - 4);
        int det_h = side_by_side ? body_h : std::max(1, body_h - list_h);

        if (side_by_side) {
            buf.draw_vline(r.x + list_w, body_y, body_h, make_style(theme_.border, theme_.panel_bg));
        }

        if (det_h >= 1) {
            std::string meta = std::string(bg_item_kind_name(sel.kind)) + " · " + sel.id +
                               " · " + bg_item_state_name(sel.state);
            if (sel.kind == BgItemKind::Subagent) {
                meta += " · " + std::to_string(sel.turns_executed) + "t / " +
                        std::to_string(sel.tool_calls_executed) + " tools";
            } else if (sel.kind == BgItemKind::Shell && sel.exit_code >= 0) {
                meta += " · exit " + std::to_string(sel.exit_code);
            } else if (sel.kind == BgItemKind::Watcher) {
                meta += " · " + std::string(watcher_kind_name(sel.watcher_kind)) +
                        " (" + std::to_string(sel.trigger_count) + "/" +
                        std::to_string(sel.max_triggers) + ")";
                if (sel.trigger_action == WatchTriggerAction::WakeTurn) {
                    meta += " [AUTO " + std::to_string(sel.auto_turns_dispatched) + "/" +
                            std::to_string(sel.max_auto_turns) + "]";
                    if (sel.only_on_failure) meta += " · only_on_failure";
                    if (sel.suppressed_count > 0) {
                        meta += " · " + std::to_string(sel.suppressed_count) + " coalesced";
                    }
                }
            }
            buf.put_text(det_x, det_y, det_w, truncate_display(meta, det_w),
                         make_style(theme_.accent, theme_.panel_bg, kAttrBold));
            int dy = det_y + 1;
            int rem_h = det_h - 1;
            if (rem_h > 0 && !sel.detail.empty()) {
                buf.put_text(det_x, dy++, det_w, truncate_display(sel.detail, det_w),
                             make_style(theme_.muted, theme_.panel_bg));
                --rem_h;
            }
            if (rem_h > 0) {
                if (!sel.tail_lines.empty()) {
                    size_t start = sel.tail_lines.size() > static_cast<size_t>(rem_h)
                                       ? (sel.tail_lines.size() - static_cast<size_t>(rem_h))
                                       : 0;
                    for (size_t k = start; k < sel.tail_lines.size() && dy < det_y + det_h; ++k) {
                        buf.put_text(det_x, dy++, det_w, truncate_display(sel.tail_lines[k], det_w),
                                     make_style(theme_.fg, theme_.panel_bg));
                    }
                } else if (!sel.result_summary.empty()) {
                    auto wrapped = render_plain_wrapped(sel.result_summary, det_w,
                                                        make_style(theme_.fg, theme_.panel_bg),
                                                        true, theme_.panel_bg);
                    for (size_t k = 0; k < wrapped.size() && dy < det_y + det_h; ++k) {
                        int tx = det_x;
                        for (const auto& sp : wrapped[k].spans) {
                            tx += buf.put_text(tx, dy, det_x + det_w - tx, sp.text, sp.style);
                        }
                        ++dy;
                    }
                } else {
                    buf.put_text(det_x, dy, det_w, "(no output yet)",
                                 make_style(theme_.muted, theme_.panel_bg, kAttrItalic));
                }
            }
        }
    }

    // Footer hints
    buf.put_text(r.x + 2, footer_y, std::max(4, r.w - 4),
                 truncate_display("↑/↓ select · Tab filter · k kill/cancel · d dismiss · D clear done · Esc close",
                                  std::max(4, r.w - 4)),
                 make_style(theme_.muted, theme_.panel_bg));
}

void TuiApp::draw_autocomplete_popup(CellBuffer& buf, Rect composer_rect) {
    int max_show = std::min({static_cast<int>(ac_items_.size()), 7, composer_rect.y - 3});
    int ph = max_show + 2;
    int pw = std::min(composer_rect.w - 2, 62);
    if (pw < 16 || max_show < 1) return;
    const int top = std::max(0, ac_selected_ - max_show + 1);  // so that the selected one is visible

    Rect pop{composer_rect.x + 1, composer_rect.y - ph, pw, ph};
    buf.draw_box(pop, make_style(theme_.accent, theme_.panel_bg),
                 make_style(theme_.fg, theme_.panel_bg), true, "Complete (Tab / Enter)");

    for (int i = 0; i < max_show; ++i) {
        const AutocompleteItem& item = ac_items_[static_cast<size_t>(top + i)];
        bool sel = (top + i == ac_selected_);
        bool use_rev = sel && theme_.selection_bg.is_default();
        Rgb row_bg = sel ? theme_.selection_bg : theme_.panel_bg;
        uint8_t rev = use_rev ? kAttrReverse : kAttrNone;
        buf.fill_rect(Rect{pop.x + 1, pop.y + 1 + i, pop.w - 2, 1},
                      make_style(sel ? theme_.accent : theme_.fg, row_bg, rev));
        int dw = buf.put_text(pop.x + 2, pop.y + 1 + i, pop.w / 2,
                              item.display,
                              make_style(sel ? theme_.accent : theme_.fg, row_bg,
                                         (sel ? kAttrBold : kAttrNone) | rev));
        int rem = pop.w - 4 - dw - 2;
        if (rem > 4) {
            buf.put_text(pop.x + 2 + dw + 2, pop.y + 1 + i, rem,
                         truncate_display(item.hint, rem),
                         make_style(use_rev ? theme_.accent : theme_.muted, row_bg, rev));
        }
    }
}

void TuiApp::draw_status_bar(CellBuffer& buf, Rect r) {
    buf.fill_rect(r, make_style(theme_.fg, theme_.panel_bg));
    int x = r.x + 1;

    // Right side: provider/model · effort · context · tokens · tasks. If there is too little space for all of it, the
    // parts with the highest rank go first.
    struct Part {
        int rank;
        std::string text;
        Rgb color;
    };
    std::vector<Part> right;
    if (ctx_.agent) {
        const AgentConfig& cfg = ctx_.agent->config();
        right.push_back({1, cfg.provider_label() + "/" + cfg.model, theme_.muted});
        if (!cfg.reasoning_effort.empty()) right.push_back({3, cfg.reasoning_effort, theme_.muted});
        if (const int64_t size = ctx_.agent->context_size(); size > 0) {
            const int64_t limit = ctx_.agent->context_limit();
            right.push_back({0, "ctx " + context_meter(size, limit), size * 10 >= limit * 7 ? theme_.warning : theme_.muted});
        }
        if (total_tokens_in_ > 0 || total_tokens_out_ > 0) {
            right.push_back({4, format_tokens(total_tokens_in_ + total_tokens_out_) + " tok", theme_.muted});
            if (total_tokens_cache_read_ > 0 && total_tokens_in_ > 0) {
                right.push_back({5, std::to_string(cache_hit_percent(total_tokens_cache_read_, total_tokens_in_)) + "% cached",
                                 theme_.muted});
            }
        }
    } else {
        right.push_back({1, "proteus " + ctx_.version, theme_.muted});
    }
    if (BackgroundTracker* tr = tracker()) {
        size_t vis_n = tr->visible_count();
        size_t act_n = tr->active_count();
        if (vis_n > 0) {
            size_t shown_n = act_n > 0 ? act_n : vis_n;
            right.push_back({2, std::to_string(shown_n) + " task(s) · /tasks", theme_.muted});
        }
    }
    const auto width = [&right] {
        int w = 0;
        for (const Part& part : right) w += (w > 0 ? 3 : 0) + display_width(part.text);
        return w;
    };
    while (right.size() > 1) {
        const auto last = std::max_element(right.begin(), right.end(), [](const Part& a, const Part& b) { return a.rank < b.rank; });
        if (r.w >= width() + (last->rank > 2 ? 26 : 8)) break;  // what is left for the status
        right.erase(last);
    }
    const int rw = width();
    int right_limit = std::max(x + 10, r.x + r.w - rw - 2);

    ApprovalMode mode = ctx_.permissions ? ctx_.permissions->mode() : ApprovalMode::Auto;
    const char* mode_label = (mode == ApprovalMode::Yolo) ? "yolo"
                             : (mode == ApprovalMode::Ask ? "ask" : "auto");
    Rgb mode_col = (mode == ApprovalMode::Yolo) ? theme_.warning
                   : (mode == ApprovalMode::Ask ? theme_.success : theme_.accent);
    x += buf.put_text(x, r.y, 6, mode_label, make_style(mode_col, theme_.panel_bg, kAttrBold));

    if (ctx_.agent && ctx_.agent->dry_run()) {
        size_t staged_n = ctx_.agent->dry_run_overlay().staged_file_count();
        std::string badge = staged_n > 0
                                ? ("[DRY-RUN · " + std::to_string(staged_n) + " file(s) staged]")
                                : std::string("[DRY-RUN]");
        int bw = display_width(badge);
        if (x + 1 + bw <= right_limit) {
            x += buf.put_text(x, r.y, 1, " ", make_style(theme_.fg, theme_.panel_bg));
            x += buf.put_text(x, r.y, bw, badge,
                              make_style(theme_.warning, theme_.panel_bg, kAttrBold));
        } else if (x + 10 <= right_limit) {
            x += buf.put_text(x, r.y, 1, " ", make_style(theme_.fg, theme_.panel_bg));
            x += buf.put_text(x, r.y, right_limit - x, "[DRY-RUN]",
                              make_style(theme_.warning, theme_.panel_bg, kAttrBold));
        }
    }

    // Only surface high-signal status notes in the footer (no redundant thinking spinner / "Ready" noise).
    std::string st_text;
    int most_columns = 28;
    if (perm_dock_active_) {
        st_text = "awaiting approval";
    } else if (auto_turns_paused_) {
        st_text = "auto-turns paused";
    } else if (transient_status_ == "Cancelling…" || transient_status_ == "Steering…") {
        st_text = transient_status_;
    } else if (pause_until_ms_ > 0) {
        st_text = pause_text();
    } else if (transient_status_ == "Compacting session…") {
        st_text = transient_status_;
    } else if (initial_prompt_waiting_mcp_) {
        st_text = transient_status_;
        most_columns = 100;
    } else if (!hooks_status_.empty()) {
        st_text = hooks_status_;
        most_columns = 100;
    } else if (plugin_busy_.load()) {
        st_text = "/" + plugin_command_ + " · Esc ends it";
    } else if (!pending_auto_turns_.empty()) {
        st_text = std::to_string(pending_auto_turns_.size()) + " auto-turn queued · Ctrl+T";
    } else if (!busy_.load() && !transient_status_.empty()) {
        st_text = transient_status_;
    }
    if (!st_text.empty() && x + 4 < right_limit) {
        x += buf.put_text(x, r.y, 3, " · ", make_style(theme_.border, theme_.panel_bg));
        const int columns = std::min(most_columns, right_limit - x);
        x += buf.put_text(x, r.y, columns, truncate_display(st_text, columns),
                          make_style((busy_.load() || perm_dock_active_) ? theme_.accent : theme_.muted,
                                     theme_.panel_bg));
    }

    // Render JS/TS plugin status slots cleanly between status and right metadata
    if (ctx_.hooks) {
        for (const auto& [k, v] : ctx_.hooks->status_slots()) {
            if (x + 6 >= right_limit) break;
            x += buf.put_text(x, r.y, 3, " · ", make_style(theme_.border, theme_.panel_bg));
            x += buf.put_text(x, r.y, right_limit - x, k + ": " + v,
                              make_style(theme_.accent, theme_.panel_bg));
        }
    }

    if (r.x + r.w - rw - 1 > x) {
        x = r.x + r.w - rw - 1;
        for (const Part& part : right) {
            if (&part != &right.front()) x += buf.put_text(x, r.y, 3, " · ", make_style(theme_.muted, theme_.panel_bg));
            x += buf.put_text(x, r.y, rw, part.text, make_style(part.color, theme_.panel_bg));
        }
    }
}

void TuiApp::draw_modal(CellBuffer& buf, int cols, int rows) {
    buf.set_cursor(0, 0, false);

    if (modal_kind_ == ModalKind::SlashPalette) {
        int mw = std::min(cols - 4, 68);
        int mh = std::min(rows - 2, 28);
        Rect mr{(cols - mw) / 2, (rows - mh) / 2, mw, mh};
        CellStyle ttl = make_style(theme_.accent, theme_.panel_bg, kAttrBold);
        buf.draw_box(mr, make_style(theme_.accent, theme_.panel_bg),
                     make_style(theme_.fg, theme_.panel_bg), true, "Command Palette (Ctrl+P)", &ttl);

        // Search input row
        buf.put_text(mr.x + 2, mr.y + 1, mw - 4, "> " + palette_query_,
                     make_style(theme_.fg, theme_.panel_bg, kAttrBold));
        buf.set_cursor(std::min(mr.x + mw - 2, mr.x + 4 + display_width(palette_query_)), mr.y + 1, true);
        buf.draw_hline(mr.x + 1, mr.y + 2, mw - 2, make_style(theme_.border, theme_.panel_bg));

        const std::vector<PaletteEntry> filtered = palette_matches();
        int list_h = std::max(1, mh - 4);
        int sel_idx = filtered.empty() ? 0 : std::clamp(palette_selected_, 0, static_cast<int>(filtered.size()) - 1);
        int start = (sel_idx >= list_h) ? (sel_idx - list_h + 1) : 0;
        for (int row = 0; row < list_h && start + row < static_cast<int>(filtered.size()); ++row) {
            int i = start + row;
            bool sel = (i == sel_idx);
            bool use_rev = sel && theme_.selection_bg.is_default();
            Rgb rbg = sel ? theme_.selection_bg : theme_.panel_bg;
            uint8_t rev = use_rev ? kAttrReverse : kAttrNone;
            buf.fill_rect(Rect{mr.x + 1, mr.y + 3 + row, mw - 2, 1},
                          make_style(sel ? theme_.accent : theme_.fg, rbg, rev));
            const auto& e = filtered[static_cast<size_t>(i)];
            buf.put_text(mr.x + 2, mr.y + 3 + row, 16, e.command,
                         make_style(theme_.accent, rbg, (sel ? kAttrBold : kAttrNone) | rev));
            buf.put_text(mr.x + 18, mr.y + 3 + row, mw - 20, truncate_display(e.description, mw - 20),
                         make_style(use_rev ? theme_.accent : (sel ? theme_.fg : theme_.muted), rbg, rev));
        }
        return;
    }

    if (modal_kind_ == ModalKind::SessionSwitcher) {
        session_list_.draw(buf, theme_, now_ms() / 1000);
        return;
    }
    if (modal_kind_ == ModalKind::Help) {
        help_view_.draw(buf, theme_);
        return;
    }

    if (modal_kind_ == ModalKind::Elicitation) {
        const int mw = std::min(cols - 4, 74), w = mw - 4;
        const bool waiting = waiting_for_typing_pause();
        drawn_waiting_for_pause_ = waiting;
        const uint8_t weight = waiting ? kAttrDim : kAttrNone;
        const int draft = composer_.text().empty() ? 0 : 1;

        // Everything that the server says, line by line.
        FormView& view = form_view_;
        if (view.width != w) view = {};
        view.width = w;
        view.blocks.resize(std::max<size_t>(1, elicit_fields_.size()));
        std::vector<StyledLine> lines = render_plain_wrapped(active_elicit_req_.message, w, make_style(theme_.fg, theme_.panel_bg), true, theme_.panel_bg);
        lines.emplace_back();
        view.blocks[0].to = static_cast<int>(lines.size());
        int cursor_line = -1, cursor_column = 0;
        for (size_t fi = 0; fi < elicit_fields_.size(); ++fi) {
            const auto& f = elicit_fields_[fi];
            const bool focused = !waiting && static_cast<int>(fi) == elicit_focus_;
            if (fi > 0) view.blocks[fi].from = static_cast<int>(lines.size());
            const auto add = [&](const std::string& text, const CellStyle& style) {
                for (auto& line : render_plain_wrapped(text, w, style, true, theme_.panel_bg)) lines.push_back(std::move(line));
            };
            add(f.label + (f.required ? "*" : "") + " (" + f.type + "):",
                make_style(focused ? theme_.accent : theme_.muted, theme_.panel_bg, focused ? kAttrBold : weight));
            if (!f.description.empty()) add(f.description, make_style(theme_.muted, theme_.panel_bg, weight));

            const bool use_rev = focused && theme_.selection_bg.is_default();
            const Rgb fbg = focused ? theme_.selection_bg : theme_.code_bg;
            const uint8_t rev = use_rev ? kAttrReverse : weight;
            CellStyle style = make_style(use_rev ? theme_.accent : theme_.fg, fbg, rev);
            std::string value = f.value;
            const bool is_enum = f.type == "enum" && !f.enum_values.empty(), is_text = f.type != "boolean" && !is_enum;
            if (f.type == "boolean") {
                value = f.bool_val ? "[x] true  (Space toggle)" : "[ ] false (Space toggle)";
                style = make_style(use_rev ? theme_.accent : (f.bool_val ? theme_.success : theme_.muted), fbg, rev);
            } else if (is_enum) {
                value = "◂ " + f.enum_values[std::min(f.enum_idx, f.enum_values.size() - 1)] + " ▸  (Space/Arrows)";
                style = make_style(waiting ? theme_.muted : theme_.accent, fbg, waiting ? weight : kAttrBold | rev);
            }
            view.blocks[fi].value = static_cast<int>(lines.size());
            for (auto& part : render_plain_wrapped(value, w - 2, style, true, fbg)) {
                int columns = 1;
                for (const auto& span : part.spans) columns += display_width(span.text);
                part.spans.insert(part.spans.begin(), StyledSpan{" ", style});
                part.spans.push_back(StyledSpan{std::string(static_cast<size_t>(std::max(0, w - columns)), ' '), style});
                lines.push_back(std::move(part));
                if (focused && is_text) cursor_line = static_cast<int>(lines.size()) - 1, cursor_column = columns;
            }
            view.blocks[fi].to = static_cast<int>(lines.size());
        }

        const int total = static_cast<int>(lines.size());
        const int mh = std::min(std::max(rows - 4, 6), std::max(10, total + 4 + draft));
        const Rect mr{(cols - mw) / 2, (rows - mh) / 2, mw, mh};
        const int x = mr.x + 2, y = mr.y + 1;
        CellStyle ttl = make_style(theme_.accent, theme_.panel_bg, kAttrBold);
        buf.draw_box(mr, make_style(theme_.accent, theme_.panel_bg),
                     make_style(theme_.fg, theme_.panel_bg), true,
                     "MCP Elicitation (" + active_elicit_req_.server_name + ")", &ttl);

        // The field with the focus is always in sight. If it is too large for that, the keys move on within it.
        view.height = std::max(1, mh - 3 - draft);
        const auto& block = view.blocks[static_cast<size_t>(elicit_focus_)];
        const int at_end = block.to - view.height;
        view.top = std::clamp(view.top, view.typed ? at_end : std::min(block.from, at_end), std::max(block.from, at_end));
        view.top = std::clamp(view.top, 0, std::max(0, total - view.height));
        view.typed = false;
        int hidden = 0;
        for (auto& b : view.blocks) {
            if (b.from + b.seen >= view.top) b.seen = std::max(b.seen, std::min(b.to, view.top + view.height) - b.from);
            hidden += std::max(0, b.to - b.from - b.seen);
        }
        for (int i = 0; i < std::min(view.height, total - view.top); ++i) {
            draw_styled_line(buf, x, y + i, w, lines[static_cast<size_t>(view.top + i)], theme_.panel_bg);
        }
        if (cursor_line >= view.top && cursor_line < view.top + view.height) {
            buf.set_cursor(std::min(x + w - 1, x + cursor_column), y + cursor_line - view.top, true);
        }

        const std::string more = "Enter goes on (" + std::to_string(hidden) + (hidden == 1 ? " more line)" : " more lines)");
        if (draft) draw_draft(buf, x, mr.y + mh - 3, w, waiting);
        buf.put_text(x, mr.y + mh - 2, w,
                     waiting ? kTypingHint : (hidden > 0 ? more : "Tab next field • Enter/Ctrl+S Accept") + " • Ctrl+D Decline • Esc Cancel",
                     make_style(theme_.muted, theme_.panel_bg));
    }
}

}  // namespace proteus::tui
