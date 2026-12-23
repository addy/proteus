#include "core/bg_tracker.hpp"

#include "core/json_compact.hpp"
#include "core/text_regex.hpp"
#include "core/utf8.hpp"
#include "core/win_process.hpp"
#include "security/permissions.hpp"
#include "store/store.hpp"
#include "tools/feedback.hpp"
#include "tools/tools.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <unistd.h>

namespace proteus {

namespace {

constexpr size_t kMaxTailLines = 80;
constexpr size_t kMaxEventHistory = 128;
constexpr size_t kMaxPendingEvents = 64;
constexpr int64_t kRestPerLook = 20;  // a file watcher rests this many times as long as it looked at its files
constexpr int64_t kOpenLineMs = 500;  // without output for so long, a line without an end counts as well

static std::string one_line_trim(std::string_view sv, size_t max_len = 88) {
    std::string out;
    out.reserve(std::min(sv.size(), max_len + 4));
    bool prev_space = true;
    for (char c : sv) {
        if (c == '\r' || c == '\n' || c == '\t') c = ' ';
        if (static_cast<unsigned char>(c) < 0x20) continue;
        if (c == ' ') {
            if (prev_space) continue;
            prev_space = true;
        } else {
            prev_space = false;
        }
        out.push_back(c);
        if (out.size() >= max_len) {
            out.resize(utf8_complete_length(out));
            out.append("...");
            break;
        }
    }
    while (!out.empty() && out.back() == ' ') out.pop_back();
    return out;
}

static std::string format_duration_ms(int64_t ms) {
    if (ms < 0) ms = 0;
    if (ms < 1000) return std::to_string(ms) + "ms";
    int64_t total_sec = ms / 1000;
    if (total_sec < 60) {
        int64_t tenths = (ms % 1000) / 100;
        if (total_sec < 10) {
            return std::to_string(total_sec) + "." + std::to_string(tenths) + "s";
        }
        return std::to_string(total_sec) + "s";
    }
    int64_t mins = total_sec / 60;
    int64_t secs = total_sec % 60;
    char buf[48];
    if (mins < 60) {
        std::snprintf(buf, sizeof(buf), "%lldm%02llds",
                      static_cast<long long>(mins), static_cast<long long>(secs));
    } else {
        int64_t hrs = mins / 60;
        mins = mins % 60;
        std::snprintf(buf, sizeof(buf), "%lldh%02lldm",
                      static_cast<long long>(hrs), static_cast<long long>(mins));
    }
    return std::string(buf);
}

static int64_t ms_since(std::chrono::steady_clock::time_point start) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();
}

static bool contains_icase(std::string_view hay, std::string_view needle_lower) {
    if (needle_lower.empty()) return true;
    if (needle_lower.size() > hay.size()) return false;
    unsigned char first = static_cast<unsigned char>(needle_lower[0]);
    size_t limit = hay.size() - needle_lower.size();
    for (size_t i = 0; i <= limit; ++i) {
        if (static_cast<unsigned char>(std::tolower(static_cast<unsigned char>(hay[i]))) != first) {
            continue;
        }
        size_t j = 1;
        for (; j < needle_lower.size(); ++j) {
            if (static_cast<unsigned char>(std::tolower(static_cast<unsigned char>(hay[i + j]))) !=
                static_cast<unsigned char>(needle_lower[j])) {
                break;
            }
        }
        if (j == needle_lower.size()) return true;
    }
    return false;
}

static bool parse_positive_pid(std::string_view sv, pid_t& out_pid) {
    std::string s = trim(sv);
    if (s.empty()) return false;
    for (char c : s) {
        if (!std::isdigit(static_cast<unsigned char>(c))) return false;
    }
    char* end = nullptr;
    long long v = std::strtoll(s.c_str(), &end, 10);
    if (!end || *end != '\0' || v <= 0) return false;
    out_pid = static_cast<pid_t>(v);
    return true;
}

static void push_tail_line(std::deque<std::string>& lines, std::string line) {
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) {
        line.pop_back();
    }
    std::string clean = clean_terminal_output(line);
    while (!clean.empty() && (clean.back() == '\r' || clean.back() == '\n')) {
        clean.pop_back();
    }
    if (clean.empty()) return;
    lines.push_back(std::move(clean));
    while (lines.size() > kMaxTailLines) {
        lines.pop_front();
    }
}

}  // namespace

const char* bg_item_kind_name(BgItemKind kind) {
    switch (kind) {
        case BgItemKind::Shell:    return "shell";
        case BgItemKind::Subagent: return "subagent";
        case BgItemKind::Watcher:  return "watcher";
    }
    return "shell";
}

const char* bg_item_state_name(BgItemState state) {
    switch (state) {
        case BgItemState::Running:   return "running";
        case BgItemState::Completed: return "completed";
        case BgItemState::Failed:    return "failed";
        case BgItemState::Cancelled: return "cancelled";
        case BgItemState::TimedOut:  return "timed_out";
    }
    return "running";
}

const char* watcher_kind_name(WatcherKind kind) {
    switch (kind) {
        case WatcherKind::None:        return "none";
        case WatcherKind::OutputRegex: return "output";
        case WatcherKind::ProcessExit: return "exit";
        case WatcherKind::FileChange:  return "file";
        case WatcherKind::Timer:       return "timer";
    }
    return "none";
}

const char* watch_trigger_action_name(WatchTriggerAction action) {
    switch (action) {
        case WatchTriggerAction::NotifyOnly: return "notify";
        case WatchTriggerAction::WakeTurn:   return "turn";
    }
    return "notify";
}

Result<int64_t> parse_duration_ms(std::string_view sv) {
    std::string s = trim(std::string(sv));
    if (s.empty()) {
        return Result<int64_t>::Err("Duration cannot be empty (examples: 250ms, 5s, 2m, 1h)");
    }
    if (s[0] == '-') {
        return Result<int64_t>::Err("Duration must be positive: '" + s + "'");
    }
    size_t i = 0;
    int64_t val = 0;
    constexpr int64_t kMaxI64 = std::numeric_limits<int64_t>::max();
    while (i < s.size() && s[i] >= '0' && s[i] <= '9') {
        int d = s[i] - '0';
        if (val > (kMaxI64 - d) / 10) {
            return Result<int64_t>::Err("Duration overflows integer range: '" + s + "'");
        }
        val = val * 10 + d;
        ++i;
    }
    if (i == 0) {
        return Result<int64_t>::Err("Invalid duration '" + s + "' (expected number + ms|s|m|h|d)");
    }
    if (val <= 0) {
        return Result<int64_t>::Err("Duration must be greater than zero: '" + s + "'");
    }
    std::string unit = to_lower(trim(s.substr(i)));
    int64_t mult = 0;
    if (unit == "ms" || unit == "msec" || unit == "msecs") mult = 1;
    else if (unit == "s" || unit == "sec" || unit == "secs") mult = 1000;
    else if (unit == "m" || unit == "min" || unit == "mins") mult = 60000;
    else if (unit == "h" || unit == "hr" || unit == "hrs") mult = 3600000;
    else if (unit == "d" || unit == "day" || unit == "days") mult = 86400000;
    else {
        return Result<int64_t>::Err("Invalid duration unit in '" + s + "' (use ms, s, m, h, or d)");
    }
    if (val > kMaxI64 / mult) {
        return Result<int64_t>::Err("Duration overflows integer range: '" + s + "'");
    }
    return Result<int64_t>::Ok(val * mult);
}

static std::string redact_tag_prefix(std::string text,
                                     std::string_view needle,
                                     std::string_view replacement) {
    std::string lo = to_lower(text);
    size_t pos = 0;
    while ((pos = lo.find(needle, pos)) != std::string::npos) {
        text.replace(pos, needle.size(), replacement);
        lo.replace(pos, needle.size(), replacement);
        pos += replacement.size();
    }
    return text;
}

static std::string sanitize_untrusted_event_field(std::string_view text, std::string_view session_tag) {
    std::string out = strip_spoofed_tags(text, session_tag);
    // Prevent untrusted external output from opening or closing <proteus-event> data fences.
    out = redact_tag_prefix(std::move(out), "</proteus-event", "[redacted-event-close");
    out = redact_tag_prefix(std::move(out), "<proteus-event", "[redacted-event-open");
    return out;
}

bool bg_state_is_terminal(BgItemState state) {
    return state != BgItemState::Running;
}

struct BackgroundTracker::TrackedItem {
    std::string id;
    BgItemKind kind = BgItemKind::Shell;
    WatcherKind watcher_kind = WatcherKind::None;
    BgItemState state = BgItemState::Running;
    std::string title;
    std::string detail;
    std::string command_or_prompt;
    std::string target_id;
    std::string pattern;
    std::string pattern_lower;
    std::string session_id;
    std::string worktree_path;
    int exit_code = -1;
    int turns_executed = 0;
    int tool_calls_executed = 0;
    int trigger_count = 0;
    int max_triggers = 1;
    WatchTriggerSpec trigger;
    int auto_turns_dispatched = 0;
    int64_t last_auto_turn_ms = 0;
    int64_t prev_last_auto_turn_ms = 0;
    bool cooldown_pending = false;
    int64_t cooldown_flush_at_ms = 0;
    int suppressed_count = 0;
    std::string pending_event_name;
    std::string pending_target_label;
    std::string pending_summary;
    std::string pending_match;
    int pending_exit_code = -1;
    bool pending_reached_max_triggers = false;
    int64_t interval_ms = 0;
    int64_t next_fire_ms = 0;
    int64_t timeout_at_ms = 0;
    int64_t started_at_ms = 0;
    int64_t finished_at_ms = 0;
    int64_t updated_at_ms = 0;
    bool notify_on_complete = true;
    bool is_sync = false;
    bool dismissed = false;
    bool use_regex = false;
    bool ignore_case = false;
    bool repeat = false;
    std::unique_ptr<TextRegex> regex;  // if use_regex
    pid_t watch_pid = -1;
    std::unique_ptr<PidExitWatch> pid_watch;  // set with watch_pid, until the watcher ends
    size_t scanned_bytes = 0;  // total output bytes scanned by OutputRegex watcher
    size_t tried_bytes = 0;    // the same for a last line without an end, which is looked at again when it goes on
    size_t total_output_bytes = 0;  // cumulative bytes ever appended (monotonic even if buffer trims)
    int64_t last_output_ms = 0;
    std::string output_buf;
    std::string partial_line;
    std::deque<std::string> tail_lines;
    std::string result_summary;
    std::function<void()> cancel_fn;

    // For a file watcher
    std::shared_ptr<const FileWatch> file_watch;
    WatchedFiles files;
    std::string notes;
    int64_t look_ms = 0;    // how long the last look at them took, with comparing
    uint64_t baseline = 0;  // counts pauses and new baselines. A look from before one of them doesn't count
    bool paused_for_turn = false;

    // After a look at the files: when the next one is due, and what there is to know about them. Returns
    // whether the line about this watcher has changed.
    bool rest_from(int64_t now) {
        const int64_t rest_ms = std::max(interval_ms, kRestPerLook * look_ms);
        next_fire_ms = now + rest_ms;
        notes = files.notes();
        if (rest_ms >= 3000 && rest_ms > interval_ms) {
            notes += (notes.empty() ? "" : "\n") + ("(there are so many that it looks at them only every " +
                                                    format_duration_ms(rest_ms + look_ms) + ")");
        }
        if (state != BgItemState::Running || trigger_count > 0) return false;  // it says something else then
        const std::string before = std::exchange(detail, files.status());
        return detail != before;
    }
    bool deferred_reach_max = false;
    size_t in_flight_hooks = 0;
};

BackgroundTracker::BackgroundTracker() = default;

BackgroundTracker::~BackgroundTracker() {
    shutdown();
}

void BackgroundTracker::shutdown() {
    stop_looking_ = true;
    std::vector<std::function<void()>> cancels;
    std::thread mon;
    std::vector<std::thread> workers;

    {
        std::lock_guard<std::mutex> lock(mu_);
        stopping_ = true;
        int64_t now = unix_now_ms();
        for (auto& [_, item] : items_) {
            if (item->state == BgItemState::Running) {
                if (item->cancel_fn) {
                    cancels.push_back(item->cancel_fn);
                }
                if (item->kind == BgItemKind::Watcher) {
                    item->state = BgItemState::Cancelled;
                    item->finished_at_ms = now;
                    item->updated_at_ms = now;
                }
            }
        }
        ui_cb_ = nullptr;
        event_hook_cb_ = nullptr;
        auto_turn_hook_cb_ = nullptr;
        in_flight_auto_hooks_ = 0;
        if (monitor_thread_.joinable()) {
            mon = std::move(monitor_thread_);
        }
        workers = std::move(owned_threads_);
        owned_threads_.clear();
    }

    cv_.notify_all();
    monitor_cv_.notify_all();

    for (auto& fn : cancels) {
        if (fn) fn();
    }
    if (mon.joinable()) mon.join();
    for (auto& t : workers) {
        if (t.joinable()) t.join();
    }
}

void BackgroundTracker::set_ui_callback(UiNotifyCallback cb) {
    std::lock_guard<std::mutex> lock(mu_);
    ui_cb_ = std::move(cb);
}

void BackgroundTracker::set_event_hook_callback(EventHookCallback cb) {
    std::lock_guard<std::mutex> lock(mu_);
    event_hook_cb_ = std::move(cb);
}

void BackgroundTracker::set_auto_turn_hook_callback(AutoTurnHookCallback cb) {
    std::lock_guard<std::mutex> lock(mu_);
    auto_turn_hook_cb_ = std::move(cb);
}

void BackgroundTracker::set_pid_watch_factory(PidWatchFactory factory) {
    std::lock_guard<std::mutex> lock(mu_);
    pid_watch_factory_ = std::move(factory);
}

void BackgroundTracker::set_after_look(std::function<void()> callback) {
    std::lock_guard<std::mutex> lock(mu_);
    after_look_ = std::move(callback);
}

void BackgroundTracker::set_session_tag(std::string tag) {
    std::lock_guard<std::mutex> lock(mu_);
    session_tag_ = std::move(tag);
}

void BackgroundTracker::set_auto_turns_deferred(bool deferred) {
    std::lock_guard<std::mutex> lock(mu_);
    auto_turns_deferred_ = deferred;
}

bool BackgroundTracker::auto_turns_deferred() const {
    std::lock_guard<std::mutex> lock(mu_);
    return auto_turns_deferred_;
}

std::string BackgroundTracker::render_trigger_prompt(const WatchTriggerSpec& spec,
                                                     std::string_view event_name,
                                                     std::string_view target,
                                                     std::string_view summary,
                                                     std::string_view match_text,
                                                     int exit_code,
                                                     int trigger_count,
                                                     std::string_view session_tag) {
    std::string safe_target = sanitize_untrusted_event_field(target, session_tag);
    std::string safe_summary = sanitize_untrusted_event_field(summary, session_tag);
    std::string safe_match = sanitize_untrusted_event_field(match_text, session_tag);

    std::string fenced_summary =
        "<proteus-event field=\"summary\" trust=\"untrusted-external-output\">\n" +
        safe_summary + "\n</proteus-event>";
    std::string fenced_match =
        "<proteus-event field=\"match\" trust=\"untrusted-external-output\">\n" +
        safe_match + "\n</proteus-event>";
    std::string exit_str = std::to_string(exit_code);
    std::string count_str = std::to_string(trigger_count);

    // Single-pass scanner so substituted untrusted values are never re-scanned for placeholders.
    const std::string& tmpl = spec.prompt_template;
    std::string out;
    out.reserve(tmpl.size() + fenced_summary.size() + fenced_match.size());
    size_t i = 0;
    while (i < tmpl.size()) {
        if (tmpl[i] == '{' && i + 1 < tmpl.size() && tmpl[i + 1] == '{') {
            size_t close = tmpl.find("}}", i + 2);
            if (close != std::string::npos) {
                std::string_view key(tmpl.data() + i + 2, close - (i + 2));
                if (key == "event") {
                    out.append(event_name);
                    i = close + 2;
                    continue;
                } else if (key == "target") {
                    out.append(safe_target);
                    i = close + 2;
                    continue;
                } else if (key == "exit_code") {
                    out.append(exit_str);
                    i = close + 2;
                    continue;
                } else if (key == "count") {
                    out.append(count_str);
                    i = close + 2;
                    continue;
                } else if (key == "summary") {
                    out.append(fenced_summary);
                    i = close + 2;
                    continue;
                } else if (key == "match") {
                    out.append(fenced_match);
                    i = close + 2;
                    continue;
                }
            }
        }
        out.push_back(tmpl[i]);
        ++i;
    }
    return out;
}

void BackgroundTracker::register_shell(const std::string& id,
                                       const std::string& command,
                                       const std::string& label,
                                       bool notify_on_complete,
                                       std::function<void()> cancel_fn,
                                       int64_t started_at_ms) {
    int64_t now = unix_now_ms();
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto item = std::make_unique<TrackedItem>();
        item->id = id;
        item->kind = BgItemKind::Shell;
        item->state = BgItemState::Running;
        item->title = label.empty() ? one_line_trim(command, 56) : label;
        item->detail = "running";
        item->command_or_prompt = command;
        item->started_at_ms = started_at_ms != 0 ? started_at_ms : now;
        item->updated_at_ms = now;
        item->notify_on_complete = notify_on_complete;
        item->cancel_fn = std::move(cancel_fn);
        if (items_.find(id) == items_.end()) {
            insertion_order_.push_back(id);
        }
        items_[id] = std::move(item);
    }
    cv_.notify_all();
    dispatch_external_notifications({}, true, false);
}

void BackgroundTracker::register_subagent(const std::string& id,
                                          const std::string& role,
                                          const std::string& prompt,
                                          bool is_sync,
                                          bool notify_on_complete,
                                          std::function<void()> cancel_fn) {
    int64_t now = unix_now_ms();
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto item = std::make_unique<TrackedItem>();
        item->id = id;
        item->kind = BgItemKind::Subagent;
        item->state = BgItemState::Running;
        item->title = role.empty() ? one_line_trim(prompt, 48) : role;
        item->detail = "starting…";
        item->command_or_prompt = prompt;
        item->started_at_ms = now;
        item->updated_at_ms = now;
        item->is_sync = is_sync;
        item->notify_on_complete = notify_on_complete;
        item->cancel_fn = std::move(cancel_fn);
        push_tail_line(item->tail_lines, "prompt: " + one_line_trim(prompt, 120));
        if (items_.find(id) == items_.end()) {
            insertion_order_.push_back(id);
        }
        items_[id] = std::move(item);
    }
    cv_.notify_all();
    dispatch_external_notifications({}, true, false);
}

void BackgroundTracker::attach_worker_thread(const std::string& id, std::thread worker) {
    (void)id;
    std::lock_guard<std::mutex> lock(mu_);
    owned_threads_.push_back(std::move(worker));
}

void BackgroundTracker::set_session_id(const std::string& id, const std::string& session_id) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = items_.find(id);
    if (it == items_.end()) return;
    it->second->session_id = session_id;
    it->second->updated_at_ms = unix_now_ms();
}

void BackgroundTracker::set_worktree_path(const std::string& id, const std::string& worktree_path) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = items_.find(id);
    if (it == items_.end()) return;
    it->second->worktree_path = worktree_path;
    it->second->updated_at_ms = unix_now_ms();
}

void BackgroundTracker::update_detail(const std::string& id, const std::string& detail) {
    bool dirty = false;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = items_.find(id);
        if (it != items_.end()) {
            it->second->detail = detail;
            it->second->updated_at_ms = unix_now_ms();
            dirty = true;
        }
    }
    if (dirty) dispatch_external_notifications({}, true, false);
}

void BackgroundTracker::update_subagent_progress(const std::string& id,
                                                 int turns_executed,
                                                 int tool_calls_executed,
                                                 const std::string& current_step) {
    bool dirty = false;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = items_.find(id);
        if (it != items_.end()) {
            auto& item = *it->second;
            item.turns_executed = turns_executed;
            item.tool_calls_executed = tool_calls_executed;
            std::string d = "turn " + std::to_string(std::max(1, turns_executed));
            if (tool_calls_executed > 0) {
                d += " · " + std::to_string(tool_calls_executed) + " tools";
            }
            if (!current_step.empty()) {
                d += " · " + one_line_trim(current_step, 48);
            }
            item.detail = std::move(d);
            item.updated_at_ms = unix_now_ms();
            dirty = true;
        }
    }
    if (dirty) dispatch_external_notifications({}, true, false);
}

void BackgroundTracker::append_output(const std::string& id, std::string_view chunk) {
    if (chunk.empty()) return;
    std::vector<BgEvent> emitted;
    std::vector<BgEvent> gated_auto;
    bool ui_dirty = false;
    bool has_wakeup = false;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = items_.find(id);
        if (it == items_.end()) return;
        auto& item = *it->second;
        item.output_buf.append(chunk);
        item.total_output_bytes += chunk.size();
        if (item.output_buf.size() > kMaxOutputBytes) {
            item.output_buf.erase(
                0, item.output_buf.size() - utf8_suffix(item.output_buf, kMaxOutputBytes).size());
        }

        // Split into lines for the live TUI tail & detail preview.
        item.partial_line.append(chunk);
        size_t pos = 0;
        while (true) {
            size_t nl = item.partial_line.find('\n', pos);
            if (nl == std::string::npos) break;
            std::string line = item.partial_line.substr(pos, nl - pos);
            push_tail_line(item.tail_lines, std::move(line));
            pos = nl + 1;
        }
        if (pos > 0) {
            item.partial_line.erase(0, pos);
        }
        if (item.partial_line.size() > 4096) {
            // The rest of the last character may still be on its way.
            size_t whole = utf8_complete_length(item.partial_line);
            push_tail_line(item.tail_lines, item.partial_line.substr(0, whole));
            item.partial_line.erase(0, whole);
        }
        if (item.kind == BgItemKind::Shell && !item.tail_lines.empty() &&
            item.state == BgItemState::Running) {
            item.detail = one_line_trim(item.tail_lines.back(), 60);
        }
        item.updated_at_ms = item.last_output_ms = unix_now_ms();
        ui_dirty = true;

        check_output_watchers_locked(id, /*open_line_counts=*/false, emitted, gated_auto, ui_dirty);
        for (const auto& ev : emitted) {
            if (ev.wake_idle) has_wakeup = true;
        }
    }
    if (!emitted.empty()) cv_.notify_all();
    dispatch_external_notifications(emitted, gated_auto, ui_dirty, has_wakeup);
}

void BackgroundTracker::append_activity_line(const std::string& id, const std::string& line) {
    if (line.empty()) return;
    append_output(id, line + "\n");
}

void BackgroundTracker::finish_item(const std::string& id,
                                    BgItemState final_state,
                                    int exit_code,
                                    const std::string& detail,
                                    const std::string& result_summary) {
    std::vector<BgEvent> emitted;
    std::vector<BgEvent> gated_auto;
    bool ui_dirty = false;
    bool has_wakeup = false;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = items_.find(id);
        if (it == items_.end()) return;
        auto& item = *it->second;
        if (bg_state_is_terminal(item.state)) return;

        int64_t now = unix_now_ms();
        if (!item.partial_line.empty()) {
            push_tail_line(item.tail_lines, item.partial_line);
            item.partial_line.clear();
        }
        // Nothing more is coming, so the last line counts even without an end.
        check_output_watchers_locked(id, /*open_line_counts=*/true, emitted, gated_auto, ui_dirty);

        item.state = final_state;
        if (final_state == BgItemState::Completed) {
            // Auto-clear successfully completed items from persistent UI trays/bars;
            // they remain queryable via bg_list / bg_inspect (include_dismissed=true).
            item.dismissed = true;
        }
        item.exit_code = exit_code;
        item.finished_at_ms = now;
        item.updated_at_ms = now;
        if (!detail.empty()) item.detail = detail;
        if (!result_summary.empty()) {
            item.result_summary = result_summary;
        } else if (!item.tail_lines.empty()) {
            std::string tail;
            size_t start = item.tail_lines.size() > 6 ? item.tail_lines.size() - 6 : 0;
            for (size_t i = start; i < item.tail_lines.size(); ++i) {
                if (!tail.empty()) tail.push_back('\n');
                tail += item.tail_lines[i];
            }
            item.result_summary = std::move(tail);
        }

        if (item.notify_on_complete && !item.is_sync && !stopping_) {
            BgEvent ev;
            ev.item_id = item.id;
            ev.kind = item.kind;
            ev.state = final_state;
            ev.title = item.title;
            ev.timestamp_ms = now;
            ev.wake_idle = true;
            std::string dur = format_duration_ms(now - item.started_at_ms);
            if (item.kind == BgItemKind::Shell) {
                ev.summary = "Background shell " + item.id + " (" + item.title + ") " +
                             bg_item_state_name(final_state) + " (exit " +
                             std::to_string(exit_code) + ", " + dur + ").";
                if (!item.result_summary.empty()) {
                    const std::string_view tail = utf8_suffix(item.result_summary, 600);
                    const bool all = tail.size() == item.result_summary.size() && item.total_output_bytes <= 4096;
                    ev.summary.append(all ? "\nOutput:\n" : "\nTail (shell_output has all of it):\n").append(tail);
                }
            } else if (item.kind == BgItemKind::Subagent) {
                ev.summary = "Background subagent " + item.id + " [" + item.title + "] " +
                             bg_item_state_name(final_state) + " (" + dur + ", " +
                             std::to_string(item.turns_executed) + " turn(s), " +
                             std::to_string(item.tool_calls_executed) + " tool(s)).";
                if (!item.worktree_path.empty()) {
                    ev.summary += "\nWorktree: " + item.worktree_path;
                }
                if (!item.result_summary.empty()) {
                    std::string sn = item.result_summary.size() > 1600
                                         ? std::string(utf8_prefix(item.result_summary, 1600)) +
                                               "\n...(use bg_inspect for full output)"
                                         : item.result_summary;
                    ev.summary += "\nResult:\n" + sn;
                }
            } else {
                ev.summary = "Watcher " + item.id + " (" + item.title + ") " +
                             bg_item_state_name(final_state) + ".";
            }
            push_event_locked(std::move(ev), emitted);
        }

        // Notify any ProcessExit or OutputRegex watchers attached to this target ID.
        check_exit_watchers_locked(id, final_state, exit_code, item.result_summary,
                                   emitted, gated_auto, ui_dirty);
        ui_dirty = true;
        for (const auto& ev : emitted) {
            if (ev.wake_idle) has_wakeup = true;
        }
    }

    cv_.notify_all();
    monitor_cv_.notify_all();
    dispatch_external_notifications(emitted, gated_auto, ui_dirty, has_wakeup);
}

Result<std::string> BackgroundTracker::add_watcher(const WatchRequest& req) {
    std::vector<BgEvent> emitted;
    std::vector<BgEvent> gated_auto;
    bool ui_dirty = false;
    bool has_wakeup = false;
    std::string new_id = generate_id("w");
    int64_t now = unix_now_ms();

    auto item = std::make_unique<TrackedItem>();
    item->id = new_id;
    item->kind = BgItemKind::Watcher;
    item->watcher_kind = req.kind;
    item->state = BgItemState::Running;
    item->target_id = req.target;
    item->pattern = req.pattern;
    item->pattern_lower = to_lower(req.pattern);
    item->use_regex = req.use_regex;
    item->ignore_case = req.ignore_case;
    item->repeat = req.repeat;
    item->max_triggers = req.repeat ? std::clamp(req.max_triggers > 1 ? req.max_triggers : 10, 1, 1000)
                                    : 1;
    item->trigger = req.trigger;
    if (item->trigger.action == WatchTriggerAction::WakeTurn) {
        if (trim(item->trigger.prompt_template).empty()) {
            return Result<std::string>::Err("watch(on_trigger='turn') requires a non-empty 'prompt' template");
        }
        if (item->trigger.only_on_failure && req.kind != WatcherKind::ProcessExit) {
            return Result<std::string>::Err(
                "only_on_failure is only supported for exit watchers on tracked tasks "
                "(kind='exit' / --cmd without --pattern)");
        }
        item->trigger.max_auto_turns = std::clamp(item->trigger.max_auto_turns, 1, 50);
        item->trigger.cooldown_ms = std::clamp<int64_t>(item->trigger.cooldown_ms, 250, 86400000);
    }
    item->notify_on_complete = req.notify;
    item->started_at_ms = now;
    item->updated_at_ms = now;
    if (req.timeout_ms > 0) {
        item->timeout_at_ms = now + std::clamp<int64_t>(req.timeout_ms, 100, 86400000);
    }

    if (req.kind == WatcherKind::OutputRegex) {
        if (req.target.empty()) {
            return Result<std::string>::Err("watch(kind='output') requires 'target' task ID");
        }
        if (req.pattern.empty()) {
            return Result<std::string>::Err("watch(kind='output') requires 'pattern'");
        }
        if (req.use_regex) {
            item->regex = std::make_unique<TextRegex>();
            if (Status st = item->regex->compile(req.pattern, req.ignore_case); !st.ok()) {
                return Result<std::string>::Err("Invalid watcher regex: " + st.error->message);
            }
        }
        item->title = req.label.empty()
                          ? ("output " + req.target + " /" + one_line_trim(req.pattern, 28) + "/")
                          : req.label;
        item->command_or_prompt = "output:" + req.target + " pattern=" + req.pattern;
        item->detail = "watching " + req.target;
    } else if (req.kind == WatcherKind::ProcessExit) {
        if (req.target.empty()) {
            return Result<std::string>::Err("watch(kind='exit') requires 'target' task ID or PID");
        }
        item->title = req.label.empty() ? ("exit " + req.target) : req.label;
        item->command_or_prompt = "exit:" + req.target;
        item->detail = "waiting for " + req.target + " to exit";
    } else if (req.kind == WatcherKind::FileChange) {
        if (req.target.empty()) {
            return Result<std::string>::Err("watch(kind='file') requires 'target' file or directory path");
        }
        const auto watch = std::make_shared<const FileWatch>(resolve_workspace_path(req.workspace_dir, req.target),
                                                             req.pattern, req.workspace_dir, req.file_limits, req.name_rules);
        if (!watch->valid()) return Result<std::string>::Err("the pattern has too many alternatives in {}");
        const auto start = std::chrono::steady_clock::now();
        item->files = watch->look([&] { return stop_looking_ || (req.should_cancel && req.should_cancel()); });
        item->look_ms = ms_since(start);
        if (item->files.cancelled()) return Result<std::string>::Err("interrupted");
        item->file_watch = watch;
        item->interval_ms = std::clamp<int64_t>(req.interval_ms > 0 ? req.interval_ms : 500, 100, 60000);
        (void)item->rest_from(unix_now_ms());
        item->title = req.label.empty()
                          ? ("file " + one_line_trim(req.target, 32) +
                             (req.pattern.empty() ? "" : (" (" + req.pattern + ")")))
                          : req.label;
        item->command_or_prompt = "file:" + watch->path() + (req.pattern.empty() ? "" : (" glob=" + req.pattern));
        push_tail_line(item->tail_lines, item->detail + " (" + watch->path() + ")");
    } else if (req.kind == WatcherKind::Timer) {
        int64_t delay = req.delay_ms > 0 ? req.delay_ms : req.interval_ms;
        if (delay <= 0) {
            return Result<std::string>::Err("watch(kind='timer') requires positive 'delay_ms' or 'interval_ms'");
        }
        delay = std::clamp<int64_t>(delay, 50, 86400000);
        item->interval_ms = req.interval_ms > 0
                                ? std::clamp<int64_t>(req.interval_ms, 50, 86400000)
                                : delay;
        item->next_fire_ms = now + delay;
        item->title = req.label.empty()
                          ? ((req.repeat ? "every " : "timer ") + format_duration_ms(delay))
                          : req.label;
        item->command_or_prompt = (req.repeat ? "interval:" : "timer:") + format_duration_ms(delay);
        item->detail = "fires in " + format_duration_ms(delay);
        push_tail_line(item->tail_lines, "scheduled: " + item->detail);
    } else {
        return Result<std::string>::Err("Unknown watcher kind");
    }

    {
        std::lock_guard<std::mutex> lock(mu_);
        if (req.kind == WatcherKind::OutputRegex) {
            auto tit = items_.find(req.target);
            if (tit == items_.end()) {
                return Result<std::string>::Err("Unknown watch target task ID: " + req.target);
            }
            if (!req.from_start) {
                item->scanned_bytes = tit->second->total_output_bytes;
            }
        } else if (req.kind == WatcherKind::ProcessExit) {
            auto tit = items_.find(req.target);
            if (tit == items_.end()) {
                pid_t pid = -1;
                if (!parse_positive_pid(req.target, pid)) {
                    return Result<std::string>::Err(
                        "Unknown watch target '" + req.target + "' (expected tracked task ID or numeric PID)");
                }
                if (req.trigger.only_on_failure) {
                    return Result<std::string>::Err(
                        "--only-on-failure is not supported with external PID targets "
                        "(OS PID polling cannot inspect exit status); watch a tracked task ID or omit --only-on-failure");
                }
                item->watch_pid = pid;
                item->pid_watch = pid_watch_factory_ ? pid_watch_factory_(pid)
                                                     : std::make_unique<PidExitWatch>(pid);
                item->interval_ms = 250;
                item->next_fire_ms = now + 250;
            }
        }

        insertion_order_.push_back(new_id);
        TrackedItem* raw_w = item.get();
        items_[new_id] = std::move(item);
        ui_dirty = true;

        // Immediate evaluation for OutputRegex (existing buffer) or already-finished ProcessExit.
        if (raw_w->watcher_kind == WatcherKind::OutputRegex) {
            check_output_watchers_locked(raw_w->target_id, /*open_line_counts=*/false, emitted, gated_auto, ui_dirty);
            auto tit = items_.find(raw_w->target_id);
            if (raw_w->state == BgItemState::Running && !raw_w->cooldown_pending &&
                tit != items_.end() && bg_state_is_terminal(tit->second->state)) {
                raw_w->state = BgItemState::Completed;
                raw_w->dismissed = true;
                raw_w->finished_at_ms = now;
                raw_w->updated_at_ms = now;
                raw_w->detail = "target ended without match";
                raw_w->result_summary = "Target " + raw_w->target_id + " already finished without matching '" +
                                        raw_w->pattern + "'.";
                push_tail_line(raw_w->tail_lines, raw_w->result_summary);
                if (raw_w->notify_on_complete) {
                    BgEvent ev;
                    ev.item_id = raw_w->id;
                    ev.kind = BgItemKind::Watcher;
                    ev.state = BgItemState::Completed;
                    ev.title = raw_w->title;
                    ev.summary = raw_w->result_summary;
                    ev.timestamp_ms = now;
                    ev.wake_idle = true;
                    push_event_locked(std::move(ev), emitted);
                }
            }
        } else if (raw_w->watcher_kind == WatcherKind::ProcessExit && raw_w->watch_pid <= 0) {
            auto tit = items_.find(raw_w->target_id);
            if (tit != items_.end() && bg_state_is_terminal(tit->second->state)) {
                check_exit_watchers_locked(raw_w->target_id, tit->second->state,
                                           tit->second->exit_code, tit->second->result_summary,
                                           emitted, gated_auto, ui_dirty);
            }
        }

        if (raw_w->state == BgItemState::Running &&
            (raw_w->watcher_kind == WatcherKind::Timer ||
             raw_w->watcher_kind == WatcherKind::FileChange ||
             raw_w->watcher_kind == WatcherKind::OutputRegex ||
             raw_w->watch_pid > 0 ||
             raw_w->timeout_at_ms > 0 ||
             raw_w->cooldown_pending)) {
            ensure_monitor_started_locked();
        }
        for (const auto& ev : emitted) {
            if (ev.wake_idle) has_wakeup = true;
        }
    }

    cv_.notify_all();
    monitor_cv_.notify_all();
    dispatch_external_notifications(emitted, gated_auto, ui_dirty, has_wakeup);
    return Result<std::string>::Ok(std::move(new_id));
}

bool BackgroundTracker::rebaseline_file_watcher(const std::string& watcher_id,
                                                const std::function<bool()>& should_cancel) {
    std::shared_ptr<const FileWatch> watch;
    std::function<void()> after_look;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = items_.find(watcher_id);
        if (it == items_.end() || it->second->kind != BgItemKind::Watcher ||
            it->second->watcher_kind != WatcherKind::FileChange || it->second->state != BgItemState::Running) {
            return false;
        }
        watch = it->second->file_watch;
        ++it->second->baseline;
        it->second->paused_for_turn = true;  // until the new baseline is there
        after_look = after_look_;
    }
    const auto start = std::chrono::steady_clock::now();
    WatchedFiles fresh = watch->look([&] { return stop_looking_ || (should_cancel && should_cancel()); });
    if (fresh.cancelled()) return false;
    if (after_look) after_look();
    bool completed_now = false;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = items_.find(watcher_id);
        if (it == items_.end() || it->second->kind != BgItemKind::Watcher ||
            it->second->watcher_kind != WatcherKind::FileChange) {
            return false;
        }
        int64_t now = unix_now_ms();
        auto& w = *it->second;
        bool had_reached_max = w.pending_reached_max_triggers ||
                               (w.trigger_count >= w.max_triggers && w.in_flight_hooks == 0);
        // Not update(): if the look ran out of time, the files that it didn't reach would keep what was known
        // before the turn, and what Proteus has changed there would be reported.
        w.files = std::move(fresh);
        w.look_ms = ms_since(start);
        w.paused_for_turn = false;
        w.cooldown_pending = false;
        w.cooldown_flush_at_ms = 0;
        w.suppressed_count = 0;
        w.pending_event_name.clear();
        w.pending_target_label.clear();
        w.pending_summary.clear();
        w.pending_match.clear();
        w.pending_exit_code = -1;
        w.pending_reached_max_triggers = false;
        if (had_reached_max && w.state == BgItemState::Running) {
            w.state = BgItemState::Completed;
            w.dismissed = true;
            w.finished_at_ms = now;
            w.next_fire_ms = INT64_MAX;
            completed_now = true;
        } else {
            (void)w.rest_from(now);
        }
        w.updated_at_ms = now;
        monitor_cv_.notify_all();
    }
    if (completed_now) {
        dispatch_external_notifications({}, true, false);
    }
    return true;
}

bool BackgroundTracker::set_watcher_paused(const std::string& watcher_id, bool paused) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = items_.find(watcher_id);
    if (it == items_.end() || it->second->kind != BgItemKind::Watcher ||
        it->second->watcher_kind != WatcherKind::FileChange) {
        return false;
    }
    it->second->paused_for_turn = paused;
    ++it->second->baseline;
    it->second->updated_at_ms = unix_now_ms();
    if (!paused) {
        (void)it->second->rest_from(it->second->updated_at_ms);
        monitor_cv_.notify_all();
    }
    return true;
}

Status BackgroundTracker::cancel_item(const std::string& id) {
    std::function<void()> cancel_fn;
    bool was_watcher = false;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = items_.find(id);
        if (it == items_.end()) {
            return Status::Err("Unknown background item: " + id);
        }
        auto& item = *it->second;
        // Always purge any queued auto-turn events belonging to this watcher even if it already
        // transitioned to Completed before cancel was invoked.
        if (item.kind == BgItemKind::Watcher &&
            item.trigger.action == WatchTriggerAction::WakeTurn) {
            std::deque<BgEvent> kept;
            while (!pending_events_.empty()) {
                BgEvent ev = std::move(pending_events_.front());
                pending_events_.pop_front();
                if (!(ev.auto_turn && ev.trigger_watcher_id == id)) {
                    kept.push_back(std::move(ev));
                }
            }
            pending_events_ = std::move(kept);
        }
        if (bg_state_is_terminal(item.state)) {
            if (item.kind == BgItemKind::Watcher &&
                item.trigger.action == WatchTriggerAction::WakeTurn) {
                item.state = BgItemState::Cancelled;
            }
            return Status::Ok();
        }
        cancel_fn = item.cancel_fn;
        if (item.kind == BgItemKind::Watcher) {
            int64_t now = unix_now_ms();
            item.state = BgItemState::Cancelled;
            item.finished_at_ms = now;
            item.updated_at_ms = now;
            item.detail = "cancelled";
            push_tail_line(item.tail_lines, "cancelled");
            was_watcher = true;
        } else {
            item.detail = "cancelling…";
            item.updated_at_ms = unix_now_ms();
        }
    }
    if (cancel_fn) cancel_fn();
    if (was_watcher) {
        cv_.notify_all();
        monitor_cv_.notify_all();
    }
    dispatch_external_notifications({}, true, false);
    return Status::Ok();
}

size_t BackgroundTracker::clear_auto_turn_watchers() {
    size_t cancelled = 0;
    {
        std::lock_guard<std::mutex> lock(mu_);
        ++auto_turn_epoch_;
        int64_t now = unix_now_ms();
        for (const auto& id : insertion_order_) {
            auto it = items_.find(id);
            if (it == items_.end()) continue;
            auto& item = *it->second;
            if (item.kind != BgItemKind::Watcher ||
                item.trigger.action != WatchTriggerAction::WakeTurn) {
                continue;
            }
            if (item.state == BgItemState::Running) {
                item.state = BgItemState::Cancelled;
                item.finished_at_ms = now;
                item.updated_at_ms = now;
                item.detail = "cancelled";
                push_tail_line(item.tail_lines, "cancelled");
                ++cancelled;
            } else if (item.state == BgItemState::Completed && item.in_flight_hooks > 0) {
                item.state = BgItemState::Cancelled;
            }
        }
        std::deque<BgEvent> kept;
        while (!pending_events_.empty()) {
            BgEvent ev = std::move(pending_events_.front());
            pending_events_.pop_front();
            if (!ev.auto_turn) {
                kept.push_back(std::move(ev));
            }
        }
        pending_events_ = std::move(kept);
    }
    cv_.notify_all();
    monitor_cv_.notify_all();
    dispatch_external_notifications({}, true, false);
    return cancelled;
}

size_t BackgroundTracker::cancel_all() {
    std::vector<std::string> ids;
    {
        std::lock_guard<std::mutex> lock(mu_);
        for (const auto& id : insertion_order_) {
            auto it = items_.find(id);
            if (it != items_.end() && it->second->state == BgItemState::Running && !it->second->is_sync) {
                ids.push_back(id);
            }
        }
    }
    size_t count = 0;
    for (const auto& id : ids) {
        if (cancel_item(id).ok()) ++count;
    }
    return count;
}

bool BackgroundTracker::dismiss_item(const std::string& id) {
    bool changed = false;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = items_.find(id);
        if (it != items_.end() && bg_state_is_terminal(it->second->state)) {
            it->second->dismissed = true;
            changed = true;
        }
    }
    if (changed) dispatch_external_notifications({}, true, false);
    return changed;
}

size_t BackgroundTracker::dismiss_finished() {
    size_t count = 0;
    {
        std::lock_guard<std::mutex> lock(mu_);
        for (auto& [_, item] : items_) {
            if (bg_state_is_terminal(item->state) && !item->dismissed) {
                item->dismissed = true;
                ++count;
            }
        }
    }
    if (count > 0) dispatch_external_notifications({}, true, false);
    return count;
}

Result<BgItemSnapshot> BackgroundTracker::get_snapshot(const std::string& id) const {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = items_.find(id);
    if (it == items_.end()) return Result<BgItemSnapshot>::Err("Unknown background item: " + id);
    return Result<BgItemSnapshot>::Ok(make_snapshot_locked(*it->second));
}

Result<std::string> BackgroundTracker::get_output(const std::string& id, size_t max_bytes) const {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = items_.find(id);
    if (it == items_.end()) return Result<std::string>::Err("Unknown background item: " + id);
    const auto& item = *it->second;
    const std::string& src = !item.output_buf.empty() ? item.output_buf : item.result_summary;
    return Result<std::string>::Ok(to_valid_utf8(std::string(utf8_suffix(src, max_bytes))));
}

std::vector<BgItemSnapshot> BackgroundTracker::list_snapshots(bool include_dismissed) const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<BgItemSnapshot> out;
    out.reserve(insertion_order_.size());
    for (const auto& id : insertion_order_) {
        auto it = items_.find(id);
        if (it == items_.end()) continue;
        if (!include_dismissed && it->second->dismissed) continue;
        out.push_back(make_snapshot_locked(*it->second));
    }
    return out;
}

size_t BackgroundTracker::active_count() const {
    std::lock_guard<std::mutex> lock(mu_);
    size_t n = 0;
    for (const auto& [_, item] : items_) {
        if (item->state == BgItemState::Running) ++n;
    }
    return n;
}

size_t BackgroundTracker::visible_count() const {
    std::lock_guard<std::mutex> lock(mu_);
    size_t n = 0;
    for (const auto& [_, item] : items_) {
        if (!item->dismissed) ++n;
    }
    return n;
}

size_t BackgroundTracker::pending_event_count() const {
    std::lock_guard<std::mutex> lock(mu_);
    return pending_events_.size();
}

bool BackgroundTracker::has_pending_wakeup() const {
    std::lock_guard<std::mutex> lock(mu_);
    for (const auto& ev : pending_events_) {
        if (ev.wake_idle) return true;
    }
    return false;
}

bool BackgroundTracker::has_pending_events_or_hooks_for(const std::string& item_id) const {
    std::lock_guard<std::mutex> lock(mu_);
    if (in_flight_auto_hooks_ > 0) return true;
    for (const auto& ev : pending_events_) {
        if (ev.item_id == item_id) return true;
    }
    return false;
}

std::vector<BgEvent> BackgroundTracker::drain_auto_turn_events() {
    std::vector<BgEvent> out;
    std::lock_guard<std::mutex> lock(mu_);
    std::deque<BgEvent> kept;
    while (!pending_events_.empty()) {
        BgEvent ev = std::move(pending_events_.front());
        pending_events_.pop_front();
        if (ev.auto_turn) {
            out.push_back(std::move(ev));
        } else {
            kept.push_back(std::move(ev));
        }
    }
    pending_events_ = std::move(kept);
    return out;
}

std::vector<BgEvent> BackgroundTracker::drain_pending_events(bool include_auto_turns) {
    std::vector<BgEvent> out;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (include_auto_turns) {
            out.reserve(pending_events_.size());
            while (!pending_events_.empty()) {
                out.push_back(std::move(pending_events_.front()));
                pending_events_.pop_front();
            }
        } else {
            std::deque<BgEvent> kept;
            while (!pending_events_.empty()) {
                BgEvent ev = std::move(pending_events_.front());
                pending_events_.pop_front();
                if (ev.auto_turn) {
                    kept.push_back(std::move(ev));
                } else {
                    out.push_back(std::move(ev));
                }
            }
            pending_events_ = std::move(kept);
        }
    }
    return out;
}

std::vector<BgEvent> BackgroundTracker::recent_events(size_t max_count) const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<BgEvent> out;
    size_t start = event_history_.size() > max_count ? (event_history_.size() - max_count) : 0;
    for (size_t i = start; i < event_history_.size(); ++i) {
        out.push_back(event_history_[i]);
    }
    return out;
}

BgWaitResult BackgroundTracker::wait_for(const std::vector<std::string>& ids,
                                         bool wait_all,
                                         int64_t timeout_ms,
                                         const std::function<bool()>& should_cancel,
                                         bool include_auto_turns) {
    BgWaitResult res;
    int64_t clamped_to = timeout_ms <= 0 ? 30000 : std::clamp<int64_t>(timeout_ms, 50, 3600000);
    int64_t deadline = unix_now_ms() + clamped_to;

    std::unique_lock<std::mutex> lock(mu_);
    for (const auto& id : ids) {
        if (!items_.contains(id)) res.unknown.push_back(id);
    }
    if (!res.unknown.empty()) return res;
    std::vector<std::string> targets = ids;
    if (targets.empty()) {
        for (const auto& id : insertion_order_) {
            auto it = items_.find(id);
            if (it != items_.end() && it->second->state == BgItemState::Running && !it->second->is_sync) {
                if (!include_auto_turns && it->second->kind == BgItemKind::Watcher &&
                    it->second->trigger.action == WatchTriggerAction::WakeTurn) {
                    continue;
                }
                targets.push_back(id);
            }
        }
    }

    // Record baseline trigger counts so repeating watchers satisfy wait_for on their next trigger.
    std::map<std::string, int> baseline_triggers;
    for (const auto& tid : targets) {
        auto it = items_.find(tid);
        if (it != items_.end()) {
            baseline_triggers[tid] = it->second->trigger_count;
        }
    }

    auto is_item_ready = [&](const std::string& tid) -> bool {
        if (include_auto_turns && in_flight_auto_hooks_ > 0) return false;
        for (const auto& ev : pending_events_) {
            if (!include_auto_turns && ev.auto_turn) continue;
            if (ev.item_id == tid) return true;
        }
        auto it = items_.find(tid);
        if (it == items_.end()) return true;
        if (bg_state_is_terminal(it->second->state)) return true;
        auto bt = baseline_triggers.find(tid);
        if (bt != baseline_triggers.end() && it->second->trigger_count > bt->second &&
            !it->second->cooldown_pending) {
            return true;
        }
        return false;
    };

    auto check_satisfied = [&]() -> bool {
        if (include_auto_turns && in_flight_auto_hooks_ > 0) return false;
        if (targets.empty()) {
            for (const auto& ev : pending_events_) {
                if (!include_auto_turns && ev.auto_turn) continue;
                return true;
            }
            return false;
        }
        if (wait_all) {
            for (const auto& tid : targets) {
                if (!is_item_ready(tid)) return false;
            }
            return true;
        }
        for (const auto& tid : targets) {
            if (is_item_ready(tid)) return true;
        }
        return false;
    };

    while (!stopping_) {
        if (check_satisfied()) {
            res.satisfied = true;
            break;
        }
        if (should_cancel && should_cancel()) {
            res.cancelled = true;
            break;
        }
        int64_t rem = deadline - unix_now_ms();
        if (rem <= 0) {
            res.timed_out = true;
            break;
        }
        int64_t step = rem > 50 ? 50 : rem;
        cv_.wait_for(lock, std::chrono::milliseconds(step));
    }

    for (const auto& tid : targets) {
        auto it = items_.find(tid);
        if (it != items_.end()) {
            res.items.push_back(make_snapshot_locked(*it->second));
        }
    }
    // Drain events matching the waited targets (or all if targets empty),
    // preserving WakeTurn auto-turn events when include_auto_turns is false.
    if (!pending_events_.empty()) {
        std::deque<BgEvent> kept;
        while (!pending_events_.empty()) {
            BgEvent ev = std::move(pending_events_.front());
            pending_events_.pop_front();
            if (!include_auto_turns && ev.auto_turn) {
                kept.push_back(std::move(ev));
                continue;
            }
            bool match = targets.empty() ||
                         std::find(targets.begin(), targets.end(), ev.item_id) != targets.end();
            if (match) {
                res.events.push_back(std::move(ev));
            } else {
                kept.push_back(std::move(ev));
            }
        }
        pending_events_ = std::move(kept);
    }
    return res;
}

void BackgroundTracker::ensure_monitor_started_locked() {
    if (monitor_started_ || stopping_) return;
    monitor_started_ = true;
    monitor_thread_ = std::thread([this]() { monitor_loop(); });
}

void BackgroundTracker::monitor_loop() {
    while (true) {
        std::vector<BgEvent> emitted;
        std::vector<BgEvent> gated_auto;
        bool ui_dirty = false;
        bool has_wakeup = false;
        int64_t sleep_ms = 500;

        {
            std::unique_lock<std::mutex> lock(mu_);
            if (stopping_) break;

            int64_t now = unix_now_ms();
            int64_t next_wake = now + 500;
            bool any_active_monitored = false;

            // Walk a copy: the file watcher below unlocks while it scans, and an item registered
            // during that time can move insertion_order_'s storage.
            const std::vector<std::string> ids = insertion_order_;
            for (const auto& id : ids) {
                auto it = items_.find(id);
                if (it == items_.end()) continue;
                auto& w = *it->second;
                if (w.kind != BgItemKind::Watcher || w.state != BgItemState::Running) {
                    w.pid_watch.reset();
                    continue;
                }

                // 0. Flush any cooldown-coalesced auto-turn event once cooldown elapses.
                if (w.cooldown_pending) {
                    any_active_monitored = true;
                    if (now >= w.cooldown_flush_at_ms) {
                        int suppressed = w.suppressed_count;
                        std::string ev_name = std::move(w.pending_event_name);
                        std::string tgt_lbl = std::move(w.pending_target_label);
                        std::string sum = std::move(w.pending_summary);
                        std::string mline = std::move(w.pending_match);
                        int ecode = w.pending_exit_code;
                        bool reached_max = w.pending_reached_max_triggers;
                        w.cooldown_pending = false;
                        w.cooldown_flush_at_ms = 0;
                        w.suppressed_count = 0;
                        w.pending_event_name.clear();
                        w.pending_target_label.clear();
                        w.pending_summary.clear();
                        w.pending_match.clear();
                        w.pending_exit_code = -1;
                        w.pending_reached_max_triggers = false;
                        if (suppressed > 0) {
                            sum += "\n(coalesced " + std::to_string(suppressed) + " suppressed event(s))";
                        }
                        handle_watcher_fire_locked(w, ev_name, tgt_lbl, sum, mline, ecode,
                                                   reached_max, now, emitted, gated_auto);
                        ui_dirty = true;
                        if (w.state != BgItemState::Running) continue;
                    } else if (w.cooldown_flush_at_ms < next_wake) {
                        next_wake = w.cooldown_flush_at_ms;
                    }
                }

                // 1. Overall watcher timeout check.
                if (w.timeout_at_ms > 0) {
                    any_active_monitored = true;
                    if (now >= w.timeout_at_ms) {
                        w.state = BgItemState::TimedOut;
                        w.finished_at_ms = now;
                        w.updated_at_ms = now;
                        w.detail = "timed out";
                        w.result_summary = "Watcher " + w.id + " (" + w.title + ") timed out after " +
                                           format_duration_ms(now - w.started_at_ms) + ".";
                        push_tail_line(w.tail_lines, w.result_summary);
                        if (w.notify_on_complete) {
                            BgEvent ev;
                            ev.item_id = w.id;
                            ev.kind = BgItemKind::Watcher;
                            ev.state = BgItemState::TimedOut;
                            ev.title = w.title;
                            ev.summary = w.result_summary;
                            ev.timestamp_ms = now;
                            ev.wake_idle = true;
                            push_event_locked(std::move(ev), emitted);
                        }
                        ui_dirty = true;
                        continue;
                    }
                    if (w.timeout_at_ms < next_wake) next_wake = w.timeout_at_ms;
                }

                // 2. Timer watcher.
                if (w.watcher_kind == WatcherKind::Timer) {
                    any_active_monitored = true;
                    if (w.next_fire_ms == INT64_MAX) {
                        continue;
                    }
                    if (now >= w.next_fire_ms) {
                        ++w.trigger_count;
                        w.updated_at_ms = now;
                        std::string msg = "Timer " + w.id + " (" + w.title + ") fired (#" +
                                          std::to_string(w.trigger_count) + " after " +
                                          format_duration_ms(now - w.started_at_ms) + ").";
                        push_tail_line(w.tail_lines, msg);
                        w.result_summary = msg;
                        bool reached_max = !(w.repeat && w.trigger_count < w.max_triggers);
                        if (!reached_max) {
                            w.next_fire_ms = now + w.interval_ms;
                            w.detail = "fired #" + std::to_string(w.trigger_count) +
                                       " · next in " + format_duration_ms(w.interval_ms);
                            if (w.next_fire_ms < next_wake) next_wake = w.next_fire_ms;
                        } else {
                            // Disarm raw timer ticks once max_triggers is reached so cooldown
                            // coalescing does not keep re-firing on every monitor pass.
                            w.next_fire_ms = INT64_MAX;
                        }
                        handle_watcher_fire_locked(w, "timer", w.title, msg, msg, -1,
                                                   reached_max, now, emitted, gated_auto);
                        ui_dirty = true;
                    } else {
                        int64_t rem = w.next_fire_ms - now;
                        std::string next_d = "fires in " + format_duration_ms(rem);
                        if (w.trigger_count > 0) {
                            next_d = "fired #" + std::to_string(w.trigger_count) + " · " + next_d;
                        }
                        if (w.detail != next_d) {
                            w.detail = std::move(next_d);
                            ui_dirty = true;
                        }
                        if (w.next_fire_ms < next_wake) next_wake = w.next_fire_ms;
                    }
                    continue;
                }

                // 3. External OS PID exit watcher.
                if (w.watcher_kind == WatcherKind::ProcessExit && w.watch_pid > 0) {
                    any_active_monitored = true;
                    if (now >= w.next_fire_ms) {
                        if (w.pid_watch->has_exited()) {
                            w.next_fire_ms = INT64_MAX;  // a process exits only once
                            ++w.trigger_count;
                            w.updated_at_ms = now;
                            w.detail = "PID " + std::to_string(w.watch_pid) + " exited";
                            w.result_summary = "Process PID " + std::to_string(w.watch_pid) +
                                               " exited (watcher " + w.id + ").";
                            push_tail_line(w.tail_lines, w.result_summary);
                            handle_watcher_fire_locked(w, "exit", std::to_string(w.watch_pid),
                                                       w.result_summary, w.detail, -1,
                                                       /*reached_max_triggers=*/true, now,
                                                       emitted, gated_auto);
                            ui_dirty = true;
                        } else {
                            w.next_fire_ms = now + w.interval_ms;
                            if (w.next_fire_ms < next_wake) next_wake = w.next_fire_ms;
                        }
                    } else if (w.next_fire_ms < next_wake) {
                        next_wake = w.next_fire_ms;
                    }
                    continue;
                }

                // 4. OutputRegex watcher: a line without an end counts once nothing more has come for a moment.
                // The program may be waiting for an answer.
                if (w.watcher_kind == WatcherKind::OutputRegex) {
                    any_active_monitored = true;
                    const auto tit = items_.find(w.target_id);
                    if (tit == items_.end()) continue;
                    const size_t bytes = tit->second->total_output_bytes;
                    if (w.scanned_bytes == bytes || w.tried_bytes == bytes) continue;
                    const int64_t counts_at = tit->second->last_output_ms + kOpenLineMs;
                    if (now >= counts_at) {
                        check_output_watchers_locked(w.target_id, /*open_line_counts=*/true, emitted, gated_auto, ui_dirty);
                    } else {
                        next_wake = std::min(next_wake, counts_at);
                    }
                    continue;
                }

                // 5. FileChange watcher. Looking at the files needs no lock.
                if (w.watcher_kind == WatcherKind::FileChange) {
                    any_active_monitored = true;
                    if (w.pending_reached_max_triggers || w.deferred_reach_max ||
                        w.trigger_count >= w.max_triggers) {
                        continue;
                    }
                    if (w.paused_for_turn) {
                        int64_t wake_at = now + w.interval_ms;
                        if (wake_at < next_wake) next_wake = wake_at;
                        continue;
                    }
                    if (now >= w.next_fire_ms) {
                        const std::string wid = w.id;
                        const std::shared_ptr<const FileWatch> watch = w.file_watch;
                        const uint64_t baseline = w.baseline;
                        const std::function<void()> after_look = after_look_;
                        lock.unlock();
                        const auto start = std::chrono::steady_clock::now();
                        WatchedFiles fresh = watch->look([this] { return stop_looking_.load(); });
                        const FileRules names = watch->rules();
                        if (after_look) after_look();
                        lock.lock();
                        if (stopping_ || fresh.cancelled()) break;
                        now = unix_now_ms();
                        auto wit = items_.find(wid);
                        if (wit == items_.end() || wit->second->state != BgItemState::Running) {
                            continue;
                        }
                        auto& cur = *wit->second;
                        // Meanwhile, Proteus may have changed files itself, and noted them as known. This look
                        // can be older than that, so it says nothing.
                        if (cur.baseline != baseline) {
                            next_wake = std::min(next_wake, now + cur.interval_ms);
                            continue;
                        }
                        FileChanges changes = cur.files.update(std::move(fresh));
                        watch->hide_names(changes, names);
                        cur.look_ms = ms_since(start);
                        ui_dirty = cur.rest_from(now) || ui_dirty;

                        if (changes.count() > 0) {
                            ++cur.trigger_count;
                            cur.updated_at_ms = now;
                            std::string diff_msg;
                            auto append_list = [&](const char* tag, const std::vector<std::string>& lst) {
                                for (size_t i = 0; i < lst.size() && i < 12; ++i) {
                                    if (!diff_msg.empty()) diff_msg.push_back('\n');
                                    diff_msg += std::string(tag) + " " + lst[i];
                                }
                                if (lst.size() > 12) {
                                    diff_msg += "\n" + std::string(tag) + " ... +" +
                                                std::to_string(lst.size() - 12) + " more";
                                }
                            };
                            append_list("+", changes.created);
                            append_list("~", changes.modified);
                            append_list("-", changes.deleted);
                            if (changes.unnamed > 0) {
                                diff_msg += (diff_msg.empty() ? "" : "\n") + number_of(changes.unnamed, "file whose name a rule hides", "files whose names a rule hides");
                            }

                            size_t total_chg = changes.count();
                            std::string headline = "File change detected (" + std::to_string(total_chg) +
                                                   " path(s)) for watcher " + cur.id + ":";
                            cur.result_summary = headline + "\n" + diff_msg;
                            push_tail_line(cur.tail_lines, headline);
                            if (!changes.created.empty()) push_tail_line(cur.tail_lines, "+ " + changes.created.front());
                            if (!changes.modified.empty()) push_tail_line(cur.tail_lines, "~ " + changes.modified.front());
                            if (!changes.deleted.empty()) push_tail_line(cur.tail_lines, "- " + changes.deleted.front());

                            bool reached_max = !(cur.repeat && cur.trigger_count < cur.max_triggers);
                            if (!reached_max) {
                                cur.detail = number_of(static_cast<size_t>(cur.trigger_count), "change", "changes") +
                                             " · " + cur.files.status();
                                if (cur.next_fire_ms < next_wake) next_wake = cur.next_fire_ms;
                            } else {
                                cur.detail = number_of(total_chg, "file", "files") + " changed";
                            }
                            handle_watcher_fire_locked(cur, "file", watch->path(),
                                                       cur.result_summary, diff_msg, -1,
                                                       reached_max, now, emitted, gated_auto);
                            if (cur.cooldown_pending && cur.cooldown_flush_at_ms < next_wake) {
                                next_wake = cur.cooldown_flush_at_ms;
                            }
                            ui_dirty = true;
                        } else if (cur.next_fire_ms < next_wake) {
                            next_wake = cur.next_fire_ms;
                        }
                    } else if (w.next_fire_ms < next_wake) {
                        next_wake = w.next_fire_ms;
                    }
                }
            }

            for (const auto& ev : emitted) {
                if (ev.wake_idle) has_wakeup = true;
            }
            sleep_ms = any_active_monitored ? std::clamp<int64_t>(next_wake - unix_now_ms(), 25, 250) : 500;
        }

        if (!emitted.empty()) cv_.notify_all();
        if (ui_dirty || !emitted.empty() || !gated_auto.empty()) {
            dispatch_external_notifications(emitted, gated_auto, ui_dirty, has_wakeup);
        }

        std::unique_lock<std::mutex> lock(mu_);
        if (stopping_) break;
        monitor_cv_.wait_for(lock, std::chrono::milliseconds(sleep_ms), [this]() { return stopping_; });
    }
}

void BackgroundTracker::finalize_exhausted_watcher_locked(TrackedItem& w,
                                                          int64_t now,
                                                          std::vector<BgEvent>& emitted_events) {
    w.state = BgItemState::Completed;
    w.dismissed = true;
    w.finished_at_ms = now;
    w.updated_at_ms = now;
    w.cooldown_pending = false;
    w.cooldown_flush_at_ms = 0;
    w.detail = "auto-turn budget exhausted";
    std::string sum = "Watcher " + w.id + " (" + w.title + ") auto-turn budget exhausted (" +
                      std::to_string(w.auto_turns_dispatched) + "/" +
                      std::to_string(w.trigger.max_auto_turns) + ").";
    push_tail_line(w.tail_lines, sum);
    if (w.notify_on_complete) {
        BgEvent ev;
        ev.item_id = w.id;
        ev.kind = BgItemKind::Watcher;
        ev.state = BgItemState::Completed;
        ev.title = w.title;
        ev.summary = std::move(sum);
        ev.timestamp_ms = now;
        ev.wake_idle = false;
        ev.auto_turn = false;
        push_event_locked(std::move(ev), emitted_events);
    }
}

void BackgroundTracker::handle_watcher_fire_locked(TrackedItem& w,
                                                   std::string_view event_name,
                                                   std::string_view target_label,
                                                   const std::string& raw_summary,
                                                   const std::string& match_text,
                                                   int exit_code,
                                                   bool reached_max_triggers,
                                                   int64_t now,
                                                   std::vector<BgEvent>& emitted_events,
                                                   std::vector<BgEvent>& gated_auto_events,
                                                   bool bypass_cooldown) {
    if (w.trigger.action != WatchTriggerAction::WakeTurn) {
        if (reached_max_triggers) {
            w.state = BgItemState::Completed;
            w.dismissed = true;
            w.finished_at_ms = now;
            if (w.detail.empty()) w.detail = "fired #" + std::to_string(w.trigger_count);
        }
        if (w.notify_on_complete) {
            BgEvent ev;
            ev.item_id = w.id;
            ev.kind = BgItemKind::Watcher;
            ev.state = BgItemState::Completed;
            ev.title = w.title;
            ev.summary = raw_summary;
            ev.timestamp_ms = now;
            ev.wake_idle = true;
            push_event_locked(std::move(ev), emitted_events);
        }
        return;
    }

    // 1. Auto-turn budget already exhausted? (If hooks are still in flight for this watcher,
    // wait for hook verdict before finalizing budget exhaustion.)
    if (w.auto_turns_dispatched >= w.trigger.max_auto_turns) {
        if (w.in_flight_hooks == 0) {
            finalize_exhausted_watcher_locked(w, now, emitted_events);
        }
        return;
    }

    // 2. Cooldown coalescing for burst events (skipped when flushing on target exit).
    if (!bypass_cooldown && w.last_auto_turn_ms > 0 &&
        (now - w.last_auto_turn_ms) < w.trigger.cooldown_ms) {
        ++w.suppressed_count;
        w.cooldown_pending = true;
        w.cooldown_flush_at_ms = w.last_auto_turn_ms + w.trigger.cooldown_ms;
        w.pending_event_name = std::string(event_name);
        w.pending_target_label = std::string(target_label);
        w.pending_summary = raw_summary;
        w.pending_match = match_text;
        w.pending_exit_code = exit_code;
        w.pending_reached_max_triggers = w.pending_reached_max_triggers || reached_max_triggers;
        w.detail = "coalescing (" + std::to_string(w.suppressed_count) + " suppressed)";
        ensure_monitor_started_locked();
        monitor_cv_.notify_all();
        return;
    }

    // 3. Emit autonomous WakeTurn event!
    ++w.auto_turns_dispatched;
    w.prev_last_auto_turn_ms = w.last_auto_turn_ms;
    w.last_auto_turn_ms = now;

    BgEvent ev;
    ev.item_id = w.id;
    ev.kind = BgItemKind::Watcher;
    ev.state = BgItemState::Completed;
    ev.title = w.title;
    ev.summary = raw_summary;
    ev.timestamp_ms = now;
    ev.wake_idle = true;
    ev.auto_turn = true;
    ev.pause_on_user_input = w.trigger.pause_on_user_input;
    ev.trigger_watcher_id = w.id;
    ev.auto_turn_epoch = auto_turn_epoch_;
    ev.trigger_index = w.auto_turns_dispatched;
    ev.trigger_max = w.trigger.max_auto_turns;
    ev.auto_turn_prompt = render_trigger_prompt(
        w.trigger, event_name, target_label, raw_summary, match_text,
        exit_code, ev.trigger_index, session_tag_);

    if (auto_turn_hook_cb_) {
        ev.seq = next_seq_++;
        ++in_flight_auto_hooks_;
        ++w.in_flight_hooks;
        if (reached_max_triggers) w.deferred_reach_max = true;
        gated_auto_events.push_back(std::move(ev));
        return;
    }

    push_event_locked(std::move(ev), emitted_events);

    // 4. Enforce terminal transition after budget exhaustion or max_triggers.
    if (w.auto_turns_dispatched >= w.trigger.max_auto_turns) {
        finalize_exhausted_watcher_locked(w, now, emitted_events);
    } else if (reached_max_triggers) {
        w.state = BgItemState::Completed;
        w.dismissed = true;
        w.finished_at_ms = now;
    }
}

void BackgroundTracker::check_output_watchers_locked(const std::string& target_id,
                                                     bool open_line_counts,
                                                     std::vector<BgEvent>& emitted_events,
                                                     std::vector<BgEvent>& gated_auto_events,
                                                     bool& ui_dirty) {
    auto tit = items_.find(target_id);
    if (tit == items_.end()) return;
    const auto& target = *tit->second;
    int64_t now = unix_now_ms();
    if (bg_state_is_terminal(target.state)) open_line_counts = true;

    // Base cumulative byte offset corresponding to target.output_buf[0].
    size_t buf_start_offset = target.total_output_bytes - target.output_buf.size();

    for (const auto& wid : insertion_order_) {
        auto wit = items_.find(wid);
        if (wit == items_.end()) continue;
        auto& w = *wit->second;
        if (w.kind != BgItemKind::Watcher || w.watcher_kind != WatcherKind::OutputRegex ||
            w.state != BgItemState::Running || w.target_id != target_id) {
            continue;
        }
        if (w.trigger_count >= w.max_triggers || w.pending_reached_max_triggers ||
            w.deferred_reach_max) {
            continue;
        }
        size_t scan_from = std::max(w.scanned_bytes, buf_start_offset);
        if (scan_from >= target.total_output_bytes) continue;

        size_t rel_start = scan_from - buf_start_offset;
        std::string_view unread(target.output_buf.data() + rel_start,
                                target.output_buf.size() - rel_start);

        size_t pos = 0;
        while (pos < unread.size() && w.state == BgItemState::Running &&
               w.trigger_count < w.max_triggers && !w.pending_reached_max_triggers &&
               !w.deferred_reach_max) {
            size_t nl = unread.find('\n', pos);
            const bool open = nl == std::string_view::npos;
            if (open && (!open_line_counts || w.tried_bytes == target.total_output_bytes)) break;
            size_t line_end = open ? unread.size() : nl;
            size_t clean_end = (line_end > pos && unread[line_end - 1] == '\r') ? (line_end - 1) : line_end;
            std::string line(unread.substr(pos, clean_end - pos));
            std::string cleaned = clean_terminal_output(line);

            bool matched = false;
            if (w.regex) {
                matched = w.regex->find(cleaned).has_value();
                if (w.regex->end() != TextRegex::End::Complete) {  // everybody waits for the lock, so not again
                    w.state = BgItemState::Failed;
                    w.finished_at_ms = w.updated_at_ms = unix_now_ms();
                    w.detail = "the regex ran out of time or memory";
                    w.result_summary = "Output watcher " + w.id + " ended: its regex /" + w.pattern +
                                       "/ ran out of time or memory in a line of " + target_id + ". Try a simpler one.";
                    push_tail_line(w.tail_lines, w.detail);
                    if (w.notify_on_complete) {
                        BgEvent ev;
                        ev.item_id = w.id;
                        ev.kind = BgItemKind::Watcher;
                        ev.state = w.state;
                        ev.title = w.title;
                        ev.summary = w.result_summary;
                        ev.timestamp_ms = w.finished_at_ms;
                        ev.wake_idle = true;
                        push_event_locked(std::move(ev), emitted_events);
                    }
                    ui_dirty = true;
                }
            } else if (w.ignore_case) {
                matched = contains_icase(cleaned, w.pattern_lower);
            } else {
                matched = (cleaned.find(w.pattern) != std::string::npos);
            }

            size_t next_pos = open ? unread.size() : (nl + 1);
            // An open line can go on. Unless it matches already, it is looked at again as a whole.
            if (open) w.tried_bytes = target.total_output_bytes;
            if (!open || matched) w.scanned_bytes = scan_from + next_pos;
            pos = next_pos;

            if (matched) {
                ++w.trigger_count;
                w.updated_at_ms = now;
                std::string match_line = one_line_trim(cleaned, 160);
                std::string summary = "Output watcher " + w.id + " matched /" + w.pattern +
                                      "/ on " + target_id + " (#" + std::to_string(w.trigger_count) +
                                      "):\n" + match_line;
                w.result_summary = summary;
                push_tail_line(w.tail_lines, "MATCH #" + std::to_string(w.trigger_count) + ": " + match_line);
                bool reached_max = !(w.repeat && w.trigger_count < w.max_triggers);
                if (!reached_max) {
                    w.detail = "matched #" + std::to_string(w.trigger_count) + ": " + one_line_trim(cleaned, 40);
                } else {
                    w.detail = "matched: " + one_line_trim(cleaned, 48);
                }
                handle_watcher_fire_locked(w, "output", target_id, summary, match_line, -1,
                                           reached_max, now, emitted_events, gated_auto_events);
                ui_dirty = true;
            }
        }
    }
}

void BackgroundTracker::check_exit_watchers_locked(const std::string& target_id,
                                                   BgItemState target_state,
                                                   int exit_code,
                                                   const std::string& target_summary,
                                                   std::vector<BgEvent>& emitted_events,
                                                   std::vector<BgEvent>& gated_auto_events,
                                                   bool& ui_dirty) {
    int64_t now = unix_now_ms();
    for (const auto& wid : insertion_order_) {
        auto wit = items_.find(wid);
        if (wit == items_.end()) continue;
        auto& w = *wit->second;
        if (w.kind != BgItemKind::Watcher || w.state != BgItemState::Running ||
            w.target_id != target_id) {
            continue;
        }
        if (w.watcher_kind == WatcherKind::ProcessExit) {
            ++w.trigger_count;
            w.state = BgItemState::Completed;
            w.dismissed = true;
            w.exit_code = exit_code;
            w.finished_at_ms = now;
            w.updated_at_ms = now;
            w.detail = target_id + " " + bg_item_state_name(target_state) +
                       (exit_code >= 0 ? (" (exit " + std::to_string(exit_code) + ")") : "");
            w.result_summary = "Exit watcher " + w.id + ": target " + target_id + " " +
                               bg_item_state_name(target_state) +
                               (exit_code >= 0 ? (" (exit " + std::to_string(exit_code) + ")") : "") + ".";
            if (!target_summary.empty()) {
                w.result_summary.append("\nOutput:\n").append(utf8_suffix(target_summary, 500));
            }
            push_tail_line(w.tail_lines, w.detail);
            bool is_failure = (target_state == BgItemState::Failed ||
                               target_state == BgItemState::TimedOut ||
                               (target_state == BgItemState::Completed && exit_code != 0));
            if (w.trigger.action == WatchTriggerAction::WakeTurn &&
                w.trigger.only_on_failure && !is_failure) {
                w.detail += " (auto-turn suppressed: clean exit)";
                if (w.notify_on_complete) {
                    BgEvent ev;
                    ev.item_id = w.id;
                    ev.kind = BgItemKind::Watcher;
                    ev.state = BgItemState::Completed;
                    ev.title = w.title;
                    ev.summary = w.result_summary + " (only_on_failure: auto-turn suppressed)";
                    ev.timestamp_ms = now;
                    ev.wake_idle = false;
                    ev.auto_turn = false;
                    push_event_locked(std::move(ev), emitted_events);
                }
            } else {
                handle_watcher_fire_locked(w, "exit", target_id, w.result_summary,
                                           target_summary, exit_code, /*reached_max_triggers=*/true,
                                           now, emitted_events, gated_auto_events);
            }
            ui_dirty = true;
        } else if (w.watcher_kind == WatcherKind::OutputRegex) {
            if (w.cooldown_pending) {
                int suppressed = w.suppressed_count;
                std::string ev_name = std::move(w.pending_event_name);
                std::string tgt_lbl = std::move(w.pending_target_label);
                std::string sum = std::move(w.pending_summary);
                std::string mline = std::move(w.pending_match);
                int ecode = w.pending_exit_code;
                w.cooldown_pending = false;
                w.cooldown_flush_at_ms = 0;
                w.suppressed_count = 0;
                if (suppressed > 0) {
                    sum += "\n(coalesced " + std::to_string(suppressed) + " suppressed event(s))";
                }
                handle_watcher_fire_locked(w, ev_name, tgt_lbl, sum, mline, ecode,
                                           /*reached_max_triggers=*/true, now,
                                           emitted_events, gated_auto_events,
                                           /*bypass_cooldown=*/true);
            }
            // Target ended while output watcher was still active.
            w.state = BgItemState::Completed;
            w.dismissed = true;
            w.finished_at_ms = now;
            w.updated_at_ms = now;
            w.detail = (w.trigger_count > 0)
                           ? ("ended after " + std::to_string(w.trigger_count) + " match(es)")
                           : "target ended without match";
            if (w.trigger_count == 0) {
                w.result_summary = "Output watcher " + w.id + ": target " + target_id + " " +
                                   bg_item_state_name(target_state) + " without matching /" +
                                   w.pattern + "/.";
                push_tail_line(w.tail_lines, w.result_summary);
                if (w.notify_on_complete) {
                    BgEvent ev;
                    ev.item_id = w.id;
                    ev.kind = BgItemKind::Watcher;
                    ev.state = BgItemState::Completed;
                    ev.title = w.title;
                    ev.summary = w.result_summary;
                    ev.timestamp_ms = now;
                    ev.wake_idle = true;
                    push_event_locked(std::move(ev), emitted_events);
                }
            }
            ui_dirty = true;
        }
    }
}

void BackgroundTracker::push_event_locked(BgEvent ev, std::vector<BgEvent>& emitted_events) {
    ev.seq = next_seq_++;
    event_history_.push_back(ev);
    while (event_history_.size() > kMaxEventHistory) {
        event_history_.pop_front();
    }
    pending_events_.push_back(ev);
    while (pending_events_.size() > kMaxPendingEvents) {
        pending_events_.pop_front();
    }
    emitted_events.push_back(std::move(ev));
}

void BackgroundTracker::dispatch_external_notifications(const std::vector<BgEvent>& emitted_events,
                                                        const std::vector<BgEvent>& gated_auto_events,
                                                        bool ui_dirty,
                                                        bool has_wakeup) {
    UiNotifyCallback ui_cb;
    EventHookCallback hook_cb;
    AutoTurnHookCallback auto_hook_cb;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (stopping_) {
            if (!gated_auto_events.empty()) {
                if (in_flight_auto_hooks_ >= gated_auto_events.size()) {
                    in_flight_auto_hooks_ -= gated_auto_events.size();
                } else {
                    in_flight_auto_hooks_ = 0;
                }
            }
            return;
        }
        ui_cb = ui_cb_;
        hook_cb = event_hook_cb_;
        auto_hook_cb = auto_turn_hook_cb_;
    }

    bool approved_any = false;
    std::vector<BgEvent> deferred_emitted;
    if (!gated_auto_events.empty()) {
        for (const auto& ev : gated_auto_events) {
            AutoTurnHookDecision dec;
            if (auto_hook_cb) {
                dec = auto_hook_cb(ev);
            }
            std::lock_guard<std::mutex> lock(mu_);
            if (in_flight_auto_hooks_ > 0) --in_flight_auto_hooks_;
            auto wit = items_.find(ev.trigger_watcher_id);
            if (wit != items_.end() && wit->second->in_flight_hooks > 0) {
                --wit->second->in_flight_hooks;
            }
            if (stopping_) continue;
            // Drop late hook outcomes if auto-turns were cleared / session switched, or if the
            // watcher was cancelled or removed while the hook ran.
            if (ev.auto_turn_epoch != auto_turn_epoch_ || wit == items_.end() ||
                wit->second->state == BgItemState::Cancelled) {
                continue;
            }
            int64_t now = unix_now_ms();
            if (dec.vetoed) {
                auto& w = *wit->second;
                // Roll back reserved auto-turn slot and pre-reservation cooldown timestamp so
                // vetoes neither burn budget nor extend cooldown.
                if (w.auto_turns_dispatched > 0) --w.auto_turns_dispatched;
                w.last_auto_turn_ms = (w.auto_turns_dispatched == 0) ? 0 : w.prev_last_auto_turn_ms;
                std::string note = "auto-turn vetoed by hook" +
                                   (dec.reason.empty() ? "" : (": " + dec.reason));
                w.detail = note;
                push_tail_line(w.tail_lines, note);
                if (w.deferred_reach_max && w.in_flight_hooks == 0) {
                    w.deferred_reach_max = false;
                    if (w.state == BgItemState::Running) {
                        w.state = BgItemState::Completed;
                        w.dismissed = true;
                        w.finished_at_ms = now;
                        w.updated_at_ms = now;
                    }
                }
                ui_dirty = true;
                BgEvent veto_ev;
                veto_ev.item_id = ev.item_id;
                veto_ev.kind = ev.kind;
                veto_ev.state = ev.state;
                veto_ev.title = ev.title;
                veto_ev.summary = "Auto-turn vetoed by BackgroundEvent hook" +
                                  (dec.reason.empty() ? "." : (": " + dec.reason));
                veto_ev.timestamp_ms = now;
                veto_ev.wake_idle = false;
                veto_ev.auto_turn = false;
                std::vector<BgEvent> sink;
                push_event_locked(std::move(veto_ev), sink);
            } else {
                BgEvent approved = ev;
                if (!dec.rewritten_prompt.empty()) {
                    approved.auto_turn_prompt = std::move(dec.rewritten_prompt);
                }
                event_history_.push_back(approved);
                while (event_history_.size() > kMaxEventHistory) {
                    event_history_.pop_front();
                }
                pending_events_.push_back(approved);
                while (pending_events_.size() > kMaxPendingEvents) {
                    pending_events_.pop_front();
                }
                if (wit != items_.end()) {
                    auto& w = *wit->second;
                    if (w.auto_turns_dispatched >= w.trigger.max_auto_turns &&
                        w.in_flight_hooks == 0 && w.detail != "auto-turn budget exhausted" &&
                        w.state != BgItemState::Cancelled) {
                        w.deferred_reach_max = false;
                        finalize_exhausted_watcher_locked(w, now, deferred_emitted);
                    } else if (w.deferred_reach_max && w.in_flight_hooks == 0) {
                        w.deferred_reach_max = false;
                        if (w.state == BgItemState::Running) {
                            w.state = BgItemState::Completed;
                            w.dismissed = true;
                            w.finished_at_ms = now;
                            w.updated_at_ms = now;
                        }
                    }
                }
                approved_any = true;
                has_wakeup = true;
            }
        }
        cv_.notify_all();
    }

    if (hook_cb) {
        for (const auto& ev : emitted_events) {
            hook_cb(ev);
        }
        for (const auto& ev : deferred_emitted) {
            hook_cb(ev);
        }
    }
    if (ui_cb && (ui_dirty || has_wakeup || approved_any)) {
        ui_cb(has_wakeup);
    }
}

BgItemSnapshot BackgroundTracker::make_snapshot_locked(const TrackedItem& item) {
    BgItemSnapshot s;
    s.id = item.id;
    s.kind = item.kind;
    s.watcher_kind = item.watcher_kind;
    s.state = item.state;
    s.title = item.title;
    s.detail = item.detail;
    s.command_or_prompt = item.command_or_prompt;
    s.target_id = item.target_id;
    s.pattern = item.pattern;
    s.session_id = item.session_id;
    s.worktree_path = item.worktree_path;
    s.exit_code = item.exit_code;
    s.turns_executed = item.turns_executed;
    s.tool_calls_executed = item.tool_calls_executed;
    s.trigger_count = item.trigger_count;
    s.max_triggers = item.max_triggers;
    s.trigger_action = item.trigger.action;
    s.trigger_prompt_template = item.trigger.prompt_template;
    s.only_on_failure = item.trigger.only_on_failure;
    s.auto_turns_dispatched = item.auto_turns_dispatched;
    s.max_auto_turns = (item.trigger.action == WatchTriggerAction::WakeTurn) ? item.trigger.max_auto_turns : 0;
    s.cooldown_ms = (item.trigger.action == WatchTriggerAction::WakeTurn) ? item.trigger.cooldown_ms : 0;
    s.suppressed_count = item.suppressed_count;
    s.interval_ms = item.interval_ms;
    s.next_fire_ms = item.next_fire_ms;
    s.timeout_at_ms = item.timeout_at_ms;
    s.started_at_ms = item.started_at_ms;
    s.finished_at_ms = item.finished_at_ms;
    s.updated_at_ms = item.updated_at_ms;
    s.notify_on_complete = item.notify_on_complete;
    s.is_sync = item.is_sync;
    s.dismissed = item.dismissed;
    std::deque<std::string> open_line;
    push_tail_line(open_line, item.partial_line);  // a program may be waiting for an answer to it
    s.tail_lines.assign(item.tail_lines.begin(), item.tail_lines.end());
    s.tail_lines.insert(s.tail_lines.end(), open_line.begin(), open_line.end());
    s.result_summary = item.result_summary;
    s.notes = item.notes;
    return s;
}

std::string BackgroundTracker::format_item_detail(const BgItemSnapshot& snap,
                                                  size_t max_tail_lines) {
    int64_t now = unix_now_ms();
    int64_t dur_ms = (snap.state == BgItemState::Running ? now : snap.finished_at_ms) - snap.started_at_ms;
    std::string out;
    out += "id: " + snap.id + "\n";
    out += "kind: " + std::string(bg_item_kind_name(snap.kind));
    if (snap.kind == BgItemKind::Watcher) {
        out += " (" + std::string(watcher_kind_name(snap.watcher_kind)) + ")";
    }
    out += "\n";
    out += "state: " + std::string(bg_item_state_name(snap.state)) + "\n";
    out += "title: " + snap.title + "\n";
    if (!snap.detail.empty()) out += "status: " + snap.detail + "\n";
    if (!snap.notes.empty()) out += snap.notes + "\n";
    out += "elapsed: " + format_duration_ms(dur_ms) + "\n";
    if (snap.kind == BgItemKind::Shell) {
        out += "exit_code: " + std::to_string(snap.exit_code) + "\n";
        out += "command: " + snap.command_or_prompt + "\n";
    } else if (snap.kind == BgItemKind::Subagent) {
        out += "turns: " + std::to_string(snap.turns_executed) +
               " | tool_calls: " + std::to_string(snap.tool_calls_executed) + "\n";
        if (!snap.session_id.empty()) out += "session_id: " + snap.session_id + "\n";
        if (!snap.worktree_path.empty()) out += "worktree: " + snap.worktree_path + "\n";
    } else if (snap.kind == BgItemKind::Watcher) {
        if (!snap.target_id.empty()) out += "target: " + snap.target_id + "\n";
        if (!snap.pattern.empty()) out += "pattern: " + snap.pattern + "\n";
        out += "triggers: " + std::to_string(snap.trigger_count) + "/" +
               std::to_string(snap.max_triggers) + "\n";
        if (snap.trigger_action == WatchTriggerAction::WakeTurn) {
            out += "on_trigger: turn [AUTO " + std::to_string(snap.auto_turns_dispatched) + "/" +
                   std::to_string(snap.max_auto_turns) + "]\n";
            out += "cooldown_ms: " + std::to_string(snap.cooldown_ms) + "\n";
            if (snap.only_on_failure) out += "only_on_failure: true\n";
            if (snap.suppressed_count > 0) {
                out += "suppressed_coalesced: " + std::to_string(snap.suppressed_count) + "\n";
            }
        }
    }
    if (!snap.result_summary.empty()) {
        out += "\n--- Result ---\n" + snap.result_summary + "\n";
    }
    if (!snap.tail_lines.empty()) {
        out += "\n--- Recent Activity / Output ---\n";
        size_t start = snap.tail_lines.size() > max_tail_lines
                           ? (snap.tail_lines.size() - max_tail_lines)
                           : 0;
        for (size_t i = start; i < snap.tail_lines.size(); ++i) {
            out += snap.tail_lines[i] + "\n";
        }
    }
    return out;
}

std::string BackgroundTracker::format_item_list(const std::vector<BgItemSnapshot>& items,
                                                bool active_only) {
    int64_t now = unix_now_ms();
    std::string out;
    size_t shown = 0;
    for (const auto& s : items) {
        if (active_only && s.state != BgItemState::Running) continue;
        int64_t dur_ms = (s.state == BgItemState::Running ? now : s.finished_at_ms) - s.started_at_ms;
        out += s.id + "  [" + bg_item_kind_name(s.kind);
        if (s.kind == BgItemKind::Watcher) {
            out += ":" + std::string(watcher_kind_name(s.watcher_kind));
        }
        out += "]  " + std::string(bg_item_state_name(s.state)) + "  (" +
               format_duration_ms(dur_ms) + ")  ";
        if (s.kind == BgItemKind::Watcher && s.trigger_action == WatchTriggerAction::WakeTurn) {
            out += "[AUTO " + std::to_string(s.auto_turns_dispatched) + "/" +
                   std::to_string(s.max_auto_turns) + "] ";
        }
        out += s.title;
        if (!s.detail.empty()) {
            out += "  —  " + s.detail;
        }
        out.push_back('\n');
        ++shown;
    }
    if (shown == 0) {
        return active_only ? "(no active background tasks or watchers)"
                           : "(no background tasks or watchers)";
    }
    return out;
}

std::string BackgroundTracker::format_events_note(const std::vector<BgEvent>& events) {
    if (events.empty()) return "";
    std::string out = "Background tracker event(s):\n";
    for (const auto& ev : events) {
        out += "- [" + std::string(bg_item_kind_name(ev.kind)) + " " + ev.item_id + " | " +
               bg_item_state_name(ev.state) + "] " + ev.summary + "\n";
    }
    return to_valid_utf8(trim(out));
}

}  // namespace proteus
