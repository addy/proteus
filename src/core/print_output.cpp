#include "core/print_output.hpp"

#include "core/json_compact.hpp"
#include "core/process_util.hpp"
#include "core/program.hpp"
#include "core/utf8.hpp"
#include "llm/error_text.hpp"
#include "llm/provider.hpp"
#include "overlay/overlay.hpp"
#include "security/permissions.hpp"

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <poll.h>
#include <signal.h>
#include <string_view>
#include <unistd.h>

namespace proteus {

namespace {

// --- Lines ---

class PrintOutLine {
public:
    explicit PrintOutLine(const char* type) {
        yyjson_mut_doc_set_root(doc_, root_);
        text("type", type);
    }
    ~PrintOutLine() { yyjson_mut_doc_free(doc_); }
    PrintOutLine(const PrintOutLine&) = delete;
    PrintOutLine& operator=(const PrintOutLine&) = delete;

    void text(const char* key, std::string_view value) {
        (void)yyjson_mut_obj_add_strncpy(doc_, root_, key, value.data(), value.size());
    }
    void number(const char* key, int64_t value) { (void)yyjson_mut_obj_add_int(doc_, root_, key, value); }
    void flag(const char* key, bool value) { (void)yyjson_mut_obj_add_bool(doc_, root_, key, value); }
    std::string json() const { return serialize_mut(doc_); }

private:
    yyjson_mut_doc* doc_ = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root_ = yyjson_mut_obj(doc_);
};

// `exit_code` is -1 if Proteus doesn't end with this.
std::string print_out_result(const std::string& session_id, int exit_code, const TurnProblem& problem,
                             const std::optional<TurnSummary>& summary) {
    PrintOutLine line("result");
    line.flag("is_error", exit_code > 0 || !problem.message.empty());
    if (exit_code >= 0) line.number("exit_code", exit_code);
    if (!session_id.empty()) line.text("session_id", session_id);
    if (!problem.kind.empty()) line.text("reason", problem.kind);
    if (!problem.message.empty()) line.text("error", problem.message);
    if (summary) {
        if (problem.message.empty() || !summary->final_text.empty()) line.text("text", summary->final_text);
        if (summary->verified) line.flag("verified", *summary->verified);
        line.number("turns", summary->turns_executed);
        line.number("tool_calls", summary->tool_calls_executed);
        line.number("input_tokens", summary->total_input_tokens);
        line.number("output_tokens", summary->total_output_tokens);
        line.number("cache_read_tokens", summary->total_cache_read_tokens);
    }
    return line.json();
}

// --- The last line if a signal ends Proteus ---

// Only async-signal-safe calls are allowed then, so these lines are made before.
struct PrintOutSignalLines {
    std::string hangup, interrupt, terminate;
};
std::atomic<const PrintOutSignalLines*> g_print_out_open{nullptr};  // null if there is no last line to come
std::atomic<bool> g_print_out_writing{false};

void print_out_end_by_signal(int sig) {
    const PrintOutSignalLines* lines = g_print_out_open.exchange(nullptr);
    // Another thread may be in the middle of a line. If it's this one, the line stays as it is.
    for (int i = 0; i < 20 && g_print_out_writing; ++i) {
        const struct timespec moment {0, 5 * 1000 * 1000};
        (void)nanosleep(&moment, nullptr);
    }
    if (!lines) return;
    // Ctrl+C has to work also if nobody reads the output any more.
    struct pollfd out {STDOUT_FILENO, POLLOUT, 0};
    if (poll(&out, 1, 100) <= 0) return;
    const std::string& line = sig == SIGINT ? lines->interrupt : sig == SIGTERM ? lines->terminate : lines->hangup;
    if (g_print_out_writing) (void)!write(STDOUT_FILENO, "\n", 1);
    (void)!write(STDOUT_FILENO, line.data(), line.size());
}

void print_out_expect_signals(const std::string& session_id) {
    const auto line = [&](int sig, const char* name) {
        return print_out_result(session_id, 128 + sig, {"", std::string("Stopped by ") + name + "."}, {}) + "\n";
    };
    // The lines from before stay in memory, because a signal may be using them right now.
    g_print_out_open = new PrintOutSignalLines{line(SIGHUP, "SIGHUP"), line(SIGINT, "SIGINT"), line(SIGTERM, "SIGTERM")};
}

// Why some of the output got lost, as errno. A reader that has seen enough, such as `head`, closes the pipe. That isn't a
// problem.
std::atomic<int> g_print_out_lost{0};

// Whether the user wants Proteus to end. Null in modes that a signal ends at once.
std::atomic<bool (*)()> g_print_out_stop{nullptr};

// Waits until the reader takes more. Returns false if Proteus is to end before that.
bool print_out_wait(int fd, bool (*stop)()) {
    struct pollfd out {fd, POLLOUT, 0};
    while (true) {
        const int ready = poll(&out, 1, stop ? 100 : -1);
        if (ready > 0 || (ready < 0 && errno != EINTR)) return true;  // if something is wrong with it, write() says what
        if (stop && stop()) return false;
    }
}

void print_out_text(std::string_view text, FILE* to) {
    (void)std::fflush(to);
    const int fd = fileno(to);
    const auto stop = g_print_out_stop.load();
    while (!text.empty()) {
        // A signal doesn't end a write() that waits for the reader. So it gets only what fits into every pipe with room.
        if (stop && !print_out_wait(fd, stop)) return;
        const ssize_t n = write(fd, text.data(), stop ? std::min<size_t>(text.size(), 512) : text.size());
        if (n >= 0) {
            text.remove_prefix(static_cast<size_t>(n));
        } else if (errno == EAGAIN) {  // a slow reader, and a pipe that another program, such as Node, doesn't let us wait for
            if (!print_out_wait(fd, stop)) return;
        } else if (errno != EINTR) {
            if (to == stdout && errno != EPIPE) g_print_out_lost = errno;
            return;
        }
    }
}

std::string print_out_lost() { return std::string("Can't write all of the output: ") + std::strerror(g_print_out_lost); }

// After the last line, nothing is written any more.
void print_out_write(const std::string& lines, bool last = false) {
    g_print_out_writing = true;
    if (last ? g_print_out_open.exchange(nullptr) : g_print_out_open.load()) print_out_text(json_for_stdout(lines), stdout);
    g_print_out_writing = false;
}

void print_out_event(PrintOutLine& line, const BgEvent& ev) {
    line.text("watcher_id", ev.trigger_watcher_id);
    line.number("trigger_index", ev.trigger_index);
    line.number("trigger_max", ev.trigger_max);
    line.text("title", ev.title);
    line.text("summary", ev.summary);
}

}  // namespace

void PrintOutput::ends_when(bool (*stop)()) { g_print_out_stop = stop; }

std::string json_for_stdout(const std::string& json) { return process_is_windows_host() ? ascii_json(json) : json; }

PrintOutput::PrintOutput(const std::vector<std::string>& args) {
    bool prints = !args.empty() && args[0] == "watch";
    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "-p" || args[i] == "--print" || args[i].starts_with("--print=") || args[i] == "--chat") prints = true;
        if (args[i] == "--output-format" && i + 1 < args.size()) jsonl_ = to_lower(trim(args[i + 1])) == "jsonl";
    }
    if (jsonl_ && !prints) {
        const auto packed = OverlayFS("/zip", "", "").apparatus_manifest();
        jsonl_ = packed && packed->default_print;
    }
    if (!jsonl_) return;
    print_out_expect_signals("");
    before_signal_ends_us(print_out_end_by_signal);
}

void PrintOutput::line(const std::string& json) {
    const std::lock_guard<std::mutex> lock(mu_);
    if (session_id_.empty()) waiting_ += json + "\n";
    else print_out_write(json + "\n");
}

void PrintOutput::session(const AgentLoop& agent) {
    PrintOutLine first("session");
    first.text("session_id", agent.session_id());
    first.text("provider", agent.config().provider_label());
    first.text("model", agent.config().model);
    const std::lock_guard<std::mutex> lock(mu_);
    session_id_ = agent.session_id();
    agent_ = &agent;
    print_out_write(first.json() + "\n" + waiting_);
    waiting_.clear();
    if (jsonl_) print_out_expect_signals(session_id_);
}

void PrintOutput::say(const char* type, const char* prefix, const std::string& text) {
    std::fprintf(stderr, "%s%s\n", prefix, text.c_str());
    std::fflush(stderr);
    PrintOutLine out(type);
    out.text("message", text);
    line(out.json());
}

void PrintOutput::pause(const RetryPause& pause) {
    if (pause.ms <= 0) return;
    say("warning", "\n", (pause.of_subagent ? "Subagent: " : "") + pause.reason + " Trying again in " + duration_text(pause.ms) + ".");
}

void PrintOutput::refused(const std::string& tool, const std::string& reason) {
    std::fprintf(stderr, "[tool <- %s] refused: %s\n", sanitize_terminal_preview(tool).c_str(), sanitize_terminal_preview(reason).c_str());
    std::fflush(stderr);
    PrintOutLine out("tool_refused");
    out.text("tool_name", tool);
    out.text("reason", reason);
    line(out.json());
}

void PrintOutput::unfinished_tasks(const BackgroundTracker& tracker) {
    for (const auto& item : tracker.list_snapshots()) {
        if (item.kind == BgItemKind::Watcher || bg_state_is_terminal(item.state)) continue;
        say("warning", "Warning: ", "Proteus ends and stops what still runs in the background: " + sanitize_terminal_preview(item.title));
    }
}

int PrintOutput::fail(int exit_code, const std::string& message) {
    std::fprintf(stderr, "%s%s\n", message.starts_with("Error ") ? "" : "Error: ", message.c_str());
    problem_ = {"", message};
    return exit_code;
}

AgentCallbacks PrintOutput::callbacks(bool show_reasoning) {
    AgentCallbacks cbs;
    if (jsonl_) {
        cbs.on_raw_event = [this](const StreamEvent& ev) { line(format_stream_event_jsonl(ev)); };
        cbs.on_tool_end = [this](const ToolCall& call, const ToolExecutionResult& res) {
            PrintOutLine out("tool_result");
            out.text("tool_id", call.id);
            out.text("tool_name", call.name);
            out.flag("is_error", res.is_error);
            out.text("output", to_valid_utf8(res.output));
            line(out.json());
        };
    } else {
        cbs.on_text_delta = [](std::string_view text) { print_out_text(text, stdout); };
        cbs.on_reasoning_delta = [show_reasoning](std::string_view text) {
            if (show_reasoning) print_out_text(text, stderr);
        };
        cbs.on_tool_start = [](const ToolCall& call) {
            std::fprintf(stderr, "\n[tool -> %s] %s\n", call.name.c_str(), call.args_json.c_str());
            std::fflush(stderr);
        };
        cbs.on_tool_end = [](const ToolCall& call, const ToolExecutionResult& res) {
            if (res.decision_label == "deny") return;  // refused() has said it
            std::fprintf(stderr, "[tool <- %s] %s (%zu bytes)\n", call.name.c_str(), res.is_error ? "ERROR" : "ok", res.output.size());
            std::fflush(stderr);
        };
    }
    cbs.on_notice = [this](const std::string& text) { say("warning", "\nWarning: ", text); };
    cbs.on_info = [this](const std::string& text) { say("info", "\n", text); };
    return cbs;
}

void PrintOutput::keep(const Result<TurnSummary>& res) {
    problem_ = turn_problem(res);
    if (!res.ok()) problem_.message = error_report(*res.error);
    summary_ = res.ok() ? *res.value : agent_ ? agent_->last_turn() : TurnSummary{};
    if (!res.ok()) summary_->final_text.clear();
    turn_without_result_ = true;
}

bool PrintOutput::turn(const Result<TurnSummary>& res) {
    if (!jsonl_ && res.ok() && !res.value->final_text.empty()) print_out_text("\n", stdout);
    keep(res);
    if (problem_.message.empty()) return true;
    if (!problem_.kind.empty()) line(format_incomplete_jsonl(problem_));
    std::fprintf(stderr, "\nError: %s\n", problem_.message.c_str());
    return false;
}

void PrintOutput::result() {
    line(print_out_result(session_id_, -1, problem_, summary_));
    problem_ = {};
    summary_.reset();
    turn_without_result_ = false;
}

void PrintOutput::dry_run(const DryRunOverlay& overlay, const std::string& workspace) {
    const std::string summary = overlay.summary();
    if (jsonl_) {
        PrintOutLine out("dry_run_summary");
        out.number("staged_files", static_cast<int64_t>(overlay.staged_file_count()));
        out.number("skipped_commands", static_cast<int64_t>(overlay.skipped_commands().size()));
        out.text("summary", summary);
        line(out.json());
        return;
    }
    print_out_text("\n" + sanitize_terminal_preview(summary) + "\n", stderr);
    const std::string diffs = overlay.combined_unified_diff(workspace);
    if (!diffs.empty()) print_out_text("\n" + sanitize_terminal_preview(diffs), stderr);
}

void PrintOutput::watch_trigger(const BgEvent& ev) {
    if (jsonl_) {
        PrintOutLine out("watch_trigger");
        print_out_event(out, ev);
        line(out.json());
        return;
    }
    std::fprintf(stderr, "\n[watch %s auto %d/%d] %s\n", ev.trigger_watcher_id.c_str(), ev.trigger_index, ev.trigger_max,
                 sanitize_terminal_preview(ev.title).c_str());
    std::fflush(stderr);
}

void PrintOutput::watch_turn_done(const BgEvent& ev, const Result<TurnSummary>& res) {
    keep(res);
    const TurnProblem problem = problem_;
    if (!problem.message.empty()) {
        std::fprintf(stderr, "[watch %s error] %s\n", ev.trigger_watcher_id.c_str(), problem.message.c_str());
        std::fflush(stderr);
    } else if (!jsonl_ && !res.value->final_text.empty()) {
        print_out_text("\n", stdout);
    }
    result();
    PrintOutLine out("watch_turn_done");
    print_out_event(out, ev);
    out.text("status", !problem.kind.empty() ? "incomplete" : res.ok() ? "ok" : "error");
    line(out.json());
}

void PrintOutput::watch_done(const WatchLoopSummary& summary) {
    if (!jsonl_) {
        std::fprintf(stderr, "[watch done] %d auto-turn(s), %d error(s)%s\n", summary.auto_turns_executed, summary.errors,
                     summary.cancelled ? " (cancelled)" : "");
        return;
    }
    PrintOutLine out("watch_done");
    out.text("watcher_id", summary.watcher_id);
    out.number("auto_turns", summary.auto_turns_executed);
    out.number("errors", summary.errors);
    out.flag("cancelled", summary.cancelled);
    const std::lock_guard<std::mutex> lock(mu_);
    print_out_write(out.json() + "\n", /*last=*/true);
}

int PrintOutput::end(int exit_code) {
    const std::lock_guard<std::mutex> lock(mu_);
    if (g_print_out_lost != 0 && problem_.message.empty()) problem_ = {"", print_out_lost()};
    // The last line can get lost, too.
    const auto code = [&] { return exit_code == 0 && g_print_out_lost != 0 ? 1 : exit_code; };
    // Without a turn and an error, it was something like --help, or a mode with an output of its own.
    if (turn_without_result_ || !problem_.message.empty() || (exit_code != 0 && !session_id_.empty())) {
        print_out_write(waiting_ + print_out_result(session_id_, code(), problem_, summary_) + "\n", /*last=*/true);
    }
    if (g_print_out_lost != 0) std::fprintf(stderr, "Error: %s\n", print_out_lost().c_str());
    return code();
}

}  // namespace proteus
