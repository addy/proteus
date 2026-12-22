#pragma once

#include "core/agent_loop.hpp"
#include "core/bg_tracker.hpp"
#include "core/replay.hpp"

#include <mutex>
#include <optional>
#include <string>
#include <vector>

// What --print, `watch` and --chat write: the answer on stdout and everything else on stderr. With --output-format jsonl,
// stdout has a line of JSON for everything that happens, and the last one says how it ended.
//
// Scripts read these lines. New ones can be added, but one that is there keeps its fields. docs/CLI_AND_TUI.md has a list.

namespace proteus {

// There is one of these in the process, and it lives until the process ends.
class PrintOutput {
public:
    // Looks for --output-format jsonl itself, before the options are checked, so that there is a last line after a wrong
    // option, too.
    explicit PrintOutput(const std::vector<std::string>& args);
    PrintOutput(const PrintOutput&) = delete;
    PrintOutput& operator=(const PrintOutput&) = delete;

    bool jsonl() const { return jsonl_; }

    // For a mode that ends by itself after a signal: `stop` says whether one has come. From then on, nothing waits for a
    // reader that doesn't read any more.
    void ends_when(bool (*stop)());

    // The first line. What there is to say before waits for it.
    void session(const AgentLoop& agent);

    // Tells the user something: `prefix` and `text` on stderr, and a line of the type "warning" or "info" with `text`.
    // Any thread can call this.
    void say(const char* type, const char* prefix, const std::string& text);
    void pause(const RetryPause& pause);
    void refused(const std::string& tool, const std::string& reason);
    // Names what still runs in the background, for modes that end by themselves and stop it then.
    void unfinished_tasks(const BackgroundTracker& tracker);

    // An error that ends Proteus. The last line has it, too. Returns `exit_code`.
    int fail(int exit_code, const std::string& message);

    AgentCallbacks callbacks(bool show_reasoning);
    // Says how a turn went. Returns whether all went well.
    bool turn(const Result<TurnSummary>& res);
    // Writes the line `result` now. That is for modes in which more turns can follow.
    void result();
    void dry_run(const DryRunOverlay& overlay, const std::string& workspace);

    void watch_trigger(const BgEvent& ev);
    void watch_turn_done(const BgEvent& ev, const Result<TurnSummary>& res);
    void watch_done(const WatchLoopSummary& summary);

    // Writes the last line if there is still one to come. Returns `exit_code`.
    int end(int exit_code);

private:
    void line(const std::string& json);
    void keep(const Result<TurnSummary>& res);

    std::mutex mu_;
    bool jsonl_ = false;
    std::string session_id_;
    const AgentLoop* agent_ = nullptr;    // of the session
    std::string waiting_;                 // lines from before the session
    TurnProblem problem_;                 // what `result` says about the last turn or error
    std::optional<TurnSummary> summary_;  // without a text if the turn had an error
    bool turn_without_result_ = false;
};

// Lines of JSON as they go to stdout. On Windows they are in ASCII, because PowerShell reads the output of a program in the
// code page of the console, which is hardly ever UTF-8.
std::string json_for_stdout(const std::string& json);

}  // namespace proteus
