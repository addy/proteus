#pragma once

#include "core/file_watch.hpp"
#include "core/result.hpp"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <sys/types.h>
#include <thread>
#include <vector>

namespace proteus {

class PidExitWatch;

enum class BgItemKind {
    Shell,
    Subagent,
    Watcher,
};

enum class BgItemState {
    Running,
    Completed,
    Failed,
    Cancelled,
    TimedOut,
};

enum class WatcherKind {
    None,
    OutputRegex,
    ProcessExit,
    FileChange,
    Timer,
};

enum class WatchTriggerAction {
    NotifyOnly,   // existing behavior: inject <proteus-note bg-events> note
    WakeTurn,     // wake idle agent loop (or queue in TUI / execute in `proteus watch`)
};

struct WatchTriggerSpec {
    WatchTriggerAction action = WatchTriggerAction::NotifyOnly;
    std::string prompt_template;        // Supports {{event}}, {{target}}, {{summary}}, {{match}}, {{exit_code}}, {{count}}
    bool only_on_failure = false;       // For ProcessExit: fire only when exit_code != 0 or Failed/TimedOut
    int max_auto_turns = 5;             // Hard per-watcher auto-turn cap (default 5, hard ceiling 50)
    int64_t cooldown_ms = 5000;         // Min spacing between auto-turns (debounce bursts)
    bool pause_on_user_input = true;    // In TUI: yield to user if composing or actively streaming
};

const char* bg_item_kind_name(BgItemKind kind);
const char* bg_item_state_name(BgItemState state);
const char* watcher_kind_name(WatcherKind kind);
const char* watch_trigger_action_name(WatchTriggerAction action);
bool bg_state_is_terminal(BgItemState state);

// Pure integer duration parser (no floats / -lm): supports ms, s, m, h, d (e.g. "250ms", "5s", "2m", "1h").
Result<int64_t> parse_duration_ms(std::string_view sv);

struct BgItemSnapshot {
    std::string id;
    BgItemKind kind = BgItemKind::Shell;
    WatcherKind watcher_kind = WatcherKind::None;
    BgItemState state = BgItemState::Running;
    std::string title;
    std::string detail;
    std::string command_or_prompt;
    std::string target_id;
    std::string pattern;
    std::string session_id;
    std::string worktree_path;
    int exit_code = -1;
    int turns_executed = 0;
    int tool_calls_executed = 0;
    int trigger_count = 0;
    int max_triggers = 1;
    WatchTriggerAction trigger_action = WatchTriggerAction::NotifyOnly;
    std::string trigger_prompt_template;
    bool only_on_failure = false;
    int auto_turns_dispatched = 0;
    int max_auto_turns = 0;
    int64_t cooldown_ms = 0;
    int suppressed_count = 0;
    int64_t interval_ms = 0;
    int64_t next_fire_ms = 0;
    int64_t timeout_at_ms = 0;
    int64_t started_at_ms = 0;
    int64_t finished_at_ms = 0;
    int64_t updated_at_ms = 0;
    bool notify_on_complete = true;
    bool is_sync = false;
    bool dismissed = false;
    std::vector<std::string> tail_lines;
    std::string result_summary;
    std::string notes;  // which files a file watcher leaves out, and why
};

struct BgEvent {
    uint64_t seq = 0;
    std::string item_id;
    BgItemKind kind = BgItemKind::Shell;
    BgItemState state = BgItemState::Completed;
    std::string title;
    std::string summary;
    int64_t timestamp_ms = 0;
    bool wake_idle = true;
    bool auto_turn = false;
    bool pause_on_user_input = true;
    std::string auto_turn_prompt;   // Rendered template with event payload (untrusted text sanitized)
    std::string trigger_watcher_id; // Originating watcher ID for accounting/cancel
    uint64_t auto_turn_epoch = 0;   // Invalidated on session switch / /triggers clear
    int trigger_index = 0;          // 1-based auto-turn count
    int trigger_max = 0;            // Configured max_auto_turns
};

struct WatchRequest {
    WatcherKind kind = WatcherKind::Timer;
    std::string target;        // task_id, PID, or file/directory path
    std::string pattern;       // regex/substring (OutputRegex) or file glob (FileChange)
    std::string label;         // optional human-friendly title
    std::string workspace_dir; // base dir for resolving relative file watch paths
    bool use_regex = true;
    bool ignore_case = false;
    bool from_start = true;
    bool repeat = false;
    bool notify = true;
    int max_triggers = 1;
    int64_t delay_ms = 0;
    int64_t interval_ms = 0;
    int64_t timeout_ms = 0;
    WatchTriggerSpec trigger;
    FileWatchLimits file_limits;
    NameRules name_rules;      // which files a file watcher may name; without them, all
    std::function<bool()> should_cancel;  // asked while a file watcher looks at its files for the first time
};

struct BgWaitResult {
    bool satisfied = false;
    bool timed_out = false;
    bool cancelled = false;
    std::vector<std::string> unknown;  // IDs that nothing has. Then nobody waits
    std::vector<BgItemSnapshot> items;
    std::vector<BgEvent> events;
};

// Unified thread-safe background tracker & watcher engine for:
//   - Background shells (registered automatically by ShellTaskManager)
//   - Async & live-tracked in-process subagents (registered by AgentLoop)
//   - Local watchers (OutputRegex, ProcessExit, FileChange, Timer)
class BackgroundTracker {
public:
    struct AutoTurnHookDecision {
        bool vetoed = false;
        std::string reason;
        std::string rewritten_prompt;  // non-empty => replace ev.auto_turn_prompt
    };

    using UiNotifyCallback = std::function<void(bool has_wakeup_event)>;
    using EventHookCallback = std::function<void(const BgEvent&)>;
    using AutoTurnHookCallback = std::function<AutoTurnHookDecision(const BgEvent&)>;
    using PidWatchFactory = std::function<std::unique_ptr<PidExitWatch>(pid_t)>;

    static constexpr size_t kMaxOutputBytes = 262144;  // how much of the latest output it keeps

    BackgroundTracker();
    ~BackgroundTracker();

    BackgroundTracker(const BackgroundTracker&) = delete;
    BackgroundTracker& operator=(const BackgroundTracker&) = delete;

    // Stops monitor thread, cancels active tasks/subagents, and joins owned worker threads.
    // Safe to call multiple times (automatically called by ~BackgroundTracker()).
    void shutdown();

    void set_ui_callback(UiNotifyCallback cb);
    void set_event_hook_callback(EventHookCallback cb);
    void set_auto_turn_hook_callback(AutoTurnHookCallback cb);
    void set_pid_watch_factory(PidWatchFactory factory);  // tests only
    // Tests only: called when a file watcher has looked at its files, before the result counts.
    void set_after_look(std::function<void()> callback);
    void set_session_tag(std::string tag);
    void set_auto_turns_deferred(bool deferred);
    bool auto_turns_deferred() const;

    // --- Shell & Subagent lifecycle registration ---
    void register_shell(const std::string& id,
                        const std::string& command,
                        const std::string& label,
                        bool notify_on_complete,
                        std::function<void()> cancel_fn,
                        int64_t started_at_ms = 0);  // 0: just now

    void register_subagent(const std::string& id,
                           const std::string& role,
                           const std::string& prompt,
                           bool is_sync,
                           bool notify_on_complete,
                           std::function<void()> cancel_fn);

    // Transfers ownership of an async worker thread (e.g. background subagent) to the tracker
    // so it is cleanly joined on shutdown.
    void attach_worker_thread(const std::string& id, std::thread worker);

    void set_session_id(const std::string& id, const std::string& session_id);
    void set_worktree_path(const std::string& id, const std::string& worktree_path);
    void update_detail(const std::string& id, const std::string& detail);
    void update_subagent_progress(const std::string& id,
                                  int turns_executed,
                                  int tool_calls_executed,
                                  const std::string& current_step);
    void append_output(const std::string& id, std::string_view chunk);
    void append_activity_line(const std::string& id, const std::string& line);

    void finish_item(const std::string& id,
                     BgItemState final_state,
                     int exit_code,
                     const std::string& detail,
                     const std::string& result_summary);

    // --- Watchers ---
    Result<std::string> add_watcher(const WatchRequest& req);
    // Re-snapshots a FileChange watcher baseline after an auto-turn finishes so edits
    // performed during that turn do not cause infinite self-triggering loops.
    // This can take seconds. If should_cancel ends it early, the watcher stays paused.
    bool rebaseline_file_watcher(const std::string& watcher_id, const std::function<bool()>& should_cancel = nullptr);
    // Pauses/resumes polling for a FileChange watcher while an auto-turn is executing so
    // edits made during a turn longer than cooldown_ms cannot self-trigger.
    bool set_watcher_paused(const std::string& watcher_id, bool paused);
    // Renders a WakeTurn prompt template with anti-spoofing tag stripping and <proteus-event> fencing.
    static std::string render_trigger_prompt(const WatchTriggerSpec& spec,
                                             std::string_view event_name,
                                             std::string_view target,
                                             std::string_view summary,
                                             std::string_view match_text,
                                             int exit_code,
                                             int trigger_count,
                                             std::string_view session_tag);

    // --- Control & Inspection ---
    Status cancel_item(const std::string& id);
    size_t cancel_all();
    // Cancels active WakeTurn watchers, purges queued auto-turn events, and advances the
    // auto-turn epoch so in-flight BackgroundEvent hooks from prior watchers are dropped.
    size_t clear_auto_turn_watchers();
    bool dismiss_item(const std::string& id);
    size_t dismiss_finished();

    Result<BgItemSnapshot> get_snapshot(const std::string& id) const;
    Result<std::string> get_output(const std::string& id, size_t max_bytes = 16384) const;
    std::vector<BgItemSnapshot> list_snapshots(bool include_dismissed = true) const;
    size_t active_count() const;
    size_t visible_count() const;

    // --- Reactive notifications ---
    size_t pending_event_count() const;
    bool has_pending_wakeup() const;
    bool has_pending_events_or_hooks_for(const std::string& item_id) const;
    std::vector<BgEvent> drain_pending_events(bool include_auto_turns = true);
    std::vector<BgEvent> drain_auto_turn_events();
    std::vector<BgEvent> recent_events(size_t max_count = 20) const;

    // --- Blocking condition-variable wait ---
    BgWaitResult wait_for(const std::vector<std::string>& ids,
                          bool wait_all,
                          int64_t timeout_ms,
                          const std::function<bool()>& should_cancel = nullptr,
                          bool include_auto_turns = true);

    // Formats snapshots/events cleanly for LLM tool outputs.
    static std::string format_item_detail(const BgItemSnapshot& snap, size_t max_tail_lines = 40);
    static std::string format_item_list(const std::vector<BgItemSnapshot>& items,
                                        bool active_only = false);
    static std::string format_events_note(const std::vector<BgEvent>& events);

private:
    struct TrackedItem;

    void ensure_monitor_started_locked();
    void monitor_loop();
    // `open_line_counts`: whether the last line is looked at if it has no end.
    void check_output_watchers_locked(const std::string& target_id,
                                      bool open_line_counts,
                                      std::vector<BgEvent>& emitted_events,
                                      std::vector<BgEvent>& gated_auto_events,
                                      bool& ui_dirty);
    void check_exit_watchers_locked(const std::string& target_id,
                                    BgItemState target_state,
                                    int exit_code,
                                    const std::string& target_summary,
                                    std::vector<BgEvent>& emitted_events,
                                    std::vector<BgEvent>& gated_auto_events,
                                    bool& ui_dirty);
    void handle_watcher_fire_locked(TrackedItem& w,
                                    std::string_view event_name,
                                    std::string_view target_label,
                                    const std::string& raw_summary,
                                    const std::string& match_text,
                                    int exit_code,
                                    bool reached_max_triggers,
                                    int64_t now,
                                    std::vector<BgEvent>& emitted_events,
                                    std::vector<BgEvent>& gated_auto_events,
                                    bool bypass_cooldown = false);
    void finalize_exhausted_watcher_locked(TrackedItem& w,
                                           int64_t now,
                                           std::vector<BgEvent>& emitted_events);
    void push_event_locked(BgEvent ev, std::vector<BgEvent>& emitted_events);
    void dispatch_external_notifications(const std::vector<BgEvent>& emitted_events,
                                         const std::vector<BgEvent>& gated_auto_events,
                                         bool ui_dirty,
                                         bool has_wakeup);
    void dispatch_external_notifications(const std::vector<BgEvent>& emitted_events,
                                         bool ui_dirty,
                                         bool has_wakeup) {
        dispatch_external_notifications(emitted_events, {}, ui_dirty, has_wakeup);
    }
    static BgItemSnapshot make_snapshot_locked(const TrackedItem& item);

    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::condition_variable monitor_cv_;
    bool stopping_ = false;
    bool monitor_started_ = false;
    std::thread monitor_thread_;

    uint64_t next_seq_ = 1;
    std::vector<std::string> insertion_order_;
    std::map<std::string, std::unique_ptr<TrackedItem>> items_;
    std::deque<BgEvent> pending_events_;
    std::deque<BgEvent> event_history_;
    std::vector<std::thread> owned_threads_;

    UiNotifyCallback ui_cb_;
    EventHookCallback event_hook_cb_;
    AutoTurnHookCallback auto_turn_hook_cb_;
    PidWatchFactory pid_watch_factory_;
    std::function<void()> after_look_;
    std::atomic<bool> stop_looking_{false};  // so that leaving doesn't wait for a file watcher
    std::string session_tag_;
    bool auto_turns_deferred_ = false;
    uint64_t auto_turn_epoch_ = 1;
    size_t in_flight_auto_hooks_ = 0;
};

}  // namespace proteus
