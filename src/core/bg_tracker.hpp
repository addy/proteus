#pragma once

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
#include <thread>
#include <vector>

namespace proteus {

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

const char* bg_item_kind_name(BgItemKind kind);
const char* bg_item_state_name(BgItemState state);
const char* watcher_kind_name(WatcherKind kind);
bool bg_state_is_terminal(BgItemState state);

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
};

struct BgWaitResult {
    bool satisfied = false;
    bool timed_out = false;
    bool cancelled = false;
    std::vector<BgItemSnapshot> items;
    std::vector<BgEvent> events;
};

// Unified thread-safe background tracker & watcher engine for:
//   - Background shells (registered automatically by ShellTaskManager)
//   - Async & live-tracked in-process subagents (registered by AgentLoop)
//   - Local watchers (OutputRegex, ProcessExit, FileChange, Timer)
class BackgroundTracker {
public:
    using UiNotifyCallback = std::function<void(bool has_wakeup_event)>;
    using EventHookCallback = std::function<void(const BgEvent&)>;

    BackgroundTracker();
    ~BackgroundTracker();

    BackgroundTracker(const BackgroundTracker&) = delete;
    BackgroundTracker& operator=(const BackgroundTracker&) = delete;

    // Stops monitor thread, cancels active tasks/subagents, and joins owned worker threads.
    // Safe to call multiple times (automatically called by ~BackgroundTracker()).
    void shutdown();

    void set_ui_callback(UiNotifyCallback cb);
    void set_event_hook_callback(EventHookCallback cb);

    // --- Shell & Subagent lifecycle registration ---
    void register_shell(const std::string& id,
                        const std::string& command,
                        const std::string& label,
                        bool notify_on_complete,
                        std::function<void()> cancel_fn);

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

    // --- Control & Inspection ---
    Status cancel_item(const std::string& id);
    size_t cancel_all();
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
    std::vector<BgEvent> drain_pending_events();
    std::vector<BgEvent> recent_events(size_t max_count = 20) const;

    // --- Blocking condition-variable wait ---
    BgWaitResult wait_for(const std::vector<std::string>& ids,
                          bool wait_all,
                          int64_t timeout_ms,
                          const std::function<bool()>& should_cancel = nullptr);

    // Formats snapshots/events cleanly for LLM tool outputs.
    static std::string format_item_detail(const BgItemSnapshot& snap, size_t max_tail_lines = 40);
    static std::string format_item_list(const std::vector<BgItemSnapshot>& items,
                                        bool active_only = false);
    static std::string format_events_note(const std::vector<BgEvent>& events);

private:
    struct FileEntryStamp {
        int64_t size = 0;
        int64_t mtime_sec = 0;
        uint64_t ino = 0;
        bool operator==(const FileEntryStamp& o) const {
            return size == o.size && mtime_sec == o.mtime_sec && ino == o.ino;
        }
        bool operator!=(const FileEntryStamp& o) const { return !(*this == o); }
    };

    struct TrackedItem;

    void ensure_monitor_started_locked();
    void monitor_loop();
    void check_output_watchers_locked(const std::string& target_id,
                                      std::vector<BgEvent>& emitted_events,
                                      bool& ui_dirty);
    void check_exit_watchers_locked(const std::string& target_id,
                                    BgItemState target_state,
                                    int exit_code,
                                    const std::string& target_summary,
                                    std::vector<BgEvent>& emitted_events,
                                    bool& ui_dirty);
    void push_event_locked(BgEvent ev, std::vector<BgEvent>& emitted_events);
    void dispatch_external_notifications(const std::vector<BgEvent>& emitted_events,
                                         bool ui_dirty,
                                         bool has_wakeup);
    static BgItemSnapshot make_snapshot_locked(const TrackedItem& item);
    static std::map<std::string, FileEntryStamp> scan_file_watch(const std::string& root_path,
                                                                 const std::string& glob_pattern);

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
};

}  // namespace proteus
