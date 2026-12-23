#pragma once

#include "core/result.hpp"
#include "net/http_client.hpp"
#include "overlay/overlay.hpp"
#include "security/path_policy.hpp"
#include "security/permissions.hpp"
#include "store/store.hpp"
#include "tools/feedback.hpp"

#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace proteus {

class BackgroundTracker;
class DryRunOverlay;
struct ProgramPlaces;

struct ToolSpec {
    std::string name;
    std::string description;
    std::string input_schema_json;  // JSON Schema object string
};

struct ImageAttachment {
    std::string mime_type;      // e.g. "image/png", "image/jpeg", "image/webp", "image/gif"
    std::string base64_data;    // Standard base64-encoded raw image bytes
    std::string label;          // Display label (e.g. "Image #1" or filename)
    size_t byte_size = 0;       // Original raw byte count
    int width = 0, height = 0;  // in pixels, 0 if unknown
};

struct ToolExecutionResult {
    std::string output;
    bool is_error = false;
    std::string diff_preview;
    std::string decision_label = "allow";
    bool only_read = false;  // for shell and code_exec: known to have changed nothing
    bool in_background = false;  // for shell: the command runs on as a background task
    std::string changed_args{};  // what it ran with, if a PreToolUse hook changed the arguments
    std::vector<ImageAttachment> images{};  // each has the name of its file as the label
};

struct BackgroundTask;
struct RunningCommand;

// The commands that run in the background. When the manager goes, it stops those that still run. What a
// finished one has left running goes on.
class ShellTaskManager {
public:
    ShellTaskManager() = default;
    ~ShellTaskManager();

    ShellTaskManager(const ShellTaskManager&) = delete;
    ShellTaskManager& operator=(const ShellTaskManager&) = delete;

    void set_tracker(BackgroundTracker* tracker) { tracker_ = tracker; }
    BackgroundTracker* tracker() const { return tracker_; }

    // Something else that the model has to know about every task.
    void set_note(std::string note) { note_ = std::move(note); }
    const std::string& note() const { return note_; }

    // `output_folder` is for output that is too long to stay in memory.
    Result<std::string> start_background(const std::string& command,
                                         const std::string& cwd,
                                         bool use_sandbox,
                                         const std::string& label = "",
                                         bool notify_on_complete = true,
                                         const std::string& shell = "",
                                         const std::string& output_folder = "");
    // Makes a task of a command that already runs, and returns its ID.
    std::string take_over(RunningCommand command, const std::string& label, bool notify_on_complete);
    Result<std::string> get_status(const std::string& task_id) const;
    // What a task has printed so far, or the end of it if that is longer. All of it is then in a file in
    // `folder`, and the text says where.
    Result<std::string> get_output(const std::string& task_id, size_t max_bytes = 16384,
                                   const std::string& folder = "") const;
    // For the end of a session: deletes its folder with saved output. If a task needs the folder, that waits
    // until Proteus ends.
    void delete_folder(const std::string& folder);
    // Stops a task with everything it started, waits until that is done, and says what happened.
    Result<std::string> kill_task(const std::string& task_id);
    std::vector<std::string> list_ids() const;

private:
    std::shared_ptr<BackgroundTask> find(const std::string& task_id) const;

    mutable std::mutex mu_;
    std::map<std::string, std::shared_ptr<BackgroundTask>> tasks_;
    std::vector<std::string> folders_;  // to delete at the end
    BackgroundTracker* tracker_ = nullptr;
    std::string note_;
};

// No tool gives the model more than this. Only `web_fetch` can, with a larger 'max_bytes'.
constexpr size_t kMaxToolResultBytes = 64 * 1024;

// How far one search with glob or grep goes, and how long `read` looks for a line in a large file. The
// answer says when it stopped early.
struct SearchLimits {
    size_t max_files = 200000;
    int64_t max_ms = 10000;
    int64_t max_regex_ms = 2000;  // for the first line that is too much for a regex, less for others
};

struct ToolRuntime {
    std::string workspace_dir;
    bool workspace_is_temporary = false;  // no command may go on there, because it is deleted afterwards
    const OverlayFS* overlay = nullptr;
    const HttpClient* http = nullptr;
    PermissionEngine* permissions = nullptr;
    Store* store = nullptr;
    ShellTaskManager* shell_tasks = nullptr;
    std::string session_id;
    ReadLedger* read_ledger = nullptr;
    SyntaxChecker* syntax_checker = nullptr;
    std::string spill_dir;
    std::string session_tag;
    int64_t default_shell_timeout_ms = 120000;
    std::string shell;  // Shell preset ("auto", "gash", "powershell", "pwsh", "bash", "nu", "cmd") or path
    bool enable_feedback = true;
    BackgroundTracker* bg_tracker = nullptr;
    DryRunOverlay* dry_run_overlay = nullptr;
    std::function<bool()> should_cancel;
    // Gets the last lines of a running command, several times a second as long as there are new ones.
    std::function<void(const std::string&)> on_output;
    std::function<bool(std::string_view)> has_tool;  // whether the model can use a tool, if it doesn't have all
    bool exclude_sensitive_files = false;
    const HookVerdict* hook_verdict = nullptr;  // what hooks say about this call
    bool typed_by_user = false;  // the user typed this command, so there is no question about it
    bool insecure_skip_verify = false;
    SearchLimits search_limits;
};

struct ResolvedShell {
    std::string program;
    std::vector<std::string> prefix_args;
    std::string kind;           // "gash", "bash", "sh", "zsh", "fish", "powershell", "pwsh", "nu", "cmd", "custom"
    std::string display_label;  // Human-readable label for --info and tool description
};

// Resolves a shell spec ("", "auto", "gash", "bash", "powershell", "pwsh", "nu", "cmd", or path).
// "" and "auto" stand for a shell that every system has: Windows PowerShell, or bash or sh.
ResolvedShell resolve_shell_spec(std::string_view spec, bool windows_host);
ResolvedShell resolve_shell_spec(std::string_view spec);
// An error if the shell that somebody has named isn't on this computer. `option` is where: "--shell", for example.
Status check_shell(std::string_view option, const std::string& spec);

// The shell for the model's commands, for the setting `shell`. With "auto", Windows uses gash if PATH
// has it. Commands that a user has written, such as hooks, get the setting itself: they were written
// for PowerShell, and stay with it.
struct ToolShell {
    std::string spec;  // for resolve_shell_spec()
    std::string why;   // why "auto" stands for it; "" if the setting names a shell
};
ToolShell pick_tool_shell(const std::string& setting, const ProgramPlaces& places);
ToolShell pick_tool_shell(const std::string& setting);

// A message for someone whose commands ran in PowerShell so far, the first time that "auto" stands for
// gash; "" otherwise. `used_before`: there are earlier sessions.
std::string new_shell_notice(Store& store, const ToolShell& shell, bool used_before);

// How to start a shell so that it runs exactly the text of a command.
struct ShellCall {
    std::vector<std::string> argv;
    std::string raw_arguments;  // see ProgramStart
    std::string script_path;    // a temporary file with the command, to be deleted when it has run
};

// On Windows, bash and similar shells get the command in a file, in `temp_dir` or the temporary
// folder: they split their command line by rules of their own.
Result<ShellCall> prepare_shell_call(const ResolvedShell& rs,
                                     const std::string& command,
                                     const std::string& temp_dir,
                                     bool windows_host);

// Some error messages of PowerShell 5.1 show the whole script. This removes the part that
// prepare_shell_call() has added to keep the exit code.
std::string without_exit_code_script(std::string_view output);

// Builds the `shell` tool description tailored to the active shell.
std::string describe_shell_tool(std::string_view shell_spec, bool windows_host);

// Returns schemas for all built-in Milestone 2 tools.
std::vector<ToolSpec> builtin_tool_specs(std::string_view shell_spec = "");

// The arguments of a call with the documented names of the parameters. The tools also take others, such as "file_path" for
// "path", but whoever checks a call shouldn't have to know them. Of two that mean the same, this keeps the one that the
// tool uses, and of a name that is there twice, the first value. Whatever carries out calls does this at the start, so that
// hooks, rules, the log and the tool all read the same text.
std::string usual_tool_args(const std::string& tool_name, const std::string& args_json);

// The folder that a call starts in: that of a shell command, or else the workspace.
std::string tool_call_folder(const std::string& workspace_dir, const std::string& tool_name, const std::string& args_json);

// Builds a PermissionRequest for a built-in tool call before executing it.
PermissionRequest build_builtin_permission_request(const std::string& workspace_dir,
                                                   const std::string& tool_name,
                                                   const std::string& args_json,
                                                   const std::string& shell_spec = "");

// The same for a verification script. A rule that refuses its path, or a policy that always asks about it, comes first.
// Everything else names the content, too, so an answer covers the script until somebody changes it.
PermissionRequest build_verify_script_request(const PermissionEngine& permissions,
                                              const std::string& path,
                                              const std::string& content);

// Why `glob` or `grep` can't search the whole workspace without a question, or "".
std::string why_no_search(const PermissionEngine* permissions, const std::string& workspace_dir, const std::string& tool);

// How a shell command given to the `shell` tool will be run, for the checks in shell_command.hpp.
ShellContext shell_context_for(const std::string& workspace_dir,
                               const std::string& shell_spec,
                               std::string_view cwd_arg = "");

// Executes a built-in tool (performing permission check + optional audit logging).
ToolExecutionResult execute_builtin_tool(const ToolRuntime& rt,
                                         const std::string& tool_name,
                                         const std::string& args_json,
                                         const std::string& parent_call_id = "");

// Resolves a user/tool path against workspace_dir (preserving /zip/... and absolute paths).
std::string resolve_workspace_path(const std::string& workspace_dir, std::string_view input_path);

}  // namespace proteus
