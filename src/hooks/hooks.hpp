#pragma once

#include "core/result.hpp"
#include "mcp/mcp_client.hpp"
#include "overlay/overlay.hpp"
#include "tools/tools.hpp"

#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

struct JSRuntime;
struct JSContext;

namespace proteus {

enum class HookEvent {
    SessionStart,
    SessionEnd,
    PrePrompt,
    PreToolUse,
    PostToolUse,
    PreCompact,
    TurnEnd,
    McpSampling,
    McpElicitation,
    SubagentStart,
    SubagentEnd,
    BackgroundEvent,
};
constexpr HookEvent kLastHookEvent = HookEvent::BackgroundEvent;

const char* hook_event_name(HookEvent ev);

// Some names stand for a part of an event.
enum class HookMoment {
    Always,
    AfterSuccess,  // of a tool
    AfterFailure,
    MainAgent,
    Subagent,
};

struct HookEventName {
    HookEvent event = HookEvent::PreToolUse;
    HookMoment moment = HookMoment::Always;
};

// What the name of an event stands for: one of the names above, or Claude Code's name for it, such as "Stop" for TurnEnd.
// In Claude Code's format, every name means what it means there.
std::optional<HookEventName> find_hook_event(std::string_view name, bool claude_code = false);
std::vector<std::string> hook_event_names();

enum class HookAction {
    Continue,
    Allow,
    Ask,
    Deny,
};

struct HookOutcome {
    HookAction action = HookAction::Continue;
    std::string reason{};
    std::optional<std::string> updated_input{};
    std::optional<std::string> updated_output{};
    std::string extra_context{};
    std::string instructions{};         // for the summary, from PreCompact hooks in Claude Code's format
    std::optional<std::string> stop{};  // the turn has to end, and why
    std::string stopped_by{};           // the hook that wants this, as messages name it
    bool cut_off = false;               // a hook was stopped, so nobody knows what it would have done
    bool only_failed = false;           // the refusal isn't a decision of the hook, which has failed. So the others still run
};

enum class HookExecMode {
    Auto,
    Direct,
    Shell,
};

struct ShellHookSpec {
    HookEvent event = HookEvent::PreToolUse;
    std::string event_name;         // as hooks.json has it, which can be Claude Code's name
    HookMoment moment = HookMoment::Always;
    std::string matcher;            // pipe-separated globs e.g. "shell|mcp:pleroma:*"
    std::string command;
    std::vector<std::string> args;  // optional explicit argv (implies Direct exec unless Shell forced)
    HookExecMode exec_mode = HookExecMode::Auto;
    int timeout_ms = 10000;
    bool fail_closed = false;
    // It has Claude Code's format, so it runs by the rules of claude_code.hpp. The next five are only for these.
    bool claude_code = false;
    std::string condition;          // "if": "Bash(git push *)"
    std::string shell;              // "bash" or "powershell"
    bool in_background = false;     // "async"
    bool may_fail = false;          // "onFailure": "continue"
    bool says_timeout = false;      // timeout_ms isn't the default
    Layer layer = Layer::Project;
    std::string file;     // the hooks.json that it comes from
    std::string place;    // for messages: "/home/me/.proteus/hooks.json, line 5, column 7"
    std::string problem;  // why it can't run, if it can't. With fail_closed, it is here to refuse everything
};

// What a hooks.json file has. The messages are for the user, with the place in the file.
struct HooksFile {
    std::vector<ShellHookSpec> hooks;
    std::vector<std::string> mistakes;  // names and values that Proteus doesn't know. It goes on without them
    std::vector<std::string> unusable;  // hooks that can't run
};

// Reads a hooks.json file, or says where and why it can't be read. path is what messages call the file.
Result<HooksFile> parse_hooks_json(const std::string& json, const std::string& path, Layer layer);

struct PluginCommandInfo {
    std::string name;
    std::string description;
    std::string plugin_name;
    bool of_project = true;  // the plugin comes with the project
};

struct LoadedPluginInfo {
    std::string name;
    std::string path;
    Layer layer = Layer::Zip;
};

// A function that a plugin has registered with agent.on().
struct PluginHandler {
    std::string plugin;
    std::string event_name;  // as the plugin has written it
    HookEventName event{};
    std::optional<bool> fail_closed{};  // what the plugin has said about it
    bool of_project = true;             // the plugin comes with the project
};

struct PluginTool : ToolSpec {
    bool of_project = true;
};

// What plugins and hooks.json files have registered. A plugin can run for a while, and the TUI draws meanwhile. So this has
// a lock of its own, which nobody holds for long.
struct RegisteredHooks {
    std::mutex mu;
    std::map<std::string, std::string> status_slots;
    std::vector<PluginTool> plugin_tools;
    std::vector<PluginCommandInfo> plugin_commands;
    std::vector<PluginHandler> handlers;  // in the order in which they run
    std::vector<ShellHookSpec> shell_hooks;
    std::vector<LoadedPluginInfo> plugins;
    std::string called_servers[2];    // the MCP servers that a plugin of the user and one of the project wait for right now
    std::string output_folder;        // for images and other files from MCP servers
};

struct HookRun;

class HookEngine {
public:
    struct Impl;

    explicit HookEngine(McpManager* mcp = nullptr);
    ~HookEngine();

    HookEngine(const HookEngine&) = delete;
    HookEngine& operator=(const HookEngine&) = delete;

    // Loads JS/TS plugins (hooks/*.js, hooks/*.ts) and external shell hooks (hooks.json)
    // in deterministic precedence order: Project -> User -> /zip/ -> the hooks.json files in `more_files`, which the user has
    // named. A hooks.json that can't be read is an error, because one of its hooks may be there to block something. The
    // other files are loaded all the same.
    Status load_from_overlay(const OverlayFS& overlay, std::vector<std::string>* warnings_out = nullptr, const std::vector<std::string>& more_files = {});

    // Tells the user about hooks that don't work, each of them once per session. What there is before this is called
    // waits for it. Any thread can call `tell`, but none does any more after the next call of this.
    void set_report_callback(std::function<void(const std::string&)> tell);
    // From now on, each hook that fails is reported again.
    void start_session();
    void report(const std::string& text) const;
    // Only the first time in a session. `id` tells it from all others.
    void report_once(const std::string& id, const std::string& text) const;

    // How long plugins may compute: 10 seconds for an event, 30 for a tool or a command. The time in which they only
    // wait for MCP servers doesn't count. `should_cancel` ends them early, also while they wait for another one.
    void set_time_limits(int event_ms, int tool_ms) {
        event_limit_ms_ = event_ms;
        tool_limit_ms_ = tool_ms;
    }

    // Programmatic registration (useful for tests or explicit CLI flags).
    void set_shell(std::string shell) { shell_ = std::move(shell); }
    const std::string& shell() const { return shell_; }
    // The folder where the session has started, for hooks that were written for Claude Code.
    void set_project_dir(std::string dir) { project_dir_ = std::move(dir); }
    Status load_js_plugin_source(const std::string& plugin_name,
                                 const std::string& source_code,
                                 const std::string& display_path = "<inline>",
                                 Layer layer = Layer::Explicit);
    void add_shell_hook(ShellHookSpec spec);
    // For --hooks-config. A hook that can't run is an error here, and then none of the file's hooks is added.
    Status load_hooks_json_explicit(const std::string& path, std::vector<std::string>* warnings_out = nullptr);

    void set_output_folder(const std::string& folder) {
        std::lock_guard<std::mutex> lk(registered_.mu);
        registered_.output_folder = folder;
    }

    // Fires a lifecycle event across all matching JS plugins and shell hooks. Each one gets what the ones before it have
    // made of the input. Short-circuits immediately on Deny. A hook that fails refuses what it was asked about if it has
    // "failClosed", or if it has answered something that can't be read and that may have been a refusal or a change. A
    // plugin that fails at PreToolUse refuses the call unless it says otherwise, because plugins share their memory, so it
    // may not be its own fault.
    // `should_cancel` ends hooks at once. One that was ended may not have decided yet, so what it was asked about must not
    // happen then.
    //
    // The answer is only Allow if a hook of the user wants that and has seen the input as it is now. It is about the
    // question that would come, and not about rules that deny.
    //
    // The payload has the arguments of a call as usual_tool_args() gives them. `workspace_dir` is where a "cwd" starts that
    // a hook has put into them.
    HookOutcome fire(HookEvent ev,
                     const std::string& payload_json,
                     const std::string& match_subject = "",
                     const std::function<bool()>& should_cancel = nullptr,
                     const std::string& workspace_dir = "");

    // Whether a hook of the user sees calls of this tool before they run, so that it could approve one. `shell` as in
    // claude_code_tool_names().
    bool may_approve(const std::string& tool, const std::string& shell) const;

    // Custom tools registered by JS plugins via agent.registerTool(...)
    std::vector<ToolSpec> plugin_tool_specs() const;
    bool has_plugin_tool(const std::string& name) const;
    ToolExecutionResult execute_plugin_tool(const std::string& name,
                                            const std::string& args_json,
                                            const std::function<bool()>& should_cancel = nullptr);

    // Custom slash commands registered via agent.registerCommand(...)
    std::vector<PluginCommandInfo> plugin_commands() const;
    bool has_plugin_command(const std::string& name) const;
    Result<std::string> invoke_plugin_command(const std::string& name,
                                              const std::string& arg_text,
                                              const std::function<bool()>& should_cancel = nullptr);

    // Status slots registered via agent.setStatusSlot(key, text)
    std::map<std::string, std::string> status_slots() const;
    std::vector<LoadedPluginInfo> loaded_plugins() const;
    size_t shell_hook_count() const;
    // Returns true only if any JS plugin or shell hook registered PreToolUse/PostToolUse handlers.
    bool has_tool_hooks() const;

private:
    // The plugins of a project have a runtime of their own. So they can't reach what belongs to those of the user, and neither
    // of the two has to wait until the other is done.
    struct Runtime {
        std::mutex mu;  // for as long as one of its plugins runs
        Impl* plugins = nullptr;
    };
    Runtime& runtime_of(bool of_project) { return of_project ? project_runtime_ : own_runtime_; }
    Status ensure_js_runtime_locked(bool of_project);
    // Calls a function in the runtime of these plugins with two texts, and returns its answer.
    Result<std::string> call_js_locked(Impl* plugins,
                                       const char* function,
                                       const std::string& first,
                                       const std::string& second,
                                       int limit_ms,
                                       const std::function<bool()>& should_cancel);
    Result<std::string> materialize_zip_hook(const std::string& zip_path) const;
    HookRun run_shell_hook(const ShellHookSpec& spec, const std::string& payload_json, const std::function<bool()>& should_cancel) const;
    // Reports what has gone wrong, and decides what follows from it. `hook` is the hook for messages, and `id` tells it
    // from all others. `strict` says why it refuses when it fails, or is empty if it doesn't, and `way_out` how to change that.
    HookOutcome outcome_of(HookRun run, HookEvent ev, const std::string& hook, const std::string& id, const std::string& strict,
                           const std::string& way_out = "") const;

    McpManager* mcp_ = nullptr;
    Runtime own_runtime_, project_runtime_;
    mutable std::mutex materialize_mu_;
    mutable RegisteredHooks registered_;
    int event_limit_ms_ = 10000;
    int tool_limit_ms_ = 30000;
    mutable std::string materialized_dir_;
    mutable std::map<std::string, std::string> materialized_hooks_;
    std::string shell_;
    std::string project_dir_;

    // Hooks in the background that couldn't start. They can end after this engine does.
    struct Background {
        std::mutex mu;
        std::vector<std::pair<ShellHookSpec, std::string>> hooks;  // and what went wrong
    };
    const std::shared_ptr<Background> background_ = std::make_shared<Background>();

    mutable std::mutex report_mu_;
    std::function<void(const std::string&)> tell_;
    mutable std::vector<std::string> untold_;
    mutable std::set<std::string> reported_;  // hooks that have failed in this session
};

// Adds facts to the input for an event, which is a JSON object. Those without a value are left out.
std::string add_hook_facts(const std::string& payload, const std::vector<std::pair<std::string, std::string>>& facts);

// "guard.json, line 3, column 7: This PreToolUse hook has ended the turn: Budget used up", or "" if none wants that
std::string why_turn_ended(const HookOutcome& hooks);

// What the permission check has to know about the PreToolUse hooks of a call, if anything.
std::optional<HookVerdict> verdict_of(const HookOutcome& before);

// What the model gets for a call when its PreToolUse and PostToolUse hooks have run.
std::string output_after_hooks(std::string output, const HookOutcome& before, const HookOutcome& after);

}  // namespace proteus
