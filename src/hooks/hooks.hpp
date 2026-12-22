#pragma once

#include "core/result.hpp"
#include "mcp/mcp_client.hpp"
#include "overlay/overlay.hpp"
#include "tools/tools.hpp"

#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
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
Result<HookEvent> parse_hook_event(std::string_view name);
std::vector<std::string> hook_event_names();

enum class HookAction {
    Continue,
    Allow,
    Ask,
    Deny,
};

struct HookOutcome {
    HookAction action = HookAction::Continue;
    std::string reason;
    std::optional<std::string> updated_input;
    std::optional<std::string> updated_output;
    std::string extra_context;
    bool cut_off = false;  // a hook was stopped, so nobody knows what it would have done
};

enum class HookExecMode {
    Auto,
    Direct,
    Shell,
};

struct ShellHookSpec {
    HookEvent event = HookEvent::PreToolUse;
    std::string matcher;            // pipe-separated globs e.g. "shell|mcp:pleroma:*"
    std::string command;
    std::vector<std::string> args;  // optional explicit argv (implies Direct exec unless Shell forced)
    HookExecMode exec_mode = HookExecMode::Auto;
    int timeout_ms = 10000;
    bool fail_closed = false;
    Layer layer = Layer::Project;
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
};

struct LoadedPluginInfo {
    std::string name;
    std::string path;
    Layer layer = Layer::Zip;
};

// What plugins and hooks.json files have registered. A plugin can run for a while, and the TUI draws meanwhile. So this has
// a lock of its own, which nobody holds for long.
struct RegisteredHooks {
    std::mutex mu;
    std::map<std::string, std::string> status_slots;
    std::vector<ToolSpec> plugin_tools;
    std::vector<PluginCommandInfo> plugin_commands;
    std::set<std::string> js_events;  // those that a plugin listens to
    std::vector<ShellHookSpec> shell_hooks;
    std::vector<LoadedPluginInfo> plugins;
    std::string called_server;        // the MCP server that a plugin waits for right now
    std::string output_folder;        // for images and other files from MCP servers
};

class HookEngine {
public:
    struct Impl;

    explicit HookEngine(McpManager* mcp = nullptr);
    ~HookEngine();

    HookEngine(const HookEngine&) = delete;
    HookEngine& operator=(const HookEngine&) = delete;

    // Loads JS/TS plugins (hooks/*.js, hooks/*.ts) and external shell hooks (hooks.json)
    // in deterministic precedence order: Project -> User -> /zip/. A hooks.json that can't be read is an error, because
    // one of its hooks may be there to block something. The other files are loaded all the same.
    Status load_from_overlay(const OverlayFS& overlay, std::vector<std::string>* warnings_out = nullptr);

    // Programmatic registration (useful for tests or explicit CLI flags).
    void set_shell(std::string shell) { shell_ = std::move(shell); }
    const std::string& shell() const { return shell_; }
    Status load_js_plugin_source(const std::string& plugin_name,
                                 const std::string& source_code,
                                 const std::string& display_path = "<inline>",
                                 Layer layer = Layer::Explicit);
    void add_shell_hook(ShellHookSpec spec);
    // For --hooks-config. A hook that can't run is an error here, and then none of the file's hooks is added.
    Status load_hooks_json_explicit(const std::string& path, std::vector<std::string>* warnings_out = nullptr);

    // How long plugins may compute: 10 seconds for an event, 30 for a tool or a command. The time in which they only
    // wait for MCP servers doesn't count. `should_cancel` ends them early, also while they wait for another one.
    void set_time_limits(int event_ms, int tool_ms) {
        event_limit_ms_ = event_ms;
        tool_limit_ms_ = tool_ms;
    }

    void set_output_folder(const std::string& folder) {
        std::lock_guard<std::mutex> lk(registered_.mu);
        registered_.output_folder = folder;
    }

    // Fires a lifecycle event across all matching JS plugins and shell hooks.
    // Short-circuits immediately on Deny. A plugin that `should_cancel` has ended may not have decided yet, so what it was
    // asked about must not happen then.
    HookOutcome fire(HookEvent ev,
                     const std::string& payload_json,
                     const std::string& match_subject = "",
                     const std::function<bool()>& should_cancel = nullptr);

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
    Status ensure_js_runtime_locked();
    // Calls a function of the plugins' runtime with two texts, and returns its answer.
    Result<std::string> call_js_locked(const char* function,
                                       const std::string& first,
                                       const std::string& second,
                                       int limit_ms,
                                       const std::function<bool()>& should_cancel);
    Result<std::string> materialize_zip_hook(const std::string& zip_path) const;
    HookOutcome run_shell_hook(const ShellHookSpec& spec, const std::string& payload_json) const;

    McpManager* mcp_ = nullptr;
    std::mutex mu_;  // the plugins' runtime, for as long as one of them runs
    mutable std::mutex materialize_mu_;
    Impl* impl_ = nullptr;
    mutable RegisteredHooks registered_;
    int event_limit_ms_ = 10000;
    int tool_limit_ms_ = 30000;
    mutable std::string materialized_dir_;
    mutable std::map<std::string, std::string> materialized_hooks_;
    std::string shell_;
};

}  // namespace proteus
