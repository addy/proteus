#pragma once

#include "core/result.hpp"
#include "mcp/mcp_client.hpp"
#include "overlay/overlay.hpp"
#include "tools/tools.hpp"

#include <map>
#include <mutex>
#include <optional>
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

const char* hook_event_name(HookEvent ev);
Result<HookEvent> parse_hook_event(std::string_view name);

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

// Reads the hooks of a hooks.json file. path only labels the warnings.
std::vector<ShellHookSpec> parse_hooks_json(const std::string& json,
                                            const std::string& path,
                                            Layer layer,
                                            std::vector<std::string>* warnings_out = nullptr);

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

class HookEngine {
public:
    struct Impl;

    explicit HookEngine(McpManager* mcp = nullptr);
    ~HookEngine();

    HookEngine(const HookEngine&) = delete;
    HookEngine& operator=(const HookEngine&) = delete;

    // Loads JS/TS plugins (hooks/*.js, hooks/*.ts) and external shell hooks (hooks.json)
    // in deterministic precedence order: Project -> User -> /zip/.
    Status load_from_overlay(const OverlayFS& overlay, std::vector<std::string>* warnings_out = nullptr);

    // Programmatic registration (useful for tests or explicit CLI flags).
    void set_shell(std::string shell) { shell_ = std::move(shell); }
    const std::string& shell() const { return shell_; }
    Status load_js_plugin_source(const std::string& plugin_name,
                                 const std::string& source_code,
                                 const std::string& display_path = "<inline>",
                                 Layer layer = Layer::Explicit);
    void add_shell_hook(ShellHookSpec spec);
    Status load_hooks_json_explicit(const std::string& path);

    // Fires a lifecycle event across all matching JS plugins and shell hooks.
    // Short-circuits immediately on Deny.
    HookOutcome fire(HookEvent ev,
                     const std::string& payload_json,
                     const std::string& match_subject = "");

    // Custom tools registered by JS plugins via agent.registerTool(...)
    std::vector<ToolSpec> plugin_tool_specs() const;
    bool has_plugin_tool(const std::string& name) const;
    ToolExecutionResult execute_plugin_tool(const std::string& name, const std::string& args_json);

    // Custom slash commands registered via agent.registerCommand(...)
    std::vector<PluginCommandInfo> plugin_commands() const;
    bool has_plugin_command(const std::string& name) const;
    Result<std::string> invoke_plugin_command(const std::string& name, const std::string& arg_text);

    // Status slots registered via agent.setStatusSlot(key, text)
    std::map<std::string, std::string> status_slots() const;
    std::vector<LoadedPluginInfo> loaded_plugins() const;
    size_t shell_hook_count() const;
    // Returns true only if any JS plugin or shell hook registered PreToolUse/PostToolUse handlers.
    bool has_tool_hooks() const;

private:
    Status ensure_js_runtime_locked();
    Result<std::string> materialize_zip_hook(const std::string& zip_path) const;
    HookOutcome run_shell_hook(const ShellHookSpec& spec, const std::string& payload_json) const;

    McpManager* mcp_ = nullptr;
    mutable std::mutex mu_;
    mutable std::mutex materialize_mu_;
    Impl* impl_ = nullptr;
    std::vector<ShellHookSpec> shell_hooks_;
    std::vector<LoadedPluginInfo> plugins_;
    mutable std::string materialized_dir_;
    mutable std::map<std::string, std::string> materialized_hooks_;
    std::string shell_;
};

}  // namespace proteus
