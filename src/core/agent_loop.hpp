#pragma once

#include "core/result.hpp"
#include "hooks/hooks.hpp"
#include "js/code_mode.hpp"
#include "llm/provider.hpp"
#include "mcp/mcp_client.hpp"
#include "net/http_client.hpp"
#include "overlay/overlay.hpp"
#include "security/permissions.hpp"
#include "store/store.hpp"
#include "tools/tools.hpp"

#include <functional>
#include <string>
#include <vector>

namespace proteus {

struct AgentConfig {
    ProviderKind provider = ProviderKind::OpenAIChat;
    ProviderAuthKind auth_kind = ProviderAuthKind::ApiKey;
    std::string provider_name;  // Display/config name (e.g. "bedrock-mantle", "copilot")
    std::string base_url;
    std::string api_key;
    std::string model;
    std::string system_prompt;
    std::string workspace_dir;
    std::string aws_profile;
    std::string aws_region;
    std::string aws_service;
    std::string enterprise_domain;
    std::map<std::string, std::string> extra_headers;
    int max_tokens = 4096;
    int max_turns = 25;
    int subagent_depth = 0;
    int max_subagent_depth = 2;
    std::vector<std::string> allowed_tools;  // empty => all tools enabled
    bool enable_tools = true;
    bool insecure_skip_verify = false;

    std::string provider_label() const {
        return provider_name.empty() ? std::string(provider_kind_name(provider)) : provider_name;
    }
};

struct AgentCallbacks {
    std::function<void(std::string_view)> on_text_delta;
    std::function<void(std::string_view)> on_reasoning_delta;
    std::function<void(const ToolCall&)> on_tool_start;
    std::function<void(const ToolCall&, const ToolExecutionResult&)> on_tool_end;
    std::function<void(const StreamEvent&)> on_raw_event;
    std::function<bool()> should_cancel;
};

struct TurnSummary {
    std::string final_text;
    int turns_executed = 0;
    int tool_calls_executed = 0;
    int64_t total_input_tokens = 0;
    int64_t total_output_tokens = 0;
};

struct CompactSummary {
    size_t messages_before = 0;
    size_t messages_after = 0;
    std::string summary_text;
};

// Serialization helpers for SQLite message persistence.
std::string serialize_message_json(const Message& msg);
Result<Message> deserialize_message_json(const std::string& role_str, const std::string& json);

class AgentLoop {
public:
    AgentLoop(AgentConfig cfg,
              const HttpClient* http,
              const OverlayFS* overlay,
              Store* store,
              PermissionEngine* permissions,
              ShellTaskManager* shell_tasks,
              McpManager* mcp,
              HookEngine* hooks = nullptr);
    ~AgentLoop();

    // Starts a fresh SQLite session (with optional parent_session_id) or resumes an existing one.
    Status init_session(const std::string& resume_session_id = "",
                        const std::string& parent_session_id = "");
    void close_session();

    const AgentConfig& config() const { return cfg_; }
    const std::string& session_id() const { return session_id_; }
    const std::vector<Message>& messages() const { return messages_; }

    // Builds MCP handlers wired to this AgentLoop's LLM provider, PermissionEngine, and HookEngine.
    McpClient::SamplingHandler make_mcp_sampling_handler();
    McpClient::ElicitationHandler make_mcp_elicitation_handler(
        McpClient::ElicitationHandler ui_prompt = nullptr);

    // Runs a full agentic turn (PrePrompt -> streaming LLM -> governed tools/Code Mode -> TurnEnd).
    Result<TurnSummary> run_turn(const std::string& user_prompt, const AgentCallbacks& cbs);

    // Compacts older conversation turns, firing PreCompact hooks to preserve invariants.
    Result<CompactSummary> compact(const std::string& extra_instructions = "",
                                   bool use_llm = true);

    // Public single-tool governed execution (used by direct tool calls AND Code Mode scripts).
    ToolExecutionResult dispatch_tool_governed(const std::string& tool_name,
                                               const std::string& args_json,
                                               const std::string& parent_call_id = "");

private:
    CompletionRequest make_base_completion_request() const;
    std::vector<ToolSpec> collect_tools() const;
    std::string build_effective_system_prompt() const;
    ToolExecutionResult run_subagent_tool(const std::string& args_json);
    void persist_message(const Message& msg, int64_t tokens_in = 0, int64_t tokens_out = 0);

    AgentConfig cfg_;
    const HttpClient* http_ = nullptr;
    const OverlayFS* overlay_ = nullptr;
    Store* store_ = nullptr;
    PermissionEngine* permissions_ = nullptr;
    ShellTaskManager* shell_tasks_ = nullptr;
    McpManager* mcp_ = nullptr;
    HookEngine* hooks_ = nullptr;

    std::string session_id_;
    std::string last_msg_id_;
    std::string session_extra_context_;
    bool session_started_ = false;
    std::vector<Message> messages_;
};

}  // namespace proteus
