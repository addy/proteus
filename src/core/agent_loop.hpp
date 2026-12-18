#pragma once

#include "core/result.hpp"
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
    std::string base_url;
    std::string api_key;
    std::string model;
    std::string system_prompt;
    std::string workspace_dir;
    int max_tokens = 4096;
    int max_turns = 25;
    bool enable_tools = true;
    bool insecure_skip_verify = false;
};

struct AgentCallbacks {
    std::function<void(std::string_view)> on_text_delta;
    std::function<void(std::string_view)> on_reasoning_delta;
    std::function<void(const ToolCall&)> on_tool_start;
    std::function<void(const ToolCall&, const ToolExecutionResult&)> on_tool_end;
    std::function<void(const StreamEvent&)> on_raw_event;
};

struct TurnSummary {
    std::string final_text;
    int turns_executed = 0;
    int tool_calls_executed = 0;
    int64_t total_input_tokens = 0;
    int64_t total_output_tokens = 0;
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
              McpManager* mcp);

    // Starts a fresh SQLite session or resumes an existing one by session_id.
    Status init_session(const std::string& resume_session_id = "");
    const std::string& session_id() const { return session_id_; }
    const std::vector<Message>& messages() const { return messages_; }

    // Builds an MCP sampling handler backed by this AgentLoop's LLM provider + PermissionEngine.
    McpClient::SamplingHandler make_mcp_sampling_handler();

    // Runs a full agentic turn (streaming LLM -> tool calls -> repeat until completion).
    Result<TurnSummary> run_turn(const std::string& user_prompt, const AgentCallbacks& cbs);

private:
    std::vector<ToolSpec> collect_tools() const;
    ToolExecutionResult dispatch_tool(const ToolCall& tc);
    void persist_message(const Message& msg, int64_t tokens_in = 0, int64_t tokens_out = 0);

    AgentConfig cfg_;
    const HttpClient* http_ = nullptr;
    const OverlayFS* overlay_ = nullptr;
    Store* store_ = nullptr;
    PermissionEngine* permissions_ = nullptr;
    ShellTaskManager* shell_tasks_ = nullptr;
    McpManager* mcp_ = nullptr;

    std::string session_id_;
    std::string last_msg_id_;
    std::vector<Message> messages_;
};

}  // namespace proteus
