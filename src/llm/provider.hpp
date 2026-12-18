#pragma once

#include "core/result.hpp"
#include "net/http_client.hpp"
#include "tools/tools.hpp"

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace proteus {

enum class ProviderKind {
    Anthropic,
    OpenAIChat,
    OpenAIResponses,
    Gemini,
};

Result<ProviderKind> parse_provider_kind(std::string_view name);
const char* provider_kind_name(ProviderKind kind);

enum class Role {
    User,
    Assistant,
    Tool,
};

struct ToolCall {
    std::string id;
    std::string name;
    std::string args_json;
};

struct ToolResultMessage {
    std::string tool_call_id;
    std::string tool_name;
    std::string content;
    bool is_error = false;
};

struct Message {
    Role role = Role::User;
    std::string text;
    std::vector<ToolCall> tool_calls;
    std::vector<ToolResultMessage> tool_results;
};

struct CompletionRequest {
    ProviderKind provider = ProviderKind::OpenAIChat;
    std::string base_url;
    std::string api_key;
    std::string model;
    std::string system_prompt;
    std::vector<Message> messages;
    std::vector<ToolSpec> tools;
    int max_tokens = 4096;
    int timeout_ms = 120000;
    bool insecure_skip_verify = false;
};

enum class StreamEventKind {
    TextDelta,
    ReasoningDelta,
    ToolCallStart,
    ToolCallArgDelta,
    ToolCallEnd,
    Usage,
    Done,
    Error,
};

struct StreamEvent {
    StreamEventKind kind = StreamEventKind::TextDelta;
    std::string text;
    std::string tool_id;
    std::string tool_name;
    std::string stop_reason;
    int64_t input_tokens = 0;
    int64_t output_tokens = 0;
};

using StreamEventCallback = std::function<bool(const StreamEvent&)>;

// Pure request builder (decoupled from network for unit testing).
Result<HttpRequest> build_provider_http_request(const CompletionRequest& req);

// Stateful SSE-to-StreamEvent decoder for any supported provider protocol.
class ProviderStreamDecoder {
public:
    ProviderStreamDecoder(ProviderKind kind, StreamEventCallback cb);

    bool feed(std::string_view bytes);
    bool finish();

private:
    bool handle_sse(const SseEvent& ev);
    bool handle_anthropic(const SseEvent& ev);
    bool handle_openai_chat(const SseEvent& ev);
    bool handle_openai_responses(const SseEvent& ev);
    bool handle_gemini(const SseEvent& ev);
    bool emit(const StreamEvent& ev);

    ProviderKind kind_;
    StreamEventCallback cb_;
    SseParser sse_;
    bool done_emitted_ = false;
    bool active_tool_ = false;
    std::string active_tool_id_;
    std::string active_tool_name_;
};

// Executes a streaming LLM request over HttpClient and emits normalized StreamEvents.
Status stream_completion(const HttpClient& http,
                         const CompletionRequest& req,
                         const StreamEventCallback& cb);

// Formats a StreamEvent as a single JSON line (for --output-format jsonl).
std::string format_stream_event_jsonl(const StreamEvent& ev);

}  // namespace proteus
