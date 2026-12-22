#pragma once

#include "core/result.hpp"
#include "llm/model_facts.hpp"
#include "llm/provider_auth.hpp"
#include "net/http_client.hpp"
#include "tools/tools.hpp"

#include <cstdint>
#include <functional>
#include <map>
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

const char* provider_kind_name(ProviderKind kind);

// The API to use for a model. `api_mode` is what the user asked for ("chat", "responses" or "anthropic");
// "" and "auto" leave the choice to Proteus. It decides for every provider but the built-in `anthropic` and
// `gemini`, which have only their own API.
ProviderKind choose_api(std::string_view provider, std::string_view api_mode,
                        std::string_view base_url, std::string_view model);

// Whether `base_url` is the provider's own address. An empty one is, because it stands for the default.
bool is_official_address(ProviderKind api, std::string_view base_url);

// Canonicalizes named provider aliases (e.g. "bedrock" -> "bedrock-mantle", "github-copilot" -> "copilot").
std::string canonical_provider_name(std::string_view name);

enum class Role {
    User,
    Assistant,
    Tool,
};

struct ToolCall {
    std::string id;
    std::string name;
    std::string args_json;
    std::string thought_signature;  // Gemini opaque thoughtSignature for multi-turn tool calls
};

struct ToolResultMessage {
    std::string tool_call_id;
    std::string tool_name;
    std::string content;
    bool is_error = false;
};

struct ImageAttachment {
    std::string mime_type;    // e.g. "image/png", "image/jpeg", "image/webp", "image/gif"
    std::string base64_data;  // Standard base64-encoded raw image bytes
    std::string label;        // Display label (e.g. "Image #1" or filename)
    size_t byte_size = 0;     // Original raw byte count
};

// Detects image MIME type from raw file magic bytes (PNG, JPEG, GIF, WebP); "" if unrecognized.
std::string detect_image_mime(std::string_view raw_bytes);

// Validates magic bytes & size (<= 20 MiB) and constructs a base64-encoded ImageAttachment.
Result<ImageAttachment> make_image_attachment_from_bytes(std::string_view raw_bytes,
                                                         std::string_view label = "");

// Loads an image file from disk (handling quotes, file:// URIs, escaped spaces, and Windows paths).
Result<ImageAttachment> load_image_attachment(std::string_view path);

// If pasted text consists solely of one or more existing local image file paths (e.g. terminal drag-and-drop),
// returns those resolved paths; otherwise returns an empty vector so normal text paste is unaffected.
std::vector<std::string> extract_image_paths_from_paste(std::string_view pasted_text);

// Formats a compact human-readable byte size like "142 KB" or "1.4 MB".
std::string format_image_size(size_t bytes);

struct Message {
    Role role = Role::User;
    std::string text;
    std::vector<ToolCall> tool_calls;
    std::vector<ToolResultMessage> tool_results;
    std::string thinking;
    std::string thinking_signature;
    std::vector<std::string> reasoning_items_json;  // OpenAI Responses opaque reasoning items
    std::string reasoning_model;                    // Model that generated thinking/reasoning
    std::vector<ImageAttachment> images;            // Multimodal user image attachments
    bool refused = false;  // a prompt that the provider refused: saved, but not part of the conversation
};

struct CompletionRequest {
    ProviderKind provider = ProviderKind::OpenAIChat;
    ProviderAuthKind auth_kind = ProviderAuthKind::ApiKey;
    std::string provider_name;  // Display/config name (e.g. "bedrock-mantle", "copilot")
    std::string base_url;
    std::string api_key;
    std::string model;
    std::string system_prompt;
    std::vector<Message> messages;
    std::vector<ToolSpec> tools;
    std::string aws_profile;
    std::string aws_region;
    std::string aws_service;
    std::string enterprise_domain;
    std::map<std::string, std::string> extra_headers;
    std::string reasoning_effort;  // "" (the model's default), "off", "low", "medium", "high", "xhigh", "max"
    std::string prompt_cache_key;  // Stable session key for OpenAI Responses prompt caching
    Store* store = nullptr;
    bool enable_prompt_cache = true;
    bool omit_v1_prefix = false;         // Copilot serves /chat/completions and /responses without /v1
    bool anthropic_bearer_auth = false;  // Copilot Anthropic uses Authorization: Bearer
    bool add_copilot_headers = false;    // Adds VS Code Copilot headers + dynamic X-Initiator
    bool force_agent_initiator = false;  // Force X-Initiator: agent for internal/automated turns
    bool omit_reasoning_summary = false; // Fallback if OpenAI refuses summaries to an unverified organization
    bool gemini_compat_mode = false;     // Fallback to legacy OpenAPI `parameters` / AUTO mode if a proxy rejects modern fields
    int max_tokens = 0;                  // 0: the model's default, see model_facts.hpp
    int max_retries = 3;
    int timeout_ms = 120000;
    bool insecure_skip_verify = false;
    // Report no events until the reply is complete. For callers that don't show the reply while it
    // arrives: a lost connection can then always be retried.
    bool hold_events = false;
    std::function<bool()> should_cancel;
};

enum class StreamEventKind {
    TextDelta,
    ReasoningDelta,
    ThinkingSignatureDelta,
    ReasoningItem,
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
    std::string thought_signature;
    std::string stop_reason;
    int64_t input_tokens = 0;
    int64_t output_tokens = 0;
    int64_t cache_read_tokens = 0;
};

using StreamEventCallback = std::function<bool(const StreamEvent&)>;

// Error code for a reply that the output limit cut off (see also kErrConnectionLost).
constexpr int kErrOutputLimit = -4;

// Whether a stop reason, of any provider, means that the reply reached the output limit.
bool is_output_limit_stop(std::string_view stop_reason);

// Error code for a reply that the provider stopped because of its content, for example Claude's
// refusals and content filters. Its Error event has the provider's reason in `stop_reason`.
// A model that declines in its own words is different: that is an answer, with kDeclinedStop.
constexpr int kErrRefused = -5;
constexpr const char* kDeclinedStop = "refusal";

// One sentence that says what to change, for errors that a setting can fix: a model that is retired,
// unknown or not allowed for the organization. Empty for all others. `today` is YYYY-MM-DD.
std::string explain_model_error(const CompletionRequest& req, int http_status, const std::string& body,
                                std::string_view today);

// Pure request builder (decoupled from network for unit testing).
Result<HttpRequest> build_provider_http_request(const CompletionRequest& req);

// Stateful SSE-to-StreamEvent decoder for any supported provider protocol.
class ProviderStreamDecoder {
public:
    ProviderStreamDecoder(ProviderKind kind, StreamEventCallback cb);

    bool feed(std::string_view bytes);
    // Handles what is left when the stream ends. It doesn't add an end that the provider didn't send.
    bool finish();

    // Whether the provider said that the reply is over or that it failed.
    bool ended() const { return ended_; }
    bool saw_event() const { return saw_event_; }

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
    bool ended_ = false;
    bool saw_event_ = false;
    bool done_emitted_ = false;
    bool active_tool_ = false;
    bool active_tool_has_args_ = false;
    bool saw_reasoning_opaque_ = false;
    bool declined_ = false;  // OpenAI: the answer is a refusal in the model's own words
    bool has_pending_gemini_usage_ = false;
    bool gemini_usage_emitted_ = false;
    int64_t pending_gemini_in_ = 0;
    int64_t pending_gemini_out_ = 0;
    int64_t pending_gemini_cache_ = 0;
    int64_t emitted_gemini_in_ = 0;
    int64_t emitted_gemini_out_ = 0;
    int64_t emitted_gemini_cache_ = 0;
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
