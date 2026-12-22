#pragma once

#include "core/result.hpp"
#include "llm/model_facts.hpp"
#include "llm/provider_auth.hpp"
#include "llm/retry.hpp"
#include "net/http_client.hpp"
#include "tools/tools.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace proteus {

enum class ProviderKind {
    Anthropic,
    OpenAIChat,
    OpenAIResponses,
    Gemini,
};

const char* provider_kind_name(ProviderKind kind);

// The name of a tool in requests. All APIs take ^[a-zA-Z0-9_-]{1,64}$. A name that doesn't fit changes, and gets a part
// that depends on all of it, and on nothing else. So it stays the same, whatever other tools there are.
std::string provider_tool_name(const std::string& name);

// The API to use for a model. `api_mode` is what the user asked for ("chat", "responses" or "anthropic");
// "" and "auto" leave the choice to Proteus. It decides for every provider but the built-in `anthropic` and
// `gemini`, which have only their own API.
ProviderKind choose_api(std::string_view provider, std::string_view api_mode,
                        std::string_view base_url, std::string_view model);
// What a user can write for `api_mode`.
const Choices& api_mode_choices();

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
    std::string unfolded_args{};    // all of args_json, while that holds a shortened version
};

struct ToolResultMessage {
    std::string tool_call_id;
    std::string tool_name;
    std::string content;
    bool is_error = false;
    std::string unfolded{};  // all of content, while that holds a shortened version
    std::vector<ImageAttachment> images{};  // which the model sees next to the content
};

// What the user has written, with the images that belong to it.
struct Prompt {
    std::string text;
    std::vector<ImageAttachment> images;

    bool empty() const { return text.empty() && images.empty(); }
};

// Detects image MIME type from raw file magic bytes (PNG, JPEG, GIF, WebP); "" if unrecognized.
std::string detect_image_mime(std::string_view raw_bytes);

// Width and height from the header of such an image, or zeros if they aren't there.
std::pair<int, int> image_dimensions(std::string_view raw_bytes);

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

// One block of a reply. What it says is in the fields of Message; a part tells which of that belongs together.
struct ReplyPart {
    enum class Kind {
        Text,
        Thinking,
        Hidden,     // thinking that the provider sent only in encrypted form
        Reasoning,  // the next of reasoning_items_json
        Call,       // the next of tool_calls
        Other,      // a block that Proteus doesn't know
    };
    Kind kind = Kind::Text;
    size_t size = 0;   // Text and Thinking: how many bytes of Message::text or Message::thinking
    std::string more;  // the block's other fields as a JSON object, like a signature; Hidden and Other: all of it
};

// The first line of a message that has a Checkpoint. The summary follows.
constexpr std::string_view kSummaryMark = "[Session Compaction Summary]\n";

// Marks a message as the summary of all messages before it, see AgentLoop::compact().
struct Checkpoint {
    std::string last_row;  // the last message that it covers, by its row in the database; "" if not known
    size_t messages_before = 0, messages_after = 0;
    int64_t tokens_before = 0, tokens_after = 0;  // the size of the conversation, about
    // Claude's own summaries are blocks that have to go back unchanged.
    std::string block;     // the block without its text, as a JSON object; "" for any other summary
    std::string provider;  // the name of the provider that it came from
};

struct Message {
    Role role = Role::User;
    std::string text;
    std::vector<ToolCall> tool_calls;
    std::vector<ToolResultMessage> tool_results;
    std::string thinking;
    std::string thinking_signature;
    std::vector<std::string> reasoning_items_json;  // OpenAI Responses opaque reasoning items
    std::string reasoning_model;                    // Model that generated thinking/reasoning
    // A reply's blocks in the order in which they came, so that they can go back unchanged. Only the API that
    // they came through gets them like that. Empty if they aren't known, as in sessions from Proteus 0.7.
    std::vector<ReplyPart> parts;
    std::string parts_api;       // provider_kind_name() of that API
    std::string parts_provider;  // the provider's name
    std::vector<ImageAttachment> images;            // Multimodal user image attachments
    std::string notes;     // what Proteus tells the model along with a prompt; not shown to the user
    std::optional<Checkpoint> checkpoint;

    // Not saved with the message:
    std::string row_id;         // its row in the database, "" if it has none
    bool unsaved = false;       // it couldn't be written to the database yet
    int64_t context_tokens = 0;  // the size of the conversation up to this reply, if the provider has counted it
    bool thinking_out = false;  // something before its thinking has changed, so Claude doesn't get that any more
};

// Adds to the thinking of a reply that is arriving, and returns what was added: each thinking block starts
// a new paragraph.
std::string_view append_thinking(Message& reply, std::string_view text);

// Ends a block of a reply that is arriving. All text or thinking since the last such block belongs to it.
void end_reply_part(Message& reply, ReplyPart::Kind kind, std::string more);

// Takes a compaction block of Claude's apart, for Message::text and Checkpoint::block. False for any other JSON.
bool read_compaction_block(const std::string& json, std::string& summary, std::string& block);

struct CompletionRequest {
    ProviderKind provider = ProviderKind::OpenAIChat;
    ProviderAuthKind auth_kind = ProviderAuthKind::ApiKey;
    std::string provider_name;  // Display/config name (e.g. "bedrock-mantle", "copilot")
    std::string base_url;
    std::string api_key;
    KeySource key_source;       // without a key that the provider needs, nothing is sent
    std::string model;
    std::string system_prompt;
    std::vector<Message> messages;
    std::vector<ToolSpec> tools;
    bool no_tools = false;  // the tools stay in the request, but the model may not call them
    // Asks Claude for a compaction block in place of a reply. Its own prompt for that is good, unless there are
    // special instructions.
    bool summarize = false;
    std::string summary_instructions;
    // Claude leaves out thinking that doesn't belong to what comes before it, instead of refusing the request.
    bool drop_unbound_thinking = false;
    // The model has refused such thinking, so it is a current Claude, whatever its name says.
    bool compares_thinking = false;
    // Chat API: puts a short reply between the results of tools and the user's next message, see is_order_refused().
    bool reply_after_results = false;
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
    int max_retries = 3;                 // after errors and lost connections; 0: never try again
    RetryLimits retry;                   // for a busy provider
    int timeout_ms = 120000;
    bool insecure_skip_verify = false;
    // Report no events until the reply is complete. For callers that don't show the reply while it
    // arrives: a lost connection can then always be retried.
    bool hold_events = false;
    std::function<bool()> should_cancel;
    std::function<void(const RetryPause&)> on_pause;  // before a pause between two tries, and after it
};

// Why the model can't see an image that a tool returned, or "" if it can.
std::string tool_image_problem(const CompletionRequest& req, const ImageAttachment& img);

enum class StreamEventKind {
    TextDelta,
    ReasoningDelta,
    ThinkingSignatureDelta,
    ReasoningItem,
    ToolCallStart,
    ToolCallArgDelta,
    ToolCallEnd,
    PartEnd,  // the end of a block, for end_reply_part(); not part of the jsonl output
    Usage,
    Done,
    Error,
};

struct StreamEvent {
    StreamEventKind kind = StreamEventKind::TextDelta;
    ReplyPart::Kind part = ReplyPart::Kind::Text;  // PartEnd: what has ended; `text` has its other fields
    std::string text;
    std::string tool_id;
    std::string tool_name;
    std::string thought_signature;
    std::string stop_reason;
    int64_t input_tokens = 0;  // the whole prompt, also what came from the cache or was written to it
    int64_t output_tokens = 0;
    int64_t cache_read_tokens = 0;
    int64_t cache_write_tokens = 0;
};

using StreamEventCallback = std::function<bool(const StreamEvent&)>;

// Whether a stop reason, of any provider, means that the reply reached the output limit.
bool is_output_limit_stop(std::string_view stop_reason);

// kErrRefused is for a reply that the provider stopped because of its content, for example Claude's
// refusals and content filters. Its Error event has the provider's reason in `stop_reason`.
// A model that declines in its own words is different: that is an answer, with kDeclinedStop.
constexpr const char* kDeclinedStop = "refusal";

// Whether an error means that the conversation doesn't fit into the model's context window. The status is 0 if the error
// came in the middle of a stream.
bool is_prompt_too_long(int http_status, const std::string& message);

// Whether a server with OpenAI's chat API has refused a message of the user right behind the results of tools.
bool is_order_refused(const std::string& message);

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
    const std::string& error_json() const { return error_json_; }  // the event that said that it failed
    bool saw_event() const { return saw_event_; }

private:
    bool handle_sse(const SseEvent& ev);
    bool handle_anthropic(const SseEvent& ev);
    bool handle_openai_chat(const SseEvent& ev);
    bool handle_openai_responses(const SseEvent& ev);
    bool handle_gemini(const SseEvent& ev);
    bool emit(const StreamEvent& ev);
    bool end_part(ReplyPart::Kind kind, std::string more = "");

    ProviderKind kind_;
    StreamEventCallback cb_;
    SseParser sse_;
    bool ended_ = false;
    bool failed_ = false;
    bool saw_event_ = false;
    std::string error_json_;
    bool done_emitted_ = false;
    bool active_tool_ = false;
    bool active_tool_has_args_ = false;
    bool saw_reasoning_opaque_ = false;
    bool declined_ = false;  // OpenAI: the answer is a refusal in the model's own words
    bool in_part_ = false;   // Anthropic: inside a content block
    ReplyPart::Kind part_kind_ = ReplyPart::Kind::Text;
    std::string part_more_;
    std::string part_signature_;
    bool open_text_ = false;  // Gemini: text came that isn't in a part yet
    bool has_pending_gemini_usage_ = false;
    bool gemini_usage_emitted_ = false;
    int64_t pending_gemini_in_ = 0;
    int64_t pending_gemini_out_ = 0;
    int64_t pending_gemini_cache_ = 0;
    int64_t emitted_gemini_in_ = 0;
    int64_t emitted_gemini_out_ = 0;
    int64_t emitted_gemini_cache_ = 0;
    int64_t claude_prompt_[3] = {};  // new tokens, read from the cache, written to it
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
