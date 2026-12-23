#pragma once

#include "core/background_work.hpp"
#include "core/program.hpp"
#include "core/result.hpp"
#include "mcp/mcp_content.hpp"
#include "mcp/oauth.hpp"
#include "net/http_client.hpp"
#include "overlay/overlay.hpp"
#include "security/permissions.hpp"
#include "store/store.hpp"
#include "tools/tools.hpp"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace proteus {

enum class McpTransportKind {
    Stdio,
    StreamableHttp,
};

enum class McpServerState {
    Disconnected,
    Connecting,
    Connected,
    AuthRequired,
    Error,
    Disabled,
};

struct McpServerStatus {
    McpServerState state = McpServerState::Disconnected;
    std::string error;  // one line
    std::string server_info;
    size_t tool_count = 0;
    std::string output;  // what a server that failed has printed last. See McpManager::server_output()
    std::string instructions{};  // see McpClient
};

// The line that says best what went wrong, from the error output of a program.
std::string main_error_line(std::string_view output);

struct McpServerConfig {
    std::string name;
    McpTransportKind transport = McpTransportKind::Stdio;
    // stdio fields
    std::string command;
    std::vector<std::string> args;
    std::map<std::string, std::string> env;
    // Streamable HTTP fields
    std::string url;
    std::map<std::string, std::string> headers;
    // General options
    bool disabled = false;
    // The last "args" can't be read. A program could do something else without them, so it stays off, whatever "disabled"
    // says, until another file has other "args". load_mcp_configs() also sets `disabled` then.
    bool args_unusable = false;
    std::string expose = "codemode";  // "direct", "codemode", "both"
    OAuthConfig oauth;
    int timeout_ms = 60000;     // for the answer to a call, see McpCallLimit
    bool from_project = false;  // defined by the project's mcp.json, not by the user
    std::string held_back;      // for the user: why the project's server of this name stays off
    SettingSources from;        // the file that has set "url", "args" and so on

    OAuthServer oauth_server() const { return {name, url, from_project, oauth.insecure_skip_verify}; }
};

// The time that a server has for the answer to a request. It starts anew when the server reports progress, and when we
// have answered a question of the server's. But after an hour, or after `timeout_ms` if that is longer, it is up.
class McpCallLimit {
public:
    static constexpr int64_t kLongestMs = 60 * 60 * 1000;

    McpCallLimit(int timeout_ms, int64_t now_ms) : timeout_ms_(timeout_ms), start_ms_(now_ms), since_ms_(now_ms) {}

    void progress(int64_t now_ms);
    void restart(int64_t now_ms);
    // 0 or less when the time is up. While the server waits for us, only the hour counts.
    int64_t left_ms(int64_t now_ms, bool waits_for_us = false) const;
    // One sentence without a period, once the time is up.
    std::string why_over(int64_t now_ms) const;

private:
    int64_t longest_ms() const { return timeout_ms_ > kLongestMs ? timeout_ms_ : kLongestMs; }

    int64_t timeout_ms_;
    int64_t start_ms_;
    int64_t since_ms_;
    bool progress_ = false;
};

struct McpToolInfo {
    std::string server_name;
    std::string name;
    std::string description;
    std::string input_schema_json;
    std::string output_schema_json{};  // of what scripts get. Empty if the server doesn't say

    bool operator==(const McpToolInfo&) const = default;
};

struct McpResourceInfo {
    std::string server_name;
    std::string uri;
    std::string name;
    std::string description;
    std::string mime_type;
};

struct McpPromptInfo {
    std::string server_name;
    std::string name;
    std::string description;
    std::string arguments_json;
};

struct McpSamplingRequest {
    std::string server_name;
    std::string system_prompt;
    std::string user_prompt_preview;
    std::string messages_json;
    int max_tokens = 1024;
    bool during_call = false;         // the user waits for a call, and can end it with Esc
    std::function<bool()> cancelled;  // true once nobody waits for the answer any more. May be empty
};

struct McpSamplingResponse {
    std::string text;
    std::string model;
    std::string stop_reason = "endTurn";
};

struct McpElicitationRequest {
    std::string server_name;
    std::string message;
    std::string requested_schema_json;
    std::function<bool()> cancelled = nullptr;  // as in McpSamplingRequest
};

struct McpElicitationResponse {
    std::string action = "decline";  // "accept", "decline", "cancel"
    std::string content_json = "{}";
};

// Reads the servers of one mcp.json. With expand_env, ${VAR} in its values becomes the variable's value.
std::map<std::string, McpServerConfig> parse_mcp_servers(const std::string& json, bool expand_env);

// What is wrong in one mcp.json that can be used all the same. The error says why it can't be used at all.
Result<std::vector<std::string>> check_mcp_json(const std::string& path, const std::string& json);

// The environment variables that an entry refers to, before they are expanded.
std::set<std::string> mcp_server_variables(const McpServerConfig& unexpanded);

// Loads & merges mcp.json across /zip/ -> user -> project -> optional explicit path.
// /zip/, user and explicit entries of one name are merged. A project entry replaces the user's entry
// as a whole. Without url and command it only switches the user's server ("disabled", "expose"), and
// so does an explicit entry for a project's server.
// When strict_explicit is true, skips /zip/, user, and project layers and loads only explicit_mcp_json.
// What is wrong in the files, and where, goes to `mistakes`. Only the explicit file has to be readable.
Result<std::map<std::string, McpServerConfig>> load_mcp_configs(
    const OverlayFS& overlay,
    const std::string& explicit_mcp_json = "",
    bool strict_explicit = false,
    std::vector<std::string>* mistakes = nullptr);

// Serializes MCP tool schemas into { "servers": { "<name>": [ { name, description, inputSchema } ] } }.
// Deliberately strips server URLs, headers, env vars, and OAuth tokens.
std::string serialize_mcp_schemas_json(
    const std::map<std::string, std::vector<McpToolInfo>>& tools_by_server);

// Parses an embedded mcp-schemas.json cache into server -> McpToolInfo entries.
Result<std::map<std::string, std::vector<McpToolInfo>>> parse_mcp_schemas_json(
    std::string_view json_str);

class McpClient {
public:
    using SamplingHandler =
        std::function<Result<McpSamplingResponse>(const McpSamplingRequest&)>;
    using ElicitationHandler =
        std::function<McpElicitationResponse(const McpElicitationRequest&)>;

    McpClient(McpServerConfig cfg,
              const HttpClient* http,
              OAuthManager* oauth);
    ~McpClient();

    McpClient(const McpClient&) = delete;
    McpClient& operator=(const McpClient&) = delete;

    // Also while the server is connected.
    void set_sampling_handler(SamplingHandler h) {
        std::lock_guard<std::mutex> lk(calls_mu_);
        sampling_cb_ = std::move(h);
    }
    void set_elicitation_handler(ElicitationHandler h) {
        std::lock_guard<std::mutex> lk(calls_mu_);
        elicitation_cb_ = std::move(h);
    }

    Status connect(bool allow_interactive_oauth = true, int init_timeout_ms = 20000);
    void disconnect();
    bool is_connected() const { return connected_.load(); }
    const McpServerConfig& config() const { return cfg_; }
    const std::string& server_info() const { return server_info_; }
    // What the server says about how to use it: one line with the first 300 characters.
    const std::string& instructions() const { return instructions_; }
    // The last 4 KB that a stdio server has printed, apart from its messages to us.
    std::string printed() const;

    // Reads the server's tools, all pages of them. A server that has none may refuse that.
    Result<std::vector<McpToolInfo>> list_tools(int timeout_ms = 30000);
    // Whether the server has said that its tools have changed, after list_tools() began to read them. The handler runs
    // whenever it says so, on a thread that reads its messages.
    bool tools_are_outdated() const { return tools_outdated_.load(); }
    void set_tools_changed_handler(std::function<void()> h) { tools_changed_cb_ = std::move(h); }
    // Why a stdio server has ended by itself. Empty if it hasn't. The handler runs once that is known, on such a thread, too.
    std::string end_reason() const;
    void set_ended_handler(std::function<void()> h) { ended_cb_ = std::move(h); }

    // Core MCP operations. Those with `should_cancel` return soon after it does, and tell the server. In `folder`, images
    // and other files of a result are saved.
    Result<McpContent> call_tool(const std::string& tool_name,
                                 const std::string& args_json,
                                 const std::function<bool()>& should_cancel = nullptr,
                                 const std::string& folder = "");

    Result<std::vector<McpResourceInfo>> list_resources(const std::function<bool()>& should_cancel = nullptr);
    Result<McpContent> read_resource(const std::string& uri,
                                     const std::function<bool()>& should_cancel = nullptr,
                                     const std::string& folder = "");

    Result<std::vector<McpPromptInfo>> list_prompts();
    Result<std::string> get_prompt(const std::string& prompt_name,
                                   const std::string& args_json = "{}");

    // Low-level JSON-RPC call (returns serialized `result` JSON string).
    Result<std::string> rpc_request(const std::string& method,
                                    const std::string& params_json,
                                    int timeout_ms = 30000,
                                    const std::function<bool()>& should_cancel = nullptr);
    Status rpc_notify(const std::string& method, const std::string& params_json);

private:
    // A request of ours that waits for its answer.
    struct Call {
        Call(int64_t id_, const std::string& method_, int timeout_ms_);

        const int64_t id;
        const std::string method;
        const int timeout_ms;
        McpCallLimit limit;
        bool started = false;  // stdio: no longer in the queue
        bool sent = false;     // the server may have read all of it
        bool done = false;
        bool is_error = false;
        int error_code = -1;
        std::string payload;
    };
    using CallPtr = std::shared_ptr<Call>;

    // A request of the server's that we work on.
    struct Question {
        std::string id;        // as JSON
        int64_t for_call = 0;  // the call that it came for. Only the answer to a call over HTTP tells. 0 if nobody knows
        std::set<int64_t> calls;  // one of these it is for: that one, or those that were open when it came
        std::atomic<bool> over{false};       // nobody waits for the answer any more
        std::atomic<bool> withdrawn{false};  // because the server said so. Then it gets none
    };
    using QuestionPtr = std::shared_ptr<Question>;

    struct Outgoing {
        std::string line;
        CallPtr call;  // whose request it is, if it is one
    };

    // stdio transport helpers
    Status connect_stdio();
    void stdio_reader_loop();
    void stdio_writer_loop();
    void read_errors(PipeReader pipe);
    Result<std::string> stdio_request(const CallPtr& call,
                                      const std::string& json,
                                      const std::function<bool()>& should_cancel);
    // Puts a message into the queue of the writer. Needs calls_mu_. Returns false if the server reads no more.
    bool stdio_queue(const std::string& json, const CallPtr& call = nullptr);
    void remember_printed(std::string_view text);
    // Whether the server has ended, and how. If so, what it has left running ends too.
    bool has_ended(int* exit_code);
    // Why the server doesn't answer any more. Waits a moment for its end, and for its last words.
    // The code says whether it was us.
    Error why_it_ended();

    // Posts a message over HTTP and, if it is a request, waits for its answer. `last_words` still go out for a moment
    // when we disconnect.
    Result<std::string> http_post_jsonrpc(const std::string& json_body,
                                          const CallPtr& call = nullptr,
                                          const std::function<bool()>& should_cancel = nullptr,
                                          bool last_words = false);
    // What all requests over HTTP have in common.
    HttpRequest http_request(const char* method, const std::string& token, bool* in_session = nullptr);
    // The login for the next request. It comes from the store each time, so that everyone uses a new one at once.
    // `refused` is the token that the server doesn't take any more.
    OAuthAccess login_for_request(const std::string& refused, const std::function<bool()>& should_cancel);
    // Holds a stream open on which a server over HTTP can say something outside of a call.
    void listen();
    static Result<std::string> answer_of(Call& call);
    // Ends a call without an answer, tells the server, and says why. Needs calls_mu_.
    Result<std::string> give_up(const CallPtr& call, bool by_user);
    void tell_server_to_stop(const Call& call, const char* reason);  // needs calls_mu_, too

    // Reads a message from the server: an answer, a request or a notification. Returns false if it isn't one.
    // `for_call` as in Question.
    bool handle_incoming_message(const std::string& json_msg, int64_t for_call = 0);
    // The same for one that is too long to read. Whoever waits for it hears that.
    void refuse_long_message(const std::string& id_json, bool is_request);
    void tools_have_changed();
    void handle_server_request(const std::string& id_json,
                               const std::string& method,
                               const std::string& params_json,
                               int64_t for_call);
    std::string answer_sampling(const QuestionPtr& question, const std::string& params_json);
    std::string answer_elicitation(const QuestionPtr& question, const std::string& params_json);
    // From now on, the server doesn't wait for us any more, and its time runs again. Needs calls_mu_.
    void end_question(Question& question);
    void close_question(const QuestionPtr& question);
    void end_questions_of(int64_t call);  // after the end of the call. Needs calls_mu_
    bool waits_for_us(int64_t call) const;  // whether we work on a question that may belong to this call. Needs calls_mu_
    void reply_to_server(const std::string& reply_json);

    McpServerConfig cfg_;
    const HttpClient* http_ = nullptr;
    OAuthManager* oauth_ = nullptr;
    SamplingHandler sampling_cb_;
    ElicitationHandler elicitation_cb_;
    std::function<void()> tools_changed_cb_;
    std::function<void()> ended_cb_;

    std::atomic<bool> connected_{false};
    std::atomic<bool> stopped_{false};  // by disconnect(), and for good
    std::atomic<bool> allow_interactive_oauth_{true};
    std::atomic<int64_t> next_id_{1};
    std::string server_info_, instructions_;
    bool says_it_has_tools_ = false;
    bool says_when_they_change_ = false;
    std::atomic<bool> tools_outdated_{false};

    mutable std::mutex calls_mu_;       // for everything about calls, questions and what the writer has to send
    std::condition_variable calls_cv_;  // something about them has changed
    std::map<int64_t, CallPtr> calls_;
    std::vector<QuestionPtr> questions_;
    BackgroundWork answering_;  // questions
    BackgroundWork posting_;    // short messages over HTTP

    // stdio state
    std::mutex disconnect_mu_;
    std::mutex child_mu_;  // for how the program has ended, which it tells only once
    std::optional<int> exit_code_;
    mutable std::mutex end_mu_;
    std::string end_reason_;  // once the server has ended by itself
    StartedProgram child_;
    int child_stdin_ = -1;
    int child_stdout_ = -1;
    std::deque<Outgoing> outgoing_;  // one thread writes, so that a server that doesn't read holds up nobody else
    std::condition_variable outgoing_cv_;
    bool writing_ = false;
    bool write_failed_ = false;
    std::thread reader_thread_;
    std::thread writer_thread_;
    std::thread errors_thread_;
    std::atomic<bool> read_errors_{false};
    mutable std::mutex printed_mu_;
    std::string printed_;

    // Streamable HTTP state
    std::mutex http_mu_;
    std::string session_id_;
    std::string protocol_;  // the version that the server and we have agreed on
    std::thread listener_thread_;
    std::atomic<int64_t> last_words_until_ms_{0};
};

// Default interactive CLI elicitation handler.
McpElicitationResponse default_cli_elicitation_prompt(const McpElicitationRequest& req);

class McpManager {
public:
    McpManager(const HttpClient* http, Store* store, PermissionEngine* permissions);
    ~McpManager();

    McpManager(const McpManager&) = delete;
    McpManager& operator=(const McpManager&) = delete;

    OAuthManager& oauth() { return oauth_; }

    void set_sampling_handler(McpClient::SamplingHandler h);
    void set_elicitation_handler(McpClient::ElicitationHandler h);
    // Runs on another thread when something about a server has changed that nobody here has asked for, such as its tools.
    void set_update_handler(std::function<void(const std::string& name)> h);

    Status load_configs(const OverlayFS& overlay,
                        const std::string& explicit_mcp_json = "",
                        bool strict_explicit = false,
                        std::vector<std::string>* mistakes = nullptr);
    // Loads cached MCP tool schemas from /zip/mcp-schemas.json (or raw JSON) so tool_search
    // works before servers are connected; live connected schemas always override cached ones.
    size_t load_schema_cache_from_overlay(const OverlayFS& overlay);
    Result<size_t> load_schema_cache_json(std::string_view json_str);
    size_t cached_schema_tool_count() const;
    bool is_cached_codemode(const std::string& name) const;
    std::map<std::string, std::vector<McpToolInfo>> live_tools_by_server() const;
    void add_server_config(McpServerConfig cfg);
    const std::map<std::string, McpServerConfig>& configs() const { return configs_; }

    // Connects a single server. allow_interactive_oauth defaults true for explicit single connects.
    Status connect_server(const std::string& name,
                          bool allow_interactive_oauth = true,
                          int init_timeout_ms = 20000);

    // Connects all enabled servers in parallel. Never triggers interactive browser OAuth unless requested.
    std::vector<std::string> connect_all(std::vector<std::string>* errors_out = nullptr,
                                         bool allow_interactive_oauth = false,
                                         int init_timeout_ms = 12000,
                                         bool skip_cached_codemode = false);

    // Non-blocking background parallel connect for instant TUI startup.
    void connect_all_async(std::function<void(const std::string& name)> on_update = nullptr,
                           bool allow_interactive_oauth = false,
                           int init_timeout_ms = 12000,
                           bool skip_cached_codemode = false);

    // Disconnects a single server and updates its status (e.g. after OAuth logout).
    void disconnect_server(const std::string& name,
                           McpServerState new_state = McpServerState::Disconnected);

    // Disconnects all active clients and joins any background connect threads.
    void shutdown();

    // What a stdio server has printed last, apart from its messages. Empty if that is nothing.
    std::string server_output(const std::string& name) const;
    // The same as an indented text with a heading, to show below the error. Empty if the error says it all.
    std::string server_output_report(const std::string& name) const;

    McpClient* get_client(const std::string& name);
    std::shared_ptr<McpClient> get_client_shared(const std::string& name);

    std::map<std::string, McpServerStatus> status_snapshot() const;
    McpServerStatus server_status(const std::string& name) const;
    // "Waiting for the MCP server docs…", with all that are being connected. Empty if there is none.
    std::string waiting_text() const;

    // What the system prompt says about each server that has tools or instructions.
    struct Summary {
        size_t tools = 0;
        std::string instructions;
    };
    std::map<std::string, Summary> summaries() const;

    // Returns LLM ToolSpecs for all connected MCP servers exposed directly ("mcp__<srv>__<tool>").
    std::vector<ToolSpec> direct_tool_specs();
    std::vector<McpToolInfo> all_tools();

    // Executes an MCP tool with PermissionEngine ("mcp:<srv>:<tool>") + SQLite tool_audit. Like the two below, it
    // connects a server that isn't connected or has ended, and returns soon after `should_cancel` does. Images and other
    // files of the result are saved in `folder`. A script (`parent_call_id`) gets the data of a result instead of its text.
    ToolExecutionResult execute_tool(const std::string& server_name,
                                     const std::string& tool_name,
                                     const std::string& args_json,
                                     const std::string& session_id = "",
                                     const std::string& parent_call_id = "",
                                     const HookVerdict* hook_verdict = nullptr,
                                     const std::function<bool()>& should_cancel = nullptr,
                                     const std::string& folder = "");
    // These don't ask PermissionEngine and write no audit.
    Result<McpContent> call_tool(const std::string& server_name,
                                 const std::string& tool_name,
                                 const std::string& args_json,
                                 const std::function<bool()>& should_cancel = nullptr,
                                 const std::string& folder = "");
    Result<std::vector<McpResourceInfo>> list_resources(const std::string& server_name, const std::function<bool()>& should_cancel = nullptr);
    Result<McpContent> read_resource(const std::string& server_name,
                                     const std::string& uri,
                                     const std::function<bool()>& should_cancel = nullptr,
                                     const std::string& folder = "");

    // Splits the name that a tool has for the model and in scripts, "mcp__<server>__<tool>". Both parts can have "__" in
    // them, so this finds the server with the longest name that fits. If there is none, it splits at the first "__".
    bool find_server_of_tool(std::string_view full_name, std::string& server_out, std::string& tool_out) const;
    // The same without knowing the servers.
    static bool parse_qualified_tool_name(std::string_view full_name,
                                          std::string& server_out,
                                          std::string& tool_out);
    static std::string make_qualified_tool_name(std::string_view server, std::string_view tool);

private:
    // One attempt to connect a server. Whoever needs the server meanwhile waits for its result.
    struct ConnectAttempt {
        bool done = false;
        Status result;
    };
    using AttemptPtr = std::shared_ptr<ConnectAttempt>;

    bool split_tool_name(std::string_view full_name, std::string& server_out, std::string& tool_out) const;  // Needs mu_.
    // The attempt under way, or a new one, which the caller has to pass to make_attempt(). Needs mu_.
    AttemptPtr attempt_for(const std::string& name, bool& is_new);
    // `recovering` is true if a call found the server ended or its session forgotten.
    Status make_attempt(const std::string& name,
                        const AttemptPtr& attempt,
                        bool allow_interactive_oauth,
                        int init_timeout_ms,
                        bool recovering);
    Status wait_for_attempt(const AttemptPtr& attempt,
                            int timeout_ms,
                            const std::function<bool()>& should_cancel = nullptr);
    Status start_server(const std::string& name,
                        bool allow_interactive_oauth,
                        int init_timeout_ms,
                        bool recovering);
    // A client that works, as far as we know: not the `broken` one. Connects the server if there is none.
    Result<std::shared_ptr<McpClient>> working_client(const std::string& name,
                                                      const std::shared_ptr<McpClient>& broken,
                                                      const std::function<bool()>& should_cancel,
                                                      bool& is_new);
    // Asks a server. If it has ended or forgotten the session before it got the request, connects again, once,
    // and repeats the request.
    template <typename T>
    Result<T> ask_server(const std::string& name,
                         const std::function<bool()>& should_cancel,
                         const std::function<Result<T>(McpClient&)>& ask);

    // `from` says that its server has other tools now. If it is still in use, they are read in the background.
    void tools_have_changed(const std::string& name, const McpClient* from);
    void server_has_ended(const std::string& name, const McpClient* client);
    void tell_of_update(const std::string& name);  // the update handler
    void renew_tools(const std::string& name);
    // A call may have changed the server's tools. Waits a moment for the new ones, so that they come with its result.
    void wait_for_new_tools(const std::string& name, const std::function<bool()>& should_cancel);

    const HttpClient* http_ = nullptr;
    Store* store_ = nullptr;
    PermissionEngine* permissions_ = nullptr;
    OAuthManager oauth_;

    mutable std::mutex mu_;
    McpClient::SamplingHandler sampling_cb_;
    McpClient::ElicitationHandler elicitation_cb_;
    std::function<void(const std::string&)> update_cb_;

    std::map<std::string, McpServerConfig> configs_;
    std::map<std::string, std::shared_ptr<McpClient>> clients_;
    std::map<std::string, std::shared_ptr<McpClient>> connecting_clients_;
    std::vector<std::weak_ptr<McpClient>> left_clients_;  // replaced, but maybe with calls that still run
    std::map<std::string, AttemptPtr> attempts_;
    std::condition_variable connect_cv_;
    std::map<std::string, std::vector<McpToolInfo>> cached_tools_;
    std::map<std::string, bool> renewing_;  // servers with other tools, and whether we are reading them right now
    std::map<std::string, std::vector<McpToolInfo>> schema_cache_;
    std::map<std::string, McpServerStatus> statuses_;

    std::atomic<bool> shutting_down_{false};
    BackgroundWork connecting_;  // servers, or reading their new tools
};

// Says which servers are still being connected after a second, while it exists. `say` runs on another thread.
class McpWaitNotice {
public:
    McpWaitNotice(const McpManager& servers, std::function<void(const std::string& text)> say);
    ~McpWaitNotice();
    McpWaitNotice(const McpWaitNotice&) = delete;
    McpWaitNotice& operator=(const McpWaitNotice&) = delete;

private:
    std::mutex mu_;
    std::condition_variable cv_;
    bool over_ = false;
    std::thread thread_;
};

}  // namespace proteus
