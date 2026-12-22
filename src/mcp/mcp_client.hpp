#pragma once

#include "core/program.hpp"
#include "core/result.hpp"
#include "mcp/oauth.hpp"
#include "net/http_client.hpp"
#include "overlay/overlay.hpp"
#include "security/permissions.hpp"
#include "store/store.hpp"
#include "tools/tools.hpp"

#include <atomic>
#include <condition_variable>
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
    std::string expose = "codemode";  // "direct", "codemode", "both"
    OAuthConfig oauth;
    bool from_project = false;  // defined by the project's mcp.json, not by the user
    std::string held_back;      // for the user: why the project's server of this name stays off

    OAuthServer oauth_server() const { return {name, url, from_project, oauth.insecure_skip_verify}; }
};

struct McpToolInfo {
    std::string server_name;
    std::string name;
    std::string description;
    std::string input_schema_json;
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
};

struct McpElicitationResponse {
    std::string action = "decline";  // "accept", "decline", "cancel"
    std::string content_json = "{}";
};

// Reads the servers of one mcp.json. With expand_env, ${VAR} in its values becomes the variable's value.
std::map<std::string, McpServerConfig> parse_mcp_servers(const std::string& json, bool expand_env);

// The environment variables that an entry refers to, before they are expanded.
std::set<std::string> mcp_server_variables(const McpServerConfig& unexpanded);

// Loads & merges mcp.json across /zip/ -> user -> project -> optional explicit path.
// /zip/, user and explicit entries of one name are merged. A project entry replaces the user's entry
// as a whole. Without url and command it only switches the user's server ("disabled", "expose"), and
// so does an explicit entry for a project's server.
// When strict_explicit is true, skips /zip/, user, and project layers and loads only explicit_mcp_json.
Result<std::map<std::string, McpServerConfig>> load_mcp_configs(
    const OverlayFS& overlay,
    const std::string& explicit_mcp_json = "",
    bool strict_explicit = false);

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

    void set_sampling_handler(SamplingHandler h) { sampling_cb_ = std::move(h); }
    void set_elicitation_handler(ElicitationHandler h) { elicitation_cb_ = std::move(h); }

    Status connect(bool allow_interactive_oauth = true, int init_timeout_ms = 20000);
    void disconnect();
    bool is_connected() const { return connected_.load(); }
    const McpServerConfig& config() const { return cfg_; }
    const std::string& server_info() const { return server_info_; }
    // The last 4 KB that a stdio server has printed, apart from its messages to us.
    std::string printed() const;

    // Core MCP operations
    Result<std::vector<McpToolInfo>> list_tools();
    Result<std::string> call_tool(const std::string& tool_name, const std::string& args_json);

    Result<std::vector<McpResourceInfo>> list_resources();
    Result<std::string> read_resource(const std::string& uri);

    Result<std::vector<McpPromptInfo>> list_prompts();
    Result<std::string> get_prompt(const std::string& prompt_name,
                                   const std::string& args_json = "{}");

    // Low-level JSON-RPC call (returns serialized `result` JSON string).
    Result<std::string> rpc_request(const std::string& method,
                                    const std::string& params_json,
                                    int timeout_ms = 30000);
    Status rpc_notify(const std::string& method, const std::string& params_json);

private:
    struct PendingRpc {
        std::mutex mu;
        std::condition_variable cv;
        bool done = false;
        bool is_error = false;
        int error_code = -1;
        std::string payload;
    };

    // stdio transport helpers
    Status connect_stdio();
    void stdio_reader_loop();
    void read_errors(PipeReader pipe);
    Status stdio_send_line(const std::string& json_line);
    void remember_printed(std::string_view text);
    // Whether the server has ended, and how. If so, what it has left running ends too.
    bool has_ended(int* exit_code);
    // Why the server doesn't answer any more. Waits a moment for its end, and for its last words.
    // The code says whether it was us.
    Error why_it_ended();

    // Streamable HTTP transport helpers
    Result<std::string> http_post_jsonrpc(const std::string& json_body,
                                          bool expect_response,
                                          int timeout_ms,
                                          bool send_once = false);
    Status send_server_reply(const std::string& reply_json);

    // Incoming JSON-RPC dispatch (responses + server-initiated sampling/elicitation/ping)
    // Returns false if this isn't a message.
    bool handle_incoming_message(const std::string& json_msg,
                                 std::string* inline_response_out = nullptr,
                                 bool* inline_is_error_out = nullptr,
                                 int64_t expected_id = -1);
    void handle_server_request(const std::string& id_json,
                               const std::string& method,
                               const std::string& params_json);

    McpServerConfig cfg_;
    const HttpClient* http_ = nullptr;
    OAuthManager* oauth_ = nullptr;
    SamplingHandler sampling_cb_;
    ElicitationHandler elicitation_cb_;

    std::atomic<bool> connected_{false};
    std::atomic<bool> stopped_{false};  // by disconnect(), and for good
    std::atomic<bool> allow_interactive_oauth_{true};
    std::atomic<int64_t> next_id_{1};
    std::string server_info_;

    // stdio state
    std::mutex disconnect_mu_;
    std::mutex child_mu_;  // for how the program has ended, which it tells only once
    std::optional<int> exit_code_;
    std::mutex end_mu_;
    std::string end_reason_;  // once the server has ended by itself
    StartedProgram child_;
    int child_stdin_ = -1;
    int child_stdout_ = -1;
    std::mutex write_mu_;
    std::thread reader_thread_;
    std::thread errors_thread_;
    std::atomic<bool> read_errors_{false};
    mutable std::mutex printed_mu_;
    std::string printed_;
    std::mutex pending_mu_;
    std::map<int64_t, std::shared_ptr<PendingRpc>> pending_;

    // Streamable HTTP state
    std::mutex http_mu_;
    std::string session_id_;
    std::string bearer_token_;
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

    Status load_configs(const OverlayFS& overlay,
                        const std::string& explicit_mcp_json = "",
                        bool strict_explicit = false);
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

    // Returns LLM ToolSpecs for all connected MCP servers exposed directly ("mcp__<srv>__<tool>").
    std::vector<ToolSpec> direct_tool_specs();
    std::vector<McpToolInfo> all_tools();

    // Executes an MCP tool with PermissionEngine ("mcp:<srv>:<tool>") + SQLite tool_audit. Like the two below, it
    // connects a server that isn't connected or has ended.
    ToolExecutionResult execute_tool(const std::string& server_name,
                                     const std::string& tool_name,
                                     const std::string& args_json,
                                     const std::string& session_id = "",
                                     const std::string& parent_call_id = "",
                                     const std::string* hook_question = nullptr);
    // These don't ask PermissionEngine and write no audit.
    Result<std::string> call_tool(const std::string& server_name,
                                  const std::string& tool_name,
                                  const std::string& args_json);
    Result<std::string> read_resource(const std::string& server_name, const std::string& uri);

    // Parses "mcp__<server>__<tool>" naming convention used for direct LLM tool dispatch.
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

    // The attempt under way, or a new one, which the caller has to pass to make_attempt(). Needs mu_.
    AttemptPtr attempt_for(const std::string& name, bool& is_new);
    // `recovering` is true if a call found the server ended or its session forgotten.
    Status make_attempt(const std::string& name,
                        const AttemptPtr& attempt,
                        bool allow_interactive_oauth,
                        int init_timeout_ms,
                        bool recovering);
    Status wait_for_attempt(const AttemptPtr& attempt, int timeout_ms);
    Status start_server(const std::string& name,
                        bool allow_interactive_oauth,
                        int init_timeout_ms,
                        bool recovering);
    // A client that works, as far as we know: not the `broken` one. Connects the server if there is none.
    Result<std::shared_ptr<McpClient>> working_client(const std::string& name,
                                                      const std::shared_ptr<McpClient>& broken,
                                                      bool& is_new);
    // Asks a server. If it has ended or forgotten the session before it got the request, connects again, once,
    // and repeats the request.
    template <typename T>
    Result<T> ask_server(const std::string& name, const std::function<Result<T>(McpClient&)>& ask);
    void join_bg_threads();

    const HttpClient* http_ = nullptr;
    Store* store_ = nullptr;
    PermissionEngine* permissions_ = nullptr;
    OAuthManager oauth_;

    mutable std::mutex mu_;
    McpClient::SamplingHandler sampling_cb_;
    McpClient::ElicitationHandler elicitation_cb_;

    std::map<std::string, McpServerConfig> configs_;
    std::map<std::string, std::shared_ptr<McpClient>> clients_;
    std::map<std::string, std::shared_ptr<McpClient>> connecting_clients_;
    std::vector<std::weak_ptr<McpClient>> left_clients_;  // replaced, but maybe with calls that still run
    std::map<std::string, AttemptPtr> attempts_;
    std::condition_variable connect_cv_;
    std::map<std::string, std::vector<McpToolInfo>> cached_tools_;
    std::map<std::string, std::vector<McpToolInfo>> schema_cache_;
    std::map<std::string, McpServerStatus> statuses_;

    std::atomic<bool> shutting_down_{false};
    std::mutex bg_mu_;
    std::vector<std::thread> bg_threads_;
};

}  // namespace proteus
