#pragma once

#include "core/bg_tracker.hpp"
#include "core/result.hpp"
#include "hooks/hooks.hpp"
#include "net/http_client.hpp"
#include "overlay/overlay.hpp"
#include "security/permissions.hpp"
#include "store/store.hpp"
#include "tools/feedback.hpp"
#include "tools/tools.hpp"

#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

struct yyjson_val;

namespace proteus {

struct McpServerOptions {
    std::string workspace_dir;
    std::string server_name = "proteus";
    std::string server_version;
    std::vector<std::string> expose_tools;   // empty => safe default toolset
    std::vector<std::string> disable_tools;  // explicit exclusions
    bool read_only = false;                  // exposes only read, glob, grep, web_fetch (+ read-only code_exec)
    bool enable_code_exec = true;            // expose `code_exec` & `tool_search`
    bool enable_shell = false;               // off by default unless opted in via --allow-shell
    bool enable_resources = true;            // expose overlay skills, AGENTS.md, redacted config as MCP resources
    bool enable_feedback = true;             // ReadLedger + SyntaxChecker + spill logs
    bool enable_sandbox = false;             // --sandbox (pledge/unveil)
    bool insecure_skip_verify = false;       // --insecure (skip TLS cert verification in web_fetch)
    std::string shell;                       // passed to ToolRuntime
    std::string db_path;                     // optional audit SQLite DB (empty => in-memory/no DB)
    ApprovalMode approval_mode = ApprovalMode::Auto;
};

class McpServer {
public:
    McpServer(McpServerOptions opts,
              const OverlayFS* overlay,
              const HttpClient* http,
              PermissionEngine* permissions,
              Store* store,
              HookEngine* hooks = nullptr);
    ~McpServer();

    McpServer(const McpServer&) = delete;
    McpServer& operator=(const McpServer&) = delete;

    // Reads newline-delimited JSON-RPC 2.0 from `in_fd` and writes responses to `out_fd`.
    // Safe for unit tests via pipes/socketpairs as well as STDIN_FILENO/STDOUT_FILENO.
    // All diagnostic logs go to stderr ONLY (never pollute stdout JSON-RPC stream!).
    Status serve_stdio(int in_fd, int out_fd, const std::function<bool()>& should_stop = {});

    // Single-message dispatcher (directly unit-testable without pipes).
    std::string handle_message_json(std::string_view json_line);

    // What to tell whoever starts the server, or "".
    std::string start_notice() const;

    const std::string& session_id() const { return session_id_; }
    const McpServerOptions& options() const { return opts_; }

private:
    std::string handle_initialize(std::string_view id_json, yyjson_val* params);
    std::string handle_tools_list(std::string_view id_json);
    std::string handle_tools_call(std::string_view id_json, yyjson_val* params);
    std::string handle_resources_list(std::string_view id_json);
    std::string handle_resources_read(std::string_view id_json, yyjson_val* params);
    std::string handle_ping(std::string_view id_json);

    // The tools to offer. `also_useless`: also those of which every call would be refused.
    std::vector<ToolSpec> exposed_tool_specs(bool also_useless = false) const;
    bool is_tool_exposed(std::string_view name) const;
    bool can_work(const std::string& name) const;
    // Whether the rules let `read` show a file that a resource consists of. Only files of the project have rules.
    bool may_show(Layer layer, const std::string& path) const;
    // One call of the client. If it is a script, its calls belong to it.
    struct ClientCall {
        std::mutex mu;
        std::string ended;  // which hook has ended it with "continue": false, and why, or "". Then no other call starts
        std::string why_ended();
    };
    ToolExecutionResult dispatch_tool(const std::string& name,
                                      const std::string& args_json,
                                      const std::string& parent_call_id,
                                      ClientCall& request,
                                      const std::function<bool()>& script_is_over = nullptr);

    McpServerOptions opts_;
    const OverlayFS* overlay_ = nullptr;
    const HttpClient* http_ = nullptr;
    PermissionEngine* permissions_ = nullptr;
    Store* store_ = nullptr;
    HookEngine* hooks_ = nullptr;
    BackgroundTracker bg_tracker_;
    ShellTaskManager shell_tasks_;
    ReadLedger read_ledger_;
    SyntaxChecker syntax_checker_;
    std::string session_id_;
    std::shared_ptr<void> session_lock_;
    bool session_saved_ = false;
    std::string session_tag_;
    std::string spill_dir_;
    std::mutex out_mu_;
    bool initialized_ = false;
};

// Adds baseline non-interactive serve-mcp deny rules for sensitive credentials
// (.env, .ssh, .aws, private keys) so even --yolo blocks them.
void apply_mcp_server_baseline_rules(PermissionEngine& perms,
                                     const std::string& workspace_dir,
                                     ApprovalMode approval_mode);

}  // namespace proteus
