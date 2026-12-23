#pragma once

#include "core/result.hpp"
#include "js/promoted_tools.hpp"
#include "js/tool_search.hpp"
#include "mcp/mcp_client.hpp"
#include "security/file_rules.hpp"
#include "store/store.hpp"
#include "tools/tools.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace proteus {

struct CodeModeOptions {
    size_t memory_limit_bytes = 64 * 1024 * 1024;  // 64 MiB, for a moment more
    size_t stack_limit_bytes = 1 * 1024 * 1024;    // 1 MiB stack cap
    int timeout_ms = 30000;                        // 30s wall-clock cap
    size_t max_output_bytes = 49152;               // 48 KiB output cap
    std::function<bool()> should_cancel;           // optional cooperative cancel callback
    // Which hook has ended the turn, as an error, or "". Then nothing new starts, calls that already run come to their end,
    // and the script fails with that error.
    std::function<std::string()> why_turn_ended;
    bool count_server_time = false;                // timeout_ms also covers the time that the script only waits for MCP servers
    std::string script_name = "<code_exec>";       // in the errors of the script
    // Why the script can't search the workspace with `glob` or `grep`, or "". Its SQL shows the same files.
    std::function<std::string(const std::string& tool)> why_no_files;
    std::function<FileRules(const std::string& tool)> file_rules;  // and what the rules say about single files there
    std::string ctx_json;                          // optional JSON injected as globalThis.ctx metadata
    bool capture_return_json = false;              // populate return_json with JSON-serialized return value
    bool export_default_fn = false;                // rewrite `export default` and invoke with `ctx`
    int nested_depth = 0;                          // current promoted-tool nesting depth
    int max_nested_depth = 3;                      // hard recursion cap for promoted tools
};

// Host dispatcher callback invoked whenever a Code Mode script calls tools.* or mcp.*.
// Must enforce permissions, hooks, and audit logging with parent_call_id! The call should end soon after `script_is_over`
// returns true: the user has cancelled the script, or its time is up.
using CodeModeToolDispatcher =
    std::function<ToolExecutionResult(const std::string& tool_name,
                                      const std::string& args_json,
                                      const std::string& parent_call_id,
                                      const std::function<bool()>& script_is_over)>;

// Host callback invoked by session.promoteTool(spec).
// Must enforce PermissionEngine("tool:promote"), HookEngine, and tool_audit!
using CodeModePromoteCallback =
    std::function<Result<PromotedToolDef>(const std::string& spec_json,
                                          const std::string& session_id,
                                          const std::string& parent_call_id)>;

// Host callback invoked by session.deletePromotedTool(name, scope).
// Must enforce PermissionEngine("tool:promote"), HookEngine, and tool_audit!
using CodeModeDeletePromotedCallback =
    std::function<Status(const std::string& name,
                         const std::string& scope,
                         const std::string& session_id,
                         const std::string& parent_call_id)>;

struct CodeModeExecutionResult {
    std::string output;
    bool is_error = false;
    int nested_tool_calls = 0;
    std::string return_json;
    bool cancelled = false;
    bool timed_out = false;
};

struct VerifyIssue {
    std::string file;
    int line = 0;
    std::string severity = "error";
    std::string message;
};

struct VerifyVerdict {
    bool ran = false;
    bool passed = true;
    bool script_error = false;
    bool non_retryable = false;
    bool cancelled = false;
    size_t truncated_issues = 0;
    std::string source_path;
    std::string summary;
    std::vector<VerifyIssue> issues;
    int64_t duration_ms = 0;
};

// Parses a verify.ts/verify.js execution result (full verdict object or shorthand return).
VerifyVerdict parse_verify_verdict(const CodeModeExecutionResult& exec_res,
                                   const std::string& source_path,
                                   int64_t duration_ms,
                                   bool fail_closed);

// Returns ToolSpecs for `tool_search` and `code_exec`.
std::vector<ToolSpec> code_mode_tool_specs();

// The names of all tools that Proteus has itself, also of those that not every session has.
std::set<std::string> own_tool_names();

// Why a plugin can't have a tool of this name, or "" if it can. Permission rules, hooks and the log would take the tool for
// something of Proteus's own, such as "promoted:x" for a saved tool, which needs no question. Upper case or spaces around the
// name make no difference.
std::string why_name_is_taken(std::string_view tool);

class CodeModeEngine {
public:
    CodeModeEngine(Store* store,
                   McpManager* mcp,
                   CodeModeToolDispatcher dispatcher,
                   std::string workspace_dir = "");

    // Attaches promoted micro-tool registry and governed promote/delete callbacks.
    void set_promoted_tools(PromotedToolRegistry* registry,
                            CodeModePromoteCallback promote_cb = nullptr,
                            CodeModeDeletePromotedCallback delete_cb = nullptr);

    // Executes a JS or TS script inside a fresh, ephemeral QuickJS-NG sandbox with zero OS/FS globals.
    CodeModeExecutionResult execute(const std::string& script_src,
                                    const std::string& session_id,
                                    const std::string& parent_call_id,
                                    const CodeModeOptions& opts = {});

    // Executes a promoted micro-tool's `export default` function with `(args, { tools, mcp, session })`.
    CodeModeExecutionResult execute_promoted(const PromotedToolDef& def,
                                             const std::string& args_json,
                                             const std::string& session_id,
                                             const std::string& parent_call_id,
                                             const CodeModeOptions& opts = {});

private:
    CodeModeExecutionResult execute_internal(const std::string& script_src,
                                             const std::string& session_id,
                                             const std::string& parent_call_id,
                                             const CodeModeOptions& opts,
                                             const std::string* promoted_args_json);

    Store* store_ = nullptr;
    McpManager* mcp_ = nullptr;
    CodeModeToolDispatcher dispatcher_;
    std::string workspace_dir_;
    PromotedToolRegistry* promoted_tools_ = nullptr;
    CodeModePromoteCallback promote_cb_;
    CodeModeDeletePromotedCallback delete_cb_;
};

}  // namespace proteus
