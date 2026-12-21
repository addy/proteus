#pragma once

#include "core/result.hpp"
#include "mcp/mcp_client.hpp"
#include "store/store.hpp"
#include "tools/tools.hpp"

#include <cstddef>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace proteus {

struct CodeModeOptions {
    size_t memory_limit_bytes = 64 * 1024 * 1024;  // 64 MiB hard cap
    size_t stack_limit_bytes = 1 * 1024 * 1024;    // 1 MiB stack cap
    int timeout_ms = 30000;                        // 30s wall-clock cap
    size_t max_output_bytes = 49152;               // 48 KiB output cap
};

// Host dispatcher callback invoked whenever a Code Mode script calls tools.* or mcp.*.
// Must enforce permissions, hooks, and audit logging with parent_call_id!
using CodeModeToolDispatcher =
    std::function<ToolExecutionResult(const std::string& tool_name,
                                      const std::string& args_json,
                                      const std::string& parent_call_id)>;

struct CodeModeExecutionResult {
    std::string output;
    bool is_error = false;
    int nested_tool_calls = 0;
};

// Generates compact TypeScript declarations matching `query` across all available tools.
std::string search_tools_ts_declarations(const std::vector<ToolSpec>& builtin_and_plugin_tools,
                                         const std::vector<McpToolInfo>& mcp_tools,
                                         std::string_view query,
                                         std::string_view server_filter = "",
                                         int max_results = 25);

// Returns ToolSpecs for `tool_search` and `code_exec`.
std::vector<ToolSpec> code_mode_tool_specs();

class CodeModeEngine {
public:
    CodeModeEngine(Store* store,
                   McpManager* mcp,
                   CodeModeToolDispatcher dispatcher,
                   std::string workspace_dir = "");

    // Executes a JS or TS script inside a fresh, ephemeral QuickJS-NG sandbox with zero OS/FS globals.
    CodeModeExecutionResult execute(const std::string& script_src,
                                    const std::string& session_id,
                                    const std::string& parent_call_id,
                                    const CodeModeOptions& opts = {});

private:
    Store* store_ = nullptr;
    McpManager* mcp_ = nullptr;
    CodeModeToolDispatcher dispatcher_;
    std::string workspace_dir_;
};

}  // namespace proteus
