#pragma once

#include "mcp/mcp_client.hpp"
#include "tools/tools.hpp"

#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace proteus {

// TypeScript declarations of the tools that fit the words of `query`, the best ones first, or of all tools if it is
// empty. Tools that fit only some of the words are listed if hardly any fits all of them. The last line says how many
// more there are.
//
// `server_filter` is the name of an MCP server, for only its tools. `verbose` shows descriptions in full. `seen_tools`
// remembers what has been declared: that is only named the next time, and makes room for others.
std::string search_tools_ts_declarations(const std::vector<ToolSpec>& builtin_and_plugin_tools,
                                         const std::vector<McpToolInfo>& mcp_tools,
                                         std::string_view query,
                                         std::string_view server_filter = "",
                                         int max_results = 15,
                                         bool verbose = false,
                                         std::set<std::string>* seen_tools = nullptr);

}  // namespace proteus
