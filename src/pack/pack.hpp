#pragma once

#include "core/result.hpp"

#include <string>
#include <utility>
#include <vector>

namespace proteus {

struct PackOptions {
    std::string source_ape_path;                            // Defaults to current executable
    std::string output_path;                                // Required output .com path
    std::vector<std::string> add_skills;                    // Local skill directories (containing SKILL.md)
    std::vector<std::string> add_hooks;                     // Local .js/.ts hook files or hooks.json
    std::string add_mcp_json;                               // Local mcp.json -> /zip/mcp.json
    std::string set_prompt_md;                              // Local system.md -> /zip/prompts/system.md
    std::string set_config_json;                            // Local config.json -> /zip/config.json
    std::vector<std::pair<std::string, std::string>> extra_files;  // (local_path, zip_arc_path)
};

struct PackResult {
    std::string output_path;
    size_t ape_prefix_bytes = 0;
    size_t preserved_entries = 0;
    size_t added_entries = 0;
    size_t total_output_bytes = 0;
};

// Safely copies the source APE binary prefix, merges existing /zip/ entries with new assets,
// rebuilds the ZIP central directory with APE-relative offsets, and writes a new standalone .com.
Result<PackResult> pack_ape_binary(const PackOptions& opts);

}  // namespace proteus
