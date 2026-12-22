#pragma once

#include "core/result.hpp"

#include "overlay/overlay.hpp"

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

    // D04 Apparatus compiler options
    std::string apparatus_name;                             // --apparatus-name <name>
    std::string apparatus_version;                          // --apparatus-version <ver>
    std::string apparatus_description;                      // --apparatus-description <text>
    std::string apparatus_banner;                           // --apparatus-banner <text>
    std::string lock_policy_json;                           // --lock-policy <policy.json> -> /zip/policy.json
    std::string embed_mcp_cache_json;                       // --embed-mcp-cache <mcp-schemas.json> -> /zip/mcp-schemas.json
    std::string lock_overlay;                               // "none", "project", "all"
    std::string default_mode;                               // "", "ask", "auto", "yolo"
    bool default_print = false;                             // --default-print
    std::vector<std::string> disable_tools;                 // --disable-tool <name>
    bool read_only = false;                                 // --read-only
    bool lock_yolo = false;                                 // --lock-yolo
    bool lock_mode = false;                                 // --lock-mode
    bool allow_secrets_unsafe = false;                      // --allow-secrets-unsafe
    std::string manifest_path;                              // --manifest <apparatus-spec.json>
    bool verify_only = false;                               // --verify / --verify-pack
};

struct PackResult {
    std::string output_path;
    size_t ape_prefix_bytes = 0;
    size_t preserved_entries = 0;
    size_t added_entries = 0;
    size_t total_output_bytes = 0;
    bool wrote_apparatus_manifest = false;
    std::string policy_sha256;
    std::vector<std::string> warnings;  // what the packed program can't use of its settings and hooks
};

struct PackInspection {
    std::string path;
    size_t total_bytes = 0;
    size_t total_entries = 0;
    bool has_apparatus = false;
    ApparatusManifest apparatus;
    bool has_policy = false;
    bool has_mcp_schemas = false;
    bool has_ca_bundle = false;
    size_t ca_bundle_bytes = 0;
    std::vector<std::string> skills;
    std::vector<std::string> hooks;
    std::vector<std::string> digest_mismatches;
    bool digests_valid = true;
};

// Scans a JSON payload for obvious literal secrets (api_key, token, secret, password, authorization)
// unless the value is empty or an ${ENV_VAR} placeholder.
Status scan_json_for_secrets(std::string_view entry_name, std::string_view json_str);

// Loads a declarative Apparatus build recipe (--manifest <path>), resolving relative paths
// relative to the manifest's parent directory.
Result<PackOptions> load_pack_manifest_file(const std::string& manifest_path);

// Inspects an APE binary's embedded /zip/ Apparatus manifest, policy lock, skills, hooks,
// /zip/certs/cacert.pem integrity, and SHA-256 entry digests.
Result<PackInspection> inspect_ape_binary(const std::string& path);

// Safely copies the source APE binary prefix, merges existing /zip/ entries with new assets,
// rebuilds the ZIP central directory with APE-relative offsets, and writes a new standalone .com.
Result<PackResult> pack_ape_binary(const PackOptions& opts);

}  // namespace proteus
