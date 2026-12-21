#pragma once

#include "core/result.hpp"
#include "overlay/overlay.hpp"
#include "store/store.hpp"
#include "tools/tools.hpp"

#include <map>
#include <mutex>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace proteus {

constexpr const char* kPromotedToolKvPrefix = "__promoted_tool:";
constexpr size_t kPromotedToolMaxSourceBytes = 128 * 1024;  // 128 KiB max module size

enum class ToolPromoteScope {
    Session,  // stored in SQLite session_kv under "__promoted_tool:<name>"
    Project,  // stored in ./.proteus/tools/<name>.ts
    User,     // stored in ~/.proteus/tools/<name>.ts
};

const char* tool_promote_scope_name(ToolPromoteScope scope);
Result<ToolPromoteScope> parse_tool_promote_scope(std::string_view sv);

struct PromotedToolDef {
    std::string name;                // ^[a-z][a-z0-9_]{1,48}$, cannot collide with built-in/plugin tools
    std::string description;
    std::string input_schema_json = R"({"type":"object","properties":{}})";
    std::string source_ts;           // full TS/JS module body (without frontmatter header)
    std::string expose = "codemode"; // "codemode" | "direct"
    std::string file_path;           // empty for Session scope
    Layer layer = Layer::Project;
    int version = 1;
    bool read_only = false;
    std::string source_sha256;       // integrity digest (hex SHA-256 of source_ts)
};

class PromotedToolRegistry {
public:
    // Validates name matches ^[a-z][a-z0-9_]{1,48}$, is not a JS prototype key,
    // does not start with "mcp__", and does not collide with built-in or reserved names.
    static Status validate_tool_name(std::string_view name,
                                     const std::set<std::string>& reserved_names = {});

    // Validates JSON Schema string is a valid JSON object with `"type": "object"`.
    static Status validate_schema_json(std::string_view schema_json);

    // Validates TS/JS source via ts_stripper + rewrite_export_default + QuickJS compile-only eval.
    // Fails with clear line-numbered syntax error messages before anything is persisted.
    static Status validate_source_syntax(std::string_view source_ts);

    // Parses a single `.ts` micro-tool file containing `/* @proteus-tool { ... } */` JSON frontmatter.
    static Result<PromotedToolDef> parse_tool_file(std::string_view content,
                                                   std::string_view file_path,
                                                   Layer layer);

    // Serializes a PromotedToolDef into the single-file `.ts` format with JSON frontmatter.
    static std::string serialize_tool_file(const PromotedToolDef& def);

    // Serializes/parses a Session-scope JSON record stored in SQLite session_kv.
    static std::string serialize_session_record_json(const PromotedToolDef& def);
    static Result<PromotedToolDef> parse_session_record_json(std::string_view json_str,
                                                             std::string_view expected_name);

    // Returns true if Apparatus lock_overlay prevents loading/saving the given scope.
    static bool is_scope_locked(const OverlayFS& overlay, ToolPromoteScope scope);
    // Returns true if Apparatus manifest marks the runtime read_only.
    static bool is_apparatus_read_only(const OverlayFS& overlay);

    // Resolves the canonical target key/path for a tool name and scope (no filesystem writes).
    static Result<std::string> resolve_target(const std::string& name,
                                              ToolPromoteScope scope,
                                              const OverlayFS& overlay,
                                              const std::string& workspace_dir = "");

    // Loads promoted tools from OverlayFS (/zip/ -> User -> Project) plus optional Session KV.
    // Honors OverlayFS::lock_mode() and rejects symlinks in Project/User tools directories.
    Status reload(const OverlayFS& overlay,
                  Store* store,
                  const std::string& session_id,
                  const std::set<std::string>& reserved_names = {},
                  const std::string& workspace_dir = "");

    // Validates name, schema JSON, TS syntax (compile-only via QuickJS), locks, symlinks,
    // and persists tool. Refuses clobbering when overwrite==false; bumps version when overwrite==true.
    Result<PromotedToolDef> save_tool(const PromotedToolDef& def,
                                      ToolPromoteScope scope,
                                      bool overwrite,
                                      const OverlayFS& overlay,
                                      Store* store,
                                      const std::string& session_id,
                                      const std::set<std::string>& reserved_names = {},
                                      const std::string& workspace_dir = "",
                                      std::string* resolved_target_out = nullptr);

    Status remove_tool(const std::string& name,
                       ToolPromoteScope scope,
                       const OverlayFS& overlay,
                       Store* store,
                       const std::string& session_id,
                       const std::string& workspace_dir = "");

    std::vector<PromotedToolDef> list() const;
    std::vector<ToolSpec> tool_specs(bool include_codemode_only) const;
    bool has_tool(const std::string& name) const;
    Result<PromotedToolDef> get(const std::string& name) const;

private:
    mutable std::mutex mu_;
    std::map<std::string, PromotedToolDef> tools_;
    std::set<std::string> last_reserved_names_;
};

}  // namespace proteus
