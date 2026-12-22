#include "js/promoted_tools.hpp"

#include "core/json_compact.hpp"
#include "core/thread_stack.hpp"
#include "js/ts_stripper.hpp"
#include "llm/provider_auth.hpp"
#include "quickjs.h"

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#endif

namespace proteus {

namespace ptools {

bool is_win_platform() {
#ifdef __COSMOPOLITAN__
    return IsWindows();
#elif defined(_WIN32)
    return true;
#else
    return false;
#endif
}

std::string norm_clean_path(std::string_view p) {
    std::string s = normalize_slashes(std::string(p));
    while (s.size() > 1 && s.back() == '/') {
        if (s.size() == 3 && s[1] == ':' && s[2] == '/') break;
        s.pop_back();
    }
    return s;
}

bool is_within_dir(const std::string& child, const std::string& parent) {
    std::string c = norm_clean_path(child);
    std::string p = norm_clean_path(parent);
    if (is_win_platform()) {
        c = to_lower(c);
        p = to_lower(p);
    }
    if (p.empty()) return false;
    if (p == "/") return !c.empty() && c[0] == '/';
    if (c == p) return true;
    if (c.size() > p.size() && c.compare(0, p.size(), p) == 0 && c[p.size()] == '/') {
        return true;
    }
    return false;
}

bool is_symlink_path(const std::string& path) {
    struct stat st {};
    if (lstat(path.c_str(), &st) != 0) return false;
    return S_ISLNK(st.st_mode);
}

bool path_exists_lstat(const std::string& path, struct stat* out = nullptr) {
    struct stat st {};
    if (lstat(path.c_str(), &st) != 0) return false;
    if (out) *out = st;
    return true;
}

std::string realpath_str(const std::string& path) {
    char buf[4096];
    if (realpath(path.c_str(), buf) != nullptr) {
        return norm_clean_path(buf);
    }
    return "";
}

bool has_symlink_component_between(const std::string& root, const std::string& full) {
    std::string r = norm_clean_path(root);
    std::string f = norm_clean_path(full);
    if (is_symlink_path(r)) return true;
    if (!is_within_dir(f, r)) return true;
    if (f.size() <= r.size()) return false;

    size_t pos = r.size();
    if (pos < f.size() && f[pos] == '/') ++pos;
    while (pos < f.size()) {
        size_t next = f.find('/', pos);
        std::string cur = (next == std::string::npos) ? f : f.substr(0, next);
        if (is_symlink_path(cur)) return true;
        if (next == std::string::npos) break;
        pos = next + 1;
    }
    return false;
}

bool is_proto_key(std::string_view name) {
    return name == "__proto__" || name == "constructor" || name == "prototype" ||
           name == "toString" || name == "valueOf" || name == "hasOwnProperty" ||
           name == "tostring" || name == "valueof" || name == "hasownproperty";
}

bool is_builtin_reserved(std::string_view name) {
    // Hardcoded core/meta tool names (kept explicit to avoid circular header dependency on code_mode.hpp).
    static constexpr const char* kMetaNames[] = {
        "tool_search",
        "code_exec",
        "update_steps",
        "subagent",
        "mcp_read_resource",
    };
    for (const char* m : kMetaNames) {
        if (name == m) return true;
    }
    if (name.starts_with("mcp__")) return true;

    for (const auto& spec : builtin_tool_specs()) {
        if (spec.name == name) return true;
    }
    return false;
}

std::string strip_utf8_bom(std::string_view sv) {
    if (sv.size() >= 3 &&
        static_cast<unsigned char>(sv[0]) == 0xEF &&
        static_cast<unsigned char>(sv[1]) == 0xBB &&
        static_cast<unsigned char>(sv[2]) == 0xBF) {
        sv.remove_prefix(3);
    }
    return std::string(sv);
}

std::string escape_comment_close(std::string json) {
    size_t pos = 0;
    while ((pos = json.find("*/", pos)) != std::string::npos) {
        json.replace(pos, 2, "*\\/");
        pos += 3;
    }
    return json;
}

std::string serialize_pretty_mut(yyjson_mut_doc* doc) {
    size_t len = 0;
    char* raw = yyjson_mut_write(doc, YYJSON_WRITE_PRETTY, &len);
    if (!raw) return "{}";
    std::string out(raw, len);
    std::free(raw);
    return out;
}

std::string val_to_json_str(yyjson_val* val) {
    if (!val) return R"({"type":"object","properties":{}})";
    size_t len = 0;
    char* raw = yyjson_val_write(val, 0, &len);
    if (!raw) return R"({"type":"object","properties":{}})";
    std::string out(raw, len);
    std::free(raw);
    return out;
}

std::string file_stem_ts(std::string_view path) {
    std::string s = norm_clean_path(path);
    size_t slash = s.find_last_of('/');
    std::string base = (slash == std::string::npos) ? s : s.substr(slash + 1);
    if (base.size() > 3 && base.ends_with(".ts")) {
        base.resize(base.size() - 3);
    }
    return base;
}

std::string effective_layer_root(ToolPromoteScope scope,
                                 const OverlayFS& overlay,
                                 const std::string& workspace_dir) {
    if (scope == ToolPromoteScope::User) {
        return norm_clean_path(overlay.user_root());
    }
    if (scope == ToolPromoteScope::Project) {
        std::string proj = norm_clean_path(overlay.project_root());
        if (!proj.empty()) return proj;
        if (overlay.lock_mode() == OverlayLock::None && !workspace_dir.empty()) {
            return norm_clean_path(join_path(workspace_dir, ".proteus"));
        }
    }
    return "";
}

bool scope_withheld(ToolPromoteScope scope, const OverlayFS& overlay) {
    return scope == ToolPromoteScope::Project &&
           overlay.project_source() == ProjectSource::Withheld;
}

constexpr const char* kScopeWithheld =
    "This project's .proteus folder isn't trusted, so its tools can't be used or changed. "
    "Run 'proteus trust' to allow it, or use scope 'user' or 'session'.";

Status ensure_dir_no_symlink(const std::string& layer_root, const std::string& target_dir) {
    std::string r = norm_clean_path(layer_root);
    std::string t = norm_clean_path(target_dir);
    if (r.empty() || t.empty()) {
        return Status::Err("Target layer root is unavailable");
    }
    if (is_symlink_path(r)) {
        return Status::Err("Refusing symlinked layer root: " + r);
    }
    if (has_symlink_component_between(r, t)) {
        return Status::Err("Refusing symlinked tools directory: " + t);
    }
    Status st = ensure_dir_recursive(t);
    if (!st.ok()) return st;

    std::string real_r = realpath_str(r);
    std::string real_t = realpath_str(t);
    if (real_r.empty() || real_t.empty() || !is_within_dir(real_t, real_r)) {
        return Status::Err("Tools directory escapes layer root: " + t);
    }
    return Status::Ok();
}

Status atomic_write_no_symlink(const std::string& layer_root,
                               const std::string& file_path,
                               const std::string& content) {
    if (has_symlink_component_between(layer_root, file_path)) {
        return Status::Err("Refusing to write through symlink: " + file_path);
    }
    std::string real_r = realpath_str(layer_root);
    std::string norm_f = norm_clean_path(file_path);
    size_t slash = norm_f.find_last_of('/');
    std::string parent = (slash == std::string::npos) ? "." : norm_f.substr(0, slash);
    std::string real_parent = realpath_str(parent);
    if (real_r.empty() || real_parent.empty() || !is_within_dir(real_parent, real_r)) {
        return Status::Err("Target file escapes layer root: " + file_path);
    }
    if (is_symlink_path(norm_f)) {
        return Status::Err("Refusing to overwrite symlink: " + file_path);
    }

    std::string tmp_path = parent + "/.ptool_" + generate_id("tmp") + ".tmp";
    int fd = open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_EXCL
#ifdef O_NOFOLLOW
                                        | O_NOFOLLOW
#endif
                  ,
                  0600);
    if (fd < 0) {
        return Status::Err("Failed to create temp file " + tmp_path + ": " + std::strerror(errno));
    }

    size_t written = 0;
    while (written < content.size()) {
        ssize_t n = write(fd, content.data() + written, content.size() - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            int saved = errno;
            close(fd);
            unlink(tmp_path.c_str());
            return Status::Err("Failed writing temp file: " + std::string(std::strerror(saved)));
        }
        written += static_cast<size_t>(n);
    }
    if (close(fd) != 0) {
        int saved = errno;
        unlink(tmp_path.c_str());
        return Status::Err("Failed closing temp file: " + std::string(std::strerror(saved)));
    }
    if (rename(tmp_path.c_str(), norm_f.c_str()) != 0) {
        int saved = errno;
        unlink(tmp_path.c_str());
        return Status::Err("Failed replacing tool file: " + std::string(std::strerror(saved)));
    }
    return Status::Ok();
}

std::string qjs_error_message_with_line(JSContext* ctx) {
    JSValue exc = JS_GetException(ctx);
    std::string msg;
    const char* s = JS_ToCString(ctx, exc);
    if (s) {
        msg = s;
        JS_FreeCString(ctx, s);
    }
    JSValue ln = JS_GetPropertyStr(ctx, exc, "lineNumber");
    if (JS_IsNumber(ln)) {
        int32_t line_no = 0;
        if (JS_ToInt32(ctx, &line_no, ln) == 0 && line_no > 0) {
            if (msg.find("line ") == std::string::npos) {
                msg += " (line " + std::to_string(line_no) + ")";
            }
        }
    }
    JS_FreeValue(ctx, ln);
    JSValue stack = JS_GetPropertyStr(ctx, exc, "stack");
    if (!JS_IsUndefined(stack) && !JS_IsNull(stack)) {
        const char* st = JS_ToCString(ctx, stack);
        if (st && *st) {
            if (msg.find(st) == std::string::npos) {
                msg += " | " + trim(st);
            }
            JS_FreeCString(ctx, st);
        }
    }
    JS_FreeValue(ctx, stack);
    JS_FreeValue(ctx, exc);
    return msg.empty() ? "JavaScript/TypeScript syntax error" : msg;
}

constexpr size_t kMaxPromotedToolFileBytes = 192 * 1024;

Result<std::string> read_bounded_tool_file(const std::string& path, bool check_fs_links) {
    if (!check_fs_links) {
        struct stat st {};
        if (stat(path.c_str(), &st) == 0 &&
            (st.st_size < 0 || static_cast<size_t>(st.st_size) > kMaxPromotedToolFileBytes)) {
            return Result<std::string>::Err("Promoted tool file exceeds size limit");
        }
        auto raw = OverlayFS::read_raw_file(path);
        if (!raw.ok()) return raw;
        if (raw.value->size() > kMaxPromotedToolFileBytes) {
            return Result<std::string>::Err("Promoted tool file exceeds size limit");
        }
        return raw;
    }
    int fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return Result<std::string>::Err("Cannot open promoted tool file");
    struct stat st {};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return Result<std::string>::Err("Promoted tool is not a regular file");
    }
    if (st.st_size < 0 || static_cast<size_t>(st.st_size) > kMaxPromotedToolFileBytes) {
        close(fd);
        return Result<std::string>::Err("Promoted tool file exceeds size limit");
    }
    std::string data;
    data.reserve(static_cast<size_t>(st.st_size));
    char buf[8192];
    while (true) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n > 0) {
            if (data.size() + static_cast<size_t>(n) > kMaxPromotedToolFileBytes) {
                close(fd);
                return Result<std::string>::Err("Promoted tool file exceeds size limit");
            }
            data.append(buf, static_cast<size_t>(n));
        } else if (n == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            close(fd);
            return Result<std::string>::Err("Failed reading promoted tool file");
        }
    }
    close(fd);
    return Result<std::string>::Ok(std::move(data));
}

void scan_tools_layer(const OverlayFS& overlay,
                      const std::string& layer_root,
                      Layer layer,
                      const std::set<std::string>& reserved_names,
                      std::map<std::string, PromotedToolDef>& out) {
    if (layer_root.empty()) return;
    std::string norm_root = norm_clean_path(layer_root);
    std::string tools_dir = join_path(norm_root, "tools");

    bool check_fs_links = (layer != Layer::Zip);
    if (check_fs_links) {
        if (is_symlink_path(norm_root) || has_symlink_component_between(norm_root, tools_dir)) {
            return;
        }
    }

    std::string real_root = check_fs_links ? realpath_str(norm_root) : "";
    std::string real_tools = check_fs_links ? realpath_str(tools_dir) : "";
    if (check_fs_links && (real_root.empty() || real_tools.empty() ||
                           !is_within_dir(real_tools, real_root))) {
        return;
    }

    const bool from_snapshot =
        layer == Layer::Project && overlay.project_source() == ProjectSource::Snapshot;
    for (const auto& fname : overlay.list_layer_files(layer, "tools")) {
        if (fname[0] == '.' || fname.size() <= 3 || !fname.ends_with(".ts")) continue;
        std::string full = join_path(tools_dir, fname);
        if (check_fs_links) {
            struct stat st {};
            if (lstat(full.c_str(), &st) != 0) continue;
            if (S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode)) continue;
            std::string real_full = realpath_str(full);
            if (real_full.empty() || !is_within_dir(real_full, real_tools)) continue;
        }

        auto raw = from_snapshot ? overlay.read_layer_file(layer, join_path("tools", fname))
                                 : read_bounded_tool_file(full, check_fs_links);
        if (!raw.ok() || raw.value->size() > kMaxPromotedToolFileBytes) continue;

        auto parsed = PromotedToolRegistry::parse_tool_file(*raw.value, full, layer);
        if (!parsed.ok()) continue;

        std::string stem = file_stem_ts(fname);
        if (parsed.value->name != stem) continue;
        if (!PromotedToolRegistry::validate_tool_name(parsed.value->name, reserved_names).ok()) {
            continue;
        }
        if (!PromotedToolRegistry::validate_schema_json(parsed.value->input_schema_json).ok()) {
            continue;
        }
        out[parsed.value->name] = std::move(*parsed.value);
    }
}

bool valid_expose_value(std::string_view expose) {
    return expose == "codemode" || expose == "direct";
}

}  // namespace ptools

const char* tool_promote_scope_name(ToolPromoteScope scope) {
    switch (scope) {
        case ToolPromoteScope::Session: return "session";
        case ToolPromoteScope::Project: return "project";
        case ToolPromoteScope::User:    return "user";
    }
    return "session";
}

Result<ToolPromoteScope> parse_tool_promote_scope(std::string_view sv) {
    std::string s = to_lower(trim(sv));
    if (s.empty() || s == "session") return Result<ToolPromoteScope>::Ok(ToolPromoteScope::Session);
    if (s == "project") return Result<ToolPromoteScope>::Ok(ToolPromoteScope::Project);
    if (s == "user") return Result<ToolPromoteScope>::Ok(ToolPromoteScope::User);
    if (s == "zip") {
        return Result<ToolPromoteScope>::Err(
            "Bundled '/zip' promoted tools are read-only and cannot be modified or deleted");
    }
    return Result<ToolPromoteScope>::Err(
        "Invalid promote scope '" + std::string(sv) + "' (expected session, project, or user)");
}

Status PromotedToolRegistry::validate_tool_name(std::string_view name,
                                                const std::set<std::string>& reserved_names) {
    if (name.size() < 2 || name.size() > 49) {
        return Status::Err(
            "Invalid tool name '" + std::string(name) +
            "': must match ^[a-z][a-z0-9_]{1,48}$");
    }
    if (name[0] < 'a' || name[0] > 'z') {
        return Status::Err(
            "Invalid tool name '" + std::string(name) +
            "': must match ^[a-z][a-z0-9_]{1,48}$");
    }
    for (size_t i = 1; i < name.size(); ++i) {
        char c = name[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
        if (!ok) {
            return Status::Err(
                "Invalid tool name '" + std::string(name) +
                "': must match ^[a-z][a-z0-9_]{1,48}$");
        }
    }
    if (ptools::is_proto_key(name)) {
        return Status::Err("Invalid tool name '" + std::string(name) +
                           "': reserved JavaScript prototype key");
    }
    if (ptools::is_builtin_reserved(name)) {
        return Status::Err("Invalid tool name '" + std::string(name) +
                           "': collides with built-in tool name");
    }
    if (reserved_names.count(std::string(name)) > 0) {
        return Status::Err("Invalid tool name '" + std::string(name) +
                           "': collides with existing built-in or plugin tool name");
    }
    return Status::Ok();
}

Status PromotedToolRegistry::validate_schema_json(std::string_view schema_json) {
    if (schema_json.empty()) {
        return Status::Err("Invalid schema: JSON Schema string is empty");
    }
    yyjson_doc* doc = yyjson_read(schema_json.data(), schema_json.size(), 0);
    if (!doc) {
        return Status::Err("Invalid schema: failed to parse JSON");
    }
    yyjson_val* root = yyjson_doc_get_root(doc);
    if (!yyjson_is_obj(root)) {
        yyjson_doc_free(doc);
        return Status::Err("Invalid schema: root must be a JSON object");
    }
    yyjson_val* tv = yyjson_obj_get(root, "type");
    if (!tv || !yyjson_is_str(tv) || std::string_view(yyjson_get_str(tv)) != "object") {
        yyjson_doc_free(doc);
        return Status::Err("Invalid schema: must specify \"type\": \"object\"");
    }
    if (yyjson_val* props = yyjson_obj_get(root, "properties"); props && !yyjson_is_obj(props)) {
        yyjson_doc_free(doc);
        return Status::Err("Invalid schema: \"properties\" must be an object");
    }
    if (yyjson_val* req = yyjson_obj_get(root, "required"); req) {
        if (!yyjson_is_arr(req)) {
            yyjson_doc_free(doc);
            return Status::Err("Invalid schema: \"required\" must be an array");
        }
        size_t i = 0, n = 0;
        yyjson_val* it = nullptr;
        yyjson_arr_foreach(req, i, n, it) {
            if (!yyjson_is_str(it)) {
                yyjson_doc_free(doc);
                return Status::Err("Invalid schema: \"required\" entries must be strings");
            }
        }
    }
    yyjson_doc_free(doc);
    return Status::Ok();
}

Status PromotedToolRegistry::validate_source_syntax(std::string_view source_ts) {
    std::string trimmed = trim(source_ts);
    if (trimmed.empty()) {
        return Status::Err("Promoted tool source code is empty");
    }
    if (source_ts.size() > kPromotedToolMaxSourceBytes) {
        return Status::Err("Promoted tool source exceeds maximum size of 128 KiB");
    }

    std::string stripped = strip_typescript_types(source_ts);
    std::string rewritten = rewrite_export_default(stripped, "globalThis.__proteus_promoted_fn");
    if (rewritten == stripped) {
        return Status::Err(
            "Promoted tool source must include `export default` function");
    }

    JSRuntime* rt = JS_NewRuntime();
    if (!rt) {
        return Status::Err("Failed to create QuickJS runtime for syntax validation");
    }
    JS_SetMemoryLimit(rt, 16 * 1024 * 1024);
    JS_SetMaxStackSize(rt, stack_for_script(512 * 1024));
    JSContext* ctx = JS_NewContext(rt);
    if (!ctx) {
        JS_FreeRuntime(rt);
        return Status::Err("Failed to create QuickJS context for syntax validation");
    }

    JSValue val = JS_Eval(ctx, rewritten.c_str(), rewritten.size(), "<promoted_tool>",
                          JS_EVAL_TYPE_GLOBAL | JS_EVAL_FLAG_COMPILE_ONLY);
    Status out = Status::Ok();
    if (JS_IsException(val)) {
        out = Status::Err("Syntax error in promoted tool: " + ptools::qjs_error_message_with_line(ctx));
    }
    JS_FreeValue(ctx, val);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return out;
}

Result<PromotedToolDef> PromotedToolRegistry::parse_tool_file(std::string_view raw_content,
                                                              std::string_view file_path,
                                                              Layer layer) {
    std::string content = ptools::strip_utf8_bom(raw_content);
    size_t pos = 0;
    while (pos < content.size() && std::isspace(static_cast<unsigned char>(content[pos]))) {
        ++pos;
    }

    static constexpr std::string_view kMarker = "/* @proteus-tool";
    if (content.compare(pos, kMarker.size(), kMarker) != 0) {
        return Result<PromotedToolDef>::Err(
            "Missing /* @proteus-tool ... */ frontmatter in " + std::string(file_path));
    }
    size_t json_start = pos + kMarker.size();
    size_t close = content.find("*/", json_start);
    if (close == std::string::npos) {
        return Result<PromotedToolDef>::Err(
            "Unterminated /* @proteus-tool frontmatter in " + std::string(file_path));
    }
    std::string_view header_json =
        std::string_view(content).substr(json_start, close - json_start);

    yyjson_doc* doc = yyjson_read(header_json.data(), header_json.size(), 0);
    if (!doc) {
        return Result<PromotedToolDef>::Err(
            "Invalid JSON in @proteus-tool frontmatter: " + std::string(file_path));
    }
    yyjson_val* root = yyjson_doc_get_root(doc);
    if (!yyjson_is_obj(root)) {
        yyjson_doc_free(doc);
        return Result<PromotedToolDef>::Err(
            "@proteus-tool frontmatter must be a JSON object: " + std::string(file_path));
    }

    PromotedToolDef def;
    def.name = json_str(root, "name");
    def.description = json_str(root, "description");
    int64_t ver = json_i64(root, "version", 1);
    def.version = ver >= 1 ? static_cast<int>(ver) : 1;
    std::string expose = json_str(root, "expose");
    def.expose = expose.empty() ? "codemode" : expose;
    def.read_only = json_bool(root, "read_only", false);
    if (yyjson_val* schema = yyjson_obj_get(root, "schema")) {
        def.input_schema_json = ptools::val_to_json_str(schema);
    }
    yyjson_doc_free(doc);

    if (!ptools::valid_expose_value(def.expose)) {
        return Result<PromotedToolDef>::Err(
            "Invalid expose mode '" + def.expose + "' in " + std::string(file_path));
    }

    size_t body_start = close + 2;
    if (body_start < content.size() && content[body_start] == '\r') ++body_start;
    if (body_start < content.size() && content[body_start] == '\n') ++body_start;
    def.source_ts = content.substr(body_start);
    def.file_path = std::string(file_path);
    def.layer = layer;
    def.source_sha256 = sha256_hex(def.source_ts);

    return Result<PromotedToolDef>::Ok(std::move(def));
}

std::string PromotedToolRegistry::serialize_tool_file(const PromotedToolDef& def) {
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);

    yyjson_mut_obj_add_strcpy(doc, root, "name", def.name.c_str());
    yyjson_mut_obj_add_strcpy(doc, root, "description", def.description.c_str());
    yyjson_mut_obj_add_int(doc, root, "version", def.version);
    yyjson_mut_obj_add_strcpy(doc, root, "expose", def.expose.c_str());
    yyjson_mut_obj_add_bool(doc, root, "read_only", def.read_only);

    yyjson_doc* sdoc = yyjson_read(def.input_schema_json.c_str(), def.input_schema_json.size(), 0);
    if (sdoc) {
        yyjson_mut_val* sdup = yyjson_val_mut_copy(doc, yyjson_doc_get_root(sdoc));
        if (sdup) yyjson_mut_obj_add_val(doc, root, "schema", sdup);
        yyjson_doc_free(sdoc);
    }

    std::string header = ptools::escape_comment_close(ptools::serialize_pretty_mut(doc));
    yyjson_mut_doc_free(doc);

    std::string out = "/* @proteus-tool\n";
    out += header;
    out += "\n*/\n";
    out += def.source_ts;
    if (!out.empty() && out.back() != '\n') out.push_back('\n');
    return out;
}

std::string PromotedToolRegistry::serialize_session_record_json(const PromotedToolDef& def) {
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);

    yyjson_mut_obj_add_strcpy(doc, root, "name", def.name.c_str());
    yyjson_mut_obj_add_strcpy(doc, root, "description", def.description.c_str());
    yyjson_mut_obj_add_int(doc, root, "version", def.version);
    yyjson_mut_obj_add_strcpy(doc, root, "expose", def.expose.c_str());
    yyjson_mut_obj_add_bool(doc, root, "read_only", def.read_only);
    yyjson_mut_obj_add_strcpy(doc, root, "source_ts", def.source_ts.c_str());
    yyjson_mut_obj_add_strcpy(doc, root, "source_sha256", def.source_sha256.c_str());

    yyjson_doc* sdoc = yyjson_read(def.input_schema_json.c_str(), def.input_schema_json.size(), 0);
    if (sdoc) {
        yyjson_mut_val* sdup = yyjson_val_mut_copy(doc, yyjson_doc_get_root(sdoc));
        if (sdup) yyjson_mut_obj_add_val(doc, root, "schema", sdup);
        yyjson_doc_free(sdoc);
    }

    std::string out = serialize_mut(doc);
    yyjson_mut_doc_free(doc);
    return out;
}

Result<PromotedToolDef> PromotedToolRegistry::parse_session_record_json(
    std::string_view json_str_in,
    std::string_view expected_name) {
    yyjson_doc* doc = yyjson_read(json_str_in.data(), json_str_in.size(), 0);
    if (!doc) {
        return Result<PromotedToolDef>::Err("Invalid JSON in session promoted tool record");
    }
    yyjson_val* root = yyjson_doc_get_root(doc);
    if (!yyjson_is_obj(root)) {
        yyjson_doc_free(doc);
        return Result<PromotedToolDef>::Err("Session promoted tool record must be a JSON object");
    }

    PromotedToolDef def;
    def.name = json_str(root, "name");
    def.description = json_str(root, "description");
    int64_t ver = json_i64(root, "version", 1);
    def.version = ver >= 1 ? static_cast<int>(ver) : 1;
    std::string expose = json_str(root, "expose");
    def.expose = expose.empty() ? "codemode" : expose;
    def.read_only = json_bool(root, "read_only", false);
    def.source_ts = json_str(root, "source_ts");
    if (yyjson_val* schema = yyjson_obj_get(root, "schema")) {
        def.input_schema_json = ptools::val_to_json_str(schema);
    }
    yyjson_doc_free(doc);

    if (!expected_name.empty() && def.name != expected_name) {
        return Result<PromotedToolDef>::Err("Session promoted tool name mismatch");
    }
    if (!ptools::valid_expose_value(def.expose)) {
        return Result<PromotedToolDef>::Err("Invalid expose mode in session promoted tool");
    }
    def.file_path.clear();
    def.layer = Layer::Explicit;
    def.source_sha256 = sha256_hex(def.source_ts);
    return Result<PromotedToolDef>::Ok(std::move(def));
}

bool PromotedToolRegistry::is_scope_locked(const OverlayFS& overlay, ToolPromoteScope scope) {
    OverlayLock lock = overlay.lock_mode();
    if (scope == ToolPromoteScope::Project) {
        return lock != OverlayLock::None;
    }
    if (scope == ToolPromoteScope::User) {
        return lock == OverlayLock::All;
    }
    return false;
}

bool PromotedToolRegistry::is_apparatus_read_only(const OverlayFS& overlay) {
    return overlay.apparatus_manifest().has_value() && overlay.apparatus_manifest()->read_only;
}

Result<std::string> PromotedToolRegistry::resolve_target(const std::string& name,
                                                         ToolPromoteScope scope,
                                                         const OverlayFS& overlay,
                                                         const std::string& workspace_dir) {
    if (scope == ToolPromoteScope::Session) {
        return Result<std::string>::Ok("session:" + name);
    }
    if (is_scope_locked(overlay, scope)) {
        return Result<std::string>::Err(
            std::string("Scope '") + tool_promote_scope_name(scope) +
            "' is locked by Apparatus lock_overlay=" + overlay_lock_name(overlay.lock_mode()));
    }
    if (ptools::scope_withheld(scope, overlay)) {
        return Result<std::string>::Err(ptools::kScopeWithheld);
    }
    std::string root = ptools::effective_layer_root(scope, overlay, workspace_dir);
    if (root.empty()) {
        return Result<std::string>::Err(
            std::string("No directory configured for scope '") + tool_promote_scope_name(scope) +
            "'");
    }
    return Result<std::string>::Ok(
        ptools::norm_clean_path(join_path(join_path(root, "tools"), name + ".ts")));
}

Status PromotedToolRegistry::reload(const OverlayFS& overlay,
                                    Store* store,
                                    const std::string& session_id,
                                    const std::set<std::string>& reserved_names,
                                    const std::string& workspace_dir) {
    std::map<std::string, PromotedToolDef> loaded;

    // 1. /zip/tools/ (always allowed; read-only bundled Apparatus layer)
    ptools::scan_tools_layer(overlay, overlay.zip_root(), Layer::Zip, reserved_names, loaded);

    // 2. ~/.proteus/tools/ (user_root() automatically returns empty when lock_overlay=all)
    if (!is_scope_locked(overlay, ToolPromoteScope::User)) {
        ptools::scan_tools_layer(overlay, overlay.user_root(), Layer::User, reserved_names, loaded);
    }

    // 3. ./.proteus/tools/ (fall back to <workspace_dir>/.proteus when .proteus did not exist at startup)
    if (!is_scope_locked(overlay, ToolPromoteScope::Project) &&
        !ptools::scope_withheld(ToolPromoteScope::Project, overlay)) {
        std::string proj_root =
            ptools::effective_layer_root(ToolPromoteScope::Project, overlay, workspace_dir);
        ptools::scan_tools_layer(overlay, proj_root, Layer::Project, reserved_names, loaded);
    }

    // 4. SQLite session_kv under "__promoted_tool:<name>"
    if (store && store->is_open() && !session_id.empty()) {
        auto keys = store->kv_keys(session_id);
        if (keys.ok()) {
            const std::string prefix = kPromotedToolKvPrefix;
            for (const auto& k : *keys.value) {
                if (!k.starts_with(prefix)) continue;
                std::string name = k.substr(prefix.size());
                if (!validate_tool_name(name, reserved_names).ok()) continue;
                auto kv = store->kv_get(session_id, k);
                if (!kv.ok() || !kv.value->has_value()) continue;
                auto parsed = parse_session_record_json(**kv.value, name);
                if (!parsed.ok()) continue;
                if (!validate_schema_json(parsed.value->input_schema_json).ok()) continue;
                loaded[name] = std::move(*parsed.value);
            }
        }
    }

    std::lock_guard<std::mutex> lock(mu_);
    tools_ = std::move(loaded);
    last_reserved_names_ = reserved_names;
    return Status::Ok();
}

Result<PromotedToolDef> PromotedToolRegistry::save_tool(const PromotedToolDef& input_def,
                                                        ToolPromoteScope scope,
                                                        bool overwrite,
                                                        const OverlayFS& overlay,
                                                        Store* store,
                                                        const std::string& session_id,
                                                        const std::set<std::string>& reserved_names,
                                                        const std::string& workspace_dir,
                                                        std::string* resolved_target_out) {
    Status nst = validate_tool_name(input_def.name, reserved_names);
    if (!nst.ok()) return Result<PromotedToolDef>::Err(nst.error->message);

    std::string expose = input_def.expose.empty() ? "codemode" : input_def.expose;
    if (!ptools::valid_expose_value(expose)) {
        return Result<PromotedToolDef>::Err("Invalid expose mode '" + expose +
                                            "' (expected 'codemode' or 'direct')");
    }

    std::string schema_json = input_def.input_schema_json.empty()
                                  ? std::string(R"({"type":"object","properties":{}})")
                                  : input_def.input_schema_json;
    Status sst = validate_schema_json(schema_json);
    if (!sst.ok()) return Result<PromotedToolDef>::Err(sst.error->message);

    Status cst = validate_source_syntax(input_def.source_ts);
    if (!cst.ok()) return Result<PromotedToolDef>::Err(cst.error->message);

    if (scope != ToolPromoteScope::Session) {
        if (is_apparatus_read_only(overlay)) {
            return Result<PromotedToolDef>::Err(
                "Refusing to save disk-scoped promoted tool in read-only Apparatus");
        }
        if (is_scope_locked(overlay, scope)) {
            return Result<PromotedToolDef>::Err(
                std::string("Refusing to save promoted tool: scope '") +
                tool_promote_scope_name(scope) + "' is locked by Apparatus lock_overlay=" +
                overlay_lock_name(overlay.lock_mode()));
        }
        if (ptools::scope_withheld(scope, overlay)) {
            return Result<PromotedToolDef>::Err(ptools::kScopeWithheld);
        }
    }

    PromotedToolDef out;
    out.name = input_def.name;
    out.description = input_def.description;
    out.input_schema_json = std::move(schema_json);
    out.source_ts = input_def.source_ts;
    if (!out.source_ts.empty() && out.source_ts.back() != '\n') {
        out.source_ts.push_back('\n');
    }
    out.expose = std::move(expose);
    out.read_only = input_def.read_only;
    out.version = 1;
    out.source_sha256 = sha256_hex(out.source_ts);

    if (scope == ToolPromoteScope::Session) {
        if (!store || !store->is_open() || session_id.empty()) {
            return Result<PromotedToolDef>::Err(
                "Session store is unavailable for session-scoped promoted tools");
        }
        std::string key = std::string(kPromotedToolKvPrefix) + out.name;
        auto existing = store->kv_get(session_id, key);
        if (existing.ok() && existing.value->has_value()) {
            if (!overwrite) {
                return Result<PromotedToolDef>::Err(
                    "Promoted tool '" + out.name +
                    "' already exists in session scope (set overwrite: true to update)");
            }
            auto prev = parse_session_record_json(**existing.value, out.name);
            out.version = prev.ok() ? (prev.value->version + 1) : 2;
        }
        out.file_path.clear();
        out.layer = Layer::Explicit;
        std::string rec_json = serialize_session_record_json(out);
        if (rec_json.size() > ptools::kMaxPromotedToolFileBytes) {
            return Result<PromotedToolDef>::Err(
                "Serialized promoted tool exceeds maximum size (" +
                std::to_string(ptools::kMaxPromotedToolFileBytes) + " bytes)");
        }
        Status wst = store->kv_set(session_id, key, rec_json);
        if (!wst.ok()) return Result<PromotedToolDef>::Err(wst.error->message);
        if (resolved_target_out) *resolved_target_out = "session:" + out.name;
    } else {
        std::string layer_root = ptools::effective_layer_root(scope, overlay, workspace_dir);
        if (layer_root.empty()) {
            return Result<PromotedToolDef>::Err(
                std::string("No directory configured for scope '") +
                tool_promote_scope_name(scope) + "'");
        }
        std::string tools_dir = ptools::norm_clean_path(join_path(layer_root, "tools"));
        Status dst = ptools::ensure_dir_no_symlink(layer_root, tools_dir);
        if (!dst.ok()) return Result<PromotedToolDef>::Err(dst.error->message);

        std::string file_path = ptools::norm_clean_path(join_path(tools_dir, out.name + ".ts"));
        struct stat st {};
        if (ptools::path_exists_lstat(file_path, &st)) {
            if (S_ISLNK(st.st_mode)) {
                return Result<PromotedToolDef>::Err("Refusing to overwrite symlink: " + file_path);
            }
            if (!overwrite) {
                return Result<PromotedToolDef>::Err(
                    "Promoted tool '" + out.name + "' already exists at " + file_path +
                    " (set overwrite: true to update)");
            }
            auto raw = ptools::read_bounded_tool_file(file_path, /*check_fs_links=*/true);
            if (raw.ok()) {
                auto prev = parse_tool_file(
                    *raw.value, file_path,
                    scope == ToolPromoteScope::User ? Layer::User : Layer::Project);
                out.version = prev.ok() ? (prev.value->version + 1) : 2;
            } else {
                out.version = 2;
            }
        }
        out.file_path = file_path;
        out.layer = (scope == ToolPromoteScope::User) ? Layer::User : Layer::Project;

        std::string serialized = serialize_tool_file(out);
        if (serialized.size() > ptools::kMaxPromotedToolFileBytes) {
            return Result<PromotedToolDef>::Err(
                "Serialized promoted tool exceeds maximum file size (" +
                std::to_string(ptools::kMaxPromotedToolFileBytes) + " bytes)");
        }
        Status wst = ptools::atomic_write_no_symlink(layer_root, file_path, serialized);
        if (!wst.ok()) return Result<PromotedToolDef>::Err(wst.error->message);
        if (scope == ToolPromoteScope::Project) {
            overlay.update_project_snapshot("tools/" + out.name + ".ts", std::move(serialized));
        }
        if (resolved_target_out) *resolved_target_out = file_path;
    }

    // Reload through canonical layer precedence (zip < user < project < session) so
    // saving a lower-precedence scope never shadows a higher-precedence active tool.
    (void)reload(overlay, store, session_id, reserved_names, workspace_dir);
    return Result<PromotedToolDef>::Ok(std::move(out));
}

Status PromotedToolRegistry::remove_tool(const std::string& name,
                                         ToolPromoteScope scope,
                                         const OverlayFS& overlay,
                                         Store* store,
                                         const std::string& session_id,
                                         const std::string& workspace_dir) {
    Status nst = validate_tool_name(name);
    if (!nst.ok()) return nst;

    if (scope == ToolPromoteScope::Session) {
        if (!store || !store->is_open() || session_id.empty()) {
            return Status::Err("Session store is unavailable");
        }
        std::string key = std::string(kPromotedToolKvPrefix) + name;
        auto existing = store->kv_get(session_id, key);
        if (!existing.ok() || !existing.value->has_value()) {
            return Status::Err("Promoted tool '" + name + "' not found in session scope");
        }
        Status dst = store->kv_del(session_id, key);
        if (!dst.ok()) return dst;
    } else {
        if (is_apparatus_read_only(overlay)) {
            return Status::Err(
                "Refusing to delete disk-scoped promoted tool in read-only Apparatus");
        }
        if (is_scope_locked(overlay, scope)) {
            return Status::Err(
                std::string("Refusing to delete promoted tool: scope '") +
                tool_promote_scope_name(scope) + "' is locked by Apparatus lock_overlay=" +
                overlay_lock_name(overlay.lock_mode()));
        }
        if (ptools::scope_withheld(scope, overlay)) return Status::Err(ptools::kScopeWithheld);
        std::string layer_root = ptools::effective_layer_root(scope, overlay, workspace_dir);
        if (layer_root.empty()) {
            return Status::Err(std::string("No directory configured for scope '") +
                               tool_promote_scope_name(scope) + "'");
        }
        std::string tools_dir = ptools::norm_clean_path(join_path(layer_root, "tools"));
        std::string file_path = ptools::norm_clean_path(join_path(tools_dir, name + ".ts"));
        if (ptools::has_symlink_component_between(layer_root, file_path)) {
            return Status::Err("Refusing to delete through symlink: " + file_path);
        }
        struct stat st {};
        if (!ptools::path_exists_lstat(file_path, &st)) {
            return Status::Err("Promoted tool '" + name + "' not found at " + file_path);
        }
        if (!S_ISREG(st.st_mode)) {
            return Status::Err("Refusing to delete non-regular file: " + file_path);
        }
        std::string real_r = ptools::realpath_str(layer_root);
        std::string real_f = ptools::realpath_str(file_path);
        if (real_r.empty() || real_f.empty() || !ptools::is_within_dir(real_f, real_r)) {
            return Status::Err("Refusing to delete file escaping layer root: " + file_path);
        }
        if (unlink(file_path.c_str()) != 0) {
            return Status::Err("Failed to delete " + file_path + ": " + std::strerror(errno));
        }
        if (scope == ToolPromoteScope::Project) {
            overlay.update_project_snapshot("tools/" + name + ".ts", std::nullopt);
        }
    }

    // Re-sync in-memory map (fallback to lower layer if one exists on disk).
    std::set<std::string> reserved_snap;
    {
        std::lock_guard<std::mutex> lock(mu_);
        reserved_snap = last_reserved_names_;
    }
    (void)reload(overlay, store, session_id, reserved_snap, workspace_dir);
    return Status::Ok();
}

std::vector<PromotedToolDef> PromotedToolRegistry::list() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<PromotedToolDef> out;
    out.reserve(tools_.size());
    for (const auto& [_, def] : tools_) {
        out.push_back(def);
    }
    return out;
}

std::vector<ToolSpec> PromotedToolRegistry::tool_specs(bool include_codemode_only) const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<ToolSpec> out;
    for (const auto& [_, def] : tools_) {
        if (!include_codemode_only && def.expose != "direct") continue;
        out.push_back(ToolSpec{def.name, def.description, def.input_schema_json});
    }
    return out;
}

bool PromotedToolRegistry::has_tool(const std::string& name) const {
    std::lock_guard<std::mutex> lock(mu_);
    return tools_.find(name) != tools_.end();
}

Result<PromotedToolDef> PromotedToolRegistry::get(const std::string& name) const {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = tools_.find(name);
    if (it == tools_.end()) {
        return Result<PromotedToolDef>::Err("Promoted tool not found: " + name);
    }
    return Result<PromotedToolDef>::Ok(it->second);
}

}  // namespace proteus
