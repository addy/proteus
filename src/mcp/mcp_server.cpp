#include "mcp/mcp_server.hpp"

#include "core/json_compact.hpp"
#include "core/process_util.hpp"
#include "core/utf8.hpp"
#include "core/version.hpp"
#include "js/code_mode.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <poll.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#endif

namespace proteus {

namespace mcpsrv {

constexpr size_t kMaxLineBytes = 16u * 1024u * 1024u;  // 16 MiB JSON-RPC line cap

static bool mcpsrv_is_windows() {
#ifdef __COSMOPOLITAN__
    return IsWindows();
#else
    return false;
#endif
}
// The newest one first.
constexpr const char* kProtocolVersions[] = {kMcpProtocolVersion, "2025-03-26", "2024-11-05"};

static std::string mcpsrv_val_to_json(yyjson_val* v) {
    if (!v) return "null";
    size_t len = 0;
    char* raw = yyjson_val_write(v, 0, &len);
    std::string out;
    if (raw) {
        out.assign(raw, len);
        std::free(raw);
    }
    return out;
}

static std::string mcpsrv_jsonrpc_error(std::string_view id_json, int code, const std::string& msg) {
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_int(doc, root, "code", code);
    yyjson_mut_obj_add_strcpy(doc, root, "message", msg.c_str());
    std::string err_obj = serialize_mut(doc);
    yyjson_mut_doc_free(doc);

    std::string out;
    out.reserve(32 + id_json.size() + err_obj.size());
    out += "{\"jsonrpc\":\"2.0\",\"id\":";
    out.append(id_json);
    out += ",\"error\":";
    out += err_obj;
    out.push_back('}');
    return out;
}

static std::string mcpsrv_jsonrpc_result(std::string_view id_json, std::string_view result_json) {
    if (result_json.empty()) {
        return mcpsrv_jsonrpc_error(id_json, -32603, "Internal error: the result can't be encoded as JSON");
    }
    std::string out;
    out.reserve(32 + id_json.size() + result_json.size());
    out += "{\"jsonrpc\":\"2.0\",\"id\":";
    out.append(id_json);
    out += ",\"result\":";
    out.append(result_json);
    out.push_back('}');
    return out;
}

static std::string mcpsrv_negotiate_protocol(std::string_view client_ver) {
    const auto* known = std::find(std::begin(kProtocolVersions), std::end(kProtocolVersions), client_ver);
    return known == std::end(kProtocolVersions) ? kProtocolVersions[0] : *known;
}

static bool mcpsrv_is_shell_tool(std::string_view name) {
    return name == "shell" || name == "shell_status" ||
           name == "shell_output" || name == "shell_kill";
}

static bool mcpsrv_is_mutation_tool(std::string_view name) {
    return name == "write" || name == "edit" || name == "bg_cancel" || mcpsrv_is_shell_tool(name);
}

static bool mcpsrv_is_code_mode_tool(std::string_view name) {
    return name == "tool_search" || name == "code_exec";
}

static bool mcpsrv_is_default_tool(std::string_view name) {
    return name == "read" || name == "write" || name == "edit" ||
           name == "glob" || name == "grep" || name == "web_fetch" ||
           name == "tool_search" || name == "code_exec";
}

static bool mcpsrv_vec_contains(const std::vector<std::string>& v, std::string_view target) {
    for (const auto& s : v) {
        if (s == target) return true;
    }
    return false;
}

static std::string mcpsrv_make_hook_payload(const std::string& session_id,
                                            const std::string& tool_name,
                                            const std::string& args_json,
                                            const std::string& output,
                                            bool is_error,
                                            const std::string& parent_call_id,
                                            const std::string& cwd) {
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_strcpy(doc, root, "sessionId", session_id.c_str());
    yyjson_mut_obj_add_strcpy(doc, root, "session_id", session_id.c_str());
    if (!cwd.empty()) yyjson_mut_obj_add_strcpy(doc, root, "cwd", cwd.c_str());
    if (!tool_name.empty()) {
        yyjson_mut_obj_add_strcpy(doc, root, "tool", tool_name.c_str());
        yyjson_mut_obj_add_strcpy(doc, root, "tool_name", tool_name.c_str());
    }
    if (!args_json.empty()) {
        yyjson_mut_obj_add_strcpy(doc, root, "args", args_json.c_str());
        if (yyjson_doc* ad = yyjson_read(args_json.c_str(), args_json.size(), 0)) {
            yyjson_mut_val* cp = yyjson_val_mut_copy(doc, yyjson_doc_get_root(ad));
            if (cp) yyjson_mut_obj_add_val(doc, root, "input", cp);
            yyjson_mut_val* cp2 = yyjson_val_mut_copy(doc, yyjson_doc_get_root(ad));
            if (cp2) yyjson_mut_obj_add_val(doc, root, "tool_input", cp2);
            yyjson_doc_free(ad);
        }
    }
    if (!output.empty()) yyjson_mut_obj_add_strcpy(doc, root, "output", output.c_str());
    if (is_error) yyjson_mut_obj_add_bool(doc, root, "isError", true);
    if (!parent_call_id.empty()) {
        yyjson_mut_obj_add_strcpy(doc, root, "parentCallId", parent_call_id.c_str());
    }
    std::string out = serialize_mut(doc);
    yyjson_mut_doc_free(doc);
    return out;
}

static std::string mcpsrv_build_redacted_config(const OverlayFS* overlay,
                                                const McpServerOptions& opts) {
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);

    yyjson_mut_obj_add_strcpy(doc, root, "workspace_dir", opts.workspace_dir.c_str());
    yyjson_mut_obj_add_bool(doc, root, "read_only", opts.read_only);
    yyjson_mut_obj_add_bool(doc, root, "enable_shell", opts.enable_shell);
    yyjson_mut_obj_add_bool(doc, root, "enable_code_exec", opts.enable_code_exec);
    yyjson_mut_obj_add_bool(doc, root, "enable_feedback", opts.enable_feedback);
    yyjson_mut_obj_add_bool(doc, root, "enable_sandbox", opts.enable_sandbox);
    yyjson_mut_obj_add_str(doc, root, "approval_mode", approval_mode_name(opts.approval_mode));

    // Keep cfg_res alive until after serialize_mut(doc) and also copy dynamic map keys.
    Result<AppConfig> cfg_res = overlay ? overlay->load_config() : Result<AppConfig>::Err("no overlay");
    if (cfg_res.ok()) {
        const AppConfig& cfg = *cfg_res.value;
        yyjson_mut_obj_add_strcpy(doc, root, "default_provider", cfg.default_provider.c_str());
        if (!cfg.default_effort.empty()) {
            yyjson_mut_obj_add_strcpy(doc, root, "default_effort", cfg.default_effort.c_str());
        }
        yyjson_mut_obj_add_int(doc, root, "max_turns", cfg.max_turns);
        if (cfg.context_window > 0) yyjson_mut_obj_add_int(doc, root, "context_window", cfg.context_window);
        if (cfg.max_tokens > 0) yyjson_mut_obj_add_int(doc, root, "max_tokens", cfg.max_tokens);
        yyjson_mut_obj_add_int(doc, root, "auto_compact_percent", cfg.auto_compact_percent);
        yyjson_mut_obj_add_int(doc, root, "shell_timeout_ms", cfg.shell_timeout_ms);
        if (!cfg.shell.empty()) {
            yyjson_mut_obj_add_strcpy(doc, root, "shell", cfg.shell.c_str());
        }
        yyjson_mut_obj_add_bool(doc, root, "enable_meter", cfg.enable_meter);
        yyjson_mut_obj_add_bool(doc, root, "finish_gate", cfg.finish_gate);

        // Strict allowlist per provider: NEVER emit api_key, headers values, or secret tokens.
        yyjson_mut_val* provs = yyjson_mut_obj(doc);
        for (const auto& [name, p] : cfg.providers) {
            yyjson_mut_val* po = yyjson_mut_obj(doc);
            if (!p.base_url.empty()) yyjson_mut_obj_add_strcpy(doc, po, "base_url", p.base_url.c_str());
            if (!p.model.empty()) yyjson_mut_obj_add_strcpy(doc, po, "model", p.model.c_str());
            if (!p.effort.empty()) yyjson_mut_obj_add_strcpy(doc, po, "effort", p.effort.c_str());
            if (!p.api_mode.empty()) yyjson_mut_obj_add_strcpy(doc, po, "api_mode", p.api_mode.c_str());
            if (!p.auth_mode.empty()) yyjson_mut_obj_add_strcpy(doc, po, "auth_mode", p.auth_mode.c_str());
            if (!p.api_key_env.empty()) {
                yyjson_mut_obj_add_strcpy(doc, po, "api_key_env", p.api_key_env.c_str());
            }
            yyjson_mut_obj_add_str(doc, po, "api_key", "[REDACTED]");
            if (!p.headers.empty()) {
                yyjson_mut_obj_add_str(doc, po, "headers", "[REDACTED]");
            }
            if (!p.aws_region.empty()) {
                yyjson_mut_obj_add_strcpy(doc, po, "aws_region", p.aws_region.c_str());
            }
            if (!p.aws_service.empty()) {
                yyjson_mut_obj_add_strcpy(doc, po, "aws_service", p.aws_service.c_str());
            }
            if (p.context_window > 0) {
                yyjson_mut_obj_add_int(doc, po, "context_window", p.context_window);
            }
            if (p.max_tokens > 0) yyjson_mut_obj_add_int(doc, po, "max_tokens", p.max_tokens);
            yyjson_mut_val* key_copy = yyjson_mut_strcpy(doc, name.c_str());
            if (key_copy) yyjson_mut_obj_add(provs, key_copy, po);
        }
        yyjson_mut_obj_add_val(doc, root, "providers", provs);
    }

    std::string out = serialize_mut(doc);
    yyjson_mut_doc_free(doc);
    return out;
}

static Status mcpsrv_write_all(int fd, const char* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = write(fd, data + sent, len - sent);
        if (n > 0) {
            sent += static_cast<size_t>(n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return Status::Err(std::string("MCP server write failed: ") + std::strerror(errno));
        }
    }
    return Status::Ok();
}

static bool mcpsrv_is_abs(std::string_view p) {
    if (p.empty()) return false;
    if (p[0] == '/' || p[0] == '\\') return true;
    if (p.size() >= 2 && std::isalpha(static_cast<unsigned char>(p[0])) && p[1] == ':') {
        return true;
    }
    return false;
}

static std::string mcpsrv_collapse_lexical(std::string_view input) {
    std::string p = normalize_slashes(std::string(input));
    if (mcpsrv_is_windows() && p.size() >= 2 &&
        std::isalpha(static_cast<unsigned char>(p[0])) && p[1] == ':' &&
        (p.size() == 2 || p[2] == '/')) {
        std::string drv = std::string("/") +
                          static_cast<char>(std::toupper(static_cast<unsigned char>(p[0])));
        p = (p.size() == 2) ? drv : (drv + p.substr(2));
    }
    bool is_abs = (!p.empty() && p[0] == '/');
    std::vector<std::string_view> parts;
    size_t i = 0;
    while (i < p.size()) {
        while (i < p.size() && p[i] == '/') ++i;
        if (i >= p.size()) break;
        size_t j = p.find('/', i);
        if (j == std::string::npos) j = p.size();
        std::string_view seg(p.data() + i, j - i);
        if (seg == ".") {
            // skip
        } else if (seg == "..") {
            if (!parts.empty() && parts.back() != "..") {
                parts.pop_back();
            } else if (!is_abs) {
                parts.push_back(seg);
            }
        } else {
            parts.push_back(seg);
        }
        i = j;
    }
    std::string out;
    if (is_abs) out.push_back('/');
    for (size_t k = 0; k < parts.size(); ++k) {
        if (k > 0) out.push_back('/');
        out.append(parts[k]);
    }
    if (out.empty()) return is_abs ? "/" : ".";
    return out;
}

static std::string mcpsrv_cmp_key(std::string_view path) {
    return mcpsrv_is_windows() ? to_lower(path) : std::string(path);
}

static bool mcpsrv_is_within_root(std::string_view candidate, std::string_view root) {
    if (root.empty()) return false;
    std::string c = mcpsrv_cmp_key(candidate);
    std::string r = mcpsrv_cmp_key(root);
    while (r.size() > 1 && r.back() == '/') r.pop_back();
    if (r == "/") return !c.empty() && c[0] == '/';
    return c == r || c.starts_with(r + "/");
}

static std::string mcpsrv_rel_under_root(std::string_view candidate, std::string_view root) {
    if (!mcpsrv_is_within_root(candidate, root)) return "";
    std::string r = mcpsrv_collapse_lexical(root);
    std::string c = mcpsrv_collapse_lexical(candidate);
    while (r.size() > 1 && r.back() == '/') r.pop_back();
    if (r == "/") return (c.size() > 1) ? c.substr(1) : "";
    if (c.size() <= r.size()) return "";
    return c.substr(r.size() + 1);
}

static std::string mcpsrv_norm_no_collapse(std::string_view input) {
    std::string p = normalize_slashes(std::string(input));
    if (mcpsrv_is_windows() && p.size() >= 2 &&
        std::isalpha(static_cast<unsigned char>(p[0])) && p[1] == ':' &&
        (p.size() == 2 || p[2] == '/')) {
        std::string drv = std::string("/") +
                          static_cast<char>(std::toupper(static_cast<unsigned char>(p[0])));
        p = (p.size() == 2) ? drv : (drv + p.substr(2));
    }
    std::string out;
    out.reserve(p.size());
    bool prev_slash = false;
    for (char ch : p) {
        if (ch == '/') {
            if (prev_slash) continue;
            prev_slash = true;
        } else {
            prev_slash = false;
        }
        out.push_back(ch);
    }
    while (out.size() > 1 && out.back() == '/') out.pop_back();
    return out;
}

static bool mcpsrv_resolve_real_with_ancestors(const std::string& raw_abs,
                                               const std::string& canon_ws,
                                               std::string& out_real,
                                               std::string& err_out) {
    constexpr int kMaxIterations = 8;
    std::string cur = raw_abs;
    char rbuf[4096]{};

    for (int iter = 0; iter < kMaxIterations; ++iter) {
        // Resolve existing paths directly via realpath() BEFORE any lexical collapsing,
        // matching POSIX kernel symlink-before-'..' resolution.
        if (realpath(cur.c_str(), rbuf)) {
            out_real = mcpsrv_collapse_lexical(rbuf);
            return true;
        }

        // Walk ancestors right-to-left, rejecting unresolvable/dangling symlinks.
        std::string probe = cur;
        std::vector<std::string> tail;
        bool resolved_ancestor = false;
        while (true) {
            struct stat lst {};
            if (lstat(probe.c_str(), &lst) == 0 && S_ISLNK(lst.st_mode)) {
                err_out = "Access denied: path traverses an unresolvable symlink";
                return false;
            }
            size_t sl = probe.find_last_of('/');
            if (sl == std::string::npos) break;
            std::string leaf = probe.substr(sl + 1);
            std::string parent = (sl == 0) ? "/" : probe.substr(0, sl);
            if (!leaf.empty()) tail.push_back(std::move(leaf));
            if (parent == probe) break;
            probe = std::move(parent);

            if (realpath(probe.c_str(), rbuf)) {
                std::string canon_anc = mcpsrv_collapse_lexical(rbuf);
                if (!mcpsrv_is_within_root(canon_anc, canon_ws)) {
                    err_out = "Access denied: path escapes workspace directory (" + cur + ")";
                    return false;
                }
                std::string rebuilt = canon_anc;
                for (auto it = tail.rbegin(); it != tail.rend(); ++it) {
                    if (rebuilt != "/") rebuilt.push_back('/');
                    rebuilt += *it;
                    // Ensure intermediate '..' segments never step outside canon_ws
                    // (prevents mkdir-outside-ws via ensure_parent_dirs on write).
                    std::string step_collapsed = mcpsrv_collapse_lexical(rebuilt);
                    if (!mcpsrv_is_within_root(step_collapsed, canon_ws)) {
                        err_out = "Access denied: path escapes workspace directory (" + cur + ")";
                        return false;
                    }
                    rebuilt = std::move(step_collapsed);
                }
                std::string next = mcpsrv_collapse_lexical(rebuilt);
                if (next == cur) {
                    out_real = std::move(next);
                    return true;
                }
                cur = std::move(next);
                resolved_ancestor = true;
                break;
            }
        }

        if (!resolved_ancestor) {
            err_out = "Access denied: unable to canonicalize target path";
            return false;
        }
    }

    err_out = "Access denied: path resolution exceeded maximum iterations";
    return false;
}

// Whether a path leads to the saved output of this session. Those files lie outside the workspace, but
// the client has got their paths in earlier answers.
static bool mcpsrv_is_saved_output(std::string_view path, const std::string& output_folder) {
    const std::string norm = normalize_slashes(std::string(path));
    char real[4096]{}, folder[4096]{};
    return !output_folder.empty() && mcpsrv_is_abs(norm) && realpath(norm.c_str(), real) &&
           realpath(output_folder.c_str(), folder) &&
           mcpsrv_is_within_root(mcpsrv_collapse_lexical(real), mcpsrv_collapse_lexical(folder));
}

static bool mcpsrv_validate_single_path(const std::string& workspace_dir,
                                        const std::string& output_folder,
                                        const std::string& tool_name,
                                        std::string_view raw_path,
                                        std::string& err_out) {
    if (raw_path.empty()) return true;
    if (raw_path.find('\0') != std::string_view::npos) {
        err_out = "Access denied: path contains NUL byte";
        return false;
    }
    if ((tool_name == "read" || tool_name == "grep" || tool_name == "glob") &&
        mcpsrv_is_saved_output(raw_path, output_folder)) {
        return true;
    }
    if (mcpsrv_is_windows() && raw_path.size() > 2 &&
        std::isalpha(static_cast<unsigned char>(raw_path[0])) && raw_path[1] == ':' &&
        raw_path[2] != '/' && raw_path[2] != '\\') {
        err_out = "Access denied: drive-relative paths are not allowed";
        return false;
    }

    std::string raw_norm = normalize_slashes(std::string(raw_path));
    std::string ws_collapsed = mcpsrv_collapse_lexical(workspace_dir);
    std::string canon_ws = ws_collapsed;
    {
        char wbuf[4096]{};
        if (realpath(ws_collapsed.c_str(), wbuf)) {
            canon_ws = mcpsrv_collapse_lexical(wbuf);
        }
    }

    // Permit /zip and /zip/... strictly for read-only `read`, only when the original
    // normalized path itself starts with /zip (prevents ../../../zip/... mismatch) AND
    // stays under /zip after collapsing '..'.
    std::string raw_collapsed = mcpsrv_collapse_lexical(raw_norm);
    if (raw_norm == "/zip" || raw_norm.starts_with("/zip/")) {
        if (raw_collapsed != "/zip" && !raw_collapsed.starts_with("/zip/")) {
            err_out = "Access denied: path escapes /zip (" + std::string(raw_path) + ")";
            return false;
        }
        if (tool_name != "read") {
            err_out = "Access denied: /zip paths are only permitted for read";
            return false;
        }
        std::string rel_zip = (raw_collapsed.size() > 5) ? raw_collapsed.substr(5) : "";
        if (is_sensitive_secret_path(rel_zip)) {
            err_out = "Access denied: sensitive path is blocked";
            return false;
        }
        return true;
    }

    // Build joined_raw WITHOUT collapsing '..' so realpath() resolves symlinks before '..'.
    std::string raw_win_norm = mcpsrv_norm_no_collapse(raw_norm);
    std::string joined_raw = mcpsrv_is_abs(raw_norm)
                                 ? raw_win_norm
                                 : mcpsrv_norm_no_collapse(join_path(ws_collapsed, raw_win_norm));
    std::string joined_collapsed = mcpsrv_collapse_lexical(joined_raw);

    std::string resolved_real;
    if (!mcpsrv_resolve_real_with_ancestors(joined_raw, canon_ws, resolved_real, err_out)) {
        return false;
    }

    if (!mcpsrv_is_within_root(resolved_real, canon_ws)) {
        err_out = "Access denied: path escapes workspace directory (" + std::string(raw_path) + ")";
        return false;
    }

    // Block sensitive paths case-insensitively on both the lexical path and the
    // canonical/symlink-resolved path (catches symlinks pointing to .env, .ENV, etc.).
    std::string rel_real = mcpsrv_rel_under_root(resolved_real, canon_ws);
    std::string rel_lex = mcpsrv_rel_under_root(joined_collapsed, ws_collapsed);
    if (is_sensitive_secret_path(rel_real) ||
        (!rel_lex.empty() && is_sensitive_secret_path(rel_lex)) ||
        (!mcpsrv_is_abs(raw_norm) && is_sensitive_secret_path(raw_norm)) ||
        is_own_secret_file(real_path(user_config_dir()).path, real_path(resolved_real).path)) {
        err_out = "Access denied: sensitive path is blocked (" + std::string(raw_path) + ")";
        return false;
    }

    return true;
}

static bool mcpsrv_validate_tool_args(const std::string& workspace_dir,
                                      const std::string& output_folder,
                                      const std::string& tool_name,
                                      const std::string& args_json,
                                      std::string& err_out) {
    bool is_file_tool = (tool_name == "read" || tool_name == "write" ||
                         tool_name == "edit" || tool_name == "glob" ||
                         tool_name == "grep");
    bool is_shell_tool = (tool_name == "shell");
    if (!is_file_tool && !is_shell_tool) return true;

    yyjson_doc* d = yyjson_read(args_json.c_str(), args_json.size(), 0);
    if (!d) return true;
    yyjson_val* root = yyjson_doc_get_root(d);
    if (!root || !yyjson_is_obj(root)) {
        yyjson_doc_free(d);
        return true;
    }

    bool ok = true;
    if (is_file_tool) {
        static const char* kPathKeys[] = {
            "path", "file_path", "filePath", "filename", "file", "absolute_path",
        };
        for (const char* key : kPathKeys) {
            yyjson_val* v = yyjson_obj_get(root, key);
            if (!v || !yyjson_is_str(v)) continue;
            const char* s = yyjson_get_str(v);
            size_t len = yyjson_get_len(v);
            if (!mcpsrv_validate_single_path(workspace_dir, output_folder, tool_name,
                                             std::string_view(s ? s : "", len), err_out)) {
                ok = false;
                break;
            }
        }
    } else if (is_shell_tool) {
        yyjson_val* v = yyjson_obj_get(root, "cwd");
        if (v && yyjson_is_str(v)) {
            const char* s = yyjson_get_str(v);
            size_t len = yyjson_get_len(v);
            ok = mcpsrv_validate_single_path(workspace_dir, output_folder, tool_name,
                                             std::string_view(s ? s : "", len), err_out);
        }
    }

    yyjson_doc_free(d);
    return ok;
}

static std::string mcpsrv_realpath_clean(const std::string& p) {
    char rbuf[4096]{};
    if (realpath(p.c_str(), rbuf)) {
        return mcpsrv_collapse_lexical(rbuf);
    }
    return "";
}

static std::string mcpsrv_find_git_root(const std::string& start_dir) {
    std::string cur = normalize_slashes(start_dir);
    while (cur.size() > 1 && cur.back() == '/') cur.pop_back();
    for (int depth = 0; depth < 64 && !cur.empty(); ++depth) {
        std::string git_p = join_path(cur, ".git");
        struct stat st {};
        if (stat(git_p.c_str(), &st) == 0 && (S_ISDIR(st.st_mode) || S_ISREG(st.st_mode))) {
            return cur;
        }
        size_t slash = cur.find_last_of('/');
        if (slash == std::string::npos || slash == 0) break;
        if (slash == 2 && cur[1] == ':') break;
        cur.resize(slash);
    }
    return normalize_slashes(start_dir);
}

// Validates that an overlay resource file (skill or instruction) resolves strictly
// within its allowed overlay root (or git discovery boundary for project instructions)
// and does not target a sensitive credential path.
bool mcpsrv_is_safe_overlay_resource(const OverlayFS* overlay,
                                     const std::string& workspace_dir,
                                     Layer layer,
                                     const std::string& source_path,
                                     bool is_instruction = false) {
    if (source_path.empty()) return false;
    std::string norm = mcpsrv_norm_no_collapse(source_path);
    std::string collapsed = mcpsrv_collapse_lexical(norm);
    if (layer == Layer::Zip) {
        return (norm == "/zip" || norm.starts_with("/zip/")) &&
               (collapsed == "/zip" || collapsed.starts_with("/zip/")) &&
               !is_sensitive_secret_path(collapsed);
    }
    std::string real_p = mcpsrv_realpath_clean(source_path);
    if (real_p.empty()) return false;
    if (is_sensitive_secret_path(real_p)) return false;

    std::vector<std::string> allowed_roots;
    if (layer == Layer::Project) {
        if (overlay && !overlay->project_skills_root().empty()) {
            std::string r = mcpsrv_realpath_clean(overlay->project_skills_root());
            if (!r.empty()) allowed_roots.push_back(std::move(r));
        }
        if (!workspace_dir.empty()) {
            std::string r = mcpsrv_realpath_clean(workspace_dir);
            if (!r.empty()) allowed_roots.push_back(r);
            if (is_instruction) {
                std::string gr1 = mcpsrv_realpath_clean(mcpsrv_find_git_root(workspace_dir));
                if (!gr1.empty()) allowed_roots.push_back(std::move(gr1));
                if (!r.empty()) {
                    std::string gr2 = mcpsrv_realpath_clean(mcpsrv_find_git_root(r));
                    if (!gr2.empty()) allowed_roots.push_back(std::move(gr2));
                }
            }
        }
    } else if (layer == Layer::User) {
        if (overlay && !overlay->user_root().empty()) {
            std::string r = mcpsrv_realpath_clean(overlay->user_root());
            if (!r.empty()) allowed_roots.push_back(std::move(r));
        }
    } else {
        if (!workspace_dir.empty()) {
            std::string r = mcpsrv_realpath_clean(workspace_dir);
            if (!r.empty()) allowed_roots.push_back(std::move(r));
        }
    }
    for (const auto& root : allowed_roots) {
        if (!root.empty() && mcpsrv_is_within_root(real_p, root)) {
            return true;
        }
    }
    return false;
}

}  // namespace mcpsrv

void apply_mcp_server_baseline_rules(PermissionEngine& perms,
                                     const std::string& /*workspace_dir*/,
                                     ApprovalMode approval_mode) {
    // Explicit Deny rules for sensitive secrets so even --yolo cannot read/mutate them via serve-mcp.
    static const char* kSensitiveTargets[] = {
        "**/.env",
        "**/.env*",
        ".env",
        ".env*",
        "**/.ssh",
        "**/.ssh/**",
        ".ssh",
        ".ssh/**",
        "**/.aws",
        "**/.aws/**",
        ".aws",
        ".aws/**",
        "**/.gnupg",
        "**/.gnupg/**",
        ".gnupg",
        ".gnupg/**",
        "**/.kube",
        "**/.kube/**",
        ".kube",
        ".kube/**",
        "**/.docker",
        "**/.docker/**",
        ".docker",
        ".docker/**",
        "**/id_rsa*",
        "**/id_ed25519*",
        "**/id_ecdsa*",
        "**/id_dsa*",
        "**/*.key",
        "**/*.pem",
        "**/*.p12",
        "**/*.pfx",
        "**/*.gpg",
        "**/*.kdbx",
        "**/*.jks",
        "**/*.keystore",
        "**/.netrc",
        "**/.npmrc",
        "**/.pypirc",
        "**/.git-credentials",
        "**/.proteus/config.json",
        "**/.proteus/mcp.json",
        "**/.proteus/trust.json",
        "**/.proteus/state.db*",
    };
    static const char* kFileTools[] = {"read", "write", "edit", "glob", "grep"};
    for (const char* tool : kFileTools) {
        for (const char* pat : kSensitiveTargets) {
            perms.add_rule({PermissionEffect::Deny, tool, pat, "serve_mcp_default"});
        }
    }
    // In Auto mode, allow the QuickJS-NG sandbox itself; every nested tools.* call
    // still passes through dispatch_tool() (read-only, allowlist, hooks, permissions, audit).
    if (approval_mode == ApprovalMode::Auto) {
        perms.add_rule({PermissionEffect::Allow, "code_exec", "", "default"});
    }
}

McpServer::McpServer(McpServerOptions opts,
                     const OverlayFS* overlay,
                     const HttpClient* http,
                     PermissionEngine* permissions,
                     Store* store,
                     HookEngine* hooks)
    : opts_(std::move(opts)),
      overlay_(overlay),
      http_(http),
      permissions_(permissions),
      store_(store),
      hooks_(hooks) {
    shell_tasks_.set_tracker(&bg_tracker_);
    session_tag_ = generate_session_tag();
    session_id_ = generate_id("ses");
    if (store_) session_lock_ = store_->lock_session(session_id_).value.value_or(nullptr);
    if (opts_.enable_feedback) {
        spill_dir_ = new_output_folder(session_id_);
        if (permissions_) permissions_->add_readable_dir(spill_dir_);
    }
}

McpServer::~McpServer() { shell_tasks_.delete_folder(spill_dir_); }

bool McpServer::is_tool_exposed(std::string_view name) const {
    if (name.empty()) return false;
    if (mcpsrv::mcpsrv_vec_contains(opts_.disable_tools, name)) return false;
    if (mcpsrv::mcpsrv_is_code_mode_tool(name) && !opts_.enable_code_exec) return false;
    if (mcpsrv::mcpsrv_is_shell_tool(name) && !opts_.enable_shell) return false;
    bool effective_read_only = opts_.read_only || (permissions_ && permissions_->read_only());
    if (effective_read_only &&
        (mcpsrv::mcpsrv_is_mutation_tool(name) || mcpsrv::mcpsrv_is_shell_tool(name))) {
        return false;
    }
    if (permissions_ && mcpsrv::mcpsrv_vec_contains(permissions_->disabled_tools(), name)) {
        return false;
    }
    if (name == "subagent" || name == "update_steps") return false;

    if (!opts_.expose_tools.empty()) {
        return mcpsrv::mcpsrv_vec_contains(opts_.expose_tools, name);
    }
    return mcpsrv::mcpsrv_is_default_tool(name) ||
           (opts_.enable_shell && mcpsrv::mcpsrv_is_shell_tool(name));
}

// Nobody can be asked here, and a shell needs more than a rule: see dispatch_tool().
bool McpServer::can_work(const std::string& name) const {
    if (mcpsrv::mcpsrv_is_shell_tool(name) && !(permissions_ && permissions_->yolo())) return false;
    return !permissions_ || permissions_->can_allow(name);
}

std::string McpServer::start_notice() const {
    if (permissions_ && permissions_->yolo()) return "";
    std::string names;
    for (const auto& spec : exposed_tool_specs(/*also_useless=*/true)) {
        if (!can_work(spec.name) && !spec.name.starts_with("shell_")) names += (names.empty() ? "" : ", ") + spec.name;
    }
    return names.empty() ? "" : "Not offered: " + names + ". They need approval, and there is nobody to ask. --yolo allows them.";
}

std::vector<ToolSpec> McpServer::exposed_tool_specs(bool also_useless) const {
    std::vector<ToolSpec> candidates = builtin_tool_specs(opts_.shell);
    if (opts_.enable_code_exec) {
        for (auto& cm : code_mode_tool_specs()) {
            candidates.push_back(std::move(cm));
        }
    }
    if (hooks_) {
        for (auto& pt : hooks_->plugin_tool_specs()) {
            candidates.push_back(std::move(pt));
        }
    }

    std::vector<ToolSpec> out;
    for (auto& spec : candidates) {
        if (is_tool_exposed(spec.name) && (also_useless || can_work(spec.name))) {
            out.push_back(std::move(spec));
        }
    }
    return out;
}

ToolExecutionResult McpServer::dispatch_tool(const std::string& name,
                                             const std::string& args_json,
                                             const std::string& parent_call_id) {
    int64_t t0 = unix_now_ms();
    std::string effective_args = args_json.empty() ? "{}" : args_json;

    auto log_audit_entry = [&](const std::string& call_id,
                               const std::string& decision,
                               const ToolExecutionResult& res) {
        if (!store_ || !store_->is_open() || session_id_.empty()) return;
        ToolAuditRecord aud;
        aud.id = call_id;
        aud.session_id = session_id_;
        aud.parent_call_id = parent_call_id;
        aud.tool_name = name;
        aud.args_json = effective_args;
        aud.decision = decision;
        aud.duration_ms = unix_now_ms() - t0;
        aud.result_summary = utf8_prefix(res.output, 512);
        aud.is_error = res.is_error;
        (void)store_->log_tool_audit(aud);
    };

    if (!is_tool_exposed(name)) {
        std::string reason;
        bool effective_read_only = opts_.read_only || (permissions_ && permissions_->read_only());
        if (effective_read_only &&
            (mcpsrv::mcpsrv_is_mutation_tool(name) || mcpsrv::mcpsrv_is_shell_tool(name))) {
            reason = opts_.read_only
                         ? ("Tool '" + name + "' is blocked in --read-only mode.")
                         : ("Tool '" + name + "' is blocked by locked read-only policy.");
        } else if (permissions_ &&
                   mcpsrv::mcpsrv_vec_contains(permissions_->disabled_tools(), name)) {
            reason = "Tool '" + name + "' is disabled by locked Apparatus policy.";
        } else if (mcpsrv::mcpsrv_is_shell_tool(name) && !opts_.enable_shell) {
            reason = "Tool '" + name + "' is disabled (start serve-mcp with --allow-shell to enable).";
        } else if (mcpsrv::mcpsrv_vec_contains(opts_.disable_tools, name)) {
            reason = "Tool '" + name + "' is disabled by --disable-tool.";
        } else {
            reason = "Tool '" + name + "' is not exposed by this MCP server.";
        }
        ToolExecutionResult denied{reason, true, "", "deny"};
        log_audit_entry(generate_id("tc"), "deny", denied);
        return denied;
    }

    std::string hook_cwd = opts_.workspace_dir;
    if (name == "shell") {
        if (yyjson_doc* sd = yyjson_read(effective_args.c_str(), effective_args.size(), 0)) {
            std::string arg_cwd = json_str(yyjson_doc_get_root(sd), "cwd");
            yyjson_doc_free(sd);
            if (!arg_cwd.empty()) {
                hook_cwd = resolve_workspace_path(opts_.workspace_dir, arg_cwd);
            }
        }
    }

    // 1. PreToolUse hooks
    bool force_ask = false;
    std::string force_ask_reason;
    if (hooks_) {
        std::string payload = mcpsrv::mcpsrv_make_hook_payload(
            session_id_, name, effective_args, "", false, parent_call_id, hook_cwd);
        auto ho = hooks_->fire(HookEvent::PreToolUse, payload, name);
        if (ho.updated_input.has_value()) {
            effective_args = *ho.updated_input;
        }
        if (ho.action == HookAction::Deny) {
            ToolExecutionResult denied{"Blocked by PreToolUse hook: " + ho.reason, true, "", "deny"};
            log_audit_entry(generate_id("tc"), "deny", denied);
            return denied;
        }
        if (ho.action == HookAction::Ask) {
            force_ask = true;
            force_ask_reason = ho.reason;
        }
    }

    auto apply_post_hook = [&](ToolExecutionResult res) {
        if (hooks_) {
            std::string payload = mcpsrv::mcpsrv_make_hook_payload(
                session_id_, name, effective_args, res.output, res.is_error, parent_call_id, hook_cwd);
            auto ho = hooks_->fire(HookEvent::PostToolUse, payload, name);
            if (ho.updated_output.has_value()) {
                res.output = *ho.updated_output;
            }
            if (!ho.extra_context.empty()) {
                if (!res.output.empty()) res.output += "\n\n";
                res.output += ho.extra_context;
            }
        }
        return res;
    };

    // Never prompt interactively on stdio in MCP server mode; fail closed unless --yolo.
    if (force_ask && !(permissions_ && permissions_->yolo())) {
        std::string msg = "Blocked by PreToolUse hook (ask in non-interactive serve-mcp): " +
                          force_ask_reason;
        ToolExecutionResult denied{msg, true, "", "deny"};
        log_audit_entry(generate_id("tc"), "deny", denied);
        return denied;
    }

    // 2. Code Mode tools: tool_search & code_exec
    if (name == "tool_search") {
        if (permissions_) {
            PermissionRequest preq{"tool_search", "tools", "Search exposed MCP tools", effective_args};
            auto dec = permissions_->check(preq);
            if (!dec.allowed) {
                ToolExecutionResult denied{"Permission denied: " + dec.reason, true, "", dec.decision_label};
                log_audit_entry(generate_id("tc"), dec.decision_label, denied);
                return denied;
            }
        }
        yyjson_doc* d = yyjson_read(effective_args.c_str(), effective_args.size(), 0);
        std::string query = d ? json_str(yyjson_doc_get_root(d), "query") : "";
        std::string server = d ? json_str(yyjson_doc_get_root(d), "server") : "";
        int max_res = d ? static_cast<int>(json_i64(yyjson_doc_get_root(d), "max_results", 15)) : 15;
        const bool verbose = d && json_bool(yyjson_doc_get_root(d), "verbose");
        if (d) yyjson_doc_free(d);

        std::string decls = search_tools_ts_declarations(
            exposed_tool_specs(), {}, query, server, max_res, verbose);
        ToolExecutionResult res{std::move(decls), false, "", "allow"};
        log_audit_entry(generate_id("tc"), "allow", res);
        return apply_post_hook(std::move(res));
    }

    if (name == "code_exec") {
        std::string call_id = generate_id("ce");
        std::string decision_label = "allow";
        if (permissions_) {
            PermissionRequest preq{"code_exec", "quickjs-ng", "Execute Code Mode script", effective_args};
            auto dec = permissions_->check(preq);
            decision_label = dec.decision_label;
            if (!dec.allowed) {
                ToolExecutionResult denied{"Permission denied: " + dec.reason, true, "", decision_label};
                log_audit_entry(call_id, decision_label, denied);
                return denied;
            }
        }

        yyjson_doc* d = yyjson_read(effective_args.c_str(), effective_args.size(), 0);
        std::string code = d ? json_str(yyjson_doc_get_root(d), "code") : "";
        int timeout_ms = d ? static_cast<int>(json_i64(yyjson_doc_get_root(d), "timeout_ms", 30000)) : 30000;
        if (d) yyjson_doc_free(d);
        if (code.empty()) {
            ToolExecutionResult err{"Error: code_exec requires 'code'", true, "", decision_label};
            log_audit_entry(call_id, decision_label, err);
            return err;
        }
        if (timeout_ms < 200) timeout_ms = 200;
        if (timeout_ms > 120000) timeout_ms = 120000;

        CodeModeOptions cm_opts;
        cm_opts.timeout_ms = timeout_ms;
        CodeModeEngine engine(
            store_, nullptr,
            [this](const std::string& nested_tool,
                   const std::string& nested_args,
                   const std::string& parent_id,
                   const std::function<bool()>& /*script_is_over*/) {
                return dispatch_tool(nested_tool, nested_args, parent_id);
            });
        auto cm = engine.execute(code, session_id_, call_id, cm_opts);
        ToolExecutionResult res{std::move(cm.output), cm.is_error, "", decision_label};
        log_audit_entry(call_id, decision_label, res);
        return apply_post_hook(std::move(res));
    }

    // 3. Plugin-registered JS tools
    if (hooks_ && hooks_->has_plugin_tool(name)) {
        std::string decision_label = "allow";
        if (permissions_) {
            PermissionRequest preq{name, "plugin", "Execute plugin tool " + name, effective_args};
            auto dec = permissions_->check(preq);
            decision_label = dec.decision_label;
            if (!dec.allowed) {
                ToolExecutionResult denied{"Permission denied: " + dec.reason, true, "", decision_label};
                log_audit_entry(generate_id("tc"), decision_label, denied);
                return denied;
            }
        }
        ToolExecutionResult res = hooks_->execute_plugin_tool(name, effective_args);
        log_audit_entry(generate_id("tc"), decision_label, res);
        return apply_post_hook(std::move(res));
    }

    // Enforce workspace escape and case-insensitive sensitive-file protection
    // AFTER PreToolUse updatedInput rewriting (applies across all modes including --yolo).
    {
        std::string path_err;
        if (!mcpsrv::mcpsrv_validate_tool_args(opts_.workspace_dir, spill_dir_, name, effective_args, path_err)) {
            ToolExecutionResult denied{std::move(path_err), true, "", "deny"};
            log_audit_entry(generate_id("tc"), "deny", denied);
            return denied;
        }
    }

    // In non-interactive serve-mcp, shell commands require explicit --yolo (or --mode yolo)
    // so read-only shell commands (e.g. `cat ~/.kube/config`) cannot bypass workspace/secret bounds.
    if (name == "shell" && !(permissions_ && permissions_->yolo())) {
        ToolExecutionResult denied{
            "Permission denied: shell in non-interactive serve-mcp requires --yolo (or --mode yolo)",
            true, "", "deny"};
        log_audit_entry(generate_id("tc"), "deny", denied);
        return denied;
    }

    // 4. Built-in pure-C++ coding tools (execute_builtin_tool handles permissions + tool_audit)
    ToolRuntime rt;
    rt.workspace_dir = opts_.workspace_dir;
    rt.overlay = overlay_;
    rt.http = http_;
    rt.permissions = permissions_;
    rt.store = store_;
    rt.shell_tasks = &shell_tasks_;
    rt.bg_tracker = &bg_tracker_;
    rt.session_id = session_id_;
    rt.read_ledger = opts_.enable_feedback ? &read_ledger_ : nullptr;
    rt.syntax_checker = opts_.enable_feedback ? &syntax_checker_ : nullptr;
    rt.spill_dir = spill_dir_;
    rt.session_tag = session_tag_;
    rt.shell = opts_.shell;
    rt.enable_feedback = opts_.enable_feedback;
    rt.exclude_sensitive_files = true;
    rt.insecure_skip_verify = opts_.insecure_skip_verify;
    rt.has_tool = [this](std::string_view tool) { return is_tool_exposed(tool); };

    ToolExecutionResult res = execute_builtin_tool(rt, name, effective_args, parent_call_id);
    if (opts_.enable_feedback && !session_tag_.empty() &&
        name != "write" && name != "edit" &&
        !res.output.starts_with("<proteus-note " + session_tag_ + ">")) {
        res.output = strip_spoofed_tags(res.output, session_tag_);
    }
    return apply_post_hook(std::move(res));
}

std::string McpServer::handle_initialize(std::string_view id_json, yyjson_val* params) {
    std::string client_ver = params ? json_str(params, "protocolVersion") : "";
    std::string proto = mcpsrv::mcpsrv_negotiate_protocol(client_ver);

    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);

    yyjson_mut_obj_add_strcpy(doc, root, "protocolVersion", proto.c_str());

    yyjson_mut_val* caps = yyjson_mut_obj(doc);
    yyjson_mut_obj_add_val(doc, caps, "tools", yyjson_mut_obj(doc));
    if (opts_.enable_resources) {
        yyjson_mut_obj_add_val(doc, caps, "resources", yyjson_mut_obj(doc));
    }
    yyjson_mut_obj_add_val(doc, root, "capabilities", caps);

    yyjson_mut_val* sinfo = yyjson_mut_obj(doc);
    yyjson_mut_obj_add_strcpy(doc, sinfo, "name", opts_.server_name.c_str());
    yyjson_mut_obj_add_strcpy(doc, sinfo, "version",
                              opts_.server_version.empty() ? kVersion : opts_.server_version.c_str());
    yyjson_mut_obj_add_val(doc, root, "serverInfo", sinfo);

    std::string result_json = serialize_mut(doc);
    yyjson_mut_doc_free(doc);
    initialized_ = true;
    return mcpsrv::mcpsrv_jsonrpc_result(id_json, result_json);
}

std::string McpServer::handle_ping(std::string_view id_json) {
    return mcpsrv::mcpsrv_jsonrpc_result(id_json, "{}");
}

std::string McpServer::handle_tools_list(std::string_view id_json) {
    auto specs = exposed_tool_specs();
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);

    yyjson_mut_val* tools = yyjson_mut_arr(doc);
    for (const auto& sp : specs) {
        yyjson_mut_val* item = yyjson_mut_obj(doc);
        yyjson_mut_obj_add_strcpy(doc, item, "name", sp.name.c_str());
        yyjson_mut_obj_add_strcpy(doc, item, "description", sp.description.c_str());

        yyjson_doc* sch_doc = yyjson_read(sp.input_schema_json.c_str(),
                                          sp.input_schema_json.size(), 0);
        if (sch_doc) {
            yyjson_mut_val* sch_copy = yyjson_val_mut_copy(doc, yyjson_doc_get_root(sch_doc));
            if (sch_copy) {
                yyjson_mut_obj_add_val(doc, item, "inputSchema", sch_copy);
            }
            yyjson_doc_free(sch_doc);
        } else {
            yyjson_mut_val* fallback = yyjson_mut_obj(doc);
            yyjson_mut_obj_add_str(doc, fallback, "type", "object");
            yyjson_mut_obj_add_val(doc, fallback, "properties", yyjson_mut_obj(doc));
            yyjson_mut_obj_add_val(doc, item, "inputSchema", fallback);
        }
        yyjson_mut_arr_append(tools, item);
    }
    yyjson_mut_obj_add_val(doc, root, "tools", tools);

    std::string result_json = serialize_mut(doc);
    yyjson_mut_doc_free(doc);
    return mcpsrv::mcpsrv_jsonrpc_result(id_json, result_json);
}

std::string McpServer::handle_tools_call(std::string_view id_json, yyjson_val* params) {
    if (!params || !yyjson_is_obj(params)) {
        return mcpsrv::mcpsrv_jsonrpc_error(id_json, -32602, "Invalid params: expected object");
    }
    std::string tool_name = json_str(params, "name");
    if (tool_name.empty()) {
        return mcpsrv::mcpsrv_jsonrpc_error(id_json, -32602, "Invalid params: missing tool 'name'");
    }

    std::string args_json = "{}";
    yyjson_val* args_val = yyjson_obj_get(params, "arguments");
    if (args_val && !yyjson_is_null(args_val)) {
        if (!yyjson_is_obj(args_val)) {
            return mcpsrv::mcpsrv_jsonrpc_error(id_json, -32602,
                                                "Invalid params: 'arguments' must be an object");
        }
        args_json = mcpsrv::mcpsrv_val_to_json(args_val);
    }

    // The session gets its row with the first call.
    if (!session_saved_ && store_ && store_->is_open()) {
        session_saved_ = store_->create_session(opts_.workspace_dir, "mcp-server", opts_.server_name, "serve-mcp", "", session_id_).ok();
    }
    ToolExecutionResult res = dispatch_tool(tool_name, args_json, "");

    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);

    yyjson_mut_val* content = yyjson_mut_arr(doc);
    yyjson_mut_val* part = yyjson_mut_obj(doc);
    yyjson_mut_obj_add_str(doc, part, "type", "text");
    yyjson_mut_obj_add_strcpy(doc, part, "text", res.output.c_str());
    yyjson_mut_arr_append(content, part);
    yyjson_mut_obj_add_val(doc, root, "content", content);
    yyjson_mut_obj_add_bool(doc, root, "isError", res.is_error);

    std::string result_json = serialize_mut(doc);
    yyjson_mut_doc_free(doc);
    return mcpsrv::mcpsrv_jsonrpc_result(id_json, result_json);
}

std::string McpServer::handle_resources_list(std::string_view id_json) {
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_val* resources = yyjson_mut_arr(doc);

    if (overlay_) {
        auto skills = overlay_->list_skills();
        for (const auto& s : skills) {
            if (!mcpsrv::mcpsrv_is_safe_overlay_resource(overlay_, opts_.workspace_dir, s.layer,
                                                         s.skill_md_path)) {
                continue;
            }
            std::string uri = "proteus://skill/" + s.name;
            yyjson_mut_val* item = yyjson_mut_obj(doc);
            yyjson_mut_obj_add_strcpy(doc, item, "uri", uri.c_str());
            yyjson_mut_obj_add_strcpy(doc, item, "name", s.name.c_str());
            if (!s.description.empty()) {
                yyjson_mut_obj_add_strcpy(doc, item, "description", s.description.c_str());
            }
            yyjson_mut_obj_add_str(doc, item, "mimeType", "text/markdown");
            yyjson_mut_arr_append(resources, item);
        }
    }

    {
        yyjson_mut_val* item = yyjson_mut_obj(doc);
        yyjson_mut_obj_add_str(doc, item, "uri", "proteus://instructions");
        yyjson_mut_obj_add_str(doc, item, "name", "instructions");
        yyjson_mut_obj_add_str(doc, item, "description", "Discovered AGENTS.md / CLAUDE.md files");
        yyjson_mut_obj_add_str(doc, item, "mimeType", "text/markdown");
        yyjson_mut_arr_append(resources, item);
    }

    {
        yyjson_mut_val* item = yyjson_mut_obj(doc);
        yyjson_mut_obj_add_str(doc, item, "uri", "proteus://config");
        yyjson_mut_obj_add_str(doc, item, "name", "config");
        yyjson_mut_obj_add_str(doc, item, "description", "Redacted effective Proteus configuration");
        yyjson_mut_obj_add_str(doc, item, "mimeType", "application/json");
        yyjson_mut_arr_append(resources, item);
    }

    yyjson_mut_obj_add_val(doc, root, "resources", resources);
    std::string result_json = serialize_mut(doc);
    yyjson_mut_doc_free(doc);
    return mcpsrv::mcpsrv_jsonrpc_result(id_json, result_json);
}

std::string McpServer::handle_resources_read(std::string_view id_json, yyjson_val* params) {
    if (!params || !yyjson_is_obj(params)) {
        return mcpsrv::mcpsrv_jsonrpc_error(id_json, -32602, "Invalid params: expected object");
    }
    std::string uri = json_str(params, "uri");
    if (uri.empty()) {
        return mcpsrv::mcpsrv_jsonrpc_error(id_json, -32602, "Invalid params: missing 'uri'");
    }

    std::string text;
    std::string mime = "text/plain";
    bool found = false;

    if (uri == "proteus://config") {
        text = mcpsrv::mcpsrv_build_redacted_config(overlay_, opts_);
        mime = "application/json";
        found = true;
    } else if (uri == "proteus://instructions") {
        mime = "text/markdown";
        found = true;
        if (overlay_) {
            auto files = overlay_->load_instruction_files(opts_.workspace_dir);
            for (const auto& f : files) {
                if (!mcpsrv::mcpsrv_is_safe_overlay_resource(overlay_, opts_.workspace_dir,
                                                             f.layer, f.resolved_path,
                                                             /*is_instruction=*/true)) {
                    continue;
                }
                if (!text.empty()) text += "\n\n---\n\n";
                text += "## " + f.resolved_path + "\n\n" + f.content;
            }
        }
    } else if (uri.starts_with("proteus://skill/")) {
        std::string skill_name = uri.substr(std::strlen("proteus://skill/"));
        if (overlay_) {
            auto skills = overlay_->list_skills();
            for (const auto& s : skills) {
                if (s.name == skill_name) {
                    if (!mcpsrv::mcpsrv_is_safe_overlay_resource(overlay_, opts_.workspace_dir,
                                                                 s.layer, s.skill_md_path)) {
                        break;
                    }
                    mime = "text/markdown";
                    text = "---\nname: " + s.name + "\n";
                    if (!s.description.empty()) text += "description: " + s.description + "\n";
                    if (!s.version.empty()) text += "version: " + s.version + "\n";
                    text += "layer: " + std::string(layer_name(s.layer)) + "\n---\n\n" + s.body;
                    found = true;
                    break;
                }
            }
        }
    }

    if (!found) {
        return mcpsrv::mcpsrv_jsonrpc_error(id_json, -32002, "Resource not found: " + uri);
    }

    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);

    yyjson_mut_val* contents = yyjson_mut_arr(doc);
    yyjson_mut_val* part = yyjson_mut_obj(doc);
    yyjson_mut_obj_add_strcpy(doc, part, "uri", uri.c_str());
    yyjson_mut_obj_add_strcpy(doc, part, "mimeType", mime.c_str());
    yyjson_mut_obj_add_strcpy(doc, part, "text", text.c_str());
    yyjson_mut_arr_append(contents, part);
    yyjson_mut_obj_add_val(doc, root, "contents", contents);

    std::string result_json = serialize_mut(doc);
    yyjson_mut_doc_free(doc);
    return mcpsrv::mcpsrv_jsonrpc_result(id_json, result_json);
}

std::string McpServer::handle_message_json(std::string_view json_line) {
    std::string trimmed = trim(json_line);
    if (trimmed.empty()) return "";
    if (trimmed.size() > mcpsrv::kMaxLineBytes) {
        return mcpsrv::mcpsrv_jsonrpc_error("null", -32600,
                                            "Invalid Request: message exceeds 16 MiB limit");
    }

    yyjson_doc* doc = yyjson_read(trimmed.data(), trimmed.size(), 0);
    if (!doc) {
        return mcpsrv::mcpsrv_jsonrpc_error("null", -32700, "Parse error");
    }

    yyjson_val* root = yyjson_doc_get_root(doc);
    if (!root || !yyjson_is_obj(root)) {
        yyjson_doc_free(doc);
        return mcpsrv::mcpsrv_jsonrpc_error("null", -32600,
                                            "Invalid Request: expected JSON object");
    }

    yyjson_val* id_val = yyjson_obj_get(root, "id");
    bool has_id = (id_val != nullptr);
    std::string id_json = has_id ? mcpsrv::mcpsrv_val_to_json(id_val) : "null";

    yyjson_val* method_val = yyjson_obj_get(root, "method");
    if (!method_val || !yyjson_is_str(method_val)) {
        yyjson_doc_free(doc);
        return mcpsrv::mcpsrv_jsonrpc_error(id_json, -32600,
                                            "Invalid Request: missing string 'method'");
    }

    std::string method = yyjson_get_str(method_val);
    yyjson_val* params = yyjson_obj_get(root, "params");

    // Notifications carry no `id` and never emit a JSON-RPC response.
    if (!has_id) {
        yyjson_doc_free(doc);
        return "";
    }

    std::string reply;
    if (method == "initialize") {
        reply = handle_initialize(id_json, params);
    } else if (method == "ping") {
        reply = handle_ping(id_json);
    } else if (method == "tools/list") {
        reply = handle_tools_list(id_json);
    } else if (method == "tools/call") {
        reply = handle_tools_call(id_json, params);
    } else if (method == "resources/list") {
        if (!opts_.enable_resources) {
            reply = mcpsrv::mcpsrv_jsonrpc_error(id_json, -32601, "Method not found: " + method);
        } else {
            reply = handle_resources_list(id_json);
        }
    } else if (method == "resources/read") {
        if (!opts_.enable_resources) {
            reply = mcpsrv::mcpsrv_jsonrpc_error(id_json, -32601, "Method not found: " + method);
        } else {
            reply = handle_resources_read(id_json, params);
        }
    } else {
        reply = mcpsrv::mcpsrv_jsonrpc_error(id_json, -32601, "Method not found: " + method);
    }

    yyjson_doc_free(doc);
    return reply;
}

Status McpServer::serve_stdio(int in_fd, int out_fd, const std::function<bool()>& should_stop) {
    if (in_fd < 0 || out_fd < 0) {
        return Status::Err("Invalid stdio file descriptor for McpServer");
    }

    auto emit_line = [&](const std::string& resp) -> Status {
        if (resp.empty()) return Status::Ok();
        std::lock_guard<std::mutex> lk(out_mu_);
        std::string framed;
        framed.reserve(resp.size() + 1);
        framed += resp;
        framed.push_back('\n');
        return mcpsrv::mcpsrv_write_all(out_fd, framed.data(), framed.size());
    };

    auto process_line = [&](std::string& line_buf, bool& oversized) -> Status {
        if (oversized) {
            oversized = false;
            line_buf.clear();
            return emit_line(mcpsrv::mcpsrv_jsonrpc_error(
                "null", -32600, "Invalid Request: line exceeds 16 MiB limit"));
        }
        if (!line_buf.empty() && line_buf.back() == '\r') {
            line_buf.pop_back();
        }
        std::string resp = handle_message_json(line_buf);
        line_buf.clear();
        return emit_line(resp);
    };

    std::string line_buf;
    bool oversized = false;
    char buf[4096];

    // On Windows (or when no should_stop callback is supplied), Cosmopolitan's poll()
    // can return POLLNVAL/0 indefinitely on redirected files, NUL, or anonymous stdin pipes.
    // Use direct blocking read() when !should_stop || Windows, and break on POLLNVAL otherwise.
    const bool use_poll = static_cast<bool>(should_stop) && !mcpsrv::mcpsrv_is_windows();
    while (!should_stop || !should_stop()) {
        if (use_poll) {
            struct pollfd pfd {};
            pfd.fd = in_fd;
            pfd.events = POLLIN;
            int pr = poll(&pfd, 1, 50);
            if (pr == 0) continue;
            if (pr < 0) {
                if (errno == EINTR) continue;
                return Status::Err(std::string("MCP server poll() failed: ") + std::strerror(errno));
            }
            if (pfd.revents & POLLNVAL) {
                break;
            }
            if (!(pfd.revents & (POLLIN | POLLHUP | POLLERR))) continue;
        }

        ssize_t n = read(in_fd, buf, sizeof(buf));
        if (n > 0) {
            for (ssize_t i = 0; i < n; ++i) {
                char c = buf[i];
                if (c == '\n') {
                    Status st = process_line(line_buf, oversized);
                    if (!st.ok()) return st;
                } else if (!oversized) {
                    if (line_buf.size() >= mcpsrv::kMaxLineBytes) {
                        oversized = true;
                        line_buf.clear();
                    } else {
                        line_buf.push_back(c);
                    }
                }
            }
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && errno == EAGAIN) {
            continue;
        } else {
            break;
        }
    }

    // Flush a final unterminated line (or oversized error) on EOF.
    if (oversized || !line_buf.empty()) {
        Status st = process_line(line_buf, oversized);
        if (!st.ok()) return st;
    }
    return Status::Ok();
}

}  // namespace proteus
