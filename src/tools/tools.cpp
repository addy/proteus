#include "tools/tools.hpp"

#include "core/bg_tracker.hpp"
#include "core/process_util.hpp"
#include "core/replay.hpp"
#include "core/utf8.hpp"
#include "libregexp.h"
#include "llm/provider_auth.hpp"
#include "quickjs.h"
#include "core/json_compact.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <initializer_list>
#include <poll.h>
#include <set>
#include <signal.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <unordered_set>
#include <utility>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#endif

extern char** environ;

namespace proteus {

namespace {

static std::string json_get_str(yyjson_val* obj, const char* key, const char* def = "") {
    if (!obj) return def;
    yyjson_val* v = yyjson_obj_get(obj, key);
    return yyjson_is_str(v) ? yyjson_get_str(v) : def;
}

static bool json_has_str_alias(yyjson_val* obj, std::initializer_list<const char*> keys) {
    if (!obj || !yyjson_is_obj(obj)) return false;
    for (const char* k : keys) {
        yyjson_val* v = yyjson_obj_get(obj, k);
        if (yyjson_is_str(v)) return true;
    }
    return false;
}

static std::string json_get_str_alias(yyjson_val* obj,
                                      std::initializer_list<const char*> keys,
                                      const char* def = "") {
    if (!obj || !yyjson_is_obj(obj)) return def;
    for (const char* k : keys) {
        yyjson_val* v = yyjson_obj_get(obj, k);
        if (yyjson_is_str(v)) return yyjson_get_str(v);
    }
    return def;
}

static bool json_parse_number(yyjson_val* v, double& out) {
    if (!v) return false;
    if (yyjson_is_sint(v)) {
        out = static_cast<double>(yyjson_get_sint(v));
        return true;
    }
    if (yyjson_is_uint(v)) {
        out = static_cast<double>(yyjson_get_uint(v));
        return true;
    }
    if (yyjson_is_real(v)) {
        double d = yyjson_get_real(v);
        if (!std::isfinite(d)) return false;
        out = d;
        return true;
    }
    if (yyjson_is_str(v)) {
        const char* s = yyjson_get_str(v);
        if (!s || *s == '\0') return false;
        char* end = nullptr;
        errno = 0;
        double d = std::strtod(s, &end);
        while (end && std::isspace(static_cast<unsigned char>(*end))) ++end;
        if (errno == 0 && end && end != s && *end == '\0' && std::isfinite(d)) {
            out = d;
            return true;
        }
    }
    return false;
}

static int64_t json_get_i64(yyjson_val* obj, const char* key, int64_t def = 0) {
    if (!obj) return def;
    yyjson_val* v = yyjson_obj_get(obj, key);
    if (yyjson_is_sint(v)) return yyjson_get_sint(v);
    if (yyjson_is_uint(v)) return static_cast<int64_t>(yyjson_get_uint(v));
    return def;
}

static int64_t json_get_i64_alias(yyjson_val* obj,
                                  std::initializer_list<const char*> keys,
                                  int64_t def = 0) {
    if (!obj || !yyjson_is_obj(obj)) return def;
    for (const char* k : keys) {
        yyjson_val* v = yyjson_obj_get(obj, k);
        if (!v) continue;
        if (yyjson_is_sint(v)) return yyjson_get_sint(v);
        if (yyjson_is_uint(v)) return static_cast<int64_t>(yyjson_get_uint(v));
        if (yyjson_is_real(v)) {
            double d = yyjson_get_real(v);
            if (std::isfinite(d)) return static_cast<int64_t>(d);
        }
        if (yyjson_is_str(v)) {
            const char* s = yyjson_get_str(v);
            if (s && *s != '\0') {
                char* end = nullptr;
                errno = 0;
                long long parsed = std::strtoll(s, &end, 10);
                while (end && std::isspace(static_cast<unsigned char>(*end))) ++end;
                if (errno == 0 && end && *end == '\0') return static_cast<int64_t>(parsed);
            }
        }
    }
    return def;
}

static int64_t json_get_timeout_ms(yyjson_val* obj,
                                   int64_t def_ms,
                                   std::string* err_out = nullptr) {
    if (!obj || !yyjson_is_obj(obj)) return def_ms;
    auto validate = [&](const char* key, double raw_val, double scale) -> int64_t {
        if (raw_val <= 0.0) {
            if (err_out) {
                *err_out = std::string("Error: '") + key + "' must be a positive number (got " +
                           std::to_string(raw_val) + ")";
                return -1;
            }
            return def_ms;
        }
        double scaled = raw_val * scale;
        if (!std::isfinite(scaled) || scaled > 3600000.0) return 3600000;
        int64_t ms = static_cast<int64_t>(scaled + 0.5);
        if (ms < 500) ms = 500;
        return ms;
    };

    for (const char* k : {"timeout_ms", "timeout_msec"}) {
        yyjson_val* v = yyjson_obj_get(obj, k);
        if (!v || yyjson_is_null(v)) continue;
        double d = 0.0;
        if (!json_parse_number(v, d)) {
            if (err_out) {
                *err_out = std::string("Error: '") + k + "' must be a positive number";
                return -1;
            }
            return def_ms;
        }
        return validate(k, d, 1.0);
    }
    for (const char* k : {"timeout", "timeout_seconds", "timeout_sec"}) {
        yyjson_val* v = yyjson_obj_get(obj, k);
        if (!v || yyjson_is_null(v)) continue;
        double d = 0.0;
        if (!json_parse_number(v, d)) {
            if (err_out) {
                *err_out = std::string("Error: '") + k + "' must be a positive number";
                return -1;
            }
            return def_ms;
        }
        return validate(k, d, 1000.0);
    }
    return def_ms;
}

static bool key_matches_list(std::string_view key, std::initializer_list<const char*> list) {
    for (const char* s : list) {
        if (key == s) return true;
    }
    return false;
}

static bool is_known_param_or_alias(
    std::string_view key,
    std::initializer_list<std::pair<const char*, const char*>> expected_params) {
    for (const auto& [pname, _] : expected_params) {
        if (key == pname) return true;
        std::string_view p(pname);
        if (p == "path" &&
            key_matches_list(key, {"file_path", "filePath", "filename", "file", "absolute_path"})) {
            return true;
        }
        if (p == "offset" && key_matches_list(key, {"start_line", "line"})) return true;
        if (p == "limit" && key_matches_list(key, {"lines", "max_lines"})) return true;
        if (p == "content" && key_matches_list(key, {"contents", "text", "data"})) return true;
        if (p == "target" &&
            key_matches_list(key, {"old_string", "oldText", "old_str", "old"})) {
            return true;
        }
        if (p == "replacement" &&
            key_matches_list(key, {"new_string", "newText", "new_str", "new"})) {
            return true;
        }
        if (p == "command" && key_matches_list(key, {"cmd", "script"})) return true;
        if (p == "timeout_ms" &&
            key_matches_list(key, {"timeout_msec", "timeout", "timeout_seconds", "timeout_sec"})) {
            return true;
        }
    }
    return false;
}

static std::string format_missing_args_error(
    std::string_view tool_name,
    yyjson_val* args,
    std::initializer_list<std::pair<const char*, const char*>> expected_params,
    std::initializer_list<const char*> missing_params) {
    std::string out = "Error: " + std::string(tool_name) + " missing required parameter(s): ";
    bool first = true;
    for (const char* m : missing_params) {
        if (!first) out += ", ";
        out += "'";
        out += m;
        out += "'";
        first = false;
    }
    out += ".";

    if (args && yyjson_is_obj(args)) {
        std::vector<std::string> unknown;
        size_t idx = 0;
        size_t max = 0;
        yyjson_val* k = nullptr;
        yyjson_val* v = nullptr;
        yyjson_obj_foreach(args, idx, max, k, v) {
            (void)v;
            if (!yyjson_is_str(k)) continue;
            std::string_view kn(yyjson_get_str(k));
            if (!is_known_param_or_alias(kn, expected_params)) {
                unknown.emplace_back(kn);
            }
        }
        if (!unknown.empty()) {
            out += " Unknown parameter(s) received: ";
            for (size_t i = 0; i < unknown.size(); ++i) {
                if (i > 0) out += ", ";
                out += "'" + unknown[i] + "'";
            }
            out += ".";
        }
    }

    out += " Expected parameters for " + std::string(tool_name) + ": ";
    first = true;
    for (const auto& [pname, desc] : expected_params) {
        if (!first) out += "; ";
        out += pname;
        if (desc && *desc != '\0') {
            out += " (";
            out += desc;
            out += ")";
        }
        first = false;
    }
    out += ".";
    return out;
}

static bool json_get_bool(yyjson_val* obj, const char* key, bool def = false) {
    if (!obj) return def;
    yyjson_val* v = yyjson_obj_get(obj, key);
    if (yyjson_is_bool(v)) return yyjson_get_bool(v);
    return def;
}

static std::string normalize_to_lf(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\r' && i + 1 < s.size() && s[i + 1] == '\n') continue;
        out.push_back(s[i]);
    }
    return out;
}

static std::string lf_to_crlf(std::string_view s) {
    std::string out;
    out.reserve(s.size() + s.size() / 16);
    for (char c : s) {
        if (c == '\n') out.push_back('\r');
        out.push_back(c);
    }
    return out;
}

static std::string format_elapsed_suffix(int64_t elapsed_ms) {
    if (elapsed_ms < 10000) return "";
    char buf[64];
    if (elapsed_ms >= 60000) {
        int64_t total_sec = elapsed_ms / 1000;
        int64_t mins = total_sec / 60;
        int64_t secs = total_sec % 60;
        std::snprintf(buf, sizeof(buf), " [took %lldm%02llds]",
                      static_cast<long long>(mins), static_cast<long long>(secs));
    } else {
        double secs = static_cast<double>(elapsed_ms) / 1000.0;
        std::snprintf(buf, sizeof(buf), " [took %.1fs]", secs);
    }
    return buf;
}

static bool is_absolute_path(std::string_view p) {
    if (p.empty()) return false;
    if (p[0] == '/' || p[0] == '\\') return true;
    if (p.size() >= 2 && std::isalpha(static_cast<unsigned char>(p[0])) && p[1] == ':') return true;
    return false;
}

static bool looks_binary(std::string_view data) {
    size_t check = data.size() < 4096 ? data.size() : 4096;
    for (size_t i = 0; i < check; ++i) {
        if (data[i] == '\0') return true;
    }
    return false;
}

static std::vector<std::string> split_lines(std::string_view text) {
    std::vector<std::string> lines;
    size_t pos = 0;
    while (pos <= text.size()) {
        size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) {
            if (pos < text.size()) {
                std::string line(text.substr(pos));
                if (!line.empty() && line.back() == '\r') line.pop_back();
                lines.push_back(std::move(line));
            }
            break;
        }
        std::string line(text.substr(pos, nl - pos));
        if (!line.empty() && line.back() == '\r') line.pop_back();
        lines.push_back(std::move(line));
        pos = nl + 1;
    }
    return lines;
}

static std::string make_tool_diff_preview(const std::string& path,
                                          std::string_view old_text,
                                          std::string_view new_text) {
    UnifiedDiffOptions opts;
    opts.context_lines = 2;
    opts.max_changed_lines_per_side = 80;
    opts.max_output_bytes = 0;  // Uncapped for TUI diff previews
    return build_unified_diff(path, old_text, new_text, opts);
}

static bool is_default_ignored_dir_name(std::string_view name) {
    static const std::unordered_set<std::string_view> kSkip = {
        ".git", "node_modules", ".cache", ".bun", ".cargo", ".rustup", ".npm",
        ".pnpm-store", ".yarn", ".venv", "venv", "__pycache__", ".mypy_cache",
        ".pytest_cache", "target", "dist", "build", ".next", ".nuxt", ".turbo",
        ".parcel-cache", ".gradle", ".idea", ".vscode", "AppData", "Library",
        ".local", ".agents", ".Trash", "$RECYCLE.BIN",
    };
    return kSkip.find(name) != kSkip.end();
}

static bool is_likely_binary_filename(std::string_view name) {
    size_t dot = name.rfind('.');
    if (dot == std::string_view::npos || dot + 1 >= name.size()) return false;
    std::string ext = to_lower(name.substr(dot));
    static const std::unordered_set<std::string> kBinExts = {
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".svgz",
        ".pdf", ".zip", ".gz", ".bz2", ".xz", ".zst", ".tar", ".7z", ".rar",
        ".exe", ".dll", ".so", ".dylib", ".com", ".o", ".a", ".obj", ".lib",
        ".pdb", ".wasm", ".ttf", ".otf", ".woff", ".woff2", ".eot",
        ".db", ".sqlite", ".sqlite3", ".pyc", ".pyo", ".class", ".jar",
        ".mp3", ".mp4", ".wav", ".ogg", ".mov", ".avi", ".mkv", ".webm",
    };
    return kBinExts.find(ext) != kBinExts.end();
}

static bool is_windows_host();

static bool is_home_directory_path(std::string_view abs_dir) {
    std::string norm = normalize_slashes(std::string(abs_dir));
    while (norm.size() > 1 && norm.back() == '/') norm.pop_back();
    for (const char* var : {"HOME", "USERPROFILE"}) {
        if (const char* v = std::getenv(var); v && *v) {
            std::string h = normalize_slashes(v);
            while (h.size() > 1 && h.back() == '/') h.pop_back();
            if (is_windows_host()) {
                if (h.size() >= 3 && std::isalpha(static_cast<unsigned char>(h[0])) &&
                    h[1] == ':' && h[2] == '/') {
                    h = std::string("/") +
                        static_cast<char>(std::toupper(static_cast<unsigned char>(h[0]))) +
                        h.substr(2);
                }
                if (to_lower(norm) == to_lower(h)) return true;
            } else if (norm == h) {
                return true;
            }
        }
    }
    return false;
}

static std::vector<std::string> load_gitignore_patterns(const std::string& dir) {
    std::vector<std::string> pats;
    auto raw = OverlayFS::read_raw_file(join_path(dir, ".gitignore"));
    if (!raw.ok()) return pats;
    for (const auto& line_raw : split_lines(*raw.value)) {
        std::string line = trim(line_raw);
        if (line.empty() || line[0] == '#' || line[0] == '!') continue;
        while (line.size() > 1 && line.back() == '/') line.pop_back();
        if (line.starts_with("./")) line = line.substr(2);
        if (line.starts_with("/")) line = line.substr(1);
        pats.push_back(line);
        pats.push_back("**/" + line);
        pats.push_back(line + "/**");
        pats.push_back("**/" + line + "/**");
    }
    return pats;
}

static bool is_ignored_rel(const std::string& rel, const std::vector<std::string>& pats) {
    for (const auto& p : pats) {
        if (glob_match(p, rel)) return true;
    }
    return false;
}

static std::string realpath_or_self(const std::string& p) {
    char rbuf[4096]{};
    if (realpath(p.c_str(), rbuf)) {
        return normalize_slashes(rbuf);
    }
    return normalize_slashes(p);
}

static std::string sensitive_path_for_check(const std::string& workspace_dir,
                                            const std::string& full_path) {
    std::string ws_norm = normalize_slashes(workspace_dir);
    while (ws_norm.size() > 1 && ws_norm.back() == '/') ws_norm.pop_back();
    std::string full_norm = normalize_slashes(full_path);
    while (full_norm.size() > 1 && full_norm.back() == '/') full_norm.pop_back();
    if (!ws_norm.empty()) {
        if (full_norm == ws_norm) return "";
        if (full_norm.starts_with(ws_norm + "/")) {
            return full_norm.substr(ws_norm.size() + 1);
        }
    }
    return full_norm;
}

static void walk_files_recursive(const std::string& root_abs,
                                 const std::string& rel_prefix,
                                 const std::vector<std::string>& ignore_pats,
                                 std::vector<std::string>& out_rel,
                                 size_t max_files,
                                 int depth = 0,
                                 int max_depth = 64,
                                 bool exclude_sensitive = false,
                                 const std::string& workspace_dir = "",
                                 const std::string& real_root_abs = "",
                                 const std::string& real_workspace_dir = "",
                                 std::vector<std::string>* skipped_secrets = nullptr) {
    if (out_rel.size() >= max_files || depth > max_depth) return;
    std::string cur_dir = rel_prefix.empty() ? root_abs : join_path(root_abs, rel_prefix);
    DIR* dir = opendir(cur_dir.c_str());
    if (!dir) return;

    struct DirEnt {
        std::string name;
        unsigned char d_type = DT_UNKNOWN;
    };
    std::vector<DirEnt> entries;
    while (struct dirent* ent = readdir(dir)) {
        const char* dn = ent->d_name;
        if (dn[0] == '.' && (dn[1] == '\0' || (dn[1] == '.' && dn[2] == '\0'))) continue;
        entries.push_back(DirEnt{dn, ent->d_type});
    }
    closedir(dir);
    std::sort(entries.begin(), entries.end(),
              [](const DirEnt& a, const DirEnt& b) { return a.name < b.name; });

    for (const auto& entry : entries) {
        if (out_rel.size() >= max_files) break;
        if (entry.d_type == DT_LNK) continue;
        if (entry.d_type == DT_DIR && is_default_ignored_dir_name(entry.name)) continue;

        std::string rel = rel_prefix.empty() ? entry.name : (rel_prefix + "/" + entry.name);
        if (!ignore_pats.empty() && is_ignored_rel(rel, ignore_pats)) continue;
        if (exclude_sensitive) {
            bool secret = false;
            std::string check_path =
                workspace_dir.empty() ? rel
                                      : sensitive_path_for_check(workspace_dir, join_path(root_abs, rel));
            secret = is_sensitive_secret_path(rel) || is_sensitive_secret_path(check_path);
            if (!secret && !real_root_abs.empty()) {
                const std::string& rws =
                    real_workspace_dir.empty() ? workspace_dir : real_workspace_dir;
                std::string real_check =
                    rws.empty() ? join_path(real_root_abs, rel)
                                : sensitive_path_for_check(rws, join_path(real_root_abs, rel));
                secret = is_sensitive_secret_path(real_check);
            }
            if (secret) {
                if (skipped_secrets) skipped_secrets->push_back(rel);
                continue;
            }
        }

        if (entry.d_type == DT_DIR) {
            if (depth < max_depth && !is_junction(join_path(root_abs, rel))) {
                walk_files_recursive(root_abs, rel, ignore_pats, out_rel, max_files,
                                     depth + 1, max_depth, exclude_sensitive, workspace_dir,
                                     real_root_abs, real_workspace_dir, skipped_secrets);
            }
        } else if (entry.d_type == DT_REG) {
            out_rel.push_back(std::move(rel));
        } else {
            std::string abs = join_path(root_abs, rel);
            struct stat st {};
            if (lstat(abs.c_str(), &st) != 0) continue;
            if (S_ISLNK(st.st_mode)) continue;
            if (S_ISDIR(st.st_mode)) {
                if (is_default_ignored_dir_name(entry.name)) continue;
                if (depth < max_depth && !is_junction(abs)) {
                    walk_files_recursive(root_abs, rel, ignore_pats, out_rel, max_files,
                                         depth + 1, max_depth, exclude_sensitive, workspace_dir,
                                         real_root_abs, real_workspace_dir, skipped_secrets);
                }
            } else if (S_ISREG(st.st_mode)) {
                out_rel.push_back(std::move(rel));
            }
        }
    }
}

static std::string strip_html_to_text(std::string_view html) {
    std::string out;
    out.reserve(html.size() / 2);
    bool in_tag = false;
    bool in_script = false;
    bool in_style = false;
    bool last_space = false;

    for (size_t i = 0; i < html.size(); ++i) {
        char c = html[i];
        if (!in_tag && c == '<') {
            in_tag = true;
            std::string tag_head = to_lower(html.substr(i + 1, 10));
            if (tag_head.starts_with("script")) in_script = true;
            else if (tag_head.starts_with("/script")) in_script = false;
            else if (tag_head.starts_with("style")) in_style = true;
            else if (tag_head.starts_with("/style")) in_style = false;
            else if (tag_head.starts_with("p") || tag_head.starts_with("br") ||
                     tag_head.starts_with("div") || tag_head.starts_with("li") ||
                     tag_head.starts_with("h1") || tag_head.starts_with("h2") ||
                     tag_head.starts_with("h3") || tag_head.starts_with("tr")) {
                if (!out.empty() && out.back() != '\n') out.push_back('\n');
                last_space = true;
            }
            continue;
        }
        if (in_tag) {
            if (c == '>') in_tag = false;
            continue;
        }
        if (in_script || in_style) continue;

        if (c == '&') {
            std::string_view rem = html.substr(i);
            if (rem.starts_with("&amp;"))  { out.push_back('&'); i += 4; last_space = false; continue; }
            if (rem.starts_with("&lt;"))   { out.push_back('<'); i += 3; last_space = false; continue; }
            if (rem.starts_with("&gt;"))   { out.push_back('>'); i += 3; last_space = false; continue; }
            if (rem.starts_with("&quot;")) { out.push_back('"'); i += 5; last_space = false; continue; }
            if (rem.starts_with("&nbsp;")) { out.push_back(' '); i += 5; last_space = true; continue; }
        }

        if (c == '\r') continue;
        if (c == '\n') {
            if (!out.empty() && out.back() != '\n') out.push_back('\n');
            last_space = true;
        } else if (std::isspace(static_cast<unsigned char>(c))) {
            if (!last_space) {
                out.push_back(' ');
                last_space = true;
            }
        } else {
            out.push_back(c);
            last_space = false;
        }
    }
    return trim(out);
}

static bool is_windows_host() {
#ifdef __COSMOPOLITAN__
    return IsWindows();
#elif defined(_WIN32)
    return true;
#else
    return false;
#endif
}

static bool is_linux_host() {
#ifdef __COSMOPOLITAN__
    return IsLinux();
#elif defined(__linux__)
    return true;
#else
    return false;
#endif
}

static std::mutex g_spawn_chdir_mu;

static std::string read_small_proc_file(const std::string& path) {
    int fd = open(path.c_str(), O_RDONLY);
    if (fd < 0) return {};
    std::string out;
    char buf[4096];
    while (out.size() < 65536) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n > 0) out.append(buf, static_cast<size_t>(n));
        else if (n < 0 && errno == EINTR) continue;
        else break;
    }
    close(fd);
    return out;
}

static int stop_foreground_pgid(pid_t pid, int grace_ms = 1500) {
    int status = 0;
    if (pid <= 0) return status;

    // 1. Send SIGINT to the foreground process group.
    (void)kill(-pid, SIGINT);

    // 2. Poll waitpid for up to grace_ms grace period.
    int64_t grace_deadline = unix_now_ms() + (grace_ms > 0 ? grace_ms : 0);
    while (true) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) return status;
        if (w < 0) {
            if (errno == EINTR) continue;
            return status;
        }
        int64_t rem = grace_deadline - unix_now_ms();
        if (rem <= 0) break;
        usleep(static_cast<unsigned int>((rem > 25 ? 25 : rem) * 1000));
    }

    // 3. Escalate to SIGKILL. On Linux, preserve pgid members ignoring SIGINT (background/nohup).
    if (is_linux_host()) {
        DIR* proc_dir = opendir("/proc");
        if (proc_dir) {
            while (struct dirent* ent = readdir(proc_dir)) {
                const char* name = ent->d_name;
                if (!name || !std::isdigit(static_cast<unsigned char>(name[0]))) continue;
                char* end = nullptr;
                long parsed = std::strtol(name, &end, 10);
                if (!end || *end != '\0' || parsed <= 0) continue;
                pid_t p = static_cast<pid_t>(parsed);
                if (p == pid) continue;

                std::string base = std::string("/proc/") + name;
                std::string stat_txt = read_small_proc_file(base + "/stat");
                size_t rparen = stat_txt.rfind(')');
                if (rparen == std::string::npos || rparen + 2 >= stat_txt.size()) continue;
                const char* sp = stat_txt.c_str() + rparen + 2;
                while (*sp == ' ') ++sp;
                while (*sp && *sp != ' ') ++sp;  // skip state char
                while (*sp == ' ') ++sp;
                char* ep1 = nullptr;
                (void)std::strtol(sp, &ep1, 10);  // skip ppid
                if (!ep1 || ep1 == sp) continue;
                while (*ep1 == ' ') ++ep1;
                char* ep2 = nullptr;
                long pgrp_l = std::strtol(ep1, &ep2, 10);
                if (!ep2 || ep2 == ep1) continue;
                int pgrp = static_cast<int>(pgrp_l);
                if (pgrp != pid) continue;

                std::string status_txt = read_small_proc_file(base + "/status");
                bool ignores_sigint = false;
                size_t pos = status_txt.find("\nSigIgn:");
                if (pos == std::string::npos && status_txt.starts_with("SigIgn:")) {
                    pos = 0;
                } else if (pos != std::string::npos) {
                    ++pos;
                }
                if (pos != std::string::npos) {
                    const char* hex = status_txt.c_str() + pos + 7;
                    while (*hex == ' ' || *hex == '\t') ++hex;
                    unsigned long long mask = std::strtoull(hex, nullptr, 16);
                    if ((mask & 0x2ULL) != 0) ignores_sigint = true;
                }
                if (!ignores_sigint) {
                    (void)kill(p, SIGKILL);
                }
            }
            closedir(proc_dir);
            (void)kill(pid, SIGKILL);
        } else {
            (void)kill(-pid, SIGKILL);
        }
    } else {
        (void)kill(-pid, SIGKILL);
    }

    // 4. Reap the shell leader.
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    return status;
}

static std::string make_shell_output_path(const ToolRuntime& rt, const std::string& id) {
    if (!rt.spill_dir.empty()) {
        return join_path(rt.spill_dir, id + ".log");
    }
    for (const char* var : {"TMPDIR", "TEMP", "TMP"}) {
        if (const char* v = std::getenv(var); v && *v) {
            return join_path(normalize_slashes(v), "proteus_" + id + ".log");
        }
    }
    return join_path("/tmp", "proteus_" + id + ".log");
}

struct BoundedFileRead {
    std::string content;
    uint64_t file_size = 0;
    bool truncated = false;
};

static BoundedFileRead read_file_bounded(const std::string& path,
                                         size_t max_full_bytes = 524288,
                                         size_t head_bytes = 262144,
                                         size_t tail_bytes = 262144) {
    BoundedFileRead res;
    int fd = open(path.c_str(), O_RDONLY);
    if (fd < 0) return res;
    struct stat st {};
    if (fstat(fd, &st) != 0 || st.st_size < 0) {
        close(fd);
        return res;
    }
    res.file_size = static_cast<uint64_t>(st.st_size);
    auto read_exact_up_to = [&](std::string& dst, size_t count) {
        size_t start_sz = dst.size();
        dst.resize(start_sz + count);
        size_t got = 0;
        while (got < count) {
            ssize_t n = read(fd, dst.data() + start_sz + got, count - got);
            if (n > 0) {
                got += static_cast<size_t>(n);
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else {
                break;
            }
        }
        dst.resize(start_sz + got);
    };

    if (res.file_size <= max_full_bytes) {
        read_exact_up_to(res.content, static_cast<size_t>(res.file_size));
    } else {
        res.truncated = true;
        read_exact_up_to(res.content, head_bytes);
        res.content.resize(utf8_complete_length(res.content));
        uint64_t omitted = res.file_size - head_bytes - tail_bytes;
        res.content += "\n...(omitted " + std::to_string(omitted) +
                       " bytes; full output saved to " + path + ")...\n";
        if (lseek(fd, static_cast<off_t>(res.file_size - tail_bytes), SEEK_SET) >= 0) {
            std::string tail;
            read_exact_up_to(tail, tail_bytes);
            res.content.append(tail, utf8_broken_start(tail));
        }
    }
    close(fd);
    return res;
}

static Result<pid_t> spawn_shell_process_to_file(const std::string& command,
                                                 const std::string& cwd,
                                                 bool use_sandbox,
                                                 const std::string& out_path,
                                                 const std::string& shell_spec = "",
                                                 const std::string& temp_dir = "",
                                                 std::string* temp_script_out = nullptr) {
    int out_fd = open(out_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (out_fd < 0) {
        return Result<pid_t>::Err("open(" + out_path + ") failed: " + std::strerror(errno));
    }
    (void)chmod(out_path.c_str(), 0600);

    ResolvedShell rs = resolve_shell_spec(shell_spec);
    std::string shell_prog = rs.program;
    std::vector<std::string> argv_storage;
    std::string script_path;
    Status prep = prepare_shell_argv(rs, command, temp_dir, is_windows_host(), argv_storage, script_path);
    if (!prep.ok()) {
        close(out_fd);
        return Result<pid_t>::Err(prep.error->message);
    }
    auto cleanup_script = [&]() {
        if (!script_path.empty()) {
            std::remove(script_path.c_str());
            script_path.clear();
        }
    };

    std::vector<char*> argv;
    argv.reserve(argv_storage.size() + 1);
    for (auto& s : argv_storage) argv.push_back(s.data());
    argv.push_back(nullptr);

    std::vector<std::string> env_storage = build_sanitized_env_storage();
    std::vector<char*> envp;
    envp.reserve(env_storage.size() + 1);
    for (auto& s : env_storage) envp.push_back(s.data());
    envp.push_back(nullptr);

    int devnull = open("/dev/null", O_RDONLY | O_CLOEXEC);

    if (use_sandbox && os_sandbox_supported()) {
        pid_t pid = fork();
        if (pid < 0) {
            if (devnull >= 0) close(devnull);
            close(out_fd);
            cleanup_script();
            return Result<pid_t>::Err(std::string("fork() failed: ") + std::strerror(errno));
        }
        if (pid == 0) {
            (void)setpgid(0, 0);
            if (devnull >= 0) {
                dup2(devnull, STDIN_FILENO);
                close(devnull);
            }
            dup2(out_fd, STDOUT_FILENO);
            dup2(out_fd, STDERR_FILENO);
            close(out_fd);
            if (!cwd.empty()) (void)chdir(cwd.c_str());
            (void)apply_child_os_sandbox(cwd, false);
            environ = envp.data();
            execvp(argv[0], argv.data());
            _exit(127);
        }
        (void)setpgid(pid, pid);
        if (devnull >= 0) close(devnull);
        close(out_fd);
        if (temp_script_out) *temp_script_out = std::move(script_path);
        return Result<pid_t>::Ok(pid);
    }

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    if (devnull >= 0) {
        posix_spawn_file_actions_adddup2(&actions, devnull, STDIN_FILENO);
        posix_spawn_file_actions_addclose(&actions, devnull);
    }
    posix_spawn_file_actions_adddup2(&actions, out_fd, STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&actions, out_fd, STDERR_FILENO);
    posix_spawn_file_actions_addclose(&actions, out_fd);

    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP);
    posix_spawnattr_setpgroup(&attr, 0);

    pid_t pid = -1;
    int rc = 0;
    {
        std::lock_guard<std::mutex> lk(g_spawn_chdir_mu);
        char old_cwd[4096]{};
        bool changed = false;
        if (!cwd.empty() && getcwd(old_cwd, sizeof(old_cwd)) != nullptr) {
            if (chdir(cwd.c_str()) == 0) changed = true;
        }
        rc = posix_spawnp(&pid, argv[0], &actions, &attr, argv.data(), envp.data());
        if (changed) (void)chdir(old_cwd);
    }

    posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&actions);
    if (devnull >= 0) close(devnull);
    close(out_fd);

    if (rc != 0) {
        cleanup_script();
        return Result<pid_t>::Err("posix_spawnp(" + shell_prog + ") failed: " +
                                   std::strerror(rc));
    }
    if (temp_script_out) *temp_script_out = std::move(script_path);
    return Result<pid_t>::Ok(pid);
}

struct SpawnedProcess {
    pid_t pid = -1;
    int read_fd = -1;
    std::string script_path;
};

static Result<SpawnedProcess> spawn_shell_process(const std::string& command,
                                                  const std::string& cwd,
                                                  bool use_sandbox,
                                                  const std::string& shell_spec = "",
                                                  const std::string& temp_dir = "") {
    int pipefd[2]{-1, -1};
    if (pipe(pipefd) != 0) {
        return Result<SpawnedProcess>::Err(std::string("pipe() failed: ") + std::strerror(errno));
    }

    // Prepare OS-appropriate (or user-configured) shell argv.
    ResolvedShell rs = resolve_shell_spec(shell_spec);
    std::string shell_prog = rs.program;
    std::vector<std::string> argv_storage;
    std::string script_path;
    Status prep = prepare_shell_argv(rs, command, temp_dir, is_windows_host(), argv_storage, script_path);
    if (!prep.ok()) {
        close(pipefd[0]);
        close(pipefd[1]);
        return Result<SpawnedProcess>::Err(prep.error->message);
    }
    auto cleanup_script = [&]() {
        if (!script_path.empty()) {
            std::remove(script_path.c_str());
            script_path.clear();
        }
    };

    std::vector<char*> argv;
    argv.reserve(argv_storage.size() + 1);
    for (auto& s : argv_storage) argv.push_back(s.data());
    argv.push_back(nullptr);

    // Build sanitized environment (strips LLM API keys unless listed in PROTEUS_PASS_KEYS).
    std::vector<std::string> env_storage = build_sanitized_env_storage();
    std::vector<char*> envp;
    envp.reserve(env_storage.size() + 1);
    for (auto& s : env_storage) envp.push_back(s.data());
    envp.push_back(nullptr);

    // Always detach child stdin to /dev/null so interactive TUI console input is never stolen.
    int devnull = open("/dev/null", O_RDONLY | O_CLOEXEC);

    // If opt-in OS sandbox is active on Linux/OpenBSD, fork so we can call pledge/unveil in child.
    if (use_sandbox && os_sandbox_supported()) {
        pid_t pid = fork();
        if (pid < 0) {
            if (devnull >= 0) close(devnull);
            close(pipefd[0]);
            close(pipefd[1]);
            cleanup_script();
            return Result<SpawnedProcess>::Err(std::string("fork() failed: ") +
                                               std::strerror(errno));
        }
        if (pid == 0) {
            close(pipefd[0]);
            if (devnull >= 0) {
                dup2(devnull, STDIN_FILENO);
                close(devnull);
            }
            dup2(pipefd[1], STDOUT_FILENO);
            dup2(pipefd[1], STDERR_FILENO);
            close(pipefd[1]);
            if (!cwd.empty()) (void)chdir(cwd.c_str());
            (void)apply_child_os_sandbox(cwd, false);
            environ = envp.data();
            execvp(argv[0], argv.data());
            _exit(127);
        }
        if (devnull >= 0) close(devnull);
        close(pipefd[1]);
        return Result<SpawnedProcess>::Ok(SpawnedProcess{pid, pipefd[0], std::move(script_path)});
    }

    // Standard portable path (works on Linux, macOS, Windows, BSDs via posix_spawn).
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    if (devnull >= 0) {
        posix_spawn_file_actions_adddup2(&actions, devnull, STDIN_FILENO);
        posix_spawn_file_actions_addclose(&actions, devnull);
    }
    posix_spawn_file_actions_addclose(&actions, pipefd[0]);
    posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDERR_FILENO);
    posix_spawn_file_actions_addclose(&actions, pipefd[1]);

    // Temporarily chdir if requested (guarded by a mutex for thread safety).
    pid_t pid = -1;
    int rc = 0;
    {
        std::lock_guard<std::mutex> lk(g_spawn_chdir_mu);
        char old_cwd[4096]{};
        bool changed = false;
        if (!cwd.empty() && getcwd(old_cwd, sizeof(old_cwd)) != nullptr) {
            if (chdir(cwd.c_str()) == 0) changed = true;
        }
        rc = posix_spawnp(&pid, argv[0], &actions, nullptr, argv.data(), envp.data());
        if (changed) (void)chdir(old_cwd);
    }

    posix_spawn_file_actions_destroy(&actions);
    if (devnull >= 0) close(devnull);
    close(pipefd[1]);

    if (rc != 0) {
        close(pipefd[0]);
        cleanup_script();
        return Result<SpawnedProcess>::Err("posix_spawnp(" + shell_prog + ") failed: " +
                                           std::strerror(rc));
    }
    return Result<SpawnedProcess>::Ok(SpawnedProcess{pid, pipefd[0], std::move(script_path)});
}

static void append_capped(std::string& dst, std::string_view chunk, size_t max_bytes) {
    dst.append(chunk);
    if (dst.size() > max_bytes) {
        // Keep the tail (most recent errors/output are usually at the end).
        dst.erase(0, dst.size() - utf8_suffix(dst, max_bytes).size());
    }
}

}  // namespace

// --- BackgroundTask & ShellTaskManager ---

BackgroundTask::~BackgroundTask() {
    if (running.load() && pid > 0) {
        terminate_process_tree(pid, is_windows_host());
    }
    if (reader_thread.joinable()) {
        reader_thread.join();
    }
}

ShellTaskManager::~ShellTaskManager() {
    std::lock_guard<std::mutex> lock(mu_);
    tasks_.clear();
}

Result<std::string> ShellTaskManager::start_background(const std::string& command,
                                                       const std::string& cwd,
                                                       bool use_sandbox,
                                                       const std::string& label,
                                                       bool notify_on_complete,
                                                       const std::string& shell) {
    auto sp = spawn_shell_process(command, cwd, use_sandbox, shell);
    if (!sp.ok()) return Result<std::string>::Err(sp.error->message);

    auto task = std::make_unique<BackgroundTask>();
    task->id = generate_id("bg");
    task->command = command;
    task->cwd = cwd;
    task->pid = sp.value->pid;
    task->started_at_ms = unix_now_ms();

    std::string id = task->id;
    BackgroundTracker* tracker = tracker_;
    if (tracker) {
        tracker->register_shell(id, command, label, notify_on_complete,
                                [this, id]() { (void)kill_task(id); });
    }

    int read_fd = sp.value->read_fd;
    std::string script_path = std::move(sp.value->script_path);
    BackgroundTask* raw = task.get();
    task->reader_thread = std::thread([raw, read_fd, script_path = std::move(script_path), tracker, id]() {
        char buf[4096];
        while (true) {
            ssize_t n = read(read_fd, buf, sizeof(buf));
            if (n > 0) {
                std::string_view chunk(buf, static_cast<size_t>(n));
                {
                    std::lock_guard<std::mutex> lk(raw->out_mu);
                    append_capped(raw->output, chunk, 262144);
                }
                if (tracker) {
                    tracker->append_output(id, chunk);
                }
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else {
                break;
            }
        }
        close(read_fd);
        int status = 0;
        int code = -1;
        if (raw->pid > 0) {
            waitpid(raw->pid, &status, 0);
            code = decode_wait_status(status);
            raw->exit_code.store(code);
        }
        if (!script_path.empty()) {
            std::remove(script_path.c_str());
        }
        raw->finished_at_ms = unix_now_ms();
        raw->running.store(false);
        if (tracker) {
            bool was_killed = raw->killed.load();
            BgItemState st = was_killed ? BgItemState::Cancelled
                                        : (code == 0 ? BgItemState::Completed : BgItemState::Failed);
            std::string det = was_killed ? "killed" : ("exit " + std::to_string(code));
            std::string tail;
            {
                std::lock_guard<std::mutex> lk(raw->out_mu);
                tail = utf8_suffix(raw->output, 4096);
            }
            tracker->finish_item(id, st, code, det, clean_terminal_output(tail));
        }
    });

    std::lock_guard<std::mutex> lock(mu_);
    tasks_[id] = std::move(task);
    return Result<std::string>::Ok(std::move(id));
}

Result<std::string> ShellTaskManager::get_status(const std::string& task_id) const {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = tasks_.find(task_id);
    if (it == tasks_.end()) return Result<std::string>::Err("Unknown background task: " + task_id);
    const auto& t = *it->second;
    int64_t end_ms = t.running.load() ? unix_now_ms() : t.finished_at_ms;
    char buf[512];
    std::snprintf(buf, sizeof(buf),
                  "task_id: %s\nstatus: %s\nexit_code: %d\nelapsed_ms: %lld\ncommand: %s",
                  t.id.c_str(),
                  t.running.load() ? "running" : (t.killed.load() ? "killed" : "finished"),
                  t.exit_code.load(),
                  static_cast<long long>(end_ms - t.started_at_ms),
                  t.command.c_str());
    std::string out(buf);
    out.resize(utf8_complete_length(out));
    return Result<std::string>::Ok(std::move(out));
}

Result<std::string> ShellTaskManager::get_output(const std::string& task_id,
                                                 size_t max_bytes) const {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = tasks_.find(task_id);
    if (it == tasks_.end()) return Result<std::string>::Err("Unknown background task: " + task_id);
    const auto& t = *it->second;
    std::lock_guard<std::mutex> olk(t.out_mu);
    return Result<std::string>::Ok(std::string(utf8_suffix(t.output, max_bytes)));
}

Status ShellTaskManager::kill_task(const std::string& task_id) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = tasks_.find(task_id);
    if (it == tasks_.end()) return Status::Err("Unknown background task: " + task_id);
    auto& t = *it->second;
    if (t.running.load() && t.pid > 0) {
        t.killed.store(true);
        terminate_process_tree(t.pid, is_windows_host());
    }
    return Status::Ok();
}

std::vector<std::string> ShellTaskManager::list_ids() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<std::string> out;
    for (const auto& [k, _] : tasks_) out.push_back(k);
    return out;
}

// --- Shell Resolution & Tool Specs ---

static std::string shell_basename_lower(std::string_view p) {
    size_t sep = p.find_last_of("/\\");
    std::string base = (sep == std::string_view::npos) ? std::string(p) : std::string(p.substr(sep + 1));
    base = to_lower(base);
    if (base.size() > 4 && base.ends_with(".exe")) {
        base.resize(base.size() - 4);
    }
    return base;
}

ResolvedShell resolve_shell_spec(std::string_view spec, bool windows_host) {
    std::string raw = trim(spec);
    std::string low = to_lower(raw);

    if (low.empty() || low == "auto") {
        if (windows_host) {
            return ResolvedShell{
                "powershell.exe",
                {"-NoProfile", "-NonInteractive", "-Command"},
                "powershell",
                "powershell.exe (Windows PowerShell 5.1)",
            };
        }
        // Always default to POSIX/bash rather than $SHELL so non-POSIX user shells
        // (e.g. fish, nushell, tcsh) never break standard shell syntax.
        const char* sh = (!is_windows_host() && access("/bin/bash", X_OK) == 0) ? "/bin/bash" : "/bin/sh";
        std::string kind = (std::string_view(sh) == "/bin/bash") ? "bash" : "sh";
        return ResolvedShell{sh, {"-c"}, kind, sh};
    }

    if (low == "gash" || low == "gash.exe") {
        std::string prog = windows_host ? "gash.exe" : "gash";
        return ResolvedShell{
            prog,
            {"-c"},
            "gash",
            windows_host ? "gash.exe (bash on Windows)" : "gash",
        };
    }

    if (low == "powershell" || low == "powershell.exe") {
        return ResolvedShell{
            "powershell.exe",
            {"-NoProfile", "-NonInteractive", "-Command"},
            "powershell",
            "powershell.exe (Windows PowerShell 5.1)",
        };
    }

    if (low == "pwsh" || low == "pwsh.exe") {
        std::string prog = windows_host ? "pwsh.exe" : "pwsh";
        return ResolvedShell{
            prog,
            {"-NoProfile", "-NonInteractive", "-Command"},
            "pwsh",
            windows_host ? "pwsh.exe (PowerShell 7)" : "pwsh",
        };
    }

    if (low == "nu" || low == "nu.exe" || low == "nushell") {
        std::string prog = windows_host ? "nu.exe" : "nu";
        return ResolvedShell{
            prog,
            {"--no-config-file", "-c"},
            "nu",
            windows_host ? "nu.exe (Nushell)" : "nu (Nushell)",
        };
    }

    if (low == "cmd" || low == "cmd.exe") {
        return ResolvedShell{"cmd.exe", {"/c"}, "cmd", "cmd.exe"};
    }

    if (low == "bash" || low == "bash.exe") {
        if (windows_host) {
            // Prefer Git Bash over System32\bash.exe (WSL launcher) when installed.
            std::string prog = "bash.exe";
            if (is_windows_host()) {
                const char* candidates[] = {
                    "C:/Program Files/Git/bin/bash.exe",
                    "C:/Program Files/Git/usr/bin/bash.exe",
                };
                for (const char* cand : candidates) {
                    if (access(cand, X_OK) == 0) {
                        prog = cand;
                        break;
                    }
                }
            }
            return ResolvedShell{prog, {"-c"}, "bash", "bash (Git Bash on Windows)"};
        }
        const char* prog = (!is_windows_host() && access("/bin/bash", X_OK) == 0) ? "/bin/bash" : "bash";
        return ResolvedShell{prog, {"-c"}, "bash", prog};
    }

    // Explicit executable name or path: normalize backslashes for Cosmopolitan posix_spawnp
    // and infer flags from the executable basename.
    std::string prog = (raw.find('\\') != std::string::npos) ? normalize_slashes(raw) : raw;
    std::string base = shell_basename_lower(raw);
    if (base == "powershell") {
        return ResolvedShell{prog, {"-NoProfile", "-NonInteractive", "-Command"}, "powershell", prog};
    }
    if (base == "pwsh") {
        return ResolvedShell{prog, {"-NoProfile", "-NonInteractive", "-Command"}, "pwsh", prog};
    }
    if (base == "cmd") {
        return ResolvedShell{prog, {"/c"}, "cmd", prog};
    }
    if (base == "nu" || base == "nushell") {
        return ResolvedShell{prog, {"--no-config-file", "-c"}, "nu", prog};
    }
    if (base == "gash") {
        return ResolvedShell{prog, {"-c"}, "gash", prog};
    }
    if (base == "bash") {
        return ResolvedShell{prog, {"-c"}, "bash", prog};
    }
    if (base == "sh" || base == "dash" || base == "ash") {
        return ResolvedShell{prog, {"-c"}, "sh", prog};
    }
    if (base == "zsh") {
        return ResolvedShell{prog, {"-c"}, "zsh", prog};
    }
    if (base == "fish") {
        return ResolvedShell{prog, {"-c"}, "fish", prog};
    }
    return ResolvedShell{prog, {"-c"}, "custom", prog};
}

ResolvedShell resolve_shell_spec(std::string_view spec) {
    return resolve_shell_spec(spec, is_windows_host());
}

Status prepare_shell_argv(const ResolvedShell& rs,
                          const std::string& command,
                          const std::string& temp_dir,
                          bool windows_host,
                          std::vector<std::string>& argv_out,
                          std::string& temp_script_out) {
    argv_out.clear();
    temp_script_out.clear();

    // On Windows, native Win32 gash.exe fails with syntax errors when double quotes are passed
    // through Cosmopolitan posix_spawnp("-c", cmd). Running a temporary script file avoids all
    // Win32 command-line quoting corruption while preserving exact POSIX shell semantics.
    if (windows_host && rs.kind == "gash") {
        std::string base = temp_dir;
        if (base.empty()) {
            for (const char* var : {"TEMP", "TMP", "TMPDIR"}) {
                if (const char* v = std::getenv(var); v && *v) {
                    base = normalize_slashes(v);
                    break;
                }
            }
        }
        if (base.empty()) base = "/tmp";
        base = normalize_slashes(base);
        if (!is_absolute_path(base)) {
            char cwd_buf[4096]{};
            if (getcwd(cwd_buf, sizeof(cwd_buf)) && cwd_buf[0] != '\0') {
                base = normalize_slashes(join_path(cwd_buf, base));
            }
        }
        std::string script_path = join_path(base, "proteus_" + generate_id("sh") + ".sh");
        (void)ensure_parent_dirs(script_path);
        {
            char rbuf[4096]{};
            if (realpath(base.c_str(), rbuf)) {
                script_path = join_path(normalize_slashes(rbuf),
                                        "proteus_" + generate_id("sh") + ".sh");
            }
        }
        int fd = open(script_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd < 0) {
            return Status::Err("Failed to create temporary shell script " + script_path + ": " +
                               std::strerror(errno));
        }
        (void)chmod(script_path.c_str(), 0600);
        std::string payload = command;
        if (!payload.empty() && payload.back() != '\n') payload.push_back('\n');
        size_t written = 0;
        while (written < payload.size()) {
            ssize_t n = write(fd, payload.data() + written, payload.size() - written);
            if (n > 0) {
                written += static_cast<size_t>(n);
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else {
                int err = errno;
                close(fd);
                std::remove(script_path.c_str());
                return Status::Err("Failed to write temporary shell script " + script_path + ": " +
                                   std::strerror(err));
            }
        }
        close(fd);

        argv_out.reserve(2);
        argv_out.push_back(rs.program);
        argv_out.push_back(to_windows_shell_path(script_path));
        temp_script_out = std::move(script_path);
        return Status::Ok();
    }

    argv_out.reserve(rs.prefix_args.size() + 2);
    argv_out.push_back(rs.program);
    for (const auto& a : rs.prefix_args) argv_out.push_back(a);
    argv_out.push_back(command);
    return Status::Ok();
}

std::string describe_shell_tool(std::string_view shell_spec, bool windows_host) {
    ResolvedShell rs = resolve_shell_spec(shell_spec, windows_host);
    std::string lead;
    if (windows_host && rs.kind == "gash") {
        lead = "Execute a non-interactive POSIX/bash shell command via gash on Windows "
               "(supports &&, ||, pipes, $(...), quotes, and Git for Windows Unix tools). "
               "Use forward slashes for Windows paths (e.g. C:/Users/...); do NOT use unquoted backslashes (C:\\...) or MSYS /c/... drive paths (gash is native Win32). "
               "Use POSIX commands rather than PowerShell cmdlets unless invoking `powershell.exe -NoProfile -File ...` or `-Command ...`.";
    } else if (windows_host && rs.kind == "bash") {
        lead = "Execute a non-interactive POSIX/bash shell command via Git Bash on Windows (supports &&, ||, pipes, and Unix tools).";
    } else if (rs.kind == "powershell") {
        lead = "Execute a non-interactive Windows PowerShell 5.1 command (use ';' instead of '&&').";
    } else if (rs.kind == "pwsh") {
        lead = "Execute a non-interactive PowerShell 7 (pwsh) command.";
    } else if (rs.kind == "nu") {
        lead = "Execute a non-interactive Nushell command (use Nushell syntax, e.g. `^cmd` for externals and `;` to chain).";
    } else if (rs.kind == "cmd") {
        lead = "Execute a non-interactive Windows cmd.exe command.";
    } else if (rs.kind == "fish") {
        lead = "Execute a non-interactive fish shell command (" + rs.display_label + ").";
    } else {
        lead = "Execute a non-interactive POSIX/bash shell command (" + rs.display_label + ").";
    }
    return lead +
           " Default timeout is 120s (max 3600s); pass 'timeout' (seconds) or 'timeout_ms' (milliseconds). "
           "On POSIX, foreground stdout/stderr are file-backed so detached background subshells do not block completion. "
           "Set background=true to spawn a tracked background task and return its task handle immediately (auto-notifies on completion).";
}

std::string resolve_workspace_path(const std::string& workspace_dir, std::string_view input_path) {
    if (input_path.empty()) return normalize_slashes(workspace_dir);
    std::string p = normalize_slashes(std::string(input_path));
    if (p.starts_with("/zip") || is_absolute_path(p)) {
        return p;
    }
    return normalize_slashes(join_path(workspace_dir, p));
}

std::vector<ToolSpec> builtin_tool_specs(std::string_view shell_spec) {
    return {
        {
            "read",
            "Read a text file with line numbers, or pass outline=true for a declaration outline or symbol='<name>' to read a specific declaration. Supports workspace files and /zip/ bundled assets.",
            R"JSON({"type":"object","properties":{"path":{"type":"string","description":"File path (relative to workspace or absolute)"},"offset":{"type":"integer","description":"1-based starting line number (default 1)"},"limit":{"type":"integer","description":"Maximum number of lines to read (default 400)"},"outline":{"type":"boolean","description":"Return a compact line-numbered declaration outline instead of full contents (default false)"},"symbol":{"type":"string","description":"Locate and return a specific function/class/struct declaration and its body"}},"required":["path"]})JSON",
        },
        {
            "write",
            "Create or overwrite a file, automatically creating parent directories.",
            R"JSON({"type":"object","properties":{"path":{"type":"string","description":"Target file path"},"content":{"type":"string","description":"Full file contents to write"}},"required":["path","content"]})JSON",
        },
        {
            "edit",
            "Replace an exact target string in an existing file, or apply an atomic batch of non-overlapping edits via 'edits: [{target, replacement, replace_all?}]'. Preserves CRLF line endings.",
            R"JSON({"type":"object","properties":{"path":{"type":"string","description":"File path to edit"},"target":{"type":"string","description":"Exact text to replace (single-hunk mode)"},"replacement":{"type":"string","description":"Replacement text (single-hunk mode)"},"replace_all":{"type":"boolean","description":"Replace every occurrence (default false)"},"edits":{"type":"array","description":"Atomic batch of non-overlapping edits validated together against the original file","items":{"type":"object","properties":{"target":{"type":"string","description":"Exact text to replace"},"replacement":{"type":"string","description":"Replacement text"},"replace_all":{"type":"boolean","description":"Replace every occurrence of this hunk (default false)"}},"required":["target","replacement"]}}},"required":["path"]})JSON",
        },
        {
            "glob",
            "Find files matching a glob pattern (pure C++, honors .gitignore).",
            R"JSON({"type":"object","properties":{"pattern":{"type":"string","description":"Glob pattern such as **/*.cpp or src/*.hpp"},"path":{"type":"string","description":"Optional root directory (defaults to workspace)"}},"required":["pattern"]})JSON",
        },
        {
            "grep",
            "Search file contents for a literal string or extended regex (pure C++, honors .gitignore).",
            R"JSON({"type":"object","properties":{"pattern":{"type":"string","description":"Search pattern"},"path":{"type":"string","description":"Optional directory or file path (defaults to workspace)"},"glob":{"type":"string","description":"Optional file glob filter (e.g. *.cpp)"},"regex":{"type":"boolean","description":"Interpret pattern as POSIX extended regex (default false)"},"ignore_case":{"type":"boolean","description":"Case-insensitive match (default false)"},"max_results":{"type":"integer","description":"Maximum matches to return (default 100)"}},"required":["pattern"]})JSON",
        },
        {
            "web_fetch",
            "Fetch a URL over HTTP/HTTPS using Proteus's embedded mbedTLS stack and return readable text.",
            R"JSON({"type":"object","properties":{"url":{"type":"string","description":"HTTP or HTTPS URL"},"max_bytes":{"type":"integer","description":"Maximum bytes to return (default 24576)"}},"required":["url"]})JSON",
        },
        {
            "shell",
            describe_shell_tool(shell_spec, is_windows_host()),
            R"JSON({"type":"object","properties":{"command":{"type":"string","description":"Command to execute"},"cwd":{"type":"string","description":"Optional working directory"},"timeout":{"type":"number","description":"Timeout in seconds (default 120, max 3600)"},"timeout_ms":{"type":"integer","description":"Timeout in milliseconds (default 120000, max 3600000)"},"background":{"type":"boolean","description":"Run as a tracked background task and return a task handle immediately (default false)"},"label":{"type":"string","description":"Optional short display label for the background tracker"},"notify":{"type":"boolean","description":"Emit a reactive completion notification when a background shell finishes (default true)"}},"required":["command"]})JSON",
        },
        {
            "shell_status",
            "Check status and exit code of a background shell task.",
            R"JSON({"type":"object","properties":{"task_id":{"type":"string","description":"Background task ID returned by shell"}},"required":["task_id"]})JSON",
        },
        {
            "shell_output",
            "Read recent stdout/stderr output from a background shell task.",
            R"JSON({"type":"object","properties":{"task_id":{"type":"string","description":"Background task ID"},"max_bytes":{"type":"integer","description":"Maximum tail bytes (default 16384)"}},"required":["task_id"]})JSON",
        },
        {
            "shell_kill",
            "Terminate a running background shell task.",
            R"JSON({"type":"object","properties":{"task_id":{"type":"string","description":"Background task ID"}},"required":["task_id"]})JSON",
        },
        {
            "watch",
            "Create a local reactive watcher tracked in the background system. Kinds: 'output' (match regex/substring on a background shell or subagent output stream), 'exit' (notify when a tracked task ID or OS PID exits), 'file' (watch a file or directory + optional glob for create/modify/delete changes), or 'timer' (one-shot or recurring interval timer). Watchers emit notifications automatically without polling. Optional on_trigger='turn' binds an autonomous follow-up turn (requires explicit permission).",
            R"JSON({"type":"object","properties":{"kind":{"type":"string","enum":["output","exit","file","timer"],"description":"Watcher type: output, exit, file, or timer"},"target":{"type":"string","description":"Task ID (for output/exit), numeric PID (for exit), or file/dir path (for file)"},"pattern":{"type":"string","description":"Regex/substring pattern (for output) or file glob filter such as **/*.cpp (for file)"},"regex":{"type":"boolean","description":"Treat output pattern as POSIX extended regex (default true)"},"ignore_case":{"type":"boolean","description":"Case-insensitive output matching (default false)"},"from_start":{"type":"boolean","description":"For output watchers, scan already-buffered output from start (default true)"},"delay_ms":{"type":"integer","description":"Initial delay in ms for timer watchers"},"interval_ms":{"type":"integer","description":"Repeat interval in ms (timer) or poll interval in ms (file, default 500)"},"timeout_ms":{"type":"integer","description":"Optional watcher timeout in ms"},"repeat":{"type":"boolean","description":"Keep watching after first trigger up to max_triggers (default false)"},"max_triggers":{"type":"integer","description":"Max trigger count when repeat=true (default 10)"},"label":{"type":"string","description":"Optional short display label"},"notify":{"type":"boolean","description":"Emit reactive notification/wakeup when triggered (default true)"},"on_trigger":{"type":"string","enum":["notify","turn"],"description":"Action on trigger: 'notify' (default passive note) or 'turn' (autonomous follow-up turn)"},"prompt":{"type":"string","description":"Prompt template required when on_trigger='turn' (supports {{event}}, {{target}}, {{summary}}, {{match}}, {{exit_code}}, {{count}})"},"only_on_failure":{"type":"boolean","description":"For exit watchers with on_trigger='turn', only fire on non-zero exit or failure/timeout (default false)"},"max_auto_turns":{"type":"integer","description":"Hard cap on auto-turns for this watcher (default 5, clamped 1..50)"},"cooldown_ms":{"type":"integer","description":"Minimum ms between auto-turns to coalesce bursts (default 5000, min 250)"}},"required":["kind"]})JSON",
        },
        {
            "bg_list",
            "List all tracked background shells, async subagents, and watchers with live status, elapsed time, and progress.",
            R"JSON({"type":"object","properties":{"kind":{"type":"string","enum":["all","shell","subagent","watcher"],"description":"Optional kind filter (default all)"},"active_only":{"type":"boolean","description":"Only show currently running items (default false)"}}})JSON",
        },
        {
            "bg_inspect",
            "Inspect full status, metadata, recent activity/output tail, and result of a tracked background shell, async subagent, or watcher.",
            R"JSON({"type":"object","properties":{"id":{"type":"string","description":"Tracked item ID (e.g. bg_..., sa_..., w_...)"},"tail_lines":{"type":"integer","description":"Maximum recent lines to include (default 40)"}},"required":["id"]})JSON",
        },
        {
            "bg_wait",
            "Block cleanly (no polling loop) until one or more tracked background shells, async subagents, or watchers complete/trigger, or timeout_ms elapses.",
            R"JSON({"type":"object","properties":{"ids":{"type":"array","items":{"type":"string"},"description":"List of item IDs to wait on (omit to wait for any active background item)"},"id":{"type":"string","description":"Single item ID to wait on"},"mode":{"type":"string","enum":["any","all"],"description":"Wait for 'any' or 'all' specified IDs (default 'all' when multiple IDs given, else 'any')"},"timeout_ms":{"type":"integer","description":"Maximum wait duration in ms (default 30000, max 3600000)"},"timeout":{"type":"number","description":"Maximum wait duration in seconds"}}})JSON",
        },
        {
            "bg_cancel",
            "Cancel or kill a running background shell, async subagent, or watcher by ID (or pass id='all' to cancel all active background items).",
            R"JSON({"type":"object","properties":{"id":{"type":"string","description":"Tracked item ID or 'all'"}},"required":["id"]})JSON",
        },
    };
}

ShellContext shell_context_for(const std::string& workspace_dir,
                               const std::string& shell_spec,
                               std::string_view cwd_arg) {
    ShellContext ctx;
    if (!trim(shell_spec).empty()) ctx.kind = resolve_shell_spec(shell_spec).kind;
    ctx.workspace_dir = normalize_slashes(workspace_dir);
    if (!cwd_arg.empty()) ctx.cwd = resolve_workspace_path(workspace_dir, cwd_arg);
    return ctx;
}

PermissionRequest build_builtin_permission_request(const std::string& workspace_dir,
                                                   const std::string& tool_name,
                                                   const std::string& args_json,
                                                   const std::string& shell_spec) {
    PermissionRequest req;
    req.tool_name = tool_name;
    yyjson_doc* doc = yyjson_read(args_json.c_str(), args_json.size(), 0);
    yyjson_val* root = doc ? yyjson_doc_get_root(doc) : nullptr;

    if (tool_name == "read" || tool_name == "write" || tool_name == "edit" ||
        tool_name == "glob" || tool_name == "grep") {
        std::string p = json_get_str_alias(
            root, {"path", "file_path", "filePath", "filename", "file", "absolute_path"});
        req.target = resolve_workspace_path(workspace_dir, p);
        std::string asked = plain_path(req.target);
        resolve_file_request(req, workspace_dir);
        req.summary = tool_name + " " + req.target;
        if (!same_path(asked, req.target)) {
            req.summary = tool_name + " " + asked + ", which leads to " + req.target;
        } else if (!req.file.certain) {
            req.summary += ", which goes through a link that can't be followed";
        }
    } else if (tool_name == "shell") {
        req.target = json_get_str_alias(root, {"command", "cmd", "script"});
        req.summary = "Run shell command";
        req.details = req.target;
        req.shell = shell_context_for(workspace_dir, shell_spec, json_get_str(root, "cwd"));
    } else if (tool_name == "web_fetch") {
        req.target = json_get_str(root, "url");
        req.summary = "Fetch URL";
    } else if (tool_name == "watch") {
        std::string wk = to_lower(trim(json_get_str(root, "kind")));
        std::string tgt = trim(json_get_str_alias(root, {"target", "task_id", "path", "id"}));
        std::string on_trig = to_lower(trim(json_get_str(root, "on_trigger", "notify")));
        std::string target_label = tgt.empty() ? wk : (wk + ":" + tgt);
        if (on_trig == "turn") {
            std::string prompt = json_get_str(root, "prompt");
            req.tool_name = "watch:auto_turn";
            req.target = target_label + "@" + sha256_hex(prompt).substr(0, 12);
            req.summary = "Bind autonomous watcher trigger on " + target_label;
            req.details = std::move(prompt);
        } else {
            req.target = target_label;
            req.summary = "Watch " + req.target;
        }
    } else if (tool_name == "bg_list" || tool_name == "bg_inspect" ||
               tool_name == "bg_wait" || tool_name == "bg_cancel") {
        req.target = json_get_str_alias(root, {"id", "task_id"});
        req.summary = tool_name + (req.target.empty() ? "" : (" " + req.target));
    } else {
        req.target = json_get_str(root, "task_id");
        req.summary = tool_name + " " + req.target;
    }

    if (doc) yyjson_doc_free(doc);
    return req;
}

static bool atomic_write_file(const std::string& path,
                              const std::string& content,
                              std::string& err_out) {
    struct stat prev_st {};
    bool had_prev = (stat(path.c_str(), &prev_st) == 0 && S_ISREG(prev_st.st_mode));
    std::string tmp_path = path + ".proteus.tmp." + generate_id("w");
    FILE* f = std::fopen(tmp_path.c_str(), "wb");
    if (f) {
        size_t written = std::fwrite(content.data(), 1, content.size(), f);
        int fl = std::fflush(f);
        std::fclose(f);
        if (written == content.size() && fl == 0) {
            if (had_prev) chmod(tmp_path.c_str(), prev_st.st_mode & 07777);
            if (std::rename(tmp_path.c_str(), path.c_str()) == 0) {
                return true;
            }
        }
        std::remove(tmp_path.c_str());
    }
    // Fallback to direct write if atomic rename isn't possible (e.g. symlink or cross-device).
    FILE* df = std::fopen(path.c_str(), "wb");
    if (!df) {
        err_out = "cannot open for write: " + path + " (" + std::strerror(errno) + ")";
        return false;
    }
    size_t written = std::fwrite(content.data(), 1, content.size(), df);
    std::fclose(df);
    if (written != content.size()) {
        err_out = "short write on " + path;
        return false;
    }
    return true;
}

// Cleans what `read` shows. The result says so, because writing that text back would change the file.
static ToolExecutionResult finish_read(std::string shown) {
    size_t replaced = 0;
    shown = to_valid_utf8(std::move(shown), &replaced);
    if (replaced > 0) {
        if (shown.back() != '\n') shown.push_back('\n');
        shown += "[" + std::to_string(replaced) +
                 " byte(s) above are not valid UTF-8 and are shown as \uFFFD. The file still has the "
                 "original bytes. To keep them, change it with `edit` and leave \uFFFD out of the "
                 "target and the replacement; `write` would lose them.]";
    }
    return {std::move(shown), false, "", "allow"};
}

static ToolExecutionResult run_read_tool(const ToolRuntime& rt, yyjson_val* args) {
    std::string raw_path = json_get_str_alias(
        args, {"path", "file_path", "filePath", "filename", "file", "absolute_path"});
    if (raw_path.empty()) {
        return {format_missing_args_error(
                    "read", args,
                    {{"path", "required file path"},
                     {"offset", "1-based start line, default 1"},
                     {"limit", "max lines, default 400"},
                     {"outline", "bool, return declaration outline"},
                     {"symbol", "declaration name to extract"}},
                    {"path"}),
                true, "", "allow"};
    }
    std::string path = resolve_workspace_path(rt.workspace_dir, raw_path);
    int64_t offset = json_get_i64_alias(args, {"offset", "start_line", "line"}, 1);
    int64_t limit = json_get_i64_alias(args, {"limit", "lines", "max_lines"}, 400);
    bool outline = json_get_bool(args, "outline", false);
    std::string symbol = json_get_str(args, "symbol");
    if (offset < 1) offset = 1;
    if (limit < 1) limit = 1;
    if (limit > 2000) limit = 2000;

    bool from_virtual = false;
    std::string raw_text;
    FileStamp stamp;
    if (rt.dry_run_overlay) {
        if (auto vf = rt.dry_run_overlay->get_virtual_file(path); vf.has_value()) {
            from_virtual = true;
            raw_text = std::move(*vf);
        }
    }
    if (!from_virtual) {
        stamp = stat_file_stamp(path);
        auto content = OverlayFS::read_raw_file(path);
        if (!content.ok()) return {"Error: " + content.error->message, true, "", "allow"};
        raw_text = std::move(*content.value);
    }
    if (looks_binary(raw_text)) {
        return {"Error: file appears to be binary (" + std::to_string(raw_text.size()) +
                    " bytes)",
                true, "", "allow"};
    }

    auto lines = split_lines(raw_text);

    // Outline & symbol modes never count as full reads for the overwrite guard.
    if (outline) {
        std::string res_out = extract_file_outline(raw_path, lines);
        if (from_virtual) res_out += "\n[dry-run virtual buffer]";
        return finish_read(std::move(res_out));
    }
    if (!symbol.empty()) {
        auto sres = extract_file_symbol(raw_path, lines, symbol);
        if (!sres.ok()) return {"Error: " + sres.error->message, true, "", "allow"};
        if (from_virtual) *sres.value += "\n[dry-run virtual buffer]";
        return finish_read(std::move(*sres.value));
    }

    size_t start_idx = static_cast<size_t>(offset - 1);
    if (start_idx >= lines.size()) {
        if (!from_virtual && lines.empty() && rt.read_ledger && stamp.valid) {
            rt.read_ledger->record_read(path, stamp, sha256_hex(raw_text), 1, 0, 0, raw_text);
        }
        std::string eof_msg = "(EOF: file has " + std::to_string(lines.size()) + " lines)";
        if (from_virtual) eof_msg += " [dry-run virtual buffer]";
        return {std::move(eof_msg), false, "", "allow"};
    }
    size_t end_idx = std::min(lines.size(), start_idx + static_cast<size_t>(limit));

    if (!from_virtual && rt.read_ledger && rt.enable_feedback && stamp.valid &&
        rt.read_ledger->check_and_mark_repeated_read(path, stamp, start_idx + 1, end_idx)) {
        std::string note = "Not shown again: lines " + std::to_string(start_idx + 1) + "-" +
                           std::to_string(end_idx) + " of " + raw_path +
                           " are already in context and unchanged (call read once more to force re-display).";
        return {rt.session_tag.empty() ? note : wrap_harness_note(rt.session_tag, "note", note),
                false, "", "allow"};
    }

    std::string out;
    char lnum[32];
    size_t shown_end = start_idx;
    bool truncated = false;
    for (size_t i = start_idx; i < end_idx; ++i) {
        std::snprintf(lnum, sizeof(lnum), "%zu: ", i + 1);
        out += lnum;
        out += lines[i];
        out.push_back('\n');
        shown_end = i + 1;
        if (out.size() > 49152) {
            out += "...(truncated at 48 KiB)\n";
            truncated = true;
            break;
        }
    }
    if (shown_end < lines.size()) {
        out += "[Showing lines " + std::to_string(start_idx + 1) + "-" +
               std::to_string(shown_end) + " of " + std::to_string(lines.size()) + "]";
    }
    if (from_virtual) {
        out += (out.empty() || out.back() == '\n') ? "[dry-run virtual buffer]"
                                                   : "\n[dry-run virtual buffer]";
    }

    if (!from_virtual && rt.read_ledger && stamp.valid) {
        size_t recorded_end = truncated ? shown_end : end_idx;
        rt.read_ledger->record_read(path, stamp, sha256_hex(raw_text),
                                    start_idx + 1, recorded_end, lines.size(), raw_text);
    }
    return finish_read(std::move(out));
}

static ToolExecutionResult run_write_tool(const ToolRuntime& rt, yyjson_val* args) {
    std::string raw_path = json_get_str_alias(
        args, {"path", "file_path", "filePath", "filename", "file", "absolute_path"});
    bool has_content = json_has_str_alias(args, {"content", "contents", "text", "data"});
    std::string content = json_get_str_alias(args, {"content", "contents", "text", "data"});
    if (raw_path.empty() || !has_content) {
        auto expected = std::initializer_list<std::pair<const char*, const char*>>{
            {"path", "required target file path"},
            {"content", "required full file contents"}};
        if (raw_path.empty() && !has_content) {
            return {format_missing_args_error("write", args, expected, {"path", "content"}),
                    true, "", "allow"};
        }
        if (raw_path.empty()) {
            return {format_missing_args_error("write", args, expected, {"path"}),
                    true, "", "allow"};
        }
        return {format_missing_args_error("write", args, expected, {"content"}),
                true, "", "allow"};
    }
    std::string path = resolve_workspace_path(rt.workspace_dir, raw_path);

    if (rt.dry_run_overlay) {
        bool already_staged = rt.dry_run_overlay->has_virtual_file(path);
        std::string old_content;
        bool existed_orig = false;
        FileStamp orig_stamp;
        if (already_staged) {
            old_content = *rt.dry_run_overlay->get_virtual_file(path);
        } else {
            // Write-before-read guard still protects unread/stale real files on first touch.
            if (rt.read_ledger) {
                auto guard = rt.read_ledger->check_write_allowed(path);
                if (!guard.ok()) {
                    return {"Error: " + guard.error->message, true, "", "allow"};
                }
            }
            orig_stamp = stat_file_stamp(path);
            if (auto prev = OverlayFS::read_raw_file(path); prev.ok()) {
                existed_orig = true;
                old_content = std::move(*prev.value);
            }
        }
        Status st = rt.dry_run_overlay->set_virtual_file(path, old_content, existed_orig,
                                                         orig_stamp, content);
        if (!st.ok()) {
            return {"Error: " + st.error->message, true, "", "allow"};
        }
        std::string msg = "[dry-run] Would write " + std::to_string(content.size()) +
                          " bytes to " + raw_path;
        std::string diff = make_tool_diff_preview(raw_path, old_content, content);
        return {std::move(msg), false, std::move(diff), "allow"};
    }

    // Write-before-read guard protects against accidentally clobbering unread/stale files.
    if (rt.read_ledger) {
        auto guard = rt.read_ledger->check_write_allowed(path);
        if (!guard.ok()) {
            return {"Error: " + guard.error->message, true, "", "allow"};
        }
    }

    std::string old_content;
    if (auto prev = OverlayFS::read_raw_file(path); prev.ok()) {
        old_content = std::move(*prev.value);
    }

    auto mk = ensure_parent_dirs(path);
    if (!mk.ok()) return {"Error: " + mk.error->message, true, "", "allow"};

    std::string werr;
    if (!atomic_write_file(path, content, werr)) {
        return {"Error: " + werr, true, "", "allow"};
    }

    if (rt.read_ledger) {
        rt.read_ledger->record_harness_write(path, content);
    }

    std::string msg = "Wrote " + std::to_string(content.size()) + " bytes to " + raw_path;
    if (rt.syntax_checker && rt.enable_feedback) {
        std::string note = rt.syntax_checker->check_and_format_note(rt.workspace_dir, path);
        if (!note.empty()) {
            msg += "\n" + (rt.session_tag.empty() ? note
                                                  : wrap_harness_note(rt.session_tag, "note", note));
        }
    }

    std::string diff = make_tool_diff_preview(raw_path, old_content, content);
    return {std::move(msg), false, std::move(diff), "allow"};
}

static ToolExecutionResult run_edit_tool(const ToolRuntime& rt, yyjson_val* args) {
    const std::initializer_list<std::pair<const char*, const char*>> expected_params = {
        {"path", "required file path"},
        {"target", "exact text to replace (single-hunk mode)"},
        {"replacement", "replacement text (single-hunk mode)"},
        {"replace_all", "bool, replace all occurrences (default false)"},
        {"edits", "array of {target, replacement} for atomic batch edit"}};

    std::string raw_path = json_get_str_alias(
        args, {"path", "file_path", "filePath", "filename", "file", "absolute_path"});
    if (raw_path.empty()) {
        return {format_missing_args_error("edit", args, expected_params, {"path"}),
                true, "", "allow"};
    }

    yyjson_val* edits_val = yyjson_obj_get(args, "edits");
    bool has_edits_field = (edits_val != nullptr && !yyjson_is_null(edits_val));
    std::string target_raw =
        json_get_str_alias(args, {"target", "old_string", "oldText", "old_str", "old"});
    bool has_repl =
        json_has_str_alias(args, {"replacement", "new_string", "newText", "new_str", "new"});
    std::string replacement_raw =
        json_get_str_alias(args, {"replacement", "new_string", "newText", "new_str", "new"});
    bool replace_all = json_get_bool(args, "replace_all", false);

    if (!has_edits_field) {
        bool has_target = !target_raw.empty();
        if (!has_target && !has_repl) {
            return {format_missing_args_error("edit", args, expected_params,
                                              {"target", "replacement"}),
                    true, "", "allow"};
        }
        if (!has_target) {
            return {format_missing_args_error("edit", args, expected_params, {"target"}),
                    true, "", "allow"};
        }
        if (!has_repl) {
            return {format_missing_args_error("edit", args, expected_params, {"replacement"}),
                    true, "", "allow"};
        }
    } else if (!target_raw.empty()) {
        return {"Error: provide either 'edits' (batch mode) or 'target'/'replacement' (single-hunk mode), not both. No edit was applied; the file is unchanged.",
                true, "", "allow"};
    }

    std::string path = resolve_workspace_path(rt.workspace_dir, raw_path);
    std::string orig;
    FileStamp orig_stamp;
    bool edit_from_virtual = false;
    if (rt.dry_run_overlay) {
        if (auto vf = rt.dry_run_overlay->get_virtual_file(path); vf.has_value()) {
            edit_from_virtual = true;
            orig = std::move(*vf);
        }
    }
    if (!edit_from_virtual) {
        if (rt.dry_run_overlay) orig_stamp = stat_file_stamp(path);
        auto orig_res = OverlayFS::read_raw_file(path);
        if (!orig_res.ok()) return {"Error: " + orig_res.error->message, true, "", "allow"};
        orig = std::move(*orig_res.value);
    }
    bool orig_is_crlf = (orig.find("\r\n") != std::string::npos);
    std::string orig_lf = orig_is_crlf ? normalize_to_lf(orig) : orig;

    std::string updated_lf;
    size_t count = 0;
    bool batch_mode = false;

    if (has_edits_field) {
        batch_mode = true;
        if (!yyjson_is_arr(edits_val) || yyjson_arr_size(edits_val) == 0) {
            return {"Error: 'edits' must be a non-empty array of {target, replacement} objects. No edit was applied; the file is unchanged.",
                    true, "", "allow"};
        }

        struct PlannedEdit {
            size_t index = 0;
            size_t start = 0;
            size_t end = 0;
            std::string replacement_lf;
        };
        std::vector<PlannedEdit> planned;
        std::vector<std::string> errors;
        size_t n = yyjson_arr_size(edits_val);
        planned.reserve(n);

        auto format_dup_locations = [&](std::string_view needle) -> std::string {
            size_t occ = 0;
            size_t pos = 0;
            std::vector<size_t> line_nums;
            size_t cur_line = 1;
            size_t scan_pos = 0;
            while (true) {
                size_t f = orig_lf.find(needle, pos);
                if (f == std::string::npos) break;
                ++occ;
                if (line_nums.size() < 5) {
                    while (scan_pos < f) {
                        if (orig_lf[scan_pos] == '\n') ++cur_line;
                        ++scan_pos;
                    }
                    line_nums.push_back(cur_line);
                }
                pos = f + std::max<size_t>(1, needle.size());
            }
            std::string s = std::to_string(occ) + " occurrences at lines ";
            for (size_t li = 0; li < line_nums.size(); ++li) {
                if (li > 0) s += ", ";
                s += std::to_string(line_nums[li]);
            }
            if (occ > line_nums.size()) s += ", ...";
            return s;
        };

        for (size_t i = 0; i < n; ++i) {
            yyjson_val* item = yyjson_arr_get(edits_val, i);
            std::string prefix = "edits[" + std::to_string(i) + "]: ";
            if (!yyjson_is_obj(item)) {
                errors.push_back(prefix + "must be an object with 'target' and 'replacement'");
                continue;
            }
            std::string t_raw =
                json_get_str_alias(item, {"target", "old_string", "oldText", "old_str", "old"});
            bool item_has_repl =
                json_has_str_alias(item, {"replacement", "new_string", "newText", "new_str", "new"});
            std::string r_raw =
                json_get_str_alias(item, {"replacement", "new_string", "newText", "new_str", "new"});
            bool item_replace_all = json_get_bool(item, "replace_all", replace_all);
            if (t_raw.empty()) {
                errors.push_back(prefix + "'target' must be non-empty");
                continue;
            }
            if (!item_has_repl) {
                errors.push_back(prefix + "'replacement' is required");
                continue;
            }
            std::string t_lf = normalize_to_lf(t_raw);
            std::string r_lf = normalize_to_lf(r_raw);
            if (t_lf.empty()) {
                errors.push_back(prefix + "'target' must be non-empty");
                continue;
            }
            if (t_lf == r_lf) {
                errors.push_back(prefix + "no-op edit ('target' and 'replacement' are identical)");
                continue;
            }
            size_t first = orig_lf.find(t_lf);
            if (first == std::string::npos) {
                std::string msg = prefix + "target string not found in " + raw_path;
                std::string hint = find_closest_match_hint(orig_lf, t_lf);
                if (!hint.empty()) msg += "\n" + hint;
                errors.push_back(std::move(msg));
                continue;
            }
            if (item_replace_all) {
                size_t pos = first;
                while (pos != std::string::npos) {
                    planned.push_back(PlannedEdit{i, pos, pos + t_lf.size(), r_lf});
                    pos = orig_lf.find(t_lf, pos + t_lf.size());
                }
                continue;
            }
            if (orig_lf.find(t_lf, first + 1) != std::string::npos) {
                errors.push_back(prefix + "target string appears multiple times (" +
                                 format_dup_locations(t_lf) + ") in " + raw_path +
                                 "; provide more surrounding context or set replace_all=true");
                continue;
            }
            planned.push_back(PlannedEdit{i, first, first + t_lf.size(), std::move(r_lf)});
        }

        std::sort(planned.begin(), planned.end(), [](const PlannedEdit& a, const PlannedEdit& b) {
            if (a.start != b.start) return a.start < b.start;
            if (a.end != b.end) return a.end < b.end;
            return a.index < b.index;
        });
        size_t max_end = 0;
        size_t max_end_idx = 0;
        for (size_t k = 0; k < planned.size(); ++k) {
            if (k > 0 && planned[k].start < max_end) {
                errors.push_back("edits[" + std::to_string(max_end_idx) +
                                 "] and edits[" + std::to_string(planned[k].index) +
                                 "]: overlapping target spans");
            }
            if (k == 0 || planned[k].end > max_end) {
                max_end = planned[k].end;
                max_end_idx = planned[k].index;
            }
        }

        if (!errors.empty()) {
            std::string err =
                "Error: edit failed; no edit was applied and the file is unchanged.\n";
            for (const auto& e : errors) {
                err += "- " + e + "\n";
            }
            return {std::move(err), true, "", "allow"};
        }

        updated_lf.reserve(orig_lf.size());
        size_t cursor = 0;
        for (const auto& pe : planned) {
            updated_lf.append(orig_lf, cursor, pe.start - cursor);
            updated_lf.append(pe.replacement_lf);
            cursor = pe.end;
        }
        updated_lf.append(orig_lf, cursor, std::string::npos);
        count = planned.size();
    } else {
        std::string target_lf = normalize_to_lf(target_raw);
        std::string replacement_lf = normalize_to_lf(replacement_raw);
        if (target_lf == replacement_lf) {
            return {"Error: no-op edit ('target' and 'replacement' are identical). No edit was applied; the file is unchanged.",
                    true, "", "allow"};
        }

        size_t first = orig_lf.find(target_lf);
        if (first == std::string::npos) {
            std::string msg = "Error: target string not found in " + raw_path + ".";
            std::string hint = find_closest_match_hint(orig_lf, target_lf);
            if (!hint.empty()) msg += "\n" + hint;
            msg += "\nNo edit was applied; the file is unchanged.";
            return {std::move(msg), true, "", "allow"};
        }

        if (replace_all) {
            size_t pos = 0;
            while (true) {
                size_t found = orig_lf.find(target_lf, pos);
                if (found == std::string::npos) {
                    updated_lf.append(orig_lf, pos, std::string::npos);
                    break;
                }
                updated_lf.append(orig_lf, pos, found - pos);
                updated_lf.append(replacement_lf);
                pos = found + target_lf.size();
                ++count;
            }
        } else {
            if (orig_lf.find(target_lf, first + 1) != std::string::npos) {
                size_t occ = 0;
                size_t pos = 0;
                std::vector<size_t> line_nums;
                size_t cur_line = 1;
                size_t scan_pos = 0;
                while (true) {
                    size_t f = orig_lf.find(target_lf, pos);
                    if (f == std::string::npos) break;
                    ++occ;
                    if (line_nums.size() < 5) {
                        while (scan_pos < f) {
                            if (orig_lf[scan_pos] == '\n') ++cur_line;
                            ++scan_pos;
                        }
                        line_nums.push_back(cur_line);
                    }
                    pos = f + std::max<size_t>(1, target_lf.size());
                }
                std::string locs = std::to_string(occ) + " occurrences at lines ";
                for (size_t li = 0; li < line_nums.size(); ++li) {
                    if (li > 0) locs += ", ";
                    locs += std::to_string(line_nums[li]);
                }
                if (occ > line_nums.size()) locs += ", ...";
                return {"Error: target string appears multiple times (" + locs +
                            ") in " + raw_path +
                            "; provide more surrounding context or set replace_all=true. No edit was applied; the file is unchanged.",
                        true, "", "allow"};
            }
            updated_lf =
                orig_lf.substr(0, first) + replacement_lf + orig_lf.substr(first + target_lf.size());
            count = 1;
        }
    }

    std::string updated = orig_is_crlf ? lf_to_crlf(updated_lf) : std::move(updated_lf);

    if (rt.dry_run_overlay) {
        Status st = rt.dry_run_overlay->set_virtual_file(path, orig, /*existed_originally=*/true,
                                                         orig_stamp, updated);
        if (!st.ok()) {
            return {"Error: " + st.error->message, true, "", "allow"};
        }
        std::string diff = make_tool_diff_preview(raw_path, orig, updated);
        size_t added_lines = 0;
        size_t removed_lines = 0;
        for (const auto& dl : split_lines(diff)) {
            if (dl.starts_with("+") && !dl.starts_with("+++")) ++added_lines;
            else if (dl.starts_with("-") && !dl.starts_with("---")) ++removed_lines;
        }
        std::string msg = "[dry-run] Would " +
                          std::string(batch_mode ? "apply " : "replace ") +
                          std::to_string(count) +
                          std::string(batch_mode ? " edit(s) in " : " occurrence(s) in ") +
                          raw_path + " (+" + std::to_string(added_lines) + "/-" +
                          std::to_string(removed_lines) + " lines).";
        return {std::move(msg), false, std::move(diff), "allow"};
    }

    std::string werr;
    if (!atomic_write_file(path, updated, werr)) {
        return {"Error: " + werr, true, "", "allow"};
    }

    if (rt.read_ledger) {
        rt.read_ledger->record_harness_write(path, updated);
    }

    std::string diff = make_tool_diff_preview(raw_path, orig, updated);
    size_t added_lines = 0;
    size_t removed_lines = 0;
    for (const auto& dl : split_lines(diff)) {
        if (dl.starts_with("+") && !dl.starts_with("+++")) ++added_lines;
        else if (dl.starts_with("-") && !dl.starts_with("---")) ++removed_lines;
    }
    // Keep full unified diff in `diff_preview` for the TUI, while returning a compact summary
    // to the LLM so edits don't double-pay for the same code already present in tool_call args.
    std::string msg =
        (batch_mode ? ("Applied " + std::to_string(count) + " edit(s) in ")
                    : ("Replaced " + std::to_string(count) + " occurrence(s) in ")) +
        raw_path + " (+" + std::to_string(added_lines) + "/-" + std::to_string(removed_lines) +
        " lines).";
    if (rt.syntax_checker && rt.enable_feedback) {
        std::string note = rt.syntax_checker->check_and_format_note(rt.workspace_dir, path);
        if (!note.empty()) {
            msg += "\n" + (rt.session_tag.empty() ? note
                                                  : wrap_harness_note(rt.session_tag, "note", note));
        }
    }
    return {std::move(msg), false, std::move(diff), "allow"};
}

static ToolExecutionResult run_glob_tool(const ToolRuntime& rt, yyjson_val* args) {
    std::string pattern = json_get_str(args, "pattern");
    if (pattern.empty()) {
        return {format_missing_args_error("glob", args,
                                          {{"pattern", "required glob pattern"},
                                           {"path", "optional root directory"}},
                                          {"pattern"}),
                true, "", "allow"};
    }
    std::string base = resolve_workspace_path(
        rt.workspace_dir,
        json_get_str_alias(args,
                           {"path", "file_path", "filePath", "filename", "file", "absolute_path"}));
    auto ignore = load_gitignore_patterns(base);
    bool home_guard = is_home_directory_path(base);
    size_t file_cap = home_guard ? 2000 : 20000;
    int depth_cap = home_guard ? 3 : 64;

    std::vector<std::string> files;
    std::string real_base = rt.exclude_sensitive_files ? realpath_or_self(base) : "";
    std::string real_ws = rt.exclude_sensitive_files ? realpath_or_self(rt.workspace_dir) : "";
    bool base_is_sensitive =
        rt.exclude_sensitive_files &&
        (is_sensitive_secret_path(sensitive_path_for_check(rt.workspace_dir, base)) ||
         is_sensitive_secret_path(sensitive_path_for_check(real_ws, real_base)));
    if (!base_is_sensitive) {
        walk_files_recursive(base, "", ignore, files, file_cap, 0, depth_cap,
                             rt.exclude_sensitive_files, rt.workspace_dir, real_base, real_ws);
    }

    std::string out;
    size_t matched = 0;
    for (const auto& rel : files) {
        if (glob_match(pattern, rel)) {
            out += rel + "\n";
            ++matched;
            if (matched >= 500) {
                out += "...(capped at 500 matches)\n";
                break;
            }
        }
    }
    if (home_guard && files.size() >= file_cap) {
        out += "...(capped at depth 3 / 2000 files in home directory; pass a narrower 'path')\n";
    }
    if (matched == 0) out = "(no matching files)";
    return {std::move(out), false, "", "allow"};
}

static ToolExecutionResult run_grep_tool(const ToolRuntime& rt, yyjson_val* args) {
    std::string pattern = json_get_str(args, "pattern");
    if (pattern.empty()) {
        return {format_missing_args_error("grep", args,
                                          {{"pattern", "required search pattern"},
                                           {"path", "optional directory or file path"},
                                           {"glob", "optional file glob filter"},
                                           {"regex", "bool, POSIX extended regex"},
                                           {"ignore_case", "bool, case-insensitive"},
                                           {"max_results", "int, default 100"}},
                                          {"pattern"}),
                true, "", "allow"};
    }
    std::string base = resolve_workspace_path(
        rt.workspace_dir,
        json_get_str_alias(args,
                           {"path", "file_path", "filePath", "filename", "file", "absolute_path"}));
    std::string file_glob = json_get_str(args, "glob");
    bool use_regex = json_get_bool(args, "regex", false);
    bool ignore_case = json_get_bool(args, "ignore_case", false);
    int64_t max_results = json_get_i64(args, "max_results", 100);
    if (max_results < 1) max_results = 1;
    if (max_results > 500) max_results = 500;

    JSRuntime* re_rt = nullptr;
    JSContext* re_ctx = nullptr;
    uint8_t* re_bc = nullptr;
    std::vector<uint8_t*> re_cap;
    if (use_regex) {
        re_rt = JS_NewRuntime();
        re_ctx = re_rt ? JS_NewContextRaw(re_rt) : nullptr;
        if (!re_ctx) {
            if (re_rt) JS_FreeRuntime(re_rt);
            return {"Error: failed to initialize regex engine", true, "", "allow"};
        }
        int re_len = 0;
        char ebuf[128]{};
        int re_flags = ignore_case ? LRE_FLAG_IGNORECASE : 0;
        re_bc = lre_compile(&re_len, ebuf, sizeof(ebuf),
                            pattern.c_str(), pattern.size(), re_flags, re_ctx);
        if (!re_bc) {
            JS_FreeContext(re_ctx);
            JS_FreeRuntime(re_rt);
            return {"Error: invalid regex: " + std::string(ebuf), true, "", "allow"};
        }
        int cap_cnt = lre_get_capture_count(re_bc);
        re_cap.resize(static_cast<size_t>(cap_cnt > 0 ? cap_cnt * 2 : 2));
    }

    std::string needle = ignore_case ? to_lower(pattern) : pattern;

    std::vector<std::pair<std::string, std::string>> targets;  // (display, abs)
    bool home_capped = false;
    struct stat st {};
    std::string real_base = realpath_or_self(base);
    std::string real_ws = realpath_or_self(rt.workspace_dir);
    std::vector<std::string> skipped_secrets;
    bool base_is_virtual_file =
        (rt.dry_run_overlay && rt.dry_run_overlay->has_virtual_file(base));
    if (base_is_virtual_file || (stat(base.c_str(), &st) == 0 && S_ISREG(st.st_mode))) {
        bool skip = false;
        if (rt.exclude_sensitive_files) {
            skip = is_sensitive_secret_path(sensitive_path_for_check(rt.workspace_dir, base)) ||
                   is_sensitive_secret_path(sensitive_path_for_check(real_ws, real_base));
        }
        if (!skip) {
            targets.emplace_back(base, base);
        }
    } else {
        auto ignore = load_gitignore_patterns(base);
        bool home_guard = is_home_directory_path(base);
        size_t file_cap = home_guard ? 2000 : 10000;
        int depth_cap = home_guard ? 3 : 64;
        std::vector<std::string> rels;
        // A search passes over secret files, unless the user agreed to search this very folder.
        const bool secret_folder =
            is_sensitive_secret_path(sensitive_path_for_check(rt.workspace_dir, base)) ||
            is_sensitive_secret_path(sensitive_path_for_check(real_ws, real_base));
        const bool base_is_sensitive = rt.exclude_sensitive_files && secret_folder;
        const bool skip_secrets = rt.exclude_sensitive_files || !secret_folder;
        if (!base_is_sensitive) {
            walk_files_recursive(base, "", ignore, rels, file_cap, 0, depth_cap, skip_secrets,
                                 rt.workspace_dir, real_base, real_ws, &skipped_secrets);
        }
        home_capped = home_guard && (rels.size() >= file_cap);
        std::set<std::string> seen_abs;
        for (auto& r : rels) {
            if (is_likely_binary_filename(r)) continue;
            if (!file_glob.empty() && !glob_match(file_glob, r)) {
                size_t sl = r.find_last_of('/');
                std::string fname = (sl == std::string::npos) ? r : r.substr(sl + 1);
                if (!glob_match(file_glob, fname)) continue;
            }
            std::string abs = join_path(base, r);
            if (rt.dry_run_overlay) seen_abs.insert(normalize_slashes(abs));
            targets.emplace_back(r, std::move(abs));
        }
        if (rt.dry_run_overlay && !base_is_sensitive) {
            std::string base_norm = normalize_slashes(base);
            while (base_norm.size() > 1 && base_norm.back() == '/') base_norm.pop_back();
            std::string base_prefix = base_norm == "/" ? "/" : (base_norm + "/");
            for (const auto& sp : rt.dry_run_overlay->staged_paths()) {
                std::string sp_norm = normalize_slashes(sp);
                if (seen_abs.count(sp_norm)) continue;
                if (!sp_norm.starts_with(base_prefix)) continue;
                std::string rel = sp_norm.substr(base_prefix.size());
                if (rel.empty() || is_likely_binary_filename(rel)) continue;
                if (skip_secrets &&
                    is_sensitive_secret_path(sensitive_path_for_check(rt.workspace_dir, sp_norm))) {
                    if (std::find(skipped_secrets.begin(), skipped_secrets.end(), rel) ==
                        skipped_secrets.end()) {
                        skipped_secrets.push_back(rel);
                    }
                    continue;
                }
                if (!file_glob.empty() && !glob_match(file_glob, rel)) {
                    size_t sl = rel.find_last_of('/');
                    std::string fname = (sl == std::string::npos) ? rel : rel.substr(sl + 1);
                    if (!glob_match(file_glob, fname)) continue;
                }
                targets.emplace_back(std::move(rel), std::move(sp_norm));
            }
        }
    }

    std::string out;
    int64_t matches = 0;
    constexpr int64_t kMaxGrepFileBytes = 4 * 1024 * 1024;  // Skip > 4 MiB files

    auto find_icase = [](std::string_view hay, std::string_view ndl_lower) -> bool {
        if (ndl_lower.empty()) return true;
        if (ndl_lower.size() > hay.size()) return false;
        unsigned char first = static_cast<unsigned char>(ndl_lower[0]);
        size_t limit = hay.size() - ndl_lower.size();
        for (size_t i = 0; i <= limit; ++i) {
            if (static_cast<unsigned char>(std::tolower(static_cast<unsigned char>(hay[i]))) != first) {
                continue;
            }
            size_t j = 1;
            for (; j < ndl_lower.size(); ++j) {
                if (static_cast<unsigned char>(std::tolower(static_cast<unsigned char>(hay[i + j]))) !=
                    static_cast<unsigned char>(ndl_lower[j])) {
                    break;
                }
            }
            if (j == ndl_lower.size()) return true;
        }
        return false;
    };

    for (const auto& [disp, abs] : targets) {
        if (matches >= max_results) break;
        std::string vbuf;
        const std::string* data_ptr = nullptr;
        std::string disk_buf;
        if (rt.dry_run_overlay) {
            if (auto vf = rt.dry_run_overlay->get_virtual_file(abs); vf.has_value()) {
                vbuf = std::move(*vf);
                if (vbuf.empty() || static_cast<int64_t>(vbuf.size()) > kMaxGrepFileBytes ||
                    looks_binary(vbuf)) {
                    continue;
                }
                data_ptr = &vbuf;
            }
        }
        if (!data_ptr) {
            struct stat fst {};
            if (stat(abs.c_str(), &fst) != 0 || fst.st_size <= 0 || fst.st_size > kMaxGrepFileBytes) {
                continue;
            }
            auto raw = OverlayFS::read_raw_file(abs);
            if (!raw.ok() || looks_binary(*raw.value)) continue;
            disk_buf = std::move(*raw.value);
            data_ptr = &disk_buf;
        }
        const std::string& data = *data_ptr;

        // Ultra-fast literal case-sensitive path: whole-buffer memmem() pre-filter + jump-by-hit!
        if (!use_regex && !ignore_case) {
            const char* base_ptr = data.data();
            size_t data_len = data.size();
            const char* hit_ptr = static_cast<const char*>(
                memmem(base_ptr, data_len, needle.data(), needle.size()));
            if (!hit_ptr) continue;  // Zero line allocations for non-matching files!

            size_t cur_pos = 0;
            size_t cur_line = 1;
            while (hit_ptr && matches < max_results) {
                size_t hit_off = static_cast<size_t>(hit_ptr - base_ptr);
                // Count newlines from cur_pos to hit_off
                const char* scan = base_ptr + cur_pos;
                size_t rem = hit_off - cur_pos;
                while (rem > 0) {
                    const char* nl = static_cast<const char*>(std::memchr(scan, '\n', rem));
                    if (!nl) break;
                    ++cur_line;
                    size_t step = static_cast<size_t>(nl - scan) + 1;
                    scan += step;
                    rem -= step;
                }
                size_t line_start = hit_off;
                while (line_start > 0 && base_ptr[line_start - 1] != '\n') --line_start;
                const char* nl_end = static_cast<const char*>(
                    std::memchr(base_ptr + hit_off, '\n', data_len - hit_off));
                size_t line_end = nl_end ? static_cast<size_t>(nl_end - base_ptr) : data_len;
                size_t disp_end = line_end;
                if (disp_end > line_start && base_ptr[disp_end - 1] == '\r') --disp_end;

                out += disp;
                out.push_back(':');
                out += std::to_string(cur_line);
                out += ": ";
                out.append(base_ptr + line_start, disp_end - line_start);
                out.push_back('\n');
                ++matches;
                if (matches >= max_results) {
                    out += "...(capped at " + std::to_string(max_results) + " matches)\n";
                    break;
                }
                if (line_end >= data_len) break;
                cur_pos = line_end + 1;
                ++cur_line;
                if (cur_pos >= data_len) break;
                hit_ptr = static_cast<const char*>(
                    memmem(base_ptr + cur_pos, data_len - cur_pos, needle.data(), needle.size()));
            }
            continue;
        }

        // Zero-allocation line-by-line scan for case-insensitive literal and regex searches.
        size_t pos = 0;
        size_t line_no = 1;
        while (pos < data.size() && matches < max_results) {
            size_t nl = data.find('\n', pos);
            size_t end = (nl == std::string::npos) ? data.size() : nl;
            size_t disp_end = (end > pos && data[end - 1] == '\r') ? (end - 1) : end;
            std::string_view lv(data.data() + pos, disp_end - pos);

            bool hit = false;
            if (use_regex) {
                int rc = lre_exec(re_cap.data(), re_bc,
                                  reinterpret_cast<const uint8_t*>(lv.data()),
                                  0, static_cast<int>(lv.size()), 0, re_ctx);
                hit = (rc == 1);
            } else {
                hit = find_icase(lv, needle);
            }
            if (hit) {
                out += disp;
                out.push_back(':');
                out += std::to_string(line_no);
                out += ": ";
                out.append(lv.data(), lv.size());
                out.push_back('\n');
                ++matches;
                if (matches >= max_results) {
                    out += "...(capped at " + std::to_string(max_results) + " matches)\n";
                    break;
                }
            }
            if (nl == std::string::npos) break;
            pos = nl + 1;
            ++line_no;
        }
    }

    if (re_bc) lre_realloc(re_ctx, re_bc, 0);
    if (re_ctx) JS_FreeContext(re_ctx);
    if (re_rt) JS_FreeRuntime(re_rt);
    if (matches == 0) out = "(no matches)";
    if (!rt.exclude_sensitive_files) {
        std::string names;
        size_t count = 0;
        for (const auto& s : skipped_secrets) {
            std::string fname = s.substr(s.find_last_of('/') + 1);
            if (!file_glob.empty() && !glob_match(file_glob, s) && !glob_match(file_glob, fname)) continue;
            if (++count <= 5) names += (count > 1 ? ", " : "") + s;
        }
        if (count > 5) names += ", …";
        if (count > 0) {
            if (out.back() != '\n') out.push_back('\n');
            out += "(not searched, may hold secrets: " + names + ". Name one as 'path' to ask for it.)";
        }
    }
    if (home_capped) {
        out += "\n...(search capped at depth 3 / 2000 files in home directory; pass a narrower 'path')";
    }
    return {std::move(out), false, "", "allow"};
}

static ToolExecutionResult run_web_fetch_tool(const ToolRuntime& rt, yyjson_val* args) {
    if (!rt.http) return {"Error: HttpClient unavailable", true, "", "allow"};
    std::string url = json_get_str(args, "url");
    if (url.empty()) return {"Error: 'url' is required", true, "", "allow"};
    int64_t max_bytes = json_get_i64(args, "max_bytes", 24576);
    if (max_bytes < 512) max_bytes = 512;
    if (max_bytes > 131072) max_bytes = 131072;

    HttpRequest req;
    req.method = "GET";
    req.should_cancel = rt.should_cancel;
    req.url = url;
    req.timeout_ms = 25000;
    req.insecure_skip_verify = rt.insecure_skip_verify;
    auto res = rt.http->request(req);
    if (!res.ok()) return {"Error: " + res.error->message, true, "", "allow"};

    std::string ct = to_lower(res.value->meta.get_header("content-type"));
    std::string body = to_valid_utf8(std::move(res.value->body));
    if (ct.find("html") != std::string::npos) body = strip_html_to_text(body);
    if (body.size() > static_cast<size_t>(max_bytes)) {
        utf8_truncate(body, static_cast<size_t>(max_bytes));
        body += "\n...(truncated)";
    }
    std::string hdr = "HTTP " + std::to_string(res.value->meta.status_code) + " " +
                      res.value->meta.status_text + "\n\n";
    bool is_err = res.value->meta.status_code >= 400;
    return {hdr + body, is_err, "", "allow"};
}

static ToolExecutionResult run_shell_tool(const ToolRuntime& rt, yyjson_val* args) {
    std::string command = json_get_str_alias(args, {"command", "cmd", "script"});
    if (command.empty()) {
        return {format_missing_args_error(
                    "shell", args,
                    {{"command", "required shell command"},
                     {"cwd", "optional working directory"},
                     {"timeout", "timeout in seconds (default 120, max 3600)"},
                     {"timeout_ms", "timeout in milliseconds (default 120000, max 3600000)"},
                     {"background", "bool, run as background task"}},
                    {"command"}),
                true, "", "allow"};
    }
    if (rt.dry_run_overlay &&
        !is_readonly_shell_command(command, shell_context_for(rt.workspace_dir, rt.shell,
                                                              json_get_str(args, "cwd")))) {
        rt.dry_run_overlay->record_skipped_command(command, "mutating shell command");
        return {"[dry-run] Skipped mutating shell command: " + sanitize_terminal_preview(command),
                false, "", "allow"};
    }
    std::string cwd = resolve_workspace_path(rt.workspace_dir, json_get_str(args, "cwd"));
    int64_t def_timeout_ms = (rt.default_shell_timeout_ms > 0) ? rt.default_shell_timeout_ms : 120000;
    if (def_timeout_ms < 500) def_timeout_ms = 500;
    if (def_timeout_ms > 3600000) def_timeout_ms = 3600000;
    std::string timeout_err;
    int64_t timeout_ms = json_get_timeout_ms(args, def_timeout_ms, &timeout_err);
    if (!timeout_err.empty()) {
        return {std::move(timeout_err), true, "", "allow"};
    }
    if (timeout_ms < 500) timeout_ms = 500;
    if (timeout_ms > 3600000) timeout_ms = 3600000;

    bool background = json_get_bool(args, "background", false);
    bool use_sandbox = rt.permissions && rt.permissions->sandbox_enabled();

    if (background) {
        if (!rt.shell_tasks) {
            return {"Error: background shell task manager unavailable", true, "", "allow"};
        }
        std::string label = json_get_str(args, "label");
        bool notify = json_get_bool(args, "notify", true);
        auto id = rt.shell_tasks->start_background(command, cwd, use_sandbox, label, notify, rt.shell);
        if (!id.ok()) return {"Error: " + id.error->message, true, "", "allow"};
        return {"Started background shell task: " + *id.value, false, "", "allow"};
    }

    auto format_shell_result = [&](int code,
                                   bool was_timeout,
                                   int64_t elapsed_ms,
                                   const std::string& raw_output,
                                   const std::string& raw_log_path,
                                   uint64_t raw_file_size,
                                   bool raw_truncated) -> ToolExecutionResult {
        std::string cleaned = clean_terminal_output(raw_output);
        std::string shaped = shape_large_output(cleaned, rt.spill_dir, "sh", 14336);
        if (raw_truncated && !raw_log_path.empty() &&
            shaped.find(raw_log_path) == std::string::npos) {
            shaped += "\n(full raw output: " + raw_log_path + ", " +
                      std::to_string(raw_file_size) + " bytes)";
        }
        std::string elapsed_note = format_elapsed_suffix(elapsed_ms);
        if (was_timeout) {
            return {"Error: command timed out after " + std::to_string(timeout_ms) + " ms" +
                        elapsed_note +
                        "\nIf the command needs longer, re-run with a larger timeout (seconds) or timeout_ms, or set background=true.\n" +
                        shaped,
                    true, "", "allow"};
        }
        return {"exit_code: " + std::to_string(code) + elapsed_note + "\n" + shaped,
                code != 0, "", "allow"};
    };

    // POSIX: file-backed stdout/stderr + dedicated process group + graceful timeout escalation.
    if (!is_windows_host()) {
        std::string out_path = make_shell_output_path(rt, generate_id("sh"));
        (void)ensure_parent_dirs(out_path);
        std::string script_path;
        auto sp = spawn_shell_process_to_file(command, cwd, use_sandbox, out_path, rt.shell,
                                              rt.spill_dir, &script_path);
        if (!sp.ok()) {
            std::remove(out_path.c_str());
            return {"Error: " + sp.error->message, true, "", "allow"};
        }

        pid_t pid = *sp.value;
        int64_t t_start = unix_now_ms();
        int64_t deadline = t_start + timeout_ms;
        bool timed_out = false;
        bool cancelled = false;
        int status = 0;

        while (true) {
            if (rt.should_cancel && rt.should_cancel()) {
                cancelled = true;
                status = stop_foreground_pgid(pid, 200);
                break;
            }
            pid_t w = waitpid(pid, &status, WNOHANG);
            if (w == pid) break;
            if (w < 0) {
                if (errno == EINTR) continue;
                break;
            }
            int64_t rem = deadline - unix_now_ms();
            if (rem <= 0) {
                timed_out = true;
                status = stop_foreground_pgid(pid);
                break;
            }
            int sleep_ms = static_cast<int>(rem > 35 ? 35 : rem);
            usleep(static_cast<unsigned int>(sleep_ms * 1000));
        }

        if (!script_path.empty()) std::remove(script_path.c_str());
        int64_t elapsed_ms = unix_now_ms() - t_start;
        int code = decode_wait_status(status, false);

        BoundedFileRead bfr = read_file_bounded(out_path, 524288, 262144, 262144);
        if (!bfr.truncated) {
            std::remove(out_path.c_str());
        }
        if (cancelled) {
            return {"Error: command cancelled by user" + format_elapsed_suffix(elapsed_ms),
                    true, "", "allow"};
        }
        return format_shell_result(code, timed_out, elapsed_ms, bfr.content, out_path,
                                   bfr.file_size, bfr.truncated);
    }

    // Windows: pipe-based spawn path.
    auto sp = spawn_shell_process(command, cwd, use_sandbox, rt.shell, rt.spill_dir);
    if (!sp.ok()) return {"Error: " + sp.error->message, true, "", "allow"};

    pid_t pid = sp.value->pid;
    int fd = sp.value->read_fd;
    std::string script_path = std::move(sp.value->script_path);
    auto cleanup_script = [&]() {
        if (!script_path.empty()) {
            std::remove(script_path.c_str());
            script_path.clear();
        }
    };
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    int64_t t_start = unix_now_ms();
    int64_t deadline = t_start + timeout_ms;
    bool timed_out = false;
    bool cancelled = false;
    std::string output;
    char buf[4096];

    while (true) {
        if (rt.should_cancel && rt.should_cancel()) {
            cancelled = true;
            terminate_process_tree(pid, true);
            break;
        }
        int64_t rem = deadline - unix_now_ms();
        if (rem <= 0) {
            timed_out = true;
            terminate_process_tree(pid, true);
            break;
        }
        struct pollfd pfd {};
        pfd.fd = fd;
        pfd.events = POLLIN;
        int wait_ms = static_cast<int>(rem > 40 ? 40 : rem);
        int prc = poll(&pfd, 1, wait_ms);
        if (prc > 0) {
            ssize_t n = read(fd, buf, sizeof(buf));
            if (n > 0) {
                append_capped(output, std::string_view(buf, static_cast<size_t>(n)), 262144);
            } else if (n == 0) {
                break;
            } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                break;
            } else if (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) {
                break;
            }
        } else if (prc == 0) {
            int status = 0;
            if (waitpid(pid, &status, WNOHANG) == pid) {
                while (true) {
                    ssize_t n = read(fd, buf, sizeof(buf));
                    if (n > 0) {
                        append_capped(output, std::string_view(buf, static_cast<size_t>(n)), 262144);
                    } else {
                        break;
                    }
                }
                close(fd);
                cleanup_script();
                int64_t elapsed_ms = unix_now_ms() - t_start;
                int code = decode_wait_status(status, true);
                return format_shell_result(code, false, elapsed_ms, output, "", 0, false);
            }
        } else {
            if (errno == EINTR) continue;
            // Fallback if poll() fails on a Windows anonymous pipe: non-blocking drain + waitpid.
            ssize_t n = read(fd, buf, sizeof(buf));
            if (n > 0) {
                append_capped(output, std::string_view(buf, static_cast<size_t>(n)), 262144);
            } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                break;
            }
            int status = 0;
            if (waitpid(pid, &status, WNOHANG) == pid) {
                while (true) {
                    ssize_t dn = read(fd, buf, sizeof(buf));
                    if (dn > 0) {
                        append_capped(output, std::string_view(buf, static_cast<size_t>(dn)), 262144);
                    } else {
                        break;
                    }
                }
                close(fd);
                cleanup_script();
                int64_t elapsed_ms = unix_now_ms() - t_start;
                int code = decode_wait_status(status, true);
                return format_shell_result(code, false, elapsed_ms, output, "", 0, false);
            }
            usleep(10000);
        }
    }

    close(fd);
    int status = 0;
    waitpid(pid, &status, 0);
    cleanup_script();
    int64_t elapsed_ms = unix_now_ms() - t_start;
    int code = decode_wait_status(status, true);

    if (cancelled) {
        return {"Error: command cancelled by user" + format_elapsed_suffix(elapsed_ms),
                true, "", "allow"};
    }
    return format_shell_result(code, timed_out, elapsed_ms, output, "", 0, false);
}

ToolExecutionResult execute_builtin_tool(const ToolRuntime& rt,
                                         const std::string& tool_name,
                                         const std::string& args_json,
                                         const std::string& parent_call_id) {
    std::string decision_label = "allow";
    if (rt.permissions) {
        auto preq = build_builtin_permission_request(rt.workspace_dir, tool_name, args_json, rt.shell);
        // When watch(on_trigger="turn") remaps preq.tool_name to "watch:auto_turn", also enforce
        // any locked Deny / disabled_tools policy targeting the base "watch" tool using the plain
        // target (without the "@<prompt_hash>" suffix appended for watch:auto_turn scoping).
        if (tool_name == "watch" && preq.tool_name == "watch:auto_turn") {
            std::string base_target = preq.target;
            if (size_t at = base_target.rfind('@'); at != std::string::npos) {
                base_target.resize(at);
            }
            PermissionRequest base_req;
            base_req.tool_name = "watch";
            base_req.target = base_target;
            base_req.summary = "Watch " + base_target;
            if (rt.permissions->evaluate(base_req) == PermissionEffect::Deny) {
                auto base_dec = rt.permissions->check(base_req);
                ToolExecutionResult denied{"Permission denied: " + base_dec.reason, true, "",
                                           base_dec.decision_label};
                if (rt.store && rt.store->is_open() && !rt.session_id.empty()) {
                    ToolAuditRecord aud;
                    aud.session_id = rt.session_id;
                    aud.parent_call_id = parent_call_id;
                    aud.tool_name = tool_name;
                    aud.args_json = args_json;
                    aud.decision = base_dec.decision_label;
                    aud.duration_ms = 0;
                    aud.result_summary = denied.output;
                    aud.is_error = true;
                    (void)rt.store->log_tool_audit(aud);
                }
                return denied;
            }
        }
        auto dec = rt.permissions->check(preq, rt.hook_question);
        decision_label = dec.decision_label;
        if (!dec.allowed) {
            ToolExecutionResult denied{"Permission denied: " + dec.reason, true, "",
                                       decision_label};
            if (rt.store && rt.store->is_open() && !rt.session_id.empty()) {
                ToolAuditRecord aud;
                aud.session_id = rt.session_id;
                aud.parent_call_id = parent_call_id;
                aud.tool_name = tool_name;
                aud.args_json = args_json;
                aud.decision = decision_label;
                aud.duration_ms = 0;
                aud.result_summary = denied.output;
                aud.is_error = true;
                (void)rt.store->log_tool_audit(aud);
            }
            return denied;
        }
    }

    // Measure actual tool execution duration (excluding interactive human approval wait time).
    int64_t t0 = unix_now_ms();

    yyjson_doc* doc = yyjson_read(args_json.c_str(), args_json.size(), 0);
    yyjson_val* args = doc ? yyjson_doc_get_root(doc) : nullptr;
    if (!args || !yyjson_is_obj(args)) {
        if (doc) yyjson_doc_free(doc);
        return {"Error: tool arguments must be a JSON object", true, "", decision_label};
    }

    ToolExecutionResult res;
    if (tool_name == "read") res = run_read_tool(rt, args);
    else if (tool_name == "write") res = run_write_tool(rt, args);
    else if (tool_name == "edit") res = run_edit_tool(rt, args);
    else if (tool_name == "glob") res = run_glob_tool(rt, args);
    else if (tool_name == "grep") res = run_grep_tool(rt, args);
    else if (tool_name == "web_fetch") res = run_web_fetch_tool(rt, args);
    else if (tool_name == "shell") {
        res = run_shell_tool(rt, args);
        res.only_read = is_readonly_shell_command(
            json_get_str_alias(args, {"command", "cmd", "script"}),
            shell_context_for(rt.workspace_dir, rt.shell, json_get_str(args, "cwd")));
    }
    else if (tool_name == "shell_status") {
        std::string id = json_get_str(args, "task_id");
        auto s = rt.shell_tasks ? rt.shell_tasks->get_status(id)
                                : Result<std::string>::Err("Task manager unavailable");
        res = s.ok() ? ToolExecutionResult{*s.value, false, "", decision_label}
                     : ToolExecutionResult{"Error: " + s.error->message, true, "", decision_label};
    } else if (tool_name == "shell_output") {
        std::string id = json_get_str(args, "task_id");
        size_t mb = static_cast<size_t>(json_get_i64(args, "max_bytes", 16384));
        auto s = rt.shell_tasks ? rt.shell_tasks->get_output(id, mb)
                                : Result<std::string>::Err("Task manager unavailable");
        res = s.ok() ? ToolExecutionResult{*s.value, false, "", decision_label}
                     : ToolExecutionResult{"Error: " + s.error->message, true, "", decision_label};
    } else if (tool_name == "shell_kill") {
        std::string id = json_get_str(args, "task_id");
        auto st = rt.shell_tasks ? rt.shell_tasks->kill_task(id)
                                 : Status::Err("Task manager unavailable");
        res = st.ok() ? ToolExecutionResult{"Killed background task: " + id, false, "", decision_label}
                      : ToolExecutionResult{"Error: " + st.error->message, true, "", decision_label};
    } else if (tool_name == "watch") {
        if (!rt.bg_tracker) {
            res = {"Error: background tracker unavailable", true, "", decision_label};
        } else {
            std::string kstr = to_lower(trim(json_get_str(args, "kind")));
            WatchRequest wreq;
            if (kstr == "output") wreq.kind = WatcherKind::OutputRegex;
            else if (kstr == "exit") wreq.kind = WatcherKind::ProcessExit;
            else if (kstr == "file") wreq.kind = WatcherKind::FileChange;
            else if (kstr == "timer") wreq.kind = WatcherKind::Timer;
            else {
                res = {"Error: watch 'kind' must be one of: output, exit, file, timer", true, "", decision_label};
                goto done_builtin_tool;
            }
            wreq.target = json_get_str_alias(args, {"target", "task_id", "path", "id"});
            wreq.pattern = json_get_str_alias(args, {"pattern", "glob"});
            wreq.label = json_get_str(args, "label");
            wreq.workspace_dir = rt.workspace_dir;
            wreq.use_regex = json_get_bool(args, "regex", true);
            wreq.ignore_case = json_get_bool(args, "ignore_case", false);
            wreq.from_start = json_get_bool(args, "from_start", true);
            wreq.repeat = json_get_bool(args, "repeat", false);
            wreq.notify = json_get_bool(args, "notify", true);
            wreq.max_triggers = static_cast<int>(json_get_i64(args, "max_triggers", wreq.repeat ? 10 : 1));
            wreq.delay_ms = json_get_i64_alias(args, {"delay_ms", "delay_msec"}, 0);
            if (wreq.delay_ms <= 0) {
                int64_t delay_s = json_get_i64_alias(args, {"delay", "delay_seconds", "duration_seconds"}, 0);
                if (delay_s > 0) wreq.delay_ms = delay_s * 1000;
            }
            wreq.interval_ms = json_get_i64_alias(args, {"interval_ms", "interval_msec"}, 0);
            if (wreq.interval_ms <= 0) {
                int64_t iv_s = json_get_i64_alias(args, {"interval", "interval_seconds"}, 0);
                if (iv_s > 0) wreq.interval_ms = iv_s * 1000;
            }
            std::string to_err;
            wreq.timeout_ms = json_get_timeout_ms(args, 0, &to_err);
            if (!to_err.empty()) {
                res = {std::move(to_err), true, "", decision_label};
                goto done_builtin_tool;
            }
            std::string on_trig = to_lower(trim(json_get_str(args, "on_trigger", "notify")));
            if (on_trig == "notify" || on_trig.empty()) {
                wreq.trigger.action = WatchTriggerAction::NotifyOnly;
            } else if (on_trig == "turn") {
                std::string prompt_tpl = json_get_str(args, "prompt");
                if (trim(prompt_tpl).empty()) {
                    res = {"Error: watch with on_trigger='turn' requires a non-empty 'prompt' template", true, "", decision_label};
                    goto done_builtin_tool;
                }
                wreq.trigger.action = WatchTriggerAction::WakeTurn;
                wreq.trigger.prompt_template = std::move(prompt_tpl);
                wreq.trigger.only_on_failure = json_get_bool(args, "only_on_failure", false);
                wreq.trigger.max_auto_turns = static_cast<int>(
                    std::clamp<int64_t>(json_get_i64(args, "max_auto_turns", 5), 1, 50));
                wreq.trigger.cooldown_ms = std::clamp<int64_t>(
                    json_get_i64(args, "cooldown_ms", 5000), 250, 86400000);
                wreq.trigger.pause_on_user_input = json_get_bool(args, "pause_on_user_input", true);
            } else {
                res = {"Error: watch 'on_trigger' must be one of: notify, turn", true, "", decision_label};
                goto done_builtin_tool;
            }
            auto wid = rt.bg_tracker->add_watcher(wreq);
            if (!wid.ok()) {
                res = {"Error: " + wid.error->message, true, "", decision_label};
            } else {
                auto snap = rt.bg_tracker->get_snapshot(*wid.value);
                std::string msg = "Started watcher: " + *wid.value;
                if (snap.ok()) {
                    msg += " (" + std::string(watcher_kind_name(snap.value->watcher_kind));
                    if (snap.value->trigger_action == WatchTriggerAction::WakeTurn) {
                        msg += " · [AUTO " + std::to_string(snap.value->auto_turns_dispatched) + "/" +
                               std::to_string(snap.value->max_auto_turns) + "]";
                    }
                    msg += " · " + snap.value->title + " · " + snap.value->detail + ")";
                }
                res = {std::move(msg), false, "", decision_label};
            }
        }
    } else if (tool_name == "bg_list") {
        if (!rt.bg_tracker) {
            res = {"Error: background tracker unavailable", true, "", decision_label};
        } else {
            std::string kfilter = to_lower(trim(json_get_str(args, "kind", "all")));
            bool active_only = json_get_bool(args, "active_only", false);
            auto all = rt.bg_tracker->list_snapshots(/*include_dismissed=*/true);
            std::vector<BgItemSnapshot> filtered;
            for (auto& s : all) {
                if (kfilter == "shell" && s.kind != BgItemKind::Shell) continue;
                if (kfilter == "subagent" && s.kind != BgItemKind::Subagent) continue;
                if (kfilter == "watcher" && s.kind != BgItemKind::Watcher) continue;
                filtered.push_back(std::move(s));
            }
            res = {BackgroundTracker::format_item_list(filtered, active_only), false, "", decision_label};
        }
    } else if (tool_name == "bg_inspect") {
        if (!rt.bg_tracker) {
            res = {"Error: background tracker unavailable", true, "", decision_label};
        } else {
            std::string id = json_get_str_alias(args, {"id", "task_id"});
            if (id.empty()) {
                res = {"Error: bg_inspect requires 'id'", true, "", decision_label};
            } else {
                int64_t tl = json_get_i64(args, "tail_lines", 40);
                if (tl < 1) tl = 1;
                if (tl > 200) tl = 200;
                auto snap = rt.bg_tracker->get_snapshot(id);
                res = snap.ok()
                          ? ToolExecutionResult{BackgroundTracker::format_item_detail(
                                                    *snap.value, static_cast<size_t>(tl)),
                                                false, "", decision_label}
                          : ToolExecutionResult{"Error: " + snap.error->message, true, "", decision_label};
            }
        }
    } else if (tool_name == "bg_wait") {
        if (!rt.bg_tracker) {
            res = {"Error: background tracker unavailable", true, "", decision_label};
        } else {
            std::vector<std::string> ids;
            if (yyjson_val* arr = yyjson_obj_get(args, "ids"); yyjson_is_arr(arr)) {
                size_t i = 0, m = 0;
                yyjson_val* v = nullptr;
                yyjson_arr_foreach(arr, i, m, v) {
                    if (yyjson_is_str(v)) ids.emplace_back(yyjson_get_str(v));
                }
            }
            std::string single_id = json_get_str_alias(args, {"id", "task_id"});
            if (!single_id.empty()) ids.push_back(std::move(single_id));

            std::string mode = to_lower(trim(json_get_str(args, "mode")));
            bool wait_all = mode.empty() ? (ids.size() > 1) : (mode == "all");
            std::string to_err;
            int64_t timeout_ms = json_get_timeout_ms(args, 30000, &to_err);
            if (!to_err.empty()) {
                res = {std::move(to_err), true, "", decision_label};
                goto done_builtin_tool;
            }
            auto wr = rt.bg_tracker->wait_for(ids, wait_all, timeout_ms, rt.should_cancel,
                                              /*include_auto_turns=*/false);
            std::string out;
            if (wr.cancelled) {
                out = "Wait cancelled.\n";
            } else if (wr.timed_out) {
                out = "Wait timed out after " + std::to_string(timeout_ms) + " ms.\n";
            } else {
                out = "Wait satisfied.\n";
            }
            if (!wr.events.empty()) {
                out += BackgroundTracker::format_events_note(wr.events) + "\n";
            }
            if (!wr.items.empty()) {
                out += "\nItems:\n" + BackgroundTracker::format_item_list(wr.items, false);
                for (const auto& s : wr.items) {
                    if (bg_state_is_terminal(s.state) && !s.result_summary.empty()) {
                        std::string sn = s.result_summary.size() > 1200
                                             ? std::string(utf8_prefix(s.result_summary, 1200)) +
                                                   "\n...(use bg_inspect)"
                                             : s.result_summary;
                        out += "\n[" + s.id + " summary]\n" + sn + "\n";
                    }
                }
            }
            res = {std::move(out), wr.cancelled, "", decision_label};
        }
    } else if (tool_name == "bg_cancel") {
        if (!rt.bg_tracker) {
            res = {"Error: background tracker unavailable", true, "", decision_label};
        } else {
            std::string id = json_get_str_alias(args, {"id", "task_id"});
            if (id.empty()) {
                res = {"Error: bg_cancel requires 'id'", true, "", decision_label};
            } else if (id == "all") {
                size_t n = rt.bg_tracker->cancel_all();
                res = {"Cancelled " + std::to_string(n) + " active background item(s).", false, "",
                       decision_label};
            } else {
                auto st = rt.bg_tracker->cancel_item(id);
                res = st.ok() ? ToolExecutionResult{"Cancelled background item: " + id, false, "",
                                                    decision_label}
                              : ToolExecutionResult{"Error: " + st.error->message, true, "",
                                                    decision_label};
            }
        }
    } else {
        res = {"Error: unknown built-in tool: " + tool_name, true, "", decision_label};
    }

done_builtin_tool:
    res.output = to_valid_utf8(std::move(res.output));
    res.decision_label = decision_label;
    yyjson_doc_free(doc);

    if (rt.store && rt.store->is_open() && !rt.session_id.empty()) {
        ToolAuditRecord aud;
        aud.session_id = rt.session_id;
        aud.parent_call_id = parent_call_id;
        aud.tool_name = tool_name;
        aud.args_json = args_json;
        aud.decision = decision_label;
        aud.duration_ms = unix_now_ms() - t0;
        aud.result_summary = utf8_prefix(res.output, 512);
        aud.is_error = res.is_error;
        (void)rt.store->log_tool_audit(aud);
    }

    return res;
}

}  // namespace proteus
