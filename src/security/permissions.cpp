#include "security/permissions.hpp"

#include "core/json_compact.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <set>
#include <termios.h>
#include <unistd.h>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#include <libc/calls/calls.h>
#endif

namespace proteus {

const char* permission_effect_name(PermissionEffect effect) {
    switch (effect) {
        case PermissionEffect::Allow: return "allow";
        case PermissionEffect::Ask:   return "ask";
        case PermissionEffect::Deny:  return "deny";
    }
    return "ask";
}

Result<PermissionEffect> parse_permission_effect(std::string_view sv) {
    std::string s = to_lower(trim(sv));
    if (s == "allow") return Result<PermissionEffect>::Ok(PermissionEffect::Allow);
    if (s == "ask")   return Result<PermissionEffect>::Ok(PermissionEffect::Ask);
    if (s == "deny")  return Result<PermissionEffect>::Ok(PermissionEffect::Deny);
    return Result<PermissionEffect>::Err("Invalid permission effect: " + std::string(sv));
}

const char* approval_mode_name(ApprovalMode mode) {
    switch (mode) {
        case ApprovalMode::Ask:  return "ask";
        case ApprovalMode::Auto: return "auto";
        case ApprovalMode::Yolo: return "yolo";
    }
    return "auto";
}

Result<ApprovalMode> parse_approval_mode(std::string_view sv) {
    std::string s = to_lower(trim(sv));
    if (s == "ask" || s == "rules") return Result<ApprovalMode>::Ok(ApprovalMode::Ask);
    if (s == "auto") return Result<ApprovalMode>::Ok(ApprovalMode::Auto);
    if (s == "yolo") return Result<ApprovalMode>::Ok(ApprovalMode::Yolo);
    return Result<ApprovalMode>::Err("Invalid approval mode (expected ask, auto, or yolo): " +
                                     std::string(sv));
}

// Recursive glob matcher supporting ** (crosses '/'), * (non-'/'), and ?.
static bool glob_match_impl(std::string_view p, std::string_view t) {
    size_t pi = 0, ti = 0;
    while (pi < p.size()) {
        if (pi + 1 < p.size() && p[pi] == '*' && p[pi + 1] == '*') {
            pi += 2;
            if (pi < p.size() && p[pi] == '/') {
                // "**/x" matches both "x" and "a/b/x"
                if (glob_match_impl(p.substr(pi + 1), t.substr(ti))) return true;
                while (ti < t.size()) {
                    if (t[ti] == '/' && glob_match_impl(p.substr(pi + 1), t.substr(ti + 1))) {
                        return true;
                    }
                    ++ti;
                }
                return false;
            }
            for (size_t k = ti; k <= t.size(); ++k) {
                if (glob_match_impl(p.substr(pi), t.substr(k))) return true;
            }
            return false;
        }
        if (p[pi] == '*') {
            ++pi;
            for (size_t k = ti; k <= t.size(); ++k) {
                if (k > ti && t[k - 1] == '/') break;
                if (glob_match_impl(p.substr(pi), t.substr(k))) return true;
            }
            return false;
        }
        if (ti >= t.size()) return false;
        if (p[pi] == '?' && t[ti] != '/') {
            ++pi;
            ++ti;
        } else if (p[pi] == t[ti]) {
            ++pi;
            ++ti;
        } else {
            return false;
        }
    }
    return ti == t.size();
}

bool glob_match(std::string_view pattern, std::string_view text) {
    return glob_match_impl(pattern, text);
}

namespace {

static bool arg_touches_sensitive_path(const std::string& arg) {
    std::string low = to_lower(arg);
    const char* patterns[] = {
        ".env", ".ssh", ".aws", "/etc/shadow", "id_rsa", "id_ed25519",
        ".netrc", ".git-credentials", "credentials.json", "secrets.json",
    };
    for (const char* p : patterns) {
        if (low.find(p) != std::string::npos) return true;
    }
    return false;
}

static bool is_safe_redirection_token(std::string_view tok) {
    return tok == "2>&1" || tok == "1>&2" || tok == ">/dev/null" ||
           tok == "1>/dev/null" || tok == "2>/dev/null" || tok == "&>/dev/null";
}

static bool is_safe_git_segment(const std::vector<std::string>& args) {
    // Parse read-only global options before the subcommand.
    size_t i = 1;
    while (i < args.size() && !args[i].empty() && args[i][0] == '-') {
        const std::string& flag = args[i];
        // Reject options that can execute hooks/binaries or override config.
        if (flag == "-c" || flag.starts_with("-c") || flag == "--config-env" ||
            flag.starts_with("--config-env=") || flag == "--exec-path" ||
            flag.starts_with("--exec-path=") || flag == "--upload-pack" ||
            flag.starts_with("--upload-pack=")) {
            return false;
        }
        if (flag == "-C" || flag == "--git-dir" || flag == "--work-tree") {
            if (i + 1 >= args.size()) return false;
            i += 2;
            continue;
        }
        if (flag == "--no-pager" || flag == "-P" || flag == "--no-optional-locks" ||
            flag == "--literal-pathspecs" || flag == "--version" || flag == "-v" ||
            flag == "--help" || flag == "-h" ||
            flag.starts_with("--git-dir=") || flag.starts_with("--work-tree=")) {
            ++i;
            continue;
        }
        return false;
    }
    if (i >= args.size()) {
        // e.g. `git --version`
        return args.size() == 2 && (args[1] == "--version" || args[1] == "-v");
    }

    const std::string& sub = args[i];
    static const std::set<std::string> kPureReadGit = {
        "status", "diff", "log", "show", "blame", "annotate", "grep",
        "ls-files", "ls-tree", "rev-parse", "rev-list", "describe",
        "shortlog", "whatchanged", "cat-file", "merge-base", "name-rev",
        "check-ignore", "count-objects", "fsck", "verify-commit", "verify-tag",
        "version", "help", "diff-index", "diff-files", "diff-tree", "for-each-ref",
    };
    if (kPureReadGit.count(sub)) {
        // Reject `--output=` on diff/log/show just in case.
        for (size_t j = i + 1; j < args.size(); ++j) {
            if (args[j] == "--output" || args[j].starts_with("--output=") ||
                args[j] == "--ext-diff") {
                return false;
            }
        }
        return true;
    }
    if (sub == "branch") {
        // Read-only only if no mutating flags AND either --show-current or flags-only/--list.
        bool saw_list = false;
        for (size_t j = i + 1; j < args.size(); ++j) {
            const std::string& a = args[j];
            if (a == "-d" || a == "-D" || a == "-m" || a == "-M" || a == "-c" || a == "-C" ||
                a == "--delete" || a == "--move" || a == "--copy" || a == "-f" || a == "--force" ||
                a == "--set-upstream-to" || a.starts_with("--set-upstream-to=") ||
                a == "--unset-upstream" || a == "--edit-description") {
                return false;
            }
            if (a == "--list" || a == "-l" || a == "--show-current") saw_list = true;
            if (!a.empty() && a[0] != '-' && !saw_list) return false;
        }
        return true;
    }
    if (sub == "tag") {
        if (i + 1 == args.size()) return true;
        for (size_t j = i + 1; j < args.size(); ++j) {
            const std::string& a = args[j];
            if (a == "-d" || a == "--delete" || a == "-a" || a == "-s" || a == "-f" ||
                a == "--force" || a == "-m") {
                return false;
            }
            if (a == "-l" || a == "--list" || a == "-v" || a == "--verify" || a == "-n") {
                return true;
            }
        }
        return false;
    }
    if (sub == "remote") {
        if (i + 1 == args.size()) return true;
        const std::string& rsub = args[i + 1];
        return rsub == "-v" || rsub == "--verbose" || rsub == "show" || rsub == "get-url";
    }
    if (sub == "stash") {
        if (i + 1 >= args.size()) return false;
        return args[i + 1] == "list" || args[i + 1] == "show";
    }
    if (sub == "reflog") {
        return (i + 1 == args.size()) || args[i + 1] == "show";
    }
    return false;
}

static bool is_safe_segment(const std::vector<std::string>& args) {
    if (args.empty()) return false;

    // Reject env assignments (FOO=bar cmd) and paths containing '/'.
    const std::string& bin = args[0];
    if (bin.empty() || bin.find('/') != std::string::npos || bin.find('=') != std::string::npos) {
        return false;
    }

    for (const auto& a : args) {
        if (arg_touches_sensitive_path(a)) return false;
    }

    static const std::set<std::string> kSimpleReadOnly = {
        "ls", "ll", "pwd", "echo", "printf", "cat", "head", "tail", "wc",
        "cut", "tr", "rev", "nl", "tac", "basename", "dirname",
        "realpath", "readlink", "stat", "file", "which", "type", "uname",
        "whoami", "id", "hostname", "date", "uptime", "df", "du", "free",
        "ps", "true", "false", "test", "[", "diff", "cmp", "comm", "join",
        "paste", "fold", "fmt", "column", "hexdump", "xxd", "od", "strings",
        "shasum", "sha256sum", "md5", "md5sum", "cksum", "jq",
        "bat", "ag", "grep", "egrep", "fgrep", "nproc",
    };

    if (kSimpleReadOnly.count(bin)) {
        return true;
    }
    if (bin == "fd") {
        for (size_t i = 1; i < args.size(); ++i) {
            const std::string& a = args[i];
            if (a == "--") break;
            if (a == "--exec" || a.starts_with("--exec=") ||
                a == "--exec-batch" || a.starts_with("--exec-batch=")) {
                return false;
            }
            // Reject -x/-X both standalone and inside clustered short flags (e.g. -Hx / -HX).
            if (a.size() >= 2 && a[0] == '-' && a[1] != '-') {
                if (a.find('x', 1) != std::string::npos || a.find('X', 1) != std::string::npos) {
                    return false;
                }
            }
        }
        return true;
    }
    if (bin == "tree") {
        bool has_H = false;
        bool has_R = false;
        for (size_t i = 1; i < args.size(); ++i) {
            const std::string& a = args[i];
            if (a == "--") break;
            if (a.size() >= 2 && a[0] == '-' && a[1] != '-') {
                // Reject -o (output to file) anywhere in short clusters (e.g. -Co out.txt),
                // and reject -R combined with -H (writes 00Tree.html into subdirectories).
                if (a.find('o', 1) != std::string::npos) return false;
                if (a.find('H', 1) != std::string::npos) has_H = true;
                if (a.find('R', 1) != std::string::npos) has_R = true;
            }
        }
        if (has_H && has_R) return false;
        return true;
    }
    if (bin == "uniq") {
        // `uniq [opts] [input [output]]` writes to its 2nd positional operand.
        int positional = 0;
        bool end_opts = false;
        for (size_t i = 1; i < args.size(); ++i) {
            const std::string& a = args[i];
            if (!end_opts && a == "--") {
                end_opts = true;
                continue;
            }
            if (!end_opts && a.size() > 1 && a[0] == '-') {
                if (a == "-f" || a == "-s" || a == "-w" ||
                    a == "--skip-fields" || a == "--skip-chars" || a == "--check-chars") {
                    ++i;  // skip option argument
                }
                continue;
            }
            ++positional;
            if (positional >= 2) return false;
        }
        return true;
    }
    if (bin == "git") {
        return is_safe_git_segment(args);
    }
    if (bin == "rg") {
        for (size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "--pre" || args[i].starts_with("--pre=") ||
                args[i] == "--pre-glob" || args[i].starts_with("--pre-glob=")) {
                return false;
            }
        }
        return true;
    }
    if (bin == "sort") {
        for (size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "-o" || args[i].starts_with("-o") ||
                args[i] == "--output" || args[i].starts_with("--output=")) {
                return false;
            }
        }
        return true;
    }
    if (bin == "find") {
        for (size_t i = 1; i < args.size(); ++i) {
            const std::string& a = args[i];
            if (a == "-exec" || a == "-execdir" || a == "-ok" || a == "-okdir" ||
                a == "-delete" || a == "-fls" || a == "-fprint" || a == "-fprint0" ||
                a == "-fprintf") {
                return false;
            }
        }
        return true;
    }
    if (bin == "sed") {
        // Allow only read-only sed (-n / print / filter) without in-place, script files, or w/e.
        for (size_t i = 1; i < args.size(); ++i) {
            const std::string& a = args[i];
            if (a == "-i" || a.starts_with("-i") || a == "--in-place" ||
                a.starts_with("--in-place=") || a == "-f" || a == "--file" ||
                a.starts_with("--file=")) {
                return false;
            }
        }
        // Only allow simple line-printing sed invocations like `sed -n '1,20p' file`.
        bool has_n = false;
        for (size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "-n") {
                has_n = true;
                break;
            }
        }
        if (!has_n) return false;
        for (size_t i = 1; i < args.size(); ++i) {
            const std::string& a = args[i];
            if (a == "-e") continue;
            // Reject GNU sed write/execute commands inside expressions.
            if (a.find('e') != std::string::npos || a.find('w') != std::string::npos ||
                a.find('W') != std::string::npos) {
                // Allow filenames (usually contain '/' or '.') after the expression,
                // only inspect the script arg right after -n or -e.
                if (i >= 2 && (args[i - 1] == "-n" || args[i - 1] == "-e")) {
                    return false;
                }
            }
        }
        return true;
    }
    return false;
}

}  // namespace

bool is_readonly_shell_command(std::string_view cmd) {
    if (cmd.empty()) return false;
    for (char c : cmd) {
        if (c == '\0' || c == '\r') return false;
    }

    // Quote-aware tokenizer that splits on unquoted |, ||, &&, ;, \n
    // and rejects expansions, subshells, and unsafe redirections.
    std::vector<std::vector<std::string>> segments;
    std::vector<std::string> cur_seg;
    std::string cur_tok;
    bool in_tok = false;
    bool in_sq = false;
    bool in_dq = false;

    auto flush_tok = [&]() {
        if (in_tok) {
            cur_seg.push_back(std::move(cur_tok));
            cur_tok.clear();
            in_tok = false;
        }
    };
    auto flush_seg = [&]() -> bool {
        flush_tok();
        if (cur_seg.empty()) return false;
        segments.push_back(std::move(cur_seg));
        cur_seg.clear();
        return true;
    };

    for (size_t i = 0; i < cmd.size(); ++i) {
        char c = cmd[i];
        if (in_sq) {
            if (c == '\'') {
                in_sq = false;
            } else {
                cur_tok.push_back(c);
                in_tok = true;
            }
            continue;
        }
        if (in_dq) {
            if (c == '"') {
                in_dq = false;
            } else if (c == '\\') {
                if (i + 1 >= cmd.size()) return false;
                cur_tok.push_back(cmd[++i]);
                in_tok = true;
            } else if (c == '$' || c == '`') {
                return false;  // variable or command expansion inside double quotes
            } else {
                cur_tok.push_back(c);
                in_tok = true;
            }
            continue;
        }

        // Unquoted context
        if (c == '\'') {
            in_sq = true;
            in_tok = true;
            continue;
        }
        if (c == '"') {
            in_dq = true;
            in_tok = true;
            continue;
        }
        if (c == '\\') {
            if (i + 1 >= cmd.size()) return false;
            if (cmd[i + 1] == '\n') {
                ++i;
                continue;
            }
            cur_tok.push_back(cmd[++i]);
            in_tok = true;
            continue;
        }
        if (c == '$' || c == '`' || c == '(' || c == ')' || c == '{' || c == '}' || c == '<') {
            return false;
        }
        if (c == ' ' || c == '\t') {
            flush_tok();
            continue;
        }
        if (c == ';' || c == '\n') {
            if (!cur_seg.empty() || in_tok) {
                if (!flush_seg()) return false;
            }
            continue;
        }
        if (c == '|') {
            if (!flush_seg()) return false;
            if (i + 1 < cmd.size() && cmd[i + 1] == '|') ++i;
            continue;
        }
        if (c == '&') {
            if (i + 1 < cmd.size() && cmd[i + 1] == '&') {
                if (!flush_seg()) return false;
                ++i;
                continue;
            }
            // Check safe &>/dev/null
            if (cmd.substr(i).starts_with("&>/dev/null")) {
                flush_tok();
                i += 10;
                continue;
            }
            return false;  // background execution
        }
        if (c == '>') {
            // Only allow safe fd/null redirections like 2>&1, 1>&2, >/dev/null, 2>/dev/null.
            std::string cand = cur_tok;
            size_t j = i;
            while (j < cmd.size() && cmd[j] != ' ' && cmd[j] != '\t' &&
                   cmd[j] != '|' && cmd[j] != ';' && cmd[j] != '\n') {
                cand.push_back(cmd[j]);
                ++j;
            }
            if (is_safe_redirection_token(cand)) {
                cur_tok.clear();
                in_tok = false;
                i = j - 1;
                continue;
            }
            // Also allow `2> /dev/null` or `> /dev/null` with a space before /dev/null.
            if (cand == ">" || cand == "1>" || cand == "2>") {
                size_t sp = j;
                while (sp < cmd.size() && (cmd[sp] == ' ' || cmd[sp] == '\t')) ++sp;
                if (cmd.substr(sp).starts_with("/dev/null")) {
                    size_t end_null = sp + 9;
                    if (end_null == cmd.size() || cmd[end_null] == ' ' || cmd[end_null] == '\t' ||
                        cmd[end_null] == '|' || cmd[end_null] == ';' || cmd[end_null] == '&' ||
                        cmd[end_null] == '\n') {
                        cur_tok.clear();
                        in_tok = false;
                        i = end_null - 1;
                        continue;
                    }
                }
            }
            return false;
        }

        cur_tok.push_back(c);
        in_tok = true;
    }

    if (in_sq || in_dq) return false;
    if (!cur_seg.empty() || in_tok) {
        if (!flush_seg()) return false;
    }
    if (segments.empty()) return false;

    for (const auto& seg : segments) {
        if (!is_safe_segment(seg)) return false;
    }
    return true;
}

std::string sanitize_terminal_preview(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    size_t i = 0;
    while (i < text.size()) {
        unsigned char c = static_cast<unsigned char>(text[i]);
        // Keep printable ASCII plus \n and \t
        if (c == '\n' || c == '\t') {
            out.push_back(static_cast<char>(c));
            ++i;
            continue;
        }
        if (c < 0x20 || c == 0x7F) {
            char esc[8];
            std::snprintf(esc, sizeof(esc), "\\x%02x", static_cast<unsigned>(c));
            out += esc;
            ++i;
            continue;
        }
        // Check UTF-8 sequences for C1 controls (U+0080..U+009F) and dangerous bidi/zero-width chars.
        if (c >= 0x80) {
            uint32_t cp = 0;
            size_t len = 0;
            if ((c & 0xE0) == 0xC0 && i + 1 < text.size() &&
                (static_cast<unsigned char>(text[i + 1]) & 0xC0) == 0x80) {
                cp = ((c & 0x1F) << 6) | (static_cast<unsigned char>(text[i + 1]) & 0x3F);
                len = 2;
            } else if ((c & 0xF0) == 0xE0 && i + 2 < text.size() &&
                       (static_cast<unsigned char>(text[i + 1]) & 0xC0) == 0x80 &&
                       (static_cast<unsigned char>(text[i + 2]) & 0xC0) == 0x80) {
                cp = ((c & 0x0F) << 12) |
                     ((static_cast<unsigned char>(text[i + 1]) & 0x3F) << 6) |
                     (static_cast<unsigned char>(text[i + 2]) & 0x3F);
                len = 3;
            } else if ((c & 0xF8) == 0xF0 && i + 3 < text.size() &&
                       (static_cast<unsigned char>(text[i + 1]) & 0xC0) == 0x80 &&
                       (static_cast<unsigned char>(text[i + 2]) & 0xC0) == 0x80 &&
                       (static_cast<unsigned char>(text[i + 3]) & 0xC0) == 0x80) {
                cp = ((c & 0x07) << 18) |
                     ((static_cast<unsigned char>(text[i + 1]) & 0x3F) << 12) |
                     ((static_cast<unsigned char>(text[i + 2]) & 0x3F) << 6) |
                     (static_cast<unsigned char>(text[i + 3]) & 0x3F);
                len = 4;
            }
            if (len > 0) {
                bool dangerous = (cp >= 0x0080 && cp <= 0x009F) ||
                                 (cp >= 0x200B && cp <= 0x200F) ||
                                 (cp >= 0x202A && cp <= 0x202E) ||
                                 (cp >= 0x2066 && cp <= 0x2069) ||
                                 (cp == 0xFEFF);
                if (dangerous) {
                    char esc[12];
                    std::snprintf(esc, sizeof(esc), "\\u%04X", static_cast<unsigned>(cp));
                    out += esc;
                } else {
                    out.append(text.data() + i, len);
                }
                i += len;
                continue;
            }
        }
        out.push_back(static_cast<char>(c));
        ++i;
    }
    return out;
}

bool os_sandbox_supported() {
#ifdef __COSMOPOLITAN__
    return IsLinux() || IsOpenbsd();
#else
    return false;
#endif
}

const char* os_sandbox_label(bool enabled) {
    if (!enabled) return "rules-only";
#ifdef __COSMOPOLITAN__
    if (IsLinux()) return "landlock+seccomp";
    if (IsOpenbsd()) return "pledge+unveil";
#endif
    return "rules-only (unsupported on host OS)";
}

Status apply_child_os_sandbox(const std::string& workspace_dir, bool read_only) {
#ifdef __COSMOPOLITAN__
    if (!IsLinux() && !IsOpenbsd()) {
        return Status::Ok();  // Best-effort no-op on Windows & macOS
    }
    // Expose standard system binary/library paths read-only + /tmp rw + workspace.
    const char* ro_paths[] = {"/bin", "/usr", "/lib", "/lib64", "/etc", "/dev/null", "/dev/urandom"};
    for (const char* p : ro_paths) {
        (void)unveil(p, "rx");
    }
    (void)unveil("/tmp", "rwxc");
    if (!workspace_dir.empty()) {
        (void)unveil(workspace_dir.c_str(), read_only ? "rx" : "rwxc");
    }
    (void)unveil(nullptr, nullptr);
    const char* promises = read_only ? "stdio rpath proc exec" : "stdio rpath wpath cpath proc exec";
    if (pledge(promises, promises) != 0) {
        // Older kernels without seccomp/landlock: best-effort continue.
        return Status::Ok();
    }
#else
    (void)workspace_dir;
    (void)read_only;
#endif
    return Status::Ok();
}

PermissionEngine::PermissionEngine(Store* store) : store_(store) {}

namespace perm_detail {

static int approval_mode_rank(ApprovalMode m) {
    switch (m) {
        case ApprovalMode::Yolo: return 0;
        case ApprovalMode::Auto: return 1;
        case ApprovalMode::Ask:  return 2;
    }
    return 1;
}

static bool is_disabled_tool_match(const std::vector<std::string>& disabled,
                                   const std::string& tool_name) {
    for (const auto& t : disabled) {
        if (t == tool_name) return true;
        if (t.find('*') != std::string::npos || t.find('?') != std::string::npos) {
            if (glob_match(t, tool_name)) return true;
        }
    }
    return false;
}

}  // namespace perm_detail

Status PermissionEngine::try_set_mode(ApprovalMode mode) {
    std::lock_guard<std::mutex> lock(mu_);
    if (lock_yolo_ && mode == ApprovalMode::Yolo) {
        return Status::Err("Approval mode 'yolo' is disabled by locked Apparatus policy.");
    }
    if (lock_mode_ &&
        perm_detail::approval_mode_rank(mode) < perm_detail::approval_mode_rank(locked_mode_)) {
        return Status::Err(std::string("Cannot downgrade approval mode from locked '") +
                           approval_mode_name(locked_mode_) + "' to '" +
                           approval_mode_name(mode) + "'.");
    }
    mode_ = mode;
    return Status::Ok();
}

void PermissionEngine::set_mode(ApprovalMode mode) {
    auto st = try_set_mode(mode);
    if (!st.ok()) {
        std::fprintf(stderr, "[policy] %s\n", st.error->message.c_str());
    }
}

Status PermissionEngine::try_set_yolo(bool yolo) {
    std::lock_guard<std::mutex> lock(mu_);
    if (yolo) {
        if (lock_yolo_) {
            return Status::Err("Flag --yolo is disabled by locked Apparatus policy.");
        }
        if (lock_mode_ && perm_detail::approval_mode_rank(ApprovalMode::Yolo) <
                              perm_detail::approval_mode_rank(locked_mode_)) {
            return Status::Err(std::string("Cannot enable yolo when mode is locked to '") +
                               approval_mode_name(locked_mode_) + "'.");
        }
        mode_ = ApprovalMode::Yolo;
    } else if (mode_ == ApprovalMode::Yolo) {
        mode_ = ApprovalMode::Auto;
    }
    return Status::Ok();
}

void PermissionEngine::set_yolo(bool yolo) {
    auto st = try_set_yolo(yolo);
    if (!st.ok()) {
        std::fprintf(stderr, "[policy] %s\n", st.error->message.c_str());
    }
}

void PermissionEngine::set_policy_locked(bool locked, bool lock_yolo, bool lock_mode) {
    std::lock_guard<std::mutex> lock(mu_);
    policy_locked_ = locked;
    lock_yolo_ = lock_yolo;
    lock_mode_ = lock_mode;
    if (lock_yolo_ && mode_ == ApprovalMode::Yolo) {
        mode_ = ApprovalMode::Auto;
    }
    if (lock_mode_) {
        locked_mode_ = mode_;
    }
}

void PermissionEngine::set_read_only(bool read_only) {
    std::lock_guard<std::mutex> lock(mu_);
    read_only_ = read_only;
    if (read_only_) {
        lock_yolo_ = true;
        if (mode_ == ApprovalMode::Yolo) mode_ = ApprovalMode::Auto;
    }
}

void PermissionEngine::set_disabled_tools(std::vector<std::string> tools) {
    std::lock_guard<std::mutex> lock(mu_);
    locked_disabled_tools_ = std::move(tools);
}

void PermissionEngine::add_locked_rule(PermissionRule rule) {
    std::lock_guard<std::mutex> lock(mu_);
    rule.scope = "locked";
    locked_rules_.push_back(std::move(rule));
}

Status PermissionEngine::load_policy_from_json(std::string_view json_str_in,
                                               std::vector<std::string>* disabled_tools_out) {
    yyjson_doc* doc = yyjson_read(json_str_in.data(), json_str_in.size(), 0);
    if (!doc) {
        return Status::Err("Invalid JSON in policy.json");
    }
    yyjson_val* root = yyjson_doc_get_root(doc);
    if (!yyjson_is_obj(root)) {
        yyjson_doc_free(doc);
        return Status::Err("policy.json root must be a JSON object");
    }

    std::string mode_s = json_str(root, "mode");
    bool has_lock_yolo = json_bool(root, "lock_yolo", false);
    bool has_lock_mode = json_bool(root, "lock_mode", false);
    bool has_read_only = json_bool(root, "read_only", false);

    ApprovalMode parsed_mode = ApprovalMode::Auto;
    bool mode_set = false;
    if (!mode_s.empty()) {
        auto pm = parse_approval_mode(mode_s);
        if (!pm.ok()) {
            yyjson_doc_free(doc);
            return Status::Err("policy.json: " + pm.error->message);
        }
        parsed_mode = *pm.value;
        mode_set = true;
    }

    auto read_rules = [&](const char* key, PermissionEffect eff,
                          std::vector<PermissionRule>& out) -> Status {
        yyjson_val* arr = yyjson_obj_get(root, key);
        if (!arr) return Status::Ok();
        if (!yyjson_is_arr(arr)) {
            return Status::Err(std::string("policy.json '") + key + "' must be an array");
        }
        size_t i = 0, n = 0;
        yyjson_val* v = nullptr;
        yyjson_arr_foreach(arr, i, n, v) {
            if (!yyjson_is_obj(v)) continue;
            std::string tool = json_str(v, "tool");
            std::string target = json_str(v, "target");
            if (tool.empty()) continue;
            out.push_back(PermissionRule{eff, std::move(tool), std::move(target), "locked"});
        }
        return Status::Ok();
    };

    std::vector<PermissionRule> new_rules;
    Status st = read_rules("deny", PermissionEffect::Deny, new_rules);
    if (st.ok()) st = read_rules("ask", PermissionEffect::Ask, new_rules);
    if (st.ok()) st = read_rules("allow", PermissionEffect::Allow, new_rules);
    if (!st.ok()) {
        yyjson_doc_free(doc);
        return st;
    }

    std::vector<std::string> new_disabled;
    if (yyjson_val* dt = yyjson_obj_get(root, "disabled_tools"); yyjson_is_arr(dt)) {
        size_t i = 0, n = 0;
        yyjson_val* v = nullptr;
        yyjson_arr_foreach(dt, i, n, v) {
            if (yyjson_is_str(v)) new_disabled.emplace_back(yyjson_get_str(v));
        }
    }
    yyjson_doc_free(doc);

    std::lock_guard<std::mutex> lock(mu_);
    for (auto& r : new_rules) locked_rules_.push_back(std::move(r));
    for (auto& d : new_disabled) {
        if (std::find(locked_disabled_tools_.begin(), locked_disabled_tools_.end(), d) ==
            locked_disabled_tools_.end()) {
            locked_disabled_tools_.push_back(d);
        }
        if (disabled_tools_out &&
            std::find(disabled_tools_out->begin(), disabled_tools_out->end(), d) ==
                disabled_tools_out->end()) {
            disabled_tools_out->push_back(d);
        }
    }

    if (mode_set) {
        if (!lock_mode_ ||
            perm_detail::approval_mode_rank(parsed_mode) >=
                perm_detail::approval_mode_rank(locked_mode_)) {
            mode_ = parsed_mode;
            if (lock_mode_) locked_mode_ = mode_;
        }
    }
    if (has_read_only) read_only_ = true;
    if (read_only_) {
        lock_yolo_ = true;
        for (const char* ro_t : {"write", "edit"}) {
            if (std::find(locked_disabled_tools_.begin(), locked_disabled_tools_.end(), ro_t) ==
                locked_disabled_tools_.end()) {
                locked_disabled_tools_.emplace_back(ro_t);
            }
            if (disabled_tools_out &&
                std::find(disabled_tools_out->begin(), disabled_tools_out->end(), ro_t) ==
                    disabled_tools_out->end()) {
                disabled_tools_out->emplace_back(ro_t);
            }
        }
    }
    if (has_lock_yolo || read_only_) lock_yolo_ = true;
    if (lock_yolo_ && mode_ == ApprovalMode::Yolo) mode_ = ApprovalMode::Auto;
    if (has_lock_mode) {
        if (!lock_mode_ ||
            perm_detail::approval_mode_rank(mode_) >=
                perm_detail::approval_mode_rank(locked_mode_)) {
            locked_mode_ = mode_;
        }
        lock_mode_ = true;
    }
    policy_locked_ = true;
    return Status::Ok();
}

void PermissionEngine::load_defaults(const std::string& workspace_dir) {
    std::lock_guard<std::mutex> lock(mu_);
    rules_.clear();

    // Protect sensitive credential locations by requiring explicit confirmation/denial.
    rules_.push_back({PermissionEffect::Ask, "read", "**/.ssh/**", "default"});
    rules_.push_back({PermissionEffect::Ask, "read", "**/.aws/**", "default"});
    rules_.push_back({PermissionEffect::Ask, "read", "**/.env*", "default"});
    rules_.push_back({PermissionEffect::Deny, "shell", "rm -rf /*", "default"});
    rules_.push_back({PermissionEffect::Deny, "shell", "rm -rf ~*", "default"});
    rules_.push_back({PermissionEffect::Ask, "tool:promote", "", "default"});

    // Safe read-only workspace inspection tools allowed by default.
    std::string ws_norm = normalize_slashes(workspace_dir);
    if (!ws_norm.empty()) {
        rules_.push_back({PermissionEffect::Allow, "read", ws_norm + "/**", "default"});
        rules_.push_back({PermissionEffect::Allow, "glob", ws_norm + "/**", "default"});
        rules_.push_back({PermissionEffect::Allow, "grep", ws_norm + "/**", "default"});
    }
    rules_.push_back({PermissionEffect::Allow, "read", "/zip/**", "default"});
    rules_.push_back({PermissionEffect::Allow, "glob", "", "default"});
    rules_.push_back({PermissionEffect::Allow, "grep", "", "default"});
    rules_.push_back({PermissionEffect::Allow, "shell_status", "", "default"});
    rules_.push_back({PermissionEffect::Allow, "shell_output", "", "default"});
    rules_.push_back({PermissionEffect::Allow, "bg_list", "", "default"});
    rules_.push_back({PermissionEffect::Allow, "bg_inspect", "", "default"});
    rules_.push_back({PermissionEffect::Allow, "bg_wait", "", "default"});
    rules_.push_back({PermissionEffect::Allow, "watch", "", "default"});
    rules_.push_back({PermissionEffect::Allow, "bg_cancel", "", "default"});
    rules_.push_back({PermissionEffect::Allow, "update_steps", "", "default"});
    rules_.push_back({PermissionEffect::Allow, "tool_search", "", "default"});
}

Status PermissionEngine::load_from_store() {
    if (!store_ || !store_->is_open()) return Status::Ok();
    auto res = store_->load_permission_rules();
    if (!res.ok()) return Status::Err(res.error->message);

    std::lock_guard<std::mutex> lock(mu_);
    for (const auto& r : *res.value) {
        auto eff = parse_permission_effect(r.effect);
        if (!eff.ok()) continue;
        rules_.push_back(PermissionRule{*eff.value, r.tool_pattern, r.target_pattern, r.scope});
    }
    return Status::Ok();
}

void PermissionEngine::add_rule(PermissionRule rule) {
    std::lock_guard<std::mutex> lock(mu_);
    rules_.push_back(std::move(rule));
}

void PermissionEngine::add_session_allow(const std::string& tool_pattern,
                                         const std::string& target_pattern) {
    std::lock_guard<std::mutex> lock(mu_);
    session_rules_.push_back(
        PermissionRule{PermissionEffect::Allow, tool_pattern, target_pattern, "session"});
}

bool PermissionEngine::rule_matches(const PermissionRule& rule,
                                    const PermissionRequest& req) const {
    if (!rule.tool_pattern.empty() && !glob_match(rule.tool_pattern, req.tool_name)) {
        return false;
    }
    if (!rule.target_pattern.empty()) {
        std::string norm_target = normalize_slashes(req.target);
        if (rule.target_pattern.starts_with("exact:")) {
            std::string_view expected = std::string_view(rule.target_pattern).substr(6);
            if (norm_target != expected && req.target != expected) {
                return false;
            }
        } else if (!glob_match(rule.target_pattern, norm_target) &&
                   !glob_match(rule.target_pattern, req.target)) {
            return false;
        }
    }
    return true;
}

PermissionEffect PermissionEngine::evaluate(const PermissionRequest& req) const {
    return evaluate_with_meta(req, nullptr);
}

PermissionEffect PermissionEngine::evaluate_with_meta(const PermissionRequest& req,
                                                      bool* locked_ask_out,
                                                      bool* explicit_ask_out) const {
    if (locked_ask_out) *locked_ask_out = false;
    if (explicit_ask_out) *explicit_ask_out = false;
    std::lock_guard<std::mutex> lock(mu_);

    // 0. Locked Apparatus policy rules & read_only enforcement can NEVER be overridden.
    for (const auto& r : locked_rules_) {
        if (r.effect == PermissionEffect::Deny && rule_matches(r, req)) {
            return PermissionEffect::Deny;
        }
    }
    if (perm_detail::is_disabled_tool_match(locked_disabled_tools_, req.tool_name)) {
        return PermissionEffect::Deny;
    }
    if (read_only_) {
        if (req.tool_name == "write" || req.tool_name == "edit") {
            return PermissionEffect::Deny;
        }
        if (req.tool_name == "tool:promote" && !req.target.starts_with("session:")) {
            return PermissionEffect::Deny;
        }
        if (req.tool_name == "shell" && !is_readonly_shell_command(req.target)) {
            return PermissionEffect::Deny;
        }
    }

    // 1. Explicit Deny always wins.
    for (const auto& r : rules_) {
        if (r.effect == PermissionEffect::Deny && rule_matches(r, req)) {
            return PermissionEffect::Deny;
        }
    }

    // 1b. Locked Ask beats non-locked Allow rules (cannot be silenced by SQLite/user config/yolo).
    for (const auto& r : locked_rules_) {
        if (r.effect == PermissionEffect::Ask && rule_matches(r, req)) {
            if (locked_ask_out) *locked_ask_out = true;
            if (explicit_ask_out) *explicit_ask_out = true;
            return PermissionEffect::Ask;
        }
    }

    // 1c. Locked Allow rules grant access without prompting.
    for (const auto& r : locked_rules_) {
        if (r.effect == PermissionEffect::Allow && rule_matches(r, req)) {
            return PermissionEffect::Allow;
        }
    }

    // 2. Explicit Ask overrides general defaults (e.g. sensitive paths like .env / .ssh)
    //    unless a user/session/config Allow rule explicitly approved this exact tool/target.
    bool has_explicit_allow = false;
    for (const auto& r : session_rules_) {
        if (r.effect == PermissionEffect::Allow && rule_matches(r, req)) {
            has_explicit_allow = true;
            break;
        }
    }
    if (!has_explicit_allow) {
        for (const auto& r : rules_) {
            if (r.effect == PermissionEffect::Allow && r.scope != "default" &&
                rule_matches(r, req)) {
                has_explicit_allow = true;
                break;
            }
        }
    }
    if (has_explicit_allow) {
        return PermissionEffect::Allow;
    }

    for (const auto& r : rules_) {
        if (r.effect == PermissionEffect::Ask && rule_matches(r, req)) {
            if (explicit_ask_out) *explicit_ask_out = true;
            return PermissionEffect::Ask;
        }
    }

    for (const auto& r : rules_) {
        if (r.effect == PermissionEffect::Allow && rule_matches(r, req)) {
            return PermissionEffect::Allow;
        }
    }

    return PermissionEffect::Ask;
}

ApprovalResult PermissionEngine::default_cli_prompt(const PermissionRequest& req) {
    std::fprintf(stderr, "\n[Permission Required] %s\n",
                 sanitize_terminal_preview(req.tool_name).c_str());
    if (!req.summary.empty()) {
        std::fprintf(stderr, "  Action: %s\n", sanitize_terminal_preview(req.summary).c_str());
    }
    if (!req.target.empty()) {
        std::fprintf(stderr, "  Target: %s\n", sanitize_terminal_preview(req.target).c_str());
    }
    if (!req.details.empty()) {
        std::string safe = sanitize_terminal_preview(req.details);
        size_t lim = safe.size() < 400 ? safe.size() : 400;
        std::fprintf(stderr, "  Preview:\n%.*s%s\n", static_cast<int>(lim), safe.data(),
                     safe.size() > lim ? "\n  ..." : "");
    }
    std::fprintf(stderr, "  Allow? [y]es once / [s]ession / [a]lways / [n]o: ");
    std::fflush(stderr);

    FILE* in = std::fopen("/dev/tty", "r");
    bool close_in = (in != nullptr);
    if (!in) in = stdin;

    // Flush buffered type-ahead on interactive TTYs to prevent accidental approvals.
    if (isatty(fileno(in))) {
        (void)tcflush(fileno(in), TCIFLUSH);
    }

    char line[256]{};
    bool ok = (std::fgets(line, sizeof(line), in) != nullptr);
    if (close_in) std::fclose(in);

    if (!ok) return ApprovalResult{UserApproval::Deny, "EOF on approval prompt"};
    std::string ans = to_lower(trim(line));
    if (ans == "y" || ans == "yes") return ApprovalResult{UserApproval::AllowOnce, ""};
    if (ans == "s" || ans == "session") return ApprovalResult{UserApproval::AllowSession, ""};
    if (ans == "a" || ans == "always") return ApprovalResult{UserApproval::AllowAlways, ""};
    if (ans.size() > 2 && ans[0] == 'n' && ans[1] == ' ') {
        return ApprovalResult{UserApproval::Deny, trim(std::string_view(ans).substr(2))};
    }
    return ApprovalResult{UserApproval::Deny, "Denied by user"};
}

ApprovalResult PermissionEngine::prompt_for_ask(const PermissionRequest& req) const {
    if (non_interactive_ && !ask_cb_) {
        return ApprovalResult{UserApproval::Deny,
                              "Tool requires interactive approval (hook ask)"};
    }
    AskCallback cb = ask_cb_ ? ask_cb_ : default_cli_prompt;
    return cb(req);
}

PermissionDecision PermissionEngine::check(const PermissionRequest& req) {
    bool is_locked_ask = false;
    PermissionEffect eff = evaluate_with_meta(req, &is_locked_ask);
    if (eff == PermissionEffect::Deny) {
        if (read_only()) {
            if (req.tool_name == "write" || req.tool_name == "edit") {
                return PermissionDecision{false, "deny",
                                          "Blocked by read-only Apparatus policy"};
            }
            if (req.tool_name == "tool:promote" && !req.target.starts_with("session:")) {
                return PermissionDecision{false, "deny",
                                          "Blocked disk micro-tool promotion in read-only Apparatus"};
            }
            if (req.tool_name == "shell" && !is_readonly_shell_command(req.target)) {
                return PermissionDecision{false, "deny",
                                          "Blocked non-readonly shell command in read-only Apparatus"};
            }
        }
        return PermissionDecision{false, "deny", "Blocked by deny permission rule"};
    }
    if (eff == PermissionEffect::Allow) {
        return PermissionDecision{true, "allow", ""};
    }
    ApprovalMode cur_mode = mode();
    if (!is_locked_ask) {
        if (cur_mode == ApprovalMode::Yolo) {
            return PermissionDecision{true, "yolo", ""};
        }
        if (cur_mode == ApprovalMode::Auto && req.tool_name == "shell" &&
            is_readonly_shell_command(req.target)) {
            return PermissionDecision{true, "allow_auto_ro", ""};
        }
    }

    if (non_interactive_ && !ask_cb_) {
        return PermissionDecision{
            false, "deny",
            is_locked_ask
                ? "Tool requires interactive approval (locked ask rule)"
                : "Tool requires interactive approval (pass --yolo or add an allow rule)"};
    }

    // Serialize interactive prompts across concurrent tool workers (e.g. Promise.all in code_exec)
    // and re-evaluate rules after acquiring the lock so AllowSession/AllowAlways/Yolo answers apply immediately.
    std::lock_guard<std::mutex> ask_lk(ask_mu_);
    {
        bool re_locked_ask = false;
        PermissionEffect re_eff = evaluate_with_meta(req, &re_locked_ask);
        if (re_eff == PermissionEffect::Deny) {
            return PermissionDecision{false, "deny", "Blocked by deny permission rule"};
        }
        if (re_eff == PermissionEffect::Allow) {
            return PermissionDecision{true, "allow", ""};
        }
        ApprovalMode re_mode = mode();
        if (!re_locked_ask) {
            if (re_mode == ApprovalMode::Yolo) {
                return PermissionDecision{true, "yolo", ""};
            }
            if (re_mode == ApprovalMode::Auto && req.tool_name == "shell" &&
                is_readonly_shell_command(req.target)) {
                return PermissionDecision{true, "allow_auto_ro", ""};
            }
        }
    }

    AskCallback cb = ask_cb_ ? ask_cb_ : default_cli_prompt;
    ApprovalResult ans = cb(req);

    // Derive a sensible target pattern for session/always approvals.
    // Bind tool:promote, promoted:<name>, and watch:auto_turn strictly to req.target (which embeds
    // scope/path/kind and content/prompt hash) so approving one never blanket-approves others.
    std::string target_pat;
    if (req.tool_name == "shell") {
        std::string cmd = trim(req.target);
        size_t sp = cmd.find(' ');
        target_pat = (sp == std::string::npos) ? cmd : cmd.substr(0, sp) + "*";
    } else if (req.tool_name == "verify_script") {
        target_pat = "exact:" + normalize_slashes(req.target);
    } else if (req.tool_name == "tool:promote" || req.tool_name.starts_with("promoted:") ||
               req.tool_name == "watch:auto_turn") {
        target_pat = req.target;
    }

    switch (ans.choice) {
        case UserApproval::AllowOnce:
            return PermissionDecision{true, "allow_once", ""};
        case UserApproval::AllowSession:
            add_session_allow(req.tool_name, target_pat);
            return PermissionDecision{true, "allow_session", ""};
        case UserApproval::AllowAlways:
            add_rule(PermissionRule{PermissionEffect::Allow, req.tool_name, target_pat, "global"});
            if (store_ && store_->is_open()) {
                (void)store_->add_permission_rule("global", "allow", req.tool_name, target_pat);
            }
            return PermissionDecision{true, "allow_always", ""};
        case UserApproval::Deny:
            return PermissionDecision{false, "deny",
                                      ans.feedback.empty() ? "Denied by user" : ans.feedback};
    }
    return PermissionDecision{false, "deny", "Denied"};
}

}  // namespace proteus
