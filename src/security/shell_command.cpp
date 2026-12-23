#include "security/shell_command.hpp"

#include "core/result.hpp"
#include "security/path_policy.hpp"
#include "security/permissions.hpp"
#include "security/shell_scan.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <functional>
#include <set>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <utility>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#endif

namespace proteus {

bool shell_host_is_windows() {
#ifdef __COSMOPOLITAN__
    return IsWindows();
#elif defined(_WIN32)
    return true;
#else
    return false;
#endif
}

namespace shcmd {

constexpr size_t kNpos = std::string_view::npos;

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

enum class Syntax : uint8_t { Posix, PowerShell, Unsupported };

struct Dialect {
    Syntax syntax = Syntax::Unsupported;
    bool amp_redirect = false;  // &>file sends both streams to a file; in sh, & ends the command
    bool zsh = false;
};

static Dialect dialect_of(const ShellContext& ctx) {
    std::string_view k = ctx.kind;
    if (k.empty()) k = ctx.windows ? "powershell" : "bash";
    if (k == "bash" || k == "gash") return {Syntax::Posix, true, false};
    if (k == "zsh") return {Syntax::Posix, true, true};
    if (k == "sh") return {Syntax::Posix, false, false};
    if (k == "powershell" || k == "pwsh") return {Syntax::PowerShell, false, false};
    return {};
}

static bool is_blank(char c) { return c == ' ' || c == '\t'; }
static bool ends_command(char c) { return c == '\n' || c == ';' || c == '|' || c == '&'; }
static bool is_alnum(char c) { return std::isalnum(static_cast<unsigned char>(c)) != 0; }
static bool is_alpha(char c) { return std::isalpha(static_cast<unsigned char>(c)) != 0; }
static bool is_digit(char c) { return c >= '0' && c <= '9'; }

static bool all_digits(std::string_view s) {
    if (s.empty()) return false;
    for (char c : s) {
        if (!is_digit(c)) return false;
    }
    return true;
}

static bool at_boundary(std::string_view s, size_t i) {
    return i >= s.size() || is_blank(s[i]) || ends_command(s[i]);
}

struct Builder {
    ShellScript& out;
    std::string_view src;
    ShellPart part{};
    ShellWord word{};
    bool in_word = false;
    bool need_part = false;  // after a pipe, && or ||
    size_t part_from = kNpos;
    size_t bracket = kNpos;
    const char* joined_by = "";

    void begin() {
        if (in_word) return;
        in_word = true;
        word = ShellWord{};
        bracket = kNpos;
    }
    void live_glob(size_t at) {
        word.glob = true;
        if (at == 0) word.leading_glob = true;
    }
    void add_unquoted(char c) {
        if (c == '~' && word.text.empty() && !word.quoted) word.tilde = true;
        if (c == '*' || c == '?') live_glob(word.text.size());
        else if (c == '[' && bracket == kNpos) bracket = word.text.size();
        else if (c == ']' && bracket != kNpos) live_glob(bracket);
        word.text.push_back(c);
    }
    void end_word() {
        if (!in_word) return;
        part.words.push_back(std::move(word));
        word = ShellWord{};
        in_word = false;
    }
    bool end_part(size_t at) {
        end_word();
        if (part.words.empty()) return false;
        part.source = trim(src.substr(part_from, at - part_from));
        part.joined_by = out.parts.empty() ? "" : joined_by;
        out.parts.push_back(std::move(part));
        part = ShellPart{};
        part_from = kNpos;
        need_part = false;
        return true;
    }
    bool pending() const { return in_word || !part.words.empty(); }
};

// End of a redirection that only joins the two output streams or drops them, or npos.
static size_t posix_redirect_end(std::string_view s, size_t i, bool amp_redirect) {
    size_t p = i;
    if (s.substr(p).starts_with("&>")) {
        if (!amp_redirect) return kNpos;
        p += 2;
    } else {
        if (p < s.size() && (s[p] == '1' || s[p] == '2')) ++p;
        if (p >= s.size() || s[p] != '>') return kNpos;
        ++p;
        if (p + 1 < s.size() && s[p] == '&' && (s[p + 1] == '1' || s[p + 1] == '2')) {
            return at_boundary(s, p + 2) ? p + 2 : kNpos;
        }
        if (p < s.size() && s[p] == '>') ++p;
    }
    while (p < s.size() && is_blank(s[p])) ++p;
    if (!s.substr(p).starts_with("/dev/null")) return kNpos;
    p += 9;
    return at_boundary(s, p) ? p : kNpos;
}

static bool parse_posix(std::string_view s, const Dialect& d, ShellScript& out) {
    Builder b{out, s};
    size_t i = 0;
    while (i < s.size()) {
        const char c = s[i];
        const unsigned char u = static_cast<unsigned char>(c);
        if (b.part_from == kNpos && !is_blank(c) && c != '\n') b.part_from = i;
        if (!b.in_word) {
            if (is_blank(c)) {
                ++i;
                continue;
            }
            if (c == '#') return false;  // a comment
            if (size_t e = posix_redirect_end(s, i, d.amp_redirect); e != kNpos) {
                i = e;
                continue;
            }
            if (d.zsh && c == '=') return false;
        }
        if ((u < 0x20 && c != '\t' && c != '\n') || u == 0x7F) return false;
        switch (c) {
            case ' ':
            case '\t':
                b.end_word();
                ++i;
                break;
            case '\n':
                out.multiline = true;
                if (b.pending()) {
                    if (!b.end_part(i)) return false;
                    b.joined_by = "\n";
                } else {
                    b.part_from = kNpos;
                }
                ++i;
                break;
            case ';':
                if (!b.end_part(i)) return false;
                b.joined_by = ";";
                ++i;
                if (i < s.size() && (s[i] == ';' || s[i] == '&')) return false;
                break;
            case '|':
                if (!b.end_part(i)) return false;
                ++i;
                b.joined_by = "|";
                if (i < s.size() && s[i] == '|') {
                    b.joined_by = "||";
                    ++i;
                }
                if (i < s.size() && (s[i] == '|' || s[i] == '&')) return false;
                b.need_part = true;
                break;
            case '&':
                if (i + 1 >= s.size() || s[i + 1] != '&' || !b.end_part(i)) return false;
                i += 2;
                b.joined_by = "&&";
                b.need_part = true;
                break;
            case '\'': {
                size_t close = s.find('\'', i + 1);
                if (close == kNpos) return false;
                std::string_view inner = s.substr(i + 1, close - i - 1);
                if (inner.find('\n') != kNpos) out.multiline = true;
                b.begin();
                b.word.quoted = true;
                b.word.text.append(inner);
                i = close + 1;
                break;
            }
            case '"': {
                b.begin();
                b.word.quoted = true;
                for (++i;; ++i) {
                    if (i >= s.size()) return false;
                    char q = s[i];
                    if (q == '"') break;
                    if (q == '$' || q == '`') return false;
                    if (q == '\n') out.multiline = true;
                    if (q == '\\') {
                        if (i + 1 >= s.size()) return false;
                        char n = s[i + 1];
                        if (n == '\n') {
                            out.multiline = true;
                            ++i;
                            continue;
                        }
                        // Only these are escapes inside double quotes; elsewhere the backslash stays.
                        if (n == '$' || n == '`' || n == '"' || n == '\\') {
                            b.word.text.push_back(n);
                            ++i;
                            continue;
                        }
                    }
                    b.word.text.push_back(q);
                }
                ++i;
                break;
            }
            case '\\':
                if (i + 1 >= s.size()) return false;
                if (s[i + 1] == '\n') {
                    out.multiline = true;
                } else {
                    b.begin();
                    b.word.quoted = true;
                    b.word.text.push_back(s[i + 1]);
                }
                i += 2;
                break;
            case '{': {
                // git's @{u} and @{1}. Without a comma or ".." the shell leaves braces alone.
                if (!b.in_word || b.word.text.empty() || s[i - 1] != '@') return false;
                size_t close = i + 1;
                while (close < s.size() && (is_alnum(s[close]) || s[close] == '_')) ++close;
                if (close == i + 1 || close >= s.size() || s[close] != '}') return false;
                b.word.text.append(s.substr(i, close + 1 - i));
                i = close + 1;
                break;
            }
            case '>': {
                // `ls>/dev/null`; a number in front would be a file descriptor instead.
                size_t e = posix_redirect_end(s, i, d.amp_redirect);
                if (e == kNpos || (!b.word.quoted && all_digits(b.word.text))) return false;
                b.end_word();
                i = e;
                break;
            }
            case '$':
            case '`':
            case '(':
            case ')':
            case '}':
            case '<':
                return false;
            default:
                // Some systems count these two bytes as blanks, even inside a UTF-8 character.
                if (u == 0x85 || u == 0xA0) return false;
                b.begin();
                b.add_unquoted(c);
                ++i;
        }
    }
    if (b.pending() && !b.end_part(s.size())) return false;
    return !b.need_part && !out.parts.empty();
}

// PowerShell reads several other characters as quotes, dashes and blanks. Invalid UTF-8 counts too.
static bool ps_has_lookalikes(std::string_view s) {
    for (size_t i = 0; i < s.size();) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if (c < 0x80) {
            ++i;
            continue;
        }
        size_t len = (c >= 0xC2 && c <= 0xDF) ? 2 : (c >= 0xE0 && c <= 0xEF) ? 3
                     : (c >= 0xF0 && c <= 0xF4) ? 4 : 0;
        if (len == 0 || i + len > s.size()) return true;
        uint32_t cp = c & (0xFFu >> (len + 1));
        for (size_t k = 1; k < len; ++k) {
            unsigned char n = static_cast<unsigned char>(s[i + k]);
            if ((n & 0xC0) != 0x80) return true;
            cp = (cp << 6) | (n & 0x3Fu);
        }
        if (cp == 0x85 || cp == 0xA0 || cp == 0x1680 || cp == 0x180E ||
            (cp >= 0x2000 && cp <= 0x201F) || (cp >= 0x2028 && cp <= 0x202F) ||
            (cp >= 0x205F && cp <= 0x2064) || cp == 0x3000 || cp == 0xFEFF) {
            return true;
        }
        i += len;
    }
    return false;
}

static size_t ps_redirect_end(std::string_view s, size_t i) {
    size_t p = i;
    if (p < s.size() && ((s[p] >= '1' && s[p] <= '6') || s[p] == '*')) ++p;
    if (p >= s.size() || s[p] != '>') return kNpos;
    ++p;
    if (s.substr(p).starts_with("&1")) {
        p += 2;
    } else {
        if (p < s.size() && s[p] == '>') ++p;
        while (p < s.size() && is_blank(s[p])) ++p;
        if (to_lower(s.substr(p, 5)) != "$null") return kNpos;
        p += 5;
    }
    return at_boundary(s, p) ? p : kNpos;
}

static bool parse_powershell(std::string_view s, ShellScript& out) {
    if (ps_has_lookalikes(s)) return false;
    Builder b{out, s};
    std::string elem;          // the current element of a list, or the whole word
    bool elem_closed = false;  // it was a quoted string, which ends the argument

    auto put = [&](char c) {
        b.word.text.push_back(c);
        elem.push_back(c);
    };
    auto begin = [&] {
        if (b.in_word) return;
        b.begin();
        elem.clear();
        elem_closed = false;
    };
    auto finish_elem = [&] {
        b.word.list.push_back(std::move(elem));
        elem.clear();
        elem_closed = false;
    };
    auto finish_word = [&]() -> bool {
        if (!b.in_word) return true;
        if (!b.word.list.empty()) {
            if (elem.empty() && !elem_closed) return false;
            finish_elem();
            if (b.word.quoted) b.word.loose_list = true;
        }
        if (b.word.text == "--%") return false;
        b.end_word();
        return true;
    };
    auto finish_part = [&](size_t at) -> bool {
        if (!finish_word() || b.part.words.empty()) return false;
        // Anything else at the start is an expression, not a command.
        const ShellWord& first = b.part.words[0];
        if (first.quoted || first.glob || !first.list.empty() || first.text.empty()) return false;
        char f = first.text[0];
        if (!is_alpha(f) && f != '_' && f != '.' && f != '/' && f != '\\' && f != '~') return false;
        return b.end_part(at);
    };

    size_t i = 0;
    while (i < s.size()) {
        const char c = s[i];
        const unsigned char u = static_cast<unsigned char>(c);
        if (b.part_from == kNpos && !is_blank(c) && c != '\n') b.part_from = i;
        if (is_blank(c)) {
            size_t j = i;
            while (j < s.size() && is_blank(s[j])) ++j;
            if (b.in_word && j < s.size() && s[j] == ',') {
                b.word.loose_list = true;
            } else if (!finish_word()) {
                return false;
            }
            i = j;
            continue;
        }
        const bool at_start = !b.in_word || (elem.empty() && !elem_closed);
        if (b.in_word && elem_closed && c != ',' && !ends_command(c)) return false;
        if (at_start && (c == '#' || c == '@')) return false;
        if (!b.in_word) {
            if (size_t e = ps_redirect_end(s, i); e != kNpos) {
                i = e;
                continue;
            }
        }
        if ((u < 0x20 && c != '\n') || u == 0x7F) return false;
        switch (c) {
            case '\n':
                out.multiline = true;
                if (b.pending()) {
                    if (!finish_part(i)) return false;
                    b.joined_by = "\n";
                } else {
                    b.part_from = kNpos;
                }
                ++i;
                break;
            case ';':
                if (!finish_part(i)) return false;
                b.joined_by = ";";
                ++i;
                break;
            case '|':
                if (!finish_part(i)) return false;
                ++i;
                b.joined_by = "|";
                if (i < s.size() && s[i] == '|') {
                    b.joined_by = "||";
                    ++i;
                }
                b.need_part = true;
                break;
            case '&':
                if (i + 1 >= s.size() || s[i + 1] != '&' || !finish_part(i)) return false;
                i += 2;
                b.joined_by = "&&";
                b.need_part = true;
                break;
            case ',': {
                if (at_start) return false;
                finish_elem();
                b.word.text.push_back(',');
                size_t j = i + 1;
                while (j < s.size() && is_blank(s[j])) ++j;
                if (j != i + 1) b.word.loose_list = true;
                if (j >= s.size() || ends_command(s[j])) return false;
                i = j;
                break;
            }
            case '\'':
            case '"': {
                begin();
                if (!b.word.quoted) b.word.quote_at = b.word.text.size();
                b.word.quoted = true;
                for (++i;; ++i) {
                    if (i >= s.size()) return false;
                    char q = s[i];
                    if (q == c) {
                        if (i + 1 >= s.size() || s[i + 1] != c) break;
                        ++i;  // a doubled quote is a quote
                    } else if (c == '"' && (q == '$' || q == '`')) {
                        return false;
                    } else if (q == '\n') {
                        out.multiline = true;
                    }
                    put(q);
                }
                ++i;
                if (at_start) elem_closed = true;
                break;
            }
            case '$':
            case '`':
            case '(':
            case ')':
            case '{':
            case '}':
            case '<':
            case '>':
                return false;
            default:
                begin();
                b.add_unquoted(c);
                elem.push_back(c);
                ++i;
        }
    }
    if (b.pending() && !finish_part(s.size())) return false;
    return !b.need_part && !out.parts.empty();
}

// ---------------------------------------------------------------------------
// Read-only commands
// ---------------------------------------------------------------------------

// Where a chain of commands has got to, and what it is judged against.
struct Check {
    const ShellContext& ctx;
    bool ps = false;
    std::string cwd;
    bool cwd_known = true;
    bool moved = false;  // somewhere other than the workspace
    std::string own_folder;  // where Proteus keeps this user's settings; "" if the command is only being displayed
    bool in_closed = false;  // starts in a folder that is `closed`
};

// Finds a word in a list separated by spaces.
static bool listed(const char* list, std::string_view word) {
    if (word.empty()) return false;
    std::string_view l(list);
    for (size_t p = l.find(word); p != kNpos; p = l.find(word, p + 1)) {
        size_t e = p + word.size();
        if ((p == 0 || l[p - 1] == ' ') && (e == l.size() || l[e] == ' ')) return true;
    }
    return false;
}

static bool is_slash(char c) { return c == '/' || c == '\\'; }

// On Windows, \\host\share is a file on another computer, and opening it sends the user's login.
static bool names_network_path(std::string_view t, const Check& c) {
    if (!c.ctx.windows) return false;
    for (size_t i = 0; i + 3 < t.size(); ++i) {
        if (i != 0 && t[i - 1] != '=' && t[i - 1] != ',') continue;
        size_t host = i;
        while (host < t.size() && is_slash(t[host])) ++host;
        if (host < i + 2 || host >= t.size()) continue;
        char h = t[host];
        if ((is_alnum(h) || h == '?' || h == '.' || h == '_') &&
            t.find_first_of("/\\", host + 1) != kNpos) {
            return true;
        }
    }
    return false;
}

// Without names that only have ".env" in them, such as process.env.
static bool is_secret_name(std::string_view text, bool windows) {
    std::string low = to_lower(text);
    static const char* kParts[] = {
        ".ssh", ".aws", "/etc/shadow", "id_rsa", "id_ed25519", ".netrc",
        ".git-credentials", "credentials.json", "secrets.json",
    };
    for (const char* p : kParts) {
        if (low.find(p) != std::string::npos) return true;
    }
    if (low.starts_with("/proc/") && low.ends_with("/environ")) return true;
    return is_sensitive_secret_path(windows ? windows_plain_name(low) : low);
}

static bool names_secret(std::string_view text, bool windows) {
    return to_lower(text).find(".env") != std::string::npos || is_secret_name(text, windows);
}

// Matches *, ? and sets such as [a-z] the way shells do.
static bool wildcard_match(std::string_view p, std::string_view name) {
    std::vector<char> reach(name.size() + 1, 0);  // reach[k]: p so far matches the first k characters
    reach[0] = 1;
    for (size_t i = 0; i < p.size();) {
        if (p[i] == '*') {
            for (size_t k = 1; k <= name.size(); ++k) reach[k] = reach[k] || reach[k - 1];
            ++i;
            continue;
        }
        size_t set = i + 1;  // where the set starts, if this is one
        const bool other = p[i] == '[' && set < p.size() && (p[set] == '!' || p[set] == '^');
        if (other) ++set;
        const size_t close = p[i] == '[' ? p.find(']', set + 1) : kNpos;
        auto fits = [&](char ch) {
            if (p[i] == '?') return true;
            if (close == kNpos) return p[i] == ch;
            bool hit = false;
            for (size_t k = set; k < close; ++k) {
                if (k + 2 < close && p[k + 1] == '-') {
                    hit = hit || (p[k] <= ch && ch <= p[k + 2]);
                    k += 2;
                } else {
                    hit = hit || p[k] == ch;
                }
            }
            return hit != other;
        };
        for (size_t k = name.size(); k > 0; --k) reach[k] = reach[k - 1] && fits(name[k - 1]);
        reach[0] = 0;
        i = close == kNpos ? i + 1 : close + 1;
    }
    return reach[name.size()] != 0;
}

// Whether one name in a path, which may have wildcards, can stand for this one. Only in PowerShell does a
// wildcard stand for the dot at the start of a name.
static bool can_stand_for(std::string_view pattern, std::string_view name, bool powershell) {
    if (pattern == name) return true;
    const size_t live = pattern.find_first_of("*?[");
    if (live == kNpos || (live == 0 && name.starts_with('.') && !powershell)) return false;
    return wildcard_match(pattern, name);
}

// Takes the first name off a path.
static std::string_view next_name(std::string_view& path) {
    const size_t end = std::min(path.find_first_of("/\\"), path.size());
    const std::string_view name = path.substr(0, end);
    path.remove_prefix(std::min(end + 1, path.size()));
    return name;
}

// A name such as `*` or `*.?`, which stands for nearly everything.
static bool stands_for_nearly_all(std::string_view name) {
    if (name.find_first_of("*?[") != 0) return false;
    int letters = 0;
    for (size_t i = 0; i < name.size(); ++i) {
        if (name[i] == '[') i = std::min(name.find(']', i), name.size());
        else if (name[i] != '*' && name[i] != '?') ++letters;
    }
    return letters < 2;
}

// Could a wildcard in the middle of this path stand for a folder with secrets? The last name is left to
// glob_names_secret().
static bool goes_through_secret_folder(std::string_view text, bool powershell) {
    const std::string low = to_lower(text);
    for (std::string_view rest(low); !rest.empty();) {
        const std::string_view name = next_name(rest);
        if (rest.empty() || stands_for_nearly_all(name)) continue;
        for (const char* folder : {".ssh", ".aws", ".gnupg", ".kube", ".docker"}) {
            if (can_stand_for(name, folder, powershell)) return true;
        }
    }
    return false;
}

// Could this wildcard stand for the name of a secret file? One that stands for nearly everything, such
// as `*`, isn't counted, just as a search through a whole folder isn't.
static bool glob_names_secret(std::string_view text, bool powershell) {
    size_t sl = text.find_last_of("/\\");
    const std::string last = to_lower(sl == kNpos ? text : text.substr(sl + 1));
    const size_t live = last.find_first_of("*?[");
    if (live == kNpos || stands_for_nearly_all(last)) return false;
    static const char* kNames[] = {
        ".env", ".env.local", ".env.production", ".ssh", ".aws", ".gnupg", ".kube", ".docker",
        ".netrc", ".npmrc", ".pypirc", ".git-credentials", "id_rsa", "id_ed25519", "id_ecdsa",
        "credentials.json", "secrets.json",
    };
    for (std::string_view n : kNames) {
        // *.json is an ordinary thing to read, and only in PowerShell does a wildcard stand for the
        // dot at the start of a name.
        if (live == 0 && (n.ends_with(".json") || (n[0] == '.' && !powershell))) continue;
        if (wildcard_match(last, n)) return true;
    }
    return false;
}

static std::string below_workspace(const std::string& path, const Check& c) {
    std::string ws = normalize_slashes(c.ctx.workspace_dir);
    if (!ws.empty() && path.starts_with(ws + "/")) return path.substr(ws.size() + 1);
    return path == ws ? "" : path;
}

static bool is_absolute(std::string_view p) {
    return !p.empty() && (is_slash(p[0]) || (p.size() >= 2 && is_alpha(p[0]) && p[1] == ':'));
}

static std::string home_dir(bool windows) {
    const char* names[] = {windows ? "USERPROFILE" : "HOME", windows ? "HOME" : "USERPROFILE"};
    for (const char* n : names) {
        if (const char* v = std::getenv(n); v && *v) return normalize_slashes(v);
    }
    return "";
}

// Whether this names a file with keys, logins or conversations in Proteus' own folder. The folder itself counts
// too, because a search reads all its files and the next command can read what a list names. Its subfolders,
// such as skills, don't.
static bool names_own_files(const std::string& real, const Check& c) {
    const std::string path = path_key(real), folder = path_key(c.own_folder);
    std::string_view rest(path), own(folder);
    if (own.empty()) return false;
    while (!own.empty()) {  // name by name, because a wildcard can stand for a folder as well
        if (rest.empty() || !can_stand_for(next_name(rest), next_name(own), c.ps)) return false;
    }
    if (rest.empty() || is_own_secret_file(c.own_folder, real)) return true;
    for (const char* name : {"config.json", "mcp.json", "trust.json", "state.db", "state.db-wal"}) {
        if (can_stand_for(rest, name, c.ps)) return true;
    }
    return false;
}

// The absolute path that a word stands for, or "" if that isn't certain.
static std::string full_path(std::string_view text, const Check& c) {
    if (text.empty()) return "";
    if (text[0] == '~' && (text.size() == 1 || is_slash(text[1]))) {
        const std::string home = home_dir(c.ctx.windows);
        return home.empty() ? "" : join_path(home, text.substr(1));
    }
    if (is_absolute(text)) return std::string(text);
    const std::string& base = c.moved ? c.cwd : c.ctx.workspace_dir;
    return base.empty() ? "" : join_path(base, text);
}

// Whether this is a link to a secret file, or goes through one, under a name that doesn't show it, or one of
// Proteus' own files. Without a workspace the command is only being displayed, on every frame, so nothing is
// looked up then.
static bool path_leads_to_secret(const std::string& path, const Check& c) {
    if (c.ctx.workspace_dir.empty() || path.empty()) return false;
    const std::string real = real_path(path).path;
    return names_own_files(real, c) ||
           (!same_path(real, plain_path(path)) &&
            names_secret(path_below(real_path(c.ctx.workspace_dir).path, real), c.ctx.windows));
}

static bool leads_to_secret(std::string_view text, const Check& c) { return path_leads_to_secret(full_path(text, c), c); }

// Whether a wildcard stands for something that `counts`: `rest` is what comes below the folder. With more than
// `budget` names, nobody looks, and they count.
static bool expands_to(const std::string& folder, std::string_view rest, const Check& c, int& budget,
                       const std::function<bool(const std::string&)>& counts) {
    const std::string_view pattern = next_name(rest);
    const auto go_on = [&](std::string_view name) {
        const std::string path = join_path(folder, name);
        return rest.empty() ? counts(path) : expands_to(path, rest, c, budget, counts);
    };
    if (pattern.find_first_of("*?[") == kNpos) return go_on(pattern);
    if (pattern == "**" && dialect_of(c.ctx).zsh) return true;  // all folders below

    std::vector<std::string> names;
    if (DIR* dir = opendir(folder.c_str())) {
        const auto folded = [](std::string_view name) { return paths_ignore_case() ? to_lower(name) : std::string(name); };
        const std::string wanted = folded(pattern);
        while (const dirent* entry = readdir(dir)) {
            const std::string_view name = entry->d_name;
            if (name != "." && name != ".." && can_stand_for(wanted, folded(name), c.ps)) names.emplace_back(name);
        }
        closedir(dir);
    }
    budget -= static_cast<int>(names.size());
    return budget < 0 || std::any_of(names.begin(), names.end(), go_on);
}

static bool any_expansion(const std::string& path, const Check& c, const std::function<bool(const std::string&)>& counts) {
    const std::string plain = normalize_slashes(path);
    const size_t live = plain.find_first_of("*?[");
    const size_t slash = live == kNpos ? kNpos : plain.rfind('/', live);
    if (slash == kNpos) return false;
    int budget = 2000;
    return expands_to(plain.substr(0, slash + 1), std::string_view(plain).substr(slash + 1), c, budget, counts);
}

static bool path_is_closed(const std::string& path, bool expands, const Check& c) {
    return c.ctx.closed(path) || (expands && any_expansion(path, c, c.ctx.closed));
}

// Whether a rule says that this file or folder may not be read without a question. If it isn't certain which
// file it is, that could be.
static bool is_closed(std::string_view text, bool expands, const Check& c) {
    if (!c.ctx.closed || text.empty() || text == "-") return false;
    const std::string path = full_path(text, c);
    return path.empty() || path_is_closed(path, expands, c);
}

// The same for whatever looks like a path in a word of any program: private/x, --file=private/x, -fprivate/x,
// HEAD:private/x and :(top)private/x, below any of these folders.
static bool word_is_closed(std::string_view word, const std::vector<std::string>& folders, const Check& c) {
    if (!c.ctx.closed) return false;
    const auto closed = [&](std::string_view text) {
        if (text.empty() || text == "-") return false;
        if (is_absolute(text) || text[0] == '~') return is_closed(text, true, c);
        return std::any_of(folders.begin(), folders.end(), [&](const std::string& folder) { return path_is_closed(join_path(folder, text), true, c); });
    };
    const size_t scheme = word.find("://");
    if (scheme != kNpos && scheme > 1 && std::all_of(word.begin(), word.begin() + static_cast<std::ptrdiff_t>(scheme), is_alnum)) return false;
    if (!word.starts_with('-') ? closed(word) : word.size() > 2 && word[1] != '-' && closed(word.substr(2))) return true;
    for (size_t at = word.find_first_of("=:"); at != kNpos; at = word.find_first_of("=:", at + 1)) {
        std::string_view rest = word.substr(at + 1);
        if (closed(rest)) return true;
        if (word[at] == '=') continue;
        if (rest.starts_with('(')) rest.remove_prefix(std::min(rest.find(')'), rest.size() - 1) + 1);
        while (!rest.empty() && (rest[0] == '!' || rest[0] == '^' || rest[0] == '/')) rest.remove_prefix(1);
        if (closed(rest)) return true;
    }
    return false;
}

// A file or folder that may be read without asking.
static bool path_ok(std::string_view text, bool glob, const Check& c) {
    if (names_network_path(text, c) || names_secret(text, c.ctx.windows)) return false;
    // Quotes don't stop PowerShell's cmdlets, or Git's programs on Windows, from expanding wildcards.
    if ((glob || c.ps || c.ctx.windows) &&
        (glob_names_secret(text, c.ps) || goes_through_secret_folder(text, c.ps))) {
        return false;
    }
    if (c.moved && c.cwd_known && !is_absolute(text) && !text.starts_with('~') &&
        names_secret(below_workspace(join_path(c.cwd, text), c), c.ctx.windows)) {
        return false;
    }
    return !leads_to_secret(text, c) && !is_closed(text, glob || c.ps || c.ctx.windows, c);
}

static bool path_ok(const ShellWord& w, const Check& c) { return path_ok(w.text, w.glob, c); }

// Whether the shell or the program itself may put file names in the place of this word.
static bool may_expand(const ShellWord& w, const Check& c) {
    return w.glob || ((c.ps || c.ctx.windows) && w.text.find_first_of("*?[") != kNpos);
}

static bool has_mode(const std::string& path, mode_t type) {
    struct stat st {};
    return stat(path.c_str(), &st) == 0 && (st.st_mode & S_IFMT) == type;
}

// A search pattern isn't a file name. But if it also works as a wildcard, the names of the files that
// fit take its place.
static bool pattern_ok(const ShellWord& w, const Check& c) {
    if (w.glob && (goes_through_secret_folder(w.text, c.ps) || leads_to_secret(w.text, c) || is_closed(w.text, true, c))) return false;
    if (!may_expand(w, c) || !glob_names_secret(w.text, c.ps && w.glob)) return true;
    if (w.glob) return false;
    // Quoted, it is most likely a regular expression: 'https?://.*' names no folder.
    const size_t sl = w.text.find_last_of("/\\");
    if (sl == kNpos) return false;
    const std::string folder = w.text.substr(0, sl);
    const std::string base = c.cwd.empty() ? c.ctx.workspace_dir : c.cwd;
    return folder.find_first_of("*?[") != std::string::npos ||
           (!base.empty() && !has_mode(is_absolute(folder) ? folder : join_path(base, folder), S_IFDIR));
}

enum Trait : uint8_t {
    kNumber = 1,    // takes -20 as a number
    kPattern = 2,   // the first plain word is a search pattern, not a file
    kAnyFlag = 4,   // has no flag that writes, starts a program or connects, listed or not
    kTextOnly = 8,  // arguments are only text or names; no file is opened
};

struct Args;

struct Program {
    const char* names;
    const char* flags;        // -x
    const char* value_flags;  // -xVALUE or -x VALUE
    const char* opt_flags;    // -x or -xVALUE, never the next word
    const char* longs;        // --name, "name=" with an optional value, "name:" with a value
    int max_plain;            // how many words that aren't flags; -1 for any number
    uint8_t traits;
    bool (*extra)(const Args&);
};

struct Args {
    const Check& c;
    std::vector<const ShellWord*> plain;
    std::vector<std::pair<std::string, std::string>> flags;

    bool has(std::string_view f) const {
        for (const auto& [name, value] : flags) {
            if (name == f) return true;
        }
        return false;
    }
};

// 0: not listed, ' ': no value, '=': optional value, ':': needs a value.
static char long_kind(const char* longs, std::string_view name) {
    if (name.empty()) return 0;
    std::string_view l(longs);
    for (size_t p = l.find(name); p != kNpos; p = l.find(name, p + 1)) {
        if (p != 0 && l[p - 1] != ' ') continue;
        size_t e = p + name.size();
        if (e == l.size() || l[e] == ' ') return ' ';
        if (l[e] == '=' || l[e] == ':') return l[e];
    }
    return 0;
}

static bool in(const char* set, char c) { return c != '\0' && std::strchr(set, c) != nullptr; }

static bool parse_args(const Program& p, const std::vector<ShellWord>& words, size_t from,
                       Args& out) {
    const Check& c = out.c;
    bool only_plain = false;
    // A value in the next word must not be something the program could read as another flag.
    auto next_value = [&](size_t& i, std::string& value) -> bool {
        if (i + 1 >= words.size()) return true;
        const ShellWord& n = words[++i];
        if (n.text.size() > 1 && n.text[0] == '-' && !all_digits(std::string_view(n.text).substr(1))) {
            return false;
        }
        if (n.leading_glob && !(p.traits & kAnyFlag)) return false;
        if (!pattern_ok(n, c)) return false;
        value = n.text;
        return true;
    };
    for (size_t i = from; i < words.size(); ++i) {
        const ShellWord& w = words[i];
        std::string_view t = w.text;
        if (!only_plain) {
            if (w.leading_glob && !(p.traits & kAnyFlag)) return false;
            if (w.glob && t.starts_with('-')) return false;
        }
        if (only_plain || t.size() < 2 || t[0] != '-') {
            out.plain.push_back(&w);
            continue;
        }
        if (t == "--") {
            only_plain = !c.ps;
            continue;
        }
        if (t[1] == '-') {
            size_t eq = t.find('=');
            std::string_view name = t.substr(2, eq == kNpos ? kNpos : eq - 2);
            char kind = long_kind(p.longs, name);
            if (kind == 0 || (kind == ' ' && eq != kNpos)) return false;
            std::string value;
            if (eq != kNpos) value = t.substr(eq + 1);
            else if (kind == ':' && !next_value(i, value)) return false;
            out.flags.emplace_back("--" + std::string(name), std::move(value));
            continue;
        }
        if ((p.traits & kNumber) && all_digits(t.substr(1))) continue;
        for (size_t k = 1; k < t.size(); ++k) {
            std::string name{'-', t[k]};
            if (in(p.flags, t[k])) {
                out.flags.emplace_back(std::move(name), "");
                continue;
            }
            std::string value(t.substr(k + 1));
            if (in(p.value_flags, t[k])) {
                if (value.empty() && !next_value(i, value)) return false;
            } else if (!in(p.opt_flags, t[k])) {
                return false;
            }
            out.flags.emplace_back(std::move(name), std::move(value));
            break;
        }
    }
    if (p.max_plain >= 0 && out.plain.size() > static_cast<size_t>(p.max_plain)) return false;

    const bool pattern_first = (p.traits & kPattern) && !out.has("-e") && !out.has("--regexp") &&
                               !out.has("-f") && !out.has("--file") && !out.has("--files");
    for (size_t k = 0; k < out.plain.size(); ++k) {
        const ShellWord& w = *out.plain[k];
        if (k == 0 && pattern_first) {
            if (!pattern_ok(w, c)) return false;
            continue;
        }
        if (p.traits & kTextOnly) {
            if (w.glob && names_network_path(w.text, c)) return false;
        } else if (!path_ok(w, c)) {
            return false;
        }
    }
    for (const auto& [name, value] : out.flags) {
        if (value.empty() || (p.traits & kTextOnly)) continue;
        if ((p.traits & kPattern) && (name == "-e" || name == "--regexp")) continue;
        if (!path_ok(value, false, c)) return false;
    }
    return p.extra == nullptr || p.extra(out);
}

static bool run_program(const Program& p, const std::vector<ShellWord>& words, size_t from,
                        const Check& c) {
    Args args{c, {}, {}};
    return parse_args(p, words, from, args);
}

static bool extra_bat(const Args& a) {
    if (!a.plain.empty() && a.plain[0]->text == "cache") return false;
    for (const auto& [name, value] : a.flags) {
        if (name == "--paging" && value != "never" && value != "auto") return false;
    }
    return true;
}

// The sort.exe that ships with Windows takes its flags with a slash, and one of them writes.
static bool extra_sort(const Args& a) {
    for (const ShellWord* w : a.plain) {
        if (a.c.ctx.windows && w->text.starts_with('/')) return false;
    }
    return true;
}

// A second file name is the output, and a wildcard may stand for two.
static bool extra_uniq(const Args& a) {
    for (const ShellWord* w : a.plain) {
        if (may_expand(*w, a.c)) return false;
    }
    return true;
}

static bool extra_whoami(const Args& a) {
    for (const ShellWord* w : a.plain) {
        if (!a.c.ctx.windows || !listed("/user /groups /priv /all", to_lower(w->text))) return false;
    }
    return true;
}

static constexpr Program kPrograms[] = {
    {"ls", "aAbBcCdDfFgGhHiklLmnNopqQrRsStuUvxXZ1", "ITw", "",
     "all almost-all author escape block-size: ignore-backups color= directory dired classify= "
     "file-type format: full-time group-directories-first no-group human-readable si "
     "dereference-command-line dereference hide: hyperlink= indicator-style: inode ignore: "
     "kibibytes numeric-uid-gid literal hide-control-chars show-control-chars quote-name "
     "quoting-style: reverse recursive size sort: time: time-style: tabsize: width: context zero "
     "version help",
     -1, kAnyFlag, nullptr},
    {"cat", "AbeEnstTuv", "", "",
     "show-all number-nonblank show-ends number squeeze-blank show-tabs show-nonprinting version "
     "help",
     -1, kAnyFlag, nullptr},
    {"head", "qvz", "nc", "", "bytes: lines: quiet silent verbose zero-terminated version help", -1,
     kNumber | kAnyFlag, nullptr},
    {"tail", "fFqrvz", "ncbs", "",
     "bytes: lines: follow= pid: quiet silent retry sleep-interval: verbose zero-terminated "
     "version help",
     -1, kNumber | kAnyFlag, nullptr},
    {"wc", "clmLw", "", "", "bytes chars lines max-line-length words total: version help", -1,
     kAnyFlag, nullptr},
    {"cut", "snz", "bcdf", "",
     "bytes: characters: delimiter: fields: complement only-delimited output-delimiter: "
     "zero-terminated",
     -1, kAnyFlag, nullptr},
    {"tr", "cCdst", "", "", "complement delete squeeze-repeats truncate-set1", 2,
     kAnyFlag | kTextOnly, nullptr},
    {"rev", "", "", "", "", -1, kAnyFlag, nullptr},
    {"nl", "p", "bdfhilnsvw", "",
     "body-numbering: section-delimiter: footer-numbering: header-numbering: line-increment: "
     "join-blank-lines: number-format: no-renumber number-separator: starting-line-number: "
     "number-width:",
     -1, kAnyFlag, nullptr},
    {"tac", "br", "s", "", "before regex separator:", -1, kAnyFlag, nullptr},
    {"basename", "az", "s", "", "multiple suffix: zero", -1, kAnyFlag | kTextOnly, nullptr},
    {"dirname", "z", "", "", "zero", -1, kAnyFlag | kTextOnly, nullptr},
    {"realpath", "eLmPqsz", "", "",
     "canonicalize-existing canonicalize-missing logical physical quiet relative-to: "
     "relative-base: strip no-symlinks zero",
     -1, kAnyFlag, nullptr},
    {"readlink", "femnqsvz", "", "",
     "canonicalize canonicalize-existing canonicalize-missing no-newline quiet silent verbose zero",
     -1, kAnyFlag, nullptr},
    {"stat", "LFlnqrstx", "cf", "",
     "dereference file-system format: printf: terse cached: version help", -1, kAnyFlag, nullptr},
    // Not -C, which writes a file, and not -z, which can start a decompressor.
    {"file", "bhiIkLnNrsv0", "eF", "",
     "brief mime mime-type mime-encoding dereference no-dereference extension keep-going no-pad "
     "print0 raw version exclude: separator:",
     -1, 0, nullptr},
    {"which", "as", "", "", "all", -1, kAnyFlag | kTextOnly, nullptr},
    {"type", "aftpP", "", "", "", -1, kAnyFlag | kTextOnly, nullptr},
    {"uname", "amnrsvpio", "", "",
     "all kernel-name nodename kernel-release kernel-version machine processor hardware-platform "
     "operating-system",
     0, kAnyFlag, nullptr},
    {"whoami", "", "", "", "", -1, kAnyFlag, extra_whoami},
    {"id", "aGgnruZz", "", "", "group groups name real user zero context", 1, kAnyFlag, nullptr},
    // With a name it renames the computer, and -f or -i ask the network.
    {"hostname", "s", "", "", "short", 0, 0, nullptr},
    {"uptime", "ps", "", "", "pretty since", 0, kAnyFlag, nullptr},
    {"df", "ahHiklmPT", "Btx", "",
     "all block-size: human-readable si inodes local portability total type: exclude-type: "
     "print-type output= no-sync",
     -1, kAnyFlag, nullptr},
    {"du", "0abcDHhkLlmPSsx", "BdtI", "",
     "null all apparent-size block-size: bytes total dereference-args max-depth: human-readable "
     "inodes count-links dereference no-dereference separate-dirs si summarize threshold: time= "
     "time-style: exclude: one-file-system",
     -1, kAnyFlag, nullptr},
    {"free", "bkmghltwv", "sc", "",
     "bytes kilo mega giga tera kibi mebi gibi tebi human lohi total wide si seconds: count:", 0,
     kAnyFlag, nullptr},
    {"true false", "", "", "", "", -1, kAnyFlag | kTextOnly, nullptr},
    {"echo", "neE", "", "", "", -1, kAnyFlag | kTextOnly, nullptr},
    {"pwd", "LP", "", "", "logical physical", 0, kAnyFlag, nullptr},
    {"sleep", "", "", "", "", -1, kAnyFlag | kTextOnly, nullptr},
    {"seq", "w", "fs", "", "equal-width format: separator:", 3, kAnyFlag | kTextOnly, nullptr},
    // Not -l, which starts pr.
    {"diff", "abBcdeEinNpqrsTtuwyZ", "CUIFxXSLW", "",
     "normal brief report-identical-files context= unified= ed rcs side-by-side width: "
     "left-column suppress-common-lines show-c-function show-function-line: label: expand-tabs "
     "initial-tab tabsize: suppress-blank-empty recursive no-dereference new-file "
     "unidirectional-new-file ignore-file-name-case exclude: exclude-from: starting-file: "
     "from-file: to-file: ignore-case ignore-tab-expansion ignore-trailing-space "
     "ignore-space-change ignore-all-space ignore-blank-lines ignore-matching-lines: text "
     "strip-trailing-cr minimal horizon-lines: speed-large-files color=",
     -1, kNumber, nullptr},
    {"cmp", "bls", "in", "", "print-bytes ignore-initial: verbose bytes: quiet silent", 4, kAnyFlag,
     nullptr},
    {"comm", "123z", "", "", "check-order nocheck-order output-delimiter: total zero-terminated", 2,
     kAnyFlag, nullptr},
    {"join", "iz", "aejotv12", "", "ignore-case check-order nocheck-order header zero-terminated", 2,
     kAnyFlag, nullptr},
    {"paste", "sz", "d", "", "delimiters: serial zero-terminated", -1, kAnyFlag, nullptr},
    {"fold", "bs", "w", "", "bytes spaces width:", -1, kNumber | kAnyFlag, nullptr},
    {"fmt", "cstu", "gpw", "",
     "crown-margin prefix: split-only tagged-paragraph uniform-spacing width: goal:", -1,
     kNumber | kAnyFlag, nullptr},
    {"column", "txneJLm", "csoNRHTEW", "",
     "table fillrows separator: output-separator: output-width: table-columns: json", -1, kAnyFlag,
     nullptr},
    {"hexdump hd", "bcCdovx", "efns", "",
     "canonical one-byte-octal one-byte-char two-bytes-decimal two-bytes-octal two-bytes-hex "
     "format: format-file: length: skip: no-squeezing",
     -1, kAnyFlag, nullptr},
    {"od", "abcdfhilosxv", "AjNtwS", "",
     "address-radix: skip-bytes: read-bytes: format: output-duplicates strings= width= "
     "traditional endian:",
     -1, kAnyFlag, nullptr},
    {"strings", "afow", "nte", "",
     "all print-file-name bytes: radix: encoding: include-all-whitespace", -1, kNumber | kAnyFlag,
     nullptr},
    {"shasum md5sum sha1sum sha224sum sha256sum sha384sum sha512sum b2sum cksum", "bctzwqsU0", "al",
     "",
     "binary check tag text zero ignore-missing quiet status strict warn length: algorithm: "
     "untagged raw debug base64",
     -1, kAnyFlag, nullptr},
    {"md5", "npqrtx", "s", "", "", -1, kAnyFlag, nullptr},
    {"bat batcat", "nAPpuf", "lrHmS", "",
     "plain= number show-all language: line-range: highlight-line: style: theme: color: paging: "
     "wrap: tabs: tab-width: decorations: file-name: list-languages list-themes unbuffered "
     "force-colorization terminal-width: squeeze-blank version help",
     -1, 0, extra_bat},
    {"ag", "acfFHilLnoQrsSuUvw", "ABCGgm", "",
     "ignore-case smart-case case-sensitive literal fixed-strings files-with-matches "
     "files-without-matches count nocolor color nogroup group noheading heading numbers nonumbers "
     "column hidden word-regexp invert-match only-matching all-text all-types unrestricted "
     "after: before: context: depth: file-search-regex: filename nofilename follow max-count: "
     "ignore: ignore-dir: silent stats vimgrep version",
     -1, kPattern, nullptr},
    {"grep egrep fgrep", "EFGPivwxycLloqsbHhnTUZaIRrz", "efmABCdD", "",
     "extended-regexp fixed-strings basic-regexp perl-regexp regexp: file: ignore-case "
     "no-ignore-case invert-match word-regexp line-regexp count color= colour= "
     "files-without-match files-with-matches max-count: only-matching quiet silent no-messages "
     "byte-offset with-filename no-filename label: line-number initial-tab null after-context: "
     "before-context: context: text binary-files: devices: directories: exclude: exclude-from: "
     "exclude-dir: include: recursive dereference-recursive line-buffered null-data version help",
     -1, kNumber | kPattern | kAnyFlag, nullptr},
    {"nproc", "", "", "", "all ignore:", 0, kAnyFlag, nullptr},
    // Not -x, -X and -l, which start programs.
    {"fd fdfind", "HIusigFaLp01q", "dtEecjSoC", "",
     "hidden no-ignore no-ignore-vcs no-ignore-parent unrestricted case-sensitive ignore-case glob "
     "regex fixed-strings absolute-path relative-path follow full-path print0 max-depth: "
     "min-depth: exact-depth: exclude: prune type: extension: size: changed-within: "
     "changed-before: newer: older: owner: color: threads: max-results: quiet show-errors "
     "base-directory: path-separator: search-path: strip-cwd-prefix= one-file-system and: version "
     "help",
     -1, kPattern, nullptr},
    // Not -o and -R, which write files.
    {"tree", "adfilxqNQpusghDFvtcUrnACSJX", "LPI", "",
     "noreport gitignore matchdirs metafirst ignore-case prune filelimit: timefmt: du si inodes "
     "device dirsfirst filesfirst sort: charset: version help",
     -1, 0, nullptr},
    // A second file name is the output.
    {"uniq", "cdDiuz", "fsw", "",
     "count repeated all-repeated= skip-fields: group= ignore-case skip-chars: unique "
     "zero-terminated check-chars:",
     1, 0, extra_uniq},
    // Not --pre, --hostname-bin and -z, which start programs.
    {"rg", "isSnNlcovwxFUPaHI0puL.q", "efgtTABCmMjdErf", "",
     "ignore-case smart-case case-sensitive line-number no-line-number files-with-matches "
     "files-without-match count count-matches only-matching invert-match word-regexp line-regexp "
     "fixed-strings no-fixed-strings regexp: file: glob: iglob: type: type-not: type-list "
     "after-context: before-context: context: max-count: max-columns: max-columns-preview "
     "max-depth: max-filesize: threads: multiline multiline-dotall pcre2 engine: hidden no-hidden "
     "no-ignore no-ignore-vcs no-ignore-parent no-ignore-global no-ignore-dot no-ignore-exclude "
     "no-ignore-files no-ignore-messages ignore-file: unrestricted follow files json color: "
     "colors: heading no-heading column no-column vimgrep stats sort: sortr: trim passthru "
     "replace: null null-data no-messages no-filename with-filename text binary crlf encoding: "
     "one-file-system pretty quiet glob-case-insensitive no-config no-require-git "
     "context-separator: field-context-separator: field-match-separator: path-separator: "
     "include-zero byte-offset no-unicode version help",
     -1, kPattern, nullptr},
    // Not -o, which writes, and --compress-program, which starts a program.
    {"sort", "bdfgiMhnRrVcCmsuz", "kSt", "",
     "ignore-leading-blanks dictionary-order ignore-case general-numeric-sort ignore-nonprinting "
     "month-sort human-numeric-sort numeric-sort random-sort reverse version-sort sort: check= "
     "key: merge stable buffer-size: field-separator: unique zero-terminated parallel: debug",
     -1, 0, extra_sort},
};

// --- Programs whose arguments don't follow the usual pattern ---

using Words = std::vector<ShellWord>;

static bool glob_can_be(std::string_view pattern, const char* const* names) {
    if (pattern.find('[') != kNpos) return true;
    for (; *names != nullptr; ++names) {
        if (glob_match(pattern, *names)) return true;
    }
    return false;
}

static bool ro_find(const Words& w, Check& c) {
    static const char* kNoValue =
        "-L -H -P -print -print0 -ls -prune -quit -o -or -a -and -not ! ( ) , -empty -depth -d "
        "-xdev -mount -follow -noleaf -true -false -readable -writable -executable -nouser "
        "-nogroup -daystart -warn -nowarn -ignore_readdir_race -noignore_readdir_race";
    static const char* kNames =
        "-name -iname -path -ipath -wholename -iwholename -lname -ilname -regex -iregex";
    static const char* kOneValue =
        "-regextype -type -xtype -maxdepth -mindepth -size -mtime -mmin -atime -amin -ctime -cmin "
        "-newer -anewer -cnewer -newermt -newerat -newerct -perm -user -group -uid -gid -links "
        "-inum -samefile -fstype -printf -used";
    static const char* const kActions[] = {
        "-delete", "-exec", "-execdir", "-ok", "-okdir", "-fls", "-fprint", "-fprint0", "-fprintf",
        "-files0-from", nullptr,
    };
    for (size_t i = 1; i < w.size(); ++i) {
        if (w[i].glob && glob_can_be(w[i].text, kActions)) return false;
        if (listed(kNoValue, w[i].text)) continue;
        const bool name = listed(kNames, w[i].text);
        if (name || listed(kOneValue, w[i].text)) {
            if (++i >= w.size()) return true;
            if (w[i].glob && glob_can_be(w[i].text, kActions)) return false;
            if (!name && !path_ok(w[i], c)) return false;
            continue;
        }
        if (w[i].text.starts_with('-') || !path_ok(w[i], c)) return false;
    }
    return true;
}

// Accepts the sed commands that only choose, print or change text on its way to the output.
static bool sed_script_ok(std::string_view s) {
    size_t i = 0;
    auto blanks = [&] { while (i < s.size() && is_blank(s[i])) ++i; };
    auto digits = [&] { while (i < s.size() && is_digit(s[i])) ++i; };
    // Reads up to the next delimiter. A delimiter inside [ ] is read differently by different seds.
    auto section = [&](char delim) -> bool {
        bool bracket = false;
        for (; i < s.size(); ++i) {
            if (s[i] == '\n') return false;
            if (s[i] == '\\') {
                if (++i >= s.size()) return false;
                continue;
            }
            if (s[i] == delim) {
                if (bracket) return false;
                ++i;
                return true;
            }
            if (s[i] == '[') bracket = true;
            else if (s[i] == ']') bracket = false;
        }
        return false;
    };
    auto address = [&]() -> bool {
        if (i >= s.size()) return true;
        if (is_digit(s[i])) {
            digits();
            if (i < s.size() && s[i] == '~') {
                ++i;
                digits();
            }
        } else if (s[i] == '$') {
            ++i;
        } else if (s[i] == '/') {
            ++i;
            if (!section('/')) return false;
            if (i < s.size() && s[i] == 'I') ++i;
        }
        return true;
    };
    bool any = false;
    while (true) {
        while (i < s.size() && (is_blank(s[i]) || s[i] == ';')) ++i;
        if (i >= s.size()) return any;
        if (!address()) return false;
        blanks();
        if (i < s.size() && s[i] == ',') {
            ++i;
            blanks();
            if (i < s.size() && (s[i] == '+' || s[i] == '~')) ++i;
            if (!address()) return false;
            blanks();
        }
        while (i < s.size() && (s[i] == '!' || is_blank(s[i]))) ++i;
        if (i >= s.size()) return false;
        char cmd = s[i++];
        if (cmd == 's') {
            if (i >= s.size()) return false;
            char delim = s[i++];
            if (is_alnum(delim) || is_blank(delim) || delim == '\\' || delim == '\n' ||
                delim == ';' || delim == '[' || delim == ']') {
                return false;
            }
            if (!section(delim)) return false;
            // Brackets mean nothing in the replacement.
            for (;; ++i) {
                if (i >= s.size() || s[i] == '\n') return false;
                if (s[i] == delim) break;
                if (s[i] == '\\' && ++i >= s.size()) return false;
            }
            ++i;
            while (i < s.size() && (in("gpiI", s[i]) || is_digit(s[i]))) ++i;
        } else if (cmd == 'q' || cmd == 'Q' || cmd == 'l') {
            blanks();
            digits();
        } else if (!in("pPdD=nNgGhHxz", cmd)) {
            return false;
        }
        blanks();
        if (i < s.size() && s[i] != ';') return false;
        any = true;
    }
}

static bool ro_sed(const Words& w, Check& c) {
    static constexpr Program kSed = {
        "sed", "nErsuz", "e", "",
        "quiet silent expression: regexp-extended separate unbuffered null-data posix debug", -1,
        kTextOnly, nullptr};
    Args args{c, {}, {}};
    if (!parse_args(kSed, w, 1, args)) return false;
    bool have_script = false;
    for (const auto& [name, value] : args.flags) {
        if (name != "-e" && name != "--expression") continue;
        if (!sed_script_ok(value)) return false;
        have_script = true;
    }
    for (size_t k = 0; k < args.plain.size(); ++k) {
        if (k == 0 && !have_script) {
            if (args.plain[0]->glob || !sed_script_ok(args.plain[0]->text)) return false;
            have_script = true;
        } else if (!path_ok(*args.plain[k], c)) {
            return false;
        }
    }
    return have_script;
}

static bool ro_test(const Words& w, Check& c) {
    size_t end = w.size();
    if (w[0].text == "[") {
        if (end < 2 || w[end - 1].text != "]") return false;
        --end;
    }
    // Not -v and -R: Bash evaluates what is between the brackets of the name.
    static const char* kTests =
        "-e -f -d -r -w -x -s -L -h -z -n -b -c -p -S -g -k -u -O -G -N -t -nt -ot -ef -eq -ne -lt "
        "-le -gt -ge -a -o";
    for (size_t i = 1; i < end; ++i) {
        std::string_view t = w[i].text;
        if (w[i].leading_glob || names_network_path(t, c)) return false;
        if (t.size() > 1 && t[0] == '-' && !all_digits(t.substr(1)) && !listed(kTests, t)) return false;
        // Some shells calculate with what stands next to -eq, and run what they find in there.
        if (t.find_first_of("$`[") != kNpos) return false;
    }
    return true;
}

static bool ro_printf(const Words& w, Check& c) {
    for (size_t i = 1; i < w.size(); ++i) {
        std::string_view t = w[i].text;
        if (w[i].glob && (w[i].leading_glob || names_network_path(t, c))) return false;
        if (i == 1 && t.size() > 1 && t[0] == '-' && t != "--") return false;  // -v sets a variable
        if (i > 1 && t.find_first_of("$`[") != kNpos) return false;  // zsh calculates with %d
        // So does %n.
        for (size_t p = 0; i <= 2 && p < t.size(); ++p) {
            if (t[p] != '%') continue;
            ++p;
            while (p < t.size() && (is_digit(t[p]) || in("-+ #.*'hlLjztq", t[p]))) ++p;
            if (p < t.size() && t[p] == 'n') return false;
        }
    }
    return true;
}

static bool ro_date(const Words& w, Check& c) {
    for (size_t i = 1; i < w.size(); ++i) {
        std::string_view t = w[i].text;
        if (w[i].leading_glob) return false;
        if (t.starts_with('+') || t == "-u" || t == "-R" || t == "--utc" || t == "--universal" ||
            t == "--rfc-email" || t == "--iso-8601" || t.starts_with("--iso-8601=") ||
            t.starts_with("--rfc-3339=") || t.starts_with("--date=")) {
            continue;
        }
        if (t.starts_with("-I")) {
            for (char ch : t.substr(2)) {
                if (!is_alpha(ch)) return false;
            }
            continue;
        }
        if (t == "-d" || t == "--date" || t == "-r") {
            if (++i < w.size() && (w[i].text.starts_with('-') || !path_ok(w[i], c))) return false;
            continue;
        }
        return false;  // a bare number sets the clock
    }
    return true;
}

static bool ro_xxd(const Words& w, Check& c) {
    int files = 0;
    for (size_t i = 1; i < w.size(); ++i) {
        std::string_view t = w[i].text;
        if (w[i].leading_glob) return false;
        if (listed("-a -b -e -i -u -p -ps -plain", t)) continue;
        if (listed("-c -g -l -s", t)) {
            if (++i >= w.size()) return true;
            for (char ch : w[i].text) {
                if (!is_alnum(ch)) return false;
            }
            continue;
        }
        // A second file name is the output.
        if (t.starts_with('-') || may_expand(w[i], c) || ++files > 1 || !path_ok(w[i], c)) return false;
    }
    return true;
}

static bool jq_filter_ok(std::string_view f) {
    for (std::string_view word : {std::string_view("env"), std::string_view("ENV"),
                                  std::string_view("import"), std::string_view("include")}) {
        for (size_t p = f.find(word); p != kNpos; p = f.find(word, p + 1)) {
            char before = p == 0 ? ' ' : f[p - 1];
            char after = p + word.size() < f.size() ? f[p + word.size()] : ' ';
            if (is_alnum(before) || before == '_' || is_alnum(after) || after == '_') continue;
            if (before != '.' && before != '"') return false;  // .env and "env" are plain keys
        }
    }
    return true;
}

static bool ro_jq(const Words& w, Check& c) {
    static const char* kLongs =
        "--null-input --raw-output --raw-output0 --join-output --ascii-output --color-output "
        "--monochrome-output --sort-keys --slurp --exit-status --compact-output --raw-input --tab "
        "--stream --stream-errors --seq --unbuffered --args --jsonargs";
    bool have_filter = false;
    for (size_t i = 1; i < w.size(); ++i) {
        std::string_view t = w[i].text;
        if (t == "--arg" || t == "--argjson" || t == "--slurpfile" || t == "--rawfile") {
            for (int k = 0; k < 2; ++k) {
                if (++i >= w.size()) return true;
                if (w[i].glob || !path_ok(w[i], c)) return false;
            }
            continue;
        }
        if (t == "--indent") {
            ++i;
            continue;
        }
        if (listed(kLongs, t)) continue;
        if (t.size() > 1 && t[0] == '-') {
            for (char ch : t.substr(1)) {
                if (!in("nrjaCMSsecR", ch)) return false;
            }
            continue;
        }
        if (!have_filter) {
            if (w[i].glob || !jq_filter_ok(t)) return false;
            have_filter = true;
        } else if (!path_ok(w[i], c)) {
            return false;
        }
    }
    return true;
}

// On these systems `ps -e` prints each process's environment. Everywhere else it means all processes.
static bool ps_e_shows_variables() {
#ifdef __COSMOPOLITAN__
    return IsFreebsd() || IsNetbsd() || IsOpenbsd();
#else
    return false;
#endif
}

// Lists processes. The forms that also print each process's environment are left out.
static bool ro_ps(const Words& w, Check&) {
    static const char* kColumns =
        "pid ppid pgid sid user uid ruser euser group gid comm cmd args command ucmd pcpu %cpu cpu "
        "pmem %mem mem vsz rss sz tty tt stat state s start stime lstart etime etimes time cputime "
        "nice ni pri psr nlwp wchan lwp tid class";
    auto columns_ok = [&](std::string_view v) {
        while (!v.empty()) {
            size_t e = v.find_first_of(", ");
            std::string_view col = v.substr(0, e);
            col = col.substr(0, col.find_first_of("=:"));
            if (!col.empty() && !listed(kColumns, col)) return false;
            if (e == kNpos) break;
            v.remove_prefix(e + 1);
        }
        return true;
    };
    for (size_t i = 1; i < w.size(); ++i) {
        std::string_view t = w[i].text;
        if (w[i].glob || t.empty()) return false;
        if (all_digits(t)) continue;
        if (t == "--sort" || t == "--pid" || t == "--ppid" || t == "--user") {
            ++i;
            continue;
        }
        if (t.starts_with("--sort=") || t.starts_with("--pid=") || t.starts_with("--ppid=") ||
            t.starts_with("--user=") || t == "--no-headers" || t == "--forest" || t == "--headers") {
            continue;
        }
        const bool dash = t[0] == '-';
        if (dash) t.remove_prefix(1);
        for (size_t k = 0; k < t.size(); ++k) {
            if (t[k] == 'o' || (dash && t[k] == 'O')) {
                std::string_view v = t.substr(k + 1);
                if (v.empty()) {
                    if (++i >= w.size()) return true;
                    v = w[i].text;
                }
                if (!columns_ok(v)) return false;
                break;
            }
            if (dash && in("pguUGtCqs", t[k])) {
                if (k + 1 == t.size()) ++i;
                break;
            }
            if (!in(dash ? "AadefFjlLMTwHmcxyrvSN" : "axuwfjlmrSvXhHTL", t[k])) return false;
            if (dash && t[k] == 'e' && ps_e_shows_variables()) return false;
        }
    }
    return true;
}

static bool ro_command(const Words& w, Check&) {
    if (w.size() < 3 || (w[1].text != "-v" && w[1].text != "-V")) return false;
    for (size_t i = 2; i < w.size(); ++i) {
        if (w[i].glob || w[i].text.starts_with('-')) return false;
    }
    return true;
}

// findstr and where, which take their flags with a slash.
static bool ro_findstr(const Words& w, Check& c) {
    if (!c.ctx.windows) return false;
    bool pattern = false;
    for (size_t i = 1; i < w.size(); ++i) {
        std::string t = to_lower(w[i].text);
        if (t.starts_with("/c:")) {
            pattern = true;
            continue;
        }
        if (t.starts_with('/')) {
            for (char ch : t) {
                if (!in("/sinrmbelvxp", ch)) return false;
            }
            continue;
        }
        if (!pattern) pattern = true;
        else if (!path_ok(w[i], c)) return false;
    }
    return true;
}

static bool ro_where(const Words& w, Check& c) {
    if (!c.ctx.windows) return false;
    for (size_t i = 1; i < w.size(); ++i) {
        if (w[i].text.starts_with('/') || !path_ok(w[i], c)) return false;
    }
    return true;
}

static std::string folder_after(const ShellWord& dir, const Check& c) {
    if (dir.tilde && (dir.text.size() == 1 || is_slash(dir.text[1]))) {
        std::string home = home_dir(c.ctx.windows);
        return home.empty() ? "" : join_path(home, dir.text.substr(1));
    }
    if (dir.tilde) return "";
    if (is_absolute(dir.text)) return dir.text;
    std::string base = c.cwd.empty() ? c.ctx.workspace_dir : c.cwd;
    return base.empty() || !c.cwd_known ? "" : join_path(base, dir.text);
}

static std::string real_path_or(const std::string& p) {
    char buf[4096]{};
    return real_path(realpath(p.c_str(), buf) ? buf : p).path;
}

// Shells and Windows drop ".." from a path as it is written. Everything else follows links first.
// False if that makes a difference for this path.
static bool leads_one_way(const std::string& path) {
    for (size_t at = path.find(".."); at != kNpos; at = path.find("..", at + 2)) {
        if (is_junction(plain_path(path.substr(0, at)))) return false;  // Git Bash follows these, too
    }
    return path.find("..") == std::string::npos ||
           same_path(real_path_or(path), real_path_or(plain_path(path)));
}

static bool ro_cd(const Words& w, Check& c) {
    const ShellWord* dir = nullptr;
    for (size_t i = 1; i < w.size(); ++i) {
        std::string_view t = w[i].text;
        if (t == "-L" || t == "-P" || t == "--") continue;
        if (dir != nullptr || (t.size() > 1 && t[0] == '-')) return false;
        dir = &w[i];
    }
    std::string next;  // stays empty when we can't tell where it leads
    if (dir != nullptr && dir->text != "-") {
        if (dir->glob || !path_ok(*dir, c)) return false;
        next = folder_after(*dir, c);
        if (!leads_one_way(next)) next.clear();
    }
    c.moved = true;
    c.cwd_known = !next.empty();
    c.cwd = std::move(next);
    return !names_secret(below_workspace(c.cwd, c), c.ctx.windows);
}

// --- git ---

#define SHCMD_DIFF_LONGS                                                                           \
    "patch no-patch unified: raw patch-with-raw indent-heuristic no-indent-heuristic minimal "     \
    "patience histogram anchored: diff-algorithm: stat= numstat shortstat dirstat= cumulative "    \
    "summary patch-with-stat name-only name-status submodule= color= no-color color-moved= "       \
    "no-color-moved word-diff= word-diff-regex: color-words= no-renames check full-index binary "  \
    "abbrev= break-rewrites= find-renames= find-copies= find-copies-harder irreversible-delete "   \
    "diff-filter: pickaxe-all pickaxe-regex relative= no-relative text ignore-cr-at-eol "          \
    "ignore-space-at-eol ignore-space-change ignore-all-space ignore-blank-lines "                 \
    "ignore-matching-lines: inter-hunk-context: function-context exit-code quiet no-ext-diff "     \
    "no-textconv ignore-submodules= src-prefix: dst-prefix: no-prefix line-prefix: cached staged " \
    "merge-base base ours theirs compact-summary stat-width: stat-name-width: stat-count: cc "     \
    "combined-all-paths no-index "

#define SHCMD_LOG_LONGS                                                                          \
    "max-count: skip: since: after: until: before: author: committer: grep: all-match "          \
    "invert-grep regexp-ignore-case basic-regexp extended-regexp fixed-strings perl-regexp "     \
    "merges no-merges min-parents: max-parents: first-parent not all branches= tags= remotes= "  \
    "glob: exclude: reflog ignore-missing cherry-mark cherry-pick left-only right-only cherry "  \
    "walk-reflogs merge boundary simplify-by-decoration show-pulls full-history dense sparse "   \
    "simplify-merges ancestry-path= date-order author-date-order topo-order reverse no-walk= "   \
    "do-walk pretty= format: abbrev-commit no-abbrev-commit oneline encoding: expand-tabs= "     \
    "no-expand-tabs notes= no-notes date: relative-date parents children left-right graph "      \
    "decorate= no-decorate decorate-refs: decorate-refs-exclude: source mailmap no-mailmap "     \
    "follow no-follow diff-merges: no-diff-merges remerge-diff count objects quiet timestamp "

static bool extra_git_branch(const Args& a) { return a.plain.empty() || a.has("--list"); }
static bool extra_git_tag(const Args& a) {
    return a.plain.empty() || a.has("--list") || a.has("-l");
}

static constexpr Program kGitDiff = {
    "diff diff-index diff-files diff-tree", "puszwbaWRDrtmc", "USGlO", "MCBX", SHCMD_DIFF_LONGS, -1, 0,
    nullptr};
static constexpr Program kGitLog = {
    "log show whatchanged rev-list", "puszwbaWRDrtmciEFPgvq", "UnLSGlO", "MCBX",
    SHCMD_LOG_LONGS SHCMD_DIFF_LONGS, -1, kNumber, nullptr};

static constexpr Program kGitCommands[] = {
    kGitDiff,
    kGitLog,
    {"status", "sbvz", "", "u",
     "short branch show-stash porcelain= long verbose untracked-files= ignore-submodules= ignored= "
     "column= no-column ahead-behind no-ahead-behind renames no-renames find-renames= null",
     -1, 0, nullptr},
    {"blame annotate", "bltspfnewkc", "LS", "MC",
     "root show-stats date: porcelain line-porcelain incremental encoding: show-name show-number "
     "show-email ignore-rev: ignore-revs-file: color-lines color-by-age minimal abbrev= "
     "first-parent since:",
     -1, 0, nullptr},
    {"shortlog", "nsec", "w", "", "numbered summary email committer group: " SHCMD_LOG_LONGS, -1, 0,
     nullptr},
    // Not -O, which opens the matches in a program.
    {"grep", "aIiwvhHEGPFnlLzocpWqr", "efABCm", "",
     "cached untracked no-index exclude-standard no-exclude-standard recurse-submodules text "
     "ignore-case word-regexp invert-match full-name extended-regexp basic-regexp perl-regexp "
     "fixed-strings line-number column files-with-matches name-only files-without-match null "
     "only-matching count color= no-color break heading show-function function-context context: "
     "after-context: before-context: threads: all-match and or not quiet max-depth: max-count: "
     "recursive no-recursive",
     -1, kNumber | kPattern, nullptr},
    {"ls-files", "cdmosiktuvfz", "xX", "",
     "cached deleted others modified ignored stage directory no-empty-directory unmerged killed "
     "exclude: exclude-from: exclude-per-directory: exclude-standard error-unmatch with-tree: "
     "full-name recurse-submodules abbrev= eol sparse deduplicate format:",
     -1, 0, nullptr},
    {"ls-tree", "drtlz", "", "",
     "long name-only name-status object-only abbrev= full-name full-tree format:", -1, 0, nullptr},
    {"rev-parse", "q", "", "",
     "verify quiet sq not symbolic symbolic-full-name abbrev-ref= short= all branches= tags= "
     "remotes= glob: exclude: disambiguate: absolute-git-dir git-dir git-common-dir "
     "is-inside-git-dir is-inside-work-tree is-bare-repository is-shallow-repository show-cdup "
     "show-prefix show-toplevel show-superproject-working-tree git-path: since: until: after: "
     "before: path-format: revs-only no-revs flags no-flags",
     -1, 0, nullptr},
    {"describe", "", "", "",
     "all tags contains abbrev= candidates: exact-match debug long match: exclude: always "
     "first-parent dirty= broken=",
     -1, 0, nullptr},
    // Not --textconv and --filters, which start programs.
    {"cat-file", "etps", "", "",
     "batch= batch-check= batch-all-objects unordered buffer follow-symlinks", -1, 0, nullptr},
    {"merge-base", "a", "", "", "all octopus is-ancestor independent fork-point", -1, 0, nullptr},
    {"name-rev", "", "", "", "tags refs: exclude: all name-only no-undefined always", -1, 0, nullptr},
    {"check-ignore", "vnqz", "", "", "verbose non-matching quiet no-index stdin", -1, 0, nullptr},
    {"count-objects", "vH", "", "", "verbose human-readable", 0, 0, nullptr},
    // Not --lost-found, which writes.
    {"fsck", "v", "", "",
     "full strict unreachable dangling no-dangling root tags cache connectivity-only verbose "
     "no-progress progress name-objects no-reflogs",
     -1, 0, nullptr},
    {"version", "", "", "", "build-options", 0, 0, nullptr},
    {"for-each-ref", "", "", "",
     "count: sort: format: merged: no-merged: contains: no-contains: points-at: ignore-case "
     "exclude: omit-empty",
     -1, 0, nullptr},
    {"branch", "arvqil", "", "",
     "all remotes verbose list show-current sort: merged: no-merged: contains: no-contains: "
     "points-at: format: color= no-color column= no-column abbrev= no-abbrev ignore-case omit-empty",
     -1, 0, extra_git_branch},
    {"tag", "li", "", "n",
     "list sort: merged: no-merged: contains: no-contains: points-at: format: color= column= "
     "no-column ignore-case omit-empty",
     -1, 0, extra_git_tag},
};

static bool ro_git(const Words& w, Check& c) {
    // Folders inside the project can hold a repository of their own, and git obeys its settings.
    auto repo_ok = [&](const std::string& dir) {
        return !c.ctx.workspace_dir.empty() && !dir.empty() && leads_one_way(dir) &&
               same_git_repository(c.ctx.workspace_dir, dir);
    };
    if (c.moved && (!c.cwd_known || !repo_ok(c.cwd))) return false;

    Check at = c;  // where git itself goes: each -C starts from the one before
    size_t i = 1;
    for (; i < w.size() && w[i].text.starts_with('-'); ++i) {
        std::string_view t = w[i].text;
        if (t == "-C") {
            if (++i >= w.size() || w[i].glob || w[i].text.empty() || !path_ok(w[i], at)) return false;
            at.cwd = folder_after(w[i], at);
            at.moved = true;
            if (!repo_ok(at.cwd)) return false;
            continue;
        }
        if (t == "--version" || t == "-v") return i + 1 == w.size();
        if (!listed("--no-pager -P --no-optional-locks --literal-pathspecs --glob-pathspecs "
                    "--noglob-pathspecs --icase-pathspecs --no-advice",
                    t)) {
            return false;
        }
    }
    if (i >= w.size() || w[i].glob) return false;
    // Signature placeholders start the signing program.
    for (size_t k = i + 1; k < w.size(); ++k) {
        if (w[k].text.find("%G") != std::string::npos ||
            w[k].text.find("%(signature") != std::string::npos) {
            return false;
        }
    }

    // git has more ways to name a file, such as HEAD:src/a.txt, and that one starts at the top of the repository.
    if (c.ctx.closed) {
        std::vector<std::string> folders{at.moved ? at.cwd : c.ctx.workspace_dir};
        if (std::string top = find_git(folders[0]).top; !top.empty()) folders.push_back(std::move(top));
        for (size_t k = i + 1; k < w.size(); ++k) {
            if (word_is_closed(w[k].text, folders, at)) return false;
        }
    }

    const std::string& sub = w[i].text;
    auto next = [&](size_t k) -> std::string_view {
        return i + k < w.size() ? std::string_view(w[i + k].text) : std::string_view();
    };
    const size_t rest = w.size() - i - 1;
    if (sub == "remote") {
        if (rest == 0) return true;
        if (next(1) == "-v" || next(1) == "--verbose") return rest == 1;
        // `show <name>` asks the server unless -n is given.
        if (next(1) == "show") return rest == 1 || (rest == 3 && next(2) == "-n" && !next(3).starts_with('-'));
        if (next(1) != "get-url") return false;
        size_t k = (next(2) == "--push" || next(2) == "--all") ? 3 : 2;
        return rest == k && !next(k).starts_with('-');
    }
    if (sub == "stash") {
        if (next(1) == "list") return run_program(kGitLog, w, i + 2, at);
        if (next(1) == "show") return run_program(kGitDiff, w, i + 2, at);
        return false;
    }
    if (sub == "reflog") {
        if (rest == 0) return true;
        return next(1) == "show" && run_program(kGitLog, w, i + 2, at);
    }
    if (sub == "worktree") {
        if (next(1) != "list") return false;
        for (size_t k = 2; k <= rest; ++k) {
            if (!listed("--porcelain -v --verbose -z", next(k))) return false;
        }
        return true;
    }
    for (const Program& p : kGitCommands) {
        if (listed(p.names, sub)) return run_program(p, w, i + 1, at);
    }
    return false;
}

#undef SHCMD_DIFF_LONGS
#undef SHCMD_LOG_LONGS

// --- PowerShell ---

struct Cmdlet {
    const char* names;          // cmdlet and the aliases PowerShell has on every system
    const char* windows_names;  // aliases it leaves to the real programs elsewhere
    const char* params;         // "name" is a switch, "name:" takes a value
    uint8_t traits;
};

// The last few of `ls` and `cat` are Unix flags that these cmdlets don't have: PowerShell reports
// an error and does nothing.
static constexpr Cmdlet kCmdlets[] = {
    {"get-childitem gci dir", "ls",
     "path: literalpath: lp: filter: include: exclude: recurse r s depth: force name attributes: "
     "directory ad d file af hidden ah h readonly ar system followsymlink la al l a lah lh al alh",
     0},
    {"get-content gc type", "cat",
     "path: literalpath: lp: totalcount: first: head: tail: last: raw encoding: readcount: "
     "delimiter: force filter: include: exclude: asbytestream n",
     0},
    {"select-string sls", "",
     "pattern: path: literalpath: lp: simplematch casesensitive context: allmatches list quiet "
     "notmatch include: exclude: encoding: raw noemphasis culture:",
     kPattern},
    {"get-item gi", "", "path: literalpath: lp: force filter: include: exclude:", 0},
    {"get-itemproperty gp", "", "path: literalpath: lp: name: filter: include: exclude:", 0},
    {"test-path", "", "path: literalpath: lp: pathtype: filter: include: exclude: isvalid", 0},
    {"resolve-path rvpa", "", "path: literalpath: lp: relative relativebasepath:", 0},
    {"split-path", "",
     "path: literalpath: lp: parent leaf leafbase extension qualifier noqualifier isabsolute", 0},
    {"join-path", "", "path: childpath: additionalchildpath:", 0},
    {"get-filehash", "", "path: literalpath: lp: algorithm:", 0},
    {"get-location gl pwd", "", "", 0},
    {"where-object where", "",
     "property: value: eq: ne: gt: ge: lt: le: like: notlike: match: notmatch: contains: "
     "notcontains: in: notin: not ceq: cne: clike: cmatch: ieq: ine: ilike: imatch:",
     kTextOnly},
    {"select-object select", "",
     "property: excludeproperty: expandproperty: unique first: last: skip: skiplast: index: wait",
     kTextOnly},
    {"", "sort", "property: descending unique casesensitive top: bottom: stable", kTextOnly},
    {"sort-object", "", "property: descending unique casesensitive top: bottom: stable", kTextOnly},
    {"group-object group", "", "property: noelement casesensitive", kTextOnly},
    {"measure-object measure", "",
     "property: line word character sum average minimum maximum standarddeviation allstats "
     "ignorewhitespace",
     kTextOnly},
    {"compare-object", "compare diff",
     "referenceobject: differenceobject: includeequal excludedifferent passthru property: "
     "syncwindow: casesensitive",
     kTextOnly},
    {"format-table ft", "", "property: autosize wrap hidetableheaders groupby: force", kTextOnly},
    {"format-list fl", "", "property: groupby: force", kTextOnly},
    {"format-wide fw", "", "property: autosize column: force", kTextOnly},
    {"get-member gm", "", "name: membertype: static force", kTextOnly},
    {"get-unique gu", "", "asstring ontype", kTextOnly},
    {"out-string", "", "width: stream nonewline", kTextOnly},
    {"out-null", "", "", kTextOnly},
    {"out-host oh", "", "", kTextOnly},
    {"write-output echo write", "", "inputobject: noenumerate", kTextOnly},
    {"write-host", "",
     "object: nonewline separator: foregroundcolor: backgroundcolor:", kTextOnly},
    {"convertfrom-json", "", "ashashtable depth: noenumerate", kTextOnly},
    {"convertto-json", "", "depth: compress enumsasstrings asarray", kTextOnly},
    {"get-date", "",
     "format: uformat: date: year: month: day: hour: minute: second: displayhint: asutc", kTextOnly},
    {"get-command gcm", "", "name: commandtype: all syntax totalcount:", kTextOnly},
    // Not -ComputerName, which connects to another computer.
    {"get-process gps", "ps", "name: id:", kTextOnly},
    {"start-sleep", "sleep", "seconds: milliseconds: s: m:", kTextOnly},
};

// Besides disks, PowerShell mounts the environment, the registry and certificates as drives.
static bool ps_path_ok(std::string_view t, const Check& c) {
    size_t colon = t.find(':');
    if (colon == kNpos) return true;
    if (t.find("::") != kNpos) return false;
    for (char ch : t.substr(0, colon)) {
        if (!is_alnum(ch) && ch != '_') return true;
    }
    return c.ctx.windows && colon == 1 && is_alpha(t[0]);
}

static bool cmdlet_word_ok(const ShellWord& w, const Check& c) {
    if (w.list.empty()) return ps_path_ok(w.text, c) && path_ok(w, c);
    for (const auto& e : w.list) {
        if (!ps_path_ok(e, c) || !path_ok(e, w.glob, c)) return false;
    }
    return true;
}

static bool run_cmdlet(const Cmdlet& p, const Words& w, Check& c) {
    std::vector<const ShellWord*> plain;
    bool named_pattern = false;
    for (size_t i = 1; i < w.size(); ++i) {
        const ShellWord& x = w[i];
        std::string_view t = x.text;
        if (x.quote_at == 0 || t.size() < 2 || t[0] != '-' || !is_alpha(t[1])) {
            plain.push_back(&x);
            continue;
        }
        size_t colon = t.find(':');
        // Quotes belong in the value: -Path:"a b"
        if (!x.list.empty() || (x.quoted && (colon == kNpos || x.quote_at <= colon))) return false;
        std::string name = to_lower(t.substr(1, colon == kNpos ? kNpos : colon - 1));
        char kind = long_kind(p.params, name);
        if (kind == 0) {
            kind = long_kind("erroraction: ea: warningaction: wa: verbose", name);
        }
        if (kind == 0) return false;
        if (kind != ':') {
            if (colon != kNpos) return false;
            continue;
        }
        ShellWord value;
        if (colon != kNpos && colon + 1 < t.size()) {
            value = x;
            value.text = t.substr(colon + 1);
        } else {
            if (++i >= w.size()) break;
            value = w[i];
            if (!value.quoted && value.text.size() > 1 && value.text[0] == '-' &&
                is_alpha(value.text[1])) {
                return false;
            }
        }
        if (name == "pattern") {
            named_pattern = true;
            continue;
        }
        if (!(p.traits & kTextOnly) && !cmdlet_word_ok(value, c)) return false;
    }
    for (size_t k = 0; k < plain.size(); ++k) {
        if (p.traits & kTextOnly) break;
        if (k == 0 && (p.traits & kPattern) && !named_pattern) continue;
        if (!cmdlet_word_ok(*plain[k], c)) return false;
    }
    return true;
}

static bool ro_set_location(const Words& w, Check& c) {
    Words rest{w[0]};
    for (size_t i = 1; i < w.size(); ++i) {
        std::string low = to_lower(w[i].text);
        if (!w[i].quoted && (low == "-path" || low == "-literalpath")) continue;
        if (w[i].quote_at != 0 && low.starts_with('-')) return false;
        if (!w[i].list.empty() || !ps_path_ok(w[i].text, c)) return false;
        if (w[i].text.find_first_of("*?[") != std::string::npos) return false;  // expands, quoted or not
        rest.push_back(w[i]);
    }
    return ro_cd(rest, c);
}

// --- Dispatch ---

using Handler = bool (*)(const Words&, Check&);

static Handler special_program(std::string_view name) {
    static const std::unordered_map<std::string_view, Handler> kMap = {
        {"git", ro_git},         {"find", ro_find},       {"sed", ro_sed},
        {"test", ro_test},       {"[", ro_test},          {"printf", ro_printf},
        {"date", ro_date},       {"xxd", ro_xxd},         {"jq", ro_jq},
        {"ps", ro_ps},           {"findstr", ro_findstr}, {"where", ro_where},
    };
    auto it = kMap.find(name);
    return it == kMap.end() ? nullptr : it->second;
}

static const Program* find_program(std::string_view name) {
    static const auto kMap = [] {
        std::unordered_map<std::string_view, const Program*> m;
        for (const Program& p : kPrograms) {
            std::string_view names(p.names);
            while (!names.empty()) {
                size_t e = names.find(' ');
                m.emplace(names.substr(0, e), &p);
                if (e == kNpos) break;
                names.remove_prefix(e + 1);
            }
        }
        return m;
    }();
    auto it = kMap.find(name);
    return it == kMap.end() ? nullptr : it->second;
}

static bool native_words_ok(const Words& w) {
    // Windows PowerShell 5.1 hands these to a program as something else: it drops empty arguments,
    // and splits or joins those with a quote or a closing backslash.
    for (size_t i = 1; i < w.size(); ++i) {
        const std::string& t = w[i].text;
        if (t.empty() || w[i].loose_list || t.find('"') != std::string::npos) return false;
        if (t.back() == '\\' && t.find_first_of(" \t") != std::string::npos) return false;
    }
    return true;
}

static bool part_is_readonly(const ShellPart& part, Check& c) {
    const Words& w = part.words;
    if (w.empty() || w[0].glob || w[0].tilde) return false;
    std::string name = c.ctx.windows || c.ps ? to_lower(w[0].text) : w[0].text;

    if (c.ps) {
        if (listed("set-location sl cd chdir", name)) return ro_set_location(w, c);
        for (const Cmdlet& p : kCmdlets) {
            if (listed(p.names, name) || (c.ctx.windows && listed(p.windows_names, name))) {
                return run_cmdlet(p, w, c);
            }
        }
        if (!native_words_ok(w)) return false;
        if (!c.ctx.windows) name = w[0].text;
    } else if (name == "cd") {
        return ro_cd(w, c);
    } else if (name == "command") {
        return ro_command(w, c);
    }
    if (c.ctx.windows && name.ends_with(".exe")) name.resize(name.size() - 4);

    if (Handler h = special_program(name)) return h(w, c);
    const Program* p = find_program(name);
    return p != nullptr && run_program(*p, w, 1, c);
}

static std::vector<std::string> texts_of(const ShellPart& part) {
    std::vector<std::string> words;
    for (const ShellWord& w : part.words) words.push_back(w.text);
    return words;
}

// The program that some words run: git for `X=1 command git push`. "" if there is none.
static std::string program_in(std::vector<std::string> words) {
    words = without_wrappers(std::move(words));
    return words.empty() ? "" : words[0];
}
static std::string program_in(const ShellPart& part) { return program_in(texts_of(part)); }

static bool runs_git(const std::vector<std::string>& words) {
    const std::string name = to_lower(program_in(words));
    const std::string_view file = std::string_view(name).substr(name.find_last_of("/\\") + 1);
    return file == "git" || file == "git.exe";
}

// Whether what comes after this part may run in another folder.
static bool is_cd(const ShellPart& part, const Check& c) {
    const std::string name = c.ctx.windows || c.ps ? to_lower(program_in(part)) : program_in(part);
    if (listed("cd chdir pushd popd eval", name)) return true;
    return c.ps && listed("set-location sl push-location pop-location invoke-expression iex cd.. cd\\ cd~", name);
}

// Judges each part in order, keeping track of the folder that `cd` leads to.
template <typename Visit>
static void walk_parts(const ShellScript& script, Check& c, Visit visit) {
    auto lose_track = [&] {
        c.moved = true;
        c.cwd_known = false;
        c.cwd.clear();
    };
    bool doubtful = false;  // a `cd` in this chain may have failed or been skipped
    for (size_t i = 0; i < script.parts.size(); ++i) {
        const ShellPart& part = script.parts[i];
        const std::string& op = part.joined_by;
        const bool first = op != "&&" && op != "||" && op != "|";
        // What follows with && only runs if the `cd` worked. For anything else that isn't certain.
        if (doubtful && (first || op == "||")) lose_track();
        if (first) doubtful = false;
        const Check before = c;
        const bool readonly = part_is_readonly(part, c) && !c.in_closed;
        const bool cd = is_cd(part, c);
        if (cd) {
            const std::string next = i + 1 < script.parts.size() ? script.parts[i + 1].joined_by : "";
            if (!readonly || op == "|" || op == "||" || next == "|" || next == "||") lose_track();
            else if (!first || !c.cwd_known || !has_mode(c.cwd, S_IFDIR)) doubtful = true;
        }
        if (!visit(part, before, readonly, cd)) return;
    }
}

// One spelling for a word that can be typed in several ways. Live wildcards and quoted ones differ.
static std::string one_spelling(const ShellWord& w, bool first, bool ps) {
    if (!w.quoted) return w.text;
    bool plain = !w.text.empty();
    for (char ch : w.text) {
        plain = plain && (is_alnum(ch) || in("_./:@%+-", ch) || (ch == '=' && !first) ||
                          (ch == '\\' && ps));
    }
    if (plain) return w.text;
    std::string out = "'";
    for (char ch : w.text) {
        if (ch == '\'') out += ps ? "''" : "'\\''";
        else out.push_back(ch);
    }
    return out + "'";
}

// The folders that the commands of a text may run in. A `cd` may fail or be skipped, so the folder before it stays one
// of them. Where a `cd` with a variable leads, nobody knows, and names in variables aren't known either.
class Places {
public:
    Places(const Check& c, std::string start) : c_(c), all_{std::move(start)} {}

    void follow(const std::vector<std::string>& words) {
        if (!listed("cd chdir pushd set-location sl push-location", to_lower(program_in(words)))) return;
        std::string_view to = "~";
        for (size_t i = 1; i < words.size(); ++i) {
            if (!words[i].empty() && words[i][0] != '-') to = words[i];
        }
        if (to.find('$') == kNpos) go_to(all_, to);
    }

    const std::vector<std::string>& all() const { return all_; }
    // With so many, some are missing.
    bool too_many() const { return all_.size() >= kMost; }

    // What the names in these words may start from, if the command runs in one of `folders`.
    std::vector<std::string> of_names(const std::vector<std::string>& words, std::vector<std::string> folders) const {
        for (size_t i = 1; i + 1 < words.size(); ++i) {
            if (words[i] == "-C") go_to(folders, words[i + 1]);  // git, make, tar
        }
        if (runs_git(words)) {
            for (size_t i = 0, n = folders.size(); i < n; ++i) add(folders, find_git(folders[i]).top);
        }
        return folders;
    }

private:
    static constexpr size_t kMost = 64;

    static void add(std::vector<std::string>& folders, const std::string& folder) {
        const std::string plain = plain_path(folder);
        if (plain.empty() || folders.size() >= kMost) return;
        if (std::find(folders.begin(), folders.end(), plain) == folders.end()) folders.push_back(plain);
    }

    void go_to(std::vector<std::string>& folders, std::string_view to) const {
        const std::string name = c_.ctx.windows || c_.ps ? normalize_slashes(std::string(to)) : std::string(to);
        if (is_absolute(name) || name.starts_with('~')) return add(folders, full_path(name, c_));
        for (size_t i = 0, n = folders.size(); i < n; ++i) add(folders, join_path(folders[i], name));
    }

    const Check& c_;
    std::vector<std::string> all_;
};

// Whether one of these words, whatever the program does with it, may name something that is `closed`.
static bool words_are_closed(const std::vector<std::string>& words, const std::vector<std::string>& folders, const Check& c) {
    for (size_t i = 0; i < words.size(); ++i) {
        if (i == 0 && words[i].find_first_of("/\\") == kNpos) continue;  // a program from the PATH
        if (word_is_closed(words[i], folders, c)) return true;
    }
    return false;
}

static bool part_is_closed(const ShellPart& part, const Places& places, const Check& at, const std::string& start) {
    const std::vector<std::string> words = texts_of(part);
    std::vector<std::string> folders = places.all();
    if (at.cwd_known) folders = {at.moved ? at.cwd : start};
    folders = places.of_names(words, std::move(folders));
    if (words_are_closed(words, folders, at)) return true;
    return std::any_of(part.words.begin(), part.words.end(), [&](const ShellWord& w) {
        return std::any_of(w.list.begin(), w.list.end(), [&](const std::string& element) { return word_is_closed(element, folders, at); });
    });
}

static Check make_check(const ShellContext& ctx) {
    Check c{ctx, dialect_of(ctx).syntax == Syntax::PowerShell, "", true, false, "", false};
    if (!ctx.workspace_dir.empty()) c.own_folder = real_path(user_config_dir()).path;
    std::string ws = normalize_slashes(ctx.workspace_dir);
    std::string cwd = normalize_slashes(ctx.cwd);
    if (!cwd.empty() && cwd != ws) {
        c.cwd = cwd;
        c.moved = true;
        c.in_closed = ctx.closed && ctx.closed(cwd);
    }
    return c;
}

// --- Which repository git would use ---

static std::string relative_to(const std::string& base, const std::string& p) {
    return is_absolute(p) ? p : join_path(base, p);
}

}  // namespace shcmd

std::string read_first_line(const std::string& path) {
    char buf[4096]{};
    if (FILE* f = std::fopen(path.c_str(), "rb")) {
        if (!std::fgets(buf, sizeof(buf), f)) buf[0] = '\0';
        std::fclose(f);
    }
    return trim(buf);
}

GitPlace find_git(const std::string& start) {
    using namespace shcmd;
    std::string dir = real_path_or(start);
    for (int depth = 0; depth < 128 && !dir.empty(); ++depth) {
        std::string dot = join_path(dir, ".git");
        if (has_mode(dot, S_IFDIR)) return {dir, real_path_or(dot)};
        if (has_mode(dot, S_IFREG)) {
            std::string line = read_first_line(dot);
            if (!line.starts_with("gitdir:")) return {dir, ""};
            return {dir, real_path_or(relative_to(dir, trim(line.substr(7))))};
        }
        // A folder laid out like the inside of .git is a repository too. It may keep its objects
        // somewhere else.
        if (has_mode(join_path(dir, "HEAD"), S_IFREG) &&
            (has_mode(join_path(dir, "commondir"), S_IFREG) ||
             (has_mode(join_path(dir, "objects"), S_IFDIR) && has_mode(join_path(dir, "refs"), S_IFDIR)))) {
            return {dir, dir};
        }
        size_t slash = dir.find_last_of('/');
        if (slash == std::string::npos || dir == "/") break;
        dir.resize(slash == 0 ? 1 : slash);
    }
    return {};
}

bool same_git_repository(const std::string& workspace_dir, const std::string& dir) {
    std::string ours = find_git(workspace_dir).git_dir;
    std::string theirs = find_git(dir).git_dir;
    if (ours == theirs) return true;
    if (ours.empty() || theirs.empty()) return false;
    // Linked worktrees and submodules live inside the main repository's .git.
    if (std::string common = read_first_line(join_path(ours, "commondir")); !common.empty()) {
        ours = shcmd::real_path_or(shcmd::relative_to(ours, common));
    }
    return theirs == ours || theirs.starts_with(ours + "/");
}

ShellScript parse_shell_command(std::string_view cmd, const ShellContext& ctx) {
    ShellScript out;
    std::string text = trim(cmd);
    if (text.empty() || text.find('\0') != std::string::npos || text.find('\r') != std::string::npos) {
        return out;
    }
    shcmd::Dialect d = shcmd::dialect_of(ctx);
    if (d.syntax == shcmd::Syntax::Posix) out.understood = shcmd::parse_posix(text, d, out);
    else if (d.syntax == shcmd::Syntax::PowerShell) out.understood = shcmd::parse_powershell(text, out);
    if (!out.understood) out.parts.clear();
    return out;
}

bool is_readonly_shell_command(std::string_view cmd, const ShellContext& ctx) {
    ShellScript script = parse_shell_command(cmd, ctx);
    if (!script.understood || script.multiline) return false;
    shcmd::Check c = shcmd::make_check(ctx);
    if (c.moved && (shcmd::names_secret(shcmd::below_workspace(c.cwd, c), ctx.windows) ||
                    shcmd::names_own_files(real_path(c.cwd).path, c))) {
        return false;
    }
    bool all = true;
    shcmd::walk_parts(script, c, [&](const ShellPart&, const shcmd::Check&, bool readonly, bool) {
        all = readonly;
        return all;
    });
    return all;
}

namespace shcmd {

// Looks for files with keys in a command, piece by piece. A name may start from any folder that the commands before it may
// have gone to.
class SecretSearch {
public:
    SecretSearch(const ShellContext& ctx, const std::vector<ScannedCommand>& commands)
        : c_(make_check(ctx)), places_(c_, c_.moved ? c_.cwd : normalize_slashes(ctx.workspace_dir)) {
        for (const ScannedCommand& command : commands) places_.follow(command.words);
        folders_ = places_.all();
    }
    SecretSearch(const SecretSearch&) = delete;  // places_ has a reference to c_
    SecretSearch& operator=(const SecretSearch&) = delete;

    bool starts_in_secret_folder() const {
        return c_.moved && (is_secret_name(below_workspace(c_.cwd, c_), c_.ctx.windows) || names_own_files(real_path(c_.cwd).path, c_));
    }
    // Then nobody knows what a name in the command leads to.
    bool goes_anywhere() const { return places_.too_many(); }

    bool finds_in(const std::vector<std::string>& words) {
        folders_ = places_.of_names(words, places_.all());
        return std::any_of(words.begin(), words.end(), [&](const std::string& word) { return finds_in_word(word); });
    }

    // Looks at the text as it was written, without understanding it. So this also finds what a shell reads in another way,
    // such as the file behind a <.
    bool finds_in_text(std::string_view text) {
        return any_piece(text, " \t\r\n<>|&;(){}", [&](std::string_view token) {
            constexpr const char* kQuotes = "'\"`";
            std::string plain, unescaped;
            bool live = false;  // has a wildcard outside of quotes
            char quote = 0;
            for (const char ch : token) {
                if (std::strchr(kQuotes, ch)) {
                    quote = quote == ch ? 0 : quote ? quote : ch;
                    continue;
                }
                live = live || (!quote && std::strchr("*?[", ch));
                plain.push_back(ch);
                if (ch != '\\' && ch != '^') unescaped.push_back(ch);
            }
            return finds_in_word(plain) || finds_in_word(unescaped) || (live && wildcard_finds(plain)) ||
                   any_piece(token, kQuotes, [&](std::string_view piece) { return finds_in_word(piece); });
        });
    }

private:
    template <typename Test>
    static bool any_piece(std::string_view text, const char* ends, const Test& test) {
        for (size_t from = text.find_first_not_of(ends); from != kNpos; from = text.find_first_not_of(ends, from)) {
            const size_t to = std::min(text.find_first_of(ends, from), text.size());
            if (test(text.substr(from, to - from))) return true;
            from = to;
        }
        return false;
    }

    // Whether a word is such a file or has its name behind a sign, as in --file=.env, @.env or host:.env.
    bool finds_in_word(std::string_view word) {
        if (is_secret(word)) return true;
        for (const char sign : {'=', '@'}) {
            const size_t at = word.find(sign);
            if (at != kNpos && is_secret(word.substr(at + 1))) return true;
        }
        return any_piece(word, "=@:,", [&](std::string_view piece) { return is_secret(piece); });
    }

    // The paths that a word can stand for.
    std::vector<std::string> paths_of(std::string_view word) const {
        if (is_absolute(word) || word.starts_with('~')) return {full_path(word, c_)};
        std::vector<std::string> out;
        for (const std::string& folder : folders_) out.push_back(join_path(folder, word));
        return out;
    }

    bool is_secret(std::string_view word) {
        if (word.empty() || word.size() > 4096) return false;
        if (is_secret_name(word, c_.ctx.windows)) return true;
        const bool only_a_name = word.find_first_of("/\\~*?[") == kNpos;
        for (const std::string& path : paths_of(word)) {
            if (!seen_.insert(path).second) continue;
            // Most words of a command aren't files. Only what there is can be a link.
            struct stat st {};
            if (only_a_name && lstat(path.c_str(), &st) != 0) continue;
            if (path_leads_to_secret(path, c_)) return true;
        }
        return false;
    }

    // What the shell puts in the place of a wildcard. One that stands for nearly everything isn't looked at, see
    // glob_names_secret(), and neither are all folders below.
    bool wildcard_finds(std::string_view word) {
        if (glob_names_secret(word, c_.ps) || goes_through_secret_folder(word, c_.ps)) return true;
        const std::string plain = normalize_slashes(std::string(word));
        if (stands_for_nearly_all(std::string_view(plain).substr(plain.rfind('/') + 1)) || plain.find("**") != kNpos || c_.ctx.workspace_dir.empty()) return false;
        for (const std::string& path : paths_of(word)) {
            const auto counts = [&](const std::string& file) {
                return is_secret_name(file.substr(file.rfind('/') + 1), c_.ctx.windows) || path_leads_to_secret(file, c_);
            };
            if (seen_.insert(path + "\n").second && any_expansion(path, c_, counts)) return true;
        }
        return false;
    }

    Check c_;
    Places places_;
    std::vector<std::string> folders_;  // where the names start that are looked at now
    std::set<std::string> seen_;
};

}  // namespace shcmd

bool may_name_secret(std::string_view cmd, const ShellContext& ctx) {
    const std::vector<ScannedCommand> commands = scan_shell_commands(cmd, ctx, true);
    shcmd::SecretSearch search(ctx, commands);
    if (search.starts_in_secret_folder() || search.goes_anywhere() || search.finds_in_text(cmd)) return true;
    return std::any_of(commands.begin(), commands.end(), [&](const ScannedCommand& command) { return search.finds_in(command.words); });
}

// The files that the commands in a text read with <. Text after << isn't a file.
static std::vector<std::string> input_files(std::string_view cmd) {
    std::vector<std::string> out;
    for (size_t at = cmd.find('<'); at != std::string_view::npos; at = cmd.find('<', at)) {
        const size_t start = std::min(cmd.find_first_not_of('<', at), cmd.size());
        const bool file = start == at + 1;
        at = start;
        while (at < cmd.size() && shcmd::is_blank(cmd[at])) ++at;
        std::string name;
        while (at < cmd.size() && !std::isspace(static_cast<unsigned char>(cmd[at])) && !std::strchr(";|&<>()", cmd[at])) {
            if (cmd[at] != '"' && cmd[at] != '\'') name.push_back(cmd[at]);
            ++at;
        }
        if (file && !name.empty()) out.push_back(std::move(name));
    }
    return out;
}

bool names_closed_file(std::string_view cmd, const ShellContext& asked) {
    if (!asked.closed) return false;
    bool found = false;
    ShellContext ctx = asked;
    ctx.closed = [&](const std::string& path) {
        const bool closed = asked.closed(path);
        found = found || closed;
        return closed;
    };
    shcmd::Check c = shcmd::make_check(ctx);
    const std::string start = c.moved ? c.cwd : ctx.workspace_dir;
    shcmd::Places places(c, start);
    const ShellScript script = parse_shell_command(cmd, ctx);
    if (!script.understood) {
        const std::vector<ScannedCommand> commands = scan_shell_commands(cmd, ctx);
        for (const ScannedCommand& command : commands) places.follow(command.words);
        if (places.too_many()) return true;
        for (const ScannedCommand& command : commands) {
            if (shcmd::words_are_closed(command.words, places.of_names(command.words, places.all()), c)) return true;
        }
        for (const std::string& name : input_files(cmd)) {
            if (shcmd::word_is_closed(name, places.all(), c)) return true;
        }
        return found;
    }
    for (const ShellPart& part : script.parts) places.follow(shcmd::texts_of(part));
    shcmd::Check moving = c;
    shcmd::walk_parts(script, moving, [&](const ShellPart& part, const shcmd::Check& at, bool, bool) {
        found = found || (!at.cwd_known && places.too_many()) || shcmd::part_is_closed(part, places, at, start);
        return !found;
    });
    return found;
}

ShellSteps shell_command_steps(std::string_view cmd, const ShellContext& asked) {
    ShellSteps out;
    ShellContext ctx = asked;
    bool closed = false;  // something in the current step
    if (asked.closed) {
        ctx.closed = [&](const std::string& path) {
            const bool is_closed = asked.closed(path);
            closed = closed || is_closed;
            return is_closed;
        };
    }
    ShellScript script = parse_shell_command(cmd, ctx);
    if (!script.understood) return out;
    shcmd::Check c = shcmd::make_check(ctx);
    const std::string ws = ctx.workspace_dir.empty() ? "" : real_path(ctx.workspace_dir).path;
    const std::string start = c.moved ? c.cwd : ctx.workspace_dir;
    shcmd::Places places(c, start);
    if (ctx.closed) {
        for (const ShellPart& part : script.parts) places.follow(shcmd::texts_of(part));
    }
    out.understood = true;
    shcmd::walk_parts(script, c, [&](const ShellPart& part, const shcmd::Check& at, bool readonly, bool cd) {
        ShellStep step;
        step.source = part.source;
        step.readonly = readonly;
        // A command that does more than read hasn't been looked at for this yet.
        if (ctx.closed && !closed && !readonly) closed = (!at.cwd_known && places.too_many()) || shcmd::part_is_closed(part, places, at, start);
        step.closed = std::exchange(closed, at.in_closed);
        step.changes_folder = cd;
        for (const ShellWord& w : part.words) {
            // A list of quoted words has no single spelling.
            if (w.quoted && !w.list.empty()) out.understood = false;
            step.words.push_back(shcmd::one_spelling(w, step.words.empty(), at.ps));
        }
        if (!at.moved) {
            step.at_home = step.in_project = true;
        } else if (at.cwd_known && !ws.empty()) {
            std::string cwd = real_path(at.cwd).path;
            step.at_home = same_path(ws, cwd);
            step.in_project = path_within(ws, cwd);
            // A folder in the project may hold a repository with settings of its own.
            if (shcmd::runs_git(shcmd::texts_of(part))) step.in_project = step.in_project && same_git_repository(ws, cwd);
        }
        out.steps.push_back(std::move(step));
        return true;
    });
    return out;
}

std::string shell_syntax_name(const ShellContext& ctx) {
    switch (shcmd::dialect_of(ctx).syntax) {
        case shcmd::Syntax::Posix: return "posix";
        case shcmd::Syntax::PowerShell: return "powershell";
        default: return ctx.kind;
    }
}

}  // namespace proteus
