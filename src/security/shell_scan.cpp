#include "security/shell_scan.hpp"

#include "core/result.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <map>
#include <utility>

namespace proteus {

namespace shscan {

constexpr size_t kNone = std::string_view::npos;
constexpr int kMaxDepth = 10;

enum class Lang : uint8_t { Posix, Fish, PowerShell, Cmd, Nu };

static Lang lang_of(const ShellContext& ctx) {
    std::string_view k = ctx.kind;
    if (k.empty()) k = ctx.windows ? "powershell" : "bash";
    if (k == "powershell" || k == "pwsh") return Lang::PowerShell;
    if (k == "cmd") return Lang::Cmd;
    if (k == "nu") return Lang::Nu;
    if (k == "fish") return Lang::Fish;
    return Lang::Posix;
}

static bool in_list(const char* list, std::string_view word) {
    if (word.empty()) return false;
    std::string_view l(list);
    for (size_t p = l.find(word); p != kNone; p = l.find(word, p + 1)) {
        size_t e = p + word.size();
        if ((p == 0 || l[p - 1] == ' ') && (e == l.size() || l[e] == ' ')) return true;
    }
    return false;
}

static std::string joined(const std::vector<std::string>& w, size_t from) {
    std::string out;
    for (size_t i = from; i < w.size(); ++i) out += (i > from ? " " : "") + w[i];
    return out;
}

static std::string env_or(const char* a, const char* b) {
    for (const char* n : {a, b}) {
        if (const char* v = std::getenv(n); v && *v) return v;
    }
    return "";
}

// The value of a variable that names the home folder, the current folder or the system drive.
static bool known_variable(std::string_view name, const ShellContext& ctx, std::string& value) {
    std::string n = to_lower(name);
    if (n.starts_with("env:") || n.starts_with("env.")) n = n.substr(4);
    if (n == "home" || n == "userprofile" || n == "nu.home-path" || n == "nu.home-dir") {
        value = ctx.windows ? env_or("USERPROFILE", "HOME") : env_or("HOME", "USERPROFILE");
    } else if (n == "homepath") {
        value = env_or("USERPROFILE", "HOME");
        if (value.size() > 2 && value[1] == ':') value = value.substr(2);
    } else if (n == "pwd" || n == "cd") {
        value = ".";
    } else if (n == "systemdrive" || n == "homedrive") {
        value = env_or("SystemDrive", "HOMEDRIVE");
        if (value.empty()) value = "C:";
    } else {
        return false;
    }
    return !value.empty();
}

// What an escape in $'...' stands for. `i` is at the character after the backslash, and ends up at the
// last one that belongs to it.
static std::string unescape(std::string_view s, size_t& i) {
    constexpr std::string_view names = "abeEfnrtv", values = "\a\b\x1b\x1b\f\n\r\t\v";
    const char c = s[i];
    if (const size_t k = names.find(c); k != kNone) return std::string(1, values[k]);
    const bool octal = c >= '0' && c <= '7';
    const size_t most = octal ? 3 : c == 'x' ? 2 : c == 'u' ? 4 : c == 'U' ? 8 : 0;
    const uint32_t base = octal ? 8 : 16;
    const size_t from = octal ? i : i + 1;
    uint32_t code = 0;
    size_t n = 0;
    for (; n < most && from + n < s.size(); ++n) {
        const char h = static_cast<char>(std::tolower(static_cast<unsigned char>(s[from + n])));
        const uint32_t digit = h >= '0' && h <= '9' ? h - '0' : h >= 'a' && h <= 'f' ? h - 'a' + 10 : base;
        if (digit >= base) break;
        code = code * base + digit;
    }
    if (n == 0) return std::string(1, c);
    i = from + n - 1;
    return std::string(1, code > 0x7F && std::strchr("uU", c) != nullptr ? '?' : static_cast<char>(code));
}

// What a text does with the name of a variable, apart from reading its value.
enum class Use : uint8_t { Read, Named, Set };

// For PowerShell, text and name have to be in lower case.
static Use use_of(std::string_view text, std::string_view name, bool powershell) {
    auto in_name = [](char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_'; };
    Use use = Use::Read;
    for (size_t p = text.find(name); p != kNone; p = text.find(name, p + 1)) {
        std::string_view before = text.substr(0, p);
        std::string_view after = text.substr(p + name.size());
        if ((!before.empty() && in_name(before.back())) || (!after.empty() && in_name(after[0]))) continue;
        if (before.ends_with("env:") || before.ends_with("env.")) before.remove_suffix(4);
        const bool braces = before.ends_with('{');
        if (braces) before.remove_suffix(1);
        const bool read = before.ends_with('$');
        if (read) before.remove_suffix(1);
        if (braces && after.starts_with(":=")) return Use::Set;
        if (braces && after.starts_with('}')) after.remove_prefix(1);
        while (powershell && !after.empty() && std::isspace(static_cast<unsigned char>(after[0]))) {
            after.remove_prefix(1);
        }
        if (after.starts_with('=') || after.starts_with("+=")) return Use::Set;
        if (!read) use = Use::Named;
        if (!powershell) continue;
        if (before.ends_with(']')) use = Use::Named;  // [ref]$x
        for (const char* sign : {",", ")", "in ", "++", "--", "-=", "*=", "/=", "%=", "?\?="}) {
            if (after.starts_with(sign)) use = Use::Named;
        }
    }
    return use;
}

// Whether the word that ends right before < or > names a stream, as in 2>file. Then it isn't one of the
// command's words. It has to be typed as a number: $N>file and "2">file don't count. Not every shell takes
// more than one digit.
static bool names_stream(std::string_view before, std::string_view word, Lang lang, std::string_view kind) {
    if (word.empty() || !before.ends_with(word)) return false;
    before.remove_suffix(word.size());
    if (!before.empty() && std::strchr(" \t\r\n;&|()<>", before.back()) == nullptr) return false;
    if (lang == Lang::Nu) return in_list("o e out err o+e e+o out+err err+out", word);
    if (lang == Lang::PowerShell && word == "*") return true;
    const bool one_digit = lang == Lang::PowerShell || lang == Lang::Cmd || in_list("sh zsh", kind);
    return word.find_first_not_of("0123456789") == kNone && (word.size() == 1 || !one_digit);
}

// git for /usr/bin/git or git.exe, and "" if there are no words.
static std::string program_of(const std::vector<std::string>& w) {
    if (w.empty()) return "";
    std::string prog = to_lower(w[0]);
    if (prog.starts_with('^') || prog.starts_with('&')) prog.erase(0, 1);
    if (size_t slash = prog.find_last_of("/\\"); slash != std::string::npos) prog = prog.substr(slash + 1);
    if (prog.ends_with(".exe")) prog.resize(prog.size() - 4);
    return prog;
}

// What takes the lines of a here-document.
enum class Reader : uint8_t {
    Shell,    // may run them here, with the variables of this one
    File,     // cat or tee, which write or print them
    Message,  // git or the like, for the text of a commit or a request
    Other,    // another program
};

struct HereDocument {
    size_t from = 0;     // where the rest of the line with << starts
    std::string end{};   // the line after the last one
    bool plain = false;  // <<'END': nothing in them is filled in
    Reader reader = Reader::Shell;
};

static Reader reader_of(const std::vector<std::string>& words) {
    const std::string prog = program_of(without_wrappers(words));
    if (prog.empty() || in_list("bash sh zsh dash ksh gash source .", prog)) return Reader::Shell;
    if (in_list("git gh glab hg jj", prog)) return Reader::Message;
    return in_list("cat tee", prog) ? Reader::File : Reader::Other;
}

// PowerShell's own variables. No other has a value in a new shell. $PSScriptRoot and $PSCommandPath
// don't either, because a command isn't a script file.
static bool powershell_sets(std::string_view low) {
    if (low == "psscriptroot" || low == "pscommandpath") return false;
    return low.starts_with("ps") || low.starts_with("is") || low.ends_with("preference") ||
           in_list("_ args consolefilename enabledexperimentalfeatures error errorview event eventargs "
                   "eventsubscriber executioncontext false foreach formatenumerationlimit home host input "
                   "lastexitcode matches maximumhistorycount myinvocation nestedpromptlevel null ofs "
                   "outputencoding pid profile pwd sender shellid stacktrace switch this transcript true",
                   low);
}

// What the scanners of one text share.
struct Scan {
    std::string_view text;  // all of it
    std::vector<ScannedCommand>& out;
    int& ids;
    bool windows;
    bool fill_in;
    bool skip_documents = false;  // leave out here-documents
    bool sets_any = false;        // a command so far may have given a value to any variable
    std::string low{};      // the text in lower case, once it is needed
    std::map<std::string, Use> uses{};
};

struct Scanner {
    Scan& scan;
    const ShellContext& ctx;
    int depth;
    std::vector<ScannedGroup> groups;  // around the next command
    std::string opened{};     // what opened those that start in this text: ( { c for case, u for until,
                              // k for the other keywords
    std::string joined_by{};  // what stands before the next command
    std::vector<std::string> unset{};  // variables in it that have no value
    ScannedCommand cur{};  // the one that is being read
    bool message = false;  // this is a $(...) in a commit message or the like, so its output is only text

    // A scanner for commands inside the one that is being read.
    Scanner inside(const ShellContext& shell, bool own_shell) const {
        Scanner s{scan, shell, depth + 1, groups};
        s.groups.push_back({.id = scan.ids++, .own_shell = own_shell, .in_command = true, .joined_by = joined_by});
        return s;
    }

    bool too_deep() const { return depth + 1 >= kMaxDepth; }

    void nested(std::string_view text, const ShellContext& shell, bool own_shell) {
        if (!too_deep()) (void)inside(shell, own_shell).run(text, 0, false);
    }

    // Only here does $(...) have a shell of its own.
    bool posix() const { return lang_of(ctx) == Lang::Posix; }

    // Reads the commands of a substitution from s[i] on. Returns the place after its ")".
    size_t substitution(std::string_view s, size_t i) {
        Scanner in = inside(ctx, posix());
        in.message = reader_of(cur.words) == Reader::Message;
        return in.run(s, i, true);
    }

    // What a substitution leaves in its word: the folder that it prints, if that is clear, and otherwise
    // a mark for text that isn't known.
    std::string result_of(std::string_view command) const {
        if (command.ends_with(')')) command.remove_suffix(1);
        const std::string text = to_lower(trim(command));
        if (in_list("pwd get-location gl", text)) return ".";
        // The workspace or a folder above it.
        if (text == "git rev-parse --show-toplevel" && !ctx.workspace_dir.empty()) return ctx.workspace_dir;
        return "$()";
    }

    void open(char by, ScannedGroup group) {
        group.id = scan.ids++;
        group.joined_by = joined_by;
        groups.push_back(std::move(group));
        opened.push_back(by);
        joined_by.clear();
    }

    // Also closes what was left open inside.
    void close(std::string_view by) {
        const size_t k = opened.find_last_of(by);
        if (k == std::string::npos) return;
        groups.resize(groups.size() - (opened.size() - k));
        opened.resize(k);
        joined_by.clear();
    }

    // An `else`, or the next pattern of a `case`: only one of the branches runs.
    void branch() {
        if (!opened.ends_with('k') && !opened.ends_with('c')) return;
        const char by = opened.back();
        const bool skipped = groups.back().skipped;
        if (joined_by == "&") add_nothing();
        close(std::string_view(&by, 1));
        joined_by = "else";
        open(by, {.skipped = skipped});
    }

    // The name of the function whose body starts at s[i], or "". `words` stand right before it.
    std::string function_name(std::string_view s, size_t i, const std::vector<std::string>& words) const {
        if (!words.empty() && in_list("function filter", to_lower(words[0]))) {
            const std::string name = words.size() > 1 ? words[1] : "?";
            return name.ends_with("$()") ? name.substr(0, name.size() - 3) : name;  // function f($x) {
        }
        auto back = [&] {
            while (i > 0 && std::isspace(static_cast<unsigned char>(s[i - 1]))) --i;
            return i > 0 ? s[--i] : '\0';
        };
        const bool parens = words.empty() && back() == ')' && back() == '(';
        return parens && !scan.out.empty() ? scan.out.back().words.back() : "";
    }

    Use use(std::string_view name, bool powershell) {
        const std::string key = powershell ? to_lower(name) : std::string(name);
        if (auto it = scan.uses.find(key); it != scan.uses.end()) return it->second;
        if (scan.uses.size() >= 200) return Use::Set;  // don't look any further
        if (powershell && scan.low.empty()) scan.low = to_lower(scan.text);
        return scan.uses[key] = use_of(powershell ? std::string_view(scan.low) : scan.text, key, powershell);
    }

    // The value of a variable that the command itself doesn't set. Every command gets a new shell, so
    // it can only come from the environment. Returns false if that isn't certain.
    bool value_at_start(std::string_view name, Lang lang, std::string& value) {
        // zsh and fish read files of their own first. WSL has an environment of its own.
        if (!scan.fill_in || scan.sets_any || ctx.windows != scan.windows || lang == Lang::Fish ||
            in_list("zsh custom", ctx.kind)) {
            return false;
        }
        const bool ps = lang == Lang::PowerShell;
        std::string_view bare = name;
        bool environment = !ps;
        if (ps || lang == Lang::Nu) {
            environment = to_lower(name).starts_with(ps ? "env:" : "env.");
            if (environment) bare.remove_prefix(4);
            else if (!ps) return false;
        }
        if (bare.empty() || std::isdigit(static_cast<unsigned char>(bare[0]))) return false;
        for (char c : bare) {
            if (!std::isalnum(static_cast<unsigned char>(c)) && c != '_') return false;
        }
        if (use(bare, ps) != Use::Read) return false;
        if (!environment) {
            if (powershell_sets(to_lower(bare))) return false;
        } else {
            // The shell itself changes these.
            if (in_list("OLDPWD PWD SHLVL RANDOM SRANDOM SECONDS LINENO PPID IFS REPLY FUNCNAME GROUPS "
                        "DIRSTACK OPTARG OPTIND OPTERR EPOCHSECONDS EPOCHREALTIME PIPESTATUS _",
                        bare)) {
                return false;
            }
            const char* v = std::getenv(std::string(bare).c_str());
            if (v != nullptr && *v != '\0') {
                value = v;
                return true;
            }
            // Bash gives values to some others, and BASH_ENV names a file that may do so too.
            if ((lang != Lang::Posix && !ps) || bare.starts_with("BASH") || std::getenv("BASH_ENV") != nullptr ||
                in_list("UID EUID HOSTNAME HOSTTYPE OSTYPE MACHTYPE SHELLOPTS COLUMNS LINES PATH TERM PS4",
                        bare)) {
                return false;
            }
        }
        unset.push_back("$" + std::string(name));
        value.clear();
        return true;
    }

    // Reads a variable at s[i] == '$' (or '%'), adds its value or its text to `word`.
    size_t variable(std::string_view s, size_t i, Lang lang, std::string& word) {
        size_t from = i + 1;
        size_t end = from;
        size_t after;
        if (lang == Lang::Cmd) {
            end = s.find('%', from);
            if (end == kNone) {
                word.push_back('%');
                return i + 1;
            }
            after = end + 1;
        } else if (from < s.size() && s[from] == '{') {
            ++from;
            int open = 1;
            for (end = from; end < s.size(); ++end) {
                if (s[end] == '{') ++open;
                else if (s[end] == '}' && --open == 0) break;
            }
            after = end < s.size() ? end + 1 : end;
            substitutions(s.substr(from, end - from));  // ${x:-$(command)}
        } else {
            const char* extra = lang == Lang::PowerShell ? "_:" : lang == Lang::Nu ? "_.-" : "_";
            while (end < s.size() &&
                   (std::isalnum(static_cast<unsigned char>(s[end])) || std::strchr(extra, s[end]))) {
                ++end;
            }
            after = end;
        }
        const std::string_view name = s.substr(from, end - from);
        std::string value;
        bool known = known_variable(name, ctx, value);
        if (known && scan.fill_in) {  // unless the command gives it another value
            const size_t colon = name.find_first_of(":.");
            known = use(colon == kNone ? name : name.substr(colon + 1), lang == Lang::PowerShell) != Use::Set;
        }
        if (known || value_at_start(name, lang, value)) word += value;
        else word += s.substr(i, after - i);
        return after;
    }

    // Finds the commands in $(...) and `...` in a text that isn't code itself.
    void substitutions(std::string_view s) {
        for (size_t i = 0; i < s.size();) {
            if (s[i] == '$' && i + 1 < s.size() && s[i + 1] == '(' && !too_deep()) {
                i = substitution(s, i + 2);
            } else if (s[i] == '`') {
                size_t e = s.find('`', i + 1);
                if (e == kNone) e = s.size();
                nested(s.substr(i + 1, e - i - 1), ctx, posix());
                i = e + 1;
            } else {
                ++i;
            }
        }
    }

    static bool here_string_starts(std::string_view s, size_t i) {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r')) ++i;
        return i < s.size() && s[i] == '\n';
    }

    // Whether one of these commands may run a file. What they write to files themselves doesn't count.
    bool may_run_files(std::string_view commands) const {
        std::vector<ScannedCommand> found;
        int ids = 0;
        Scan other{commands, found, ids, scan.windows, false, true};
        (void)Scanner{other, ctx, 0, {ScannedGroup{}}}.run(commands, 0, false);
        for (const ScannedCommand& c : found) {
            const std::vector<std::string> w = without_wrappers(c.words);
            if (w.empty() || !in_list("cat tee chmod ls echo", w[0])) return true;
        }
        return false;
    }

    // Whether the lines of a here-document are nothing but text. `line` is the rest of the line with <<,
    // `after` is what comes after them.
    bool only_text(const HereDocument& doc, std::string_view line, std::string_view after) const {
        if (doc.reader != Reader::File) return doc.reader == Reader::Message;
        if (may_run_files(line)) return false;
        return message ? trim(after).starts_with(')') : depth == 0 && !may_run_files(after);
    }

    // Reads the lines of a here-document from s[i] on. The line with << ends at s[line_end]. Returns the
    // place after them.
    size_t here_document(std::string_view s, size_t i, size_t line_end, const HereDocument& doc) {
        size_t text_end = s.size();
        size_t after = s.size();
        for (size_t line = i; line < s.size();) {
            const size_t e = std::min(s.find('\n', line), s.size());
            if (trim(s.substr(line, e - line)) == doc.end) {
                text_end = line;
                after = e;
                break;
            }
            line = e + 1;
        }
        if (scan.skip_documents) return after;
        const std::string_view text = s.substr(i, text_end - i);
        if (scan.fill_in && only_text(doc, s.substr(doc.from, line_end - doc.from), s.substr(after))) {
            if (!doc.plain) substitutions(text);
            return after;
        }
        const bool fill_in = scan.fill_in;
        scan.fill_in = fill_in && (!doc.plain || doc.reader != Reader::Other);
        nested(text, ctx, true);
        scan.fill_in = fill_in;
        return after;
    }

    // Reads a double-quoted string that starts after s[i - 1] == '"'. Returns the place after it.
    size_t double_quoted(std::string_view s, size_t i, Lang lang, std::string& word) {
        while (i < s.size()) {
            char c = s[i];
            if (c == '"') {
                if (lang == Lang::PowerShell && i + 1 < s.size() && s[i + 1] == '"') {
                    word.push_back('"');
                    i += 2;
                    continue;
                }
                return i + 1;
            }
            const char escape = lang == Lang::PowerShell ? '`' : lang == Lang::Cmd ? '\0' : '\\';
            if (escape != '\0' && c == escape && i + 1 < s.size()) {
                const bool drops = lang != Lang::Posix || std::strchr("$`\"\\\n", s[i + 1]) != nullptr;
                if (!drops) word.push_back(c);
                word.push_back(s[i + 1]);
                i += 2;
                continue;
            }
            if (c == '$' && lang != Lang::Cmd) {
                if (i + 1 < s.size() && s[i + 1] == '(' && !too_deep()) {
                    const size_t from = i + 2;
                    i = substitution(s, from);
                    word += result_of(s.substr(from, i - from));
                    continue;
                }
                i = variable(s, i, lang, word);
                continue;
            }
            if (c == '%' && lang == Lang::Cmd) {
                i = variable(s, i, lang, word);
                continue;
            }
            if (c == '`' && lang == Lang::Posix) {
                size_t e = s.find('`', i + 1);
                if (e == kNone) e = s.size();
                nested(s.substr(i + 1, e - i - 1), ctx, true);
                word += result_of(s.substr(i + 1, e - i - 1));
                i = e + 1;
                continue;
            }
            word.push_back(c);
            ++i;
        }
        return i;
    }

    // Reads commands from s[i] on, up to the end or, with `until_paren`, the ")" that closes them.
    // Returns the place after that.
    size_t run(std::string_view s, size_t i, bool until_paren) {
        const Lang lang = lang_of(ctx);
        const char escape = lang == Lang::PowerShell ? '`'
                            : lang == Lang::Cmd      ? '^'
                            : lang == Lang::Nu       ? '\0'
                                                     : '\\';
        const bool loose_braces = lang == Lang::PowerShell || lang == Lang::Nu;  // a{b} is two words
        std::vector<HereDocument> here_documents;  // those that start after this line
        std::string word;
        bool in_word = false;
        bool quoted = false;
        bool redirected = false;
        bool drop_word = false;  // the file after a redirection
        size_t unset_before = 0;  // how many variables without a value came before it
        size_t from = kNone;

        auto end_word = [&] {
            if (!in_word) return;
            // An unquoted variable without a value leaves no word behind.
            if (!drop_word && (quoted || !word.empty())) {
                cur.words.push_back(std::move(word));
                if (!quoted) keyword(cur.words, lang);
            }
            if (drop_word) unset.resize(std::min(unset.size(), unset_before));
            drop_word = false;
            in_word = false;
            quoted = false;
            word.clear();
        };
        auto drop_stream = [&] {
            if (!in_word || quoted || !names_stream(s.substr(0, i), word, lang, ctx.kind)) return false;
            in_word = false;
            word.clear();
            return true;
        };
        auto end_command = [&](size_t at, const char* next) {
            end_word();
            drop_word = false;
            const bool group_ends = *next == '\0';
            if (!cur.words.empty()) {
                cur.source = trim(s.substr(from, at - from));
                add(std::move(cur), lang);
                cur = ScannedCommand{};
                joined_by = next;
            } else if (joined_by.empty()) {
                joined_by = next;
            } else if (redirected || (group_ends && joined_by == "&")) {
                add_nothing();
                joined_by = next;
            }
            redirected = false;
            from = kNone;
        };

        while (i < s.size()) {
            const char c = s[i];
            const char n = i + 1 < s.size() ? s[i + 1] : '\0';
            if (from == kNone && !std::isspace(static_cast<unsigned char>(c))) from = i;
            if (c == '\n' || c == '\r') {
                end_command(i, "\n");
                ++i;
                if (c == '\n') {
                    const size_t line_end = i - 1;
                    for (const HereDocument& doc : here_documents) i = here_document(s, i, line_end, doc);
                    here_documents.clear();
                }
            } else if (c == ' ' || c == '\t') {
                end_word();
                ++i;
            } else if (!in_word && c == '#' && lang != Lang::Cmd) {
                size_t e = s.find('\n', i);
                end_command(i, "\n");
                i = e == kNone ? s.size() : e;
            } else if (lang == Lang::PowerShell && c == '<' && n == '#' && (!in_word || quoted)) {
                size_t e = s.find("#>", i);
                i = e == kNone ? s.size() : e + 2;
            } else if (lang == Lang::Posix && c == '$' && n == '\'') {
                in_word = quoted = true;  // $'...', where \' doesn't end the string
                for (i += 2; i < s.size() && s[i] != '\''; ++i) {
                    if (s[i] == '\\' && i + 1 < s.size()) word += unescape(s, ++i);
                    else word.push_back(s[i]);
                }
                ++i;
            } else if (lang == Lang::PowerShell && c == '@' && (n == '\'' || n == '"') &&
                       here_string_starts(s, i + 2)) {
                const std::string close = std::string("\n") + n + "@";
                size_t e = s.find(close, i + 2);
                std::string_view inner = s.substr(i + 2, e == kNone ? kNone : e - i - 2);
                if (n == '"') substitutions(inner);
                in_word = quoted = true;
                word += trim(inner);
                i = e == kNone ? s.size() : e + close.size();
            } else if (escape != '\0' && c == escape) {
                if (n != '\n' && n != '\0') {
                    in_word = true;
                    word.push_back(n);
                }
                i += 2;
            } else if (c == '\'' && lang != Lang::Cmd) {
                in_word = quoted = true;
                for (++i; i < s.size(); ++i) {
                    if (lang == Lang::Fish && s[i] == '\\' && i + 1 < s.size()) {
                        word.push_back(s[++i]);
                    } else if (s[i] == '\'') {
                        if (lang != Lang::PowerShell || i + 1 >= s.size() || s[i + 1] != '\'') break;
                        word.push_back(s[++i]);
                    } else {
                        word.push_back(s[i]);
                    }
                }
                ++i;
            } else if (c == '"') {
                in_word = quoted = true;
                i = double_quoted(s, i + 1, lang, word);
            } else if (c == '`') {  // PowerShell's was handled as an escape
                size_t e = s.find('`', i + 1);
                if (e == kNone) e = s.size();
                in_word = true;
                if (lang == Lang::Nu) {
                    word += s.substr(i + 1, e - i - 1);
                } else {
                    nested(s.substr(i + 1, e - i - 1), ctx, true);
                    word += result_of(s.substr(i + 1, e - i - 1));
                }
                i = e + 1;
            } else if (!too_deep() && ((c == '$' && n == '(' && lang != Lang::Cmd) ||
                                       (c == '(' && lang != Lang::Cmd && lang != Lang::Posix))) {
                in_word = true;
                const size_t inside_from = i + (c == '$' ? 2 : 1);
                i = substitution(s, inside_from);
                word += result_of(s.substr(inside_from, i - inside_from));
            } else if ((c == '$' && lang != Lang::Cmd && n != '(') || (c == '%' && lang == Lang::Cmd)) {
                in_word = true;
                i = variable(s, i, lang, word);
            } else if (c == ';' && lang != Lang::Cmd) {
                end_command(i, ";");
                ++i;
                if (n == ';') branch();  // the end of a branch of `case`
            } else if (c == '|') {
                end_command(i, n == '|' ? "||" : "|");
                i += n == '|' ? 2 : 1;
            } else if (c == '&') {
                if (n == '>' && lang != Lang::Cmd && !in_list("sh custom", ctx.kind)) {  // &>file
                    end_word();
                    ++i;
                    continue;
                }
                end_command(i, n == '&' ? "&&" : "&");
                i += n == '&' ? 2 : 1;
            } else if (c == '(') {
                end_command(i, "");
                open('(', {.own_shell = lang == Lang::Posix, .repeats = lang == Lang::Cmd,
                           .skipped = lang == Lang::Cmd});
                ++i;
            } else if (c == ')') {
                end_command(i, "");
                ++i;
                if (opened.ends_with('c')) branch();  // after a pattern of `case`
                else if (opened.find('(') != std::string::npos) close("(");
                else if (until_paren) return i;
            } else if (c == '{' && (loose_braces ||
                                    (!in_word && (n == '\0' || std::isspace(static_cast<unsigned char>(n)))))) {
                end_word();
                const std::string function = function_name(s, i, cur.words);
                end_command(i, "");
                open('{', {.repeats = loose_braces, .skipped = loose_braces || !function.empty(),
                           .function = function});
                ++i;
            } else if (c == '}' && (loose_braces ||
                                    (!in_word && (n == '\0' || std::isspace(static_cast<unsigned char>(n)) ||
                                                  std::strchr(";&|()<>", n) != nullptr)))) {
                end_command(i, "");
                close("{");
                ++i;
            } else if (c == '<' && n == '<' && lang == Lang::Posix && !s.substr(i).starts_with("<<<")) {
                (void)drop_stream();
                end_word();
                redirected = true;
                i += 2;
                if (i < s.size() && s[i] == '-') ++i;
                while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) ++i;
                HereDocument doc;
                for (; i < s.size() && !std::isspace(static_cast<unsigned char>(s[i])) &&
                       std::strchr(";&|()<>", s[i]) == nullptr;
                     ++i) {
                    if (std::strchr("'\"\\", s[i]) == nullptr) doc.end.push_back(s[i]);
                    else doc.plain = true;
                }
                doc.from = i;
                doc.reader = reader_of(cur.words);
                if (!doc.end.empty()) here_documents.push_back(std::move(doc));
            } else if (c == '<' || c == '>') {
                // In PowerShell a<b and a>b are single words. But a batch file gets them from cmd, where > is
                // a redirection.
                if (!drop_stream() && lang == Lang::PowerShell && in_word && !quoted && (c == '<' || scan.fill_in)) {
                    word.push_back(c);
                    ++i;
                    continue;
                }
                end_word();
                redirected = true;
                ++i;
                if (i < s.size() && (s[i] == '>' || s[i] == '<')) ++i;
                // 2>&1, >&file and bash's >|file
                if (i < s.size() && (s[i] == '&' || (s[i] == '|' && lang == Lang::Posix))) ++i;
                drop_word = true;
                unset_before = unset.size();
            } else {
                in_word = true;
                word.push_back(c);
                ++i;
            }
        }
        end_command(s.size(), "");
        return s.size();
    }

    // Opens the group that a word such as `if` stands for as soon as it has been read, because what
    // comes next may have commands inside.
    void keyword(const std::vector<std::string>& words, Lang lang) {
        const bool fish = lang == Lang::Fish;
        if (!fish && lang != Lang::Posix) return;
        for (size_t i = 0; i + 1 < words.size(); ++i) {
            if (!in_list("if elif else then while until do ! not and or time", words[i])) return;
        }
        const std::string& w = words.back();
        if (fish && w == "if" && words.size() > 1 && words[words.size() - 2] == "else") return;
        if (words.size() == 1 && fish && (w == "and" || w == "or")) {
            joined_by = w == "and" ? "&&" : "||";
        } else if (words.size() == 1 && !fish && (w == "then" || w == "do")) {
            joined_by = opened.ends_with('u') ? "until" : "then";
        } else if (in_list(fish ? "if while for switch begin function" : "if while until for select", w)) {
            // In fish nothing marks the end of a condition, so it isn't clear what depends on it.
            open(w == "until" ? 'u' : 'k', {.repeats = in_list("for while until select", w), .skipped = fish});
        } else if (w == "case" && !fish) {
            open('c', {.skipped = true});
        } else if (in_list("else elif case", w)) {
            branch();
        }
    }

    // Whether a command may give a value to variables that it doesn't name.
    static bool may_set_any(const std::vector<std::string>& words) {
        const size_t wrappers = words.size() - without_wrappers(words).size();
        for (size_t i = 0; i <= wrappers && i < words.size(); ++i) {
            const std::string low = to_lower(words[i]);
            if (low.ends_with(".ps1") ||
                in_list(". source eval iex invoke-expression set import-module ipmo using", low)) {
                return true;
            }
            if (!in_list("export declare typeset local readonly env", low)) continue;
            for (size_t k = i + 1; k < words.size(); ++k) {
                if (words[k].find('$') < words[k].find('=')) return true;  // export $(cat .env)
            }
        }
        return false;
    }

    // Stands for a redirection without a command. Also follows a & at the end of a group, so that it
    // shows that the last command there runs in the background.
    void add_nothing() {
        if (!scan.fill_in) return;
        ScannedCommand nothing;
        nothing.words = {":"};
        add(std::move(nothing), lang_of(ctx));
    }

    // Some shells mark the program to run: ". git push" in PowerShell, "^git push" in Nushell and
    // "@git push" in cmd. It is the same command without that.
    static void drop_mark(std::vector<std::string>& words, Lang lang) {
        if (lang == Lang::PowerShell && words.size() > 1 && words[0] == ".") {
            words.erase(words.begin());
        } else if (lang == Lang::Nu || lang == Lang::Cmd) {
            const size_t name = words[0].find_first_not_of(lang == Lang::Nu ? '^' : '@');
            if (name != kNone) words[0].erase(0, name);
            else if (words.size() > 1) words.erase(words.begin());  // @ echo off
        }
    }

    void add(ScannedCommand cmd, Lang lang) {
        if (scan.fill_in && may_set_any(cmd.words)) scan.sets_any = true;
        drop_mark(cmd.words, lang);
        const std::string first = cmd.words[0];
        if (lang == Lang::Fish && first == "function" && cmd.words.size() > 1) groups.back().function = cmd.words[1];
        cmd.joined_by = joined_by;
        cmd.groups = groups;
        cmd.unset = std::move(unset);
        unset.clear();
        cmd.shell = ctx;
        scan.out.push_back(std::move(cmd));
        commands_inside(without_wrappers(scan.out.back().words));
        if (in_list(lang == Lang::Fish ? "end" : lang == Lang::Posix ? "fi done" : "", first)) close("ku");
        else if (lang == Lang::Posix && first == "esac") close("c");
    }

    // Finds the commands inside one that starts another shell.
    void commands_inside(const std::vector<std::string>& w) {
        const std::string prog = program_of(w);
        auto start = [&](const char* kind, const std::string& text) {
            ShellContext shell = ctx;
            shell.kind = kind;
            nested(text, shell, true);
        };
        if (prog == "eval" || prog == "iex" || prog == "invoke-expression") {
            nested(joined(w, 1), ctx, false);
        } else if (prog == "fish" || prog == "nu") {
            for (size_t i = 1; i < w.size(); ++i) {
                const size_t eq = w[i].find('=');
                const std::string option = w[i].substr(0, eq);
                const bool letters = option.size() > 1 && option[0] == '-' && option[1] != '-';
                if (!(letters && option.back() == 'c') && !in_list("--command --commands", option)) continue;
                if (eq != kNone) start(prog.c_str(), w[i].substr(eq + 1));
                else if (i + 1 < w.size()) start(prog.c_str(), w[i + 1]);
                break;
            }
        } else if (in_list("bash sh zsh dash ksh gash", prog)) {
            // With -c, the first word that isn't an option is the text to run. Otherwise it is a file.
            bool has_text = false;
            size_t i = 1;
            for (; i < w.size() && w[i].size() > 1 && (w[i][0] == '-' || w[i][0] == '+'); ++i) {
                if (w[i][1] == '-') {
                    if (in_list("--rcfile --init-file", w[i])) ++i;
                    continue;
                }
                has_text = has_text || (w[i][0] == '-' && w[i].find('c') != kNone);
                if (w[i].back() == 'o' || w[i].back() == 'O') ++i;  // -eo pipefail
            }
            if (has_text && i < w.size()) start("bash", w[i]);
        } else if (prog == "powershell" || prog == "pwsh") {
            size_t i = 1;
            while (i < w.size() && w[i].starts_with('-') && !to_lower(w[i]).starts_with("-c")) {
                i += in_list("-executionpolicy -ep -ex -version -outputformat -inputformat -workingdirectory "
                             "-wd -windowstyle -w",
                             to_lower(w[i])) ? 2 : 1;
            }
            if (i < w.size() && w[i].starts_with('-')) ++i;
            if (i < w.size()) start("powershell", joined(w, i));
        } else if (prog == "cmd") {
            for (size_t i = 1; i < w.size(); ++i) {
                std::string low = to_lower(w[i]);
                if (low == "/c" || low == "/k" || low == "//c" || low == "//k") {
                    start("cmd", joined(w, i + 1));
                    break;
                }
            }
        } else if (prog == "wsl") {
            size_t i = 1;
            while (i < w.size() && w[i].starts_with('-')) {
                i += in_list("-d -u --distribution --user --cd", w[i]) ? 2 : 1;
            }
            ShellContext shell = ctx;
            shell.kind = "bash";
            shell.windows = false;
            shell.cwd.clear();
            shell.workspace_dir.clear();
            if (i < w.size()) nested(joined(w, i), shell, true);
        }
    }
};

// PowerShell takes curly quotes, long dashes and unusual blanks for the plain ones.
static std::string plain_punctuation(std::string_view s) {
    std::string out;
    for (size_t i = 0; i < s.size(); ++i) {
        std::string_view rest = s.substr(i);
        if (rest.starts_with("\xC2\xA0") || rest.starts_with("\xC2\x85")) {
            out.push_back(' ');
            i += 1;
        } else if (rest.starts_with("\xE2\x80") && rest.size() >= 3) {
            const unsigned char c = static_cast<unsigned char>(rest[2]);
            if (c >= 0x93 && c <= 0x95) out.push_back('-');
            else if (c >= 0x98 && c <= 0x9B) out.push_back('\'');
            else if (c >= 0x9C && c <= 0x9E) out.push_back('"');
            else if (c <= 0x8B || c == 0xA8 || c == 0xA9 || c == 0xAF) out.push_back(' ');
            else out.append(rest.substr(0, 3));
            i += 2;
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}

// * stands for anything here, also across slashes.
static bool wide_match(std::string_view p, std::string_view t) {
    size_t pi = 0, ti = 0, star = kNone, mark = 0;
    while (ti < t.size()) {
        if (pi < p.size() && p[pi] == '*') {
            star = pi++;
            mark = ti;
        } else if (pi < p.size() && (p[pi] == '?' || p[pi] == t[ti])) {
            ++pi;
            ++ti;
        } else if (star != kNone) {
            pi = star + 1;
            ti = ++mark;
        } else {
            return false;
        }
    }
    while (pi < p.size() && p[pi] == '*') ++pi;
    return pi == p.size();
}

}  // namespace shscan

std::vector<ScannedCommand> scan_shell_commands(std::string_view cmd, const ShellContext& ctx, bool fill_in) {
    std::vector<ScannedCommand> out;
    std::string text(cmd);
    if (shscan::lang_of(ctx) == shscan::Lang::PowerShell) text = shscan::plain_punctuation(text);
    int ids = 0;
    shscan::Scan scan{text, out, ids, ctx.windows, fill_in};
    const ScannedGroup whole{.id = ids++, .own_shell = true};
    (void)shscan::Scanner{scan, ctx, 0, {whole}}.run(text, 0, false);
    return out;
}

bool splits_plainly(std::string_view cmd, const ShellContext& ctx) {
    for (const char* odd : {"`", "$(", "${", "$'", "<(", ">(", "=(", "<<", "<#", "--%", "@'", "@\"", "\xC2", "\xE2"}) {
        if (cmd.find(odd) != std::string_view::npos) return false;
    }
    // Nushell has $"(command)" and r#'text'#.
    return ctx.kind != "nu" || (cmd.find("$\"") == std::string_view::npos && cmd.find("r#") == std::string_view::npos);
}

std::vector<std::string> without_wrappers(std::vector<std::string> words) {
    size_t i = 0;
    while (i < words.size()) {
        const std::string w = words[i];
        size_t eq = w.find('=');
        if (w.starts_with('$') || w.starts_with('[')) {  // PowerShell: $x = command
            const size_t at = eq == std::string::npos ? i + 1 : i;
            if (at >= words.size()) break;
            eq = words[at].find('=');
            if (eq == std::string::npos || (at > i && eq > 0 && !words[at].starts_with("+="))) break;
            words[at].erase(0, eq + 1);
            i = words[at].empty() ? at + 1 : at;
            continue;
        }
        if (eq != std::string::npos && eq > 0 && w[0] != '-' &&
            w.find_first_of("/\\.: ") > eq) {
            ++i;  // NAME=value
            continue;
        }
        const std::string prog = shscan::program_of({w});  // /usr/bin/env is env
        if (shscan::in_list("then do else elif if while until and or not begin ! { command builtin exec nohup setsid "
                            "winpty caffeinate call busybox time",
                            prog)) {
            ++i;
            continue;
        }
        // Programs that run the rest of their arguments, and which of their options take a value.
        static constexpr std::pair<const char*, const char*> kWrappers[] = {
            {"sudo", "-u -g -h -p -C -T -U -D -R -r -t"}, {"doas", "-u -C"}, {"env", "-u -C"},
            {"nice", "-n"}, {"ionice", "-c -n -p"}, {"timeout", "-s -k"}, {"stdbuf", "-i -o -e"},
            {"xargs", "-I -n -P -L -d -E -s -a"},
        };
        const char* with_value = nullptr;
        for (const auto& [name, options] : kWrappers) {
            if (prog == name) with_value = options;
        }
        if (with_value == nullptr) break;
        for (++i; i < words.size(); ++i) {
            const std::string& o = words[i];
            if (o.starts_with('-')) {
                if (shscan::in_list(with_value, o)) ++i;
                continue;
            }
            if (prog == "timeout" && !o.empty() && std::isdigit(static_cast<unsigned char>(o[0]))) continue;
            break;
        }
        if (i > words.size()) i = words.size();
    }
    return {words.begin() + static_cast<std::ptrdiff_t>(i), words.end()};
}

bool shell_pattern_hits(std::string_view pattern, std::string_view cmd, const ShellContext& ctx) {
    auto hit = [&](const std::string& text) {
        return shscan::wide_match(pattern, text) ||
               (ctx.windows && shscan::wide_match(to_lower(pattern), to_lower(text)));
    };
    if (hit(std::string(cmd)) || hit(trim(cmd))) return true;
    for (const ScannedCommand& c : scan_shell_commands(cmd, ctx)) {
        if (hit(c.source) || hit(shscan::joined(c.words, 0))) return true;
        std::vector<std::string> w = without_wrappers(c.words);
        if (w.empty()) continue;
        if (hit(shscan::joined(w, 0))) return true;
        // /usr/bin/git and git.exe are git.
        size_t slash = w[0].find_last_of("/\\");
        if (slash != std::string::npos) w[0] = w[0].substr(slash + 1);
        if (to_lower(w[0]).ends_with(".exe")) w[0].resize(w[0].size() - 4);
        if (hit(shscan::joined(w, 0))) return true;
    }
    return false;
}

}  // namespace proteus
