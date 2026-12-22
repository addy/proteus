#include "security/approval_rules.hpp"

#include "core/json_compact.hpp"
#include "security/path_policy.hpp"
#include "security/permissions.hpp"
#include "security/shell_command.hpp"

#include <cctype>
#include <cstring>
#include <utility>

namespace proteus {

namespace apprule {

using Kind = ApprovalRule::Kind;

static constexpr std::pair<Kind, const char*> kKindNames[] = {
    {Kind::Words, "words"},   {Kind::Command, "command"},     {Kind::Text, "text"},
    {Kind::Workspace, "workspace"}, {Kind::File, "file"},     {Kind::Folder, "folder"},
    {Kind::Site, "site"},     {Kind::Target, "target"},       {Kind::Resources, "resources"},
    {Kind::Tool, "tool"},
};

static bool one_of(const char* list, std::string_view word) {
    if (word.empty()) return false;
    std::string_view l(list);
    for (size_t p = l.find(word); p != std::string_view::npos; p = l.find(word, p + 1)) {
        size_t e = p + word.size();
        if ((p == 0 || l[p - 1] == ' ') && (e == l.size() || l[e] == ' ')) return true;
    }
    return false;
}

static std::string join(const std::vector<std::string>& v) {
    std::string out;
    for (const auto& s : v) out += (out.empty() ? "" : " ") + s;
    return out;
}

// --- Shell ---

// Programs that take their real command as the next word or two.
struct Known {
    const char* names;
    int words;           // how many words after the program say what it does
    const char* deeper;  // these need one word more
    const char* exact;   // these run something else or change settings: no shorter rule than the
                         // whole command
};

static constexpr Known kKnown[] = {
    {"git", 1, "stash worktree remote",
     "config submodule bisect filter-branch difftool mergetool rebase credential"},
    {"npm pnpm yarn bun", 1, "run run-script", "exec x dlx create init config set pkg link"},
    {"cargo dotnet mix swift flutter dart zig", 1, "", "exec tool"},
    {"go", 1, "mod work", "run tool env"},
    {"deno", 1, "task", "run eval"},
    {"docker podman", 1, "compose image container volume network", "run exec"},
    {"docker-compose", 1, "", "run exec"},
    {"kubectl helm terraform tofu", 1, "",
     "exec run delete apply destroy patch edit cp uninstall"},
    {"make gmake just ninja task rake", 1, "", ""},
    {"gradle gradlew mvn mvnw bazel bazelisk", 1, "", "run"},
    {"pip pip3 uv poetry pipenv conda bundle gem composer", 1, "", "run config exec"},
    {"gh", 2, "", "api alias extension auth secret config"},
    {"brew apt apt-get dnf pacman", 1, "", ""},
    {"pytest jest vitest eslint prettier tsc mypy ruff black isort flake8 pylint clang-format "
     "clang-tidy shellcheck gofmt goimports golangci-lint rustfmt ctest phpunit rspec tox nox "
     "mkdir touch",
     0, "", ""},
};

static const char* kInterpreters = "python python3 py node ruby perl php tsx ts-node bash sh zsh";

// These run the command that follows, so that command has to identify itself.
static size_t runs_next(const std::vector<std::string>& w, const std::string& base) {
    if (one_of("npx bunx pnpx uvx", base)) return 1;
    if (w.size() > 1 && w[1] == "run" && one_of("uv poetry pipenv conda", base)) return 2;
    return 0;
}

static bool plain_word(std::string_view w) {
    if (w.empty() || w[0] == '-') return false;
    for (char c : w) {
        if (!std::isalnum(static_cast<unsigned char>(c)) && !std::strchr("_./:@+-", c)) return false;
    }
    return true;
}

static std::string base_name(std::string_view program, bool windows) {
    std::string n = windows ? to_lower(program) : std::string(program);
    size_t slash = n.find_last_of(windows ? "/\\" : "/");
    if (slash != std::string::npos) n = n.substr(slash + 1);
    if (windows) {
        for (const char* ext : {".exe", ".cmd", ".bat"}) {
            if (n.ends_with(ext)) n.resize(n.size() - 4);
        }
    }
    return n;
}

static bool same_program(const std::string& a, const std::string& b, bool windows) {
    if (a == b) return true;
    if (!windows) return false;
    auto key = [](const std::string& s) {
        std::string k = normalize_slashes(to_lower(s));
        for (const char* ext : {".exe", ".cmd", ".bat"}) {
            if (k.ends_with(ext)) k.resize(k.size() - 4);
        }
        return k;
    };
    return key(a) == key(b);
}

// How many words at the start of a command identify it; 0 if only the whole command does.
static size_t identifying_words(const std::vector<std::string>& w, bool windows) {
    auto have = [&](size_t n) {
        if (w.size() < n) return false;
        for (size_t i = 1; i < n; ++i) {
            if (!plain_word(w[i])) return false;
        }
        return true;
    };
    std::string_view prog = w[0];
    const bool has_folder = prog.find_first_of(windows ? "/\\" : "/") != std::string_view::npos;
    std::string base = base_name(prog, windows);

    if (one_of(kInterpreters, base)) {
        if (w.size() >= 3 && w[1] == "-m" && base.starts_with("py") && plain_word(w[2])) {
            if (w[2] != "pip") return 3;
            return w.size() >= 4 && plain_word(w[3]) ? 4 : 0;
        }
        return have(2) ? 2 : 0;  // a script
    }
    if (size_t own = runs_next(w, base); own > 0) {
        if (w.size() <= own || !plain_word(w[own])) return 0;
        size_t n = identifying_words({w.begin() + static_cast<std::ptrdiff_t>(own), w.end()}, windows);
        return n > 0 ? own + n : 0;
    }
    if (base == "cmake") return w.size() >= 2 && w[1] == "--build" ? 2 : 0;
    for (const Known& k : kKnown) {
        if (!one_of(k.names, base)) continue;
        size_t n = static_cast<size_t>(k.words) + 1;
        if (n >= 2 && !have(2)) return 0;
        if (n >= 2 && one_of(k.exact, w[1])) return 0;
        if (n == 2 && one_of(k.deeper, w[1])) n = 3;
        if (!have(n)) return 0;
        if (n == 3 && one_of(k.exact, w[2])) return 0;
        // `yarn node` would stand for any code.
        if (n >= 2 && one_of(kInterpreters, w[n - 1])) return 0;
        return n;
    }
    // A script or program that belongs to the project.
    std::string p = windows ? normalize_slashes(std::string(prog)) : std::string(prog);
    if (has_folder && p[0] != '/' && p[0] != '~' && p.find("..") == std::string::npos &&
        !(p.size() > 1 && p[1] == ':') && plain_word(p)) {
        return 1;
    }
    return 0;
}

// Words that name a file mean something else in another folder.
static bool names_local_file(const std::vector<std::string>& words) {
    for (const auto& w : words) {
        if (w.find_first_of("/\\") != std::string::npos) return true;
        for (const char* ext : {".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".php", ".sh"}) {
            if (w.ends_with(ext)) return true;
        }
    }
    return false;
}

static bool step_covered(const ApprovalRule& r, const ShellStep& step, bool windows) {
    if (r.value.empty() || step.words.size() < r.value.size() || !step.in_project) return false;
    if (!same_program(r.value[0], step.words[0], windows)) return false;
    for (size_t i = 1; i < r.value.size(); ++i) {
        if (r.value[i] != step.words[i]) return false;
    }
    if (r.kind == Kind::Command) return step.words.size() == r.value.size() && step.at_home;
    return step.at_home || !names_local_file(r.value);
}

// Where the command runs, below the workspace; nothing if that is outside it.
static std::optional<std::string> folder_in_project(const PermissionRequest& req) {
    if (req.shell.cwd.empty()) return "";
    std::string ws = real_path(req.shell.workspace_dir).path;
    std::string cwd = real_path(req.shell.cwd).path;
    if (!path_within(ws, cwd)) return std::nullopt;
    return path_below(ws, cwd);
}

static ApprovalRule text_rule(const PermissionRequest& req, const std::string& folder) {
    return {0, req.tool_name, Kind::Text, {shell_syntax_name(req.shell), folder, trim(req.target)}};
}

static bool shell_covered(const std::vector<ApprovalRule>& rules, const PermissionRequest& req) {
    std::optional<std::string> folder = folder_in_project(req);
    if (!folder) return false;
    const ApprovalRule text = text_rule(req, *folder);
    bool any_words = false;
    for (const auto& r : rules) {
        if (r.tool != req.tool_name) continue;
        if (r.kind == Kind::Text && r.value == text.value) return true;
        any_words = any_words || r.kind == Kind::Words || r.kind == Kind::Command;
    }
    if (!any_words) return false;
    ShellSteps chain = shell_command_steps(req.target, req.shell);
    if (!chain.understood) return false;
    bool used = false;
    for (const ShellStep& step : chain.steps) {
        bool covered = false;
        for (const auto& r : rules) {
            if (r.tool != req.tool_name || (r.kind != Kind::Words && r.kind != Kind::Command)) continue;
            if (step_covered(r, step, req.shell.windows)) {
                covered = true;
                break;
            }
        }
        if (!covered && !step.readonly) return false;
        used = used || covered;
    }
    return used;
}

static std::vector<ApprovalRule> shell_rules(const PermissionRequest& req) {
    std::optional<std::string> folder = folder_in_project(req);
    if (!folder || trim(req.target).empty()) return {};
    std::vector<ApprovalRule> whole{text_rule(req, *folder)};

    ShellSteps chain = shell_command_steps(req.target, req.shell);
    if (!chain.understood) return whole;
    bool all_read = true;
    for (const ShellStep& s : chain.steps) all_read = all_read && s.readonly;
    std::vector<ApprovalRule> out;
    for (const ShellStep& s : chain.steps) {
        if (s.changes_folder || (s.readonly && !all_read)) continue;
        size_t n = identifying_words(s.words, req.shell.windows);
        ApprovalRule r{0, req.tool_name, n > 0 ? Kind::Words : Kind::Command, s.words};
        if (n > 0) r.value.resize(n);
        bool known = false;
        for (const auto& o : out) known = known || same_rule(o, r);
        if (!known) out.push_back(std::move(r));
    }
    // Never offer rules that wouldn't cover what is being approved, or too many to read.
    if (out.empty() || out.size() > 3 || !shell_covered(out, req)) return whole;
    return out;
}

// --- Other tools ---

static std::string site_of(std::string_view url) {
    size_t s = url.find("://");
    if (s == std::string_view::npos) return "";
    std::string scheme = to_lower(url.substr(0, s));
    if (scheme != "http" && scheme != "https") return "";
    std::string_view rest = url.substr(s + 3);
    std::string host = to_lower(rest.substr(0, rest.find_first_of("/?#")));
    if (host.empty()) return "";
    // Anything unusual, such as a user name or a backslash, could be read as another host.
    for (char c : host) {
        if (!std::isalnum(static_cast<unsigned char>(c)) && !std::strchr(".-:[]", c)) return "";
    }
    return scheme + "://" + host;
}

static bool is_mcp_resource(const PermissionRequest& req) {
    const std::string& t = req.tool_name;
    if (!t.starts_with("mcp:") || !t.ends_with(":resource")) return false;
    // A tool that is called "resource" has the target "<server>/resource"; a resource has a URI.
    std::string server = t.substr(4, t.size() - 4 - std::strlen(":resource"));
    return req.target != server + "/resource" && req.target.find(':') != std::string::npos;
}

static bool bound_to_target(std::string_view tool) {
    return tool == "tool:promote" || tool == "verify_script" || tool == "watch" ||
           tool == "watch:auto_turn" || tool.starts_with("promoted:") || tool.starts_with("mcp:") ||
           tool.starts_with("mcp_sampling:");
}

// Files in the workspace that a rule for all of them covers. Changes to Git's own folder are left out: git
// runs the programs that .git/config names, even for `git status`.
static bool is_workspace_file(const PermissionRequest& req) {
    if (req.file.secret || !path_within(req.file.workspace, req.target)) return false;
    if (req.tool_name != "write" && req.tool_name != "edit") return true;
    const std::string below = path_below(req.file.workspace, req.target);
    return ("/" + (paths_ignore_case() ? to_lower(below) : below) + "/").find("/.git/") == std::string::npos;
}

static bool other_covered(const ApprovalRule& r, const PermissionRequest& req) {
    switch (r.kind) {
        case Kind::Workspace:
            return req.file.resolved && req.file.certain && is_workspace_file(req);
        case Kind::File:
            return req.file.resolved && req.file.certain && r.value.size() == 1 &&
                   same_path(r.value[0], req.target);
        case Kind::Folder:
            // Searching a folder passes over secret files, so naming one there is another question,
            // unless the folder itself is on the list.
            return req.file.resolved && req.file.certain && r.value.size() == 1 &&
                   path_within(r.value[0], req.target) &&
                   (!req.file.secret ||
                    is_sensitive_secret_path(path_below(req.file.workspace, r.value[0])));
        case Kind::Site:
            return r.value.size() == 1 && !r.value[0].empty() && r.value[0] == site_of(req.target);
        case Kind::Target:
            return r.value.size() == 1 && r.value[0] == req.target && !is_mcp_resource(req);
        case Kind::Resources:
            return is_mcp_resource(req);
        case Kind::Tool:
            return true;
        default:
            return false;
    }
}

// --- Projects ---

static bool points_back(const GitPlace& git) {
    // The main repository keeps a note of where each linked worktree is.
    std::string back = read_first_line(join_path(git.git_dir, "gitdir"));
    if (back.empty()) return false;
    if (!back.starts_with('/') && back.find(':') == std::string::npos) back = join_path(git.git_dir, back);
    return same_path(real_path(back).path, real_path(join_path(git.top, ".git")).path);
}

}  // namespace apprule

bool same_rule(const ApprovalRule& a, const ApprovalRule& b) {
    return a.tool == b.tool && a.kind == b.kind && a.value == b.value;
}

std::vector<ApprovalRule> rules_for_request(const PermissionRequest& req) {
    using Kind = ApprovalRule::Kind;
    const std::string& tool = req.tool_name;
    if (tool == "shell") return apprule::shell_rules(req);
    if (req.file.resolved) {
        if (!req.file.certain) return {};
        if (apprule::is_workspace_file(req)) return {{0, tool, Kind::Workspace, {}}};
        const bool folder = tool == "glob" || tool == "grep";
        return {{0, tool, folder ? Kind::Folder : Kind::File, {req.target}}};
    }
    if (tool == "web_fetch") {
        std::string site = apprule::site_of(req.target);
        if (site.empty()) return {};
        return {{0, tool, Kind::Site, {std::move(site)}}};
    }
    if (apprule::is_mcp_resource(req)) return {{0, tool, Kind::Resources, {}}};
    if (apprule::bound_to_target(tool)) return {{0, tool, Kind::Target, {req.target}}};
    return {{0, tool, Kind::Tool, {}}};
}

bool rules_cover(const std::vector<ApprovalRule>& rules, const PermissionRequest& req) {
    if (rules.empty()) return false;
    if (req.tool_name == "shell") return apprule::shell_covered(rules, req);
    for (const auto& r : rules) {
        if (r.tool == req.tool_name && apprule::other_covered(r, req)) return true;
    }
    return false;
}

std::string describe_rule(const ApprovalRule& r) {
    using Kind = ApprovalRule::Kind;
    auto first = [&] { return r.value.empty() ? std::string() : r.value[0]; };
    std::string action = r.tool == "read"    ? "read"
                         : r.tool == "write" ? "write"
                         : r.tool == "edit"  ? "edit"
                         : r.tool == "glob"  ? "list files in"
                         : r.tool == "grep"  ? "search in"
                                             : r.tool;
    switch (r.kind) {
        case Kind::Words: return apprule::join(r.value) + " …";
        case Kind::Command: return apprule::join(r.value);
        case Kind::Text:
            if (r.value.size() != 3) return "";
            return r.value[2] + (r.value[1].empty() ? "" : "  (in " + r.value[1] + ")");
        case Kind::Workspace:
            return action + (r.tool == "glob" || r.tool == "grep" ? " the workspace"
                                                                  : " files in the workspace");
        case Kind::File:
        case Kind::Folder: return action + " " + first();
        case Kind::Site: return "fetch from " + first();
        case Kind::Resources:
            return "read resources from " + r.tool.substr(4, r.tool.size() - 4 - std::strlen(":resource"));
        case Kind::Target:
            if (r.tool.starts_with("mcp:")) {
                size_t c = r.tool.find(':', 4);
                if (c != std::string::npos) {
                    return "use " + r.tool.substr(c + 1) + " of " + r.tool.substr(4, c - 4);
                }
            }
            return r.tool + " " + first();
        case Kind::Tool:
            if (r.tool == "code_exec") return "run Code Mode scripts";
            if (r.tool == "subagent") return "start subagents";
            return "use " + r.tool;
    }
    return "";
}

std::string describe_rules(const std::vector<ApprovalRule>& rules) {
    std::string out;
    for (size_t i = 0; i < rules.size(); ++i) {
        if (i > 0) out += i + 1 == rules.size() ? " and " : ", ";
        out += describe_rule(rules[i]);
    }
    return out;
}

std::string encode_rule_target(const ApprovalRule& rule) {
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* arr = yyjson_mut_arr(doc);
    yyjson_mut_doc_set_root(doc, arr);
    for (const auto& [kind, name] : apprule::kKindNames) {
        if (kind == rule.kind) (void)yyjson_mut_arr_add_str(doc, arr, name);
    }
    for (const auto& v : rule.value) (void)yyjson_mut_arr_add_str(doc, arr, v.c_str());
    std::string out = "v2:" + serialize_mut(doc);
    yyjson_mut_doc_free(doc);
    return out;
}

std::optional<ApprovalRule> decode_rule(const std::string& tool, const std::string& target_pattern) {
    if (!target_pattern.starts_with("v2:")) return std::nullopt;
    yyjson_doc* doc = yyjson_read(target_pattern.data() + 3, target_pattern.size() - 3, 0);
    if (!doc) return std::nullopt;
    ApprovalRule r;
    r.tool = tool;
    bool known = false;
    size_t i = 0, n = 0;
    yyjson_val* v = nullptr;
    yyjson_arr_foreach(yyjson_doc_get_root(doc), i, n, v) {
        const char* s = yyjson_is_str(v) ? yyjson_get_str(v) : "";
        if (i > 0) {
            r.value.emplace_back(s);
            continue;
        }
        for (const auto& [kind, name] : apprule::kKindNames) {
            if (std::strcmp(name, s) == 0) {
                r.kind = kind;
                known = true;
            }
        }
    }
    yyjson_doc_free(doc);
    if (!known) return std::nullopt;
    return r;
}

std::string project_key(const std::string& workspace_dir) {
    std::string ws = real_path(workspace_dir).path;
    GitPlace git = find_git(ws);
    std::string common = git.git_dir.empty() ? "" : read_first_line(join_path(git.git_dir, "commondir"));
    if (!common.empty() && apprule::points_back(git)) {
        if (!common.starts_with('/') && common.find(':') == std::string::npos) {
            common = join_path(git.git_dir, common);
        }
        common = real_path(common).path;
        if (common.ends_with("/.git")) {
            std::string main_folder = common.substr(0, common.size() - 5);
            std::string rel = path_below(real_path(git.top).path, ws);
            ws = rel.empty() ? main_folder : join_path(main_folder, rel);
        }
    }
    return path_key(ws);
}

}  // namespace proteus
