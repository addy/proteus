#include "hooks/claude_code.hpp"

#include "core/git_files.hpp"
#include "core/json_compact.hpp"
#include "core/process_util.hpp"
#include "core/text_regex.hpp"
#include "core/typos.hpp"
#include "hooks/hooks.hpp"
#include "security/path_policy.hpp"
#include "security/shell_scan.hpp"
#include "tools/tools.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <string_view>
#include <utility>
#include <vector>

namespace proteus {

namespace claude_code {

// --- JSON ---

// The fields of an object. The values are JSON.
using Fields = std::vector<std::pair<std::string, std::string>>;

static const std::string* find(const Fields& fields, std::string_view name) {
    for (const auto& [known, value] : fields) {
        if (known == name) return &value;
    }
    return nullptr;
}

static void put(Fields& fields, const std::string& name, std::string value) {
    for (auto& [known, old] : fields) {
        if (known != name) continue;
        old = std::move(value);
        return;
    }
    fields.emplace_back(name, std::move(value));
}

static void drop(Fields& fields, std::string_view name) {
    std::erase_if(fields, [&](const auto& field) { return field.first == name; });
}

static std::string json_of(yyjson_val* value) {
    size_t size = 0;
    char* text = yyjson_val_write(value, 0, &size);
    std::string out = text ? std::string(text, size) : "null";
    std::free(text);
    return out;
}

static Fields fields_of(yyjson_val* object) {
    Fields out;
    size_t i = 0, n = 0;
    yyjson_val* name = nullptr;
    yyjson_val* value = nullptr;
    yyjson_obj_foreach(object, i, n, name, value) {
        out.emplace_back(std::string(yyjson_get_str(name), yyjson_get_len(name)), json_of(value));
    }
    return out;
}

static Fields fields_of(const std::string* json) {
    yyjson_doc* doc = json ? yyjson_read(json->data(), json->size(), 0) : nullptr;
    Fields out = fields_of(yyjson_doc_get_root(doc));
    yyjson_doc_free(doc);
    return out;
}

static std::string object_of(const Fields& fields) {
    std::string out = "{";
    for (const auto& [name, value] : fields) out += (out.size() > 1 ? "," : "") + json_quoted(name) + ":" + value;
    return out + "}";
}

// "" if it isn't a text.
static std::string text_of(const std::string* json) {
    yyjson_doc* doc = json ? yyjson_read(json->data(), json->size(), 0) : nullptr;
    yyjson_val* value = yyjson_doc_get_root(doc);
    std::string out = yyjson_is_str(value) ? std::string(yyjson_get_str(value), yyjson_get_len(value)) : "";
    yyjson_doc_free(doc);
    return out;
}

// --- Tools ---

struct Parameter {
    const char* ours;
    const char* theirs;
};

struct Tool {
    const char* ours;
    const char* theirs;
    std::vector<Parameter> parameters;
};

// The tools that both have.
static const Tool* find_tool(std::string_view ours) {
    static const std::vector<Tool> tools{
        {"shell", "Bash", {{"command", "command"}, {"label", "description"}, {"timeout_ms", "timeout"}, {"background", "run_in_background"}}},
        {"read", "Read", {{"path", "file_path"}, {"offset", "offset"}, {"limit", "limit"}}},
        {"write", "Write", {{"path", "file_path"}, {"content", "content"}}},
        {"edit", "Edit", {{"path", "file_path"}, {"target", "old_string"}, {"replacement", "new_string"}, {"replace_all", "replace_all"}}},
        {"glob", "Glob", {{"pattern", "pattern"}, {"path", "path"}}},
        {"grep", "Grep", {{"pattern", "pattern"}, {"path", "path"}, {"glob", "glob"}, {"ignore_case", "-i"}, {"context", "-C"},
                          {"max_results", "head_limit"}, {"files_only", "output_mode"}}},
        {"web_fetch", "WebFetch", {{"url", "url"}}},
        {"subagent", "Agent", {{"prompt", "prompt"}, {"role", "subagent_type"}, {"model", "model"}, {"background", "run_in_background"}}},
    };
    const auto tool = std::find_if(tools.begin(), tools.end(), [&](const Tool& t) { return t.ours == ours; });
    return tool == tools.end() ? nullptr : &*tool;
}

// C:\a on Windows.
static std::string their_path(const std::string& path) {
    std::string out = native_path(path);
    if (process_is_windows_host() && !out.starts_with("/zip/")) std::replace(out.begin(), out.end(), '/', '\\');
    return out;
}

// The file that a tool opens for this path.
static std::string opened_file(const std::string& cwd, const std::string& path) {
    const std::string asked = resolve_workspace_path(cwd, path);
    const std::string plain = plain_path(process_is_windows_host() ? windows_plain_name(asked) : asked);
    // Behind a link, ".." is the folder around the one that the link leads to.
    const std::string real = real_path(asked).path;
    return same_path(real, real_path(plain).path) ? plain : real;
}

static std::string to_theirs(std::string_view name, const std::string& value, const std::string& cwd) {
    if (name == "output_mode") return value == "true" ? "\"files_with_matches\"" : "\"content\"";
    if (name != "file_path") return value;
    const std::string path = text_of(&value);
    return path.empty() ? value : json_quoted(their_path(opened_file(cwd, path)));
}

static std::string to_ours(std::string_view name, const std::string& value) {
    return name != "output_mode" ? value : value == "\"content\"" ? "false" : "true";
}

// The "edits" of a call with the names of the other side.
static std::string rename_edits(const std::string& edits, bool to_them) {
    yyjson_doc* doc = yyjson_read(edits.data(), edits.size(), 0);
    std::string out;
    size_t i = 0, n = 0;
    yyjson_val* edit = nullptr;
    yyjson_arr_foreach(yyjson_doc_get_root(doc), i, n, edit) {
        Fields fields = fields_of(edit);
        for (auto& [name, value] : fields) {
            for (const Parameter& p : find_tool("edit")->parameters) {
                if (name != (to_them ? p.ours : p.theirs)) continue;
                name = to_them ? p.theirs : p.ours;
                break;
            }
        }
        out += (out.empty() ? "" : ",") + (yyjson_is_obj(edit) ? object_of(fields) : json_of(edit));
    }
    yyjson_doc_free(doc);
    return "[" + out + "]";
}

// A call as both sides see it.
struct Call {
    std::string tool;                // "shell" or "mcp:github:create_issue"
    std::vector<std::string> names;  // in Claude Code, the best one first
    const Tool* known = nullptr;     // if its parameters have other names there
    Fields ours, theirs;             // the arguments
};

static Call call_of(const Fields& facts) {
    Call call;
    call.tool = text_of(find(facts, "tool"));
    call.known = find_tool(call.tool);
    call.ours = fields_of(find(facts, "input"));
    call.names = claude_code_tool_names(call.tool, text_of(find(facts, "shell")));
    if (!call.known) {
        call.theirs = call.ours;
        return call;
    }

    // Some arguments of ours have two forms. One is like theirs.
    Fields& ours = call.ours;
    if (call.tool == "shell" && !find(ours, "timeout_ms")) {
        const std::string* seconds = find(ours, "timeout");
        const std::string text = !seconds ? "" : seconds->starts_with('"') ? text_of(seconds) : *seconds;
        if (const double value = std::strtod(text.c_str(), nullptr); value > 0 && value <= 3600) {
            put(ours, "timeout_ms", std::to_string(static_cast<int64_t>(value * 1000 + 0.5)));
        }
    }
    if (find(ours, "timeout_ms")) drop(ours, "timeout");
    if (call.tool == "grep" && !find(ours, "files_only")) put(ours, "files_only", "false");
    const std::string* edits = call.tool == "edit" ? find(ours, "edits") : nullptr;
    std::string old_text, new_text;  // of all edits
    if (edits) {
        yyjson_doc* doc = yyjson_read(edits->data(), edits->size(), 0);
        yyjson_val* list = yyjson_doc_get_root(doc);
        if (yyjson_arr_size(list) == 1 && yyjson_is_obj(yyjson_arr_get_first(list))) {
            const Fields only = fields_of(yyjson_arr_get_first(list));
            drop(ours, "edits");
            edits = nullptr;
            // The tool looks at nothing else in there. So nothing else stands in for what it does look at, such as the path.
            for (const char* name : {"target", "replacement", "replace_all"}) {
                if (const std::string* value = find(only, name)) put(ours, name, *value);
            }
        }
        size_t i = 0, n = 0;
        yyjson_val* edit = nullptr;
        yyjson_arr_foreach(list, i, n, edit) {
            old_text += (i > 0 ? "\n" : "") + json_str(edit, "target");
            new_text += (i > 0 ? "\n" : "") + json_str(edit, "replacement");
        }
        yyjson_doc_free(doc);
    }

    const std::string cwd = text_of(find(facts, "cwd"));
    for (const auto& [name, value] : ours) {
        const Parameter* same = nullptr;
        bool taken = false;  // it means something else there
        for (const Parameter& p : call.known->parameters) {
            if (name == p.ours) same = &p;
            taken |= name == p.theirs;
        }
        if (same) call.theirs.emplace_back(same->theirs, to_theirs(same->theirs, value, cwd));
        else if (&value == edits) call.theirs.emplace_back(name, rename_edits(value, true));
        else if (!taken) call.theirs.emplace_back(name, value);
    }
    if (edits) {  // hooks that look at the text of an edit find all of it
        put(call.theirs, "old_string", json_quoted(old_text));
        put(call.theirs, "new_string", json_quoted(new_text));
    }
    return call;
}

// --- Which events a hook is about ---

// The first of `names` that the matcher is about. In a list, it can also have the name that Proteus uses.
static std::optional<std::string> match(const std::string& matcher, const std::vector<std::string>& names, const std::string& ours = "") {
    if (matcher.empty() || matcher == "*") return names.front();
    const bool is_list = std::all_of(matcher.begin(), matcher.end(), [](unsigned char c) {
        return std::isalnum(c) || std::string_view("_- ,|").find(static_cast<char>(c)) != std::string_view::npos;
    });
    if (is_list) {
        for (size_t at = 0; at <= matcher.size();) {
            const size_t end = std::min(matcher.find_first_of(",|", at), matcher.size());
            const std::string word = trim(std::string_view(matcher).substr(at, end - at));
            at = end + 1;
            if (word.empty()) continue;
            for (const std::string& name : names) {
                if (word == name) return name;
            }
            if (word == ours) return names.front();
        }
        return std::nullopt;
    }
    TextRegex regex;
    if (!regex.compile(matcher, false).ok()) return names.front();
    for (const std::string& name : names) {
        if (regex.find(name) || regex.end() != TextRegex::End::Complete) return name;
    }
    return std::nullopt;
}

// "Bash(git push *)" is about a tool and its argument, and "Bash" is about every call.
struct Condition {
    std::string tool, argument;
};

static std::optional<Condition> read_condition(const std::string& rule) {
    const std::string text = trim(rule);
    const size_t open = text.find('(');
    Condition out{text.substr(0, open), ""};
    if (open != std::string::npos) {
        if (!text.ends_with(')')) return std::nullopt;
        out.argument = text.substr(open + 1, text.size() - open - 2);
    }
    const bool named = !out.tool.empty() && std::all_of(out.tool.begin(), out.tool.end(), [](unsigned char c) {
        return std::isalnum(c) || std::string_view("_-*:.").find(static_cast<char>(c)) != std::string_view::npos;
    });
    return named ? std::optional(out) : std::nullopt;
}

static bool command_fits(std::string pattern, const std::string& command, const ShellContext& shell) {
    if (pattern.ends_with(":*")) pattern.replace(pattern.size() - 2, 2, " *");
    if (shell_pattern_hits(pattern, command, shell)) return true;
    // "git *" is also about git alone.
    const bool open_end = pattern.ends_with(" *") && pattern.find('*') == pattern.size() - 1;
    if (open_end && shell_pattern_hits(pattern.substr(0, pattern.size() - 2), command, shell)) return true;
    // Before a command runs, nobody knows what its variables stand for. So a hook for certain arguments has to look itself.
    const size_t space = pattern.find(' ');
    const bool about_arguments = space != std::string::npos && !(open_end && space == pattern.size() - 2);
    return about_arguments && command.find_first_of("$`") != std::string::npos;
}

// The rules for paths are those of .gitignore, with a few more beginnings.
static bool path_fits(std::string pattern, const std::string& file, const std::string& cwd, const std::string& project) {
    const auto plain = [](const std::string& path) {
        std::string out = fold_case(own_path(normalize_slashes(path)));
        while (out.ends_with('/')) out.pop_back();
        return out;
    };
    std::string folder = plain(cwd);
    if (pattern.size() > 1 && pattern[1] == ':') pattern = "/" + own_path(pattern);  // C:/a
    if (pattern.starts_with("//")) {
        folder.clear();
        pattern.erase(0, 1);
    } else if (pattern.starts_with("~/")) {
        const char* home = std::getenv(process_is_windows_host() ? "USERPROFILE" : "HOME");
        folder = plain(home ? home : "");
        pattern.erase(0, 1);
    } else if (pattern.starts_with('/')) {
        folder = plain(project);
    } else if (pattern.starts_with("./")) {
        pattern.erase(0, 2);
    }
    std::string path = plain(file);
    if (path.starts_with(folder + "/")) path.erase(0, folder.size() + 1);
    else if (pattern.find('/') < pattern.size() - 1) return false;

    const IgnoreRules rules(pattern);
    // What is about a folder is about everything in it.
    for (size_t end = path.find('/'); end != std::string::npos; end = path.find('/', end + 1)) {
        if (rules.ignore(path.substr(0, end), true).value_or(false)) return true;
    }
    return rules.ignore(path, false).value_or(false);
}

static bool condition_fits(const std::string& rule, const Call& call, const Fields& facts, const std::string& project) {
    const auto read = read_condition(rule);
    if (!read) return true;
    const auto& [tool, argument] = *read;
    const std::string& name = call.names.front();
    const bool named = tool == call.tool || std::find(call.names.begin(), call.names.end(), tool) != call.names.end() ||
                       (tool.starts_with("mcp__") && (fits_wildcards(tool, name) || name.starts_with(tool + "__")));
    if (!named) return false;
    if (argument.empty() || argument == "*") return true;

    const auto given = [&](const char* parameter) { return text_of(find(call.theirs, parameter)); };
    const std::string cwd = text_of(find(facts, "cwd"));
    if (call.tool == "shell") {
        return command_fits(argument, given("command"), {.kind = text_of(find(facts, "shell")), .workspace_dir = project, .cwd = cwd});
    }
    if (call.tool == "read" || call.tool == "write" || call.tool == "edit") return path_fits(argument, given("file_path"), cwd, project);
    if (call.tool == "glob" || call.tool == "grep") return fits_wildcards(argument, given("pattern"));
    if (call.tool == "subagent") return fits_wildcards(argument, given("subagent_type"));
    if (call.tool == "web_fetch" && argument.starts_with("domain:")) {
        std::string host = to_lower(given("url"));
        host.erase(0, host.find("://") == std::string::npos ? 0 : host.find("://") + 3);
        host = host.substr(0, host.find_first_of("/?#"));
        host.erase(0, host.rfind('@') + 1);
        host = host.substr(0, host.find(':'));
        return fits_wildcards(to_lower(argument.substr(7)), host);
    }
    return true;
}

// --- What came of a call ---

static std::string response_of(const Call& call, std::string_view output) {
    if (call.tool == "shell") {
        if (output.starts_with("exit_code: ")) output.remove_prefix(std::min(output.find('\n'), output.size() - 1) + 1);
        return object_of({{"stdout", json_quoted(output)}, {"stderr", "\"\""}, {"interrupted", "false"}, {"isImage", "false"}});
    }
    const std::string* file = find(call.theirs, "file_path");
    if (!file) return json_quoted(output);
    if (call.tool != "read") return object_of({{"filePath", *file}});
    return object_of({{"type", "\"text\""}, {"file", object_of({{"filePath", *file}, {"content", json_quoted(output)}})}});
}

static std::string error_of(const std::string& output) {
    const std::string_view code = "exit_code: ";
    if (!output.starts_with(code)) return output;
    const size_t end = output.find_first_not_of("-0123456789", code.size());
    const size_t line = std::min(output.find('\n'), output.size());
    return "Exit code " + output.substr(code.size(), end - code.size()) + output.substr(line);
}

}  // namespace claude_code

std::vector<std::string> claude_code_tool_names(const std::string& tool, const std::string& shell) {
    if (tool.starts_with("mcp:")) {
        const size_t colon = tool.find(':', 4);
        std::string name = "mcp__" + tool.substr(4, colon - 4) + "__" + (colon == std::string::npos ? "" : tool.substr(colon + 1));
        for (char& c : name) c = std::isalnum(static_cast<unsigned char>(c)) || c == '-' ? c : '_';
        return {name};
    }
    const claude_code::Tool* known = claude_code::find_tool(tool);
    // Hooks for Bash are about all commands, because Proteus has one tool for them.
    if (tool == "shell" && (shell == "powershell" || shell == "pwsh")) return {"PowerShell", "Bash"};
    if (tool == "subagent") return {"Agent", "Task"};  // the older name
    return {known ? known->theirs : tool};
}

std::string matcher_mistake(const ShellHookSpec& hook, const std::set<std::string>& tools) {
    if (hook.event != HookEvent::PreToolUse && hook.event != HookEvent::PostToolUse) return "";
    // Those of the hook's own format first, for suggestions
    std::vector<std::string> names;
    for (const std::string& tool : tools) {
        for (const char* shell : {"bash", "powershell"}) {
            for (std::string& name : claude_code_tool_names(tool, shell)) {
                if (name != tool) names.push_back(std::move(name));
            }
        }
    }
    names.insert(hook.claude_code ? names.end() : names.begin(), tools.begin(), tools.end());
    const auto suggestion = [&](std::string_view text) {
        const auto in_name = [](unsigned char c) { return std::isalnum(c) || c == '_'; };
        const auto start = std::find_if(text.begin(), text.end(), in_name);
        return closest_word(std::string(start, std::find_if_not(start, text.end(), in_name)), names);
    };
    // A pattern with this beginning may be about a tool that isn't known yet.
    const auto may_come = [](std::string_view start) {
        for (const std::string_view other : {"mcp", "promoted:"}) {
            if (start.starts_with(other) || other.starts_with(start)) return true;
        }
        return false;
    };
    const auto meant = [](const std::string& name) { return name.empty() ? "" : " Did you mean \"" + name + "\"?"; };
    const std::string never = ", so this hook never runs.";

    if (const auto rule = claude_code::read_condition(hook.condition); rule && !rule->tool.starts_with("mcp") && std::find(names.begin(), names.end(), rule->tool) == names.end()) {
        return "Its \"if\" is about a tool that isn't there" + never + meant(suggestion(rule->tool));
    }
    const std::string& matcher = hook.matcher;
    if (matcher.empty() || matcher == "*") return "";
    const bool is_list = !hook.claude_code || std::all_of(matcher.begin(), matcher.end(), [](unsigned char c) {
        return std::isalnum(c) || std::string_view("_- ,|").find(static_cast<char>(c)) != std::string_view::npos;
    });
    if (!is_list) {
        if (std::any_of(names.begin(), names.end(), [&](const std::string& name) { return claude_code::match(matcher, {name}).has_value(); })) return "";
        const std::string name = suggestion(matcher);
        const bool whole = matcher.starts_with('^') && matcher.size() > 1 && std::isalnum(static_cast<unsigned char>(matcher[1]));
        if (matcher.find("mcp") != std::string::npos || (name.empty() && !whole)) return "";
        return "Its \"matcher\" fits no tool" + never + meant(name) + (matcher.ends_with(')') && !name.empty() ? " A rule for arguments, such as \"Bash(git *)\", belongs in \"if\"." : "");
    }
    bool any = false;
    std::string misspelled;
    for (size_t at = 0; at <= matcher.size();) {
        const size_t end = std::min(matcher.find_first_of(hook.claude_code ? ",|" : "|", at), matcher.size());
        const std::string word = trim(std::string_view(matcher).substr(at, end - at));
        at = end + 1;
        if (word.empty()) continue;
        const bool fits = std::any_of(names.begin(), names.end(), [&](const std::string& name) { return hook.claude_code ? word == name : glob_match(word, name); });
        const size_t start = std::min(word.find_first_of("*?["), word.size());
        if (fits || (start < word.size() ? may_come(word.substr(0, start)) : word.starts_with("mcp") || word.starts_with("promoted:"))) any = true;
        else if (misspelled.empty()) misspelled = suggestion(word);
    }
    if (!any) return "Its \"matcher\" fits no tool" + never + meant(misspelled);
    return misspelled.empty() ? "" : "Its \"matcher\" has a name that no tool has." + meant(misspelled);
}

bool is_hook_condition(const std::string& rule) { return claude_code::read_condition(rule).has_value(); }

bool claude_code_matches(const ShellHookSpec& hook, const std::string& tool, const std::string& shell) {
    return claude_code::match(hook.matcher, claude_code_tool_names(tool, shell), tool).has_value();
}

std::optional<std::string> claude_code_input(const ShellHookSpec& hook, const std::string& payload,
                                             const std::string& subject, const std::string& project) {
    using namespace claude_code;
    Fields facts = fields_of(&payload);
    const auto text = [&](const char* name) { return text_of(find(facts, name)); };
    // Any value for a field that Claude Code always has.
    const auto value = [&](const char* name, const std::string& other) { return find(facts, name) ? *find(facts, name) : other; };
    const auto is_about = [&](const std::string& what) { return match(hook.matcher, {what}).has_value(); };

    if (find(facts, "agent_id")) put(facts, "agent_type", json_quoted(text("agent_type").empty() ? "general-purpose" : text("agent_type")));
    Fields input{{"session_id", value("session_id", "\"\"")},
                 {"transcript_path", "\"\""},
                 {"cwd", json_quoted(their_path(text("cwd").empty() ? project : text("cwd")))},
                 {"permission_mode", text("permission_mode") == "yolo" ? "\"bypassPermissions\"" : "\"default\""},
                 {"hook_event_name", json_quoted(hook.event_name)}};
    for (const char* name : {"model", "agent_id", "agent_type"}) {
        if (find(facts, name)) put(input, name, *find(facts, name));
    }

    switch (hook.event) {
        case HookEvent::PreToolUse:
        case HookEvent::PostToolUse: {
            const Call call = call_of(facts);
            const auto name = match(hook.matcher, call.names, call.tool);
            if (!name || (!hook.condition.empty() && !condition_fits(hook.condition, call, facts, project))) return std::nullopt;
            put(input, "tool_name", json_quoted(*name));
            put(input, "tool_input", object_of(call.theirs));
            put(input, "tool_use_id", value("tool_use_id", "\"\""));
            if (call.tool.starts_with("mcp:")) {
                put(input, "mcp_server", object_of({{"name", json_quoted(call.tool.substr(4, call.tool.find(':', 4) - 4))}}));
            }
            if (hook.event == HookEvent::PreToolUse) break;
            if (const std::string* failed = find(facts, "isError"); failed && *failed == "true") {
                put(input, "error", json_quoted(error_of(text("output"))));
                put(input, "is_interrupt", "false");
            } else {
                put(input, "tool_response", response_of(call, text("output")));
            }
            break;
        }
        case HookEvent::PrePrompt:
            put(input, "prompt", value("prompt", "\"\""));
            break;
        case HookEvent::TurnEnd:
            if (find(facts, "agent_id") && !is_about(text("agent_type"))) return std::nullopt;
            put(input, "stop_hook_active", value("stop_hook_active", "false"));
            put(input, "last_assistant_message", value("output", "\"\""));
            break;
        case HookEvent::SessionStart:
            if (!is_about(text("source"))) return std::nullopt;
            put(input, "source", value("source", "\"startup\""));
            break;
        case HookEvent::SessionEnd:
            if (!is_about(text("reason"))) return std::nullopt;
            put(input, "reason", value("reason", "\"other\""));
            break;
        case HookEvent::PreCompact:
            if (!is_about(text("trigger"))) return std::nullopt;
            put(input, "trigger", value("trigger", "\"manual\""));
            put(input, "custom_instructions", value("custom_instructions", "null"));
            break;
        case HookEvent::SubagentStart:
            if (!is_about(text("agent_type"))) return std::nullopt;
            break;
        case HookEvent::McpElicitation: {
            const Fields asked = fields_of(find(facts, "input"));
            const std::string* server = find(asked, "server");
            if (!is_about(text_of(server))) return std::nullopt;
            put(input, "mcp_server_name", server ? *server : "\"\"");
            for (const char* name : {"message", "requested_schema"}) {
                if (find(asked, name)) put(input, name, *find(asked, name));
            }
            put(input, "mode", "\"form\"");
            break;
        }
        default:  // Claude Code has nothing like these
            if (!is_about(subject)) return std::nullopt;
            for (const auto& [name, fact] : facts) {
                if (!find(input, name)) put(input, name, fact);
            }
            break;
    }
    return object_of(input);
}

Result<std::string> claude_code_args(const std::string& payload, const std::string& updated_input) {
    using namespace claude_code;
    const Call call = call_of(fields_of(&payload));
    if (!call.known) return Result<std::string>::Ok(updated_input);
    const Fields updated = fields_of(&updated_input);
    Fields args = call.ours;
    for (const auto& [name, value] : updated) {
        const std::string* before = find(call.theirs, name);
        if (before && *before == value) continue;
        if (name == "edits") {
            put(args, name, rename_edits(value, false));
            continue;
        }
        if (find(call.ours, "edits") && (name == "old_string" || name == "new_string")) {
            return Result<std::string>::Err("it has another \"" + name + "\", but this call has several edits, and each has its own");
        }
        const auto& all = call.known->parameters;
        const auto same = std::find_if(all.begin(), all.end(), [&](const Parameter& p) { return p.theirs == name; });
        if (same == all.end()) put(args, name, value);
        else put(args, same->ours, to_ours(name, value));
    }
    for (const Parameter& p : call.known->parameters) {
        if (find(call.theirs, p.theirs) && !find(updated, p.theirs)) drop(args, p.ours);
    }
    return Result<std::string>::Ok(object_of(args));
}

std::string claude_code_output(const std::string& json) {
    yyjson_doc* doc = yyjson_read(json.data(), json.size(), 0);
    yyjson_val* root = yyjson_doc_get_root(doc);
    // A text, the output of a command, a file, or the blocks of an MCP tool.
    std::string out;
    yyjson_val* blocks = yyjson_is_arr(root) ? root : yyjson_obj_get(root, "content");
    if (yyjson_is_str(root)) {
        out.assign(yyjson_get_str(root), yyjson_get_len(root));
    } else if (yyjson_obj_get(root, "stdout") || yyjson_obj_get(root, "stderr")) {
        out = json_str(root, "stdout");
        const std::string errors = json_str(root, "stderr");
        if (!errors.empty()) out += (out.empty() || out.ends_with('\n') ? "" : "\n") + errors;
    } else if (yyjson_is_str(yyjson_obj_get(yyjson_obj_get(root, "file"), "content"))) {
        out = json_str(yyjson_obj_get(root, "file"), "content");
    } else if (yyjson_is_arr(blocks)) {
        size_t i = 0, n = 0;
        yyjson_val* block = nullptr;
        yyjson_arr_foreach(blocks, i, n, block) {
            const std::string text = json_str(block, "text");
            if (!text.empty()) out += (out.empty() ? "" : "\n") + text;
        }
    } else {
        out = json;
    }
    yyjson_doc_free(doc);
    return out;
}

}  // namespace proteus
