#include "hooks/hooks.hpp"

#include "core/json_file.hpp"
#include "core/lock_unless.hpp"
#include "core/process_util.hpp"
#include "core/program.hpp"
#include "core/text_regex.hpp"
#include "core/thread_stack.hpp"
#include "core/utf8.hpp"
#include "hooks/claude_code.hpp"
#include "js/code_mode.hpp"

#include "js/js_memory.hpp"
#include "js/script_clock.hpp"
#include "js/script_engine.hpp"
#include "llm/provider_auth.hpp"
#include "llm/retry.hpp"
#include "quickjs.h"
#include "security/permissions.hpp"
#include "security/project_trust.hpp"
#include "store/store.hpp"
#include "core/json_compact.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <utility>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#endif

extern char** environ;

namespace proteus {

const char* hook_event_name(HookEvent ev) {
    switch (ev) {
        case HookEvent::SessionStart:   return "SessionStart";
        case HookEvent::SessionEnd:     return "SessionEnd";
        case HookEvent::PrePrompt:      return "PrePrompt";
        case HookEvent::PreToolUse:     return "PreToolUse";
        case HookEvent::PostToolUse:    return "PostToolUse";
        case HookEvent::PreCompact:     return "PreCompact";
        case HookEvent::TurnEnd:        return "TurnEnd";
        case HookEvent::McpSampling:    return "McpSampling";
        case HookEvent::McpElicitation: return "McpElicitation";
        case HookEvent::SubagentStart:   return "SubagentStart";
        case HookEvent::SubagentEnd:     return "SubagentEnd";
        case HookEvent::BackgroundEvent: return "BackgroundEvent";
    }
    return "Unknown";
}

// Claude Code's names for events that Proteus has, too.
static const std::vector<std::pair<const char*, HookEventName>>& hook_names_of_claude_code() {
    static const std::vector<std::pair<const char*, HookEventName>> names{
        {"UserPromptSubmit", {HookEvent::PrePrompt, HookMoment::MainAgent}},
        {"PostToolUseFailure", {HookEvent::PostToolUse, HookMoment::AfterFailure}},
        {"Stop", {HookEvent::TurnEnd, HookMoment::MainAgent}},
        {"SubagentStop", {HookEvent::TurnEnd, HookMoment::Subagent}},
        {"Elicitation", {HookEvent::McpElicitation}},
    };
    return names;
}

std::optional<HookEventName> find_hook_event(std::string_view name, bool claude_code) {
    for (const auto& [theirs, meaning] : hook_names_of_claude_code()) {
        if (name == theirs) return meaning;
    }
    for (int i = 0; i <= static_cast<int>(kLastHookEvent); ++i) {
        const HookEvent event = static_cast<HookEvent>(i);
        if (name != hook_event_name(event)) continue;
        HookMoment moment = HookMoment::Always;
        if (claude_code && event == HookEvent::PostToolUse) moment = HookMoment::AfterSuccess;
        if (claude_code && (event == HookEvent::SessionStart || event == HookEvent::SessionEnd)) moment = HookMoment::MainAgent;
        return HookEventName{event, moment};
    }
    return std::nullopt;
}

namespace {

// When a signal ends Proteus, all hooks together get this long, from the first one that runs then.
constexpr int64_t kHooksAtTheEndMs = 2000;

// How long a hook that has to end by `deadline` may still take, in milliseconds.
int64_t hook_time_left(int64_t deadline) {
    const int64_t now = unix_now_ms();
    if (ends_soon()) {
        static std::atomic<int64_t> last_end{0};
        int64_t none = 0;
        last_end.compare_exchange_strong(none, now + kHooksAtTheEndMs);
        deadline = std::min(deadline, last_end.load());
    }
    return deadline - now;
}

}  // namespace

std::vector<std::string> hook_event_names() {
    std::vector<std::string> out;
    for (int i = 0; i <= static_cast<int>(kLastHookEvent); ++i) out.push_back(hook_event_name(static_cast<HookEvent>(i)));
    for (const auto& known : hook_names_of_claude_code()) out.push_back(known.first);
    return out;
}

// Events of Claude Code that Proteus has nothing like.
static bool hook_event_is_missing(std::string_view name) {
    static const std::set<std::string_view> names{
        "Setup", "InstructionsLoaded", "UserPromptExpansion", "PreSkillShellCommand", "MessageDisplay", "PermissionRequest",
        "PostToolBatch", "PermissionDenied", "Notification", "TaskCreated", "TaskCompleted", "StopFailure", "Interrupt",
        "TeammateIdle", "ConfigChange", "CwdChanged", "DirectoryAdded", "FileChanged", "WorktreeCreate", "WorktreeRemove",
        "PostCompact", "PreModelSwitch", "PostModelSwitch", "ElicitationResult",
    };
    return names.contains(name);
}

// At the other events, a hook only gets to know what happens.
static bool hook_can_refuse(HookEvent ev) {
    return ev != HookEvent::SessionStart && ev != HookEvent::SessionEnd && ev != HookEvent::SubagentEnd;
}

// What came of one hook.
struct HookRun {
    HookOutcome outcome{};
    std::string failure{};     // what went wrong, for "This hook ...", such as "ended with exit code 1"
    bool unreadable = false;   // it has refused or changed something, but nobody can tell what
    bool other_shell = false;  // it may be for bash, but there is only PowerShell
    bool only_text = false;    // it's a text for PowerShell and starts nothing
    std::string message{};     // for the user
};

// The JavaScript runtime of some plugins.
struct HookEngine::Impl {
    const HookEngine* engine = nullptr;
    bool of_project = false;  // the plugins come with the project
    JSRuntime* rt = nullptr;
    JSContext* ctx = nullptr;
    McpManager* mcp = nullptr;
    RegisteredHooks* registered = nullptr;
    std::string last_ui_notify;

    // Of the plugin that runs now
    ScriptClock clock;
    const std::function<bool()>* should_cancel = nullptr;
    std::vector<ImageAttachment> images;  // that it has got from MCP servers
    bool is_cancelled() const { return should_cancel && *should_cancel && (*should_cancel)(); }
    // Also when Proteus ends and the hooks have used up the time that they have then.
    bool has_to_stop() const { return is_cancelled() || clock.is_over() || hook_time_left(ScriptClock::kNever) <= 0; }

    Impl() = default;
    Impl(const Impl&) = delete;
    Impl& operator=(const Impl&) = delete;
    ~Impl() {
        if (ctx) JS_FreeContext(ctx);
        if (rt) JS_FreeRuntime(rt);
    }
};

namespace {

std::string js_to_str(JSContext* ctx, JSValueConst v) {
    if (JS_IsUndefined(v) || JS_IsNull(v)) return "";
    if (JS_IsString(v) || is_js_error(ctx, v)) {
        const char* s = JS_ToCString(ctx, v);
        std::string out = to_valid_utf8(s ? s : "");
        if (s) JS_FreeCString(ctx, s);
        return out;
    }
    JSValue j = JS_JSONStringify(ctx, v, JS_UNDEFINED, JS_UNDEFINED);
    if (!JS_IsException(j) && JS_IsString(j)) {
        const char* s = JS_ToCString(ctx, j);
        std::string out = to_valid_utf8(s ? s : "");
        if (s) JS_FreeCString(ctx, s);
        JS_FreeValue(ctx, j);
        return out;
    }
    if (JS_IsException(j)) JS_FreeValue(ctx, JS_GetException(ctx));
    JS_FreeValue(ctx, j);
    const char* s = JS_ToCString(ctx, v);
    std::string out = to_valid_utf8(s ? s : "");
    if (s) JS_FreeCString(ctx, s);
    return out;
}

// What a plugin has thrown. That can be anything, also nothing.
std::string js_error_text(JSContext* ctx, JSValueConst thrown) {
    std::string text = js_to_str(ctx, thrown);
    return trim(text).empty() ? "It threw an error without a text" : text;
}

std::string js_exc_str(JSContext* ctx) {
    JSValue exc = JS_GetException(ctx);
    std::string msg = js_error_text(ctx, exc);
    JS_FreeValue(ctx, exc);
    return explain_memory_error(JS_GetRuntime(ctx), msg);
}

int plugin_interrupt_cb(JSContext* ctx, void* opaque) {
    if (static_cast<const HookEngine::Impl*>(opaque)->has_to_stop()) return 1;
    return memory_stops_script(JS_GetRuntime(ctx)) ? 1 : 0;
}

// Registers something under its name, in place of what had the name before. But what comes with a project takes no name away
// from the user's own plugins. The user learns about that, because one of the two doesn't work then.
template <typename T>
void hook_register(const HookEngine::Impl& impl, std::vector<T>& list, T item, const std::string& what) {
    const std::string name = printable_line(item.name);
    {
        std::lock_guard<std::mutex> lk(impl.registered->mu);
        const auto existing = std::find_if(list.begin(), list.end(), [&](const T& other) { return other.name == item.name; });
        if (existing == list.end()) return list.push_back(std::move(item));
        const bool both = existing->of_project != item.of_project;
        if (existing->of_project || !item.of_project) *existing = std::move(item);
        if (!both) return;
    }
    impl.engine->report_once(what + " " + name, "Your plugins and those of the project both have a " + what + " \"" + name + "\". Proteus uses yours.");
}

bool matcher_matches(std::string_view matcher, std::string_view subject) {
    if (matcher.empty() || matcher == "*") return true;
    size_t pos = 0;
    while (pos <= matcher.size()) {
        size_t bar = matcher.find('|', pos);
        std::string_view part = (bar == std::string_view::npos)
                                    ? matcher.substr(pos)
                                    : matcher.substr(pos, bar - pos);
        std::string p = trim(part);
        if (!p.empty() && glob_match(p, subject)) return true;
        if (bar == std::string_view::npos) break;
        pos = bar + 1;
    }
    return false;
}

// A text from an answer, or any other value as JSON.
std::optional<std::string> hook_value(yyjson_val* value) {
    if (!value || yyjson_is_null(value)) return std::nullopt;
    if (yyjson_is_str(value)) return std::string(yyjson_get_str(value), yyjson_get_len(value));
    size_t size = 0;
    char* json = yyjson_val_write(value, 0, &size);
    std::string out(json ? json : "", json ? size : 0);
    std::free(json);
    return out;
}

// The beginning of what a program has printed, in one line.
std::string hook_words(std::string_view printed, size_t most = 300) {
    std::string out;
    for (const char c : printed) {
        if (!std::isspace(static_cast<unsigned char>(c))) out.push_back(c);
        else if (!out.empty() && out.back() != ' ') out.push_back(' ');
    }
    out = trim(out);
    if (out.size() > most) out = out.substr(0, utf8_complete_length(std::string_view(out).substr(0, most))) + "…";
    return printable_line(out);
}

// Whether a text names a decision or a change as an answer does, like {"decision": ...}. The text may not be valid JSON.
bool hook_names_an_answer(std::string_view text) {
    static const std::set<std::string_view> kFields{"decision", "permissionDecision", "updatedInput", "updatedOutput", "updatedToolOutput", "updatedMCPToolOutput"};
    constexpr const char *kBlanks = " \t\r\n", *kLetters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    bool in_braces = false;
    for (size_t at = text.find_first_of("{},"); at != std::string_view::npos; at = text.find_first_of("{},", at + 1)) {
        if (text[at] != ',') in_braces = text[at] == '{';
        size_t name = text.find_first_not_of(kBlanks, at + 1);
        if (name == std::string_view::npos) break;
        const char quote = text[name];
        const bool quoted = quote == '"' || quote == '\'';
        if (text[at] == '}' || (!quoted && !in_braces)) continue;  // a comma in a sentence
        name += quoted ? 1 : 0;
        const size_t end = std::min(text.find_first_not_of(kLetters, name), text.size());
        if (!kFields.contains(text.substr(name, end - name)) || (quoted && (end == text.size() || text[end] != quote))) continue;
        const size_t colon = text.find_first_not_of(kBlanks, end + (quoted ? 1 : 0));
        if (colon != std::string_view::npos && text[colon] == ':') return true;
    }
    return false;
}

// Finds the answer in what a hook has printed. Other text can come before it, such as the messages of a program that the hook
// has called, if the answer starts on a line of its own. Empty if there is none.
std::string_view hook_answer_in(HookEvent ev, std::string_view printed) {
    static const std::set<std::string_view> kFields{"decision", "permissionDecision", "hookSpecificOutput", "updatedInput", "updatedOutput", "updatedToolOutput",
                                                    "updatedMCPToolOutput", "extraContext", "additionalContext", "continue", "systemMessage"};
    if (!printed.ends_with('}')) return {};
    size_t end = printed.size();
    for (int lines = 0; end != std::string_view::npos && lines < 200; ++lines) {
        const size_t newline = end == 0 ? std::string_view::npos : printed.rfind('\n', end - 1);
        const size_t start = printed.find_first_not_of(" \t\r", newline == std::string_view::npos ? 0 : newline + 1);
        end = newline;
        if (printed[start] != '{') continue;
        const std::string_view rest = printed.substr(start);
        yyjson_doc* json = yyjson_read(rest.data(), rest.size(), 0);
        yyjson_val* const answer = yyjson_doc_get_root(json);
        // Without other text, any object is an answer.
        bool is_answer = json && start == 0;
        size_t i = 0, n = 0;
        yyjson_val* name = nullptr;
        yyjson_val* value = nullptr;
        yyjson_obj_foreach(answer, i, n, name, value) {
            const std::string_view field = yyjson_get_str(name);
            is_answer |= kFields.contains(field) || (field == "action" && ev == HookEvent::McpElicitation);
        }
        const bool whole = json != nullptr;
        yyjson_doc_free(json);
        if (whole) return is_answer ? rest : std::string_view{};
    }
    return {};
}

// Reads what a hook has answered in JSON.
void hook_read_answer(HookEvent ev, const std::string& json, HookRun& run) {
    const JsonFile answer("its output", json);
    if (!answer.root()) {
        run.failure = "didn't answer in valid JSON (" + answer.problem() + ")";
        // Most of such texts say nothing. But one that has refused or changed something must not be lost.
        run.unreadable = hook_names_an_answer(json);
        return;
    }
    const auto unclear = [&](const std::string& what) {
        run.failure = what;
        run.unreadable = true;
    };
    yyjson_val* const specific = yyjson_obj_get(answer.root(), "hookSpecificOutput");
    // Each field can be in either place.
    const auto find = [&](std::initializer_list<const char*> names, bool or_empty = true) -> yyjson_val* {
        for (const char* name : names) {
            for (yyjson_val* object : {answer.root(), specific}) {
                yyjson_val* value = yyjson_obj_get(object, name);
                if (value && !yyjson_is_null(value) && (or_empty || !yyjson_equals_str(value, ""))) return value;
            }
        }
        return nullptr;
    };
    // For a word that isn't one of those that count
    const auto other = [](const std::string& what, yyjson_val* word) {
        const bool named = yyjson_is_str(word);
        return "answered with " + (named ? "the " + what + " \"" + hook_words(yyjson_get_str(word), 40) + "\", which" : "a" + std::string(what == "action" ? "n " : " ") + what + " that") + " isn't ";
    };
    HookOutcome& out = run.outcome;
    run.message = hook_value(find({"systemMessage"})).value_or("");
    if (yyjson_is_false(find({"continue"}))) out.stop = hook_value(find({"stopReason"})).value_or("");
    // Some scripts always print the field, and leave it empty when all is well.
    if (yyjson_val* decision = find({"decision", "permissionDecision"}, false)) {
        // The last three are from Claude Code. "defer" leaves the decision to somebody else.
        static const Choices kDecisions{{"allow", "ask", "deny"}, {{"approve", "allow"}, {"block", "deny"}, {"defer", "ask"}}};
        const std::string word = yyjson_is_str(decision) ? kDecisions.find(yyjson_get_str(decision)) : "";
        if (word == "allow") out.action = HookAction::Allow;
        else if (word == "ask") out.action = HookAction::Ask;
        else if (word == "deny") out.action = HookAction::Deny;
        else unclear(other("decision", decision) + list_words(kDecisions.words));
        if (word != "allow") out.reason = hook_value(find({"reason", "permissionDecisionReason"})).value_or("");
    }
    // The answer to a question of a server is in "content".
    if (ev != HookEvent::McpElicitation) out.updated_input = hook_value(find({"updatedInput"}));
    if (ev == HookEvent::PreToolUse && out.updated_input) {
        if (const JsonFile input("\"updatedInput\"", *out.updated_input); !input.root()) {
            unclear("answered with an input for the tool that can't be read (" + input.problem() + ")");
            out.updated_input.reset();
        }
    }
    if (yyjson_val* action = find({"action"}); action && ev == HookEvent::McpElicitation) {
        const std::string word = hook_value(action).value_or("");
        yyjson_val* const content = find({"content"});
        if (word == "accept" && content && !yyjson_is_obj(content)) {
            unclear("answered with a \"content\" that isn't an object, from { to }");
        } else if (word == "accept") {
            if (out.action != HookAction::Deny) out.action = HookAction::Allow;
            out.updated_input = hook_value(content).value_or("{}");
        } else if (word == "decline" || word == "cancel") {
            out.action = HookAction::Deny;
        } else {
            unclear(other("action", action) + "accept, decline or cancel");
        }
    }
    out.updated_output = hook_value(find({"updatedOutput"}));
    if (yyjson_val* output = find({"updatedToolOutput", "updatedMCPToolOutput"})) {
        out.updated_output = yyjson_is_str(output) ? hook_value(output) : claude_code_output(hook_value(output).value_or(""));
    }
    for (const char* name : {"extraContext", "additionalContext"}) {
        const std::string text = hook_value(find({name})).value_or("");
        if (!text.empty()) out.extra_context += (out.extra_context.empty() ? "" : "\n") + text;
    }
}

// Adds what one more hook says.
void hook_combine(HookOutcome& all, HookOutcome one) {
    all.cut_off = all.cut_off || one.cut_off;
    if (one.updated_input) {
        all.updated_input = std::move(one.updated_input);
        if (all.action == HookAction::Allow) all.action = HookAction::Continue;  // that was about the input before
    }
    if (one.stop) {
        all.stop = std::move(one.stop);
        all.stopped_by = std::move(one.stopped_by);
    }
    if (one.updated_output) all.updated_output = std::move(one.updated_output);
    if (!one.extra_context.empty()) all.extra_context += (all.extra_context.empty() ? "" : "\n") + one.extra_context;
    if (!one.instructions.empty()) all.instructions += (all.instructions.empty() ? "" : "\n") + one.instructions;
    if (all.action == HookAction::Deny) {
        if (one.action == HookAction::Deny && !one.reason.empty()) all.reason += (all.reason.empty() ? "" : "\n") + one.reason;
    } else if (one.action == HookAction::Deny || one.action == HookAction::Ask) {
        all.action = one.action;
        all.reason = std::move(one.reason);
    } else if (one.action == HookAction::Allow && all.action == HookAction::Continue) {
        all.action = HookAction::Allow;
    }
}

// What the next hook gets after one has changed something, so that it judges what will really happen. `folder` is the one
// that a changed call starts in, or empty if nobody knows it.
std::string hook_next_payload(HookEvent ev, const std::string& payload, const HookOutcome& change, const std::string& folder) {
    yyjson_doc* before = change.updated_input || change.updated_output ? yyjson_read(payload.data(), payload.size(), 0) : nullptr;
    if (!before) return payload;
    yyjson_mut_doc* doc = yyjson_doc_mut_copy(before, nullptr);
    yyjson_doc_free(before);
    const auto text = [&](const std::string& value) { return yyjson_mut_strncpy(doc, value.data(), value.size()); };
    const auto put = [&](const char* name, yyjson_mut_val* value) {
        yyjson_mut_obj_put(yyjson_mut_doc_get_root(doc), yyjson_mut_str(doc, name), value);
    };
    if (change.updated_output) put("output", text(*change.updated_output));
    if (change.updated_input && (ev == HookEvent::PrePrompt || ev == HookEvent::BackgroundEvent)) {
        put("prompt", text(*change.updated_input));
        yyjson_mut_val* message = yyjson_mut_obj_get(yyjson_mut_obj_get(yyjson_mut_doc_get_root(doc), "input"), "prompt");
        if (message) yyjson_mut_obj_put(message, yyjson_mut_str(doc, "text"), text(*change.updated_input));
    } else if (change.updated_input && ev == HookEvent::PreToolUse) {
        yyjson_doc* input = yyjson_read(change.updated_input->data(), change.updated_input->size(), 0);
        put("args", text(*change.updated_input));
        put("input", yyjson_val_mut_copy(doc, yyjson_doc_get_root(input)));
        put("tool_input", yyjson_val_mut_copy(doc, yyjson_doc_get_root(input)));
        if (!folder.empty()) put("cwd", text(folder));
        yyjson_doc_free(input);
    }
    const std::string out = serialize_mut(doc);
    yyjson_mut_doc_free(doc);
    return out;
}

// What a program has written about an error. Shells also show the line of the script where it is. That line is from
// hooks.json and can have a key in it, so it is left out:
//     At line:1 char:1                 Line |
//     + guard.exe --key ...               1 |  guard.exe --key ...       bash: line 1: `guard.exe --key ...'
//     + ~~~~~~~~~                           |  ~~~~~~~~~
std::string hook_errors_without_source(std::string_view errors) {
    std::vector<std::string_view> kept;
    bool in_source = false;
    while (!errors.empty()) {
        const std::string_view line = errors.substr(0, errors.find('\n'));
        errors.remove_prefix(std::min(line.size() + 1, errors.size()));
        // Other lines with a "+" can be a part of what a hook has to say.
        const std::string before = kept.empty() ? "" : trim(kept.back());
        const bool behind_place = before.find(':') != std::string::npos && std::isdigit(static_cast<unsigned char>(before.back()));
        const bool was_in_source = std::exchange(in_source, line.starts_with("+ ") && (in_source || behind_place));
        const size_t quote = line.find(": `");
        const bool from_bash = quote != 0 && quote != std::string_view::npos && std::isdigit(static_cast<unsigned char>(line[quote - 1])) && trim(line).ends_with('\'');
        if (in_source && !was_in_source && kept.size() > 1) kept.pop_back();
        const size_t number = line.find_first_not_of(' '), bar = line.find_first_not_of("0123456789", number);
        const bool numbered = number != std::string_view::npos && bar != std::string_view::npos && bar > number && line.substr(bar).starts_with(" |");
        if (!in_source && !numbered && !from_bash) kept.push_back(line);
    }
    std::string out;
    for (const std::string_view line : kept) out.append(line).push_back('\n');
    return out;
}

// "10 s" or "1500 ms"
std::string hook_limit_text(int ms) { return ms % 1000 ? std::to_string(ms) + " ms" : duration_text(ms); }

bool hooks_is_windows_host() {
#ifdef __COSMOPOLITAN__
    return IsWindows();
#elif defined(_WIN32)
    return true;
#else
    return false;
#endif
}

bool hook_has_shell_meta(std::string_view cmd, bool is_windows) {
    for (char c : cmd) {
        switch (c) {
            case ' ': case '\t': case '\r': case '\n':
            case '|': case '&': case ';': case '<': case '>':
            case '(': case ')': case '$': case '`': case '\'':
            case '"': case '*': case '?': case '!': case '~':
            case '#': case '=': case '{': case '}':
                return true;
            case '\\':
                if (!is_windows) return true;
                break;
            default:
                break;
        }
    }
    return false;
}

bool is_windows_native_exe_file(const std::string& path) {
    std::string lo = to_lower(path);
    if (lo.ends_with(".exe") || lo.ends_with(".com")) return true;
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char hdr[2]{};
    ssize_t n = read(fd, hdr, sizeof(hdr));
    close(fd);
    return n == 2 && hdr[0] == 'M' && hdr[1] == 'Z';
}

bool should_direct_exec_hook(const ShellHookSpec& spec, bool is_windows) {
    if (spec.exec_mode == HookExecMode::Direct) return true;
    if (spec.exec_mode == HookExecMode::Shell) return false;
    if (!spec.args.empty()) return true;
    std::string cmd = trim(spec.command);
    if (cmd.empty() || hook_has_shell_meta(cmd, is_windows)) return false;
    if (cmd.starts_with("/zip/")) return true;
    struct stat st {};
    if (stat(cmd.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) return false;
    if (is_windows) {
        // Keep interpreter scripts (.ps1, .bat, .cmd, .py, .sh, ...) on the shell path
        // in Auto mode; only auto-direct-exec native PE/APE executables.
        return is_windows_native_exe_file(cmd);
    }
    // On POSIX, require execute permission so non-executable scripts stay on the shell path.
    return (st.st_mode & 0111) != 0;
}

std::string hook_temp_root() {
    for (const char* var : {"TMPDIR", "TEMP", "TMP"}) {
        if (const char* v = std::getenv(var); v && *v) return v;
    }
    return "/tmp";
}

std::string sanitize_hook_basename(std::string_view path) {
    size_t sl = path.find_last_of("/\\");
    std::string_view bn = (sl == std::string_view::npos) ? path : path.substr(sl + 1);
    std::string out;
    out.reserve(bn.size());
    for (char c : bn) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') {
            out.push_back(c);
        } else {
            out.push_back('_');
        }
    }
    return out.empty() ? "hook.bin" : out;
}

constexpr const char* kPluginRuntimeBootstrap = R"JS(
globalThis.__proteus_handlers = [];
globalThis.__proteus_tools = {};
globalThis.__proteus_commands = {};

globalThis.__proteus_create_agent = function(pluginName, file) {
  return {
    pluginName,
    on(eventName, fn, options) {
      if (typeof fn !== "function") throw new Error("on requires (event, function)");
      const number = __plugin_register_hook(String(eventName), String(pluginName), JSON.stringify(options ?? {}));
      if (number >= 0) globalThis.__proteus_handlers[number] = fn;
    },
    registerTool(spec) {
      if (!spec || !spec.name || typeof spec.execute !== "function") {
        throw new Error("registerTool requires {name, description, inputSchema, execute}");
      }
      const name = String(spec.name);
      const accepted = __plugin_register_tool(
        name,
        String(spec.description ?? ""),
        JSON.stringify(spec.inputSchema ?? { type: "object", properties: {} }),
        String(pluginName),
        String(file)
      );
      if (accepted) globalThis.__proteus_tools[name] = spec.execute;
    },
    registerCommand(name, description, fn) {
      if (!name || typeof fn !== "function") {
        throw new Error("registerCommand requires (name, description, fn)");
      }
      globalThis.__proteus_commands[name] = fn;
      __plugin_register_command(String(name), String(description ?? ""), String(pluginName));
    },
    setStatusSlot(key, text) {
      __plugin_set_status_slot(String(key), String(text));
    },
    env(name) {
      return __plugin_get_env(String(name));
    },
    log(...args) {
      __plugin_log(String(pluginName), args.map(a => typeof a === "string" ? a : JSON.stringify(a)).join(" "));
    },
    mcp: {
      call: async (server, tool, args) => {
        const res = __plugin_mcp_call(String(server), String(tool), JSON.stringify(args ?? {}));
        try { return JSON.parse(res); } catch { return res; }
      }
    }
  };
};

globalThis.__proteus_fire = async function(number, payloadJson) {
  const res = await globalThis.__proteus_handlers[number](JSON.parse(payloadJson || "{}"));
  if (!res || typeof res !== "object") return "{}";
  const answer = {};
  for (const name of ["decision", "reason", "updatedInput", "updatedOutput", "extraContext", "hookSpecificOutput",
                      "systemMessage", "continue", "stopReason", "action", "content"]) {
    answer[name] = res[name];
  }
  return JSON.stringify(answer);
};

globalThis.__proteus_exec_tool = async function(name, argsJson) {
  const fn = globalThis.__proteus_tools[name];
  if (!fn) throw new Error("Unknown plugin tool: " + name);
  const args = JSON.parse(argsJson || "{}");
  const res = await fn(args);
  return typeof res === "string" ? res : JSON.stringify(res ?? null);
};

globalThis.__proteus_exec_cmd = async function(name, argText) {
  const fn = globalThis.__proteus_commands[name];
  if (!fn) throw new Error("Unknown plugin command: " + name);
  const ui = {
    notify(msg) { __plugin_ui_notify(String(msg)); }
  };
  const res = await fn(ui, String(argText ?? ""));
  if (res !== undefined && res !== null) {
    return typeof res === "string" ? res : JSON.stringify(res);
  }
  return "";
};
)JS";

}  // namespace

// Native C bindings for Plugin QuickJS runtime
static JSValue js_plugin_set_status_slot(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
    auto* impl = static_cast<HookEngine::Impl*>(JS_GetContextOpaque(ctx));
    if (impl && argc >= 2) {
        const std::string key = js_to_str(ctx, argv[0]);
        std::string text = js_to_str(ctx, argv[1]);
        std::lock_guard<std::mutex> lk(impl->registered->mu);
        impl->registered->status_slots[key] = std::move(text);
    }
    return JS_UNDEFINED;
}

// The event, the plugin and the options of agent.on(). Returns the number of the handler, or -1 if there is no such event.
static JSValue js_plugin_register_hook(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
    auto* impl = static_cast<HookEngine::Impl*>(JS_GetContextOpaque(ctx));
    if (!impl || argc < 3) return JS_NewInt32(ctx, -1);
    PluginHandler handler{.plugin = js_to_str(ctx, argv[1]), .event_name = js_to_str(ctx, argv[0]), .of_project = impl->of_project};
    const std::string &name = handler.event_name, about = "Plugin '" + handler.plugin + "': ";
    const auto known = find_hook_event(name);
    if (!known) {
        impl->engine->report(about + "There is no hook event \"" + printable_line(name) + "\"." + did_you_mean(name, hook_event_names()));
        return JS_NewInt32(ctx, -1);
    }
    handler.event = *known;
    const JsonFile options("the options", js_to_str(ctx, argv[2]));
    size_t i = 0, n = 0;
    yyjson_val* option = nullptr;
    yyjson_val* value = nullptr;
    yyjson_obj_foreach(options.root(), i, n, option, value) {
        const std::string typed = yyjson_get_str(option);
        // As in hooks.json, whatever isn't a clear "no" makes a hook strict.
        if (typed != "failClosed") impl->engine->report(about + "agent.on() has no option \"" + printable_line(typed) + "\"." + did_you_mean(typed, {"failClosed"}));
        else if (!yyjson_is_null(value)) handler.fail_closed = !yyjson_is_false(value);
    }
    std::lock_guard<std::mutex> lk(impl->registered->mu);
    impl->registered->handlers.push_back(std::move(handler));
    return JS_NewInt32(ctx, static_cast<int32_t>(impl->registered->handlers.size() - 1));
}

static JSValue js_plugin_get_env(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
    if (argc < 1) return JS_NewString(ctx, "");
    std::string name = js_to_str(ctx, argv[0]);
    std::string lo = to_lower(name);
    if (lo.empty() || lo.find("key") != std::string::npos ||
        lo.find("token") != std::string::npos || lo.find("secret") != std::string::npos ||
        lo.find("password") != std::string::npos || lo.find("passwd") != std::string::npos ||
        lo.find("credential") != std::string::npos || lo.find("auth") != std::string::npos) {
        return JS_NewString(ctx, "");
    }
    const char* v = std::getenv(name.c_str());
    return JS_NewString(ctx, v ? v : "");
}

// The name of the tool, its description and its schema, and the plugin with its file. Returns whether the tool is there.
static JSValue js_plugin_register_tool(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
    auto* impl = static_cast<HookEngine::Impl*>(JS_GetContextOpaque(ctx));
    if (!impl || argc < 5) return JS_FALSE;
    PluginTool tool{{js_to_str(ctx, argv[0]), js_to_str(ctx, argv[1]), js_to_str(ctx, argv[2])}, impl->of_project};
    if (const std::string why = why_name_is_taken(tool.name); !why.empty()) {
        // The plugin goes on, because a hook that guards something may come after this.
        const std::string plugin = js_to_str(ctx, argv[3]), file = js_to_str(ctx, argv[4]);
        impl->engine->report_once("tool " + tool.name + " of " + file,
                                  "Plugin '" + plugin + "' (" + printable_path(file) + "): A tool can't be named \"" + printable_line(tool.name) + "\". " + why +
                                      ". This tool is left out, and the rest of the plugin works.");
        return JS_FALSE;
    }
    hook_register(*impl, impl->registered->plugin_tools, std::move(tool), "tool");
    return JS_TRUE;
}

static JSValue js_plugin_register_command(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
    auto* impl = static_cast<HookEngine::Impl*>(JS_GetContextOpaque(ctx));
    if (impl && argc >= 3) {
        PluginCommandInfo ci{js_to_str(ctx, argv[0]), js_to_str(ctx, argv[1]),
                             js_to_str(ctx, argv[2]), impl->of_project};
        hook_register(*impl, impl->registered->plugin_commands, std::move(ci), "command");
    }
    return JS_UNDEFINED;
}

static JSValue js_plugin_log(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
    if (argc >= 2) {
        std::fprintf(stderr, "[plugin:%s] %s\n",
                     js_to_str(ctx, argv[0]).c_str(), js_to_str(ctx, argv[1]).c_str());
    }
    return JS_UNDEFINED;
}

static JSValue js_plugin_ui_notify(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
    auto* impl = static_cast<HookEngine::Impl*>(JS_GetContextOpaque(ctx));
    if (impl && argc >= 1) {
        if (!impl->last_ui_notify.empty()) impl->last_ui_notify.push_back('\n');
        impl->last_ui_notify += js_to_str(ctx, argv[0]);
    }
    return JS_UNDEFINED;
}

static JSValue js_plugin_mcp_call(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
    auto* impl = static_cast<HookEngine::Impl*>(JS_GetContextOpaque(ctx));
    if (!impl || !impl->mcp || argc < 2) {
        return JS_ThrowInternalError(ctx, "MCP unavailable in plugin");
    }
    std::string srv = js_to_str(ctx, argv[0]);
    std::string tool = js_to_str(ctx, argv[1]);
    std::string args = "{}";
    if (argc >= 3) {
        auto text = js_text(ctx, argv[2]);
        if (!text) return JS_EXCEPTION;  // no memory left for them, and the tool must not run with others
        args = std::move(*text);
    }
    const auto set_called_server = [&](const std::string& name) {
        std::lock_guard<std::mutex> lk(impl->registered->mu);
        impl->registered->called_servers[impl->of_project] = name;
        return impl->registered->output_folder;
    };
    const std::string folder = set_called_server(srv);
    impl->clock.wait_for_server();
    auto res = impl->mcp->call_tool(srv, tool, args, [impl] { return impl->has_to_stop(); }, folder);
    impl->clock.go_on();
    set_called_server("");
    if (res.ok()) {
        for (auto& img : res.value->images) impl->images.push_back(std::move(img));
        const std::string& result = res.value->for_scripts();
        return JS_NewStringLen(ctx, result.data(), result.size());
    }
    JSValue message = JS_NewStringLen(ctx, res.error->message.data(), res.error->message.size());
    JSValue err = JS_IsException(message) ? JS_EXCEPTION : JS_NewError(ctx);  // JS_ThrowInternalError() would cut the text
    if (JS_IsException(err)) {
        JS_FreeValue(ctx, message);
        return err;
    }
    JS_DefinePropertyValueStr(ctx, err, "message", message, JS_PROP_WRITABLE | JS_PROP_CONFIGURABLE);
    return JS_Throw(ctx, err);
}

static Result<std::string> pump_and_extract_promise(JSRuntime* rt, JSContext* ctx, JSValue promise) {
    if (JS_IsException(promise)) {
        return Result<std::string>::Err(js_exc_str(ctx));
    }
    while (true) {
        JSContext* jctx = nullptr;
        int rc = JS_ExecutePendingJob(rt, &jctx);
        if (rc == 0) break;
        if (rc < 0) {
            return Result<std::string>::Err(js_exc_str(jctx ? jctx : ctx));
        }
    }
    JSPromiseStateEnum st = JS_PromiseState(ctx, promise);
    if (st == JS_PROMISE_REJECTED) {
        JSValue r = JS_PromiseResult(ctx, promise);
        std::string err = js_error_text(ctx, r);
        JS_FreeValue(ctx, r);
        return Result<std::string>::Err(explain_memory_error(rt, err));
    }
    if (st == JS_PROMISE_FULFILLED) {
        JSValue r = JS_PromiseResult(ctx, promise);
        auto out = JS_IsString(r) ? js_text(ctx, r) : js_to_str(ctx, r);
        JS_FreeValue(ctx, r);
        return out ? Result<std::string>::Ok(std::move(*out)) : Result<std::string>::Err(js_exc_str(ctx));
    }
    // Nothing is left that could settle it.
    return Result<std::string>::Err(JS_HasException(ctx) ? js_exc_str(ctx) : "It waits for something that never happens");
}

HookEngine::HookEngine(McpManager* mcp) : mcp_(mcp) {}

HookEngine::~HookEngine() {
    {
        std::lock_guard<std::mutex> mlk(materialize_mu_);
        for (const auto& kv : materialized_hooks_) {
            if (!kv.second.empty()) {
                (void)unlink(kv.second.c_str());
            }
        }
        materialized_hooks_.clear();
        if (!materialized_dir_.empty()) {
            (void)rmdir(materialized_dir_.c_str());
            materialized_dir_.clear();
        }
    }
    for (Runtime* runtime : {&own_runtime_, &project_runtime_}) {
        std::lock_guard<std::mutex> lk(runtime->mu);
        delete runtime->plugins;
    }
}

Result<std::string> HookEngine::materialize_zip_hook(const std::string& zip_path) const {
    // Serialize cache lookup through atomic publication so parallel tool calls never race
    // on first-time extraction of the same /zip/ hook.
    std::lock_guard<std::mutex> mlk(materialize_mu_);

    auto it = materialized_hooks_.find(zip_path);
    if (it != materialized_hooks_.end()) {
        struct stat st {};
        if (stat(it->second.c_str(), &st) == 0 && S_ISREG(st.st_mode)) {
            return Result<std::string>::Ok(it->second);
        }
    }

    auto raw = OverlayFS::read_raw_file(zip_path);
    if (!raw.ok()) {
        return Result<std::string>::Err("Cannot read bundled hook '" + zip_path + "': " +
                                        raw.error->message);
    }

    // Lazily create a private, unpredictable 0700 directory owned by this HookEngine instance
    // so neither other local users nor sibling HookEngine instances can collide or pre-plant paths.
    if (materialized_dir_.empty()) {
        std::string root = hook_temp_root();
        bool created = false;
        int last_err = EEXIST;
        for (int attempt = 0; attempt < 32; ++attempt) {
            std::string cand = join_path(root, generate_id("proteus_hooks"));
            if (mkdir(cand.c_str(), 0700) == 0) {
                (void)chmod(cand.c_str(), 0700);
                materialized_dir_ = std::move(cand);
                created = true;
                break;
            }
            last_err = errno;
            if (last_err != EEXIST) break;
        }
        if (!created) {
            return Result<std::string>::Err("Cannot create private hook cache dir: " +
                                            std::string(std::strerror(last_err)));
        }
    }

    std::string digest = sha256_hex(*raw.value).substr(0, 12);
    std::string bn = sanitize_hook_basename(zip_path);
    if (hooks_is_windows_host() && bn.ends_with(".com") &&
        raw.value->size() >= 2 && (*raw.value)[0] == 'M' && (*raw.value)[1] == 'Z') {
        bn.replace(bn.size() - 4, 4, ".exe");
    }

    std::string dest = join_path(materialized_dir_, digest + "-" + bn);
    std::string tmp;
    int fd = -1;
    int last_err = EEXIST;
    for (int attempt = 0; attempt < 32; ++attempt) {
        tmp = join_path(materialized_dir_, "." + generate_id("tmp") + ".bin");
        fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0700);
        if (fd >= 0) break;
        last_err = errno;
        if (last_err != EEXIST) break;
    }
    if (fd < 0) {
        return Result<std::string>::Err("Cannot create temp hook file '" + tmp + "': " +
                                        std::strerror(last_err));
    }

    size_t written = 0;
    while (written < raw.value->size()) {
        ssize_t n = write(fd, raw.value->data() + written, raw.value->size() - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            int saved = errno;
            close(fd);
            (void)unlink(tmp.c_str());
            return Result<std::string>::Err("Failed writing temp hook file: " +
                                            std::string(std::strerror(saved)));
        }
        written += static_cast<size_t>(n);
    }
    if (close(fd) != 0) {
        int saved = errno;
        (void)unlink(tmp.c_str());
        return Result<std::string>::Err("Failed closing temp hook file: " +
                                        std::string(std::strerror(saved)));
    }
    (void)chmod(tmp.c_str(), 0700);
    if (rename(tmp.c_str(), dest.c_str()) != 0) {
        int saved = errno;
        (void)unlink(tmp.c_str());
        return Result<std::string>::Err("Failed finalizing temp hook file: " +
                                        std::string(std::strerror(saved)));
    }

    materialized_hooks_[zip_path] = dest;
    return Result<std::string>::Ok(dest);
}

// Each call can come from another thread.
static void use_stack_of_this_thread(JSRuntime* rt) {
    JS_UpdateStackTop(rt);
    JS_SetMaxStackSize(rt, stack_for_script(1024 * 1024));
}

Status HookEngine::ensure_js_runtime_locked(bool of_project) {
    Impl*& plugins = runtime_of(of_project).plugins;
    if (plugins && plugins->ctx) return Status::Ok();
    delete plugins;
    plugins = new Impl();
    plugins->engine = this;
    plugins->of_project = of_project;
    plugins->mcp = mcp_;
    plugins->registered = &registered_;
    plugins->rt = new_js_runtime(256 * 1024 * 1024, of_project ? "The plugins of the project need" : "The plugins need");
    if (!plugins->rt) return Status::Err("Failed to create plugin QuickJS runtime");
    use_stack_of_this_thread(plugins->rt);
    JS_SetInterruptHandler(plugins->rt, plugin_interrupt_cb, plugins);

    plugins->ctx = new_js_context(plugins->rt);
    if (!plugins->ctx) return Status::Err("Failed to create plugin QuickJS context");
    JS_SetContextOpaque(plugins->ctx, plugins);

    JSValue g = JS_GetGlobalObject(plugins->ctx);
    JS_SetPropertyStr(plugins->ctx, g, "__plugin_set_status_slot",
                      JS_NewCFunction(plugins->ctx, js_plugin_set_status_slot, "__plugin_set_status_slot", 2));
    JS_SetPropertyStr(plugins->ctx, g, "__plugin_register_hook",
                      JS_NewCFunction(plugins->ctx, js_plugin_register_hook, "__plugin_register_hook", 3));
    JS_SetPropertyStr(plugins->ctx, g, "__plugin_get_env",
                      JS_NewCFunction(plugins->ctx, js_plugin_get_env, "__plugin_get_env", 1));
    JS_SetPropertyStr(plugins->ctx, g, "__plugin_register_tool",
                      JS_NewCFunction(plugins->ctx, js_plugin_register_tool, "__plugin_register_tool", 5));
    JS_SetPropertyStr(plugins->ctx, g, "__plugin_register_command",
                      JS_NewCFunction(plugins->ctx, js_plugin_register_command, "__plugin_register_command", 3));
    JS_SetPropertyStr(plugins->ctx, g, "__plugin_log",
                      JS_NewCFunction(plugins->ctx, js_plugin_log, "__plugin_log", 2));
    JS_SetPropertyStr(plugins->ctx, g, "__plugin_ui_notify",
                      JS_NewCFunction(plugins->ctx, js_plugin_ui_notify, "__plugin_ui_notify", 1));
    JS_SetPropertyStr(plugins->ctx, g, "__plugin_mcp_call",
                      JS_NewCFunction(plugins->ctx, js_plugin_mcp_call, "__plugin_mcp_call", 3));
    JS_FreeValue(plugins->ctx, g);

    JSValue boot = JS_Eval(plugins->ctx, kPluginRuntimeBootstrap, std::strlen(kPluginRuntimeBootstrap),
                           "<plugin_bootstrap>", JS_EVAL_TYPE_GLOBAL);
    if (JS_IsException(boot)) {
        std::string err = js_exc_str(plugins->ctx);
        JS_FreeValue(plugins->ctx, boot);
        return Status::Err("Plugin runtime bootstrap error: " + err);
    }
    JS_FreeValue(plugins->ctx, boot);
    return Status::Ok();
}

static constexpr int kHookCancelled = -2;  // the code of an error
static Result<std::string> hook_cancelled() { return Result<std::string>::Err("Cancelled by user", kHookCancelled); }

Result<std::string> HookEngine::call_js_locked(Impl* plugins,
                                               const char* function,
                                               const std::string& first,
                                               const std::string& second,
                                               int limit_ms,
                                               const std::function<bool()>& should_cancel) {
    using Answer = Result<std::string>;
    if (!plugins || !plugins->ctx) return Answer::Err("The plugin runtime isn't initialized");
    JSContext* ctx = plugins->ctx;
    use_stack_of_this_thread(plugins->rt);
    plugins->clock.start(limit_ms);
    plugins->should_cancel = &should_cancel;
    plugins->images.clear();

    JSValue g = JS_GetGlobalObject(ctx);
    JSValue fn = JS_GetPropertyStr(ctx, g, function);
    JSValue args[2] = {
        JS_NewStringLen(ctx, first.data(), first.size()),
        JS_NewStringLen(ctx, second.data(), second.size()),
    };
    const bool has_args = !JS_IsException(args[0]) && !JS_IsException(args[1]);
    JSValue prom = has_args ? JS_Call(ctx, fn, g, 2, args) : JS_EXCEPTION;
    JS_FreeValue(ctx, args[0]);
    JS_FreeValue(ctx, args[1]);
    JS_FreeValue(ctx, fn);
    JS_FreeValue(ctx, g);
    Answer res = pump_and_extract_promise(plugins->rt, ctx, prom);
    JS_FreeValue(ctx, prom);
    resume_garbage_collection(plugins->rt);

    if (!res.ok() && plugins->is_cancelled()) res = hook_cancelled();
    else if (!res.ok() && plugins->clock.is_over()) res = Answer::Err("It took longer than " + hook_limit_text(limit_ms));
    plugins->should_cancel = nullptr;
    return res;
}

Status HookEngine::load_js_plugin_source(const std::string& plugin_name,
                                         const std::string& source_code,
                                         const std::string& display_path,
                                         Layer layer) {
    const bool of_project = layer == Layer::Project;
    Runtime& runtime = runtime_of(of_project);
    std::lock_guard<std::mutex> lk(runtime.mu);
    auto st = ensure_js_runtime_locked(of_project);
    if (!st.ok()) return st;
    Impl* const plugins = runtime.plugins;
    use_stack_of_this_thread(plugins->rt);
    plugins->clock.start(event_limit_ms_);

    const ScriptFrame frame{
        "globalThis.__proteus_default = undefined;\n"
        "(() => {\n",
        "\n})();\n"
        "typeof globalThis.__proteus_default !== 'function' ? undefined : (async (start) => { await start; return ''; })("
        "globalThis.__proteus_default(globalThis.__proteus_create_agent(" + json_quoted(plugin_name) + ", " + json_quoted(display_path) + ")));\n",
        "globalThis.__proteus_default"};
    JSValue v = eval_script(plugins->ctx, source_code, frame, display_path.c_str());
    resume_garbage_collection(plugins->rt);
    if (JS_IsException(v)) {
        std::string err = js_exc_str(plugins->ctx);
        JS_FreeValue(plugins->ctx, v);
        return Status::Err("Plugin '" + plugin_name + "' load error: " + err);
    }
    const bool starts = !JS_IsUndefined(v);
    const auto started = starts ? pump_and_extract_promise(plugins->rt, plugins->ctx, v) : Result<std::string>::Err("");
    JS_FreeValue(plugins->ctx, v);
    resume_garbage_collection(plugins->rt);
    if (!starts) return Status::Err("Plugin '" + plugin_name + "' does nothing, because it has no function as its default export: export default (agent) => { ... }");
    if (!started.ok()) return Status::Err("Plugin '" + plugin_name + "' load error: " + started.error->message);
    std::lock_guard<std::mutex> registered_lk(registered_.mu);
    registered_.plugins.push_back({plugin_name, display_path, layer});
    return Status::Ok();
}

void HookEngine::set_report_callback(std::function<void(const std::string&)> tell) {
    std::lock_guard<std::mutex> lk(report_mu_);
    tell_ = std::move(tell);
    if (!tell_) return;
    for (const auto& text : std::exchange(untold_, {})) tell_(text);
}

void HookEngine::start_session() {
    std::lock_guard<std::mutex> lk(report_mu_);
    reported_.clear();
}

void HookEngine::report(const std::string& text) const {
    std::lock_guard<std::mutex> lk(report_mu_);
    if (tell_) tell_(text);
    else untold_.push_back(text);
}

void HookEngine::report_once(const std::string& id, const std::string& text) const {
    {
        std::lock_guard<std::mutex> lk(report_mu_);
        if (!reported_.insert(id).second) return;
    }
    report(text);
}

HookOutcome HookEngine::outcome_of(HookRun run, HookEvent ev, const std::string& hook, const std::string& id, const std::string& strict,
                                   const std::string& way_out) const {
    if (run.outcome.cut_off && !strict.empty() && run.outcome.action != HookAction::Deny) {
        run.outcome.action = HookAction::Deny;
        run.outcome.reason = hook + " was stopped before it was done.";
    }
    if (run.failure.empty()) return std::move(run.outcome);
    // At the end of a turn, a refusal means that the model has to go on, but it can't do anything about a broken hook.
    const bool may_have = run.unreadable && ev != HookEvent::TurnEnd;
    const bool refuses = run.outcome.action == HookAction::Deny || (hook_can_refuse(ev) && (!strict.empty() || may_have));
    std::string what = hook + " " + run.failure;
    if (!what.ends_with('.')) what += '.';
    const bool answered = run.outcome.action != HookAction::Continue || run.outcome.updated_input || run.outcome.updated_output;
    std::string so = " Proteus goes on without it";
    if (refuses && run.outcome.action != HookAction::Deny) {
        so = strict.empty() ? " Its answer may be a refusal or a change, so Proteus takes it as a no" : " " + strict + ", so Proteus refuses what it was asked about";
    } else if (answered) {
        so = " Proteus takes the answer that it gave before";
    }
    report_once(id, what + so + ", and says this only once per session." + way_out);
    // What a tool has done is done. But its output has not been checked, so the model doesn't get it, whatever the hook has
    // said before it failed.
    if (ev == HookEvent::PostToolUse && (!strict.empty() || may_have)) run.outcome.updated_output = "The output of this call is withheld.";
    if (refuses && run.outcome.action != HookAction::Deny) {
        run.outcome.action = HookAction::Deny;
        run.outcome.only_failed = true;
        run.outcome.reason = what + (may_have ? "" : " This isn't a decision of the hook. Proteus refuses only because of the failure.");
    }
    return std::move(run.outcome);
}

void HookEngine::add_shell_hook(ShellHookSpec spec) {
    if (spec.event_name.empty()) spec.event_name = hook_event_name(spec.event);
    std::lock_guard<std::mutex> lk(registered_.mu);
    registered_.shell_hooks.push_back(std::move(spec));
}

Status HookEngine::load_hooks_json_explicit(const std::string& path, std::vector<std::string>* warnings_out) {
    auto raw = OverlayFS::read_raw_file(path);
    if (!raw.ok()) return Status::Err(raw.error->message);
    auto file = parse_hooks_json(*raw.value, path, Layer::Explicit);
    if (!file.ok()) return Status::Err(file.error->message);
    if (!file.value->unusable.empty()) return Status::Err(file.value->unusable.front());
    for (auto& spec : file.value->hooks) add_shell_hook(std::move(spec));
    if (warnings_out) warnings_out->insert(warnings_out->end(), file.value->mistakes.begin(), file.value->mistakes.end());
    return Status::Ok();
}

namespace {

// Reads "args", which a program gets as they are, without a shell.
bool hooks_read_args(yyjson_val* list, std::vector<std::string>& args) {
    size_t i = 0, n = 0;
    yyjson_val* arg = nullptr;
    yyjson_arr_foreach(list, i, n, arg) {
        if (yyjson_is_str(arg)) args.emplace_back(yyjson_get_str(arg));
    }
    return yyjson_is_arr(list) && args.size() == n;
}

// Reads one hook of a hooks.json. `which` says where it is: "hooks.json, line 2, column 13: entry 1 of "PreToolUse"".
void hooks_read_entry(const JsonFile& file, yyjson_val* entry, const std::string& which, ShellHookSpec spec, HooksFile& out) {
    yyjson_obj_iter names = yyjson_obj_iter_with(entry);
    if (yyjson_val* first = yyjson_obj_iter_next(&names)) spec.place = file.place(first);
    const auto cant_run = [&](const std::string& why) { spec.problem = "can't run, because " + why; };

    JsonSettings from(file, entry, out.mistakes);
    if (yyjson_val* command = from.any("command"); yyjson_is_str(command)) spec.command = yyjson_get_str(command);
    else cant_run("it has no \"command\"");
    if (spec.problem.empty() && trim(spec.command).empty()) cant_run("its \"command\" is empty");
    bool runs = true;        // at some time
    bool other_type = false;  // of Claude Code's hooks
    if (!spec.claude_code) {
        from.text("matcher", spec.matcher);
        if (const auto n = from.number("timeoutMs", 1, INT32_MAX)) spec.timeout_ms = static_cast<int>(*n);
        // Whoever writes this wants the hook to block. So it does if it isn't clear what the value means.
        spec.fail_closed = from.any("failClosed") != nullptr;
        from.flag("failClosed", spec.fail_closed);
        bool direct = false, shell = false;
        const bool says_shell = from.flag("shell", shell), says_direct = from.flag("direct", direct);
        if (says_direct || says_shell) spec.exec_mode = (says_direct ? direct : !shell) ? HookExecMode::Direct : HookExecMode::Shell;
    } else {
        std::string type = "command", on_failure = "continue";
        from.text("type", type);
        other_type = type != "command";
        if (other_type) cant_run("Proteus only has hooks with the \"type\" \"command\"");
        const auto seconds = from.number("timeout", 1, INT32_MAX / 1000);
        spec.says_timeout = seconds.has_value();
        spec.timeout_ms = seconds ? static_cast<int>(*seconds) * 1000 : spec.event == HookEvent::SessionEnd ? 10000 : spec.event == HookEvent::PrePrompt ? 30000 : 600000;
        bool wakes = false;
        from.flag("async", spec.in_background);
        if (from.flag("asyncRewake", wakes)) spec.in_background |= wakes;
        // As with "failClosed" above. Hooks at the end of a turn and in the background never refuse because they fail.
        const bool says_on_failure = from.any("onFailure") != nullptr;
        static const Choices kOnFailure{{"block", "continue"}};
        if (says_on_failure && !from.choice("onFailure", on_failure, kOnFailure)) on_failure = "block";
        spec.fail_closed = on_failure == "block" && spec.event != HookEvent::TurnEnd && !spec.in_background;
        spec.may_fail = says_on_failure && on_failure == "continue";
        if (from.text("if", spec.condition)) {
            runs = spec.event == HookEvent::PreToolUse || spec.event == HookEvent::PostToolUse;
            if (!runs) from.wrong("is only for hooks of tools, so this hook never runs.");
            else if (!is_hook_condition(spec.condition)) cant_run("its \"if\" isn't a rule such as \"Bash(git push *)\"");
        }
        if (yyjson_val* shell = from.any("shell")) {
            spec.shell = yyjson_is_str(shell) ? yyjson_get_str(shell) : "";
            if (spec.shell != "bash" && spec.shell != "powershell") cant_run("its \"shell\" isn't \"bash\" or \"powershell\"");
        }
        // A program in /zip can't run in a shell.
        spec.exec_mode = spec.command.starts_with("/zip/") ? HookExecMode::Auto : HookExecMode::Shell;
        (void)from.any("statusMessage");
        (void)from.any("once");
    }
    if (yyjson_val* args = from.any("args")) {
        if (!hooks_read_args(args, spec.args)) cant_run("its \"args\" aren't a list of texts, from [ to ]");
        else if (!spec.claude_code && spec.exec_mode == HookExecMode::Shell) cant_run("a shell takes no \"args\", so one of the two has to go");
        spec.exec_mode = HookExecMode::Direct;
    }
    if (!other_type) from.check_names();
    if (!runs) return;
    // Nothing is wrong with a hook of another type. The file can be there for Claude Code, too.
    if (!spec.problem.empty()) (other_type ? out.mistakes : out.unusable).push_back(which + " " + spec.problem + ".");
    if (spec.problem.empty() || spec.fail_closed) out.hooks.push_back(std::move(spec));
}

// Whether something that isn't where hooks belong has a setting that makes them strict.
bool hooks_say_strict(yyjson_val* value) {
    size_t i = 0, n = 0;
    yyjson_val* name = nullptr;
    yyjson_val* part = nullptr;
    yyjson_obj_foreach(value, i, n, name, part) {
        if (yyjson_equals_str(name, "failClosed") && !yyjson_is_null(part) && !yyjson_is_false(part)) return true;
        if (yyjson_equals_str(name, "onFailure") && !yyjson_is_null(part) && !yyjson_equals_str(part, "continue")) return true;
        if (hooks_say_strict(part)) return true;
    }
    yyjson_arr_foreach(value, i, n, part) {
        if (hooks_say_strict(part)) return true;
    }
    return false;
}

// Hooks that can't even be read refuse all the same if they are strict.
void hooks_add_strict(yyjson_val* what, ShellHookSpec spec, const std::string& place, const std::string& problem, HooksFile& out) {
    if (!hooks_say_strict(what)) return;
    spec.claude_code = yyjson_obj_get(what, "hooks") != nullptr;
    if (const char* matcher = yyjson_get_str(yyjson_obj_get(what, "matcher"))) spec.matcher = matcher;
    spec.place = place;
    spec.problem = problem;
    spec.fail_closed = true;
    out.hooks.push_back(std::move(spec));
}

// Reads some hooks in the format of Claude Code: {"matcher": "Bash", "hooks": [{"type": "command", "command": "guard.sh"}]}
void hooks_read_group(const JsonFile& file, yyjson_val* group, const std::string& which, ShellHookSpec spec, HooksFile& out) {
    spec.claude_code = true;
    JsonSettings from(file, group, out.mistakes);
    from.text("matcher", spec.matcher);
    yyjson_val* hooks = from.any("hooks");
    from.check_names();
    if (!yyjson_is_arr(hooks)) {
        out.unusable.push_back(which + " has \"hooks\" that aren't a list, from [ to ], so they can't run.");
        hooks_add_strict(group, spec, which, "can't run, because its \"hooks\" aren't a list", out);
        return;
    }
    if (TextRegex regex; !spec.matcher.empty() && spec.matcher != "*" && !regex.compile(spec.matcher, false).ok()) {
        spec.problem = "can't run, because the \"matcher\" isn't a regular expression";
    }
    size_t i = 0, n = 0;
    yyjson_val* hook = nullptr;
    yyjson_arr_foreach(hooks, i, n, hook) {
        const std::string it = which + ", hook " + std::to_string(i + 1);
        if (yyjson_is_obj(hook)) hooks_read_entry(file, hook, it, spec, out);
        else out.unusable.push_back(it + " isn't an object, from { to }, so it can't run.");
    }
}

}  // namespace

Result<HooksFile> parse_hooks_json(const std::string& json, const std::string& path, Layer layer) {
    HooksFile out;
    const JsonFile file(printable_path(path), json);
    if (!file.root()) return Result<HooksFile>::Err(file.problem());
    if (yyjson_is_true(yyjson_obj_get(file.root(), "disableAllHooks"))) return Result<HooksFile>::Ok(std::move(out));

    const auto read_event = [&](yyjson_val* name, yyjson_val* entries) {
        const std::string event = yyjson_get_str(name), quoted = "\"" + event + "\"";
        const auto spec_of = [&](yyjson_val* entry) {
            const HookEventName meaning = *find_hook_event(event, yyjson_obj_get(entry, "hooks") != nullptr);
            ShellHookSpec spec;
            spec.event = meaning.event;
            spec.moment = meaning.moment;
            spec.event_name = event;
            spec.layer = layer;
            spec.file = path;
            return spec;
        };
        if (!yyjson_is_arr(entries)) {
            out.unusable.push_back(file.place(name) + ": " + quoted + " has to be a list, from [ to ]. Its hooks can't run.");
            hooks_add_strict(entries, spec_of(entries), file.place(name), "can't run, because " + quoted + " isn't a list", out);
            return;
        }
        size_t i = 0, n = 0;
        yyjson_val* entry = nullptr;
        yyjson_arr_foreach(entries, i, n, entry) {
            const std::string which = file.place(name) + ": entry " + std::to_string(i + 1) + " of " + quoted;
            if (!yyjson_is_obj(entry)) {
                out.unusable.push_back(which + " isn't an object, from { to }, so it can't run.");
                continue;
            }
            const bool group = yyjson_obj_get(entry, "hooks") != nullptr;
            (group ? hooks_read_group : hooks_read_entry)(file, entry, which, spec_of(entry), out);
        }
    };
    std::vector<std::string> missing;
    const auto read_events = [&](yyjson_val* events, const std::vector<std::string>& names, bool names_have_to_fit) {
        size_t i = 0, n = 0;
        yyjson_val* name = nullptr;
        yyjson_val* entries = nullptr;
        yyjson_obj_foreach(events, i, n, name, entries) {
            if (yyjson_is_null(entries)) continue;
            const std::string event = yyjson_get_str(name);
            if (find_hook_event(event)) {
                read_event(name, entries);
            } else if (hook_event_is_missing(event)) {
                if (yyjson_arr_size(entries) > 0) missing.push_back("\"" + event + "\"");
            } else if (!is_note(name) && event != "hooks" && (names_have_to_fit || (yyjson_is_ctn(entries) && !closest_word(event, names).empty()))) {
                out.mistakes.push_back(file.unknown(name, "hook event", names));
            }
        }
    };

    // The events are in "hooks", or at the top of the file. Next to "hooks", there can be settings of other programs, so only
    // names that are close to an event are mistakes there.
    bool has_hooks = false;
    size_t i = 0, n = 0;
    yyjson_val* name = nullptr;
    yyjson_val* value = nullptr;
    yyjson_obj_foreach(file.root(), i, n, name, value) {
        if (!yyjson_equals_str(name, "hooks") || yyjson_is_null(value)) continue;
        if (!yyjson_is_obj(value)) return Result<HooksFile>::Err(file.place(name) + ": \"hooks\" has to be an object, from { to }.");
        read_events(value, hook_event_names(), true);
        has_hooks = true;
    }
    std::vector<std::string> names = hook_event_names();
    names.push_back("hooks");
    read_events(file.root(), names, !has_hooks);
    if (!missing.empty()) {
        out.mistakes.push_back(printable_path(path) + ": Proteus has no event " + list_words(missing) + ", so the hooks for " +
                               (missing.size() == 1 ? "it" : "these") + " never run.");
    }
    return Result<HooksFile>::Ok(std::move(out));
}

Status HookEngine::load_from_overlay(const OverlayFS& overlay,
                                     std::vector<std::string>* warnings_out,
                                     const std::vector<std::string>& more_files) {
    std::string problems;
    const auto broken = [&](const std::string& why) { problems += why + (why.ends_with('.') ? " " : ". "); };
    const auto warn = [&](const std::string& what) { if (warnings_out) warnings_out->push_back(what); };
    std::vector<std::string> not_loaded;  // files in the folders for plugins that look like one
    // Project -> User -> Zip execution order!
    for (Layer layer : {Layer::Project, Layer::User, Layer::Zip}) {
        const std::string& root = overlay.layer_root(layer);

        // 1. Load external hooks.json if present
        if (auto raw = overlay.read_layer_file(layer, "hooks.json"); raw.ok()) {
            auto file = parse_hooks_json(*raw.value, join_path(root, "hooks.json"), layer);
            if (!file.ok()) broken(file.error->message);
            const HooksFile found = file.value.value_or(HooksFile{});
            for (const auto& spec : found.hooks) add_shell_hook(spec);
            for (const auto* messages : {&found.mistakes, &found.unusable}) std::for_each(messages->begin(), messages->end(), warn);
        } else if (raw.error->code != kErrNoFile) {
            broken(raw.error->message);
        }

        // 2. Scan hooks/*.js and hooks/*.ts
        std::string unreadable;
        const auto names = overlay.list_layer_files(layer, "hooks", &unreadable);
        if (!unreadable.empty()) warn(unreadable + ". The plugins in it don't load.");
        for (const auto& fn : names) {
            std::string rel = join_path("hooks", fn);
            if (!fn.ends_with(".js") && !fn.ends_with(".ts")) {
                const std::string low = to_lower(fn);
                for (const char* ending : {".js", ".ts", ".mjs", ".mts", ".cjs", ".cts"}) {
                    if (low.ends_with(ending)) not_loaded.push_back(join_path(root, rel));
                    else if (overlay.read_layer_file(layer, rel + "/index" + ending).ok()) not_loaded.push_back(join_path(root, rel + "/index" + ending));
                }
                continue;
            }
            if (fn.ends_with(".d.ts")) continue;  // only says which types there are
            auto raw = overlay.read_layer_file(layer, rel);
            if (!raw.ok()) {
                warn("Plugin '" + fn + "' doesn't load: " + raw.error->message);
                continue;
            }
            std::string pname = fn.substr(0, fn.rfind('.'));
            auto st = load_js_plugin_source(pname, *raw.value, join_path(root, rel), layer);
            if (!st.ok()) warn(st.error->message);
        }
    }
    for (const auto& path : more_files) {
        if (const auto st = load_hooks_json_explicit(path, warnings_out); !st.ok()) broken("Can't use this hooks config: " + st.error->message);
    }

    std::set<std::string> tools = own_tool_names();
    for (const auto& tool : plugin_tool_specs()) tools.insert(tool.name);
    const std::lock_guard<std::mutex> lk(registered_.mu);
    std::string commands;
    for (const auto& hook : registered_.shell_hooks) {
        commands += hook.command + "\n";
        for (const auto& arg : hook.args) commands += arg + "\n";
        if (const std::string mistake = matcher_mistake(hook, tools); !mistake.empty()) warn(hook.place + ": " + mistake);
    }
    // Hooks can also run files of these kinds.
    for (const auto& path : not_loaded) {
        if (commands.find(path.substr(path.rfind('/') + 1)) != std::string::npos) continue;
        warn(printable_path(path) + " isn't loaded, because plugins have to be .js or .ts files right in this folder.");
    }
    if (problems.empty()) return Status::Ok();
    return Status::Err(problems + "Proteus doesn't start without its hooks, because one of them may be there to block something.");
}

namespace {

// Everything that Proteus has in its environment, and one variable more.
std::vector<std::string> hook_environment(const std::string& name, const std::string& value) {
    std::vector<std::string> out;
    for (char** entry = environ; entry && *entry; ++entry) {
        if (!std::string_view(*entry).starts_with(name + "=")) out.emplace_back(*entry);
    }
    out.push_back(name + "=" + value);
    return out;
}

std::string hook_replace(std::string text, std::string_view what, std::string_view with) {
    for (size_t at = text.find(what); at != std::string::npos; at = text.find(what, at + with.size())) text.replace(at, what.size(), with);
    return text;
}

// The shell for a hook that was written for Claude Code. That is bash, unless the hook names PowerShell or Windows has no
// bash. `own` is the user's setting.
ResolvedShell hook_shell_of_claude_code(const std::string& wanted, const std::string& own, bool windows, bool& other_shell) {
    if (wanted != "powershell") {
        if (!windows) return {"/bin/sh", {"-c"}, "sh", "/bin/sh"};
        const ResolvedShell mine = resolve_shell_spec(own, true);
        if ((mine.kind == "bash" || mine.kind == "sh") && !is_wsl_bash(mine.program)) return mine;
        if (const std::string bash = find_windows_bash("bash"); !bash.empty()) return {bash, {"-c"}, "bash", bash};
        if (find_program("gash.exe").ok()) return resolve_shell_spec("gash", true);
        other_shell = true;
    }
    const bool newer = find_program(windows ? "pwsh.exe" : "pwsh").ok();
    return resolve_shell_spec(newer || !windows ? "pwsh" : "powershell", windows);
}

bool hook_is_json(std::string_view printed) {
    yyjson_doc* json = yyjson_read(printed.data(), printed.size(), 0);
    yyjson_doc_free(json);
    return json != nullptr;
}

// Whether PowerShell takes this for a text and not for a program: "C:\tools\guard.exe" with nothing in front of the quotes.
bool hook_is_only_text(const std::string& command) {
    const std::string text = trim(command);
    if (text.size() < 2 || (text[0] != '"' && text[0] != '\'')) return false;
    for (size_t i = 1; i < text.size(); ++i) {
        if (text[0] == '"' && text[i] == '`') ++i;
        else if (text[i] == text[0] && i + 1 < text.size() && text[i + 1] == text[0]) ++i;
        else if (text[i] == text[0]) return i + 1 == text.size();
    }
    return false;
}

std::string hook_in_messages(const ShellHookSpec& spec) {
    return spec.place.empty() ? "The " + spec.event_name + " hook \"" + hook_words(spec.command) + "\"" : spec.place + ": This " + spec.event_name + " hook";
}

// The text of a hook that the model gets to read.
std::string hook_context(const std::string& printed) {
    constexpr size_t kMost = 10000;
    if (printed.size() <= kMost) return printed;
    return printed.substr(0, utf8_complete_length(std::string_view(printed).substr(0, kMost))) +
           "\n[The hook has printed more. These are the first " + std::to_string(kMost) + " bytes.]";
}

}  // namespace

HookRun HookEngine::run_shell_hook(const ShellHookSpec& spec, const std::string& payload_json, const std::function<bool()>& should_cancel) const {
    // The time limit covers all of it: starting the hook, writing its input and waiting for its end.
    const int limit_ms = spec.timeout_ms > 0 ? spec.timeout_ms : 10000;
    const int64_t deadline = unix_now_ms() + limit_ms;
    if (hook_time_left(deadline) <= 0) return HookRun{.outcome = {.cut_off = true}};  // Proteus ends, and other hooks have used up the time
    // Of each pair, the first one is the end to read from. What is still open at the end gets closed.
    struct Pipe {
        int fds[2]{-1, -1};
        ~Pipe() { shut(0), shut(1); }
        void shut(int end) {
            if (fds[end] >= 0) close(std::exchange(fds[end], -1));
        }
        int& operator[](int end) { return fds[end]; }
    } in_pipe, out_pipe, err_pipe;
    bool other_shell = false;
    const auto cant_start = [&](const std::string& why) { return HookRun{.failure = "can't start: " + why, .other_shell = other_shell}; };
    if (!open_pipe(in_pipe.fds) || !open_pipe(out_pipe.fds) || !open_pipe(err_pipe.fds)) return cant_start(std::strerror(errno));

    std::vector<std::string> argv_s;
    std::string raw_arguments, temp_script;
    const bool is_win = hooks_is_windows_host();
    // Claude Code's hooks find the files of the project with this.
    const std::string placeholder = "${CLAUDE_PROJECT_DIR}", project = native_path(project_dir_);
    if (should_direct_exec_hook(spec, is_win)) {
        std::string prog = trim(spec.command);
        if (prog.starts_with("/zip/")) {
            auto mat = materialize_zip_hook(prog);
            if (!mat.ok()) return cant_start(mat.error->message);
            prog = *mat.value;
        }
        argv_s.reserve(1 + spec.args.size());
        argv_s.push_back(std::move(prog));
        for (const auto& a : spec.args) argv_s.push_back(a);
        if (spec.claude_code) {
            for (std::string& a : argv_s) a = hook_replace(a, placeholder, project);
        }
    } else if (spec.claude_code || is_win || !shell_.empty()) {
        const ResolvedShell shell = spec.claude_code ? hook_shell_of_claude_code(spec.shell, shell_, is_win, other_shell) : resolve_shell_spec(shell_, is_win);
        std::string command = spec.command;
        const bool powershell = shell.kind == "powershell" || shell.kind == "pwsh";
        if (powershell && hook_is_only_text(command)) {
            HookRun nothing = cant_start("PowerShell only shows a text in quotes. Write & in front of it");
            nothing.only_text = true;
            return nothing;
        }
        if (spec.claude_code && powershell) command = hook_replace(command, placeholder, "${env:CLAUDE_PROJECT_DIR}");
        auto call = prepare_shell_call(shell, command, "", is_win);
        if (!call.ok()) return cant_start(call.error->message);
        argv_s = std::move(call.value->argv);
        raw_arguments = std::move(call.value->raw_arguments);
        temp_script = std::move(call.value->script_path);
    } else {
        argv_s = {"/bin/sh", "-c", spec.command};
    }
    auto cleanup_script = [&]() {
        if (!temp_script.empty()) {
            std::remove(temp_script.c_str());
            temp_script.clear();
        }
    };
    ProgramStart start;
    start.argv = argv_s;
    start.raw_arguments = raw_arguments;
    start.in = in_pipe[0];
    // Nobody reads what a hook in the background prints.
    start.out = spec.in_background ? -1 : out_pipe[1];
    start.err = spec.in_background ? -1 : err_pipe[1];
    if (spec.claude_code && !project.empty()) {
        start.env = hook_environment("CLAUDE_PROJECT_DIR", project);
        struct stat there {};
        if (stat(project_dir_.c_str(), &there) == 0 && S_ISDIR(there.st_mode)) start.cwd = project_dir_;
    }
    // Without a group of its own: a hook may ask something on the terminal, and only the group of
    // Proteus can read from it.
    start.own_group = spec.in_background;
    auto started = start_program(start);
    in_pipe.shut(0);
    out_pipe.shut(1);
    err_pipe.shut(1);

    if (!started.ok()) {
        cleanup_script();
        return cant_start(started.error->message);
    }
    const pid_t pid = started.value->pid();

    // Another thread writes the input, because a hook can read it slowly or not at all. It ends when
    // the hook does, and nothing waits for it.
    const auto write_input = [fd = std::exchange(in_pipe[1], -1), input = payload_json] {
        for (size_t sent = 0; sent < input.size();) {
            const ssize_t n = write(fd, input.data() + sent, input.size() - sent);
            if (n > 0) sent += static_cast<size_t>(n);
            else if (n == 0 || errno != EINTR) break;
        }
        close(fd);
    };
    if (spec.in_background) {
        started.value->outlive_us();
        std::thread([write_input, pid, program = std::move(*started.value), script = std::exchange(temp_script, ""), spec, failed = background_] {
            write_input();
            int status = 0;
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
            if (!script.empty()) std::remove(script.c_str());
            // What it answers comes too late. But if a shell hasn't found the program, the user has to know.
            const int code = decode_wait_status(status);
            if (code != 126 && code != 127) return;
            const std::lock_guard<std::mutex> lk(failed->mu);
            failed->hooks.emplace_back(spec, "ended with exit code " + std::to_string(code) + ", so its program " + (code == 127 ? "isn't there" : "can't be started"));
        }).detach();
        return {};
    }
    std::thread(write_input).detach();

    fcntl(out_pipe[0], F_SETFL, fcntl(out_pipe[0], F_GETFL, 0) | O_NONBLOCK);
    fcntl(err_pipe[0], F_SETFL, fcntl(err_pipe[0], F_GETFL, 0) | O_NONBLOCK);

    std::string stdout_buf, stderr_buf;
    bool out_open = true, err_open = true;
    // Reads what there is, and notices when nobody can write any more.
    const auto read_all = [](int fd, std::string& into, bool& open) {
        char buf[4096];
        while (open) {
            const ssize_t n = read(fd, buf, sizeof(buf));
            if (n > 0) into.append(buf, static_cast<size_t>(n));
            else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) break;
            else open = false;
        }
    };
    int status = 0;
    bool reaped = false, timed_out = false, cancelled = false;
    // Once the hook has ended, a program that it has started can still have its output open. That one may have the answer,
    // as the last program of a pipeline does, or it may go on for hours. So it has a moment.
    constexpr int64_t kMomentMs = 1000;
    int64_t moment_ends = 0;
    while (!reaped || out_open || err_open) {
        if (!reaped) {
            const pid_t ended = waitpid(pid, &status, WNOHANG);
            reaped = ended == pid || (ended < 0 && errno != EINTR);
            if (reaped) moment_ends = std::min(deadline, unix_now_ms() + kMomentMs);
        }
        read_all(out_pipe[0], stdout_buf, out_open);
        read_all(err_pipe[0], stderr_buf, err_open);
        const int64_t left = hook_time_left(reaped ? moment_ends : deadline);
        // Exit code 2 has decided it already.
        if (reaped && (left <= 0 || decode_wait_status(status) == 2)) break;
        // When Proteus ends, everything is cancelled, but hooks still have a short time.
        cancelled = !reaped && !ends_soon() && should_cancel && should_cancel();
        timed_out = !reaped && left <= 0;
        if (cancelled || timed_out) break;
        struct pollfd pfds[2]{};
        nfds_t nfds = 0;
        if (out_open) pfds[nfds++] = {out_pipe[0], POLLIN, 0};
        if (err_open) pfds[nfds++] = {err_pipe[0], POLLIN, 0};
        const int wait_ms = static_cast<int>(std::min<int64_t>(left, 50));
        if (nfds == 0) usleep(2000);
        else if (poll(pfds, nfds, wait_ms) < 0) usleep(10000);
    }

    out_pipe.shut(0);
    err_pipe.shut(0);
    if (!reaped) {
        started.value->kill_with_children();
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    }
    cleanup_script();
    const std::string printed = trim(json_file_text(clean_json_text(std::move(stdout_buf))));
    const std::string errors = trim(to_valid_utf8(without_exit_code_script(stderr_buf)));
    const int exit_code = decode_wait_status(status);

    // A signal that ends Proteus often reaches its hooks, too. They may be gone a moment before Proteus knows of it, and
    // some end with a code of their own.
    const int number = exit_code - 128;
    const bool asked_to_end = number == SIGHUP || number == SIGINT || number == SIGQUIT || number == SIGTERM;
    for (int i = 0; i < 100 && asked_to_end && reaped && !ends_soon(); ++i) usleep(5000);

    HookRun run{.other_shell = other_shell};
    const HookEvent ev = spec.event;
    const bool about_tools = ev == HookEvent::PreToolUse || ev == HookEvent::PostToolUse;
    const std::string answer(hook_answer_in(ev, printed));
    const char* const no_object = "answered with JSON that isn't an object, from { to }";
    if (!answer.empty() || printed.starts_with('{')) {
        hook_read_answer(ev, answer.empty() ? printed : answer, run);
    } else if (hook_can_refuse(ev) && hook_names_an_answer(printed)) {
        run.failure = "printed an answer in JSON that can't be read, because of the text around it";
        run.unreadable = true;
    } else if (spec.fail_closed && !spec.claude_code && hook_can_refuse(ev) && !printed.empty()) {
        run.failure = hook_is_json(printed) ? no_object : "didn't answer in JSON: " + hook_words(printed);
    } else if (ev == HookEvent::PrePrompt || ev == HookEvent::SessionStart || ev == HookEvent::PreCompact) {
        if (exit_code == 0 && reaped) run.outcome.extra_context = hook_context(printed);
    } else if (about_tools && (printed.starts_with('"') || printed.starts_with('[')) && hook_is_json(printed)) {
        run.failure = no_object;
    }
    // Python and others also end with 2 if there is no such script. The model would have to go on because of that.
    const bool no_script = ev == HookEvent::TurnEnd && printed.empty() && (errors.find("No such file") != std::string::npos || errors.find("can't open") != std::string::npos);
    if (exit_code == 2 && reaped && hook_can_refuse(ev) && !no_script) {
        const std::string reason = run.outcome.action == HookAction::Deny ? run.outcome.reason : "", said = trim(hook_errors_without_source(errors));
        const std::string context = run.failure.empty() ? run.outcome.extra_context : "";
        run = {.outcome = {.action = HookAction::Deny,
                           .reason = !reason.empty() ? reason : !said.empty() ? said : "Blocked by shell hook (exit 2)",
                           .extra_context = context,
                           .stop = run.outcome.stop},
               .message = run.message};
        return run;
    }
    // The user has pressed Esc, or Proteus ends. That isn't the hook's mistake, but nobody knows what it would have done.
    if (cancelled || (ends_soon() && (timed_out || exit_code != 0))) {
        run.outcome.cut_off = true;
        run.failure.clear();
        if (run.outcome.action == HookAction::Allow) run.outcome.action = HookAction::Continue;
        return run;
    }
    if (timed_out) {
        run.failure = "timed out after " + hook_limit_text(limit_ms) + ", so Proteus has stopped it. Its " + (spec.claude_code ? "\"timeout\"" : "\"timeoutMs\"") +
                      " sets this limit";
    } else if (exit_code != 0) {
        const std::string why = hook_words(hook_errors_without_source(errors));
        run.failure = "ended with exit code " + std::to_string(exit_code) + (why.empty() ? "" : ": " + why);
    }
    // What a hook has said before it failed counts, but nobody knows whether it was done, so it can't approve anything.
    if (!run.failure.empty() && run.outcome.action == HookAction::Allow) run.outcome.action = HookAction::Continue;
    return run;
}

std::string add_hook_facts(const std::string& payload, const std::vector<std::pair<std::string, std::string>>& facts) {
    if (!payload.starts_with('{')) return payload;
    std::string added;
    for (const auto& [name, value] : facts) {
        if (!value.empty()) added += json_quoted(name) + ":" + json_quoted(value) + ",";
    }
    const std::string rest = payload.substr(1);
    if (!added.empty() && trim(rest).starts_with('}')) added.pop_back();
    return "{" + added + rest;
}

std::string why_turn_ended(const HookOutcome& hooks) {
    if (!hooks.stop) return "";
    const std::string reason = trim(*hooks.stop);
    return hooks.stopped_by + " has ended the turn" + (reason.empty() ? "." : ": " + reason);
}

std::optional<HookVerdict> verdict_of(const HookOutcome& before) {
    if (before.action == HookAction::Ask) return HookVerdict{false, before.reason};
    if (before.action == HookAction::Allow) return HookVerdict{true};
    return std::nullopt;
}

std::string output_after_hooks(std::string output, const HookOutcome& before, const HookOutcome& after) {
    if (after.cut_off) {
        output = "[This call may have been carried out. Its output isn't shown, because a hook was stopped before it was done with it]";
    } else if (after.updated_output) {
        output = *after.updated_output;
    }
    const auto add = [&](const std::string& text) {
        if (!text.empty()) output += (output.empty() ? "" : "\n\n") + text;
    };
    if (after.action == HookAction::Deny && !after.reason.empty()) add("A hook objects to this: " + after.reason);
    add(before.extra_context);
    add(after.extra_context);
    return output;
}

namespace {

// What the names of some events depend on.
struct HookSituation {
    std::string tool, shell;
    bool failed = false;  // the tool
    bool in_subagent = false;
    bool compacted = false;

    HookSituation(HookEvent ev, const std::string& payload) {
        yyjson_doc* doc = yyjson_read(payload.data(), payload.size(), 0);
        yyjson_val* facts = yyjson_doc_get_root(doc);
        tool = json_str(facts, "tool");
        shell = json_str(facts, "shell");
        failed = json_bool(facts, "isError");
        in_subagent = !json_str(facts, "agent_id").empty();
        compacted = ev == HookEvent::SessionStart && json_str(facts, "source") == "compact";
        yyjson_doc_free(doc);
    }
    bool is(HookMoment moment) const {
        switch (moment) {
            case HookMoment::Always: return true;
            case HookMoment::AfterSuccess: return !failed;
            case HookMoment::AfterFailure: return failed;
            case HookMoment::MainAgent: return !in_subagent;
            case HookMoment::Subagent: return in_subagent;
        }
        return true;
    }
};

}  // namespace

bool HookEngine::may_approve(const std::string& tool, const std::string& shell) const {
    std::vector<std::string> names = claude_code_tool_names(tool, shell);
    names.push_back(tool);
    const std::lock_guard<std::mutex> lk(registered_.mu);
    return std::any_of(registered_.handlers.begin(), registered_.handlers.end(), [](const PluginHandler& handler) {
               return handler.event.event == HookEvent::PreToolUse && !handler.of_project;
           }) ||
           std::any_of(registered_.shell_hooks.begin(), registered_.shell_hooks.end(), [&](const ShellHookSpec& hook) {
               if (hook.event != HookEvent::PreToolUse || hook.layer == Layer::Project || hook.in_background || !hook.problem.empty()) return false;
               if (hook.claude_code) return claude_code_matches(hook, tool, shell);
               return std::any_of(names.begin(), names.end(), [&](const std::string& name) { return matcher_matches(hook.matcher, name); });
           });
}

HookOutcome HookEngine::fire(HookEvent ev,
                             const std::string& payload_json,
                             const std::string& match_subject,
                             const std::function<bool()>& should_cancel,
                             const std::string& workspace_dir) {
    HookOutcome combined;
    const HookSituation now(ev, payload_json);
    const bool about_tools = ev == HookEvent::PreToolUse || ev == HookEvent::PostToolUse;
    std::vector<std::pair<ShellHookSpec, std::string>> failed;
    {
        const std::lock_guard<std::mutex> lk(background_->mu);
        failed.swap(background_->hooks);
    }
    for (const auto& [hook, why] : failed) (void)outcome_of(HookRun{.failure = why}, hook.event, hook_in_messages(hook), hook_in_messages(hook), "");

    std::string cur_payload = payload_json;
    // Returns whether that settles the matter. What has happened already goes to all hooks.
    const auto add = [&](HookOutcome one, bool of_project, const std::string& hook) {
        if (one.stop) one.stopped_by = hook;
        // What comes with a project can't approve anything.
        if (one.action == HookAction::Allow && of_project) one.action = HookAction::Continue;
        // What a hook fills in for the user counts only together with its own approval.
        if (ev == HookEvent::McpElicitation && one.action != HookAction::Allow) one.updated_input.reset();
        const bool too_late = ev == HookEvent::PostToolUse || ev == HookEvent::TurnEnd || !hook_can_refuse(ev);
        if (one.stop && !too_late && one.action != HookAction::Deny) {
            one.action = HookAction::Deny;
            one.reason = one.stop->empty() ? "it wants Proteus to stop here" : *one.stop;
        }
        std::string folder;
        if (ev == HookEvent::PreToolUse && one.updated_input) {
            one.updated_input = usual_tool_args(now.tool, *one.updated_input);
            if (!workspace_dir.empty()) folder = tool_call_folder(workspace_dir, now.tool, *one.updated_input);
        }
        cur_payload = hook_next_payload(ev, cur_payload, one, folder);
        const bool refused = one.action == HookAction::Deny && !one.only_failed;
        hook_combine(combined, std::move(one));
        return refused && ev != HookEvent::PostToolUse && ev != HookEvent::TurnEnd;
    };
    const auto tell = [&](const std::string& event, const std::string& message) {
        if (!message.empty()) report("A hook for " + event + " says: " + sanitize_terminal_preview(trim(message)));
    };

    std::vector<std::pair<size_t, PluginHandler>> handlers;  // with their numbers
    std::vector<ShellHookSpec> matching;
    {
        std::vector<std::string> names{match_subject};
        if (about_tools) {
            for (auto& name : claude_code_tool_names(now.tool, now.shell)) names.push_back(std::move(name));
        }
        std::lock_guard<std::mutex> lk(registered_.mu);
        for (size_t i = 0; i < registered_.handlers.size(); ++i) {
            const PluginHandler& handler = registered_.handlers[i];
            // After a compaction, the context of the session is still there. Only Claude Code's hooks want to know about it.
            if (handler.event.event == ev && now.is(handler.event.moment) && !now.compacted) handlers.emplace_back(i, handler);
        }
        for (const auto& s : registered_.shell_hooks) {
            const bool fits = s.claude_code || (!now.compacted && std::any_of(names.begin(), names.end(), [&](const std::string& name) {
                                  return matcher_matches(s.matcher, name);
                              }));
            if (s.event == ev && now.is(s.moment) && fits) matching.push_back(s);
        }
    }

    // A server's question can't wait for a plugin that is waiting for that server, and neither for one that could be waiting
    // for such a plugin. So no plugin decides about it then.
    const auto asks_who_waits = [&] {
        if (ev != HookEvent::McpSampling && ev != HookEvent::McpElicitation) return false;
        std::lock_guard<std::mutex> lk(registered_.mu);
        return std::any_of(std::begin(registered_.called_servers), std::end(registered_.called_servers),
                           [&](const std::string& server) { return !server.empty() && match_subject.ends_with(":" + server); });
    };

    // 1. Handlers of plugins. One that fails doesn't keep the others from running.
    for (const auto& [number, handler] : handlers) {
        const std::string input = add_hook_facts(cur_payload, {{"hook_event_name", handler.event_name}});
        Runtime& runtime = runtime_of(handler.of_project);
        bool no_answer = asks_who_waits();
        const auto lk = lock_unless(runtime.mu, [&] { return no_answer || (no_answer = asks_who_waits()) || (should_cancel && should_cancel()); });
        if (no_answer) {
            combined.action = HookAction::Deny;
            combined.reason = "the plugins can't decide about it while one of them waits for this server";
            return combined;
        }
        auto res = lk ? call_js_locked(runtime.plugins, "__proteus_fire", std::to_string(number), input, event_limit_ms_, should_cancel) : hook_cancelled();
        if (!res.ok() && (ends_soon() || res.error->code == kHookCancelled)) {
            combined.cut_off = true;  // that isn't the plugin's fault
            break;
        }
        HookRun run;
        if (res.ok()) hook_read_answer(ev, clean_json_text(std::move(*res.value)), run);
        else run.failure = "failed: " + hook_words(res.error->message);
        if (run.outcome.action == HookAction::Deny && run.outcome.reason.empty()) run.outcome.reason = "Blocked by plugin " + handler.plugin;
        if (run.outcome.action == HookAction::Ask && run.outcome.reason.empty()) run.outcome.reason = "Confirmation requested by plugin " + handler.plugin;
        tell(handler.event_name, run.message);
        const std::string hook = "Plugin '" + handler.plugin + "': Its " + handler.event_name + " handler";
        const bool may_guard = ev == HookEvent::PreToolUse && !handler.fail_closed;
        const std::string strict = may_guard ? "It may be there to refuse the call" : handler.fail_closed.value_or(false) ? "It has \"failClosed\"" : "";
        const std::string way_out = may_guard ? " If it only watches, add {failClosed: false} to its agent.on()." : "";
        if (add(outcome_of(std::move(run), ev, hook, "plugin " + std::to_string(number), strict, way_out), handler.of_project, hook)) return combined;
    }

    // 2. Run matching external shell JSON hooks
    // Like Claude Code, Proteus runs a hook only once for an event if several matchers of a file have it. A copy with other
    // settings, or from another file, is a hook of its own, because it could be there to replace one that guards something.
    std::set<std::vector<std::string>> done;
    for (const auto& spec : matching) {
        if (!ends_soon() && should_cancel && should_cancel()) {
            combined.cut_off = true;
            break;
        }
        std::string input;
        if (spec.claude_code) {
            auto theirs = claude_code_input(spec, cur_payload, match_subject, project_dir_);
            if (!theirs) continue;
            input = std::move(*theirs);
            // With the input, because a hook that has run before a change has not seen it.
            std::vector<std::string> all{std::to_string(static_cast<int>(spec.layer)), spec.file, spec.shell, spec.problem, std::to_string(spec.timeout_ms),
                                         std::string{spec.in_background ? '1' : '0', spec.fail_closed ? '1' : '0', spec.may_fail ? '1' : '0'}, input, spec.command};
            all.insert(all.end(), spec.args.begin(), spec.args.end());
            if (!done.insert(std::move(all)).second) continue;
        } else {
            input = add_hook_facts(cur_payload, {{"hook_event_name", spec.event_name}});
        }
        const std::string& event = spec.event_name;
        const std::string hook = hook_in_messages(spec);
        HookRun run = spec.problem.empty() ? run_shell_hook(spec, input, should_cancel) : HookRun{.failure = spec.problem};
        std::string strict = spec.fail_closed ? spec.claude_code ? "It has \"onFailure\": \"block\"" : "It has \"failClosed\"" : "";
        if (spec.claude_code) {
            if (ev == HookEvent::PreToolUse && run.outcome.updated_input) {
                auto args = claude_code_args(cur_payload, *run.outcome.updated_input);
                if (args.ok()) {
                    run.outcome.updated_input = std::move(*args.value);
                } else {
                    run.outcome.updated_input.reset();
                    run.failure = "answered with an input for the tool that can't be used: " + args.error->message;
                    run.unreadable = true;
                }
            }
            // Here, too, the model goes on with it.
            if (ev == HookEvent::TurnEnd && !run.outcome.extra_context.empty()) {
                std::string& reason = run.outcome.reason;
                reason += (reason.empty() ? "" : "\n") + std::exchange(run.outcome.extra_context, "");
                run.outcome.action = HookAction::Deny;
            }
            if (ev == HookEvent::PreCompact) run.outcome.instructions = std::exchange(run.outcome.extra_context, "");
            const bool guards = ev == HookEvent::PreToolUse && !spec.may_fail;
            if (run.other_shell && guards && strict.empty()) strict = "It is probably for bash, which isn't on this computer";
            if (run.only_text && guards && strict.empty()) strict = "It may be there to refuse the call";
        }
        tell(event, run.message);
        if (add(outcome_of(std::move(run), ev, hook, hook, strict), spec.layer == Layer::Project, hook)) return combined;
    }
    return combined;
}

std::vector<ToolSpec> HookEngine::plugin_tool_specs() const {
    std::lock_guard<std::mutex> lk(registered_.mu);
    return {registered_.plugin_tools.begin(), registered_.plugin_tools.end()};
}

// Whose plugin has registered something under this name. Nothing if there is no such thing.
template <typename T>
static std::optional<bool> hook_is_of_project(std::mutex& mu, const std::vector<T>& list, const std::string& name) {
    std::lock_guard<std::mutex> lk(mu);
    for (const T& item : list) {
        if (item.name == name) return item.of_project;
    }
    return std::nullopt;
}

bool HookEngine::has_plugin_tool(const std::string& name) const {
    return hook_is_of_project(registered_.mu, registered_.plugin_tools, name).has_value();
}

ToolExecutionResult HookEngine::execute_plugin_tool(const std::string& name,
                                                    const std::string& args_json,
                                                    const std::function<bool()>& should_cancel) {
    Runtime& runtime = runtime_of(hook_is_of_project(registered_.mu, registered_.plugin_tools, name).value_or(false));
    const auto lk = lock_unless(runtime.mu, should_cancel);
    Impl* const plugins = lk ? runtime.plugins : nullptr;
    auto res = lk ? call_js_locked(plugins, "__proteus_exec_tool", name, args_json, tool_limit_ms_, should_cancel) : hook_cancelled();
    if (!res.ok()) return {"Plugin tool error: " + res.error->message, true, "", "allow"};
    ToolExecutionResult out{std::move(*res.value), false, "", "allow"};
    out.images = std::move(plugins->images);
    return out;
}

std::vector<PluginCommandInfo> HookEngine::plugin_commands() const {
    std::lock_guard<std::mutex> lk(registered_.mu);
    return registered_.plugin_commands;
}

bool HookEngine::has_plugin_command(const std::string& name) const {
    return hook_is_of_project(registered_.mu, registered_.plugin_commands, name).has_value();
}

Result<std::string> HookEngine::invoke_plugin_command(const std::string& name,
                                                      const std::string& arg_text,
                                                      const std::function<bool()>& should_cancel) {
    Runtime& runtime = runtime_of(hook_is_of_project(registered_.mu, registered_.plugin_commands, name).value_or(false));
    const auto lk = lock_unless(runtime.mu, should_cancel);
    if (!lk) return hook_cancelled();
    Impl* const plugins = runtime.plugins;
    if (plugins) plugins->last_ui_notify.clear();
    auto res = call_js_locked(plugins, "__proteus_exec_cmd", name, arg_text, tool_limit_ms_, should_cancel);
    if (!res.ok()) return res;
    std::string out = plugins->last_ui_notify;
    if (!res.value->empty()) {
        if (!out.empty()) out.push_back('\n');
        out += *res.value;
    }
    return Result<std::string>::Ok(std::move(out));
}

std::map<std::string, std::string> HookEngine::status_slots() const {
    std::lock_guard<std::mutex> lk(registered_.mu);
    return registered_.status_slots;
}

std::vector<LoadedPluginInfo> HookEngine::loaded_plugins() const {
    std::lock_guard<std::mutex> lk(registered_.mu);
    return registered_.plugins;
}

size_t HookEngine::shell_hook_count() const {
    std::lock_guard<std::mutex> lk(registered_.mu);
    return registered_.shell_hooks.size();
}

bool HookEngine::has_tool_hooks() const {
    std::lock_guard<std::mutex> lk(registered_.mu);
    const auto for_tools = [](HookEvent ev) { return ev == HookEvent::PreToolUse || ev == HookEvent::PostToolUse; };
    return std::any_of(registered_.shell_hooks.begin(), registered_.shell_hooks.end(), [&](const auto& hook) { return for_tools(hook.event); }) ||
           std::any_of(registered_.handlers.begin(), registered_.handlers.end(), [&](const auto& handler) { return for_tools(handler.event.event); });
}

}  // namespace proteus
