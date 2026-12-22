#include "hooks/hooks.hpp"

#include "core/json_file.hpp"
#include "core/lock_unless.hpp"
#include "core/process_util.hpp"
#include "core/program.hpp"
#include "core/thread_stack.hpp"
#include "core/utf8.hpp"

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

Result<HookEvent> parse_hook_event(std::string_view name) {
    const std::string s = trim(name);
    for (int i = 0; i <= static_cast<int>(kLastHookEvent); ++i) {
        if (s == hook_event_name(static_cast<HookEvent>(i))) return Result<HookEvent>::Ok(static_cast<HookEvent>(i));
    }
    return Result<HookEvent>::Err("Unknown hook event: " + s);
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
    return out;
}

// What came of one hook.
struct HookRun {
    HookOutcome outcome;
    std::string failure;      // what went wrong, for "This hook ...", such as "ended with exit code 1"
    bool unreadable = false;  // it has refused or changed something, but nobody can tell what
};

struct HookEngine::Impl {
    const HookEngine* engine = nullptr;
    JSRuntime* rt = nullptr;
    JSContext* ctx = nullptr;
    McpManager* mcp = nullptr;
    RegisteredHooks* registered = nullptr;
    std::string current_plugin;
    std::string last_ui_notify;

    // Of the plugin that runs now
    ScriptClock clock;
    const std::function<bool()>* should_cancel = nullptr;
    std::vector<ImageAttachment> images;  // that it has got from MCP servers
    bool is_cancelled() const { return should_cancel && *should_cancel && (*should_cancel)(); }
    // Also when Proteus ends and the hooks have used up the time that they have then.
    bool has_to_stop() const { return is_cancelled() || clock.is_over() || hook_time_left(ScriptClock::kNever) <= 0; }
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

std::string js_exc_str(JSContext* ctx) {
    JSValue exc = JS_GetException(ctx);
    std::string msg = js_to_str(ctx, exc);
    JS_FreeValue(ctx, exc);
    return explain_memory_error(JS_GetRuntime(ctx), msg);
}

int plugin_interrupt_cb(JSContext* ctx, void* opaque) {
    if (static_cast<const HookEngine::Impl*>(opaque)->has_to_stop()) return 1;
    return memory_stops_script(JS_GetRuntime(ctx)) ? 1 : 0;
}

// Registers something under its name, in place of what had the name before.
template <typename T>
void hook_register(std::mutex& mu, std::vector<T>& list, T item) {
    std::lock_guard<std::mutex> lk(mu);
    for (auto& existing : list) {
        if (existing.name == item.name) {
            existing = std::move(item);
            return;
        }
    }
    list.push_back(std::move(item));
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

// Reads what a hook has answered in JSON.
void hook_read_answer(HookEvent ev, const std::string& json, HookRun& run) {
    const JsonFile answer("its output", json);
    if (!answer.root()) {
        run.failure = "didn't answer in valid JSON (" + answer.problem() + ")";
        // Most of such texts say nothing. But one that has refused or changed something must not be lost.
        for (const char* word : {"ecision\"", "\"updated"}) run.unreadable |= json.find(word) != std::string::npos;
        return;
    }
    const auto unclear = [&](const std::string& what) {
        run.failure = what;
        run.unreadable = true;
    };
    yyjson_val* const specific = yyjson_obj_get(answer.root(), "hookSpecificOutput");
    // Each field can be in either place.
    const auto find = [&](std::initializer_list<const char*> names) -> yyjson_val* {
        for (const char* name : names) {
            for (yyjson_val* object : {answer.root(), specific}) {
                yyjson_val* value = yyjson_obj_get(object, name);
                if (value && !yyjson_is_null(value)) return value;
            }
        }
        return nullptr;
    };
    HookOutcome& out = run.outcome;
    if (yyjson_val* decision = find({"decision", "permissionDecision"})) {
        static const Choices kDecisions{{"allow", "ask", "deny"}, {{"block", "deny"}}};
        const std::string word = yyjson_is_str(decision) ? kDecisions.find(yyjson_get_str(decision)) : "";
        if (word == "allow") out.action = HookAction::Allow;
        else if (word == "ask") out.action = HookAction::Ask;
        else if (word == "deny") out.action = HookAction::Deny;
        else unclear("answered with a decision that isn't " + list_words(kDecisions.words));
        if (word != "allow") out.reason = hook_value(find({"reason", "permissionDecisionReason"})).value_or("");
    }
    out.updated_input = hook_value(find({"updatedInput"}));
    if (ev == HookEvent::PreToolUse && out.updated_input) {
        if (const JsonFile input("\"updatedInput\"", *out.updated_input); !input.root()) {
            unclear("answered with an input for the tool that can't be read (" + input.problem() + ")");
            out.updated_input.reset();
        }
    }
    out.updated_output = hook_value(find({"updatedOutput"}));
    for (const char* name : {"extraContext", "additionalContext"}) {
        const std::string text = hook_value(find({name})).value_or("");
        if (!text.empty()) out.extra_context += (out.extra_context.empty() ? "" : "\n") + text;
    }
}

// Adds what one more hook says. Returns whether that is a refusal, which ends the matter.
bool hook_combine(HookOutcome& all, HookOutcome one) {
    all.cut_off = all.cut_off || one.cut_off;
    if (one.updated_input) all.updated_input = std::move(one.updated_input);
    if (one.updated_output) all.updated_output = std::move(one.updated_output);
    if (!one.extra_context.empty()) all.extra_context += (all.extra_context.empty() ? "" : "\n") + one.extra_context;
    if (one.action == HookAction::Deny || one.action == HookAction::Ask) {
        all.action = one.action;
        all.reason = std::move(one.reason);
    } else if (one.action == HookAction::Allow && all.action == HookAction::Continue) {
        all.action = HookAction::Allow;
    }
    return all.action == HookAction::Deny;
}

// What the next hook gets after one has changed something, so that it judges what will really happen.
std::string hook_next_payload(HookEvent ev, const std::string& payload, const HookOutcome& change) {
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
        yyjson_doc_free(input);
    }
    const std::string out = serialize_mut(doc);
    yyjson_mut_doc_free(doc);
    return out;
}

// What a program has written about an error. PowerShell also shows the line of the script where it is. That line is from
// hooks.json and can have a key in it, so it is left out:
//     At line:1 char:1                 Line |
//     + guard.exe --key ...               1 |  guard.exe --key ...
//     + ~~~~~~~~~                           |  ~~~~~~~~~
std::string hook_errors_without_source(std::string_view errors) {
    std::vector<std::string_view> kept;
    bool in_source = false;
    while (!errors.empty()) {
        const std::string_view line = errors.substr(0, errors.find('\n'));
        errors.remove_prefix(std::min(line.size() + 1, errors.size()));
        const bool was_in_source = std::exchange(in_source, line.starts_with("+ "));
        if (in_source && !was_in_source && kept.size() > 1) kept.pop_back();
        const size_t number = line.find_first_not_of(' '), bar = line.find_first_not_of("0123456789", number);
        const bool numbered = number != std::string_view::npos && bar != std::string_view::npos && bar > number && line.substr(bar).starts_with(" |");
        if (!in_source && !numbered) kept.push_back(line);
    }
    std::string out;
    for (const std::string_view line : kept) out.append(line).push_back('\n');
    return out;
}

// "10 s" or "1500 ms"
std::string hook_limit_text(int ms) { return ms % 1000 ? std::to_string(ms) + " ms" : duration_text(ms); }

// The beginning of what a program has printed, in one line.
std::string hook_words(std::string_view printed) {
    std::string out;
    for (const char c : printed) {
        if (!std::isspace(static_cast<unsigned char>(c))) out.push_back(c);
        else if (!out.empty() && out.back() != ' ') out.push_back(' ');
    }
    out = trim(out);
    constexpr size_t kMost = 300;
    if (out.size() > kMost) out = out.substr(0, utf8_complete_length(std::string_view(out).substr(0, kMost))) + "…";
    return printable_line(out);
}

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

globalThis.__proteus_create_agent = function(pluginName) {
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
      globalThis.__proteus_tools[spec.name] = spec.execute;
      __plugin_register_tool(
        String(spec.name),
        String(spec.description ?? ""),
        JSON.stringify(spec.inputSchema ?? { type: "object", properties: {} })
      );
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
  const { decision, reason, updatedInput, updatedOutput, extraContext } = res;
  return JSON.stringify({ decision, reason, updatedInput, updatedOutput, extraContext });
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
    PluginHandler handler{.plugin = js_to_str(ctx, argv[1])};
    const std::string name = js_to_str(ctx, argv[0]), about = "Plugin '" + handler.plugin + "': ";
    const auto ev = parse_hook_event(name);
    if (!ev.ok()) {
        impl->engine->report(about + "There is no hook event \"" + printable_line(name) + "\"." + did_you_mean(name, hook_event_names()));
        return JS_NewInt32(ctx, -1);
    }
    handler.event = *ev.value;
    const JsonFile options("the options", js_to_str(ctx, argv[2]));
    size_t i = 0, n = 0;
    yyjson_val* option = nullptr;
    yyjson_val* value = nullptr;
    yyjson_obj_foreach(options.root(), i, n, option, value) {
        const std::string typed = yyjson_get_str(option);
        // As in hooks.json, whatever isn't a clear "no" makes a hook strict.
        if (typed == "failClosed") handler.fail_closed = !yyjson_is_false(value) && !yyjson_is_null(value);
        else impl->engine->report(about + "agent.on() has no option \"" + printable_line(typed) + "\"." + did_you_mean(typed, {"failClosed"}));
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

static JSValue js_plugin_register_tool(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
    auto* impl = static_cast<HookEngine::Impl*>(JS_GetContextOpaque(ctx));
    if (impl && argc >= 3) {
        ToolSpec spec{js_to_str(ctx, argv[0]), js_to_str(ctx, argv[1]), js_to_str(ctx, argv[2])};
        hook_register(impl->registered->mu, impl->registered->plugin_tools, std::move(spec));
    }
    return JS_UNDEFINED;
}

static JSValue js_plugin_register_command(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
    auto* impl = static_cast<HookEngine::Impl*>(JS_GetContextOpaque(ctx));
    if (impl && argc >= 3) {
        PluginCommandInfo ci{js_to_str(ctx, argv[0]), js_to_str(ctx, argv[1]),
                             js_to_str(ctx, argv[2])};
        hook_register(impl->registered->mu, impl->registered->plugin_commands, std::move(ci));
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
        impl->registered->called_server = name;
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
        std::string err = js_to_str(ctx, r);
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
    std::lock_guard<std::mutex> lk(mu_);
    if (impl_) {
        if (impl_->ctx) JS_FreeContext(impl_->ctx);
        if (impl_->rt) JS_FreeRuntime(impl_->rt);
        delete impl_;
        impl_ = nullptr;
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

Status HookEngine::ensure_js_runtime_locked() {
    if (impl_ && impl_->ctx) return Status::Ok();
    impl_ = new Impl();
    impl_->engine = this;
    impl_->mcp = mcp_;
    impl_->registered = &registered_;
    impl_->rt = new_js_runtime(256 * 1024 * 1024, "The plugins need");
    if (!impl_->rt) return Status::Err("Failed to create plugin QuickJS runtime");
    use_stack_of_this_thread(impl_->rt);
    JS_SetInterruptHandler(impl_->rt, plugin_interrupt_cb, impl_);

    impl_->ctx = new_js_context(impl_->rt);
    if (!impl_->ctx) return Status::Err("Failed to create plugin QuickJS context");
    JS_SetContextOpaque(impl_->ctx, impl_);

    JSValue g = JS_GetGlobalObject(impl_->ctx);
    JS_SetPropertyStr(impl_->ctx, g, "__plugin_set_status_slot",
                      JS_NewCFunction(impl_->ctx, js_plugin_set_status_slot, "__plugin_set_status_slot", 2));
    JS_SetPropertyStr(impl_->ctx, g, "__plugin_register_hook",
                      JS_NewCFunction(impl_->ctx, js_plugin_register_hook, "__plugin_register_hook", 3));
    JS_SetPropertyStr(impl_->ctx, g, "__plugin_get_env",
                      JS_NewCFunction(impl_->ctx, js_plugin_get_env, "__plugin_get_env", 1));
    JS_SetPropertyStr(impl_->ctx, g, "__plugin_register_tool",
                      JS_NewCFunction(impl_->ctx, js_plugin_register_tool, "__plugin_register_tool", 3));
    JS_SetPropertyStr(impl_->ctx, g, "__plugin_register_command",
                      JS_NewCFunction(impl_->ctx, js_plugin_register_command, "__plugin_register_command", 3));
    JS_SetPropertyStr(impl_->ctx, g, "__plugin_log",
                      JS_NewCFunction(impl_->ctx, js_plugin_log, "__plugin_log", 2));
    JS_SetPropertyStr(impl_->ctx, g, "__plugin_ui_notify",
                      JS_NewCFunction(impl_->ctx, js_plugin_ui_notify, "__plugin_ui_notify", 1));
    JS_SetPropertyStr(impl_->ctx, g, "__plugin_mcp_call",
                      JS_NewCFunction(impl_->ctx, js_plugin_mcp_call, "__plugin_mcp_call", 3));
    JS_FreeValue(impl_->ctx, g);

    JSValue boot = JS_Eval(impl_->ctx, kPluginRuntimeBootstrap, std::strlen(kPluginRuntimeBootstrap),
                           "<plugin_bootstrap>", JS_EVAL_TYPE_GLOBAL);
    if (JS_IsException(boot)) {
        std::string err = js_exc_str(impl_->ctx);
        JS_FreeValue(impl_->ctx, boot);
        return Status::Err("Plugin runtime bootstrap error: " + err);
    }
    JS_FreeValue(impl_->ctx, boot);
    return Status::Ok();
}

static constexpr int kHookCancelled = -2;  // the code of an error
static Result<std::string> hook_cancelled() { return Result<std::string>::Err("Cancelled by user", kHookCancelled); }

Result<std::string> HookEngine::call_js_locked(const char* function,
                                               const std::string& first,
                                               const std::string& second,
                                               int limit_ms,
                                               const std::function<bool()>& should_cancel) {
    using Answer = Result<std::string>;
    if (!impl_ || !impl_->ctx) return Answer::Err("The plugin runtime isn't initialized");
    JSContext* ctx = impl_->ctx;
    use_stack_of_this_thread(impl_->rt);
    impl_->clock.start(limit_ms);
    impl_->should_cancel = &should_cancel;
    impl_->images.clear();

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
    Answer res = pump_and_extract_promise(impl_->rt, ctx, prom);
    JS_FreeValue(ctx, prom);
    resume_garbage_collection(impl_->rt);

    if (!res.ok() && impl_->is_cancelled()) res = hook_cancelled();
    else if (!res.ok() && impl_->clock.is_over()) res = Answer::Err("It took longer than " + hook_limit_text(limit_ms));
    impl_->should_cancel = nullptr;
    return res;
}

Status HookEngine::load_js_plugin_source(const std::string& plugin_name,
                                         const std::string& source_code,
                                         const std::string& display_path,
                                         Layer layer) {
    std::lock_guard<std::mutex> lk(mu_);
    auto st = ensure_js_runtime_locked();
    if (!st.ok()) return st;
    use_stack_of_this_thread(impl_->rt);

    impl_->current_plugin = plugin_name;
    impl_->clock.start(event_limit_ms_);

    const ScriptFrame frame{
        "globalThis.__proteus_default = undefined;\n"
        "(() => {\n",
        "\n})();\n"
        "if (typeof globalThis.__proteus_default === 'function') {\n"
        "  globalThis.__proteus_default(globalThis.__proteus_create_agent(\"" + plugin_name + "\"));\n"
        "}\n",
        "globalThis.__proteus_default"};
    JSValue v = eval_script(impl_->ctx, source_code, frame, display_path.c_str());
    resume_garbage_collection(impl_->rt);
    if (JS_IsException(v)) {
        std::string err = js_exc_str(impl_->ctx);
        JS_FreeValue(impl_->ctx, v);
        return Status::Err("Plugin '" + plugin_name + "' load error: " + err);
    }
    JS_FreeValue(impl_->ctx, v);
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

HookOutcome HookEngine::outcome_of(HookRun run, HookEvent ev, const std::string& hook, const std::string& id, bool fail_closed) const {
    if (run.outcome.cut_off && fail_closed && run.outcome.action != HookAction::Deny) {
        run.outcome.action = HookAction::Deny;
        run.outcome.reason = hook + " wasn't done when Proteus ended.";
    }
    if (run.failure.empty()) return std::move(run.outcome);
    // The others only tell what happens. And at the end of a turn, a refusal means that the model has to go on, but it can't
    // do anything about a broken hook.
    const bool can_refuse = ev != HookEvent::SessionStart && ev != HookEvent::SessionEnd && ev != HookEvent::PreCompact && ev != HookEvent::SubagentEnd;
    const bool may_have = run.unreadable && ev != HookEvent::TurnEnd;
    const bool refuses = run.outcome.action == HookAction::Deny || (can_refuse && (fail_closed || may_have));
    std::string what = hook + " " + run.failure;
    if (!what.ends_with('.')) what += '.';
    const bool answered = run.outcome.action != HookAction::Continue || run.outcome.updated_input || run.outcome.updated_output;
    std::string so = " Proteus goes on without it";
    if (refuses && run.outcome.action != HookAction::Deny) {
        so = fail_closed ? " It has \"failClosed\", so Proteus refuses what it was asked about" : " Its answer may be a refusal or a change, so Proteus takes it as a no";
    } else if (answered) {
        so = " Proteus takes the answer that it gave before";
    }
    if (std::unique_lock<std::mutex> lk(report_mu_); reported_.insert(id).second) {
        lk.unlock();
        report(what + so + ", and says this only once per session.");
    }
    if (refuses && run.outcome.action != HookAction::Deny) {
        run.outcome.action = HookAction::Deny;
        run.outcome.reason = what;
        // What a tool has done is done. But its output has not been checked, so the model doesn't get it.
        if (ev == HookEvent::PostToolUse) run.outcome.updated_output = "The output of this call is withheld. " + what;
    }
    return std::move(run.outcome);
}

void HookEngine::add_shell_hook(ShellHookSpec spec) {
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

// Reads one hook of a hooks.json. `which` says where it is: "hooks.json, line 2, column 13: entry 1 of "PreToolUse"".
void hooks_read_entry(const JsonFile& file, yyjson_val* entry, const std::string& which, ShellHookSpec spec, HooksFile& out) {
    if (!yyjson_is_obj(entry)) {
        out.unusable.push_back(which + " isn't an object, from { to }, so it can't run.");
        return;
    }
    yyjson_obj_iter names = yyjson_obj_iter_with(entry);
    if (yyjson_val* first = yyjson_obj_iter_next(&names)) spec.place = file.place(first);
    const auto cant_run = [&](const char* why) { spec.problem = std::string("can't run, because ") + why; };

    JsonSettings from(file, entry, out.mistakes);
    if (yyjson_val* command = from.any("command"); yyjson_is_str(command)) spec.command = yyjson_get_str(command);
    else cant_run("it has no \"command\"");
    from.text("matcher", spec.matcher);
    if (const auto n = from.number("timeoutMs", 1, INT32_MAX)) spec.timeout_ms = static_cast<int>(*n);
    // Whoever writes this wants the hook to block. So it does if it isn't clear what the value means.
    spec.fail_closed = from.any("failClosed") != nullptr;
    from.flag("failClosed", spec.fail_closed);
    bool direct = false, shell = false;
    const bool says_shell = from.flag("shell", shell), says_direct = from.flag("direct", direct);
    if (says_direct || says_shell) spec.exec_mode = (says_direct ? direct : !shell) ? HookExecMode::Direct : HookExecMode::Shell;
    if (yyjson_val* args = from.any("args")) {
        size_t i = 0, n = 0;
        yyjson_val* arg = nullptr;
        yyjson_arr_foreach(args, i, n, arg) {
            if (yyjson_is_str(arg)) spec.args.emplace_back(yyjson_get_str(arg));
        }
        if (!yyjson_is_arr(args) || spec.args.size() != n) cant_run("its \"args\" aren't a list of texts, from [ to ]");
        else if (spec.exec_mode == HookExecMode::Shell) cant_run("a shell takes no \"args\", so one of the two has to go");
        spec.exec_mode = HookExecMode::Direct;
    }
    from.check_names();
    if (!spec.problem.empty()) out.unusable.push_back(which + " " + spec.problem + ".");
    if (spec.problem.empty() || spec.fail_closed) out.hooks.push_back(std::move(spec));
}

}  // namespace

Result<HooksFile> parse_hooks_json(const std::string& json, const std::string& path, Layer layer) {
    HooksFile out;
    const JsonFile file(printable_path(path), json);
    if (!file.root()) return Result<HooksFile>::Err(file.problem());

    const auto read_event = [&](yyjson_val* name, HookEvent event, yyjson_val* entries) {
        const std::string quoted = std::string("\"") + hook_event_name(event) + "\"";
        if (!yyjson_is_arr(entries)) {
            out.unusable.push_back(file.place(name) + ": " + quoted + " has to be a list, from [ to ]. Its hooks can't run.");
            return;
        }
        size_t i = 0, n = 0;
        yyjson_val* entry = nullptr;
        yyjson_arr_foreach(entries, i, n, entry) {
            ShellHookSpec spec;
            spec.event = event;
            spec.layer = layer;
            hooks_read_entry(file, entry, file.place(name) + ": entry " + std::to_string(i + 1) + " of " + quoted, std::move(spec), out);
        }
    };
    const auto read_events = [&](yyjson_val* events, const std::vector<std::string>& names) {
        size_t i = 0, n = 0;
        yyjson_val* name = nullptr;
        yyjson_val* entries = nullptr;
        yyjson_obj_foreach(events, i, n, name, entries) {
            if (yyjson_is_null(entries)) continue;
            const auto event = parse_hook_event(yyjson_get_str(name));
            if (event.ok()) read_event(name, *event.value, entries);
            else if (!names.empty() && !is_note(name)) out.mistakes.push_back(file.unknown(name, "hook event", names));
        }
    };

    // The events are in "hooks", or at the top of the file. Next to "hooks", there can be settings of other programs.
    bool has_hooks = false;
    size_t i = 0, n = 0;
    yyjson_val* name = nullptr;
    yyjson_val* value = nullptr;
    yyjson_obj_foreach(file.root(), i, n, name, value) {
        if (!yyjson_equals_str(name, "hooks") || yyjson_is_null(value)) continue;
        if (!yyjson_is_obj(value)) return Result<HooksFile>::Err(file.place(name) + ": \"hooks\" has to be an object, from { to }.");
        read_events(value, hook_event_names());
        has_hooks = true;
    }
    std::vector<std::string> names;
    if (!has_hooks) {
        names = hook_event_names();
        names.push_back("hooks");
    }
    read_events(file.root(), names);
    return Result<HooksFile>::Ok(std::move(out));
}

Status HookEngine::load_from_overlay(const OverlayFS& overlay,
                                     std::vector<std::string>* warnings_out) {
    std::string problems;
    const auto broken = [&](const std::string& why) { problems += why + ". "; };
    // Project -> User -> Zip execution order!
    for (Layer layer : {Layer::Project, Layer::User, Layer::Zip}) {
        const std::string& root = overlay.layer_root(layer);

        // 1. Load external hooks.json if present
        if (auto raw = overlay.read_layer_file(layer, "hooks.json"); raw.ok()) {
            auto file = parse_hooks_json(*raw.value, join_path(root, "hooks.json"), layer);
            if (!file.ok()) broken(file.error->message);
            const HooksFile found = file.value.value_or(HooksFile{});
            for (const auto& spec : found.hooks) add_shell_hook(spec);
            for (const auto* messages : {&found.mistakes, &found.unusable}) {
                if (warnings_out) warnings_out->insert(warnings_out->end(), messages->begin(), messages->end());
            }
        } else if (raw.error->code != kErrNoFile) {
            broken(raw.error->message);
        }

        // 2. Scan hooks/*.js and hooks/*.ts
        for (const auto& fn : overlay.list_layer_files(layer, "hooks")) {
            if (!fn.ends_with(".js") && !fn.ends_with(".ts")) continue;
            std::string rel = join_path("hooks", fn);
            auto raw = overlay.read_layer_file(layer, rel);
            if (!raw.ok()) {
                if (warnings_out) warnings_out->push_back("Plugin '" + fn + "' doesn't load: " + raw.error->message);
                continue;
            }
            std::string pname = fn.substr(0, fn.rfind('.'));
            auto st = load_js_plugin_source(pname, *raw.value, join_path(root, rel), layer);
            if (!st.ok() && warnings_out) {
                warnings_out->push_back(st.error->message);
            }
        }
    }
    if (problems.empty()) return Status::Ok();
    return Status::Err(problems + "Proteus doesn't start without its hooks, because one of them may be there to block something.");
}

HookRun HookEngine::run_shell_hook(const ShellHookSpec& spec, const std::string& payload_json) const {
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
    const auto cant_start = [](const std::string& why) { return HookRun{.failure = "can't start: " + why}; };
    if (!open_pipe(in_pipe.fds) || !open_pipe(out_pipe.fds) || !open_pipe(err_pipe.fds)) return cant_start(std::strerror(errno));

    std::vector<std::string> argv_s;
    std::string raw_arguments, temp_script;
    const bool is_win = hooks_is_windows_host();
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
    } else if (is_win || !shell_.empty()) {
        auto call = prepare_shell_call(resolve_shell_spec(shell_, is_win), spec.command, "", is_win);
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
    start.out = out_pipe[1];
    start.err = err_pipe[1];
    // Without a group of its own: a hook may ask something on the terminal, and only the group of
    // Proteus can read from it.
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
    std::thread([fd = std::exchange(in_pipe[1], -1), input = payload_json] {
        for (size_t sent = 0; sent < input.size();) {
            const ssize_t n = write(fd, input.data() + sent, input.size() - sent);
            if (n > 0) sent += static_cast<size_t>(n);
            else if (n == 0 || errno != EINTR) break;
        }
        close(fd);
    }).detach();

    fcntl(out_pipe[0], F_SETFL, fcntl(out_pipe[0], F_GETFL, 0) | O_NONBLOCK);
    fcntl(err_pipe[0], F_SETFL, fcntl(err_pipe[0], F_GETFL, 0) | O_NONBLOCK);

    bool timed_out = false;
    bool out_open = true, err_open = true;
    std::string stdout_buf, stderr_buf;
    char buf[2048];

    int status = 0;
    bool reaped = false;
    bool wrapper_reaped_before_timeout = false;
    while (out_open || err_open) {
        int64_t rem = hook_time_left(deadline);
        if (rem <= 0) {
            timed_out = true;
            break;
        }
        struct pollfd pfds[2]{};
        nfds_t nfds = 0;
        int out_idx = -1, err_idx = -1;
        if (out_open) { out_idx = nfds; pfds[nfds++] = {out_pipe[0], POLLIN, 0}; }
        if (err_open) { err_idx = nfds; pfds[nfds++] = {err_pipe[0], POLLIN, 0}; }
        int prc = poll(pfds, nfds, static_cast<int>(rem > 200 ? 200 : rem));
        if (prc > 0) {
            if (out_idx >= 0 && (pfds[out_idx].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
                ssize_t n = read(out_pipe[0], buf, sizeof(buf));
                if (n > 0) stdout_buf.append(buf, static_cast<size_t>(n));
                else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
                    out_open = false;
                else if (pfds[out_idx].revents & (POLLHUP | POLLERR | POLLNVAL))
                    out_open = false;
            }
            if (err_idx >= 0 && (pfds[err_idx].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
                ssize_t n = read(err_pipe[0], buf, sizeof(buf));
                if (n > 0) stderr_buf.append(buf, static_cast<size_t>(n));
                else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
                    err_open = false;
                else if (pfds[err_idx].revents & (POLLHUP | POLLERR | POLLNVAL))
                    err_open = false;
            }
        } else if (prc == 0 || (prc < 0 && errno != EINTR)) {
            if (prc < 0) {
                if (out_open) {
                    ssize_t n = read(out_pipe[0], buf, sizeof(buf));
                    if (n > 0) stdout_buf.append(buf, static_cast<size_t>(n));
                    else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
                        out_open = false;
                }
                if (err_open) {
                    ssize_t n = read(err_pipe[0], buf, sizeof(buf));
                    if (n > 0) stderr_buf.append(buf, static_cast<size_t>(n));
                    else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
                        err_open = false;
                }
            }
            if (!reaped && waitpid(pid, &status, WNOHANG) == pid) {
                reaped = true;
                wrapper_reaped_before_timeout = true;
            }
            // Drain any immediately available bytes without closing on EAGAIN: a helper
            // child spawned by the hook wrapper may still hold the pipe open to emit its
            // decision JSON before exiting (bounded by the overall hook deadline above).
            if (reaped) {
                while (out_open) {
                    ssize_t n = read(out_pipe[0], buf, sizeof(buf));
                    if (n > 0) {
                        stdout_buf.append(buf, static_cast<size_t>(n));
                    } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                        out_open = false;
                    } else {
                        break;
                    }
                }
                while (err_open) {
                    ssize_t n = read(err_pipe[0], buf, sizeof(buf));
                    if (n > 0) {
                        stderr_buf.append(buf, static_cast<size_t>(n));
                    } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                        err_open = false;
                    } else {
                        break;
                    }
                }
                // Explicit exit-code-2 denial is already decided: don't wait on detached pipe holders.
                if (decode_wait_status(status) == 2) {
                    break;
                }
            }
            if (prc < 0) usleep(10000);
        }
    }

    out_pipe.shut(0);
    err_pipe.shut(0);
    while (!reaped && !timed_out) {
        const pid_t ended = waitpid(pid, &status, WNOHANG);
        reaped = wrapper_reaped_before_timeout = ended == pid || (ended < 0 && errno != EINTR);
        timed_out = !reaped && hook_time_left(deadline) <= 0;
        if (!reaped && !timed_out) usleep(2000);
    }
    if (timed_out && (is_win || !reaped)) started.value->kill_all();
    if (!reaped) {
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    }
    cleanup_script();
    const std::string answer = trim(json_file_text(clean_json_text(std::move(stdout_buf))));
    const std::string errors = trim(to_valid_utf8(without_exit_code_script(stderr_buf)));
    const int exit_code = decode_wait_status(status);

    // A signal that ends Proteus often reaches its hooks, too. They may be gone a moment before Proteus knows of it, and
    // some end with a code of their own.
    const int number = exit_code - 128;
    const bool asked_to_end = number == SIGHUP || number == SIGINT || number == SIGQUIT || number == SIGTERM;
    for (int i = 0; i < 100 && asked_to_end && !timed_out && !ends_soon(); ++i) usleep(5000);

    HookRun run;
    if (answer.starts_with('{')) {
        hook_read_answer(spec.event, answer, run);
    } else if (spec.fail_closed && !answer.empty()) {
        yyjson_doc* json = yyjson_read(answer.data(), answer.size(), 0);
        if (!json) run.failure = "didn't answer in JSON: " + hook_words(answer);
        yyjson_doc_free(json);
    }
    // Exit code 2 refuses, also if something that the hook has started keeps its output open until the time is up.
    if (exit_code == 2 && (wrapper_reaped_before_timeout || !timed_out)) {
        const std::string reason = run.outcome.action == HookAction::Deny ? run.outcome.reason : "";
        run = {.outcome = {.action = HookAction::Deny, .reason = !reason.empty() ? reason : !errors.empty() ? errors : "Blocked by shell hook (exit 2)"}};
        return run;
    }
    // Proteus ends, which isn't the hook's mistake. But nobody knows what it would have done.
    if (ends_soon() && (timed_out || exit_code != 0)) {
        run.outcome.cut_off = true;
        run.failure.clear();
        if (run.outcome.action == HookAction::Allow) run.outcome.action = HookAction::Continue;
        return run;
    }
    if (timed_out) {
        run.failure = "timed out after " + hook_limit_text(limit_ms) + ", so Proteus has stopped it. Its \"timeoutMs\" sets this limit";
    } else if (exit_code != 0) {
        const std::string why = hook_words(hook_errors_without_source(errors));
        run.failure = "ended with exit code " + std::to_string(exit_code) + (why.empty() ? "" : ": " + why);
    }
    // What a hook has said before it failed counts, but nobody knows whether it was done, so it can't approve anything.
    if (!run.failure.empty() && run.outcome.action == HookAction::Allow) run.outcome.action = HookAction::Continue;
    return run;
}

HookOutcome HookEngine::fire(HookEvent ev,
                             const std::string& payload_json,
                             const std::string& match_subject,
                             const std::function<bool()>& should_cancel) {
    HookOutcome combined;
    std::string cur_payload = payload_json;
    // Returns whether that settles the matter.
    const auto add = [&](HookOutcome one) {
        cur_payload = hook_next_payload(ev, cur_payload, one);
        return hook_combine(combined, std::move(one));
    };

    std::vector<std::pair<size_t, PluginHandler>> handlers;  // with their numbers
    std::vector<ShellHookSpec> matching;
    {
        std::lock_guard<std::mutex> lk(registered_.mu);
        for (size_t i = 0; i < registered_.handlers.size(); ++i) {
            if (registered_.handlers[i].event == ev) handlers.emplace_back(i, registered_.handlers[i]);
        }
        // A server's question can't wait for a plugin that is waiting for that server.
        const bool is_question = ev == HookEvent::McpSampling || ev == HookEvent::McpElicitation;
        if (!handlers.empty() && is_question && !registered_.called_server.empty() &&
            match_subject.ends_with(":" + registered_.called_server)) {
            combined.action = HookAction::Deny;
            combined.reason = "the plugins can't decide about it while one of them waits for this server";
            return combined;
        }
        for (const auto& s : registered_.shell_hooks) {
            if (s.event == ev && matcher_matches(s.matcher, match_subject)) matching.push_back(s);
        }
    }

    // 1. Handlers of plugins. One that fails doesn't keep the others from running.
    if (!handlers.empty()) {
        const auto lk = lock_unless(mu_, should_cancel);
        for (const auto& [number, handler] : handlers) {
            auto res = lk ? call_js_locked("__proteus_fire", std::to_string(number), cur_payload, event_limit_ms_, should_cancel) : hook_cancelled();
            if (!res.ok() && (ends_soon() || res.error->code == kHookCancelled)) {
                combined.cut_off = true;  // that isn't the plugin's fault
                break;
            }
            HookRun run;
            if (res.ok()) hook_read_answer(ev, clean_json_text(std::move(*res.value)), run);
            else run.failure = "failed: " + hook_words(res.error->message);
            if (run.outcome.action == HookAction::Deny && run.outcome.reason.empty()) run.outcome.reason = "Blocked by plugin " + handler.plugin;
            if (run.outcome.action == HookAction::Ask && run.outcome.reason.empty()) run.outcome.reason = "Confirmation requested by plugin " + handler.plugin;
            const std::string hook = "Plugin '" + handler.plugin + "': Its " + hook_event_name(ev) + " handler";
            if (add(outcome_of(std::move(run), ev, hook, "plugin " + std::to_string(number), handler.fail_closed))) return combined;
        }
    }

    // 2. Run matching external shell JSON hooks
    for (const auto& spec : matching) {
        const std::string event = hook_event_name(ev);
        const std::string hook = spec.place.empty() ? "The " + event + " hook \"" + hook_words(spec.command) + "\"" : spec.place + ": This " + event + " hook";
        HookRun run = spec.problem.empty() ? run_shell_hook(spec, cur_payload) : HookRun{.failure = spec.problem};
        if (add(outcome_of(std::move(run), ev, hook, hook, spec.fail_closed))) return combined;
    }
    return combined;
}

std::vector<ToolSpec> HookEngine::plugin_tool_specs() const {
    std::lock_guard<std::mutex> lk(registered_.mu);
    return registered_.plugin_tools;
}

bool HookEngine::has_plugin_tool(const std::string& name) const {
    std::lock_guard<std::mutex> lk(registered_.mu);
    for (const auto& t : registered_.plugin_tools) {
        if (t.name == name) return true;
    }
    return false;
}

ToolExecutionResult HookEngine::execute_plugin_tool(const std::string& name,
                                                    const std::string& args_json,
                                                    const std::function<bool()>& should_cancel) {
    const auto lk = lock_unless(mu_, should_cancel);
    auto res = lk ? call_js_locked("__proteus_exec_tool", name, args_json, tool_limit_ms_, should_cancel) : hook_cancelled();
    if (!res.ok()) return {"Plugin tool error: " + res.error->message, true, "", "allow"};
    ToolExecutionResult out{std::move(*res.value), false, "", "allow"};
    out.images = std::move(impl_->images);
    return out;
}

std::vector<PluginCommandInfo> HookEngine::plugin_commands() const {
    std::lock_guard<std::mutex> lk(registered_.mu);
    return registered_.plugin_commands;
}

bool HookEngine::has_plugin_command(const std::string& name) const {
    std::lock_guard<std::mutex> lk(registered_.mu);
    for (const auto& c : registered_.plugin_commands) {
        if (c.name == name) return true;
    }
    return false;
}

Result<std::string> HookEngine::invoke_plugin_command(const std::string& name,
                                                      const std::string& arg_text,
                                                      const std::function<bool()>& should_cancel) {
    const auto lk = lock_unless(mu_, should_cancel);
    if (!lk) return hook_cancelled();
    if (impl_) impl_->last_ui_notify.clear();
    auto res = call_js_locked("__proteus_exec_cmd", name, arg_text, tool_limit_ms_, should_cancel);
    if (!res.ok()) return res;
    std::string out = impl_->last_ui_notify;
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
    const auto for_tools = [](const auto& hook) { return hook.event == HookEvent::PreToolUse || hook.event == HookEvent::PostToolUse; };
    return std::any_of(registered_.shell_hooks.begin(), registered_.shell_hooks.end(), for_tools) ||
           std::any_of(registered_.handlers.begin(), registered_.handlers.end(), for_tools);
}

}  // namespace proteus
