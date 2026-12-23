#include "js/code_mode.hpp"

#include "core/thread_stack.hpp"
#include "core/utf8.hpp"
#include "js/js_memory.hpp"
#include "js/script_clock.hpp"
#include "js/script_engine.hpp"
#include "js/ts_stripper.hpp"
#include "js/web_api.hpp"
#include "quickjs.h"
#include "core/json_compact.hpp"
#include "store/query_engine.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <utility>

namespace proteus {

namespace {

// The promise that a script gets for a call to the host
struct HostPromise {
    JSValue resolve = JS_UNDEFINED;
    JSValue reject = JS_UNDEFINED;
    JSValue error = JS_UNDEFINED;  // what it is rejected with. It was created with the call, so it knows the line

    void free(JSContext* ctx) {
        for (JSValue* v : {&resolve, &reject, &error}) JS_FreeValue(ctx, std::exchange(*v, JS_UNDEFINED));
    }
};

struct PendingHostCall {
    HostPromise promise;
    std::string tool_name;
    std::string args_json;
    ToolExecutionResult result;
    std::atomic<bool> done{false};
    ScriptClock clock;  // stands still while the call only waits for the user or for MCP servers
    std::thread worker;
};

// What setTimeout() or setInterval() has planned
struct ScriptTimer {
    int id = 0;
    int64_t due_ms = 0;
    int64_t every_ms = 0;  // 0: only once
    JSValue fn = JS_UNDEFINED;
};

struct FailedPromise {
    JSValue promise;
    JSValue reason;
};

struct SandboxState {
    static constexpr size_t kMaxConcurrentHostCalls = 8;

    Store* store = nullptr;
    McpManager* mcp = nullptr;
    CodeModeToolDispatcher* dispatcher = nullptr;
    QueryEngine* query_engine = nullptr;
    PromotedToolRegistry* promoted_tools = nullptr;
    CodeModePromoteCallback* promote_cb = nullptr;
    CodeModeDeletePromotedCallback* delete_cb = nullptr;
    std::string session_id;
    std::string parent_call_id;
    ScriptClock clock;
    bool count_server_time = false;
    size_t max_output_bytes = 49152;
    const std::function<bool()>* should_cancel = nullptr;
    std::function<bool()> is_over;  // cancelled, out of time or stopped
    std::function<std::string()> why_turn_ended;  // see CodeModeOptions, never empty here
    std::atomic<bool> stopped{false};  // the script goes on no more, so its calls have to end, too
    std::atomic<bool> cancelled{false};
    std::atomic<bool> timed_out{false};
    std::atomic<int> nested_calls{0};
    int nested_depth = 0;
    int max_nested_depth = 3;
    std::string logs;

    std::mutex async_mu;
    std::condition_variable async_cv;
    std::atomic<int> completed_count{0};
    std::vector<std::shared_ptr<PendingHostCall>> active_calls;
    std::deque<std::shared_ptr<PendingHostCall>> queued_calls;

    std::vector<ScriptTimer> timers;
    int last_timer_id = 0;

    std::string script_name;
    int script_lines = 0;
    std::vector<FailedPromise> unhandled;  // nothing in the script has asked for their results so far
    JSValue show = JS_UNDEFINED;           // __show, how the model sees a value
};

int qjs_interrupt_handler(JSContext* ctx, void* opaque) {
    auto* st = static_cast<SandboxState*>(opaque);
    if (!st) return 0;
    if (st->should_cancel && (*st->should_cancel)()) {
        st->cancelled.store(true);
        st->async_cv.notify_all();
        return 1;
    }
    if (st->clock.is_over()) {
        st->timed_out.store(true);
        st->async_cv.notify_all();
        return 1;
    }
    return memory_stops_script(JS_GetRuntime(ctx)) || !st->why_turn_ended().empty() ? 1 : 0;
}

// `replacer` is the one of JSON.stringify().
std::string js_val_to_string(JSContext* ctx, JSValueConst val, JSValueConst replacer = JS_UNDEFINED) {
    if (JS_IsUndefined(val)) return "undefined";
    if (JS_IsNull(val)) return "null";
    if (JS_IsString(val) || is_js_error(ctx, val)) {
        const char* s = JS_ToCString(ctx, val);
        std::string out = to_valid_utf8(s ? s : "");
        if (s) JS_FreeCString(ctx, s);
        return out;
    }
    JSValue json = JS_JSONStringify(ctx, val, replacer, JS_UNDEFINED);
    if (!JS_IsException(json) && JS_IsString(json)) {
        const char* s = JS_ToCString(ctx, json);
        std::string out = to_valid_utf8(s ? s : "");
        if (s) JS_FreeCString(ctx, s);
        JS_FreeValue(ctx, json);
        return out;
    }
    JS_FreeValue(ctx, json);
    const char* s = JS_ToCString(ctx, val);
    std::string out = to_valid_utf8(s ? s : "");
    if (s) JS_FreeCString(ctx, s);
    return out;
}

// Whether a line of a stack is about the script. The others are about our code around it.
bool is_line_of_script(const SandboxState& st, std::string_view line) {
    if (line.find("(<bootstrap>:") != std::string_view::npos || line.find("(<web_api>:") != std::string_view::npos) return false;
    if (line.starts_with("    at __") && line.ends_with("(native)")) return false;
    const std::string place = "(" + st.script_name + ":";
    const size_t at = line.find(place);
    if (at == std::string_view::npos) return true;
    const int number = std::atoi(std::string(line.substr(at + place.size())).c_str());
    return number >= 1 && number <= st.script_lines;
}

// An error as text, with the lines of the script that have led to it, and with the errors behind it. If the text is long,
// it is cut before these lines.
std::string js_error_to_string(JSContext* ctx, JSValueConst error, size_t max_bytes, int depth = 0) {
    std::string out = js_val_to_string(ctx, error);
    while (out.starts_with("Error: ")) out.erase(0, 7);  // those of tools begin like this, too
    if (out.size() > max_bytes) {
        utf8_truncate(out, max_bytes);
        out += "...(truncated)";
    }
    if (!is_js_error(ctx, error)) return out;
    JSValue stack = JS_GetPropertyStr(ctx, error, "stack");
    const std::string lines = JS_IsString(stack) ? js_val_to_string(ctx, stack) : "";
    JS_FreeValue(ctx, stack);
    while (out.ends_with('\n')) out.pop_back();
    for (std::string_view rest = lines; !rest.empty();) {
        const std::string_view line = rest.substr(0, rest.find('\n'));
        rest.remove_prefix(std::min(rest.size(), line.size() + 1));
        if (!line.empty() && is_line_of_script(*static_cast<SandboxState*>(JS_GetContextOpaque(ctx)), line)) out.append("\n").append(line);
    }
    const auto add_reason = [&](JSValue reason) {
        if (is_js_error(ctx, reason)) out += "\nCaused by: " + js_error_to_string(ctx, reason, max_bytes / 8, depth + 1);
        if (JS_IsException(reason)) JS_FreeValue(ctx, JS_GetException(ctx));
        JS_FreeValue(ctx, reason);
    };
    if (depth < 3) {
        add_reason(JS_GetPropertyStr(ctx, error, "cause"));
        JSValue all = JS_GetPropertyStr(ctx, error, "errors");  // of Promise.any()
        for (uint32_t i = 0; JS_IsArray(all) && i < 5; ++i) add_reason(JS_GetPropertyUint32(ctx, all, i));
        JS_FreeValue(ctx, all);
    }
    return out;
}

std::string js_exception_to_string(JSContext* ctx, size_t max_bytes) {
    JSValue exc = JS_GetException(ctx);
    std::string msg = js_error_to_string(ctx, exc, max_bytes);
    JS_FreeValue(ctx, exc);
    return msg;
}

JSValue js_host_log(JSContext* ctx, JSValueConst /*this_val*/, int argc, JSValueConst* argv) {
    auto* st = static_cast<SandboxState*>(JS_GetContextOpaque(ctx));
    if (!st) return JS_UNDEFINED;
    if (st->logs.size() >= st->max_output_bytes) return JS_UNDEFINED;

    for (int i = 0; i < argc; ++i) {
        if (i > 0) st->logs.push_back(' ');
        st->logs += js_val_to_string(ctx, argv[i], st->show);
    }
    st->logs.push_back('\n');
    if (st->logs.size() > st->max_output_bytes) {
        utf8_truncate(st->logs, st->max_output_bytes);
        st->logs += "\n...(log truncated)\n";
    }
    return JS_UNDEFINED;
}

const char* const kResultTooLarge = "The result is too large for the memory of a script (64 MiB)";

void js_set_message(JSContext* ctx, JSValueConst error, const std::string& msg) {
    JSValue text = JS_NewStringLen(ctx, msg.data(), msg.size());
    if (JS_IsException(text)) {
        JS_FreeValue(ctx, JS_GetException(ctx));
        text = JS_NewString(ctx, kResultTooLarge);
    }
    JS_DefinePropertyValueStr(ctx, error, "message", text, JS_PROP_WRITABLE | JS_PROP_CONFIGURABLE);
}

JSValue js_throw_error(JSContext* ctx, const std::string& msg) {
    JSValue err = JS_NewError(ctx);
    if (JS_IsException(err)) return err;
    js_set_message(ctx, err, msg);
    return JS_Throw(ctx, err);
}

void js_track_failed_promise(JSContext* ctx, JSValueConst promise, JSValueConst reason, bool is_handled, void* opaque) {
    auto& unhandled = static_cast<SandboxState*>(opaque)->unhandled;
    if (!is_handled) {
        unhandled.push_back({JS_DupValue(ctx, promise), JS_DupValue(ctx, reason)});
        return;
    }
    const auto it = std::find_if(unhandled.begin(), unhandled.end(), [&](const FailedPromise& failed) {
        return JS_VALUE_GET_PTR(failed.promise) == JS_VALUE_GET_PTR(promise);
    });
    if (it == unhandled.end()) return;
    const FailedPromise handled = *it;
    unhandled.erase(it);
    JS_FreeValue(ctx, handled.promise);
    JS_FreeValue(ctx, handled.reason);
}

// Whether the call waits for an MCP server, whose time doesn't count
bool waits_for_server(const SandboxState& st, std::string_view tool_name) {
    return !st.count_server_time && (tool_name.starts_with("mcp__") || tool_name == "mcp_read_resource");
}

// For "await import('fs')"
JSModuleDef* js_refuse_module(JSContext* ctx, const char* /*name*/, void* /*opaque*/) {
    JS_ThrowReferenceError(ctx, "`import` isn't supported, because %s", kNoModules);
    return nullptr;
}

// (fn, ms, repeat)
JSValue js_set_timer(JSContext* ctx, JSValueConst /*this_val*/, int /*argc*/, JSValueConst* argv) {
    auto* st = static_cast<SandboxState*>(JS_GetContextOpaque(ctx));
    double ms = 0;
    if (JS_ToFloat64(ctx, &ms, argv[1])) return JS_EXCEPTION;
    const int64_t wait_ms = ms >= 1 ? static_cast<int64_t>(std::min(ms, 1e9)) : 1;  // also if it isn't a number
    st->timers.push_back({++st->last_timer_id, unix_now_ms() + wait_ms, JS_ToBool(ctx, argv[2]) ? wait_ms : 0,
                          JS_DupValue(ctx, argv[0])});
    return JS_NewInt32(ctx, st->last_timer_id);
}

JSValue js_clear_timer(JSContext* ctx, JSValueConst /*this_val*/, int /*argc*/, JSValueConst* argv) {
    auto* st = static_cast<SandboxState*>(JS_GetContextOpaque(ctx));
    int id = 0;
    if (JS_ToInt32(ctx, &id, argv[0])) return JS_EXCEPTION;
    const auto timer = std::find_if(st->timers.begin(), st->timers.end(), [&](const ScriptTimer& t) { return t.id == id; });
    if (timer != st->timers.end()) {
        JS_FreeValue(ctx, timer->fn);
        st->timers.erase(timer);
    }
    return JS_UNDEFINED;
}

void launch_host_call_worker(SandboxState* st, const std::shared_ptr<PendingHostCall>& call) {
    if (waits_for_server(*st, call->tool_name)) call->clock.wait_for_server();
    call->worker = std::thread([st, call]() {
        const ScriptClock::Nested nested(call->clock, st->is_over);
        call->result = (*st->dispatcher)(call->tool_name, call->args_json, st->parent_call_id, st->is_over);
        call->done.store(true);
        st->completed_count.fetch_add(1);
        std::lock_guard<std::mutex> lk(st->async_mu);
        st->async_cv.notify_all();
    });
}

// Runs a call while the script stands still.
ToolExecutionResult run_host_call(SandboxState* st, const std::string& tool_name, const std::string& args_json) {
    st->nested_calls.fetch_add(1);
    const ScriptClock::Nested nested(st->clock, st->is_over);
    if (waits_for_server(*st, tool_name)) st->clock.wait_for_server();
    ToolExecutionResult res = (*st->dispatcher)(tool_name, args_json, st->parent_call_id, st->is_over);
    st->clock.go_on();
    return res;
}

// Since when the script only waits for the user or for MCP servers, or kNever if it also waits for something else.
int64_t only_waits_since(const SandboxState& st) {
    int64_t since = st.active_calls.empty() ? ScriptClock::kNever : 0;
    for (const auto& call : st.active_calls) since = std::max(since, call->clock.still_from());
    return since;
}

// For the model: which calls haven't ended yet. At the time limit, some have only just ended, because of it.
std::string list_open_calls(const SandboxState& st, bool at_time_limit) {
    const auto list = [at_time_limit](const auto& calls) {
        std::string out;
        size_t n = 0;
        for (const auto& call : calls) {
            if ((call->done.load() && !at_time_limit) || ++n > 5) continue;
            std::string args = call->args_json;
            if (args.size() > 100) {
                utf8_truncate(args, 100);
                args += "...";
            }
            out += (n > 1 ? ", " : "") + call->tool_name + " " + args;
        }
        return n > 5 ? out + " and " + std::to_string(n - 5) + " more" : out;
    };
    const std::string open = list(st.active_calls), queued = list(st.queued_calls);
    return open + (open.empty() || queued.empty() ? "" : ". ") + (queued.empty() ? "" : "Not started: " + queued);
}

// JS_EXCEPTION if the result doesn't fit into the memory of the script. The error isn't set then.
JSValue tool_result_to_js_value(JSContext* ctx, const ToolExecutionResult& res) {
    const std::string trimmed = trim(res.output);
    bool is_json = trimmed.starts_with('{') || trimmed.starts_with('[');
    JSValue value = JS_UNDEFINED;
    if (is_json) {
        value = JS_ParseJSON(ctx, trimmed.c_str(), trimmed.size(), "<tool>");
        if (JS_IsException(value)) {
            JS_FreeValue(ctx, JS_GetException(ctx));
            // Its text could still fit, but the script expects an object.
            yyjson_doc* doc = yyjson_read(trimmed.c_str(), trimmed.size(), 0);
            is_json = doc != nullptr;
            yyjson_doc_free(doc);
        }
    }
    if (!is_json) value = JS_NewStringLen(ctx, res.output.data(), res.output.size());
    if (!JS_IsException(value) && !uses_too_much_memory(JS_GetRuntime(ctx))) return value;
    JS_FreeValue(ctx, value);
    JS_FreeValue(ctx, JS_GetException(ctx));
    return JS_EXCEPTION;
}

// Gives the result of a host call to the script that waits for it.
void settle_host_call(JSContext* ctx, const ToolExecutionResult& res, HostPromise& promise) {
    JSValue value = res.is_error ? JS_EXCEPTION : tool_result_to_js_value(ctx, res);
    const bool failed = JS_IsException(value);
    if (failed) {
        js_set_message(ctx, promise.error, res.is_error ? res.output : kResultTooLarge);
        value = JS_DupValue(ctx, promise.error);
    }
    JSValue r = JS_Call(ctx, failed ? promise.reject : promise.resolve, JS_UNDEFINED, 1, &value);
    JS_FreeValue(ctx, r);
    JS_FreeValue(ctx, value);
    promise.free(ctx);
}

JSValue js_host_call_tool_async(JSContext* ctx, JSValueConst /*this_val*/, int argc, JSValueConst* argv) {
    auto* st = static_cast<SandboxState*>(JS_GetContextOpaque(ctx));
    if (!st || !st->dispatcher || !(*st->dispatcher)) {
        return js_throw_error(ctx, "Host tool dispatcher unavailable");
    }
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "__host_call_async requires (toolName, argsJson)");
    }
    std::string tool_name = js_val_to_string(ctx, argv[0]);
    std::string args_json;
    if (argc >= 2 && !JS_IsUndefined(argv[1])) {
        auto text = js_text(ctx, argv[1]);
        if (!text) return JS_EXCEPTION;  // no memory left for them, and the tool must not run with others
        args_json = std::move(*text);
    }
    if (args_json.empty()) args_json = "{}";

    HostPromise ends;
    ends.error = JS_NewError(ctx);
    if (JS_IsException(ends.error)) return JS_EXCEPTION;
    JSValue resolving[2] = {JS_UNDEFINED, JS_UNDEFINED};
    JSValue promise = JS_NewPromiseCapability(ctx, resolving);
    if (JS_IsException(promise)) {
        ends.free(ctx);
        return promise;
    }
    ends.resolve = resolving[0];
    ends.reject = resolving[1];

    // Preserve thread-local recursion depth checks for nested promoted-tool execution.
    if (st->nested_depth > 0) {
        settle_host_call(ctx, run_host_call(st, tool_name, args_json), ends);
        return promise;
    }

    st->nested_calls.fetch_add(1);
    auto call = std::make_shared<PendingHostCall>();
    call->promise = ends;
    call->tool_name = std::move(tool_name);
    call->args_json = std::move(args_json);

    if (st->active_calls.size() < SandboxState::kMaxConcurrentHostCalls) {
        st->active_calls.push_back(call);
        launch_host_call_worker(st, call);
    } else {
        st->queued_calls.push_back(std::move(call));
    }
    return promise;
}

JSValue js_host_list_mcp_tools(JSContext* ctx, JSValueConst /*this_val*/, int argc, JSValueConst* argv) {
    auto* st = static_cast<SandboxState*>(JS_GetContextOpaque(ctx));
    std::string server_filter = (argc >= 1 && !JS_IsUndefined(argv[0]))
                                    ? js_val_to_string(ctx, argv[0])
                                    : "";
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* arr = yyjson_mut_arr(doc);
    yyjson_mut_doc_set_root(doc, arr);

    if (st && st->mcp) {
        for (const auto& t : st->mcp->all_tools()) {
            if (!server_filter.empty() && t.server_name != server_filter) continue;
            yyjson_mut_val* o = yyjson_mut_obj(doc);
            yyjson_mut_obj_add_strcpy(doc, o, "server", t.server_name.c_str());
            yyjson_mut_obj_add_strcpy(doc, o, "name", t.name.c_str());
            yyjson_mut_obj_add_strcpy(doc, o, "description", t.description.c_str());
            yyjson_mut_arr_append(arr, o);
        }
    }
    size_t len = 0;
    char* raw = yyjson_mut_write(doc, 0, &len);
    JSValue ret = raw ? JS_NewStringLen(ctx, raw, len) : JS_NewString(ctx, "[]");
    if (raw) std::free(raw);
    yyjson_mut_doc_free(doc);
    return ret;
}

bool is_reserved_kv_key(const std::string& key) {
    return key.starts_with(kPromotedToolKvPrefix);
}

JSValue js_kv_get(JSContext* ctx, JSValueConst /*this_val*/, int argc, JSValueConst* argv) {
    auto* st = static_cast<SandboxState*>(JS_GetContextOpaque(ctx));
    if (!st || !st->store || !st->store->is_open() || argc < 1) return JS_UNDEFINED;
    std::string key = js_val_to_string(ctx, argv[0]);
    if (is_reserved_kv_key(key)) {
        return js_throw_error(
            ctx,
            "Access to reserved promoted-tool key is forbidden; use session.listPromotedTools()");
    }
    auto res = st->store->kv_get(st->session_id, key);
    if (!res.ok() || !res.value->has_value()) return JS_UNDEFINED;
    const std::string& raw = **res.value;
    JSValue parsed = JS_ParseJSON(ctx, raw.c_str(), raw.size(), "<kv>");
    if (!JS_IsException(parsed)) return parsed;
    JS_FreeValue(ctx, JS_GetException(ctx));
    return JS_NewStringLen(ctx, raw.data(), raw.size());
}

JSValue js_kv_set(JSContext* ctx, JSValueConst /*this_val*/, int argc, JSValueConst* argv) {
    auto* st = static_cast<SandboxState*>(JS_GetContextOpaque(ctx));
    if (!st || !st->store || !st->store->is_open() || argc < 2) return JS_UNDEFINED;
    std::string key = js_val_to_string(ctx, argv[0]);
    if (is_reserved_kv_key(key)) {
        return js_throw_error(
            ctx,
            "Modifying promoted tools via session.state.set() is forbidden; use session.promoteTool()");
    }
    JSValue j = JS_JSONStringify(ctx, argv[1], JS_UNDEFINED, JS_UNDEFINED);
    if (JS_IsException(j)) return j;
    const auto val_json = JS_IsString(j) ? js_text(ctx, j) : std::optional<std::string>("null");
    JS_FreeValue(ctx, j);
    if (!val_json) return JS_EXCEPTION;
    const Status saved = st->store->kv_set(st->session_id, key, *val_json);
    return saved.ok() ? JS_TRUE : js_throw_error(ctx, saved.error->message);
}

JSValue js_kv_del(JSContext* ctx, JSValueConst /*this_val*/, int argc, JSValueConst* argv) {
    auto* st = static_cast<SandboxState*>(JS_GetContextOpaque(ctx));
    if (!st || !st->store || !st->store->is_open() || argc < 1) return JS_FALSE;
    std::string key = js_val_to_string(ctx, argv[0]);
    if (is_reserved_kv_key(key)) {
        return js_throw_error(
            ctx,
            "Deleting promoted tools via session.state.del() is forbidden; use session.deletePromotedTool()");
    }
    return st->store->kv_del(st->session_id, key).ok() ? JS_TRUE : JS_FALSE;
}

JSValue js_kv_keys(JSContext* ctx, JSValueConst /*this_val*/, int /*argc*/, JSValueConst* /*argv*/) {
    auto* st = static_cast<SandboxState*>(JS_GetContextOpaque(ctx));
    JSValue arr = JS_NewArray(ctx);
    if (!st || !st->store || !st->store->is_open()) return arr;
    auto res = st->store->kv_keys(st->session_id);
    if (!res.ok()) return arr;
    uint32_t out_i = 0;
    for (const auto& k : *res.value) {
        if (is_reserved_kv_key(k)) continue;
        JS_SetPropertyUint32(ctx, arr, out_i++, JS_NewString(ctx, k.c_str()));
    }
    return arr;
}

JSValue js_session_query(JSContext* ctx, JSValueConst /*this_val*/, int argc, JSValueConst* argv) {
    auto* st = static_cast<SandboxState*>(JS_GetContextOpaque(ctx));
    if (!st || !st->query_engine) {
        return js_throw_error(ctx, "QueryEngine unavailable");
    }
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "session.query requires (sql, params?)");
    }
    std::string sql = js_val_to_string(ctx, argv[0]);
    std::string params_json = (argc >= 2 && !JS_IsUndefined(argv[1]) && !JS_IsNull(argv[1]))
                                  ? js_val_to_string(ctx, argv[1])
                                  : "[]";
    QueryLimits lim;
    if (argc >= 3 && JS_IsString(argv[2])) {
        std::string lim_json = js_val_to_string(ctx, argv[2]);
        if (!lim_json.empty()) {
            yyjson_doc* ldoc = yyjson_read(lim_json.c_str(), lim_json.size(), 0);
            if (ldoc && yyjson_is_obj(yyjson_doc_get_root(ldoc))) {
                yyjson_val* r = yyjson_doc_get_root(ldoc);
                auto clamp_sz = [&](const char* key, size_t cur) {
                    int64_t v = json_i64(r, key, static_cast<int64_t>(cur));
                    if (v >= 1 && static_cast<size_t>(v) < cur) return static_cast<size_t>(v);
                    return cur;
                };
                lim.max_rows = clamp_sz("max_rows", lim.max_rows);
                lim.max_cell_bytes = clamp_sz("max_cell_bytes", lim.max_cell_bytes);
                lim.max_result_bytes = clamp_sz("max_result_bytes", lim.max_result_bytes);
                int64_t tmo = json_i64(r, "timeout_ms", lim.timeout_ms);
                if (tmo >= 1 && tmo < lim.timeout_ms) lim.timeout_ms = static_cast<int>(tmo);
            }
            if (ldoc) yyjson_doc_free(ldoc);
        }
    }
    // Never let a single SQL query outlive the parent code_exec sandbox deadline.
    const int64_t left_ms = st->clock.left_ms();
    if (left_ms == 0) return js_throw_error(ctx, "Code Mode execution timed out");
    if (left_ms < lim.timeout_ms) lim.timeout_ms = static_cast<int>(left_ms);

    auto res = st->query_engine->execute_json(sql, params_json, lim);
    if (!res.ok()) {
        return js_throw_error(ctx, res.error->message);
    }
    JSValue parsed = JS_ParseJSON(ctx, res.value->c_str(), res.value->size(), "<session.query>");
    if (JS_IsException(parsed)) {
        return parsed;
    }
    return parsed;
}

JSValue js_session_query_schema(JSContext* ctx, JSValueConst /*this_val*/, int /*argc*/, JSValueConst* /*argv*/) {
    std::string schema = QueryEngine::schema_description_json();
    JSValue parsed = JS_ParseJSON(ctx, schema.c_str(), schema.size(), "<session.querySchema>");
    if (JS_IsException(parsed)) {
        return parsed;
    }
    return parsed;
}

const char* promoted_scope_label(const PromotedToolDef& d) {
    if (d.file_path.empty()) return "session";
    switch (d.layer) {
        case Layer::Project: return "project";
        case Layer::User: return "user";
        case Layer::Zip: return "zip";
        case Layer::Explicit: return "project";
    }
    return "project";
}

JSValue js_session_promote_tool(JSContext* ctx, JSValueConst /*this_val*/, int argc, JSValueConst* argv) {
    auto* st = static_cast<SandboxState*>(JS_GetContextOpaque(ctx));
    if (!st || !st->promote_cb || !(*st->promote_cb)) {
        return js_throw_error(ctx, "session.promoteTool unavailable");
    }
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "session.promoteTool requires a spec object");
    }
    std::string spec_json = js_val_to_string(ctx, argv[0]);
    const ScriptClock::Nested nested(st->clock, st->is_over);
    auto res = (*st->promote_cb)(spec_json, st->session_id, st->parent_call_id);
    if (!res.ok()) {
        return js_throw_error(ctx, res.error->message);
    }
    const auto& d = *res.value;
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* obj = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, obj);
    yyjson_mut_obj_add_strcpy(doc, obj, "name", d.name.c_str());
    yyjson_mut_obj_add_strcpy(doc, obj, "description", d.description.c_str());
    yyjson_mut_obj_add_strcpy(doc, obj, "scope", promoted_scope_label(d));
    yyjson_mut_obj_add_strcpy(doc, obj, "expose", d.expose.c_str());
    yyjson_mut_obj_add_int(doc, obj, "version", d.version);
    yyjson_mut_obj_add_bool(doc, obj, "read_only", d.read_only);
    yyjson_mut_obj_add_strcpy(doc, obj, "file_path", d.file_path.c_str());
    yyjson_mut_obj_add_strcpy(doc, obj, "source_sha256", d.source_sha256.c_str());
    std::string raw = serialize_mut(doc);
    yyjson_mut_doc_free(doc);
    JSValue parsed = JS_ParseJSON(ctx, raw.c_str(), raw.size(), "<session.promoteTool>");
    if (JS_IsException(parsed)) return parsed;
    return parsed;
}

JSValue js_session_list_promoted_tools(JSContext* ctx, JSValueConst /*this_val*/, int /*argc*/, JSValueConst* /*argv*/) {
    auto* st = static_cast<SandboxState*>(JS_GetContextOpaque(ctx));
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* arr = yyjson_mut_arr(doc);
    yyjson_mut_doc_set_root(doc, arr);
    if (st && st->promoted_tools) {
        for (const auto& d : st->promoted_tools->list()) {
            yyjson_mut_val* obj = yyjson_mut_obj(doc);
            yyjson_mut_obj_add_strcpy(doc, obj, "name", d.name.c_str());
            yyjson_mut_obj_add_strcpy(doc, obj, "description", d.description.c_str());
            yyjson_mut_obj_add_strcpy(doc, obj, "scope", promoted_scope_label(d));
            yyjson_mut_obj_add_strcpy(doc, obj, "expose", d.expose.c_str());
            yyjson_mut_obj_add_int(doc, obj, "version", d.version);
            yyjson_mut_obj_add_bool(doc, obj, "read_only", d.read_only);
            yyjson_mut_obj_add_strcpy(doc, obj, "file_path", d.file_path.c_str());
            yyjson_mut_obj_add_strcpy(doc, obj, "source_sha256", d.source_sha256.c_str());
            yyjson_mut_arr_append(arr, obj);
        }
    }
    std::string raw = serialize_mut(doc);
    yyjson_mut_doc_free(doc);
    JSValue parsed = JS_ParseJSON(ctx, raw.c_str(), raw.size(), "<session.listPromotedTools>");
    if (JS_IsException(parsed)) return parsed;
    return parsed;
}

JSValue js_session_delete_promoted_tool(JSContext* ctx, JSValueConst /*this_val*/, int argc, JSValueConst* argv) {
    auto* st = static_cast<SandboxState*>(JS_GetContextOpaque(ctx));
    if (!st || !st->delete_cb || !(*st->delete_cb)) {
        return js_throw_error(ctx, "session.deletePromotedTool unavailable");
    }
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "session.deletePromotedTool requires (name, scope?)");
    }
    std::string name = js_val_to_string(ctx, argv[0]);
    std::string scope = (argc >= 2 && !JS_IsUndefined(argv[1]) && !JS_IsNull(argv[1]))
                            ? js_val_to_string(ctx, argv[1])
                            : "session";
    const ScriptClock::Nested nested(st->clock, st->is_over);
    Status ds = (*st->delete_cb)(name, scope, st->session_id, st->parent_call_id);
    if (!ds.ok()) {
        return js_throw_error(ctx, ds.error->message);
    }
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* obj = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, obj);
    yyjson_mut_obj_add_bool(doc, obj, "deleted", true);
    yyjson_mut_obj_add_strcpy(doc, obj, "name", name.c_str());
    yyjson_mut_obj_add_strcpy(doc, obj, "scope", scope.c_str());
    std::string raw = serialize_mut(doc);
    yyjson_mut_doc_free(doc);
    JSValue parsed = JS_ParseJSON(ctx, raw.c_str(), raw.size(), "<session.deletePromotedTool>");
    if (JS_IsException(parsed)) return parsed;
    return parsed;
}

// Its result is the function __show.
constexpr const char* kBootstrapJs = R"JS(
// For JSON.stringify(), which would show these as {}
const __show = ((Map, Set, Error) => (key, value) => {
  if (value === null || typeof value !== "object") return value;
  if (value instanceof Map) return [...value.keys()].every((k) => typeof k === "string") ? Object.fromEntries(value) : [...value];
  if (value instanceof Set) return [...value];
  return value instanceof Error ? String(value) : value;
})(Map, Set, Error);

// Rows for console.table() in Markdown, because a model reads them
const __table = (data, columns) => {
  if (Object(data) !== data) return data;
  const isRow = (row) => Object(row) === row;
  const rows = data instanceof Map ? [...data] : Object.entries(data instanceof Set ? [...data] : data);
  const names = columns ?? [...new Set(rows.flatMap(([, row]) => (isRow(row) ? Object.keys(row) : [])))];
  const others = rows.some(([, row]) => !isRow(row)) ? ["Values"] : [];
  const line = (cells) =>
    "| " + cells.map((c) => (isRow(c) ? JSON.stringify(c, __show) : String(c ?? "")).replace(/\s+/g, " ").replaceAll("|", "\\|")).join(" | ") + " |";
  return [
    line(["(index)", ...names, ...others]),
    line(["-", ...names, ...others].map(() => "---")),
    ...rows.map(([index, row]) => line([index, ...names.map((name) => (isRow(row) ? row[name] : "")), ...others.map(() => (isRow(row) ? "" : row))])),
  ].join("\n");
};

globalThis.console = {
  log: (...a) => __host_log(...a),
  info: (...a) => __host_log(...a),
  debug: (...a) => __host_log(...a),
  warn: (...a) => __host_log("[warn]", ...a),
  error: (...a) => __host_log("[error]", ...a),
  table: (data, columns) => __host_log(__table(data, columns)),
};

const __timer = (name, repeat) => (fn, ms, ...args) => {
  if (typeof fn !== "function") throw new TypeError(name + " needs a function");
  return __set_timer(() => fn(...args), ms, repeat);
};
globalThis.setTimeout = __timer("setTimeout", false);
globalThis.setInterval = __timer("setInterval", true);
globalThis.clearTimeout = globalThis.clearInterval = (id) => __clear_timer(id);

globalThis.require = () => {
  throw new Error("`require` isn't supported, because " + __no_modules);
};

const __invoke_host_call = (toolName, args) => {
  try {
    const argsJson = typeof args === "string" ? args : JSON.stringify(args ?? {});
    return __host_call_async(toolName, argsJson);
  } catch (e) {
    return Promise.reject(e);
  }
};

globalThis.tools = new Proxy({}, {
  get(_, toolName) {
    if (typeof toolName !== "string") return undefined;
    return (args) => __invoke_host_call(toolName, args);
  }
});

globalThis.mcp = new Proxy({
  call: (server, tool, args) => __invoke_host_call("mcp__" + server + "__" + tool, args),
  listResources: (server) => __invoke_host_call("mcp_read_resource", { server }),
  readResource: (server, uri) => __invoke_host_call("mcp_read_resource", { server, uri: uri ?? "" }),
  listTools: (server) => JSON.parse(__host_list_mcp_tools(server ?? "")),
}, {
  get(target, serverName) {
    if (typeof serverName !== "string" || serverName in target) return target[serverName];
    return new Proxy({}, {
      get(_, toolName) {
        if (typeof toolName !== "string") return undefined;
        return (args) => __invoke_host_call("mcp__" + serverName + "__" + toolName, args);
      }
    });
  }
});

globalThis.session = {
  state: {
    get: (k) => __kv_get(String(k)),
    set: (k, v) => __kv_set(String(k), v),
    del: (k) => __kv_del(String(k)),
    keys: () => __kv_keys(),
  },
  query: (sql, params, limits) => {
    try {
      return Promise.resolve(
        __session_query(
          String(sql),
          JSON.stringify(params ?? []),
          limits !== undefined ? JSON.stringify(limits) : ""
        )
      );
    } catch (e) {
      return Promise.reject(e);
    }
  },
  querySchema: () => __session_query_schema(),
  promoteTool: (spec) => {
    try {
      return Promise.resolve(__session_promote_tool(JSON.stringify(spec ?? {})));
    } catch (e) {
      return Promise.reject(e);
    }
  },
  listPromotedTools: () => Promise.resolve(__session_list_promoted_tools()),
  deletePromotedTool: (name, scope) => {
    try {
      return Promise.resolve(__session_delete_promoted_tool(String(name ?? ""), String(scope ?? "session")));
    } catch (e) {
      return Promise.reject(e);
    }
  },
};

__show;
)JS";

}  // namespace

std::vector<ToolSpec> code_mode_tool_specs() {
    return {
        {
            "tool_search",
            "Search the built-in, plugin and MCP tools. Returns concise TypeScript call signatures for Code Mode, the best matches first.",
            R"JSON({"type":"object","properties":{"query":{"type":"string","description":"Words to look for in names and descriptions (empty lists all)"},"server":{"type":"string","description":"Optional MCP server name filter"},"max_results":{"type":"integer","description":"Maximum declarations to return (default 15)"},"verbose":{"type":"boolean","description":"Include full untruncated descriptions and repeat already-declared tools (default false)"}},"required":[]})JSON",
        },
        {
            "code_exec",
            "Execute a JavaScript or TypeScript script inside an isolated QuickJS-NG sandbox with `tools.*`, `mcp.<server>.<tool>(...)`, `mcp.listResources(server)`, `mcp.readResource(server, uri)`, `session.state.{get,set,del,keys}`, `session.query(sql, params?)`, `session.querySchema()`, `session.promoteTool(spec)`, `session.listPromotedTools()`, and `session.deletePromotedTool(name, scope?)`. Independent calls inside `Promise.all(...)` execute concurrently. The result of an MCP tool is an object if the server sends data or JSON, and otherwise text. An image from an MCP server is a line with the path of its file, in the text or in the field `_attachments` of the object. You see the image if the script's output has that line.",
            R"JSON({"type":"object","properties":{"code":{"type":"string","description":"JavaScript or TypeScript code (top-level await, Promise.all concurrency, and return supported)"},"timeout_ms":{"type":"integer","description":"Optional execution timeout in milliseconds (default 30000, max 120000). Waiting for the user or for a slow MCP server doesn't count"}},"required":["code"]})JSON",
        },
    };
}

std::set<std::string> own_tool_names() {
    std::set<std::string> out = {"update_steps", "subagent", "mcp_read_resource"};
    for (const auto& specs : {builtin_tool_specs(""), code_mode_tool_specs()}) {
        for (const ToolSpec& spec : specs) out.insert(spec.name);
    }
    return out;
}

std::string why_name_is_taken(std::string_view tool) {
    const std::string name = to_lower(trim(tool));
    for (const std::string start : {"mcp:", "mcp__", "mcp_sampling:", "promoted:", "tool:", "watch:"}) {
        if (name.starts_with(start)) return "Proteus itself uses names that start with \"" + start + "\"";
    }
    static const std::set<std::string> own = [] {
        std::set<std::string> names = own_tool_names();
        names.insert({"verify_pipeline", "verify_script"});  // in the log and in rules
        return names;
    }();
    return own.contains(name) ? "Proteus itself uses this name" : "";
}

CodeModeEngine::CodeModeEngine(Store* store,
                               McpManager* mcp,
                               CodeModeToolDispatcher dispatcher,
                               std::string workspace_dir)
    : store_(store),
      mcp_(mcp),
      dispatcher_(std::move(dispatcher)),
      workspace_dir_(std::move(workspace_dir)) {}

void CodeModeEngine::set_promoted_tools(PromotedToolRegistry* registry,
                                        CodeModePromoteCallback promote_cb,
                                        CodeModeDeletePromotedCallback delete_cb) {
    promoted_tools_ = registry;
    promote_cb_ = std::move(promote_cb);
    delete_cb_ = std::move(delete_cb);
}

CodeModeExecutionResult CodeModeEngine::execute(const std::string& script_src,
                                                const std::string& session_id,
                                                const std::string& parent_call_id,
                                                const CodeModeOptions& opts) {
    return execute_internal(script_src, session_id, parent_call_id, opts, nullptr);
}

CodeModeExecutionResult CodeModeEngine::execute_promoted(const PromotedToolDef& def,
                                                         const std::string& args_json,
                                                         const std::string& session_id,
                                                         const std::string& parent_call_id,
                                                         const CodeModeOptions& opts) {
    if (opts.nested_depth > opts.max_nested_depth) {
        return {"Error: Promoted tool recursion depth exceeded (max " +
                    std::to_string(opts.max_nested_depth) + ")",
                true, 0, "", false, false};
    }
    std::string safe_args = args_json.empty() ? "{}" : args_json;
    CodeModeOptions named = opts;
    named.script_name = "<" + def.name + ">";
    return execute_internal(def.source_ts, session_id, parent_call_id, named, &safe_args);
}

CodeModeExecutionResult CodeModeEngine::execute_internal(const std::string& script_src,
                                                         const std::string& session_id,
                                                         const std::string& parent_call_id,
                                                         const CodeModeOptions& opts,
                                                         const std::string* promoted_args_json) {
    if (opts.nested_depth > opts.max_nested_depth) {
        return {"Error: Promoted tool recursion depth exceeded (max " +
                    std::to_string(opts.max_nested_depth) + ")",
                true, 0, "", false, false};
    }
    JSRuntime* rt = new_js_runtime(opts.memory_limit_bytes);
    if (!rt) return {"Error: failed to create QuickJS runtime", true, 0, "", false, false};

    JS_SetMaxStackSize(rt, stack_for_script(opts.stack_limit_bytes));

    QueryEngine query_engine(store_, session_id, workspace_dir_);
    query_engine.set_file_check(opts.why_no_files, opts.file_rules);

    SandboxState state;
    state.store = store_;
    state.mcp = mcp_;
    state.dispatcher = &dispatcher_;
    state.query_engine = &query_engine;
    state.promoted_tools = promoted_tools_;
    state.promote_cb = &promote_cb_;
    state.delete_cb = &delete_cb_;
    state.session_id = session_id;
    state.parent_call_id = parent_call_id;
    state.clock.start(opts.timeout_ms);
    state.count_server_time = opts.count_server_time;
    state.max_output_bytes = opts.max_output_bytes;
    state.should_cancel = opts.should_cancel ? &opts.should_cancel : nullptr;
    state.is_over = [&state] { return state.stopped.load() || (state.should_cancel && (*state.should_cancel)()) || state.clock.is_over(); };
    state.why_turn_ended = opts.why_turn_ended ? opts.why_turn_ended : [] { return std::string(); };
    state.nested_depth = opts.nested_depth;
    state.max_nested_depth = opts.max_nested_depth;
    state.script_name = opts.script_name;
    state.script_lines = 1 + static_cast<int>(std::count(script_src.begin(), script_src.end(), '\n'));

    JS_SetInterruptHandler(rt, qjs_interrupt_handler, &state);
    JS_SetHostPromiseRejectionTracker(rt, js_track_failed_promise, &state);
    JS_SetModuleLoaderFunc(rt, nullptr, js_refuse_module, nullptr);

    JSContext* ctx = new_js_context(rt);
    if (!ctx) {
        JS_FreeRuntime(rt);
        return {"Error: failed to create QuickJS context", true, 0, "", false, false};
    }
    JS_SetContextOpaque(ctx, &state);

    // Expose only explicit sandboxed host bindings (zero std/os/fs/net).
    JSValue global = JS_GetGlobalObject(ctx);
    JS_SetPropertyStr(ctx, global, "__host_log", JS_NewCFunction(ctx, js_host_log, "__host_log", 1));
    JS_SetPropertyStr(ctx, global, "__set_timer", JS_NewCFunction(ctx, js_set_timer, "__set_timer", 3));
    JS_SetPropertyStr(ctx, global, "__clear_timer", JS_NewCFunction(ctx, js_clear_timer, "__clear_timer", 1));
    JS_SetPropertyStr(ctx, global, "__no_modules", JS_NewString(ctx, kNoModules));
    JS_SetPropertyStr(ctx, global, "__host_call_async",
                      JS_NewCFunction(ctx, js_host_call_tool_async, "__host_call_async", 2));
    JS_SetPropertyStr(ctx, global, "__host_list_mcp_tools",
                      JS_NewCFunction(ctx, js_host_list_mcp_tools, "__host_list_mcp_tools", 1));
    JS_SetPropertyStr(ctx, global, "__kv_get", JS_NewCFunction(ctx, js_kv_get, "__kv_get", 1));
    JS_SetPropertyStr(ctx, global, "__kv_set", JS_NewCFunction(ctx, js_kv_set, "__kv_set", 2));
    JS_SetPropertyStr(ctx, global, "__kv_del", JS_NewCFunction(ctx, js_kv_del, "__kv_del", 1));
    JS_SetPropertyStr(ctx, global, "__kv_keys", JS_NewCFunction(ctx, js_kv_keys, "__kv_keys", 0));
    JS_SetPropertyStr(ctx, global, "__session_query",
                      JS_NewCFunction(ctx, js_session_query, "__session_query", 3));
    JS_SetPropertyStr(ctx, global, "__session_query_schema",
                      JS_NewCFunction(ctx, js_session_query_schema, "__session_query_schema", 0));
    bool has_input = true;  // no script runs without it
    const auto set_input = [&](const char* name, const std::string& json) {
        JSValue text = JS_NewStringLen(ctx, json.data(), json.size());
        has_input = !JS_IsException(text) && JS_SetPropertyStr(ctx, global, name, text) >= 0;
    };
    if (!opts.ctx_json.empty()) set_input("__verify_ctx_json", opts.ctx_json);
    JS_SetPropertyStr(ctx, global, "__session_promote_tool",
                      JS_NewCFunction(ctx, js_session_promote_tool, "__session_promote_tool", 1));
    JS_SetPropertyStr(ctx, global, "__session_list_promoted_tools",
                      JS_NewCFunction(ctx, js_session_list_promoted_tools,
                                      "__session_list_promoted_tools", 0));
    JS_SetPropertyStr(ctx, global, "__session_delete_promoted_tool",
                      JS_NewCFunction(ctx, js_session_delete_promoted_tool,
                                      "__session_delete_promoted_tool", 2));
    if (promoted_args_json && has_input) set_input("__proteus_promoted_args_json", *promoted_args_json);
    JS_FreeValue(ctx, global);

    JSValue boot = has_input && add_web_apis(ctx) ? JS_Eval(ctx, kBootstrapJs, std::strlen(kBootstrapJs), "<bootstrap>", JS_EVAL_TYPE_GLOBAL)
                                     : JS_EXCEPTION;
    if (JS_IsException(boot)) {
        const std::string err = explain_memory_error(rt, js_exception_to_string(ctx, opts.max_output_bytes));
        JS_FreeValue(ctx, boot);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return {(has_input ? "Code Mode bootstrap error: " : "Error: ") + err, true, 0, "", false, false};
    }
    state.show = boot;

    ScriptFrame frame{"(async () => {\n", "\n})()", ""};
    if (promoted_args_json) {
        frame.export_target = "globalThis.__proteus_promoted_fn";
        frame.after =
            "\nif (typeof globalThis.__proteus_promoted_fn !== 'function') {\n"
            "  throw new TypeError('Promoted tool must export a default function');\n"
            "}\n"
            "const __pt_args = JSON.parse(globalThis.__proteus_promoted_args_json || '{}');\n"
            "return await globalThis.__proteus_promoted_fn(__pt_args, "
            "{ tools: globalThis.tools, mcp: globalThis.mcp, session: globalThis.session });\n"
            "})()";
    } else if (opts.export_default_fn) {
        frame.export_target = "globalThis.__verify_export";
        frame.before =
            "(async () => {\n"
            "const ctx = Object.assign(\n"
            "  (typeof globalThis.__verify_ctx_json === \"string\" && globalThis.__verify_ctx_json.length > 0)\n"
            "    ? JSON.parse(globalThis.__verify_ctx_json)\n"
            "    : {},\n"
            "  { tools: globalThis.tools, mcp: globalThis.mcp, session: globalThis.session }\n"
            ");\n"
            "globalThis.ctx = ctx;\n"
            "globalThis.__verify_export = undefined;\n"
            "const __verify_top = await (async () => {\n";
        frame.after =
            "\n})();\n"
            "if (typeof globalThis.__verify_export === \"function\") {\n"
            "  return await globalThis.__verify_export(ctx);\n"
            "}\n"
            "if (globalThis.__verify_export !== undefined) {\n"
            "  return globalThis.__verify_export;\n"
            "}\n"
            "return __verify_top;\n"
            "})()";
    }
    JSValue promise = eval_script(ctx, script_src, frame, opts.script_name.c_str());

    CodeModeExecutionResult out;
    auto cleanup_async_calls = [&]() {
        for (auto& call : state.active_calls) {
            if (call->worker.joinable()) call->worker.join();
            call->promise.free(ctx);
        }
        state.active_calls.clear();
        for (auto& call : state.queued_calls) call->promise.free(ctx);
        state.queued_calls.clear();
        for (const ScriptTimer& timer : state.timers) JS_FreeValue(ctx, timer.fn);
        state.timers.clear();
    };
    auto abort_reason = [&]() -> std::string {
        if (state.cancelled.load()) return "Code Mode cancelled by user";
        if (state.timed_out.load()) {
            return "Code Mode timed out after " + std::to_string(opts.timeout_ms) + " ms";
        }
        return state.why_turn_ended();
    };
    auto check_abort = [&]() -> bool {
        if (state.should_cancel && (*state.should_cancel)()) {
            state.cancelled.store(true);
            return true;
        }
        if (state.clock.is_over()) {
            state.timed_out.store(true);
            return true;
        }
        return state.cancelled.load() || state.timed_out.load() || memory_stops_script(rt);
    };
    const size_t max_error_bytes = opts.max_output_bytes / 2;
    std::vector<std::string> errors;
    std::string problems;  // the same as one text
    auto add_error = [&](const char* what, std::string_view error) {
        if (std::find(errors.begin(), errors.end(), error) != errors.end()) return;
        errors.emplace_back(error);
        problems.append(problems.empty() ? "Error: " : "\nError: ").append(what).append(error);
    };
    // If the script was stopped, that is the reason why it failed.
    auto fail = [&](const std::string& error) {
        const std::string stopped = abort_reason();
        out.is_error = true;
        out.cancelled = state.cancelled.load();
        out.timed_out = state.timed_out.load();
        add_error("", stopped.empty() ? explain_memory_error(rt, error) : stopped);
    };
    std::string shown;          // what the script has returned
    std::string stopped_calls;  // those that hadn't ended when its time was over, although the script itself had
    const auto wait_for_calls = [&](int64_t wait_ms, bool also_for_servers) {
        std::unique_lock<std::mutex> lk(state.async_mu);
        const bool for_user = std::all_of(state.active_calls.begin(), state.active_calls.end(), [](const auto& call) { return call->clock.waits_for_user(); });
        state.clock.stand_still(also_for_servers || for_user ? only_waits_since(state) : ScriptClock::kNever, for_user);
        state.async_cv.wait_for(lk, std::chrono::milliseconds(wait_ms), [&]() {
            return state.completed_count.load() > 0 || state.cancelled.load() || state.timed_out.load();
        });
        state.clock.go_on();
    };
    if (JS_IsException(promise)) {
        fail(js_exception_to_string(ctx, max_error_bytes));
    } else {
        const auto has_ended = [&] { return JS_PromiseState(ctx, promise) != JS_PROMISE_PENDING; };
        bool stopped = false;
        // It's no error if the script itself has ended and only calls that it doesn't wait for are still open.
        const auto has_to_stop = [&] {
            if (stopped) return true;
            if (!check_abort()) {
                if (state.why_turn_ended().empty()) return false;
                fail("");
                return stopped = true;
            }
            stopped = true;
            if (!state.timed_out.load() || !has_ended() || JS_IsJobPending(rt)) {
                fail("");
                return true;
            }
            stopped_calls = list_open_calls(state, true);
            cleanup_async_calls();  // they stop because the time is over
            state.timed_out.store(false);
            state.clock.start(1000);  // to make a text of the result
            return true;
        };
        // Pump QuickJS microtasks + concurrent async host-call completions until settled,
        // cancelled, or timed out.
        while (!has_to_stop()) {
            // 1. Drain all currently queued QuickJS microtasks.
            while (!has_to_stop()) {
                JSContext* job_ctx = nullptr;
                int rc = JS_ExecutePendingJob(rt, &job_ctx);
                if (rc == 0) break;
                if (rc < 0) {
                    fail(js_exception_to_string(job_ctx ? job_ctx : ctx, max_error_bytes));
                    stopped = true;
                }
            }
            if (stopped) break;

            // 2. Settle any completed concurrent host calls back into QuickJS on this thread.
            bool settled_any = false;
            for (auto it = state.active_calls.begin(); it != state.active_calls.end();) {
                auto& call = *it;
                if (!call->done.load()) {
                    ++it;
                    continue;
                }
                if (has_to_stop()) break;  // that may be why the call has ended
                if (call->worker.joinable()) call->worker.join();
                state.completed_count.fetch_sub(1);
                settle_host_call(ctx, call->result, call->promise);
                it = state.active_calls.erase(it);
                settled_any = true;
            }
            if (stopped) break;
            while (state.active_calls.size() < SandboxState::kMaxConcurrentHostCalls &&
                   !state.queued_calls.empty()) {
                auto next = std::move(state.queued_calls.front());
                state.queued_calls.pop_front();
                state.active_calls.push_back(next);
                launch_host_call_worker(&state, next);
            }
            if (settled_any) continue;

            // 3. Run the next timer that is due. Once the script has returned, no timer runs anymore.
            const auto timer = std::min_element(state.timers.begin(), state.timers.end(),
                                                [](const ScriptTimer& a, const ScriptTimer& b) { return a.due_ms < b.due_ms; });
            const bool has_timer = timer != state.timers.end() && !has_ended();
            if (has_timer && timer->due_ms <= unix_now_ms()) {
                JSValue fn = timer->fn;
                if (timer->every_ms > 0) {
                    timer->due_ms = unix_now_ms() + timer->every_ms;
                    JS_DupValue(ctx, fn);
                } else {
                    state.timers.erase(timer);
                }
                JSValue r = JS_Call(ctx, fn, JS_UNDEFINED, 0, nullptr);
                JS_FreeValue(ctx, fn);
                JS_FreeValue(ctx, r);
                if (!JS_IsException(r)) continue;
                fail(js_exception_to_string(ctx, max_error_bytes));
                stopped = true;
                break;
            }

            // 4. If no async calls remain in flight, all microtasks are drained -> done!
            if (state.active_calls.empty() && state.queued_calls.empty() && !has_timer) {
                break;
            }

            // 5. Wait briefly for any worker completion (wakes immediately on finish, for the next timer, or 25ms for
            // cancel/deadline).
            // Once the script has ended, it doesn't wait for servers anymore.
            wait_for_calls(has_timer ? std::clamp<int64_t>(timer->due_ms - unix_now_ms(), 0, 25) : 25, !has_ended());
        }
        (void)has_to_stop();  // a hook of the last call can have ended the turn

        if (!has_ended()) {
            if (!stopped) fail("The script waits for a promise that nothing settles, so it stopped before its end");
        } else if (JS_PromiseState(ctx, promise) == JS_PROMISE_REJECTED) {
            JSValue reason = JS_PromiseResult(ctx, promise);
            const std::string error = js_error_to_string(ctx, reason, max_error_bytes);
            const std::string turn_ended = state.why_turn_ended();
            if (JS_IsUncatchableError(reason)) fail(error);
            else if (turn_ended.empty() || error.find(turn_ended) == std::string::npos) add_error("", explain_memory_error(rt, error));
            JS_FreeValue(ctx, reason);
        } else {
            JSValue val = JS_PromiseResult(ctx, promise);
            JS_FreeValue(ctx, JS_GetException(ctx));
            if (opts.capture_return_json) {
                JSValue j = JS_JSONStringify(ctx, val, JS_UNDEFINED, JS_UNDEFINED);
                const auto json = JS_IsString(j) ? js_text(ctx, j) : std::nullopt;
                if (json) out.return_json = clean_json_text(*json);
                else if (JS_IsUndefined(val)) out.return_json = "undefined";
                else fail("verify script returned non-JSON-serializable value: " +
                          (JS_HasException(ctx) ? js_exception_to_string(ctx, max_error_bytes) : "value is not JSON-serializable (e.g. function or symbol)"));
                JS_FreeValue(ctx, j);
            } else if (!JS_IsUndefined(val)) {
                shown = js_val_to_string(ctx, val, state.show);
            }
            JS_FreeValue(ctx, val);
            JSValue problem = JS_GetException(ctx);
            if (JS_IsUncatchableError(problem)) fail(js_val_to_string(ctx, problem));  // no time or memory left for the text
            JS_FreeValue(ctx, problem);
        }
    }

    // When a hook has ended the turn, the calls that already run come to their end.
    while (!state.why_turn_ended().empty() && !state.active_calls.empty() && !check_abort()) {
        std::erase_if(state.active_calls, [&](const auto& call) {
            if (!call->done.load()) return false;
            if (call->worker.joinable()) call->worker.join();
            call->promise.free(ctx);
            state.completed_count.fetch_sub(1);
            return true;
        });
        if (!state.active_calls.empty()) wait_for_calls(25, true);
    }

    // If calls are still open now, the script was stopped before its end. Nobody would hear how they end, so they stop, too.
    const std::string open_calls = state.cancelled.load() || state.timed_out.load() ? "" : list_open_calls(state, false);
    state.stopped.store(true);

    // What failed without the script's noticing
    size_t more_errors = 0;
    for (const FailedPromise& failed : state.unhandled) {
        if (JS_VALUE_GET_PTR(failed.promise) != JS_VALUE_GET_PTR(promise)) {
            if (errors.size() > 5) ++more_errors;
            else add_error("A call that wasn't awaited failed: ", js_error_to_string(ctx, failed.reason, opts.max_output_bytes / 16));
        }
        JS_FreeValue(ctx, failed.promise);
        JS_FreeValue(ctx, failed.reason);
    }
    if (more_errors > 0) problems += "\n... and " + std::to_string(more_errors) + " more";
    if (!stopped_calls.empty()) {
        const std::string note = "Stopped at the time limit of " + std::to_string(opts.timeout_ms) + " ms: " + stopped_calls;
        if (opts.capture_return_json) add_error("", note);  // a check that didn't come to its end
        else problems += (problems.empty() ? "[" : "\n[") + note + "]";
    }
    if (!open_calls.empty()) problems += "\n[Stopped with the script: " + open_calls + "]";
    out.is_error = !errors.empty();

    if (!state.logs.empty()) shown = shown.empty() ? state.logs : state.logs + "\nResult:\n" + shown;
    if (shown.empty() && errors.empty()) shown = "(completed with undefined result)";
    const size_t room = opts.max_output_bytes - std::min(opts.max_output_bytes, problems.size());
    if (shown.size() > room) {
        utf8_truncate(shown, room);
        shown += "\n...(output truncated)";
    }
    if (!shown.empty() && !problems.empty()) shown += shown.ends_with('\n') ? "\n" : "\n\n";
    out.output = shown + problems;
    out.nested_tool_calls = state.nested_calls.load();

    cleanup_async_calls();
    JS_FreeValue(ctx, promise);
    JS_FreeValue(ctx, state.show);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return out;
}

VerifyVerdict parse_verify_verdict(const CodeModeExecutionResult& exec_res,
                                   const std::string& source_path,
                                   int64_t duration_ms,
                                   bool fail_closed) {
    VerifyVerdict v;
    v.ran = true;
    v.source_path = source_path;
    v.duration_ms = duration_ms;

    if (exec_res.cancelled) {
        v.passed = false;
        v.script_error = true;
        v.cancelled = true;
        v.summary = "Verification pipeline cancelled by user";
        return v;
    }

    if (exec_res.is_error) {
        // Its own verdict still counts if a call failed that it didn't await, unless it is a good one.
        if (!exec_res.return_json.empty()) {
            CodeModeExecutionResult returned = exec_res;
            returned.is_error = false;
            const VerifyVerdict own = parse_verify_verdict(returned, source_path, duration_ms, fail_closed);
            if (!own.passed) return own;
        }
        v.script_error = true;
        std::string err = trim(exec_res.output);
        if (err.empty()) err = "unknown execution error";
        if (err.starts_with("Error: ")) err = err.substr(7);
        v.summary = "verify.ts execution error: " + err;
        if (fail_closed) {
            v.passed = false;
        } else {
            v.passed = true;
            VerifyIssue wi;
            wi.severity = "warning";
            wi.message = v.summary + " (fail-open; use --verify-fail-closed to block)";
            v.issues.push_back(std::move(wi));
        }
        return v;
    }

    std::string raw = trim(exec_res.return_json);
    if (raw.empty() || raw == "undefined" || raw == "null" || raw == "true") {
        v.passed = true;
        return v;
    }
    if (raw == "false") {
        v.passed = false;
        v.summary = "verify.ts returned false";
        return v;
    }

    yyjson_doc* doc = yyjson_read(raw.c_str(), raw.size(), 0);
    if (!doc) {
        v.script_error = true;
        v.summary = "verify.ts returned unparseable verdict JSON";
        v.passed = !fail_closed;
        return v;
    }

    constexpr size_t kMaxVerifyIssues = 50;
    constexpr size_t kMaxVerifyFileBytes = 256;
    constexpr size_t kMaxVerifyMessageBytes = 512;
    constexpr size_t kMaxVerifySummaryBytes = 4096;
    auto truncate_utf8 = [](std::string& s, size_t max_bytes, const char* suffix) {
        if (s.size() <= max_bytes) return;
        size_t cut = max_bytes;
        // Back up past UTF-8 continuation bytes (10xxxxxx) so we never split a codepoint.
        while (cut > 0 && (static_cast<unsigned char>(s[cut]) & 0xC0) == 0x80) {
            --cut;
        }
        s.resize(cut);
        s += suffix;
    };

    yyjson_val* root = yyjson_doc_get_root(doc);
    if (yyjson_is_bool(root)) {
        v.passed = yyjson_get_bool(root);
        if (!v.passed) v.summary = "verify.ts returned false";
    } else if (yyjson_is_str(root)) {
        std::string s = yyjson_get_str(root);
        if (!s.empty()) {
            v.passed = false;
            truncate_utf8(s, kMaxVerifySummaryBytes, "...(truncated)");
            v.summary = std::move(s);
        } else {
            v.passed = true;
        }
    } else if (yyjson_is_obj(root)) {
        if (yyjson_val* s = yyjson_obj_get(root, "summary"); yyjson_is_str(s)) {
            v.summary = yyjson_get_str(s);
            truncate_utf8(v.summary, kMaxVerifySummaryBytes, "...(truncated)");
        }
        bool has_error_issue = false;
        if (yyjson_val* arr = yyjson_obj_get(root, "issues"); yyjson_is_arr(arr)) {
            size_t idx = 0, max = 0;
            yyjson_val* item = nullptr;
            yyjson_arr_foreach(arr, idx, max, item) {
                if (!yyjson_is_obj(item)) continue;
                std::string sev = "error";
                if (yyjson_val* sv_val = yyjson_obj_get(item, "severity"); yyjson_is_str(sv_val)) {
                    std::string sv = to_lower(trim(yyjson_get_str(sv_val)));
                    if (!sv.empty()) sev = std::move(sv);
                }
                if (sev == "error") has_error_issue = true;
                if (v.issues.size() >= kMaxVerifyIssues) {
                    ++v.truncated_issues;
                    continue;
                }
                VerifyIssue issue;
                issue.severity = std::move(sev);
                if (yyjson_val* f = yyjson_obj_get(item, "file"); yyjson_is_str(f)) {
                    issue.file = yyjson_get_str(f);
                    truncate_utf8(issue.file, kMaxVerifyFileBytes, "...");
                }
                if (yyjson_val* ln = yyjson_obj_get(item, "line"); yyjson_is_int(ln)) {
                    int64_t lv = yyjson_get_sint(ln);
                    if (lv > 0) issue.line = static_cast<int>(lv);
                }
                if (yyjson_val* msg = yyjson_obj_get(item, "message"); yyjson_is_str(msg)) {
                    issue.message = yyjson_get_str(msg);
                    truncate_utf8(issue.message, kMaxVerifyMessageBytes, "...(truncated)");
                }
                v.issues.push_back(std::move(issue));
            }
        }
        if (yyjson_val* p = yyjson_obj_get(root, "pass"); yyjson_is_bool(p)) {
            v.passed = yyjson_get_bool(p);
        } else {
            v.passed = !has_error_issue;
        }
    } else {
        v.script_error = true;
        v.summary = "verify.ts returned unsupported verdict type (expected boolean, string, or verdict object)";
        v.passed = !fail_closed;
        if (!fail_closed) {
            VerifyIssue wi;
            wi.severity = "warning";
            wi.message = v.summary + " (fail-open; use --verify-fail-closed to block)";
            v.issues.push_back(std::move(wi));
        }
    }

    yyjson_doc_free(doc);
    return v;
}

}  // namespace proteus
