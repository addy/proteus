#include "js/code_mode.hpp"

#include "core/utf8.hpp"
#include "js/script_clock.hpp"
#include "js/ts_stripper.hpp"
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
#include <thread>

namespace proteus {

namespace {

std::string json_schema_to_ts(yyjson_val* schema) {
    if (!schema || !yyjson_is_obj(schema)) return "any";
    yyjson_val* tv = yyjson_obj_get(schema, "type");
    std::string type = yyjson_is_str(tv) ? yyjson_get_str(tv) : "";

    if (type == "string") return "string";
    if (type == "integer" || type == "number") return "number";
    if (type == "boolean") return "boolean";
    if (type == "array") {
        return json_schema_to_ts(yyjson_obj_get(schema, "items")) + "[]";
    }
    if (type == "object" || yyjson_obj_get(schema, "properties")) {
        yyjson_val* props = yyjson_obj_get(schema, "properties");
        if (!yyjson_is_obj(props) || yyjson_obj_size(props) == 0) return "Record<string, any>";

        std::vector<std::string> reqs;
        if (yyjson_val* rv = yyjson_obj_get(schema, "required"); yyjson_is_arr(rv)) {
            size_t i = 0, m = 0;
            yyjson_val* it = nullptr;
            yyjson_arr_foreach(rv, i, m, it) {
                if (yyjson_is_str(it)) reqs.emplace_back(yyjson_get_str(it));
            }
        }

        std::string out = "{ ";
        size_t i = 0, m = 0;
        yyjson_val* k = nullptr;
        yyjson_val* v = nullptr;
        bool first = true;
        yyjson_obj_foreach(props, i, m, k, v) {
            if (!yyjson_is_str(k)) continue;
            std::string name = yyjson_get_str(k);
            bool is_req = std::find(reqs.begin(), reqs.end(), name) != reqs.end();
            if (!first) out += "; ";
            first = false;
            out += name + (is_req ? ": " : "?: ") + json_schema_to_ts(v);
        }
        out += " }";
        return out;
    }
    return "any";
}

std::string schema_str_to_ts(const std::string& schema_json) {
    yyjson_doc* doc = yyjson_read(schema_json.c_str(), schema_json.size(), 0);
    if (!doc) return "Record<string, any>";
    std::string ts = json_schema_to_ts(yyjson_doc_get_root(doc));
    yyjson_doc_free(doc);
    return ts;
}

std::string format_mcp_accessor(const std::string& server, const std::string& tool) {
    auto valid_id = [](const std::string& s) {
        if (s.empty()) return false;
        for (size_t i = 0; i < s.size(); ++i) {
            unsigned char c = static_cast<unsigned char>(s[i]);
            if (i == 0 && !(std::isalpha(c) || c == '_' || c == '$')) return false;
            if (!(std::isalnum(c) || c == '_' || c == '$')) return false;
        }
        return true;
    };
    std::string out = "mcp";
    out += valid_id(server) ? ("." + server) : ("[\"" + server + "\"]");
    out += valid_id(tool) ? ("." + tool) : ("[\"" + tool + "\"]");
    return out;
}

struct PendingHostCall {
    JSValue resolve = JS_UNDEFINED;
    JSValue reject = JS_UNDEFINED;
    std::string tool_name;
    std::string args_json;
    ToolExecutionResult result;
    std::atomic<bool> done{false};
    ScriptClock clock;  // stands still while the call only waits for MCP servers
    std::thread worker;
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
    size_t max_output_bytes = 49152;
    const std::function<bool()>* should_cancel = nullptr;
    std::function<bool()> is_over;  // cancelled, or out of time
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
};

int qjs_interrupt_handler(JSContext* /*ctx*/, void* opaque) {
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
    return 0;
}

std::string js_val_to_string(JSContext* ctx, JSValueConst val) {
    if (JS_IsUndefined(val)) return "undefined";
    if (JS_IsNull(val)) return "null";
    if (JS_IsString(val) || JS_IsError(val)) {
        const char* s = JS_ToCString(ctx, val);
        std::string out = to_valid_utf8(s ? s : "");
        if (s) JS_FreeCString(ctx, s);
        return out;
    }
    JSValue json = JS_JSONStringify(ctx, val, JS_UNDEFINED, JS_UNDEFINED);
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

std::string js_exception_to_string(JSContext* ctx) {
    JSValue exc = JS_GetException(ctx);
    std::string msg = js_val_to_string(ctx, exc);
    if (JS_IsError(exc)) {
        JSValue stack = JS_GetPropertyStr(ctx, exc, "stack");
        if (!JS_IsUndefined(stack) && !JS_IsNull(stack)) {
            std::string st = js_val_to_string(ctx, stack);
            if (!st.empty()) msg += "\n" + st;
        }
        JS_FreeValue(ctx, stack);
    }
    JS_FreeValue(ctx, exc);
    return msg;
}

JSValue js_host_log(JSContext* ctx, JSValueConst /*this_val*/, int argc, JSValueConst* argv) {
    auto* st = static_cast<SandboxState*>(JS_GetContextOpaque(ctx));
    if (!st) return JS_UNDEFINED;
    if (st->logs.size() >= st->max_output_bytes) return JS_UNDEFINED;

    for (int i = 0; i < argc; ++i) {
        if (i > 0) st->logs.push_back(' ');
        st->logs += js_val_to_string(ctx, argv[i]);
    }
    st->logs.push_back('\n');
    if (st->logs.size() > st->max_output_bytes) {
        utf8_truncate(st->logs, st->max_output_bytes);
        st->logs += "\n...(log truncated)\n";
    }
    return JS_UNDEFINED;
}

// An exception if there is no memory left for it.
JSValue js_make_error_val(JSContext* ctx, const std::string& msg) {
    JSValue text = JS_NewStringLen(ctx, msg.data(), msg.size());
    if (JS_IsException(text)) return text;
    JSValue err = JS_NewError(ctx);
    if (JS_IsException(err)) JS_FreeValue(ctx, text);
    else JS_DefinePropertyValueStr(ctx, err, "message", text, JS_PROP_WRITABLE | JS_PROP_CONFIGURABLE);
    return err;
}

JSValue js_throw_error(JSContext* ctx, const std::string& msg) {
    JSValue err = js_make_error_val(ctx, msg);
    return JS_IsException(err) ? err : JS_Throw(ctx, err);
}

bool calls_mcp_server(std::string_view tool_name) {
    return tool_name.starts_with("mcp__") || tool_name == "mcp_read_resource";
}

void launch_host_call_worker(SandboxState* st, const std::shared_ptr<PendingHostCall>& call) {
    if (calls_mcp_server(call->tool_name)) call->clock.wait_for_server();
    call->worker = std::thread([st, call]() {
        const ScriptClock::Nested nested(call->clock);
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
    const ScriptClock::Nested nested(st->clock);
    if (calls_mcp_server(tool_name)) st->clock.wait_for_server();
    ToolExecutionResult res = (*st->dispatcher)(tool_name, args_json, st->parent_call_id, st->is_over);
    st->clock.go_on();
    return res;
}

// Since when the script only waits for MCP servers, or kNever if it also waits for something else.
int64_t waits_for_servers_since(const SandboxState& st) {
    int64_t since = ScriptClock::kNever;
    for (const auto& call : st.active_calls) {
        const int64_t call_since = call->clock.still_from();
        if (call_since == ScriptClock::kNever) return ScriptClock::kNever;
        since = std::min(since, call_since);
    }
    return since;
}

const char* const kResultTooLarge = "The result is too large for the memory of a script (64 MiB)";

// An exception if the result doesn't fit into the memory of the script.
JSValue tool_result_to_js_value(JSContext* ctx, const ToolExecutionResult& res) {
    std::string trimmed = trim(res.output);
    if (!trimmed.empty() && (trimmed.front() == '{' || trimmed.front() == '[')) {
        JSValue parsed = JS_ParseJSON(ctx, trimmed.c_str(), trimmed.size(), "<tool>");
        if (!JS_IsException(parsed)) {
            return parsed;
        }
        JS_FreeValue(ctx, JS_GetException(ctx));
        // Its text could still fit, but the script expects an object.
        yyjson_doc* doc = yyjson_read(trimmed.c_str(), trimmed.size(), 0);
        yyjson_doc_free(doc);
        if (doc) return js_throw_error(ctx, kResultTooLarge);
    }
    JSValue text = JS_NewStringLen(ctx, res.output.data(), res.output.size());
    if (!JS_IsException(text)) return text;
    JS_FreeValue(ctx, JS_GetException(ctx));
    return js_throw_error(ctx, kResultTooLarge);
}

// Gives the result of a host call to the script that waits for it.
void settle_host_call(JSContext* ctx, const ToolExecutionResult& res, JSValue resolve, JSValue reject) {
    bool failed = res.is_error;
    JSValue arg = failed ? js_make_error_val(ctx, res.output) : tool_result_to_js_value(ctx, res);
    if (JS_IsException(arg)) {
        failed = true;
        arg = JS_GetException(ctx);  // the error that says why
    }
    JSValue r = JS_Call(ctx, failed ? reject : resolve, JS_UNDEFINED, 1, &arg);
    JS_FreeValue(ctx, r);
    JS_FreeValue(ctx, arg);
    JS_FreeValue(ctx, resolve);
    JS_FreeValue(ctx, reject);
}

JSValue js_host_call_tool(JSContext* ctx, JSValueConst /*this_val*/, int argc, JSValueConst* argv) {
    auto* st = static_cast<SandboxState*>(JS_GetContextOpaque(ctx));
    if (!st || !st->dispatcher || !(*st->dispatcher)) {
        return js_throw_error(ctx, "Host tool dispatcher unavailable");
    }
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "__host_call requires (toolName, argsJson)");
    }
    std::string tool_name = js_val_to_string(ctx, argv[0]);
    std::string args_json = (argc >= 2 && !JS_IsUndefined(argv[1]))
                                ? js_val_to_string(ctx, argv[1])
                                : "{}";
    if (args_json.empty()) args_json = "{}";

    const ToolExecutionResult res = run_host_call(st, tool_name, args_json);
    if (res.is_error) {
        return js_throw_error(ctx, res.output);
    }
    return tool_result_to_js_value(ctx, res);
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
    std::string args_json = (argc >= 2 && !JS_IsUndefined(argv[1]))
                                ? js_val_to_string(ctx, argv[1])
                                : "{}";
    if (args_json.empty()) args_json = "{}";

    JSValue resolving[2] = {JS_UNDEFINED, JS_UNDEFINED};
    JSValue promise = JS_NewPromiseCapability(ctx, resolving);
    if (JS_IsException(promise)) {
        return promise;
    }

    // Preserve thread-local recursion depth checks for nested promoted-tool execution.
    if (st->nested_depth > 0) {
        settle_host_call(ctx, run_host_call(st, tool_name, args_json), resolving[0], resolving[1]);
        return promise;
    }

    st->nested_calls.fetch_add(1);
    auto call = std::make_shared<PendingHostCall>();
    call->resolve = resolving[0];
    call->reject = resolving[1];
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
            yyjson_mut_obj_add_str(doc, o, "server", t.server_name.c_str());
            yyjson_mut_obj_add_str(doc, o, "name", t.name.c_str());
            yyjson_mut_obj_add_str(doc, o, "description", t.description.c_str());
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
    std::string val_json = "null";
    if (!JS_IsException(j) && JS_IsString(j)) {
        val_json = js_val_to_string(ctx, j);
    } else if (JS_IsException(j)) {
        JS_FreeValue(ctx, JS_GetException(ctx));
    }
    JS_FreeValue(ctx, j);
    (void)st->store->kv_set(st->session_id, key, val_json);
    return JS_TRUE;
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

constexpr const char* kBootstrapJs = R"JS(
globalThis.console = {
  log: (...a) => __host_log(...a),
  info: (...a) => __host_log(...a),
  warn: (...a) => __host_log("[warn]", ...a),
  error: (...a) => __host_log("[error]", ...a),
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
  readResource: (server, uri) => __invoke_host_call("mcp_read_resource", { server, uri }),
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
)JS";

}  // namespace

std::vector<ToolSpec> code_mode_tool_specs() {
    return {
        {
            "tool_search",
            "Search available built-in, plugin, and MCP tools and return concise TypeScript call signatures for Code Mode.",
            R"JSON({"type":"object","properties":{"query":{"type":"string","description":"Keyword or substring to search (empty lists all)"},"server":{"type":"string","description":"Optional MCP server name filter"},"max_results":{"type":"integer","description":"Maximum declarations to return (default 15)"},"verbose":{"type":"boolean","description":"Include full untruncated descriptions and repeat already-declared tools (default false)"}},"required":[]})JSON",
        },
        {
            "code_exec",
            "Execute a JavaScript or TypeScript script inside an isolated QuickJS-NG sandbox with `tools.*`, `mcp.<server>.<tool>(...)`, `mcp.readResource(...)`, `session.state.{get,set,del,keys}`, `session.query(sql, params?)`, `session.querySchema()`, `session.promoteTool(spec)`, `session.listPromotedTools()`, and `session.deletePromotedTool(name, scope?)`. Independent calls inside `Promise.all(...)` execute concurrently. An image from an MCP server is a line with the path of its file. You see the image if the script's output has that line.",
            R"JSON({"type":"object","properties":{"code":{"type":"string","description":"JavaScript or TypeScript code (top-level await, Promise.all concurrency, and return supported)"},"timeout_ms":{"type":"integer","description":"Optional execution timeout in milliseconds (default 30000, max 120000). Waiting for a slow MCP server doesn't count"}},"required":["code"]})JSON",
        },
    };
}

namespace {

std::string compact_tool_description(std::string_view desc, bool verbose) {
    std::string out;
    out.reserve(verbose ? desc.size() : std::min<size_t>(desc.size(), 180));
    bool in_ws = false;
    for (unsigned char c : desc) {
        if (c == '\r' || c == '\n' || c == '\t' || c == ' ') {
            if (!out.empty() && !in_ws) {
                out.push_back(' ');
                in_ws = true;
            }
        } else {
            out.push_back(static_cast<char>(c));
            in_ws = false;
        }
    }
    while (!out.empty() && out.back() == ' ') out.pop_back();
    constexpr size_t kCompactDescMax = 160;
    if (!verbose && out.size() > kCompactDescMax) {
        size_t cut = out.rfind(' ', kCompactDescMax);
        if (cut == std::string::npos || cut < kCompactDescMax / 2) cut = kCompactDescMax;
        // Never split a UTF-8 multibyte sequence.
        while (cut > 0 && (static_cast<unsigned char>(out[cut]) & 0xC0) == 0x80) --cut;
        out.resize(cut);
        out += "...";
    }
    return out;
}

}  // namespace

std::string search_tools_ts_declarations(const std::vector<ToolSpec>& builtin_and_plugin_tools,
                                         const std::vector<McpToolInfo>& mcp_tools,
                                         std::string_view query,
                                         std::string_view server_filter,
                                         int max_results,
                                         bool verbose,
                                         std::set<std::string>* seen_tools) {
    std::string qlow = to_lower(trim(query));
    std::string slow = to_lower(trim(server_filter));
    if (max_results < 1) max_results = 1;
    if (max_results > 200) max_results = 200;

    auto matches_query = [&](const std::string& hay) {
        if (qlow.empty()) return true;
        std::string hlow = to_lower(hay);
        // Match all whitespace-separated query tokens.
        size_t pos = 0;
        while (pos < qlow.size()) {
            while (pos < qlow.size() && qlow[pos] == ' ') ++pos;
            size_t end = qlow.find(' ', pos);
            std::string tok = (end == std::string::npos) ? qlow.substr(pos)
                                                         : qlow.substr(pos, end - pos);
            if (!tok.empty() && hlow.find(tok) == std::string::npos) return false;
            if (end == std::string::npos) break;
            pos = end + 1;
        }
        return true;
    };

    std::string out;
    std::vector<std::string> skipped_seen;
    int count = 0;

    auto emit_decl = [&](const std::string& accessor, const std::string& decl_line) {
        if (!verbose && seen_tools && seen_tools->count(accessor) > 0) {
            skipped_seen.push_back(accessor);
            ++count;
            return;
        }
        out += decl_line;
        if (seen_tools) seen_tools->insert(accessor);
        ++count;
    };

    if (slow.empty()) {
        for (const auto& t : builtin_and_plugin_tools) {
            if (count >= max_results) break;
            if (!matches_query(t.name + " " + t.description)) continue;
            std::string accessor = "tools." + t.name;
            std::string ts_args = schema_str_to_ts(t.input_schema_json);
            std::string desc = compact_tool_description(t.description, verbose);
            emit_decl(accessor, accessor + "(args: " + ts_args + "): Promise<any>; // " + desc + "\n");
        }
    }

    for (const auto& m : mcp_tools) {
        if (count >= max_results) break;
        if (!slow.empty() && to_lower(m.server_name) != slow) continue;
        if (!matches_query(m.server_name + " " + m.name + " " + m.description)) continue;
        std::string accessor = format_mcp_accessor(m.server_name, m.name);
        std::string ts_args = schema_str_to_ts(m.input_schema_json);
        std::string desc = compact_tool_description(m.description, verbose);
        emit_decl(accessor,
                  accessor + "(args: " + ts_args + "): Promise<any>; // [" + m.server_name +
                      "] " + desc + "\n");
    }

    if (slow.empty() && count < max_results) {
        const std::string q_desc =
            "session.query sql sqlite read-only tool_audit messages session_kv repo_files repo_symbols";
        if (matches_query(q_desc)) {
            emit_decl(
                "session.query",
                "session.query(sql: string, params?: any[], limits?: { max_rows?: number }): "
                "Promise<{ columns: string[]; rows: Record<string, any>[]; truncated: boolean; duration_ms: number }>; "
                "// Read-only :memory: SQL over tool_audit, messages, session_kv, repo_files, repo_symbols\n");
        }
        if (count < max_results && matches_query("session.querySchema sql schema tables columns")) {
            emit_decl(
                "session.querySchema",
                "session.querySchema(): { tables: Array<{ name: string; description: string; columns: Array<{ name: string; type: string }> }>; notes: string }; "
                "// Describe session.query tables\n");
        }
        if (count < max_results && matches_query("session.promoteTool promote micro-tool save persist tool")) {
            emit_decl(
                "session.promoteTool",
                "session.promoteTool(spec: { name: string; description: string; schema?: object; scope?: \"session\" | \"project\" | \"user\"; expose?: \"codemode\" | \"direct\"; read_only?: boolean; overwrite?: boolean; code: string }): Promise<any>; "
                "// Promote a reusable TS/JS micro-tool (governed by tool:promote permission)\n");
        }
        if (count < max_results && matches_query("session.listPromotedTools list promoted micro-tools")) {
            emit_decl(
                "session.listPromotedTools",
                "session.listPromotedTools(): Promise<any[]>; // List promoted micro-tools\n");
        }
        if (count < max_results && matches_query("session.deletePromotedTool delete remove promoted micro-tool")) {
            emit_decl(
                "session.deletePromotedTool",
                "session.deletePromotedTool(name: string, scope?: \"session\" | \"project\" | \"user\"): Promise<{ deleted: boolean; name: string; scope: string }>; "
                "// Delete a promoted micro-tool\n");
        }
    }

    if (count == 0) return "(no matching tools found)";
    if (!skipped_seen.empty()) {
        out += "// Already declared earlier in this session (pass verbose: true for full signatures): ";
        for (size_t i = 0; i < skipped_seen.size(); ++i) {
            if (i > 0) out += ", ";
            out += skipped_seen[i];
        }
        out += "\n";
    }
    return out;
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
    std::string js = rewrite_export_default(strip_typescript_types(def.source_ts),
                                            "globalThis.__proteus_promoted_fn");
    std::string wrapped = js +
                          "\nif (typeof globalThis.__proteus_promoted_fn !== 'function') {\n"
                          "  throw new TypeError('Promoted tool must export a default function');\n"
                          "}\n"
                          "const __pt_args = JSON.parse(globalThis.__proteus_promoted_args_json || '{}');\n"
                          "return await globalThis.__proteus_promoted_fn(__pt_args, "
                          "{ tools: globalThis.tools, mcp: globalThis.mcp, session: globalThis.session });\n";
    std::string safe_args = args_json.empty() ? "{}" : args_json;
    return execute_internal(wrapped, session_id, parent_call_id, opts, &safe_args);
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
    JSRuntime* rt = JS_NewRuntime();
    if (!rt) return {"Error: failed to create QuickJS runtime", true, 0, "", false, false};

    JS_SetMemoryLimit(rt, opts.memory_limit_bytes);
    JS_SetMaxStackSize(rt, opts.stack_limit_bytes);

    QueryEngine query_engine(store_, session_id, workspace_dir_);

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
    state.max_output_bytes = opts.max_output_bytes;
    state.should_cancel = opts.should_cancel ? &opts.should_cancel : nullptr;
    state.is_over = [&state] { return (state.should_cancel && (*state.should_cancel)()) || state.clock.is_over(); };
    state.nested_depth = opts.nested_depth;
    state.max_nested_depth = opts.max_nested_depth;

    JS_SetInterruptHandler(rt, qjs_interrupt_handler, &state);

    JSContext* ctx = JS_NewContext(rt);
    if (!ctx) {
        JS_FreeRuntime(rt);
        return {"Error: failed to create QuickJS context", true, 0, "", false, false};
    }
    JS_SetContextOpaque(ctx, &state);

    // Expose only explicit sandboxed host bindings (zero std/os/fs/net).
    JSValue global = JS_GetGlobalObject(ctx);
    JS_SetPropertyStr(ctx, global, "__host_log", JS_NewCFunction(ctx, js_host_log, "__host_log", 1));
    JS_SetPropertyStr(ctx, global, "__host_call",
                      JS_NewCFunction(ctx, js_host_call_tool, "__host_call", 2));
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
    if (!opts.ctx_json.empty()) {
        JS_SetPropertyStr(ctx, global, "__verify_ctx_json",
                          JS_NewStringLen(ctx, opts.ctx_json.data(), opts.ctx_json.size()));
    }
    JS_SetPropertyStr(ctx, global, "__session_promote_tool",
                      JS_NewCFunction(ctx, js_session_promote_tool, "__session_promote_tool", 1));
    JS_SetPropertyStr(ctx, global, "__session_list_promoted_tools",
                      JS_NewCFunction(ctx, js_session_list_promoted_tools,
                                      "__session_list_promoted_tools", 0));
    JS_SetPropertyStr(ctx, global, "__session_delete_promoted_tool",
                      JS_NewCFunction(ctx, js_session_delete_promoted_tool,
                                      "__session_delete_promoted_tool", 2));
    if (promoted_args_json) {
        JS_SetPropertyStr(ctx, global, "__proteus_promoted_args_json",
                          JS_NewStringLen(ctx, promoted_args_json->data(),
                                          promoted_args_json->size()));
    }
    JS_FreeValue(ctx, global);

    JSValue boot = JS_Eval(ctx, kBootstrapJs, std::strlen(kBootstrapJs), "<bootstrap>",
                           JS_EVAL_TYPE_GLOBAL);
    if (JS_IsException(boot)) {
        std::string err = js_exception_to_string(ctx);
        JS_FreeValue(ctx, boot);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return {"Code Mode bootstrap error: " + err, true, 0, "", false, false};
    }
    JS_FreeValue(ctx, boot);

    // Strip TypeScript type annotations while preserving line numbers.
    // (execute_promoted already strips and rewrites `export default`.)
    std::string js_code = promoted_args_json ? script_src : strip_typescript_types(script_src);
    std::string wrapped;
    if (opts.export_default_fn) {
        js_code = rewrite_export_default(js_code, "globalThis.__verify_export");
        wrapped =
            "(async () => {\n"
            "const ctx = Object.assign(\n"
            "  (typeof globalThis.__verify_ctx_json === \"string\" && globalThis.__verify_ctx_json.length > 0)\n"
            "    ? JSON.parse(globalThis.__verify_ctx_json)\n"
            "    : {},\n"
            "  { tools: globalThis.tools, mcp: globalThis.mcp, session: globalThis.session }\n"
            ");\n"
            "globalThis.ctx = ctx;\n"
            "globalThis.__verify_export = undefined;\n"
            "const __verify_top = await (async () => {\n" +
            js_code +
            "\n})();\n"
            "if (typeof globalThis.__verify_export === \"function\") {\n"
            "  return await globalThis.__verify_export(ctx);\n"
            "}\n"
            "if (globalThis.__verify_export !== undefined) {\n"
            "  return globalThis.__verify_export;\n"
            "}\n"
            "return __verify_top;\n"
            "})()";
    } else {
        wrapped = "(async () => {\n" + js_code + "\n})()";
    }

    JSValue promise = JS_Eval(ctx, wrapped.c_str(), wrapped.size(), "<code_exec>",
                              JS_EVAL_TYPE_GLOBAL);

    CodeModeExecutionResult out;
    auto cleanup_async_calls = [&]() {
        for (auto& call : state.active_calls) {
            if (call->worker.joinable()) call->worker.join();
            if (!JS_IsUndefined(call->resolve)) {
                JS_FreeValue(ctx, call->resolve);
                call->resolve = JS_UNDEFINED;
            }
            if (!JS_IsUndefined(call->reject)) {
                JS_FreeValue(ctx, call->reject);
                call->reject = JS_UNDEFINED;
            }
        }
        state.active_calls.clear();
        for (auto& call : state.queued_calls) {
            if (!JS_IsUndefined(call->resolve)) {
                JS_FreeValue(ctx, call->resolve);
                call->resolve = JS_UNDEFINED;
            }
            if (!JS_IsUndefined(call->reject)) {
                JS_FreeValue(ctx, call->reject);
                call->reject = JS_UNDEFINED;
            }
        }
        state.queued_calls.clear();
    };
    auto abort_reason = [&]() -> std::string {
        if (state.cancelled.load()) return "Code Mode cancelled by user";
        if (state.timed_out.load()) {
            return "Code Mode timed out after " + std::to_string(opts.timeout_ms) + " ms";
        }
        return "";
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
        return state.cancelled.load() || state.timed_out.load();
    };
    if (JS_IsException(promise)) {
        std::string ab = abort_reason();
        std::string err = !ab.empty() ? ab : js_exception_to_string(ctx);
        out.is_error = true;
        out.cancelled = state.cancelled.load();
        out.timed_out = state.timed_out.load();
        out.output = state.logs.empty() ? ("Error: " + err) : (state.logs + "\nError: " + err);
    } else {
        // Pump QuickJS microtasks + concurrent async host-call completions until settled,
        // cancelled, or timed out.
        while (true) {
            if (check_abort()) {
                out.is_error = true;
                out.cancelled = state.cancelled.load();
                out.timed_out = state.timed_out.load();
                out.output = state.logs.empty() ? ("Error: " + abort_reason())
                                                : (state.logs + "\nError: " + abort_reason());
                break;
            }

            // 1. Drain all currently queued QuickJS microtasks.
            bool job_failed = false;
            while (true) {
                if (check_abort()) {
                    out.is_error = true;
                    out.cancelled = state.cancelled.load();
                    out.timed_out = state.timed_out.load();
                    out.output = state.logs.empty() ? ("Error: " + abort_reason())
                                                    : (state.logs + "\nError: " + abort_reason());
                    job_failed = true;
                    break;
                }
                JSContext* job_ctx = nullptr;
                int rc = JS_ExecutePendingJob(rt, &job_ctx);
                if (rc == 0) break;
                if (rc < 0) {
                    std::string ab = abort_reason();
                    std::string err =
                        !ab.empty() ? ab : js_exception_to_string(job_ctx ? job_ctx : ctx);
                    out.is_error = true;
                    out.cancelled = state.cancelled.load();
                    out.timed_out = state.timed_out.load();
                    out.output = state.logs.empty() ? ("Error: " + err)
                                                    : (state.logs + "\nError: " + err);
                    job_failed = true;
                    break;
                }
            }
            if (job_failed) break;

            // 2. Settle any completed concurrent host calls back into QuickJS on this thread.
            bool settled_any = false;
            for (auto it = state.active_calls.begin(); it != state.active_calls.end();) {
                auto& call = *it;
                if (!call->done.load()) {
                    ++it;
                    continue;
                }
                if (call->worker.joinable()) call->worker.join();
                state.completed_count.fetch_sub(1);
                settle_host_call(ctx, call->result, call->resolve, call->reject);
                call->resolve = call->reject = JS_UNDEFINED;
                it = state.active_calls.erase(it);
                settled_any = true;
            }
            while (state.active_calls.size() < SandboxState::kMaxConcurrentHostCalls &&
                   !state.queued_calls.empty()) {
                auto next = std::move(state.queued_calls.front());
                state.queued_calls.pop_front();
                state.active_calls.push_back(next);
                launch_host_call_worker(&state, next);
            }
            if (settled_any) continue;

            // 3. If no async calls remain in flight, all microtasks are drained -> done!
            if (state.active_calls.empty() && state.queued_calls.empty()) {
                break;
            }

            // 4. Wait briefly for any worker completion (wakes immediately on finish, or 25ms for cancel/deadline).
            std::unique_lock<std::mutex> lk(state.async_mu);
            if (!opts.count_server_time) state.clock.stand_still(waits_for_servers_since(state));
            state.async_cv.wait_for(lk, std::chrono::milliseconds(25), [&]() {
                return state.completed_count.load() > 0 || state.cancelled.load() ||
                       state.timed_out.load();
            });
            state.clock.go_on();
        }

        if (!out.is_error) {
            JSPromiseStateEnum pst = JS_PromiseState(ctx, promise);
            if (pst == JS_PROMISE_REJECTED) {
                JSValue reason = JS_PromiseResult(ctx, promise);
                std::string ab = abort_reason();
                std::string msg = !ab.empty() ? ab : js_val_to_string(ctx, reason);
                if (ab.empty() && JS_IsError(reason)) {
                    JSValue stack = JS_GetPropertyStr(ctx, reason, "stack");
                    if (!JS_IsUndefined(stack) && !JS_IsNull(stack)) {
                        msg += "\n" + js_val_to_string(ctx, stack);
                    }
                    JS_FreeValue(ctx, stack);
                }
                JS_FreeValue(ctx, reason);
                out.is_error = true;
                out.cancelled = state.cancelled.load();
                out.timed_out = state.timed_out.load();
                out.output = state.logs.empty() ? ("Error: " + msg)
                                                : (state.logs + "\nError: " + msg);
            } else if (pst == JS_PROMISE_FULFILLED) {
                JSValue val = JS_PromiseResult(ctx, promise);
                bool stringify_failed = false;
                std::string stringify_err;
                if (opts.capture_return_json) {
                    if (JS_IsUndefined(val)) {
                        out.return_json = "undefined";
                    } else {
                        JSValue j = JS_JSONStringify(ctx, val, JS_UNDEFINED, JS_UNDEFINED);
                        if (!JS_IsException(j) && JS_IsString(j)) {
                            const char* s = JS_ToCString(ctx, j);
                            if (s) {
                                out.return_json = clean_json_text(s);
                                JS_FreeCString(ctx, s);
                            } else {
                                stringify_failed = true;
                                stringify_err = "failed to convert serialized return value to UTF-8";
                            }
                        } else {
                            if (JS_IsException(j)) {
                                stringify_err = js_exception_to_string(ctx);
                            } else {
                                stringify_err = "value is not JSON-serializable (e.g. function or symbol)";
                            }
                            stringify_failed = true;
                        }
                        JS_FreeValue(ctx, j);
                    }
                }
                std::string res_str = JS_IsUndefined(val) ? "" : js_val_to_string(ctx, val);
                JS_FreeValue(ctx, val);
                if (stringify_failed) {
                    out.is_error = true;
                    std::string err_msg = "verify script returned non-JSON-serializable value: " + stringify_err;
                    out.output = state.logs.empty() ? ("Error: " + err_msg)
                                                    : (state.logs + "\nError: " + err_msg);
                } else if (!state.logs.empty() && !res_str.empty()) {
                    out.output = state.logs + "\nResult:\n" + res_str;
                } else if (!res_str.empty()) {
                    out.output = std::move(res_str);
                } else if (!state.logs.empty()) {
                    out.output = state.logs;
                } else {
                    out.output = "(completed with undefined result)";
                }
            } else {
                if (opts.capture_return_json) {
                    out.is_error = true;
                    out.cancelled = state.cancelled.load();
                    out.timed_out = state.timed_out.load();
                    std::string err_msg = !abort_reason().empty()
                                              ? abort_reason()
                                              : "verify script promise did not settle";
                    out.output = state.logs.empty() ? ("Error: " + err_msg)
                                                    : (state.logs + "\nError: " + err_msg);
                } else {
                    out.output = state.logs.empty() ? "(pending promise did not settle)" : state.logs;
                }
            }
        }
    }

    cleanup_async_calls();

    if (out.output.size() > opts.max_output_bytes) {
        utf8_truncate(out.output, opts.max_output_bytes);
        out.output += "\n...(output truncated)";
    }
    out.nested_tool_calls = state.nested_calls.load();

    JS_FreeValue(ctx, promise);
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
