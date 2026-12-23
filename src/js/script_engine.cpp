#include "js/script_engine.hpp"

#include "core/utf8.hpp"
#include "js/js_memory.hpp"
#include "js/ts_stripper.hpp"

#include <algorithm>
#include <cstdlib>

namespace proteus {
namespace {

// Whether the code couldn't be compiled because of something after its last line, in the code around it.
bool fails_after_line(JSContext* ctx, JSValueConst error, const std::string& file_name, int last_line) {
    JSValue stack = JS_GetPropertyStr(ctx, error, "stack");
    bool after = false;
    if (const char* text = JS_ToCString(ctx, stack)) {
        const std::string place = "at " + file_name + ":";
        const std::string_view first(text, std::string_view(text).find('\n') + 1);
        if (const size_t at = first.find(place); at != std::string_view::npos) after = std::atoi(text + at + place.size()) > last_line;
        JS_FreeCString(ctx, text);
    }
    JS_FreeValue(ctx, stack);
    return after;
}

}  // namespace

JSValue eval_script(JSContext* ctx,
                    std::string_view source,
                    const ScriptFrame& frame,
                    const char* file_name,
                    bool only_compile) {
    // The source begins in line 1, and what stands before it has the lines above that. QuickJS takes 0 for "not set".
    std::string before = frame.before;
    int first_line = 1 - static_cast<int>(std::count(before.begin(), before.end(), '\n'));
    if (first_line == 0) {
        before.insert(0, "\n");
        first_line = -1;
    }
    const auto compile = [&](const StrippedScript& script) {
        const CompilerMemory memory(ctx);
        const std::string code = before + script.js + frame.after;
        JSEvalOptions options{JS_EVAL_OPTIONS_VERSION, JS_EVAL_TYPE_GLOBAL | JS_EVAL_FLAG_COMPILE_ONLY, file_name, first_line};
        return JS_Eval2(ctx, code.c_str(), code.size(), &options);
    };
    JSValue compiled = compile(strip_typescript_types(source, frame.export_target, true));
    if (JS_IsException(compiled)) {
        JS_FreeValue(ctx, JS_GetException(ctx));
        const StrippedScript script = strip_typescript_types(source, frame.export_target);
        if (!script.unsupported.empty()) return JS_ThrowSyntaxError(ctx, "%s", script.unsupported.c_str());
        compiled = compile(script);
        if (JS_IsException(compiled)) {
            JSValue error = JS_GetException(ctx);
            if (fails_after_line(ctx, error, file_name, 1 + static_cast<int>(std::count(source.begin(), source.end(), '\n')))) {
                JS_FreeValue(ctx, error);
                return JS_ThrowSyntaxError(ctx, "A bracket is missing in the script, or there is one too many");
            }
            return JS_Throw(ctx, error);
        }
    }
    return only_compile || JS_IsException(compiled) ? compiled : JS_EvalFunction(ctx, compiled);
}

std::optional<std::string> js_text(JSContext* ctx, JSValueConst string) {
    const char* s = JS_ToCString(ctx, string);
    if (!s) return std::nullopt;
    std::string out = to_valid_utf8(s);
    JS_FreeCString(ctx, s);
    return out;
}

bool is_js_error(JSContext* ctx, JSValueConst value) {
    if (JS_IsError(value) || !JS_IsObject(value)) return JS_IsError(value);
    const JSAtom name = JS_GetClassName(JS_GetRuntime(ctx), JS_GetClassID(value));
    const char* text = JS_AtomToCString(ctx, name);
    const bool is_exception = text && std::string_view(text) == "DOMException";
    if (text) JS_FreeCString(ctx, text);
    else JS_FreeValue(ctx, JS_GetException(ctx));
    JS_FreeAtom(ctx, name);
    return is_exception;
}

}  // namespace proteus
