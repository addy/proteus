#include "js/script_engine.hpp"

#include "js/js_memory.hpp"
#include "js/ts_stripper.hpp"

namespace proteus {

JSValue eval_script(JSContext* ctx,
                    std::string_view source,
                    const ScriptFrame& frame,
                    const char* file_name,
                    bool only_compile) {
    const auto compile = [&](const StrippedScript& script) {
        const CompilerMemory memory(ctx);
        const std::string code = frame.before + script.js + frame.after;
        return JS_Eval(ctx, code.c_str(), code.size(), file_name, JS_EVAL_TYPE_GLOBAL | JS_EVAL_FLAG_COMPILE_ONLY);
    };
    JSValue compiled = compile(strip_typescript_types(source, frame.export_target, true));
    if (JS_IsException(compiled)) {
        JS_FreeValue(ctx, JS_GetException(ctx));
        const StrippedScript script = strip_typescript_types(source, frame.export_target);
        if (!script.unsupported.empty()) return JS_ThrowSyntaxError(ctx, "%s", script.unsupported.c_str());
        compiled = compile(script);
    }
    return only_compile || JS_IsException(compiled) ? compiled : JS_EvalFunction(ctx, compiled);
}

}  // namespace proteus
