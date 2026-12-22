#pragma once

#include "quickjs.h"

#include <string>
#include <string_view>

namespace proteus {

// The code around a script, plugin or tool
struct ScriptFrame {
    std::string before;
    std::string after;
    std::string_view export_target;  // what "export default" sets
};

// Runs JavaScript or TypeScript, as JS_Eval() runs JavaScript. A script that is valid JavaScript stays as it is, and only
// from others the types are removed. Errors name the lines of `source`. With `only_compile`, it returns the compiled script.
JSValue eval_script(JSContext* ctx,
                    std::string_view source,
                    const ScriptFrame& frame,
                    const char* file_name,
                    bool only_compile = false);

}  // namespace proteus
