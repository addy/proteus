#pragma once

#include <cstddef>
#include <string>

struct JSContext;
struct JSRuntime;

namespace proteus {

// A QuickJS runtime whose scripts can use `max_bytes` of memory, and more for a moment. JS_FreeRuntime() frees it. An error
// about the limit begins with `who_needs`.
//
// JS_SetMemoryLimit() won't do for scripts, because parts of QuickJS can't cope with getting no memory at all. So only a large
// block is refused, such as a long text or a big array, which ends the script. Everything else it gets, until it is stopped:
// the runtime's interrupt handler has to ask memory_stops_script().
JSRuntime* new_js_runtime(size_t max_bytes, const char* who_needs = "The script needs");

// Takes the place of JS_NewContext() where scripts run.
JSContext* new_js_context(JSRuntime* rt);

// More than `max_bytes`, although the garbage is collected
bool uses_too_much_memory(JSRuntime* rt);

// For the interrupt handler. If this is true, the script has to end, and explain_memory_error() knows why.
bool memory_stops_script(JSRuntime* rt);

// For a runtime that is used again, after each call into it: a block that was refused has switched the garbage collector off.
void resume_garbage_collection(JSRuntime* rt);

// The text for a script that failed with `error`. If the limit is the reason, it says so.
std::string explain_memory_error(JSRuntime* rt, const std::string& error);

// While one of these exists, a block can always grow. Everything that compiles code needs one, because the compiler
// can't do without that.
class CompilerMemory {
public:
    explicit CompilerMemory(JSContext* ctx);
    ~CompilerMemory();
    CompilerMemory(const CompilerMemory&) = delete;
    CompilerMemory& operator=(const CompilerMemory&) = delete;

private:
    int& compilers_;
};

}  // namespace proteus
