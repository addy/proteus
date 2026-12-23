#include "js/js_memory.hpp"

#include "quickjs.h"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <malloc.h>
#include <string_view>
#include <utility>

namespace proteus {
namespace {

constexpr size_t kLargeJsBlock = 64 * 1024;

struct JsMemory {
    size_t max_bytes = 0;
    const char* who_needs = "";
    size_t used = 0;
    JSRuntime* rt = nullptr;
    int compilers = 0;             // while there are some, a block can always grow
    size_t gc_threshold = 0;       // what it was, while the garbage collector is off
    bool stopped_script = false;
};

JsMemory& js_memory_of(JSRuntime* rt) { return *static_cast<JsMemory*>(JS_GetRuntimeOpaque(rt)); }

bool js_memory_refuses(JsMemory& memory, size_t size, size_t old_size) {
    if (size < kLargeJsBlock || memory.used - old_size + size <= 2 * memory.max_bytes) return false;
    // The compiler can do without a new block. But if one couldn't grow, it would read past the end of it.
    if (memory.compilers > 0 && size <= 2 * old_size) return false;
    // QuickJS now creates an error. That must not start the garbage collector, because an object may be half changed.
    if (memory.gc_threshold == 0) memory.gc_threshold = JS_GetGCThreshold(memory.rt);
    JS_SetGCThreshold(memory.rt, SIZE_MAX);
    return true;
}

// Counts a block that is new, or that had another size.
void* js_memory_count(JsMemory& memory, void* block, size_t old_size) {
    if (block) memory.used += malloc_usable_size(block) - old_size;
    return block;
}

void* js_memory_calloc(void* opaque, size_t count, size_t size) {
    JsMemory& memory = *static_cast<JsMemory*>(opaque);
    if (js_memory_refuses(memory, count * size, 0)) return nullptr;
    void* block = js_memory_count(memory, calloc(count, size), 0);
    if (!memory.rt) memory.rt = static_cast<JSRuntime*>(block);  // the first block that is asked for, and the last one to be freed
    return block;
}

void* js_memory_malloc(void* opaque, size_t size) {
    JsMemory& memory = *static_cast<JsMemory*>(opaque);
    return js_memory_refuses(memory, size, 0) ? nullptr : js_memory_count(memory, malloc(size), 0);
}

void* js_memory_realloc(void* opaque, void* block, size_t size) {
    JsMemory& memory = *static_cast<JsMemory*>(opaque);
    const size_t old_size = malloc_usable_size(block);
    return js_memory_refuses(memory, size, old_size) ? nullptr : js_memory_count(memory, realloc(block, size), old_size);
}

void js_memory_free(void* opaque, void* block) {
    JsMemory* memory = static_cast<JsMemory*>(opaque);
    const bool last = block == memory->rt;
    if (block) memory->used -= malloc_usable_size(block);
    free(block);
    if (last) delete memory;
}

size_t js_memory_size(const void* block) { return malloc_usable_size(const_cast<void*>(block)); }

// A script comes to the compiler with `eval`, or with the constructor of a function.
constexpr const char* kWatchCompilerJs = R"JS(((script_can_compile) => {
  const functions = [() => {}, async () => {}, function* () {}, async function* () {}];
  const constructors = functions.map((f) => [Object.getPrototypeOf(f), "constructor"]);
  for (const [owner, name] of [[globalThis, "eval"], [globalThis, "Function"], ...constructors]) {
    const compiler = owner[name];
    Object.defineProperty(owner, name, {
      get() { script_can_compile(); return compiler; },
      set(value) { Object.defineProperty(this, name, { value, writable: true, enumerable: true, configurable: true }); },
      configurable: true,
    });
  }
}))JS";

JSValue js_script_can_compile(JSContext* ctx, JSValueConst /*this_val*/, int /*argc*/, JSValueConst* /*argv*/) {
    ++js_memory_of(JS_GetRuntime(ctx)).compilers;
    return JS_UNDEFINED;
}

}  // namespace

JSRuntime* new_js_runtime(size_t max_bytes, const char* who_needs) {
    const JSMallocFunctions functions = {js_memory_calloc, js_memory_malloc, js_memory_free, js_memory_realloc, js_memory_size};
    auto* memory = new JsMemory{max_bytes, who_needs};
    JSRuntime* rt = JS_NewRuntime2(&functions, memory);
    if (rt) JS_SetRuntimeOpaque(rt, memory);
    return rt;
}

JSContext* new_js_context(JSRuntime* rt) {
    JSContext* ctx = JS_NewContext(rt);
    if (!ctx) return nullptr;
    JSValue watch = JS_Eval(ctx, kWatchCompilerJs, std::strlen(kWatchCompilerJs), "<memory>", JS_EVAL_TYPE_GLOBAL);
    JSValue can_compile = JS_NewCFunction(ctx, js_script_can_compile, "script_can_compile", 0);
    JSValue done = JS_Call(ctx, watch, JS_UNDEFINED, 1, &can_compile);
    JS_FreeValue(ctx, can_compile);
    JS_FreeValue(ctx, watch);
    JS_FreeValue(ctx, done);
    if (!JS_IsException(done)) return ctx;
    JS_FreeContext(ctx);
    return nullptr;
}

void resume_garbage_collection(JSRuntime* rt) {
    JsMemory& memory = js_memory_of(rt);
    if (memory.gc_threshold > 0) JS_SetGCThreshold(rt, std::exchange(memory.gc_threshold, 0));
}

bool uses_too_much_memory(JSRuntime* rt) {
    JsMemory& memory = js_memory_of(rt);
    resume_garbage_collection(rt);
    if (memory.used <= memory.max_bytes) return false;
    JS_RunGC(rt);
    // A script that needs only a little less than the limit would otherwise do nothing but collect garbage.
    return memory.used > memory.max_bytes / 10 * 9;
}

bool memory_stops_script(JSRuntime* rt) { return js_memory_of(rt).stopped_script = uses_too_much_memory(rt); }

std::string explain_memory_error(JSRuntime* rt, const std::string& error) {
    JsMemory& memory = js_memory_of(rt);
    const bool was_stopped = std::exchange(memory.stopped_script, false);
    if (!was_stopped && !error.starts_with("InternalError: out of memory")) return error;
    std::string lines = error.substr(std::min(error.find('\n'), error.size()));
    // A script is stopped in a loop, and then QuickJS only knows the last call before the loop.
    if (constexpr std::string_view at = "\n    at "; was_stopped && lines.starts_with(at)) lines.replace(0, at.size(), "\n    near ");
    return std::string(memory.who_needs) + " more than " + std::to_string(memory.max_bytes >> 20) + " MiB of memory" + lines;
}

CompilerMemory::CompilerMemory(JSContext* ctx) : compilers_(js_memory_of(JS_GetRuntime(ctx)).compilers) { ++compilers_; }
CompilerMemory::~CompilerMemory() { --compilers_; }

}  // namespace proteus
