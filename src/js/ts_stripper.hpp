#pragma once

#include <string>
#include <string_view>

namespace proteus {

// Lightweight, newline-preserving TypeScript-to-JavaScript type stripper for LLM-written
// Code Mode scripts and user hooks. Strips:
//   - interface / type alias declarations
//   - import type / export type statements
//   - variable, parameter, and function return type annotations
//   - optional parameter `?` markers (`foo?: string`)
//   - `as Type` and `satisfies Type` assertions
//   - non-null postfix `!` where unambiguous and generic `<T>` parameter lists on functions
// Preserves exact line numbers so QuickJS stack traces align with the source script.
std::string strip_typescript_types(std::string_view ts_src);

// Rewrites top-level `export default ...` into an assignment to `target_global` so JS/TS
// hook plugins can be evaluated directly in QuickJS without filesystem ESM imports.
std::string rewrite_export_default(std::string_view js_src,
                                   std::string_view target_global = "globalThis.__proteus_default");

}  // namespace proteus
