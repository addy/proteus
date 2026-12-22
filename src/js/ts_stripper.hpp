#pragma once

#include <string>
#include <string_view>

namespace proteus {

inline constexpr const char* kNoModules =
    "modules can't be loaded here. In a script, use `tools`, such as `await tools.read({ path: 'a.txt' })`.";

struct StrippedScript {
    std::string js;           // has as many lines as the source, so that the line numbers of errors stay right
    std::string unsupported;  // the first thing in the source that can't run, such as an enum, and what to write instead
    bool has_default_export = false;
};

// Removes the types from TypeScript. "export default x" becomes "<export_target> = x".
// Some TypeScript is also valid JavaScript with another meaning: "list.reduce<number>(add, 0)" reads as two comparisons.
// In a source that is valid JavaScript, only the types of such calls are removed.
StrippedScript strip_typescript_types(std::string_view source,
                                      std::string_view export_target = "",
                                      bool valid_javascript = false);

}  // namespace proteus
