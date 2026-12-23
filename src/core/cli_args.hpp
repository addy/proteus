#pragma once

#include "core/result.hpp"
#include "core/typos.hpp"

#include <cstdint>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace proteus {

// Whether `word` is an option of Proteus or of `proteus watch`, such as "--model" or "-p". "--model=x" counts, too:
// Proteus doesn't know that form, but nobody means it as a text. What isn't in the list is an unknown option.
bool is_own_option(std::string_view word);

// What to tell a user whose prompt isn't where it belongs. `flag` is the option for it: --print, --initial-prompt, or
// --prompt of `watch`. The first is for an option that follows it directly, as in: --print --model x "hi"
// The second is for a word that is left over, as in: --print fix the bug
std::string option_instead_of_prompt(std::string_view flag, std::string_view option);
std::string word_beside_prompt(std::string_view flag, std::string_view prompt, std::string_view word);

// For an option that Proteus doesn't know. Its value isn't shown, because it can be a key.
std::string unknown_argument(std::string_view word);

// The value of an option or a variable that has to be a whole number, or one of a few words. The error says what is valid:
// '--max-turns has to be a whole number, at least 0, not "abc".'
Result<int64_t> read_number(std::string_view option, std::string_view value, int64_t least, int64_t most = INT64_MAX);
Result<std::string> read_choice(std::string_view option, std::string_view value, const Choices& choices);

// The names of tools that somebody wants to have or not to have. The error names the closest of `tools`. Tools of MCP
// servers begin with "mcp__" or "mcp:" and are known only once their server runs, so they always pass.
Status check_tool_names(std::string_view option, const std::vector<std::string>& names, const std::set<std::string>& tools);

// A file that an option names has to be there. Without a path, there is nothing to check.
Status check_file(std::string_view option, const std::string& path);

}  // namespace proteus
