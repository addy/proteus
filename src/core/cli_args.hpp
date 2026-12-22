#pragma once

#include <string>
#include <string_view>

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

}  // namespace proteus
