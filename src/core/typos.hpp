#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace proteus {

// How many letters to add, leave out, change, or swap with their neighbour to get from `typed` to `word`. With `inside`,
// the rest of a longer word doesn't count: there are no typos in "opus" for "claude-opus-5-6".
size_t count_typos(std::string_view typed, std::string_view word, bool inside = false);

// The one of `words` that was probably meant, or "". Short words allow one typo, longer ones two. Case doesn't matter.
std::string closest_word(std::string_view typed, const std::vector<std::string>& words);

}  // namespace proteus
