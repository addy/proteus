#pragma once

#include <cstddef>
#include <string_view>

namespace proteus {

// How many letters to add, leave out, change, or swap with their neighbour to get from `typed` to `word`. With `inside`,
// the rest of a longer word doesn't count: there are no typos in "opus" for "claude-opus-5-6".
size_t count_typos(std::string_view typed, std::string_view word, bool inside = false);

}  // namespace proteus
