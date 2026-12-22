#pragma once

#include <cstddef>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace proteus {

// How many letters to add, leave out, change, or swap with their neighbour to get from `typed` to `word`. With `inside`,
// the rest of a longer word doesn't count: there are no typos in "opus" for "claude-opus-5-6".
size_t count_typos(std::string_view typed, std::string_view word, bool inside = false);

// The one of `words` that was probably meant, or "". Short words allow one typo, longer ones two. Case doesn't matter.
std::string closest_word(std::string_view typed, const std::vector<std::string>& words);

// Parts of messages: ' Did you mean "shell"?', or "" if no word is close, and "ask, auto or yolo".
std::string did_you_mean(std::string_view typed, const std::vector<std::string>& words);
std::string list_words(const std::vector<std::string>& words);

// What a setting or an option can be. It can be written in upper case, too.
struct Choices {
    std::vector<std::string> words;
    std::map<std::string, std::string> other_names = {};  // that work as well. Messages don't list them

    // The word for what somebody has typed, or "" if there is none.
    std::string find(std::string_view typed) const;
};

}  // namespace proteus
