#include "core/typos.hpp"

#include "core/result.hpp"

#include <algorithm>

namespace proteus {

size_t count_typos(std::string_view typed, std::string_view word, bool inside) {
    std::vector<size_t> before, last(word.size() + 1), row(word.size() + 1);
    for (size_t j = 0; j <= word.size(); ++j) last[j] = inside ? 0 : j;
    for (size_t i = 1; i <= typed.size(); ++i) {
        row[0] = i;
        for (size_t j = 1; j <= word.size(); ++j) {
            row[j] = std::min({last[j] + 1, row[j - 1] + 1, last[j - 1] + (typed[i - 1] == word[j - 1] ? 0 : 1)});
            if (i > 1 && j > 1 && typed[i - 1] == word[j - 2] && typed[i - 2] == word[j - 1]) {
                row[j] = std::min(row[j], before[j - 2] + 1);
            }
        }
        before = last;
        last = row;
    }
    return inside ? *std::min_element(last.begin(), last.end()) : last.back();
}

std::string closest_word(std::string_view typed, const std::vector<std::string>& words) {
    const std::string wanted = to_lower(typed);
    std::string closest;
    size_t limit = wanted.size() / 3 + 1;
    for (const std::string& word : words) {
        const std::string name = to_lower(word);
        const bool begun = wanted.size() > 3 && name.starts_with(wanted);
        const size_t typos = begun ? 1 : count_typos(wanted, name);
        if (typos < limit) {
            closest = word;
            limit = typos;
        }
    }
    return closest;
}

}  // namespace proteus
