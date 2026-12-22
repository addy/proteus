#pragma once

#include "core/result.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

struct JSContext;
struct JSRuntime;

namespace proteus {

// A regular expression for UTF-8 text. The syntax is JavaScript's, with some of what people know from
// grep and other languages: [[:alpha:]], []a], \< and \> for words, \A and \z, (?i) at the start, and
// backslashes that aren't needed. An escape without a meaning is an error, so that a pattern never
// silently means something else.
//
// An object can go from one thread to another, but not be used by two at once.
class TextRegex {
public:
    TextRegex() = default;
    ~TextRegex();
    TextRegex(const TextRegex&) = delete;
    TextRegex& operator=(const TextRegex&) = delete;

    Status compile(std::string_view pattern, bool ignore_case);

    // The first match, as positions in `text`.
    struct Match {
        size_t start = 0;
        size_t end = 0;
    };
    std::optional<Match> find(std::string_view text);

    // A pattern that matches exactly this text.
    static std::string quote(std::string_view text);

private:
    JSRuntime* rt_ = nullptr;
    JSContext* ctx_ = nullptr;
    uint8_t* code_ = nullptr;
    std::vector<uint8_t*> state_;  // where the engine puts the groups and its counters
};

}  // namespace proteus
