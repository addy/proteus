#pragma once

#include "core/result.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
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

    // The first match, as positions in `text`. Some patterns need years for some texts, or gigabytes of
    // memory. So a search gives up after `max_ms` milliseconds, and if it needs more than 256 MiB.
    struct Match {
        size_t start = 0;
        size_t end = 0;
    };
    std::optional<Match> find(std::string_view text);
    int64_t max_ms = 2000;
    // Is asked from time to time during a long search, which ends when it returns true.
    std::function<bool()> should_stop;

    // How the last search ended. That nothing was found counts only if it's `Complete`.
    enum class End { Complete, GaveUp, Stopped };
    End end() const { return end_; }

    // A text that is part of every match, so that others needn't be searched. Empty if there is none.
    const std::string& required() const { return required_; }

    // A pattern that matches exactly this text.
    static std::string quote(std::string_view text);

private:
    static int poll(JSContext* ctx, void* self);

    JSRuntime* rt_ = nullptr;
    JSContext* ctx_ = nullptr;
    uint8_t* code_ = nullptr;
    std::vector<uint8_t*> state_;  // where the engine puts the groups and its counters
    std::string required_;
    int64_t deadline_ms_ = 0;  // 0 until the search turns out to be a long one
    End end_ = End::Complete;
};

}  // namespace proteus
