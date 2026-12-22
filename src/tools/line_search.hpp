#pragma once

#include "core/result.hpp"
#include "core/text_regex.hpp"

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

// The part of grep that looks at text: which lines have a match, and how an answer shows them.

namespace proteus {

// Positions in a text. The line break is between `end` and `next`.
struct TextLine {
    size_t start = 0;
    size_t end = 0;
    size_t next = 0;
};
TextLine line_at(std::string_view text, size_t start);

struct LineMatch {
    TextLine line;
    size_t start = 0;
    size_t end = 0;
};

class LineMatcher {
public:
    Status compile(const std::string& pattern, bool regex, bool ignore_case);

    // The first line with a match. `from` is the start of a line.
    std::optional<LineMatch> find(std::string_view text, size_t from);

private:
    std::string pattern_;          // in lower case if case doesn't matter
    bool ignore_case_ = false;
    std::optional<TextRegex> regex_;  // if plain text isn't enough
};

// Shows matches as "a.cpp:12: text", and the lines around them as "a.cpp-13- text".
class LinePrinter {
public:
    explicit LinePrinter(size_t lines_around) : around_(lines_around) {}

    void start_file(std::string name);
    void add(std::string_view text, const LineMatch& match, size_t number);
    // The lines after the last match, if they start before `end`. Call it at the end of a file.
    void finish(std::string_view text, size_t end);

    std::string out;

private:
    void show(std::string_view text, const TextLine& line, size_t number, char mark);

    const size_t around_;
    std::string name_;
    bool first_ = true;    // no line of this file is shown yet
    size_t shown_to_ = 0;  // where the first line starts that isn't shown yet
    size_t number_ = 0;    // the number of that line
    size_t left_ = 0;      // how many lines after the last match are still to come
};

}  // namespace proteus
