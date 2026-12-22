#pragma once

#include "core/result.hpp"
#include "core/text_regex.hpp"

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

// Which lines of a text have a match, and how the answers of `read` and `grep` show lines.

namespace proteus {

// Positions in a text. The line break is between `end` and `next`.
struct TextLine {
    size_t start = 0;
    size_t end = 0;
    size_t next = 0;
};
TextLine line_at(std::string_view text, size_t start);

// The first 2,000 characters of a line, and how many are missing. `shortened` tells whether any are.
std::string line_start(std::string_view line, bool& shortened);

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

// Shows matches as "a.cpp:12: text", and the lines around them as "a.cpp-13- text". Of a line with more
// than 500 characters it shows 300, those around the match.
class LinePrinter {
public:
    explicit LinePrinter(size_t lines_around) : around_(lines_around) {}

    void start_file(std::string name);
    void add(std::string_view text, const LineMatch& match, size_t number);
    // The lines after the last match, if they start before `end`. Call it at the end of a file.
    void finish(std::string_view text, size_t end);
    // Tells that the first `bytes` of the text are gone, because it holds only a part of a large file.
    void forget(size_t bytes);

    std::string out;

private:
    void show(std::string_view text, const LineMatch& match, size_t number, char mark);

    const size_t around_;
    std::string name_;
    bool apart_ = true;    // the lines before `shown_to_` aren't what was shown last
    size_t shown_to_ = 0;  // where the first line starts that isn't shown yet
    size_t number_ = 0;    // the number of that line
    size_t left_ = 0;      // how many lines after the last match are still to come
};

}  // namespace proteus
