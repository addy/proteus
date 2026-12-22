#include "tools/line_search.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <utility>

namespace proteus {

TextLine line_at(std::string_view text, size_t start) {
    const size_t line_break = std::min(text.find('\n', start), text.size());
    const bool two_characters = line_break > start && text[line_break - 1] == '\r';
    return {start, line_break - (two_characters ? 1 : 0), std::min(line_break + 1, text.size())};
}

Status LineMatcher::compile(const std::string& pattern, bool regex, bool ignore_case) {
    const bool ascii = std::none_of(pattern.begin(), pattern.end(), [](char c) { return static_cast<unsigned char>(c) >= 0x80; });
    if (regex || (ignore_case && !ascii)) {  // only the regex engine knows that É and é are the same letter
        return regex_.emplace().compile(regex ? pattern : TextRegex::quote(pattern), ignore_case);
    }
    ignore_case_ = ignore_case;
    pattern_ = ignore_case ? to_lower(pattern) : pattern;
    return Status::Ok();
}

std::optional<LineMatch> LineMatcher::find(std::string_view text, size_t from) {
    if (!regex_ && !ignore_case_) {  // goes straight to the match, because most files have none
        const void* found = memmem(text.data() + from, text.size() - from, pattern_.data(), pattern_.size());
        if (!found) return std::nullopt;
        const size_t start = static_cast<size_t>(static_cast<const char*>(found) - text.data());
        const size_t line_break = start == from ? std::string_view::npos : text.substr(from, start - from).rfind('\n');
        const size_t line = line_break == std::string_view::npos ? from : from + line_break + 1;
        return LineMatch{line_at(text, line), start, start + pattern_.size()};
    }
    while (from < text.size()) {
        const TextLine line = line_at(text, from);
        const std::string_view content = text.substr(line.start, line.end - line.start);
        if (regex_) {
            if (const auto match = regex_->find(content)) return LineMatch{line, from + match->start, from + match->end};
        } else {
            const auto start = std::search(content.begin(), content.end(), pattern_.begin(), pattern_.end(), [](char a, char b) {
                return static_cast<char>(std::tolower(static_cast<unsigned char>(a))) == b;
            });
            const size_t at = from + static_cast<size_t>(start - content.begin());
            if (start != content.end()) return LineMatch{line, at, at + pattern_.size()};
        }
        from = line.next;
    }
    return std::nullopt;
}

void LinePrinter::start_file(std::string name) {
    name_ = std::move(name);
    first_ = true;
    shown_to_ = 0;
    left_ = 0;
}

void LinePrinter::show(std::string_view text, const TextLine& line, size_t number, char mark) {
    out += name_ + mark + std::to_string(number) + mark + ' ';
    out += text.substr(line.start, line.end - line.start);
    out += '\n';
}

void LinePrinter::finish(std::string_view text, size_t end) {
    for (; left_ > 0 && shown_to_ < end; --left_) {
        const TextLine line = line_at(text, shown_to_);
        show(text, line, number_++, '-');
        shown_to_ = line.next;
    }
}

void LinePrinter::add(std::string_view text, const LineMatch& match, size_t number) {
    finish(text, match.line.start);
    size_t from = match.line.start;
    size_t before = 0;
    for (; before < around_ && from > shown_to_; ++before) from = from < 2 ? 0 : text.rfind('\n', from - 2) + 1;
    if (around_ > 0 && !out.empty() && (first_ || from > shown_to_)) out += "--\n";
    for (; before > 0; --before) {
        const TextLine line = line_at(text, from);
        show(text, line, number - before, '-');
        from = line.next;
    }
    show(text, match.line, number, ':');
    first_ = false;
    shown_to_ = match.line.next;
    number_ = number + 1;
    left_ = around_;
}

}  // namespace proteus
