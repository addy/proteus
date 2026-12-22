#include "tools/line_search.hpp"

#include "core/utf8.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <utility>

namespace proteus {
namespace line_search_detail {

constexpr size_t kReadCharacters = 2000;
constexpr size_t kWholeLineCharacters = 500;
constexpr size_t kPartCharacters = 300;

// Appends a line, or the part around `start` to `end` if it is long.
void append_around(std::string& out, std::string_view line, size_t start, size_t end) {
    const size_t characters = line.size() > kWholeLineCharacters ? utf8_count(line) : 0;
    if (characters <= kWholeLineCharacters) {
        out += line;
        return;
    }
    const size_t match = std::min(utf8_count(line.substr(start, end - start)), kPartCharacters);
    const size_t to = utf8_forward(line, utf8_back(line, start, (kPartCharacters - match) / 2), kPartCharacters);
    const size_t from = utf8_back(line, to, kPartCharacters);  // near the end, more of what is before it
    if (from > 0) out += "…";
    out += line.substr(from, to - from);
    if (to < line.size()) out += "…";
    out += " [line of " + std::to_string(characters) + " characters]";
}

// The first place where `text` has `wanted`, at `from` or later.
size_t find_text(std::string_view text, std::string_view wanted, size_t from) {
    const void* found = memmem(text.data() + from, text.size() - from, wanted.data(), wanted.size());
    return found ? static_cast<size_t>(static_cast<const char*>(found) - text.data()) : std::string_view::npos;
}

// The first place where `text` has `wanted`, at `from` or later, and where that ends. A line break in
// `wanted` also stands for \r\n, because `read` doesn't show the difference.
std::optional<std::pair<size_t, size_t>> find_lines(std::string_view text, std::string_view wanted, size_t from) {
    const std::string_view first = wanted.substr(0, std::max<size_t>(wanted.find('\n'), 1));
    for (size_t start = from; (start = find_text(text, first, start)) != std::string_view::npos; ++start) {
        size_t end = start;
        const bool fits = std::all_of(wanted.begin(), wanted.end(), [&](char c) {
            if (c == '\n' && text.substr(end).starts_with("\r\n")) ++end;
            return end < text.size() && text[end++] == c;
        });
        if (fits) return std::pair(start, end);
    }
    return std::nullopt;
}

// The start of the line that `pos` is in. `from` is the start of a line before it.
size_t line_with(std::string_view text, size_t from, size_t pos) {
    const size_t line_break = pos == from ? std::string_view::npos : text.substr(from, pos - from).rfind('\n');
    return line_break == std::string_view::npos ? from : from + line_break + 1;
}

}  // namespace line_search_detail

TextLine line_at(std::string_view text, size_t start) {
    const size_t line_break = std::min(text.find('\n', start), text.size());
    const bool two_characters = line_break > start && text[line_break - 1] == '\r';
    return {start, line_break - (two_characters ? 1 : 0), std::min(line_break + 1, text.size())};
}

std::string line_start(std::string_view line, bool& shortened) {
    const std::string_view start = line.substr(0, utf8_forward(line, 0, line_search_detail::kReadCharacters));
    shortened = start.size() < line.size();
    std::string out(start);
    if (shortened) {
        const size_t missing = utf8_count(line.substr(start.size()));
        out += "… [" + std::to_string(missing) + (missing == 1 ? " more character]" : " more characters]");
    }
    return out;
}

Status LineMatcher::compile(const std::string& pattern, bool regex, bool ignore_case, int64_t max_regex_ms, std::function<bool()> should_stop) {
    should_stop_ = std::move(should_stop);
    const bool ascii = std::none_of(pattern.begin(), pattern.end(), [](char c) { return static_cast<unsigned char>(c) >= 0x80; });
    if (regex || (ignore_case && !ascii)) {  // only the regex engine knows that É and é are the same letter
        regex_.emplace();
        regex_->max_ms = max_regex_ms;
        regex_->should_stop = should_stop_;
        return regex_->compile(regex ? pattern : TextRegex::quote(pattern), ignore_case);
    }
    ignore_case_ = ignore_case;
    pattern_ = ignore_case ? to_lower(pattern) : pattern;
    return Status::Ok();
}

std::optional<LineMatch> LineMatcher::find(std::string_view text, size_t from) {
    namespace detail = line_search_detail;
    if (!regex_ && !ignore_case_) {
        const auto found = detail::find_lines(text, pattern_, from);
        if (!found) return std::nullopt;
        return LineMatch{line_at(text, detail::line_with(text, from, found->first)), found->first, found->second};
    }
    while (from < text.size()) {
        if (regex_ && !regex_->required().empty()) {  // goes straight to the next line that can match
            const size_t at = detail::find_text(text, regex_->required(), from);
            if (at == std::string_view::npos) return std::nullopt;
            from = detail::line_with(text, from, at);
        }
        const TextLine line = line_at(text, from);
        if (++lines_ % 64 == 0 && should_stop_()) return LineMatch{line, from, from, TextRegex::End::Stopped};
        const std::string_view content = text.substr(line.start, line.end - line.start);
        if (regex_) {
            if (const auto match = regex_->find(content)) return LineMatch{line, from + match->start, from + match->end};
            if (regex_->end() == TextRegex::End::GaveUp) regex_->max_ms = std::min<int64_t>(regex_->max_ms, 100);  // for the next ones
            if (regex_->end() != TextRegex::End::Complete) return LineMatch{line, from, from, regex_->end()};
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
    apart_ = true;
    shown_to_ = 0;
    left_ = 0;
}

void LinePrinter::show(std::string_view text, const LineMatch& match, size_t number, char mark) {
    const TextLine& line = match.line;
    out += name_ + mark + std::to_string(number) + mark + ' ';
    // A match can start in the line break, and end in a later line.
    line_search_detail::append_around(out, text.substr(line.start, line.end - line.start),
                                      std::min(match.start, line.end) - line.start, std::min(match.end, line.end) - line.start);
    out += '\n';
}

void LinePrinter::finish(std::string_view text, size_t end) {
    for (; left_ > 0 && shown_to_ < end; --left_) {
        const TextLine line = line_at(text, shown_to_);
        show(text, {line, line.start, line.start}, number_++, '-');
        shown_to_ = line.next;
    }
}

void LinePrinter::forget(size_t bytes) {
    apart_ = apart_ || shown_to_ < bytes;
    shown_to_ -= std::min(shown_to_, bytes);
}

void LinePrinter::add(std::string_view text, const LineMatch& match, size_t number) {
    finish(text, match.line.start);
    size_t from = match.line.start;
    size_t before = 0;
    for (; before < around_ && from > shown_to_; ++before) from = from < 2 ? 0 : text.rfind('\n', from - 2) + 1;
    if (around_ > 0 && !out.empty() && (apart_ || from > shown_to_)) out += "--\n";
    for (; before > 0; --before) {
        const TextLine line = line_at(text, from);
        show(text, {line, line.start, line.start}, number - before, '-');
        from = line.next;
    }
    show(text, match, number, ':');
    apart_ = false;
    shown_to_ = match.line.next;
    number_ = number + 1;
    left_ = around_;
}

}  // namespace proteus
