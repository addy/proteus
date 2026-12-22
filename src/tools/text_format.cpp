#include "tools/text_format.hpp"

#include <algorithm>
#include <cstdint>
#include <utility>

namespace proteus {
namespace text_format_detail {

constexpr std::string_view kBom = "\xEF\xBB\xBF";

enum class Ending { None, Lf, CrLf };

struct Line {
    std::string_view text;  // without its ending
    Ending ending = Ending::None;
};

std::vector<Line> split_file_lines(std::string_view content) {
    std::vector<Line> lines;
    while (!content.empty()) {
        size_t nl = content.find('\n');
        if (nl == std::string_view::npos) {
            lines.push_back({content, Ending::None});
            break;
        }
        const bool crlf = nl > 0 && content[nl - 1] == '\r';
        lines.push_back({content.substr(0, nl - (crlf ? 1 : 0)), crlf ? Ending::CrLf : Ending::Lf});
        content.remove_prefix(nl + 1);
    }
    return lines;
}

// If both are equally common, the first one in the file counts.
Ending most_common_ending(const std::vector<Line>& lines) {
    size_t lf = 0;
    size_t crlf = 0;
    for (const Line& line : lines) {
        if (line.ending == Ending::Lf) ++lf;
        if (line.ending == Ending::CrLf) ++crlf;
    }
    if (lf == crlf && lf > 0) return lines.front().ending;
    return crlf > lf ? Ending::CrLf : Ending::Lf;
}

std::string without_cr(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '\r' && i + 1 < text.size() && text[i + 1] == '\n') continue;
        out.push_back(text[i]);
    }
    return out;
}

// Which lines are in both lists, in the same order (a longest common subsequence).
std::vector<std::pair<size_t, size_t>> common_lines(const std::vector<Line>& before,
                                                    const std::vector<std::string_view>& now,
                                                    size_t from, size_t before_end, size_t now_end) {
    const size_t rows = before_end - from;
    const size_t cols = now_end - from;
    std::vector<std::pair<size_t, size_t>> common;
    // Two blocks of more than 2,000 lines each: then all of their lines count as new.
    if (rows == 0 || cols == 0 || rows > 4'000'000 / cols) return common;
    std::vector<uint16_t> longest((rows + 1) * (cols + 1), 0);
    auto at = [&](size_t r, size_t c) -> uint16_t& { return longest[r * (cols + 1) + c]; };
    for (size_t r = rows; r-- > 0;) {
        for (size_t c = cols; c-- > 0;) {
            at(r, c) = before[from + r].text == now[from + c]
                           ? static_cast<uint16_t>(at(r + 1, c + 1) + 1)
                           : std::max(at(r + 1, c), at(r, c + 1));
        }
    }
    for (size_t r = 0, c = 0; r < rows && c < cols;) {
        if (before[from + r].text == now[from + c]) {
            common.emplace_back(from + r++, from + c++);
        } else if (at(r + 1, c) >= at(r, c + 1)) {
            ++r;
        } else {
            ++c;
        }
    }
    return common;
}

// Appends `text`, which has \n only and stands where the lines in `before` were.
void append_with_endings(std::string& out, const std::vector<Line>& before, std::string_view text,
                         Ending usual) {
    std::vector<std::string_view> now;
    while (!text.empty()) {
        size_t nl = text.find('\n');
        now.push_back(text.substr(0, nl));
        if (nl == std::string_view::npos) break;
        text.remove_prefix(nl + 1);
    }
    const bool ends_with_break = text.empty();

    std::vector<Ending> endings(now.size(), usual);
    auto keep = [&](size_t b, size_t n) {
        if (before[b].ending != Ending::None) endings[n] = before[b].ending;
    };
    const bool all_usual = std::all_of(before.begin(), before.end(), [&](const Line& line) {
        return line.ending == usual || line.ending == Ending::None;
    });
    if (!all_usual) {
        size_t start = 0;
        size_t before_end = before.size();
        size_t now_end = now.size();
        while (start < before_end && start < now_end && before[start].text == now[start]) {
            keep(start, start);
            ++start;
        }
        while (before_end > start && now_end > start &&
               before[before_end - 1].text == now[now_end - 1]) {
            keep(--before_end, --now_end);
        }
        auto common = common_lines(before, now, start, before_end, now_end);
        common.emplace_back(before_end, now_end);
        size_t b = start;
        size_t n = start;
        for (const auto& [next_b, next_n] : common) {
            // As many lines as before: each one takes the place of an old line, with its ending.
            if (next_b - b == next_n - n) {
                while (n < next_n) keep(b++, n++);
            }
            if (next_n < now_end) keep(next_b, next_n);
            b = next_b + 1;
            n = next_n + 1;
        }
    }

    for (size_t i = 0; i < now.size(); ++i) {
        out += now[i];
        if (i + 1 < now.size() || ends_with_break) out += endings[i] == Ending::CrLf ? "\r\n" : "\n";
    }
}

}  // namespace text_format_detail

EditableText::EditableText(std::string_view content)
    : content_(content), has_bom_(content.starts_with(text_format_detail::kBom)) {
    if (has_bom_) content_.remove_prefix(text_format_detail::kBom.size());
    text_ = text_format_detail::without_cr(content_);
}

std::string EditableText::normalize(std::string_view part) const {
    if (has_bom_ && part.starts_with(text_format_detail::kBom)) {
        part.remove_prefix(text_format_detail::kBom.size());
    }
    return text_format_detail::without_cr(part);
}

std::string EditableText::apply(const std::vector<TextEdit>& edits) const {
    namespace detail = text_format_detail;
    const std::vector<detail::Line> lines = detail::split_file_lines(content_);
    const detail::Ending usual = detail::most_common_ending(lines);
    const std::string_view text = text_;

    std::string out;
    if (has_bom_) out += detail::kBom;
    size_t line = 0;   // the first line that isn't in `out` yet
    size_t start = 0;  // its offset in `text`
    auto end_of_line = [&]() {
        return start + lines[line].text.size() + (lines[line].ending == detail::Ending::None ? 0 : 1);
    };
    auto copy_line = [&]() {
        out += lines[line].text;
        if (lines[line].ending == detail::Ending::CrLf) out += '\r';
        if (lines[line].ending != detail::Ending::None) out += '\n';
        start = end_of_line();
        ++line;
    };

    for (size_t i = 0; i < edits.size();) {
        while (line < lines.size() && end_of_line() <= edits[i].start) copy_line();
        // The lines that this edit touches, including the one it ends in, and other edits in them.
        std::vector<detail::Line> before;
        std::string now;
        size_t done = start;
        do {
            now += text.substr(done, edits[i].start - done);
            now += edits[i].replacement;
            done = edits[i].end;
            while (line < lines.size() && start <= done) {
                before.push_back(lines[line]);
                start = end_of_line();
                ++line;
            }
            ++i;
        } while (i < edits.size() && edits[i].start < start);
        now += text.substr(done, start - done);
        detail::append_with_endings(out, before, now, usual);
    }
    while (line < lines.size()) copy_line();
    return out;
}

std::string keep_text_format(std::string_view previous, std::string content, std::string& kept) {
    namespace detail = text_format_detail;
    kept.clear();
    if (previous.find('\0') != std::string_view::npos) return content;  // not a text file
    const bool has_bom = previous.starts_with(detail::kBom);
    if (has_bom) previous.remove_prefix(detail::kBom.size());
    const bool add_bom = has_bom && !content.starts_with(detail::kBom);

    const std::vector<detail::Line> lines = detail::split_file_lines(previous);
    const bool has_crlf = std::any_of(lines.begin(), lines.end(), [](const detail::Line& line) {
        return line.ending == detail::Ending::CrLf;
    });
    if (has_crlf && content.find("\r\n") == std::string::npos) {
        const bool has_lf = std::any_of(lines.begin(), lines.end(), [](const detail::Line& line) {
            return line.ending == detail::Ending::Lf;
        });
        std::string changed;
        detail::append_with_endings(changed, lines, content, detail::most_common_ending(lines));
        if (changed != content) kept = has_lf ? "mixed line endings" : "CRLF line endings";
        content = std::move(changed);
    }
    if (add_bom) {
        content.insert(0, detail::kBom);
        kept += std::string(kept.empty() ? "" : " and ") + "UTF-8 byte order mark";
    }
    return content;
}

bool looks_binary(std::string_view data) { return data.substr(0, 4096).find('\0') != std::string_view::npos; }

}  // namespace proteus
