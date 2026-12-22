#include "core/glob_pattern.hpp"

#include "core/result.hpp"
#include "core/utf8.hpp"

#include <algorithm>
#include <cctype>

namespace proteus {
namespace glob_pattern_detail {

// Writes out {a,b}, so that no pattern in `out` has alternatives. Returns false if there are too many.
bool expand_braces(const std::string& pattern, std::vector<std::string>& out) {
    for (size_t open = 0; open < pattern.size(); ++open) {
        if (pattern[open] == '\\') {
            ++open;  // the next character is meant as it is
            continue;
        }
        if (pattern[open] != '{') continue;
        std::vector<size_t> cuts{open};  // the opening brace, the commas between the alternatives, the closing brace
        int depth = 1;
        for (size_t i = open + 1; i < pattern.size() && depth > 0; ++i) {
            const char c = pattern[i];
            if (c == '\\') ++i;
            if (c == '{') ++depth;
            if (c == '}') --depth;
            if (depth == 0 || (depth == 1 && c == ',')) cuts.push_back(i);
        }
        if (depth > 0) continue;  // never closed, so it is a character like any other

        const std::string before = pattern.substr(0, open);
        const std::string after = pattern.substr(cuts.back() + 1);
        for (size_t i = 0; i + 1 < cuts.size(); ++i) {
            const std::string alternative = pattern.substr(cuts[i] + 1, cuts[i + 1] - cuts[i] - 1);
            if (!expand_braces(before + alternative + after, out)) return false;
            // {a} can also be meant literally.
            if (cuts.size() == 2 && !expand_braces(before + "\\{" + alternative + "\\}" + after, out)) return false;
        }
        return true;
    }
    out.push_back(pattern);
    return out.size() <= 1000;
}

}  // namespace glob_pattern_detail

GlobPattern::GlobPattern(std::string_view pattern, GlobStyle style, bool ignore_case)
    : ignore_case_(ignore_case) {
    std::vector<std::string> patterns{std::string(pattern)};
    if (style == GlobStyle::Search) {
        while (pattern.starts_with("./")) pattern.remove_prefix(2);
        patterns.clear();
        // Each brace adds a pattern or doubles their number, and also a call inside expand_braces().
        valid_ = std::count(pattern.begin(), pattern.end(), '{') <= 100 &&
                 glob_pattern_detail::expand_braces(std::string(pattern) + (pattern.ends_with('/') ? "**" : ""), patterns);
        if (!valid_) return;
    }
    for (const std::string& p : patterns) alternatives_.push_back(parse(p, style, ignore_case));
}

GlobPattern::Parts GlobPattern::parse(std::string_view pattern, GlobStyle style, bool ignore_case) {
    using Kind = Part::Kind;
    Parts parts;
    auto in_case = [&](std::string_view text) { return ignore_case ? to_lower(text) : std::string(text); };
    auto add_text = [&](std::string_view text) {
        if (parts.empty() || parts.back().kind != Kind::Text) parts.push_back({Kind::Text, "", {}, false});
        parts.back().text += in_case(text);
    };
    // Reads a set that starts at `open`. Returns the position after it, or 0 if it isn't one.
    auto add_set = [&](size_t open) -> size_t {
        Part set{Kind::Set, "", {}, false};
        size_t i = open + 1;
        if (i < pattern.size() && (pattern[i] == '!' || pattern[i] == '^')) {
            set.negated = true;
            ++i;
        }
        auto character = [&]() {
            if (pattern[i] == '\\' && i + 1 < pattern.size()) ++i;
            return utf8_next(pattern, i);
        };
        for (const size_t first = i; i < pattern.size() && (pattern[i] != ']' || i == first);) {
            if (pattern[i] == '/') return 0;
            const char32_t from = character();
            const bool range = i + 1 < pattern.size() && pattern[i] == '-' && pattern[i + 1] != ']';
            if (range) ++i;
            set.ranges.emplace_back(from, range ? character() : from);
        }
        if (i >= pattern.size()) return 0;
        ++i;
        if (style == GlobStyle::Search) set.text = in_case(pattern.substr(open, i - open));
        parts.push_back(std::move(set));
        return i;
    };

    for (size_t i = 0; i < pattern.size();) {
        if (pattern[i] == '\\' && i + 1 < pattern.size()) {
            const size_t start = ++i;
            (void)utf8_next(pattern, i);
            add_text(pattern.substr(start, i - start));
        } else if (pattern[i] == '?') {
            parts.push_back({Kind::AnyCharacter, "", {}, false});
            ++i;
        } else if (pattern[i] == '*') {
            const size_t end = std::min(pattern.find_first_not_of('*', i), pattern.size());
            const bool starts_name = i == 0 || pattern[i - 1] == '/';
            Kind kind = end - i == 1 ? Kind::AnyText : Kind::Everything;
            if (kind == Kind::Everything && starts_name && end < pattern.size() && pattern[end] == '/') {
                kind = Kind::AnyFolders;
            } else if (style == GlobStyle::Git && !(starts_name && end == pattern.size())) {
                kind = Kind::AnyText;
            }
            parts.push_back({kind, "", {}, false});
            i = kind == Kind::AnyFolders ? end + 1 : end;
        } else if (const size_t end = pattern[i] == '[' ? add_set(i) : 0; end > 0) {
            i = end;
        } else {
            add_text(pattern.substr(i++, 1));
        }
    }
    return parts;
}

bool GlobPattern::matches(std::string_view path) const {
    const std::string lower = ignore_case_ ? to_lower(path) : "";
    if (ignore_case_) path = lower;
    return std::any_of(alternatives_.begin(), alternatives_.end(),
                       [&](const Parts& parts) { return matches(parts, path); });
}

bool GlobPattern::matches(const Parts& parts, std::string_view path) const {
    using Kind = Part::Kind;
    auto in_set = [&](const Part& set, char32_t c) {
        auto listed = [&](char32_t x) {
            return std::any_of(set.ranges.begin(), set.ranges.end(),
                               [&](const auto& range) { return range.first <= x && x <= range.second; });
        };
        const bool found = listed(c) || (ignore_case_ && c < 128 && listed(static_cast<char32_t>(std::toupper(static_cast<int>(c)))));
        return found != set.negated;
    };
    // here[i] says whether the parts so far can stand for the first i bytes of the path. Going through
    // the parts once like this takes the same time for every pattern, however many stars it has.
    std::string here(path.size() + 1, '\0');
    std::string next;
    here[0] = 1;
    size_t first = 0;
    for (const Part& part : parts) {
        next.assign(path.size() + 1, '\0');
        size_t next_first = std::string::npos;
        auto reach = [&](size_t i) {
            next[i] = 1;
            next_first = std::min(next_first, i);
        };
        bool passed = false;  // some earlier position fits
        for (size_t i = first; i <= path.size(); ++i) {
            passed = passed || here[i];
            const bool in_name = i < path.size() && path[i] != '/';
            size_t after = i;
            if (part.kind == Kind::Text || part.kind == Kind::Set) {
                if (here[i] && !part.text.empty() && path.substr(i).starts_with(part.text)) reach(i + part.text.size());
                if (part.kind == Kind::Set && here[i] && in_name && in_set(part, utf8_next(path, after))) reach(after);
            } else if (part.kind == Kind::AnyCharacter) {
                if (here[i] && in_name) {
                    (void)utf8_next(path, after);
                    reach(after);
                }
            } else if (part.kind == Kind::AnyFolders) {
                if (here[i] || (passed && path[i - 1] == '/')) reach(i);
            } else if (passed) {
                reach(i);
                if (part.kind == Kind::AnyText && !in_name) passed = false;
            }
        }
        if (next_first == std::string::npos) return false;
        first = next_first;
        here.swap(next);
    }
    return here[path.size()] != 0;
}

}  // namespace proteus
