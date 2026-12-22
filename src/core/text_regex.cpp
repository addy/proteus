#include "core/text_regex.hpp"

#include "core/utf8.hpp"
#include "libregexp.h"
#include "quickjs.h"

#include <algorithm>
#include <cctype>
#include <utility>

namespace proteus {
namespace text_regex_detail {

bool has(std::string_view characters, char c) { return characters.find(c) != std::string_view::npos; }

// What [:name:] stands for inside of a set.
std::string_view named_set(std::string_view name) {
    constexpr std::pair<std::string_view, std::string_view> kSets[] = {
        {"alnum", "0-9A-Za-z"}, {"alpha", "A-Za-z"}, {"blank", " \\t"},  {"cntrl", "\\x00-\\x1f\\x7f"},
        {"digit", "0-9"},       {"graph", "!-~"},    {"lower", "a-z"},   {"print", " -~"},
        {"punct", "!-\\/:-@\\[-`\\{-~"},             {"space", "\\s"},   {"upper", "A-Z"},
        {"word", "\\w"},        {"xdigit", "0-9A-Fa-f"},
    };
    for (const auto& [known, set] : kSets) {
        if (name == known) return set;
    }
    return "";
}

// The length of a [:name:] at the start of `text`, or 0.
size_t named_set_length(std::string_view text) {
    if (!text.starts_with("[:")) return 0;
    const size_t end = text.find_first_not_of("abcdefghijklmnopqrstuvwxyz^", 2);
    return end != std::string_view::npos && end > 2 && text.substr(end).starts_with(":]") ? end + 2 : 0;
}

// The length of {2}, {2,} or {2,3} at the start of `text`, or 0.
size_t repeat_length(std::string_view text) {
    size_t end = text.find_first_not_of("0123456789", 1);
    if (end == 1 || end == std::string_view::npos) return 0;
    if (text[end] == ',') end = text.find_first_not_of("0123456789", end + 1);
    return end != std::string_view::npos && text[end] == '}' ? end + 1 : 0;
}

// Rewrites a pattern for the engine, whose strict mode knows only what JavaScript needs.
Status rewrite(std::string_view pattern, std::string& out) {
    bool in_set = false;     // between [ and ]
    bool after_set = false;  // in there, after something like \w, which can't start a range
    for (size_t i = 0; i < pattern.size();) {
        const std::string_view rest = pattern.substr(i);
        const char c = rest[0];
        size_t length = 1;
        if (c == '\\') {
            if (rest.size() == 1) return Status::Err("a backslash at the end");
            const char next = rest[1];
            length = 2;
            const bool is_set = has("dDsSwWpP", next);
            if (!in_set && next == 'A') {
                out += '^';  // a line is searched on its own
            } else if (!in_set && (next == 'z' || next == 'Z')) {
                out += '$';
            } else if (!in_set && next == '<') {
                out += "(?:<|\\b(?=\\w))";  // the start of a word for grep, just a < for others
            } else if (!in_set && next == '>') {
                out += "(?:>|\\b(?<=\\w))";
            } else if (std::isalnum(static_cast<unsigned char>(next))) {
                if (!has("bBdDsSwWpPtnrfvxuck0123456789", next)) {
                    return Status::Err("\\" + std::string(1, next) + " has no meaning");
                }
                if (has("pPu", next) && rest.substr(2).starts_with('{')) length = std::min(rest.find('}'), rest.size() - 1) + 1;
                out += rest.substr(0, length);
            } else {
                if (has("^$\\.*+?()[]{}|/", next) || (in_set && next == '-')) out += '\\';
                out += next;
            }
            after_set = is_set;
        } else if (in_set) {
            const size_t name = named_set_length(rest);
            if (name > 0) {
                const std::string_view set = named_set(rest.substr(2, name - 4));
                if (set.empty()) return Status::Err(std::string(rest.substr(0, name)) + " isn't a known set");
                out += set;
                length = name;
            } else if (c == '-' && rest.size() > 1) {
                const bool before_set = named_set_length(rest.substr(1)) > 0 || (rest.size() > 2 && rest[1] == '\\' && has("dDsSwWpP", rest[2]));
                out += after_set || before_set || rest[1] == ']' ? "\\-" : "-";
            } else {
                if (c == '[') out += '\\';
                out += c;
                in_set = c != ']';
            }
            after_set = name > 0;
        } else if (c == '[') {
            if (named_set_length(rest) > 0) return Status::Err("write [[:alpha:]], with two brackets");
            in_set = true;
            after_set = false;
            if (rest.substr(1).starts_with('^')) length = 2;
            out += rest.substr(0, length);
            if (rest.substr(length).starts_with(']')) {  // as the first in a set it stands for itself
                out += "\\]";
                ++length;
            }
        } else if (c == '{' && repeat_length(rest) > 0) {
            length = repeat_length(rest);
            out += rest.substr(0, length);
        } else {
            if (has("{}]", c)) out += '\\';
            out += c;
        }
        i += length;
    }
    return Status::Ok();
}

}  // namespace text_regex_detail

TextRegex::~TextRegex() {
    if (code_) lre_realloc(ctx_, code_, 0);
    if (ctx_) JS_FreeContext(ctx_);
    if (rt_) JS_FreeRuntime(rt_);
}

Status TextRegex::compile(std::string_view pattern, bool ignore_case) {
    // Flags at the start, such as (?i). The others are about line breaks, which a line doesn't have.
    const size_t flags = pattern.starts_with("(?") ? pattern.find_first_not_of("ims", 2) : std::string_view::npos;
    if (flags != std::string_view::npos && flags > 2 && pattern[flags] == ')') {
        ignore_case = ignore_case || text_regex_detail::has(pattern.substr(0, flags), 'i');
        pattern.remove_prefix(flags + 1);
    }
    std::string rewritten;
    if (Status st = text_regex_detail::rewrite(pattern, rewritten); !st.ok()) return st;

    rt_ = JS_NewRuntime();
    ctx_ = rt_ ? JS_NewContextRaw(rt_) : nullptr;
    if (!ctx_) return Status::Err("out of memory");
    int length = 0;
    char problem[128]{};
    code_ = lre_compile(&length, problem, sizeof(problem), rewritten.c_str(), rewritten.size(),
                        LRE_FLAG_UNICODE | (ignore_case ? LRE_FLAG_IGNORECASE : 0), ctx_);
    if (!code_) return Status::Err(problem);
    state_.resize(static_cast<size_t>(lre_get_alloc_count(code_)));
    return Status::Ok();
}

std::optional<TextRegex::Match> TextRegex::find(std::string_view text) {
    // The engine takes characters of one byte or UTF-16.
    const bool ascii = std::none_of(text.begin(), text.end(), [](char c) { return static_cast<unsigned char>(c) >= 0x80; });
    const std::u16string wide = ascii ? u"" : utf8_to_utf16(text);
    const uint8_t* start = ascii ? reinterpret_cast<const uint8_t*>(text.data()) : reinterpret_cast<const uint8_t*>(wide.data());
    if (lre_exec(state_.data(), code_, start, 0, static_cast<int>(ascii ? text.size() : wide.size()), ascii ? 0 : 1, ctx_) != 1) {
        return std::nullopt;
    }
    Match match{static_cast<size_t>(state_[0] - start), static_cast<size_t>(state_[1] - start)};
    if (ascii) return match;

    size_t pos = 0;
    size_t units = 0;
    auto position_of = [&](size_t bytes) {
        while (units < bytes / 2) units += utf8_next(text, pos) > 0xFFFF ? 2 : 1;
        return pos;
    };
    match.start = position_of(match.start);
    match.end = position_of(match.end);
    return match;
}

std::string TextRegex::quote(std::string_view text) {
    std::string pattern;
    for (char c : text) {
        if (text_regex_detail::has("^$\\.*+?()[]{}|", c)) pattern += '\\';
        pattern += c;
    }
    return pattern;
}

}  // namespace proteus
