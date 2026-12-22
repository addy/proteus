#include "core/text_regex.hpp"

#include "core/thread_stack.hpp"
#include "core/utf8.hpp"
#include "js/js_memory.hpp"
#include "libregexp.h"
#include "quickjs.h"

#include <algorithm>
#include <cctype>
#include <chrono>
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

// Where the group or set that starts at `pos` ends, in a rewritten pattern.
size_t skip_group(std::string_view pattern, size_t pos) {
    size_t depth = 0;
    bool in_set = false;
    for (; pos < pattern.size(); ++pos) {
        const char c = pattern[pos];
        if (c == '\\') ++pos;
        else if (c == '[') in_set = true;
        else if (c == ']') in_set = false;
        else if (c == '(' && !in_set) ++depth;
        else if (c == ')' && !in_set) --depth;
        if (depth == 0 && !in_set) return pos + 1;
    }
    return pos;
}

// How long the escape at the start of `rest` is.
size_t escape_length(std::string_view rest) {
    const char kind = rest[1];
    if (kind == 'k') return rest.find('>') + 1;
    if (has("pPu", kind) && rest.substr(2).starts_with('{')) return rest.find('}') + 1;
    if (kind == 'u') return 6;
    if (kind == 'x') return 4;
    if (kind == 'c') return 3;
    return std::isdigit(static_cast<unsigned char>(kind)) ? std::min(rest.find_first_not_of("0123456789", 2), rest.size()) : 2;
}

// The longest text that is part of every match of a rewritten pattern. It stands outside of all groups.
std::string required_text(std::string_view pattern) {
    std::string longest;
    std::string text;
    auto finish = [&] {
        if (text.size() > longest.size()) longest = text;
        text.clear();
    };
    for (size_t i = 0; i < pattern.size();) {
        const char c = pattern[i];
        const bool escape = c == '\\' && std::isalnum(static_cast<unsigned char>(pattern[i + 1]));
        if (c == '|') return "";
        if (has("*?{", c)) {  // may stand for zero times
            const bool at_least_once = c == '{' && pattern[i + 1] != '0';
            while (!at_least_once && !text.empty()) {
                const bool first_byte = (static_cast<unsigned char>(text.back()) & 0xC0) != 0x80;
                text.pop_back();
                if (first_byte) break;
            }
            finish();
            i = c == '{' ? pattern.find('}', i) + 1 : i + 1;
        } else if (escape || has("^$.+([", c)) {
            finish();
            i = escape ? i + escape_length(pattern.substr(i)) : has("([", c) ? skip_group(pattern, i) : i + 1;
        } else {
            if (c == '\\') ++i;
            text += pattern[i++];
        }
    }
    finish();
    // Broken bytes in a text are searched as U+FFFD.
    return longest.find("\xEF\xBF\xBD") == std::string::npos ? longest : "";
}

int64_t clock_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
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

    constexpr size_t kMaxMemory = 256 * 1024 * 1024;
    rt_ = new_js_runtime(kMaxMemory);
    ctx_ = rt_ ? JS_NewContextRaw(rt_) : nullptr;
    if (!ctx_) return Status::Err("out of memory");
    JS_SetMaxStackSize(rt_, stack_for_script(JS_DEFAULT_STACK_SIZE));  // for groups within groups
    int length = 0;
    char problem[128]{};
    code_ = lre_compile(&length, problem, sizeof(problem), rewritten.c_str(), rewritten.size(),
                        LRE_FLAG_UNICODE | (ignore_case ? LRE_FLAG_IGNORECASE : 0), ctx_);
    if (!code_) return Status::Err(problem);
    state_.resize(static_cast<size_t>(lre_get_alloc_count(code_)));
    if (!ignore_case) required_ = text_regex_detail::required_text(rewritten);
    JS_SetMemoryLimit(rt_, kMaxMemory);  // enough here, because no script runs, and lre_exec() copes with every refusal
    JS_SetInterruptHandler(rt_, poll, this);
    return Status::Ok();
}

// The engine calls this after every few thousand steps.
int TextRegex::poll(JSContext*, void* self) {
    TextRegex& regex = *static_cast<TextRegex*>(self);
    const int64_t now = text_regex_detail::clock_ms();
    if (regex.deadline_ms_ == 0) regex.deadline_ms_ = now + regex.max_ms;
    if (now >= regex.deadline_ms_) regex.end_ = End::GaveUp;
    if (regex.should_stop && regex.should_stop()) regex.end_ = End::Stopped;
    return regex.end_ != End::Complete;
}

std::optional<TextRegex::Match> TextRegex::find(std::string_view text) {
    end_ = End::Complete;
    deadline_ms_ = 0;
    if (!required_.empty() && text.find(required_) == std::string_view::npos) return std::nullopt;
    // The engine takes characters of one byte or UTF-16.
    const bool ascii = std::none_of(text.begin(), text.end(), [](char c) { return static_cast<unsigned char>(c) >= 0x80; });
    const std::u16string wide = ascii ? u"" : utf8_to_utf16(text);
    const uint8_t* start = ascii ? reinterpret_cast<const uint8_t*>(text.data()) : reinterpret_cast<const uint8_t*>(wide.data());
    const int result = lre_exec(state_.data(), code_, start, 0, static_cast<int>(ascii ? text.size() : wide.size()), ascii ? 0 : 1, ctx_);
    if (result < 0 && end_ == End::Complete) end_ = End::GaveUp;  // too little memory
    if (result != 1) return std::nullopt;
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
