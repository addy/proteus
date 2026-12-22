#pragma once

#include <cstddef>
#include <string>
#include <string_view>

// Files, commands, hooks and MCP servers can send any bytes, but JSON and the providers accept only
// valid UTF-8. So text from outside is cleaned where it enters, and is never cut inside a character.

namespace proteus {

// Makes `text` valid UTF-8. Text that starts with a UTF-16 byte order mark is converted; in all
// other text, each byte that isn't part of a character, and each NUL, becomes U+FFFD.
// `replaced` receives the number of replacements.
std::string to_valid_utf8(std::string text, size_t* replaced = nullptr);

// The same for JSON text, where an escape such as \ud83d can also stand for half a character.
std::string clean_json_text(std::string json);

// Whether `text` starts with a UTF-16 byte order mark.
bool has_utf16_bom(std::string_view text);

// Between valid UTF-8 and the UTF-16 of Windows. Half a character becomes U+FFFD.
std::u16string utf8_to_utf16(std::string_view text);
std::string utf16_to_utf8(std::u16string_view text);

// Reads the character at `pos`, which has to be inside `text`, and moves `pos` past it. A byte that
// isn't part of a character counts as U+FFFD.
char32_t utf8_next(std::string_view text, size_t& pos);

// How many characters `text` has, and the position `characters` after or before `pos`, or the end of
// `text` if there aren't as many.
size_t utf8_count(std::string_view text);
size_t utf8_forward(std::string_view text, size_t pos, size_t characters);
size_t utf8_back(std::string_view text, size_t pos, size_t characters);

// The length of `text` without the character that is cut off at its end, if there is one.
size_t utf8_complete_length(std::string_view text);
// The number of bytes at the start of `text` that belong to a character cut off there.
size_t utf8_broken_start(std::string_view text);

// The start or end of `text`: at most `max_bytes`, and only whole characters.
std::string_view utf8_prefix(std::string_view text, size_t max_bytes);
std::string_view utf8_suffix(std::string_view text, size_t max_bytes);

inline void utf8_truncate(std::string& text, size_t max_bytes) {
    text.resize(utf8_prefix(text, max_bytes).size());
}

}  // namespace proteus
