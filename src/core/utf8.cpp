#include "core/utf8.hpp"

#include <algorithm>
#include <cstdint>
#include <utility>

namespace proteus {

namespace {

constexpr std::string_view kUtf8Replacement = "\xEF\xBF\xBD";  // U+FFFD

// The length of the character at `pos`, or 0 if the bytes there aren't valid UTF-8 (RFC 3629).
size_t utf8_char_length(std::string_view text, size_t pos) {
    auto byte = [&](size_t offset) -> unsigned {
        return pos + offset < text.size() ? static_cast<unsigned char>(text[pos + offset]) : 0u;
    };
    auto continues = [&](size_t offset) { return (byte(offset) & 0xC0u) == 0x80u; };
    const unsigned lead = byte(0);
    if (lead < 0x80) return 1;
    if (lead < 0xC2 || lead > 0xF4 || !continues(1)) return 0;
    if (lead < 0xE0) return 2;
    // Overlong forms, surrogates and values above U+10FFFF show in the second byte.
    if (lead == 0xE0 && byte(1) < 0xA0) return 0;
    if (lead == 0xED && byte(1) > 0x9F) return 0;
    if (lead == 0xF0 && byte(1) < 0x90) return 0;
    if (lead == 0xF4 && byte(1) > 0x8F) return 0;
    if (!continues(2)) return 0;
    if (lead < 0xF0) return 3;
    return continues(3) ? 4 : 0;
}

void utf8_append(std::string& out, uint32_t cp) {
    if (cp < 0x80) {
        out += static_cast<char>(cp);
    } else if (cp < 0x800) {
        out += static_cast<char>(0xC0 | (cp >> 6));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    } else if (cp < 0x10000) {
        out += static_cast<char>(0xE0 | (cp >> 12));
        out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    } else {
        out += static_cast<char>(0xF0 | (cp >> 18));
        out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
        out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    }
}

bool starts_utf8_character(char c) { return (static_cast<unsigned char>(c) & 0xC0u) != 0x80u; }

bool is_high_surrogate(uint32_t unit) { return unit >= 0xD800 && unit < 0xDC00; }
bool is_low_surrogate(uint32_t unit) { return unit >= 0xDC00 && unit < 0xE000; }

std::string utf16_bytes_to_utf8(std::string_view raw, bool big_endian, size_t& replaced) {
    auto unit_at = [&](size_t i) -> uint32_t {
        uint32_t a = static_cast<unsigned char>(raw[i]);
        uint32_t b = static_cast<unsigned char>(raw[i + 1]);
        return big_endian ? (a << 8 | b) : (b << 8 | a);
    };
    std::string out;
    out.reserve(raw.size() / 2 + raw.size() / 8);
    for (size_t i = 0; i < raw.size(); i += 2) {
        uint32_t unit = i + 1 < raw.size() ? unit_at(i) : 0xD800;  // half a unit at the end
        if (is_high_surrogate(unit) && i + 3 < raw.size() && is_low_surrogate(unit_at(i + 2))) {
            unit = 0x10000 + ((unit - 0xD800) << 10) + (unit_at(i + 2) - 0xDC00);
            i += 2;
        } else if (is_high_surrogate(unit) || is_low_surrogate(unit)) {
            unit = 0xFFFD;
            ++replaced;
        }
        utf8_append(out, unit);
    }
    return out;
}

// Reads the four hex digits of a \uXXXX escape.
bool parse_escape_unit(std::string_view json, size_t pos, uint32_t& unit) {
    if (pos + 4 > json.size()) return false;
    unit = 0;
    for (char c : json.substr(pos, 4)) {
        uint32_t digit = 0;
        if (c >= '0' && c <= '9') digit = static_cast<uint32_t>(c - '0');
        else if (c >= 'a' && c <= 'f') digit = static_cast<uint32_t>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') digit = static_cast<uint32_t>(c - 'A' + 10);
        else return false;
        unit = unit << 4 | digit;
    }
    return true;
}

}  // namespace

std::string to_valid_utf8(std::string text, size_t* replaced) {
    size_t bad = 0;
    if (has_utf16_bom(text)) {
        text = utf16_bytes_to_utf8(std::string_view(text).substr(2), text.starts_with('\xFE'), bad);
    }

    auto char_length = [&](size_t at) { return text[at] == '\0' ? 0 : utf8_char_length(text, at); };
    size_t pos = 0;
    for (size_t len = 0; pos < text.size() && (len = char_length(pos)) != 0;) pos += len;
    if (pos < text.size()) {
        std::string out(text, 0, pos);
        out.reserve(text.size() + 64);
        while (pos < text.size()) {
            size_t len = char_length(pos);
            if (len == 0) {
                out += kUtf8Replacement;
                ++bad;
                ++pos;
            } else {
                out.append(text, pos, len);
                pos += len;
            }
        }
        text = std::move(out);
    }
    if (replaced) *replaced = bad;
    return text;
}

std::string clean_json_text(std::string json) {
    json = to_valid_utf8(std::move(json));
    // Backslashes occur only inside strings, so there is no need to track where strings begin.
    size_t pos = json.find('\\');
    while (pos != std::string::npos) {
        uint32_t unit = 0, low = 0;
        if (json.compare(pos, 2, "\\u") != 0 || !parse_escape_unit(json, pos + 2, unit)) {
            pos += 2;
        } else if (is_high_surrogate(unit) && json.compare(pos + 6, 2, "\\u") == 0 &&
                   parse_escape_unit(json, pos + 8, low) && is_low_surrogate(low)) {
            pos += 12;
        } else {
            if (unit == 0 || is_high_surrogate(unit) || is_low_surrogate(unit)) {
                json.replace(pos + 2, 4, "fffd");
            }
            pos += 6;
        }
        pos = json.find('\\', pos);
    }
    return json;
}

std::u16string utf8_to_utf16(std::string_view text) {
    std::u16string out;
    out.reserve(text.size());
    for (size_t pos = 0; pos < text.size();) {
        const char32_t c = utf8_next(text, pos);
        if (c >= 0x10000) {
            out += static_cast<char16_t>(0xD800 + ((c - 0x10000) >> 10));
            out += static_cast<char16_t>(0xDC00 + ((c - 0x10000) & 0x3FF));
        } else {
            out += static_cast<char16_t>(c);
        }
    }
    return out;
}

std::string utf16_to_utf8(std::u16string_view text) {
    std::string bytes;
    bytes.reserve(text.size() * 2);
    for (char16_t unit : text) {
        bytes += static_cast<char>(unit & 0xFF);
        bytes += static_cast<char>(unit >> 8);
    }
    size_t replaced = 0;
    return utf16_bytes_to_utf8(bytes, /*big_endian=*/false, replaced);
}

bool has_utf16_bom(std::string_view text) {
    return text.starts_with("\xFF\xFE") || text.starts_with("\xFE\xFF");
}

char32_t utf8_next(std::string_view text, size_t& pos) {
    const size_t length = utf8_char_length(text, pos);
    if (length == 0) {
        ++pos;
        return 0xFFFD;
    }
    const auto byte = [&](size_t offset) -> uint32_t { return static_cast<unsigned char>(text[pos + offset]); };
    uint32_t character = length == 1 ? byte(0) : byte(0) & (0x7Fu >> length);
    for (size_t i = 1; i < length; ++i) character = character << 6 | (byte(i) & 0x3Fu);
    pos += length;
    return character;
}

size_t utf8_count(std::string_view text) {
    return static_cast<size_t>(std::count_if(text.begin(), text.end(), starts_utf8_character));
}

size_t utf8_forward(std::string_view text, size_t pos, size_t characters) {
    for (; pos < text.size(); ++pos) {
        if (starts_utf8_character(text[pos]) && characters-- == 0) break;
    }
    return pos;
}

size_t utf8_back(std::string_view text, size_t pos, size_t characters) {
    while (pos > 0 && characters > 0) {
        if (starts_utf8_character(text[--pos])) --characters;
    }
    return pos;
}

size_t utf8_complete_length(std::string_view text) {
    for (size_t back = 1; back <= 3 && back <= text.size(); ++back) {
        const unsigned lead = static_cast<unsigned char>(text[text.size() - back]);
        if ((lead & 0xC0u) == 0x80u) continue;
        const size_t len = lead >= 0xF0 ? 4 : lead >= 0xE0 ? 3 : lead >= 0xC0 ? 2 : 1;
        return len > back ? text.size() - back : text.size();
    }
    return text.size();
}

size_t utf8_broken_start(std::string_view text) {
    size_t n = 0;
    while (n < 3 && n < text.size() && (static_cast<unsigned char>(text[n]) & 0xC0u) == 0x80u) ++n;
    return n;
}

std::string_view utf8_prefix(std::string_view text, size_t max_bytes) {
    if (text.size() <= max_bytes) return text;
    text = text.substr(0, max_bytes);
    return text.substr(0, utf8_complete_length(text));
}

std::string_view utf8_suffix(std::string_view text, size_t max_bytes) {
    if (text.size() <= max_bytes) return text;
    text = text.substr(text.size() - max_bytes);
    return text.substr(utf8_broken_start(text));
}

}  // namespace proteus
