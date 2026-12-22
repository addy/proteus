#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

// Models write \n at the end of a line and leave out the byte order mark. These helpers put their
// changes into a file without changing the rest of it.

namespace proteus {

struct TextEdit {
    size_t start = 0;  // offsets into EditableText::text()
    size_t end = 0;
    std::string replacement;
};

// The content of a text file, to look things up in and to change.
class EditableText {
public:
    explicit EditableText(std::string_view content);

    // The text with \n for \r\n and without a byte order mark.
    const std::string& text() const { return text_; }
    // A part of a text as the model wrote it, brought into the same form.
    std::string normalize(std::string_view part) const;

    // The new content of the file. The edits must be sorted and must not overlap. Lines keep their
    // ending, also inside an edit that repeats them. New lines get the file's most common ending.
    std::string apply(const std::vector<TextEdit>& edits) const;

private:
    std::string_view content_;
    bool has_bom_ = false;
    std::string text_;
};

// For a file that gets entirely new content: `content` with the line endings and the byte order mark
// of `previous`. Content that has \r\n itself keeps its own line endings. `kept` says what was taken
// over, such as "CRLF line endings", and is empty if `content` is returned as it is.
std::string keep_text_format(std::string_view previous, std::string content, std::string& kept);

// True if there is a null byte near the start, as in images and programs.
bool looks_binary(std::string_view data);

}  // namespace proteus
