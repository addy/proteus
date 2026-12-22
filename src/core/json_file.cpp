#include "core/json_file.hpp"

#include "core/json_compact.hpp"
#include "core/result.hpp"
#include "core/utf8.hpp"

#include <utility>

namespace proteus {

namespace {

// yyjson has good words for most mistakes. For these it only says what it has found, not what to do.
std::string json_file_reason(const yyjson_read_err& err, std::string_view text) {
    const auto at = [&](size_t pos) { return pos < text.size() ? text[pos] : '\0'; };
    const char here = at(err.pos), next = at(err.pos + 1);
    if (err.code == YYJSON_READ_ERROR_INVALID_STRING) {
        if (here == '\\') return "a backslash in a text has to be written twice";
        if (here == '\r' || here == '\n') return "the text has no quote at its end";
    } else if (here == '#' || (here == '/' && (next == '/' || next == '*'))) {
        return "JSON has no comments";
    }
    return err.msg;
}

}  // namespace

std::string json_file_text(std::string_view raw) {
    std::string text(raw);
    if (has_utf16_bom(text)) text = to_valid_utf8(std::move(text));
    if (text.starts_with("\xEF\xBB\xBF")) text.erase(0, 3);
    return text;
}

JsonFile::JsonFile(std::string name, std::string_view raw)
    : name_(std::move(name)), text_(json_file_text(raw)), buffer_(text_ + std::string(YYJSON_PADDING_SIZE, '\0')) {
    if (trim(text_).empty()) {
        problem_ = name_ + ": the file is empty";
        return;
    }
    yyjson_read_err err{};
    doc_ = yyjson_read_opts(buffer_.data(), text_.size(), YYJSON_READ_INSITU, nullptr, &err);
    if (!doc_) {
        problem_ = place_at(err.pos) + ": " + json_file_reason(err, text_);
    } else if (!yyjson_is_obj(yyjson_doc_get_root(doc_))) {
        problem_ = name_ + ": it has to be one object, from { to }";
    } else {
        root_ = yyjson_doc_get_root(doc_);
    }
}

JsonFile::~JsonFile() { yyjson_doc_free(doc_); }

std::string JsonFile::place(yyjson_val* string) const {
    // yyjson changes a text where it stands, so it still starts after its quote.
    const char* start = yyjson_get_str(string);
    const bool here = start > buffer_.data() && start <= buffer_.data() + text_.size();
    return here ? place_at(static_cast<size_t>(start - buffer_.data()) - 1) : name_;
}

std::string JsonFile::place_at(size_t at) const {
    size_t line = 1, column = 1;
    (void)yyjson_locate_pos(text_.data(), text_.size(), at, &line, &column, nullptr);
    return name_ + ", line " + std::to_string(line) + ", column " + std::to_string(column);
}

}  // namespace proteus
