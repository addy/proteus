#include "core/json_file.hpp"

#include "core/json_compact.hpp"
#include "core/result.hpp"
#include "core/utf8.hpp"
#include "core/version.hpp"
#include "security/project_trust.hpp"

#include <algorithm>
#include <cctype>
#include <set>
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

std::string JsonFile::unknown(yyjson_val* name, const char* kind, const std::vector<std::string>& names) const {
    const std::string typed = yyjson_get_str(name), meant = did_you_mean(typed, names);
    return place(name) + ": Proteus " + kVersion + " has no " + kind + " " + (meant.empty() ? "with this name" : "\"" + printable_line(typed) + "\"") + "." + meant;
}

std::string JsonFile::place_at(size_t at) const {
    size_t line = 1, column = 1;
    (void)yyjson_locate_pos(text_.data(), text_.size(), at, &line, &column, nullptr);
    return name_ + ", line " + std::to_string(line) + ", column " + std::to_string(column);
}

bool may_be_key(std::string_view name) {
    const auto any = [&](int (*is)(int)) { return std::any_of(name.begin(), name.end(), [&](unsigned char c) { return is(c) != 0; }); };
    const bool plain = std::all_of(name.begin(), name.end(), [](unsigned char c) { return std::isalnum(c) || c == '_' || c == '-' || c == '.'; });
    return !plain || (name.size() >= 20 && any(std::islower) && any(std::isdigit));
}

bool is_note(yyjson_val* name) {
    const char* text = yyjson_get_str(name);
    return !text || !std::isalpha(static_cast<unsigned char>(*text));
}

yyjson_val* JsonSettings::any(const char* name) {
    names_.push_back(name);
    size_t i = 0, n = 0;
    yyjson_val* key = nullptr;
    yyjson_val* value = nullptr;
    yyjson_obj_foreach(object_, i, n, key, value) {
        if (!yyjson_equals_str(key, name) || (null_is_unset_ && yyjson_is_null(value))) continue;
        key_ = key;
        used_.insert(name);
        return value;
    }
    return nullptr;
}

void JsonSettings::report(const std::string& what) {
    const std::string name = free_names_ ? "this entry" : "\"" + std::string(yyjson_get_str(key_)) + "\"";
    mistakes_.push_back(file_.place(key_) + ": " + name + " " + what);
}

void JsonSettings::wrong(const std::string& what) {
    report(what);
    used_.erase(yyjson_get_str(key_));
}

bool JsonSettings::text(const char* name, std::string& value) {
    yyjson_val* found = any(name);
    if (yyjson_is_str(found)) value = yyjson_get_str(found);
    else if (found) wrong("has to be a text in quotes.");
    return yyjson_is_str(found);
}

bool JsonSettings::flag(const char* name, bool& value) {
    yyjson_val* found = any(name);
    if (yyjson_is_bool(found)) value = yyjson_get_bool(found);
    else if (found) wrong(std::string("has to be true or false") + (yyjson_is_str(found) ? ", without quotes." : "."));
    return yyjson_is_bool(found);
}

bool JsonSettings::choice(const char* name, std::string& value, const Choices& choices) {
    std::string typed;
    if (!text(name, typed)) return false;
    const std::string word = choices.find(typed);
    if (word.empty() && !trim(typed).empty()) {
        wrong("can be " + list_words(choices.words) + "." + did_you_mean(trim(typed), choices.words));
        return false;
    }
    value = word;
    return true;
}

std::optional<int64_t> JsonSettings::number(const char* name, int64_t least, int64_t most) {
    yyjson_val* found = any(name);
    if (!found) return std::nullopt;
    const bool too_high = yyjson_is_uint(found) && yyjson_get_uint(found) > static_cast<uint64_t>(most);
    if (yyjson_is_int(found) && !too_high && yyjson_get_sint(found) >= least) return yyjson_get_sint(found);
    wrong("has to be a whole number" + (most < INT32_MAX || too_high ? " from " + std::to_string(least) + " to " + std::to_string(most)
                                                                     : ", at least " + std::to_string(least)) +
          (yyjson_is_str(found) ? ", without quotes." : "."));
    return std::nullopt;
}

std::optional<std::vector<std::string>> JsonSettings::texts(const char* name) {
    yyjson_val* found = any(name);
    if (!found) return std::nullopt;
    std::vector<std::string> out;
    size_t i = 0, n = 0;
    yyjson_val* value = nullptr;
    yyjson_arr_foreach(found, i, n, value) {
        if (yyjson_is_str(value)) out.emplace_back(yyjson_get_str(value));
    }
    if (yyjson_is_arr(found) && out.size() == yyjson_arr_size(found)) return out;
    wrong("has to be a list of texts, from [ to ].");
    return std::nullopt;
}

void JsonSettings::named_texts(const char* name, std::map<std::string, std::string>& values) {
    JsonSettings inside(file_, object(name), mistakes_, true, true);
    size_t i = 0, n = 0;
    yyjson_val* key = nullptr;
    yyjson_val* value = nullptr;
    yyjson_obj_foreach(inside.object_, i, n, key, value) {
        std::string text;
        if (inside.text(yyjson_get_str(key), text)) values[yyjson_get_str(key)] = std::move(text);
    }
    inside.check_names();
}

yyjson_val* JsonSettings::object(const char* name) {
    yyjson_val* found = any(name);
    if (found && !yyjson_is_obj(found)) wrong("has to be an object, from { to }.");
    return yyjson_is_obj(found) ? found : nullptr;
}

void JsonSettings::check_names(const std::map<std::string, std::string>& hints) {
    std::set<std::string> seen;
    size_t i = 0, n = 0;
    yyjson_val* key = nullptr;
    yyjson_val* value = nullptr;
    yyjson_obj_foreach(object_, i, n, key, value) {
        const std::string name = yyjson_get_str(key);
        key_ = key;
        if (std::find(names_.begin(), names_.end(), name) != names_.end()) {
            const bool counts = !null_is_unset_ || !yyjson_is_null(value);
            if (counts && !seen.insert(name).second) report("is here twice, and only the first one counts.");
        } else if (const auto hint = hints.find(name); hint != hints.end()) {
            report(hint->second);
        } else if (!is_note(key)) {
            mistakes_.push_back(file_.unknown(key, "setting", names_));
        }
    }
}

}  // namespace proteus
