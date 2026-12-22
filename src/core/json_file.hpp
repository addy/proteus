#pragma once

#include <string>
#include <string_view>

struct yyjson_doc;
struct yyjson_val;

namespace proteus {

// The text of a JSON file. Some Windows programs save it with a byte order mark or as UTF-16.
std::string json_file_text(std::string_view raw);

// A JSON file that people write by hand, such as config.json. All of it has to be in one object.
//
// What this says about a mistake never quotes the file, because there can be keys in it.
class JsonFile {
public:
    // `name` is what messages call the file.
    JsonFile(std::string name, std::string_view raw);
    ~JsonFile();
    JsonFile(const JsonFile&) = delete;
    JsonFile& operator=(const JsonFile&) = delete;

    // The object, or null if the file can't be read. Then problem() says where and why, such as
    // "config.json, line 3, column 14: trailing comma is not allowed".
    yyjson_val* root() const { return root_; }
    const std::string& problem() const { return problem_; }

    // Where a name or a text in the file is: "config.json, line 3, column 14".
    std::string place(yyjson_val* string) const;

private:
    std::string place_at(size_t at) const;

    std::string name_;
    std::string text_;
    std::string buffer_;  // the same text for yyjson, which leaves its strings in here
    yyjson_doc* doc_ = nullptr;
    yyjson_val* root_ = nullptr;
    std::string problem_;
};

}  // namespace proteus
