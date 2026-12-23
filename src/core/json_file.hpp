#pragma once

#include "core/typos.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

struct yyjson_doc;
struct yyjson_val;

namespace proteus {

// The text of a JSON file. Some Windows programs save it with a byte order mark or as UTF-16.
std::string json_file_text(std::string_view raw);

// A JSON file that people write by hand, such as config.json. All of it has to be in one object.
//
// What this says about a mistake never quotes the file, because there can be keys in it, also where a name belongs. It only
// repeats the names of settings, and names that are close to one.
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
    // The same, and that Proteus doesn't know the name of this setting, hook event or the like. If one of `names` is close,
    // it says which.
    std::string unknown(yyjson_val* name, const char* kind, const std::vector<std::string>& names) const;

private:
    std::string place_at(size_t at) const;

    std::string name_;
    std::string text_;
    std::string buffer_;  // the same text for yyjson, which leaves its strings in here
    yyjson_doc* doc_ = nullptr;
    yyjson_val* root_ = nullptr;
    std::string problem_;
};

// Whether somebody may have put a key where the name of a variable or a header belongs. Such a name is never shown.
bool may_be_key(std::string_view name);

// Names in a file that don't start with a letter, such as "$schema" or "//", are notes of the user and not settings.
bool is_note(yyjson_val* name);

// Reads the settings in one object of a JsonFile. What is wrong there goes to `mistakes`: values that can't be used, which
// count as not there, and names that no setting has.
class JsonSettings {
public:
    // A setting that is null isn't there either, or is a mistake, too, if `null_is_unset` is false. With `free_names`, anybody
    // can choose the names in the object, as those of providers.
    JsonSettings(const JsonFile& file, yyjson_val* object, std::vector<std::string>& mistakes, bool null_is_unset = true, bool free_names = false)
        : file_(file), object_(object), mistakes_(mistakes), null_is_unset_(null_is_unset), free_names_(free_names) {}

    // These change `value` and return true if the file has something that can be used.
    bool text(const char* name, std::string& value);
    bool flag(const char* name, bool& value);
    // An empty text is the same as none.
    bool choice(const char* name, std::string& value, const Choices& choices);
    std::optional<int64_t> number(const char* name, int64_t least, int64_t most);
    std::optional<std::vector<std::string>> texts(const char* name);
    // Adds the texts of an object with names that anybody can choose, such as HTTP headers.
    void named_texts(const char* name, std::map<std::string, std::string>& values);
    yyjson_val* object(const char* name);
    // Whatever the file has, or null.
    yyjson_val* any(const char* name);

    // Says what is wrong with the setting that was asked for last.
    void wrong(const std::string& what);

    // The names that were asked for.
    const std::vector<std::string>& names() const { return names_; }
    // Those of them that the file has, with something that can be used.
    const std::set<std::string>& used() const { return used_; }
    // Reports the other names, and settings that are there twice. `hints` says something better about a name than that there
    // is no such setting.
    void check_names(const std::map<std::string, std::string>& hints = {});

private:
    void report(const std::string& what);

    const JsonFile& file_;
    yyjson_val* object_;
    std::vector<std::string>& mistakes_;
    const bool null_is_unset_, free_names_;
    std::vector<std::string> names_;
    std::set<std::string> used_;
    yyjson_val* key_ = nullptr;
};

}  // namespace proteus
