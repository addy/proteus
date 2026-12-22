#pragma once

#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace proteus {

enum class GlobStyle {
    Git,     // as in .gitignore
    Search,  // as typed for a search: see below
};

// A pattern for paths:
//   ?      one character
//   *      any characters
//   **/    any folders, also none; ** at the end stands for everything in a folder
//   [a-c]  one of these characters; [!a-c] and [^a-c] any other one
//   \      takes the next character as it is
// Only ** gets past a slash. In a search there is more:
//   {a,b}  a or b; {a} is the same as a
//   [id]   also stands for itself, because folders have such names
//   src/   everything in src
//
// Permission rules have a matcher of their own, glob_match(), so that a saved rule keeps its meaning.
class GlobPattern {
public:
    GlobPattern(std::string_view pattern, GlobStyle style);

    // False if there are more than 100 { or if they stand for more than 1,000 patterns. Such a pattern
    // matches nothing.
    bool valid() const { return valid_; }
    bool matches(std::string_view path) const;

private:
    struct Part {
        enum class Kind { Text, AnyCharacter, AnyText, AnyFolders, Everything, Set };
        Kind kind;
        std::string text;  // also for a set that can stand for itself
        std::vector<std::pair<char32_t, char32_t>> ranges;
        bool negated = false;
    };
    using Parts = std::vector<Part>;

    static Parts parse(std::string_view pattern, GlobStyle style);
    static bool matches(const Parts& parts, std::string_view path);

    bool valid_ = true;
    std::vector<Parts> alternatives_;
};

// A pattern compares exactly. On Windows and macOS, where A.TS and a.ts are the same file, this gives
// both the same form. It is for the pattern as well as for the paths.
std::string fold_case(std::string_view text);

// Turns an absolute pattern into one for paths below `folder`, if it leads there.
std::string pattern_below(const std::string& folder, std::string pattern);

// Which files a search or a watcher is about: a pattern for file names or, with a slash, for paths. With
// a ! in front it stands for all other files. An empty one stands for all files.
class FileFilter {
public:
    FileFilter(std::string pattern, const std::string& workspace);

    bool valid() const { return pattern_.valid(); }
    // `rel` is a path below the folder that is looked at, and `shown` the same file as seen from the workspace.
    bool fits(const std::string& rel, const std::string& shown) const;

private:
    bool active_;
    bool others_;
    GlobPattern pattern_{"", GlobStyle::Search};
};

}  // namespace proteus
