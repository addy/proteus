#pragma once

#include "core/glob_pattern.hpp"

#include <optional>
#include <string>
#include <string_view>
#include <vector>

// What git says about files: which ones to ignore, and which ones it tracks. Put a path through
// fold_case() before asking about it.

namespace proteus {

// The rules in a .gitignore file.
class IgnoreRules {
public:
    explicit IgnoreRules(std::string_view content);

    // Whether to ignore a file or folder. No answer if none of the rules is about it. `path` starts in
    // the folder of the .gitignore file.
    std::optional<bool> ignore(std::string_view path, bool is_folder) const;

private:
    struct Rule {
        GlobPattern pattern;
        bool ignore;        // false for a rule with a ! in front
        bool folders_only;
        bool in_any_folder;  // compares only the name
    };
    std::vector<Rule> rules_;
};

// The files that git tracks, from the list that it calls the index.
class TrackedFiles {
public:
    // `top` is the folder that has .git in it. If the list can't be read, nothing counts as tracked.
    explicit TrackedFiles(const std::string& top);

    // Whether git tracks this file, or something in this folder. `path` starts in the top folder.
    bool has(std::string path) const;

private:
    std::vector<std::string> paths_;  // sorted
};

}  // namespace proteus
