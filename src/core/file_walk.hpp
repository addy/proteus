#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace proteus {

struct FileWalkOptions {
    std::string workspace;  // its .gitignore counts for all folders in it, also if it has no repository
    size_t max_files = 200000;
    int max_depth = 64;
    int64_t deadline_ms = 0;  // as unix_now_ms() counts; 0 for none
    std::function<bool()> should_cancel;
    bool links_to_files = false;  // also visit symbolic links that lead to a file
    bool require_rules = false;   // leave out a folder if its .gitignore can't be read
    bool everything = false;      // also what git ignores, and .git itself

    // Files that the caller has no interest in. The report says nothing about them.
    std::function<bool(const std::string& rel)> relevant;
    // Files and folders to pass over for a reason of the caller, who also has to report them.
    std::function<bool(const std::string& rel, bool is_folder)> skip;
    // Called for each symbolic link and junction that the walk doesn't follow.
    std::function<void(const std::string& rel)> link;
    // Whether the report may tell the name of an ignored folder.
    std::function<bool(const std::string& rel)> may_name;
};

// How far a walk got, and what it left out.
struct FileWalkReport {
    enum class End { Complete, TooManyFiles, OutOfTime, Cancelled, Stopped };
    End end = End::Complete;
    size_t files = 0;  // looked at, also those that weren't relevant
    size_t ignored_files = 0;
    std::map<std::string, size_t> ignored_folders;  // how many there are of each name, or of "" without one
    size_t links = 0;                               // symbolic links that weren't followed
    size_t unreadable_folders = 0;
    size_t unreadable_rules = 0;  // .gitignore files that are too large, or links
    size_t too_deep = 0;  // folders below max_depth
};

// Visits the files below a folder, sorted by name. `folder` is an absolute path with forward slashes, and
// `rel` the path below it. The walk ends when `visit` returns false. It leaves out:
// - What git ignores. The .gitignore files count from the top of the repository down.
// - Folders that rarely hold anything written by hand, such as node_modules.
// - .git, which is the only thing that the report doesn't mention.
// What git tracks is never left out for these reasons. If `folder` itself is ignored, or in such a
// folder, somebody has asked for it by name. Then only .gitignore files in it count.
FileWalkReport walk_files(const std::string& folder, const FileWalkOptions& options,
                          const std::function<bool(const std::string& rel)>& visit);

// For messages: "1 file", "2 files".
std::string number_of(size_t n, std::string_view one, std::string_view many);

// What the walk ignored, for messages: "3 ignored folders (.venv, dist, target)", "1 ignored file".
std::vector<std::string> ignored_in_words(const FileWalkReport& report);

// Such as "a, b, c, …", with at most `max` names.
std::string some_names(const std::vector<std::string>& names, size_t max);

// True for names such as photo.png, whose content is never text.
bool has_binary_extension(std::string_view name);

}  // namespace proteus
