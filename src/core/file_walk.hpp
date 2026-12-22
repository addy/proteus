#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <string_view>

namespace proteus {

struct FileWalkOptions {
    size_t max_files = 200000;
    int max_depth = 64;
    int64_t deadline_ms = 0;  // as unix_now_ms() counts; 0 for none
    std::function<bool()> should_cancel;
    bool links_to_files = false;  // also visit symbolic links that lead to a file

    // Files that the caller has no interest in. The report says nothing about them.
    std::function<bool(const std::string& rel)> relevant;
    // Files and folders to pass over for a reason of the caller, who also has to report them.
    std::function<bool(const std::string& rel, bool is_folder)> skip;
};

// How far a walk got, and what it left out.
struct FileWalkReport {
    enum class End { Complete, TooManyFiles, OutOfTime, Cancelled, Stopped };
    End end = End::Complete;
    size_t files = 0;  // looked at, also those that weren't relevant
    size_t ignored_files = 0;
    std::map<std::string, size_t> ignored_folders;  // how many there are of each name
    size_t links = 0;                               // symbolic links that weren't followed
    size_t unreadable_folders = 0;
    size_t too_deep = 0;  // folders below max_depth
};

// Visits the files below a folder, sorted by name. Leaves out what .gitignore names, and folders that
// rarely hold anything written by hand, such as node_modules. `rel` is the path below the folder. The
// walk ends when `visit` returns false.
FileWalkReport walk_files(const std::string& folder, const FileWalkOptions& options,
                          const std::function<bool(const std::string& rel)>& visit);

// True for names such as photo.png, whose content is never text.
bool has_binary_extension(std::string_view name);

}  // namespace proteus
