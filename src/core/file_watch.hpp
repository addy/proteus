#pragma once

#include "core/file_walk.hpp"
#include "core/glob_pattern.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// What a file watcher looks at, and what has changed between two looks.

namespace proteus {

// For one look.
struct FileWatchLimits {
    size_t max_files = 200000;
    int64_t max_ms = 10000;
};

struct FileChanges {
    std::vector<std::string> created;
    std::vector<std::string> modified;
    std::vector<std::string> deleted;
    size_t count() const { return created.size() + modified.size() + deleted.size(); }
};

// The files that a watcher knows.
class WatchedFiles {
public:
    // Takes over what a later look has found, and returns what has changed since the last one.
    FileChanges update(WatchedFiles now);

    bool cancelled() const { return walk_.end == FileWalkReport::End::Cancelled; }

    // Such as "watching 12 files" or "watching 200000 files, and there are more".
    std::string status() const;
    // Which files aren't watched, and why. Empty if there are none.
    std::string notes() const;

private:
    friend class FileWatch;
    struct File {
        std::string name;
        int64_t size = 0;
        int64_t mtime_ns = 0;
        uint64_t ino = 0;
    };
    bool covers(std::string_view name) const;

    std::vector<File> files_;           // in the order of the walk
    std::optional<std::string> until_;  // set if there are more files: how far down the list everything is known
    bool exists_ = true;
    FileWalkReport walk_;
    FileWatchLimits limits_;
};

// A file, or all files below a folder that fit a pattern. What a walk leaves out isn't watched: what git
// ignores, and links to folders.
class FileWatch {
public:
    // `path` and `workspace` are absolute. The pattern is one for FileFilter.
    FileWatch(std::string path, const std::string& pattern, const std::string& workspace, FileWatchLimits limits = {});

    bool valid() const { return filter_.valid(); }
    const std::string& path() const { return path_; }

    // Looks at every file. This changes nothing here, so several threads can do it at the same time.
    WatchedFiles look(const std::function<bool()>& should_cancel) const;

private:
    std::string workspace_;
    std::string path_;
    std::string shown_;  // as seen from the workspace
    FileFilter filter_;
    FileWatchLimits limits_;
};

}  // namespace proteus
