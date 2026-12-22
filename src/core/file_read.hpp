#pragma once

#include "core/result.hpp"

#include <cstddef>
#include <memory>
#include <string>

// Both of these read only regular files, because a named pipe or a device may never end. The code of an
// error is errno, EISDIR for a folder, and -1 for a device and the like or a file that is too large.

namespace proteus {

// Reads a whole file. More than `max_bytes` are an error.
Result<std::string> read_regular_file(const std::string& path, size_t max_bytes, bool follow_link = true);

// Reads a file part by part, so that a large one doesn't have to fit into memory.
class LineReader {
public:
    static Result<std::unique_ptr<LineReader>> open(const std::string& path);
    LineReader(const LineReader&) = delete;
    LineReader& operator=(const LineReader&) = delete;
    ~LineReader();

    // Appends the next part to `text`: whole lines, about `bytes` long. Only a line of more than 64 MiB
    // comes in several parts.
    Status read(std::string& text, size_t bytes);
    bool at_end() const { return at_end_; }

    // The size when the file was opened. 0 for files that the system makes up, such as those in /proc.
    size_t size() const { return size_; }

private:
    LineReader(int fd, size_t size) : fd_(fd), size_(size) {}

    const int fd_;
    const size_t size_;
    size_t done_ = 0;
    bool at_end_ = false;
    std::string rest_;  // was read, and comes with the next part because its line isn't complete
};

}  // namespace proteus
