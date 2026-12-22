#include "core/file_read.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace proteus {
namespace file_read_detail {

constexpr size_t kMinBlock = 4096;
constexpr size_t kMaxBlock = 1024 * 1024;
constexpr size_t kMaxLine = 64 * 1024 * 1024;

// Returns a descriptor. Asks before it opens the file: just to open a named pipe can already take forever.
Result<int> open_regular(const std::string& path, bool follow_link, size_t& size) {
    using R = Result<int>;
    struct stat st {};
    if ((follow_link ? stat(path.c_str(), &st) : lstat(path.c_str(), &st)) != 0) return R::Err(std::strerror(errno), errno);
    if (S_ISDIR(st.st_mode)) return R::Err(std::strerror(EISDIR), EISDIR);
    if (!S_ISREG(st.st_mode)) return R::Err("not a regular file");
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | (follow_link ? 0 : O_NOFOLLOW));
    if (fd < 0) return R::Err(std::strerror(errno), errno);
    size = static_cast<size_t>(st.st_size);
    return R::Ok(fd);
}

// Appends up to `bytes` to `text` and returns how many, 0 at the end of the file, or -1.
ssize_t append(int fd, std::string& text, size_t bytes) {
    const size_t old = text.size();
    text.resize(old + bytes);
    ssize_t n = 0;
    do {
        n = read(fd, text.data() + old, bytes);
    } while (n < 0 && errno == EINTR);
    text.resize(old + static_cast<size_t>(std::max<ssize_t>(n, 0)));
    return n;
}

}  // namespace file_read_detail

Result<std::string> read_regular_file(const std::string& path, size_t max_bytes, bool follow_link) {
    namespace detail = file_read_detail;
    using R = Result<std::string>;
    size_t size = 0;
    const auto fd = detail::open_regular(path, follow_link, size);
    if (!fd.ok()) return R::Err(fd.error->message, fd.error->code);

    std::string data;
    data.reserve(std::min(size, max_bytes) + detail::kMinBlock);
    ssize_t n = 1;
    while (n > 0 && data.size() <= max_bytes) {
        const size_t left = size > data.size() ? size - data.size() + 1 : 0;
        n = detail::append(*fd.value, data, std::clamp(left, detail::kMinBlock, detail::kMaxBlock));
    }
    const int error = n < 0 ? errno : 0;
    close(*fd.value);
    if (error != 0) return R::Err(std::strerror(error), error);
    if (data.size() > max_bytes) return R::Err("larger than " + std::to_string(max_bytes) + " bytes");
    return R::Ok(std::move(data));
}

Result<std::unique_ptr<LineReader>> LineReader::open(const std::string& path) {
    using R = Result<std::unique_ptr<LineReader>>;
    size_t size = 0;
    const auto fd = file_read_detail::open_regular(path, true, size);
    if (!fd.ok()) return R::Err(fd.error->message, fd.error->code);
    return R::Ok(std::unique_ptr<LineReader>(new LineReader(*fd.value, size)));
}

LineReader::~LineReader() { close(fd_); }

Status LineReader::read(std::string& text, size_t bytes) {
    namespace detail = file_read_detail;
    const size_t start = text.size();
    size_t left = size_ > done_ ? size_ - done_ : 0;
    text.reserve(start + rest_.size() + std::min(left, bytes + detail::kMaxBlock) + detail::kMinBlock);
    text += rest_;
    rest_.clear();
    size_t lines_end = start;  // the end of the last complete line
    size_t checked = start;    // line breaks before this are known
    while (!at_end_) {
        const size_t line_break = std::string_view(text).substr(checked).rfind('\n');
        if (line_break != std::string_view::npos) lines_end = checked + line_break + 1;
        checked = text.size();
        const size_t length = text.size() - start;
        if (length > bytes && (lines_end > start || length > detail::kMaxLine)) break;

        left = size_ > done_ ? size_ - done_ + 1 : 0;
        const ssize_t n = detail::append(fd_, text, std::clamp(left, detail::kMinBlock, detail::kMaxBlock));
        if (n < 0) return Status::Err(std::strerror(errno), errno);
        done_ += static_cast<size_t>(n);
        at_end_ = n == 0;
    }
    if (!at_end_ && lines_end > start) {
        rest_ = text.substr(lines_end);
        text.resize(lines_end);
    }
    return Status::Ok();
}

}  // namespace proteus
