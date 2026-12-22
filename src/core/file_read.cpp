#include "core/file_read.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace proteus {

Result<std::string> read_regular_file(const std::string& path, size_t max_bytes, bool follow_link) {
    using R = Result<std::string>;
    // Asks before it opens the file: just to open a named pipe can already take forever.
    struct stat st {};
    if ((follow_link ? stat(path.c_str(), &st) : lstat(path.c_str(), &st)) != 0) return R::Err(std::strerror(errno), errno);
    if (!S_ISREG(st.st_mode)) return R::Err("not a regular file");
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | (follow_link ? 0 : O_NOFOLLOW));
    if (fd < 0) return R::Err(std::strerror(errno), errno);

    std::string data;
    data.reserve(std::min(static_cast<size_t>(st.st_size), max_bytes));
    char buf[16384];
    ssize_t n = 0;
    while (data.size() <= max_bytes && ((n = read(fd, buf, sizeof(buf))) > 0 || (n < 0 && errno == EINTR))) {
        if (n > 0) data.append(buf, static_cast<size_t>(n));
    }
    const int error = n < 0 ? errno : 0;
    close(fd);
    if (error != 0) return R::Err(std::strerror(error), error);
    if (data.size() > max_bytes) return R::Err("larger than " + std::to_string(max_bytes) + " bytes");
    return R::Ok(std::move(data));
}

}  // namespace proteus
