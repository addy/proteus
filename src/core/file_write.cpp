#include "core/file_write.hpp"

#include "core/process_util.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

namespace proteus {
namespace file_write_detail {

// These functions return 0 or an errno value.

// `written` receives the number of bytes that were written, also after an error.
int write_at(int fd, std::string_view data, size_t offset, size_t* written = nullptr) {
    size_t done = 0;
    int err = 0;
    while (!err && done < data.size()) {
        ssize_t n = pwrite(fd, data.data() + done, data.size() - done, static_cast<off_t>(offset + done));
        if (n > 0) done += static_cast<size_t>(n);
        else if (n == 0) err = EIO;
        else if (errno != EINTR) err = errno;
    }
    if (written) *written = done;
    return err;
}

int read_all(int fd, std::string& out) {
    char buf[16384];
    while (true) {
        ssize_t n = pread(fd, buf, sizeof(buf), static_cast<off_t>(out.size()));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return n < 0 ? errno : 0;
        out.append(buf, static_cast<size_t>(n));
    }
}

std::string folder_of(const std::string& path) {
    size_t slash = path.rfind('/');
    return slash == std::string::npos ? "" : path.substr(0, slash + 1);
}

// Replaces `path` with the file that it leads to, which doesn't have to exist. `followed` is false for
// a link that only the system can follow:
// - One that can't be read. Windows has such links for files that are stored in a special way.
// - One with ".." on Windows. That counts from the target of a symbolic link to a folder, but from the
//   place of a junction.
int follow_links(std::string& path, bool& followed) {
    for (int links = 0; links < 40; ++links) {
        struct stat st {};
        followed = true;
        if (lstat(path.c_str(), &st) != 0 || !S_ISLNK(st.st_mode)) return 0;
        char target[4096];
        const ssize_t n = readlink(path.c_str(), target, sizeof(target));
        const std::string next(target, n > 0 ? static_cast<size_t>(n) : 0);
        const bool goes_up = ("/" + next + "/").find("/../") != std::string::npos;
        if (next.empty() || next.size() == sizeof(target) || (goes_up && process_is_windows_host())) {
            followed = false;
            return 0;
        }
        path = next.front() == '/' ? next : folder_of(path) + next;
    }
    return ELOOP;
}

// Windows and macOS also find Case.txt under the name case.txt. Puts the name that the file has into
// `path`, so that it keeps it. Returns false if the folder doesn't show the file under this name.
bool use_stored_name(std::string& path) {
    const std::string folder = folder_of(path);
    const std::string name = path.substr(folder.size());
    std::string swapped = name;
    for (char& c : swapped) {
        const auto u = static_cast<unsigned char>(c);
        c = static_cast<char>(std::isupper(u) ? std::tolower(u) : std::toupper(u));
    }
    struct stat st {};
    if (swapped == name || stat((folder + swapped).c_str(), &st) != 0) return true;

    DIR* dir = opendir(folder.empty() ? "." : folder.c_str());
    if (!dir) return false;
    std::string stored;
    while (const dirent* entry = readdir(dir)) {
        const bool exact = name == entry->d_name;
        if (exact || strcasecmp(name.c_str(), entry->d_name) == 0) stored = entry->d_name;
        if (exact) break;
    }
    closedir(dir);
    path = folder + (stored.empty() ? name : stored);
    return !stored.empty();
}

// Creates an empty file in the folder of `path`. Returns its descriptor, or -1.
int create_next_to(const std::string& path, mode_t mode, std::string& name) {
    static std::atomic<unsigned> counter{0};
    for (int attempt = 0; attempt < 100; ++attempt) {
        name = folder_of(path) + ".proteus-" + std::to_string(getpid()) + "-" +
               std::to_string(++counter) + ".tmp";
        int fd = open(name.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, mode);
        if (fd >= 0 || errno != EEXIST) return fd;
    }
    return -1;
}

// Writes a new file and moves it to `path`. `in_place` is set if that can't work here although the
// disk is fine: the folder or the owner doesn't allow it, or another program has the file open.
int replace_file(const std::string& path, const struct stat* before, std::string_view content,
                 bool& in_place) {
    std::string name;
    // Nobody else may read a private file, not even for a moment.
    int fd = create_next_to(path, before ? 0600 : 0666, name);
    if (fd < 0) {
        int err = errno;
        in_place = err == EACCES || err == EPERM || err == EROFS;
        return err;
    }
    int err = write_at(fd, content, 0);
    bool same_owner = true;
    if (!err && before) {
        struct stat now {};
        same_owner = fstat(fd, &now) == 0 &&
                     ((now.st_uid == before->st_uid && now.st_gid == before->st_gid) ||
                      fchown(fd, before->st_uid, before->st_gid) == 0);
        (void)fchmod(fd, before->st_mode & 07777);
    }
    if (close(fd) != 0 && !err) err = errno;
    if (!err) {
        if (same_owner && rename(name.c_str(), path.c_str()) == 0) return 0;
        err = same_owner ? errno : EPERM;
        in_place = true;
    }
    (void)unlink(name.c_str());
    return err;
}

// Changes the file itself, and puts the old content back if that fails.
int overwrite_file(const std::string& path, std::string_view content, bool& damaged) {
    int fd = open(path.c_str(), O_RDWR | O_CLOEXEC);
    if (fd < 0) return errno;
    std::string old;
    int err = read_all(fd, old);
    if (err) {
        close(fd);
        return err;
    }
    // First what goes past the old end: if there is no room for it, nothing has been lost yet.
    const size_t common = std::min(old.size(), content.size());
    size_t replaced = 0;
    err = write_at(fd, content.substr(common), common);
    if (!err) err = write_at(fd, content.substr(0, common), 0, &replaced);
    // Some network drives report a full disk only now.
    if (!err && fsync(fd) != 0 && errno != EINVAL && errno != ENOSYS) err = errno;
    // The rest of the old content goes last, when nothing else can fail any more.
    if (!err && content.size() < old.size()) {
        if (ftruncate(fd, static_cast<off_t>(content.size())) != 0) err = errno;
        else (void)fsync(fd);
    }
    if (err) {
        damaged = write_at(fd, std::string_view(old).substr(0, replaced), 0) != 0 ||
                  ftruncate(fd, static_cast<off_t>(old.size())) != 0;
    }
    close(fd);
    return err;
}

}  // namespace file_write_detail

Status write_whole_file(const std::string& path, std::string_view content) {
    namespace detail = file_write_detail;
    auto failed = [&](int err, const char* outcome) {
        return Status::Err("cannot write " + native_path(path) + ": " + std::strerror(err) + ". " + outcome, err);
    };

    std::string target = path;
    bool followed = true;
    if (int err = detail::follow_links(target, followed)) return failed(err, "Nothing was changed.");
    struct stat before {};
    const bool exists = stat(target.c_str(), &before) == 0;
    if (!exists && errno != ENOENT) return failed(errno, "Nothing was changed.");
    if (exists && !S_ISREG(before.st_mode)) {
        return Status::Err("cannot write " + native_path(path) + ": it is " +
                           (S_ISDIR(before.st_mode) ? "a folder." : "not a regular file."));
    }

    bool in_place = !followed || (exists && !detail::use_stored_name(target));
    bool damaged = false;
    int err = in_place ? ENOENT : detail::replace_file(target, exists ? &before : nullptr, content, in_place);
    if (err && in_place && exists) err = detail::overwrite_file(target, content, damaged);
    if (!err) return Status::Ok();
    if (!exists) return failed(err, "Nothing was created.");
    return failed(err, damaged ? "Its old content could not be put back completely."
                               : "The file is unchanged.");
}

}  // namespace proteus
