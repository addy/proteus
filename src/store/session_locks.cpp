#include "store/session_locks.hpp"

#include <cerrno>
#include <cstdint>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace proteus {

namespace {

// Another version of Proteus has to find the same byte, so this has to stay as it is (FNV-1a).
off_t session_lock_byte(const std::string& session_id) {
    uint64_t hash = 14695981039346656037u;
    for (const unsigned char c : session_id) hash = (hash ^ c) * 1099511628211u;
    return static_cast<off_t>(hash >> 4);
}

// Most systems have locks that belong to the open file. The older kind belongs to the process, so a second Store in the same
// process wouldn't notice them. Windows has only the older commands, but there they work like the newer ones.
bool session_lock_command(int fd, int command, int older_command, struct flock& lock) {
    if (fcntl(fd, command, &lock) == 0) return true;
    return errno == EINVAL && fcntl(fd, older_command, &lock) == 0;
}

struct flock session_lock_of(const std::string& session_id, short type) {
    struct flock lock {};
    lock.l_type = type;
    lock.l_whence = SEEK_SET;
    lock.l_start = session_lock_byte(session_id);
    lock.l_len = 1;
    return lock;
}

}  // namespace

SessionLocks::~SessionLocks() {
    if (fd_ >= 0) ::close(fd_);
}

void SessionLocks::open_file_locked() {
    if (fd_ >= 0 || path_.empty()) return;
    fd_ = ::open(path_.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    // Under sudo, the file would belong to root. Then the user's own Proteus couldn't open it, and would lock nothing.
    struct stat database {};
    if (fd_ >= 0 && geteuid() == 0 && ::stat(database_.c_str(), &database) == 0) {
        (void)::fchown(fd_, database.st_uid, database.st_gid);
    }
}

bool SessionLocks::take(const std::string& session_id) {
    std::lock_guard<std::mutex> guard(mu_);
    if (const auto it = taken_.find(session_id); it != taken_.end()) {
        ++it->second;
        return true;
    }
    open_file_locked();
    struct flock lock = session_lock_of(session_id, F_WRLCK);
    // On Windows, asking whether a byte is locked locks it for a moment, and a program that was killed keeps its locks a little
    // longer. So one refusal doesn't mean much.
    for (int tries = 1; fd_ >= 0 && !session_lock_command(fd_, F_OFD_SETLK, F_SETLK, lock); ++tries) {
        if (errno != EAGAIN && errno != EACCES) break;
        if (tries == 6) return false;
        usleep(20000);
    }
    taken_[session_id] = 1;
    return true;
}

void SessionLocks::release(const std::string& session_id) {
    std::lock_guard<std::mutex> guard(mu_);
    const auto it = taken_.find(session_id);
    if (it == taken_.end() || --it->second > 0) return;
    taken_.erase(it);
    struct flock lock = session_lock_of(session_id, F_UNLCK);
    if (fd_ >= 0) (void)session_lock_command(fd_, F_OFD_SETLK, F_SETLK, lock);
}

bool SessionLocks::taken_elsewhere(const std::string& session_id) {
    std::lock_guard<std::mutex> guard(mu_);
    if (taken_.count(session_id)) return false;
    open_file_locked();
    struct flock lock = session_lock_of(session_id, F_WRLCK);
    return fd_ >= 0 && session_lock_command(fd_, F_OFD_GETLK, F_GETLK, lock) && lock.l_type != F_UNLCK;
}

}  // namespace proteus
