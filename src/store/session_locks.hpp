#pragma once

#include <map>
#include <mutex>
#include <string>

namespace proteus {

// Which sessions are open, so that two running copies of Proteus never write to the same one. In a file next to the
// database, every session has a byte, and whoever has the session open keeps its byte locked. The system takes the locks
// back when a process ends, however it ends. The file stays empty: bytes that it doesn't have can be locked, too.
class SessionLocks {
public:
    explicit SessionLocks(std::string database)  // "": there is nobody to share the sessions with
        : database_(std::move(database)), path_(database_.empty() ? "" : database_ + "-locks") {}
    ~SessionLocks();
    SessionLocks(const SessionLocks&) = delete;
    SessionLocks& operator=(const SessionLocks&) = delete;

    // Returns false if another Proteus has the session open. This one can have it open several times. Where files can't be
    // locked, every session counts as free.
    bool take(const std::string& session_id);
    void release(const std::string& session_id);
    bool taken_elsewhere(const std::string& session_id);

private:
    void open_file_locked();

    const std::string database_, path_;
    std::mutex mu_;
    int fd_ = -1;
    std::map<std::string, int> taken_;  // how often this Proteus has each session open
};

}  // namespace proteus
