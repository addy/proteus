#include "core/win_process.hpp"

#include <cerrno>
#include <signal.h>
#include <utility>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#include <libc/nt/enum/processaccess.h>
#include <libc/nt/process.h>
#include <libc/nt/runtime.h>
// From libc/nt/synchronization.h, which C++ can't include: its C11 atomics macros break <atomic>.
extern "C" uint32_t WaitForSingleObject(int64_t handle, uint32_t milliseconds);
#endif

namespace proteus {

namespace {

// Win32 error codes from OpenProcess().
constexpr uint32_t kPidWatchAccessDenied = 5;    // ERROR_ACCESS_DENIED
constexpr uint32_t kPidWatchNoSuchProcess = 87;  // ERROR_INVALID_PARAMETER

PidWatchApi pid_watch_native_api() {
#ifdef __COSMOPOLITAN__
    if (IsWindows()) {
        return PidWatchApi{
            [](uint32_t pid) { return OpenProcess(kNtProcessSynchronize, false, pid); },
            []() { return GetLastError(); },
            [](int64_t handle) { return WaitForSingleObject(handle, 0) == 0; },
            [](int64_t handle) { (void)CloseHandle(handle); },
        };
    }
#endif
    return {};
}

}  // namespace

PidExitWatch::PidExitWatch(pid_t pid) : PidExitWatch(pid, pid_watch_native_api()) {}

PidExitWatch::PidExitWatch(pid_t pid, PidWatchApi api) : pid_(pid), api_(std::move(api)) {
    if (api_.open) open_handle();
}

PidExitWatch::~PidExitWatch() { close_handle(); }

void PidExitWatch::open_handle() {
    int64_t handle = api_.open(static_cast<uint32_t>(pid_));
    if (handle != 0) {
        handle_ = handle;
        // We were refused before, so this is another process that has been given the same PID.
        if (denied_) exited_ = true;
        return;
    }
    uint32_t err = api_.last_error();
    if (err == kPidWatchNoSuchProcess) exited_ = true;
    if (err == kPidWatchAccessDenied) denied_ = true;
}

void PidExitWatch::close_handle() {
    if (handle_ != 0) api_.close(handle_);
    handle_ = 0;
}

bool PidExitWatch::has_exited() {
    if (!exited_) {
        if (!api_.open) {
            exited_ = kill(pid_, 0) != 0 && errno != EPERM;
        } else {
            if (handle_ == 0) open_handle();
            if (handle_ != 0 && !exited_) exited_ = api_.has_ended(handle_);
        }
    }
    if (exited_) close_handle();
    return exited_;
}

}  // namespace proteus
