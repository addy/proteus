#pragma once

#include "core/program.hpp"
#include "core/result.hpp"

#include <cstdint>
#include <functional>
#include <spawn.h>
#include <string>
#include <sys/types.h>
#include <vector>

namespace proteus {

// The Win32 calls behind PidExitWatch. Tests supply their own, so the Windows logic runs on any host.
struct PidWatchApi {
    std::function<int64_t(uint32_t pid)> open;      // OpenProcess(SYNCHRONIZE); 0 on failure
    std::function<uint32_t()> last_error;           // GetLastError()
    std::function<bool(int64_t handle)> has_ended;  // WaitForSingleObject(handle, 0)
    std::function<void(int64_t handle)> close;      // CloseHandle()
};

// Tells when a process that Proteus didn't start has exited, without affecting that process.
//
// kill(pid, 0) can't be used for this on Windows: Cosmopolitan passes signal 0 on to
// TerminateProcess(), which ends any process that isn't a Cosmopolitan program. A handle is used
// there instead. It is held until the process exits or the watch is destroyed, so another process
// that is given the same PID later isn't mistaken for this one.
class PidExitWatch {
public:
    explicit PidExitWatch(pid_t pid);
    PidExitWatch(pid_t pid, PidWatchApi api);  // Windows logic, through the given calls
    ~PidExitWatch();

    PidExitWatch(const PidExitWatch&) = delete;
    PidExitWatch& operator=(const PidExitWatch&) = delete;

    bool has_exited();

private:
    void open_handle();
    void close_handle();

    pid_t pid_;
    PidWatchApi api_;  // empty on POSIX
    int64_t handle_ = 0;
    bool denied_ = false;  // the process exists, but Windows won't let us wait for it
    bool exited_ = false;
};

// --- Starting programs on Windows (used by core/program.cpp) ---
//
// Cosmopolitan's posix_spawn() prepares the standard streams and keeps track of the process. But the
// function below it, ntspawn(), changes arguments and environment values on the way: it moves
// backslashes behind the double quotes they belong to, and rewrites whatever looks like a path. It
// also refuses .cmd files and Microsoft Store apps. So the linker's --wrap flag sends its calls to
// our version, which passes on exactly what it is given.

struct WindowsStart {
    std::string program;                   // full path
    std::string command_line;
    std::vector<std::string> environment;  // "NAME=value"
    std::string folder;                    // empty: the folder of this process
    int64_t job = 0;                       // from windows_new_job(), or 0
    bool in_job = false;                   // set by windows_spawn(): the program belongs to the job
    uint32_t error = 0;                    // set by windows_spawn()
};
Status windows_spawn(pid_t* pid, WindowsStart& start, const posix_spawn_file_actions_t* actions);

// A job holds a program and everything that it starts.
int64_t windows_new_job(bool ends_with_us);  // 0 if there can't be one
bool windows_end_job(int64_t job);           // ends all its programs
bool windows_job_runs(int64_t job);          // whether any of them still runs
void windows_keep_job(int64_t job);          // from now on, they run on when Proteus ends
void windows_release_job(int64_t job);       // the same, and they can't be stopped any more

ProgramFile windows_look_at_program(const std::string& file);
std::string windows_system_folder();
// The environment as Windows has it, without Cosmopolitan's changes.
std::string windows_environment_value(const std::string& name);
std::vector<std::string> windows_environment_entries();

// The exit code that other Windows programs should see for a Cosmopolitan wait status. exit(2) is
// 2, where Cosmopolitan reports 512, and a death by signal N is 128 + N, as shells show it.
uint32_t native_exit_code(uint32_t wait_status);

// Call at the start of main(). Keeps the code that applies native_exit_code() in the binary, so
// that a build without -Wl,--wrap=TerminateThisProcess fails to link instead of shifting exit
// codes again.
void require_native_exit_codes();

// Call at the start of main(). Without a stdin, stdout or stderr, the next file or connection that Proteus opens
// would take its place, so the null device does. And on Windows, Cosmopolitan starts at the beginning of the
// files that are stdin, stdout and stderr, and gives each a position of its own. With "> file 2>&1", output and
// messages would overwrite each other, and with ">> file" what was there before. And of a list that a shell
// reads, Proteus would get the lines again that the shell has already read.
void take_over_std_files();

}  // namespace proteus
