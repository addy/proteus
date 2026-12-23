#pragma once

#include "core/result.hpp"

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <sys/types.h>
#include <utility>
#include <vector>

// Everything that Proteus starts goes through start_program(): shells, MCP servers, hooks, git,
// syntax checks and helpers. So a program is found, gets its arguments and runs in the right folder
// by the same rules everywhere.

namespace proteus {

// --- Finding a program ---

enum class ProgramFile { Missing, CantStart, CanStart };

// Where find_program() looks. Tests fill it in themselves, so the Windows rules run on any host.
struct ProgramPlaces {
    bool windows = false;
    std::string path;     // PATH, with ';' between the folders on Windows and ':' elsewhere
    std::string pathext;  // PATHEXT, on Windows
    std::string system;   // the System32 folder, on Windows
    std::string folder;   // the current folder, where relative paths start
    std::function<ProgramFile(const std::string& file)> look_at;
};

ProgramPlaces system_program_places();

// Returns the full path of the program that `name` stands for.
//
// A plain name is searched for in the folders on PATH. Entries that aren't full paths are left out,
// because they mean a different folder in every project. A name with a slash is a path and is used as
// it is.
Result<std::string> find_program(std::string_view name, const ProgramPlaces& places);
Result<std::string> find_program(std::string_view name);

// The bash.exe or sh.exe for commands on Windows, "" if there is none. PATH often has only Git's
// `cmd` folder, so this looks for Git for Windows first: next to its git.exe, then in
// `git_folders`. The bash.exe of WSL doesn't count, as it runs commands in Linux.
std::string find_windows_bash(std::string_view name, const ProgramPlaces& places,
                              const std::vector<std::string>& git_folders);
std::string find_windows_bash(std::string_view name);
bool is_wsl_bash(std::string_view program);

// --- Windows command lines ---

// Windows passes one string to a program, and the program splits it into arguments itself. Nearly
// all do so by Microsoft's rules. The programs of Git Bash, MSYS2 and Cygwin read backslashes in
// another way, and expand wildcards that aren't quoted.
enum class ArgumentRules { Microsoft, Msys };
std::string quote_windows_argument(std::string_view arg, ArgumentRules rules);

// What follows "cmd.exe" to run a .bat or .cmd file. cmd.exe has rules of its own again; an argument
// that it can't pass on unchanged is an error.
Result<std::string> batch_file_arguments(const std::string& file, const std::vector<std::string>& args);

// The environment for a program on Windows: `env`, with "NAME=value" entries. Cosmopolitan changes the
// inherited ones (C:\a becomes /C/a) and adds some, such as a TZ that sets other programs' clocks
// wrong. So whatever is in `inherited` is replaced by what is in `original`, or left out.
std::vector<std::string> windows_environment(const std::vector<std::string>& env,
                                             const std::vector<std::string>& inherited,
                                             const std::vector<std::string>& original);

// An environment variable of this process in its original form, for use in the arguments and the
// environment of other programs. "" if it isn't set.
std::string original_env_value(const std::string& name);

// --- Starting a program ---

// A program that was started, and everything it has started itself.
class StartedProgram {
public:
    StartedProgram() = default;
    StartedProgram(pid_t pid, bool own_group, int64_t job);
    ~StartedProgram() { release(); }
    StartedProgram(StartedProgram&& other) noexcept { *this = std::move(other); }
    StartedProgram& operator=(StartedProgram&& other) noexcept;

    pid_t pid() const { return pid_; }

    // Whether the program itself has ended, and how. What it has started may still run.
    bool has_ended(int* exit_code);

    // These reach the whole group. A program that was started without `own_group` is alone in it.
    void ask_to_stop();  // SIGTERM. Windows has nothing like it, so nothing happens there
    void kill_all();
    // Also reaches what a program without a group of its own has started. A program stays if the one that has started it is
    // gone, or if it runs as another user.
    void kill_with_children();
    bool anything_runs() const;

    // From now on, whatever still runs goes on when Proteus ends...
    void outlive_us();
    // ...and can't be stopped here any more.
    void release();

private:
    pid_t pid_ = -1;
    bool own_group_ = false;
    bool ends_with_us_ = false;  // POSIX: the group is in the list that the signal handler goes through
    int64_t job_ = 0;            // Windows: the job object that holds the group
};

struct ProgramStart {
    std::vector<std::string> argv;  // the program, as find_program() takes it, and its arguments
    std::string raw_arguments;      // Windows: added to the command line as it is, for cmd.exe
    std::vector<std::string> env;   // "NAME=value". Empty: the environment of this process
    std::string cwd;                // Empty: the folder of this process
    int in = -1;                    // descriptors for the program's input and outputs.
    int out = -1;                   // -1 stands for the null device
    int err = -1;
    bool own_group = false;         // can be stopped together with everything it starts. On Windows always
    bool ends_with_us = false;      // Windows: the group ends when Proteus ends, however that happens
    std::function<void()> before_exec;  // POSIX: called in the new process, for the sandbox
};

// Starts a program with exactly these arguments, in exactly this folder, or says why it can't.
Result<StartedProgram> start_program(const ProgramStart& start);

// POSIX: each program that runs, and the one that has started it. Linux has that in /proc. Elsewhere, ps knows it. Empty if
// that doesn't work.
std::vector<std::pair<pid_t, pid_t>> programs_and_parents(bool ask_ps);

// When SIGINT, SIGTERM or SIGHUP ends Proteus, `call` comes first. It runs in the signal handler, so it can only use
// async-signal-safe functions.
void before_signal_ends_us(void (*call)(int sig));

// For signal handlers: stops the programs with a group of their own, which don't get the signals of the terminal, and
// then ends Proteus with this one.
void end_programs_and_die(int sig);

// For signal handlers that let Proteus end in order instead. From then on, run_program() stops a program with everything
// that it has started, and hooks have only a short time left.
void end_soon();
bool ends_soon();

// A pipe whose ends other programs don't inherit, unless start_program() is given them.
bool open_pipe(int fds[2]);

// The reading end of a pipe.
class PipeReader {
public:
    explicit PipeReader(int fd);
    ~PipeReader() { close(); }
    PipeReader(PipeReader&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
    PipeReader& operator=(PipeReader&&) = delete;

    bool is_open() const { return fd_ >= 0; }  // false when no program can write to it any more

    // Passes on what programs have written, up to 4 MB at once. Waits at most `ms` for it.
    void read_for(int64_t ms, const std::function<void(std::string_view)>& printed);

    int take() { return std::exchange(fd_, -1); }
    void close();

private:
    int fd_;
    std::string buf_;
};

struct ProgramEnd {
    int exit_code = -1;
    bool timed_out = false;
    bool cancelled = false;
};

// Starts a program, passes on what it prints, and waits until it has ended. When its time is up, or
// `cancelled` returns true, it's stopped with everything it started, at first as Ctrl+C does it.
// Whatever it leaves running can go on, but its output isn't passed on any more.
// With `goes_on`, a program isn't stopped when its time is up. It's handed over with its output pipe.
Result<ProgramEnd> run_program(ProgramStart start, int64_t timeout_ms,
                               const std::function<void(std::string_view)>& printed,
                               const std::function<bool()>& cancelled = {},
                               const std::function<void(StartedProgram, PipeReader)>& goes_on = {});

}  // namespace proteus
