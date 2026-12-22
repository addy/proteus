#pragma once

#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#endif

extern char** environ;

namespace proteus {

inline bool process_is_windows_host() {
#ifdef __COSMOPOLITAN__
    return IsWindows();
#elif defined(_WIN32)
    return true;
#else
    return false;
#endif
}

inline bool process_is_linux_host() {
#ifdef __COSMOPOLITAN__
    return IsLinux();
#elif defined(__linux__)
    return true;
#else
    return false;
#endif
}

// Decodes a waitpid() status integer into a process exit code across POSIX and Windows.
//
// On POSIX, standard WIFEXITED / WIFSIGNALED semantics apply.
// On Windows under Cosmopolitan Libc, __proc_harvest() returns Win32 GetExitCodeProcess()
// directly in status: Cosmopolitan children, including Proteus up to 0.7.1, shift exit codes
// left by 8 (code << 8), whereas native Win32 children (gash.exe, git.exe, powershell.exe,
// cmd.exe, etc.) and later Proteus versions (see native_exit_code()) return raw unshifted exit
// codes (0..255) or NTSTATUS exception codes (0xC0000000+).
inline int decode_wait_status(int status, bool windows_host) {
    if (!windows_host) {
        if (WIFEXITED(status)) return WEXITSTATUS(status);
        if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
        return -1;
    }

    if (status == 0) return 0;
    uint32_t raw = static_cast<uint32_t>(status);

    // Cosmopolitan child normal exit: _Exit(code) encodes (code << 8) for code in 1..255.
    if ((raw & 0xFFFF00FFu) == 0 && (raw & 0x0000FF00u) != 0) {
        return static_cast<int>((raw >> 8) & 0xFFu);
    }

    // Native Win32 child exit code in 1..255 (including 1, 2, 127, 128, 255).
    if (raw <= 255u) {
        return static_cast<int>(raw);
    }

    // Common Win32 NTSTATUS exception codes mapped to POSIX-like 128+sig values.
    if (raw == 0xC000013Au) return 130;  // STATUS_CONTROL_C_EXIT (SIGINT)
    if (raw == 0xC0000005u) return 139;  // STATUS_ACCESS_VIOLATION (SIGSEGV)
    if (raw == 0xC0000094u) return 136;  // STATUS_INTEGER_DIVIDE_BY_ZERO (SIGFPE)
    if (raw == 0xC000001Du) return 132;  // STATUS_ILLEGAL_INSTRUCTION (SIGILL)
    if (raw == 0xC00000FDu) return 139;  // STATUS_STACK_OVERFLOW (SIGSEGV)
    if (raw == 0xC0000409u) return 134;  // STATUS_STACK_BUFFER_OVERRUN (SIGABRT)

    return static_cast<int>(raw);
}

inline int decode_wait_status(int status) {
    return decode_wait_status(status, process_is_windows_host());
}

// Converts a Cosmopolitan POSIX drive path (e.g. "/c/Users/foo") or backslash path
// ("C:\\Users\\foo") to a native Win32 forward-slash path ("C:/Users/foo") accepted
// by native Win32 shells such as gash.exe.
inline std::string to_windows_shell_path(std::string_view p) {
    std::string out(p);
    for (char& c : out) {
        if (c == '\\') c = '/';
    }
    if (out.size() >= 3 && out[0] == '/' &&
        std::isalpha(static_cast<unsigned char>(out[1])) && out[2] == '/') {
        char drive = static_cast<char>(std::toupper(static_cast<unsigned char>(out[1])));
        out = std::string(1, drive) + ":" + out.substr(2);
    }
    return out;
}

// A path in the form that other programs and people know: C:/a, where Proteus itself has /C/a.
inline std::string native_path(const std::string& path) {
    return process_is_windows_host() ? to_windows_shell_path(path) : path;
}

// The folder for temporary files, with forward slashes.
inline std::string temp_folder() {
    for (const char* var : {"TMPDIR", "TEMP", "TMP"}) {
        const char* value = std::getenv(var);
        if (!value || !*value) continue;
        std::string folder = value;
        for (char& c : folder) c = c == '\\' ? '/' : c;
        while (folder.size() > 1 && folder.back() == '/') folder.pop_back();
        return folder;
    }
    return "/tmp";
}

// Resolves the absolute System32 path to taskkill.exe on Windows so PATH hijacking
// (e.g. a planted workspace taskkill.exe) cannot intercept process cleanup.
inline std::string resolve_windows_taskkill_path() {
    std::string sys_root;
    for (const char* var : {"SystemRoot", "SYSTEMROOT", "WINDIR", "windir"}) {
        if (const char* v = std::getenv(var); v && *v) {
            sys_root = v;
            break;
        }
    }
    if (sys_root.empty()) sys_root = "C:/Windows";
    for (char& c : sys_root) {
        if (c == '\\') c = '/';
    }
    while (sys_root.size() > 1 && sys_root.back() == '/') sys_root.pop_back();
    return sys_root + "/System32/taskkill.exe";
}

// Terminates a child process and, on Windows, its descendant process tree so timed-out
// or cancelled shell commands cannot leave orphaned grandchildren behind.
inline void terminate_process_tree(pid_t pid, bool windows_host) {
    if (pid <= 0) return;
    if (windows_host) {
        char pid_buf[32];
        std::snprintf(pid_buf, sizeof(pid_buf), "%lld", static_cast<long long>(pid));
        std::string prog = resolve_windows_taskkill_path();
        std::string f_flag = "/F";
        std::string t_flag = "/T";
        std::string pid_flag = "/PID";
        std::string pid_str(pid_buf);
        char* argv[] = {
            prog.data(), f_flag.data(), t_flag.data(), pid_flag.data(), pid_str.data(), nullptr};

        // Pass only minimal Windows system variables (never provider API keys or secrets).
        std::vector<std::string> env_storage;
        for (const char* var : {"SystemRoot", "SYSTEMROOT", "WINDIR", "SYSTEMDRIVE"}) {
            if (const char* v = std::getenv(var); v && *v) {
                env_storage.push_back(std::string(var) + "=" + v);
            }
        }
        std::vector<char*> envp;
        envp.reserve(env_storage.size() + 1);
        for (auto& kv : env_storage) envp.push_back(kv.data());
        envp.push_back(nullptr);

        posix_spawn_file_actions_t actions;
        posix_spawn_file_actions_init(&actions);
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            posix_spawn_file_actions_adddup2(&actions, devnull, STDIN_FILENO);
            posix_spawn_file_actions_adddup2(&actions, devnull, STDOUT_FILENO);
            posix_spawn_file_actions_adddup2(&actions, devnull, STDERR_FILENO);
            posix_spawn_file_actions_addclose(&actions, devnull);
        }
        pid_t tk_pid = -1;
        int rc = posix_spawn(&tk_pid, prog.c_str(), &actions, nullptr, argv, envp.data());
        posix_spawn_file_actions_destroy(&actions);
        if (devnull >= 0) close(devnull);
        if (rc == 0 && tk_pid > 0) {
            int tk_status = 0;
            bool tk_reaped = false;
            for (int i = 0; i < 50; ++i) {
                pid_t w = waitpid(tk_pid, &tk_status, WNOHANG);
                if (w == tk_pid || (w < 0 && errno != EINTR)) {
                    tk_reaped = true;
                    break;
                }
                usleep(20000);
            }
            if (!tk_reaped) {
                (void)kill(tk_pid, SIGKILL);
                while (waitpid(tk_pid, &tk_status, 0) < 0 && errno == EINTR) {}
            }
        }
    }
    (void)kill(pid, SIGKILL);
}

inline void terminate_process_tree(pid_t pid) {
    terminate_process_tree(pid, process_is_windows_host());
}

}  // namespace proteus
