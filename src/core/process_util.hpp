#pragma once

#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>
#include <sys/wait.h>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#endif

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

// The other way round: C:\a and C:/a as /C/a. File functions take both, but SQLite needs a / at the start.
inline std::string from_windows_path(std::string_view p) {
    std::string out(p);
    for (char& c : out) c = c == '\\' ? '/' : c;
    if (out.size() >= 3 && std::isalpha(static_cast<unsigned char>(out[0])) && out[1] == ':' && out[2] == '/') {
        out[1] = static_cast<char>(std::toupper(static_cast<unsigned char>(out[0])));
        out[0] = '/';
    }
    return out;
}

inline std::string own_path(const std::string& path) {
    return process_is_windows_host() ? from_windows_path(path) : path;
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

}  // namespace proteus
