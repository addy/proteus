#include "core/win_process.hpp"

#include "core/utf8.hpp"
#include "core/win_files.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#include <libc/nt/createfile.h>
#include <libc/nt/dll.h>
#include <libc/nt/enum/creationdisposition.h>
#include <libc/nt/enum/fileflagandattributes.h>
#include <libc/nt/enum/filemovemethod.h>
#include <libc/nt/enum/filesharemode.h>
#include <libc/nt/enum/filetype.h>
#include <libc/nt/enum/formatmessageflags.h>
#include <libc/nt/enum/fsctl.h>
#include <libc/nt/enum/processaccess.h>
#include <libc/nt/enum/processcreationflags.h>
#include <libc/nt/files.h>
#include <libc/nt/ipc.h>
#include <libc/nt/process.h>
#include <libc/nt/runtime.h>
#include <libc/nt/startupinfo.h>
#include <libc/nt/struct/startupinfoex.h>
#include <libc/nt/systeminfo.h>
#include <libc/nt/thread.h>
#include <libc/proc/ntspawn.h>
// From libc/nt/synchronization.h, which C++ can't include: its C11 atomics macros break <atomic>.
extern "C" uint32_t WaitForSingleObject(int64_t handle, uint32_t milliseconds);
#endif

#if defined(__COSMOPOLITAN__) && defined(__x86_64__)
// On Windows, Cosmopolitan ends the process here on every way out: exit() after it has run its
// handlers and flushed, _Exit(), abort() and deaths by signal. The linker's --wrap flag sends all
// those calls to our version.
extern "C" [[noreturn]] void __real_TerminateThisProcess(uint32_t wait_status);
extern "C" [[noreturn]] void __wrap_TerminateThisProcess(uint32_t wait_status) {
    __real_TerminateThisProcess(proteus::native_exit_code(wait_status));
}

// The same for the function that starts a process. See windows_spawn() in the header.
extern "C" int __real_ntspawn(NtSpawnArgs* args);
extern "C" int __wrap_ntspawn(NtSpawnArgs* args);

// Cosmopolitan's pipes hold only 4 KB, and its poll() looks at them every 10 ms. A program that prints
// a lot would spend most of its time waiting for us.
extern "C" int64_t __real_CreateNamedPipe(const char16_t* name, uint32_t open_mode, uint32_t pipe_mode,
                                          uint32_t instances, uint32_t out_size, uint32_t in_size,
                                          uint32_t timeout, const NtSecurityAttributes* security);
extern "C" int64_t __wrap_CreateNamedPipe(const char16_t* name, uint32_t open_mode, uint32_t pipe_mode,
                                          uint32_t instances, uint32_t, uint32_t, uint32_t timeout,
                                          const NtSecurityAttributes* security) {
    constexpr uint32_t kSize = 1 << 20;
    return __real_CreateNamedPipe(name, open_mode, pipe_mode, instances, kSize, kSize, timeout, security);
}

// fstat() reads the first two bytes of a file, to see whether it is a program, and that moves the position of the handle.
// Cosmopolitan calls it for stdin before main(). If a shell reads a list or a script from the same file, it would go on at
// byte 2 after each start of Proteus, and never come to the end. This puts the position back.
extern "C" int __real_IsWindowsExecutable(int64_t file, const char16_t* path);
extern "C" int __wrap_IsWindowsExecutable(int64_t file, const char16_t* path);

// Where a handle is in its file. -1: it has no position. Windows uses only the lower half of `high`.
static int64_t win_file_position(int64_t file) {
    long high = 0;
    const uint32_t low = SetFilePointer(file, 0, &high, kNtFileCurrent);
    return low == 0xFFFFFFFFu && GetLastError() != 0 ? -1 : static_cast<int64_t>(high) << 32 | low;
}

int __wrap_IsWindowsExecutable(int64_t file, const char16_t* path) {
    const int64_t position = win_file_position(file);
    const int is_program = __real_IsWindowsExecutable(file, path);
    if (position >= 0) {
        long high = position >> 32;
        (void)SetFilePointer(file, static_cast<int32_t>(position), &high, kNtFileBegin);
    }
    return is_program;
}

namespace proteus {
namespace {

#define PROTEUS_MSABI __attribute__((__ms_abi__))

thread_local WindowsStart* g_win_start = nullptr;  // what windows_spawn() is starting right now

void* win_kernel_function(const char* name) {
    return GetProcAddress(GetModuleHandle("KERNEL32.DLL"), name);
}

std::string win_error_text(uint32_t code) {
    char16_t buf[1024];
    const uint32_t n = FormatMessage(kNtFormatMessageFromSystem | kNtFormatMessageIgnoreInserts, nullptr, code,
                                     0, buf, 1024, nullptr);
    std::string text = trim(utf16_to_utf8(std::u16string_view(buf, n)));
    return text + (text.empty() ? "" : " ") + "(Windows error " + std::to_string(code) + ")";
}

int win_create_process(WindowsStart& start, NtSpawnArgs* args) {
    const std::u16string program = windows_native_path(start.program);
    const std::u16string folder = start.folder.empty() ? u"" : windows_native_path(start.folder);
    std::u16string command = utf8_to_utf16(start.command_line);

    // Cosmopolitan's own variables tell a program built with it about its descriptors.
    std::vector<std::u16string> entries;
    for (char* const* e = args->extravars; e && *e; ++e) entries.push_back(utf8_to_utf16(*e));
    for (const std::string& e : start.environment) entries.push_back(utf8_to_utf16(e));
    auto key = [](const std::u16string& entry) {
        std::u16string k = entry.substr(0, entry.find(u'='));
        for (char16_t& c : k) c = c >= u'a' && c <= u'z' ? static_cast<char16_t>(c - 32) : c;
        return k;
    };
    std::stable_sort(entries.begin(), entries.end(), [&](auto& a, auto& b) { return key(a) < key(b); });
    entries.erase(std::unique(entries.begin(), entries.end(), [&](auto& a, auto& b) { return key(a) == key(b); }),
                  entries.end());
    std::u16string environment;
    for (const std::u16string& e : entries) (environment += e) += u'\0';
    environment += u'\0';

    // Only the handles that posix_spawn() has chosen are inherited.
    size_t size = 0;
    (void)InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
    std::vector<uint64_t> memory(size / sizeof(uint64_t) + 1);
    NtStartupInfoEx info{};
    info.StartupInfo = *args->lpStartupInfo;
    info.StartupInfo.cb = sizeof(info);
    info.lpAttributeList = reinterpret_cast<NtProcThreadAttributeList*>(memory.data());
    bool ok = InitializeProcThreadAttributeList(info.lpAttributeList, 1, 0, &size);
    if (ok) {
        ok = args->dwExplicitHandleCount == 0 ||
             UpdateProcThreadAttribute(info.lpAttributeList, 0, kNtProcThreadAttributeHandleList,
                                       args->opt_lpExplicitHandleList,
                                       args->dwExplicitHandleCount * sizeof(int64_t), nullptr, nullptr);
        ok = ok && CreateProcess(program.c_str(), command.data(), nullptr, nullptr, true,
                                 args->dwCreationFlags | kNtCreateUnicodeEnvironment |
                                     kNtExtendedStartupinfoPresent | kNtInheritParentAffinity |
                                     GetPriorityClass(GetCurrentProcess()) |
                                     (start.job != 0 ? kNtCreateSuspended : 0),
                                 environment.data(), folder.empty() ? nullptr : folder.c_str(),
                                 &info.StartupInfo, args->opt_out_lpProcessInformation);
    }
    if (!ok) start.error = GetLastError();
    if (size > 0 && info.lpAttributeList) DeleteProcThreadAttributeList(info.lpAttributeList);
    if (!ok) {
        if (errno == 0) errno = ENOEXEC;
        return -1;
    }
    if (start.job != 0) {
        // It starts to run only now, so nothing that it starts can be missing from the job.
        auto assign = reinterpret_cast<int(PROTEUS_MSABI*)(int64_t, int64_t)>(
            win_kernel_function("AssignProcessToJobObject"));
        start.in_job = assign && assign(start.job, args->opt_out_lpProcessInformation->hProcess) != 0;
        (void)ResumeThread(args->opt_out_lpProcessInformation->hThread);
    }
    return 0;
}

constexpr uint32_t kWinJobCanBeLeft = 0x800;    // JOB_OBJECT_LIMIT_BREAKAWAY_OK
constexpr uint32_t kWinJobEndsWithUs = 0x2000;  // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE

void win_set_job_flags(int64_t job, uint32_t flags) {
    // JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    struct {
        int64_t times[2];
        uint32_t flags, unused;
        uint64_t rest[15];
    } limits{};
    static_assert(sizeof(limits) == 144);
    limits.flags = flags;
    auto set = reinterpret_cast<int(PROTEUS_MSABI*)(int64_t, int, const void*, uint32_t)>(
        win_kernel_function("SetInformationJobObject"));
    if (set) (void)set(job, 9, &limits, sizeof(limits));
}

// Windows puts a python.exe on PATH that only opens the Store. It is an alias, as those of installed
// Store apps are, and its target tells them apart.
bool win_only_opens_the_store(const std::u16string& file) {
    const int64_t handle =
        CreateFile(file.c_str(), 0, kNtFileShareRead | kNtFileShareWrite | kNtFileShareDelete, nullptr,
                   kNtOpenExisting, kNtFileFlagOpenReparsePoint | kNtFileFlagBackupSemantics, 0);
    if (handle == -1) return false;
    alignas(8) char16_t data[8192];
    uint32_t got = 0;
    const bool ok = DeviceIoControl(handle, kNtFsctlGetReparsePoint, nullptr, 0, data, sizeof(data), &got, nullptr);
    (void)CloseHandle(handle);
    return ok && std::u16string_view(data, got / 2).find(u"AppInstallerPythonRedirector") != std::u16string_view::npos;
}

}  // namespace
}  // namespace proteus

extern "C" int __wrap_ntspawn(NtSpawnArgs* args) {
    proteus::WindowsStart* start = proteus::g_win_start;
    return start ? proteus::win_create_process(*start, args) : __real_ntspawn(args);
}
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

#if defined(__COSMOPOLITAN__) && defined(__x86_64__)

Status windows_spawn(pid_t* pid, WindowsStart& start, const posix_spawn_file_actions_t* actions) {
    // Without -Wl,--wrap=ntspawn, this line doesn't link.
    static int (*volatile keep)(NtSpawnArgs*) = __wrap_ntspawn;
    (void)keep;
    char* const argv[] = {const_cast<char*>("program"), nullptr};
    char* const none[] = {nullptr};
    g_win_start = &start;
    const int rc = posix_spawn(pid, argv[0], actions, nullptr, argv, none);
    g_win_start = nullptr;
    if (rc == 0) return Status::Ok();
    return Status::Err(start.error != 0 ? win_error_text(start.error) : std::strerror(rc));
}

int64_t windows_new_job(bool ends_with_us) {
    auto create = reinterpret_cast<int64_t(PROTEUS_MSABI*)(const void*, const char16_t*)>(
        win_kernel_function("CreateJobObjectW"));
    const int64_t job = create ? create(nullptr, nullptr) : 0;
    // Whatever Git Bash starts would leave the job if it could.
    if (job != 0) win_set_job_flags(job, ends_with_us ? kWinJobEndsWithUs : 0);
    return job;
}

bool windows_end_job(int64_t job) {
    auto end = reinterpret_cast<int(PROTEUS_MSABI*)(int64_t, uint32_t)>(win_kernel_function("TerminateJobObject"));
    return end && end(job, 1) != 0;
}

bool windows_job_runs(int64_t job) {
    // JOBOBJECT_BASIC_ACCOUNTING_INFORMATION
    struct {
        int64_t times[4];
        uint32_t page_faults, processes, active, ended;
    } info{};
    auto query = reinterpret_cast<int(PROTEUS_MSABI*)(int64_t, int, void*, uint32_t, uint32_t*)>(
        win_kernel_function("QueryInformationJobObject"));
    return query && query(job, 1, &info, sizeof(info), nullptr) != 0 && info.active > 0;
}

void windows_keep_job(int64_t job) { win_set_job_flags(job, 0); }

void windows_release_job(int64_t job) {
    win_set_job_flags(job, kWinJobCanBeLeft);
    (void)CloseHandle(job);
}

ProgramFile windows_look_at_program(const std::string& file) {
    const std::u16string path = windows_native_path(file);
    const uint32_t attributes = path.empty() ? -1u : GetFileAttributes(path.c_str());
    if (attributes == -1u) return ProgramFile::Missing;
    if (attributes & kNtFileAttributeDirectory) return ProgramFile::CantStart;
    if ((attributes & kNtFileAttributeReparsePoint) && win_only_opens_the_store(path)) return ProgramFile::Missing;
    const std::string low = to_lower(file);
    for (const char* e : {".exe", ".com", ".bat", ".cmd"}) {
        if (low.ends_with(e)) return ProgramFile::CanStart;
    }
    const int fd = open(file.c_str(), O_RDONLY | O_CLOEXEC);
    char start[2]{};
    const bool program = fd >= 0 && read(fd, start, 2) == 2 && start[0] == 'M' && start[1] == 'Z';
    if (fd >= 0) close(fd);
    return program ? ProgramFile::CanStart : ProgramFile::CantStart;
}

std::string windows_system_folder() {
    char16_t buf[512];
    const uint32_t n = GetSystemDirectory(buf, 512);
    return n > 0 && n < 512 ? utf16_to_utf8(std::u16string_view(buf, n)) : "C:\\Windows\\System32";
}

std::string windows_environment_value(const std::string& name) {
    const std::u16string wide = utf8_to_utf16(name);
    std::u16string value(GetEnvironmentVariable(wide.c_str(), nullptr, 0), u'\0');
    if (!value.empty()) value.resize(GetEnvironmentVariable(wide.c_str(), value.data(), value.size()));
    return utf16_to_utf8(value);
}

std::vector<std::string> windows_environment_entries() {
    std::vector<std::string> out;
    char16_t* block = GetEnvironmentStrings();
    for (const char16_t* e = block; e && *e;) {
        const std::u16string_view entry(e);
        out.push_back(utf16_to_utf8(entry));
        e += entry.size() + 1;
    }
    if (block) (void)FreeEnvironmentStrings(block);
    return out;
}

#else

Status windows_spawn(pid_t*, WindowsStart&, const posix_spawn_file_actions_t*) { return Status::Err("not on Windows"); }
int64_t windows_new_job(bool) { return 0; }
bool windows_end_job(int64_t) { return false; }
bool windows_job_runs(int64_t) { return false; }
void windows_keep_job(int64_t) {}
void windows_release_job(int64_t) {}
ProgramFile windows_look_at_program(const std::string&) { return ProgramFile::Missing; }
std::string windows_system_folder() { return ""; }
std::string windows_environment_value(const std::string&) { return ""; }
std::vector<std::string> windows_environment_entries() { return {}; }

#endif

uint32_t native_exit_code(uint32_t wait_status) {
    const uint32_t signal_number = wait_status & 0x7Fu;
    return signal_number != 0 ? 128u + signal_number : (wait_status >> 8) & 0xFFu;
}

void require_native_exit_codes() {
#if defined(__COSMOPOLITAN__) && defined(__x86_64__)
    static void (*volatile keep)(uint32_t) = __wrap_TerminateThisProcess;
    (void)keep;
#endif
}

void take_over_std_files() {
    for (const int fd : {STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO}) {
        if (fcntl(fd, F_GETFD) < 0 && errno == EBADF) (void)open("/dev/null", O_RDWR);  // gets the lowest free number
    }
#if defined(__COSMOPOLITAN__) && defined(__x86_64__)
    if (!IsWindows()) return;
    const int64_t in = GetStdHandle(kNtStdInputHandle);
    if (const int64_t position = GetFileType(in) == kNtFileTypeDisk ? win_file_position(in) : 0; position > 0) {
        (void)lseek(STDIN_FILENO, position, SEEK_SET);
    }
    struct stat out {};
    struct stat err {};
    const bool out_is_file = fstat(STDOUT_FILENO, &out) == 0 && S_ISREG(out.st_mode);
    const bool err_is_file = fstat(STDERR_FILENO, &err) == 0 && S_ISREG(err.st_mode);
    if (out_is_file) (void)lseek(STDOUT_FILENO, 0, SEEK_END);
    if (err_is_file) (void)lseek(STDERR_FILENO, 0, SEEK_END);
    const bool same_file = out_is_file && err_is_file && out.st_dev == err.st_dev && out.st_ino == err.st_ino;
    if (same_file) (void)dup2(STDOUT_FILENO, STDERR_FILENO);  // then they share one position
#endif
}

}  // namespace proteus
