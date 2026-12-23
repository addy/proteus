#include "core/program.hpp"

#include "core/process_util.hpp"
#include "core/utf8.hpp"
#include "core/win_process.hpp"
#include "store/store.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <fcntl.h>
#include <map>
#include <poll.h>
#include <set>
#include <signal.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <utility>

extern char** environ;

namespace proteus {

namespace {

// --- Finding a program ---

constexpr size_t kProgFoldersShown = 20;
constexpr const char* kProgWindowsExtensions[] = {".com", ".exe", ".bat", ".cmd"};

bool prog_is_letter(char c) { return std::isalpha(static_cast<unsigned char>(c)) != 0; }
bool prog_is_slash(char c) { return c == '/' || c == '\\'; }

std::string prog_extension(std::string_view file) {
    const size_t dot = file.find_last_of("./\\");
    return dot == std::string_view::npos || file[dot] != '.' ? "" : to_lower(file.substr(dot));
}

bool prog_windows_can_start(std::string_view extension) {
    return std::any_of(std::begin(kProgWindowsExtensions), std::end(kProgWindowsExtensions),
                       [&](const char* e) { return extension == e; });
}

// The Windows form of a full path, or "" for a path that depends on the current folder or drive.
std::string prog_windows_full_path(std::string_view p) {
    std::string out;
    if (p.size() >= 3 && prog_is_letter(p[0]) && p[1] == ':' && prog_is_slash(p[2])) {
        out = p;
    } else if (p.size() >= 2 && p[0] == '/' && prog_is_letter(p[1]) &&
               (p.size() == 2 || p[2] == '/')) {  // /c/tools, as Git Bash writes it
        out = std::string(1, static_cast<char>(std::toupper(static_cast<unsigned char>(p[1])))) + ":" +
              (p.size() == 2 ? "/" : std::string(p.substr(2)));
    } else if (p.size() >= 3 && prog_is_slash(p[0]) && prog_is_slash(p[1]) && !prog_is_slash(p[2])) {
        out = p;  // \\server\share
    }
    std::replace(out.begin(), out.end(), '/', '\\');
    while (out.size() > 3 && out.back() == '\\') out.pop_back();
    return out;
}

// The full path of `name`, which starts from `folder` if it is relative. "" if there is no such path.
std::string prog_full_path(std::string_view name, bool windows, const std::string& folder) {
    while (name.starts_with("./") || (windows && name.starts_with(".\\"))) name.remove_prefix(2);
    if (!windows) return name.starts_with('/') ? std::string(name) : join_path(folder, name);
    if (std::string full = prog_windows_full_path(name); !full.empty()) return full;
    if (name.find(':') != std::string_view::npos) return "";  // C:tool, or a stream of a file
    std::string base = prog_windows_full_path(folder);
    if (base.empty()) return "";
    const bool from_the_top = !name.empty() && prog_is_slash(name[0]);  // \tools, on the current drive
    return prog_windows_full_path((from_the_top ? base.substr(0, 2) : base + "\\") + std::string(name));
}

// The files that a name can stand for. On Windows, npx is npx.cmd.
std::vector<std::string> prog_file_names(const std::string& name, const ProgramPlaces& places) {
    if (!places.windows || prog_windows_can_start(prog_extension(name))) return {name};
    std::vector<std::string> extensions;
    auto add = [&](std::string e) {
        if (prog_windows_can_start(e) &&
            std::find(extensions.begin(), extensions.end(), e) == extensions.end()) {
            extensions.push_back(std::move(e));
        }
    };
    std::string_view rest = places.pathext;
    while (!rest.empty()) {
        const size_t end = std::min(rest.find(';'), rest.size());
        add(to_lower(trim(rest.substr(0, end))));
        rest.remove_prefix(std::min(end + 1, rest.size()));
    }
    for (const char* e : kProgWindowsExtensions) add(e);
    std::vector<std::string> out;
    for (const std::string& e : extensions) out.push_back(name + e);
    out.push_back(name);  // a program without an extension, such as an APE binary
    return out;
}

std::vector<std::string> prog_path_entries(std::string_view path, bool windows) {
    std::vector<std::string> out(1);
    // On Windows, an entry can be in quotes, also to have a ';' in it.
    const bool pairs = std::count(path.begin(), path.end(), '"') % 2 == 0;
    bool quoted = false;
    for (char c : path) {
        if (windows && c == '"') {
            quoted = pairs && !quoted;
        } else if (c == (windows ? ';' : ':') && !quoted) {
            out.emplace_back();
        } else {
            out.back().push_back(c);
        }
    }
    return out;
}

std::string prog_join(const std::vector<std::string>& items) {
    std::string out;
    for (size_t i = 0; i < items.size() && i < kProgFoldersShown; ++i) {
        if (i > 0) out += "; ";
        out += items[i];
    }
    if (items.size() > kProgFoldersShown) {
        out += "; and " + std::to_string(items.size() - kProgFoldersShown) + " more";
    }
    return out;
}

ProgramFile prog_look_at_posix(const std::string& file) {
    struct stat st {};
    if (stat(file.c_str(), &st) != 0) return ProgramFile::Missing;
    return S_ISREG(st.st_mode) && access(file.c_str(), X_OK) == 0 ? ProgramFile::CanStart
                                                                 : ProgramFile::CantStart;
}

// --- The Windows environment ---

std::vector<std::string> prog_environment() {
    std::vector<std::string> out;
    for (char** e = environ; e && *e; ++e) out.emplace_back(*e);
    return out;
}

// As Cosmopolitan has prepared it, before anything else in Proteus can change it.
const std::vector<std::string> g_prog_environment_at_start = prog_environment();

std::string prog_env_key(std::string_view entry) {
    std::string key(entry.substr(0, entry.find('=')));
    for (char& c : key) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return key;
}

// --- Groups that end with Proteus ---

// A group of its own doesn't get the signals that the terminal sends to Proteus, such as Ctrl+C or
// the end of the session. So Proteus passes them on. Only async-signal-safe calls are allowed there,
// hence the fixed list.
std::atomic<pid_t> g_prog_groups[256];
std::atomic<void (*)(int)> g_prog_before_end{nullptr};
std::atomic<bool> g_prog_ends_soon{false};

void prog_end_groups_and_die(int sig) {
    if (void (*call)(int) = g_prog_before_end) call(sig);
    bool any = false;
    for (auto& group : g_prog_groups) {
        if (const pid_t p = group.load(); p > 0 && kill(-p, SIGTERM) == 0) any = true;
    }
    if (any) {
        struct timespec pause {0, 100 * 1000 * 1000};
        (void)nanosleep(&pause, nullptr);
        for (auto& group : g_prog_groups) {
            if (const pid_t p = group.load(); p > 0) (void)kill(-p, SIGKILL);
        }
    }
    struct sigaction dfl {};
    dfl.sa_handler = SIG_DFL;
    (void)sigaction(sig, &dfl, nullptr);
    (void)raise(sig);  // delivered when this handler returns
}

void prog_watch_signals() {
    static const bool installed = [] {
        for (int sig : {SIGINT, SIGTERM, SIGHUP}) {
            struct sigaction now {};
            if (sigaction(sig, nullptr, &now) != 0 || now.sa_handler != SIG_DFL) continue;
            struct sigaction ours {};
            ours.sa_handler = prog_end_groups_and_die;
            (void)sigfillset(&ours.sa_mask);
            (void)sigaction(sig, &ours, nullptr);
        }
        return true;
    }();
    (void)installed;
}

void prog_remember_group(pid_t pid) {
    prog_watch_signals();
    for (auto& group : g_prog_groups) {
        pid_t none = 0;
        if (group.compare_exchange_strong(none, pid)) return;
    }
}

void prog_forget_group(pid_t pid) {
    for (auto& group : g_prog_groups) {
        pid_t it = pid;
        if (group.compare_exchange_strong(it, 0)) return;
    }
}

// --- Starting a program ---

Status prog_check_folder(const std::string& cwd) {
    if (cwd.empty()) return Status::Ok();
    struct stat st {};
    if (stat(cwd.c_str(), &st) != 0) {
        const int err = errno;
        if (err == ENOENT || err == ENOTDIR) return Status::Err("cwd doesn't exist: " + native_path(cwd));
        return Status::Err("cwd can't be used: " + native_path(cwd) + ": " + std::strerror(err));
    }
    if (!S_ISDIR(st.st_mode)) return Status::Err("cwd isn't a folder: " + native_path(cwd));
    return Status::Ok();
}

Result<StartedProgram> prog_start_error(const std::string& program, const std::string& reason) {
    return Result<StartedProgram>::Err("Can't start " + program + ": " + reason);
}

// Whether a program shouldn't inherit that Proteus ignores this signal. SIGPIPE it always ignores, and
// programs would complain in `yes | head -1`. SIGINT it ignores if a script has started it with &, but
// a group is stopped with that.
bool prog_resets_signal(int sig, const ProgramStart& start) {
    return sig == SIGPIPE || (sig == SIGINT && start.own_group);
}

// posix_spawn() only resets signals that this process has changed itself. So change them to what they
// were when it started.
void prog_repeat_ignored_signals() {
    static const bool done = [] {
        for (int sig : {SIGPIPE, SIGINT}) {
            struct sigaction now {};
            if (sigaction(sig, nullptr, &now) == 0 && now.sa_handler == SIG_IGN) (void)sigaction(sig, &now, nullptr);
        }
        return true;
    }();
    (void)done;
}

// The new process for the sandbox, which has to be set up between fork() and exec().
int prog_fork(pid_t* pid, const ProgramStart& start, const char* program, char* const* argv,
              char* const* envp) {
    int report[2]{-1, -1};
    if (!open_pipe(report)) return errno;
    const pid_t child = fork();
    if (child == 0) {
        auto fail = [&] {
            const int err = errno;
            (void)!write(report[1], &err, sizeof(err));
            _exit(127);
        };
        if (start.own_group) (void)setpgid(0, 0);
        const int null_fd = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (dup2(start.in >= 0 ? start.in : null_fd, STDIN_FILENO) < 0 ||
            dup2(start.out >= 0 ? start.out : null_fd, STDOUT_FILENO) < 0 ||
            dup2(start.err >= 0 ? start.err : null_fd, STDERR_FILENO) < 0) {
            fail();
        }
        if (!start.cwd.empty() && chdir(start.cwd.c_str()) != 0) fail();
        for (int sig : {SIGPIPE, SIGINT}) {
            if (prog_resets_signal(sig, start)) signal(sig, SIG_DFL);
        }
        start.before_exec();
        execve(program, argv, envp);
        fail();
    }
    int rc = child < 0 ? errno : 0;
    close(report[1]);
    if (child > 0) {
        if (start.own_group) (void)setpgid(child, child);
        ssize_t n = 0;
        while ((n = read(report[0], &rc, sizeof(rc))) < 0 && errno == EINTR) {}
        if (n != static_cast<ssize_t>(sizeof(rc))) rc = 0;
        if (rc != 0) {
            while (waitpid(child, nullptr, 0) < 0 && errno == EINTR) {}
        }
        *pid = child;
    }
    close(report[0]);
    return rc;
}

ArgumentRules prog_argument_rules(const std::string& program) {
    const size_t slash = program.find_last_of('\\');
    const std::string folder = program.substr(0, slash == std::string::npos ? 0 : slash);
    const std::string name = to_lower(program.substr(folder.size()));
    auto exists = [](const std::string& file) { return access(file.c_str(), F_OK) == 0; };
    if (exists(folder + "\\msys-2.0.dll") || exists(folder + "\\cygwin1.dll")) return ArgumentRules::Msys;
    // Git's bin\bash.exe passes its command line on to usr\bin\bash.exe.
    if ((name == "\\bash.exe" || name == "\\sh.exe") && exists(folder + "\\..\\usr\\bin\\msys-2.0.dll")) {
        return ArgumentRules::Msys;
    }
    return ArgumentRules::Microsoft;
}

Result<StartedProgram> prog_start_windows(const ProgramStart& start, const std::string& program,
                                          const ProgramPlaces& places,
                                          const posix_spawn_file_actions_t* actions) {
    WindowsStart win;
    win.program = program;
    win.folder = start.cwd;

    std::vector<std::string> env = start.env.empty() ? prog_environment() : start.env;

    const std::string extension = prog_extension(program);
    const bool batch = extension == ".bat" || extension == ".cmd";
    const bool cmd = batch || to_lower(program).ends_with("\\cmd.exe");
    if (const std::string folder = prog_full_path(start.cwd, true, places.folder);
        cmd && folder.starts_with("\\\\")) {
        return prog_start_error(program, "cmd.exe can't work in the network folder " + folder +
                                             ". It would run in the Windows folder instead");
    }
    if (batch) {
        const std::vector<std::string> args(start.argv.begin() + 1, start.argv.end());
        auto rest = batch_file_arguments(program, args);
        if (!rest.ok()) return prog_start_error(program, rest.error->message);
        win.program = places.system + "\\cmd.exe";
        win.command_line = "cmd.exe " + *rest.value;
        // Without this, cmd.exe looks in the current folder first when the file names a program.
        env.push_back("NoDefaultCurrentDirectoryInExePath=1");
    } else {
        const ArgumentRules rules = prog_argument_rules(program);
        const bool plain_name = start.argv[0].find_first_of("/\\") == std::string::npos;
        win.command_line = quote_windows_argument(plain_name ? start.argv[0] : program, ArgumentRules::Microsoft);
        for (size_t i = 1; i < start.argv.size(); ++i) {
            win.command_line += " " + quote_windows_argument(start.argv[i], rules);
        }
        if (!start.raw_arguments.empty()) win.command_line += " " + start.raw_arguments;
    }
    win.environment = windows_environment(env, g_prog_environment_at_start, windows_environment_entries());

    if (to_valid_utf8(win.command_line) != win.command_line) {
        return prog_start_error(program, "an argument isn't valid UTF-8, so it can't be passed on unchanged");
    }
    // The limit of cmd.exe is lower than that of Windows itself.
    const size_t length = utf8_to_utf16(win.command_line).size(), limit = cmd ? 8191 : 32766;
    if (length > limit) {
        return prog_start_error(program, "the command line has " + std::to_string(length) +
                                             " characters, and the limit is " + std::to_string(limit));
    }

    win.job = windows_new_job(start.ends_with_us);
    pid_t pid = -1;
    const Status spawned = windows_spawn(&pid, win, actions);
    if (win.job != 0 && !win.in_job) {
        windows_release_job(win.job);
        win.job = 0;
    }
    if (!spawned.ok()) return prog_start_error(program, spawned.error->message);
    return Result<StartedProgram>::Ok(StartedProgram(pid, start.own_group, win.job));
}

}  // namespace

ProgramPlaces system_program_places() {
    ProgramPlaces places;
    places.windows = process_is_windows_host();
    char folder[4096];
    if (getcwd(folder, sizeof(folder)) != nullptr) places.folder = folder;
    if (places.windows) {
        places.path = windows_environment_value("PATH");
        places.pathext = windows_environment_value("PATHEXT");
        places.system = windows_system_folder();
        places.look_at = windows_look_at_program;
        return places;
    }
    const char* path = std::getenv("PATH");
    places.path = path && *path ? path : "/usr/local/bin:/usr/bin:/bin";
    places.look_at = prog_look_at_posix;
    return places;
}

Result<std::string> find_program(std::string_view name) {
    return find_program(name, system_program_places());
}

// The name of a program that isn't there. If somebody has written a whole command line, there can be a key behind the
// program, so only folders that exist and one more word are shown.
static std::string prog_shown_name(std::string_view name) {
    size_t start = 0;
    for (size_t i = name.find_first_of("/\\"); i != std::string_view::npos; i = name.find_first_of("/\\", i + 1)) {
        struct stat folder {};
        const std::string path = normalize_slashes(std::string(name.substr(0, i + 1)));
        if (stat(path.c_str(), &folder) != 0 || !S_ISDIR(folder.st_mode)) break;
        start = i + 1;
    }
    const size_t blank = name.find_first_of(" \t\r\n", start);
    return std::string(name.substr(0, blank)) + (blank == std::string_view::npos ? "" : " ...");
}

Result<std::string> find_program(std::string_view name, const ProgramPlaces& places) {
    using R = Result<std::string>;
    const std::string shown(name);
    if (trim(name).empty()) return R::Err("The name of the program is empty");

    if (name.find_first_of(places.windows ? "/\\:" : "/") != std::string_view::npos) {
        const std::string full = prog_full_path(name, places.windows, places.folder);
        bool there = false;
        if (!full.empty()) {
            for (const std::string& file : prog_file_names(full, places)) {
                const ProgramFile state = places.look_at(file);
                if (state == ProgramFile::CanStart) return R::Ok(file);
                there = there || state == ProgramFile::CantStart;
            }
        }
        if (!there) {
            const std::string start = prog_shown_name(name);
            return R::Err("Can't start " + start + ": there is no such file" +
                          (full.empty() || full == shown || start != shown ? "" : " (" + full + ")"));
        }
        return R::Err("Can't start " + full + ": " +
                      (places.windows ? "Windows starts only .exe, .com, .bat and .cmd files. For a script, "
                                        "name its interpreter as the program and the script as an argument"
                                      : "it isn't an executable file"));
    }

    std::vector<std::string> folders, left_out;
    auto add = [&](std::string f) {
        const bool known = std::any_of(folders.begin(), folders.end(), [&](const std::string& other) {
            return places.windows ? to_lower(other) == to_lower(f) : other == f;
        });
        if (!known) folders.push_back(std::move(f));
    };
    auto add_system = [&] {
        if (!places.windows || places.system.empty()) return;
        add(places.system);
        add(places.system + "\\WindowsPowerShell\\v1.0");
    };
    std::string base = to_lower(name);
    if (base.ends_with(".exe")) base.resize(base.size() - 4);
    if (base == "cmd" || base == "powershell" || base == "rundll32") add_system();  // these are Windows's own
    for (const std::string& raw : prog_path_entries(places.path, places.windows)) {
        const std::string entry = trim(raw);
        std::string full = places.windows ? prog_windows_full_path(entry)
                                          : (entry.starts_with('/') ? raw : std::string());
        if (!full.empty()) add(std::move(full));
        else if (!entry.empty()) left_out.push_back(entry);
    }
    add_system();

    for (const std::string& dir : folders) {
        const std::string file = places.windows ? dir + (dir.ends_with('\\') ? "" : "\\") + shown
                                                : join_path(dir, name);
        for (const std::string& candidate : prog_file_names(file, places)) {
            if (places.look_at(candidate) == ProgramFile::CanStart) return R::Ok(candidate);
        }
    }
    std::string message = prog_shown_name(name) + " wasn't found. Proteus looked in: " +
                          (folders.empty() ? "nothing, as PATH has no folders" : prog_join(folders));
    if (!left_out.empty()) {
        message += ". Left out, because they aren't full paths: " + prog_join(left_out);
    }
    return R::Err(std::move(message));
}

bool is_wsl_bash(std::string_view program) {
    std::string file = to_lower(program);
    std::replace(file.begin(), file.end(), '\\', '/');
    return file.ends_with("/system32/bash.exe") || file.ends_with("/microsoft/windowsapps/bash.exe");
}

std::string find_windows_bash(std::string_view name, const ProgramPlaces& places,
                              const std::vector<std::string>& git_folders) {
    std::vector<std::string> folders;
    if (auto git = find_program("git", places); git.ok()) {
        // Git\cmd\git.exe, Git\bin\git.exe or Git\mingw64\bin\git.exe
        std::string folder = *git.value;
        for (size_t slash = folder.rfind('\\');
             slash != std::string::npos && slash > 2 && folders.size() < 3; slash = folder.rfind('\\')) {
            folder.resize(slash);
            folders.push_back(folder);
        }
    }
    folders.insert(folders.end(), git_folders.begin(), git_folders.end());
    for (const std::string& folder : folders) {
        const std::string file = folder + "\\bin\\" + std::string(name) + ".exe";
        if (places.look_at(folder + "\\usr\\bin\\msys-2.0.dll") != ProgramFile::Missing &&
            places.look_at(file) == ProgramFile::CanStart) {
            return file;
        }
    }
    ProgramPlaces without_wsl = places;
    without_wsl.look_at = [&places](const std::string& file) {
        return is_wsl_bash(file) ? ProgramFile::Missing : places.look_at(file);
    };
    auto other = find_program(name, without_wsl);
    return other.ok() ? *other.value : "";
}

std::string find_windows_bash(std::string_view name) {
    std::vector<std::string> git_folders;
    if (const std::string f = original_env_value("ProgramFiles"); !f.empty()) git_folders.push_back(f + "\\Git");
    if (const std::string f = original_env_value("LOCALAPPDATA"); !f.empty()) {
        git_folders.push_back(f + "\\Programs\\Git");
    }
    return find_windows_bash(name, system_program_places(), git_folders);
}

std::string quote_windows_argument(std::string_view arg, ArgumentRules rules) {
    const bool msys = rules == ArgumentRules::Msys;
    if (!msys && !arg.empty() && arg.find_first_of(" \t\r\n\v\"'*?") == std::string_view::npos) {
        return std::string(arg);
    }
    std::string out = "\"";
    size_t backslashes = 0;
    for (char c : arg) {
        if (c == '\\') {
            ++backslashes;
        } else {
            // Microsoft: backslashes only count in front of a quote.
            out.append(msys || c == '"' ? 2 * backslashes : backslashes, '\\');
            backslashes = 0;
            if (c == '"') out += '\\';
            out += c;
        }
    }
    out.append(2 * backslashes, '\\');
    return out + '"';
}

Result<std::string> batch_file_arguments(const std::string& file, const std::vector<std::string>& args) {
    using R = Result<std::string>;
    if (file.find('"') != std::string::npos) return R::Err("its name contains a double quote");
    // Everything is inside one more pair of quotes, which cmd.exe removes.
    std::string out = "/e:ON /v:OFF /d /s /c \"\"" + file + "\"";
    for (const std::string& arg : args) {
        if (arg.find_first_of("\r\n") != std::string::npos) {
            return R::Err("cmd.exe can't pass on an argument with a line break");
        }
        const bool quote = arg.empty() || arg.back() == '\\' ||
                           std::any_of(arg.begin(), arg.end(), [](unsigned char c) {
                               return c < 0x80 && !std::isalnum(c) && !std::strchr("#$*+-./:?@\\_", c);
                           });
        out += quote ? " \"" : " ";
        size_t backslashes = 0;
        for (char c : arg) {
            if (c == '\\') {
                ++backslashes;
            } else {
                if (c == '"') out.append(backslashes, '\\') += '"';
                if (c == '%') out += "%%cd:~,";  // so that %NAME% isn't replaced by a variable
                backslashes = 0;
            }
            out += c;
        }
        if (quote) out.append(backslashes, '\\') += '"';
    }
    return R::Ok(out + '"');
}

std::vector<std::string> windows_environment(const std::vector<std::string>& env,
                                             const std::vector<std::string>& inherited,
                                             const std::vector<std::string>& original) {
    std::map<std::string, std::string> from_windows, out;  // by the name in upper case
    for (const std::string& entry : original) from_windows[prog_env_key(entry)] = entry;
    const std::set<std::string_view> ours(inherited.begin(), inherited.end());
    for (const std::string& entry : env) {
        const size_t eq = entry.find('=');
        if (eq == std::string::npos || eq == 0) continue;  // cmd.exe keeps notes in names that start with =
        const std::string key = prog_env_key(entry);
        if (ours.count(entry) == 0) {
            out[key] = entry;
        } else if (const auto o = from_windows.find(key); o != from_windows.end()) {
            out[key] = o->second;
        }
    }
    // Many programs don't start without this one, PowerShell among them.
    if (const auto o = from_windows.find("SYSTEMROOT"); o != from_windows.end()) out.insert(*o);
    std::vector<std::string> entries;
    for (auto& [_, entry] : out) entries.push_back(std::move(entry));
    return entries;
}

namespace {

bool prog_reap(pid_t pid, int* status, int flags) {
    pid_t r = 0;
    do r = waitpid(pid, status, flags);
    while (r < 0 && errno == EINTR);
    return r != 0;
}

std::string prog_proc_file(const std::string& path) {
    std::string out;
    char buf[4096];
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    for (ssize_t n = 0; fd >= 0 && (n = read(fd, buf, sizeof(buf))) > 0;) out.append(buf, static_cast<size_t>(n));
    if (fd >= 0) close(fd);
    return out;
}

// Calls `each` for all programs that /proc has: with the number, the state, the parent, and the group.
void prog_each(DIR* proc, const std::function<void(pid_t, char, int, int)>& each) {
    while (const dirent* entry = readdir(proc)) {
        const pid_t pid = std::atoi(entry->d_name);
        if (pid <= 0) continue;
        const std::string stat = prog_proc_file("/proc/" + std::to_string(pid) + "/stat");  // pid (name) state parent group
        const size_t name_end = stat.rfind(") ");
        char state = 0;
        int parent = 0, group = 0;
        if (name_end != std::string::npos && std::sscanf(stat.c_str() + name_end + 2, "%c %d %d", &state, &parent, &group) == 3) each(pid, state, parent, group);
    }
}

// What still runs in a group, in a form that kill() takes: on Linux the programs, elsewhere the group.
// `all` includes programs that ignore Ctrl+C. They were started with & or nohup, to go on.
std::vector<pid_t> prog_left_in_group(pid_t group, bool all) {
    std::vector<pid_t> left;
    if (kill(-group, 0) != 0 && errno != EPERM) return left;
    DIR* proc = process_is_linux_host() ? opendir("/proc") : nullptr;
    if (!proc) return {-group};
    prog_each(proc, [&](pid_t pid, char state, int, int its_group) {
        if (its_group != group || state == 'Z') return;
        const std::string status = all ? "" : prog_proc_file("/proc/" + std::to_string(pid) + "/status");
        const size_t ignored = status.find("\nSigIgn:");
        const bool ignores_it = ignored != std::string::npos &&
                                (std::strtoull(status.c_str() + ignored + 8, nullptr, 16) >> (SIGINT - 1) & 1) != 0;
        if (all || pid == group || !ignores_it) left.push_back(pid);
    });
    closedir(proc);
    return left;
}

}  // namespace

StartedProgram::StartedProgram(pid_t pid, bool own_group, int64_t job)
    : pid_(pid), own_group_(own_group), ends_with_us_(own_group && !process_is_windows_host()), job_(job) {
    if (ends_with_us_) prog_remember_group(pid_);
}

StartedProgram& StartedProgram::operator=(StartedProgram&& other) noexcept {
    std::swap(pid_, other.pid_);
    std::swap(own_group_, other.own_group_);
    std::swap(ends_with_us_, other.ends_with_us_);
    std::swap(job_, other.job_);
    return *this;
}

bool StartedProgram::has_ended(int* exit_code) {
    int status = 0;
    if (!prog_reap(pid_, &status, WNOHANG)) return false;
    *exit_code = decode_wait_status(status);
    return true;
}

void StartedProgram::ask_to_stop() {
    if (pid_ > 0 && !process_is_windows_host()) (void)kill(own_group_ ? -pid_ : pid_, SIGTERM);
}

void StartedProgram::kill_all() {
    if (pid_ <= 0) return;
    if (process_is_windows_host()) {
        if (job_ == 0 || !windows_end_job(job_)) (void)kill(pid_, SIGKILL);
    } else {
        (void)kill(own_group_ ? -pid_ : pid_, SIGKILL);
    }
}

// A program that is stopped starts nothing more. The numbers of its children stay theirs, too, because it can't take note of
// their end. So every program is stopped before anybody looks for its children, and none of another program is ended.
void StartedProgram::kill_with_children() {
    if (pid_ <= 0 || own_group_ || process_is_windows_host()) return kill_all();
    std::vector<pid_t> stopped = {pid_};
    (void)kill(pid_, SIGSTOP);
    for (size_t looked_at = 0; looked_at < stopped.size();) {
        looked_at = stopped.size();
        for (const auto& [pid, parent] : programs_and_parents(/*ask_ps=*/!process_is_linux_host())) {
            const auto end = stopped.begin() + static_cast<ptrdiff_t>(looked_at);
            if (std::find(stopped.begin(), end, parent) == end || std::find(stopped.begin(), stopped.end(), pid) != stopped.end()) continue;
            (void)kill(pid, SIGSTOP);
            stopped.push_back(pid);
        }
    }
    for (const pid_t pid : stopped) (void)kill(pid, SIGKILL);
}

std::vector<std::pair<pid_t, pid_t>> programs_and_parents(bool ask_ps) {
    std::vector<std::pair<pid_t, pid_t>> all;
    if (!ask_ps) {
        if (DIR* proc = opendir("/proc")) {
            prog_each(proc, [&](pid_t pid, char, int parent, int) { all.emplace_back(pid, parent); });
            closedir(proc);
        }
        return all;
    }
    // Not with run_program(), which starts nothing more once Proteus has to end.
    int fds[2];
    if (!open_pipe(fds)) return all;
    ProgramStart ps;
    ps.argv = {"/bin/ps", "-A", "-o", "pid=", "-o", "ppid="};
    ps.out = fds[1];
    ps.own_group = true;
    auto started = start_program(ps);
    close(fds[1]);
    std::string text;
    if (started.ok()) {
        const int64_t until = unix_now_ms() + 1000;
        char buf[4096];
        while (true) {
            struct pollfd ready {fds[0], POLLIN, 0};
            const int64_t left = until - unix_now_ms();
            if (left <= 0) break;
            if (poll(&ready, 1, static_cast<int>(left)) <= 0) continue;
            const ssize_t n = read(fds[0], buf, sizeof(buf));
            if (n > 0) text.append(buf, static_cast<size_t>(n));
            else if (n == 0 || errno != EINTR) break;
        }
        started.value->kill_all();
        (void)prog_reap(started.value->pid(), nullptr, 0);
    }
    close(fds[0]);
    const char* at = text.c_str();
    int pid = 0, parent = 0, length = 0;
    for (; std::sscanf(at, "%d %d%n", &pid, &parent, &length) == 2; at += length) all.emplace_back(pid, parent);
    return all;
}

bool StartedProgram::anything_runs() const {
    if (pid_ <= 0) return false;
    if (process_is_windows_host()) return job_ != 0 && windows_job_runs(job_);
    if (own_group_) return !prog_left_in_group(pid_, /*all=*/true).empty();
    return kill(pid_, 0) == 0 || errno == EPERM;
}

void StartedProgram::outlive_us() {
    if (ends_with_us_) prog_forget_group(pid_);
    ends_with_us_ = false;
    if (job_ != 0) windows_keep_job(job_);
}

void StartedProgram::release() {
    if (ends_with_us_) prog_forget_group(pid_);
    ends_with_us_ = false;
    if (job_ != 0) windows_release_job(job_);
    pid_ = -1;
    job_ = 0;
}

void end_programs_and_die(int sig) { prog_end_groups_and_die(sig); }

void end_soon() { g_prog_ends_soon.store(true); }

bool ends_soon() { return g_prog_ends_soon.load(); }

bool open_pipe(int fds[2]) {
    // Writing to a program that has ended should be an error, and not the end of Proteus.
    static const auto before = signal(SIGPIPE, SIG_IGN);
    (void)before;
    return pipe2(fds, O_CLOEXEC) == 0;
}

std::string original_env_value(const std::string& name) {
    if (process_is_windows_host()) return windows_environment_value(name);
    const char* value = std::getenv(name.c_str());
    return value ? value : "";
}

void before_signal_ends_us(void (*call)(int sig)) {
    g_prog_before_end = call;
    prog_watch_signals();
}

Result<StartedProgram> start_program(const ProgramStart& start) {
    using R = Result<StartedProgram>;
    if (start.argv.empty()) return R::Err("No program was given");
    for (const std::string& arg : start.argv) {
        if (arg.find('\0') != std::string::npos || start.raw_arguments.find('\0') != std::string::npos) {
            return prog_start_error(start.argv[0], "an argument contains a NUL character, which can't be passed on");
        }
    }
    if (Status folder = prog_check_folder(start.cwd); !folder.ok()) return R::Err(folder.error->message);
    const ProgramPlaces places = system_program_places();
    auto program = find_program(start.argv[0], places);
    if (!program.ok()) return R::Err(program.error->message);

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    auto connect = [&](int fd, int target, int mode) {
        if (fd >= 0) posix_spawn_file_actions_adddup2(&actions, fd, target);
        else posix_spawn_file_actions_addopen(&actions, target, "/dev/null", mode, 0);
    };
    connect(start.in, STDIN_FILENO, O_RDONLY);
    connect(start.out, STDOUT_FILENO, O_WRONLY);
    connect(start.err, STDERR_FILENO, O_WRONLY);

    if (places.windows) {
        auto started = prog_start_windows(start, *program.value, places, &actions);
        posix_spawn_file_actions_destroy(&actions);
        return started;
    }

    std::vector<char*> argv, envp;
    for (const std::string& arg : start.argv) argv.push_back(const_cast<char*>(arg.c_str()));
    argv.push_back(nullptr);
    for (const std::string& entry : start.env) envp.push_back(const_cast<char*>(entry.c_str()));
    envp.push_back(nullptr);
    char* const* env = start.env.empty() ? environ : envp.data();

    pid_t pid = -1;
    int rc = 0;
    if (start.before_exec) {
        rc = prog_fork(&pid, start, program.value->c_str(), argv.data(), env);
    } else {
        if (!start.cwd.empty()) posix_spawn_file_actions_addchdir_np(&actions, start.cwd.c_str());
        posix_spawnattr_t attr;
        posix_spawnattr_init(&attr);
        prog_repeat_ignored_signals();
        sigset_t usual;
        sigemptyset(&usual);
        for (int sig : {SIGPIPE, SIGINT}) {
            if (prog_resets_signal(sig, start)) sigaddset(&usual, sig);
        }
        posix_spawnattr_setsigdefault(&attr, &usual);
        posix_spawnattr_setpgroup(&attr, 0);
        posix_spawnattr_setflags(&attr, static_cast<short>(POSIX_SPAWN_SETSIGDEF |
                                                           (start.own_group ? POSIX_SPAWN_SETPGROUP : 0)));
        rc = posix_spawn(&pid, program.value->c_str(), &actions, &attr, argv.data(), env);
        posix_spawnattr_destroy(&attr);
    }
    posix_spawn_file_actions_destroy(&actions);
    if (rc != 0) return prog_start_error(*program.value, std::strerror(rc));
    return R::Ok(StartedProgram(pid, start.own_group, 0));
}

// --- Running a program to its end ---

namespace {

// Stops a program and all it started: as Ctrl+C does it, and after `patience_ms` for good. What was started with & or
// nohup goes on, except when a signal ends Proteus.
void prog_stop(StartedProgram& program, int patience_ms, int* exit_code) {
    const pid_t pid = program.pid();
    if (process_is_windows_host()) {
        program.kill_all();
    } else {
        (void)kill(-pid, SIGINT);
        const int64_t until = unix_now_ms() + patience_ms;
        bool ended = false, asked = false;
        std::vector<pid_t> left;
        while (true) {
            ended = ended || program.has_ended(exit_code);
            const bool all = ends_soon();
            left = prog_left_in_group(pid, all);
            const int64_t time_left = until - unix_now_ms();
            if (left.empty() || time_left <= 0) break;
            if (all && !asked && time_left <= patience_ms / 2) {  // whatever is still there may ignore Ctrl+C
                program.ask_to_stop();
                asked = true;
            }
            usleep(10000);
        }
        for (const pid_t p : left) (void)kill(p, SIGKILL);
        if (ended) return;
    }
    int status = 0;
    (void)prog_reap(pid, &status, 0);
    *exit_code = decode_wait_status(status);
}

// Lets another program read what programs print that have been left running, or they would end at
// their next line. It goes on when Proteus has ended.
void prog_read_on(int fd) {
    (void)fcntl(fd, F_SETFL, 0);
    ProgramStart reader;
    reader.argv = {"cat"};
    if (const ProgramPlaces places = system_program_places(); places.windows) {
        reader.argv = {places.system + "\\findstr.exe", "x"};
    }
    reader.in = fd;
    reader.own_group = true;
    auto started = start_program(reader);
    close(fd);
    if (!started.ok()) return;
    std::thread([pid = started.value->pid()] { (void)prog_reap(pid, nullptr, 0); }).detach();
}

}  // namespace

PipeReader::PipeReader(int fd) : fd_(fd) { (void)fcntl(fd_, F_SETFL, O_NONBLOCK); }

void PipeReader::close() {
    if (is_open()) (void)::close(take());
}

void PipeReader::read_for(int64_t ms, const std::function<void(std::string_view)>& printed) {
    if (!is_open()) {
        usleep(static_cast<unsigned>(ms) * 1000);
        return;
    }
    struct pollfd pfd {fd_, POLLIN, 0};
    (void)poll(&pfd, 1, static_cast<int>(ms));
    buf_.resize(65536);
    for (int i = 0; is_open() && i < 64; ++i) {
        const ssize_t n = read(fd_, buf_.data(), buf_.size());
        if (n > 0) printed(std::string_view(buf_.data(), static_cast<size_t>(n)));
        else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        else if (n == 0 || errno != EINTR) close();
    }
}

Result<ProgramEnd> run_program(ProgramStart start, int64_t timeout_ms,
                               const std::function<void(std::string_view)>& printed,
                               const std::function<bool()>& cancelled,
                               const std::function<void(StartedProgram, PipeReader)>& goes_on) {
    using R = Result<ProgramEnd>;
    int fds[2]{-1, -1};
    if (!open_pipe(fds)) return R::Err(std::string("pipe() failed: ") + std::strerror(errno));
    start.out = start.err = fds[1];
    start.own_group = start.ends_with_us = true;
    const int64_t deadline = unix_now_ms() + timeout_ms;
    auto program = start_program(start);
    ::close(fds[1]);
    PipeReader out(fds[0]);
    if (!program.ok()) return R::Err(program.error->message);

    ProgramEnd end;
    for (int64_t pause = 1;; pause = std::min<int64_t>(pause * 2, 35)) {
        // If nothing can print any more, the program is about to end.
        out.read_for(std::clamp<int64_t>(deadline - unix_now_ms(), 0, out.is_open() ? 35 : pause), printed);
        if (program.value->has_ended(&end.exit_code)) break;
        end.cancelled = cancelled && cancelled();
        end.timed_out = !end.cancelled && unix_now_ms() >= deadline;
        if (end.timed_out && goes_on) {
            goes_on(std::move(*program.value), std::move(out));
            return R::Ok(end);
        }
        if (end.cancelled || end.timed_out) {
            prog_stop(*program.value, end.cancelled ? 200 : 1500, &end.exit_code);
            break;
        }
    }
    if (out.is_open()) out.read_for(0, printed);  // what it printed last
    if (out.is_open()) prog_read_on(out.take());
    return R::Ok(end);
}

}  // namespace proteus
