#include "tools/tools.hpp"

#include "llm/provider_auth.hpp"
#include "yyjson.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <regex.h>
#include <signal.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#endif

extern char** environ;

namespace proteus {

namespace {

static std::string json_get_str(yyjson_val* obj, const char* key, const char* def = "") {
    if (!obj) return def;
    yyjson_val* v = yyjson_obj_get(obj, key);
    return yyjson_is_str(v) ? yyjson_get_str(v) : def;
}

static int64_t json_get_i64(yyjson_val* obj, const char* key, int64_t def = 0) {
    if (!obj) return def;
    yyjson_val* v = yyjson_obj_get(obj, key);
    if (yyjson_is_sint(v)) return yyjson_get_sint(v);
    if (yyjson_is_uint(v)) return static_cast<int64_t>(yyjson_get_uint(v));
    return def;
}

static bool json_get_bool(yyjson_val* obj, const char* key, bool def = false) {
    if (!obj) return def;
    yyjson_val* v = yyjson_obj_get(obj, key);
    if (yyjson_is_bool(v)) return yyjson_get_bool(v);
    return def;
}

static bool is_absolute_path(std::string_view p) {
    if (p.empty()) return false;
    if (p[0] == '/' || p[0] == '\\') return true;
    if (p.size() >= 2 && std::isalpha(static_cast<unsigned char>(p[0])) && p[1] == ':') return true;
    return false;
}

static bool looks_binary(std::string_view data) {
    size_t check = data.size() < 4096 ? data.size() : 4096;
    for (size_t i = 0; i < check; ++i) {
        if (data[i] == '\0') return true;
    }
    return false;
}

static std::vector<std::string> split_lines(std::string_view text) {
    std::vector<std::string> lines;
    size_t pos = 0;
    while (pos <= text.size()) {
        size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) {
            if (pos < text.size()) {
                std::string line(text.substr(pos));
                if (!line.empty() && line.back() == '\r') line.pop_back();
                lines.push_back(std::move(line));
            }
            break;
        }
        std::string line(text.substr(pos, nl - pos));
        if (!line.empty() && line.back() == '\r') line.pop_back();
        lines.push_back(std::move(line));
        pos = nl + 1;
    }
    return lines;
}

static std::string make_simple_diff(const std::string& path,
                                    std::string_view old_text,
                                    std::string_view new_text) {
    auto a = split_lines(old_text);
    auto b = split_lines(new_text);
    size_t prefix = 0;
    while (prefix < a.size() && prefix < b.size() && a[prefix] == b[prefix]) ++prefix;

    size_t suffix = 0;
    while (suffix < a.size() - prefix && suffix < b.size() - prefix &&
           a[a.size() - 1 - suffix] == b[b.size() - 1 - suffix]) {
        ++suffix;
    }

    size_t ctx_start = (prefix > 2) ? (prefix - 2) : 0;
    size_t a_end = a.size() - suffix;
    size_t b_end = b.size() - suffix;
    size_t ctx_after = suffix < 2 ? suffix : 2;

    std::string out = "--- " + path + "\n+++ " + path + "\n";
    char hdr[128];
    std::snprintf(hdr, sizeof(hdr), "@@ -%zu,%zu +%zu,%zu @@\n",
                  ctx_start + 1, (a_end - ctx_start) + ctx_after,
                  ctx_start + 1, (b_end - ctx_start) + ctx_after);
    out += hdr;

    for (size_t i = ctx_start; i < prefix; ++i) out += " " + a[i] + "\n";
    size_t shown = 0;
    for (size_t i = prefix; i < a_end && shown < 80; ++i, ++shown) out += "-" + a[i] + "\n";
    if (a_end - prefix > 80) out += "-(...truncated)\n";
    shown = 0;
    for (size_t i = prefix; i < b_end && shown < 80; ++i, ++shown) out += "+" + b[i] + "\n";
    if (b_end - prefix > 80) out += "+(...truncated)\n";
    for (size_t i = 0; i < ctx_after; ++i) out += " " + a[a_end + i] + "\n";
    return out;
}

static std::vector<std::string> load_gitignore_patterns(const std::string& dir) {
    std::vector<std::string> pats = {".git", ".git/**", "node_modules", "node_modules/**"};
    auto raw = OverlayFS::read_raw_file(join_path(dir, ".gitignore"));
    if (!raw.ok()) return pats;
    for (const auto& line_raw : split_lines(*raw.value)) {
        std::string line = trim(line_raw);
        if (line.empty() || line[0] == '#' || line[0] == '!') continue;
        while (line.size() > 1 && line.back() == '/') line.pop_back();
        if (line.starts_with("./")) line = line.substr(2);
        if (line.starts_with("/")) line = line.substr(1);
        pats.push_back(line);
        pats.push_back("**/" + line);
        pats.push_back(line + "/**");
        pats.push_back("**/" + line + "/**");
    }
    return pats;
}

static bool is_ignored_rel(const std::string& rel, const std::vector<std::string>& pats) {
    for (const auto& p : pats) {
        if (glob_match(p, rel)) return true;
    }
    return false;
}

static void walk_files_recursive(const std::string& root_abs,
                                 const std::string& rel_prefix,
                                 const std::vector<std::string>& ignore_pats,
                                 std::vector<std::string>& out_rel,
                                 size_t max_files) {
    if (out_rel.size() >= max_files) return;
    std::string cur_dir = rel_prefix.empty() ? root_abs : join_path(root_abs, rel_prefix);
    DIR* dir = opendir(cur_dir.c_str());
    if (!dir) return;

    struct DirEnt {
        std::string name;
        unsigned char d_type = DT_UNKNOWN;
    };
    std::vector<DirEnt> entries;
    while (struct dirent* ent = readdir(dir)) {
        const char* dn = ent->d_name;
        if (dn[0] == '.' && (dn[1] == '\0' || (dn[1] == '.' && dn[2] == '\0'))) continue;
        entries.push_back(DirEnt{dn, ent->d_type});
    }
    closedir(dir);
    std::sort(entries.begin(), entries.end(),
              [](const DirEnt& a, const DirEnt& b) { return a.name < b.name; });

    for (const auto& entry : entries) {
        if (out_rel.size() >= max_files) break;
        std::string rel = rel_prefix.empty() ? entry.name : (rel_prefix + "/" + entry.name);
        if (is_ignored_rel(rel, ignore_pats)) continue;

        if (entry.d_type == DT_LNK) continue;
        if (entry.d_type == DT_DIR) {
            walk_files_recursive(root_abs, rel, ignore_pats, out_rel, max_files);
        } else if (entry.d_type == DT_REG) {
            out_rel.push_back(std::move(rel));
        } else {
            std::string abs = join_path(root_abs, rel);
            struct stat st {};
            if (lstat(abs.c_str(), &st) != 0) continue;
            if (S_ISLNK(st.st_mode)) continue;
            if (S_ISDIR(st.st_mode)) {
                walk_files_recursive(root_abs, rel, ignore_pats, out_rel, max_files);
            } else if (S_ISREG(st.st_mode)) {
                out_rel.push_back(std::move(rel));
            }
        }
    }
}

static std::string strip_html_to_text(std::string_view html) {
    std::string out;
    out.reserve(html.size() / 2);
    bool in_tag = false;
    bool in_script = false;
    bool in_style = false;
    bool last_space = false;

    for (size_t i = 0; i < html.size(); ++i) {
        char c = html[i];
        if (!in_tag && c == '<') {
            in_tag = true;
            std::string tag_head = to_lower(html.substr(i + 1, 10));
            if (tag_head.starts_with("script")) in_script = true;
            else if (tag_head.starts_with("/script")) in_script = false;
            else if (tag_head.starts_with("style")) in_style = true;
            else if (tag_head.starts_with("/style")) in_style = false;
            else if (tag_head.starts_with("p") || tag_head.starts_with("br") ||
                     tag_head.starts_with("div") || tag_head.starts_with("li") ||
                     tag_head.starts_with("h1") || tag_head.starts_with("h2") ||
                     tag_head.starts_with("h3") || tag_head.starts_with("tr")) {
                if (!out.empty() && out.back() != '\n') out.push_back('\n');
                last_space = true;
            }
            continue;
        }
        if (in_tag) {
            if (c == '>') in_tag = false;
            continue;
        }
        if (in_script || in_style) continue;

        if (c == '&') {
            std::string_view rem = html.substr(i);
            if (rem.starts_with("&amp;"))  { out.push_back('&'); i += 4; last_space = false; continue; }
            if (rem.starts_with("&lt;"))   { out.push_back('<'); i += 3; last_space = false; continue; }
            if (rem.starts_with("&gt;"))   { out.push_back('>'); i += 3; last_space = false; continue; }
            if (rem.starts_with("&quot;")) { out.push_back('"'); i += 5; last_space = false; continue; }
            if (rem.starts_with("&nbsp;")) { out.push_back(' '); i += 5; last_space = true; continue; }
        }

        if (c == '\r') continue;
        if (c == '\n') {
            if (!out.empty() && out.back() != '\n') out.push_back('\n');
            last_space = true;
        } else if (std::isspace(static_cast<unsigned char>(c))) {
            if (!last_space) {
                out.push_back(' ');
                last_space = true;
            }
        } else {
            out.push_back(c);
            last_space = false;
        }
    }
    return trim(out);
}

static bool is_windows_host() {
#ifdef __COSMOPOLITAN__
    return IsWindows();
#elif defined(_WIN32)
    return true;
#else
    return false;
#endif
}

struct SpawnedProcess {
    pid_t pid = -1;
    int read_fd = -1;
};

static Result<SpawnedProcess> spawn_shell_process(const std::string& command,
                                                  const std::string& cwd,
                                                  bool use_sandbox) {
    int pipefd[2]{-1, -1};
    if (pipe(pipefd) != 0) {
        return Result<SpawnedProcess>::Err(std::string("pipe() failed: ") + std::strerror(errno));
    }

    // Prepare OS-appropriate shell argv.
    std::string shell_prog;
    std::vector<std::string> argv_storage;
    if (is_windows_host()) {
        shell_prog = "powershell.exe";
        argv_storage = {"powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command};
    } else {
        // Always execute tool commands with a POSIX/bash shell rather than $SHELL so
        // non-POSIX user shells (e.g. fish, nushell, tcsh) never break standard shell syntax.
        const char* sh = (access("/bin/bash", X_OK) == 0) ? "/bin/bash" : "/bin/sh";
        shell_prog = sh;
        argv_storage = {shell_prog, "-c", command};
    }

    std::vector<char*> argv;
    argv.reserve(argv_storage.size() + 1);
    for (auto& s : argv_storage) argv.push_back(s.data());
    argv.push_back(nullptr);

    // Build sanitized environment (strips LLM API keys unless listed in PROTEUS_PASS_KEYS).
    std::vector<std::string> env_storage = build_sanitized_env_storage();
    std::vector<char*> envp;
    envp.reserve(env_storage.size() + 1);
    for (auto& s : env_storage) envp.push_back(s.data());
    envp.push_back(nullptr);

    // If opt-in OS sandbox is active on Linux/OpenBSD, fork so we can call pledge/unveil in child.
    if (use_sandbox && os_sandbox_supported()) {
        pid_t pid = fork();
        if (pid < 0) {
            close(pipefd[0]);
            close(pipefd[1]);
            return Result<SpawnedProcess>::Err(std::string("fork() failed: ") +
                                               std::strerror(errno));
        }
        if (pid == 0) {
            close(pipefd[0]);
            dup2(pipefd[1], STDOUT_FILENO);
            dup2(pipefd[1], STDERR_FILENO);
            close(pipefd[1]);
            if (!cwd.empty()) (void)chdir(cwd.c_str());
            (void)apply_child_os_sandbox(cwd, false);
            environ = envp.data();
            execvp(argv[0], argv.data());
            _exit(127);
        }
        close(pipefd[1]);
        return Result<SpawnedProcess>::Ok(SpawnedProcess{pid, pipefd[0]});
    }

    // Standard portable path (works on Linux, macOS, Windows, BSDs via posix_spawn).
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addclose(&actions, pipefd[0]);
    posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDERR_FILENO);
    posix_spawn_file_actions_addclose(&actions, pipefd[1]);

    // Temporarily chdir if requested (guarded by a mutex for thread safety).
    static std::mutex chdir_mu;
    pid_t pid = -1;
    int rc = 0;
    {
        std::lock_guard<std::mutex> lk(chdir_mu);
        char old_cwd[4096]{};
        bool changed = false;
        if (!cwd.empty() && getcwd(old_cwd, sizeof(old_cwd)) != nullptr) {
            if (chdir(cwd.c_str()) == 0) changed = true;
        }
        rc = posix_spawnp(&pid, argv[0], &actions, nullptr, argv.data(), envp.data());
        if (changed) (void)chdir(old_cwd);
    }

    posix_spawn_file_actions_destroy(&actions);
    close(pipefd[1]);

    if (rc != 0) {
        close(pipefd[0]);
        return Result<SpawnedProcess>::Err("posix_spawnp(" + shell_prog + ") failed: " +
                                           std::strerror(rc));
    }
    return Result<SpawnedProcess>::Ok(SpawnedProcess{pid, pipefd[0]});
}

static void append_capped(std::string& dst, std::string_view chunk, size_t max_bytes) {
    dst.append(chunk);
    if (dst.size() > max_bytes) {
        // Keep the tail (most recent errors/output are usually at the end).
        dst.erase(0, dst.size() - max_bytes);
    }
}

}  // namespace

// --- BackgroundTask & ShellTaskManager ---

BackgroundTask::~BackgroundTask() {
    if (running.load() && pid > 0) {
        kill(pid, SIGKILL);
    }
    if (reader_thread.joinable()) {
        reader_thread.join();
    }
}

ShellTaskManager::~ShellTaskManager() {
    std::lock_guard<std::mutex> lock(mu_);
    tasks_.clear();
}

Result<std::string> ShellTaskManager::start_background(const std::string& command,
                                                       const std::string& cwd,
                                                       bool use_sandbox) {
    auto sp = spawn_shell_process(command, cwd, use_sandbox);
    if (!sp.ok()) return Result<std::string>::Err(sp.error->message);

    auto task = std::make_unique<BackgroundTask>();
    task->id = generate_id("bg");
    task->command = command;
    task->cwd = cwd;
    task->pid = sp.value->pid;
    task->started_at_ms = unix_now_ms();

    int read_fd = sp.value->read_fd;
    BackgroundTask* raw = task.get();
    task->reader_thread = std::thread([raw, read_fd]() {
        char buf[4096];
        while (true) {
            ssize_t n = read(read_fd, buf, sizeof(buf));
            if (n > 0) {
                std::lock_guard<std::mutex> lk(raw->out_mu);
                append_capped(raw->output, std::string_view(buf, static_cast<size_t>(n)), 262144);
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else {
                break;
            }
        }
        close(read_fd);
        int status = 0;
        if (raw->pid > 0) {
            waitpid(raw->pid, &status, 0);
            if (WIFEXITED(status)) raw->exit_code.store(WEXITSTATUS(status));
            else if (WIFSIGNALED(status)) raw->exit_code.store(128 + WTERMSIG(status));
        }
        raw->finished_at_ms = unix_now_ms();
        raw->running.store(false);
    });

    std::string id = task->id;
    std::lock_guard<std::mutex> lock(mu_);
    tasks_[id] = std::move(task);
    return Result<std::string>::Ok(std::move(id));
}

Result<std::string> ShellTaskManager::get_status(const std::string& task_id) const {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = tasks_.find(task_id);
    if (it == tasks_.end()) return Result<std::string>::Err("Unknown background task: " + task_id);
    const auto& t = *it->second;
    int64_t end_ms = t.running.load() ? unix_now_ms() : t.finished_at_ms;
    char buf[512];
    std::snprintf(buf, sizeof(buf),
                  "task_id: %s\nstatus: %s\nexit_code: %d\nelapsed_ms: %lld\ncommand: %s",
                  t.id.c_str(),
                  t.running.load() ? "running" : (t.killed.load() ? "killed" : "finished"),
                  t.exit_code.load(),
                  static_cast<long long>(end_ms - t.started_at_ms),
                  t.command.c_str());
    return Result<std::string>::Ok(std::string(buf));
}

Result<std::string> ShellTaskManager::get_output(const std::string& task_id,
                                                 size_t max_bytes) const {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = tasks_.find(task_id);
    if (it == tasks_.end()) return Result<std::string>::Err("Unknown background task: " + task_id);
    const auto& t = *it->second;
    std::lock_guard<std::mutex> olk(t.out_mu);
    if (t.output.size() <= max_bytes) return Result<std::string>::Ok(t.output);
    return Result<std::string>::Ok(t.output.substr(t.output.size() - max_bytes));
}

Status ShellTaskManager::kill_task(const std::string& task_id) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = tasks_.find(task_id);
    if (it == tasks_.end()) return Status::Err("Unknown background task: " + task_id);
    auto& t = *it->second;
    if (t.running.load() && t.pid > 0) {
        t.killed.store(true);
        kill(t.pid, SIGKILL);
    }
    return Status::Ok();
}

std::vector<std::string> ShellTaskManager::list_ids() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<std::string> out;
    for (const auto& [k, _] : tasks_) out.push_back(k);
    return out;
}

// --- Path & Tool Specs ---

std::string resolve_workspace_path(const std::string& workspace_dir, std::string_view input_path) {
    if (input_path.empty()) return normalize_slashes(workspace_dir);
    std::string p = normalize_slashes(std::string(input_path));
    if (p.starts_with("/zip") || is_absolute_path(p)) {
        return p;
    }
    return normalize_slashes(join_path(workspace_dir, p));
}

std::vector<ToolSpec> builtin_tool_specs() {
    return {
        {
            "read",
            "Read a text file with line numbers, or pass outline=true for a declaration outline or symbol='<name>' to read a specific declaration. Supports workspace files and /zip/ bundled assets.",
            R"JSON({"type":"object","properties":{"path":{"type":"string","description":"File path (relative to workspace or absolute)"},"offset":{"type":"integer","description":"1-based starting line number (default 1)"},"limit":{"type":"integer","description":"Maximum number of lines to read (default 400)"},"outline":{"type":"boolean","description":"Return a compact line-numbered declaration outline instead of full contents (default false)"},"symbol":{"type":"string","description":"Locate and return a specific function/class/struct declaration and its body"}},"required":["path"]})JSON",
        },
        {
            "write",
            "Create or overwrite a file, automatically creating parent directories.",
            R"JSON({"type":"object","properties":{"path":{"type":"string","description":"Target file path"},"content":{"type":"string","description":"Full file contents to write"}},"required":["path","content"]})JSON",
        },
        {
            "edit",
            "Replace an exact target string in an existing file.",
            R"JSON({"type":"object","properties":{"path":{"type":"string","description":"File path to edit"},"target":{"type":"string","description":"Exact text to replace"},"replacement":{"type":"string","description":"Replacement text"},"replace_all":{"type":"boolean","description":"Replace every occurrence (default false)"}},"required":["path","target","replacement"]})JSON",
        },
        {
            "glob",
            "Find files matching a glob pattern (pure C++, honors .gitignore).",
            R"JSON({"type":"object","properties":{"pattern":{"type":"string","description":"Glob pattern such as **/*.cpp or src/*.hpp"},"path":{"type":"string","description":"Optional root directory (defaults to workspace)"}},"required":["pattern"]})JSON",
        },
        {
            "grep",
            "Search file contents for a literal string or extended regex (pure C++, honors .gitignore).",
            R"JSON({"type":"object","properties":{"pattern":{"type":"string","description":"Search pattern"},"path":{"type":"string","description":"Optional directory or file path (defaults to workspace)"},"glob":{"type":"string","description":"Optional file glob filter (e.g. *.cpp)"},"regex":{"type":"boolean","description":"Interpret pattern as POSIX extended regex (default false)"},"ignore_case":{"type":"boolean","description":"Case-insensitive match (default false)"},"max_results":{"type":"integer","description":"Maximum matches to return (default 100)"}},"required":["pattern"]})JSON",
        },
        {
            "web_fetch",
            "Fetch a URL over HTTP/HTTPS using Proteus's embedded mbedTLS stack and return readable text.",
            R"JSON({"type":"object","properties":{"url":{"type":"string","description":"HTTP or HTTPS URL"},"max_bytes":{"type":"integer","description":"Maximum bytes to return (default 24576)"}},"required":["url"]})JSON",
        },
        {
            "shell",
            "Execute a non-interactive POSIX/bash shell command (PowerShell on Windows) with timeout and optional background mode.",
            R"JSON({"type":"object","properties":{"command":{"type":"string","description":"Command to execute"},"cwd":{"type":"string","description":"Optional working directory"},"timeout_ms":{"type":"integer","description":"Timeout in milliseconds (default 30000)"},"background":{"type":"boolean","description":"Run in background and return a task handle (default false)"}},"required":["command"]})JSON",
        },
        {
            "shell_status",
            "Check status and exit code of a background shell task.",
            R"JSON({"type":"object","properties":{"task_id":{"type":"string","description":"Background task ID returned by shell"}},"required":["task_id"]})JSON",
        },
        {
            "shell_output",
            "Read recent stdout/stderr output from a background shell task.",
            R"JSON({"type":"object","properties":{"task_id":{"type":"string","description":"Background task ID"},"max_bytes":{"type":"integer","description":"Maximum tail bytes (default 16384)"}},"required":["task_id"]})JSON",
        },
        {
            "shell_kill",
            "Terminate a running background shell task.",
            R"JSON({"type":"object","properties":{"task_id":{"type":"string","description":"Background task ID"}},"required":["task_id"]})JSON",
        },
    };
}

PermissionRequest build_builtin_permission_request(const std::string& workspace_dir,
                                                   const std::string& tool_name,
                                                   const std::string& args_json) {
    PermissionRequest req;
    req.tool_name = tool_name;
    yyjson_doc* doc = yyjson_read(args_json.c_str(), args_json.size(), 0);
    yyjson_val* root = doc ? yyjson_doc_get_root(doc) : nullptr;

    if (tool_name == "read" || tool_name == "write" || tool_name == "edit" ||
        tool_name == "glob" || tool_name == "grep") {
        std::string p = json_get_str(root, "path");
        req.target = resolve_workspace_path(workspace_dir, p);
        req.summary = tool_name + " " + req.target;
    } else if (tool_name == "shell") {
        req.target = json_get_str(root, "command");
        req.summary = "Run shell command";
        req.details = req.target;
    } else if (tool_name == "web_fetch") {
        req.target = json_get_str(root, "url");
        req.summary = "Fetch URL";
    } else {
        req.target = json_get_str(root, "task_id");
        req.summary = tool_name + " " + req.target;
    }

    if (doc) yyjson_doc_free(doc);
    return req;
}

static bool atomic_write_file(const std::string& path,
                              const std::string& content,
                              std::string& err_out) {
    struct stat prev_st {};
    bool had_prev = (stat(path.c_str(), &prev_st) == 0 && S_ISREG(prev_st.st_mode));
    std::string tmp_path = path + ".proteus.tmp." + generate_id("w");
    FILE* f = std::fopen(tmp_path.c_str(), "wb");
    if (f) {
        size_t written = std::fwrite(content.data(), 1, content.size(), f);
        int fl = std::fflush(f);
        std::fclose(f);
        if (written == content.size() && fl == 0) {
            if (had_prev) chmod(tmp_path.c_str(), prev_st.st_mode & 07777);
            if (std::rename(tmp_path.c_str(), path.c_str()) == 0) {
                return true;
            }
        }
        std::remove(tmp_path.c_str());
    }
    // Fallback to direct write if atomic rename isn't possible (e.g. symlink or cross-device).
    FILE* df = std::fopen(path.c_str(), "wb");
    if (!df) {
        err_out = "cannot open for write: " + path + " (" + std::strerror(errno) + ")";
        return false;
    }
    size_t written = std::fwrite(content.data(), 1, content.size(), df);
    std::fclose(df);
    if (written != content.size()) {
        err_out = "short write on " + path;
        return false;
    }
    return true;
}

static ToolExecutionResult run_read_tool(const ToolRuntime& rt, yyjson_val* args) {
    std::string raw_path = json_get_str(args, "path");
    if (raw_path.empty()) return {"Error: 'path' is required", true, "", "allow"};
    std::string path = resolve_workspace_path(rt.workspace_dir, raw_path);
    int64_t offset = json_get_i64(args, "offset", 1);
    int64_t limit = json_get_i64(args, "limit", 400);
    bool outline = json_get_bool(args, "outline", false);
    std::string symbol = json_get_str(args, "symbol");
    if (offset < 1) offset = 1;
    if (limit < 1) limit = 1;
    if (limit > 2000) limit = 2000;

    FileStamp stamp = stat_file_stamp(path);
    auto content = OverlayFS::read_raw_file(path);
    if (!content.ok()) return {"Error: " + content.error->message, true, "", "allow"};
    if (looks_binary(*content.value)) {
        return {"Error: file appears to be binary (" + std::to_string(content.value->size()) +
                    " bytes)",
                true, "", "allow"};
    }

    auto lines = split_lines(*content.value);

    // Outline & symbol modes never count as full reads for the overwrite guard.
    if (outline) {
        return {extract_file_outline(raw_path, lines), false, "", "allow"};
    }
    if (!symbol.empty()) {
        auto sres = extract_file_symbol(raw_path, lines, symbol);
        if (!sres.ok()) return {"Error: " + sres.error->message, true, "", "allow"};
        return {std::move(*sres.value), false, "", "allow"};
    }

    size_t start_idx = static_cast<size_t>(offset - 1);
    if (start_idx >= lines.size()) {
        if (lines.empty() && rt.read_ledger && stamp.valid) {
            rt.read_ledger->record_read(path, stamp, sha256_hex(*content.value), 1, 0, 0);
        }
        return {"(EOF: file has " + std::to_string(lines.size()) + " lines)", false, "", "allow"};
    }
    size_t end_idx = std::min(lines.size(), start_idx + static_cast<size_t>(limit));

    if (rt.read_ledger && rt.enable_feedback && stamp.valid &&
        rt.read_ledger->check_and_mark_repeated_read(path, stamp, start_idx + 1, end_idx)) {
        std::string note = "Not shown again: lines " + std::to_string(start_idx + 1) + "-" +
                           std::to_string(end_idx) + " of " + raw_path +
                           " are already in context and unchanged (call read once more to force re-display).";
        return {rt.session_tag.empty() ? note : wrap_harness_note(rt.session_tag, "note", note),
                false, "", "allow"};
    }

    std::string out;
    char lnum[32];
    size_t shown_end = start_idx;
    bool truncated = false;
    for (size_t i = start_idx; i < end_idx; ++i) {
        std::snprintf(lnum, sizeof(lnum), "%zu: ", i + 1);
        out += lnum;
        out += lines[i];
        out.push_back('\n');
        shown_end = i + 1;
        if (out.size() > 49152) {
            out += "...(truncated at 48 KiB)\n";
            truncated = true;
            break;
        }
    }
    if (shown_end < lines.size()) {
        out += "[Showing lines " + std::to_string(start_idx + 1) + "-" +
               std::to_string(shown_end) + " of " + std::to_string(lines.size()) + "]";
    }

    if (rt.read_ledger && stamp.valid) {
        size_t recorded_end = truncated ? shown_end : end_idx;
        rt.read_ledger->record_read(path, stamp, sha256_hex(*content.value),
                                    start_idx + 1, recorded_end, lines.size());
    }
    return {std::move(out), false, "", "allow"};
}

static ToolExecutionResult run_write_tool(const ToolRuntime& rt, yyjson_val* args) {
    std::string raw_path = json_get_str(args, "path");
    if (raw_path.empty()) return {"Error: 'path' is required", true, "", "allow"};
    std::string path = resolve_workspace_path(rt.workspace_dir, raw_path);
    std::string content = json_get_str(args, "content");

    // Write-before-read guard protects against accidentally clobbering unread/stale files.
    if (rt.read_ledger) {
        auto guard = rt.read_ledger->check_write_allowed(path);
        if (!guard.ok()) {
            return {"Error: " + guard.error->message, true, "", "allow"};
        }
    }

    std::string old_content;
    if (auto prev = OverlayFS::read_raw_file(path); prev.ok()) {
        old_content = std::move(*prev.value);
    }

    auto mk = ensure_parent_dirs(path);
    if (!mk.ok()) return {"Error: " + mk.error->message, true, "", "allow"};

    std::string werr;
    if (!atomic_write_file(path, content, werr)) {
        return {"Error: " + werr, true, "", "allow"};
    }

    if (rt.read_ledger) {
        rt.read_ledger->record_harness_write(path, content);
    }

    std::string msg = "Wrote " + std::to_string(content.size()) + " bytes to " + raw_path;
    if (rt.syntax_checker && rt.enable_feedback) {
        std::string note = rt.syntax_checker->check_and_format_note(rt.workspace_dir, path);
        if (!note.empty()) {
            msg += "\n" + (rt.session_tag.empty() ? note
                                                  : wrap_harness_note(rt.session_tag, "note", note));
        }
    }

    std::string diff = make_simple_diff(raw_path, old_content, content);
    return {std::move(msg), false, std::move(diff), "allow"};
}

static ToolExecutionResult run_edit_tool(const ToolRuntime& rt, yyjson_val* args) {
    std::string raw_path = json_get_str(args, "path");
    std::string target = json_get_str(args, "target");
    std::string replacement = json_get_str(args, "replacement");
    bool replace_all = json_get_bool(args, "replace_all", false);

    if (raw_path.empty() || target.empty()) {
        return {"Error: 'path' and non-empty 'target' are required", true, "", "allow"};
    }
    std::string path = resolve_workspace_path(rt.workspace_dir, raw_path);
    auto orig_res = OverlayFS::read_raw_file(path);
    if (!orig_res.ok()) return {"Error: " + orig_res.error->message, true, "", "allow"};
    const std::string& orig = *orig_res.value;

    size_t first = orig.find(target);
    if (first == std::string::npos) {
        return {"Error: target string not found in " + raw_path, true, "", "allow"};
    }

    std::string updated;
    size_t count = 0;
    if (replace_all) {
        size_t pos = 0;
        while (true) {
            size_t found = orig.find(target, pos);
            if (found == std::string::npos) {
                updated.append(orig, pos, std::string::npos);
                break;
            }
            updated.append(orig, pos, found - pos);
            updated.append(replacement);
            pos = found + target.size();
            ++count;
        }
    } else {
        if (orig.find(target, first + target.size()) != std::string::npos) {
            return {"Error: target string appears multiple times in " + raw_path +
                        "; provide more surrounding context or set replace_all=true",
                    true, "", "allow"};
        }
        updated = orig.substr(0, first) + replacement + orig.substr(first + target.size());
        count = 1;
    }

    std::string werr;
    if (!atomic_write_file(path, updated, werr)) {
        return {"Error: " + werr, true, "", "allow"};
    }

    if (rt.read_ledger) {
        rt.read_ledger->record_harness_write(path, updated);
    }

    std::string diff = make_simple_diff(raw_path, orig, updated);
    std::string msg = "Replaced " + std::to_string(count) + " occurrence(s) in " + raw_path + "\n" + diff;
    if (rt.syntax_checker && rt.enable_feedback) {
        std::string note = rt.syntax_checker->check_and_format_note(rt.workspace_dir, path);
        if (!note.empty()) {
            msg += "\n" + (rt.session_tag.empty() ? note
                                                  : wrap_harness_note(rt.session_tag, "note", note));
        }
    }
    return {std::move(msg), false, std::move(diff), "allow"};
}

static ToolExecutionResult run_glob_tool(const ToolRuntime& rt, yyjson_val* args) {
    std::string pattern = json_get_str(args, "pattern");
    if (pattern.empty()) return {"Error: 'pattern' is required", true, "", "allow"};
    std::string base = resolve_workspace_path(rt.workspace_dir, json_get_str(args, "path"));
    auto ignore = load_gitignore_patterns(base);

    std::vector<std::string> files;
    walk_files_recursive(base, "", ignore, files, 20000);

    std::string out;
    size_t matched = 0;
    for (const auto& rel : files) {
        if (glob_match(pattern, rel)) {
            out += rel + "\n";
            ++matched;
            if (matched >= 500) {
                out += "...(capped at 500 matches)\n";
                break;
            }
        }
    }
    if (matched == 0) out = "(no matching files)";
    return {std::move(out), false, "", "allow"};
}

static ToolExecutionResult run_grep_tool(const ToolRuntime& rt, yyjson_val* args) {
    std::string pattern = json_get_str(args, "pattern");
    if (pattern.empty()) return {"Error: 'pattern' is required", true, "", "allow"};
    std::string base = resolve_workspace_path(rt.workspace_dir, json_get_str(args, "path"));
    std::string file_glob = json_get_str(args, "glob");
    bool use_regex = json_get_bool(args, "regex", false);
    bool ignore_case = json_get_bool(args, "ignore_case", false);
    int64_t max_results = json_get_i64(args, "max_results", 100);
    if (max_results < 1) max_results = 1;
    if (max_results > 500) max_results = 500;

    regex_t re{};
    if (use_regex) {
        int cflags = REG_EXTENDED | REG_NOSUB | (ignore_case ? REG_ICASE : 0);
        int rc = regcomp(&re, pattern.c_str(), cflags);
        if (rc != 0) {
            char ebuf[128];
            regerror(rc, &re, ebuf, sizeof(ebuf));
            return {"Error: invalid regex: " + std::string(ebuf), true, "", "allow"};
        }
    }

    std::string needle = ignore_case ? to_lower(pattern) : pattern;

    std::vector<std::pair<std::string, std::string>> targets;  // (display, abs)
    struct stat st {};
    if (stat(base.c_str(), &st) == 0 && S_ISREG(st.st_mode)) {
        targets.emplace_back(base, base);
    } else {
        auto ignore = load_gitignore_patterns(base);
        std::vector<std::string> rels;
        walk_files_recursive(base, "", ignore, rels, 10000);
        for (auto& r : rels) {
            if (!file_glob.empty() && !glob_match(file_glob, r)) {
                size_t sl = r.find_last_of('/');
                std::string fname = (sl == std::string::npos) ? r : r.substr(sl + 1);
                if (!glob_match(file_glob, fname)) continue;
            }
            targets.emplace_back(r, join_path(base, r));
        }
    }

    std::string out;
    int64_t matches = 0;
    constexpr int64_t kMaxGrepFileBytes = 4 * 1024 * 1024;  // Skip > 4 MiB files
    std::string line_buf;

    auto find_icase = [](std::string_view hay, std::string_view ndl_lower) -> bool {
        if (ndl_lower.empty()) return true;
        if (ndl_lower.size() > hay.size()) return false;
        unsigned char first = static_cast<unsigned char>(ndl_lower[0]);
        size_t limit = hay.size() - ndl_lower.size();
        for (size_t i = 0; i <= limit; ++i) {
            if (static_cast<unsigned char>(std::tolower(static_cast<unsigned char>(hay[i]))) != first) {
                continue;
            }
            size_t j = 1;
            for (; j < ndl_lower.size(); ++j) {
                if (static_cast<unsigned char>(std::tolower(static_cast<unsigned char>(hay[i + j]))) !=
                    static_cast<unsigned char>(ndl_lower[j])) {
                    break;
                }
            }
            if (j == ndl_lower.size()) return true;
        }
        return false;
    };

    for (const auto& [disp, abs] : targets) {
        if (matches >= max_results) break;
        struct stat fst {};
        if (stat(abs.c_str(), &fst) != 0 || fst.st_size <= 0 || fst.st_size > kMaxGrepFileBytes) {
            continue;
        }
        auto raw = OverlayFS::read_raw_file(abs);
        if (!raw.ok() || looks_binary(*raw.value)) continue;
        const std::string& data = *raw.value;

        // Ultra-fast literal case-sensitive path: whole-buffer memmem() pre-filter + jump-by-hit!
        if (!use_regex && !ignore_case) {
            const char* base_ptr = data.data();
            size_t data_len = data.size();
            const char* hit_ptr = static_cast<const char*>(
                memmem(base_ptr, data_len, needle.data(), needle.size()));
            if (!hit_ptr) continue;  // Zero line allocations for non-matching files!

            size_t cur_pos = 0;
            size_t cur_line = 1;
            while (hit_ptr && matches < max_results) {
                size_t hit_off = static_cast<size_t>(hit_ptr - base_ptr);
                // Count newlines from cur_pos to hit_off
                const char* scan = base_ptr + cur_pos;
                size_t rem = hit_off - cur_pos;
                while (rem > 0) {
                    const char* nl = static_cast<const char*>(std::memchr(scan, '\n', rem));
                    if (!nl) break;
                    ++cur_line;
                    size_t step = static_cast<size_t>(nl - scan) + 1;
                    scan += step;
                    rem -= step;
                }
                size_t line_start = hit_off;
                while (line_start > 0 && base_ptr[line_start - 1] != '\n') --line_start;
                const char* nl_end = static_cast<const char*>(
                    std::memchr(base_ptr + hit_off, '\n', data_len - hit_off));
                size_t line_end = nl_end ? static_cast<size_t>(nl_end - base_ptr) : data_len;
                size_t disp_end = line_end;
                if (disp_end > line_start && base_ptr[disp_end - 1] == '\r') --disp_end;

                out += disp;
                out.push_back(':');
                out += std::to_string(cur_line);
                out += ": ";
                out.append(base_ptr + line_start, disp_end - line_start);
                out.push_back('\n');
                ++matches;
                if (matches >= max_results) {
                    out += "...(capped at " + std::to_string(max_results) + " matches)\n";
                    break;
                }
                if (line_end >= data_len) break;
                cur_pos = line_end + 1;
                ++cur_line;
                if (cur_pos >= data_len) break;
                hit_ptr = static_cast<const char*>(
                    memmem(base_ptr + cur_pos, data_len - cur_pos, needle.data(), needle.size()));
            }
            continue;
        }

        // Zero-allocation line-by-line scan for case-insensitive literal and regex searches.
        size_t pos = 0;
        size_t line_no = 1;
        while (pos < data.size() && matches < max_results) {
            size_t nl = data.find('\n', pos);
            size_t end = (nl == std::string::npos) ? data.size() : nl;
            size_t disp_end = (end > pos && data[end - 1] == '\r') ? (end - 1) : end;
            std::string_view lv(data.data() + pos, disp_end - pos);

            bool hit = false;
            if (use_regex) {
                line_buf.assign(lv.data(), lv.size());
                hit = (regexec(&re, line_buf.c_str(), 0, nullptr, 0) == 0);
            } else {
                hit = find_icase(lv, needle);
            }
            if (hit) {
                out += disp;
                out.push_back(':');
                out += std::to_string(line_no);
                out += ": ";
                out.append(lv.data(), lv.size());
                out.push_back('\n');
                ++matches;
                if (matches >= max_results) {
                    out += "...(capped at " + std::to_string(max_results) + " matches)\n";
                    break;
                }
            }
            if (nl == std::string::npos) break;
            pos = nl + 1;
            ++line_no;
        }
    }

    if (use_regex) regfree(&re);
    if (matches == 0) out = "(no matches)";
    return {std::move(out), false, "", "allow"};
}

static ToolExecutionResult run_web_fetch_tool(const ToolRuntime& rt, yyjson_val* args) {
    if (!rt.http) return {"Error: HttpClient unavailable", true, "", "allow"};
    std::string url = json_get_str(args, "url");
    if (url.empty()) return {"Error: 'url' is required", true, "", "allow"};
    int64_t max_bytes = json_get_i64(args, "max_bytes", 24576);
    if (max_bytes < 512) max_bytes = 512;
    if (max_bytes > 131072) max_bytes = 131072;

    HttpRequest req;
    req.method = "GET";
    req.url = url;
    req.timeout_ms = 25000;
    auto res = rt.http->request(req);
    if (!res.ok()) return {"Error: " + res.error->message, true, "", "allow"};

    std::string ct = to_lower(res.value->meta.get_header("content-type"));
    std::string body = (ct.find("html") != std::string::npos)
                           ? strip_html_to_text(res.value->body)
                           : res.value->body;
    if (body.size() > static_cast<size_t>(max_bytes)) {
        body.resize(static_cast<size_t>(max_bytes));
        body += "\n...(truncated)";
    }
    std::string hdr = "HTTP " + std::to_string(res.value->meta.status_code) + " " +
                      res.value->meta.status_text + "\n\n";
    bool is_err = res.value->meta.status_code >= 400;
    return {hdr + body, is_err, "", "allow"};
}

static ToolExecutionResult run_shell_tool(const ToolRuntime& rt, yyjson_val* args) {
    std::string command = json_get_str(args, "command");
    if (command.empty()) return {"Error: 'command' is required", true, "", "allow"};
    std::string cwd = resolve_workspace_path(rt.workspace_dir, json_get_str(args, "cwd"));
    int64_t timeout_ms = json_get_i64(args, "timeout_ms", 30000);
    if (timeout_ms < 500) timeout_ms = 500;
    if (timeout_ms > 600000) timeout_ms = 600000;
    bool background = json_get_bool(args, "background", false);
    bool use_sandbox = rt.permissions && rt.permissions->sandbox_enabled();

    if (background) {
        if (!rt.shell_tasks) {
            return {"Error: background shell task manager unavailable", true, "", "allow"};
        }
        auto id = rt.shell_tasks->start_background(command, cwd, use_sandbox);
        if (!id.ok()) return {"Error: " + id.error->message, true, "", "allow"};
        return {"Started background shell task: " + *id.value, false, "", "allow"};
    }

    auto sp = spawn_shell_process(command, cwd, use_sandbox);
    if (!sp.ok()) return {"Error: " + sp.error->message, true, "", "allow"};

    pid_t pid = sp.value->pid;
    int fd = sp.value->read_fd;
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    int64_t deadline = unix_now_ms() + timeout_ms;
    bool timed_out = false;
    std::string output;
    char buf[4096];

    auto finish_shell_out = [&](int code, bool was_timeout) -> ToolExecutionResult {
        std::string cleaned = clean_terminal_output(output);
        std::string shaped = shape_large_output(cleaned, rt.spill_dir, "sh", 32768);
        if (was_timeout) {
            return {"Error: command timed out after " + std::to_string(timeout_ms) + " ms\n" +
                        shaped,
                    true, "", "allow"};
        }
        return {"exit_code: " + std::to_string(code) + "\n" + shaped, code != 0, "", "allow"};
    };

    while (true) {
        int64_t rem = deadline - unix_now_ms();
        if (rem <= 0) {
            timed_out = true;
            kill(pid, SIGKILL);
            break;
        }
        struct pollfd pfd {};
        pfd.fd = fd;
        pfd.events = POLLIN;
        int wait_ms = static_cast<int>(rem > 250 ? 250 : rem);
        int prc = poll(&pfd, 1, wait_ms);
        if (prc > 0) {
            ssize_t n = read(fd, buf, sizeof(buf));
            if (n > 0) {
                append_capped(output, std::string_view(buf, static_cast<size_t>(n)), 262144);
            } else if (n == 0) {
                break;
            } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                break;
            }
        } else if (prc == 0) {
            // Check if process already exited.
            int status = 0;
            if (waitpid(pid, &status, WNOHANG) == pid) {
                // Drain remaining bytes.
                while (true) {
                    ssize_t n = read(fd, buf, sizeof(buf));
                    if (n > 0) {
                        append_capped(output, std::string_view(buf, static_cast<size_t>(n)), 262144);
                    } else {
                        break;
                    }
                }
                close(fd);
                int code = WIFEXITED(status) ? WEXITSTATUS(status)
                                             : (WIFSIGNALED(status) ? 128 + WTERMSIG(status) : -1);
                return finish_shell_out(code, false);
            }
        }
    }

    close(fd);
    int status = 0;
    waitpid(pid, &status, 0);
    int code = WIFEXITED(status) ? WEXITSTATUS(status)
                                 : (WIFSIGNALED(status) ? 128 + WTERMSIG(status) : -1);

    return finish_shell_out(code, timed_out);
}

ToolExecutionResult execute_builtin_tool(const ToolRuntime& rt,
                                         const std::string& tool_name,
                                         const std::string& args_json,
                                         const std::string& parent_call_id) {
    int64_t t0 = unix_now_ms();

    std::string decision_label = "allow";
    if (rt.permissions) {
        auto preq = build_builtin_permission_request(rt.workspace_dir, tool_name, args_json);
        auto dec = rt.permissions->check(preq);
        decision_label = dec.decision_label;
        if (!dec.allowed) {
            ToolExecutionResult denied{"Permission denied: " + dec.reason, true, "",
                                       decision_label};
            if (rt.store && rt.store->is_open() && !rt.session_id.empty()) {
                ToolAuditRecord aud;
                aud.session_id = rt.session_id;
                aud.parent_call_id = parent_call_id;
                aud.tool_name = tool_name;
                aud.args_json = args_json;
                aud.decision = decision_label;
                aud.duration_ms = unix_now_ms() - t0;
                aud.result_summary = denied.output;
                aud.is_error = true;
                (void)rt.store->log_tool_audit(aud);
            }
            return denied;
        }
    }

    yyjson_doc* doc = yyjson_read(args_json.c_str(), args_json.size(), 0);
    yyjson_val* args = doc ? yyjson_doc_get_root(doc) : nullptr;
    if (!args || !yyjson_is_obj(args)) {
        if (doc) yyjson_doc_free(doc);
        return {"Error: tool arguments must be a JSON object", true, "", decision_label};
    }

    ToolExecutionResult res;
    if (tool_name == "read") res = run_read_tool(rt, args);
    else if (tool_name == "write") res = run_write_tool(rt, args);
    else if (tool_name == "edit") res = run_edit_tool(rt, args);
    else if (tool_name == "glob") res = run_glob_tool(rt, args);
    else if (tool_name == "grep") res = run_grep_tool(rt, args);
    else if (tool_name == "web_fetch") res = run_web_fetch_tool(rt, args);
    else if (tool_name == "shell") res = run_shell_tool(rt, args);
    else if (tool_name == "shell_status") {
        std::string id = json_get_str(args, "task_id");
        auto s = rt.shell_tasks ? rt.shell_tasks->get_status(id)
                                : Result<std::string>::Err("Task manager unavailable");
        res = s.ok() ? ToolExecutionResult{*s.value, false, "", decision_label}
                     : ToolExecutionResult{"Error: " + s.error->message, true, "", decision_label};
    } else if (tool_name == "shell_output") {
        std::string id = json_get_str(args, "task_id");
        size_t mb = static_cast<size_t>(json_get_i64(args, "max_bytes", 16384));
        auto s = rt.shell_tasks ? rt.shell_tasks->get_output(id, mb)
                                : Result<std::string>::Err("Task manager unavailable");
        res = s.ok() ? ToolExecutionResult{*s.value, false, "", decision_label}
                     : ToolExecutionResult{"Error: " + s.error->message, true, "", decision_label};
    } else if (tool_name == "shell_kill") {
        std::string id = json_get_str(args, "task_id");
        auto st = rt.shell_tasks ? rt.shell_tasks->kill_task(id)
                                 : Status::Err("Task manager unavailable");
        res = st.ok() ? ToolExecutionResult{"Killed background task: " + id, false, "", decision_label}
                      : ToolExecutionResult{"Error: " + st.error->message, true, "", decision_label};
    } else {
        res = {"Error: unknown built-in tool: " + tool_name, true, "", decision_label};
    }

    res.decision_label = decision_label;
    yyjson_doc_free(doc);

    if (rt.store && rt.store->is_open() && !rt.session_id.empty()) {
        ToolAuditRecord aud;
        aud.session_id = rt.session_id;
        aud.parent_call_id = parent_call_id;
        aud.tool_name = tool_name;
        aud.args_json = args_json;
        aud.decision = decision_label;
        aud.duration_ms = unix_now_ms() - t0;
        aud.result_summary = res.output.size() > 512 ? res.output.substr(0, 512) : res.output;
        aud.is_error = res.is_error;
        (void)rt.store->log_tool_audit(aud);
    }

    return res;
}

}  // namespace proteus
