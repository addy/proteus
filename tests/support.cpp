#include "support.hpp"

#include "core/process_util.hpp"
#include "core/result.hpp"
#include "core/win_process.hpp"
#include "mcp/mcp_client.hpp"
#include "overlay/overlay.hpp"
#include "tools/feedback.hpp"
#include "tools/tools.hpp"
#include "tui/terminal.hpp"

#include "yyjson.h"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <fcntl.h>
#include <ftw.h>
#include <mutex>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

std::atomic<int> g_failed_checks{0};
std::string g_self_exe;

std::string program_to_test() {
    const size_t slash = g_self_exe.find_last_of('/');
    const std::string folder = slash == std::string::npos ? "build/" : g_self_exe.substr(0, slash + 1);
    const std::string dev = folder + "proteus-dev.com";
    return access(dev.c_str(), F_OK) == 0 ? dev : folder + "proteus.com";
}

namespace {

struct TestCase {
    std::string_view name;
    void (*fn)();
};

// Built on first use, because tests register themselves before main() starts.
std::vector<TestCase>& all_tests() {
    static std::vector<TestCase> tests;
    return tests;
}

struct TestProgram {
    std::string_view option;
    int (*fn)(const std::vector<std::string>& args);
};

std::vector<TestProgram>& all_programs() {
    static std::vector<TestProgram> programs;
    return programs;
}

const TestCase* find_test(std::string_view name) {
    for (const auto& t : all_tests()) {
        if (t.name == name) return &t;
    }
    return nullptr;
}

std::mutex g_temp_dirs_mutex;
std::vector<std::string> g_temp_dirs;  // everything that make_temp_dir() has created

int remove_entry(const char* path, const struct stat*, int, struct FTW*) {
    std::remove(path);  // on Windows, a file that is still open stays
    return 0;
}

std::string g_skip_reasons;  // of the running test
int g_passed = 0;
int g_failed = 0;
int g_skipped = 0;
const char* g_running_test = "";
int g_failed_checks_before = 0;  // when the running test started
std::terminate_handler g_default_terminate = nullptr;

// A failed check returns from its test. If that destroys a std::thread that hasn't been joined, C++ ends
// the whole program. Say at least which test it was.
[[noreturn]] void end_after_failed_check() {
    const bool other_reason = g_failed_checks == g_failed_checks_before || std::current_exception();
    if (other_reason) g_default_terminate();
    std::fprintf(stderr,
                 "  FAIL %s\n\n"
                 "Stopped here, because this test left a thread running. The tests after it didn't run.\n",
                 g_running_test);
    std::_Exit(1);
}

void run_test(const TestCase& t) {
    int before = g_failed_checks_before = g_failed_checks;
    g_running_test = t.name.data();
    g_skip_reasons.clear();
    std::fflush(stdout);
    t.fn();
    // On Windows, stdout and stderr each have a place of their own in the file of run_tests.py. The result goes behind
    // whatever Proteus has said on stderr.
    std::fflush(stdout);
    (void)lseek(STDOUT_FILENO, 0, SEEK_END);
    if (g_failed_checks != before) {
        ++g_failed;
        std::fprintf(stderr, "  FAIL %s\n", t.name.data());
    } else if (!g_skip_reasons.empty()) {
        ++g_skipped;
        std::printf("  SKIP %s (partly: %s)\n", t.name.data(), g_skip_reasons.c_str());
    } else {
        ++g_passed;
        std::printf("  PASS %s\n", t.name.data());
    }
}

// --- Mock stdio MCP server mode (proteus-tests.com --mock-mcp-stdio) ---
// Exercises initialize, tools/list, tools/call, resources, prompts, AND server-initiated
// sampling/createMessage + elicitation/create over real stdio pipes!
// With `ends_early`, it ends after its first answer.
int run_mock_mcp_stdio_server(bool ends_early) {
    char line[16384];
    auto send_line = [](const std::string& s) {
        std::fwrite(s.data(), 1, s.size(), stdout);
        std::fputc('\n', stdout);
        std::fflush(stdout);
    };

    while (std::fgets(line, sizeof(line), stdin)) {
        std::string req = proteus::trim(line);
        if (req.empty()) continue;
        yyjson_doc* doc = yyjson_read(req.c_str(), req.size(), 0);
        if (!doc) continue;
        yyjson_val* root = yyjson_doc_get_root(doc);
        yyjson_val* m = yyjson_obj_get(root, "method");
        yyjson_val* idv = yyjson_obj_get(root, "id");
        if (!yyjson_is_str(m) || !idv) {
            yyjson_doc_free(doc);
            continue;
        }
        std::string method = yyjson_get_str(m);
        int64_t id = yyjson_is_sint(idv) ? yyjson_get_sint(idv)
                                         : static_cast<int64_t>(yyjson_get_uint(idv));
        yyjson_val* params = yyjson_obj_get(root, "params");

        if (method == "initialize") {
            send_line("{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) +
                      ",\"result\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":"
                      "{\"tools\":{},\"resources\":{},\"prompts\":{}},\"serverInfo\":"
                      "{\"name\":\"mock-pleroma\",\"version\":\"1.0\"}}}");
            if (ends_early) {
                std::fputs("LicenseError: the license has expired\n", stderr);
                std::exit(7);
            }
        } else if (method == "tools/list") {
            send_line("{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) +
                      ",\"result\":{\"tools\":["
                      "{\"name\":\"echo\",\"description\":\"Echo message\","
                      "\"inputSchema\":{\"type\":\"object\",\"properties\":{\"msg\":{\"type\":\"string\"}}}},"
                      "{\"name\":\"ask_both\",\"description\":\"Trigger sampling and elicitation\","
                      "\"inputSchema\":{\"type\":\"object\",\"properties\":{}}}"
                      "]}}");
        } else if (method == "tools/call") {
            yyjson_val* nv = params ? yyjson_obj_get(params, "name") : nullptr;
            std::string tname = yyjson_is_str(nv) ? yyjson_get_str(nv) : "";
            if (tname == "echo") {
                yyjson_val* av = params ? yyjson_obj_get(params, "arguments") : nullptr;
                yyjson_val* mv = av ? yyjson_obj_get(av, "msg") : nullptr;
                std::string msg = yyjson_is_str(mv) ? yyjson_get_str(mv) : "";
                send_line("{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) +
                          ",\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"echo:" + msg + "\"}]}}");
            } else if (tname == "latin1") {
                send_line("{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) +
                          ",\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"caf\xE9\"}]}}");
            } else if (tname == "half_emoji") {
                send_line("{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) +
                          ",\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"caf\\ud83d\"}]}}");
            } else if (tname == "noisy") {
                const std::string noise = std::string(127, 'x') + "\n";
                for (int i = 0; i < 16384; ++i) std::fwrite(noise.data(), 1, noise.size(), stderr);  // 2 MB
                std::fputs("That was all.\n", stderr);
                send_line("{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) +
                          ",\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"printed 2 MB\"}]}}");
            } else if (tname == "stops_reading") {
                sleep(10);
            } else if (tname == "crash") {
                std::fputs("MemoryError: too many notes\n", stderr);
                std::exit(9);
            } else if (tname == "ask_both") {
                // Server-initiated sampling/createMessage
                send_line("{\"jsonrpc\":\"2.0\",\"id\":9001,\"method\":\"sampling/createMessage\","
                          "\"params\":{\"messages\":[{\"role\":\"user\",\"content\":{\"type\":\"text\",\"text\":\"ping\"}}],\"maxTokens\":32}}");
                std::string samp_reply;
                if (std::fgets(line, sizeof(line), stdin)) samp_reply = proteus::trim(line);

                // Server-initiated elicitation/create
                send_line("{\"jsonrpc\":\"2.0\",\"id\":9002,\"method\":\"elicitation/create\","
                          "\"params\":{\"message\":\"Enter token?\",\"requestedSchema\":{\"type\":\"object\",\"properties\":{\"ok\":{\"type\":\"boolean\"}}}}}");
                std::string elic_reply;
                if (std::fgets(line, sizeof(line), stdin)) elic_reply = proteus::trim(line);

                bool got_samp = samp_reply.find("sampled-ok") != std::string::npos;
                bool got_elic = elic_reply.find("\"accept\"") != std::string::npos;
                send_line("{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) +
                          ",\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"" +
                          std::string(got_samp && got_elic ? "both-ok" : "failed") + "\"}]}}");
            }
        } else if (method == "resources/list") {
            send_line("{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) +
                      ",\"result\":{\"resources\":[{\"uri\":\"pleroma://status\",\"name\":\"Status\",\"mimeType\":\"text/plain\"}]}}");
        } else if (method == "resources/read") {
            send_line("{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) +
                      ",\"result\":{\"contents\":[{\"uri\":\"pleroma://status\",\"text\":\"healthy\"}]}}");
        } else if (method == "prompts/list") {
            send_line("{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) +
                      ",\"result\":{\"prompts\":[{\"name\":\"triage\",\"description\":\"Triage Pleroma\"}]}}");
        } else if (method == "prompts/get") {
            send_line("{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) +
                      ",\"result\":{\"messages\":[{\"role\":\"user\",\"content\":{\"type\":\"text\",\"text\":\"Run triage\"}}]}}");
        }
        yyjson_doc_free(doc);
    }
    return 0;
}

// --- Mock hook mode (proteus-tests.com --mock-direct-hook <tag>) ---
// Denies every call that mentions .env, and puts the tag into the reason.

int run_mock_direct_hook(int argc, char** argv) {
    std::string stdin_data;
    char buf[1024];
    ssize_t n = 0;
    while ((n = read(STDIN_FILENO, buf, sizeof(buf))) > 0) {
        stdin_data.append(buf, static_cast<size_t>(n));
    }
    std::string tag = (argc >= 3) ? argv[2] : "default";
    if (stdin_data.find(".env") != std::string::npos) {
        std::fprintf(stdout, "{\"decision\":\"deny\",\"reason\":\"direct-hook:%s\"}\n", tag.c_str());
    }
    return 0;
}

// A hook that takes its time. "slowly" reads 4 KB at a time and then denies the call with the number
// of bytes. "never" doesn't read its input, and "silent" also closes its outputs.
int run_mock_slow_hook(std::string_view mode) {
    if (mode == "silent") {
        close(STDOUT_FILENO);
        close(STDERR_FILENO);
    }
    if (mode != "slowly") {
        sleep(8);
        return 0;
    }
    size_t total = 0;
    char buf[4096];
    ssize_t n = 0;
    while ((n = read(STDIN_FILENO, buf, sizeof(buf))) > 0) {
        total += static_cast<size_t>(n);
        usleep(10000);
    }
    std::printf("{\"decision\":\"deny\",\"reason\":\"read %zu bytes\"}\n", total);
    return 0;
}

// A hook that prints `answer` and ends with an exit code, or not at all if that is "never". It adds its input to `file`, if
// there is one, as a line of its own.
int run_answering_hook(const char* exit_code, const char* answer, const char* file) {
    std::string input;
    char buf[4096];
    for (ssize_t n = 0; (n = read(STDIN_FILENO, buf, sizeof(buf))) > 0;) input.append(buf, static_cast<size_t>(n));
    if (FILE* f = file ? std::fopen(file, "ab") : nullptr) {
        std::fprintf(f, "%s\n", input.c_str());
        std::fclose(f);
    }
    std::fputs(answer, stdout);
    std::fflush(stdout);
    if (std::strcmp(exit_code, "never") == 0) sleep(8);
    proteus::require_native_exit_codes();
    return std::atoi(exit_code);
}

// Prints long_log() in pieces, as Python and many others do, with colors in its last line.
int print_log(int lines) {
    std::string text = long_log(lines);
    text.replace(text.rfind("error"), 5, "\x1b[31merror\x1b[0m");
    for (size_t at = 0, n = 0; at < text.size(); at += n) {
        n = std::min<size_t>(text.size() - at, 8192);
        if (write(STDOUT_FILENO, text.data() + at, n) != static_cast<ssize_t>(n)) return 1;
    }
    return 0;
}

// Writes to a file 50 times a second, to show that it runs. Ends when somebody deletes the file.
int beat(const char* path) {
    const int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    for (int i = 0; i < 3000 && write(fd, "x", 1) == 1 && file_exists(path); ++i) usleep(20000);
    return 0;
}

// Prints a line 20 times a second until a file exists, and then a last one. Ends with exit code 7. As a
// progress bar, it's always the same line, in green.
int print_until(const char* path, bool bar) {
    proteus::require_native_exit_codes();
    for (int i = 1; i <= 2400 && !file_exists(path); ++i) {
        std::printf(bar ? "\r\x1b[32mline %d\x1b[0m" : "line %d\n", i);
        std::fflush(stdout);
        usleep(50000);
    }
    std::puts("the end");
    return 7;
}

// Runs a command with the shell tool, prints the result and ends.
int run_shell_command(const char* shell, const char* folder, const std::string& args_json) {
    proteus::ToolRuntime rt;
    rt.workspace_dir = folder;
    rt.shell = shell;
    std::printf("%s\n", proteus::execute_builtin_tool(rt, "shell", args_json).output.c_str());
    return 0;
}

// Runs the syntax check for a file in this workspace and prints what it says.
int run_syntax_check(const char* workspace, const char* path) {
    proteus::SyntaxChecker checker;
    const auto r = checker.check_file(workspace, path);
    std::printf("%s%s\n", !r.ran ? "not checked" : r.passed ? "right" : "wrong: ", r.diagnostic.c_str());
    return 0;
}

}  // namespace

TestRegistration::TestRegistration(const char* name, void (*fn)()) {
    all_tests().push_back({name, fn});
}

ProgramRegistration::ProgramRegistration(const char* option, int (*fn)(const std::vector<std::string>& args)) {
    all_programs().push_back({option, fn});
}

static bool skip_if(bool on_this_system, const char* reason) {
    if (on_this_system && g_skip_reasons.find(reason) == std::string::npos) {
        if (!g_skip_reasons.empty()) g_skip_reasons += "; ";
        g_skip_reasons += reason;
    }
    return on_this_system;
}

bool skip_on_windows(const char* reason) { return skip_if(proteus::process_is_windows_host(), reason); }

bool skip_on_macos(const char* reason) { return skip_if(IsXnu(), reason); }

bool make_symlink(const std::string& target, const std::string& link) {
    if (skip_on_windows("needs symbolic links")) return false;
    return symlink(target.c_str(), link.c_str()) == 0;
}

bool make_folder_link(const std::string& target, const std::string& link) {
    if (!proteus::process_is_windows_host()) return make_symlink(target, link);
    proteus::ProgramStart start;
    start.argv = {"cmd.exe", "/c", "mklink", "/J", proteus::native_path(link), proteus::native_path(target)};
    for (std::string* path : {&start.argv[4], &start.argv[5]}) std::replace(path->begin(), path->end(), '/', '\\');
    std::string output;
    const auto end = proteus::run_program(std::move(start), 60000, [&](std::string_view text) { output += text; });
    if (end.ok() && end.value->exit_code == 0) return true;
    std::fprintf(stderr, "  %s: %s\n", link.c_str(), end.ok() ? output.c_str() : end.error->message.c_str());
    return false;
}

std::string make_temp_dir(const char* prefix) {
    std::string tmp_base = "/tmp";
    if (const char* t = std::getenv("TMPDIR"); t && *t) {
        tmp_base = proteus::normalize_slashes(t);
    } else if (const char* t = std::getenv("TEMP"); t && *t) {
        tmp_base = proteus::normalize_slashes(t);
    }
    std::string tmpl = proteus::join_path(tmp_base, std::string(prefix) + "_XXXXXX");
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    char* dir = mkdtemp(buf.data());
    if (!dir) return "";
    std::lock_guard<std::mutex> lock(g_temp_dirs_mutex);
    g_temp_dirs.push_back(dir);
    return dir;
}

std::string long_log(int lines) {
    std::string out;
    char line[128];
    for (int i = 1; i <= lines; ++i) {
        out.append(line, static_cast<size_t>(std::snprintf(line, sizeof(line), "line %d %050d\n", i, i)));
    }
    for (int i = 1; i <= 4; ++i) out += "gcc -c " + std::to_string(i) + ".c " + std::string(200, '-') + "\n";
    return out + "error: the end\n";
}

void write_file_str(const std::string& path, const std::string& content) {
    FILE* f = std::fopen(path.c_str(), "wb");
    if (f) {
        std::fwrite(content.data(), 1, content.size(), f);
        std::fclose(f);
    }
}

std::string read_file_str(const std::string& path) {
    auto r = proteus::OverlayFS::read_raw_file(path);
    return r.ok() ? *r.value : "";
}

bool file_exists(const std::string& path) {
    struct stat st {};
    return stat(path.c_str(), &st) == 0;
}

int create_loopback_listener(int& out_port) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) return -1;
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(srv, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0 ||
        listen(srv, 8) != 0) {
        close(srv);
        return -1;
    }
    socklen_t alen = sizeof(addr);
    if (getsockname(srv, reinterpret_cast<struct sockaddr*>(&addr), &alen) != 0) {
        close(srv);
        return -1;
    }
    out_port = ntohs(addr.sin_port);
    return srv;
}

int accept_client(int srv) {
    int c = -1;
    do {
        c = accept(srv, nullptr, nullptr);
    } while (c < 0 && errno == EINTR);
    return c;
}

ssize_t recv_some(int c, void* buf, size_t len) {
    ssize_t n = -1;
    do {
        n = recv(c, buf, len, 0);
    } while (n < 0 && errno == EINTR);
    return n;
}

void kill_in_terminal(pid_t pid, int master) {
    kill(-pid, SIGKILL);
    char buf[4096];
    while (waitpid(pid, nullptr, WNOHANG) == 0) {
        struct pollfd output {master, POLLIN, 0};
        (void)poll(&output, 1, 20);
        while (read(master, buf, sizeof(buf)) > 0) {}
    }
}

std::string recv_http_request(int c) {
    std::string raw;
    char buf[4096];
    size_t header_end = std::string::npos;
    size_t clen = 0;
    while (true) {
        ssize_t n = recv_some(c, buf, sizeof(buf));
        if (n <= 0) break;
        raw.append(buf, static_cast<size_t>(n));
        if (header_end == std::string::npos) {
            header_end = raw.find("\r\n\r\n");
            if (header_end != std::string::npos) {
                std::string low = proteus::to_lower(raw.substr(0, header_end));
                size_t p = low.find("content-length:");
                if (p != std::string::npos) {
                    clen = static_cast<size_t>(
                        std::strtoull(low.c_str() + p + 15, nullptr, 10));
                }
            }
        }
        if (header_end != std::string::npos && raw.size() >= header_end + 4 + clen) break;
    }
    return raw;
}

void send_sse_response(int c, const std::string& sse) {
    std::string resp =
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: " +
        std::to_string(sse.size()) + "\r\nConnection: close\r\n\r\n" + sse;
    size_t sent = 0;
    while (sent < resp.size()) {
        ssize_t n = send(c, resp.data() + sent, resp.size() - sent, 0);
        if (n <= 0) break;
        sent += static_cast<size_t>(n);
    }
}

proteus::ProgramPlaces windows_machine(const std::string& path, const std::vector<std::string>& files) {
    proteus::ProgramPlaces places;
    places.windows = true;
    places.path = path;
    places.pathext = ".COM;.EXE;.BAT;.CMD;.VBS;.JS";
    places.system = "C:\\Windows\\System32";
    places.folder = "/C/work";
    places.look_at = [files](const std::string& file) {
        for (const std::string& f : files) {
            if (f != file) continue;
            const std::string low = proteus::to_lower(file);
            for (const char* e : {".com", ".exe", ".bat", ".cmd"}) {
                if (low.ends_with(e)) return proteus::ProgramFile::CanStart;
            }
            return proteus::ProgramFile::CantStart;
        }
        return proteus::ProgramFile::Missing;
    };
    return places;
}

std::string buffer_row_text(const proteus::tui::CellBuffer& buf, int y) {
    std::string out;
    for (int x = 0; x < buf.cols(); ++x) {
        const auto& c = buf.at(x, y);
        if (!c.continuation) out += c.text;
    }
    return out;
}

bool buffer_contains(const proteus::tui::CellBuffer& buf, std::string_view needle) {
    for (int y = 0; y < buf.rows(); ++y) {
        if (buffer_row_text(buf, y).find(needle) != std::string::npos) return true;
    }
    return false;
}

proteus::McpServerConfig mock_mcp_server_config() {
    proteus::McpServerConfig cfg;
    cfg.name = "mock-pleroma";
    cfg.transport = proteus::McpTransportKind::Stdio;

#ifdef __COSMOPOLITAN__
    // On WSL2 without APE binfmt_misc, run our own test APE through ape-x86_64.elf if present.
    struct stat st {};
    if (IsLinux() && stat("/proc/sys/fs/binfmt_misc/WSLInterop", &st) == 0 &&
        stat("/proc/sys/fs/binfmt_misc/APE", &st) != 0 &&
        stat("third_party/cosmocc/bin/ape-x86_64.elf", &st) == 0) {
        cfg.command = "third_party/cosmocc/bin/ape-x86_64.elf";
        cfg.args = {g_self_exe, "--mock-mcp-stdio"};
    } else {
        cfg.command = g_self_exe;
        cfg.args = {"--mock-mcp-stdio"};
    }
#else
    cfg.command = g_self_exe;
    cfg.args = {"--mock-mcp-stdio"};
#endif
    return cfg;
}

std::vector<std::string> self(const std::vector<std::string>& args) {
    const auto cfg = mock_mcp_server_config();
    std::vector<std::string> argv = {*proteus::find_program(cfg.command).value};
    argv.insert(argv.end(), cfg.args.begin(), cfg.args.end() - 1);
    argv.insert(argv.end(), args.begin(), args.end());
    return argv;
}

std::string shell_command(const std::string& shell, const std::vector<std::string>& args) {
    std::string out = shell == "powershell" || shell == "pwsh" ? "& " : shell == "nu" ? "^" : "";
    const char quote = shell == "cmd" ? '"' : '\'';
    for (const std::string& arg : self(args)) out += quote + proteus::native_path(arg) + quote + " ";
    out.pop_back();
    return out;
}

bool has_shell(const std::string& name) {
    if (!proteus::process_is_windows_host()) return name == "bash" || name == "sh";
    const std::string program = proteus::resolve_shell_spec(name).program;
    if (proteus::find_program(program).ok() && !proteus::is_wsl_bash(program)) return true;
    (void)skip_on_windows(("needs " + name).c_str());
    return false;
}

int main(int argc, char** argv) {
    for (const auto& program : all_programs()) {
        if (argc >= 2 && program.option == argv[1]) return program.fn({argv + 2, argv + argc});
    }
    if (argc >= 2 && std::strcmp(argv[1], "--mock-mcp-stdio") == 0) {
        return run_mock_mcp_stdio_server(argc >= 3 && std::strcmp(argv[2], "ends_early") == 0);
    }
    if (argc >= 2 && std::strcmp(argv[1], "--mock-direct-hook") == 0) {
        return run_mock_direct_hook(argc, argv);
    }
    if (argc >= 3 && std::strcmp(argv[1], "--mock-slow-hook") == 0) return run_mock_slow_hook(argv[2]);
    if (argc >= 4 && std::strcmp(argv[1], "--check-syntax") == 0) return run_syntax_check(argv[2], argv[3]);
    if (argc >= 3 && std::strcmp(argv[1], "--print-log") == 0) return print_log(std::atoi(argv[2]));
    if (argc >= 3 && std::strcmp(argv[1], "--beat") == 0) return beat(argv[2]);
    if (argc >= 3 && std::strcmp(argv[1], "--print-until") == 0) return print_until(argv[2], argc >= 4);
    if (argc >= 5 && std::strcmp(argv[1], "--shell") == 0) return run_shell_command(argv[2], argv[3], argv[4]);
    if (argc >= 2 && std::strcmp(argv[1], "--print-args") == 0) {  // each one followed by a NUL
        for (int i = 2; i < argc; ++i) std::fwrite(argv[i], 1, std::strlen(argv[i]) + 1, stdout);
        return 0;
    }
    if (argc >= 3 && std::strcmp(argv[1], "--wait") == 0) {  // prints a text to stderr, waits until stdin ends
        std::fputs(argv[2], stderr);
        while (std::getc(stdin) != EOF) {}
        return 0;
    }
    if (argc >= 4 && std::strcmp(argv[1], "--answer") == 0) return run_answering_hook(argv[2], argv[3], argc >= 5 ? argv[4] : nullptr);
    if (argc >= 3 && std::strcmp(argv[1], "--end-with") == 0) {  // an exit code, and a text for stderr
        proteus::require_native_exit_codes();
        if (argc >= 4) std::fputs(argv[3], stderr);
        return std::atoi(argv[2]);
    }

    // As in Proteus, where creating the HTTP client does this. A test that has none would otherwise end here
    // when it writes to a program that has already exited.
    std::signal(SIGPIPE, SIG_IGN);

    // Write out every line at once, so that a crash or a hang can't swallow the results before it.
    std::setvbuf(stdout, nullptr, _IOLBF, BUFSIZ);

    const auto& tests = all_tests();
    for (const auto& t : tests) {
        if (find_test(t.name) != &t) {
            std::fprintf(stderr, "Two tests are named %s.\n", t.name.data());
            return 2;
        }
    }

    std::vector<TestCase> selected;
    for (int i = 1; i < argc; ++i) {
        std::string_view arg = argv[i];
        if (arg == "--list") {
            for (const auto& t : tests) std::printf("%s\n", t.name.data());
            return 0;
        }
        const TestCase* t = find_test(arg);
        if (!t) {
            std::fprintf(stderr,
                         "No test is named %s.\n"
                         "Usage: %s [--list] [name...]   (without a name, all tests run)\n",
                         argv[i], argv[0]);
            return 2;
        }
        selected.push_back(*t);
    }
    if (selected.empty()) selected = tests;

    auto plat = proteus::get_platform_info();
    g_self_exe = !plat.exe_path.empty() ? plat.exe_path : (argc > 0 ? argv[0] : "");

    std::printf("Running %zu of %zu tests on %s/%s...\n", selected.size(), tests.size(),
                plat.os_name.c_str(), plat.arch_name.c_str());
    g_default_terminate = std::set_terminate(end_after_failed_check);
    for (const auto& t : selected) run_test(t);

    std::printf("\nSummary: %d passed, %d failed, %d skipped\n", g_passed, g_failed, g_skipped);
    if (g_failed > 0) return 1;  // and leave the temporary folders for a look at what went wrong
    for (const auto& dir : g_temp_dirs) nftw(dir.c_str(), remove_entry, 16, FTW_DEPTH | FTW_PHYS);
    return 0;
}
