// Finding and starting other programs, and what becomes of them.
#include "support.hpp"
#include "mock_model.hpp"

#include "core/bg_tracker.hpp"
#include "core/json_compact.hpp"
#include "core/process_util.hpp"
#include "core/program.hpp"
#include "core/result.hpp"
#include "mcp/mcp_client.hpp"
#include "mcp/mcp_server.hpp"
#include "net/http_client.hpp"
#include "store/store.hpp"
#include "tools/tools.hpp"
#include "tui/tui_app.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <functional>
#include <map>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <tuple>
#include <unistd.h>
#include <vector>

namespace {

bool has(const std::string& text, std::string_view part) { return text.find(part) != std::string::npos; }

// --- Finding a program ---

// The path of the program, or the error.
std::string found(std::string_view name, const proteus::ProgramPlaces& places) {
    auto r = proteus::find_program(name, places);
    return r.ok() ? *r.value : r.error->message;
}

TEST(programs_are_found_whatever_else_is_on_path) {
    const std::string git = "C:\\Program Files\\Git\\cmd\\git.exe";
    for (const char* first : {"C", "", ".", ".\\node_modules\\.bin", "%NVM_HOME%", "\"C:\\Program Files\\Foo\"",
                              "\\\\srv\\share\\bin", "D:", "C:", "\\tools", "/c/foo", "\"", "  "}) {
        const std::string path = std::string(first) + ";C:\\Program Files\\Git\\cmd\\;C:\\Windows";
        CHECK_CASE(found("git", windows_machine(path, {git})) == git, "PATH starts with " + std::string(first));
    }

    // Every way to write a folder, and the program in it.
    struct Case { const char* entry; const char* program; };
    for (const Case& c : {Case{"\"C:\\Program Files\\Git\\cmd\"", "C:\\Program Files\\Git\\cmd\\git.exe"},
                          Case{"\"C:\\a;b\"", "C:\\a;b\\git.exe"},
                          Case{"\"C:\\tools", "C:\\tools\\git.exe"},
                          Case{" C:\\tools ", "C:\\tools\\git.exe"},
                          Case{"c:/tools/", "c:\\tools\\git.exe"},
                          Case{"/d/tools", "D:\\tools\\git.exe"},
                          Case{"D:\\", "D:\\git.exe"},
                          Case{"\\\\srv\\share\\bin", "\\\\srv\\share\\bin\\git.exe"}}) {
        const std::string path = "C:\\Windows;" + std::string(c.entry);
        CHECK_CASE(found("git", windows_machine(path, {c.program})) == c.program, c.entry);
    }
}

TEST(programs_are_not_taken_from_the_current_folder) {
    // These entries mean a different folder in every project.
    const auto places = windows_machine(";.;D:;C:;bin;\\tools;C:\\Users\\me\\bin",
                                        {"git.exe", ".\\git.exe", "D:git.exe", "D:\\git.exe", "C:git.exe",
                                         "bin\\git.exe", "\\tools\\git.exe", "C:\\work\\git.exe"});
    const std::string error = found("git", places);
    EXPECT_TRUE(error.starts_with("git wasn't found. Proteus looked in: C:\\Users\\me\\bin; C:\\Windows\\System32"));
    EXPECT_TRUE(error.ends_with("Left out, because they aren't full paths: .; D:; C:; bin; \\tools"));
    EXPECT_EQ(found("git", windows_machine("C:\\Tools;c:\\tools\\;C:\\WINDOWS\\system32", {})),
              "git wasn't found. Proteus looked in: C:\\Tools; C:\\WINDOWS\\system32; "
              "C:\\Windows\\System32\\WindowsPowerShell\\v1.0");

    if (!skip_on_windows("needs executable bits")) {
        const std::string dir = make_temp_dir("proteus_path");
        EXPECT_TRUE(mkdir((dir + "/bin").c_str(), 0755) == 0);
        for (const char* f : {"/git", "/bin/git", "/bin/not-executable"}) write_file_str(dir + f, "#!/bin/sh\n");
        chmod((dir + "/git").c_str(), 0755);
        chmod((dir + "/bin/git").c_str(), 0755);
        auto here = proteus::system_program_places();
        here.folder = dir;
        here.path = ":.:bin:";
        EXPECT_TRUE(found("git", here).starts_with("git wasn't found. Proteus looked in: nothing"));
        here.path = "bin:" + dir + "/bin";
        EXPECT_EQ(found("git", here), dir + "/bin/git");
        EXPECT_TRUE(found("not-executable", here).starts_with("not-executable wasn't found."));
        // A name with a slash says where the program is.
        EXPECT_EQ(found("./git", here), dir + "/git");
        EXPECT_EQ(found("bin/git", here), dir + "/bin/git");
        EXPECT_TRUE(has(found("bin/not-executable", here), "isn't an executable file"));
        EXPECT_TRUE(has(found("bin/missing", here), "there is no such file"));
    }
}

TEST(windows_names_get_their_extension) {
    const auto places = windows_machine(
        "C:\\nodejs;C:\\later;C:\\others",
        {"C:\\nodejs\\npx", "C:\\nodejs\\npx.ps1", "C:\\nodejs\\npx.cmd", "C:\\later\\npx.exe",
         "C:\\later\\python3.11.exe", "C:\\later\\tool.com", "C:\\later\\tool.exe", "C:\\later\\script.js",
         "C:\\others\\cmd.exe", "C:\\others\\powershell.exe", "C:\\Windows\\System32\\cmd.exe",
         "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "C:\\Python313\\python.exe",
         "C:\\work\\tools\\run.bat", "D:\\work\\run.bat"});
    struct Case { const char* name; const char* program; };
    for (const Case& c : {Case{"npx", "C:\\nodejs\\npx.cmd"},      // not npx, which is a script for Git Bash
                          Case{"npx.exe", "C:\\later\\npx.exe"},
                          Case{"python3.11", "C:\\later\\python3.11.exe"},
                          Case{"tool", "C:\\later\\tool.com"},
                          Case{"script.js", "script.js wasn't found"},
                          Case{"C:\\Python313\\python.exe", "C:\\Python313\\python.exe"},
                          Case{"C:/Python313/python", "C:\\Python313\\python.exe"},
                          Case{"/c/Python313/python", "C:\\Python313\\python.exe"},
                          Case{"tools\\run", "C:\\work\\tools\\run.bat"},
                          Case{".\\tools\\run.bat", "C:\\work\\tools\\run.bat"},
                          Case{"\\work\\tools\\run", "C:\\work\\tools\\run.bat"},
                          Case{"C:run.bat", "Can't start C:run.bat: there is no such file"},
                          Case{"C:\\later\\script.js", "Can't start C:\\later\\script.js: Windows starts only"},
                          // Windows's own programs come from Windows.
                          Case{"cmd", "C:\\Windows\\System32\\cmd.exe"},
                          Case{"powershell.exe", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"}}) {
        const std::string result = found(c.name, places);
        CHECK_CASE(result.starts_with(c.program), std::string(c.name) + " gives " + result);
    }
    // They are found without any PATH, too.
    EXPECT_EQ(found("cmd", windows_machine("", {"C:\\Windows\\System32\\cmd.exe"})), "C:\\Windows\\System32\\cmd.exe");
}

TEST(bash_on_windows_is_the_one_of_git) {
    const std::string wsl = "C:\\Windows\\System32\\bash.exe";
    const std::string alias = "C:\\Users\\me\\AppData\\Local\\Microsoft\\WindowsApps\\bash.exe";
    auto bash = [&](const std::string& path, std::vector<std::string> files) {
        files.insert(files.end(), {wsl, alias});
        const std::string wsl_first = "C:\\Windows\\System32;C:\\Users\\me\\AppData\\Local\\Microsoft\\WindowsApps;";
        return proteus::find_windows_bash("bash", windows_machine(wsl_first + path, files),
                                          {"C:\\Program Files\\Git"});
    };
    const std::string dll = "D:\\Git\\usr\\bin\\msys-2.0.dll", git_bash = "D:\\Git\\bin\\bash.exe";
    for (const char* folder : {"cmd", "bin", "mingw64\\bin"}) {
        const std::string git = std::string("D:\\Git\\") + folder;
        CHECK_CASE(bash(git, {git + "\\git.exe", git_bash, dll}) == git_bash, folder);
    }
    // Git isn't on PATH, but in its usual folder.
    EXPECT_EQ(bash("", {"C:\\Program Files\\Git\\bin\\bash.exe", "C:\\Program Files\\Git\\usr\\bin\\msys-2.0.dll"}),
              "C:\\Program Files\\Git\\bin\\bash.exe");
    // Another bash on PATH, and only the one that runs commands in Linux.
    EXPECT_EQ(bash("C:\\msys64\\usr\\bin", {"C:\\msys64\\usr\\bin\\bash.exe"}), "C:\\msys64\\usr\\bin\\bash.exe");
    EXPECT_EQ(bash("D:\\tools", {"D:\\tools\\git.exe"}), "");
}

// --- Arguments and environment on Windows ---

// How most Windows programs split their command line: the rules in Microsoft's C documentation.
std::vector<std::string> split_like_microsoft(const std::string& line) {
    std::vector<std::string> args;
    bool quoted = false, inside = false;
    for (size_t i = 0; i < line.size(); ++i) {
        const char c = line[i];
        if (!quoted && (c == ' ' || c == '\t')) {
            inside = false;
            continue;
        }
        if (!inside) args.emplace_back();
        inside = true;
        size_t backslashes = 0;
        while (i < line.size() && line[i] == '\\') ++backslashes, ++i;
        if (i < line.size() && line[i] == '"') {
            args.back().append(backslashes / 2, '\\');
            if (backslashes % 2 == 1) {
                args.back() += '"';
            } else if (quoted && i + 1 < line.size() && line[i + 1] == '"') {
                args.back() += '"';
                ++i;
            } else {
                quoted = !quoted;
            }
        } else {
            args.back().append(backslashes, '\\');
            if (backslashes > 0) --i;
            else args.back() += c;
        }
    }
    return args;
}

TEST(windows_arguments_keep_every_character) {
    using enum proteus::ArgumentRules;
    // Every text of up to six of the characters that matter.
    std::vector<std::string> texts = {""};
    for (size_t i = 0; i < texts.size() && texts[i].size() < 6; ++i) {
        for (char c : {'a', ' ', '\\', '"'}) texts.push_back(texts[i] + c);
    }
    int wrong = 0;
    for (const std::string& text : texts) {
        const auto args = split_like_microsoft("x " + proteus::quote_windows_argument(text, Microsoft) + " y");
        if (args == std::vector<std::string>{"x", text, "y"}) continue;
        if (++wrong <= 5) CHECK_CASE(false, "changed: [" + text + "]");
    }
    EXPECT_EQ(wrong, 0);

    struct Case { const char* text; const char* microsoft; const char* msys; };
    for (const Case& c : {Case{"plain", "plain", "\"plain\""},
                          Case{"C:\\tmp\\", "C:\\tmp\\", "\"C:\\\\tmp\\\\\""},
                          Case{"C:\\my files\\", "\"C:\\my files\\\\\"", "\"C:\\\\my files\\\\\""},
                          Case{"say \"C:\\tmp\\\" b", "\"say \\\"C:\\tmp\\\\\\\" b\"",
                               "\"say \\\"C:\\\\tmp\\\\\\\" b\""},
                          Case{"", "\"\"", "\"\""},
                          Case{"*.txt", "\"*.txt\"", "\"*.txt\""}}) {  // some programs expand wildcards
        CHECK_CASE(proteus::quote_windows_argument(c.text, Microsoft) == c.microsoft, c.text);
        CHECK_CASE(proteus::quote_windows_argument(c.text, Msys) == c.msys, c.text);
    }
}

TEST(batch_files_get_exact_arguments_or_none) {
    auto line = [](const std::vector<std::string>& args) {
        auto r = proteus::batch_file_arguments("C:\\nodejs\\npx.cmd", args);
        return r.ok() ? *r.value : "error: " + r.error->message;
    };
    const std::string start = "/e:ON /v:OFF /d /s /c \"\"C:\\nodejs\\npx.cmd\"";
    EXPECT_EQ(line({}), start + "\"");
    EXPECT_EQ(line({"-y", "@scope/server@1.2", "C:\\a"}), start + " -y @scope/server@1.2 C:\\a\"");
    EXPECT_EQ(line({"a b", "x&y|z", ""}), start + " \"a b\" \"x&y|z\" \"\"\"");
    EXPECT_EQ(line({"say \"hi\""}), start + " \"say \"\"hi\"\"\"\"");
    EXPECT_EQ(line({"C:\\a b\\", "C:\\"}), start + " \"C:\\a b\\\\\" \"C:\\\\\"\"");
    EXPECT_EQ(line({"100%PATH%"}), start + " \"100%%cd:~,%PATH%%cd:~,%\"\"");
    EXPECT_EQ(line({"ü€"}), start + " ü€\"");
    EXPECT_TRUE(line({"two\nlines"}).starts_with("error: "));
    EXPECT_TRUE(line({"two\rlines"}).starts_with("error: "));
}

TEST(windows_environment_values_stay_as_they_are) {
    // What Windows has, and what Cosmopolitan makes of it.
    const std::vector<std::string> original = {
        "=C:=C:\\work", "Path=C:\\Windows;D:\\my;x;\"C:\\Program Files\\Foo\"", "TEMP=C:\\Temp",
        "NOTE=C:\\a;note: x", "PLAIN=a;b\\c", "SystemRoot=C:\\Windows", "API_KEY=secret"};
    const std::vector<std::string> inherited = {
        "PATH=/C/Windows:/D/my:x:\"C:/Program Files/Foo\"", "TEMP=/C/Temp", "NOTE=/C/a:note: x", "PLAIN=a;b\\c",
        "SYSTEMROOT=/C/Windows", "API_KEY=secret", "TERM=xterm-256color", "TZ=America/Chicago", "USER=me"};
    using Env = std::vector<std::string>;
    Env env(inherited.begin(), inherited.begin() + 4);  // without the key, and with some new values
    EXPECT_TRUE(proteus::windows_environment(env, inherited, original) ==
                (Env{original[3], original[1], original[4], original[5], original[2]}));

    env = {"PATH=/C/Windows:/D/my:x:\"C:/Program Files/Foo\"", "Path=C:\\tools", "OPTION=/c/x:y", "TZ=UTC",
           "TERM=xterm-256color"};
    EXPECT_TRUE(proteus::windows_environment(env, inherited, original) ==
                (Env{"OPTION=/c/x:y", "Path=C:\\tools", original[5], "TZ=UTC"}));
}

// --- Starting a program ---

// Starts a program and returns what it printed, or why it didn't start.
std::string output_of(const std::vector<std::string>& argv, const std::string& cwd = "",
                      const std::function<void()>& before_exec = {}, const std::vector<std::string>& env = {}) {
    int fds[2]{-1, -1};
    if (!proteus::open_pipe(fds)) return "no pipe";
    proteus::ProgramStart start;
    start.argv = argv;
    start.cwd = cwd;
    start.before_exec = before_exec;
    start.env = env;
    start.out = start.err = fds[1];
    auto program = proteus::start_program(start);
    close(fds[1]);
    std::string out = program.ok() ? "" : program.error->message;
    char buf[4096];
    while (program.ok()) {
        const ssize_t n = read(fds[0], buf, sizeof(buf));
        if (n > 0) out.append(buf, static_cast<size_t>(n));
        else if (n == 0 || errno != EINTR) break;
    }
    close(fds[0]);
    if (program.ok()) while (waitpid(program.value->pid(), nullptr, 0) < 0 && errno == EINTR) {}
    return out;
}

TEST(started_programs_get_exact_arguments) {
    const std::vector<std::string> args = {"a b", "", "C:\\no-such-folder\\", "\"C:\\tmp\\\" b", "it's", "/c/x/y", "a\\\\b",
                                           "%PATH%", "x&y|z<1>2^3", "*", "ü€😀", "line\nbreak", "\ttab"};
    std::string expected;
    for (const std::string& a : args) (expected += a) += '\0';
    std::vector<std::string> print = {"--print-args"};
    print.insert(print.end(), args.begin(), args.end());
    EXPECT_EQ(output_of(self(print)), expected);

    EXPECT_TRUE(has(output_of(self({"--print-args", std::string("a\0b", 3)})), "NUL character"));

    if (proteus::process_is_windows_host()) {  // through cmd.exe
        const std::string dir = make_temp_dir("proteus batch & file");
        write_file_str(dir + "/print.cmd", "@\"" + proteus::to_windows_shell_path(g_self_exe) + "\" --print-args %*\r\n");
        print = args;
        print[0] = dir + "/print";
        print[3] = "say \"hi\"";  // Cosmopolitan reads \"" in its own way, so not with this program
        print[11] = "one line";
        expected.clear();
        for (size_t i = 1; i < print.size(); ++i) (expected += print[i]) += '\0';
        EXPECT_EQ(output_of(print), expected);
        print.push_back("line\nbreak");
        EXPECT_TRUE(has(output_of(print), "can't pass on an argument with a line break"));
    }
}

TEST(started_programs_get_the_environment) {
    // Two values: one that Windows started this program with, and one that is set here.
    setenv("PROTEUS_TEST_NOTE", "C:\\a;note: x", 1);
    if (proteus::process_is_windows_host()) {
        const std::string out = output_of({"cmd", "/c", "echo %SystemRoot%=%PROTEUS_TEST_NOTE%=%TZ%"});
        EXPECT_EQ(out, proteus::original_env_value("SystemRoot") + "=C:\\a;note: x=%TZ%\r\n");
    } else {
        EXPECT_EQ(output_of({"/bin/sh", "-c", "printf %s \"$PROTEUS_TEST_NOTE\""}), "C:\\a;note: x");
    }
    unsetenv("PROTEUS_TEST_NOTE");
}

TEST(started_programs_dont_ignore_signals) {
    if (skip_on_windows("needs /bin/sh")) return;
    // Proteus does ignore SIGPIPE, or it would end when it writes to a program that has already ended.
    EXPECT_EQ(output_of({"/bin/sh", "-c", "yes | head -1"}), "y\n");
    const std::vector<std::string> signalled = {"/bin/sh", "-c", "kill -PIPE $$; echo ignored"};
    EXPECT_EQ(output_of(signalled), "");
    EXPECT_EQ(output_of(signalled, "", [] {}), "");  // with something to do before it starts
    struct sigaction ours {};
    EXPECT_TRUE(sigaction(SIGPIPE, nullptr, &ours) == 0 && ours.sa_handler == SIG_IGN);

    // A script that starts Proteus with & lets it ignore Ctrl+C.
    const std::string started = shell_command(
        "sh", {"--shell", "/bin/sh", "/tmp", R"({"command":"echo starts; kill -INT $$; echo ignored"})"});
    const std::string answer = output_of({"/bin/sh", "-c", "trap '' INT; " + started});
    CHECK_CASE(has(answer, "starts") && !has(answer, "ignored"), answer);
}

// --- localhost ---

// Listens on ::1. Returns -1 where there is no IPv6.
int listen_on_ipv6(int& port) {
    const int fd = socket(AF_INET6, SOCK_STREAM, 0);
    struct sockaddr_in6 address {};
    address.sin6_family = AF_INET6;
    address.sin6_addr.s6_addr[15] = 1;
    socklen_t size = sizeof(address);
    if (fd >= 0 && bind(fd, reinterpret_cast<struct sockaddr*>(&address), size) == 0 && listen(fd, 8) == 0 &&
        getsockname(fd, reinterpret_cast<struct sockaddr*>(&address), &size) == 0) {
        port = ntohs(address.sin6_port);
        return fd;
    }
    if (fd >= 0) close(fd);
    return -1;
}

TEST(localhost_is_this_computer) {
    for (const std::string host : {"localhost", "LOCALHOST", "app.localhost", "localhost."}) {
        for (const bool ipv6 : {false, true}) {
            int port = 0;
            const int srv = ipv6 ? listen_on_ipv6(port) : create_loopback_listener(port);
            if (srv < 0) continue;
            std::thread server([&] {
                struct pollfd pfd {srv, POLLIN, 0};
                const int c = poll(&pfd, 1, 10000) == 1 ? accept_client(srv) : -1;
                if (c < 0) return;
                (void)recv_http_request(c);
                const std::string reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi";
                (void)send(c, reply.data(), reply.size(), 0);
                close(c);
            });
            proteus::HttpRequest request;
            request.url = "http://" + host + ":" + std::to_string(port) + "/";
            const int64_t start = proteus::unix_now_ms();
            const auto answer = proteus::HttpClient().request(request);
            const int64_t took = proteus::unix_now_ms() - start;
            server.join();
            close(srv);
            const std::string what = request.url + (ipv6 ? " on ::1: " : " on 127.0.0.1: ");
            CHECK_CASE(answer.ok() && answer.value->body == "hi", what + (answer.ok() ? "" : answer.error->message));
            CHECK_CASE(took < 1500, what + std::to_string(took) + " ms");  // Windows refuses only after 2 s
        }
    }
}

TEST(only_localhost_needs_no_lookup) {
    for (const char* host : {"localhost", "LocalHost", "localhost.", "app.localhost", "a.b.LOCALHOST."}) {
        CHECK_CASE((proteus::loopback_addresses(host) == std::vector<std::string>{"127.0.0.1", "::1"}), host);
    }
    for (const char* host : {"", ".", "::1", "127.0.0.1", "mylocalhost", "localhost.example.com", "localhosts"}) {
        CHECK_CASE(proteus::loopback_addresses(host).empty(), host);
    }
}

// --- Paths ---

TEST(databases_open_with_paths_of_every_form) {
    for (const auto& [given, own] : std::vector<std::pair<const char*, const char*>>{
             {"C:\\a b\\c.db", "/C/a b/c.db"}, {"d:/a\\b", "/D/a/b"}, {"/C/a", "/C/a"}, {"a\\b.db", "a/b.db"},
             {"C:a.db", "C:a.db"}, {"\\\\pc\\share\\a.db", "//pc/share/a.db"}, {":memory:", ":memory:"}, {"", ""}}) {
        CHECK_CASE(proteus::from_windows_path(given) == own, given);
    }
    const std::string folder = proteus::native_path(make_temp_dir("proteus db ü"));
    std::string backslashes = folder;
    for (char& c : backslashes) c = c == '/' && proteus::process_is_windows_host() ? '\\' : c;
    for (const std::string& path : {folder + "/a.db", backslashes + "/new/b.db", proteus::own_path(folder) + "/c.db"}) {
        proteus::Store store;
        const auto opened = store.open(path);
        CHECK_CASE(opened.ok() && file_exists(path), path + ": " + (opened.ok() ? "" : opened.error->message));
    }
    proteus::Store store;
    const auto opened = store.open(folder);
    EXPECT_TRUE(!opened.ok() && !store.is_open());
}

// --- Shells ---

TEST(shells_get_exactly_the_text) {
    const std::string dir = make_temp_dir("proteus_shell_text");
    const std::string text = "echo \"C:\\tmp\\\" b 'it''s' %PATH% $x `y` ü\\";
    auto call = [&](const char* shell, const std::string& command) {
        return proteus::prepare_shell_call(proteus::resolve_shell_spec(shell, true), command, dir, true);
    };
    for (const char* shell : {"bash", "sh", "gash", "C:\\msys64\\usr\\bin\\zsh.exe", "C:\\Windows\\System32\\bash.exe"}) {
        auto r = call(shell, text);
        // At the end of a file, bash needs two backslashes for one.
        const bool bash = !has(shell, "gash") && !has(shell, "zsh");
        CHECK_CASE(r.ok() && r.value->argv.size() == 2 &&
                       read_file_str(r.value->script_path) == text + (bash ? "\\" : ""), shell);
        r = call(shell, text + "\\");
        CHECK_CASE(r.ok() && read_file_str(r.value->script_path) == text + "\\", shell);
        const bool wsl = has(shell, "System32") && proteus::process_is_windows_host();
        CHECK_CASE(r.ok() && r.value->argv[1].starts_with("/mnt/") == wsl, shell);
    }
    auto nu = call("nu", text), ps = call("powershell", text), pwsh = call("pwsh", text), cmd = call("cmd", text);
    EXPECT_TRUE(nu.ok() && nu.value->argv.back() == text);
    EXPECT_TRUE(ps.ok() && ps.value->argv.back().starts_with(text + "\n\n;if(-not $?)"));
    EXPECT_TRUE(pwsh.ok() && pwsh.value->argv.back() == ps.value->argv.back());
    EXPECT_TRUE(cmd.ok() && cmd.value->argv.back() == "/c" && cmd.value->raw_arguments == "\"" + text + "\"");
    // cmd.exe would run only the first line.
    EXPECT_TRUE(!call("cmd", "echo a\necho b").ok());
    EXPECT_EQ(call("cmd", "echo a\r\n").value->raw_arguments, "\"echo a\"");

    // What was added for the exit code isn't in the output, however PowerShell wraps it.
    const std::string added = ps.value->argv.back().substr(text.size() + 2);
    std::string wrapped = added;
    wrapped.insert(wrapped.find("0){$LASTEXITCODE}"), "\r\n");
    const std::string message = "Write-Error x" + ("\r\n\r\n" + wrapped) + " : x\r\nnext ";
    EXPECT_EQ(proteus::without_exit_code_script(message + added), "Write-Error x : x\r\nnext ");
    EXPECT_EQ(proteus::without_exit_code_script("a\n" + added.substr(0, 60)), "a\n" + added.substr(0, 60));
}

TEST(installed_shells_keep_texts_and_exit_codes) {
    AgentRig rig("proteus_shells", "");
    proteus::ToolRuntime rt;
    rt.workspace_dir = rig.ws;
    rt.permissions = &rig.perms;
    rt.spill_dir = rig.ws + "/spill";
    auto run = [&](const std::string& command) {
        return proteus::execute_builtin_tool(rt, "shell", "{\"command\":" + json_quote(command) + "}").output;
    };
    struct Shell { const char* name; const char* print; const char* quote; };
    for (const Shell& sh : {Shell{"powershell", "[Console]::OutputEncoding=[Text.Encoding]::UTF8;[Console]::Out.Write('@')", "''"},
                            Shell{"pwsh", "[Console]::OutputEncoding=[Text.Encoding]::UTF8;[Console]::Out.Write('@')", "''"},
                            Shell{"cmd", nullptr, ""},
                            Shell{"bash", "printf %s '@'", "'\\''"},
                            Shell{"sh", "printf %s '@'", "'\\''"},
                            Shell{"gash", "printf %s '@'", "'\\''"},
                            Shell{"nu", "print -n r#'@'#", "'"}}) {
        const std::string name = sh.name;
        if (!has_shell(name)) continue;
        rt.shell = name;
        for (std::string text : {"\"C:\\tmp\\\" b", "a\\\"b", "a\\\\\"b\\", "it's  100%PATH%", "/c/x <1>&2|3^4", "$HOME `x` !y!", "ü€😀 *",
                                 "two\nlines"}) {
            if (sh.print == nullptr) break;
            std::string quoted;
            for (char c : text) quoted += c == '\'' ? sh.quote : std::string(1, c);
            std::string command = sh.print;
            command.replace(command.find('@'), 1, quoted);
            const std::string out = run(command);
            CHECK_CASE(out.starts_with("exit_code: 0") && has(out, "\n" + text), name + " with " + text + ": " + out);
        }
        const std::string end_with = shell_command(name, {"--end-with"}) + " ";
        for (const auto& [command, code] : std::vector<std::pair<std::string, int>>{
                 {"exit 3", 3}, {end_with + "0", 0}, {end_with + "3", 3}}) {
            const std::string out = run(command);
            CHECK_CASE(out.starts_with("exit_code: " + std::to_string(code)), name + ", " + command + ": " + out);
        }
        if (name == "cmd") EXPECT_TRUE(has(run("echo \"C:\\tmp\\\" b"), "\n\"C:\\tmp\\\" b"));
        // A command that ends with a backslash. Bash 3.2, which macOS has, drops the last one itself.
        if ((name == "bash" || name == "sh" || name == "gash") && !skip_on_macos("needs bash 4 or later")) {
            for (const std::string end : {"\\", "\\\\", "\\\\\\"}) {
                const std::string out = run("printf '[%s]' x" + end);
                CHECK_CASE(has(out, "[x" + end.substr(end.size() / 2) + "]"), name + " with x" + end + ": " + out);
            }
        }
        if (name == "powershell") {
            // Text on stderr doesn't make a program fail, a failed cmdlet does.
            const std::string noisy = run(end_with + "0 'some progress' 2>&1");
            CHECK_CASE(noisy.starts_with("exit_code: 0") && has(noisy, "some progress"), noisy);
            const std::string failed = run("Write-Error 'not today'");
            CHECK_CASE(failed.starts_with("exit_code: 1") && has(failed, "not today") && !has(failed, "SetShouldExit"),
                       failed);
        }
    }
}

// --- Hooks ---

TEST(hooks_that_exit_with_2_block) {
    for (const char* shell : {"", "powershell", "pwsh", "cmd", "bash", "sh", "gash", "nu"}) {
        const bool windows = proteus::process_is_windows_host();
        const std::string name = *shell ? shell : windows ? "powershell" : "sh";
        if (!has_shell(name)) continue;
        // Exit code 2 blocks the call. Any other one doesn't, unless the hook is fail_closed.
        for (const auto& [code, fail_closed, blocks] : {std::tuple{"2", "false", true}, {"3", "false", false},
                                                        {"3", "true", true}, {"0", "true", false}}) {
            if (*shell && std::string_view(code) != "2") continue;  // the rest is the same in every shell
            AgentRig rig("proteus_hook_exit", "");
            write_file_str(rig.ws + "/hooks.json",
                           "{\"hooks\":{\"PreToolUse\":[{\"matcher\":\"write\",\"timeoutMs\":30000,\"failClosed\":" +
                               std::string(fail_closed) + ",\"command\":" +
                               json_quote(shell_command(name, {"--end-with", code, "not on Fridays"})) + "}]}}");
            EXPECT_TRUE(rig.hooks.load_hooks_json_explicit(rig.ws + "/hooks.json").ok());
            EXPECT_EQ(rig.hooks.shell_hook_count(), 1u);
            rig.hooks.set_shell(shell);
            auto r = rig.agent()->dispatch_tool_governed("write", R"({"path":"made.txt","content":"x"})");
            const std::string what = name + ", exit " + code + ", fail_closed " + fail_closed + ": " + r.output;
            CHECK_CASE(r.is_error == blocks && file_exists(rig.ws + "/made.txt") != blocks, what);
            CHECK_CASE(!blocks || has(r.output, "not on Fridays"), what);
        }
    }
    if (proteus::process_is_windows_host()) {
        AgentRig rig("proteus_hook_ps", "");
        proteus::ShellHookSpec spec;
        spec.command = "Write-Error 'not on Fridays'; exit 2";
        spec.timeout_ms = 30000;
        rig.hooks.add_shell_hook(spec);
        auto r = rig.hooks.fire(proteus::HookEvent::PreToolUse, "{}", "write");
        CHECK_CASE(r.action == proteus::HookAction::Deny && has(r.reason, "not on Fridays") &&
                       !has(r.reason, "SetShouldExit"), r.reason);
    }
}

TEST(hooks_have_to_end_within_their_time_limit) {
    const std::string payload = "{\"tool_name\":\"" + std::string(200000, 'x') + "\"}";  // more than a pipe holds
    const std::string input = proteus::add_hook_facts(payload, {{"hook_event_name", "PreToolUse"}});
    const std::string all = "read " + std::to_string(input.size()) + " bytes";
    struct Case { const char* mode; int limit_ms; bool fail_closed; proteus::HookAction action; std::string reason; };
    using enum proteus::HookAction;
    for (const Case& c : {Case{"never", 700, true, Deny, "timed out"}, Case{"never", 700, false, Continue, ""},
                          Case{"silent", 700, true, Deny, "timed out"}, Case{"slowly", 60000, false, Deny, all},
                          Case{"slowly", 200, true, Deny, "timed out"}}) {
        proteus::HookEngine hooks;
        proteus::ShellHookSpec spec;
        const std::vector<std::string> argv = self({"--mock-slow-hook", c.mode});
        spec.command = argv[0];
        spec.args.assign(argv.begin() + 1, argv.end());
        spec.exec_mode = proteus::HookExecMode::Direct;
        spec.timeout_ms = c.limit_ms;
        spec.fail_closed = c.fail_closed;
        hooks.add_shell_hook(spec);
        const int64_t start = proteus::unix_now_ms();
        auto r = hooks.fire(proteus::HookEvent::PreToolUse, payload, "write");
        const int64_t took = proteus::unix_now_ms() - start;
        const std::string what = std::string(c.mode) + " with " + std::to_string(c.limit_ms) + " ms took " +
                                 std::to_string(took) + " ms: " + r.reason;
        CHECK_CASE(r.action == c.action && has(r.reason, c.reason), what);
        CHECK_CASE(took < (c.limit_ms < 1000 ? 5000 : c.limit_ms), what);
    }
}

// --- What programs print ---

// The file that has the whole output, according to a tool's answer.
std::string saved_file(const std::string& answer) {
    const size_t at = answer.find("saved to "), end = answer.find(".log", at);
    return end == std::string::npos ? "" : answer.substr(at + 9, end + 4 - at - 9);
}

// Calls a tool of `proteus serve-mcp` and returns the text of the answer.
std::string call_server(proteus::McpServer& server, const std::string& tool, const std::string& args) {
    const std::string reply = server.handle_message_json(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"" + tool +
        "\",\"arguments\":" + args + "}}");
    yyjson_doc* doc = yyjson_read(reply.data(), reply.size(), 0);
    yyjson_val* content = yyjson_obj_get(yyjson_obj_get(yyjson_doc_get_root(doc), "result"), "content");
    const std::string text = proteus::json_str(yyjson_arr_get_first(content), "text");
    yyjson_doc_free(doc);
    return text.empty() ? reply : text;
}

TEST(saved_output_is_whole_and_can_be_opened) {
    AgentRig rig("proteus saved output", "http://127.0.0.1:1");
    rig.cfg.shell = proteus::process_is_windows_host() ? "cmd" : "/bin/sh";
    auto agent = rig.agent();
    proteus::McpServerOptions opts;
    opts.workspace_dir = rig.ws;
    opts.shell = rig.cfg.shell;
    opts.enable_shell = true;
    proteus::McpServer server(opts, &rig.overlay, &rig.http, &rig.perms, &rig.store);
    int questions = 0;
    rig.perms.set_ask_callback([&](const proteus::PermissionRequest&) {
        ++questions;
        return proteus::ApprovalResult{};
    });

    const std::string command = shell_command(rig.cfg.shell, {"--print-log", "12000"});
    for (const bool served : {false, true}) {
        auto call = [&](const char* tool, const std::string& args) {
            return served ? call_server(server, tool, args) : agent->dispatch_tool_governed(tool, args).output;
        };
        rig.perms.set_yolo(true);
        const std::string answer = call("shell", "{\"command\":" + json_quote(command) + "}");
        rig.perms.set_yolo(false);
        const std::string path = saved_file(answer), start = "{\"path\":" + json_quote(path);
        CHECK_CASE(read_file_str(path) == long_log(12000), path + "\n" + answer.substr(answer.size() / 3, 500));
        EXPECT_TRUE(answer.size() < 20000 && has(answer, "line 1 ") && has(answer, "error: the end"));
        std::string r = call("read", start + ",\"offset\":6000,\"limit\":1}");
        CHECK_CASE(has(r, "line 6000 "), r);
        r = call("grep", start + ",\"pattern\":\"line 7000 \"}");
        CHECK_CASE(has(r, "line 7000 0"), r);
    }
    EXPECT_EQ(questions, 0);
    EXPECT_TRUE(!has(call_server(server, "read", "{\"path\":\"/etc/hosts\"}"), "localhost"));
}

// Runs a command with the shell tool and saves long output in a folder of the test.
std::string run_in_shell(const std::string& shell, const std::string& folder, const std::string& command) {
    proteus::ToolRuntime rt;
    rt.workspace_dir = folder;
    rt.shell = shell;
    rt.spill_dir = folder + "/saved";
    return proteus::execute_builtin_tool(rt, "shell", "{\"command\":" + json_quote(command) + "}").output;
}

TEST(very_long_output_is_saved_as_a_whole) {
    const std::string folder = make_temp_dir("proteus_long_output");
    const std::string shell = proteus::process_is_windows_host() ? "cmd" : "/bin/sh";
    const std::string answer = run_in_shell(shell, folder, shell_command(shell, {"--print-log", "300000"}));
    const std::string saved = read_file_str(saved_file(answer));
    CHECK_CASE(proteus::terminal_text(saved) == long_log(300000), std::to_string(saved.size()) + " bytes saved");
    CHECK_CASE(answer.size() < 20000 && has(answer, "line 1 ") && has(answer, "error: the end"), answer.substr(0, 300));
}

TEST(programs_on_windows_dont_wait_for_us_to_read) {
    if (!proteus::process_is_windows_host()) return;
    int fds[2];
    EXPECT_TRUE(proteus::open_pipe(fds));
    const std::string text(500000, 'x');
    std::atomic<bool> written{false};
    std::thread writer([&] { written = write(fds[1], text.data(), text.size()) == static_cast<ssize_t>(text.size()); });
    for (int i = 0; i < 500 && !written; ++i) usleep(10000);
    CHECK_CASE(written, "500 KB don't fit in a pipe");
    char buf[65536];
    for (size_t got = 0; got < text.size();) {
        const ssize_t n = read(fds[0], buf, sizeof(buf));
        if (n <= 0) break;
        got += static_cast<size_t>(n);
    }
    writer.join();
    close(fds[0]);
    close(fds[1]);
}

TEST(output_to_dev_stderr_keeps_what_came_before) {
    if (skip_on_windows("needs /dev/stderr")) return;
    const std::string answer = run_in_shell("/bin/sh", make_temp_dir("proteus_dev_stderr"),
                                            "echo first; echo second | tee /dev/stderr; echo last");
    CHECK_CASE(has(answer, "first\nsecond\nsecond\nlast"), answer);
}

TEST(programs_that_a_command_leaves_running_go_on) {
    if (!has_shell("bash")) return (void)skip_on_windows("needs bash");
    const std::string folder = make_temp_dir("proteus_left_running");
    auto appears = [&](const char* file) {
        for (int i = 0; i < 500 && !file_exists(folder + "/" + file); ++i) usleep(20000);
        return file_exists(folder + "/" + file);
    };
    const int64_t start = proteus::unix_now_ms();
    const std::string answer = run_in_shell("bash", folder, "(sleep 3; echo late; echo x > one.txt) & echo up");
    CHECK_CASE(has(answer, "up") && !has(answer, "late"), answer);
    EXPECT_TRUE(proteus::unix_now_ms() - start < 2500);
    // Also when Proteus has ended before they print something.
    const std::string printed = output_of(self({"--shell", "bash", folder,
                                                R"({"command":"(sleep 3; echo late; echo x > two.txt) & echo up"})"}));
    CHECK_CASE(has(printed, "up") && !has(printed, "late"), printed);
    EXPECT_TRUE(proteus::unix_now_ms() - start < 5000);
    EXPECT_TRUE(appears("one.txt") && appears("two.txt"));
}

// --- Stopping ---

// Files of test programs that were started with --beat. They end at the latest when this goes.
class Beats {
public:
    explicit Beats(const char* name) : folder_(make_temp_dir(name)) {}
    ~Beats() {
        for (const char* name : {"a", "b"}) (void)std::remove(path(name).c_str());
    }
    std::string path(const std::string& name) const { return folder_ + "/" + name; }
    const std::string& folder() const { return folder_; }
    bool started(const char* name) const { return !read_file_str(path(name)).empty(); }
    bool wait_for(const char* name) const {
        for (int i = 0; i < 3000 && !started(name); ++i) usleep(10000);
        return started(name);
    }
    bool still_runs(const char* name) const {
        const size_t before = read_file_str(path(name)).size();
        usleep(400000);
        return read_file_str(path(name)).size() > before;
    }

private:
    std::string folder_;
};

TEST(stopped_commands_end_with_everything_they_started) {
    for (const char* shell : {"bash", "sh", "gash", "nu", "cmd", "powershell"}) {
        if (!has_shell(shell)) continue;
        Beats beats("proteus_stopped");
        proteus::ToolRuntime rt;
        rt.workspace_dir = beats.folder();
        rt.shell = shell;
        rt.should_cancel = [&] { return beats.started("a"); };
        const std::string command = shell_command(shell, {"--beat", beats.path("a")}) +
                                    (std::string(shell) == "cmd" ? " & " : "; ") + "echo end";
        const std::string answer =
            proteus::execute_builtin_tool(rt, "shell", "{\"command\":" + json_quote(command) + "}").output;
        CHECK_CASE(has(answer, "cancelled"), std::string(shell) + ": " + answer);
        CHECK_CASE(beats.started("a") && !beats.still_runs("a"), shell);
    }
}

// A hook has no group of its own, so that it can use the terminal. What it has started ends with it all the same.
TEST(stopped_hooks_end_with_everything_they_started) {
    for (const std::string shell : {"bash", "sh", "gash", "cmd", "powershell"}) {
        if (!has_shell(shell)) continue;
        for (const bool esc : {true, false}) {
            const bool two = shell == "bash" || shell == "sh";
            Beats beats("proteus_stopped_hook");
            const std::string a = shell_command(shell, {"--beat", beats.path("a")}), b = shell_command(shell, {"--beat", beats.path("b")});
            proteus::ShellHookSpec spec;
            spec.command = two ? b + " & (" + a + "; echo end); echo end" : a + (shell == "cmd" ? " & " : "; ") + "echo end";
            const auto all_run = [&] { return beats.started("a") && (!two || beats.started("b")); };
            proteus::HookOutcome r;
            std::string told;
            // On a slow computer, the programs may need more time to start than the hook has. Then it gets more.
            for (const int limit_ms : esc ? std::vector<int>{60000} : std::vector<int>{3000, 12000, 48000}) {
                if (all_run()) break;
                proteus::HookEngine hooks;
                hooks.set_shell(shell);
                hooks.set_report_callback([&](const std::string& text) { told = text; });
                spec.timeout_ms = limit_ms;
                hooks.add_shell_hook(spec);
                r = hooks.fire(proteus::HookEvent::PreToolUse, "{}", "write", [&] { return esc && all_run(); });
            }
            const std::string what = shell + (esc ? ", Esc" : ", the time limit");
            CHECK_CASE(all_run() && r.cut_off == esc && has(told, "timed out") != esc, what + ": the hook hasn't been stopped: " + told);
            CHECK_CASE(!beats.still_runs("a") && !beats.still_runs("b"), what);
        }
    }
}

// Linux has two ways to find out what a hook has started. Other systems only have the one with ps.
TEST(programs_know_who_has_started_them) {
    if (skip_on_windows("there, a job object holds everything that a program starts")) return;
    proteus::ProgramStart start;
    start.argv = self({"--print-until", make_temp_dir("proteus_parents") + "/stop"});
    start.own_group = start.ends_with_us = true;
    auto child = proteus::start_program(start);
    EXPECT_TRUE(child.ok());
    for (const bool ask_ps : {true, false}) {
        if (ask_ps ? access("/bin/ps", X_OK) != 0 : !file_exists("/proc/self/stat")) continue;
        const auto all = proteus::programs_and_parents(ask_ps);
        const std::string what = std::string(ask_ps ? "ps" : "/proc") + " knows " + std::to_string(all.size()) + " programs";
        CHECK_CASE(std::count(all.begin(), all.end(), std::pair{getpid(), getppid()}) == 1, what + ", but not this one");
        CHECK_CASE(std::count(all.begin(), all.end(), std::pair{child.value->pid(), getpid()}) == 1, what + ", but not the child");
    }
    child.value->kill_all();
    while (waitpid(child.value->pid(), nullptr, 0) < 0 && errno == EINTR) {}
}

TEST(killed_tasks_end_with_everything_they_started) {
    for (const char* shell : {"bash", "sh", "gash", "nu", "cmd", "powershell"}) {
        if (!has_shell(shell)) continue;
        const std::string name = shell;
        const bool two = name == "bash" || name == "sh" || name == "cmd";
        Beats beats("proteus_killed");
        const std::string a = shell_command(name, {"--beat", beats.path("a")});
        const std::string b = shell_command(name, {"--beat", beats.path("b")});
        const std::string both = name == "cmd" ? "start /b \"\" " + b + " & " + a : b + " & " + a;
        proteus::ShellTaskManager tasks;
        const auto id = tasks.start_background(two ? both : a, beats.folder(), false, "", true, name);
        CHECK_CASE(id.ok(), name);
        if (!id.ok()) continue;
        CHECK_CASE(beats.wait_for("a") && (!two || beats.wait_for("b")), name + ": " + *tasks.get_output(*id.value).value);
        EXPECT_TRUE(has(*tasks.get_status(*id.value).value, "status: running"));
        const auto killed = tasks.kill_task(*id.value);
        CHECK_CASE(killed.ok() && *killed.value == "Killed background task: " + *id.value,
                   name + ": " + (killed.ok() ? *killed.value : killed.error->message));
        CHECK_CASE(!beats.still_runs("a") && !beats.still_runs("b"), name);
        EXPECT_TRUE(has(*tasks.get_status(*id.value).value, "status: killed"));
        EXPECT_TRUE(has(*tasks.kill_task(*id.value).value, "already ended"));
    }
}

TEST(tasks_that_dont_want_to_end_are_killed) {
    if (skip_on_windows("needs SIGTERM")) return;
    Beats beats("proteus_stubborn");
    proteus::ShellTaskManager tasks;
    const auto id = tasks.start_background("trap '' TERM; " + shell_command("sh", {"--beat", beats.path("a")}),
                                           beats.folder(), false, "", true, "/bin/sh");
    EXPECT_TRUE(id.ok() && beats.wait_for("a"));
    EXPECT_TRUE(tasks.kill_task(*id.value).ok() && !beats.still_runs("a"));
}

TEST(detached_programs_dont_hold_up_anything) {
    if (!proteus::find_program("setsid").ok()) return;
    Beats beats("proteus_detached");
    proteus::ShellTaskManager tasks;
    const auto id = tasks.start_background("setsid " + shell_command("sh", {"--beat", beats.path("a")}) + " & echo up",
                                           beats.folder(), false, "", true, "/bin/sh");
    EXPECT_TRUE(id.ok() && beats.wait_for("a"));
    const auto killed = tasks.kill_task(*id.value);
    CHECK_CASE(killed.ok() && has(*killed.value, "detached itself"), killed.ok() ? *killed.value : killed.error->message);
    EXPECT_TRUE(beats.still_runs("a"));
}

TEST(finished_tasks_tell_what_they_left_running) {
    if (!has_shell("bash")) return;
    Beats beats("proteus_left");
    proteus::ShellTaskManager tasks;
    const auto id = tasks.start_background(
        shell_command("bash", {"--beat", beats.path("a")}) + " >/dev/null 2>&1 & echo up", beats.folder(), false, "", true, "bash");
    EXPECT_TRUE(id.ok() && beats.wait_for("a"));
    std::string status;
    for (int i = 0; i < 500 && !has(status, "status: finished"); ++i) {
        usleep(10000);
        status = *tasks.get_status(*id.value).value;
    }
    CHECK_CASE(has(status, "exit_code: 0") && has(status, "still running"), status);
    EXPECT_TRUE(beats.still_runs("a"));
    EXPECT_TRUE(has(*tasks.kill_task(*id.value).value, "left running") && !beats.still_runs("a"));
    status = *tasks.get_status(*id.value).value;
    CHECK_CASE(has(status, "status: finished") && !has(status, "still running"), status);
}

TEST(leaving_stops_tasks_and_doesnt_wait_for_them) {
    if (!has_shell("bash")) return;
    Beats beats("proteus_leaving");
    proteus::BackgroundTracker tracker;
    auto tasks = std::make_unique<proteus::ShellTaskManager>();
    tasks->set_tracker(&tracker);
    // The shell has ended, but the program still prints to our pipe.
    const auto id = tasks->start_background(shell_command("bash", {"--beat", beats.path("a")}) + " & echo up",
                                            beats.folder(), false, "", true, "bash");
    // This task has finished, and its program is meant to stay.
    const auto stays = tasks->start_background(
        shell_command("bash", {"--beat", beats.path("b")}) + " >/dev/null 2>&1 & echo up", beats.folder(), false, "", true, "bash");
    EXPECT_TRUE(id.ok() && stays.ok() && beats.wait_for("a") && beats.wait_for("b"));
    for (int i = 0; i < 500 && !has(*tasks->get_status(*stays.value).value, "status: finished"); ++i) usleep(10000);
    EXPECT_TRUE(has(*tasks->get_status(*id.value).value, "status: running"));
    // Nor for hooks that want to hear about them.
    tracker.set_event_hook_callback([](const proteus::BgEvent&) { sleep(20); });
    const int64_t start = proteus::unix_now_ms();
    tasks.reset();
    const int64_t took = proteus::unix_now_ms() - start;
    CHECK_CASE(took < 5000, std::to_string(took) + " ms");
    EXPECT_TRUE(!beats.still_runs("a") && beats.still_runs("b"));
}

TEST(mcp_servers_end_with_everything_they_started) {
    if (!has_shell("bash")) return;
    Beats beats("proteus_mcp_end");
    proteus::McpManager mcp(nullptr, nullptr, nullptr);
    for (const char* name : {"a", "b"}) {
        proteus::McpServerConfig cfg;
        cfg.name = name;
        cfg.command = proteus::resolve_shell_spec("bash").program;
        cfg.args = {"-c", shell_command("bash", {"--beat", beats.path(name)}) + " >/dev/null 2>&1 & " +
                              shell_command("bash", {"--mock-mcp-stdio"})};
        mcp.add_server_config(cfg);
    }
    std::vector<std::string> errors;
    (void)mcp.connect_all(&errors);
    CHECK_CASE(errors.empty(), errors[0]);
    EXPECT_TRUE(beats.wait_for("a") && beats.wait_for("b"));
    mcp.shutdown();
    EXPECT_TRUE(!beats.still_runs("a") && !beats.still_runs("b"));
}

TEST(stopping_mcp_servers_ends_calls_that_wait_for_them) {
    proteus::HttpClient http;
    proteus::McpManager mcp(&http, nullptr, nullptr);
    proteus::McpServerConfig local = mock_mcp_server_config(), remote;
    int port = 0;
    const int silent = create_loopback_listener(port);  // takes requests and never answers
    remote.name = "remote";
    remote.transport = proteus::McpTransportKind::StreamableHttp;
    remote.url = "http://127.0.0.1:" + std::to_string(port) + "/mcp";
    mcp.add_server_config(local);
    mcp.add_server_config(remote);
    EXPECT_TRUE(mcp.connect_server(local.name).ok());

    std::string answer, connected;
    std::thread call([&] { answer = mcp.execute_tool(local.name, "never_answers", "{}", "ses").output; });
    std::thread connect([&] {
        const auto st = mcp.connect_server(remote.name);
        connected = st.ok() ? "yes" : st.error->message;
    });
    struct pollfd request {silent, POLLIN, 0};
    CHECK_CASE(poll(&request, 1, 10000) == 1, "no request");
    usleep(200000);
    const int64_t start = proteus::unix_now_ms();
    mcp.shutdown();
    call.join();
    connect.join();
    const int64_t took = proteus::unix_now_ms() - start;
    CHECK_CASE(took < 5000, std::to_string(took) + " ms");
    CHECK_CASE(answer == "Error: The server was stopped" && connected != "yes", answer + " / " + connected);
    close(silent);
}

TEST(stopping_mcp_servers_ends_requests_that_they_dont_read) {
    proteus::McpManager mcp(nullptr, nullptr, nullptr);
    const proteus::McpServerConfig cfg = mock_mcp_server_config();
    mcp.add_server_config(cfg);
    EXPECT_TRUE(mcp.connect_server(cfg.name).ok());
    std::thread busy([&] { (void)mcp.execute_tool(cfg.name, "stops_reading", "{}", "ses"); });
    usleep(300000);
    std::string answer;
    std::thread call([&] {  // more than the pipe holds
        const std::string text(4 << 20, 'x');
        answer = mcp.execute_tool(cfg.name, "echo", R"({"msg":")" + text + "\"}", "ses").output;
    });
    usleep(300000);
    const int64_t start = proteus::unix_now_ms();
    mcp.shutdown();
    busy.join();
    call.join();
    const int64_t took = proteus::unix_now_ms() - start;
    CHECK_CASE(took < 5000, std::to_string(took) + " ms");
    CHECK_CASE(answer == "Error: The server was stopped", answer);
}

TEST(mcp_servers_dont_start_once_they_were_stopped) {
    proteus::HttpClient http;
    proteus::McpServerConfig remote;
    int port = 0;
    const int silent = create_loopback_listener(port);
    remote.name = "remote";
    remote.transport = proteus::McpTransportKind::StreamableHttp;
    remote.url = "http://127.0.0.1:" + std::to_string(port) + "/mcp";
    for (const proteus::McpServerConfig& cfg : {mock_mcp_server_config(), remote}) {
        proteus::McpClient client(cfg, &http, nullptr);
        client.disconnect();
        const auto st = client.connect(false, 3000);
        CHECK_CASE(!st.ok() && st.error->message == "The server was stopped",
                   cfg.name + ": " + (st.ok() ? "connected" : st.error->message));
    }
    close(silent);
}

// --- MCP servers that fail ---

TEST(the_line_that_says_what_went_wrong_is_found) {
    struct Case { const char* output; const char* line; };
    for (const Case& c : {
             Case{"", ""},
             Case{"\n  \n", ""},
             Case{"Missing required argument: --root\n", "Missing required argument: --root"},
             // Node
             Case{"node:internal/modules/cjs/loader:1404\n  throw err;\n  ^\n\nError: Cannot find module 'C:\\a.js'\n"
                  "    at Function._load (node:internal/modules/cjs/loader:1211:37) {\n  code: 'MODULE_NOT_FOUND',\n"
                  "  requireStack: []\n}\n\nNode.js v22.17.1\n",
                  "Error: Cannot find module 'C:\\a.js'"},
             Case{"/srv/a.js:1\nthrow new Error('TOKEN is not set');\n^\n\nError: TOKEN is not set\n    at /srv/a.js:1:7\n\n"
                  "Node.js v22.17.1\n", "Error: TOKEN is not set"},
             Case{"node:internal/modules/package_json_reader:256\n  throw new ERR_MODULE_NOT_FOUND(a, b, null);\n        ^\n\n"
                  "Error [ERR_MODULE_NOT_FOUND]: Cannot find package 'x' imported from /srv/e.mjs\n    at a (b:1:2) {\n"
                  "  code: 'ERR_MODULE_NOT_FOUND'\n}\n\nNode.js v22.17.1\n",
                  "Error [ERR_MODULE_NOT_FOUND]: Cannot find package 'x' imported from /srv/e.mjs"},
             // Python
             Case{"C:\\Python313\\python.exe: No module named notes\n", "C:\\Python313\\python.exe: No module named notes"},
             Case{"Traceback (most recent call last):\n  File \"p.py\", line 3, in <module>\n    json.loads('{')\n"
                  "json.decoder.JSONDecodeError: Expecting property name: line 1 column 2 (char 1)\n\n"
                  "The above exception was the direct cause of the following exception:\n\n"
                  "Traceback (most recent call last):\n  File \"p.py\", line 5, in <module>\n    raise RuntimeError('x') from e\n"
                  "RuntimeError: config.json is broken\n", "RuntimeError: config.json is broken"},
             // npx
             Case{"npm error code E404\nnpm error 404 Not Found - GET https://registry.npmjs.org/no-such - Not found\n"
                  "npm error 404\nnpm error 404  'no-such@*' is not in this registry.\n"
                  "npm error A complete log of this run can be found in: C:\\cache\\_logs\\0.log\n",
                  "npm error 404 Not Found - GET https://registry.npmjs.org/no-such - Not found"},
             Case{"npm ERR! code ENOENT\nnpm ERR! syscall open\nnpm ERR! path /srv/package.json\nnpm ERR! errno -2\n"
                  "npm ERR! enoent Could not read package.json\n", "npm ERR! enoent Could not read package.json"},
             // Shells and others
             Case{"'notes' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n",
                  "'notes' is not recognized as an internal or external command,"},
             Case{"[12:00] INFO Starting\n[12:00] ERROR Port 80 is taken\n[12:01] INFO Bye\n", "[12:00] ERROR Port 80 is taken"},
             Case{"Starting\nBye\n", "Bye"},
             Case{"    only indented\n", "only indented"}}) {
        CHECK_CASE(proteus::main_error_line(c.output) == c.line, proteus::main_error_line(c.output));
    }
}

// This test program as an MCP server that is started with `args`.
proteus::McpServerConfig server_with(const char* name, const std::vector<std::string>& args) {
    proteus::McpServerConfig cfg = mock_mcp_server_config();
    cfg.name = name;
    cfg.args.pop_back();
    cfg.args.insert(cfg.args.end(), args.begin(), args.end());
    return cfg;
}

TEST(servers_that_dont_start_say_why) {
    proteus::McpManager mcp(nullptr, nullptr, nullptr);
    const std::string output = "Loading.\nError: TOKEN is not set\n    at main";
    std::string long_output;
    for (int i = 0; long_output.size() < 10000; ++i) long_output += "note " + std::to_string(i) + "\n";
    mcp.add_server_config(server_with("ends", {"--end-with", "3", output}));
    mcp.add_server_config(server_with("ends_early", {"--mock-mcp-stdio", "ends_early"}));
    mcp.add_server_config(server_with("ends_silently", {"--end-with", "4"}));
    mcp.add_server_config(server_with("prints_much", {"--end-with", "5", long_output + "Error: \x1b[31mred\x1b[0m end\n"}));
    mcp.add_server_config(server_with("waits", {"--wait", "Loading.\nDownloading 1 GB."}));
    std::vector<std::string> errors;
    EXPECT_TRUE(mcp.connect_all(&errors, false, 2000).empty());
    std::sort(errors.begin(), errors.end());
    const std::vector<std::string> expected = {
        "ends: The server ended with exit code 3: Error: TOKEN is not set",
        "ends_early: The server ended with exit code 7: LicenseError: the license has expired",
        "ends_silently: The server ended with exit code 4",
        "prints_much: The server ended with exit code 5: Error: red end",
        "waits: The server didn't answer within 2 seconds. It last printed: Downloading 1 GB."};
    for (size_t i = 0; i < expected.size(); ++i) {
        CHECK_CASE(i < errors.size() && errors[i] == expected[i], i < errors.size() ? errors[i] : "no error");
    }
    EXPECT_EQ(mcp.server_output("ends"), output);
    EXPECT_EQ(mcp.server_output("ends_silently"), "");
    const std::string kept = mcp.server_output("prints_much");
    CHECK_CASE(kept.size() > 3000 && kept.size() <= 4096, std::to_string(kept.size()) + " bytes");
    CHECK_CASE(kept.starts_with("note ") && kept.ends_with("Error: red end"), kept.substr(0, 40));
}

TEST(the_mcp_views_explain_a_failed_server) {
    using namespace proteus::tui;
    auto overlay = proteus::OverlayFS::create_default();
    proteus::PermissionEngine perms;
    proteus::McpManager mcp(nullptr, nullptr, nullptr);
    mcp.add_server_config(server_with("notes", {"--end-with", "3", "Loading.\nError: TOKEN is not set\n    at main"}));
    (void)mcp.connect_all();
    TuiContext ctx;
    ctx.overlay = &overlay;
    ctx.permissions = &perms;
    ctx.mcp = &mcp;
    TuiApp app(ctx);
    auto press = [&](KeyCode key, const std::string& text = "") {
        InputEvent ev;
        ev.kind = InputEvent::Kind::Key;
        ev.key = key;
        ev.text = text;
        (void)app.handle_event(ev);
    };
    auto enter = [&](const std::string& command) {
        for (const char c : command) press(KeyCode::Char, std::string(1, c));
        press(KeyCode::Enter);
    };
    const std::string error = "The server ended with exit code 3: Error: TOKEN is not set";
    const std::string printed = "\nnotes has printed:\n  Loading.\n  Error: TOKEN is not set\n      at main";

    enter("/mcp status");
    EXPECT_TRUE(!app.items().empty());
    EXPECT_EQ(app.items().back().text, "Configured MCP servers (1):\n  ✕ notes — " + error + printed);

    enter("/mcp notes");
    CellBuffer buf(120, 36);
    app.render_frame(buf, 120, 36);
    EXPECT_TRUE(buffer_contains(buf, "Show error"));
    EXPECT_TRUE(buffer_contains(buf, error));
    press(KeyCode::Down);
    press(KeyCode::Enter);
    EXPECT_EQ(app.items().back().text, "notes: " + error + printed);
    EXPECT_TRUE(app.items().back().is_error);
    app.render_frame(buf, 120, 36);
    EXPECT_TRUE(buffer_contains(buf, "at main"));
}

TEST(servers_can_print_while_they_work) {
    proteus::McpManager mcp(nullptr, nullptr, nullptr);
    const auto cfg = mock_mcp_server_config();
    mcp.add_server_config(cfg);
    EXPECT_TRUE(mcp.connect_server(cfg.name).ok());
    const auto noisy = mcp.execute_tool(cfg.name, "noisy", "{}");
    CHECK_CASE(!noisy.is_error && has(noisy.output, "printed 2 MB"), noisy.output);
    for (int i = 0; i < 300 && !has(mcp.server_output(cfg.name), "That was all."); ++i) usleep(10000);
    CHECK_CASE(mcp.server_output(cfg.name).ends_with("That was all."), mcp.server_output(cfg.name));
    // The second call starts it again.
    for (int i = 0; i < 2; ++i) {
        const auto crash = mcp.execute_tool(cfg.name, "crash", "{}");
        CHECK_CASE(crash.output.starts_with("Error: The server ended with exit code 9: MemoryError: too many notes\n"),
                   crash.output);
    }
}

// --- Syntax checks ---

TEST(syntax_checks_find_errors_in_every_language) {
    const std::string ws = make_temp_dir("proteus syntax check");
    struct Case { const char* file; const char* good; const char* bad; std::vector<const char*> programs; };
    for (const Case& c : {Case{"a.sh", "if true; then echo x; fi\n", "if true; then\n", {"bash"}},
                          Case{"a.py", "print('x')\n", "def f(:\n", {"python3", "python", "py"}},
                          Case{"a.js", "let x = 1;\n", "let x = ;\n", {"node"}},
                          Case{"a.go", "package a\n", "package a\nfunc {\n", {"gofmt"}}}) {
        bool installed = false;
        for (const char* p : c.programs) installed = installed || proteus::find_program(p).ok();
        if (proteus::process_is_windows_host() && std::string_view(c.file) == "a.sh") {
            installed = !proteus::find_windows_bash("bash").empty();
        }
        if (!installed) {
            (void)skip_on_windows((std::string("needs ") + c.programs[0]).c_str());
            continue;
        }
        proteus::SyntaxChecker checker;
        for (const bool good : {true, false}) {
            const std::string path = ws + "/" + c.file;
            write_file_str(path, good ? c.good : c.bad);
            for (const std::string& name : {path, proteus::native_path(path)}) {
                auto r = checker.check_file(ws, name);
                // A slow computer can need longer to start the program than a check may take.
                for (int i = 0; i < 9 && !r.ran; ++i) r = checker.check_file(ws, name);
                CHECK_CASE(r.ran && r.passed == good, name + (good ? " is right: " : " is wrong: ") + r.diagnostic);
                CHECK_CASE(good || has(r.diagnostic, c.file), r.diagnostic);
            }
        }
    }
}

// Adds a program that prints its name and arguments and ends with this code.
void add_stand_in(const std::string& dir, const std::string& name, int code) {
    const bool windows = proteus::process_is_windows_host();
    const std::string file = dir + "/" + name + (windows ? ".cmd" : ""), end = std::to_string(code);
    write_file_str(file, windows ? "@echo " + name + " %*\r\n@exit /b " + end + "\r\n"
                                 : "#!/bin/sh\necho " + name + " \"$@\"; exit " + end + "\n");
    chmod(file.c_str(), 0755);
}

// What the syntax check says about a file, if only the programs in its folder are on PATH.
std::string syntax_check(const std::string& dir, const std::string& name) {
    return output_of(self({"--check-syntax", dir, dir + "/" + name}), "", {},
                     proteus::build_sanitized_env_storage({{"PATH", proteus::native_path(dir)}}));
}

TEST(syntax_checks_need_a_checker_that_works) {
    const std::string dir = make_temp_dir("proteus_broken_checker");
    write_file_str(dir + "/a.js", "let x = 1;\n");
    write_file_str(dir + "/a.py", "x = 1\n");
    EXPECT_EQ(syntax_check(dir, "a.js"), "not checked\n");
    for (const int code : {0, 1, 2, 3, 49, 127}) {
        add_stand_in(dir, "node", code);
        const std::string r = syntax_check(dir, "a.js");
        CHECK_CASE(r.starts_with(code == 0 ? "right" : code <= 2 ? "wrong: node " : "not checked"),
                   "ended with " + std::to_string(code) + ": " + r);
    }
    // On Windows, python3 can be a program that only leads to the Microsoft Store and ends with 9009.
    const bool windows = proteus::process_is_windows_host();
    add_stand_in(dir, "python3", windows ? 9009 : 49);
    EXPECT_EQ(syntax_check(dir, "a.py"), "not checked\n");
    for (const char* name : {"py", "python"}) {
        add_stand_in(dir, name, 1);
        const std::string r = syntax_check(dir, "a.py");
        CHECK_CASE(r.starts_with(windows ? "wrong: " + std::string(name) + " " : "not checked"), r);
    }
}

TEST(syntax_checks_use_the_flags_of_the_project) {
    const std::string dir = make_temp_dir("proteus_syntax_flags");
    std::string listed = proteus::native_path(dir + "/a.cpp");
    if (proteus::process_is_windows_host()) std::replace(listed.begin(), listed.end(), '/', '\\');
    write_file_str(dir + "/compile_commands.json",
                   "[{\"file\":" + json_quote(listed) + ",\"arguments\":[\"clang++\",\"-DTHE_FLAG\",\"-c\"]}]");
    add_stand_in(dir, "clang++", 1);
    for (const char* name : {"a.cpp", "neighbour.cpp"}) {
        write_file_str(dir + "/" + name, "int x;\n");
        const std::string r = syntax_check(dir, name);
        CHECK_CASE(has(r, "-DTHE_FLAG") && has(r, name), r);
    }
}

TEST(commands_dont_run_in_a_missing_folder) {
    AgentRig rig("proteus_missing_cwd", "");
    write_file_str(rig.ws + "/file.txt", "x");
    proteus::ToolRuntime rt;
    rt.workspace_dir = rig.ws;
    rt.permissions = &rig.perms;
    rt.shell_tasks = &rig.tasks;
    rt.spill_dir = rig.ws + "/spill";
    for (const char* background : {"false", "true"}) {
        for (const char* cwd : {"missing", "file.txt"}) {
            const std::string what = std::string("cwd ") + cwd + ", background " + background;
            auto r = proteus::execute_builtin_tool(
                rt, "shell", std::string(R"({"command":"echo x > made.txt","cwd":")") + cwd +
                                 R"(","background":)" + background + "}");
            CHECK_CASE(r.is_error, what);
            CHECK_CASE(has(r.output, std::string(cwd) == "missing" ? "cwd doesn't exist: " : "cwd isn't a folder: "),
                       what + ": " + r.output);
        }
    }
    usleep(300 * 1000);
    EXPECT_TRUE(!file_exists(rig.ws + "/made.txt"));
    EXPECT_TRUE(!file_exists("made.txt"));
}

TEST(missing_mcp_server_says_where_proteus_looked) {
    proteus::McpServerConfig cfg;
    cfg.name = "notes";
    cfg.command = "no-such-program-anywhere";
    proteus::McpClient client(cfg, nullptr, nullptr);
    auto st = client.connect();
    EXPECT_TRUE(!st.ok());
    EXPECT_TRUE(st.error->message.starts_with(
        "The server didn't start: no-such-program-anywhere wasn't found. Proteus looked in: "));
}

TEST(worktree_subagent_works_in_the_same_subfolder) {
    const std::string repo = make_temp_dir("proteus_wt_sub");
    EXPECT_TRUE(mkdir((repo + "/sub").c_str(), 0755) == 0);
    write_file_str(repo + "/sub/hello.txt", "original\n");
    for (const std::vector<std::string>& git :
         {std::vector<std::string>{"git", "init"}, {"git", "add", "."},
          {"git", "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-m", "init"}}) {
        const std::string out = output_of(git, repo);
        CHECK_CASE(!has(out, "fatal") && !has(out, "wasn't found"), out);
    }

    ScriptedServer server({chat_tools({{"c1", "edit", R"({"path":"hello.txt","target":"original","replacement":"changed"})"}}),
                           chat_text("child done")});
    AgentRig rig("proteus_wt_rig", server.url());
    rig.cfg.workspace_dir = repo + "/sub";
    auto agent = rig.agent();
    auto r = agent->dispatch_tool_governed("subagent", R"({"prompt":"change it","worktree":true})");
    CHECK_CASE(!r.is_error && has(r.output, "child done"), r.output);
    CHECK_CASE(has(r.output, "[Worktree Changes]") && has(r.output, "sub/hello.txt"), r.output);
    EXPECT_EQ(read_file_str(repo + "/sub/hello.txt"), "original\n");
    const std::string left = output_of({"git", "worktree", "list", "--porcelain"}, repo);
    CHECK_CASE(left.find("worktree ") == left.rfind("worktree "), "left behind: " + left);

    // git doesn't create a folder that has no committed files.
    EXPECT_TRUE(mkdir((repo + "/new").c_str(), 0755) == 0);
    ScriptedServer second({chat_tools({{"c1", "shell", R"({"command":"echo it runs"})"}}), chat_text("child done")});
    AgentRig other("proteus_wt_rig", second.url());
    other.cfg.workspace_dir = repo + "/new";
    other.cfg.shell = proteus::process_is_windows_host() ? "cmd" : "/bin/sh";
    const auto other_agent = other.agent();
    r = other_agent->dispatch_tool_governed("subagent", R"({"prompt":"say it","worktree":true})");
    CHECK_CASE(!r.is_error && has(r.output, "child done"), r.output);
    CHECK_CASE(has(second.body(1), "it runs\\n") || has(second.body(1), "it runs\\r\\n"), second.body(1));
}

}  // namespace
