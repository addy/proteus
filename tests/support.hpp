// What all test files share: the checks, the list of tests and a few helpers.
//
// A test looks like this and needs no entry anywhere else:
//
//     TEST(name_of_the_test) {
//         EXPECT_TRUE(...);
//     }
//
// Keep tests and their helpers inside an anonymous namespace, so that two files can use the same
// names. `make test TESTS=name_of_the_test` runs a single test. mock_model.hpp has a model server for
// tests that need an agent.
#pragma once

// A test function without TEST() would never run, so it must not compile. The headers of the
// toolchain turn the first of these warnings off.
#pragma GCC diagnostic error "-Wunused-function"
#pragma GCC diagnostic error "-Wmissing-declarations"

#include <atomic>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <string>
#include <string_view>
#include <sys/types.h>
#include <vector>

namespace proteus {
struct McpServerConfig;
struct ProgramPlaces;
}
namespace proteus::tui {
class CellBuffer;
}

extern std::atomic<int> g_failed_checks;
extern std::string g_self_exe;  // path of the running test program

// Sets an environment variable until the end of the block, or removes it for nullptr.
class WithEnv {
public:
    WithEnv(const char* name, const char* value) : name_(name) {
        if (const char* old = std::getenv(name)) old_ = old;
        set(value);
    }
    ~WithEnv() { set(old_ ? old_->c_str() : nullptr); }

private:
    void set(const char* value) {
        if (value) setenv(name_, value, 1);
        else unsetenv(name_);
    }
    const char* name_;
    std::optional<std::string> old_;
};

// The finished program next to the test program: proteus-dev.com, or proteus.com where only that one is.
std::string program_to_test();

struct TestRegistration {
    TestRegistration(const char* name, void (*fn)());
};

#define TEST(name)                                                                     \
    static void test_##name();                                                         \
    static const TestRegistration registered_##name(#name, test_##name);               \
    static void test_##name()

// A program for tests to start: this test program with "--name" as its first argument.
//
//     TEST_PROGRAM(name_of_the_program) { ... return 0; }     // `args` has the arguments after its name
struct ProgramRegistration {
    ProgramRegistration(const char* option, int (*fn)(const std::vector<std::string>& args));
};

#define TEST_PROGRAM(name)                                                             \
    static int program_##name(const std::vector<std::string>& args);                   \
    static const ProgramRegistration registered_program_##name("--" #name, program_##name); \
    static int program_##name([[maybe_unused]] const std::vector<std::string>& args)

#define EXPECT_TRUE(cond)                                                              \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            std::fprintf(stderr, "  FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond);   \
            ++g_failed_checks;                                                         \
            return;                                                                    \
        }                                                                              \
    } while (0)

#define EXPECT_EQ(a, b)                                                                \
    do {                                                                               \
        if ((a) != (b)) {                                                              \
            std::fprintf(stderr, "  FAIL [%s:%d]: %s != %s\n", __FILE__, __LINE__,     \
                         #a, #b);                                                      \
            ++g_failed_checks;                                                         \
            return;                                                                    \
        }                                                                              \
    } while (0)

// Records a failed check and goes on, so that one run shows every case that is broken.
#define CHECK_CASE(cond, what)                                                         \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            std::fprintf(stderr, "  FAIL [%s:%d]: %s\n", __FILE__, __LINE__,           \
                         std::string(what).c_str());                                   \
            ++g_failed_checks;                                                         \
        }                                                                              \
    } while (0)

// For the part of a test that needs something Windows or macOS doesn't have:
//
//     if (!skip_on_windows("needs /bin/sh")) { ... }
//
// The other checks of the test still run there. Its result is then SKIP, with the reasons.
bool skip_on_windows(const char* reason);
bool skip_on_macos(const char* reason);

// Creates a symbolic link and returns whether that worked. Windows allows it only with extra
// rights, so there it always returns false and the test ends as SKIP. Otherwise the result would
// depend on who runs it.
bool make_symlink(const std::string& target, const std::string& link);

// Makes `link` lead to the folder `target`, both with their whole paths. On Windows it's a junction, a folder that is
// really another one. Everybody may create those.
bool make_folder_link(const std::string& target, const std::string& link);

std::string make_temp_dir(const char* prefix);
// What the test program prints with --print-log: numbered lines, and some that answers leave out.
std::string long_log(int lines);
void write_file_str(const std::string& path, const std::string& content);
std::string read_file_str(const std::string& path);  // empty if it can't be read
bool file_exists(const std::string& path);

// For mock HTTP servers on 127.0.0.1. create_loopback_listener returns the listening socket, or -1.
int create_loopback_listener(int& out_port);
std::string recv_http_request(int c);  // reads one whole request, with its body
void send_sse_response(int c, const std::string& sse);

// accept() and recv() that carry on after a signal. Use these in mock servers: once a socket has a
// receive timeout, any child process that ends can interrupt them, in every thread.
int accept_client(int srv);
ssize_t recv_some(int c, void* buf, size_t len);

// Kills a program that runs in a terminal of its own, together with what it has started, and waits until it
// has ended. `master` is this side of the terminal, opened with O_NONBLOCK. Its output is read meanwhile,
// because on macOS a program only ends once nothing that it has written is left.
void kill_in_terminal(pid_t pid, int master);

// Starts this test program as an MCP server that has a few tools for tests.
proteus::McpServerConfig mock_mcp_server_config();

// This test program, started again with `args`. main() in support.cpp has the list of what it can do then.
std::vector<std::string> self(const std::vector<std::string>& args);
// The command that does the same from a shell.
std::string shell_command(const std::string& shell, const std::vector<std::string>& args);
// Whether the shell can be tested here. Those that Windows machines often lack are reported there.
bool has_shell(const std::string& name);

// A made-up Windows machine with these files.
proteus::ProgramPlaces windows_machine(const std::string& path, const std::vector<std::string>& files);

std::string buffer_row_text(const proteus::tui::CellBuffer& buf, int y);
bool buffer_contains(const proteus::tui::CellBuffer& buf, std::string_view needle);
