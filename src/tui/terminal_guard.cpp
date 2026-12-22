#include "tui/terminal_guard.hpp"

#include "core/program.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <poll.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#include <libc/nt/console.h>
#include <libc/nt/runtime.h>
#endif

namespace proteus::tui {
namespace {

enum class GuardState { Off, On, GivenBack };

constexpr int64_t kGuardPatienceMs = 1000;

// What a signal handler needs is global, and it only makes calls that POSIX allows there.
std::atomic<GuardState> g_guard_state{GuardState::Off};
char g_guard_undo[2][256];                       // two, so that a handler never reads one that is being changed
std::atomic<int> g_guard_undo_used{0};
std::atomic<void (*)()> g_guard_wake{nullptr};
std::atomic<int> g_guard_signal{0};
std::atomic<int64_t> g_guard_signal_ms{INT64_MAX};
pid_t g_guard_pid = 0;
termios g_guard_modes{};
#ifdef __COSMOPOLITAN__
// On Windows, tcsetattr() doesn't restore everything that a console can be set to.
int64_t g_guard_console[2]{};  // input, output
uint32_t g_guard_console_modes[2]{};
bool g_guard_has_console = false;
#endif

int64_t guard_now_ms() {
    struct timespec now {};
    (void)clock_gettime(CLOCK_MONOTONIC, &now);
    return static_cast<int64_t>(now.tv_sec) * 1000 + now.tv_nsec / 1000000;
}

// Whether the terminal belongs to a shell that has stopped Proteus.
bool guard_in_background() {
#ifdef __COSMOPOLITAN__
    if (IsWindows()) return false;
#endif
    const pid_t group = tcgetpgrp(STDIN_FILENO);
    return group > 0 && group != getpgrp();
}

bool guard_can_write() {
#ifdef __COSMOPOLITAN__
    if (IsWindows()) return true;
#endif
    // Not if the terminal has stopped reading. Proteus has to end then, too.
    struct pollfd terminal {STDOUT_FILENO, POLLOUT, 0};
    int ready = 0;
    do {
        ready = poll(&terminal, 1, 500);
    } while (ready < 0 && errno == EINTR);
    return ready > 0;
}

void guard_give_back() {
    GuardState on = GuardState::On;
    if (!g_guard_state.compare_exchange_strong(on, GuardState::GivenBack)) return;
    if (guard_in_background()) return;  // the shell has set the terminal up for itself
    const char* undo = g_guard_undo[g_guard_undo_used.load()];
    for (size_t left = std::strlen(undo); left > 0 && guard_can_write();) {
        const ssize_t n = write(STDOUT_FILENO, undo, left);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        undo += n;
        left -= static_cast<size_t>(n);
    }
    (void)restore_terminal_modes();
}

// From now on Proteus only has to end. False if it knows that already.
bool guard_start_to_end(int sig) {
    int none = 0;
    if (!g_guard_signal.compare_exchange_strong(none, sig)) return false;
    g_guard_signal_ms.store(guard_now_ms());
    end_soon();
    // An editor that a shell has stopped can still reach for the terminal when it ends. That stops its whole group again.
    for (const int stop : {SIGTSTP, SIGTTIN, SIGTTOU}) (void)signal(stop, SIG_IGN);
    return true;
}

void guard_die(int sig) {
    (void)signal(sig, SIG_DFL);
    (void)raise(sig);  // delivered when the handler returns
}

void guard_on_crash(int sig) {
    if (getpid() == g_guard_pid) guard_give_back();
    guard_die(sig);
}

void guard_on_ending_signal(int sig) {
    if (getpid() != g_guard_pid) return guard_die(sig);  // a new process that hasn't started its program yet
    const int before = errno;
    const GuardState state = g_guard_state.load();
    if (state != GuardState::Off && guard_start_to_end(sig)) {
        guard_give_back();
        if (auto* wake = g_guard_wake.load()) wake();
    } else if (state == GuardState::Off || guard_now_ms() - g_guard_signal_ms.load() > kGuardPatienceMs) {
        // A terminal that closes, or a system that shuts down, can send several signals at once. Only one that comes
        // later means that this takes too long.
        end_programs_and_die(sig);
    }
    errno = before;
}

void guard_install_handlers() {
    static bool installed = false;
    if (installed) return;
    installed = true;

    guard_this_thread();
    struct sigaction action {};
    (void)sigfillset(&action.sa_mask);
    action.sa_handler = guard_on_ending_signal;
    for (int sig : {SIGTERM, SIGHUP, SIGINT, SIGQUIT}) {
        struct sigaction now {};
        const bool ignored = sigaction(sig, nullptr, &now) == 0 && now.sa_handler == SIG_IGN;  // nohup does this
        if (!ignored) (void)sigaction(sig, &action, nullptr);
    }
    action.sa_handler = guard_on_crash;
    action.sa_flags = SA_ONSTACK;
    for (int sig : {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT, SIGTRAP}) (void)sigaction(sig, &action, nullptr);
}

}  // namespace

void set_terminal_undo(std::string_view undo) {
    const int next = 1 - g_guard_undo_used.load();
    const size_t size = std::min(undo.size(), sizeof(g_guard_undo[next]) - 1);
    std::memcpy(g_guard_undo[next], undo.data(), size);
    g_guard_undo[next][size] = '\0';
    g_guard_undo_used.store(next);
}

void guard_this_thread() {
    static char stack[64 * 1024];  // one for all threads, because the first crash is the last
    stack_t own_stack{};
    own_stack.ss_sp = stack;
    own_stack.ss_size = sizeof(stack);
    (void)sigaltstack(&own_stack, nullptr);
}

bool guard_terminal(std::string_view undo, void (*wake)()) {
    if (tcgetattr(STDIN_FILENO, &g_guard_modes) != 0) return false;
#ifdef __COSMOPOLITAN__
    if (IsWindows()) {
        g_guard_console[0] = GetStdHandle(kNtStdInputHandle);
        g_guard_console[1] = GetStdHandle(kNtStdOutputHandle);
        g_guard_has_console = GetConsoleMode(g_guard_console[0], &g_guard_console_modes[0]) &&
                              GetConsoleMode(g_guard_console[1], &g_guard_console_modes[1]);
    }
#endif
    set_terminal_undo(undo);
    g_guard_wake.store(wake);
    g_guard_pid = getpid();
    guard_install_handlers();
    g_guard_state.store(GuardState::On);
    return true;
}

bool restore_terminal_modes() {
#ifdef __COSMOPOLITAN__
    // Without the console, Cosmopolitan's tcsetattr() would crash.
    uint32_t mode = 0;
    if (g_guard_has_console && !GetConsoleMode(g_guard_console[0], &mode)) return false;
#endif
    if (tcsetattr(STDIN_FILENO, TCSANOW, &g_guard_modes) != 0) return false;
#ifdef __COSMOPOLITAN__
    for (int i = 0; i < 2 && g_guard_has_console; ++i) (void)SetConsoleMode(g_guard_console[i], g_guard_console_modes[i]);
#endif
    return true;
}

void release_terminal() {
    guard_give_back();
    if (ending_signal() == 0) g_guard_state.store(GuardState::Off);
}

void end_without_terminal() {
    (void)guard_start_to_end(SIGHUP);
    guard_give_back();
}

bool terminal_is_given_back() { return g_guard_state.load() == GuardState::GivenBack; }

int ending_signal() { return g_guard_signal.load(); }

}  // namespace proteus::tui
