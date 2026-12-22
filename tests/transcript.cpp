#include "support.hpp"

#include "tui/terminal.hpp"
#include "tui/terminal_guard.hpp"

#include <csignal>
#include <cstdlib>
#include <fcntl.h>
#include <functional>
#include <poll.h>
#include <string>
#include <sys/wait.h>
#include <unistd.h>

using namespace proteus;
using namespace proteus::tui;

namespace {

// Runs `program` in a new process with a terminal of its own. Returns the wait status and adds what it has written.
int run_in_terminal(const std::function<int()>& program, std::string& written) {
    const int master = posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0 || grantpt(master) != 0 || unlockpt(master) != 0) return -1;
    const int slave = open(ptsname(master), O_RDWR | O_NOCTTY);
    const pid_t child = fork();
    if (child == 0) {
        for (const int fd : {STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO}) (void)dup2(slave, fd);
        _exit(program());
    }
    int status = -1;
    for (bool ended = child < 0;;) {
        struct pollfd output {master, POLLIN, 0};
        char buf[4096];
        const ssize_t n = poll(&output, 1, 50) > 0 ? read(master, buf, sizeof(buf)) : 0;
        if (n > 0) written.append(buf, static_cast<size_t>(n));
        if (n <= 0 && ended) break;
        ended = ended || waitpid(child, &status, WNOHANG) == child;
    }
    close(slave);
    close(master);
    return status;
}

}  // namespace

TEST(control_characters_from_outside_never_reach_the_terminal) {
    // U+009B starts a control sequence like ESC [, U+0085 a new line, and U+009D a message like the title.
    const std::string text = "a\xC2\x9B" "31mb\xC2\x85" "c\x1B[1md\x7F\xC2\x9D" "e";
    CellBuffer buf(20, 1);
    EXPECT_EQ(buf.put_text(0, 0, 20, text, CellStyle{}), 11);
    EXPECT_EQ(buffer_row_text(buf, 0), "a31mbc[1mde         ");
    EXPECT_EQ(display_width(text), 11);
    EXPECT_EQ(DiffRenderer{}.render(buf).find("\xC2"), std::string::npos);

    // Where they start and end: U+007F to U+009F. The next one is a space.
    for (const char* control : {"\x7F", "\xC2\x80", "\xC2\x9F"}) EXPECT_EQ(int(grapheme_cell_width(control)), 0);
    for (const char* visible : {"~", "\xC2\xA0", "\xC2\xA1"}) EXPECT_EQ(int(grapheme_cell_width(visible)), 1);

    // A byte that isn't a character is shown as one that can't be read. Alone, 0x9B can mean the same as U+009B.
    buf.clear(CellStyle{});
    EXPECT_EQ(buf.put_text(0, 0, 20, "a\x9B" "31m", CellStyle{}), 5);
    EXPECT_EQ(buffer_row_text(buf, 0).substr(0, 7), "a\xEF\xBF\xBD" "31m");

    EXPECT_EQ(terminal_title("a\x1B]0;b\x07" "c\xC2\x9C\r\nd \xC3\x9C"), "\x1B]0;a]0;bcd \xC3\x9C\x07");
}

TEST(a_second_signal_ends_proteus_at_once) {
    if (skip_on_windows("needs a POSIX terminal")) return;
    std::string written;
    const int status = run_in_terminal([] {
        TerminalSession terminal;
        if (!terminal.enter("title").ok() || ending_signal() != 0) return 2;
        (void)raise(SIGTERM);
        if (ending_signal() != SIGTERM || !terminal_is_given_back()) return 3;
        terminal.write_all("a late frame");
        (void)raise(SIGHUP);  // this one is too early to mean anything
        (void)!write(STDOUT_FILENO, "it goes on", 10);
        usleep(1200 * 1000);
        (void)raise(SIGHUP);
        return 4;
    }, written);
    CHECK_CASE(WIFSIGNALED(status) && WTERMSIG(status) == SIGHUP, std::to_string(status));
    EXPECT_TRUE(written.find("it goes on") != std::string::npos && written.find("a late frame") == std::string::npos);
    const size_t normal_screen = written.find("\x1b[?1049l");
    EXPECT_TRUE(normal_screen != std::string::npos && written.find("\x1b[?1049l", normal_screen + 1) == std::string::npos);
}
