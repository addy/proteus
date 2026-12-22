#include "mock_model.hpp"

#include "tui/terminal.hpp"
#include "tui/terminal_guard.hpp"
#include "tui/transcript.hpp"
#include "tui/tui_app.hpp"

#include <atomic>
#include <csignal>
#include <cstdlib>
#include <fcntl.h>
#include <functional>
#include <poll.h>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>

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

InputEvent key(KeyCode code, uint8_t mods = 0) {
    InputEvent ev;
    ev.kind = InputEvent::Kind::Key;
    ev.key = code;
    ev.mods = mods;
    return ev;
}

InputEvent typed(std::string text) {
    InputEvent ev = key(KeyCode::Char);
    ev.text = std::move(text);
    return ev;
}

InputEvent wheel(MouseKind kind) {
    InputEvent ev;
    ev.kind = InputEvent::Kind::Mouse;
    ev.mouse_kind = kind;
    return ev;
}

// The TUI without a terminal, drawn into `screen`.
struct TestScreen {
    TuiApp app;
    CellBuffer buf;
    int cols = 80, rows = 24;

    explicit TestScreen(TuiContext ctx = {}) : app(std::move(ctx)) {}
    std::string row(int y) const { return buffer_row_text(buf, y); }
    bool shows(std::string_view text) const { return buffer_contains(buf, std::string(text)); }
    void draw() { app.render_frame(buf, cols, rows); }
    void press(const InputEvent& ev) {
        (void)app.handle_event(ev);
        draw();
    }
    void press(KeyCode code, uint8_t mods = 0) { press(key(code, mods)); }
};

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

TEST(the_view_stays_where_the_user_scrolled) {
    const std::string marker = "↓ new output · End";
    TestScreen s;
    ToolCall slow;
    slow.id = "slow";
    slow.name = "read";
    slow.args_json = R"({"path":"a.txt"})";
    s.app.add_user_item("look around");
    s.app.notify_tool_start_for_test(slow);
    for (int i = 1; i <= 60; ++i) s.app.add_notice("notice number " + std::to_string(i));
    s.draw();
    EXPECT_TRUE(s.shows("notice number 60"));
    for (int i = 0; i < 4; ++i) s.press(wheel(MouseKind::WheelUp));
    const std::string top = s.row(4), below = s.row(9);
    EXPECT_TRUE(top.find("notice number ") != std::string::npos && !s.shows("notice number 60"));
    EXPECT_TRUE(!s.shows(marker));  // nothing is new yet

    // More text, the end of a command further up and a prompt that somebody else has started
    s.app.add_assistant_item("One\n\nTwo\n\nThree\n\nFour");
    s.draw();
    EXPECT_EQ(s.row(4), top);
    EXPECT_EQ(s.row(9), below);
    EXPECT_TRUE(s.shows(marker));
    ToolExecutionResult result;
    result.output = "1\n2\n3\n4\n5\n6\n7";
    result.is_error = true;
    s.app.notify_tool_end_for_test(slow, result);
    s.app.add_user_item("a watcher has seen something", {}, "auto");
    s.draw();
    EXPECT_EQ(s.row(4), top);
    EXPECT_EQ(s.row(9), below);

    // A click on the marker or End returns to the newest line. After that, End belongs to the input box again.
    InputEvent click = wheel(MouseKind::Press);
    click.mouse_x = 40;
    while (click.mouse_y < s.rows && s.row(click.mouse_y).find(marker) == std::string::npos) ++click.mouse_y;
    s.press(click);
    EXPECT_TRUE(s.shows("a watcher has seen something") && !s.shows(marker));
    s.press(KeyCode::PageUp);
    s.press(KeyCode::Up, kModAlt);
    s.app.add_notice("one more");
    s.draw();
    EXPECT_TRUE(s.shows(marker));
    s.press(KeyCode::End);
    EXPECT_TRUE(s.shows("one more") && !s.shows(marker));
    s.app.add_notice("the newest notice");
    s.draw();
    EXPECT_TRUE(s.shows("the newest notice"));
    for (const auto& ev : {typed("b"), key(KeyCode::Home), typed("a"), key(KeyCode::End), typed("c")}) s.press(ev);
    EXPECT_EQ(s.app.composer_text(), std::string("abc"));
}

// The answer is at the end, so sending goes there. A message for a running turn waits, and the user goes on reading.
TEST(sending_goes_to_the_newest_line) {
    std::atomic<bool> may_answer{false};
    ScriptedServer server([&](const std::string&, const std::string&) {
        for (int i = 0; i < 3000 && !may_answer; ++i) usleep(5000);
        return chat_text("Done.");
    });
    AgentRig rig("proteus_sending", server.url());
    auto agent = rig.agent();
    TuiContext ctx;
    ctx.agent = agent.get();
    TestScreen s(ctx);
    s.rows = 50;
    for (int i = 1; i <= 200; ++i) s.app.add_notice("notice number " + std::to_string(i));
    s.draw();
    const auto after_sending = [&](const char* text) -> std::string {
        s.press(KeyCode::PageUp);
        s.press(KeyCode::PageUp);
        CHECK_CASE(!s.shows("notice number 200"), text);
        const std::string top = s.row(5) + s.row(6);
        s.press(typed(text));
        s.press(KeyCode::Enter);
        return s.row(5) + s.row(6) == top ? "where it was" : s.shows("notice number 200") ? "at the end" : "elsewhere";
    };
    EXPECT_EQ(after_sending("/hooks"), "at the end");
    EXPECT_EQ(after_sending("Go."), "at the end");
    EXPECT_EQ(after_sending("And this."), "where it was");
    EXPECT_EQ(after_sending("/hooks"), "where it was");
    may_answer = true;
    for (int i = 0; i < 3000 && !s.shows("Ask Proteus"); ++i) {
        usleep(5000);
        s.app.handle_waiting_events_for_test();
        s.draw();
    }
    EXPECT_EQ(after_sending("!echo hi"), "at the end");
}

TEST(the_line_at_the_top_is_kept_when_rows_change) {
    // Five rows of ten lines, in a view of twenty
    const std::vector<TranscriptRow> rows = {{0, false, 0}, {1, false, 10}, {2, false, 20}, {3, false, 30}, {4, false, 40}};
    TranscriptScroll scroll;
    EXPECT_EQ(scroll.place(rows, 50, 80, 20, 1), 30);
    scroll.move(-6);
    EXPECT_EQ(scroll.place(rows, 50, 80, 20, 1), 24);

    // Rows 1 to 3 close to a header with an empty line after it, and open again.
    EXPECT_EQ(scroll.place({{0, false, 0}, {1, true, 10}, {4, false, 12}}, 60, 80, 20, 1), 10);
    EXPECT_EQ(scroll.place({{0, false, 0}, {1, true, 10}, {1, false, 11}, {2, false, 21}, {3, false, 31}, {4, false, 41}},
                           90, 80, 20, 1), 25);
    // A narrow window needs twice as many lines.
    EXPECT_EQ(scroll.place({{0, false, 0}, {1, false, 20}, {2, false, 40}, {3, false, 60}, {4, false, 80}}, 100, 40, 20, 1), 48);
    EXPECT_EQ(scroll.place(rows, 50, 80, 20, 1), 24);

    // For a moment, everything fits. Then there is more again, and it is new.
    EXPECT_EQ(scroll.place({{0, false, 0}}, 5, 80, 20, 2), 0);
    EXPECT_TRUE(!scroll.has_new_output());
    EXPECT_EQ(scroll.place(rows, 50, 80, 20, 2), 24);
    EXPECT_TRUE(scroll.has_new_output() && !scroll.at_end());
    scroll.move(6);
    EXPECT_TRUE(!scroll.has_new_output() && scroll.at_end());

    // Where there is nothing to scroll, it goes on following the end.
    TranscriptScroll short_one;
    (void)short_one.place({{0, false, 0}}, 5, 80, 20, 1);
    short_one.move(-3);
    EXPECT_TRUE(short_one.at_end());
    EXPECT_EQ(short_one.place(rows, 50, 80, 20, 2), 30);
}
