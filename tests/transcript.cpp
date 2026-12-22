#include "mock_model.hpp"

#include "tui/terminal.hpp"
#include "tui/terminal_guard.hpp"
#include "tui/transcript.hpp"
#include "tui/tui_app.hpp"

#include <algorithm>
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
#include <vector>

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

InputEvent ctrl(std::string letter) {
    InputEvent ev = typed(std::move(letter));
    ev.mods = kModCtrl;
    return ev;
}

InputEvent wheel(MouseKind kind) {
    InputEvent ev;
    ev.kind = InputEvent::Kind::Mouse;
    ev.mouse_kind = kind;
    return ev;
}

// "word 1" to "word 40", each in a line of its own
std::string numbered(std::string_view word, int count) {
    std::string out;
    for (int i = 1; i <= count; ++i) out += std::string(word) + " " + std::to_string(i) + "\n";
    return out;
}

// The TUI without a terminal, drawn into `screen`.
struct TestScreen {
    TuiApp app;
    CellBuffer buf;
    int cols = 80, rows = 24;

    explicit TestScreen(TuiContext ctx = {}) : app(std::move(ctx)) {}
    std::string row(int y) const { return buffer_row_text(buf, y); }
    int row_with(std::string_view text) const {  // or -1
        for (int y = 0; y < rows; ++y) {
            if (row(y).find(text) != std::string::npos) return y;
        }
        return -1;
    }
    bool shows(std::string_view text) const { return buffer_contains(buf, std::string(text)); }
    void draw() { app.render_frame(buf, cols, rows); }
    void press(const InputEvent& ev) {
        (void)app.handle_event(ev);
        draw();
    }
    void press(KeyCode code, uint8_t mods = 0) { press(key(code, mods)); }
    void click(std::string_view text) {
        InputEvent ev = wheel(MouseKind::Press);
        ev.mouse_x = 10;
        ev.mouse_y = row_with(text);
        press(ev);
    }
    // The first line that is marked as selected
    std::string selected() const {
        for (int y = 0; y < rows; ++y) {
            if (buf.at(0, y).text == "▌") return row(y);
        }
        return "";
    }
};

// What a terminal copies when somebody selects these rows with the mouse. Cells that were only erased are left out.
std::string selection(const CellBuffer& buf, int first, int last) {
    const std::string written = DiffRenderer{}.render(buf);
    std::vector<std::string> rows(static_cast<size_t>(buf.rows()));
    size_t row = 0;
    for (size_t i = 0; i < written.size();) {
        if (written[i] != '\x1b') {
            rows[row] += written[i++];
            continue;
        }
        const size_t end = written.find_first_of("HKhlm", i);
        if (written[end] == 'H') row = static_cast<size_t>(std::max(1, std::atoi(written.c_str() + i + 2)) - 1);
        i = end + 1;
    }
    std::string out;
    for (int y = first; y <= last; ++y) out += (y > first ? "\n" : "") + rows[static_cast<size_t>(y)];
    return out;
}

ToolExecutionResult tool_result(std::string output, bool is_error = false) {
    ToolExecutionResult result;
    result.output = std::move(output);
    result.is_error = is_error;
    return result;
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
    s.app.notify_tool_end_for_test(slow, tool_result("1\n2\n3\n4\n5\n6\n7", true));
    s.app.add_user_item("a watcher has seen something", {}, "auto");
    s.draw();
    EXPECT_EQ(s.row(4), top);
    EXPECT_EQ(s.row(9), below);

    // A click on the marker or End returns to the newest line. After that, End belongs to the input box again.
    s.click(marker);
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

TEST(rows_say_how_much_they_leave_out) {
    TestScreen s;
    s.rows = 60;
    // A command that has failed shows its exit code and its last lines.
    s.app.add_tool_item("1", "shell", R"({"command":"make"})",
                        tool_result("exit_code: 2 (3.1s)\n" + numbered("checked", 40) + "error: the last line\n", true));
    s.draw();
    EXPECT_TRUE(s.shows("exit_code: 2") && s.shows("error: the last line") && s.shows("checked 27"));
    EXPECT_TRUE(!s.shows("checked 26") && s.shows("(+26 lines"));

    // Others show their first lines.
    TestScreen t;
    t.rows = 90;
    ToolExecutionResult edited;
    edited.diff_preview = "--- a.txt\n+++ a.txt\n@@ -1,0 +1,60 @@\n" + numbered("+added", 60);
    t.app.add_tool_item("2", "edit", R"({"path":"a.txt"})", edited);
    std::string script;
    for (int i = 1; i <= 30; ++i) script += "log(" + std::to_string(i) + ");\\n";
    t.app.add_tool_item("3", "code_exec", R"({"code":")" + script + "log('" + std::string(90, '-') + R"(end of the long line');"})",
                        tool_result(numbered("printed", 50)));
    t.press(ctrl("o"));
    EXPECT_TRUE(t.shows("added 21") && !t.shows("added 22") && t.shows("(+39 lines"));
    EXPECT_TRUE(t.shows("log(18)") && !t.shows("log(19)") && t.shows("(+14 lines"));
    EXPECT_TRUE(t.shows("printed 16") && !t.shows("printed 17") && t.shows("(+34 lines"));
}

TEST(a_row_opens_on_the_whole_screen) {
    TestScreen s;
    int64_t now = 100000;
    s.app.set_clock_for_test([&] { return now; });
    s.app.add_user_item("go");
    s.app.add_tool_item("1", "shell", R"({"command":"echo a\necho b"})", tool_result("exit_code: 0\n" + numbered("alpha", 50)));
    s.app.add_tool_item("2", "shell", R"({"command":"make test"})", tool_result("exit_code: 2\n" + numbered("beta", 100), true));
    s.app.add_assistant_item("It has failed.");
    s.draw();
    const auto screen = [&] {
        std::string all;
        for (int y = 0; y < s.rows; ++y) all += s.row(y) + "\n";
        return all;
    };
    const std::string transcript = screen();

    // The row that leaves something out. After a failure it opens at the end.
    s.press(ctrl("f"));
    EXPECT_TRUE(s.app.has_row_view() && s.row(0).find("shell(make test)") != std::string::npos);
    EXPECT_TRUE(s.shows("beta 100") && s.shows("2 of 2") && s.shows("of 103") && !s.shows("It has failed."));
    s.press(KeyCode::Home);
    EXPECT_TRUE(s.shows("command: make test") && s.shows("exit_code: 2") && s.shows("beta 1 ") && !s.shows("beta 100"));
    s.press(KeyCode::PageDown);
    s.press(KeyCode::Down);
    s.press(wheel(MouseKind::WheelDown));
    EXPECT_TRUE(s.shows("beta 40") && !s.shows("beta 19 ") && s.shows("lines 25–45 of 103"));

    // Its neighbour succeeded and opens at the start, with the command as it was written.
    s.press(KeyCode::Left);
    EXPECT_TRUE(s.shows("1 of 2") && s.shows("echo b") && s.shows("alpha 1 ") && !s.shows("alpha 50"));
    s.press(KeyCode::Left);
    EXPECT_TRUE(s.shows("1 of 2"));

    // A question opens below it. Until the user pauses, the keys are still for the view.
    PermissionRequest question;
    question.tool_name = "shell";
    question.target = question.details = "rm old.txt";
    now += 5000;
    s.press(KeyCode::Home);
    EXPECT_TRUE(s.shows("command: echo a"));
    s.app.open_permission_question(question);
    now += 500;
    s.press(KeyCode::Down);
    EXPECT_TRUE(s.shows("Allow shell") && s.shows("alpha 1 ") && !s.shows("command: echo a"));
    // Then the question gets them, and the view only goes on scrolling.
    now += 5000;
    s.press(KeyCode::PageDown);
    EXPECT_TRUE(s.shows("Allow shell") && !s.shows("alpha 1 ") && s.shows("alpha 1"));
    s.press(KeyCode::Escape);
    EXPECT_TRUE(!s.shows("Allow shell") && s.app.has_row_view());
    s.press(KeyCode::Escape);
    EXPECT_TRUE(!s.app.has_row_view());
    EXPECT_EQ(screen(), transcript);

    // The line that says how much is missing opens its row, too.
    s.click("lines · Ctrl+F shows all)");
    EXPECT_TRUE(s.app.has_row_view() && s.shows("beta 100"));
    s.app.open_permission_question(question);
    s.press(typed("q"));
    EXPECT_TRUE(!s.app.has_row_view() && s.shows("Allow shell"));
    EXPECT_EQ(s.app.composer_text(), std::string());
    now += 5000;
    s.press(KeyCode::Escape);
    EXPECT_EQ(screen(), transcript);
}

TEST(rows_can_be_selected_with_the_keyboard) {
    TestScreen s;
    s.app.add_tool_item("1", "read", R"({"path":"one.txt"})", tool_result("content of one"));
    s.app.add_tool_item("2", "read", R"({"path":"two.txt"})", tool_result("content of two"));
    s.app.add_user_item("go");
    s.app.add_tool_item("3", "shell", R"({"command":"make"})", tool_result("exit_code: 1\n" + numbered("line", 60), true));
    s.app.add_tool_item("4", "write", R"({"path":"new.txt"})", tool_result("written"));
    s.app.add_assistant_item(numbered("- point", 30));
    s.draw();
    EXPECT_EQ(s.selected(), std::string());

    // From the lowest row in view upwards. The view follows.
    s.press(KeyCode::Up, kModShift);
    s.press(KeyCode::Up, kModShift);
    EXPECT_TRUE(s.selected().find("shell(make)") != std::string::npos);
    s.press(KeyCode::Up, kModShift);
    s.press(KeyCode::Up, kModShift);
    EXPECT_TRUE(s.selected().find("Explored") != std::string::npos);

    // Enter opens it. A group shows all that is in it.
    s.press(KeyCode::Enter);
    EXPECT_TRUE(s.app.has_row_view() && s.shows("path: one.txt") && s.shows("content of one") && s.shows("content of two"));
    s.press(KeyCode::Right);
    s.press(KeyCode::Right);
    s.press(KeyCode::Escape);
    EXPECT_TRUE(s.selected().find("write(new.txt)") != std::string::npos);

    // Esc or typing ends the selection, and Enter belongs to the input box again.
    s.press(KeyCode::Escape);
    EXPECT_EQ(s.selected(), std::string());
    s.press(KeyCode::Up, kModShift);
    EXPECT_TRUE(!s.selected().empty());
    s.press(typed("x"));
    EXPECT_TRUE(s.selected().empty() && s.app.composer_text() == "x");
    s.press(KeyCode::Enter);
    EXPECT_TRUE(!s.app.has_row_view() && s.app.composer_text().empty() && s.shows("❯ x"));
}

TEST(copying_takes_the_last_answer_or_one_of_its_code_blocks) {
    std::vector<TranscriptItem> items;
    const auto add = [&](TranscriptItem::Kind kind, std::string text) {
        items.emplace_back();
        items.back().kind = kind;
        items.back().text = std::move(text);
    };
    const auto copied = [&](std::string_view code_block) {
        const auto found = text_to_copy(items, code_block);
        return found.ok() ? found.value->text + "|" + found.value->name : found.error->message;
    };
    add(TranscriptItem::Kind::User, "How?");
    EXPECT_EQ(copied(""), "There is no answer to copy yet.");
    add(TranscriptItem::Kind::Assistant, "\nLike this:\n\n```sh\nmake\n```\n");
    EXPECT_EQ(copied(""), "Like this:\n\n```sh\nmake\n```|the last answer (5 lines)");
    EXPECT_EQ(copied("1"), "make|code block 1 of the last answer (1 line)");
    EXPECT_EQ(copied("2"), "There is only one code block in the last answer.");
    EXPECT_EQ(copied("0"), "Type /copy for the last answer, or /copy 2 for its second code block.");
    EXPECT_EQ(copied("1st"), copied("0"));

    // What follows isn't an answer. A thought isn't one either.
    add(TranscriptItem::Kind::ToolCard, "");
    add(TranscriptItem::Kind::Notice, "a notice");
    add(TranscriptItem::Kind::Assistant, "");
    items.back().reasoning = "a thought";
    EXPECT_EQ(copied("1"), "make|code block 1 of the last answer (1 line)");

    // Code is copied as it was written: with its tabs, its own fences, and without the indentation of the list that it
    // belongs to. Code that is written in a line of text doesn't count, and the last block may not be complete.
    add(TranscriptItem::Kind::Assistant,
        "```make\r\nall:\r\n\tcc a.c \\\r\n\t  b.c\r\n```\r\n"
        "```not code```\n"
        "~~~~ md title=x\n```\na\n```\n~~~\n~~~~\n"
        "1. Then\n   ```\n   if a:\n\n     b()\n  c()\n   ````\n"
        "```\n```\n"
        "```js\nlast(");
    items.back().running = true;
    EXPECT_EQ(copied("1"), "all:\n\tcc a.c \\\n\t  b.c|code block 1 of the answer so far (3 lines)");
    EXPECT_EQ(copied("2"), "```\na\n```\n~~~|code block 2 of the answer so far (4 lines)");
    EXPECT_EQ(copied("3"), "if a:\n\n  b()\nc()|code block 3 of the answer so far (4 lines)");
    EXPECT_EQ(copied("4"), "There is nothing in code block 4 of the answer so far.");
    EXPECT_EQ(copied("5"), "last(|code block 5 of the answer so far (1 line)");
    EXPECT_EQ(copied("6"), "There are only 5 code blocks in the answer so far.");
}

TEST(selecting_code_with_the_mouse_takes_nothing_else) {
    TestScreen s;
    for (int i = 0; i < 30; ++i) s.app.add_notice("so that there is something to scroll");
    s.app.add_assistant_item(
        "Like this:\n\n```sh\nif make \\\n    all; then\n\n  echo ok\nfi\n```\n\n1. Or like that:\n   ```py\n   if a:\n     b()\n   ```");
    s.draw();
    const int first = s.row_with("if make"), second = s.row_with("if a:");
    EXPECT_TRUE(first > 0 && second > first);
    EXPECT_EQ(selection(s.buf, first, first + 4), std::string("if make \\\n    all; then\n\n  echo ok\nfi"));
    EXPECT_EQ(selection(s.buf, second, second + 1), std::string("if a:\n  b()"));
    EXPECT_TRUE(s.row(first - 1).find("── sh ──") != std::string::npos);
}

TEST(the_diff_of_an_edit_is_complete) {
    const std::string folder = make_temp_dir("proteus_whole_diff");
    ToolRuntime rt;
    rt.workspace_dir = folder;
    std::string content;
    for (int i = 1; i <= 300; ++i) content += "line " + std::to_string(i) + "\\n";
    const auto written = execute_builtin_tool(rt, "write", R"({"path":"a.txt","content":")" + content + "\"}");
    EXPECT_TRUE(!written.is_error);
    EXPECT_TRUE(written.diff_preview.find("+line 1\n") != std::string::npos);
    EXPECT_TRUE(written.diff_preview.find("+line 150\n") != std::string::npos);
    EXPECT_TRUE(written.diff_preview.find("+line 300\n") != std::string::npos);
}
