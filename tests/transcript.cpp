#include "mock_model.hpp"

#include "core/process_util.hpp"
#include "core/program.hpp"
#include "core/utf8.hpp"
#include "hooks/hooks.hpp"
#include "tui/attention.hpp"
#include "tui/terminal.hpp"
#include "tui/terminal_guard.hpp"
#include "tui/transcript.hpp"
#include "tui/tui_app.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <fcntl.h>
#include <functional>
#include <poll.h>
#include <string>
#include <sys/wait.h>
#include <thread>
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

// Runs `program` in a process of its own, because Proteus can only end once. Returns its exit code.
int run_in_child(const std::function<int()>& program) {
    const pid_t child = fork();
    if (child == 0) _exit(program());
    int status = -1;
    while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

void add_hook(HookEngine& hooks, HookEvent event, const std::string& command, const std::string& matcher = "") {
    ShellHookSpec hook;
    hook.event = event;
    hook.command = command;
    hook.matcher = matcher;
    hooks.add_shell_hook(std::move(hook));
}

// What a hook does so that Proteus learns of the signal while it runs, and the thread that sees to that. Both use files
// in the current folder.
const std::string until_the_end = "touch started; while [ ! -e ending ]; do sleep 0.01; done; ";
std::thread end_once_a_hook_runs() {
    return std::thread([] {
        for (int i = 0; i < 5000 && access("started", F_OK) != 0; ++i) usleep(2000);
        usleep(50000);
        end_soon();
        write_file_str("ending", "");
    });
}

// Uses more and more of the stack, until nothing is left of it.
int fill_stack(int depth) {
    static volatile bool endless = true;
    volatile char block[4096];
    block[0] = static_cast<char>(depth);
    return endless ? fill_stack(depth + 1) + block[0] : 0;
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

InputEvent focus(bool here) {
    InputEvent ev;
    ev.kind = InputEvent::Kind::Focus;
    ev.focused = here;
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

// A reply in the chat API that ends with the size of its prompt.
std::string counted_reply(const std::string& delta, const char* reason, int prompt_tokens) {
    return sse_http("data: {\"choices\":[{\"delta\":" + delta + ",\"finish_reason\":\"" + reason +
                    "\"}]}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":" + std::to_string(prompt_tokens) +
                    ",\"completion_tokens\":10}}\n\ndata: [DONE]\n\n");
}

// A reply in Claude's API. "(steps)" is a call of update_steps, "(thinks)" some thinking, and all else a text.
std::string claude_reply(const std::vector<std::string>& blocks) {
    const auto event = [](const std::string& json) { return "data: " + json + "\n\n"; };
    std::string out = event(R"({"type":"message_start","message":{"usage":{"input_tokens":10,"output_tokens":1}}})");
    const char* reason = "end_turn";
    for (size_t i = 0; i < blocks.size(); ++i) {
        const std::string number = std::to_string(i), at = R"(,"index":)" + number;
        std::string start = R"({"type":"text","text":""})";
        std::string words = R"({"type":"text_delta","text":)" + json_quote(blocks[i]) + "}";
        if (blocks[i] == "(steps)") {
            reason = "tool_use";
            start = R"({"type":"tool_use","id":"toolu_)" + number + R"(","name":"update_steps","input":{}})";
            words = R"({"type":"input_json_delta","partial_json":)" +
                    json_quote(R"({"steps":[{"title":"Look around","status":"in_progress"}]})") + "}";
        } else if (blocks[i] == "(thinks)") {
            start = R"({"type":"thinking","thinking":"","signature":""})";
            words = R"({"type":"thinking_delta","thinking":"Hm."})";
        }
        out += event(R"({"type":"content_block_start")" + at + R"(,"content_block":)" + start + "}") +
               event(R"({"type":"content_block_delta")" + at + R"(,"delta":)" + words + "}") +
               event(R"({"type":"content_block_stop")" + at + "}");
    }
    return sse_http(out + event(R"({"type":"message_delta","delta":{"stop_reason":")" + std::string(reason) +
                                R"("},"usage":{"output_tokens":20}})") + event(R"({"type":"message_stop"})"));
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

TEST(a_full_stack_in_another_thread_gives_the_terminal_back) {
    if (skip_on_windows("needs a POSIX terminal")) return;
    std::string written;
    const int status = run_in_terminal([] {
        TerminalSession terminal;
        if (!terminal.enter("title").ok()) return 2;
        std::thread([] {
            guard_this_thread();
            (void)fill_stack(0);
        }).join();
        return 3;
    }, written);
    CHECK_CASE(WIFSIGNALED(status) && (WTERMSIG(status) == SIGSEGV || WTERMSIG(status) == SIGBUS), std::to_string(status));
    EXPECT_TRUE(written.find("\x1b[?1049l") != std::string::npos);
}

TEST(plugins_have_little_time_when_proteus_ends_soon) {
    if (skip_on_windows("there are no such signals")) return;
    const int result = run_in_child([] {
        HookEngine hooks;
        const Status loaded = hooks.load_js_plugin_source(
            "endless", "export default function(agent) { agent.on('SessionEnd', () => { while (true) {} }); }");
        end_soon();
        const int64_t start = unix_now_ms();
        (void)hooks.fire(HookEvent::SessionEnd, "{}", "SessionEnd");
        const int64_t took = unix_now_ms() - start;
        return !loaded.ok() ? 2 : took < 1000 ? 3 : took > 8000 ? 4 : 0;  // without a signal, it has 10 seconds
    });
    EXPECT_EQ(result, 0);
}

TEST(nothing_goes_ahead_after_its_hook_once_proteus_ends_soon) {
    if (skip_on_windows("there are no such signals")) return;
    const auto script = [](const std::string& code) { return "{\"code\":" + json_quote(code) + "}"; };
    const auto promote = [&script](const std::string& name) {
        return script("await session.promoteTool({name: '" + name + "', description: 'x', scope: 'session', "
                      "code: 'export default async () => 1', schema: {type: 'object'}})");
    };
    struct Case {
        const char* name;
        HookEvent event;
        std::string matcher, tool, args;
    };
    for (const Case& c : {
             Case{"a tool", HookEvent::PreToolUse, "write", "write", R"({"path":"made.txt","content":"hi"})"},
             Case{"a new tool", HookEvent::PreToolUse, "tool:promote", "code_exec", promote("second")},
             Case{"a deletion", HookEvent::PreToolUse, "tool:promote", "code_exec",
                  script("await session.deletePromotedTool('first')")},
             Case{"a subagent", HookEvent::SubagentStart, "", "subagent", R"({"prompt":"Work."})"},
             Case{"a server's request", HookEvent::McpSampling, "", "", ""},
             Case{"a server's question", HookEvent::McpElicitation, "", "", ""},
             Case{"a prompt", HookEvent::PrePrompt, "", "", ""},
         }) {
        const int result = run_in_child([&] {
            ScriptedServer server(std::vector<std::string>{});
            AgentRig rig("hooks-at-the-end", server.url());
            if (chdir(rig.ws.c_str()) != 0) return 2;
            const auto agent = rig.agent();
            (void)agent->dispatch_tool_governed("code_exec", promote("first"));
            if (!agent->promoted_tools().has_tool("first")) return 3;
            add_hook(rig.hooks, c.event, until_the_end + "exit 1", c.matcher);
            AgentCallbacks go_on;
            go_on.should_cancel = [] { return false; };  // whoever has started it hasn't heard of the signal yet
            std::thread end = end_once_a_hook_runs();
            std::string said = "Cancelled before";
            if (!c.tool.empty()) said = agent->dispatch_tool_governed(c.tool, c.args, "", go_on.should_cancel).output;
            else if (c.event == HookEvent::PrePrompt) (void)agent->run_turn("Work.", go_on);
            else if (c.event == HookEvent::McpSampling) (void)agent->make_mcp_sampling_handler()(McpSamplingRequest{});
            else said = agent->make_mcp_elicitation_handler([](const McpElicitationRequest&) { return McpElicitationResponse{"accept", "{}"}; })({}).action == "cancel" ? said : "";
            end.join();
            return access("started", F_OK) != 0                         ? 4
                   : access("made.txt", F_OK) == 0                      ? 5
                   : agent->promoted_tools().has_tool("second")         ? 6
                   : !agent->promoted_tools().has_tool("first")         ? 7
                   : server.count() != 0 || !agent->messages().empty()  ? 8
                   : said.find("Cancelled before") == std::string::npos ? 9
                                                                        : 0;
        });
        CHECK_CASE(result == 0, std::string(c.name) + ": " + std::to_string(result));
    }
}

TEST(an_output_is_only_kept_once_its_hooks_are_done) {
    if (skip_on_windows("there are no such signals")) return;
    const std::string left_out =
        "[This call may have been carried out. Its output isn't shown, because a hook was stopped before it was done with it]";
    const std::string change = R"(echo '{"updatedOutput":"changed"}')";
    struct Case {
        const char* name;
        std::vector<std::string> hooks;  // without any, an endless plugin
        std::string output;
        bool ends = true;
    };
    for (const Case& c : {
             Case{"done in time", {until_the_end + change}, "changed"},
             Case{"the same signal", {until_the_end + "kill -HUP $$"}, left_out},
             Case{"gone before Proteus knows of the signal", {"touch started; kill -HUP $$"}, left_out},
             Case{"a code of its own", {until_the_end + "exit 1"}, left_out},
             Case{"it goes on", {"touch started; exec sleep 30"}, left_out},
             Case{"after a change", {change, until_the_end + "exit 1"}, left_out},
             Case{"a plugin", {}, left_out},
             Case{"a signal of its own", {"touch started; kill -TERM $$"}, "a word", false},
         }) {
        const int result = run_in_child([&c] {
            AgentRig rig("hooks-and-outputs", "");
            if (chdir(rig.ws.c_str()) != 0) return 2;
            write_file_str("word.txt", "a word");
            const auto agent = rig.agent();
            for (const std::string& hook : c.hooks) add_hook(rig.hooks, HookEvent::PostToolUse, hook);
            if (c.hooks.empty()) {
                (void)rig.hooks.load_js_plugin_source("endless", R"(export default function(agent) {
                    agent.on('PostToolUse', () => { while (true) {} });
                })");
                write_file_str("started", "");
            }
            std::thread end = c.ends ? end_once_a_hook_runs() : std::thread([] {});
            const auto res = agent->dispatch_tool_governed("read", R"({"path":"word.txt"})", "", [] { return false; });
            end.join();
            if (c.ends ? res.output == c.output : res.output.find(c.output) != std::string::npos) return 0;
            std::fprintf(stderr, "%s: %s\n", c.name, res.output.c_str());
            return 1;
        });
        CHECK_CASE(result == 0, c.name);
    }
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

    // A table is copied as it was written, however it is shown.
    add(TranscriptItem::Kind::Assistant, "|a|b|\n|-|-|\n|*x*|y|");
    EXPECT_EQ(copied(""), "|a|b|\n|-|-|\n|*x*|y||the last answer (3 lines)");
    EXPECT_EQ(copied("1"), "There is no code block in the last answer.");
    items.pop_back();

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

TEST(copying_takes_what_the_screen_shows) {
    std::vector<TranscriptItem> items(1);
    items[0].kind = TranscriptItem::Kind::Assistant;
    const auto copied = [&](std::string text, std::string_view code_block = "") {
        items[0].text = std::move(text);
        const auto found = text_to_copy(items, code_block);
        return found.ok() ? found.value->text : found.error->message;
    };
    // The indentation of the first line belongs to the answer, the empty lines around it don't.
    EXPECT_EQ(copied("\n \t\r\n    first\r\n\n\tsecond \n \n"), "    first\n\n\tsecond");

    // Control characters are left out, and with them whatever they would make a terminal do.
    const std::string code = "a\x1B[201~b\r\n\t\x1B]52;c;eA==\x07" "c\xC2\x9B" "2J\x7F";
    EXPECT_EQ(copied("```\n" + code + "\n```"), "```\na[201~b\n\t]52;c;eA==c2J\n```");
    EXPECT_EQ(copied("```\n" + code + "\n```", "1"), "a[201~b\n\t]52;c;eA==c2J");
    EXPECT_EQ(copied("\x1B\x07\n\xC2\x9D"), "There is no answer to copy yet.");
    EXPECT_EQ(copied("a\x9B" "b"), "a\xEF\xBF\xBD" "b");

    // For all others, the screen decides, too. It leaves out U+202E, for example, which turns the direction of the text.
    EXPECT_EQ(copied("a\rb"), "ab");
    CellBuffer buf(8, 1);
    for (char32_t c = 1; c < 0x3000; ++c) {
        if (c == U'\t' || c == U'\n' || c == U'\r') continue;  // a row on the screen has none of these
        const std::string text = "a" + utf16_to_utf8(std::u16string(1, static_cast<char16_t>(c))) + "b";
        buf.clear(CellStyle{});
        buf.put_text(0, 0, 8, text, CellStyle{});
        std::string shown = buffer_row_text(buf, 0);
        shown.resize(shown.find_last_not_of(' ') + 1);
        CHECK_CASE(copied(text) == shown, "character " + std::to_string(c) + " is shown as " + shown);
    }
}

TEST(selecting_code_with_the_mouse_takes_nothing_else) {
    TestScreen s;
    for (int i = 0; i < 30; ++i) s.app.add_notice("so that there is something to scroll");
    s.app.add_assistant_item(
        "Like this:\n\n```sh\nif make \\\n    all; then\n\n  echo ok\nfi\n```\n\n1. Or like that:\n   ```py\n   if a:\n     b()\n   ```");
    s.draw();
    const int first = s.row_with("if make"), second = s.row_with("if a:");
    EXPECT_TRUE(first > 0 && second > first);
    const std::string shell_code = selection(s.buf, first, first + 4), python_code = selection(s.buf, second, second + 1);
    EXPECT_EQ(shell_code, "if make \\\n    all; then\n\n  echo ok\nfi");
    EXPECT_EQ(python_code, "if a:\n  b()");
    EXPECT_TRUE(s.row(first - 1).find("── sh ──") != std::string::npos);
}

TEST(asterisks_in_plain_text_stay) {
    // Bold text in <b>, italics in <i>, code in backticks
    const Theme theme;
    const auto shown = [&](std::string_view markdown) {
        std::string out;
        for (const StyledLine& line : render_markdown(markdown, 200, theme, theme.bg)) {
            for (const StyledSpan& span : line.spans) {
                std::string text = span.text;
                if (span.style.fg == theme.accent) text = "`" + text + "`";
                if (span.style.attrs & kAttrItalic) text = "<i>" + text + "</i>";
                if (span.style.attrs & kAttrBold) text = "<b>" + text + "</b>";
                out += text;
            }
        }
        return out;
    };
    for (const std::string text :
         {"plain int *a, *b", "int *a,*b;", "char **argv, char **envp", "f(*args, **kwargs)", "x = *p; y = *q;",
          "2 * 3 * 4", "a*b*c", "2**3**4", "*p and a*b", "*unfinished", "**unfinished", ".*foo.*",
          "src/*.cpp, tests/*.cpp", "*.cpp,*.hpp", "*.a/*.b", "**/*.ts and src/**/*.ts, tests/**/*.ts",
          "/* one */ and /* two */", "COUNT(*) and SUM(*)", "my__long__name", "__init__ and __main__",
          "C:\\temp\\*.log and C:\\*.tmp"}) {
        CHECK_CASE(shown(text) == text, text + " -> " + shown(text));
    }
    const std::vector<std::pair<std::string, std::string>> formatted = {
        {"a *b c* d", "a <i>b c</i> d"},
        {"(*see below*), *really*.", "(<i>see below</i>), <i>really</i>."},
        {"**First,** then **this**:", "<b>First,</b> then <b>this</b>:"},
        {"**N**etwork **A**ddress", "<b>N</b>etwork <b>A</b>ddress"},
        {"这是**重点**吗", "这是<b>重点</b>吗"},
        {"***both*** **a *b* c** *a **b***", "<b><i>both</i></b> <b>a </b><b><i>b</i></b><b> c</b> <i>a </i><b><i>b</i></b>"},
        {"**src/** and **.env** and **/etc/hosts**", "<b>src/</b> and <b>.env</b> and <b>/etc/hosts</b>"},
        {"**GET**/**POST**, **a*b**", "<b>GET</b>/<b>POST</b>, <b>a*b</b>"},
        {"__two words__", "<b>two words</b>"},
        {"snake\\_case, 5 \\* 3, \\*not this\\*", "snake_case, 5 * 3, *not this*"},
        {"`a*b*c` and ``a `b` c``", "`a*b*c` and `a `b` c`"},
        {"**`make *.o`**", "<b>`make *.o`</b>"},
    };
    for (const auto& [markdown, expected] : formatted) CHECK_CASE(shown(markdown) == expected, markdown + " -> " + shown(markdown));
}

TEST(tables_are_laid_out) {
    const Theme theme;
    const auto shown = [&](std::string_view markdown, int width) {
        std::string out;
        for (const StyledLine& line : render_markdown(markdown, width, theme, theme.bg)) {
            std::string text;
            for (const StyledSpan& span : line.spans) text += span.text;
            CHECK_CASE(display_width(text) <= width, text);
            out += text + "\n";
        }
        return out;
    };
    const std::string table =
        "Files:\n"
        "| Name | Size | Note |\n"
        "|:-----|-----:|------|\n"
        "| `src/a.cpp` | 12 | The **first** file, 5 €, with \\| and `a|b` in a long note |\n"
        "| 目录 | 3 |\n"
        "\n"
        "That | is all.";
    const auto top = [](int last_column) {
        std::string out = "Files:\nName      │ Size │ Note\n──────────┼──────┼─";
        for (int i = 0; i < last_column; ++i) out += "─";
        return out + "\n";
    };
    EXPECT_EQ(shown(table, 110), top(50) +
              "src/a.cpp │   12 │ The first file, 5 €, with | and a|b in a long note\n"
              "目录      │    3 │\n"
              "\n"
              "That | is all.\n");
    // Long cells get more lines.
    EXPECT_EQ(shown(table, 40), top(21) +
              "src/a.cpp │   12 │ The first file, 5 €,\n"
              "          │      │ with | and a|b in a\n"
              "          │      │ long note\n"
              "目录      │    3 │\n"
              "\n"
              "That | is all.\n");
    // Where that would be too narrow, each row is a list.
    EXPECT_EQ(shown(table, 20),
              "Files:\n"
              "Name: src/a.cpp\n"
              "Size: 12\n"
              "Note: The first\n"
              "  file, 5 €, with |\n"
              "  and a|b in a long\n"
              "  note\n"
              "\n"
              "Name: 目录\n"
              "Size: 3\n"
              "\n"
              "That | is all.\n");
    // While it is being written, and next to other things
    EXPECT_EQ(shown("| a | b |\n|--", 40), "| a | b |\n|--\n");
    EXPECT_EQ(shown("| a | b |\n|---|:-:|", 40), "a │ b\n──┼──\n");
    EXPECT_EQ(shown("a | b\n:-: | -:\nlong cell | 1\n- item", 40), "    a     │ b\n──────────┼──\nlong cell │ 1\n• item\n");
    EXPECT_EQ(shown("one\n---", 10), "one\n──────────\n");
    EXPECT_EQ(shown("| one | two | three | four | five |\n|-|-|-|-|-|", 12), "one\ntwo\nthree\nfour\nfive\n");

    // What counts is the width on the screen, also of what isn't ASCII and of links.
    const std::string gap(19, ' ');
    const std::string wide = shown("|a|b|\n|-|-|\n|✅ 完了|x|\n|[docs](https://example.com)|y|", 60);
    EXPECT_TRUE(wide.starts_with("a      " + gap + " │ b\n"));
    EXPECT_TRUE(wide.ends_with("\n✅ 完了" + gap + " │ x\ndocs (https://example.com) │ y\n"));

    // In a window that changes its size
    TestScreen s;
    s.app.add_assistant_item(table);
    s.draw();
    const int row = s.row_with("src/a.cpp");
    const std::string before = s.row(row);
    EXPECT_TRUE(before.find("in a long note") != std::string::npos);
    s.cols = 45;
    s.draw();
    EXPECT_TRUE(s.row(row).find("5 €, ") != std::string::npos && s.row(row + 2).find("│ long note") != std::string::npos);
    s.cols = 80;
    s.draw();
    EXPECT_EQ(s.row(row), before);
}

TEST(code_blocks_can_have_tildes) {
    const Theme theme;
    std::string out;
    for (const StyledLine& line : render_markdown("~~~py\nx = 1\n```\n~~~\nafter", 14, theme, theme.bg)) {
        for (const StyledSpan& span : line.spans) out += span.text;
        out += "\n";
    }
    EXPECT_EQ(out, "── py ────────\nx = 1\n```\n──────────────\nafter\n");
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

TEST(the_status_bar_shows_how_close_the_next_compaction_is) {
    TestScreen* screen = nullptr;
    std::string while_working, messages;
    int requests = 0;
    ScriptedServer server([&](const std::string&, const std::string&) {
        ++requests;
        if (requests == 1) {
            return counted_reply(R"({"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"read","arguments":"{\"path\":\"a.txt\"}"}}]})",
                                 "tool_calls", 57000);
        }
        if (requests == 2) {
            screen->draw();  // on another thread than the turn, as in the real program
            while_working = screen->row(23);
            messages = screen->row(screen->row_with("msgs: "));
        }
        return counted_reply(R"({"content":"Done."})", "stop", requests == 2 ? 59000 : 60000);
    });
    AgentRig rig("proteus_context", server.url());
    write_file_str(rig.ws + "/a.txt", numbered("some text that takes a few tokens in every line", 80));
    rig.cfg.context_window = 100000;
    auto agent = rig.agent();
    TuiContext ctx;
    ctx.agent = agent.get();
    ctx.permissions = &rig.perms;
    const auto color = [](const TestScreen& s, std::string_view text) {
        const std::string row = s.row(23);
        return s.buf.at(display_width(row.substr(0, row.find(text))), 23).style.fg;
    };

    {
        TestScreen s(ctx);
        screen = &s;
        s.cols = 120;
        s.press(ctrl("b"));  // the sidebar
        EXPECT_TRUE(!s.shows("ctx") && s.shows("msgs: 0 "));  // nothing was said yet
        EXPECT_TRUE(agent->run_turn("Read it.", {}).ok());
        EXPECT_TRUE(while_working.find("ctx 58k/85k") != std::string::npos);
        EXPECT_TRUE(messages.find("msgs: 3 ") != std::string::npos);  // the prompt, the call and its result
        s.draw();
        EXPECT_TRUE(s.shows("ctx: 59k/85k") && s.shows("msgs: 4 "));
        s.cols = 80;
        s.press(ctrl("b"));
        EXPECT_TRUE(s.shows("openai/mock · ctx 59k/85k "));
        EXPECT_TRUE(color(s, "ctx") == color(s, "openai"));
        EXPECT_TRUE(agent->run_turn("Again.", {}).ok());
        s.draw();
        EXPECT_TRUE(s.shows("ctx 60k/85k") && color(s, "ctx") == color(s, "yolo"));  // from 70%

        // It goes last if there is little space.
        s.cols = 30;
        s.draw();
        EXPECT_EQ(s.row(23), " yolo             ctx 60k/85k ");
    }

    // A session that goes on, and without automatic compaction: what the model takes is the limit then.
    const std::string id = agent->session_id();
    agent.reset();
    rig.cfg.auto_compact_percent = 0;
    agent = rig.agent(id);
    ctx.agent = agent.get();
    TestScreen later(ctx);
    later.draw();
    EXPECT_TRUE(later.shows("ctx 60k/100k") && color(later, "ctx") == color(later, "openai"));

    // A compaction makes the conversation shorter.
    for (int i = 0; i < 6; ++i) EXPECT_TRUE(agent->run_turn(std::string(40000, 'x'), {}).ok());
    const int64_t before = agent->context_size();
    const auto done = agent->compact();
    EXPECT_TRUE(done.ok() && !done.value->summary_text.empty() && agent->message_count() == agent->messages().size());
    EXPECT_TRUE(before >= 60000 && agent->context_size() < 50000);
}

TEST(texts_with_something_between_them_stand_apart) {
    // Citations split a text into blocks as well, but nothing is between those.
    ScriptedServer server({claude_reply({"One, ", "two.", "(steps)", "Three."}), claude_reply({"Four.\n", "(thinks)", "\nFive."})});
    AgentRig rig("proteus_texts", server.url());
    rig.cfg.provider = ProviderKind::Anthropic;
    rig.cfg.provider_name = "anthropic";
    rig.cfg.model = "claude-opus-5-6";
    auto agent = rig.agent();
    TuiContext ctx;
    ctx.agent = agent.get();
    const std::string expected = " ● One, two.\n\n   Three.\n\n ● Hm. · summary\n\n ● Four.\n\n   Five.";
    const auto shown = [](const TestScreen& s) {
        const int first = s.row_with("One, "), last = s.row_with("Five.");
        return first < 0 || last < first ? "" : selection(s.buf, first, last);
    };
    std::string id;
    {
        TestScreen s(ctx);
        s.rows = 40;
        s.press(typed("Go"));
        s.press(KeyCode::Enter);
        for (int i = 0; i < 1500 && shown(s) != expected; ++i) {  // until the last row has stopped moving
            usleep(10000);
            s.app.handle_waiting_events_for_test();
            s.draw();
        }
        CHECK_CASE(shown(s) == expected, shown(s));
        id = agent->session_id();
    }

    // The same after a restart
    agent.reset();
    agent = rig.agent(id);
    ctx.agent = agent.get();
    TestScreen later(ctx);
    later.rows = 40;
    later.app.sync_from_session();
    later.draw();
    CHECK_CASE(shown(later) == expected, shown(later));
}

TEST(a_question_is_announced_unless_the_user_looks) {
    // A terminal that reports its focus. Everything is announced once.
    Attention a;
    a.focus_changed(false);
    a.user_was_there(1000);
    EXPECT_TRUE(!a.question_is_due(1000));
    a.question_opens();
    EXPECT_TRUE(a.question_is_due(1000) && !a.question_is_due(100'000));
    a.question_closes();
    a.question_opens();
    EXPECT_TRUE(a.question_is_due(1000));
    a.question_opens();
    a.question_closes();
    EXPECT_TRUE(!a.question_is_due(1000));
    // Who has seen a question and leaves knows about it.
    a.focus_changed(true);
    a.question_opens();
    EXPECT_TRUE(!a.question_is_due(100'000));
    a.focus_changed(false);
    EXPECT_TRUE(!a.question_is_due(200'000));

    // Some terminals report only changes. At the start, the user is there.
    Attention b;
    b.expect_focus_reports();
    b.question_opens();
    EXPECT_TRUE(!b.question_is_due(100'000));
    Attention c;
    c.focus_changed(false);
    c.expect_focus_reports();
    c.question_opens();
    EXPECT_TRUE(c.question_is_due(1000));

    // Others report nothing. A key from less than five seconds ago says that the user is there.
    Attention d;
    d.user_was_there(10'000);
    d.question_opens();
    EXPECT_TRUE(!d.question_is_due(14'999));
    d.user_was_there(14'999);
    EXPECT_TRUE(!d.question_is_due(19'998) && d.question_is_due(19'999) && !d.question_is_due(50'000));
}

TEST(the_end_of_long_work_is_announced) {
    std::atomic<int64_t> now{1'000'000};
    std::atomic<int> asked{0}, replies{0};  // requests that the server has got, and replies that it may send
    std::atomic<bool> fails{false};
    ScriptedServer server([&](const std::string&, const std::string&) {
        ++asked;
        for (int i = 0; i < 3000 && replies.load() == 0; ++i) usleep(5000);
        --replies;
        return fails.load() ? "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" : chat_text("Done.");
    });
    AgentRig rig("proteus_long_work", server.url());
    auto agent = rig.agent();
    TuiContext ctx;
    ctx.agent = agent.get();
    const std::string settings = make_temp_dir("proteus_quiet");
    write_file_str(settings + "/config.json", R"({"notifications":false})");
    const OverlayFS quiet("", settings, "");

    const std::string folder = " · " + rig.ws.substr(rig.ws.rfind('/') + 1);
    const auto wait_for = [](TestScreen& s, const std::function<bool()>& done) {
        for (int i = 0; i < 3000 && !done(); ++i) {
            usleep(5000);
            s.app.handle_waiting_events_for_test();
            s.draw();
        }
        return done();
    };
    // The status that the terminal has got, and the notification
    const auto told = [](TestScreen& s) {
        const std::string text = s.app.take_notification_for_test();
        return s.app.status_for_test() + (text.empty() ? "" : ": " + text);
    };
    // Sends a prompt and waits until the model has it.
    const auto send = [&](TestScreen& s, const char* prompt) {
        const int earlier = asked;
        s.press(typed(prompt));
        s.press(KeyCode::Enter);
        return wait_for(s, [&] { return asked > earlier; });
    };
    // Sends a prompt that takes that long. Returns what the user was told at the end.
    const auto work = [&](TestScreen& s, int64_t ms, bool cancel = false) {
        CHECK_CASE(send(s, "Go.") && !s.shows("Ask Proteus"), std::to_string(ms));
        now += ms;
        if (cancel) s.press(KeyCode::Escape);
        ++replies;
        CHECK_CASE(wait_for(s, [&] { return s.shows("Ask Proteus"); }), std::to_string(ms));
        return told(s);
    };
    {
        TestScreen s(ctx);
        s.app.set_clock_for_test([&] { return now.load(); });
        s.draw();
        s.press(focus(false));
        EXPECT_EQ(work(s, 30'000), "idle");
        EXPECT_EQ(work(s, 30'001), "done: Proteus has finished" + folder);
        fails = true;
        EXPECT_EQ(work(s, 1'000), "error");
        EXPECT_EQ(work(s, 60'000), "error: Proteus has stopped with an error" + folder);
        fails = false;
        EXPECT_EQ(work(s, 60'000, /*cancel=*/true), "idle");
        s.press(focus(true));
        EXPECT_EQ(work(s, 60'000), "idle");

        // A message that waits for the end of a turn belongs to the same work.
        s.press(focus(false));
        EXPECT_TRUE(send(s, "One."));
        s.press(typed("Two."));
        s.press(KeyCode::Enter);
        EXPECT_EQ(s.app.queued_count(), size_t(1));
        now += 20'000;
        ++replies;
        EXPECT_TRUE(wait_for(s, [&] { return s.app.queued_count() == 0; }));
        EXPECT_EQ(told(s), "working");
        now += 20'000;
        ++replies;
        EXPECT_TRUE(wait_for(s, [&] { return s.shows("Ask Proteus"); }));
        EXPECT_EQ(told(s), "done: Proteus has finished" + folder);
    }
    {
        // This terminal reports no focus. The work ends while the prompt is open in an editor, and whoever has just
        // closed that is there.
        std::string opened = make_temp_dir("proteus_long_edit") + "/opened";
        ctx.editor = "mkdir '" + opened + "' #";  // the file with the prompt is only a comment
        if (process_is_windows_host()) {
            opened = native_path(opened);
            std::replace(opened.begin(), opened.end(), '/', '\\');
            ctx.editor = "cmd /c mkdir \"" + opened + "\" &rem";
        }
        TestScreen s(ctx);
        s.app.set_clock_for_test([&] { return now.load() + (file_exists(opened) ? 60'000 : 0); });
        s.draw();
        EXPECT_TRUE(send(s, "Go."));
        ++replies;
        const auto before = std::chrono::steady_clock::now();
        s.press(ctrl("x"));
        if (!file_exists(opened)) {
            const auto took = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - before).count();
            std::string screen;
            for (int y = 0; y < s.rows; ++y) screen += s.row(y) + "\n";
            usleep(3000000);
            std::fprintf(stderr, "  The editor took %lld ms. Folder there 3 s later: %d. Editor: %s\n%s\n", static_cast<long long>(took),
                         file_exists(opened) ? 1 : 0, ctx.editor.c_str(), screen.c_str());
        }
        EXPECT_TRUE(file_exists(opened));
        EXPECT_TRUE(wait_for(s, [&] { return s.shows("Ask Proteus"); }));
        EXPECT_EQ(told(s), "idle");
        ctx.editor.clear();
    }
    ctx.overlay = &quiet;
    TestScreen s(ctx);
    s.app.set_clock_for_test([&] { return now.load(); });
    s.draw();
    s.press(focus(false));
    EXPECT_EQ(work(s, 60'000), "done");
}

TEST(terminals_are_told_in_a_way_that_they_know) {
    const std::string message = "\x1b]9;Proteus has finished\x1b\\";
    struct Case {
        TerminalNames names;
        bool follows_status;
        std::string expected;
    };
    const std::vector<Case> cases = {
        {{"xterm-256color", "", false}, false, "\a"},
        {{"xterm-256color", "Apple_Terminal", false}, false, "\a"},
        {{"xterm-256color", "vscode", false}, false, "\a"},
        {{"xterm-256color", "iTerm.app", false}, false, message},
        {{"xterm-256color", "WezTerm", false}, false, message},
        {{"xterm-ghostty", "ghostty", false}, false, message},
        {{"xterm-ghostty", "", false}, false, message},  // over SSH
        {{"xterm-kitty", "", false}, false, message},
        {{"foot", "", false}, false, message},
        {{"xterm-256color", "rex", false}, false, ""},  // it tells the user itself
        {{"xterm-256color", "", false}, true, ""},
        {{"tmux-256color", "WezTerm", true}, false, "\a"},  // the only thing that tmux passes on
        {{"screen", "rex", true}, true, "\a"},
    };
    for (const auto& [names, follows_status, expected] : cases) {
        CHECK_CASE(notification(notify_by(names, follows_status), "Proteus has finished") == expected, names.term + " " + names.program);
    }
    EXPECT_EQ(notification(NotifyBy::Message, "a\x1b\\b\x07\xC2\x9C" "c\xFF"), "\x1b]9;a\\bc\xEF\xBF\xBD\x1b\\");

    // What they say about themselves: whether the mode for focus reports is on, and whether they know OSC 7501
    const auto probed = [](std::string_view reply) {
        TerminalCapabilities caps;
        parse_terminal_probe_response(reply, caps);
        return std::string(caps.reports_focus ? "focus " : "") + (caps.follows_status ? "status" : "");
    };
    EXPECT_EQ(probed("\x1b[?1004;1$y\x1b]7501;?:states=idle,working\x1b\\\x1b[?62;22c"), "focus status");
    EXPECT_EQ(probed("\x1b]7501;?\x07\x1b[?62c"), "status");
    for (const char* no : {"\x1b[?1004;0$y\x1b[?62c", "\x1b[?1004;2$y", "\x1b[?1004;4$y", "\x1b[?62c"}) EXPECT_EQ(probed(no), "");

    std::vector<InputEvent> events;
    InputParser{}.feed("a\x1b[Ib\x1b[O\x1b[1;2A", events);
    std::string got;
    for (const auto& ev : events) {
        got += ev.kind == InputEvent::Kind::Focus ? (ev.focused ? "(here)" : "(elsewhere)") : ev.key == KeyCode::Up ? "(up)" : ev.text;
    }
    EXPECT_EQ(got, "a(here)b(elsewhere)(up)");
}

TEST(the_answer_of_a_provider_opens_on_the_whole_screen) {
    const std::string body = R"({"error":{"message":"THE ANSWER"}})";
    ScriptedServer server([&](const std::string&, const std::string&) {
        return "HTTP/1.1 400 Bad Request\r\nContent-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
    });
    AgentRig rig("proteus_details", server.url());
    auto agent = rig.agent();
    TuiContext ctx;
    ctx.agent = agent.get();
    TestScreen s(ctx);
    s.draw();
    s.press(typed("Go."));
    s.press(KeyCode::Enter);
    for (int i = 0; i < 6000 && s.row_with("The provider's answer") < 0; ++i) {
        usleep(5000);
        s.app.handle_waiting_events_for_test();
        s.draw();
    }
    EXPECT_TRUE(!s.shows("{\"error\""));
    s.press(KeyCode::Up, kModShift);
    s.press(KeyCode::Enter);
    EXPECT_TRUE(s.app.has_row_view() && s.row(0).find("The provider's answer") != std::string::npos && s.shows("{\"error\""));
}
