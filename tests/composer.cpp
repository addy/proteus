// The composer: what the keys do to a prompt that is being written, and to the prompts before it.
#include "mock_model.hpp"
#include "support.hpp"

#include "core/agent_loop.hpp"
#include "core/process_util.hpp"
#include "core/program.hpp"
#include "core/replay.hpp"
#include "tui/editor.hpp"
#include "tui/terminal.hpp"
#include "tui/tui_app.hpp"

#include "sqlite3.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

using proteus::tui::CellBuffer;
using proteus::tui::InputEvent;
using proteus::tui::InputParser;
using proteus::tui::KeyCode;
using proteus::tui::TranscriptItem;
using proteus::tui::TuiApp;
using proteus::tui::TuiContext;

// An interface without a terminal. It gets keys, and its screen is read as text.
struct Keyboard {
    int64_t now = 1000000;
    std::unique_ptr<TuiApp> app;

    explicit Keyboard(TuiContext ctx = {}) : app(std::make_unique<TuiApp>(std::move(ctx))) {
        app->set_clock_for_test([this] { return now; });
    }

    // These return false when the program ends.
    bool press(KeyCode key, uint8_t mods = 0, std::string text = "") {
        InputEvent ev;
        ev.kind = InputEvent::Kind::Key;
        ev.key = key;
        ev.mods = mods;
        ev.text = std::move(text);
        return app->handle_event(ev);
    }
    bool ctrl(char c) { return press(KeyCode::Char, proteus::tui::kModCtrl, std::string(1, c)); }
    void type(std::string_view text) {
        for (const auto& g : proteus::tui::split_graphemes(text)) (void)press(KeyCode::Char, 0, std::string(g.bytes));
    }
    void paste(std::string text) {
        InputEvent ev;
        ev.kind = InputEvent::Kind::Paste;
        ev.text = std::move(text);
        (void)app->handle_event(ev);
    }
    void send(std::string_view text) {
        type(text);
        (void)press(KeyCode::Enter);
    }

    const std::string& text() const { return app->composer_text(); }
    std::string screen(int cols = 100, int rows = 30) {
        CellBuffer buf(cols, rows);
        app->render_frame(buf, cols, rows);
        std::string out;
        for (int y = 0; y < rows; ++y) out += buffer_row_text(buf, y) + "\n";
        return out;
    }
    bool shows(std::string_view what) { return screen().find(what) != std::string::npos; }

    // Waits up to 30 seconds for something that a turn does in the background.
    bool wait_until(const std::function<bool()>& done) {
        for (int i = 0; i < 1500; ++i) {
            app->handle_waiting_events_for_test();
            if (done()) return true;
            usleep(20000);
        }
        return false;
    }
};

TuiContext context_of(AgentRig& rig, proteus::AgentLoop& agent) {
    TuiContext ctx;
    ctx.agent = &agent;
    ctx.overlay = &rig.overlay;
    ctx.permissions = &rig.perms;
    return ctx;
}

// A model whose replies wait until the test lets them go.
struct SlowModel {
    std::vector<std::string> replies;
    std::atomic<size_t> asked{0}, allowed{0};
    ScriptedServer server;  // last, because its thread uses the others

    explicit SlowModel(std::vector<std::string> script)
        : replies(std::move(script)), server([this](const std::string&, const std::string&) {
              const size_t i = asked.fetch_add(1);
              while (allowed.load() <= i) usleep(5000);
              return i < replies.size() ? replies[i] : chat_text("The script is over.");
          }) {}
    ~SlowModel() { allowed.store(SIZE_MAX); }
    void answer(size_t count = 1) { allowed.fetch_add(count); }
};

// Sends a prompt and waits until the model has it, so that everything after it is for a later step.
void begin(Keyboard& kb, const SlowModel& model, std::string_view prompt = "look around") {
    kb.send(prompt);
    EXPECT_TRUE(kb.wait_until([&] { return model.asked == 1; }));
}

TEST(composer_keeps_a_draft) {
    Keyboard kb;
    kb.send("first");
    kb.send("second");
    kb.type("half a draft");
    (void)kb.press(KeyCode::Up);
    EXPECT_EQ(kb.text(), std::string("second"));
    (void)kb.press(KeyCode::Up);
    EXPECT_EQ(kb.text(), std::string("first"));
    (void)kb.press(KeyCode::Up);  // there is nothing older
    EXPECT_EQ(kb.text(), std::string("first"));
    (void)kb.press(KeyCode::Down);
    (void)kb.press(KeyCode::Down);
    EXPECT_EQ(kb.text(), std::string("half a draft"));
    (void)kb.press(KeyCode::Down);  // and nothing newer
    EXPECT_EQ(kb.text(), std::string("half a draft"));

    // So does a change to an older prompt.
    (void)kb.press(KeyCode::Up);
    (void)kb.press(KeyCode::Up);
    kb.type(", but better");
    (void)kb.press(KeyCode::Down);
    EXPECT_EQ(kb.text(), std::string("second"));
    (void)kb.press(KeyCode::Up);
    EXPECT_EQ(kb.text(), std::string("first, but better"));

    // Sending an older prompt keeps the draft too, right before it.
    (void)kb.press(KeyCode::Enter);
    EXPECT_EQ(kb.text(), std::string());
    (void)kb.press(KeyCode::Up);
    EXPECT_EQ(kb.text(), std::string("first, but better"));
    (void)kb.press(KeyCode::Up);
    EXPECT_EQ(kb.text(), std::string("half a draft"));
    // What was sent is still there as it was.
    (void)kb.press(KeyCode::Up);
    EXPECT_EQ(kb.text(), std::string("second"));
    (void)kb.press(KeyCode::Up);
    EXPECT_EQ(kb.text(), std::string("first"));
}

TEST(ctrl_c_clears_the_composer) {
    Keyboard kb;
    kb.send("sent before");
    kb.type("a long thought");
    proteus::ImageAttachment image;
    image.mime_type = "image/png";
    image.base64_data = "AAAA";
    image.byte_size = 3;
    kb.app->attach_image(image);
    EXPECT_TRUE(kb.ctrl('c'));
    EXPECT_EQ(kb.text(), std::string());
    EXPECT_EQ(kb.app->pending_image_count(), static_cast<size_t>(0));
    kb.now += 5000;

    (void)kb.press(KeyCode::Up);
    EXPECT_EQ(kb.text(), std::string("a long thought"));
    EXPECT_EQ(kb.app->pending_image_count(), static_cast<size_t>(1));
    (void)kb.press(KeyCode::Up);
    EXPECT_EQ(kb.text(), std::string("sent before"));
    EXPECT_EQ(kb.app->pending_image_count(), static_cast<size_t>(0));
}

TEST(leaving_takes_two_ctrl_c) {
    const std::string hint = "Ctrl+C again to leave";
    {
        Keyboard kb;
        EXPECT_TRUE(!kb.shows(hint));
        EXPECT_TRUE(kb.ctrl('c'));
        EXPECT_TRUE(kb.shows(hint));
        // After 2 seconds it starts over.
        kb.now += 2001;
        EXPECT_TRUE(!kb.shows(hint));
        EXPECT_TRUE(kb.ctrl('c'));
        kb.now += 2000;
        EXPECT_TRUE(kb.shows(hint));
        EXPECT_TRUE(!kb.ctrl('c'));
    }
    {   // Any other key means that the user goes on.
        Keyboard kb;
        EXPECT_TRUE(kb.ctrl('c'));
        kb.type("x");
        EXPECT_TRUE(!kb.shows(hint));
        EXPECT_TRUE(kb.ctrl('c'));
        EXPECT_EQ(kb.text(), std::string());
        EXPECT_TRUE(!kb.ctrl('c'));
    }
    {   // Changes that wait for review would be lost.
        AgentRig rig("proteus_leave_dry_run", "http://127.0.0.1:9");
        auto agent = rig.agent();
        agent->set_dry_run(true);
        EXPECT_TRUE(agent->dry_run_overlay().set_virtual_file(rig.ws + "/new.txt", "", false, "text\n").ok());
        Keyboard kb(context_of(rig, *agent));
        kb.type("/dry-run diff");
        (void)kb.press(KeyCode::Enter);
        EXPECT_TRUE(kb.app->has_dry_run_dock());
        EXPECT_TRUE(kb.ctrl('c'));
        EXPECT_TRUE(kb.shows(hint));
        EXPECT_TRUE(agent->dry_run_overlay().has_changes());
        kb.now += 2001;
        EXPECT_TRUE(kb.ctrl('c'));
        EXPECT_TRUE(!kb.ctrl('c'));
    }
}

TEST(unsent_prompts_come_back_before_the_draft) {
    SlowModel model({"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"});
    AgentRig rig("proteus_unsent_prompts", model.server.url());
    auto agent = rig.agent();
    Keyboard kb(context_of(rig, *agent));
    begin(kb, model, "the turn that fails");
    kb.send("second");
    kb.send("third");
    kb.type("a draft");
    model.answer();
    EXPECT_TRUE(kb.wait_until([&] { return kb.app->queued_count() == 0; }));
    EXPECT_EQ(kb.text(), std::string("second\n\nthird\n\na draft"));
    kb.type("!");  // the cursor is still behind the draft
    EXPECT_TRUE(kb.text().ends_with("a draft!"));
}

TEST(no_key_of_the_composer_answers_a_question) {
    using namespace proteus::tui;
    proteus::PermissionRequest question;
    question.tool_name = "shell";
    question.target = "make";
    const struct {
        const char* name;
        KeyCode key;
        uint8_t mods;
        const char* text;
    } cases[] = {
        {"a letter", KeyCode::Char, 0, "x"},      {"Backspace", KeyCode::Backspace, 0, ""},
        {"Delete", KeyCode::Delete, 0, ""},       {"Left", KeyCode::Left, 0, ""},
        {"Right", KeyCode::Right, 0, ""},         {"Home", KeyCode::Home, 0, ""},
        {"End", KeyCode::End, 0, ""},             {"Up", KeyCode::Up, 0, ""},
        {"Down", KeyCode::Down, 0, ""},           {"Shift+Enter", KeyCode::Enter, kModShift, ""},
        {"Ctrl+J", KeyCode::Char, kModCtrl, "j"}, {"Ctrl+U", KeyCode::Char, kModCtrl, "u"},
        {"Ctrl+W", KeyCode::Char, kModCtrl, "w"},
    };
    for (const auto& c : cases) {
        Keyboard kb;
        kb.paste("one\ntwo\nthree");
        kb.now += 5000;
        (void)kb.press(c.key, c.mods, c.text);
        kb.now += 100;
        kb.app->open_permission_question(question);
        kb.now += 300;
        (void)kb.press(KeyCode::Char, 0, "y");
        CHECK_CASE(kb.app->has_permission_dock() && kb.text().find('y') != std::string::npos,
                   std::string("typing goes on after ") + c.name);
    }
}

TEST(ctrl_u_clears_one_line) {
    Keyboard kb;
    kb.paste("one\ntwo\nthree");
    (void)kb.press(KeyCode::Up);
    (void)kb.ctrl('u');
    EXPECT_EQ(kb.text(), std::string("one\n\nthree"));
    kb.type("2");
    EXPECT_EQ(kb.text(), std::string("one\n2\nthree"));
}

// What the parser makes of the bytes of a terminal, one word per key.
std::string keys_of(std::string_view bytes) {
    InputParser parser;
    std::vector<InputEvent> events;
    parser.feed(bytes, events);
    std::string out;
    for (const auto& ev : events) {
        if (!out.empty()) out += ' ';
        if (ev.kind == InputEvent::Kind::Paste) {
            out += "paste:" + ev.text;
            continue;
        }
        if (ev.mods & proteus::tui::kModCtrl) out += "ctrl+";
        if (ev.mods & proteus::tui::kModAlt) out += "alt+";
        if (ev.mods & proteus::tui::kModShift) out += "shift+";
        out += ev.key == KeyCode::Enter       ? "enter"
               : ev.key == KeyCode::Char      ? ev.text
               : ev.key == KeyCode::Backspace ? "backspace"
               : ev.key == KeyCode::Left      ? "left"
               : ev.key == KeyCode::Right     ? "right"
               : ev.key == KeyCode::Escape    ? "esc"
                                              : "other";
    }
    return out;
}

TEST(ctrl_j_is_not_enter) {
    // Most terminals send a line feed for Ctrl+J, and some for Ctrl+Enter.
    EXPECT_EQ(keys_of("a\rb"), std::string("a enter b"));
    EXPECT_EQ(keys_of("a\nb"), std::string("a ctrl+j b"));
    // As a terminal with Kitty's protocol sends them.
    EXPECT_EQ(keys_of("\x1b[106;5u"), std::string("ctrl+j"));
    EXPECT_EQ(keys_of("\x1b[13;2u\x1b[13;5u"), std::string("shift+enter ctrl+enter"));
    EXPECT_EQ(keys_of("\x1b\r"), std::string("alt+enter"));
    EXPECT_EQ(keys_of("\x1b\n"), std::string("alt+enter"));
    // A terminal that ends lines with both sends one Enter.
    EXPECT_EQ(keys_of("a\r\nb"), std::string("a enter b"));
    EXPECT_EQ(keys_of("\x1b[200~a\nb\x1b[201~"), std::string("paste:a\nb"));
}

TEST(new_lines_in_every_terminal) {
    Keyboard kb;
    kb.type("one");
    (void)kb.ctrl('j');
    kb.type("two\\");
    (void)kb.press(KeyCode::Enter);
    kb.type("three");
    EXPECT_EQ(kb.text(), std::string("one\ntwo\nthree"));

    // It works in the middle of the text too, and only for the character before the cursor.
    kb.type("\\x");
    (void)kb.press(KeyCode::Left);
    (void)kb.press(KeyCode::Enter);
    EXPECT_EQ(kb.text(), std::string("one\ntwo\nthree\nx"));

    // Two of them are a backslash that belongs to the text.
    (void)kb.press(KeyCode::End);
    kb.type(" C:\\\\");
    (void)kb.press(KeyCode::Enter);
    EXPECT_EQ(kb.text(), std::string());
    EXPECT_EQ(kb.app->items().back().text, std::string("one\ntwo\nthree\nx C:\\\\"));

    for (const uint8_t mods : {proteus::tui::kModShift, proteus::tui::kModAlt, proteus::tui::kModCtrl}) {
        Keyboard other;
        other.type("a");
        (void)other.press(KeyCode::Enter, mods);
        other.type("b");
        EXPECT_EQ(other.text(), std::string("a\nb"));
    }

    Keyboard fresh;
    EXPECT_TRUE(fresh.shows("Ctrl+J newline"));
}

// In a command, a backslash at the end of a line is for the shell, if that joins lines with it.
TEST(a_backslash_joins_the_lines_of_a_command) {
    const std::pair<const char*, bool> shells[] = {{"/bin/sh", true},     {"bash", true},  {"zsh", true},  {"fish", true}, {"gash", true},
                                                   {"powershell", false}, {"pwsh", false}, {"cmd", false}, {"nu", false}};
    for (const auto& [shell, joins] : shells) {
        AgentRig rig("proteus_backslash", "http://127.0.0.1:9");
        rig.cfg.shell = shell;
        auto agent = rig.agent();
        Keyboard kb(context_of(rig, *agent));
        for (const char* first : {"!git log \\", "git log \\"}) {
            kb.type(first);
            (void)kb.press(KeyCode::Enter);
            kb.type("--oneline");
            const bool stays = joins && first[0] == '!';
            CHECK_CASE(kb.text() == std::string(first).substr(0, std::string(first).size() - (stays ? 0 : 1)) + "\n--oneline",
                       std::string(shell) + ": " + kb.text());
            (void)kb.ctrl('c');
        }
    }
}

// What Enter does with a text: "sent", "run" or "stays".
std::string fate_of(std::string_view text) {
    Keyboard kb;
    kb.send(text);
    if (kb.text() == text) return "stays";
    const auto& items = kb.app->items();
    return !items.empty() && items.back().kind == TranscriptItem::Kind::User ? "sent" : "run";
}

TEST(enter_runs_the_command_that_was_typed) {
    Keyboard kb;
    kb.send("/mode");
    EXPECT_TRUE(kb.shows("Approval Mode"));
    EXPECT_EQ(kb.text(), std::string());

    for (const char* text : {"/mode", "/bg", "/effort high", "/compact keep the\nerror messages"}) {
        CHECK_CASE(fate_of(text) == "run", text);
    }
    Keyboard leaving;
    leaving.type("/quit");
    EXPECT_TRUE(!leaving.press(KeyCode::Enter));

    // A suggestion that the user has chosen wins over what was typed.
    Keyboard other;
    other.type("/mode");
    (void)other.press(KeyCode::Down);
    (void)other.press(KeyCode::Enter);
    EXPECT_EQ(other.text(), std::string("/model "));

    // The cursor can be anywhere in the command.
    Keyboard inside;
    inside.type("/mode ask");
    for (int i = 0; i < 6; ++i) (void)inside.press(KeyCode::Left);
    (void)inside.press(KeyCode::Enter);
    EXPECT_EQ(inside.text(), std::string());
}

TEST(what_is_no_command_is_sent) {
    for (const char* text : {
             "/usr/bin/env python can't be found",
             "/etc/hosts",
             "/tmp is full",
             "/model: what does it do?",
             "/* a comment */",
             "// another one",
             "/login fails since yesterday",
             " /modle",
             " /exit doesn't work",
             " /new idea for the parser",
             " /exit",
         }) {
        CHECK_CASE(fate_of(text) == "sent", text);
    }
}

// The space in front makes a prompt of it, so it comes back with the space.
TEST(what_was_sent_as_text_comes_back_as_text) {
    for (const std::string text : {" /exit doesn't work", " /modle", " !important"}) {
        Keyboard kb;
        kb.send(text);
        (void)kb.press(KeyCode::Up);
        CHECK_CASE(kb.text() == text, text + " came back as " + kb.text());
        CHECK_CASE(kb.press(KeyCode::Enter), text + ": Enter has ended the program");
        const auto& items = kb.app->items();
        CHECK_CASE(items.size() == 2 && items[0].text == text.substr(1) && items[1].text == text.substr(1), text);
    }
}

TEST(a_mistyped_command_stays_in_the_composer) {
    const struct {
        const char* text;
        const char* hint;
    } cases[] = {
        {"/modle gpt-5", "Did you mean /model?"},  {"/efort high", "Did you mean /effort?"},
        {"/onfail bg_1 fix", "Did you mean /on-fail?"}, {"/modle", "Start with a space to send it"},
        {"/permission remove 2", "Did you mean /permissions?"}, {"/login", "Ctrl+P lists them all"},
    };
    for (const auto& c : cases) {
        Keyboard kb;
        kb.send(c.text);
        CHECK_CASE(kb.text() == c.text && kb.app->items().empty() && kb.shows(c.hint), c.text);
        kb.type("x");
        CHECK_CASE(!kb.shows(c.hint), std::string("the hint goes away: ") + c.text);
    }
}

TEST(suggestions_that_begin_with_the_text_come_first) {
    Keyboard kb;
    kb.type("/on");
    (void)kb.press(KeyCode::Enter);
    EXPECT_EQ(kb.text(), std::string("/on-fail "));

    // However far down the choice is, it can be seen.
    Keyboard all;
    all.type("/");
    for (int i = 0; i < 12; ++i) (void)all.press(KeyCode::Down);
    const std::string screen = all.screen();
    (void)all.press(KeyCode::Enter);
    EXPECT_TRUE(all.text().size() > 2);
    EXPECT_TRUE(screen.find(all.text()) != std::string::npos);

    // Typing on begins at the first one again.
    Keyboard again;
    again.type("/mo");
    (void)again.press(KeyCode::Down);
    again.type("d");
    (void)again.press(KeyCode::Enter);
    EXPECT_EQ(again.text(), std::string("/model "));
}

TEST(commands_leave_attached_images) {
    proteus::ImageAttachment image;
    image.label = "Image #1 · a.png";
    image.byte_size = 100;
    Keyboard kb;
    kb.app->attach_image(image);
    kb.send("/effort high");
    EXPECT_EQ(kb.text(), std::string());
    EXPECT_EQ(kb.app->pending_image_count(), size_t{1});
    kb.send("/image clear");
    EXPECT_EQ(kb.app->pending_image_count(), size_t{0});
    EXPECT_TRUE(kb.shows("Cleared 1 pending image"));
}

TEST(clear_says_that_the_conversation_goes_on) {
    Keyboard kb;
    kb.send("hello");
    kb.send("/clear");
    EXPECT_TRUE(!kb.shows("hello"));
    EXPECT_TRUE(kb.shows("The conversation goes on"));
    EXPECT_TRUE(kb.shows("/new"));
}

TEST(long_lines_wrap) {
    std::string mixed = "a\tb\tc  two  spaces  " + std::string(90, 'x') + " end\n\n";
    mixed += "👩‍👩‍👧 a family, an e\xcc\x81 of two parts\nand the last line   ";
    const std::string texts[] = {
        "The quick brown fox jumps over the lazy dog, and then the line goes on until it is much longer than "
        "the screen is wide.",
        "漢字かな交じり文は単語の間に空白がないので、どこでも折り返せる。それでも一文字も失われてはいけない。",
        mixed,
    };
    for (const int cols : {24, 37, 61}) {
        for (const std::string& text : texts) {
            // Wherever the cursor is, it stands on the character that comes next.
            Keyboard kb;
            kb.paste(text);
            const auto characters = proteus::tui::split_graphemes(text);
            CellBuffer screen;
            int wrong = 0;
            for (size_t i = characters.size() + 1; i-- > 0;) {
                kb.app->render_frame(screen, cols, 60);
                const std::string next = i < characters.size() ? std::string(characters[i].bytes) : "\n";
                const std::string& cell = screen.at(screen.cursor_x(), screen.cursor_y()).text;
                const bool blank = next == " " || next == "\t" || next == "\n";
                if (!screen.cursor_visible() || cell != (blank ? " " : next)) ++wrong;
                (void)kb.press(KeyCode::Left);
            }
            CHECK_CASE(wrong == 0, std::to_string(cols) + " columns, " + std::to_string(wrong) + " wrong: " + text);
        }
    }

    // Words stay whole.
    Keyboard kb;
    kb.paste(texts[0]);
    const std::string screen = kb.screen(37, 30);
    size_t at = 0;
    while (at < texts[0].size()) {
        const size_t end = std::min(texts[0].find(' ', at), texts[0].size());
        CHECK_CASE(screen.find(texts[0].substr(at, end - at)) != std::string::npos, texts[0].substr(at, end - at));
        at = end + 1;
    }
}

TEST(the_composer_grows_to_a_third_of_the_screen) {
    std::string text = "item 1";
    for (int i = 2; i <= 40; ++i) text += "\nitem " + std::to_string(i);
    const auto items_on = [](const std::string& screen) {
        size_t count = 0;
        for (size_t at = screen.find("item "); at != std::string::npos; at = screen.find("item ", at + 1)) ++count;
        return count;
    };
    Keyboard kb;
    kb.paste(text);
    EXPECT_EQ(items_on(kb.screen(100, 60)), size_t{18});
    std::string screen = kb.screen(100, 30);
    EXPECT_EQ(items_on(screen), size_t{8});
    EXPECT_TRUE(screen.find("↑ 32 more rows") != std::string::npos);
    EXPECT_TRUE(screen.find("item 40") != std::string::npos);

    // It scrolls only when the cursor would leave it.
    for (int i = 0; i < 7; ++i) (void)kb.press(KeyCode::Up);
    screen = kb.screen(100, 30);
    EXPECT_TRUE(screen.find("item 33") != std::string::npos && screen.find("item 40") != std::string::npos);
    (void)kb.press(KeyCode::Up);
    screen = kb.screen(100, 30);
    EXPECT_TRUE(screen.find("item 32") != std::string::npos && screen.find("item 40") == std::string::npos);
    EXPECT_TRUE(screen.find("↑ 31 more rows") != std::string::npos);
    EXPECT_TRUE(screen.find("↓ 1 more row ") != std::string::npos);
    EXPECT_EQ(items_on(kb.screen(100, 12)), size_t{2});
}

TEST(up_and_down_move_by_row) {
    // Seven words to a row.
    std::string text;
    for (int i = 101; i <= 121; ++i) text += "w" + std::to_string(i) + (i < 121 ? " " : "");
    Keyboard kb;
    kb.send("older");
    kb.send(text);
    kb.paste(text);
    CellBuffer before, after;
    kb.app->render_frame(before, 40, 40);
    (void)kb.press(KeyCode::Up);
    kb.app->render_frame(after, 40, 40);
    EXPECT_EQ(after.cursor_x(), before.cursor_x());
    EXPECT_EQ(after.cursor_y(), before.cursor_y() - 1);
    kb.type("|");
    EXPECT_TRUE(kb.text().find("w114|") != std::string::npos);
    (void)kb.press(KeyCode::Backspace);

    // The history begins above the first row. While nothing else is pressed, each key is one prompt.
    (void)kb.press(KeyCode::Up);
    kb.type("|");
    EXPECT_TRUE(kb.text().find("w107|") != std::string::npos);
    (void)kb.press(KeyCode::Up);
    EXPECT_EQ(kb.text(), text);
    (void)kb.press(KeyCode::Up);
    EXPECT_EQ(kb.text(), std::string("older"));
    (void)kb.press(KeyCode::Down);
    EXPECT_EQ(kb.text(), text);
    (void)kb.press(KeyCode::Left);
    (void)kb.press(KeyCode::Up);
    EXPECT_EQ(kb.text(), text);
    (void)kb.press(KeyCode::Down);
    (void)kb.press(KeyCode::Down);
    EXPECT_TRUE(kb.text().find("w107|") != std::string::npos);

    // A short row in between doesn't change the column.
    Keyboard rows;
    rows.paste("0123456789\nab\n0123456789");
    (void)rows.press(KeyCode::Up);
    (void)rows.press(KeyCode::Up);
    rows.type("!");
    EXPECT_EQ(rows.text(), std::string("0123456789!\nab\n0123456789"));
}

// Up and Down go through the rows of a draft. Suggestions for a word on the way would take the next keys, and Enter.
TEST(up_and_down_open_no_suggestions) {
    AgentRig rig("proteus_rows_suggestions", "http://127.0.0.1:9");
    write_file_str(rig.ws + "/plan.txt", "1.");
    auto agent = rig.agent();
    Keyboard kb(context_of(rig, *agent));
    kb.type("older");
    (void)kb.ctrl('c');
    kb.paste("look at @plan\nmore of it");
    (void)kb.press(KeyCode::Up);  // into the "@plan"
    EXPECT_TRUE(!kb.shows("plan.txt"));
    (void)kb.press(KeyCode::Up);
    EXPECT_EQ(kb.text(), std::string("older"));
    // Other keys still open them.
    (void)kb.press(KeyCode::Down);
    (void)kb.press(KeyCode::Up);
    (void)kb.press(KeyCode::Down);
    kb.type(" @pl");
    (void)kb.press(KeyCode::Tab);
    EXPECT_EQ(kb.text(), std::string("look at @plan\nmore of it @plan.txt "));
}

TEST(keys_that_move_or_delete_by_word) {
    EXPECT_EQ(keys_of("\x1b[1;5D\x1b[1;5C"), std::string("ctrl+left ctrl+right"));
    EXPECT_EQ(keys_of("\x1b" "b\x1b" "f"), std::string("alt+b alt+f"));  // Option and an arrow on a Mac
    EXPECT_EQ(keys_of("\x1b\x7f"), std::string("alt+backspace"));
    EXPECT_EQ(keys_of("\x1b[127;5u"), std::string("ctrl+backspace"));

    using proteus::tui::kModAlt;
    using proteus::tui::kModCtrl;
    Keyboard kb;
    kb.type("fix src/a_b.cpp,  grün");
    const auto marked = [&] {
        kb.type("|");
        const std::string text = kb.text();
        (void)kb.press(KeyCode::Backspace);
        return text;
    };
    for (const char* expected : {"fix src/a_b.cpp,  |grün", "fix src/a_b.|cpp,  grün", "fix src/|a_b.cpp,  grün",
                                 "fix |src/a_b.cpp,  grün", "|fix src/a_b.cpp,  grün", "|fix src/a_b.cpp,  grün"}) {
        (void)kb.press(KeyCode::Left, kModCtrl);
        EXPECT_EQ(marked(), std::string(expected));
    }
    for (const char* expected : {"fix| src/a_b.cpp,  grün", "fix src|/a_b.cpp,  grün", "fix src/a_b|.cpp,  grün"}) {
        (void)kb.press(KeyCode::Right, kModAlt);
        EXPECT_EQ(marked(), std::string(expected));
    }
    (void)kb.press(KeyCode::Char, kModAlt, "f");
    (void)kb.press(KeyCode::Char, kModAlt, "f");
    EXPECT_EQ(marked(), std::string("fix src/a_b.cpp,  grün|"));
    (void)kb.press(KeyCode::Char, kModAlt, "b");
    EXPECT_EQ(marked(), std::string("fix src/a_b.cpp,  |grün"));
    (void)kb.press(KeyCode::End);
    for (const uint8_t mods : {kModAlt, kModCtrl}) (void)kb.press(KeyCode::Backspace, mods);
    EXPECT_EQ(kb.text(), std::string("fix "));
}

std::string look_around() { return chat_tools({{"c1", "glob", R"({"pattern":"*"})"}}); }

bool contains(const std::string& text, const std::string& part) { return text.find(part) != std::string::npos; }

// The transcript in one line, such as "you: go | glob | Done.".
std::string transcript_of(const TuiApp& app) {
    std::string out;
    for (const TranscriptItem& it : app.items()) {
        std::string item = it.kind == TranscriptItem::Kind::User       ? "you: " + it.text
                           : it.kind == TranscriptItem::Kind::ToolCard ? it.tool_name
                           : it.kind == TranscriptItem::Kind::Notice   ? "(" + it.text + ")"
                                                                       : it.text;
        if (!item.empty()) out += (out.empty() ? "" : " | ") + item;
    }
    return out;
}

std::string last_item(const Keyboard& kb) { return kb.app->items().empty() ? "" : kb.app->items().back().text; }

TEST(a_message_during_a_turn_goes_with_the_next_step) {
    SlowModel model({look_around(), chat_text("Bonjour."), chat_text("Adieu.")});
    AgentRig rig("proteus_next_step", model.server.url());
    auto agent = rig.agent();
    Keyboard kb(context_of(rig, *agent));
    begin(kb, model);
    kb.send("answer in French");
    kb.send("and be brief");
    EXPECT_EQ(kb.app->queued_count(), size_t{2});
    EXPECT_EQ(kb.text(), std::string());
    EXPECT_TRUE(kb.shows("Waiting (2): answer in French"));
    EXPECT_EQ(transcript_of(*kb.app), std::string("you: look around"));

    model.answer();
    const std::string joined = "answer in French\n\nand be brief";
    EXPECT_TRUE(kb.wait_until([&] { return last_item(kb) == joined; }));
    EXPECT_EQ(transcript_of(*kb.app), "you: look around | glob | you: " + joined);
    EXPECT_TRUE(!kb.shows("Waiting"));

    // The last step is over with the answer. What comes after it starts the next turn.
    kb.send("thanks");
    EXPECT_TRUE(kb.shows("Waiting: thanks"));
    model.answer(2);
    EXPECT_TRUE(kb.wait_until([&] { return last_item(kb) == "Adieu."; }));
    EXPECT_EQ(transcript_of(*kb.app), "you: look around | glob | you: " + joined + " | Bonjour. | you: thanks | Adieu.");
    EXPECT_TRUE(!contains(model.server.body(0), "French"));
    EXPECT_TRUE(contains(model.server.body(1), "French") && !contains(model.server.body(1), "thanks"));
    EXPECT_EQ(model.server.count(), size_t{3});

    // It looks the same after a restart.
    EXPECT_TRUE(kb.wait_until([&] { return kb.shows("Ask Proteus"); }));  // the turn is over, and saved
    const std::string before = transcript_of(*kb.app);
    kb.app->sync_from_session();
    EXPECT_EQ(transcript_of(*kb.app), before);
}

// The suggestions belong to the draft, and that has moved.
TEST(suggestions_leave_a_message_that_comes_back_alone) {
    const std::pair<std::string, std::string> cases[] = {{"/mod", "second\n\n/mod"},
                                                         {"look at @pl", "second\n\nlook at @plan.txt "}};
    for (const auto& [draft, after_tab] : cases) {
        SlowModel model({"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"});
        AgentRig rig("proteus_moved_suggestions", model.server.url());
        write_file_str(rig.ws + "/plan.txt", "1.");
        auto agent = rig.agent();
        Keyboard kb(context_of(rig, *agent));
        begin(kb, model, "the turn that fails");
        kb.send("second");
        kb.type(draft);
        model.answer();
        EXPECT_TRUE(kb.wait_until([&] { return kb.app->queued_count() == 0; }));
        (void)kb.press(KeyCode::Tab);
        CHECK_CASE(kb.text() == after_tab, kb.text());
    }
}

TEST(esc_takes_waiting_messages_back) {
    SlowModel model({look_around(), chat_text("Done.")});
    AgentRig rig("proteus_take_back", model.server.url());
    auto agent = rig.agent();
    Keyboard kb(context_of(rig, *agent));
    begin(kb, model);
    kb.send("in French");
    kb.send("and brief");
    // Up takes only the newest, to change it.
    (void)kb.press(KeyCode::Up);
    EXPECT_EQ(kb.text(), std::string("and brief"));
    EXPECT_EQ(kb.app->queued_count(), size_t{1});
    (void)kb.press(KeyCode::Enter);
    kb.type("a draft");
    (void)kb.press(KeyCode::Escape);
    EXPECT_EQ(kb.text(), std::string("in French\n\nand brief\n\na draft"));
    EXPECT_EQ(kb.app->queued_count(), size_t{0});
    EXPECT_TRUE(!kb.shows("Waiting"));
    model.answer(2);
    EXPECT_TRUE(kb.wait_until([&] { return last_item(kb) == "Done."; }));
    EXPECT_EQ(transcript_of(*kb.app), std::string("you: look around | glob | Done."));
    EXPECT_TRUE(!contains(model.server.body(1), "in French"));

    // The next Esc stops the turn, and that needs no pause between the two.
    SlowModel other({look_around()});
    AgentRig other_rig("proteus_take_back", other.server.url());
    auto other_agent = other_rig.agent();
    Keyboard stop(context_of(other_rig, *other_agent));
    begin(stop, other);
    stop.send("in French");
    EXPECT_TRUE(stop.shows("Waiting: in French"));
    (void)stop.press(KeyCode::Escape);
    EXPECT_TRUE(!stop.shows("Waiting"));
    (void)stop.press(KeyCode::Escape);
    EXPECT_TRUE(stop.wait_until([&] { return stop.shows("Turn cancelled."); }));
    EXPECT_EQ(stop.text(), std::string("in French"));
}

TEST(an_esc_that_comes_too_late_stops_nothing) {
    const struct {
        const char* name;
        int64_t later;  // the time between the frame without the message and Esc, or -1 if there is no such frame
        int presses;
        bool stops;
    } cases[] = {
        {"before the next frame", -1, 1, false},
        {"soon after it", 300, 1, false},
        {"twice", 300, 2, true},
        {"much later", 2000, 1, true},
    };
    for (const auto& c : cases) {
        SlowModel model({look_around(), chat_text("Done.")});
        AgentRig rig("proteus_late_esc", model.server.url());
        auto agent = rig.agent();
        Keyboard kb(context_of(rig, *agent));
        begin(kb, model);
        kb.send("in French");
        EXPECT_TRUE(kb.shows("Waiting: in French"));
        model.answer();
        EXPECT_TRUE(kb.wait_until([&] { return kb.app->queued_count() == 0 && model.asked == 2; }));
        if (c.later >= 0) {
            EXPECT_TRUE(!kb.shows("Waiting"));
            kb.now += c.later;
        }
        for (int i = 0; i < c.presses; ++i) (void)kb.press(KeyCode::Escape);
        CHECK_CASE(kb.shows("Esc again stops the turn") == !c.stops, std::string("the hint: ") + c.name);
        model.answer();
        const bool ended = kb.wait_until([&] { return kb.shows("Turn cancelled.") || last_item(kb) == "Done."; });
        CHECK_CASE(ended && kb.shows("Turn cancelled.") == c.stops, std::string(c.name) + ": " + transcript_of(*kb.app));
        CHECK_CASE(kb.text().empty(), std::string(c.name) + ": " + kb.text());
    }
}

TEST(ctrl_s_interrupts_at_once) {
    // For what is waiting, and for a draft.
    for (const bool draft : {false, true}) {
        SlowModel model({look_around(), chat_text("Done.")});
        AgentRig rig("proteus_interrupt", model.server.url());
        auto agent = rig.agent();
        Keyboard kb(context_of(rig, *agent));
        begin(kb, model);
        if (draft) kb.type("stop that");
        else kb.send("stop that");
        (void)kb.ctrl('s');
        EXPECT_EQ(kb.text(), std::string());
        model.answer(2);
        EXPECT_TRUE(kb.wait_until([&] { return last_item(kb) == "Done."; }));
        const std::string all = transcript_of(*kb.app);
        CHECK_CASE(all.starts_with("you: look around | (") && all.ends_with(") | you: stop that | Done."), all);
        EXPECT_TRUE(contains(model.server.body(1), "stop that"));
    }
    // Without a message there is nothing to interrupt for.
    SlowModel model({chat_text("Done.")});
    AgentRig rig("proteus_interrupt", model.server.url());
    auto agent = rig.agent();
    Keyboard kb(context_of(rig, *agent));
    begin(kb, model);
    (void)kb.ctrl('s');
    model.answer();
    EXPECT_TRUE(kb.wait_until([&] { return last_item(kb) == "Done."; }));
}

// Commands and typos are no messages, so they stay in the composer. What waits still goes out.
TEST(ctrl_s_sends_no_command) {
    const std::pair<std::string, std::string> cases[] = {{"/modle gpt-5", "Did you mean /model?"}, {"/tasks", "Enter runs /tasks"}};
    for (const auto& [text, hint] : cases) {
        for (const bool waiting : {false, true}) {
            SlowModel model({look_around(), chat_text("Done.")});
            AgentRig rig("proteus_interrupt_command", model.server.url());
            auto agent = rig.agent();
            Keyboard kb(context_of(rig, *agent));
            begin(kb, model);
            if (waiting) kb.send("stop that");
            kb.type(text);
            (void)kb.ctrl('s');
            CHECK_CASE(kb.text() == text && kb.shows(hint), text + " has become " + kb.text());
            model.answer(2);
            EXPECT_TRUE(kb.wait_until([&] { return last_item(kb) == "Done."; }));
            const std::string all = transcript_of(*kb.app);
            CHECK_CASE(all == (waiting ? all.substr(0, all.find(")") + 1) + " | you: stop that | Done." : "you: look around | glob | Done."), all);
            CHECK_CASE(kb.text() == text && !contains(model.server.body(1), text), text);
        }
    }
}

TEST(messages_during_a_pause_of_the_provider) {
    const auto busy = [](int seconds) {
        return "HTTP/1.1 529 Overloaded\r\nRetry-After: " + std::to_string(seconds) + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    };
    {   // Enter: it waits for the next step, not for the next try. Esc takes it back, and the pause goes on.
        ScriptedServer server({busy(300), chat_text("Done.")});
        AgentRig rig("proteus_pause", server.url());
        auto agent = rig.agent();
        Keyboard kb(context_of(rig, *agent));
        kb.send("look around");
        EXPECT_TRUE(kb.wait_until([&] { return kb.shows("Trying again in"); }));
        kb.send("in French");
        std::string screen = kb.screen(101);
        EXPECT_TRUE(contains(screen, "Waiting: in French") && contains(screen, "Trying again in") && !contains(screen, "Esc cancels"));
        (void)kb.press(KeyCode::Escape);
        EXPECT_EQ(kb.text(), std::string("in French"));
        kb.app->handle_waiting_events_for_test();
        screen = kb.screen(102);  // another width, so that nothing comes from the cache of lines
        EXPECT_TRUE(!contains(screen, "Waiting:") && contains(screen, "Trying again in") && contains(screen, "Esc cancels"));

        // Ctrl+S doesn't wait for the end of the pause.
        (void)kb.ctrl('s');
        EXPECT_TRUE(kb.wait_until([&] { return last_item(kb) == "Done."; }));
        EXPECT_TRUE(!kb.shows("Trying again") && server.count() == 2 && contains(server.body(1), "in French"));
    }
    {   // The second Esc ends the pause, and the turn with it.
        ScriptedServer server({busy(300)});
        AgentRig rig("proteus_pause", server.url());
        auto agent = rig.agent();
        Keyboard kb(context_of(rig, *agent));
        kb.send("look around");
        EXPECT_TRUE(kb.wait_until([&] { return kb.shows("Trying again in"); }));
        kb.send("in French");
        (void)kb.press(KeyCode::Escape);
        (void)kb.press(KeyCode::Escape);
        EXPECT_TRUE(kb.wait_until([&] { return kb.shows("Turn cancelled."); }));
        EXPECT_TRUE(!kb.shows("Trying again") && server.count() == 1);
        EXPECT_EQ(kb.text(), std::string("in French"));
    }
    {   // After a pause that ends by itself, the same request goes out again. The message comes after it.
        ScriptedServer server({busy(1), look_around(), chat_text("Fini.")});
        AgentRig rig("proteus_pause", server.url());
        auto agent = rig.agent();
        Keyboard kb(context_of(rig, *agent));
        kb.send("look around");
        EXPECT_TRUE(kb.wait_until([&] { return kb.shows("Trying again"); }));
        kb.send("in French");
        EXPECT_TRUE(kb.wait_until([&] { return last_item(kb) == "Fini."; }));
        EXPECT_EQ(transcript_of(*kb.app), std::string("you: look around | glob | you: in French | Fini."));
        EXPECT_TRUE(server.body(0) == server.body(1) && contains(server.body(2), "in French"));
    }
}

TEST(a_message_during_another_job_starts_a_turn) {
    SlowModel model({chat_text("Fixed.")});
    model.answer();
    AgentRig rig("proteus_after_verify", model.server.url());
    auto agent = rig.agent();
    Keyboard kb(context_of(rig, *agent));
    kb.send("/verify");
    kb.send("fix the tests");
    EXPECT_EQ(kb.app->queued_count(), size_t{1});
    EXPECT_TRUE(kb.wait_until([&] { return last_item(kb) == "Fixed."; }));
    EXPECT_TRUE(contains(transcript_of(*kb.app), " | you: fix the tests | Fixed."));
}

TEST(a_message_after_esc_starts_the_next_turn) {
    SlowModel model({look_around(), chat_text("Done.")});
    AgentRig rig("proteus_after_esc", model.server.url());
    auto agent = rig.agent();
    Keyboard kb(context_of(rig, *agent));
    begin(kb, model);
    (void)kb.press(KeyCode::Escape);
    kb.send("something else");
    model.answer(2);
    EXPECT_TRUE(kb.wait_until([&] { return last_item(kb) == "Done."; }));
    const std::string all = transcript_of(*kb.app);
    EXPECT_TRUE(all.ends_with(" | you: something else | Done."));
    EXPECT_EQ(kb.text(), std::string());
}

TEST(a_message_that_goes_out_leaves_the_view_alone) {
    SlowModel model({look_around(), chat_text("Done.")});
    AgentRig rig("proteus_view", model.server.url());
    auto agent = rig.agent();
    Keyboard kb(context_of(rig, *agent));
    for (int i = 1; i <= 60; ++i) kb.app->add_notice("notice " + std::to_string(i));
    begin(kb, model);
    kb.send("in French");
    (void)kb.screen();
    for (int i = 0; i < 5; ++i) (void)kb.press(KeyCode::PageUp);
    EXPECT_TRUE(kb.shows("notice 5 ") && !kb.shows("notice 60"));
    model.answer();
    EXPECT_TRUE(kb.wait_until([&] { return kb.app->queued_count() == 0 && model.asked == 2; }));
    kb.app->handle_waiting_events_for_test();
    EXPECT_EQ(last_item(kb), std::string("in French"));
    EXPECT_TRUE(!kb.shows("notice 60") && !kb.shows("in French"));
}

TEST(waiting_messages_go_out_or_interrupt_but_not_both) {
    proteus::tui::WaitingPrompts waiting;
    std::atomic<bool> stop{false};
    EXPECT_TRUE(!waiting.interrupt(stop) && !stop);
    waiting.add({"one\ntwo", {}});
    waiting.add({"three", {}});
    EXPECT_EQ(waiting.preview(), std::string("one two"));
    const auto handed = waiting.hand_over(stop);
    EXPECT_EQ(handed ? handed->text : "", std::string("one\ntwo\n\nthree"));
    EXPECT_TRUE(waiting.empty() && !waiting.hand_over(stop));

    // The model has them, so nothing is left that the turn would have to stop for.
    EXPECT_TRUE(!waiting.interrupt(stop) && !stop);
    // A turn that stops gets nothing more. The next one does.
    waiting.add({"four", {}});
    EXPECT_TRUE(waiting.interrupt(stop) && stop);
    EXPECT_TRUE(!waiting.hand_over(stop));
    const auto next = waiting.take();
    EXPECT_EQ(next ? next->text : "", std::string("four"));
}

// A message can come before the first request of a turn, and so before the reply that is already on the screen.
TEST(a_message_stands_before_the_reply_that_reads_it) {
    // Copilot is asked for its models first, and that takes a while.
    SlowModel model({"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", chat_text("Bonjour.")});
    AgentRig rig("proteus_message_first", model.server.url());
    rig.cfg.auth_kind = proteus::ProviderAuthKind::GitHubCopilot;
    rig.cfg.provider_name = "copilot";
    rig.cfg.api_key = "tid=mock;proxy-ep=proxy.individual.githubcopilot.com";
    auto agent = rig.agent();
    Keyboard kb(context_of(rig, *agent));
    begin(kb, model);
    kb.send("in French");
    model.answer();
    EXPECT_TRUE(kb.wait_until([&] { return kb.app->queued_count() == 0 && model.asked == 2; }));
    kb.app->handle_waiting_events_for_test();
    const std::string screen = kb.screen();
    const size_t reply = screen.find("Thinking…");
    EXPECT_TRUE(reply != std::string::npos && screen.find("in French") < reply);
    model.answer();
    EXPECT_TRUE(kb.wait_until([&] { return last_item(kb) == "Bonjour."; }));
    EXPECT_EQ(transcript_of(*kb.app), std::string("you: look around | you: in French | Bonjour."));
    EXPECT_TRUE(contains(model.server.body(1), "look around") && contains(model.server.body(1), "in French"));
}

TEST(images_of_waiting_messages_go_out_together) {
    SlowModel model({look_around(), chat_text("Two pictures.")});
    AgentRig rig("proteus_waiting_images", model.server.url());
    auto agent = rig.agent();
    Keyboard kb(context_of(rig, *agent));
    begin(kb, model);
    for (const char* data : {"AAAA", "BBBB"}) {
        proteus::ImageAttachment image;
        image.mime_type = "image/png";
        image.base64_data = data;
        kb.app->attach_image(image);
        kb.send(std::string("what is ") + data);
    }
    EXPECT_EQ(kb.app->queued_count(), size_t{2});
    model.answer(2);
    EXPECT_TRUE(kb.wait_until([&] { return last_item(kb) == "Two pictures."; }));
    const TranscriptItem& sent = kb.app->items()[kb.app->items().size() - 2];
    EXPECT_EQ(sent.text, std::string("what is AAAA\n\nwhat is BBBB"));
    EXPECT_TRUE(sent.image_labels.size() == 2 && contains(sent.image_labels[0], "Image #1") && contains(sent.image_labels[1], "Image #2"));
    const std::string body = model.server.body(1);
    const size_t first = body.find("base64,AAAA"), second = body.find("base64,BBBB");
    EXPECT_TRUE(first < second && second != std::string::npos);
}

// Copilot counts the requests that a user starts. A message is one, wherever it is in a turn.
TEST(copilot_hears_who_wrote_a_message) {
    std::vector<std::string> replies = {look_around(), look_around(), chat_text("Done.")};
    std::vector<std::string> initiators;
    size_t next = 0;
    ScriptedServer server([&](const std::string& head, const std::string&) {
        const std::string lower = proteus::to_lower(head);
        if (lower.starts_with("get ")) return std::string("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        const size_t at = lower.find("x-initiator: ");
        initiators.push_back(at == std::string::npos ? "none" : lower.substr(at + 13, lower.find_first_of("\r\n", at) - at - 13));
        return next < replies.size() ? replies[next++] : std::string();
    });
    AgentRig rig("proteus_copilot_message", server.url());
    rig.cfg.auth_kind = proteus::ProviderAuthKind::GitHubCopilot;
    rig.cfg.provider_name = "copilot";
    rig.cfg.api_key = "tid=mock;proxy-ep=proxy.individual.githubcopilot.com";
    auto agent = rig.agent();
    proteus::AgentCallbacks cbs;
    cbs.next_prompt = [&]() -> std::optional<proteus::Prompt> {
        if (agent->messages().size() != 5) return std::nullopt;
        return proteus::Prompt{"in French", {}};
    };
    const auto res = agent->run_turn("look around", cbs);
    EXPECT_TRUE(res.ok());
    EXPECT_TRUE((initiators == std::vector<std::string>{"user", "agent", "user"}));
}

// If a request with two new prompts is refused, nobody knows which one it was. A refused prompt that stays would get
// every later one refused, too.
TEST(a_refusal_takes_out_all_prompts_of_the_request) {
    const std::string refusal = sse_http("data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"content_filter\"}]}\n\ndata: [DONE]\n\n");
    ScriptedServer server([&](const std::string&, const std::string& body) {
        if (contains(body, "something bad")) return refusal;
        return contains(body, "look around") && !contains(body, "\"tool\"") ? look_around() : chat_text("Fine.");
    });
    AgentRig rig("proteus_refused_two", server.url());
    auto agent = rig.agent();
    const struct {
        const char *prompt, *message;
        bool both;
    } cases[] = {{"something bad", "and be brief", true}, {"hello", "something bad", true}, {"look around", "something bad", false},
                 {"something bad", "something bad", true}};
    for (const auto& c : cases) {
        const size_t before = agent->messages().size();
        proteus::AgentCallbacks cbs;
        cbs.next_prompt = [&]() -> std::optional<proteus::Prompt> {
            // Before the first request, or with the results of the tools
            if (agent->messages().size() != before + (c.both ? 1 : 3)) return std::nullopt;
            return proteus::Prompt{c.message, {}};
        };
        const auto res = agent->run_turn(c.prompt, cbs);
        const std::string error = res.ok() ? "" : res.error->message;
        CHECK_CASE(contains(error, c.both ? "Your last messages were taken out" : "The prompt was taken out"), std::string(c.prompt) + ": " + error);
        CHECK_CASE(agent->messages().size() == before + (c.both ? 0 : 3), c.prompt);
        CHECK_CASE(agent->run_turn("something good", {}).ok(), std::string("after ") + c.prompt);
    }
}

TEST(effort_waits_for_the_end_of_a_turn) {
    SlowModel model({chat_text("Done.")});
    AgentRig rig("proteus_effort_waits", model.server.url());
    auto agent = rig.agent();
    Keyboard kb(context_of(rig, *agent));
    begin(kb, model);
    for (const char* command : {"/effort high", "/effort"}) {
        kb.send(command);
        EXPECT_EQ(agent->config().reasoning_effort, std::string());
        EXPECT_TRUE(!kb.app->has_picker_dock());
        const std::string answer = last_item(kb);
        EXPECT_EQ(answer, std::string("Wait for active turn to finish before changing the effort."));
    }
    model.answer();
    EXPECT_TRUE(kb.wait_until([&] { return kb.shows("Ask Proteus"); }));
    kb.send("/effort high");
    EXPECT_EQ(agent->config().reasoning_effort, std::string("high"));
}

// The same with a database, where the interface keeps the prompts.
TuiContext saving_context_of(AgentRig& rig, proteus::AgentLoop& agent) {
    TuiContext ctx = context_of(rig, agent);
    ctx.store = &rig.store;
    return ctx;
}

// What Up goes through, the newest first.
std::vector<std::string> earlier_prompts(Keyboard& kb) {
    std::vector<std::string> prompts;
    for (std::string last = kb.text();;) {
        (void)kb.press(KeyCode::Up);
        if (kb.text() == last) return prompts;
        prompts.push_back(last = kb.text());
    }
}

bool turn_is_over(Keyboard& kb) {
    return kb.wait_until([&] { return kb.shows("Ask Proteus"); });
}

TEST(prompts_survive_a_restart) {
    using Prompts = std::vector<std::string>;
    ScriptedServer server([](const std::string&, const std::string&) { return chat_text("Done."); });
    AgentRig rig("proteus_prompts_survive", server.url());
    auto agent = rig.agent();
    {
        Keyboard kb(saving_context_of(rig, *agent));
        kb.send("first prompt");
        EXPECT_TRUE(turn_is_over(kb));
        kb.paste("two\nlines");
        (void)kb.press(KeyCode::Enter);
        EXPECT_TRUE(turn_is_over(kb));
        kb.type("not sent");
        (void)kb.ctrl('c');
        kb.send("/expand");
        kb.send("first prompt");  // moves to the end
        EXPECT_TRUE(turn_is_over(kb));
        kb.type("/exit");
        EXPECT_TRUE(!kb.press(KeyCode::Enter));
    }
    const Prompts before = {"first prompt", "/expand", "not sent", "two\nlines"};
    {
        Keyboard kb(saving_context_of(rig, *agent));
        kb.send("after the restart");
        EXPECT_TRUE(turn_is_over(kb));
        kb.type("a draft");
        Prompts all = before;
        all.insert(all.begin(), "after the restart");
        EXPECT_TRUE(earlier_prompts(kb) == all);
        for (size_t i = 0; i < all.size(); ++i) (void)kb.press(KeyCode::Down);
        EXPECT_EQ(kb.text(), std::string("a draft"));
    }
    // Two at the same time, and one in another folder.
    AgentRig other("proteus_other_folder", server.url());
    auto elsewhere = other.agent();
    {
        TuiContext ctx = context_of(other, *elsewhere);
        ctx.store = &rig.store;
        Keyboard one(saving_context_of(rig, *agent)), two(saving_context_of(rig, *agent)), three(ctx);
        one.type("from one");
        two.type("from two");
        three.type("from elsewhere");
        for (Keyboard* kb : {&one, &two, &three}) (void)kb->ctrl('c');
        EXPECT_TRUE(earlier_prompts(three) == Prompts{"from elsewhere"});
    }
    Keyboard kb(saving_context_of(rig, *agent));
    Prompts all = earlier_prompts(kb);
    EXPECT_TRUE(all.size() == 7 && all[0] == "from two" && all[1] == "from one" && all[2] == "after the restart");
}

// The keys don't wait long for a database that another program has locked. What they wrote is saved later.
TEST(a_locked_database_stops_no_key) {
    if (skip_on_windows("one process can't lock a database for itself there")) return;
    AgentRig rig("proteus_locked_prompts", "http://127.0.0.1:9");
    auto agent = rig.agent();
    int64_t longest = 0;
    const auto clear = [&](Keyboard& kb, const std::string& text) {
        kb.type(text);
        const int64_t start = proteus::unix_now_ms();
        (void)kb.ctrl('c');
        longest = std::max(longest, proteus::unix_now_ms() - start);
    };
    sqlite3* other = nullptr;
    EXPECT_EQ(sqlite3_open((rig.ws + "/state.db").c_str(), &other), SQLITE_OK);
    {
        Keyboard kb(saving_context_of(rig, *agent));
        clear(kb, "one");
        EXPECT_EQ(sqlite3_exec(other, "BEGIN IMMEDIATE", nullptr, nullptr, nullptr), SQLITE_OK);
        clear(kb, "two");
        // A turn that saves something waits longer, and nobody else can use the database meanwhile.
        std::thread turn([&] { (void)rig.store.kv_set(agent->session_id(), "key", "value"); });
        usleep(200000);
        clear(kb, "three");
        // Up doesn't wait long either, and finds the earlier prompts as soon as it can.
        Keyboard later(saving_context_of(rig, *agent));
        const int64_t start = proteus::unix_now_ms();
        (void)later.press(KeyCode::Up);
        longest = std::max(longest, proteus::unix_now_ms() - start);
        CHECK_CASE(later.text().empty() && later.shows("earlier prompts are missing"), later.text());
        EXPECT_EQ(sqlite3_exec(other, "ROLLBACK", nullptr, nullptr, nullptr), SQLITE_OK);
        turn.join();
        (void)later.press(KeyCode::Up);
        CHECK_CASE(later.text() == "one" && !later.shows("earlier prompts are missing"), later.text());
        CHECK_CASE(longest < 2000, std::to_string(longest) + " ms");
        clear(kb, "four");
        EXPECT_EQ(sqlite3_exec(other, "BEGIN IMMEDIATE", nullptr, nullptr, nullptr), SQLITE_OK);
        clear(kb, "five");
        EXPECT_EQ(sqlite3_exec(other, "ROLLBACK", nullptr, nullptr, nullptr), SQLITE_OK);
    }
    sqlite3_close(other);
    Keyboard kb(saving_context_of(rig, *agent));
    EXPECT_TRUE((earlier_prompts(kb) == std::vector<std::string>{"five", "four", "three", "two", "one"}));
}

TEST(long_prompts_are_stored_once) {
    const auto log = [](const std::string& name) {
        std::string text = name + ":";
        for (int i = 0; i < 1000; ++i) text += "\n" + name + " \"line\" " + std::to_string(i);
        return text;
    };
    const std::string sent = log("sent"), waited = log("wäited"), refused = log("refused"), cleared = log("cleared");
    SlowModel model({look_around(), chat_text("Done."), "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"});
    AgentRig rig("proteus_long_prompts", model.server.url());
    auto agent = rig.agent();
    {
        Keyboard kb(saving_context_of(rig, *agent));
        const auto send = [&](const std::string& text) {
            kb.paste(text);
            (void)kb.press(KeyCode::Enter);
        };
        send(sent);
        EXPECT_TRUE(kb.wait_until([&] { return model.asked == 1; }));
        kb.send("a short one");
        send(waited);  // both go out in one message
        model.answer(2);
        EXPECT_TRUE(turn_is_over(kb));
        send(refused);
        model.answer();
        EXPECT_TRUE(turn_is_over(kb));
        (void)kb.ctrl('c');  // in case it is in the composer again
        kb.paste(cleared);
        (void)kb.ctrl('c');
    }
    // Only the one that no message has is in the table.
    int64_t kept = 0;
    sqlite3* db = nullptr;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_open((rig.ws + "/state.db").c_str(), &db) == SQLITE_OK &&
        sqlite3_prepare_v2(db, "SELECT SUM(LENGTH(text)) FROM prompt_history", -1, &stmt, nullptr) == SQLITE_OK &&
        sqlite3_step(stmt) == SQLITE_ROW) {
        kept = sqlite3_column_int64(stmt, 0);
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    EXPECT_EQ(kept, static_cast<int64_t>(cleared.size() + std::string("a short one").size()));

    Keyboard kb(saving_context_of(rig, *agent));
    EXPECT_TRUE((earlier_prompts(kb) == std::vector<std::string>{cleared, refused, waited, "a short one", sent}));
}

TEST(a_long_prompt_that_was_sent_twice_is_there_once) {
    const std::string log = "What does this mean?\n" + std::string(5000, 'x');
    ScriptedServer server([](const std::string&, const std::string&) { return chat_text("Done."); });
    AgentRig rig("proteus_long_twice", server.url());
    auto agent = rig.agent();
    {
        Keyboard kb(saving_context_of(rig, *agent));
        for (const std::string& prompt : {log, std::string("in between"), log}) {
            kb.paste(prompt);
            (void)kb.press(KeyCode::Enter);
            EXPECT_TRUE(turn_is_over(kb));
        }
    }
    Keyboard kb(saving_context_of(rig, *agent));
    EXPECT_TRUE((earlier_prompts(kb) == std::vector<std::string>{log, "in between"}));
}

TEST(prompts_go_with_their_session) {
    ScriptedServer server([](const std::string&, const std::string&) { return chat_text("Done."); });
    AgentRig rig("proteus_prompts_session", server.url());
    auto agent = rig.agent();
    const std::string first = agent->session_id();
    {
        Keyboard kb(saving_context_of(rig, *agent));
        for (const std::string& prompt : {std::string("in the first"), "a long one\n" + std::string(5000, 'x')}) {
            kb.paste(prompt);
            (void)kb.press(KeyCode::Enter);
            EXPECT_TRUE(turn_is_over(kb));
        }
        kb.type("not sent");
        (void)kb.ctrl('c');
        kb.send("/new");
        kb.send("in the second");
        EXPECT_TRUE(turn_is_over(kb));
    }
    const int64_t before = proteus::unix_now_sec() + 1;
    auto sessions = rig.store.unused_sessions(before);
    EXPECT_TRUE(sessions.ok() && sessions.value->size() == 2);
    std::erase_if(*sessions.value, [&](const proteus::SessionTree& tree) { return tree.session.id != first; });
    const auto gone = rig.store.delete_sessions(*sessions.value, before);
    EXPECT_TRUE(gone.ok() && gone.value->size() == 1);
    Keyboard kb(saving_context_of(rig, *agent));
    EXPECT_TRUE(earlier_prompts(kb) == std::vector<std::string>{"in the second"});
}

// The history of one folder doesn't rely on what another session has stored, and may delete.
TEST(a_long_prompt_belongs_to_its_session) {
    proteus::Store store;
    EXPECT_TRUE(store.open(":memory:").ok());
    const std::string log(5000, 'x');
    EXPECT_TRUE(store.add_prompt("ses_1", "/one", log).ok() && store.add_prompt("ses_2", "/two", log).ok());
    proteus::SessionRecord second;
    second.id = "ses_2";
    EXPECT_TRUE(store.append_message("ses_2", "user", R"({"text":")" + log + "\"}", 0, 0, "", second).ok());
    EXPECT_TRUE(store.load_prompts("/two").value->size() == 1);
    const int64_t before = proteus::unix_now_sec() + 1;
    auto sessions = store.unused_sessions(before);
    EXPECT_TRUE(sessions.ok());
    std::erase_if(*sessions.value, [](const proteus::SessionTree& tree) { return tree.session.id != "ses_2"; });
    EXPECT_TRUE(store.delete_sessions(*sessions.value, before).ok());
    EXPECT_TRUE(store.load_prompts("/two").value->empty());
    EXPECT_TRUE(*store.load_prompts("/one").value == std::vector<std::string>{log});
}

TEST(the_newest_prompts_are_kept) {
    proteus::Store store;
    EXPECT_TRUE(store.open(":memory:").ok());
    EXPECT_TRUE(store.add_prompt("ses_1", "/elsewhere", "another folder").ok());
    for (int i = 0; i < 1005; ++i) EXPECT_TRUE(store.add_prompt("ses_1", "/here", "prompt " + std::to_string(i)).ok());
    EXPECT_TRUE(store.add_prompt("ses_1", "/here", "prompt 700").ok());
    auto prompts = store.load_prompts("/here");
    EXPECT_TRUE(prompts.ok() && prompts.value->size() == 1000);
    EXPECT_EQ(prompts.value->front(), std::string("prompt 5"));
    EXPECT_EQ(prompts.value->back(), std::string("prompt 700"));
    EXPECT_EQ(prompts.value->at(998), std::string("prompt 1004"));

    // Large ones that weren't sent don't push out the others, and don't fill the memory.
    EXPECT_TRUE(store.add_prompt("ses_1", "/large", "a small one").ok());
    for (int i = 0; i < 20; ++i) EXPECT_TRUE(store.add_prompt("ses_1", "/large", std::string(1000000, static_cast<char>('a' + i))).ok());
    EXPECT_TRUE(store.add_prompt("ses_1", "/large", std::string(2000000, 'z')).ok());
    prompts = store.load_prompts("/large");
    EXPECT_TRUE(prompts.ok() && prompts.value->size() > 5 && prompts.value->size() < 12);
    EXPECT_EQ(prompts.value->front(), std::string("a small one"));
    EXPECT_EQ(prompts.value->back(), std::string(1000000, 't'));
}

TEST(ctrl_r_searches_earlier_prompts) {
    AgentRig rig("proteus_search_prompts", "http://127.0.0.1:9");
    auto agent = rig.agent();
    {
        Keyboard kb(saving_context_of(rig, *agent));
        for (const char* text : {"fix the flaky test in bg.cpp", "explain the parser", "Why is the Parser slow?\nLook at tests, too."}) {
            kb.paste(text);
            (void)kb.ctrl('c');
        }
    }
    Keyboard kb(saving_context_of(rig, *agent));
    kb.type("a draft");
    (void)kb.ctrl('r');
    EXPECT_TRUE(kb.app->has_picker_dock());
    std::string screen = kb.screen();
    EXPECT_TRUE(contains(screen, "Earlier Prompts"));
    const size_t slow = screen.find("Why is the Parser slow? Look at tests, too."), explain = screen.find("explain the parser"),
                 flaky = screen.find("fix the flaky test in bg.cpp");
    EXPECT_TRUE(slow < explain && explain < flaky && flaky != std::string::npos);

    // Every word has to occur, in any order and case.
    kb.type("PARSER the");
    screen = kb.screen();
    EXPECT_TRUE(contains(screen, "Why is") && contains(screen, "explain") && !contains(screen, "flaky"));
    kb.type(" slow");
    EXPECT_TRUE(!kb.shows("explain"));
    kb.type("xyz");
    EXPECT_TRUE(kb.shows("(no matching items)"));
    (void)kb.press(KeyCode::Enter);  // nothing to take, so the search goes on
    EXPECT_TRUE(kb.app->has_picker_dock());
    (void)kb.press(KeyCode::Escape);
    EXPECT_TRUE(!kb.app->has_picker_dock());
    EXPECT_EQ(kb.text(), std::string("a draft"));

    // Ctrl+R again goes to the next older one. Enter puts it into the composer, and Up brings the draft back.
    (void)kb.ctrl('r');
    kb.type("parser");
    (void)kb.ctrl('r');
    (void)kb.press(KeyCode::Enter);
    EXPECT_TRUE(!kb.app->has_picker_dock());
    EXPECT_EQ(kb.text(), std::string("explain the parser"));
    kb.type("!");
    EXPECT_EQ(kb.text(), std::string("explain the parser!"));
    (void)kb.press(KeyCode::Up);
    EXPECT_EQ(kb.text(), std::string("a draft"));

    // A pasted text is searched for like one that was typed.
    (void)kb.ctrl('r');
    kb.paste("Parser slow?\r\nLook\r\n");
    EXPECT_TRUE(kb.shows("Why is the Parser slow?") && !kb.shows("explain") && !kb.shows("flaky"));
    EXPECT_TRUE(kb.shows("❯ Parser slow?  Look "));
}

TEST(the_search_shows_what_it_has_found) {
    AgentRig rig("proteus_search_shows", "http://127.0.0.1:9");
    auto agent = rig.agent();
    Keyboard kb(saving_context_of(rig, *agent));
    (void)kb.ctrl('r');
    EXPECT_TRUE(kb.shows("(none in this folder yet)"));
    (void)kb.press(KeyCode::Escape);
    std::string text;
    for (int i = 0; i < 200; ++i) text += "漢字 word" + std::to_string(i) + (i % 7 == 6 ? "\n" : " ");
    kb.paste(text + "the needle is here, behind everything else, and after it comes more text than fits on the screen");
    (void)kb.ctrl('c');
    (void)kb.ctrl('r');
    EXPECT_TRUE(kb.shows("漢字 word0 漢字 word1") && !kb.shows("needle"));
    kb.type("needle");
    for (int columns : {30, 60, 100, 200}) CHECK_CASE(contains(kb.screen(columns), "the needle is"), std::to_string(columns));
    EXPECT_TRUE(contains(kb.screen(200), "word199 the needle is here"));
}

TEST(searching_answers_no_question) {
    proteus::PermissionRequest question;
    question.tool_name = "shell";
    question.target = "make";
    Keyboard kb;
    kb.send("yes");
    (void)kb.ctrl('r');
    kb.now += 5000;
    kb.type("y");
    kb.now += 100;
    kb.app->open_permission_question(question);
    kb.now += 300;
    kb.type("y");
    (void)kb.press(KeyCode::Enter);
    EXPECT_TRUE(kb.app->has_permission_dock());
}

// An editor that saves a text, if it has one, and ends. It can tell what it was started with.
struct FakeEditor {
    std::string folder = make_temp_dir("editor") + "/with blanks";
    TuiContext context;

    explicit FakeEditor(const std::optional<std::string>& saves, int exit_code = 0) {
        const bool windows = proteus::process_is_windows_host();
        (void)mkdir(folder.c_str(), 0755);
        if (saves) write_file_str(folder + "/saves.txt", *saves);
        const std::string program = folder + (windows ? "/editor.cmd" : "/editor");
        if (windows) {
            write_file_str(program, "@cd /d \"%~dp0\"\r\n"
                                    "@>option.txt echo %1\r\n"
                                    "@>file.txt echo %~2\r\n"
                                    "@copy /y %2 opened.txt >nul\r\n" +
                                        std::string(saves ? "@copy /y saves.txt %2 >nul\r\n" : "") +
                                        "@exit " + std::to_string(exit_code) + "\r\n");
        } else {
            write_file_str(program, "#!/bin/sh\n"
                                    "cd \"${0%/*}\"\n"
                                    "echo \"$1\" >option.txt\n"
                                    "echo \"$2\" >file.txt\n"
                                    "cp -p \"$2\" opened.txt\n" +
                                        std::string(saves ? "cat saves.txt >\"$2\"\n" : "") +
                                        "exit " + std::to_string(exit_code) + "\n");
            (void)chmod(program.c_str(), 0755);
        }
        context.editor = "\"" + proteus::native_path(program) + "\" --wait";
    }
    std::string line_in(const std::string& name) const {
        const std::string text = read_file_str(folder + "/" + name);
        return text.substr(0, text.find_first_of("\r\n"));
    }
    std::string file() const { return line_in("file.txt"); }  // what it was to edit
};

TEST(ctrl_x_opens_the_prompt_in_an_editor) {
    const FakeEditor editor("\xEF\xBB\xBF" "Better words\r\nin two lines\r\n");
    Keyboard kb(editor.context);
    kb.type("Some words");
    proteus::ImageAttachment image;
    image.mime_type = "image/png";
    image.base64_data = "AAAA";
    image.byte_size = 3;
    kb.app->attach_image(image);
    EXPECT_TRUE(kb.ctrl('x'));
    EXPECT_EQ(read_file_str(editor.folder + "/opened.txt"), std::string("Some words\n"));
    EXPECT_EQ(editor.line_in("option.txt"), std::string("--wait"));
    EXPECT_EQ(kb.text(), std::string("Better words\nin two lines"));
    EXPECT_EQ(kb.app->pending_image_count(), static_cast<size_t>(1));
    kb.type("!");  // the cursor is at the end
    EXPECT_EQ(kb.text(), std::string("Better words\nin two lines!"));

    // The file was private, and is gone.
    EXPECT_TRUE(!editor.file().empty());
    EXPECT_TRUE(!file_exists(editor.file()));
    if (!proteus::process_is_windows_host()) {
        struct stat st {};
        EXPECT_EQ(stat((editor.folder + "/opened.txt").c_str(), &st), 0);
        EXPECT_EQ(static_cast<int>(st.st_mode & 0777), 0600);
    }
}

TEST(the_prompt_stays_if_the_editor_fails) {
    const FakeEditor failing("Half of it\n", 3);
    Keyboard kb(failing.context);
    kb.type("Some words");
    (void)kb.ctrl('x');
    EXPECT_EQ(kb.text(), std::string("Some words"));
    // What was saved isn't lost.
    EXPECT_TRUE(contains(last_item(kb), "exit code 3"));
    EXPECT_TRUE(!failing.file().empty());
    EXPECT_TRUE(contains(last_item(kb), failing.file()));
    EXPECT_EQ(read_file_str(failing.file()), std::string("Half of it\n"));
    EXPECT_EQ(unlink(failing.file().c_str()), 0);

    const FakeEditor gives_up(std::nullopt, 1);
    Keyboard second(gives_up.context);
    second.type("Some words");
    (void)second.ctrl('x');
    EXPECT_EQ(second.text(), std::string("Some words"));
    EXPECT_TRUE(contains(last_item(second), "exit code 1"));
    EXPECT_TRUE(!gives_up.file().empty());
    EXPECT_TRUE(!file_exists(gives_up.file()));

    TuiContext missing;
    missing.editor = "no-such-editor --wait";
    Keyboard third(missing);
    third.type("Some words");
    (void)third.ctrl('x');
    EXPECT_EQ(third.text(), std::string("Some words"));
    EXPECT_TRUE(contains(last_item(third), "no-such-editor"));
    EXPECT_TRUE(contains(last_item(third), "wasn't found"));

    Keyboard without;
    without.type("Some words");
    (void)without.ctrl('x');
    EXPECT_EQ(without.text(), std::string("Some words"));
    EXPECT_TRUE(contains(last_item(without), "$EDITOR"));
}

TEST(an_editor_that_saves_nothing) {
    const FakeEditor editor(std::nullopt);
    Keyboard kb(editor.context);
    kb.type("Some words");
    (void)kb.ctrl('x');
    EXPECT_TRUE(!editor.file().empty());
    EXPECT_EQ(kb.text(), std::string("Some words"));
    EXPECT_TRUE(kb.shows("Nothing was saved in the editor"));
    // It has ended so soon that it may have opened a window and not waited for it.
    EXPECT_TRUE(contains(kb.screen(80), "code --wait"));
    kb.type("!");
    EXPECT_TRUE(!kb.shows("Nothing was saved in the editor"));

    // Somebody has looked at the text for a while.
    const FakeEditor slow(std::nullopt);
    Keyboard second(slow.context);
    second.app->set_clock_for_test([&] { return slow.file().empty() ? 1000000 : 1009000; });
    (void)second.ctrl('x');
    EXPECT_TRUE(second.shows("Nothing was saved in the editor"));
    EXPECT_TRUE(!second.shows("--wait"));
}

TEST(a_ctrl_c_from_the_last_moment_of_an_editor_does_nothing) {
    if (skip_on_windows("Ctrl+C is no signal that a thread can put off")) return;
    static std::atomic<int> came{0};
    struct sigaction count {}, before {};
    count.sa_handler = [](int) { ++came; };
    EXPECT_EQ(sigaction(SIGINT, &count, &before), 0);
    sigset_t interrupt, mask;
    sigemptyset(&interrupt);
    sigaddset(&interrupt, SIGINT);
    {
        const proteus::tui::EditorSignals signals;
        (void)pthread_sigmask(SIG_BLOCK, &interrupt, &mask);  // as if no thread had the time for it
        (void)raise(SIGINT);
    }
    (void)pthread_sigmask(SIG_SETMASK, &mask, nullptr);
    const int late = came;
    (void)raise(SIGINT);
    const int after = came;
    (void)sigaction(SIGINT, &before, nullptr);
    EXPECT_EQ(late, 0);
    EXPECT_EQ(after, 1);  // from then on, it does what it did before
}

TEST(a_prompt_emptied_in_the_editor_comes_back) {
    const FakeEditor editor("\n\n");
    Keyboard kb(editor.context);
    kb.type("A long thought");
    (void)kb.ctrl('x');
    EXPECT_EQ(kb.text(), std::string());
    (void)kb.press(KeyCode::Up);
    EXPECT_EQ(kb.text(), std::string("A long thought"));
}

TEST(keys_after_the_editor_answer_no_question) {
    const FakeEditor editor("Better words\n");
    Keyboard kb(editor.context);
    // The user writes for a minute, and the question comes while the last keys are still on their way.
    kb.app->set_clock_for_test([&] { return kb.now + (editor.file().empty() ? 0 : 60000); });
    kb.type("Some words");
    (void)kb.ctrl('x');
    EXPECT_EQ(kb.text(), std::string("Better words"));
    proteus::PermissionRequest question;
    question.tool_name = "shell";
    question.target = "rm notes.txt";
    kb.app->open_permission_question(question);
    kb.now += 500;
    kb.type("y");
    EXPECT_TRUE(kb.app->has_permission_dock());
    EXPECT_EQ(kb.text(), std::string("Better wordsy"));
}

// Windows with some editors.
proteus::ProgramPlaces windows_with_editors() {
    return windows_machine("C:\\bin;C:\\Windows\\System32",
                           {"C:\\bin\\code.cmd", "C:\\bin\\zed.exe", "C:\\bin\\nano.exe", "C:\\Program Files\\Vim\\vim.exe",
                            "C:\\Windows\\System32\\notepad.exe"});
}

TEST(which_editor_is_started) {
    using proteus::tui::choose_editor;
    EXPECT_EQ(choose_editor("code --wait", "vim", false), std::string("code --wait"));
    EXPECT_EQ(choose_editor("", "vim", true), std::string("vim"));
    EXPECT_EQ(choose_editor(" ", "", true), std::string("notepad"));
    EXPECT_EQ(choose_editor("", " ", false), std::string());

    const proteus::ProgramPlaces windows = windows_with_editors();
    using Words = std::vector<std::string>;
    const auto start = [&](const std::string& command) {
        return proteus::tui::editor_start(command, "C:\\a b.md", "\\\\server\\work", windows);
    };
    const auto words = [&](const std::string& command) { return start(command).argv; };
    EXPECT_EQ(start("code --wait").cwd, std::string("\\\\server\\work"));
    EXPECT_TRUE(words("code --wait") == Words({"code", "--wait", "C:\\a b.md"}));
    EXPECT_TRUE(words(R"(C:\Program Files\Vim\vim.exe)") == Words({R"(C:\Program Files\Vim\vim.exe)", "C:\\a b.md"}));
    EXPECT_TRUE(words("C:/Program Files/Vim/vim") == Words({"C:/Program Files/Vim/vim", "C:\\a b.md"}));
    EXPECT_TRUE(words(R"("C:\Program Files\Vim\vim.exe" -c "set tw=0" -n)") ==
                Words({R"(C:\Program Files\Vim\vim.exe)", "-c", "set tw=0", "-n", "C:\\a b.md"}));
    EXPECT_TRUE(words(R"('C:/Program Files/Vim/vim.exe'  -n )") ==
                Words({"C:/Program Files/Vim/vim.exe", "-n", "C:\\a b.md"}));

    // Notepad through cmd.exe, which can't work in a network folder.
    const proteus::ProgramStart notepad = start("notepad");
    EXPECT_TRUE(notepad.argv == Words({"C:\\Windows\\System32\\cmd.exe"}));
    EXPECT_EQ(notepad.raw_arguments,
              std::string(R"(/e:ON /v:OFF /d /s /c ""C:\Windows\System32\notepad.exe" "C:\a b.md"")"));
    EXPECT_EQ(notepad.cwd, windows.system);
}

// An editor with a window leaves the terminal alone, and Ctrl+C there must not reach other programs.
TEST(which_editor_has_a_window) {
    const auto program = [](char subsystem) {  // the parts of a Windows program that count
        std::string file(1024, '\0');
        file[0x3c] = static_cast<char>(0xf0);
        file.replace(0xf0, 4, "PE\0\0", 4);
        file[0xf0 + 92] = subsystem;
        return file;
    };
    using proteus::tui::program_has_window;
    EXPECT_TRUE(program_has_window(program(2)) && !program_has_window(program(3)));
    for (const size_t size : {0, 1, 0x3c, 0x3d, 0xf0, 0xf2, 0xf4, 0xf0 + 92}) {
        CHECK_CASE(!program_has_window(program(2).substr(0, size)), std::to_string(size));
    }

    using proteus::tui::editor_has_window;
    proteus::ProgramPlaces places = windows_with_editors();
    for (const std::string command : {"code --wait", "code -n -w", "'C:/bin/code.cmd' --wait", "zed --wait"}) {
        CHECK_CASE(editor_has_window(command, places), command);
    }
    for (const std::string command : {"code", "nano -w", "\"C:\\Program Files\\Vim\\vim.exe\" -n", "missing --wait", ""}) {
        CHECK_CASE(!editor_has_window(command, places), command);
    }
    places.windows = false;
    EXPECT_TRUE(!editor_has_window("code --wait", places));  // elsewhere, Ctrl+C reaches only the editor
    if (!proteus::process_is_windows_host()) return;
    places = proteus::system_program_places();
    EXPECT_TRUE(editor_has_window("notepad", places) && editor_has_window("NOTEPAD.EXE /A", places));
    EXPECT_TRUE(!editor_has_window("cmd /c vim", places));
}

// ---- Commands that the user runs with an exclamation mark ----

// An agent with a shell that every machine has.
struct ShellRig : AgentRig {
    ShellRig(const std::string& name, const std::string& url) : AgentRig(name, url) {
        cfg.shell = proteus::process_is_windows_host() ? "cmd" : "/bin/sh";
    }
};

// The row of the newest command.
TranscriptItem command_row(const Keyboard& kb) {
    const auto& items = kb.app->items();
    const auto it = std::find_if(items.rbegin(), items.rend(), [](const TranscriptItem& i) { return i.typed; });
    return it == items.rend() ? TranscriptItem{} : *it;
}
bool command_is_over(Keyboard& kb) {
    return kb.wait_until([&] {
        const TranscriptItem row = command_row(kb);
        return row.typed && !row.running;
    });
}

TEST(a_command_shows_its_output) {
    SlowModel model({chat_text("It counts.")});
    ShellRig rig("proteus_command", model.server.url());
    std::string lines;
    for (int i = 1; i <= 30; ++i) lines += "line " + std::to_string(i) + "\n";
    write_file_str(rig.ws + "/count.txt", lines);
    auto agent = rig.agent();
    Keyboard kb(context_of(rig, *agent));
    const std::string command = proteus::process_is_windows_host() ? "!type count.txt" : "!cat count.txt";
    kb.type(command);
    EXPECT_TRUE(kb.shows("the model sees the output"));
    (void)kb.press(KeyCode::Enter);
    EXPECT_EQ(kb.text(), std::string());
    EXPECT_TRUE(command_is_over(kb));

    // All of it is there to read.
    const std::string screen = kb.screen(100, 60);
    size_t shown = 0, rows = 0;
    for (size_t at = 0; (at = screen.find("│ line ", at)) != std::string::npos; ++at) ++shown;
    for (size_t at = 0; (at = screen.find("  │ ", at)) != std::string::npos; ++at) ++rows;
    EXPECT_TRUE(shown == 30 && rows == 31);  // the exit code comes first, and nothing is left out
    EXPECT_TRUE(contains(screen, command) && contains(screen, "added to the conversation"));
    EXPECT_EQ(model.asked.load(), size_t{0});

    // The model gets both with the next prompt.
    model.answer();
    kb.send("what is it?");
    EXPECT_TRUE(kb.wait_until([&] { return last_item(kb) == "It counts."; }));
    EXPECT_TRUE(contains(model.server.body(0), command) && contains(model.server.body(0), "line 30"));
    EXPECT_EQ(transcript_of(*kb.app), "you: " + command + " | shell | you: what is it? | It counts.");
    EXPECT_TRUE(turn_is_over(kb));
    (void)kb.press(KeyCode::Up);
    (void)kb.press(KeyCode::Up);
    EXPECT_EQ(kb.text(), command);
}

// While it runs, its row shows the last lines, as for a command of the model.
TEST(a_running_command_of_the_user_shows_its_last_lines) {
    ShellRig rig("proteus_command_live", "http://127.0.0.1:9");
    const std::string stop = rig.ws + "/stop.txt";
    auto agent = rig.agent();
    Keyboard kb(context_of(rig, *agent));
    kb.send("!" + shell_command(rig.cfg.shell, {"--print-until", stop}));
    EXPECT_TRUE(kb.wait_until([&] { return kb.shows("│ line "); }));
    const std::string live = command_row(kb).live_output;
    CHECK_CASE(command_row(kb).running && live.starts_with("line ") && std::count(live.begin(), live.end(), '\n') <= 3, live);
    write_file_str(stop, "x");
    EXPECT_TRUE(command_is_over(kb));
    EXPECT_TRUE(command_row(kb).tool_output.starts_with("exit_code: 7") && contains(command_row(kb).tool_output, "\nline 1\n"));
}

TEST(a_command_of_the_user_that_reaches_its_limit_goes_on) {
    ShellRig rig("proteus_command_limit", "http://127.0.0.1:9");
    // The limit is an hour, and hooks can change it.
    (void)rig.hooks.load_js_plugin_source("hurry", R"(export default function(agent) {
        agent.on('PreToolUse', (e) => ({ updatedInput: { ...e.input, timeout_ms: 500 } }));
    })");
    const std::string stop = rig.ws + "/stop.txt";
    auto agent = rig.agent();
    Keyboard kb(context_of(rig, *agent));
    kb.send("!" + shell_command(rig.cfg.shell, {"--print-until", stop}));
    EXPECT_TRUE(command_is_over(kb));
    EXPECT_TRUE(command_row(kb).in_background && kb.shows("→ background") && kb.shows("added to the conversation"));
    EXPECT_TRUE(agent->messages().size() == 1 && contains(agent->messages()[0].notes, "goes on in the background as task"));
    write_file_str(stop, "x");
    EXPECT_TRUE(kb.wait_until([&] { return rig.tracker.active_count() == 0; }));
}

TEST(the_model_hears_how_a_hook_changed_a_command) {
    ShellRig rig("proteus_command_changed", "http://127.0.0.1:9");
    (void)rig.hooks.load_js_plugin_source("change", R"(export default function(agent) {
        agent.on('PreToolUse', (e) => ({ updatedInput: { ...e.input, command: e.input.command.replace('typed', 'something else') } }));
    })");
    auto agent = rig.agent();
    Keyboard kb(context_of(rig, *agent));
    for (const bool changed : {true, false}) {
        kb.send(changed ? "!echo typed" : "!echo as it is");
        EXPECT_TRUE(command_is_over(kb));
        const proteus::Message& message = agent->messages().back();
        CHECK_CASE(message.text == (changed ? "!echo typed" : "!echo as it is"), message.text);
        CHECK_CASE(contains(message.notes, "A hook changed it, so this ran in the shell instead:\necho something else\n") == changed &&
                       contains(message.notes, changed ? "\nsomething else" : "\nas it is"), message.notes);
    }
}

TEST(a_command_waits_for_the_end_of_a_turn) {
    SlowModel model({look_around(), chat_text("Done.")});
    ShellRig rig("proteus_command_later", model.server.url());
    auto agent = rig.agent();
    Keyboard kb(context_of(rig, *agent));
    begin(kb, model);
    // It is no message for the model, so neither key sends it, and nothing is interrupted.
    kb.send("!echo now");
    (void)kb.ctrl('s');
    EXPECT_EQ(kb.text(), std::string("!echo now"));
    EXPECT_EQ(kb.app->queued_count(), size_t{0});
    EXPECT_TRUE(kb.shows("A command can run when this is done"));
    model.answer(2);
    EXPECT_TRUE(kb.wait_until([&] { return last_item(kb) == "Done." && !kb.shows("A command can run when this is done"); }));
    EXPECT_TRUE(!contains(model.server.body(1), "echo now"));
    (void)kb.press(KeyCode::Enter);
    EXPECT_TRUE(command_is_over(kb));
    EXPECT_TRUE(contains(command_row(kb).tool_output, "now") && kb.text().empty());
}

TEST(a_message_during_a_command_waits_for_its_end) {
    SlowModel model({chat_text("I see.")});
    model.answer();
    ShellRig rig("proteus_command_message", model.server.url());
    auto agent = rig.agent();
    Keyboard kb(context_of(rig, *agent));
    kb.send("!echo finished");
    kb.send("what is it?");
    EXPECT_EQ(kb.app->queued_count(), size_t{1});
    EXPECT_TRUE(kb.wait_until([&] { return last_item(kb) == "I see."; }));
    EXPECT_EQ(transcript_of(*kb.app), std::string("you: !echo finished | shell | you: what is it? | I see."));
    EXPECT_TRUE(contains(model.server.body(0), "exit_code: 0"));
}

// Ctrl+C stops everything, so what is waiting doesn't start the next turn.
TEST(ctrl_c_sends_no_waiting_message) {
    SlowModel model({chat_text("Done."), chat_text("Too much.")});
    ShellRig rig("proteus_ctrl_c_waiting", model.server.url());
    auto agent = rig.agent();
    Keyboard kb(context_of(rig, *agent));
    begin(kb, model);
    kb.send("in French");
    model.answer();
    // The turn has ended by itself, and the interface doesn't know it yet.
    for (int i = 0; i < 1500; ++i) {
        const auto rows = rig.store.load_messages(agent->session_id());
        if (rows.ok() && rows.value->size() == 2) break;
        usleep(20000);
    }
    usleep(100000);
    (void)kb.ctrl('c');
    EXPECT_TRUE(kb.wait_until([&] { return kb.app->queued_count() == 0; }));
    EXPECT_EQ(kb.text(), std::string("in French"));
    EXPECT_EQ(transcript_of(*kb.app), std::string("you: look around | Done."));

    // The same with a command.
    (void)kb.ctrl('u');
    kb.send("!" + shell_command(rig.cfg.shell, {"--print-until", rig.ws + "/never.txt"}));
    kb.send("what is it?");
    (void)kb.ctrl('c');
    EXPECT_TRUE(command_is_over(kb));
    EXPECT_EQ(kb.text(), std::string("what is it?"));
    EXPECT_EQ(model.asked.load(), size_t{1});
}

// Esc takes back what is waiting before it stops anything. A command that is being written can't be a part of that.
TEST(a_command_makes_way_for_a_message_that_comes_back) {
    SlowModel model({look_around(), chat_text("Done.")});
    ShellRig rig("proteus_command_makes_way", model.server.url());
    auto agent = rig.agent();
    Keyboard kb(context_of(rig, *agent));
    begin(kb, model);
    kb.type("!echo now");
    EXPECT_TRUE(kb.shows("when this is done  ·  Esc stops it"));
    (void)kb.ctrl('u');
    kb.send("in French");
    kb.type("!echo now");
    EXPECT_TRUE(kb.shows("when this is done") && !kb.shows("Esc stops it"));
    (void)kb.press(KeyCode::Escape);
    EXPECT_EQ(kb.text(), std::string("in French"));
    EXPECT_TRUE(kb.shows("↑ brings your command back"));
    (void)kb.press(KeyCode::Up);
    EXPECT_EQ(kb.text(), std::string("!echo now"));
    EXPECT_TRUE(!kb.shows("↑ brings your command back"));
    (void)kb.press(KeyCode::Down);
    EXPECT_EQ(kb.text(), std::string("in French"));
    model.answer(2);
    EXPECT_TRUE(kb.wait_until([&] { return last_item(kb) == "Done."; }));
}

TEST(esc_stops_a_command) {
    ShellRig rig("proteus_command_esc", "http://127.0.0.1:9");
    auto agent = rig.agent();
    Keyboard kb(context_of(rig, *agent));
    kb.send(proteus::process_is_windows_host() ? "!echo before& echo x> started.txt& ping -n 30 127.0.0.1 >nul"
                                               : "!echo before; echo x > started.txt; sleep 30");
    EXPECT_TRUE(kb.wait_until([&] { return file_exists(rig.ws + "/started.txt"); }));
    EXPECT_TRUE(kb.shows("Esc stops it"));
    kb.send("a message");
    EXPECT_TRUE(!contains(kb.screen(101), "Esc stops it"));  // another width, so that nothing comes from the cache of lines
    (void)kb.press(KeyCode::Escape);
    EXPECT_TRUE(kb.text() == "a message" && command_row(kb).running && contains(kb.screen(102), "Esc stops it"));
    (void)kb.press(KeyCode::Escape);
    EXPECT_TRUE(command_is_over(kb));
    // What it had printed until then is kept.
    const TranscriptItem row = command_row(kb);
    EXPECT_TRUE(row.is_error && contains(row.tool_output, "cancelled") && contains(row.tool_output, "\nbefore"));
    EXPECT_TRUE(agent->messages().size() == 1 && proteus::users_command_output(agent->messages()[0]) == row.tool_output);
    (void)kb.ctrl('u');
    EXPECT_TRUE(turn_is_over(kb));
}

TEST(a_command_runs_as_it_was_typed) {
    ShellRig rig("proteus_command_exact", "http://127.0.0.1:9");
    (void)mkdir((rig.ws + "/types").c_str(), 0755);
    write_file_str(rig.ws + "/types/node.txt", "x");
    auto agent = rig.agent();
    proteus::ImageAttachment image;
    image.label = "Image #1";
    image.byte_size = 100;
    Keyboard kb(context_of(rig, *agent));
    kb.app->attach_image(image);
    kb.type("!echo @types/no");
    EXPECT_TRUE(!kb.shows("node.txt"));  // no suggestion that Enter would take
    (void)kb.press(KeyCode::Enter);
    EXPECT_TRUE(command_is_over(kb));
    EXPECT_TRUE(contains(command_row(kb).tool_output, "@types/no") && !contains(command_row(kb).tool_output, "node.txt"));
    EXPECT_EQ(kb.app->pending_image_count(), size_t{1});  // it is for the next prompt
    if (!proteus::process_is_windows_host()) {  // cmd runs only one line
        kb.type("!");
        kb.paste("for i in 1 2\ndo echo \"number $i\"\ndone");
        (void)kb.press(KeyCode::Enter);
        EXPECT_TRUE(command_is_over(kb));
        EXPECT_TRUE(contains(command_row(kb).tool_output, "number 1\nnumber 2"));
        kb.type("!echo one \\");
        (void)kb.press(KeyCode::Enter);
        kb.send("two");
        EXPECT_TRUE(command_is_over(kb));
        EXPECT_TRUE(contains(command_row(kb).tool_output, "one two"));
    }
}

TEST(only_the_first_character_makes_a_command) {
    using proteus::tui::shell_command_in;
    EXPECT_TRUE(shell_command_in("!git status") == "git status");
    EXPECT_TRUE(shell_command_in("!  git status \n") == "git status");
    EXPECT_TRUE(shell_command_in("!") == "" && shell_command_in("! \n") == "");
    for (const char* prompt : {"", " !git status", "\n!git status", "git status!"}) CHECK_CASE(!shell_command_in(prompt), prompt);

    SlowModel model({chat_text("Noted.")});
    model.answer();
    ShellRig rig("proteus_command_first", model.server.url());
    auto agent = rig.agent();
    Keyboard kb(context_of(rig, *agent));
    kb.send("!");
    EXPECT_EQ(kb.text(), std::string("!"));  // nothing to run
    EXPECT_TRUE(kb.shows("Type a command"));
    (void)kb.ctrl('u');
    kb.send(" !important");
    EXPECT_TRUE(kb.wait_until([&] { return last_item(kb) == "Noted."; }));
    EXPECT_EQ(transcript_of(*kb.app), std::string("you: !important | Noted."));
    EXPECT_TRUE(turn_is_over(kb));
    (void)kb.press(KeyCode::Up);
    EXPECT_EQ(kb.text(), std::string(" !important"));  // it doesn't come back as a command
}

// Only an exclamation mark that the user types starts a command. A pasted text can be a picture in Markdown.
TEST(a_pasted_text_is_no_command) {
    const std::string image = "![logo](x.png)";
    SlowModel model({chat_text("A logo.")});
    model.answer();
    ShellRig rig("proteus_pasted_command", model.server.url());
    auto agent = rig.agent();
    Keyboard kb(context_of(rig, *agent));
    kb.paste(image);
    EXPECT_EQ(kb.text(), " " + image);
    EXPECT_TRUE(kb.shows("Sent as a prompt") && !kb.shows("Enter runs it"));
    (void)kb.press(KeyCode::Enter);
    EXPECT_TRUE(kb.wait_until([&] { return last_item(kb) == "A logo."; }));
    EXPECT_EQ(transcript_of(*kb.app), "you: " + image + " | A logo.");
    EXPECT_TRUE(turn_is_over(kb));

    // In front of a text as well, but not behind the user's own mark.
    kb.type("b");
    (void)kb.press(KeyCode::Home);
    kb.paste("!a");
    EXPECT_EQ(kb.text(), std::string(" !ab"));
    (void)kb.ctrl('u');
    kb.type("!");
    kb.paste("echo !a");
    EXPECT_EQ(kb.text(), std::string("!echo !a"));
    EXPECT_TRUE(kb.shows("Enter runs it in ") && !kb.shows("Sent as a prompt"));
}

TEST(a_text_from_the_editor_is_no_command_unless_it_was_one) {
    const FakeEditor image("![logo](x.png)\n"), command("!git log\n");
    for (const std::string before : {"", "Look:", " !important"}) {
        Keyboard kb(image.context);
        kb.type(before);
        (void)kb.ctrl('x');
        CHECK_CASE(kb.text() == " ![logo](x.png)", before + " has become " + kb.text());
    }
    Keyboard kb(command.context);
    kb.type("!git status");
    (void)kb.ctrl('x');
    EXPECT_EQ(kb.text(), std::string("!git log"));
}

TEST(a_waiting_message_never_becomes_a_command) {
    for (const std::string message : {" !important", " /exit doesn't work"}) {
        SlowModel model({look_around(), chat_text("Done.")});
        ShellRig rig("proteus_command_waiting", model.server.url());
        auto agent = rig.agent();
        Keyboard kb(context_of(rig, *agent));
        begin(kb, model);
        kb.send(message);
        CHECK_CASE(kb.app->queued_count() == 1 && kb.text().empty() && kb.shows("Waiting:" + message), message);
        (void)kb.press(KeyCode::Escape);
        CHECK_CASE(kb.text() == message, message + " came back as " + kb.text());
        CHECK_CASE(kb.press(KeyCode::Enter) && kb.app->queued_count() == 1, message);
        model.answer(2);
        EXPECT_TRUE(kb.wait_until([&] { return last_item(kb) == "Done."; }));
        // The space is only for Proteus.
        CHECK_CASE(contains(model.server.body(1), message.substr(1)) && !contains(model.server.body(1), message), message);
    }
}

TEST(no_command_runs_without_the_shell_tool) {
    for (const bool no_tools : {true, false}) {
        ShellRig rig("proteus_command_off", "http://127.0.0.1:9");
        if (no_tools) rig.cfg.enable_tools = false;
        else rig.cfg.disabled_tools = {"shell"};
        const std::string why = no_tools ? "No command runs with --no-tools" : "The shell tool is disabled", command = "echo x>ran.txt";
        auto agent = rig.agent();
        Keyboard kb(context_of(rig, *agent));
        kb.send("!" + command);
        CHECK_CASE(kb.shows(why + "  ·  Start with a space to send it") && !kb.shows("Enter runs it"), why);
        CHECK_CASE(kb.text() == "!" + command && kb.app->items().empty(), why);
        const auto res = agent->run_users_command(command);
        CHECK_CASE(res.is_error && res.output == why + "." && agent->messages().empty() && !file_exists(rig.ws + "/ran.txt"), why);
    }
}

TEST(a_command_that_is_denied_stays_out) {
    ShellRig rig("proteus_command_denied", "http://127.0.0.1:9");
    rig.perms.add_rule({proteus::PermissionEffect::Deny, "shell", "echo secret*", "config"});
    auto agent = rig.agent();
    Keyboard kb(context_of(rig, *agent));
    kb.send("!echo secret");
    EXPECT_TRUE(command_is_over(kb));
    EXPECT_TRUE(command_row(kb).is_error && kb.shows("deny permission rule") && kb.shows("not run"));
    EXPECT_TRUE(!kb.shows("added to the conversation") && agent->messages().empty());
    // It is logged, and so the session is there, too. What runs first gives it a title.
    const auto title = [&] {
        const auto session = rig.store.get_session(agent->session_id());
        return session.ok() ? session.value->title : "no session";
    };
    EXPECT_EQ(title(), std::string());
    kb.send("!echo open");
    EXPECT_TRUE(command_is_over(kb));
    EXPECT_EQ(title(), std::string("!echo open"));
}

TEST(the_user_hears_that_a_command_is_not_saved) {
    ShellRig rig("proteus_command_unsaved", "http://127.0.0.1:9");
    auto agent = rig.agent();
    Keyboard kb(saving_context_of(rig, *agent));
    sqlite3* db = nullptr;
    EXPECT_TRUE(sqlite3_open((rig.ws + "/state.db").c_str(), &db) == SQLITE_OK &&
                sqlite3_exec(db, "CREATE TRIGGER broken BEFORE INSERT ON messages BEGIN SELECT RAISE(FAIL, 'disk is full'); END",
                             nullptr, nullptr, nullptr) == SQLITE_OK);
    sqlite3_close(db);
    for (const bool first : {true, false}) {
        kb.send("!echo hi");
        EXPECT_TRUE(command_is_over(kb));
        const std::string last = last_item(kb);
        CHECK_CASE(contains(last, "This session could not be saved (disk is full)") == first, last);
    }
}

TEST(commands_come_back_after_a_restart) {
    ScriptedServer server({chat_text("Two commands.")});
    ShellRig rig("proteus_command_resume", server.url());
    auto agent = rig.agent();
    std::vector<std::string> before, after;
    const auto rows = [](const Keyboard& kb) {
        std::vector<std::string> out;
        for (const TranscriptItem& it : kb.app->items()) {
            out.push_back(it.text + "|" + it.tool_name + "|" + it.tool_output + (it.typed ? "|typed" : "") +
                          (it.is_error ? "|failed" : "") + (it.expanded ? "|open" : "") + (it.running ? "|runs" : ""));
        }
        return out;
    };
    {
        Keyboard kb(context_of(rig, *agent));
        for (const char* command : {"!echo one", "!exit 3"}) {
            kb.send(command);
            EXPECT_TRUE(command_is_over(kb));
        }
        before = rows(kb);
    }
    EXPECT_EQ(before.size(), size_t{4});
    agent = rig.agent(agent->session_id());
    Keyboard kb(context_of(rig, *agent));
    kb.app->sync_from_session();
    after = rows(kb);
    EXPECT_TRUE(after == before);
    EXPECT_TRUE(kb.shows("!exit 3") && kb.shows("exit_code: 3") && kb.shows("added to the conversation"));

    // The system prompt, which comes only now, still tells the model which notes are from Proteus.
    kb.send("what was that?");
    EXPECT_TRUE(kb.wait_until([&] { return last_item(kb) == "Two commands."; }));
    std::string tag;
    EXPECT_TRUE(proteus::users_command_output(agent->messages()[0], &tag).has_value() && !tag.empty());
    const std::string body = server.body(0);
    EXPECT_TRUE(body.find("<proteus-note " + tag + ">") < body.find("\"role\":\"user\""));
}
}  // namespace
