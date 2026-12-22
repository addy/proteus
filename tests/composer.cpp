// The composer: what the keys do to a prompt that is being written, and to the prompts before it.
#include "mock_model.hpp"
#include "support.hpp"

#include "core/agent_loop.hpp"
#include "core/replay.hpp"
#include "tui/terminal.hpp"
#include "tui/tui_app.hpp"

#include <atomic>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <unistd.h>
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
    std::atomic<bool> go{false};
    ScriptedServer server([&](const std::string&, const std::string&) {
        while (!go.load()) usleep(10000);
        return std::string("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    });
    AgentRig rig("proteus_unsent_prompts", server.url());
    auto agent = rig.agent();
    Keyboard kb(context_of(rig, *agent));
    kb.send("the turn that fails");
    kb.send("second");
    kb.send("third");
    kb.type("a draft");
    go.store(true);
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
         }) {
        CHECK_CASE(fate_of(text) == "sent", text);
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

}  // namespace
