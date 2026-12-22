// The terminal interface: drawing, input, Markdown and images.
#include "support.hpp"

#include "core/bg_tracker.hpp"
#include "hooks/hooks.hpp"
#include "llm/provider.hpp"
#include "mcp/mcp_client.hpp"
#include "net/http_client.hpp"
#include "overlay/overlay.hpp"
#include "security/permissions.hpp"
#include "tools/tools.hpp"
#include "tui/markdown.hpp"
#include "tui/terminal.hpp"
#include "tui/tui_app.hpp"

#include <string>
#include <string_view>
#include <vector>

namespace {

// --- Milestone 4: libgrapheme Width, CellBuffer & DEC Mode 2026 DiffRenderer ---

TEST(tui_grapheme_and_cell_diff) {
    using namespace proteus::tui;

    // ASCII, combining acute accent (e + U+0301 -> 1 grapheme, width 1), CJK (width 4), Emoji ZWJ family (1 grapheme, width 2)
    auto g_comb = split_graphemes("e\xCC\x81");
    EXPECT_EQ(g_comb.size(), static_cast<size_t>(1));
    EXPECT_EQ(static_cast<int>(g_comb[0].width), 1);

    EXPECT_EQ(display_width("hello"), 5);
    EXPECT_EQ(display_width("\xE6\x97\xA5\xE6\x9C\xAC"), 4);  // 日本

    // 👨‍👩‍👧‍👦 (ZWJ family sequence)
    const char* zwj_family = "\xF0\x9F\x91\xA8\xE2\x80\x8D\xF0\x9F\x91\xA9\xE2\x80\x8D\xF0\x9F\x91\xA7\xE2\x80\x8D\xF0\x9F\x91\xA6";
    auto g_zwj = split_graphemes(zwj_family);
    EXPECT_EQ(g_zwj.size(), static_cast<size_t>(1));
    EXPECT_EQ(static_cast<int>(g_zwj[0].width), 2);
    EXPECT_EQ(display_width(zwj_family), 2);

    std::string trunc = truncate_display("abcdefghij", 6);
    EXPECT_TRUE(display_width(trunc) <= 6);

    // CellBuffer wide-char placement + overwrite safety + rounded box
    Theme th;
    CellBuffer buf(40, 10);
    buf.clear(make_style(th.fg, th.bg));
    buf.draw_box(Rect{0, 0, 40, 10}, make_style(th.border, th.bg), make_style(th.fg, th.bg), true, "Proteus");
    EXPECT_EQ(buf.at(0, 0).text, std::string("╭"));
    EXPECT_EQ(buf.at(39, 9).text, std::string("╯"));

    buf.put_text(2, 2, 20, "\xE6\x97\xA5" "A", make_style(th.accent, th.bg));
    EXPECT_EQ(static_cast<int>(buf.at(2, 2).width), 2);
    EXPECT_TRUE(buf.at(3, 2).continuation);
    EXPECT_EQ(buf.at(4, 2).text, std::string("A"));

    // Overwriting the continuation half clears the lead wide cell cleanly
    buf.set_cell(3, 2, "X", 1, make_style(th.fg, th.bg));
    EXPECT_EQ(buf.at(2, 2).text, std::string(" "));
    EXPECT_EQ(buf.at(3, 2).text, std::string("X"));

    // DEC Mode 2026 DiffRenderer: default theme inherits terminal bg (no 48;2;) with Truecolor fg
    DiffRenderer dr;
    std::string full_frame = dr.render(buf);
    EXPECT_TRUE(full_frame.starts_with("\x1b[?2026h"));
    EXPECT_TRUE(full_frame.ends_with("\x1b[?2026l"));
    EXPECT_TRUE(full_frame.find("48;2;") == std::string::npos);

    // Explicit Truecolor RGB cells emit 38;2;R;G;B cleanly
    buf.set_cell(5, 5, "T", 1, make_style(Rgb{88, 166, 255}, th.bg));
    std::string rgb_frame = dr.render(buf);
    EXPECT_TRUE(rgb_frame.find("38;2;88;166;255") != std::string::npos);

    // Identical frame emits zero bytes!
    std::string noop_frame = dr.render(buf);
    EXPECT_TRUE(noop_frame.empty());

    // Single cell mutation emits tiny synchronized delta
    buf.set_cell(10, 5, "Z", 1, make_style(th.success, th.bg, kAttrBold));
    std::string delta_frame = dr.render(buf);
    EXPECT_TRUE(delta_frame.starts_with("\x1b[?2026h"));
    EXPECT_TRUE(delta_frame.ends_with("\x1b[?2026l"));
    EXPECT_TRUE(delta_frame.find("Z") != std::string::npos);
    EXPECT_TRUE(delta_frame.size() < full_frame.size() / 4);
}

// --- Milestone 4: Kitty Keyboard Protocol, Bracketed Paste & SGR 1006 Mouse Parser ---

TEST(tui_input_parser) {
    using namespace proteus::tui;

    InputParser parser;
    std::vector<InputEvent> evs;

    // Kitty Shift+Enter (`CSI 13;2u`), plain Enter (`CSI 13u`), Ctrl+B (`CSI 98;5u`), BackTab (`CSI Z`)
    parser.feed("\x1b[13;2u\x1b[13u\x1b[98;5u\x1b[Z", evs);
    EXPECT_EQ(evs.size(), static_cast<size_t>(4));
    EXPECT_EQ(evs[0].key, KeyCode::Enter);
    EXPECT_TRUE((evs[0].mods & kModShift) != 0);
    EXPECT_EQ(evs[1].key, KeyCode::Enter);
    EXPECT_EQ(static_cast<int>(evs[1].mods), 0);
    EXPECT_EQ(evs[2].key, KeyCode::Char);
    EXPECT_EQ(evs[2].text, std::string("b"));
    EXPECT_TRUE((evs[2].mods & kModCtrl) != 0);
    EXPECT_EQ(evs[3].key, KeyCode::BackTab);

    // Bracketed paste delivered across two separate reads
    evs.clear();
    parser.feed("\x1b[200~hello\nwo", evs);
    EXPECT_TRUE(evs.empty());
    parser.feed("rld!\x1b[201~", evs);
    EXPECT_EQ(evs.size(), static_cast<size_t>(1));
    EXPECT_EQ(evs[0].kind, InputEvent::Kind::Paste);
    EXPECT_EQ(evs[0].text, std::string("hello\nworld!"));

    // SGR 1006 Mouse wheel up + left click press/release
    evs.clear();
    parser.feed("\x1b[<64;12;5M\x1b[<0;8;4M\x1b[<0;8;4m", evs);
    EXPECT_EQ(evs.size(), static_cast<size_t>(3));
    EXPECT_EQ(evs[0].kind, InputEvent::Kind::Mouse);
    EXPECT_EQ(evs[0].mouse_kind, MouseKind::WheelUp);
    EXPECT_EQ(evs[0].mouse_x, 11);
    EXPECT_EQ(evs[0].mouse_y, 4);
    EXPECT_EQ(evs[1].mouse_kind, MouseKind::Press);
    EXPECT_EQ(evs[1].mouse_button, 0);
    EXPECT_EQ(evs[2].mouse_kind, MouseKind::Release);

    // Lone trailing ESC stays pending until flush_pending_escape()
    evs.clear();
    parser.feed("\x1b", evs);
    EXPECT_TRUE(evs.empty());
    EXPECT_TRUE(parser.has_pending_escape());
    parser.flush_pending_escape(evs);
    EXPECT_EQ(evs.size(), static_cast<size_t>(1));
    EXPECT_EQ(evs[0].key, KeyCode::Escape);

    // APC (Kitty graphics reply), OSC 11 (background RGB), and DA1 replies are swallowed cleanly
    evs.clear();
    parser.feed("\x1b_Gi=31;OK\x1b\\\x1b]11;rgb:1c1b/1b1a/2929\x1b\\\x1b[?62;22ca", evs);
    EXPECT_EQ(evs.size(), static_cast<size_t>(1));
    EXPECT_EQ(evs[0].key, KeyCode::Char);
    EXPECT_EQ(evs[0].text, std::string("a"));

    // Terminal capability probe parser + Kitty Graphics encoders
    TerminalCapabilities dark_caps;
    parse_terminal_probe_response("\x1b_Gi=31;OK\x1b\\\x1b]11;rgb:1c1b/1b1a/2929\x1b\\\x1b[6;16;8t\x1b[?62;22c", dark_caps);
    EXPECT_TRUE(dark_caps.kitty_graphics);
    EXPECT_TRUE(dark_caps.bg_known);
    EXPECT_TRUE(!dark_caps.light_bg);
    EXPECT_EQ(dark_caps.cell_px_h, 16);
    EXPECT_EQ(dark_caps.cell_px_w, 8);

    TerminalCapabilities light_caps;
    parse_terminal_probe_response("\x1b]11;rgb:fafa/fafa/fafa\x07\x1b[?62;22c", light_caps);
    EXPECT_TRUE(!light_caps.kitty_graphics);
    EXPECT_TRUE(light_caps.bg_known);
    EXPECT_TRUE(light_caps.light_bg);

    std::string tx = kitty_encode_transmit_png(77, "\x89PNG\r\n\x1a\nTEST");
    EXPECT_TRUE(tx.find("\x1b_Ga=t,f=100,t=d,i=77,q=2,m=0;") != std::string::npos);
    std::string pl = kitty_encode_place(77, 1, 2, 1, 0, 6);
    EXPECT_TRUE(pl.find("\x1b[2;3H\x1b_Ga=p,i=77,p=1,r=6,z=1,C=1,q=2\x1b\\") != std::string::npos);
    std::string del = kitty_encode_delete(77, 1, false);
    EXPECT_EQ(del, std::string("\x1b_Ga=d,d=i,i=77,p=1,q=2\x1b\\"));
}

// Windows delivers characters that aren't on the keyboard layout in a way of its own. These events are recorded.
TEST(every_character_from_a_windows_console_arrives) {
    constexpr uint16_t kAlt = 18, kNumber6 = 102;
    proteus::tui::WindowsKeyText keys;
    std::string text;
    auto press = [&](uint16_t key, uint16_t utf16) {
        keys.add(true, key, utf16, text);
        keys.add(false, key, utf16, text);
    };
    auto type_number = [&](uint16_t utf16) {
        keys.add(true, kAlt, 0, text);
        press(kNumber6, 0);
        keys.add(false, kAlt, utf16, text);
    };
    press('A', 'a');
    press(0, 0x00FC);       // a letter from another layout
    type_number(0x20AC);
    type_number(0x2013);
    type_number(0xD83C);    // an emoji comes in two halves
    type_number(0xDF52);
    keys.add(true, kAlt, 0, text);  // Alt alone
    keys.add(false, kAlt, 0, text);
    keys.add(true, 0, 0xD83C, text);  // some terminals send the halves as normal keys
    keys.add(true, 0, 0xDF52, text);
    press('Z', 'z');
    EXPECT_EQ(text, std::string("aü€–🍒🍒z"));

    // Half a character from before a reset doesn't change what comes next
    text.clear();
    type_number(0xD83C);
    keys.reset();
    press('B', 'b');
    EXPECT_EQ(text, std::string("b"));
}

// --- Milestone 4: Incremental Markdown, Syntax Lexer & Colored Unified Diff ---

TEST(tui_markdown_and_highlighter) {
    using namespace proteus::tui;

    Theme th;
    std::string md =
        "# Heading One\n"
        "> Quoted note with **bold** and `code`\n"
        "- Bullet item one\n"
        "```ts\n"
        "const x: number = 42; // comment\n"
        "async function run() {\n";  // intentionally unclosed streaming fence!

    auto lines = render_markdown(md, 60, th, th.bg);
    EXPECT_TRUE(lines.size() >= 6);

    bool found_kw_color = false;
    bool found_comment_color = false;
    for (const auto& ln : lines) {
        for (const auto& sp : ln.spans) {
            if (sp.text == "const" && sp.style.fg == th.syn_keyword) found_kw_color = true;
            if (sp.text.find("// comment") != std::string::npos && sp.style.fg == th.syn_comment) {
                found_comment_color = true;
            }
        }
    }
    EXPECT_TRUE(found_kw_color);
    EXPECT_TRUE(found_comment_color);

    // Unified diff coloring
    auto dlines = render_unified_diff(
        "--- a/foo.cpp\n+++ b/foo.cpp\n@@ -1,2 +1,2 @@\n-old_val\n+new_val\n", 50, th);
    EXPECT_TRUE(dlines.size() >= 5);
    bool has_del_bg = false, has_add_bg = false;
    for (const auto& ln : dlines) {
        if (ln.has_line_bg && ln.line_bg == th.diff_del_bg) has_del_bg = true;
        if (ln.has_line_bg && ln.line_bg == th.diff_add_bg) has_add_bg = true;
    }
    EXPECT_TRUE(has_del_bg);
    EXPECT_TRUE(has_add_bg);
}

// --- Milestone 4: Headless TuiApp Full-Frame, Sidebar, Composer & Modal Stack ---

TEST(tui_headless_frame_render) {
    using namespace proteus::tui;

    auto overlay = proteus::OverlayFS::create_default();
    proteus::PermissionEngine perms;
    perms.set_yolo(false);
    proteus::HookEngine hooks;
    EXPECT_TRUE(hooks.load_js_plugin_source(
        "tui-status",
        R"JS(
        export default function(agent) {
          agent.setStatusSlot("pleroma", "connected");
          agent.registerCommand("deploy", "Deploy helper", (ui) => ui.notify("deployed!"));
        }
        )JS").ok());

    proteus::HttpClient http;
    proteus::McpManager mcp(&http, nullptr, &perms);
    proteus::McpServerConfig mcfg;
    mcfg.name = "atlassian";
    mcfg.transport = proteus::McpTransportKind::StreamableHttp;
    mcfg.url = "https://mcp.atlassian.com/v2/mcp";
    mcp.add_server_config(mcfg);

    TuiContext ctx;
    ctx.version = "0.5.1";
    ctx.overlay = &overlay;
    ctx.permissions = &perms;
    ctx.mcp = &mcp;
    ctx.hooks = &hooks;

    TuiApp app(ctx);
    CellBuffer buf(120, 36);

    // 1. Welcome state: sidebar is OFF by default (Claude Code style), ribbon P mark & plugin status slot rendered
    auto mw = overlay.read_overlay_file("icons/mark-white.png");
    auto mb = overlay.read_overlay_file("icons/mark-black.png");
    EXPECT_TRUE(mw.ok() && mw.value->content.starts_with("\x89PNG"));
    EXPECT_TRUE(mb.ok() && mb.value->content.starts_with("\x89PNG"));
    EXPECT_TRUE(!app.sidebar_visible());
    app.render_frame(buf, 120, 36);
    EXPECT_TRUE(buffer_contains(buf, "proteus"));
    EXPECT_TRUE(buffer_contains(buf, "▗█"));
    EXPECT_TRUE(buffer_contains(buf, "▝█▙"));
    EXPECT_TRUE(buffer_contains(buf, "███████▘"));
    EXPECT_TRUE(!buffer_contains(buf, "MCP SERVERS"));
    EXPECT_TRUE(buffer_contains(buf, "pleroma: connected"));
    EXPECT_TRUE(buffer_contains(buf, "auto"));
    EXPECT_TRUE(!buffer_contains(buf, " AUTO "));
    EXPECT_TRUE(!buffer_contains(buf, "Ready"));

    // 2. Rich transcript (User + Assistant Markdown/Inline Thinking Summary + Tool diff row + Code Mode row)
    app.add_user_item("Inspect main.cpp and run a quick check.");
    app.add_assistant_item("Here is a **summary** with `code_exec`:\n```cpp\nint main() { return 0; }\n```",
                           "Checking `workspace` layout first.");
    app.add_tool_item("tc_1", "edit", R"({"path":"src/main.cpp"})",
                      proteus::ToolExecutionResult{"Edited src/main.cpp", false,
                                                   "@@ -1,1 +1,1 @@\n-old\n+new\n", "allow"});
    app.add_tool_item("tc_2", "code_exec", R"({"code":"const n = 1 + 2;\nreturn n;"})",
                      proteus::ToolExecutionResult{"3", false, "", "allow"});

    app.render_frame(buf, 120, 36);
    EXPECT_TRUE(buffer_contains(buf, "Inspect main.cpp"));
    EXPECT_TRUE(buffer_contains(buf, "Checking workspace layout first."));
    EXPECT_TRUE(buffer_contains(buf, "· summary"));
    EXPECT_TRUE(!buffer_contains(buf, "▸ thought"));
    EXPECT_TRUE(buffer_contains(buf, "edit"));
    EXPECT_TRUE(buffer_contains(buf, "code_exec"));

    // Long multi-line reasoning caps cleanly when collapsed and expands in full via Ctrl+O. It follows an edit,
    // because next to a read-only step it is part of the "Explored" row.
    app.add_tool_item("tc_3", "edit", R"({"path":"src/util.cpp"})",
                      proteus::ToolExecutionResult{"Edited src/util.cpp", false, "", "allow"});
    app.add_assistant_item(
        "",
        "Line one of reasoning.\nLine two of reasoning.\nLine three of reasoning.\n"
        "Line four of reasoning.\nLine five hidden tail.\nLine six hidden tail.");
    app.render_frame(buf, 120, 36);
    EXPECT_TRUE(buffer_contains(buf, "Line one of reasoning."));
    EXPECT_TRUE(buffer_contains(buf, "+2 lines"));
    EXPECT_TRUE(!buffer_contains(buf, "Line six hidden tail."));

    InputEvent ctrl_o; ctrl_o.kind = InputEvent::Kind::Key; ctrl_o.key = KeyCode::Char;
    ctrl_o.mods = kModCtrl; ctrl_o.text = "o";
    EXPECT_TRUE(app.handle_event(ctrl_o));
    app.render_frame(buf, 120, 36);
    EXPECT_TRUE(buffer_contains(buf, "Line six hidden tail."));
    EXPECT_TRUE(app.handle_event(ctrl_o));

    // 3. Composer typing + Shift+Enter newline + Ctrl+B toggles sidebar ON and OFF
    InputEvent k_a; k_a.kind = InputEvent::Kind::Key; k_a.key = KeyCode::Char; k_a.text = "h";
    InputEvent k_b; k_b.kind = InputEvent::Kind::Key; k_b.key = KeyCode::Char; k_b.text = "i";
    InputEvent k_nl; k_nl.kind = InputEvent::Kind::Key; k_nl.key = KeyCode::Enter; k_nl.mods = kModShift;
    InputEvent k_c; k_c.kind = InputEvent::Kind::Key; k_c.key = KeyCode::Char; k_c.text = "!";
    EXPECT_TRUE(app.handle_event(k_a));
    EXPECT_TRUE(app.handle_event(k_b));
    EXPECT_TRUE(app.handle_event(k_nl));
    EXPECT_TRUE(app.handle_event(k_c));
    EXPECT_EQ(app.composer_text(), std::string("hi\n!"));

    InputEvent ctrl_b; ctrl_b.kind = InputEvent::Kind::Key; ctrl_b.key = KeyCode::Char;
    ctrl_b.mods = kModCtrl; ctrl_b.text = "b";
    EXPECT_TRUE(app.handle_event(ctrl_b));
    EXPECT_TRUE(app.sidebar_visible());
    app.render_frame(buf, 120, 36);
    EXPECT_TRUE(buffer_contains(buf, "SKILLS"));

    // Narrow terminal auto-hides sidebar even when toggled on
    CellBuffer narrow(80, 24);
    app.render_frame(narrow, 80, 24);
    EXPECT_TRUE(buffer_contains(narrow, "proteus"));
    EXPECT_TRUE(!buffer_contains(narrow, "MCP SERVERS"));

    EXPECT_TRUE(app.handle_event(ctrl_b));
    EXPECT_TRUE(!app.sidebar_visible());

    // 4. Slash Command Palette modal (Ctrl+P -> shows /model, /effort, /mode, plugin /deploy)
    InputEvent ctrl_p; ctrl_p.kind = InputEvent::Kind::Key; ctrl_p.key = KeyCode::Char;
    ctrl_p.mods = kModCtrl; ctrl_p.text = "p";
    EXPECT_TRUE(app.handle_event(ctrl_p));
    EXPECT_TRUE(app.has_modal());
    app.render_frame(buf, 120, 36);
    EXPECT_TRUE(buffer_contains(buf, "Command Palette"));
    EXPECT_TRUE(buffer_contains(buf, "/model"));
    // Filter Command Palette to verify plugin command /deploy regardless of built-in command count
    for (const char* ch : {"d", "e", "p"}) {
        InputEvent k; k.kind = InputEvent::Kind::Key; k.key = KeyCode::Char; k.text = ch;
        EXPECT_TRUE(app.handle_event(k));
    }
    app.render_frame(buf, 120, 36);
    EXPECT_TRUE(buffer_contains(buf, "/deploy"));

    InputEvent esc; esc.kind = InputEvent::Kind::Key; esc.key = KeyCode::Escape;
    EXPECT_TRUE(app.handle_event(esc));
    EXPECT_TRUE(!app.has_modal());

    // 5. Inline Approval Dock (replaces floating permission modal!) renders diff & closes on 'y'
    app.open_permission_preview(proteus::PermissionRequest{
        "edit", "src/app.cpp", "Apply patch to src/app.cpp", "@@ -1 +1 @@\n-bad\n+good"});
    EXPECT_TRUE(app.has_permission_dock());
    EXPECT_TRUE(!app.has_modal());  // Never opens a floating centered modal!
    app.render_frame(buf, 120, 36);
    EXPECT_TRUE(buffer_contains(buf, "Allow edit"));
    EXPECT_TRUE(buffer_contains(buf, "1. Yes, allow once"));
    EXPECT_TRUE(buffer_contains(buf, "Inspect main.cpp"));  // Transcript remains visible above dock!
    InputEvent ky; ky.kind = InputEvent::Kind::Key; ky.key = KeyCode::Char; ky.text = "y";
    EXPECT_TRUE(app.handle_event(ky));
    EXPECT_TRUE(!app.has_permission_dock());

    // Inline approval dock option '4' enters deny feedback mode and resolves on Enter
    app.open_permission_preview(proteus::PermissionRequest{
        "shell", "rm foo.txt", "Delete foo.txt", ""});
    InputEvent k4; k4.kind = InputEvent::Kind::Key; k4.key = KeyCode::Char; k4.text = "4";
    EXPECT_TRUE(app.handle_event(k4));
    EXPECT_TRUE(app.has_permission_dock());
    app.render_frame(buf, 120, 36);
    EXPECT_TRUE(buffer_contains(buf, "Tell Proteus what to do instead"));
    InputEvent kent; kent.kind = InputEvent::Kind::Key; kent.key = KeyCode::Enter;
    EXPECT_TRUE(app.handle_event(kent));
    EXPECT_TRUE(!app.has_permission_dock());

    // 6. Inline /mode picker dock switches approval mode
    app.open_mode_picker();
    EXPECT_TRUE(app.has_picker_dock());
    app.render_frame(buf, 120, 36);
    EXPECT_TRUE(buffer_contains(buf, "Approval Mode"));
    InputEvent kdown; kdown.kind = InputEvent::Kind::Key; kdown.key = KeyCode::Down;
    EXPECT_TRUE(app.handle_event(kdown));
    EXPECT_TRUE(app.handle_event(kent));
    EXPECT_TRUE(!app.has_picker_dock());
    EXPECT_EQ(perms.mode(), proteus::ApprovalMode::Ask);

    // 7. Interactive /mcp inline dock & auth submenu (Enter -> server actions -> Esc back -> Esc close)
    app.open_mcp_picker(false);
    EXPECT_TRUE(app.has_picker_dock());
    app.render_frame(buf, 120, 36);
    EXPECT_TRUE(buffer_contains(buf, "MCP Servers"));
    EXPECT_TRUE(buffer_contains(buf, "atlassian"));
    EXPECT_TRUE(app.handle_event(kent));
    EXPECT_TRUE(app.has_picker_dock());
    app.render_frame(buf, 120, 36);
    EXPECT_TRUE(buffer_contains(buf, "MCP · atlassian"));
    EXPECT_TRUE(buffer_contains(buf, "Sign in (OAuth)"));
    EXPECT_TRUE(app.handle_event(esc));
    EXPECT_TRUE(app.has_picker_dock());
    app.render_frame(buf, 120, 36);
    EXPECT_TRUE(buffer_contains(buf, "MCP Servers"));
    EXPECT_TRUE(app.handle_event(esc));
    EXPECT_TRUE(!app.has_picker_dock());

    // 8. MCP Elicitation dynamic form modal renders fields & cancels on Esc
    app.open_elicitation_preview(proteus::McpElicitationRequest{
        "pleroma",
        "Confirm visibility for new post",
        R"JSON({"type":"object","properties":{"visibility":{"type":"string","enum":["public","unlisted"]},"confirm":{"type":"boolean","default":true}},"required":["visibility"]})JSON",
    });
    app.render_frame(buf, 120, 36);
    EXPECT_TRUE(buffer_contains(buf, "MCP Elicitation (pleroma)"));
    EXPECT_TRUE(buffer_contains(buf, "visibility"));
    EXPECT_TRUE(app.handle_event(esc));
    EXPECT_TRUE(!app.has_modal());

    // 9. Parallel tool batch completion must match each card by tool_id (no stuck spinners)
    {
        size_t start_idx = app.items().size();
        std::vector<proteus::ToolCall> batch = {
            {"gcall_1", "read", R"({"path":"a.cpp"})", ""},
            {"gcall_2", "read", R"({"path":"b.cpp"})", ""},
            {"gcall_3", "read", R"({"path":"c.cpp"})", ""},
            {"gcall_4", "read", R"({"path":"d.cpp"})", ""},
        };
        for (const auto& tc : batch) app.notify_tool_start_for_test(tc);
        EXPECT_EQ(app.items().size(), start_idx + 4);
        for (size_t i = 0; i < 4; ++i) {
            EXPECT_TRUE(app.items()[start_idx + i].running);
        }
        // Complete in forward order (the exact pattern that previously left indices 0 and 1 stuck)
        for (size_t i = 0; i < 4; ++i) {
            app.notify_tool_end_for_test(
                batch[i], {"out_" + std::to_string(i), false, "", "allow"});
        }
        for (size_t i = 0; i < 4; ++i) {
            EXPECT_TRUE(!app.items()[start_idx + i].running);
            EXPECT_EQ(app.items()[start_idx + i].tool_output, "out_" + std::to_string(i));
        }

        // Fallback when provider omits tool_id ("") also closes all parallel cards in FIFO order
        size_t empty_idx = app.items().size();
        proteus::ToolCall e1{"", "read", R"({"path":"e1.cpp"})", ""};
        proteus::ToolCall e2{"", "read", R"({"path":"e2.cpp"})", ""};
        app.notify_tool_start_for_test(e1);
        app.notify_tool_start_for_test(e2);
        app.notify_tool_end_for_test(e1, {"e1_out", false, "", "allow"});
        app.notify_tool_end_for_test(e2, {"e2_out", false, "", "allow"});
        EXPECT_TRUE(!app.items()[empty_idx].running);
        EXPECT_TRUE(!app.items()[empty_idx + 1].running);
        EXPECT_EQ(app.items()[empty_idx].tool_output, std::string("e1_out"));
        EXPECT_EQ(app.items()[empty_idx + 1].tool_output, std::string("e2_out"));
    }

    // Verify DiffRenderer produces valid DEC 2026 frame for full TuiApp screen
    DiffRenderer dr;
    std::string ansi = dr.render(buf);
    EXPECT_TRUE(ansi.starts_with("\x1b[?2026h"));
    EXPECT_TRUE(ansi.ends_with("\x1b[?2026l"));
}

TEST(tui_bg_tray_below_prompt) {
    proteus::BackgroundTracker tracker;
    tracker.register_shell("bg_test1", "make -j8 test", "build-tests", true, nullptr);
    tracker.append_output("bg_test1", "compiling src/core/bg_tracker.cpp\n");
    tracker.register_subagent("sa_test1", "Codebase Researcher", "Inspect TUI layout", false, true, nullptr);
    tracker.update_subagent_progress("sa_test1", 2, 3, "grep draw_composer");
    tracker.append_activity_line("sa_test1", "→ grep draw_composer");

    proteus::WatchRequest tw;
    tw.kind = proteus::WatcherKind::Timer;
    tw.delay_ms = 60000;
    tw.label = "deploy-check";
    auto wid = tracker.add_watcher(tw);
    EXPECT_TRUE(wid.ok());

    proteus::tui::TuiContext tctx;
    tctx.bg_tracker = &tracker;
    proteus::tui::TuiApp app(tctx);

    proteus::tui::CellBuffer buf;
    app.render_frame(buf, 110, 30);

    auto row_text = [&](int y) {
        std::string out;
        for (int x = 0; x < buf.cols(); ++x) {
            const auto& c = buf.at(x, y);
            if (!c.continuation) out += c.text;
        }
        return out;
    };

    // Locate prompt composer row (`❯`) and verify background tray rows render BELOW it & ABOVE status bar!
    int prompt_row = -1;
    int subagent_row = -1;
    int shell_row = -1;
    for (int y = 0; y < buf.rows() - 1; ++y) {
        std::string line = row_text(y);
        if (line.find("❯") != std::string::npos) prompt_row = y;
        if (line.find("Codebase Researcher") != std::string::npos) subagent_row = y;
        if (line.find("$make -j8 test") != std::string::npos) shell_row = y;
    }
    EXPECT_TRUE(prompt_row >= 0);
    EXPECT_TRUE(subagent_row > prompt_row);
    EXPECT_TRUE(shell_row > prompt_row);
    EXPECT_TRUE(subagent_row < buf.rows() - 1);

    // Status bar shows Agy-style task count + /tasks hint
    std::string status = row_text(buf.rows() - 1);
    EXPECT_TRUE(status.find("3 task(s)") != std::string::npos);
    EXPECT_TRUE(status.find("/tasks") != std::string::npos);

    // Ctrl+T expands below-the-prompt interactive inspector
    proteus::tui::InputEvent ctrl_t;
    ctrl_t.kind = proteus::tui::InputEvent::Kind::Key;
    ctrl_t.key = proteus::tui::KeyCode::Char;
    ctrl_t.mods = proteus::tui::kModCtrl;
    ctrl_t.text = "t";
    EXPECT_TRUE(app.handle_event(ctrl_t));
    EXPECT_TRUE(app.bg_tray_expanded());

    app.render_frame(buf, 110, 30);
    std::string expanded_dump;
    for (int y = 0; y < buf.rows(); ++y) {
        expanded_dump += row_text(y) + "\n";
    }
    EXPECT_TRUE(expanded_dump.find("Background Tasks") != std::string::npos);
    EXPECT_TRUE(expanded_dump.find("grep draw_composer") != std::string::npos);
    EXPECT_TRUE(expanded_dump.find("k kill/cancel") != std::string::npos);

    // Esc collapses inspector back cleanly
    proteus::tui::InputEvent esc;
    esc.kind = proteus::tui::InputEvent::Kind::Key;
    esc.key = proteus::tui::KeyCode::Escape;
    EXPECT_TRUE(app.handle_event(esc));
    EXPECT_TRUE(!app.bg_tray_expanded());

    // Successfully completed background shells & subagents auto-clear from the UI tray and status bar,
    // while remaining queryable via bg_list (include_dismissed=true) and get_snapshot().
    tracker.finish_item("bg_test1", proteus::BgItemState::Completed, 0, "exit 0", "all passed");
    tracker.finish_item("sa_test1", proteus::BgItemState::Completed, 0, "done", "layout ok");
    EXPECT_EQ(tracker.visible_count(), static_cast<size_t>(1));  // only running timer watcher remains
    EXPECT_EQ(tracker.list_snapshots(/*include_dismissed=*/true).size(), static_cast<size_t>(3));
    auto sa_snap = tracker.get_snapshot("sa_test1");
    EXPECT_TRUE(sa_snap.ok() && sa_snap.value->state == proteus::BgItemState::Completed);

    app.render_frame(buf, 110, 30);
    std::string after_done_dump;
    for (int y = 0; y < buf.rows() - 1; ++y) after_done_dump += row_text(y) + "\n";
    EXPECT_TRUE(after_done_dump.find("Codebase Researcher") == std::string::npos);
    EXPECT_TRUE(after_done_dump.find("$make -j8 test") == std::string::npos);
    EXPECT_TRUE(after_done_dump.find("deploy-check") != std::string::npos);
    EXPECT_TRUE(row_text(buf.rows() - 1).find("1 task(s)") != std::string::npos);

    // Completing a short one-shot watcher also auto-clears it; cancelling the long timer + dismissing clears all.
    EXPECT_TRUE(tracker.cancel_item(*wid.value).ok());
    EXPECT_EQ(tracker.dismiss_finished(), static_cast<size_t>(1));
    proteus::WatchRequest tw_fast;
    tw_fast.kind = proteus::WatcherKind::Timer;
    tw_fast.delay_ms = 20;
    tw_fast.label = "quick-timer";
    auto wid_fast = tracker.add_watcher(tw_fast);
    EXPECT_TRUE(wid_fast.ok());
    auto wres = tracker.wait_for({*wid_fast.value}, true, 2000);
    EXPECT_TRUE(wres.satisfied);
    EXPECT_EQ(tracker.visible_count(), static_cast<size_t>(0));
    app.render_frame(buf, 110, 30);
    EXPECT_TRUE(row_text(buf.rows() - 1).find("task(s)") == std::string::npos);

    // Failed tasks stay visible in the UI until explicitly dismissed so errors are not silently hidden.
    tracker.register_shell("bg_fail_ui", "make fail", "failing-build", true, nullptr);
    tracker.finish_item("bg_fail_ui", proteus::BgItemState::Failed, 1, "exit 1", "compile error");
    EXPECT_EQ(tracker.visible_count(), static_cast<size_t>(1));
    app.render_frame(buf, 110, 30);
    std::string fail_dump;
    for (int y = 0; y < buf.rows(); ++y) fail_dump += row_text(y) + "\n";
    EXPECT_TRUE(fail_dump.find("$make fail") != std::string::npos);
    EXPECT_TRUE(fail_dump.find("exit 1") != std::string::npos);
}

TEST(image_attachments_and_paste) {
    using namespace proteus::tui;

    // 1. Magic-byte MIME detection
    const std::string png_bytes("\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR", 16);
    const std::string jpg_bytes("\xFF\xD8\xFF\xE0\x00\x10JFIF", 10);
    const std::string gif_bytes("GIF89a\x01\x00\x01\x00", 10);
    const std::string webp_bytes("RIFF\x10\x00\x00\x00WEBP", 12);
    EXPECT_EQ(proteus::detect_image_mime(png_bytes), std::string("image/png"));
    EXPECT_EQ(proteus::detect_image_mime(jpg_bytes), std::string("image/jpeg"));
    EXPECT_EQ(proteus::detect_image_mime(gif_bytes), std::string("image/gif"));
    EXPECT_EQ(proteus::detect_image_mime(webp_bytes), std::string("image/webp"));
    EXPECT_EQ(proteus::detect_image_mime("not an image"), std::string(""));

    // 2. Load from disk + drag-and-drop paste path extraction
    std::string dir = make_temp_dir("proteus_img");
    std::string img1 = dir + "/shot.png";
    std::string img2 = dir + "/photo.jpg";
    write_file_str(img1, png_bytes);
    write_file_str(img2, jpg_bytes);

    auto loaded = proteus::load_image_attachment(img1);
    EXPECT_TRUE(loaded.ok());
    EXPECT_EQ(loaded.value->mime_type, std::string("image/png"));
    EXPECT_EQ(loaded.value->label, std::string("shot.png"));
    EXPECT_EQ(loaded.value->byte_size, png_bytes.size());
    EXPECT_TRUE(!loaded.value->base64_data.empty());

    auto p1 = proteus::extract_image_paths_from_paste("'" + img1 + "'");
    EXPECT_EQ(p1.size(), static_cast<size_t>(1));
    auto p2 = proteus::extract_image_paths_from_paste("\"" + img1 + "\" \"" + img2 + "\"");
    EXPECT_EQ(p2.size(), static_cast<size_t>(2));
    // Normal prose mentioning an image path must never be hijacked
    auto p_text = proteus::extract_image_paths_from_paste("please inspect " + img1 + " thanks");
    EXPECT_TRUE(p_text.empty());

    // 3. Multimodal wire serialization across all 4 providers
    proteus::Message umsg;
    umsg.role = proteus::Role::User;
    umsg.text = "What is in this screenshot?";
    umsg.images.push_back(*loaded.value);

    proteus::CompletionRequest creq;
    creq.model = "test-model";
    creq.messages.push_back(umsg);

    creq.provider = proteus::ProviderKind::Anthropic;
    auto a_req = proteus::build_provider_http_request(creq);
    EXPECT_TRUE(a_req.ok());
    EXPECT_TRUE(a_req.value->body.find("\"type\":\"image\"") != std::string::npos);
    EXPECT_TRUE(a_req.value->body.find("\"media_type\":\"image/png\"") != std::string::npos);
    EXPECT_TRUE(a_req.value->body.find(loaded.value->base64_data) != std::string::npos);

    creq.provider = proteus::ProviderKind::OpenAIChat;
    auto oc_req = proteus::build_provider_http_request(creq);
    EXPECT_TRUE(oc_req.ok());
    EXPECT_TRUE(oc_req.value->body.find("\"type\":\"image_url\"") != std::string::npos);
    EXPECT_TRUE(oc_req.value->body.find("data:image/png;base64,") != std::string::npos);

    creq.provider = proteus::ProviderKind::OpenAIResponses;
    auto or_req = proteus::build_provider_http_request(creq);
    EXPECT_TRUE(or_req.ok());
    EXPECT_TRUE(or_req.value->body.find("\"type\":\"input_image\"") != std::string::npos);
    EXPECT_TRUE(or_req.value->body.find("\"type\":\"input_text\"") != std::string::npos);
    EXPECT_TRUE(or_req.value->body.find("data:image/png;base64,") != std::string::npos);

    creq.provider = proteus::ProviderKind::Gemini;
    auto g_req = proteus::build_provider_http_request(creq);
    EXPECT_TRUE(g_req.ok());
    EXPECT_TRUE(g_req.value->body.find("\"inlineData\"") != std::string::npos);
    EXPECT_TRUE(g_req.value->body.find("\"mimeType\":\"image/png\"") != std::string::npos);
    EXPECT_TRUE(g_req.value->body.find(loaded.value->base64_data) != std::string::npos);

    // 4. TUI paste auto-attach, composer chip rendering, Backspace pop, and transcript badge
    auto overlay = proteus::OverlayFS::create_default();
    TuiContext ctx;
    ctx.version = "0.6.3";
    ctx.overlay = &overlay;
    TuiApp app(ctx);
    CellBuffer buf(100, 28);

    InputEvent paste_ev;
    paste_ev.kind = InputEvent::Kind::Paste;
    paste_ev.text = img1;
    EXPECT_TRUE(app.handle_event(paste_ev));
    EXPECT_EQ(app.pending_image_count(), static_cast<size_t>(1));
    EXPECT_TRUE(app.composer_text().empty());  // Path was attached as chip, not dumped as text!

    app.render_frame(buf, 100, 28);
    EXPECT_TRUE(buffer_contains(buf, "[Image #1"));
    EXPECT_TRUE(buffer_contains(buf, "shot.png"));

    // Backspace on empty composer pops the last image attachment
    InputEvent bs;
    bs.kind = InputEvent::Kind::Key;
    bs.key = KeyCode::Backspace;
    EXPECT_TRUE(app.handle_event(bs));
    EXPECT_EQ(app.pending_image_count(), static_cast<size_t>(0));

    // Re-attach and submit with Enter (even with empty text!) -> transcript renders image pill
    EXPECT_TRUE(app.handle_event(paste_ev));
    EXPECT_EQ(app.pending_image_count(), static_cast<size_t>(1));
    InputEvent ent;
    ent.kind = InputEvent::Kind::Key;
    ent.key = KeyCode::Enter;
    EXPECT_TRUE(app.handle_event(ent));
    EXPECT_EQ(app.pending_image_count(), static_cast<size_t>(0));
    app.render_frame(buf, 100, 28);
    EXPECT_TRUE(buffer_contains(buf, "[Image #2"));
}

// --- TUI 2-State Exploration Grouping & Ctrl+O / Click Expansion ---

TEST(tui_exploration_grouping_and_ctrl_o) {
    using namespace proteus::tui;

    proteus::OverlayFS overlay("/zip", "", "");
    proteus::PermissionEngine perms;
    TuiContext ctx;
    ctx.version = "0.7.1";
    ctx.overlay = &overlay;
    ctx.permissions = &perms;

    TuiApp app(ctx);
    CellBuffer buf(120, 40);

    auto find_row_containing = [](const CellBuffer& cb, std::string_view needle) -> int {
        for (int y = 0; y < cb.rows(); ++y) {
            if (buffer_row_text(cb, y).find(needle) != std::string::npos) return y;
        }
        return -1;
    };

    // 1. Consecutive thought-only + read/grep/glob/tool_search/code_exec/readonly-shell collapse to 1 row
    app.add_user_item("Trace password masking across all domains.");
    app.add_assistant_item("", "Checking config fields and domain services.");
    app.add_tool_item("r1", "read", R"({"path":"src/pkg/configs/fields.go"})",
                      proteus::ToolExecutionResult{"FIELDS_BODY_MARKER", false, "", "allow"});
    app.add_tool_item("r2", "read", R"({"path":"src/internal/domains/sazerac/util.go"})",
                      proteus::ToolExecutionResult{"SAZERAC_BODY_MARKER", false, "", "allow"});
    app.add_tool_item("g1", "grep", R"({"pattern":"IntegrationFieldTypePassword"})",
                      proteus::ToolExecutionResult{"match1", false, "", "allow"});
    app.add_tool_item("gl1", "glob", R"({"pattern":"**/*.go"})",
                      proteus::ToolExecutionResult{"a.go\nb.go", false, "", "allow"});
    app.add_tool_item("ts1", "tool_search", R"({"query":"jira"})",
                      proteus::ToolExecutionResult{"mcp.atlassian.getJiraIssue", false, "", "allow"});
    app.add_tool_item("ce1", "code_exec", R"({"code":"return 42;"})",
                      proteus::ToolExecutionResult{"42", false, "", "allow", /*only_read=*/true});
    app.add_tool_item("sh1", "shell", R"({"command":"git log -n 5 --oneline"})",
                      proteus::ToolExecutionResult{"abc123 init", false, "", "allow"});
    // Mutating tool, errored tool, and running tool must stay standalone (never buried in group)
    app.add_tool_item("ed1", "edit", R"({"path":"src/pkg/configs/fields.go"})",
                      proteus::ToolExecutionResult{"Edited", false, "@@ -1 +1 @@\n-a\n+b\n", "allow"});
    app.add_tool_item("sh_mut", "shell", R"({"command":"rm -f tmp.txt"})",
                      proteus::ToolExecutionResult{"exit_code: 0", false, "", "allow"});
    app.add_tool_item("err1", "grep", R"({"pattern":"("})",
                      proteus::ToolExecutionResult{"Error: invalid regex", true, "", "allow"});
    proteus::ToolCall live_tc;
    live_tc.id = "live1";
    live_tc.name = "read";
    live_tc.args_json = R"({"path":"src/live_active.go"})";
    app.notify_tool_start_for_test(live_tc);

    app.render_frame(buf, 120, 40);
    EXPECT_TRUE(!app.all_expanded());
    EXPECT_TRUE(buffer_contains(buf, "▸ Explored"));
    EXPECT_TRUE(buffer_contains(buf, "2 reads · 1 grep · 1 glob · 1 search · 1 code_exec · 1 shell · 1 thought"));
    // Individual collapsed exploration files & outputs should be hidden while grouped
    EXPECT_TRUE(!buffer_contains(buf, "sazerac/util.go"));
    EXPECT_TRUE(!buffer_contains(buf, "FIELDS_BODY_MARKER"));
    // Mutating, errored, and currently-running tools remain directly visible
    EXPECT_TRUE(buffer_contains(buf, "edit(src/pkg/configs/fields.go)"));
    EXPECT_TRUE(buffer_contains(buf, "rm -f tmp.txt"));
    EXPECT_TRUE(buffer_contains(buf, "Error: invalid regex"));
    EXPECT_TRUE(buffer_contains(buf, "src/live_active.go"));

    // 2. Clicking the collapsed group row expands just that group into individual rows
    int grp_y = find_row_containing(buf, "▸ Explored");
    EXPECT_TRUE(grp_y >= 0);
    InputEvent click_open;
    click_open.kind = InputEvent::Kind::Mouse;
    click_open.mouse_kind = MouseKind::Press;
    click_open.mouse_button = 0;
    click_open.mouse_x = 4;
    click_open.mouse_y = grp_y;
    EXPECT_TRUE(app.handle_event(click_open));

    app.render_frame(buf, 120, 40);
    EXPECT_TRUE(buffer_contains(buf, "▾ Explored"));
    EXPECT_TRUE(buffer_contains(buf, "sazerac/util.go"));
    EXPECT_TRUE(!buffer_contains(buf, "FIELDS_BODY_MARKER"));  // individual tool still collapsed

    // Clicking the expanded `▾ Explored` header collapses the group right back
    int grp_open_y = find_row_containing(buf, "▾ Explored");
    EXPECT_TRUE(grp_open_y >= 0);
    InputEvent click_close = click_open;
    click_close.mouse_y = grp_open_y;
    EXPECT_TRUE(app.handle_event(click_close));

    app.render_frame(buf, 120, 40);
    EXPECT_TRUE(buffer_contains(buf, "▸ Explored"));
    EXPECT_TRUE(!buffer_contains(buf, "sazerac/util.go"));

    // 3. 2-state Ctrl+O toggles straight between grouped view and fully expanded outputs/thoughts
    InputEvent ctrl_o;
    ctrl_o.kind = InputEvent::Kind::Key;
    ctrl_o.key = KeyCode::Char;
    ctrl_o.mods = kModCtrl;
    ctrl_o.text = "o";
    EXPECT_TRUE(app.handle_event(ctrl_o));
    EXPECT_TRUE(app.all_expanded());

    CellBuffer tall(120, 90);
    app.render_frame(tall, 120, 90);
    EXPECT_TRUE(!buffer_contains(tall, "▸ Explored"));
    EXPECT_TRUE(!buffer_contains(tall, "▾ Explored"));
    EXPECT_TRUE(buffer_contains(tall, "Checking config fields and domain services."));
    EXPECT_TRUE(buffer_contains(tall, "FIELDS_BODY_MARKER"));
    EXPECT_TRUE(buffer_contains(tall, "SAZERAC_BODY_MARKER"));

    // Second Ctrl+O snaps cleanly back to compact grouped view
    EXPECT_TRUE(app.handle_event(ctrl_o));
    EXPECT_TRUE(!app.all_expanded());
    app.render_frame(buf, 120, 40);
    EXPECT_TRUE(buffer_contains(buf, "▸ Explored"));
    EXPECT_TRUE(!buffer_contains(buf, "FIELDS_BODY_MARKER"));
    EXPECT_TRUE(!buffer_contains(buf, "sazerac/util.go"));
}

}  // namespace
