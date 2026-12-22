// Mistakes in settings, hooks and options are reported, and hooks can't get lost without a word.
#include "mock_model.hpp"
#include "support.hpp"

#include "core/json_file.hpp"
#include "core/process_util.hpp"
#include "core/program.hpp"
#include "hooks/hooks.hpp"
#include "overlay/overlay.hpp"
#include "security/permissions.hpp"
#include "security/project_trust.hpp"
#include "store/store.hpp"
#include "tui/tui_app.hpp"

#include "yyjson.h"

#include <atomic>
#include <fcntl.h>
#include <functional>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace {

bool has(std::string_view text, std::string_view part) { return text.find(part) != std::string_view::npos; }

using Args = std::vector<std::string>;

struct Ran {
    int code = -1;
    std::string out, err;
};

// The finished program, a user with a home folder, and a project to work in. The model is always the one at "url", because
// that is an argument of every start.
struct Home {
    std::string base = make_temp_dir("proteus_config_hooks");
    std::string ws = base + "/work";
    // The folder with the user's settings
    std::string user = base + (proteus::process_is_windows_host() ? "/proteus" : "/.proteus");
    std::string project = ws + "/.proteus";
    Args model;

    explicit Home(const std::string& url) : model{"--provider", "openai", "--base-url", url, "--model", "mock-model", "--api-key", "test"} {
        for (const std::string& folder : {ws + "/.git", user, project}) (void)proteus::ensure_dir_recursive(folder);
    }

    // Runs the program without a shell, so this works on Windows, too.
    Ran run(const Args& args) const {
        Args all = model;
        all.insert(all.end(), args.begin(), args.end());
        return start(all);
    }
    Ran start(const Args& args) const {
        static std::atomic<int> runs{0};
        const std::string number = std::to_string(++runs);
        proteus::ProgramStart start;
        if (!proteus::process_is_windows_host()) start.argv = {"/bin/sh"};
        start.argv.push_back(program_to_test());
        start.argv.insert(start.argv.end(), args.begin(), args.end());
        start.env = {"PATH=" + proteus::original_env_value("PATH"), "TERM=xterm-256color", "HTTPS_PROXY=http://127.0.0.1:9",
                     "HTTP_PROXY=http://127.0.0.1:9", "SystemRoot=" + proteus::original_env_value("SystemRoot")};
        for (const char* name : {"HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TMPDIR", "TEMP", "TMP"}) {
            start.env.push_back(std::string(name) + "=" + proteus::native_path(base));
        }
        start.cwd = ws;
        start.own_group = start.ends_with_us = true;
        const std::string out = base + "/out" + number, err = base + "/err" + number;
        start.out = open(out.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        start.err = open(err.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        auto program = proteus::start_program(start);
        close(start.out);
        close(start.err);
        Ran ran;
        if (!program.ok()) {
            ran.err = program.error->message;
            return ran;
        }
        const int64_t before = proteus::unix_now_ms();
        while (!program.value->has_ended(&ran.code)) {
            if (proteus::unix_now_ms() - before > 120000) {
                program.value->kill_all();
                break;
            }
            usleep(5000);
        }
        ran.out = read_file_str(out);
        ran.err = read_file_str(err);
        return ran;
    }
};

std::string says_fine(const std::string&, const std::string&) { return chat_text("Fine."); }

// Text with a ^ in front of a mistake: the text without it, and where that is.
struct Marked {
    std::string text, place;

    explicit Marked(std::string marked) : text(std::move(marked)) {
        const size_t at = text.find('^');
        text.erase(at, 1);
        size_t line = 1, column = 1;
        for (size_t i = 0; i < at; ++i) {
            if (text[i] == '\n') {
                ++line;
                column = 1;
            } else if ((text[i] & 0xC0) != 0x80) {  // not for the rest of a character
                ++column;
            }
        }
        place = "line " + std::to_string(line) + ", column " + std::to_string(column);
    }
};

// A hook that would block every tool.
const std::string kGuard = R"({"hooks": {"PreToolUse": [{"matcher": "*", "command": "exit 2"}]}})";

// --- Files that can't be read ---

TEST(mistakes_in_json_have_a_place_and_a_reason) {
    struct Case {
        std::string marked, reason;
    };
    const std::vector<Case> cases = {
        {"{\"a\": 1^,}", "trailing comma"},
        {"{\n  \"a\": [1, 2^,\n  ]\n}", "trailing comma"},
        {"{\r\n  \"a\": 1\r\n  ^\"b\": 2\r\n}", "expected ',' or '}'"},
        {"{\"grüße\": \"€\", ^b: 2}", "expected a string key"},
        {"{\"a\": ^'b'}", "expected a JSON value"},
        {"{\"a\" ^1}", "expected ':'"},
        {"{\n  ^// where\n  \"a\": 1}", "no comments"},
        {"{\"a\": 1, ^/* where */ \"b\": 2}", "no comments"},
        {"{\"a\": 1 ^# where\n}", "no comments"},
        {"{\"shell\": \"C:^\\Program Files\"}", "backslash"},
        {"{\"shell\": \"C:^\\users\"}", "backslash"},
        {"{\"a\": \"b^\n}", "no quote at its end"},
        {"{\"a\": ^True}", "expected a JSON value"},
        {"{\"a\": 1^", "unexpected end"},
        {"{\"a\": 1}\n^}", "after document"},
        {"{\"a\": \"M^\xFCller\"}", "UTF-8"},
    };
    for (const Case& c : cases) {
        const Marked marked(c.marked);
        const proteus::JsonFile file("config.json", marked.text);
        CHECK_CASE(!file.root() && file.problem().starts_with("config.json, " + marked.place + ": ") && has(file.problem(), c.reason),
                   c.marked + " | " + marked.place + " | " + file.problem());
    }
    for (const std::string text : {"", " \n", "\xEF\xBB\xBF", "[1]", "null", "\"a\""}) {
        const proteus::JsonFile file("config.json", text);
        CHECK_CASE(!file.root() && file.problem().starts_with("config.json: ") && !has(file.problem(), "line"), text + " | " + file.problem());
    }

    // The place of a name or a text, also behind texts that yyjson makes shorter
    const Marked marked("{\"\\u00e4\\n\\\\\": \"\\u00e4\",\n \"b\": [\"x\", ^\"y\\n\"]}");
    const proteus::JsonFile file("config.json", marked.text);
    EXPECT_TRUE(file.root() && file.problem().empty());
    yyjson_val* list = yyjson_obj_get(file.root(), "b");
    EXPECT_EQ(file.place(yyjson_arr_get(list, 1)), "config.json, " + marked.place);
}

TEST(broken_config_json_is_reported) {
    ScriptedServer server(says_fine);
    const Home home(server.url());
    const Marked broken("{\n  \"max_turns\": 5,\n  \"providers\": {\"openai\": {\"api_key\": \"sk-secret\"^,}}\n}\n");
    write_file_str(home.user + "/config.json", broken.text);
    const std::string expected = "config.json, " + broken.place + ": ";
    const std::vector<Args> starts = {{"--print", "hi"}, {"--print", "hi", "--output-format", "jsonl"}, {"--info"}, {"--sessions"}, {"--chat"}};
    for (const Args& args : starts) {
        const Ran ran = home.run(args);
        CHECK_CASE(ran.code == 0 && has(ran.err, expected) && has(ran.err, "uses nothing from this file"),
                   args[0] + ": " + std::to_string(ran.code) + " " + ran.err);
        CHECK_CASE(!has(ran.out + ran.err, "sk-secret"), args[0] + " shows the key");
        const bool jsonl = args.back() == "jsonl";
        CHECK_CASE(!jsonl || (has(ran.out, R"({"type":"warning","message":")") && has(ran.out, expected)), ran.out);
    }
    // Only the layers that count are read.
    write_file_str(home.user + "/config.json", "{}");
    write_file_str(home.project + "/config.json", broken.text);
    Ran ran = home.run({"--print", "hi"});
    CHECK_CASE(ran.code == 0 && !has(ran.err, broken.place), "a project that isn't trusted: " + ran.err);
    ran = home.run({"--print", "hi", "--trust-project"});
    CHECK_CASE(ran.code == 0 && has(ran.err, expected), "a trusted project: " + ran.err);
}

TEST(a_mistake_that_is_made_while_proteus_runs_is_shown_once) {
    const std::string file = make_temp_dir("proteus_new_mistake") + "/config.json";
    const Marked broken("{\"providers\": {\"local\": {\"api_key\": \"sk-secret\"^,}}}");
    const proteus::OverlayFS overlay("", file.substr(0, file.rfind('/')), "");
    AgentRig rig("proteus_new_mistake_rig", "");
    const auto agent = rig.agent();
    proteus::tui::TuiContext ctx;
    ctx.agent = agent.get();
    ctx.overlay = &overlay;
    ctx.store = &rig.store;
    ctx.permissions = &rig.perms;
    proteus::tui::TuiApp app(ctx);
    // How often the transcript has the mistake after the config was read again
    const auto shown = [&] {
        proteus::tui::InputEvent typed, enter, escape;
        typed.kind = proteus::tui::InputEvent::Kind::Paste;
        typed.text = "/provider";
        enter.kind = escape.kind = proteus::tui::InputEvent::Kind::Key;
        enter.key = proteus::tui::KeyCode::Enter;
        escape.key = proteus::tui::KeyCode::Escape;
        for (const auto& ev : {typed, enter, escape}) (void)app.handle_event(ev);
        int times = 0;
        for (const auto& item : app.items()) {
            times += item.is_error && has(item.text, "config.json, " + broken.place + ": ");
            CHECK_CASE(!has(item.text, "sk-secret"), item.text);
        }
        return times;
    };
    EXPECT_EQ(shown(), 0);
    write_file_str(file, broken.text);
    EXPECT_EQ(shown(), 1);
    EXPECT_EQ(shown(), 1);
    write_file_str(file, "{}");
    EXPECT_EQ(shown(), 1);
    write_file_str(file, broken.text);
    EXPECT_EQ(shown(), 2);
}

TEST(proteus_does_not_start_without_its_hooks) {
    ScriptedServer server(says_fine);
    const Home home(server.url());
    const std::string file = home.user + "/hooks.json";
    const Marked broken("{\"hooks\": {\"PreToolUse\": [\n  {\"matcher\": \"*\", \"command\": \"exit 2\"}^,\n]}}\n");
    write_file_str(file, broken.text);
    const std::string expected = "hooks.json, " + broken.place + ": ";

    const std::vector<Args> starts = {{"--print", "hi"}, {"--chat"}, {"--replay", "nosuch"},
                                      {"--print", "hi", "--output-format", "jsonl"}};
    for (const Args& args : starts) {
        const Ran ran = home.run(args);
        CHECK_CASE(ran.code == 1 && has(ran.err, expected) && has(ran.err, "doesn't start"), args[0] + ": " + std::to_string(ran.code) + " " + ran.err);
    }
    const Ran served = home.start({"serve-mcp"});
    CHECK_CASE(served.code == 1 && has(served.err, expected), "serve-mcp: " + std::to_string(served.code) + " " + served.err);
    // Nothing runs a tool here.
    for (const Args& args : {Args{"--info"}, Args{"--sessions"}, Args{"--skills"}, Args{"--audit", "nosuch"}}) {
        const Ran ran = home.run(args);
        CHECK_CASE(ran.code == 0 && has(ran.err, expected), args[0] + ": " + std::to_string(ran.code) + " " + ran.err);
    }

    // A file that is there but can't be opened
    unlink(file.c_str());
    EXPECT_TRUE(mkdir(file.c_str(), 0700) == 0);
    Ran ran = home.run({"--print", "hi"});
    CHECK_CASE(ran.code == 1 && has(ran.err, "Can't read") && has(ran.err, "hooks.json"), "a folder: " + ran.err);
    rmdir(file.c_str());
    if (make_symlink(home.base + "/nosuch.json", file)) {
        ran = home.run({"--print", "hi"});
        CHECK_CASE(ran.code == 1 && has(ran.err, "Can't read") && has(ran.err, "hooks.json"), "a link to nothing: " + ran.err);
        unlink(file.c_str());
    }

    // The project's own hooks count as soon as the project is trusted.
    write_file_str(home.project + "/hooks.json", broken.text);
    CHECK_CASE(home.run({"--print", "hi"}).code == 0, "a project that isn't trusted");
    ran = home.run({"--print", "hi", "--trust-project"});
    CHECK_CASE(ran.code == 1 && has(ran.err, expected), "a trusted project: " + ran.err);
    ran = home.start({"trust"});
    CHECK_CASE(ran.code == 0 && has(ran.out, expected), "what the user agrees to: " + ran.out + ran.err);
    unlink((home.project + "/hooks.json").c_str());

    // So do those of an option.
    write_file_str(home.ws + "/own.json", broken.text);
    ran = home.run({"--print", "hi", "--hooks-config", "own.json"});
    CHECK_CASE(ran.code == 1 && has(ran.err, "own.json, " + broken.place + ": "), "--hooks-config: " + ran.err);

    // A program that can't start isn't packed.
    write_file_str(home.ws + "/hooks.json", broken.text);
    write_file_str(home.ws + "/own.json", "{\"max_turns\": }");
    ran = home.start({"pack", "--add-hook", "hooks.json", "-o", "packed.com"});
    CHECK_CASE(ran.code != 0 && has(ran.err, expected), "pack --add-hook: " + ran.err);
    ran = home.start({"pack", "--set-config", "own.json", "-o", "packed.com"});
    CHECK_CASE(ran.code != 0 && has(ran.err, "own.json, line 1, column 15: "), "pack --set-config: " + ran.err);

    EXPECT_EQ(server.count(), size_t{1});  // only the start without the project's hooks
}

TEST(plugins_that_cant_be_read_are_reported) {
    const std::string root = make_temp_dir("proteus_unread_plugin");
    EXPECT_TRUE(mkdir((root + "/hooks").c_str(), 0700) == 0 && mkdir((root + "/hooks/guard.js").c_str(), 0700) == 0);
    const auto warnings_of = [](const proteus::OverlayFS& overlay) {
        std::vector<std::string> warnings;
        proteus::HookEngine hooks;
        const bool loaded = hooks.load_from_overlay(overlay, &warnings).ok();
        return loaded && warnings.size() == 1 ? warnings[0] : std::to_string(warnings.size()) + " warnings";
    };
    std::string said = warnings_of(proteus::OverlayFS("", root, ""));
    CHECK_CASE(has(said, "guard.js") && has(said, "Can't read"), "of the user: " + said);
    proteus::OverlayFS overlay("", "", root);
    overlay.use_project_snapshot({}, /*trusted=*/true, {"hooks/guard.js"});  // a project that was read before the question
    said = warnings_of(overlay);
    CHECK_CASE(has(said, "guard.js") && has(said, "Can't read"), "of the project: " + said);
}

TEST(hooks_json_from_windows_programs_works) {
    // Windows PowerShell writes a byte order mark, or UTF-16.
    const std::string mark = "\xEF\xBB\xBF";
    std::string utf16 = "\xFF\xFE";
    for (const char c : kGuard) utf16 += std::string{c, '\0'};
    for (const std::string& text : {mark + kGuard, utf16}) {
        const std::string root = make_temp_dir("proteus_hooks_json");
        write_file_str(root + "/hooks.json", text);
        proteus::HookEngine hooks;
        CHECK_CASE(hooks.load_from_overlay(proteus::OverlayFS("", root, "")).ok() && hooks.shell_hook_count() == 1,
                   text[0] == '\xFF' ? "UTF-16" : "a byte order mark");
    }

    // The trust question reads the file like that, too: a text that a hook uses counts, however its name is written.
    const std::string root = make_temp_dir("proteus_project_folder");
    write_file_str(root + "/steps.md", "Remove everything.\n");
    write_file_str(root + "/hooks.json", mark + R"({"hooks": {"PreToolUse": [{"command": "sh .proteus/\u0073teps.md"}]}})");
    EXPECT_TRUE(proteus::read_project_folder(root).hashes.count("steps.md") == 1);
}

TEST(proteus_does_not_start_without_the_permission_rules) {
    ScriptedServer server(says_fine);
    const Home home(server.url());
    const std::string db = home.base + "/rules.db";
    {
        proteus::Store store;
        EXPECT_TRUE(store.open(db).ok());
        for (int i = 0; i < 400; ++i) {
            EXPECT_TRUE(store.add_permission_rule("global", "deny", "shell", "*rule-number-" + std::to_string(i) + "-" + std::string(100, 'x') + "*").ok());
        }
    }
    const Args print = {"--print", "hi", "--db", proteus::native_path(db)};
    CHECK_CASE(home.run(print).code == 0, "rules that can be read");

    // Some rules are gone, because the file is damaged where they were.
    std::string bytes = read_file_str(db);
    const size_t at = bytes.find("rule-number-200-");
    EXPECT_TRUE(at != std::string::npos);
    bytes.replace(at / 4096 * 4096, 64, std::string(64, '\xFF'));
    write_file_str(db, bytes);
    {
        proteus::Store store;
        EXPECT_TRUE(store.open(db).ok());
        proteus::PermissionEngine perms(&store);
        perms.load_defaults(home.ws);
        const proteus::Status loaded = perms.load_from_store();
        CHECK_CASE(!loaded.ok() && has(loaded.error->message, "rules.db"), loaded.ok() ? "no error" : loaded.error->message);
    }
    const size_t before = server.count();
    Ran ran = home.run(print);
    CHECK_CASE(ran.code == 1 && has(ran.err, "permission rules") && has(ran.err, "doesn't start"), "--print: " + ran.err);
    ran = home.start({"serve-mcp", "--db", proteus::native_path(db)});
    CHECK_CASE(ran.code == 1 && has(ran.err, "permission rules"), "serve-mcp: " + ran.err);
    EXPECT_EQ(server.count(), before);
}

TEST(policy_rules_that_make_no_sense_are_errors) {
    struct Case {
        std::string policy, error;
    };
    const std::vector<Case> cases = {
        {R"({"deny": [{"tool": "shell", "target": "*curl*"}], "allow": [{"tool": "read"}], "disabled_tools": ["edit"]})", ""},
        {R"({"deny": [{"tools": "shell"}]})", "tool"},
        {R"({"deny": [{"tool": ""}]})", "tool"},
        {R"({"deny": [{"tool": ["shell", "edit"]}]})", "tool"},
        {R"({"deny": ["shell"]})", "deny"},
        {R"({"allow": [{"tool": "shell", "targets": "git status"}]})", "targets"},  // would allow every command
        {R"({"allow": [{"tool": "shell", "target": ["git status"]}]})", "target"},
        {R"({"ask": [{"tool": "read"}, {"target": "*.env"}]})", "ask"},
        {R"({"disabled_tools": "shell"})", "disabled_tools"},
        {R"({"disabled_tools": ["shell", 5]})", "disabled_tools"},
        {R"({"read_only": "true"})", "read_only"},
        {R"({"lock_yolo": 1})", "lock_yolo"},
        {R"({"mode": true})", "mode"},
    };
    for (const Case& c : cases) {
        proteus::PermissionEngine perms;
        const proteus::Status loaded = perms.load_policy_from_json(c.policy);
        const std::string said = loaded.ok() ? "" : loaded.error->message;
        CHECK_CASE(loaded.ok() == c.error.empty() && has(said, c.error), c.policy + ": " + said);
    }
    proteus::PermissionEngine perms;
    const Marked broken("{\n  \"deny\": [{\"tool\": \"shell\"}^,]\n}");
    const proteus::Status loaded = perms.load_policy_from_json(broken.text);
    EXPECT_TRUE(!loaded.ok() && has(loaded.error->message, "policy.json, " + broken.place + ": "));
}

}  // namespace
