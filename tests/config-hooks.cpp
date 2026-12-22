// Mistakes in settings, hooks and options are reported, and hooks can't get lost without a word.
#include "mock_model.hpp"
#include "support.hpp"

#include "core/json_compact.hpp"
#include "core/json_file.hpp"
#include "core/process_util.hpp"
#include "core/program.hpp"
#include "hooks/hooks.hpp"
#include "mcp/mcp_client.hpp"
#include "overlay/overlay.hpp"
#include "pack/pack.hpp"
#include "security/permissions.hpp"
#include "security/project_trust.hpp"
#include "store/store.hpp"
#include "tui/tui_app.hpp"

#include "yyjson.h"

#include <atomic>
#include <fcntl.h>
#include <functional>
#include <map>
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
    Ran run(const Args& args, const Args& variables = {}) const {
        Args all = model;
        all.insert(all.end(), args.begin(), args.end());
        return start(all, variables);
    }
    Ran start(const Args& args, const Args& variables = {}) const {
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
        start.env.insert(start.env.end(), variables.begin(), variables.end());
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

// What the terminal shows, with the lines of a message in one piece.
std::string screen_of(proteus::tui::TuiApp& app, int columns, int rows) {
    proteus::tui::CellBuffer buf(columns, rows);
    app.render_frame(buf, columns, rows);
    std::string out;
    for (int y = 0; y < rows; ++y) out += proteus::trim(buffer_row_text(buf, y)) + " ";
    return out;
}

// Otherwise the user reads only how to get a key, although the file may have one.
TEST(a_broken_config_is_named_before_the_missing_key) {
    ScriptedServer server(says_fine);
    const Home home(server.url());
    const std::string file = home.user + "/config.json";
    const WithEnv no_key("OPENAI_API_KEY", nullptr);
    for (const bool is_folder : {false, true}) {
        if (is_folder) EXPECT_TRUE(unlink(file.c_str()) == 0 && mkdir(file.c_str(), 0700) == 0);
        else write_file_str(file, R"({"default_provider": "local", "providers": {"local": {"base_url": ")" + server.url() + R"(", "model": "mock",}}})");
        const std::string reason = is_folder ? "Can't read" : "trailing comma";
        for (const Args& args : {Args{"--print", "hi"}, Args{"--chat"}}) {
            const Ran ran = home.start(args);
            const size_t mistake = ran.err.find(reason), key = ran.err.find("openai has no key");
            CHECK_CASE(ran.code == 1 && mistake < key && key != std::string::npos && has(ran.err, "config.json"),
                       args[0] + ", " + reason + ": " + std::to_string(ran.code) + " " + ran.err);
        }

        const proteus::OverlayFS overlay("", home.user, "");
        AgentRig rig("proteus_no_config_no_key", "");
        rig.cfg.api_key.clear();
        rig.cfg.key_source = {proteus::KeySource::Kind::Missing, "OPENAI_API_KEY"};
        const auto agent = rig.agent();
        proteus::tui::TuiContext ctx;
        ctx.agent = agent.get();
        ctx.overlay = &overlay;
        ctx.store = &rig.store;
        ctx.permissions = &rig.perms;
        proteus::tui::TuiApp app(ctx);
        app.show_mistakes(overlay.load_config().value->mistakes);
        for (const auto& [columns, rows] : {std::pair{110, 34}, {80, 24}}) {
            const std::string shown = screen_of(app, columns, rows);
            const size_t mistake = shown.find(reason), key = shown.find("has no key");
            CHECK_CASE(mistake < key && key != std::string::npos, reason + ", " + std::to_string(columns) + " columns: " + shown);
        }
    }
    EXPECT_EQ(server.count(), 0u);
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
        {R"({"lock_yollo": true})", "\"lock_yolo\""},
        {R"({"denny": [{"tool": "shell"}]})", "\"deny\""},
        {R"({"$schema": "schema.json", "//": "My notes", "deny": [{"tool": "shell", "_why": "It is dangerous."}], "mode": "ask"})", ""},
        // These would allow every command, or leave out rules.
        {R"({"allow": [{"tool": "shell", "target": null}]})", "\"target\" has to be a text"},
        {R"({"allow": [{"tool": "shell", "target": "ls"}, {"tool": "shell", "target": "ls", "target": "cat"}]})", "\"target\" is here twice"},
        {R"({"deny": null})", "\"deny\" has to be a list"},
        {R"({"deny": [{"tool": "shell"}], "ask": [{"tool": "edit"}], "deny": [{"tool": "write"}]})", "\"deny\" is here twice"},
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

// --- Misspelled names and values ---

struct Misspelled {
    std::string marked, says;
};

// Checks that each of these texts gives one message, with the place of the ^ and these words.
void check_mistakes(const std::string& file, const std::vector<Misspelled>& cases,
                    const std::function<std::vector<std::string>(const std::string& text)>& mistakes_in) {
    for (const Misspelled& c : cases) {
        const Marked marked(c.marked);
        const std::vector<std::string> found = mistakes_in(marked.text);
        const std::string first = found.empty() ? "" : found[0];
        CHECK_CASE(found.size() == 1 && has(first, file + ", " + marked.place + ": ") && has(first, c.says),
                   c.marked + " at " + marked.place + ": " + std::to_string(found.size()) + " mistakes, " + first);
    }
}

proteus::AppConfig config_from(const std::string& text) {
    const std::string root = make_temp_dir("proteus_settings");
    write_file_str(root + "/config.json", text);
    return *proteus::OverlayFS("", root, "").load_config().value;
}

TEST(misspelled_settings_name_what_was_meant) {
    const auto mistakes_in = [](const std::string& text) { return config_from(text).mistakes; };
    check_mistakes("config.json", {
        {R"({^"max_turn": 5})", R"( has no setting "max_turn". Did you mean "max_turns"?)"},
        {R"({^"shellTimeoutMs": 5000})", R"(Did you mean "shell_timeout_ms"?)"},
        {R"({"providers": {"openai": {^"modle": "mock"}}})", R"( has no setting "modle". Did you mean "model"?)"},
        {R"({^"something_new": {"max_turns": 1}})", R"( has no setting "something_new".)"},
        {R"({^"model": "mock"})", R"("model" is a setting of a provider)"},
        {R"({^"provider": "openai"})", R"("default_provider")"},
        {R"({^"effort": "high"})", R"("default_effort")"},
        {R"({"providers": {"openai": {^"max_turns": 5}}})", R"("max_turns" belongs at the top)"},
        {R"({^"max_turns": "5"})", R"("max_turns" has to be a whole number, at least 0, without quotes.)"},
        {R"({^"max_turns": 2.5})", R"("max_turns" has to be a whole number, at least 0.)"},
        {R"({^"max_turns": -5})", R"("max_turns" has to be a whole number, at least 0.)"},
        {R"({^"max_turns": 99999999999})", R"("max_turns" has to be a whole number from 0 to 2147483647.)"},
        {R"({^"context_window": 0})", R"("context_window" has to be a whole number, at least 1.)"},
        {R"({^"auto_compact_percent": 850})", R"("auto_compact_percent" has to be a whole number from 0 to 100.)"},
        {R"({^"finish_gate": "true"})", R"("finish_gate" has to be true or false, without quotes.)"},
        {R"({^"shell": true})", R"("shell" has to be a text in quotes.)"},
        {R"({^"default_effort": "hgih"})", R"(Did you mean "high"?)"},
        {R"({"providers": {"openai": {^"api_mode": "respones"}}})",
         R"("api_mode" can be auto, chat, responses or anthropic. Did you mean "responses"?)"},
        {R"({"providers": {"openai": {^"auth_mode": "oauth"}}})", R"("auth_mode" can be api_key, aws_sigv4 or copilot.)"},
        {R"({^"providers": ["openai"]})", R"("providers" has to be an object, from { to }.)"},
        {R"({"providers": {^"openai": "mock"}})", R"("openai" has to be an object, from { to }.)"},
        {R"({"providers": {"openai": {^"headers": "X-A: 1"}}})", R"("headers" has to be an object, from { to }.)"},
        {R"({"providers": {"openai": {"headers": {^"X-A": 5}}}})", R"("X-A" has to be a text in quotes.)"},
        {R"({"max_turns": 5, "shell": "bash", ^"max_turns": 6})", R"("max_turns" is here twice, and only the first one counts.)"},
        {R"({"providers": {"local": {"model": "a"}, ^"local": {"api_key": "sk-secret"}}})", R"("local" is here twice, and only the first one counts.)"},
    }, mistakes_in);
    CHECK_CASE(mistakes_in("").size() == 1 && proteus::OverlayFS("/zip", "", "").load_config().value->mistakes.empty(), "the settings in the program");

    // The rest of the file counts.
    const proteus::AppConfig cfg = config_from(R"({"max_turn": 5, "max_turns": 7, "finish_gate": "yes", "shell_timeout_ms": 0, "enable_meter": false,
        "providers": {"local": {"modle": "a", "model": "b", "headers": {"X-A": 5, "X-B": "6"}}}})");
    EXPECT_EQ(cfg.mistakes.size(), size_t{5});
    EXPECT_TRUE(cfg.max_turns == 7 && !cfg.finish_gate && cfg.shell_timeout_ms == 120000 && !cfg.enable_meter);
    EXPECT_TRUE(cfg.providers.at("local").model == "b" && cfg.providers.at("local").headers == (std::map<std::string, std::string>{{"X-B", "6"}}));

    // Everything here has a meaning. Names that don't start with a letter are for notes, and null is for "not set".
    const auto none = mistakes_in(R"({"$schema": "https://example.test/schema.json", "//": "My notes", "_old": {"max_turns": 5},
        "default_provider": "local", "default_effort": "High", "max_turns": 0, "context_window": 200000, "max_tokens": 8192,
        "auto_compact_percent": 0, "shell": "auto", "shell_timeout_ms": 120000, "enable_meter": true, "finish_gate": null,
        "verify_script": "", "max_verify_retries": 9, "verify_fail_closed": false, "providers": {"//": "Mine", "openai": null, "local": {
        "base_url": "http://127.0.0.1:1/v1", "model": "mock", "effort": "none", "api_key_env": "LOCAL_KEY", "api_key": "sk-secret",
        "api_mode": "Messages", "auth_mode": "api_key", "aws_profile": "", "aws_region": "", "aws_service": "", "enterprise_domain": "",
        "context_window": 1, "max_tokens": 1, "headers": {"X-Anything": "1"}}}})");
    CHECK_CASE(none.empty(), none.empty() ? "" : none[0]);
}

TEST(messages_about_settings_show_no_values) {
    // Somebody may have put a key where a name or another value belongs.
    const std::string key = "sk-secret-0123456789012345678901234567890123456789";
    for (const std::string& text : {R"({")" + key + R"(": 5})", R"({"default_effort": ")" + key + R"("})", R"({"providers": {"openai": {"api_key": [")" + key + R"("]}}})",
                                    R"({"providers": {"openai": {"headers": {"X-A": [")" + key + R"("]}}}})", R"({"providers": {")" + key + R"(": 5}})"}) {
        const auto found = config_from(text).mistakes;
        CHECK_CASE(found.size() == 1 && !has(found[0], "sk-secret"), text + ": " + (found.empty() ? "" : found[0]));
    }
    // Nor does a name reach the terminal as a command.
    const auto found = config_from(R"({"max\\u001b[2Jturns": 5})").mistakes;
    CHECK_CASE(found.size() == 1 && !has(found[0], "\x1b"), "a name with a control code");
}

TEST(misspelled_hooks_name_what_was_meant) {
    const auto mistakes_in = [](const std::string& text) {
        const std::string root = make_temp_dir("proteus_misspelled_hooks");
        write_file_str(root + "/hooks.json", text);
        std::vector<std::string> warnings;
        proteus::HookEngine hooks;
        const proteus::Status loaded = hooks.load_from_overlay(proteus::OverlayFS("", root, ""), &warnings);
        return loaded.ok() ? warnings : std::vector<std::string>{loaded.error->message, "an error"};
    };
    check_mistakes("hooks.json", {
        {R"({"hooks": {^"PreToolUsse": [{"command": "true"}]}})", R"( has no hook event "PreToolUsse". Did you mean "PreToolUse"?)"},
        {R"({^"hook": {"PreToolUse": [{"command": "true"}]}})", R"(Did you mean "hooks"?)"},
        {R"({"hooks": {"PreToolUse": [{"command": "true", ^"failClose": true}]}})", R"( has no setting "failClose". Did you mean "failClosed"?)"},
        {R"({"hooks": {"PreToolUse": [{"command": "true", ^"timeout_ms": 5000}]}})", R"(Did you mean "timeoutMs"?)"},
        {R"({"hooks": {"PreToolUse": [{"command": "true", ^"timeoutMs": "5000"}]}})", R"("timeoutMs" has to be a whole number, at least 1, without quotes.)"},
        {R"({"hooks": {"PreToolUse": [{"command": "true", ^"failClosed": "yes"}]}})", R"("failClosed" has to be true or false, without quotes.)"},
        {R"({"hooks": {"PreToolUse": [{"command": "true", ^"matcher": ["shell", "edit"]}]}})", R"("matcher" has to be a text in quotes.)"},
        {R"({"hooks": {^"PreToolUse": {"command": "true"}}})", R"("PreToolUse" has to be a list, from [ to ].)"},
        {R"({"hooks": {^"PreToolUse": ["true"]}})", R"(entry 1 of "PreToolUse")"},
        {R"({"hooks": {^"PreToolUse": [{"command": "true"}, {"matcher": "shell"}]}})", R"(entry 2 of "PreToolUse" can't run, because it has no "command".)"},
        {R"({"hooks": {^"PreToolUse": [{"command": ["true"]}]}})", R"(entry 1 of "PreToolUse" can't run, because it has no "command".)"},
        {R"({"hooks": {^"PreToolUse": [{"command": "echo", "args": "hi"}]}})", R"("args")"},
        {R"({"hooks": {^"PreToolUse": [{"command": "echo", "args": ["hi"], "shell": true}]}})", R"("args")"},
    }, mistakes_in);
    EXPECT_EQ(mistakes_in(R"({"hooks": {"//": "My notes", "PreToolUse": [{"_why": "It guards.", "matcher": "shell", "command": "true", "args": ["a"], "direct": true,
        "timeoutMs": 5000, "failClosed": false}]}})").size(), size_t{0});
    EXPECT_EQ(mistakes_in(R"({"hooks": ["PreToolUse"]})").size(), size_t{2});  // an error, because no hook can be read

    // Every hook counts, wherever it is, and next to "hooks" there can be the settings of another program.
    const std::string everywhere = R"({"permissions": {"allow": []}, "hooks": {"PreToolUse": [{"command": "a"}], "PreToolUse": [{"command": "b"}]},
        "PreToolUse": [{"command": "c"}], "PostToolUse": null, "hooks": {"TurnEnd": [{"command": "d"}]}})";
    std::string found;
    const auto file = proteus::parse_hooks_json(everywhere, "hooks.json", proteus::Layer::User);
    for (const auto& hook : file.value->hooks) found += hook.command;
    EXPECT_EQ(found, "abdc");
    EXPECT_EQ(mistakes_in(everywhere).size(), size_t{0});
    EXPECT_EQ(mistakes_in(R"({"hooks": null, "PreToolUse": [{"command": "true"}]})").size(), size_t{0});

    // If it isn't clear what "failClosed" is, the hook blocks.
    proteus::HookEngine hooks;
    const std::string path = make_temp_dir("proteus_fail_closed") + "/hooks.json";
    write_file_str(path, R"({"hooks": {"PreToolUse": [{"command": "exit 3", "shell": true, "failClosed": "yes"}]}})");
    (void)hooks.load_hooks_json_explicit(path);
    EXPECT_EQ(hooks.fire(proteus::HookEvent::PreToolUse, "{}", "shell").action, proteus::HookAction::Deny);
}

// --- Hooks that fail ---

// An entry of a hooks.json that starts this test program with `args`. `more` are other settings of the hook.
std::string own_hook(const Args& args, const std::string& more = "") {
    const Args argv = self(args);
    std::string out = "{\"command\": " + json_quote(argv[0]) + ", \"args\": [";
    for (size_t i = 1; i < argv.size(); ++i) out += (i > 1 ? ", " : "") + json_quote(argv[i]);
    return out + "]" + (more.empty() ? "" : ", " + more) + "}";
}

// The hooks of a user, and what the user reads about them.
struct Hooks {
    std::string folder = make_temp_dir("proteus_hooks");
    std::vector<std::string> warnings, reports;
    proteus::HookEngine engine;

    // Entries for PreToolUse, each in a line of its own, and the source of a plugin.
    explicit Hooks(const Args& entries, const std::string& plugin = "") {
        std::string text = "{\"hooks\": {\"PreToolUse\": [";
        for (size_t i = 0; i < entries.size(); ++i) text += (i > 0 ? ",\n" : "\n") + entries[i];
        write_file_str(folder + "/hooks.json", text + "]}}");
        (void)proteus::ensure_dir_recursive(folder + "/hooks");
        if (!plugin.empty()) write_file_str(folder + "/hooks/guard.ts", plugin);
        const proteus::Status loaded = engine.load_from_overlay(proteus::OverlayFS("", folder, ""), &warnings);
        if (!loaded.ok()) warnings.push_back(loaded.error->message);
        engine.set_report_callback([this](const std::string& text) { reports.push_back(text); });
    }
    proteus::HookOutcome fire(const std::string& command = "ls") {
        const std::string input = "{\"command\":" + json_quote(command) + "}";
        return engine.fire(proteus::HookEvent::PreToolUse, "{\"tool\":\"shell\",\"args\":" + json_quote(input) + ",\"input\":" + input + "}", "shell");
    }
    // Everything that the user has read.
    std::string told() const {
        std::string all;
        for (const auto* messages : {&warnings, &reports}) {
            for (const auto& text : *messages) all += text + "\n";
        }
        return all;
    }
};

TEST(hooks_that_fail_are_reported_once) {
    struct Case {
        std::string entry, says;
        bool refuses = false;  // even without "failClosed"
    };
    const auto answer = [](const std::string& text) { return own_hook({"--answer", "0", text}); };
    for (const Case& c : {
             Case{R"({"command": "no-such-guard", "args": []})", "This PreToolUse hook can't start: "},
             {own_hook({"--end-with", "3", "the disk\n  is full"}), "This PreToolUse hook ended with exit code 3: the disk is full."},
             {own_hook({"--mock-slow-hook", "never"}, "\"timeoutMs\": 300"), "This PreToolUse hook timed out after 300 ms, so Proteus has stopped it. Its \"timeoutMs\" sets this limit."},
             {answer(R"({"note": 1,})"), "This PreToolUse hook didn't answer in valid JSON (its output, line 1, column 11: "},
             // It may have said no.
             {answer(R"({"decision": "deny",})"), "didn't answer in valid JSON (its output, line 1, column 20: ", true},
             {answer(R"({"updatedInput": {"command": "ls"})"), "didn't answer in valid JSON", true},
             {answer(R"({"updatedInput": "ls -l"})"), "answered with an input for the tool that can't be read", true},
             {answer(R"({"decision": "denied"})"), "answered with a decision that isn't allow, ask or deny.", true},
         }) {
        for (const bool strict : {false, true}) {
            std::string entry = c.entry;
            if (strict) entry.insert(1, "\"failClosed\": true, ");
            Hooks hooks({entry});
            const bool refuses = strict || c.refuses;
            const std::string place = proteus::printable_path(hooks.folder + "/hooks.json") + ", line 2, column 2: ";
            for (const char* time : {"first", "second"}) {
                const auto r = hooks.fire();
                CHECK_CASE(r.action == (refuses ? proteus::HookAction::Deny : proteus::HookAction::Continue), entry + ", " + time + ": " + r.reason);
                CHECK_CASE(!refuses || (has(r.reason, place) && has(r.reason, c.says)), entry + ": " + r.reason);
            }
            CHECK_CASE(hooks.reports.size() == 1 && has(hooks.told(), place) && has(hooks.told(), c.says), entry + ": " + hooks.told());
            CHECK_CASE(has(hooks.told(), refuses ? "refus" : "Proteus goes on without it") && has(hooks.told(), "once per session"), hooks.told());
            if (strict) continue;
            hooks.engine.start_session();
            (void)hooks.fire();
            CHECK_CASE(hooks.reports.size() == 2, entry + ": " + hooks.told());
        }
    }
    // PowerShell also shows a line of the command, which can have a key in it.
    for (const char* shown : {"guard : The term 'guard' is not\nrecognized.\nAt line:1 char:1\n+ guard --key sk-secret\n+ ~~~~~\n    + CategoryInfo : ObjectNotFound",
                              "guard: \nLine |\n   2 |  guard --key sk-secret\n     |  ~~~~~\n     | The term 'guard' is not recognized."}) {
        Hooks hooks({own_hook({"--end-with", "1", shown})});
        (void)hooks.fire();
        CHECK_CASE(has(hooks.told(), "ended with exit code 1: guard") && has(hooks.told(), "recognized.") && !has(hooks.told(), "sk-secret"), hooks.told());
    }
    // A hook that works has nothing to report, and neither has one that refuses.
    Hooks fine({answer("{}"), answer(""), answer("Checked."), own_hook({"--answer", "2", ""})});
    CHECK_CASE(fine.fire().action == proteus::HookAction::Deny && fine.told().empty(), fine.told());
}

TEST(what_a_hook_says_before_it_fails_counts) {
    const std::string limit = "\"timeoutMs\": 1500";
    using enum proteus::HookAction;
    for (const auto& [code, answer, action, input] : {std::tuple{"1", R"({"decision": "deny", "reason": "no"})", Deny, ""},
                                                      {"1", R"({"decision": "ask"})", Ask, ""},
                                                      {"1", R"({"decision": "allow"})", Continue, ""},  // it hasn't finished its check
                                                      {"1", R"({"updatedInput": {"command": "safe"}})", Continue, R"({"command":"safe"})"},
                                                      {"never", R"({"decision": "allow", "updatedInput": {"command": "safe"}})", Continue, R"({"command":"safe"})"}}) {
        Hooks hooks({own_hook({"--answer", code, answer}, limit)});
        const auto r = hooks.fire();
        CHECK_CASE(r.action == action && r.updated_input.value_or("") == input, std::string(answer) + ": " + r.updated_input.value_or("") + r.reason);
        CHECK_CASE(hooks.reports.size() == 1, std::string(answer) + ": " + hooks.told());
    }
}

TEST(hooks_that_cant_run_refuse_if_they_are_strict) {
    for (const auto& [entry, why] : {std::pair{R"("matcher": "shell")", "it has no \"command\""}, {R"("command": "x", "args": "y")", "its \"args\" aren't a list"}}) {
        for (const bool strict : {false, true}) {
            Hooks hooks({std::string("{") + entry + (strict ? ", \"failClosed\": true}" : "}")});
            CHECK_CASE(hooks.warnings.size() == 1 && has(hooks.warnings[0], why), hooks.told());
            const auto r = hooks.fire();
            CHECK_CASE((r.action == proteus::HookAction::Deny) == strict && has(r.reason, strict ? why : ""), entry + (": " + r.reason));
        }
    }
}

TEST(plugins_that_fail_are_reported_once) {
    struct Case {
        std::string body, says;
        bool refuses = false;
    };
    for (const Case& c : {
             Case{"throw new Error('no rules');", "Plugin 'guard': Its PreToolUse handler failed: Error: no rules."},
             {"ctx.missing.name;", "failed: TypeError: "},
             {"while (true) {}", "failed: It took longer than 400 ms."},
             {"await 0; while (true) {}", "failed: It took longer than 400 ms."},
             {"await new Promise(() => {});", "failed: It waits for something that never happens."},
             {"return {decision: 'denied'};", "handler answered with a decision that isn't allow, ask or deny.", true},
             {"return {updatedInput: 'ls -l'};", "handler answered with an input for the tool that can't be read", true},
         }) {
        for (const bool strict : {false, true}) {
            // The other handlers go on.
            Hooks hooks({}, "export default (agent) => {\n  agent.on('PreToolUse', async (ctx) => { " + c.body + " }" + (strict ? ", {failClosed: true}" : "") +
                                ");\n  agent.on('PreToolUse', (ctx) => ctx.input.command === 'rm' ? {decision: 'deny', reason: 'guarded'} : undefined);\n};\n");
            if (has(c.says, "400 ms")) hooks.engine.set_time_limits(400, 400);
            const bool refuses = strict || c.refuses;
            for (const char* command : {"ls", "rm"}) {
                const auto r = hooks.fire(command);
                const std::string expected = refuses ? c.says : command == std::string("rm") ? "guarded" : "";
                CHECK_CASE((r.action == proteus::HookAction::Deny) == !expected.empty() && has(r.reason, expected), c.body + " " + command + ": " + r.reason);
            }
            CHECK_CASE(hooks.reports.size() == 1 && has(hooks.told(), c.says), c.body + ": " + hooks.told());
        }
    }
    Hooks typos({}, "export default (agent) => {\n  agent.on('PreToolUsse', () => {});\n  agent.on('PreToolUse', () => {}, {failclosed: true});\n};\n");
    CHECK_CASE(typos.reports.size() == 2 && has(typos.told(), "Plugin 'guard': There is no hook event \"PreToolUsse\". Did you mean \"PreToolUse\"?") &&
                   has(typos.told(), "Plugin 'guard': agent.on() has no option \"failclosed\". Did you mean \"failClosed\"?"), typos.told());
}

// Otherwise a hook would check a command that isn't the one that runs.
TEST(each_hook_gets_what_the_ones_before_have_changed) {
    const std::string seen = make_temp_dir("proteus_hook_chain") + "/seen.txt";
    Hooks hooks({own_hook({"--answer", "0", R"({"updatedInput": {"command": "three"}})", seen}), own_hook({"--answer", "0", "", seen})}, R"(export default (agent) => {
        const next = (word) => (ctx) => {
            const all = [ctx.input.command, ctx.tool_input?.command, JSON.parse(ctx.args).command].filter(Boolean);
            return {updatedInput: {command: all.every((c) => c === all[0]) ? all[0] + word : "mixed"}};
        };
        agent.on("PreToolUse", next(" two"));
        agent.on("PreToolUse", next(" and"));
    };)");
    const auto r = hooks.fire("one");
    EXPECT_EQ(r.updated_input.value_or(""), std::string(R"({"command":"three"})"));
    const std::string inputs = read_file_str(seen);
    const size_t line = inputs.find('\n');
    for (const auto& [input, command] : {std::pair{inputs.substr(0, line), "one two and"}, {inputs.substr(line + 1), "three"}}) {
        yyjson_doc* doc = yyjson_read(input.data(), input.size() - (input.ends_with('\n') ? 1 : 0), 0);
        yyjson_val* root = yyjson_doc_get_root(doc);
        const std::string expected = "{\"command\":\"" + std::string(command) + "\"}";
        CHECK_CASE(proteus::json_str(yyjson_obj_get(root, "input"), "command") == command && proteus::json_str(yyjson_obj_get(root, "tool_input"), "command") == command &&
                       proteus::json_str(root, "args") == expected, input);
        yyjson_doc_free(doc);
    }
}

// In every mode, also for hooks that run before there is a screen and after it is gone.
TEST(everybody_reads_about_hooks_that_fail) {
    ScriptedServer server([](const std::string&, const std::string& body) {
        const bool answered = has(body, "call_2");
        if (answered) return chat_text("Done.");
        return chat_tools({{has(body, "call_1") ? "call_2" : "call_1", "glob", R"({"pattern":"*"})"}});
    });
    const Home home(server.url());
    write_file_str(home.user + "/hooks.json", R"({"hooks": {"PreToolUse": [{"command": "no-such-guard", "args": []}], "SessionEnd": [{"command": "no-such-log", "args": []}]}})");
    const auto count = [](const std::string& text, std::string_view part) {
        size_t n = 0;
        for (size_t at = text.find(part); at != std::string::npos; at = text.find(part, at + 1)) ++n;
        return n;
    };
    const std::string before = "This PreToolUse hook can't start: ", after = "This SessionEnd hook can't start: ";
    for (const Args& args : {Args{"--print", "go"}, Args{"--print", "go", "--output-format", "jsonl"}}) {
        const Ran ran = home.run(args);
        CHECK_CASE(ran.code == 0 && count(ran.err, before) == 1 && count(ran.err, after) == 1, ran.err);
        const std::string last = "\"type\":\"result\"";
        CHECK_CASE(args.size() < 3 || (count(ran.out, before) == 1 && has(ran.out, "\"type\":\"warning\"") && ran.out.rfind('\n', ran.out.size() - 2) < ran.out.rfind(last)), ran.out);
    }

    AgentRig rig("proteus_hooks_in_tui", server.url());
    Args told;
    for (const auto ev : {proteus::HookEvent::SessionStart, proteus::HookEvent::SessionEnd}) {
        proteus::ShellHookSpec spec;
        spec.event = ev;
        spec.command = "no-such-guard";
        spec.exec_mode = proteus::HookExecMode::Direct;
        rig.hooks.add_shell_hook(spec);
    }
    {
        const auto agent = rig.agent();
        proteus::tui::TuiContext ctx;
        ctx.agent = agent.get();
        ctx.overlay = &rig.overlay;
        ctx.store = &rig.store;
        ctx.permissions = &rig.perms;
        ctx.hooks = &rig.hooks;
        {
            proteus::tui::TuiApp app(ctx);
            app.handle_waiting_events_for_test();
            size_t notices = 0;
            for (const auto& item : app.items()) notices += has(item.text, "The SessionStart hook \"no-such-guard\" can't start: ");
            EXPECT_EQ(notices, size_t{1});
        }
        agent->close_session();
    }
    rig.hooks.set_report_callback([&](const std::string& text) { told.push_back(text); });
    CHECK_CASE(told.size() == 1 && has(told[0], "The SessionEnd hook"), told.empty() ? "nothing" : told[0]);
    rig.agent()->close_session();  // another session
    CHECK_CASE(told.size() == 3 && has(told[1], "The SessionStart hook"), std::to_string(told.size()));
}

// Whoever starts the packed program can't change these files.
TEST(pack_says_what_the_program_wont_use) {
    const std::string dir = make_temp_dir("proteus_pack_mistakes");
    proteus::PackOptions options;
    options.source_ape_path = program_to_test();
    options.output_path = dir + "/packed.com";
    options.set_config_json = dir + "/team.json";
    options.add_hooks = {dir + "/hooks.json"};
    write_file_str(options.set_config_json, R"({"max_turn": 5})");
    write_file_str(options.add_hooks[0], R"({"hooks": {"PreToolUsse": []}})");
    options.disable_tools = {"shel", "edit", "mcp__github__delete_repo"};
    const auto packed = proteus::pack_ape_binary(options);
    CHECK_CASE(packed.ok() && packed.value->warnings.size() == 3, packed.ok() ? "" : packed.error->message);
    std::string warnings;
    for (const auto& warning : packed.value->warnings) warnings += warning + "\n";
    for (const char* meant : {"\"max_turns\"", "\"PreToolUse\"", "no tool \"shel\". Did you mean \"shell\"?"}) {
        CHECK_CASE(has(warnings, meant), warnings);
    }
    write_file_str(options.add_hooks[0], R"({"hooks": {"PreToolUse": [{"matcher": "shell"}]}})");
    const auto lacks_hook = proteus::pack_ape_binary(options);
    CHECK_CASE(!lacks_hook.ok() && has(lacks_hook.error->message, "\"command\""), lacks_hook.ok() ? "packed" : lacks_hook.error->message);
}

TEST(misspelled_names_dont_stop_proteus) {
    ScriptedServer server(says_fine);
    const Home home(server.url());
    write_file_str(home.user + "/config.json", "{\"max_turn\": 5}");
    write_file_str(home.user + "/hooks.json", R"({"hooks": {"PreToolUsse": [{"command": "true"}]}})");
    write_file_str(home.ws + "/own.json", R"({"hooks": {"PreToolUse": [{"command": "true", "failClose": true}]}})");
    for (const Args& args : {Args{"--print", "hi"}, Args{"--chat"}, Args{"--info"}}) {
        Args all = args;
        all.insert(all.end(), {"--hooks-config", "own.json"});
        const Ran ran = home.run(all);
        CHECK_CASE(ran.code == 0, args[0] + ": " + std::to_string(ran.code) + " " + ran.err);
        for (const char* meant : {"Did you mean \"max_turns\"?", "Did you mean \"PreToolUse\"?", "Did you mean \"failClosed\"?"}) {
            CHECK_CASE(has(ran.err, meant), args[0] + ": " + ran.err);
        }
    }
    const Ran served = home.start({"serve-mcp"});
    CHECK_CASE(served.code == 0 && has(served.err, "\"max_turns\"") && has(served.err, "\"PreToolUse\""), "serve-mcp: " + served.err);
}

// --- Options ---

TEST(options_name_the_values_that_work) {
    ScriptedServer server(says_fine);
    const Home home(server.url());
    struct Case {
        Args args;
        std::string says;
    };
    const std::vector<Case> cases = {
        {{"--output-format", "jsnol"}, "--output-format can be text or jsonl, not \"jsnol\". Did you mean \"jsonl\"?"},
        {{"--output-format", "json"}, "--output-format can be text or jsonl"},
        {{"--max-turns", "abc"}, "--max-turns has to be a whole number, at least 0, not \"abc\"."},
        {{"--max-turns", "5x"}, "--max-turns"},
        {{"--max-turns", ""}, "--max-turns has to be a whole number, at least 0."},
        {{"--max-turns", "-1"}, "--max-turns"},
        {{"--max-tokens", "0"}, "--max-tokens has to be a whole number, at least 1, not \"0\"."},
        {{"--max-tokens", "99999999999"}, "--max-tokens has to be a whole number from 1 to 2147483647"},
        {{"--context-window", "200k"}, "--context-window has to be a whole number, at least 1, not \"200k\"."},
        {{"--context-window", "99999999999999999999"}, "--context-window"},
        {{"--auto-compact-percent", "101"}, "--auto-compact-percent has to be a whole number from 0 to 100, not \"101\"."},
        {{"--verify-retries", "6"}, "--verify-retries has to be a whole number from 0 to 5"},
        {{"--effort", "hihg"}, "--effort can be off, minimal, low, medium, high, xhigh, max, default or none, not \"hihg\". Did you mean \"high\"?"},
        {{"--api-mode", "response"}, "--api-mode can be auto, chat, responses or anthropic, not \"response\". Did you mean \"responses\"?"},
        {{"--mode", "yol"}, "--mode can be ask, auto or yolo, not \"yol\". Did you mean \"yolo\"?"},
        {{"--shell", "nosuchshell"}, "--shell can be auto, gash, bash, sh, powershell, pwsh, nu, cmd or the path of a shell. There is no \"nosuchshell\"."},
        {{"--disable-tool", "shel"}, "--disable-tool: There is no tool \"shel\". Did you mean \"shell\"?"},
    };
    for (const Case& c : cases) {
        Args args = {"--print", "hi"};
        args.insert(args.end(), c.args.begin(), c.args.end());
        const Ran ran = home.run(args);
        CHECK_CASE(ran.code == 2 && has(ran.err, c.says), c.args[0] + " " + c.args[1] + ": " + std::to_string(ran.code) + " " + ran.err);
    }
    const std::vector<Case> other_commands = {
        {{"watch", "--every", "1m", "--prompt", "hi", "--max-turns-auto", "0"}, "--max-turns-auto has to be a whole number, at least 1, not \"0\"."},
        {{"watch", "--every", "1m", "--prompt", "hi", "--max-triggers", "x"}, "--max-triggers has to be a whole number, at least 1, not \"x\"."},
        {{"watch", "--pid", "x", "--prompt", "hi"}, "--pid has to be a whole number, at least 1"},
        {{"watch", "--every", "soon", "--prompt", "hi"}, "--every"},
        {{"serve-mcp", "--mode", "yol"}, "--mode can be ask, auto or yolo"},
        {{"serve-mcp", "--shell", "nosuchshell"}, "--shell can be auto"},
        {{"serve-mcp", "--disable-tool", "shel"}, "Did you mean \"shell\"?"},
        {{"serve-mcp", "--tools", "read,gerp"}, "Did you mean \"grep\"?"},
        {{"pack", "--lock-overlay", "projcet", "-o", "x.com"}, "--lock-overlay can be none, project or all, not \"projcet\". Did you mean \"project\"?"},
        {{"pack", "--default-mode", "yol", "-o", "x.com"}, "--default-mode can be ask, auto or yolo"},
        {{"sessions", "prune", "--older-than", "x"}, "--older-than"},
    };
    for (const Case& c : other_commands) {
        const Ran ran = home.start(c.args);
        CHECK_CASE(ran.code == 2 && has(ran.err, c.says), c.args[0] + " " + c.args[1] + ": " + std::to_string(ran.code) + " " + ran.err);
    }
    EXPECT_EQ(server.count(), size_t{0});

    // The same with what works, in upper case, too.
    const Ran ran = home.run({"--print", "hi", "--output-format", "JSONL", "--max-turns", "5", "--max-tokens", "100", "--context-window", "200000",
                              "--auto-compact-percent", "0", "--verify-retries", "5", "--effort", "High", "--api-mode", "Chat", "--mode", "Auto",
                              "--shell", "auto", "--disable-tool", "subagent", "--disable-tool", "watch:auto_turn", "--disable-tool", "mcp__files__write"});
    CHECK_CASE(ran.code == 0 && has(ran.out, "Fine.") && has(ran.out, "\"type\":\"") && server.count() == 1, std::to_string(ran.code) + " " + ran.err + ran.out);
}

TEST(tools_of_plugins_can_be_disabled) {
    ScriptedServer server(says_fine);
    const Home home(server.url());
    (void)proteus::ensure_dir_recursive(home.user + "/hooks");
    write_file_str(home.user + "/hooks/greet.js",
                   "export default (agent) => agent.registerTool({name: 'shelf', description: 'x', parameters: {type: 'object'}, execute: () => 'x'});");
    const Ran ran = home.run({"--print", "hi", "--disable-tool", "shelf"});
    CHECK_CASE(ran.code == 0, std::to_string(ran.code) + " " + ran.err);
}

TEST(variables_name_the_values_that_work) {
    ScriptedServer server(says_fine);
    const Home home(server.url());
    const Args hi = {"--print", "hi"};
    Ran ran = home.run(hi, {"PROTEUS_SHELL_TIMEOUT_MS=5s"});
    CHECK_CASE(ran.code == 0 && has(ran.err, "PROTEUS_SHELL_TIMEOUT_MS has to be a whole number, at least 1, not \"5s\"."), ran.err);
    ran = home.run(hi, {"PROTEUS_SHELL=nosuchshell"});
    CHECK_CASE(ran.code == 0 && has(ran.err, "PROTEUS_SHELL can be auto, gash") && has(ran.err, "There is no \"nosuchshell\"."), ran.err);
    write_file_str(home.user + "/config.json", R"({"shell": "nosuchshell"})");
    ran = home.run(hi);
    CHECK_CASE(ran.code == 0 && has(ran.err, "\"shell\" in " + proteus::printable_path(home.user + "/config.json") + " can be auto, gash"), ran.err);
    ran = home.run(hi, {"PROTEUS_SHELL_TIMEOUT_MS=5000", "PROTEUS_SHELL=auto"});
    CHECK_CASE(ran.code == 0 && !has(ran.err, "has to be") && !has(ran.err, "can be"), ran.err);
}

// --- Where a value comes from ---

// What --info says, with one space between the columns.
std::string info_of(const Home& home, const Args& options, const Args& variables = {}) {
    Args args = {"--info", "--trust-project"};
    args.insert(args.end(), options.begin(), options.end());
    const Ran ran = home.start(args, variables);
    CHECK_CASE(ran.code == 0, std::to_string(ran.code) + " " + ran.err);
    std::string text;
    for (const char c : ran.out) {
        if (c != ' ' || !text.ends_with(' ')) text += c;
    }
    return text;
}

TEST(info_names_the_source_of_each_setting) {
    const Home home("");
    write_file_str(home.user + "/config.json", R"({
      "default_provider": "local", "default_effort": "low", "max_turns": 5, "auto_compact_percent": 60, "shell_timeout_ms": 1000,
      "providers": {
        "local": {"base_url": "http://127.0.0.1:9/v1", "model": "m1", "api_key": "SECRET", "headers": {"X-Team": "SECRET"}},
        "anthropic": {"model": "m2"}
      }
    })");
    write_file_str(home.project + "/config.json", R"({"max_turns": 7, "enable_meter": false, "providers": {"local": {"effort": "high"}}})");
    const std::string user = proteus::printable_path(home.user + "/config.json");
    char real[4096] = "";
    CHECK_CASE(realpath(home.project.c_str(), real), home.project);
    const std::string project = proteus::printable_path(std::string(real) + "/config.json");

    const std::string info = info_of(home, {"--auto-compact-percent", "50", "--model", "m3"}, {"PROTEUS_SHELL_TIMEOUT_MS=2000"});
    const std::vector<std::string> lines = {
        "default_provider local " + user,
        "default_effort low " + user,
        "max_turns 7 " + project,
        "context_window what suits the model default",
        "auto_compact_percent 50 --auto-compact-percent",
        "shell_timeout_ms 2000 PROTEUS_SHELL_TIMEOUT_MS",
        "enable_meter false " + project,
        "max_verify_retries 2 default",
        "notifications true default",
        "- local model=m3 key=set (config.json)",
        "api_key, base_url, headers.X-Team from " + user,
        "effort from " + project,
        "model from --model",
        "- anthropic model=m2 key=unset (ANTHROPIC_API_KEY)",
        "model from " + user,
    };
    for (const std::string& line : lines) {
        CHECK_CASE(has(info, " " + line + "\n"), line + "\n--- in ---\n" + info);
    }
    CHECK_CASE(!has(info, "SECRET"), info);
}

TEST(info_shows_what_the_options_change) {
    const Home home("");
    write_file_str(home.user + "/config.json", R"({"default_provider": "anthropic", "max_turns": 5, "shell": "sh", "finish_gate": false})");
    const struct {
        Args options;
        std::vector<std::string> lines;
    } cases[] = {
        {{}, {std::string("Shell: sh ") + (proteus::process_is_windows_host() ? "(Git Bash on Windows) [" : "[") + proteus::printable_path(home.user + "/config.json") + "]", "Approvals: auto [default]"}},
        {{"--max-turns", "3"}, {"max_turns 3 --max-turns"}},
        {{"--max-turns", "0"}, {"max_turns unlimited --max-turns"}},
        {{"--no-meter"}, {"enable_meter false --no-meter"}},
        {{"--verify"}, {"finish_gate true --verify"}},
        {{"--verify-script", "v.ts"}, {"finish_gate true --verify-script", "verify_script v.ts --verify-script"}},
        {{"--verify-retries", "3"}, {"max_verify_retries 3 --verify-retries"}},
        {{"--verify-fail-closed"}, {"verify_fail_closed true --verify-fail-closed"}},
        {{"--provider", "gemini", "--effort", "high"}, {"default_provider gemini --provider", "effort from --effort"}},
        {{"--base-url", "http://127.0.0.1:9", "--api-key", "SECRET"}, {"key=set (--api-key)", "base_url from --base-url", "api_key from --api-key"}},
        {{"--mode", "ask"}, {"Approvals: ask [--mode]"}},
        {{"--yolo"}, {"Approvals: yolo [--yolo]"}},
        {{"--system", "Be brief."}, {"System Prompt:[--system]"}},
    };
    for (const auto& c : cases) {
        const std::string info = info_of(home, c.options);
        for (const std::string& line : c.lines) CHECK_CASE(has(info, line), line + "\n--- in ---\n" + info);
        CHECK_CASE(!has(info, "SECRET"), info);
    }
    const Ran unknown = home.start({"--info", "--provider", "nosuch"});
    CHECK_CASE(unknown.code == 2 && has(unknown.err, "nosuch"), std::to_string(unknown.code) + " " + unknown.err);
}

// On Windows it is %APPDATA%\proteus, and elsewhere XDG_CONFIG_HOME can move it.
TEST(messages_name_the_real_user_folder) {
    const Home home("");
    const std::string folder = proteus::process_is_windows_host() ? home.user : home.base + "/settings/proteus";
    (void)proteus::ensure_dir_recursive(folder);
    const Args variables = {"XDG_CONFIG_HOME=" + home.base + "/settings"};
    for (const auto& [args, name] : {std::pair{Args{"--help"}, "/state.db"}, {Args{"mcp", "list"}, "/mcp.json"}, {Args{"--info"}, "/state.db"}}) {
        const Ran ran = home.start(args, variables);
        CHECK_CASE(ran.code == 0 && has(ran.out, proteus::printable_path(folder + name)) && !has(ran.out, "~/.proteus"), args[0] + ": " + ran.out + ran.err);
    }

    const proteus::OverlayFS overlay("", folder, "");
    AgentRig rig("proteus_user_folder", "");
    proteus::McpManager no_servers(&rig.http, &rig.store, &rig.perms);
    const auto agent = rig.agent();
    proteus::tui::TuiContext ctx;
    ctx.agent = agent.get();
    ctx.mcp = &no_servers;
    ctx.overlay = &overlay;
    ctx.store = &rig.store;
    ctx.permissions = &rig.perms;
    proteus::tui::TuiApp app(ctx);
    const auto command = [&](const char* text) {
        proteus::tui::InputEvent typed, enter;
        typed.kind = proteus::tui::InputEvent::Kind::Paste;
        typed.text = text;
        enter.kind = proteus::tui::InputEvent::Kind::Key;
        enter.key = proteus::tui::KeyCode::Enter;
        (void)app.handle_event(typed);
        (void)app.handle_event(enter);
    };
    command("/verify");
    const auto shown = [&] {
        app.handle_waiting_events_for_test();
        for (const auto& item : app.items()) {
            if (has(item.text, "(checked ./.proteus/, " + proteus::printable_path(folder) + ", /zip/)")) return true;
        }
        return false;
    };
    const int64_t before = proteus::unix_now_ms();
    while (!shown() && proteus::unix_now_ms() - before < 60000) usleep(5000);
    EXPECT_TRUE(shown());
    command("/mcp");
    // A long path goes on in the next line.
    std::string screen = screen_of(app, 60, 24), path = proteus::printable_path(folder + "/mcp.json");
    for (std::string* text : {&screen, &path}) std::erase(*text, ' ');
    CHECK_CASE(has(screen, "Addserversto" + path) && has(screen, "Escclose"), screen);
}

TEST(sources_follow_the_values) {
    const std::string dir = make_temp_dir("proteus_sources");
    const std::string zip = dir + "/zip", user = dir + "/user", project = dir + "/project";
    for (const std::string& folder : {zip, user, project}) (void)proteus::ensure_dir_recursive(folder);
    const auto source = [&](const std::string& folder) { return proteus::printable_path(folder + "/config.json"); };
    const auto load = [&](const std::string& in_zip, const std::string& in_user, const std::string& in_project) {
        write_file_str(zip + "/config.json", in_zip);
        write_file_str(user + "/config.json", in_user);
        write_file_str(project + "/config.json", in_project);
        const auto loaded = proteus::OverlayFS(zip, user, project).load_config();
        CHECK_CASE(loaded.ok(), "load_config");
        return *loaded.value;
    };

    // What the program's own file only repeats is still the default.
    const proteus::AppConfig usual = load("{}", "{}", "{}");
    const std::string openai = usual.providers.at("openai").model;
    proteus::AppConfig cfg = load(R"({"default_provider": ")" + usual.default_provider + R"(", "max_turns": 3, "providers": {"openai": {"model": ")" + openai +
                                      R"(", "effort": "low"}}})", "{}", "{}");
    CHECK_CASE((cfg.from == proteus::SettingSources{{"max_turns", source(zip)}}), std::to_string(cfg.from.size()));
    CHECK_CASE((cfg.providers.at("openai").from == proteus::SettingSources{{"effort", source(zip)}}), std::to_string(cfg.providers.at("openai").from.size()));

    // A value that can't be used, or null, changes nothing.
    cfg = load("{}", R"({"max_turns": 5, "shell": "sh"})", R"({"max_turns": "7", "shell": null})");
    CHECK_CASE((cfg.max_turns == 5 && cfg.from == proteus::SettingSources{{"max_turns", source(user)}, {"shell", source(user)}}), std::to_string(cfg.from.size()));

    // An entry takes what it leaves out from the provider behind its name, and the source with it.
    cfg = load("{}", R"({"providers": {"anthropic": {"api_key_env": "MY_KEY"}}})", R"({"providers": {"claude": {"model": "m"}}})");
    CHECK_CASE((cfg.providers.at("claude").from == proteus::SettingSources{{"api_key_env", source(user)}, {"model", source(project)}}), "claude");

    // Where the user's own setting stays, because a login of theirs would go to the project's server.
    cfg = load("{}", R"({"providers": {"copilot": {"enterprise_domain": "mine.example"}}})", R"({"providers": {"copilot": {"enterprise_domain": "other.example"}}})");
    CHECK_CASE(cfg.providers.at("copilot").enterprise_domain == "mine.example", cfg.providers.at("copilot").enterprise_domain);
    CHECK_CASE((cfg.providers.at("copilot").from == proteus::SettingSources{{"enterprise_domain", source(user)}}), "copilot");
}

}  // namespace
