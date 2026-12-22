// Saved sessions: going on with one, what it remembers, the list of them, and the database behind it.
#include "mock_model.hpp"
#include "support.hpp"

#include "core/agent_loop.hpp"
#include "core/process_util.hpp"
#include "core/sessions.hpp"
#include "mcp/mcp_server.hpp"
#include "overlay/overlay.hpp"
#include "store/store.hpp"
#include "tui/terminal.hpp"
#include "tui/tui_app.hpp"

#include "sqlite3.h"

#include <cstdlib>
#include <fcntl.h>
#include <functional>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <string>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

using proteus::tui::CellBuffer;
using proteus::tui::InputEvent;
using proteus::tui::KeyCode;

bool has(const std::string& text, const std::string& needle) { return text.find(needle) != std::string::npos; }

// Runs SQL in the database, past the program. Returns the rows, with | between the columns.
std::string sql(const std::string& db_path, const std::string& text) {
    sqlite3* db = nullptr;
    std::string rows;
    const auto add_row = [](void* out, int count, char** values, char**) {
        auto& all = *static_cast<std::string*>(out);
        for (int i = 0; i < count; ++i) all += std::string(i ? "|" : "") + (values[i] ? values[i] : "NULL");
        all += "\n";
        return 0;
    };
    char* problem = nullptr;
    if (sqlite3_open(db_path.c_str(), &db) == SQLITE_OK) sqlite3_busy_timeout(db, 5000);
    if (sqlite3_exec(db, text.c_str(), add_row, &rows, &problem) != SQLITE_OK) rows = std::string("SQL error: ") + (problem ? problem : sqlite3_errmsg(db));
    sqlite3_free(problem);
    sqlite3_close(db);
    return rows;
}

// Two model servers in the user's config.json: "first" is the default, "second" the other one.
proteus::AppConfig two_providers(const std::string& first_url, const std::string& second_url) {
    proteus::AppConfig cfg;
    cfg.default_provider = "first";
    cfg.providers["first"].base_url = first_url;
    cfg.providers["first"].model = "first-model";
    cfg.providers["second"].base_url = second_url;
    cfg.providers["second"].model = "second-model";
    cfg.providers["second"].effort = "low";
    for (auto& [name, settings] : cfg.providers) settings.api_key = "test";
    return cfg;
}

// How the agent of a new start is set up: with the default provider of config.json.
void use_default(AgentRig& rig, const proteus::AppConfig& cfg) {
    proteus::use_provider(rig.cfg, cfg.default_provider, proteus::provider_settings(cfg, cfg.default_provider));
}

std::string model_of(const proteus::AgentLoop& agent) {
    const auto& cfg = agent.config();
    return cfg.provider_label() + "/" + cfg.model + (cfg.reasoning_effort.empty() ? "" : " " + cfg.reasoning_effort);
}

TEST(a_resumed_session_uses_its_own_provider_model_and_effort) {
    ScriptedServer first([](const std::string&, const std::string&) { return chat_text("First."); });
    ScriptedServer second([](const std::string&, const std::string&) { return chat_text("Second."); });
    proteus::AppConfig cfg = two_providers(first.url(), second.url());
    AgentRig rig("proteus_resume", first.url());
    use_default(rig, cfg);

    // The user changes provider, model and effort in the middle of the session.
    std::string id;
    {
        auto agent = rig.agent();
        id = agent->session_id();
        EXPECT_TRUE(agent->run_turn("One?", {}).ok());
        agent->set_provider("second", proteus::provider_settings(cfg, "second"));
        agent->set_model("large-model");
        agent->set_reasoning_effort("high");
        EXPECT_TRUE(agent->run_turn("Two?", {}).ok());
    }
    const auto resume = [&](const proteus::ModelFlags& flags) {
        auto agent = std::make_unique<proteus::AgentLoop>(rig.cfg, &rig.http, &rig.overlay, &rig.store, &rig.perms, &rig.tasks, nullptr, &rig.hooks,
                                                          &rig.tracker);
        const auto opened = proteus::open_session(*agent, rig.store, cfg, {.id = id}, flags);
        CHECK_CASE(opened.ok() && opened.value->empty(), "resuming: " + (opened.ok() ? *opened.value : opened.error->message));
        CHECK_CASE(agent->messages().size() >= 4 && agent->messages()[0].text == "One?", "the conversation is there");
        return agent;
    };
    auto agent = resume({});
    EXPECT_EQ(model_of(*agent), std::string("second/large-model high"));
    const size_t asked = second.count();
    EXPECT_TRUE(agent->run_turn("Three?", {}).ok());
    EXPECT_EQ(second.count(), asked + 1);
    EXPECT_TRUE(has(second.body(asked), "\"large-model\"") && has(second.body(asked), "\"high\"") && has(second.body(asked), "One?"));

    // Flags win, each for what it says.
    const auto flags = [](const std::string& provider, const std::string& model, const std::string& effort) {
        proteus::ModelFlags f;
        f.provider = provider;
        f.settings.model = model;
        f.settings.effort = effort;
        return f;
    };
    EXPECT_EQ(model_of(*resume(flags("", "small-model", ""))), std::string("second/small-model high"));
    EXPECT_EQ(model_of(*resume(flags("", "", "low"))), std::string("second/large-model low"));
    EXPECT_EQ(model_of(*resume(flags("", "", "default"))), std::string("second/large-model"));
    EXPECT_EQ(model_of(*resume(flags("SECOND", "", ""))), std::string("second/large-model high"));
    EXPECT_EQ(model_of(*resume(flags("first", "", ""))), std::string("first/first-model high"));
    EXPECT_EQ(model_of(*resume(flags("first", "tiny-model", "off"))), std::string("first/tiny-model off"));
    proteus::ModelFlags elsewhere;
    elsewhere.settings.base_url = "http://127.0.0.1:1";
    agent = resume(elsewhere);
    EXPECT_EQ(model_of(*agent), std::string("second/large-model high"));
    EXPECT_EQ(agent->config().base_url, std::string("http://127.0.0.1:1"));

    // The address is for the whole run, also when the TUI opens another session of this provider.
    const proteus::AgentConfig usual = rig.cfg;
    proteus::use_provider(rig.cfg, "second", proteus::provider_settings(cfg, "second", elsewhere.settings));
    agent = resume({});
    EXPECT_EQ(model_of(*agent), std::string("second/large-model high"));
    EXPECT_EQ(agent->config().base_url, std::string("http://127.0.0.1:1"));
    rig.cfg = usual;

    // Looking at a session with other flags doesn't change it. Going on does.
    EXPECT_EQ(model_of(*resume({})), std::string("second/large-model high"));
    agent = resume(flags("first", "", "off"));
    EXPECT_TRUE(agent->run_turn("Four?", {}).ok());
    EXPECT_EQ(model_of(*resume({})), std::string("first/first-model off"));

    // No effort is a choice too: the session doesn't get the one that config.json has now.
    agent->set_reasoning_effort("default");
    agent->save_settings();
    cfg.default_effort = "max";
    EXPECT_EQ(model_of(*resume({})), std::string("first/first-model"));

    // Proteus 0.7.1 didn't save the effort. Such a session gets the one that a new session would have.
    sql(rig.ws + "/state.db", "UPDATE sessions SET effort = NULL");
    EXPECT_EQ(model_of(*resume({})), std::string("first/first-model max"));
    EXPECT_EQ(model_of(*resume(flags("second", "", ""))), std::string("second/second-model low"));
}

TEST(a_session_whose_provider_is_gone_says_so) {
    ScriptedServer server([](const std::string&, const std::string&) { return chat_text("Fine."); });
    proteus::AppConfig cfg = two_providers(server.url(), server.url());
    AgentRig rig("proteus_gone", server.url());
    use_default(rig, cfg);
    std::string id;
    {
        auto agent = rig.agent();
        id = agent->session_id();
        agent->set_provider("second", proteus::provider_settings(cfg, "second"));
        agent->set_reasoning_effort("high");
        EXPECT_TRUE(agent->run_turn("One?", {}).ok());
    }
    cfg.providers.erase("second");

    // In a script, nothing may go to another provider unseen.
    auto agent = rig.agent();
    const std::string before = agent->session_id();
    auto opened = proteus::open_session(*agent, rig.store, cfg, {.id = id, .scripted = true});
    EXPECT_TRUE(!opened.ok());
    CHECK_CASE(has(opened.error->message, "\"second\"") && has(opened.error->message, "--provider"), opened.error->message);
    EXPECT_EQ(agent->session_id(), before);
    EXPECT_EQ(model_of(*agent), std::string("first/first-model"));

    // A person is told which one it is now.
    opened = proteus::open_session(*agent, rig.store, cfg, {.id = id});
    EXPECT_TRUE(opened.ok());
    CHECK_CASE(has(*opened.value, "\"second\"") && has(*opened.value, "first/first-model"), *opened.value);
    EXPECT_EQ(agent->session_id(), id);
    EXPECT_EQ(model_of(*agent), std::string("first/first-model high"));
    EXPECT_EQ(sql(rig.ws + "/state.db", "SELECT provider FROM sessions WHERE id = '" + id + "'"), std::string("second\n"));

    // Whoever names a provider has decided.
    opened = proteus::open_session(*agent, rig.store, cfg, {.id = id, .scripted = true}, {.provider = "first", .settings = {}});
    EXPECT_TRUE(opened.ok() && opened.value->empty());
}

TEST(a_session_that_cannot_be_opened_leaves_the_current_one_alone) {
    ScriptedServer server({chat_text("One."), chat_text("Two.")});
    proteus::AppConfig cfg = two_providers(server.url(), server.url());
    AgentRig rig("proteus_stay", server.url());
    use_default(rig, cfg);
    write_file_str(rig.ws + "/hooks.json", R"({"hooks":{"SessionStart":[{"command":"echo start >> ')" + rig.ws +
                                               R"(/marks'"}],"SessionEnd":[{"command":"echo end >> ')" + rig.ws + R"(/marks'"}]}})");
    EXPECT_TRUE(rig.hooks.load_hooks_json_explicit(rig.ws + "/hooks.json").ok());
    auto agent = rig.agent();
    EXPECT_TRUE(agent->run_turn("Hello?", {}).ok());
    const std::string id = agent->session_id();

    const auto opened = proteus::open_session(*agent, rig.store, cfg, {.id = "ses_unknown"});
    EXPECT_TRUE(!opened.ok() && has(opened.error->message, "ses_unknown"));
    EXPECT_TRUE(!agent->init_session("ses_unknown").ok());
    // The same if there is such a session, but its messages can't be read.
    EXPECT_TRUE(rig.store.create_session(rig.ws, "first", "first-model", "Other", "", "ses_other").ok());
    const std::string db = rig.ws + "/state.db";
    EXPECT_EQ(sql(db, "ALTER TABLE messages RENAME TO away"), std::string());
    EXPECT_TRUE(!proteus::open_session(*agent, rig.store, cfg, {.id = "ses_other"}).ok());
    EXPECT_EQ(sql(db, "ALTER TABLE away RENAME TO messages"), std::string());
    // With --session-id, one that can't be read isn't taken for a new one.
    EXPECT_EQ(sql(db, "ALTER TABLE sessions RENAME TO away"), std::string());
    EXPECT_TRUE(!proteus::open_session(*agent, rig.store, cfg, {.id = "ses_other", .create = true}).ok());
    EXPECT_EQ(sql(db, "ALTER TABLE away RENAME TO sessions"), std::string());
    EXPECT_EQ(agent->session_id(), id);
    EXPECT_EQ(agent->messages().size(), static_cast<size_t>(2));
    EXPECT_TRUE(agent->run_turn("Still there?", {}).ok());
    EXPECT_TRUE(has(server.body(1), "Hello?") && has(server.body(1), "Still there?"));
    if (!skip_on_windows("needs a POSIX shell for the hooks")) {
        EXPECT_EQ(read_file_str(rig.ws + "/marks"), std::string("start\n"));
        // Opening another one ends the first.
        EXPECT_TRUE(proteus::open_session(*agent, rig.store, cfg, {}).ok());
        EXPECT_TRUE(agent->session_id() != id);
        EXPECT_EQ(read_file_str(rig.ws + "/marks"), std::string("start\nend\nstart\n"));
    }
}

TEST(continue_opens_the_newest_session_of_the_folder) {
    ScriptedServer server([](const std::string&, const std::string&) { return chat_text("Fine."); });
    const proteus::AppConfig cfg = two_providers(server.url(), server.url());
    AgentRig rig("proteus_continue", server.url());
    use_default(rig, cfg);
    const std::string db = rig.ws + "/state.db";
    const std::string here = rig.ws + "/here", there = rig.ws + "/there";
    for (const auto& folder : {here, there}) proteus::ensure_dir_recursive(folder + "/.git");
    const auto start = [&](const std::string& folder, const std::string& prompt) {
        rig.cfg.workspace_dir = folder;
        auto agent = rig.agent();
        if (!prompt.empty()) CHECK_CASE(agent->run_turn(prompt, {}).ok(), prompt);
        return agent;
    };
    const auto continued = [&](const std::string& folder, bool scripted = false) {
        auto agent = start(folder, "");
        const auto opened = proteus::open_session(*agent, rig.store, cfg, {.newest = true, .scripted = scripted});
        const std::string first = agent->messages().empty() ? "a new one" : agent->messages()[0].text;
        return (opened.ok() ? first + "|" + *opened.value : "error: " + opened.error->message);
    };

    // Nothing to go on with yet
    CHECK_CASE(has(continued(here), "a new one|") && has(continued(here), "new one."), continued(here));
    CHECK_CASE(has(continued(here, true), "error: ") && has(continued(here, true), "--continue"), continued(here, true));

    const std::string old_id = start(here, "Old one")->session_id();
    const std::string middle_id = start(here, "Middle one")->session_id();
    (void)start(here, "New one");
    (void)start(there, "Elsewhere");
    (void)rig.store.create_session(here, "first", "first-model");  // without a message, as older versions left them
    EXPECT_EQ(continued(here), std::string("New one|"));
    EXPECT_EQ(continued(here, true), std::string("New one|"));
    EXPECT_EQ(continued(there), std::string("Elsewhere|"));

    // What counts is the last message, and not when the session began.
    EXPECT_TRUE(rig.agent(middle_id)->run_turn("More", {}).ok());
    rig.cfg.workspace_dir = here;
    EXPECT_TRUE(rig.agent(middle_id)->run_turn("And more", {}).ok());
    EXPECT_EQ(continued(here), std::string("Middle one|"));
    sql(db, "UPDATE sessions SET updated_at = updated_at + 100 WHERE id = '" + old_id + "'");
    EXPECT_EQ(continued(here), std::string("Old one|"));

    // A session belongs to the folder where it was used last.
    rig.cfg.workspace_dir = there;
    EXPECT_TRUE(rig.agent(old_id)->run_turn("Over there", {}).ok());
    sql(db, "UPDATE sessions SET updated_at = updated_at + 200 WHERE id = '" + old_id + "'");
    EXPECT_EQ(continued(there), std::string("Old one|"));
    EXPECT_EQ(continued(here), std::string("Middle one|"));

    // Sessions of subagents aren't conversations of the user.
    sql(db, "UPDATE sessions SET updated_at = updated_at + 300, parent_session_id = '" + old_id + "' WHERE title = 'New one'");
    EXPECT_EQ(continued(here), std::string("Middle one|"));
}

TEST(a_session_is_saved_with_its_first_message) {
    const std::string declined = sse_http("data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"content_filter\"}]}\n\ndata: [DONE]\n\n");
    ScriptedServer server([&](const std::string&, const std::string& body) {
        return has(body, "Something bad") ? declined : chat_text("Fine.");
    });
    AgentRig rig("proteus_first_message", server.url());
    use_default(rig, two_providers(server.url(), server.url()));
    const std::string db = rig.ws + "/state.db";
    const auto count = [&](const std::string& table) { return sql(db, "SELECT count(*) FROM " + table); };
    const auto title = [&](const std::string& id) { return sql(db, "SELECT title FROM sessions WHERE id = '" + id + "'"); };

    // A start, /new and --session-id leave nothing behind, and neither does another model.
    auto agent = rig.agent();
    EXPECT_TRUE(agent->init_session().ok());
    EXPECT_TRUE(agent->init_session("my-own-id", "", true).ok());
    agent->set_model("picked-model");
    agent->save_settings();
    EXPECT_EQ(count("sessions"), std::string("0\n"));

    EXPECT_TRUE(agent->run_turn("One?", {}).ok());
    EXPECT_EQ(sql(db, "SELECT id, parent_session_id, workspace_path, title, provider, model, effort FROM sessions"),
              "my-own-id||" + rig.ws + "|One?|first|picked-model|\n");
    EXPECT_EQ(rig.agent("my-own-id")->messages().size(), static_cast<size_t>(2));

    // The database gets the session and the message together, or none of them, and then with the next message.
    for (const std::string table : {"sessions", "messages"}) {
        const std::string before = count("sessions"), what = "refused in " + table;
        EXPECT_EQ(sql(db, "CREATE TRIGGER broken BEFORE INSERT ON " + table + " BEGIN SELECT RAISE(FAIL, 'disk is full'); END"), std::string());
        agent = rig.agent();
        const std::string id = agent->session_id();
        EXPECT_TRUE(agent->run_turn("Kept?", {}).ok());
        CHECK_CASE(count("sessions") == before && title(id).empty(), what + ": " + count("sessions"));
        EXPECT_EQ(sql(db, "DROP TRIGGER broken"), std::string());
        EXPECT_TRUE(agent->run_turn("And now?", {}).ok());
        CHECK_CASE(title(id) == "Kept?\n", what + ": " + title(id));
        agent = rig.agent(id);
        CHECK_CASE(agent->messages().size() == 4 && agent->messages()[0].text == "Kept?" && agent->messages()[2].text == "And now?", what);
    }

    // The title is the first prompt that is part of the conversation.
    agent = rig.agent();
    EXPECT_TRUE(!agent->run_turn("Something bad", {}).ok());
    EXPECT_TRUE(agent->run_turn("Something good", {}).ok());
    EXPECT_TRUE(agent->run_turn("Something else", {}).ok());
    EXPECT_EQ(title(agent->session_id()), std::string("Something good\n"));
    agent = rig.agent(agent->session_id());
    EXPECT_TRUE(agent->run_turn("After a restart", {}).ok());
    EXPECT_EQ(title(agent->session_id()), std::string("Something good\n"));
}

TEST(serve_mcp_saves_a_session_with_the_first_tool_call) {
    AgentRig rig("proteus_serve", "http://127.0.0.1:1");
    const std::string db = rig.ws + "/state.db";
    write_file_str(rig.ws + "/a.txt", "some text\n");
    proteus::McpServerOptions options;
    options.workspace_dir = rig.ws;
    proteus::McpServer server(options, &rig.overlay, &rig.http, &rig.perms, &rig.store);
    (void)server.handle_message_json(R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}})");
    (void)server.handle_message_json(R"({"jsonrpc":"2.0","id":2,"method":"tools/list"})");
    EXPECT_EQ(sql(db, "SELECT count(*) FROM sessions"), std::string("0\n"));

    for (const char* call : {R"({"name":"read","arguments":{"path":"a.txt"}})", R"({"name":"glob","arguments":{"pattern":"*.txt"}})"}) {
        const std::string answer = server.handle_message_json(std::string(R"({"jsonrpc":"2.0","id":3,"method":"tools/call","params":)") + call + "}");
        CHECK_CASE(has(answer, "some text") || has(answer, "a.txt"), answer);
    }
    EXPECT_EQ(sql(db, "SELECT id, title, workspace_path FROM sessions"), server.session_id() + "|serve-mcp|" + rig.ws + "\n");
    EXPECT_EQ(sql(db, "SELECT count(*) FROM tool_audit WHERE session_id = '" + server.session_id() + "'"), std::string("2\n"));
}

// The finished program, with a home folder of its own and a project to work in.
struct Home {
    std::string base = make_temp_dir("proteus_home");
    std::string ws = base + "/work";
    std::string db = base + "/.proteus/state.db";

    explicit Home(const std::string& url) {
        proteus::ensure_dir_recursive(base + "/.proteus");
        proteus::ensure_dir_recursive(ws + "/.git");
        write_file_str(base + "/.proteus/config.json",
                       R"({"default_provider":"mock","providers":{"mock":{"base_url":")" + url + R"(","model":"mock-model","api_key":"test"},)" +
                           R"("other":{"base_url":")" + url + R"(","model":"other-model","api_key":"test"}}})");
    }
    std::string command(const std::string& args) const {
        return "cd '" + ws + "' && env -i PATH=\"$PATH\" TERM=xterm-256color HOME='" + base + "' sh '" + program_to_test() + "' " + args;
    }
};

struct Ran {
    int code = -1;
    std::string out, err;
};

Ran run(const Home& home, const std::string& args) {
    const std::string cmd = home.command(args) + " >'" + home.base + "/out.txt' 2>'" + home.base + "/err.txt' </dev/null";
    Ran ran;
    if (const int st = std::system(cmd.c_str()); WIFEXITED(st)) ran.code = WEXITSTATUS(st);
    ran.out = read_file_str(home.base + "/out.txt");
    ran.err = read_file_str(home.base + "/err.txt");
    return ran;
}

// The program in a terminal of its own, 110 columns wide and 40 lines high
class Terminal {
public:
    Terminal(const Home& home, const std::string& args) {
        master_ = posix_openpt(O_RDWR | O_NOCTTY);
        if (master_ < 0 || grantpt(master_) != 0 || unlockpt(master_) != 0) return;
        const std::string name = ptsname(master_);
        slave_ = open(name.c_str(), O_RDWR | O_NOCTTY);
        struct winsize size {};
        size.ws_col = kColumns;
        size.ws_row = kLines;
        (void)ioctl(master_, TIOCSWINSZ, &size);
        (void)fcntl(master_, F_SETFL, fcntl(master_, F_GETFL, 0) | O_NONBLOCK);
        posix_spawn_file_actions_t files;
        posix_spawn_file_actions_init(&files);
        for (int fd = 0; fd < 3; ++fd) posix_spawn_file_actions_addopen(&files, fd, name.c_str(), O_RDWR, 0);
        posix_spawnattr_t attr;
        posix_spawnattr_init(&attr);
        (void)posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSID);
        std::string line = "exec 2>/dev/tty; " + home.command(args);
        char* argv[] = {const_cast<char*>("sh"), const_cast<char*>("-c"), line.data(), nullptr};
        if (posix_spawn(&pid_, "/bin/sh", &files, &attr, argv, environ) != 0) pid_ = -1;
        posix_spawnattr_destroy(&attr);
        posix_spawn_file_actions_destroy(&files);
    }
    ~Terminal() {
        if (pid_ > 0) {
            kill(-pid_, SIGKILL);
            (void)waitpid(pid_, nullptr, 0);
        }
        if (slave_ >= 0) close(slave_);
        if (master_ >= 0) close(master_);
    }
    void type(const std::string& keys) { (void)!write(master_, keys.data(), keys.size()); }
    std::string screen() const {
        std::string text;
        for (const auto& line : cells_) {
            for (const auto& cell : line) text += cell;
            while (text.ends_with(" ")) text.pop_back();
            text += "\n";
        }
        return text;
    }
    // Waits until this is true for what the screen shows.
    bool wait_for(const std::function<bool(const std::string&)>& shown, const std::string& what) {
        for (int waited = 0; waited < 20000; waited += 20) {
            struct pollfd ready {master_, POLLIN, 0};
            (void)poll(&ready, 1, 20);
            char buf[8192];
            for (ssize_t n = 0; (n = read(master_, buf, sizeof(buf))) > 0;) draw(std::string(buf, static_cast<size_t>(n)));
            if (shown(screen())) return true;
        }
        std::fprintf(stderr, "    %s never came:\n%s\n", what.c_str(), screen().c_str());
        return false;
    }
    bool wait(const std::string& text) {
        return wait_for([&](const std::string& now) { return has(now, text); }, text);
    }

private:
    static constexpr size_t kColumns = 110, kLines = 40;

    // Understands as much as Proteus uses: moving the cursor, clearing the screen, and lines that scroll.
    void draw(const std::string& bytes) {
        pending_ += bytes;
        size_t i = 0;
        while (i < pending_.size()) {
            const auto first = static_cast<unsigned char>(pending_[i]);
            size_t end = i + (first < 0xc0 ? 1 : first < 0xe0 ? 2 : first < 0xf0 ? 3 : 4);
            if (end > pending_.size()) break;  // the rest is still to come
            if (first == 0x1b) {
                if (end == pending_.size()) break;
                const char kind = pending_[end++];
                if (kind == '[') {
                    end = pending_.find_first_not_of("0123456789;:<=>?!$ ", end);
                    if (end == std::string::npos) break;
                    if (pending_[end] == 'H') {
                        int line = 1, column = 1;
                        (void)std::sscanf(pending_.c_str() + i + 2, "%d;%d", &line, &column);
                        y_ = std::min<size_t>(static_cast<size_t>(line), kLines) - 1;
                        x_ = std::min<size_t>(static_cast<size_t>(column), kColumns) - 1;
                    } else if (pending_[end] == 'J') {
                        cells_ = blank();
                    }
                    ++end;
                } else if (kind == ']' || kind == '_' || kind == 'P') {
                    const size_t bell = pending_.find('\a', end), stop = pending_.find("\x1b\\", end);
                    if (bell == std::string::npos && stop == std::string::npos) break;
                    end = bell < stop ? bell + 1 : stop + 2;
                }
            } else if (first == '\r') {
                x_ = 0;
            } else if (first == '\n') {
                if (++y_ == kLines) {
                    cells_.erase(cells_.begin());
                    cells_.push_back(blank()[0]);
                    --y_;
                }
            } else if (first >= ' ' && x_ < kColumns) {
                cells_[y_][x_++] = pending_.substr(i, end - i);
            }
            i = end;
        }
        pending_.erase(0, i);
    }
    static std::vector<std::vector<std::string>> blank() {
        return std::vector<std::vector<std::string>>(kLines, std::vector<std::string>(kColumns, " "));
    }

    int master_ = -1, slave_ = -1;
    pid_t pid_ = -1;
    std::string pending_;
    std::vector<std::vector<std::string>> cells_ = blank();
    size_t x_ = 0, y_ = 0;
};

TEST(continue_and_resume_on_the_command_line) {
    if (skip_on_windows("needs a POSIX shell to start the program")) return;
    ScriptedServer server([](const std::string&, const std::string&) { return chat_text("Fine."); });
    const Home home(server.url());

    Ran ran = run(home, "--print 'Go on' --continue");
    CHECK_CASE(ran.code == 1 && has(ran.err, "--continue") && server.count() == 0, "nothing to go on with: " + ran.err);
    ran = run(home, "--print 'Say one' --provider other --model big-model --effort high");
    CHECK_CASE(ran.code == 0, "first: " + ran.err);
    ran = run(home, "--print 'Say two' --continue");
    CHECK_CASE(ran.code == 0 && has(server.body(1), "Say one") && has(server.body(1), "Say two"), "--continue: " + ran.err);
    CHECK_CASE(has(server.body(1), "\"big-model\"") && has(server.body(1), "\"high\""), "its own model: " + server.body(1).substr(0, 300));
    ran = run(home, "--continue --model small-model --print 'Say three'");
    CHECK_CASE(ran.code == 0 && has(server.body(2), "Say one") && has(server.body(2), "\"small-model\""), "with a flag: " + ran.err);

    // Another folder has none.
    proteus::ensure_dir_recursive(home.ws + "/sub/.git");
    ran = run(home, "-C sub --print 'Go on' --continue");
    CHECK_CASE(ran.code == 1 && server.count() == 3, "another folder: " + ran.err);

    const std::string id = sql(home.db, "SELECT id FROM sessions").substr(0, 20);
    ran = run(home, "--resume " + id + " --print 'Say four'");
    CHECK_CASE(ran.code == 0 && has(server.body(3), "Say one"), "--resume with an ID: " + ran.err);

    // Without an ID it needs somebody to choose.
    using Args = std::vector<std::string>;
    for (const auto& args : Args{"--resume --print 'Go on'", "--print 'Go on' --resume", "--print 'Go on' --resume ''", "--chat --resume", "--resume"}) {
        ran = run(home, args);
        CHECK_CASE(ran.code == 2 && has(ran.err, "--continue") && has(ran.err, "--sessions"), args + ": " + std::to_string(ran.code) + " " + ran.err);
    }
    for (const auto& args : Args{"--continue --resume", "--continue --resume " + id, "--session-id new --continue", "--resume --session-id new"}) {
        ran = run(home, args + " --print 'Go on'");
        CHECK_CASE(ran.code == 2 && has(ran.err, "--continue, --resume"), args + ": " + std::to_string(ran.code) + " " + ran.err);
    }
    EXPECT_EQ(server.count(), static_cast<size_t>(4));

    // In a terminal, the list opens. The session that is picked there gets the flags.
    Terminal term(home, "--resume --effort low");
    EXPECT_TRUE(term.wait("Say one"));
    term.type("\x1b[B\r");
    EXPECT_TRUE(term.wait("Resumed session"));
    term.type("Say five\r");
    for (int i = 0; i < 1000 && server.count() < 5; ++i) (void)term.wait("");
    CHECK_CASE(has(server.body(4), "Say one") && has(server.body(4), "Say five") && has(server.body(4), "\"small-model\"") && has(server.body(4), "\"low\""),
               "picked in the list: " + server.body(4).substr(0, 400));
}

TEST(a_start_without_a_message_saves_no_session) {
    if (skip_on_windows("needs a POSIX shell to start the program")) return;
    ScriptedServer server([](const std::string&, const std::string&) { return chat_text("Fine."); });
    const Home home(server.url());
    const std::string count = "SELECT count(*) FROM sessions";
    Terminal term(home, "");
    EXPECT_TRUE(term.wait("mock/mock-model"));
    term.type("/new\r");
    EXPECT_TRUE(term.wait("Started new session"));
    EXPECT_TRUE(has(run(home, "--chat --session-id my-own-id").err, "my-own-id"));
    EXPECT_EQ(sql(home.db, count), std::string("0\n"));
    term.type("Hello?\r");
    EXPECT_TRUE(term.wait("Fine."));
    EXPECT_EQ(sql(home.db, count), std::string("1\n"));
}

TEST(a_conversation_that_can_only_be_read_in_part_is_not_opened) {
    const std::string db = make_temp_dir("proteus_part") + "/state.db";
    const auto text = [](int i) { return "{\"text\":\"message " + std::to_string(i) + std::string(3000, '.') + "\"}"; };
    {
        proteus::Store store;
        EXPECT_TRUE(store.open(db).ok());
        EXPECT_TRUE(store.create_session("/work", "p", "m", "Long", "", "ses_long").ok());
        for (int i = 1; i <= 3; ++i) EXPECT_TRUE(store.append_message("ses_long", "user", text(i)).ok());
        const auto rows = store.load_messages("ses_long");
        EXPECT_TRUE(rows.ok() && rows.value->size() == 3);
    }
    // The third message is on a page of its own. The disk has lost that page.
    std::string content = read_file_str(db);
    const size_t at = content.find("message 3");
    EXPECT_TRUE(at != std::string::npos);
    content.replace(at / 4096 * 4096, 4096, std::string(4096, '\xff'));
    write_file_str(db, content);
    proteus::Store store;
    EXPECT_TRUE(store.open(db).ok());
    EXPECT_TRUE(store.get_session("ses_long").ok());
    EXPECT_TRUE(!store.load_messages("ses_long").ok());
}

// config.json in the layers of the overlay, and a database for the last choice
struct Layers {
    std::string base = make_temp_dir("proteus_choice");
    proteus::Store store;

    Layers() { EXPECT_TRUE(store.open(base + "/state.db").ok()); }
    void set(const std::string& layer, const std::string& json) {
        proteus::ensure_dir_recursive(base + "/" + layer);
        write_file_str(base + "/" + layer + "/config.json", json);
    }
    proteus::OverlayFS overlay(const std::string& project) const {
        return proteus::OverlayFS(base + "/zip", base + "/user", base + "/" + project);
    }
    void pick(const proteus::ModelChoice& choice, const std::string& project = "project") {
        EXPECT_TRUE(proteus::remember_choice(store, overlay(project), choice));
    }
    // What a new session gets
    std::string start(const proteus::ModelFlags& flags = {}, const std::string& project = "project") {
        const auto files = overlay(project);
        proteus::AppConfig cfg = *files.load_config().value;
        proteus::use_last_choice(store, files, cfg, flags);
        const auto provider = proteus::find_provider(cfg, flags.provider.empty() ? cfg.default_provider : flags.provider);
        if (!provider.ok()) return provider.error->message;
        const auto settings = proteus::provider_settings(cfg, *provider.value, flags.settings);
        return *provider.value + "/" + settings.model + (settings.effort.empty() ? "" : " " + settings.effort);
    }
};

std::string with(std::string text, const std::string& old, const std::string& now) {
    CHECK_CASE(has(text, old), "nothing to replace: " + old);
    return text.replace(text.find(old), old.size(), now);
}

TEST(new_sessions_start_with_the_last_choice) {
    const std::string config = R"({"default_provider":"first","default_effort":"medium","providers":{)"
                               R"("first":{"base_url":"http://127.0.0.1:1","model":"first-model"},)"
                               R"("second":{"base_url":"http://127.0.0.1:2","model":"second-model"}}})";
    Layers at;
    at.set("user", config);
    EXPECT_EQ(at.start(), std::string("first/first-model medium"));

    // Only what was picked is remembered. The rest still comes from config.json.
    at.pick({.provider = "second"});
    EXPECT_EQ(at.start(), std::string("second/second-model medium"));
    at.pick({.provider = "second", .model = "large"});
    at.pick({.effort = "high"});
    EXPECT_EQ(at.start(), std::string("second/large high"));
    at.pick({.provider = "first"});
    EXPECT_EQ(at.start(), std::string("first/first-model high"));
    at.pick({.effort = "default"});
    EXPECT_EQ(at.start(), std::string("first/first-model default"));
    at.pick({.provider = "openai-responses", .model = "gpt-x"});  // a name without an entry of its own
    EXPECT_EQ(at.start(), std::string("openai-responses/gpt-x default"));

    // Flags win. If they name a provider, a model or a server, the last choice of those doesn't count.
    const proteus::ModelChoice choice{"second", "large", "high"};
    at.pick(choice);
    const auto flags = [](const std::function<void(proteus::ModelFlags&)>& set) {
        proteus::ModelFlags f;
        set(f);
        return f;
    };
    EXPECT_EQ(at.start(flags([](auto& f) { f.provider = "first"; })), std::string("first/first-model high"));
    EXPECT_EQ(at.start(flags([](auto& f) { f.settings.model = "small"; })), std::string("first/small high"));
    EXPECT_EQ(at.start(flags([](auto& f) { f.settings.base_url = "http://127.0.0.1:3"; })), std::string("first/first-model high"));
    EXPECT_EQ(at.start(flags([](auto& f) { f.settings.api_key = "key"; })), std::string("first/first-model high"));
    EXPECT_EQ(at.start(flags([](auto& f) { f.settings.api_mode = "chat"; })), std::string("first/first-model high"));
    EXPECT_EQ(at.start(flags([](auto& f) { f.settings.effort = "low"; })), std::string("second/large low"));

    // Another default in config.json wins, and the choice doesn't come back with the old default.
    const std::vector<std::pair<std::string, std::string>> changes = {
        {with(config, R"("default_provider":"first")", R"("default_provider":"second")"), "second/second-model medium"},
        {with(config, R"("default_effort":"medium")", R"("default_effort":"max")"), "first/first-model max"},
        {with(config, "first-model", "new-model"), "first/new-model medium"},
        {with(config, R"("model":"first-model")", R"("model":"first-model","effort":"low")"), "first/first-model low"},
        {with(config, "second-model", "new-model"), "first/first-model medium"},
        {with(config, R"("second":)", R"("third":)"), "first/first-model medium"},
        {"{}", "openai/" + at.overlay("project").load_config().value->providers["openai"].model},
    };
    for (const auto& [changed, expected] : changes) {
        at.set("user", config);
        at.pick(choice);
        EXPECT_EQ(at.start(), std::string("second/large high"));
        at.set("user", changed);
        CHECK_CASE(at.start() == expected, changed + ": " + at.start());
        at.set("user", config);
        CHECK_CASE(at.start() == "first/first-model medium", "changed back from " + changed + ": " + at.start());
    }
    // Other changes don't matter.
    at.pick(choice);
    at.set("user", with(config, R"({"default_provider")", R"({"max_turns":5,"default_provider")"));
    EXPECT_EQ(at.start(), std::string("second/large high"));
    at.set("project", R"({"max_turns":7})");
    EXPECT_EQ(at.start(), std::string("second/large high"));

    // A project with its own model has its own choice, and so has a packed program.
    at.set("own", R"({"providers":{"first":{"model":"project-model"}}})");
    EXPECT_EQ(at.start({}, "own"), std::string("first/project-model medium"));
    at.pick({.effort = "off"}, "own");
    EXPECT_EQ(at.start({}, "own"), std::string("first/project-model off"));
    EXPECT_EQ(at.start(), std::string("second/large high"));
    at.set("zip", R"({"default_provider":"second","default_effort":"minimal"})");
    EXPECT_EQ(at.start(), std::string("first/first-model medium"));
    at.pick({.provider = "second"});
    EXPECT_EQ(at.start(), std::string("second/second-model medium"));
    at.set("zip", "{}");
    EXPECT_EQ(at.start(), std::string("second/large high"));
}

TEST(only_people_get_the_last_choice) {
    if (skip_on_windows("needs a POSIX shell to start the program")) return;
    ScriptedServer server([](const std::string&, const std::string&) { return chat_text("Fine."); });
    const Home home(server.url());
    {
        Terminal term(home, "");
        EXPECT_TRUE(term.wait("mock/mock-model"));
        term.type("/model picked-model\r");
        EXPECT_TRUE(term.wait("Switched model to mock/picked-model, also for new sessions"));
        term.type("/effort high\r");
        EXPECT_TRUE(term.wait("set to high, also for new sessions"));
    }
    {
        Terminal term(home, "");
        EXPECT_TRUE(term.wait("mock/picked-model"));
        term.type("Hello?\r");
        EXPECT_TRUE(term.wait("Fine."));
        CHECK_CASE(has(server.body(0), "\"picked-model\"") && has(server.body(0), "\"high\""), server.body(0).substr(0, 300));
    }
    // A script gets what config.json says.
    Ran ran = run(home, "--print 'Hello?'");
    CHECK_CASE(ran.code == 0 && has(server.body(1), "\"mock-model\"") && !has(server.body(1), "\"high\""), server.body(1).substr(0, 300));
    ran = run(home, "--chat");
    CHECK_CASE(has(ran.err, "(mock / mock-model)"), ran.err);
    ran = run(home, "--info");
    CHECK_CASE(has(ran.out, "mock/picked-model, effort: high"), ran.out);

    // Models of another server stay there.
    {
        Terminal term(home, "--base-url '" + server.url() + "/'");
        EXPECT_TRUE(term.wait("mock/mock-model"));
        term.type("/model foreign-model\r");
        EXPECT_TRUE(term.wait("Switched model to mock/foreign-model"));
        term.type("/provider other\r");
        EXPECT_TRUE(term.wait("Switched provider to other/other-model"));
    }
    Terminal term(home, "--chat");
    EXPECT_TRUE(term.wait("(mock / picked-model)"));
    term.type("/model chat-model\r");
    EXPECT_TRUE(term.wait("Model: mock/chat-model, also for new sessions"));
    term.type("/effort low\r");
    EXPECT_TRUE(term.wait("Effort: low, also for new sessions"));
    ran = run(home, "--info");
    CHECK_CASE(has(ran.out, "mock/chat-model, effort: low"), ran.out);
}

// The tables as Proteus 0.7.1 creates them, without those that have nothing to do with sessions.
constexpr const char* kOldTables = R"SQL(
CREATE TABLE sessions (id TEXT PRIMARY KEY, parent_session_id TEXT NOT NULL DEFAULT '', workspace_path TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '', provider TEXT NOT NULL DEFAULT '', model TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE messages (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, parent_msg_id TEXT NOT NULL DEFAULT '', seq INTEGER NOT NULL, role TEXT NOT NULL,
    content_json TEXT NOT NULL, tokens_in INTEGER NOT NULL DEFAULT 0, tokens_out INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL,
    FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE);
CREATE INDEX idx_messages_session_seq ON messages(session_id, seq);
CREATE TABLE tool_audit (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, parent_call_id TEXT NOT NULL DEFAULT '', tool_name TEXT NOT NULL,
    args_json TEXT NOT NULL, decision TEXT NOT NULL, duration_ms INTEGER NOT NULL DEFAULT 0, result_summary TEXT NOT NULL DEFAULT '',
    is_error INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE INDEX idx_audit_session_time ON tool_audit(session_id, created_at);
CREATE TABLE session_kv (session_id TEXT NOT NULL, key TEXT NOT NULL, value_json TEXT NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY(session_id, key));
)SQL";
// How it writes a session. The names of the columns are there, so it can write to a table that has more of them.
constexpr const char* kOldRows = R"SQL(
INSERT INTO sessions(id, parent_session_id, workspace_path, title, provider, model, created_at, updated_at)
    VALUES('ses_old', '', '/work', 'From before', 'openai', 'old-model', 1700000000, 1700000100);
INSERT INTO messages(id, session_id, parent_msg_id, seq, role, content_json, tokens_in, tokens_out, created_at)
    VALUES('msg_1', 'ses_old', '', 1, 'user', '{"text":"Do you remember me?"}', 0, 0, 1700000000);
INSERT INTO messages(id, session_id, parent_msg_id, seq, role, content_json, tokens_in, tokens_out, created_at)
    VALUES('msg_2', 'ses_old', 'msg_1', 2, 'assistant', '{"text":"I do."}', 10, 5, 1700000100);
INSERT INTO tool_audit(id, session_id, parent_call_id, tool_name, args_json, decision, duration_ms, result_summary, is_error, created_at)
    VALUES('aud_1', 'ses_old', '', 'read', '{"path":"a.txt"}', 'allow', 3, 'ok', 0, 1700000050);
)SQL";

TEST(databases_of_older_versions_go_on) {
    const std::string dir = make_temp_dir("proteus_schema");
    const auto check = [&](proteus::Store& store, const std::string& what) {
        const auto session = store.get_session("ses_old");
        CHECK_CASE(session.ok() && session.value->title == "From before" && session.value->model == "old-model" && !session.value->effort, what + "the session");
        const auto rows = store.load_messages("ses_old");
        CHECK_CASE(rows.ok() && rows.value->size() == 2 && (*rows.value)[1].content_json == R"({"text":"I do."})", what + "its messages");
        const auto audit = store.list_tool_audit("ses_old");
        CHECK_CASE(audit.ok() && audit.value->size() == 1 && (*audit.value)[0].args_json == R"({"path":"a.txt"})", what + "its tool calls");
    };
    const std::string version = "PRAGMA user_version";

    // A database from before is brought up to date once, and nothing is lost.
    const std::string old_db = dir + "/old.db";
    EXPECT_EQ(sql(old_db, std::string(kOldTables) + kOldRows), std::string());
    for (int i = 0; i < 2; ++i) {
        proteus::Store store;
        EXPECT_TRUE(store.open(old_db).ok());
        check(store, "from before: ");
        EXPECT_TRUE(store.create_session("/work", "p", "m", "Now", "", "ses_now" + std::to_string(i), "high").ok());
        const auto now = store.get_session("ses_now" + std::to_string(i));
        EXPECT_TRUE(now.ok() && now.value->effort == "high");
    }
    EXPECT_TRUE(sql(old_db, version) != "0\n");

    // The old version can go on with a new database.
    const std::string new_db = dir + "/new.db";
    {
        proteus::Store store;
        EXPECT_TRUE(store.open(new_db).ok());
        EXPECT_EQ(sql(new_db, kOldRows), std::string());
        check(store, "written by the old version: ");
    }
    EXPECT_EQ(sql(new_db, version), sql(old_db, version));

    // One from a later version is used as it is.
    EXPECT_EQ(sql(new_db, "PRAGMA user_version = 1000"), std::string());
    proteus::Store store;
    EXPECT_TRUE(store.open(new_db).ok());
    check(store, "from a later version: ");
    EXPECT_EQ(sql(new_db, version), std::string("1000\n"));
}

}  // namespace
