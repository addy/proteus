// Saved sessions: going on with one, what it remembers, the list of them, and the database behind it.
#include "mock_model.hpp"
#include "support.hpp"

#include "core/agent_loop.hpp"
#include "core/process_util.hpp"
#include "core/replay.hpp"
#include "core/saved_sessions.hpp"
#include "core/sessions.hpp"
#include "llm/provider_auth.hpp"
#include "mcp/mcp_server.hpp"
#include "overlay/overlay.hpp"
#include "security/path_policy.hpp"
#include "store/query_engine.hpp"
#include "store/store.hpp"
#include "tui/session_list.hpp"
#include "tui/terminal.hpp"
#include "tui/tui_app.hpp"

#include "sqlite3.h"

#include <algorithm>
#include <csignal>
#include <cstdlib>
#include <fcntl.h>
#include <functional>
#include <poll.h>
#include <spawn.h>
#include <string>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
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

bool has_file(const std::string& path) { return access(path.c_str(), F_OK) == 0; }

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

// A hook at SessionStart hears of the model that the session goes on with, and one at SessionEnd of the one before.
TEST(hooks_know_the_model_of_the_session_that_starts) {
    ScriptedServer server([](const std::string&, const std::string&) { return chat_text("Fine."); });
    const proteus::AppConfig cfg = two_providers(server.url(), server.url());
    AgentRig rig("proteus_session_model", server.url());
    use_default(rig, cfg);
    std::string id;
    {
        auto agent = rig.agent();
        id = agent->session_id();
        agent->set_provider("second", proteus::provider_settings(cfg, "second"));
        agent->set_model("large-model");
        EXPECT_TRUE(agent->run_turn("One?", {}).ok());
    }
    auto agent = rig.agent();
    EXPECT_TRUE(rig.hooks.load_js_plugin_source("log", R"(export default (agent) => {
        for (const event of ["SessionStart", "SessionEnd"]) agent.on(event, (ctx) => { agent.setStatusSlot(event, ctx.model); });
    };)").ok());
    const auto log = [&] {
        auto slots = rig.hooks.status_slots();
        return slots["SessionEnd"] + ", " + slots["SessionStart"];
    };
    // If the session can't be opened, everything stays as it is.
    EXPECT_TRUE(!proteus::open_session(*agent, rig.store, cfg, {.id = "ses_unknown"}).ok());
    std::string asked;
    const auto refused = proteus::open_session(*agent, rig.store, cfg, {.id = id, .check = [&](const std::string& session) { asked = session; return proteus::Status::Err("Not this one."); }});
    CHECK_CASE(!refused.ok() && refused.error->message == "Not this one." && asked == id, asked);
    CHECK_CASE(log() == ", " && model_of(*agent) == "first/first-model" && agent->messages().empty(), log() + " " + model_of(*agent));

    EXPECT_TRUE(proteus::open_session(*agent, rig.store, cfg, {.id = id}).ok());
    EXPECT_EQ(log(), "first-model, large-model");
    EXPECT_EQ(model_of(*agent), "second/large-model");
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

TEST(a_session_is_open_in_one_proteus_at_a_time) {
    if (skip_on_macos("a lock belongs to the whole process there, so it takes a second one")) return;
    ScriptedServer server([](const std::string&, const std::string&) { return chat_text("Fine."); });
    const proteus::AppConfig cfg = two_providers(server.url(), server.url());
    AgentRig rig("proteus_open_once", server.url());
    use_default(rig, cfg);
    const std::string db = rig.ws + "/state.db";
    std::string ids[2];
    for (std::string& id : ids) {
        auto agent = rig.agent();
        EXPECT_TRUE(agent->run_turn("Hello?", {}).ok());
        id = agent->session_id();
    }
    const std::string &older = ids[0], &newer = ids[1];
    // Two more running copies of Proteus, each with a new session
    struct Other {
        proteus::Store store;
        std::unique_ptr<proteus::AgentLoop> agent;
        Other(AgentRig& r, const std::string& path) {
            if (!store.open(path).ok()) return;
            agent = std::make_unique<proteus::AgentLoop>(r.cfg, &r.http, &r.overlay, &store, &r.perms, &r.tasks, nullptr, &r.hooks, &r.tracker);
            (void)agent->init_session();
        }
    } second(rig, db), third(rig, db);
    EXPECT_TRUE(second.agent && third.agent);

    auto mine = rig.agent(newer);
    const std::string before = second.agent->session_id();
    for (const bool create : {false, true}) {
        const auto opened = proteus::open_session(*second.agent, second.store, cfg, {.id = newer, .create = create});
        EXPECT_TRUE(!opened.ok() && opened.error->code == proteus::kErrOpenElsewhere);
        for (const std::string part : {newer.c_str(), "open in another Proteus", "Close it there", "new session"}) {
            CHECK_CASE(has(opened.error->message, part), opened.error->message);
        }
    }
    EXPECT_TRUE(!second.agent->init_session(newer).ok());
    EXPECT_EQ(second.agent->session_id(), before);
    EXPECT_TRUE(second.agent->run_turn("My own one", {}).ok());

    // Lists mark it, but not where it is open.
    const auto marked = [](proteus::Store& store) {
        std::string found;
        for (const auto& list : {store.sessions_to_resume(), store.list_sessions()}) {
            for (const auto& s : *list.value) found += s.open_elsewhere ? s.id + "|" : "";
        }
        return found;
    };
    EXPECT_EQ(marked(third.store), before + "|" + newer + "|" + before + "|" + newer + "|");
    EXPECT_EQ(marked(rig.store), before + "|" + before + "|");

    // --continue takes the last one that is free, and a new one if none is.
    auto opened = proteus::open_session(*third.agent, third.store, cfg, {.newest = true, .scripted = true});
    EXPECT_TRUE(opened.ok() && has(*opened.value, "open in another Proteus"));
    EXPECT_EQ(third.agent->session_id(), older);
    Other fourth(rig, db);
    opened = proteus::open_session(*fourth.agent, fourth.store, cfg, {.newest = true, .scripted = true});
    EXPECT_TRUE(!opened.ok());
    CHECK_CASE(has(opened.error->message, "open in another Proteus") && has(opened.error->message, "--continue"), opened.error->message);
    opened = proteus::open_session(*fourth.agent, fourth.store, cfg, {.newest = true});
    EXPECT_TRUE(opened.ok() && fourth.agent->messages().empty());
    CHECK_CASE(has(*opened.value, "open in another Proteus") && has(*opened.value, "new one"), *opened.value);

    // It is free once nobody here has it open any more, also if the one who had it goes on with another session.
    auto again = rig.agent(newer);
    EXPECT_TRUE(mine->init_session().ok());
    EXPECT_TRUE(!fourth.agent->init_session(newer).ok());
    again.reset();
    EXPECT_TRUE(fourth.agent->init_session(newer).ok());
    EXPECT_EQ(fourth.agent->messages().size(), static_cast<size_t>(2));

    // That goes for a session without a row, too.
    EXPECT_TRUE(mine->init_session("nightly", "", true).ok());
    EXPECT_TRUE(!proteus::open_session(*second.agent, second.store, cfg, {.id = "nightly", .create = true}).ok());
    EXPECT_EQ(sql(db, "SELECT count(*) FROM sessions WHERE id = 'nightly'"), std::string("0\n"));

    // The database has one lock file for all sessions, and nothing is in it.
    struct stat st {};
    EXPECT_TRUE(stat((db + "-locks").c_str(), &st) == 0 && st.st_size == 0);
    if (make_symlink(db, rig.ws + "/link.db")) {
        Other linked(rig, rig.ws + "/link.db");
        EXPECT_TRUE(linked.agent && !linked.agent->init_session(newer).ok());
    }
}

TEST(sessions_open_where_nothing_can_be_locked) {
    ScriptedServer server([](const std::string&, const std::string&) { return chat_text("Fine."); });
    AgentRig rig("proteus_no_locks", server.url());
    proteus::Store store;
    const std::string db = rig.ws + "/other.db";
    proteus::ensure_dir_recursive(db + "-locks");  // a folder where the lock file would be
    EXPECT_TRUE(store.open(db).ok());
    for (int i = 0; i < 2; ++i) {
        proteus::AgentLoop agent(rig.cfg, &rig.http, &rig.overlay, &store, &rig.perms, &rig.tasks, nullptr, &rig.hooks, &rig.tracker);
        EXPECT_TRUE(agent.init_session("mine", "", true).ok());
        EXPECT_TRUE(agent.run_turn("Hello?", {}).ok());
        EXPECT_EQ(agent.messages().size(), static_cast<size_t>(2 + 2 * i));
    }
    EXPECT_TRUE(!store.sessions_to_resume().value->at(0).open_elsewhere);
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

// The first line that has the text, or ""
std::string line_with(const std::string& text, const std::string& needle) {
    const size_t at = text.find(needle);
    if (at == std::string::npos) return "";
    const size_t start = text.rfind('\n', at) + 1;
    return text.substr(start, text.find('\n', at) - start);
}

proteus::SessionRecord saved(const std::string& id, const std::string& folder, const std::string& title, int64_t last_used) {
    proteus::SessionRecord s;
    s.id = id;
    s.workspace_path = folder;
    s.title = title;
    s.provider = "mock";
    s.model = "big-model";
    s.updated_at = last_used;
    return s;
}

// The list of sessions on a screen of this size, some time after 100 days
struct ListOnScreen {
    static constexpr int64_t kNow = 100 * 86400;
    proteus::tui::SessionList list;
    int cols = 110, rows = 30;

    using Choice = proteus::tui::SessionList::Choice;
    Choice press(KeyCode key) {
        InputEvent ev;
        ev.key = key;
        return list.handle(ev);
    }
    void type(const std::string& text) {
        InputEvent ev;
        ev.key = KeyCode::Char;
        for (const char c : text) {
            ev.text = c;
            (void)list.handle(ev);
        }
    }
    std::string screen() {
        CellBuffer buf(cols, rows);
        list.draw(buf, proteus::tui::Theme{}, kNow);
        std::string text;
        for (int y = 0; y < rows; ++y) text += buffer_row_text(buf, y) + "\n";
        return text;
    }
    std::string selected() const { return list.selected() ? list.selected()->id : "none"; }
};

TEST(the_list_shows_when_and_where_a_session_was_used) {
    for (const char* name : {"HOME", "USERPROFILE"}) setenv(name, "/home/me", 1);
    const int64_t now = ListOnScreen::kNow;
    const std::string here = "/home/me/work", deep = "/home/me/projects/with/a/long/way/down/to/the/last/folder";
    ListOnScreen on;
    on.list.show(proteus::folder_first({saved("ses_docs", "/home/me/other", "Write the docs", now - 30),
                                        saved("ses_fix", here, "Fix\nthe  parser\t\x1b[2J", now - 5 * 60),
                                        saved("ses_count", "/srv/data", "Count " + std::string(200, 'x'), now - 3 * 3600),
                                        saved("ses_deep", deep, "Dig", now - 4 * 3600),
                                        saved("ses_lexer", here, "", now - 12 * 86400)}, here),
                 here, "ses_fix");
    std::string screen = on.screen();
    // This folder first, then the others, and each time the last used one first
    const char* const order[] = {"New Session", "Fix the parser", "(no title)", "Write the docs", "Count xxx", "Dig"};
    for (size_t i = 1; i < std::size(order); ++i) {
        CHECK_CASE(has(screen, order[i]) && screen.find(order[i - 1]) < screen.find(order[i]), std::string(order[i]) + ":\n" + screen);
    }
    const bool windows = proteus::process_is_windows_host();
    const struct { const char *title, *age; std::string folder; } shown[] = {
        {"Fix the parser", " 5 min ", ""},  // on one line, and without its control characters
        {"(no title)", " 12 d ", ""},
        {"Write the docs", " now ", windows ? "~\\other " : "~/other "},
        {"Count xxx", " 3 h ", windows ? "\\srv\\data " : "/srv/data "},
        {"Dig", " 4 h ", windows ? "\\the\\last\\folder " : "/the/last/folder "},
    };
    for (const auto& s : shown) {
        const std::string line = line_with(screen, s.title);
        CHECK_CASE(has(line, s.age) && (s.folder.empty() ? !has(line, "work") : has(line, s.folder)), line + "\n" + screen);
    }
    EXPECT_TRUE(!has(screen, "\x1b") && has(line_with(screen, "Fix the parser"), "● Fix"));
    EXPECT_TRUE(!has(line_with(screen, "Write the docs"), "●"));
    EXPECT_TRUE(has(line_with(screen, "Dig"), windows ? " …\\" : " …/") && has(line_with(screen, "Count xxx"), "x… "));

    // Enter opens the last one that isn't open already. Its details are below the list.
    EXPECT_EQ(on.selected(), std::string("ses_lexer"));
    EXPECT_TRUE(has(line_with(screen, "ses_lexer"), "mock/big-model") && has(line_with(screen, "ses_lexer"), windows ? " ~\\work " : " ~/work "));
    EXPECT_TRUE(on.press(KeyCode::Enter) == ListOnScreen::Choice::Open);
    EXPECT_TRUE(on.press(KeyCode::Home) == ListOnScreen::Choice::None && on.press(KeyCode::Enter) == ListOnScreen::Choice::New);
    EXPECT_TRUE(on.press(KeyCode::Escape) == ListOnScreen::Choice::Close);

    // It fits on any screen, and also without a session.
    for (const auto& [cols, rows] : {std::pair{40, 12}, std::pair{20, 6}, std::pair{3, 2}, std::pair{1, 1}}) {
        on.cols = cols;
        on.rows = rows;
        (void)on.screen();
    }
    ListOnScreen none;
    none.list.show({}, here, "ses_new");
    EXPECT_TRUE(has(none.screen(), "New Session"));
    EXPECT_TRUE(none.press(KeyCode::Down) == ListOnScreen::Choice::None && none.press(KeyCode::Enter) == ListOnScreen::Choice::New);
}

TEST(the_list_marks_sessions_that_are_open_elsewhere) {
    const int64_t now = ListOnScreen::kNow;
    std::vector<proteus::SessionRecord> sessions = {saved("ses_1", "/work", "Fix the parser", now), saved("ses_2", "/work", "Write the docs", now)};
    sessions[0].open_elsewhere = true;
    ListOnScreen on;
    on.list.show(sessions, "/work", "");
    EXPECT_EQ(on.selected(), std::string("ses_2"));
    EXPECT_TRUE(has(line_with(on.screen(), "Fix the parser"), " open ") && has(line_with(on.screen(), "Write the docs"), " now "));
    EXPECT_TRUE(!has(on.screen(), "another Proteus"));
    (void)on.press(KeyCode::Up);
    EXPECT_TRUE(on.selected() == "ses_1" && has(on.screen(), "Open in another Proteus"));
    // One that has been opened since then
    (void)on.press(KeyCode::Down);
    on.list.mark_open_elsewhere();
    EXPECT_TRUE(has(line_with(on.screen(), "Write the docs"), " open ") && has(on.screen(), "Open in another Proteus"));
    // If all of them are open, a new one is the first choice.
    sessions[1].open_elsewhere = true;
    on.list.show(sessions, "/work", "");
    EXPECT_TRUE(on.selected() == "none" && on.press(KeyCode::Enter) == ListOnScreen::Choice::New);
    EXPECT_TRUE(has(proteus::session_lines(sessions, now), "ses_1    open  "));
}

TEST(folders_are_shown_the_way_the_system_writes_them) {
    const bool windows = proteus::process_is_windows_host();
    setenv(windows ? "USERPROFILE" : "HOME", windows ? "C:\\Users\\me" : "/home/me", 1);
    const std::string home = windows ? "/C/Users/me" : "/home/me";
    const struct { std::string folder, shown; } cases[] = {
        {home, "~"},
        {home + "/a b/c", windows ? "~\\a b\\c" : "~/a b/c"},
        {home + "2/c", windows ? "C:\\Users\\me2\\c" : "/home/me2/c"},
        {windows ? "/D/x" : "/", windows ? "D:\\x" : "/"},
        {home + "/\x1b]0;x", windows ? "~\\\\x1b]0;x" : "~/\\x1b]0;x"},
    };
    for (const auto& c : cases) CHECK_CASE(proteus::folder_text(c.folder) == c.shown, c.shown + " != " + proteus::folder_text(c.folder));
    unsetenv(windows ? "USERPROFILE" : "HOME");
    CHECK_CASE(proteus::folder_text(home + "/a") == (windows ? "C:\\Users\\me\\a" : "/home/me/a"), proteus::folder_text(home + "/a"));
}

TEST(sessions_are_printed_in_columns) {
    setenv(proteus::process_is_windows_host() ? "USERPROFILE" : "HOME", "/home/me", 1);
    std::vector<proteus::SessionRecord> sessions = {
        saved("ses_1", "/home/me/Gr\xc3\xb6\xc3\x9f" "e", "One\ntwo", 0), saved("ses_22", "/home/me/" + std::string(60, 'x'), "", 90),
        saved("ses_3", "/home/me/w", "Three", 1)};
    sessions[2].parent_session_id = "ses_1";
    const std::string text = proteus::session_lines(sessions, 90), slash = proteus::process_is_windows_host() ? "\\" : "/";
    CHECK_CASE(text == "ses_1    1 min  ~" + slash + "Gr\xc3\xb6\xc3\x9f" "e" + std::string(35, ' ') + "mock/big-model  One two\n" +
                           "ses_22     now  ~" + slash + std::string(60, 'x') + "  mock/big-model  (no title)\n" +
                           "ses_3    1 min  ~" + slash + "w" + std::string(39, ' ') + "mock/big-model  (subagent) Three\n", text);

    // Whatever the names are, they can't control the terminal.
    auto odd = saved("ses_\x1b[2J", "/home/me/w\x1b[2J", "Four\x1b[2J", 0);
    odd.provider = "mock\x1b[2J", odd.model = "big\x1b[2J";
    CHECK_CASE(!has(proteus::session_lines({odd}, 90), "\x1b"), proteus::session_lines({odd}, 90));
}

TEST(typing_filters_the_list_of_sessions) {
    const int64_t now = ListOnScreen::kNow;
    ListOnScreen on;
    std::vector<proteus::SessionRecord> sessions = {
        saved("ses_1", "/work", "Fix the parser", now), saved("ses_2", "/work", "Write the docs", now),
        saved("ses_3", "/projects/parser", "Rename things", now), saved("ses_4", "/projects/parser", "Fix the docs", now)};
    sessions[1].model = "Tiny-4";
    on.list.show(sessions, "/work", "ses_1");
    const auto shown = [&]() {
        const std::string screen = on.screen();
        std::string titles;
        for (const char* title : {"New Session", "Fix the parser", "Write the docs", "Rename things", "Fix the docs"}) {
            if (has(screen, title)) titles += std::string(title) + "|";
        }
        return titles;
    };
    const std::string all = "New Session|Fix the parser|Write the docs|Rename things|Fix the docs|";
    EXPECT_EQ(shown(), all);
    EXPECT_TRUE(has(on.screen(), "type to filter"));
    // Every word counts, in any order, wherever it is: in the title, the folder or the model.
    on.type("PARSER");
    EXPECT_EQ(shown(), std::string("Fix the parser|Rename things|Fix the docs|"));
    EXPECT_TRUE(has(on.screen(), "> PARSER") && has(on.screen(), "3 of 4"));
    EXPECT_EQ(on.selected(), std::string("ses_3"));
    on.type(" docs");
    EXPECT_EQ(shown(), std::string("Fix the docs|"));
    EXPECT_EQ(on.selected(), std::string("ses_4"));
    EXPECT_TRUE(on.press(KeyCode::Enter) == ListOnScreen::Choice::Open);
    on.type("?");
    EXPECT_EQ(shown(), std::string());
    EXPECT_TRUE(has(on.screen(), "No session"));
    for (const KeyCode key : {KeyCode::Enter, KeyCode::Down, KeyCode::Up, KeyCode::PageDown}) {
        EXPECT_TRUE(on.press(key) == ListOnScreen::Choice::None && on.selected() == "none");
    }
    for (int i = 0; i < 20; ++i) (void)on.press(KeyCode::Backspace);
    EXPECT_EQ(shown(), all);
    on.type("4");  // the model of one, and part of the ID of another
    EXPECT_EQ(shown(), std::string("Write the docs|"));
    (void)on.press(KeyCode::Backspace);
    InputEvent paste;
    paste.kind = InputEvent::Kind::Paste;
    paste.text = "ses_4\n";
    (void)on.list.handle(paste);
    EXPECT_EQ(shown(), std::string("Fix the docs|"));
}

TEST(the_list_of_sessions_scrolls) {
    std::vector<proteus::SessionRecord> sessions;
    for (int i = 1; i <= 100; ++i) sessions.push_back(saved("ses_" + std::to_string(i), "/work", "Session " + std::to_string(i) + ".", 0));
    ListOnScreen on;
    on.rows = 20;
    on.list.show(sessions, "/work", "");
    const auto sees = [&](int i) { return has(on.screen(), "Session " + std::to_string(i) + "."); };
    EXPECT_EQ(on.selected(), std::string("ses_1"));
    EXPECT_TRUE(sees(1) && !sees(50));
    for (int i = 2; i <= 100; ++i) {
        (void)on.press(KeyCode::Down);
        CHECK_CASE(on.selected() == "ses_" + std::to_string(i) && sees(i), "down to " + std::to_string(i));
    }
    // Going back, the rows stay where they are as long as the selected one is among them.
    (void)on.press(KeyCode::Up);
    EXPECT_TRUE(sees(100));
    (void)on.press(KeyCode::Down);
    (void)on.press(KeyCode::Down);  // from the end to the start
    EXPECT_TRUE(on.selected() == "none" && has(on.screen(), "New Session") && !sees(100));
    (void)on.press(KeyCode::Up);
    EXPECT_TRUE(on.selected() == "ses_100" && sees(100));
    (void)on.press(KeyCode::PageUp);
    EXPECT_TRUE(on.selected() != "ses_100" && !sees(100));
    (void)on.press(KeyCode::Home);
    (void)on.press(KeyCode::PageDown);
    EXPECT_TRUE(on.selected() != "none" && !has(on.screen(), "New Session"));
    (void)on.press(KeyCode::End);
    EXPECT_TRUE(on.selected() == "ses_100" && sees(100));
    InputEvent wheel;
    wheel.kind = InputEvent::Kind::Mouse;
    wheel.mouse_kind = proteus::tui::MouseKind::WheelUp;
    (void)on.list.handle(wheel);
    EXPECT_EQ(on.selected(), std::string("ses_97"));
    on.type("Session 5");
    EXPECT_TRUE(sees(5) && sees(50) && !sees(49));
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
    if (skip_on_macos("a lock belongs to the whole process there, so it takes a second one")) return;
    proteus::Store other;
    EXPECT_TRUE(other.open(db).ok() && !other.lock_session(server.session_id()).ok());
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
        if (pid_ > 0) kill_in_terminal(pid_, master_);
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

    // Understands as much as Proteus uses: moving the cursor, clearing the screen or the rest of a line, and lines that
    // scroll.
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
                    } else if (pending_[end] == 'K') {
                        std::fill(cells_[y_].begin() + static_cast<std::ptrdiff_t>(x_), cells_[y_].end(), " ");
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
    EXPECT_EQ(run(home, "-C sub --print 'Elsewhere'").code, 0);
    Terminal term(home, "--resume --effort low");
    EXPECT_TRUE(term.wait("Say one") && term.wait("Elsewhere"));
    term.type("elsew");
    EXPECT_TRUE(term.wait("1 of 2") && !has(term.screen(), "Say one"));
    term.type("\x7f\x7f\x7f\x7f\x7fsay");
    EXPECT_TRUE(term.wait("Say one"));
    term.type("\r");
    EXPECT_TRUE(term.wait("Resumed session"));
    term.type("Say five\r");
    for (int i = 0; i < 1000 && server.count() < 6; ++i) (void)term.wait("");
    CHECK_CASE(has(server.body(5), "Say one") && has(server.body(5), "Say five") && has(server.body(5), "\"small-model\"") && has(server.body(5), "\"low\""),
               "picked in the list: " + server.body(5).substr(0, 400));
}

TEST(a_second_program_leaves_an_open_session_alone) {
    if (skip_on_windows("needs a POSIX shell to start the program")) return;
    ScriptedServer server([](const std::string&, const std::string& body) {
        const bool starts = has(body, "Start something") && !has(body, "tool_call_id");
        return starts ? chat_tools({{"call_1", "shell", R"({"command":"sleep 60 >/dev/null 2>&1 & echo $! > sleeping"})"}}) : chat_text("Fine.");
    });
    const Home home(server.url());
    for (const std::string name : {"one", "two"}) EXPECT_EQ(run(home, "--session-id ses_" + name + " --print 'Say " + name + "'").code, 0);
    auto first = std::make_unique<Terminal>(home, "--yolo --resume ses_two");
    EXPECT_TRUE(first->wait("Say two"));
    first->type("Start something\r");
    EXPECT_TRUE(first->wait_for([&](const std::string&) { return server.count() == 4; }, "the second answer"));

    Ran ran = run(home, "--resume ses_two --print 'Say three'");
    CHECK_CASE(ran.code == 1 && ran.out.empty() && has(ran.err, "Error: Session ses_two is open in another Proteus. Close it there"), ran.err);
    EXPECT_EQ(server.count(), static_cast<size_t>(4));
    ran = run(home, "--continue --print 'Say four'");
    CHECK_CASE(ran.code == 0 && has(ran.err, "open in another Proteus") && has(server.body(4), "Say one") && has(server.body(4), "Say four"), ran.err);

    // The list marks it, and stays if it is picked. It opens it once the other program is gone, even if that was killed and
    // something that it started is still running.
    Terminal second(home, "--resume");
    const auto marked = [](const std::string& now) {
        return has(line_with(now, "Say two"), " open ") && has(now, "Say one") && !has(line_with(now, "Say one"), " open ");
    };
    EXPECT_TRUE(second.wait_for(marked, "the list with its mark"));
    second.type("two");
    EXPECT_TRUE(second.wait("Open in another Proteus"));
    second.type("\r");
    for (int i = 0; i < 20; ++i) (void)second.wait("");
    EXPECT_TRUE(second.wait("Open in another Proteus") && !has(second.screen(), "Resumed session"));
    first.reset();
    for (int i = 0; i < 100 && !has(second.screen(), "Resumed session"); ++i) {
        second.type("\r");  // the system may need a moment to end the first one
        for (int wait = 0; wait < 10; ++wait) (void)second.wait("");
    }
    EXPECT_TRUE(second.wait("Resumed session ses_two"));
    CHECK_CASE(run(home, "--resume ses_two --print 'Say five'").code == 1, "open in the second program");
    const int sleeping = std::atoi(read_file_str(home.ws + "/sleeping").c_str());
    EXPECT_TRUE(sleeping > 0 && kill(sleeping, SIGKILL) == 0);
}

TEST(sessions_are_listed_with_their_age_and_folder) {
    if (skip_on_windows("needs a POSIX shell to start the program")) return;
    ScriptedServer server([](const std::string&, const std::string&) { return chat_text("Fine."); });
    const Home home(server.url());
    EXPECT_EQ(run(home, "--sessions").out, std::string("No saved sessions.\n"));
    proteus::ensure_dir_recursive(home.ws + "/sub/.git");
    EXPECT_EQ(run(home, "--print 'Say one'").code, 0);
    EXPECT_EQ(run(home, "-C sub --print 'Say two'").code, 0);
    const std::string columns = "INSERT INTO sessions(id, parent_session_id, workspace_path, title, provider, model, created_at, updated_at) VALUES";
    EXPECT_EQ(sql(home.db, "UPDATE sessions SET updated_at = updated_at - 7300 WHERE title = 'Say one';" + columns +
                               "('ses_empty', '', '" + home.ws + "', '', 'mock', 'm', 1, 1), ('ses_tools', '', '/', 'serve-mcp', 'mcp-server', 'm', 1, 1),"
                               "('ses_child', 'ses_x', '/', 'Say three', 'mock', 'm', 2, 2);"
                               "INSERT INTO tool_audit(id, session_id, tool_name, args_json, decision, created_at) VALUES('aud_1', 'ses_tools', 'read', '{}', 'allow', 1);"
                               "INSERT INTO messages(id, session_id, seq, role, content_json, created_at) VALUES('msg_x', 'ses_child', 1, 'user', '{}', 2)"),
              std::string());

    Ran ran = run(home, "--sessions");
    const std::string one = line_with(ran.out, "Say one"), two = line_with(ran.out, "Say two");
    CHECK_CASE(ran.code == 0 && one.starts_with("ses_") && has(one, " 2 h ") && has(one, "/work ") && has(one, " mock/mock-model "), ran.out);
    CHECK_CASE(two.starts_with("ses_") && has(two, " now ") && has(two, "/work/sub "), ran.out);
    CHECK_CASE(ran.out.find("Say one") < ran.out.find("Say two"), "this folder first:\n" + ran.out);
    CHECK_CASE(!has(ran.out, "ses_empty") && has(ran.out, "serve-mcp") && has(ran.out, "(subagent) Say three"), ran.out);
    ran = run(home, "-C sub --sessions");
    CHECK_CASE(ran.out.find("Say two") < ran.out.find("Say one"), "from the other folder:\n" + ran.out);
    EXPECT_EQ(sql(home.db, "UPDATE sessions SET updated_at = 5"), std::string());
    ran = run(home, "-C / --sessions");
    CHECK_CASE(ran.out.find("Say two") < ran.out.find("Say one"), "used in the same second:\n" + ran.out);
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
        {with(config, "http://127.0.0.1:2", "http://127.0.0.1:4"), "first/first-model medium"},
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
    // A broken config.json ends nothing. Somebody may be in the middle of writing it.
    for (const std::string layer : {"user", "project"}) {
        at.set("user", config);
        at.pick(choice);
        at.set(layer, config.substr(0, config.size() / 2));
        CHECK_CASE(!has(at.start(), "large") && !proteus::remember_choice(at.store, at.overlay("project"), {.effort = "low"}), "broken: " + layer);
        at.set(layer, layer == "user" ? config : "{}");
        CHECK_CASE(at.start() == "second/large high", "whole again: " + layer + ", " + at.start());
    }
    // --info only looks at it.
    at.set("user", with(config, "first-model", "new-model"));
    bool ended = false;
    EXPECT_TRUE(proteus::last_choice(at.store, at.overlay("project"), &ended).model.empty() && ended);
    at.set("user", config);
    EXPECT_EQ(at.start(), std::string("second/large high"));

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

TEST(a_new_session_does_not_get_the_model_of_the_one_before) {
    if (skip_on_windows("needs a POSIX shell to start the program")) return;
    ScriptedServer server([](const std::string&, const std::string&) { return chat_text("Fine."); });
    const Home home(server.url());
    EXPECT_EQ(run(home, "--session-id ses_old --provider other --model old-model --effort low --print 'The old one'").code, 0);
    const auto open_old = [](Terminal& term, const std::string& model) {
        term.type("/sessions\r");
        const bool listed = term.wait("The old one");
        term.type("The old one\r");
        return listed && term.wait("Resumed session ses_old with other/" + model);
    };
    {
        Terminal term(home, "");
        EXPECT_TRUE(term.wait("mock/mock-model"));
        term.type("/effort high\r");
        EXPECT_TRUE(term.wait("set to high, also for new sessions"));
        EXPECT_TRUE(open_old(term, "old-model (effort: low)"));
        term.type("/new\r");
        EXPECT_TRUE(term.wait("with mock/mock-model (effort: high)"));
        term.type("Hello?\r");
        EXPECT_TRUE(term.wait("Fine."));
        CHECK_CASE(has(server.body(1), "\"mock-model\"") && has(server.body(1), "\"high\""), server.body(1).substr(0, 300));

        // What is picked in an old session is for new ones, too.
        EXPECT_TRUE(open_old(term, "old-model"));
        term.type("/model picked-model\r");
        EXPECT_TRUE(term.wait("Switched model to other/picked-model, also for new sessions"));
        term.type("/new\r");
        EXPECT_TRUE(term.wait("with other/picked-model (effort: high)"));
    }
    // Flags are for the whole run.
    Terminal term(home, "--provider mock --model flag-model --effort off");
    EXPECT_TRUE(term.wait("mock/flag-model"));
    EXPECT_TRUE(open_old(term, "picked-model"));
    term.type("/new\r");
    EXPECT_TRUE(term.wait("with mock/flag-model (effort: off)"));
}

// What a model sends to write a file that has this letter so many times
std::string write_args(const std::string& path, char letter, size_t size) {
    return R"({"path":")" + path + R"(","content":")" + std::string(size, letter) + R"("})";
}

TEST(a_check_before_the_first_message_has_a_session) {
    ScriptedServer server([](const std::string&, const std::string&) { return chat_text("Fine."); });
    AgentRig rig("proteus_early_check", server.url());
    auto agent = rig.agent();
    for (int i = 0; i < 2; ++i) EXPECT_TRUE(agent->run_verify_pipeline({}, "", 1, 1, {}, "missing.ts").script_error);
    const std::string db = rig.ws + "/state.db";
    EXPECT_EQ(sql(db, "SELECT count(*) FROM tool_audit"), std::string("2\n"));
    EXPECT_EQ(sql(db, "SELECT count(*) FROM tool_audit WHERE session_id NOT IN (SELECT id FROM sessions)"), std::string("0\n"));
    EXPECT_TRUE(agent->run_turn("Say hello", {}).ok());
    EXPECT_EQ(sql(db, "SELECT id, title FROM sessions"), agent->session_id() + "|Say hello\n");
}

// 0.8.0 closed instructions without the session's tag.
TEST(instructions_that_0_8_0_told_are_not_told_again) {
    ScriptedServer server([](const std::string&, const std::string&) { return chat_text("Fine."); });
    AgentRig rig("proteus_told_before", server.url());
    rig.cfg.enable_instructions = true;
    write_file_str(rig.ws + "/AGENTS.md", "Write in rhymes.\n");
    std::string id;
    {
        auto agent = rig.agent();
        id = agent->session_id();
        EXPECT_TRUE(agent->run_turn("One?", {}).ok());
    }
    // What 0.8.0 wrote down for them: a hash of the same text, with a closing tag that only has the name.
    const auto saved = *rig.store.load_session_prefix(id).value.value();
    const std::string tag = saved.state_json.substr(saved.state_json.find("\"tag\":\"") + 7, 8);
    const size_t begin = saved.system_prompt.find("<proteus-instructions "), end = saved.system_prompt.find("</proteus-instructions ");
    EXPECT_TRUE(begin != std::string::npos && end != std::string::npos);
    const std::string told = with(saved.system_prompt.substr(begin, end - begin) + "</proteus-instructions>", "\x01", tag);
    CHECK_CASE(has(told, "Write in rhymes.") && has(saved.state_json, proteus::sha256_hex(told).substr(0, 16)), saved.state_json + "\n" + told);

    EXPECT_TRUE(rig.agent(id)->run_turn("Two?", {}).ok());
    CHECK_CASE(!has(server.body(1), "This has changed") && !has(server.body(1), "This is new"), server.body(1));
    write_file_str(rig.ws + "/AGENTS.md", "Write in prose.\n");
    EXPECT_TRUE(rig.agent(id)->run_turn("Three?", {}).ok());
    CHECK_CASE(has(server.body(2), "This has changed. It is now:") && has(server.body(2), "Write in prose."), server.body(2));
}

TEST(a_write_is_stored_once) {
    const std::string a = write_args("a.txt", 'a', 20000), b = write_args("b.txt", 'b', 20000), c = write_args("c.txt", 'c', 3);
    const std::string script = R"({"code":"return await tools.write({path: 'd.txt', content: 'd'.repeat(20000)});"})";
    ScriptedServer server({chat_tools({{"call_1", "write", a}, {"call_2", "write", b}, {"call_3", "write", c}}), chat_text("Done."),
                           chat_tools({{"call_4", "code_exec", script}}), chat_text("Done.")});
    AgentRig rig("proteus_once", server.url());
    const std::string db = rig.ws + "/state.db";
    auto agent = rig.agent();
    const std::string id = agent->session_id();
    EXPECT_TRUE(agent->run_turn("Write three files.", {}).ok() && agent->run_turn("And one more.", {}).ok());
    for (const char letter : {'a', 'b', 'd'}) {
        CHECK_CASE(read_file_str(rig.ws + "/" + letter + ".txt") == std::string(20000, letter), std::string("the file ") + letter);
    }

    // The arguments are there for whoever asks, but only the message has them.
    const auto arguments = [&]() {
        const auto rows = rig.store.list_tool_audit(id);
        std::string all;
        if (rows.ok()) {
            for (const auto& row : *rows.value) all += row.tool_name + " " + row.args_json + "\n";
        }
        return all;
    };
    const std::string nested = R"({"path":"d.txt","content":")" + std::string(20000, 'd') + R"("})";
    const std::string expected = "write " + a + "\nwrite " + b + "\nwrite " + c + "\nwrite " + nested + "\ncode_exec " + script + "\n";
    CHECK_CASE(arguments() == expected, "what was called: " + sql(db, "SELECT tool_name, substr(args_json, 1, 60), length(args_json) FROM tool_audit"));
    const auto stored = [&](char letter) {
        const std::string text = "%" + std::string(1000, letter) + "%";
        return sql(db, "SELECT (SELECT count(*) FROM messages WHERE content_json LIKE '" + text + "'), "
                       "(SELECT count(*) FROM tool_audit WHERE args_json LIKE '" + text + "')");
    };
    EXPECT_EQ(stored('a'), std::string("1|0\n"));
    EXPECT_EQ(stored('b'), std::string("1|0\n"));
    EXPECT_EQ(stored('d'), std::string("0|1\n"));  // the message has only the script

    // A row has its own text if it differs from what the model sent, or if the message is from another session.
    proteus::ToolAuditRecord changed;
    changed.tool_name = "write";
    changed.decision = "allow";
    changed.session_id = id;
    changed.args_json = write_args("a.txt", 'z', 20000);
    EXPECT_TRUE(rig.store.log_tool_audit(changed).ok());
    EXPECT_EQ(arguments(), expected + "write " + changed.args_json + "\n");
    changed.session_id = "ses_other";
    changed.args_json = a;
    EXPECT_TRUE(rig.store.log_tool_audit(changed).ok());
    EXPECT_EQ(sql(db, "SELECT length(args_json) FROM tool_audit WHERE session_id = 'ses_other'"), std::to_string(a.size()) + "\n");

    // A message that the provider refused keeps its row, and so the arguments.
    const std::string first = sql(db, "SELECT id FROM messages WHERE session_id = '" + id + "' ORDER BY seq LIMIT 1");
    EXPECT_TRUE(rig.store.refuse_messages_from(first.substr(0, first.size() - 1)).ok());
    EXPECT_TRUE(arguments().starts_with(expected));
    // An answer without them would look like calls that had none.
    EXPECT_EQ(sql(db, "ALTER TABLE messages RENAME TO away"), std::string());
    EXPECT_TRUE(!rig.store.list_tool_audit(id).ok());
}

TEST(replay_works_for_old_and_new_audit_rows) {
    const std::string a = write_args("a.txt", 'a', 20000), b = write_args("b.txt", 'b', 20000), old = write_args("old.txt", 'o', 20000);
    ScriptedServer server({chat_tools({{"call_1", "write", a}, {"call_2", "write", b}}), chat_text("Done.")});
    AgentRig rig("proteus_replay_rows", server.url());
    auto agent = rig.agent();
    const std::string id = agent->session_id();
    EXPECT_TRUE(agent->run_turn("Write two files.", {}).ok());
    // Proteus 0.7.1 repeated the arguments in every row.
    EXPECT_EQ(sql(rig.ws + "/state.db", "INSERT INTO tool_audit(id, session_id, parent_call_id, tool_name, args_json, decision, duration_ms, "
                                        "result_summary, is_error, created_at) VALUES('aud_old', '" + id + "', '', 'write', '" + old + "', 'yolo', 3, 'ok', 0, 1700000050)"),
              std::string());

    proteus::PermissionEngine perms;
    perms.load_defaults(rig.ws);
    perms.set_yolo(true);
    for (const char* name : {"/a.txt", "/old.txt"}) perms.add_rule({proteus::PermissionEffect::Deny, "write", rig.ws + name, "test"});
    const std::string cassette = rig.ws + "/session.jsonl";
    EXPECT_TRUE(proteus::export_session_cassette(rig.store, id, cassette).ok());
    for (const auto& report : {proteus::replay_session_policies(rig.store, id, rig.ws, &perms, nullptr),
                               proteus::replay_cassette_policies(cassette, rig.ws, &perms, nullptr)}) {
        EXPECT_TRUE(report.ok() && report.value->steps.size() == 3);
        std::string decisions;
        for (const auto& step : report.value->steps) decisions += step.replayed_decision + " ";
        EXPECT_EQ(decisions, std::string("deny deny yolo "));  // old.txt, a.txt, b.txt
    }
}

TEST(a_very_long_list_of_sessions_is_no_problem) {
    // More than SQLite's cache holds while it sorts them
    const std::string db = make_temp_dir("proteus_many") + "/state.db";
    proteus::Store store;
    EXPECT_TRUE(store.open(db).ok());
    EXPECT_EQ(sql(db, "BEGIN; INSERT INTO sessions(id, title, created_at, updated_at) WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c WHERE n < 20000) "
                      "SELECT 'ses_' || n, hex(zeroblob(100)), n, n FROM c;"
                      "INSERT INTO messages(id, session_id, seq, role, content_json, created_at) SELECT 'msg_' || id, id, 1, 'user', '{}', 1 FROM sessions; COMMIT"),
              std::string());
    const auto listed = store.list_sessions();
    CHECK_CASE(listed.ok(), listed.ok() ? "" : listed.error->message);
    EXPECT_TRUE(listed.ok() && listed.value->size() == 20000 && listed.value->front().id == "ses_20000");
}

// --- Pruning ---

// A session as it is in the database, with rows in all tables
struct SavedSession {
    std::string id;
    int days = 0;  // since it was used
    std::string parent = "", prompt = "shared", tools = "shared";
    bool used = true;  // or it has only the row of the session
    size_t size = 3000;
};

std::string days_ago(int days) { return std::to_string(proteus::unix_now_sec() - days * 86400 - 60); }

std::string rows_of(const SavedSession& s) {
    const std::string at = days_ago(s.days), id = "'" + s.id + "'", text(s.size, 'x');
    std::string rows = "INSERT INTO sessions(id, parent_session_id, workspace_path, title, provider, model, created_at, updated_at) VALUES(" + id +
                       ", '" + s.parent + "', '/work', 'About " + s.id + "', 'mock', 'mock-model', " + at + ", " + at + ");";
    if (!s.used) return rows;
    rows += "INSERT INTO messages(id, session_id, seq, role, content_json, created_at) VALUES('msg_1_" + s.id + "', " + id +
            ", 1, 'user', '{\"text\":\"" + text + "\"}', " + at + "), ('msg_2_" + s.id + "', " + id + ", 2, 'assistant', '{\"text\":\"Done.\"}', " + at + ");";
    rows += "INSERT INTO tool_audit(id, session_id, tool_name, args_json, decision, result_summary, created_at) VALUES('aud_" + s.id + "', " + id +
            ", 'shell', '{}', 'allow', '" + text + "', " + at + ");";
    rows += "INSERT INTO session_kv VALUES(" + id + ", 'notes', '\"" + s.id + "\"', " + at + ");";
    rows += "INSERT INTO prompt_history(session_id, folder, bytes, text, created_at) VALUES(" + id + ", '/work', 3000, '" + text + "', " + at + ");";
    rows += "INSERT INTO session_prefix VALUES(" + id + ", 'prompt " + s.prompt + "', 'tools " + s.tools + "', '{}', " + at + ");";
    for (const std::string& name : {"prompt " + s.prompt, "tools " + s.tools}) rows += "INSERT OR IGNORE INTO prefix_texts VALUES('" + name + "', '" + text + "');";
    return rows;
}

// Every row of every table, in the order in which they were written
std::string all_rows(const std::string& db) {
    std::string rows, table;
    for (const char c : sql(db, "SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")) {
        if (c != '\n') table += c;
        else rows += sql(db, "SELECT '" + table + "', * FROM " + table + " ORDER BY rowid"), table.clear();
    }
    return rows;
}

std::string without_lines(const std::string& rows, const std::vector<std::string>& words) {
    std::string left;
    for (size_t at = 0, end = 0; at < rows.size(); at = end + 1) {
        end = rows.find('\n', at);
        const std::string line = rows.substr(at, end - at + 1);
        if (std::none_of(words.begin(), words.end(), [&](const std::string& word) { return has(line, word); })) left += line;
    }
    return left;
}

TEST(pruning_deletes_unused_sessions_and_nothing_else) {
    const std::string db = make_temp_dir("proteus_prune") + "/state.db";
    proteus::Store store;
    EXPECT_TRUE(store.open(db).ok());
    // A new table with rows of sessions belongs to the list in store.cpp, to rows_of(), and here.
    EXPECT_EQ(sql(db, "SELECT name FROM sqlite_schema WHERE type = 'table' AND sql LIKE '%session_id%' ORDER BY name"),
              std::string("messages\nprompt_history\nsession_kv\nsession_prefix\nsessions\ntool_audit\n"));

    std::string rows;
    for (const SavedSession& s : std::vector<SavedSession>{
             {"ses_first", 60, "", "shared", "first", true, 30000},
             {"ses_recent", 5, "", "shared", "recent"},
             {"ses_helper", 50, "ses_first", "helper", "first"},                   // goes with the session that started it
             {"ses_boss", 90}, {"ses_worker", 5, "ses_boss", "worker", "worker"},  // stays because of its subagent
             {"ses_lost", 70, "ses_nobody"},                                       // the one that started it is gone
             {"ses_loop_a", 80, "ses_loop_b"}, {"ses_loop_b", 80, "ses_loop_a"},
             {"ses_blank", 65, "", "", "", false}, {"ses_started", 0, "", "", "", false},
             {"ses_again", 40}, {"ses_server", 60, "", "", "", false}}) {
        rows += rows_of(s);
    }
    // A server for other programs has only calls, and they count as use.
    rows += "INSERT INTO tool_audit(id, session_id, tool_name, args_json, decision, created_at) VALUES('aud_1', 'ses_server', 'read', '{}', 'allow', " + days_ago(1) + ");";
    // Written in sessions that were never saved. In the second one, a tool ran yesterday.
    rows += "INSERT INTO prompt_history(session_id, folder, bytes, text, created_at) VALUES('ses_draft', '/work', 8, 'not sent', " + days_ago(100) + "), "
            "('ses_newer', '/work', 7, 'neither', " + days_ago(100) + ");"
            "INSERT INTO tool_audit(id, session_id, tool_name, args_json, decision, created_at) VALUES('aud_3', 'ses_draft', 'shell', '{}', 'allow', " + days_ago(100) + "), "
            "('aud_4', 'ses_newer', 'shell', '{}', 'allow', " + days_ago(1) + ");";
    // These belong to no session, or to one that has no row.
    rows += "INSERT INTO session_kv VALUES('', 'last_choice', '{}', 1), ('ses_unknown', 'x', '1', 1);"
            "INSERT INTO tool_audit(id, session_id, tool_name, args_json, decision, created_at) VALUES('aud_2', 'ses_unknown', 'read', '{}', 'allow', 1);"
            "INSERT INTO prompt_history(session_id, folder, bytes, text, created_at) VALUES('', '/work', 9, 'somewhere', 1);"
            "INSERT INTO oauth_tokens VALUES('server', '{}', 1, 1); INSERT INTO told_once VALUES('something', 1);"
            "INSERT INTO permission_rules(scope, effect, tool_pattern, created_at) VALUES('project:/work', 'allow', 'read', 1);"
            "INSERT INTO prefix_texts VALUES('prompt from before', 'nobody uses it any more');";
    EXPECT_EQ(sql(db, rows), std::string());

    const int64_t before = proteus::unix_now_sec() - 30 * 86400;
    const auto found = store.unused_sessions(before);
    EXPECT_TRUE(found.ok());
    std::string names;
    for (const auto& tree : *found.value) names += tree.session.id + "(" + std::to_string(tree.ids.size()) + (tree.empty ? ", empty) " : ") ");
    EXPECT_EQ(names, std::string("ses_again(1) ses_first(2) ses_blank(1, empty) ses_lost(1) ses_loop_a(1) ses_loop_b(1) ses_draft(1, empty) "));

    const auto listed = store.list_sessions();
    EXPECT_TRUE(listed.ok() && listed.value->size() == 10 && listed.value->front().id == "ses_server");
    EXPECT_EQ(proteus::last_used_text(listed.value->front(), proteus::unix_now_sec()), std::string("1 d"));

    // One is used after the list was made.
    EXPECT_EQ(sql(db, "UPDATE sessions SET updated_at = " + days_ago(0) + " WHERE id = 'ses_again'"), std::string());
    const std::string schema = "SELECT type, name, sql FROM sqlite_schema ORDER BY name; PRAGMA user_version";
    const std::string all = all_rows(db), tables = sql(db, schema);
    const auto space = store.space_without(*found.value);
    const int64_t size = store.size();
    const auto gone = store.delete_sessions(*found.value, before);
    EXPECT_TRUE(gone.ok() && gone.value->size() == 6);
    const std::string left = without_lines(all, {"ses_first", "ses_helper", "ses_lost", "ses_loop", "ses_blank", "ses_draft", "tools first", "prompt helper", "prompt from before"});
    CHECK_CASE(has(left, "prompt shared") && has(left, "tools shared") && !has(left, "ses_nobody"), "what this test expects");
    CHECK_CASE(all_rows(db) == left, "exactly their rows are gone");
    EXPECT_TRUE(store.give_back_space().ok());
    CHECK_CASE(all_rows(db) == left && sql(db, schema) == tables, "the smaller database has the same rows in the same order");
    struct stat file {};
    EXPECT_TRUE(stat(db.c_str(), &file) == 0 && file.st_size == store.size());
    const int64_t freed = size - file.st_size;
    CHECK_CASE(space.ok() && freed > 60000 && std::abs(freed - *space.value) < freed / 4, "announced " + std::to_string(*space.value) + ", freed " + std::to_string(freed));

    // A later version may have tables that this one doesn't know.
    EXPECT_EQ(sql(db, "PRAGMA user_version = 1000"), std::string());
    const auto later = store.unused_sessions(before);
    EXPECT_TRUE(!later.ok() && has(later.error->message, "A later version of Proteus"));
}

TEST(a_file_that_is_longer_than_its_database_is_cut) {
    // As a process leaves it that is killed at the very end of VACUUM
    const std::string db = make_temp_dir("proteus_prune_rest") + "/state.db";
    {
        proteus::Store store;
        EXPECT_TRUE(store.open(db).ok());
        EXPECT_EQ(sql(db, rows_of({"ses_recent", 5})), std::string());
        EXPECT_TRUE(store.give_back_space().ok());
    }
    const std::string all = all_rows(db), file = read_file_str(db);
    write_file_str(db, file + std::string(3000000, 'x'));
    proteus::Store store;
    EXPECT_TRUE(store.open(db).ok());
    const auto space = store.space_without({});
    CHECK_CASE(space.ok() && *space.value >= 3000000 && *space.value < 3100000 && store.size() > 3000000, std::to_string(*space.value));
    EXPECT_TRUE(store.give_back_space().ok());
    struct stat now {};
    EXPECT_TRUE(stat(db.c_str(), &now) == 0 && now.st_size == store.size());
    CHECK_CASE(now.st_size <= static_cast<int64_t>(file.size()) && all_rows(db) == all, std::to_string(file.size()) + " -> " + std::to_string(now.st_size));
}

// Does this in a child process that can't write past "bytes" in any file. There the write fails, as on a full disk, or the
// process dies at once. Returns whether it got to its end.
bool with_little_space(size_t bytes, bool dies, const std::function<void()>& work) {
    const pid_t child = fork();
    if (child == 0) {
        struct rlimit limit {};
        getrlimit(RLIMIT_FSIZE, &limit);
        limit.rlim_cur = bytes;
        setrlimit(RLIMIT_FSIZE, &limit);
        const struct rlimit no_core {};
        setrlimit(RLIMIT_CORE, &no_core);
        std::signal(SIGXFSZ, dies ? SIG_DFL : SIG_IGN);
        work();
        _exit(0);
    }
    int status = 0;
    return waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

// Prunes 12 sessions, of which 4 have been used, with one limit after the other until everything fits.
void prune_with_limits(size_t size_of_texts, size_t step) {
    const std::string dir = make_temp_dir("proteus_prune_limits"), db = dir + "/state.db", copy = dir + "/copy/state.db";
    EXPECT_TRUE(proteus::ensure_parent_dirs(copy).ok());
    {
        proteus::Store store;
        EXPECT_TRUE(store.open(db).ok());
    }
    std::string rows;
    std::vector<std::string> unused = {"ses_unused"};
    for (int i = 0; i < 12; ++i) {
        const std::string n = std::to_string(i);
        const bool used = i % 3 == 0;
        if (!used) unused.push_back("prompt " + n + "|");
        rows += rows_of({"ses_" + std::string(used ? "recent_" : "unused_") + n, used ? 5 : 60, "", used ? "shared" : n, "shared", true, size_of_texts});
    }
    EXPECT_EQ(sql(db, rows), std::string());
    const std::string all = all_rows(db), left = without_lines(all, unused);
    const int64_t before = proteus::unix_now_sec() - 30 * 86400;
    const auto prune = [&]() {
        proteus::Store store;
        if (!store.open(copy).ok()) return;
        const auto found = store.unused_sessions(before);
        if (found.ok() && store.delete_sessions(*found.value, before).ok()) (void)store.give_back_space();
    };
    const auto size_of = [&]() {
        struct stat st {};
        return stat(copy.c_str(), &st) == 0 ? static_cast<int64_t>(st.st_size) : -1;
    };
    const auto start = [&]() {
        for (const char* ending : {"", "-wal", "-shm", "-journal"}) (void)unlink((copy + ending).c_str());
        write_file_str(copy, read_file_str(db));
    };
    const std::string others = "ls -A '" + dir + "/copy' | grep -v '^state.db'";  // such as what VACUUM writes first
    start();
    prune();
    const int64_t full = static_cast<int64_t>(read_file_str(db).size()), small = size_of();
    CHECK_CASE(all_rows(copy) == left && small < full * 2 / 3, "without a limit: " + std::to_string(full) + " -> " + std::to_string(small));

    for (const bool dies : {false, true}) {
        int nothing = 0, deleted = 0, done = 0;
        for (size_t limit = 0; done < 3 && limit < static_cast<size_t>(full) * 2; limit += step) {
            const std::string what = std::string(dies ? "killed" : "full") + " at " + std::to_string(limit) + ": ";
            start();
            const bool ended = with_little_space(limit, dies, prune);
            CHECK_CASE(ended || dies, what + "it goes on");
            // Every session is complete or gone, and only unused ones are gone.
            const std::string now = all_rows(copy);
            CHECK_CASE(now == all || now == left, what + "the rows");
            ++(now == all ? nothing : size_of() > small ? deleted : done);
            CHECK_CASE(std::system(others.c_str()) != 0, what + "another file is left");
            // The next time, the rest is done.
            prune();
            CHECK_CASE(all_rows(copy) == left && size_of() == small, what + "the second time: " + std::to_string(size_of()));
        }
        CHECK_CASE(nothing > 0 && deleted > 0 && done > 0, "all of it has happened: " + std::to_string(nothing) + ", " + std::to_string(deleted) + ", " + std::to_string(done));
    }
}

TEST(no_session_is_lost_when_the_disk_is_full_or_pruning_is_killed) {
    if (skip_on_windows("a process can't be kept from writing there")) return;
    prune_with_limits(3000, 4096);
    prune_with_limits(300000, 700000);  // more than SQLite's cache holds
}

TEST(sessions_prune_shows_what_it_deletes_and_asks) {
    if (skip_on_windows("needs a POSIX shell to start the program")) return;
    Home home("http://127.0.0.1:9");
    EXPECT_EQ(run(home, "sessions prune").out, std::string("No saved sessions.\n"));
    EXPECT_TRUE(!has_file(home.db));
    {
        proteus::Store store;
        EXPECT_TRUE(store.open(home.db).ok());
    }
    std::string rows;
    for (const SavedSession& s : std::vector<SavedSession>{{"ses_early", 60}, {"ses_helper", 60, "ses_early"}, {"ses_blank", 60, "", "", "", false},
                                                           {"ses_middle", 40}, {"ses_late", 5}, {"ses_today", 0}}) {
        rows += rows_of(s);
    }
    EXPECT_EQ(sql(home.db, rows), std::string());
    const auto left = [&]() { return sql(home.db, "SELECT id FROM sessions ORDER BY rowid"); };
    const std::string all = left();

    EXPECT_EQ(run(home, "sessions").out, run(home, "--sessions").out);
    EXPECT_TRUE(has(run(home, "sessions").out, "About ses_late"));
    const std::vector<std::pair<const char*, const char*>> mistakes = {
        {"sessions prune --older-than soon", "--older-than needs a number of days"}, {"sessions prune --older-than", "--older-than needs a number of days"},
        {"sessions prune --older-than -1", "--older-than needs a number of days"}, {"sessions prune --all", "Unknown argument for proteus sessions: --all"},
        {"sessions --yes", "Unknown argument for proteus sessions: --yes"}};
    for (const auto& [args, problem] : mistakes) {
        const Ran ran = run(home, args);
        CHECK_CASE(ran.code == 2 && has(ran.err, problem), std::string(args) + ": " + ran.err);
    }
    const Ran missing = run(home, "sessions prune --yes --db '" + home.base + "/other.db'");
    EXPECT_TRUE(missing.code == 1 && has(missing.err, "There is no database") && !has_file(home.base + "/other.db"));

    // Without a terminal it shows them, but there is nobody to ask.
    const Ran shown = run(home, "sessions prune");
    CHECK_CASE(shown.code == 0 && has(shown.out, "Last used more than 30 days ago:") && has(shown.out, "Deleting 2 sessions, 1 of their subagents and 1 empty one frees about ") &&
                   has(shown.out, "Nothing has been deleted. To delete them, add --yes."), shown.out);
    CHECK_CASE(has(line_with(shown.out, "ses_middle"), "40 d") && has(shown.out, "ses_early") && !has(shown.out, "ses_late") && !has(shown.out, "ses_today"), shown.out);
    EXPECT_EQ(left(), all);

    // In one, everything but "y" means no.
    for (const char* answer : {"n\r", "\r"}) {
        Terminal terminal(home, "sessions prune");
        EXPECT_TRUE(terminal.wait("Delete them? [y/N]"));
        EXPECT_EQ(left(), all);
        terminal.type(answer);
        EXPECT_TRUE(terminal.wait("Nothing has been deleted."));
        EXPECT_EQ(left(), all);
    }

    // What another Proteus has open stays, also if it is opened or used while the question waits.
    EXPECT_EQ(sql(home.db, rows_of({"ses_open", 45}) + rows_of({"ses_chosen", 45}) + rows_of({"ses_used", 45})), std::string());
    {
        Terminal first(home, "--resume ses_open");
        EXPECT_TRUE(first.wait("Ask Proteus"));
        Terminal terminal(home, "sessions prune --older-than 35");
        EXPECT_TRUE(terminal.wait("Delete them? [y/N]"));
        const std::string screen = terminal.screen();
        CHECK_CASE(has(screen, "Last used more than 35 days ago:") && has(screen, "Open in another Proteus, so not deleted: ses_open") && !has(screen, "About ses_open"), screen);
        Terminal second(home, "--resume ses_chosen");
        EXPECT_TRUE(second.wait("Ask Proteus"));
        EXPECT_EQ(sql(home.db, "UPDATE sessions SET updated_at = " + days_ago(0) + " WHERE id = 'ses_used'"), std::string());
        terminal.type("y\r");
        EXPECT_TRUE(terminal.wait("2 of them have been used or opened in the meantime, so not deleted."));
        EXPECT_TRUE(terminal.wait("Deleted 2 sessions, 1 of their subagents and 1 empty one."));
        EXPECT_TRUE(terminal.wait("The database takes "));
    }
    EXPECT_EQ(left(), std::string("ses_late\nses_today\nses_open\nses_chosen\nses_used\n"));

    // --yes doesn't ask.
    const Ran quiet = run(home, "sessions prune --older-than 4 --yes");
    CHECK_CASE(quiet.code == 0 && has(quiet.out, "Deleted 3 sessions.") && has(quiet.out, "The database takes "), quiet.out + quiet.err);
    EXPECT_EQ(left(), std::string("ses_today\nses_used\n"));
    const Ran nothing = run(home, "sessions prune --yes");
    CHECK_CASE(nothing.code == 0 && nothing.out == "There is no session to delete that was last used more than 30 days ago.\n", nothing.out + nothing.err);
}

TEST(all_files_with_conversations_are_secret) {
    // SQLite keeps the old contents in the journal while it writes, on Windows, and all of them while it makes the file smaller.
    // A search that opened state.db-locks would let go of the locks on macOS.
    for (const std::string name : {"state.db", "state.db-wal", "state.db-shm", "state.db-journal", "state.db-locks"}) {
        CHECK_CASE(proteus::is_sensitive_secret_path("/home/me/.proteus/" + name), name);
    }
}

TEST(queries_of_scripts_stay_in_their_own_database) {
    const std::string ws = make_temp_dir("proteus_query_files");
    proteus::Store store;
    EXPECT_TRUE(store.open(ws + "/state.db").ok());
    proteus::QueryEngine engine(&store, "ses_a", ws);
    for (const std::string& text : {"ATTACH '" + ws + "/state.db' AS other", "/* */ attach database '" + ws + "/new.db' AS other", "VACUUM INTO '" + ws + "/new.db'",
                                   std::string("VACUUM"), std::string("DETACH main"), "SELECT 1; ATTACH '" + ws + "/new.db' AS other"}) {
        CHECK_CASE(!engine.execute_json(text).ok(), text);
    }
    EXPECT_TRUE(engine.execute_json("SELECT 1 AS one").ok() && !has_file(ws + "/new.db"));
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

TEST(upgrading_a_database_loses_nothing_when_the_disk_is_full) {
    if (skip_on_windows("a process can't be kept from writing there")) return;
    const std::string dir = make_temp_dir("proteus_upgrade_limits"), db = dir + "/old.db", copy = dir + "/state.db";
    EXPECT_EQ(sql(db, std::string(kOldTables) + kOldRows), std::string());
    const std::string old = all_rows(db);
    const auto start = [&]() {
        for (const char* ending : {"", "-wal", "-shm", "-journal"}) (void)unlink((copy + ending).c_str());
        write_file_str(copy, read_file_str(db));
    };
    const auto open_it = [&]() {
        proteus::Store store;
        return store.open(copy).ok();
    };
    start();
    EXPECT_TRUE(open_it());
    const std::string upgraded = all_rows(copy);
    EXPECT_TRUE(upgraded != old);
    for (const bool dies : {false, true}) {
        int before = 0, after = 0;
        for (size_t limit = 0; after < 3 && limit < 1000000; limit += 4096) {
            const std::string what = std::string(dies ? "killed" : "full") + " at " + std::to_string(limit) + ": ";
            start();
            (void)with_little_space(limit, dies, open_it);
            const std::string now = all_rows(copy);
            CHECK_CASE(now == old || now == upgraded, what + now);
            ++(now == old ? before : after);
            CHECK_CASE(open_it() && all_rows(copy) == upgraded, what + "the next start");
        }
        CHECK_CASE(before > 0 && after == 3, std::to_string(before) + " before, " + std::to_string(after) + " after");
    }
}

TEST(opening_waits_while_another_program_has_the_database) {
    const std::string db = make_temp_dir("proteus_busy") + "/state.db";
    {
        proteus::Store store;
        EXPECT_TRUE(store.open(db).ok() && store.create_session("/work", "p", "m", "Before", "", "ses_old").ok());
    }
    EXPECT_EQ(sql(db, "PRAGMA journal_mode = DELETE"), std::string("delete\n"));
    sqlite3* other = nullptr;
    EXPECT_TRUE(sqlite3_open(db.c_str(), &other) == SQLITE_OK && sqlite3_exec(other, "BEGIN EXCLUSIVE", nullptr, nullptr, nullptr) == SQLITE_OK);
    int told = 0;
    proteus::Store store;
    const auto opened = store.open(db, [&]() {
        ++told;
        EXPECT_TRUE(sqlite3_exec(other, "COMMIT", nullptr, nullptr, nullptr) == SQLITE_OK);
    });
    EXPECT_TRUE(opened.ok() && told == 1 && store.get_session("ses_old").ok());
    sqlite3_close(other);
}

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
