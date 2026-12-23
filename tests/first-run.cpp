// The first minutes with Proteus: which provider it takes, what it says without a key and about errors, and what
// words on the command line mean.
#include "mock_model.hpp"

#include "core/agent_loop.hpp"
#include "core/command_words.hpp"
#include "core/key_help.hpp"
#include "core/process_util.hpp"
#include "core/provider_choice.hpp"
#include "core/sessions.hpp"
#include "llm/error_text.hpp"
#include "llm/model_facts.hpp"
#include "llm/provider_auth.hpp"
#include "overlay/overlay.hpp"
#include "pack/pack.hpp"
#include "store/store.hpp"
#include "tui/help_view.hpp"
#include "tui/tui_app.hpp"

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <functional>
#include <memory>
#include <set>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

using proteus::KeyPlace;
using proteus::KeySource;
using proteus::ModelFlags;
using ApiKind = proteus::ProviderKind;
using KeyKind = proteus::KeySource::Kind;

// Every variable that can hold a key, and the folders with logins. They are empty until the end of the block.
struct NoKeys {
    std::string home = make_temp_dir("proteus_no_keys");
    WithEnv openai{"OPENAI_API_KEY", nullptr}, anthropic{"ANTHROPIC_API_KEY", nullptr}, gemini{"GEMINI_API_KEY", nullptr},
        google{"GOOGLE_API_KEY", nullptr}, bedrock{"AWS_BEARER_TOKEN_BEDROCK", nullptr}, copilot{"COPILOT_GITHUB_TOKEN", nullptr},
        aws_key{"AWS_ACCESS_KEY_ID", nullptr}, aws_secret{"AWS_SECRET_ACCESS_KEY", nullptr}, aws_profile{"AWS_PROFILE", nullptr},
        openai_url{"OPENAI_BASE_URL", nullptr}, anthropic_url{"ANTHROPIC_BASE_URL", nullptr}, gemini_url{"GOOGLE_GEMINI_BASE_URL", nullptr},
        xdg{"XDG_CONFIG_HOME", nullptr}, user_home{"HOME", home.c_str()}, profile{"USERPROFILE", home.c_str()};
};

// A user with this config.json, and a project with that one.
struct Setup {
    std::string root = make_temp_dir("proteus_setup");
    proteus::OverlayFS overlay{"", root + "/user", root + "/project"};
    proteus::Store store;

    explicit Setup(const std::string& user = "", const std::string& project = "") {
        proteus::ensure_dir_recursive(root + "/user");
        proteus::ensure_dir_recursive(root + "/project");
        if (!user.empty()) write_file_str(root + "/user/config.json", user);
        if (!project.empty()) write_file_str(root + "/project/config.json", project);
        (void)store.open(root + "/state.db");
    }
    void log_in_to_copilot() {
        (void)store.save_oauth_token(proteus::kCopilotOAuthStoreKey, R"({"access_token":"a","refresh_token":"SECRET"})", 0);
    }
    // What the user reads if the provider has no key. Without a name, nobody has named one.
    proteus::KeyHelp key_help(const std::string& named, const KeyPlace& place = {"linux", "bash"}) {
        proteus::AppConfig cfg = *overlay.load_config().value;
        const auto choice = proteus::choose_provider(cfg, overlay, {named, {}}, &store);
        const std::string provider = named.empty() ? cfg.default_provider : *proteus::find_provider(cfg, named).value;
        proteus::AgentConfig agent;
        proteus::use_provider(agent, provider, proteus::provider_settings(cfg, provider), &store);
        return proteus::key_help(agent, choice, cfg, &store, place);
    }
    // The provider that a new session gets, and why: "anthropic: ANTHROPIC_API_KEY is set, and openai has no key".
    std::string choice(const ModelFlags& flags = {}) {
        proteus::AppConfig cfg = *overlay.load_config().value;
        const auto choice = proteus::choose_provider(cfg, overlay, flags, &store);
        if (choice.provider.empty() != choice.why.empty()) return "half a choice";
        if (!choice.provider.empty() && choice.provider != cfg.default_provider) return "not the default: " + choice.provider;
        return cfg.default_provider + (choice.why.empty() ? "" : ": " + choice.why);
    }
};

struct ProgramRun {
    int code = -1;
    std::string out, err;
};

// Runs the finished program like a user whose settings are `config` (for config.json) and `env`. Nothing can leave
// this computer, because the proxy doesn't exist. Addresses on 127.0.0.1 don't use it.
ProgramRun run_program(const std::string& config, const std::string& env, const std::string& args,
                       const std::string& home = make_temp_dir("proteus_home"), const std::string& input = "",
                       const std::string& program = program_to_test()) {
    proteus::ensure_dir_recursive(home + "/.proteus");
    proteus::ensure_dir_recursive(home + "/work/.git");
    if (!config.empty()) write_file_str(home + "/.proteus/config.json", config);
    write_file_str(home + "/in.txt", input);
    const std::string cmd = "env -i PATH=\"$PATH\" HOME='" + home + "' HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 " +
                            env + " sh '" + program + "' " + args + " -C '" + home + "/work' >'" + home + "/out.txt' 2>'" +
                            home + "/err.txt' <'" + home + "/in.txt'";
    ProgramRun run;
    const int st = std::system(cmd.c_str());
    if (WIFEXITED(st)) run.code = WEXITSTATUS(st);
    run.out = read_file_str(home + "/out.txt");
    run.err = read_file_str(home + "/err.txt");
    return run;
}

bool contains(const std::string& text, const std::string& part) { return text.find(part) != std::string::npos; }

std::string claude_text(const std::string& text) {
    return sse_http(R"(data: {"type":"content_block_delta","delta":{"type":"text_delta","text":)" + json_quote(text) + "}}\n\n" +
                    R"(data: {"type":"message_delta","delta":{"stop_reason":"end_turn"}})" + "\n\n");
}

std::string gemini_text(const std::string& text) {
    return sse_http(R"(data: {"candidates":[{"content":{"parts":[{"text":)" + json_quote(text) + R"(}]},"finishReason":"STOP"}]})" +
                    "\n\n");
}

// The answer to a request that the provider refuses.
std::string refusal(const std::string& status, const std::string& body) {
    return "HTTP/1.1 " + status + "\r\nContent-Type: application/json\r\nContent-Length: " + std::to_string(body.size()) +
           "\r\nConnection: close\r\n\r\n" + body;
}

// An interface without a terminal: it gets a text and keys, and its screen is read as text.
struct Screen {
    proteus::tui::TuiApp app;

    explicit Screen(const proteus::tui::TuiContext& ctx) : app(ctx) {}
    void press(proteus::tui::KeyCode key, const std::string& text = "", uint8_t mods = 0) {
        proteus::tui::InputEvent ev;
        ev.kind = proteus::tui::InputEvent::Kind::Key;
        ev.key = key;
        ev.text = text;
        ev.mods = mods;
        (void)app.handle_event(ev);
    }
    void send(const std::string& text) {
        proteus::tui::InputEvent ev;
        ev.kind = proteus::tui::InputEvent::Kind::Paste;
        ev.text = text;
        (void)app.handle_event(ev);
        press(proteus::tui::KeyCode::Enter);
    }
    void click(int row) {
        proteus::tui::InputEvent ev;
        ev.kind = proteus::tui::InputEvent::Kind::Mouse;
        ev.mouse_kind = proteus::tui::MouseKind::Press;
        ev.mouse_button = 0;
        ev.mouse_x = 4;
        ev.mouse_y = row;
        (void)app.handle_event(ev);
    }
    std::string text(int columns = 100, int rows = 34) {
        proteus::tui::CellBuffer buf(columns, rows);
        app.render_frame(buf, columns, rows);
        std::string out;
        for (int y = 0; y < rows; ++y) out += buffer_row_text(buf, y) + "\n";
        return out;
    }
    size_t notices(const std::string& part) const {
        size_t n = 0;
        for (const auto& item : app.items()) n += contains(item.text, part);
        return n;
    }
    // Waits up to 30 seconds for something that happens in the background.
    template <typename Done>
    bool wait_until(Done done) {
        for (int i = 0; i < 1500; ++i) {
            app.handle_waiting_events_for_test();
            if (done()) return true;
            usleep(20000);
        }
        return false;
    }
};

TEST(first_provider_with_a_key) {
    const NoKeys none;
    const std::string openai_missing = ", and openai has no key";
    struct Case {
        const char* what;
        std::vector<std::pair<const char*, const char*>> env;
        std::string config;
        bool logged_in;
        std::string expected;
    };
    const Case cases[] = {
        {"no key at all", {}, "", false, "openai"},
        {"the default one has a key", {{"OPENAI_API_KEY", "k"}, {"ANTHROPIC_API_KEY", "k"}}, "", false, "openai"},
        {"only another one has a key", {{"ANTHROPIC_API_KEY", "k"}}, "", false, "anthropic: ANTHROPIC_API_KEY is set" + openai_missing},
        {"Google's other variable", {{"GOOGLE_API_KEY", "k"}}, "", false, "gemini: GOOGLE_API_KEY is set" + openai_missing},
        {"an empty variable", {{"ANTHROPIC_API_KEY", ""}, {"GEMINI_API_KEY", "k"}}, "", false, "gemini: GEMINI_API_KEY is set" + openai_missing},
        {"several, by name", {{"GEMINI_API_KEY", "k"}, {"ANTHROPIC_API_KEY", "k"}}, "", false, "anthropic: ANTHROPIC_API_KEY is set" + openai_missing},
        {"a login comes before the environment", {{"ANTHROPIC_API_KEY", "k"}}, "", true, "copilot: you are logged in" + openai_missing},
        {"so does a key in config.json", {{"ANTHROPIC_API_KEY", "k"}}, R"({"providers":{"gemini":{"api_key":"SECRET"}}})", false,
         "gemini: it has a key in config.json" + openai_missing},
        {"a key for Bedrock", {{"AWS_BEARER_TOKEN_BEDROCK", "k"}}, "", false, "bedrock-mantle: AWS_BEARER_TOKEN_BEDROCK is set" + openai_missing},
        {"AWS credentials that may be for anything", {{"AWS_ACCESS_KEY_ID", "k"}, {"AWS_SECRET_ACCESS_KEY", "k"}, {"AWS_PROFILE", "work"}}, "", false, "openai"},
        {"config.json names one without a key", {{"ANTHROPIC_API_KEY", "k"}}, R"({"default_provider":"gemini"})", false, "gemini"},
        {"config.json names the usual one", {{"ANTHROPIC_API_KEY", "k"}}, R"({"default_provider":"openai"})", false, "openai"},
        {"a header with a key of the user's own", {{"ANTHROPIC_API_KEY", "k"}}, R"({"providers":{"openai":{"headers":{"Authorization":"Bearer k"}}}})", false,
         "openai"},
        {"the default one has an address of its own", {{"ANTHROPIC_API_KEY", "k"}}, R"({"providers":{"openai":{"base_url":"http://127.0.0.1:1"}}})", false, "openai"},
        {"a server that may need no key", {}, R"({"providers":{"local":{"base_url":"http://127.0.0.1:1","model":"m"}}})", false,
         "local: it is in config.json" + openai_missing},
        {"a key that may be for other programs", {{"GEMINI_API_KEY", "k"}}, R"({"providers":{"local":{"base_url":"http://127.0.0.1:1","model":"m"}}})", false,
         "local: it is in config.json" + openai_missing},
        {"a server whose key is missing", {}, R"({"providers":{"far":{"base_url":"https://far.test/v1","api_key_env":"FAR_KEY"}}})", false, "openai"},
        {"a server whose key is there", {{"ANTHROPIC_API_KEY", "k"}, {"FAR_KEY", "k"}}, R"({"providers":{"far":{"base_url":"https://far.test/v1","api_key_env":"FAR_KEY"}}})", false,
         "far: FAR_KEY is set" + openai_missing},
        {"a key for another server", {{"ANTHROPIC_API_KEY", "k"}, {"ANTHROPIC_BASE_URL", "https://gateway.test"}}, "", false, "openai"},
        {"that and another key", {{"ANTHROPIC_API_KEY", "k"}, {"ANTHROPIC_BASE_URL", "https://gateway.test"}, {"GOOGLE_API_KEY", "k"}}, "", false,
         "gemini: GOOGLE_API_KEY is set" + openai_missing},
        {"the usual address in a variable", {{"ANTHROPIC_API_KEY", "k"}, {"ANTHROPIC_BASE_URL", "https://api.anthropic.com/v1"}}, "", false,
         "anthropic: ANTHROPIC_API_KEY is set" + openai_missing},
        {"another server that config.json names, too", {{"ANTHROPIC_API_KEY", "k"}, {"ANTHROPIC_BASE_URL", "https://gateway.test"}},
         R"({"providers":{"anthropic":{"base_url":"https://gateway.test"}}})", false, "anthropic: ANTHROPIC_API_KEY is set" + openai_missing},
        {"a header takes the place of that key", {{"ANTHROPIC_API_KEY", "k"}, {"ANTHROPIC_BASE_URL", "https://gateway.test"}},
         R"({"providers":{"anthropic":{"headers":{"x-api-key":"SECRET"}}}})", false, "anthropic: it has a key in config.json" + openai_missing},
    };
    for (const Case& c : cases) {
        std::vector<std::unique_ptr<WithEnv>> env;
        for (const auto& [name, value] : c.env) env.push_back(std::make_unique<WithEnv>(name, value));
        Setup setup(c.config);
        if (c.logged_in) setup.log_in_to_copilot();
        const std::string got = setup.choice();
        CHECK_CASE(got == c.expected, std::string(c.what) + ": " + got);
        CHECK_CASE(got.find("SECRET") == std::string::npos, std::string(c.what) + " shows the key");
    }
}

TEST(flags_and_projects_decide_about_the_provider) {
    const NoKeys none;
    const WithEnv key("ANTHROPIC_API_KEY", "k");
    const std::string chosen = "anthropic: ANTHROPIC_API_KEY is set, and openai has no key";

    // These flags are about the default provider.
    ModelFlags flags[4];
    flags[0].provider = "openai";
    flags[1].settings.api_key = "k";
    flags[2].settings.base_url = "http://127.0.0.1:1";
    flags[3].settings.api_mode = "chat";
    for (int i = 0; i < 4; ++i) CHECK_CASE(Setup().choice(flags[i]) == "openai", "flag " + std::to_string(i));
    ModelFlags model;
    model.settings.model = "claude-sonnet-5-6";
    EXPECT_EQ(Setup().choice(model), chosen);
    ModelFlags profile;
    profile.settings.aws_profile = "work";
    {
        const WithEnv no_key("ANTHROPIC_API_KEY", nullptr);
        EXPECT_EQ(Setup().choice(profile), "bedrock-mantle: it uses the AWS profile work, and openai has no key");
    }

    // A project has a say once it is trusted.
    const std::string project = R"({"default_provider":"mine","providers":{"mine":{"base_url":"http://127.0.0.1:1","api_key":"k"}}})";
    Setup trusted("", project), untrusted("", project);
    untrusted.overlay.withhold_project();
    EXPECT_EQ(trusted.choice(), "mine");
    EXPECT_EQ(untrusted.choice(), chosen);

    // Nobody knows if a file that isn't valid JSON names a provider, so Proteus doesn't take another one.
    const std::string broken = R"({"default_provider":"gemini",)";
    Setup broken_project("", broken), broken_untrusted("", broken);
    broken_untrusted.overlay.withhold_project();
    EXPECT_EQ(Setup(broken).choice(), "openai");
    EXPECT_EQ(broken_project.choice(), "openai");
    EXPECT_EQ(broken_untrusted.choice(), chosen);
    // The same goes for one that can't be read.
    Setup unreadable;
    EXPECT_EQ(unreadable.choice(), chosen);
    proteus::ensure_dir_recursive(unreadable.root + "/user/config.json");
    EXPECT_EQ(unreadable.choice(), "openai");
    if (proteus::get_platform_info().os_name != "windows" && geteuid() != 0) {
        Setup locked;
        (void)chmod((locked.root + "/user").c_str(), 0);
        const std::string got = locked.choice();
        (void)chmod((locked.root + "/user").c_str(), 0700);
        EXPECT_EQ(got, "openai");
    }

    // Neither the login of another program nor its name is reason enough to use it.
    const WithEnv no_key("ANTHROPIC_API_KEY", nullptr);
    Setup other;
    proteus::ensure_dir_recursive(none.home + "/.config/github-copilot");
    write_file_str(none.home + "/.config/github-copilot/apps.json", R"({"github.com:x":{"oauth_token":"SECRET"}})");
    EXPECT_EQ(other.choice(), "openai");
    const auto source = proteus::find_key_source("copilot", proteus::provider_entry(*other.overlay.load_config().value, "copilot"), &other.store);
    EXPECT_TRUE(source.kind == KeySource::Kind::OtherProgram && source.from == "COPILOT_GITHUB_TOKEN");
}

TEST(last_choice_says_if_it_names_a_provider) {
    const NoKeys none;
    const Setup setup;
    proteus::Store store;
    EXPECT_TRUE(store.open(setup.root + "/choices.db").ok());
    const auto named = [&](const ModelFlags& flags = {}) {
        proteus::AppConfig cfg = *setup.overlay.load_config().value;
        return proteus::use_last_choice(store, setup.overlay, cfg, flags);
    };
    EXPECT_TRUE(!named());
    EXPECT_TRUE(proteus::remember_choice(store, setup.overlay, {.effort = "high"}));
    EXPECT_TRUE(!named());
    EXPECT_TRUE(proteus::remember_choice(store, setup.overlay, {.provider = "openai"}));  // also if it is the usual one
    EXPECT_TRUE(named());
    ModelFlags flags;
    flags.settings.model = "mock";
    EXPECT_TRUE(!named(flags));
}

TEST(the_last_effort_is_for_the_provider_that_is_used) {
    const NoKeys none;
    const WithEnv key("ANTHROPIC_API_KEY", "k");
    const Setup setup;
    AgentRig rig("proteus_last_effort", "");
    const proteus::AppConfig usual = *setup.overlay.load_config().value;
    const std::string model = proteus::provider_entry(usual, "anthropic").model;
    EXPECT_TRUE(proteus::remember_choice(rig.store, setup.overlay, {.effort = "high"}));

    const auto start = [&](const ModelFlags& flags, bool has_user = true) {
        proteus::AppConfig cfg = usual;
        const auto choice = proteus::choose_defaults(cfg, setup.overlay, flags, rig.store, has_user);
        const auto settings = proteus::provider_settings(cfg, cfg.default_provider, flags.settings);
        return (choice.provider.empty() ? "" : "chosen: ") + cfg.default_provider + "/" + settings.model + " " + settings.effort;
    };
    EXPECT_EQ(start({}), "chosen: anthropic/" + model + " high");
    ModelFlags other_model, other_effort;
    other_model.settings.model = "mock";
    other_effort.settings.effort = "low";
    EXPECT_EQ(start(other_model), "chosen: anthropic/mock high");
    EXPECT_EQ(start(other_effort), "chosen: anthropic/" + model + " low");
    EXPECT_EQ(start({}, false), "chosen: anthropic/" + model + " ");  // a script

    // A session of 0.8.0 gets it, too. That version saved no effort.
    EXPECT_TRUE(rig.store.create_session(rig.ws, "anthropic", "mock", "Old", "", "ses_old").ok());
    EXPECT_TRUE(rig.store.append_message("ses_old", "user", R"({"text":"Hi"})").ok());
    proteus::use_provider(rig.cfg, "anthropic", proteus::provider_settings(usual, "anthropic"), &rig.store);
    auto agent = rig.agent();
    proteus::tui::TuiContext ctx;
    ctx.agent = agent.get();
    ctx.overlay = &setup.overlay;
    ctx.store = &rig.store;
    ctx.permissions = &rig.perms;
    Screen screen(ctx);
    screen.app.resume_session("ses_old");
    EXPECT_EQ(agent->session_id(), "ses_old");
    EXPECT_EQ(agent->config().reasoning_effort, "high");

    // A provider that somebody has picked stays the one.
    EXPECT_TRUE(proteus::remember_choice(rig.store, setup.overlay, {.provider = "gemini"}));
    EXPECT_EQ(start({}), "gemini/" + proteus::provider_entry(usual, "gemini").model + " high");
    // A script doesn't take it, and no other one either.
    EXPECT_EQ(start({}, false), "openai/" + proteus::provider_entry(usual, "openai").model + " ");
    EXPECT_EQ(start(other_model, false), "chosen: anthropic/mock ");
    EXPECT_TRUE(proteus::remember_choice(rig.store, setup.overlay, {.provider = "anthropic", .model = "mock"}));
    EXPECT_EQ(start({}, false), "chosen: anthropic/" + model + " ");
}

TEST(a_script_goes_to_no_provider_that_the_user_has_turned_away_from) {
    if (skip_on_windows("needs a POSIX shell to start the program")) return;
    ScriptedServer server([](const std::string&, const std::string&) { return chat_text("no"); });
    const std::string url = R"({"base_url":")" + server.url() + "\"}", home = make_temp_dir("proteus_home");
    const std::string config = R"({"providers":{"anthropic":)" + url + R"(,"gemini":)" + url + R"(,"mine":)" + url + "}}";
    proteus::ensure_dir_recursive(home + "/.proteus");
    write_file_str(home + "/.proteus/config.json", config);
    const proteus::OverlayFS overlay("", home + "/.proteus", "");
    for (const std::string picked : {"gemini", "mine"}) {
        proteus::Store store;
        EXPECT_TRUE(store.open(home + "/.proteus/state.db").ok() && proteus::remember_choice(store, overlay, {.provider = picked}));
        store.close();
        for (const char* args : {"--print hi", "--chat", "watch --every 50ms --max-triggers 1 --prompt hi"}) {
            const bool watch = std::string(args).starts_with("watch");
            const auto run = run_program("", "ANTHROPIC_API_KEY=SECRET GEMINI_API_KEY=SECRET", std::string(args) + " --no-mcp", home, watch ? "" : "hi\n");
            CHECK_CASE(run.code == 1 && contains(run.err, "openai has no key: OPENAI_API_KEY isn't set.\n\nYou have picked " + picked +
                                                              " in the TUI, but that doesn't count here. Name it:\n     --provider " + picked + "\n\n"),
                       picked + ", " + args + ": " + std::to_string(run.code) + " " + run.out + run.err);
            CHECK_CASE(contains(run.err, "Name another provider, which has a key:\n     --provider anthropic\n"), run.err);
        }
    }
    EXPECT_EQ(server.count(), 0u);
}

TEST(banner_says_where_the_key_comes_from) {
    const NoKeys none;
    const WithEnv key("ANTHROPIC_API_KEY", "SECRET");
    const Setup setup;
    const proteus::AppConfig cfg = *setup.overlay.load_config().value;
    const proteus::ProviderChoice choice{"anthropic", "ANTHROPIC_API_KEY is set, and openai has no key"};

    ModelFlags flags;
    flags.settings.api_key = "SECRET";
    ModelFlags with_header;
    with_header.settings.headers = {{"Authorization", "Bearer SECRET"}};
    proteus::AgentConfig from_flag, from_header, from_variable;
    proteus::use_provider(from_flag, "openai", proteus::provider_settings(cfg, "openai", flags.settings));
    proteus::use_provider(from_header, "openai", proteus::provider_settings(cfg, "openai", with_header.settings));
    proteus::use_provider(from_variable, "anthropic", proteus::provider_settings(cfg, "anthropic"));
    EXPECT_EQ(proteus::provider_note({}, from_flag), "Key from --api-key");
    EXPECT_EQ(proteus::provider_note({}, from_header), "Key from --header");
    EXPECT_EQ(proteus::provider_note({}, from_variable), "Key from ANTHROPIC_API_KEY");
    EXPECT_EQ(proteus::provider_note(choice, from_variable), "Chosen because ANTHROPIC_API_KEY is set, and openai has no key");
    EXPECT_EQ(proteus::provider_note(choice, from_flag), "Key from --api-key");  // the user has changed the provider

    for (const bool chosen : {false, true}) {
        AgentRig rig("proteus_banner", "");
        proteus::use_provider(rig.cfg, "anthropic", proteus::provider_settings(cfg, "anthropic"));
        auto agent = rig.agent();
        proteus::tui::TuiContext ctx;
        ctx.agent = agent.get();
        ctx.overlay = &rig.overlay;
        if (chosen) ctx.choice = choice;
        proteus::tui::TuiApp app(ctx);
        proteus::tui::CellBuffer buf(110, 30);
        app.render_frame(buf, 110, 30);
        EXPECT_TRUE(buffer_contains(buf, "anthropic/claude-opus-5-6"));
        EXPECT_TRUE(buffer_contains(buf, proteus::provider_note(ctx.choice, rig.cfg)));
        EXPECT_TRUE(!buffer_contains(buf, "SECRET"));

        // A notice takes the place of the welcome screen. The reason for the choice stays, once.
        for (const char* notice : {"The first notice.", "Another one."}) app.add_notice(notice);
        app.render_frame(buf, 110, 30);
        EXPECT_TRUE(buffer_contains(buf, "The first notice.") && !buffer_contains(buf, "universal APE agent harness"));
        size_t reasons = 0;
        for (const auto& item : app.items()) reasons += item.text == proteus::choice_notice(choice);
        EXPECT_EQ(reasons, chosen ? 1u : 0u);
    }
}

TEST(program_takes_the_provider_with_a_key) {
    if (skip_on_windows("needs a POSIX shell to start the program")) return;
    const std::string line = "proteus: Using anthropic, because ANTHROPIC_API_KEY is set, and openai has no key.\n";
    ScriptedServer server([](const std::string& head, const std::string&) -> std::string {
        if (contains(head, "GET /v1/models")) {
            return "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"data\":[{\"id\":\"claude-mock\"}]}";
        }
        if (contains(head, "POST /v1/messages")) return claude_text("from Claude");
        return contains(head, "GenerateContent") ? gemini_text("from Gemini") : chat_text("from OpenAI");
    });
    const std::string config = R"({"providers":{"anthropic":{"base_url":")" + server.url() + R"("},"gemini":{"base_url":")" + server.url() +
                               R"("},"openai":{"base_url":")" + server.url() + R"("}}})";
    // With an address of its own, openai may need no key. So the first runs leave that out.
    const std::string without_openai = R"({"providers":{"anthropic":{"base_url":")" + server.url() + R"("},"gemini":{"base_url":")" +
                                       server.url() + R"("}}})";

    const auto print = run_program(without_openai, "ANTHROPIC_API_KEY=SECRET", "--no-mcp --print hi");
    CHECK_CASE(print.code == 0 && print.out == "from Claude\n" && print.err == line, "--print: " + print.out + print.err);
    const auto usual = run_program(config, "ANTHROPIC_API_KEY=SECRET OPENAI_API_KEY=SECRET", "--no-mcp --print hi");
    CHECK_CASE(usual.code == 0 && usual.out == "from OpenAI\n" && usual.err.empty(), "with both keys: " + usual.out + usual.err);
    const auto models = run_program(without_openai, "ANTHROPIC_API_KEY=SECRET", "models");
    CHECK_CASE(models.code == 0 && contains(models.out, "== anthropic (1 model(s)) ==") && models.err == line, "models: " + models.out + models.err);
    const auto info = run_program(without_openai, "ANTHROPIC_API_KEY=SECRET", "--info");
    CHECK_CASE(contains(info.out, "Without a choice of yours: anthropic, because ANTHROPIC_API_KEY is set, and openai has no key"), "--info: " + info.out);

    // A saved session goes on with its own provider, and nobody has chosen that now.
    const std::string home = make_temp_dir("proteus_home");
    const std::string keys = "ANTHROPIC_API_KEY=SECRET GEMINI_API_KEY=SECRET";
    const auto first = run_program(without_openai, keys, "--no-mcp --session-id s1 --provider gemini --print hi", home);
    const auto second = run_program("", keys, "--no-mcp --session-id s1 --print again", home);
    CHECK_CASE(first.out == "from Gemini\n" && first.err.empty(), "named: " + first.out + first.err);
    CHECK_CASE(second.out == "from Gemini\n" && second.err.empty(), "saved session: " + second.out + second.err);
    for (const auto* run : {&print, &usual, &models, &info, &first, &second}) {
        CHECK_CASE(!contains(run->out + run->err, "SECRET"), "shows a key: " + run->out + run->err);
    }
}

TEST(steps_to_a_key_fit_the_system_and_shell) {
    const NoKeys none;
    Setup setup;
    const struct {
        KeyPlace place;
        std::string command;
        bool lasts = true;  // the key is there in a new terminal, too
        bool own_language = false;
    } cases[] = {
        {{"windows", ""}, R"(setx ANTHROPIC_API_KEY "your key")"},
        {{"windows", "bash"}, R"(setx ANTHROPIC_API_KEY "your key")"},  // Git Bash
        {{"macos", "zsh"}, R"(echo 'export ANTHROPIC_API_KEY="your key"' >> ~/.zshrc)"},
        {{"macos", "bash"}, R"(echo 'export ANTHROPIC_API_KEY="your key"' >> ~/.bash_profile)"},
        {{"linux", "bash"}, R"(echo 'export ANTHROPIC_API_KEY="your key"' >> ~/.bashrc)"},
        {{"linux", "zsh"}, R"(echo 'export ANTHROPIC_API_KEY="your key"' >> ~/.zshrc)"},
        {{"linux", "fish"}, R"(set -Ux ANTHROPIC_API_KEY "your key")", true, true},
        {{"linux", "dash"}, R"(export ANTHROPIC_API_KEY="your key")", false},
        {{"linux", ""}, R"(export ANTHROPIC_API_KEY="your key")", false},  // in a container, for example
        {{"freebsd", "tcsh"}, R"(setenv ANTHROPIC_API_KEY "your key")", false, true},
        {{"macos", "nu"}, R"($env.ANTHROPIC_API_KEY = "your key")", false, true},
        {{"linux", "pwsh"}, R"($env:ANTHROPIC_API_KEY = "your key")", false, true},
    };
    for (const auto& c : cases) {
        const std::string command = " it under the name in front of the page" + (c.own_language ? ", in " + c.place.shell : "") + ":\n     " + c.command + "\n";
        for (const bool in_tui : {false, true}) {
            KeyPlace place = c.place;
            place.in_tui = in_tui;
            const auto help = setup.key_help("", place);
            const std::string expected = c.lasts  ? "  2. Save" + command + "  3. Open a new terminal and start Proteus again.\n\n"
                                         : in_tui ? "  2. Leave with Ctrl+C twice.\n  3. Set" + command +
                                                        "  4. Start Proteus again in the same terminal.\n"
                                                        "  5. To keep the key, put that line into your shell's start file.\n\n"
                                                  : "  2. Set" + command +
                                                        "  3. Start Proteus again in the same terminal.\n"
                                                        "  4. To keep the key, put that line into your shell's start file.\n\n";
            CHECK_CASE(contains(steps_text(help), expected), c.place.system + ", " + c.place.shell + ": " + steps_text(help));
            // What is to be copied is marked, and nothing else.
            for (const auto& line : help.steps) CHECK_CASE(line.to_copy == line.text.starts_with("     "), line.text);
        }
    }
    const WithEnv shell("SHELL", "/usr/local/bin/fish");
    EXPECT_EQ(proteus::this_key_place(true).shell, "fish");
    EXPECT_EQ(proteus::this_key_place(true).system, proteus::get_platform_info().os_name);
}

TEST(without_a_key_every_way_to_one_is_named) {
    const NoKeys none;
    const std::string pages[] = {"https://platform.claude.com/keys/api-keys", "https://aistudio.google.com/api-keys", "https://platform.openai.com/api-keys"};
    const KeyPlace tui{"linux", "bash", true};
    const std::string proxied = R"({"providers":{"work":{"base_url":"https://api.openai.com/v1","api_key_env":"WORK_KEY"},)"
                                R"("bare":{"base_url":"https://api.openai.com/v1"},"mine":{"base_url":"http://127.0.0.1:1"},)"
                                R"("far":{"base_url":"https://far.test/v1","api_key_env":"FAR_KEY"}}})";
    {
        // Nobody has named a provider: all ways, and the shortest one first.
        Setup setup;
        for (const bool in_tui : {false, true}) {
            const auto help = setup.key_help("", {"linux", "bash", in_tui});
            const std::string steps = steps_text(help);
            EXPECT_EQ(help.missing, "No provider has a key yet.");
            for (const auto& page : pages) CHECK_CASE(contains(steps, page), page);
            for (const char* part : {"     proteus auth copilot", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "OPENAI_API_KEY", "Open a new terminal"}) {
                CHECK_CASE(contains(steps, part), part);
            }
            EXPECT_EQ(contains(steps, "Ctrl+C"), in_tui);
            EXPECT_TRUE(!contains(steps, "provider copilot"));
        }
        proteus::ensure_dir_recursive(none.home + "/.config/github-copilot");
        write_file_str(none.home + "/.config/github-copilot/apps.json", R"({"github.com:x":{"oauth_token":"SECRET"}})");
        for (const bool in_tui : {false, true}) {
            const auto help = setup.key_help("", {"linux", "bash", in_tui});
            CHECK_CASE(help.steps.size() > 2 && contains(help.steps[0].text, "Another program") &&
                           help.steps[1].text == (in_tui ? "     /provider copilot" : "     --provider copilot"),
                       steps_text(help));
            EXPECT_TRUE(contains(steps_text(help), "     proteus auth copilot") && !contains(steps_text(help), "SECRET"));
        }
        std::remove((none.home + "/.config/github-copilot/apps.json").c_str());
    }
    {
        // Somebody has named one: only its own steps, and the providers that have a key.
        const WithEnv key("ANTHROPIC_API_KEY", "SECRET");
        Setup setup(proxied);
        setup.log_in_to_copilot();
        const struct {
            const char* provider;
            const char* missing;
            const char* variable;
            const std::string& page;
        } cases[] = {
            {"openai", "openai has no key: OPENAI_API_KEY isn't set.", "OPENAI_API_KEY", pages[2]},
            {"gemini", "gemini has no key: GEMINI_API_KEY isn't set.", "GEMINI_API_KEY", pages[1]},
            {"work", "work has no key: WORK_KEY isn't set.", "WORK_KEY", pages[2]},
            {"bare", "bare has no key, and config.json names no variable for it.", "OPENAI_API_KEY", pages[2]},
        };
        for (const auto& c : cases) {
            const auto help = setup.key_help(c.provider, tui);
            const std::string steps = steps_text(help);
            CHECK_CASE(help.missing == c.missing, help.missing);
            CHECK_CASE(contains(steps, std::string("export ") + c.variable + "="), std::string(c.provider) + ": " + steps);
            for (const auto& page : pages) CHECK_CASE(contains(steps, page) == (page == c.page), std::string(c.provider) + ": " + page);
            CHECK_CASE(contains(steps, "     /provider anthropic\n     /provider copilot\n"), std::string(c.provider) + ": " + steps);
            CHECK_CASE(contains(steps, "\"api_key_env\": \"OPENAI_API_KEY\"") == (c.provider == std::string("bare")), steps);
            CHECK_CASE(!contains(steps, "SECRET"), "shows a key");
        }
        // Nothing is missing, or only a request can tell.
        for (const char* provider : {"anthropic", "copilot", "bedrock-mantle", "mine", "far"}) {
            CHECK_CASE(setup.key_help(provider).missing.empty() && setup.key_help(provider).steps.empty(), provider);
        }
        const std::string for_models = steps_text(setup.key_help("openai", {"linux", "bash", false, "proteus models "}));
        CHECK_CASE(contains(for_models, "     proteus models anthropic\n     proteus models copilot\n") && !contains(for_models, "--provider"), for_models);
    }
    {
        // The key may be for a server that Proteus knows nothing about.
        const WithEnv key("ANTHROPIC_API_KEY", "SECRET"), address("ANTHROPIC_BASE_URL", "https://user:SECRET@gateway.test");
        for (const bool in_tui : {false, true}) {
            for (const char* named : {"", "openai"}) {
                const std::string steps = steps_text(Setup().key_help(named, {"linux", "bash", in_tui}));
                CHECK_CASE(contains(steps, "ANTHROPIC_API_KEY is probably for the server in ANTHROPIC_BASE_URL.") &&
                               contains(steps, ":\n     --provider anthropic --base-url <address>\n") && !contains(steps, "which has a key") && !contains(steps, "SECRET"),
                           steps);
                EXPECT_EQ(contains(steps, "leave with Ctrl+C twice and add:"), in_tui);
            }
        }
    }
    {
        Setup setup;
        const auto help = setup.key_help("copilot", tui);
        EXPECT_EQ(help.missing, "copilot has no login.");
        EXPECT_TRUE(contains(steps_text(help), "     proteus auth copilot") && contains(steps_text(help), "COPILOT_GITHUB_TOKEN"));

        // The login comes from another terminal while Proteus runs. The agent doesn't know that yet.
        proteus::AppConfig cfg = *setup.overlay.load_config().value;
        const auto choice = proteus::choose_provider(cfg, setup.overlay, {}, &setup.store);
        proteus::AgentConfig copilot, openai;
        proteus::use_provider(copilot, "copilot", proteus::provider_settings(cfg, "copilot"), &setup.store);
        proteus::use_provider(openai, "openai", proteus::provider_settings(cfg, "openai"), &setup.store);
        setup.log_in_to_copilot();
        EXPECT_TRUE(proteus::key_help(copilot, choice, cfg, &setup.store, tui).missing.empty());
        const auto now = proteus::key_help(openai, choice, cfg, &setup.store, tui);
        EXPECT_EQ(now.missing, "openai has no key: OPENAI_API_KEY isn't set.");
        CHECK_CASE(now.steps.size() > 1 && now.steps[1].text == "     /provider copilot", steps_text(now));
    }
}

TEST(welcome_screen_shows_the_steps_to_a_key) {
    const NoKeys none;
    const WithEnv shell("SHELL", "/bin/zsh");
    ScriptedServer server({chat_text("It works.")});
    Setup setup(R"({"providers":{"local":{"base_url":")" + server.url() + R"(","model":"mock"}}})");
    proteus::AppConfig cfg = *setup.overlay.load_config().value;
    AgentRig rig("proteus_no_key", "");
    rig.cfg.api_key.clear();
    proteus::use_provider(rig.cfg, "openai", proteus::provider_settings(cfg, "openai"), &setup.store);
    auto agent = rig.agent();
    proteus::tui::TuiContext ctx;
    ctx.agent = agent.get();
    ctx.overlay = &setup.overlay;
    ctx.store = &setup.store;
    ctx.permissions = &rig.perms;
    ctx.choice.no_key = true;
    Screen screen(ctx);

    const auto help_here = [&] { return proteus::key_help(rig.cfg, ctx.choice, cfg, &setup.store, proteus::this_key_place(true)); };
    const auto has_room = [](Screen& at, const proteus::KeyHelp& steps) {
        EXPECT_TRUE(!steps.missing.empty());
        for (const auto& [columns, rows] : {std::pair{110, 34}, {80, 24}}) {
            const std::string shown = at.text(columns, rows);
            CHECK_CASE(contains(shown, steps.missing) && contains(shown, "Ask Proteus"), shown);
            for (const auto& line : steps.steps) CHECK_CASE(contains(shown, line.text), std::to_string(columns) + " columns, no \"" + line.text + "\":\n" + shown);
        }
    };
    const auto help = help_here();
    has_room(screen, help);
    {
        const WithEnv other_shell("SHELL", "/bin/dash");  // has the most steps, but on Windows all shells have the same
        Screen other(ctx);
        EXPECT_TRUE(proteus::process_is_windows_host() || help_here().steps.size() > help.steps.size());
        has_room(other, help_here());
    }
    // Where the steps have no room, the screen says so.
    const std::string small = screen.text(60, 14);
    CHECK_CASE(contains(small, help.missing) && contains(small, "larger window"), small);

    // A prompt stays in the composer, and nothing is sent.
    screen.send("THE PROMPT");
    CHECK_CASE(screen.app.composer_text() == "THE PROMPT" && screen.app.items().empty() && contains(screen.text(), "Not sent"), screen.text());

    // Without the welcome screen, the steps are a part of the conversation, but not again and again.
    screen.app.add_notice("Something else.");
    EXPECT_EQ(screen.app.items().size(), 3u);
    EXPECT_EQ(screen.notices(help.missing), 1u);
    for (int i = 0; i < 2; ++i) screen.press(proteus::tui::KeyCode::Enter);
    EXPECT_EQ(screen.notices(help.missing), 2u);
    EXPECT_EQ(screen.app.items().back().text, steps_text(help));

    // The next provider has steps of its own, and one that needs no key gets the prompt.
    for (int i = 0; i < 10; ++i) screen.press(proteus::tui::KeyCode::Backspace);
    screen.send("/provider gemini");
    EXPECT_EQ(screen.notices("gemini has no key: GEMINI_API_KEY isn't set."), 1u);
    EXPECT_EQ(screen.notices(help.missing), 2u);
    screen.send("/provider local");
    screen.send("THE PROMPT");
    EXPECT_TRUE(screen.app.composer_text().empty());
    EXPECT_TRUE(screen.wait_until([&] { return screen.notices("It works.") == 1; }));
    EXPECT_EQ(screen.notices("has no key"), 1u);
}

TEST(a_prompt_from_the_command_line_comes_with_the_choice) {
    const NoKeys none;
    ScriptedServer server({chat_text("It works.")});
    Setup setup(R"({"providers":{"local":{"base_url":")" + server.url() + R"(","model":"mock"}}})");
    proteus::AppConfig cfg = *setup.overlay.load_config().value;
    AgentRig rig("proteus_prompt_and_choice", "");
    proteus::tui::TuiContext ctx;
    ctx.choice = proteus::choose_provider(cfg, setup.overlay, {}, &setup.store);
    rig.cfg.api_key.clear();
    proteus::use_provider(rig.cfg, cfg.default_provider, proteus::provider_settings(cfg, cfg.default_provider), &setup.store);
    auto agent = rig.agent();
    ctx.agent = agent.get();
    ctx.overlay = &setup.overlay;
    ctx.store = &setup.store;
    ctx.permissions = &rig.perms;
    Screen screen(ctx);

    screen.app.set_initial_prompt("THE PROMPT");
    screen.app.send_initial_prompt_for_test();
    EXPECT_TRUE(screen.wait_until([&] { return screen.notices("It works.") == 1; }));
    const auto& items = screen.app.items();
    CHECK_CASE(items.size() == 3 && items[0].text == "Using local, because it is in config.json, and openai has no key." && items[1].text == "THE PROMPT",
               screen.text());
}

TEST(a_prompt_from_the_command_line_is_never_a_command) {
    const NoKeys none;
    for (const std::string prompt : {"!touch ran", "/exit", "/etc/hosts is broken"}) {
        ScriptedServer server({chat_text("It works.")});
        Setup setup(R"({"providers":{"local":{"base_url":")" + server.url() + R"(","model":"mock"}}})");
        const proteus::AppConfig cfg = *setup.overlay.load_config().value;
        AgentRig rig("proteus_prompt_stays", "");
        rig.cfg.api_key.clear();
        proteus::use_provider(rig.cfg, "openai", proteus::provider_settings(cfg, "openai"), &setup.store);
        auto agent = rig.agent();
        proteus::tui::TuiContext ctx;
        ctx.agent = agent.get();
        ctx.overlay = &setup.overlay;
        ctx.store = &setup.store;
        ctx.permissions = &rig.perms;
        Screen screen(ctx);

        // Without a key, it waits in the composer, however often somebody presses Enter.
        screen.app.set_initial_prompt(prompt);
        screen.app.send_initial_prompt_for_test();
        for (int i = 0; i < 3; ++i) {
            CHECK_CASE(proteus::trim(screen.app.composer_text()) == prompt && screen.app.items().empty() && contains(screen.text(), "Not sent"),
                       prompt + " after " + std::to_string(i) + " times Enter:\n" + screen.text());
            screen.press(proteus::tui::KeyCode::Enter);
        }
        EXPECT_TRUE(access((rig.ws + "/ran").c_str(), F_OK) != 0);

        // With one, the model gets what was written.
        agent->set_provider("local", proteus::provider_settings(cfg, "local"));
        screen.press(proteus::tui::KeyCode::Enter);
        EXPECT_TRUE(screen.wait_until([&] { return screen.notices("It works.") == 1; }));
        CHECK_CASE(contains(server.body(0), json_quote(prompt)), server.body(0));
    }
}

TEST(nothing_is_sent_without_a_key) {
    // Every request to a provider has to pass this proxy.
    ScriptedServer proxy([](const std::string&, const std::string&) -> std::string { return "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"; });
    {
        const NoKeys none;
        const WithEnv through("HTTPS_PROXY", proxy.url().c_str());
        Setup setup;
        const proteus::HttpClient http;
        const auto models = proteus::fetch_provider_models(http, &setup.store, "anthropic", proteus::provider_entry(*setup.overlay.load_config().value, "anthropic"), false);
        EXPECT_TRUE(!models.ok() && contains(models.error->message, "anthropic has no key: ANTHROPIC_API_KEY isn't set."));

        ScriptedServer server({chat_text("sent")});
        AgentRig rig("proteus_refused", server.url());
        rig.cfg.api_key.clear();
        rig.cfg.provider_name = "openai";
        rig.cfg.key_source = {KeySource::Kind::Missing, "OPENAI_API_KEY"};
        const auto res = rig.agent()->run_turn("hi", {});
        EXPECT_TRUE(!res.ok() && contains(res.error->message, "openai has no key: OPENAI_API_KEY isn't set."));
        EXPECT_EQ(server.count(), 0u);
        EXPECT_EQ(proxy.count(), 0u);
    }
    if (skip_on_windows("needs a POSIX shell to start the program")) return;
    const std::string env = "SHELL=/bin/zsh HTTPS_PROXY=" + proxy.url() + " HTTP_PROXY=" + proxy.url();
    for (const char* args : {"--print hi", "--output-format jsonl --print hi", "--chat", "watch --every 1s --prompt hi", "models"}) {
        const auto run = run_program("", env, args);
        const std::string last = R"("is_error":true,"exit_code":1,"session_id":)", why = R"("error":"No provider has a key yet.\n)";
        const bool said = contains(args, "jsonl") ? contains(run.out, last) && contains(run.out, why) : run.out.empty();
        CHECK_CASE(run.code == 1 && said, std::string(args) + ": " + std::to_string(run.code) + " " + run.out);
        for (const char* part : {"Error: No provider has a key yet.\n", "\n     proteus auth copilot\n", ">> ~/.zshrc\n"}) {
            CHECK_CASE(contains(run.err, part), std::string(args) + ", no \"" + part + "\": " + run.err);
        }
    }
    const std::pair<const char*, const char*> named[] = {{"--provider gemini --print hi", "\n     --provider anthropic\n"}, {"models gemini", "\n     proteus models anthropic\n"}};
    for (const auto& [args, other] : named) {
        const auto run = run_program("", env + " ANTHROPIC_API_KEY=SECRET", args);
        CHECK_CASE(run.code == 1 && run.out.empty() && run.err.starts_with("Error: gemini has no key: GEMINI_API_KEY isn't set.\n") &&
                       contains(run.err, other) && !contains(run.err, "SECRET"),
                   std::string(args) + ": " + run.err);
    }
    EXPECT_EQ(proxy.count(), 0u);

    // A server that may need no key starts without a word.
    ScriptedServer local([](const std::string&, const std::string&) { return chat_text("from here"); });
    const auto run = run_program("", env, "--no-mcp --base-url " + local.url() + "/v1 --model m --print hi");
    CHECK_CASE(run.code == 0 && run.out == "from here\n" && run.err.empty(), "own server: " + run.out + run.err);
}

TEST(errors_say_what_is_wrong_and_what_to_do) {
    const auto to = [](const char* provider, ApiKind api, const KeySource& key, const std::string& base_url = "") {
        proteus::RefusedRequest request;
        request.provider = provider;
        request.api = api;
        request.base_url = base_url;
        request.url = base_url + "/chat/completions";
        request.key = key;
        request.has_key = key.kind != KeyKind::Unknown;
        return request;
    };
    const auto claude = to("anthropic", ApiKind::Anthropic, {KeyKind::Environment, "ANTHROPIC_API_KEY"});
    const auto openai = to("openai", ApiKind::OpenAIResponses, {KeyKind::Settings, "config.json"});
    const auto gemini = to("gemini", ApiKind::Gemini, {KeyKind::Environment, "GEMINI_API_KEY"});
    const auto far = to("far", ApiKind::OpenAIChat, {KeyKind::Environment, "FAR_KEY"}, "https://far.test/v2");
    const auto far_without = to("far", ApiKind::OpenAIChat, {KeyKind::Unknown, "FAR_KEY"}, "https://far.test/v2");
    const auto local = to("local", ApiKind::OpenAIChat, {}, "http://127.0.0.1:1");
    auto unnamed = to("openai", ApiKind::OpenAIChat, {});
    unnamed.has_key = true;
    auto copilot = to("copilot", ApiKind::OpenAIChat, {KeyKind::Login, ""});
    copilot.auth = proteus::ProviderAuthKind::GitHubCopilot;
    auto aws = to("bedrock-mantle", ApiKind::OpenAIResponses, {KeyKind::Unknown, "AWS_BEARER_TOKEN_BEDROCK"});
    aws.auth = proteus::ProviderAuthKind::AwsSigV4;
    auto aws_work = aws;
    aws_work.key = {KeyKind::AwsProfile, "work"};
    const NoKeys none;
    const std::string other_model = " Try again later, or use another model (--model or /model).";
    const std::string other_provider = " or use another provider (--provider or /provider).";

    const struct {
        const char* what;
        const proteus::RefusedRequest& request;
        int status;
        std::string body, expected;
    } cases[] = {
        {"a wrong key", claude, 401, R"({"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}})",
         "The provider \"anthropic\" doesn't accept the key from ANTHROPIC_API_KEY; check it, or create a new one at "
         "https://platform.claude.com/keys/api-keys, and start Proteus again."},
        {"a wrong key in config.json", openai, 401, R"({"error":{"message":"Incorrect API key provided","code":"invalid_api_key"}})",
         "The provider \"openai\" doesn't accept the key from config.json; check it, or create a new one at "
         "https://platform.openai.com/api-keys, and start Proteus again."},
        {"Google says it with another status", gemini, 400,
         R"({"error":{"code":400,"message":"Please pass another one.","status":"INVALID_ARGUMENT","details":[{"reason":"API_KEY_INVALID"}]}})",
         "The provider \"gemini\" doesn't accept the key from GEMINI_API_KEY; check it, or create a new one at "
         "https://aistudio.google.com/api-keys, and start Proteus again."},
        {"Google has blocked the key", gemini, 403,
         R"({"error":{"code":403,"message":"Your API key was reported as leaked. Please use another API key.","status":"PERMISSION_DENIED"}})",
         "The provider \"gemini\" doesn't accept the key from GEMINI_API_KEY; check it, or create a new one at "
         "https://aistudio.google.com/api-keys, and start Proteus again."},
        {"others do that only in words", far, 400, R"({"code":"invalid argument","error":"Incorrect API key provided."})",
         "The provider \"far\" doesn't accept the key from FAR_KEY; check it, and start Proteus again."},
        {"a key from nowhere", unnamed, 401, "{}",
         "The provider \"openai\" doesn't accept the key (HTTP 401); check it, or create a new one at https://platform.openai.com/api-keys, and start "
         "Proteus again."},
        {"a key that may not do that", openai, 401,
         R"({"error":{"message":"You have insufficient permissions for this operation. Missing scopes: model.request.","type":"invalid_request_error","code":null}})",
         "The provider \"openai\" doesn't accept the key from config.json (HTTP 401: You have insufficient permissions for this operation. Missing "
         "scopes: model.request); check it, or create a new one at https://platform.openai.com/api-keys, and start Proteus again."},
        {"no key, and a variable for it", far_without, 401, "{}", "The provider \"far\" wants a key; set FAR_KEY, and start Proteus again."},
        {"no key, and no variable", local, 401, "",
         "The provider \"local\" wants a key; give it one with --api-key, or name a variable that has it as \"api_key_env\" in config.json."},
        {"an old login for Copilot", copilot, 401, "unauthorized: token expired",
         "The provider \"copilot\" doesn't accept your login (HTTP 401: unauthorized: token expired); log in again with `proteus auth copilot`."},
        {"old AWS credentials", aws, 403, R"({"message":"The security token included in the request is expired"})",
         "The provider \"bedrock-mantle\" doesn't accept your AWS credentials (HTTP 403: The security token included in the request is expired); log in "
         "again with `aws sso login`, or set AWS_BEARER_TOKEN_BEDROCK."},
        {"an old AWS profile", aws_work, 401, "{}",
         "The provider \"bedrock-mantle\" doesn't accept the AWS profile \"work\" (HTTP 401); log in again with `aws sso login --profile work`, or set "
         "AWS_BEARER_TOKEN_BEDROCK."},

        {"no access", openai, 403, R"({"error":{"message":"Country not supported.","code":"unsupported_country"}})",
         "The provider \"openai\" denies access with the key from config.json (HTTP 403: Country not supported); check your account there," + other_provider},
        {"no access with a login", copilot, 403, "<html>", "The provider \"copilot\" denies access with your login (HTTP 403); check your account there," + other_provider},
        {"no access without a key", local, 403, "", "The provider \"local\" denies access (HTTP 403); check your account there," + other_provider},
        {"a kind of error that says so", openai, 401, R"({"error":{"message":"Not you","type":"insufficient_permissions"}})",
         "The provider \"openai\" denies access with the key from config.json (HTTP 401: Not you); check your account there," + other_provider},
        {"OpenAI has another status for it", openai, 401, R"({"error":{"message":"You must be a member of an organization to use the API"}})",
         "The provider \"openai\" denies access with the key from config.json (HTTP 401: You must be a member of an organization to use the API); "
         "check your account there," + other_provider},

        {"an empty account", claude, 400, R"({"error":{"type":"invalid_request_error","message":"Your credit balance is too low to access the API."}})",
         "The provider \"anthropic\" has no credit or quota left for the key from ANTHROPIC_API_KEY (HTTP 400: Your credit balance is too low to "
         "access the API); see https://platform.claude.com/spending/billing," + other_provider},
        {"no quota", openai, 429, R"({"error":{"message":"No quota","type":"insufficient_quota"}})",
         "The provider \"openai\" has no credit or quota left for the key from config.json (HTTP 429: No quota); see "
         "https://platform.openai.com/settings/organization/billing," + other_provider},
        {"an empty account elsewhere", far, 402, "",
         "The provider \"far\" has no credit or quota left for the key from FAR_KEY (HTTP 402); check your account there," + other_provider},
        {"no quota until tomorrow", gemini, 429,
         R"({"error":{"code":429,"message":"Daily quota","status":"RESOURCE_EXHAUSTED","details":[{"violations":[{"quotaId":"RequestsPerDay"}]}]}})",
         "The provider \"gemini\" accepts no more requests for this model today (HTTP 429: Daily quota); try again tomorrow, or use another model "
         "(--model or /model)."},

        {"a model that free keys can't use", gemini, 429,
         R"({"error":{"code":429,"message":"You exceeded your quota.\n* Quota exceeded for metric: free_tier_requests, limit: 0, model: x","status":"RESOURCE_EXHAUSTED",)"
         R"("details":[{"violations":[{"quotaId":"RequestsPerDay"}]}]}})",
         "The provider \"gemini\" has no quota for this model with the key from GEMINI_API_KEY (HTTP 429: You exceeded your quota. * Quota exceeded for "
         "metric: free_tier_requests, limit: 0, model: x); see https://aistudio.google.com/billing, or use another model (--model or /model)."},
        {"a small quota", gemini, 429, R"({"error":{"code":429,"message":"Quota exceeded, limit: 05","status":"RESOURCE_EXHAUSTED"}})",
         "The provider \"gemini\" gets too many requests from you (HTTP 429: Quota exceeded, limit: 05)." + other_model},

        {"too many requests", claude, 429, R"({"error":{"type":"rate_limit_error","message":"Too fast"}})",
         "The provider \"anthropic\" gets too many requests from you (HTTP 429: Too fast)." + other_model},
        {"a rate limit with another status", far, 403, R"({"message":"You have exceeded a secondary rate limit"})",
         "The provider \"far\" gets too many requests from you (HTTP 403: You have exceeded a secondary rate limit)." + other_model},
        {"a busy provider", claude, 529, R"({"error":{"type":"overloaded_error","message":"Overloaded"}})",
         "The provider \"anthropic\" is busy (HTTP 529: Overloaded)." + other_model},
        {"an error of the server", openai, 500, "<html>Oops</html>", "The provider \"openai\" had an error (HTTP 500)." + other_model},
        {"an error inside a reply", claude, 0, R"({"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}})",
         "The provider \"anthropic\" is busy (Overloaded)." + other_model},

        {"a wrong address", far, 404, "no such page",
         "The provider \"far\" has nothing at https://far.test/v2/chat/completions (HTTP 404: no such page); check the base URL (--base-url, or "
         "\"base_url\" in config.json)."},
        {"something else", openai, 404, R"({"error":{"message":"Bad field."}})", "The provider \"openai\" refused the request (HTTP 404: Bad field)."},
        {"a request that is too large", openai, 429, R"({"error":{"message":"Request too large for this model","code":"rate_limit_exceeded"}})",
         "The provider \"openai\" refused the request (HTTP 429: Request too large for this model)."},
    };
    for (const auto& c : cases) {
        const auto failure = c.status ? proteus::read_http_failure(c.status, {}, c.body, 0) : proteus::read_stream_failure(c.body);
        const std::string answer = proteus::answer_text(c.status, "Status", c.body);
        const proteus::Error error = proteus::provider_error(c.request, failure, c.status, answer);
        CHECK_CASE(error.message == c.expected, std::string(c.what) + ": " + error.message);
        CHECK_CASE(error.details == answer && error.code == (c.status ? c.status : -1), std::string(c.what) + ": " + error.details);
    }
    {
        // Credentials in variables have nothing to do with `aws sso login`.
        const WithEnv id("AWS_ACCESS_KEY_ID", "k"), secret("AWS_SECRET_ACCESS_KEY", "SECRET");
        const auto failure = proteus::read_http_failure(403, {}, R"({"message":"The request signature we calculated does not match"})", 0);
        const std::string says = " (HTTP 403: The request signature we calculated does not match); ";
        EXPECT_EQ(proteus::provider_error(aws, failure, 403, "").message, "The provider \"bedrock-mantle\" doesn't accept your AWS credentials" + says +
                  "check AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and AWS_SESSION_TOKEN, or set AWS_BEARER_TOKEN_BEDROCK.");
        EXPECT_TRUE(contains(proteus::provider_error(aws_work, failure, 403, "").message, says + "log in again with `aws sso login --profile work`"));
    }
    // Asking again makes no sense if not even one request is allowed.
    const auto kind_of = [](const std::string& message) {
        return proteus::read_http_failure(429, {{"retry-after", "20"}}, R"({"error":{"message":)" + json_quote(message) + R"(,"status":"RESOURCE_EXHAUSTED"}})", 0).kind;
    };
    EXPECT_TRUE(kind_of(std::string(300, 'x') + " limit: 0, model: x") == proteus::RequestFailure::Kind::Lasting);
    for (const char* some : {"limit: 10, model: x", "limit: 0.5 requests/s"}) CHECK_CASE(kind_of(some) == proteus::RequestFailure::Kind::RateLimit, some);

    EXPECT_EQ(proteus::answer_text(401, "Unauthorized", " {}\n"), "HTTP 401 Unauthorized: {}");
    EXPECT_EQ(proteus::answer_text(502, "", ""), "HTTP 502");
    EXPECT_EQ(proteus::answer_text(0, "", "{\"a\":\"\x1b[2J\"}"), "{\"a\":\"\\x1b[2J\"}");

    // The retries have a text of their own.
    const auto gave_up = proteus::provider_error(claude, {}, 529, "", "The provider is still busy after 10 min (HTTP 529).");
    EXPECT_EQ(gave_up.message, "The provider is still busy after 10 min (HTTP 529)." + other_model);
    EXPECT_EQ(proteus::error_report({"Sentence.", 1, "HTTP 401"}), "Sentence.\nThe provider's answer: HTTP 401");
    EXPECT_EQ(proteus::error_report({"Sentence.", 1}), "Sentence.");
}

TEST(login_errors_for_copilot_say_what_to_do) {
    const std::string no_copilot = "; see https://github.com/settings/copilot, or log in with another account: `proteus auth copilot`.";
    const struct {
        int status;
        bool given;
        std::string body, expected;
    } cases[] = {
        {401, false, R"({"message":"Bad credentials"})", "GitHub doesn't accept your login for Copilot; log in again with `proteus auth copilot`."},
        {401, true, R"({"message":"Bad credentials"})",
         "GitHub doesn't accept the token that is set for Copilot; set another COPILOT_GITHUB_TOKEN, or remove it and log in with `proteus auth copilot`."},
        {403, false, R"({"error_details":{"message":"No access to GitHub Copilot found."},"message":"Resource not accessible by integration"})",
         "Your GitHub account has no access to Copilot (HTTP 403: No access to GitHub Copilot found)" + no_copilot},
        {404, true, R"({"message":"Not Found"})", "Your GitHub account has no access to Copilot (HTTP 404: Not Found)" + no_copilot},
        {429, false, R"({"message":"Slower"})", "GitHub gets too many requests from you (HTTP 429: Slower). Try again later, or use another provider (--provider or /provider)."},
        {502, false, "<html>", "GitHub had an error (HTTP 502). Try again later, or use another provider (--provider or /provider)."},
        {400, false, R"({"message":"Bad field"})", "GitHub refused the login for Copilot (HTTP 400: Bad field)."},
    };
    for (const auto& c : cases) {
        const auto error = proteus::copilot_login_error(proteus::read_http_failure(c.status, {}, c.body, 0), c.status, c.body, c.given);
        CHECK_CASE(error.message == c.expected && error.details == c.body, std::to_string(c.status) + ": " + error.message);
        // Only what may pass is asked again.
        const bool lasting = proteus::read_connection_failure(error).kind == proteus::RequestFailure::Kind::Lasting;
        CHECK_CASE(lasting == (c.status < 429), std::to_string(c.status) + (lasting ? " lasts" : " may pass"));
    }
    // A pause is no time for advice.
    EXPECT_EQ(proteus::read_connection_failure({"GitHub had an error (HTTP 502). Try again later.", -1, "HTTP 502"}).detail, "GitHub had an error (HTTP 502)");
}

TEST(no_part_of_a_key_is_shown) {
    proteus::HttpRequest request;
    request.headers = {{"Authorization", "Bearer sk-proj-SECRETab12cd34Xy7Q"}, {"X-Amz-Security-Token", "FwoGtoken/with+signs=="}, {"User-Agent", "proteus"},
                       {"Api-Key", "gw-4f9c2b7e11aa"}, {"X-Token", "abcd-1f3e5d7c-wxyz"}};  // for a gateway, with --header
    const struct {
        std::string text, expected;
    } cases[] = {
        {"Incorrect API key provided: sk-proj-SECRETab12cd34Xy7Q.", "Incorrect API key provided: [hidden]."},
        {"Incorrect API key provided: sk-pr*************Xy7Q. You can find", "Incorrect API key provided: [hidden]. You can find"},
        {"your key sk-p...Xy7Q is invalid", "your key [hidden] is invalid"},
        {"your key sk-p…Xy7Q", "your key [hidden]"},
        {"****Xy7Q", "[hidden]"},
        {"the key that ends with Xy7Q", "the key that ends with [hidden]"},
        {"the key that starts with sk-proj-SECR", "the key that starts with [hidden]"},
        {R"({"key":"sk-proj-SECRETab12cd34Xy7Q","n":1})", R"({"key":"[hidden]","n":1})"},
        {"token:FwoGtoken/with+signs==\\n", "token:[hidden]\\n"},
        {"Unknown key gw-4f9c2b7e11aa for this gateway", "Unknown key [hidden] for this gateway"},
        {"key=sk-pr****Xy7Q&user=me", "[hidden]&user=me"},
        {"not allowed for sk-proj: write", "not allowed for sk-proj: write"},
        {"starts with FwoG and FwoGtoken", "starts with [hidden] and [hidden]"},
        {"the token abcd ends with wxyz", "the token abcd ends with [hidden]"},
        {"proteus has no key like *** or sk, see https://a.test/api-keys...", "proteus has no key like *** or sk, see https://a.test/api-keys..."},
        {"", ""},
    };
    for (const auto& c : cases) {
        const std::string got = proteus::hide_keys(c.text, request);
        CHECK_CASE(got == c.expected, c.text + " became " + got);
    }
    EXPECT_EQ(proteus::hide_keys("nothing to hide", {}), "nothing to hide");
    request.headers = {{"Cookie", "theme=dark; session=opaqueToken123 ;id=0a1b2c3d4e"}};
    EXPECT_EQ(proteus::hide_keys("theme=dark, but session=opaqueToken123 and 0a1b2c3d4e are unknown", request),
              "theme=dark, but [hidden] and [hidden] are unknown");
    // Servers that need no key often get a made-up one. Such a word is no secret, but a short password is.
    request.headers = {{"Authorization", "Bearer lm-studio"}, {"x-api-key", "none"}, {"api-key", "EMPTY"}, {"X-Auth", "tr0ub"}, {"X-Token", "aBcDe"}};
    EXPECT_EQ(proteus::hide_keys("Run lm-studio, or none. EMPTY tr0ub aBcDe", request), "Run lm-studio, or none. EMPTY [hidden] [hidden]");
}

TEST(errors_keep_the_providers_words) {
    const NoKeys none;
    const WithEnv key("OPENAI_API_KEY", "sk-proj-SECRETab12cd34Xy7Q");
    const std::string from = "the key from OPENAI_API_KEY";
    const struct {
        const char* what;
        std::string answer, sentence, details;
    } cases[] = {
        {"a wrong key", refusal("401 Unauthorized", R"({"error":{"message":"Incorrect API key provided: sk-proj-*****Xy7Q.","code":"invalid_api_key"}})"),
         "The provider \"openai\" doesn't accept " + from + "; check it, and start Proteus again.",
         R"(HTTP 401 Unauthorized: {"error":{"message":"Incorrect API key provided: [hidden].","code":"invalid_api_key"}})"},
        {"the key in the first line", refusal("401 Bad key sk-proj-*****Xy7Q", "{}"),
         "The provider \"openai\" doesn't accept " + from + " (HTTP 401); check it, and start Proteus again.", "HTTP 401 Bad key [hidden]: {}"},
        {"no access", refusal("403 Forbidden", R"({"error":{"message":"Not in your country"}})"),
         "The provider \"openai\" denies access with " + from + " (HTTP 403: Not in your country); ", R"(HTTP 403 Forbidden: {"error":{"message":"Not in your country"}})"},
        {"an empty account", refusal("429 Too Many Requests", R"({"error":{"message":"No quota","type":"insufficient_quota"}})"),
         "The provider \"openai\" has no credit or quota left for " + from + " (HTTP 429: No quota); ",
         R"(HTTP 429 Too Many Requests: {"error":{"message":"No quota","type":"insufficient_quota"}})"},
        {"too many requests", refusal("429 Too Many Requests", R"({"error":{"message":"Too fast"}})"), "The provider's rate limit is still reached after ",
         R"(HTTP 429 Too Many Requests: {"error":{"message":"Too fast"}})"},
        {"an error of the server", refusal("500 Internal Server Error", "Oops"), "The provider \"openai\" had an error (HTTP 500: Oops). ",
         "HTTP 500 Internal Server Error: Oops"},
        {"no quota, said in a reply", sse_http("data: {\"error\":{\"message\":\"No quota: sk-proj-*****Xy7Q\",\"code\":\"insufficient_quota\"}}\n\n"),
         "The provider \"openai\" has no credit or quota left for " + from + " (No quota: [hidden]); ",
         R"({"error":{"message":"No quota: [hidden]","code":"insufficient_quota"}})"},
    };
    for (const auto& c : cases) {
        std::atomic<bool> refuse{false};
        ScriptedServer server([&](const std::string&, const std::string&) { return refuse ? c.answer : chat_text("An answer."); });
        AgentRig rig("proteus_refusals", "");
        rig.cfg.api_key.clear();
        proteus::ProviderConfig flags;
        flags.base_url = server.url();
        flags.model = "mock";
        flags.api_mode = "chat";
        const proteus::ProviderConfig settings = proteus::provider_settings(*rig.overlay.load_config().value, "openai", flags);
        proteus::use_provider(rig.cfg, "openai", settings);
        rig.cfg.retry = {.busy_ms = 20, .first_pause_ms = 1, .longest_pause_ms = 5};
        auto agent = rig.agent();
        for (const char* prompt : {"One", "Two"}) CHECK_CASE(agent->run_turn(prompt, {}).ok(), prompt);
        refuse = true;

        const auto turn = agent->run_turn("Three", {});
        CHECK_CASE(!turn.ok() && turn.error->message.starts_with(c.sentence) && turn.error->details == c.details,
                   std::string(c.what) + ": " + (turn.ok() ? "no error" : proteus::error_report(*turn.error)));
        const auto summary = agent->compact("");
        CHECK_CASE(!summary.ok() && contains(summary.error->message, "stays as it was. " + c.sentence) && summary.error->details == c.details,
                   std::string(c.what) + ", /compact: " + (summary.ok() ? "no error" : proteus::error_report(*summary.error)));
        if (contains(c.answer, "text/event-stream")) continue;
        const auto models = proteus::fetch_provider_models(rig.http, &rig.store, "openai", settings);
        CHECK_CASE(!models.ok() && models.error->details == c.details && (c.sentence.starts_with("The provider's") || models.error->message.starts_with(c.sentence)),
                   std::string(c.what) + ", /model: " + (models.ok() ? "no error" : proteus::error_report(*models.error)));
    }
}

TEST(similar_models_are_named) {
    using proteus::ModelFamily;
    const auto similar = [](const char* provider, ModelFamily family, const std::string& model, const char* today = "2026-12-22") {
        std::string out;
        for (const auto& name : proteus::similar_models(provider, family, model, today)) out += (out.empty() ? "" : " ") + name;
        return out;
    };
    proteus::forget_reported_models();
    const struct {
        const char* provider;
        ModelFamily family;
        const char* model;
        const char* expected;
    } cases[] = {
        {"anthropic", ModelFamily::Claude, "claude-opus-9", "claude-opus-5-6 claude-opus-5-5 claude-opus-5"},
        {"anthropic", ModelFamily::Claude, "claude-opsu-5.5", "claude-opus-5-5 claude-opus-5-6 claude-opus-5"},
        {"anthropic", ModelFamily::Claude, "Sonnet 5.6", "claude-sonnet-5-6 claude-sonnet-5-5 claude-sonnet-5"},
        {"openai", ModelFamily::OpenAI, "gpt-6.2", "gpt-6.2-astra gpt-6.2-sol gpt-6.3-astra"},
        {"openai", ModelFamily::OpenAI, "gpt-6.2-sol-high", "gpt-6.2-sol"},
        {"anthropic", ModelFamily::Claude, "claude-opus-5-6", "claude-opus-5 claude-opus-5-5 claude-opus-4-6"},  // never the one that is refused
        {"openai", ModelFamily::OpenAI, "llama-3", ""},
        {"openai", ModelFamily::OpenAI, "mock", ""},
        {"openai", ModelFamily::OpenAI, "o9", ""},
        {"openai", ModelFamily::OpenAI, "", ""},
        {"gemini", ModelFamily::Gemini, "gemini-3-pro", "gemini-3.1-pro-preview"},
        {"far", ModelFamily::Other, "claude-opus-9", ""},
    };
    for (const auto& c : cases) CHECK_CASE(similar(c.provider, c.family, c.model) == c.expected, std::string(c.model) + ": " + similar(c.provider, c.family, c.model));
    // One that is shut down isn't there any more.
    EXPECT_EQ(similar("openai", ModelFamily::OpenAI, "gpt-5.3-codexx"), "gpt-5.3-codex");
    EXPECT_EQ(similar("openai", ModelFamily::OpenAI, "gpt-5.3-codexx", "2027-04-01"), "");

    // The list of the provider itself counts more than what Proteus knows.
    proteus::remember_reported_model("anthropic", "claude-opus-5-5", {});
    proteus::remember_reported_model("anthropic", "claude-haiku-5-5", {});
    proteus::remember_reported_model("far", "claude-opus-7", {});
    EXPECT_EQ(similar("anthropic", ModelFamily::Claude, "claude-opus-9"), "claude-opus-5-5");
    EXPECT_EQ(similar("far", ModelFamily::Other, "claude-opus-9"), "claude-opus-7");
    proteus::forget_reported_models();

    proteus::CompletionRequest request;
    request.provider = ApiKind::Anthropic;
    request.provider_name = "anthropic";
    request.model = "claude-opus-9";
    const std::string body = R"({"error":{"type":"not_found_error","message":"model: claude-opus-9"}})";
    const std::string ending = "\"model\" in config.json).";
    EXPECT_TRUE(proteus::explain_model_error(request, 404, body, "2026-12-22").ends_with(ending + " Similar ones: claude-opus-5-6, claude-opus-5-5, claude-opus-5."));
    request.base_url = "https://far.test";  // who knows what this server has
    EXPECT_TRUE(proteus::explain_model_error(request, 404, body, "2026-12-22").ends_with(ending));
}

TEST(the_providers_words_are_one_key_press_away) {
    ScriptedServer server([](const std::string&, const std::string&) { return refusal("401 Unauthorized", R"({"error":{"note":"THE ANSWER"}})"); });
    AgentRig rig("proteus_error_row", server.url());
    auto agent = rig.agent();
    proteus::tui::TuiContext ctx;
    ctx.agent = agent.get();
    ctx.overlay = &rig.overlay;
    ctx.permissions = &rig.perms;
    Screen screen(ctx);
    const auto fails = [&](size_t errors) { return screen.wait_until([&] { return screen.notices("doesn't accept the key") == errors; }); };
    const auto row_of = [&](const std::string& part) {
        const std::string shown = screen.text();
        const size_t at = shown.find(part);
        return at == std::string::npos ? -1 : static_cast<int>(std::count(shown.begin(), shown.begin() + static_cast<long>(at), '\n'));
    };
    screen.send("hi");
    EXPECT_TRUE(fails(1));
    CHECK_CASE(row_of("Error: The provider \"openai\" doesn't accept the key") >= 0 && row_of("▸ The provider's answer  (Ctrl+O)") >= 0 && row_of("THE ANSWER") < 0, screen.text());

    screen.press(proteus::tui::KeyCode::Char, "o", proteus::tui::kModCtrl);
    CHECK_CASE(row_of("▾ The provider's answer") >= 0 && row_of("HTTP 401 Unauthorized: {\"error\":{\"note\":\"THE ANSWER\"}}") >= 0, screen.text());
    // With all rows open, the next error is open, too.
    screen.send("again");
    EXPECT_TRUE(fails(2));
    CHECK_CASE(!contains(screen.text(), "▸ The provider's answer") && row_of("THE ANSWER") >= 0, screen.text());
    screen.press(proteus::tui::KeyCode::Char, "o", proteus::tui::kModCtrl);
    CHECK_CASE(row_of("THE ANSWER") < 0, screen.text());

    // A click opens and closes one of them.
    for (const bool open : {true, false}) {
        screen.click(row_of("The provider's answer"));
        CHECK_CASE((row_of("THE ANSWER") >= 0) == open, screen.text());
    }
    // Other notices have nothing to open.
    screen.app.add_notice("Something else.", true);
    EXPECT_EQ(screen.notices("Something else."), 1u);
    screen.press(proteus::tui::KeyCode::Char, "o", proteus::tui::kModCtrl);
    CHECK_CASE(!screen.app.items().back().expanded, "an ordinary notice is open");
}

TEST(errors_inside_a_reply_show_no_key) {
    const NoKeys none;
    for (const std::string code : {"insufficient_quota", "something_else"}) {
        ScriptedServer server({sse_http("data: {\"error\":{\"message\":\"Sorry, sk-proj-*****Xy7Q\",\"code\":\"" + code + "\"}}\n\n")});
        AgentRig rig("proteus_error_in_reply", server.url());
        rig.cfg.api_key = "sk-proj-SECRETab12cd34Xy7Q";
        std::string events;
        proteus::AgentCallbacks callbacks;
        callbacks.on_raw_event = [&](const proteus::StreamEvent& ev) { events += ev.text; };  // these are what jsonl prints
        const auto turn = rig.agent()->run_turn("hi", callbacks);
        const std::string report = turn.ok() ? "no error" : proteus::error_report(*turn.error);
        CHECK_CASE(contains(report, "Sorry, [hidden]") && !contains(report, "Xy7Q"), code + ": " + report);
        CHECK_CASE(events == "Sorry, [hidden]", code + ", event: " + events);
    }

    // The same for an answer that is no reply at all.
    ScriptedServer server({refusal("200 OK", R"({"error":{"message":"Sorry, sk-proj-*****Xy7Q"}})")});
    AgentRig rig("proteus_error_as_reply", server.url());
    rig.cfg.api_key = "sk-proj-SECRETab12cd34Xy7Q";
    const auto turn = rig.agent()->run_turn("hi", {});
    const std::string report = turn.ok() ? "no error" : proteus::error_report(*turn.error);
    CHECK_CASE(contains(report, "isn't from a model") && contains(report, "Sorry, [hidden]") && !contains(report, "Xy7Q"), report);
}

TEST(program_prints_the_providers_words_below) {
    if (skip_on_windows("needs a POSIX shell to start the program")) return;
    ScriptedServer server([](const std::string&, const std::string&) {
        return refusal("401 Unauthorized", R"({"error":{"message":"Incorrect API key provided: sk-pr****Xy7Q."}})");
    });
    const std::string env = "FAR_KEY=sk-proj-SECRETXy7Q";
    const std::string config = R"({"default_provider":"far","providers":{"far":{"base_url":")" + server.url() + R"(","model":"m","api_key_env":"FAR_KEY"}}})";
    const std::string report = "The provider \"far\" doesn't accept the key from FAR_KEY; check it, and start Proteus again.\n"
                               "The provider's answer: HTTP 401 Unauthorized: {\"error\":{\"message\":\"Incorrect API key provided: [hidden].\"}}\n";
    for (const char* args : {"--no-mcp --print hi", "--no-mcp --output-format jsonl --print hi", "watch --every 1s --max-turns-auto 1 --yolo --no-mcp --prompt hi", "models"}) {
        const auto run = run_program(config, env, args);
        CHECK_CASE(run.code == 1 && contains(run.err, report), std::string(args) + ": " + std::to_string(run.code) + " " + run.err);
        CHECK_CASE(!contains(run.out + run.err, "Xy7Q") && !contains(run.out + run.err, "sk-pr"), std::string(args) + " shows a part of the key: " + run.out + run.err);
    }
}

// The commands at the start of a line in a box.
std::set<std::string> commands_in(const std::string& screen) {
    const std::string border = "│ ";
    std::set<std::string> out;
    for (size_t at = screen.find(border + "/"); at != std::string::npos; at = screen.find(border + "/", at + 1)) {
        const size_t start = at + border.size();
        const std::string word = screen.substr(start, screen.find_first_of(" \n", start) - start);
        if (word.size() > 1) out.insert(word);
    }
    return out;
}

TEST(help_has_all_commands_and_keys) {
    AgentRig rig("proteus_help", "");
    EXPECT_TRUE(rig.hooks.load_js_plugin_source("greeter", R"JS(
        export default function(agent) { agent.registerCommand("hello", "Say hello", (ui) => ui.notify("hello")); }
    )JS").ok());
    auto agent = rig.agent();
    proteus::tui::TuiContext ctx;
    ctx.agent = agent.get();
    ctx.overlay = &rig.overlay;
    ctx.permissions = &rig.perms;
    ctx.hooks = &rig.hooks;
    Screen screen(ctx);
    CHECK_CASE(contains(screen.text(), "/help · "), "the welcome screen names it");
    CHECK_CASE(contains(screen.text(), "Ask Proteus anything…  (/help · "), "the empty composer names it");

    // Ctrl+P has all commands, too, on more than one page.
    screen.press(proteus::tui::KeyCode::Char, "p", proteus::tui::kModCtrl);
    std::set<std::string> commands = commands_in(screen.text());
    screen.press(proteus::tui::KeyCode::Up);
    commands.merge(commands_in(screen.text()));
    screen.press(proteus::tui::KeyCode::Escape);
    CHECK_CASE(commands.size() > 25 && commands.contains("/help") && commands.contains("/hello"), std::to_string(commands.size()) + " commands");

    screen.send("/help");
    const std::string help = screen.text(100, 200);
    const std::set<std::string> listed = commands_in(help);
    for (const auto& command : commands) CHECK_CASE(listed.contains(command), command + " isn't there");
    EXPECT_EQ(listed.size(), commands.size());
    CHECK_CASE(!contains(help, "More commands"), "every command needs a group, see kHelpCommands in src/tui/help_view.cpp");

    size_t last = 0;
    for (const char* heading : {"Basics", "Commands: model", "/model ", "/provider ", "Commands: conversation", "/new ", "/sessions ", "Plugin greeter", "/hello ", "Keys: "}) {
        const size_t at = help.find("│ " + std::string(heading));
        CHECK_CASE(at != std::string::npos && at > last, std::string(heading) + " isn't there, or not in its place");
        last = at;
    }
    CHECK_CASE(contains(help, "Say hello"), "what the command of the plugin does");
    for (const char* key : {"Enter", "Ctrl+J", "Esc", "Ctrl+C", "Ctrl+O", "Ctrl+P", "Ctrl+V", "Ctrl+R", "Ctrl+X", "Ctrl+W", "Ctrl+U", "Ctrl+S", "Ctrl+B",
                            "Ctrl+T", "Ctrl+G", "Ctrl+L", "PgUp", "End", "Ctrl+F", "Shift+↑", "@", "!"}) {
        CHECK_CASE(contains(help, "│ " + std::string(key)), std::string(key) + " isn't there");
    }
}

TEST(help_shows_long_names_in_a_narrow_window) {
    proteus::tui::HelpView help;
    help.show({{"/write_the_release_notes_for_this_branch", "plugin:notes", "Write the notes"}});
    proteus::tui::CellBuffer buf(40, 200);
    help.draw(buf, {});
    EXPECT_TRUE(buffer_contains(buf, "/write_the_release_notes_for_thi ") && buffer_contains(buf, " s_branch "));
    EXPECT_TRUE(buffer_contains(buf, "Write the notes"));
}

TEST(help_scrolls_and_leaves_the_rest_alone) {
    using proteus::tui::KeyCode;
    std::atomic<bool> answer{false};
    ScriptedServer server([&](const std::string&, const std::string&) {
        while (!answer) usleep(10000);
        return chat_text("THE ANSWER");
    });
    AgentRig rig("proteus_help_scrolls", server.url());
    auto agent = rig.agent();
    proteus::tui::TuiContext ctx;
    ctx.agent = agent.get();
    ctx.overlay = &rig.overlay;
    ctx.permissions = &rig.perms;
    Screen screen(ctx);
    const auto shown = [&] { return screen.text(80, 24); };
    // Only the help, without what is to be seen around it. It is 76 columns wide here, and ends above the status bar.
    const auto help = [&](int rows = 24) {
        const std::string text = screen.text(80, rows);
        std::string out;
        int column = 0, row = 0;
        for (const auto& letter : proteus::tui::split_graphemes(text)) {
            if (letter.bytes == "\n") column = -1, ++row;
            if (row < rows - 1 && (column < 0 || (column >= 2 && column < 78))) out += letter.bytes;
            column += letter.bytes == "\n" ? 1 : letter.width;
        }
        return out;
    };
    const auto wheel = [&](proteus::tui::MouseKind kind) {
        proteus::tui::InputEvent ev;
        ev.kind = proteus::tui::InputEvent::Kind::Mouse;
        ev.mouse_kind = kind;
        (void)screen.app.handle_event(ev);
    };

    // It also opens while the model works, and stays open when the answer comes.
    screen.send("hi");
    screen.send("/help");
    const std::string top = help();
    CHECK_CASE(contains(top, "Help") && contains(top, "Basics") && contains(top, "more"), top);
    screen.press(KeyCode::End);
    const std::string bottom = help();
    CHECK_CASE(bottom != top && contains(bottom, "Help") && !contains(bottom, "Basics") && !contains(bottom, "more"), bottom);
    screen.press(KeyCode::Home);
    CHECK_CASE(help() == top, shown());
    answer = true;
    EXPECT_TRUE(screen.wait_until([&] { return screen.notices("THE ANSWER") == 1; }));
    CHECK_CASE(help() == top, shown());

    const struct {
        const char* what;
        std::function<void()> down, up;
    } ways[] = {
        {"arrows", [&] { screen.press(KeyCode::Down); }, [&] { screen.press(KeyCode::Up); }},
        {"pages", [&] { screen.press(KeyCode::PageDown); }, [&] { screen.press(KeyCode::PageUp); }},
        {"the wheel", [&] { wheel(proteus::tui::MouseKind::WheelDown); }, [&] { wheel(proteus::tui::MouseKind::WheelUp); }},
    };
    const std::string all = help(200);
    for (const auto& way : ways) {
        std::set<std::string> commands = commands_in(help());
        for (int i = 0; i < 200; ++i) {
            way.down();
            commands.merge(commands_in(help()));
        }
        CHECK_CASE(help() == bottom, std::string(way.what) + " to the end: " + shown());
        CHECK_CASE(commands == commands_in(all), std::string(way.what) + " skip something");
        for (int i = 0; i < 200; ++i) way.up();
        CHECK_CASE(help() == top, std::string(way.what) + " to the start: " + shown());
    }
    // A larger window shows more, also at the end.
    screen.press(KeyCode::End);
    CHECK_CASE(help(200) == all, "a large window after the end of a small one");
    for (const auto& [columns, rows] : {std::pair{40, 12}, {20, 8}}) CHECK_CASE(!screen.text(columns, rows).empty(), "a tiny window");

    // What is typed meanwhile goes nowhere, and a draft is still there afterwards.
    screen.press(KeyCode::Char, "x");
    EXPECT_EQ(screen.app.composer_text(), "");
    screen.press(KeyCode::Escape);
    CHECK_CASE(!screen.app.has_modal() && screen.wait_until([&] { return contains(shown(), "THE ANSWER") && contains(shown(), "Ask Proteus"); }), shown());
    for (const char* letter : {"d", "r", "a", "f", "t"}) screen.press(KeyCode::Char, letter);
    screen.press(KeyCode::Char, "p", proteus::tui::kModCtrl);
    for (const char letter : std::string("all commands")) screen.press(KeyCode::Char, std::string(1, letter));
    screen.press(KeyCode::Enter);
    CHECK_CASE(contains(shown(), "Basics"), shown());
    screen.press(KeyCode::Char, "c", proteus::tui::kModCtrl);
    CHECK_CASE(!screen.app.has_modal() && screen.app.composer_text() == "draft", shown());
    EXPECT_EQ(server.count(), 1u);

    // It doesn't cover a question.
    screen.press(KeyCode::Char, "c", proteus::tui::kModCtrl);
    screen.send("/help");
    EXPECT_TRUE(screen.app.has_modal());
    proteus::PermissionRequest question;
    question.tool_name = "shell";
    question.target = "make install";
    screen.app.open_permission_question(question);
    CHECK_CASE(!screen.app.has_modal() && screen.app.has_permission_dock() && contains(shown(), "make install"), shown());
}

TEST(palette_puts_the_best_match_on_top) {
    AgentRig rig("proteus_palette", "");
    auto agent = rig.agent();
    proteus::tui::TuiContext ctx;
    ctx.agent = agent.get();
    ctx.overlay = &rig.overlay;
    ctx.permissions = &rig.perms;
    Screen screen(ctx);
    using proteus::tui::KeyCode;
    const auto type = [&](const std::string& text) {
        screen.press(KeyCode::Char, "p", proteus::tui::kModCtrl);
        for (const char c : text) screen.press(KeyCode::Char, std::string(1, c));
    };
    // The commands in the palette, from top to bottom
    const auto rows = [&] {
        std::vector<std::string> out;
        const std::string shown = screen.text();
        for (size_t at = shown.find("Command Palette"); (at = shown.find("│ /", at)) != std::string::npos; ++at) {
            const size_t name = at + std::string("│ ").size();
            out.push_back(shown.substr(name, shown.find(' ', name) - name));
        }
        return out;
    };

    type("");
    const std::vector<std::string> all = rows();
    CHECK_CASE(all.size() > 20 && all[0] == "/model", "nothing typed: the usual order");
    screen.press(KeyCode::Escape);
    const std::pair<const char*, const char*> cases[] = {
        {"/help", "/help"}, {"help", "/help"}, {"/mode", "/mode"}, {"mode", "/mode"}, {"/model", "/model"}, {"/comp", "/compact"}, {"exit", "/exit"},
        {"saved session", "/sessions"},  // only in the description
    };
    for (const auto& [typed, top] : cases) {
        type(typed);
        const auto found = rows();
        CHECK_CASE(!found.empty() && found[0] == top, std::string(typed) + ": " + (found.empty() ? "nothing" : found[0]));
        screen.press(KeyCode::Escape);
    }

    // Enter runs what stands on top.
    type("/help");
    screen.press(KeyCode::Enter);
    CHECK_CASE(contains(screen.text(), "Commands: model"), screen.text());
}

TEST(usage_starts_with_what_people_do_most) {
    if (skip_on_windows("needs a POSIX shell to start the program")) return;
    const auto run = run_program("", "", "--help");
    const std::string start = run.out.substr(0, run.out.find("\nUsage:\n"));
    CHECK_CASE(run.code == 0 && start.size() < run.out.size() && start.starts_with("Proteus "), run.out + run.err);
    size_t uses = 0;
    for (size_t at = start.find("\n  proteus "); at != std::string::npos; at = start.find("\n  proteus ", at + 1)) ++uses;
    EXPECT_EQ(uses, 5u);
    size_t last = 0;
    for (const char* use : {"\n  proteus   ", "\n  proteus \"", "\n  proteus --continue ", "\n  proteus --print \"", "\n  proteus auth copilot ", "/help"}) {
        const size_t at = start.find(use);
        CHECK_CASE(at != std::string::npos && at > last, std::string("not there, or not in its place: ") + use + "\n" + start);
        last = at;
    }
    CHECK_CASE(contains(run.out, "\nAgent options:\n") && contains(run.out, "--version"), "the options still follow");

    // In the chat without the TUI, /help isn't a prompt either.
    ScriptedServer server([](const std::string&, const std::string&) { return chat_text("no"); });
    const auto chat = run_program("", "OPENAI_API_KEY=SECRET", "--no-mcp --base-url " + server.url() + "/v1 --model mock --chat", make_temp_dir("proteus_home"),
                                  "/help\n/provider gemini\n/model\n/effort\n/exit\n");
    size_t lists = 0;
    for (size_t at = chat.err.find("Commands: /"); at != std::string::npos; at = chat.err.find("Commands: /", at + 1)) ++lists;
    CHECK_CASE(chat.code == 0 && lists == 2 && server.count() == 0, chat.out + chat.err);
    CHECK_CASE(contains(chat.err, "start again with --provider <name>.\n") && contains(chat.err, "Model: openai/mock, effort: default. To change it, write: /model <name>\n") &&
                   contains(chat.err, "write: /effort <name>\n"), chat.err);
}

TEST(words_are_a_prompt_or_a_command) {
    using Words = std::vector<std::string>;
    using proteus::PromptGoes;
    const std::string folder = make_temp_dir("proteus_words");
    const auto problem_with = [](const Words& words, const std::vector<std::string>& parts, PromptGoes where = PromptGoes::ToTui) {
        const auto read = proteus::read_command_words(words, where);
        std::string what;
        for (const auto& word : words) what += "[" + word + "] ";
        CHECK_CASE(read.prompt.empty() && !read.problem.empty(), what + "is a prompt: " + read.prompt);
        for (const auto& part : parts) CHECK_CASE(contains(read.problem, part), what + "without " + part + ": " + read.problem);
    };

    // With quotes and without them. An ordinary word can look like a command.
    for (const Words& words : std::vector<Words>{{"fix the bug"}, {"fix", "the", "bug"}, {"fix"}, {"model the data"}, {"sessions are slow"}, {"look", "at", "the", "tests"},
                                                 {"patch", "the", "parser"}, {"match", "the", "style"}, {"pick", "up", "the", "work"}, {"map", "the", "code"},
                                                 {"auto", "format", "it"}, {"rust", "or", "go?"}, {"modules", "need", "tests"}, {"auth,", "then", "the", "rest"},
                                                 {"continue", "with", "the", "tests"}, {"help", "me"}, {"README.md"}, {"/model"}, {"test"}, {"resume", "work"},
                                                 {"login", "page"}, {"update", "the", "docs"}, {"config", "2"}, {"\u2013", "fix", "it"}, {"\u2013print the list"}}) {
        std::string expected;
        for (const auto& word : words) expected += (expected.empty() ? "" : " ") + word;
        const auto read = proteus::read_command_words(words, PromptGoes::ToTui);
        CHECK_CASE(read.prompt == expected && read.problem.empty(), expected + ": " + read.prompt + read.problem);
    }
    EXPECT_EQ(proteus::read_command_words({"  fix it\n"}, PromptGoes::ToTui).prompt, "fix it");
    problem_with({" \n"}, {"The prompt is empty"});

    // A single word that is almost a command
    const std::pair<const char*, const char*> typos[] = {
        {"sesions", "sessions"}, {"session", "sessions"}, {"Sessions", "sessions"}, {"sessoins", "sessions"}, {"model", "models"}, {"atuh", "auth"}, {"mpc", "mcp"},
        {"serve", "serve-mcp"}, {"servemcp", "serve-mcp"}, {"wach", "watch"}, {"trsut", "trust"}, {"hok", "hook"}, {"pakc", "pack"},
    };
    for (const auto& [typed, meant] : typos) {
        problem_with({typed}, {"There is no command \"" + std::string(typed) + "\". Did you mean `proteus " + meant + "`?", "proteus -i \"" + std::string(typed) + "\""});
    }
    // The first of several words
    problem_with({"model", "the", "data"}, {"There is no command \"model\". Did you mean `proteus models`?", "proteus \"model the data\""});
    problem_with({"sesions", "prune"}, {"`proteus sessions`", "proteus \"sesions prune\""});
    problem_with({"mpc", "list"}, {"`proteus mcp`"});
    problem_with({"model", "$HOME", "\"x\""}, {"`proteus models`", "proteus \"<prompt>\""});  // an example has to work in every shell

    // Commands that only work in the first place
    for (const char* command : {"sessions", "trust", "watch", "pack", "hook", "serve-mcp"}) {
        problem_with({command}, {std::string(command) + " has to come right after `proteus`", "proteus -i \"" + std::string(command) + "\""});
    }
    problem_with({"watch", "the", "logs"}, {"watch has to come right after `proteus`", "proteus \"watch the logs\""});

    // Options without dashes, and what other programs have as a command
    const std::pair<const char*, const char*> options[] = {
        {"version", "--version"}, {"continue", "--continue"}, {"resume", "--resume"}, {"info", "--info"}, {"skills", "--skills"}, {"chat", "--chat"}, {"login", "auth copilot"},
        {"logout", "auth logout copilot"},
    };
    for (const auto& [typed, meant] : options) problem_with({typed}, {"There is no command \"" + std::string(typed) + "\". Did you mean `proteus " + meant + "`?"});
    problem_with({"skill"}, {"`proteus --skills`"});
    problem_with({"config"}, {"`proteus --info`"});
    problem_with({"login", "copilot"}, {"`proteus auth copilot`", "proteus \"login copilot\""});
    problem_with({"resume", "0198aabb"}, {"`proteus --resume 0198aabb`"});
    problem_with({"continue", "ses_12"}, {"`proteus --resume ses_12`"});
    problem_with({"update"}, {"There is no command \"update\".\nIf it is a prompt, write: proteus -i \"update\""});
    // Web pages make one long dash out of two short ones.
    problem_with({"\u2013print", "hello"}, {"\"\u2013print\" begins with a long dash. Options have short ones: --print\n", "proteus \"\u2013print hello\""});
    problem_with({"\u2014p", "hello"}, {"Options have short ones: -p\n"});
    for (const Words& words : std::vector<Words>{{"help"}, {"/help"}, {"/?"}, {"?"}, {"/h"}, {"Help"}, {"help", "models"}}) {
        CHECK_CASE(proteus::asks_for_usage(words), words[0]);
    }
    for (const Words& words : std::vector<Words>{{}, {"help", "me"}, {"help", "models", "x"}, {"models", "help"}, {"/helper"}}) {
        CHECK_CASE(!proteus::asks_for_usage(words), words.empty() ? "nothing" : words[0]);
    }

    problem_with({folder}, {"is a folder", "proteus -C "});
    problem_with({"."}, {"\".\" is a folder. To work there, write: proteus -C \".\""});

    // Places that take no prompt
    problem_with({"fix", "it"}, {"There is no terminal", "proteus --print \"fix it\""}, PromptGoes::Nowhere);
    problem_with({"fix", "it"}, {"--chat", "proteus \"fix it\""}, PromptGoes::ToChat);
    problem_with({"sesions"}, {"`proteus sessions`"}, PromptGoes::Nowhere);
}

TEST(program_says_what_to_write_instead) {
    if (skip_on_windows("needs a POSIX shell to start the program")) return;
    ScriptedServer server([](const std::string&, const std::string&) { return chat_text("no"); });
    const std::string options = " --no-mcp --base-url " + server.url() + "/v1";
    const std::pair<const char*, const char*> cases[] = {
        {"'fix the bug'", "proteus --print \"fix the bug\""}, {"fix the bug", "proteus --print \"fix the bug\""}, {"sesions", "`proteus sessions`"},
        {"model the data", "proteus \"model the data\""}, {"--yolo trust", "right after `proteus`"}, {"version", "`proteus --version`"}, {"--chat fix it", "proteus \"fix it\""},
        {"''", "The prompt is empty."}, {"-i fix the bug", "Put the whole prompt in double quotes"},
    };
    for (const auto& [words, part] : cases) {
        const std::string home = make_temp_dir("proteus_words");
        const auto run = run_program("", "OPENAI_API_KEY=SECRET", words + options, home);
        CHECK_CASE(run.code == 2 && run.out.empty() && run.err.starts_with("Error: ") && contains(run.err, part) && !contains(run.err, "Usage:"),
                   std::string(words) + ": " + std::to_string(run.code) + " " + run.out + run.err);
        CHECK_CASE(access((home + "/.proteus/state.db").c_str(), F_OK) != 0, std::string(words) + ": nothing is opened for that");
    }
    for (const char* words : {"help", "", "'/?'", "help models"}) {
        const auto run = run_program("", "OPENAI_API_KEY=SECRET", words + options);
        CHECK_CASE(run.code == 0 && contains(run.out, "\nUsage:\n"), std::string(words) + ": " + std::to_string(run.code) + " " + run.err);
    }
    // Words beside an option that needs none, and the commands that work after options
    CHECK_CASE(run_program("", "", "--info").code == 0 && run_program("", "", "sesions --info").code == 0, "--info");
    EXPECT_EQ(server.count(), 0u);
    const auto models = run_program("", "OPENAI_API_KEY=SECRET", "--no-mcp --base-url " + server.url() + "/v1 models");
    CHECK_CASE(server.count() == 1 && !contains(models.err, "right after"), models.out + models.err);
}

// The TUI starts while somebody types a command.
TEST(typing_before_the_prompt_of_the_command_line_is_sent) {
    const NoKeys none;
    AgentRig rig("proteus_typed_early", "");
    rig.cfg.api_key.clear();
    rig.cfg.key_source = {KeySource::Kind::Missing, "OPENAI_API_KEY"};
    auto agent = rig.agent();
    proteus::tui::TuiContext ctx;
    ctx.agent = agent.get();
    ctx.permissions = &rig.perms;
    Screen screen(ctx);
    screen.press(proteus::tui::KeyCode::Char, "/");
    screen.press(proteus::tui::KeyCode::Char, "h");
    CHECK_CASE(commands_in(screen.text()).contains("/help"), screen.text());

    screen.app.set_initial_prompt("fix the bug");
    screen.app.send_initial_prompt_for_test();
    EXPECT_EQ(screen.app.composer_text(), "fix the bug\n\n/h");
    CHECK_CASE(commands_in(screen.text()).empty(), screen.text());
}

// A program that was packed with --default-print has no option in front of its prompt.
TEST(packed_program_takes_all_words) {
    if (skip_on_windows("needs a POSIX shell to start the program")) return;
    proteus::PackOptions options;
    options.source_ape_path = program_to_test();
    options.output_path = make_temp_dir("proteus_packed") + "/packed.com";
    options.default_print = true;
    const auto packed = proteus::pack_ape_binary(options);
    CHECK_CASE(packed.ok(), packed.ok() ? "" : packed.error->message);

    ScriptedServer server([](const std::string&, const std::string&) { return chat_text("Done."); });
    for (const char* words : {"fix the bug", "model the data", "look 'at this'", "sesions"}) {
        const size_t before = server.count();
        const auto run = run_program("", "OPENAI_API_KEY=SECRET", std::string(words) + " --no-mcp --base-url " + server.url() + "/v1 --model m", make_temp_dir("proteus_home"), "",
                                     options.output_path);
        std::string prompt = words;
        std::erase(prompt, '\'');
        CHECK_CASE(run.code == 0 && contains(run.out, "Done.") && server.count() == before + 1 && contains(server.body(before), json_quote(prompt)),
                   std::string(words) + ": " + std::to_string(run.code) + " " + run.out + run.err + server.body(before).substr(0, 300));
    }
}

TEST(provider_list_says_which_ones_have_a_key) {
    const NoKeys none;
    const WithEnv key("ANTHROPIC_API_KEY", "SECRET-1"), other_key("OTHER_KEY", "SECRET-2");
    Setup setup(R"({"providers":{
        "inline": {"base_url":"https://inline.example/v1","model":"m1","api_key":"SECRET-3"},
        "named": {"base_url":"https://named.example/v1","model":"m2","api_key_env":"OTHER_KEY"},
        "server": {"base_url":"http://127.0.0.1:9/v1","model":"m3"},
        "unset": {"base_url":"https://unset.example/v1","model":"m4","api_key_env":"UNSET_KEY"},
        "work": {"base_url":"https://work.example/v1","model":"m5","auth_mode":"aws_sigv4","aws_profile":"my-profile"}}})");
    const proteus::AppConfig cfg = *setup.overlay.load_config().value;
    AgentRig rig("proteus_provider_list", "");
    ModelFlags flags;
    flags.settings.api_key = "SECRET-4";
    proteus::use_provider(rig.cfg, "openai", proteus::provider_settings(cfg, "openai", flags.settings), &setup.store);
    auto agent = rig.agent();
    proteus::tui::TuiContext ctx;
    ctx.agent = agent.get();
    ctx.overlay = &setup.overlay;
    ctx.store = &setup.store;
    ctx.permissions = &rig.perms;
    Screen screen(ctx);

    // The rows of the list, such as "● openai  key from --api-key · gpt-6.2-sol"
    const auto row = [&](const std::string& provider, int columns = 110) {
        const std::string shown = screen.text(columns, 34);
        CHECK_CASE(!contains(shown, "SECRET"), shown);
        const size_t list = shown.find("Select Provider");
        const size_t at = list == std::string::npos ? list : shown.find(" " + provider + "  ", list);
        return at == std::string::npos ? "" : proteus::trim(shown.substr(at, shown.find('\n', at) - at));
    };
    const auto type = [&](const std::string& text) {
        for (const char c : text) screen.press(proteus::tui::KeyCode::Char, std::string(1, c));
    };
    const auto open_again = [&] {
        screen.press(proteus::tui::KeyCode::Escape);
        screen.send("/provider");
    };

    screen.send("/provider");
    const std::pair<const char*, const char*> expected[] = {
        {"anthropic", "key from ANTHROPIC_API_KEY · claude-"}, {"bedrock-mantle", "needs AWS credentials · "}, {"copilot", "not logged in · "},
        {"gemini", "no key: GEMINI_API_KEY isn't set · gemini-"}, {"inline", "key from config.json · m1"}, {"named", "key from OTHER_KEY · m2"},
        {"openai", "key from --api-key · gpt-"}, {"server", "m3"}, {"unset", "UNSET_KEY isn't set · m4"}, {"work", "AWS profile my-profile · m5"},
    };
    for (const auto& [provider, note] : expected) CHECK_CASE(row(provider).starts_with(std::string(provider) + "  " + note), std::string(provider) + ": " + row(provider));
    CHECK_CASE(contains(row("gemini", 60), "no key: GEMINI_API_KEY isn't set"), "a small window: " + row("gemini", 60));

    // What you type finds names and models. The notes have so many letters that they would fit nearly everything.
    type("openai");
    CHECK_CASE(!row("openai").empty() && row("anthropic").empty() && row("unset").empty(), screen.text());
    open_again();
    type("opus");
    CHECK_CASE(!row("anthropic").empty() && row("openai").empty(), screen.text());

    // The two logins for Copilot
    proteus::ensure_dir_recursive(none.home + "/.config/github-copilot");
    write_file_str(none.home + "/.config/github-copilot/apps.json", R"({"github.com:x":{"oauth_token":"SECRET"}})");
    open_again();
    CHECK_CASE(row("copilot").starts_with("copilot  another program's login · "), row("copilot"));
    setup.log_in_to_copilot();
    open_again();
    CHECK_CASE(row("copilot").starts_with("copilot  logged in · "), row("copilot"));
}

TEST(provider_list_puts_names_before_models) {
    const NoKeys none;
    Setup setup(R"({"providers":{"zeta":{"base_url":"http://127.0.0.1:9/v1","model":"gemini-like"}}})");
    AgentRig rig("proteus_provider_order", "");
    auto agent = rig.agent();
    proteus::tui::TuiContext ctx;
    ctx.agent = agent.get();
    ctx.overlay = &setup.overlay;
    ctx.store = &setup.store;
    ctx.permissions = &rig.perms;
    Screen screen(ctx);
    using proteus::tui::KeyCode;
    // The names in the list, from top to bottom
    const auto rows_for = [&](const std::string& typed) {
        screen.send("/provider");
        for (const char c : typed) screen.press(KeyCode::Char, std::string(1, c));
        const std::string shown = screen.text();
        std::string names;
        for (size_t at = shown.find('\n', shown.find("Select Provider")) + 1; shown.find("navigate", at) != std::string::npos; at = shown.find('\n', at) + 1) {
            const std::string line = shown.substr(at, shown.find('\n', at) - at);
            if (contains(line, "navigate")) break;
            const size_t name = line.find_first_not_of(" \xe2\x9d\xaf\x97\x8f");  // the marks in front: ❯ and ●
            names += line.substr(name, line.find(' ', name) - name) + " ";
        }
        return names;
    };

    // The model of bedrock-mantle is called openai.gpt-…
    EXPECT_EQ(rows_for("openai"), "openai bedrock-mantle ");
    screen.press(KeyCode::Enter);
    EXPECT_EQ(agent->config().provider_label(), "openai");
    EXPECT_EQ(rows_for("gemini"), "gemini zeta ");
    screen.press(KeyCode::Escape);
    EXPECT_EQ(rows_for(""), "anthropic bedrock-mantle copilot gemini openai zeta ");
}

TEST(enter_on_the_active_provider_changes_nothing) {
    const NoKeys none;
    Setup setup;
    const proteus::AppConfig cfg = *setup.overlay.load_config().value;
    for (const char* key : {"SECRET-flag", ""}) {
        // As with --model my-model --header "X-Mine: 1", and maybe --api-key
        AgentRig rig("proteus_provider_enter", "");
        ModelFlags flags;
        flags.settings.api_key = key;
        flags.settings.model = "my-model";
        flags.settings.headers = {{"X-Mine", "1"}};
        proteus::use_provider(rig.cfg, "openai", proteus::provider_settings(cfg, "openai", flags.settings), &setup.store);
        auto agent = rig.agent();
        proteus::tui::TuiContext ctx;
        ctx.agent = agent.get();
        ctx.overlay = &setup.overlay;
        ctx.store = &setup.store;
        ctx.permissions = &rig.perms;
        Screen screen(ctx);
        const auto choose_the_active_one = [&] {
            screen.send("/provider");
            CHECK_CASE(contains(screen.text(), "❯ ● openai  "), screen.text());
            screen.press(proteus::tui::KeyCode::Enter);
            const std::string shown = screen.text();
            CHECK_CASE(!contains(shown, "Select Provider") && !contains(shown, "SECRET"), shown);
            CHECK_CASE(agent->config().model == "my-model" && agent->config().extra_headers == flags.settings.headers, agent->config().model);
            EXPECT_EQ(screen.notices("Switched provider"), 0u);
            EXPECT_TRUE(proteus::last_choice(setup.store, setup.overlay).provider.empty());
        };
        choose_the_active_one();
        EXPECT_EQ(agent->config().api_key, key);
        if (*key) continue;

        // The user may add the missing key while Proteus runs. It counts only for the address that it was saved for.
        const auto save = [&](const std::string& entry) { write_file_str(setup.root + "/user/config.json", R"({"providers":{"openai":{)" + entry + "}}}"); };
        save(R"("api_key":"SECRET-other","base_url":"https://other.example/v1")");
        choose_the_active_one();
        CHECK_CASE(agent->config().api_key.empty() && agent->config().key_source.kind == KeyKind::Missing, "the key of another address");
        save(R"("api_key":"SECRET-new","model":"another-model")");
        choose_the_active_one();
        EXPECT_EQ(agent->config().api_key, "SECRET-new");
        EXPECT_EQ(screen.notices("openai is ready: key from config.json"), 1u);
        CHECK_CASE(!contains(screen.text(), "OPENAI_API_KEY"), "the steps to a key are no longer needed: " + screen.text());
    }
}

TEST(a_new_key_is_found_when_a_prompt_is_sent) {
    const NoKeys none;
    const WithEnv nowhere("HTTPS_PROXY", "http://127.0.0.1:9");
    Setup setup;
    const proteus::AppConfig cfg = *setup.overlay.load_config().value;
    AgentRig rig("proteus_new_key", "");
    proteus::use_provider(rig.cfg, "openai", proteus::provider_settings(cfg, "openai"), &setup.store);
    auto agent = rig.agent();
    proteus::tui::TuiContext ctx;
    ctx.agent = agent.get();
    ctx.overlay = &setup.overlay;
    ctx.store = &setup.store;
    ctx.permissions = &rig.perms;
    Screen screen(ctx);
    screen.send("THE PROMPT");
    EXPECT_EQ(screen.app.composer_text(), "THE PROMPT");
    write_file_str(setup.root + "/user/config.json", R"({"providers":{"openai":{"api_key":"SECRET"}}})");
    screen.press(proteus::tui::KeyCode::Enter);
    CHECK_CASE(screen.app.composer_text().empty() && agent->config().api_key == "SECRET", screen.text());
    EXPECT_TRUE(screen.wait_until([&] { return screen.notices("The proxy 127.0.0.1:9") == 1; }));

    // It can also be in a header.
    proteus::use_provider(rig.cfg, "openai", proteus::provider_settings(cfg, "openai"), &setup.store);
    rig.cfg.extra_headers = {{"X-Mine", "from --header"}};
    auto other = rig.agent();
    const std::string headers = R"({"providers":{"openai":{"headers":{"Authorization":"Bearer SECRET","X-Mine":"from config.json"}}}})";
    write_file_str(setup.root + "/user/config.json", headers);
    EXPECT_TRUE(other->find_missing_key(*setup.overlay.load_config().value));
    const std::map<std::string, std::string> expected = {{"Authorization", "Bearer SECRET"}, {"X-Mine", "from --header"}};
    EXPECT_TRUE(other->config().extra_headers == expected && other->config().key_source.from == "config.json");
}

TEST(typing_before_the_models_are_there_selects_the_first_match) {
    std::atomic<bool> answer{false};
    ScriptedServer server([&](const std::string&, const std::string&) -> std::string {
        for (int i = 0; i < 3000 && !answer; ++i) usleep(10000);
        const std::string body = R"({"data":[{"id":"alpha"},{"id":"beta-one"},{"id":"beta-two"},{"id":"beta-three"},{"id":"my-model"},{"id":"zeta"}]})";
        return "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
    });
    Setup setup(R"({"providers":{"local":{"base_url":")" + server.url() + R"(/v1","model":"my-model"}}})");
    const proteus::AppConfig cfg = *setup.overlay.load_config().value;
    AgentRig rig("proteus_models_late", "");
    proteus::use_provider(rig.cfg, "local", proteus::provider_settings(cfg, "local"), &setup.store);
    auto agent = rig.agent();
    const proteus::HttpClient http;
    proteus::tui::TuiContext ctx;
    ctx.agent = agent.get();
    ctx.overlay = &setup.overlay;
    ctx.store = &setup.store;
    ctx.permissions = &rig.perms;
    ctx.http = &http;
    Screen screen(ctx);
    const auto open_and_type = [&](const std::string& typed, const std::string& wait_for) {
        answer = false;
        screen.send("/model");
        for (const char c : typed) screen.press(proteus::tui::KeyCode::Char, std::string(1, c));
        answer = true;
        CHECK_CASE(screen.wait_until([&] { return contains(screen.text(), wait_for); }), screen.text());
    };
    open_and_type("", "zeta");
    CHECK_CASE(contains(screen.text(), "❯ ● my-model"), "nothing typed: the current model is selected\n" + screen.text());
    screen.press(proteus::tui::KeyCode::Escape);
    open_and_type("beta", "beta-two");
    screen.press(proteus::tui::KeyCode::Enter);
    EXPECT_EQ(agent->config().model, "beta-one");
}

TEST(a_new_session_looks_for_the_key_of_its_provider) {
    const NoKeys none;
    Setup setup;
    const std::string local = R"("local":{"base_url":"http://127.0.0.1:9/v1","model":"mock"})";
    const auto save = [&](const std::string& openai) { write_file_str(setup.root + "/user/config.json", "{\"providers\":{" + local + openai + "}}"); };
    save("");
    const proteus::AppConfig cfg = *setup.overlay.load_config().value;
    AgentRig rig("proteus_new_session_key", "");
    proteus::use_provider(rig.cfg, "local", proteus::provider_settings(cfg, "local"), &setup.store);
    auto agent = rig.agent();
    proteus::tui::TuiContext ctx;
    ctx.agent = agent.get();
    ctx.overlay = &setup.overlay;
    ctx.store = &setup.store;
    ctx.permissions = &rig.perms;
    {
        // The first session needs no key. The new one gets openai, which has none.
        ctx.new_sessions = {"openai", proteus::provider_settings(cfg, "openai")};
        Screen screen(ctx);
        CHECK_CASE(!contains(screen.text(), "has no key"), screen.text());
        screen.send("/new");
        EXPECT_EQ(agent->config().provider_label(), "openai");
        EXPECT_EQ(screen.notices("openai has no key: OPENAI_API_KEY isn't set."), 1u);

        // A key that was found while Proteus runs is still there after /new.
        save(R"(,"openai":{"api_key":"SECRET"})");
        screen.send("/provider");
        screen.press(proteus::tui::KeyCode::Enter);
        EXPECT_EQ(agent->config().api_key, "SECRET");
        screen.send("/new");
        CHECK_CASE(agent->config().api_key == "SECRET" && screen.notices("has no key") == 0, screen.text());
    }
    // The steps for one session don't stay for the next.
    ctx.new_sessions = {"local", proteus::provider_settings(cfg, "local")};
    agent->set_provider("gemini", proteus::provider_settings(cfg, "gemini"));
    agent->set_model("some-gemini");
    EXPECT_TRUE(rig.hooks.load_js_plugin_source("log", R"(export default (agent) => {
        for (const event of ["SessionStart", "SessionEnd"]) agent.on(event, (ctx) => { agent.setStatusSlot(event, ctx.model); });
    };)").ok());
    Screen screen(ctx);
    CHECK_CASE(contains(screen.text(), "gemini has no key"), screen.text());
    screen.send("/new");
    auto heard = rig.hooks.status_slots();
    CHECK_CASE(heard["SessionEnd"] == "some-gemini" && heard["SessionStart"] == "mock", "hooks heard of " + heard["SessionEnd"] + " and " + heard["SessionStart"]);
    CHECK_CASE(agent->config().provider_label() == "local" && !contains(screen.text(), "has no key"), screen.text());
}

}  // namespace
