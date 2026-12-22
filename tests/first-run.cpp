// The first minutes with Proteus: which provider it takes, what it says without a key and about errors, and what
// words on the command line mean.
#include "mock_model.hpp"

#include "core/agent_loop.hpp"
#include "core/key_help.hpp"
#include "core/provider_choice.hpp"
#include "core/sessions.hpp"
#include "llm/provider_auth.hpp"
#include "overlay/overlay.hpp"
#include "store/store.hpp"
#include "tui/tui_app.hpp"

#include <cstdlib>
#include <memory>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

using proteus::KeyPlace;
using proteus::KeySource;
using proteus::ModelFlags;

// Every variable that can hold a key, and the folders with logins. They are empty until the end of the block.
struct NoKeys {
    std::string home = make_temp_dir("proteus_no_keys");
    WithEnv openai{"OPENAI_API_KEY", nullptr}, anthropic{"ANTHROPIC_API_KEY", nullptr}, gemini{"GEMINI_API_KEY", nullptr},
        google{"GOOGLE_API_KEY", nullptr}, bedrock{"AWS_BEARER_TOKEN_BEDROCK", nullptr}, copilot{"COPILOT_GITHUB_TOKEN", nullptr},
        aws_key{"AWS_ACCESS_KEY_ID", nullptr}, aws_secret{"AWS_SECRET_ACCESS_KEY", nullptr}, aws_profile{"AWS_PROFILE", nullptr},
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
                       const std::string& home = make_temp_dir("proteus_home")) {
    proteus::ensure_dir_recursive(home + "/.proteus");
    proteus::ensure_dir_recursive(home + "/work/.git");
    if (!config.empty()) write_file_str(home + "/.proteus/config.json", config);
    const std::string cmd = "env -i PATH=\"$PATH\" HOME='" + home + "' HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 " +
                            env + " sh '" + program_to_test() + "' " + args + " -C '" + home + "/work' >'" + home + "/out.txt' 2>'" +
                            home + "/err.txt' </dev/null";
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
        {"a key comes before that", {{"GEMINI_API_KEY", "k"}}, R"({"providers":{"local":{"base_url":"http://127.0.0.1:1","model":"m"}}})", false,
         "gemini: GEMINI_API_KEY is set" + openai_missing},
        {"a server whose key is missing", {}, R"({"providers":{"far":{"base_url":"https://far.test/v1","api_key_env":"FAR_KEY"}}})", false, "openai"},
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

TEST(banner_says_where_the_key_comes_from) {
    const NoKeys none;
    const WithEnv key("ANTHROPIC_API_KEY", "SECRET");
    const Setup setup;
    const proteus::AppConfig cfg = *setup.overlay.load_config().value;
    const proteus::ProviderChoice choice{"anthropic", "ANTHROPIC_API_KEY is set, and openai has no key"};

    ModelFlags flags;
    flags.settings.api_key = "SECRET";
    proteus::AgentConfig from_flag, from_variable;
    proteus::use_provider(from_flag, "openai", proteus::provider_settings(cfg, "openai", flags.settings));
    proteus::use_provider(from_variable, "anthropic", proteus::provider_settings(cfg, "anthropic"));
    EXPECT_EQ(proteus::provider_note({}, from_flag), "Key from --api-key");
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
    } cases[] = {
        {{"windows", ""}, R"(setx ANTHROPIC_API_KEY "your key")"},
        {{"windows", "bash"}, R"(setx ANTHROPIC_API_KEY "your key")"},  // Git Bash
        {{"macos", "zsh"}, R"(echo 'export ANTHROPIC_API_KEY="your key"' >> ~/.zshrc)"},
        {{"macos", "bash"}, R"(echo 'export ANTHROPIC_API_KEY="your key"' >> ~/.bash_profile)"},
        {{"linux", "bash"}, R"(echo 'export ANTHROPIC_API_KEY="your key"' >> ~/.bashrc)"},
        {{"linux", "zsh"}, R"(echo 'export ANTHROPIC_API_KEY="your key"' >> ~/.zshrc)"},
        {{"linux", "fish"}, R"(set -Ux ANTHROPIC_API_KEY "your key")"},
        {{"linux", "dash"}, R"(export ANTHROPIC_API_KEY="your key")"},
        {{"freebsd", ""}, R"(export ANTHROPIC_API_KEY="your key")"},
    };
    for (const auto& c : cases) {
        const auto help = setup.key_help("", c.place);
        CHECK_CASE(contains(steps_text(help), "     " + c.command + "\n"), c.place.system + ", " + c.place.shell + ": " + steps_text(help));
        // What is to be copied is marked, and nothing else.
        for (const auto& line : help.steps) CHECK_CASE(line.to_copy == line.text.starts_with("     "), line.text);
    }
    const WithEnv shell("SHELL", "/usr/local/bin/fish");
    EXPECT_EQ(proteus::this_key_place(true).shell, "fish");
    EXPECT_EQ(proteus::this_key_place(true).system, proteus::get_platform_info().os_name);
}

TEST(without_a_key_every_way_to_one_is_named) {
    const NoKeys none;
    const std::string pages[] = {"https://platform.claude.com/keys/api-keys", "https://aistudio.google.com/apikey", "https://platform.openai.com/api-keys"};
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

    const auto help = proteus::key_help(rig.cfg, ctx.choice, cfg, &setup.store, proteus::this_key_place(true));
    EXPECT_TRUE(!help.missing.empty());
    for (const auto& [columns, rows] : {std::pair{110, 34}, {80, 24}}) {
        const std::string shown = screen.text(columns, rows);
        CHECK_CASE(contains(shown, help.missing) && contains(shown, "Ask Proteus"), shown);
        for (const auto& line : help.steps) CHECK_CASE(contains(shown, line.text), std::to_string(columns) + " columns, no \"" + line.text + "\":\n" + shown);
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
        CHECK_CASE(run.code == 1 && run.out.empty(), std::string(args) + ": " + std::to_string(run.code) + " " + run.out);
        for (const char* part : {"proteus: No provider has a key yet.\n", "\n     proteus auth copilot\n", ">> ~/.zshrc\n"}) {
            CHECK_CASE(contains(run.err, part), std::string(args) + ", no \"" + part + "\": " + run.err);
        }
    }
    for (const char* args : {"--provider gemini --print hi", "models gemini"}) {
        const auto run = run_program("", env + " ANTHROPIC_API_KEY=SECRET", args);
        CHECK_CASE(run.code == 1 && run.out.empty() && run.err.starts_with("proteus: gemini has no key: GEMINI_API_KEY isn't set.\n") &&
                       contains(run.err, "\n     --provider anthropic\n") && !contains(run.err, "SECRET"),
                   std::string(args) + ": " + run.err);
    }
    EXPECT_EQ(proxy.count(), 0u);

    // A server that may need no key starts without a word.
    ScriptedServer local([](const std::string&, const std::string&) { return chat_text("from here"); });
    const auto run = run_program("", env, "--no-mcp --base-url " + local.url() + "/v1 --model m --print hi");
    CHECK_CASE(run.code == 0 && run.out == "from here\n" && run.err.empty(), "own server: " + run.out + run.err);
}

}  // namespace
