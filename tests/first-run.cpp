// The first minutes with Proteus: which provider it takes, what it says without a key and about errors, and what
// words on the command line mean.
#include "mock_model.hpp"

#include "core/agent_loop.hpp"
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
#include <utility>
#include <vector>

namespace {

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
                            env + " sh '" + program_to_test() + "' -C '" + home + "/work' " + args + " >'" + home + "/out.txt' 2>'" +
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

}  // namespace
