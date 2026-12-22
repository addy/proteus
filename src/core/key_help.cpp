#include "core/key_help.hpp"

#include "llm/error_text.hpp"

#include <cstdlib>
#include <utility>

namespace proteus {

namespace {

// How to give Proteus a key. Some commands save it. The others are for shells whose start file Proteus doesn't know:
// they set the key only for this terminal.
struct KeyCommand {
    std::string line;
    bool lasts = true;
};

KeyCommand key_command(const std::string& variable, const KeyPlace& place) {
    const std::string value = "\"your key\"";
    const std::string line = "export " + variable + "=" + value;
    if (place.system == "windows") return {"setx " + variable + " " + value};
    if (place.shell == "fish") return {"set -Ux " + variable + " " + value};
    if (place.shell == "zsh") return {"echo '" + line + "' >> ~/.zshrc"};
    // A terminal on macOS starts Bash as a login shell, and that doesn't read .bashrc.
    if (place.shell == "bash") return {"echo '" + line + "' >> " + (place.system == "macos" ? "~/.bash_profile" : "~/.bashrc")};
    if (place.shell == "csh" || place.shell == "tcsh") return {"setenv " + variable + " " + value, false};
    if (place.shell == "nu") return {"$env." + variable + " = " + value, false};
    if (place.shell == "pwsh") return {"$env:" + variable + " = " + value, false};
    return {line, false};
}

}  // namespace

KeyPlace this_key_place(bool in_tui) {
    const char* path = std::getenv("SHELL");
    std::string shell = path ? path : "";
    shell.erase(0, shell.find_last_of('/') + 1);
    return {get_platform_info().os_name, shell, in_tui};
}

KeyHelp key_help(const AgentConfig& agent, const ProviderChoice& choice, const AppConfig& cfg, Store* store, const KeyPlace& place) {
    using Kind = KeySource::Kind;
    const KeySource& source = agent.key_source;
    const std::string name = agent.provider_label();
    const bool copilot = agent.auth_kind == ProviderAuthKind::GitHubCopilot;
    if (source.kind != Kind::Missing) return {};
    if (copilot && find_key_source(name, provider_settings(cfg, name), store).kind != Kind::Missing) return {};

    std::vector<std::string> ready;  // the other providers that have a key
    std::string elsewhere;           // the one that another program is logged in to
    for (const auto& [other, entry] : cfg.providers) {
        const Kind kind = other == name ? Kind::Missing : find_key_source(other, provider_settings(cfg, other), store).kind;
        if (kind == Kind::OtherProgram) elsewhere = other;
        else if (kind != Kind::Missing && kind != Kind::Unknown) ready.push_back(other);
    }
    const bool any = choice.no_key && ready.empty();  // nobody has named a provider, so each of them would do

    KeyHelp help;
    const auto say = [&](std::string text) { help.steps.push_back({std::move(text)}); };
    const auto copy = [&](const std::string& text) { help.steps.push_back({"     " + text, true}); };
    const auto use = [&](const std::string& other) { copy((place.in_tui ? "/provider " : "--provider ") + other); };
    help.missing = any ? "No provider has a key yet." : copilot ? name + " has no login." : describe_missing_key(name, source);

    if (!ready.empty()) {
        say(place.in_tui ? "Take another provider, which has a key:" : "Name another provider, which has a key:");
        for (const auto& other : ready) use(other);
        say("");
    }
    if (!elsewhere.empty()) {
        say(std::string("Another program is logged in to GitHub Copilot. To use its login") + (place.in_tui ? ":" : ", add:"));
        use(elsewhere);
        say("");
    }
    if (any || copilot) {
        say(std::string("To log in to GitHub Copilot") + (place.in_tui ? ", leave with Ctrl+C twice and run:" : ":"));
        copy("proteus auth copilot");
        if (copilot) {
            say("A script can have a GitHub token in COPILOT_GITHUB_TOKEN instead.");
            return help;
        }
        say("");
    }

    const ProviderPages& pages = provider_pages(agent.provider);
    const std::string variable = any ? provider_pages(ProviderKind::Anthropic).variable : source.from.empty() ? pages.variable : source.from;
    int step = 0;
    const auto next = [&](const std::string& text) { say("  " + std::to_string(++step) + ". " + text); };
    say(any ? "To use an API key:" : "To give " + name + " a key:");
    if (any) {
        next("Create one at one of these pages:");
        for (const ProviderKind api : {ProviderKind::Anthropic, ProviderKind::Gemini, ProviderKind::OpenAIChat}) {
            const std::string name_of_variable = provider_pages(api).variable;
            copy(name_of_variable + std::string(19 - name_of_variable.size(), ' ') + provider_pages(api).keys);
        }
    } else {
        next("Create one:");
        copy(pages.keys);
        if (source.from.empty()) {
            next("Name a variable for it in config.json, in the entry of " + name + ":");
            copy("\"api_key_env\": \"" + variable + "\"");
        }
    }
    const KeyCommand command = key_command(variable, place);
    if (!command.lasts && place.in_tui) next("Leave with Ctrl+C twice.");
    next(std::string(command.lasts ? "Save it" : "Set it") + (any ? " under the name in front of the page:" : ":"));
    copy(command.line);
    next(command.lasts ? "Open a new terminal and start Proteus again." : "Start Proteus again in the same terminal.");
    if (!command.lasts) next("To keep the key, put that line into your shell's start file.");
    if (any) {
        say("");
        say("Also: --provider bedrock-mantle (AWS), --base-url (own server)");
    }
    return help;
}

std::string steps_text(const KeyHelp& help) {
    std::string text;
    for (const auto& line : help.steps) text += (text.empty() ? "" : "\n") + line.text;
    return text;
}

std::string key_report(const AgentConfig& agent, const ProviderChoice& choice, const AppConfig& cfg, Store* store) {
    const KeyHelp help = key_help(agent, choice, cfg, store, this_key_place(false));
    return help.missing.empty() ? "" : help.missing + "\n\n" + steps_text(help);
}

}  // namespace proteus
