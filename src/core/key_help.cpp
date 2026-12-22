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
    std::string only_in = "";  // the shell that understands it, if others don't. SHELL doesn't say which one runs now.
};

KeyCommand key_command(const std::string& variable, const KeyPlace& place) {
    const std::string value = "\"your key\"";
    const std::string line = "export " + variable + "=" + value;
    if (place.system == "windows") return {"setx " + variable + " " + value};
    if (place.shell == "fish") return {"set -Ux " + variable + " " + value, true, place.shell};
    if (place.shell == "zsh") return {"echo '" + line + "' >> ~/.zshrc"};
    // A terminal on macOS starts Bash as a login shell, and that doesn't read .bashrc.
    if (place.shell == "bash") return {"echo '" + line + "' >> " + (place.system == "macos" ? "~/.bash_profile" : "~/.bashrc")};
    if (place.shell == "csh" || place.shell == "tcsh") return {"setenv " + variable + " " + value, false, place.shell};
    if (place.shell == "nu") return {"$env." + variable + " = " + value, false, place.shell};
    if (place.shell == "pwsh") return {"$env:" + variable + " = " + value, false, place.shell};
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
    std::vector<std::pair<std::string, KeySource>> with_address;  // the ones whose key is probably for another server
    for (const auto& [other, entry] : cfg.providers) {
        const KeySource found = other == name ? KeySource{Kind::Missing} : find_key_source(other, provider_settings(cfg, other), store);
        if (found.kind == Kind::OtherProgram) elsewhere = other;
        else if (!found.address_from.empty()) with_address.emplace_back(other, found);
        else if (found.kind != Kind::Missing && found.kind != Kind::Unknown) ready.push_back(other);
    }
    const bool any = choice.no_key && ready.empty();  // nobody has named a provider, so each of them would do

    KeyHelp help;
    const auto say = [&](std::string text) { help.steps.push_back({std::move(text)}); };
    const auto copy = [&](const std::string& text) { help.steps.push_back({"     " + text, true}); };
    const auto use = [&](const std::string& other) { copy((place.in_tui ? "/provider " : place.use) + other); };
    help.missing = any ? "No provider has a key yet." : copilot ? name + " has no login." : describe_missing_key(name, source);

    if (!choice.picked.empty() && choice.picked != name) {
        say("You have picked " + choice.picked + " in the TUI, but that doesn't count here. Name it:");
        use(choice.picked);
        say("");
        std::erase(ready, choice.picked);
        if (elsewhere == choice.picked) elsewhere.clear();
    }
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
    for (const auto& [other, found] : with_address) {
        say(found.from + " is probably for the server in " + found.address_from + ". Proteus doesn't read that address. To use it" +
            (place.in_tui ? ", leave with Ctrl+C twice and add:" : ", add:"));
        copy("--provider " + other + " --base-url <address>");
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
    next(std::string(command.lasts ? "Save it" : "Set it") + (any ? " under the name in front of the page" : "") +
         (command.only_in.empty() ? ":" : ", in " + command.only_in + ":"));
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

std::string key_report(const AgentConfig& agent, const ProviderChoice& choice, const AppConfig& cfg, Store* store, const std::string& use) {
    KeyPlace place = this_key_place(false);
    place.use = use;
    const KeyHelp help = key_help(agent, choice, cfg, store, place);
    return help.missing.empty() ? "" : help.missing + "\n\n" + steps_text(help);
}

}  // namespace proteus
