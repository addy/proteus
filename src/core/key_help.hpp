// What to do if a provider needs a key and there is none: the steps for this system and shell.
#pragma once

#include "core/agent_loop.hpp"
#include "core/provider_choice.hpp"
#include "overlay/overlay.hpp"
#include "store/store.hpp"

#include <string>
#include <vector>

namespace proteus {

// What the steps depend on.
struct KeyPlace {
    std::string system;               // as in PlatformInfo: "windows", "macos", "linux" and others
    std::string shell;                // the name of the user's: "zsh", "bash", "fish" and others. "" if nobody knows it
    bool in_tui = false;              // where /provider works, but nothing else before the user has left
    std::string use = "--provider ";  // how the command line names a provider
};
KeyPlace this_key_place(bool in_tui);

struct KeyHelp {
    struct Line {
        std::string text;
        bool to_copy = false;  // a command or an address
    };
    std::string missing;      // "openai has no key: OPENAI_API_KEY isn't set." Empty if nothing is missing
    std::vector<Line> steps;  // every way to go on
};

// The help for this agent. `choice` says if somebody has named its provider. It looks again for a login for Copilot,
// because that may have been made in another terminal. A server of the user's own and AWS never need this help: only
// they know if a key is missing.
KeyHelp key_help(const AgentConfig& agent, const ProviderChoice& choice, const AppConfig& cfg, Store* store, const KeyPlace& place);

// The steps as text, one line each.
std::string steps_text(const KeyHelp& help);

// All of it for stderr, or "" if nothing is missing.
std::string key_report(const AgentConfig& agent, const ProviderChoice& choice, const AppConfig& cfg, Store* store,
                       const std::string& use = "--provider ");

}  // namespace proteus
