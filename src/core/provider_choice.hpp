// Which provider a new session takes if nobody has named one, and what the user reads about it.
#pragma once

#include "core/sessions.hpp"
#include "llm/provider_auth.hpp"
#include "overlay/overlay.hpp"
#include "store/store.hpp"

#include <string>

namespace proteus {

struct ProviderChoice {
    std::string provider = "";  // empty: there was nothing to choose, so the default one stays
    std::string why = "";       // "ANTHROPIC_API_KEY is set, and openai has no key"
    bool no_key = false;        // nobody has named a provider, and none has a key
    std::string picked = "";    // the one that was picked in the TUI, if a script needs to be told which one to use
};

// If the default provider has no key, takes the first one that has, and makes it the default in `cfg`. What the user
// has given Proteus itself (a key in config.json, a login, the address of a server) comes before a key in the
// environment, and then the name decides. A login of another program doesn't count, and neither does a key that is for
// another address. Nothing changes if config.json or the flags say which provider it is, if a config.json can't be read
// or isn't valid JSON, or if the program was packed with a name or a default of its own.
//
// Only for the start: a session never changes its provider by itself.
ProviderChoice choose_provider(AppConfig& cfg, const OverlayFS& overlay, const ModelFlags& flags, Store* store);

// Settles the defaults in `cfg`: what was picked last, and if that names no provider, the one that choose_provider()
// takes. The effort that was picked last goes to whichever of them is used. Without a user, as in a script, nothing that
// was picked counts. But then nothing is chosen either that the user has turned away from.
ProviderChoice choose_defaults(AppConfig& cfg, const OverlayFS& overlay, const ModelFlags& flags, Store& store, bool has_user);

// The choice as a sentence: "Using anthropic, because ANTHROPIC_API_KEY is set, and openai has no key."
std::string choice_notice(const ProviderChoice& choice);

// What the welcome screen says below the provider: why it was chosen, or else where its key comes from. May be empty.
std::string provider_note(const ProviderChoice& choice, const AgentConfig& agent);

// The key of a provider in the list of /provider: "key from OPENAI_API_KEY" or "no key: OPENAI_API_KEY isn't set". Empty
// for a server that has no key and probably needs none.
std::string key_note(const std::string& name, const ProviderConfig& settings, const KeySource& source);

}  // namespace proteus
