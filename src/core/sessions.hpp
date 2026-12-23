// Which session a start opens, and which provider, model and effort it gets.
#pragma once

#include "core/agent_loop.hpp"
#include "core/result.hpp"
#include "overlay/overlay.hpp"
#include "store/store.hpp"

#include <functional>
#include <string>

namespace proteus {

// What the command line says about the model. It wins over everything that is saved.
struct ModelFlags {
    std::string provider;     // --provider
    ProviderConfig settings;  // --model, --effort, --base-url and so on
};

// What new sessions get in this run: a provider with its settings, the model and the effort among them. A session
// that is resumed has its own.
struct SessionModel {
    std::string provider = "";
    ProviderConfig settings = {};
};

struct SessionRequest {
    std::string id = "";    // empty: a new session
    bool create = false;    // starts it if there is none with this ID
    bool newest = false;    // instead of an ID: the one that was used last in this folder
    bool scripted = false;  // nobody sees that it's another provider or a new session, so that is an error
    AgentLoop::EndsHooks ends_hooks = {};
    // Asked about the session that is about to start, before anything has happened. An error leaves everything as it is.
    std::function<Status(const std::string& session_id)> check = {};
};

// Opens a session. A saved one goes on with the provider, model and effort that it used last, unless the flags
// say otherwise. Returns a remark for the user, or "" if there is nothing to say. If it fails, the agent keeps
// the session that it has.
Result<std::string> open_session(AgentLoop& agent, Store& store, const AppConfig& cfg, const SessionRequest& request,
                                 const ModelFlags& flags = {});

// What was picked last with /provider, /model and /effort. New sessions in the TUI and in --chat start with it. It
// ends when config.json gets other defaults. A project with model settings of its own has its own choice, and so
// has a packed program.
struct ModelChoice {
    std::string provider = "";  // empty: none was picked
    std::string model = "";     // empty: the one that config.json has for the provider
    std::string effort = "";    // empty: none was picked; "default": the model's own
};
// Empty if there is none, if it doesn't count any more (then `ended` is set), or while a config.json isn't valid JSON.
ModelChoice last_choice(Store& store, const OverlayFS& overlay, bool* ended = nullptr);

// Saves the parts of a choice that aren't empty. Returns false if it can't be saved.
bool remember_choice(Store& store, const OverlayFS& overlay, const ModelChoice& picked);

// Changes the defaults in `cfg` to the last choice, and forgets it if it doesn't count any more. If the flags say
// anything about the provider or the model, only its effort counts. Returns whether the default provider is the one
// that was picked.
bool use_last_choice(Store& store, const OverlayFS& overlay, AppConfig& cfg, const ModelFlags& flags);

}  // namespace proteus
