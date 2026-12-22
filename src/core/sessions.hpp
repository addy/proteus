// Going on with a saved session, and the provider, model and effort that it gets.
#pragma once

#include "core/agent_loop.hpp"
#include "core/result.hpp"
#include "overlay/overlay.hpp"
#include "store/store.hpp"

#include <string>

namespace proteus {

// What the command line says about the model. It wins over everything that is saved.
struct ModelFlags {
    std::string provider;     // --provider
    ProviderConfig settings;  // --model, --effort, --base-url and so on
};

struct SessionRequest {
    std::string id = "";    // empty: a new session
    bool create = false;    // starts it if there is none with this ID
    bool newest = false;    // instead of an ID: the one that was used last in this folder
    bool scripted = false;  // nobody is there to read a remark, so what it would say is an error
};

// Opens a session. A saved one goes on with the provider, model and effort that it used last, unless the flags
// say otherwise. Returns a remark for the user, or "" if there is nothing to say. If it fails, the agent keeps
// the session that it has.
Result<std::string> open_session(AgentLoop& agent, Store& store, const AppConfig& cfg, const SessionRequest& request,
                                 const ModelFlags& flags = {});

}  // namespace proteus
