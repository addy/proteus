#include "core/sessions.hpp"

#include "security/path_policy.hpp"

#include <algorithm>

namespace proteus {

Result<std::string> open_session(AgentLoop& agent, Store& store, const AppConfig& cfg, const SessionRequest& request,
                                 const ModelFlags& flags) {
    using Opened = Result<std::string>;
    std::string id = request.id;
    if (!store.is_open() && (request.newest || (!id.empty() && !request.create))) {
        return Opened::Err("Without the database, there is no saved session to go on with.");
    }
    if (request.newest) {
        const auto sessions = store.sessions_to_resume();
        if (!sessions.ok()) return Opened::Err(sessions.error->message);
        const auto newest = std::find_if(sessions.value->begin(), sessions.value->end(), [&](const SessionRecord& s) {
            return same_path(s.workspace_path, agent.config().workspace_dir);
        });
        if (newest != sessions.value->end()) {
            id = newest->id;
        } else if (request.scripted) {
            return Opened::Err("There is no session to go on with in this folder. Leave out --continue to start one.");
        }
    }

    auto saved = Result<SessionRecord>::Err("");
    if (!id.empty() && store.is_open()) saved = store.get_session(id);
    if (!saved.ok()) {
        if (!id.empty() && !request.create) return Opened::Err(saved.error->message);
        const auto st = agent.init_session(id, "", request.create);
        if (!st.ok()) return Opened::Err(st.error->message);
        return Opened::Ok(request.newest ? "There is no session to go on with in this folder, so this is a new one." : "");
    }

    const SessionRecord& own = *saved.value;
    const auto own_provider = find_provider(cfg, own.provider);
    const auto provider = flags.provider.empty() ? own_provider : find_provider(cfg, flags.provider);
    const std::string gone = "was used with the provider \"" + own.provider + "\", which isn't in config.json any more. ";
    if (!provider.ok() && !flags.provider.empty()) return Opened::Err(provider.error->message);
    if (!provider.ok() && request.scripted) {
        return Opened::Err("Session " + id + " " + gone + "Add it there, or go on with another one: --provider <name>");
    }

    if (const auto st = agent.init_session(id); !st.ok()) return Opened::Err(st.error->message);
    std::string effort = agent.config().reasoning_effort;
    if (provider.ok()) {
        ProviderConfig changes = flags.settings;
        if (changes.model.empty() && own_provider.ok() && *provider.value == *own_provider.value) changes.model = own.model;
        const ProviderConfig settings = provider_settings(cfg, *provider.value, changes);
        if (*provider.value == agent.config().provider_label()) {
            agent.set_model(settings.model);  // the address and the key may come from the command line, so they stay
        } else {
            agent.set_provider(*provider.value, settings);
        }
        effort = settings.effort;
    }
    agent.set_reasoning_effort(own.effort && flags.settings.effort.empty() ? *own.effort : effort);
    if (provider.ok()) return Opened::Ok("");
    return Opened::Ok("This session " + gone + "It goes on with " + agent.config().provider_label() + "/" + agent.config().model + ".");
}

}  // namespace proteus
