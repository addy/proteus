#include "core/sessions.hpp"

#include "core/json_compact.hpp"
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

namespace {

// The choice is in the KV table, in rows that belong to no session.
std::string choice_key(const OverlayFS& overlay) {
    const AppConfig project = overlay.written_config({Layer::Project});
    const bool has_own = !project.default_provider.empty() || !project.default_effort.empty() || !project.providers.empty();
    return "last_choice|" + overlay.packed_defaults() + "|" + (has_own ? overlay.project_root() : "");
}

// What config.json of the user and of the project say about the default, and about the provider that was picked.
std::string choice_defaults(const OverlayFS& overlay, const std::string& picked) {
    const auto all = overlay.load_config();
    const AppConfig written = overlay.written_config({Layer::User, Layer::Project});
    std::string text = written.default_provider + "\n" + written.default_effort;
    for (const auto& name : {all.ok() ? all.value->default_provider : std::string(), picked}) {
        const ProviderConfig entry = provider_entry(written, name);
        text += "\n" + entry.model + "\n" + entry.effort;
    }
    return text;
}

}  // namespace

ModelChoice last_choice(Store& store, const OverlayFS& overlay) {
    const std::string key = choice_key(overlay);
    const auto saved = store.kv_get("", key);
    if (!saved.ok() || !*saved.value) return {};
    yyjson_doc* doc = yyjson_read((**saved.value).c_str(), (**saved.value).size(), 0);
    yyjson_val* root = yyjson_doc_get_root(doc);
    ModelChoice last{json_str(root, "provider"), json_str(root, "model"), json_str(root, "effort")};
    const bool counts = json_str(root, "defaults") == choice_defaults(overlay, last.provider);
    yyjson_doc_free(doc);
    if (counts) return last;
    (void)store.kv_del("", key);  // or it would come back if config.json is changed back
    return {};
}

bool remember_choice(Store& store, const OverlayFS& overlay, const ModelChoice& picked) {
    ModelChoice now = last_choice(store, overlay);
    if (!picked.provider.empty()) {
        now.provider = picked.provider;
        now.model = picked.model;
    }
    if (!picked.effort.empty()) now.effort = picked.effort;
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_strcpy(doc, root, "provider", now.provider.c_str());
    yyjson_mut_obj_add_strcpy(doc, root, "model", now.model.c_str());
    yyjson_mut_obj_add_strcpy(doc, root, "effort", now.effort.c_str());
    yyjson_mut_obj_add_strcpy(doc, root, "defaults", choice_defaults(overlay, now.provider).c_str());
    const std::string json = serialize_mut(doc);
    yyjson_mut_doc_free(doc);
    return store.kv_set("", choice_key(overlay), json).ok();
}

void use_last_choice(Store& store, const OverlayFS& overlay, AppConfig& cfg, const ModelFlags& flags) {
    const ModelChoice last = last_choice(store, overlay);
    const auto change = [&](const std::string& provider, const std::string& model, const std::string& effort) {
        ProviderConfig entry = provider_entry(cfg, provider);
        if (!model.empty()) entry.model = model;
        if (!effort.empty()) entry.effort = effort;
        cfg.providers[provider] = entry;
    };
    const ProviderConfig& given = flags.settings;
    const bool by_flags = !flags.provider.empty() || !given.model.empty() || !given.base_url.empty() || !given.api_key.empty() ||
                          !given.api_mode.empty();
    if (const auto found = find_provider(cfg, last.provider); found.ok() && !last.provider.empty() && !by_flags) {
        cfg.default_provider = *found.value;
        change(*found.value, last.model, "");
    }
    const auto used = find_provider(cfg, flags.provider.empty() ? cfg.default_provider : flags.provider);
    if (used.ok() && !last.effort.empty()) change(*used.value, "", last.effort);
}

}  // namespace proteus
