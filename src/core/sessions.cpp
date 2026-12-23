#include "core/sessions.hpp"

#include "core/json_compact.hpp"
#include "security/path_policy.hpp"

#include <algorithm>

namespace proteus {

namespace {

// Opens a session that has been saved.
Result<std::string> open_saved_session(AgentLoop& agent, Store& store, const AppConfig& cfg, const std::string& id,
                                       const SessionRequest& request, const ModelFlags& flags) {
    using Opened = Result<std::string>;
    const auto lock = store.lock_session(id);  // so that nobody changes it between here and init_session()
    if (!lock.ok()) return Opened::Err(lock.error->message, lock.error->code);
    const auto saved = store.get_session(id);
    if (!saved.ok()) return Opened::Err(saved.error->message, saved.error->code);

    const SessionRecord& own = *saved.value;
    const auto own_provider = find_provider(cfg, own.provider);
    const auto provider = flags.provider.empty() ? own_provider : find_provider(cfg, flags.provider);
    const std::string gone = "was used with the provider \"" + own.provider + "\", which isn't in config.json any more. ";
    if (!provider.ok() && !flags.provider.empty()) return Opened::Err(provider.error->message);
    if (!provider.ok() && request.scripted) {
        return Opened::Err("Session " + id + " " + gone + "Add it there, or go on with another one: --provider <name>");
    }

    if (const auto right = request.check ? request.check(id) : Status::Ok(); !right.ok()) return Opened::Err(right.error->message);

    const auto choose_model = [&] {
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
    };
    if (const auto st = agent.init_session(id, "", false, request.ends_hooks, choose_model); !st.ok()) return Opened::Err(st.error->message);
    if (provider.ok()) return Opened::Ok("");
    return Opened::Ok("This session " + gone + "It goes on with " + agent.config().provider_label() + "/" + agent.config().model + ".");
}

}  // namespace

Result<std::string> open_session(AgentLoop& agent, Store& store, const AppConfig& cfg, const SessionRequest& request,
                                 const ModelFlags& flags) {
    using Opened = Result<std::string>;
    if (!store.is_open() && (request.newest || (!request.id.empty() && !request.create))) {
        return Opened::Err("Without the database, there is no saved session to go on with.");
    }
    std::string remark;
    if (request.newest) {
        const auto sessions = store.sessions_to_resume();
        if (!sessions.ok()) return Opened::Err(sessions.error->message);
        bool newer_one = false;  // open in another Proteus
        for (const auto& session : *sessions.value) {
            if (!same_path(session.workspace_path, agent.config().workspace_dir)) continue;
            auto opened = open_saved_session(agent, store, cfg, session.id, request, flags);
            if (opened.ok() && newer_one) {
                const std::string more = opened.value->empty() ? "" : " " + *opened.value;
                return Opened::Ok("The last session of this folder is open in another Proteus. This is the last one that isn't." + more);
            }
            if (opened.ok() || opened.error->code != kErrOpenElsewhere) return opened;
            newer_one = true;
        }
        const std::string why = newer_one ? "Every session of this folder is open in another Proteus"
                                          : "There is no session to go on with in this folder";
        if (request.scripted) return Opened::Err(why + ". Leave out --continue to start a new one.");
        remark = why + ", so this is a new one.";
    } else if (!request.id.empty() && store.is_open()) {
        auto opened = open_saved_session(agent, store, cfg, request.id, request, flags);
        if (opened.ok() || !request.create || opened.error->code != kErrNoSession) return opened;
    }
    if (const auto right = request.check ? request.check(request.id) : Status::Ok(); !right.ok()) return Opened::Err(right.error->message);
    const auto st = agent.init_session(request.id, "", request.create, request.ends_hooks);
    return st.ok() ? Opened::Ok(remark) : Opened::Err(st.error->message, st.error->code);
}

namespace {

// The choice is in the KV table, in rows that belong to no session. While a config.json isn't valid JSON, nobody can say
// which row it is and whether it still counts. Then this is empty.
std::string choice_key(const OverlayFS& overlay) {
    const auto loaded = overlay.written_config({Layer::Project});
    if (!loaded.ok() || !overlay.written_config({Layer::User}).ok()) return "";
    const AppConfig& project = *loaded.value;
    const bool has_own = !project.default_provider.empty() || !project.default_effort.empty() || !project.providers.empty();
    return "last_choice|" + overlay.packed_defaults() + "|" + (has_own ? overlay.project_root() : "");
}

// What config.json of the user and of the project say about the default, and about the provider that was picked.
std::string choice_defaults(const OverlayFS& overlay, const std::string& picked) {
    const auto all = overlay.load_config();
    const AppConfig written = overlay.written_config({Layer::User, Layer::Project}).value.value_or(AppConfig{});
    std::string text = written.default_provider + "\n" + written.default_effort;
    for (const auto& name : {all.ok() ? all.value->default_provider : std::string(), picked}) {
        const ProviderConfig entry = provider_entry(written, name);
        text += "\n" + entry.model + "\n" + entry.effort + "\n" + entry.base_url;
    }
    return text;
}

}  // namespace

ModelChoice last_choice(Store& store, const OverlayFS& overlay, bool* ended) {
    const std::string key = choice_key(overlay);
    if (key.empty()) return {};
    const auto saved = store.kv_get("", key);
    if (!saved.ok() || !*saved.value) return {};
    yyjson_doc* doc = yyjson_read((**saved.value).c_str(), (**saved.value).size(), 0);
    yyjson_val* root = yyjson_doc_get_root(doc);
    ModelChoice last{json_str(root, "provider"), json_str(root, "model"), json_str(root, "effort")};
    const bool counts = json_str(root, "defaults") == choice_defaults(overlay, last.provider);
    yyjson_doc_free(doc);
    if (ended) *ended = !counts;
    return counts ? last : ModelChoice{};
}

bool remember_choice(Store& store, const OverlayFS& overlay, const ModelChoice& picked) {
    const std::string key = choice_key(overlay);
    if (key.empty()) return false;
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
    return store.kv_set("", key, json).ok();
}

bool use_last_choice(Store& store, const OverlayFS& overlay, AppConfig& cfg, const ModelFlags& flags) {
    bool ended = false;
    const ModelChoice last = last_choice(store, overlay, &ended);
    if (ended) (void)store.kv_del("", choice_key(overlay));  // or it would come back if config.json is changed back
    const auto change = [&](const std::string& provider, const std::string& model, const std::string& effort) {
        ProviderConfig entry = provider_entry(cfg, provider);
        if (!model.empty()) entry.model = model;
        if (!effort.empty()) entry.effort = effort;
        cfg.providers[provider] = entry;
    };
    const ProviderConfig& given = flags.settings;
    const bool by_flags = !flags.provider.empty() || !given.model.empty() || !given.base_url.empty() || !given.api_key.empty() ||
                          !given.api_mode.empty();
    const auto found = find_provider(cfg, last.provider);
    const bool counts = found.ok() && !last.provider.empty() && !by_flags;
    if (counts) {
        cfg.default_provider = *found.value;
        change(*found.value, last.model, "");
    }
    const auto used = find_provider(cfg, flags.provider.empty() ? cfg.default_provider : flags.provider);
    if (used.ok() && !last.effort.empty()) change(*used.value, "", last.effort);
    return counts;
}

}  // namespace proteus
