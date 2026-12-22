#include "core/provider_choice.hpp"

namespace proteus {

ProviderChoice choose_provider(AppConfig& cfg, const OverlayFS& overlay, const ModelFlags& flags, Store* store) {
    using Kind = KeySource::Kind;
    const ProviderConfig& given = flags.settings;
    const auto written = overlay.written_config({Layer::User, Layer::Project});  // an error if it can't be read
    const bool named = !flags.provider.empty() || !given.base_url.empty() || !given.api_key.empty() || !given.api_mode.empty() ||
                       !written.ok() || !written.value->default_provider.empty() || !overlay.packed_defaults().empty();
    if (named) return {};
    const auto source_of = [&](const std::string& name) { return find_key_source(name, provider_settings(cfg, name, given), store); };
    const std::string usual = cfg.default_provider;
    if (const Kind kind = source_of(usual).kind; kind != Kind::Missing && kind != Kind::OtherProgram) return {};

    std::string why;
    int best = 3;  // the group of the provider in cfg.default_provider: 0 is what the user has given Proteus
    for (const auto& [name, entry] : cfg.providers) {
        const KeySource source = source_of(name);
        int group = 3;
        std::string reason;
        switch (source.kind) {
            case Kind::Settings:
                group = 0;
                reason = "it has a key in " + source.from;
                break;
            case Kind::Login:
                group = 0;
                reason = "you are logged in";
                break;
            case Kind::AwsProfile:
                group = 0;
                reason = "it uses the AWS profile " + source.from;
                break;
            case Kind::Environment:
                group = 1;
                reason = source.from + " is set";
                break;
            case Kind::Unknown:
                // A server that the user has added without naming a key probably needs none. In the other cases,
                // something could be missing.
                if (source.from.empty()) group = 2;
                reason = "it is in config.json";
                break;
            case Kind::Missing:
            case Kind::OtherProgram: break;
        }
        if (group >= best) continue;
        best = group;
        why = reason;
        cfg.default_provider = name;
    }
    if (why.empty()) return {.no_key = true};
    return {.provider = cfg.default_provider, .why = why + ", and " + usual + " has no key"};
}

std::string choice_notice(const ProviderChoice& choice) { return "Using " + choice.provider + ", because " + choice.why + "."; }

std::string provider_note(const ProviderChoice& choice, const AgentConfig& agent) {
    using Kind = KeySource::Kind;
    if (!choice.provider.empty() && choice.provider == agent.provider_label()) return "Chosen because " + choice.why;
    const KeySource& source = agent.key_source;
    switch (source.kind) {
        case Kind::Settings:
        case Kind::Environment: return "Key from " + source.from;
        case Kind::Login: return "Logged in with `proteus auth copilot`";
        case Kind::AwsProfile: return "AWS profile " + source.from;
        case Kind::OtherProgram: return "With another program's login for GitHub Copilot";
        case Kind::Unknown:
        case Kind::Missing: break;
    }
    return "";
}

}  // namespace proteus
