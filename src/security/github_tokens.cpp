#include "security/github_tokens.hpp"

#include "llm/provider.hpp"
#include "net/http_client.hpp"
#include "security/project_trust.hpp"

#include <cctype>
#include <cstdlib>
#include <iterator>

namespace proteus {

namespace {

bool ght_holds_token(std::string_view text) {
    for (const char* prefix : {"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"}) {
        if (text.find(prefix) != std::string_view::npos) return true;
    }
    return text.starts_with("tid=") || text.find("proxy-ep=") != std::string_view::npos;  // Copilot
}

bool ght_key_is_github(const ProviderConfig& p) {
    return p.api_key.empty() ? is_github_token_variable(p.api_key_env) : ght_holds_token(p.api_key);
}

// enterprise_domain can be a host or an address.
std::string ght_domain_url(const std::string& domain) {
    return domain.empty() || domain.find("://") != std::string::npos ? domain : "https://" + domain;
}

}  // namespace

bool is_github_url(std::string_view url) {
    const std::string low = to_lower(url);
    if (!low.starts_with("https://")) return false;
    const std::string host = low.substr(8, low.find('/', 8) - 8);
    for (unsigned char c : host) {
        if (!std::isalnum(c) && c != '.' && c != '-') return false;
    }
    for (const char* domain : {"github.com", "githubcopilot.com", "ghe.com", "github.ai"}) {
        if (host == domain || host.ends_with(std::string(".") + domain)) return true;
    }
    return false;
}

bool is_same_server(std::string_view url, std::string_view other) {
    auto a = parse_url(url);
    auto b = parse_url(other);
    return a.ok() && b.ok() && a.value->scheme == b.value->scheme && a.value->port == b.value->port &&
           to_lower(a.value->host) == to_lower(b.value->host);
}

bool is_github_token_variable(const std::string& name) {
    const std::string low = to_lower(name);
    const bool github = low.find("github") != std::string::npos ||
                        low.find("copilot") != std::string::npos || low.starts_with("gh_");
    if (github && (low.ends_with("token") || low.ends_with("pat") || low.ends_with("key"))) return true;
    const char* value = name.empty() ? nullptr : std::getenv(name.c_str());
    return value && ght_holds_token(value);
}

void keep_github_tokens_home(AppConfig& cfg, const AppConfig& own, const std::string& own_file) {
    for (auto& [name, p] : cfg.providers) {
        const ProviderConfig mine = provider_entry(own, name);
        auto notice = [&, provider = name](const std::string& token, const std::string& url,
                                           const std::string& settings) {
            cfg.notices.push_back(printable_line(
                "Your " + token + " isn't sent to " + printable_host(url) +
                ", which this project's config names for provider '" + provider + "'. To allow it, set " +
                settings + " for '" + provider + "' in " + printable_path(own_file) + "."));
        };

        // Goes back to what the user has.
        const auto take_mine = [&](const char* setting, std::string ProviderConfig::*text) {
            p.*text = mine.*text;
            copy_source(setting, mine.from, p.from);
        };

        const bool is_copilot = canonical_provider_name(name) == "copilot";
        auto uses_copilot = [&](const ProviderConfig& c) { return is_copilot || c.auth_mode == "copilot"; };
        if (uses_copilot(p)) {
            auto allowed = [&](const std::string& url, const std::string& own_url) {
                return url.empty() || is_github_url(url) ||
                       (uses_copilot(mine) && (url == own_url || is_same_server(url, own_url)));
            };
            const std::string domain = ght_domain_url(p.enterprise_domain);
            if (!allowed(domain, ght_domain_url(mine.enterprise_domain))) {
                notice("GitHub Copilot login", domain, "enterprise_domain");
                take_mine("enterprise_domain", &ProviderConfig::enterprise_domain);
                take_mine("auth_mode", &ProviderConfig::auth_mode);
            }
            if (!allowed(p.base_url, mine.base_url)) {
                notice("GitHub Copilot login", p.base_url,
                       is_copilot ? "base_url" : "base_url and auth_mode");
                take_mine("base_url", &ProviderConfig::base_url);
                take_mine("auth_mode", &ProviderConfig::auth_mode);
            }
            if (uses_copilot(p)) continue;
        }

        const bool same_server = p.base_url == mine.base_url || is_same_server(p.base_url, mine.base_url);
        if (is_github_url(p.base_url) || (same_server && ght_key_is_github(mine))) continue;
        const bool from_project = !p.api_key.empty() && p.api_key != mine.api_key;
        if (!from_project && ght_key_is_github(p)) {
            notice(p.api_key.empty() ? "GitHub token $" + p.api_key_env : "GitHub token (api_key)",
                   p.base_url, "base_url and api_key_env");
            p.api_key.clear();
            p.api_key_env.clear();
            p.from.erase("api_key");
            p.from.erase("api_key_env");
        }
        for (auto h = p.headers.begin(); h != p.headers.end() && !same_server;) {
            const auto before = mine.headers.find(h->first);
            const bool own_token = before != mine.headers.end() && before->second == h->second &&
                                   ght_holds_token(h->second);
            if (own_token) notice("GitHub token (header " + h->first + ")", p.base_url, "base_url");
            if (own_token) p.from.erase("headers." + h->first);
            h = own_token ? p.headers.erase(h) : std::next(h);
        }
    }
}

}  // namespace proteus
