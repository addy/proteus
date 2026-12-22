#pragma once

#include "core/result.hpp"
#include "net/http_client.hpp"
#include "overlay/overlay.hpp"
#include "store/store.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace proteus {

enum class ProviderAuthKind {
    ApiKey,
    AwsSigV4,
    GitHubCopilot,
};

struct AwsCredentials {
    std::string access_key_id;
    std::string secret_access_key;
    std::string session_token;
    int64_t expires_at = 0;  // unix seconds (0 = unknown/static)
};

struct CopilotTokenSet {
    std::string access_token;       // Short-lived Copilot session token (tid=...;proxy-ep=...)
    std::string refresh_token;      // Long-lived GitHub OAuth token (gho_... / ghu_...)
    std::string enterprise_domain;  // Optional GitHub Enterprise hostname
    int64_t expires_at = 0;         // Unix seconds (already padded with safety buffer)
    std::string source;             // "proteus", "env", "pi-auth", "copilot-config"
};

struct CopilotDevicePrompt {
    std::string user_code;
    std::string verification_uri;
    int expires_in = 900;
};

constexpr const char* kCopilotOAuthStoreKey = "provider:copilot";
constexpr const char* kCopilotSessionCacheStoreKey = "provider:copilot:session_cache";

// Low-level crypto helpers (powered by statically-linked mbedTLS, exposed for tests).
std::string hex_encode_lower(const unsigned char* data, size_t len);
std::string sha256_hex(std::string_view data);
std::string hmac_sha256_raw(std::string_view key, std::string_view data);

// Parses ISO-8601 UTC timestamp (e.g. "2026-12-19T03:45:44+00:00" or "...Z") to unix seconds.
int64_t parse_iso8601_utc(std::string_view ts);

// Signs an HttpRequest in-place using AWS Signature Version 4.
// Optional amz_date_override ("YYYYMMDDTHHMMSSZ") enables deterministic unit testing.
Status sign_aws_sigv4(HttpRequest& req,
                      const AwsCredentials& creds,
                      std::string_view region,
                      std::string_view service,
                      std::string_view amz_date_override = "");

// Resolves AWS credentials via cache -> env vars -> `aws configure export-credentials` -> ~/.aws/credentials.
Result<AwsCredentials> resolve_aws_credentials(const std::string& profile = "");

// Resolves AWS region via explicit config -> AWS_REGION / AWS_DEFAULT_REGION -> ~/.aws/config -> "us-east-1".
std::string resolve_aws_region(const std::string& configured_region, const std::string& profile = "");

// Fast non-network summary for `proteus --info`.
std::string aws_auth_status_summary(const ProviderConfig& pcfg);

// Parses `proxy-ep=...` inside a Copilot session token and converts `proxy.` -> `api.`.
std::string copilot_base_url_from_token(std::string_view token,
                                        std::string_view enterprise_domain = "");

// Standard VS Code Copilot Chat identification headers + dynamic X-Initiator.
std::vector<std::pair<std::string, std::string>> build_copilot_headers(bool is_agent_initiator);

// Exchanges a GitHub OAuth token for a short-lived Copilot session token via /copilot_internal/v2/token.
Result<CopilotTokenSet> copilot_exchange_token(const HttpClient& http,
                                               const std::string& github_token,
                                               const std::string& enterprise_domain = "",
                                               bool insecure_skip_verify = false,
                                               std::function<bool()> should_cancel = nullptr,
                                               bool given = false);  // the user has set the token, see copilot_login_error()

// Interactive GitHub OAuth Device Code flow (`proteus auth copilot`).
Result<CopilotTokenSet> copilot_login_device_flow(
    const HttpClient& http,
    Store* store,
    const std::string& enterprise_domain = "",
    bool insecure_skip_verify = false,
    std::function<void(const CopilotDevicePrompt&)> on_prompt = nullptr);

// Resolves a valid Copilot session token:
//   cache -> explicit key/env -> Proteus SQLite store -> local Copilot/Pi auth files (read-only).
Result<CopilotTokenSet> resolve_copilot_token(const HttpClient& http,
                                              Store* store,
                                              const std::string& explicit_token = "",
                                              const std::string& enterprise_domain = "",
                                              bool insecure_skip_verify = false,
                                              std::function<bool()> should_cancel = nullptr);

// Fast non-network summary for `proteus --info`.
std::string copilot_auth_status_summary(Store* store, const ProviderConfig& pcfg);

// Clears in-memory AWS & Copilot credential/model caches (useful for tests or logout).
void clear_provider_auth_caches();

// The environment variables that a provider's API key comes from. The first one that is set counts.
std::vector<std::string> api_key_variables(const std::string& name, const ProviderConfig& settings);
// The API key from the settings, or else from those variables; empty if there is none.
std::string find_api_key(const std::string& name, const ProviderConfig& settings);

// Where a provider's key comes from, as far as that shows without a request. This is for the user's eyes, so it never
// holds the key itself.
struct KeySource {
    enum class Kind {
        Unknown,       // only a request can tell: a server of the user's own may need no key, and AWS has many places for it
        Missing,       // the provider needs one, and there is none
        Settings,      // config.json or the command line
        Login,         // `proteus auth copilot`
        AwsProfile,    // one that is named in config.json or on the command line
        Environment,   // a variable, which other programs may use too
        OtherProgram,  // another program's login for Copilot
    };
    Kind kind = Kind::Unknown;
    // The variable, the profile, "config.json", "--api-key" or "--header". Without a key: the variable that could hold it.
    std::string from = "";
    // ANTHROPIC_BASE_URL or the like, if it names another server and so the variable with the key is probably for that
    // one. Proteus doesn't use these addresses.
    std::string address_from = "";
};
KeySource find_key_source(const std::string& name, const ProviderConfig& settings, Store* store);

// Whether one of these headers is where a provider looks for its key.
bool has_key_header(const std::map<std::string, std::string>& headers);

// What a missing key means: "openai has no key: OPENAI_API_KEY isn't set." And the error of a request that needs it.
std::string describe_missing_key(const std::string& name, const KeySource& source);
std::string missing_key_error(const std::string& name, const KeySource& source);

// Lists the models that a provider offers. Anthropic, Google and Copilot also report the limits of each
// model, which model_facts() uses from then on.
Result<std::vector<std::string>> fetch_provider_models(const HttpClient& http,
                                                       Store* store,
                                                       const std::string& provider_name,
                                                       const ProviderConfig& pcfg,
                                                       bool insecure_skip_verify = false,
                                                       std::function<bool()> should_cancel = nullptr);

}  // namespace proteus
