#pragma once

#include "core/result.hpp"
#include "net/http_client.hpp"
#include "overlay/overlay.hpp"
#include "store/store.hpp"

#include <cstdint>
#include <functional>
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

struct CopilotModelLimits {
    int64_t max_context_window_tokens = 0;
    int64_t max_prompt_tokens = 0;
    int64_t max_output_tokens = 0;
    std::vector<std::string> supported_endpoints;

    int64_t effective_context_window() const {
        if (max_prompt_tokens > 0) return max_prompt_tokens;
        return max_context_window_tokens;
    }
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
                                               std::function<bool()> should_cancel = nullptr);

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

// Looks up cached Copilot /models limits for `model` (populated by fetch_provider_models).
std::optional<CopilotModelLimits> lookup_copilot_model_limits(std::string_view model);

// Fast non-network summary for `proteus --info`.
std::string copilot_auth_status_summary(Store* store, const ProviderConfig& pcfg);

// Clears in-memory AWS & Copilot credential/model caches (useful for tests or logout).
void clear_provider_auth_caches();

// Lists available models from GET /models for bedrock-mantle, copilot, or openai-compatible providers.
Result<std::vector<std::string>> fetch_provider_models(const HttpClient& http,
                                                       Store* store,
                                                       const std::string& provider_name,
                                                       const ProviderConfig& pcfg,
                                                       bool insecure_skip_verify = false,
                                                       std::function<bool()> should_cancel = nullptr);

}  // namespace proteus
