#pragma once

#include "core/result.hpp"
#include "net/http_client.hpp"
#include "store/store.hpp"

#include <atomic>
#include <functional>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace proteus {

inline constexpr const char* kDefaultCimdClientId =
    "https://cdn.jsdelivr.net/gh/addy/proteus@main/assets/oauth-client.json";

struct OAuthConfig {
    std::string client_id;
    std::string client_secret;
    std::string scope;
    int callback_port = 0;  // 0 => ephemeral loopback port
    bool insecure_skip_verify = false;
    int auth_timeout_sec = 180;
    std::string callback_host = "127.0.0.1";  // "127.0.0.1" or "localhost"
    std::string redirect_uri;                 // optional explicit redirect_uri override
    std::map<std::string, std::string> extra_headers;  // e.g. X-Grafana-URL
    const std::atomic<bool>* cancel_flag = nullptr;    // optional cancellation flag for TUI exit
};

// The server a login is for. A login is used only at the address it was made for.
struct OAuthServer {
    std::string name;
    std::string url;
    bool from_project = false;  // defined by a project's mcp.json, not by the user
    bool insecure_skip_verify = false;
};

struct OAuthTokenSet {
    std::string access_token;
    std::string refresh_token;
    std::string token_type = "Bearer";
    std::string scope;
    std::string client_id;
    std::string client_secret;
    std::string token_endpoint;
    int64_t expires_at = 0;  // unix seconds (0 = unknown/no expiry)
    std::string token_endpoint_auth_method;  // "none", "client_secret_post", "client_secret_basic"
    std::string server_url;  // the server it is for; empty when saved by an older version
    std::string issuer;      // the authorization server it is from
    std::string store_key;   // where it is stored
};

struct OAuthDiscovery {
    std::string resource_url;
    std::string auth_server_url;
    std::string authorization_endpoint;
    std::string token_endpoint;
    std::string registration_endpoint;
    std::string default_scope;
    std::vector<std::string> token_endpoint_auth_methods;
    bool client_id_metadata_document_supported = false;
};

// Utility functions (exposed for unit tests).
std::string base64_encode(const unsigned char* data, size_t len);
std::string base64url_encode(const unsigned char* data, size_t len);
std::string generate_pkce_verifier();
std::string compute_pkce_s256_challenge(std::string_view verifier);
std::string url_encode(std::string_view s);
std::string url_decode(std::string_view s);

// Parses WWW-Authenticate header for RFC 9728 resource_metadata URL, scope & authorization_uri.
struct WwwAuthChallenge {
    std::string resource_metadata_url;
    std::string scope;
    std::string authorization_uri;
};
WwwAuthChallenge parse_www_authenticate(std::string_view header_val);

// Builds OS-specific argv for launching an HTTP(S) URL in the default browser.
// Returns empty vector for non-HTTP(S) URLs or URLs containing control characters.
std::vector<std::string> build_browser_launch_argv(std::string_view url,
                                                   bool is_windows,
                                                   bool is_macos);

// Launches system browser for an OAuth authorize URL (macOS open / Linux xdg-open / Windows rundll32).
void launch_browser_url(const std::string& url);

class OAuthManager {
public:
    // Optional hook called with the authorize URL (default: prints URL + launches OS browser).
    using AuthorizeUrlHandler = std::function<void(const std::string& authorize_url)>;

    OAuthManager(const HttpClient& http, Store* store = nullptr);

    void set_authorize_handler(AuthorizeUrlHandler fn) { auth_handler_ = std::move(fn); }

    // The stored login that counts for this server, expired or not.
    std::optional<OAuthTokenSet> find_login(const OAuthServer& server) const;

    // Signs out of this server. Returns how many logins that removed.
    Result<int> forget_login(const OAuthServer& server) const;

    // Removes every login stored for a server of this name, whichever project defined the server.
    Result<int> forget_logins(const std::string& name) const;

    // Checks stored token; refreshes automatically if expired and refresh_token is available.
    Result<std::optional<OAuthTokenSet>> get_valid_token(const OAuthServer& server) const;

    // Attempts to refresh a stored token even if expires_at has not yet elapsed (e.g. after 401).
    Result<std::optional<OAuthTokenSet>> try_refresh_stored_token(const OAuthServer& server) const;

    // Runs full RFC 9728 + RFC 8414 discovery, DCR/CIMD (if needed), PKCE S256 loopback auth, and token exchange.
    Result<OAuthTokenSet> authenticate(const OAuthServer& server,
                                       const std::string& www_authenticate_header,
                                       const OAuthConfig& cfg) const;

    // Explicit refresh helper. Asks only the token endpoint that the login came from.
    Result<OAuthTokenSet> refresh_token(const OAuthTokenSet& existing,
                                        bool insecure_skip_verify = false) const;

    // Discovery helper (exposed for testing).
    Result<OAuthDiscovery> discover(
        const std::string& mcp_endpoint_url,
        const std::string& www_authenticate_header,
        bool insecure_skip_verify = false,
        const std::map<std::string, std::string>& extra_headers = {}) const;

private:
    Result<OAuthTokenSet> parse_token_response(const std::string& body,
                                               const std::string& client_id,
                                               const std::string& client_secret,
                                               const std::string& token_endpoint,
                                               const std::string& fallback_refresh,
                                               const std::string& auth_method = "") const;
    void save_token(const OAuthTokenSet& tok) const;
    std::optional<OAuthTokenSet> load_token(const std::string& store_key) const;

    const HttpClient& http_;
    Store* store_ = nullptr;
    AuthorizeUrlHandler auth_handler_;
};

}  // namespace proteus
