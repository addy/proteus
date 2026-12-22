#pragma once

#include "core/background_work.hpp"
#include "core/result.hpp"
#include "net/http_client.hpp"
#include "store/store.hpp"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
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
    std::function<bool()> should_cancel = nullptr;     // true once the user doesn't want to sign in any more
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
    std::string stored_as;   // what is stored there, or was when it was read
};

// What a request to a server can use of its login.
struct OAuthAccess {
    std::string token;    // empty without a login that counts
    bool is_new = false;  // it comes straight from the login server, so asking for another one won't help
    std::string problem;  // why the login server couldn't renew the login this time
};

struct OAuthDiscovery {
    std::string resource_url;
    std::string auth_server_url;
    std::string issuer;         // how the login server names itself
    bool names_itself = false;  // in its answer to a login, too (RFC 9207)
    std::string authorization_endpoint;
    std::string token_endpoint;
    std::string registration_endpoint;
    std::string default_scope;
    std::vector<std::string> token_endpoint_auth_methods;
    bool client_id_metadata_document_supported = false;
};

// Utility functions (exposed for unit tests).
std::string base64_encode(const unsigned char* data, size_t len);
// Takes both alphabets, with or without padding and line breaks. Nothing if there is anything else in the text.
std::optional<std::string> base64_decode(std::string_view text);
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

    // Without an HTTP client, nobody can sign in and no login can be renewed.
    OAuthManager(const HttpClient* http, Store* store);
    explicit OAuthManager(const HttpClient& http, Store* store = nullptr) : OAuthManager(&http, store) {}
    ~OAuthManager() { finish(); }
    OAuthManager(const OAuthManager&) = delete;
    OAuthManager& operator=(const OAuthManager&) = delete;

    void set_authorize_handler(AuthorizeUrlHandler fn) { auth_handler_ = std::move(fn); }

    // The stored login that counts for this server, expired or not.
    std::optional<OAuthTokenSet> find_login(const OAuthServer& server) const;

    // Signs out of this server. Returns how many logins that removed. One without an address may be its login, too.
    Result<int> forget_login(const OAuthServer& server) const;

    // Removes every login stored for a server of this name, whichever project defined the server.
    Result<int> forget_logins(const std::string& name) const;

    // The token for a request to this server. Renews the login if it has expired, or if the server has `refused`
    // the token in it. Only one renewal of a login runs at a time, also if several running Proteus need one, and
    // everyone uses what it brings. `should_cancel` ends the wait but not the renewal, because the old login may
    // not count any more.
    OAuthAccess access(const OAuthServer& server,
                       const std::string& refused = "",
                       const std::function<bool()>& should_cancel = nullptr);

    // Waits up to 5 seconds for logins that are being renewed. None is renewed any more afterwards.
    void finish();

    // Runs full RFC 9728 + RFC 8414 discovery, DCR/CIMD (if needed), PKCE S256 loopback auth, and token exchange.
    Result<OAuthTokenSet> authenticate(const OAuthServer& server,
                                       const std::string& www_authenticate_header,
                                       const OAuthConfig& cfg) const;

    // Discovery helper (exposed for testing).
    Result<OAuthDiscovery> discover(
        const std::string& mcp_endpoint_url,
        const std::string& www_authenticate_header,
        bool insecure_skip_verify = false,
        const std::map<std::string, std::string>& extra_headers = {},
        const std::function<bool()>& should_cancel = nullptr) const;

private:
    Result<OAuthTokenSet> parse_token_response(const std::string& body,
                                               const std::string& client_id,
                                               const std::string& client_secret,
                                               const std::string& token_endpoint,
                                               const std::string& fallback_refresh,
                                               const std::string& auth_method = "") const;
    // Asks only the token endpoint that the login came from. The error has the HTTP status as its code.
    Result<OAuthTokenSet> refresh_token(const OAuthTokenSet& existing, bool insecure_skip_verify) const;

    struct Renewal {
        bool done = false;
        bool look_again = false;  // the stored login has changed
        OAuthAccess access;
    };
    using RenewalPtr = std::shared_ptr<Renewal>;
    RenewalPtr renew(const OAuthTokenSet& login, bool insecure_skip_verify);
    Renewal make_renewal(const OAuthTokenSet& login, bool insecure_skip_verify) const;

    // A login that replaces another one is saved only if that one is still stored. Returns false if it isn't.
    bool save_token(OAuthTokenSet& tok) const;
    std::optional<OAuthTokenSet> load_token(const std::string& store_key) const;
    std::string load_json(const std::string& store_key) const;
    Result<int> delete_token(const std::string& store_key) const;
    std::string lock_path(const std::string& store_key) const;

    const HttpClient* http_ = nullptr;
    Store* store_ = nullptr;
    AuthorizeUrlHandler auth_handler_;

    mutable std::mutex mu_;
    mutable std::map<std::string, std::string> unsaved_;  // logins that couldn't be saved. They count until the end
    std::map<std::string, RenewalPtr> renewals_;          // under way, by store key
    std::condition_variable renewed_cv_;
    std::atomic<int64_t> leaving_at_{INT64_MAX};
    BackgroundWork renewing_;
};

}  // namespace proteus
