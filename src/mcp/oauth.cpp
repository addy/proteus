#include "mcp/oauth.hpp"

#include "mbedtls/sha256.h"
#include "yyjson.h"

#include <arpa/inet.h>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <netinet/in.h>
#include <poll.h>
#include <spawn.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#endif

extern char** environ;

namespace proteus {

std::string base64url_encode(const unsigned char* data, size_t len) {
    static constexpr char kTbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    size_t i = 0;
    while (i + 3 <= len) {
        uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                     (static_cast<uint32_t>(data[i + 1]) << 8) |
                     static_cast<uint32_t>(data[i + 2]);
        out.push_back(kTbl[(v >> 18) & 0x3F]);
        out.push_back(kTbl[(v >> 12) & 0x3F]);
        out.push_back(kTbl[(v >> 6) & 0x3F]);
        out.push_back(kTbl[v & 0x3F]);
        i += 3;
    }
    if (i < len) {
        uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        if (i + 1 < len) v |= static_cast<uint32_t>(data[i + 1]) << 8;
        out.push_back(kTbl[(v >> 18) & 0x3F]);
        out.push_back(kTbl[(v >> 12) & 0x3F]);
        if (i + 1 < len) out.push_back(kTbl[(v >> 6) & 0x3F]);
    }
    return out;
}

std::string generate_pkce_verifier() {
    unsigned char raw[32]{};
    ssize_t n = getrandom(raw, sizeof(raw), 0);
    if (n != static_cast<ssize_t>(sizeof(raw))) {
        int64_t t = unix_now_ms();
        for (size_t i = 0; i < sizeof(raw); ++i) {
            raw[i] = static_cast<unsigned char>((t >> ((i % 8) * 8)) ^ (i * 37 + 13));
        }
    }
    return base64url_encode(raw, sizeof(raw));
}

std::string compute_pkce_s256_challenge(std::string_view verifier) {
    unsigned char hash[32]{};
    mbedtls_sha256(reinterpret_cast<const unsigned char*>(verifier.data()), verifier.size(),
                   hash, 0);
    return base64url_encode(hash, sizeof(hash));
}

std::string url_encode(std::string_view s) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size() * 3 / 2);
    for (unsigned char c : s) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[c >> 4]);
            out.push_back(kHex[c & 0x0F]);
        }
    }
    return out;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::string url_decode(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '+') {
            out.push_back(' ');
        } else if (s[i] == '%' && i + 2 < s.size()) {
            int hi = hex_val(s[i + 1]);
            int lo = hex_val(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
            out.push_back(s[i]);
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}

WwwAuthChallenge parse_www_authenticate(std::string_view header_val) {
    WwwAuthChallenge out;
    auto extract_param = [&](std::string_view key) -> std::string {
        std::string low = to_lower(header_val);
        std::string needle = to_lower(key) + "=";
        size_t pos = low.find(needle);
        if (pos == std::string::npos) return "";
        pos += needle.size();
        if (pos >= header_val.size()) return "";
        if (header_val[pos] == '"') {
            size_t end = header_val.find('"', pos + 1);
            if (end == std::string_view::npos) return "";
            return std::string(header_val.substr(pos + 1, end - pos - 1));
        }
        size_t end = header_val.find_first_of(", ", pos);
        return std::string(header_val.substr(pos, end == std::string_view::npos
                                                       ? std::string_view::npos
                                                       : end - pos));
    };
    out.resource_metadata_url = extract_param("resource_metadata");
    out.scope = extract_param("scope");
    return out;
}

void launch_browser_url(const std::string& url) {
    std::vector<std::string> argv_s;
#ifdef __COSMOPOLITAN__
    if (IsXnu()) {
        argv_s = {"open", url};
    } else if (IsWindows()) {
        argv_s = {"cmd.exe", "/c", "start", "", url};
    } else {
        argv_s = {"xdg-open", url};
    }
#elif defined(__APPLE__)
    argv_s = {"open", url};
#elif defined(_WIN32)
    argv_s = {"cmd.exe", "/c", "start", "", url};
#else
    argv_s = {"xdg-open", url};
#endif
    std::vector<char*> argv;
    for (auto& s : argv_s) argv.push_back(s.data());
    argv.push_back(nullptr);
    pid_t pid = -1;
    (void)posix_spawnp(&pid, argv[0], nullptr, nullptr, argv.data(), environ);
}

namespace {

static std::string origin_of(const ParsedUrl& u) {
    std::string out = u.scheme + "://" + u.host;
    bool def_port = (u.scheme == "https" && u.port == 443) ||
                    (u.scheme == "http" && u.port == 80);
    if (!def_port) out += ":" + std::to_string(u.port);
    return out;
}

static std::string json_str(yyjson_val* obj, const char* key) {
    if (!obj) return "";
    yyjson_val* v = yyjson_obj_get(obj, key);
    return yyjson_is_str(v) ? yyjson_get_str(v) : "";
}

static int64_t json_i64(yyjson_val* obj, const char* key) {
    if (!obj) return 0;
    yyjson_val* v = yyjson_obj_get(obj, key);
    if (yyjson_is_sint(v)) return yyjson_get_sint(v);
    if (yyjson_is_uint(v)) return static_cast<int64_t>(yyjson_get_uint(v));
    return 0;
}

static std::string serialize_mut(yyjson_mut_doc* doc) {
    size_t len = 0;
    char* raw = yyjson_mut_write(doc, 0, &len);
    std::string out;
    if (raw) {
        out.assign(raw, len);
        std::free(raw);
    }
    return out;
}

static std::map<std::string, std::string> parse_query_params(std::string_view target) {
    std::map<std::string, std::string> params;
    size_t q = target.find('?');
    if (q == std::string_view::npos) return params;
    std::string_view qs = target.substr(q + 1);
    size_t pos = 0;
    while (pos < qs.size()) {
        size_t amp = qs.find('&', pos);
        std::string_view pair = (amp == std::string_view::npos)
                                    ? qs.substr(pos)
                                    : qs.substr(pos, amp - pos);
        pos = (amp == std::string_view::npos) ? qs.size() : amp + 1;
        size_t eq = pair.find('=');
        if (eq == std::string_view::npos) {
            params[url_decode(pair)] = "";
        } else {
            params[url_decode(pair.substr(0, eq))] = url_decode(pair.substr(eq + 1));
        }
    }
    return params;
}

struct LoopbackServer {
    int fd = -1;
    int port = 0;

    ~LoopbackServer() {
        if (fd >= 0) close(fd);
    }

    Status bind_listen(int requested_port) {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return Status::Err("OAuth loopback socket() failed");

        int opt = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

        struct sockaddr_in addr {};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(static_cast<uint16_t>(requested_port));
        if (bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
            return Status::Err(std::string("OAuth loopback bind() failed: ") + std::strerror(errno));
        }
        if (listen(fd, 4) != 0) {
            return Status::Err("OAuth loopback listen() failed");
        }
        socklen_t alen = sizeof(addr);
        if (getsockname(fd, reinterpret_cast<struct sockaddr*>(&addr), &alen) != 0) {
            return Status::Err("OAuth loopback getsockname() failed");
        }
        port = ntohs(addr.sin_port);
        return Status::Ok();
    }

    Result<std::map<std::string, std::string>> wait_callback(int timeout_sec) {
        int64_t deadline = unix_now_ms() + static_cast<int64_t>(timeout_sec) * 1000;
        while (true) {
            int64_t rem = deadline - unix_now_ms();
            if (rem <= 0) {
                return Result<std::map<std::string, std::string>>::Err(
                    "Timed out waiting for OAuth browser callback");
            }
            struct pollfd pfd {};
            pfd.fd = fd;
            pfd.events = POLLIN;
            int rc = poll(&pfd, 1, static_cast<int>(rem > 500 ? 500 : rem));
            if (rc <= 0) continue;

            int client = accept(fd, nullptr, nullptr);
            if (client < 0) continue;

            char buf[8192]{};
            ssize_t n = recv(client, buf, sizeof(buf) - 1, 0);
            if (n <= 0) {
                close(client);
                continue;
            }
            std::string_view req(buf, static_cast<size_t>(n));
            size_t line_end = req.find("\r\n");
            std::string_view req_line =
                (line_end == std::string_view::npos) ? req : req.substr(0, line_end);
            size_t sp1 = req_line.find(' ');
            size_t sp2 = (sp1 == std::string_view::npos) ? std::string_view::npos
                                                         : req_line.find(' ', sp1 + 1);
            std::string_view target =
                (sp1 != std::string_view::npos && sp2 != std::string_view::npos)
                    ? req_line.substr(sp1 + 1, sp2 - sp1 - 1)
                    : "";

            // Ignore favicon requests from browsers.
            if (!target.starts_with("/callback")) {
                const char* nf = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                (void)send(client, nf, std::strlen(nf), 0);
                close(client);
                continue;
            }

            auto params = parse_query_params(target);
            bool ok = params.count("code") > 0;
            const char* html = ok
                ? "<html><body style='font-family:sans-serif;padding:2rem'>"
                  "<h2>Proteus authenticated</h2>"
                  "<p>Authorization succeeded. You may close this browser tab and return to your terminal.</p>"
                  "</body></html>"
                : "<html><body style='font-family:sans-serif;padding:2rem'>"
                  "<h2>Proteus authorization failed</h2>"
                  "<p>Check your terminal for error details.</p>"
                  "</body></html>";

            char resp[1024];
            int rlen = std::snprintf(
                resp, sizeof(resp),
                "HTTP/1.1 %s\r\nContent-Type: text/html; charset=utf-8\r\n"
                "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                ok ? "200 OK" : "400 Bad Request", std::strlen(html), html);
            (void)send(client, resp, static_cast<size_t>(rlen), 0);
            close(client);
            return Result<std::map<std::string, std::string>>::Ok(std::move(params));
        }
    }
};

}  // namespace

OAuthManager::OAuthManager(const HttpClient& http, Store* store) : http_(http), store_(store) {}

void OAuthManager::save_token(const std::string& server_id, const OAuthTokenSet& tok) const {
    if (!store_ || !store_->is_open()) return;
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_str(doc, root, "access_token", tok.access_token.c_str());
    yyjson_mut_obj_add_str(doc, root, "refresh_token", tok.refresh_token.c_str());
    yyjson_mut_obj_add_str(doc, root, "token_type", tok.token_type.c_str());
    yyjson_mut_obj_add_str(doc, root, "scope", tok.scope.c_str());
    yyjson_mut_obj_add_str(doc, root, "client_id", tok.client_id.c_str());
    yyjson_mut_obj_add_str(doc, root, "client_secret", tok.client_secret.c_str());
    yyjson_mut_obj_add_str(doc, root, "token_endpoint", tok.token_endpoint.c_str());
    yyjson_mut_obj_add_int(doc, root, "expires_at", tok.expires_at);
    std::string json = serialize_mut(doc);
    yyjson_mut_doc_free(doc);
    (void)store_->save_oauth_token(server_id, json, tok.expires_at);
}

std::optional<OAuthTokenSet> OAuthManager::load_token(const std::string& server_id) const {
    if (!store_ || !store_->is_open()) return std::nullopt;
    auto rec = store_->load_oauth_token(server_id);
    if (!rec.ok() || !rec.value->has_value()) return std::nullopt;
    const std::string& raw = (*rec.value)->token_json;
    yyjson_doc* doc = yyjson_read(raw.c_str(), raw.size(), 0);
    if (!doc) return std::nullopt;
    yyjson_val* root = yyjson_doc_get_root(doc);
    OAuthTokenSet tok;
    tok.access_token = json_str(root, "access_token");
    tok.refresh_token = json_str(root, "refresh_token");
    tok.token_type = json_str(root, "token_type");
    if (tok.token_type.empty()) tok.token_type = "Bearer";
    tok.scope = json_str(root, "scope");
    tok.client_id = json_str(root, "client_id");
    tok.client_secret = json_str(root, "client_secret");
    tok.token_endpoint = json_str(root, "token_endpoint");
    tok.expires_at = json_i64(root, "expires_at");
    yyjson_doc_free(doc);
    if (tok.access_token.empty()) return std::nullopt;
    return tok;
}

Result<OAuthTokenSet> OAuthManager::parse_token_response(const std::string& body,
                                                         const std::string& client_id,
                                                         const std::string& client_secret,
                                                         const std::string& token_endpoint,
                                                         const std::string& fallback_refresh) const {
    yyjson_doc* doc = yyjson_read(body.c_str(), body.size(), 0);
    if (!doc) return Result<OAuthTokenSet>::Err("Invalid JSON in OAuth token response");
    yyjson_val* root = yyjson_doc_get_root(doc);

    std::string err = json_str(root, "error");
    if (!err.empty()) {
        std::string desc = json_str(root, "error_description");
        yyjson_doc_free(doc);
        return Result<OAuthTokenSet>::Err("OAuth token error: " + err +
                                          (desc.empty() ? "" : (" (" + desc + ")")));
    }

    OAuthTokenSet tok;
    tok.access_token = json_str(root, "access_token");
    tok.refresh_token = json_str(root, "refresh_token");
    if (tok.refresh_token.empty()) tok.refresh_token = fallback_refresh;
    tok.token_type = json_str(root, "token_type");
    if (tok.token_type.empty()) tok.token_type = "Bearer";
    tok.scope = json_str(root, "scope");
    tok.client_id = client_id;
    tok.client_secret = client_secret;
    tok.token_endpoint = token_endpoint;
    int64_t expires_in = json_i64(root, "expires_in");
    if (expires_in > 0) {
        tok.expires_at = unix_now_sec() + expires_in;
    }
    yyjson_doc_free(doc);

    if (tok.access_token.empty()) {
        return Result<OAuthTokenSet>::Err("OAuth token response missing access_token");
    }
    return Result<OAuthTokenSet>::Ok(std::move(tok));
}

Result<OAuthTokenSet> OAuthManager::refresh_token(const std::string& server_id,
                                                  const OAuthTokenSet& existing,
                                                  bool insecure_skip_verify) const {
    if (existing.refresh_token.empty() || existing.token_endpoint.empty()) {
        return Result<OAuthTokenSet>::Err("No refresh_token or token_endpoint available");
    }

    std::string form = "grant_type=refresh_token&refresh_token=" + url_encode(existing.refresh_token);
    if (!existing.client_id.empty()) {
        form += "&client_id=" + url_encode(existing.client_id);
    }
    if (!existing.client_secret.empty()) {
        form += "&client_secret=" + url_encode(existing.client_secret);
    }

    HttpRequest req;
    req.method = "POST";
    req.url = existing.token_endpoint;
    req.insecure_skip_verify = insecure_skip_verify;
    req.headers.emplace_back("Content-Type", "application/x-www-form-urlencoded");
    req.headers.emplace_back("Accept", "application/json");
    req.body = std::move(form);

    auto resp = http_.request(req);
    if (!resp.ok()) return Result<OAuthTokenSet>::Err(resp.error->message);
    if (resp.value->meta.status_code < 200 || resp.value->meta.status_code >= 300) {
        return Result<OAuthTokenSet>::Err("OAuth refresh HTTP " +
                                          std::to_string(resp.value->meta.status_code) + ": " +
                                          resp.value->body);
    }
    auto parsed = parse_token_response(resp.value->body, existing.client_id, existing.client_secret,
                                       existing.token_endpoint, existing.refresh_token);
    if (parsed.ok()) save_token(server_id, *parsed.value);
    return parsed;
}

Result<std::optional<OAuthTokenSet>> OAuthManager::get_valid_token(
    const std::string& server_id,
    bool insecure_skip_verify) const {
    auto tok = load_token(server_id);
    if (!tok.has_value()) {
        return Result<std::optional<OAuthTokenSet>>::Ok(std::nullopt);
    }
    if (tok->expires_at == 0 || unix_now_sec() < (tok->expires_at - 60)) {
        return Result<std::optional<OAuthTokenSet>>::Ok(*tok);
    }
    if (!tok->refresh_token.empty() && !tok->token_endpoint.empty()) {
        auto refreshed = refresh_token(server_id, *tok, insecure_skip_verify);
        if (refreshed.ok()) {
            return Result<std::optional<OAuthTokenSet>>::Ok(*refreshed.value);
        }
    }
    return Result<std::optional<OAuthTokenSet>>::Ok(std::nullopt);
}

Result<OAuthDiscovery> OAuthManager::discover(const std::string& mcp_endpoint_url,
                                              const std::string& www_authenticate_header,
                                              bool insecure_skip_verify) const {
    auto u_res = parse_url(mcp_endpoint_url);
    if (!u_res.ok()) return Result<OAuthDiscovery>::Err(u_res.error->message);
    std::string origin = origin_of(*u_res.value);

    OAuthDiscovery disc;
    disc.resource_url = mcp_endpoint_url;

    auto chal = parse_www_authenticate(www_authenticate_header);
    disc.default_scope = chal.scope;

    // Step 1: Protected Resource Metadata (RFC 9728)
    std::vector<std::string> prm_candidates;
    if (!chal.resource_metadata_url.empty()) {
        prm_candidates.push_back(chal.resource_metadata_url);
    } else {
        prm_candidates.push_back(origin + "/.well-known/oauth-protected-resource");
    }

    for (const auto& prm_url : prm_candidates) {
        HttpRequest req;
        req.method = "GET";
        req.url = prm_url;
        req.insecure_skip_verify = insecure_skip_verify;
        req.headers.emplace_back("Accept", "application/json");
        auto resp = http_.request(req);
        if (resp.ok() && resp.value->meta.status_code == 200) {
            yyjson_doc* doc = yyjson_read(resp.value->body.c_str(), resp.value->body.size(), 0);
            if (doc) {
                yyjson_val* root = yyjson_doc_get_root(doc);
                std::string res_id = json_str(root, "resource");
                if (!res_id.empty()) disc.resource_url = res_id;
                yyjson_val* auths = yyjson_obj_get(root, "authorization_servers");
                if (yyjson_is_arr(auths) && yyjson_arr_size(auths) > 0) {
                    yyjson_val* first = yyjson_arr_get_first(auths);
                    if (yyjson_is_str(first)) disc.auth_server_url = yyjson_get_str(first);
                }
                if (disc.default_scope.empty()) {
                    yyjson_val* scopes = yyjson_obj_get(root, "scopes_supported");
                    if (yyjson_is_arr(scopes)) {
                        size_t idx = 0, max = 0;
                        yyjson_val* sc = nullptr;
                        yyjson_arr_foreach(scopes, idx, max, sc) {
                            if (yyjson_is_str(sc)) {
                                if (!disc.default_scope.empty()) disc.default_scope.push_back(' ');
                                disc.default_scope += yyjson_get_str(sc);
                            }
                        }
                    }
                }
                yyjson_doc_free(doc);
                if (!disc.auth_server_url.empty()) break;
            }
        }
    }

    if (disc.auth_server_url.empty()) {
        disc.auth_server_url = origin;
    }
    while (!disc.auth_server_url.empty() && disc.auth_server_url.back() == '/') {
        disc.auth_server_url.pop_back();
    }

    // Step 2: Authorization Server Metadata (RFC 8414 + OIDC fallback)
    auto as_url_res = parse_url(disc.auth_server_url);
    std::string as_origin = as_url_res.ok() ? origin_of(*as_url_res.value) : disc.auth_server_url;
    std::vector<std::string> meta_urls = {
        disc.auth_server_url + "/.well-known/oauth-authorization-server",
        as_origin + "/.well-known/oauth-authorization-server",
        disc.auth_server_url + "/.well-known/openid-configuration",
    };

    for (const auto& murl : meta_urls) {
        HttpRequest req;
        req.method = "GET";
        req.url = murl;
        req.insecure_skip_verify = insecure_skip_verify;
        req.headers.emplace_back("Accept", "application/json");
        auto resp = http_.request(req);
        if (resp.ok() && resp.value->meta.status_code == 200) {
            yyjson_doc* doc = yyjson_read(resp.value->body.c_str(), resp.value->body.size(), 0);
            if (doc) {
                yyjson_val* root = yyjson_doc_get_root(doc);
                disc.authorization_endpoint = json_str(root, "authorization_endpoint");
                disc.token_endpoint = json_str(root, "token_endpoint");
                disc.registration_endpoint = json_str(root, "registration_endpoint");
                yyjson_doc_free(doc);
                if (!disc.authorization_endpoint.empty() && !disc.token_endpoint.empty()) {
                    return Result<OAuthDiscovery>::Ok(std::move(disc));
                }
            }
        }
    }

    return Result<OAuthDiscovery>::Err(
        "Failed to discover OAuth 2.1 authorization_endpoint / token_endpoint from " +
        disc.auth_server_url);
}

Result<OAuthTokenSet> OAuthManager::authenticate(const std::string& server_id,
                                                 const std::string& mcp_endpoint_url,
                                                 const std::string& www_authenticate_header,
                                                 const OAuthConfig& cfg) const {
    auto disc_res = discover(mcp_endpoint_url, www_authenticate_header, cfg.insecure_skip_verify);
    if (!disc_res.ok()) return Result<OAuthTokenSet>::Err(disc_res.error->message);
    const OAuthDiscovery& disc = *disc_res.value;

    // Bind local loopback callback server BEFORE DCR so we know the exact redirect_uri.
    LoopbackServer loopback;
    auto bind_st = loopback.bind_listen(cfg.callback_port);
    if (!bind_st.ok()) return Result<OAuthTokenSet>::Err(bind_st.error->message);

    std::string redirect_uri = "http://127.0.0.1:" + std::to_string(loopback.port) + "/callback";
    std::string client_id = cfg.client_id;
    std::string client_secret = cfg.client_secret;

    // Step 3: Dynamic Client Registration (RFC 7591) if client_id not pre-configured.
    if (client_id.empty()) {
        if (disc.registration_endpoint.empty()) {
            return Result<OAuthTokenSet>::Err(
                "OAuth server does not advertise registration_endpoint and no client_id configured");
        }
        yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
        yyjson_mut_val* root = yyjson_mut_obj(doc);
        yyjson_mut_doc_set_root(doc, root);
        yyjson_mut_obj_add_str(doc, root, "client_name", "Proteus Agent");
        yyjson_mut_obj_add_str(doc, root, "token_endpoint_auth_method", "none");

        yyjson_mut_val* ruris = yyjson_mut_arr(doc);
        yyjson_mut_arr_add_str(doc, ruris, redirect_uri.c_str());
        yyjson_mut_obj_add_val(doc, root, "redirect_uris", ruris);

        yyjson_mut_val* grants = yyjson_mut_arr(doc);
        yyjson_mut_arr_add_str(doc, grants, "authorization_code");
        yyjson_mut_arr_add_str(doc, grants, "refresh_token");
        yyjson_mut_obj_add_val(doc, root, "grant_types", grants);

        yyjson_mut_val* rtypes = yyjson_mut_arr(doc);
        yyjson_mut_arr_add_str(doc, rtypes, "code");
        yyjson_mut_obj_add_val(doc, root, "response_types", rtypes);

        HttpRequest dcr_req;
        dcr_req.method = "POST";
        dcr_req.url = disc.registration_endpoint;
        dcr_req.insecure_skip_verify = cfg.insecure_skip_verify;
        dcr_req.headers.emplace_back("Content-Type", "application/json");
        dcr_req.headers.emplace_back("Accept", "application/json");
        dcr_req.body = serialize_mut(doc);
        yyjson_mut_doc_free(doc);

        auto dcr_resp = http_.request(dcr_req);
        if (!dcr_resp.ok()) {
            return Result<OAuthTokenSet>::Err("OAuth DCR failed: " + dcr_resp.error->message);
        }
        if (dcr_resp.value->meta.status_code < 200 || dcr_resp.value->meta.status_code >= 300) {
            return Result<OAuthTokenSet>::Err("OAuth DCR HTTP " +
                                              std::to_string(dcr_resp.value->meta.status_code) +
                                              ": " + dcr_resp.value->body);
        }
        yyjson_doc* rdoc = yyjson_read(dcr_resp.value->body.c_str(), dcr_resp.value->body.size(), 0);
        if (!rdoc) return Result<OAuthTokenSet>::Err("Invalid JSON from OAuth DCR endpoint");
        yyjson_val* rroot = yyjson_doc_get_root(rdoc);
        client_id = json_str(rroot, "client_id");
        client_secret = json_str(rroot, "client_secret");
        yyjson_doc_free(rdoc);
        if (client_id.empty()) {
            return Result<OAuthTokenSet>::Err("OAuth DCR response missing client_id");
        }
    }

    // Step 4: PKCE S256 + Authorize URL
    std::string verifier = generate_pkce_verifier();
    std::string challenge = compute_pkce_s256_challenge(verifier);
    std::string state = generate_id("st");
    std::string scope = cfg.scope.empty() ? disc.default_scope : cfg.scope;

    std::string sep = (disc.authorization_endpoint.find('?') == std::string::npos) ? "?" : "&";
    std::string auth_url = disc.authorization_endpoint + sep +
                           "response_type=code" +
                           "&client_id=" + url_encode(client_id) +
                           "&redirect_uri=" + url_encode(redirect_uri) +
                           "&code_challenge=" + url_encode(challenge) +
                           "&code_challenge_method=S256" +
                           "&state=" + url_encode(state);
    if (!scope.empty()) {
        auth_url += "&scope=" + url_encode(scope);
    }
    if (!disc.resource_url.empty()) {
        auth_url += "&resource=" + url_encode(disc.resource_url);
    }

    if (auth_handler_) {
        auth_handler_(auth_url);
    } else {
        std::fprintf(stderr, "\n[MCP OAuth] Authorize '%s' in your browser:\n  %s\n",
                     server_id.c_str(), auth_url.c_str());
        std::fflush(stderr);
        launch_browser_url(auth_url);
    }

    // Step 5: Receive callback code
    auto cb = loopback.wait_callback(cfg.auth_timeout_sec);
    if (!cb.ok()) return Result<OAuthTokenSet>::Err(cb.error->message);
    const auto& params = *cb.value;

    if (auto it = params.find("error"); it != params.end()) {
        std::string desc = params.count("error_description") ? params.at("error_description") : "";
        return Result<OAuthTokenSet>::Err("OAuth authorization denied: " + it->second +
                                          (desc.empty() ? "" : (" (" + desc + ")")));
    }
    auto st_it = params.find("state");
    if (st_it == params.end() || st_it->second != state) {
        return Result<OAuthTokenSet>::Err("OAuth state mismatch (possible CSRF)");
    }
    auto code_it = params.find("code");
    if (code_it == params.end() || code_it->second.empty()) {
        return Result<OAuthTokenSet>::Err("OAuth callback missing code");
    }

    // Step 6: Exchange code + PKCE verifier for token
    std::string form = "grant_type=authorization_code"
                       "&code=" + url_encode(code_it->second) +
                       "&redirect_uri=" + url_encode(redirect_uri) +
                       "&client_id=" + url_encode(client_id) +
                       "&code_verifier=" + url_encode(verifier);
    if (!client_secret.empty()) {
        form += "&client_secret=" + url_encode(client_secret);
    }
    if (!disc.resource_url.empty()) {
        form += "&resource=" + url_encode(disc.resource_url);
    }

    HttpRequest tok_req;
    tok_req.method = "POST";
    tok_req.url = disc.token_endpoint;
    tok_req.insecure_skip_verify = cfg.insecure_skip_verify;
    tok_req.headers.emplace_back("Content-Type", "application/x-www-form-urlencoded");
    tok_req.headers.emplace_back("Accept", "application/json");
    tok_req.body = std::move(form);

    auto tok_resp = http_.request(tok_req);
    if (!tok_resp.ok()) {
        return Result<OAuthTokenSet>::Err("OAuth token exchange failed: " +
                                          tok_resp.error->message);
    }
    if (tok_resp.value->meta.status_code < 200 || tok_resp.value->meta.status_code >= 300) {
        return Result<OAuthTokenSet>::Err("OAuth token HTTP " +
                                          std::to_string(tok_resp.value->meta.status_code) + ": " +
                                          tok_resp.value->body);
    }

    auto parsed = parse_token_response(tok_resp.value->body, client_id, client_secret,
                                       disc.token_endpoint, "");
    if (parsed.ok()) save_token(server_id, *parsed.value);
    return parsed;
}

}  // namespace proteus
