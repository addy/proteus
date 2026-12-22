#include "mcp/oauth.hpp"

#include "mbedtls/sha256.h"
#include "core/program.hpp"
#include "core/json_compact.hpp"
#include "core/version.hpp"
#include "mcp/mcp_content.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#endif

namespace proteus {

std::string base64_encode(const unsigned char* data, size_t len) {
    static constexpr char kTbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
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
        out.push_back((i + 1 < len) ? kTbl[(v >> 6) & 0x3F] : '=');
        out.push_back('=');
    }
    return out;
}

std::optional<std::string> base64_decode(std::string_view text) {
    std::string out;
    out.reserve(text.size() / 4 * 3 + 3);
    uint32_t bits = 0;
    int count = 0;  // of the bits that aren't in `out` yet
    for (const char c : text) {
        int value = 0;
        if (c >= 'A' && c <= 'Z') value = c - 'A';
        else if (c >= 'a' && c <= 'z') value = c - 'a' + 26;
        else if (c >= '0' && c <= '9') value = c - '0' + 52;
        else if (c == '+' || c == '-') value = 62;
        else if (c == '/' || c == '_') value = 63;
        else if (c == '=' || c == '\r' || c == '\n') continue;
        else return std::nullopt;
        bits = bits << 6 | static_cast<uint32_t>(value);
        count += 6;
        if (count < 8) continue;
        count -= 8;
        out.push_back(static_cast<char>(bits >> count & 0xFF));
    }
    return out;
}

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
    out.authorization_uri = extract_param("authorization_uri");
    return out;
}

std::vector<std::string> build_browser_launch_argv(std::string_view url,
                                                   bool is_windows,
                                                   bool is_macos) {
    bool valid_scheme = (url.size() > 8 && url.substr(0, 8) == "https://") ||
                        (url.size() > 7 && url.substr(0, 7) == "http://");
    if (!valid_scheme) return {};
    for (unsigned char c : url) {
        if (c < 0x20 || c == 0x7f) return {};
    }
    std::string s(url);
    if (is_macos) {
        return {"open", std::move(s)};
    }
    if (is_windows) {
        // Avoid cmd.exe /c start: cmd.exe splits unquoted '&' query parameters as shell
        // command separators and writes errors onto the TUI. rundll32 invokes ShellExecute
        // directly without shell metacharacter parsing.
        return {"rundll32.exe", "url.dll,FileProtocolHandler", std::move(s)};
    }
    return {"xdg-open", std::move(s)};
}

void launch_browser_url(const std::string& url) {
    bool is_windows = false;
    bool is_macos = false;
#ifdef __COSMOPOLITAN__
    is_macos = IsXnu();
    is_windows = IsWindows();
#elif defined(__APPLE__)
    is_macos = true;
#elif defined(_WIN32)
    is_windows = true;
#endif
    ProgramStart start;
    start.argv = build_browser_launch_argv(url, is_windows, is_macos);
    if (start.argv.empty()) return;
    if (is_windows) {
        // rundll32 passes the rest of its command line on as it is, so there can't be quotes in it.
        start.raw_arguments = start.argv[1] + " " + start.argv[2];
        start.argv.resize(1);
    }
    // The launcher's output goes to the null device, so it never corrupts the TUI.
    (void)start_program(start);
}

namespace {

static std::string origin_of(const ParsedUrl& u) {
    std::string out = u.scheme + "://" + u.host;
    bool def_port = (u.scheme == "https" && u.port == 443) ||
                    (u.scheme == "http" && u.port == 80);
    if (!def_port) out += ":" + std::to_string(u.port);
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

static std::string path_only_of(const ParsedUrl& u) {
    std::string p = u.target;
    size_t q = p.find('?');
    if (q != std::string::npos) p.resize(q);
    while (p.size() > 1 && p.back() == '/') p.pop_back();
    return p;
}

static void push_unique(std::vector<std::string>& vec, const std::string& val) {
    if (val.empty()) return;
    if (std::find(vec.begin(), vec.end(), val) == vec.end()) vec.push_back(val);
}

static std::string basic_auth_header(const std::string& client_id,
                                     const std::string& client_secret) {
    std::string raw = url_encode(client_id) + ":" + url_encode(client_secret);
    return "Basic " + base64_encode(reinterpret_cast<const unsigned char*>(raw.data()), raw.size());
}

struct LoopbackServer {
    int fd4 = -1;
    int fd6 = -1;
    int port = 0;

    ~LoopbackServer() {
        if (fd4 >= 0) close(fd4);
        if (fd6 >= 0) close(fd6);
    }

    Status bind_listen(int requested_port, bool also_ipv6 = false) {
        fd4 = socket(AF_INET, SOCK_STREAM, 0);
        if (fd4 < 0) return Status::Err("OAuth loopback socket() failed");

        int opt = 1;
        setsockopt(fd4, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

        struct sockaddr_in addr {};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(static_cast<uint16_t>(requested_port));
        if (bind(fd4, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
            return Status::Err(std::string("OAuth loopback bind() failed: ") + std::strerror(errno));
        }
        if (listen(fd4, 4) != 0) {
            return Status::Err("OAuth loopback listen() failed");
        }
        socklen_t alen = sizeof(addr);
        if (getsockname(fd4, reinterpret_cast<struct sockaddr*>(&addr), &alen) != 0) {
            return Status::Err("OAuth loopback getsockname() failed");
        }
        port = ntohs(addr.sin_port);

        // Best-effort IPv6 loopback listener on the same port so http://localhost:<port>/callback
        // works even when the browser resolves localhost to ::1 on macOS/Linux.
        if (also_ipv6) {
            int s6 = socket(AF_INET6, SOCK_STREAM, 0);
            if (s6 >= 0) {
                int v6only = 1;
                setsockopt(s6, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
                setsockopt(s6, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
                struct sockaddr_in6 a6 {};
                a6.sin6_family = AF_INET6;
                a6.sin6_addr = in6addr_loopback;
                a6.sin6_port = htons(static_cast<uint16_t>(port));
                if (bind(s6, reinterpret_cast<struct sockaddr*>(&a6), sizeof(a6)) == 0 &&
                    listen(s6, 4) == 0) {
                    fd6 = s6;
                } else {
                    close(s6);
                }
            }
        }
        return Status::Ok();
    }

    Result<std::map<std::string, std::string>> wait_callback(
        int timeout_sec,
        const std::atomic<bool>* cancel_flag = nullptr) {
        int64_t deadline = unix_now_ms() + static_cast<int64_t>(timeout_sec) * 1000;
        while (true) {
            if (cancel_flag && cancel_flag->load()) {
                return Result<std::map<std::string, std::string>>::Err("OAuth login cancelled");
            }
            int64_t rem = deadline - unix_now_ms();
            if (rem <= 0) {
                return Result<std::map<std::string, std::string>>::Err(
                    "Timed out waiting for OAuth browser callback");
            }
            struct pollfd pfds[2]{};
            nfds_t nfds = 0;
            if (fd4 >= 0) {
                pfds[nfds].fd = fd4;
                pfds[nfds].events = POLLIN;
                ++nfds;
            }
            if (fd6 >= 0) {
                pfds[nfds].fd = fd6;
                pfds[nfds].events = POLLIN;
                ++nfds;
            }
            int rc = poll(pfds, nfds, static_cast<int>(rem > 50 ? 50 : rem));
            if (rc <= 0) continue;

            int listen_fd = -1;
            for (nfds_t i = 0; i < nfds; ++i) {
                if (pfds[i].revents & POLLIN) {
                    listen_fd = pfds[i].fd;
                    break;
                }
            }
            if (listen_fd < 0) continue;

            int client = accept(listen_fd, nullptr, nullptr);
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

constexpr int kOauthRenewalMs = 30000;       // for the login server
constexpr int kOauthOtherRenewalMs = 40000;  // for another running Proteus that renews the same login
constexpr int kOauthLastMs = 5000;           // for the login server, when Proteus ends
constexpr int kOauthLoginOver = 400;         // or another status from 400 to 499: the user has to sign in again
constexpr size_t kOauthMostBody = 1024 * 1024;  // bytes of a login server's answer
constexpr size_t kOauthMostError = 500;         // of them, in a message
constexpr size_t kOauthMostAddress = 8000;

int64_t oauth_now_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

// Lets one running Proteus at a time renew a login. The system releases the lock if that one ends.
class OAuthRenewalLock {
public:
    explicit OAuthRenewalLock(const std::string& path)
        : fd_(path.empty() ? -1 : open(path.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600)) {
        // On Windows, Cosmopolitan locks as many bytes as the file has.
        struct stat st {};
        if (fd_ >= 0 && fstat(fd_, &st) == 0 && st.st_size == 0) (void)!pwrite(fd_, "\n", 1, 0);
    }
    ~OAuthRenewalLock() {
        if (fd_ < 0) return;
        (void)flock(fd_, LOCK_UN);
        close(fd_);
    }
    OAuthRenewalLock(const OAuthRenewalLock&) = delete;
    OAuthRenewalLock& operator=(const OAuthRenewalLock&) = delete;

    // Returns false while another Proteus has it. Where files can't be locked, nobody waits.
    bool take() const { return fd_ < 0 || flock(fd_, LOCK_EX | LOCK_NB) == 0 || errno != EWOULDBLOCK; }

private:
    int fd_ = -1;
};

bool oauth_has_expired(const OAuthTokenSet& login) {
    return login.expires_at != 0 && unix_now_sec() >= login.expires_at - 60;
}

// The user's own servers are stored by name. Everything else has a row per address, which also keeps
// it apart from the provider logins in the same table.
std::string oauth_store_key(const OAuthServer& server) {
    const bool by_name = !server.from_project && !server.name.starts_with("provider:");
    return by_name ? server.name : server.name + " " + server.url;
}

}  // namespace

OAuthManager::OAuthManager(const HttpClient& http, Store* store) : http_(http), store_(store) {}

bool OAuthManager::save_token(OAuthTokenSet& tok) const {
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
    if (!tok.token_endpoint_auth_method.empty()) {
        yyjson_mut_obj_add_str(doc, root, "token_endpoint_auth_method",
                               tok.token_endpoint_auth_method.c_str());
    }
    yyjson_mut_obj_add_str(doc, root, "server_url", tok.server_url.c_str());
    yyjson_mut_obj_add_str(doc, root, "issuer", tok.issuer.c_str());
    const std::string json = serialize_mut(doc);
    yyjson_mut_doc_free(doc);
    const std::string old = std::exchange(tok.stored_as, json);

    std::unique_lock<std::mutex> lk(mu_);
    const auto unsaved = unsaved_.find(tok.store_key);
    const bool only_here = unsaved != unsaved_.end();
    if (store_ && store_->is_open() && (old.empty() || !only_here)) {
        lk.unlock();
        auto saved = Result<bool>::Ok(true);
        if (!old.empty()) {
            saved = store_->replace_oauth_token(tok.store_key, old, json, tok.expires_at);
        } else if (const auto st = store_->save_oauth_token(tok.store_key, json, tok.expires_at); !st.ok()) {
            saved = Result<bool>::Err(st.error->message);
        }
        lk.lock();
        if (saved.ok()) {
            if (*saved.value) unsaved_.erase(tok.store_key);
            return *saved.value;
        }
    } else if (!old.empty() && (!only_here || unsaved->second != old)) {
        return false;
    }
    unsaved_[tok.store_key] = json;
    return true;
}

std::string OAuthManager::load_json(const std::string& store_key) const {
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (const auto it = unsaved_.find(store_key); it != unsaved_.end()) return it->second;
    }
    if (!store_ || !store_->is_open()) return "";
    const auto rec = store_->load_oauth_token(store_key);
    return rec.ok() && rec.value->has_value() ? (*rec.value)->token_json : "";
}

std::string OAuthManager::lock_path(const std::string& store_key) const {
    if (!store_ || !store_->is_open() || store_->path() == ":memory:") return "";
    uint64_t hash = 14695981039346656037ull;  // FNV-1a
    for (const unsigned char c : store_key) hash = (hash ^ c) * 1099511628211ull;
    char name[40]{};
    std::snprintf(name, sizeof(name), "-login-%016llx.lock", static_cast<unsigned long long>(hash));
    return store_->path() + name;
}

Result<int> OAuthManager::delete_token(const std::string& store_key) const {
    int removed = 0;
    {
        std::lock_guard<std::mutex> lk(mu_);
        removed = static_cast<int>(unsaved_.erase(store_key));
    }
    if (!store_ || !store_->is_open()) return Result<int>::Ok(removed);
    if (const std::string lock = lock_path(store_key); !lock.empty()) unlink(lock.c_str());
    const auto deleted = store_->delete_oauth_token(store_key);
    if (!deleted.ok()) return deleted;
    return Result<int>::Ok(std::max(removed, *deleted.value));
}

std::optional<OAuthTokenSet> OAuthManager::load_token(const std::string& store_key) const {
    const std::string raw = load_json(store_key);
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
    tok.token_endpoint_auth_method = json_str(root, "token_endpoint_auth_method");
    tok.server_url = json_str(root, "server_url");
    tok.issuer = json_str(root, "issuer");
    tok.store_key = store_key;
    tok.stored_as = raw;
    yyjson_doc_free(doc);
    if (tok.access_token.empty()) return std::nullopt;
    return tok;
}

std::optional<OAuthTokenSet> OAuthManager::find_login(const OAuthServer& server) const {
    auto login = load_token(oauth_store_key(server));
    if (login && login->server_url.empty()) {
        // From an older version, which stored only the name. The user's own config has the address.
        login->server_url = server.url;
        if (!save_token(*login)) login = load_token(oauth_store_key(server));
    }
    if (login && login->server_url == server.url) return login;
    if (server.from_project && !server.insecure_skip_verify) {
        // The user may be signed in to this very server through their own config.
        login = load_token(server.name);
        if (login && login->server_url == server.url) return login;
    }
    return std::nullopt;
}

Result<int> OAuthManager::forget_login(const OAuthServer& server) const {
    auto removed = delete_token(oauth_store_key(server));
    if (auto shared = find_login(server); removed.ok() && shared) {
        auto more = delete_token(shared->store_key);
        if (!more.ok()) return more;
        *removed.value += *more.value;
    }
    return removed;
}

Result<int> OAuthManager::forget_logins(const std::string& name) const {
    if (!store_ || !store_->is_open()) return Result<int>::Ok(0);
    auto keys = store_->list_oauth_server_ids();
    if (!keys.ok()) return Result<int>::Err(keys.error->message);
    int removed = 0;
    for (const auto& key : *keys.value) {
        // The login's own address tells a project's server "docs" from a server called "docs archive".
        const auto login = load_token(key);
        const bool from_project = login && key == oauth_store_key({name, login->server_url, true});
        if (key != name && !from_project) continue;
        auto one = delete_token(key);
        if (!one.ok()) return one;
        removed += *one.value;
    }
    return Result<int>::Ok(removed);
}

Result<OAuthTokenSet> OAuthManager::parse_token_response(const std::string& body,
                                                         const std::string& client_id,
                                                         const std::string& client_secret,
                                                         const std::string& token_endpoint,
                                                         const std::string& fallback_refresh,
                                                         const std::string& auth_method) const {
    yyjson_doc* doc = yyjson_read(body.c_str(), body.size(), 0);
    if (!doc) return Result<OAuthTokenSet>::Err("Invalid JSON in OAuth token response");
    yyjson_val* root = yyjson_doc_get_root(doc);

    std::string err = json_str(root, "error");
    if (!err.empty()) {
        std::string desc = json_str(root, "error_description");
        yyjson_doc_free(doc);
        return Result<OAuthTokenSet>::Err("OAuth token error: " + mcp_line(err) +
                                              (desc.empty() ? "" : (" (" + mcp_line(desc) + ")")),
                                          kOauthLoginOver);
    }

    OAuthTokenSet tok;
    tok.access_token = json_str(root, "access_token");
    tok.refresh_token = json_str(root, "refresh_token");
    tok.token_type = json_str(root, "token_type");
    tok.scope = json_str(root, "scope");
    int64_t expires_in = json_i64(root, "expires_in");

    // Fallback for Slack-style nested authed_user payload if root access_token is absent.
    if (tok.access_token.empty()) {
        if (yyjson_val* au = yyjson_obj_get(root, "authed_user"); yyjson_is_obj(au)) {
            tok.access_token = json_str(au, "access_token");
            if (tok.refresh_token.empty()) tok.refresh_token = json_str(au, "refresh_token");
            if (tok.token_type.empty()) tok.token_type = json_str(au, "token_type");
            if (tok.scope.empty()) tok.scope = json_str(au, "scope");
            if (expires_in <= 0) expires_in = json_i64(au, "expires_in");
        }
    }

    if (tok.refresh_token.empty()) tok.refresh_token = fallback_refresh;
    if (tok.token_type.empty()) tok.token_type = "Bearer";
    tok.client_id = client_id;
    tok.client_secret = client_secret;
    tok.token_endpoint = token_endpoint;
    tok.token_endpoint_auth_method = auth_method;
    if (expires_in > 0) {
        tok.expires_at = unix_now_sec() + expires_in;
    }
    yyjson_doc_free(doc);

    if (tok.access_token.empty()) {
        return Result<OAuthTokenSet>::Err("OAuth token response missing access_token");
    }
    return Result<OAuthTokenSet>::Ok(std::move(tok));
}

Result<OAuthTokenSet> OAuthManager::refresh_token(const OAuthTokenSet& existing,
                                                  bool insecure_skip_verify) const {
    if (existing.refresh_token.empty() || existing.token_endpoint.empty()) {
        return Result<OAuthTokenSet>::Err("No refresh_token or token_endpoint available");
    }

    bool use_basic = (existing.token_endpoint_auth_method == "client_secret_basic") &&
                     !existing.client_id.empty() && !existing.client_secret.empty();

    std::string form = "grant_type=refresh_token&refresh_token=" + url_encode(existing.refresh_token);
    if (!use_basic) {
        if (!existing.client_id.empty()) {
            form += "&client_id=" + url_encode(existing.client_id);
        }
        if (!existing.client_secret.empty()) {
            form += "&client_secret=" + url_encode(existing.client_secret);
        }
    }

    HttpRequest req;
    req.most_body = kOauthMostBody;
    req.method = "POST";
    req.url = existing.token_endpoint;
    req.insecure_skip_verify = insecure_skip_verify;
    req.headers.emplace_back("Content-Type", "application/x-www-form-urlencoded");
    req.headers.emplace_back("Accept", "application/json");
    if (use_basic) {
        req.headers.emplace_back("Authorization",
                                 basic_auth_header(existing.client_id, existing.client_secret));
    }
    req.body = std::move(form);
    // If the login server gets the same refresh token twice, it may think that somebody has stolen it.
    req.send_once = true;
    bool sent = false;
    req.on_sent = [&sent] { sent = true; };
    const int64_t until = oauth_now_ms() + kOauthRenewalMs;
    bool late = false;
    req.should_cancel = [&] {
        const int64_t now = oauth_now_ms();
        late = now >= until;
        return late || now - leaving_at_.load() >= (sent ? kOauthLastMs : 0);
    };

    auto resp = http_.request(req);
    if (late) {
        return Result<OAuthTokenSet>::Err("the login server didn't answer within " +
                                          std::to_string(kOauthRenewalMs / 1000) + " seconds");
    }
    if (!resp.ok()) return Result<OAuthTokenSet>::Err(resp.error->message);
    const int status = resp.value->meta.status_code;
    if (status < 200 || status >= 300) {
        return Result<OAuthTokenSet>::Err("the login server says HTTP " + std::to_string(status), status);
    }
    auto parsed = parse_token_response(resp.value->body, existing.client_id, existing.client_secret,
                                       existing.token_endpoint, existing.refresh_token,
                                       existing.token_endpoint_auth_method);
    if (parsed.ok()) {
        parsed.value->server_url = existing.server_url;
        parsed.value->issuer = existing.issuer;
        parsed.value->store_key = existing.store_key;
        parsed.value->stored_as = existing.stored_as;
    }
    return parsed;
}

OAuthAccess OAuthManager::access(const OAuthServer& server,
                                 const std::string& refused,
                                 const std::function<bool()>& should_cancel) {
    for (int i = 0; i < 3; ++i) {  // others may change the login all the time
        const auto login = find_login(server);
        if (!login) return {};
        OAuthAccess access;
        if (login->access_token != refused) access.token = login->access_token;
        if (!access.token.empty() && !oauth_has_expired(*login)) return access;
        if (login->refresh_token.empty() || login->token_endpoint.empty()) return {};

        const RenewalPtr renewal = renew(*login, server.insecure_skip_verify);
        std::unique_lock<std::mutex> lk(mu_);
        while (!renewal->done) {
            renewed_cv_.wait_for(lk, std::chrono::milliseconds(25));
            lk.unlock();
            const bool cancelled = should_cancel && should_cancel();
            lk.lock();
            if (cancelled) return {};
        }
        if (renewal->look_again) continue;
        if (renewal->access.problem.empty()) return renewal->access;
        access.problem = renewal->access.problem;  // the old token may still do
        return access;
    }
    return {};
}

OAuthManager::RenewalPtr OAuthManager::renew(const OAuthTokenSet& login, bool insecure_skip_verify) {
    std::lock_guard<std::mutex> lk(mu_);
    if (const auto it = renewals_.find(login.store_key); it != renewals_.end()) return it->second;
    const auto renewal = std::make_shared<Renewal>();
    const auto work = [this, renewal, login, insecure_skip_verify] {
        Renewal result = make_renewal(login, insecure_skip_verify);
        result.done = true;
        std::lock_guard<std::mutex> lk(mu_);
        *renewal = std::move(result);
        renewals_.erase(login.store_key);
        renewed_cv_.notify_all();
    };
    if (renewing_.start(work)) {
        renewals_[login.store_key] = renewal;
    } else {
        renewal->done = true;  // Proteus ends
    }
    return renewal;
}

OAuthManager::Renewal OAuthManager::make_renewal(const OAuthTokenSet& login, bool insecure_skip_verify) const {
    Renewal renewal;
    const OAuthRenewalLock lock(lock_path(login.store_key));
    for (const int64_t until = oauth_now_ms() + kOauthOtherRenewalMs; !lock.take(); usleep(25000)) {
        if (leaving_at_.load() != INT64_MAX) return renewal;
        if (oauth_now_ms() >= until) {
            renewal.access.problem = "another running Proteus has been trying to for " +
                                     std::to_string(kOauthOtherRenewalMs / 1000) + " seconds";
            return renewal;
        }
    }
    const auto has_changed = [&] { return load_json(login.store_key) != login.stored_as; };
    renewal.look_again = has_changed();  // while this one waited
    if (renewal.look_again) return renewal;

    auto renewed = refresh_token(login, insecure_skip_verify);
    if (renewed.ok()) {
        renewal.access = {renewed.value->access_token, true, ""};
        renewal.look_again = !save_token(*renewed.value);
    } else if (const int code = renewed.error->code; code < 400 || code >= 500 || code == 408 || code == 429) {
        renewal.access.problem = renewed.error->message;
    } else {
        renewal.look_again = has_changed();  // by an older version, which doesn't know the lock
    }
    return renewal;
}

void OAuthManager::finish() {
    leaving_at_.store(oauth_now_ms());
    renewing_.finish();
}

Result<OAuthDiscovery> OAuthManager::discover(
    const std::string& mcp_endpoint_url,
    const std::string& www_authenticate_header,
    bool insecure_skip_verify,
    const std::map<std::string, std::string>& extra_headers) const {
    auto u_res = parse_url(mcp_endpoint_url);
    if (!u_res.ok()) return Result<OAuthDiscovery>::Err(u_res.error->message);
    std::string origin = origin_of(*u_res.value);
    std::string ep_path = path_only_of(*u_res.value);

    // If caller didn't supply a WWW-Authenticate challenge (e.g. `proteus auth <server>`),
    // probe the MCP endpoint with configured extra_headers (like X-Grafana-URL) so we receive
    // the exact RFC 9728 resource_metadata URL and scope challenge.
    std::string effective_www_auth = www_authenticate_header;
    if (effective_www_auth.empty()) {
        HttpRequest probe;
        probe.method = "POST";
        probe.url = mcp_endpoint_url;
        probe.timeout_ms = 10000;
        probe.insecure_skip_verify = insecure_skip_verify;
        probe.headers.emplace_back("Content-Type", "application/json");
        probe.headers.emplace_back("Accept", "application/json, text/event-stream");
        probe.headers.emplace_back("MCP-Protocol-Version", "2025-06-18");
        for (const auto& [k, v] : extra_headers) {
            if (to_lower(k) != "authorization") probe.headers.emplace_back(k, v);
        }
        probe.body =
            R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"proteus","version":")" +
            std::string(kVersion) + R"("}}})";
        (void)http_.request_stream(
            probe,
            [&](const HttpResponseMeta& meta) {
                if (meta.status_code == 401) effective_www_auth = meta.get_header("www-authenticate");
                return false;
            },
            [](std::string_view) { return false; });
    }

    OAuthDiscovery disc;
    disc.resource_url = mcp_endpoint_url;

    auto chal = parse_www_authenticate(effective_www_auth);
    disc.default_scope = chal.scope;

    // Step 1: Protected Resource Metadata (RFC 9728, including path-inserted well-known URLs)
    std::vector<std::string> prm_candidates;
    push_unique(prm_candidates, chal.resource_metadata_url);
    if (!ep_path.empty() && ep_path != "/") {
        push_unique(prm_candidates, origin + "/.well-known/oauth-protected-resource" + ep_path);
    }
    push_unique(prm_candidates, origin + "/.well-known/oauth-protected-resource");
    if (!ep_path.empty() && ep_path != "/") {
        push_unique(prm_candidates, origin + ep_path + "/.well-known/oauth-protected-resource");
    }

    for (const auto& prm_url : prm_candidates) {
        HttpRequest req;
        req.most_body = kOauthMostBody;
        req.method = "GET";
        req.url = prm_url;
        req.timeout_ms = 10000;
        req.insecure_skip_verify = insecure_skip_verify;
        req.headers.emplace_back("Accept", "application/json");
        for (const auto& [k, v] : extra_headers) {
            if (to_lower(k) != "authorization") req.headers.emplace_back(k, v);
        }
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

    // Step 2: Authorization Server Metadata (RFC 8414 path insertion + OIDC fallback)
    auto as_url_res = parse_url(disc.auth_server_url);
    std::string as_origin = as_url_res.ok() ? origin_of(*as_url_res.value) : disc.auth_server_url;
    std::string as_path = as_url_res.ok() ? path_only_of(*as_url_res.value) : "";

    std::vector<std::string> meta_urls;
    if (!as_path.empty() && as_path != "/") {
        push_unique(meta_urls, as_origin + "/.well-known/oauth-authorization-server" + as_path);
        push_unique(meta_urls, as_origin + "/.well-known/openid-configuration" + as_path);
        push_unique(meta_urls, disc.auth_server_url + "/.well-known/openid-configuration");
        push_unique(meta_urls, disc.auth_server_url + "/.well-known/oauth-authorization-server");
    }
    push_unique(meta_urls, as_origin + "/.well-known/oauth-authorization-server");
    push_unique(meta_urls, as_origin + "/.well-known/openid-configuration");
    push_unique(meta_urls, chal.authorization_uri);

    for (const auto& murl : meta_urls) {
        HttpRequest req;
        req.most_body = kOauthMostBody;
        req.method = "GET";
        req.url = murl;
        req.timeout_ms = 10000;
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
                disc.client_id_metadata_document_supported =
                    json_bool(root, "client_id_metadata_document_supported", false);
                disc.token_endpoint_auth_methods.clear();
                if (yyjson_val* ams = yyjson_obj_get(root, "token_endpoint_auth_methods_supported");
                    yyjson_is_arr(ams)) {
                    size_t idx = 0, max = 0;
                    yyjson_val* av = nullptr;
                    yyjson_arr_foreach(ams, idx, max, av) {
                        if (yyjson_is_str(av)) {
                            disc.token_endpoint_auth_methods.emplace_back(yyjson_get_str(av));
                        }
                    }
                }
                if (disc.default_scope.empty()) {
                    if (yyjson_val* scopes = yyjson_obj_get(root, "scopes_supported");
                        yyjson_is_arr(scopes)) {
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

Result<OAuthTokenSet> OAuthManager::authenticate(const OAuthServer& server,
                                                 const std::string& www_authenticate_header,
                                                 const OAuthConfig& cfg) const {
    auto disc_res = discover(server.url, www_authenticate_header, cfg.insecure_skip_verify,
                             cfg.extra_headers);
    if (!disc_res.ok()) return Result<OAuthTokenSet>::Err(disc_res.error->message);
    const OAuthDiscovery& disc = *disc_res.value;

    std::string cb_host = cfg.callback_host.empty() ? "127.0.0.1" : cfg.callback_host;
    bool use_ipv6 = (to_lower(cb_host) == "localhost");

    // Bind local loopback callback server BEFORE DCR so we know the exact redirect_uri.
    LoopbackServer loopback;
    auto bind_st = loopback.bind_listen(cfg.callback_port, use_ipv6);
    if (!bind_st.ok()) return Result<OAuthTokenSet>::Err(bind_st.error->message);

    std::string redirect_uri = cfg.redirect_uri.empty()
                                   ? ("http://" + cb_host + ":" + std::to_string(loopback.port) + "/callback")
                                   : cfg.redirect_uri;
    std::string client_id = cfg.client_id;
    std::string client_secret = cfg.client_secret;
    std::string token_auth_method = "none";

    auto supports_auth_method = [&](const std::string& m) {
        if (disc.token_endpoint_auth_methods.empty()) return m == "none";
        return std::find(disc.token_endpoint_auth_methods.begin(),
                         disc.token_endpoint_auth_methods.end(),
                         m) != disc.token_endpoint_auth_methods.end();
    };

    // Step 3: Dynamic Client Registration (RFC 7591) or CIMD fallback if client_id not pre-configured.
    if (client_id.empty()) {
        if (!disc.registration_endpoint.empty()) {
            // Choose a server-supported token_endpoint_auth_method (e.g. Figma requires client_secret_post/basic).
            if (supports_auth_method("none")) {
                token_auth_method = "none";
            } else if (supports_auth_method("client_secret_post")) {
                token_auth_method = "client_secret_post";
            } else if (supports_auth_method("client_secret_basic")) {
                token_auth_method = "client_secret_basic";
            } else {
                token_auth_method = disc.token_endpoint_auth_methods.front();
            }

            yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
            yyjson_mut_val* root = yyjson_mut_obj(doc);
            yyjson_mut_doc_set_root(doc, root);
            yyjson_mut_obj_add_str(doc, root, "client_name", "Proteus Agent");
            yyjson_mut_obj_add_str(doc, root, "token_endpoint_auth_method",
                                   token_auth_method.c_str());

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
            dcr_req.most_body = kOauthMostBody;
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
                                                  ": " + mcp_line(dcr_resp.value->body, kOauthMostError));
            }
            yyjson_doc* rdoc = yyjson_read(dcr_resp.value->body.c_str(), dcr_resp.value->body.size(), 0);
            if (!rdoc) return Result<OAuthTokenSet>::Err("Invalid JSON from OAuth DCR endpoint");
            yyjson_val* rroot = yyjson_doc_get_root(rdoc);
            client_id = json_str(rroot, "client_id");
            client_secret = json_str(rroot, "client_secret");
            if (std::string returned_am = json_str(rroot, "token_endpoint_auth_method");
                !returned_am.empty()) {
                token_auth_method = returned_am;
            }
            yyjson_doc_free(rdoc);
            if (client_id.empty()) {
                return Result<OAuthTokenSet>::Err("OAuth DCR response missing client_id");
            }
        } else if (disc.client_id_metadata_document_supported) {
            // MCP 2025-11-25 OAuth Client ID Metadata Document (CIMD), e.g. Chromatic.
            client_id = kDefaultCimdClientId;
            token_auth_method = "none";
        } else {
            return Result<OAuthTokenSet>::Err(
                "OAuth server does not advertise registration_endpoint or CIMD and no client_id configured");
        }
    } else if (!client_secret.empty()) {
        token_auth_method = supports_auth_method("client_secret_post") ? "client_secret_post"
                                                                       : "client_secret_basic";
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

    if (build_browser_launch_argv(auth_url, false, false).empty() || mcp_line(auth_url, kOauthMostAddress) != auth_url) {
        return Result<OAuthTokenSet>::Err("The login server's address can't be opened in a browser: " + mcp_line(auth_url));
    }
    if (auth_handler_) {
        auth_handler_(auth_url);
    } else {
        std::fprintf(stderr, "\n[MCP OAuth] Authorize '%s' in your browser:\n  %s\n",
                     server.name.c_str(), auth_url.c_str());
        std::fflush(stderr);
        launch_browser_url(auth_url);
    }

    // Step 5: Receive callback code
    auto cb = loopback.wait_callback(cfg.auth_timeout_sec, cfg.cancel_flag);
    if (!cb.ok()) return Result<OAuthTokenSet>::Err(cb.error->message);
    const auto& params = *cb.value;

    if (auto it = params.find("error"); it != params.end()) {
        std::string desc = params.count("error_description") ? params.at("error_description") : "";
        return Result<OAuthTokenSet>::Err("OAuth authorization denied: " + mcp_line(it->second) +
                                          (desc.empty() ? "" : (" (" + mcp_line(desc) + ")")));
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
    bool use_basic = (token_auth_method == "client_secret_basic") &&
                     !client_id.empty() && !client_secret.empty();
    std::string form = "grant_type=authorization_code"
                       "&code=" + url_encode(code_it->second) +
                       "&redirect_uri=" + url_encode(redirect_uri) +
                       "&code_verifier=" + url_encode(verifier);
    if (!use_basic) {
        form += "&client_id=" + url_encode(client_id);
        if (!client_secret.empty()) {
            form += "&client_secret=" + url_encode(client_secret);
        }
    }
    if (!disc.resource_url.empty()) {
        form += "&resource=" + url_encode(disc.resource_url);
    }

    HttpRequest tok_req;
    tok_req.most_body = kOauthMostBody;
    tok_req.method = "POST";
    tok_req.url = disc.token_endpoint;
    tok_req.insecure_skip_verify = cfg.insecure_skip_verify;
    tok_req.headers.emplace_back("Content-Type", "application/x-www-form-urlencoded");
    tok_req.headers.emplace_back("Accept", "application/json");
    if (use_basic) {
        tok_req.headers.emplace_back("Authorization", basic_auth_header(client_id, client_secret));
    }
    tok_req.body = std::move(form);
    tok_req.send_once = true;  // the code is good for one request

    auto tok_resp = http_.request(tok_req);
    if (!tok_resp.ok()) {
        return Result<OAuthTokenSet>::Err("OAuth token exchange failed: " +
                                          tok_resp.error->message);
    }
    if (tok_resp.value->meta.status_code < 200 || tok_resp.value->meta.status_code >= 300) {
        return Result<OAuthTokenSet>::Err("OAuth token HTTP " +
                                          std::to_string(tok_resp.value->meta.status_code) + ": " +
                                          mcp_line(tok_resp.value->body, kOauthMostError));
    }

    auto parsed = parse_token_response(tok_resp.value->body, client_id, client_secret,
                                       disc.token_endpoint, "", token_auth_method);
    if (parsed.ok()) {
        parsed.value->server_url = server.url;
        parsed.value->issuer = disc.auth_server_url;
        parsed.value->store_key = oauth_store_key(server);
        save_token(*parsed.value);
    }
    return parsed;
}

}  // namespace proteus
