#include "llm/provider_auth.hpp"

#include "core/process_util.hpp"
#include "core/program.hpp"

#include "llm/error_text.hpp"
#include "llm/model_facts.hpp"
#include "llm/provider.hpp"
#include "mcp/oauth.hpp"
#include "mbedtls/md.h"
#include "mbedtls/sha256.h"
#include "core/json_compact.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <map>
#include <mutex>
#include <poll.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

namespace proteus {

namespace {

constexpr const char* kCopilotClientId = "Iv1.b507a08c87ecfe98";
constexpr const char* kCopilotUserAgent = "GitHubCopilotChat/0.35.0";
constexpr const char* kCopilotEditorVersion = "vscode/1.107.0";
constexpr const char* kCopilotPluginVersion = "copilot-chat/0.35.0";
constexpr const char* kCopilotIntegrationId = "vscode-chat";
constexpr const char* kCopilotApiVersion = "2026-06-01";

std::mutex g_auth_cache_mu;
std::map<std::string, AwsCredentials> g_aws_cache;
std::map<std::string, CopilotTokenSet> g_copilot_cache;

std::string get_home_dir() {
    if (const char* h = std::getenv("HOME"); h && *h) return normalize_slashes(h);
    if (const char* u = std::getenv("USERPROFILE"); u && *u) return normalize_slashes(u);
    return "";
}

std::string env_str(const char* name) {
    const char* v = std::getenv(name);
    return (v && *v) ? std::string(v) : "";
}

std::string strip_trailing_slash(std::string s) {
    while (!s.empty() && s.back() == '/') s.pop_back();
    return s;
}

// Howard Hinnant's civil-from-days inverse (UTC, zero timezone dependency).
int64_t days_from_civil(int64_t y, unsigned m, unsigned d) {
    y -= (m <= 2) ? 1 : 0;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + static_cast<int64_t>(doe) - 719468;
}

std::string format_utc_amz_date(int64_t epoch_sec) {
    std::time_t tt = static_cast<std::time_t>(epoch_sec);
    struct tm utc {};
    gmtime_r(&tt, &utc);
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%04d%02d%02dT%02d%02d%02dZ",
                  utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday,
                  utc.tm_hour, utc.tm_min, utc.tm_sec);
    return std::string(buf);
}

std::string aws_uri_encode(std::string_view s, bool encode_slash) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        bool unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                          (c >= '0' && c <= '9') || c == '-' || c == '_' ||
                          c == '.' || c == '~';
        if (unreserved || (!encode_slash && c == '/')) {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[c >> 4]);
            out.push_back(kHex[c & 0x0F]);
        }
    }
    return out;
}

std::string trim_and_collapse_spaces(std::string_view s) {
    std::string t = trim(s);
    std::string out;
    out.reserve(t.size());
    bool in_ws = false;
    for (char c : t) {
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            if (!in_ws) {
                out.push_back(' ');
                in_ws = true;
            }
        } else {
            out.push_back(c);
            in_ws = false;
        }
    }
    return out;
}

void remove_header_ci(std::vector<std::pair<std::string, std::string>>& headers,
                      std::string_view lower_name) {
    headers.erase(
        std::remove_if(headers.begin(), headers.end(),
                       [&](const auto& kv) { return to_lower(kv.first) == lower_name; }),
        headers.end());
}

bool has_header_ci(const std::vector<std::pair<std::string, std::string>>& headers,
                   std::string_view lower_name) {
    for (const auto& [k, _] : headers) {
        if (to_lower(k) == lower_name) return true;
    }
    return false;
}

// Reads a specific INI key from an AWS config/credentials file.
std::string read_ini_value(const std::string& path,
                           const std::vector<std::string>& section_names,
                           std::string_view target_key) {
    auto raw = OverlayFS::read_raw_file(path);
    if (!raw.ok()) return "";

    std::string cur_section;
    std::string lower_target = to_lower(target_key);
    std::string content = *raw.value;
    size_t pos = 0;
    while (pos < content.size()) {
        size_t nl = content.find('\n', pos);
        std::string_view line = (nl == std::string::npos)
                                    ? std::string_view(content).substr(pos)
                                    : std::string_view(content).substr(pos, nl - pos);
        pos = (nl == std::string::npos) ? content.size() : nl + 1;
        std::string t = trim(line);
        if (t.empty() || t[0] == '#' || t[0] == ';') continue;
        if (t.front() == '[' && t.back() == ']') {
            cur_section = trim(t.substr(1, t.size() - 2));
            continue;
        }
        bool match_sec = false;
        for (const auto& s : section_names) {
            if (cur_section == s) {
                match_sec = true;
                break;
            }
        }
        if (!match_sec) continue;
        size_t eq = t.find('=');
        if (eq == std::string::npos) continue;
        std::string k = to_lower(trim(t.substr(0, eq)));
        if (k == lower_target) {
            return trim(t.substr(eq + 1));
        }
    }
    return "";
}

// Runs a short-lived helper command (e.g. `aws configure export-credentials`) with timeout.
Result<std::string> run_helper_command(const std::vector<std::string>& argv_s, int timeout_ms) {
    int out_pipe[2]{-1, -1};
    int err_pipe[2]{-1, -1};
    if (!open_pipe(out_pipe) || !open_pipe(err_pipe)) {
        if (out_pipe[0] >= 0) { close(out_pipe[0]); close(out_pipe[1]); }
        if (err_pipe[0] >= 0) { close(err_pipe[0]); close(err_pipe[1]); }
        return Result<std::string>::Err("pipe() failed spawning helper command");
    }

    ProgramStart start;
    start.argv = argv_s;
    start.out = out_pipe[1];
    start.err = err_pipe[1];
    auto started = start_program(start);
    close(out_pipe[1]);
    close(err_pipe[1]);
    if (!started.ok()) {
        close(out_pipe[0]);
        close(err_pipe[0]);
        return Result<std::string>::Err(started.error->message);
    }
    const pid_t pid = started.value->pid();

    fcntl(out_pipe[0], F_SETFL, O_NONBLOCK);
    fcntl(err_pipe[0], F_SETFL, O_NONBLOCK);

    std::string out_buf, err_buf;
    bool out_open = true, err_open = true;
    int64_t deadline = unix_now_ms() + timeout_ms;
    bool timed_out = false;

    while (out_open || err_open) {
        int64_t rem = deadline - unix_now_ms();
        if (rem <= 0) {
            timed_out = true;
            started.value->kill_all();
            break;
        }
        struct pollfd pfds[2]{};
        int nfds = 0;
        int out_idx = -1, err_idx = -1;
        if (out_open) {
            out_idx = nfds;
            pfds[nfds].fd = out_pipe[0];
            pfds[nfds].events = POLLIN;
            ++nfds;
        }
        if (err_open) {
            err_idx = nfds;
            pfds[nfds].fd = err_pipe[0];
            pfds[nfds].events = POLLIN;
            ++nfds;
        }
        int pr = poll(pfds, nfds, static_cast<int>(rem > 200 ? 200 : rem));
        if (pr < 0 && errno == EINTR) continue;
        char tmp[4096];
        if (out_idx >= 0 && (pfds[out_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
            while (true) {
                ssize_t n = read(out_pipe[0], tmp, sizeof(tmp));
                if (n > 0) out_buf.append(tmp, static_cast<size_t>(n));
                else if (n == 0) { out_open = false; break; }
                else {
                    if (errno != EAGAIN && errno != EWOULDBLOCK) out_open = false;
                    break;
                }
            }
        }
        if (err_idx >= 0 && (pfds[err_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
            while (true) {
                ssize_t n = read(err_pipe[0], tmp, sizeof(tmp));
                if (n > 0) err_buf.append(tmp, static_cast<size_t>(n));
                else if (n == 0) { err_open = false; break; }
                else {
                    if (errno != EAGAIN && errno != EWOULDBLOCK) err_open = false;
                    break;
                }
            }
        }
    }

    close(out_pipe[0]);
    close(err_pipe[0]);

    int status = 0;
    waitpid(pid, &status, 0);

    if (timed_out) {
        return Result<std::string>::Err("Command timed out: " + argv_s[0]);
    }
    int exit_code = decode_wait_status(status);
    if (exit_code != 0) {
        std::string msg = trim(err_buf.empty() ? out_buf : err_buf);
        if (msg.empty()) msg = "exit status " + std::to_string(exit_code);
        return Result<std::string>::Err(msg);
    }
    return Result<std::string>::Ok(std::move(out_buf));
}

bool looks_like_copilot_session_token(std::string_view tok) {
    return tok.find("proxy-ep=") != std::string_view::npos || tok.starts_with("tid=");
}

bool is_allowed_copilot_host(std::string_view host, std::string_view enterprise_domain) {
    std::string h = to_lower(trim(host));
    while (!h.empty() && h.back() == '.') h.pop_back();
    if (h == "githubcopilot.com" || h.ends_with(".githubcopilot.com")) return true;
    if (!enterprise_domain.empty()) {
        std::string ent = to_lower(trim(enterprise_domain));
        while (!ent.empty() && ent.back() == '.') ent.pop_back();
        if (!ent.empty() && (h == ent || h.ends_with("." + ent))) return true;
    }
    return false;
}

std::string normalize_github_domain(std::string_view input) {
    std::string s = trim(input);
    if (s.empty()) return "github.com";
    if (s.find("://") != std::string::npos) {
        auto u = parse_url(s);
        if (u.ok()) return u.value->host;
    }
    size_t sl = s.find('/');
    if (sl != std::string::npos) s.resize(sl);
    return s.empty() ? "github.com" : s;
}

void save_copilot_store_token(Store* store, const CopilotTokenSet& tok) {
    if (!store || !store->is_open()) return;
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_str(doc, root, "access_token", tok.access_token.c_str());
    yyjson_mut_obj_add_str(doc, root, "refresh_token", tok.refresh_token.c_str());
    yyjson_mut_obj_add_str(doc, root, "enterprise_domain", tok.enterprise_domain.c_str());
    yyjson_mut_obj_add_int(doc, root, "expires_at", tok.expires_at);
    std::string raw = serialize_mut(doc);
    yyjson_mut_doc_free(doc);
    (void)store->save_oauth_token(kCopilotOAuthStoreKey, raw, tok.expires_at);
}

std::optional<CopilotTokenSet> load_copilot_store_token(Store* store) {
    if (!store || !store->is_open()) return std::nullopt;
    auto rec = store->load_oauth_token(kCopilotOAuthStoreKey);
    if (!rec.ok() || !rec.value->has_value()) return std::nullopt;
    const auto& r = **rec.value;
    yyjson_doc* doc = yyjson_read(r.token_json.c_str(), r.token_json.size(), 0);
    if (!doc) return std::nullopt;
    yyjson_val* root = yyjson_doc_get_root(doc);
    CopilotTokenSet tok;
    tok.access_token = json_str(root, "access_token");
    tok.refresh_token = json_str(root, "refresh_token");
    tok.enterprise_domain = json_str(root, "enterprise_domain");
    tok.expires_at = json_i64(root, "expires_at");
    if (tok.expires_at == 0) tok.expires_at = r.expires_at;
    tok.source = "proteus";
    yyjson_doc_free(doc);
    if (tok.access_token.empty() && tok.refresh_token.empty()) return std::nullopt;
    return tok;
}

std::string copilot_refresh_fingerprint(std::string_view domain, std::string_view refresh_token) {
    return sha256_hex(std::string(domain) + "|" + std::string(refresh_token)).substr(0, 32);
}

// Persists ONLY the short-lived exchanged Copilot session token (never external refresh tokens)
// so fallback auth (e.g. ~/.pi/agent/auth.json or ~/.config/github-copilot/) avoids blocking
// Turn 1 on /copilot_internal/v2/token across process restarts.
void save_copilot_session_cache(Store* store,
                                const std::string& domain,
                                const std::string& refresh_token,
                                const CopilotTokenSet& tok) {
    if (!store || !store->is_open() || tok.access_token.empty() || refresh_token.empty()) return;
    std::string fp = copilot_refresh_fingerprint(domain, refresh_token);
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_str(doc, root, "fingerprint", fp.c_str());
    yyjson_mut_obj_add_str(doc, root, "access_token", tok.access_token.c_str());
    yyjson_mut_obj_add_str(doc, root, "enterprise_domain", tok.enterprise_domain.c_str());
    yyjson_mut_obj_add_str(doc, root, "source", tok.source.c_str());
    yyjson_mut_obj_add_int(doc, root, "expires_at", tok.expires_at);
    std::string raw = serialize_mut(doc);
    yyjson_mut_doc_free(doc);
    (void)store->save_oauth_token(kCopilotSessionCacheStoreKey, raw, tok.expires_at);
}

std::optional<CopilotTokenSet> load_copilot_session_cache(Store* store,
                                                          const std::string& domain,
                                                          const std::string& refresh_token,
                                                          int64_t now) {
    if (!store || !store->is_open() || refresh_token.empty()) return std::nullopt;
    auto rec = store->load_oauth_token(kCopilotSessionCacheStoreKey);
    if (!rec.ok() || !rec.value->has_value()) return std::nullopt;
    const auto& r = **rec.value;
    yyjson_doc* doc = yyjson_read(r.token_json.c_str(), r.token_json.size(), 0);
    if (!doc) return std::nullopt;
    yyjson_val* root = yyjson_doc_get_root(doc);
    std::string fp = json_str(root, "fingerprint");
    std::string expected_fp = copilot_refresh_fingerprint(domain, refresh_token);
    if (fp.empty() || fp != expected_fp) {
        yyjson_doc_free(doc);
        return std::nullopt;
    }
    CopilotTokenSet tok;
    tok.access_token = json_str(root, "access_token");
    tok.enterprise_domain = json_str(root, "enterprise_domain");
    tok.source = json_str(root, "source");
    tok.expires_at = json_i64(root, "expires_at");
    if (tok.expires_at == 0) tok.expires_at = r.expires_at;
    yyjson_doc_free(doc);
    if (tok.access_token.empty() || tok.expires_at <= now + 60) return std::nullopt;
    return tok;
}

// Read-only discovery of existing local Copilot OAuth credentials (~/.pi/agent/auth.json
// or ~/.config/github-copilot/{apps,hosts}.json) so Copilot works out of the box when
// the user is already signed in locally.
std::optional<CopilotTokenSet> load_local_copilot_fallback() {
    std::string home = get_home_dir();
    if (home.empty()) return std::nullopt;

    // 1. ~/.pi/agent/auth.json ("github-copilot")
    {
        auto raw = OverlayFS::read_raw_file(join_path(home, ".pi/agent/auth.json"));
        if (raw.ok()) {
            yyjson_doc* doc = yyjson_read(raw.value->c_str(), raw.value->size(), 0);
            if (doc) {
                yyjson_val* gc = yyjson_obj_get(yyjson_doc_get_root(doc), "github-copilot");
                if (yyjson_is_obj(gc)) {
                    CopilotTokenSet tok;
                    tok.access_token = json_str(gc, "access");
                    tok.refresh_token = json_str(gc, "refresh");
                    tok.enterprise_domain = json_str(gc, "enterpriseUrl");
                    int64_t exp = json_i64(gc, "expires");
                    // pi stores expires in milliseconds
                    if (exp > 100000000000LL) exp /= 1000;
                    tok.expires_at = exp;
                    tok.source = "pi-auth";
                    yyjson_doc_free(doc);
                    if (!tok.access_token.empty() || !tok.refresh_token.empty()) {
                        return tok;
                    }
                } else {
                    yyjson_doc_free(doc);
                }
            }
        }
    }

    // 2. ~/.config/github-copilot/apps.json and hosts.json
    std::vector<std::string> cfg_files;
    if (std::string xdg = env_str("XDG_CONFIG_HOME"); !xdg.empty()) {
        cfg_files.push_back(join_path(normalize_slashes(xdg), "github-copilot/apps.json"));
        cfg_files.push_back(join_path(normalize_slashes(xdg), "github-copilot/hosts.json"));
    }
    cfg_files.push_back(join_path(home, ".config/github-copilot/apps.json"));
    cfg_files.push_back(join_path(home, ".config/github-copilot/hosts.json"));

    for (const auto& path : cfg_files) {
        auto raw = OverlayFS::read_raw_file(path);
        if (!raw.ok()) continue;
        yyjson_doc* doc = yyjson_read(raw.value->c_str(), raw.value->size(), 0);
        if (!doc) continue;
        yyjson_val* root = yyjson_doc_get_root(doc);
        if (yyjson_is_obj(root)) {
            size_t idx = 0, max = 0;
            yyjson_val* k = nullptr;
            yyjson_val* v = nullptr;
            yyjson_obj_foreach(root, idx, max, k, v) {
                if (!yyjson_is_obj(v)) continue;
                std::string oauth_tok = json_str(v, "oauth_token");
                if (!oauth_tok.empty()) {
                    CopilotTokenSet tok;
                    tok.refresh_token = oauth_tok;
                    tok.source = "copilot-config";
                    if (yyjson_is_str(k)) {
                        std::string key = yyjson_get_str(k);
                        size_t colon = key.find(':');
                        std::string host = (colon == std::string::npos) ? key : key.substr(0, colon);
                        if (!host.empty() && host != "github.com") {
                            tok.enterprise_domain = host;
                        }
                    }
                    yyjson_doc_free(doc);
                    return tok;
                }
            }
        }
        yyjson_doc_free(doc);
    }

    return std::nullopt;
}

}  // namespace

std::string hex_encode_lower(const unsigned char* data, size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kHex[data[i] >> 4]);
        out.push_back(kHex[data[i] & 0x0F]);
    }
    return out;
}

std::string sha256_hex(std::string_view data) {
    unsigned char hash[32]{};
    mbedtls_sha256(reinterpret_cast<const unsigned char*>(data.data()), data.size(), hash, 0);
    return hex_encode_lower(hash, sizeof(hash));
}

std::string hmac_sha256_raw(std::string_view key, std::string_view data) {
    unsigned char mac[32]{};
    const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    mbedtls_md_hmac(md,
                    reinterpret_cast<const unsigned char*>(key.data()), key.size(),
                    reinterpret_cast<const unsigned char*>(data.data()), data.size(),
                    mac);
    return std::string(reinterpret_cast<const char*>(mac), sizeof(mac));
}

int64_t parse_iso8601_utc(std::string_view ts) {
    // Expected: YYYY-MM-DDTHH:MM:SS[Z|+00:00|-05:00|.fff...]
    if (ts.size() < 19) return 0;
    auto parse_num = [&](size_t pos, size_t len, int& out) -> bool {
        if (pos + len > ts.size()) return false;
        int val = 0;
        for (size_t i = 0; i < len; ++i) {
            char c = ts[pos + i];
            if (c < '0' || c > '9') return false;
            val = val * 10 + (c - '0');
        }
        out = val;
        return true;
    };
    int year = 0, mon = 0, day = 0, hour = 0, min = 0, sec = 0;
    if (!parse_num(0, 4, year) || ts[4] != '-' ||
        !parse_num(5, 2, mon) || ts[7] != '-' ||
        !parse_num(8, 2, day) || (ts[10] != 'T' && ts[10] != 't' && ts[10] != ' ') ||
        !parse_num(11, 2, hour) || ts[13] != ':' ||
        !parse_num(14, 2, min) || ts[16] != ':' ||
        !parse_num(17, 2, sec)) {
        return 0;
    }
    if (mon < 1 || mon > 12 || day < 1 || day > 31) return 0;

    int64_t days = days_from_civil(year, static_cast<unsigned>(mon), static_cast<unsigned>(day));
    int64_t epoch = days * 86400 + hour * 3600 + min * 60 + sec;

    // Optional fractional seconds followed by Z or ±HH:MM offset.
    size_t pos = 19;
    if (pos < ts.size() && ts[pos] == '.') {
        ++pos;
        while (pos < ts.size() && ts[pos] >= '0' && ts[pos] <= '9') ++pos;
    }
    if (pos < ts.size() && (ts[pos] == '+' || ts[pos] == '-')) {
        int sign = (ts[pos] == '+') ? 1 : -1;
        int oh = 0, om = 0;
        if (parse_num(pos + 1, 2, oh)) {
            size_t mpos = (pos + 3 < ts.size() && ts[pos + 3] == ':') ? pos + 4 : pos + 3;
            (void)parse_num(mpos, 2, om);
            epoch -= sign * (oh * 3600 + om * 60);
        }
    }
    return epoch;
}

Status sign_aws_sigv4(HttpRequest& req,
                      const AwsCredentials& creds,
                      std::string_view region,
                      std::string_view service,
                      std::string_view amz_date_override) {
    if (creds.access_key_id.empty() || creds.secret_access_key.empty()) {
        return Status::Err("AWS credentials missing AccessKeyId or SecretAccessKey");
    }
    if (region.empty() || service.empty()) {
        return Status::Err("AWS SigV4 requires non-empty region and service");
    }

    auto url_res = parse_url(req.url);
    if (!url_res.ok()) {
        return Status::Err("AWS SigV4 URL parse error: " + url_res.error->message);
    }
    const ParsedUrl& u = *url_res.value;

    std::string amz_date = amz_date_override.empty()
                               ? format_utc_amz_date(unix_now_sec())
                               : std::string(amz_date_override);
    if (amz_date.size() < 8) {
        return Status::Err("Invalid amz_date for AWS SigV4");
    }
    std::string date_stamp = amz_date.substr(0, 8);

    // Split target into path and query.
    size_t qpos = u.target.find('?');
    std::string_view raw_path = (qpos == std::string::npos)
                                    ? std::string_view(u.target)
                                    : std::string_view(u.target).substr(0, qpos);
    std::string_view raw_query = (qpos == std::string::npos)
                                     ? std::string_view("")
                                     : std::string_view(u.target).substr(qpos + 1);

    std::string canonical_uri = raw_path.empty() ? "/" : aws_uri_encode(raw_path, false);

    // Canonical query string: decode then RFC 3986 encode each k=v, sort lexicographically.
    std::vector<std::pair<std::string, std::string>> qpairs;
    size_t qp = 0;
    while (qp < raw_query.size()) {
        size_t amp = raw_query.find('&', qp);
        std::string_view item = (amp == std::string_view::npos)
                                    ? raw_query.substr(qp)
                                    : raw_query.substr(qp, amp - qp);
        qp = (amp == std::string_view::npos) ? raw_query.size() : amp + 1;
        if (item.empty()) continue;
        size_t eq = item.find('=');
        std::string k = aws_uri_encode(url_decode(eq == std::string_view::npos ? item : item.substr(0, eq)), true);
        std::string v = aws_uri_encode(url_decode(eq == std::string_view::npos ? "" : item.substr(eq + 1)), true);
        qpairs.emplace_back(std::move(k), std::move(v));
    }
    std::sort(qpairs.begin(), qpairs.end());
    std::string canonical_query;
    for (size_t i = 0; i < qpairs.size(); ++i) {
        if (i > 0) canonical_query.push_back('&');
        canonical_query += qpairs[i].first + "=" + qpairs[i].second;
    }

    std::string payload_hash = sha256_hex(req.body);

    // Remove stale auth/sigv4 headers so re-signing is idempotent.
    remove_header_ci(req.headers, "authorization");
    remove_header_ci(req.headers, "x-amz-date");
    remove_header_ci(req.headers, "x-amz-content-sha256");
    remove_header_ci(req.headers, "x-amz-security-token");

    if (!has_header_ci(req.headers, "host")) {
        std::string host_val = u.host;
        bool def_port = (u.scheme == "https" && u.port == 443) ||
                        (u.scheme == "http" && u.port == 80);
        if (!def_port) host_val += ":" + std::to_string(u.port);
        req.headers.emplace_back("Host", std::move(host_val));
    }
    req.headers.emplace_back("X-Amz-Date", amz_date);
    req.headers.emplace_back("X-Amz-Content-Sha256", payload_hash);
    if (!creds.session_token.empty()) {
        req.headers.emplace_back("X-Amz-Security-Token", creds.session_token);
    }

    // Build sorted canonical headers map.
    std::map<std::string, std::string> canon_map;
    for (const auto& [k, v] : req.headers) {
        std::string lk = to_lower(trim(k));
        std::string cv = trim_and_collapse_spaces(v);
        auto it = canon_map.find(lk);
        if (it == canon_map.end()) {
            canon_map.emplace(std::move(lk), std::move(cv));
        } else {
            it->second += "," + cv;
        }
    }

    std::string canonical_headers;
    std::string signed_headers;
    for (const auto& [k, v] : canon_map) {
        canonical_headers += k + ":" + v + "\n";
        if (!signed_headers.empty()) signed_headers.push_back(';');
        signed_headers += k;
    }

    std::string canonical_request = req.method + "\n" +
                                    canonical_uri + "\n" +
                                    canonical_query + "\n" +
                                    canonical_headers + "\n" +
                                    signed_headers + "\n" +
                                    payload_hash;

    std::string credential_scope = date_stamp + "/" + std::string(region) + "/" +
                                   std::string(service) + "/aws4_request";
    std::string string_to_sign = "AWS4-HMAC-SHA256\n" +
                                 amz_date + "\n" +
                                 credential_scope + "\n" +
                                 sha256_hex(canonical_request);

    std::string k_date = hmac_sha256_raw("AWS4" + creds.secret_access_key, date_stamp);
    std::string k_region = hmac_sha256_raw(k_date, region);
    std::string k_service = hmac_sha256_raw(k_region, service);
    std::string k_signing = hmac_sha256_raw(k_service, "aws4_request");
    std::string sig_raw = hmac_sha256_raw(k_signing, string_to_sign);
    std::string signature = hex_encode_lower(
        reinterpret_cast<const unsigned char*>(sig_raw.data()), sig_raw.size());

    std::string auth_hdr = "AWS4-HMAC-SHA256 Credential=" + creds.access_key_id + "/" +
                           credential_scope + ", SignedHeaders=" + signed_headers +
                           ", Signature=" + signature;
    req.headers.emplace_back("Authorization", std::move(auth_hdr));
    return Status::Ok();
}

std::string resolve_aws_region(const std::string& configured_region, const std::string& profile) {
    if (!configured_region.empty()) return configured_region;
    if (std::string r = env_str("AWS_REGION"); !r.empty()) return r;
    if (std::string r = env_str("AWS_DEFAULT_REGION"); !r.empty()) return r;

    std::string home = get_home_dir();
    if (!home.empty()) {
        std::string eff_profile = profile.empty() ? env_str("AWS_PROFILE") : profile;
        std::vector<std::string> sections;
        if (!eff_profile.empty() && eff_profile != "default") {
            sections.push_back("profile " + eff_profile);
            sections.push_back(eff_profile);
        } else {
            sections.push_back("default");
        }
        std::string cfg_path = env_str("AWS_CONFIG_FILE");
        if (cfg_path.empty()) cfg_path = join_path(home, ".aws/config");
        if (std::string r = read_ini_value(cfg_path, sections, "region"); !r.empty()) {
            return r;
        }
    }
    return "us-east-1";
}

Result<AwsCredentials> resolve_aws_credentials(const std::string& profile) {
    std::string eff_profile = profile.empty() ? env_str("AWS_PROFILE") : profile;
    std::string cache_key = eff_profile.empty() ? "__default__" : eff_profile;

    {
        std::lock_guard<std::mutex> lk(g_auth_cache_mu);
        auto it = g_aws_cache.find(cache_key);
        if (it != g_aws_cache.end()) {
            int64_t now = unix_now_sec();
            if (it->second.expires_at == 0 || now + 120 < it->second.expires_at) {
                return Result<AwsCredentials>::Ok(it->second);
            }
        }
    }

    // 1. Direct env vars (used when no explicit profile override was passed).
    if (profile.empty()) {
        std::string ak = env_str("AWS_ACCESS_KEY_ID");
        std::string sk = env_str("AWS_SECRET_ACCESS_KEY");
        if (!ak.empty() && !sk.empty()) {
            AwsCredentials c;
            c.access_key_id = std::move(ak);
            c.secret_access_key = std::move(sk);
            c.session_token = env_str("AWS_SESSION_TOKEN");
            return Result<AwsCredentials>::Ok(std::move(c));
        }
    }

    // 2. Delegate to AWS CLI (`aws configure export-credentials --format process`),
    // which natively supports SSO / Identity Center, assume-role chains, and credential_process.
    std::vector<std::string> cmd = {"aws", "configure", "export-credentials", "--format", "process"};
    if (!eff_profile.empty()) {
        cmd.push_back("--profile");
        cmd.push_back(eff_profile);
    }
    auto cli_res = run_helper_command(cmd, 15000);
    if (cli_res.ok()) {
        yyjson_doc* doc = yyjson_read(cli_res.value->c_str(), cli_res.value->size(), 0);
        if (doc) {
            yyjson_val* root = yyjson_doc_get_root(doc);
            AwsCredentials c;
            c.access_key_id = json_str(root, "AccessKeyId");
            c.secret_access_key = json_str(root, "SecretAccessKey");
            c.session_token = json_str(root, "SessionToken");
            std::string exp_s = json_str(root, "Expiration");
            c.expires_at = exp_s.empty() ? (unix_now_sec() + 900) : parse_iso8601_utc(exp_s);
            yyjson_doc_free(doc);
            if (!c.access_key_id.empty() && !c.secret_access_key.empty()) {
                std::lock_guard<std::mutex> lk(g_auth_cache_mu);
                g_aws_cache[cache_key] = c;
                return Result<AwsCredentials>::Ok(std::move(c));
            }
        }
    }

    // 3. Static fallback: ~/.aws/credentials INI file (for environments without aws CLI).
    std::string home = get_home_dir();
    if (!home.empty()) {
        std::string creds_file = env_str("AWS_SHARED_CREDENTIALS_FILE");
        if (creds_file.empty()) creds_file = join_path(home, ".aws/credentials");
        std::string sec = eff_profile.empty() ? "default" : eff_profile;
        std::string ak = read_ini_value(creds_file, {sec}, "aws_access_key_id");
        std::string sk = read_ini_value(creds_file, {sec}, "aws_secret_access_key");
        if (!ak.empty() && !sk.empty()) {
            AwsCredentials c;
            c.access_key_id = std::move(ak);
            c.secret_access_key = std::move(sk);
            c.session_token = read_ini_value(creds_file, {sec}, "aws_session_token");
            std::lock_guard<std::mutex> lk(g_auth_cache_mu);
            g_aws_cache[cache_key] = c;
            return Result<AwsCredentials>::Ok(std::move(c));
        }
    }

    std::string detail = cli_res.ok() ? "invalid credential JSON" : cli_res.error->message;
    std::string hint = eff_profile.empty()
                           ? "Set AWS_BEARER_TOKEN_BEDROCK, AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY, or configure an AWS profile."
                           : ("Try 'aws sso login --profile " + eff_profile + "' or set AWS_BEARER_TOKEN_BEDROCK.");
    return Result<AwsCredentials>::Err("AWS credential resolution failed (" + detail + "). " + hint);
}

std::string aws_auth_status_summary(const ProviderConfig& pcfg) {
    if (!pcfg.api_key.empty()) return "bearer (config)";
    std::string env_key = pcfg.api_key_env.empty() ? "AWS_BEARER_TOKEN_BEDROCK" : pcfg.api_key_env;
    if (!env_str(env_key.c_str()).empty()) return "bearer (" + env_key + ")";
    std::string prof = pcfg.aws_profile.empty() ? env_str("AWS_PROFILE") : pcfg.aws_profile;
    std::string reg = resolve_aws_region(pcfg.aws_region, prof);
    if (!prof.empty()) return "sigv4 (profile=" + prof + ", region=" + reg + ")";
    if (!env_str("AWS_ACCESS_KEY_ID").empty()) return "sigv4 (env keys, region=" + reg + ")";
    return "sigv4 (default chain, region=" + reg + ")";
}

std::string copilot_base_url_from_token(std::string_view token,
                                        std::string_view enterprise_domain) {
    // Token format: tid=...;exp=...;proxy-ep=proxy.individual.githubcopilot.com;...
    size_t pos = 0;
    while (pos < token.size()) {
        size_t semi = token.find(';', pos);
        std::string_view part = (semi == std::string_view::npos)
                                    ? token.substr(pos)
                                    : token.substr(pos, semi - pos);
        pos = (semi == std::string_view::npos) ? token.size() : semi + 1;

        if (part.starts_with("proxy-ep=")) {
            std::string host = trim(part.substr(9));
            if (host.starts_with("proxy.")) {
                host = "api." + host.substr(6);
            }
            bool bad = host.empty();
            for (unsigned char c : host) {
                if (c <= 0x20 || c == '/' || c == '\\' || c == '@' || c == '?' || c == '#') {
                    bad = true;
                    break;
                }
            }
            if (!bad && is_allowed_copilot_host(host, enterprise_domain)) {
                return "https://" + host;
            }
        }
    }
    if (!enterprise_domain.empty()) {
        return "https://copilot-api." + normalize_github_domain(enterprise_domain);
    }
    return "https://api.individual.githubcopilot.com";
}

std::vector<std::pair<std::string, std::string>> build_copilot_headers(bool is_agent_initiator) {
    return {
        {"User-Agent", kCopilotUserAgent},
        {"Editor-Version", kCopilotEditorVersion},
        {"Editor-Plugin-Version", kCopilotPluginVersion},
        {"Copilot-Integration-Id", kCopilotIntegrationId},
        {"Openai-Intent", "conversation-edits"},
        {"X-Initiator", is_agent_initiator ? "agent" : "user"},
    };
}

Result<CopilotTokenSet> copilot_exchange_token(const HttpClient& http,
                                               const std::string& github_token,
                                               const std::string& enterprise_domain,
                                               bool insecure_skip_verify,
                                               std::function<bool()> should_cancel,
                                               bool given) {
    if (github_token.empty()) {
        return Result<CopilotTokenSet>::Err("GitHub OAuth token is empty", kErrLasting);
    }
    std::string domain = normalize_github_domain(enterprise_domain);

    HttpRequest req;
    req.method = "GET";
    req.url = "https://api." + domain + "/copilot_internal/v2/token";
    req.timeout_ms = 20000;
    req.insecure_skip_verify = insecure_skip_verify;
    req.should_cancel = std::move(should_cancel);
    req.headers = {
        {"Accept", "application/json"},
        {"Authorization", "Bearer " + github_token},
        {"User-Agent", kCopilotUserAgent},
        {"Editor-Version", kCopilotEditorVersion},
        {"Editor-Plugin-Version", kCopilotPluginVersion},
        {"Copilot-Integration-Id", kCopilotIntegrationId},
    };

    auto resp = http.request(req);
    if (!resp.ok()) {
        return Result<CopilotTokenSet>::Err("Copilot token exchange failed: " + resp.error->message, resp.error->code);
    }
    const int status = resp.value->meta.status_code;
    if (status < 200 || status >= 300) {
        const std::string body = hide_keys(resp.value->body, req);
        const RequestFailure failure = read_http_failure(status, resp.value->meta.headers, body, unix_now_sec());
        return Result<CopilotTokenSet>::Err(
            copilot_login_error(failure, status, answer_text(status, hide_keys(resp.value->meta.status_text, req), body), given));
    }

    yyjson_doc* doc = yyjson_read(resp.value->body.c_str(), resp.value->body.size(), 0);
    if (!doc) {
        return Result<CopilotTokenSet>::Err("Invalid JSON from /copilot_internal/v2/token", kErrLasting);
    }
    yyjson_val* root = yyjson_doc_get_root(doc);
    std::string session_tok = json_str(root, "token");
    int64_t expires_at = json_i64(root, "expires_at");
    yyjson_doc_free(doc);

    if (session_tok.empty()) {
        return Result<CopilotTokenSet>::Err("Copilot token response missing 'token' field", kErrLasting);
    }

    CopilotTokenSet out;
    out.access_token = std::move(session_tok);
    out.refresh_token = github_token;
    out.enterprise_domain = enterprise_domain;
    // Pad by 5 minutes like VS Code / pi to avoid mid-turn expiry.
    out.expires_at = (expires_at > 300) ? (expires_at - 300) : (unix_now_sec() + 1200);
    return Result<CopilotTokenSet>::Ok(std::move(out));
}

Result<CopilotTokenSet> copilot_login_device_flow(
    const HttpClient& http,
    Store* store,
    const std::string& enterprise_domain,
    bool insecure_skip_verify,
    std::function<void(const CopilotDevicePrompt&)> on_prompt) {
    std::string domain = normalize_github_domain(enterprise_domain);

    // 1. Start GitHub OAuth device flow
    HttpRequest dreq;
    dreq.method = "POST";
    dreq.url = "https://" + domain + "/login/device/code";
    dreq.timeout_ms = 20000;
    dreq.insecure_skip_verify = insecure_skip_verify;
    dreq.headers = {
        {"Accept", "application/json"},
        {"Content-Type", "application/x-www-form-urlencoded"},
        {"User-Agent", kCopilotUserAgent},
    };
    dreq.body = "client_id=" + url_encode(kCopilotClientId) + "&scope=" + url_encode("read:user");

    auto dresp = http.request(dreq);
    if (!dresp.ok()) {
        return Result<CopilotTokenSet>::Err("GitHub device flow start failed: " + dresp.error->message);
    }
    if (const int status = dresp.value->meta.status_code; status < 200 || status >= 300) {
        const RequestFailure failure = read_http_failure(status, dresp.value->meta.headers, dresp.value->body, unix_now_sec());
        return Result<CopilotTokenSet>::Err(Error{"GitHub didn't start the login (" + failure.detail + "). Try again later.", -1,
                                                  answer_text(status, dresp.value->meta.status_text, dresp.value->body)});
    }

    yyjson_doc* ddoc = yyjson_read(dresp.value->body.c_str(), dresp.value->body.size(), 0);
    if (!ddoc) return Result<CopilotTokenSet>::Err("Invalid JSON from /login/device/code");
    yyjson_val* droot = yyjson_doc_get_root(ddoc);
    std::string device_code = json_str(droot, "device_code");
    std::string user_code = json_str(droot, "user_code");
    std::string verify_uri = json_str(droot, "verification_uri");
    int interval = static_cast<int>(json_i64(droot, "interval"));
    int expires_in = static_cast<int>(json_i64(droot, "expires_in"));
    yyjson_doc_free(ddoc);

    if (device_code.empty() || user_code.empty() || verify_uri.empty()) {
        return Result<CopilotTokenSet>::Err("Incomplete response from /login/device/code");
    }
    if (interval < 1) interval = 5;
    if (expires_in < 30) expires_in = 900;

    if (on_prompt) {
        on_prompt(CopilotDevicePrompt{user_code, verify_uri, expires_in});
    } else {
        std::fprintf(stderr,
                     "\nGitHub Copilot Login\n"
                     "  1. Open: %s\n"
                     "  2. Enter code: %s\n"
                     "Waiting for authorization...\n",
                     verify_uri.c_str(), user_code.c_str());
        std::fflush(stderr);
        launch_browser_url(verify_uri);
    }

    // 2. Poll access_token endpoint
    int64_t deadline = unix_now_sec() + expires_in;
    std::string github_access_token;
    while (unix_now_sec() < deadline) {
        sleep(static_cast<unsigned>(interval));

        HttpRequest treq;
        treq.method = "POST";
        treq.url = "https://" + domain + "/login/oauth/access_token";
        treq.timeout_ms = 20000;
        treq.insecure_skip_verify = insecure_skip_verify;
        treq.headers = {
            {"Accept", "application/json"},
            {"Content-Type", "application/x-www-form-urlencoded"},
            {"User-Agent", kCopilotUserAgent},
        };
        treq.body = "client_id=" + url_encode(kCopilotClientId) +
                    "&device_code=" + url_encode(device_code) +
                    "&grant_type=" + url_encode("urn:ietf:params:oauth:grant-type:device_code");

        auto tresp = http.request(treq);
        if (!tresp.ok()) continue;

        yyjson_doc* tdoc = yyjson_read(tresp.value->body.c_str(), tresp.value->body.size(), 0);
        if (!tdoc) continue;
        yyjson_val* troot = yyjson_doc_get_root(tdoc);
        std::string tok = json_str(troot, "access_token");
        std::string err = json_str(troot, "error");
        std::string err_desc = json_str(troot, "error_description");
        int new_interval = static_cast<int>(json_i64(troot, "interval"));
        yyjson_doc_free(tdoc);

        if (!tok.empty()) {
            github_access_token = std::move(tok);
            break;
        }
        if (err == "authorization_pending") {
            continue;
        }
        if (err == "slow_down") {
            interval = (new_interval > interval) ? new_interval : (interval + 5);
            continue;
        }
        if (!err.empty()) {
            return Result<CopilotTokenSet>::Err("GitHub device auth failed: " + err +
                                                (err_desc.empty() ? "" : (": " + err_desc)));
        }
    }

    if (github_access_token.empty()) {
        return Result<CopilotTokenSet>::Err("GitHub device authorization timed out");
    }

    // 3. Exchange for Copilot session token and save in Proteus store
    auto exchanged = copilot_exchange_token(http, github_access_token, enterprise_domain,
                                            insecure_skip_verify);
    if (!exchanged.ok()) return exchanged;
    exchanged.value->source = "proteus";
    save_copilot_store_token(store, *exchanged.value);

    {
        std::lock_guard<std::mutex> lk(g_auth_cache_mu);
        g_copilot_cache[enterprise_domain] = *exchanged.value;
    }
    return exchanged;
}

Result<CopilotTokenSet> resolve_copilot_token(const HttpClient& http,
                                              Store* store,
                                              const std::string& explicit_token,
                                              const std::string& enterprise_domain,
                                              bool insecure_skip_verify,
                                              std::function<bool()> should_cancel) {
    int64_t now = unix_now_sec();
    std::string cache_key = enterprise_domain + "|" + (explicit_token.empty() ? "" : "explicit");

    {
        std::lock_guard<std::mutex> lk(g_auth_cache_mu);
        auto it = g_copilot_cache.find(cache_key);
        if (it != g_copilot_cache.end() &&
            !it->second.access_token.empty() &&
            (it->second.expires_at == 0 || now + 60 < it->second.expires_at)) {
            return Result<CopilotTokenSet>::Ok(it->second);
        }
    }

    // 1. Explicit token (--api-key, config api_key, or COPILOT_GITHUB_TOKEN)
    if (!explicit_token.empty()) {
        if (looks_like_copilot_session_token(explicit_token)) {
            CopilotTokenSet tok;
            tok.access_token = explicit_token;
            tok.enterprise_domain = enterprise_domain;
            tok.source = "env";
            return Result<CopilotTokenSet>::Ok(std::move(tok));
        }
        if (auto cached = load_copilot_session_cache(store, enterprise_domain, explicit_token, now);
            cached.has_value()) {
            cached->source = "env";
            std::lock_guard<std::mutex> lk(g_auth_cache_mu);
            g_copilot_cache[cache_key] = *cached;
            return Result<CopilotTokenSet>::Ok(std::move(*cached));
        }
        auto ex = copilot_exchange_token(http, explicit_token, enterprise_domain,
                                         insecure_skip_verify, should_cancel, true);
        if (!ex.ok()) return ex;
        ex.value->source = "env";
        save_copilot_session_cache(store, enterprise_domain, explicit_token, *ex.value);
        std::lock_guard<std::mutex> lk(g_auth_cache_mu);
        g_copilot_cache[cache_key] = *ex.value;
        return ex;
    }

    // 2. Proteus SQLite store (`proteus auth copilot`)
    std::optional<Error> login_error;  // why that login gave no token
    if (auto stored = load_copilot_store_token(store); stored.has_value()) {
        std::string dom = !enterprise_domain.empty() ? enterprise_domain : stored->enterprise_domain;
        if (!stored->access_token.empty() && stored->expires_at > now + 60) {
            std::lock_guard<std::mutex> lk(g_auth_cache_mu);
            g_copilot_cache[cache_key] = *stored;
            return Result<CopilotTokenSet>::Ok(std::move(*stored));
        }
        if (!stored->refresh_token.empty()) {
            auto ex = copilot_exchange_token(http, stored->refresh_token, dom,
                                             insecure_skip_verify, should_cancel);
            if (ex.ok()) {
                ex.value->source = "proteus";
                save_copilot_store_token(store, *ex.value);
                std::lock_guard<std::mutex> lk(g_auth_cache_mu);
                g_copilot_cache[cache_key] = *ex.value;
                return ex;
            }
            login_error = ex.error;
        }
    }

    // 3. Read-only fallback to existing local Copilot OAuth files (~/.pi/agent/auth.json or ~/.config/github-copilot/)
    if (auto local = load_local_copilot_fallback(); local.has_value()) {
        std::string dom = !enterprise_domain.empty() ? enterprise_domain : local->enterprise_domain;
        if (!local->access_token.empty() &&
            looks_like_copilot_session_token(local->access_token) &&
            local->expires_at > now + 60) {
            std::lock_guard<std::mutex> lk(g_auth_cache_mu);
            g_copilot_cache[cache_key] = *local;
            return Result<CopilotTokenSet>::Ok(std::move(*local));
        }
        if (!local->refresh_token.empty()) {
            if (auto cached = load_copilot_session_cache(store, dom, local->refresh_token, now);
                cached.has_value()) {
                if (cached->source.empty()) cached->source = local->source;
                std::lock_guard<std::mutex> lk(g_auth_cache_mu);
                g_copilot_cache[cache_key] = *cached;
                return Result<CopilotTokenSet>::Ok(std::move(*cached));
            }
            auto ex = copilot_exchange_token(http, local->refresh_token, dom,
                                             insecure_skip_verify, should_cancel);
            if (ex.ok()) {
                ex.value->source = local->source;
                save_copilot_session_cache(store, dom, local->refresh_token, *ex.value);
                std::lock_guard<std::mutex> lk(g_auth_cache_mu);
                g_copilot_cache[cache_key] = *ex.value;
                return ex;
            }
            return ex;
        }
    }

    if (login_error) return Result<CopilotTokenSet>::Err(std::move(*login_error));
    return Result<CopilotTokenSet>::Err(
        "GitHub Copilot not authenticated. Run 'proteus auth copilot' or set COPILOT_GITHUB_TOKEN.", kErrLasting);
}

std::string copilot_auth_status_summary(Store* store, const ProviderConfig& pcfg) {
    if (!pcfg.api_key.empty()) return "token (config)";
    std::string env_key = pcfg.api_key_env.empty() ? "COPILOT_GITHUB_TOKEN" : pcfg.api_key_env;
    if (!env_str(env_key.c_str()).empty()) return "token (" + env_key + ")";
    if (auto stored = load_copilot_store_token(store); stored.has_value()) {
        return "oauth (proteus store)";
    }
    if (auto local = load_local_copilot_fallback(); local.has_value()) {
        return "oauth (" + local->source + ")";
    }
    return "unset (run 'proteus auth copilot')";
}

void clear_provider_auth_caches() {
    std::lock_guard<std::mutex> lk(g_auth_cache_mu);
    g_aws_cache.clear();
    g_copilot_cache.clear();
    forget_reported_models();
}

namespace {

// An entry of Anthropic's model list: platform.claude.com/docs/en/api/models/list
ReportedModel auth_read_anthropic_model(const std::string& id, yyjson_val* item) {
    ReportedModel r;
    r.max_prompt = json_i64(item, "max_input_tokens", 0);
    r.max_output = static_cast<int>(json_i64(item, "max_tokens", 0));
    yyjson_val* caps = yyjson_obj_get(item, "capabilities");
    yyjson_val* levels = yyjson_obj_get(caps, "effort");
    yyjson_val* types = yyjson_obj_get(yyjson_obj_get(caps, "thinking"), "types");
    if (!yyjson_is_obj(types)) return r;

    auto supported = [](yyjson_val* obj, const char* key) {
        return json_bool(yyjson_obj_get(obj, key), "supported", false);
    };
    // Where the list doesn't say something, the table decides. "disabled" is documented for the newest version of
    // the API only.
    const bool off = yyjson_obj_get(types, "disabled") ? supported(types, "disabled")
                                                       : model_facts("anthropic", id).accepts(Effort::Off);
    uint8_t efforts = off ? effort_bit(Effort::Off) : uint8_t{0};
    if (supported(types, "adaptive")) {
        r.thinking = ThinkingControl::Adaptive;
        if (!yyjson_is_obj(levels)) return r;
        for (Effort e : {Effort::Low, Effort::Medium, Effort::High, Effort::XHigh, Effort::Max}) {
            if (supported(levels, effort_name(e))) efforts |= effort_bit(e);
        }
    } else if (supported(types, "enabled")) {
        r.thinking = ThinkingControl::Budget;
        for (Effort e : {Effort::Low, Effort::Medium, Effort::High, Effort::Max}) efforts |= effort_bit(e);
    } else {
        r.thinking = ThinkingControl::None;
    }
    r.efforts = efforts;
    return r;
}

// An entry of Google's model list: ai.google.dev/api/models
ReportedModel auth_read_gemini_model(yyjson_val* item) {
    ReportedModel r;
    r.max_prompt = json_i64(item, "inputTokenLimit", 0);
    r.max_output = static_cast<int>(json_i64(item, "outputTokenLimit", 0));
    if (yyjson_is_false(yyjson_obj_get(item, "thinking"))) {
        r.thinking = ThinkingControl::None;
        r.efforts = uint8_t{0};
    }
    return r;
}

// An entry of Copilot's model list, as Copilot's own client reads it (microsoft/vscode-copilot-chat,
// src/platform/endpoint/common/endpointProvider.ts).
ReportedModel auth_read_copilot_model(yyjson_val* item) {
    ReportedModel r;
    yyjson_val* caps = yyjson_obj_get(item, "capabilities");
    yyjson_val* limits = yyjson_obj_get(caps, "limits");
    r.context_window = json_i64(limits, "max_context_window_tokens", 0);
    r.max_prompt = json_i64(limits, "max_prompt_tokens", 0);
    r.max_output = static_cast<int>(json_i64(limits, "max_output_tokens", 0));

    size_t i = 0, n = 0;
    yyjson_val* v = nullptr;
    if (yyjson_val* supports = yyjson_obj_get(caps, "supports"); yyjson_is_obj(supports)) {
        uint8_t efforts = 0;
        yyjson_arr_foreach(yyjson_obj_get(supports, "reasoning_effort"), i, n, v) {
            const char* name = yyjson_get_str(v);
            const std::string level = name ? name : "";
            if (const auto e = parse_effort(level == "none" ? "off" : level)) efforts |= effort_bit(*e);
        }
        if (json_bool(supports, "adaptive_thinking", false)) {
            r.thinking = ThinkingControl::Adaptive;
        } else if (json_i64(supports, "max_thinking_budget", 0) > 0) {
            r.thinking = ThinkingControl::Budget;
            efforts = effort_bit(Effort::Off) | effort_bit(Effort::Low) | effort_bit(Effort::Medium) |
                      effort_bit(Effort::High);
        }
        r.efforts = efforts;
    }
    yyjson_arr_foreach(yyjson_obj_get(item, "supported_endpoints"), i, n, v) {
        if (yyjson_is_str(v)) r.endpoints.emplace_back(yyjson_get_str(v));
    }
    return r;
}

}  // namespace

std::vector<std::string> api_key_variables(const std::string& name, const ProviderConfig& settings) {
    std::vector<std::string> out;
    if (!settings.api_key_env.empty()) out.push_back(settings.api_key_env);
    // Google's own variables are for Google, and for any address that the user gives the entry `gemini`.
    const bool gemini = canonical_provider_name(name) == "gemini" && settings.auth_mode != "copilot" &&
                        settings.auth_mode != "aws_sigv4";
    if (gemini && (to_lower(trim(name)) == "gemini" || is_official_address(ProviderKind::Gemini, settings.base_url))) {
        for (const char* variable : {"GEMINI_API_KEY", "GOOGLE_API_KEY"}) {
            if (settings.api_key_env != variable) out.push_back(variable);
        }
    }
    return out;
}

std::string find_api_key(const std::string& name, const ProviderConfig& settings) {
    std::string key = settings.api_key;
    for (const auto& variable : api_key_variables(name, settings)) {
        if (key.empty()) key = env_str(variable.c_str());
    }
    return key;
}

bool has_key_header(const std::map<std::string, std::string>& headers) {
    for (const auto& [name, value] : headers) {
        const std::string header = to_lower(name);
        if (header == "authorization" || header == "x-api-key" || header == "x-goog-api-key") return true;
    }
    return false;
}

// The variable with the address of another server that other programs use together with the key in `variable`, or "".
static std::string address_of_key(ProviderKind api, const std::string& variable) {
    constexpr const char* kAddresses[][2] = {{"ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL"}, {"OPENAI_API_KEY", "OPENAI_BASE_URL"},
                                             {"GEMINI_API_KEY", "GOOGLE_GEMINI_BASE_URL"}, {"GOOGLE_API_KEY", "GOOGLE_GEMINI_BASE_URL"}};
    for (const auto& [key, address] : kAddresses) {
        if (variable == key && !is_official_address(api, env_str(address))) return address;
    }
    return "";
}

KeySource find_key_source(const std::string& name, const ProviderConfig& settings, Store* store) {
    using Kind = KeySource::Kind;
    const std::string given = settings.api_key_from.empty() ? "config.json" : settings.api_key_from;
    const std::string builtin = canonical_provider_name(name);
    const bool aws = builtin == "bedrock-mantle" || settings.auth_mode == "aws_sigv4";
    const bool copilot = builtin == "copilot" || settings.auth_mode == "copilot";
    // In a request, such a header takes the place of a key.
    if (!settings.api_key.empty() || (!aws && !copilot && has_key_header(settings.headers))) return {Kind::Settings, given};
    const ProviderKind api = choose_api(name, settings.api_mode, settings.base_url, settings.model);
    const bool official = is_official_address(api, settings.base_url);
    const auto variables = api_key_variables(name, settings);
    for (const auto& variable : variables) {
        if (!env_str(variable.c_str()).empty()) return {Kind::Environment, variable, official ? address_of_key(api, variable) : ""};
    }
    const std::string missing = variables.empty() ? "" : variables[0];

    if (aws) {
        if (!settings.aws_profile.empty()) return {Kind::AwsProfile, settings.aws_profile};
        return {Kind::Unknown, missing};
    }
    if (copilot) {
        if (load_copilot_store_token(store)) return {Kind::Login, ""};
        if (load_local_copilot_fallback()) return {Kind::OtherProgram, missing};
        return {Kind::Missing, missing};
    }
    // Only the providers' own servers are sure to want a key.
    return {official ? Kind::Missing : Kind::Unknown, missing};
}

std::string describe_missing_key(const std::string& name, const KeySource& source) {
    return name + " has no key" + (source.from.empty() ? ", and config.json names no variable for it." : ": " + source.from + " isn't set.");
}

std::string missing_key_error(const std::string& name, const KeySource& source) {
    return describe_missing_key(name, source) + " Add a key and start Proteus again, or choose another provider with /provider.";
}

Result<std::vector<std::string>> fetch_provider_models(const HttpClient& http,
                                                       Store* store,
                                                       const std::string& provider_name,
                                                       const ProviderConfig& pcfg,
                                                       bool insecure_skip_verify,
                                                       std::function<bool()> should_cancel) {
    const std::string builtin = canonical_provider_name(provider_name);
    const ProviderKind api = choose_api(provider_name, pcfg.api_mode, pcfg.base_url, pcfg.model);
    HttpRequest req;
    req.method = "GET";
    req.timeout_ms = 20000;
    req.insecure_skip_verify = insecure_skip_verify;
    req.should_cancel = should_cancel;
    req.headers.emplace_back("Accept", "application/json");

    for (const auto& [k, v] : pcfg.headers) {
        req.headers.emplace_back(k, v);
    }

    const std::string api_key = find_api_key(provider_name, pcfg);

    const bool is_copilot = builtin == "copilot" || pcfg.auth_mode == "copilot";
    const KeySource source = find_key_source(provider_name, pcfg, store);
    if (source.kind == KeySource::Kind::Missing && !is_copilot) {
        return Result<std::vector<std::string>>::Err(missing_key_error(provider_name, source), kErrLasting);
    }

    std::string bedrock_fallback_url;
    std::string bedrock_region;
    std::string bedrock_service;
    AwsCredentials bedrock_creds;
    bool use_bedrock_sigv4 = false;

    const bool is_bedrock = builtin == "bedrock-mantle" || pcfg.auth_mode == "aws_sigv4";
    const bool is_gemini = !is_copilot && !is_bedrock && api == ProviderKind::Gemini;
    const bool is_anthropic = !is_copilot && !is_bedrock && api == ProviderKind::Anthropic;
    if (is_bedrock) {
        bedrock_region = resolve_aws_region(pcfg.aws_region, pcfg.aws_profile);
        bedrock_service = pcfg.aws_service.empty() ? "bedrock-mantle" : pcfg.aws_service;
        std::string base = strip_trailing_slash(pcfg.base_url);
        if (base.empty()) {
            base = "https://bedrock-mantle." + bedrock_region + ".api.aws/openai/v1";
        }
        // Bedrock Mantle serves model listing at /v1/models (even when inference uses /openai/v1).
        if (base.ends_with("/openai/v1")) {
            req.url = base.substr(0, base.size() - 10) + "/v1/models";
            bedrock_fallback_url = base + "/models";
        } else {
            req.url = base.ends_with("/v1") ? (base + "/models") : (base + "/v1/models");
        }
        if (!api_key.empty()) {
            req.headers.emplace_back("Authorization", "Bearer " + api_key);
        } else {
            auto creds = resolve_aws_credentials(pcfg.aws_profile);
            if (!creds.ok()) return Result<std::vector<std::string>>::Err(creds.error->message);
            bedrock_creds = *creds.value;
            use_bedrock_sigv4 = true;
            auto st = sign_aws_sigv4(req, bedrock_creds, bedrock_region, bedrock_service);
            if (!st.ok()) return Result<std::vector<std::string>>::Err(st.error->message);
        }
    } else if (is_copilot) {
        auto tok = resolve_copilot_token(http, store, api_key, pcfg.enterprise_domain,
                                         insecure_skip_verify, should_cancel);
        if (!tok.ok()) return Result<std::vector<std::string>>::Err(std::move(*tok.error));
        std::string base = strip_trailing_slash(pcfg.base_url);
        if (base.empty()) {
            base = copilot_base_url_from_token(tok.value->access_token, tok.value->enterprise_domain);
        }
        req.url = base + "/models";
        req.headers.emplace_back("Authorization", "Bearer " + tok.value->access_token);
        for (auto& kv : build_copilot_headers(false)) {
            req.headers.push_back(std::move(kv));
        }
        req.headers.emplace_back("X-GitHub-Api-Version", kCopilotApiVersion);
    } else if (is_gemini) {
        std::string base = strip_trailing_slash(pcfg.base_url);
        if (base.empty()) base = "https://generativelanguage.googleapis.com";
        req.url = base + "/v1beta/models?pageSize=200";
        if (!api_key.empty()) {
            req.headers.emplace_back("x-goog-api-key", api_key);
        }
    } else if (is_anthropic) {
        std::string base = strip_trailing_slash(pcfg.base_url);
        if (base.empty()) base = "https://api.anthropic.com";
        req.url = base + (base.ends_with("/v1") ? "" : "/v1") + "/models?limit=1000";
        if (!api_key.empty()) req.headers.emplace_back("x-api-key", api_key);
        req.headers.emplace_back("anthropic-version", "2023-06-01");
    } else {
        std::string base = strip_trailing_slash(pcfg.base_url);
        if (base.empty()) base = "https://api.openai.com";
        req.url = base.ends_with("/v1") ? (base + "/models") : (base + "/v1/models");
        if (!api_key.empty()) {
            req.headers.emplace_back("Authorization", "Bearer " + api_key);
        }
    }

    auto resp = http.request(req);
    if (!resp.ok()) return Result<std::vector<std::string>>::Err(resp.error->message);
    if (resp.value->meta.status_code == 404 && !bedrock_fallback_url.empty()) {
        req.url = bedrock_fallback_url;
        if (use_bedrock_sigv4) {
            auto st = sign_aws_sigv4(req, bedrock_creds, bedrock_region, bedrock_service);
            if (!st.ok()) return Result<std::vector<std::string>>::Err(st.error->message);
        }
        resp = http.request(req);
        if (!resp.ok()) return Result<std::vector<std::string>>::Err(resp.error->message);
    }
    if (const int status = resp.value->meta.status_code; status < 200 || status >= 300) {
        RefusedRequest refused;
        refused.provider = provider_name;
        refused.api = api;
        refused.auth = is_copilot   ? ProviderAuthKind::GitHubCopilot
                       : is_bedrock ? ProviderAuthKind::AwsSigV4
                                    : ProviderAuthKind::ApiKey;
        refused.base_url = pcfg.base_url;
        refused.url = req.url;
        refused.key = source;
        refused.has_key = !api_key.empty();
        const std::string body = hide_keys(resp.value->body, req);
        const RequestFailure failure = read_http_failure(status, resp.value->meta.headers, body, unix_now_sec());
        return Result<std::vector<std::string>>::Err(
            provider_error(refused, failure, status, answer_text(status, hide_keys(resp.value->meta.status_text, req), body)));
    }

    yyjson_doc* doc = yyjson_read(resp.value->body.c_str(), resp.value->body.size(), 0);
    if (!doc) return Result<std::vector<std::string>>::Err("Invalid JSON from /models endpoint");
    yyjson_val* root = yyjson_doc_get_root(doc);
    yyjson_val* data = yyjson_obj_get(root, "data");
    if (!yyjson_is_arr(data)) data = yyjson_obj_get(root, "models");

    std::vector<std::string> models;
    if (yyjson_is_arr(data)) {
        size_t i = 0, max = 0;
        yyjson_val* item = nullptr;
        yyjson_arr_foreach(data, i, max, item) {
            if (is_gemini) {
                yyjson_val* methods = yyjson_obj_get(item, "supportedGenerationMethods");
                if (yyjson_is_arr(methods)) {
                    bool supports_gen = false;
                    size_t mi = 0, mmax = 0;
                    yyjson_val* m = nullptr;
                    yyjson_arr_foreach(methods, mi, mmax, m) {
                        if (yyjson_is_str(m) &&
                            std::string_view(yyjson_get_str(m)) == "generateContent") {
                            supports_gen = true;
                            break;
                        }
                    }
                    if (!supports_gen) continue;
                }
            }
            std::string id = json_str(item, "id");
            if (id.empty()) id = json_str(item, "name");
            if (is_gemini && id.starts_with("models/")) {
                id.erase(0, 7);
            }
            if (is_gemini) {
                std::string lid = to_lower(id);
                // Filter out non-chat media/audio/TTS models from the coding model picker.
                if (lid.find("-tts") != std::string::npos ||
                    lid.find("-image") != std::string::npos ||
                    lid.find("nano-banana") != std::string::npos ||
                    lid.find("lyria-") != std::string::npos ||
                    lid.find("transcribe") != std::string::npos ||
                    lid.find("computer-use") != std::string::npos) {
                    continue;
                }
            }
            if (!id.empty()) {
                if (is_copilot) remember_reported_model("copilot", id, auth_read_copilot_model(item));
                if (is_anthropic) remember_reported_model(provider_name, id, auth_read_anthropic_model(id, item));
                if (is_gemini) remember_reported_model(provider_name, id, auth_read_gemini_model(item));
                models.push_back(std::move(id));
            }
        }
    }
    yyjson_doc_free(doc);
    sort_strings(models);
    models.erase(std::unique(models.begin(), models.end()), models.end());
    return Result<std::vector<std::string>>::Ok(std::move(models));
}

}  // namespace proteus
