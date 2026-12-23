#include "net/http_client.hpp"

#include "core/version.hpp"
#include "net/proxy.hpp"

#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"
#include "psa/crypto.h"

#include "miniz.h"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <netdb.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <thread>
#include <unistd.h>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#include <libc/nt/enum/sio.h>
#include <libc/nt/winsock.h>
// The next header describes Cosmopolitan's table of open files. It is C, and C++ has no _Atomic().
#define _Atomic(type) type
#include <libc/intrin/fds.h>
#undef _Atomic
extern "C" struct Fds g_fds;
#endif

extern "C" int mbedtls_hardware_poll(void* /*data*/,
                                     unsigned char* output,
                                     size_t len,
                                     size_t* olen) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = getrandom(output + done, len - done, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            *olen = done;
            return MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
        }
        if (n == 0) {
            *olen = done;
            return MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
        }
        done += static_cast<size_t>(n);
    }
    *olen = done;
    return 0;
}

namespace proteus {

static HostLookup g_net_lookup_for_tests;

void set_host_lookup_for_tests(HostLookup lookup) { g_net_lookup_for_tests = std::move(lookup); }

std::vector<std::string> loopback_addresses(std::string_view host) {
    std::string name = to_lower(host);
    if (name.ends_with('.')) name.pop_back();
    if (name != "localhost" && !name.ends_with(".localhost")) return {};
    return {"127.0.0.1", "::1"};
}

Result<ParsedUrl> parse_url(std::string_view url) {
    ParsedUrl out;
    if (std::any_of(url.begin(), url.end(), [](unsigned char c) { return c < 0x20 || c == 0x7f; })) {
        return Result<ParsedUrl>::Err("Invalid URL (it has control characters)");
    }
    size_t scheme_end = url.find("://");
    if (scheme_end == std::string_view::npos) {
        return Result<ParsedUrl>::Err("Invalid URL (missing scheme): " + std::string(url));
    }
    out.scheme = to_lower(url.substr(0, scheme_end));
    if (out.scheme != "http" && out.scheme != "https") {
        return Result<ParsedUrl>::Err("Unsupported URL scheme: " + out.scheme);
    }

    std::string_view rest = url.substr(scheme_end + 3);
    size_t path_pos = rest.find_first_of("/?");
    std::string_view authority =
        (path_pos == std::string_view::npos) ? rest : rest.substr(0, path_pos);
    if (path_pos == std::string_view::npos) {
        out.target = "/";
    } else if (rest[path_pos] == '?') {
        out.target = "/" + std::string(rest.substr(path_pos));
    } else {
        out.target = std::string(rest.substr(path_pos));
    }

    if (authority.empty()) {
        return Result<ParsedUrl>::Err("Invalid URL (missing host): " + std::string(url));
    }

    // Handle IPv6 [::1]:port or host:port.
    if (authority.front() == '[') {
        size_t close = authority.find(']');
        if (close == std::string_view::npos) {
            return Result<ParsedUrl>::Err("Invalid IPv6 host in URL: " + std::string(url));
        }
        out.host = std::string(authority.substr(1, close - 1));
        if (close + 1 < authority.size() && authority[close + 1] == ':') {
            std::string port_str(authority.substr(close + 2));
            out.port = std::atoi(port_str.c_str());
        } else {
            out.port = (out.scheme == "https") ? 443 : 80;
        }
    } else {
        size_t colon = authority.rfind(':');
        if (colon != std::string_view::npos) {
            out.host = std::string(authority.substr(0, colon));
            std::string port_str(authority.substr(colon + 1));
            out.port = std::atoi(port_str.c_str());
        } else {
            out.host = std::string(authority);
            out.port = (out.scheme == "https") ? 443 : 80;
        }
    }

    if (out.host.empty() || out.port <= 0 || out.port > 65535) {
        return Result<ParsedUrl>::Err("Invalid host or port in URL: " + std::string(url));
    }
    return Result<ParsedUrl>::Ok(std::move(out));
}

// --- SseParser ---

bool SseParser::feed(std::string_view chunk) {
    if (aborted_) return false;
    for (char c : chunk) {
        if (c == '\n') {
            if (!line_buf_.empty() && line_buf_.back() == '\r') {
                line_buf_.pop_back();
            }
            if (!process_line(line_buf_)) {
                aborted_ = true;
                return false;
            }
            line_buf_.clear();
        } else if (line_buf_.size() + cur_data_.size() >= most_bytes_) {
            aborted_ = too_long_ = true;
            return false;
        } else {
            line_buf_.push_back(c);
        }
    }
    return true;
}

bool SseParser::finish() {
    if (aborted_) return false;
    if (!line_buf_.empty()) {
        if (line_buf_.back() == '\r') line_buf_.pop_back();
        if (!process_line(line_buf_)) {
            aborted_ = true;
            return false;
        }
        line_buf_.clear();
    }
    if (has_data_ || !cur_event_.empty()) {
        return dispatch();
    }
    return true;
}

bool SseParser::process_line(std::string_view line) {
    if (line.empty()) {
        return dispatch();
    }
    if (line[0] == ':') {
        return true;  // SSE comment / keep-alive
    }
    size_t colon = line.find(':');
    std::string_view field;
    std::string_view val;
    if (colon == std::string_view::npos) {
        field = line;
        val = "";
    } else {
        field = line.substr(0, colon);
        val = line.substr(colon + 1);
        if (!val.empty() && val[0] == ' ') val.remove_prefix(1);
    }

    if (field == "event") {
        cur_event_ = std::string(val);
    } else if (field == "data") {
        if (has_data_) cur_data_.push_back('\n');
        cur_data_.append(val);
        has_data_ = true;
    } else if (field == "id") {
        cur_id_ = std::string(val);
    } else if (field == "retry" && !val.empty() && val.find_first_not_of("0123456789") == std::string_view::npos) {
        retry_ms_ = val.size() > 9 ? INT32_MAX : std::atoi(std::string(val).c_str());
    }
    return true;
}

bool SseParser::dispatch() {
    if (!has_data_ && cur_event_.empty()) return true;
    SseEvent ev;
    ev.event = std::move(cur_event_);
    ev.data = std::move(cur_data_);
    ev.id = cur_id_;
    cur_event_.clear();
    cur_data_.clear();
    has_data_ = false;
    if (cb_) {
        return cb_(ev);
    }
    return true;
}

std::string HttpResponseMeta::get_header(std::string_view name) const {
    auto it = headers.find(to_lower(name));
    if (it == headers.end()) return "";
    return it->second;
}

// --- Chunked Transfer-Encoding Incremental Decoder ---

namespace {

class ChunkedDecoder {
public:
    enum class State { SizeLine, Data, DataCrlf, FinalTrailer, Done, Error };

    bool feed(std::string_view in, const std::function<bool(std::string_view)>& on_data) {
        size_t i = 0;
        while (i < in.size() && state_ != State::Done && state_ != State::Error) {
            switch (state_) {
                case State::SizeLine: {
                    char c = in[i++];
                    if (c == '\n') {
                        if (!line_.empty() && line_.back() == '\r') line_.pop_back();
                        size_t semi = line_.find(';');
                        if (semi != std::string::npos) line_.resize(semi);
                        std::string trimmed = trim(line_);
                        line_.clear();
                        if (trimmed.empty()) {
                            state_ = State::Error;
                            return false;
                        }
                        char* endp = nullptr;
                        unsigned long long sz = std::strtoull(trimmed.c_str(), &endp, 16);
                        if (endp == trimmed.c_str() || *endp != '\0') {
                            state_ = State::Error;
                            return false;
                        }
                        remaining_ = static_cast<size_t>(sz);
                        if (remaining_ == 0) {
                            line_.clear();
                            state_ = State::FinalTrailer;
                        } else {
                            state_ = State::Data;
                        }
                    } else {
                        line_.push_back(c);
                    }
                    break;
                }
                case State::Data: {
                    size_t avail = in.size() - i;
                    size_t take = (avail < remaining_) ? avail : remaining_;
                    if (take > 0) {
                        i += take;
                        remaining_ -= take;
                        if (!drain_only_ && on_data && !on_data(in.substr(i - take, take))) {
                            aborted_ = true;
                            if (!continue_drain_on_abort_) {
                                return false;
                            }
                            drain_only_ = true;
                        }
                    }
                    if (remaining_ == 0) {
                        crlf_seen_ = 0;
                        state_ = State::DataCrlf;
                    }
                    break;
                }
                case State::DataCrlf: {
                    char c = in[i++];
                    if (c == '\n') {
                        state_ = State::SizeLine;
                    } else if (c == '\r' && crlf_seen_ == 0) {
                        crlf_seen_ = 1;
                    } else {
                        state_ = State::Error;
                        return false;
                    }
                    break;
                }
                case State::FinalTrailer: {
                    char c = in[i++];
                    if (c == '\n') {
                        if (!line_.empty() && line_.back() == '\r') line_.pop_back();
                        if (line_.empty()) {
                            state_ = State::Done;
                        } else {
                            line_.clear();  // Ignore optional trailer headers
                        }
                    } else {
                        line_.push_back(c);
                    }
                    break;
                }
                case State::Done:
                case State::Error:
                    break;
            }
        }
        leftover_ = (i < in.size()) ? (in.size() - i) : 0;
        return state_ != State::Error;
    }

    bool done() const { return state_ == State::Done; }
    // Whether all data has arrived. Some servers leave out the empty line that ends the message.
    bool has_all_data() const { return state_ == State::Done || state_ == State::FinalTrailer; }
    bool error() const { return state_ == State::Error; }
    bool aborted() const { return aborted_; }
    size_t leftover() const { return leftover_; }
    void set_continue_drain_on_abort(bool v) { continue_drain_on_abort_ = v; }

private:
    State state_ = State::SizeLine;
    std::string line_;
    size_t remaining_ = 0;
    int crlf_seen_ = 0;
    bool aborted_ = false;
    bool drain_only_ = false;
    bool continue_drain_on_abort_ = false;
    size_t leftover_ = 0;
};

// --- Transport Abstraction (Raw TCP or Mbed TLS) ---

static int64_t monotonic_now_ms() {
    auto now = std::chrono::steady_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

static std::string net_no_answer(int timeout_ms) {
    return "no answer within " +
           (timeout_ms % 1000 == 0 ? std::to_string(timeout_ms / 1000) + " s" : std::to_string(timeout_ms) + " ms");
}

// The server as it stands in a URL: "example.com:8443", or "[::1]:8080".
static std::string net_authority(const ParsedUrl& u, bool always_with_port) {
    const std::string host = u.host.find(':') == std::string::npos ? u.host : "[" + u.host + "]";
    const bool with_port = always_with_port || u.port != (u.scheme == "https" ? 443 : 80);
    return with_port ? host + ":" + std::to_string(u.port) : host;
}

static void apply_socket_timeouts(int fd, int timeout_ms) {
    struct timeval tv {};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static bool is_socket_alive_idle(int fd) {
    if (fd < 0) return false;
    struct pollfd pfd {};
    pfd.fd = fd;
    pfd.events = POLLIN | POLLERR | POLLHUP;
    int rc = poll(&pfd, 1, 0);
    if (rc < 0) return false;
    if (rc == 0) return true;  // Nothing queued, not closed -> healthy idle socket
    if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) return false;
    if (pfd.revents & POLLIN) {
        // Peer sent FIN (recv == 0) or unsolicited bytes/TLS close_notify -> discard!
        char b = 0;
        ssize_t n = recv(fd, &b, 1, MSG_PEEK | MSG_DONTWAIT);
        if (n <= 0) return false;
        // Unexpected buffered bytes on an idle keep-alive socket (e.g. TLS alert): don't reuse.
        return false;
    }
    return true;
}

struct HttpBioCtx {
    int fd = -1;
    int timeout_ms = 60000;
    const std::function<bool()>* should_cancel = nullptr;
    bool cancelled = false;
};

// Waits for `events` on `fd` up to `timeout_ms`, waking every 25 ms when `should_cancel` is set.
// Returns: 1 = ready, 0 = timed out, -1 = poll error, -2 = cancelled by caller.
static int http_wait_socket_cancelable(int fd,
                                       short events,
                                       int timeout_ms,
                                       const std::function<bool()>* should_cancel,
                                       bool& cancelled) {
    if (should_cancel && *should_cancel && (*should_cancel)()) {
        cancelled = true;
        return -2;
    }
    int eff_timeout = (timeout_ms > 0) ? timeout_ms : 60000;
    int64_t deadline = monotonic_now_ms() + eff_timeout;
    const bool has_cancel = (should_cancel && *should_cancel);
    while (true) {
        if (has_cancel && (*should_cancel)()) {
            cancelled = true;
            return -2;
        }
        int64_t rem = deadline - monotonic_now_ms();
        if (rem <= 0) return 0;
        int slice = has_cancel ? static_cast<int>(rem > 25 ? 25 : rem)
                               : static_cast<int>(rem > 30000 ? 30000 : rem);
        struct pollfd pfd {};
        pfd.fd = fd;
        pfd.events = events;
        int rc = poll(&pfd, 1, slice);
        if (rc > 0) return 1;
        if (rc < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
    }
}

// True for the errno values that mean the peer dropped the connection.
static bool http_peer_dropped(int err) {
    return err == ECONNRESET || err == ECONNABORTED || err == EPIPE;
}

// On Windows, send() waits up to the send timeout of the socket, whatever the socket or a flag says.
static bool net_send_always_waits() {
#ifdef __COSMOPOLITAN__
    return IsWindows();
#else
    return false;
#endif
}

// Sends what there is room for, without waiting for more room. That is a setting of the socket for this moment,
// because macOS heeds MSG_DONTWAIT only when it receives.
static ssize_t net_send_now(int fd, const void* data, size_t len) {
    int flags = 0;
#ifdef MSG_NOSIGNAL
    flags |= MSG_NOSIGNAL;
#endif
    if (net_send_always_waits()) return send(fd, data, len, flags);
    const int mode = fcntl(fd, F_GETFL, 0);
    (void)fcntl(fd, F_SETFL, mode | O_NONBLOCK);
    const ssize_t n = send(fd, data, len, flags);
    const int error = errno;
    (void)fcntl(fd, F_SETFL, mode);
    errno = error;
    return n;
}

// Sends a part of the data, once the peer takes more. Returns the number of bytes, or an error of mbedTLS:
// MBEDTLS_ERR_SSL_TIMEOUT if the peer took nothing for `timeout_ms`.
static int http_send_some(HttpBioCtx& bc, const void* data, size_t len) {
    const int64_t deadline = monotonic_now_ms() + bc.timeout_ms;
    while (true) {
        const int64_t left_ms = std::max<int64_t>(1, deadline - monotonic_now_ms());
        const int w = http_wait_socket_cancelable(bc.fd, POLLOUT, static_cast<int>(left_ms), bc.should_cancel, bc.cancelled);
        if (w == 0) return MBEDTLS_ERR_SSL_TIMEOUT;
        if (w < 0) return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
        // Only a small part, because there is room for that when the socket is ready.
        const ssize_t n = net_send_now(bc.fd, data, std::min<size_t>(len, 16384));
        if (n >= 0) return static_cast<int>(n);
        if (errno == EINTR) continue;
        if (errno != EAGAIN && errno != EWOULDBLOCK) return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
        // After waiting in send(), it's unknown how much was sent, so that ends the connection.
        if (net_send_always_waits() || monotonic_now_ms() >= deadline) return MBEDTLS_ERR_SSL_TIMEOUT;
        (void)poll(nullptr, 0, 1);
    }
}

static int bio_send(void* ctx, const unsigned char* buf, size_t len) {
    return http_send_some(*static_cast<HttpBioCtx*>(ctx), buf, len);
}

static int bio_recv(void* ctx, unsigned char* buf, size_t len) {
    auto* bc = static_cast<HttpBioCtx*>(ctx);
    if (bc->should_cancel && *bc->should_cancel) {
        int w = http_wait_socket_cancelable(bc->fd, POLLIN, bc->timeout_ms,
                                            bc->should_cancel, bc->cancelled);
        if (w == -2) return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
        if (w == 0) return MBEDTLS_ERR_SSL_TIMEOUT;
        if (w < 0) return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    ssize_t n = recv(bc->fd, buf, len, 0);
    if (n < 0) {
        if (errno == EINTR) return MBEDTLS_ERR_SSL_WANT_READ;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return MBEDTLS_ERR_SSL_TIMEOUT;
        if (http_peer_dropped(errno)) return MBEDTLS_ERR_SSL_CONN_EOF;
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    return static_cast<int>(n);
}

static std::string mbedtls_err_str(int err) {
    const char* desc = "TLS error";
    switch (err) {
        case MBEDTLS_ERR_X509_CERT_VERIFY_FAILED: desc = "certificate verification failed"; break;
        case MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY:   desc = "peer closed TLS connection"; break;
        case MBEDTLS_ERR_SSL_TIMEOUT:             desc = "TLS timeout"; break;
        case MBEDTLS_ERR_SSL_CONN_EOF:            desc = "unexpected EOF"; break;
        case MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE: desc = "fatal TLS alert from peer"; break;
        case MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE:   desc = "TLS handshake failure"; break;
        case MBEDTLS_ERR_SSL_BAD_CERTIFICATE:     desc = "bad certificate"; break;
        default: break;
    }
    char out[96];
    std::snprintf(out, sizeof(out), "%s (-0x%04X)", desc, static_cast<unsigned>(-err));
    return std::string(out);
}

// Pre-parsed root CA bundle shared read-only across handshakes (avoids re-parsing ~140 PEM certs/req).
struct ParsedCaBundle {
    mbedtls_x509_crt chain;
    bool valid = false;
    std::string parse_err;

    ParsedCaBundle() { mbedtls_x509_crt_init(&chain); }
    ~ParsedCaBundle() { mbedtls_x509_crt_free(&chain); }

    ParsedCaBundle(const ParsedCaBundle&) = delete;
    ParsedCaBundle& operator=(const ParsedCaBundle&) = delete;
};

// Cached TLS session ticket per host:port for fast 1-RTT session resumption.
struct SavedTlsSession {
    mbedtls_ssl_session sess;
    int64_t saved_ms = 0;

    SavedTlsSession() { mbedtls_ssl_session_init(&sess); }
    ~SavedTlsSession() { mbedtls_ssl_session_free(&sess); }

    SavedTlsSession(const SavedTlsSession&) = delete;
    SavedTlsSession& operator=(const SavedTlsSession&) = delete;
};

struct TlsSession {
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    std::shared_ptr<ParsedCaBundle> ca_ref;
    std::function<void(std::shared_ptr<SavedTlsSession>)> on_session_ticket;
    HttpBioCtx bio_ctx;
    bool active = false;

    TlsSession() {
        mbedtls_entropy_init(&entropy);
        mbedtls_ctr_drbg_init(&drbg);
        mbedtls_ssl_init(&ssl);
        mbedtls_ssl_config_init(&conf);
    }

    ~TlsSession() {
        if (active && !bio_ctx.cancelled) {
            // Avoid dangling cancel callback during destructor teardown.
            bio_ctx.should_cancel = nullptr;
            bio_ctx.timeout_ms = 1;  // a peer that takes no more data doesn't hear of the end
            mbedtls_ssl_close_notify(&ssl);
        }
        mbedtls_ssl_free(&ssl);
        mbedtls_ssl_config_free(&conf);
        mbedtls_ctr_drbg_free(&drbg);
        mbedtls_entropy_free(&entropy);
    }

    void capture_session() {
        if (!on_session_ticket) return;
        auto saved = std::make_shared<SavedTlsSession>();
        if (mbedtls_ssl_get_session(&ssl, &saved->sess) == 0) {
            saved->saved_ms = monotonic_now_ms();
            on_session_ticket(std::move(saved));
        }
    }

    Status handshake(int sock_fd,
                     const std::string& host,
                     std::shared_ptr<ParsedCaBundle> ca_bundle,
                     const std::shared_ptr<SavedTlsSession>& resume_session,
                     bool insecure_skip_verify,
                     int timeout_ms,
                     const std::function<bool()>* should_cancel) {
        static std::once_flag psa_once;
        static psa_status_t psa_rc = PSA_SUCCESS;
        std::call_once(psa_once, []() { psa_rc = psa_crypto_init(); });
        if (psa_rc != PSA_SUCCESS) {
            return Status::Err("psa_crypto_init failed: " + std::to_string(static_cast<int>(psa_rc)));
        }

        bio_ctx.fd = sock_fd;
        bio_ctx.timeout_ms = timeout_ms;
        bio_ctx.should_cancel = should_cancel;
        bio_ctx.cancelled = false;
        ca_ref = std::move(ca_bundle);

        const char* pers = "proteus_tls_client";
        int ret = mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy,
                                        reinterpret_cast<const unsigned char*>(pers),
                                        std::strlen(pers));
        if (ret != 0) {
            return Status::Err("mbedtls_ctr_drbg_seed failed: " + mbedtls_err_str(ret));
        }

        if (!insecure_skip_verify) {
            if (!ca_ref || !ca_ref->valid) {
                return Status::Err((ca_ref && !ca_ref->parse_err.empty())
                                       ? ca_ref->parse_err
                                       : "No CA bundle loaded for HTTPS verification");
            }
        }

        ret = mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                          MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
        if (ret != 0) {
            return Status::Err("mbedtls_ssl_config_defaults failed: " + mbedtls_err_str(ret));
        }

        mbedtls_ssl_conf_authmode(&conf, insecure_skip_verify ? MBEDTLS_SSL_VERIFY_NONE
                                                              : MBEDTLS_SSL_VERIFY_REQUIRED);
        if (!insecure_skip_verify && ca_ref) {
            mbedtls_ssl_conf_ca_chain(&conf, &ca_ref->chain, nullptr);
        }
        mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
#if defined(MBEDTLS_SSL_SESSION_TICKETS)
        mbedtls_ssl_conf_session_tickets(&conf, MBEDTLS_SSL_SESSION_TICKETS_ENABLED);
#if defined(MBEDTLS_SSL_PROTO_TLS1_3)
        mbedtls_ssl_conf_tls13_enable_signal_new_session_tickets(
            &conf, MBEDTLS_SSL_TLS1_3_SIGNAL_NEW_SESSION_TICKETS_ENABLED);
#endif
#endif

        ret = mbedtls_ssl_setup(&ssl, &conf);
        if (ret != 0) {
            return Status::Err("mbedtls_ssl_setup failed: " + mbedtls_err_str(ret));
        }

        ret = mbedtls_ssl_set_hostname(&ssl, host.c_str());
        if (ret != 0) {
            return Status::Err("mbedtls_ssl_set_hostname failed: " + mbedtls_err_str(ret));
        }

        if (resume_session) {
            // Best-effort resumption; ignore errors and fall back to full handshake.
            (void)mbedtls_ssl_set_session(&ssl, &resume_session->sess);
        }

        mbedtls_ssl_set_bio(&ssl, &bio_ctx, bio_send, bio_recv, nullptr);

        while ((ret = mbedtls_ssl_handshake(&ssl)) != 0) {
            if (bio_ctx.cancelled || (should_cancel && *should_cancel && (*should_cancel)())) {
                bio_ctx.cancelled = true;
                return Status::Err("Cancelled by user", -2);
            }
            if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
                uint32_t flags = mbedtls_ssl_get_verify_result(&ssl);
                std::string extra;
                if (flags != 0 && flags != 0xFFFFFFFFu) {
                    char vbuf[256];
                    mbedtls_x509_crt_verify_info(vbuf, sizeof(vbuf), " ", flags);
                    extra = " (" + trim(vbuf) + ")";
                    if ((flags & MBEDTLS_X509_BADCERT_NOT_TRUSTED) != 0) {
                        extra += ". If a proxy replaces certificates, set SSL_CERT_FILE to a file with the certificate of the proxy";
                    }
                }
                return Status::Err("TLS handshake failed: " +
                                       (ret == MBEDTLS_ERR_SSL_TIMEOUT ? net_no_answer(timeout_ms) : mbedtls_err_str(ret) + extra),
                                   ret == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED ? kErrLasting : -1);
            }
        }

        active = true;
        capture_session();
        return Status::Ok();
    }
};

struct PooledConn {
    std::string scheme;
    std::string host;
    int port = 443;
    bool insecure = false;
    int fd = -1;
    std::unique_ptr<TlsSession> tls;
    int64_t last_used_ms = 0;

    ~PooledConn() {
        // Close TLS before closing socket fd so close_notify can flush cleanly.
        tls.reset();
        if (fd >= 0) {
            close(fd);
            fd = -1;
        }
    }
};

struct NetAddress {
    struct sockaddr_storage data {};
    socklen_t size = 0;
};

// Adds the addresses of a host. Returns 0 or an error of getaddrinfo().
static int net_add_addresses(const std::string& host, int port, int flags, std::vector<NetAddress>& out) {
    struct addrinfo hints {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = flags;
    struct addrinfo* list = nullptr;
    if (const int error = getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &list); error != 0) return error;
    for (const struct addrinfo* a = list; a != nullptr; a = a->ai_next) {
        NetAddress address;
        address.size = std::min<socklen_t>(a->ai_addrlen, sizeof(address.data));
        std::memcpy(&address.data, a->ai_addr, address.size);
        out.push_back(address);
    }
    freeaddrinfo(list);
    return 0;
}

// Puts IPv6 and IPv4 addresses in turns. Where one of the two doesn't work, the other then comes early.
static std::vector<NetAddress> net_alternate(const std::vector<NetAddress>& addresses) {
    std::vector<NetAddress> kinds[2], out;
    for (const NetAddress& a : addresses) kinds[a.data.ss_family != addresses[0].data.ss_family].push_back(a);
    for (size_t i = 0; i < addresses.size(); ++i) {
        for (const auto& kind : kinds) {
            if (i < kind.size()) out.push_back(kind[i]);
        }
    }
    return out;
}

// A name lookup. Nothing can interrupt the one of the system, so it has a thread of its own, which goes on
// when nobody waits for it any more.
struct NetLookup {
    std::mutex mu;
    std::condition_variable changed;
    bool done = false;
    int error = 0;
    std::vector<NetAddress> addresses;

    static std::shared_ptr<NetLookup> start(const std::string& host, int port) {
        auto lookup = std::make_shared<NetLookup>();
        std::thread([lookup, host, port, for_tests = g_net_lookup_for_tests] {
            std::vector<NetAddress> found;
            int error = EAI_NONAME;
            if (for_tests) {
                for (const std::string& a : for_tests(host)) error = net_add_addresses(a, port, AI_NUMERICHOST, found);
            } else {
                error = net_add_addresses(host, port, 0, found);
            }
            std::lock_guard<std::mutex> lk(lookup->mu);
            lookup->addresses = std::move(found);
            lookup->error = error;
            lookup->done = true;
            lookup->changed.notify_all();
        }).detach();
        return lookup;
    }
};

static bool net_is_this_computer(const NetAddress& a) {
    if (a.data.ss_family == AF_INET) {
        return ntohl(reinterpret_cast<const struct sockaddr_in&>(a.data).sin_addr.s_addr) >> 24 == 127;
    }
    return a.data.ss_family == AF_INET6 &&
           std::memcmp(&reinterpret_cast<const struct sockaddr_in6&>(a.data).sin6_addr, &in6addr_loopback, sizeof(in6addr_loopback)) == 0;
}

// If nobody listens at an address, Windows tries it three times, which takes two seconds. On this computer that is
// of no use, so this turns it off for a socket. Versions before Windows 10 1709 don't know the setting.
static void net_refuse_at_once([[maybe_unused]] int fd) {
#ifdef __COSMOPOLITAN__
    if (!IsWindows()) return;
    const struct {
        uint16_t rtt = 0xFFFF;           // TCP_INITIAL_RTO_UNSPECIFIED_RTT
        uint8_t retransmissions = 0xFE;  // TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS
    } setting;
    char none = 0;
    uint32_t size = 0;
    (void)WSAIoctl(static_cast<uint64_t>(g_fds.p[fd].handle), kNtSioTcpInitialRto, &setting, sizeof(setting), &none, 0,
                   &size, nullptr, nullptr);
#endif
}

// Connects to the first address of the host that answers. `timeout_ms` is for the name lookup and all addresses
// together.
static Result<int> connect_tcp(const std::string& host,
                               int port,
                               int timeout_ms,
                               const std::function<bool()>* should_cancel,
                               bool& cancelled) {
    const bool has_cancel = should_cancel && *should_cancel;
    auto is_cancelled = [&] { return cancelled = cancelled || (has_cancel && (*should_cancel)()); };
    if (is_cancelled()) return Result<int>::Err("Cancelled by user", -2);
    const int64_t deadline = monotonic_now_ms() + timeout_ms;

    std::vector<NetAddress> addresses;
    const std::vector<std::string> loopback = loopback_addresses(host);
    for (const std::string& name : loopback.empty() ? std::vector<std::string>{host} : loopback) {
        (void)net_add_addresses(name, port, AI_NUMERICHOST, addresses);
    }
    if (addresses.empty()) {  // a name
        const auto lookup = NetLookup::start(host, port);
        std::unique_lock<std::mutex> lk(lookup->mu);
        while (!lookup->done) {
            if (is_cancelled()) return Result<int>::Err("Cancelled by user", -2);
            const int64_t left_ms = deadline - monotonic_now_ms();
            if (left_ms <= 0) return Result<int>::Err("DNS lookup failed for " + host + ": " + net_no_answer(timeout_ms));
            lookup->changed.wait_for(lk, std::chrono::milliseconds(has_cancel ? std::min<int64_t>(left_ms, 25) : left_ms));
        }
        if (lookup->addresses.empty()) {
            return Result<int>::Err("DNS lookup failed for " + host + ": " + gai_strerror(lookup->error));
        }
        addresses = net_alternate(lookup->addresses);
    }

    // An address that doesn't answer soon gets company from the next one, and the first to answer wins. On this
    // computer that is sooner still, for versions of Windows that take their time to refuse.
    const bool local = std::all_of(addresses.begin(), addresses.end(), net_is_this_computer);
    const int64_t head_start_ms = local ? 100 : 250;
    struct Attempt {
        int fd;
        int flags;
    };
    std::vector<Attempt> attempts;
    size_t next = 0;
    int64_t next_at = 0;
    int last_err = 0;
    bool refused = false;
    auto failed = [&](int fd, int error) {
        last_err = error;
        refused = refused || error == ECONNREFUSED;
        close(fd);
    };
    bool timed_out = false;
    int connected = -1;
    while (connected < 0 && !is_cancelled()) {
        const int64_t now = monotonic_now_ms();
        timed_out = now >= deadline;
        if (timed_out) break;
        if (next < addresses.size() && (attempts.empty() || now >= next_at)) {
            const NetAddress& a = addresses[next++];
            next_at = now + head_start_ms;
            const int fd = socket(a.data.ss_family, SOCK_STREAM, IPPROTO_TCP);
            if (fd < 0) {
                last_err = errno;
                continue;
            }
            const int one = 1;
            (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            const int flags = fcntl(fd, F_GETFL, 0);
            (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
            if (local) net_refuse_at_once(fd);
            if (connect(fd, reinterpret_cast<const struct sockaddr*>(&a.data), a.size) == 0 || errno == EINPROGRESS ||
                errno == EWOULDBLOCK || errno == EAGAIN || errno == EINTR) {
                attempts.push_back({fd, flags});
            } else {
                failed(fd, errno);
            }
            continue;
        }
        if (attempts.empty()) break;  // all have failed

        std::vector<struct pollfd> waiting;
        for (const Attempt& attempt : attempts) waiting.push_back({attempt.fd, POLLOUT, 0});
        const int64_t until = next < addresses.size() ? std::min(next_at, deadline) : deadline;
        const int64_t wait_ms = std::clamp<int64_t>(until - now, 0, has_cancel ? 25 : 30000);
        if (poll(waiting.data(), waiting.size(), static_cast<int>(wait_ms)) <= 0) continue;
        std::vector<Attempt> still_waiting;
        for (size_t i = 0; i < attempts.size(); ++i) {
            if (waiting[i].revents == 0 || connected >= 0) {
                still_waiting.push_back(attempts[i]);
                continue;
            }
            int error = 0;
            socklen_t size = sizeof(error);
            if (getsockopt(attempts[i].fd, SOL_SOCKET, SO_ERROR, &error, &size) != 0) error = errno;
            if (error == 0) {
                connected = attempts[i].fd;
                (void)fcntl(connected, F_SETFL, attempts[i].flags);
            } else {
                failed(attempts[i].fd, error);
            }
        }
        attempts = std::move(still_waiting);
    }
    for (const Attempt& attempt : attempts) close(attempt.fd);

    if (cancelled) {
        if (connected >= 0) close(connected);
        return Result<int>::Err("Cancelled by user", -2);
    }
    if (connected < 0 && local && refused && !timed_out) {
        return Result<int>::Err("No server is running at " + host + ":" + std::to_string(port) +
                                " (connection refused). Start it, or check the address", kErrNotRunning);
    }
    if (connected < 0) {
        return Result<int>::Err("TCP connect failed to " + host + ":" + std::to_string(port) + " (" +
                                (timed_out ? net_no_answer(timeout_ms) : std::string(std::strerror(last_err))) + ")");
    }
    return Result<int>::Ok(connected);
}

static bool write_all(int fd,
                      TlsSession* tls,
                      const char* data,
                      size_t len,
                      int timeout_ms,
                      const std::function<bool()>* should_cancel,
                      bool& cancelled,
                      bool& timed_out,
                      std::string& err_out) {
    HttpBioCtx plain;
    plain.fd = fd;
    plain.timeout_ms = timeout_ms;
    plain.should_cancel = should_cancel;
    while (len > 0) {
        const int n = tls ? mbedtls_ssl_write(&tls->ssl, reinterpret_cast<const unsigned char*>(data), len)
                          : http_send_some(plain, data, len);
        if (n > 0) {
            data += n;
            len -= static_cast<size_t>(n);
            continue;
        }
        if (tls && (n == MBEDTLS_ERR_SSL_WANT_WRITE || n == MBEDTLS_ERR_SSL_WANT_READ)) continue;
        cancelled = tls ? tls->bio_ctx.cancelled : plain.cancelled;
        timed_out = n == MBEDTLS_ERR_SSL_TIMEOUT;
        err_out = cancelled   ? "Cancelled by user"
                  : timed_out ? "Socket write timed out"
                  : tls       ? "TLS write failed: " + mbedtls_err_str(n)
                              : std::string("Socket write failed: ") + std::strerror(errno);
        return false;
    }
    return true;
}

// What read_some() returns when it has no data.
constexpr ssize_t kHttpReadClosed = 0;    // the peer closed the connection
constexpr ssize_t kHttpReadError = -1;    // timeout, cancellation or another failure
constexpr ssize_t kHttpReadDropped = -2;  // the peer dropped the connection

static ssize_t read_some(int fd,
                         TlsSession* tls,
                         char* buf,
                         size_t cap,
                         int timeout_ms,
                         const std::function<bool()>* should_cancel,
                         bool& cancelled,
                         std::string& err_out) {
    while (true) {
        if (should_cancel && *should_cancel && (*should_cancel)()) {
            cancelled = true;
            if (tls) tls->bio_ctx.cancelled = true;
            err_out = "Cancelled by user";
            return kHttpReadError;
        }
        if (tls) {
            int n = mbedtls_ssl_read(&tls->ssl, reinterpret_cast<unsigned char*>(buf), cap);
            if (n > 0) return n;
            if (tls->bio_ctx.cancelled) {
                cancelled = true;
                err_out = "Cancelled by user";
                return kHttpReadError;
            }
#if defined(MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET)
            if (n == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
                tls->capture_session();
                continue;
            }
#endif
            if (n == 0 || n == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) return kHttpReadClosed;
            if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
            err_out = "TLS read failed: " + mbedtls_err_str(n);
            return n == MBEDTLS_ERR_SSL_CONN_EOF ? kHttpReadDropped : kHttpReadError;
        } else {
            if (should_cancel && *should_cancel) {
                int w = http_wait_socket_cancelable(fd, POLLIN, timeout_ms,
                                                    should_cancel, cancelled);
                if (w == -2) {
                    err_out = "Cancelled by user";
                    return kHttpReadError;
                }
                if (w == 0) {
                    err_out = "Socket read timed out";
                    return kHttpReadError;
                }
                if (w < 0) {
                    err_out = std::string("Socket poll failed: ") + std::strerror(errno);
                    return kHttpReadError;
                }
            }
            ssize_t n = recv(fd, buf, cap, 0);
            if (n >= 0) return n;
            if (errno == EINTR) continue;
            const int err = errno;
            if (err == EAGAIN || err == EWOULDBLOCK) {
                err_out = "Socket read timed out";
                return kHttpReadError;
            }
            err_out = std::string("Socket read failed: ") + std::strerror(err);
            return http_peer_dropped(err) ? kHttpReadDropped : kHttpReadError;
        }
    }
}

static Result<HttpResponseMeta> parse_response_headers(std::string_view header_block) {
    HttpResponseMeta meta;
    size_t pos = 0;
    bool first = true;
    while (pos < header_block.size()) {
        size_t nl = header_block.find('\n', pos);
        std::string_view line = (nl == std::string_view::npos)
                                    ? header_block.substr(pos)
                                    : header_block.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        pos = (nl == std::string_view::npos) ? header_block.size() : nl + 1;

        if (first) {
            first = false;
            // Example: HTTP/1.1 200 OK
            size_t sp1 = line.find(' ');
            if (sp1 == std::string_view::npos) {
                return Result<HttpResponseMeta>::Err("Malformed HTTP status line: " +
                                                     std::string(line));
            }
            size_t sp2 = line.find(' ', sp1 + 1);
            std::string code_str =
                (sp2 == std::string_view::npos)
                    ? std::string(line.substr(sp1 + 1))
                    : std::string(line.substr(sp1 + 1, sp2 - sp1 - 1));
            meta.status_code = std::atoi(code_str.c_str());
            if (sp2 != std::string_view::npos) {
                meta.status_text = std::string(line.substr(sp2 + 1));
            }
        } else if (!line.empty()) {
            size_t colon = line.find(':');
            if (colon != std::string_view::npos) {
                std::string key = to_lower(trim(line.substr(0, colon)));
                std::string val = trim(line.substr(colon + 1));
                auto it = meta.headers.find(key);
                if (it != meta.headers.end()) {
                    it->second += ", " + val;
                } else {
                    meta.headers.emplace(std::move(key), std::move(val));
                }
            }
        }
    }
    return Result<HttpResponseMeta>::Ok(std::move(meta));
}

// How long a proxy may take to answer. It has to reach the server in that time.
constexpr int kNetProxyAnswerMs = 30000;

static std::string net_user_agent() { return std::string("User-Agent: proteus/") + kVersion + "\r\n"; }

static Status net_proxy_wants_login(const HttpProxy& proxy, const HttpResponseMeta& answer) {
    const std::string kinds = to_lower(answer.get_header("proxy-authenticate"));
    std::string what;
    if (!kinds.empty() && kinds.find("basic") == std::string::npos) {
        what = " wants a kind of login that Proteus doesn't support (HTTP 407). Proteus supports Basic";
    } else if (proxy.login.empty()) {
        what = " wants a login (HTTP 407). Set " + proxy.variable + " to http://user:password@" + proxy.address();
    } else {
        what = " doesn't accept the login (HTTP 407)";
    }
    return Status::Err("The proxy " + proxy.name() + what, kErrLasting);
}

// Asks a proxy for a connection to a server. If that works, the socket leads there from then on.
static Status net_open_tunnel(int fd,
                              const HttpProxy& proxy,
                              const ParsedUrl& u,
                              int timeout_ms,
                              const std::function<bool()>* should_cancel,
                              bool& cancelled) {
    const std::string server = net_authority(u, true);
    const std::string name = "The proxy " + proxy.name();
    std::string wire = "CONNECT " + server + " HTTP/1.1\r\nHost: " + server + "\r\n" + net_user_agent();
    if (!proxy.login.empty()) wire += "Proxy-Authorization: " + proxy.login + "\r\n";
    wire += "\r\n";

    const int64_t deadline = monotonic_now_ms() + timeout_ms;
    bool timed_out = false;
    std::string error;
    if (!write_all(fd, nullptr, wire.data(), wire.size(), timeout_ms, should_cancel, cancelled, timed_out, error)) {
        return cancelled ? Status::Err(error, -2) : Status::Err(name + " can't be reached: " + error);
    }
    std::string answer;
    size_t end = std::string::npos;
    while ((end = answer.find("\r\n\r\n")) == std::string::npos) {
        const int64_t left_ms = std::max<int64_t>(1, deadline - monotonic_now_ms());
        const int ready = http_wait_socket_cancelable(fd, POLLIN, static_cast<int>(left_ms), should_cancel, cancelled);
        if (cancelled) return Status::Err("Cancelled by user", -2);
        if (ready == 0) return Status::Err(name + " has no connection to " + server + " (" + net_no_answer(timeout_ms) + ")");
        char buf[4096];
        const ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0 && answer.empty()) return Status::Err(name + " closed the connection without an answer");
        if (n > 0) answer.append(buf, static_cast<size_t>(n));
        constexpr std::string_view kStart = "HTTP/1.";
        if (n <= 0 || answer.size() > 65536 || answer.substr(0, kStart.size()) != kStart.substr(0, answer.size())) {
            return Status::Err(name + " doesn't answer like an HTTP proxy", kErrLasting);
        }
    }
    const auto head = parse_response_headers(std::string_view(answer).substr(0, end));
    const int status = head.ok() ? head.value->status_code : 0;
    if (status >= 200 && status < 300) return Status::Ok();
    if (status == 407) return net_proxy_wants_login(proxy, *head.value);
    const std::string code = " (HTTP " + std::to_string(status) + ")";
    if (status >= 500) return Status::Err(name + " has no connection to " + server + code);
    return Status::Err(name + " doesn't allow a connection to " + server + code, kErrLasting);
}

static Result<std::string> gunzip_buffer(const std::string& input, size_t most_bytes) {
    // Minimal RFC 1952 gzip header validation + raw deflate inflate via miniz.
    if (input.size() < 18 ||
        static_cast<unsigned char>(input[0]) != 0x1F ||
        static_cast<unsigned char>(input[1]) != 0x8B ||
        static_cast<unsigned char>(input[2]) != 8) {
        return Result<std::string>::Err("Invalid gzip header");
    }
    unsigned char flg = static_cast<unsigned char>(input[3]);
    size_t pos = 10;
    if (flg & 0x04) {  // FEXTRA
        if (pos + 2 > input.size()) return Result<std::string>::Err("Truncated gzip FEXTRA");
        uint16_t xlen = static_cast<unsigned char>(input[pos]) |
                        (static_cast<uint16_t>(static_cast<unsigned char>(input[pos + 1])) << 8);
        pos += 2 + xlen;
    }
    if (flg & 0x08) {  // FNAME
        while (pos < input.size() && input[pos] != '\0') ++pos;
        ++pos;
    }
    if (flg & 0x10) {  // FCOMMENT
        while (pos < input.size() && input[pos] != '\0') ++pos;
        ++pos;
    }
    if (flg & 0x02) {  // FHCRC
        pos += 2;
    }
    if (pos + 8 > input.size()) {
        return Result<std::string>::Err("Truncated gzip payload");
    }

    size_t deflate_len = input.size() - pos - 8;
    if (most_bytes != SIZE_MAX) {
        std::string out(most_bytes, '\0');
        const size_t length = tinfl_decompress_mem_to_mem(out.data(), out.size(), input.data() + pos, deflate_len, 0);
        if (length == TINFL_DECOMPRESS_MEM_TO_MEM_FAILED) return Result<std::string>::Err("Gzip decompression failed");
        out.resize(length);
        return Result<std::string>::Ok(std::move(out));
    }
    size_t out_len = 0;
    void* raw = tinfl_decompress_mem_to_heap(input.data() + pos, deflate_len, &out_len, 0);
    if (!raw) {
        return Result<std::string>::Err("Gzip decompression failed");
    }
    std::string out(static_cast<const char*>(raw), out_len);
    mz_free(raw);
    return Result<std::string>::Ok(std::move(out));
}

}  // namespace

struct HttpClient::Impl {
    static constexpr size_t kMaxPoolSize = 16;
    static constexpr int64_t kIdleTtlMs = 120000;
    static constexpr int64_t kFreshConnectionMs = 1000;  // servers wait longer before they close one
    static constexpr size_t kMaxTlsSessions = 32;
    static constexpr int64_t kTlsSessionTtlMs = 600000;  // 10 minutes

    // Read once, so that all requests to a server take the same way and can share a connection.
    ProxySettings proxies = ProxySettings::from_environment();

    mutable std::mutex ca_mu;
    std::string ca_pem;
    mutable std::shared_ptr<ParsedCaBundle> ca_bundle;

    mutable std::mutex tls_sess_mu;
    mutable std::map<std::string, std::shared_ptr<SavedTlsSession>> tls_sessions;

    mutable std::mutex pool_mu;
    mutable std::vector<std::unique_ptr<PooledConn>> pool;

    static std::string tls_session_key(const std::string& host, int port, bool insecure) {
        return host + ":" + std::to_string(port) + (insecure ? ":insecure" : "");
    }

    std::shared_ptr<SavedTlsSession> get_tls_session(const std::string& host,
                                                     int port,
                                                     bool insecure) const {
        int64_t now = monotonic_now_ms();
        std::string key = tls_session_key(host, port, insecure);
        std::lock_guard<std::mutex> lk(tls_sess_mu);
        auto it = tls_sessions.find(key);
        if (it == tls_sessions.end()) return nullptr;
        if (now - it->second->saved_ms > kTlsSessionTtlMs) {
            tls_sessions.erase(it);
            return nullptr;
        }
        return it->second;
    }

    void put_tls_session(const std::string& host,
                         int port,
                         bool insecure,
                         std::shared_ptr<SavedTlsSession> sess) const {
        if (!sess) return;
        std::string key = tls_session_key(host, port, insecure);
        std::lock_guard<std::mutex> lk(tls_sess_mu);
        if (tls_sessions.size() >= kMaxTlsSessions && tls_sessions.find(key) == tls_sessions.end()) {
            tls_sessions.erase(tls_sessions.begin());
        }
        tls_sessions[std::move(key)] = std::move(sess);
    }

    std::shared_ptr<ParsedCaBundle> get_ca_bundle() const {
        std::lock_guard<std::mutex> lk(ca_mu);
        if (ca_bundle) return ca_bundle;
        auto bundle = std::make_shared<ParsedCaBundle>();
        if (!ca_pem.empty()) {
            int ret = mbedtls_x509_crt_parse(
                &bundle->chain, reinterpret_cast<const unsigned char*>(ca_pem.c_str()),
                ca_pem.size() + 1);
            if (ret < 0) {
                bundle->valid = false;
                bundle->parse_err = "Failed to parse CA bundle: " + mbedtls_err_str(ret);
            } else {
                bundle->valid = true;
            }
        }
        ca_bundle = bundle;
        return ca_bundle;
    }

    std::unique_ptr<PooledConn> acquire(const std::string& scheme,
                                        const std::string& host,
                                        int port,
                                        bool insecure,
                                        int64_t max_idle_ms) const {
        int64_t now = monotonic_now_ms();
        std::lock_guard<std::mutex> lk(pool_mu);
        for (auto it = pool.begin(); it != pool.end();) {
            if (now - (*it)->last_used_ms > kIdleTtlMs) {
                it = pool.erase(it);
                continue;
            }
            if ((*it)->scheme == scheme && (*it)->host == host &&
                (*it)->port == port && (*it)->insecure == insecure && now - (*it)->last_used_ms <= max_idle_ms) {
                auto conn = std::move(*it);
                pool.erase(it);
                if (is_socket_alive_idle(conn->fd)) {
                    return conn;
                }
                continue;
            }
            ++it;
        }
        return nullptr;
    }

    void release(std::unique_ptr<PooledConn> conn) const {
        if (!conn || conn->fd < 0) return;
        conn->last_used_ms = monotonic_now_ms();
        std::lock_guard<std::mutex> lk(pool_mu);
        // Evict expired entries first, then oldest if full.
        int64_t now = conn->last_used_ms;
        for (auto it = pool.begin(); it != pool.end();) {
            if (now - (*it)->last_used_ms > kIdleTtlMs) {
                it = pool.erase(it);
            } else {
                ++it;
            }
        }
        if (pool.size() >= kMaxPoolSize) {
            pool.erase(pool.begin());
        }
        pool.push_back(std::move(conn));
    }
};

HttpClient::HttpClient() : impl_(std::make_unique<Impl>()) {
    static std::once_flag sigpipe_once;
    std::call_once(sigpipe_once, []() { std::signal(SIGPIPE, SIG_IGN); });
}
HttpClient::~HttpClient() = default;
HttpClient::HttpClient(HttpClient&&) noexcept = default;
HttpClient& HttpClient::operator=(HttpClient&&) noexcept = default;

void HttpClient::set_ca_bundle_pem(std::string pem) {
    if (!impl_) impl_ = std::make_unique<Impl>();
    {
        std::lock_guard<std::mutex> lk(impl_->ca_mu);
        impl_->ca_pem = std::move(pem);
        impl_->ca_bundle.reset();  // Parsed lazily once on first HTTPS request
    }
    clear_connection_pool();
}

void HttpClient::clear_connection_pool() const {
    if (!impl_) return;
    {
        std::lock_guard<std::mutex> lk(impl_->pool_mu);
        impl_->pool.clear();
    }
    {
        std::lock_guard<std::mutex> lk(impl_->tls_sess_mu);
        impl_->tls_sessions.clear();
    }
}

size_t HttpClient::pooled_connection_count() const {
    if (!impl_) return 0;
    std::lock_guard<std::mutex> lk(impl_->pool_mu);
    return impl_->pool.size();
}

Result<HttpResponseMeta> HttpClient::request_stream(
    const HttpRequest& req,
    const std::function<bool(const HttpResponseMeta&)>& on_headers,
    const std::function<bool(std::string_view)>& on_body_chunk) const {
    auto url_res = parse_url(req.url);
    if (!url_res.ok()) {
        return Result<HttpResponseMeta>::Err(url_res.error->message);
    }
    const ParsedUrl& u = *url_res.value;
    const int timeout_ms = req.timeout_ms > 0 ? req.timeout_ms : HttpRequest().timeout_ms;
    const int answer_ms = req.answer_timeout_ms > 0 ? req.answer_timeout_ms : timeout_ms;
    // A long timeout is meant for slow answers. A server that can't be reached should fail sooner.
    const int connect_ms =
        std::min(timeout_ms, req.connect_timeout_ms > 0 ? req.connect_timeout_ms : HttpRequest().connect_timeout_ms);

    std::optional<HttpProxy> proxy;
    if (impl_) {
        auto found = impl_->proxies.find(u.scheme, u.host, u.port);
        if (!found.ok()) return Result<HttpResponseMeta>::Err(found.error->message, found.error->code);
        proxy = std::move(*found.value);
    }
    // For https, the proxy only passes on what it can't read. For http, it reads the request and sends its own.
    const bool ask_proxy = proxy && u.scheme == "http";

    // Build HTTP/1.1 request wire payload once (reused if a stale pooled socket triggers retry).
    std::string wire;
    wire.reserve(512 + req.body.size());
    const std::string authority = net_authority(u, false);
    wire += req.method + " " + (ask_proxy ? "http://" + authority : "") + u.target + " HTTP/1.1\r\n";

    bool has_host = false;
    bool has_ua = false;
    bool has_conn = false;
    bool caller_requested_close = false;
    bool has_cl = false;
    bool has_ae = false;
    for (const auto& [k, v] : req.headers) {
        std::string lk = to_lower(k);
        if (lk == "host") has_host = true;
        else if (lk == "user-agent") has_ua = true;
        else if (lk == "connection") {
            has_conn = true;
            if (to_lower(v).find("close") != std::string::npos) caller_requested_close = true;
        } else if (lk == "content-length") has_cl = true;
        else if (lk == "accept-encoding") has_ae = true;
    }

    if (!has_host) wire += "Host: " + authority + "\r\n";
    if (ask_proxy && !proxy->login.empty()) wire += "Proxy-Authorization: " + proxy->login + "\r\n";
    if (!has_ua) wire += net_user_agent();
    if (!has_ae) wire += "Accept-Encoding: identity\r\n";
    if (!has_conn) wire += "Connection: keep-alive\r\n";

    for (const auto& [k, v] : req.headers) {
        wire += k + ": " + v + "\r\n";
    }
    if (!has_cl && (!req.body.empty() || req.method == "POST" || req.method == "PUT")) {
        wire += "Content-Length: " + std::to_string(req.body.size()) + "\r\n";
    }
    wire += "\r\n";
    wire += req.body;

    // Try a pooled keep-alive connection first; transparently retry once with a fresh socket if stale.
    const std::function<bool()>* cancel_ptr = req.should_cancel ? &req.should_cancel : nullptr;
    bool cancelled = false;
    if (cancel_ptr && (*cancel_ptr)()) {
        return Result<HttpResponseMeta>::Err("Cancelled by user", -2);
    }

    std::unique_ptr<PooledConn> conn;
    struct BioCancelResetGuard {
        std::unique_ptr<PooledConn>* conn_ptr = nullptr;
        ~BioCancelResetGuard() {
            if (conn_ptr && *conn_ptr && (*conn_ptr)->tls) {
                (*conn_ptr)->tls->bio_ctx.should_cancel = nullptr;
            }
        }
    } bio_reset_guard{&conn};

    std::string header_buf;
    std::string initial_body;
    char rbuf[16384];
    size_t header_end = std::string::npos;

    for (int attempt = 0; attempt < 2; ++attempt) {
        bool reused = false;
        if (attempt == 0 && impl_ && !caller_requested_close) {
            conn = impl_->acquire(u.scheme, u.host, u.port, req.insecure_skip_verify,
                                  req.send_once ? Impl::kFreshConnectionMs : Impl::kIdleTtlMs);
            if (conn) {
                reused = true;
                apply_socket_timeouts(conn->fd, timeout_ms);
                if (conn->tls) {
                    conn->tls->bio_ctx.timeout_ms = timeout_ms;
                    conn->tls->bio_ctx.should_cancel = cancel_ptr;
                    conn->tls->bio_ctx.cancelled = false;
                }
            }
        }
        if (!conn) {
            auto sock_res = connect_tcp(proxy ? proxy->host : u.host, proxy ? proxy->port : u.port, connect_ms, cancel_ptr, cancelled);
            if (!sock_res.ok()) {
                std::string message = sock_res.error->message;
                if (proxy && !cancelled) message = "The proxy " + proxy->name() + " can't be reached: " + message;
                return Result<HttpResponseMeta>::Err(std::move(message), sock_res.error->code);
            }
            conn = std::make_unique<PooledConn>();
            conn->scheme = u.scheme;
            conn->host = u.host;
            conn->port = u.port;
            conn->insecure = req.insecure_skip_verify;
            conn->fd = *sock_res.value;
            if (proxy && !ask_proxy) {
                const Status tunnel = net_open_tunnel(conn->fd, *proxy, u, std::min(timeout_ms, kNetProxyAnswerMs), cancel_ptr, cancelled);
                if (!tunnel.ok()) return Result<HttpResponseMeta>::Err(tunnel.error->message, tunnel.error->code);
            }

            if (u.scheme == "https") {
                apply_socket_timeouts(conn->fd, connect_ms);
                auto tls = std::make_unique<TlsSession>();
                auto ca = impl_ ? impl_->get_ca_bundle() : nullptr;
                auto resume = impl_ ? impl_->get_tls_session(u.host, u.port, req.insecure_skip_verify)
                                    : nullptr;
                if (impl_) {
                    auto* impl_ptr = impl_.get();
                    std::string host_cp = u.host;
                    int port_cp = u.port;
                    bool insec_cp = req.insecure_skip_verify;
                    tls->on_session_ticket = [impl_ptr, host_cp, port_cp,
                                              insec_cp](std::shared_ptr<SavedTlsSession> s) {
                        impl_ptr->put_tls_session(host_cp, port_cp, insec_cp, std::move(s));
                    };
                }
                auto hs = tls->handshake(conn->fd, u.host, std::move(ca), resume,
                                         req.insecure_skip_verify, connect_ms, cancel_ptr);
                if (!hs.ok()) {
                    return Result<HttpResponseMeta>::Err(hs.error->message, hs.error->code);
                }
                tls->bio_ctx.timeout_ms = timeout_ms;
                conn->tls = std::move(tls);
            }
            apply_socket_timeouts(conn->fd, timeout_ms);
        }

        // Only a connection that turns out to be dead is worth a second try. After a timeout the
        // server may still be working on the request, and sending it again could run it twice.
        std::string io_err;
        bool write_timed_out = false;
        if (!write_all(conn->fd, conn->tls.get(), wire.data(), wire.size(),
                       timeout_ms, cancel_ptr, cancelled, write_timed_out, io_err)) {
            if (cancelled) return Result<HttpResponseMeta>::Err("Cancelled by user", -2);
            if (reused && !write_timed_out) {
                conn.reset();
                continue;
            }
            return Result<HttpResponseMeta>::Err(io_err);
        }

        if (req.on_sent) req.on_sent();
        if (conn->tls) conn->tls->bio_ctx.timeout_ms = answer_ms;
        apply_socket_timeouts(conn->fd, answer_ms);

        header_buf.clear();
        header_end = std::string::npos;
        bool stale = false;
        while (header_end == std::string::npos) {
            ssize_t n = read_some(conn->fd, conn->tls.get(), rbuf, sizeof(rbuf),
                                  answer_ms, cancel_ptr, cancelled, io_err);
            if (cancelled) return Result<HttpResponseMeta>::Err("Cancelled by user", -2);
            if (n <= 0) {
                if (reused && !req.send_once && header_buf.empty() && n != kHttpReadError) {
                    stale = true;
                    break;
                }
                return Result<HttpResponseMeta>::Err(
                    n == kHttpReadClosed ? "Connection closed before HTTP headers completed" : io_err);
            }
            header_buf.append(rbuf, static_cast<size_t>(n));
            header_end = header_buf.find("\r\n\r\n");
            if (header_buf.size() > 65536 && header_end == std::string::npos) {
                return Result<HttpResponseMeta>::Err("HTTP response headers exceeded 64 KiB");
            }
        }
        if (stale) {
            conn.reset();
            continue;
        }
        break;
    }

    initial_body = header_buf.substr(header_end + 4);
    header_buf.resize(header_end);

    auto meta_res = parse_response_headers(header_buf);
    if (!meta_res.ok()) return meta_res;
    HttpResponseMeta meta = std::move(*meta_res.value);
    if (ask_proxy && meta.status_code == 407) {
        const Status login = net_proxy_wants_login(*proxy, meta);
        return Result<HttpResponseMeta>::Err(login.error->message, login.error->code);
    }

    if (on_headers && !on_headers(meta)) {
        if (conn && conn->tls) conn->tls->bio_ctx.cancelled = true;
        return Result<HttpResponseMeta>::Ok(std::move(meta));
    }

    std::string te = to_lower(meta.get_header("transfer-encoding"));
    bool is_chunked = (te.find("chunked") != std::string::npos);

    bool has_content_length = false;
    size_t content_length = 0;
    if (!is_chunked) {
        std::string cl = meta.get_header("content-length");
        if (!cl.empty()) {
            has_content_length = true;
            content_length = static_cast<size_t>(std::strtoull(cl.c_str(), nullptr, 10));
        }
        if (req.method == "HEAD" || meta.status_code == 204 || meta.status_code == 304) {
            has_content_length = true;  // no body, whatever the header says
            content_length = 0;
        }
    }

    std::string resp_conn = to_lower(meta.get_header("connection"));
    bool can_keep_alive = impl_ && !caller_requested_close &&
                          (header_buf.starts_with("HTTP/1.0") ? resp_conn.find("keep-alive") != std::string::npos
                                                              : resp_conn.find("close") == std::string::npos);
    bool clean_body_end = false;
    std::string io_err;
    const char* const kBodyEndedEarly = "Connection closed before the response was complete";

    if (is_chunked) {
        ChunkedDecoder dec;
        // When a caller stops early (e.g. MCP Streamable HTTP SSE once the RPC reply arrives),
        // finish parsing any already-buffered or immediately-trailing `0\r\n\r\n` chunk so the
        // keep-alive socket can be returned to the pool instead of forcing a fresh TLS handshake.
        bool drain_keepalive = can_keep_alive;
        dec.set_continue_drain_on_abort(drain_keepalive);
        if (!initial_body.empty()) {
            if (!dec.feed(initial_body, on_body_chunk)) {
                if (dec.aborted()) {
                    if (conn && conn->tls) conn->tls->bio_ctx.cancelled = true;
                    return Result<HttpResponseMeta>::Ok(std::move(meta));
                }
                return Result<HttpResponseMeta>::Err("Malformed chunked HTTP body");
            }
        }
        size_t drained_after_abort = 0;
        constexpr size_t kMaxPostAbortDrainBytes = 4096;
        constexpr int kPostAbortDrainTimeoutMs = 20;
        while (!dec.done()) {
            if (dec.aborted()) {
                if (!drain_keepalive || (cancel_ptr && *cancel_ptr && (*cancel_ptr)()) ||
                    drained_after_abort >= kMaxPostAbortDrainBytes) {
                    if (conn && conn->tls) conn->tls->bio_ctx.cancelled = true;
                    return Result<HttpResponseMeta>::Ok(std::move(meta));
                }
                bool has_buffered_tls =
                    conn->tls && (mbedtls_ssl_get_bytes_avail(&conn->tls->ssl) > 0);
                if (!has_buffered_tls) {
                    struct pollfd pfd {};
                    pfd.fd = conn->fd;
                    pfd.events = POLLIN;
                    int prc = poll(&pfd, 1, kPostAbortDrainTimeoutMs);
                    if (prc <= 0 || !(pfd.revents & POLLIN)) {
                        if (conn && conn->tls) conn->tls->bio_ctx.cancelled = true;
                        return Result<HttpResponseMeta>::Ok(std::move(meta));
                    }
                }
            }
            int read_timeout = dec.aborted() ? kPostAbortDrainTimeoutMs : answer_ms;
            if (dec.aborted() && conn->tls) conn->tls->bio_ctx.timeout_ms = read_timeout;
            ssize_t n = read_some(conn->fd, conn->tls.get(), rbuf, sizeof(rbuf),
                                  read_timeout, cancel_ptr, cancelled, io_err);
            if (dec.aborted()) {
                if (n <= 0) {
                    if (conn && conn->tls) conn->tls->bio_ctx.cancelled = true;
                    return Result<HttpResponseMeta>::Ok(std::move(meta));
                }
                drained_after_abort += static_cast<size_t>(n);
                if (!dec.feed(std::string_view(rbuf, static_cast<size_t>(n)), nullptr)) {
                    if (conn && conn->tls) conn->tls->bio_ctx.cancelled = true;
                    return Result<HttpResponseMeta>::Ok(std::move(meta));
                }
                continue;
            }
            if (cancelled) return Result<HttpResponseMeta>::Err("Cancelled by user", -2);
            if (n < 0) return Result<HttpResponseMeta>::Err(io_err);
            if (n == 0) break;
            if (!dec.feed(std::string_view(rbuf, static_cast<size_t>(n)), on_body_chunk)) {
                if (dec.aborted()) {
                    if (conn && conn->tls) conn->tls->bio_ctx.cancelled = true;
                    return Result<HttpResponseMeta>::Ok(std::move(meta));
                }
                return Result<HttpResponseMeta>::Err("Malformed chunked HTTP body");
            }
        }
        if (!dec.has_all_data()) return Result<HttpResponseMeta>::Err(kBodyEndedEarly, kErrConnectionLost);
        clean_body_end = dec.done() && (dec.leftover() == 0);
    } else {
        size_t total_read = 0;
        bool extra_bytes = false;
        auto emit = [&](std::string_view sv) -> bool {
            if (has_content_length && total_read + sv.size() > content_length) {
                extra_bytes = true;
                sv = sv.substr(0, content_length - total_read);
            }
            total_read += sv.size();
            if (!sv.empty() && on_body_chunk && !on_body_chunk(sv)) {
                return false;
            }
            return true;
        };

        if (!initial_body.empty()) {
            if (!emit(initial_body)) {
                if (conn && conn->tls) conn->tls->bio_ctx.cancelled = true;
                return Result<HttpResponseMeta>::Ok(std::move(meta));
            }
        }
        while (!has_content_length || total_read < content_length) {
            ssize_t n = read_some(conn->fd, conn->tls.get(), rbuf, sizeof(rbuf),
                                  answer_ms, cancel_ptr, cancelled, io_err);
            if (cancelled) return Result<HttpResponseMeta>::Err("Cancelled by user", -2);
            if (n < 0) return Result<HttpResponseMeta>::Err(io_err);
            if (n == 0) break;
            if (!emit(std::string_view(rbuf, static_cast<size_t>(n)))) {
                if (conn && conn->tls) conn->tls->bio_ctx.cancelled = true;
                return Result<HttpResponseMeta>::Ok(std::move(meta));
            }
        }
        if (has_content_length && total_read < content_length) {
            return Result<HttpResponseMeta>::Err(kBodyEndedEarly, kErrConnectionLost);
        }
        clean_body_end = has_content_length && (total_read == content_length) && !extra_bytes;
    }

    if (can_keep_alive && clean_body_end) {
        if (conn->tls) conn->tls->bio_ctx.should_cancel = nullptr;
        impl_->release(std::move(conn));
    }

    return Result<HttpResponseMeta>::Ok(std::move(meta));
}

Result<HttpResponse> HttpClient::request(const HttpRequest& req) const {
    HttpRequest eff_req = req;
    bool has_ae = false;
    for (const auto& [k, _] : eff_req.headers) {
        if (to_lower(k) == "accept-encoding") {
            has_ae = true;
            break;
        }
    }
    if (!has_ae) {
        eff_req.headers.emplace_back("Accept-Encoding", "gzip");
    }

    std::string body;
    auto meta_res = request_stream(
        eff_req,
        nullptr,
        [&](std::string_view chunk) {
            body.append(chunk);
            return body.size() <= req.most_body;
        });
    if (!meta_res.ok()) {
        return Result<HttpResponse>::Err(meta_res.error->message, meta_res.error->code);
    }

    if (body.size() > req.most_body) return Result<HttpResponse>::Err("The answer is too long");

    HttpResponse resp;
    resp.meta = std::move(*meta_res.value);
    if (to_lower(resp.meta.get_header("content-encoding")) == "gzip" && !body.empty()) {
        auto dec = gunzip_buffer(body, req.most_body);
        if (!dec.ok()) return Result<HttpResponse>::Err(dec.error->message);
        resp.body = std::move(*dec.value);
    } else {
        resp.body = std::move(body);
    }
    return Result<HttpResponse>::Ok(std::move(resp));
}

}  // namespace proteus
