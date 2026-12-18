#include "net/http_client.hpp"

#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/error.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"
#include "psa/crypto.h"

#include "miniz.h"

#include <arpa/inet.h>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <netdb.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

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

Result<ParsedUrl> parse_url(std::string_view url) {
    ParsedUrl out;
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
    enum class State { SizeLine, Data, DataCrlf, Done, Error };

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
                        state_ = (remaining_ == 0) ? State::Done : State::Data;
                    } else {
                        line_.push_back(c);
                    }
                    break;
                }
                case State::Data: {
                    size_t avail = in.size() - i;
                    size_t take = (avail < remaining_) ? avail : remaining_;
                    if (take > 0) {
                        if (on_data && !on_data(in.substr(i, take))) {
                            aborted_ = true;
                            return false;
                        }
                        i += take;
                        remaining_ -= take;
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
                case State::Done:
                case State::Error:
                    break;
            }
        }
        return state_ != State::Error;
    }

    bool done() const { return state_ == State::Done; }
    bool error() const { return state_ == State::Error; }
    bool aborted() const { return aborted_; }

private:
    State state_ = State::SizeLine;
    std::string line_;
    size_t remaining_ = 0;
    int crlf_seen_ = 0;
    bool aborted_ = false;
};

// --- Transport Abstraction (Raw TCP or Mbed TLS) ---

static int bio_send(void* ctx, const unsigned char* buf, size_t len) {
    int fd = *static_cast<int*>(ctx);
    ssize_t n = send(fd, buf, len, 0);
    if (n < 0) {
        if (errno == EINTR) return MBEDTLS_ERR_SSL_WANT_WRITE;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return MBEDTLS_ERR_SSL_WANT_WRITE;
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    return static_cast<int>(n);
}

static int bio_recv(void* ctx, unsigned char* buf, size_t len) {
    int fd = *static_cast<int*>(ctx);
    ssize_t n = recv(fd, buf, len, 0);
    if (n < 0) {
        if (errno == EINTR) return MBEDTLS_ERR_SSL_WANT_READ;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return MBEDTLS_ERR_SSL_TIMEOUT;
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    return static_cast<int>(n);
}

static std::string mbedtls_err_str(int err) {
    char buf[256];
    mbedtls_strerror(err, buf, sizeof(buf));
    char out[320];
    std::snprintf(out, sizeof(out), "%s (-0x%04X)", buf, static_cast<unsigned>(-err));
    return std::string(out);
}

struct SocketGuard {
    int fd = -1;
    ~SocketGuard() {
        if (fd >= 0) close(fd);
    }
};

struct TlsSession {
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt cacert;
    bool active = false;

    TlsSession() {
        mbedtls_entropy_init(&entropy);
        mbedtls_ctr_drbg_init(&drbg);
        mbedtls_ssl_init(&ssl);
        mbedtls_ssl_config_init(&conf);
        mbedtls_x509_crt_init(&cacert);
    }

    ~TlsSession() {
        if (active) {
            mbedtls_ssl_close_notify(&ssl);
        }
        mbedtls_x509_crt_free(&cacert);
        mbedtls_ssl_free(&ssl);
        mbedtls_ssl_config_free(&conf);
        mbedtls_ctr_drbg_free(&drbg);
        mbedtls_entropy_free(&entropy);
    }

    Status handshake(int& fd,
                     const std::string& host,
                     const std::string& ca_pem,
                     bool insecure_skip_verify) {
        static bool psa_ready = false;
        if (!psa_ready) {
            psa_status_t st = psa_crypto_init();
            if (st != PSA_SUCCESS) {
                return Status::Err("psa_crypto_init failed: " + std::to_string(static_cast<int>(st)));
            }
            psa_ready = true;
        }

        const char* pers = "proteus_tls_client";
        int ret = mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy,
                                        reinterpret_cast<const unsigned char*>(pers),
                                        std::strlen(pers));
        if (ret != 0) {
            return Status::Err("mbedtls_ctr_drbg_seed failed: " + mbedtls_err_str(ret));
        }

        if (!insecure_skip_verify) {
            if (ca_pem.empty()) {
                return Status::Err("No CA bundle loaded for HTTPS verification");
            }
            ret = mbedtls_x509_crt_parse(
                &cacert, reinterpret_cast<const unsigned char*>(ca_pem.c_str()), ca_pem.size() + 1);
            if (ret < 0) {
                return Status::Err("Failed to parse CA bundle: " + mbedtls_err_str(ret));
            }
        }

        ret = mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                          MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
        if (ret != 0) {
            return Status::Err("mbedtls_ssl_config_defaults failed: " + mbedtls_err_str(ret));
        }

        mbedtls_ssl_conf_authmode(&conf, insecure_skip_verify ? MBEDTLS_SSL_VERIFY_NONE
                                                              : MBEDTLS_SSL_VERIFY_REQUIRED);
        if (!insecure_skip_verify) {
            mbedtls_ssl_conf_ca_chain(&conf, &cacert, nullptr);
        }
        mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);

        ret = mbedtls_ssl_setup(&ssl, &conf);
        if (ret != 0) {
            return Status::Err("mbedtls_ssl_setup failed: " + mbedtls_err_str(ret));
        }

        ret = mbedtls_ssl_set_hostname(&ssl, host.c_str());
        if (ret != 0) {
            return Status::Err("mbedtls_ssl_set_hostname failed: " + mbedtls_err_str(ret));
        }

        mbedtls_ssl_set_bio(&ssl, &fd, bio_send, bio_recv, nullptr);

        while ((ret = mbedtls_ssl_handshake(&ssl)) != 0) {
            if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
                uint32_t flags = mbedtls_ssl_get_verify_result(&ssl);
                std::string extra;
                if (flags != 0 && flags != 0xFFFFFFFFu) {
                    char vbuf[256];
                    mbedtls_x509_crt_verify_info(vbuf, sizeof(vbuf), " ", flags);
                    extra = " (" + trim(vbuf) + ")";
                }
                return Status::Err("TLS handshake failed: " + mbedtls_err_str(ret) + extra);
            }
        }

        active = true;
        return Status::Ok();
    }
};

static Result<int> connect_tcp(const std::string& host, int port, int timeout_ms) {
    struct addrinfo hints {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    char port_buf[16];
    std::snprintf(port_buf, sizeof(port_buf), "%d", port);

    struct addrinfo* res = nullptr;
    int gai = getaddrinfo(host.c_str(), port_buf, &hints, &res);
    if (gai != 0 || !res) {
        return Result<int>::Err("DNS lookup failed for " + host + ": " + gai_strerror(gai));
    }

    int sock = -1;
    int last_err = 0;
    for (struct addrinfo* rp = res; rp != nullptr; rp = rp->ai_next) {
        sock = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (sock < 0) {
            last_err = errno;
            continue;
        }
        struct timeval tv {};
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        if (connect(sock, rp->ai_addr, rp->ai_addrlen) == 0) {
            break;
        }
        last_err = errno;
        close(sock);
        sock = -1;
    }
    freeaddrinfo(res);

    if (sock < 0) {
        return Result<int>::Err("TCP connect failed to " + host + ":" + std::to_string(port) +
                                " (" + std::strerror(last_err) + ")");
    }
    return Result<int>::Ok(sock);
}

static bool write_all(int fd, TlsSession* tls, const char* data, size_t len, std::string& err_out) {
    size_t sent = 0;
    while (sent < len) {
        if (tls) {
            int n = mbedtls_ssl_write(&tls->ssl,
                                      reinterpret_cast<const unsigned char*>(data + sent),
                                      len - sent);
            if (n > 0) {
                sent += static_cast<size_t>(n);
            } else if (n == MBEDTLS_ERR_SSL_WANT_WRITE || n == MBEDTLS_ERR_SSL_WANT_READ) {
                continue;
            } else {
                err_out = "TLS write failed: " + mbedtls_err_str(n);
                return false;
            }
        } else {
            ssize_t n = send(fd, data + sent, len - sent, 0);
            if (n > 0) {
                sent += static_cast<size_t>(n);
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else {
                err_out = std::string("Socket write failed: ") + std::strerror(errno);
                return false;
            }
        }
    }
    return true;
}

static ssize_t read_some(int fd, TlsSession* tls, char* buf, size_t cap, std::string& err_out) {
    while (true) {
        if (tls) {
            int n = mbedtls_ssl_read(&tls->ssl, reinterpret_cast<unsigned char*>(buf), cap);
            if (n > 0) return n;
            if (n == 0 || n == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) return 0;
            if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
            err_out = "TLS read failed: " + mbedtls_err_str(n);
            return -1;
        } else {
            ssize_t n = recv(fd, buf, cap, 0);
            if (n >= 0) return n;
            if (errno == EINTR) continue;
            err_out = std::string("Socket read failed: ") + std::strerror(errno);
            return -1;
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

static Result<std::string> gunzip_buffer(const std::string& input) {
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

Result<HttpResponseMeta> HttpClient::request_stream(
    const HttpRequest& req,
    const std::function<bool(const HttpResponseMeta&)>& on_headers,
    const std::function<bool(std::string_view)>& on_body_chunk) const {
    auto url_res = parse_url(req.url);
    if (!url_res.ok()) {
        return Result<HttpResponseMeta>::Err(url_res.error->message);
    }
    const ParsedUrl& u = *url_res.value;

    auto sock_res = connect_tcp(u.host, u.port, req.timeout_ms);
    if (!sock_res.ok()) {
        return Result<HttpResponseMeta>::Err(sock_res.error->message);
    }
    SocketGuard sg{*sock_res.value};

    TlsSession tls;
    TlsSession* tls_ptr = nullptr;
    if (u.scheme == "https") {
        auto hs = tls.handshake(sg.fd, u.host, ca_pem_, req.insecure_skip_verify);
        if (!hs.ok()) {
            return Result<HttpResponseMeta>::Err(hs.error->message);
        }
        tls_ptr = &tls;
    }

    // Build HTTP/1.1 request wire payload.
    std::string wire;
    wire.reserve(512 + req.body.size());
    wire += req.method + " " + u.target + " HTTP/1.1\r\n";

    bool has_host = false;
    bool has_ua = false;
    bool has_conn = false;
    bool has_cl = false;
    bool has_ae = false;
    for (const auto& [k, _] : req.headers) {
        std::string lk = to_lower(k);
        if (lk == "host") has_host = true;
        else if (lk == "user-agent") has_ua = true;
        else if (lk == "connection") has_conn = true;
        else if (lk == "content-length") has_cl = true;
        else if (lk == "accept-encoding") has_ae = true;
    }

    if (!has_host) {
        wire += "Host: " + u.host;
        bool default_port = (u.scheme == "https" && u.port == 443) ||
                            (u.scheme == "http" && u.port == 80);
        if (!default_port) {
            wire += ":" + std::to_string(u.port);
        }
        wire += "\r\n";
    }
    if (!has_ua) wire += "User-Agent: proteus/0.1.0\r\n";
    if (!has_ae) wire += "Accept-Encoding: identity\r\n";
    if (!has_conn) wire += "Connection: close\r\n";

    for (const auto& [k, v] : req.headers) {
        wire += k + ": " + v + "\r\n";
    }
    if (!has_cl && (!req.body.empty() || req.method == "POST" || req.method == "PUT")) {
        wire += "Content-Length: " + std::to_string(req.body.size()) + "\r\n";
    }
    wire += "\r\n";
    wire += req.body;

    std::string io_err;
    if (!write_all(sg.fd, tls_ptr, wire.data(), wire.size(), io_err)) {
        return Result<HttpResponseMeta>::Err(io_err);
    }

    // Read until end of HTTP headers (\r\n\r\n).
    std::string header_buf;
    std::string initial_body;
    char rbuf[8192];
    size_t header_end = std::string::npos;

    while (header_end == std::string::npos) {
        ssize_t n = read_some(sg.fd, tls_ptr, rbuf, sizeof(rbuf), io_err);
        if (n < 0) return Result<HttpResponseMeta>::Err(io_err);
        if (n == 0) {
            return Result<HttpResponseMeta>::Err("Connection closed before HTTP headers completed");
        }
        header_buf.append(rbuf, static_cast<size_t>(n));
        header_end = header_buf.find("\r\n\r\n");
        if (header_buf.size() > 65536 && header_end == std::string::npos) {
            return Result<HttpResponseMeta>::Err("HTTP response headers exceeded 64 KiB");
        }
    }

    initial_body = header_buf.substr(header_end + 4);
    header_buf.resize(header_end);

    auto meta_res = parse_response_headers(header_buf);
    if (!meta_res.ok()) return meta_res;
    HttpResponseMeta meta = std::move(*meta_res.value);

    if (on_headers && !on_headers(meta)) {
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
    }

    if (is_chunked) {
        ChunkedDecoder dec;
        if (!initial_body.empty()) {
            if (!dec.feed(initial_body, on_body_chunk)) {
                if (dec.aborted()) return Result<HttpResponseMeta>::Ok(std::move(meta));
                return Result<HttpResponseMeta>::Err("Malformed chunked HTTP body");
            }
        }
        while (!dec.done()) {
            ssize_t n = read_some(sg.fd, tls_ptr, rbuf, sizeof(rbuf), io_err);
            if (n < 0) return Result<HttpResponseMeta>::Err(io_err);
            if (n == 0) break;
            if (!dec.feed(std::string_view(rbuf, static_cast<size_t>(n)), on_body_chunk)) {
                if (dec.aborted()) return Result<HttpResponseMeta>::Ok(std::move(meta));
                return Result<HttpResponseMeta>::Err("Malformed chunked HTTP body");
            }
        }
    } else {
        size_t total_read = 0;
        auto emit = [&](std::string_view sv) -> bool {
            if (has_content_length && total_read + sv.size() > content_length) {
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
                return Result<HttpResponseMeta>::Ok(std::move(meta));
            }
        }
        while (!has_content_length || total_read < content_length) {
            ssize_t n = read_some(sg.fd, tls_ptr, rbuf, sizeof(rbuf), io_err);
            if (n < 0) return Result<HttpResponseMeta>::Err(io_err);
            if (n == 0) break;
            if (!emit(std::string_view(rbuf, static_cast<size_t>(n)))) {
                return Result<HttpResponseMeta>::Ok(std::move(meta));
            }
        }
    }

    return Result<HttpResponseMeta>::Ok(std::move(meta));
}

Result<HttpResponse> HttpClient::request(const HttpRequest& req) const {
    std::string body;
    auto meta_res = request_stream(
        req,
        nullptr,
        [&](std::string_view chunk) {
            body.append(chunk);
            return true;
        });
    if (!meta_res.ok()) {
        return Result<HttpResponse>::Err(meta_res.error->message, meta_res.error->code);
    }

    HttpResponse resp;
    resp.meta = std::move(*meta_res.value);
    if (to_lower(resp.meta.get_header("content-encoding")) == "gzip" && !body.empty()) {
        auto dec = gunzip_buffer(body);
        if (!dec.ok()) return Result<HttpResponse>::Err(dec.error->message);
        resp.body = std::move(*dec.value);
    } else {
        resp.body = std::move(body);
    }
    return Result<HttpResponse>::Ok(std::move(resp));
}

}  // namespace proteus
