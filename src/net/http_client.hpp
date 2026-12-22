#pragma once

#include "core/result.hpp"

#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace proteus {

struct ParsedUrl {
    std::string scheme;  // "http" or "https"
    std::string host;
    int port = 443;
    std::string target;  // path + optional ?query, always starts with '/'
};

Result<ParsedUrl> parse_url(std::string_view url);

// 127.0.0.1 and ::1 for localhost and names that end with .localhost, as in browsers. Empty for others.
std::vector<std::string> loopback_addresses(std::string_view host);

// For tests: replaces the name lookup of the system, until it is called with nullptr. The function returns
// addresses such as "127.0.0.1" and runs on a thread of its own.
using HostLookup = std::function<std::vector<std::string>(const std::string& host)>;
void set_host_lookup_for_tests(HostLookup lookup);

struct SseEvent {
    std::string event;
    std::string data;
    std::string id;
};

class SseParser {
public:
    using Callback = std::function<bool(const SseEvent&)>;

    // It gives up at an event with more than `most_bytes`.
    explicit SseParser(Callback cb, size_t most_bytes = SIZE_MAX) : cb_(std::move(cb)), most_bytes_(most_bytes) {}

    // Feeds raw bytes; returns false if callback requested abort.
    bool feed(std::string_view chunk);

    // Flushes any remaining line/event on EOF.
    bool finish();
    bool is_too_long() const { return too_long_; }
    // How long the server wants us to wait before we open the stream again, or -1 if it hasn't said so.
    int retry_ms() const { return retry_ms_; }

private:
    bool process_line(std::string_view line);
    bool dispatch();

    Callback cb_;
    const size_t most_bytes_;
    bool too_long_ = false;
    int retry_ms_ = -1;
    std::string line_buf_;
    std::string cur_event_;
    std::string cur_data_;
    std::string cur_id_;
    bool has_data_ = false;
    bool aborted_ = false;
};

struct HttpRequest {
    std::string method = "GET";
    std::string url;
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;
    // Both timeouts: 0 stands for the default.
    int timeout_ms = 60000;          // for each wait: to send, and until the next part of the answer
    int connect_timeout_ms = 10000;  // for the name lookup and all addresses together, and then for each wait of the
                                     // TLS handshake; never more than timeout_ms
    bool insecure_skip_verify = false;
    std::function<bool()> should_cancel;
    // For a request that does something each time. Others are sent again if the server closes the connection
    // without an answer, because it may just have been open for too long. This one gets a connection that isn't
    // old, and isn't sent again once the server may have read all of it.
    bool send_once = false;
    std::function<void()> on_sent = nullptr;  // from now on, the server may have read all of the request
    int answer_timeout_ms = 0;  // for each wait until the next part of the answer, if that isn't timeout_ms
    size_t most_body = SIZE_MAX;  // bytes that request() reads. A longer answer is an error
};

struct HttpResponseMeta {
    int status_code = 0;
    std::string status_text;
    std::map<std::string, std::string> headers;  // lowercased header names

    std::string get_header(std::string_view name) const;
};

struct HttpResponse {
    HttpResponseMeta meta;
    std::string body;
};

class HttpClient {
public:
    HttpClient();
    ~HttpClient();

    HttpClient(const HttpClient&) = delete;
    HttpClient& operator=(const HttpClient&) = delete;
    HttpClient(HttpClient&&) noexcept;
    HttpClient& operator=(HttpClient&&) noexcept;

    // Sets (and pre-parses once) the PEM root CA bundle used for HTTPS certificate verification.
    void set_ca_bundle_pem(std::string pem);

    // Drops any idle pooled keep-alive connections.
    void clear_connection_pool() const;

    // Number of idle keep-alive connections currently pooled (useful for tests/telemetry).
    size_t pooled_connection_count() const;

    // Buffered request (returns full response body, decompressing gzip if needed).
    Result<HttpResponse> request(const HttpRequest& req) const;

    // Streaming request: invokes on_headers once headers arrive, then on_body_chunk incrementally.
    // Returning false from on_body_chunk cancels the stream early.
    Result<HttpResponseMeta> request_stream(
        const HttpRequest& req,
        const std::function<bool(const HttpResponseMeta&)>& on_headers,
        const std::function<bool(std::string_view)>& on_body_chunk) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace proteus
