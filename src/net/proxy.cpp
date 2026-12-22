#include "net/proxy.hpp"

#include "mcp/oauth.hpp"
#include "net/http_client.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cstdlib>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#include <utility>

namespace proteus {

// An IPv4 or IPv6 address. IPv4 is written as ::ffff:1.2.3.4.
using ProxyIp = std::array<unsigned char, 16>;

static std::optional<ProxyIp> proxy_parse_ip(const std::string& text) {
    ProxyIp ip{};
    if (inet_pton(AF_INET6, text.c_str(), ip.data()) == 1) return ip;
    struct in_addr v4 {};
    if (inet_aton(text.c_str(), &v4) == 0) return std::nullopt;
    ip[10] = ip[11] = 0xff;
    std::memcpy(&ip[12], &v4, 4);
    return ip;
}

// Reads a number of up to five digits. Returns -1 if it isn't one.
static int proxy_parse_number(std::string_view text) {
    if (text.empty() || text.size() > 5) return -1;
    int out = 0;
    for (const char c : text) {
        if (c < '0' || c > '9') return -1;
        out = out * 10 + (c - '0');
    }
    return out;
}

// Whether an address belongs to a network such as 10.0.0.0/8. Without a slash, it has to be that very address.
static bool proxy_ip_in(const ProxyIp& ip, std::string_view network) {
    const size_t slash = network.find('/');
    const std::string first(network.substr(0, slash));
    const auto base = proxy_parse_ip(first);
    if (!base) return false;
    int bits = 128;
    if (slash != std::string_view::npos) {
        const int size = first.find(':') == std::string::npos ? 32 : 128;
        const int prefix = proxy_parse_number(network.substr(slash + 1));
        if (prefix < 0 || prefix > size) return false;
        bits = 128 - size + prefix;
    }
    for (int i = 0; i < bits; ++i) {
        const int mask = 0x80 >> (i % 8);
        if (((*base)[i / 8] & mask) != (ip[i / 8] & mask)) return false;
    }
    return true;
}

static bool proxy_is_this_computer(const std::string& host) {
    if (!loopback_addresses(host).empty()) return true;
    const auto ip = proxy_parse_ip(host);
    if (!ip) return false;
    for (const char* local : {"127.0.0.0/8", "::1", "0.0.0.0", "::"}) {
        if (proxy_ip_in(*ip, local)) return true;
    }
    return false;
}

// "Example.com." and "example.com" are the same server.
static std::string proxy_plain_name(std::string_view host) {
    std::string name = to_lower(host);
    if (name.ends_with('.')) name.pop_back();
    return name;
}

struct ProxyAddress {
    std::string host;
    int port = 0;  // 0 if there is none
};

// Reads "example.com", "example.com:3128" and "[::1]:3128".
static std::optional<ProxyAddress> proxy_parse_address(std::string_view text) {
    ProxyAddress out;
    const bool brackets = text.starts_with('[');
    const size_t end = std::min(text.find(brackets ? ']' : ':'), text.size());
    if (brackets && end == text.size()) return std::nullopt;
    out.host = std::string(text.substr(brackets ? 1 : 0, end - (brackets ? 1 : 0)));
    text.remove_prefix(std::min(end + (brackets ? 1 : 0), text.size()));
    if (!text.empty()) {
        out.port = text.front() == ':' ? proxy_parse_number(text.substr(1)) : -1;
        if (out.port < 1 || out.port > 65535) return std::nullopt;
    }
    if (out.host.empty()) return std::nullopt;
    for (const char c : out.host) {
        const bool letter = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        if (!letter && c != '.' && c != '-' && c != '_' && !(brackets && c == ':')) return std::nullopt;
    }
    return out;
}

// Reads the part of a proxy's URL that follows http://.
static std::optional<HttpProxy> proxy_parse_url(std::string_view text) {
    HttpProxy proxy;
    // The last @ ends the login: some passwords contain another one that should have been written as %40.
    if (const size_t at = text.rfind('@'); at != std::string_view::npos) {
        std::string login;
        for (const char c : text.substr(0, at)) login += c == '+' ? std::string("%2B") : std::string(1, c);
        login = url_decode(login);
        if (login.find(':') == std::string::npos) login += ':';
        proxy.login = "Basic " + base64_encode(reinterpret_cast<const unsigned char*>(login.data()), login.size());
        text.remove_prefix(at + 1);
    }
    const auto address = proxy_parse_address(text.substr(0, text.find_first_of("/?#")));
    if (!address) return std::nullopt;
    proxy.host = address->host;
    if (address->port != 0) proxy.port = address->port;
    return proxy;
}

std::string HttpProxy::address() const {
    return (host.find(':') == std::string::npos ? host : "[" + host + "]") + ":" + std::to_string(port);
}

std::string HttpProxy::name() const { return address() + " (" + variable + ")"; }

ProxySettings ProxySettings::from_environment() {
    auto value = [](const std::string& name) {
        const char* v = std::getenv(name.c_str());
        return trim(v ? v : "");
    };
    auto read = [&](const std::string& name) {
        const std::string upper = value(name), lower = value(to_lower(name));
        // Windows makes no difference between the two names.
        return lower.empty() || lower == upper ? Variable{name, upper} : Variable{to_lower(name), lower};
    };
    ProxySettings out;
    out.https_ = read("HTTPS_PROXY");
    out.http_ = read("HTTP_PROXY");
    out.all_ = read("ALL_PROXY");
    out.no_ = read("NO_PROXY");
    return out;
}

Result<std::optional<HttpProxy>> ProxySettings::for_scheme(std::string_view scheme) const {
    using Found = Result<std::optional<HttpProxy>>;
    const Variable& own = scheme == "https" ? https_ : http_;
    const Variable& used = own.value.empty() ? all_ : own;
    if (used.value.empty()) return Found::Ok(std::nullopt);

    std::string_view url = used.value;
    if (const size_t end = url.find("://"); end != std::string_view::npos) {
        const std::string kind = to_lower(url.substr(0, end));
        url.remove_prefix(end + 3);
        for (const char* other : {"https", "socks", "socks4", "socks4a", "socks5", "socks5h"}) {
            if (kind != other) continue;
            return Found::Err(used.name + " names " + (kind == "https" ? "an " : "a ") + kind + ":// proxy, which Proteus doesn't support. Set " +
                              (scheme == "https" ? "HTTPS_PROXY" : "HTTP_PROXY") +
                              " to an http:// proxy, or NO_PROXY to * to connect directly", kErrLasting);
        }
        if (kind != "http") url = "";
    }
    auto proxy = proxy_parse_url(url);
    if (!proxy) {
        return Found::Err(used.name + " isn't the address of a proxy. It should look like http://proxy.example.com:3128 or "
                          "http://user:password@proxy.example.com:3128", kErrLasting);
    }
    proxy->variable = used.name;
    return Found::Ok(std::move(proxy));
}

bool ProxySettings::is_exception(const std::string& host, int port) const {
    const std::string name = proxy_plain_name(host);
    const auto ip = proxy_parse_ip(name);
    std::string_view list = no_.value;
    while (!list.empty()) {
        const size_t end = std::min(list.find_first_of(", \t"), list.size());
        std::string_view entry = list.substr(0, end);
        list.remove_prefix(std::min(end + 1, list.size()));
        if (entry == "*" || (ip && proxy_ip_in(*ip, entry))) return true;
        if (entry.starts_with('*')) entry.remove_prefix(1);
        if (entry.starts_with('.')) entry.remove_prefix(1);
        const auto address = proxy_parse_address(entry);
        if (!address || (address->port != 0 && address->port != port)) continue;
        const std::string server = proxy_plain_name(address->host);
        if (ip ? proxy_ip_in(*ip, server) : name == server || name.ends_with("." + server)) return true;
    }
    return false;
}

Result<std::optional<HttpProxy>> ProxySettings::find(std::string_view scheme, const std::string& host, int port) const {
    if (proxy_is_this_computer(host) || is_exception(host, port)) return Result<std::optional<HttpProxy>>::Ok(std::nullopt);
    return for_scheme(scheme);
}

std::vector<std::string> ProxySettings::describe() const {
    std::vector<std::string> lines;
    if (https_.value.empty() && http_.value.empty() && all_.value.empty()) return lines;
    for (const char* scheme : {"https", "http"}) {
        const auto proxy = for_scheme(scheme);
        std::string line = std::string(scheme) + ": ";
        if (!proxy.ok()) line += proxy.error->message;
        else if (!proxy.value->has_value()) line += "(none)";
        else line += (*proxy.value)->name() + ((*proxy.value)->login.empty() ? "" : ", with a login");
        lines.push_back(std::move(line));
    }
    lines.push_back("direct: localhost" + (no_.value.empty() ? "" : ", " + no_.value + " (" + no_.name + ")"));
    return lines;
}

}  // namespace proteus
