#pragma once

#include "core/result.hpp"

#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Finds the HTTP proxy for a request in the environment, as curl and most other programs do.

namespace proteus {

struct HttpProxy {
    std::string host;
    int port = 80;
    std::string login;     // the value of the Proxy-Authorization header, or empty; must never be shown
    std::string variable;  // where it comes from, such as HTTPS_PROXY

    std::string address() const;  // "proxy.example.com:3128"
    std::string name() const;     // for messages: "proxy.example.com:3128 (HTTPS_PROXY)"
};

class ProxySettings {
public:
    ProxySettings() = default;  // no proxy

    // Reads HTTPS_PROXY, HTTP_PROXY, ALL_PROXY and NO_PROXY. The names in lower case come first, and an empty
    // variable counts as not set.
    static ProxySettings from_environment();

    // The proxy for requests to a server. Without a value, they go there directly, which is always so for this
    // computer. The error for a variable that can't be used doesn't quote it, because it may hold a password.
    Result<std::optional<HttpProxy>> find(std::string_view scheme, const std::string& host, int port) const;

    // The settings for --info, one per line, without logins. Empty if no proxy is set.
    std::vector<std::string> describe() const;

private:
    struct Variable {
        std::string name, value;
    };

    Result<std::optional<HttpProxy>> for_scheme(std::string_view scheme) const;
    bool is_exception(const std::string& host, int port) const;

    Variable https_, http_, all_, no_;
};

}  // namespace proteus
