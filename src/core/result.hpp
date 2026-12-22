#pragma once

#include <cctype>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace proteus {

struct Error {
    std::string message;
    int code = 0;
    std::string details{};  // all that a provider has said, if the message is a sentence about it

    // Where to look for the provider's own words.
    const std::string& words() const { return details.empty() ? message : details; }
};

// Codes for errors of requests and turns that some callers treat in their own way. Other errors have -1, and -2
// means that the user cancelled. All codes are in this list, so that no two get the same number.
constexpr int kErrConnectionLost = -3;  // the connection ended before all of a response had arrived
constexpr int kErrOutputLimit = -4;     // the output limit cut off the reply
constexpr int kErrRefused = -5;         // the provider stopped the reply because of its content
constexpr int kErrRefusedLater = -6;    // the same, but the prompt stays in the conversation
constexpr int kErrTurnLimit = -7;       // the turn limit was reached before the model gave an answer
constexpr int kErrLasting = -8;         // it would fail again: the proxy refuses it, or the certificate isn't valid
constexpr int kErrNotRunning = -9;      // nobody listens at an address of this computer
constexpr int kErrNoSession = -10;      // there is no session with this ID
constexpr int kErrOpenElsewhere = -11;  // another running Proteus has the session open
constexpr int kErrNoFile = -12;         // there is no such file

template <typename T>
struct Result {
    std::optional<T> value;
    std::optional<Error> error;

    bool ok() const { return value.has_value(); }
    explicit operator bool() const { return ok(); }

    static Result<T> Ok(T val) {
        Result<T> r;
        r.value = std::move(val);
        return r;
    }

    static Result<T> Err(std::string msg, int code = -1) { return Err(Error{std::move(msg), code}); }
    static Result<T> Err(Error error) {
        Result<T> r;
        r.error = std::move(error);
        return r;
    }
};

struct Status {
    std::optional<Error> error;

    bool ok() const { return !error.has_value(); }
    explicit operator bool() const { return ok(); }

    static Status Ok() { return Status{}; }
    static Status Err(std::string msg, int code = -1) { return Err(Error{std::move(msg), code}); }
    static Status Err(Error error) {
        Status s;
        s.error = std::move(error);
        return s;
    }
};

inline std::string trim(std::string_view sv) {
    size_t start = 0;
    while (start < sv.size() && std::isspace(static_cast<unsigned char>(sv[start]))) {
        ++start;
    }
    size_t end = sv.size();
    while (end > start && std::isspace(static_cast<unsigned char>(sv[end - 1]))) {
        --end;
    }
    return std::string(sv.substr(start, end - start));
}

inline std::string to_lower(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (char c : sv) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

inline std::string normalize_slashes(std::string s) {
    for (char& c : s) {
        if (c == '\\') c = '/';
    }
    while (s.size() > 1 && s.back() == '/') {
        s.pop_back();
    }
    return s;
}

inline std::string join_path(std::string_view a, std::string_view b) {
    if (a.empty()) return std::string(b);
    if (b.empty()) return std::string(a);
    std::string out(a);
    while (out.size() > 1 && (out.back() == '/' || out.back() == '\\')) {
        out.pop_back();
    }
    size_t start = 0;
    while (start < b.size() && (b[start] == '/' || b[start] == '\\')) {
        ++start;
    }
    if (out != "/") out.push_back('/');
    out.append(b.substr(start));
    return out;
}

}  // namespace proteus
