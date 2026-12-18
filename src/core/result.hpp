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
};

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

    static Result<T> Err(std::string msg, int code = -1) {
        Result<T> r;
        r.error = Error{std::move(msg), code};
        return r;
    }
};

struct Status {
    std::optional<Error> error;

    bool ok() const { return !error.has_value(); }
    explicit operator bool() const { return ok(); }

    static Status Ok() { return Status{}; }
    static Status Err(std::string msg, int code = -1) {
        Status s;
        s.error = Error{std::move(msg), code};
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
