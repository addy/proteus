#include "security/path_policy.hpp"

#include "core/result.hpp"

#include <cctype>
#include <cstring>
#include <utility>
#include <vector>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#endif

namespace proteus {

bool is_sensitive_secret_path(std::string_view path) {
    if (path.empty()) return false;
    std::string low = to_lower(normalize_slashes(std::string(path)));
    std::string_view prev_seg;
    size_t i = 0;
    while (i < low.size()) {
        while (i < low.size() && low[i] == '/') ++i;
        if (i >= low.size()) break;
        size_t j = low.find('/', i);
        if (j == std::string::npos) j = low.size();
        std::string_view seg(low.data() + i, j - i);
        if (seg == ".ssh" || seg == ".aws" || seg == ".gnupg" || seg == ".kube" ||
            seg == ".docker" || seg == ".netrc" || seg == ".npmrc" || seg == ".pypirc" ||
            seg == ".git-credentials" || seg.starts_with(".env") ||
            seg.starts_with("id_rsa") || seg.starts_with("id_ed25519") ||
            seg.starts_with("id_ecdsa") || seg.starts_with("id_dsa") ||
            seg.ends_with(".key") || seg.ends_with(".pem") || seg.ends_with(".p12") ||
            seg.ends_with(".pfx") || seg.ends_with(".gpg") || seg.ends_with(".kdbx") ||
            seg.ends_with(".jks") || seg.ends_with(".keystore")) {
            return true;
        }
        if (prev_seg == ".proteus" &&
            (seg == "config.json" || seg == "mcp.json" || seg == "trust.json" ||
             seg == "state.db" || seg == "state.db-wal" || seg == "state.db-shm")) {
            return true;
        }
        prev_seg = seg;
        i = j;
    }
    return false;
}

std::string windows_plain_name(std::string_view path) {
    std::string in = normalize_slashes(std::string(path));
    std::string out;
    size_t i = 0;
    while (i <= in.size()) {
        size_t e = in.find('/', i);
        if (e == std::string::npos) e = in.size();
        std::string_view seg = std::string_view(in).substr(i, e - i);
        const bool drive = i == 0 && seg.size() == 2 && seg[1] == ':';
        if (!drive) {
            seg = seg.substr(0, seg.find(':'));
            if (seg != "." && seg != "..") {
                while (!seg.empty() && (seg.back() == '.' || seg.back() == ' ')) seg.remove_suffix(1);
            }
        }
        out.append(seg);
        if (e == in.size()) break;
        out.push_back('/');
        i = e + 1;
    }
    return out;
}

namespace pathpol {

static bool on_windows() {
#ifdef __COSMOPOLITAN__
    return IsWindows();
#elif defined(_WIN32)
    return true;
#else
    return false;
#endif
}

static bool ignores_case() {
#ifdef __COSMOPOLITAN__
    return IsWindows() || IsXnu();
#elif defined(_WIN32) || defined(__APPLE__)
    return true;
#else
    return false;
#endif
}

static bool is_letter(char c) { return std::isalpha(static_cast<unsigned char>(c)) != 0; }

// C:\x, C:/x and /c/x are the same file on Windows.
static std::string with_drive(std::string p) {
    if (!on_windows()) return p;
    if (p.size() >= 2 && p[0] == '/' && is_letter(p[1]) && (p.size() == 2 || p[2] == '/')) {
        p = std::string{p[1], ':'} + (p.size() == 2 ? "/" : p.substr(2));
    }
    if (p.size() >= 2 && is_letter(p[0]) && p[1] == ':') {
        p[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(p[0])));
        if (p.size() == 2) p.push_back('/');
    }
    return p;
}

// Length of what comes before the first name: "/", "C:/" or "//".
static size_t root_length(std::string_view p) {
    if (p.starts_with("//")) return 2;
    if (p.starts_with('/')) return 1;
    if (p.size() >= 3 && is_letter(p[0]) && p[1] == ':' && p[2] == '/') return 3;
    return 0;
}

// Removes ".", ".." and doubled slashes without looking at the disk.
static std::string collapse(std::string_view raw) {
    std::string p = with_drive(normalize_slashes(std::string(raw)));
    size_t root = root_length(p);
    std::vector<std::string_view> names;
    std::string_view v(p);
    for (size_t i = root; i < v.size();) {
        size_t e = v.find('/', i);
        if (e == std::string_view::npos) e = v.size();
        std::string_view name = v.substr(i, e - i);
        if (name == "..") {
            if (!names.empty()) names.pop_back();
        } else if (!name.empty() && name != ".") {
            names.push_back(name);
        }
        i = e + 1;
    }
    std::string out(v.substr(0, root));
    for (size_t k = 0; k < names.size(); ++k) {
        if (k > 0) out.push_back('/');
        out.append(names[k]);
    }
    return out;
}

}  // namespace pathpol

std::string path_key(std::string_view path) {
    std::string p = pathpol::collapse(path);
    if (!pathpol::ignores_case()) return p;
    std::string out = to_lower(p);
    // Two letters from outside ASCII that count as k and s when case is ignored.
    for (const auto& [from, to] : {std::pair<const char*, const char*>{"\xE2\x84\xAA", "k"},
                                   std::pair<const char*, const char*>{"\xC5\xBF", "s"}}) {
        for (size_t i = out.find(from); i != std::string::npos; i = out.find(from, i)) {
            out.replace(i, std::strlen(from), to);
        }
    }
    return out;
}

std::string plain_path(std::string_view path) { return pathpol::collapse(path); }

bool same_path(std::string_view a, std::string_view b) { return path_key(a) == path_key(b); }

}  // namespace proteus
