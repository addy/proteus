#include "security/path_policy.hpp"

#include "core/result.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#ifdef __x86_64__
#include <libc/nt/createfile.h>
#include <libc/nt/enum/creationdisposition.h>
#include <libc/nt/enum/fileflagandattributes.h>
#include <libc/nt/enum/filesharemode.h>
#include <libc/nt/files.h>
#include <libc/nt/runtime.h>
#endif
#endif

namespace proteus {

// state.db comes with other files, such as state.db-wal.
static bool is_own_secret_name(std::string_view low) {
    return low == "config.json" || low == "mcp.json" || low == "trust.json" || low.starts_with("state.db");
}

bool is_sensitive_secret_path(std::string_view path) {
    if (path.empty()) return false;
    std::string low = to_lower(normalize_slashes(std::string(path)));
    std::string_view prev_seg;
    std::string_view seg_before;  // the one before prev_seg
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
        // In a project or at home, on Windows, and with XDG_CONFIG_HOME.
        const bool own_folder = prev_seg == ".proteus" ||
                                (prev_seg == "proteus" && (seg_before == "roaming" || seg_before == ".config"));
        if (own_folder && is_own_secret_name(seg)) return true;
        seg_before = prev_seg;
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

static std::string parent_of(const std::string& p) {
    size_t root = root_length(p);
    size_t slash = p.find_last_of('/');
    if (slash == std::string::npos || p.size() <= root) return "";
    return slash < root ? p.substr(0, root) : p.substr(0, slash);
}

#if defined(__COSMOPOLITAN__) && defined(__x86_64__)
static std::u16string widen(std::string_view s) {
    std::u16string out;
    for (size_t i = 0; i < s.size();) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        size_t len = c < 0x80 ? 1 : (c >> 5) == 6 ? 2 : (c >> 4) == 14 ? 3 : (c >> 3) == 30 ? 4 : 0;
        if (len == 0 || i + len > s.size()) return {};
        uint32_t cp = len == 1 ? c : c & (0xFFu >> (len + 1));
        for (size_t k = 1; k < len; ++k) cp = (cp << 6) | (static_cast<unsigned char>(s[i + k]) & 0x3Fu);
        if (cp >= 0x10000) {
            cp -= 0x10000;
            out.push_back(static_cast<char16_t>(0xD800 + (cp >> 10)));
            out.push_back(static_cast<char16_t>(0xDC00 + (cp & 0x3FF)));
        } else {
            out.push_back(static_cast<char16_t>(cp));
        }
        i += len;
    }
    return out;
}

static std::string narrow(const char16_t* s, size_t n) {
    std::string out;
    for (size_t i = 0; i < n; ++i) {
        uint32_t cp = s[i];
        if (cp >= 0xD800 && cp < 0xDC00 && i + 1 < n && s[i + 1] >= 0xDC00 && s[i + 1] < 0xE000) {
            cp = 0x10000 + ((cp - 0xD800) << 10) + (s[++i] - 0xDC00u);
        }
        if (cp < 0x80) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp < 0x10000) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }
    return out;
}

static std::u16string system_path(const std::string& path) {
    std::u16string wide = widen(path);
    for (char16_t& c : wide) {
        if (c == u'/') c = u'\\';
    }
    if (wide.size() >= 240) wide.insert(0, u"\\\\?\\");
    return wide;
}

// The name the file system itself uses: real case, no 8.3 short names, all links followed.
static std::string system_name(const std::string& path) {
    const std::u16string wide = system_path(path);
    if (wide.empty()) return "";
    int64_t h = CreateFile(wide.c_str(), 0, kNtFileShareRead | kNtFileShareWrite | kNtFileShareDelete,
                           nullptr, kNtOpenExisting, kNtFileFlagBackupSemantics, 0);
    if (h == -1) return "";
    std::u16string buf(4096, u'\0');
    uint32_t n = GetFinalPathNameByHandle(h, buf.data(), static_cast<uint32_t>(buf.size()),
                                          kNtFileNameNormalized | kNtVolumeNameDos);
    CloseHandle(h);
    if (n == 0 || n >= buf.size()) return "";
    std::string out = normalize_slashes(narrow(buf.data(), n));
    if (out.starts_with("//?/UNC/")) return "//" + out.substr(8);
    if (out.starts_with("//?/")) out = out.substr(4);
    return collapse(out);
}

static bool has_reparse_point(const std::string& path) {
    const std::u16string wide = system_path(path);
    if (wide.empty()) return false;
    uint32_t attributes = GetFileAttributes(wide.c_str());
    return attributes != 0xFFFFFFFFu && (attributes & kNtFileAttributeReparsePoint) != 0;
}
#else
static std::string system_name(const std::string&) { return ""; }
static bool has_reparse_point(const std::string&) { return false; }
#endif

static bool has_short_name(std::string_view p) {
    for (size_t i = p.find('~'); i != std::string_view::npos; i = p.find('~', i + 1)) {
        if (i + 1 < p.size() && std::isdigit(static_cast<unsigned char>(p[i + 1]))) return true;
    }
    return false;
}

static bool has_link(std::string path) {
    for (; !path.empty(); path = parent_of(path)) {
        if (has_reparse_point(path)) return true;
    }
    return false;
}

static bool resolve_existing(const std::string& path, RealPath& out) {
    // On Windows, this only says whether there is something. It takes a junction for a normal folder, so a link
    // behind one can lead somewhere else than it thinks. But it never contacts a computer that a link names.
    char buf[4096]{};
    if (!realpath(path.c_str(), buf)) return false;
    out.path = collapse(buf);
    if (!on_windows()) return true;
    if (std::string name = system_name(path); !name.empty()) {
        out.path = std::move(name);
    } else {
        out.path = collapse(windows_plain_name(out.path));
        if (has_short_name(out.path) || has_link(path)) out.certain = false;
    }
    return true;
}

}  // namespace pathpol

RealPath real_path(std::string_view absolute) {
    using namespace pathpol;
    RealPath out;
    if (absolute.empty()) return out;
    std::string cur = with_drive(normalize_slashes(std::string(absolute)));
    out.path = collapse(cur);
    // Files packed into the program itself, and other computers.
    if (out.path == "/zip" || out.path.starts_with("/zip/")) return out;
    if (on_windows() && cur.starts_with("//")) return out;
    if (on_windows()) cur = out.path;  // Windows drops ".." before it looks at links

    for (int round = 0; round < 8; ++round) {
        // Asking the system first matters: except on Windows it follows a link before it applies the
        // ".." after it.
        if (resolve_existing(cur, out)) return out;
        std::string probe = cur;
        std::vector<std::string> missing;
        RealPath base;
        bool found = false;
        while (!found) {
            struct stat st {};
            if (lstat(probe.c_str(), &st) == 0 && S_ISLNK(st.st_mode)) {
                out.path = collapse(cur);
                out.certain = false;  // leads to something that doesn't exist (yet)
                return out;
            }
            std::string up = parent_of(probe);
            if (up.empty() || up == probe) break;
            missing.push_back(probe.substr(probe.find_last_of('/') + 1));
            probe = std::move(up);
            found = resolve_existing(probe, base);
        }
        if (!found) break;
        std::string next = base.path;
        for (auto it = missing.rbegin(); it != missing.rend(); ++it) next = join_path(next, *it);
        next = collapse(on_windows() ? windows_plain_name(next) : next);
        out.certain = base.certain;
        // On a network drive, the system names the other computer, and realpath() can't follow that.
        struct stat st {};
        if (next == cur || (next.starts_with("//") && lstat(next.c_str(), &st) != 0)) {
            out.path = std::move(next);
            return out;
        }
        cur = std::move(next);  // the part after a ".." may exist after all
        out.path = cur;
    }
    out.certain = false;
    return out;
}

std::string user_config_dir() {
#ifdef __COSMOPOLITAN__
    if (IsWindows()) {
        if (const char* appdata = std::getenv("APPDATA"); appdata && *appdata) {
            return join_path(normalize_slashes(appdata), "proteus");
        }
        if (const char* home = std::getenv("USERPROFILE"); home && *home) {
            return join_path(normalize_slashes(home), ".proteus");
        }
    }
#endif
    if (const char* xdg = std::getenv("XDG_CONFIG_HOME"); xdg && *xdg) {
        return join_path(normalize_slashes(xdg), "proteus");
    }
    if (const char* home = std::getenv("HOME"); home && *home) {
        return join_path(normalize_slashes(home), ".proteus");
    }
    return "";
}

bool is_own_secret_file(std::string_view own_folder, std::string_view real) {
    // The name comes first, because a search asks this about every file.
    if (own_folder.empty() || !is_own_secret_name(to_lower(real.substr(real.find_last_of('/') + 1)))) return false;
    return path_within(own_folder, real) && path_below(own_folder, real).find('/') == std::string::npos;
}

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

bool is_junction(const std::string& folder) {
    using namespace pathpol;
    if (!on_windows()) return false;
    std::string path = collapse(folder);
    std::string up = parent_of(path);
    if (up.empty() || !has_reparse_point(path)) return false;
    // Folders kept in OneDrive carry the same mark without leading anywhere else.
    std::string here = join_path(real_path(up).path, path.substr(path.find_last_of('/') + 1));
    return !same_path(real_path(path).path, here);
}

bool paths_ignore_case() { return pathpol::ignores_case(); }

std::string plain_path(std::string_view path) { return pathpol::collapse(path); }

bool same_path(std::string_view a, std::string_view b) { return path_key(a) == path_key(b); }

bool path_within(std::string_view folder, std::string_view path) {
    if (folder.empty() || path.empty()) return false;
    std::string f = path_key(folder);
    std::string p = path_key(path);
    if (p == f) return true;
    if (!f.empty() && f.back() != '/') f.push_back('/');
    return p.starts_with(f);
}

std::string path_below(std::string_view folder, std::string_view path) {
    std::string p = pathpol::collapse(path);
    if (!path_within(folder, path)) return p;
    // Skips as many names as the folder has. Two spellings of one name can differ in length.
    const std::string f = pathpol::collapse(folder);
    size_t at = pathpol::root_length(p);
    for (size_t i = pathpol::root_length(f); i < f.size() && at < p.size();) {
        i = std::min(f.find('/', i), f.size() - 1) + 1;
        at = std::min(p.find('/', at), p.size() - 1) + 1;
    }
    return p.substr(at);
}

}  // namespace proteus
