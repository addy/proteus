#include "store/query_engine.hpp"

#include "core/json_compact.hpp"
#include "overlay/overlay.hpp"
#include "security/permissions.hpp"
#include "sqlite3.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <set>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <unordered_set>

namespace proteus {
namespace qe_detail {

constexpr size_t kMaxSqlBytes = 65536;
constexpr int kMaxToolAuditRows = 5000;
constexpr size_t kMessagePreviewBytes = 512;
constexpr int64_t kFilesCacheTtlMs = 10000;
constexpr int64_t kMaxLineCountBytes = 2 * 1024 * 1024;
constexpr int64_t kMaxTotalScanBytes = 64 * 1024 * 1024;
constexpr int64_t kMaxSymbolFileBytes = 512 * 1024;
constexpr size_t kMaxOutlineEntriesPerFile = 200;

struct QueryWatchdog {
    sqlite3* db = nullptr;
    std::mutex mu;
    std::condition_variable cv;
    bool done = false;
    bool timed_out = false;
    std::thread thr;

    QueryWatchdog(sqlite3* target_db, int64_t remaining_ms) : db(target_db) {
        int64_t wait_ms = remaining_ms > 0 ? remaining_ms : 1;
        thr = std::thread([this, wait_ms]() {
            std::unique_lock<std::mutex> lk(mu);
            if (!cv.wait_for(lk, std::chrono::milliseconds(wait_ms), [this]() { return done; })) {
                timed_out = true;
                if (db) sqlite3_interrupt(db);
            }
        });
    }

    ~QueryWatchdog() { stop(); }

    void stop() {
        {
            std::lock_guard<std::mutex> lk(mu);
            if (done) return;
            done = true;
        }
        cv.notify_one();
        if (thr.joinable()) thr.join();
    }

    bool did_timeout() {
        std::lock_guard<std::mutex> lk(mu);
        return timed_out;
    }
};

struct DbGuard {
    sqlite3* db = nullptr;
    ~DbGuard() {
        if (db) sqlite3_close(db);
    }
};

struct StmtGuard {
    sqlite3_stmt* stmt = nullptr;
    ~StmtGuard() {
        if (stmt) sqlite3_finalize(stmt);
    }
};

struct MutDocGuard {
    yyjson_mut_doc* doc = nullptr;
    ~MutDocGuard() {
        if (doc) yyjson_mut_doc_free(doc);
    }
};

// Returns a valid UTF-8 prefix of `sv` with byte length <= `max_bytes`.
std::string_view utf8_safe_prefix(std::string_view sv, size_t max_bytes) {
    if (sv.size() <= max_bytes) return sv;
    size_t cut = max_bytes;
    // Step back over any UTF-8 continuation bytes (10xxxxxx).
    while (cut > 0 && (static_cast<unsigned char>(sv[cut]) & 0xC0u) == 0x80u) {
        --cut;
    }
    if (cut == 0) return {};
    // Verify if the last codepoint starting before `cut` is complete.
    size_t start = cut - 1;
    while (start > 0 && (static_cast<unsigned char>(sv[start]) & 0xC0u) == 0x80u) {
        --start;
    }
    unsigned char lead = static_cast<unsigned char>(sv[start]);
    size_t expected = 1;
    if ((lead & 0x80u) == 0) expected = 1;
    else if ((lead & 0xE0u) == 0xC0u) expected = 2;
    else if ((lead & 0xF0u) == 0xE0u) expected = 3;
    else if ((lead & 0xF8u) == 0xF0u) expected = 4;
    else return sv.substr(0, start);
    if (start + expected > cut) {
        return sv.substr(0, start);
    }
    return sv.substr(0, cut);
}

bool is_ident_char(char c) {
    unsigned char u = static_cast<unsigned char>(c);
    return std::isalnum(u) || c == '_';
}

// Advances past ASCII whitespace and SQL line (--) / block (/* */) comments.
// Returns false if an unterminated block comment is encountered.
bool skip_ws_and_comments(std::string_view sql, size_t& pos) {
    while (pos < sql.size()) {
        unsigned char c = static_cast<unsigned char>(sql[pos]);
        if (std::isspace(c)) {
            ++pos;
            continue;
        }
        if (c == '-' && pos + 1 < sql.size() && sql[pos + 1] == '-') {
            pos += 2;
            while (pos < sql.size() && sql[pos] != '\n') ++pos;
            continue;
        }
        if (c == '/' && pos + 1 < sql.size() && sql[pos + 1] == '*') {
            pos += 2;
            bool closed = false;
            while (pos + 1 < sql.size()) {
                if (sql[pos] == '*' && sql[pos + 1] == '/') {
                    pos += 2;
                    closed = true;
                    break;
                }
                ++pos;
            }
            if (!closed) return false;
            continue;
        }
        break;
    }
    return true;
}

// Checks that no /* block comment is left unclosed outside string/identifier literals.
bool has_unclosed_block_comment(std::string_view sql) {
    size_t i = 0;
    while (i < sql.size()) {
        char c = sql[i];
        if (c == '-' && i + 1 < sql.size() && sql[i + 1] == '-') {
            i += 2;
            while (i < sql.size() && sql[i] != '\n') ++i;
            continue;
        }
        if (c == '/' && i + 1 < sql.size() && sql[i + 1] == '*') {
            i += 2;
            bool closed = false;
            while (i + 1 < sql.size()) {
                if (sql[i] == '*' && sql[i + 1] == '/') {
                    i += 2;
                    closed = true;
                    break;
                }
                ++i;
            }
            if (!closed) return true;
            continue;
        }
        if (c == '\'' || c == '"' || c == '`') {
            char q = c;
            ++i;
            while (i < sql.size()) {
                if (sql[i] == q) {
                    ++i;
                    if (i < sql.size() && sql[i] == q) {
                        ++i;
                        continue;
                    }
                    break;
                }
                ++i;
            }
            continue;
        }
        if (c == '[') {
            ++i;
            while (i < sql.size() && sql[i] != ']') ++i;
            if (i < sql.size()) ++i;
            continue;
        }
        ++i;
    }
    return false;
}

Status validate_leading_keyword(std::string_view sql) {
    if (sql.size() > kMaxSqlBytes) {
        return Status::Err("SQL query exceeds maximum length of 65536 bytes");
    }
    if (sql.find('\0') != std::string_view::npos) {
        return Status::Err("SQL query must not contain NUL bytes");
    }
    size_t pos = 0;
    if (!skip_ws_and_comments(sql, pos)) {
        return Status::Err("Unterminated SQL block comment");
    }
    if (has_unclosed_block_comment(sql)) {
        return Status::Err("Unterminated SQL block comment");
    }
    if (pos >= sql.size()) {
        return Status::Err("SQL query is empty");
    }
    size_t start = pos;
    while (pos < sql.size() && is_ident_char(sql[pos])) ++pos;
    std::string kw = to_lower(sql.substr(start, pos - start));
    if (kw != "select" && kw != "with") {
        return Status::Err(
            "Only read-only SELECT and WITH queries are allowed (got '" +
            (kw.empty() ? std::string(sql.substr(start, 1)) : kw) + "')");
    }
    return Status::Ok();
}

Status validate_single_statement_tail(std::string_view tail) {
    size_t pos = 0;
    if (!skip_ws_and_comments(tail, pos)) {
        return Status::Err("Unterminated SQL block comment");
    }
    if (pos < tail.size() && tail[pos] == ';') {
        ++pos;
        if (!skip_ws_and_comments(tail, pos)) {
            return Status::Err("Unterminated SQL block comment");
        }
    }
    if (pos < tail.size()) {
        return Status::Err("Only a single SQL statement is allowed");
    }
    return Status::Ok();
}

// Collects lowercased identifier tokens outside comments and single-quoted string literals.
// Double-quoted, backtick-quoted, and bracketed identifiers are included so quoted table names
// still trigger lazy population.
std::set<std::string> collect_ident_tokens(std::string_view sql) {
    std::set<std::string> tokens;
    size_t i = 0;
    while (i < sql.size()) {
        char c = sql[i];
        if (c == '-' && i + 1 < sql.size() && sql[i + 1] == '-') {
            i += 2;
            while (i < sql.size() && sql[i] != '\n') ++i;
            continue;
        }
        if (c == '/' && i + 1 < sql.size() && sql[i + 1] == '*') {
            i += 2;
            while (i + 1 < sql.size() && !(sql[i] == '*' && sql[i + 1] == '/')) ++i;
            if (i + 1 < sql.size()) i += 2;
            continue;
        }
        if (c == '\'') {
            ++i;
            while (i < sql.size()) {
                if (sql[i] == '\'') {
                    ++i;
                    if (i < sql.size() && sql[i] == '\'') {
                        ++i;
                        continue;
                    }
                    break;
                }
                ++i;
            }
            continue;
        }
        if (is_ident_char(c)) {
            size_t start = i;
            while (i < sql.size() && is_ident_char(sql[i])) ++i;
            tokens.insert(to_lower(sql.substr(start, i - start)));
            continue;
        }
        ++i;
    }
    return tokens;
}

Status exec_simple(sqlite3* db, const char* sql) {
    char* errmsg = nullptr;
    int rc = sqlite3_exec(db, sql, nullptr, nullptr, &errmsg);
    if (rc != SQLITE_OK) {
        std::string msg = errmsg ? errmsg : sqlite3_errmsg(db);
        if (errmsg) sqlite3_free(errmsg);
        return Status::Err(std::move(msg), rc);
    }
    return Status::Ok();
}

std::string file_ext_lower(std::string_view name) {
    size_t slash = name.rfind('/');
    std::string_view base = (slash == std::string_view::npos) ? name : name.substr(slash + 1);
    size_t dot = base.rfind('.');
    if (dot == std::string_view::npos || dot == 0 || dot + 1 >= base.size()) return "";
    return to_lower(base.substr(dot));
}

bool is_sensitive_name(std::string_view name) {
    std::string low = to_lower(name);
    if (low == ".git" || low == ".ssh" || low == ".aws") return true;
    if (low.starts_with(".env")) return true;
    return false;
}

bool is_ignored_dir_name(std::string_view name) {
    if (is_sensitive_name(name)) return true;
    static const std::unordered_set<std::string_view> kSkip = {
        ".git", "node_modules", ".cache", ".bun", ".cargo", ".rustup", ".npm",
        ".pnpm-store", ".yarn", ".venv", "venv", "__pycache__", ".mypy_cache",
        ".pytest_cache", "target", "dist", "build", ".next", ".nuxt", ".turbo",
        ".parcel-cache", ".gradle", ".idea", ".vscode", "AppData", "Library",
        ".local", ".agents", ".Trash", "$RECYCLE.BIN",
    };
    return kSkip.find(name) != kSkip.end();
}

bool is_likely_binary_filename(std::string_view name) {
    std::string ext = file_ext_lower(name);
    if (ext.empty()) return false;
    static const std::unordered_set<std::string> kBinExts = {
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".svgz",
        ".pdf", ".zip", ".gz", ".bz2", ".xz", ".zst", ".tar", ".7z", ".rar",
        ".exe", ".dll", ".so", ".dylib", ".com", ".o", ".a", ".obj", ".lib",
        ".pdb", ".wasm", ".ttf", ".otf", ".woff", ".woff2", ".eot",
        ".db", ".sqlite", ".sqlite3", ".pyc", ".pyo", ".class", ".jar",
        ".mp3", ".mp4", ".wav", ".ogg", ".mov", ".avi", ".mkv", ".webm",
    };
    return kBinExts.find(ext) != kBinExts.end();
}

std::vector<std::string> split_lines_qe(std::string_view text) {
    std::vector<std::string> lines;
    size_t pos = 0;
    while (pos <= text.size()) {
        size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) {
            if (pos < text.size()) {
                std::string_view tail = text.substr(pos);
                if (!tail.empty() && tail.back() == '\r') tail.remove_suffix(1);
                lines.emplace_back(tail);
            }
            break;
        }
        std::string_view line = text.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        lines.emplace_back(line);
        pos = nl + 1;
    }
    return lines;
}

// Opens a regular file at `rel_path` under `root_abs` without following symlinks
// in ANY path component (parent directories or leaf), preventing symlink escape races.
int open_regular_within_root_nofollow(const std::string& root_abs,
                                      std::string_view rel_path,
                                      struct stat* out_st) {
    if (root_abs.empty() || rel_path.empty()) return -1;
    int dir_flags = O_RDONLY;
#ifdef O_DIRECTORY
    dir_flags |= O_DIRECTORY;
#endif
    int dirfd = ::open(root_abs.c_str(), dir_flags);
    if (dirfd < 0) return -1;

    size_t pos = 0;
    while (pos < rel_path.size()) {
        size_t slash = rel_path.find('/', pos);
        bool is_leaf = (slash == std::string_view::npos);
        std::string_view comp = is_leaf ? rel_path.substr(pos) : rel_path.substr(pos, slash - pos);
        if (comp.empty() || comp == "." || comp == "..") {
            ::close(dirfd);
            return -1;
        }
        std::string comp_str(comp);
        if (!is_leaf) {
            int sub_flags = O_RDONLY;
#ifdef O_DIRECTORY
            sub_flags |= O_DIRECTORY;
#endif
#ifdef O_NOFOLLOW
            sub_flags |= O_NOFOLLOW;
#endif
            int next_fd = ::openat(dirfd, comp_str.c_str(), sub_flags);
            ::close(dirfd);
            if (next_fd < 0) return -1;
            struct stat dst {};
            if (::fstat(next_fd, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
                ::close(next_fd);
                return -1;
            }
            dirfd = next_fd;
            pos = slash + 1;
        } else {
            int file_flags = O_RDONLY;
#ifdef O_NOFOLLOW
            file_flags |= O_NOFOLLOW;
#endif
            int fd = ::openat(dirfd, comp_str.c_str(), file_flags);
            ::close(dirfd);
            if (fd < 0) return -1;
            struct stat fst {};
            if (::fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode)) {
                ::close(fd);
                return -1;
            }
            if (out_st) *out_st = fst;
            return fd;
        }
    }
    ::close(dirfd);
    return -1;
}

constexpr size_t kMaxSourceBindBytes = 256 * 1024;
constexpr size_t kMaxGitignoreBytes = 256 * 1024;

// Helper that binds UTF-8 text bounded to kMaxSourceBindBytes (setting source_truncated on cut)
// and verifies the sqlite3_bind_text return code so oversized values never silently become NULL.
Status bind_bounded_text(sqlite3_stmt* stmt,
                         int idx,
                         std::string_view text,
                         bool& source_truncated) {
    std::string_view sv = text;
    if (sv.size() > kMaxSourceBindBytes) {
        sv = utf8_safe_prefix(sv, kMaxSourceBindBytes);
        source_truncated = true;
    }
    int rc = sqlite3_bind_text(stmt, idx, sv.data(), static_cast<int>(sv.size()), SQLITE_TRANSIENT);
    if (rc != SQLITE_OK) {
        return Status::Err("Failed to bind source text column", rc);
    }
    return Status::Ok();
}

// Returns false if a .gitignore exists in this directory but cannot be safely loaded
// (e.g. symlink, unreadable, or > 256 KiB); caller must fail-closed by skipping this directory.
bool append_gitignore_patterns_for_dir(const std::string& root_abs,
                                       const std::string& rel_prefix,
                                       std::vector<std::string>& pats) {
    std::string gi_rel = rel_prefix.empty() ? ".gitignore" : (rel_prefix + "/.gitignore");
    std::string gi_abs = join_path(root_abs, gi_rel);
    struct stat lst {};
    if (lstat(gi_abs.c_str(), &lst) != 0) {
        return true;  // No .gitignore present in this directory
    }
    struct stat st {};
    int fd = open_regular_within_root_nofollow(root_abs, gi_rel, &st);
    if (fd < 0) return false;  // Present but symlink/unreadable -> fail closed
    if (st.st_size < 0 || static_cast<size_t>(st.st_size) > kMaxGitignoreBytes) {
        ::close(fd);
        return false;  // Oversized .gitignore -> fail closed rather than exposing ignored files
    }
    if (st.st_size == 0) {
        ::close(fd);
        return true;
    }
    std::string content;
    content.reserve(static_cast<size_t>(st.st_size));
    char buf[4096];
    while (content.size() <= kMaxGitignoreBytes) {
        ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n < 0) {
            ::close(fd);
            return false;
        }
        if (n == 0) break;
        content.append(buf, static_cast<size_t>(n));
    }
    ::close(fd);
    if (content.size() > kMaxGitignoreBytes) return false;

    std::string pfx = rel_prefix.empty() ? "" : (rel_prefix + "/");
    for (const auto& line_raw : split_lines_qe(content)) {
        std::string line = trim(line_raw);
        if (line.empty() || line[0] == '#' || line[0] == '!') continue;
        while (line.size() > 1 && line.back() == '/') line.pop_back();
        if (line.starts_with("./")) line = line.substr(2);
        bool anchored = false;
        if (line.starts_with("/")) {
            anchored = true;
            line = line.substr(1);
        }
        if (line.empty()) continue;
        pats.push_back(pfx + line);
        pats.push_back(pfx + line + "/**");
        if (!anchored) {
            pats.push_back(pfx + "**/" + line);
            pats.push_back(pfx + "**/" + line + "/**");
        }
    }
    return true;
}

bool is_ignored_rel_qe(const std::string& rel, const std::vector<std::string>& pats) {
    for (const auto& p : pats) {
        if (glob_match(p, rel)) return true;
    }
    return false;
}

bool probe_binary_and_count_lines(const std::string& root_abs,
                                  const std::string& rel_path,
                                  int64_t size_bytes,
                                  bool name_is_binary,
                                  int64_t deadline_ms,
                                  int64_t& total_scan_bytes,
                                  bool& timed_out,
                                  bool& hit_scan_cap,
                                  int64_t& out_lines) {
    out_lines = 0;
    if (name_is_binary) return true;
    if (size_bytes <= 0) return false;
    if (total_scan_bytes >= kMaxTotalScanBytes) {
        hit_scan_cap = true;
        return false;
    }

    int fd = open_regular_within_root_nofollow(root_abs, rel_path, nullptr);
    if (fd < 0) return false;

    char buf[8192];
    bool first_chunk = true;
    bool is_binary = false;
    int64_t newlines = 0;
    char last_byte = '\n';
    int64_t total_read = 0;
    int chunk_count = 0;

    while (true) {
        if ((++chunk_count & 15) == 0 && unix_now_ms() > deadline_ms) {
            timed_out = true;
            break;
        }
        ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n <= 0) break;
        total_scan_bytes += n;
        if (first_chunk) {
            size_t probe = static_cast<size_t>(n < 4096 ? n : 4096);
            if (std::memchr(buf, '\0', probe) != nullptr) {
                is_binary = true;
                break;
            }
            first_chunk = false;
        }
        if (total_read >= kMaxLineCountBytes || total_scan_bytes >= kMaxTotalScanBytes) {
            if (total_scan_bytes >= kMaxTotalScanBytes) hit_scan_cap = true;
            break;
        }
        for (ssize_t i = 0; i < n; ++i) {
            if (buf[i] == '\n') ++newlines;
        }
        last_byte = buf[n - 1];
        total_read += n;
    }
    ::close(fd);

    if (is_binary) {
        out_lines = 0;
        return true;
    }
    if (total_read > 0 && last_byte != '\n' && total_read < kMaxLineCountBytes &&
        total_scan_bytes < kMaxTotalScanBytes) {
        ++newlines;
    }
    out_lines = newlines;
    return false;
}

void walk_repo_files_recursive(const std::string& root_abs,
                               const std::string& rel_prefix,
                               const std::vector<std::string>& parent_ignore_pats,
                               std::vector<RepoFileRow>& out_rows,
                               size_t max_files,
                               int64_t deadline_ms,
                               int64_t& total_scan_bytes,
                               bool& timed_out,
                               bool& hit_cap,
                               bool& stop_walk,
                               int depth = 0,
                               int max_depth = 64) {
    if (timed_out || stop_walk) return;
    if (depth > max_depth) {
        hit_cap = true;
        return;
    }
    if (unix_now_ms() > deadline_ms) {
        timed_out = true;
        return;
    }
    std::string cur_dir = rel_prefix.empty() ? root_abs : join_path(root_abs, rel_prefix);
    DIR* dir = opendir(cur_dir.c_str());
    if (!dir) return;

    // Load nested .gitignore rules relative to this directory (fail-closed if unreadable/oversized).
    std::vector<std::string> local_pats = parent_ignore_pats;
    if (!append_gitignore_patterns_for_dir(root_abs, rel_prefix, local_pats)) {
        closedir(dir);
        hit_cap = true;
        return;
    }

    struct QeDirEnt {
        std::string name;
        unsigned char d_type = DT_UNKNOWN;
    };
    std::vector<QeDirEnt> entries;
    while (struct dirent* ent = readdir(dir)) {
        const char* dn = ent->d_name;
        if (dn[0] == '.' && (dn[1] == '\0' || (dn[1] == '.' && dn[2] == '\0'))) continue;
        entries.push_back(QeDirEnt{dn, ent->d_type});
    }
    closedir(dir);
    std::sort(entries.begin(), entries.end(),
              [](const QeDirEnt& a, const QeDirEnt& b) { return a.name < b.name; });

    for (const auto& entry : entries) {
        if (timed_out || stop_walk) break;
        if (unix_now_ms() > deadline_ms) {
            timed_out = true;
            break;
        }
        if (entry.d_type == DT_LNK) continue;
        if (is_sensitive_name(entry.name)) continue;
        if (entry.d_type == DT_DIR && is_ignored_dir_name(entry.name)) continue;

        std::string rel = rel_prefix.empty() ? entry.name : (rel_prefix + "/" + entry.name);
        if (!local_pats.empty() && is_ignored_rel_qe(rel, local_pats)) continue;

        std::string abs = join_path(root_abs, rel);
        if (entry.d_type == DT_DIR) {
            if (depth < max_depth) {
                walk_repo_files_recursive(root_abs, rel, local_pats, out_rows, max_files,
                                          deadline_ms, total_scan_bytes, timed_out, hit_cap,
                                          stop_walk, depth + 1, max_depth);
            } else {
                hit_cap = true;
            }
            continue;
        }

        struct stat st {};
        if (lstat(abs.c_str(), &st) != 0) continue;
        if (S_ISLNK(st.st_mode)) continue;
        if (S_ISDIR(st.st_mode)) {
            if (is_ignored_dir_name(entry.name)) continue;
            if (depth < max_depth) {
                walk_repo_files_recursive(root_abs, rel, local_pats, out_rows, max_files,
                                          deadline_ms, total_scan_bytes, timed_out, hit_cap,
                                          stop_walk, depth + 1, max_depth);
            } else {
                hit_cap = true;
            }
            continue;
        }
        if (!S_ISREG(st.st_mode)) continue;

        if (out_rows.size() >= max_files) {
            hit_cap = true;
            stop_walk = true;
            break;
        }

        RepoFileRow row;
        row.path = rel;
        row.ext = file_ext_lower(row.path);
        row.size_bytes = static_cast<int64_t>(st.st_size);
        row.mtime_sec = static_cast<int64_t>(st.st_mtime);
        bool name_bin = is_likely_binary_filename(entry.name);
        row.is_binary = probe_binary_and_count_lines(root_abs, rel, row.size_bytes, name_bin,
                                                      deadline_ms, total_scan_bytes, timed_out,
                                                      hit_cap, row.line_count);
        if (timed_out) break;
        out_rows.push_back(std::move(row));
    }
}

std::vector<RepoSymbolRow> parse_outline_symbols(std::string_view outline) {
    std::vector<RepoSymbolRow> syms;
    for (const auto& line : split_lines_qe(outline)) {
        if (line.empty() || line[0] == '(' || line.starts_with("[Outline:") ||
            line.starts_with("...(outline capped")) {
            continue;
        }
        size_t sep = line.find(": ");
        if (sep == std::string::npos || sep == 0) continue;
        bool all_digits = true;
        int64_t lnum = 0;
        for (size_t i = 0; i < sep; ++i) {
            unsigned char c = static_cast<unsigned char>(line[i]);
            if (!std::isdigit(c)) {
                all_digits = false;
                break;
            }
            if (lnum < 100000000) lnum = lnum * 10 + (c - '0');
        }
        if (!all_digits || lnum <= 0) continue;
        syms.push_back(RepoSymbolRow{lnum, line.substr(sep + 2)});
    }
    return syms;
}

Status bind_params_json(sqlite3_stmt* stmt, const std::string& params_json) {
    std::string trimmed = trim(params_json);
    if (trimmed.empty()) trimmed = "[]";

    yyjson_doc* doc = yyjson_read(trimmed.c_str(), trimmed.size(), 0);
    if (!doc) {
        return Status::Err("Invalid JSON in query params");
    }
    yyjson_val* root = yyjson_doc_get_root(doc);
    if (!yyjson_is_arr(root)) {
        yyjson_doc_free(doc);
        return Status::Err("Query params must be a JSON array");
    }

    int expected = sqlite3_bind_parameter_count(stmt);
    size_t got = yyjson_arr_size(root);
    if (static_cast<int>(got) != expected) {
        yyjson_doc_free(doc);
        return Status::Err("Parameter count mismatch: query expects " +
                           std::to_string(expected) + ", got " + std::to_string(got));
    }

    size_t idx = 0;
    size_t max_n = 0;
    yyjson_val* item = nullptr;
    yyjson_arr_foreach(root, idx, max_n, item) {
        int bidx = static_cast<int>(idx + 1);
        int rc = SQLITE_OK;
        if (yyjson_is_null(item)) {
            rc = sqlite3_bind_null(stmt, bidx);
        } else if (yyjson_is_bool(item)) {
            rc = sqlite3_bind_int64(stmt, bidx, yyjson_get_bool(item) ? 1 : 0);
        } else if (yyjson_is_sint(item)) {
            rc = sqlite3_bind_int64(stmt, bidx, yyjson_get_sint(item));
        } else if (yyjson_is_uint(item)) {
            rc = sqlite3_bind_int64(stmt, bidx, static_cast<int64_t>(yyjson_get_uint(item)));
        } else if (yyjson_is_real(item)) {
            rc = sqlite3_bind_double(stmt, bidx, yyjson_get_real(item));
        } else if (yyjson_is_str(item)) {
            const char* s = yyjson_get_str(item);
            size_t len = yyjson_get_len(item);
            rc = sqlite3_bind_text(stmt, bidx, s, static_cast<int>(len), SQLITE_TRANSIENT);
        } else {
            size_t wlen = 0;
            char* raw = yyjson_val_write(item, 0, &wlen);
            if (!raw) {
                yyjson_doc_free(doc);
                return Status::Err("Failed to serialize object/array query parameter");
            }
            rc = sqlite3_bind_text(stmt, bidx, raw, static_cast<int>(wlen), SQLITE_TRANSIENT);
            std::free(raw);
        }
        if (rc != SQLITE_OK) {
            yyjson_doc_free(doc);
            return Status::Err("Failed to bind parameter " + std::to_string(bidx), rc);
        }
    }

    yyjson_doc_free(doc);
    return Status::Ok();
}

bool is_finite_double(double d) {
    return (d == d) && ((d - d) == 0.0);
}

void add_schema_table(yyjson_mut_doc* doc,
                      yyjson_mut_val* tables,
                      const char* name,
                      const char* desc,
                      const std::vector<std::pair<const char*, const char*>>& cols) {
    yyjson_mut_val* t = yyjson_mut_obj(doc);
    yyjson_mut_obj_add_str(doc, t, "name", name);
    yyjson_mut_obj_add_str(doc, t, "description", desc);
    yyjson_mut_val* carr = yyjson_mut_arr(doc);
    for (const auto& [cname, ctype] : cols) {
        yyjson_mut_val* cobj = yyjson_mut_obj(doc);
        yyjson_mut_obj_add_str(doc, cobj, "name", cname);
        yyjson_mut_obj_add_str(doc, cobj, "type", ctype);
        yyjson_mut_arr_append(carr, cobj);
    }
    yyjson_mut_obj_add_val(doc, t, "columns", carr);
    yyjson_mut_arr_append(tables, t);
}

}  // namespace qe_detail

QueryEngine::QueryEngine(Store* store, std::string session_id, std::string workspace_dir)
    : store_(store),
      session_id_(std::move(session_id)),
      workspace_dir_(std::move(workspace_dir)) {}

std::string QueryEngine::schema_description_json() {
    qe_detail::MutDocGuard doc_guard{yyjson_mut_doc_new(nullptr)};
    yyjson_mut_doc* doc = doc_guard.doc;
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);

    yyjson_mut_val* tables = yyjson_mut_arr(doc);
    qe_detail::add_schema_table(
        doc, tables, "tool_audit",
        "Current session tool audit log (up to 5000 rows, oldest first).",
        {{"id", "TEXT"},
         {"parent_call_id", "TEXT"},
         {"tool_name", "TEXT"},
         {"decision", "TEXT"},
         {"duration_ms", "INTEGER"},
         {"is_error", "INTEGER"},
         {"args_json", "TEXT"},
         {"result_summary", "TEXT"},
         {"created_at", "INTEGER"}});

    qe_detail::add_schema_table(
        doc, tables, "messages",
        "Current session messages with token counts and 512-byte content preview.",
        {{"id", "TEXT"},
         {"seq", "INTEGER"},
         {"role", "TEXT"},
         {"tokens_in", "INTEGER"},
         {"tokens_out", "INTEGER"},
         {"char_len", "INTEGER"},
         {"content_preview", "TEXT"},
         {"created_at", "INTEGER"}});

    qe_detail::add_schema_table(
        doc, tables, "session_kv",
        "Current session key-value entries backing session.state.",
        {{"key", "TEXT"}, {"value_json", "TEXT"}});

    qe_detail::add_schema_table(
        doc, tables, "repo_files",
        "Workspace files honoring .gitignore (skips .git, .ssh, .aws, .env*, build/cache dirs).",
        {{"path", "TEXT"},
         {"ext", "TEXT"},
         {"size_bytes", "INTEGER"},
         {"line_count", "INTEGER"},
         {"mtime_sec", "INTEGER"},
         {"is_binary", "INTEGER"}});

    qe_detail::add_schema_table(
        doc, tables, "repo_symbols",
        "Lexical declarations extracted via outline scanner for non-binary source files.",
        {{"path", "TEXT"}, {"line", "INTEGER"}, {"signature", "TEXT"}});

    yyjson_mut_obj_add_val(doc, root, "tables", tables);
    yyjson_mut_obj_add_str(
        doc, root, "notes",
        "Read-only ephemeral :memory: SQLite. Single SELECT/WITH statement with ? params.");
    return serialize_mut(doc);
}

Status QueryEngine::populate_tool_audit(sqlite3* mem_db, bool& source_truncated) {
    Status s = qe_detail::exec_simple(
        mem_db,
        "CREATE TABLE tool_audit("
        "id TEXT, parent_call_id TEXT, tool_name TEXT, decision TEXT, "
        "duration_ms INTEGER, is_error INTEGER, args_json TEXT, result_summary TEXT, "
        "created_at INTEGER);");
    if (!s.ok()) return s;
    if (!store_ || !store_->is_open() || session_id_.empty()) return Status::Ok();

    auto rows = store_->list_tool_audit(session_id_, qe_detail::kMaxToolAuditRows + 1);
    if (!rows.ok()) return Status::Err(rows.error->message, rows.error->code);
    if (rows.value->size() > static_cast<size_t>(qe_detail::kMaxToolAuditRows)) {
        source_truncated = true;
        rows.value->resize(static_cast<size_t>(qe_detail::kMaxToolAuditRows));
    }

    s = qe_detail::exec_simple(mem_db, "BEGIN;");
    if (!s.ok()) return s;

    qe_detail::StmtGuard sg;
    const char* ins =
        "INSERT INTO tool_audit VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)";
    if (sqlite3_prepare_v2(mem_db, ins, -1, &sg.stmt, nullptr) != SQLITE_OK) {
        (void)qe_detail::exec_simple(mem_db, "ROLLBACK;");
        return Status::Err(sqlite3_errmsg(mem_db));
    }

    for (const auto& r : *rows.value) {
        sqlite3_reset(sg.stmt);
        sqlite3_clear_bindings(sg.stmt);
        Status bs = qe_detail::bind_bounded_text(sg.stmt, 1, r.id, source_truncated);
        if (bs.ok()) bs = qe_detail::bind_bounded_text(sg.stmt, 2, r.parent_call_id, source_truncated);
        if (bs.ok()) bs = qe_detail::bind_bounded_text(sg.stmt, 3, r.tool_name, source_truncated);
        if (bs.ok()) bs = qe_detail::bind_bounded_text(sg.stmt, 4, r.decision, source_truncated);
        if (bs.ok()) sqlite3_bind_int64(sg.stmt, 5, r.duration_ms);
        if (bs.ok()) sqlite3_bind_int64(sg.stmt, 6, r.is_error ? 1 : 0);
        if (bs.ok()) bs = qe_detail::bind_bounded_text(sg.stmt, 7, r.args_json, source_truncated);
        if (bs.ok()) bs = qe_detail::bind_bounded_text(sg.stmt, 8, r.result_summary, source_truncated);
        if (bs.ok()) sqlite3_bind_int64(sg.stmt, 9, r.created_at);
        if (!bs.ok()) {
            (void)qe_detail::exec_simple(mem_db, "ROLLBACK;");
            return bs;
        }
        if (sqlite3_step(sg.stmt) != SQLITE_DONE) {
            (void)qe_detail::exec_simple(mem_db, "ROLLBACK;");
            return Status::Err(sqlite3_errmsg(mem_db));
        }
    }
    return qe_detail::exec_simple(mem_db, "COMMIT;");
}

Status QueryEngine::populate_messages(sqlite3* mem_db) {
    Status s = qe_detail::exec_simple(
        mem_db,
        "CREATE TABLE messages("
        "id TEXT, seq INTEGER, role TEXT, tokens_in INTEGER, tokens_out INTEGER, "
        "char_len INTEGER, content_preview TEXT, created_at INTEGER);");
    if (!s.ok()) return s;
    if (!store_ || !store_->is_open() || session_id_.empty()) return Status::Ok();

    auto rows = store_->load_messages(session_id_);
    if (!rows.ok()) return Status::Err(rows.error->message, rows.error->code);

    s = qe_detail::exec_simple(mem_db, "BEGIN;");
    if (!s.ok()) return s;

    qe_detail::StmtGuard sg;
    const char* ins = "INSERT INTO messages VALUES(?, ?, ?, ?, ?, ?, ?, ?)";
    if (sqlite3_prepare_v2(mem_db, ins, -1, &sg.stmt, nullptr) != SQLITE_OK) {
        (void)qe_detail::exec_simple(mem_db, "ROLLBACK;");
        return Status::Err(sqlite3_errmsg(mem_db));
    }

    for (const auto& m : *rows.value) {
        sqlite3_reset(sg.stmt);
        sqlite3_clear_bindings(sg.stmt);
        std::string_view preview =
            qe_detail::utf8_safe_prefix(m.content_json, qe_detail::kMessagePreviewBytes);
        sqlite3_bind_text(sg.stmt, 1, m.id.data(), static_cast<int>(m.id.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(sg.stmt, 2, m.seq);
        sqlite3_bind_text(sg.stmt, 3, m.role.data(), static_cast<int>(m.role.size()),
                          SQLITE_TRANSIENT);
        sqlite3_bind_int64(sg.stmt, 4, m.tokens_in);
        sqlite3_bind_int64(sg.stmt, 5, m.tokens_out);
        sqlite3_bind_int64(sg.stmt, 6, static_cast<int64_t>(m.content_json.size()));
        sqlite3_bind_text(sg.stmt, 7, preview.data(), static_cast<int>(preview.size()),
                          SQLITE_TRANSIENT);
        sqlite3_bind_int64(sg.stmt, 8, m.created_at);
        if (sqlite3_step(sg.stmt) != SQLITE_DONE) {
            (void)qe_detail::exec_simple(mem_db, "ROLLBACK;");
            return Status::Err(sqlite3_errmsg(mem_db));
        }
    }
    return qe_detail::exec_simple(mem_db, "COMMIT;");
}

Status QueryEngine::populate_session_kv(sqlite3* mem_db, bool& source_truncated) {
    Status s = qe_detail::exec_simple(
        mem_db,
        "CREATE TABLE session_kv(key TEXT, value_json TEXT);");
    if (!s.ok()) return s;
    if (!store_ || !store_->is_open() || session_id_.empty()) return Status::Ok();

    auto keys = store_->kv_keys(session_id_);
    if (!keys.ok()) return Status::Err(keys.error->message, keys.error->code);

    s = qe_detail::exec_simple(mem_db, "BEGIN;");
    if (!s.ok()) return s;

    qe_detail::StmtGuard sg;
    const char* ins = "INSERT INTO session_kv VALUES(?, ?)";
    if (sqlite3_prepare_v2(mem_db, ins, -1, &sg.stmt, nullptr) != SQLITE_OK) {
        (void)qe_detail::exec_simple(mem_db, "ROLLBACK;");
        return Status::Err(sqlite3_errmsg(mem_db));
    }

    for (const auto& k : *keys.value) {
        auto val = store_->kv_get(session_id_, k);
        if (!val.ok() || !val.value->has_value()) continue;
        const std::string& vj = **val.value;
        sqlite3_reset(sg.stmt);
        sqlite3_clear_bindings(sg.stmt);
        Status bs = qe_detail::bind_bounded_text(sg.stmt, 1, k, source_truncated);
        if (bs.ok()) bs = qe_detail::bind_bounded_text(sg.stmt, 2, vj, source_truncated);
        if (!bs.ok()) {
            (void)qe_detail::exec_simple(mem_db, "ROLLBACK;");
            return bs;
        }
        if (sqlite3_step(sg.stmt) != SQLITE_DONE) {
            (void)qe_detail::exec_simple(mem_db, "ROLLBACK;");
            return Status::Err(sqlite3_errmsg(mem_db));
        }
    }
    return qe_detail::exec_simple(mem_db, "COMMIT;");
}

Result<std::vector<RepoFileRow>> QueryEngine::get_or_scan_repo_files(const QueryLimits& limits,
                                                                     int64_t deadline_ms,
                                                                     bool& out_truncated) {
    out_truncated = false;
    if (workspace_dir_.empty()) return Result<std::vector<RepoFileRow>>::Ok({});
    int64_t now_ms = unix_now_ms();
    {
        std::lock_guard<std::mutex> lock(cache_mu_);
        if (files_cached_at_ms_ > 0 && (now_ms - files_cached_at_ms_) < qe_detail::kFilesCacheTtlMs &&
            (files_cached_limit_ >= limits.max_repo_files || !files_cached_truncated_)) {
            if (cached_files_.size() <= limits.max_repo_files) {
                out_truncated = files_cached_truncated_;
                return Result<std::vector<RepoFileRow>>::Ok(cached_files_);
            }
            out_truncated = true;
            return Result<std::vector<RepoFileRow>>::Ok(std::vector<RepoFileRow>(
                cached_files_.begin(),
                cached_files_.begin() + static_cast<std::ptrdiff_t>(limits.max_repo_files)));
        }
    }

    std::vector<std::string> root_pats;
    std::vector<RepoFileRow> scanned;
    int64_t total_scan_bytes = 0;
    bool timed_out = false;
    bool hit_cap = false;
    bool stop_walk = false;
    qe_detail::walk_repo_files_recursive(workspace_dir_, "", root_pats, scanned,
                                         limits.max_repo_files, deadline_ms,
                                         total_scan_bytes, timed_out, hit_cap, stop_walk);
    if (timed_out) {
        return Result<std::vector<RepoFileRow>>::Err(
            "SQL query timed out during workspace file scan");
    }

    out_truncated = hit_cap;
    {
        std::lock_guard<std::mutex> lock(cache_mu_);
        cached_files_ = scanned;
        files_cached_at_ms_ = unix_now_ms();
        files_cached_limit_ = limits.max_repo_files;
        files_cached_truncated_ = hit_cap;
    }
    return Result<std::vector<RepoFileRow>>::Ok(std::move(scanned));
}

Status QueryEngine::populate_repo_files(sqlite3* mem_db,
                                        const QueryLimits& limits,
                                        int64_t deadline_ms,
                                        bool& source_truncated) {
    Status s = qe_detail::exec_simple(
        mem_db,
        "CREATE TABLE repo_files("
        "path TEXT, ext TEXT, size_bytes INTEGER, line_count INTEGER, "
        "mtime_sec INTEGER, is_binary INTEGER);");
    if (!s.ok()) return s;
    if (workspace_dir_.empty()) return Status::Ok();

    bool files_trunc = false;
    auto files_res = get_or_scan_repo_files(limits, deadline_ms, files_trunc);
    if (!files_res.ok()) return Status::Err(files_res.error->message, files_res.error->code);
    if (files_trunc) source_truncated = true;
    const auto& files = *files_res.value;
    s = qe_detail::exec_simple(mem_db, "BEGIN;");
    if (!s.ok()) return s;

    qe_detail::StmtGuard sg;
    const char* ins = "INSERT INTO repo_files VALUES(?, ?, ?, ?, ?, ?)";
    if (sqlite3_prepare_v2(mem_db, ins, -1, &sg.stmt, nullptr) != SQLITE_OK) {
        (void)qe_detail::exec_simple(mem_db, "ROLLBACK;");
        return Status::Err(sqlite3_errmsg(mem_db));
    }

    for (const auto& f : files) {
        if (unix_now_ms() > deadline_ms) {
            (void)qe_detail::exec_simple(mem_db, "ROLLBACK;");
            return Status::Err("SQL query timed out while populating repo_files");
        }
        sqlite3_reset(sg.stmt);
        sqlite3_clear_bindings(sg.stmt);
        sqlite3_bind_text(sg.stmt, 1, f.path.data(), static_cast<int>(f.path.size()),
                          SQLITE_TRANSIENT);
        sqlite3_bind_text(sg.stmt, 2, f.ext.data(), static_cast<int>(f.ext.size()),
                          SQLITE_TRANSIENT);
        sqlite3_bind_int64(sg.stmt, 3, f.size_bytes);
        sqlite3_bind_int64(sg.stmt, 4, f.line_count);
        sqlite3_bind_int64(sg.stmt, 5, f.mtime_sec);
        sqlite3_bind_int64(sg.stmt, 6, f.is_binary ? 1 : 0);
        if (sqlite3_step(sg.stmt) != SQLITE_DONE) {
            (void)qe_detail::exec_simple(mem_db, "ROLLBACK;");
            return Status::Err(sqlite3_errmsg(mem_db));
        }
    }
    return qe_detail::exec_simple(mem_db, "COMMIT;");
}

Status QueryEngine::populate_repo_symbols(sqlite3* mem_db,
                                          const QueryLimits& limits,
                                          int64_t deadline_ms,
                                          bool& source_truncated) {
    Status s = qe_detail::exec_simple(
        mem_db,
        "CREATE TABLE repo_symbols(path TEXT, line INTEGER, signature TEXT);");
    if (!s.ok()) return s;
    if (workspace_dir_.empty()) return Status::Ok();

    bool files_trunc = false;
    auto files_res = get_or_scan_repo_files(limits, deadline_ms, files_trunc);
    if (!files_res.ok()) return Status::Err(files_res.error->message, files_res.error->code);
    if (files_trunc) source_truncated = true;
    const auto& files = *files_res.value;
    s = qe_detail::exec_simple(mem_db, "BEGIN;");
    if (!s.ok()) return s;

    qe_detail::StmtGuard sg;
    const char* ins = "INSERT INTO repo_symbols VALUES(?, ?, ?)";
    if (sqlite3_prepare_v2(mem_db, ins, -1, &sg.stmt, nullptr) != SQLITE_OK) {
        (void)qe_detail::exec_simple(mem_db, "ROLLBACK;");
        return Status::Err(sqlite3_errmsg(mem_db));
    }

    size_t scanned_count = 0;
    int64_t total_sym_bytes = 0;
    for (const auto& f : files) {
        if (unix_now_ms() > deadline_ms) {
            (void)qe_detail::exec_simple(mem_db, "ROLLBACK;");
            return Status::Err("SQL query timed out while populating repo_symbols");
        }
        if (f.is_binary || f.size_bytes <= 0 || f.size_bytes > qe_detail::kMaxSymbolFileBytes) {
            continue;
        }
        if (scanned_count >= limits.max_symbol_files ||
            total_sym_bytes >= qe_detail::kMaxTotalScanBytes) {
            source_truncated = true;
            break;
        }
        ++scanned_count;

        // Open component-by-component with O_NOFOLLOW from workspace_dir_ so neither
        // parent directories nor leaf files can escape the workspace via symlink swap.
        struct stat fst {};
        int fd = qe_detail::open_regular_within_root_nofollow(workspace_dir_, f.path, &fst);
        if (fd < 0) continue;
        if (fst.st_size <= 0 || fst.st_size > qe_detail::kMaxSymbolFileBytes) {
            ::close(fd);
            continue;
        }

        FileStamp stamp;
        stamp.valid = true;
        stamp.mtime_sec = static_cast<int64_t>(fst.st_mtime);
        stamp.size = static_cast<int64_t>(fst.st_size);

        std::vector<RepoSymbolRow> syms;
        bool cache_hit = false;
        {
            std::lock_guard<std::mutex> lock(cache_mu_);
            auto it = cached_symbols_.find(f.path);
            if (it != cached_symbols_.end() && it->second.stamp == stamp) {
                syms = it->second.symbols;
                cache_hit = true;
            }
        }

        if (!cache_hit) {
            std::string raw;
            raw.reserve(static_cast<size_t>(fst.st_size));
            char buf[8192];
            bool read_ok = true;
            bool is_bin = false;
            while (raw.size() <= static_cast<size_t>(qe_detail::kMaxSymbolFileBytes)) {
                ssize_t n = ::read(fd, buf, sizeof(buf));
                if (n < 0) {
                    read_ok = false;
                    break;
                }
                if (n == 0) break;
                if (raw.empty()) {
                    size_t probe = static_cast<size_t>(n < 4096 ? n : 4096);
                    if (std::memchr(buf, '\0', probe) != nullptr) {
                        is_bin = true;
                        break;
                    }
                }
                raw.append(buf, static_cast<size_t>(n));
                total_sym_bytes += n;
            }
            ::close(fd);
            if (!read_ok || is_bin ||
                raw.size() > static_cast<size_t>(qe_detail::kMaxSymbolFileBytes)) {
                continue;
            }
            auto lines = qe_detail::split_lines_qe(raw);
            std::string outline =
                extract_file_outline(f.path, lines, qe_detail::kMaxOutlineEntriesPerFile);
            syms = qe_detail::parse_outline_symbols(outline);
            std::lock_guard<std::mutex> lock(cache_mu_);
            cached_symbols_[f.path] = CachedSymbols{stamp, syms};
        } else {
            ::close(fd);
        }

        for (const auto& sym : syms) {
            sqlite3_reset(sg.stmt);
            sqlite3_clear_bindings(sg.stmt);
            sqlite3_bind_text(sg.stmt, 1, f.path.data(), static_cast<int>(f.path.size()),
                              SQLITE_TRANSIENT);
            sqlite3_bind_int64(sg.stmt, 2, sym.line);
            sqlite3_bind_text(sg.stmt, 3, sym.signature.data(),
                              static_cast<int>(sym.signature.size()), SQLITE_TRANSIENT);
            if (sqlite3_step(sg.stmt) != SQLITE_DONE) {
                (void)qe_detail::exec_simple(mem_db, "ROLLBACK;");
                return Status::Err(sqlite3_errmsg(mem_db));
            }
        }
    }
    return qe_detail::exec_simple(mem_db, "COMMIT;");
}

bool QueryEngine::ensure_tables_needed(sqlite3* mem_db,
                                       std::string_view sql,
                                       const QueryLimits& limits,
                                       int64_t deadline_ms,
                                       bool& source_truncated,
                                       Status& err) {
    auto tokens = qe_detail::collect_ident_tokens(sql);
    if (tokens.count("tool_audit")) {
        err = populate_tool_audit(mem_db, source_truncated);
        if (!err.ok()) return false;
    }
    if (tokens.count("messages")) {
        err = populate_messages(mem_db);
        if (!err.ok()) return false;
    }
    if (tokens.count("session_kv")) {
        err = populate_session_kv(mem_db, source_truncated);
        if (!err.ok()) return false;
    }
    if (tokens.count("repo_files")) {
        err = populate_repo_files(mem_db, limits, deadline_ms, source_truncated);
        if (!err.ok()) return false;
    }
    if (tokens.count("repo_symbols")) {
        err = populate_repo_symbols(mem_db, limits, deadline_ms, source_truncated);
        if (!err.ok()) return false;
    }
    err = Status::Ok();
    return true;
}

Result<std::string> QueryEngine::execute_json(std::string_view sql,
                                              const std::string& params_json,
                                              const QueryLimits& limits) {
    int64_t t0 = unix_now_ms();
    int effective_timeout_ms = limits.timeout_ms > 0 ? limits.timeout_ms : 5000;
    int64_t deadline_ms = t0 + effective_timeout_ms;

    // 1. Strict leading-token guard (must be SELECT or WITH).
    Status lead = qe_detail::validate_leading_keyword(sql);
    if (!lead.ok()) {
        return Result<std::string>::Err(lead.error->message, lead.error->code);
    }

    // 2. Open fresh isolated :memory: SQLite database (zero access to state.db).
    qe_detail::DbGuard dbg;
    if (sqlite3_open(":memory:", &dbg.db) != SQLITE_OK) {
        std::string msg = dbg.db ? sqlite3_errmsg(dbg.db) : "Failed to open :memory: SQLite DB";
        return Result<std::string>::Err(std::move(msg));
    }
    // Bound :memory: database growth (4096 pages * 4 KiB = 16 MiB) before table population.
    (void)qe_detail::exec_simple(dbg.db, "PRAGMA max_page_count = 4096;");

    // 3. Lazily populate only referenced tables (honoring deadline_ms and tracking scan caps).
    bool source_truncated = false;
    Status pop_err;
    if (!ensure_tables_needed(dbg.db, sql, limits, deadline_ms, source_truncated, pop_err)) {
        return Result<std::string>::Err(pop_err.error->message, pop_err.error->code);
    }

    // Apply SQLite allocation/depth caps before preparing & stepping caller-supplied SQL
    // so randomblob()/recursive CTEs cannot exhaust memory.
    sqlite3_limit(dbg.db, SQLITE_LIMIT_LENGTH, static_cast<int>(qe_detail::kMaxSourceBindBytes));
    sqlite3_limit(dbg.db, SQLITE_LIMIT_SQL_LENGTH, static_cast<int>(qe_detail::kMaxSqlBytes));
    sqlite3_limit(dbg.db, SQLITE_LIMIT_EXPR_DEPTH, 100);

    // 4. Prepare single statement and enforce read-only semantics.
    qe_detail::StmtGuard sg;
    const char* tail_ptr = nullptr;
    int prep_rc = sqlite3_prepare_v2(dbg.db, sql.data(), static_cast<int>(sql.size()),
                                     &sg.stmt, &tail_ptr);
    if (prep_rc != SQLITE_OK) {
        return Result<std::string>::Err(sqlite3_errmsg(dbg.db), prep_rc);
    }
    if (!sg.stmt) {
        return Result<std::string>::Err("SQL query produced no executable statement");
    }

    if (tail_ptr) {
        size_t consumed = static_cast<size_t>(tail_ptr - sql.data());
        if (consumed < sql.size()) {
            Status tail_st = qe_detail::validate_single_statement_tail(sql.substr(consumed));
            if (!tail_st.ok()) {
                return Result<std::string>::Err(tail_st.error->message, tail_st.error->code);
            }
        }
    }

    if (sqlite3_stmt_readonly(sg.stmt) == 0) {
        return Result<std::string>::Err("Rejected non-read-only SQL statement");
    }

    // 5. Bind parameters from JSON array.
    Status bind_st = qe_detail::bind_params_json(sg.stmt, params_json);
    if (!bind_st.ok()) {
        return Result<std::string>::Err(bind_st.error->message, bind_st.error->code);
    }

    // 6. Step rows with typed JSON serialization, strict byte/row caps, and background watchdog.
    int64_t remaining_ms = deadline_ms - unix_now_ms();
    if (remaining_ms <= 0) {
        return Result<std::string>::Err(
            "SQL query timed out after " + std::to_string(effective_timeout_ms) + " ms");
    }

    int col_count = sqlite3_column_count(sg.stmt);
    std::vector<std::string> col_names;
    col_names.reserve(static_cast<size_t>(col_count));
    for (int i = 0; i < col_count; ++i) {
        const char* cn = sqlite3_column_name(sg.stmt, i);
        col_names.emplace_back(cn ? cn : ("col_" + std::to_string(i)));
    }

    qe_detail::MutDocGuard doc_guard{yyjson_mut_doc_new(nullptr)};
    yyjson_mut_doc* doc = doc_guard.doc;
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);

    yyjson_mut_val* cols_arr = yyjson_mut_arr(doc);
    for (const auto& cn : col_names) {
        yyjson_mut_arr_add_str(doc, cols_arr, cn.c_str());
    }
    yyjson_mut_obj_add_val(doc, root, "columns", cols_arr);

    yyjson_mut_val* rows_arr = yyjson_mut_arr(doc);
    yyjson_mut_obj_add_val(doc, root, "rows", rows_arr);
    yyjson_mut_val* trunc_val = yyjson_mut_bool(doc, true);
    yyjson_mut_obj_add_val(doc, root, "truncated", trunc_val);
    yyjson_mut_val* dur_val = yyjson_mut_sint(doc, 9999999);
    yyjson_mut_obj_add_val(doc, root, "duration_ms", dur_val);

    // Measure exact serialized envelope size with empty rows.
    size_t used_bytes = 0;
    {
        size_t env_len = 0;
        char* env_raw = yyjson_mut_write(doc, 0, &env_len);
        if (!env_raw) {
            return Result<std::string>::Err("Failed to serialize query response envelope");
        }
        used_bytes = env_len;
        std::free(env_raw);
    }

    bool truncated = source_truncated;
    size_t row_count = 0;

    qe_detail::QueryWatchdog watchdog(dbg.db, remaining_ms);
    while (true) {
        if (watchdog.did_timeout() || unix_now_ms() > deadline_ms) {
            watchdog.stop();
            return Result<std::string>::Err(
                "SQL query timed out after " + std::to_string(effective_timeout_ms) + " ms");
        }

        int rc = sqlite3_step(sg.stmt);
        if (rc == SQLITE_DONE) break;
        if (rc == SQLITE_INTERRUPT || watchdog.did_timeout()) {
            watchdog.stop();
            return Result<std::string>::Err(
                "SQL query timed out after " + std::to_string(effective_timeout_ms) + " ms");
        }
        if (rc != SQLITE_ROW) {
            watchdog.stop();
            std::string msg = sqlite3_errmsg(dbg.db);
            return Result<std::string>::Err(std::move(msg), rc);
        }

        if (row_count >= limits.max_rows || used_bytes >= limits.max_result_bytes) {
            truncated = true;
            break;
        }

        yyjson_mut_val* row_obj = yyjson_mut_obj(doc);
        for (int i = 0; i < col_count; ++i) {
            const char* key = col_names[static_cast<size_t>(i)].c_str();
            int col_type = sqlite3_column_type(sg.stmt, i);
            switch (col_type) {
                case SQLITE_INTEGER:
                    yyjson_mut_obj_add_sint(doc, row_obj, key, sqlite3_column_int64(sg.stmt, i));
                    break;
                case SQLITE_FLOAT: {
                    double dv = sqlite3_column_double(sg.stmt, i);
                    if (qe_detail::is_finite_double(dv)) {
                        yyjson_mut_obj_add_real(doc, row_obj, key, dv);
                    } else {
                        yyjson_mut_obj_add_null(doc, row_obj, key);
                    }
                    break;
                }
                case SQLITE_TEXT: {
                    const unsigned char* txt = sqlite3_column_text(sg.stmt, i);
                    int nbytes = sqlite3_column_bytes(sg.stmt, i);
                    std::string_view sv(
                        reinterpret_cast<const char*>(
                            txt ? txt : reinterpret_cast<const unsigned char*>("")),
                        nbytes > 0 ? static_cast<size_t>(nbytes) : 0);
                    if (sv.size() > limits.max_cell_bytes) {
                        std::string_view safe_sv =
                            qe_detail::utf8_safe_prefix(sv, limits.max_cell_bytes);
                        std::string cut(safe_sv);
                        cut += "...";
                        yyjson_mut_obj_add_val(
                            doc, row_obj, key,
                            yyjson_mut_strncpy(doc, cut.data(), cut.size()));
                        truncated = true;
                    } else {
                        yyjson_mut_obj_add_val(
                            doc, row_obj, key,
                            yyjson_mut_strncpy(doc, sv.data(), sv.size()));
                    }
                    break;
                }
                case SQLITE_BLOB: {
                    int blen = sqlite3_column_bytes(sg.stmt, i);
                    std::string label = "<blob " + std::to_string(blen) + " bytes>";
                    yyjson_mut_obj_add_strcpy(doc, row_obj, key, label.c_str());
                    break;
                }
                case SQLITE_NULL:
                default:
                    yyjson_mut_obj_add_null(doc, row_obj, key);
                    break;
            }
        }

        // Measure actual serialized JSON size of this row (accounting for JSON escaping).
        size_t row_json_len = 0;
        char* row_json = yyjson_mut_val_write(row_obj, 0, &row_json_len);
        if (!row_json) {
            watchdog.stop();
            return Result<std::string>::Err("Failed to serialize SQL query row as UTF-8 JSON");
        }
        std::free(row_json);

        size_t delta = row_json_len + (row_count > 0 ? 1 : 0);
        if (used_bytes + delta > limits.max_result_bytes) {
            truncated = true;
            break;
        }
        yyjson_mut_arr_append(rows_arr, row_obj);
        used_bytes += delta;
        ++row_count;
    }
    watchdog.stop();

    yyjson_mut_set_bool(trunc_val, truncated);
    yyjson_mut_set_sint(dur_val, unix_now_ms() - t0);

    std::string out = serialize_mut(doc);
    if (out.empty()) {
        return Result<std::string>::Err("Failed to serialize SQL query result as JSON");
    }
    while (out.size() > limits.max_result_bytes && yyjson_mut_arr_size(rows_arr) > 0) {
        yyjson_mut_arr_remove_last(rows_arr);
        truncated = true;
        yyjson_mut_set_bool(trunc_val, true);
        out = serialize_mut(doc);
        if (out.empty()) {
            return Result<std::string>::Err("Failed to serialize SQL query result as JSON");
        }
    }
    if (out.size() > limits.max_result_bytes) {
        return Result<std::string>::Err("SQL query result exceeds max_result_bytes limit");
    }
    return Result<std::string>::Ok(std::move(out));
}

}  // namespace proteus
