#include "store/store.hpp"

#include "core/process_util.hpp"
#include "llm/provider_auth.hpp"

#include "sqlite3.h"

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <iterator>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#endif

namespace proteus {

std::string generate_id(std::string_view prefix) {
    unsigned char raw[8]{};
    ssize_t n = getrandom(raw, sizeof(raw), 0);
    if (n != static_cast<ssize_t>(sizeof(raw))) {
        uint64_t t = static_cast<uint64_t>(unix_now_ms());
        std::memcpy(raw, &t, sizeof(raw));
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(prefix);
    if (!out.empty() && out.back() != '_') out.push_back('_');
    out.reserve(out.size() + 16);
    for (unsigned char b : raw) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0x0F]);
    }
    return out;
}

int64_t unix_now_sec() {
    using namespace std::chrono;
    return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
}

int64_t unix_now_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

Status ensure_dir_recursive(const std::string& dir_path) {
    if (dir_path.empty() || dir_path == "." || dir_path == "/") return Status::Ok();
    std::string norm = normalize_slashes(dir_path);
    struct stat whole {};
    if (stat(norm.c_str(), &whole) == 0 && S_ISDIR(whole.st_mode)) return Status::Ok();

    size_t pos = 0;
    if (norm[0] == '/') pos = 1;
    // Skip Windows drive prefix like "C:/" or "/C/"
    if (norm.size() >= 3 && norm[1] == ':' && norm[2] == '/') pos = 3;

    while (pos <= norm.size()) {
        size_t next = norm.find('/', pos);
        std::string sub = (next == std::string::npos) ? norm : norm.substr(0, next);
        if (!sub.empty() && !(sub.size() == 2 && sub[1] == ':')) {
            struct stat st {};
            if (stat(sub.c_str(), &st) != 0) {
                if (mkdir(sub.c_str(), 0700) != 0 && errno != EEXIST) {
                    return Status::Err("Failed to create directory " + sub + ": " +
                                       std::strerror(errno));
                }
            } else if (!S_ISDIR(st.st_mode)) {
                return Status::Err("Path exists and is not a directory: " + sub);
            }
        }
        if (next == std::string::npos) break;
        pos = next + 1;
    }
    return Status::Ok();
}

Status ensure_parent_dirs(const std::string& file_path) {
    std::string norm = normalize_slashes(file_path);
    size_t slash = norm.find_last_of('/');
    if (slash == std::string::npos || slash == 0) return Status::Ok();
    return ensure_dir_recursive(norm.substr(0, slash));
}

namespace {

struct StmtGuard {
    sqlite3_stmt* stmt = nullptr;
    ~StmtGuard() {
        if (stmt) sqlite3_finalize(stmt);
    }
};

std::string col_text(sqlite3_stmt* stmt, int idx) {
    const unsigned char* p = sqlite3_column_text(stmt, idx);
    int len = sqlite3_column_bytes(stmt, idx);
    if (!p || len <= 0) return "";
    return std::string(reinterpret_cast<const char*>(p), static_cast<size_t>(len));
}

bool store_is_windows_host() {
#ifdef __COSMOPOLITAN__
    return IsWindows();
#elif defined(_WIN32)
    return true;
#else
    return false;
#endif
}

// On Windows under Cosmopolitan (SQLITE_OS_UNIX), upgrading a legacy WAL-mode DB
// via the default POSIX VFS fails when PRAGMA journal_mode=DELETE tries to upgrade
// its own F_RDLCK on -shm UNIX_SHM_DMS to F_WRLCK. Opening briefly with SQLite's
// built-in "unix-excl" VFS holds a safe exclusive lock on the DB file and simulates
// -shm in heap memory, allowing a clean, lossless WAL checkpoint + DELETE switch.
bool db_needs_windows_wal_migration(const std::string& db_path) {
    FILE* f = std::fopen(db_path.c_str(), "rb");
    if (!f) return false;
    unsigned char hdr[20]{};
    size_t n = std::fread(hdr, 1, sizeof(hdr), f);
    std::fclose(f);
    if (n == sizeof(hdr) && std::memcmp(hdr, "SQLite format 3\0", 16) == 0 &&
        (hdr[18] == 2 || hdr[19] == 2)) {
        return true;
    }
    struct stat st {};
    return stat((db_path + "-wal").c_str(), &st) == 0;
}

Status migrate_windows_wal_to_delete(const std::string& db_path) {
    // Guard against migrating while an older WAL-mode process still holds -shm.
    // SQLite's POSIX WAL holds F_RDLCK/F_WRLCK on -shm bytes 120..128 (UNIX_SHM_BASE..UNIX_SHM_DMS)
    // and may not hold any lock on the main .db file while idle, whereas "unix-excl" ignores -shm.
    std::string shm_path = db_path + "-shm";
    int shm_fd = ::open(shm_path.c_str(), O_RDWR);
    if (shm_fd >= 0) {
        struct flock fl {};
        fl.l_type = F_WRLCK;
        fl.l_whence = SEEK_SET;
        fl.l_start = 120;  // UNIX_SHM_BASE
        fl.l_len = 9;      // 8 SHM locks + UNIX_SHM_DMS (byte 128)
        if (::fcntl(shm_fd, F_SETLK, &fl) != 0) {
            int saved = errno;
            ::close(shm_fd);
            if (saved == EACCES || saved == EAGAIN) {
                return Status::Err(
                    "SQLite database is open in legacy WAL mode by another process; "
                    "close older proteus sessions first",
                    SQLITE_BUSY);
            }
            return Status::Err(
                std::string("SQLite WAL migration lock check failed: ") + std::strerror(saved),
                SQLITE_IOERR_LOCK);
        }
    } else if (errno != ENOENT) {
        return Status::Err(
            std::string("SQLite WAL migration could not open -shm: ") + std::strerror(errno),
            SQLITE_BUSY);
    }

    sqlite3* mig = nullptr;
    int rc = sqlite3_open_v2(db_path.c_str(), &mig, SQLITE_OPEN_READWRITE, "unix-excl");
    if (rc != SQLITE_OK) {
        std::string err = mig ? sqlite3_errmsg(mig) : "sqlite3_open_v2(unix-excl) failed";
        if (mig) sqlite3_close(mig);
        if (shm_fd >= 0) ::close(shm_fd);
        return Status::Err("SQLite WAL migration open failed: " + err, rc);
    }
    sqlite3_busy_timeout(mig, 5000);
    char* errmsg = nullptr;
    rc = sqlite3_exec(mig, "PRAGMA journal_mode=DELETE;", nullptr, nullptr, &errmsg);
    std::string err;
    if (rc != SQLITE_OK) {
        err = errmsg ? errmsg : sqlite3_errmsg(mig);
    }
    if (errmsg) sqlite3_free(errmsg);
    sqlite3_close(mig);
    if (shm_fd >= 0) ::close(shm_fd);
    if (rc != SQLITE_OK) {
        return Status::Err("SQLite WAL migration failed: " + err, rc);
    }
    // Remove any orphaned -shm left behind by an earlier WAL process once -wal is gone.
    struct stat st {};
    if (stat((db_path + "-wal").c_str(), &st) != 0) {
        std::remove(shm_path.c_str());
    }
    return Status::Ok();
}

constexpr const char* kSchemaSql = R"SQL(
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    parent_session_id TEXT NOT NULL DEFAULT '',
    workspace_path TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    parent_msg_id TEXT NOT NULL DEFAULT '',
    seq INTEGER NOT NULL,
    role TEXT NOT NULL,
    content_json TEXT NOT NULL,
    tokens_in INTEGER NOT NULL DEFAULT 0,
    tokens_out INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_messages_session_seq ON messages(session_id, seq);

CREATE TABLE IF NOT EXISTS tool_audit (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    parent_call_id TEXT NOT NULL DEFAULT '',
    tool_name TEXT NOT NULL,
    args_json TEXT NOT NULL,
    decision TEXT NOT NULL,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    result_summary TEXT NOT NULL DEFAULT '',
    is_error INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_session_time ON tool_audit(session_id, created_at);

CREATE TABLE IF NOT EXISTS session_kv (
    session_id TEXT NOT NULL,
    key TEXT NOT NULL,
    value_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY(session_id, key)
);

CREATE TABLE IF NOT EXISTS session_prefix (
    session_id TEXT PRIMARY KEY,
    system_prompt_id TEXT NOT NULL,
    tools_id TEXT NOT NULL,
    state_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS prefix_texts (
    id TEXT PRIMARY KEY,
    text TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_tokens (
    server_id TEXT PRIMARY KEY,
    token_json TEXT NOT NULL,
    expires_at INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS permission_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope TEXT NOT NULL DEFAULT 'global',
    effect TEXT NOT NULL,
    tool_pattern TEXT NOT NULL,
    target_pattern TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS told_once (
    key TEXT PRIMARY KEY,
    created_at INTEGER NOT NULL
);
)SQL";

// What later versions have added to these tables. "PRAGMA user_version" is the version of a database: 0 if
// Proteus 0.7.1 or an earlier one has made it. 0.7.1 can still use a newer database, because it names all
// columns that it reads and writes. That is why a new column needs a default, and why no column or table may
// get another name or go away.
struct AddedColumn {
    int version;
    const char *table, *name, *type;
};
constexpr AddedColumn kAddedColumns[] = {
    {1, "sessions", "effort", "TEXT"},
};
constexpr int64_t kSchemaVersion = std::end(kAddedColumns)[-1].version;

int64_t store_number(sqlite3* db, const char* sql) {
    StmtGuard sg;
    if (sqlite3_prepare_v2(db, sql, -1, &sg.stmt, nullptr) != SQLITE_OK) return 0;
    return sqlite3_step(sg.stmt) == SQLITE_ROW ? sqlite3_column_int64(sg.stmt, 0) : 0;
}

constexpr const char* kSessionColumns =
    "id, parent_session_id, workspace_path, title, provider, model, effort, created_at, updated_at";

SessionRecord read_session_row(sqlite3_stmt* stmt) {
    SessionRecord rec;
    rec.id = col_text(stmt, 0);
    rec.parent_session_id = col_text(stmt, 1);
    rec.workspace_path = col_text(stmt, 2);
    rec.title = col_text(stmt, 3);
    rec.provider = col_text(stmt, 4);
    rec.model = col_text(stmt, 5);
    if (sqlite3_column_type(stmt, 6) != SQLITE_NULL) rec.effort = col_text(stmt, 6);
    rec.created_at = sqlite3_column_int64(stmt, 7);
    rec.updated_at = sqlite3_column_int64(stmt, 8);
    return rec;
}

}  // namespace

Store::~Store() { close(); }

Status Store::open(const std::string& path) {
    const std::string db_path = own_path(path);
    std::lock_guard<std::mutex> lock(mu_);
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }

    if (db_path != ":memory:") {
        auto mk = ensure_parent_dirs(db_path);
        if (!mk.ok()) return mk;
        if (store_is_windows_host() && db_needs_windows_wal_migration(db_path)) {
            auto mig_st = migrate_windows_wal_to_delete(db_path);
            if (!mig_st.ok()) return mig_st;
        }
    }

    int rc = sqlite3_open(db_path.c_str(), &db_);
    if (rc != SQLITE_OK) {
        std::string err = db_ ? sqlite3_errmsg(db_) : "sqlite3_open failed";
        if (const int reason = db_ ? sqlite3_system_errno(db_) : 0; reason != 0) {
            err += std::string(" (") + std::strerror(reason) + ")";
        }
        if (db_) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
        return Status::Err(err, rc);
    }

    if (db_path != ":memory:") {
        chmod(db_path.c_str(), 0600);
    }

    // Set busy timeout BEFORE any pragma or DDL so concurrent sessions wait cleanly.
    sqlite3_busy_timeout(db_, 5000);

    // Cosmopolitan builds SQLite with SQLITE_OS_UNIX even on Windows; POSIX WAL's
    // -shm fcntl(F_WRLCK -> F_RDLCK) downgrade & mmap truncation conflicts with Win32
    // mandatory byte-range locking (SQLITE_PROTOCOL) across overlapping sessions.
    // Use DELETE rollback journal on Windows (auto-checkpoints any existing -wal) and
    // keep WAL on POSIX where native fcntl + mmap works seamlessly.
    const char* journal_sql =
        (db_path != ":memory:" && store_is_windows_host())
            ? "PRAGMA journal_mode=DELETE;"
            : "PRAGMA journal_mode=WAL;";

    Status st = exec_sql_locked(journal_sql);
    if (st.ok()) {
        st = exec_sql_locked(kSchemaSql);
    }
    if (st.ok()) st = upgrade_schema_locked();
    if (!st.ok()) {
        sqlite3_close(db_);
        db_ = nullptr;
        db_path_.clear();
        return st;
    }

    db_path_ = db_path;
    return Status::Ok();
}

void Store::close() {
    std::lock_guard<std::mutex> lock(mu_);
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

Status Store::exec_sql_locked(const char* sql) {
    char* errmsg = nullptr;
    int rc = sqlite3_exec(db_, sql, nullptr, nullptr, &errmsg);
    if (rc != SQLITE_OK) {
        std::string msg = errmsg ? errmsg : sqlite3_errmsg(db_);
        if (errmsg) sqlite3_free(errmsg);
        return Status::Err("SQLite error: " + msg, rc);
    }
    return Status::Ok();
}

Status Store::in_transaction_locked(const std::function<Status()>& work) {
    Status st = exec_sql_locked("BEGIN IMMEDIATE");
    if (!st.ok()) return st;
    st = work();
    if (st.ok()) st = exec_sql_locked("COMMIT");
    if (!st.ok()) (void)exec_sql_locked("ROLLBACK");  // after some errors, SQLite has already done it
    return st;
}

Status Store::upgrade_schema_locked() {
    if (store_number(db_, "PRAGMA user_version") >= kSchemaVersion) return Status::Ok();
    return in_transaction_locked([&]() {
        const int64_t version = store_number(db_, "PRAGMA user_version");  // another Proteus may have been faster
        for (const auto& column : kAddedColumns) {
            const std::string table = column.table, name = column.name;
            StmtGuard there;  // a copy of a database may have lost its version
            if (column.version <= version ||
                sqlite3_prepare_v2(db_, ("SELECT " + name + " FROM " + table).c_str(), -1, &there.stmt, nullptr) == SQLITE_OK) {
                continue;
            }
            const Status st = exec_sql_locked(("ALTER TABLE " + table + " ADD COLUMN " + name + " " + column.type).c_str());
            if (!st.ok()) return st;
        }
        return version >= kSchemaVersion ? Status::Ok()
                                         : exec_sql_locked(("PRAGMA user_version = " + std::to_string(kSchemaVersion)).c_str());
    });
}

Result<SessionRecord> Store::create_session(const std::string& workspace_path,
                                            const std::string& provider,
                                            const std::string& model,
                                            const std::string& title,
                                            const std::string& parent_session_id,
                                            const std::string& explicit_id,
                                            const std::optional<std::string>& effort) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Result<SessionRecord>::Err("Store not open");

    SessionRecord rec;
    rec.id = explicit_id.empty() ? generate_id("ses") : explicit_id;
    rec.parent_session_id = parent_session_id;
    rec.workspace_path = workspace_path;
    rec.title = title;
    rec.provider = provider;
    rec.model = model;
    rec.effort = effort;
    rec.created_at = unix_now_sec();
    rec.updated_at = rec.created_at;

    StmtGuard sg;
    const char* sql =
        "INSERT INTO sessions(id, parent_session_id, workspace_path, title, provider, model, "
        "created_at, updated_at, effort) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)";
    if (sqlite3_prepare_v2(db_, sql, -1, &sg.stmt, nullptr) != SQLITE_OK) {
        return Result<SessionRecord>::Err(sqlite3_errmsg(db_));
    }
    sqlite3_bind_text(sg.stmt, 1, rec.id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(sg.stmt, 2, rec.parent_session_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(sg.stmt, 3, rec.workspace_path.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(sg.stmt, 4, rec.title.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(sg.stmt, 5, rec.provider.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(sg.stmt, 6, rec.model.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(sg.stmt, 7, rec.created_at);
    sqlite3_bind_int64(sg.stmt, 8, rec.updated_at);
    if (rec.effort) sqlite3_bind_text(sg.stmt, 9, rec.effort->c_str(), -1, SQLITE_TRANSIENT);

    if (sqlite3_step(sg.stmt) != SQLITE_DONE) {
        return Result<SessionRecord>::Err(sqlite3_errmsg(db_));
    }
    return Result<SessionRecord>::Ok(std::move(rec));
}

Result<SessionRecord> Store::get_session(const std::string& session_id) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Result<SessionRecord>::Err("Store not open");

    StmtGuard sg;
    const std::string sql = std::string("SELECT ") + kSessionColumns + " FROM sessions WHERE id = ?";
    if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &sg.stmt, nullptr) != SQLITE_OK) {
        return Result<SessionRecord>::Err(sqlite3_errmsg(db_));
    }
    sqlite3_bind_text(sg.stmt, 1, session_id.c_str(), -1, SQLITE_TRANSIENT);
    const int rc = sqlite3_step(sg.stmt);
    if (rc == SQLITE_DONE) return Result<SessionRecord>::Err("Session not found: " + session_id);
    if (rc != SQLITE_ROW) return Result<SessionRecord>::Err(sqlite3_errmsg(db_));
    return Result<SessionRecord>::Ok(read_session_row(sg.stmt));
}

Result<std::vector<SessionRecord>> Store::find_sessions(const std::string& condition_and_order, int limit) {
    using Found = Result<std::vector<SessionRecord>>;
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Found::Err("Store not open");

    StmtGuard sg;
    const std::string sql = std::string("SELECT ") + kSessionColumns + " FROM sessions s " + condition_and_order + " LIMIT ?";
    if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &sg.stmt, nullptr) != SQLITE_OK) return Found::Err(sqlite3_errmsg(db_));
    sqlite3_bind_int(sg.stmt, 1, limit);
    std::vector<SessionRecord> out;
    int rc = SQLITE_DONE;
    while ((rc = sqlite3_step(sg.stmt)) == SQLITE_ROW) out.push_back(read_session_row(sg.stmt));
    if (rc != SQLITE_DONE) return Found::Err(sqlite3_errmsg(db_));
    return Found::Ok(std::move(out));
}

Result<std::vector<SessionRecord>> Store::list_sessions(int limit) {
    return find_sessions("ORDER BY updated_at DESC", limit);
}

Result<std::vector<SessionRecord>> Store::sessions_to_resume() {
    // Times are in seconds, so the last message decides between two sessions of the same second.
    return find_sessions(
        "WHERE parent_session_id = '' AND EXISTS (SELECT 1 FROM messages WHERE session_id = s.id) ORDER BY updated_at DESC, "
        "(SELECT m.rowid FROM messages m WHERE m.session_id = s.id ORDER BY m.seq DESC LIMIT 1) DESC",
        -1);
}

Status Store::save_session_settings(const SessionRecord& session) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Status::Err("Store not open");

    StmtGuard sg;
    const char* sql =
        "UPDATE sessions SET workspace_path = ?2, provider = ?3, model = ?4, effort = ?5 WHERE id = ?1 "
        "AND (workspace_path <> ?2 OR provider <> ?3 OR model <> ?4 OR effort IS NOT ?5)";
    if (sqlite3_prepare_v2(db_, sql, -1, &sg.stmt, nullptr) != SQLITE_OK) return Status::Err(sqlite3_errmsg(db_));
    sqlite3_bind_text(sg.stmt, 1, session.id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(sg.stmt, 2, session.workspace_path.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(sg.stmt, 3, session.provider.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(sg.stmt, 4, session.model.c_str(), -1, SQLITE_TRANSIENT);
    if (session.effort) sqlite3_bind_text(sg.stmt, 5, session.effort->c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(sg.stmt) != SQLITE_DONE) return Status::Err(sqlite3_errmsg(db_));
    return Status::Ok();
}

Status Store::update_session_title(const std::string& session_id, const std::string& title) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Status::Err("Store not open");

    StmtGuard sg;
    const char* sql = "UPDATE sessions SET title = ?, updated_at = ? WHERE id = ?";
    if (sqlite3_prepare_v2(db_, sql, -1, &sg.stmt, nullptr) != SQLITE_OK) {
        return Status::Err(sqlite3_errmsg(db_));
    }
    sqlite3_bind_text(sg.stmt, 1, title.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(sg.stmt, 2, unix_now_sec());
    sqlite3_bind_text(sg.stmt, 3, session_id.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(sg.stmt) != SQLITE_DONE) return Status::Err(sqlite3_errmsg(db_));
    return Status::Ok();
}

Result<MessageRecord> Store::append_message(const std::string& session_id,
                                            const std::string& role,
                                            const std::string& content_json,
                                            int64_t tokens_in,
                                            int64_t tokens_out,
                                            const std::string& parent_msg_id) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Result<MessageRecord>::Err("Store not open");

    int64_t next_seq = 1;
    {
        StmtGuard sg;
        if (sqlite3_prepare_v2(db_,
                               "SELECT COALESCE(MAX(seq), 0) + 1 FROM messages WHERE session_id = ?",
                               -1, &sg.stmt, nullptr) == SQLITE_OK) {
            sqlite3_bind_text(sg.stmt, 1, session_id.c_str(), -1, SQLITE_TRANSIENT);
            if (sqlite3_step(sg.stmt) == SQLITE_ROW) {
                next_seq = sqlite3_column_int64(sg.stmt, 0);
            }
        }
    }

    MessageRecord rec;
    rec.id = generate_id("msg");
    rec.session_id = session_id;
    rec.parent_msg_id = parent_msg_id;
    rec.seq = next_seq;
    rec.role = role;
    rec.content_json = content_json;
    rec.tokens_in = tokens_in;
    rec.tokens_out = tokens_out;
    rec.created_at = unix_now_sec();

    {
        StmtGuard sg;
        const char* sql =
            "INSERT INTO messages(id, session_id, parent_msg_id, seq, role, content_json, "
            "tokens_in, tokens_out, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)";
        if (sqlite3_prepare_v2(db_, sql, -1, &sg.stmt, nullptr) != SQLITE_OK) {
            return Result<MessageRecord>::Err(sqlite3_errmsg(db_));
        }
        sqlite3_bind_text(sg.stmt, 1, rec.id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(sg.stmt, 2, rec.session_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(sg.stmt, 3, rec.parent_msg_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(sg.stmt, 4, rec.seq);
        sqlite3_bind_text(sg.stmt, 5, rec.role.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(sg.stmt, 6, rec.content_json.c_str(),
                          static_cast<int>(rec.content_json.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(sg.stmt, 7, rec.tokens_in);
        sqlite3_bind_int64(sg.stmt, 8, rec.tokens_out);
        sqlite3_bind_int64(sg.stmt, 9, rec.created_at);
        if (sqlite3_step(sg.stmt) != SQLITE_DONE) {
            return Result<MessageRecord>::Err(sqlite3_errmsg(db_));
        }
    }

    {
        StmtGuard sg;
        if (sqlite3_prepare_v2(db_, "UPDATE sessions SET updated_at = ? WHERE id = ?",
                               -1, &sg.stmt, nullptr) == SQLITE_OK) {
            sqlite3_bind_int64(sg.stmt, 1, rec.created_at);
            sqlite3_bind_text(sg.stmt, 2, session_id.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_step(sg.stmt);
        }
    }

    return Result<MessageRecord>::Ok(std::move(rec));
}

Status Store::update_message(const std::string& message_id, const std::string& content_json) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Status::Err("Store not open");

    StmtGuard sg;
    if (sqlite3_prepare_v2(db_, "UPDATE messages SET content_json = ? WHERE id = ?", -1, &sg.stmt,
                           nullptr) != SQLITE_OK) {
        return Status::Err(sqlite3_errmsg(db_));
    }
    sqlite3_bind_text(sg.stmt, 1, content_json.c_str(), static_cast<int>(content_json.size()),
                      SQLITE_TRANSIENT);
    sqlite3_bind_text(sg.stmt, 2, message_id.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(sg.stmt) != SQLITE_DONE) return Status::Err(sqlite3_errmsg(db_));
    return Status::Ok();
}

Status Store::refuse_messages_from(const std::string& message_id) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Status::Err("Store not open");

    StmtGuard sg;
    const char* sql =
        "UPDATE messages SET content_json = "
        "'{\"refused\":true' || iif(content_json = '{}', '}', ',' || substr(content_json, 2)) "
        "WHERE session_id = (SELECT session_id FROM messages WHERE id = ?1) "
        "AND seq >= (SELECT seq FROM messages WHERE id = ?1)";
    if (sqlite3_prepare_v2(db_, sql, -1, &sg.stmt, nullptr) != SQLITE_OK) {
        return Status::Err(sqlite3_errmsg(db_));
    }
    sqlite3_bind_text(sg.stmt, 1, message_id.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(sg.stmt) != SQLITE_DONE) return Status::Err(sqlite3_errmsg(db_));
    return Status::Ok();
}

Result<std::vector<MessageRecord>> Store::load_messages(const std::string& session_id) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Result<std::vector<MessageRecord>>::Err("Store not open");

    StmtGuard sg;
    const char* sql =
        "SELECT id, session_id, parent_msg_id, seq, role, content_json, tokens_in, tokens_out, "
        "created_at FROM messages WHERE session_id = ? ORDER BY seq ASC";
    if (sqlite3_prepare_v2(db_, sql, -1, &sg.stmt, nullptr) != SQLITE_OK) {
        return Result<std::vector<MessageRecord>>::Err(sqlite3_errmsg(db_));
    }
    sqlite3_bind_text(sg.stmt, 1, session_id.c_str(), -1, SQLITE_TRANSIENT);

    std::vector<MessageRecord> out;
    int rc = SQLITE_DONE;
    while ((rc = sqlite3_step(sg.stmt)) == SQLITE_ROW) {
        MessageRecord rec;
        rec.id = col_text(sg.stmt, 0);
        rec.session_id = col_text(sg.stmt, 1);
        rec.parent_msg_id = col_text(sg.stmt, 2);
        rec.seq = sqlite3_column_int64(sg.stmt, 3);
        rec.role = col_text(sg.stmt, 4);
        rec.content_json = col_text(sg.stmt, 5);
        if (rec.content_json.starts_with("{\"refused\":true")) continue;  // from refuse_messages_from()
        rec.tokens_in = sqlite3_column_int64(sg.stmt, 6);
        rec.tokens_out = sqlite3_column_int64(sg.stmt, 7);
        rec.created_at = sqlite3_column_int64(sg.stmt, 8);
        out.push_back(std::move(rec));
    }
    if (rc != SQLITE_DONE) return Result<std::vector<MessageRecord>>::Err(sqlite3_errmsg(db_));  // not only a part of it
    return Result<std::vector<MessageRecord>>::Ok(std::move(out));
}

Status Store::log_tool_audit(const ToolAuditRecord& rec) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Status::Err("Store not open");

    std::string id = rec.id.empty() ? generate_id("aud") : rec.id;
    int64_t ts = rec.created_at ? rec.created_at : unix_now_sec();

    StmtGuard sg;
    const char* sql =
        "INSERT INTO tool_audit(id, session_id, parent_call_id, tool_name, args_json, decision, "
        "duration_ms, result_summary, is_error, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
    if (sqlite3_prepare_v2(db_, sql, -1, &sg.stmt, nullptr) != SQLITE_OK) {
        return Status::Err(sqlite3_errmsg(db_));
    }
    sqlite3_bind_text(sg.stmt, 1, id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(sg.stmt, 2, rec.session_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(sg.stmt, 3, rec.parent_call_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(sg.stmt, 4, rec.tool_name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(sg.stmt, 5, rec.args_json.c_str(),
                      static_cast<int>(rec.args_json.size()), SQLITE_TRANSIENT);
    sqlite3_bind_text(sg.stmt, 6, rec.decision.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(sg.stmt, 7, rec.duration_ms);
    sqlite3_bind_text(sg.stmt, 8, rec.result_summary.c_str(),
                      static_cast<int>(rec.result_summary.size()), SQLITE_TRANSIENT);
    sqlite3_bind_int(sg.stmt, 9, rec.is_error ? 1 : 0);
    sqlite3_bind_int64(sg.stmt, 10, ts);

    if (sqlite3_step(sg.stmt) != SQLITE_DONE) return Status::Err(sqlite3_errmsg(db_));
    return Status::Ok();
}

Result<std::vector<ToolAuditRecord>> Store::list_tool_audit(const std::string& session_id,
                                                            int limit) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Result<std::vector<ToolAuditRecord>>::Err("Store not open");

    StmtGuard sg;
    const char* sql =
        "SELECT id, session_id, parent_call_id, tool_name, args_json, decision, duration_ms, "
        "result_summary, is_error, created_at FROM tool_audit WHERE session_id = ? "
        "ORDER BY created_at ASC, rowid ASC LIMIT ?";
    if (sqlite3_prepare_v2(db_, sql, -1, &sg.stmt, nullptr) != SQLITE_OK) {
        return Result<std::vector<ToolAuditRecord>>::Err(sqlite3_errmsg(db_));
    }
    sqlite3_bind_text(sg.stmt, 1, session_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(sg.stmt, 2, limit);

    std::vector<ToolAuditRecord> out;
    while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
        ToolAuditRecord rec;
        rec.id = col_text(sg.stmt, 0);
        rec.session_id = col_text(sg.stmt, 1);
        rec.parent_call_id = col_text(sg.stmt, 2);
        rec.tool_name = col_text(sg.stmt, 3);
        rec.args_json = col_text(sg.stmt, 4);
        rec.decision = col_text(sg.stmt, 5);
        rec.duration_ms = sqlite3_column_int64(sg.stmt, 6);
        rec.result_summary = col_text(sg.stmt, 7);
        rec.is_error = sqlite3_column_int(sg.stmt, 8) != 0;
        rec.created_at = sqlite3_column_int64(sg.stmt, 9);
        out.push_back(std::move(rec));
    }
    return Result<std::vector<ToolAuditRecord>>::Ok(std::move(out));
}

Status Store::save_session_prefix(const std::string& session_id, const SessionPrefix& prefix) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Status::Err("Store not open");

    // Most sessions begin with the same texts, so each text is stored once.
    const std::string system_prompt_id = sha256_hex(prefix.system_prompt);
    const std::string tools_id = sha256_hex(prefix.tools_json);
    for (const auto& [id, text] : {std::pair{&system_prompt_id, &prefix.system_prompt},
                                   std::pair{&tools_id, &prefix.tools_json}}) {
        StmtGuard sg;
        if (sqlite3_prepare_v2(db_, "INSERT OR IGNORE INTO prefix_texts(id, text) VALUES(?, ?)", -1, &sg.stmt,
                               nullptr) != SQLITE_OK) {
            return Status::Err(sqlite3_errmsg(db_));
        }
        sqlite3_bind_text(sg.stmt, 1, id->c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(sg.stmt, 2, text->c_str(), static_cast<int>(text->size()), SQLITE_TRANSIENT);
        if (sqlite3_step(sg.stmt) != SQLITE_DONE) return Status::Err(sqlite3_errmsg(db_));
    }

    StmtGuard sg;
    const char* sql =
        "INSERT OR REPLACE INTO session_prefix(session_id, system_prompt_id, tools_id, state_json, updated_at) "
        "VALUES(?, ?, ?, ?, ?)";
    if (sqlite3_prepare_v2(db_, sql, -1, &sg.stmt, nullptr) != SQLITE_OK) {
        return Status::Err(sqlite3_errmsg(db_));
    }
    sqlite3_bind_text(sg.stmt, 1, session_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(sg.stmt, 2, system_prompt_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(sg.stmt, 3, tools_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(sg.stmt, 4, prefix.state_json.c_str(), static_cast<int>(prefix.state_json.size()),
                      SQLITE_TRANSIENT);
    sqlite3_bind_int64(sg.stmt, 5, unix_now_sec());
    if (sqlite3_step(sg.stmt) != SQLITE_DONE) return Status::Err(sqlite3_errmsg(db_));
    return Status::Ok();
}

Status Store::update_session_state(const std::string& session_id, const std::string& state_json) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Status::Err("Store not open");

    StmtGuard sg;
    const char* sql = "UPDATE session_prefix SET state_json = ?, updated_at = ? WHERE session_id = ?";
    if (sqlite3_prepare_v2(db_, sql, -1, &sg.stmt, nullptr) != SQLITE_OK) {
        return Status::Err(sqlite3_errmsg(db_));
    }
    sqlite3_bind_text(sg.stmt, 1, state_json.c_str(), static_cast<int>(state_json.size()), SQLITE_TRANSIENT);
    sqlite3_bind_int64(sg.stmt, 2, unix_now_sec());
    sqlite3_bind_text(sg.stmt, 3, session_id.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(sg.stmt) != SQLITE_DONE) return Status::Err(sqlite3_errmsg(db_));
    return Status::Ok();
}

Result<std::optional<SessionPrefix>> Store::load_session_prefix(const std::string& session_id) {
    using Found = Result<std::optional<SessionPrefix>>;
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Found::Err("Store not open");

    StmtGuard sg;
    const char* sql =
        "SELECT s.text, t.text, p.state_json FROM session_prefix p JOIN prefix_texts s ON s.id = p.system_prompt_id "
        "JOIN prefix_texts t ON t.id = p.tools_id WHERE p.session_id = ?";
    if (sqlite3_prepare_v2(db_, sql, -1, &sg.stmt, nullptr) != SQLITE_OK) {
        return Found::Err(sqlite3_errmsg(db_));
    }
    sqlite3_bind_text(sg.stmt, 1, session_id.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(sg.stmt) != SQLITE_ROW) return Found::Ok(std::nullopt);
    return Found::Ok(SessionPrefix{col_text(sg.stmt, 0), col_text(sg.stmt, 1), col_text(sg.stmt, 2)});
}

Status Store::kv_set(const std::string& session_id,
                     const std::string& key,
                     const std::string& value_json) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Status::Err("Store not open");

    StmtGuard sg;
    const char* sql =
        "INSERT INTO session_kv(session_id, key, value_json, updated_at) VALUES(?, ?, ?, ?) "
        "ON CONFLICT(session_id, key) DO UPDATE SET value_json=excluded.value_json, "
        "updated_at=excluded.updated_at";
    if (sqlite3_prepare_v2(db_, sql, -1, &sg.stmt, nullptr) != SQLITE_OK) {
        return Status::Err(sqlite3_errmsg(db_));
    }
    sqlite3_bind_text(sg.stmt, 1, session_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(sg.stmt, 2, key.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(sg.stmt, 3, value_json.c_str(), static_cast<int>(value_json.size()),
                      SQLITE_TRANSIENT);
    sqlite3_bind_int64(sg.stmt, 4, unix_now_sec());
    if (sqlite3_step(sg.stmt) != SQLITE_DONE) return Status::Err(sqlite3_errmsg(db_));
    return Status::Ok();
}

Result<std::optional<std::string>> Store::kv_get(const std::string& session_id,
                                                 const std::string& key) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Result<std::optional<std::string>>::Err("Store not open");

    StmtGuard sg;
    const char* sql = "SELECT value_json FROM session_kv WHERE session_id = ? AND key = ?";
    if (sqlite3_prepare_v2(db_, sql, -1, &sg.stmt, nullptr) != SQLITE_OK) {
        return Result<std::optional<std::string>>::Err(sqlite3_errmsg(db_));
    }
    sqlite3_bind_text(sg.stmt, 1, session_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(sg.stmt, 2, key.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(sg.stmt) == SQLITE_ROW) {
        return Result<std::optional<std::string>>::Ok(col_text(sg.stmt, 0));
    }
    return Result<std::optional<std::string>>::Ok(std::nullopt);
}

Status Store::kv_del(const std::string& session_id, const std::string& key) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Status::Err("Store not open");

    StmtGuard sg;
    const char* sql = "DELETE FROM session_kv WHERE session_id = ? AND key = ?";
    if (sqlite3_prepare_v2(db_, sql, -1, &sg.stmt, nullptr) != SQLITE_OK) {
        return Status::Err(sqlite3_errmsg(db_));
    }
    sqlite3_bind_text(sg.stmt, 1, session_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(sg.stmt, 2, key.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(sg.stmt) != SQLITE_DONE) return Status::Err(sqlite3_errmsg(db_));
    return Status::Ok();
}

Result<std::vector<std::string>> Store::kv_keys(const std::string& session_id) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Result<std::vector<std::string>>::Err("Store not open");

    StmtGuard sg;
    const char* sql = "SELECT key FROM session_kv WHERE session_id = ? ORDER BY key ASC";
    if (sqlite3_prepare_v2(db_, sql, -1, &sg.stmt, nullptr) != SQLITE_OK) {
        return Result<std::vector<std::string>>::Err(sqlite3_errmsg(db_));
    }
    sqlite3_bind_text(sg.stmt, 1, session_id.c_str(), -1, SQLITE_TRANSIENT);
    std::vector<std::string> out;
    while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
        out.push_back(col_text(sg.stmt, 0));
    }
    return Result<std::vector<std::string>>::Ok(std::move(out));
}

Status Store::save_oauth_token(const std::string& server_id,
                               const std::string& token_json,
                               int64_t expires_at) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Status::Err("Store not open");

    StmtGuard sg;
    const char* sql =
        "INSERT INTO oauth_tokens(server_id, token_json, expires_at, updated_at) "
        "VALUES(?, ?, ?, ?) ON CONFLICT(server_id) DO UPDATE SET "
        "token_json=excluded.token_json, expires_at=excluded.expires_at, "
        "updated_at=excluded.updated_at";
    if (sqlite3_prepare_v2(db_, sql, -1, &sg.stmt, nullptr) != SQLITE_OK) {
        return Status::Err(sqlite3_errmsg(db_));
    }
    sqlite3_bind_text(sg.stmt, 1, server_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(sg.stmt, 2, token_json.c_str(), static_cast<int>(token_json.size()),
                      SQLITE_TRANSIENT);
    sqlite3_bind_int64(sg.stmt, 3, expires_at);
    sqlite3_bind_int64(sg.stmt, 4, unix_now_sec());
    if (sqlite3_step(sg.stmt) != SQLITE_DONE) return Status::Err(sqlite3_errmsg(db_));
    return Status::Ok();
}

Result<std::optional<OAuthTokenRecord>> Store::load_oauth_token(const std::string& server_id) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Result<std::optional<OAuthTokenRecord>>::Err("Store not open");

    StmtGuard sg;
    const char* sql =
        "SELECT server_id, token_json, expires_at, updated_at FROM oauth_tokens WHERE server_id = ?";
    if (sqlite3_prepare_v2(db_, sql, -1, &sg.stmt, nullptr) != SQLITE_OK) {
        return Result<std::optional<OAuthTokenRecord>>::Err(sqlite3_errmsg(db_));
    }
    sqlite3_bind_text(sg.stmt, 1, server_id.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(sg.stmt) == SQLITE_ROW) {
        OAuthTokenRecord rec;
        rec.server_id = col_text(sg.stmt, 0);
        rec.token_json = col_text(sg.stmt, 1);
        rec.expires_at = sqlite3_column_int64(sg.stmt, 2);
        rec.updated_at = sqlite3_column_int64(sg.stmt, 3);
        return Result<std::optional<OAuthTokenRecord>>::Ok(std::move(rec));
    }
    return Result<std::optional<OAuthTokenRecord>>::Ok(std::nullopt);
}

Result<std::vector<std::string>> Store::list_oauth_server_ids() {
    using Ids = Result<std::vector<std::string>>;
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Ids::Err("Store not open");

    StmtGuard sg;
    const char* sql = "SELECT server_id FROM oauth_tokens ORDER BY server_id";
    if (sqlite3_prepare_v2(db_, sql, -1, &sg.stmt, nullptr) != SQLITE_OK) {
        return Ids::Err(sqlite3_errmsg(db_));
    }
    std::vector<std::string> ids;
    int rc = SQLITE_DONE;
    while ((rc = sqlite3_step(sg.stmt)) == SQLITE_ROW) ids.push_back(col_text(sg.stmt, 0));
    if (rc != SQLITE_DONE) return Ids::Err(sqlite3_errmsg(db_));
    return Ids::Ok(std::move(ids));
}

Result<int> Store::delete_oauth_token(const std::string& server_id) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Result<int>::Err("Store not open");

    StmtGuard sg;
    const char* sql = "DELETE FROM oauth_tokens WHERE server_id = ?";
    if (sqlite3_prepare_v2(db_, sql, -1, &sg.stmt, nullptr) != SQLITE_OK) {
        return Result<int>::Err(sqlite3_errmsg(db_));
    }
    sqlite3_bind_text(sg.stmt, 1, server_id.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(sg.stmt) != SQLITE_DONE) return Result<int>::Err(sqlite3_errmsg(db_));
    return Result<int>::Ok(sqlite3_changes(db_));
}

Status Store::add_permission_rule(const std::string& scope,
                                  const std::string& effect,
                                  const std::string& tool_pattern,
                                  const std::string& target_pattern,
                                  int64_t* id_out) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Status::Err("Store not open");

    StmtGuard sg;
    const char* sql =
        "INSERT INTO permission_rules(scope, effect, tool_pattern, target_pattern, created_at) "
        "VALUES(?, ?, ?, ?, ?)";
    if (sqlite3_prepare_v2(db_, sql, -1, &sg.stmt, nullptr) != SQLITE_OK) {
        return Status::Err(sqlite3_errmsg(db_));
    }
    sqlite3_bind_text(sg.stmt, 1, scope.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(sg.stmt, 2, effect.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(sg.stmt, 3, tool_pattern.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(sg.stmt, 4, target_pattern.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(sg.stmt, 5, unix_now_sec());
    if (sqlite3_step(sg.stmt) != SQLITE_DONE) return Status::Err(sqlite3_errmsg(db_));
    if (id_out) *id_out = sqlite3_last_insert_rowid(db_);
    return Status::Ok();
}

Status Store::delete_permission_rule(int64_t id) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Status::Err("Store not open");
    StmtGuard sg;
    if (sqlite3_prepare_v2(db_, "DELETE FROM permission_rules WHERE id = ?", -1, &sg.stmt, nullptr) !=
        SQLITE_OK) {
        return Status::Err(sqlite3_errmsg(db_));
    }
    sqlite3_bind_int64(sg.stmt, 1, id);
    if (sqlite3_step(sg.stmt) != SQLITE_DONE) return Status::Err(sqlite3_errmsg(db_));
    return Status::Ok();
}

bool Store::first_time(const std::string& key) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return false;
    StmtGuard sg;
    if (sqlite3_prepare_v2(db_, "INSERT OR IGNORE INTO told_once(key, created_at) VALUES(?, ?)", -1,
                           &sg.stmt, nullptr) != SQLITE_OK) {
        return false;
    }
    sqlite3_bind_text(sg.stmt, 1, key.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(sg.stmt, 2, unix_now_sec());
    return sqlite3_step(sg.stmt) == SQLITE_DONE && sqlite3_changes(db_) == 1;
}

Result<std::vector<StoredPermissionRule>> Store::load_permission_rules() {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Result<std::vector<StoredPermissionRule>>::Err("Store not open");

    StmtGuard sg;
    const char* sql =
        "SELECT id, scope, effect, tool_pattern, target_pattern, created_at "
        "FROM permission_rules ORDER BY id ASC";
    if (sqlite3_prepare_v2(db_, sql, -1, &sg.stmt, nullptr) != SQLITE_OK) {
        return Result<std::vector<StoredPermissionRule>>::Err(sqlite3_errmsg(db_));
    }
    std::vector<StoredPermissionRule> out;
    while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
        StoredPermissionRule r;
        r.id = sqlite3_column_int64(sg.stmt, 0);
        r.scope = col_text(sg.stmt, 1);
        r.effect = col_text(sg.stmt, 2);
        r.tool_pattern = col_text(sg.stmt, 3);
        r.target_pattern = col_text(sg.stmt, 4);
        r.created_at = sqlite3_column_int64(sg.stmt, 5);
        out.push_back(std::move(r));
    }
    return Result<std::vector<StoredPermissionRule>>::Ok(std::move(out));
}

}  // namespace proteus
