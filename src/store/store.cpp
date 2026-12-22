#include "store/store.hpp"

#include "core/json_compact.hpp"
#include "core/process_util.hpp"
#include "core/utf8.hpp"
#include "llm/provider_auth.hpp"
#include "store/session_locks.hpp"

#include "sqlite3.h"
#include "yyjson.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <iterator>
#include <map>
#include <set>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>
#include <variant>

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
    sqlite3_busy_timeout(mig, kStoreWaitMs);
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

CREATE TABLE IF NOT EXISTS prompt_history (
    id INTEGER PRIMARY KEY,
    session_id TEXT NOT NULL,
    folder TEXT NOT NULL,
    bytes INTEGER NOT NULL,
    message_id TEXT NOT NULL DEFAULT '',
    start INTEGER NOT NULL DEFAULT 0,
    text TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_prompt_history_folder ON prompt_history(folder, id);
CREATE INDEX IF NOT EXISTS idx_prompt_history_session ON prompt_history(session_id);
)SQL";

// What later versions have added to these tables. "PRAGMA user_version" is the version of a database: 0 if it
// is from before there were versions, like those of Proteus 0.7.1. An older Proteus can still use a newer
// database, because it names all columns that it reads and writes. That is why a new column needs a default, and
// why no column or table may get another name or go away.
struct AddedColumn {
    int version;
    const char *table, *name, *type;
};
constexpr AddedColumn kAddedColumns[] = {
    {1, "sessions", "effort", "TEXT"},
    {2, "tool_audit", "args_message_id", "TEXT NOT NULL DEFAULT ''"},
    {2, "tool_audit", "args_call", "INTEGER NOT NULL DEFAULT 0"},
};
// A new table with rows of sessions needs a new version, too. Otherwise an older Proteus that deletes a session would
// leave them behind.
constexpr int64_t kSchemaVersion = 3;  // with prompt_history
static_assert(std::end(kAddedColumns)[-1].version <= kSchemaVersion);

int64_t store_number(sqlite3* db, const char* sql) {
    StmtGuard sg;
    if (sqlite3_prepare_v2(db, sql, -1, &sg.stmt, nullptr) != SQLITE_OK) return 0;
    return sqlite3_step(sg.stmt) == SQLITE_ROW ? sqlite3_column_int64(sg.stmt, 0) : 0;
}

// A value for a statement: a number, a text or NULL. A text has to live until the statement is done.
using SqlValue = std::variant<std::nullptr_t, int64_t, std::string_view>;

// Runs a statement. `read_row` gets each row of the result.
Status run_sql(sqlite3* db, const std::string& sql, std::initializer_list<SqlValue> values,
               const std::function<void(sqlite3_stmt*)>& read_row = nullptr) {
    StmtGuard sg;
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &sg.stmt, nullptr) != SQLITE_OK) return Status::Err(sqlite3_errmsg(db));
    int i = 0;
    for (const SqlValue& value : values) {
        ++i;
        if (const auto* number = std::get_if<int64_t>(&value)) {
            sqlite3_bind_int64(sg.stmt, i, *number);
        } else if (const auto* text = std::get_if<std::string_view>(&value)) {
            sqlite3_bind_text(sg.stmt, i, text->data(), static_cast<int>(text->size()), SQLITE_STATIC);
        }
    }
    int rc = SQLITE_DONE;
    while ((rc = sqlite3_step(sg.stmt)) == SQLITE_ROW) {
        if (read_row) read_row(sg.stmt);
    }
    return rc == SQLITE_DONE ? Status::Ok() : Status::Err(sqlite3_errmsg(db));
}

// How long the file is, or how long it gets when the contents of the write-ahead log move there
int64_t store_file_size(sqlite3* db) {
    const int64_t size = store_number(db, "PRAGMA page_count") * store_number(db, "PRAGMA page_size");
    struct stat file {};
    return stat(sqlite3_db_filename(db, "main"), &file) == 0 ? std::max<int64_t>(size, file.st_size) : size;
}

// The tables that have rows for each session: when a row was written, the texts in it, and whether a session that has one
// counts as used. Pruning goes by this list, so a new table of this kind belongs here.
struct SessionTable {
    const char *name, *time, *texts;
    bool used;
};
constexpr SessionTable kSessionTables[] = {
    {"messages", "created_at", "octet_length(content_json)", true},
    {"tool_audit", "created_at", "octet_length(args_json) + octet_length(result_summary)", true},
    {"prompt_history", "created_at", "octet_length(text)", false},
    {"session_kv", "updated_at", "octet_length(value_json)", false},
    {"session_prefix", "updated_at", "octet_length(state_json)", false},
};

// Takes the mutex and lets SQLite wait, both for about `wait_ms` at most. Another thread that waits for the database keeps
// the mutex meanwhile.
class StoreShortLock {
public:
    StoreShortLock(std::mutex& mu, sqlite3* const& db, int wait_ms) : lock_(mu, std::try_to_lock), db_(db) {
        const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(wait_ms);
        while (!lock_.owns_lock() && std::chrono::steady_clock::now() < until) {
            usleep(2000);
            (void)lock_.try_lock();
        }
        if (lock_.owns_lock() && db_) sqlite3_busy_timeout(db_, wait_ms);
    }
    ~StoreShortLock() {
        if (lock_.owns_lock() && db_) sqlite3_busy_timeout(db_, kStoreWaitMs);
    }
    StoreShortLock(const StoreShortLock&) = delete;
    StoreShortLock& operator=(const StoreShortLock&) = delete;
    bool owned() const { return lock_.owns_lock(); }

private:
    std::unique_lock<std::mutex> lock_;
    sqlite3* const& db_;
};

// The arguments of the tool calls in a saved reply
std::vector<std::string> saved_call_arguments(const std::string& content_json) {
    std::vector<std::string> arguments;
    yyjson_doc* doc = yyjson_read(content_json.c_str(), content_json.size(), 0);
    size_t i = 0, count = 0;
    yyjson_val* call = nullptr;
    yyjson_arr_foreach(yyjson_obj_get(yyjson_doc_get_root(doc), "tool_calls"), i, count, call) {
        arguments.push_back(json_str(call, "args_json"));
    }
    yyjson_doc_free(doc);
    return arguments;
}

constexpr const char* kSessionColumns =
    "id, parent_session_id, workspace_path, title, provider, model, effort, created_at, updated_at";

Status insert_session(sqlite3* db, const SessionRecord& s) {
    return run_sql(db, std::string("INSERT INTO sessions(") + kSessionColumns + ") VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   {s.id, s.parent_session_id, s.workspace_path, s.title, s.provider, s.model,
                    s.effort ? SqlValue(*s.effort) : SqlValue(nullptr), s.created_at, s.updated_at});
}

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

// SQLite calls again() while another program has locked the database that is being opened.
struct WaitToOpen {
    const std::function<void()>& on_wait;
    std::optional<std::chrono::steady_clock::time_point> since = {};
    bool told = false;

    static int again(void* data, int) {
        auto& wait = *static_cast<WaitToOpen*>(data);
        const auto now = std::chrono::steady_clock::now();
        if (!wait.since) wait.since = now;
        if (now - *wait.since > std::chrono::minutes(1)) return 0;
        if (!wait.told && wait.on_wait && now - *wait.since > std::chrono::seconds(1)) {
            wait.told = true;
            wait.on_wait();
        }
        usleep(20000);
        return 1;
    }
};

constexpr int64_t kMaxPrompts = 1000;                      // per folder
constexpr size_t kLongPromptBytes = 4096;                  // what is longer isn't kept twice
constexpr size_t kMaxPromptBytes = 1024 * 1024;            // what is longer isn't kept
constexpr size_t kMaxLongPromptBytes = 8 * 1024 * 1024;    // of all long ones that are loaded

std::string store_message_text(const std::string& content_json) {
    yyjson_doc* doc = yyjson_read(content_json.data(), content_json.size(), 0);
    yyjson_val* text = yyjson_obj_get(yyjson_doc_get_root(doc), "text");
    std::string out = yyjson_is_str(text) ? std::string(yyjson_get_str(text), yyjson_get_len(text)) : "";
    yyjson_doc_free(doc);
    return out;
}

}  // namespace

// SQLite looks for a folder where it may write and search with the bits 03. On Windows, both have other values.
static int store_access(const char* path, int mode) { return access(path, mode == 03 ? W_OK | X_OK : mode); }

void prepare_sqlite() {
    static const bool done = [] {
        sqlite3_vfs* vfs = store_is_windows_host() ? sqlite3_vfs_find(nullptr) : nullptr;
        if (vfs) {
            vfs->xSetSystemCall(vfs, "access", reinterpret_cast<sqlite3_syscall_ptr>(store_access));
            sqlite3_temp_directory = sqlite3_mprintf("%s", own_path(temp_folder()).c_str());
        }
        return true;
    }();
    (void)done;
}

Store::~Store() { close(); }

Status Store::open(const std::string& path, const std::function<void()>& on_wait) {
    const std::string db_path = own_path(path);
    prepare_sqlite();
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

    // Set busy timeout BEFORE any pragma or DDL so concurrent sessions wait cleanly. Without the database, nothing of the whole
    // run is saved, so this waits longer than saving does later. On Windows, `proteus sessions prune` locks a large one for a while.
    WaitToOpen wait{on_wait};
    sqlite3_busy_handler(db_, WaitToOpen::again, &wait);
    // What SQLite needs for a moment, to sort many rows or for VACUUM, stays in memory. On a full disk, temporary files
    // would take even more space.
    (void)exec_sql_locked("PRAGMA temp_store = MEMORY");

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

    sqlite3_busy_timeout(db_, kStoreWaitMs);
    db_path_ = db_path;
    // SQLite knows the real path, also if this one goes through a link. It has none for a database in memory.
    real_path_ = sqlite3_db_filename(db_, "main");
    locks_ = std::make_shared<SessionLocks>(real_path_);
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
    if (const Status st = insert_session(db_, rec); !st.ok()) return Result<SessionRecord>::Err(st.error->message);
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
    if (rc == SQLITE_DONE) return Result<SessionRecord>::Err("Session not found: " + session_id, kErrNoSession);
    if (rc != SQLITE_ROW) return Result<SessionRecord>::Err(sqlite3_errmsg(db_));
    return Result<SessionRecord>::Ok(read_session_row(sg.stmt));
}

Result<std::vector<SessionRecord>> Store::find_sessions(const std::string& condition, int limit) {
    using Found = Result<std::vector<SessionRecord>>;
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Found::Err("Store not open");

    StmtGuard sg;
    // A server for other programs has only tool calls. Times are in seconds, so the last message decides between two sessions of
    // the same second.
    const std::string sql = std::string("SELECT ") + kSessionColumns +
                            ", max(updated_at, ifnull((SELECT max(a.created_at) FROM tool_audit a WHERE a.session_id = s.id), 0)) AS last_used "
                            "FROM sessions s WHERE " + condition + " ORDER BY last_used DESC, "
                            "(SELECT m.rowid FROM messages m WHERE m.session_id = s.id ORDER BY m.seq DESC LIMIT 1) DESC LIMIT ?";
    if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &sg.stmt, nullptr) != SQLITE_OK) return Found::Err(sqlite3_errmsg(db_));
    sqlite3_bind_int(sg.stmt, 1, limit);
    std::vector<SessionRecord> out;
    int rc = SQLITE_DONE;
    while ((rc = sqlite3_step(sg.stmt)) == SQLITE_ROW) {
        out.push_back(read_session_row(sg.stmt));
        out.back().updated_at = sqlite3_column_int64(sg.stmt, 9);
    }
    if (rc != SQLITE_DONE) return Found::Err(sqlite3_errmsg(db_));
    for (auto& session : out) session.open_elsewhere = locks_->taken_elsewhere(session.id);
    return Found::Ok(std::move(out));
}

Result<std::shared_ptr<void>> Store::lock_session(const std::string& session_id) {
    using Lock = Result<std::shared_ptr<void>>;
    std::shared_ptr<SessionLocks> locks;
    {
        std::lock_guard<std::mutex> lock(mu_);  // not while it waits for the session
        locks = locks_;
    }
    if (!locks) return Lock::Ok(nullptr);
    if (!locks->take(session_id)) {
        return Lock::Err("Session " + session_id + " is open in another Proteus. Close it there, or start a new session.", kErrOpenElsewhere);
    }
    return Lock::Ok(std::shared_ptr<void>(locks.get(), [locks, session_id](void*) { locks->release(session_id); }));
}

Result<std::vector<SessionRecord>> Store::list_sessions(int limit) {
    return find_sessions("(EXISTS (SELECT 1 FROM messages WHERE session_id = s.id) OR "
                         "EXISTS (SELECT 1 FROM tool_audit WHERE session_id = s.id))", limit);
}

Result<std::vector<SessionRecord>> Store::sessions_to_resume() {
    return find_sessions("parent_session_id = '' AND EXISTS (SELECT 1 FROM messages WHERE session_id = s.id)", -1);
}

Status Store::save_session_settings(const SessionRecord& session) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Status::Err("Store not open");

    return run_sql(db_,
                   "UPDATE sessions SET workspace_path = ?2, title = ?3, provider = ?4, model = ?5, effort = ?6 WHERE id = ?1 "
                   "AND (workspace_path <> ?2 OR title <> ?3 OR provider <> ?4 OR model <> ?5 OR effort IS NOT ?6)",
                   {session.id, session.workspace_path, session.title, session.provider, session.model,
                    session.effort ? SqlValue(*session.effort) : SqlValue(nullptr)});
}

Result<std::vector<SessionTree>> Store::unused_sessions_locked(int64_t before) {
    using Trees = Result<std::vector<SessionTree>>;
    if (!db_) return Trees::Err("Store not open");
    if (store_number(db_, "PRAGMA user_version") > kSchemaVersion) {
        return Trees::Err("A later version of Proteus has used this database, and only that one knows everything that belongs to a session. Use it to delete sessions.");
    }
    std::map<std::string, SessionTree> all;  // each one alone at first
    Status st = run_sql(db_, std::string("SELECT ") + kSessionColumns + " FROM sessions", {}, [&](sqlite3_stmt* stmt) {
        SessionRecord session = read_session_row(stmt);
        const std::string id = session.id;
        all[id].session = std::move(session);
    });
    // Something can have been written in a session that was never saved. Nobody can open that one again, so it counts as empty.
    std::set<std::string> never_saved;
    if (st.ok()) {
        st = run_sql(db_, "SELECT DISTINCT session_id FROM prompt_history WHERE session_id <> '' AND session_id NOT IN "
                          "(SELECT id FROM sessions)", {}, [&](sqlite3_stmt* stmt) { never_saved.insert(col_text(stmt, 0)); });
    }
    for (const auto& id : never_saved) all[id].session.id = id;
    for (const SessionTable& table : kSessionTables) {
        if (!st.ok()) break;
        // Besides its texts, a row takes about 150 bytes, most of them for IDs and indexes.
        st = run_sql(db_, std::string("SELECT session_id, max(") + table.time + "), sum(" + table.texts + ") + 150 * count(*) FROM " +
                              table.name + " GROUP BY session_id", {}, [&](sqlite3_stmt* stmt) {
            const auto it = all.find(col_text(stmt, 0));
            if (it == all.end()) return;  // such as the choices of the user, which belong to no session
            it->second.session.updated_at = std::max(it->second.session.updated_at, int64_t{sqlite3_column_int64(stmt, 1)});
            it->second.bytes += sqlite3_column_int64(stmt, 2);
            if (table.used && !never_saved.count(it->first)) it->second.empty = false;
        });
    }
    if (!st.ok()) return Trees::Err(st.error->message);

    std::map<std::string, SessionTree> trees;
    for (const auto& [id, one] : all) {
        const SessionRecord* first = &one.session;
        for (size_t i = 0; i < all.size(); ++i) {  // an end, even if two sessions name each other
            const auto parent = all.find(first->parent_session_id);
            if (parent == all.end()) break;
            first = &parent->second.session;
        }
        SessionTree& tree = trees[first->id];
        const int64_t last_used = std::max(tree.session.updated_at, one.session.updated_at);
        if (id == first->id) tree.session = one.session;
        tree.session.updated_at = last_used;
        tree.ids.push_back(id);
        tree.empty = tree.empty && one.empty;
        tree.bytes += one.bytes;
    }
    std::vector<SessionTree> unused;
    for (auto& [_, tree] : trees) {
        if (tree.session.updated_at > before) continue;
        for (const auto& id : tree.ids) tree.session.open_elsewhere = tree.session.open_elsewhere || locks_->taken_elsewhere(id);
        unused.push_back(std::move(tree));
    }
    std::stable_sort(unused.begin(), unused.end(),
                     [](const SessionTree& a, const SessionTree& b) { return a.session.updated_at > b.session.updated_at; });
    return Trees::Ok(std::move(unused));
}

Result<std::vector<SessionTree>> Store::unused_sessions(int64_t before) {
    std::lock_guard<std::mutex> lock(mu_);
    return unused_sessions_locked(before);
}

Result<int64_t> Store::space_without(const std::vector<SessionTree>& sessions) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Result<int64_t>::Err("Store not open");

    // Everything but the pages in use. The file can also be longer than the database in it: with a rollback journal, SQLite cuts
    // it when all else is done, and a process may have been killed right before that.
    const int64_t page_size = store_number(db_, "PRAGMA page_size"), free_pages = store_number(db_, "PRAGMA freelist_count");
    int64_t bytes = store_file_size(db_) - (store_number(db_, "PRAGMA page_count") - free_pages) * page_size;
    std::set<std::string> gone, texts;
    for (const auto& tree : sessions) {
        gone.insert(tree.ids.begin(), tree.ids.end());
        bytes += tree.bytes;
    }
    Status st = run_sql(db_, "SELECT session_id, system_prompt_id, tools_id FROM session_prefix", {}, [&](sqlite3_stmt* stmt) {
        if (gone.count(col_text(stmt, 0))) return;
        texts.insert(col_text(stmt, 1));
        texts.insert(col_text(stmt, 2));
    });
    if (st.ok()) {
        st = run_sql(db_, "SELECT id, octet_length(text) FROM prefix_texts", {}, [&](sqlite3_stmt* stmt) {
            if (!texts.count(col_text(stmt, 0))) bytes += sqlite3_column_int64(stmt, 1);
        });
    }
    return st.ok() ? Result<int64_t>::Ok(bytes) : Result<int64_t>::Err(st.error->message);
}

Result<std::vector<SessionTree>> Store::delete_sessions(const std::vector<SessionTree>& sessions, int64_t before) {
    using Trees = Result<std::vector<SessionTree>>;
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Trees::Err("Store not open");

    std::set<std::string> ours;  // from here on, no other Proteus can open them
    for (const auto& tree : sessions) {
        for (const auto& id : tree.ids) {
            if (locks_->take(id)) ours.insert(id);
        }
    }
    std::vector<SessionTree> gone;
    const Status st = in_transaction_locked([&]() {
        auto unused = unused_sessions_locked(before);  // now that nobody can use them
        if (!unused.ok()) return Status::Err(unused.error->message);
        for (auto& tree : *unused.value) {
            if (!std::all_of(tree.ids.begin(), tree.ids.end(), [&](const std::string& id) { return ours.count(id) > 0; })) continue;
            for (const auto& id : tree.ids) {
                for (const SessionTable& table : kSessionTables) {
                    const Status deleted = run_sql(db_, std::string("DELETE FROM ") + table.name + " WHERE session_id = ?", {id});
                    if (!deleted.ok()) return deleted;
                }
                const Status deleted = run_sql(db_, "DELETE FROM sessions WHERE id = ?", {id});
                if (!deleted.ok()) return deleted;
            }
            gone.push_back(std::move(tree));
        }
        return run_sql(db_, "DELETE FROM prefix_texts WHERE id NOT IN "
                            "(SELECT system_prompt_id FROM session_prefix UNION SELECT tools_id FROM session_prefix)", {});
    });
    for (const auto& id : ours) locks_->release(id);
    return st.ok() ? Trees::Ok(std::move(gone)) : Trees::Err(st.error->message);
}

Status Store::give_back_space() {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Status::Err("Store not open");

    const Status st = exec_sql_locked("VACUUM");
    // With a write-ahead log, the file only shrinks when the contents of the log move there. That is also how the log gets small
    // again after a failure.
    bool waiting = false;
    const Status moved = run_sql(db_, "PRAGMA wal_checkpoint(TRUNCATE)", {}, [&](sqlite3_stmt* stmt) { waiting = sqlite3_column_int(stmt, 0) != 0; });
    if (!st.ok() || !moved.ok()) return st.ok() ? moved : st;
    return waiting ? Status::Err("another program is reading the database") : Status::Ok();
}

int64_t Store::size() {
    std::lock_guard<std::mutex> lock(mu_);
    return db_ ? store_file_size(db_) : 0;
}

Result<MessageRecord> Store::append_message(const std::string& session_id,
                                            const std::string& role,
                                            const std::string& content_json,
                                            int64_t tokens_in,
                                            int64_t tokens_out,
                                            const std::string& parent_msg_id,
                                            const SessionRecord& session) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Result<MessageRecord>::Err("Store not open");

    MessageRecord rec;
    rec.id = generate_id("msg");
    rec.session_id = session_id;
    rec.parent_msg_id = parent_msg_id;
    rec.role = role;
    rec.content_json = content_json;
    rec.tokens_in = tokens_in;
    rec.tokens_out = tokens_out;
    rec.created_at = unix_now_sec();
    const Status st = in_transaction_locked([&]() {
        Status done = run_sql(db_, "UPDATE sessions SET updated_at = ? WHERE id = ?", {rec.created_at, rec.session_id});
        if (done.ok() && sqlite3_changes(db_) == 0) {
            SessionRecord fresh = session;
            fresh.id = rec.session_id;
            fresh.created_at = fresh.updated_at = rec.created_at;
            done = insert_session(db_, fresh);
        }
        if (done.ok()) {
            done = run_sql(db_, "SELECT COALESCE(MAX(seq), 0) + 1 FROM messages WHERE session_id = ?", {rec.session_id},
                           [&](sqlite3_stmt* row) { rec.seq = sqlite3_column_int64(row, 0); });
        }
        if (!done.ok()) return done;
        return run_sql(db_,
                       "INSERT INTO messages(id, session_id, parent_msg_id, seq, role, content_json, "
                       "tokens_in, tokens_out, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
                       {rec.id, rec.session_id, rec.parent_msg_id, rec.seq, rec.role, rec.content_json,
                        rec.tokens_in, rec.tokens_out, rec.created_at});
    });
    if (!st.ok()) return Result<MessageRecord>::Err(st.error->message);
    if (role == "user" && content_json.size() > kLongPromptBytes) share_long_prompts_locked(rec);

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

    // The model's reply is saved before its tools run, and has the same arguments, unless a hook changed them or a script made
    // the call. So a long text, such as that of a whole file, stays there, and the row says where it is.
    std::string message_id;
    int64_t message_call = 0;
    if (rec.args_json.size() > 256) {
        (void)run_sql(db_, "SELECT id, content_json FROM messages WHERE session_id = ? AND role = 'assistant' ORDER BY seq DESC LIMIT 1",
                      {rec.session_id}, [&](sqlite3_stmt* stmt) {
            const auto calls = saved_call_arguments(col_text(stmt, 1));
            const auto same = std::find(calls.begin(), calls.end(), rec.args_json);
            if (same == calls.end()) return;
            message_id = col_text(stmt, 0);
            message_call = same - calls.begin();
        });
    }
    return run_sql(db_, "INSERT INTO tool_audit(id, session_id, parent_call_id, tool_name, args_json, args_message_id, args_call, decision, "
                        "duration_ms, result_summary, is_error, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   {rec.id.empty() ? generate_id("aud") : rec.id, rec.session_id, rec.parent_call_id, rec.tool_name,
                    message_id.empty() ? rec.args_json : std::string(), message_id, message_call, rec.decision, rec.duration_ms,
                    rec.result_summary, int64_t{rec.is_error}, rec.created_at ? rec.created_at : unix_now_sec()});
}

Result<std::vector<ToolAuditRecord>> Store::list_tool_audit(const std::string& session_id,
                                                            int limit) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Result<std::vector<ToolAuditRecord>>::Err("Store not open");

    std::vector<ToolAuditRecord> out;
    const Status st = run_sql(db_, "SELECT a.id, a.session_id, a.parent_call_id, a.tool_name, a.args_json, a.decision, a.duration_ms, "
                                   "a.result_summary, a.is_error, a.created_at, a.args_call, m.content_json "
                                   "FROM tool_audit a LEFT JOIN messages m ON m.id = a.args_message_id WHERE a.session_id = ? "
                                   "ORDER BY a.created_at ASC, a.rowid ASC LIMIT ?",
                              {session_id, int64_t{limit}}, [&](sqlite3_stmt* stmt) {
        ToolAuditRecord rec;
        rec.id = col_text(stmt, 0);
        rec.session_id = col_text(stmt, 1);
        rec.parent_call_id = col_text(stmt, 2);
        rec.tool_name = col_text(stmt, 3);
        rec.args_json = col_text(stmt, 4);
        rec.decision = col_text(stmt, 5);
        rec.duration_ms = sqlite3_column_int64(stmt, 6);
        rec.result_summary = col_text(stmt, 7);
        rec.is_error = sqlite3_column_int(stmt, 8) != 0;
        rec.created_at = sqlite3_column_int64(stmt, 9);
        if (sqlite3_column_type(stmt, 11) != SQLITE_NULL) {
            auto calls = saved_call_arguments(col_text(stmt, 11));
            const size_t call = static_cast<size_t>(sqlite3_column_int64(stmt, 10));
            if (call < calls.size()) rec.args_json = std::move(calls[call]);
        }
        out.push_back(std::move(rec));
    });
    return st.ok() ? Result<std::vector<ToolAuditRecord>>::Ok(std::move(out)) : Result<std::vector<ToolAuditRecord>>::Err(st.error->message);
}

Status Store::save_session_prefix(const std::string& session_id, const SessionPrefix& prefix) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Status::Err("Store not open");

    // Most sessions begin with the same texts, so each text is stored once. The row that names them comes in the same
    // step: a text that no row names could be deleted.
    const std::string system_prompt_id = sha256_hex(prefix.system_prompt);
    const std::string tools_id = sha256_hex(prefix.tools_json);
    return in_transaction_locked([&]() {
        const char* add_text = "INSERT OR IGNORE INTO prefix_texts(id, text) VALUES(?, ?)";
        Status st = run_sql(db_, add_text, {system_prompt_id, prefix.system_prompt});
        if (st.ok()) st = run_sql(db_, add_text, {tools_id, prefix.tools_json});
        if (!st.ok()) return st;
        return run_sql(db_,
                       "INSERT OR REPLACE INTO session_prefix(session_id, system_prompt_id, tools_id, state_json, updated_at) "
                       "VALUES(?, ?, ?, ?, ?)",
                       {session_id, system_prompt_id, tools_id, prefix.state_json, unix_now_sec()});
    });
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

Result<bool> Store::replace_oauth_token(const std::string& server_id,
                                        const std::string& old_json,
                                        const std::string& token_json,
                                        int64_t expires_at) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return Result<bool>::Err("Store not open");

    StmtGuard sg;
    const char* sql =
        "UPDATE oauth_tokens SET token_json = ?, expires_at = ?, updated_at = ? "
        "WHERE server_id = ? AND token_json = ?";
    if (sqlite3_prepare_v2(db_, sql, -1, &sg.stmt, nullptr) != SQLITE_OK) {
        return Result<bool>::Err(sqlite3_errmsg(db_));
    }
    sqlite3_bind_text(sg.stmt, 1, token_json.c_str(), static_cast<int>(token_json.size()), SQLITE_TRANSIENT);
    sqlite3_bind_int64(sg.stmt, 2, expires_at);
    sqlite3_bind_int64(sg.stmt, 3, unix_now_sec());
    sqlite3_bind_text(sg.stmt, 4, server_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(sg.stmt, 5, old_json.c_str(), static_cast<int>(old_json.size()), SQLITE_TRANSIENT);
    if (sqlite3_step(sg.stmt) != SQLITE_DONE) return Result<bool>::Err(sqlite3_errmsg(db_));
    return Result<bool>::Ok(sqlite3_changes(db_) > 0);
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
    int step = SQLITE_ROW;
    while ((step = sqlite3_step(sg.stmt)) == SQLITE_ROW) {
        StoredPermissionRule r;
        r.id = sqlite3_column_int64(sg.stmt, 0);
        r.scope = col_text(sg.stmt, 1);
        r.effect = col_text(sg.stmt, 2);
        r.tool_pattern = col_text(sg.stmt, 3);
        r.target_pattern = col_text(sg.stmt, 4);
        r.created_at = sqlite3_column_int64(sg.stmt, 5);
        out.push_back(std::move(r));
    }
    if (step != SQLITE_DONE) return Result<std::vector<StoredPermissionRule>>::Err(sqlite3_errmsg(db_));  // some are missing
    return Result<std::vector<StoredPermissionRule>>::Ok(std::move(out));
}

Status Store::add_prompt(const std::string& session_id, const std::string& folder, const std::string& typed, int wait_ms) {
    const std::string text = to_valid_utf8(typed);  // as the message has it
    if (text.size() > kMaxPromptBytes) return Status::Ok();
    const StoreShortLock lock(mu_, db_, wait_ms);
    if (!lock.owned()) return Status::Err("The database is in use");
    if (!db_) return Status::Err("Store not open");

    const int64_t bytes = static_cast<int64_t>(text.size());
    const Status st = run_sql(db_, "INSERT INTO prompt_history(session_id, folder, bytes, text, created_at) VALUES(?, ?, ?, ?, ?)",
                              {session_id, folder, bytes, text, unix_now_sec()});
    if (!st.ok()) return st;
    // The same prompt from before makes way. Without one, this writes nothing.
    return run_sql(db_, "DELETE FROM prompt_history WHERE folder = ? AND bytes = ? AND text = ? AND id < ?",
                   {folder, bytes, text, int64_t{sqlite3_last_insert_rowid(db_)}});
}

// Long prompts that are in this message, too, need no copy of their own. They were written just before it.
void Store::share_long_prompts_locked(const MessageRecord& message) {
    const std::string text = store_message_text(message.content_json);
    if (text.size() <= kLongPromptBytes) return;
    std::vector<std::pair<int64_t, int64_t>> found;
    (void)run_sql(db_, "SELECT id, text FROM prompt_history WHERE id > (SELECT MAX(id) FROM prompt_history) - 100 "
                       "AND session_id = ? AND message_id = '' AND bytes > ?",
                  {message.session_id, static_cast<int64_t>(kLongPromptBytes)}, [&](sqlite3_stmt* row) {
        const size_t start = text.find(col_text(row, 1));
        if (start != std::string::npos) found.emplace_back(sqlite3_column_int64(row, 0), static_cast<int64_t>(start));
    });
    for (const auto& [id, start] : found) {  // if it fails, the prompt is there twice
        (void)run_sql(db_, "UPDATE prompt_history SET text = '', message_id = ?, start = ? WHERE id = ?", {message.id, start, id});
    }
}

Result<std::vector<std::string>> Store::load_prompts(const std::string& folder, int wait_ms) {
    using Prompts = Result<std::vector<std::string>>;
    const StoreShortLock lock(mu_, db_, wait_ms);
    if (!lock.owned()) return Prompts::Err("The database is in use");
    if (!db_) return Prompts::Err("Store not open");

    std::vector<std::string> prompts;
    int64_t rows = 0, oldest = 0;
    size_t long_bytes = 0;
    const Status st = run_sql(db_, "SELECT h.id, h.bytes, h.text, h.message_id, h.start, m.content_json FROM prompt_history h "
                                   "LEFT JOIN messages m ON m.id = h.message_id WHERE h.folder = ? ORDER BY h.id DESC LIMIT ?",
                              {folder, kMaxPrompts}, [&](sqlite3_stmt* row) {
        ++rows;
        oldest = sqlite3_column_int64(row, 0);
        const size_t bytes = static_cast<size_t>(sqlite3_column_int64(row, 1));
        if (bytes > kLongPromptBytes && (long_bytes += bytes) > kMaxLongPromptBytes) return;
        std::string text = col_text(row, 2);
        if (!col_text(row, 3).empty()) {
            const size_t start = static_cast<size_t>(sqlite3_column_int64(row, 4));
            const std::string whole = store_message_text(col_text(row, 5));
            if (start > whole.size() || whole.size() - start < bytes) return;  // the message is gone
            text = whole.substr(start, bytes);
        }
        prompts.push_back(std::move(text));
    });
    if (!st.ok()) return Prompts::Err(st.error->message);
    std::reverse(prompts.begin(), prompts.end());
    if (rows == kMaxPrompts) (void)run_sql(db_, "DELETE FROM prompt_history WHERE folder = ? AND id < ?", {folder, oldest});
    return Prompts::Ok(std::move(prompts));
}

}  // namespace proteus
