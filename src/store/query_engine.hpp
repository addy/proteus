#pragma once

#include "core/result.hpp"
#include "security/file_rules.hpp"
#include "store/store.hpp"
#include "tools/feedback.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

struct sqlite3;

namespace proteus {

struct QueryLimits {
    size_t max_rows = 200;
    size_t max_cell_bytes = 2048;
    size_t max_result_bytes = 32768;  // 32 KiB cap
    int timeout_ms = 5000;            // enforced via wall-clock deadline + sqlite3_interrupt
    size_t max_repo_files = 20000;
    size_t max_symbol_files = 2000;
};

struct RepoFileRow {
    std::string path;
    std::string ext;
    int64_t size_bytes = 0;
    int64_t line_count = 0;
    int64_t mtime_sec = 0;
    bool is_binary = false;
};

struct RepoSymbolRow {
    int64_t line = 0;
    std::string signature;
};

// Ephemeral, read-only :memory: SQLite query engine over the current session
// and workspace. It has a database of its own, and only SELECT and WITH get through, so queries can't
// reach files. Needs no virtual tables, views, authorizer or progress callback.
class QueryEngine {
public:
    QueryEngine(Store* store, std::string session_id, std::string workspace_dir);

    // `repo_files` shows what `glob` would find in the workspace, and `repo_symbols` what `grep` would. `why_not` says why
    // this tool can't be used there, or "". Files that `rules` doesn't leave open for it are left out.
    void set_file_check(std::function<std::string(const std::string& tool)> why_not, std::function<FileRules(const std::string& tool)> rules) {
        why_no_files_ = std::move(why_not);
        file_rules_ = std::move(rules);
    }

    // Returns compact JSON metadata describing all queryable tables & columns.
    static std::string schema_description_json();

    // Runs a single read-only SELECT/WITH query over lazily materialized :memory: tables.
    // Rejects multi-statement SQL, DDL/DML/PRAGMA, and queries that exceed limits.
    Result<std::string> execute_json(std::string_view sql,
                                     const std::string& params_json = "[]",
                                     const QueryLimits& limits = {});

private:
    struct CachedSymbols {
        FileStamp stamp;
        std::vector<RepoSymbolRow> symbols;
    };

    bool ensure_tables_needed(sqlite3* mem_db,
                              std::string_view sql,
                              const QueryLimits& limits,
                              int64_t deadline_ms,
                              bool& source_truncated,
                              Status& err);
    Status populate_tool_audit(sqlite3* mem_db, bool& source_truncated);
    Status populate_messages(sqlite3* mem_db);
    Status populate_session_kv(sqlite3* mem_db, bool& source_truncated);
    Status populate_repo_files(sqlite3* mem_db,
                               const QueryLimits& limits,
                               int64_t deadline_ms,
                               bool& source_truncated);
    Status populate_repo_symbols(sqlite3* mem_db,
                                 const QueryLimits& limits,
                                 int64_t deadline_ms,
                                 bool& source_truncated);

    // The files that the rules leave open for this tool.
    Result<std::vector<RepoFileRow>> files_for(const std::string& tool, const QueryLimits& limits, int64_t deadline_ms, bool& out_truncated);
    Result<std::vector<RepoFileRow>> get_or_scan_repo_files(const QueryLimits& limits,
                                                            int64_t deadline_ms,
                                                            bool& out_truncated);

    Store* store_ = nullptr;
    std::string session_id_;
    std::string workspace_dir_;
    std::function<std::string(const std::string& tool)> why_no_files_;
    std::function<FileRules(const std::string& tool)> file_rules_;

    std::mutex cache_mu_;
    int64_t files_cached_at_ms_ = 0;
    size_t files_cached_limit_ = 0;
    bool files_cached_truncated_ = false;
    std::vector<RepoFileRow> cached_files_;
    std::map<std::string, CachedSymbols> cached_symbols_;
};

}  // namespace proteus
