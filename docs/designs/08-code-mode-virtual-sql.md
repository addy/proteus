# D08 — Virtual SQL Views Over the Repo & Session

| Field | Value |
| :--- | :--- |
| **Design ID** | `D08` |
| **Linear Issue** | `<TBD — [D08] Virtual SQL views over repo & session>` |
| **Wave** | `1` (fully parallel; new module, tiny `code_mode.cpp` binding) |
| **Target Files** | New `src/store/query_engine.hpp`, new `src/store/query_engine.cpp`, `src/js/code_mode.hpp`, `src/js/code_mode.cpp`, `Makefile`, `tests/test_main.cpp` |
| **Shared-Seam Risk** | Low (standalone read-only query engine) |
| **Build / Test** | `make test` + `make release` |

---

## 1. Goal & Non-Goals

### Goal
Expose a fast, safe, **read-only SQL query engine** inside Code Mode (`await session.query(sql, params?)`) — and optionally a lightweight `query` hint in `tool_search` — so the model can answer analytical questions across both **session telemetry** and the **workspace index** in a single call:
- *"Which files have we edited most that still have tool errors?"*
- *"Summarize token burn and average latency per tool type in this session."*
- *"Find all C++ header files defining classes with > 300 lines."*
- *"List every nested MCP call executed under `code_exec`."*

### Critical Build Constraint Discovery (`Makefile:43–66`)
When this was designed, Proteus compiled `sqlite3.c` with these flags. (Since then, the database for sessions has brought back `ALTER TABLE`, which needs virtual tables, and `VACUUM`, which needs `ATTACH`. Queries can use none of them.)
- `-DSQLITE_OMIT_VIRTUALTABLE=1`
- `-DSQLITE_OMIT_VIEW=1`
- `-DSQLITE_OMIT_AUTHORIZATION=1`
- `-DSQLITE_OMIT_JSON=1`
- `-DSQLITE_OMIT_ATTACH=1`
- `-DSQLITE_OMIT_VACUUM=1`
- `-DSQLITE_OMIT_ALTERTABLE=1`
(plus matching parser stubs in `src/store/sqlite_stubs.c`).

**Design decision (explicitly chosen to preserve the 4.5 MB fat APE budget!):**
Do **NOT** re-enable `SQLITE_OMIT_VIRTUALTABLE`, `SQLITE_OMIT_VIEW`, or `SQLITE_OMIT_AUTHORIZATION`! Instead, build a **dedicated ephemeral in-memory SQLite database (`:memory:`)** inside `QueryEngine`, populate **normal concrete tables** lazily from `Store` + workspace scan (bounded & cached!), then run the caller's read-only `SELECT`/`WITH` query via `sqlite3_stmt_readonly()` validation + strict keyword/statement guard.

Why this is strictly better for Proteus:
- **~0 KB extra SQLite code** (keeps all `SQLITE_OMIT_*` flags and `sqlite_stubs.c` untouched!).
- **Hard security isolation:** The query **cannot** touch `oauth_tokens`, `permission_rules`, other sessions' private messages, or mutate `state.db` — because those tables literally **do not exist** in the `:memory:` DB!
- **Full SQL power:** Joins, `GROUP BY`, `ORDER BY`, CTEs (`WITH`), window functions/aggregates, `LIKE`, `LIMIT`, and parameterized bindings (`?`) all work out of the box.

### Non-Goals
- Do **not** allow DDL/DML (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `CREATE`, `PRAGMA`, `ATTACH`).
- Do **not** expose `oauth_tokens` or other sessions' data.
- Do **not** build a full AST indexer or pull in tree-sitter — reuse Proteus's existing lexical `extract_file_outline()` (`src/tools/feedback.hpp:66`) and workspace walk honoring `.gitignore`.

---

## 2. Existing Seams in Proteus

- **`src/store/store.hpp`:**
  - `load_messages(session_id)` -> `MessageRecord` (`seq`, `role`, `tokens_in`, `tokens_out`, `created_at`, `content_json`).
  - `list_tool_audit(session_id, limit)` -> `ToolAuditRecord` (`id`, `parent_call_id`, `tool_name`, `args_json`, `decision`, `duration_ms`, `result_summary`, `is_error`, `created_at`).
  - `kv_keys(session_id)` + `kv_get(session_id, key)`.
- **`src/tools/feedback.hpp:66`:**
  - `extract_file_outline(path, lines, max_entries)` already extracts lexical declaration names & line numbers for C/C++, JS/TS, Python, Go, Rust, etc.
- **`src/tools/tools.cpp`:**
  - Existing workspace walk logic honors `.gitignore` and default cache/build ignores.
- **`src/js/code_mode.cpp`:**
  - `SandboxState` already holds `Store*` and `session_id` and exposes `session.state.*`.

---

## 3. Proposed Schema (In-Memory Read-Only Tables)

Every table is populated lazily — only the table(s) referenced in the SQL query (or lightweight heuristic scan of table names) are materialized! That keeps `SELECT ... FROM tool_audit` sub-millisecond without walking disk.

| Table | Columns | Source |
| :--- | :--- | :--- |
| **`tool_audit`** | `id TEXT, parent_call_id TEXT, tool_name TEXT, decision TEXT, duration_ms INT, is_error INT, args_json TEXT, result_summary TEXT, created_at INT` | `Store::list_tool_audit(session_id, 5000)` |
| **`messages`** | `id TEXT, seq INT, role TEXT, tokens_in INT, tokens_out INT, char_len INT, created_at INT` | `Store::load_messages(session_id)` (omits raw `content_json`? Or includes `content_preview TEXT` capped at 512 chars — safe & fast!) |
| **`session_kv`** | `key TEXT, value_json TEXT` | `Store::kv_keys` + `kv_get` |
| **`repo_files`** | `path TEXT, ext TEXT, size_bytes INT, line_count INT, mtime_sec INT, is_binary INT` | Bounded workspace walk honoring `.gitignore` (cap e.g. 20,000 files, cached for 10s TTL per workspace) |
| **`repo_symbols`** | `path TEXT, line INT, signature TEXT` | Populated **only** if query references `repo_symbols`; runs `extract_file_outline()` over non-binary source files (capped e.g. 2,000 files / 512 KiB per file; cached with `FileStamp` invalidation!) |

Also expose a virtual discovery query (or `session.querySchema()` helper returning table + column docs as compact JSON/TS text) so the LLM never guesses column names!

---

## 4. Proposed API & Code Mode Binding

### 4.1 New Module: `src/store/query_engine.hpp` / `src/store/query_engine.cpp`

```cpp
namespace proteus {

struct QueryLimits {
    size_t max_rows = 200;
    size_t max_cell_bytes = 2048;
    size_t max_result_bytes = 32768;  // 32 KiB cap
    int timeout_ms = 5000;            // enforced via sqlite3_progress_handler? NO — omitted! Use row/step checks & SQL caps.
    size_t max_repo_files = 20000;
    size_t max_symbol_files = 2000;
};

struct QueryResult {
    std::vector<std::string> columns;
    std::vector<std::vector<std::string>> rows;  // JSON-encoded scalar or typed cell struct
    bool truncated = false;
    int64_t duration_ms = 0;
};

class QueryEngine {
public:
    QueryEngine(Store* store, std::string session_id, std::string workspace_dir);

    // Returns schema metadata describing all virtual tables & columns.
    static std::string schema_description_json();

    // Runs a single read-only SELECT/WITH query over materialized :memory: tables.
    // Rejects multi-statement SQL, writes, PRAGMAs, and disallowed functions.
    Result<std::string> execute_json(std::string_view sql,
                                     const std::string& params_json = "[]",
                                     const QueryLimits& limits = {});

private:
    bool ensure_tables_needed(sqlite3* mem_db, std::string_view sql_lower, const QueryLimits& limits, Status& err);
    void populate_tool_audit(sqlite3* mem_db);
    void populate_messages(sqlite3* mem_db);
    void populate_session_kv(sqlite3* mem_db);
    void populate_repo_files(sqlite3* mem_db, const QueryLimits& limits);
    void populate_repo_symbols(sqlite3* mem_db, const QueryLimits& limits);

    Store* store_ = nullptr;
    std::string session_id_;
    std::string workspace_dir_;
    // Short-TTL workspace cache (avoid re-walking repo on back-to-back queries)
    std::mutex cache_mu_;
    int64_t files_cached_at_ms_ = 0;
    std::vector<RepoFileRow> cached_files_;
};

}  // namespace proteus
```

### 4.2 Important Note on `SQLITE_OMIT_PROGRESS_CALLBACK=1`
Because `Makefile:48` sets `-DSQLITE_OMIT_PROGRESS_CALLBACK=1`:
- `sqlite3_progress_handler` is **not** available.
- Instead, protect against runaway queries by:
  1. Checking `sqlite3_stmt_readonly(stmt) != 0` after `sqlite3_prepare_v2`.
  2. Ensuring **single statement only** (`pzTail` must contain only whitespace/comments/optional single trailing `;`).
  3. Rejecting leading tokens other than `SELECT` or `WITH` (after stripping whitespace/SQL comments).
  4. Capping `max_rows` (200), `max_cell_bytes` (2 KiB), `max_result_bytes` (32 KiB), and capping materialized table row counts (`max_repo_files`, `max_symbol_files`).
  5. Checking elapsed wall time between `sqlite3_step()` calls (`unix_now_ms() > deadline_ms` -> interrupt via `sqlite3_interrupt(mem_db)` or break immediately).
  6. Note `sqlite3_interrupt` *is* compiled in (only progress callback is omitted — verify during build!).

### 4.3 Code Mode Bindings (`src/js/code_mode.cpp`)

```ts
// Inspect available tables and columns
const schema = session.querySchema();

// Query session audit log
const hotTools = await session.query(
  "SELECT tool_name, COUNT(*) AS calls, SUM(duration_ms) AS total_ms, SUM(is_error) AS errs " +
  "FROM tool_audit GROUP BY tool_name ORDER BY total_ms DESC LIMIT ?",
  [10]
);

// Query workspace files & symbols
const bigHeaders = await session.query(
  "SELECT path, line_count FROM repo_files WHERE ext = '.hpp' AND line_count > 300 ORDER BY line_count DESC"
);

// Return value: { columns: string[], rows: Record<string, any>[], truncated: boolean, duration_ms: number }
```

Also emit compact documentation for `session.query` and `session.querySchema` in `code_exec`'s tool description or `tool_search` results (1–2 lines, keeping prompt tokens tiny).

---

## 5. Security & Edge Cases

1. **Zero secret exposure:** Neither `oauth_tokens` nor `permission_rules` nor other sessions' rows are ever copied into `:memory:`.
2. **No SQL injection into real `state.db`:** Queries execute strictly against the throwaway `:memory:` handle (`sqlite3_open(":memory:", &mem_db)`), opened fresh per query (or reused safely) and closed immediately after `execute_json()` returns.
3. **Parameterized bindings:** Bind JS array `params` (`null`, `bool`/`int64`, `double`, `string`) cleanly via `sqlite3_bind_*`.
4. **Ignore sensitive directories:** `populate_repo_files` and `populate_repo_symbols` skip `.git`, `.ssh`, `.aws`, `.env*`, and honor `.gitignore` (reusing shared ignore rules from `tools.cpp` / `feedback.cpp`).
5. **Typed JSON output:** Convert `SQLITE_INTEGER` -> JSON number, `SQLITE_FLOAT` -> JSON number, `SQLITE_TEXT` -> JSON string, `SQLITE_NULL` -> `null`, `SQLITE_BLOB` -> `"<blob N bytes>"`.
6. **Binary-size impact:** ~5–8 KB fat delta (**0 KB** added to `sqlite3.o` because zero `SQLITE_OMIT_*` flags change!).

---

## 6. Implementation Plan

1. Verify `sqlite3_stmt_readonly` and `sqlite3_interrupt` link cleanly under current `SQLITE_DEF` in `Makefile`.
2. Create `src/store/query_engine.hpp` and `src/store/query_engine.cpp` with `:memory:` materializer, lazy table detection, read-only guard, typed JSON serializer, and 10s TTL workspace file cache.
3. Add `src/store/query_engine.cpp` to `LIB_SRCS` in `Makefile`.
4. Wire `session.query(sql, params?)` and `session.querySchema()` in `src/js/code_mode.cpp` (passing `workspace_dir` into `CodeModeEngine` if not already present).
5. Mention `session.query` briefly in `code_exec` tool description / `search_tools_ts_declarations`.
6. Add tests in `tests/test_main.cpp`.
7. Update `docs/TOOLS_AND_SAFETY.md` and `docs/ARCHITECTURE.md`.

---

## 7. Test Plan (`tests/test_main.cpp`)

Add `test_code_mode_virtual_sql`:
1. Seed `tool_audit` + `messages` + `session_kv` in a temp `Store` (including a dummy row in `oauth_tokens` and a second session's messages).
2. Run `GROUP BY` aggregate over `tool_audit` via `session.query()` -> verify exact typed counts & sums.
3. Join `tool_audit` + `messages` using CTE (`WITH ... SELECT ...`).
4. Parameterized query with `?` bindings works for ints, strings, and nulls.
5. Attempt `SELECT * FROM oauth_tokens` -> fails cleanly (`no such table`).
6. Attempt `DELETE FROM tool_audit`, `PRAGMA table_info(tool_audit)`, multi-statement `SELECT 1; DROP TABLE tool_audit;` -> all rejected before execution.
7. Query `repo_files` and `repo_symbols` against a temp workspace containing `.hpp`/`.cpp` files and a `.gitignore`d secret -> verifies symbols extracted, ignored files excluded, and `max_rows` truncation flag works.
8. Verify `session.query()` is callable inside `code_exec` end-to-end.

---

## 8. Living Docs Updates

- `docs/TOOLS_AND_SAFETY.md`: Add `session.query(sql, params?)` and `session.querySchema()` table under Code Mode bindings.
- `docs/ARCHITECTURE.md`: Add `src/store/query_engine.cpp/hpp` to module layout table and note the in-memory read-only design (preserving `SQLITE_OMIT_*`).

---

## 9. Acceptance Criteria

- [ ] Zero `SQLITE_OMIT_*` flags removed from `Makefile` and `src/store/sqlite_stubs.c` stays untouched.
- [ ] Queries run exclusively against an isolated `:memory:` SQLite connection with read-only & single-statement enforcement.
- [ ] Tables (`tool_audit`, `messages`, `session_kv`, `repo_files`, `repo_symbols`) populate lazily on reference.
- [ ] `oauth_tokens`, `permission_rules`, and other sessions' rows are completely unreachable.
- [ ] `session.query()` and `session.querySchema()` work seamlessly inside `code_exec` with bounded row/byte limits.
- [ ] `make test` and `make release` pass cleanly.
