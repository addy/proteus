# D07 — Deterministic Replay & Dry-Run Mode (`--replay` & `--dry-run`)

| Field | Value |
| :--- | :--- |
| **Design ID** | `D07` |
| **Linear Issue** | `<TBD — [D07] Deterministic replay & dry-run>` |
| **Wave** | `3` (after `D01` diff helper + Wave 2 `agent_loop.cpp` merges) |
| **Target Files** | New `src/core/replay.hpp`, new `src/core/replay.cpp`, `src/store/store.hpp`, `src/store/store.cpp`, `src/core/agent_loop.hpp`, `src/core/agent_loop.cpp`, `src/tools/tools.hpp`, `src/tools/tools.cpp`, `src/tui/tui_app.hpp`, `src/tui/tui_app.cpp`, `src/main.cpp`, `Makefile`, `tests/test_main.cpp` |
| **Shared-Seam Risk** | Medium-High (touches tool dispatch, `agent_loop.cpp`, and TUI patch dock — land last in Wave 3) |
| **Build / Test** | `make remote-test` + `make remote-release` |

---

## 1. Goal & Non-Goals

### Goal
Leverage Proteus's SQLite `tool_audit` log (which already records every tool call and nested Code Mode call via `parent_call_id`) to deliver **two complementary safety & testing superpowers**:

1. **Deterministic Cassette Replay (`--replay <session_id>`):**
   - Zero-LLM-cost, offline replay of a recorded session's tool calls (including nested `code_exec` calls!) against current **hooks**, **permission rules**, and **syntax/policy checks** — outputting a structured pass/diff/regression report (`--output-format text|jsonl`).
   - Also supports optional `--record-cassette <file.jsonl>` / `--replay-cassette <file.jsonl>` for portable CI regression fixtures without sharing a whole `state.db`.
2. **Dry-Run Mode (`--dry-run`):**
   - Lets the agent run normally (reads, searches, `code_exec`, planning), **but intercepts every mutating operation** (`write`, `edit`, mutating `shell`, mutating `mcp.*`):
     - File mutations (`write`/`edit`) are applied to an **in-memory virtual overlay map** (`DryRunOverlay`), so subsequent `read` / `edit` / `grep` calls *within the same session* actually see the agent's proposed edits consistently without touching disk!
     - Mutating `shell` commands are simulated/blocked with a clear `[dry-run] skipped mutating shell command` summary (read-only shell pipelines still execute!).
     - On turn end (or via `/dry-run apply` / `/dry-run diff` in TUI), presents the full combined **multi-file unified patch** in an inline TUI dock (`Apply All` / `Discard` / `Save Patch`).

### Non-Goals
- Do **not** attempt filesystem sandboxing of arbitrary mutating `shell` commands in dry-run mode (only `write`/`edit` participate in the in-memory overlay; non-readonly `shell` is intercepted and logged cleanly).
- Do **not** require live LLM API calls during `--replay`.
- Do **not** rewrite `tool_audit` schema destructively (only add nullable/optional columns if truly needed — check exact existing schema first).

---

## 2. Existing Seams in Proteus

- **`src/store/store.hpp:39–50` (`ToolAuditRecord`):**
  - Already stores: `id`, `session_id`, `parent_call_id`, `tool_name`, `args_json`, `decision`, `duration_ms`, `result_summary`, `is_error`, `created_at`.
  - Note: `result_summary` is currently truncated — add optional `full_output` storage *only* inside exported JSONL cassettes (or opt-in config) so `state.db` doesn't bloat unnecessarily.
- **`src/tools/feedback.hpp` (from `D01`):**
  - Reuses `build_unified_diff()` to render clean per-file patches in `--dry-run`.
- **`src/security/permissions.hpp:67`:**
  - `is_readonly_shell_command()` already distinguishes demonstrably read-only pipelines from mutating commands!
- **`src/core/agent_loop.hpp:159`:**
  - Single governed funnel `dispatch_tool_governed()` handles direct tools, Code Mode nested calls, MCP tools, and promoted tools!
- **`src/tui/tui_app.cpp`:**
  - Already renders colored unified diffs via `render_unified_diff()` inside inline docks.

---

## 3. Proposed Architecture & Data Structures

### 3.1 New Module: `src/core/replay.hpp` / `src/core/replay.cpp`

```cpp
namespace proteus {

struct ReplayStepResult {
    size_t index = 0;
    std::string audit_id;
    std::string parent_call_id;
    std::string tool_name;
    std::string recorded_decision;
    std::string replayed_decision;   // from current HookEngine + PermissionEngine
    std::string hook_reason;
    bool decision_changed = false;
    bool blocked_by_hook = false;
};

struct ReplayReport {
    std::string source_id;           // session_id or cassette path
    size_t total_steps = 0;
    size_t matched_decisions = 0;
    size_t changed_decisions = 0;
    size_t newly_denied = 0;
    size_t newly_allowed = 0;
    std::vector<ReplayStepResult> steps;
};

struct CassetteEntry {
    std::string id;
    std::string parent_call_id;
    std::string tool_name;
    std::string args_json;
    std::string decision;
    bool is_error = false;
    std::string output;
};

// Export a SQLite session's tool_audit sequence into a portable JSONL cassette.
Status export_session_cassette(Store& store,
                               const std::string& session_id,
                               const std::string& out_jsonl_path);

// Replay recorded audit steps through current HookEngine + PermissionEngine WITHOUT executing tools.
Result<ReplayReport> replay_session_policies(Store& store,
                                             const std::string& session_id,
                                             const std::string& workspace_dir,
                                             PermissionEngine* permissions,
                                             HookEngine* hooks);

Result<ReplayReport> replay_cassette_policies(const std::string& cassette_jsonl_path,
                                              const std::string& workspace_dir,
                                              PermissionEngine* permissions,
                                              HookEngine* hooks);

// In-memory virtual filesystem overlay for --dry-run mode.
class DryRunOverlay {
public:
    void set_virtual_file(const std::string& abs_path,
                          std::string original_content,
                          bool existed_originally,
                          std::string new_content);

    // Returns virtual content if modified during dry-run, else std::nullopt.
    std::optional<std::string> get_virtual_file(const std::string& abs_path) const;
    bool has_changes() const;

    // Builds unified patch across all virtually modified files using build_unified_diff().
    std::string build_combined_patch(const std::string& workspace_dir) const;

    // Atomically writes all virtual edits to disk (re-checking FileStamp to catch external conflicts!).
    Status apply_to_disk(ReadLedger* read_ledger = nullptr);

    void record_skipped_command(const std::string& cmd, const std::string& reason);
    std::vector<std::string> skipped_commands() const;
    void clear();

private:
    struct VirtualFile {
        std::string abs_path;
        std::string original_content;
        std::string new_content;
        FileStamp original_stamp;
        bool existed_originally = false;
    };
    mutable std::mutex mu_;
    std::map<std::string, VirtualFile> files_;
    std::vector<std::string> skipped_cmds_;
};

}  // namespace proteus
```

### 3.2 How `--dry-run` Intercepts Tools

Attach `DryRunOverlay* dry_run_overlay = nullptr;` to `ToolRuntime` (`src/tools/tools.hpp`):

| Tool | Behavior when `dry_run_overlay != nullptr` |
| :--- | :--- |
| `read` | If `abs_path` exists in `dry_run_overlay`, read lines/outline/symbol from the virtual content (appending subtle `[dry-run virtual buffer]` indicator in tool metadata/note if desired). |
| `write` | Record into `dry_run_overlay` (capturing `original_content` & `original_stamp` on first touch). Run `SyntaxChecker` on a temp file or in-memory check (JSON) if cheap, return unified diff preview tagged `[dry-run]`. Never touch the real target file! |
| `edit` | Read current content (virtual buffer if already touched, else disk), apply exact target / `edits[]` replacements in memory, store updated content in `dry_run_overlay`, return `[dry-run]` compact summary + unified `diff_preview`. |
| `shell` | If `is_readonly_shell_command(cmd)` -> execute normally. Otherwise -> intercept, call `record_skipped_command(cmd, "mutating shell command")`, and return `[dry-run] Skipped mutating shell command: <cmd>`. |
| `glob` / `grep` | Read normally (optional enhancement: check virtual files in `grep` so newly written virtual code is searchable). |
| `mcp.*` | Intercept unless explicitly read-only allowlisted, logging `[dry-run] skipped MCP call`. |

### 3.3 Conflict-Safe Apply in Dry-Run

When the user chooses **Apply All** in the TUI dock (or runs `/dry-run apply`):
1. Check `stat_file_stamp(abs_path) == vf.original_stamp` for every virtual file.
2. If *any* file changed externally since the dry-run began, abort before writing any file and report the exact conflicting path(s)!
3. Otherwise write atomically via temp file + `rename()` (reusing `write` helper logic) and update `ReadLedger`.

---

## 4. CLI & TUI Surface

### 4.1 CLI Flags & Subcommands (`src/main.cpp`)
```sh
# Zero-LLM policy & hook regression check against a recorded SQLite session
proteus --replay <session_id> [--hooks-config ./new-hooks.json] [--output-format text|jsonl]

# Portable JSONL cassette export & replay
proteus --export-cassette <session_id> -o fixtures/session.jsonl
proteus --replay-cassette fixtures/session.jsonl [--mode ask|auto|yolo]

# Dry-run session: full reasoning + in-memory virtual edits + combined patch output
proteus --dry-run --print "refactor error handling in src/net"
proteus --dry-run   # Interactive TUI with inline patch review dock!
```
Exit codes for `--replay` / `--replay-cassette`:
- `0` — all replayed decisions matched (or no newly blocked unexpected errors).
- `1` — one or more decision regressions/changes (useful as a CI gate with `--fail-on-drift`).

### 4.2 TUI Surface (`src/tui/tui_app.cpp`)
- Status bar indicator: `[DRY-RUN · 3 file(s) staged]` when active.
- Inline dock `/dry-run diff` shows combined unified patch (rendered via existing `render_unified_diff()`).
- Actions inside dock: `1` **Apply All**, `2` **Save `.patch` file**, `3` **Discard**, `Esc` **Keep Staged**.
- Slash commands: `/dry-run [on|off|diff|apply|discard|save <path>]`.

---

## 5. Edge Cases & Security

1. **Nested Code Mode replay:** Preserve `parent_call_id` hierarchy in `ReplayReport` so regressions inside `code_exec` scripts are easy to pinpoint.
2. **Non-interactive safety in replay:** Never prompt on stdin during `--replay` — evaluate `PermissionEngine::evaluate()` + `HookEngine::fire()` purely deterministically (`Ask` reports `"ask"` cleanly without hanging!).
3. **Large virtual file guard:** Cap `DryRunOverlay` total RAM (e.g., 16 MiB) and fail cleanly if exceeded.
4. **Windows path normalization:** Normalize keys via `normalize_slashes()` inside `DryRunOverlay` so `src\foo.cpp` and `src/foo.cpp` hit the same virtual entry.
5. **Binary-size impact:** ~6–9 KB fat delta; reuses `build_unified_diff`, `yyjson`, `Store`, `HookEngine`, `PermissionEngine`, and `render_unified_diff`.

---

## 6. Implementation Plan

1. Create `src/core/replay.hpp` and `src/core/replay.cpp` (`export_session_cassette`, `replay_session_policies`, `replay_cassette_policies`, `DryRunOverlay`).
2. Add `src/core/replay.cpp` to `LIB_SRCS` in `Makefile`.
3. Add `DryRunOverlay* dry_run_overlay = nullptr;` to `ToolRuntime` (`src/tools/tools.hpp`).
4. Wire `read`, `write`, `edit`, and `shell` interception in `src/tools/tools.cpp` (reusing `build_unified_diff` from `D01`).
5. Wire `dry_run_overlay_` lifecycle and mutating `mcp.*` interception in `src/core/agent_loop.hpp/.cpp`.
6. Add `--replay`, `--replay-cassette`, `--export-cassette`, `--fail-on-drift`, and `--dry-run` in `src/main.cpp`.
7. Add `/dry-run` slash commands, status badge, and inline Apply/Save/Discard patch dock in `src/tui/tui_app.hpp/.cpp`.
8. Add tests in `tests/test_main.cpp`.
9. Update `docs/CLI_AND_TUI.md`, `docs/TOOLS_AND_SAFETY.md`, and `docs/ARCHITECTURE.md`.

---

## 7. Test Plan (`tests/test_main.cpp`)

Add `test_replay_and_dry_run`:
1. Seed a SQLite session with `tool_audit` rows (including nested `parent_call_id` under `code_exec`); verify `replay_session_policies()` detects when a newly added `Deny` hook flips an `"allow"` decision to `"deny"`.
2. Export JSONL cassette -> replay with `replay_cassette_policies()` -> verify exact parity with SQLite replay and zero dependency on `state.db`.
3. `DryRunOverlay`: `write` then `edit` then `read` operates purely in memory — real disk file remains byte-for-byte untouched.
4. `DryRunOverlay`: mutating `shell` (`rm foo`) is intercepted and logged in `skipped_commands()`; read-only `shell` (`echo hi`) runs.
5. `build_combined_patch()` returns valid multi-file unified diff.
6. `apply_to_disk()` succeeds when original `FileStamp` matches, and **aborts atomically** when an external modification changed the target file.
7. Windows-style backslash path normalization hits the same virtual entry.

---

## 8. Living Docs Updates

- `docs/CLI_AND_TUI.md`: Document `--dry-run`, `--replay`, `--replay-cassette`, `--export-cassette`, `--fail-on-drift`, and `/dry-run`.
- `docs/TOOLS_AND_SAFETY.md`: Add *"Dry-Run Mode & Policy Replay"* section.
- `docs/ARCHITECTURE.md`: Add `src/core/replay.cpp/hpp` to module map.

---

## 9. Acceptance Criteria

- [ ] `--replay` and `--replay-cassette` run offline with zero LLM API calls and never hang on `Ask` rules.
- [ ] `--export-cassette` produces clean portable JSONL preserving `parent_call_id` links.
- [ ] `--dry-run` keeps `write`/`edit` fully in memory while letting subsequent `read`/`edit` see virtual state, intercepts mutating `shell`/`mcp.*`, and produces a clean combined unified diff.
- [ ] `apply_to_disk()` detects external file drift via `FileStamp` before writing anything.
- [ ] TUI inline dock supports reviewing, applying, saving, and discarding staged dry-run patches.
- [ ] `make remote-test` and `make remote-release` pass cleanly.
