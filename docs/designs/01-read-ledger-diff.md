# D01 — Diff-Only `ReadLedger` Updates

| Field | Value |
| :--- | :--- |
| **Design ID** | `D01` |
| **Linear Issue** | `<TBD — [D01] Diff-only ReadLedger updates>` |
| **Wave** | `1` (parallel foundation; blocks `D07` on shared diff helper) |
| **Target Files** | `src/tools/feedback.hpp`, `src/tools/feedback.cpp`, `src/tools/tools.hpp`, `src/tools/tools.cpp`, `src/core/agent_loop.cpp`, `tests/test_main.cpp` |
| **Shared-Seam Risk** | Low (`agent_loop.cpp` touch is ~15 lines around line 2196) |
| **Build / Test** | `make remote-test` + `make remote-release` |

---

## 1. Goal & Non-Goals

### Goal
When a previously read file changes externally on disk, replace Proteus's generic *"file changed externally; re-read before editing"* stale-read warning with a **compact unified diff** showing exactly what changed since the model last observed the file — using an in-memory rolling snapshot compressed with the already-linked `miniz` (`tdefl`/`tinfl`) APIs.

### Non-Goals
- Do **not** persist snapshots across process restarts or in SQLite (keep this purely per-session in `ReadLedger`).
- Do **not** bypass the write-before-read guard (`check_write_allowed()`) blindly — only relax/keep overwrite rules in a safe, explicit way (specified below).
- Do **not** implement full Myers/patience diff if it risks bloat; start with a clean bounded multi-hunk or enhanced prefix/suffix diff helper promoted out of `tools.cpp`.

---

## 2. Existing Seams in Proteus

- **`src/tools/feedback.hpp:92–139` (`ReadLedger`):**
  - `record_read(abs_path, stamp, content_sha256, start_line, end_line, total_lines)`
  - `record_harness_write(abs_path, new_content)`
  - `detect_stale_reads()` returns `std::vector<std::string>` (paths only).
  - `on_compact()` / `clear()` / `forget(abs_path)` already manage entry lifecycle.
- **`src/tools/tools.cpp:351` (`make_simple_diff`):**
  - Currently `static` inside `tools.cpp`. Computes prefix/suffix trimmed unified diff with 2 lines of context and caps hunks at 80 deleted / 80 added lines.
  - Note: also used at `tools.cpp:1562` (`write`) and `tools.cpp:1795` (`edit`).
- **`src/core/agent_loop.cpp:2195–2204`:**
  - Calls `read_ledger_.detect_stale_reads()` at the end of every tool turn when `cfg_.enable_feedback` is true, and wraps the list in `wrap_harness_note(session_tag_, "note", ...)`.
- **`src/tools/tools.cpp:1462, 1500`:**
  - Calls `rt.read_ledger->record_read(...)` with `*content.value` already in hand!
- **`miniz` APIs (`Makefile:70–71`):**
  - `MINIZ_NO_ARCHIVE_WRITING_APIS` and `MINIZ_NO_ZLIB_APIS` are set.
  - Already proven in-repo:
    - `tdefl_compress_mem_to_heap(data, len, &comp_len, TDEFL_DEFAULT_MAX_PROBES)` (`src/pack/pack.cpp:120`)
    - `tinfl_decompress_mem_to_heap(data, comp_len, &out_len, 0)` (`src/net/http_client.cpp:877`)

---

## 3. Proposed Architecture & Data Structures

### 3.1 Promote Unified Diff Helper (`src/tools/feedback.hpp/.cpp`)

Move `make_simple_diff` (and enhance slightly to support optional multi-hunk or configurable context/line cap) into `proteus::build_unified_diff`:

```cpp
struct UnifiedDiffOptions {
    size_t context_lines = 2;
    size_t max_changed_lines_per_side = 80;
    size_t max_output_bytes = 4096;  // Hard cap for harness-note injection
};

// Produces a compact unified diff. Empty return when texts are identical.
std::string build_unified_diff(std::string_view display_path,
                               std::string_view old_text,
                               std::string_view new_text,
                               const UnifiedDiffOptions& opts = {});
```

Reuse `build_unified_diff()` inside `tools.cpp` (`write`/`edit`) and later in `D07` (`--dry-run` multi-file patch rendering).

### 3.2 Compressed Snapshot Storage in `ReadLedger`

Add optional compressed snapshot fields to `ReadLedger::Entry` (guarded by existing `mu_`):

```cpp
struct CompressedSnapshot {
    std::vector<uint8_t> deflated;  // raw DEFLATE via tdefl_compress_mem_to_heap
    size_t raw_size = 0;            // original byte length (for inflation sanity cap)
    bool valid = false;
};

struct StaleReadDelta {
    std::string abs_path;
    std::string unified_diff;       // empty if too large, binary, or no snapshot stored
    bool snapshot_available = false;
    bool truncated = false;
    bool deleted = false;
};
```

Extend `ReadLedger` with **bounded LRU memory budget**:
- Per-file raw cap: `kMaxSnapshotFileBytes = 512 * 1024` (512 KiB uncompressed).
- Total ledger compressed cap: `kMaxLedgerCompressedBytes = 4 * 1024 * 1024` (4 MiB compressed across all entries). Evict oldest-accessed snapshots (preserving `stamp`/`sha256`/`ranges` metadata!) when over budget.
- Skip snapshotting binary files (NUL byte in first 4 KiB).
- Decompress lazily **only** when `stamp` or `sha256` actually differs during stale detection.

### 3.3 Updated `ReadLedger` Methods

Keep existing signatures intact for backwards compatibility, adding optional snapshot parameter / overload:

```cpp
void record_read(const std::string& abs_path,
                 const FileStamp& stamp,
                 const std::string& content_sha256,
                 size_t start_line,
                 size_t end_line,
                 size_t total_lines,
                 std::string_view full_content = {});

// Legacy wrapper calls detect_stale_read_deltas() and returns paths only.
std::vector<std::string> detect_stale_reads();

// Returns stale entries with compact unified diffs against the last-observed snapshot.
// Updates each entry's snapshot to the newly observed content ONLY when full diff was emitted
// cleanly (never on truncated/missing snapshots, so write-before-read safety remains strict).
std::vector<StaleReadDelta> detect_stale_read_deltas(const UnifiedDiffOptions& opts = {});
```

---

## 4. Detailed Behavior & Edge Cases

1. **Full vs. partial diff safety:**
   - If `full_diff` fits within `opts.max_output_bytes` **and** `entry.full_read` was true **and** not deleted/binary: emit the diff, include a short line noting *"showing exact external diff since your last read; re-read only if you need surrounding context"*, **and** update `entry.stamp`, `entry.sha256`, and `entry.snapshot` so the model doesn't receive the same diff twice.
   - If the diff is **truncated**, **binary**, **too large**, or `snapshot_available == false`: emit the classic *"changed externally; re-read before editing"* note, leave `entry.full_read = false` (forcing explicit re-read before `write`), and update `reported_stale_stamp` so the warning isn't spammed every turn.
2. **External deletion:**
   - If `stat_file_stamp()` fails / file disappears, return `deleted = true`, clear snapshot, and emit `"- <path> (deleted externally)"`.
3. **Compaction (`on_compact()`):**
   - `on_compact()` already resets `full_read` eligibility. Also clear stored compressed snapshots on `on_compact()` to free RAM and ensure the model re-reads post-compaction when context was summarized.
4. **Anti-spoofing:**
   - Run `strip_spoofed_tags(diff, session_tag_)` before wrapping in `wrap_harness_note(session_tag_, "note", ...)` so hostile content added externally to a watched file cannot spoof harness tags.
5. **Line-ending normalization:**
   - Preserve exact CRLF/LF distinction in `sha256`, but strip trailing `\r` during diff line rendering (matching existing `split_lines` behavior). If only line endings changed (`sha256` differs, diff text empty), note `"<path> (line endings or metadata changed)"`.
6. **Memory safety (`miniz` heap buffers):**
   - `tdefl_compress_mem_to_heap` and `tinfl_decompress_mem_to_heap` return `mz_free`-allocated buffers. Copy into `std::vector<uint8_t>` / `std::string` and immediately `mz_free()` in every exit path (no exceptions, so simple straight-line cleanup).
   - Never pass `raw_size` above `kMaxSnapshotFileBytes` to avoid decompression bombs.
7. **Binary-size impact:**
   - Near zero (~1–2 KB code delta) because `miniz` `tdefl`/`tinfl` are already linked.

---

## 5. Implementation Plan

1. Move `make_simple_diff` from `src/tools/tools.cpp` to `build_unified_diff()` in `src/tools/feedback.hpp/.cpp` with `UnifiedDiffOptions`; update the two call sites in `tools.cpp`.
2. Add `CompressedSnapshot`, `StaleReadDelta`, LRU tracking, and `kMaxSnapshotFileBytes` / `kMaxLedgerCompressedBytes` eviction to `ReadLedger`.
3. Implement `compress_snapshot()` / `decompress_snapshot()` helpers using `tdefl_compress_mem_to_heap` / `tinfl_decompress_mem_to_heap` with `mz_free()` cleanup.
4. Pass `*content.value` in `run_read_tool()` (`tools.cpp:1462, 1500`) to `record_read(...)` and ensure `record_harness_write()` updates the compressed snapshot too.
5. Implement `detect_stale_read_deltas()` and update `detect_stale_reads()` to delegate to it.
6. Update `src/core/agent_loop.cpp:2195–2204` to call `detect_stale_read_deltas()`, sanitize with `strip_spoofed_tags()`, and format compact diff blocks (capped total across all stale files per turn, e.g., 8 KiB total budget).
7. Add tests in `tests/test_main.cpp`.
8. Update `docs/TOOLS_AND_SAFETY.md` (Repeated-read dedup & stale-read notes bullet).

---

## 6. Test Plan (`tests/test_main.cpp`)

Add `test_read_ledger_diff_updates`:
1. Record a full read of a temp file, modify 2 lines externally, verify `detect_stale_read_deltas()` returns a unified diff with exact `-`/`+` lines and `truncated == false`, and a second call returns empty.
2. Verify `record_harness_write()` updates snapshot so subsequent external edit diffs against Proteus's written version, not the original read.
3. Verify file > 512 KiB skips snapshot and falls back to re-read notice.
4. Verify binary content (contains `\0`) skips snapshot safely.
5. Verify external deletion sets `deleted == true`.
6. Verify huge diff exceeding `max_output_bytes` sets `truncated == true` and keeps `check_write_allowed()` blocking overwrite.
7. Verify anti-spoofing: external edit containing `<proteus-note TAG>` is stripped inside formatted harness output.
8. Verify LRU eviction keeps total compressed bytes `<= kMaxLedgerCompressedBytes` without losing `stamp`/`sha256` entries.
9. Verify `on_compact()` releases compressed snapshots.

---

## 7. Living Docs Updates

- `docs/TOOLS_AND_SAFETY.md`: Update the *"Repeated-read dedup & stale-read notes"* bullet to describe compressed rolling snapshots and diff-only external-change notes.
- `docs/ARCHITECTURE.md`: Update test count only if bumped (Coordinate in Archon wave wrap-up).

---

## 8. Acceptance Criteria

- [ ] `build_unified_diff()` is shared by `tools.cpp` (`write`/`edit`) and `feedback.cpp` (`ReadLedger`).
- [ ] Small external edits on previously read text files produce compact unified diffs in the injected `<proteus-note>` instead of bare file paths.
- [ ] Truncated, binary, oversized, or missing-snapshot changes still force explicit re-read before `write`.
- [ ] Total snapshot RAM stays strictly bounded (`<= 4 MiB` compressed) and is cleared on `on_compact()` / `clear()`.
- [ ] `strip_spoofed_tags()` runs on diff content before wrapping.
- [ ] `make remote-test` and `make remote-release` pass cleanly with no new warnings or `-lm` dependencies.
