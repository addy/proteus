# Proteus Enhancement Design Suite — Archon Master Entry-Point

> **Status:** Ready for Pleroma Archon pickup (design phase complete; implementation not yet started).
> **Repo:** `proteus` (C++20 Cosmopolitan Libc APE, v0.6.4 baseline)
> **Orchestrator:** Pleroma Archon (`agy`)
> **Workers (Familiars):** `proteus` spawned with **Gemini Helium — high effort**
> **Issue Tracking:** Linear MCP (assumed configured in both `agy` and `proteus`)

---

## 1. Purpose & Scope

This directory contains **8 standalone engineering design specifications** covering the next wave of Proteus enhancements. Each specification is self-contained and grounded in Proteus's real source tree, compiler constraints, and binary-size budget so a single Familiar can execute it end-to-end in an isolated git worktree.

| ID | Design Document | Feature | Primary Subsystems | Wave |
| :--- | :--- | :--- | :--- | :---: |
| **D01** | [`01-read-ledger-diff.md`](01-read-ledger-diff.md) | Diff-only `ReadLedger` updates (`miniz` rolling snapshots + unified diff injection) | `tools/feedback`, `tools/tools`, `core/agent_loop` | 1 |
| **D02** | [`02-reactive-autonomous-loops.md`](02-reactive-autonomous-loops.md) | Reactive watcher-to-turn triggers (`/on-fail`, `proteus watch`, daemonless autonomous loops) | `core/bg_tracker`, `core/agent_loop`, `tui/tui_app`, `main` | 2 |
| **D03** | [`03-serve-mcp.md`](03-serve-mcp.md) | In-process MCP server mode (`proteus serve-mcp`) | New `mcp/mcp_server`, `Makefile`, `main` | 1 |
| **D04** | [`04-apparatus-binaries.md`](04-apparatus-binaries.md) | Pre-compiled project **Apparatus** binaries + GitHub recipe-style documentation | `pack/pack`, `security/permissions`, `mcp/mcp_client`, `docs/recipes/` | 1 |
| **D05** | [`05-code-mode-promote-tool.md`](05-code-mode-promote-tool.md) | Self-authoring persistent micro-tools (`session.promoteTool()`) | New `js/promoted_tools`, `js/code_mode`, `core/agent_loop`, `security/permissions` | 2 |
| **D06** | [`06-code-mode-verify-pipeline.md`](06-code-mode-verify-pipeline.md) | Declarative verification pipelines in QuickJS (`.proteus/verify.ts` as judge) | `core/agent_loop`, `js/code_mode`, `main`, `overlay` | 2 |
| **D07** | [`07-code-mode-replay-dry-run.md`](07-code-mode-replay-dry-run.md) | Deterministic replay & dry-run mode (`--replay <session_id>`, `--dry-run`) | New `core/replay`, `core/agent_loop`, `tools/tools`, `tui/tui_app`, `main` | 3 |
| **D08** | [`08-code-mode-virtual-sql.md`](08-code-mode-virtual-sql.md) | Virtual SQL views over the repo & session (in-memory read-only SQLite) | New `store/query_engine`, `js/code_mode`, `Makefile` | 1 |

---

## 2. Pleroma Archon Orchestration Protocol

### 2.1 Familiar Spawn Specification

Every Familiar implementing a design doc should be spawned with:

- **Harness:** `proteus` (with Linear MCP enabled)
- **Model / Effort:** **Gemini Helium — high effort** (resolve exact configured model ID via `proteus models gemini` or your Pleroma profile mapping; pass `--effort high`)
- **Isolation:** Dedicated git worktree per design doc (branch naming: `feat/d01-read-ledger-diff`, `feat/d02-reactive-loops`, etc.)
- **Context Prompt:** Point the Familiar directly at:
  1. `docs/designs/README.md` (this file, for global constraints & Linear protocol)
  2. Its single assigned design file `docs/designs/0X-*.md`
  3. Its assigned Linear issue key (created during Archon intake)
- **Example invocation pattern (adjust model ID to match your configured Gemini Helium identifier):**
  ```sh
  proteus --provider gemini --model <gemini-helium-model-id> --effort high \
    --print "Implement Linear issue <KEY> per docs/designs/0X-*.md. \
  Follow all Proteus compiler constraints and Acceptance Criteria. \
  Update living docs as specified, run make remote-test, post a concise summary \
  and PR/branch ref back to Linear <KEY>."
  ```

### 2.2 Linear MCP Workflow (Shared by Archon & Familiars)

Assuming the **Linear MCP** server is configured in both `agy` (Archon) and `proteus` (Familiars):

1. **Archon Intake (once, before Wave 1):**
   - Create one **parent Epic / Project** in Linear: `Proteus Next-Wave Enhancements (D01–D08)`.
   - Create **8 child issues** (one per design doc, titled `[D01] Diff-only ReadLedger updates`, etc.), linking each issue body to the corresponding `docs/designs/0X-*.md` path on the repo.
   - Add Linear **blocks / blocked-by** relations matching Section 3 below:
     - `D01` blocks `D07` (shared diff helper extraction `build_unified_diff`).
     - `D05`, `D06`, `D08` soft-block `D07` (final `agent_loop.cpp` / `code_mode.cpp` merge cleanliness).
   - Label issues by wave (`wave-1`, `wave-2`, `wave-3`) and area (`tools`, `code-mode`, `mcp`, `pack`, `bg-tracker`, `docs`).
2. **Familiar Execution (per issue):**
   - Read the Linear issue + linked design doc via Linear MCP and `read`.
   - Transition issue state: `Todo` → `In Progress` when worktree starts.
   - If a design assumption diverges from current `HEAD`, post a brief comment on the Linear issue before deviating (or escalate to Archon if scope expands).
   - Record commit SHA / branch / test results (exact `make remote-test` / `hetzner_build.ps1 test` summary and binary size delta) as a Linear comment.
   - Transition issue state: `In Progress` → `In Review` once tests pass and living docs are updated.
3. **Archon Review & Merge Gate (per issue):**
   - Verify diff against the design doc's **Acceptance Criteria**.
   - Confirm no regressions on `make remote-test` (and `make remote-release` after each wave to verify `-Oz` Unity build and binary-size budget).
   - Transition issue state: `In Review` → `Done` after merge to main.

---

## 3. Dependency Graph & Parallel Merge Waves

```text
Wave 1 (Fully parallel — minimal shared-file overlap)
  ├── D01  ReadLedger diff-only updates        (feedback.*, tools.*, tiny agent_loop hook)
  ├── D03  proteus serve-mcp                   (new mcp/mcp_server.*, Makefile, main.cpp)
  ├── D04  Apparatus binaries + docs/recipes/  (pack.*, permissions.*, mcp_client.cpp, docs/recipes/*)
  └── D08  Virtual SQL views (repo + session)  (new store/query_engine.*, code_mode.*, Makefile)

Wave 2 (Merge sequentially on agent_loop.cpp / code_mode.cpp after Wave 1)
  ├── D02  Reactive watcher-to-turn loops      (bg_tracker.*, agent_loop.cpp, tui_app.cpp, main.cpp)
  ├── D05  Code Mode session.promoteTool()     (new js/promoted_tools.*, code_mode.*, agent_loop.cpp)
  └── D06  Code Mode .proteus/verify.ts judge  (agent_loop.cpp, code_mode.*, overlay.*, main.cpp)

Wave 3 (Synthesis — benefits from D01 diff helper + clean Wave 2 seams)
  └── D07  Deterministic replay & --dry-run    (new core/replay.*, agent_loop.cpp, tools.cpp, tui_app.cpp, main.cpp)
```

### Hot-File Coordination Rules

| Shared File | Touched By | Archon Merge Strategy |
| :--- | :--- | :--- |
| `Makefile` (`LIB_SRCS`) | D03, D04 (optional), D05, D07, D08 | Trivial append lines; rebase cleanly between merges. |
| `src/main.cpp` | D02, D03, D04, D06, D07 | Keep new subcommands in dedicated `cmd_*` helpers or separate `.cpp` files to minimize conflicts. |
| `src/core/agent_loop.cpp` | D01, D02, D05, D06, D07 | Wave 1 (`D01`) lands first; Wave 2 & 3 rebase one-by-one onto `main`. |
| `src/js/code_mode.cpp` | D05, D06, D08 | Keep host helpers modular (`promoted_tools.cpp`, `query_engine.cpp`) so `code_mode.cpp` changes stay small. |
| `src/tui/tui_app.cpp` | D02, D07 | Merge `D02` before `D07`. |
| `tests/test_main.cpp` | All | Add uniquely named test functions and register at the tail of the runner list. |

---

## 4. Non-Negotiable Repository Constraints (Apply to ALL Designs)

Every Familiar MUST respect these Proteus invariants:

1. **C++20 Cosmopolitan Libc APE:** `-std=gnu++20 -fno-exceptions -fno-rtti -Wall -Wextra -Wno-unused-parameter`.
   - Zero `try`/`catch`/`throw`, zero `dynamic_cast`/`typeid`. Use `Result<T>` / `Status`.
   - Avoid `-lm` math symbols (e.g., `std::llround`); use integer arithmetic.
2. **Release Unity Build & Binary Size:**
   - All new `.cpp` files go in `LIB_SRCS` in `Makefile` (automatically picked up by `DEV_LIB_OBJS` and `REL_UNITY_CPP`).
   - Beware anonymous-namespace symbol collisions across `.cpp` files in the release Unity TU (`REL_UNITY_CPP` concatenates `UNITY_SRCS`). Give file-local helpers unique names or keep them in module-specific sub-namespaces.
   - Check `make remote-release` size delta — current fat APE baseline is ~4.5 MB. Avoid pulling in heavy dependencies or flipping broad `SQLITE_OMIT_*` flags unless explicitly approved in the design doc.
3. **Existing Third-Party Compile Flags (critical!):**
   - **SQLite (`SQLITE_DEF` in `Makefile`):** Built with `SQLITE_OMIT_VIRTUALTABLE=1`, `SQLITE_OMIT_VIEW=1`, `SQLITE_OMIT_AUTHORIZATION=1`, `SQLITE_OMIT_JSON=1`, `SQLITE_OMIT_ATTACH=1`, `SQLITE_OMIT_VACUUM=1`, `SQLITE_OMIT_ALTERTABLE=1` (and matching stubs in `src/store/sqlite_stubs.c`). **Do not assume SQLite views, virtual tables, or `sqlite3_set_authorizer` exist.** See D08 for the exact design choice.
   - **miniz (`MINIZ_DEF` in `Makefile`):** Built with `MINIZ_NO_ARCHIVE_WRITING_APIS`, `MINIZ_NO_ZLIB_APIS`, `MINIZ_NO_ZLIB_COMPATIBLE_NAMES`, `MINIZ_NO_TIME`. Use `tdefl_compress_mem_to_heap` (as in `src/pack/pack.cpp:120`) and `tinfl_decompress_mem_to_heap` (as in `src/net/http_client.cpp:877`).
   - **JSON:** Use `yyjson` and `src/core/json_compact.hpp` helpers.
4. **Security & Anti-Spoofing:**
   - Harness-injected notes use `wrap_harness_note(session_tag_, kind, body)` and untrusted outputs run `strip_spoofed_tags()`.
   - Every tool invocation (direct, Code Mode nested, MCP-exposed, or promoted micro-tool) passes through `PermissionEngine`, `HookEngine`, and `tool_audit`.
   - Child environments stay scrubbed via `build_sanitized_env_storage()`.
5. **Cross-OS Compatibility:**
   - Support Linux, macOS, BSD, and Windows. Remember Windows SQLite uses `PRAGMA journal_mode=DELETE` (no WAL `-shm` assumptions).
   - Cosmopolitan APE binaries cannot run inside the standard Windows sandbox (`{Illegal System DLL Relocation}`); prefer `make remote-test` / `.\scripts\hetzner_build.ps1 test` (ephemeral Hetzner `hel1` builder — worktree-safe; reuse the warm builder during a session and run `down` when finished).
6. **Living Documentation:**
   - Update only the living docs (`docs/*.md`, `README.md`) matching behavior *actually merged* in that PR, verified against source. Do not document unimplemented sibling designs as shipped.
7. **Baseline Build & Test Commands:**
   ```powershell
   # Windows PowerShell (Hetzner hel1 builder, worktree-safe)
   .\scripts\hetzner_build.ps1 test
   .\scripts\hetzner_build.ps1 release
   .\scripts\hetzner_build.ps1 down    # Safe teardown when done (skips if sibling builds active)
   ```
   ```sh
   # WSL / Linux / macOS
   make remote-test
   make remote-release
   make remote-down
   ```

---

## 5. Archon Wave Completion Checklist

- [ ] **Intake:** Linear Epic + 8 child issues created with links to `docs/designs/0X-*.md` and dependency edges
- [ ] **Wave 1 merged:** D01, D03, D04 (incl. `docs/recipes/`), D08 — `remote-test` & `remote-release` green
- [ ] **Wave 2 merged:** D02, D05, D06 — `remote-test` & `remote-release` green
- [ ] **Wave 3 merged:** D07 — `remote-test` & `remote-release` green
- [ ] **Final audit:** Fat APE size delta recorded, `docs/README.md` & `README.md` test counts verified against `tests/test_main.cpp`, all Linear issues transitioned to `Done`
