# D06 — Declarative Verification Pipelines in QuickJS (`.proteus/verify.ts`)

| Field | Value |
| :--- | :--- |
| **Design ID** | `D06` |
| **Linear Issue** | `<TBD — [D06] Declarative verify.ts pipeline>` |
| **Wave** | `2` (after Wave 1; coordinates with `D05` on `code_mode.cpp` and `D02` on `agent_loop.cpp`) |
| **Target Files** | `src/core/agent_loop.hpp`, `src/core/agent_loop.cpp`, `src/js/code_mode.hpp`, `src/js/code_mode.cpp`, `src/overlay/overlay.hpp`, `src/main.cpp`, `tests/test_main.cpp` |
| **Shared-Seam Risk** | Medium (replaces/augments existing `finish_gate` block at `agent_loop.cpp:1995–2007`) |
| **Build / Test** | `make remote-test` + `make remote-release` |

---

## 1. Goal & Non-Goals

### Goal
Upgrade Proteus's `--verify` / `--finish-gate` from a generic prose nudge (*"Before finalizing, verify your changes..."*) into a **deterministic, programmable QuickJS-NG judge** defined in `.proteus/verify.ts` (or `~/.proteus/verify.ts`, `/zip/verify.ts`, or `--verify-script <path>`).

Before completing a turn that modified files (or on demand via `/verify`), Proteus executes `verify.ts` inside the ephemeral `code_exec` sandbox. The script inspects `ctx.modifiedFiles`, `ctx.diff`, `ctx.tools.shell(...)`, `ctx.tools.read(...)`, and returns a structured verdict:
- `{ pass: true, summary: "..." }` -> turn completes cleanly.
- `{ pass: false, issues: [{ file, line, severity, message }], summary: "..." }` -> injects a crisp, structured `<proteus-note verify-failed>` report back into the agent loop so the model fixes the exact issues (bounded by `max_verify_retries`).

### Non-Goals
- Do **not** run `verify.ts` on pure Q&A turns with zero edits unless the user explicitly runs `/verify` or sets `run_always: true`.
- Do **not** allow `verify.ts` to bypass `PermissionEngine` — `tools.shell` / `tools.read` calls inside `verify.ts` stay fully governed (with a read-only-preferred recommendation in docs, plus `verify_allow_shell` awareness).
- Do **not** loop infinitely if tests keep failing — enforce `max_verify_retries` (default `2`, max `5`).

---

## 2. Existing Seams in Proteus

- **`src/core/agent_loop.cpp:1994–2007`:**
  - Already tracks `edited_since_last_verify`, `modified_files`, and `finish_gate_fired`!
  - Fires right when `assistant_msg.tool_calls.empty()` and `cfg_.finish_gate` is enabled.
- **`src/core/agent_loop.cpp:2009–2023`:**
  - `HookEvent::TurnEnd` already supports returning `Deny` with a reason to force a continuation (capped at `stop_blocks < 2`).
- **`src/js/code_mode.hpp/.cpp`:**
  - Ephemeral QuickJS-NG sandbox with TS type stripping, 64 MiB cap, interrupt timeout, and governed `CodeModeToolDispatcher`.
- **`src/overlay/overlay.hpp`:**
  - Discovers overlay files cleanly across `/zip/` -> user -> project (`prompts/system.md`, `hooks/*.ts`, etc.) — `verify.ts` / `verify.js` follows the exact same 3-layer resolution!
- **`src/main.cpp:854`:**
  - Already defines `--verify` / `--finish-gate`.

---

## 3. Proposed Architecture & Data Structures

### 3.1 `verify.ts` Authoring Contract

```ts
export interface VerifyContext {
  sessionId: string;
  workspaceDir: string;
  modifiedFiles: string[];   // relative paths edited/written in this turn
  finalText: string;         // assistant's candidate final message
  attempt: number;           // 1-based retry counter
  maxAttempts: number;
  tools: Record<string, (args: any) => Promise<any>>;
  mcp: Record<string, Record<string, (args: any) => Promise<any>>>;
  session: { state: { get: Function; set: Function; del: Function; keys: Function } };
}

export interface VerifyIssue {
  file?: string;
  line?: number;
  severity?: "error" | "warning";
  message: string;
}

export interface VerifyVerdict {
  pass: boolean;
  summary?: string;
  issues?: VerifyIssue[];
}

export default async function verify(ctx: VerifyContext): Promise<VerifyVerdict> {
  const diff = await ctx.tools.shell({ command: "git diff --stat" });
  const issues: VerifyIssue[] = [];

  // Example: enforce living docs when src/ changes
  const touchedSrc = ctx.modifiedFiles.some((f) => f.startsWith("src/"));
  const touchedDocs = ctx.modifiedFiles.some((f) => f.startsWith("docs/"));
  if (touchedSrc && !touchedDocs) {
    issues.push({ severity: "warning", message: "src/ modified without docs/ update — verify living docs." });
  }

  return { pass: issues.every((i) => i.severity !== "error"), summary: diff, issues };
}
```

Shorthand return support:
- Returning `true` / `undefined` -> `{ pass: true }`.
- Returning `false` -> `{ pass: false, summary: "verify.ts returned false" }`.
- Returning a non-empty string -> `{ pass: false, summary: returnedString }`.
- Throwing or timing out -> treated as `{ pass: false, summary: "verify.ts execution error: ..." }` (fail-closed when `--verify-fail-closed` is set; warning-only otherwise so a broken config doesn't brick a session).

### 3.2 Structs (`src/core/agent_loop.hpp`)

Extend `AgentConfig`:
```cpp
std::string verify_script_path;   // explicit --verify-script override (empty => discover overlay verify.ts/js)
int max_verify_retries = 2;       // capped 0..5
bool verify_fail_closed = false;  // treat script runtime/timeout errors as failure
```

Structured verdict parser (`src/js/code_mode.hpp/.cpp` or small helper in `agent_loop.cpp`):
```cpp
struct VerifyIssue {
    std::string file;
    int line = 0;
    std::string severity = "error";
    std::string message;
};

struct VerifyVerdict {
    bool ran = false;
    bool passed = true;
    bool script_error = false;
    std::string source_path;
    std::string summary;
    std::vector<VerifyIssue> issues;
    int64_t duration_ms = 0;
};
```

### 3.3 Resolution & Precedence Order

1. Explicit `--verify-script <path>` CLI flag (if set, fail clearly if missing).
2. Project overlay: `./.proteus/verify.ts` then `./.proteus/verify.js`.
3. User overlay: `~/.proteus/verify.ts` then `~/.proteus/verify.js`.
4. Baked-in APE: `/zip/verify.ts` then `/zip/verify.js` (great for CI Apparatus binaries from `D04`!).
5. If none found and `cfg_.finish_gate` is true: fall back to the existing prose finish-gate nudge.

### 3.4 Formatting Failure Feedback

When `verdict.passed == false`:
1. Strip spoofed tags (`strip_spoofed_tags`) from `summary` and every `issue.message` (since they may contain `shell` output).
2. Format concisely:
   ```text
   Verification pipeline failed (attempt 1/2, ./.proteus/verify.ts, 1.4s):
   - [error] src/foo.cpp:42: missing null check before dereference
   - [warning] docs/: src/ changed without doc update
   Summary:
   <trimmed summary, max 4 KiB>
   Fix the reported error(s) before finalizing.
   ```
3. Wrap in `wrap_harness_note(session_tag_, "verify", body)` and append as a continuation turn (resetting `edited_since_last_verify = false` so the next attempt re-evaluates only if the model makes edits — OR always re-run `verify.ts` on retry so fixed external issues/tests are re-verified! Re-running on retry up to `max_verify_retries` is strictly better).
4. Emit a clean `ToolCall` / `ToolExecutionResult` event (synthetic tool name `"verify_pipeline"`) so the TUI renders a neat collapsible tool card with pass/fail status and duration!

---

## 4. CLI, Config & TUI Surface

- **CLI flags (`src/main.cpp`):**
  - `--verify` / `--finish-gate` *(existing)* — enables finish gate (now runs `verify.ts` if present).
  - `--verify-script <path>` — explicit script path (implicitly sets `finish_gate = true`).
  - `--verify-retries <n>` — override `max_verify_retries` (default `2`, max `5`).
  - `--verify-fail-closed` — block completion if `verify.ts` itself throws or times out.
- **`config.json` keys:**
  - `"finish_gate": true` *(existing)*
  - `"verify_script": ""`
  - `"max_verify_retries": 2`
  - `"verify_fail_closed": false`
- **TUI slash command:**
  - `/verify` — runs the discovered `verify.ts` on demand against the current git diff / modified files and displays the pass/fail card in the transcript (without spending an LLM turn!).

---

## 5. Security & Edge Cases

1. **Permission check on first run:** When executing a `Project`-layer `.proteus/verify.ts` in `auto`/`ask` mode, gate execution with `PermissionRequest{"verify_script", path, "Run verification pipeline", source_preview}` (approved once per session or always) so cloning an untrusted repo cannot silently run arbitrary scripts on turn end.
2. **Timeout:** Give `verify.ts` a generous default Code Mode timeout (`60000 ms`, configurable) since it may run targeted tests via `tools.shell`.
3. **Warning-only verdict:** If all `issues` have `severity: "warning"` and `pass: true`, allow turn completion while surfacing a quiet notice in the TUI/stderr.
4. **No edits made:** Skip automatic trigger when `!edited_since_last_verify`.
5. **Cancellation:** Wire `should_cancel` directly to QuickJS interrupt handler so `Esc` / `Ctrl+C` aborts a stuck verification run immediately.
6. **Binary-size impact:** Tiny (~3–4 KB fat delta); reuses `CodeModeEngine`, `ts_stripper`, `OverlayFS`, and `yyjson`.

---

## 6. Implementation Plan

1. Add `verify_script_path`, `max_verify_retries`, `verify_fail_closed` to `AgentConfig` (`src/core/agent_loop.hpp`) and JSON config loading (`src/overlay/overlay.hpp/.cpp` / `src/main.cpp`).
2. Add `AgentLoop::run_verify_pipeline(...)` helper that discovers the script, runs `PermissionEngine` check, injects `ctx` (`sessionId`, `workspaceDir`, `modifiedFiles`, `finalText`, `attempt`, `maxAttempts`), executes via `CodeModeEngine`, and parses `VerifyVerdict`.
3. Replace the single `finish_gate_fired` boolean block in `src/core/agent_loop.cpp:1995–2007` with bounded retry counter (`verify_attempts < cfg_.max_verify_retries`), falling back to existing prose nudge when no script is found.
4. Emit synthetic `verify_pipeline` tool card callbacks so TUI renders pass/fail cleanly.
5. Add `--verify-script`, `--verify-retries`, `--verify-fail-closed` flags in `src/main.cpp`.
6. Add `/verify` slash command in `src/tui/tui_app.cpp`.
7. Add tests in `tests/test_main.cpp`.
8. Update `docs/TOOLS_AND_SAFETY.md`, `docs/CLI_AND_TUI.md`, and `docs/CONFIGURATION.md`.

---

## 7. Test Plan (`tests/test_main.cpp`)

Add `test_verify_pipeline_quickjs`:
1. Script returning `{ pass: true, summary: "all green" }` lets turn finish immediately in 1 attempt.
2. Script returning `{ pass: false, issues: [{ file: "a.cpp", line: 10, severity: "error", message: "boom" }] }` injects formatted `<proteus-note verify>` and re-enters loop.
3. Script failing repeatedly stops cleanly after `max_verify_retries` attempts (never loops infinitely).
4. Script using `ctx.tools.read(...)` works through governed dispatcher and honors `PermissionEngine` deny rules.
5. Shorthand returns (`true`, `false`, `"reason string"`) parse properly.
6. Script throwing an exception respects `verify_fail_closed = false` (warn + allow) vs `verify_fail_closed = true` (block/retry).
7. Overlay precedence: `./.proteus/verify.ts` overrides `~/.proteus/verify.ts` overrides `/zip/verify.ts`; `--verify-script` overrides all.
8. Anti-spoofing strips injected `<proteus-note TAG>` inside `summary` / `issue.message`.

---

## 8. Living Docs Updates

- `docs/TOOLS_AND_SAFETY.md`: Add *"Declarative Verification Pipelines (`verify.ts`)"* subsection.
- `docs/CLI_AND_TUI.md`: Add `--verify-script`, `--verify-retries`, `--verify-fail-closed`, and `/verify`.
- `docs/CONFIGURATION.md`: Add `verify_script`, `max_verify_retries`, `verify_fail_closed` to `config.json` reference.

---

## 9. Acceptance Criteria

- [ ] `.proteus/verify.ts` (and user/`/zip/`/`--verify-script`) executes in QuickJS-NG with full `VerifyContext`.
- [ ] Structured `VerifyVerdict` feeds crisp file/line issue notes back to the model and respects `max_verify_retries`.
- [ ] Execution is permission-gated and cancellable via `Esc`/`Ctrl+C`.
- [ ] Existing `--verify` prose finish-gate continues working when no script is present.
- [ ] `/verify` runs the pipeline on demand in the TUI without spending an LLM turn.
- [ ] `make remote-test` and `make remote-release` pass cleanly.
