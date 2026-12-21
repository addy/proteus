# D02 — Reactive Watcher-to-Turn Triggers & Daemonless Autonomous Loops

| Field | Value |
| :--- | :--- |
| **Design ID** | `D02` |
| **Linear Issue** | `<TBD — [D02] Reactive watcher-to-turn loops>` |
| **Wave** | `2` (after Wave 1; merges before `D07` on `tui_app.cpp`) |
| **Target Files** | `src/core/bg_tracker.hpp`, `src/core/bg_tracker.cpp`, `src/core/agent_loop.cpp`, `src/tui/tui_app.hpp`, `src/tui/tui_app.cpp`, `src/main.cpp`, `tests/test_main.cpp` |
| **Shared-Seam Risk** | Medium (`agent_loop.cpp` + `tui_app.cpp` idle wakeup path) |
| **Build / Test** | `make remote-test` + `make remote-release` |

---

## 1. Goal & Non-Goals

### Goal
Turn Proteus's existing `BackgroundTracker` watchers (`output`, `exit`, `file`, `timer`) from passive notifications into **event-driven, daemonless autonomous loops**:
1. **Tool level:** `watch(..., on_trigger: "turn", prompt: "...", max_auto_turns: N, cooldown_ms: M)` binds a prompt template directly to a watcher.
2. **TUI level:** `/on-fail <bg_id> "<prompt>"`, `/on-change <path> [glob] "<prompt>"`, `/every <duration> "<prompt>"`, and `/triggers` manage active autonomous bindings while keeping approval modes and circuit breakers visible.
3. **CLI headless level:** `proteus watch [options] --prompt "<template>"` runs a foreground, daemonless reactive loop (no background service or cron daemon required) that waits cleanly on `BackgroundTracker::wait_for()` and executes bounded agentic turns whenever the watcher fires — ideal for CI monitors, build-fix loops, and log triage.

### Non-Goals
- Do **not** install OS-level daemons, launchd plists, systemd units, or Windows services.
- Do **not** auto-elevate permissions (reactive turns strictly honor `--mode auto|ask|yolo`, explicit `deny` rules, and `PreToolUse` hooks).
- Do **not** allow unbounded runaway LLM loops — every trigger MUST enforce `max_auto_turns`, `cooldown_ms`, and global session budget caps.

---

## 2. Existing Seams in Proteus

- **`src/core/bg_tracker.hpp`:**
  - `WatcherKind` (`OutputRegex`, `ProcessExit`, `FileChange`, `Timer`).
  - `WatchRequest` (lines 88–103): `kind`, `target`, `pattern`, `label`, `workspace_dir`, `use_regex`, `ignore_case`, `from_start`, `repeat`, `notify`, `max_triggers`, `delay_ms`, `interval_ms`, `timeout_ms`.
  - `BgEvent` (lines 77–86): `seq`, `item_id`, `kind`, `state`, `title`, `summary`, `timestamp_ms`, `wake_idle`.
  - `BackgroundTracker::wait_for(...)` already blocks cleanly on a condition variable with zero polling.
  - `drain_pending_events()` is already called inside `agent_loop.cpp:1702, 2185` and `tui_app.cpp:3211`.
- **`src/core/agent_loop.cpp:577`:**
  - `bg_tracker_->set_event_hook_callback(...)` already fires `HookEvent::BackgroundEvent` on every background event.
- **`src/tui/tui_app.cpp:1840–1845`:**
  - Slash commands (`/tasks`, `/steps`, etc.) and `Ctrl+T` background tray are already wired into the TUI `poll()` loop.

---

## 3. Proposed Architecture & Data Structures

### 3.1 Trigger Binding on `WatchRequest` & `BgEvent` (`src/core/bg_tracker.hpp`)

```cpp
enum class WatchTriggerAction {
    NotifyOnly,   // existing behavior: inject <proteus-note bg-events> note
    WakeTurn,     // wake idle agent loop (or queue in TUI / execute in `proteus watch`)
};

struct WatchTriggerSpec {
    WatchTriggerAction action = WatchTriggerAction::NotifyOnly;
    std::string prompt_template;        // Supports {{event}}, {{target}}, {{summary}}, {{match}}, {{exit_code}}, {{count}}
    bool only_on_failure = false;       // For ProcessExit: fire only when exit_code != 0 or Failed/TimedOut
    int max_auto_turns = 5;             // Hard per-watcher auto-turn cap (default 5, hard ceiling 50)
    int64_t cooldown_ms = 5000;         // Min spacing between auto-turns (debounce bursts)
    bool pause_on_user_input = true;    // In TUI: yield to user if composing or actively streaming
};
```

Extend `WatchRequest`:
```cpp
WatchTriggerSpec trigger;
```

Extend `BgEvent`:
```cpp
bool auto_turn = false;
std::string auto_turn_prompt;   // Rendered template with event payload (untrusted text sanitized)
std::string trigger_watcher_id; // Originating watcher ID for accounting/cancel
int trigger_index = 0;          // 1-based auto-turn count
int trigger_max = 0;            // Configured max_auto_turns
```

### 3.2 Template Rendering & Prompt-Injection Boundary

When a watcher fires with `trigger.action == WatchTriggerAction::WakeTurn`:
1. Enforce `only_on_failure` (skip `WakeTurn` for clean exit `0` unless disabled).
2. Enforce `cooldown_ms`: coalesce events fired inside the cooldown window into the next eligible fire (tracking `suppressed_count`), avoiding LLM storms during `npm install` or rapid file saves.
3. Enforce `max_auto_turns`: once `auto_turns_dispatched >= max_auto_turns`, mark the watcher terminal (`Completed` with detail `"auto-turn budget exhausted"`) and emit a plain `NotifyOnly` summary event.
4. Render `prompt_template`:
   - Trusted template comes from the user / approved `watch` tool call.
   - Untrusted event fields (`{{summary}}`, `{{match}}`) are passed through `strip_spoofed_tags(..., session_tag)` and fenced inside a clear `<proteus-event ...>` data block (explicitly labeled as untrusted external output).
5. Also add a `HookEvent::BackgroundEvent` check **before** dispatching the auto-turn so JS plugins or `hooks.json` can veto (`decision: "deny"`) or rewrite the trigger prompt.

### 3.3 Dispatch Across All Three Modes

| Mode | How `auto_turn` Events Execute |
| :--- | :--- |
| **TUI (`tui_app.cpp`)** | On `drain_pending_events()` when `ev.auto_turn`: if idle and no approval dock is open, enqueue as an auto-submitted turn with a visual `[auto 2/5 · w_abc12]` badge on the user bubble. If streaming or user is typing (when `pause_on_user_input`), hold in a dedicated `pending_auto_turns_` queue (capped at 3) and show a status pill (`1 auto-turn queued · Ctrl+T`). User pressing `Esc` pauses all auto-turns until resumed. |
| **CLI `proteus watch`** | Dedicated foreground loop in `src/main.cpp` (or helper function). Parses watcher flags, registers watcher in `BackgroundTracker`, loops `wait_for({watcher_id}, false, -1, should_cancel)`, drains events, runs `agent.run_turn(rendered_prompt, ...)`, prints concise header/output (or JSONL lines with `--output-format jsonl`), stops cleanly on `SIGINT`/`SIGTERM`, watcher exit, or `max_auto_turns`. |
| **Active Turn (`agent_loop.cpp`)** | If an `auto_turn` fires while a turn is already executing, keep it in `NotifyOnly` form for the current turn's `bg-events` note **or** let the TUI drain it as a follow-up turn — never recursively call `run_turn()` inside `run_turn()`. |

---

## 4. CLI, Tool & Slash Command Surface

### 4.1 `watch` Tool Additions
Optional JSON schema fields on existing `watch` tool:
- `on_trigger`: `"notify"` *(default)* | `"turn"`
- `prompt`: string template (required when `on_trigger == "turn"`)
- `only_on_failure`: boolean (default `false`)
- `max_auto_turns`: integer (default `5`, clamped `1..50`)
- `cooldown_ms`: integer (default `5000`, min `250`)

Permission rule: `watch` with `on_trigger: "turn"` requires an explicit `PermissionRequest{"watch:auto_turn", target, "Bind autonomous watcher trigger", summary}` so `ask` and `auto` modes prompt the user before creating an autonomous loop (even though passive `watch` stays allowed).

### 4.2 TUI Slash Commands
- `/on-fail <bg_id> <prompt>` — creates an `exit` watcher (`only_on_failure: true`, `on_trigger: "turn"`) targeting `<bg_id>`.
- `/on-change <path> [glob] <prompt>` — creates a repeating `file` watcher with `cooldown_ms: 2000`, `on_trigger: "turn"`.
- `/every <interval> <prompt>` — creates a repeating `timer` watcher (e.g., `30s`, `5m`, `1h`).
- `/triggers` — lists active auto-turn watchers with `turns used / max`, cooldown, and quick cancel (or reuses the `/tasks` tray with `[AUTO 1/5]` badges).
- `/triggers pause|resume|clear` — instant kill-switch in TUI.

### 4.3 CLI Subcommand `proteus watch`
```sh
# Watch files and run a bounded agent turn on change
proteus watch --file src --glob "**/*.cpp" --cooldown 3s --max-turns-auto 5 \
  --prompt "Run targeted tests for changed file(s): {{summary}}"

# Tail a log/command output regex
proteus watch --cmd "npm run dev" --output "ERROR|Unhandled" --max-turns-auto 3 \
  --prompt "Diagnose this error and propose a fix:\n{{match}}"

# Wait for an existing PID to fail
proteus watch --pid 4821 --only-on-failure \
  --prompt "Process {{target}} failed with {{exit_code}}. Inspect logs."

# One-shot or recurring timer
proteus watch --every 15m --max-triggers 4 \
  --prompt "Check git status and summarize any CI or PR updates."
```
Supports `--mode`, `--yolo`, `--output-format <text|jsonl>`, `--max-turns`, `--provider`, `--model`, `--effort`, and `--session <id>` (so every reactive turn shares session context & SQLite audit trail).

---

## 5. Safety & Failure Modes

1. **Infinite self-triggering loop:** If a `file` watcher on `src/` triggers a turn that edits `src/`, it would re-trigger itself. Mitigations:
   - While an auto-turn triggered by `watcher_id` is running, pause `FileChange` events caused by that turn's own `write`/`edit` calls (add `record_harness_file_touch()` or simply re-baseline the watcher snapshot immediately after the auto-turn finishes!). Re-baselining after the turn finishes is simple, deterministic, and handles `shell`-made edits too.
   - Always enforce `max_auto_turns` and `cooldown_ms`.
2. **Headless permission safety:** In `proteus watch` (non-interactive), `PermissionEngine` remains fail-closed unless the user supplies `--yolo` or pre-approved rules — matching `--print`.
3. **Graceful shutdown:** `SIGINT` sets cancel flag -> stops `wait_for()`, cancels active turn and child `--cmd` shell, calls `bg_tracker.shutdown()`, persists session cleanly.
4. **Windows path & PID behavior:** Reuse existing `scan_file_watch` and PID exit polling in `bg_tracker.cpp`. Add a short helper for duration parsing (`500ms`, `10s`, `5m`, `1h`) with pure integer arithmetic (no floats/`-lm`).

---

## 6. Implementation Plan

1. Add `WatchTriggerAction`, `WatchTriggerSpec`, duration parser helper, and new `BgEvent` fields in `src/core/bg_tracker.hpp/.cpp`.
2. Implement cooldown coalescing, `only_on_failure` filter, `max_auto_turns` budget enforcement, template rendering, and post-turn file-watch re-baseline (`rebaseline_file_watcher(id)`) in `bg_tracker.cpp`.
3. Extend `watch` tool schema and permission check (`watch:auto_turn`) in `src/tools/tools.cpp` / `src/core/agent_loop.cpp` (wherever `watch` is dispatched — grep `watch` in `agent_loop.cpp` & `tools.cpp` first).
4. Add TUI auto-turn queue, kill-switch (`pause`/`resume`), `[AUTO n/m]` badge in tray, and slash commands (`/on-fail`, `/on-change`, `/every`, `/triggers`) in `src/tui/tui_app.hpp/.cpp`.
5. Implement `proteus watch` CLI mode in `src/main.cpp` (delegating core loop logic to a small helper function so `main.cpp` stays tidy).
6. Add unit & integration tests in `tests/test_main.cpp`.
7. Update `docs/TOOLS_AND_SAFETY.md` and `docs/CLI_AND_TUI.md`.

---

## 7. Test Plan (`tests/test_main.cpp`)

Add `test_reactive_watcher_auto_turns`:
1. Duration parser (`250ms`, `5s`, `2m`, `1h`, invalid strings).
2. `Timer` watcher with `WakeTurn`, `max_auto_turns: 2` fires exactly 2 `auto_turn` events, then stops with terminal `Completed`.
3. `cooldown_ms` coalesces rapid bursts into a single `auto_turn` with updated `summary`.
4. `only_on_failure: true` suppresses `WakeTurn` on exit code `0` and fires on exit code `1`.
5. Template rendering substitutes `{{summary}}`/`{{exit_code}}`/`{{count}}` and strips spoofed `<proteus-note TAG>` payloads.
6. `rebaseline_file_watcher()` prevents self-triggered loops after the turn modifies watched files.
7. `HookEvent::BackgroundEvent` returning `Deny` blocks an `auto_turn`.
8. Permission check requires `watch:auto_turn` when `on_trigger == "turn"`.
9. `proteus watch --every 100ms --max-triggers 1` (or unit-level loop helper with mock provider) runs cleanly and exits `0`.

---

## 8. Living Docs Updates

- `docs/TOOLS_AND_SAFETY.md`: Document `watch(on_trigger: "turn", ...)`, cooldown/budget controls, and self-trigger re-baselining.
- `docs/CLI_AND_TUI.md`: Document `proteus watch`, `/on-fail`, `/on-change`, `/every`, `/triggers`, and `Esc` auto-turn pause behavior.

---

## 9. Acceptance Criteria

- [ ] Watchers support `NotifyOnly` (default) and `WakeTurn` with template rendering, cooldown coalescing, `only_on_failure`, and hard `max_auto_turns` cap.
- [ ] `watch:auto_turn` goes through `PermissionEngine` and `BackgroundEvent` hooks.
- [ ] File-watch auto-turns re-baseline after executing so edits made by the turn do not trigger infinite loops.
- [ ] TUI surfaces `[AUTO n/m]` badges, queues auto-turns when user is active, and supports `/on-fail`, `/on-change`, `/every`, `/triggers`.
- [ ] `proteus watch` runs a clean foreground daemonless loop with `SIGINT` shutdown and `--output-format jsonl`.
- [ ] `make remote-test` and `make remote-release` pass cleanly.
