# Proteus — Universal APE Agent Harness Architecture & Milestone Specification

> [!NOTE]
> Project & binary name: **`proteus`** (`proteus.com`), repository at `C:\Users\addy\projects\proteus`. All decisions below reflect our design interview and target a single, zero-dependency, fat **Actually Portable Executable** (`x86_64` + `aarch64` across Linux, macOS, Windows, FreeBSD, OpenBSD, and NetBSD) built with Cosmopolitan Libc (`cosmoc++`).

---

## 1. Locked-In Design Decisions

| Design Axis | Decision |
| :--- | :--- |
| **Product Identity** | General-purpose, batteries-included coding agent core; domain systems like **Pleroma** layer on cleanly via `/zip/` skills, `mcp.json` presets, and hooks. |
| **Language & Runtime** | **Lean C++20** (`cosmoc++`) + pure-C dependencies (`mbedTLS`, `quickjs-ng`, `yyjson`, `sqlite3`, `libgrapheme`, `miniz`). |
| **LLM Providers & Auth** | Unified IR supporting **Anthropic Messages**, **OpenAI-compatible (Chat & Responses — OpenAI, OpenRouter, Ollama, llamafile)**, and **Gemini API**, authenticated via env vars / API key config. |
| **Built-in Coding Tools** | Pure-C++ `read`, `write`, `edit`, `glob`, `grep` (zero `rg`/`fd` dependency) + piped non-interactive `shell` (timeouts + background task handles) + `web_fetch`. |
| **Permissions & Sandboxing** | Cross-platform rule engine (`allow` / `ask` / `deny` by tool, path glob, command prefix, MCP target; session & persistent approvals; `--yolo`) + opt-in best-effort OS sandboxing (`pledge`/`unveil` on Linux/OpenBSD). |
| **MCP Support (v1)** | Full **stdio** + **Streamable HTTP (SSE)**, **OAuth 2.1 with Dynamic Client Registration & PKCE**, **tools + resources + prompts**, and **bidirectional server-initiated `sampling` & `elicitation`**. |
| **Code Mode (QuickJS-NG)** | **Hybrid surfacing**: core tools + `tool_search` + `code_exec` direct; MCP catalogs default to on-demand discovery + Code Mode (`mcp.<server>.<tool>`) with per-server override. Fresh ephemeral sandbox per call, memory/CPU caps, lightweight **TS type-stripping**, explicit `session.state` KV store, and full hook/permission enforcement on every host call. |
| **Lifecycle Hooks & Plugins** | **Dual engine**: in-process QuickJS-NG JS/TS plugins (all lifecycle events, custom tools, slash commands, status-bar slots) **plus** external shell-command JSON hooks (stdin/stdout, `failClosed` support). |
| **`/zip/` Overlay & Skills** | Standard `SKILL.md` format (YAML frontmatter + markdown + companion assets), 3-layer overlay (`/zip/` -> `~/.proteus/` -> `./.proteus/`), plus a built-in **`pack` subcommand** to mint customized standalone `.com` binaries. |
| **TUI & Headless UX** | **OpenCode-style alternate-screen TUI** (cell-buffered synced frames, collapsible tool/Code Mode cards, inline diffs, toggleable sidebar, modal dialogs for approvals/elicitation/slash palette) + `--print` / JSONL headless mode. |
| **Sessions & Subagents** | **SQLite** session persistence (resume, fork/rewind, full tool & Code Mode audit log) + auto/manual `/compact` (`PreCompact` hooks) + lightweight **in-process subagents**. |
| **Syntax Highlighting** | Lean custom incremental Markdown + state-machine syntax highlighter in v1, behind a clean interface for optional Tree-sitter later. |
| **Build & Dependencies** | Lean **Makefile** (fast single-arch `dev` + fat `release` + `compile_commands.json`) + pinned dependency fetch script (`cosmocc`, C deps, Mozilla `cacert.pem`). |

---

## 2. High-Level System Architecture

```mermaid
flowchart TD
    subgraph UI["Frontend Layer"]
        TUI["OpenCode-Style Alt-Screen TUI\n(Cell Diff + DEC 2026 + Kitty Keys)"]
        CLI["Headless CLI\n(--print / JSONL / pack)"]
    end

    subgraph Core["C++20 Core Engine"]
        Loop["AgentLoop & Event Bus\n(poll-driven + In-Process Subagents)"]
        Overlay["3-Layer Overlay Loader\n(/zip/ -> ~/.proteus/ -> ./.proteus/)"]
        Store["SQLite Store\n(Sessions, Audit, KV, Tokens, Rules)"]
        Perm["Permission Engine\n(allow / ask / deny + pledge/unveil)"]
        Hooks["Dual Hook Engine\n(QuickJS Plugins + Shell JSON Hooks)"]
    end

    subgraph Execution["Tool, Code Mode & MCP Layer"]
        CoreTools["Built-in Pure-C++ Tools\n(read, write, edit, glob, grep, shell, web_fetch)"]
        QJS["QuickJS-NG Sandbox\n(TS Stripper + code_exec + tools.*/mcp.*)"]
        MCP["Bidirectional MCP Client\n(stdio + Streamable HTTP + OAuth 2.1 DCR)"]
    end

    subgraph Net["Networking & Providers"]
        HTTP["mbedTLS + HTTP/1.1 + SSE Client\n(/zip/certs/cacert.pem)"]
        Providers["Provider Adapters\n(Anthropic | OpenAI Chat/Resp | Gemini)"]
    end

    TUI <--> Loop
    CLI <--> Loop
    Overlay --> Loop
    Loop <--> Store
    Loop --> Providers --> HTTP
    Loop --> CoreTools
    Loop --> QJS
    Loop --> MCP

    QJS -- "tools.* / mcp.* calls" --> Perm
    CoreTools --> Perm
    MCP -- "sampling / elicitation" --> Loop
    MCP --> HTTP
    Perm <--> Hooks
```

### Event-Driven Core Design
All UI updates, streaming LLM deltas, tool executions, MCP notifications, MCP server-initiated requests (`sampling`, `elicitation`), and in-process subagent progress flow through a single **typed C++ event bus** (`EventQueue` + wakeable `eventfd`/self-pipe integrated into the TUI `poll()` loop). This ensures:
1. The TUI renders deterministically at up to 60fps without blocking on network or tool I/O.
2. `--print` / JSONL headless mode consumes the exact same event stream with zero duplicated agent logic.
3. Subagents run on worker threads sharing immutable/synchronized handles to the `McpManager`, `ProviderRegistry`, `PermissionEngine`, and `HookManager`.

---

## 3. Repository & Module Layout

```text
proteus/
├── Makefile                    # dev (single-arch), release (fat APE), release-host, test, compile-commands
├── scripts/
│   ├── fetch_deps.sh           # Pinned download/extract for cosmocc & C libs + cacert.pem
│   ├── link_compact.py         # Release NO-EH linker wrapper (strips dead .eh_frame, runs fixupobj/apelink/pecheck)
│   └── pack_zip.py             # Level-9 /zip/ asset packer (PEM comment stripping + smart ZIP_STORED fallback)
├── assets/                     # Default files packed into /zip/ on build
│   ├── certs/cacert.pem
│   ├── prompts/system.md
│   ├── themes/default.json
│   └── skills/                 # Optional built-in starter skills
├── third_party/                # Populated by fetch_deps.sh (gitignored)
│   ├── cosmocc/
│   ├── mbedtls/
│   ├── quickjs-ng/
│   ├── yyjson/
│   ├── sqlite/
│   ├── libgrapheme/
│   └── miniz/
├── src/
│   ├── main.cpp                # CLI arg parsing (tui | --print | pack | auth | sessions)
│   ├── core/                   # AgentLoop, Message IR, EventBus, SubagentManager, Compactor, out-of-line yyjson wrappers
│   ├── overlay/                # 3-layer VFS (/zip/, ~/.proteus/, ./.proteus/), SKILL.md YAML parser
│   ├── net/                    # mbedTLS socket wrapper, HTTP/1.1 client, SSE parser, Loopback HTTP server
│   ├── llm/                    # Anthropic, OpenAI (Chat + Responses), Gemini adapters + token accounting
│   ├── tools/                  # Pure-C++ read/write/edit/glob/grep, piped shell + bg tasks, web_fetch
│   ├── security/               # Permission rule matcher, approval cache, Linux/OpenBSD pledge/unveil
│   ├── mcp/                    # JSON-RPC 2.0 router, stdio & Streamable HTTP transports, OAuth 2.1 DCR/PKCE, sampling/elicitation
│   ├── js/                     # QuickJS-NG host, lightweight TS type-stripper, Code Mode sandbox, tool_search
│   ├── hooks/                  # In-process QuickJS plugin loader + external shell JSON hook runner
│   ├── store/                  # SQLite schema, migrations, session tree, audit log, KV & token store, unused parser-action stubs
│   ├── tui/                    # CellBuffer, DiffRenderer (DEC 2026), Kitty input, Markdown/Lexer, Sidebar, Modals
│   └── pack/                   # Safe APE copy-and-repack subcommand via miniz
└── tests/                      # Unit & integration tests (mock LLM SSE, mock MCP server, Code Mode sandbox tests)
```

---

## 4. Deep-Dive Subsystem Specifications

### 4.1 `/zip/` Overlay Filesystem & Built-In `pack` Subcommand

Cosmopolitan automatically mounts the ZIP appended to the running executable at `/zip/`. The overlay resolver reads in ascending priority (highest wins):

1. **Baked-in APE layer:** `/zip/` (`certs/cacert.pem`, `prompts/`, `skills/`, `hooks/`, `mcp.json`, `themes/`, `config.json`)
2. **User global layer:** `$XDG_CONFIG_HOME/proteus/` (or `%APPDATA%/proteus/` on Windows, fallback `~/.proteus/`)
3. **Project local layer:** `./.proteus/` (walked upward to git root)

#### Merge Semantics
* **Skills (`skills/<name>/SKILL.md`):** Merged by skill `name`; higher layer overrides lower layer. Companion files in the same skill directory are readable by the agent via virtual skill paths (e.g., `/zip/skills/pleroma/queries.sql`).
* **`mcp.json` & `config.json`:** Deep-merged by server name / key, with explicit `"disabled": true` support in higher layers to turn off a baked-in preset.
* **Hooks (`hooks/*.js`, `hooks/*.ts`, `hooks.json`):** Executed in deterministic layer order (project -> user -> `/zip/`), with `deny` / `failClosed` short-circuiting immediately.

#### Built-In `pack` Subcommand
```bash
proteus.com pack \
  --add-skill ./pleroma-skill \
  --add-mcp ./pleroma-mcp.json \
  --add-hook ./pleroma-guard.ts \
  --set-prompt ./pleroma-system.md \
  -o proteus-pleroma.com
```
* **Safe Windows/Unix implementation:** Copies the currently running APE binary (`/proc/self/exe` / `GetProgramExecutableName()`) up to the start of its existing ZIP structure (or opens existing ZIP entries with `miniz`), merges/replaces requested ZIP entries, writes a valid ZIP central directory with proper offsets relative to the APE prefix, and writes atomically to `-o <output>.com` (never modifying the running binary in-place, avoiding Windows file-locking errors).

---

### 4.2 Networking, TLS & Multi-Provider LLM Layer

* **TLS:** `mbedTLS` statically linked, loading root CAs from `/zip/certs/cacert.pem` by default (with optional `--ca-bundle` / `SSL_CERT_FILE` override for enterprise or local Pleroma self-signed CAs!).
* **HTTP/1.1 + SSE Engine:** Custom lean C++ client over `mbedTLS`/POSIX sockets supporting keep-alive, chunked transfer encoding, `Content-Encoding: gzip` (via `miniz`), incremental SSE event framing (`event:`, `data:`, `id:`), request cancellation via `poll()` wakeup pipe, and retry with exponential backoff on `429`/`5xx`.
* **Unified Provider IR:** Every provider translates cleanly into the same internal streaming events:
  * `TextDelta`, `ReasoningDelta`, `ToolCallStart`, `ToolCallArgDelta`, `ToolCallEnd`, `UsageUpdate`, `TurnComplete`, `ProviderError`.
* **Adapters:**
  * **Anthropic Messages API** (`/v1/messages`, prompt caching markers, extended thinking blocks, tool_use/tool_result).
  * **OpenAI Chat Completions & Responses API** (`/v1/chat/completions` + `/v1/responses`, configurable `base_url` so OpenRouter, Ollama, vLLM, and `llamafile` work out of the box).
  * **Gemini API** (`streamGenerateContent?alt=sse`, function calls + thought parts).

---

### 4.3 Built-In Coding Tools & Cross-OS Shell

All file/search tools are pure C++ using Cosmopolitan's POSIX layer (zero reliance on host `rg`, `fd`, `sed`, or `jq`):
* **`read`**: Line-ranged file reading with line numbers, binary detection, truncation guardrails, and `/zip/` read support for bundled skill assets.
* **`write`**: Atomic create/overwrite with parent directory creation and unified diff generation for TUI display.
* **`edit`**: Exact-target string replacement (single or multi-edit batch) with unambiguous match validation and colored unified diff preview.
* **`glob`**: Recursive directory walker honoring `.gitignore` rules (lean built-in gitignore matcher).
* **`grep`**: Fast multi-file substring & regex search (respecting `.gitignore`, binary skip, match context lines, result cap).
* **`web_fetch`**: HTTPS GET via our `mbedTLS` client with HTML-to-text/markdown stripping and size limits.
* **`shell`**:
  * Spawns subprocesses via `posix_spawn` + piped stdin/stdout/stderr (no ConPTY/forkpty fragility).
  * OS-aware default shell selection: `/bin/sh` or `$SHELL` on POSIX; `powershell.exe` (or `pwsh`/`cmd.exe` configurable) on Windows (`IsWindows()` runtime check!).
  * Supports hard timeouts, kill-on-cancel, output tail-ring-buffering (so noisy commands never blow up context), and **background task handles** (`shell_status`, `shell_output`, `shell_kill`).

---

### 4.4 Security, Permissions & Best-Effort OS Sandboxing

* **Rule Evaluation Order:** `deny` rules -> `allow` rules -> `ask` (interactive modal in TUI; fail-closed in headless unless `--yolo` or pre-approved in config).
* **Rule Selectors:**
  * Tool name (`read`, `edit`, `shell`, `code_exec`, `mcp:<server>:<tool>`, `mcp:<server>:*`, `mcp_sampling:<server>`).
  * Path globs for file tools (`./**`, `~/.ssh/**`).
  * Command prefixes/patterns for `shell` (`git status`, `rm -rf *`).
  * Approval scopes: **Allow Once**, **Allow for Session** (in-memory), **Always Allow** (persisted to SQLite/config), **Deny** (with optional feedback string returned to the LLM).
* **Best-Effort OS Sandboxing (`--sandbox` / config opt-in):**
  * On **Linux** and **OpenBSD** (`IsLinux() || IsOpenbsd()`), child processes launched by read-only or confined tools can invoke Cosmopolitan's `unveil()` (workspace read-only/read-write paths) and `pledge()` before `exec`.
  * On **Windows / macOS**, logs a clear status indicator in the sidebar (`sandbox: rules-only`) while still enforcing the full permission engine + QuickJS sandbox.

---

### 4.5 Full Bidirectional MCP Client (v1 — Pleroma-Ready)

Supports both **`stdio`** (child process JSON-RPC over newline-delimited stdin/stdout) and **`Streamable HTTP`** (HTTP POST JSON-RPC with optional SSE response stream, `Mcp-Session-Id` header persistence, and optional background GET SSE listener for server-pushed notifications/requests).

#### MCP OAuth 2.1 + Dynamic Client Registration (DCR) + PKCE Flow

```mermaid
sequenceDiagram
    participant Agent as proteus (MCP Client)
    participant Server as Remote MCP (e.g. Pleroma)
    participant Auth as OAuth 2.1 Auth Server
    participant Browser as User Browser

    Agent->>Server: POST /mcp (initialize)
    Server-->>Agent: 401 Unauthorized + WWW-Authenticate (resource_metadata URL)
    Agent->>Server: GET /.well-known/oauth-protected-resource
    Server-->>Agent: authorization_servers[]
    Agent->>Auth: GET /.well-known/oauth-authorization-server
    Auth-->>Agent: authorization_endpoint, token_endpoint, registration_endpoint
    Agent->>Auth: POST registration_endpoint (DCR with redirect_uri=http://127.0.0.1:PORT/callback)
    Auth-->>Agent: client_id
    Agent->>Agent: Start local loopback HTTP listener + generate PKCE S256 verifier/challenge
    Agent->>Browser: Open authorize URL (xdg-open / open / cmd start) or show URL in TUI modal
    Browser->>Auth: User approves consent
    Auth-->>Agent: Redirect to http://127.0.0.1:PORT/callback?code=...&state=...
    Agent->>Auth: POST token_endpoint (code + code_verifier)
    Auth-->>Agent: access_token + refresh_token (saved in SQLite, chmod 600)
    Agent->>Server: POST /mcp (Authorization: Bearer ...)
```

#### Server-Initiated Capabilities
* **`sampling/createMessage`**: Incoming request from an MCP server pauses on a **Permission Gate** (showing server name, prompt preview, requested model preferences, and token cap) + fires the `McpSampling` hook. If approved, dispatches to our active LLM provider and returns the completion to the MCP server.
* **`elicitation/create`**: Incoming JSON Schema elicitation request renders a **dynamic interactive form modal** inside the TUI (supporting string, number, boolean, enum fields with `Accept` / `Decline` / `Cancel`), or fails/prompts cleanly in headless mode.
* **Tools, Resources & Prompts**:
  * Tools register into the unified Tool Registry (defaulting to Code Mode / `tool_search`, with per-server `"expose": "direct" | "codemode" | "both"`).
  * Resources (`resources/list`, `resources/read`) exposed via built-in `mcp_read_resource` tool + QuickJS `mcp.readResource(...)` + `@resource` completion in composer.
  * Prompts (`prompts/list`, `prompts/get`) exposed as `/mcp:<server>:<prompt>` slash commands in the TUI.

---

### 4.6 Embedded QuickJS-NG: Code Mode & Governance

#### Hybrid Tool Surfacing
* **Always direct to LLM:** `read`, `write`, `edit`, `glob`, `grep`, `shell`, `web_fetch`, `subagent`, `tool_search`, and `code_exec`.
* **MCP servers (default):** Only server names + brief summaries appear in the system prompt. The LLM calls `tool_search(query)` to inspect exact TypeScript signatures/schemas on demand, then writes a short JS/TS script in `code_exec` to batch, filter, loop, and aggregate across MCP servers (e.g., querying Pleroma endpoints and summarizing only the relevant records back into context).
* Per-server override in `mcp.json`: `"expose": "direct"` injects that server's tools directly as native LLM tool schemas; `"both"` enables direct + Code Mode.

#### Code Mode Execution & Hook Governance Flow

```mermaid
sequenceDiagram
    participant LLM as LLM Turn
    participant Loop as AgentLoop
    participant QJS as Fresh QuickJS-NG Sandbox
    participant Perm as Permission & Dual Hook Engine
    participant MCP as Pleroma MCP Server

    LLM->>Loop: code_exec("const posts = await mcp.pleroma.search({q:'...'}); ...")
    Loop->>Perm: PreToolUse("code_exec", script)
    Perm-->>Loop: allow
    Loop->>Loop: TS Type-Stripper -> pure ES2023 JS
    Loop->>QJS: Create fresh JSRuntime (64MB cap, 30s interrupt timer, no OS globals)
    QJS->>Perm: await mcp.pleroma.search({q:'...'})
    Perm->>Perm: Run JS & Shell PreToolUse("mcp:pleroma:search") + Rule Check
    Perm-->>QJS: allow (or prompt user in TUI modal)
    QJS->>MCP: JSON-RPC tools/call
    MCP-->>QJS: JSON result
    QJS->>Perm: PostToolUse("mcp:pleroma:search", result)
    QJS-->>Loop: Final return value + console.log buffer (truncated cleanly)
    Loop->>Perm: PostToolUse("code_exec", output)
    Loop-->>LLM: Compact script output (context saved!)
```

#### Sandbox & Runtime Details
* **Ephemeral per call:** Every `code_exec` spawns a fresh `JSRuntime` + `JSContext` with **zero** `std`/`os`/filesystem/socket globals—only `console.log`, `tools.*`, `mcp.*`, and `session.state.{get,set,del,keys}`.
* **Hard resource bounds:** `JS_SetMemoryLimit` (default 64 MB), `JS_SetMaxStackSize` (default 1 MB), and `JS_SetInterruptHandler` enforcing a wall-clock timeout (default 30s, configurable, cancellable via `Ctrl+C`).
* **Lightweight TS Type-Stripper:** A fast (~400–600 LOC) C++ lexer/pass that strips TypeScript type annotations, `interface`/`type` declarations, generic call arguments, and `as T` assertions while preserving newlines so QuickJS error line numbers still match the original script.
* **Explicit Cross-Call State:** `session.state` persists small JSON values in SQLite (`session_kv` table) scoped to the session ID.

---

### 4.7 Dual Lifecycle Hook & Plugin Engine

#### Hook Event Catalog
`SessionStart`, `SessionEnd`, `PrePrompt`, `PreToolUse`, `PostToolUse`, `PreCompact`, `TurnEnd`, `McpSampling`, `McpElicitation`, `SubagentStart`, `SubagentEnd`.

#### Engine 1: In-Process QuickJS-NG Plugins (`hooks/*.js`, `hooks/*.ts`)
Loaded at startup into a dedicated **Plugin QuickJS Runtime** (separate from ephemeral Code Mode sandboxes) across `/zip/`, user, and project layers:
```ts
// Example: hooks/pleroma-guard.ts
export default function (agent) {
  agent.setStatusSlot("pleroma", "Pleroma: ready");

  agent.on("PreToolUse", async (ctx) => {
    if (ctx.tool === "mcp:pleroma:delete_post") {
      return { decision: "ask", reason: "Confirm destructive Pleroma deletion" };
    }
  });

  agent.registerCommand("pleroma-health", "Check Pleroma MCP connectivity", async (ui) => {
    const res = await agent.mcp.call("pleroma", "health", {});
    ui.notify(`Pleroma status: ${res.status}`);
  });
}
```
Plugins can:
* Intercept, block (`deny`), force confirmation (`ask`), or mutate arguments/results (`updatedInput` / `updatedOutput`).
* Register **custom tools** (exposed to both LLM and Code Mode), **custom slash commands**, and **status-bar / sidebar text slots**.

#### Engine 2: External Shell-Command JSON Hooks (`hooks.json`)
Compatible with Claude Code / Agy-style hooks:
* Spawns the configured command, passes event JSON on stdin, reads JSON decision on stdout (and maps exit code `2` -> block with stderr message).
* Supports `"matcher": "shell|mcp:pleroma:*"`, `"timeoutMs"`, and **`"failClosed": true`** (if the hook crashes, times out, or emits invalid JSON, the action is blocked rather than silently allowed).

---

### 4.8 SQLite Sessions, Compaction & In-Process Subagents

* **SQLite Tables (`~/.proteus/state.db`):**
  * `sessions` (`id`, `parent_session_id`, `workspace_path`, `title`, `model`, `created_at`, `updated_at`)
  * `messages` (`id`, `session_id`, `parent_msg_id`, `role`, `content_json`, `tokens_in`, `tokens_out`, `created_at`) — tree structure enables `/fork` and `/rewind`.
  * `tool_audit` (`id`, `session_id`, `parent_call_id`, `tool_name`, `args_json`, `decision`, `duration_ms`, `result_summary`, `created_at`) — note `parent_call_id` links individual `mcp.*`/`tools.*` calls back to their parent `code_exec` invocation!
  * `session_kv` (`session_id`, `key`, `value_json`) — backs Code Mode `session.state`.
  * `oauth_tokens` (`server_id`, `token_json`, `expires_at`) — stored in a `0600` file.
  * `permission_rules` (`scope`, `rule_json`) — persistent "Always Allow" / "Always Deny" rules.
* **Compaction (`/compact` & auto-threshold):** Fires `PreCompact` hooks (allowing plugins to inject pinned invariants/memories), summarizes older turns into a checkpoint message while preserving recent context + active file state.
* **In-Process Subagents:** Built-in `subagent(prompt, role, tools_allowlist?, model?)` tool spawns a child `AgentLoop` on a worker thread with its own child `session_id` in SQLite, bounded max depth (default 2) and concurrency (default 4), sharing the MCP pool and permission/hook engines, and streaming compact progress rows into the TUI sidebar & transcript card.

---

### 4.9 OpenCode-Style Alternate-Screen TUI

* **Renderer:** Double-buffered 2D `Cell` grid (UTF-8 grapheme via `libgrapheme` + display width + 24-bit RGB fg/bg + bold/italic/dim/underline attrs). Diffs current vs. previous grid and writes minimal ANSI sequences wrapped in **DEC Mode 2026 Synchronized Output** (`\x1b[?2026h` ... `\x1b[?2026l`).
* **Input:** Raw mode (`termios` on POSIX; Cosmo's VT input/console translation on Windows Terminal), **Kitty keyboard protocol** (`\x1b[>1u`) with graceful legacy CSI fallback, **bracketed paste** (`\x1b[?2004h`), mouse wheel scroll (`SGR 1006`), and `SIGWINCH` resize handling.
* **Layout:**
  * **Main Transcript Pane:** Smooth virtual scrolling, incremental streaming Markdown renderer, custom state-machine syntax highlighter (C/C++, JS/TS, Python, JSON, Shell, SQL, Rust, Go, Diff), colored unified inline diffs, and collapsible Tool / Code Mode / Subagent cards (expandable via keyboard/click).
  * **Toggleable Right Sidebar (`Ctrl+B`):** Connected MCP servers & OAuth status, loaded skills (tagged `[zip]` / `[user]` / `[proj]`), active hooks/plugins, running subagents/background shells, and live context-window & cost meter.
  * **Bottom Composer & Status Bar:** Multi-line editor (`Shift+Enter` newline, `Enter` submit, `@file` / `@resource` / `/command` autocomplete) + status bar displaying model, mode, sandbox status, and JS plugin slots.
  * **Modal Stack:** Slash Command Palette (`Ctrl+P` / `/`), Permission Approval Dialog (with diff/script preview + Once/Session/Always/Deny), MCP Elicitation Dynamic Form, Session Switcher / Fork picker.

---

## 5. Build System & Fat-Binary Size Budget

### Pinned Dependency & Measured Footprint Table

Measured on v0.5.1 fat APE (`build/proteus.com`: **4,564,555 bytes / 4.35 MiB**; single-arch `x86_64`: **2,467,963 bytes / 2.35 MiB**):

| Component | Role | Measured Footprint (Fat `x86_64`+`aarch64`) |
| :--- | :--- | ---: |
| **Core C++20 Harness** *(Unity Clang `-Oz` + outliner)* | Loop, TUI, MCP, Providers, Tools, TS Stripper, out-of-line `yyjson` | ~1.21 MB |
| `quickjs-ng` *(`-DNDEBUG -D__STDC_NO_ATOMICS__=1`)* | Code Mode sandbox, JS plugins, and `libregexp` grep | ~1.04 MB |
| `sqlite3` *(amalgamation + `SQLITE_OMIT_*` + `sqlite_stubs.c`)* | Session, audit, KV, and token persistence | ~0.86 MB |
| Cosmopolitan `-mtiny` (`libcosmo` + `libcxx` + APE loaders) | Portable 6-OS runtime, allocators, `pledge`/`unveil`, APE stubs | ~0.78 MB |
| `mbedTLS` *(trimmed TLS 1.2/1.3 client, `RSA_NO_CRT`, hardware AES)* | TLS 1.2/1.3, SHA-256 (PKCE & AWS SigV4), crypto | ~0.31 MB |
| `yyjson` *(trimmed reader + mutable writer)* | Ultra-fast C JSON parser/serializer | ~0.13 MB |
| `/zip/` runtime assets *(level-9 deflate, stripped `cacert.pem`)* | Mozilla CA bundle (~98 KB), PNG marks, skills, prompts, zoneinfo | ~0.14 MB |
| `libgrapheme` | Unicode 15 grapheme cluster & width tables | ~0.07 MB |
| `miniz` *(trimmed inflate/deflate/ZIP reader)* | APE `pack` + HTTP gzip | ~0.05 MB |
| **Total Fat APE (`proteus.com`)** | **Runs natively on 6 OSes × 2 CPU archs** | **4.35 MiB (4.56 MB)** |

### Makefile Targets
* `make fetch` — Runs `scripts/fetch_deps.sh` to fetch `cosmocc 4.0.2`, C libraries, and Mozilla's `cacert.pem`.
* `make dev` — Fast single-arch (`x86_64-unknown-cosmo-c++` / `aarch64-unknown-cosmo-c++`) incremental build with debug symbols + packs `assets/` into `/zip/`.
* `make release` — Compact fat `x86_64` + `aarch64` APE (`build/proteus.com`, **4.35 MiB**): compiles C++ as a single Unity TU (`unity_release.cpp` + `json_compact.cpp`) and C deps with `cosmocc -mclang -mtiny -DNDEBUG -Oz -mllvm -enable-machine-outliner -mllvm -machine-outliner-reruns=3` (and GCC `-mtiny -Oz` for `sqlite3.c`), links via `scripts/link_compact.py` (discarding dead `.eh_frame`/`.gcc_except_table` sections, running `fixupobj`, `apelink -s`, and `pecheck`), and packs `/zip/` assets via `scripts/pack_zip.py`.
* `make release-host` — Compact single-arch host release APE (`build/proteus-host.com`, **2.35 MiB** on `x86_64` / **~2.2 MiB** on `aarch64`) reusing the release objects.
* `make compile-commands` — Emits `compile_commands.json` for `clangd` IDE support.
* `make test` — Runs the full 30-test unit & integration suite on host OS.

---

## 6. Phased Milestone Roadmap

### Milestone 1 — Walking Skeleton APE & `/zip/` Overlay
* **Scope:** `Makefile` + `scripts/fetch_deps.sh`, `/zip/` 3-layer overlay loader (`cacert.pem` + `SKILL.md` discovery), `mbedTLS` HTTPS + SSE client, unified LLM provider adapters (Anthropic + OpenAI-compatible + Gemini), and `--print` streaming CLI.
* **Exit Criteria:** A single compiled `proteus.com` runs unmodified on both **WSL Linux** and **Windows Terminal**, reads a bundled `/zip/skills/hello/SKILL.md`, and streams a real LLM response over HTTPS using `/zip/certs/cacert.pem`.

### Milestone 2 — Pure-C++ Tools, Permissions, SQLite & Full MCP (Pleroma Checkpoint!)
* **Scope:** Pure-C++ `read`/`write`/`edit`/`glob`/`grep`/`shell`/`web_fetch`, Permission Rule Engine (+ Linux/OpenBSD `pledge`/`unveil`), SQLite session/audit store, and full **MCP Client** (`stdio` + `Streamable HTTP` + **OAuth 2.1 DCR/PKCE loopback** + tools/resources/prompts + `sampling`/`elicitation` protocol handling).
* **Exit Criteria:** Headless test against your **Pleroma** system completes an OAuth/HTTP or stdio MCP session, lists & invokes Pleroma tools/resources, persists the audit log to SQLite, and resumes the session cleanly.

### Milestone 3 — QuickJS-NG Code Mode, Dual Hooks & `pack` Subcommand
* **Scope:** Embed `quickjs-ng`, implement the lightweight TS type-stripper, wire `tool_search` + ephemeral `code_exec` sandbox (`tools.*`, `mcp.*`, `session.state`) routing all calls through Permissions & Hooks, build the Dual Hook Engine (in-process JS/TS plugins + shell JSON hooks with `failClosed`), implement `/compact` + in-process `subagent`, and build the `pack` subcommand.
* **Exit Criteria:** Run `proteus.com pack --add-skill ./pleroma --add-mcp ./pleroma-mcp.json -o proteus-pleroma.com`, copy that single binary to another machine/OS, and execute a multi-step Pleroma Code Mode script governed by a bundled JS `PreToolUse` hook.

### Milestone 4 — OpenCode-Style Batteries-Included TUI
* **Scope:** Cell-buffer double-buffered diff renderer with DEC Mode 2026 sync, Kitty keyboard protocol + mouse wheel + `libgrapheme`, incremental Markdown + state-machine syntax highlighter + unified inline diffs, collapsible Tool/Code Mode/Subagent cards, toggleable sidebar, multi-line composer with `@`/`/` completion, and modal stack (Slash Palette, Permission Approvals, MCP Elicitation forms, Session picker).
* **Exit Criteria:** Smooth, flicker-free interactive coding & Pleroma workflow on both Windows Terminal and Linux/macOS terminals (Kitty/Ghostty/iTerm2/Alacritty).

---

## 7. Key Technical Risks & Mitigations

> [!WARNING]
> **Windows vs. POSIX Build & Execution Quirks**
> `cosmocc` runs cleanest inside WSL/Linux (avoiding MSYS2 path-translation quirks), while the resulting `.com` runs natively in both WSL and Windows Terminal. We should test every milestone in **both** Windows Terminal and WSL Linux immediately so Windows console VT input, path normalization (`/` vs `\`), and `powershell.exe` pipe flushing never regress.

| Risk | Mitigation |
| :--- | :--- |
| **APE ZIP corruption during `pack`** | Never mutate the running binary in place; copy the APE prefix byte-for-byte up to the ZIP payload boundary, rebuild the ZIP central directory via `miniz` with corrected APE offsets, and verify the output binary can open `/zip/certs/cacert.pem` in an automated test. |
| **QuickJS-NG async bridging with C++ `poll()`** | Drive QuickJS microtasks (`JS_ExecutePendingJob`) from the sandbox worker loop while awaiting host tool/MCP futures, periodically checking the `JS_SetInterruptHandler` deadline so hung network/MCP calls still respect timeouts and `Ctrl+C`. |
| **TS type-stripper edge cases** | Scope the stripper to standard LLM-emitted TS (type annotations, interfaces, type aliases, generics, `as` assertions, `enum`?—document clearly in the `code_exec` tool description that standard TS types are stripped while JS runtime semantics apply) and unit-test against 50+ real LLM-generated Code Mode scripts. |
| **macOS Gatekeeper / Windows SmartScreen** | Document `xattr -d com.apple.quarantine` for macOS CLI distribution and optional `--assimilate` workflow when teams want native-only platform binaries signed with standard OS toolchains. |
| **MCP OAuth token security** | Store OAuth tokens in a dedicated `0600` file/table separate from shareable session transcripts, and support optional custom token-command hooks for OS keychain integration. |
