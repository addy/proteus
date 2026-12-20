<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logos/proteus-lockup-horizontal-transparent-white.png" />
  <source media="(prefers-color-scheme: light)" srcset="assets/brand/logos/proteus-lockup-horizontal-transparent-black.png" />
  <img alt="Proteus" src="assets/brand/logos/proteus-lockup-horizontal-transparent-white.png" width="420" />
</picture>

**The shape-shifting universal coding agent harness.**

Built in C++20 · Single ~4.5 MB zero-dependency fat APE binary (`x86_64` + `aarch64`) · Speaks MCP & Code Mode

[Get started](#quick-start) &nbsp;·&nbsp; [Benchmarks](#benchmarks) &nbsp;·&nbsp; [Providers](#providers) &nbsp;·&nbsp; [TUI](#interactive-tui) &nbsp;·&nbsp; [Pack](#overlay-filesystem--pack) &nbsp;·&nbsp; [Build](#build)

</div>

Proteus is a batteries-included terminal coding agent compiled into a single **Actually Portable Executable (`proteus.com`)** using [Cosmopolitan Libc](https://github.com/jart/cosmopolitan). The exact same **~4.5 MB** file (**~2.5 MB** single-arch) runs natively on **Linux, macOS (Apple Silicon + Intel), Windows, FreeBSD, OpenBSD, and NetBSD** with zero runtime dependencies — TLS (`mbedTLS` with HTTP/1.1 keep-alive pooling & cached CA certs), SQLite, QuickJS-NG, Unicode 15 (`libgrapheme`), and Mozilla's CA bundle are all statically built in.

## What it does

- **Works in your codebase.** Reads (`offset`/`limit`, `outline`, `symbol`, parallel read batches), searches (`glob`, `grep`), edits with inline diffs, runs shell commands, and verifies edits with parse-only syntax checks and stale-read tracking.
- **Keeps you in control.** Three approval modes (`auto`, `ask`, `yolo`), a quote-aware read-only shell analyzer, API-key scrubbing for child processes, and non-blocking **inline approval docks** anchored below the scrollable transcript — no floating permission modals.
- **Built for real terminal flow.** Clean alternate-screen TUI inheriting your native terminal colors (DEC 2026 synchronized frames, Kitty keyboard protocol, `libgrapheme`, customizable via `themes/default.json`), live `/model` · `/provider` · `/effort` · `/mode` switching, an **above-the-prompt live step checklist** (`update_steps`, `Ctrl+G`), a **below-the-prompt background task & subagent tray** (`Ctrl+T` / `/tasks`), message queueing & steering while streaming, and a toggleable sidebar (off by default).
- **Orchestrates background work & watchers.** Runs async in-process sub-agents (`subagent(background=true)` with optional git worktrees), background shells, and local reactive watchers (`output` regex, `exit`, `file` glob, `timer`) that push completions automatically without polling (`bg_list`, `bg_inspect`, `bg_wait`, `bg_cancel`, `watch`).
- **Batches work with Code Mode.** Embedded QuickJS-NG runs TypeScript scripts (`code_exec`) against `tools.*`, `mcp.<server>.*`, and persistent `session.state` in one model round trip, while enforcing every hook, permission rule, and SQLite audit entry.
- **Ships and customizes as one file.** Bundles skills, prompts, themes, hooks, MCP configs, and certs inside `/zip/` with 3-layer overrides (`/zip/` -> `~/.proteus/` -> `./.proteus/`), and mints new customized standalone binaries via `proteus pack` without recompiling.

## Quick start

Download the single universal `proteus.com` binary from [GitHub Releases](https://github.com/addy/proteus/releases/latest) (one file for Linux, macOS, Windows, and BSD — both `x86_64` and `aarch64`), or build from source on macOS or Linux:

```sh
git clone https://github.com/addy/proteus.git
cd proteus
make fetch            # Fetch cosmocc + mbedTLS, SQLite3, QuickJS-NG, libgrapheme, yyjson, miniz, cacert.pem
make -j8 release      # Build fat x86_64 + aarch64 APE -> build/proteus.com (4.5 MB)
make install          # Install fast native launcher to ~/.local/bin/proteus
```

*(On macOS Apple Silicon, `make install` caches Cosmopolitan's 12 KB Mach-O APE loader at `~/.local/libexec/proteus` so `proteus` launches directly without `/bin/sh` overhead and shows up as `proteus` in process monitors.)*

Sign in or set a key and start a session:

```sh
# GitHub Copilot (OAuth Device Code login, or reuses local Copilot auth)
proteus auth copilot
proteus --provider copilot

# Amazon Bedrock Mantle (AWS SigV4 via AWS CLI/SSO profile, or AWS_BEARER_TOKEN_BEDROCK)
proteus --provider bedrock-mantle --aws-profile my-profile --aws-region us-east-1

# Anthropic / OpenAI / Gemini via API key
export ANTHROPIC_API_KEY="sk-ant-..."
proteus --provider anthropic
```

## Explore

```sh
proteus                                      # Launch interactive TUI
proteus --print "explain the auth flow"      # One-shot agentic turn
proteus --chat                               # Lightweight line-mode REPL
proteus --info                               # Platform, /zip/ overlay, AGENTS.md, skills, hooks, MCPs, providers
proteus models copilot                       # List available models from a provider
proteus auth copilot                         # Sign in with GitHub Copilot OAuth Device Flow
proteus mcp tools                            # List tools from configured MCP servers
proteus --sessions                           # List saved SQLite sessions
proteus --session <id>                       # Resume a saved session
proteus --audit <session_id>                 # Inspect tool & nested Code Mode audit trail
proteus pack --add-skill ./my-skill -o out.com  # Mint a customized standalone APE binary
```

---

## Reference

### Providers

Configure defaults in `~/.proteus/config.json` or `./.proteus/config.json` (layered over `/zip/config.json`), or override per run with `--provider`, `--model`, `--base-url`, `--api-mode`, `--effort`, and `--header`:

| `--provider` | Auth | Wire Protocol |
|---|---|---|
| `copilot` | `proteus auth copilot`, `COPILOT_GITHUB_TOKEN`, or local Copilot auth | Auto (`responses` / `chat` / `anthropic`) via `proxy-ep` |
| `bedrock-mantle` | AWS SigV4 (`--aws-profile` / AWS CLI creds) or `AWS_BEARER_TOKEN_BEDROCK` | OpenAI Responses (`--api-mode chat` or `anthropic` optional) |
| `anthropic` | `ANTHROPIC_API_KEY` | Anthropic Messages (`/v1/messages`) |
| `openai` | `OPENAI_API_KEY` | OpenAI Chat Completions (`/v1/chat/completions`) |
| `openai-responses` | `OPENAI_API_KEY` | OpenAI Responses (`/v1/responses`) |
| `gemini` | `GEMINI_API_KEY` | Google Gemini (`streamGenerateContent`) |

- **Prompt caching & retries:** Sends Anthropic `cache_control` breakpoints (system, tools, recent turn) and stable session `prompt_cache_key` on OpenAI Responses. Automatically retries `429`, `5xx`, and transient connection failures with exponential backoff + jitter (honoring `Retry-After`) before streaming starts.
- **Reasoning effort & replay:** Pass `--effort <off|low|medium|high|max>` or switch live with `/effort`. Captures and replays Anthropic thinking blocks + cryptographic signatures and OpenAI Responses encrypted reasoning items across multi-turn tool calls, dropping them cleanly if you switch models mid-session.
- **Parallel tool calls:** Requests `parallel_tool_calls: true` on OpenAI Chat and Responses providers.
- **Live switching:** In the TUI, run `/model` (fetches live `/models`), `/provider`, `/effort`, or `/mode` to open an inline picker dock, or pass an argument directly (e.g. `/model gemini-4-neon`, `/effort high`).

### Editing files & feedback

- **Targeted reading:** `read` supports `offset`/`limit`, `outline: true` (fast lexical declaration index), and `symbol: "Name"` (extracts a matching declaration block). Up to **4 consecutive pre-allowed `read` calls** execute concurrently with pre/post `FileStamp` tear detection while preserving original order.
- **Write-before-read & atomic writes:** `write` refuses to overwrite a non-empty existing file unless the model has read its current contents (and requires re-reading after `/compact` or external edits). Writes atomically replace via temp file + `rename()`.
- **Repeated-read dedup & stale-read notes:** Re-reading an unchanged line range returns a concise dedup notice (requesting twice in a row shows full content again). If a previously read file changes externally on disk, Proteus appends a stale-read warning before the next turn.
- **Parse-only post-edit syntax checks:** After `edit` or `write`, Proteus runs fast parse-only checks (`json` via `yyjson`, Python `py_compile`, `sh -n`, `node --check`, `ruby -c`, `php -l`, or C/C++ `-fsyntax-only` using flags from `compile_commands.json`). Notes are emitted **only on failure or when clearing a prior failure** — clean edits cost zero tokens.
- **Output cleaning, spill logs & aged folding:** Shell output strips ANSI/CSI/OSC sequences, resolves `\r` redraws, collapses 3+ identical lines, and spills outputs over 10 KB to a session-private log file while keeping head + error/warning/test lines + tail. Older verbose tool outputs (> 4 turns old) fold down using cache-aware thresholds so warm prompt caches aren't unnecessarily invalidated.
- **Anti-spoofing harness tags:** System notes and `AGENTS.md` injections use a random per-session nonce (`<proteus-note TAG>`), and matching tags in untrusted file/command outputs are stripped. Pass `--no-feedback` to disable syntax checks and result folding (overwrite protection stays active).

### Code Mode (`code_exec` + `tool_search`)

Instead of stuffing dozens of MCP schemas into the prompt, Proteus exposes `tool_search` (returns compact TypeScript declarations) and `code_exec` (executes TypeScript in a fresh ephemeral **QuickJS-NG** sandbox per call):

- Built-in newline-preserving TypeScript type stripper (interfaces, type aliases, parameter/return/catch annotations, generics, `as` casts).
- Zero OS/FS/network globals (`os`/`std` omitted), 64 MiB memory cap, and interrupt timeout enforcement.
- Scripts call `await tools.<name>(args)`, `await mcp.<server>.<tool>(args)`, and persistent SQLite-backed `session.state.get/set/del/keys`.
- Every nested tool call still flows through `PreToolUse` hooks, `PermissionEngine`, and SQLite `tool_audit` (linked via `parent_call_id`).

### Approvals & safety

Select an approval mode with `--mode <auto|ask|yolo>`, `--yolo`, or `/mode` in the TUI:

| Mode | Behavior |
|---|---|
| `auto` *(default)* | Allows workspace reads (`read`, `glob`, `grep`) and verified read-only shell pipelines; prompts on file writes/edits, mutating shell commands, `code_exec`, and MCP calls |
| `ask` | Prompts before every shell command, file write/edit, `code_exec`, and MCP call |
| `yolo` | Auto-approves `Ask` rules (explicit `Deny` rules like `rm -rf /*` and `Deny` hooks still block) |

- **Quote-aware read-only shell analyzer:** Splits unquoted `|`, `||`, `&&`, `;`, and newlines; rejects variable/command substitution (`$`, `` ` ``), subshells, redirections (except `2>&1` and `>/dev/null`), sensitive paths (`.env`, `.ssh`, `.aws`, private keys), and dangerous flags (`find -exec/-delete`, `sort -o`, `rg --pre`, `sed -i`, `git -c`, non-readonly `git` subcommands).
- **Inline approval docks:** Approvals appear cleanly in place of the bottom composer with sanitized previews (escaping C0/C1 control codes and Unicode bidi/zero-width overrides), colored unified diffs, a 250 ms accidental-Enter guard, and numbered choices (`1`/`y` once, `2`/`s` session, `3`/`a` always, `4` deny with feedback, `n`/`Esc` deny).
- **Child environment scrubbing:** Shell commands and stdio MCP servers automatically strip LLM provider API keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `COPILOT_GITHUB_TOKEN`, `AWS_BEARER_TOKEN_BEDROCK`, etc.). Set `PROTEUS_PASS_KEYS=VAR1,VAR2` to explicitly forward specific variables, or declare per-server `env` in `mcp.json`.
- **Opt-in OS sandbox:** Pass `--sandbox` on Linux (Landlock/seccomp via Cosmopolitan `pledge`/`unveil`) or OpenBSD (`pledge`/`unveil`).

### Interactive TUI

The alternate-screen TUI uses a clean, transcript-first layout (sidebar **off** by default — press `Ctrl+B` to toggle it). Approvals and `/model` · `/provider` · `/effort` · `/mode` pickers dock inline at the bottom so the transcript stays visible and scrollable above.

| Key / Input | Action |
|---|---|
| `Enter` | Send prompt (or **queue** follow-up message while streaming) |
| `Shift+Enter` / `Alt+Enter` / `Ctrl+J` | Insert newline in multi-line composer |
| `Ctrl+S` *(while streaming)* | Interrupt current turn and steer immediately with queued/typed prompt |
| `↑` *(composer empty, queue active)* | Recall last queued message back into composer |
| `/` or `Ctrl+P` | Slash autocomplete / fuzzy Command Palette |
| `@` | Workspace `@file` autocomplete |
| `Ctrl+O` or click tool row | Expand / collapse tool outputs, diffs, Code Mode scripts, and thoughts |
| `Ctrl+B` | Toggle right context sidebar |
| `Ctrl+T` or click task row | Expand / collapse below-the-prompt background tasks, async subagents & watchers inspector (`/tasks`) |
| `Ctrl+G` | Toggle / expand above-the-prompt live step checklist (`/steps`) |
| Mouse wheel / `PgUp` / `PgDn` / `Alt+↑/↓` | Scroll transcript (works even while approval/picker dock is open) |
| `1`–`4` / `y` `s` `a` `n` / `↑↓` `Enter` | Answer inline approval dock (`4` lets you tell Proteus what to do instead) |
| `Esc` / `Ctrl+C` | Dismiss dock/modal, cancel active turn, or exit |

Built-in slash commands: `/model`, `/provider`, `/effort`, `/mode`, `/tasks` (`/bg`), `/steps`, `/compact`, `/sessions`, `/new`, `/sidebar`, `/expand`, `/skills`, `/hooks`, `/mcp`, `/clear`, `/exit`.

### Project instructions

Proteus automatically loads `~/.proteus/AGENTS.md` (fallback `CLAUDE.md`), followed by `AGENTS.md` / `CLAUDE.md` from the git repository root down to the current working directory (32 KB per file, 64 KB total, skipping symlinks escaping root). Deeper subdirectory instruction files lazy-load once when a file tool first touches that subdirectory. Pass `--no-instructions` to disable.

### MCP servers & hooks/plugins

Configure MCP servers in `~/.proteus/mcp.json`, `./.proteus/mcp.json`, or `--mcp-config <path>`:

```json
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": { "GITHUB_TOKEN": "${GITHUB_TOKEN}" },
      "expose": "codemode"
    },
    "docs": {
      "url": "https://mcp.example.com/mcp",
      "expose": "codemode"
    }
  }
}
```

- Supports **stdio** and **Streamable HTTP** (SSE), **OAuth 2.1 Dynamic Client Registration (RFC 7591) + PKCE S256**, tools/resources/prompts, and server-initiated `sampling/createMessage` + `elicitation/create` (rendered as dynamic interactive forms in the TUI).
- `"expose"` defaults to `"codemode"` (`tool_search` + `code_exec`); set `"direct"` or `"both"` to inject schemas directly.
- **Hooks & Plugins:** Drop TypeScript/JavaScript plugins in `hooks/*.ts` / `hooks/*.js` (registering `SessionStart`, `PrePrompt`, `PreToolUse`, `PostToolUse`, `PreCompact`, `TurnEnd`, `McpSampling`, `McpElicitation`, `SubagentStart`/`End`, `BackgroundEvent`, custom tools, slash commands, and status bar slots) or external JSON shell hooks in `hooks.json`.

### Overlay filesystem & `pack`

Every asset resolves across three layers (`./.proteus/` -> `~/.proteus/` -> embedded `/zip/`): `config.json`, `mcp.json`, `prompts/system.md`, `themes/default.json`, `skills/<name>/SKILL.md`, `hooks/`, and `certs/cacert.pem`.

Mint customized standalone universal binaries without recompiling:

```sh
proteus pack \
  --add-skill ./my-skill \
  --add-mcp ./team-mcp.json \
  --add-hook ./policy-guard.ts \
  --set-prompt ./custom-system.md \
  -o proteus-custom.com
```

---

## Benchmarks

Measured on Apple Silicon (`Darwin arm64`, 15 warm runs of `--version` via `python3 scripts/bench.py`, peak RSS from `/usr/bin/time -l`):

| Harness | Disk Footprint | Startup (Median) | Startup (Min) | Peak RSS |
|---|---:|---:|---:|---:|
| **proteus** *(single-arch `aarch64` / `x86_64`)* | **2.3–2.5 MB** | **9.6 ms** | **8.2 ms** | **4.9 MB** |
| **proteus** *(fat `x86_64`+`aarch64`, direct loader)* | **4.5 MB** | **11.2 ms** | **8.5 ms** | **4.9 MB** |
| **proteus** *(fat APE via `make install`)* | **4.5 MB** | **15.5 ms** | **14.4 ms** | **4.9 MB** |
| codex *(native Rust binary)* | 285.1 MB | 19.7 ms | 16.7 ms | 20.8 MB |
| claude | 316.9 MB | 20.0 ms | 18.2 ms | 24.4 MB |
| copilot | 216.1 MB | 78.7 ms | 73.0 ms | 67.4 MB |
| codex *(CLI `codex` entrypoint)* | 285.1 MB | 160.7 ms | 139.3 ms | 20.7 MB |
| tau *(Node package, excl. Node runtime)* | 9.6 MB | 443.5 ms | 374.5 ms | 96.2 MB |

Runtime performance optimizations built in:
- **Warm HTTPS keep-alive pool:** `HttpClient` pools up to 6 `Connection: keep-alive` TCP/TLS sockets (`TCP_NODELAY`, 16 KB TLS read buffers, transparent stale-socket retry) and lazily parses the bundled Mozilla CA store once per process.
- **O(1) streaming TUI:** Each transcript item caches its rendered `StyledLine`s (invalidated only on width/state/content change) with 12 ms streaming delta coalescing.
- **Zero-allocation `grep` & `d_type` `glob`:** Literal `grep` pre-filters whole files with `memmem()` before touching line boundaries, regex `grep` reuses QuickJS-NG's `libregexp` directly on line slices, and workspace walks skip `lstat()` whenever `dirent.d_type` is populated.
- **Compact release pipeline:** Release builds combine Cosmopolitan's `-mtiny` runtime, Clang `-Oz` with multi-pass machine outlining (`-mllvm -machine-outliner-reruns=3`), a release-only Unity C++ build, out-of-line `yyjson` builders, dead `.eh_frame`/demangler stripping (`scripts/link_compact.py`), and level-9 `/zip/` asset packing (`scripts/pack_zip.py`) to keep the full dual-arch binary at **4.53 MiB** (~0.6 ms native Linux startup).

Reproduce locally with `make bench` (or `python3 scripts/bench.py`).

## What's inside

| File | What it does |
|---|---|
| `src/main.cpp` | CLI entry point, subcommands (`pack`, `auth`, `models`, `mcp`), flags, and TUI/REPL launch |
| `src/core/agent_loop.cpp`, `bg_tracker.cpp`, `json_compact.cpp` | Agent loop, parallel read/subagent batching, unified background tracker & watchers (`output`/`exit`/`file`/`timer`), live `update_steps`, aged folding, `/compact`, SQLite persistence, and out-of-line `yyjson` builders |
| `src/llm/provider.cpp` | Streaming SSE clients (Anthropic, OpenAI Chat/Responses, Gemini), prompt caching, retries, effort, reasoning replay |
| `src/llm/provider_auth.cpp` | Pure-C++ AWS SigV4 (Bedrock Mantle), GitHub Copilot OAuth Device Flow + token exchange, `/models` discovery |
| `src/net/http_client.cpp` | Embedded `mbedTLS 3.6` HTTPS/1.1 streaming client using `/zip/certs/cacert.pem` |
| `src/tools/tools.cpp` | Built-in `read`, `write`, `edit`, `glob`, `grep`, `web_fetch`, and cross-OS background `shell` tools |
| `src/tools/feedback.cpp` | ANSI/repeat cleaner, spill-log shaping, aged folding, `ReadLedger`, parse-only `SyntaxChecker`, outline/symbol extraction, env scrubbing |
| `src/security/permissions.cpp` | Glob permission engine, `auto`/`ask`/`yolo` modes, read-only shell analyzer, terminal preview sanitizer, OS sandbox |
| `src/js/ts_stripper.cpp` | Newline-preserving TypeScript type stripper for Code Mode & TS plugins |
| `src/js/code_mode.cpp` | Ephemeral QuickJS-NG sandbox, `tools.*` / `mcp.*` / `session.state` bindings, TypeScript tool search |
| `src/hooks/hooks.cpp` | In-process JS/TS plugin runtime + external `hooks.json` command runner |
| `src/mcp/mcp_client.cpp`, `oauth.cpp` | Bidirectional stdio + Streamable HTTP MCP client, OAuth 2.1 DCR + PKCE S256, sampling & elicitation |
| `src/overlay/overlay.cpp` | 3-layer `/zip/` -> user -> project overlay, skills loader, hierarchical `AGENTS.md`/`CLAUDE.md` discovery |
| `src/pack/pack.cpp` | Self-packing APE `/zip/` rewriter (`proteus pack`) |
| `src/store/store.cpp` | Embedded SQLite3 store (sessions, messages, audit logs, KV state, OAuth tokens, saved rules) |
| `src/tui/terminal.cpp`, `markdown.cpp`, `tui_app.cpp` | Alternate-screen cell-grid diff renderer (DEC 2026, Kitty keys, `libgrapheme`), Markdown/syntax/diff engine, inline docks & queueing |

## Build

Requires `make`, `curl`/`tar`/`unzip`, and `python3` (for `compile_commands.json` if desired). Everything else — including `cosmocc 4.0.2` and all vendored C libraries — is fetched by `make fetch`.

```sh
make fetch            # Fetch cosmocc + third-party sources + cacert.pem
make -j8 dev          # Fast host-arch dev APE (x86_64 or aarch64 -> build/proteus-dev.com)
make test             # Build and run the full unit & integration test suite (33 tests)
make -j8 release      # Build fat x86_64 + aarch64 APE with embedded /zip/ assets -> build/proteus.com (4.5 MB)
make -j8 release-host # Build compact single-arch host release APE -> build/proteus-host.com (~2.5 MB)
make install          # Install fast native launcher to ~/.local/bin/proteus
make bench            # Benchmark Proteus against other installed CLI harnesses
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for architecture notes.
