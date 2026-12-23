# Proteus Architecture

> **Proteus** (`proteus.com`, v0.10.0) is a zero-dependency, fat **Actually Portable Executable** (`x86_64` + `aarch64` across Linux, macOS, Windows, FreeBSD, OpenBSD, and NetBSD) built with **C++20** and Cosmopolitan Libc (`cosmoc++`).

---

## 1. Design Summary

| Axis | Design |
| :--- | :--- |
| **Language & Runtime** | Lean C++20 (`-std=gnu++20 -fno-exceptions -fno-rtti`) + statically linked C libraries (`mbedTLS`, `quickjs-ng`, `yyjson`, `sqlite3`, `libgrapheme`, `miniz`). |
| **LLM Providers & Auth** | Unified streaming IR supporting Anthropic Messages, OpenAI Chat & Responses, Gemini, AWS Bedrock Mantle (SigV4 / bearer), and GitHub Copilot (OAuth Device Flow / local auth). |
| **Built-In Tools** | Pure-C++ `read`, `write`, `edit`, `glob`, `grep`, `web_fetch`, piped non-interactive `shell`, `update_steps`, `subagent`, `watch`, and `bg_*` tools. |
| **Feedback & Integrity** | Parallel `read` batching, write-before-read guard, `ReadLedger` dedup/stale tracking, parse-only post-edit syntax checks, ANSI/spill-log output cleaning, aged folding, and per-session anti-spoofing tags. |
| **Permissions & Safety** | Rule engine (`deny` → `allow` → `ask`) with `auto`/`ask`/`yolo` modes, read-only shell check for each supported shell, child env scrubbing, sanitized inline approval docks, and opt-in `pledge`/`unveil` sandboxing (`--sandbox`). |
| **Background & Watchers** | Unified `BgTracker` for background shells, async subagents (with optional git worktrees), and reactive watchers (`output`, `exit`, `file`, `timer`) pushing events without polling. |
| **MCP** | Stdio + Streamable HTTP (SSE), OAuth 2.1 DCR (RFC 7591) + PKCE S256, resources/prompts, and server-initiated `sampling/createMessage` & `elicitation/create`. |
| **Code Mode** | Hybrid surfacing: core tools + `tool_search` + `code_exec` direct; MCP catalogs default to on-demand discovery inside an ephemeral QuickJS-NG sandbox with TS type stripping, `session.state`, and full permission/hook governance. |
| **Hooks & Plugins** | Dual engine: in-process QuickJS-NG JS/TS plugins (`hooks/*.js`, `hooks/*.ts`) plus external shell-command JSON hooks (`hooks.json`, `failClosed` support). |
| **Overlay & Packing** | 3-layer VFS (`/zip/` → `~/.proteus/` → `./.proteus/` in projects the user trusts), `SKILL.md` discovery, hierarchical `AGENTS.md`/`CLAUDE.md` loading, and `proteus pack` self-packing APE rewriter. |
| **TUI & Headless** | Alternate-screen cell-diff TUI (DEC 2026, Kitty keys, `libgrapheme`, inline docks, step checklist, background tray, toggleable sidebar) + `--print` / JSONL / `--chat` modes consuming the same core loop. |
| **Persistence** | Embedded SQLite3 (`~/.proteus/state.db`) for sessions, messages, `tool_audit` (linked via `parent_call_id`), `session_kv`, the prompt history, OAuth tokens (`0600`), and persistent permission rules. |

---

## 2. High-Level System Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="diagrams/architecture-light.svg">
  <img alt="Proteus High-Level System Architecture" src="diagrams/architecture-dark.svg">
</picture>

*Source: [`docs/diagrams/architecture.dot`](diagrams/architecture.dot) (rendered with Graphviz `dot -Tsvg`).*

All streaming LLM deltas, tool executions, background task/watcher completions, MCP notifications, and server-initiated requests (`sampling`, `elicitation`) flow through a single event bus integrated into the TUI `poll()` loop and reused directly by `--print` / JSONL mode.

---

## 3. Repository & Module Layout

```text
proteus/
├── Makefile                    # dev, release, release-host, test, bench, install, compile-commands
├── scripts/
│   ├── fetch_deps.sh           # Pinned download/extract for cosmocc & C libs + cacert.pem
│   ├── deps.sha256             # The SHA-256 of every file that fetch_deps.sh downloads
│   ├── link_compact.py         # Release NO-EH linker wrapper (strips dead .eh_frame, fixupobj/apelink/pecheck)
│   ├── pack_zip.py             # Level-9 /zip/ asset packer (PEM comment stripping, excludes brand/ & oauth-client.json)
│   ├── install_local.sh        # Installs launcher (caches Mach-O APE loader on macOS arm64)
│   ├── gen_compile_commands.py # Emits compile_commands.json for clangd
│   ├── bench.py                # Startup latency & peak RSS benchmark runner
│   └── check_docs.py           # Compares the test count & program size in the docs with the real ones
├── assets/                     # Default runtime files packed into /zip/ on build
│   ├── config.json
│   ├── prompts/system.md
│   ├── themes/default.json
│   ├── skills/hello/SKILL.md
│   ├── icons/
│   └── certs/cacert.pem        # Fetched by make fetch (gitignored)
├── docs/                       # Living documentation guides (index at docs/README.md)
├── src/
│   ├── main.cpp                # CLI entry point, subcommands (pack, auth, models, mcp), flags
│   ├── core/
│   │   ├── agent_loop.cpp/hpp  # AgentLoop, parallel reads, update_steps, compaction, finish gate
│   │   ├── sessions.cpp/hpp    # Opens a saved session, and decides which provider, model and effort a session gets
│   │   ├── provider_choice.cpp/hpp # Takes the first provider with a key if nobody has named one
│   │   ├── key_help.cpp/hpp    # The steps to a key for this system and shell, if there is none
│   │   ├── command_words.cpp/hpp # Words on the command line without an option: a prompt or a typo? Also the start of --help
│   │   ├── saved_sessions.cpp/hpp # Age, folder and title of saved sessions for lists, `proteus sessions`
│   │   ├── cli_args.cpp/hpp    # The options of Proteus, so that none of them is taken for a prompt, and what their values can be
│   │   ├── piped_input.cpp/hpp # What is piped into --print: waits for it, reads it, adds it to the prompt
│   │   ├── print_output.cpp/hpp # What --print, watch and --chat write: text, or the lines of --output-format jsonl
│   │   ├── bg_tracker.cpp/hpp  # Unified tracker for bg shells, async subagents & reactive watchers
│   │   ├── background_work.hpp # Threads for work that nobody waits for right away
│   │   ├── lock_unless.hpp    # Waits for a lock only as long as somebody waits for the result
│   │   ├── replay.cpp/hpp      # Deterministic policy replay, JSONL cassettes & DryRunOverlay
│   │   ├── json_compact.cpp/hpp# Out-of-line yyjson builders (keeps Unity binary small)
│   │   ├── json_file.cpp/hpp   # A JSON file that people write by hand: where a mistake in it is, and why it is one
│   │   ├── run_settings.cpp/hpp # The settings of one run: config.json, then variables, then options, and which of them has won
│   │   ├── utf8.cpp/hpp        # Makes outside text valid UTF-8 and cuts it only between characters
│   │   ├── typos.cpp/hpp       # How many typos are between two words, and which word was meant
│   │   ├── text_regex.cpp/hpp  # Regexes for UTF-8 text, on QuickJS's regex engine
│   │   ├── file_read.cpp/hpp   # Reads a regular file, all of it or part by part
│   │   ├── file_write.cpp/hpp  # Writes a whole file or leaves it as it was; follows symbolic links
│   │   ├── glob_pattern.cpp/hpp # Patterns for paths in searches and .gitignore: *, **, ?, [a-z], {a,b}
│   │   ├── git_files.cpp/hpp   # What git ignores (.gitignore) and what it tracks (.git/index)
│   │   ├── file_walk.cpp/hpp   # Visits the files below a folder as git sees them, and reports what it left out
│   │   ├── file_watch.cpp/hpp  # What a file watcher looks at, and what has changed between two looks
│   │   ├── program.cpp/hpp     # Finds and starts every other program: shells, MCP servers, hooks, git
│   │   ├── version.hpp         # The version, for --version, servers and packed programs
│   │   ├── win_process.cpp/hpp # Windows: starting programs, watching a PID, plain exit codes
│   │   ├── win_files.cpp/hpp   # Windows: listing folders and asking for size and time without opening files
│   │   ├── zip_file_close.cpp  # Corrects how Cosmopolitan closes files while another thread opens one in /zip
│   │   ├── sched_yield.cpp     # Corrects how Cosmopolitan's threads wait on Intel Macs
│   │   ├── thread_stack.cpp/hpp # Gives every thread 2 MiB of stack, and tells scripts how much of it they can use
│   │   └── result.hpp          # Result<T> / Status (no exceptions), and all error codes
│   ├── overlay/overlay.cpp/hpp # 3-layer VFS, SKILL.md YAML parser, hierarchical AGENTS.md discovery
│   ├── net/
│   │   ├── http_client.cpp/hpp # mbedTLS 3.6 keep-alive pool, HTTP/1.1 + SSE + gzip
│   │   ├── proxy.cpp/hpp       # Finds the HTTP proxy for a request: HTTPS_PROXY, NO_PROXY and the like
│   │   └── proteus_mbedtls_user_config.h
│   ├── llm/
│   │   ├── model_facts.cpp/hpp # Table of models: limits, effort levels, prices, room for a conversation
│   │   ├── retry.cpp/hpp       # What kind of error an answer is, and whether and when a request is sent again
│   │   ├── error_text.cpp/hpp  # Errors of a provider in one sentence with the next step, without a key in them
│   │   ├── provider.cpp/hpp    # Anthropic, OpenAI Chat/Responses, Gemini streaming adapters
│   │   └── provider_auth.cpp/hpp # AWS SigV4 (Bedrock Mantle), Copilot OAuth Device Flow, /models
│   ├── tools/
│   │   ├── tools.cpp/hpp       # read, write, edit, web_fetch, piped/bg shell
│   │   ├── line_search.cpp/hpp # Which lines match, and how read and grep show lines
│   │   ├── search.cpp/hpp      # glob and grep
│   │   ├── text_format.cpp/hpp # Keeps line endings and the byte order mark when a file is changed
│   │   └── feedback.cpp/hpp    # ANSI/repeat cleaner, spill logs, aged folding, ReadLedger, SyntaxChecker
│   ├── security/
│   │   ├── approval_rules.cpp/hpp # What "always" and "for this session" save
│   │   ├── delete_guard.cpp/hpp # Refuses recursive deletes of what can't be replaced
│   │   ├── file_rules.cpp/hpp  # Which files searches leave out because of a rule
│   │   ├── folder_reads.cpp/hpp # Which files a command shows without naming them, and if one has a rule
│   │   ├── github_tokens.cpp/hpp # Keeps GitHub and Copilot tokens at GitHub's hosts
│   │   ├── path_policy.cpp/hpp # Secret files, real paths
│   │   ├── permissions.cpp/hpp # Rule engine, auto/ask/yolo, env scrub, sandbox
│   │   ├── project_trust.cpp/hpp # What a project's .proteus folder would do, saved answers (trust.json)
│   │   ├── rule_order.hpp      # The order in which rules count
│   │   ├── shell_command.cpp/hpp # Shell command parser, list of read-only programs and flags
│   │   └── shell_scan.cpp/hpp # Finds every command in a command line, for deny and ask rules
│   ├── mcp/
│   │   ├── mcp_client.cpp/hpp  # stdio + Streamable HTTP transports, sampling & elicitation
│   │   ├── mcp_content.cpp/hpp # What tools and resources return: text, images, other files
│   │   └── oauth.cpp/hpp       # OAuth 2.1 DCR (RFC 7591) + PKCE S256 loopback, renewal of logins
│   ├── js/
│   │   ├── js_memory.cpp/hpp   # Creates every QuickJS runtime, and limits the memory of its scripts
│   │   ├── ts_stripper.cpp/hpp # Finds the types in TypeScript as TypeScript's parser does, and removes them
│   │   ├── script_engine.cpp/hpp # Runs JS/TS for Code Mode, plugins, promoted tools and verify.ts
│   │   ├── web_api.cpp/hpp     # URL, TextEncoder, TextDecoder and structuredClone for scripts
│   │   ├── promoted_tools.cpp/hpp # Persistent TS/JS micro-tool registry, validation & overlay loader
│   │   ├── script_clock.hpp    # How long a script may take, without the time that it only waits for MCP servers
│   │   ├── tool_search.cpp/hpp # Finds tools and shows their schemas as TypeScript
│   │   └── code_mode.cpp/hpp   # Ephemeral QuickJS-NG sandbox, tools.*/mcp.*/session.*
│   ├── hooks/
│   │   ├── hooks.cpp/hpp       # In-process QuickJS-NG plugin runtime + direct-exec/shell hooks.json runner
│   │   ├── claude_code.cpp/hpp # Hooks in Claude Code's format: its names, matchers, conditions, input & answers
│   │   └── zero_ape.cpp/hpp    # Native zero-ape hook inspect, verify, and compiler-free patch engine
│   ├── store/
│   │   ├── store.cpp/hpp       # SQLite3 sessions, messages, audit log, KV, OAuth tokens, saved rules
│   │   ├── session_locks.cpp/hpp # Which sessions are open in a running Proteus
│   │   ├── query_engine.cpp/hpp# Ephemeral :memory: read-only SQL views over session & workspace
│   │   └── sqlite_stubs.c      # Unused SQLite parser-action stubs for compact release builds
│   ├── pack/pack.cpp/hpp       # Self-packing APE /zip/ rewriter (proteus pack)
│   └── tui/
│       ├── terminal.cpp/hpp    # Cell buffer, DEC 2026 diff renderer, Kitty keys, libgrapheme
│       ├── markdown.cpp/hpp    # Incremental Markdown, syntax highlighter, unified diff engine
│       ├── composer.cpp/hpp    # The prompt being written: what keys do to it, earlier prompts
│       ├── editor.cpp/hpp      # Opens a prompt in $VISUAL or $EDITOR, which has the terminal meanwhile
│       ├── question_line.hpp   # Questions of other threads for the user, one at a time
│       ├── clipboard.cpp/hpp   # Puts text into the clipboard
│       ├── terminal_guard.cpp/hpp # Gives the terminal back when a signal or a crash ends Proteus
│       ├── transcript.cpp/hpp  # Which lines are in view, what a tool row shows, the full view of a row
│       ├── attention.cpp/hpp   # When and how the user is told that Proteus needs an answer or has finished
│       ├── trust_prompt.cpp/hpp # The question whether to trust a project
│       ├── session_list.cpp/hpp # The list of saved sessions, with its filter
│       ├── key_help_view.cpp/hpp # The steps to a key on the welcome screen
│       ├── help_view.cpp/hpp   # All commands and keys in groups, for /help
│       └── tui_app.cpp/hpp     # Transcript UI, inline docks, live step strip, bg tray, sidebar
└── tests/
    ├── support.cpp/hpp         # TEST(), checks, mock servers & the test runner
    ├── mock_model.hpp          # A model server that answers from a script & an agent that talks to it
    ├── transcript.cpp          # What the TUI shows and what reaches the terminal
    ├── claude.cpp              # The conversation as providers get it, checked by strict servers for all four APIs
    ├── composer.cpp            # What keys do to a prompt, driven through the whole interface
    ├── config-hooks.cpp        # Mistakes in settings & options, hooks that fail, hooks from Claude Code
    ├── first-run.cpp           # Which provider a new user gets, the steps to a key, errors of a provider, help, words on the command line
    ├── platform.cpp            # Overlay, SQLite, permissions, hooks, pack, replay, exit codes
    ├── approvals.cpp           # Commands that only read, saved rules, the approval dialog, refused deletes
    ├── loop.cpp                # Turns, compaction, subagents, plan steps, cut-off replies & tools
    ├── sessions.cpp            # Resuming sessions, the list of them, and the database behind it
    ├── tools.cpp               # Built-in tools, shells, read ledger, output shortening
    ├── provider.cpp            # Provider protocols, sign-in, caching, retries, timeouts
    ├── network.cpp             # HTTPS on many threads, busy providers, addresses that don't answer, proxies
    ├── tls_server.hpp          # An HTTPS server for tests
    ├── mcp.cpp                 # MCP over stdio & HTTP, OAuth, serve-mcp
    ├── mcp_servers.cpp         # MCP servers that end, are slow, ask or send a lot
    ├── bg.cpp                  # Background tasks & watchers
    ├── programs.cpp            # Finding & starting other programs
    ├── shell-and-watchers.cpp  # Watchers, and what a shell command does while & after it runs
    ├── js.cpp                  # Type stripper, Code Mode, SQL views, promoted tools, verify.ts
    ├── tui.cpp                 # Drawing, input, Markdown, images
    ├── trust.cpp               # A project's .proteus folder, & what stays the user's own
    ├── run_tests.py            # Runs the C++ tests side by side, one process per test
    ├── smoke.py                # Quick checks of a finished program on Linux, macOS & Windows
    └── test_tooling.py         # Tests of the scripts
```

---

## 4. Key Subsystem Details

### 4.1 `/zip/` Overlay & `pack`

Cosmopolitan mounts the ZIP appended to the running executable at `/zip/`. Resolution order (highest wins):

1. Project local: `./.proteus/` (walked upward to git root), in projects the user trusts
2. User global: `%APPDATA%\proteus\` on Windows, otherwise `$XDG_CONFIG_HOME/proteus/` or `~/.proteus/`
3. Baked-in APE: `/zip/`

`OverlayFS::create_default()` starts without a project's folder, except for its skills. Before anything else reads the overlay, `apply_project_trust()` hashes the folder's files, compares them with the answers in `trust.json`, and asks the user if there is a terminal. After a yes, the project layer comes from the copy that was hashed, not from disk, so it is exactly what the user agreed to.

`proteus pack` copies the running (or `--source`) APE binary prefix byte-for-byte up to its ZIP boundary, merges/replaces requested entries, rebuilds the ZIP central directory relative to the APE prefix, and writes atomically to `-o <out.com>` — never modifying the running binary in place.

### 4.2 Dual Hook Engine

Hook events (`HookEvent` in `src/hooks/hooks.hpp`):
`SessionStart`, `SessionEnd`, `PrePrompt`, `PreToolUse`, `PostToolUse`, `PreCompact`, `TurnEnd`, `McpSampling`, `McpElicitation`, `SubagentStart`, `SubagentEnd`, `BackgroundEvent`.

- **QuickJS-NG plugins (`hooks/*.js`, `hooks/*.ts`):** Loaded into a dedicated plugin runtime, or into a second one if they come with the project; can intercept/mutate hooks, register custom tools, slash commands, and status slots.
- **External JSON hooks (`hooks.json`):** Executed with event JSON on stdin and JSON decisions on stdout (exit code `2` blocks). Supports pipe-separated glob `matcher`, `timeoutMs`, and `failClosed`.
- **Hooks in Claude Code's format:** `parse_hooks_json()` turns both formats into the same `ShellHookSpec`, and `HookEngine::fire()` runs both. For Claude Code's, `claude_code.cpp` translates in between: `claude_code_input()` makes the input with its names for tools and parameters, or leaves the hook out if its `matcher` or `if` is about something else, and `claude_code_args()` turns a rewritten input back into arguments for the tool.
- **One set of names:** `usual_tool_args()` gives the arguments of a call their documented names before any hook sees them, because the tools also take others.
- **What hooks say reaches the permission check as a `HookVerdict`:** a question, or an approval by a hook of the user. `HookEngine::fire()` drops an approval that comes from a project or that is about arguments which another hook has changed since.

### 4.3 Code Mode Governance

Every `code_exec` invocation creates a fresh `JSRuntime` (no `std`/`os`/FS/socket globals, 64 MiB memory limit, 1 MiB stack limit, interrupt-driven timeout). TypeScript annotations are stripped while preserving line numbers. Nested `tools.*` and `mcp.*` calls pass through `PreToolUse`/`PostToolUse` hooks, `PermissionEngine`, and SQLite `tool_audit` linked via `parent_call_id`. `session.query(sql, params?)` runs single read-only `SELECT`/`WITH` statements against a fresh throwaway `:memory:` SQLite connection with lazily populated concrete tables (`tool_audit`, `messages`, `session_kv`, `repo_files`, `repo_symbols`), keeping `oauth_tokens`, `permission_rules`, and other sessions completely unreachable. That connection can't attach another database.

### 4.4 SQLite Schema (`~/.proteus/state.db`)

- **Journal & locking:** Uses `sqlite3_busy_timeout(5000)` before schema init, `PRAGMA journal_mode=WAL` on POSIX (Linux/macOS/BSD), and `PRAGMA journal_mode=DELETE` on Windows (avoids Cosmopolitan Unix-VFS `-shm` `fcntl`/`mmap` `SQLITE_PROTOCOL` conflicts across overlapping Windows sessions). Legacy Windows WAL databases are automatically checkpointed and migrated to `DELETE` via SQLite's `"unix-excl"` VFS after verifying no older WAL process holds `-shm` locks (`UNIX_SHM_BASE..UNIX_SHM_DMS`), removing stale `-wal`/`-shm` files cleanly. Failed `Store::open()` closes and clears its handle immediately so startup never stalls on a broken DB handle.
- **Versions:** `PRAGMA user_version` is the version of the schema. A database from before there were versions has version 0. `Store::open()` creates missing tables and adds missing columns (`kAddedColumns`) in one transaction. It leaves a database from a later version as it is. Older versions can use a newer database too, because every statement names its columns. So a new column needs a default, and nothing is ever renamed or removed.
- **Open sessions:** In the file `state.db-locks` next to the database, every session has a byte (`SessionLocks`). Proteus locks the bytes of the sessions that it has open, those of its subagents too, before it reads anything of them. The system takes the locks back when a process ends, so none is ever left behind. The file stays empty, because bytes that a file doesn't have can be locked, too. Where files can't be locked, every session counts as free.
- **Pruning:** Only `proteus sessions prune` deletes sessions. `Store::delete_sessions()` first locks them, so that no other Proteus can open them, and looks again which of them are unused. Then it deletes their rows in one transaction: in `sessions`, in the tables of `kSessionTables` (a new table with a `session_id` belongs there and needs a new version), and the `prefix_texts` that no session begins with any more. Rows of a session that isn't in `sessions` stay. `give_back_space()` then runs `VACUUM`, with SQLite's temporary copy in memory, and empties the write-ahead log. A process that is killed on the way leaves all of the sessions or none of them. A database from a later version isn't pruned, because it can have tables that this version doesn't know.
- `sessions` — `id`, `parent_session_id`, `workspace_path`, `title`, `provider`, `model`, `effort`, `created_at`, `updated_at`. `append_message()` creates the row together with the first message (`serve-mcp` with the first tool call), so a session without one leaves nothing behind. The folder, the provider, the model and the effort are those of the last prompt. `effort` is `NULL` for sessions from older versions, which didn't save it. `open_session()` sets the agent up with them.
- `messages` — `id`, `session_id`, `parent_msg_id`, `role`, `content_json`, `tokens_in`, `tokens_out`, `created_at`. The results of one reply's tool calls share a row, which is updated as the tools finish. `repair_history()` runs after loading and before each request: it gives each unanswered tool call an error result and leaves out results without a call and empty replies. It changes only the history in memory and always gives the same output for the same rows, so prompt caches stay valid.
- `tool_audit` — `id`, `session_id`, `parent_call_id`, `tool_name`, `args_json`, `args_message_id`, `args_call`, `decision`, `duration_ms`, `result_summary`, `is_error`, `created_at`. The text of a write is stored once: if the model's reply has the same arguments and they are longer than 256 bytes, `args_json` is empty, `args_message_id` is the row of the reply in `messages`, and `args_call` is the number of the call in it. `list_tool_audit()` puts them back, so `--audit`, `--replay` and `session.query()` see no difference. Arguments that a hook changed, and those of calls that a script made, are in no message, so their row has them. Rows from older versions always have them.
- `session_kv` — `session_id`, `key`, `value_json` (backs Code Mode `session.state`). Rows with an empty `session_id` belong to no session: `last_choice|...` is what was picked last with `/provider`, `/model` and `/effort`, together with the defaults that `config.json` had then.
- `session_prefix` — `session_id`, `system_prompt_id`, `tools_id`, `state_json`, `updated_at`: what every request of the session [begins with](#45-the-conversation). Scripts can't reach it, unlike `session_kv`.
- `prefix_texts` — `id` (SHA-256), `text`: the system prompts and lists of tools, each stored once. The stored prompts leave out the session tag, so that sessions can share them.
- `oauth_tokens` — `server_id`, `token_json`, `expires_at` (`0600` file permissions). `server_id` is the server's name, followed by its address for a project's server. `token_json` includes the server's address and the issuer. A renewed login is saved only if the one it was made from is still there. While a Proteus renews one, it locks a file next to the database, `state.db-login-<hash of server_id>.lock`.
- `permission_rules` — `scope` (`project:<path>`; `global` for rules from 0.7.1 or earlier, which no longer apply), `effect`, `tool_pattern`, `target_pattern`
- `told_once` — `key`: messages that are shown only once
- `prompt_history` — `session_id`, `folder`, `bytes`, `message_id`, `start`, `text`, `created_at`: what the user has written in the TUI, also what wasn't sent. When `append_message()` stores a message that has the text of a long prompt of the same session, the prompt's own copy goes, and `message_id` and `start` say where it is. A key waits only about 0.1 s for a database that another program has locked. What it wrote is then saved with the next prompt, or when Proteus ends. `Composer` loads the prompts with the first `↑` or `Ctrl+R` that needs them.

### 4.5 The Conversation

Claude signs its thinking together with everything before it, and refuses a request in which any of that has changed. OpenAI drops the reasoning behind a change, and every provider caches only an unchanged beginning. So what was sent once stays as it was.

- **Replies go back as they came.** A `Message` has a reply's text, thinking and tool calls, for the TUI, for hooks and for other providers. Its `parts` say how the provider had divided it: the blocks in their order, how much of the text or thinking each one covers, and the fields that only this provider understands, such as signatures, encrypted thinking, or OpenAI's `phase`. The API that a reply came through gets these blocks back. Any other API gets the text and the calls, and the first one gets its own blocks again when the user switches back. In `content_json`, `parts` is a key of its own that Proteus 0.7 ignores, and no text is stored twice. Claude refuses a text of only white space, although it sometimes writes one. It never gets such a text back. The models that compare a thinking block with everything before it don't get the thinking that follows in the same reply either.
- **The beginning is frozen.** The first request decides the system prompt, the list of tools and the session tag (the nonce of harness notes), and `session_prefix` keeps them for the next start. Only the paragraph that Gemini gets is added later, because the provider can change.
- **Changes are told at the end.** At each prompt and after each round of tools, `tell_changes()` compares the instruction files, MCP servers, tools and settings with what the model was last told. The differences go into `Message::notes` of the prompt, which the TUI doesn't show, or into the last tool result. A tool that came later isn't in the list, so the model calls it through `code_exec`. A tool that this run may not use stays in the list, and a call to it gets an error.
- **A message during a turn joins the end.** `run_turn()` asks `AgentCallbacks::next_prompt` right before each request, when the results of all calls are there and a compaction is over. The message is one of the user like any other, and a note in `Message::notes` tells the model that it came while it was working. A turn that is cancelled or out of turns doesn't ask any more. In the TUI, `WaitingPrompts` holds the messages until then. It decides under a lock whether the turn gets them or stops for them, so that none goes into a turn that ends before the model has read it.
- **A command of the user is a message too.** `run_users_command()` runs a line that starts with `!` through `dispatch_tool_governed()`, like a `shell` call, but without a question. The text of the message is the command. The output goes into `Message::notes`, between marks that carry the session tag, because it is data and doesn't come from Proteus. `users_command_output()` finds it there again for the transcript.
- **Prompts in a row are one message on Chat Completions.** The chat templates of some models insist that user and assistant take turns. But two messages of the user can follow each other: after a command, after a summary, or if a prompt got no answer. `prov_chat_prompt()` sends them as one, with a blank line between them, and Gemini gets them as one, too. So a prompt without an answer can grow at its end in the next request. Everything before it stays as it was.
- **A reply after the results of tools, for servers that insist on turns.** A prompt often follows right after tool results: if it came during the turn, or if the user stopped a tool. Mistral's servers refuse that, and so do chat templates that leave out calls and results before they look at the order. `is_order_refused()` knows how both say it, with any status. `run_turn()` then sends the request again, once per session, with a short reply of the assistant between the results and the prompt. If that is refused as well, the user gets the first error. The reply is only in the requests. `session_prefix` remembers that it is needed.
- **Old results stay whole on Claude and OpenAI's Responses API.** For Gemini and Chat Completions, `fold_aged_tool_results()` shortens old tool results in memory to save tokens. The full text stays next to the short one, and `prepare_history()` puts it back when the session goes on with Claude or the Responses API.
- **A summary replaces older messages only once it is complete.** `compact()` gives the model a transcript of all but the last messages (`compaction_transcript()`) and changes nothing until the summary is there. It then becomes a user message at the start. Its row in `messages` has a `checkpoint`: the row of the last message that it covers, and the sizes before and after. No other row changes. So `init_session()` gets the same conversation by applying the checkpoints in order, and `transcript()` still has all messages for the user. Summaries from Proteus 0.7 have no checkpoint, so they cover what 0.7 replaced when it wrote them. The text of `PreCompact` hooks and the open steps don't go through the summary (only hooks in Claude Code's format say something about the summary itself): the model gets them word for word with its next message. The instruction files of a subfolder come again with the next tool that touches it.
- **The size of the conversation is what the provider counted.** `StreamEvent::input_tokens` is always the whole prompt. For Claude, that is the sum of new tokens, cache reads and cache writes. `Message::context_tokens` has the count for each reply, after a restart from `tokens_in` and `tokens_out` of its row. `context_tokens()` adds an estimate for what came after the last reply. If a provider answers that the prompt is too long, `run_turn()` compacts once and sends the request again. If the last messages take more than half of the room, they go into the summary too, except for a prompt.
- **Claude summarizes on demand** (beta `compact-2026-09-04`, Claude 4.6 and later). It gets the conversation again as it was sent, mostly from the cache, and answers with a signed block. Behind that block, its thinking in the last messages stays valid. `Checkpoint::block` keeps what belongs to the block besides the summary. Only Anthropic and the provider that made the block get it back. Any other server could drop what it doesn't know, so there it becomes text. If a server doesn't have this feature, or no block comes back, Proteus asks for a summary itself, as it does with every other provider.
- **A conversation that Claude refuses is mended.** Something else can still change what comes before a thinking block, for example a proxy that adds to the system prompt. If Claude answers that a block is "bound to a different conversation", `mend_conversation()` tells it to drop such blocks (beta `thinking-binding-controls-2026-08-01`), and the session keeps that setting. Where that isn't possible, Claude gets all of its earlier replies without the thinking. A summary block that isn't accepted becomes text. Then the same request is sent again. The user is told once, and no text or tool call is lost. A gateway can offer Claude under a name that doesn't say so, such as `opus`. When such a model refuses its thinking, the session remembers it (`FrozenPrefix::strict_at`), and from then on treats its thinking like Claude's.
- **What can't be saved is saved later.** If a write to the database fails, the message or the frozen beginning is marked as `unsaved`, and `save_what_is_missing()` writes it before the next message, so that the rows stay in order. The user is told once per session.
- **A new beginning** is needed after a compaction (behind Claude's block only if the model was told about changes), for a session that has none stored, and for one that got new tools but has no `code_exec` to reach them with. Claude's earlier thinking doesn't fit it, so `freeze_prefix()` leaves that out from then on (`Message::thinking_out`, saved in `state_json`).

---

## 5. Performance & Binary Size

### Runtime Optimizations

- **Warm HTTPS keep-alive pool:** `HttpClient` pools up to 16 `Connection: keep-alive` TCP/TLS sockets (`TCP_NODELAY`, 16 KB TLS read buffers; a request is sent again only if a reused socket turns out to be closed, never after a timeout) and lazily parses the bundled Mozilla CA store once per process.
- **O(1) streaming TUI:** Each transcript item caches its rendered `StyledLine`s (invalidated only on width/state/content change) with 12 ms streaming delta coalescing.
- **Fast `grep` & `glob`:** Literal `grep` pre-filters whole files with `memmem()` before touching line boundaries, regex `grep` reuses QuickJS-NG's `libregexp` on line slices, and workspace walks skip `lstat()` whenever `dirent.d_type` is populated.
- **Compact release pipeline:** Combines Cosmopolitan `-mtiny`, Clang `-Oz` with `-mllvm -machine-outliner-reruns=3`, a release-only Unity C++ TU, out-of-line `yyjson` builders (`json_compact.cpp`), dead `.eh_frame`/demangler stripping (`scripts/link_compact.py`), and level-9 `/zip/` asset packing (`scripts/pack_zip.py`).

### Measured Startup & Memory

Medians for `proteus.com` v0.10.0. A range means that two series of runs differed.

| | Windows 11 | Linux (WSL2) |
| :--- | ---: | ---: |
| `--version` | 9–14 ms | 1 ms |
| `--info` | 18–25 ms | 3–4 ms |
| `--print` with one tool call, against a local mock model | 63–69 ms | 32 ms |
| Memory of an idle `serve-mcp` | 10 MB | 4 MB |
| Memory of an idle TUI | 10–11 MB | 4 MB |
| CPU use of an idle TUI | 0.1% of one core | 0% |

### Measured Fat-Binary Footprint

`build/proteus.com`: **7.38 MiB / 7.74 MB**. `make release-host` builds a file for one architecture: 4.1 MB for `x86_64`, 3.8 MB for `aarch64`.

What is in the fat file, measured from the linker's map:

| Component | Role | Footprint (Fat `x86_64`+`aarch64`) |
| :--- | :--- | ---: |
| **Core C++20 Harness** *(Unity Clang `-Oz` + outliner)* | Loop, TUI, MCP, Providers, Tools, TS Stripper, `BgTracker` | ~4.35 MB |
| `quickjs-ng` *(`-DNDEBUG -D__STDC_NO_ATOMICS__=1`)* | Code Mode sandbox, JS plugins, and `libregexp` grep | ~1.03 MB |
| `sqlite3` *(amalgamation + `SQLITE_OMIT_*` + `sqlite_stubs.c`)* | Session, audit, KV, and token persistence | ~0.98 MB |
| Cosmopolitan `-mtiny` (`libcosmo`) and `libgrapheme` | Portable 6-OS runtime, allocators, `pledge`/`unveil`; Unicode 15 grapheme cluster & width tables | ~0.65 MB |
| `mbedTLS` *(trimmed TLS 1.2/1.3 client, safe on several threads, `RSA_NO_CRT`, HW AES)* | TLS 1.2/1.3, SHA-256 (PKCE & AWS SigV4), crypto | ~0.36 MB |
| `/zip/` runtime assets *(level-9 deflate, stripped `cacert.pem`)* | Mozilla CA bundle (~98 KB), PNG marks, skills, prompts, zoneinfo | ~0.17 MB |
| `yyjson` *(trimmed reader + mutable writer)* | Fast C JSON parser/serializer | ~0.11 MB |
| `miniz` *(trimmed inflate/deflate/ZIP reader)* | APE `pack` + HTTP gzip | ~0.05 MB |
| `libcxx` | C++ standard library, without the templates compiled into the core | ~0.04 MB |
| **Total Fat APE (`proteus.com`)** | **Runs natively on 6 OSes × 2 CPU archs** | **7.38 MiB / 7.74 MB** |

---

## 6. Key Technical Notes & Risks

| Area | Mitigation |
| :--- | :--- |
| **Windows vs. POSIX builds** | Build with `cosmocc` on Linux/WSL/macOS; test resulting `.com` binaries on both Windows Terminal and POSIX shells. |
| **APE ZIP integrity during `pack`** | Copy prefix byte-for-byte, rebuild central directory via `miniz`, and verify `/zip/certs/cacert.pem` access in `pack_subcommand_roundtrip`. |
| **QuickJS-NG async & cancellation** | Drive microtasks while awaiting host tool/MCP futures and check the `JS_SetInterruptHandler` deadline so timeouts and `Ctrl+C` remain responsive. |
| **QuickJS-NG out of memory** | Parts of the engine can't cope with getting no memory at all. So `js_memory` counts what a runtime uses and refuses only large blocks. While code is compiled, it lets those grow that are already there, because the compiler goes on without checking. The `JS_SetInterruptHandler` callback stops a script that is over its limit. |
| **TS type-stripper scope** | Removes what is only a type and keeps the line numbers. `enum`, `namespace` and parameter properties are more than types and give an error. Code that is nested more than 200 levels deep keeps its types, so it doesn't compile. |
| **OAuth token storage** | Stored in a dedicated `0600` SQLite database table separate from shareable transcripts. |
