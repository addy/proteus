# CLI & Interactive TUI

## Subcommands & Modes

| Command | Purpose |
|---|---|
| `proteus [opts]` | Launch the interactive alternate-screen TUI (default on a TTY) |
| `proteus "<prompt>" [opts]` | Launch the TUI and send the prompt. See [A Prompt Without an Option](#a-prompt-without-an-option) |
| `proteus --tui [opts]` | Explicitly launch the interactive TUI |
| `proteus --print <prompt \| -> [opts]` | Run a one-shot agentic turn. What is [piped in](#piped-input) is added to the prompt; with `-`, it is the prompt. `--print=<prompt>` takes any text. See [The Prompt](#the-prompt) |
| `proteus --chat [opts]` | Lightweight line-mode REPL |
| `proteus --info` | Print platform, `/zip/` overlay, whether the project is trusted and what was left out, certs, proxy, `AGENTS.md`, skills, hooks, MCPs, the shell and why it was picked, the approval mode, providers, and every setting with [what it comes from](CONFIGURATION.md#where-a-value-comes-from) |
| `proteus --skills` | List merged skills across `/zip/`, user, and project layers |
| `proteus --show-skill <name>` | Print a skill's metadata and full markdown body |
| `proteus --sessions` / `proteus sessions` | List saved sessions with ID, age, folder, model and title, those of this folder first |
| `proteus sessions prune` | Delete sessions that haven't been used for 30 days. It shows them first and asks. See [Deleting Sessions](#deleting-sessions) |
| `proteus --audit <session_id>` | Inspect the tool calls of a session, with those in its scripts. `tool_search` and `update_steps` aren't in this log |
| `proteus --probe-https <url>` | Verify TLS connectivity using `mbedTLS` + CA bundle |
| `proteus models [provider]` | Fetch and list available models from a provider's `/models` endpoint |
| `proteus auth <copilot\|server>` | Run interactive authentication (or `auth logout <copilot\|server>`) |
| `proteus mcp <subcmd>` | Manage MCP servers: `list`, `tools`, `resources`, `read-resource`, `prompts`, `call` |
| `proteus serve-mcp [opts]` | Run Proteus in-process as a stdio JSON-RPC 2.0 MCP server (no LLM API key required) |
| `proteus watch [watch-opts] [opts]` | Run a daemonless foreground reactive loop triggering agent turns on events |
| `proteus trust [path]` | Allow a project's `.proteus/` folder from now on (default: the current project). `--list` shows your answers, `--remove [path]` forgets them |
| `proteus hook <inspect\|verify\|patch> ...` | Inspect, verify (`zero verify-leaf`), or compiler-free mint `zero-ape` hook binaries |
| `proteus pack [pack-opts] -o <out.com>` | Mint a customized standalone APE binary (see [Configuration](CONFIGURATION.md#custom-binaries-with-proteus-pack)) |

> **macOS note:** When running the raw `.com` file directly under `zsh`, invoke `sh ./proteus.com --info` (or install the cached Mach-O loader via `make install`).

### A Prompt Without an Option

`proteus "fix the bug"` opens the TUI and sends the prompt. It also works with other options, such as `--continue`. Several words without quotes are one prompt, too, but your shell may change some characters in them. The text always goes to the model, also if it begins with `!` or `/`.

Some mistakes look like a prompt. Proteus doesn't send these to the model. It says what to write instead and exits with `2`:

- **Mistyped subcommands:** `proteus sesions`. If more words follow, as in `proteus model the data`, that can also be a prompt, so the message shows both ways to write it. In quotes, `proteus "model the data"` is always a prompt.
- **Subcommands after an option:** `sessions`, `trust`, `watch`, `pack`, `hook` and `serve-mcp` have to come right after `proteus`.
- **Options without dashes, and folders:** `proteus version`, `proteus resume 0198aabb`, `proteus login`, `proteus ./my-project`. Only `proteus help` and `proteus /?` work like `--help`.
- **Options with a long dash,** as some web pages show them: `proteus –print hello`.
- **Commands of other programs:** `proteus update`, `install`, `init`, `config`, `status` and `doctor`, if nothing follows.
- **No terminal:** In a script or a pipe, use `--print`.

To send a single word that isn't taken as a prompt, write `proteus -i sessions`.

## CLI Flags

If the value of an option can't be right, such as `--max-turns abc` or `--output-format jsnol`, Proteus says what is valid and exits with `2`. The same goes for a shell that isn't on this computer, for a file that `--image`, `--verify-script` or `--ca-bundle` names but that isn't there, and for a tool that doesn't exist: a misspelled `--disable-tool` would leave the tool on. Tools of MCP servers (`mcp__…` and `mcp:…`) aren't checked, because Proteus knows them only once their server runs. With `--continue` and the list of `--resume`, the tools of the saved sessions count, too. All this comes before the first hook runs and before a server starts.

### Provider, Model & Reasoning

| Flag | Description |
|---|---|
| `--provider <name>` | `anthropic`, `openai`, `openai-responses`, `gemini`, `bedrock-mantle`, `copilot`, or a name from `config.json`. Without it, see [Which Model a Session Gets](CONFIGURATION.md#which-model-a-session-gets) |
| `--model <id>` | Override the active model ID |
| `--base-url <url>` | Override provider API base URL |
| `--api-key <key>` | Provide an API key directly |
| `--api-mode <mode>` | `auto` (default), `chat`, `responses`, or `anthropic`; see [Providers](CONFIGURATION.md#providers--authentication) |
| `--effort <level>` | Reasoning/thinking effort: `off`, `minimal`, `low`, `medium`, `high`, `xhigh`, or `max`; see [Models](CONFIGURATION.md#models) |
| `--aws-profile <profile>` | AWS CLI/SSO profile for `bedrock-mantle` |
| `--aws-region <region>` | AWS region for `bedrock-mantle` |
| `--enterprise <domain>` | GitHub Enterprise domain for `copilot` |
| `--header <Key:Value>` | Extra HTTP header sent on LLM requests (repeatable) |

### Prompt, Loop & Sessions

| Flag | Description |
|---|---|
| `--system <text>` | Override the system prompt |
| `--append-system-prompt-file <path>` | Append file contents to the system prompt (repeatable) |
| `--max-tokens <n>` | Output limit per reply, including the model's thinking (default: what suits the model) |
| `--max-turns <n>` | How many turns a prompt may take (`0` = unlimited). If the model isn't done by then, it gets one more request for a report, without tools |
| `--context-window <n>` | How many tokens a conversation can have (default: what suits the model) |
| `--auto-compact-percent <n>` | Auto-compaction threshold (`0–100`; `0` disables) |
| `--no-meter` | Don't tell the model how full the conversation is |
| `--verify`, `--finish-gate` | Enable finish-gate verification (`verify.ts` pipeline if present, else prose nudge) before completing a turn |
| `--verify-script <path>` | Explicit `verify.ts`/`verify.js` script path (implicitly enables `--verify`) |
| `--verify-retries <n>` | Max verification pipeline retries (default `2`, range `0`–`5`) |
| `--verify-fail-closed` | Block completion if `verify.ts` throws or times out |
| `--dry-run` | Stage `write`/`edit` in an in-memory overlay (16 MiB cap); skip mutating shell, MCP, and disk micro-tool promotions |
| `--replay <session_id>` | Replay recorded SQLite `tool_audit` calls against current hooks, `disabled_tools`, and permission rules (offline, zero LLM calls) |
| `--replay-cassette <path>` | Replay a portable JSONL cassette against current hooks, `disabled_tools`, and permission rules |
| `--export-cassette <session_id> -o <file.jsonl>` | Export a session's `tool_audit` log as a JSONL cassette (also accepts `--output`) |
| `--fail-on-drift` | Exit `1` from `--replay` / `--replay-cassette` if any recorded decision changed. A rule that asked then and still asks [hasn't changed](TOOLS_AND_SAFETY.md#deterministic-policy-replay--dry-run-mode---replay----dry-run) |
| `-i, --initial-prompt <text>` | Launch interactive TUI and auto-submit an initial prompt. `--initial-prompt=<text>` takes any text. See [The Prompt](#the-prompt) |
| `--image <path>` | Attach an image file (PNG/JPEG/WebP/GIF, up to 20 MB; repeatable) |
| `-C, --cwd <dir>` | Change working directory before launching |
| `--continue` | Go on with the session that was used last in this folder, also with `--print`. See [Saved Sessions](#saved-sessions) |
| `--resume [id]` / `--session <id>` | Resume a session. Without an ID, `--resume` opens the list of sessions in the TUI |
| `--session-id <id>` | Start or resume a session with an explicit ID |
| `--db <path>` | Override SQLite database path (default: `state.db` in [your folder](CONFIGURATION.md#3-layer-overlay-filesystem); without a home folder, nothing is saved). If it can't be opened, that is an error |

### Tools, Safety, Output & TLS

| Flag | Description |
|---|---|
| `--mode <auto\|ask\|yolo>` | Approval mode (default: `auto`) |
| `--shell <name\|path>` | Override shell (`auto`, `gash`, `bash`, `sh`, `powershell`, `pwsh`, `nu`, `cmd`, or path; also `PROTEUS_SHELL` / `config.json` `"shell"`) |
| `--yolo` | Alias for `--mode yolo` (explicit `deny` rules and deny hooks still block) |
| `--sandbox` | Enable opt-in OS sandbox (`pledge`/`unveil` on Linux/OpenBSD) |
| `--mcp-config <path>` | Load an additional `mcp.json` file |
| `--strict-mcp-config` | Load only `--mcp-config` (ignore `/zip/`, user, and project `mcp.json`) |
| `--hooks-config <path>` | Load an explicit `hooks.json` file (repeatable) |
| `--trust-project` | Use the project's `.proteus/` folder for this run, whatever you answered before. Saves nothing |
| `--disable-tool <name>` | Disable a tool: a built-in one such as `subagent`, one of a plugin or an MCP server, or a saved one (repeatable) |
| `--no-tools` / `--no-mcp` | Disable all tools or skip MCP connections. A resumed session keeps its list of tools, but none of them runs. With `--no-tools`, neither do [your own commands](#interactive-tui) |
| `--no-feedback` | Disable post-edit syntax checks, read ledger & folding (overwrite guard stays on) |
| `--no-instructions` | Disable `AGENTS.md` / `CLAUDE.md` discovery |
| `--ca-bundle <path>` | Override CA bundle (default: `/zip/certs/cacert.pem`). See [Proxies & Certificates](CONFIGURATION.md#proxies--certificates) |
| `--insecure` | Skip TLS certificate verification (local dev only) |
| `--output-format <text\|jsonl>` | What `--print`, `watch` and `--chat` write to stdout: the model's text (default), or a line of JSON for everything that happens. See [Output for Scripts](#output-for-scripts) |
| `--show-reasoning` | Stream reasoning/thinking deltas to stderr |
| `-h`, `--help` | Print what people do most, then all subcommands and flags |
| `--version` | Print version and exit |

### `serve-mcp` Flags

By default, `proteus serve-mcp` offers `read`, `glob`, `grep`, `tool_search`, and `code_exec` over newline-delimited stdio JSON-RPC 2.0 (diagnostics go strictly to `stderr`). `write`, `edit`, `web_fetch`, and the tools of plugins need approval, and here is nobody to ask. So they are offered only with `--yolo`, or if a rule allows them. `shell` requires `--allow-shell` and `--yolo`, and `subagent` / `update_steps` are excluded. When it starts, `serve-mcp` says on `stderr` which tools it leaves out because of that.

| Flag | Default | Description |
|---|---|---|
| `-C, --cwd <dir>` | current dir | Workspace root |
| `--read-only` | `false` | Offer no tool that changes something, not even with `--yolo`. That also counts for the scripts of `code_exec` |
| `--allow-shell` | `false` | Offer `shell`, `shell_status`, `shell_output`, and `shell_kill`, too. Needs `--yolo` |
| `--tools <csv>` | safe set | Explicit allowlist (e.g., `--tools read,glob,grep,edit,code_exec`) |
| `--disable-tool <name>` | none | Exclude a specific tool (repeatable) |
| `--no-code-mode` | `false` | Omit `tool_search` and `code_exec` |
| `--no-resources` | `false` | Disable `resources/list` and `resources/read` |
| `--no-feedback` | `false` | Disable `ReadLedger`, `SyntaxChecker`, and spill logs |
| `--mode <auto\|ask\|yolo>` | `auto` | Non-interactive permission mode (`ask` fails closed on non-allowed tools) |
| `--yolo` | `false` | Allow and offer the tools that need approval, within the workspace (explicit `deny` rules still block) |
| `--sandbox` | `false` | Apply OS `pledge`/`unveil` sandbox to child shell processes when supported |
| `--db <path>` | `:memory:` | Optional SQLite path for `tool_audit` and `session_kv`. If it can't be opened, that is an error |
| `--shell <name\|path>` | `auto` | Override shell backend |
| `--hooks-config <path>` | none | Load an explicit `hooks.json` file (repeatable) |
| `--trust-project` | `false` | Use the project's `.proteus/` folder for this run |
| `--ca-bundle <path>` | `/zip/certs/cacert.pem` | Override CA bundle for `web_fetch` |
| `--insecure` | `false` | Skip TLS certificate verification (local dev only) |

### `watch` Flags (Daemonless Reactive Loops)

`proteus watch` runs a foreground watcher-to-turn loop with no background daemon, graceful `SIGINT`/`SIGTERM` shutdown, and non-interactive fail-closed permissions (matching `--print`; pass `--yolo` or pre-approved rules to allow autonomous mutations).

| Flag | Default | Description |
|---|---|---|
| `--file <path>` | none | Watch a file or directory for changes. What [isn't watched](TOOLS_AND_SAFETY.md#background-work--reactive-watchers), such as what git ignores, is listed on stderr |
| `--glob <pattern>` | none | Optional filter for `--file` (e.g. `*.{ts,tsx}` or `src/**/*.cpp`; a `!` in front leaves those files out) |
| `--cmd <command>` | none | Spawn a command and watch its output or exit |
| `--output <pattern>` | none | Regex/substring pattern for `--cmd` output (alias `--pattern`) |
| `--literal` / `--ignore-case` | `false` | Match `--output` literally or case-insensitively |
| `--pid <pid>` | none | Watch an existing OS PID until exit |
| `--every <duration>` | none | Recurring timer interval (`250ms`, `30s`, `5m`, `1h`, `1d`) |
| `--prompt <template>` | required | Prompt template (`{{event}}`, `{{target}}`, `{{summary}}`, `{{match}}`, `{{exit_code}}`, `{{count}}`). `--prompt=<template>` takes any text. See [The Prompt](#the-prompt) |
| `--only-on-failure` | `false` | For exit watchers, fire only on non-zero exit or failure/timeout |
| `--cooldown <duration>` | `5s` | Minimum spacing between auto-turns to coalesce bursts (min `250ms`) |
| `--max-turns-auto <n>` | `5` | Hard cap on auto-turns (clamped `1..50`). After the last one, Proteus [stops what still runs in the background](TOOLS_AND_SAFETY.md#background-work--reactive-watchers) |
| `--max-triggers <n>` | `50` | Max raw watcher triggers for repeating watches |
| `--output-format <text\|jsonl>` | `text` | With `jsonl`, stdout has a line of JSON for everything that happens. See [Output for Scripts](#other-modes) |

## Pipes & Scripts

### The Prompt

The prompt is the word right after `--print`, so put it in double quotes. Other options come before `--print` or after the prompt:

```sh
proteus --print "Review this." --model claude-opus-5-6
```

If one of Proteus's options follows `--print` directly, or if words are left over because the quotes are missing, Proteus shows how to write it and exits with `2`. Nothing is sent to the model. `cmd` knows only double quotes: there, `'Review this.'` is two words.

A script that gets its prompt from somewhere else can use `--print="$prompt"`: it takes any text, also one that looks like an option. Only `-` still stands for the input.

All this also goes for `--initial-prompt` and for `--prompt` of `proteus watch`, except that `-` is a text like any other there.

### Piped Input

`--print` adds what another program or a file sends to it to the prompt, marked as piped input, and says on stderr how much it was. With `-` in place of a prompt, the input itself is the prompt.

```sh
git diff | proteus --print "Review this."
proteus --print "Why did this build fail?" < build.log
```

- **Input that never comes:** Many programs start others with an open stdin and never send anything. If nothing arrives within 3 seconds, Proteus goes on without it and says so on stderr. To skip the wait, close stdin, for example with `< /dev/null` (`< NUL` in `cmd`). Once something has arrived, Proteus reads to the end, however long that takes. If a program needs more than 3 seconds for its first line, save its output to a file first.
- **Loops and scripts:** The programs in a loop or a script have the same stdin as the shell. If that is a file from which something has been read already, Proteus leaves the rest to the shell and says so on stderr. So this works:

  ```sh
  while read -r name; do
    proteus --print "Explain $name."
  done < names.txt
  ```

  To add the rest of such a file to the prompt, write `cat | proteus --print "..."`. With a pipe, Proteus can't see who else reads from it. Give it another input there, or it takes the rest of the list, or of the script, in the first round: `cat names.txt | while read -r name; do proteus --print "Explain $name." < /dev/null; done`. A script that comes through a pipe itself, as in `ssh host bash -s < deploy.sh`, needs that, too.
- **Size:** Input that is too large for the model is an error that names its size. Nothing is cut. Some local servers cut a long prompt themselves, without an error. Set [`context_window`](CONFIGURATION.md#top-level-fields) to the size that yours was started with, and Proteus refuses what doesn't fit.
- **Encoding on Windows:** Proteus expects UTF-8. It reads other text in the code page of console programs, or if it comes from a file, in the one of Windows, and names it on stderr. If only a few bytes of a text aren't UTF-8, for example because a character was cut in two, the model gets `�` for those. PowerShell has two settings for this. `$OutputEncoding` is for what it passes on: Windows PowerShell 5.1 replaces all letters outside of ASCII by `?` there, PowerShell 7 doesn't. `[Console]::OutputEncoding` is for what it reads, so an answer with such letters arrives garbled in both, unless you use [`jsonl`](#output-for-scripts). This line sets both to UTF-8:

  ```powershell
  $OutputEncoding = [Console]::OutputEncoding = [Text.Encoding]::UTF8
  ```

### Output for Scripts

With `--output-format jsonl`, stdout has a line of JSON for everything that happens, as soon as it happens. That works with `--print`, `proteus watch` and `--chat`, and in packed programs that print without `--print`. On Windows, letters outside of ASCII are written as in `Gr\u00fc\u00dfe`, so that PowerShell gets them right whatever its settings are. Here is a whole run:

```json
{"type":"session","session_id":"ses_e6152f574a8f0fb3","provider":"anthropic","model":"claude-opus-5-6"}
{"type":"usage","input_tokens":1180,"output_tokens":1}
{"type":"reasoning_delta","text":"I'll look at the settings."}
{"type":"thinking_signature_delta","text":"EqQBCgIYAhIM"}
{"type":"tool_call_start","tool_id":"toolu_01","tool_name":"read"}
{"type":"tool_call_arg_delta","text":"{\"path\": \"settings.toml\"}","tool_id":"toolu_01","tool_name":"read"}
{"type":"tool_call_end","tool_id":"toolu_01","tool_name":"read"}
{"type":"usage","input_tokens":1180,"output_tokens":41}
{"type":"done","stop_reason":"tool_use"}
{"type":"tool_result","tool_id":"toolu_01","tool_name":"read","is_error":false,"output":"1: retries = 3\n"}
{"type":"usage","input_tokens":2420,"output_tokens":1,"cache_read_tokens":1180}
{"type":"text_delta","text":"Proteus tries 3 times."}
{"type":"usage","input_tokens":2420,"output_tokens":12,"cache_read_tokens":1180}
{"type":"done","stop_reason":"end_turn"}
{"type":"result","is_error":false,"exit_code":0,"session_id":"ses_e6152f574a8f0fb3","text":"Proteus tries 3 times.","turns":2,"tool_calls":1,"input_tokens":3600,"output_tokens":53,"cache_read_tokens":1180}
```

**This output can contain secrets that the terminal never shows.** A `tool_result` has everything that the model gets from the tool: if it reads a file with a password, the password is in it. Think of that before you save the output or let a CI job print it.

| `type` | What it says |
|---|---|
| `session` | Always the first line, unless Proteus ends before it has a session. The ID is for `--resume` and `--audit` |
| `text_delta`, `reasoning_delta` | The next piece of the model's text, or of its thoughts if the provider sends them |
| `thinking_signature_delta`, `reasoning_item` | Data that the provider needs to recognize these thoughts later. There is nothing in it to read |
| `tool_call_start`, `tool_call_arg_delta`, `tool_call_end` | The model calls a tool. The pieces in `text` add up to the arguments, which are JSON |
| `usage` | The tokens of this request so far, so the last of these lines counts. `input_tokens` is the whole prompt, including `cache_read_tokens` and `cache_write_tokens` |
| `done` | The model's reply has ended. `stop_reason` is the provider's word for the reason |
| `tool_result` | What a tool gave back, in the order of the calls. `is_error` is `true` if the call failed. A call in a reply that was cut off doesn't run, so it has no result |
| `result` | Always the last line (see below) |

These lines come only if there is a reason for them:

```json
{"type":"info","message":"Added 1.2 KB of piped input to the prompt."}
{"type":"warning","message":"Proteus ends and stops what still runs in the background: npm run dev"}
{"type":"tool_refused","tool_name":"shell","reason":"Tool requires interactive approval (pass --yolo or add an allow rule)"}
{"type":"reasoning_item","text":"{\"type\":\"reasoning\",\"id\":\"rs_1\",\"summary\":[],\"encrypted_content\":\"gAAAAB\"}"}
{"type":"error","text":"Internal server error"}
{"type":"incomplete","reason":"output_limit","message":"The answer was cut off at the output limit. Ask to continue, or raise the limit with --max-tokens."}
{"type":"dry_run_summary","staged_files":1,"skipped_commands":0,"summary":"[dry-run] 1 staged file(s), 0 skipped command(s)/call(s), 20 virtual bytes"}
```

- `info` and `warning`: what Proteus tells the user on stderr, too.
- `tool_refused`: a call wasn't allowed, or a verification script couldn't be read, and `reason` says why. That is the only line about it if the call came from a `code_exec` script or a subagent.
- `error`: the provider broke off its reply with this error.
- `incomplete`: the answer isn't complete. See [Incomplete Answers](#incomplete-answers).
- `dry_run_summary`: what `--dry-run` has held back.

New types and fields can be added, so skip what you don't know.

#### The Last Line

`result` comes at the end, whatever happened: after a wrong option, if the session is open in another window, and after `Ctrl+C`, too. If it is missing, Proteus was killed, the disk is full, or nobody read the output any more. After a signal, an empty line can stand before it.

```json
{"type":"result","is_error":true,"exit_code":1,"session_id":"ses_96aca48f21a5ec84","error":"Provider error: Internal server error","turns":0,"tool_calls":0,"input_tokens":0,"output_tokens":0,"cache_read_tokens":0}
```

| Field | Meaning |
|---|---|
| `is_error` | `false` if everything went well |
| `exit_code` | The [exit code](#exit-codes) of Proteus |
| `session_id` | The ID from the first line |
| `error` | What went wrong, as on stderr |
| `reason` | Why the answer is incomplete, if it is |
| `text` | The answer: the model's last reply. What it said between its tool calls is only in `text_delta` |
| `verified` | If a [verification script](TOOLS_AND_SAFETY.md#declarative-verification-pipelines-verifyts) had to check the work: whether it let it pass in the end. It is `false`, too, if the script broke off or wasn't allowed to run. The exit code doesn't depend on it |
| `turns`, `tool_calls` | How often the model replied, and how many tools it called |
| `input_tokens`, `output_tokens`, `cache_read_tokens` | The tokens of these replies together |

After an error, the numbers say how far the model got. Those of subagents aren't in them. A field that has nothing to say is left out. To get only the answer, in a Unix shell with [jq](https://jqlang.org) and in PowerShell:

```sh
proteus --print "Review this." --output-format jsonl | jq -r 'select(.type == "result") | .text'
```

```powershell
proteus --print "Review this." --output-format jsonl | ConvertFrom-Json | Where-Object type -eq result | ForEach-Object text
```

#### Other Modes

With `--chat` and `proteus watch`, each turn has a `result` without an `exit_code`, because more can follow. `watch` puts it between two lines of its own, and ends with `watch_done`. If it can't start, the last line is a `result`.

```json
{"type":"watch_trigger","watcher_id":"w_7f0b8468182ccbd6","trigger_index":1,"trigger_max":1,"title":"output bg_0e5c5cd4420d3a73 /ready/","summary":"Output watcher w_7f0b8468182ccbd6 matched /ready/ on bg_0e5c5cd4420d3a73 (#1):\nserver ready"}
{"type":"result","is_error":false,"session_id":"ses_a8b9ad01436e50a4","text":"Fine.","turns":1,"tool_calls":0,"input_tokens":10,"output_tokens":2,"cache_read_tokens":0}
{"type":"watch_turn_done","watcher_id":"w_7f0b8468182ccbd6","trigger_index":1,"trigger_max":1,"title":"output bg_0e5c5cd4420d3a73 /ready/","summary":"Output watcher w_7f0b8468182ccbd6 matched /ready/ on bg_0e5c5cd4420d3a73 (#1):\nserver ready","status":"ok"}
{"type":"watch_done","watcher_id":"w_7f0b8468182ccbd6","auto_turns":1,"errors":0,"cancelled":false}
```

`status` is `ok`, `incomplete` or `error`.

`--replay` and `--replay-cassette` have only these lines, one for each recorded call and one for all of them:

```json
{"type":"replay_step","index":0,"audit_id":"aud_4147811784dac57c","parent_call_id":"","tool_name":"read","recorded_decision":"allow","replayed_decision":"allow","hook_reason":"","decision_changed":false,"blocked_by_hook":false}
{"type":"replay_summary","source_id":"ses_4c723a19c82c5acb","total_steps":1,"matched_decisions":1,"changed_decisions":0,"newly_denied":0,"newly_allowed":0}
```

Hooks run in a replay as they do in a session: in the folder of the project, with the arguments, the ID of the session, and the model that it used last. `permission_mode` is the one of now, because the replay is about that. A recording doesn't know which subagent has made a call, so `agent_id` is missing, and `agent_type` is only there for `SubagentStart`. A cassette from an older version has no session ID and no model either. A hook that decides by one of these can therefore answer something else than it did then.

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | The command or turn failed, the answer is incomplete, or not all of it could be written, for example because the disk is full; the reason is on stderr |
| `2` | Wrong usage, such as an unknown option, a missing or invalid value, an empty prompt, or a mistyped subcommand |
| `128 + N` | Ended by signal `N`, for example `130` after `Ctrl+C` |

The codes are the same on every platform. On Windows, version 0.7.1 and earlier returned them times 256 (`1` arrived as `256`), and Git Bash read that as success.

### Errors of the Provider

If a provider refuses a request, Proteus says in one sentence what is wrong and what you can do about it: check the key, with the place that it came from, look at your account, try again later, or choose another model. If the provider doesn't know the model, the message names up to three with a similar name, as far as Proteus knows them without asking.

The provider's own answer is one key press away: `Ctrl+O`, or a click on the row below the message. Without the TUI, it is on stderr, below the sentence. If the answer repeats your key, or its beginning or end, `[hidden]` stands there instead.

### Busy Providers

If a provider is overloaded or your rate limit is reached (HTTP `429`, `503` or `529`, or the same error at the start of a reply), Proteus waits and sends the request again, for up to 10 minutes. The pauses grow from a second to a minute, and are never shorter than the provider asks for.

- **While it waits:** The TUI counts down to the next try and names the reason. `--print` and `watch` write a line to stderr for each try. `Esc` or `Ctrl+C` ends the wait.
- **If it would take too long:** If the provider asks for more time than is left, Proteus stops at once and says when the provider accepts requests again.
- **If waiting doesn't help:** If the account has no credit or quota left, Proteus shows the error right away.

After other errors of the provider's server (`500`, `502`, `504`, or `520` to `524` from Cloudflare) and lost connections, it tries three more times within a few seconds. If no server is running at an address of this computer, such as `localhost:11434`, it tries once more after a moment and then says so.

### Incomplete Answers

An answer is incomplete if the connection was lost before the provider ended it, if the model reached its output limit or the turn limit, or if a hook ended the turn. `--print` then exits with `1`: the partial text is on stdout and the reason on stderr. With `--output-format jsonl`, a line of its own says so, and the last line has the same `reason`:

```json
{"type":"incomplete","reason":"output_limit","message":"The answer was cut off at the output limit. Ask to continue, or raise the limit with --max-tokens."}
```

`reason` is `connection_lost`, `output_limit`, `turn_limit`, `stopped_by_hook` or `refused` (see below). `proteus watch` counts such a turn as an error (`"status":"incomplete"` in jsonl output), and the TUI shows a notice.

- **Lost connection:** Proteus tries again as long as nothing was shown yet. After that it keeps the partial text in the session, marked as cut off, so you can ask to continue. Tool calls in such a reply don't run. The same goes for a reply that you interrupt with `Esc`: the model knows what you have already read.
- **Output limit:** You can ask to continue, or raise the limit with `--max-tokens`. If the limit cut off a tool call, the call doesn't run. Proteus warns you and tells the model to split the work, and ends the turn with an error after three such replies in a row.
- **Turn limit (`--max-turns`):** If the model wants to go on after its last turn, Proteus asks it once more, without tools, for a report: what it has done and what is still open. That answer counts as incomplete. One that comes within the limit is complete. Ask to continue: the next prompt has all of its turns again. A subagent has at most 100 turns, and its report is marked in the same way for the agent that started it.
- **Stopped by a hook:** A `PreToolUse` or `PostToolUse` hook can [end the turn](MCP_AND_HOOKS.md#what-hooks-get-and-answer). What the tools have done stays in the session, and calls that hadn't started yet don't run. The next prompt goes on from there.

### Refusals

A provider can stop a reply because of its content, for example with a content filter. Proteus shows the reason it gives, and `--print` exits with `1`. Nothing of the stopped reply is kept, and none of its tool calls runs.

- **Refused before a tool has run:** The prompt is taken out of the conversation, because the provider would refuse everything after it too. So is a message that went out in the same request, because nobody knows which of the two it was. Both stay in the database, but aren't sent again. In the TUI, press `Up` to edit it.
- **Refused after tools have run:** The conversation is kept, so that nothing is lost about what was changed. Go on with another model (`/model`) or a new session (`/new`).

If the model itself declines, its answer is kept and you can reply to it. `--print` still exits with `1`.

### Saved Sessions

Go on with the last session of a folder with `proteus --continue`, or choose one with `proteus --resume`. A session belongs to the folder where it was used last, so after you moved a project, resume it once by its ID, and `--continue` finds it there from then on.

The list, which `/sessions` opens too, shows when each session was used last. Those of this folder come first, then the others with their folder. Type to filter it: every word has to be in the title, the folder or the model. A pasted ID works, too. `↑`/`↓`, `PgUp`/`PgDn`, `Home`/`End` and the mouse wheel select a session, `Enter` opens it, and `Esc` closes the list. `proteus --sessions` prints them with their IDs, for `--resume <id>` and `--audit <id>`, also those of subagents: the newest 30 in a terminal, all of them in a pipe. Neither list has sessions in which nothing was said or done.

A resumed session uses the provider, model and effort that it used last. `--provider`, `--model` and `--effort` win over that. The address and the key always come from `config.json` and the command line. So if a session was started with `--base-url`, pass that again.

| When you resume, and ... | The TUI and `--chat` | `--print` and `watch` |
|---|---|---|
| the session's provider isn't in `config.json` any more | Go on with the provider of a new session and say so | Stop with an error, so that nothing goes to another provider unseen. `--provider <name>` chooses one |
| there is no session for `--continue` in this folder, or none that is free | Start a new one and say so | Stop with an error |

A session is open in one Proteus at a time, so two of them never mix their messages. While another one has it open, `--resume <id>` and `--session-id <id>` stop with an error, the lists show `open` instead of its age, and `--continue` takes the last session that is free and says so. As soon as the other Proteus ends, the session is free again, also after a crash. Older versions don't know about this and open every session.

A session is saved from its first message on, and each message as soon as it is complete, so you can resume a session even after a crash. If that fails, for example because the disk is full, Proteus tells you once per session (`--print` on stderr). It tries again with every message and then also saves what is missing. What isn't saved by the time Proteus ends is lost.

### Deleting Sessions

Proteus never deletes a session on its own. `proteus sessions prune` shows the sessions that haven't been used for 30 days and how much space they take, and asks. Then it deletes them with everything that belongs to them, and gives the space back to the disk. `↑` and `Ctrl+R` no longer find the prompts that you wrote there. This can't be undone.

| Option | Description |
|---|---|
| `--older-than <days>` | How long the sessions haven't been used (default: 30). With `0`, all that aren't open |
| `--yes` | Don't ask. Without a terminal, for example in a script, nothing is deleted unless you pass this |
| `--db <path>` | Use another database |

A session goes together with those of its subagents, once none of them has been used for that long. One that another Proteus has open stays (older versions don't show that they have it open). If something goes wrong on the way, for example because the disk is full, all of the sessions are still there. The last step, making the file smaller, needs about as much memory, and as much free space on the disk, as the smaller file takes. Another Proteus that wants to save meanwhile waits for up to 5 seconds, then says so and saves with its next message. One that starts meanwhile waits for up to a minute. If the step fails, the sessions are deleted, new ones use their space, and the next `proteus sessions prune` tries it again.

## Interactive TUI

Proteus renders a transcript-first alternate-screen UI with DEC Mode 2026 synchronized frames, Kitty keyboard protocol support, SGR mouse scrolling, and `libgrapheme` width handling. Control characters in what it shows, such as a reply, the output of a tool or a file name, are left out. By default it inherits your terminal's background and foreground with the Pelagic Seafoam Truecolor palette, customizable via `themes/default.json`.

- **Inline thinking summaries:** Reasoning/thinking summaries render directly inline in the transcript as clean markdown bullets tagged with `· summary` (capped to 4 lines for long chains of thought; click or press `Ctrl+O` to expand). Between read-only steps they are part of the `Explored` row.
- **Reading back:** When you scroll up, the view stays where it is, whatever comes in below. `↓ new output · End` then says that there is more. `End`, a click on that line, or sending a prompt takes you back to the newest line.
- **Long output:** An open row shows the start of a long script, diff or output, and how many lines are missing. If a tool has failed, you see the end of its output instead. `Ctrl+F` or a click on `… (+N lines)` shows everything on the whole screen. An approval that comes up meanwhile opens below it.
- **Tables and plain text:** Tables are laid out in columns. If one is wider than the window, its long cells get more lines. With too many columns for that, each row becomes a short list. Asterisks that aren't Markdown stay as they are, for example in `int *a, *b`, `a*b*c` and `src/*.cpp`.
- **Copying:** `/copy` copies the last answer as the model wrote it, and `/copy 2` only its second code block. Characters that the screen doesn't show, such as control characters, are left out. On Linux, this takes `wl-copy` or `xclip`. Without them, and over SSH, Proteus asks the terminal to copy the text (OSC 52), which not every terminal does. To select text with the mouse, hold `Shift` (`Option` in iTerm2). Code has nothing at its sides, so selecting its lines gives you only the code.
- **How long the conversation is:** `ctx 86k/200k` in the status bar means that it has 86,000 tokens and is [compacted](CONFIGURATION.md#models) at 200,000. From 70% on it is coloured. If automatic compaction is off, the second number is the most that the model takes.
- **Notifications:** If Proteus needs an answer while you are looking elsewhere, your terminal tells you, and also when work that took more than 30 seconds is over. iTerm2, WezTerm, Ghostty, kitty and foot show a notification. Other terminals, and tmux, screen and Zellij, ring the bell. Rex gets the status of Proteus instead (OSC 7501): `blocked` while a question is open, `done` after such long work, and `idle` after a short turn. Its own settings say what it does with them. Where a terminal doesn't report whether it has the focus, no key for 5 seconds counts as looking elsewhere. tmux reports it after `set -g focus-events on`. [`"notifications": false`](CONFIGURATION.md#top-level-fields) turns the notifications and the bell off.
- **Running commands:** Once a `shell` command has run for a second, its row shows the last four lines of its output until it ends. If it takes longer than its limit, it [goes on in the background](TOOLS_AND_SAFETY.md#background-work--reactive-watchers): the row then says `→ background`, and the tray shows the task.
- **Inline docks (no blocking modals):** Permission approvals, MCP forms, and `/model` · `/provider` · `/effort` · `/mode` · `/mcp` pickers dock cleanly in place of the composer so the transcript remains scrollable above. If you are writing or moving in the draft when an approval or an MCP form opens, your keys go on into the draft until you pause for 0.7 s; only then does it take them.
- **Above-the-prompt step checklist (`Ctrl+G`):** Driven by the `update_steps` tool to display live progress for multi-step work; collapses to a single line once all steps finish and auto-clears when the turn completes (while incomplete or failed plans stay pinned until resolved, cleared, or replaced by a new turn).
- **Below-the-prompt background tray (`Ctrl+T`):** Surfaces active background shells, subagents, and reactive watchers; items that complete successfully auto-clear from the tray, status bar, and sidebar (remaining queryable via `bg_list` / `bg_inspect`), while failed, timed-out, or cancelled items stay visible until dismissed.
- **Toggleable sidebar (`Ctrl+B`):** Off by default; shows MCP status, loaded skills by layer, hooks/plugins, active background work, and context usage.
- **Long prompts:** Long lines wrap between words, and the composer grows to a third of the screen. After that it scrolls, and its borders say how many rows are above and below.
- **Prompt history:** `↑` and `Ctrl+R` find what you wrote in this folder before, also after a restart, and also if you cleared it instead of sending it. `~/.proteus/state.db` keeps the newest 1000 prompts of each folder, each of them once. Images and texts of more than 1 MiB are only there until Proteus ends. A prompt of more than 4 KiB that you sent is stored with its session, and goes away with it.
- **Your own editor:** `Ctrl+X` opens the prompt in the editor that `$VISUAL` or else `$EDITOR` names. On Windows, that is Notepad if neither is set. Save the text and close the editor, and the composer has it. If nothing was saved, or the editor ends with an error, the prompt stays as it was. A running turn goes on meanwhile. An editor that opens a window has to wait until you close the file there, as `code --wait` does.
- **Messages during a turn:** `Enter` hands your message to the model with its next step, after the running tools have finished. Until then it waits above the composer, and `Esc` takes it back. `Ctrl+S` doesn't wait: it stops the turn and starts a new one with your message. What is still waiting when a turn, a compaction, a verification or a command of yours is done starts the next turn.
- **Your own commands:** A line that starts with `!`, such as `!git status`, runs in the shell at once, without a question. As soon as you type the `!`, the composer says which shell `Enter` will run it in. You see what the command prints, and the model gets both with your next prompt: the row says `added to the conversation`. Of a long output, both of you get the beginning and the end, and the name of a file with all of it. `Esc` stops a command. One that isn't done after an hour goes on in the background, and the row then says `→ background`. Each one starts in the project folder, so a `cd` only lasts for its own line. It gets no input, so it can't ask you for a password, for example. While a turn runs, a command stays in the composer until you press `Enter` again. If a message that was waiting comes back meanwhile, it takes the place of the command, and `↑` brings that back. With a space in front of the `!`, the line is sent as a prompt. A text that you paste or write in your own editor gets that space by itself, so it only runs if you type the `!` or remove the space. That needs a terminal that marks pasted text, as current ones do. Some commands [are still refused](TOOLS_AND_SAFETY.md#safety-controls).
- **Image pasting & drag-and-drop:** Press `Ctrl+V` or `Alt+V` to paste a screenshot/image directly from the OS clipboard (Windows, macOS, Wayland/X11), drag-and-drop or paste a local image path, or use `/image <path>`. Attached images show as `[Image #1]` chips in the composer (`Backspace` at the start of the text removes the last one) and encode natively for Anthropic, OpenAI Chat/Responses, Gemini, Bedrock, and Copilot.
- **Leaving:** When Proteus ends, the terminal gets back its screen, its title and its modes, also after a signal or a crash. Only if a shell has stopped Proteus, for example because you pressed `Ctrl+Z` in your editor, the terminal belongs to that shell and stays as it is.
- **Signals:** On `SIGTERM`, `SIGHUP`, `SIGINT`, `SIGQUIT` and, on Windows, `Ctrl+Break`, Proteus stops what it has started before it ends, also what a running command has started with `&` or `nohup`. It does the same when its terminal has disappeared. Hooks have 2 seconds then, all together. If it takes too long, a second signal ends Proteus at once. What you were writing is kept: `↑` brings it back after the next start. On Windows, closing the window ends Proteus at once, and what you were writing is lost.

### Trusting a Project

A project's `.proteus/` folder can run commands, start servers, and change where requests go. When you start the TUI or `--chat` in a project with such a folder, Proteus asks before it does anything else. The question lists what the folder would do: the commands it runs, the MCP servers it starts or connects to, the keys it sends and to which host, the settings it changes, and the skills it replaces.

| Answer | Effect |
|---|---|
| **Trust it** | Uses the folder until one of its files changes. If the list doesn't fit the window, `Enter` first scrolls to its end |
| **Continue without it** *(preselected)* | Loads only the project's skills. Later starts don't ask again and show one line about it |
| **Quit** | Ends Proteus and saves nothing |

Choose with `↑`/`↓` and `Enter`. Scroll with `PgUp`/`PgDn` or the mouse wheel. `Esc` and `Ctrl+C` quit. Keys count only after half a second without typing, so nothing you typed earlier can answer the question.

`--print`, `watch`, `serve-mcp`, and the other subcommands never ask. They continue without the folder and say so in one line on stderr. To use it there, pass `--trust-project`, or run `proteus trust` once. See [Project Trust](TOOLS_AND_SAFETY.md#project-trust) for what an answer covers.

### Keybindings

`/help` shows the most important ones in the TUI.

| Key / Input | Action |
|---|---|
| `Enter` | Send the prompt. During a turn, the model gets it with its next step |
| `Ctrl+J`, or `\` then `Enter` | New line, in every terminal. In a command, the `\` stays if the shell joins lines with it, as Bash does |
| `Shift+Enter` / `Alt+Enter` / `Ctrl+Enter` | New line, where the terminal tells them from `Enter` |
| `Ctrl+V` / `Alt+V` | Paste image (or text) from OS clipboard (`Alt+V` recommended in Windows Terminal) |
| `↑` / `↓` *(first / last row)* | Go through earlier prompts. What you were writing is kept, and `↓` brings it back |
| `Ctrl+R` | Search earlier prompts. Every word that you type or paste has to occur. `↑`/`↓` or `Ctrl+R` choose, `Enter` puts the prompt in the composer, and `Esc` goes back to your draft. After `Enter`, `↑` brings the draft back |
| `Ctrl+X` | Write the prompt in your own editor (`$VISUAL` or `$EDITOR`) |
| `Ctrl+←` / `Ctrl+→` | Move by word. So do `Alt+←` / `Alt+→` and `Alt+B` / `Alt+F` |
| `Home` / `End`, or `Ctrl+A` / `Ctrl+E` | Start / end of the line |
| `Ctrl+W`, or `Alt+Backspace` | Delete the word before the cursor |
| `Ctrl+U` | Clear the line, or remove it if it is empty. In an empty composer: remove all images |
| `Backspace` *(start of the text)* | Remove the last attached image |
| `Ctrl+S` *(during a turn)* | Stop what is running, and send the draft and all waiting messages at once. A command stays in the composer |
| `↑` *(empty composer, waiting messages)* | Take only the newest one back, to change it |
| `/` or `Ctrl+P` | Slash autocomplete / fuzzy Command Palette |
| `@` | Workspace `@file` autocomplete |
| `!` *(start of the text)* | Run the text in the shell. The model sees the command and its output |
| `Ctrl+O` or click tool / group row | 2-state expand/collapse of grouped exploration runs (`▸ Explored ...`), tool outputs, diffs, Code Mode scripts, thoughts, and what a provider answered to a request that failed (clicking a group row toggles just that group). A `code_exec` is part of a group only if everything the script did was a read |
| `Ctrl+B` | Toggle right context sidebar |
| `Ctrl+T` or click task row | Expand / collapse below-the-prompt background task tray (`/tasks`) |
| `Ctrl+G` | Toggle / expand above-the-prompt live step checklist (`/steps`) |
| `Ctrl+L` | Force full screen repaint |
| Mouse wheel / `PgUp` / `PgDn` / `Alt+↑/↓` | Scroll transcript (works while docks are open) |
| `End` *(scrolled up)* | Back to the newest line |
| `Ctrl+F` or click `… (+N lines)` | Show all of a row: the selected one, or the lowest one in view that leaves something out. `↑`/`↓`, `PgUp`/`PgDn` and `Home`/`End` scroll, `←`/`→` go to the other rows, `Esc` goes back |
| `Shift+↑` / `Shift+↓` | Select a row: a tool call, a thought or a group. `Enter` shows all of it, `Esc` ends the selection |
| `y` / `1`, `s` / `2` | Approval dialog: allow once, allow for this session |
| `a` / `3`, then `Enter` | Approval dialog: always allow in this project. The row shows the rule that is saved |
| `n` / `4` | Approval dialog: say no and tell Proteus what to do instead (`Enter` alone just says no) |
| `Esc` | Approval dialog: say no |
| `v` | Approval dialog: show everything that is being approved, with `↑↓`, `PgUp`/`PgDn` and `End` to scroll; `Esc` goes back |
| `Esc` | Close a dock or dialog. During a turn: take the waiting messages back, or stop the turn if there are none. It also ends the command of a plugin, which runs next to everything else, and [hooks](MCP_AND_HOOKS.md#what-hooks-get-and-answer) |
| `Ctrl+C` | Close a dock or dialog, or stop the turn. Otherwise clear the composer: `↑` brings the text back. Press it twice within 2 seconds to leave |

In tmux and in the console built into Windows, `Shift+Enter` arrives as `Enter`. Use `Ctrl+J` there.

Inside the forms of MCP servers, `Tab`/`↓` and `Shift+Tab`/`↑` move between the fields, and `Enter` goes to the next one. `Enter` on the last field and `Ctrl+S` accept the form. If a part of it hasn't been on the screen yet, they show that part first. `PgUp`/`PgDn` and the mouse wheel move in a text that is longer than the screen. `Ctrl+D` declines, and `Esc` cancels. Optional fields that you leave empty aren't sent.

### Slash Commands

`Enter` runs the command that you typed, also while suggestions are shown. A mistyped command isn't sent: it stays in the composer, with the closest command as a hint. A text that can't be a command, such as a path, is sent as a prompt, and so is one that starts with a space.

| Command | Action |
|---|---|
| `/model [id]` | Switch active LLM model (fetches provider `/models`), also for [new sessions](CONFIGURATION.md#which-model-a-session-gets) |
| `/provider [name]` | Switch LLM provider, also to one from `config.json`, and also for new sessions. Without a name, a picker shows for each one where its key comes from, or that it has none |
| `/effort [level]` | Set reasoning effort (`default`, `off`, `minimal`, `low`, `medium`, `high`, `xhigh`, `max`); without a level, a picker shows those that the model has. Also for new sessions |
| `/mode [mode]` | Switch approval mode (`auto`, `ask`, `yolo`) |
| `/permissions [remove <number>\|old\|all]` | List saved approvals and remove them |
| `/copy [n]` | Copy the last answer, or only its `n`-th code block |
| `/paste` | Paste an image (or text) from the OS clipboard |
| `/image <path\|clear>` | Attach a local image file (PNG/JPEG/WebP/GIF) or clear pending attachments |
| `/tasks` *(alias `/bg`)* | Inspect background agents, shells & watchers |
| `/on-fail <bg_id> <prompt>` | Auto-run prompt when a background task fails (`only_on_failure: true`) |
| `/on-change <path> [glob] <prompt>` | Auto-run prompt when file(s) change |
| `/every <interval> <prompt>` | Auto-run prompt on recurring interval (`30s`, `5m`, `1h`) |
| `/triggers [pause\|resume\|clear]` | List, pause, resume, or clear autonomous watcher triggers (`Esc` also pauses) |
| `/steps` | Toggle or clear the above-the-prompt live step checklist |
| `/compact [focus]` | Make room: the model summarizes all but the last messages and goes on with the summary (fires `PreCompact` hooks, which can also refuse it). You see how much it saved. `Esc` cancels it. If it fails or is cancelled, the conversation stays as it was |
| `/verify` | Run discovered `verify.ts`/`verify.js` pipeline on demand without spending an LLM turn |
| `/dry-run [on\|off\|diff\|apply\|discard\|save <path>]` | Toggle dry-run overlay mode, inspect staged unified diffs in an inline review dock (`review` aliases `diff`), atomically apply (with `FileStamp` drift check), save a `.patch` file inside the workspace, or discard |
| `/sessions` | Choose a [saved session](#saved-sessions) to go on with |
| `/new` | Start a new session |
| `/sidebar` | Toggle right context sidebar |
| `/expand` | 2-state toggle (`Ctrl+O`) between compact grouped exploration view and fully expanded tool/reasoning/error rows |
| `/skills` | List discovered skills across `/zip/`, user, and project |
| `/hooks` | List active JS/TS plugins and shell hooks |
| `/promoted` | List the micro-tools that `session.promoteTool()` has saved in [Code Mode](TOOLS_AND_SAFETY.md#code-mode-tool_search--code_exec), and where each one is kept |
| `/mcp` | Manage MCP servers and see why one doesn't start (`/mcp`, `/mcp status`, `/mcp auth <name>`, `/mcp reconnect`) |
| `/clear` | Clear the view. The conversation goes on, and the model still knows all of it; `/new` starts a fresh one |
| `/help` | Show all commands and keys in groups. `↑`/`↓`, `PgUp`/`PgDn` and the mouse wheel scroll, `Esc` closes it. It also works during a turn, and makes room if Proteus has a question |
| `/exit` | Exit Proteus cleanly |
