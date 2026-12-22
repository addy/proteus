# Tools, Code Mode & Safety

## Built-In Tools

All file and search tools are implemented in pure C++ with zero external dependencies on `rg`, `fd`, `sed`, or `jq`.

| Tool | Purpose |
|---|---|
| `read` | Line-ranged reads (`offset`/`limit`), lexical declaration index (`outline: true`), declaration extraction (`symbol: "Name"`), and `/zip/` access |
| `write` | Creates or overwrites a file, with parent directory creation. An existing file keeps its line endings and byte order mark |
| `edit` | Exact-target replacement or atomic `edits[]` batch (supporting per-hunk `replace_all` and exact duplicate line-number diagnostics) returning a compact line-count summary to the LLM while preserving full unified diffs for the TUI. Lines that aren't edited keep their line endings |
| `glob` | Lists the files whose path matches a pattern. See [Searching](#searching) |
| `grep` | Literal (`memmem()`) and regex (`libregexp`) search in text files. See [Searching](#searching) |
| `shell` | Runs a non-interactive command with a configurable shell (`config.json` `"shell"` / `PROTEUS_SHELL` / `--shell`). By default that's `/bin/bash` on POSIX, and on Windows [`gash`](CONFIGURATION.md#recommended-on-windows-gash) if it's installed, otherwise `powershell.exe`. A command that isn't done after 120 seconds [goes on in the background](#background-work--reactive-watchers), and with `background: true` it starts there. `shell_status`, `shell_output` and `shell_kill` are for such tasks |
| `web_fetch` | HTTPS GET via embedded `mbedTLS` with readable text extraction and byte cap |
| `update_steps` | Updates the live step checklist strip displayed above the TUI prompt (`Ctrl+G`) |
| `subagent` | Spawns an isolated in-process child agent loop (supports `background: true` and optional git `worktree: true`) |
| `watch` | Creates local reactive watchers (`output`, `exit`, `file`, `timer`) |
| `bg_list`, `bg_inspect`, `bg_wait`, `bg_cancel` | Inspect, synchronize on, or cancel background shells, async subagents, and watchers |
| `tool_search` | Searches built-in, plugin, and MCP tools and returns compact TypeScript declarations |
| `code_exec` | Runs JavaScript/TypeScript inside an ephemeral QuickJS-NG sandbox |

## Reading

- **Long lines:** `read` shows the first 2,000 characters of a line and says how many are missing. If a line has more than 500 characters, `grep` shows 300 of them, those around the match, and says how long the line is.
- **Large files:** one `read` shows up to 400 lines (with `limit` up to 2,000) and at most 48 KiB. It loads a file over 8 MiB part by part and stops after the lines it was asked for, so it can't tell how many lines there are. If it hasn't come to these lines after 10 seconds, it gives up and says so. `outline` and `symbol` need the whole file and work up to 64 MiB.
- **Regular files only:** `read`, `edit` and `write` refuse folders, named pipes and devices.
- **Size of a result:** the model gets at most 64 KiB from one tool call: the start and the end, lines in between that look like errors, and the name of a file in which the session keeps the full text. `web_fetch` has its own limit, `max_bytes` (at most 128 KiB). A `code_exec` script gets the full result of plugin and MCP tools.
- **Images:** those from MCP servers are saved, and [shown to models that can see them](MCP_AND_HOOKS.md#what-a-server-returns).

## Searching

`glob` and `grep` print paths relative to the workspace, or absolute ones outside of it, so that the next call can use them. A `path` that doesn't exist is an error. The last lines of the answer say what was left out, and why.

- **Text and regexes** (`grep`): the pattern is plain text, or a regex if `regex` is true. Plain text can go over several lines, also in files with Windows line endings. Regexes have JavaScript's syntax and apply to one line at a time, and so does plain text with `ignore_case`. Some habits from `grep` work, too: `[[:alpha:]]`, `\<word\>`, a leading `(?i)` and needless backslashes. An escape without a meaning is an error. If nothing is found, the answer points out plain text that looks like a regex, and a regex that would have to go over several lines, such as `a[\s\S]*b`.
- **Slow regexes** (`grep`): some regexes, such as `(a+)+$`, need years for some lines. After 2 seconds, or if it would need more than 256 MiB of memory, `grep` skips such a line, searches the rest, and names the lines it skipped. The next ones get only 0.1 seconds each.
- **Around a match** (`grep`): a match is shown as `src/a.cpp:12: text`. With `context`, up to 20 lines before and after it are shown as `src/a.cpp-13- text`, with `--` between groups. `files_only` gives only the names of the files.
- **Patterns:** `*` and `?` stay inside one folder, `**` goes through all folders below. `{ts,tsx}` means one or the other, and `[tj]s` one of these characters; `[slug]` also stands for a folder with that name. If more files further down would fit, or only folders do, `glob` says so and names a pattern that finds them. The `glob` filter of `grep` fits file names or, if it has a slash, paths; a `!` in front leaves those files out. On Windows and macOS, patterns ignore case. [Permission rules](#approvals-permissions--safety) know only `**`, `*` and `?`.
- **Ignored:** what git ignores, and folders that rarely hold sources, such as `node_modules` and `dist`. All `.gitignore` files count, from the top of the repository down to the file, also with `!` rules. Without a repository, they count from the workspace down. What git tracks is never left out. The answer has the number of ignored files and folders, and the most common names. An ignored folder is searched if it is named as `path`. `.git` is left out without a word.
- **Large and binary files** (`grep`): files over 4 MiB, files with a null byte in the first 4 KiB, and names such as `photo.png`. A file that is named as `path` can have any size.
- **Symbolic links:** `grep` doesn't follow them. `glob` lists links to files, but doesn't enter links to folders. Junctions on Windows count as links.
- **Secret files** (`grep`): see [Safety controls](#safety-controls).
- **Stopped early:** one search looks at up to 200,000 files and takes up to 10 seconds. In the home folder it is 2,000 files and three levels of folders. `glob` lists up to 500 files, `grep` shows up to `max_results` matches or file names (100 by default, at most 500) and about 48 KiB. `Esc` ends a search with the matches found so far.

## How Programs Are Started

Shells, MCP servers, hooks, git, and syntax checks are all started by the same rules:

- **Finding a program:** A plain name such as `node` is searched for in the folders on `PATH`. Only full paths count there. Entries such as `.` or `node_modules\.bin` are left out, because they mean a different folder in every project. A name with a slash is a path and is used as it is. If nothing is found, the error lists the folders that were searched.
- **On Windows**, `npx` also finds `npx.cmd`: the extensions `.com`, `.exe`, `.bat`, and `.cmd` are tried in the order of `PATHEXT`. `cmd` and `powershell` always come from the Windows folder.
- **Arguments** arrive exactly as given, on every system. `.bat` and `.cmd` files run through `cmd.exe`, which can't take an argument with a line break, so that is an error.
- **Environment:** Programs get the variables that Proteus was started with, unchanged, but without [API keys](#approvals-permissions--safety). `${NAME}` in `mcp.json` stands for the unchanged value, too.
- **Folder:** If the `cwd` of a command doesn't exist, the command doesn't run.
- **Stopping:** When a command is cancelled, everything it has started ends with it, and the model gets what it has printed so far. That also goes for background tasks (`shell_kill`, `bg_cancel`) and for MCP servers. On Linux and macOS, programs are asked to end first and have up to 2 seconds for that. Out of reach are programs that have detached themselves with `setsid`. On Linux, programs that a foreground command has started with `&` or `nohup` go on, too, unless a signal ends the terminal interface or `proteus watch`.
- **Leaving Proteus** ends the background tasks, subagents and MCP servers that still run, and waits at most about a second for them. What a finished command has left running, such as `server &`, goes on. `shell_status` tells whether a background task has left something running, and `shell_kill` stops that, too.

## Edit Integrity & Harness Feedback

- **Parallel tool batching:** Up to **8 consecutive pre-allowed read-only or sandboxed calls (`read`, `glob`, `grep`, `web_fetch`, `tool_search`, read-only `shell`, and pre-allowed `code_exec`)** execute concurrently with pre/post `FileStamp` tear detection on reads while preserving output order (enabled whenever no `PreToolUse`/`PostToolUse` tool hooks are registered).
- **Interrupted tools:** Each result is saved as soon as its tool ends. If you press `Esc`, or Proteus is stopped while tools run, the finished results are kept, and the model is told which calls didn't run or may have run only partly. The session can go on from there.
- **Complete writes:** `write`, `edit` and applying a dry run put the new content into a temporary file in the same folder, which then takes the file's place. If the content can't be written completely, for example because the disk is full, the tool returns an error and the file is as it was before. If only the last step isn't possible, because the folder isn't writable or another program has the file open, the file is overwritten in place, and its old content is put back if that fails. A symbolic link stays a link: the file behind it is changed. On Windows, only the system itself can follow a link with `..` in it, so the file behind it is always overwritten in place, and `write` doesn't create it.
- **Line endings:** `edit` changes only the lines it is asked to change, also in files that mix LF and CRLF. New lines get the file's most common ending. `write` gives an existing file its old line endings and UTF-8 byte order mark back and says so, unless the new content contains CRLF itself.
- **Write-before-read guard:** `write` refuses to overwrite a non-empty existing file unless the model has read its current contents (and requires re-reading after `/compact` or external modifications). An edit doesn't count as reading, and neither does a line that `read` shortened.
- **Repeated-read dedup & stale-read diff notes:** Re-reading an unchanged line range returns a concise dedup notice (requesting twice in a row returns full content). After an edit, `read` shows the file again. `ReadLedger` stores in-memory `miniz`-compressed rolling snapshots for fully read text files (up to 512 KiB/file, 4 MiB total compressed with LRU eviction, cleared on `/compact`). External changes inject a compact, anti-spoofing-sanitized unified diff via shared `build_unified_diff()` (falling back to a strict re-read-before-edit warning for truncated, oversized, binary, deleted, line-ending-only, or evicted/partial-read files).
- **Parse-only post-edit syntax checks:** After `edit` or `write`, Proteus checks JSON (built in; `tsconfig*.json`, `jsconfig*.json` and files in `.vscode` may have comments and trailing commas), Python (`ast.parse` in Python's isolated mode), shell (`bash -n`), JavaScript (`node --check`), Go (`gofmt -e`), and C/C++ (`clang -fsyntax-only` with the flags from `compile_commands.json`). Notes are emitted **only on failure or when clearing a prior failure**. A check is skipped if its program isn't installed, doesn't work, or needs more than 4 seconds. Files in folders of the project such as `build`, `vendor`, `third_party` and `node_modules` aren't checked. On Windows, Python is the first of `python3`, `python`, and `py -3` that works, and `bash` is the one of Git for Windows.
- **Output cleaning:** Shell output strips ANSI/CSI/OSC sequences, resolves `\r` redraws, and collapses 3+ identical lines and runs of 3+ verbose compiler command echo lines.
- **Saved output:** If more than 14 KiB are left, the model gets the beginning, the end, and error, warning, and test lines, with the path of a log file that has the whole output, collapsed lines included. `read` and `grep` open that file without a question, in `proteus serve-mcp` too. The files are private to the session and are deleted when it ends. Output over 16 MB is saved exactly as it was printed, up to 1 GB.
- **Folding:** On Gemini and Chat Completions APIs, folding shortens old results in later requests: opportunistically when the prompt cache is already cold (after idle TTL or an observed cache miss), and with high warm thresholds on 1M-window Gemini models so warm prefix caches are not prematurely busted; folded `read` results clear their in-context `ReadLedger` ranges so subsequent re-reads are never falsely deduplicated. Claude and OpenAI's Responses API always get old results in full, because they can't use their earlier reasoning if something before it has changed. There, compaction makes room.
- **Text that isn't UTF-8:** Tool results, prompts, hook output, instruction files, and MCP results always reach the model as valid UTF-8. Each byte that isn't UTF-8 is shown as `�`, and text that starts with a UTF-16 byte order mark is converted. When `read` had to replace bytes, its result says so: the file still has the original bytes, and `edit` keeps them as long as neither the target nor the replacement contains `�`.
- **Anti-spoofing tags:** Harness notes and `AGENTS.md` injections use a random per-session nonce (`<proteus-note TAG>`), which stays the same when you resume the session; matching tags inside the output of files, commands, MCP servers and plugins are stripped. If a model gets the conversation as one text to summarize it, each message starts with a line that has a new code. So no file and no server can add a message that looks like yours.
- Pass `--no-feedback` to disable syntax checks, read ledger notes, and result folding (overwrite protection stays active).

## Background Work & Reactive Watchers

Proteus unifies background shells, async subagents, and watchers under a single tracker (`BgTracker`), surfaced in the TUI tray below the prompt (`Ctrl+T` / `/tasks`). Successfully completed items auto-clear from the tray, status bar, and sidebar while remaining queryable via `bg_list` / `bg_inspect`; failed, timed-out, or cancelled items stay visible until dismissed:

- **Background shells:** `shell(background=true)` returns a task handle immediately and pushes a completion notification automatically. The task runs until its shell has ended and nothing that it has started can print any more. `shell_output` gives the end of its output. If that isn't all, it names a file that has all of it, up to 1 GB.
- **Slow commands:** A command that isn't done after 120 seconds isn't stopped. It goes on as such a task, and the model gets the ID and the output so far. The model can choose another limit with `timeout`, and [`shell_timeout_ms`](CONFIGURATION.md) changes the default. You aren't asked again, because it is still the command that you have allowed. A command is stopped at its limit instead if a script runs it (`code_exec`, `verify.ts`), if it runs in a subagent's worktree that is removed afterwards, or if the subagent or MCP client that asked for it couldn't look after it. That takes `shell_output`, `shell_kill`, and `bg_wait` or `shell_status`, and no rule that refuses them. The answer is then an error with the output so far.
- **`--print` and `proteus watch`** end by themselves: after the model's answer, or after the last automatic turn. Proteus then stops what still runs in the background. The model is told so and can wait with `bg_wait`. If a command or a subagent is stopped, a warning on stderr names it.
- **Tools of a subagent:** With `allowed_tools`, a subagent has only these tools. That also goes for its scripts and promoted tools, and a subagent that it starts can't get any others. The project's [verification script](#declarative-verification-pipelines-verifyts) can still use all tools.
- **Async subagents:** `subagent(background=true)` runs a child `AgentLoop` on a worker thread with its own child `session_id` in SQLite. Pass `worktree: true` to isolate edits inside a temporary git worktree (removed after completion unless `keep_worktree: true`). When `Esc` stops the turn, it goes on, and what it asks you stays open.
- **Watchers (`watch`):**
  - `output` — regex/substring match on a background shell or subagent output stream, with the same regexes as `grep`. A line counts when it is complete, or when nothing more has come for half a second, so that a question such as `Continue? [y/N]` is noticed while the command waits for the answer. A watcher whose regex takes too long ends, and the model is told.
  - `exit` — fires when a tracked task ID or OS PID exits. Watching a PID never affects the process. On Windows, Proteus holds a handle to it while watching, so another process that gets the same PID later isn't mistaken for it.
  - `file` — watches a file, or all files below a directory, for create/modify/delete changes. The optional pattern works like the `glob` filter of [`grep`](#searching). What git ignores isn't watched, and neither is what a symbolic link to a folder leads to. An ignored folder is watched if it is named as the target. A change is another size or modification time, so two saves within the same second are noticed as well. One look takes in up to 200,000 files and up to 10 seconds, and the other watchers wait until it is over. If there are more files, the watcher says so and names the last one that it covers. After each look it rests at least 20 times as long as the look took, so it uses at most about 5% of one processor core.
  - `timer` — one-shot or repeating interval timer (`delay_ms`, `interval_ms`, `max_triggers`).
- **Autonomous watcher-to-turn triggers (`on_trigger: "turn"`):**
  - Optional fields: `prompt` (template supporting `{{event}}`, `{{target}}`, `{{summary}}`, `{{match}}`, `{{exit_code}}`, `{{count}}`), `only_on_failure` (exit watchers only fire when `exit_code != 0` or failed/timed out), `max_auto_turns` (default `5`, clamped `1..50`), and `cooldown_ms` (default `5000`, min `250`, coalesces bursts into a single follow-up auto-turn with suppressed count).
  - **Permission gating (`watch:auto_turn`):** Passive `on_trigger: "notify"` stays allowed by default, while `on_trigger: "turn"` routes through `watch:auto_turn` (`Ask` in `auto` and `ask` modes, fail-closed in headless/non-interactive mode unless `--yolo` or pre-approved rules). Locked Apparatus `disabled_tools: ["watch"]` or `Deny` rules on `"watch"` also block `watch:auto_turn`, `/on-fail`, `/on-change`, `/every`, and `proteus watch`.
  - **Injection fencing & hook veto:** Prompt templates are rendered in a single pass so untrusted event data cannot expand nested placeholders. Untrusted fields pass through `strip_spoofed_tags(..., session_tag)` and `<proteus-event` / `</proteus-event` redaction and are fenced in `<proteus-event ... trust="untrusted-external-output">` blocks. `BackgroundEvent` hooks run before queuing/execution and can veto (`deny`, without consuming `max_auto_turns` budget) or rewrite prompts (`updated_input`).
  - **Self-trigger prevention:** `FileChange` watchers are paused for the duration of their triggered auto-turn (`set_watcher_paused`) and atomically re-baselined and unpaused (`rebaseline_file_watcher`) when the turn finishes, errors, or cancels so edits made during turns longer than `cooldown_ms` cannot self-trigger.
  - **CLI & TUI surfaces:** See [`proteus watch`](CLI_AND_TUI.md#watch-flags) for foreground daemonless loops and `/on-fail`, `/on-change`, `/every`, `/triggers` (`Esc` kill-switch pauses auto-turns) for interactive control.

All completion and watcher events push notifications reactively — no `sleep` polling loops needed. Waiting for an ID that doesn't exist (`bg_wait`) is an error.

## Code Mode (`tool_search` + `code_exec`)

Instead of injecting every MCP tool schema into the LLM prompt, Proteus exposes `tool_search` (compact TypeScript call signatures) and `code_exec` (executes TypeScript/JavaScript inside a fresh ephemeral **QuickJS-NG** sandbox per call):

- **TypeScript type stripping:** Built-in newline-preserving stripper handles interfaces, type aliases, parameter/return/catch annotations, generics, and `as` casts so line numbers stay accurate.
- **Hard isolation:** Fresh `JSRuntime` per call with no `os`/`std`/filesystem/network globals, 64 MiB memory cap, and 1 MiB stack cap. A script that calls itself too deeply gets a `RangeError`.
- **Time limit:** A script may take 30 seconds, or `timeout_ms`, but at most 120 seconds. At the limit it ends, together with the calls that it waits for. The time in which it only waits for MCP servers doesn't count, because [they have limits of their own](MCP_AND_HOOKS.md#how-long-a-call-may-take). Only the first second of each call does. If something else runs next to such a call, for example a shell command in the same `Promise.all`, the time goes on. The same holds for promoted micro-tools, which may take 30 seconds. **Esc** ends scripts and their calls at once.
- **`tool_search`:** Finds tools by words from their names and descriptions and shows the best matches first, 15 at a time (`max_results`). For each tool it shows the parameters in TypeScript, with the values they allow, `| null` and a short description, and says what the tool does. If an MCP server describes what a tool returns (`outputSchema`), it shows that type, too. Tools that have been declared earlier in the session are only named, so the same search shows the next ones. The last line says how many more there are. Tools that have only some of the words are listed when hardly any tool has all of them. `verbose: true` shows descriptions in full, and tools that have been declared before.
- **Concurrent `Promise.all`:** Independent `tools.*` and `mcp.*` calls inside `Promise.all(...)` execute concurrently on an 8-worker pool backed by QuickJS Promises, while interactive permission prompts serialize cleanly with rule re-evaluation.
- **Bindings:** `await tools.<name>(args)`, `await mcp.<server>.<tool>(args)`, `await mcp.readResource(...)`, SQLite-backed `session.state.{get,set,del,keys}`, read-only `await session.query(sql, params?, limits?)`, `session.querySchema()`, and promoted micro-tool APIs `await session.promoteTool(spec)`, `await session.listPromotedTools()`, and `await session.deletePromotedTool(name, scope?)`.
- **Promoted Micro-Tools (`session.promoteTool`):** Validates name regex (`^[a-z][a-z0-9_]{1,48}$`, blocking built-in/plugin/prototype collisions), JSON Schema (`"type": "object"`), and TS/JS syntax (compile-only QuickJS check) before persisting to SQLite `session_kv` (`session`), `./.proteus/tools/<name>.ts` (`project`, in a [project you trust](#project-trust)), or `~/.proteus/tools/<name>.ts` (`user`) with JSON frontmatter and SHA-256 integrity digests. Promotions require `tool:promote` permission approval, respect Apparatus `lock_overlay`/`read_only` and symlink rejection, enforce a nested recursion cap (`max = 3`), log `tool_audit` rows with `source_sha256` and `parent_call_id`, and are surfaced in `tool_search`, `/promoted`, and `proteus --info`. A tool promoted with `expose: "direct"` is called through `code_exec` at first. From the next compaction or session on, it is in the list of tools.
- **Virtual SQL (`session.query`):** Runs a single read-only `SELECT`/`WITH` query against a fresh ephemeral `:memory:` SQLite database populated lazily with `tool_audit`, `messages`, `session_kv`, `repo_files`, and `repo_symbols` (bounded row/byte/deadline limits; `oauth_tokens`, `permission_rules`, other sessions, `.git`, `.ssh`, `.aws`, `.env*`, and files that git ignores are excluded).
- **Full governance:** Every nested `tools.*` / `mcp.*` call, including `mcp.readResource(...)`, passes through `PreToolUse` hooks, `PermissionEngine`, and SQLite `tool_audit` (linked via `parent_call_id`).

## Approvals, Permissions & Safety

Select a mode via `--mode <auto|ask|yolo>`, `--yolo`, or `/mode`:

| Mode | Behavior |
|---|---|
| `auto` *(default)* | Allows `read`, `glob` and `grep` inside the workspace, except for secret files, and [shell commands that only read](#safety-controls); prompts on edits/writes, mutating commands, `code_exec`, and MCP calls |
| `ask` | Prompts before every shell command, write/edit, `code_exec`, and MCP call |
| `yolo` | Auto-approves `Ask` rules. `Deny` rules, deny hooks and [deletes that go too far](#safety-controls) are still blocked |

### Safety Controls

- **Rule evaluation order:** `deny` → `allow` → `ask` (TUI inline dock; fail-closed in headless mode unless pre-approved or `--yolo`). A question can be answered *once*, *for this session*, *always in this project*, or *no* (with optional feedback text to the model, which reads `Denied by user: <text>`).
- **Refused calls in `--print`, `watch` and `--chat`:** For every refused call, stderr has a line with the tool and the reason, also if a `code_exec` script or a subagent made it. `watch` never asks, and `--print` and `--chat` ask only if stdin is a terminal. Otherwise, a call that needs an answer is refused:

  ```
  [tool <- shell] refused: Tool requires interactive approval (pass --yolo or add an allow rule)
  ```

- **Saved approvals:** *For this session* and *always* save exactly the rule that the question shows, and only for this project. Linked git worktrees of a repository count as one project.

  | Question about | What the rule covers |
  |---|---|
  | Shell command | The words that identify it, such as `git add …` or `npm test …`, compared word by word. Every part of a chain needs a rule or must only read, and must run inside the workspace. Commands that could do anything (`rm`, `curl`, `python -c`, `docker run`, redirections to files) and chains with `pushd` are saved word for word |
  | `write`, `edit` | Files in the workspace, except secret files and everything in a `.git` folder, because `git` runs programs that its own files name |
  | A secret file, one in `.git`, or one outside the workspace | That file; for `glob` and `grep`, that folder |
  | MCP | One tool of one server, or the resources of one server |
  | `web_fetch` | One scheme, host and port |
  | `code_exec`, `subagent`, plugin tools | That tool |

  `/permissions` lists and removes saved approvals, in the TUI and in `--chat`. Approvals saved by version 0.7.1 or earlier covered more than the question said, so they no longer apply. They stay in the list as old and inactive until you remove them.
- **Read-only shell commands:** In `auto` mode a shell command runs without a question only if Proteus understands every part of it.
  - It splits the command the way the active shell does (`bash`, `gash`, `zsh`, `sh`, `powershell` or `pwsh`). Every program must be on a list, with only flags that are known to be harmless. In PowerShell the list includes read cmdlets such as `Get-ChildItem`, `Get-Content`, `Select-String` and `Select-Object`, and their aliases.
  - `;`, `|`, `||`, `&&`, `2>&1` and redirections to the null device are understood, and so is `cd` in front of another command. If it isn't certain where a `cd` ends up, `git` asks after it.
  - These always ask: comments, more than one line, variables, substitutions, blocks, redirections to files, unknown programs or flags, programs that start other programs or use the network, and the shells `cmd`, `nu` and `fish`.
  - A command that names a secret file asks (`.env*`, `.ssh`, `.aws`, private keys and similar), also when it names a link to one, and so does a wildcard that could stand for one. Looking whether there is one doesn't: `test -f .env`, `find . -name '.env*'`.
  - Proteus's own folder (`~/.proteus`, `$XDG_CONFIG_HOME/proteus`, or `%APPDATA%\proteus` on Windows) holds your keys and conversations. A command that names the folder or one of these files asks. One that names a folder in it, such as `skills`, doesn't.
  - `git` asks in a folder that has a repository of its own.
  - The read-only Apparatus lock and `--dry-run` use the same check.
- **Deletes that go too far:** A recursive delete of `/`, a drive, the home folder, the workspace or a folder above either is refused in every mode, including `yolo`, and whatever rules allow. Proteus recognizes `rm -r`, `find -delete`, `Remove-Item -Recurse` and its aliases, `rd /s` and `del /s`, also with `~`, `$HOME`, `$(pwd)` or `*`, and inside nested shells. It is a net for mistakes, not a sandbox.
  - A filter helps only if it names what to delete. `find ~ ! -name keep -delete` is refused, because it deletes everything but one name. In the workspace itself, leaving something out asks like other deletes: `Remove-Item * -Recurse -Exclude .git`.
  - A delete is checked in every folder it could run in. `cd build; rm -rf *` is refused if there is no folder `build`, because the delete would still run. `cd build && rm -rf *` and `cd build || exit 1` in front of it are fine. So is `cd build -ErrorAction Stop; ...` in Windows PowerShell, which has no `&&`.
  - A variable without a value counts as empty: `rm -rf "$OUT"/*` is refused if nothing sets `OUT`. Every command starts in a new shell, so it has to be set in the same command.
  - A here-document is read as commands too, because a shell may run it. Two kinds are left alone: text that `cat` or `tee` writes, unless something else in the same command may run it, and messages for `git` or `gh`.
- **Commands that you type:** A line that starts with `!` in the TUI runs without a question, because you typed it. So `ask` rules and hooks that want a confirmation don't stop it. Whatever refuses a command still does: the check for deletes that go too far, `deny` rules, `PreToolUse` hooks that deny, the read-only lock, `--no-tools` and a disabled `shell` tool. The model doesn't hear of a command that was refused. The sandbox, dry run, the output limits and `tool_audit` apply as for commands of the model.
- **File tools and paths:** `read`, `write`, `edit`, `glob` and `grep` follow links and `..` before any rule is checked, and ignore case on Windows and macOS. The prompt shows where a path really leads.
  - Reading, listing and searching outside the workspace asks. Folders where Proteus saves long command output for the session don't.
  - One list of secret files applies to all five tools: `.env*`, `.ssh`, `.aws`, `.gnupg`, `.kube`, `.docker`, `.netrc`, `.npmrc`, `.pypirc`, `.git-credentials`, `id_*` keys, `*.key`, `*.pem` and other key stores, and Proteus's own `config.json`, `mcp.json`, `trust.json` and `state.db`, in a project's `.proteus/` and in your own folder, wherever that is. Naming such a file asks.
  - `grep` over a folder passes over secret files and lists the ones it left out, in every mode. With a `glob` filter, it lists only the files that fit. In `proteus serve-mcp`, all five tools refuse secret files, and searches don't mention them.
- **Approval dialog:** Shows the call, the exact rule that *for this session* and *always* would save, and how many lines don't fit; `v` opens all of it. If you are typing when it appears, your letters go on into the draft until you pause for 0.7 s. `a` only selects the *always* row, and `Enter` confirms it. Control codes and Unicode direction and zero-width characters are escaped, and diffs are colored.
- **Child environment scrubbing:** Shell commands and stdio MCP servers automatically strip LLM provider API keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `COPILOT_GITHUB_TOKEN`, `AWS_BEARER_TOKEN_BEDROCK`, etc.). Set `PROTEUS_PASS_KEYS=VAR1,VAR2` to explicitly forward specific variables, or declare per-server `env` in `mcp.json`.
- **Opt-in OS sandbox (`--sandbox`):** Invokes Cosmopolitan `pledge`/`unveil` on Linux (Landlock/seccomp) and OpenBSD. On Windows and macOS, Proteus enforces the permission engine + QuickJS sandbox and indicates rules-only mode.

### Project Trust

A project's `.proteus/` folder can run commands, start servers, and change where requests go, so Proteus uses it only after you trust the project. Until then it leaves out the folder's hooks, plugins, MCP servers, `config.json`, verify script, saved tools, system prompt, certificates, and theme. Skills and `AGENTS.md` are only text and still load.

The TUI and `--chat` [ask you](CLI_AND_TUI.md#trusting-a-project). Everything else continues without the folder, unless you pass `--trust-project` or have run `proteus trust`. `--yolo` doesn't count as trust.

- **What is saved:** `trust.json` in the user folder holds your answer with the project's path and a SHA-256 hash of each file that counts. If one of these files changes, Proteus asks again and shows what changed.
- **Which files count:** every file in `.proteus/`, except a `.git` folder, Proteus's own database with its empty lock files, and text that it never runs: skills, and Markdown files outside `prompts/`. Once a script or settings file in the folder names such a Markdown file, that file counts too. Once one names a skill, the whole skill counts. If one uses `skills/` without naming a skill, as in `skills/*/run.sh`, all skills count.
- **What isn't covered:** files outside `.proteus/`. If a hook starts `scripts/check.sh`, Proteus doesn't notice when that script changes. It notices a changed file inside `.proteus/` at the next start: until then it uses its own copy of hooks, plugins, tools, and settings, but a script that a hook starts runs as it is on disk.
- **Worktrees:** linked git worktrees of one repository share an answer while their files are the same. A separate clone is a project of its own.
- **Your own files:** Proteus never asks about `~/.proteus/`, files that you pass with `--hooks-config`, `--mcp-config` or `--verify-script`, or anything packed into the program.
- **Saved tools:** a tool that `session.promoteTool` saves in the project changes the folder, so the next start asks again.
- **Very large folders:** beyond 10,000 entries, 16 levels, or 128 MiB, an answer counts for one run and isn't saved.

### Apparatus Policy Locks

When an APE binary contains `/zip/apparatus.json` and/or `/zip/policy.json` (minted with `proteus pack`), those settings are loaded strictly from `/zip/` before CLI flags or SQLite rules are applied:

- **Locked `Deny` / `Ask` rules:** Take precedence over persistent SQLite `Allow` rules, session approvals, and `yolo` mode. A locked `Ask` comes back every time; its answer can't be saved.
- **Shell patterns and chained commands:** Policies are stricter here than in version 0.7.1. A `deny` or `ask` pattern applies when the whole command or any part of it matches, also inside substitutions, blocks and nested shells, and `*` in it matches across slashes. It can't see into a script file or a command that is encoded, such as `powershell -EncodedCommand`. An `allow` pattern with `*` or `?` has to match every part of a chain, except parts that only read. An `allow` target without wildcards still stands for exactly that command.
- **`lock_yolo` / `lock_mode`:** Reject `--yolo`, `--mode yolo`, and `/mode` downgrades in CLI, `--chat`, and TUI with a warning/error while preserving the locked mode. Stricter mode changes (e.g. `auto` → `ask`) remain allowed.
- **`read_only`:** Unconditionally blocks `write`, `edit`, and any `shell` command failing `is_readonly_shell_command()` (even if `--yolo` is passed), and locks `yolo` off.
- **`disabled_tools`:** The model isn't offered these tools, and every call to one is denied. A session that began without this setting keeps its list of tools until it is compacted, so there only the calls are denied.
- **`lock_overlay`:** `"project"` ignores `./.proteus/` overrides (`config.json`, `mcp.json`, `hooks.json`, `hooks/*`, `prompts/system.md`, `skills/`) while keeping `~/.proteus/` and project `AGENTS.md` active, so Proteus doesn't ask about the folder; `"all"` ignores both `./.proteus/` and `~/.proteus/` overrides so only `/zip/` applies (SQLite `state.db` and CLI/env auth still work).

### Declarative Verification Pipelines (`verify.ts`)

When `--verify` / `--finish-gate` (or `--verify-script <path>`) is enabled and a turn modifies files, Proteus executes a programmable QuickJS-NG judge before completing the turn (or on demand via `/verify` in the TUI):

- **Resolution order:** explicit `--verify-script <path>` → `./.proteus/verify.{ts,js}` (in a [project you trust](#project-trust)) → `~/.proteus/verify.{ts,js}` → `/zip/verify.{ts,js}` → prose finish-gate fallback when no script is found.
- **Contract:** Export a default (sync or async) function receiving `ctx` (`sessionId`, `workspaceDir`, `modifiedFiles`, `finalText`, `attempt`, `maxAttempts`, `tools`, `mcp`, `session`) and returning `{ pass, summary?, issues?: [{ file?, line?, severity?, message }] }` (or shorthand `true`, `false`, `undefined`, or a non-empty reason string).
- **Security & governance:** Project/User scripts skip when locked via Apparatus `lock_overlay`, reject symlinks escaping their overlay root, don't run a project's script that is new or changed since Proteus started, and gate execution via `PermissionEngine` (`verify_script` request with sanitized source preview). Every nested `ctx.tools.*` / `ctx.mcp.*` call runs through `dispatch_tool_governed()`.
- **Bounded retries & anti-spoofing:** Retries up to `max_verify_retries` (default `2`, clamped `0..5`), strips spoofed `<proteus-note TAG>` tokens from summaries and issue messages, caps summaries at 4 KiB, wraps feedback in `<proteus-verify TAG>`, and cancels immediately via `Esc` / `Ctrl+C`. Script exceptions/timeouts warn and allow when `verify_fail_closed` is `false`, or block/retry when `true`.

### Deterministic Policy Replay & Dry-Run Mode (`--replay` & `--dry-run`)

- **Policy Replay (`--replay`, `--replay-cassette`, `--export-cassette`, `--fail-on-drift`):** Re-evaluates recorded `tool_audit` rows from SQLite or portable JSONL cassettes offline (zero LLM calls, zero side effects) against the current `HookEngine` `PreToolUse` hooks, locked `disabled_tools`, and `PermissionEngine` rules (including `build_builtin_permission_request`, `watch:auto_turn` base `watch` deny checks, `mcp:<srv>:<tool>`, `promoted:<name>`, `tool:promote`, `verify_script`, and `code_exec`). Emits sanitized text or JSONL reports (`replay_summary` line) and exits `1` under `--fail-on-drift` when any decision changed. If a rule or a hook asked about a call and still asks, nothing has changed, whether you said yes or no, or nobody was there to ask. An answer *for this session* or *always* covers the later calls of the recording, as it did then. If a [verification script](#declarative-verification-pipelines-verifyts) has changed since, the rule asks again, and that counts as a change. Hooks and `disabled_tools` don't matter for these scripts, because they aren't tools. Recordings of Proteus 0.8.0 and older don't show that a *no* with a comment came from you, so it counts as a change if the rule asks now.
- **Dry-Run Overlay (`--dry-run` / `/dry-run`):** Routes `write` and `edit` into a thread-safe in-memory `DryRunOverlay` (16 MiB total RAM cap, returning an explicit error when exceeded) while preserving each file's first-touch baseline content and `FileStamp`. Virtual `read` and `grep` reflect staged edits and newly created virtual files. Read-only shell commands execute normally; mutating shell commands, `mcp.*` calls and resource reads, disk-scoped `tool:promote` writes/deletions, and subagent `git worktree add` are skipped and logged. `apply_to_disk()` verifies every staged file's `FileStamp` (and non-existence of new files) before writing **any** file, aborting atomically on external drift. All terminal previews are sanitized with `sanitize_terminal_preview()`.
