# Configuration & Packaging

## 3-Layer Overlay Filesystem

Every runtime asset resolves across three layers, with higher layers overriding lower ones:

1. **Embedded `/zip/`** — Baked directly inside the running `proteus.com` binary.
2. **User global** — `%APPDATA%\proteus\` on Windows. On Linux and macOS, it is `~/.proteus/`, or `$XDG_CONFIG_HOME/proteus/` if that variable is set. These guides write `~/.proteus/` for all of them, and `proteus --info` shows the one that counts.
3. **Project local** — `./.proteus/` (searched upward from the current working directory to the git root). Except for its skills, it is used only after you [trust the project](TOOLS_AND_SAFETY.md#project-trust).

Outside a git repository, the upward search can end at your own `~/.proteus/`. Proteus never asks about it. Where it is also the user folder (the default on Linux and macOS), it loads once.

Assets resolved through the overlay:

- `config.json` (deep-merged across layers)
- `mcp.json` (merged by server name, but a project's entry [replaces yours](MCP_AND_HOOKS.md#mcp-configuration-mcpjson); `"disabled": true` turns off a lower-layer server)
- `prompts/system.md`
- `themes/default.json`
- `skills/<name>/SKILL.md` (merged by skill `name`; companion files stay accessible)
- `hooks/*.js`, `hooks/*.ts`, and `hooks.json`
- `certs/cacert.pem` (overridable via `SSL_CERT_FILE` or `--ca-bundle`, see [Proxies & Certificates](#proxies--certificates))

## Providers & Authentication

| `--provider` | Authentication | Wire Protocol |
|---|---|---|
| `copilot` | `proteus auth copilot`, `COPILOT_GITHUB_TOKEN`, or local Copilot auth | Auto (`responses` / `chat` / `anthropic`) via `proxy-ep` |
| `bedrock-mantle` | AWS SigV4 (`--aws-profile` / AWS CLI creds) or `AWS_BEARER_TOKEN_BEDROCK` | OpenAI Responses, or Anthropic Messages (`/anthropic/v1/messages`) for Claude |
| `anthropic` | `ANTHROPIC_API_KEY` | Anthropic Messages (`/v1/messages`) |
| `openai` | `OPENAI_API_KEY` | OpenAI Responses (`/v1/responses`); with another `base_url`, Chat Completions (`/v1/chat/completions`) |
| `openai-responses` | `OPENAI_API_KEY` | OpenAI Responses at every address, with the other settings of `openai` |
| `gemini` | `GEMINI_API_KEY` or `GOOGLE_API_KEY` | Google Gemini (`streamGenerateContent`) |
| a name of your own in [`config.json`](#top-level-fields) | `api_key` or `api_key_env` | OpenAI Chat Completions at its `base_url`, for example for a local model server; without one, OpenAI Responses at OpenAI's own address |

`--api-mode`, or `api_mode` in `config.json`, chooses the protocol instead: `chat`, `responses` or `anthropic`. The built-in `anthropic` and `gemini` have only their own. OpenAI's current models can use tools only with `responses`.

Built-in provider behaviors:

- **Prompt caching:** Sends Anthropic `cache_control` breakpoints and OpenAI Responses `prompt_cache_key`.
- **Busy providers:** Waits up to 10 minutes for a provider that is overloaded or whose rate limit is reached, and follows its `Retry-After`. After other errors and lost connections, it tries three more times. Once a part of a reply was shown, the request isn't sent again. See [Busy Providers](CLI_AND_TUI.md#busy-providers).
- **Servers that don't answer:** Proteus gives up connecting after 10 seconds, which includes the name lookup and all addresses of the server. If an address doesn't answer within a quarter of a second, Proteus tries the next one as well and takes the first that answers. `Esc` works all the time.
- **Copilot optimization:** On TUI startup, asynchronously pre-warms the short-lived Copilot session token (persisted in SQLite `provider:copilot:session_cache` even when using fallback local auth), fetches the limits, effort levels and protocols of the models from `/models`, and warms the keep-alive TLS connection. Without the TUI, that happens before the first prompt. Sends `X-Initiator: agent` for all follow-up tool turns, subagents, `/compact`, MCP sampling, and internal verification/recovery nudges. The request that carries a message of yours counts as yours, also in the middle of a turn.
- **Reasoning effort & replay:** `--effort <off|minimal|low|medium|high|xhigh|max>` (or `/effort` in the TUI) controls how much a model thinks; see [Models](#models). Claude, GPT and Gemini get their own replies back exactly as they sent them, including thinking that only they can read. If you switch models in the middle of a session, the new one gets the text and the tool calls, and the first one gets its thinking again when you switch back.
- **GitHub tokens:** As a provider's credentials, your Copilot login and other GitHub tokens go only to GitHub (`github.com`, `githubcopilot.com`, `ghe.com`, `github.ai`) or to a server that your own `config.json` sets for that provider. MCP servers have [rules of their own](MCP_AND_HOOKS.md#github-tokens). If a project's `config.json` names another host, Proteus keeps your setting or leaves the token out, and shows the host and what to add to your own config to allow it.
- **Parallel tool calls:** Requests `parallel_tool_calls: true` on OpenAI Chat and Responses providers.

## Models

| Provider | Default model |
|---|---|
| `openai` | `gpt-6.2-sol` |
| `anthropic` | `claude-opus-5-6` |
| `gemini` | `gemini-3.8-flash` |
| `bedrock-mantle` | `openai.gpt-6.3-astra` |
| `copilot` | `gpt-6.1-sol` |

`claude-opus-5-6` needs an organization that allows 30-day data retention. If yours doesn't, use `claude-sonnet-5-6`.

Proteus has a table of the current Claude, GPT and Gemini models, with their limits, effort levels and prices (`src/llm/model_facts.cpp`, which names the sources). It asks Copilot for the limits of its models, and Anthropic and Google for models that are newer than the table. A model that nobody describes gets cautious values. What you set in `config.json` or on the command line always wins.

- **Length of a conversation (`context_window`):** Many current models take a million tokens. But every request sends the whole conversation again, and some models cost more for long prompts, such as twice as much for GPT above 272,000 tokens. So a conversation counts as full at 235,000 tokens, or earlier if the price rises earlier (`claude-haiku-5-5`, `gemini-3.1-pro-preview`), and is compacted when 85% of that are used. Other Gemini models use their whole window. Set `context_window` for longer or shorter conversations. The status bar of the TUI shows how close the next compaction is.
- **Compaction (`auto_compact_percent`):** When a conversation is that full, or the provider says that it is too long, the model summarizes all but the last messages and goes on with the summary in their place. You see when this starts and how much it saved. The tokens that the summary took are part of the token count that you see. The summary itself isn't shown, because it can repeat secrets from the conversation. The older messages stay in the session, and the TUI still shows them after a restart. If the summary fails or you press `Esc`, the conversation stays as it was. `/compact` does the same at any time. Claude 4.6 and later summarize the conversation from the prompt cache, with [compaction on demand](https://platform.claude.com/docs/en/build-with-claude/compaction-on-demand). If a server doesn't offer that, or for any other model, Proteus sends a request of its own for the summary.
- **Output limit (`max_tokens`):** By default the most that the model can write, including its thinking. For OpenAI's models Proteus sends no limit, so their own applies. On Bedrock the limit is at most 32,768, because it counts against your quota. Unknown models of other makers get a lower one, mostly 16,384.
- **Effort:** A level that a model doesn't have becomes the next lower one. `off` becomes the lowest level for models that always think, such as `claude-opus-5-6` and `gpt-6.2-sol`. Only some Gemini models have `minimal`. Without a setting, the model's own default applies.

If a provider doesn't offer a model any more, the error message names the replacement that the provider recommends. `proteus models <provider>` lists the models that your key can use.

### Which Model a Session Gets

A session takes its provider, model and effort from the first of these that names one:

1. `--provider`, `--model` and `--effort`.
2. The session itself, if you [resume](CLI_AND_TUI.md#saved-sessions) it.
3. What you picked last with `/provider`, `/model` or `/effort`, in the TUI or in `--chat` at a terminal. `--print`, `watch` and a `--chat` that reads from a pipe leave this out, so a script never changes its model because of something you did in the TUI.
4. `config.json`.
5. If none of these names a provider: `openai` if it has a key, and otherwise the first provider that has one.

For the last step, what you have given Proteus itself comes first: a key or an `aws_profile` in `config.json`, or the login of `proteus auth copilot`. Then comes a server from your `config.json` that has a `base_url` but no `api_key_env`, because it probably needs no key. Keys in the environment come last, because they may be there for other programs. Only if `config.json` has the `base_url` of the server that a key is for, it counts like a key in `config.json`. Among several, the name decides. The welcome screen says which provider was chosen and why. If you start with a prompt, the first line of the conversation says it, and without the TUI, a line on stderr. `/provider` shows for every provider where its key comes from, but never the key.

Proteus chooses only once, at the start, and never changes the provider of a session by itself. In these cases, it doesn't choose at all, so your prompts and keys go only where you want them:

- **What is there for other programs:** their login for GitHub Copilot, your AWS credentials, or a key for another server. That is `ANTHROPIC_API_KEY` if `ANTHROPIC_BASE_URL` is set, too, and Google's key if `GOOGLE_GEMINI_BASE_URL` is. Proteus doesn't read these addresses. Name the provider to use them, for example with `--provider copilot`, or with `--provider anthropic --base-url <address>`.
- **Scripts, if you have picked another provider in the TUI:** They end with an error that says which `--provider` to add.
- **A `config.json` that can't be read** or isn't valid JSON, because it may name a provider.

Your last choice ends when you change the default provider, model or effort in `config.json`, or the model, effort or `base_url` of the provider that you picked. `proteus --info` shows the choice. `/new` starts with it too, also after you have resumed a session with another model.

- **With `--provider`, `--model`, `--base-url`, `--api-key` or `--api-mode`,** only the effort of your last choice counts.
- **With `--base-url`,** nothing that you pick is remembered, because another server may have other models.
- **A project** whose `config.json` has a `default_provider`, a `default_effort` or `providers` has a last choice of its own. So has a [packed program](#custom-binaries-with-proteus-pack) with other defaults.
- **A packed program** with a name or other defaults never takes another provider by itself.
- **With `--base-url`, `--api-key` or `--api-mode`,** the default provider stays, because these are meant for it.

### Without a Key

If a provider needs a key and there is none, Proteus sends it nothing. The welcome screen shows the steps to a key, with the commands for your system and shell, and your prompt stays in the composer. Without the TUI, the steps are on stderr, and Proteus exits with `1`. If nobody has named a provider, all ways are there: `proteus auth copilot`, and the pages where Anthropic, Google and OpenAI make keys. Otherwise the steps are for the provider that you have named, and the ones that have a key come first, because switching is quicker.

If you add the key of the session's provider to `config.json` while Proteus runs, the next prompt uses it. So does a login to Copilot from another terminal, if Copilot is the session's provider. If another provider has a key now, the steps name it, for example with `/provider copilot`. A new environment variable needs a new start.

Only the provider itself can tell if a key is missing at an address of your own (`base_url` or `--base-url`), and for Amazon Bedrock your AWS credentials can be in many places. So Proteus asks for nothing there. If a proxy adds the key to your requests, give Proteus any word in its place: `--api-key none`.

## Proxies & Certificates

Proteus uses the HTTP proxy that the environment names, for providers, MCP servers and `web_fetch`:

| Variable | Used for |
|---|---|
| `HTTPS_PROXY` | `https://` addresses |
| `HTTP_PROXY` | `http://` addresses |
| `ALL_PROXY` | Both, unless the variable above is set |
| `NO_PROXY` | Servers that Proteus connects to directly |

```sh
export HTTPS_PROXY=http://proxy.example.com:3128
export NO_PROXY=.example.com,10.0.0.0/8
```

In PowerShell, that is `$env:HTTPS_PROXY = "http://proxy.example.com:3128"`. The names also work in lower case, which then comes first. `proteus --info` shows what Proteus uses, and `proteus --probe-https <url>` tries it out.

- **Login:** Write it into the address: `http://user:password@proxy.example.com:3128`, with `%40` for an `@` and `%25` for a `%`. Proteus sends it only to the proxy, and leaves it out of its messages, `--info` and the session database. Commands that the agent runs inherit the variables, though, so the output of a command such as `env` contains it.
- **`NO_PROXY`:** Names, addresses and networks, separated by commas. `example.com` also stands for the names that end with `.example.com`, `example.com:8080` only for that port, and `*` for every server. Add the servers in your own network, for example a model server on another computer. `localhost` and the other addresses of this computer are never reached through a proxy.
- **Not supported:** SOCKS proxies, proxies with an `https://` address, and logins other than Basic, such as NTLM and Kerberos. If a request needs one of these, it ends with an error that says so. With `ALL_PROXY=socks5://...`, set `HTTPS_PROXY` as well, or `NO_PROXY=*`. Proteus doesn't read the proxy settings of Windows or macOS.

Some proxies, mostly in companies, replace the certificates of the servers with their own. Proteus then ends with "certificate verification failed". Save the certificate of the proxy in the PEM format, and name that file:

```sh
export SSL_CERT_FILE=/home/me/company.pem
```

This file takes the place of the built-in list, so it needs every certificate that counts. If the proxy leaves some servers alone, append its certificate to a copy of [the usual list](https://curl.se/ca/cacert.pem) and name that. `--ca-bundle <path>` does the same for one run. If the file in `SSL_CERT_FILE` can't be read, Proteus says so when it starts and uses the built-in list. `proteus --info` shows the list in use.

## `config.json` Reference

Example `~/.proteus/config.json` or `./.proteus/config.json`:

```json
{
  "default_provider": "anthropic",
  "default_effort": "medium",
  "max_turns": 0,
  "auto_compact_percent": 85,
  "shell": "auto",
  "shell_timeout_ms": 120000,
  "enable_meter": true,
  "finish_gate": false,
  "verify_script": "",
  "max_verify_retries": 2,
  "verify_fail_closed": false,
  "notifications": true,
  "providers": {
    "anthropic": {
      "base_url": "https://api.anthropic.com",
      "model": "claude-opus-5-6",
      "api_key_env": "ANTHROPIC_API_KEY"
    },
    "custom-openai": {
      "base_url": "http://localhost:8080/v1",
      "model": "local-model",
      "api_mode": "chat",
      "api_key": "not-needed",
      "context_window": 131072,
      "max_tokens": 8192,
      "headers": {
        "X-Custom-Header": "value"
      }
    }
  }
}
```

### Top-Level Fields

| Key | Default | Description |
|---|---|---|
| `default_provider` | `"openai"`, or [the first one with a key](#which-model-a-session-gets) | Provider of new sessions, unless `--provider` or your [last choice](#which-model-a-session-gets) names another one |
| `default_effort` | `""` (the model's own) | Default reasoning effort (`off` / `minimal` / `low` / `medium` / `high` / `xhigh` / `max`) |
| `max_turns` | `0` (unlimited) | How many turns a prompt may take (`0` = unlimited). If the model isn't done by then, it gets one more request for a report, without tools |
| `context_window` | what suits the [model](#models) | How many tokens a conversation can have |
| `max_tokens` | what suits the [model](#models) | Output limit per reply in tokens, including the model's thinking |
| `auto_compact_percent` | `85` | Compact the conversation when this percentage of `context_window` is used (`0`: never by itself, not even if the provider says that the conversation is too long. Use `/compact` then) |
| `shell` | `"auto"` | Shell for the model's commands and for shell hooks (`auto`, `gash`, `bash`, `sh`, `powershell`, `pwsh`, `nu`, `cmd`, or an explicit path). On Windows, `auto` means [`gash`](#recommended-on-windows-gash) for the model if it's installed, but PowerShell for hooks |
| `shell_timeout_ms` | `120000` | After how many milliseconds a `shell` command [goes on in the background](TOOLS_AND_SAFETY.md#background-work--reactive-watchers). `PROTEUS_SHELL_TIMEOUT_MS` in the environment wins over it |
| `enable_meter` | `true` | Tell the model after each round of tools how full the conversation is. The number is what the provider counted, including tokens from the prompt cache, and an estimate for what came after that |
| `finish_gate` | `false` | Require finish-gate verification (`verify.ts` pipeline or prose nudge) before completing a turn |
| `verify_script` | `""` | Explicit `verify.ts`/`verify.js` path (empty = overlay discovery) |
| `max_verify_retries` | `2` | Maximum verification pipeline retries (clamped `0`–`5`) |
| `verify_fail_closed` | `false` | Treat `verify.ts` runtime exceptions/timeouts as failure |
| `notifications` | `true` | Let the terminal [tell you](CLI_AND_TUI.md#interactive-tui) when Proteus needs an answer or has finished long work while you look elsewhere |

Per-provider overrides under `providers.<name>`: `base_url`, `model`, `effort`, `api_key_env`, `api_key`, `api_mode`, `auth_mode`, `aws_profile`, `aws_region`, `aws_service`, `enterprise_domain`, `headers`, `context_window`, and `max_tokens`. They win over the top-level fields. A provider can have any name; `--provider`, `default_provider`, `/provider` and `proteus models` take it as it is written here, in upper or lower case. If the name is another one for a built-in provider, such as `claude` for `anthropic` or `google` for `gemini`, the entry uses that provider's API. Without a `base_url` of its own, it also starts from that provider's settings.

In a `base_url` and in the `url` of an MCP server, `localhost` and names that end with `.localhost` stand for this computer: `127.0.0.1`, or `::1` if nothing answers there. They need no DNS lookup.

### Where a Value Comes From

An option on the command line wins over a variable such as `PROTEUS_SHELL`, and both win over the files. Among these, the project's file wins over yours, and yours over the one that is packed into the program. `proteus --info` shows which value counts in the end, and the file, variable or option behind it. Put other options next to it to see what they change:

```
$ proteus --info --auto-compact-percent 70
...
  Settings:
    default_provider      local                       /home/me/.proteus/config.json
    max_turns             7                           /home/me/src/app/.proteus/config.json
    auto_compact_percent  70                          --auto-compact-percent
    shell_timeout_ms      5000                        PROTEUS_SHELL_TIMEOUT_MS
    enable_meter          true                        default
...
    - local           model=qwen3                      key=set (LOCAL_KEY)
      api_key_env, base_url, model from /home/me/.proteus/config.json
```

### Mistakes in Your Files

If Proteus can't read one of its files, for example because of a comma too many, it says where the mistake is, and why:

```
proteus: C:\Users\me\AppData\Roaming\proteus\config.json, line 4, column 23: trailing comma is not allowed. Proteus uses nothing from this file.
```

The TUI shows this as a notice, and everything else writes it to stderr. With `--output-format jsonl`, there is a `warning` line, too. There can be keys in the file, so the message never quotes it. It only repeats the names of settings, and misspelled ones if it can say what was probably meant.

| File | If it can't be read |
|---|---|
| `config.json` | Proteus goes on without it. If you change the file while the TUI runs, a new mistake is shown as soon as Proteus reads it again |
| `mcp.json` | Proteus goes on without the servers in it. If you name the file with `--mcp-config`, Proteus doesn't start |
| `hooks.json`, or a file that you name with `--hooks-config` | Proteus doesn't start, because one of the hooks may be there to block something |
| The database with your [saved approvals](TOOLS_AND_SAFETY.md#safety-controls) and other permission rules | If it can't be opened at all, Proteus goes on, and nothing is saved. If only the rules in it can't be read, it doesn't start, for the same reason as above |
| `policy.json` in a [packed program](#custom-binaries-with-proteus-pack) | The program doesn't start. `proteus pack` refuses such a file |

`--info`, `--skills`, `--sessions`, `--audit` and `proteus models` run no tools, so they work even then, and show the message.

`config.json`, `mcp.json` and `hooks.json` can start with a byte order mark or be UTF-16, as some Windows programs save them. There are no comments in JSON.

If Proteus can read the file, but doesn't know a setting or a hook event in it, or can't use a value, it leaves out only that and uses the rest. The message names what comes closest:

```
proteus: C:\Users\me\AppData\Roaming\proteus\config.json, line 6, column 18: "api_mode" can be auto, chat, responses or anthropic. Did you mean "responses"?
```

This is never a reason not to start, because the setting may come from a newer version. Only in a `policy.json`, where it could be a rule that is missing then, it is an error. `proteus pack` shows the same warnings for the files that it packs. Names that don't start with a letter, such as `"$schema"` or `"//"`, are free for your notes, and `null` is the same as leaving a setting out.

## Shell Configuration (Windows & POSIX)

Which shell runs the model's commands and your hooks is decided in this order:

1. `--shell <name|path>` CLI flag
2. `PROTEUS_SHELL` environment variable
3. `"shell"` in `config.json` (Project → User → Zip)
4. `"auto"` default: on Windows [`gash`](#recommended-on-windows-gash) if it's on `PATH`, otherwise `powershell.exe`; on POSIX `/bin/bash` with `/bin/sh` fallback

With `auto` on Windows, only the model's commands run in `gash`. [Hooks](MCP_AND_HOOKS.md#2-external-json-hooks-hooksjson) and the command of `proteus watch --cmd` stay with PowerShell, because you wrote them for it. Only hooks [from Claude Code](MCP_AND_HOOKS.md#hooks-from-claude-code) run in bash if there is one. A shell that you name yourself is used for all of them. If it isn't on this computer, Proteus says so when it starts, and with `--shell` it doesn't start.

Proteus automatically tailors the `shell` tool description sent to the model so the LLM emits syntax matching the active shell. `proteus --info` shows which shell is used, and why.

### Supported Values

| Value | Executable & Flags | Notes |
|---|---|---|
| `"auto"` *(default)* | Windows: `gash.exe <file>` if it's on `PATH`, otherwise `powershell.exe -NoProfile -NonInteractive -Command`<br>POSIX: `/bin/bash -c` (or `/bin/sh -c`) | Zero-setup default on every OS |
| `"gash"` | `gash.exe <file>` | **Recommended on Windows** — native Rust bash-compatible shell (see below) |
| `"bash"`, `"sh"` | Windows: Git Bash, `bash.exe <file>`<br>POSIX: `/bin/bash -c`, `sh -c` | On Windows, Proteus finds Git's bash next to `git.exe` or in Git's usual folders, then any other on `PATH`. `"bash"` stands for the bash of WSL only if there is no other |
| `"powershell"` | `powershell.exe -NoProfile -NonInteractive -Command` | Windows PowerShell 5.1 |
| `"pwsh"` | `pwsh.exe -NoProfile -NonInteractive -Command` | PowerShell 7+ |
| `"nu"` / `"nushell"` | `nu.exe --no-config-file -c` | Nushell (fast startup, non-POSIX syntax) |
| `"cmd"` | `cmd.exe /d /s /c` | Windows Command Prompt. A command has to be a single line, because `cmd.exe` would ignore the others |
| *Explicit path* | e.g. `C:\tools\gash.exe` or `/usr/local/bin/zsh` | Flags are inferred from the executable basename |

On Windows, each of these shells runs exactly the text of the command, with all its quotes and backslashes. Bash, sh, and gash get it in a temporary file (`<file>`); their error messages show the name of the shell instead, as with `-c`. The model sees the exit code of the program that ran last: PowerShell would report 1 for every failed program, so Proteus adds a line after the command that passes the real code on.

### Recommended on Windows: [`gash`](https://github.com/hex2f/gash)

Windows PowerShell 5.1 is on every Windows machine, so Proteus uses it if there is nothing better. But every command takes 150–270 ms there, most of it to start .NET, and models often stumble over its quirks (no `&&`, aliases, quoting). In `gash` a command takes about 30 ms.

**[`gash`](https://github.com/hex2f/gash)** is a single-file, zero-dependency, native Rust bash-compatible shell for Windows that uses Git for Windows' Unix tools (`grep`, `sed`, `awk`, `head`, `tail`, `wc`) without Cygwin's slow `fork()` emulation. Install it, and then start Proteus in a new terminal:

```powershell
winget install hex2f.gash
```

That's all: with `"shell": "auto"`, the model's commands now run in `gash`. Proteus tells you so once, because rules and saved approvals for PowerShell commands may not match there. For example, a `deny` rule for `Remove-Item*` doesn't cover `rm`. The same goes for hooks that look for PowerShell commands. Scripts that call `tools.shell`, such as `verify.ts`, run their commands in the same shell as the model.

To stay with PowerShell, or to run your hooks in `gash` too, name the shell in `%APPDATA%\proteus\config.json` (or for one session with `--shell` / `PROTEUS_SHELL`):

```json
{
  "shell": "powershell"
}
```

Measured on Windows 11 (medians across warm runs):

| Workload | `powershell.exe` (5.1) | `pwsh.exe` (7.7) | `nu.exe` (0.111) | Git Bash (5.2) | **`gash.exe` (0.2.1)** |
|---|---:|---:|---:|---:|---:|
| Startup noop (`echo hi`) | 155 ms | 175 ms | 20 ms | 22 ms | **6 ms** |
| `git status --short` | 160 ms | 183 ms | 53 ms | 38 ms | **23 ms** |
| Piped `git log -n 20 \| head -n 5` | 172 ms | 204 ms | 50 ms | 47 ms | **22 ms** |
| Command subst `$(git rev-parse ...)` | 176 ms | 214 ms | 49 ms | 47 ms | **20 ms** |
| 20× subshell loop | 158 ms | 176 ms | 19 ms | 272 ms | **6 ms** |

- **Why `gash` over Git Bash:** Avoids Cygwin `fork()` cliffs on pipelines and `$(...)` (44× faster on subshell loops).
- **Why `gash` over Nushell for coding agents:** Both start much faster than PowerShell, but `gash` is still 2–3× faster on external commands and uses standard POSIX/bash syntax that LLMs write with far fewer retries.
- **Running `.ps1` scripts under `gash`:** Invoke PowerShell scripts explicitly via `powershell -File ./script.ps1`.

## Project Instructions (`AGENTS.md` / `CLAUDE.md`)

Proteus automatically discovers and injects instruction files in order:

1. Global user file: `~/.proteus/AGENTS.md` (fallback: `CLAUDE.md`)
2. Repository hierarchy: `AGENTS.md` / `CLAUDE.md` from the git root down to the current working directory
3. Lazy subdirectory loading: deeper subdirectory instruction files load once when a file tool first touches that directory with a call that works, and once more after the conversation was compacted

Limits: **32 KB per file**, **64 KB total**. Write the files in UTF-8; UTF-16 with a byte order mark (what `>` writes in Windows PowerShell 5) is converted. Symlinks escaping the repository root are skipped. Injections are wrapped in a random per-session nonce tag (`<proteus-note TAG>`). Pass `--no-instructions` to disable.

A project's file with a `deny` [rule for `read`](TOOLS_AND_SAFETY.md#safety-controls) isn't loaded. An `ask` rule holds back only the files of subdirectories: the model is told that there is one, and you are asked if it reads it.

The files are read again at each prompt. If one has changed, the model gets its new text with that prompt, also in a session that you continue later. The system prompt stays as it was until the conversation is compacted.

## Themes (`themes/default.json`)

The default **`pelagic`** theme inherits your terminal's native background and foreground while applying a consistent Truecolor palette across desktop and mobile terminals:

```json
{
  "name": "pelagic",
  "palette": {
    "bg": "default",
    "fg": "default",
    "muted": "#8E95A9",
    "accent": "#5EEAD4",
    "success": "#4ADE80",
    "warning": "#FBBF24",
    "error": "#FB7185",
    "border": "#4B5263",
    "syn_keyword": "#C084FC",
    "syn_string": "#86EFAC",
    "syn_comment": "#6B7280",
    "syn_number": "#FDBA74",
    "syn_type": "#5EEAD4",
    "syn_func": "#7DD3FC"
  }
}
```

Override any subset of keys by placing a custom `themes/default.json` in `~/.proteus/` (`%APPDATA%\proteus\` on Windows) or `./.proteus/`. Values accept `"default"`/`"inherit"`, named ANSI 16 colors (`black`..`white`, `bright_black`..`bright_white`, `gray`/`grey`), `"ansi:0"`..`"ansi:15"`, or 6-digit `"#RRGGBB"` hex. Optional surface keys (`surface`, `panel_bg`, `selection_bg`, `code_bg`, `diff_add_bg`, `diff_del_bg`) are also supported and auto-derived when `bg` is a `#RRGGBB` hex.

## Custom Binaries with `proteus pack`

Mint a customized, self-contained universal APE **Apparatus** binary without recompiling:

```sh
proteus pack \
  --apparatus-name my-agent \
  --apparatus-version 1.0.0 \
  --apparatus-banner "My Team Agent (read-only)" \
  --add-skill ./my-skill \
  --add-mcp ./team-mcp.json \
  --embed-mcp-cache ./mcp-schemas.json \
  --add-hook ./policy-guard.ts \
  --set-prompt ./custom-system.md \
  --set-config ./team-config.json \
  --lock-policy ./policy.json \
  --read-only \
  --lock-overlay project \
  --add-file ./queries.sql:skills/my-skill/queries.sql \
  -o proteus-custom.com

proteus pack --verify proteus-custom.com
```

Or check in a declarative `apparatus-spec.json` and run `proteus pack --manifest apparatus-spec.json` (CLI flags override manifest values; relative paths resolve against the manifest's directory). See **[Apparatus Recipes](recipes/README.md)** for 5 copy-paste-ready guides and a GitHub Actions release workflow.

| Flag | Description |
|---|---|
| `--source <ape>` | Source APE binary (defaults to the running `proteus.com`) |
| `--manifest <spec.json>` | Declarative Apparatus build recipe (CLI flags override) |
| `--add-skill <dir\|SKILL.md>` | Bundle a skill into `/zip/skills/` (repeatable) |
| `--add-hook <file>` | Bundle a `.js`/`.ts` plugin or `hooks.json` into `/zip/` (repeatable) |
| `--add-mcp <mcp.json>` | Bundle default `/zip/mcp.json` |
| `--embed-mcp-cache <json>` | Bundle credential-free `/zip/mcp-schemas.json` for offline `tool_search` |
| `--set-prompt <system.md>` | Override bundled `/zip/prompts/system.md` |
| `--set-config <config.json>` | Override bundled `/zip/config.json` |
| `--add-file <src:dest>` | Bundle an arbitrary file at `/zip/<dest>` (repeatable) |
| `--apparatus-name <name>` | Set `/zip/apparatus.json` name |
| `--apparatus-version <ver>` | Set `/zip/apparatus.json` version |
| `--apparatus-description <t>` | Set `/zip/apparatus.json` description |
| `--apparatus-banner <text>` | Custom banner displayed in `--info` and `--chat` startup |
| `--lock-policy <policy.json>` | Embed locked `/zip/policy.json` rules enforced at runtime |
| `--read-only` | Disable `write`/`edit`, enforce read-only `shell`, and lock `yolo` |
| `--lock-yolo` | Refuse `--yolo`, `--mode yolo`, and `/mode yolo` |
| `--lock-mode` | Prevent downgrading approval mode below locked policy |
| `--lock-overlay <none\|project\|all>` | Ignore `./.proteus/` (`project`) or both `./.proteus/` and `~/.proteus/` (`all`) |
| `--default-mode <ask\|auto\|yolo>` | Set default runtime approval mode |
| `--default-print` | Default to headless `--print` mode. All words that belong to no option are the prompt, also without quotes, unless the first one is a subcommand such as `models`. If there are none, stdin is the prompt |
| `--disable-tool <name>` | Disable a tool in locked Apparatus policy (repeatable). A name that Proteus doesn't know gets a warning, because it can be a tool of a plugin or an MCP server |
| `--allow-secrets-unsafe` | Bypass the default literal-secret preflight check on packed JSON |
| `--verify <file.com>` | Inspect Apparatus manifest, policy lock, CA bundle, and SHA-256 entry digests (alias: `--verify-pack`) |
| `-o, --output <out.com>` | Output path for the new standalone APE binary |

### Secret-Leak Preflight Guard & Offline MCP Schema Cache

- By default, `proteus pack` inspects all packed JSON entries (`config.json`, `mcp.json`, `mcp-schemas.json`, `policy.json`, and extra `.json` files) and refuses literal values for `api_key`, `apikey`, `token`, `access_token`, `refresh_token`, `secret`, `client_secret`, `password`, `passwd`, `authorization`, `x-api-key`, `private_key`, or `bearer` unless they are empty or `${ENV_VAR}` placeholders (including `Bearer ${ENV_VAR}`). Pass `--allow-secrets-unsafe` only when intentionally packing non-secret local fixtures.
- Generate a credential-free MCP schema cache with:
  ```sh
  proteus mcp dump-schemas --mcp-config ./mcp.json -o ./mcp-schemas.json
  ```
  Only `{ "servers": { "<name>": [ { "name", "description", "inputSchema" } ] } }` is emitted — URLs, headers, env vars, and OAuth tokens are excluded. At runtime, `tool_search` discovers cached schemas before servers connect, and the first `code_exec` call lazily connects the server.

`pack` copies the source binary prefix byte-for-byte up to its ZIP boundary, writes SHA-256 digests for all added entries into `/zip/apparatus.json`, and rebuilds the central directory cleanly so it never mutates the running executable (safe on Windows).
