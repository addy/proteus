# Configuration & Packaging

## 3-Layer Overlay Filesystem

Every runtime asset resolves across three layers, with higher layers overriding lower ones:

1. **Embedded `/zip/`** — Baked directly inside the running `proteus.com` binary.
2. **User global** — `$XDG_CONFIG_HOME/proteus/` (or `%APPDATA%/proteus/` on Windows; fallback `~/.proteus/`).
3. **Project local** — `./.proteus/` (searched upward from the current working directory to the git root).

Assets resolved through the overlay:

- `config.json` (deep-merged across layers)
- `mcp.json` (merged by server name; `"disabled": true` turns off a lower-layer server)
- `prompts/system.md`
- `themes/default.json`
- `skills/<name>/SKILL.md` (merged by skill `name`; companion files stay accessible)
- `hooks/*.js`, `hooks/*.ts`, and `hooks.json`
- `certs/cacert.pem` (overridable via `SSL_CERT_FILE` or `--ca-bundle`)

## Providers & Authentication

| `--provider` | Authentication | Wire Protocol |
|---|---|---|
| `copilot` | `proteus auth copilot`, `COPILOT_GITHUB_TOKEN`, or local Copilot auth | Auto (`responses` / `chat` / `anthropic`) via `proxy-ep` |
| `bedrock-mantle` | AWS SigV4 (`--aws-profile` / AWS CLI creds) or `AWS_BEARER_TOKEN_BEDROCK` | OpenAI Responses (`--api-mode chat` or `anthropic` optional) |
| `anthropic` | `ANTHROPIC_API_KEY` | Anthropic Messages (`/v1/messages`) |
| `openai` | `OPENAI_API_KEY` | OpenAI Chat Completions (`/v1/chat/completions`) |
| `openai-responses` | `OPENAI_API_KEY` | OpenAI Responses (`/v1/responses`) |
| `gemini` | `GEMINI_API_KEY` | Google Gemini (`streamGenerateContent`) |

Built-in provider behaviors:

- **Prompt caching & retries:** Sends Anthropic `cache_control` breakpoints and OpenAI Responses `prompt_cache_key`. Retries `429`, `5xx`, and transient connection drops with exponential backoff + jitter (honoring `Retry-After`) before streaming begins.
- **Reasoning effort & replay:** `--effort <off|low|medium|high|max>` (or `/effort` in the TUI) controls thinking depth. Captures and replays Anthropic thinking blocks (with signatures) and OpenAI Responses encrypted reasoning items across multi-turn tool calls, dropping them cleanly if you switch models mid-session.
- **Parallel tool calls:** Requests `parallel_tool_calls: true` on OpenAI Chat and Responses providers.

## `config.json` Reference

Example `~/.proteus/config.json` or `./.proteus/config.json`:

```json
{
  "default_provider": "anthropic",
  "default_effort": "medium",
  "max_turns": 0,
  "context_window": 200000,
  "auto_compact_percent": 85,
  "shell_timeout_ms": 120000,
  "enable_meter": true,
  "finish_gate": false,
  "providers": {
    "anthropic": {
      "base_url": "https://api.anthropic.com",
      "model": "claude-sonnet-4-20250514",
      "api_key_env": "ANTHROPIC_API_KEY"
    },
    "custom-openai": {
      "base_url": "http://localhost:8080/v1",
      "model": "local-model",
      "api_mode": "chat",
      "api_key": "not-needed",
      "context_window": 131072,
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
| `default_provider` | `"openai"` | Provider used when `--provider` is omitted |
| `default_effort` | `""` | Default reasoning effort (`off` / `low` / `medium` / `high` / `max`) |
| `max_turns` | `0` (unlimited) | Cap on agent loop turns per prompt (`0` = unlimited) |
| `context_window` | `200000` | Default context window size in tokens |
| `auto_compact_percent` | `85` | Auto-compact when context usage hits this percentage (`0` disables) |
| `shell_timeout_ms` | `120000` | Default shell tool timeout in milliseconds |
| `enable_meter` | `true` | Show context meter notes |
| `finish_gate` | `false` | Require finish-gate verification before completing a turn |

Per-provider overrides under `providers.<name>`: `base_url`, `model`, `effort`, `api_key_env`, `api_key`, `api_mode`, `auth_mode`, `aws_profile`, `aws_region`, `aws_service`, `enterprise_domain`, `headers`, and `context_window`.

## Project Instructions (`AGENTS.md` / `CLAUDE.md`)

Proteus automatically discovers and injects instruction files in order:

1. Global user file: `~/.proteus/AGENTS.md` (fallback: `CLAUDE.md`)
2. Repository hierarchy: `AGENTS.md` / `CLAUDE.md` from the git root down to the current working directory
3. Lazy subdirectory loading: deeper subdirectory instruction files load once when a file tool first touches that directory

Limits: **32 KB per file**, **64 KB total**. Symlinks escaping the repository root are skipped. Injections are wrapped in a random per-session nonce tag (`<proteus-note TAG>`). Pass `--no-instructions` to disable.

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

Mint a customized, self-contained universal APE binary without recompiling:

```sh
proteus pack \
  --add-skill ./my-skill \
  --add-mcp ./team-mcp.json \
  --add-hook ./policy-guard.ts \
  --set-prompt ./custom-system.md \
  --set-config ./team-config.json \
  --add-file ./queries.sql:skills/my-skill/queries.sql \
  -o proteus-custom.com
```

| Flag | Description |
|---|---|
| `--source <ape>` | Source APE binary (defaults to the running `proteus.com`) |
| `--add-skill <dir\|SKILL.md>` | Bundle a skill into `/zip/skills/` (repeatable) |
| `--add-hook <file>` | Bundle a `.js`/`.ts` plugin or `hooks.json` into `/zip/` (repeatable) |
| `--add-mcp <mcp.json>` | Bundle default `/zip/mcp.json` |
| `--set-prompt <system.md>` | Override bundled `/zip/prompts/system.md` |
| `--set-config <config.json>` | Override bundled `/zip/config.json` |
| `--add-file <src:dest>` | Bundle an arbitrary file at `/zip/<dest>` (repeatable) |
| `-o, --output <out.com>` | Output path for the new standalone APE binary |

`pack` copies the source binary prefix byte-for-byte up to its ZIP boundary and rebuilds the central directory cleanly, so it never mutates the running executable (safe on Windows).
