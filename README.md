# Proteus

**The shape-shifting universal agent harness.**

Proteus is a batteries-included CLI/TUI AI agent harness compiled into a single, zero-dependency **Actually Portable Executable (`proteus.com`)** using [Cosmopolitan Libc](https://github.com/jart/cosmopolitan) (`cosmoc++`). The exact same **~7.2 MB** binary runs natively across **Linux, macOS (Apple Silicon ARM64 + Intel x86_64), Windows, FreeBSD, OpenBSD, and NetBSD**.

## Current Status — v0.4.0 (All 4 v1 Milestones Complete!)
* **OpenCode-style Alternate-Screen TUI:** Double-buffered cell-grid diffing wrapped in **DEC Mode 2026 synchronized output**, 24-bit Truecolor themes (`/zip/themes/default.json`), **Unicode 15 `libgrapheme`** grapheme/emoji/CJK width support, **Kitty keyboard protocol** (`Shift+Enter` newline vs `Enter` submit) + VT fallback, bracketed paste, SGR 1006 mouse wheel scrolling & click-to-expand cards, incremental Markdown + custom state-machine syntax highlighter + inline red/green unified diffs, toggleable right sidebar (`Ctrl+B`), `@file`/`/cmd` autocomplete, and modal dialogs (**Slash Command Palette `Ctrl+P`**, **Permission Approval**, **MCP Elicitation Form**, **Session Switcher**).
* **3-layer `/zip/` overlay & self-packing (`pack`):** Skills (`SKILL.md`), prompts, themes, hooks, `config.json`, `mcp.json`, and Mozilla `cacert.pem` resolve across `/zip/` -> `~/.proteus/` -> `./.proteus/`. Mint customized standalone `.com` builds with `proteus.com pack` — zero recompilation required.
* **Multi-provider streaming & tool calling:** Embedded `mbedTLS 3.6` HTTPS/SSE client supporting **Anthropic Messages**, **OpenAI Chat & Responses** (OpenAI, OpenRouter, Ollama, `llamafile`), **Gemini**, **Amazon Bedrock Mantle** (pure-C++ AWS SigV4 via `mbedTLS` + `aws configure export-credentials` or `AWS_BEARER_TOKEN_BEDROCK` + custom headers), and **GitHub Copilot** (OAuth Device Code login, `/copilot_internal/v2/token` exchange, `proxy-ep` routing, and auto protocol selection across Responses/Chat/Anthropic).
* **Pure-C++ coding tools:** `read`, `write`, `edit` (with unified diffs), `glob` (`.gitignore`-aware), `grep` (literal + POSIX ERE regex), `web_fetch`, and piped cross-OS `shell` with timeouts and background task handles (`shell_status`, `shell_output`, `shell_kill`).
* **Embedded QuickJS-NG Code Mode (`code_exec` + `tool_search`):** Fresh ephemeral sandbox per call (64 MiB cap, timeout interrupt, zero OS/FS globals), newline-preserving TypeScript type-stripping, dynamic `tools.*` & `mcp.<server>.<tool>(...)` proxies, SQLite-backed `session.state`, and full `PreToolUse`/permission/audit governance on every nested call.
* **Dual Lifecycle Hooks & Plugins:** In-process QuickJS-NG JS/TS plugins (`hooks/*.js`, `hooks/*.ts` supporting `SessionStart`, `PrePrompt`, `PreToolUse`, `PostToolUse`, `PreCompact`, `TurnEnd`, `McpSampling`, `McpElicitation`, `SubagentStart`/`End`, `registerTool`, `registerCommand`, `setStatusSlot`) **plus** external shell-command JSON hooks (`hooks.json` with `failClosed`).
* **Full bidirectional MCP v1:** `stdio` + `Streamable HTTP` (SSE), **OAuth 2.1 Dynamic Client Registration (RFC 7591) + PKCE S256 + loopback browser auth**, tools/resources/prompts, and server-initiated `sampling/createMessage` + `elicitation/create`.
* **SQLite persistence, `/compact` & in-process `subagent`:** Resumable sessions (`--session`), full nested tool/Code Mode audit trails (`--audit`), `/compact` with `PreCompact` pinned invariants, and worker-thread child agent loops (`subagent`).

---

## Testing `proteus.com` on macOS (Work Mac Quickstart)

Copy the single `build/proteus.com` file onto your Mac, then run:

```bash
# Clear macOS download quarantine attribute (if transferred via browser/AirDrop) and make executable
xattr -d com.apple.quarantine ./proteus.com 2>/dev/null || true
chmod +x ./proteus.com

# Verify native Apple Silicon (macos/aarch64) or Intel (macos/x86_64), /zip/ mount, certs, skills, and hooks
./proteus.com --info
./proteus.com --probe-https https://example.com

# Launch the interactive OpenCode-style TUI!
ANTHROPIC_API_KEY=... ./proteus.com --provider anthropic

# Amazon Bedrock Mantle (AWS SigV4 via AWS CLI/SSO profile or AWS_BEARER_TOKEN_BEDROCK)
./proteus.com models bedrock-mantle
./proteus.com --provider bedrock-mantle --aws-profile my-profile --aws-region us-east-1 --header "OpenAI-Project: proj_..."

# GitHub Copilot (OAuth Device Code login, COPILOT_GITHUB_TOKEN, or local Copilot auth)
./proteus.com auth copilot
./proteus.com models copilot
./proteus.com --provider copilot --model gpt-6.1-sol
```

*(Note: on older zsh versions if `./proteus.com` gives an exec-format warning, run `sh ./proteus.com ...`.)*

### TUI Keyboard & Mouse Controls
| Shortcut | Action |
|---|---|
| `Enter` | Submit prompt / accept autocomplete or modal item |
| `Shift+Enter` / `Alt+Enter` / `Ctrl+J` | Insert newline in multi-line composer |
| `/` or `Ctrl+P` | Slash command autocomplete / fuzzy Command Palette |
| `@` | Workspace `@file` autocomplete |
| `Ctrl+B` | Toggle right context sidebar (auto-hidden on narrow terminals) |
| `Ctrl+O` or Click card header | Expand / collapse Tool, Code Mode, Diff, and Reasoning cards |
| Mouse Wheel / `PgUp` / `PgDn` / `Alt+↑/↓` | Scroll transcript |
| `Esc` / `Ctrl+C` | Cancel streaming turn / dismiss modal / exit |
| `Y` / `S` / `A` / `N` (in Permission Modal) | Allow Once / Allow Session / Allow Always / Deny |

### Mint a Self-Contained Pleroma Edition Binary (Zero Recompile!)

```bash
./proteus.com pack \
  --add-skill ./pleroma-skill \
  --add-mcp ./pleroma-mcp.json \
  --add-hook ./pleroma-guard.ts \
  -o proteus-pleroma.com

./proteus-pleroma.com --info
./proteus-pleroma.com auth pleroma
./proteus-pleroma.com mcp tools pleroma
ANTHROPIC_API_KEY=... ./proteus-pleroma.com --provider anthropic
```

### Example In-Process TypeScript Hook (`hooks/pleroma-guard.ts`)

```ts
export default function (agent: any) {
  agent.setStatusSlot("pleroma", "ready");

  agent.on("PreToolUse", (ctx: any) => {
    if (ctx.tool === "mcp:pleroma:delete_post") {
      return { decision: "ask", reason: "Confirm destructive Pleroma deletion" };
    }
  });

  agent.registerCommand("pleroma-ping", "Check Pleroma MCP health", async (ui: any) => {
    const res = await agent.mcp.call("pleroma", "status", {});
    ui.notify(`Pleroma: ${JSON.stringify(res)}`);
  });
}
```

### Example `mcp.json` (`~/.proteus/mcp.json`, `./.proteus/mcp.json`, or `--mcp-config`)

```json
{
  "mcpServers": {
    "pleroma": {
      "url": "https://your-pleroma-mcp.example.com/mcp",
      "expose": "codemode"
    }
  }
}
```
*(`"expose"` defaults to `"codemode"` — discovered via `tool_search` and called via `code_exec` `mcp.pleroma.*` to save context tokens. Set `"expose": "direct"` or `"both"` to also inject direct tool schemas.)*

---

## Building from Source (WSL2 / Linux / macOS)

```bash
make fetch            # Fetch cosmocc 4.0.2 + mbedTLS, SQLite3, QuickJS-NG, libgrapheme, yyjson, miniz, cacert.pem
make -j8 dev          # Fast single-arch host dev build (x86_64 or aarch64 -> build/proteus-dev.com)
make test             # Run all 19 unit + integration tests
make -j8 release      # Full fat x86_64 + aarch64 APE release build (build/proteus.com)
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full design specification.
