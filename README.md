# Proteus

**The shape-shifting universal agent harness.**

Proteus is a batteries-included CLI/TUI AI agent harness compiled into a single, zero-dependency **Actually Portable Executable (`proteus.com`)** using [Cosmopolitan Libc](https://github.com/jart/cosmopolitan) (`cosmoc++`). The exact same binary runs natively across **Linux, macOS (Apple Silicon ARM64 + Intel x86_64), Windows, FreeBSD, OpenBSD, and NetBSD**.

## Current Status — Milestone 2 Ready (`0.2.0-m2`, ~4.95 MB fat APE)
* **3-layer `/zip/` overlay:** Skills (`SKILL.md`), prompts, themes, `config.json`, `mcp.json`, and Mozilla `cacert.pem` resolve across `/zip/` -> `~/.proteus/` -> `./.proteus/`.
* **Multi-provider streaming & tool calling:** Embedded `mbedTLS 3.6` HTTPS/SSE client supporting **Anthropic Messages**, **OpenAI Chat & Responses** (OpenAI, OpenRouter, Ollama, `llamafile`), and **Gemini**.
* **Pure-C++ coding tools:** `read`, `write`, `edit` (with unified diffs), `glob` (`.gitignore`-aware), `grep` (literal + POSIX ERE regex), `web_fetch`, and piped cross-OS `shell` with timeouts and background task handles (`shell_status`, `shell_output`, `shell_kill`).
* **SQLite persistence & permissions:** Resumable sessions (`--session`), full tool audit logs (`--audit`), `allow`/`ask`/`deny` rule engine (`--yolo` supported, explicit `deny` still enforced), and opt-in `pledge`/`unveil` OS sandboxing on Linux/OpenBSD.
* **Full bidirectional MCP v1:** `stdio` + `Streamable HTTP` (SSE), **OAuth 2.1 Dynamic Client Registration (RFC 7591) + PKCE S256 + loopback browser auth**, tools/resources/prompts, and server-initiated `sampling/createMessage` + `elicitation/create`.

---

## Testing `proteus.com` on macOS (Work Mac Quickstart)

Copy the single `build/proteus.com` file onto your Mac, then run:

```bash
# Clear macOS download quarantine attribute (if transferred via browser/AirDrop) and make executable
xattr -d com.apple.quarantine ./proteus.com 2>/dev/null || true
chmod +x ./proteus.com

# Verify native Apple Silicon (macos/aarch64) or Intel (macos/x86_64), /zip/ mount, certs, and skills
./proteus.com --info
./proteus.com --probe-https https://example.com
```

*(Note: on older zsh versions if `./proteus.com` gives an exec-format warning, run `sh ./proteus.com ...` — or upgrade to zsh 5.9+.)*

### Testing against an MCP server (e.g. Pleroma)

Create `~/.proteus/mcp.json` (or `./.proteus/mcp.json`, or pass `--mcp-config ./pleroma-mcp.json`):

```json
{
  "mcpServers": {
    "pleroma": {
      "url": "https://your-pleroma-mcp.example.com/mcp"
    },
    "local-stdio-example": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "."]
    }
  }
}
```

Then inspect, authenticate (OAuth 2.1 DCR + PKCE opens your Mac browser automatically), and call tools:

```bash
# List configured servers
./proteus.com mcp list

# Run OAuth 2.1 browser auth explicitly (or let `mcp tools` trigger it on 401 automatically)
./proteus.com auth pleroma

# List MCP tools, resources, and prompts
./proteus.com mcp tools pleroma
./proteus.com mcp resources pleroma
./proteus.com mcp prompts pleroma

# Direct smoke-test call (no LLM tokens needed)
./proteus.com mcp call pleroma <tool_name> '{"arg":"value"}' --yolo

# Start an interactive agentic session with built-in tools + Pleroma MCPs
ANTHROPIC_API_KEY=... ./proteus.com --provider anthropic --chat
OPENAI_API_KEY=...    ./proteus.com --provider openai --chat
GEMINI_API_KEY=...    ./proteus.com --provider gemini --chat

# Or headless single-turn agentic run + inspect saved sessions / audit logs
ANTHROPIC_API_KEY=... ./proteus.com --provider anthropic --yolo --print "Inspect the repo and check Pleroma status"
./proteus.com --sessions
./proteus.com --audit <session_id>
```

---

## Building from Source (WSL2 / Linux / macOS)

```bash
# 1. Fetch pinned cosmocc 4.0.2 & C dependencies (mbedTLS, SQLite3, yyjson, miniz, cacert.pem)
make fetch

# 2. Fast single-arch x86_64 dev build + tests
make -j8 dev
make test

# 3. Full fat x86_64 + aarch64 APE release build (build/proteus.com)
make -j8 release
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full architecture spec and Milestone 3–4 roadmap (QuickJS-NG Code Mode, dual JS/shell lifecycle hooks, `pack` subcommand, and OpenCode-style alternate-screen TUI).
