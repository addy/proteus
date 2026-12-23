<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logos/proteus-lockup-horizontal-transparent-white.png" />
  <source media="(prefers-color-scheme: light)" srcset="assets/brand/logos/proteus-lockup-horizontal-transparent-black.png" />
  <img alt="Proteus" src="assets/brand/logos/proteus-lockup-horizontal-transparent-white.png" width="380" />
</picture>

**The shape-shifting universal coding agent harness.**

C++20 · Single ~7.2 MiB zero-dependency APE (`x86_64` + `aarch64`) · MCP & Code Mode

[Quick start](#quick-start) &nbsp;·&nbsp; [Docs](docs/README.md) &nbsp;·&nbsp; [Benchmarks](#benchmarks) &nbsp;·&nbsp; [Build](#build) &nbsp;·&nbsp; [Contributing](CONTRIBUTING.md)

</div>

Proteus is a terminal coding agent compiled into a single **Actually Portable Executable (`proteus.com`)** with [Cosmopolitan Libc](https://github.com/jart/cosmopolitan). One binary runs natively on **Linux, macOS (Apple Silicon & Intel), Windows, FreeBSD, OpenBSD, and NetBSD** with zero runtime dependencies — TLS (`mbedTLS` + Mozilla CAs), SQLite, QuickJS-NG, and `libgrapheme` are all statically built in.

## Highlights

- **Fast, native coding loop** — Built-in `read` (`offset`/`limit`, `outline`, `symbol`), `write`, `edit`, `glob`, `grep`, `shell`, and `web_fetch` with parse-only syntax checks, stale-read tracking, and spill-log output shaping.
- **Controlled execution** — `auto`, `ask`, and `yolo` approval modes, a read-only shell analyzer, API-key scrubbing for child processes, inline approval docks, and opt-in `--sandbox` (`pledge`/`unveil`).
- **Interactive terminal UX** — Alternate-screen TUI with native terminal colors, live `/model` · `/provider` · `/effort` · `/mode` pickers, messages that reach the model while it works, a prompt history with search (`Ctrl+R`), your own editor for long prompts (`Ctrl+X`), your own shell commands (`!git status`), an above-the-prompt live step checklist (`Ctrl+G`), and a background task tray (`Ctrl+T`).
- **Background work & reactive loops** — Async in-process subagents (with optional git worktrees), background shells, and reactive watchers (`output`, `exit`, `file`, `timer`) with autonomous turns (`/on-fail`, `/on-change`, `/every`, `proteus watch`).
- **MCP, Code Mode & verification** — Stdio & Streamable HTTP MCP (client + `proteus serve-mcp` server), OAuth 2.1 DCR/PKCE, JS/TS + direct-exec `/zip/` & `zero-ape` hooks (also those written for Claude Code), sandboxed QuickJS-NG `code_exec` with `session.query()` virtual SQL, persistent `session.promoteTool()` micro-tools, `.proteus/verify.ts` verification pipelines, and deterministic `--replay` / `--dry-run`.
- **Single-file customization** — 3-layer overlay (`/zip/` → `~/.proteus/` → `./.proteus/`, which is used only in projects you trust) plus `proteus pack` to mint customized, policy-locked Apparatus standalone binaries without recompiling.

## Quick start

Download `proteus.com` from [GitHub Releases](https://github.com/addy/proteus/releases/latest), or build from source on Linux or macOS:

```sh
git clone https://github.com/addy/proteus.git
cd proteus
make fetch            # Download cosmocc + vendored C libraries + cacert.pem
make -j8 release      # Build fat x86_64 + aarch64 APE -> build/proteus.com
make install          # Install launcher to ~/.local/bin/proteus
```

Give Proteus one way to reach a model, and start it:

```sh
# GitHub Copilot: log in once
proteus auth copilot

# Or an API key: ANTHROPIC_API_KEY, OPENAI_API_KEY or GEMINI_API_KEY
export ANTHROPIC_API_KEY="sk-ant-..."    # Windows: setx ANTHROPIC_API_KEY "sk-ant-...", then open a new terminal

proteus

# Amazon Bedrock Mantle: an AWS CLI/SSO profile (or AWS_BEARER_TOKEN_BEDROCK)
proteus --provider bedrock-mantle --aws-profile my-profile --aws-region us-east-1
```

Proteus takes the provider that has a key, and the welcome screen says which one it is. If there are several, `/provider` or `--provider <name>` chooses. If none has one, the welcome screen shows how to get and save a key, with the commands for your system and shell. See [Providers & Authentication](docs/CONFIGURATION.md#providers--authentication).

Type what you want to have done and press `Enter`. `/help` lists all commands and keys.

## Common commands

```sh
proteus                                          # Interactive TUI
proteus "fix the failing test"                   # The same, starting with a prompt
proteus --print "explain the auth flow"          # One-shot agentic turn
git diff | proteus --print "review this"         # The same, with piped input
proteus --chat                                   # Line-mode REPL
proteus --info                                   # Environment, overlay, skills, hooks, MCPs
proteus --sessions                               # List saved sessions
proteus --continue                               # Go on with the last session of this folder
proteus --resume                                 # Choose a session to go on with
proteus trust                                    # Allow this project's .proteus folder
proteus pack --add-skill ./my-skill -o out.com   # Mint a customized standalone binary
```

## Documentation

| Guide | What it covers |
|---|---|
| **[Documentation Index](docs/README.md)** | Full map of guides and living-docs overview |
| **[CLI & Interactive TUI](docs/CLI_AND_TUI.md)** | Flags, subcommands, keybindings, slash commands, docks & trays |
| **[Configuration & Packaging](docs/CONFIGURATION.md)** | Providers, `config.json`, overlay layers, `AGENTS.md`, themes, `proteus pack` |
| **[Tools, Code Mode & Safety](docs/TOOLS_AND_SAFETY.md)** | Built-in tools, feedback loop, watchers, QuickJS-NG sandbox, approvals |
| **[MCP, Hooks & Skills](docs/MCP_AND_HOOKS.md)** | `mcp.json`, OAuth 2.1, sampling/elicitation, JS/TS plugins, hooks from Claude Code, `SKILL.md` |
| **[Building & Testing](docs/BUILDING.md)** | `Makefile` targets, dev/release pipeline, platform notes, tests, benchmarks |
| **[Architecture](docs/ARCHITECTURE.md)** | System design, module map, SQLite schema, size budget & performance notes |

## Benchmarks

Apple Silicon (`Darwin arm64`, 15 warm runs of `--version` via `make bench`):

| Harness | Disk Footprint | Startup (Median) | Peak RSS |
|---|---:|---:|---:|
| **proteus** *(single-arch)* | **3.5–3.8 MB** | **9.6 ms** | **4.9 MB** |
| **proteus** *(fat, direct loader)* | **7.6 MB** | **11.2 ms** | **4.9 MB** |
| **proteus** *(fat, `make install`)* | **7.6 MB** | **15.5 ms** | **4.9 MB** |
| codex *(native binary)* | 285.1 MB | 19.7 ms | 20.8 MB |
| claude | 316.9 MB | 20.0 ms | 24.4 MB |
| copilot | 216.1 MB | 78.7 ms | 67.4 MB |
| tau *(excl. Node runtime)* | 9.6 MB | 443.5 ms | 96.2 MB |

On Windows 11, Proteus starts in about 10 ms and an idle session uses 10 MB of memory. On Linux (WSL2) it takes 1 ms and 4 MB. See [Architecture](docs/ARCHITECTURE.md#5-performance--binary-size) for more measurements and what is in the binary.

## Build

Requires `make`, `curl`/`tar`/`unzip`, and `python3`. `make fetch` downloads `cosmocc 4.0.2` and all C dependencies.

```sh
make fetch            # Fetch toolchain, C libraries, and Mozilla CA bundle
make -j8 dev          # Fast single-arch dev build -> build/proteus-dev.com
make test             # Run unit & integration suite (735 tests)
make -j8 release      # Fat x86_64 + aarch64 release -> build/proteus.com
make -j8 release-host # Compact single-arch release -> build/proteus-host.com
```

See [Building & Testing](docs/BUILDING.md) for platform-specific notes and IDE setup.
