# Proteus Documentation

Welcome to the living documentation for **Proteus** (`proteus.com`), a single-file C++20 coding agent harness compiled as a fat Actually Portable Executable (`x86_64` + `aarch64`).

## Guides

| Document | Audience | Contents |
|---|---|---|
| **[CLI & Interactive TUI](CLI_AND_TUI.md)** | Users | Subcommands, CLI flags, TUI layout, keybindings, slash commands, live step checklist, background tray, inline docks |
| **[Configuration & Packaging](CONFIGURATION.md)** | Users & Teams | LLM providers & auth, `config.json`, 3-layer overlay (`/zip/` → user → project), `AGENTS.md` discovery, themes, `proteus pack` Apparatus compiler |
| **[Apparatus Recipes](recipes/README.md)** | Users & Teams | Copy-paste guides for CI PR reviewer, SQL triage, air-gapped local LLM, SecOps audit, and team MCP bundles |
| **[Tools, Code Mode & Safety](TOOLS_AND_SAFETY.md)** | Users & Security | Built-in tools, read ledger & syntax checks, background tasks & watchers, QuickJS-NG `code_exec`, approval modes, project trust, sandboxing |
| **[MCP, Hooks & Skills](MCP_AND_HOOKS.md)** | Integrators | `mcp.json` (stdio & Streamable HTTP), OAuth 2.1 DCR/PKCE, sampling & elicitation, JS/TS plugins, `hooks.json`, hooks from Claude Code, `SKILL.md` |
| **[Building & Testing](BUILDING.md)** | Contributors | Prerequisites, `Makefile` targets, cross-OS notes, test suite, benchmarking, `compile_commands.json` |
| **[Architecture](ARCHITECTURE.md)** | Contributors | System design, event bus, module layout, SQLite schema, size budget & performance optimizations |
| **[Contributing](../CONTRIBUTING.md)** | Contributors | Compiler constraints, workflow, PR expectations, living-docs policy |

## Keeping Docs Current

These documents are **living docs** — when a change alters CLI flags, TUI shortcuts, slash commands, tool behavior, configuration keys, hook events, build targets, or module structure, update the matching guide in the same commit or PR. See [Contributing](../CONTRIBUTING.md#living-documentation) for the mapping between code changes and docs.
