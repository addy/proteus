# Contributing to Proteus

Thank you for contributing to **Proteus**! Please keep changes lean, portable across POSIX and Windows, and aligned with the compiler constraints below.

## Codebase & Compiler Constraints

- **C++20 Cosmopolitan Libc APE** compiled with `-std=gnu++20 -fno-exceptions -fno-rtti -Wall -Wextra -Wno-unused-parameter`.
- **No exceptions or RTTI:** Do not use `try`, `catch`, `throw`, `dynamic_cast`, or `typeid`. Return `Result<T>` / `Status` instead.
- **No `-lm` dependency:** Avoid math functions like `std::llround` that pull in `libm`; prefer integer math.
- **No heavy external runtime deps:** Core tools must remain pure C++ / vendored C and work on both POSIX and Windows (`IsWindows()` runtime checks where needed).
- **Binary size matters:** Keep release builds compact (out-of-line helpers in `src/core/json_compact.cpp` where appropriate).

## Development Workflow

```sh
make fetch            # Once: download cosmocc + vendored C libraries + cacert.pem
make -j8 dev          # Fast single-arch dev build -> build/proteus-dev.com
make test             # Run unit & integration test suite (538 tests)
make -j8 release      # Verify fat x86_64 + aarch64 release build if touching build/linking/size
```

See [docs/BUILDING.md](docs/BUILDING.md) for platform notes and `clangd` setup (`make compile-commands`).

## Living Documentation

Documentation in this repository is treated as **living docs** — keep it in sync with code changes in the same commit or PR rather than letting it drift.

| If you change… | Update… |
|---|---|
| CLI flags, subcommands, TUI keybindings, or slash commands | [`docs/CLI_AND_TUI.md`](docs/CLI_AND_TUI.md) |
| Providers, auth, `config.json`, overlay paths, themes, or `proteus pack` | [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) |
| Built-in tools, feedback/ledger behavior, watchers, Code Mode, or permissions/sandbox | [`docs/TOOLS_AND_SAFETY.md`](docs/TOOLS_AND_SAFETY.md) |
| `mcp.json`, OAuth, sampling/elicitation, hook events/APIs, or `SKILL.md` | [`docs/MCP_AND_HOOKS.md`](docs/MCP_AND_HOOKS.md) |
| `Makefile` targets, build scripts, test count, or platform requirements | [`docs/BUILDING.md`](docs/BUILDING.md) |
| Source layout, core subsystems, SQLite schema, or size/perf characteristics | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| High-level capabilities, quick start, or headline benchmarks | [`README.md`](README.md) *(keep it concise!)* |
