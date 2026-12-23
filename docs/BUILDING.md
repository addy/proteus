# Building & Testing

## Prerequisites

- `make`
- `curl`, `tar`, `unzip`
- `python3` (used by `scripts/link_compact.py`, `scripts/pack_zip.py`, `scripts/gen_compile_commands.py`, `scripts/bench.py`, and `tests/run_tests.py`)
- Optional: `ccache`, for the [compiler cache](#compiler-cache)

Everything else — including `cosmocc 4.0.2`, `mbedTLS`, `SQLite3`, `QuickJS-NG`, `libgrapheme`, `yyjson`, `miniz`, and Mozilla's `cacert.pem` — is downloaded by `make fetch` in fixed versions.

`make fetch` stops if a file doesn't have the SHA-256 listed in `scripts/deps.sha256`. To update a dependency, change its version in `scripts/fetch_deps.sh` and its line in `scripts/deps.sha256`, after comparing the checksum with one from the publisher or a package manager.

## Makefile Targets

| Target | Output | Purpose |
|---|---|---|
| `make fetch` | `third_party/`, `assets/certs/cacert.pem` | Fetch `cosmocc` and all vendored C dependencies |
| `make -j8 dev` | `build/proteus-dev.com` | Fast single-arch host dev build with debug symbols |
| `make test` | `build/proteus-tests.com` | Build and run the full unit & integration suite (**774 tests**) |
| `make -j8 release` | `build/proteus.com` | Compact fat `x86_64` + `aarch64` universal APE (~7.38 MiB / 7.74 MB) |
| `make -j8 release-host` | `build/proteus-host.com` | Compact single-arch host release APE (3.8–4.1 MB). With `DEV_ARCH=aarch64` or `DEV_ARCH=x86_64`, the one for that architecture |
| `make install` | `~/.local/bin/proteus` | Install launcher (on macOS arm64, caches the Mach-O APE loader) |
| `make bench` | stdout | Benchmark Proteus against other installed CLI harnesses |
| `make compile-commands` | `compile_commands.json` | Generate `clangd` compilation database |
| `make clean` | — | Remove `build/` (keeps `third_party/`) |

The Makefile also includes `local.mk` if you have one. It is the place for targets of your own, and git ignores it.

## Compiler Cache

If `ccache` is installed, `make dev` and `make test` use it without any setup. A file that was already compiled with the same content and flags comes from the cache, also in another worktree, after `make clean`, or after switching branches. In a new worktree, an unchanged tree then builds in seconds.

- `make CCACHE= test` builds without the cache.
- `ccache -s` shows how much came from the cache.
- With the cache, debug information has paths relative to the repository, so start a debugger there.
- Release builds don't use it, because `cosmocc` writes a second object file for `aarch64`, which `ccache` doesn't know about.

## Release Optimization Pipeline

`make release` builds a single dual-architecture (`x86_64` + `aarch64`) APE without bloating binary size:

1. Compiles all C++ sources (except `src/core/json_compact.cpp`) as a single Unity translation unit (`build/release/unity_release.cpp`) with Clang `-Oz`, `-mtiny`, `-DNDEBUG`, `-fno-exceptions`, `-fno-rtti`, `-fno-unwind-tables`, and `-mllvm -enable-machine-outliner -mllvm -machine-outliner-reruns=3`.
2. Compiles `src/core/json_compact.cpp` separately for out-of-line `yyjson` builders.
3. Compiles vendored C libraries with Clang `-Oz` (and GCC `-mtiny -Oz` for `sqlite3.c`).
4. Links through `scripts/link_compact.py` (strips dead `.eh_frame`/demangler code, runs `fixupobj`, `apelink -s`, and `pecheck`, which checks the Windows header and so is left out for `aarch64` alone).
5. Packs runtime assets from `assets/` into `/zip/` via `scripts/pack_zip.py` (level-9 deflate, PEM comment stripping, excluding repo-only `assets/brand/` and `assets/oauth-client.json`).

## Platform Notes

- **macOS (Apple Silicon):** `make install` caches Cosmopolitan's small Mach-O APE loader at `~/.local/libexec/proteus` so `proteus` launches directly with lower startup latency and shows up as `proteus` in process monitors. To run a downloaded `proteus.com` directly, make it executable first (`chmod +x proteus.com`), clear quarantine (`xattr -d com.apple.quarantine proteus.com`) if needed, and invoke `sh ./proteus.com`.
- **WSL2 (without APE `binfmt_misc`):** `Makefile` automatically runs tests via `third_party/cosmocc/bin/ape-x86_64.elf`.
- **Windows:** `proteus.com` runs natively in Windows Terminal, PowerShell, and CMD. Copy `build\proteus.com` to a directory on `PATH` (e.g. `proteus.exe`). Build using WSL or a Linux host (`cosmocc` is cleanest on POSIX). For dramatically faster Windows `shell` tool calls and bash compatibility, see [Shell Configuration (`gash`)](CONFIGURATION.md#recommended-on-windows-gash).

## Testing & Verification

Run the test suite on a native POSIX filesystem whenever possible:

```sh
make test                                         # build and run all tests
make test TESTS="sqlite_store ts_type_stripper"   # run only these tests
./build/proteus-tests.com --list                  # print the names of all tests
python3 tests/run_tests.py build/proteus-tests.com -j4   # run a program that is already built
```

`make test` starts `tests/run_tests.py`, which gives every test a process and a temporary folder of its own and runs as many at once as there are processor cores (at least 2, at most 16). A test therefore can't rely on what an earlier one has left behind, and it has to pass while others keep the machine busy. The folder of a failed test is kept, and its path is in the list at the end. A test that isn't done after 5 minutes is stopped. Without the script, `./build/proteus-tests.com` runs the tests one after another in one process.

Every test ends as `PASS`, `SKIP` or `FAIL`. On Windows, some tests leave out the parts that need a POSIX shell, symbolic links or the like, and on macOS a few that need file names or a shell it doesn't have. They are reported as `SKIP` with the reason, and their other checks still run. The test program exits with 0 if no test failed, 1 if one did, and 2 if there is no test with a given name.

To add a test, write `TEST(name) { ... }` in the file in `tests/` that fits its topic, or in a new one. It needs no entry anywhere else. `tests/support.hpp` has the checks and helpers, `tests/mock_model.hpp` has a model server that answers from a script, and `tests/tls_server.hpp` has an HTTPS server, which only works in development builds: release builds leave out the server half of `mbedTLS`. `make test` also runs `tests/test_tooling.py`, which tests the scripts, at the same time.

The 774-test suite in `tests/` covers `/zip/` VFS & overlay precedence, SSE/provider adapters (incl. Bedrock SigV4, Copilot `/models` limits & `X-Initiator`, and multimodal image attachments), caching/retries/reasoning replay, whole conversations with servers as strict as the four APIs (replies, changes, compaction, restarts), SQLite store, permission engine (incl. concurrent approval serialization) & read-only shell analyzer, project trust (which files count, saved answers, the question), MCP logins & GitHub tokens that stay with their server, built-in tools & parallel read/subagent worktrees, edits through links and on a full disk, line endings, searches (git's rules, regexes, limits), busy providers, proxies, servers that don't answer, HTTPS from many threads, configurable shell resolution & Windows Cosmopolitan process/gash handling, stdio & Streamable HTTP MCP with OAuth 2.1 DCR/PKCE & SSE keep-alive pooling, MCP server mode (`serve-mcp`), Code Mode (compact/deduplicated `tool_search`, concurrent `Promise.all` `code_exec`, `session.query()` virtual SQL, persistent `session.promoteTool()` micro-tools, `.proteus/verify.ts` verification pipelines, TS stripper), deterministic policy replay & `--dry-run` overlay, dual hooks (incl. direct-exec, `/zip/` hook materialization, `has_tool_hooks()` fast-path & native `zero-ape` inspect/verify/patch), `pack`/Apparatus policy-lock roundtrip, feedback/diff-only read ledger/cache-aware folding/edit diagnostics, background tracker/reactive watcher loops/async subagents, live step tracker, image pasting, headless TUI frame rendering, and everything that once lost work: watched PIDs, resent requests, exit codes, text that isn't UTF-8, interrupted tools, and cut-off replies.

Some tests start or repack the finished program next to the test program. That is `proteus-dev.com`, which `make test` builds first, or `proteus.com` where only that one is.

### Smoke Test

`tests/smoke.py` checks a finished program the way it is used: options, a prompt against a mock model, the terminal interface, saved sessions, and the tools over `serve-mcp`. It needs only Python 3.9 or later, so it also runs on systems that can't build Proteus:

```sh
python3 tests/smoke.py build/proteus.com                # all checks
python3 tests/smoke.py build/proteus.com glob_braces    # only this one
```

Checks of the terminal interface use `tests/terminal.py`. It runs a program in a real terminal, a pty or a Windows pseudoconsole, presses keys and tells what is on the screen. When such a check fails, its message shows the screen.

Checks that are known to fail are listed in `EXPECTED_FAILURES`, each with the branch that will fix it. When one of them passes, the run fails until its entry is removed.

### Continuous Integration

`.github/workflows/ci.yml` runs for every pull request and every push to `main`. It runs the tests on Linux, builds the release file once, and smoke-tests that same file on Linux (`x86_64` and `aarch64`) and Windows. Windows also runs the test suite. Nothing runs on macOS there, so try a change that concerns it on a Mac: `python3 tests/smoke.py build/proteus.com` takes about two minutes. A new push cancels the run of the older one.

A `v*` tag starts `.github/workflows/release.yml`. It runs the same workflow and publishes the file that passed, after comparing its SHA-256.

The release stops if the docs state another number of tests or program size than the ones it built. Compare them before you tag:

```sh
make test release && python3 scripts/check_docs.py
```

## Benchmarking

```sh
make bench
# or directly:
python3 scripts/bench.py
```

Measures warm startup (`--version`) and peak RSS against other installed coding agent CLIs.
