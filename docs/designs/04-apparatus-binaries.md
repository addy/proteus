# D04 — Pre-Compiled Project "Apparatus" Binaries & GitHub Recipe Docs

| Field | Value |
| :--- | :--- |
| **Design ID** | `D04` |
| **Linear Issue** | `<TBD — [D04] Apparatus binaries & recipe docs>` |
| **Wave** | `1` (fully parallel; self-contained in `pack/`, `permissions/`, `mcp_client.cpp`, and `docs/recipes/`) |
| **Target Files** | `src/pack/pack.hpp`, `src/pack/pack.cpp`, `src/security/permissions.hpp`, `src/security/permissions.cpp`, `src/mcp/mcp_client.cpp`, `src/overlay/overlay.hpp`, `src/main.cpp`, `docs/recipes/*.md`, `docs/README.md`, `tests/test_main.cpp` |
| **Shared-Seam Risk** | Low |
| **Build / Test** | `make remote-test` + `make remote-release` |

---

## 1. Goal & Non-Goals

### Goal
Extend `proteus pack` from "bundle skills & hooks" into a full **Apparatus compiler** that mints single-file, policy-locked, cross-OS agent binaries for teams, CI, incident response, and code review — **and** ship **recipe-style documentation in `docs/recipes/`** on GitHub so users can copy-paste working Apparatus builds in minutes.

New `proteus pack` capabilities:
1. **`--apparatus-name <name>`** & **`--apparatus-banner <text>`** — stamps `/zip/apparatus.json` manifest (identity, version, description, build timestamp, baked policy hash).
2. **`--lock-policy <policy.json>`** — bakes immutable permission rules (`deny`/`allow`/`ask`), forced `mode` (e.g., `auto` or `ask`), and `lock_yolo: true` (blocks `--yolo` / `/mode yolo` at runtime!) into `/zip/policy.json`.
3. **`--read-only`** — shorthand preset locking out `write`, `edit`, and mutating shell commands (disables `write`/`edit`, enables read-only shell analysis only, blocks `--yolo`).
4. **`--lock-overlay`** — optional strict mode that ignores `./.proteus/` (and optionally `~/.proteus/`) hooks/prompts/configs/MCPs so an untrusted repo cannot override a CI Apparatus's security policy.
5. **`--embed-mcp-cache <mcp-cache.json>`** (plus helper subcommand `proteus mcp dump-schemas`) — caches MCP tool schemas inside `/zip/mcp-schemas.json` so `tool_search` works offline/lazily before connecting MCP servers (lazy connect on first `mcp.<server>.*` call!).
6. **`--verify-pack <file.com>`** — inspects an Apparatus binary's embedded `/zip/apparatus.json`, policy lock, bundled skills/hooks, and verifies `/zip/certs/cacert.pem` integrity and SHA-256 manifest digest.
7. **GitHub Recipe Docs (`docs/recipes/`):** Copy-paste, end-to-end recipes for common Apparatuses (PR Reviewer, Read-Only Repo Oracle, Incident Triage Bot, Secure CI Fixer, Linear/Pleroma Familiar).

### Non-Goals
- Do **not** embed plaintext API keys or OAuth tokens into packed binaries — `--embed-mcp-cache` must strip credentials, and `pack_ape_binary()` must warn/refuse obvious secret keys (`api_key`, `token`, `secret`, `password`) inside packed `config.json`/`mcp.json` unless `--allow-secrets-unsafe` is explicitly passed.
- Do **not** attempt cryptographic Authenticode/codesign signing inside Proteus (document external signing steps in `docs/recipes/` if relevant; SHA-256 manifest hash is for tamper inspection/CI verification).

---

## 2. Existing Seams in Proteus

- **`src/pack/pack.hpp` & `src/pack/pack.cpp`:**
  - `PackOptions` already supports: `source_ape_path`, `output_path`, `add_skills`, `add_hooks`, `add_mcp_json`, `set_prompt_md`, `set_config_json`, `extra_files`.
  - `pack_ape_binary()` copies the APE prefix byte-for-byte, merges existing `/zip/` entries, compresses with `tdefl_compress_mem_to_heap`, and rebuilds the central directory atomically.
- **`src/main.cpp:155–208` (`cmd_pack`):**
  - Parses pack flags cleanly and prints summary stats.
- **`src/security/permissions.hpp`:**
  - `PermissionEngine` evaluates `Deny > Allow > Ask` and exposes `set_mode()`, `set_yolo()`.
- **`src/overlay/overlay.hpp`:**
  - 3-layer overlay: `Layer::Zip` (`/zip/`) -> `Layer::User` -> `Layer::Project`.
- **`src/mcp/mcp_client.hpp`:**
  - `McpToolInfo` holds `{ server_name, name, description, input_schema_json }`.
- **`docs/CONFIGURATION.md:183–209`:**
  - Existing `proteus pack` reference table.

---

## 3. Proposed Architecture & Data Structures

### 3.1 `/zip/apparatus.json` Manifest Format

```json
{
  "schema_version": 1,
  "name": "acme-pr-reviewer",
  "version": "1.0.0",
  "description": "Read-only PR & architecture reviewer with team rubric",
  "base_proteus_version": "0.6.4",
  "read_only": true,
  "lock_yolo": true,
  "lock_overlay": "project",
  "default_mode": "auto",
  "default_print": false,
  "disabled_tools": ["write", "edit", "subagent"],
  "embedded_mcp_cache": true,
  "entries_sha256": {
    "policy.json": "ab12...",
    "prompts/system.md": "cd34..."
  }
}
```

`lock_overlay` values:
- `"none"` *(default)* — normal `/zip/` -> user -> project merging.
- `"project"` — ignores `./.proteus/` hooks, `config.json`, `mcp.json`, `prompts/system.md`, and `policy.json` (still reads `AGENTS.md` as untrusted context unless `--no-instructions`).
- `"all"` — ignores both `./.proteus/` and `~/.proteus/` overrides (only `/zip/` wins; CLI `--api-key`/env auth still works so operators can supply credentials).

### 3.2 `/zip/policy.json` Locked Policy Format

```json
{
  "mode": "auto",
  "lock_yolo": true,
  "lock_mode": true,
  "disabled_tools": ["write", "edit"],
  "allow": [
    { "tool": "shell", "target": "git diff*" },
    { "tool": "shell", "target": "git log*" }
  ],
  "deny": [
    { "tool": "shell", "target": "*curl*" },
    { "tool": "shell", "target": "*rm -rf*" },
    { "tool": "read", "target": "**/.env*" }
  ],
  "ask": [
    { "tool": "mcp:*", "target": "" }
  ]
}
```

Runtime enforcement in `PermissionEngine`:
- Add `set_policy_locked(bool locked, bool lock_yolo, bool lock_mode)` and `add_locked_rule(PermissionRule)` (stored separately from user/SQLite rules so nothing overrides locked `Deny` rules or unlocks `yolo`).
- When `lock_yolo` is true: passing `--yolo`, `--mode yolo`, or `/mode yolo` logs a clear warning/error and keeps the locked mode.
- When `lock_mode` is true: `/mode` and `--mode` cannot downgrade stricter mode rules.
- When `read_only` is true in `apparatus.json`: enforce `write`, `edit` disabled and `shell` restricted to `is_readonly_shell_command()` (unless explicitly allowlisted by `policy.json` — wait: for true safety, `read_only` MUST reject non-readonly shell even in `yolo`).

### 3.3 Secret-Leak Preflight Guard in `pack_ape_binary()`

Before writing the output APE, scan JSON entries being added (`config.json`, `mcp.json`, `mcp-schemas.json`) for literal non-env values matching keys like `api_key`, `token`, `secret`, `password`, `authorization` (allowing `"${ENV_VAR}"` placeholders and empty strings). Return `Status::Err("Refusing to pack potential literal secret in ...")` unless `opts.allow_secrets_unsafe` is true.

### 3.4 Embedded MCP Schema Cache (`/zip/mcp-schemas.json`)

- Add CLI helper: `proteus mcp dump-schemas [--mcp-config <path>] -o mcp-schemas.json` (connects to configured servers, calls `list_tools()`, writes `{ "servers": { "<name>": [ { name, description, inputSchema } ] } }`).
- `McpManager` loads `/zip/mcp-schemas.json` on startup if present:
  - `tool_search` immediately sees cached schemas even before a server is spawned/connected!
  - First actual call to `mcp.<server>.<tool>()` triggers lazy `connect()` automatically.
  - Note: if a live server connects and returns fresh schemas, live schemas override the cached snapshot.

### 3.5 Extended `PackOptions` (`src/pack/pack.hpp`)

```cpp
std::string apparatus_name;
std::string apparatus_version;
std::string apparatus_description;
std::string lock_policy_json;      // path -> /zip/policy.json
std::string embed_mcp_cache_json;  // path -> /zip/mcp-schemas.json
std::string lock_overlay;          // "none", "project", "all"
std::vector<std::string> disable_tools;
bool read_only = false;
bool lock_yolo = false;
bool allow_secrets_unsafe = false;
bool verify_only = false;
```

Also allow `--manifest <apparatus-spec.json>` (declarative pack recipe file!) so teams can check a 20-line `apparatus.json` into Git and build reproducibly in CI with `proteus pack --manifest ./apparatus.json -o dist/my-agent.com`.

---

## 4. GitHub Recipe-Style Documentation Plan (`docs/recipes/`)

Part of `D04` deliverable is **committed, recipe-style documentation** ready to browse directly on GitHub:

```text
docs/recipes/
├── README.md                  # Index + "Anatomy of an Apparatus" + quick decision table
├── pr-reviewer.md             # Read-only PR reviewer (local CLI + GitHub Actions CI step)
├── repo-oracle.md             # Zero-mutation codebase Q&A binary for onboarding engineers
├── incident-triage.md         # Locked-policy SRE triage bot with embedded MCP schema cache
├── ci-fixer.md                # Sandboxed CI test-repair agent (--lock-overlay project)
└── team-familiar.md           # Shared Pleroma/Linear Familiar with baked team skills & hooks
```

Each recipe follows the exact same crisp format:
1. **What it builds** (1-paragraph pitch + threat model / policy summary)
2. **Files to create** (copy-pasteable `system.md`, `policy.json`, `SKILL.md`, `apparatus.json`)
3. **Build command** (exact `proteus pack ... -o <name>.com` command)
4. **Verify command** (`proteus pack --verify <name>.com` expected output)
5. **How to run it** (interactive, `--print`, GitHub Actions YAML snippet where relevant)
6. **Hardening & customization notes** (how to supply keys safely via env vars, cross-OS notes, Windows/macOS caveat)

Update `docs/README.md` to link to `docs/recipes/README.md` under Guides.

---

## 5. Implementation Plan

1. Extend `PackOptions` / `PackResult` in `src/pack/pack.hpp` and add `inspect_ape_binary(path)` for `--verify`.
2. Implement manifest generation (`apparatus.json` with SHA-256 entry digests using existing `mbedTLS`/auth SHA-256 helper), `--manifest` loader, and secret-leak preflight scanner in `src/pack/pack.cpp`.
3. Add `/zip/apparatus.json` and `/zip/policy.json` loading in `src/overlay/overlay.hpp/.cpp` (honoring `lock_overlay`: `"none"`, `"project"`, `"all"`).
4. Add `set_policy_locked()` + `read_only` shell enforcement + `lock_yolo` / `lock_mode` enforcement in `src/security/permissions.hpp/.cpp`.
5. Add `/zip/mcp-schemas.json` loading + lazy schema surfacing in `src/mcp/mcp_client.hpp/.cpp`, plus `proteus mcp dump-schemas` in `src/main.cpp`.
6. Update `cmd_pack()` and startup banner / `proteus --info` in `src/main.cpp` to display Apparatus name/version/policy lock when running a packed Apparatus.
7. Write `docs/recipes/*.md` and link from `docs/README.md` and `docs/CONFIGURATION.md`.
8. Add tests in `tests/test_main.cpp`.

---

## 6. Test Plan (`tests/test_main.cpp`)

Add `test_apparatus_pack_and_policy_lock`:
1. Pack a test binary with `--read-only --lock-policy ... --lock-overlay project --apparatus-name test-bot`, verify `inspect_ape_binary()` validates all SHA-256 entry digests and `/zip/certs/cacert.pem` remains readable.
2. Secret-leak guard rejects a `config.json` containing `"api_key": "sk-live-12345"` and accepts `"api_key": "${OPENAI_API_KEY}"`.
3. Locked policy prevents `set_yolo(true)` / `--mode yolo` and blocks locked `Deny` rules even in `Yolo` mode.
4. `read_only` Apparatus blocks `write`/`edit` and rejects non-readonly shell pipelines.
5. `lock_overlay: "project"` ignores a hostile `./.proteus/hooks.json` or `./.proteus/config.json` while keeping `/zip/` intact.
6. Embedded `/zip/mcp-schemas.json` is discoverable by `search_tools_ts_declarations` without connecting a live MCP server.
7. `--manifest` round-trips cleanly and produces identical manifest fields.

---

## 7. Living Docs Updates

- `docs/recipes/README.md` + 5 recipe files (core deliverable).
- `docs/README.md`: Add row for `Recipes & Apparatuses` pointing to `docs/recipes/README.md`.
- `docs/CONFIGURATION.md`: Extend the `proteus pack` flag table with new Apparatus flags.
- `docs/TOOLS_AND_SAFETY.md`: Mention locked policies & `read_only` Apparatus enforcement.

---

## 8. Acceptance Criteria

- [ ] `proteus pack` supports `--apparatus-name`, `--apparatus-version`, `--lock-policy`, `--read-only`, `--lock-overlay`, `--embed-mcp-cache`, `--manifest`, and `--verify`.
- [ ] Secret-leak preflight rejects literal secrets unless `--allow-secrets-unsafe`.
- [ ] Runtime enforces `lock_yolo`, `lock_mode`, `read_only`, and `lock_overlay` deterministically.
- [ ] `proteus mcp dump-schemas` + embedded `/zip/mcp-schemas.json` enable offline `tool_search`.
- [ ] `docs/recipes/` contains index + 5 tested, copy-paste-ready recipe guides linked from `docs/README.md`.
- [ ] `make remote-test` and `make remote-release` pass cleanly.
