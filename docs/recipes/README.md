# Proteus Apparatus Recipes

Ship a **single, cross-platform AI agent binary** (`x86_64` + `aarch64`, Linux / macOS / Windows / FreeBSD) with zero Python, Node, or Docker runtime requirements.

## Anatomy of an Apparatus

An **Apparatus** is a customized `proteus.com` compiled via `proteus pack`:

| Embedded Entry | Purpose |
|---|---|
| `/zip/apparatus.json` | Identity (`name`, `version`, `description`, `banner`), lock flags, `base_proteus_version`, `built_at`, and SHA-256 digests of every added entry |
| `/zip/policy.json` | Locked `Deny`/`Ask`/`Allow` rules, `mode`, `lock_yolo`, `lock_mode`, `read_only`, and `disabled_tools` enforced before CLI flags or SQLite rules |
| `/zip/prompts/system.md` | Role-specific system prompt |
| `/zip/config.json` | Default provider/model config (credentials via `api_key_env` or `${ENV_VAR}` only) |
| `/zip/mcp.json` | Default MCP server definitions (credentials via `${ENV_VAR}` only) |
| `/zip/mcp-schemas.json` | Credential-free MCP tool schema cache enabling instant offline `tool_search` |
| `/zip/skills/<name>/SKILL.md` | Bundled team workflows and reference files |
| `/zip/hooks/` / `/zip/hooks.json` | Bundled JS/TS plugins and shell hooks |
| `/zip/certs/cacert.pem` | Preserved Mozilla CA bundle for native mbedTLS HTTPS |

**Safety guarantees:**
- **Secret-leak preflight guard** refuses literal values for `api_key`, `token`, `secret`, `password`, `authorization`, etc. unless empty or `${ENV_VAR}` (bypass only with `--allow-secrets-unsafe`).
- **Deterministic policy & overlay locks** (`lock_yolo`, `lock_mode`, `read_only`, `lock_overlay`: `"none"` / `"project"` / `"all"`) cannot be bypassed by `--yolo`, `--mode yolo`, `/mode yolo`, or untrusted `./.proteus/` files.
- **SHA-256 integrity verification** via `proteus pack --verify <app.com>`.

## Quick Decision Table

| Recipe | Goal | `read_only` | `lock_overlay` | `lock_yolo` | Embedded MCP Cache |
|---|---|---:|---|---:|---:|
| **[PR Reviewer](pr-reviewer.md)** | Read-only PR diff review (local CLI & GitHub Actions) | `true` | `project` | `true` | Optional |
| **[Repo Oracle](repo-oracle.md)** | Zero-mutation codebase Q&A binary for onboarding | `true` | `all` | `true` | No |
| **[Incident Triage](incident-triage.md)** | Locked SRE diagnostics with cached MCP schemas | `true` | `project` | `true` | Yes |
| **[CI Fixer](ci-fixer.md)** | Sandboxed CI test-repair agent | `false` | `project` | `true` | No |
| **[Team Familiar](team-familiar.md)** | Shared Pleroma/Linear agent with baked skills & hooks | `false` | `none` | `false` | Yes |

## Packaging via GitHub Releases

Check your recipe (`apparatus-spec.json`, `system.md`, `policy.json`, `skills/`) into a repository and mint artifacts on every tag:

```yaml
name: Build Apparatus
on:
  push:
    tags: ["v*"]

jobs:
  pack:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Download base Proteus APE
        run: |
          curl -fSL -o proteus.com \
            https://github.com/your-org/proteus/releases/latest/download/proteus.com
          chmod +x proteus.com
      - name: Mint and verify Apparatus
        run: |
          ./proteus.com pack --source ./proteus.com --manifest ./apparatus-spec.json -o ./dist/my-app.com
          ./proteus.com pack --verify ./dist/my-app.com
      - uses: softprops/action-gh-release@v2
        with:
          files: dist/my-app.com
```

## Related Guides

- [Configuration & Packaging (`proteus pack` flag reference)](../CONFIGURATION.md#custom-binaries-with-proteus-pack)
- [Tools, Code Mode & Safety (Apparatus policy locks)](../TOOLS_AND_SAFETY.md#apparatus-policy-locks)
- [MCP, Hooks & Skills](../MCP_AND_HOOKS.md)
