# Recipe: Incident Triage Apparatus

## 1. What It Builds

A locked-policy SRE **`incident-triage.com`** binary with bundled diagnostic runbooks and a **credential-free embedded MCP schema cache** (`/zip/mcp-schemas.json`). On-call engineers can immediately discover observability/ticket MCP tools via `tool_search` before spawning or authenticating servers, while `read_only: true`, `lock_yolo: true`, and explicit SQL/shell `Deny` rules prevent destructive actions under incident pressure.

## 2. Files to Create

**`system.md`**

```markdown
You are an incident triage SRE assistant.
Follow the `oncall-triage` skill: gather read-only evidence (logs, metrics,
recent deploys), summarize timeline and suspected root cause, and propose safe
mitigation steps. Never run destructive or mutating commands.
```

**`policy.json`**

```json
{
  "mode": "auto",
  "lock_yolo": true,
  "lock_mode": true,
  "read_only": true,
  "disabled_tools": ["write", "edit"],
  "deny": [
    { "tool": "shell", "target": "*DROP *" },
    { "tool": "shell", "target": "*DELETE *" },
    { "tool": "shell", "target": "*TRUNCATE *" },
    { "tool": "shell", "target": "*kubectl delete*" }
  ],
  "ask": [
    { "tool": "mcp:*", "target": "" }
  ]
}
```

**`mcp.json`** (uses `${ENV_VAR}` placeholders only — no literal tokens)

```json
{
  "mcpServers": {
    "observability": {
      "url": "https://mcp.internal.example/obs",
      "headers": {
        "Authorization": "Bearer ${OBS_MCP_TOKEN}"
      }
    }
  }
}
```

**`skills/oncall-triage/SKILL.md`**

```markdown
---
name: oncall-triage
description: Read-only incident timeline and root-cause diagnostics
---
1. Check error rate spikes and latency percentiles over the last 30 minutes.
2. Correlate against recent deploys or config changes.
3. Emit a crisp incident summary with hypothesis, evidence, and rollback options.
```

First dump a credential-free schema snapshot from the live MCP server:

```sh
proteus mcp dump-schemas --mcp-config ./mcp.json -o ./mcp-schemas.json
```

**`apparatus-spec.json`**

```json
{
  "name": "incident-triage",
  "version": "1.0.0",
  "description": "Locked SRE triage bot with embedded MCP schema cache",
  "banner": "Incident Triage Mode (read-only, MCP schemas cached)",
  "prompt": "system.md",
  "policy": "policy.json",
  "mcp": "mcp.json",
  "mcp_cache": "mcp-schemas.json",
  "skills": ["skills/oncall-triage"],
  "read_only": true,
  "lock_yolo": true,
  "lock_mode": true,
  "lock_overlay": "project",
  "output": "dist/incident-triage.com"
}
```

## 3. Build Command

```sh
proteus pack --manifest apparatus-spec.json
```

## 4. Verify Command

```sh
proteus pack --verify dist/incident-triage.com
```

Expected highlights:

```text
  CA bundle:    OK (...)
  Policy lock:  present (/zip/policy.json)
  MCP schemas:  present (/zip/mcp-schemas.json)
  Apparatus:    incident-triage 1.0.0
  Overlay lock: project
  Flags:        read_only=true lock_yolo=true lock_mode=true default_print=false
  Skills:       1
    - oncall-triage
  SHA-256:      OK
```

## 5. How to Run It

**Interactive TUI:**

```sh
export ANTHROPIC_API_KEY="sk-ant-..."
export OBS_MCP_TOKEN="tok_..."
./dist/incident-triage.com --tui -i "Run oncall-triage for checkout-api 5xx spike"
```

**Headless report:**

```sh
./dist/incident-triage.com --print "Summarize last 15m 5xx errors by service"
```

## 6. Hardening & Customization Notes

- `proteus mcp dump-schemas` strips server URLs, headers, env vars, and OAuth tokens — safe to commit `mcp-schemas.json` to git.
- At startup, `tool_search` sees all cached tools immediately; the first `code_exec` call to `mcp.observability.<tool>()` lazily connects the server and swaps in live schemas.
- Locked `ask` on `mcp:*` cannot be bypassed by persistent SQLite `AllowAlways` rules.
- On Windows/macOS, `--sandbox` runs in rules-only mode (Linux/OpenBSD add `pledge`/`unveil`).
