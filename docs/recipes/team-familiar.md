# Recipe: Team Familiar Apparatus

## 1. What It Builds

A shared **`team-familiar.com`** binary for day-to-day engineering work with your team's Pleroma/Linear MCP config, credential-free embedded MCP schema cache, coding-standard skills, and a bundled TypeScript hook plugin. `lock_overlay: "none"` intentionally lets engineers layer their own `~/.proteus/` preferences and repo `./.proteus/` skills on top of the team baseline.

## 2. Files to Create

**`system.md`**

```markdown
You are a team engineering Familiar.
Follow bundled team skills, keep changes minimal and well-tested, and use
`tool_search` + `code_exec` to interact with Linear/Pleroma MCP tools efficiently.
```

**`mcp.json`** (uses `${ENV_VAR}` placeholders only)

```json
{
  "mcpServers": {
    "linear": {
      "url": "https://mcp.linear.app/mcp",
      "headers": {
        "Authorization": "Bearer ${LINEAR_API_KEY}"
      }
    }
  }
}
```

**`hooks/team-status.ts`**

```typescript
export default function (agent: any) {
  agent.setStatusSlot("team", "familiar-v1");
}
```

**`skills/pr-conventions/SKILL.md`**

```markdown
---
name: pr-conventions
description: Team commit, PR, and testing conventions
---
1. Use concise imperative commit messages referencing the issue ID.
2. Run the project's test and release targets before reporting done.
3. Update matching living docs in the same PR when CLI flags or config change.
```

Dump the credential-free MCP schema cache before packing:

```sh
proteus mcp dump-schemas --mcp-config ./mcp.json -o ./mcp-schemas.json
```

**`apparatus-spec.json`**

```json
{
  "name": "team-familiar",
  "version": "1.0.0",
  "description": "Shared engineering Familiar with team skills, hooks, and MCP schemas",
  "banner": "Team Familiar v1.0.0",
  "prompt": "system.md",
  "mcp": "mcp.json",
  "mcp_cache": "mcp-schemas.json",
  "skills": ["skills/pr-conventions"],
  "hooks": ["hooks/team-status.ts"],
  "lock_overlay": "none",
  "output": "dist/team-familiar.com"
}
```

## 3. Build Command

```sh
proteus pack --manifest apparatus-spec.json
```

## 4. Verify Command

```sh
proteus pack --verify dist/team-familiar.com
```

Expected highlights:

```text
  CA bundle:    OK (...)
  MCP schemas:  present (/zip/mcp-schemas.json)
  Apparatus:    team-familiar 1.0.0
  Overlay lock: none
  Flags:        read_only=false lock_yolo=false lock_mode=false default_print=false
  Skills:       1
    - pr-conventions
  Hooks:        1
    - hooks/team-status.ts
  SHA-256:      OK
```

## 5. How to Run It

**Interactive TUI:**

```sh
export ANTHROPIC_API_KEY="sk-ant-..."
export LINEAR_API_KEY="lin_api_..."
./dist/team-familiar.com
```

**Inspect bundled skills, hook status slot, and overlay:**

```sh
./dist/team-familiar.com --info
```

## 6. Hardening & Customization Notes

- Supply all API keys and MCP tokens via environment variables (or run `team-familiar auth linear` to cache OAuth 2.1 tokens in `~/.proteus/state.db`).
- If you want to distribute a stricter variant for contractors or CI, switch `lock_overlay` to `"project"` and add `"policy": "policy.json"` with `"lock_yolo": true`.
- The single `.com` binary runs natively across Linux, macOS, Windows, and FreeBSD (`x86_64` + `aarch64`); on Windows and macOS, `--sandbox` operates in rules-only mode.
