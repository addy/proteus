# Recipe: Repo Oracle Apparatus

## 1. What It Builds

A zero-mutation **`repo-oracle.com`** binary for onboarding engineers and answering architecture questions against any codebase. `read_only: true`, `disabled_tools: ["write", "edit", "web_fetch", "subagent"]`, and `lock_overlay: "all"` guarantee that neither repository `./.proteus/` files nor a user's `~/.proteus/` config can alter the assistant's prompt, disable read-only enforcement, or exfiltrate code.

## 2. Files to Create

**`system.md`**

```markdown
You are a codebase onboarding oracle.
Answer questions accurately using `read` (prefer `outline: true` and `symbol`),
`grep`, `glob`, and read-only `git` commands. Always cite exact `path:line`
references. Never modify files or fetch external URLs.
```

**`policy.json`**

```json
{
  "mode": "auto",
  "lock_yolo": true,
  "lock_mode": true,
  "read_only": true,
  "disabled_tools": ["write", "edit", "web_fetch", "subagent"],
  "deny": [
    { "tool": "web_fetch", "target": "*" },
    { "tool": "shell", "target": "*curl*" },
    { "tool": "shell", "target": "*wget*" }
  ]
}
```

**`skills/arch-tour/SKILL.md`**

```markdown
---
name: arch-tour
description: Produce a concise architecture walkthrough of the current repository
---
1. Map top-level directories with `glob`.
2. Identify build entry points, main binary targets, and test suites.
3. Explain request/data flow with exact `file:line` citations.
```

**`apparatus-spec.json`**

```json
{
  "name": "repo-oracle",
  "version": "1.0.0",
  "description": "Zero-mutation codebase Q&A binary for onboarding",
  "banner": "Repo Oracle (read-only, overlay locked to /zip/)",
  "prompt": "system.md",
  "policy": "policy.json",
  "skills": ["skills/arch-tour"],
  "read_only": true,
  "lock_yolo": true,
  "lock_mode": true,
  "lock_overlay": "all",
  "output": "dist/repo-oracle.com"
}
```

## 3. Build Command

```sh
proteus pack --manifest apparatus-spec.json
```

## 4. Verify Command

```sh
proteus pack --verify dist/repo-oracle.com
```

Expected highlights:

```text
  CA bundle:    OK (...)
  Policy lock:  present (/zip/policy.json)
  Apparatus:    repo-oracle 1.0.0
  Overlay lock: all
  Flags:        read_only=true lock_yolo=true lock_mode=true default_print=false
  Disabled:     write, edit, web_fetch, subagent
  Skills:       1
    - arch-tour
  SHA-256:      OK
```

## 5. How to Run It

**Interactive TUI (default on TTY):**

```sh
export OPENAI_API_KEY="sk-..."
./dist/repo-oracle.com -C /path/to/repo
```

**Single-question CLI:**

```sh
OPENAI_API_KEY="sk-..." ./dist/repo-oracle.com \
  -C /path/to/repo --no-mcp --print "Where is authentication handled?"
```

## 6. Hardening & Customization Notes

- For fully air-gapped environments, add a `config.json` pointing to a local Ollama/vLLM endpoint (`"base_url": "http://127.0.0.1:11434/v1"`, `"api_key": ""`, `"api_key_env": "LOCAL_LLM_KEY"`) via `--set-config`.
- Because `lock_overlay` is `"all"`, SQLite session history still lives in `~/.proteus/state.db` while all `~/.proteus/` and `./.proteus/` prompts, configs, hooks, and MCP configs are ignored.
- On Windows, run `.\dist\repo-oracle.com` directly; on Linux/macOS, `chmod +x` if needed after download.
