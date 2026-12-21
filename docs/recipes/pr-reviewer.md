# Recipe: PR Reviewer Apparatus

## 1. What It Builds

A single, read-only **`pr-reviewer.com`** binary that reviews pull request diffs locally or in GitHub Actions. Its locked policy disables `write`, `edit`, and `subagent`, blocks mutating shell commands and outbound download tools (`curl`/`wget`), refuses `--yolo`, and sets `lock_overlay: "project"` so untrusted `./.proteus/hooks.json`, `./.proteus/config.json`, or `./.proteus/mcp.json` committed inside a pull request cannot hijack the reviewer.

## 2. Files to Create

**`system.md`**

```markdown
You are a concise, strict senior code reviewer.
Use `git diff`, `git log`, `read`, and `grep` to inspect changes.
Report correctness bugs, security vulnerabilities, race conditions, and missing tests
with exact file paths and line numbers. Never attempt to modify files.
```

**`policy.json`**

```json
{
  "mode": "auto",
  "lock_yolo": true,
  "lock_mode": true,
  "read_only": true,
  "disabled_tools": ["write", "edit", "subagent"],
  "deny": [
    { "tool": "shell", "target": "*curl*" },
    { "tool": "shell", "target": "*wget*" },
    { "tool": "shell", "target": "*git push*" }
  ],
  "allow": [
    { "tool": "shell", "target": "git diff*" },
    { "tool": "shell", "target": "git log*" },
    { "tool": "shell", "target": "git status*" }
  ]
}
```

**`skills/pr-checklist/SKILL.md`**

```markdown
---
name: pr-checklist
description: Standard security and correctness review checklist
---
1. Check boundary validation, auth/authz checks, and error handling.
2. Check for hardcoded secrets, unsafe shell interpolation, or path traversal.
3. Verify new behavior has focused unit tests.
```

**`apparatus-spec.json`**

```json
{
  "name": "pr-reviewer",
  "version": "1.0.0",
  "description": "Read-only pull request reviewer for local CLI and CI",
  "banner": "PR Reviewer (read-only, project overlay locked)",
  "prompt": "system.md",
  "policy": "policy.json",
  "skills": ["skills/pr-checklist"],
  "read_only": true,
  "lock_yolo": true,
  "lock_mode": true,
  "lock_overlay": "project",
  "default_print": true,
  "output": "dist/pr-reviewer.com"
}
```

## 3. Build Command

```sh
proteus pack --manifest apparatus-spec.json
```

(Or directly via CLI flags: `proteus pack --apparatus-name pr-reviewer --apparatus-version 1.0.0 --set-prompt system.md --lock-policy policy.json --add-skill skills/pr-checklist --read-only --lock-yolo --lock-mode --lock-overlay project --default-print -o dist/pr-reviewer.com`.)

## 4. Verify Command

```sh
proteus pack --verify dist/pr-reviewer.com
```

Expected highlights:

```text
  CA bundle:    OK (...)
  Policy lock:  present (/zip/policy.json)
  Apparatus:    pr-reviewer 1.0.0
  Overlay lock: project
  Flags:        read_only=true lock_yolo=true lock_mode=true default_print=true
  Skills:       1
    - pr-checklist
  SHA-256:      OK
```

## 5. How to Run It

**Local interactive or one-shot:**

```sh
export ANTHROPIC_API_KEY="sk-ant-..."
./dist/pr-reviewer.com "Review changes in git diff origin/main...HEAD"
./dist/pr-reviewer.com --tui -i "Review my staged changes"
```

**GitHub Actions step:**

```yaml
- name: Review PR Diff
  env:
    ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
  run: |
    ./dist/pr-reviewer.com "Review changes in git diff origin/main...HEAD"
```

## 6. Hardening & Customization Notes

- Supply credentials strictly through environment variables (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`) — `proteus pack` blocks literal secrets unless `--allow-secrets-unsafe` is passed.
- Passing `--yolo` or `--mode yolo` prints a warning and keeps the locked mode.
- On Linux/OpenBSD, add `--sandbox` to enable `pledge`/`unveil` OS restrictions alongside policy locks; on Windows and macOS, Proteus enforces the permission engine + QuickJS sandbox rules-only mode.
