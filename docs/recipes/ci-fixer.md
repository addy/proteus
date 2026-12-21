# Recipe: CI Fixer Apparatus

## 1. What It Builds

A sandboxed **`ci-fixer.com`** agent for diagnosing and proposing minimal patches when CI tests fail. Unlike `pr-reviewer`, it allows workspace `read`/`edit`/`write` and build/test commands, while locking `lock_yolo: true`, `lock_mode: true`, `lock_overlay: "project"`, and denying `git push`, `curl`, `wget`, and `rm -rf` so untrusted repo config cannot escalate privileges or push directly to protected branches.

## 2. Files to Create

**`system.md`**

```markdown
You are a CI test-repair specialist.
Reproduce the failing test, isolate the root cause, apply the smallest possible
fix with `edit`, and re-run the test suite to confirm it passes.
Never skip or delete assertions, and never attempt `git push` or network downloads.
```

**`policy.json`**

```json
{
  "mode": "auto",
  "lock_yolo": true,
  "lock_mode": true,
  "read_only": false,
  "disabled_tools": ["web_fetch"],
  "allow": [
    { "tool": "edit", "target": "**/src/**" },
    { "tool": "edit", "target": "**/tests/**" },
    { "tool": "write", "target": "**/src/**" },
    { "tool": "write", "target": "**/tests/**" },
    { "tool": "shell", "target": "make test*" },
    { "tool": "shell", "target": "pytest*" },
    { "tool": "shell", "target": "npm test*" },
    { "tool": "shell", "target": "cargo test*" },
    { "tool": "shell", "target": "git status*" },
    { "tool": "shell", "target": "git diff*" }
  ],
  "deny": [
    { "tool": "shell", "target": "*git push*" },
    { "tool": "shell", "target": "*curl*" },
    { "tool": "shell", "target": "*wget*" },
    { "tool": "shell", "target": "*rm -rf /*" }
  ],
  "ask": [
    { "tool": "shell", "target": "*git reset*" }
  ]
}
```

**`skills/minimal-fix/SKILL.md`**

```markdown
---
name: minimal-fix
description: Discipline for minimal, verified CI repairs
---
1. Read the full test failure output before editing.
2. Prefer fixing the bug at its source over adding workarounds.
3. Re-run the affected test target and summarize `git diff --stat`.
```

**`apparatus-spec.json`**

```json
{
  "name": "ci-fixer",
  "version": "1.0.0",
  "description": "Sandboxed CI test-repair agent with project overlay locked",
  "banner": "CI Fixer (overlay=project, yolo locked)",
  "prompt": "system.md",
  "policy": "policy.json",
  "skills": ["skills/minimal-fix"],
  "read_only": false,
  "lock_yolo": true,
  "lock_mode": true,
  "lock_overlay": "project",
  "default_mode": "auto",
  "default_print": true,
  "output": "dist/ci-fixer.com"
}
```

## 3. Build Command

```sh
proteus pack --manifest apparatus-spec.json
```

## 4. Verify Command

```sh
proteus pack --verify dist/ci-fixer.com
```

Expected highlights:

```text
  CA bundle:    OK (...)
  Policy lock:  present (/zip/policy.json)
  Apparatus:    ci-fixer 1.0.0
  Overlay lock: project
  Flags:        read_only=false lock_yolo=true lock_mode=true default_print=true
  Skills:       1
    - minimal-fix
  SHA-256:      OK
```

## 5. How to Run It

**Local repair loop:**

```sh
export OPENAI_API_KEY="sk-..."
./dist/ci-fixer.com "Fix the failing unit tests reported by make test"
```

**GitHub Actions (propose patch as artifact without pushing):**

```yaml
- name: Attempt Automated Test Repair
  if: failure()
  env:
    OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
  run: |
    ./dist/ci-fixer.com --sandbox "Diagnose and patch the failing test target"
    git diff > ci-fix.patch
```

## 6. Hardening & Customization Notes

- Pass credentials strictly via env vars; `proteus pack` blocks literal secrets unless `--allow-secrets-unsafe` is passed.
- Because `lock_overlay` is `"project"`, a malicious `./.proteus/hooks.json` in the branch cannot execute arbitrary scripts at startup or bypass locked `Deny` rules.
- On Linux/OpenBSD, `--sandbox` enables `pledge`/`unveil`; on Windows and macOS, Proteus enforces the permission engine + QuickJS sandbox rules-only mode.
