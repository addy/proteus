# D05 — Code Mode Self-Authoring Persistent Micro-Tools (`session.promoteTool()`)

| Field | Value |
| :--- | :--- |
| **Design ID** | `D05` |
| **Linear Issue** | `<TBD — [D05] Code Mode persistent micro-tools>` |
| **Wave** | `2` (after Wave 1; shares `code_mode.cpp` / `agent_loop.cpp` carefully with `D06`) |
| **Target Files** | New `src/js/promoted_tools.hpp`, new `src/js/promoted_tools.cpp`, `src/js/code_mode.hpp`, `src/js/code_mode.cpp`, `src/core/agent_loop.cpp`, `src/security/permissions.cpp`, `src/tui/tui_app.cpp` (optional `/tools` list), `Makefile`, `tests/test_main.cpp` |
| **Shared-Seam Risk** | Medium (`code_mode.cpp` binding + `agent_loop.cpp` tool discovery) |
| **Build / Test** | `make remote-test` + `make remote-release` |

---

## 1. Goal & Non-Goals

### Goal
When an agent writes a useful helper inside `code_exec` (e.g., parsing custom test output, summarizing repo metrics, querying a multi-step MCP workflow), let it **promote** that TypeScript/JavaScript function into a **persistent, versioned, reusable micro-tool** stored in `./.proteus/tools/` (project scope) or `~/.proteus/tools/` (user scope) — OR session-only SQLite KV (`scope: "session"`):
- Immediately discoverable in `tool_search` with compact TypeScript signatures generated from its JSON Schema / parameter spec.
- Callable as `await tools.<name>(args)` inside future `code_exec` calls (and optionally directly if marked `expose: "direct"`).
- Governed by the **exact same** `PermissionEngine`, `HookEngine`, and `tool_audit` pipeline as built-in tools (including explicit user approval at promotion time!).

### Non-Goals
- Do **not** let promoted micro-tools escape the ephemeral QuickJS-NG sandbox (no `std`/`os`/direct FS/sockets; they act strictly by orchestrating governed `tools.*` / `mcp.*` calls + pure JS/TS computation).
- Do **not** silently persist arbitrary code to disk without passing a dedicated `PermissionEngine` check (`tool:promote`).
- Do **not** auto-inject all promoted tools directly into the system prompt (default `expose: "codemode"` keeps prompts lean!).

---

## 2. Existing Seams in Proteus

- **`src/js/code_mode.hpp/.cpp`:**
  - Fresh `JSRuntime` per `code_exec`, 64 MiB memory cap, 1 MiB stack cap, interrupt timeout.
  - Already injects `tools.*`, `mcp.*`, `session.state.{get,set,del,keys}`.
  - `search_tools_ts_declarations(builtin_and_plugin_tools, mcp_tools, query, server_filter, max_results)` already generates compact TS signatures from `ToolSpec`.
- **`src/js/ts_stripper.hpp`:**
  - Strips TypeScript types while preserving line numbers.
- **`src/overlay/overlay.hpp`:**
  - 3-layer overlay precedence (`Project` -> `User` -> `/zip/`), so promoted tools can even be bundled inside an Apparatus binary via `proteus pack --add-file`!
- **`src/store/store.hpp`:**
  - `session_kv` supports `scope: "session"` micro-tools with zero filesystem clutter.
- **`src/core/agent_loop.cpp:1335–1390`:**
  - Dispatches `tool_search` and `code_exec` and merges built-in + plugin `ToolSpec`s.

---

## 3. Proposed Architecture & Data Structures

### 3.1 On-Disk Micro-Tool Format (`<layer>/tools/<name>.ts` + metadata header)

Use a single readable `.ts` file per tool with a compact JSON frontmatter comment block (no extra parser dependencies — reuse `yyjson`!):

```ts
/* @proteus-tool
{
  "name": "failing_snapshots",
  "description": "Runs test suite and returns only failing snapshot names with file paths",
  "version": 1,
  "expose": "codemode",
  "read_only": false,
  "schema": {
    "type": "object",
    "properties": {
      "filter": { "type": "string", "description": "Optional test name filter" }
    }
  }
}
*/
export default async function (args: { filter?: string }, ctx: { tools: any; mcp: any; session: any }) {
  const res = await ctx.tools.shell({ command: `pytest ${args.filter ?? ""}` });
  const matches = [...String(res).matchAll(/FAIL\s+(\S+)/g)].map((m) => m[1]);
  return { count: matches.length, failures: matches };
}
```

Why single-file `.ts` with JSON comment block?
- Human-readable, diff-friendly in Git, editable by hand.
- Zero YAML parser needed (`yyjson` parses the JSON header directly).
- Works identically across `/zip/tools/`, `~/.proteus/tools/`, and `./.proteus/tools/`.

### 3.2 New Module: `src/js/promoted_tools.hpp` / `src/js/promoted_tools.cpp`

```cpp
namespace proteus {

enum class ToolPromoteScope {
    Session,  // stored in SQLite session_kv under "__promoted_tool:<name>"
    Project,  // stored in ./.proteus/tools/<name>.ts
    User,     // stored in ~/.proteus/tools/<name>.ts
};

struct PromotedToolDef {
    std::string name;               // [a-z][a-z0-9_]{1,48}, cannot collide with built-in tool names
    std::string description;
    std::string input_schema_json;  // JSON Schema object string
    std::string source_ts;          // full TS/JS module body (without/with header)
    std::string expose = "codemode";// "codemode" | "direct"
    std::string file_path;          // empty for Session scope
    Layer layer = Layer::Project;
    int version = 1;
    bool read_only = false;
    std::string source_sha256;      // integrity digest for audit log
};

class PromotedToolRegistry {
public:
    // Loads promoted tools from OverlayFS (/zip/ -> User -> Project) plus optional Session KV.
    Status reload(const OverlayFS& overlay, Store* store, const std::string& session_id);

    // Validates name, schema JSON, TS syntax (compile-only via QuickJS), and persists tool.
    Result<PromotedToolDef> save_tool(const PromotedToolDef& def,
                                      ToolPromoteScope scope,
                                      const OverlayFS& overlay,
                                      Store* store,
                                      const std::string& session_id);

    Status remove_tool(const std::string& name,
                       ToolPromoteScope scope,
                       const OverlayFS& overlay,
                       Store* store,
                       const std::string& session_id);

    std::vector<PromotedToolDef> list() const;
    std::vector<ToolSpec> tool_specs(bool include_codemode_only) const;
    bool has_tool(const std::string& name) const;
    Result<PromotedToolDef> get(const std::string& name) const;

private:
    mutable std::mutex mu_;
    std::map<std::string, PromotedToolDef> tools_;
};

}  // namespace proteus
```

### 3.3 `session.promoteTool()` Binding in `code_exec`

Inside `code_mode.cpp`:
```ts
await session.promoteTool({
  name: "failing_snapshots",
  description: "Parse failing snapshot names from test run",
  schema: { type: "object", properties: { filter: { type: "string" } } },
  scope: "project",       // "session" (default) | "project" | "user"
  expose: "codemode",     // "codemode" (default) | "direct"
  code: `export default async function(args, { tools, mcp, session }) { ... }`,
  overwrite: false        // increments version when true
});

await session.listPromotedTools();
await session.deletePromotedTool("failing_snapshots", "project");
```

Note on **Permission & Security Gate**:
- Promoting to `"session"` checks `PermissionRequest{"tool:promote", "session:<name>", "Register session micro-tool", source_preview}`.
- Promoting to `"project"` or `"user"` checks `PermissionRequest{"tool:promote", "<path>", "Save persistent micro-tool", source_preview}` with the full TS source shown in the inline approval dock (`sanitize_terminal_preview` applied!).
- Built-in tool names (`read`, `write`, `edit`, `shell`, `code_exec`, `tool_search`, etc.) and plugin tool names **cannot** be shadowed — `save_tool()` rejects collisions.
- **No recursive self-bomb:** Track `nested_depth` across promoted-tool executions (cap `max_nested_depth = 3`).

### 3.4 Execution Semantics

When a promoted tool is invoked (either via `tools.<name>(args)` inside `code_exec`, or directly if `expose == "direct"`):
1. Run `PreToolUse` hook with canonical name `promoted:<name>` (or `<name>`).
2. Run `CodeModeEngine::execute()` with a fresh ephemeral `JSRuntime`, wrapping the promoted module and calling `default(args, { tools, mcp, session })`.
3. Every nested `tools.*` / `mcp.*` call made by the micro-tool STILL goes through `PermissionEngine`, `HookEngine`, and `tool_audit` with `parent_call_id` linked to the micro-tool call!
4. Log `source_sha256` and `version` in `tool_audit.result_summary` or metadata for traceability.

---

## 4. Edge Cases & Details

1. **Compile-only validation on save:** Before writing `.ts` to disk, run `ts_stripper` + `JS_Eval(..., JS_EVAL_FLAG_COMPILE_ONLY)` in a throwaway context so syntax errors fail immediately with clear line numbers instead of leaving broken tools in `./.proteus/tools/`.
2. **Name validation:** Enforce regex `^[a-z][a-z0-9_]{1,48}$`, reject JS prototype pollution keys (`__proto__`, `constructor`, `prototype`, `toString`).
3. **Apparatus `lock_overlay` interaction (when `D04` is merged):** If `lock_overlay` ignores `./.proteus/`, skip loading/saving `Project`-scoped promoted tools automatically.
4. **Binary-size impact:** ~4–6 KB fat delta; reuses QuickJS-NG, `ts_stripper`, `yyjson`, `OverlayFS`, and `Store`.

---

## 5. Implementation Plan

1. Create `src/js/promoted_tools.hpp` and `src/js/promoted_tools.cpp` (parser, serializer, validator, compile-only QuickJS check, overlay + SQLite KV loader).
2. Add `src/js/promoted_tools.cpp` to `LIB_SRCS` in `Makefile`.
3. Extend `CodeModeEngine` to accept `PromotedToolRegistry*` and register `session.promoteTool`, `session.listPromotedTools`, `session.deletePromotedTool` bindings (plus recursion-depth guard).
4. Wire `PromotedToolRegistry` into `AgentLoop`:
   - Reload at `init_session()`.
   - Include promoted tools in `tool_search` (`search_tools_ts_declarations`) and direct `collect_tools()` (for `expose: "direct"`).
   - Dispatch promoted tool calls in `dispatch_tool_governed()`.
5. Add permission rule baseline for `tool:promote` (`Ask` in `auto`/`ask` modes).
6. Add `/promoted` (or extend `/skills`) info view in TUI + `proteus --info` summary line.
7. Add tests in `tests/test_main.cpp`.
8. Update `docs/TOOLS_AND_SAFETY.md` and `docs/ARCHITECTURE.md`.

---

## 6. Test Plan (`tests/test_main.cpp`)

Add `test_code_mode_promoted_tools`:
1. Save a `Session`-scoped tool via `session.promoteTool()`, confirm `tool_search` emits its TS signature, invoke it via `tools.<name>(args)` in a second `code_exec` call, verify return value and `parent_call_id` audit link.
2. Save a `Project`-scoped tool, instantiate a fresh `PromotedToolRegistry` on the same workspace, confirm it reloads from `./.proteus/tools/<name>.ts` with matching metadata & SHA-256.
3. Reject invalid names (`__proto__`, `read`, `Bad-Name`) and syntax-broken TS code.
4. Confirm `overwrite: false` refuses clobbering; `overwrite: true` bumps `version`.
5. Confirm permission deny blocks `tool:promote` and nested `tools.write` inside a promoted tool still obeys `PermissionEngine`.
6. Confirm recursion depth > 3 fails cleanly with explicit error (no stack overflow).
7. Confirm `deletePromotedTool()` removes file/KV entry cleanly.

---

## 7. Living Docs Updates

- `docs/TOOLS_AND_SAFETY.md`: Document `session.promoteTool()`, `.proteus/tools/*.ts` format, scopes (`session`/`project`/`user`), and permission gating.
- `docs/ARCHITECTURE.md`: Add `src/js/promoted_tools.cpp/hpp` to module layout table.

---

## 8. Acceptance Criteria

- [ ] `session.promoteTool()` validates name, schema, and TS syntax before persisting.
- [ ] Promoted tools survive across turns (`session` scope) and across sessions (`project`/`user` scope).
- [ ] Promoted tools appear in `tool_search` immediately with accurate TS signatures.
- [ ] Every promotion and every nested tool call inside a promoted tool is governed by `PermissionEngine`, `HookEngine`, and `tool_audit`.
- [ ] Built-in/plugin tool names and prototype keys cannot be shadowed.
- [ ] `make remote-test` and `make remote-release` pass cleanly.
