# D03 — In-Process MCP Server Mode (`proteus serve-mcp`)

| Field | Value |
| :--- | :--- |
| **Design ID** | `D03` |
| **Linear Issue** | `<TBD — [D03] proteus serve-mcp>` |
| **Wave** | `1` (fully parallel; new module, tiny `main.cpp` entry) |
| **Target Files** | New `src/mcp/mcp_server.hpp`, new `src/mcp/mcp_server.cpp`, `Makefile`, `src/main.cpp`, `tests/test_main.cpp` |
| **Shared-Seam Risk** | Very low (standalone subcommand reusing existing pure-C++ tools) |
| **Build / Test** | `make remote-test` + `make remote-release` |

---

## 1. Goal & Non-Goals

### Goal
Flip Proteus inside out: add **`proteus serve-mcp`** so the same single 4.5 MB zero-dependency APE acts as a fast **stdio MCP server** exposing Proteus's native tools to *any* MCP client (Claude Code, Codex, Cursor, `agy`/Pleroma, or another Proteus instance):
- Pure-C++ `read` (with `outline` & `symbol`), `write`, `edit` (with syntax checks & `ReadLedger`), `glob`, `grep`, `web_fetch`, `shell` (optional), and `code_exec` (QuickJS-NG sandbox).
- Optional MCP **Resources** exposing Proteus overlay assets (`/zip/` skills, `AGENTS.md`, session list).
- Governed by Proteus's own `PermissionEngine`, `HookEngine`, `--sandbox`, and SQLite `tool_audit`.

### Non-Goals
- Do **not** implement Streamable HTTP server mode in v1 (keep v1 strictly **stdio newline-delimited JSON-RPC 2.0**; HTTP server is a follow-up if needed).
- Do **not** expose interactive TUI docks or `subagent` by default (headless fail-closed permissions).
- Do **not** pull in any new third-party dependencies (reuse `yyjson`, `tools.*`, `code_mode.*`, `permissions.*`, `hooks.*`, `store.*`).

---

## 2. Existing Seams in Proteus

- **Pure-C++ tool engine (`src/tools/tools.hpp`):**
  - `builtin_tool_specs(shell_spec)` returns full JSON Schemas for all built-ins.
  - `execute_builtin_tool(rt, tool_name, args_json, parent_call_id)` already runs permissions + audit + `ReadLedger` + `SyntaxChecker` + output shaping!
- **QuickJS-NG Code Mode (`src/js/code_mode.hpp`):**
  - `CodeModeEngine::execute(...)` runs arbitrary TS/JS inside an ephemeral sandbox with zero OS/FS globals and full `CodeModeToolDispatcher` governance.
- **Permissions & Sandbox (`src/security/permissions.hpp`):**
  - `PermissionEngine` (`auto`/`ask`/`yolo`, explicit `deny` rules, `set_non_interactive(true)`).
  - `apply_child_os_sandbox(workspace_dir, read_only)`.
- **Overlay & Skills (`src/overlay/overlay.hpp`):**
  - Merged skills, `AGENTS.md`, and `/zip/` assets readable via `OverlayFS`.
- **JSON-RPC reference (`src/mcp/mcp_client.cpp`):**
  - Mirror exact MCP protocol version, `initialize` capabilities, `tools/list`, `tools/call`, `resources/list`, `resources/read`, and `ping` shapes already used by `McpClient`.

---

## 3. Proposed Architecture & Data Structures

### 3.1 New Module: `src/mcp/mcp_server.hpp` / `src/mcp/mcp_server.cpp`

```cpp
namespace proteus {

struct McpServerOptions {
    std::string workspace_dir;
    std::string server_name = "proteus";
    std::string server_version;
    std::vector<std::string> expose_tools;     // empty => safe default toolset
    std::vector<std::string> disable_tools;    // explicit exclusions
    bool read_only = false;                    // exposes only read, glob, grep, web_fetch (+ read-only code_exec)
    bool enable_code_exec = true;              // expose `code_exec` & `tool_search`
    bool enable_shell = false;                 // off by default unless opted in via --allow-shell
    bool enable_resources = true;              // expose overlay skills & AGENTS.md as MCP resources
    bool enable_feedback = true;               // ReadLedger + SyntaxChecker + spill logs
    bool enable_sandbox = false;               // --sandbox (pledge/unveil)
    std::string shell;                         // passed to ToolRuntime
    std::string db_path;                       // optional audit SQLite DB (empty => in-memory/no DB)
    ApprovalMode approval_mode = ApprovalMode::Auto;
};

class McpServer {
public:
    McpServer(McpServerOptions opts,
              const OverlayFS* overlay,
              const HttpClient* http,
              PermissionEngine* permissions,
              Store* store,
              HookEngine* hooks = nullptr);

    // Reads newline-delimited JSON-RPC 2.0 from `in_fd` and writes responses to `out_fd`.
    // Safe for unit tests via pipes/socketpairs as well as STDIN_FILENO/STDOUT_FILENO.
    // All diagnostic logs go to stderr ONLY (never pollute stdout JSON-RPC stream!).
    Status serve_stdio(int in_fd, int out_fd, const std::function<bool()>& should_stop = {});

    // Single-message dispatcher (directly unit-testable without pipes).
    std::string handle_message_json(std::string_view json_line);

private:
    std::string handle_initialize(std::string_view id_json, yyjson_val* params);
    std::string handle_tools_list(std::string_view id_json);
    std::string handle_tools_call(std::string_view id_json, yyjson_val* params);
    std::string handle_resources_list(std::string_view id_json);
    std::string handle_resources_read(std::string_view id_json, yyjson_val* params);
    std::string handle_ping(std::string_view id_json);

    std::vector<ToolSpec> exposed_tool_specs() const;
    bool is_tool_exposed(std::string_view name) const;
    ToolExecutionResult dispatch_tool(const std::string& name,
                                      const std::string& args_json,
                                      const std::string& parent_call_id);

    McpServerOptions opts_;
    const OverlayFS* overlay_ = nullptr;
    const HttpClient* http_ = nullptr;
    PermissionEngine* permissions_ = nullptr;
    Store* store_ = nullptr;
    HookEngine* hooks_ = nullptr;
    ShellTaskManager shell_tasks_;
    BackgroundTracker bg_tracker_;
    ReadLedger read_ledger_;
    SyntaxChecker syntax_checker_;
    std::string session_id_;
    std::string session_tag_;
    std::string spill_dir_;
    std::mutex out_mu_;
    bool initialized_ = false;
};

}  // namespace proteus
```

### 3.2 Protocol Support (JSON-RPC 2.0 over stdio)

- **Framing:** One JSON object per `\n`-terminated line (strip trailing `\r` for Windows pipes). Ignore blank lines cleanly.
- **Methods:**
  - `initialize` — respond with `protocolVersion` (match client if supported, else `"2025-03-26"` / `"2024-11-05"` matching `mcp_client.cpp`), `capabilities: { tools: {}, resources: {} }`, `serverInfo: { name, version }`.
  - `notifications/initialized` — notification (no response emitted).
  - `ping` — returns `{}`.
  - `tools/list` — emits exposed `ToolSpec`s mapped to MCP `{ name, description, inputSchema }`.
  - `tools/call` — dispatches through `HookEngine` (`PreToolUse` / `PostToolUse`), `PermissionEngine`, `tool_audit`, and returns `{ content: [{ type: "text", text }], isError }`.
  - `resources/list` & `resources/read` — exposes:
    - `proteus://skill/<name>` (skill metadata + body)
    - `proteus://instructions` (discovered `AGENTS.md`/`CLAUDE.md`)
    - `proteus://config` (redacted effective config — **never** include `api_key` or headers!)
  - Unknown method -> JSON-RPC error `-32601 Method not found`.
  - Parse error -> JSON-RPC error `-32700 Parse error`.
  - Missing/invalid params -> JSON-RPC error `-32602 Invalid params`.
- **Stdout hygiene:** Redirect/suppress any internal `fprintf(stdout, ...)` paths; enforce `McpServer` logs go exclusively to `stderr`.
- **Windows line endings:** Ensure binary-safe read/write without CRLF corruption on stdio pipes.

---

## 4. Safe Defaults & CLI Surface

### 4.1 CLI Invocation (`src/main.cpp`)
```sh
proteus serve-mcp [options]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-C, --cwd <dir>` | current dir | Workspace root |
| `--read-only` | `false` | Expose only `read`, `glob`, `grep`, `web_fetch` (and optionally read-only `code_exec`) |
| `--allow-shell` | `false` | Opt in to exposing `shell` (and `shell_status`/`shell_output`/`shell_kill`) |
| `--tools <csv>` | safe set | Explicit allowlist (e.g., `--tools read,glob,grep,edit,code_exec`) |
| `--disable-tool <name>` | none | Exclude specific tool (repeatable) |
| `--no-code-mode` | `false` | Omit `tool_search` and `code_exec` |
| `--no-resources` | `false` | Disable `resources/*` endpoints |
| `--no-feedback` | `false` | Disable `ReadLedger` notes / `SyntaxChecker` |
| `--mode <auto\|ask\|yolo>` | `auto` | Non-interactive permission mode (`ask` fails closed on non-allowed tools) |
| `--yolo` | `false` | Allow writes/shell within workspace (explicit `deny` rules still block!) |
| `--sandbox` | `false` | Apply OS `pledge`/`unveil` sandbox when supported |
| `--db <path>` | none | Optional SQLite path for `tool_audit` + `session_kv` |
| `--shell <name\|path>` | `auto` | Override shell backend |

**Default exposed set (no flags):** `read`, `write`, `edit`, `glob`, `grep`, `web_fetch`, `tool_search`, `code_exec` (note: `shell` requires `--allow-shell`, and `subagent`/`update_steps` are excluded unless requested via `--tools`).

### 4.2 Client Config Example (for docs)
```json
{
  "mcpServers": {
    "proteus-tools": {
      "command": "proteus",
      "args": ["serve-mcp", "-C", "/path/to/repo", "--tools", "read,glob,grep,edit,code_exec"]
    }
  }
}
```

### 4.3 `code_exec` Inside `serve-mcp`
When `code_exec` is enabled in `serve-mcp`:
- Nested `tools.*` calls route right back through `McpServer::dispatch_tool()` — enforcing `--read-only`, `--tools`, `--disable-tool`, `PermissionEngine`, `HookEngine`, and `tool_audit` (`parent_call_id` linked!).
- `session.state` works if `--db` is set (or uses an ephemeral in-memory map / temp SQLite DB when omitted).

---

## 5. Edge Cases & Security

1. **Workspace escape protection:** Enforce `resolve_workspace_path` and baseline deny rules for `.env`, `.ssh`, `.aws`, and private keys.
2. **Oversized JSON-RPC lines:** Set a generous line buffer cap (e.g., 16 MiB) and return `-32600` cleanly if exceeded rather than OOMing.
3. **Concurrent requests:** In v1 handle requests sequentially per line (deterministic `ReadLedger` & `SyntaxChecker` ordering), OR support safe cancellation via `notifications/cancelled`. Sequential + `notifications/ping` fast-path is tiny and rock-solid.
4. **Config redaction in `proteus://config`:** Strip `api_key`, `headers`, and token fields before exposing via `resources/read`.
5. **Unity build hygiene:** Prefix any local helpers inside `mcp_server.cpp` with `mcpsrv_` (avoid colliding with `mcp_client.cpp` anonymous-namespace names in `REL_UNITY_CPP`).
6. **Binary-size impact:** Very small (~5–8 KB fat delta); reuses existing tool & JSON machinery.

---

## 6. Implementation Plan

1. Add `src/mcp/mcp_server.hpp` and `src/mcp/mcp_server.cpp`.
2. Add `src/mcp/mcp_server.cpp` to `LIB_SRCS` in `Makefile`.
3. Implement JSON-RPC framing loop (`serve_stdio`) and `handle_message_json`.
4. Wire `dispatch_tool()` to `execute_builtin_tool()`, `CodeModeEngine`, `HookEngine`, `PermissionEngine`, and `Store` audit logging.
5. Wire `resources/list` and `resources/read` with redacted config.
6. Add `cmd_serve_mcp()` dispatch in `src/main.cpp` (before LLM provider resolution — **zero API key required**!).
7. Add tests in `tests/test_main.cpp` (including a real loopback test connecting Proteus's own `McpClient` to `McpServer` or piped `serve_stdio`!).
8. Update `docs/CLI_AND_TUI.md` and `docs/MCP_AND_HOOKS.md`.

---

## 7. Test Plan (`tests/test_main.cpp`)

Add `test_mcp_server_stdio`:
1. `initialize` -> returns valid `protocolVersion`, `capabilities`, `serverInfo`.
2. `ping` -> returns `{}`.
3. `tools/list` with default options includes `read`/`glob`/`grep`/`code_exec` and excludes `shell` and `subagent`.
4. `tools/list` with `--read-only` excludes `write`/`edit`/`shell`.
5. `tools/call` on `read` (with `outline: true`) and `grep` returns expected text and `isError: false`.
6. `tools/call` on disallowed tool returns `isError: true` with clear error message.
7. `tools/call` on `code_exec` invokes nested `tools.read` and honors `--read-only` (nested `tools.write` blocked!).
8. `resources/list` and `resources/read` return skill markdown and redact secret keys in config.
9. Malformed JSON returns `-32700`; unknown method returns `-32601`.
10. Pipe-based `serve_stdio()` handles multiple sequential messages cleanly and exits when EOF arrives on `in_fd`.

---

## 8. Living Docs Updates

- `docs/CLI_AND_TUI.md`: Add `proteus serve-mcp` to Subcommands table and document its flags.
- `docs/MCP_AND_HOOKS.md`: Add a short *"Running Proteus as an MCP Server"* section with JSON config snippet.

---

## 9. Acceptance Criteria

- [ ] `proteus serve-mcp` starts without requiring any LLM API key or provider config.
- [ ] Pure-C++ tools (`read`/`outline`/`symbol`, `glob`, `grep`, `write`, `edit`, `web_fetch`) and `code_exec` work cleanly over stdio JSON-RPC 2.0.
- [ ] `shell` is disabled by default and requires `--allow-shell`.
- [ ] `--read-only` blocks mutations both directly and via nested `code_exec`.
- [ ] Zero non-JSON output ever leaks to `stdout`.
- [ ] `make remote-test` and `make remote-release` pass cleanly.
