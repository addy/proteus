# MCP, Hooks & Skills

## MCP Configuration (`mcp.json`)

Configure MCP servers in `~/.proteus/mcp.json`, `./.proteus/mcp.json`, `/zip/mcp.json`, or via `--mcp-config <path>` (use `--strict-mcp-config` to ignore all other layers). A project's `mcp.json` is used only after you [trust the project](TOOLS_AND_SAFETY.md#project-trust):

```json
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": { "GITHUB_TOKEN": "${GITHUB_TOKEN}" },
      "expose": "codemode"
    },
    "docs": {
      "url": "https://mcp.example.com/mcp",
      "headers": { "X-Team": "platform" },
      "expose": "codemode"
    }
  }
}
```

If several of these files have an entry for the same server, the entries are merged field by field. A project's entry is never mixed with yours:

- With a `url` or `command`, it replaces your entry completely.
- Without them, it can only switch your server with `disabled` and `expose`.
- It can't replace a server that the `--mcp-config` file names.

### Server Options

| Field | Transport | Description |
|---|---|---|
| `command`, `args`, `env` | `stdio` | Child process JSON-RPC over newline-delimited stdin/stdout. `command` is a name on `PATH`, such as `npx` (on Windows, too), or a path. See [how programs are started](TOOLS_AND_SAFETY.md#how-programs-are-started) |
| `url`, `headers` | `Streamable HTTP` | HTTP POST JSON-RPC with SSE response streaming and `Mcp-Session-Id` tracking. `MCP-Protocol-Version` is the version that the server has answered with |
| `expose` | Both | `"codemode"` *(default)*, `"direct"`, or `"both"` |
| `timeout` | Both | [How long a call may take](#how-long-a-call-may-take), in milliseconds. The default is `60000`, the least is `1000` |
| `disabled` | Both | Set `true` in a higher overlay layer to disable a baked-in server |
| `oauth` | `Streamable HTTP` | Optional OAuth 2.1 overrides |

Proteus says so when it starts if it can't read the file, or if there is a name or a value in it that it doesn't know. See [Mistakes in Your Files](CONFIGURATION.md#mistakes-in-your-files). A server stays off if its `args` aren't a list of texts, or if `disabled` is neither `true` nor `false`. With wrong `args`, it does so until a later file has right ones: `"disabled": false` alone doesn't start it. If an entry has both a `command` and a `url`, only the `command` counts. `type`, which other programs need, isn't used here. `proteus --info` lists the servers, and which file each of their settings is from.

### How Long a Call May Take

A server has one minute to carry out a call, or as long as its `timeout` says. The time in which it reads the request counts, too. The clock starts again when the server reports progress (`notifications/progress`). It stands still while the server waits for you or the model, and starts again with the answer.

A server that keeps reporting progress has one hour in total, or its `timeout` if that is longer.

When the time is up, the call fails, and Proteus tells the server to stop (`notifications/cancelled`). **Esc** does the same at once. The call isn't sent again. The error tells the model that the server may have carried it out.

Connecting to a server has a limit of its own, 10 to 20 seconds, and then it has 30 seconds to list its tools. Whenever a start has to wait for servers, Proteus names them: `--print`, `--chat` and `proteus mcp` do so on stderr after a second. In the TUI, only the prompt from `--initial-prompt` waits, for 3.5 seconds at most, and the status bar shows the names.

Scripts (`code_exec`) and plugins can wait for a server as long as a direct call can. Their own limits are for what they do themselves: while they only wait for a server, just the first second of each call counts. A project's [`verify.ts`](TOOLS_AND_SAFETY.md) has 60 seconds for everything except your answers to its questions.

### When a Server Doesn't Start

The error says why: the server's exit code, or that it didn't answer in time, and the line of its output that tells the most. A server that has tools but can't list them counts as failed, too. Proteus keeps the last 4 KB that a `stdio` server has printed to stderr, and to stdout if it isn't a message. It is shown in these places:

| Where | What you see |
|---|---|
| `proteus mcp tools` and the other `proteus mcp` commands | The error, then the kept output |
| `--print` | One line on stderr: `Warning: MCP server <name> isn't available: …` |
| `/mcp` | The error next to the server. Choose the server and then **Show error** to add the kept output to the transcript. For a server that runs, **Show messages** does the same |
| `/mcp status` | All servers, with the errors and the kept output of those that failed |

The model sees the error only if it calls a tool of that server, and never the rest of the output.

### When a Server Ends While You Work

If a `stdio` server ends while you work, `/mcp` shows that at once, with its exit code and its error. Its tools stay known.

Proteus connects it again when the next call needs it, and that call works as if nothing had happened. This covers a `stdio` server that has ended, and a `Streamable HTTP` server that has forgotten the session (it answers with 404, or with 400 and says that it doesn't know the session ID). It is tried once for each call, with the same configuration and the stored login. No browser opens.

A call that was under way when the server ended or closed the connection fails. It isn't repeated, because the server may have carried it out. The error tells the model so.

### What a Server Returns

The model gets the text of a result as it is. Everything else becomes a line that says what it is, such as `[Image: image/png, 1280x720 px, 215 KB, saved as /tmp/…/image_1.png]`:

- **Images, sounds and other files** are saved in the session's folder, at most 50 from one result. The folder is removed when the session ends.
- **Images** are also shown to the model if it can see what tools return: Claude, OpenAI's models over the Responses API, and Gemini from version 3 on. One call can show 20 of them. If an image can't be shown, the result says why. Chat Completions and Copilot, for example, take only text from tools, and Claude takes PNG, JPEG, WebP and GIF with at most 8,000 pixels on a side and 10 MB in Base64 (5 MB at Bedrock).
- **Resources** in a result are text with their address above it. A link to a resource shows its address, name and description.

Scripts (`code_exec`) and plugins get the same text, or an object if it is JSON. If the server also sends data (`structuredContent`), they get that instead of the text, and the lines about images and other files are in its field `_attachments`. Many servers wrap a simple value, as in `{"result": "the text"}`. Then scripts still get the text. If there is no text at all, the model gets the data as JSON.

The model sees an image of a script or a plugin if what they return contains its line. If a call has failed, its images are only named.

Images stay in the conversation until there are too many for one request: more than 100, more than 18 MB in Base64, or at Claude more than 20 if one of them has over 3,000 pixels on a side. Then the oldest ones from tools leave it until half of that is free. If a provider refuses images from tools, for example because it can't read a file, Proteus takes them out, tells you, and sends the request again. In both cases, the results say so to the model, and the files stay.

`proteus mcp call` and `proteus mcp read-resource` print the same lines. They leave the files where the lines say. On a terminal, they leave out control characters.

### Limits

What a server sends has limits, so that it can't fill the memory or the conversation:

- **Messages:** at most 16 MiB each. If an answer is larger, its call fails and says so. The server stays connected.
- **Tools:** the first 2,000 of a server, with at most 16 KiB of description each. If the description of a tool's parameters or of its result has more than 256 KiB or 100 levels, the model doesn't see it. A tool is left out if its name has more than 200 bytes, line breaks, control characters, quotation marks, backticks, backslashes, `<` or `>`.
- **Forms:** at most 50 fields and 64 KiB. The message above them is cut after 4,000 bytes.
- **Requests to the model:** at most 256 KiB. The server gets an error for a larger request or form.
- **Errors:** at most 8 KiB, and 500 bytes of an error page. A login server's answers can have 1 MiB.

### GitHub Tokens

A project's `Streamable HTTP` server gets a GitHub token, such as `${GITHUB_TOKEN}` in its `headers`, only at GitHub's own addresses or at a server that your own `mcp.json` also names. Otherwise the server stays off, and Proteus shows the host, the variable, and what to add to your `mcp.json` to allow it. If you have a server of the same name, yours is used then. A `stdio` server of a project you trust can get such a token, and the [question](CLI_AND_TUI.md#trusting-a-project) lists it.

### Tool Exposure

- `"codemode"` *(default)*: Only server summaries appear in the system prompt; the model discovers exact TypeScript signatures via `tool_search` and invokes them inside `code_exec` as `mcp.<server>.<tool>(args)`.
- `"direct"`: Injects the server's tool schemas directly into the LLM request, under names such as `mcp__docs__search`. Providers take only letters, digits, `_` and `-` there, and at most 64 of them. If a name doesn't fit, `_` stands for each other character, the rest is cut, and a short code follows that belongs to this name: `admin.reset` becomes `mcp__docs__admin_reset_a99794e2`. Only the model sees that. Hooks, permission rules and lists of tools have the server's own name. If a name fits two servers, it means the one with the longer name: `mcp__a__b__c` is the tool `c` of the server `a__b`, or `b__c` of `a` if there is no `a__b`.
- `"both"`: Exposes tools both directly and inside Code Mode.

The arguments of a call are one JSON object. The server gets the same values, on one line, however they were written. If they are something else, the call fails at once and shows them: the server gets nothing, and you aren't asked for approval. For `proteus mcp call` in Windows PowerShell 5.1, write `'{\"text\":\"hello\"}'`, because it takes plain quotation marks out of the arguments of programs.

If a server says how to use it (`instructions`), the first 300 characters stand in the system prompt, in quotes and marked as the server's own words.

The list of tools stays the same for a whole session, because Claude refuses a conversation whose beginning has changed. If a server connects after the first prompt, the model is told about its tools and calls them in Code Mode, whatever `expose` says. When a tool in the list changes, the model is told its new description, in quotes, and its new parameters. After a compaction, `"direct"` tools are in the list too.

A server can change its tools while you work, and say so (`notifications/tools/list_changed`). Proteus then reads its list again, and the model hears of the changes with the next request. If a call has changed the tools, the new ones are usually there together with its result. If the new list can't be read, the old one stays. A server that says so all the time is asked less and less often, at least once a minute.

A `Streamable HTTP` server that announces such changes (`listChanged`) gets a second connection, so that it can speak at any time and not only during a call. Its questions to you or the model can come there, too. If this connection ends, Proteus opens it again and also reads the list of tools again. It waits a second before that, or as long as the server asks for (`retry`), and longer and longer, up to 5 minutes, if the connection doesn't last. A server that answers with 405 or 404 has no such stream, and isn't asked again.

### OAuth 2.1 (DCR + PKCE S256)

Remote Streamable HTTP servers returning `401 Unauthorized` trigger discovery (`/.well-known/oauth-protected-resource` → `/.well-known/oauth-authorization-server`), Dynamic Client Registration (RFC 7591, as a `native` application), PKCE S256 with a local loopback callback listener, and token persistence in SQLite (`0600`). Trigger or manage auth via:

- CLI: `proteus auth <server>` / `proteus auth logout <server>`. If no server of that name is in use where you run `logout`, it removes every login stored under that name, whichever project it came from. If there was none, it says so.
- TUI: `/mcp`, `/mcp auth <name>`, `/mcp logout <name>`, `/mcp reconnect`

While you sign in, Proteus waits up to 3 minutes for your browser to come back to that local address. It takes only the answer that belongs to this login, and only from the login server that it has asked. If the answer names another one (`iss`, RFC 9207), or none although the server says that it names itself, Proteus doesn't use it. **Esc** ends a login at once.

A login belongs to the server it was made for. If a server says that its login is for another address than its own (`resource`, RFC 9728), Proteus doesn't sign in, and the error names both. It can name the beginning of its address, such as only the host. Proteus stores a login with the server's address and the issuer, sends it only to that address, and renews it only with that issuer. A server from a project's `mcp.json` needs a login of its own, unless you are signed in to a server of yours with the same name and address.

Proteus renews a login by itself when it has expired. Many login servers end a login if an old refresh token comes back, so only one renewal of it runs at a time, even with several running Proteus, and everyone uses the new login from then on. Esc ends a call that waits for a renewal, but the renewal goes on, and leaving Proteus waits for it up to 5 seconds. If the login server can't renew a login right now, the call says why, and you stay signed in. A running Proteus shows the others that it is renewing a login with a small file next to the database, `state.db-login-….lock`. Signing out removes the file.

### Resources, Prompts & Server-Initiated Requests

- **Resources:** `resources/list` and `resources/read` via `mcp.listResources(server)` and `mcp.readResource(server, uri)` in Code Mode, the tool `mcp_read_resource`, which lists the resources if it gets no `uri`, and CLI `proteus mcp resources` / `read-resource`.
- **Prompts:** `prompts/list` and `prompts/get` via `proteus mcp prompts`.
- **Approvals:** Calling a tool is checked as `mcp:<server>:<tool>`, and reading a resource as `mcp:<server>:resource` with its URI as the target. Listing them is checked under the same name, without a target. All of that is logged in `tool_audit` and skipped in a dry run.
- **`sampling/createMessage`:** Gated by permissions and the `McpSampling` hook; shows server, prompt preview, requested model preferences, and token cap before dispatching to the active LLM provider.
- **`elicitation/create`:** Shows a form in the TUI (string, number, boolean and enum fields with Accept / Decline / Cancel) and fires the `McpElicitation` hook. The form contains the whole message and the description of each field. It can be longer than the screen, and you can only accept it when all of it has been on the screen. Without the TUI, the question appears on the terminal, with a bar in front of each line that comes from the server.
- **One question at a time:** If servers ask several questions at once, the next one opens when you have answered the first. A form also waits until an open approval dialog is answered. If you are typing when it opens, your letters go on into the draft until you pause for 0.7 seconds. A question closes by itself when its call has ended or the server takes it back. A `stdio` server doesn't say which call a question is for, so there it closes when all calls have ended that were open when it came. The transcript then says that the server doesn't wait for your answer any more.
- **Questions to a plugin that waits:** If a plugin has a hook for these requests and is itself waiting for the server that asks, it can't decide, and the request is refused.

## Running Proteus as an MCP Server

Use `proteus serve-mcp` to offer Proteus's native pure-C++ tools (`read`, `glob`, `grep`, and the QuickJS-NG `code_exec` / `tool_search` sandbox, and with `--yolo` also `write`, `edit`, `web_fetch`, and optionally `shell`) plus overlay resources (`proteus://skill/<name>`, `proteus://instructions`, and redacted `proteus://config`) to any stdio MCP client — with **no LLM API key required**:

```json
{
  "mcpServers": {
    "proteus-tools": {
      "command": "proteus",
      "args": ["serve-mcp", "-C", "/path/to/repo", "--yolo", "--tools", "read,glob,grep,edit,code_exec"]
    }
  }
}
```

- **Protocol:** Newline-delimited JSON-RPC 2.0 over `stdin`/`stdout` (CRLF-safe; all diagnostics strictly to `stderr`; 16 MiB line limit). `serve-mcp` speaks the MCP versions 2024-11-05, 2025-03-26, and 2025-06-18. It answers a client that asks for another one with the newest of them. A line can also hold a batch of messages, which only 2025-03-26 has.
- **Rules for files:** a [`deny` or `ask` rule for `read`](TOOLS_AND_SAFETY.md#safety-controls) also leaves the project's skills and instruction files out of the resources, because nobody can be asked. `serve-mcp` loads your saved rules only if you name your database with `--db`. The rules of a packed program always count.
- **Only tools that can work:** `serve-mcp` can't ask you for approval, so it refuses calls that need one, unless one of your hooks [approves](#what-hooks-get-and-answer) them. It doesn't offer tools of which it would otherwise refuse every call. If a `PreToolUse` hook of your own covers a tool with its `"matcher"`, or a plugin of your own has such a hook, the tool is there, and the hook decides about each call. Hooks of the project don't count here, and neither does yours if a rule asks about or denies every call of the tool. That is why the example has `--yolo`: without it, there is no `edit`. The approval is then up to the MCP client.
- **Only the workspace:** `read`, `glob`, `grep`, `write` and `edit` stay in the folder that `serve-mcp` works in, also with `--yolo`, and `shell` starts there. What counts is where a path really leads: symbolic links, and junctions on Windows, may lead to other places in the folder but not out of it. `read`, `glob` and `grep` also open the [output that was saved for this session](TOOLS_AND_SAFETY.md#edit-integrity--harness-feedback).
- **Safe defaults:** `shell` is off unless `--allow-shell` and `--yolo` are passed, `--read-only` blocks mutations both directly and through nested `code_exec` calls, and baseline deny rules protect `.env`, `.ssh`, `.aws`, and private keys even with `--yolo`.
- **Governance:** Every tool call (including nested `code_exec` calls) routes through `HookEngine`, `PermissionEngine`, and SQLite `tool_audit` (pass `--db <path>` to persist audit logs and `session.state`).
- **Config redaction:** `proteus://config` uses a strict allowlist and redacts `api_key` and `headers`.

## Lifecycle Hooks & Plugins

Hooks are your own code that Proteus runs at certain moments. They can refuse or change what is about to happen, or tell the model something. There are two kinds: [plugins](#1-in-process-jsts-plugins-hooksts-hooksjs) in JavaScript or TypeScript, and programs that [`hooks.json`](#2-external-json-hooks-hooksjson) names. [Hooks from Claude Code](#hooks-from-claude-code) work, too.

They come from the project, your own folder, `/zip/`, and the files that you name with `--hooks-config`, in this order, and run one after the other: first the plugins, then the programs. Each one gets what the ones before it have changed, and the first `deny` ends the matter. Only after a tool has run and at the end of a turn, all of them run in any case. A project's hooks and plugins run only after you [trust the project](TOOLS_AND_SAFETY.md#project-trust). Proteus uses them as they were when it started, so restart it after you change them.

### Supported Hook Events

| Event | When it comes | What a hook can do |
|---|---|---|
| `SessionStart` | A session starts, or you open one again | Add text to the system prompt |
| `SessionEnd` | You leave a session | Nothing, it only gets to know |
| `PrePrompt` | You send a message | Refuse or change it, or add text to it |
| `PreToolUse` | The model wants to use a tool | Refuse, change or approve the call, have you asked about it, or add text to its result |
| `PostToolUse` | A tool has run | Object to the result, change it, or add text to it |
| `PreCompact` | The conversation is about to be summarized | Refuse that, or add text that the model gets word for word |
| `TurnEnd` | The model has finished its answer | Refuse that, and then the model goes on with the reason. That works twice per turn |
| `SubagentStart` | A subagent is about to start | Refuse that, or add text to its system prompt |
| `SubagentEnd` | A subagent has ended | Nothing, it only gets to know |
| `McpSampling` | An MCP server wants an answer from the model | Refuse that |
| `McpElicitation` | An MCP server asks you something | Decline, or answer for you |
| `BackgroundEvent` | A watcher or a task in the background has news | Refuse or change the turn that starts because of it |

`PrePrompt` runs for each of your messages, but not for a command that you type with `!`. That includes a message that you send during a turn: if a hook denies it, the model doesn't get it and the turn goes on.

`PreToolUse` and `PostToolUse` also run for a command that you type with `!`, as for the `shell` tool. They can refuse it, or change it, and then the model gets the command that really ran, too. `ask` doesn't ask then, because you typed the command.

For autonomous watcher triggers (`watch` with `on_trigger: "turn"`, `/on-fail`, `/on-change`, `/every`, or `proteus watch`), `BackgroundEvent` fires **before** the auto-turn is queued or executed with `auto_turn: true`, `prompt`, `trigger_watcher_id`, `trigger_index`, and `trigger_max` in the payload. Returning a `deny` decision vetoes the auto-turn (logging an audit note instead), and returning `updatedInput` rewrites the prompt sent to the model. Untrusted event fields (`{{summary}}`, `{{match}}`) are passed through `strip_spoofed_tags(..., session_tag)` and fenced inside `<proteus-event ... trust="untrusted-external-output">` blocks.

### What Hooks Get and Answer

The input is a JSON object. A program reads it from `stdin`, and a plugin's handler has it as its argument.

| Fields | At |
|---|---|
| `hook_event_name`, `session_id`, `cwd`, `model`, `permission_mode` (`ask`, `auto` or `yolo`) | Almost all events |
| `tool`, `input` with its arguments, `tool_use_id`, and for a command `shell` | `PreToolUse`, `PostToolUse` |
| `output`, and `isError` if the call has failed | `PostToolUse` |
| `prompt` | `PrePrompt` |
| `output` with the answer, and `stop_hook_active` if a hook has made the model go on before | `TurnEnd` |
| `source`: `startup`, `resume` or `clear` | `SessionStart` |
| `reason`: `clear`, `resume` or `other` | `SessionEnd` |
| `trigger`: `manual` or `auto`, and `custom_instructions` with your text behind `/compact` | `PreCompact` |
| `agent_id`, `agent_type` | `SubagentStart`, `SubagentEnd`, and everything in a subagent |
| `input` with `server`, and for a question also with `message` and `requested_schema` | `McpSampling`, `McpElicitation` |

`tool` is a name such as `shell`, `read` or `mcp:github:create_issue`. The arguments always have the names from the description of the tool. So a hook finds the file in `input.path`, even if the model has written `file_path`. If a name is there twice, only the first value stays, for the hooks, the permission rules, the log and the tool. If a hook changes the arguments, the hooks after it get the changed ones, and as `cwd` the folder that a command runs in then. The `output` is what the caller gets: when a script calls an MCP tool, [the data](#what-a-server-returns) as JSON, if there is some.

The answer is a JSON object on `stdout`, or what the handler returns. Other text can come before the object if it starts on a line of its own, but nothing can come after it. A hook that has nothing to say needs no answer. An empty `"decision"` is the same as none.

| Field | What it does |
|---|---|
| `"decision": "deny"`, `"reason"` | Refuses, and gives the reason |
| `"decision": "ask"`, `"reason"` | Has you asked about the call |
| `"decision": "allow"` | Approves the call |
| `"updatedInput"` | Replaces the arguments of the call, or the text of the message |
| `"updatedOutput"` | Replaces the result |
| `"extraContext"` | Text for the model |
| `"action": "accept"` or `"decline"`, `"content"` | Answers the question of an MCP server for you. Only your own hooks can accept. `content` is an object with the fields of the form. If it is something else, Proteus declines |
| `"continue": false`, `"stopReason"` | Ends the turn: no other call starts. If a tool has just been used, the answer counts as [incomplete](CLI_AND_TUI.md#incomplete-answers) |
| `"systemMessage"` | A message for you |

- **`ask`** opens the normal approval dialog, with the hook's reason and the real call in it. That one answer also settles the call's own permission check. Deny rules still come first, `yolo` mode answers yes, and without a terminal the call is refused. The answer can't be saved, because the hook asks every time.
- **`allow`** skips the question about this call, but only if the hook is your own: from your folder, from `--hooks-config`, or packed into the program. A project's hook can't approve anything. `deny` rules still refuse, and `ask` rules and [secret files](TOOLS_AND_SAFETY.md#safety-controls) still ask, also if a shell command may reach such a file by its name, a link, a wildcard or another folder, or one that a [rule for files](TOOLS_AND_SAFETY.md#safety-controls) forbids or asks about. Files with such a rule count even if the command shows them without naming them, as `grep -r x . > found` does. If another hook changes the call later, the approval no longer counts. `tool_audit` shows such a call as `allow_hook`. So a hook that only wants to refuse some calls should print nothing for all others: up to version 0.9.0, `allow` changed nothing, but now a guard that ends with `allow` approves every call that it doesn't refuse.
- **`"continue": false`** lets the calls that already run come to their end. A script can't start any more calls then either. It ends with an error that names the hook and the `stopReason`, and a question that is still open closes. In [`serve-mcp`](#running-proteus-as-an-mcp-server), this ends the call of the client, with everything in its script, and the client gets the reason in the answer.
- **Plain text** that a program prints at `SessionStart`, `PrePrompt` or `PreCompact` is for the model, too, up to 10,000 bytes. A hook with `"failClosed"` has to answer in JSON, except at `SessionStart`.

**`Esc`** ends hooks at once, both plugins and programs. A call, prompt, compaction or subagent that they were asked about doesn't go ahead then. At `PostToolUse` and `SubagentEnd`, they have 2 more seconds. If that isn't enough at `PostToolUse`, the output of the call is left out, and the model reads that instead. `Esc` also works while the TUI waits for the hooks of `/new` or of another session. The status bar says so then. Before the TUI is there, `Ctrl+C` ends Proteus with its hooks.

### 1. In-Process JS/TS Plugins (`hooks/*.ts`, `hooks/*.js`)

A plugin is a `.js` or `.ts` file right in the folder `hooks/`, with a function as its default export. The function can be `async`. Proteus names files there that look like a plugin but aren't one, such as `guard.mjs` or `guard/index.js`, unless a hook in `hooks.json` runs them.

Your plugins share a QuickJS-NG runtime, which is separate from `code_exec`. Those of a project have another one. So they can't reach what belongs to yours, and neither of the two waits for the other. If both register a tool or a command with the same name, yours counts, and Proteus tells you so. In TypeScript, plugins can use [the same types as a script](TOOLS_AND_SAFETY.md#code-mode-tool_search--code_exec):

```ts
export default function (agent) {
  agent.setStatusSlot("policy", "Policy: active");

  agent.on("PreToolUse", async (ctx) => {
    if (ctx.tool === "shell" && String(ctx.input?.command || "").includes("deploy")) {
      return { decision: "ask", reason: "Confirm deploy command" };
    }
  });

  agent.registerCommand("hello-plugin", "Show a plugin notice", async (ui) => {
    ui.notify("Plugin is active");
  });
}
```

Plugins can:

- Handle hook events, with the answers above.
- Register custom tools (available to both LLM tool calls and Code Mode). A tool can't have the name of one of Proteus's own tools, such as `read`, or a name that starts with `mcp:`, `mcp__`, `mcp_sampling:`, `promoted:`, `tool:` or `watch:`, because permission rules and the log would take it for something else. Upper case makes no difference. Proteus leaves out such a tool and says so with the plugin's file, and the rest of the plugin works.
- Register custom slash commands and status-bar/sidebar slots.
- Call the tools of MCP servers: `await agent.mcp.call("github", "get_issue", { number: 7 })`.

A plugin may compute for 10 seconds when an event fires, and for 30 seconds in a tool or a command. The time in which it waits for an MCP server [doesn't count](#how-long-a-call-may-take).

Your plugins can use 256 MiB of memory together, and those of a project another 256 MiB. A call that needs more ends with an error that says so.

### 2. External JSON Hooks (`hooks.json`)

`hooks.json` has a list of hooks for each event:

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "shell|mcp:github:*", "command": "python check.py", "timeoutMs": 20000, "failClosed": true }
    ]
  }
}
```

Exit code `2` blocks the action using `stderr` as the reason. That works in every shell, also for a program that the hook's command starts, such as `python check.py`.

- **Which shell:** the one that [`shell`](CONFIGURATION.md#shell-configuration-windows--posix) names in the settings. On Windows, the default `auto` means `powershell.exe` here, even if the model's commands run in `gash`. If your hooks are written for bash, set `"shell": "bash"`. On POSIX, hooks run in `/bin/sh` if `shell` isn't set.
- **Which tools:** `"matcher"` has names with `*` for any text, and `|` between them. The names of Claude Code work, too, such as `Bash` for `shell`.
- **Time limit:** `"timeoutMs"` (default `10000`). It covers everything from the start of the hook to its end, so a hook that doesn't read its input can't hold up Proteus. When its time is up, or when you press `Esc`, everything that it has started ends with it. On Linux and macOS, a program goes on if the one that has started it is already gone, or if it runs as another user, as with `sudo`.
- **Programs that go on:** a hook is done when it ends. If a program that it has started still has its output open then, Proteus reads that for one more second. So let such a program write somewhere else, as in `server >server.log 2>&1 &`.
- **Strict hooks:** with `"failClosed": true`, a hook that fails refuses what it was asked about. See [When a Hook Fails](#when-a-hook-fails).
- **When a signal ends Proteus:** if it ends the terminal interface or `proteus watch`, all hooks together have 2 seconds. A call, prompt or subagent that a hook was asked about doesn't go ahead then. If a `PostToolUse` hook isn't done in time, or the signal ends it as well, the output of the call is left out, and the model reads that instead.
- **Shell-free direct execution:**
  - Provide `"args": [...]` or `"direct": true` (or `"shell": false`) to execute `"command"` directly without `/bin/sh -c` or `powershell.exe` (eliminates ~250 ms PowerShell startup overhead on Windows and avoids shell interpolation).
  - Even without `"args"` or `"direct"`, any `"command"` without shell metacharacters that resolves to a `/zip/...` path, an executable regular file (POSIX), or a native `.exe`/`.com`/PE executable (Windows) automatically uses direct execution; interpreter scripts (such as `.ps1`, `.bat`, `.cmd`, or non-executable files) stay on the shell path unless `"direct": true` or `"args"` is specified. Set `"shell": true` (or `"direct": false`) to force shell execution (cannot be combined with `"args"`).
- **Bundled `/zip/hooks/` binaries:** Pack standalone hook binaries (such as `zero-ape` `.com` hooks) with `proteus pack --add-hook my-hook.com --add-hook hooks.json -o out.com` and reference `"/zip/hooks/my-hook.com"` in `hooks.json`. Proteus materializes `/zip/` hook binaries once per `HookEngine` instance into a private, randomly named `0700` directory (`proteus_hooks_<id>` under `TMPDIR`/`TEMP`/`TMP`) as `<sha256-12>-<basename>` (with `.exe` suffix for APEs on Windows) and removes the files and directory on shutdown.
- Load extra files explicitly with `--hooks-config <path>` (repeatable). They are your own choice, so they run in projects you don't trust too. Their hooks run after all others, so they see a call as it will really run.
- **A file with a mistake:** if Proteus can't read a `hooks.json`, it doesn't start, because one of the hooks may be there to block something. The error has the line, the column and the reason. That goes for an empty file, too, and for one with `[]` or `null` in it: a file without hooks has `{}`. An event or a setting that Proteus doesn't know is only a warning, and the other hooks work. So is a `"matcher"` or an `"if"` that fits no tool. An entry that can't run, for example without a `"command"`, is a warning, too, unless you have named the file with `--hooks-config` or pack it into a program. If such an entry has `"failClosed"`, it refuses everything that it is asked about. A value of `"failClosed"` that makes no sense counts as `true`. A plugin in `hooks/` that doesn't load is also only a warning, and Proteus starts without it. See [Mistakes in Your Files](CONFIGURATION.md#mistakes-in-your-files).

### Hooks from Claude Code

Hooks that were written for [Claude Code](https://code.claude.com/docs/en/hooks) run by its rules. Put them into `hooks.json`, or name the settings file that has them:

```sh
proteus --hooks-config ~/.claude/settings.json
```

An entry with a list of `"hooks"` is in Claude Code's format, and one file can have both:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          { "type": "command", "if": "Bash(git push *)", "command": "\"$CLAUDE_PROJECT_DIR\"/.claude/hooks/check-push.sh" }
        ]
      }
    ]
  }
}
```

| Claude Code | Proteus |
|---|---|
| `SessionStart`, `SessionEnd`, `PreToolUse`, `PreCompact`, `SubagentStart` | The same names |
| `UserPromptSubmit` | `PrePrompt` |
| `PostToolUse`, `PostToolUseFailure` | `PostToolUse`, after a call that has worked or failed |
| `Stop`, `SubagentStop` | `TurnEnd`, of the main agent or of a subagent |
| `Elicitation` | `McpElicitation` |
| `Bash` or `PowerShell`, `Read`, `Write`, `Edit`, `Glob`, `Grep`, `WebFetch`, `Agent` | `shell`, `read`, `write`, `edit`, `glob`, `grep`, `web_fetch`, `subagent` |
| `mcp__github__create_issue` | `mcp:github:create_issue` |

**What works:**

- **When a hook runs:** `"matcher"` with names or a regular expression, and `"if"` with a rule such as `Bash(git push *)`, `Edit(src/**)` or `WebFetch(domain:example.com)`. `"disableAllHooks"` switches off the hooks of its file. If several matchers of a file have the same hook, it runs once. With other settings, or in another file, it is a hook of its own.
- **How it runs:** `"command"`, `"args"`, `"shell"`, `"timeout"` in seconds, `"async"` and `"onFailure"`. It starts in the folder of the project, and `CLAUDE_PROJECT_DIR` has its path.
- **What it gets:** the fields and the parameters of tools have their names there, such as `tool_input.file_path`, which is always the whole path without `..` in it.
- **What it answers:** exit code `2`, `decision`, `permissionDecision`, `updatedInput`, `updatedToolOutput`, `additionalContext`, `continue`, `stopReason` and `systemMessage`, and plain text for the model. At `PreCompact`, that text goes to whoever writes the summary. At `SessionStart` with the source `compact`, the model gets it after a summary.

**What is different:**

- **Settings:** Proteus doesn't look for `.claude/settings.json` by itself, and uses only the hooks in it. `"env"` and `"permissions"` don't count.
- **Missing events:** all that aren't in the table, such as `Notification` and `PermissionRequest`. Proteus names those that your file has when it starts.
- **Other types:** only hooks with `"type": "command"` run. Proteus reports the others. With `"onFailure": "block"`, they refuse everything that they would be asked about.
- **Order:** the hooks of an event run one after the other and not at the same time, so each one gets what the ones before it have changed.
- **Rewritten calls:** if Proteus can't read an `updatedInput`, for example because of a mistake in the JSON, it refuses the call. It never runs the original then.
- **Approvals:** `allow` counts only in [your own hooks](#what-hooks-get-and-answer), and `defer` is the same as `ask`.
- **`"async"`:** the hook runs, but nobody hears its answer. An `additionalContext` doesn't reach the model, and a `systemMessage` isn't shown.
- **`CLAUDE_ENV_FILE`** isn't set, so a `SessionStart` hook can't give the commands of the model any variables.
- **Limits:** `Stop` hooks can make the model go on twice per turn. `SessionEnd` hooks have 10 seconds, unless `"timeout"` says something else.
- **Exit code `2` at `SubagentStart`** refuses the subagent.
- **`Elicitation`:** `cancel` counts as `decline`.
- **`"if"` in PowerShell:** a rule for `Remove-Item` doesn't fit `rm`.
- **Without effect:** `"once"`, `"statusMessage"`, `suppressOutput`, and what only the screen or the files of Claude Code need, such as `sessionTitle` or `watchPaths`. A hook with `"asyncRewake"` runs in the background, but doesn't wake the model.
- **Input:** `transcript_path` is empty, and `permission_mode` is `default` or `bypassPermissions`. `prompt_id`, `effort`, `duration_ms` and the lists of tasks are missing.

**On Windows**, these hooks run in bash, because most of them are written for it: in the bash that [`shell`](CONFIGURATION.md#shell-configuration-windows--posix) names, or else in Git Bash or `gash`. If there is none, they run in PowerShell, and then a `PreToolUse` hook that fails refuses the call. With `"shell": "powershell"`, a hook always runs in PowerShell. A command that is only a path in quotes needs a `&` in front of it there, as in `& "C:\My Tools\guard.exe"`. Without that, PowerShell starts nothing, so a `PreToolUse` hook refuses the call.

### When a Hook Fails

Proteus reports a hook that doesn't work once per session: on stderr, as a `warning` line with `--output-format jsonl`, and as a notice in the TUI. The message says which hook it is, what has happened, and what follows from it.

- **Failures of a hook in `hooks.json`:** it can't start, ends with another exit code than `0` and `2`, takes longer than `"timeoutMs"` (or `"timeout"` in Claude Code's format), or gives an answer that Proteus can't read. If that is the time limit of all your hooks on Windows, PowerShell may take that long to start. Then set a higher `"timeoutMs"`, or start the program without a shell. If your profile can't keep the list of modules, Windows PowerShell even looks through all of them at every start for a command such as `echo`, which can take half a minute.
- **Failures of a plugin's handler:** it throws an error, takes longer than 10 seconds, waits for something that never happens, or gives an answer that Proteus can't read.
- **What follows:** Proteus goes on without that hook, and all others still run, also if the failure refuses the call. That refusal stays, whatever they say. Only a plugin that fails at `PreToolUse` refuses the call, and the message says that this isn't a decision of the plugin. That is different from `hooks.json`, where a hook runs in a process of its own: your plugins share their memory, so one that guards something can fail because of another one. `{ failClosed: false }` in its `agent.on` switches this off. What it has answered before it failed counts, except for an `allow`. If the answer may be a refusal or a change, but can't be read, Proteus refuses what the hook was asked about. That goes for JSON with a mistake in it, for JSON with text around it on the same line, and for a `"decision"` that Proteus doesn't know.
- **Strict hooks:** every failure refuses what the hook was asked about. Use this for hooks that guard something. In `hooks.json`, it is `"failClosed": true`, and then an answer that is neither empty nor a JSON object is a failure, too. In Claude Code's format, it is `"onFailure": "block"`. In a plugin, it is an option of `agent.on`. At `PreToolUse`, a plugin is strict unless it says `false`:

  ```ts
  agent.on("PrePrompt", checkPrompt, { failClosed: true });
  agent.on("PreToolUse", countCalls, { failClosed: false });
  ```

  When a strict `PostToolUse` hook fails, the tool has already run, so the model gets a note instead of its output, whatever the hook has said before it failed. `SessionStart`, `SessionEnd` and `SubagentEnd` only tell what happens, so there is nothing to refuse.

### 3. Native `zero-ape` Hook Tooling (`proteus hook`)

Proteus includes native support for inspecting, verifying, and compiler-free minting of [`zero-ape`](https://github.com/vercel-labs/zerolang) universal hook binaries (embedding `ZAPEx86_V2`, `ZAPEarm_V2`, and `ZAPErul_SLOT_V1` slots with explicit leaf lengths and trap-verified slack):

```sh
proteus hook inspect ./my-hook.com [--json]
proteus hook verify  ./my-hook.com [--zero <path>] [--require-zero] [--json]
proteus hook patch   --base ./template.com --x86 ./leaf_x86.hex --arm ./leaf_arm64.hex \
                     --rules ./rules.json -o ./custom-hook.com
```

- `inspect` reports slot offsets, active leaf sizes, SHA-256 digests, and rule-table entries.
- `verify` validates slot alignment and rule-table sync across fat arch images and runs `zero verify-leaf` on both extracted machine-code leaves when `zero` is installed (fail-closed with `--require-zero`).
- `patch` parses Zerolang `.hex` (or raw `.bin`) leaves natively, verifies them with `zero` when present (unless `--skip-zero`), splices both arch slots and verdict rules atomically, and emits a standalone 6-OS × 2-arch hook binary with no C compiler or linker.

## Skills (`SKILL.md`)

Place skills at `skills/<name>/SKILL.md` in any overlay layer (`./.proteus/`, `~/.proteus/`, or `/zip/`). Skills are text, so a project's skills load even if you don't [trust the project](TOOLS_AND_SAFETY.md#project-trust). Until you do, your own skills and the built-in ones win over a project's skill of the same name. Proteus doesn't ask about a project that has only skills, but `proteus trust` works there too. Skills use YAML frontmatter followed by a Markdown body:

```markdown
---
name: my-skill
description: Short summary shown during discovery.
version: 0.1.0
---

# My Skill

Instructions and workflow guidance for the agent.
```

Companion files inside `skills/<name>/` remain readable by the agent at their resolved path (including `/zip/skills/<name>/...` when bundled with `proteus pack`). Inspect discovered skills with `proteus --skills`, `proteus --show-skill <name>`, or `/skills` in the TUI.
