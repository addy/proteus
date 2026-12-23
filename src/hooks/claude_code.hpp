#pragma once

#include "core/result.hpp"

#include <optional>
#include <set>
#include <string>
#include <vector>

namespace proteus {

struct ShellHookSpec;

// Hooks that were written for Claude Code: https://code.claude.com/docs/en/hooks. They get what they would get there, with
// its names for tools and parameters, and they can answer with these names.

// What Claude Code calls a tool, the best name first. `tool` is the name for hooks, such as "shell" or
// "mcp:github:create_issue", and `shell` the kind of the shell for commands.
std::vector<std::string> claude_code_tool_names(const std::string& tool, const std::string& shell);

// What is wrong if the "matcher" or the "if" of a hook for tools fits none of `tools`, or "". `tools` has the names of all
// tools but those of MCP servers and promoted ones, which aren't known when Proteus starts.
std::string matcher_mistake(const ShellHookSpec& hook, const std::set<std::string>& tools);

// Whether Proteus can read the rule in "if", such as "Bash(git push *)".
bool is_hook_condition(const std::string& rule);

// Whether the "matcher" of a hook for tools covers a tool. Its "if" can still leave out some calls. The names are those of
// claude_code_tool_names().
bool claude_code_matches(const ShellHookSpec& hook, const std::string& tool, const std::string& shell);

// The input of such a hook. Nothing if its "matcher" or its "if" leaves this event out. `payload` and `subject` are what
// HookEngine::fire() gets, and `project` is the folder where the session has started.
std::optional<std::string> claude_code_input(const ShellHookSpec& hook, const std::string& payload,
                                             const std::string& subject, const std::string& project);

// The arguments for the tool, when a hook has answered with an "updatedInput". What it hasn't changed stays as it was. An
// error says what can't be done.
Result<std::string> claude_code_args(const std::string& payload, const std::string& updated_input);

// The text in an "updatedToolOutput", which has the same form as the output of the tool in Claude Code.
std::string claude_code_output(const std::string& json);

}  // namespace proteus
