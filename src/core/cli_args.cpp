#include "core/cli_args.hpp"

#include "core/utf8.hpp"
#include "security/permissions.hpp"

#include <algorithm>

namespace proteus {
namespace {

constexpr std::string_view kCliArgsOptions[] = {
    "-h", "--help", "--version", "--info", "--skills", "--show-skill", "--sessions", "--audit", "--probe-https",
    "-p", "--print", "-i", "--initial-prompt", "--image", "-C", "--cwd", "--chat", "--tui",
    "--provider", "--model", "--base-url", "--api-key", "--api-mode", "--aws-profile", "--aws-region", "--enterprise", "--header",
    "--system", "--append-system-prompt-file", "--max-tokens", "--max-turns", "--context-window", "--auto-compact-percent",
    "--effort", "--no-meter", "--show-reasoning",
    "--verify", "--finish-gate", "--verify-script", "--verify-retries", "--verify-fail-closed", "--dry-run",
    "--replay", "--replay-cassette", "--export-cassette", "--fail-on-drift",
    "--mode", "--yolo", "--sandbox", "--shell", "--trust-project", "--disable-tool",
    "--resume", "--session", "--continue", "--session-id", "--db",
    "--mcp-config", "--strict-mcp-config", "--hooks-config", "--ca-bundle", "--insecure", "--output-format", "-o", "--output",
    "--no-tools", "--no-mcp", "--no-feedback", "--no-instructions",
    // Only for `watch`
    "--file", "--glob", "--cmd", "--pattern", "--literal", "--regex", "--ignore-case", "--pid", "--every", "--prompt",
    "--only-on-failure", "--cooldown", "--max-turns-auto", "--max-triggers",
};

std::string_view cli_args_name(std::string_view word) {
    return word.starts_with("--") ? word.substr(0, word.find('=')) : word;
}

// How to write a prompt
std::string cli_args_example(std::string_view flag) {
    return "\n  proteus " + std::string(flag == "--prompt" ? "watch " : "") + std::string(flag) + " \"<prompt>\"";
}

// The beginning of a text, in quotes
std::string cli_args_quote(std::string_view text) {
    const std::string_view start = utf8_prefix(text.substr(0, text.find_first_of("\r\n")), 40);
    return "\"" + sanitize_terminal_preview(start) + (start.size() < text.size() ? "…" : "") + "\"";
}

}  // namespace

bool is_own_option(std::string_view word) {
    const std::string_view name = cli_args_name(word);
    if (name.size() < word.size() && word.find_first_of(" \t\r\n") != std::string_view::npos) return false;
    return std::find(std::begin(kCliArgsOptions), std::end(kCliArgsOptions), name) != std::end(kCliArgsOptions);
}

std::string option_instead_of_prompt(std::string_view flag, std::string_view option) {
    const std::string name(cli_args_name(option));  // not its value, which can be a key
    return "The prompt has to come right after " + std::string(flag) + ", but " + name + " is an option. This is the right order:" +
           cli_args_example(flag) + " " + name + " ...\nFor a prompt that looks like an option, write " + std::string(flag) + "=<prompt>.";
}

std::string word_beside_prompt(std::string_view flag, std::string_view prompt, std::string_view word) {
    return "Proteus reads " + cli_args_quote(prompt) + " as the prompt and doesn't know what " + cli_args_quote(word) +
           " is. Put the whole prompt in double quotes:" + cli_args_example(flag);
}

std::string unknown_argument(std::string_view word) {
    const std::string_view name = cli_args_name(word);
    return "Unknown argument: " + std::string(name) + (name.size() < word.size() ? "=..." : "");
}

}  // namespace proteus
