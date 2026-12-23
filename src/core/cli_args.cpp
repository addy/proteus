#include "core/cli_args.hpp"

#include "core/utf8.hpp"
#include "security/project_trust.hpp"
#include "security/permissions.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <sys/stat.h>
#include <unistd.h>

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

// What stands in the place of a valid value
std::string cli_args_not(std::string_view value) { return value.empty() ? "." : ", not " + cli_args_quote(value) + "."; }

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

Result<int64_t> read_number(std::string_view option, std::string_view value, int64_t least, int64_t most) {
    const std::string text = trim(value);
    char* end = nullptr;
    errno = 0;
    const long long number = std::strtoll(text.c_str(), &end, 10);
    const bool is_number = !text.empty() && *end == '\0';
    const bool too_high = is_number && (errno == ERANGE ? number > 0 : number > most);
    if (is_number && errno == 0 && number >= least && !too_high) return Result<int64_t>::Ok(number);
    return Result<int64_t>::Err(std::string(option) + " has to be a whole number" +
                                (most < INT32_MAX || too_high ? " from " + std::to_string(least) + " to " + std::to_string(most)
                                                              : ", at least " + std::to_string(least)) +
                                cli_args_not(value));
}

Result<std::string> read_choice(std::string_view option, std::string_view value, const Choices& choices) {
    if (std::string word = choices.find(value); !word.empty()) return Result<std::string>::Ok(std::move(word));
    return Result<std::string>::Err(std::string(option) + " can be " + list_words(choices.words) + cli_args_not(value) +
                                    did_you_mean(trim(value), choices.words));
}

Status check_tool_names(std::string_view option, const std::vector<std::string>& names, const std::set<std::string>& tools) {
    const std::vector<std::string> known(tools.begin(), tools.end());
    for (const std::string& name : names) {
        if (tools.contains(name) || name.starts_with("mcp__") || name.starts_with("mcp:") || name.starts_with("promoted:") || name == "watch:auto_turn") continue;
        const std::string meant = did_you_mean(name, known);
        return Status::Err(std::string(option) + ": There is no tool " + cli_args_quote(name) + "." +
                           (meant.empty() ? " It can be " + list_words(known) + "." : meant));
    }
    return Status::Ok();
}

Status check_file(std::string_view option, const std::string& path) {
    if (path.empty()) return Status::Ok();
    struct stat st {};
    const auto cant_read = [&](const std::string& why) { return Status::Err(std::string(option) + ": Can't read " + printable_path(path) + ": " + why); };
    if (stat(path.c_str(), &st) != 0) return cant_read(std::strerror(errno));
    if (S_ISDIR(st.st_mode)) return cant_read("It is a folder.");
    if (access(path.c_str(), R_OK) != 0) return cant_read(std::strerror(errno));
    return Status::Ok();
}

}  // namespace proteus
