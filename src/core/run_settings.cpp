#include "core/run_settings.hpp"

#include "core/cli_args.hpp"
#include "core/json_file.hpp"
#include "security/project_trust.hpp"
#include "tools/tools.hpp"

#include <algorithm>
#include <cstdlib>
#include <utility>

namespace proteus {

std::vector<std::string> apply_options(AppConfig& cfg, const SettingOptions& options) {
    std::vector<std::string> mistakes;
    const auto set = [&](const char* name, auto& setting, const auto& value, const std::string& source) {
        setting = value;
        cfg.from[name] = source;
    };
    if (const char* shell = std::getenv("PROTEUS_SHELL"); shell && *shell) set("shell", cfg.shell, shell, "PROTEUS_SHELL");
    if (const char* timeout = std::getenv("PROTEUS_SHELL_TIMEOUT_MS"); timeout && *timeout) {
        const auto given = read_number("PROTEUS_SHELL_TIMEOUT_MS", timeout, 1);
        if (given.ok()) set("shell_timeout_ms", cfg.shell_timeout_ms, *given.value, "PROTEUS_SHELL_TIMEOUT_MS");
        else mistakes.push_back(given.error->message);
    }

    if (!options.shell.empty()) set("shell", cfg.shell, options.shell, "--shell");
    if (options.max_turns) set("max_turns", cfg.max_turns, *options.max_turns, "--max-turns");
    if (options.auto_compact_percent) set("auto_compact_percent", cfg.auto_compact_percent, *options.auto_compact_percent, "--auto-compact-percent");
    if (options.no_meter) set("enable_meter", cfg.enable_meter, false, "--no-meter");
    if (!options.finish_gate.empty()) set("finish_gate", cfg.finish_gate, true, options.finish_gate);
    if (!options.verify_script.empty()) set("verify_script", cfg.verify_script_path, options.verify_script, "--verify-script");
    if (options.verify_retries) set("max_verify_retries", cfg.max_verify_retries, *options.verify_retries, "--verify-retries");
    if (options.verify_fail_closed) set("verify_fail_closed", cfg.verify_fail_closed, true, "--verify-fail-closed");
    return mistakes;
}

Status check_shell(const AppConfig& cfg) {
    const auto from = cfg.from.find("shell");
    if (from == cfg.from.end()) return Status::Ok();
    const bool in_file = from->second != "--shell" && from->second != "PROTEUS_SHELL";
    return check_shell(in_file ? "\"shell\" in " + from->second : from->second, cfg.shell);
}

std::vector<std::string> describe_settings(const AppConfig& cfg) {
    const auto flag = [](bool on) { return std::string(on ? "true" : "false"); };
    const auto number = [](int64_t n, const char* without) { return n > 0 ? std::to_string(n) : std::string(without); };
    const auto text = [](const std::string& value, const char* without) { return value.empty() ? std::string(without) : printable_line(value); };
    const std::pair<const char*, std::string> settings[] = {
        {"default_provider", text(cfg.default_provider, "")},
        {"default_effort", text(cfg.default_effort, "what suits the model")},
        {"max_turns", number(cfg.max_turns, "unlimited")},
        {"context_window", number(cfg.context_window, "what suits the model")},
        {"max_tokens", number(cfg.max_tokens, "what suits the model")},
        {"auto_compact_percent", std::to_string(cfg.auto_compact_percent)},
        {"shell_timeout_ms", std::to_string(cfg.shell_timeout_ms)},
        {"enable_meter", flag(cfg.enable_meter)},
        {"finish_gate", flag(cfg.finish_gate)},
        {"verify_script", text(cfg.verify_script_path, "verify.ts, if there is one")},
        {"max_verify_retries", std::to_string(cfg.max_verify_retries)},
        {"verify_fail_closed", flag(cfg.verify_fail_closed)},
        {"notifications", flag(cfg.notifications)},
    };
    const auto padded = [](std::string column, size_t width) {
        column.resize(std::max(width, column.size() + 1), ' ');
        return column;
    };
    std::vector<std::string> lines;
    for (const auto& [name, value] : settings) {
        const auto from = cfg.from.find(name);
        lines.push_back(padded(name, 22) + padded(value, 28) + (from == cfg.from.end() ? "default" : from->second));
    }
    return lines;
}

std::vector<std::string> describe_sources(const SettingSources& from) {
    std::map<std::string, std::string> names;  // by source
    for (const auto& [name, source] : from) {
        std::string& list = names[source];
        const bool shown = !name.starts_with("headers.") || !may_be_key(name.substr(8));
        list += (list.empty() ? "" : ", ") + (shown ? name : "a header");
    }
    std::vector<std::string> lines;
    for (const auto& [source, list] : names) lines.push_back(list + " from " + source);
    return lines;
}

}  // namespace proteus
