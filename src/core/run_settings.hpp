// What one run uses: the settings in config.json, and the variables and options that win over them.
#pragma once

#include "core/result.hpp"
#include "overlay/overlay.hpp"

#include <optional>
#include <string>
#include <vector>

namespace proteus {

// The options for settings of config.json, except for those that belong to a provider: they are in ModelFlags.
struct SettingOptions {
    std::string shell = "";
    std::optional<int> max_turns = std::nullopt;
    std::optional<int> auto_compact_percent = std::nullopt;
    std::optional<int> verify_retries = std::nullopt;
    std::string verify_script = "";
    std::string finish_gate = "";  // the option that asks for it: "--verify", "--finish-gate" or "--verify-script"
    bool verify_fail_closed = false;
    bool no_meter = false;
};

// Changes `cfg` to what PROTEUS_SHELL, PROTEUS_SHELL_TIMEOUT_MS and the options say, together with AppConfig::from.
// Returns what is wrong in a variable.
std::vector<std::string> apply_options(AppConfig& cfg, const SettingOptions& options);

// An error if the shell that `cfg` names isn't on this computer. It says where it is named.
Status check_shell(const AppConfig& cfg);

// Lines for --info: the settings that belong to no provider, each with its value and what it comes from.
std::vector<std::string> describe_settings(const AppConfig& cfg);
// What the settings of a provider come from: "base_url, model from <file>", with a line for each source.
std::vector<std::string> describe_sources(const SettingSources& from);

}  // namespace proteus
