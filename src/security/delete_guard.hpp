#pragma once

#include "security/shell_command.hpp"

#include <string>
#include <string_view>

namespace proteus {

// Finds a recursive delete of "/", a drive, the home folder, the workspace or a folder above either,
// in the spelling of any supported shell. A `cd` before it only counts as done if it can't have failed
// or been skipped. Returns why the command is refused, or "".
// This is a safety net for mistakes, not a sandbox. `main_workspace` is protected as well as the
// one in `ctx`, for subagents that work in a folder of their own.
std::string why_delete_is_refused(std::string_view cmd, const ShellContext& ctx,
                                  const std::string& main_workspace = "");

}  // namespace proteus
