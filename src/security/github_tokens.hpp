#pragma once

#include "overlay/overlay.hpp"

#include <string>
#include <string_view>

// GitHub and Copilot tokens go to GitHub, or to a server that the user's own config names for them.
// A project's config can't send them anywhere else, trusted or not.

namespace proteus {

// An https address on one of GitHub's own domains.
bool is_github_url(std::string_view url);

// The same scheme, host and port.
bool is_same_server(std::string_view url, std::string_view other);

// An environment variable that holds a GitHub or Copilot token, going by its name or its value.
bool is_github_token_variable(const std::string& name);

// Undoes what a project's config.json changed for a provider where such a token would go elsewhere.
// own is the config without the project's, from own_file. In both, the provider entries are complete.
// Adds a line to cfg.notices for each case.
void keep_github_tokens_home(AppConfig& cfg, const AppConfig& own, const std::string& own_file);

}  // namespace proteus
