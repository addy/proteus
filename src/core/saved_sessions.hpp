// The saved sessions as lists show them, and the command that lists and deletes them.
#pragma once

#include "store/store.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace proteus {

// Puts the sessions of `folder` before the others.
std::vector<SessionRecord> folder_first(std::vector<SessionRecord> sessions, const std::string& folder);

// When a session was used last ("now", "5 min", "3 h", "12 d", "2 y", or "open" in another Proteus), its folder
// ("~/projects/x"), and its title on one line.
std::string last_used_text(const SessionRecord& session, int64_t now_sec);
std::string folder_text(const std::string& folder);
std::string title_text(const SessionRecord& session);

// A line for each session: ID, age, folder, provider and model, title.
std::string session_lines(const std::vector<SessionRecord>& sessions, int64_t now_sec);

// proteus --sessions: prints them, those of `folder` first. Returns the exit code.
int print_sessions(Store& store, const std::string& folder);

// proteus sessions [prune]. `usual_db` is the database if the arguments don't name one. Returns the exit code.
int run_sessions_command(const std::vector<std::string>& args, const std::string& usual_db, const std::string& folder);

}  // namespace proteus
