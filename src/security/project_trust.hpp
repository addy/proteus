#pragma once

#include "overlay/overlay.hpp"

#include <functional>
#include <map>
#include <string>
#include <vector>

// A project's .proteus folder can run commands, start servers and change where requests go.
// OverlayFS::create_default() leaves it out, except for its skills, until the user trusts it here.
// Answers are saved in trust.json in the user folder, for the project and its files as they were.

namespace proteus {

// Text, a path or the host of an address that comes from a project: on one line and safe to print.
std::string printable_line(const std::string& text);
std::string printable_path(const std::string& path);
std::string printable_host(const std::string& url);

// The files of a project folder that can change what Proteus does.
struct ProjectFolder {
    std::map<std::string, std::string> hashes;    // path below .proteus -> SHA-256
    std::map<std::string, std::string> contents;  // the bytes that were hashed
    bool complete = true;                         // false when the folder is too big to read in full
};
ProjectFolder read_project_folder(const std::string& project_root);

// Linked worktrees of one repository are the same project.
struct ProjectIdentity {
    std::string path;    // the folder that holds .proteus
    std::string repo;    // the repository's shared .git folder, or empty
    std::string subdir;  // where in the checkout the project is
};
ProjectIdentity identify_project(const std::string& project_root);

// One thing the project folder would do, safe to print.
struct ProjectEffect {
    std::string group;  // heading, such as "Runs"
    std::string text;
    bool is_new = false;  // wasn't there when the user last answered
};
std::vector<ProjectEffect> describe_project(const OverlayFS& overlay, const ProjectFolder& folder);

struct ProjectQuestion {
    std::string path;                    // the .proteus folder
    std::string reason;                  // why Proteus asks
    std::vector<std::string> changes;    // files that changed since the last answer
    std::vector<ProjectEffect> effects;
};

enum class ProjectAnswer {
    Trust,
    Continue,  // without the folder
    Quit,
    NotAsked,  // the question couldn't be shown
};

struct ProjectTrustOptions {
    bool trust_for_this_run = false;  // --trust-project
    // Set only when there is a terminal to ask in.
    std::function<ProjectAnswer(const ProjectQuestion&)> ask;
};

struct ProjectTrustResult {
    bool quit = false;                 // the user chose to quit
    std::string notice;                // one line for the user, or empty
    std::string status;                // for --info, or empty when there is nothing to trust
    std::vector<std::string> skipped;  // files that were left out
};

// Decides whether the project folder is used and applies the decision to the overlay. Call it right
// after OverlayFS::create_default(), before anything reads from the overlay.
ProjectTrustResult apply_project_trust(OverlayFS& overlay, const ProjectTrustOptions& options);

// `proteus trust [path]`, `--list` and `--remove [path]`. Returns the exit code.
int run_trust_command(const std::vector<std::string>& args);

}  // namespace proteus
