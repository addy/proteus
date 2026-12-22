#pragma once

#include "tools/tools.hpp"

#include <cstddef>
#include <string>

// The glob and grep tools. Their answers name files the way the other tools take them, and always say
// what was left out: the model takes "no matches" at its word.

namespace proteus {

struct GlobRequest {
    std::string path;  // folder, as the model gave it; empty for the workspace
    std::string pattern;
};

struct GrepRequest {
    std::string path;  // folder or file
    std::string pattern;
    std::string glob;  // only files that match this
    bool regex = false;
    bool ignore_case = false;
    size_t context = 0;       // lines to show before and after each match
    bool files_only = false;  // just the names of files with a match
    size_t max_results = 100;
};

ToolExecutionResult glob_files(const ToolRuntime& rt, const GlobRequest& req);
ToolExecutionResult grep_files(const ToolRuntime& rt, const GrepRequest& req);

}  // namespace proteus
