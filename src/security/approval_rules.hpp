#pragma once

#include "core/result.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace proteus {

struct PermissionRequest;

// What "always" and "for this session" save. The prompt shows describe_rule(), and nothing beyond
// that is ever allowed by it.
struct ApprovalRule {
    enum class Kind {
        Words,      // shell: a command that starts with these words
        Command,    // shell: one command with exactly these words
        Text,       // shell: the whole command as it was written
        Workspace,  // file tools: any file in the workspace that isn't a secret file
        File,       // file tools: one file
        Folder,     // glob and grep: one folder and what is below it
        Site,       // web_fetch: one scheme, host and port
        Target,     // exactly this target
        Resources,  // MCP: the resources of one server
        Tool,       // the tool, whatever its target
    };
    int64_t id = 0;  // row in permission_rules; 0 when it lasts for this session only
    std::string tool;
    Kind kind = Kind::Target;
    std::vector<std::string> value;
};

// The rules that would cover this request from now on. Empty if none can.
std::vector<ApprovalRule> rules_for_request(const PermissionRequest& req);

// True if these rules together allow the request. A chain of commands needs a rule for every part
// that does more than read.
bool rules_cover(const std::vector<ApprovalRule>& rules, const PermissionRequest& req);

bool same_rule(const ApprovalRule& a, const ApprovalRule& b);

// "git add …", "edit files in the workspace"
std::string describe_rule(const ApprovalRule& rule);
std::string describe_rules(const std::vector<ApprovalRule>& rules);

// How a rule is kept in the target_pattern column. Version 0.7.1 and earlier find no match for it.
std::string encode_rule_target(const ApprovalRule& rule);
std::optional<ApprovalRule> decode_rule(const std::string& tool, const std::string& target_pattern);

// Names the project a workspace belongs to. Linked git worktrees of a repository share one.
std::string project_key(const std::string& workspace_dir);

}  // namespace proteus
