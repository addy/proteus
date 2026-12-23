#pragma once

// A workspace with rules for its files, for tests of what the tools and commands show there.

#include "mock_model.hpp"

#include "core/program.hpp"
#include "security/folder_reads.hpp"
#include "security/path_policy.hpp"
#include "security/permissions.hpp"
#include "store/store.hpp"
#include "tools/tools.hpp"

#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using proteus::ApprovalMode;
using proteus::PermissionEffect;
using Rules = std::vector<proteus::PermissionRule>;

inline bool has(const std::string& text, std::string_view part) { return text.find(part) != std::string::npos; }

// A workspace with the same line in every file, and the tools at work in it.
struct RuleWorkspace {
    std::string dir;
    proteus::PermissionEngine perms;
    proteus::ToolRuntime rt;
    proteus::UserApproval answer = proteus::UserApproval::Deny;
    std::vector<proteus::PermissionRequest> asked;

    explicit RuleWorkspace(const std::vector<std::string>& files, const Rules& rules = {}, ApprovalMode mode = ApprovalMode::Auto)
        : dir(proteus::plain_path(make_temp_dir("proteus_rules"))) {
        for (const std::string& file : files) put(file);
        perms.load_defaults(dir);
        perms.set_mode(mode);
        for (proteus::PermissionRule rule : rules) {
            if (const size_t at = rule.target_pattern.find("{ws}"); at != std::string::npos) rule.target_pattern.replace(at, 4, dir);
            rule.scope == "locked" ? perms.add_locked_rule(rule) : perms.add_rule(rule);
        }
        perms.set_ask_callback([this](const proteus::PermissionRequest& request) {
            asked.push_back(request);
            return proteus::ApprovalResult{answer, ""};
        });
        rt.workspace_dir = dir;
        rt.permissions = &perms;
    }

    std::string path(const std::string& rel) const { return dir + "/" + rel; }
    void put(const std::string& rel, const std::string& content = "needle\n") const {
        (void)proteus::ensure_parent_dirs(path(rel));
        write_file_str(path(rel), content);
    }

    // Runs git in the workspace, or in one of its folders. Returns what it prints.
    std::string git(std::vector<std::string> args, const std::string& folder = "") const {
        proteus::ProgramStart start;
        start.argv = {"git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "core.autocrlf=false", "-c", "protocol.file.allow=always"};
        start.argv.insert(start.argv.end(), args.begin(), args.end());
        start.cwd = folder.empty() ? dir : path(folder);
        std::string out;
        const auto end = proteus::run_program(std::move(start), 60000, [&](std::string_view text) { out += text; });
        CHECK_CASE(end.ok() && end.value->exit_code == 0, "git " + args[0] + ": " + (end.ok() ? out : end.error->message));
        return out;
    }
    // Makes the workspace a repository, if it isn't one, and commits everything in it.
    void commit_all(const std::string& folder = "") const {
        git({"init", "-q"}, folder);
        git({"add", "-A"}, folder);
        git({"commit", "-q", "-m", "more"}, folder);
    }

    // "more" is JSON for further arguments, such as "glob":"*.txt".
    std::string grep(const std::string& folder = "", const std::string& more = "") { return run("grep", "needle", folder, more); }
    std::string glob(const std::string& pattern = "**", const std::string& folder = "") { return run("glob", pattern, folder, ""); }

    // Whether the rules let a tool go on with this file or folder.
    PermissionEffect effect(const char* tool, const std::string& rel) const {
        return perms.evaluate(proteus::build_builtin_permission_request(dir, tool, "{\"path\":" + json_quote(rel) + "}"));
    }

private:
    std::string run(const char* tool, const std::string& pattern, const std::string& folder, const std::string& more) {
        std::string args = "{\"pattern\":" + json_quote(pattern);
        if (!folder.empty()) args += ",\"path\":" + json_quote(folder);
        return proteus::execute_builtin_tool(rt, tool, args + (more.empty() ? "" : "," + more) + "}").output;
    }
};

inline proteus::PermissionRule rule(PermissionEffect effect, const char* tool, const std::string& target, const char* scope = "test") {
    return {effect, tool, target, scope};
}

inline const std::vector<std::string> kFiles = {"a.txt", "private/notes.txt", "private/deep/more.txt", "src/private.txt", "src/b.cpp"};

inline proteus::PermissionRequest command(const RuleWorkspace& ws, const std::string& text, const char* shell = "bash", const std::string& folder = "") {
    proteus::PermissionRequest request;
    request.tool_name = "shell";
    request.target = text;
    request.summary = "Run shell command";
    request.shell.kind = shell;
    request.shell.workspace_dir = ws.dir;
    request.shell.looked_up = std::make_shared<proteus::FolderLookups>(30000);  // so that a busy computer changes nothing
    if (!folder.empty()) request.shell.cwd = ws.path(folder);
    if (const size_t at = request.target.find("{ws}"); at != std::string::npos) request.target.replace(at, 4, ws.dir);
    return request;
}

// Whether a command runs without a question. If there is one, it is in ws.asked, and the answer is ws.answer.
inline bool runs(RuleWorkspace& ws, const std::string& text, const char* shell = "bash", const std::string& folder = "") {
    ws.asked.clear();
    return ws.perms.check(command(ws, text, shell, folder)).allowed && ws.asked.empty();
}
