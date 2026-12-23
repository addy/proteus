#include "security/file_rules.hpp"

#include "security/path_policy.hpp"
#include "security/rule_order.hpp"

#include <algorithm>
#include <utility>

namespace proteus {
namespace filerules {

constexpr std::string_view kExact = "exact:";
constexpr std::string_view kSomeFile = "\x01";  // stands for the path below a folder

// The longest part of a pattern without wildcards.
static std::string longest_literal(std::string_view pattern) {
    std::string_view longest;
    size_t start = 0;
    for (size_t i = 0; i <= pattern.size();) {
        if (i < pattern.size() && pattern[i] != '*' && pattern[i] != '?') {
            ++i;
            continue;
        }
        if (i - start > longest.size()) longest = pattern.substr(start, i - start);
        i += pattern.substr(std::min(i, pattern.size())).starts_with("**/") ? 3 : 1;  // **/x also matches x
        start = i;
    }
    return std::string(longest);
}

}  // namespace filerules

FilePattern::FilePattern(std::string_view pattern) : exact_(pattern.starts_with(filerules::kExact) && pattern != filerules::kExact) {
    if (exact_) {
        pattern_ = pattern.substr(filerules::kExact.size());
        return;
    }
    pattern_ = comparable(std::string(pattern));
    if (shell_host_is_windows()) std::replace(pattern_.begin(), pattern_.end(), '\\', '/');
    literal_ = filerules::longest_literal(pattern_);
    if (pattern_.empty()) inside_ = "**";
    else if (pattern_.ends_with("**")) inside_ = pattern_;
    else if (pattern_.ends_with("**/*")) inside_ = pattern_.substr(0, pattern_.size() - 2);
}

std::string FilePattern::comparable(std::string name) { return paths_ignore_case() ? to_lower(name) : name; }

bool FilePattern::matches(std::string_view name) const {
    if (exact_) return same_path(pattern_, name);
    return pattern_.empty() || (name.find(literal_) != std::string_view::npos && glob_match(pattern_, name));
}

bool FilePattern::covers(std::string_view folder) const {
    if (inside_.empty()) return false;
    return glob_match(inside_, std::string(folder) + (folder.empty() || folder.ends_with('/') ? "" : "/"));
}

bool FilePattern::may_match_in(std::string_view folder) const {
    if (folder.empty()) return !pattern_.starts_with('/') && !(pattern_.size() > 1 && pattern_[1] == ':');
    if (exact_) return path_within(folder, pattern_);
    const std::string inside = std::string(folder) + (folder.ends_with('/') ? "" : "/");
    const std::string_view start = std::string_view(pattern_).substr(0, pattern_.find_first_of("*?"));
    return start.starts_with(inside) || inside.starts_with(start);
}

std::vector<std::string> names_of_file(const PermissionRequest& req, const std::string& workspace_dir, PermissionEffect effect) {
    std::vector<std::string> names{req.target};
    if (path_within(req.file.workspace, req.target)) {
        const std::string rel = path_below(req.file.workspace, req.target);
        names.push_back(rel.empty() ? workspace_dir : join_path(workspace_dir, rel));
        if (!rel.empty()) names.push_back(rel);
    }
    if (effect != PermissionEffect::Allow) {
        const std::string requested = plain_path(req.file.requested);
        names.push_back(normalize_slashes(req.file.requested));
        names.push_back(requested);
        for (const std::string& folder : {workspace_dir, req.file.workspace_as_given}) {
            if (folder.empty() || !path_within(folder, requested)) continue;
            if (std::string rel = path_below(folder, requested); !rel.empty()) names.push_back(std::move(rel));
        }
    }
    for (size_t i = 0, n = names.size(); i < n; ++i) {
        if (names[i].size() >= 3 && names[i][1] == ':' && names[i][2] == '/') {
            names.push_back("/" + names[i].substr(0, 1) + names[i].substr(2));  // C:/x as /C/x
        }
    }
    return names;
}

// One file or folder that somebody has come across, for answer_of_rules().
struct FileRules::Found {
    const ForTool& of;
    const std::vector<Name>& names;
    const PermissionRequest& request;
    bool named = false;  // by somebody who wants to see what is in it, if it is a folder

    bool matches(const Rule& rule) const {
        const bool allows = rule.effect == PermissionEffect::Allow;
        return std::any_of(names.begin(), names.end(), [&](const Name& name) {
            return (name.real || !allows) && (rule.pattern.matches(name.text) || (named && rule.pattern.covers(name.text)));
        });
    }
    bool covered_by(const Rule& rule) const {
        return std::any_of(names.begin(), names.end(), [&](const Name& name) { return rule.pattern.covers(name.text); });
    }
    bool allowed(const std::vector<Rule>& rules) const {
        return first_rule(rules, PermissionEffect::Allow, [this](const Rule& rule) { return matches(rule); }) != nullptr;
    }
    bool allowed_by_user() const {
        PermissionRequest as_tool = request;
        as_tool.tool_name = of.tool;
        const auto by_user = [this](const Rule& rule) { return rule.scope != "default" && matches(rule); };
        return rules_cover(of.approvals, as_tool) || first_rule(of.rules, PermissionEffect::Allow, by_user) != nullptr;
    }
    bool refused() const { return false; }
    bool needs_question() const { return false; }
};

// Finds out what the names of files below the folder start with, so that it takes no more than putting two texts together
// to get the names of each file. The folder has been resolved, and a walk doesn't follow links, so this is the same.
void FileRules::start_in(const PermissionRequest& folder, const std::string& workspace_dir) {
    folder_ = folder;
    workspace_dir_ = workspace_dir;
    const auto add = [&](std::string below, PermissionRequest some_file, const std::string& in, const std::string& requested) {
        some_file.target = join_path(in, filerules::kSomeFile);
        some_file.file.requested = join_path(requested, filerules::kSomeFile);
        for (const PermissionEffect effect : {PermissionEffect::Allow, PermissionEffect::Deny}) {
            for (const std::string& name : names_of_file(some_file, workspace_dir, effect)) {
                std::string start = FilePattern::comparable(name.substr(0, name.size() - filerules::kSomeFile.size()));
                const bool known = std::any_of(starts_.begin(), starts_.end(), [&](const Start& s) { return s.below == below && s.name == start; });
                if (!known) starts_.push_back({below, std::move(start), effect == PermissionEffect::Allow});
            }
        }
    };
    add("", folder, folder.target, folder.file.requested);
    // Files in the workspace have names of their own if the search starts further up.
    if (path_within(folder.target, folder.file.workspace) && !same_path(folder.target, folder.file.workspace)) {
        add(FilePattern::comparable(path_below(folder.target, folder.file.workspace) + "/"), folder, folder.file.workspace, folder.file.workspace);
    }
}

std::vector<FileRules::Name> FileRules::names(std::string_view rel) const {
    const std::string path = FilePattern::comparable(std::string(rel));
    std::vector<Name> out;
    out.reserve(starts_.size());
    for (const Start& start : starts_) {
        if (path.starts_with(start.below)) out.push_back({start.name + path.substr(start.below.size()), start.real});
    }
    return out;
}

// Whether any rule could close it. Most files are done after this.
bool FileRules::any_about(const std::vector<Name>& names, bool named) const {
    return std::any_of(tools_.begin(), tools_.end(), [&](const ForTool& of) {
        const Found found{of, names, folder_, named};
        const auto about = [&](const Rule& rule) { return rule.effect != PermissionEffect::Allow && found.matches(rule); };
        return std::any_of(of.locked.begin(), of.locked.end(), about) || std::any_of(of.rules.begin(), of.rules.end(), about);
    });
}

FileRules::Access FileRules::answer(const std::vector<Name>& names, const PermissionRequest& request, bool named, PermissionRule* rule) const {
    const auto answer_for = [&](const ForTool& of) { return answer_of_rules(of.locked, of.rules, Found{of, names, request, named}); };
    RuleAnswer<Rule> answer = answer_for(tools_[0]);
    if (tools_.size() > 1) answer = search_and_read(answer, answer_for(tools_[1]));
    if (rule && answer.rule) *rule = *answer.rule;
    return answer.effect == PermissionEffect::Deny ? Access::Denied : answer.effect == PermissionEffect::Ask ? Access::Ask : Access::Open;
}

FileRules::Access FileRules::file(std::string_view rel, PermissionRule* rule) const {
    if (!any()) return Access::Open;
    const std::vector<Name> found = names(rel);
    if (!any_about(found, false)) return Access::Open;
    PermissionRequest request = folder_;
    request.target = join_path(folder_.target, rel);
    return answer(found, request, false, rule);
}

bool FileRules::possible_in(std::string_view rel, PermissionRule* rule) const {
    if (!any()) return false;
    std::vector<Name> folders = names(rel);
    const std::string path = FilePattern::comparable(std::string(rel));
    for (const Start& start : starts_) {
        // The folder that this one stands for is further down.
        if (start.below.size() > path.size() && start.below.starts_with(path.empty() ? path : path + "/")) folders.push_back({start.name, start.real});
    }
    for (const ForTool& of : tools_) {
        for (const std::vector<Rule>* rules : {&of.locked, &of.rules}) {
            for (const Rule& candidate : *rules) {
                if (candidate.effect == PermissionEffect::Allow) continue;
                if (std::none_of(folders.begin(), folders.end(), [&](const Name& name) { return candidate.pattern.may_match_in(name.text); })) continue;
                if (rule) *rule = candidate;
                return true;
            }
        }
    }
    return false;
}

FileRules FileRules::in(const std::string& folder) const {
    if (!any()) return {};
    FileRules out;
    out.tools_ = tools_;
    PermissionRequest request = folder_;
    request.file = {};
    request.target = folder;
    resolve_file_request(request, folder_.file.workspace_as_given);
    request.file.secret = false;
    request.file.certain = true;
    out.start_in(request, workspace_dir_);
    return out;
}

PermissionRule FileRules::first() const {
    for (const ForTool& of : tools_) {
        for (const std::vector<Rule>* rules : {&of.locked, &of.rules}) {
            const auto rule = std::find_if(rules->begin(), rules->end(), [](const Rule& r) { return r.effect != PermissionEffect::Allow; });
            if (rule != rules->end()) return *rule;
        }
    }
    return {};
}

std::string FileRules::key() const {
    std::string out;
    const auto add = [&](const std::string& text) { (out += text) += '\0'; };
    for (const ForTool& of : tools_) {
        add(of.tool);
        for (const std::vector<Rule>* rules : {&of.locked, &of.rules}) {
            for (const Rule& rule : *rules) {
                add(permission_effect_name(rule.effect));
                add(rule.tool_pattern);
                add(rule.target_pattern);
                add(rule.scope);
            }
            add("");
        }
        for (const ApprovalRule& approval : of.approvals) {
            add(std::to_string(static_cast<int>(approval.kind)));
            for (const std::string& value : approval.value) add(value);
        }
    }
    return out;
}

FileRules::Access FileRules::path(const std::string& absolute, PermissionRule* rule) const {
    if (!any()) return Access::Open;
    PermissionRequest request = folder_;
    request.target = real_path(absolute).path;
    request.file.requested = absolute;
    std::vector<Name> names;
    for (const PermissionEffect effect : {PermissionEffect::Allow, PermissionEffect::Deny}) {
        for (const std::string& name : names_of_file(request, workspace_dir_, effect)) {
            const std::string text = FilePattern::comparable(name);
            if (std::none_of(names.begin(), names.end(), [&](const Name& known) { return known.text == text; })) {
                names.push_back({text, effect == PermissionEffect::Allow});
            }
        }
    }
    return any_about(names, true) ? answer(names, request, true, rule) : Access::Open;
}

FileRules FileRules::only_locked() const {
    FileRules out = *this;
    bool any = false;
    for (ForTool& of : out.tools_) {
        of.rules.clear();
        of.approvals.clear();
        any = any || std::any_of(of.locked.begin(), of.locked.end(), [](const Rule& rule) { return rule.effect != PermissionEffect::Allow; });
    }
    return any ? out : FileRules();
}

FileRules::Access FileRules::folder(std::string_view rel) const {
    if (!any()) return Access::Open;
    const std::vector<Name> found = names(rel);
    bool asks = false;
    bool asks_always = false;
    bool some_allowed = false;
    for (const ForTool& of : tools_) {
        const Found folder{of, found, folder_};
        some_allowed = some_allowed || !of.approvals.empty();
        for (const std::vector<Rule>* rules : {&of.locked, &of.rules}) {
            for (const Rule& rule : *rules) {
                some_allowed = some_allowed || rule.effect == PermissionEffect::Allow;
                if (rule.effect == PermissionEffect::Allow || !folder.covered_by(rule)) continue;
                if (rule.effect == PermissionEffect::Deny) return Access::Denied;
                asks = true;
                asks_always = asks_always || rules == &of.locked;
            }
        }
    }
    return asks_always || (asks && !some_allowed) ? Access::Ask : Access::Open;
}

FileRules PermissionEngine::file_rules(const std::string& tool, const std::string& folder, bool agreed, const std::string& of_workspace) const {
    // The rules that serve-mcp adds are for files that may hold secrets. Searches there leave them out on their own.
    const auto counts = [](const PermissionRule& rule) { return rule.scope != kServeMcpScope; };
    const auto about = [](const PermissionRule& rule, const std::string& name) { return rule.tool_pattern.empty() || glob_match(rule.tool_pattern, name); };
    const std::vector<std::string> tools = tool == "grep" ? std::vector<std::string>{"grep", "read"} : std::vector<std::string>{tool};
    std::vector<PermissionRule> locked;
    std::vector<PermissionRule> rules;
    FileRules out;
    std::string workspace;
    {
        std::lock_guard<std::mutex> lock(mu_);
        bool any = false;
        for (const std::string& name : tools) {
            for (const auto* list : {&locked_rules_, &rules_}) {
                for (const PermissionRule& rule : *list) any = any || (rule.effect != PermissionEffect::Allow && counts(rule) && about(rule, name));
            }
        }
        if (!any) return out;
        std::copy_if(locked_rules_.begin(), locked_rules_.end(), std::back_inserter(locked), counts);
        std::copy_if(rules_.begin(), rules_.end(), std::back_inserter(rules), counts);
        if (mode_ == ApprovalMode::Yolo) std::erase_if(rules, [](const PermissionRule& rule) { return rule.effect == PermissionEffect::Ask; });
        for (const std::string& name : tools) {
            FileRules::ForTool of{name, {}, {}, {}};
            std::copy_if(approvals_.begin(), approvals_.end(), std::back_inserter(of.approvals), [&](const ApprovalRule& rule) { return rule.tool == name; });
            out.tools_.push_back(std::move(of));
        }
        workspace = workspace_dir_;
    }

    PermissionRequest request;
    request.tool_name = tool;
    request.target = folder;
    resolve_file_request(request, of_workspace.empty() ? workspace : of_workspace);
    request.file.secret = false;  // what may hold secrets is another question
    request.file.certain = true;

    bool any = false;
    for (FileRules::ForTool& of : out.tools_) {
        request.tool_name = of.tool;
        const auto prepare = [&](const std::vector<PermissionRule>& from, std::vector<FileRules::Rule>& to) {
            for (const PermissionRule& rule : from) {
                if (!about(rule, of.tool)) continue;
                FileRules::Rule prepared{rule, FilePattern(rule.target_pattern)};
                if (agreed && rule.effect == PermissionEffect::Ask && rule_matches_file(prepared.pattern, request, workspace, rule.effect)) continue;
                any = any || rule.effect != PermissionEffect::Allow;
                to.push_back(std::move(prepared));
            }
        };
        prepare(locked, of.locked);
        prepare(rules, of.rules);
    }
    if (!any) return {};
    request.tool_name = tool;
    out.start_in(request, workspace);
    return out;
}

bool PermissionEngine::may_show(const std::string& path, const std::string& workspace) const {
    return file_rules("read", path, false, workspace).path(path) == FileRules::Access::Open;
}

NameRules name_rules(const PermissionEngine& permissions, std::string workspace) {
    return [&permissions, workspace = std::move(workspace)](const std::string& folder) { return permissions.file_rules("glob", folder, true, workspace); };
}

bool rule_matches_file(const FilePattern& pattern, const PermissionRequest& req, const std::string& workspace_dir, PermissionEffect effect) {
    // A folder is only named to see what is in it.
    const bool search = req.tool_name == "glob" || req.tool_name == "grep" || req.tool_name == "read";
    for (const std::string& spelled : names_of_file(req, workspace_dir, effect)) {
        const std::string name = FilePattern::comparable(spelled);
        if (pattern.matches(name) || (search && pattern.covers(name))) return true;
    }
    return false;
}

}  // namespace proteus
