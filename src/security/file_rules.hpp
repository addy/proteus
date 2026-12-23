#pragma once

#include "security/permissions.hpp"

#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace proteus {

// A pattern for files, as it stands in a rule. It ignores case where the system does.
class FilePattern {
public:
    explicit FilePattern(std::string_view pattern);

    // How a name has to be spelled for the functions below.
    static std::string comparable(std::string name);
    bool matches(std::string_view name) const;
    // Whether it is a pattern such as private/**, and matches everything in this folder.
    bool covers(std::string_view folder) const;
    // Whether it could match something in this folder, going by how it starts. "" is the folder where relative patterns start.
    bool may_match_in(std::string_view folder) const;

private:
    std::string pattern_;
    std::string literal_;  // part of every name that matches
    std::string inside_;   // matches the name of a folder with a slash at the end, if everything in it matches
    bool exact_ = false;
};

// The names of a file that rules are compared with. Rules that ask or forbid also look at the path as it was requested.
// Rules that allow only count for where it really leads.
std::vector<std::string> names_of_file(const PermissionRequest& req, const std::string& workspace_dir, PermissionEffect effect);

// Whether a rule with this pattern is about the file or folder in the request.
bool rule_matches_file(const FilePattern& pattern, const PermissionRequest& req, const std::string& workspace_dir, PermissionEffect effect);

// What the rules say about the files in a folder that a search finds or a list shows, although no call names them. See
// PermissionEngine::file_rules(). It has a copy of the rules and never looks at the disk.
class FileRules {
public:
    enum class Access {
        Open,
        Ask,     // the user wants to be asked before
        Denied,
    };

    FileRules() = default;

    // False if every file is open. Then there is no need to ask for each of them.
    bool any() const { return !tools_.empty(); }

    // `rel` is the path below the folder. `rule` gets the rule that forbids it or wants a question.
    Access file(std::string_view rel, PermissionRule* rule = nullptr) const;
    // Open unless the answer is the same for everything in it.
    Access folder(std::string_view rel) const;
    // False if no rule could close anything in it, so that nobody has to look there. `rule` gets the first one that could.
    bool possible_in(std::string_view rel, PermissionRule* rule = nullptr) const;
    // For a file or folder anywhere that somebody has named by its absolute path. This looks up where the path leads.
    Access path(const std::string& absolute, PermissionRule* rule = nullptr) const;

    // Only what the policy of a packed program says.
    FileRules only_locked() const;
    // The same rules for the files of another folder.
    FileRules in(const std::string& folder) const;
    // One that forbids something or wants a question.
    PermissionRule first() const;
    // The same text for the same rules.
    std::string key() const;

private:
    friend class PermissionEngine;

    struct Rule : PermissionRule {
        FilePattern pattern;
    };
    struct ForTool {
        std::string tool;
        std::vector<Rule> locked;
        std::vector<Rule> rules;
        std::vector<ApprovalRule> approvals;
    };
    struct Start {
        std::string below;  // for paths that start with this,
        std::string name;   // the name starts with that instead
        bool real = false;  // counts for rules that allow something, too
    };
    struct Name {
        std::string text;
        bool real = false;
    };
    struct Found;

    void start_in(const PermissionRequest& folder, const std::string& workspace_dir);
    std::vector<Name> names(std::string_view rel) const;
    bool any_about(const std::vector<Name>& names, bool named) const;
    Access answer(const std::vector<Name>& names, const PermissionRequest& request, bool named, PermissionRule* rule) const;

    std::vector<ForTool> tools_;  // the tool that shows the files, and for grep also read
    std::vector<Start> starts_;
    PermissionRequest folder_;
    std::string workspace_dir_;
};

// The rules for the names of the files in a folder, as they are whenever somebody calls it.
using NameRules = std::function<FileRules(const std::string& folder)>;
NameRules name_rules(const PermissionEngine& permissions, std::string workspace);

}  // namespace proteus
