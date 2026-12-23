// Rules for files hold wherever the names or the content of a file show, not only in calls that name it.
#include "mock_model.hpp"

#include "core/process_util.hpp"
#include "core/replay.hpp"
#include "security/path_policy.hpp"
#include "security/permissions.hpp"
#include "store/store.hpp"
#include "tools/tools.hpp"

#include <array>
#include <atomic>
#include <cctype>
#include <initializer_list>
#include <random>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace {

using proteus::ApprovalMode;
using proteus::PermissionEffect;
using Rules = std::vector<proteus::PermissionRule>;

bool has(const std::string& text, std::string_view part) { return text.find(part) != std::string::npos; }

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

proteus::PermissionRule rule(PermissionEffect effect, const char* tool, const std::string& target, const char* scope = "test") {
    return {effect, tool, target, scope};
}

const std::vector<std::string> kFiles = {"a.txt", "private/notes.txt", "private/deep/more.txt", "src/private.txt", "src/b.cpp"};

// --- Searches ---

TEST(grep_leaves_out_what_a_rule_forbids_to_read) {
    const std::string open = "a.txt:1: needle\nsrc/b.cpp:1: needle\nsrc/private.txt:1: needle\n";
    for (const ApprovalMode mode : {ApprovalMode::Ask, ApprovalMode::Auto, ApprovalMode::Yolo}) {
        const std::string in_mode = std::string(" in the mode ") + proteus::approval_mode_name(mode);
        for (const char* tool : {"grep", "read", "*", ""}) {
            for (const char* target : {"**/private/**", "{ws}/private/**", "private/**"}) {
                for (const char* scope : {"test", "locked"}) {
                    RuleWorkspace ws(kFiles, {rule(PermissionEffect::Deny, tool, target, scope)}, mode);
                    const std::string what = std::string("deny ") + tool + " " + target + " (" + scope + ")" + in_mode + ": ";
                    const std::string all = ws.grep();
                    CHECK_CASE(all == open + "(not searched, a rule forbids it: private)\n", what + all);
                    for (const char* named : {"private", "private/notes.txt", "private/deep"}) {
                        const std::string refused = ws.grep(named);
                        CHECK_CASE(has(refused, "Blocked by deny permission rule") && ws.asked.empty(), what + named + ": " + refused);
                    }
                }
            }
        }
    }

    // A rule for single files. With a filter, only what fits is named.
    RuleWorkspace ws({"a.txt", "b.key.txt", "sub/c.key.txt", "sub/d.cpp"}, {rule(PermissionEffect::Deny, "read", "**/*.key.txt")});
    const std::string all = ws.grep();
    CHECK_CASE(all == "a.txt:1: needle\nsub/d.cpp:1: needle\n(not searched, a rule forbids it: b.key.txt, sub/c.key.txt)\n", all);
    const std::string cpp = ws.grep("", "\"glob\":\"*.cpp\"");
    CHECK_CASE(cpp == "sub/d.cpp:1: needle\n", "nothing that fits is left out: " + cpp);
    const std::string below = ws.grep("sub");
    CHECK_CASE(below == "sub/d.cpp:1: needle\n(not searched, a rule forbids it: sub/c.key.txt)\n", "below a folder: " + below);
    const std::string names = ws.grep("", "\"files_only\":true");
    CHECK_CASE(has(names, "a.txt\n") && !has(names, "c.key.txt\n"), "only names of files: " + names);

    // Rules for other tools say nothing about a search.
    RuleWorkspace other(kFiles, {rule(PermissionEffect::Deny, "write", "**/private/**"), rule(PermissionEffect::Deny, "glob", "**/private/**"),
                                 rule(PermissionEffect::Ask, "shell", "**")});
    const std::string found = other.grep();
    CHECK_CASE(has(found, "private/notes.txt:1:") && !has(found, "a rule"), "rules for other tools: " + found);
}

TEST(glob_leaves_out_what_a_rule_forbids_to_list) {
    for (const ApprovalMode mode : {ApprovalMode::Auto, ApprovalMode::Yolo}) {
        for (const char* tool : {"glob", "*"}) {
            RuleWorkspace ws(kFiles, {rule(PermissionEffect::Deny, tool, "**/private/**")}, mode);
            const std::string all = ws.glob();
            CHECK_CASE(all == "a.txt\nsrc/b.cpp\nsrc/private.txt\n(not listed, a rule forbids it: private)\n", all);
            CHECK_CASE(has(ws.glob("**", "private"), "Blocked by deny permission rule"), "the folder itself");
        }
    }
    // Names aren't content.
    RuleWorkspace names(kFiles, {rule(PermissionEffect::Deny, "read", "**/private/**"), rule(PermissionEffect::Deny, "grep", "**/private/**")});
    const std::string listed = names.glob();
    CHECK_CASE(listed == "a.txt\nprivate/deep/more.txt\nprivate/notes.txt\nsrc/b.cpp\nsrc/private.txt\n", "a rule for read: " + listed);

    // The answer must not tell the names that it leaves out, nor whether one fits the pattern.
    RuleWorkspace keys({"a.txt", "b.key", "sub/c.key"}, {rule(PermissionEffect::Deny, "glob", "**/*.key")});
    CHECK_CASE(keys.glob() == "a.txt\n(not listed, a rule forbids it: 2 files)\n", keys.glob());
    for (const char* pattern : {"b*", "x*", "sub/*", "*.key"}) {
        const std::string none = keys.glob(pattern);
        CHECK_CASE(none == "(no matching files among 1)\n(not listed, a rule forbids it: 2 files)\n", std::string(pattern) + ": " + none);
    }
    RuleWorkspace both({"a.txt", "b.secret", "sub/c.secret"},
                       {rule(PermissionEffect::Deny, "glob", "**/*.secret"), rule(PermissionEffect::Deny, "read", "**/*.secret")});
    CHECK_CASE(both.grep() == "a.txt:1: needle\n(not searched, a rule forbids it: 2 files)\n", "grep doesn't tell them either: " + both.grep());
}

TEST(a_search_passes_over_files_that_a_rule_wants_a_question_for) {
    const std::string offer = "(not searched, a rule says to ask first: private. Name one as 'path' to ask for it.)\n";
    for (const char* tool : {"grep", "read"}) {
        RuleWorkspace ws(kFiles, {rule(PermissionEffect::Ask, tool, "**/private/**")});
        const std::string all = ws.grep();
        CHECK_CASE(has(all, "a.txt:1:") && !has(all, "private/notes.txt") && has(all, offer) && ws.asked.empty(), all);
        for (const char* named : {"private", "private/notes.txt"}) {
            ws.asked.clear();
            ws.answer = proteus::UserApproval::Deny;
            const std::string refused = ws.grep(named);
            CHECK_CASE(ws.asked.size() == 1 && has(refused, "Denied by user"), std::string("asks for ") + named + ": " + refused);
            ws.answer = proteus::UserApproval::AllowOnce;
            const std::string agreed = ws.grep(named);
            CHECK_CASE(ws.asked.size() == 2 && has(agreed, "private/notes.txt:1: needle\n") && !has(agreed, "a rule"),
                       std::string("searches ") + named + " after a yes: " + agreed);
        }
        CHECK_CASE(!has(ws.grep(), "private/notes.txt"), "a yes for the folder isn't one for later searches");

        ws.perms.set_mode(ApprovalMode::Yolo);
        const std::string yolo = ws.grep();
        CHECK_CASE(has(yolo, "private/notes.txt:1:") && !has(yolo, "a rule"), "yolo answers yes: " + yolo);
    }

    // A yes for a folder answers the rule for this folder, but not another one for something in it.
    RuleWorkspace inner(kFiles, {rule(PermissionEffect::Ask, "read", "**/private/**"), rule(PermissionEffect::Ask, "read", "**/deep/**"),
                                 rule(PermissionEffect::Deny, "read", "**/private/notes.*")});
    inner.answer = proteus::UserApproval::AllowOnce;
    inner.put("private/plain.txt");
    const std::string in_private = inner.grep("private");
    CHECK_CASE(in_private == "private/plain.txt:1: needle\n(not searched, a rule forbids it: private/notes.txt)\n"
                             "(not searched, a rule says to ask first: private/deep. Name one as 'path' to ask for it.)\n",
               in_private);

    // Locked rules ask in every mode.
    RuleWorkspace locked(kFiles, {rule(PermissionEffect::Ask, "read", "**/private/**", "locked"), rule(PermissionEffect::Allow, "grep", "")},
                         ApprovalMode::Yolo);
    const std::string hidden = locked.grep();
    CHECK_CASE(!has(hidden, "private/notes.txt") && has(hidden, offer), "a locked rule in yolo: " + hidden);
    (void)locked.grep("private");
    CHECK_CASE(locked.asked.size() == 1, "a locked rule asks in yolo, and an allow rule doesn't change that");

    RuleWorkspace names(kFiles, {rule(PermissionEffect::Ask, "glob", "**/private/**")});
    const std::string listed = names.glob();
    CHECK_CASE(!has(listed, "private/notes.txt") &&
                   has(listed, "(not listed, a rule says to ask first: private. Name one as 'path' to ask for it.)\n"), listed);
    names.answer = proteus::UserApproval::AllowOnce;
    const std::string agreed = names.glob("**", "private");
    CHECK_CASE(names.asked.size() == 1 && agreed == "private/deep/more.txt\nprivate/notes.txt\n", agreed);
}

TEST(a_search_shows_what_the_user_has_allowed) {
    const proteus::PermissionRule ask = rule(PermissionEffect::Ask, "read", "**/private/**");
    {
        RuleWorkspace ws(kFiles, {ask, rule(PermissionEffect::Allow, "grep", "**/private/notes.txt")});
        const std::string found = ws.grep();
        CHECK_CASE(has(found, "private/notes.txt:1:") && has(found, "a rule says to ask first: private/deep"), "an allow rule for a file: " + found);
    }
    {
        // What may be read without a question may be searched, too.
        RuleWorkspace ws(kFiles, {ask, rule(PermissionEffect::Allow, "read", "**/deep/**")});
        const std::string found = ws.grep();
        CHECK_CASE(has(found, "private/deep/more.txt:1:") && has(found, "a rule says to ask first: private/notes.txt"), "an allow rule for read: " + found);
    }
    {
        RuleWorkspace ws(kFiles, {ask});
        ws.answer = proteus::UserApproval::AllowSession;
        (void)ws.grep("private");
        const std::string found = ws.grep();
        CHECK_CASE(ws.asked.size() == 1 && has(found, "private/notes.txt:1:") && !has(found, "a rule"), "a saved approval: " + found);
    }
    {
        RuleWorkspace ws(kFiles, {ask, rule(PermissionEffect::Deny, "read", "**/deep/**"), rule(PermissionEffect::Allow, "", "")});
        const std::string found = ws.grep();
        CHECK_CASE(has(found, "private/notes.txt:1:") && !has(found, "more.txt:1:"), "deny comes first: " + found);
    }
}

// A search leaves out a file exactly if naming it would be refused or lead to a question.
TEST(searches_and_single_calls_follow_the_same_rules) {
    const std::vector<std::string> files = {"a.txt", "b.cpp", "docs/a.txt", "docs/x/c.txt", "docs/x/y/b.cpp", "src/docs/a.txt", "src/x/b.cpp"};
    const std::vector<std::string> targets = {"", "**", "**/docs/**", "docs/**", "{ws}/docs/**", "**/x/**", "**/x/**/*", "**/*.txt", "*.txt", "**/a.*",
                                              "{ws}/src/*/b.cpp", "docs/x/c.txt", "exact:{ws}/docs/a.txt", "**/x/?.cpp", "**/x", "**/docs/*"};
    std::mt19937 random(7);
    const auto pick = [&](size_t n) { return static_cast<size_t>(random() % n); };
    int compared = 0;
    for (int round = 0; round < 250; ++round) {
        Rules rules;
        std::string what;
        for (size_t i = 0, n = 1 + pick(4); i < n; ++i) {
            const PermissionEffect effect = std::array{PermissionEffect::Allow, PermissionEffect::Ask, PermissionEffect::Deny}[pick(3)];
            const char* tool = std::array{"read", "grep", "glob", "*"}[pick(4)];
            rules.push_back(rule(effect, tool, targets[pick(targets.size())], pick(4) == 0 ? "locked" : "test"));
            what += std::string(proteus::permission_effect_name(effect)) + " " + tool + " " + rules.back().target_pattern + " (" + rules.back().scope + "); ";
        }
        RuleWorkspace ws(files, rules, std::array{ApprovalMode::Ask, ApprovalMode::Auto, ApprovalMode::Yolo}[pick(3)]);
        what += proteus::approval_mode_name(ws.perms.mode());
        for (const char* tool : {"grep", "glob"}) {
            // The search itself may be refused, or need a question. Without one, it can't have settled anything.
            const bool runs = ws.effect(tool, "") == PermissionEffect::Allow;
            if (!runs) continue;
            ++compared;
            const std::string found = tool == std::string("grep") ? ws.grep("", "\"files_only\":true") : ws.glob();
            for (const std::string& file : files) {
                ws.asked.clear();
                const proteus::PermissionDecision one =
                    ws.perms.check(proteus::build_builtin_permission_request(ws.dir, tool, "{\"path\":" + json_quote(file) + "}"));
                const bool shown = has("\n" + found, "\n" + file + "\n");
                CHECK_CASE(shown == (one.allowed && ws.asked.empty()), what + ": " + tool + (shown ? " shows " : " leaves out ") + file);
            }
        }
        if (g_failed_checks > 0) return;
    }
    EXPECT_TRUE(compared > 100);
}

TEST(rules_ignore_case_and_spelling_as_the_system_does) {
    const bool ignores_case = proteus::paths_ignore_case();
    RuleWorkspace ws({"Private/Notes.txt", "a.txt"}, {rule(PermissionEffect::Deny, "read", "**/private/**")});
    CHECK_CASE(has(ws.grep(), "Private/Notes.txt:1:") == !ignores_case, "case: " + ws.grep());

    if (proteus::shell_host_is_windows()) {
        const std::string rest = ws.dir.substr(2);  // without the drive, such as C:
        const std::string upper(1, static_cast<char>(std::toupper(static_cast<unsigned char>(ws.dir[0]))));
        const std::string lower(1, static_cast<char>(std::tolower(static_cast<unsigned char>(ws.dir[0]))));
        EXPECT_TRUE(has(ws.dir, ":/"));
        for (const std::string& target : {lower + ":" + rest + "/private/**", "/" + lower + rest + "/PRIVATE/**", "/" + upper + rest + "/private/**",
                                          std::string("private\\**"), upper + ":\\" + rest.substr(1) + "\\private\\**"}) {
            ws.perms.load_defaults(ws.dir);
            ws.perms.add_rule(rule(PermissionEffect::Deny, "read", target));
            const std::string found = ws.grep();
            CHECK_CASE(!has(found, "Private/Notes.txt:1:") && has(found, "a rule forbids it: Private"), target + ": " + found);
        }
    }

    // A search that starts in a folder behind a link, and a workspace that is reached through one.
    RuleWorkspace real({"a.txt", "outer/private/notes.txt", "outer/b.txt"}, {});
    if (make_folder_link(real.path("outer"), real.path("link"))) {
        for (const std::string& target : {std::string("**/outer/private/**"), real.path("outer/private/**"), real.path("link/private/**")}) {
            real.perms.load_defaults(real.dir);
            real.perms.add_rule(rule(PermissionEffect::Deny, "read", target));
            const std::string found = real.grep("link");
            CHECK_CASE(has(found, "b.txt:1:") && !has(found, "notes.txt:1:") && has(found, "a rule forbids it: "), "through a link, " + target + ": " + found);
        }
        const std::string alias = make_temp_dir("proteus_alias") + "/ws";
        EXPECT_TRUE(make_folder_link(real.dir, alias));
        real.perms.load_defaults(alias);
        real.rt.workspace_dir = alias;
        for (const std::string& target : {std::string("outer/private/**"), alias + "/outer/private/**", real.path("outer/private/**")}) {
            real.perms.load_defaults(alias);
            real.perms.add_rule(rule(PermissionEffect::Deny, "read", target));
            const std::string found = real.grep();
            CHECK_CASE(has(found, "outer/b.txt:1:") && !has(found, "notes.txt:1:"), "a workspace behind a link, " + target + ": " + found);
        }
    }
}

TEST(searches_in_a_dry_run_follow_the_rules) {
    RuleWorkspace ws(kFiles, {rule(PermissionEffect::Deny, "read", "**/private/**"), rule(PermissionEffect::Deny, "glob", "**/hidden/**")});
    proteus::DryRunOverlay overlay;
    ws.rt.dry_run_overlay = &overlay;
    for (const char* file : {"private/new.txt", "private/notes.txt", "fresh/private/new.txt", "fresh/open.txt", "hidden/new.txt"}) {
        EXPECT_TRUE(overlay.set_virtual_file(ws.path(file), "", file_exists(ws.path(file)), "needle staged\n").ok());
    }
    const std::string found = ws.grep();
    CHECK_CASE(has(found, "fresh/open.txt:1: needle staged") && has(found, "hidden/new.txt:1:") && !has(found, "private/new.txt:") && !has(found, "private/notes.txt:"), "grep: " + found);
    CHECK_CASE(has(found, "(not searched, a rule forbids it: private, fresh/private/new.txt)\n"), "names each once: " + found);
    const std::string listed = ws.glob();
    CHECK_CASE(has(listed, "private/new.txt\n") && has(listed, "fresh/open.txt\n") && !has(listed, "hidden/"), "glob: " + listed);
}

TEST(default_rules_leave_searches_as_they_are) {
    RuleWorkspace ws({"a.txt", ".env", "private/b.txt", "id_rsa", ".gitignore", "node_modules/x/c.txt"});
    ws.put(".gitignore", "*.log\n");
    const std::string grep = ws.grep(), glob = ws.glob();
    ws.rt.permissions = nullptr;
    CHECK_CASE(ws.grep() == grep && ws.glob() == glob, "grep: " + grep + "glob: " + glob);
    CHECK_CASE(!has(grep + glob, "a rule"), grep + glob);
}

TEST(rules_can_change_while_searches_run) {
    std::vector<std::string> files;
    for (int i = 0; i < 300; ++i) files.push_back((i % 3 == 0 ? "private/f" : "open/f") + std::to_string(i) + ".txt");
    RuleWorkspace ws(files, {rule(PermissionEffect::Deny, "read", "**/private/**")});
    std::atomic<bool> done{false};
    std::atomic<int> leaks{0};
    std::vector<std::thread> searches;
    for (int i = 0; i < 4; ++i) {
        searches.emplace_back([&] {
            const proteus::ToolRuntime rt = ws.rt;
            while (!done) {
                const std::string out = proteus::execute_builtin_tool(rt, "grep", R"({"pattern":"needle","max_results":500})").output;
                if (has(out, "private/f") || !has(out, "open/f1.txt:1:")) ++leaks;
            }
        });
    }
    for (int i = 0; i < 200; ++i) {
        ws.perms.add_rule(rule(PermissionEffect::Deny, "read", "**/other" + std::to_string(i) + "/**"));
        if (i % 20 == 0) ws.perms.set_mode(i % 40 == 0 ? ApprovalMode::Yolo : ApprovalMode::Auto);
    }
    done = true;
    for (std::thread& search : searches) search.join();
    EXPECT_EQ(leaks.load(), 0);
}

}  // namespace
