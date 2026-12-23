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
#include <unistd.h>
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

// --- Commands ---

proteus::PermissionRequest command(const RuleWorkspace& ws, const std::string& text, const char* shell = "bash", const std::string& folder = "") {
    proteus::PermissionRequest request;
    request.tool_name = "shell";
    request.target = text;
    request.summary = "Run shell command";
    request.shell.kind = shell;
    request.shell.workspace_dir = ws.dir;
    if (!folder.empty()) request.shell.cwd = ws.path(folder);
    if (const size_t at = request.target.find("{ws}"); at != std::string::npos) request.target.replace(at, 4, ws.dir);
    return request;
}

// Whether a command runs without a question. If there is one, it is in ws.asked, and the answer is ws.answer.
bool runs(RuleWorkspace& ws, const std::string& text, const char* shell = "bash", const std::string& folder = "") {
    ws.asked.clear();
    return ws.perms.check(command(ws, text, shell, folder)).allowed && ws.asked.empty();
}

const std::vector<const char*> kNamesPrivate = {
    "cat private/notes.txt", "cat ./src/../private/notes.txt", "cat {ws}/private/notes.txt", "cat \"private/notes.txt\"",
    "head -n 5 private/notes.txt", "sed -n 1p private/notes.txt", "diff a.txt private/notes.txt", "cat a.txt; cat private/notes.txt",
    "cat a.txt | grep -f private/notes.txt", "grep needle a.txt private/notes.txt", "grep -r needle private", "rg needle private/deep",
    "cat priv*/notes.txt", "cat p[r]ivate/notes.txt", "cat private/*", "cat */notes.txt", "cat */deep/more.txt", "grep needle */*.txt",
    "ls private", "find private -type f", "cd private", "cd private && ls", "cd src && cat ../private/notes.txt", "cd nowhere; cat private/notes.txt",
    "git diff -- private/notes.txt", "git log -p -- private", "git blame private/notes.txt", "git show HEAD:private/notes.txt",
    "git show HEAD~2:./private/notes.txt", "git log -L1,3:private/notes.txt", "git diff -- ':(top)private'", "git diff -- ':/private'",
    "git diff -- 'priv*/notes.txt'", "git -C src show HEAD:private/notes.txt",
};
const std::vector<const char*> kOtherCommands = {
    "cat a.txt", "ls", "cat src/*.cpp", "cat *.txt", "grep private a.txt", "test -f private/notes.txt", "echo private/notes.txt",
    "cd src && cat b.cpp", "find . -name notes.txt", "git status", "git log -p -- src", "git show HEAD:a.txt", "git log --format='%h: %s' -n 3",
    // A decision that is still to be made: these go through folders that have files with a rule in them.
    "grep -r needle .", "git diff", "git show HEAD",
};

TEST(commands_ask_before_they_read_a_file_with_a_rule) {
    RuleWorkspace open(kFiles);
    (void)proteus::ensure_parent_dirs(open.path(".git/objects/x"));
    for (const auto* list : {&kNamesPrivate, &kOtherCommands}) {
        for (const char* text : *list) CHECK_CASE(runs(open, text), std::string("without a rule: ") + text);
    }
    for (const PermissionEffect effect : {PermissionEffect::Deny, PermissionEffect::Ask}) {
        for (const char* target : {"**/private/**", "private/**"}) {
            RuleWorkspace ws(kFiles, {rule(effect, "read", target)});
            for (const char* folder : {".git/objects/x", ".git/refs/x"}) (void)proteus::ensure_parent_dirs(ws.path(folder));
            write_file_str(ws.path(".git/HEAD"), "ref: refs/heads/main\n");
            for (const char* text : kNamesPrivate) {
                CHECK_CASE(!runs(ws, text) && ws.asked.size() == 1 && has(ws.asked[0].summary, "private"),
                           std::string(target) + ": " + text + (ws.asked.empty() ? " runs" : ": " + ws.asked[0].summary));
            }
            for (const char* text : kOtherCommands) CHECK_CASE(runs(ws, text), std::string(target) + ": " + text + " asks");
        }
    }
    RuleWorkspace names(kFiles, {rule(PermissionEffect::Deny, "grep", "**/private/**"), rule(PermissionEffect::Deny, "glob", "**/private/**")});
    EXPECT_TRUE(runs(names, "cat private/notes.txt"));  // a rule for read is the one for the content of a file
}

TEST(commands_of_powershell_ask_before_they_read_a_file_with_a_rule) {
    RuleWorkspace ws(kFiles, {rule(PermissionEffect::Deny, "read", "**/private/**")});
    for (const char* text : {"Get-Content private/notes.txt", "gc private\\notes.txt", "Get-Content a.txt,private/notes.txt", "Get-ChildItem private",
                             "Get-Content -Path:private/notes.txt", "Get-Content priv*/notes.txt", "Select-String needle private/*", "Set-Location private",
                             "Set-Location src; Get-Content ../private/notes.txt", "git show HEAD:private/notes.txt"}) {
        CHECK_CASE(!runs(ws, text, "powershell") && ws.asked.size() == 1 && has(ws.asked[0].summary, "private"), std::string(text) + " runs");
    }
    for (const char* text : {"Get-Content a.txt", "Get-ChildItem", "Get-Content src/*.cpp", "Set-Location src; Get-Content b.cpp"}) {
        CHECK_CASE(runs(ws, text, "powershell"), std::string(text) + " asks");
    }
}

TEST(commands_in_a_folder_with_a_rule_ask) {
    RuleWorkspace ws(kFiles, {rule(PermissionEffect::Deny, "read", "**/private/**")});
    for (const char* text : {"ls", "cat notes.txt", "cat *"}) CHECK_CASE(!runs(ws, text, "bash", "private"), std::string(text) + " runs");
    EXPECT_TRUE(runs(ws, "cat b.cpp", "bash", "src"));
    EXPECT_TRUE(!runs(ws, "cat ../private/notes.txt", "bash", "src"));

    // Links lead to the file, whatever they are called.
    if (make_folder_link(ws.path("private"), ws.path("src/link"))) {
        EXPECT_TRUE(!runs(ws, "cat src/link/notes.txt"));
        EXPECT_TRUE(!runs(ws, "cat src/l*/notes.txt"));
        EXPECT_TRUE(!runs(ws, "cd src/link && cat notes.txt"));
    }
}

TEST(names_in_a_command_never_count_from_the_folder_of_proteus) {
    RuleWorkspace ws(kFiles, {rule(PermissionEffect::Deny, "read", "**/private/**")});
    EXPECT_EQ(chdir(ws.path("private").c_str()), 0);
    EXPECT_TRUE(runs(ws, "git log -- notes.txt"));  // git finds no repository here
    EXPECT_EQ(chdir(ws.dir.c_str()), 0);
}

TEST(the_question_about_a_command_names_the_rule) {
    RuleWorkspace ws(kFiles, {rule(PermissionEffect::Deny, "read", "**/private/**"), rule(PermissionEffect::Ask, "*", "src/**")});
    EXPECT_TRUE(!runs(ws, "cat private/notes.txt"));
    EXPECT_EQ(ws.asked.at(0).summary, std::string("A rule forbids reading private/notes.txt: deny read **/private/**"));
    EXPECT_TRUE(!runs(ws, "cat s*/b.cpp"));
    EXPECT_EQ(ws.asked.at(0).summary, std::string("A rule says to ask before reading src/b.cpp: ask * src/**"));
    // It helps with other commands, too, which ask anyway.
    EXPECT_TRUE(!runs(ws, "cp private/notes.txt copy.txt"));
    EXPECT_EQ(ws.asked.at(0).summary, std::string("A rule forbids reading private/notes.txt: deny read **/private/**"));
    EXPECT_TRUE(!runs(ws, "touch new.txt"));
    EXPECT_EQ(ws.asked.at(0).summary, std::string("Run shell command"));
    const std::string hook = "sure?";
    ws.asked.clear();
    (void)ws.perms.check(command(ws, "cat private/notes.txt"), &hook);
    EXPECT_EQ(ws.asked.at(0).summary, std::string("A hook asks: sure?. A rule forbids reading private/notes.txt: deny read **/private/**"));

    // "Always" is about this command, and not about others that read files with a rule.
    ws.answer = proteus::UserApproval::AllowSession;
    for (const char* text : {"cat private/notes.txt", "git diff private/notes.txt", "pytest private/notes.txt", "python3 tool.py private/notes.txt",
                             "npm run lint -- --file=private/notes.txt", "cd src && pytest ../private/notes.txt"}) {
        (void)runs(ws, text);
        EXPECT_EQ(proteus::describe_rules(ws.asked.at(0).remember), std::string(text));
        CHECK_CASE(runs(ws, text), std::string("agreed: ") + text);
    }
    ws.answer = proteus::UserApproval::Deny;
    EXPECT_TRUE(!runs(ws, "cat private/deep/more.txt"));
    EXPECT_TRUE(!runs(ws, "git diff private/deep/more.txt"));
    EXPECT_TRUE(!runs(ws, "pytest private/deep/more.txt"));
    EXPECT_TRUE(!runs(ws, "pytest a.txt"));
    EXPECT_EQ(proteus::describe_rules(ws.asked.at(0).remember), std::string("pytest …"));  // without such a file, as before

    // A command that the user has allowed doesn't take another one along.
    ws.answer = proteus::UserApproval::AllowSession;
    (void)runs(ws, "npm test");
    ws.answer = proteus::UserApproval::Deny;
    EXPECT_TRUE(runs(ws, "npm test && cat a.txt"));
    EXPECT_TRUE(!runs(ws, "npm test && cat private/deep/more.txt"));

    ws.perms.set_ask_callback(nullptr);
    ws.perms.set_non_interactive(true);
    EXPECT_EQ(ws.perms.check(command(ws, "cat private/deep/more.txt")).reason,
              std::string("Tool requires interactive approval (a rule forbids reading private/deep/more.txt: deny read **/private/**)"));

    // What read may show without a question, a command may show, too.
    RuleWorkspace some(kFiles, {rule(PermissionEffect::Ask, "read", "**/private/**"), rule(PermissionEffect::Allow, "read", "**/private/notes.txt")});
    EXPECT_TRUE(runs(some, "cat private/notes.txt"));
    EXPECT_TRUE(!runs(some, "cat private/deep/more.txt"));
}

TEST(locked_rules_for_files_hold_for_commands_in_every_mode) {
    const std::vector<const char*> named = {"cat private/notes.txt", "cp private/notes.txt copy.txt", "python3 private/run.py", "wc -l < private/notes.txt",
                                            "tool --file=private/notes.txt", "cat \"$(echo private/notes.txt)\"", "cd private; make", "cat priv*/notes.txt",
                                            // From another folder, which may not be certain.
                                            "cd src && cat ../private/notes.txt > out.txt", "cd src && wc -l < ../private/notes.txt", "cd src; cp ../private/notes.txt .",
                                            "cd src/deep; cd ..; cp ../private/notes.txt .", "(cd src && tool ../private/notes.txt) 2>&1", "make -C src ../private/notes.txt",
                                            // git counts from the top of the repository.
                                            "cd src && git -c core.pager=cat show HEAD:private/notes.txt", "cd src && git show HEAD:private/notes.txt > out.txt",
                                            "git -C src -c core.pager=cat diff ../private/notes.txt"};
    const std::vector<const char*> others = {"cat a.txt", "npm test", "curl https://example.com/private/notes.txt", "touch src/new.txt", "make; ls src", "cd src && cat b.cpp > out.txt",
                                             "cd src; make test", "cd \"$X\" && make test", "git -c core.pager=cat show HEAD:src/b.cpp", "cd src && git show HEAD:a.txt > out.txt"};
    const auto make_repository = [](const RuleWorkspace& ws) {
        ws.put(".git/HEAD", "ref: refs/heads/main\n");
        for (const char* folder : {".git/objects/x", ".git/refs/x"}) (void)proteus::ensure_parent_dirs(ws.path(folder));
    };
    using Case = std::pair<PermissionEffect, const char*>;
    for (const auto& [effect, target] : {Case{PermissionEffect::Deny, "**/private/**"}, Case{PermissionEffect::Ask, "**/private/**"}, Case{PermissionEffect::Deny, "private/**"}}) {
        RuleWorkspace own(kFiles, {rule(effect, "read", target)}, ApprovalMode::Yolo);
        make_repository(own);
        for (const char* text : named) CHECK_CASE(runs(own, text), std::string("a rule of the user in yolo: ") + text);

        RuleWorkspace ws(kFiles, {rule(effect, "read", target, "locked"), rule(PermissionEffect::Allow, "shell", "")}, ApprovalMode::Yolo);
        make_repository(ws);
        ws.answer = proteus::UserApproval::AllowAlways;
        for (const char* text : named) {
            for (int i = 0; i < 2; ++i) {
                CHECK_CASE(!runs(ws, text) && ws.asked.size() == 1 && has(ws.asked[0].summary, "ule") && ws.asked[0].remember.empty(),
                           std::string("a locked rule in yolo: ") + text);
            }
        }
        for (const char* text : others) CHECK_CASE(runs(ws, text), std::string("a locked rule in yolo asks for ") + text);
        ws.perms.set_ask_callback(nullptr);
        ws.perms.set_non_interactive(true);
        const proteus::PermissionDecision alone = ws.perms.check(command(ws, "cat private/notes.txt"));
        CHECK_CASE(!alone.allowed && has(alone.reason, "Tool requires interactive approval (a rule "), alone.reason);
    }

    {
        RuleWorkspace ws(kFiles, {rule(PermissionEffect::Deny, "read", "private/**", "locked")}, ApprovalMode::Yolo);
        EXPECT_TRUE(!runs(ws, "Set-Location -Path src; Get-Content ../private/notes.txt > out.txt", "pwsh"));
        EXPECT_TRUE(!runs(ws, "Push-Location src; tool.exe ../private/notes.txt; Pop-Location", "pwsh"));
        EXPECT_TRUE(runs(ws, "Set-Location -Path src; Get-Content b.cpp > out.txt", "pwsh"));
        for (const auto& [text, shell] : {std::pair{"cd src & type ..\\private\\notes.txt", "cmd"}, {"cd /d src && copy ..\\private\\notes.txt x.txt", "cmd"},
                                          {"sl .\\src; gc ..\\PRIVATE\\notes.txt > out.txt", "powershell"}}) {
            if (!proteus::paths_ignore_case()) break;
            CHECK_CASE(!runs(ws, text, shell), text);
        }
    }

    // The workspace can be a folder in the repository.
    RuleWorkspace inner({"sub/private/notes.txt", "sub/a.txt"}, {rule(PermissionEffect::Deny, "read", "private/**", "locked")}, ApprovalMode::Yolo);
    make_repository(inner);
    using Text = std::pair<const char*, bool>;
    for (const auto& [text, open] : {Text{"git show HEAD:sub/private/notes.txt > out.txt", false}, Text{"git -c core.pager=cat show HEAD:sub/private/notes.txt", false},
                                     Text{"git show HEAD:sub/a.txt > out.txt", true}}) {
        proteus::PermissionRequest request = command(inner, text);
        request.shell.workspace_dir = inner.path("sub");
        CHECK_CASE(inner.perms.check(request).allowed == open, std::string("in a folder of the repository: ") + text);
    }

    // The read-only lock is about what a command changes, so such a command still asks.
    RuleWorkspace ws(kFiles, {rule(PermissionEffect::Deny, "read", "**/private/**")});
    ws.perms.set_read_only(true);
    ws.answer = proteus::UserApproval::AllowOnce;
    EXPECT_TRUE(ws.perms.check(command(ws, "cat private/notes.txt")).allowed);
    EXPECT_EQ(ws.asked.size(), 1u);
    EXPECT_TRUE(!ws.perms.check(command(ws, "touch a.txt")).allowed);
}

}  // namespace
