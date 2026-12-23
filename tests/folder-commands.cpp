// Commands that show a file without naming it: they go through its folder, or git knows it.
#include "rule_workspace.hpp"

#include "security/file_rules.hpp"
#include "security/folder_reads.hpp"

#include <cosmo.h>
#include <cstdlib>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

using List = std::vector<const char*>;

bool finds(const char* program) {
    proteus::ProgramStart start;
    start.argv = {program, "--version"};
    const auto end = proteus::run_program(std::move(start), 10000, [](std::string_view) {});
    return end.ok() && end.value->exit_code == 0;
}

// Each of these has to lead to a question that names the rule.
void check_asks(RuleWorkspace& ws, const List& commands, const std::string& what, const char* shell = "bash", const char* about = "rivate") {
    for (const char* text : commands) {
        const bool ran = runs(ws, text, shell);
        CHECK_CASE(!ran && ws.asked.size() == 1 && ws.asked[0].summary.starts_with("A rule ") && has(ws.asked[0].summary, about),
                   what + ": " + text + (ws.asked.empty() ? " runs" : " asks: " + ws.asked[0].summary));
    }
}

void check_runs(RuleWorkspace& ws, const List& commands, const std::string& what, const char* shell = "bash") {
    for (const char* text : commands) {
        const bool ran = runs(ws, text, shell);
        CHECK_CASE(ran, what + ": " + text + " asks: " + (ws.asked.empty() ? "" : ws.asked[0].summary));
    }
}

// For commands that ask anyway in the mode auto, or on some systems: they don't ask because of a rule.
void check_no_rule(RuleWorkspace& ws, const List& commands, const std::string& what, const char* shell = "bash") {
    for (const char* text : commands) {
        const bool ran = runs(ws, text, shell);
        CHECK_CASE(ran || (ws.asked.size() == 1 && ws.asked[0].summary == "Run shell command"), what + ": " + text + " asks: " + (ws.asked.empty() ? "" : ws.asked[0].summary));
    }
}

// The same rule in each spelling: for this folder, for the whole path and for every folder of that name. The policy of a
// packed program counts in yolo, too.
void with_rules(const char* tool, const std::vector<std::string>& files, const std::function<void(RuleWorkspace&, const std::string&)>& check) {
    for (const char* target : {"private/**", "{ws}/private/**", "**/private/**"}) {
        for (const PermissionEffect effect : {PermissionEffect::Deny, PermissionEffect::Ask}) {
            for (const bool locked : {false, true}) {
                RuleWorkspace ws(files, {rule(effect, tool, target, locked ? "locked" : "test")}, locked ? ApprovalMode::Yolo : ApprovalMode::Auto);
                check(ws, std::string(proteus::permission_effect_name(effect)) + " " + tool + " " + target + (locked ? " (locked)" : ""));
            }
        }
    }
}

const List kReadsAll = {
    "grep -r needle .", "grep -rn needle", "grep -R needle .", "grep needle . --recursive", "grep -d recurse needle .", "grep -rl needle ./",
    "grep -r --include='*.txt' needle .", "grep -r --exclude-dir=src needle .", "grep -r --exclude=a.txt needle .", "grep -re needle",
    "grep -r needle {ws}", "grep -r needle src/..", "grep -r needle . | head -5", "cat a.txt; grep -r needle .", "cd src && grep -r needle ..",
    "rg needle", "rg needle .", "rg -n needle | head",
};
const List kReadsAllAndMore = {
    "diff -r . src", "find . -exec cat {} +", "find . -type f -exec grep needle {} \\;", "find . -name '*.txt' -exec head {} +", "find . -type f | xargs cat",
    "find . -print0 | xargs -0 grep needle", "find -not -path './src/*' -type f -exec cat {} +", "find . -path './private/*' -exec cat {} +", "ls -R | xargs cat",
    "grep -r needle . > found.txt", "sudo grep -r needle .", "bash -c 'grep -r needle .'", "bash -c 'cat private/notes.txt'", "bash -c 'cd private && cat notes.txt'", "sh -c 'find . | xargs cat'", "for f in $(find . -type f); do cat \"$f\"; done", "echo \"$(grep -r needle .)\"",
    "(cd src && grep -r needle ..) > found.txt", "grep -r --unknown-flag needle .", "find . -type f | parallel cat",
    "find . -name private -prune -o -exec grep -r needle {} +", "find . -maxdepth 1 -type f -o -exec grep -r needle {} +", "find . -maxdepth 1 | xargs grep -r needle", "find . -maxdepth 1 -exec grep -rn needle {} +", "ls | xargs grep -r needle", "for d in *; do grep -r needle \"$d\"; done", "D=.; grep -r needle $D", "cd nowhere; grep -r needle .", "cd $D; grep -r needle .", "rg --files --json needle",
};
const List kReadsOther = {
    "grep -r needle src", "grep needle a.txt src/b.cpp", "grep -r --exclude-dir=private needle .", "grep -r --exclude-dir private needle", "grep -r --exclude-dir='priv*' needle .",
    "grep -r --include='*.cpp' needle .", "grep -r --exclude='*.txt' needle .", "cd src && grep -r needle .", "cat a.txt | grep needle", "cat a.txt | grep -r needle src",
    "cat a.txt | rg needle", "rg needle src", "rg needle a.txt", "find .", "find . -type f -not -path './private/*'", "ls -R", "ls -R | head", "tree", "tree -I private", "ls",
    "cat *.txt", "diff -r src src", "wc -l a.txt",
};
const List kReadsOtherAndMore = {
    "find src -type f -exec cat {} +", "find . -name '*.cpp' -exec cat {} +", "find . -name private -prune -o -type f -exec cat {} +", "find . -name private -prune -o -type f -exec grep -r needle {} +",
    "find . -path ./private -prune -o -type f -exec cat {} +", "find . -type f -not -path './private/*' -exec cat {} +", "find . -type f ! -path './private/*' | xargs cat",
    "find . -maxdepth 1 -type f -exec cat {} +", "find . -type f -exec ls -l {} +", "find . -type f | xargs ls -l", "find . -name '*.cpp' | xargs cat", "find . -maxdepth 1 | xargs cat", "ls src | xargs cat", "find . -type f | xargs",
    "grep -r needle src > found.txt", "bash -c 'grep -r needle src'", "for f in $(find src -type f); do cat \"$f\"; done", "make test", "touch new.txt",
};

TEST(commands_that_go_through_a_folder_with_a_rule_ask) {
    RuleWorkspace open(kFiles);
    check_runs(open, kReadsAll, "without a rule");
    check_runs(open, kReadsOther, "without a rule");
    check_no_rule(open, kReadsAllAndMore, "without a rule");
    with_rules("read", kFiles, [](RuleWorkspace& ws, const std::string& what) {
        check_asks(ws, kReadsAll, what);
        check_asks(ws, kReadsAllAndMore, what);
        check_runs(ws, kReadsOther, what);
        check_no_rule(ws, kReadsOtherAndMore, what);
    });
    // In yolo, only locked rules count.
    RuleWorkspace yolo(kFiles, {rule(PermissionEffect::Deny, "read", "private/**")}, ApprovalMode::Yolo);
    check_runs(yolo, kReadsAll, "yolo");
    check_runs(yolo, kReadsAllAndMore, "yolo");
    yolo.perms.add_rule(rule(PermissionEffect::Deny, "read", "a.txt"));
    yolo.perms.add_locked_rule(rule(PermissionEffect::Deny, "read", "private/deep/**"));
    EXPECT_TRUE(!runs(yolo, "grep -r needle ."));
    EXPECT_EQ(yolo.asked.at(0).summary, std::string("A rule forbids reading private/deep/more.txt: deny read private/deep/**"));
    RuleWorkspace others(kFiles, {rule(PermissionEffect::Deny, "write", "private/**"), rule(PermissionEffect::Deny, "glob", "private/**")});
    check_runs(others, kReadsAll, "rules for other tools");
    // The list of secret files isn't a rule that somebody has written.
    RuleWorkspace secret({"a.txt", ".env", "id_rsa", "sub/server.pem"});
    check_runs(secret, kReadsAll, "secret files");
    check_no_rule(secret, kReadsAllAndMore, "secret files");
}

TEST(commands_that_list_names_go_by_the_rules_for_glob) {
    const List all = {"ls -R", "ls -R .", "find . -depth -name private -prune -o -print", "find . -mindepth 2 -name private -prune -o -print", "find .", "find . -type d", "find . -type f", "tree", "tree -L 2", "du", "du -a .", "echo */*", "stat */*", "rg --files", "rg --type-list --files", "ls *",
                      "cd src && ls -R ..", "find . -type f ! -iname NOTES.TXT ! -name MORE.TXT", "cd nowhere; ls -R", "md5sum */*", "diff -r . src", "find . -name '*.txt'", "ls -R | head", "tree -I src"};
    // As the tool does, a command may tell that there is a folder with this name.
    const List other = {"ls", "ls -la .", "ls src", "ls -R src", "ls -d .", "echo *", "stat *", "cd src && ls ..", "find src", "find . -name '*.cpp'", "find . -maxdepth 1 -type f",
                        "find . -type d -name src", "find . -name private -prune -o -print", "find . -not -path './private/*'", "find . -type f ! -iname NOTES.TXT ! -iname More.txt", "tree src", "tree -I private", "ls -R -I private", "echo *.txt",
                        "echo src/*", "stat a.txt", "du -s src", "cd src && ls -R", "cat a.txt", "ls *.txt"};
    with_rules("glob", kFiles, [&](RuleWorkspace& ws, const std::string& what) {
        check_asks(ws, all, what);
        check_runs(ws, other, what);
        CHECK_CASE(!runs(ws, "for f in */*; do echo $f; done") && ws.asked[0].summary.starts_with("A rule "), what + ": a loop");
        check_no_rule(ws, {"for f in src/*; do echo $f; done", "find src -type f | xargs ls -l", "grep -r needle . | xargs echo"}, what);
        ws.put("src/.cache/private/x.txt");
        check_runs(ws, {"ls -R src", "tree src"}, what + ", a hidden folder");
        if (has(what, "**/")) check_asks(ws, {"ls -RA src", "tree -a src", "find src"}, what + ", a hidden folder");
        EXPECT_TRUE(!runs(ws, "find . -name notes.txt"));
        CHECK_CASE(has(ws.asked.at(0).summary, " listing private/notes.txt: "), ws.asked.at(0).summary);
    });
}

TEST(the_question_about_a_folder_names_the_first_file_and_its_rule) {
    RuleWorkspace ws(kFiles, {rule(PermissionEffect::Deny, "read", "**/notes.txt")});
    EXPECT_TRUE(!runs(ws, "grep -r needle ."));
    EXPECT_EQ(ws.asked.at(0).summary, std::string("A rule forbids reading private/notes.txt: deny read **/notes.txt"));
    // An answer is about this command only.
    ws.answer = proteus::UserApproval::AllowSession;
    EXPECT_TRUE(!runs(ws, "grep -r needle ."));
    EXPECT_EQ(proteus::describe_rules(ws.asked.at(0).remember), std::string("grep -r needle ."));
    EXPECT_TRUE(runs(ws, "grep -r needle ."));
    EXPECT_TRUE(runs(ws, "cat a.txt && grep -r needle ."));
    ws.answer = proteus::UserApproval::Deny;
    for (const char* text : {"grep -r other .", "grep -rn needle .", "cd src && grep -r needle ..", "find . -exec cat {} +"}) {
        CHECK_CASE(!runs(ws, text), std::string("not agreed: ") + text);
    }
    // A rule of the user that allows all commands of a kind settles it, but only for these.
    RuleWorkspace allowed(kFiles, {rule(PermissionEffect::Deny, "read", "private/**"), rule(PermissionEffect::Allow, "shell", "grep *")});
    allowed.commit_all();
    check_runs(allowed, {"grep needle a.txt", "grep -r needle ."}, "an allow rule");
    check_asks(allowed, {"grep needle a.txt && git log -p", "cat */*"}, "an allow rule for others");

    ws.perms.set_ask_callback(nullptr);
    ws.perms.set_non_interactive(true);
    EXPECT_EQ(ws.perms.check(command(ws, "grep -rn needle .")).reason,
              std::string("Tool requires interactive approval (a rule forbids reading private/notes.txt: deny read **/notes.txt)"));
    // The model reads that answer, so it doesn't tell a name that a rule hides.
    ws.perms.add_rule(rule(PermissionEffect::Deny, "glob", "**/notes.txt"));
    const std::string hidden = ws.perms.check(command(ws, "grep -rn needle .")).reason;
    CHECK_CASE(has(hidden, "a rule forbids reading a file that this command shows: deny read **/notes.txt") && !has(hidden, "private"), hidden);
}

// While another question is open, the files can change.
TEST(a_question_that_had_to_wait_names_a_file_that_is_still_there) {
    RuleWorkspace ws({"a.key", "src/b.cpp"}, {rule(PermissionEffect::Ask, "read", "**/*.key")});
    std::vector<std::string> questions;
    std::thread second;
    ws.perms.set_ask_callback([&](const proteus::PermissionRequest& request) {
        questions.push_back(request.summary);
        if (questions.size() == 1) {
            second = std::thread([&] { (void)ws.perms.check(command(ws, "grep -rn needle .")); });
            usleep(2500000);
            ::unlink(ws.path("a.key").c_str());
            ws.put("src/later.key");
        }
        return proteus::ApprovalResult{proteus::UserApproval::Deny, ""};
    });
    (void)ws.perms.check(command(ws, "grep -r needle ."));
    second.join();
    EXPECT_EQ(questions.size(), size_t(2));
    CHECK_CASE(has(questions[0], "a.key") && has(questions[1], "src/later.key"), questions[0] + " / " + questions[1]);
}

TEST(a_file_that_appears_counts_for_the_next_command) {
    RuleWorkspace ws({"a.txt"}, {rule(PermissionEffect::Deny, "read", "**/private/**")});
    EXPECT_TRUE(runs(ws, "grep -r needle ."));
    ws.put("src/private/x.txt");
    EXPECT_TRUE(!runs(ws, "grep -r needle ."));
}

// --- git ---

TEST(git_commands_ask_about_the_files_that_they_show) {
    with_rules("read", kFiles, [](RuleWorkspace& ws, const std::string& what) {
        ws.commit_all();
        ws.put("src/b.cpp", "needle\nmore\n");
        ws.commit_all();
        check_asks(ws, {"git show HEAD~1", "git log -p", "git log -p --all", "git log --patch -5", "git grep needle", "git grep needle HEAD", "git grep -n needle -- '*.txt'",
                        "git diff HEAD~1 4b825dc642cb6eb9a060e54bf8d69288fbee4904", "git log -p -S needle", "git grep needle :/more", "git log -p HEAD -- 'private:x' private", "git -C src grep needle -- ..", "git ls-files | xargs cat"},
                   what);
        check_runs(ws, {"git diff", "git diff HEAD~1", "git diff --cached", "git show", "git show HEAD", "git log -p -1", "git log", "git log --oneline -20", "git log -p -- src",
                        "git log -p HEAD~1..HEAD", "git show HEAD~1 -- src", "git show HEAD~1 --stat", "git log --stat", "git grep needle -- src", "git -C src grep needle",
                        "git grep needle HEAD -- src", "git grep needle -- '*.cpp'", "git grep needle -- . ':!private'", "git grep needle -- ':!/private' ':^other'", "git log -p -- . ':(exclude)private'",
                        "git status", "git ls-files", "git rev-parse HEAD", "git branch", "git show HEAD:a.txt", "git show -s HEAD~1", "git diff --stat HEAD~1"},
                   what);
        // In the folder, in the index, renamed, and gone.
        ws.put("private/notes.txt", "needle\nmore\n");
        check_asks(ws, {"git diff", "git diff HEAD", "git diff -- .", "cd src && git diff", "git -C src diff", "git diff | head"}, what + ", changed");
        check_runs(ws, {"git diff --cached", "git diff -- src", "git diff --stat", "git diff --name-only", "git diff -- a.txt", "cd src && git diff -- .", "git diff -- ':!private'"},
                   what + ", changed");
        ws.git({"add", "-A"});
        check_asks(ws, {"git diff --cached", "git diff --staged"}, what + ", in the index");
        check_runs(ws, {"git diff"}, what + ", in the index");
        ws.git({"mv", "private/notes.txt", "open.txt"});
        check_asks(ws, {"git diff --cached", "git diff HEAD -M"}, what + ", renamed");
        ws.commit_all();
        check_asks(ws, {"git show", "git log -p -1", "git show HEAD --format=%h", "git show --branches HEAD:src"}, what + ", renamed and committed");
        ws.put("private/deep/more.txt", "needle\nstash\n");
        ws.git({"add", "private"});
        check_asks(ws, {"git status -v", "git status -v -- src"}, what + ", status");
        check_runs(ws, {"git status", "git status -- src"}, what + ", status");
        ws.git({"stash", "-q"});
        check_asks(ws, {"git stash show -p", "git stash show", "git stash list -p"}, what + ", a stash");
        check_runs(ws, {"git stash list"}, what + ", a stash");
        ws.git({"rm", "-r", "-q", "private"});
        ws.commit_all();
        check_asks(ws, {"git show HEAD", "git diff HEAD~1", "git diff HEAD~1 HEAD"}, what + ", deleted");
        check_runs(ws, {"git grep needle"}, what + ", deleted");
    });
}

TEST(git_commands_about_a_folder_of_a_commit_ask) {
    const List kReads = {"git grep needle HEAD:src", "git grep needle HEAD:", "cd src && git grep needle HEAD:./", "git grep needle HEAD:src -- private", "git show HEAD:src/private/x.txt",
                         "git show :src/private/x.txt", "git cat-file -p :src/private/x.txt", "cd src && git show :src/private/x.txt", "cd src && git show :./private/x.txt"};
    const List kOther = {"git grep needle HEAD:src/other", "git show HEAD:src", "git show HEAD:src/b.cpp"};
    const List kLists = {"cd src && git show HEAD:./private", "cd src && git ls-tree -r HEAD:./private", "cd src/other && git show HEAD:../private", "git ls-tree -r HEAD:src", "git show HEAD:src/private"};
    const List kListsOther = {"git show HEAD:src/other", "git ls-tree -r HEAD:src/other", "git show HEAD:src/b.cpp"};
    for (const char* target : {"src/private/**", "{ws}/src/private/**", "**/private/**"}) {
        for (const char* tool : {"read", "glob"}) {
            RuleWorkspace ws({"a.txt", "src/b.cpp", "src/other/c.txt", "src/private/x.txt"}, {rule(PermissionEffect::Deny, tool, target)});
            ws.commit_all();
            const bool reads = tool == std::string("read");
            check_asks(ws, reads ? kReads : kLists, std::string(tool) + " " + target);
            check_runs(ws, reads ? kOther : kListsOther, std::string(tool) + " " + target);
            // Git doesn't say where the folder is that this id stands for.
            const std::string id = ws.git({"rev-parse", "HEAD:src"}).substr(0, 40);
            const std::string by_id = (reads ? "git grep needle " : "git ls-tree -r ") + id;
            check_asks(ws, {by_id.c_str()}, std::string(tool) + " " + target, "bash", "this command may show them");
            // The same with a path after it, and with a tag for this folder.
            ws.git({"tag", "folder", id});
            const List kPaths = reads ? List{"git grep needle @:private", "git show @:private/x.txt", "git cat-file -p @:private/x.txt", "git diff @:private/x.txt HEAD:a.txt", "git diff @ HEAD", "git diff HEAD..@", "git grep needle @ -- private", "git diff @ HEAD -- private"}
                                      : List{"git show @:private", "git ls-tree -r @:private", "git ls-tree @:private", "git cat-file -p @:private", "git ls-tree -r @", "git ls-files --with-tree=@", "git diff --stat @ HEAD", "git show @", "git cat-file -p @", "git diff --stat @ HEAD -- private"};
            const auto with = [](std::string text, const std::string& name) { return text.replace(text.find('@'), 1, name); };
            for (const std::string& name : {id, id.substr(0, 10), std::string("folder")}) {
                for (const char* text : kPaths) check_asks(ws, {with(text, name).c_str()}, std::string(tool) + " " + target);
            }
            if (!reads) {
                check_asks(ws, {"git ls-tree -r 'folder^{tree}'", "git ls-tree -r 'folder^{}'"}, std::string(tool) + " " + target);
                check_runs(ws, {"git ls-tree HEAD src/other/"}, std::string(tool) + " " + target);
            }
            check_asks(ws, {"git show --tags -- a.txt", "git show --all --stat -- a.txt"}, std::string(tool) + " " + target);
            check_runs(ws, {"git show --branches -- a.txt", "git log --tags -p -- a.txt"}, std::string(tool) + " " + target);
            // The id of a file says nothing about its name.
            if (reads) {
                const std::string file = ws.git({"rev-parse", "HEAD:src/private/x.txt"}).substr(0, 40);
                for (const char* text : {"git show @", "git show --stat @", "git cat-file -p @", "git cat-file blob @", "git diff @ HEAD:a.txt"}) check_asks(ws, {with(text, file).c_str()}, std::string(tool) + " " + target);
            }
            // The id of a commit is as good as its name.
            const std::string commit = ws.git({"rev-parse", "HEAD"}).substr(0, 40);
            for (const std::string& name : {commit, commit.substr(0, 10)}) {
                for (const char* text : {"git show @:src/b.cpp", "git show @:src/other", "git grep needle @:src/other", "git cat-file -p @:src/b.cpp", "git ls-tree -r @:src/other", "git diff @:src/b.cpp HEAD:a.txt", "git diff HEAD..@",
                                         "git show @ -- src/other", "git show --stat @ -- a.txt", "git cat-file -p @", "git grep needle @ -- src/other", "git diff @ HEAD -- src/other"}) {
                    check_runs(ws, {with(text, name).c_str()}, std::string(tool) + " " + target);
                }
            }
            // Between two folders, the names start in them.
            ws.put("src/private/x.txt", "new\n");
            ws.commit_all();
            const std::string between = (reads ? "git diff " : "git diff --stat ") + id + ".." + ws.git({"rev-parse", "HEAD:src"}).substr(0, 40);
            check_asks(ws, {between.c_str()}, std::string(tool) + " " + target);
        }
    }
}

// Git has many more ways to say what a command is about than Proteus understands. Any of them can lead to a folder or a file,
// and then paths start somewhere else, and no flag keeps git show from printing it.
TEST(git_commands_ask_unless_they_are_certainly_about_commits) {
    const List kForms = {"'HEAD@{0}'", "'@{0}'", "'HEAD@{yesterday}'", "'folder@{0}'", "'@{upstream}'", "'HEAD@{u}'", "'@{-1}'", "'HEAD^{tree}'", "'HEAD^{}'", "'HEAD^{commit}'", "'folder^{tree}'", "'HEAD^{/more}'", "':/more'", "'^HEAD~1'",
                         "'HEAD^!'", "'HEAD^@'", "'HEAD^-'", "':0:src/b.cpp'", "'HEAD@{0}..folder'", "'folder..HEAD^{commit}'", "'folder^{tree}..HEAD^{commit}'", "'HEAD^{/a..b}..folder'", "'HEAD:src..HEAD'", "'HEAD^{/mor*}'"};
    const List kWithPaths = {"git diff", "git diff --stat", "git diff -s", "git diff --shortstat", "git diff --quiet", "git show", "git show --stat", "git show -s", "git show --no-patch", "git show --shortstat", "git show --quiet",
                             "git log", "git log -p", "git log --stat", "git log -s", "git log --oneline", "git diff-tree -r", "git grep needle", "git grep -l needle"};
    const List kOthers = {"git ls-tree", "git ls-tree -r", "git cat-file -p", "git cat-file -t"};
    const List kPaths = {"", " -- src/other", " -- private"};
    std::vector<std::string> commands;
    for (const std::string form : kForms) {
        for (const std::string command : kWithPaths) commands.push_back(command + " " + form + kPaths[commands.size() % 3]);
        for (const std::string command : kOthers) commands.push_back(command + " " + form);
    }
    for (const std::string command : {"git diff", "git diff --stat", "git show -s", "git log", "git log -p"}) {
        for (const char* rest : {" --not HEAD~1", " HEAD --not HEAD~1 -- private", " HEAD --not HEAD~1 -- src/other"}) commands.push_back(command + rest);
    }
    const auto prepare = [](RuleWorkspace& ws) {
        ws.commit_all();
        ws.put("a.txt", "more\n");
        ws.commit_all();
        ws.git({"tag", "folder", "HEAD:src"});
    };
    const std::vector<std::string> kInRepository = {"a.txt", "src/b.cpp", "src/other/c.txt", "src/private/x.txt"};
    size_t round = 0;
    for (const char* tool : {"read", "glob"}) {
        for (const char* target : {"src/private/**", "{ws}/src/private/**", "**/private/**"}) {
            for (const bool locked : {false, true}) {
                RuleWorkspace ws(kInRepository, {rule(PermissionEffect::Deny, tool, target, locked ? "locked" : "test")}, locked ? ApprovalMode::Yolo : ApprovalMode::Auto);
                prepare(ws);
                // All of them for one spelling of the rule, and some for the others.
                const bool all = !locked && target == std::string("src/private/**");
                for (size_t i = all ? 0 : ++round % 7; i < commands.size(); i += all ? 1 : 7) check_asks(ws, {commands[i].c_str()}, std::string(tool) + " " + target + (locked ? " (locked)" : ""));
            }
        }
    }
    // Nothing of this counts if no rule is about a file in the repository.
    RuleWorkspace none(kInRepository), elsewhere(kInRepository, {rule(PermissionEffect::Deny, "read", "{ws}-other/**"), rule(PermissionEffect::Deny, "glob", "{ws}-other/**")});
    for (RuleWorkspace* ws : {&none, &elsewhere}) {
        prepare(*ws);
        for (size_t i = ws == &none ? 0 : 1; i < commands.size(); i += 4) check_no_rule(*ws, {commands[i].c_str()}, ws == &none ? "no rule" : "a rule for another folder");
    }
}

// What these are about doesn't change what git show prints of a file or a folder.
TEST(git_show_without_changes_still_prints_files_and_folders) {
    for (const char* target : {"src/private/**", "{ws}/src/private/**"}) {
        for (const bool locked : {false, true}) {
            if (locked != (target[0] == '{')) continue;
            for (const char* tool : {"read", "glob"}) {
                const std::string what = std::string(tool) + " " + target + (locked ? " (locked)" : "");
                RuleWorkspace ws({"a.txt", "src/b.cpp", "src/other/c.txt", "src/private/x.txt"}, {rule(PermissionEffect::Deny, tool, target, locked ? "locked" : "test")}, locked ? ApprovalMode::Yolo : ApprovalMode::Auto);
                ws.commit_all();
                const auto id = [&](const char* name) { return ws.git({"rev-parse", name}).substr(0, 40); };
                const std::string folder = id("HEAD:src"), file = id("HEAD:src/private/x.txt"), commit = id("HEAD");
                ws.git({"tag", "folder", folder});
                for (const std::string flag : {"-s", "--no-patch", "--shortstat", "--quiet"}) {
                    const std::string show = "git show " + flag + " ";
                    for (const std::string& rest : {file, file.substr(0, 10), folder, std::string("folder"), std::string("folder:private/x.txt"), std::string("folder:private"), std::string("--tags"), std::string("--all"), std::string("--remotes")}) {
                        check_asks(ws, {(show + rest).c_str()}, what);
                    }
                    if (tool == std::string("glob")) check_asks(ws, {(show + "HEAD:src/private").c_str(), (show + commit + ":src/private").c_str(), (show + "HEAD HEAD:src/private").c_str()}, what);
                    for (const std::string& rest : {std::string(), std::string("HEAD"), commit, commit.substr(0, 10), std::string("--branches"), std::string("HEAD:src/other"), std::string("HEAD:src/b.cpp"), commit + ":src/other"}) {
                        check_runs(ws, {(show + rest).c_str()}, what);
                    }
                }
                // Paths start in the folder that one of these is.
                for (const std::string flag : {"", "--stat ", "--name-only "}) {
                    if ((tool == std::string("read")) != flag.empty()) continue;
                    for (const char* rest : {"HEAD:src HEAD -- private", "HEAD:src..HEAD -- private", "HEAD:src -- private", "HEAD HEAD:src -- private", "folder HEAD -- private", "HEAD..folder -- private"}) {
                        check_asks(ws, {("git diff " + flag + rest).c_str()}, what);
                    }
                }
            }
        }
    }
}

// The commands that are used every day don't ask as long as they show nothing that a rule is about.
TEST(git_commands_about_commits_run_while_they_show_no_closed_file) {
    for (const bool locked : {false, true}) {
        const char* scope = locked ? "locked" : "test";
        RuleWorkspace ws({"a.txt", "src/b.cpp", "src/other/c.txt", "private/x.txt"}, {rule(PermissionEffect::Deny, "read", "private/**", scope), rule(PermissionEffect::Deny, "glob", "private/**", scope)}, locked ? ApprovalMode::Yolo : ApprovalMode::Auto);
        ws.commit_all();
        ws.git({"checkout", "-q", "-B", "main"});
        ws.git({"tag", "v1.0"});
        ws.git({"checkout", "-q", "-b", "topic/new-name"});
        for (const char* text : {"1\n", "2\n", "3\n"}) {
            ws.put("src/other/c.txt", text);
            ws.commit_all();
        }
        ws.put("a.txt", "changed\n");
        check_runs(ws, {"git diff", "git diff HEAD", "git diff HEAD~1", "git diff HEAD~2^1~0", "git diff main", "git diff main..HEAD -- src/other", "git diff main...HEAD", "git diff main..", "git diff ..main", "git diff v1.0 topic/new-name", "git diff topic/new-name~1..topic/new-name",
                        "git diff --stat main", "git diff --quiet main", "git diff -s HEAD~1", "git diff HEAD:a.txt main:src/b.cpp", "git diff src/*.cpp", "git diff ':!private'", "git diff HEAD~3 ':!private' ':(exclude)src'", "git diff '*.txt'", "git diff a.txt", "git diff HEAD src",
                        "git show", "git show HEAD", "git show @", "git show main~0 -- src", "git show HEAD:src/b.cpp", "git show main:src/other", "git show -s HEAD", "git show -s main", "git show --quiet --format=%h main", "git show HEAD HEAD~1", "git show :a.txt",
                        "git log", "git log -p -3", "git log --oneline main..", "git log --oneline --all --graph", "git log -p main..topic/new-name", "git log --stat main..HEAD", "git log -p main -- src", "git log -p --all -- src", "git log --oneline v1.0",
                        "git grep needle main -- src", "git grep needle HEAD:src", "git grep needle main:src '*.txt'", "git grep needle -- src", "git grep needle '*.cpp'", "git ls-tree main src/", "git ls-tree -r main:src", "git cat-file -p HEAD", "git cat-file -t main",
                        "git cat-file -p main:src/b.cpp", "git cat-file commit HEAD", "git ls-files src", "git stash list", "git reflog", "git reflog show main"},
                   locked ? "locked" : "auto");
    }
}

// It leaves out commits without changes, such as a merge, and doesn't count them.
TEST(git_whatchanged_counts_only_commits_with_changes) {
    RuleWorkspace ws(kFiles, {rule(PermissionEffect::Deny, "glob", "private/**"), rule(PermissionEffect::Deny, "read", "private/**")});
    ws.commit_all();
    ws.git({"commit", "-q", "--allow-empty", "-m", "empty"});
    check_asks(ws, {"git whatchanged -1", "git whatchanged -n1 -p", "git whatchanged --max-count=1", "git whatchanged --no-walk -p -2"}, "an empty commit");
    check_runs(ws, {"git log -1 -p", "git log -n1 --stat", "git log --max-count=1 -p"}, "an empty commit");
}

// In the folder .git, a word like HEAD is a file as well, but git takes it for a commit. And nothing there says where the files are.
TEST(git_commands_in_the_folder_of_git_ask) {
    for (const char* tool : {"read", "glob"}) {
        RuleWorkspace ws({"a.txt", "src/private/x.txt"}, {rule(PermissionEffect::Deny, tool, "src/private/**")});
        ws.commit_all();
        check_asks(ws, {"cd .git && git show HEAD", "cd .git && git log -p", "git -C .git show HEAD:src", "git -C .git ls-tree -r HEAD", "cd .git/refs && git show --stat HEAD", "git -C .git diff HEAD -- a.txt"}, tool);
        RuleWorkspace none({"a.txt"});
        none.commit_all();
        check_runs(none, {"cd .git && git show HEAD", "git -C .git ls-tree -r HEAD"}, "no rule");
    }
}

// What is a file now can have been a folder in the commit that a command names.
TEST(git_commands_about_a_file_that_was_a_folder_ask) {
    RuleWorkspace ws({"a.txt", "thing/private/x.txt"}, {rule(PermissionEffect::Deny, "read", "thing/private/**"), rule(PermissionEffect::Deny, "glob", "thing/private/**")});
    ws.commit_all();
    ws.put("thing/private/x.txt", "changed\n");
    ws.commit_all();
    ws.git({"rm", "-q", "-r", "thing"});
    ws.put("thing");
    ws.commit_all();
    check_asks(ws, {"git diff HEAD~2:thing HEAD~1:thing", "git diff --stat HEAD~2:thing HEAD~1:thing", "git show HEAD~1:thing/private", "git grep needle HEAD~2:thing"}, "a folder before");
    check_runs(ws, {"git diff HEAD:thing HEAD:a.txt", "git show HEAD:thing", "git grep needle HEAD:thing", "git log --ancestry-path HEAD~1..HEAD --oneline"}, "a file now");
    check_asks(ws, {"git log --ancestry-path='HEAD@{1}' --oneline", "git log --ancestry-path=HEAD~1 --oneline"}, "a revision in the value of a flag");
}

// Paths would start in the folder of the commit, and some of them in the repository.
TEST(git_commands_with_a_folder_of_a_commit_and_more_ask) {
    for (const char* tool : {"read", "glob"}) {
        for (const auto& [target, locked] : std::vector<std::pair<const char*, bool>>{{"private/**", false}, {"{ws}/private/**", true}, {"**/private/**", true}}) {
            const char* scope = locked ? "locked" : "test";
            const std::vector<std::string> kInRepository = {"a.txt", "src/b.cpp", "src/private/x.txt", "private/notes.txt", "thing/t.txt"};
            RuleWorkspace ws(kInRepository, {rule(PermissionEffect::Deny, tool, target, scope)}, locked ? ApprovalMode::Yolo : ApprovalMode::Auto);
            ws.commit_all();
            ws.git({"rm", "-q", "-r", "thing"});
            ws.put("thing");
            ws.commit_all();
            const std::string what = std::string(tool) + " " + target + " " + scope;
            check_asks(ws, {"git diff HEAD~1:thing HEAD", "git diff HEAD~1:thing", "git diff --stat HEAD~1:thing -- .", "git diff-index HEAD~1:thing", "git diff-tree -r -p HEAD~1:thing HEAD", "git diff HEAD~1:thing HEAD -- private", "git diff HEAD~1:thing -- private", "git diff --stat HEAD~1:thing -- private", "git diff-index -p HEAD~1:thing -- private", "git diff-index HEAD~1:thing -- private",
                            "git diff-tree -r -p HEAD~1:thing HEAD -- private", "git diff HEAD~1:thing HEAD:thing -- private", "git diff HEAD:src HEAD HEAD~1", "git diff HEAD:a.txt",
                            "git ls-files --with-tree=HEAD:src -- private", "git ls-files -d --with-tree=HEAD:src", "git ls-files --with-tree HEAD:src", "git ls-files --with-tree=HEAD -- src"}, what);
            check_runs(ws, {"git diff HEAD:a.txt HEAD:src/b.cpp", "git diff HEAD:thing HEAD:a.txt", "git diff --stat HEAD:a.txt HEAD~1:a.txt", "git ls-files -- a.txt", "git diff HEAD~1 HEAD", "git show HEAD:a.txt"}, what);
        }
    }
}

// Something before the command of git, or a command that Proteus doesn't know, can lead anywhere.
TEST(git_commands_that_proteus_does_not_know_ask) {
    const std::vector<std::string> kInRepository = {"a.txt", "src/b.cpp", "private/x.txt"};
    for (const char* tool : {"read", "glob"}) {
        for (const bool locked : {false, true}) {
            const std::string what = std::string(tool) + (locked ? " (locked)" : "");
            RuleWorkspace ws(kInRepository, {rule(PermissionEffect::Deny, tool, "private/**", locked ? "locked" : "test")}, locked ? ApprovalMode::Yolo : ApprovalMode::Auto);
            ws.commit_all();
            const List asks = {"git -c alias.x='log -p' x", "git -c core.worktree=src status", "git -c log.diffMerges=on log -- a.txt", "git --git-dir=.git log -p -- a.txt", "git --git-dir .git log -- a.txt", "git --work-tree=src status", "git -C src log -p -- $PWD/src", "git -C src log -p s?c", "GIT_DIR=.git git log -p -- a.txt",
                               "export GIT_DIR=.git; git log -p -- a.txt", "git --literal-pathspecs log -p -- a.txt", "git --icase-pathspecs grep needle -- PRIVATE", "GIT_ICASE_PATHSPECS=1 git log -p -- PRIVATE", "git rev-parse HEAD | xargs git show", "git rev-parse HEAD | xargs -n1 git cat-file -p",
                               "git archive HEAD", "git fast-export --all", "git whatever", "git add -p", "git reset -p HEAD~1", "git checkout -p HEAD~1", "git add -n .", "git rm -nr .", "git clean -nd", "git commit --dry-run", "git stash -p", "git add --patc", "git commit --dry", "git am --show-current-patch", "git am --show-c", "git submodule foreach 'git log -p'", "git bisect view -p",
                               "git for-each-ref --shell --format '%(raw)'", "git for-each-ref --form='%(raw)'", "git tag -l --no-color --format '%(raw)'", "git tag -l --form='%(raw)'", "git branch --no-column --format '%(raw)'", "git describe --unknown", "git log --unknown -- a.txt", "git reflog -p expire", "git reflog --stat delete", "git blame --unknown a.txt", "git fsck --unknown"};
            // In the mode auto, most of these ask in any case.
            if (locked) check_asks(ws, asks, what);
            else for (const char* text : asks) CHECK_CASE(!runs(ws, text), what + ": " + text);
            check_no_rule(ws, {"git branch new-branch", "git tag v1.0", "git tag -l -n3", "git branch -vv", "git add a.txt", "git commit -m x", "git push origin main", "git fetch -p", "git pull --rebase", "git checkout -b new", "git switch new", "git stash", "git stash pop", "git merge new", "git rebase main", "git rebase --interactive main",
                               "git remote -v", "git config user.name", "git worktree list", "git shortlog -s", "git describe --tags", "git blame a.txt", "git merge-base HEAD main", "git submodule update --init", "git bisect start", "git reflog expire --all", "git reflog expire --dry-run -v", "git rm a.txt", "git clean -f",
                               "GIT_PAGER=cat git log --oneline", "GIT_PAGER=cat git diff HEAD -- a.txt", "GIT_AUTHOR_NAME=x git commit -m x", "git --no-pager log --oneline", "git -P diff HEAD -- a.txt", "git -c color.ui=always log --oneline", "git -c core.quotePath=false status -- a.txt", "git grep GIT_DIR -- a.txt", "git grep -E 'e{2}' -- a.txt"}, what);
        }
    }
}

// A cmdlet gets a list as one value, and a program each element of it.
TEST(lists_of_powershell_with_spaces_or_quotes_ask) {
    for (const char* tool : {"read", "glob"}) {
        const bool read = tool == std::string("read");
        with_rules(tool, kFiles, [&](RuleWorkspace& ws, const std::string& what) {
            ws.commit_all();
            for (const char* shell : {"powershell", "pwsh"}) {
                for (const std::string list : {"src, .", "'src','.'", "src, src/b.cpp, .", "'src', 'src/b.cpp', '.'"}) {
                    for (const std::string& command : std::vector<std::string>{"Get-ChildItem -Recurse " + list, "Get-ChildItem -Path " + list + " -Recurse", "Get-ChildItem -LiteralPath " + list + " -Recurse", "gci " + list + " -r"}) {
                        check_asks(ws, {(command + (read ? " | Get-Content" : "")).c_str()}, what, shell);
                    }
                }
                check_runs(ws, {read ? "Get-ChildItem -Recurse src, src/b.cpp | Get-Content" : "Get-ChildItem -Recurse src, src/b.cpp", read ? "Get-ChildItem -LiteralPath 'src','src' -Recurse | Get-Content" : "Get-ChildItem -LiteralPath 'src','src' -Recurse"}, what, shell);
                check_asks(ws, {read ? "git log -p -- src, private" : "git log --stat -- src, private", read ? "Get-Content src/b.cpp, private/notes.txt" : "Resolve-Path src, private/*"}, what, shell);
            }
        });
    }
}

// The home folder of the test program, for as long as this lives.
class HomeFolder {
public:
    explicit HomeFolder(const std::string& folder) {
        for (const char* name : {"HOME", "USERPROFILE"}) {
            const char* before = std::getenv(name);
            before_.emplace_back(name, before ? std::optional<std::string>(before) : std::nullopt);
            setenv(name, folder.c_str(), 1);
        }
    }
    ~HomeFolder() {
        for (const auto& [name, value] : before_) value ? setenv(name.c_str(), value->c_str(), 1) : unsetenv(name.c_str());
    }
    HomeFolder(const HomeFolder&) = delete;
    HomeFolder& operator=(const HomeFolder&) = delete;

private:
    std::vector<std::pair<std::string, std::optional<std::string>>> before_;
};

// The shell puts a folder in the place of ~ before a program sees it.
TEST(commands_with_the_home_folder_ask_about_the_files_in_it) {
    for (const char* tool : {"read", "glob"}) {
        const bool read = tool == std::string("read");
        with_rules(tool, kFiles, [&](RuleWorkspace& ws, const std::string& what) {
            ws.commit_all();
            ws.put("a.txt", "more\n");
            ws.put("private/notes.txt", "more\n");
            const size_t slash = ws.dir.rfind('/');
            const HomeFolder home(ws.dir.substr(0, slash));
            const std::string repo = "~" + ws.dir.substr(slash);
            const auto asks = [&](const std::string& command, const char* shell = "bash") { check_asks(ws, {command.c_str()}, what, shell, ""); };
            const auto runs_with = [&](const std::string& command) { check_no_rule(ws, {command.c_str()}, what); };
            for (const std::string& folder : std::vector<std::string>{repo, repo + "/", repo + "/private", "~+", "~+/private", "~-", "~nobody/x"}) {
                if (read) {
                    for (const std::string command : {"git log -p -- ", "git grep needle -- ", "git diff -- ", "git diff ", "rg needle ", "grep -r needle "}) asks(command + folder);
                } else {
                    for (const std::string command : {"git log --stat -- ", "git ls-files ", "git status ", "git diff --name-only -- ", "rg --files ", "ls -R ", "find "}) asks(command + folder);
                }
            }
            for (const std::string& folder : std::vector<std::string>{repo, "~+", "~+ -C .", "~-", "~nobody"}) {
                for (const std::string command : read ? List{"log -p", "diff"} : List{"status", "ls-files", "log --stat"}) asks("git -C " + folder + " " + command.c_str());
                if (!read || folder == repo) runs_with("git -C " + folder + " branch new-branch");
            }
            asks("git -C ~+ -C src " + std::string(read ? "log -p" : "ls-files"));
            for (const std::string command : {"git log -p -- ", "git log --stat -- ", "git ls-files ", "git diff -- ", "git status ", "rg needle ", "rg --files ", "grep -r needle ", "ls -R "}) runs_with(command + repo + "/src");
            runs_with("git -C " + repo + "/src ls-files .");
            // Newer versions of PowerShell do it for programs, too, and programs of Git for Windows can do it themselves.
            for (const char* shell : {"powershell", "pwsh", "cmd"}) {
                for (const std::string command : read ? List{"git log -p -- ", "rg needle "} : List{"git ls-files ", "rg --files "}) asks(command + repo, shell);
            }
            asks("Get-ChildItem -Recurse " + repo + (read ? " | Get-Content" : ""), "pwsh");
        });
    }
}

// Such names are allowed everywhere but on Windows.
TEST(files_with_names_like_a_word_of_git_have_rules_too) {
    if (skip_on_windows("no colon in names of files")) return;
    for (const bool locked : {false, true}) {
        const std::string what = locked ? "locked" : "test";
        RuleWorkspace ws({"a.txt", ":first draft.txt", ":!private/notes.txt"},
                         {rule(PermissionEffect::Deny, "read", "**/*draft.txt", what.c_str()), rule(PermissionEffect::Deny, "read", "**/notes.txt", what.c_str())},
                         locked ? ApprovalMode::Yolo : ApprovalMode::Auto);
        check_asks(ws, {"cat ':!private/notes.txt'", "grep needle ':!private/notes.txt'", "head -1 < ':!private/notes.txt'", "bash -c \"cat ':!private/notes.txt'\""}, what, "bash", "");
        ws.git({"init", "-q"});
        ws.git({"add", "--", "a.txt", "./:first draft.txt"});
        ws.git({"commit", "-q", "-m", "one"});
        check_asks(ws, {"git show", "git log -p"}, what, "bash", "draft");
        ws.put("a.txt", "changed\n");
        check_runs(ws, {"git diff"}, what);
        ws.put(":first draft.txt", "changed\n");
        check_asks(ws, {"git diff", "git diff -- . ':!a.txt'"}, what, "bash", "draft");
        check_runs(ws, {"git diff -- ':(exclude):first draft.txt'", "git diff --stat"}, what);
        // The old name of a renamed file counts, too, and what comes after it is the next file.
        ws.git({"mv", "./:first draft.txt", ":open.txt"});
        check_asks(ws, {"git diff --cached -M"}, what, "bash", "draft");
        check_runs(ws, {"git diff"}, what);
    }
}

// Git gets the name of a folder if the shell puts one there.
TEST(git_commands_with_words_that_the_shell_changes_ask) {
    for (const char* tool : {"read", "glob"}) {
        for (const bool locked : {false, true}) {
            const std::string what = std::string(tool) + (locked ? " (locked)" : "");
            RuleWorkspace ws({"a.txt", "src/b.cpp", "src/private/x.txt"}, {rule(PermissionEffect::Deny, tool, "src/private/**", locked ? "locked" : "test")}, locked ? ApprovalMode::Yolo : ApprovalMode::Auto);
            ws.commit_all();
            const bool read = tool == std::string("read");
            check_asks(ws, {read ? "git log -p -- s?c" : "git log --stat -- s?c", read ? "git log -p s*c" : "git log --stat s*c", read ? "git show HEAD -- s[r]c" : "git show --stat HEAD -- s[r]c", read ? "git grep needle s?c" : "git ls-files s?c", read ? "git grep needle HEAD -- s?c" : "git ls-tree -r HEAD s?c"}, what);
            const List unknown = {"git grep --no-index needle ~+/src", "git log -p -- $F", "git log -p -- ~+/src", "git log -p -- `echo src`"};
            for (const char* text : unknown) CHECK_CASE(!runs(ws, text), what + ": " + text);
            check_asks(ws, {read ? "cat ~+/src/private/x.txt" : "ls ~+/src/private", read ? "grep -r needle ~+/src" : "ls -R ~+/src", read ? "cat ~-/src/private/x.txt" : "find ~-"}, what, "bash", "");
            check_no_rule(ws, {"cat a.txt ~/x", "ls ~"}, what);
            for (const char* text : {"git log -p -- @x", read ? "git log -p -- a.txt, src" : "git log --stat -- a.txt, src", "$env:GIT_DIR='x'; git log -p -- a.txt", "Set-Item env:GIT_DIR x; git log -p -- a.txt"}) CHECK_CASE(!runs(ws, text, "powershell"), what + ": " + text);
            check_no_rule(ws, {"git log -p -- a?txt", "git show '@' -- a.txt"}, what);
            if (!IsWindows()) check_no_rule(ws, {"git log --stat -- 's?c'"}, what);  // there, a program could do the same with quoted wildcards
            check_no_rule(ws, {"git log -p -- a.txt", "git show '@' -- a.txt", "$env:GIT_PAGER='cat'; git log --oneline"}, what, "powershell");
        }
    }
}

// These are not about changes, or are about a file that had another name before.
TEST(git_commands_that_show_files_in_other_ways_ask) {
    const auto prepare = [](RuleWorkspace& ws) {
        ws.put("private/old.txt", "one\ntwo\nthree\nfour\n");
        ws.commit_all();
        ws.git({"mv", "private/old.txt", "new.txt"});
        ws.commit_all();
        ws.put("new.txt", "one\ntwo\nthree\nchanged\n");
        ws.commit_all();
        ws.git({"tag", "file", "HEAD:private/x.txt"});
        ws.git({"tag", "blob", "HEAD:private/x.txt"});
        ws.git({"tag", "folder", "HEAD:private"});
        ws.put("folder");  // git ls-tree still takes this word for the tag
    };
    const std::vector<std::string> kInRepository = {"a.txt", "src/b.cpp", "private/x.txt"};
    for (const bool locked : {false, true}) {
        const char* scope = locked ? "locked" : "test";
        const ApprovalMode mode = locked ? ApprovalMode::Yolo : ApprovalMode::Auto;
        RuleWorkspace reads(kInRepository, {rule(PermissionEffect::Deny, "read", "private/**", scope)}, mode);
        prepare(reads);
        check_asks(reads, {"git log -L1,2:new.txt", "git log -L 1,2:new.txt HEAD", "git log -L1,2:a.txt -L1,2:new.txt", "git for-each-ref --format='%(raw)'", "git tag --list --format '%(raw)'", "git branch --format='%(raw)'", "git cat-file blob file", "git cat-file -p blob", "git rev-list --all | git cat-file --batch",
                           "git log -L1,2:gone.txt HEAD~1", "git log -1 -L1,2:new.txt", "git log -n 1 -L1,2:new.txt", "git log --max-count=1 -L1,2:new.txt", "git log --no-renames -L1,2:new.txt", "git show -L1,2:new.txt", "git log -p --ignore-missing src", "git log -L1,1:a.txt", "git log -p HEAD:src -- src", "git grep --recurse-submodules needle -- src", "git grep -- needle HEAD", "git grep -n -- needle HEAD src"}, scope);
        check_runs(reads, {"git for-each-ref", "git tag", "git tag --format='%(refname)' --list", "git branch", "git branch -a", "git fsck --name-objects", "git rev-list --count HEAD", "git rev-list --objects HEAD"}, scope);
        RuleWorkspace names(kInRepository, {rule(PermissionEffect::Deny, "glob", "private/**", scope), rule(PermissionEffect::Deny, "glob", "a.txt", scope)}, mode);
        prepare(names);
        check_asks(names, {"git cat-file tree HEAD", "git cat-file -p HEAD:", "git cat-file tree HEAD:private", "git ls-tree folder", "git ls-tree HEAD:src b.cpp", "git describe --all file", "git describe --always folder", "git diff --no-index --numstat src .", "git diff --no-index --name-only src ."}, scope, "bash", "");
        names.put("private/x.txt", "changed\n");
        names.git({"stash"});
        names.git({"branch", "src"});
        names.git({"branch", "private"});
        names.put("0");
        check_runs(names, {"git ls-files src -- src/b.cpp"}, scope);
        check_asks(names, {"git ls-files private -- src", "git stash list --stat -- src", "git stash list --name-only src", "git stash show 0", "git stash show --stat 0"}, scope);
        check_runs(names, {"git stash list", "git stash list -3"}, scope);
        check_asks(names, {"git fsck --name-objects", "git rev-list --objects HEAD", "git check-ignore -v -n private/*", "git rev-parse private/*"}, scope);
        check_runs(names, {"git cat-file commit HEAD", "git cat-file tree HEAD:src", "git fsck", "git check-ignore -v a.cpp", "git rev-parse HEAD"}, scope);
        if (locked) check_asks(names, {"git rev-list --objects-edge HEAD", "git log --patch-with", "git format-patch --stdout HEAD~1", "git range-diff HEAD~1..HEAD HEAD~1..HEAD"}, scope, "bash", "");
    }
}

// If nobody can tell what a command shows, the places that it names don't count either.
TEST(what_nobody_can_tell_is_not_narrowed_by_places) {
    RuleWorkspace ws(kFiles);
    proteus::FileRules rules = ws.perms.file_rules("read", ws.dir, false, ws.dir);
    EXPECT_TRUE(!rules.any());
    ws.perms.add_rule(rule(PermissionEffect::Deny, "read", ws.dir + "/private/**"));
    rules = ws.perms.file_rules("read", ws.dir, false, ws.dir);
    proteus::FolderRead read;
    read.folder = read.base = ws.dir;
    read.ask = {"git"};
    read.unknown = true;
    read.below = {ws.path("src")};
    const auto found = proteus::find_closed_file(rules, read, proteus::unix_now_ms() + 30000);
    EXPECT_TRUE(found && found->why == proteus::ClosedFile::Why::Unknown);
}

// Git runs programs that the settings of a repository name. So Proteus asks it for names only where the command could run
// without a question, too.
TEST(git_is_not_started_in_other_repositories) {
    const Rules rules = {rule(PermissionEffect::Deny, "read", "**/private/**"), rule(PermissionEffect::Deny, "glob", "**/private/**")};
    RuleWorkspace ws(kFiles, rules);
    ws.commit_all();
    RuleWorkspace far(kFiles);
    for (const std::string& folder : {far.dir, ws.path("vendor")}) {
        const RuleWorkspace& in = folder == far.dir ? far : ws;
        const std::string rel = folder == far.dir ? "" : "vendor";
        ws.put("vendor/a.txt");
        in.commit_all(rel);
        const std::string started = ws.dir + "-started";
        in.git({"config", "core.fsmonitor", "echo x > '" + started + "' #"}, rel);
        in.git({"status"}, rel);
        EXPECT_TRUE(file_exists(started));  // this is how it would show
        (void)::unlink(started.c_str());
        for (const std::string& text : {"cd " + folder + " && git status > out.txt", "cd " + folder + " && git diff > out.txt", "bash -c 'cd " + folder + " && git diff'", "git -C " + folder + " status > out.txt",
                                        "cd " + folder + "; git status", "cd " + folder + " && git -C . status > out.txt", "(cd " + folder + "; git status)"}) {
            check_asks(ws, {text.c_str()}, "another repository");
            CHECK_CASE(!file_exists(started), text + " has started git there");
            (void)::unlink(started.c_str());
        }
    }
}

// In the mode ask, no program starts before somebody has agreed, not even in the workspace.
TEST(git_is_not_started_before_an_answer_in_the_mode_ask) {
    RuleWorkspace ws(kFiles, {rule(PermissionEffect::Deny, "read", "private/**"), rule(PermissionEffect::Deny, "glob", "private/**")});
    ws.commit_all();
    ws.put("a.txt", "needle\nmore\n");
    const std::string started = ws.dir + "-started";
    ws.git({"config", "core.fsmonitor", "echo x > '" + started + "' #"});
    for (const char* text : {"git status", "git diff", "git log -p", "git grep needle", "git diff > out.txt"}) {
        ws.perms.set_mode(ApprovalMode::Ask);
        check_asks(ws, {text}, "ask");
        CHECK_CASE(!file_exists(started), std::string(text) + " has started git");
    }
    check_no_rule(ws, {"git diff -- src", "git log -p -- src", "git rev-parse HEAD"}, "ask, elsewhere");
    ws.perms.set_mode(ApprovalMode::Auto);
    check_runs(ws, {"git status"}, "auto");
    EXPECT_TRUE(file_exists(started));
    (void)::unlink(started.c_str());
}

// For a merge, git show lists what differs from all parents, but --stat and the like count from the first one.
TEST(git_commands_about_a_merge_ask_about_what_they_show) {
    const auto merge = [](RuleWorkspace& ws) {
        ws.commit_all();
        ws.git({"checkout", "-q", "-b", "side"});
        ws.put("private/notes.txt", "side\n");
        ws.commit_all();
        ws.git({"checkout", "-q", "-"});
        ws.put("a.txt", "main\n");
        ws.commit_all();
        ws.git({"merge", "-q", "-m", "merge", "side"});
    };
    RuleWorkspace ws(kFiles, {rule(PermissionEffect::Deny, "glob", "private/**"), rule(PermissionEffect::Deny, "read", "private/**")});
    merge(ws);
    check_asks(ws, {"git show --stat", "git show --numstat", "git show --stat=80", "git show --summary --stat", "git show --dirstat", "git show --stat --cc", "git log -1 --cc --stat",
                    "git show --stat -- ':/'", "git show -m", "git show --stat -m", "git diff --stat HEAD HEAD^1 HEAD^2", "git diff-tree -r --cc --stat HEAD"}, "a merge");
    check_runs(ws, {"git show", "git show --name-only", "git log -1 --stat", "git log -1 -p", "git log -1 --cc", "git show --stat -- src"}, "a merge");

    // -m shows the differences from every parent.
    RuleWorkspace main(kFiles, {rule(PermissionEffect::Deny, "glob", "a.txt")});
    merge(main);
    check_asks(main, {"git show --stat -m", "git show --cc --stat -m"}, "the other parent", "bash", "a.txt");
    check_runs(main, {"git show --stat", "git show --stat -m --cc"}, "the other parent");
}

TEST(git_status_without_a_rename_shows_one_name) {
    RuleWorkspace ws(kFiles, {rule(PermissionEffect::Deny, "glob", "*M*"), rule(PermissionEffect::Deny, "glob", "private/**")});
    ws.commit_all();
    ws.put("a.txt", "needle\nmore\n");
    ws.put("private/notes.txt", "needle\n");
    check_runs(ws, {"git status", "git status --short"}, "changed");
    ws.git({"mv", "private/notes.txt", "open.txt"});
    check_asks(ws, {"git status"}, "renamed");
}

TEST(git_commands_that_list_names_go_by_the_rules_for_glob) {
    with_rules("glob", kFiles, [](RuleWorkspace& ws, const std::string& what) {
        ws.commit_all();
        check_asks(ws, {"git ls-files", "git ls-files private -- src", "git show --stat", "git log --name-only", "git ls-tree -r HEAD", "git ls-tree -r HEAD:", "git ls-tree HEAD private/", "git diff --name-status 4b825dc642cb6eb9a060e54bf8d69288fbee4904 HEAD",
                        "git show HEAD:private", "git ls-tree HEAD:private", "git ls-files -s", "git ls-files -s -k", "git log --patch-with-raw", "git whatchanged -W"},
                   what);
        check_runs(ws, {"git status", "git ls-files src", "git ls-tree HEAD", "git ls-tree HEAD:src", "git show HEAD:src", "git show HEAD:", "git log --oneline", "git log --stat -- src", "git diff --stat"}, what);
        ws.put("private/new.txt");
        check_asks(ws, {"git status", "git status --short", "git ls-files -o"}, what + ", a new file");
        check_runs(ws, {"git status src", "git status -uno", "git diff --stat"}, what + ", a new file");
        ws.git({"stash", "-q", "-u"});
        ws.git({"stash", "apply", "-q"});
        ws.put("private/notes.txt", "needle\nmore\n");
        check_asks(ws, {"git diff-files -W", "git diff-index --word-diff HEAD"}, what + ", a change");
        ws.git({"stash", "-q"});
        check_asks(ws, {"git stash show", "git stash show --name-only"}, what + ", a stash");
        check_runs(ws, {"git stash list"}, what + ", a stash");
    });
}

TEST(what_git_ignores_is_not_shown_by_git) {
    RuleWorkspace ws(kFiles, {rule(PermissionEffect::Deny, "read", "private/**"), rule(PermissionEffect::Deny, "glob", "private/**")});
    ws.put(".gitignore", "private/\n");
    ws.commit_all();
    check_runs(ws, {"git grep needle", "git grep --untracked needle", "git show", "git log -p", "git ls-files", "git ls-files -o --exclude-standard", "git status", "git status --ignored"}, "ignored");
    check_asks(ws, {"git grep --untracked --no-exclude-standard needle", "git ls-files -o", "git status --ignored -uall", "grep -r needle .", "git grep --no-index needle", "git grep --no-index needle -- '*.txt'"}, "ignored");
    if (finds("rg")) {
        check_runs(ws, {"rg needle", "rg needle .", "rg --files", "rg -g '*.txt' needle"}, "ignored");
        check_asks(ws, {"rg -u needle", "rg --no-ignore needle", "rg -uuu --files"}, "ignored");
    }
}

TEST(git_without_an_answer_leads_to_a_question) {
    // A folder that looks like a repository, but git can't read it.
    RuleWorkspace ws(kFiles, {rule(PermissionEffect::Deny, "read", "private/**")});
    ws.put(".git/HEAD", "ref: refs/heads/main\n");
    for (const char* folder : {".git/objects/x", ".git/refs/x"}) (void)proteus::ensure_parent_dirs(ws.path(folder));
    check_asks(ws, {"git show HEAD", "git show 1234abcd"}, "a broken repository", "bash", "some files, and this command may show them: deny read private/**");
    check_runs(ws, {"git log -p -- src", "git grep needle -- src"}, "a broken repository, but no rule is about this folder");

    // A repository in the repository: settings of git can make it show what is in there.
    RuleWorkspace outer({"a.txt"}, {rule(PermissionEffect::Deny, "read", "**/private/**")});
    RuleWorkspace inner({"private/notes.txt"});
    inner.commit_all();
    outer.git({"init", "-q"});
    outer.git({"submodule", "--quiet", "add", inner.dir, "inner"});
    outer.commit_all();
    check_asks(outer, {"git show"}, "a submodule", "bash", "some files, and this command may show them");
}

// --- Other shells ---

TEST(commands_of_powershell_and_cmd_that_go_through_a_folder_ask) {
    with_rules("read", kFiles, [](RuleWorkspace& ws, const std::string& what) {
        for (const char* shell : {"powershell", "pwsh"}) {
            check_asks(ws, {"Get-ChildItem -Recurse | Get-Content", "gci -r | Select-String needle", "Get-ChildItem . -Recurse -Filter *.txt | Get-Content",
                            "Get-ChildItem -Recurse -File | Get-Content -TotalCount 5", "Get-ChildItem -Path . -Recurse | Select-String -Pattern needle", "git grep needle",
                            "Set-Location src; Get-ChildItem .. -Recurse | Get-Content", "Get-ChildItem -Recurse | Where-Object { $_.Length } | Get-Content", "Get-ChildItem -Recurse:$true | gc",
                            "foreach ($f in Get-ChildItem -Recurse -File) { Get-Content $f.FullName }", "Get-Content (Get-ChildItem -Recurse -File)", "gci -r | % { gc $_.FullName }", "gci src,private -r | % { gc $_.FullName }", "gci -r -Path:src,private | gc", "gci -Path:src,. -r | % { gc $_.FullName }"},
                       what, shell);
            check_no_rule(ws, {"foreach ($f in Get-ChildItem src -File) { Get-Content $f.FullName }", "Get-ChildItem -Recurse | Where-Object { $_.Length } | Select-Object Name"}, what, shell);
            check_runs(ws, {"Get-ChildItem", "Get-ChildItem -Recurse", "Get-ChildItem | Get-Content", "Get-ChildItem src -Recurse | Get-Content", "Get-ChildItem -Recurse -Filter *.cpp | Get-Content",
                            "Get-ChildItem -Recurse -Include *.cpp | Select-String needle", "Select-String needle a.txt", "Get-Content src/*.cpp", "git log -p -- src"},
                       what, shell);
        }
        check_asks(ws, {"findstr /s needle *.txt", "findstr /s /i needle *", "findstr /s /c:\"needle\" *.*", "cd src && findstr /s needle ..\\*.txt", "findstr /s needle *.tx", "findstr -s needle *.txt", "for /r %f in (*) do @type %f", "forfiles /s /c \"cmd /c type @path\""}, what, "cmd");
        check_no_rule(ws, {"findstr needle a.txt", "findstr /s needle src\\*.cpp", "findstr /s needle *.cpp", "for /r src %f in (*) do @type %f", "forfiles /p src /s /c \"cmd /c type @path\"", "dir", "dir /s"}, what, "cmd");
    });
    with_rules("glob", kFiles, [](RuleWorkspace& ws, const std::string& what) {
        check_asks(ws, {"Get-ChildItem -Recurse", "gci -r -Name", "Get-ChildItem -Recurse -Filter *.txt", "Get-ChildItem *", "Resolve-Path */*"}, what, "pwsh");
        check_runs(ws, {"Get-ChildItem", "Get-ChildItem src", "Get-ChildItem -File", "Get-ChildItem -Recurse -Filter *.cpp -File", "Get-Content a.txt"}, what, "pwsh");
        check_asks(ws, {"dir /s", "dir /s /b", "dir /b *", "dir /s /b *.txt", "dir /b/s *.TXT", "where /r . *.txt", "where /f /r . *.txt"}, what, "cmd");
        check_no_rule(ws, {"dir", "dir src", "dir /s src", "dir /s *.cpp", "where /r src *.cpp"}, what, "cmd");
    });
}

// --- Links, limits and folders elsewhere ---

TEST(commands_that_follow_links_ask_about_the_folder_behind_them) {
    RuleWorkspace far(kFiles);
    RuleWorkspace ws({"a.txt", "src/b.cpp"}, {rule(PermissionEffect::Deny, "read", far.path("private/**"))});
    check_runs(ws, {"grep -r needle .", "grep -R needle ."}, "no link");
    if (!make_folder_link(far.dir, ws.path("src/link"))) return;
    check_runs(ws, {"grep -r needle .", "rg needle", "find ."}, "a link");
    check_no_rule(ws, {"find . -exec cat {} +", "find . -type f -exec grep -r needle {} +"}, "a link");
    check_asks(ws, {"find . -exec grep -r needle {} +", "ls src | xargs grep -r needle"}, "a link that another program gets", "bash", far.path("private/**").c_str());
    check_runs(ws, {"diff . src"}, "a link that isn't followed");
    check_asks(ws, {"grep -R needle .", "grep -R --include='*.txt' needle .", "find -L . -exec cat {} +", "cd src && grep -R needle", "diff -r . src"}, "a link", "bash", far.path("private/**").c_str());

    if (finds("rg")) {
        check_asks(ws, {"rg needle . src/link"}, "a link after its folder", "bash", far.path("private/**").c_str());
        check_asks(ws, {"rg -L needle", "rg needle src/link", "rg -L -g '*.txt' needle src"}, "a link", "bash", far.path("private/**").c_str());
        check_runs(ws, {"rg needle", "rg -L -g '*.cpp' needle"}, "a link");
    }

    // One to a folder that the command leaves out, or doesn't get to, shows what is in there.
    RuleWorkspace inside({"a.txt", "src/b.cpp", "other/c.txt", "private/open.txt", "private/deep/more.txt"}, {rule(PermissionEffect::Deny, "read", "private/deep/**")});
    EXPECT_TRUE(make_folder_link(inside.path("private"), inside.path("src/link")) && make_folder_link(inside.path("other"), inside.path("src/other")));
    check_asks(inside, {"grep -R --exclude-dir=private needle .", "find -L . -path ./private -prune -o -exec cat {} +", "find -L . -not -path './private/*' -exec cat {} +", "grep -R --exclude-dir=private needle src",
                        "find -L . -path ./private/deep -prune -o -exec cat {} +", "find -L . -path ./private -prune -o -not -path './deep/*' -exec cat {} +"},
               "a link to a folder that is left out", "bash", "private/deep/**");
    check_runs(inside, {"grep -R --exclude-dir=private --exclude-dir=link needle .", "grep -R --exclude-dir=deep needle .", "grep -R --exclude-dir=src --exclude-dir=private needle .", "grep -r --exclude-dir=private needle ."},
               "a link that is left out, too");
    RuleWorkspace near({"a.txt", "private/deep/more.txt", "other/c.txt"}, {rule(PermissionEffect::Deny, "read", "private/deep/more.txt")});
    EXPECT_TRUE(make_folder_link(near.path("private/deep"), near.path("link")));
    check_asks(near, {"find -L . -maxdepth 2 -exec cat {} +"}, "a link to a folder further down", "bash", "private/deep/more.txt");
    check_no_rule(near, {"find -L . -maxdepth 1 -exec cat {} +", "find -L other -maxdepth 2 -exec cat {} +"}, "a link to a folder further down");
    // The folder behind a link can have links of its own.
    RuleWorkspace first({"b.txt"}), chain({"a.txt", "private/notes.txt"}, {rule(PermissionEffect::Deny, "read", "private/**")});
    EXPECT_TRUE(make_folder_link(first.dir, chain.path("link")));
    check_runs(chain, {"grep -R --exclude-dir=private needle ."}, "a link to an open folder");
    EXPECT_TRUE(make_folder_link(chain.path("private"), first.path("back")));
    check_asks(chain, {"grep -R --exclude-dir=private needle ."}, "a link behind a link", "bash", "private/**");

    // One that leads back into the folder shows nothing else.
    RuleWorkspace loop({"a.txt", "src/b.cpp"}, {rule(PermissionEffect::Deny, "read", "**/private/**")});
    if (make_folder_link(loop.dir, loop.path("src/up"))) check_runs(loop, {"grep -R needle .", "grep -R --exclude-dir=node_modules needle ."}, "a loop");
}

// The same files are there twice, and the rule is only about one of the names.
TEST(a_link_gives_a_folder_a_second_name) {
    for (const char* target : {"private/*.txt", "{ws}/private/*.txt", "**/private/*.txt", "private/deep/more.txt"}) {
        RuleWorkspace ws({"a.txt", "public/secret.txt", "public/deep/more.txt"}, {rule(PermissionEffect::Deny, "read", target)});
        if (!make_folder_link(ws.path("public"), ws.path("private"))) return;
        check_asks(ws, {"grep -R needle .", "find -L . -exec cat {} +"}, target);
        check_runs(ws, {"grep -r needle .", "grep -R --exclude-dir=private needle .", "grep -R needle public", "find -L ."}, target);
    }
    // Two links that lead into each other's folder are no reason to go around in circles.
    RuleWorkspace both({"a.txt", "one/b.txt", "two/c.txt"}, {rule(PermissionEffect::Deny, "read", "**/private/*.txt")});
    EXPECT_TRUE(make_folder_link(both.path("two"), both.path("one/to")) && make_folder_link(both.path("one"), both.path("two/to")));
    check_runs(both, {"grep -R needle ."}, "two links");
    both.put("two/private/x.txt");
    check_asks(both, {"grep -R needle ."}, "two links");
}

// Whoever gets the name of a link opens what it leads to.
TEST(links_to_files_count_as_what_they_lead_to) {
    const List kOpens = {"find . -exec cat {} +", "find . -maxdepth 1 -exec cat {} +", "find src -exec cat {} +", "ls src | xargs cat", "find . -name '*.lnk' -exec cat {} +"};
    const List kOther = {"grep -r needle .", "find . -type f -exec cat {} +", "find . -name '*.txt' -exec cat {} +", "ls -R", "find ."};
    for (const char* target : {"private/**", "{ws}/private/**", "**/private/**"}) {
        RuleWorkspace ws({"a.txt", "src/b.cpp"}, {rule(PermissionEffect::Deny, "read", target)});
        RuleWorkspace listed({"a.txt", "src/b.cpp"}, {rule(PermissionEffect::Deny, "glob", target)});
        check_no_rule(ws, kOpens, std::string(target) + ", no link");
        for (const RuleWorkspace* in : {&ws, &listed}) (void)::mkdir(in->path("private").c_str(), 0755);
        const bool links = make_symlink("../a.txt", listed.path("private/link.lnk")) && make_symlink("../private/notes.txt", ws.path("src/link.lnk")) &&
                           make_symlink("private/notes.txt", ws.path("link.lnk"));
        if (!links) return;
        check_asks(listed, {"ls -R", "find .", "tree", "find . -type l", "ls private/*"}, target);
        check_asks(listed, {"Get-ChildItem -Recurse"}, target, "pwsh");
        check_runs(listed, {"find . -type f", "ls -R src", "grep -r needle ."}, target);
        check_runs(listed, {"Get-ChildItem -Recurse -Directory"}, target, "pwsh");
        ws.put("elsewhere.txt");
        ws.put("private/notes.txt");
        // Without the file itself in the folders that the command goes through, only the link leads there.
        check_asks(ws, {"find src -exec cat {} +", "find . -maxdepth 1 -exec cat {} +", "ls src | xargs cat", "find src -name '*.lnk' -exec cat {} +"}, target);
        check_asks(ws, {"Get-ChildItem | Get-Content", "Get-ChildItem src -Recurse | Get-Content", "gci src -File | gc"}, target, "pwsh");
        check_runs(ws, {"grep -r needle src", "ls -R", "find ."}, target);
        check_no_rule(ws, {"find src -type f -exec cat {} +", "find src -name '*.cpp' -exec cat {} +", "find . -name private -prune -o -type f -exec cat {} +"}, target);
        check_runs(ws, {"Get-ChildItem src -Recurse -Filter *.cpp | Get-Content", "Get-ChildItem -Recurse"}, target, "pwsh");
        // No rule can be about a file in these folders, but a link there leads to one.
        RuleWorkspace deep({"a.txt", "src/b.cpp", "src/deep/c.txt", "private/notes.txt"}, {rule(PermissionEffect::Deny, "read", "private/**")});
        EXPECT_TRUE(make_symlink("../../private/notes.txt", deep.path("src/deep/link.lnk")));
        check_asks(deep, {"find src -exec cat {} +", "find src -type l | xargs cat"}, "a link further down");
        check_asks(deep, {"Get-ChildItem src -Recurse | Get-Content"}, "a link further down", "pwsh");
        if (finds("rg")) {
            check_asks(ws, {"rg -L needle src", "cd src && rg -L needle"}, target);
            check_runs(ws, {"rg needle src", "rg -L -g '*.cpp' needle src"}, target);
        }
    }
}

// As on macOS, where /tmp and /var are links.
TEST(a_workspace_behind_a_link_has_the_same_rules) {
    RuleWorkspace real(kFiles);
    real.commit_all();
    const std::string link = real.dir + "-link";
    if (!make_folder_link(real.dir, link)) return;
    for (const char* target : {"private/**", "{ws}/private/**", "**/private/**"}) {
        for (const char* tool : {"read", "glob"}) {
            RuleWorkspace ws({});
            ws.dir = link;
            ws.perms.load_defaults(link);
            proteus::PermissionRule own = rule(PermissionEffect::Deny, tool, target);
            if (const size_t at = own.target_pattern.find("{ws}"); at != std::string::npos) own.target_pattern.replace(at, 4, link);
            ws.perms.add_rule(own);
            const std::string what = std::string(tool) + " " + target;
            if (tool == std::string("read")) {
                check_asks(ws, {"grep -r needle .", "cat */*", "git grep needle", "git grep needle -- .", "git grep needle HEAD -- .", "git grep needle {ws}", "git log -p", "git log -p -- ."}, what);
                check_runs(ws, {"grep -r needle src", "git grep needle -- src", "git grep needle HEAD -- src", "git log -p -- src", "git diff"}, what);
                if (finds("rg")) check_asks(ws, {"rg needle", "rg needle .", "rg needle {ws}"}, what);
            } else {
                check_asks(ws, {"ls -R", "git ls-files", "git ls-files -- .", "git ls-files {ws}", "git ls-tree -r HEAD"}, what);
                check_runs(ws, {"ls -R src", "git ls-files -- src", "git ls-files {ws}/src"}, what);
            }
        }
    }
}

TEST(ripgrep_with_a_whole_path_goes_by_the_same_rules) {
    if (!finds("rg")) return;
    RuleWorkspace far(kFiles);
    for (const char* target : {"sub/private/**", "{ws}/sub/private/**", "**/private/**"}) {
        RuleWorkspace ws({"a.txt", "sub/b.txt", "sub/private/notes.txt", "other/c.txt"}, {rule(PermissionEffect::Deny, "read", target)});
        check_asks(ws, {"rg needle {ws}/sub", "rg needle {ws}", "rg needle sub", "rg needle ./sub", "rg needle other/../sub", "cd other && rg needle ../sub", "rg needle a.txt sub",
                        "rg needle other/ ./sub/", "rg needle other {ws}/sub/", "rg needle ./", "rg needle other ."}, target);
        check_runs(ws, {"rg needle {ws}/other", "rg needle {ws}/sub/b.txt", "cd other && rg needle ../a.txt", "rg needle ./other/ {ws}/other", "rg needle other sub/b.txt"}, target);
    }
    for (const std::string& target : {far.path("private/**"), std::string("**/private/**")}) {
        RuleWorkspace ws({"a.txt"}, {rule(PermissionEffect::Deny, "read", target)});
        const std::string all = "rg needle " + far.dir, other = "rg needle " + far.path("src");
        check_asks(ws, {all.c_str()}, target);
        check_runs(ws, {other.c_str()}, target);
    }
}

TEST(a_folder_outside_of_the_workspace_has_rules_with_its_whole_path) {
    RuleWorkspace far(kFiles);
    for (const std::string& target : {far.path("private/**"), std::string("**/private/**")}) {
        RuleWorkspace ws({"a.txt"}, {rule(PermissionEffect::Deny, "read", target)});
        const std::string all = "grep -r needle " + far.dir, other = "grep -r needle " + far.path("src");
        check_asks(ws, {all.c_str()}, target);
        check_runs(ws, {other.c_str(), "grep -r needle ."}, target);
    }
    RuleWorkspace ws({"a.txt"}, {rule(PermissionEffect::Deny, "read", "private/**")});
    const std::string all = "grep -r needle " + far.dir;
    check_runs(ws, {all.c_str()}, "a relative rule is about the workspace");
}

TEST(a_folder_that_takes_too_long_leads_to_a_question) {
    RuleWorkspace ws(kFiles, {rule(PermissionEffect::Deny, "read", "**/*.key")});
    const proteus::FileRules rules = ws.perms.file_rules("read", ws.dir, false, ws.dir);
    proteus::FolderRead read;
    read.typed = ".";
    read.folder = ws.dir;
    EXPECT_TRUE(!proteus::find_closed_file(rules, read, proteus::unix_now_ms() + 20000));
    const auto late = proteus::find_closed_file(rules, read, proteus::unix_now_ms() - 1);
    EXPECT_TRUE(late.has_value());
    EXPECT_TRUE(late->why == proteus::ClosedFile::Why::TooMany);
    EXPECT_EQ(proteus::closed_file_in_words(*late, ws.dir, true),
              std::string("a rule forbids reading some files, and looking for them here takes too long: deny read **/*.key"));
    // Nobody has to look where no rule could be about anything.
    RuleWorkspace elsewhere(kFiles, {rule(PermissionEffect::Deny, "read", "other/**"), rule(PermissionEffect::Deny, "read", "{ws}/other/*.txt")});
    read.folder = elsewhere.path("src");
    EXPECT_TRUE(!proteus::find_closed_file(elsewhere.perms.file_rules("read", elsewhere.dir, false, elsewhere.dir), read, 0));
    EXPECT_TRUE(!proteus::find_closed_file(proteus::FileRules(), read, 0));

    // What was found once counts for the whole command.
    proteus::FolderLookups lookups;
    read.folder = ws.dir;
    EXPECT_TRUE(!lookups.find(rules, read));
    ws.put("src/x.key");
    EXPECT_TRUE(!lookups.find(rules, read));
    EXPECT_TRUE(proteus::FolderLookups().find(rules, read).has_value());
}

TEST(rules_know_which_folders_they_can_be_about) {
    struct Case {
        const char* target;
        const char* folder;
        bool possible;
    };
    for (const Case& c : {Case{"private/**", "", true}, {"private/**", "src", false}, {"private/**", "private", true}, {"private/**", "private/deep", true},
                          {"private/**", "private2", false}, {"src/deep/*.key", "src", true}, {"src/deep/*.key", "src/other", false}, {"**/private/**", "src", true},
                          {"**/*.key", "src/a/b", true}, {"src/x.txt", "src", true}, {"src/x.txt", "private", false}, {"{ws}/src/**", "src", true},
                          {"{ws}/src/**", "private", false}, {"{ws}/s*/x.txt", "src", true}, {"exact:{ws}/src/x.txt", "src", true}, {"exact:{ws}/src/x.txt", "private", false},
                          {"/elsewhere/**", "", false}, {"", "src", true}, {"**", "src", true}}) {
        RuleWorkspace ws({"a.txt"}, {rule(PermissionEffect::Deny, "read", c.target)});
        const proteus::FileRules rules = ws.perms.file_rules("read", ws.dir, false, ws.dir);
        CHECK_CASE(rules.possible_in(c.folder) == c.possible, std::string(c.target) + " in " + c.folder);
        if (*c.folder) CHECK_CASE(rules.in(ws.path(c.folder)).possible_in("") == c.possible, std::string(c.target) + " from " + c.folder);
    }
}

}  // namespace
