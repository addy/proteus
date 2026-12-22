// Approvals: which shell commands and file tools run without a question.
#include "support.hpp"

#include "core/replay.hpp"
#include "overlay/overlay.hpp"
#include "security/path_policy.hpp"
#include "security/permissions.hpp"
#include "security/shell_command.hpp"
#include "tools/tools.hpp"

#include <cstdlib>
#include <string>
#include <sys/stat.h>
#include <vector>

namespace {

struct ShellCase {
    const char* shell;
    bool windows;
    bool readonly;
    const char* cmd;
};

proteus::ShellContext shell_in(const char* kind, bool windows = false) {
    proteus::ShellContext c;
    c.kind = kind;
    c.windows = windows;
    return c;
}

// Which commands run without a question. Everything that isn't fully understood asks.
TEST(approvals_readonly_commands) {
    static const ShellCase kCases[] = {
        // Everyday commands
        {"bash", false, true, "grep -rn \"process.env\" src/"},
        {"bash", false, true, "grep -rn --include='*.ts' -A3 TODO ."},
        {"bash", false, true, "grep -n foo src/*.cpp"},
        {"bash", false, true, "head -20 README.md"},
        {"bash", false, true, "tail -n +5 notes.txt"},
        {"bash", false, true, "ls -la src/*.cpp && wc -l src/*.cpp"},
        {"bash", false, true, "cat 'my file.txt' b.txt"},
        {"bash", false, true, "ls -la\n"},
        {"bash", false, true, "ls>/dev/null"},
        {"bash", false, true, "ls &>/dev/null"},
        {"bash", false, true, "cd src && ls"},
        {"bash", false, true, "sort -u names.txt | uniq -c | sort -rn -k2,2 | head"},
        {"bash", false, true, "jq -r '.dependencies | keys[]' package.json"},
        {"bash", false, true, "jq '.env.name' package.json | cat"},
        {"bash", false, true, "sed 's/foo/bar/g' notes.txt"},
        {"bash", false, true, "sed -ne '/start/,/end/p' notes.txt"},
        {"bash", false, true, "echo \"=== .env ===\""},
        {"bash", false, true, "test -f .env && echo yes"},
        {"bash", false, true, "[ -d build ] || echo missing"},
        {"bash", false, true, "date +%Y-%m-%d"},
        {"bash", false, true, "ps aux | grep node"},
        {"bash", false, true, "ps -eo pid,etime,args"},
        {"bash", false, true, "find . -type f -size +1M -not -path './node_modules/*'"},
        {"bash", false, true, "find . -name *.cpp"},
        {"bash", false, true, "find . -name '.env*'"},
        {"bash", false, true, "diff -ru a b"},
        {"bash", false, true, "which node; command -v node"},
        {"bash", false, true, "xxd -l 64 logo.png"},
        {"bash", false, true, "tree -L 2 src"},
        {"bash", false, true, "fd -e cpp . src"},
        {"bash", false, true, "printf '%s\\n' done"},
        {"bash", false, true, "rg -n --glob '!dist' 'TODO|FIXME' src"},
        {"bash", false, true, "git --no-pager log --oneline -20"},
        {"bash", false, true, "git log @{u}..HEAD --format='%h %s'"},
        {"bash", false, true, "git diff HEAD~1 -U5 -- src/a.cpp"},
        {"bash", false, true, "git show HEAD:src/a.cpp"},
        {"bash", false, true, "git blame -L 10,20 src/a.cpp"},
        {"bash", false, true, "git branch -a; git branch --show-current; git branch --merged main"},
        {"bash", false, true, "git tag -l 'v1*'"},
        {"bash", false, true, "git remote -v; git remote get-url origin; git remote show"},
        {"bash", false, true, "git stash list; git stash show -p; git worktree list"},
        {"bash", false, true, "git rev-parse --show-toplevel --abbrev-ref HEAD"},
        {"bash", false, true, "git status --porcelain -uno"},
        {"bash", false, true, "git grep -n -A2 foo -- src"},
        {"gash", true, true, "grep -rn \"// TODO\" src"},
        {"gash", true, true, "cat \"C:\\\\work\\\\a.txt\""},
        {"zsh", false, true, "ls -la | head"},

        // Comments and new lines
        {"bash", false, false, "ls -la # what's here\nrm -rf build # it's stale"},
        {"gash", true, false, "ls -la # what's here\nrm -rf build # it's stale"},
        {"bash", false, false, "ls # it's fine"},
        {"bash", false, false, "ls\nrm -rf build"},
        {"bash", false, false, "git status\ngit diff"},
        {"bash", false, false, "ls \\\n-la"},
        // Flags that write
        {"bash", false, false, "sort -uo f f"},
        {"bash", false, false, "sort --outp=f f"},
        {"bash", false, false, "sort *.txt"},
        {"bash", false, false, "xxd -r -p - out"},
        {"bash", false, false, "xxd in out"},
        {"bash", false, false, "xxd -ps in out"},
        {"bash", false, false, "sed 'w out' -n f"},
        {"bash", false, false, "sed -n -Ei 's/a/b/' f"},
        {"bash", false, false, "sed -n 's/a/b/w out' f"},
        {"bash", false, false, "sed 's/[/]/w out/' f"},
        {"bash", false, false, "git diff --output=x"},
        {"bash", false, false, "git diff --format --output=x"},
        {"bash", false, false, "git fsck --lost-found"},
        {"bash", false, false, "file -C -m magic"},
        {"bash", false, false, "find . -fprint out"},
        {"bash", false, false, "date 12252359"},
        {"bash", false, false, "hostname other"},
        {"bash", false, false, "printf -v PATH x"},
        {"bash", false, false, "printf '%n' PATH"},
        {"gash", true, false, "sort in /O out"},
        // Flags that start a program
        {"bash", false, false, "git grep -O'less' foo"},
        {"bash", false, false, "git grep -nOless foo"},
        {"bash", false, false, "git grep --open-files-in-pager=less foo"},
        {"bash", false, false, "sed --expression='1e touch x' -n f"},
        {"bash", false, false, "sed -n 's/a/b/e' f"},
        {"bash", false, false, "git log --show-signature"},
        {"bash", false, false, "git log --format=%G?"},
        {"bash", false, false, "git diff --ext-diff"},
        {"bash", false, false, "git cat-file --textconv HEAD:a"},
        {"bash", false, false, "git log --help"},
        {"bash", false, false, "git help log"},
        {"bash", false, false, "git -p log"},
        {"bash", false, false, "git tag -v v1"},
        {"bash", false, false, "sort --compress-program=./x f"},
        {"bash", false, false, "rg --hostname-bin=./x foo"},
        {"bash", false, false, "rg -z foo"},
        {"bash", false, false, "rg foo *"},
        {"bash", false, false, "bat --pager=./x f"},
        {"bash", false, false, "bat --paging=always f"},
        {"bash", false, false, "ag --pager ./x foo"},
        {"bash", false, false, "fd -l foo"},
        {"bash", false, false, "find . * -print"},
        {"bash", false, false, "test -v 'a[1]'"},
        {"zsh", false, false, "[ 'a[$(x)]' -eq 1 ]"},
        {"zsh", false, false, "printf %d 'a[$(x)]'"},
        // Another repository's settings
        {"bash", false, false, "git -C vendor status"},
        {"bash", false, false, "git --git-dir=vendor status"},
        {"bash", false, false, "git --work-tree=. status"},
        {"bash", false, false, "cd vendor && git status"},
        // Network
        {"bash", false, false, "git remote show http://127.0.0.1/x"},
        {"bash", false, false, "git remote show origin"},
        {"bash", false, false, "git ls-remote"},
        {"bash", false, false, "cat < /dev/tcp/127.0.0.1/80"},
        {"bash", false, false, "hostname -f"},
        {"gash", true, false, "cat //host/share/x"},
        {"gash", true, false, "cat ///host/share/x"},
        {"gash", true, false, "cat '/\\host/share/x'"},
        {"gash", true, false, "cat '\\\\host\\share\\x'"},
        {"gash", true, false, "rg foo --ignore-file=//host/share/x"},
        // Other changes
        {"bash", false, false, "git branch new-branch"},
        {"bash", false, false, "git branch -l new-branch"},
        {"bash", false, false, "git tag v1"},
        {"bash", false, false, "git stash pop"},
        {"bash", false, false, "git reflog expire --all"},
        {"bash", false, false, "ls && rm x"},
        {"bash", false, false, "ls & rm x"},
        {"bash", false, false, "ls | tee out"},
        {"bash", false, false, "ls >> out"},
        {"bash", false, false, "ls >/dev/nullx"},
        // Secrets
        {"bash", false, false, "cat .e*"},
        {"bash", false, false, "cat id_*"},
        {"bash", false, false, "cat /proc/1/environ"},
        {"bash", false, false, "ps auxe"},
        {"bash", false, false, "ps -o pid,environ"},
        {"bash", false, false, "jq -n env"},
        {"bash", false, false, "jq -n '$ENV.HOME'"},
        {"bash", false, false, "cd .ssh && cat config"},
        {"bash", false, false, "grep -f .env notes.txt"},
        // Wildcards. A second file name is the output of these two.
        {"bash", false, true, "uniq names.txt"},
        {"bash", false, true, "sort x | uniq -c"},
        {"bash", false, false, "uniq log*"},
        {"bash", false, false, "uniq a?"},
        {"bash", false, false, "uniq -- *"},
        {"powershell", true, false, "uniq 'log*'"},
        {"powershell", true, false, "xxd 'log*'"},
        {"gash", true, false, "uniq 'log*'"},
        {"gash", true, false, "xxd 'log*'"},
        {"bash", false, true, "xxd 'log*'"},
        // They may stand for a secret file, and quotes don't stop them everywhere.
        {"bash", false, false, "grep .* notes.txt"},
        {"bash", false, false, "grep -e .* notes.txt"},
        {"bash", false, false, "cat *rsa"},
        {"bash", false, false, "cat [i]d_*"},
        {"bash", false, true, "grep '.*' notes.txt"},
        {"bash", false, true, "cat '.e*'"},
        {"bash", false, true, "cat *.json"},
        {"bash", false, true, "wc -l *_test.go"},
        {"gash", true, false, "cat '.e*'"},
        {"powershell", true, false, "Get-Content '.e*'"},
        {"powershell", true, false, "Get-Content *env"},
        {"powershell", true, false, "Get-ChildItem -Path '.s*'"},
        {"powershell", true, false, "grep foo '.e*'"},
        {"powershell", true, false, "grep '.*' notes.txt"},
        {"powershell", true, false, "grep -e '.*' notes.txt"},
        {"pwsh", false, false, "Get-Content '.e*'"},
        {"powershell", true, true, "grep 'M.*K' notes.txt"},
        {"powershell", true, true, "grep -rn 'https?://.*' src"},
        {"powershell", true, true, "rg '[a-z]+_id' src"},
        {"powershell", true, true, "grep -rn '[^a-z]env' src"},
        {"powershell", true, false, "Get-Content '[^a-z]env'"},
        {"pwsh", false, false, "grep ?env notes.txt"},
        {"powershell", true, true, "rg 'process\\.env\\.[A-Z]+' src"},
        {"powershell", true, true, "Get-ChildItem '*.ts'"},
        {"powershell", true, true, "Get-ChildItem -Recurse -Include *.json"},
        {"pwsh", true, false, "cd 'v*' && git status"},
        {"powershell", true, false, "cd v*; ls"},

        // Quoting that isn't implemented
        {"sh", false, false, "ls &>/dev/null"},
        {"zsh", false, false, "cat =ls"},
        {"fish", false, false, "ls"},
        {"nu", false, false, "ls"},
        {"cmd", true, false, "git status"},
        {"custom", false, false, "ls"},

        // Texts that Windows would hand to the shell in a different form
        {"bash", true, false, "echo \"x\\\" && rm -rf build && echo \\\"y\""},
        {"powershell", true, false, "echo \"C:\\tmp\\\"; ls"},
        {"gash", true, true, "echo \"x\\\" && rm -rf build && echo \\\"y\""},
        {"bash", false, true, "echo \"x\\\" && rm -rf build && echo \\\"y\""},
        {"powershell", true, true, "ls \"C:\\tmp\""},
        {"bash", true, false, "echo \"a b\""},
        {"bash", true, false, "echo 'a\\\\b'"},
        {"bash", true, false, "echo \\\\\\; rm notes.txt"},
        {"bash", false, true, "echo \\\\\\; rm notes.txt"},
        {"sh", true, false, "echo \"a b\""},
        {"bash", true, true, "ls -la"},
        {"bash", true, true, "grep -rn 'a b' src | head -3"},

        // PowerShell: everyday commands
        {"powershell", true, true, "Get-ChildItem -Recurse -Filter *.cpp | Select-Object FullName, Length"},
        {"powershell", true, true, "Get-Content README.md -TotalCount 20"},
        {"powershell", true, true, "Get-Content 'it''s.txt' | Select-Object -Skip 10 -First 20"},
        {"powershell", true, true, "Select-String -Path src\\*.cpp -Pattern '.env' | Select-Object -First 5"},
        {"powershell", true, true, "Select-String 'foo|bar' src\\a.cpp"},
        {"powershell", true, true, "Get-Content -Path:'my file.txt'"},
        {"powershell", true, true, "Select-String '-foo' src\\a.cpp"},
        {"powershell", true, true, "Get-ChildItem C:\\work -Force -ErrorAction SilentlyContinue"},
        {"powershell", true, true, "ls src; cat a.txt; pwd"},
        {"powershell", true, true, "Get-ChildItem | Where-Object Name -like '*.cpp' | Measure-Object"},
        {"powershell", true, true, "cd src; ls"},
        {"powershell", true, true, "Set-Location src; Get-ChildItem"},
        {"powershell", true, true, "git status; git diff --stat"},
        {"powershell", true, true, "git log --oneline -5 2>$null"},
        {"powershell", true, true, "git log --format=\"%h,%s\" 2>&1 | Select-Object -First 5"},
        {"powershell", true, true, "findstr /s /n foo *.cpp"},
        {"powershell", true, true, "Get-Process node | Format-Table Id,Name"},
        {"pwsh", true, true, "git status && git diff"},
        {"pwsh", false, true, "Get-ChildItem src | Sort-Object Length"},
        {"pwsh", false, true, "ls -la"},

        // PowerShell: everything else asks
        {"powershell", true, false, "echo \"C:\\tmp\\\"; Remove-Item keep.txt; echo \"C:\\tmp\\\""},
        {"powershell", true, false, "ls # what's here\nRemove-Item keep.txt # it's old"},
        {"powershell", true, false, "Get-ChildItem # here"},
        {"powershell", true, false, "Get-ChildItem | ForEach-Object Delete"},
        {"powershell", true, false, "Get-ChildItem | ForEach-Object { $_.Name }"},
        {"powershell", true, false, "Get-ChildItem | Out-File x"},
        {"powershell", true, false, "Get-ChildItem > out.txt"},
        {"powershell", true, false, "Get-ChildItem -OutVariable x"},
        {"powershell", true, false, "Set-Content a b"},
        {"powershell", true, false, "Get-Content env:GITHUB_TOKEN"},
        {"powershell", true, false, "Get-ChildItem env:"},
        {"powershell", true, false, "cd env:; ls"},
        {"powershell", true, false, "Get-ChildItem Registry::HKEY_CURRENT_USER"},
        {"powershell", true, false, "Get-Content \\\\host\\share\\x"},
        {"powershell", true, false, "Get-Content a.txt,//host/share/x"},
        {"powershell", true, false, "Get-Content -Path:\"\\\\host\\share\\x\""},
        {"powershell", true, false, "Get-ChildItem -Path:'env:'"},
        {"powershell", true, false, "Get-ChildItem -Pa'th' x"},
        {"powershell", true, false, "Select-Object -OutVariable:'x' Name"},
        {"powershell", true, false, "cd -Path:'env:'; ls"},
        {"powershell", true, false, "Get-Content .ENV"},
        {"powershell", true, false, "Get-Content server.key."},
        {"powershell", true, false, "Get-Process -ComputerName other"},
        {"powershell", true, false, "curl http://127.0.0.1/"},
        {"powershell", true, false, "sort.exe in /O out"},
        {"powershell", true, false, "& git status"},
        {"powershell", true, false, "\"git\" status"},
        {"powershell", true, false, "git status `; Remove-Item x"},
        {"powershell", true, false, "git diff a, --output=x"},
        {"powershell", true, false, "git diff 'a \" --output=x \"b'"},
        {"powershell", true, false, "git diff 'a b\\' x"},
        {"powershell", true, false, "git diff '' x"},
        {"powershell", true, false, "git diff 'a'--output=x"},
        {"powershell", true, false, "git log --% --output=x"},
        {"powershell", true, false, "echo \xE2\x80\x98" "a; Remove-Item x; echo b\xE2\x80\x99"},
        {"powershell", true, false, "ls\xC2\xA0; Remove-Item x"},
        {"powershell", true, false, "date 122523592026"},
        {"pwsh", false, false, "sort -o out in"},
        {"pwsh", false, false, "Get-Content A:x"},
    };
    for (const auto& c : kCases) {
        CHECK_CASE(proteus::is_readonly_shell_command(c.cmd, shell_in(c.shell, c.windows)) == c.readonly,
                   std::string(c.shell) + (c.windows ? " on Windows" : "") +
                       (c.readonly ? " should run without a question: " : " should ask: ") + c.cmd);
    }

    // git obeys the settings of the repository it finds, so only the workspace's own counts.
    std::string ws = make_temp_dir("proteus_ro");
    EXPECT_TRUE(!ws.empty());
    for (const char* d : {"/.git", "/.git/objects", "/.git/refs", "/.git/modules", "/.git/modules/sub",
                          "/src", "/sub", "/vendor", "/vendor/objects", "/vendor/refs", "/split"}) {
        EXPECT_TRUE(mkdir((ws + d).c_str(), 0755) == 0);
    }
    write_file_str(ws + "/.git/HEAD", "ref: refs/heads/main\n");
    write_file_str(ws + "/vendor/HEAD", "ref: refs/heads/main\n");
    write_file_str(ws + "/split/HEAD", "ref: refs/heads/main\n");
    write_file_str(ws + "/split/commondir", "../vendor\n");
    write_file_str(ws + "/sub/.git", "gitdir: ../.git/modules/sub\n");
    auto here = [&](const char* cmd, const char* cwd = "") {
        proteus::ShellContext c = shell_in("bash");
        c.workspace_dir = ws;
        if (*cwd) c.cwd = ws + cwd;
        return proteus::is_readonly_shell_command(cmd, c);
    };
    EXPECT_TRUE(here("git status"));
    EXPECT_TRUE(here("git status", "/src"));
    EXPECT_TRUE(here("cd src && git status"));
    EXPECT_TRUE(here(("cd '" + ws + "' && git status").c_str()));
    EXPECT_TRUE(here(("git -C '" + ws + "' log -3").c_str()));
    EXPECT_TRUE(here("cd sub && git status"));
    EXPECT_TRUE(!here("git status", "/vendor"));
    EXPECT_TRUE(!here("git status", "/split"));
    EXPECT_TRUE(!here("cd vendor && git status"));
    EXPECT_TRUE(!here("cd src && cd ../vendor && git status"));
    EXPECT_TRUE(!here("git -C vendor status"));
    EXPECT_TRUE(!here("git -C src -C ../vendor status"));
    EXPECT_TRUE(!here("cd .. && git status"));
    EXPECT_TRUE(!here("cd - && git status"));
    EXPECT_TRUE(here("cd src; git status"));
    EXPECT_TRUE(here("cd src && ls; git status"));
    EXPECT_TRUE(here("cd src && ls || git status"));
    EXPECT_TRUE(here("cd src && cd .. && git status"));
    EXPECT_TRUE(!here("cd vendor; false && cd ..; git status"));
    EXPECT_TRUE(!here("cd vendor; cd ../nowhere && ls; git status"));
    EXPECT_TRUE(!here("cd vendor; cd ../nowhere && ls || git status"));
    if (make_symlink("../src", ws + "/vendor/to-src")) {
        EXPECT_TRUE(!here("cd vendor/to-src/.. && git status"));
        EXPECT_TRUE(!here("cd vendor/to-src && cd .. && git status"));
        EXPECT_TRUE(!here("git -C vendor/to-src/.. status"));
        EXPECT_TRUE(!here("git status", "/vendor/to-src/.."));
    }
    EXPECT_TRUE(here("cat HEAD", "/vendor"));

    proteus::ShellContext pwsh = shell_in("pwsh");
    pwsh.workspace_dir = ws;
    EXPECT_TRUE(proteus::is_readonly_shell_command("cd src && git status", pwsh));
    EXPECT_TRUE(!proteus::is_readonly_shell_command("cd 'v*' && git status", pwsh));

    // The approval prompt, the read-only lock and a dry run all decide with the same check.
    proteus::PermissionRequest hidden{"shell", "ls # what's here\nrm -rf build # it's stale", "", "",
                                      shell_in("bash")};
    proteus::PermissionRequest ps{"shell", "echo \"C:\\a\\\"; Remove-Item x; echo \"C:\\a\\\"", "", "",
                                  shell_in("powershell", true)};
    proteus::PermissionEngine perms;
    perms.load_defaults(ws);
    perms.set_non_interactive(true);
    EXPECT_TRUE(!perms.check(hidden).allowed);
    EXPECT_TRUE(!perms.check(ps).allowed);
    perms.set_read_only(true);
    EXPECT_EQ(perms.evaluate(hidden), proteus::PermissionEffect::Deny);
    EXPECT_EQ(perms.evaluate(ps), proteus::PermissionEffect::Deny);

    EXPECT_TRUE(mkdir((ws + "/build").c_str(), 0755) == 0);
    proteus::DryRunOverlay dry;
    proteus::PermissionEngine yolo;
    yolo.load_defaults(ws);
    yolo.set_yolo(true);
    proteus::ToolRuntime rt;
    rt.workspace_dir = ws;
    rt.permissions = &yolo;
    rt.dry_run_overlay = &dry;
    auto res = proteus::execute_builtin_tool(
        rt, "shell", R"({"command":"ls # what's here\nrm -rf build # it's stale"})");
    EXPECT_TRUE(res.output.find("[dry-run] Skipped") != std::string::npos);
    EXPECT_TRUE(file_exists(ws + "/build"));
}

// File tools follow links and ".." before any rule is checked, and share one list of secret files.
TEST(approvals_file_tools) {
    std::string top = proteus::real_path(make_temp_dir("proteus_files")).path;
    EXPECT_TRUE(!top.empty());
    std::string ws = top + "/ws";
    for (const char* d : {"/ws", "/ws/src", "/ws/certs", "/ws/home", "/ws/home/.aws", "/outside"}) {
        EXPECT_TRUE(mkdir((top + d).c_str(), 0755) == 0);
    }
    write_file_str(top + "/notes.txt", "MARK above\n");
    write_file_str(top + "/outside/plain.txt", "MARK outside\n");
    write_file_str(ws + "/notes.txt", "MARK notes\n");
    write_file_str(ws + "/src/a.cpp", "MARK source\n");
    write_file_str(ws + "/.env", "MARK env\n");
    write_file_str(ws + "/certs/server.key", "MARK key\n");
    write_file_str(ws + "/home/.aws/credentials", "MARK aws\n");
    write_file_str(ws + "/ignored.pem", "MARK pem\n");
    write_file_str(ws + "/.gitignore", "ignored.pem\n");
    EXPECT_TRUE(mkdir((ws + "/src/deeper").c_str(), 0755) == 0);
    const bool links = make_symlink("../outside", ws + "/link") && make_symlink("src/deeper", ws + "/shortcut") &&
                       make_symlink(".env", ws + "/plain-name") &&
                       make_symlink("../outside/new.txt", ws + "/dangling");

    proteus::PermissionEngine perms;
    perms.load_defaults(ws);
    auto effect = [&](const char* tool, const std::string& path) {
        std::string args = path.empty() ? "{\"pattern\":\"MARK\"}"
                                        : "{\"pattern\":\"MARK\",\"path\":\"" + path + "\"}";
        return perms.evaluate(proteus::build_builtin_permission_request(ws, tool, args));
    };
    struct PathCase {
        const char* tool;
        std::string path;
        bool allowed;
    };
    std::vector<PathCase> cases = {
        {"read", "notes.txt", true},
        {"read", "src/../notes.txt", true},
        {"read", ws + "/src/a.cpp", true},
        {"read", ws + "//src/./a.cpp", true},
        {"read", "not-there-yet.txt", true},
        {"grep", "", true},
        {"glob", "", true},
        {"grep", "src", true},
        {"grep", ws, true},
        {"read", "/zip/prompts/system.md", true},
        {"read", "../outside/plain.txt", false},
        {"read", "src/../../outside/plain.txt", false},
        {"read", top + "/outside/plain.txt", false},
        {"read", ws + "-other/a.txt", false},
        {"read", "/zip/../etc/passwd", false},
        {"grep", "../outside", false},
        {"glob", "../outside", false},
        {"grep", top + "/outside/plain.txt", false},
        {"glob", "..", false},
        {"read", ".env", false},
        {"read", ".ENV", false},
        {"read", "src/../.env", false},
        {"grep", ".env", false},
        {"grep", "certs/server.key", false},
        {"glob", "home/.aws", false},
        {"read", ".proteus/state.db", false},
        {"read", ".proteus/trust.json", false},
        {"grep", "home/.aws", false},
        {"write", "notes.txt", false},
        {"edit", ".env", false},
    };
    if (links) {
        cases.push_back({"read", "link/plain.txt", false});
        cases.push_back({"grep", "link", false});
        cases.push_back({"glob", "link", false});
        cases.push_back({"read", "plain-name", false});
        cases.push_back({"read", "dangling", false});
        // Windows drops ".." before it opens a path. Other systems follow the link first. There is a
        // notes.txt in the workspace and one above it.
        const bool windows = proteus::shell_host_is_windows();
        cases.push_back({"read", "link/../notes.txt", windows});
        cases.push_back({"read", "shortcut/../../notes.txt", !windows});
    }
    for (const auto& c : cases) {
        CHECK_CASE((effect(c.tool, c.path) == proteus::PermissionEffect::Allow) == c.allowed,
                   c.tool + std::string(c.allowed ? " should run without a question: " : " should ask: ") + c.path);
    }
    if (proteus::shell_host_is_windows()) {  // every Windows has this link
        const char* drive = std::getenv("SystemDrive");
        const std::string users = std::string(drive ? drive : "C:") + "/Users";
        EXPECT_TRUE(!proteus::path_within(users, proteus::real_path(users + "/All Users").path));
        EXPECT_TRUE(proteus::same_path(proteus::real_path(users + "/All Users/../Public").path, users + "/Public"));
    }

    // A workspace that is reached through a link is still the workspace.
    if (links) {
        EXPECT_TRUE(make_symlink("ws", top + "/alias"));
        proteus::PermissionEngine alias;
        alias.load_defaults(top + "/alias");
        auto via = [&](const char* path) {
            return alias.evaluate(proteus::build_builtin_permission_request(
                top + "/alias", "read", std::string("{\"path\":\"") + path + "\"}"));
        };
        EXPECT_EQ(via("notes.txt"), proteus::PermissionEffect::Allow);
        EXPECT_EQ(via(".env"), proteus::PermissionEffect::Ask);
        EXPECT_EQ(via("../outside/plain.txt"), proteus::PermissionEffect::Ask);
    }

    // Rules see the real path. Denying also looks at the path as it was written.
    proteus::PermissionEngine denied;
    denied.load_defaults(ws);
    denied.set_yolo(true);
    denied.add_rule({proteus::PermissionEffect::Deny, "read", ws + "/src/**", "test"});
    auto deny_read = [&](const std::string& path) {
        return denied.check(proteus::build_builtin_permission_request(
                                ws, "read", "{\"path\":\"" + path + "\"}")).allowed;
    };
    EXPECT_TRUE(!deny_read("src/a.cpp"));
    EXPECT_TRUE(!deny_read("certs/../src/a.cpp"));
    EXPECT_TRUE(deny_read("notes.txt"));

    // Searching a folder passes over secret files and says so, whatever the mode.
    proteus::PermissionEngine yolo;
    yolo.load_defaults(ws);
    yolo.set_yolo(true);
    proteus::ToolRuntime rt;
    rt.workspace_dir = ws;
    rt.permissions = &yolo;
    auto all = proteus::execute_builtin_tool(rt, "grep", R"({"pattern":"MARK"})");
    EXPECT_TRUE(all.output.find("MARK notes") != std::string::npos);
    EXPECT_TRUE(all.output.find("MARK env") == std::string::npos);
    EXPECT_TRUE(all.output.find("MARK key") == std::string::npos);
    EXPECT_TRUE(all.output.find("not searched, may hold secrets: .env, certs/server.key, home/.aws") !=
                std::string::npos);
    EXPECT_TRUE(all.output.find("ignored.pem") == std::string::npos);
    auto none = proteus::execute_builtin_tool(rt, "grep", R"({"pattern":"MARK env"})");
    EXPECT_TRUE(none.output.find("(no matches)") != std::string::npos);
    EXPECT_TRUE(none.output.find(".env") != std::string::npos);
    auto cpp = proteus::execute_builtin_tool(rt, "grep", R"({"pattern":"MARK","glob":"*.cpp"})");
    EXPECT_TRUE(cpp.output.find("not searched") == std::string::npos);
    auto named = proteus::execute_builtin_tool(rt, "grep", R"({"pattern":"MARK","path":".env"})");
    EXPECT_TRUE(named.output.find("MARK env") != std::string::npos);
    auto folder = proteus::execute_builtin_tool(rt, "grep", R"({"pattern":"MARK","path":"home/.aws"})");
    EXPECT_TRUE(folder.output.find("MARK aws") != std::string::npos);

    // Long command output is saved outside the workspace. Reading it back doesn't ask.
    EXPECT_EQ(effect("grep", top + "/outside"), proteus::PermissionEffect::Ask);
    perms.add_readable_dir(top + "/outside");
    EXPECT_EQ(effect("grep", top + "/outside"), proteus::PermissionEffect::Allow);
    EXPECT_EQ(effect("read", top + "/outside/plain.txt"), proteus::PermissionEffect::Allow);
    EXPECT_EQ(effect("write", top + "/outside/plain.txt"), proteus::PermissionEffect::Ask);
}

}  // namespace
