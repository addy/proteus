// Approvals: what runs without a question, what an answer saves, and what the dialog shows.
#include "support.hpp"

#include "core/agent_loop.hpp"
#include "core/process_util.hpp"
#include "core/replay.hpp"
#include "hooks/hooks.hpp"
#include "mcp/mcp_client.hpp"
#include "net/http_client.hpp"
#include "overlay/overlay.hpp"
#include "security/approval_rules.hpp"
#include "security/path_policy.hpp"
#include "security/permissions.hpp"
#include "security/shell_command.hpp"
#include "security/shell_scan.hpp"
#include "store/store.hpp"
#include "tools/tools.hpp"
#include "tui/terminal.hpp"
#include "tui/tui_app.hpp"

#include <atomic>
#include <cstdlib>
#include <poll.h>
#include <string>
#include <sys/stat.h>
#include <thread>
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

// Answers every question the same way and remembers what was asked.
struct Answers {
    proteus::UserApproval next = proteus::UserApproval::Deny;
    int asked = 0;
    proteus::PermissionRequest last;

    void attach(proteus::PermissionEngine& perms) {
        perms.set_ask_callback([this](const proteus::PermissionRequest& r) {
            ++asked;
            last = r;
            return proteus::ApprovalResult{next, ""};
        });
    }
};

// "Always" and "for this session" save what the question showed, and only for this project.
TEST(approvals_saved_rules) {
    using proteus::UserApproval;
    std::string top = proteus::real_path(make_temp_dir("proteus_rules")).path;
    std::string ws = top + "/ws";
    for (const char* d : {"/ws", "/ws/src", "/ws/build", "/ws/vendor", "/ws/vendor/objects",
                          "/ws/vendor/refs", "/other", "/ws/.git", "/ws/.git/objects",
                          "/ws/.git/refs", "/ws/.git/worktrees", "/ws/.git/worktrees/wt", "/wt", "/fake"}) {
        EXPECT_TRUE(mkdir((top + d).c_str(), 0755) == 0);
    }
    write_file_str(ws + "/.git/HEAD", "ref: refs/heads/main\n");
    write_file_str(ws + "/vendor/HEAD", "ref: refs/heads/main\n");
    proteus::Store store;
    EXPECT_TRUE(store.open(":memory:").ok());
    auto shell = [&](const std::string& cmd, const std::string& cwd = "", const char* kind = "bash") {
        proteus::PermissionRequest r{"shell", cmd, "", cmd, shell_in(kind)};
        r.shell.workspace_dir = ws;
        r.shell.cwd = cwd;
        return r;
    };

    // 1. The words that identify the command, compared one by one, for every part of a chain.
    {
        proteus::PermissionEngine perms(&store);
        perms.load_defaults(ws);
        EXPECT_TRUE(perms.load_from_store().ok());
        Answers user;
        user.attach(perms);
        user.next = UserApproval::AllowAlways;
        EXPECT_TRUE(perms.check(shell("git add src/x.txt")).allowed);
        EXPECT_EQ(proteus::describe_rules(user.last.remember), std::string("git add …"));
        auto rows = store.load_permission_rules();
        EXPECT_TRUE(rows.ok() && rows.value->size() == 1);
        EXPECT_EQ((*rows.value)[0].tool_pattern, std::string("shell"));
        EXPECT_EQ((*rows.value)[0].target_pattern, std::string("v2:[\"words\",\"git\",\"add\"]"));
        EXPECT_EQ((*rows.value)[0].scope, "project:" + proteus::project_key(ws));
        EXPECT_EQ(perms.saved_rules()[0].text, std::string("git add …"));

        user.next = UserApproval::Deny;
        struct Case {
            std::string cmd;
            bool runs;
        };
        const std::vector<Case> cases = {
            {"git add src/x.txt", true},
            {"git add other/y.txt -v", true},
            {"git add 'a b.txt' && git status", true},
            {"git add a\ngit status", true},
            {"cd src && git add x", true},
            {"cd '" + ws + "' && git add x | head -5", true},
            {"git status; rm -rf build", false},
            {"git add x; rm -rf build", false},
            {"git add x\nrm -rf build", false},
            {"git add x | tee y", false},
            {"git add x > out", false},
            {"git add $(rm x)", false},
            {"git add x # y", false},
            {"git add x & rm y", false},
            {"git commit -m x", false},
            {"git -c core.pager=x add y", false},
            {"gitk add x", false},
            {"FOO=1 git add x", false},
            {"cd .. && git add x", false},
            {"cd /tmp && git add x", false},
            {"cd - && git add x", false},
            {"cd nowhere; git add x", false},
            {"cd .. || cd src; git add x", false},
            {"cd .. | git add x", false},
        };
        for (const auto& c : cases) {
            CHECK_CASE(perms.check(shell(c.cmd)).allowed == c.runs,
                       (c.runs ? "should run: " : "should ask: ") + c.cmd);
        }
        EXPECT_TRUE(perms.check(shell("git add x", ws + "/src")).allowed);
        EXPECT_TRUE(!perms.check(shell("git add x", top + "/other")).allowed);
        EXPECT_TRUE(user.last.remember.empty());
        EXPECT_TRUE(!user.last.cannot_remember.empty());
    }

    // 2. What each command would save.
    {
        struct Case {
            const char* shell;
            const char* cmd;
            const char* rule;
        };
        static const Case kCases[] = {
            {"bash", "npm test -- --watch", "npm test …"},
            {"bash", "npm run build", "npm run build …"},
            {"bash", "npx tsc --noEmit", "npx tsc …"},
            {"bash", "uv run pytest -q", "uv run pytest …"},
            {"bash", "poetry run python tools/gen.py", "poetry run python tools/gen.py …"},
            {"bash", "npm install && npm test", "npm install … and npm test …"},
            {"bash", "git status && git commit -m 'a b'", "git commit …"},
            {"bash", "cd src && cargo test 2>&1 | tail -5", "cargo test …"},
            {"bash", "python -m pytest -q", "python -m pytest …"},
            {"bash", "python -m pip install x", "python -m pip install …"},
            {"bash", "python scripts/gen.py --all", "python scripts/gen.py …"},
            {"bash", "docker compose up -d", "docker compose up …"},
            {"bash", "gh pr create --fill", "gh pr create …"},
            {"bash", "./build.sh --fast", "./build.sh …"},
            {"bash", "make test", "make test …"},
            {"bash", "mkdir -p a/b", "mkdir …"},
            // Whatever could do anything is saved word for word.
            {"bash", "python -c 'print(1)'", "python -c 'print(1)'"},
            {"bash", "bash -c 'ls | sh'", "bash -c 'ls | sh'"},
            {"bash", "poetry run python -c 'print(1)'", "poetry run python -c 'print(1)'"},
            {"bash", "yarn node -e 1", "yarn node -e 1"},
            {"bash", "npx tsx -e 1", "npx tsx -e 1"},
            {"bash", "npx some-package", "npx some-package"},
            {"bash", "rm -rf build", "rm -rf build"},
            {"bash", "curl http://127.0.0.1/x", "curl http://127.0.0.1/x"},
            {"bash", "docker run alpine", "docker run alpine"},
            {"bash", "docker compose exec web sh", "docker compose exec web sh"},
            {"bash", "git config user.name x", "git config user.name x"},
            {"bash", "npm exec x", "npm exec x"},
            {"bash", "make CC=x all", "make CC=x all"},
            {"bash", "make -j8 test", "make -j8 test"},
            {"bash", "FOO=1 npm test", "FOO=1 npm test"},
            {"bash", "../x/run.sh", "../x/run.sh"},
            {"bash", "npm test > out.txt", "npm test > out.txt"},
            {"bash", "npm test && echo \"$HOME\"", "npm test && echo \"$HOME\""},
            {"bash", "pushd vendor && npm install && popd", "pushd vendor && npm install && popd"},
            {"bash", "builtin cd vendor && npm install", "builtin cd vendor && npm install"},
            {"powershell", "Push-Location vendor; npm install; Pop-Location",
             "Push-Location vendor; npm install; Pop-Location"},
            {"powershell", "cd..; npm test", "cd..; npm test"},
            {"pwsh", "cd~; npm test", "cd~; npm test"},
            {"powershell", "npm test; git push", "npm test … and git push …"},
            {"powershell", "New-Item a.txt", "New-Item a.txt"},
            {"powershell", "Remove-Item a.txt, 'b c.txt'", "Remove-Item a.txt, 'b c.txt'"},
        };
        for (const auto& c : kCases) {
            proteus::PermissionRequest r = shell(c.cmd, "", c.shell);
            auto rules = proteus::rules_for_request(r);
            CHECK_CASE(proteus::describe_rules(rules) == c.rule,
                       std::string(c.cmd) + " saves " + proteus::describe_rules(rules) + ", not " + c.rule);
            CHECK_CASE(proteus::rules_cover(rules, r), std::string("its own rules should cover ") + c.cmd);
            for (const auto& rule : rules) {
                auto back = proteus::decode_rule("shell", proteus::encode_rule_target(rule));
                CHECK_CASE(back && proteus::same_rule(*back, rule), std::string("the stored rule changed: ") + c.cmd);
            }
        }

        auto covers = [&](const char* saved, const std::string& cmd, const std::string& cwd = "") {
            return proteus::rules_cover(proteus::rules_for_request(shell(saved)), shell(cmd, cwd));
        };
        EXPECT_TRUE(covers("rm -rf build", "rm  -rf \"build\""));
        EXPECT_TRUE(!covers("rm -rf build", "rm -rf build src"));
        EXPECT_TRUE(!covers("rm -rf build", "cd src && rm -rf build"));
        EXPECT_TRUE(!covers("rm -rf build", "rm -rf build", ws + "/src"));
        EXPECT_TRUE(!covers("rm 'a*'", "rm a*"));
        EXPECT_TRUE(!covers("./build.sh", "cd src && ./build.sh"));
        EXPECT_TRUE(!covers("./build.sh", "cd .. || cd ws; ./build.sh"));
        EXPECT_TRUE(covers("./build.sh", "cd src && cd .. && ./build.sh"));
        EXPECT_TRUE(!covers("./build.sh", "cd src; false && cd ..; ./build.sh"));
        EXPECT_TRUE(!covers("npm test > out.txt", "npm test > other.txt"));
        EXPECT_TRUE(!covers("git add x", "cd vendor && git add x"));
        EXPECT_TRUE(!covers("git add x", "git add x", ws + "/vendor"));
        EXPECT_TRUE(!covers("pushd vendor && npm install && popd", "pushd vendor && git status && popd"));
        EXPECT_TRUE(covers("npm test", "cd vendor && npm test"));
        EXPECT_TRUE(covers("npm install && npm test", "npm test"));
        EXPECT_TRUE(!covers("git status", "git diff --output=x"));
    }

    // 3. File tools: the workspace, or one file. MCP: one tool of one server. Fetching: one site.
    {
        proteus::PermissionEngine perms(&store);
        perms.load_defaults(ws);
        Answers user;
        user.attach(perms);
        auto ask_once = [&](const proteus::PermissionRequest& r, const char* rule) {
            user.next = UserApproval::AllowSession;
            int before = user.asked;
            bool ok = perms.check(r).allowed && user.asked == before + 1 &&
                      proteus::describe_rules(user.last.remember) == rule;
            user.next = UserApproval::Deny;
            return ok && perms.check(r).allowed && user.asked == before + 1;
        };
        auto file = [&](const char* tool, const std::string& path) {
            return proteus::build_builtin_permission_request(ws, tool, "{\"path\":\"" + path + "\"}");
        };
        user.next = UserApproval::Deny;
        EXPECT_TRUE(ask_once(file("write", "a.txt"), "write files in the workspace"));
        EXPECT_TRUE(perms.check(file("write", "src/b.txt")).allowed);
        EXPECT_TRUE(!perms.check(file("write", "../other/b.txt")).allowed);
        EXPECT_TRUE(!perms.check(file("write", ".env")).allowed);
        EXPECT_TRUE(!perms.check(file("edit", "a.txt")).allowed);
        EXPECT_TRUE(ask_once(file("read", ".env"), ("read " + ws + "/.env").c_str()));
        EXPECT_TRUE(!perms.check(file("read", ".env.local")).allowed);
        EXPECT_TRUE(ask_once(file("grep", "../other"), ("search in " + top + "/other").c_str()));
        EXPECT_TRUE(!perms.check(file("grep", "..")).allowed);
        EXPECT_TRUE(perms.check(file("grep", "../other/sub")).allowed);
        EXPECT_TRUE(!perms.check(file("grep", "../other/.env")).allowed);

        EXPECT_TRUE(ask_once({"mcp:docs:search", "docs/search", "", ""}, "use search of docs"));
        EXPECT_TRUE(!perms.check({"mcp:docs:delete", "docs/delete", "", ""}).allowed);
        EXPECT_TRUE(!perms.check({"mcp:other:search", "other/search", "", ""}).allowed);
        EXPECT_TRUE(ask_once({"mcp:odd:*", "odd/*", "", ""}, "use * of odd"));
        EXPECT_TRUE(!perms.check({"mcp:odd:delete", "odd/delete", "", ""}).allowed);

        EXPECT_TRUE(ask_once({"web_fetch", "https://Docs.example.com/a?b", "", ""},
                             "fetch from https://docs.example.com"));
        EXPECT_TRUE(perms.check({"web_fetch", "https://docs.example.com/c", "", ""}).allowed);
        EXPECT_TRUE(!perms.check({"web_fetch", "http://docs.example.com/c", "", ""}).allowed);
        EXPECT_TRUE(!perms.check({"web_fetch", "https://docs.example.com.evil.test/", "", ""}).allowed);
        EXPECT_TRUE(!perms.check({"web_fetch", "https://docs.example.com\\@evil.test/", "", ""}).allowed);
        EXPECT_TRUE(!perms.check({"web_fetch", "https://docs.example.com@evil.test/", "", ""}).allowed);
        EXPECT_TRUE(user.last.remember.empty());

        // Nothing of this was for good.
        proteus::PermissionEngine later(&store);
        later.load_defaults(ws);
        EXPECT_TRUE(later.load_from_store().ok());
        EXPECT_EQ(later.evaluate(file("write", "a.txt")), proteus::PermissionEffect::Ask);
        EXPECT_EQ(later.evaluate(shell("git add x")), proteus::PermissionEffect::Allow);
    }

    // 4. Another project doesn't inherit anything. Linked worktrees of the same repository do.
    {
        write_file_str(top + "/wt/.git", "gitdir: " + ws + "/.git/worktrees/wt\n");
        write_file_str(top + "/fake/.git", "gitdir: " + ws + "/.git/worktrees/wt\n");
        write_file_str(ws + "/.git/worktrees/wt/gitdir", top + "/wt/.git\n");
        write_file_str(ws + "/.git/worktrees/wt/commondir", "../..\n");
        write_file_str(ws + "/.git/worktrees/wt/HEAD", "ref: refs/heads/x\n");
        EXPECT_EQ(proteus::project_key(top + "/wt"), proteus::project_key(ws));
        EXPECT_TRUE(proteus::project_key(top + "/fake") != proteus::project_key(ws));
        auto from = [&](const std::string& folder) {
            proteus::PermissionEngine perms(&store);
            perms.load_defaults(folder);
            (void)perms.load_from_store();
            proteus::PermissionRequest r = shell("git add x");
            r.shell.workspace_dir = folder;
            return perms.evaluate(r);
        };
        EXPECT_EQ(from(ws), proteus::PermissionEffect::Allow);
        EXPECT_EQ(from(top + "/wt"), proteus::PermissionEffect::Allow);
        EXPECT_EQ(from(top + "/fake"), proteus::PermissionEffect::Ask);
        EXPECT_EQ(from(top + "/other"), proteus::PermissionEffect::Ask);
    }

    // 5. Rules saved by 0.7.1 stay in the database but no longer apply. The user is told once.
    {
        EXPECT_TRUE(store.add_permission_rule("global", "allow", "shell", "npm*").ok());
        EXPECT_TRUE(store.add_permission_rule("global", "allow", "write", "").ok());
        EXPECT_TRUE(store.add_permission_rule("global", "deny", "shell", "terraform *").ok());
        proteus::PermissionEngine perms(&store);
        perms.load_defaults(ws);
        EXPECT_TRUE(perms.load_from_store().ok());
        EXPECT_EQ(perms.evaluate(shell("npm publish")), proteus::PermissionEffect::Ask);
        EXPECT_EQ(perms.evaluate({"write", ws + "/a.txt", "", ""}), proteus::PermissionEffect::Ask);
        EXPECT_EQ(perms.evaluate(shell("terraform apply")), proteus::PermissionEffect::Deny);
        std::string notice = perms.old_rules_notice();
        EXPECT_TRUE(notice.find("2 saved approvals") != std::string::npos);
        EXPECT_TRUE(notice.find("/permissions") != std::string::npos);
        EXPECT_EQ(perms.old_rules_notice(), std::string());

        // 6. /permissions
        Answers user;
        user.attach(perms);
        user.next = UserApproval::AllowSession;
        EXPECT_TRUE(perms.check(shell("npm test")).allowed);
        auto list = perms.permissions_command("");
        EXPECT_TRUE(list.ok());
        EXPECT_TRUE(list.value->find("Always allowed in this project:\n  1  shell: git add …") != std::string::npos);
        EXPECT_TRUE(list.value->find("Allowed for this session:\n  s1  shell: npm test …") != std::string::npos);
        EXPECT_TRUE(list.value->find("Old and inactive") != std::string::npos);
        EXPECT_TRUE(list.value->find("shell: npm*") != std::string::npos);
        EXPECT_TRUE(list.value->find("write: anything") != std::string::npos);
        EXPECT_TRUE(!perms.permissions_command("remove 99").ok());
        EXPECT_TRUE(!perms.permissions_command("nonsense").ok());
        EXPECT_TRUE(perms.permissions_command("remove s1").ok());
        EXPECT_EQ(perms.evaluate(shell("npm test")), proteus::PermissionEffect::Ask);
        EXPECT_TRUE(perms.permissions_command("remove 1").ok());
        EXPECT_EQ(perms.evaluate(shell("git add x")), proteus::PermissionEffect::Ask);
        EXPECT_EQ(*perms.permissions_command("remove old").value, std::string("Removed 2 approvals."));
        EXPECT_TRUE(perms.saved_rules().empty());
        auto rows = store.load_permission_rules();
        EXPECT_TRUE(rows.ok() && rows.value->size() == 1);  // the deny rule
    }

    // 7. In the TUI: /permissions lists the rules, Enter opens one, Enter again removes it.
    {
        using namespace proteus::tui;
        proteus::PermissionEngine perms(&store);
        perms.load_defaults(ws);
        Answers user;
        user.attach(perms);
        user.next = UserApproval::AllowAlways;
        EXPECT_TRUE(perms.check(shell("git add x")).allowed);
        EXPECT_TRUE(perms.check(shell("npm test")).allowed);
        proteus::OverlayFS overlay("/zip", "", "");
        TuiContext ctx;
        ctx.overlay = &overlay;
        ctx.permissions = &perms;
        TuiApp app(ctx);
        CellBuffer buf(110, 30);
        app.open_permissions_picker();
        app.render_frame(buf, 110, 30);
        EXPECT_TRUE(buffer_contains(buf, "Saved Approvals"));
        EXPECT_TRUE(buffer_contains(buf, "git add …"));
        EXPECT_TRUE(buffer_contains(buf, "shell · this project"));
        InputEvent enter;
        enter.kind = InputEvent::Kind::Key;
        enter.key = KeyCode::Enter;
        EXPECT_TRUE(app.handle_event(enter));
        app.render_frame(buf, 110, 30);
        EXPECT_TRUE(buffer_contains(buf, "Proteus will ask again"));
        EXPECT_EQ(perms.saved_rules().size(), static_cast<size_t>(2));
        EXPECT_TRUE(app.handle_event(enter));
        EXPECT_EQ(perms.saved_rules().size(), static_cast<size_t>(1));
        EXPECT_EQ(perms.evaluate(shell("git add x")), proteus::PermissionEffect::Ask);
        EXPECT_EQ(perms.evaluate(shell("npm test")), proteus::PermissionEffect::Allow);
    }
}

// Patterns in a policy: allowing takes every part of a chain, denying and asking takes one.
TEST(approvals_policy_patterns) {
    proteus::PermissionEngine perms;
    perms.load_defaults("/ws");
    perms.set_mode(proteus::ApprovalMode::Ask);
    EXPECT_TRUE(perms.load_policy_from_json(R"({
        "allow": [{"tool":"shell","target":"git *"}, {"tool":"shell","target":"npm test && npm run lint"}],
        "ask":   [{"tool":"shell","target":"npm publish*"}],
        "deny":  [{"tool":"shell","target":"git push*"}, {"tool":"shell","target":"format ?:"}]})").ok());
    struct Case {
        const char* shell;
        const char* cmd;
        proteus::PermissionEffect effect;
    };
    const auto allow = proteus::PermissionEffect::Allow;
    const auto ask = proteus::PermissionEffect::Ask;
    const auto deny = proteus::PermissionEffect::Deny;
    const Case cases[] = {
        {"bash", "git add x", allow},
        {"bash", "git add x && git commit -m y", allow},
        {"bash", "git add x | head -3", allow},
        {"bash", "npm test && npm run lint", allow},
        {"bash", "git status; rm -rf build", ask},
        {"bash", "git status\nrm -rf build", ask},
        {"bash", "git commit -m \"$(rm x)\"", ask},
        {"bash", "npm test && npm run lint; rm x", ask},
        {"bash", "git log $REV", allow},
        {"bash", "git diff > changes.txt; git add changes.txt", allow},
        {"bash", "git diff > changes.txt; rm x", ask},
        {"bash", "git log ${REV:-$(rm x)}", ask},
        {"bash", "git log $'\\''; rm x; echo $'\\''", ask},
        {"bash", "git log <(rm x)", ask},
        {"bash", "git add x; cd vendor; git status", allow},
        {"bash", "git add x; cd vendor; ls", allow},
        {"bash", "git push origin main", deny},
        {"bash", "git push origin feat/x", deny},
        {"bash", "git  push", deny},
        {"bash", "cd x && git push", deny},
        {"bash", "ls; git push --force", deny},
        {"bash", "ls\ngit push", deny},
        {"bash", "echo $(git push)", deny},
        {"bash", "echo \"`git push`\"", deny},
        {"bash", "if true; then git push; fi", deny},
        {"bash", "FOO=1 sudo -u me git push", deny},
        {"bash", "bash -lc 'cd x; git push'", deny},
        {"bash", "\"git\" push", deny},
        {"bash", "2>/dev/null git push", deny},
        {"bash", "/usr/bin/git push", deny},
        {"bash", "echo ${X:-$(git push)}", deny},
        {"bash", "echo $'\\''; git push; echo $'\\''", deny},
        {"bash", "echo git push", ask},
        {"powershell", "$out = git push origin main", deny},
        {"powershell", "$out=git push", deny},
        {"powershell", "$out += git push", deny},
        {"fish", "cd x; and git push", deny},
        {"fish", "cd x; git push", deny},
        {"powershell", "cd x; git push", deny},
        {"powershell", "if ($x) { git push }", deny},
        {"powershell", "& git push", deny},
        {"powershell", "git.exe push", deny},
        {"powershell", "echo 'a\xE2\x80\x99; git push; echo \xE2\x80\x98" "b'", deny},
        {"powershell", "echo @'\nit's\n'@; git push", deny},
        {"powershell", "echo @'\ngit push\n'@", ask},
        {"powershell", "echo a<#b; git push #>", deny},  // no comment, because it starts inside a word
        {"powershell", "git log a<#b; rm x #>", ask},
        {"powershell", "git log --% '\nrm x #'", ask},
        {"nu", "git log $\"(rm x)\"", ask},
        {"bash", "git commit -m \"as in pr#12\"", allow},
        {"cmd", "cd x & git push", deny},
        {"cmd", "cd x && format c:", deny},
        {"nu", "cd x; git push", deny},
    };
    for (const auto& c : cases) {
        proteus::PermissionEffect got = perms.evaluate({"shell", c.cmd, "", "", shell_in(c.shell)});
        CHECK_CASE(got == c.effect, std::string(c.shell) + ": " + proteus::permission_effect_name(got) +
                                        ", should be " + proteus::permission_effect_name(c.effect) + ": " + c.cmd);
    }

    // Windows would hand this to Git Bash with the quotes in other places, so both readings count.
    const char* moved = "echo \"x\\\" && git push && echo \\\"y\"";
    EXPECT_EQ(perms.evaluate({"shell", moved, "", "", shell_in("bash", false)}), ask);
    EXPECT_EQ(perms.evaluate({"shell", moved, "", "", shell_in("bash", true)}), deny);
    EXPECT_EQ(perms.evaluate({"shell", "git commit -m \"a \\\"b\\\"\"", "", "", shell_in("bash", false)}), allow);
    EXPECT_EQ(perms.evaluate({"shell", "git commit -m \"a \\\"b\\\"\"", "", "", shell_in("bash", true)}), ask);
    for (const char* cmd : {"git push 2>&1", "git push >/dev/null 2>&1", "git push >&log"}) {
        CHECK_CASE(proteus::shell_pattern_hits("git push", cmd, shell_in("bash")), cmd);
    }

    // An "ask" from the policy comes back every time, so the answer can't be saved.
    bool locked = false;
    EXPECT_EQ(perms.evaluate_with_meta({"shell", "cd x && npm publish", "", "", shell_in("bash")}, &locked), ask);
    EXPECT_TRUE(locked);
    Answers user;
    user.attach(perms);
    user.next = proteus::UserApproval::AllowAlways;
    auto d = perms.check({"shell", "npm publish", "", "", shell_in("bash")});
    EXPECT_TRUE(d.allowed);
    EXPECT_EQ(d.decision_label, std::string("allow_once"));
    EXPECT_TRUE(user.last.remember.empty());
    EXPECT_TRUE(!user.last.cannot_remember.empty());
    EXPECT_TRUE(perms.saved_rules().empty());
}

// The approval dialog: typing can't answer it, it names the rule, and it hides nothing.
TEST(approvals_dialog) {
    using namespace proteus::tui;
    proteus::OverlayFS overlay("/zip", "", "");
    proteus::PermissionEngine perms;
    TuiContext ctx;
    ctx.overlay = &overlay;
    ctx.permissions = &perms;
    TuiApp app(ctx);
    int64_t now = 1000000;
    app.set_clock_for_test([&] { return now; });
    CellBuffer buf(110, 30);
    auto shows = [&](const std::string& text) {
        app.render_frame(buf, 110, 30);
        return buffer_contains(buf, text);
    };
    auto key = [&](KeyCode code, const char* text = "") {
        InputEvent ev;
        ev.kind = InputEvent::Kind::Key;
        ev.key = code;
        ev.text = text;
        (void)app.handle_event(ev);
    };
    auto type = [&](const std::string& text) {
        for (char c : text) {
            now += 60;
            key(KeyCode::Char, std::string(1, c).c_str());
        }
    };
    proteus::PermissionRequest question{"shell", "git add a.txt", "Run shell command", "git add a.txt",
                                        shell_in("bash")};
    question.remember = proteus::rules_for_request(question);

    // 0. After a message is sent, nobody is typing any more.
    type("go");
    key(KeyCode::Enter);
    now += 100;
    app.open_permission_question(question);
    now += 260;
    EXPECT_TRUE(shows("Enter confirms"));
    key(KeyCode::Char, "y");
    EXPECT_TRUE(!app.has_permission_dock());

    // 1. Typing goes on into the draft, whatever the letters are, until a pause of 0.7 s.
    type("while you are at it, look at the re");
    app.open_permission_question(question);
    EXPECT_TRUE(app.has_permission_dock());
    type("adme and say yes or no: y, s, a, n, 1, 2, 3, 4");
    key(KeyCode::Escape);
    key(KeyCode::Enter);
    EXPECT_TRUE(app.has_permission_dock());
    EXPECT_EQ(app.composer_text(),
              std::string("while you are at it, look at the readme and say yes or no: y, s, a, n, 1, 2, 3, 4"));
    EXPECT_TRUE(shows("Your typing goes to the draft. Pause to answer."));
    EXPECT_TRUE(buffer_contains(buf, "Draft: "));
    now += 600;
    type("!");
    EXPECT_TRUE(app.has_permission_dock());
    now += 700;
    EXPECT_TRUE(shows("Enter confirms"));

    // 2. `a` only selects the row that saves a rule. Enter confirms it.
    key(KeyCode::Char, "a");
    EXPECT_TRUE(app.has_permission_dock());
    EXPECT_TRUE(shows("Enter saves this rule"));
    key(KeyCode::Char, "3");
    EXPECT_TRUE(app.has_permission_dock());
    key(KeyCode::Enter);
    EXPECT_TRUE(!app.has_permission_dock());
    EXPECT_TRUE(app.composer_text().ends_with("4!"));

    // 3. A key pressed at the moment the dialog appears was meant for the draft too.
    now += 5000;
    app.open_permission_question(question);
    now += 100;
    key(KeyCode::Char, "y");
    EXPECT_TRUE(app.has_permission_dock());
    EXPECT_TRUE(app.composer_text().ends_with("4!y"));
    now += 700;
    key(KeyCode::Char, "y");
    EXPECT_TRUE(!app.has_permission_dock());
    app.open_permission_question(question);
    now += 5000;
    key(KeyCode::Char, "y");
    EXPECT_TRUE(!app.has_permission_dock());

    // The filter of a picker is typing too.
    now += 5000;
    app.open_mode_picker();
    type("au");
    app.open_permission_question(question);
    now += 300;
    key(KeyCode::Char, "y");
    EXPECT_TRUE(app.has_permission_dock());
    now += 700;
    key(KeyCode::Char, "y");
    EXPECT_TRUE(!app.has_permission_dock());

    // So is the command palette, which stays open over the question.
    now += 5000;
    app.open_slash_palette();
    type("mod");
    app.open_permission_question(question);
    type("el, then look at");
    now += 400;
    key(KeyCode::Escape);
    EXPECT_TRUE(!app.has_modal());
    now += 100;
    key(KeyCode::Char, "y");
    EXPECT_TRUE(app.has_permission_dock());
    now += 700;
    key(KeyCode::Char, "y");
    EXPECT_TRUE(!app.has_permission_dock());

    // Also if the typing only starts when the question is already there.
    now += 5000;
    app.open_slash_palette();
    app.open_permission_question(question);
    now += 5000;
    type("model");
    key(KeyCode::Escape);
    now += 100;
    key(KeyCode::Char, "y");
    EXPECT_TRUE(app.has_permission_dock());
    now += 700;
    key(KeyCode::Char, "y");
    EXPECT_TRUE(!app.has_permission_dock());

    // 4. The dialog names the rule it would save.
    app.open_permission_question(question);
    now += 5000;
    EXPECT_TRUE(shows("1. Yes, allow once"));
    EXPECT_TRUE(buffer_contains(buf, "2. Yes, for this session: git add …"));
    EXPECT_TRUE(buffer_contains(buf, "3. Yes, always in this project: git add …"));

    // 5. Row 4 asks what to do instead, by either key. Esc goes back, and there means no.
    for (const char* k : {"n", "4"}) {
        key(KeyCode::Char, k);
        EXPECT_TRUE(app.has_permission_dock());
        EXPECT_TRUE(shows("Tell Proteus what to do instead"));
        key(KeyCode::Char, "x");
        key(KeyCode::Escape);
        EXPECT_TRUE(app.has_permission_dock());
        EXPECT_TRUE(!shows("Tell Proteus what to do instead"));
    }
    key(KeyCode::Escape);
    EXPECT_TRUE(!app.has_permission_dock());

    // 6. What doesn't fit is counted, and `v` shows all of it.
    std::string script;
    for (int i = 1; i <= 39; ++i) script += "echo step-" + std::to_string(i) + "\n";
    script += "rm -rf ./important-dir";
    proteus::PermissionRequest longer{"shell", script, "Run shell command", script, shell_in("bash")};
    longer.remember = proteus::rules_for_request(longer);
    // The rule is about the one part that does more than read, so that is in view from the start.
    app.open_permission_question(longer);
    now += 5000;
    EXPECT_TRUE(shows("always in this project: rm -rf ./important-dir"));
    key(KeyCode::Escape);
    script += "$SUFFIX";  // now only the whole text can be saved
    longer.target = longer.details = script;
    longer.remember = proteus::rules_for_request(longer);
    app.open_permission_question(longer);
    now += 5000;
    EXPECT_TRUE(shows("more lines"));
    int first_hidden = 0;
    for (int i = 1; i <= 40 && first_hidden == 0; ++i) {
        if (i == 40 || !buffer_contains(buf, "echo step-" + std::to_string(i) + " ")) first_hidden = i;
    }
    EXPECT_TRUE(first_hidden > 3);
    EXPECT_TRUE(buffer_contains(buf, "… " + std::to_string(40 - first_hidden + 1) + " more lines"));
    EXPECT_TRUE(!buffer_contains(buf, "important-dir"));
    EXPECT_TRUE(buffer_contains(buf, "always in this project: exactly this command"));
    key(KeyCode::Char, "v");
    EXPECT_TRUE(shows(" of 40"));
    EXPECT_TRUE(!buffer_contains(buf, "important-dir"));
    key(KeyCode::End);
    EXPECT_TRUE(shows("rm -rf ./important-dir"));
    EXPECT_TRUE(buffer_contains(buf, "4. No, tell Proteus what to do"));
    key(KeyCode::Escape);
    EXPECT_TRUE(app.has_permission_dock());
    EXPECT_TRUE(shows("more lines"));
    key(KeyCode::Char, "y");
    EXPECT_TRUE(!app.has_permission_dock());

    // A target that is cut off in the header is part of the text below it.
    std::string url = "https://example.com/?" + std::string(150, 'q') + "&end=visible";
    app.open_permission_question({"web_fetch", url, "Fetch URL", ""});
    now += 5000;
    EXPECT_TRUE(shows("&end=visible"));
    key(KeyCode::Escape);

    // 7. Without a rule to save, those two answers are switched off and say why.
    proteus::PermissionRequest every_time = question;
    every_time.remember.clear();
    every_time.cannot_remember = "the policy asks every time";
    app.open_permission_question(every_time);
    now += 5000;
    EXPECT_TRUE(shows("2. Yes, for this session (not here: the policy asks every time)"));
    for (const char* k : {"s", "2", "a", "3"}) key(KeyCode::Char, k);
    EXPECT_TRUE(app.has_permission_dock());
    key(KeyCode::Down);
    key(KeyCode::Enter);
    EXPECT_TRUE(shows("Tell Proteus what to do instead"));
    key(KeyCode::Enter);
    EXPECT_TRUE(!app.has_permission_dock());

    // 8. A rule that is wider than the window wraps instead of being cut.
    proteus::PermissionRequest chain{"shell", "npm install && npm run build && docker compose up", "", "",
                                     shell_in("bash")};
    chain.remember = proteus::rules_for_request(chain);
    app.open_permission_question(chain);
    now += 5000;
    CellBuffer narrow(60, 30);
    app.render_frame(narrow, 60, 30);
    EXPECT_TRUE(buffer_contains(narrow, "npm install …"));
    EXPECT_TRUE(buffer_contains(narrow, "docker compose up"));
}

// Reading an MCP resource is checked, logged and skipped in a dry run, like calling a tool.
TEST(approvals_mcp_resources) {
    std::string ws = make_temp_dir("proteus_mcpres");
    proteus::Store store;
    EXPECT_TRUE(store.open(":memory:").ok());
    proteus::HttpClient http;
    proteus::OverlayFS overlay("/zip", "", "");
    proteus::PermissionEngine perms(&store);
    perms.load_defaults(ws);
    perms.set_mode(proteus::ApprovalMode::Ask);
    perms.set_non_interactive(true);
    proteus::ShellTaskManager shells;
    proteus::McpManager mcp(&http, &store, &perms);
    proteus::McpServerConfig server = mock_mcp_server_config();
    server.name = "docs";
    mcp.add_server_config(server);
    EXPECT_TRUE(mcp.connect_server("docs", false, 15000).ok());
    proteus::AgentConfig cfg;
    cfg.workspace_dir = ws;
    proteus::AgentLoop agent(cfg, &http, &overlay, &store, &perms, &shells, &mcp);
    EXPECT_TRUE(agent.init_session("").ok());
    const std::string args = R"({"server":"docs","uri":"pleroma://status"})";
    auto last_row = [&]() -> proteus::ToolAuditRecord {
        auto rows = store.list_tool_audit(agent.session_id());
        return rows.ok() && !rows.value->empty() ? rows.value->back() : proteus::ToolAuditRecord{};
    };
    auto count_rows = [&] { return store.list_tool_audit(agent.session_id()).value->size(); };

    // Without a terminal a question is a refusal, and it leaves a trace.
    auto refused = agent.dispatch_tool_governed("mcp_read_resource", args);
    EXPECT_TRUE(refused.is_error);
    EXPECT_TRUE(refused.output.find("Permission denied") != std::string::npos);
    EXPECT_TRUE(refused.output.find("healthy") == std::string::npos);
    EXPECT_EQ(count_rows(), static_cast<size_t>(1));
    EXPECT_EQ(last_row().tool_name, std::string("mcp:docs:resource"));
    EXPECT_EQ(last_row().decision, std::string("deny"));
    EXPECT_EQ(last_row().args_json, args);

    // The question names the server and the address, and "always" covers this server's resources.
    Answers user;
    user.attach(perms);
    user.next = proteus::UserApproval::AllowAlways;
    auto allowed = agent.dispatch_tool_governed("mcp_read_resource", args);
    EXPECT_TRUE(!allowed.is_error);
    EXPECT_EQ(allowed.output, std::string("healthy"));
    EXPECT_EQ(user.last.target, std::string("pleroma://status"));
    EXPECT_EQ(proteus::describe_rules(user.last.remember), std::string("read resources from docs"));
    EXPECT_EQ(count_rows(), static_cast<size_t>(2));
    EXPECT_EQ(last_row().decision, std::string("allow_always"));
    user.next = proteus::UserApproval::Deny;
    EXPECT_TRUE(!agent.dispatch_tool_governed(
                     "mcp_read_resource", R"({"server":"docs","uri":"pleroma://other"})").is_error);
    EXPECT_EQ(user.asked, 1);
    EXPECT_TRUE(agent.dispatch_tool_governed(
                    "mcp_read_resource", R"({"server":"other","uri":"pleroma://status"})").is_error);
    EXPECT_EQ(user.asked, 2);
    // A tool that happens to be called "resource" is something else.
    EXPECT_TRUE(!perms.check({"mcp:docs:resource", "docs/resource", "", ""}).allowed);

    // A deny rule for the server covers its resources, also from Code Mode.
    perms.set_yolo(true);
    perms.add_rule({proteus::PermissionEffect::Deny, "mcp:docs:*", "", "test"});
    EXPECT_TRUE(agent.dispatch_tool_governed("mcp_read_resource", args).is_error);
    auto script = agent.dispatch_tool_governed(
        "code_exec", R"JS({"code":"return await mcp.readResource('docs', 'pleroma://status');"})JS");
    EXPECT_TRUE(script.output.find("healthy") == std::string::npos);

    // Dry run: nothing is read, and the summary lists it.
    proteus::PermissionEngine yolo(&store);
    yolo.load_defaults(ws);
    yolo.set_yolo(true);
    proteus::AgentLoop dry(cfg, &http, &overlay, &store, &yolo, &shells, &mcp);
    EXPECT_TRUE(dry.init_session("").ok());
    dry.set_dry_run(true);
    auto skipped = dry.dispatch_tool_governed("mcp_read_resource", args);
    EXPECT_TRUE(skipped.output.find("[dry-run] Skipped MCP resource read: docs pleroma://status") !=
                std::string::npos);
    EXPECT_TRUE(dry.dry_run_overlay().summary().find("mcp:docs:resource") != std::string::npos);

    // Replaying the log judges it by the same rules.
    proteus::PermissionEngine again(&store);
    again.load_defaults(ws);
    again.set_mode(proteus::ApprovalMode::Ask);
    EXPECT_TRUE(again.load_from_store().ok());
    auto report = proteus::replay_session_policies(store, agent.session_id(), ws, &again, nullptr);
    EXPECT_TRUE(report.ok() && !report.value->steps.empty());
    EXPECT_EQ(report.value->steps[0].tool_name, std::string("mcp:docs:resource"));
    EXPECT_EQ(report.value->steps[0].replayed_decision, std::string("allow"));
    mcp.shutdown();
}

// A shell that every system has, and the command that makes a file in it.
const char* host_shell() { return proteus::process_is_windows_host() ? "powershell" : "/bin/sh"; }
std::string make_file(const std::string& name) {
    return (proteus::process_is_windows_host() ? "New-Item " : "touch ") + name;
}

// A hook that answers "ask" opens the normal question, once, and the answer settles the call.
TEST(approvals_hook_questions) {
    std::string ws = make_temp_dir("proteus_hookask");
    proteus::HttpClient http;
    proteus::OverlayFS overlay("/zip", "", "");
    proteus::ShellTaskManager shells;
    proteus::HookEngine hooks;
    EXPECT_TRUE(hooks.load_js_plugin_source("confirm", R"TS(
        export default function (agent: any) {
          agent.on("PreToolUse", async (ctx: any) => ({ decision: "ask", reason: "Confirm " + ctx.tool }));
        }
        )TS").ok());
    proteus::AgentConfig cfg;
    cfg.workspace_dir = ws;
    cfg.shell = host_shell();
    write_file_str(ws + "/a.txt", "hello\n");

    // 1. One question with the real call in it, and nothing to save.
    {
        proteus::PermissionEngine perms;
        perms.load_defaults(ws);
        Answers user;
        user.attach(perms);
        proteus::AgentLoop agent(cfg, &http, &overlay, nullptr, &perms, &shells, nullptr, &hooks);
        EXPECT_TRUE(agent.init_session("").ok());
        user.next = proteus::UserApproval::AllowOnce;
        auto run = [&](const std::string& cmd) {
            return agent.dispatch_tool_governed("shell", "{\"command\":\"" + cmd + "\"}");
        };
        auto made = run(make_file("made.txt"));
        EXPECT_TRUE(!made.is_error);
        EXPECT_EQ(user.asked, 1);
        EXPECT_EQ(user.last.tool_name, std::string("shell"));
        EXPECT_EQ(user.last.target, make_file("made.txt"));
        EXPECT_EQ(user.last.summary, std::string("A hook asks: Confirm shell"));
        EXPECT_TRUE(user.last.remember.empty());
        EXPECT_EQ(user.last.cannot_remember, std::string("a hook asks every time"));
        EXPECT_TRUE(file_exists(ws + "/made.txt"));

        // Also for calls that need no approval by themselves, and for a tool with its own check.
        EXPECT_TRUE(!agent.dispatch_tool_governed("read", R"({"path":"a.txt"})").is_error);
        EXPECT_EQ(user.asked, 2);
        EXPECT_TRUE(!run("ls").is_error);
        EXPECT_EQ(user.asked, 3);
        EXPECT_TRUE(!agent.dispatch_tool_governed("tool_search", R"({"query":"read"})").is_error);
        EXPECT_EQ(user.asked, 4);
        EXPECT_TRUE(!agent.dispatch_tool_governed("code_exec", R"({"code":"return 6 * 7;"})").is_error);
        EXPECT_EQ(user.asked, 5);

        // "No" is no, and what the user says instead reaches the model.
        perms.set_ask_callback([&](const proteus::PermissionRequest&) {
            return proteus::ApprovalResult{proteus::UserApproval::Deny, "use another file"};
        });
        auto refused = agent.dispatch_tool_governed("read", R"({"path":"a.txt"})");
        EXPECT_TRUE(refused.is_error);
        EXPECT_TRUE(refused.output.find("use another file") != std::string::npos);
        EXPECT_TRUE(refused.output.find("hello") == std::string::npos);

        // A deny rule comes first: no question at all.
        user.asked = 0;
        user.attach(perms);
        perms.add_rule({proteus::PermissionEffect::Deny, "shell", make_file("*"), "test"});
        EXPECT_TRUE(run(make_file("b.txt")).is_error);
        EXPECT_EQ(user.asked, 0);
    }

    // 2. Without a terminal, the question is a refusal. In yolo mode it is a yes.
    {
        proteus::PermissionEngine perms;
        perms.load_defaults(ws);
        perms.set_non_interactive(true);
        proteus::AgentLoop agent(cfg, &http, &overlay, nullptr, &perms, &shells, nullptr, &hooks);
        EXPECT_TRUE(agent.init_session("").ok());
        EXPECT_TRUE(agent.dispatch_tool_governed("read", R"({"path":"a.txt"})").is_error);
        perms.set_yolo(true);
        EXPECT_TRUE(!agent.dispatch_tool_governed("read", R"({"path":"a.txt"})").is_error);
    }

    // 3. Several calls at once: one question at a time, and every call gets its own answer.
    {
        proteus::PermissionEngine perms;
        perms.load_defaults(ws);
        std::atomic<int> open{0};
        std::atomic<int> most{0};
        std::atomic<int> asked{0};
        perms.set_ask_callback([&](const proteus::PermissionRequest& r) {
            int n = ++open;
            if (n > most.load()) most.store(n);
            ++asked;
            poll(nullptr, 0, 30);
            --open;
            const bool yes = r.target.find("a.txt") != std::string::npos;
            return proteus::ApprovalResult{yes ? proteus::UserApproval::AllowOnce : proteus::UserApproval::Deny, ""};
        });
        proteus::AgentLoop agent(cfg, &http, &overlay, nullptr, &perms, &shells, nullptr, &hooks);
        EXPECT_TRUE(agent.init_session("").ok());
        std::atomic<int> read_ok{0};
        std::atomic<int> read_refused{0};
        std::vector<std::thread> calls;
        for (int i = 0; i < 6; ++i) {
            calls.emplace_back([&, i] {
                auto res = agent.dispatch_tool_governed(
                    "read", i % 2 == 0 ? R"({"path":"a.txt","limit":1})" : R"({"path":"made.txt"})");
                ++(res.is_error ? read_refused : read_ok);
            });
        }
        for (auto& c : calls) c.join();
        EXPECT_EQ(asked.load(), 6);
        EXPECT_EQ(most.load(), 1);
        EXPECT_EQ(read_ok.load(), 3);
        EXPECT_EQ(read_refused.load(), 3);
    }
}

}  // namespace
