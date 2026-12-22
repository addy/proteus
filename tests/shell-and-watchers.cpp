// Watchers, and what a shell command does while and after it runs.
#include "support.hpp"

#include "core/bg_tracker.hpp"
#include "core/process_util.hpp"
#include "core/program.hpp"
#include "core/win_files.hpp"
#include "security/permissions.hpp"
#include "store/store.hpp"
#include "tools/feedback.hpp"
#include "tools/tools.hpp"

#include <algorithm>
#include <cstdint>
#include <dirent.h>
#include <fcntl.h>
#include <functional>
#include <initializer_list>
#include <set>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

bool has(std::string_view text, std::string_view part) { return text.find(part) != std::string_view::npos; }

struct Workspace {
    std::string dir;
    proteus::PermissionEngine perms;
    proteus::ReadLedger ledger;
    proteus::BackgroundTracker tracker;
    proteus::ToolRuntime rt;

    explicit Workspace(const char* name) : dir(make_temp_dir(name)) {
        perms.load_defaults(dir);
        perms.set_yolo(true);
        rt.workspace_dir = dir;
        rt.permissions = &perms;
        rt.read_ledger = &ledger;
        rt.bg_tracker = &tracker;
    }

    std::string path(const std::string& rel) const { return dir + "/" + rel; }
    void put(const std::string& rel, const std::string& content) const {
        (void)proteus::ensure_parent_dirs(path(rel));
        write_file_str(path(rel), content);
    }
    // Saves a file at a point in time that nobody chooses by accident.
    void put_at(const std::string& rel, const std::string& content, int64_t seconds, long ns) const {
        put(rel, content);
        const struct timespec times[2] = {{seconds, ns}, {seconds, ns}};
        if (utimensat(AT_FDCWD, path(rel).c_str(), times, 0) != 0) std::perror("utimensat");
    }
    // Makes a link that leads to a folder: a junction on Windows, which needs no extra rights.
    bool link_folder(std::string link, std::string target) const {
        if (!proteus::process_is_windows_host()) return make_symlink(path(target), path(link));
        for (std::string* p : {&link, &target}) std::replace(p->begin(), p->end(), '/', '\\');
        return run_in_cmd("mklink /J " + link + " " + target);
    }
    bool run_in_cmd(const std::string& command) const {
        proteus::ProgramStart start;
        start.argv = {"cmd"};
        start.raw_arguments = "/c " + command;
        start.cwd = dir;
        const auto end = proteus::run_program(std::move(start), 30000, [](std::string_view) {});
        return end.ok() && end.value->exit_code == 0;
    }
    proteus::ToolExecutionResult run(const char* tool, const std::string& json) {
        return proteus::execute_builtin_tool(rt, tool, json);
    }

    proteus::WatchRequest file_request(const std::string& target, const std::string& pattern = "") const {
        proteus::WatchRequest req;
        req.kind = proteus::WatcherKind::FileChange;
        req.workspace_dir = dir;
        req.target = target;
        req.pattern = pattern;
        req.interval_ms = 100;
        req.repeat = true;
        req.max_triggers = 1000;
        return req;
    }
    proteus::BgItemSnapshot look_up(const std::string& id) const {
        const auto snap = tracker.get_snapshot(id);
        return snap.ok() ? *snap.value : proteus::BgItemSnapshot{};
    }
    // Waits for the next report of a watcher and returns it.
    std::string next_report(const std::string& id, int64_t max_ms = 20000) {
        std::string report;
        for (const auto& ev : tracker.wait_for({id}, false, max_ms).events) report += ev.summary + "\n";
        return report;
    }
};

TEST(two_saves_within_a_second_are_two_changes) {
    Workspace ws("proteus_saves");
    ws.put_at("a.txt", "one\n", 1700000000, 100000000);
    auto read = [&] { return ws.run("read", R"({"path":"a.txt"})").output; };
    CHECK_CASE(has(read(), "1: one"), "the first look");

    ws.put_at("a.txt", "two\n", 1700000000, 200000000);
    const std::string second = read();
    CHECK_CASE(has(second, "1: two"), "read shows the new content: " + second);
    CHECK_CASE(has(read(), "unchanged"), "read says so if nothing has changed");
    CHECK_CASE(has(read(), "1: two"), "and shows it if it is asked again");

    // Some programs set the time back to what it was.
    ws.put_at("a.txt", "six\n", 1700000000, 200000000);
    const std::string third = read();
    CHECK_CASE(has(third, "1: six"), "read compares the content as well: " + third);
}

// --- Windows ---

TEST(windows_folders_are_listed_completely) {
    Workspace ws("proteus_listing");
    const std::string deep = "deep/" + std::string(120, 'x') + "/" + std::string(120, 'y');  // longer than MAX_PATH
    for (const char* name : {"plain.txt", "\xC3\xBCml\xC3\xA4ut.txt", "\xF0\x9F\x98\x80.txt", ".hidden", "two words.txt", "folder/x"}) {
        ws.put(name, "x");
        ws.put(deep + "/" + name, "x");
    }
    EXPECT_EQ(mkdir(ws.path("empty").c_str(), 0755), 0);
    EXPECT_TRUE(!proteus::process_is_windows_host() || ws.run_in_cmd("attrib +s .hidden"));  // now a system file
    for (const std::string& folder : {ws.dir, ws.path(deep), ws.path("empty"), ws.dir + "/"}) {
        std::set<std::string> listed;
        const bool done = proteus::windows_list_folder(folder, [&](proteus::WindowsEntry entry) {
            listed.insert(entry.name + (entry.folder ? "/" : "") + (entry.link || entry.marked ? "@" : ""));
        });
        CHECK_CASE(done == proteus::process_is_windows_host(), folder);
        if (!done) continue;
        std::set<std::string> expected;
        DIR* dir = opendir(folder.c_str());
        EXPECT_TRUE(dir != nullptr);
        while (const dirent* ent = readdir(dir)) {
            const std::string name = ent->d_name;
            if (name != "." && name != "..") expected.insert(name + (ent->d_type == DT_DIR ? "/" : ""));
        }
        closedir(dir);
        CHECK_CASE(listed == expected, folder + ": " + std::to_string(listed.size()) + " entries instead of " + std::to_string(expected.size()));
    }
    CHECK_CASE(!proteus::windows_list_folder(ws.path("missing"), [](proteus::WindowsEntry) {}), "a folder that doesn't exist");
    CHECK_CASE(!proteus::windows_list_folder("/zip", [](proteus::WindowsEntry) {}), "a folder that only Proteus knows");

    int64_t size = 0;
    int64_t mtime_ns = 0;
    ws.put_at(deep + "/plain.txt", "12345", 1700000000, 123456700);
    const bool known = proteus::windows_file_state(ws.path(deep + "/plain.txt"), size, mtime_ns);
    CHECK_CASE(known == proteus::process_is_windows_host() && (!known || (size == 5 && mtime_ns == 1700000000123456700)),
               std::to_string(size) + " bytes, " + std::to_string(mtime_ns));
    CHECK_CASE(!proteus::windows_file_state(ws.dir, size, mtime_ns), "a folder isn't a file");
    CHECK_CASE(!proteus::windows_file_state(ws.path("missing"), size, mtime_ns), "a file that doesn't exist");
}

}  // namespace
