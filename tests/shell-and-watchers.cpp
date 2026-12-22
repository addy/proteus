// Watchers, and what a shell command does while and after it runs.
#include "support.hpp"
#include "mock_model.hpp"

#include "core/bg_tracker.hpp"
#include "core/file_watch.hpp"
#include "core/process_util.hpp"
#include "core/program.hpp"
#include "core/win_files.hpp"
#include "security/permissions.hpp"
#include "store/store.hpp"
#include "tools/feedback.hpp"
#include "tools/tools.hpp"
#include "tui/tui_app.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <dirent.h>
#include <fcntl.h>
#include <functional>
#include <initializer_list>
#include <memory>
#include <set>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

bool has(std::string_view text, std::string_view part) { return text.find(part) != std::string_view::npos; }

// Waits until something is true, but no longer than a busy machine could need for it.
bool soon(const std::function<bool()>& is_true, int64_t max_ms = 20000) {
    const int64_t end = proteus::unix_now_ms() + max_ms;
    while (!is_true()) {
        if (proteus::unix_now_ms() > end) return false;
        usleep(10000);
    }
    return true;
}

struct Workspace {
    std::string dir;
    proteus::PermissionEngine perms;
    proteus::ReadLedger ledger;
    proteus::BackgroundTracker tracker;
    proteus::ShellTaskManager tasks;
    proteus::ToolRuntime rt;

    explicit Workspace(const char* name) : dir(make_temp_dir(name)) {
        perms.load_defaults(dir);
        perms.set_yolo(true);
        rt.workspace_dir = dir;
        rt.permissions = &perms;
        rt.read_ledger = &ledger;
        rt.bg_tracker = &tracker;
        tasks.set_tracker(&tracker);
        rt.shell_tasks = &tasks;
        rt.spill_dir = path("saved");
        rt.shell = proteus::process_is_windows_host() ? "cmd" : "/bin/sh";
    }

    std::string path(const std::string& rel) const { return dir + "/" + rel; }
    // Saves a file in one step, so that no watcher sees a half-written one.
    void put(const std::string& rel, const std::string& content) const {
        const std::string whole = dir + ".new";
        write_file_str(whole, content);
        (void)proteus::ensure_parent_dirs(path(rel));
        CHECK_CASE(soon([&] { return rename(whole.c_str(), path(rel).c_str()) == 0; }), rel);
    }
    // Saves a file at a point in time that nobody chooses by accident. It stays the same file.
    void put_at(const std::string& rel, const std::string& content, int64_t seconds, long ns) const {
        (void)proteus::ensure_parent_dirs(path(rel));
        write_file_str(path(rel), content);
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
    proteus::ToolExecutionResult run(const char* tool, const std::string& json, const std::string& caller = "") {
        return proteus::execute_builtin_tool(rt, tool, json, caller);
    }

    // Runs a command that prints "line 1" and goes on for longer than its limit.
    proteus::ToolExecutionResult run_past_limit(const std::string& command, const std::string& caller = "") {
        const std::string start = "{\"command\":" + json_quote(command) + ",\"timeout_ms\":";
        for (int limit_ms = 700;; limit_ms *= 3) {  // on a busy machine, the first line takes a while
            const auto res = run("shell", start + std::to_string(limit_ms) + "}", caller);
            if (has(res.output, "line 1") || limit_ms > 15000) return res;
        }
    }
    std::string output_of_task(const std::string& id, int max_bytes = 16384) {
        return run("shell_output", "{\"task_id\":\"" + id + "\",\"max_bytes\":" + std::to_string(max_bytes) + "}").output;
    }
    // Whether the test program writes to this file within this time.
    bool beats(const std::string& rel, int64_t max_ms = 400) const {
        const size_t before = read_file_str(path(rel)).size();
        return soon([&] { return read_file_str(path(rel)).size() > before; }, max_ms);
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

// --- File watchers ---

TEST(a_file_watcher_leaves_out_what_git_ignores) {
    Workspace ws("proteus_watch_ignored");
    ws.put(".git/HEAD", "ref: refs/heads/main\n");
    ws.put(".gitignore", "out/\n.aws/\n*.log\n");
    ws.put("src/main.py", "v = 1\n");
    for (int i = 0; i < 40; ++i) {
        ws.put(".venv/lib/p" + std::to_string(i) + ".py", "x");
        ws.put("out/o" + std::to_string(i) + ".txt", "x");
    }
    ws.put("debug.log", "x");
    ws.put(".aws/config", "x");  // may hold secrets, so the notes don't mention it

    const auto started = ws.run("watch", R"({"kind":"file","target":".","repeat":true,"max_triggers":100,"interval_ms":100})");
    CHECK_CASE(!started.is_error && has(started.output, "watching 2 files") &&
                   has(started.output, "2 ignored folders (.venv, out), 1 ignored file"),
               "says what it watches and what it doesn't: " + started.output);
    const auto items = ws.tracker.list_snapshots();
    EXPECT_EQ(items.size(), static_cast<size_t>(1));
    const std::string id = items[0].id;
    CHECK_CASE(has(ws.run("bg_inspect", "{\"id\":\"" + id + "\"}").output, "2 ignored folders"), "also when it is inspected");

    ws.put(".venv/lib/p0.py", "changed");
    ws.put("out/new.txt", "x");
    ws.put("debug.log", "longer");
    ws.put("src/main.py", "v = 12345\n");
    const std::string report = ws.next_report(id);
    CHECK_CASE(has(report, "(1 path(s))") && has(report, "~ src/main.py"), "reports only the file that git doesn't ignore: " + report);

    // Whoever names an ignored folder or file wants to know about it.
    for (const char* target : {"out", "debug.log"}) {
        const auto named = ws.tracker.add_watcher(ws.file_request(target));
        EXPECT_TRUE(named.ok());
        const std::string file = std::string(target) == "out" ? "out/o1.txt" : target;
        ws.put(file, "changed again\n");
        const std::string change = ws.next_report(*named.value);
        CHECK_CASE(has(change, "~ "), std::string(target) + ", watched by its name: " + change);
    }
}

TEST(a_file_watcher_can_have_a_filter) {
    Workspace ws("proteus_watch_filter");
    for (const char* name : {"a.ts", "b.tsx", "c.js", "src/d.ts", "src/deep/e.ts"}) ws.put(name, "x");
    struct Case { const char* pattern; const char* status; };
    for (const Case& c : {Case{"", "watching 5 files"}, Case{"*.{ts,tsx}", "watching 4 files"}, Case{"src/*.ts", "watching 1 file"},
                          Case{"src/**/*.ts", "watching 2 files"}, Case{"!*.ts", "watching 2 files"}, Case{"*.py", "watching 0 files"}}) {
        const auto id = ws.tracker.add_watcher(ws.file_request(".", c.pattern));
        EXPECT_TRUE(id.ok());
        CHECK_CASE(ws.look_up(*id.value).detail == c.status, std::string(c.pattern) + ": " + ws.look_up(*id.value).detail);
    }
    const auto id = ws.tracker.add_watcher(ws.file_request("src", "src/*.ts"));
    EXPECT_TRUE(id.ok());
    CHECK_CASE(ws.look_up(*id.value).detail == "watching 1 file", "a pattern as seen from the workspace");
    ws.put("src/new.js", "x");
    ws.put("src/new.ts", "x");
    const std::string report = ws.next_report(*id.value);
    CHECK_CASE(has(report, "+ new.ts") && !has(report, "new.js"), "reports only what fits the pattern: " + report);
    CHECK_CASE(!ws.tracker.add_watcher(ws.file_request(".", std::string(200, '{') + std::string(200, '}'))).ok(), "a pattern without an end");
}

TEST(a_file_watcher_sees_each_change) {
    Workspace ws("proteus_watch_changes");
    ws.put("a/one.txt", "1");
    ws.put("a.txt", "1");  // a walk visits it after everything in a/
    ws.put("b.txt", "1");
    const auto id = ws.tracker.add_watcher(ws.file_request("."));
    EXPECT_TRUE(id.ok());
    auto expect = [&](const std::string& parts, const std::string& what) {
        const std::string report = ws.next_report(*id.value);
        CHECK_CASE(report.ends_with(":\n" + parts + "\n"), what + ": " + report);
    };
    ws.put("a/two.txt", "2");
    expect("+ a/two.txt", "a new file");
    ws.put("a.txt", "22");
    expect("~ a.txt", "another size");
    EXPECT_EQ(unlink(ws.path("b.txt").c_str()), 0);
    expect("- b.txt", "a deleted file");
    EXPECT_EQ(rename(ws.path("a").c_str(), ws.path("c").c_str()), 0);
    const std::string moved = ws.next_report(*id.value);
    CHECK_CASE(moved.ends_with(":\n+ c/one.txt\n+ c/two.txt\n- a/one.txt\n- a/two.txt\n"), "a renamed folder: " + moved);

    // Something that doesn't exist yet
    const auto later = ws.tracker.add_watcher(ws.file_request("later/x.txt"));
    EXPECT_TRUE(later.ok());
    CHECK_CASE(ws.look_up(*later.value).detail == "waiting for it to be created", ws.look_up(*later.value).detail);
    ws.put("later/x.txt", "x");
    CHECK_CASE(has(ws.next_report(*later.value), "+ "), "a file that is created later");
}

TEST(two_saves_within_a_second_are_two_changes) {
    Workspace ws("proteus_saves");
    ws.put_at("a.txt", "one\n", 1700000000, 100000000);
    const auto id = ws.tracker.add_watcher(ws.file_request("a.txt"));
    const auto folder = ws.tracker.add_watcher(ws.file_request("."));
    EXPECT_TRUE(id.ok() && folder.ok());
    auto read = [&] { return ws.run("read", R"({"path":"a.txt"})").output; };
    CHECK_CASE(has(read(), "1: one"), "the first look");

    ws.put_at("a.txt", "two\n", 1700000000, 200000000);
    CHECK_CASE(has(ws.next_report(*id.value), "~ "), "the watcher of the file sees the second save");
    CHECK_CASE(has(ws.next_report(*folder.value), "~ a.txt"), "the watcher of the folder sees it, too");
    const std::string second = read();
    CHECK_CASE(has(second, "1: two"), "read shows the new content: " + second);
    CHECK_CASE(has(read(), "unchanged"), "read says so if nothing has changed");
    CHECK_CASE(has(read(), "1: two"), "and shows it if it is asked again");

    // Some programs set the time back to what it was.
    ws.put_at("a.txt", "six\n", 1700000000, 200000000);
    const std::string third = read();
    CHECK_CASE(has(third, "1: six"), "read compares the content as well: " + third);
}

TEST(a_file_watcher_says_when_there_are_more_files) {
    Workspace ws("proteus_watch_more");
    for (const char* name : {"b", "c", "d", "e"}) ws.put(std::string(name) + ".txt", "x");
    auto request = ws.file_request(".");
    request.file_limits.max_files = 4;
    const auto all = ws.tracker.add_watcher(request);
    request.file_limits.max_files = 3;
    const auto some = ws.tracker.add_watcher(request);
    EXPECT_TRUE(all.ok() && some.ok());
    CHECK_CASE(ws.look_up(*all.value).detail == "watching 4 files" && ws.look_up(*all.value).notes.empty(), "exactly as many as it can watch");
    const auto snap = ws.look_up(*some.value);
    CHECK_CASE(snap.detail == "watching 3 files, and there are more", snap.detail);
    CHECK_CASE(has(snap.notes, "up to d.txt") && has(snap.notes, "Name a smaller folder"), "tells which ones: " + snap.notes);

    // One more at the start moves the last one out of sight. That one hasn't been deleted.
    ws.put("a.txt", "x");
    for (const auto& id : {*some.value, *all.value}) {
        const std::string report = ws.next_report(id);
        CHECK_CASE(report.ends_with("(1 path(s)) for watcher " + id + ":\n+ a.txt\n"), "reports only the new file: " + report);
    }
    EXPECT_EQ(unlink(ws.path("a.txt").c_str()), 0);
    const std::string back = ws.next_report(*some.value);
    CHECK_CASE(back.ends_with("(1 path(s)) for watcher " + *some.value + ":\n- a.txt\n"), "the one that is in sight again isn't new: " + back);
}

TEST(a_look_that_runs_out_of_time_loses_nothing) {
    Workspace ws("proteus_watch_time");
    for (const char* name : {"a.txt", "b.txt"}) ws.put(name, "x");
    const proteus::FileWatch watch(ws.dir, "", ws.dir);
    const proteus::FileWatch slow(ws.dir, "", ws.dir, {.max_files = 50000, .max_ms = 0});
    const auto never = [] { return false; };
    proteus::WatchedFiles files = watch.look(never);
    ws.put("b.txt", "changed");
    ws.put("c.txt", "new");
    EXPECT_EQ(unlink(ws.path("a.txt").c_str()), 0);
    CHECK_CASE(files.update(slow.look(never)).count() == 0, "a look without a result reports nothing");
    CHECK_CASE(files.status() == "watching 2 files", "it still knows the files: " + files.status());
    const proteus::FileChanges changes = files.update(watch.look(never));
    CHECK_CASE(changes.modified == std::vector<std::string>{"b.txt"} && changes.created == std::vector<std::string>{"c.txt"} &&
                   changes.deleted == std::vector<std::string>{"a.txt"},
               "the next one reports everything");

    proteus::WatchedFiles first = slow.look(never);
    CHECK_CASE(has(first.status(), "there are more") && has(first.notes(), "watches nothing yet"), first.status() + ": " + first.notes());
    CHECK_CASE(first.update(watch.look(never)).count() == 0, "what the first look didn't reach isn't new");
    std::string notes;
    for (int64_t limit_ms = 300; limit_ms < 60000 && !has(notes, "up to b.txt"); limit_ms *= 10) {  // busy machines need more
        const proteus::FileWatch half(ws.dir, "", ws.dir, {.max_files = 50000, .max_ms = limit_ms});
        int asked = 0;  // before the folder, before b.txt, and before c.txt
        notes = half.look([&] {
            if (++asked == 3) std::this_thread::sleep_for(std::chrono::milliseconds(limit_ms + 100));
            return false;
        }).notes();
    }
    CHECK_CASE(has(notes, "(watches only the files up to b.txt, because there are more than it can look at in "), notes);
    CHECK_CASE(watch.look([] { return true; }).cancelled(), "can be interrupted");
    auto request = ws.file_request(".");
    request.should_cancel = [] { return true; };
    CHECK_CASE(!ws.tracker.add_watcher(request).ok(), "a watcher that is interrupted before it knows its files");
}

TEST(a_file_watcher_doesnt_follow_links_to_folders) {
    Workspace ws("proteus_watch_links");
    ws.put("loop/a/b/z.txt", "1");
    ws.put("other/file.txt", "1");
    EXPECT_TRUE(ws.link_folder("loop/a/up", "loop"));
    EXPECT_TRUE(ws.link_folder("loop/a/b/top", "loop"));
    EXPECT_TRUE(ws.link_folder("loop/other", "other"));
    const auto id = ws.tracker.add_watcher(ws.file_request("loop"));
    EXPECT_TRUE(id.ok());
    const auto snap = ws.look_up(*id.value);
    CHECK_CASE(snap.detail == "watching 1 file" && has(snap.notes, "3 symbolic links"), snap.detail + ": " + snap.notes);

    if (!make_symlink("../other/file.txt", ws.path("loop/file.txt"))) return;
    CHECK_CASE(has(ws.next_report(*id.value), "+ file.txt"), "a link to a file is watched");
    ws.put("other/file.txt", "changed");
    CHECK_CASE(has(ws.next_report(*id.value), "~ file.txt"), "and noticed when the file changes");
}

TEST(a_file_watcher_rests_longer_than_it_looks) {
    Workspace ws("proteus_watch_rest");
    ws.put("a.txt", "1");
    std::atomic<int> looks{0};
    std::atomic<int64_t> last_ms{0};
    std::atomic<int64_t> shortest_rest_ms{1000000};
    ws.tracker.set_after_look([&] {
        const int64_t start = proteus::unix_now_ms();
        if (looks > 0) shortest_rest_ms = std::min<int64_t>(shortest_rest_ms, start - last_ms);
        usleep(30000);  // as if there were many files
        last_ms = proteus::unix_now_ms();
        ++looks;
    });
    EXPECT_TRUE(ws.tracker.add_watcher(ws.file_request(".")).ok());
    EXPECT_TRUE(soon([&] { return looks >= 3; }));
    ws.tracker.shutdown();
    CHECK_CASE(shortest_rest_ms >= 600, "20 times 30 ms: " + std::to_string(shortest_rest_ms));
}

TEST(a_file_watcher_forgets_a_look_that_proteus_overtook) {
    Workspace ws("proteus_watch_order");
    ws.put("a.txt", "1");
    const auto id = ws.tracker.add_watcher(ws.file_request("."));
    EXPECT_TRUE(id.ok());
    // Between a look and its evaluation, Proteus changes the file and notes that as known.
    std::atomic<int> looks{0};
    ws.tracker.set_after_look([&] {
        if (looks++ > 0) return;
        ws.put("a.txt", "written by Proteus");
        (void)ws.tracker.rebaseline_file_watcher(*id.value);
    });
    EXPECT_TRUE(soon([&] { return looks >= 4; }));
    CHECK_CASE(ws.look_up(*id.value).trigger_count == 0, "its own change isn't reported: " + ws.next_report(*id.value, 100));

    // The same with a turn, during which the watcher pauses.
    looks = 0;
    ws.tracker.set_after_look([&] {
        if (looks++ > 0) return;
        (void)ws.tracker.set_watcher_paused(*id.value, true);
        ws.put("a.txt", "written by Proteus in a turn");
        (void)ws.tracker.rebaseline_file_watcher(*id.value);
    });
    EXPECT_TRUE(soon([&] { return looks >= 4; }));
    CHECK_CASE(ws.look_up(*id.value).trigger_count == 0, "nor the one of a turn: " + ws.next_report(*id.value, 100));
    ws.put("a.txt", "written by somebody else");
    CHECK_CASE(has(ws.next_report(*id.value), "~ a.txt"), "but the next one of somebody else");

    // `/triggers clear` during a turn ends the watcher, so the turn doesn't look for it any more.
    std::atomic<int> looks_here{0};
    ws.tracker.set_after_look([&, here = std::this_thread::get_id()] { looks_here += std::this_thread::get_id() == here; });
    CHECK_CASE(ws.tracker.rebaseline_file_watcher(*id.value) && looks_here == 1, "a look after a turn");
    EXPECT_TRUE(ws.tracker.cancel_item(*id.value).ok());
    CHECK_CASE(!ws.tracker.rebaseline_file_watcher(*id.value) && looks_here == 1, "but not for a watcher that has ended");
    ws.tracker.shutdown();  // its thread may still be looking, and the counters go before the tracker does
}

TEST(a_slow_look_after_a_turn_doesnt_report_the_turn) {
    for (int64_t limit_ms = 50;; limit_ms *= 3) {  // busy machines need more for three files
        Workspace ws("proteus_watch_slow_look");
        for (const char* name : {"a.txt", "b.txt", "c.txt"}) ws.put(name, "x");
        auto request = ws.file_request(".");
        request.file_limits.max_ms = limit_ms;
        const auto id = ws.tracker.add_watcher(request);
        EXPECT_TRUE(id.ok());
        const auto detail = [&] { return ws.look_up(*id.value).detail; };
        if (detail() != "watching 3 files" && limit_ms < 10000) continue;

        EXPECT_TRUE(ws.tracker.set_watcher_paused(*id.value, true));
        ws.put("c.txt", "written by Proteus in a turn");
        int asked = 0;  // before the folder, before a.txt, and before b.txt
        EXPECT_TRUE(ws.tracker.rebaseline_file_watcher(*id.value, [&] {
            if (++asked == 3) std::this_thread::sleep_for(std::chrono::milliseconds(limit_ms + 20));
            return false;
        }));
        CHECK_CASE(has(detail(), ", and there are more"), "the look after the turn ran out of time: " + detail());
        CHECK_CASE(soon([&] { return detail() == "watching 3 files"; }, 60000), "a later look reaches all files: " + detail());
        CHECK_CASE(ws.look_up(*id.value).trigger_count == 0, "what the turn has written isn't news: " + ws.next_report(*id.value, 100));
        ws.put("c.txt", "written by somebody else");
        const std::string report = ws.next_report(*id.value, 60000);
        CHECK_CASE(has(report, "~ c.txt"), "but the next change is: " + report);
        return;
    }
}

TEST(ctrl_c_doesnt_wait_for_a_look_at_many_files) {
    const auto here = std::this_thread::get_id();
    std::atomic<int> looks{0};  // whole ones in this thread
    std::atomic<bool> stop{true};
    ScriptedServer model({chat_text("Noted."), chat_text("Noted.")});
    Workspace ws("proteus_watch_leave");
    ws.put("src/a.txt", "1");
    AgentRig rig("proteus_watch_leave_rig", model.url());
    rig.cfg.workspace_dir = ws.dir;
    rig.tracker.set_after_look([&] { looks += std::this_thread::get_id() == here; });
    const auto agent = rig.agent();

    int started = 0;
    proteus::WatchLoopOptions opts;
    opts.watch_req = ws.file_request("src");
    opts.watch_req.trigger.prompt_template = "Look at it.";
    opts.should_cancel = [&] { return stop.load(); };
    opts.on_started = [&](const proteus::BgItemSnapshot&) {
        ++started;
        ws.put("src/a.txt", "changed " + std::to_string(started));
    };
    auto res = proteus::run_reactive_watch_loop(*agent, rig.tracker, &rig.tasks, opts, {});
    CHECK_CASE(res.ok() && res.value->cancelled && started == 0, "the first look ends early, and that isn't an error");

    stop = false;
    proteus::AgentCallbacks cbs;
    cbs.on_text_delta = [&](std::string_view) { stop = true; };
    res = proteus::run_reactive_watch_loop(*agent, rig.tracker, &rig.tasks, opts, cbs);
    CHECK_CASE(res.ok() && res.value->cancelled && started == 1 && res.value->auto_turns_executed == 1, "a turn runs");
    CHECK_CASE(looks == 0, "the look after it ends early as well");

    stop = false;
    opts.max_auto_turns = 1;
    res = proteus::run_reactive_watch_loop(*agent, rig.tracker, &rig.tasks, opts, {});
    CHECK_CASE(res.ok() && !res.value->cancelled && res.value->auto_turns_executed == 1, "the last turn");
    CHECK_CASE(looks == 0, "nobody waits for changes after it");
}

TEST(the_terminal_interface_doesnt_wait_for_a_look_at_many_files) {
    using namespace proteus::tui;
    const auto here = std::this_thread::get_id();
    std::atomic<int> looks{0}, looks_here{0};
    ScriptedServer model({chat_tools({{"c1", "write", R"({"path":"src/b.txt","content":"by the turn"})"}}), chat_text("Noted.")});
    Workspace ws("proteus_watch_tui");
    ws.put("src/a.txt", "1");
    AgentRig rig("proteus_watch_tui_rig", model.url());
    rig.cfg.workspace_dir = ws.dir;
    const auto agent = rig.agent();
    TuiContext ctx;
    ctx.agent = agent.get();
    ctx.overlay = &rig.overlay;
    ctx.permissions = &rig.perms;
    ctx.bg_tracker = &rig.tracker;
    TuiApp app(ctx);

    auto request = ws.file_request("src");
    request.trigger.action = proteus::WatchTriggerAction::WakeTurn;
    request.trigger.prompt_template = "Look at it.";
    const auto id = rig.tracker.add_watcher(request);
    EXPECT_TRUE(id.ok());
    const auto triggers = [&] { return rig.tracker.get_snapshot(*id.value).value->trigger_count; };
    ws.put("src/a.txt", "changed");
    EXPECT_TRUE(soon([&] { return triggers() == 1; }));

    rig.tracker.set_after_look([&] {
        ++looks;
        looks_here += std::this_thread::get_id() == here;
    });
    const auto shows = [&](TranscriptItem::Kind kind, const char* text) {
        return std::any_of(app.items().begin(), app.items().end(), [&](const TranscriptItem& it) { return it.kind == kind && has(it.text, text) && !it.running; });
    };
    const auto turn_starts = [&] {  // once the trigger has arrived in the terminal interface
        InputEvent ev;
        ev.kind = InputEvent::Kind::Paste;
        ev.text = "/triggers resume";
        (void)app.handle_event(ev);
        ev.kind = InputEvent::Kind::Key;
        ev.key = KeyCode::Enter;
        ev.text.clear();
        (void)app.handle_event(ev);
        return shows(TranscriptItem::Kind::User, "Look at it.");
    };
    const auto turn_is_over = [&] {
        app.notify_tool_output_for_test({}, "");  // handles the events that are waiting
        return shows(TranscriptItem::Kind::Assistant, "Noted.");
    };
    CHECK_CASE(soon(turn_starts) && soon(turn_is_over) && file_exists(ws.path("src/b.txt")), "a turn that writes a file");
    CHECK_CASE(looks_here == 0, "the thread that draws doesn't look at files");
    const int before = looks;
    CHECK_CASE(soon([&] { return looks >= before + 3; }) && triggers() == 1, "what the turn has written isn't news");
}

// --- Output watchers and waiting ---

TEST(an_output_watcher_sees_a_question_without_a_line_end) {
    Workspace ws("proteus_watch_question");
    ws.tracker.register_shell("bg_ask", "ask", "ask", true, nullptr);
    auto watch = [&](const std::string& pattern) {
        proteus::WatchRequest req;
        req.kind = proteus::WatcherKind::OutputRegex;
        req.target = "bg_ask";
        req.pattern = pattern;
        req.repeat = true;
        const auto id = ws.tracker.add_watcher(req);
        return id.ok() ? *id.value : "";
    };
    const std::string question = watch("Continue\\?");
    const std::string whole = watch("^Continue\\? \\[y/N\\] y$");
    const std::string never = watch("no such text");
    const int64_t start = proteus::unix_now_ms();
    ws.tracker.append_output("bg_ask", "Checking\nContinue? [y/N] ");
    const std::string report = ws.next_report(question);
    CHECK_CASE(has(report, "Continue? [y/N]"), "the question is reported while the command waits: " + report);
    CHECK_CASE(proteus::unix_now_ms() - start >= 500, "but only after a moment, because the line could still go on");
    const auto tail = ws.look_up("bg_ask").tail_lines;
    CHECK_CASE(!tail.empty() && has(tail.back(), "Continue? [y/N]"), "bg_inspect shows it as well");

    ws.tracker.append_output("bg_ask", "y\n");
    const std::string line = ws.next_report(whole);
    CHECK_CASE(has(line, "Continue? [y/N] y"), "the finished line is looked at as a whole: " + line);
    CHECK_CASE(ws.look_up(question).trigger_count == 1, "one line, one report");

    // An answer that comes from the terminal isn't part of the output. So the next question follows on the same line.
    for (const int nth : {2, 3}) {
        ws.tracker.append_output("bg_ask", "Continue? [y/N] ");
        CHECK_CASE(soon([&] { return ws.look_up(question).trigger_count == nth; }), "it is a question of its own: " + std::to_string(nth));
    }

    ws.tracker.append_output("bg_ask", "\nContinue? Goodbye");
    ws.tracker.finish_item("bg_ask", proteus::BgItemState::Completed, 0, "", "");
    CHECK_CASE(ws.look_up(question).trigger_count == 4, "the last line counts even if the command ends right after it");
    CHECK_CASE(ws.look_up(never).trigger_count == 0 && ws.look_up(whole).trigger_count == 1, "nothing else matched");
}

TEST(waiting_for_an_unknown_id_is_an_error) {
    Workspace ws("proteus_wait_unknown");
    ws.tracker.register_shell("bg_known", "known", "known", true, nullptr);
    const int64_t start = proteus::unix_now_ms();
    for (const char* json : {R"({"id":"bg_nope"})", R"({"ids":["bg_known","bg_nope"],"mode":"all"})", R"({"ids":"bg_nope"})"}) {
        const auto res = ws.run("bg_wait", json);
        CHECK_CASE(res.is_error && has(res.output, "Unknown background item: bg_nope"), std::string(json) + ": " + res.output);
    }
    CHECK_CASE(proteus::unix_now_ms() - start < 20000, "nobody waits for it");
    ws.tracker.finish_item("bg_known", proteus::BgItemState::Completed, 0, "done", "all good");
    const auto res = ws.run("bg_wait", R"({"ids":"bg_known"})");
    CHECK_CASE(!res.is_error && has(res.output, "Wait satisfied") && has(res.output, "all good"), "a known one: " + res.output);
}

// --- Commands that reach their limit ---

std::string task_in(const std::string& answer) {
    const size_t at = answer.find("bg_");
    return at == std::string::npos ? "" : answer.substr(at, answer.find_first_not_of("0123456789abcdef", at + 3) - at);
}

std::string saved_in(const std::string& answer) {
    const size_t at = answer.find("output saved to ");
    return at == std::string::npos ? "" : answer.substr(at + 16, answer.find(']', at) - at - 16);
}

// The lines that the test program has printed with --print-until, each once and in order.
std::string printed_lines(const std::string& output) {
    std::string lines;
    for (int i = 1; has(output, "line " + std::to_string(i) + "\n"); ++i) lines += "line " + std::to_string(i) + "\n";
    return lines;
}

TEST(a_command_that_reaches_its_limit_goes_on_as_a_task) {
    for (const std::string shell : {"bash", "sh", "gash", "cmd", "powershell"}) {
        if (!has_shell(shell)) continue;
        Workspace ws("proteus_limit");
        ws.rt.shell = shell;
        int questions = 0;
        ws.perms.set_yolo(false);
        ws.perms.set_ask_callback([&](const proteus::PermissionRequest&) {
            ++questions;
            return proteus::ApprovalResult{proteus::UserApproval::AllowSession, ""};
        });
        const auto started = ws.run_past_limit(shell_command(shell, {"--print-until", ws.path("stop")}));
        const std::string id = task_in(started.output);
        CHECK_CASE(!started.is_error && started.in_background && has(started.output, "Still running after ") && has(started.output, "bg_wait"), shell + ": " + started.output);
        CHECK_CASE(questions == 1, shell + ": the user is asked once and not again for the task");
        CHECK_CASE(has(ws.run("shell_status", "{\"task_id\":\"" + id + "\"}").output, "status: running"), shell);
        CHECK_CASE(has(ws.run("bg_inspect", "{\"id\":\"" + id + "\",\"tail_lines\":200}").output, "\nline 1\n"), shell + ": its first lines, too");
        const std::string end = ws.output_of_task(id, 12);
        CHECK_CASE(end.starts_with("... [the end of ") && end.size() < 400, shell + ": " + end);

        ws.put("stop", "x");
        const auto waited = ws.run("bg_wait", "{\"id\":\"" + id + "\",\"timeout\":60}").output;
        CHECK_CASE(has(waited, "Wait satisfied") && has(waited, "exit 7"), shell + ": " + waited);
        const std::string output = ws.output_of_task(id, 60000);
        const std::string so_far = started.output.substr(started.output.find("line 1\n"));
        CHECK_CASE(output == printed_lines(output) + "the end\n" && output.starts_with(so_far),
                   shell + ": every line once, from the first to the last: " + output);
        const std::string whole = ws.output_of_task(id, 12);
        CHECK_CASE(has(whole, "] ...\nthe end\n") && saved_in(whole) == saved_in(end), shell + ": the same file for all of it: " + whole);
        CHECK_CASE(read_file_str(saved_in(whole)) == output, shell + ": the file has everything");
        CHECK_CASE(has(waited, "\nTail (shell_output has all of it):\n") == (output.size() > 600), shell + ": says if there is more: " + waited);
        const std::string status = ws.run("shell_status", "{\"task_id\":\"" + id + "\"}").output;
        CHECK_CASE(has(status, "status: finished") && has(status, "exit_code: 7"), shell + ": " + status);
        CHECK_CASE(ws.look_up(id).finished_at_ms - ws.look_up(id).started_at_ms >= 700, shell + ": its time counts from the start of the command");

        const auto scripts = [&] {
            size_t count = 0;
            if (DIR* dir = opendir(ws.path("saved").c_str())) {
                while (const dirent* ent = readdir(dir)) count += std::string_view(ent->d_name).ends_with(".sh");
                closedir(dir);
            }
            return count;
        };
        CHECK_CASE(soon([&] { return scripts() == 0; }), shell + ": the temporary file with the command is gone");
    }
}

TEST(all_output_of_a_task_can_be_read) {
    Workspace ws("proteus_task_output");
    std::string id, longest;
    for (const int lines : {20, 300000, 12000}) {  // fits, is too long to stay in memory, and is saved when asked for
        const std::string what = std::to_string(lines) + " lines: ";
        const std::string command = shell_command(ws.rt.shell, {"--print-log", std::to_string(lines)});
        const auto started = ws.run("shell", "{\"command\":" + json_quote(command) + ",\"background\":true}");
        id = task_in(started.output);
        CHECK_CASE(started.in_background, what + started.output);
        const std::string waited = ws.run("bg_wait", "{\"id\":\"" + id + "\",\"timeout\":60}").output;
        CHECK_CASE(has(waited, "exit 0") && has(waited, "\nTail (shell_output has all of it):\n") && has(waited, "error: the end"), what + waited);
        const std::string output = ws.output_of_task(id);
        if (lines == 20) {
            CHECK_CASE(has(output, "line 1 ") && output.ends_with("error: the end\n") && !has(output, "saved to"), what + output);
            continue;
        }
        CHECK_CASE(output.size() < 17000 && output.ends_with("error: the end\n") && !has(output, "line 1 "), what + output.substr(0, 500));
        CHECK_CASE(proteus::terminal_text(read_file_str(saved_in(output))) == long_log(lines), what + "not all is in " + saved_in(output));
        CHECK_CASE(saved_in(ws.output_of_task(id)) == saved_in(output), what + "asking again makes no other file");
        const std::string most = ws.output_of_task(id, 1 << 30);
        CHECK_CASE(most.starts_with("... [the end of ") && !has(most, "[omitted") && most.size() > 60000 && most.size() < 66000,
                   what + "as much as a tool may give: " + std::to_string(most.size()));
        if (lines == 300000) longest = id;
    }

    // A session's files go when it ends, and so do those of a subagent. The task stays, and with it the output.
    ws.tasks.delete_folder(ws.path("saved"));
    const std::string elsewhere = saved_in(*ws.tasks.get_output(id, 100, ws.path("other")).value);
    CHECK_CASE(has(elsewhere, "other") && !read_file_str(elsewhere).empty(), "in the folder of whoever asks: " + elsewhere);
    const std::string file = saved_in(*ws.tasks.get_output(longest, 100, ws.path("other")).value);
    CHECK_CASE(proteus::terminal_text(read_file_str(file)) == long_log(300000), "what didn't stay in memory is still in " + file);
    ws.tasks.delete_folder(ws.path("other"));
    CHECK_CASE(!file_exists(elsewhere) && file_exists(file), "a folder that no task needs goes at once");
}

TEST(a_folder_with_output_stays_while_a_task_may_need_it) {
    Workspace ws("proteus_task_folder");
    ws.put("saved/earlier.log", "x");
    {
        proteus::ShellTaskManager tasks;
        ws.rt.shell_tasks = &tasks;
        const std::string command = shell_command(ws.rt.shell, {"--print-until", ws.path("stop")});
        EXPECT_TRUE(ws.run("shell", "{\"command\":" + json_quote(command) + ",\"background\":true}").in_background);
        tasks.delete_folder(ws.path("saved"));
        CHECK_CASE(file_exists(ws.path("saved/earlier.log")), "a running command could still print a lot");
    }
    CHECK_CASE(!file_exists(ws.path("saved")), "it goes when Proteus ends");
}

TEST(all_output_of_a_watched_command_can_be_read) {
    ScriptedServer model({chat_text("Noted.")});
    AgentRig rig("proteus_watch_cmd_output", model.url());
    const auto agent = rig.agent();
    proteus::WatchLoopOptions opts;
    opts.shell_preset = proteus::process_is_windows_host() ? "cmd" : "/bin/sh";
    opts.shell_cmd = shell_command(opts.shell_preset, {"--print-log", "300000"});
    opts.watch_req.kind = proteus::WatcherKind::ProcessExit;
    opts.watch_req.trigger.prompt_template = "Look at it.";
    opts.max_auto_turns = 1;
    const auto res = proteus::run_reactive_watch_loop(*agent, rig.tracker, &rig.tasks, opts, {});
    CHECK_CASE(res.ok() && res.value->auto_turns_executed == 1, res.ok() ? "no turn" : res.error->message);
    const std::string output = *rig.tasks.get_output(res.value->spawned_task_id, 100, agent->output_folder()).value;
    CHECK_CASE(proteus::terminal_text(read_file_str(saved_in(output))) == long_log(300000), "not all is in " + saved_in(output));
}

TEST(output_that_gets_short_names_the_file_with_all_of_it) {
    Workspace ws("proteus_task_same_lines");
    std::string lines;
    while (lines.size() <= 16 << 20) lines += "the same line again and again\n";
    ws.put("same.txt", lines);
    const std::string command = std::string(ws.rt.shell == "cmd" ? "type" : "cat") + " same.txt";
    const std::string id = task_in(ws.run("shell", "{\"command\":" + json_quote(command) + ",\"background\":true}").output);
    CHECK_CASE(has(ws.run("bg_wait", "{\"id\":\"" + id + "\",\"timeout\":60}").output, "exit 0"), id);
    const std::string output = ws.output_of_task(id);
    CHECK_CASE(output.size() < 2000 && has(output, "bytes left out"), output.substr(0, 3000));
    CHECK_CASE(read_file_str(saved_in(output)) == lines, output);
}

TEST(a_command_ends_at_its_limit_if_nobody_can_look_after_it) {
    struct Case { const char* missing; const char* refused; const char* caller; const char* pattern = ""; };
    for (const Case& c : {Case{"", "", "tc_script"}, Case{"shell_output", "", ""}, Case{"shell_kill", "", ""},
                          Case{"bg_wait shell_status", "", ""}, Case{"", "shell_kill", ""}, Case{"bg_wait", "shell_status", ""},
                          Case{"", "shell_output", "", "bg_*"}}) {
        const std::string what = std::string("without ") + c.missing + ", refused " + c.refused + ", called by " + c.caller + ": ";
        Workspace ws("proteus_hard_limit");
        ws.rt.has_tool = [&](std::string_view tool) { return !has(c.missing, tool); };
        if (*c.refused) ws.perms.add_rule({proteus::PermissionEffect::Deny, c.refused, c.pattern, "test"});
        const std::string then = ws.rt.shell == "cmd" ? " & " : "; ";
        const auto res = ws.run_past_limit("echo line 1" + then + shell_command(ws.rt.shell, {"--beat", ws.path("beat")}), c.caller);
        CHECK_CASE(res.is_error && has(res.output, "timed out after ") && has(res.output, "line 1"), what + res.output);
        CHECK_CASE(ws.tasks.list_ids().empty() && !ws.beats("beat"), what + "nothing goes on");
    }
}

TEST(a_command_in_a_temporary_worktree_ends_at_its_limit) {
    Workspace ws("proteus_limit_worktree");
    const auto git = [&](const std::vector<std::string>& args) {
        proteus::ProgramStart start;
        start.argv = {"git", "-c", "user.name=t", "-c", "user.email=t@example.com"};
        start.argv.insert(start.argv.end(), args.begin(), args.end());
        start.cwd = ws.dir;
        const auto end = proteus::run_program(std::move(start), 60000, [](std::string_view) {});
        return end.ok() && end.value->exit_code == 0;
    };
    ws.put("a.txt", "x");
    EXPECT_TRUE(git({"init"}) && git({"add", "."}) && git({"commit", "-m", "first"}));
    const std::string command = shell_command(ws.rt.shell, {"--print-until", ws.path("stop")});
    for (const bool keep : {false, true}) {
        const std::string what = keep ? "a worktree that stays: " : "a temporary worktree: ";
        ScriptedServer model({chat_tools({{"c1", "shell", "{\"command\":" + json_quote(command) + ",\"timeout\":1}"}}), chat_text("child done")});
        AgentRig rig("proteus_limit_worktree_rig", model.url());
        rig.cfg.workspace_dir = ws.dir;
        rig.cfg.shell = ws.rt.shell;
        const auto res = rig.agent()->dispatch_tool_governed("subagent", std::string(R"({"prompt":"wait","worktree":true,"keep_worktree":)") + (keep ? "true}" : "false}"));
        CHECK_CASE(!res.is_error && has(res.output, "child done"), what + res.output);
        const std::string told = model.body(1);
        CHECK_CASE(has(told, "timed out after 1000 ms") != keep && has(told, "goes on in the background") == keep, what + told);
        CHECK_CASE(!has(told, "or set background=true"), what + "a task in the background would lose its folder");
        const auto tasks = rig.tasks.list_ids();
        CHECK_CASE(tasks.size() == (keep ? 1 : 0), what + std::to_string(tasks.size()) + " tasks");
        for (const std::string& id : tasks) CHECK_CASE(rig.tasks.kill_task(id).ok(), what + id);
        const std::string mark = "Worktree kept at: ";
        const size_t at = res.output.find(mark);
        CHECK_CASE((at != std::string::npos) == keep, what + res.output);
        if (at != std::string::npos) {
            const std::string folder = res.output.substr(at + mark.size());
            CHECK_CASE(git({"worktree", "remove", "--force", folder.substr(0, folder.find('\n'))}), what + folder);
        }
    }
}

TEST(a_cancelled_command_keeps_its_output) {
    for (const std::string shell : {"bash", "cmd", "powershell"}) {
        if (!has_shell(shell)) continue;
        Workspace ws("proteus_cancel_output");
        ws.rt.shell = shell;
        ws.rt.should_cancel = [&] { return !read_file_str(ws.path("beat")).empty(); };
        const std::string command = "echo first" + std::string(shell == "cmd" ? " & " : "; ") + shell_command(shell, {"--beat", ws.path("beat")});
        const auto res = ws.run("shell", "{\"command\":" + json_quote(command) + "}");
        CHECK_CASE(res.is_error && has(res.output, "cancelled by user") && has(res.output, "\nfirst"), shell + ": " + res.output);
        CHECK_CASE(ws.tasks.list_ids().empty() && !ws.beats("beat"), shell + ": it is stopped");
    }
}

TEST(a_command_that_became_a_task_can_be_stopped) {
    for (const bool leaving : {false, true}) {
        Workspace ws("proteus_limit_stop");
        auto tasks = std::make_unique<proteus::ShellTaskManager>();
        tasks->set_tracker(&ws.tracker);
        tasks->set_note("Here is a note.");
        ws.rt.shell_tasks = tasks.get();
        ws.rt.has_tool = [&](std::string_view tool) { return !leaving || tool != "bg_wait"; };
        const std::string then = ws.rt.shell == "cmd" ? " & " : "; ";
        const auto res = ws.run_past_limit("echo line 1" + then + shell_command(ws.rt.shell, {"--beat", ws.path("beat")}));
        const std::string id = task_in(res.output);
        CHECK_CASE(has(res.output, leaving ? ".\nshell_status tells whether it has ended, shell_output" : ".\nbg_wait waits until it has ended, shell_output") &&
                       has(res.output, "\nHere is a note.\nIts output so far:\n"), res.output);
        EXPECT_TRUE(ws.beats("beat", 20000));
        const int64_t start = proteus::unix_now_ms();
        if (leaving) {
            tasks.reset();
        } else {
            const auto killed = ws.run("shell_kill", "{\"task_id\":\"" + id + "\"}");
            CHECK_CASE(killed.output == "Killed background task: " + id, killed.output);
        }
        const int64_t took = proteus::unix_now_ms() - start;
        CHECK_CASE(took < 5000 && !ws.beats("beat"), (leaving ? "leaving took " : "stopping took ") + std::to_string(took) + " ms");
        ws.rt.shell_tasks = nullptr;
    }
}

TEST(error_messages_name_the_shell_and_not_a_file) {
    for (const std::string shell : {"bash", "sh", "gash"}) {
        if (!has_shell(shell)) continue;
        Workspace ws("proteus_shell_errors");
        ws.rt.shell = shell;
        // On Windows, these shells get their commands in a temporary file.
        const std::string error = proteus::process_is_windows_host() ? "\n" + shell + ": line 1: no-such-program: command not found\n"
                                                                     : "no-such-program";
        const auto check = [&](const std::string& output, const char* where) {
            CHECK_CASE(has("\n" + output, error) && !has(output, "proteus_sh_"), shell + ", " + where + ": " + output);
        };
        std::string shown;
        ws.rt.on_output = [&](const std::string& lines) {
            shown = lines + "\n";
            ws.put("stop", "x");
        };
        const std::string wait = "no-such-program; until [ -e stop ]; do sleep 0.1; done";
        check(ws.run("shell", "{\"timeout_ms\":20000,\"command\":" + json_quote(wait) + "}").output, "the answer");
        check(shown, "while it runs");

        const std::string id = task_in(ws.run("shell", "{\"background\":true,\"command\":" + json_quote(wait) + "}").output);
        check(ws.run("bg_wait", "{\"id\":\"" + id + "\",\"timeout\":60}").output, "the end of a task");
        check(ws.output_of_task(id), "the output of a task");
    }
}

// --- What a running command shows ---

TEST(a_running_command_shows_its_last_lines) {
    for (const bool bar : {false, true}) {
        Workspace ws("proteus_live_lines");
        const std::string what = bar ? "a progress bar: " : "lines: ";
        std::vector<std::string> shown;
        std::vector<int64_t> times = {proteus::unix_now_ms() + 800};  // nothing in the first second
        ws.rt.on_output = [&](const std::string& lines) {
            shown.push_back(lines);
            times.push_back(proteus::unix_now_ms());
            if (shown.size() == 5) ws.put("stop", "x");
        };
        std::vector<std::string> args = {"--print-until", ws.path("stop")};
        if (bar) args.push_back("bar");
        const auto res = ws.run("shell", "{\"command\":" + json_quote(shell_command(ws.rt.shell, args)) + "}");
        CHECK_CASE(has(res.output, "the end") && shown.size() >= 5, what + res.output);
        int last = 0;
        for (size_t i = 0; i < shown.size(); ++i) {
            CHECK_CASE(times[i + 1] - times[i] >= 200, what + std::to_string(times[i + 1] - times[i]) + " ms between two looks");
            if (has(shown[i], "the end")) continue;
            const int newest = std::atoi(shown[i].c_str() + shown[i].rfind(' ') + 1);
            std::string expected = "line " + std::to_string(newest);
            for (int k = newest - 1; k > 0 && k > newest - 4 && !bar; --k) expected = "line " + std::to_string(k) + "\n" + expected;
            CHECK_CASE(shown[i] == expected && newest > last, what + shown[i]);
            last = newest;
        }
    }

    // What it has printed at the beginning isn't shown again while it says nothing more.
    Workspace ws("proteus_live_quiet");
    std::vector<std::string> shown;
    int64_t shown_at = 0;
    ws.rt.on_output = [&](const std::string& lines) {
        shown.push_back(lines);
        shown_at = proteus::unix_now_ms();
    };
    const int64_t start = proteus::unix_now_ms();
    EXPECT_TRUE(!ws.run("shell", R"({"command":"echo quick"})").is_error);
    CHECK_CASE(shown.empty() || proteus::unix_now_ms() - start >= 1000, "a short command doesn't flicker");
    ws.rt.should_cancel = [&] { return !shown.empty() && proteus::unix_now_ms() - shown_at > 700; };
    const std::string then = ws.rt.shell == "cmd" ? "& " : "; ", quiet = shell_command(ws.rt.shell, {"--beat", ws.path("beat")});
    const std::string x(1500, 'x');
    for (const auto& [command, expected] : std::initializer_list<std::pair<std::string, std::string>>{
             {"echo one" + then + "echo two", "one\ntwo"},
             {"echo 1" + x + then + "echo 2" + x + then + "echo 3" + x + then + "echo 4" + x, "3" + x + "\n4" + x}}) {  // no half lines
        shown.clear();
        (void)ws.run("shell", "{\"command\":" + json_quote(command + then + quiet) + ",\"timeout\":20}");
        const bool again = std::adjacent_find(shown.begin(), shown.end()) != shown.end();
        CHECK_CASE(!shown.empty() && shown.back() == expected && !again, std::to_string(shown.size()) + " times: " + (shown.empty() ? "" : shown.back()));
    }
}

TEST(running_commands_show_their_last_lines_in_the_terminal) {
    using namespace proteus::tui;
    proteus::OverlayFS overlay("/zip", "", "");
    proteus::PermissionEngine perms;
    TuiContext ctx;
    ctx.overlay = &overlay;
    ctx.permissions = &perms;
    TuiApp app(ctx);
    CellBuffer buf(60, 40);
    auto rows = [&] {  // from the first tool to the end of the last one
        app.render_frame(buf, 60, 40);
        std::vector<std::string> out;
        for (int y = 0; y < buf.rows(); ++y) {
            std::string row = buffer_row_text(buf, y);
            row.erase(row.find_last_not_of(' ') + 1);
            if (has(row, "shell(") || has(row, "  │ ")) out.push_back(row.substr(row.find_first_not_of(' ')));
        }
        return out;
    };
    auto check = [&](const std::string& what, const std::vector<std::string>& expected) {
        const auto drawn = rows();
        std::string all;
        for (const auto& row : drawn) all += "\n" + row;
        bool same = drawn.size() == expected.size();
        for (size_t i = 0; same && i < expected.size(); ++i) same = drawn[i].ends_with(expected[i]);
        CHECK_CASE(same, what + all);
    };
    app.add_user_item("Build it.");
    const std::string build = R"({"command":"make"})", test = R"({"command":"ctest"})";
    const proteus::ToolCall a{"c1", "shell", build, ""}, b{"c2", "shell", test, ""};
    app.notify_tool_start_for_test(a);
    app.notify_tool_start_for_test(b);
    check("at first", {"shell(make) ▸", "shell(ctest) ▸"});
    app.notify_tool_output_for_test(b, "1 of 9 passed");
    app.notify_tool_output_for_test(a, "cc a.c\n" + std::string(100, 'x') + "\ncc b.c");
    check("each its own", {"shell(make) ▸", "│ cc a.c", "xxx…", "│ cc b.c", "shell(ctest) ▸", "│ 1 of 9 passed"});
    app.notify_tool_output_for_test(a, "cc c.c");
    check("only the newest", {"shell(make) ▸", "│ cc c.c", "shell(ctest) ▸", "│ 1 of 9 passed"});
    app.notify_tool_end_for_test(a, {"all of it", false, "", "allow"});
    app.notify_tool_output_for_test(a, "too late");
    check("the end of one", {"shell(make)  ✓ ▸", "shell(ctest) ▸", "│ 1 of 9 passed"});
    app.notify_tool_end_for_test(b, {"Still running", false, "", "allow", /*only_read=*/true, /*in_background=*/true});
    app.add_tool_item("c3", "read", R"({"path":"a.txt"})", {"text", false, "", "allow"});
    check("one goes on, and isn't part of a group", {"shell(make)  ✓ ▸", "shell(ctest)  → background ▸"});
}

TEST(a_turn_reports_the_last_lines_with_the_call) {
    AgentRig rig("proteus_live_turn", "");
    const std::string shell = proteus::process_is_windows_host() ? "cmd" : "/bin/sh";
    std::vector<std::array<std::string, 3>> calls;
    for (const char* id : {"c1", "c2"}) {
        const std::string command = shell_command(shell, {"--print-until", rig.ws + "/" + id});
        calls.push_back({id, "shell", "{\"command\":" + json_quote(command) + "}"});
    }
    ScriptedServer model({chat_tools(calls), chat_text("done")});
    rig.cfg.base_url = model.url();
    rig.cfg.shell = shell;
    auto agent = rig.agent();
    std::string events;
    proteus::AgentCallbacks cbs;
    cbs.on_tool_start = [&](const proteus::ToolCall& tc) { events += tc.id + " starts, "; };
    cbs.on_tool_output = [&](const proteus::ToolCall& tc, const std::string& lines) {
        CHECK_CASE(lines.starts_with("line "), tc.id + ": " + lines);
        if (!events.ends_with(" prints, ")) events += tc.id + " prints, ";
        write_file_str(rig.ws + "/" + tc.id, "x");  // the command ends
    };
    cbs.on_tool_end = [&](const proteus::ToolCall& tc, const proteus::ToolExecutionResult&) { events += tc.id + " ends, "; };
    CHECK_CASE(agent->run_turn("go", cbs).ok(), "the turn");
    CHECK_CASE(events == "c1 starts, c1 prints, c1 ends, c2 starts, c2 prints, c2 ends, ", events);
}

// --- Syntax checks ---

TEST(syntax_checks_look_only_at_folders_inside_the_project) {
    const std::string top = make_temp_dir("proteus_checked_folders");
    struct Case { const char *project, *file; bool checked; };
    for (const Case& c : {Case{"app", "app/a.json", true}, {"build/app", "build/app/a.json", true}, {"build/app", "build/app/src/a.json", true},
                          {"vendor/", "vendor/a.json", true}, {"build/app", "build/app/build/a.json", false},
                          {"app", "app/node_modules/x/a.json", false}, {"app", "app/.env/a.json", false},
                          {"app", "app2/a.json", false}, {"app", "a.json", false}, {nullptr, "build/a.json", false}}) {
        const std::string file = top + "/" + c.file;
        EXPECT_TRUE(proteus::ensure_parent_dirs(file).ok());
        write_file_str(file, "[1,]");
        const auto res = proteus::SyntaxChecker().check_file(c.project ? top + "/" + c.project : "", file);
        CHECK_CASE(res.ran == c.checked && res.passed != c.checked, std::string(c.project ? c.project : "no project") + ": " + c.file);
    }
}

// --- The shell for commands ---

TEST(windows_runs_commands_in_gash_if_path_has_it) {
    const std::string gash = "C:\\tools\\gash.exe", path = "C:\\Windows;C:\\tools";
    const proteus::ProgramPlaces with = windows_machine(path, {gash}), without = windows_machine(path, {});
    proteus::ProgramPlaces elsewhere;
    elsewhere.path = "/usr/bin";
    elsewhere.look_at = [](const std::string&) { return proteus::ProgramFile::CanStart; };

    for (const char* setting : {"", "auto", " Auto "}) {
        proteus::ToolShell shell = proteus::pick_tool_shell(setting, with);
        CHECK_CASE(shell.spec == gash && shell.why == "auto: gash is on PATH", shell.spec + ", " + shell.why);
        CHECK_CASE(proteus::resolve_shell_spec(shell.spec, true).kind == "gash", setting);
        const std::string told = proteus::describe_shell_tool(shell.spec, true);
        CHECK_CASE(told.find("gash on Windows") != std::string::npos, told);

        shell = proteus::pick_tool_shell(setting, without);
        CHECK_CASE(shell.why == "auto: gash isn't on PATH", shell.why);
        CHECK_CASE(proteus::resolve_shell_spec(shell.spec, true).kind == "powershell", setting);

        shell = proteus::pick_tool_shell(setting, elsewhere);
        CHECK_CASE(shell.spec == setting && shell.why == "auto", shell.spec + ", " + shell.why);

        // What hooks get
        CHECK_CASE(proteus::resolve_shell_spec(setting, true).kind == "powershell", setting);
    }
    for (const char* setting : {"powershell", "pwsh", "cmd", "bash", "gash", "D:\\other\\gash.exe"}) {
        const proteus::ToolShell shell = proteus::pick_tool_shell(setting, with);
        CHECK_CASE(shell.spec == setting && shell.why.empty(), shell.spec + ", " + shell.why);
    }
}

TEST(the_change_to_gash_is_announced_once) {
    const proteus::ToolShell gash{"C:\\tools\\gash.exe", "auto: gash is on PATH"}, named{"gash", ""};
    const proteus::ToolShell powershell{"powershell", "auto: gash isn't on PATH"};
    struct Start { proteus::ToolShell shell; bool used_before; };
    struct Case { const char* who; std::vector<Start> starts; const char* announced; };  // x: with this start
    for (const Case& c : {
             Case{"somebody who installs gash", {{powershell, false}, {powershell, true}, {gash, true}, {gash, true}}, "..x."},
             Case{"somebody who upgrades", {{gash, true}, {powershell, true}, {gash, true}}, "x.."},
             Case{"a new user", {{gash, false}, {gash, true}}, ".."},
             Case{"somebody who has set gash", {{named, true}, {gash, true}}, ".."}}) {
        Workspace ws("proteus_gash_notice");
        proteus::Store store;
        EXPECT_TRUE(store.open(ws.path("state.db")).ok());
        std::string announced;
        for (const Start& s : c.starts) {
            const std::string notice = proteus::new_shell_notice(store, s.shell, s.used_before);
            announced += notice.empty() ? "." : "x";
            CHECK_CASE(notice.empty() || notice.find("\"shell\": \"powershell\"") != std::string::npos, notice);
        }
        CHECK_CASE(announced == c.announced, std::string(c.who) + ": " + announced);
    }
}

// --- Windows ---

TEST(windows_folders_are_listed_completely) {
    Workspace ws("proteus_listing");
    // Longer than MAX_PATH, and no folder on the way has 248 to 259 characters: mkdir() can't make those on Windows.
    const std::string deep = "deep/" + std::string(240 - ws.path("deep/").size(), 'x') + "/" + std::string(120, 'y');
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
    EXPECT_TRUE(!proteus::process_is_windows_host() || ws.run_in_cmd("attrib -s .hidden"));  // so that it can be deleted
}

}  // namespace
