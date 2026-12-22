// The file tools: read, write, edit, glob and grep.
#include "mock_model.hpp"

#include "core/bg_tracker.hpp"
#include "core/file_walk.hpp"
#include "core/glob_pattern.hpp"
#include "core/process_util.hpp"
#include "core/program.hpp"
#include "core/replay.hpp"
#include "core/text_regex.hpp"
#include "security/path_policy.hpp"
#include "security/permissions.hpp"
#include "store/store.hpp"
#include "tools/feedback.hpp"
#include "tools/text_format.hpp"
#include "tools/tools.hpp"

#include <algorithm>
#include <atomic>
#include <csignal>
#include <cstdint>
#include <dirent.h>
#include <fcntl.h>
#include <initializer_list>
#include <string>
#include <string_view>
#include <spawn.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

// A workspace folder with the tools at work in it.
struct FileWorkspace {
    std::string dir;
    proteus::PermissionEngine perms;
    proteus::ReadLedger ledger;
    proteus::ToolRuntime rt;

    explicit FileWorkspace(const char* name) : dir(make_temp_dir(name)) {
        perms.load_defaults(dir);
        perms.set_yolo(true);
        rt.workspace_dir = dir;
        rt.permissions = &perms;
        rt.read_ledger = &ledger;
    }

    std::string path(const std::string& rel) const { return dir + "/" + rel; }
    std::string get(const std::string& rel) const { return read_file_str(path(rel)); }
    void put(const std::string& rel, const std::string& content) const {
        (void)proteus::ensure_parent_dirs(path(rel));
        write_file_str(path(rel), content);
    }

    // The arguments are texts. "more" is JSON for the others, such as "limit":5.
    proteus::ToolExecutionResult run(
        const char* tool, std::initializer_list<std::pair<const char*, std::string>> args,
        const std::string& more = "") {
        std::string json = more;
        for (const auto& [name, value] : args) {
            if (!json.empty()) json += ",";
            json += json_quote(name) + ":" + json_quote(value);
        }
        return proteus::execute_builtin_tool(rt, tool, "{" + json + "}");
    }
};

std::vector<std::string> names_in(const std::string& dir) {
    std::vector<std::string> names;
    if (DIR* d = opendir(dir.c_str())) {
        while (struct dirent* ent = readdir(d)) names.push_back(ent->d_name);
        closedir(d);
    }
    std::sort(names.begin(), names.end());
    return names;
}

bool is_symlink(const std::string& path) {
    struct stat st {};
    return lstat(path.c_str(), &st) == 0 && S_ISLNK(st.st_mode);
}

// Makes `link` a junction, a folder on Windows that is really another one. Everybody may do that.
bool make_junction(const FileWorkspace& ws, const std::string& target, const std::string& link) {
    proteus::ProgramStart start;
    start.argv = {"cmd.exe", "/c", "mklink", "/J", link, target};
    start.cwd = ws.dir;
    const auto end = proteus::run_program(std::move(start), 60000, [](std::string_view) {});
    return end.ok() && end.value->exit_code == 0;
}

int permission_bits(const std::string& path) {
    struct stat st {};
    return stat(path.c_str(), &st) == 0 ? static_cast<int>(st.st_mode & 07777) : -1;
}

// While this exists, writing past "bytes" in any file fails, as on a disk that is full.
class FullDisk {
public:
    explicit FullDisk(size_t bytes) {
        old_handler_ = std::signal(SIGXFSZ, SIG_IGN);
        getrlimit(RLIMIT_FSIZE, &old_);
        struct rlimit now = old_;
        now.rlim_cur = bytes;
        setrlimit(RLIMIT_FSIZE, &now);
    }
    ~FullDisk() {
        setrlimit(RLIMIT_FSIZE, &old_);
        std::signal(SIGXFSZ, old_handler_);
    }

private:
    struct rlimit old_ {};
    void (*old_handler_)(int) = SIG_DFL;
};

// --- Writing ---

TEST(edit_and_write_change_the_file_behind_a_symlink) {
    FileWorkspace ws("proteus_links");
    ws.put("shared/real.cfg", "mode = 1\nkeep\n");
    if (!make_symlink("shared/real.cfg", ws.path("link.cfg"))) return;
    EXPECT_TRUE(make_symlink(ws.path("link.cfg"), ws.path("shared/second.cfg")));
    EXPECT_EQ(chmod(ws.path("shared/real.cfg").c_str(), 0640), 0);

    auto e = ws.run("edit", {{"path", "link.cfg"}, {"target", "mode = 1"}, {"replacement", "mode = 2"}});
    CHECK_CASE(!e.is_error, "edit through a link: " + e.output);
    CHECK_CASE(ws.get("shared/real.cfg") == "mode = 2\nkeep\n", "edit: the real file has the change");
    CHECK_CASE(is_symlink(ws.path("link.cfg")), "edit: the link is still a link");

    (void)ws.run("read", {{"path", "shared/second.cfg"}});
    auto w = ws.run("write", {{"path", "shared/second.cfg"}, {"content", "mode = 3\n"}});
    CHECK_CASE(!w.is_error, "write through two links: " + w.output);
    CHECK_CASE(ws.get("shared/real.cfg") == "mode = 3\n", "write: the real file has the new content");
    CHECK_CASE(is_symlink(ws.path("shared/second.cfg")) && is_symlink(ws.path("link.cfg")),
               "write: both links are still links");
    CHECK_CASE(permission_bits(ws.path("shared/real.cfg")) == 0640, "the permissions stay as they were");

    // The file has now been read under several names. No change of it came from outside.
    (void)ws.run("read", {{"path", "link.cfg"}});
    (void)ws.run("read", {{"path", "shared/real.cfg"}});
    (void)ws.run("edit", {{"path", "link.cfg"}, {"target", "mode = 3"}, {"replacement", "mode = 30"}});
    (void)ws.run("edit", {{"path", "shared/real.cfg"}, {"target", "mode = 30"}, {"replacement", "mode = 3"}});
    CHECK_CASE(ws.ledger.detect_stale_reads().empty(), "own changes don't count as changes from outside");

    EXPECT_TRUE(make_symlink("shared/new.cfg", ws.path("ahead.cfg")));
    auto n = ws.run("write", {{"path", "ahead.cfg"}, {"content", "fresh\n"}});
    CHECK_CASE(!n.is_error, "write through a link to a file that doesn't exist yet: " + n.output);
    CHECK_CASE(ws.get("shared/new.cfg") == "fresh\n" && is_symlink(ws.path("ahead.cfg")),
               "the file behind the link is created");

    EXPECT_TRUE(make_symlink("ring_b", ws.path("ring_a")));
    EXPECT_TRUE(make_symlink("ring_a", ws.path("ring_b")));
    auto ring = ws.run("write", {{"path", "ring_a"}, {"content", "x"}});
    CHECK_CASE(ring.is_error && is_symlink(ws.path("ring_a")), "links that lead in a circle are an error");

    proteus::DryRunOverlay staged;
    ws.rt.dry_run_overlay = &staged;
    auto d = ws.run("edit", {{"path", "link.cfg"}, {"target", "mode = 3"}, {"replacement", "mode = 4"}});
    CHECK_CASE(!d.is_error, "edit in a dry run: " + d.output);
    auto applied = staged.apply_to_disk(&ws.ledger);
    CHECK_CASE(applied.ok(), "a dry run is applied through a link");
    CHECK_CASE(ws.get("shared/real.cfg") == "mode = 4\n" && is_symlink(ws.path("link.cfg")),
               "dry run: the real file has the change and the link is still a link");
}

// Where ".." in a link leads depends on the system. Windows counts it from the target of a symbolic link
// to a folder, but from the place of a junction.
TEST(edit_and_write_follow_links_as_the_system_does) {
    FileWorkspace ws("proteus_link_up");
    ws.put("real/sub/b.txt", "");
    if (symlink("../a.txt", ws.path("real/sub/up.txt").c_str()) != 0 ||
        symlink(ws.path("real/sub").c_str(), ws.path("linked").c_str()) != 0) {
        EXPECT_TRUE(skip_on_windows("needs the right to create symbolic links"));
        return;
    }
    std::vector<std::string> folders = {"real/sub", "linked"};
    if (proteus::process_is_windows_host()) {
        EXPECT_TRUE(make_junction(ws, "real\\sub", "joined"));
        folders.push_back("joined");
    }
    for (const std::string& folder : folders) {
        const std::string link = folder + "/up.txt";
        ws.put("a.txt", "upper = 1\n");
        ws.put("real/a.txt", "lower = 1\n");
        const std::string found = ws.get(link);
        EXPECT_TRUE(found == "upper = 1\n" || found == "lower = 1\n");
        const bool upper = found == "upper = 1\n";
        const std::string behind = upper ? "a.txt" : "real/a.txt";
        const std::string other = upper ? "real/a.txt" : "a.txt";

        const auto e = ws.run("edit", {{"path", link}, {"target", "= 1"}, {"replacement", "= 2"}});
        CHECK_CASE(!e.is_error && ws.get(link) == (upper ? "upper = 2\n" : "lower = 2\n"), link + " shows the change: " + e.output);
        CHECK_CASE(ws.get(other) == (upper ? "lower = 1\n" : "upper = 1\n"), link + ": the other file is as it was: " + ws.get(other));
        const std::string approved = proteus::real_path(ws.path(link)).path;
        CHECK_CASE(proteus::same_path(approved, proteus::real_path(ws.path(behind)).path),
                   link + ": an approval is for the file that is changed: " + approved);

        EXPECT_TRUE(unlink(ws.path("a.txt").c_str()) == 0 && unlink(ws.path("real/a.txt").c_str()) == 0);
        const auto w = ws.run("write", {{"path", link}, {"content", "new\n"}});
        const bool nothing = !file_exists(ws.path("a.txt")) && !file_exists(ws.path("real/a.txt"));
        CHECK_CASE(w.is_error ? nothing : ws.get(link) == "new\n", link + " leads to a new file, or there is an error: " + w.output);
    }
}

TEST(a_file_that_cannot_be_written_completely_stays_as_it_was) {
    if (skip_on_windows("needs a limit for the size of files")) return;
    FileWorkspace ws("proteus_full");
    std::string text;
    for (int i = 0; i < 1000; ++i) text += "line " + std::to_string(10000 + i) + " original content\n";
    const std::string more(5000, 'N');
    const std::string all_new(60000, 'n');
    ws.put("doc.txt", text);
    ws.put("closed/doc.txt", text);
    (void)ws.run("read", {{"path", "doc.txt"}}, "\"limit\":2000");
    const auto names = names_in(ws.dir);

    // Full before the end of the old content, and full right after it.
    for (size_t room : {text.size() / 2, text.size() + 100}) {
        const std::string when = " with room for " + std::to_string(room) + " bytes";
        proteus::ToolExecutionResult e, w, n;
        proteus::Status applied;
        proteus::DryRunOverlay staged;
        ws.rt.dry_run_overlay = &staged;
        (void)ws.run("edit", {{"path", "doc.txt"}, {"target", "line 10005"}, {"replacement", more}});
        ws.rt.dry_run_overlay = nullptr;
        {
            FullDisk full(room);
            e = ws.run("edit", {{"path", "doc.txt"}, {"target", "line 10005"}, {"replacement", more}});
            w = ws.run("write", {{"path", "doc.txt"}, {"content", all_new}});
            n = ws.run("write", {{"path", "new.txt"}, {"content", all_new}});
            applied = staged.apply_to_disk(&ws.ledger);
        }
        CHECK_CASE(e.is_error, "edit reports the error" + when);
        CHECK_CASE(w.is_error, "write reports the error" + when);
        CHECK_CASE(n.is_error, "write reports the error for a new file" + when);
        CHECK_CASE(!applied.ok(), "applying a dry run reports the error" + when);
        CHECK_CASE(ws.get("doc.txt") == text, "the file is as it was" + when);
        CHECK_CASE(names_in(ws.dir) == names, "nothing is left behind" + when);
    }

    // In a folder where nothing can be created, the file itself is changed. Root can write everywhere.
    if (geteuid() == 0) return;
    EXPECT_EQ(chmod(ws.path("closed").c_str(), 0555), 0);
    auto e = ws.run("edit", {{"path", "closed/doc.txt"}, {"target", "line 10005"}, {"replacement", "LINE 10005"}});
    std::string changed = text;
    changed.replace(changed.find("line 10005"), 10, "LINE 10005");
    CHECK_CASE(!e.is_error, "edit in a closed folder: " + e.output);
    CHECK_CASE(ws.get("closed/doc.txt") == changed, "the file in the closed folder has the change");
    auto shorter = ws.run("edit", {{"path", "closed/doc.txt"}, {"target", "LINE 10005 original content\n"}, {"replacement", ""}});
    changed.erase(changed.find("LINE 10005"), 28);
    CHECK_CASE(!shorter.is_error && ws.get("closed/doc.txt") == changed, "the file can also get shorter");
    for (size_t room : {changed.size() / 2, changed.size() + 100}) {
        proteus::ToolExecutionResult longer;
        {
            FullDisk full(room);
            longer = ws.run("edit", {{"path", "closed/doc.txt"}, {"target", "line 10007"}, {"replacement", more}});
        }
        CHECK_CASE(longer.is_error, "edit in a closed folder reports the error");
        CHECK_CASE(ws.get("closed/doc.txt") == changed, "the file in the closed folder is as it was");
    }
    EXPECT_EQ(chmod(ws.path("closed").c_str(), 0755), 0);
}

TEST(an_edited_file_keeps_its_name) {
    FileWorkspace ws("proteus_name");
    ws.put("Case.txt", "one\n");
    // Windows and macOS find the file under both names.
    const bool same_file = file_exists(ws.path("case.txt"));
    auto e = ws.run("edit", {{"path", "case.txt"}, {"target", "one"}, {"replacement", "two"}});
    CHECK_CASE(e.is_error == !same_file, "edit: " + e.output);
    CHECK_CASE(ws.get("Case.txt") == (same_file ? "two\n" : "one\n"), "content after the edit");
    const auto names = names_in(ws.dir);
    CHECK_CASE(std::count(names.begin(), names.end(), "Case.txt") == 1, "the file is still called Case.txt");
}

TEST(the_ledger_counts_only_what_the_model_has_seen) {
    FileWorkspace ws("proteus_ledger");
    const std::string text = "alpha\nbeta\ngamma\ndelta\n";
    auto edit = [&](const char* name) {
        auto e = ws.run("edit", {{"path", name}, {"target", "beta"}, {"replacement", "BETA"}});
        CHECK_CASE(!e.is_error, std::string("edit of ") + name + ": " + e.output);
    };
    auto shown = [&](const char* name, const std::string& more = "") {
        return ws.run("read", {{"path", name}}, more).output;
    };
    auto may_overwrite = [&](const char* name) {
        return !ws.run("write", {{"path", name}, {"content", "new\n"}}).is_error;
    };
    for (const char* name : {"never_a", "never_b", "partly_a", "partly_b", "fully_a", "fully_b", "outside", "dry"}) {
        ws.put(name, text);
    }

    edit("never_a");
    CHECK_CASE(shown("never_a").find("4: delta") != std::string::npos, "a file that was never read is shown");
    edit("never_b");
    CHECK_CASE(!may_overwrite("never_b"), "a file that was never read can't be overwritten");

    (void)shown("partly_a", "\"limit\":2");
    edit("partly_a");
    CHECK_CASE(shown("partly_a", "\"offset\":3").find("4: delta") != std::string::npos,
               "lines that were never read are shown");
    (void)shown("partly_b", "\"limit\":2");
    edit("partly_b");
    CHECK_CASE(!may_overwrite("partly_b"), "a file that was read in part can't be overwritten");

    (void)shown("fully_a");
    edit("fully_a");
    CHECK_CASE(shown("fully_a").find("2: BETA") != std::string::npos, "an edited file is shown as it is now");
    (void)shown("fully_b");
    edit("fully_b");
    CHECK_CASE(may_overwrite("fully_b"), "a file that was read before the edit can be overwritten");

    (void)shown("outside");
    ws.put("outside", text + "from another program\n");
    edit("outside");
    CHECK_CASE(!may_overwrite("outside"), "a file that another program changed can't be overwritten");

    CHECK_CASE(may_overwrite("made_here") && may_overwrite("made_here"),
               "a file that the model wrote can be overwritten");

    proteus::DryRunOverlay staged;
    ws.rt.dry_run_overlay = &staged;
    edit("dry");
    (void)ws.run("write", {{"path", "dry_new"}, {"content", text}});
    CHECK_CASE(staged.apply_to_disk(&ws.ledger).ok(), "the dry run is applied");
    ws.rt.dry_run_overlay = nullptr;
    CHECK_CASE(!may_overwrite("dry"), "a dry run doesn't count as reading either");
    CHECK_CASE(may_overwrite("dry_new"), "a file that a dry run created can be overwritten");
}

// --- Line endings ---

TEST(edit_changes_only_the_edited_lines) {
    FileWorkspace ws("proteus_endings");
    std::string many;
    for (int i = 1; i <= 200; ++i) many += "line " + std::to_string(i) + (i == 7 ? "\r\n" : "\n");
    std::string many_after = many;
    many_after.replace(many_after.find("line 100\n"), 8, "LINE 100");

    struct Case {
        const char* what;
        std::string before, target, replacement, after;
        bool all = false;
    };
    const std::vector<Case> cases = {
        {"one CRLF among 200 lines", many, "line 100\n", "LINE 100\n", many_after},
        {"new line, mostly CRLF", "a\r\nb\nc\r\nd\r\n", "c", "C\nC2", "a\r\nb\nC\r\nC2\r\nd\r\n"},
        {"new line, mostly LF", "a\nb\r\nc\nd\n", "b", "b\nb2", "a\nb\r\nb2\nc\nd\n"},
        {"unchanged lines inside the edit", "a\r\nb\nc\r\nd\ne\n", "a\nb\nc", "a\nB\nc", "a\r\nB\nc\r\nd\ne\n"},
        {"lines removed", "a\r\nb\nc\r\nd\n", "b\nc\n", "", "a\r\nd\n"},
        {"line joined with the next", "a\r\nb\nc\r\n", "b\n", "b ", "a\r\nb c\r\n"},
        {"target starts with a line break", "a\r\nb\r\nc\n", "\nb", "\nX", "a\r\nX\r\nc\n"},
        {"every occurrence", "x\r\nx\nx\r\n", "x", "y", "y\r\ny\ny\r\n", true},
        {"twice in one line", "x x\r\ny\nz\n", "x", "w", "w w\r\ny\nz\n", true},
        {"no line break at the end", "a\r\nb\r\nc", "c", "c\nd", "a\r\nb\r\nc\r\nd"},
        {"all CRLF", "a\r\nb\r\n", "a\nb", "a\nnew\nb", "a\r\nnew\r\nb\r\n"},
        {"all LF", "a\nb\n", "a\r\nb", "a\r\nnew\r\nb", "a\nnew\nb\n"},
        {"a lone CR is text", "a\rb\nc\r\nd\n", "d", "D", "a\rb\nc\r\nD\n"},
        {"byte order mark", "\xEF\xBB\xBFusing A;\r\nx\r\n", "using A;", "using B;\nusing C;",
         "\xEF\xBB\xBFusing B;\r\nusing C;\r\nx\r\n"},
        {"byte order mark in the target", "\xEF\xBB\xBFusing A;\nx\n", "\xEF\xBB\xBFusing A;", "using B;",
         "\xEF\xBB\xBFusing B;\nx\n"},
    };
    for (const auto& c : cases) {
        ws.put("f.txt", c.before);
        auto r = ws.run("edit", {{"path", "f.txt"}, {"target", c.target}, {"replacement", c.replacement}},
                        c.all ? "\"replace_all\":true" : "");
        CHECK_CASE(!r.is_error, std::string(c.what) + ": " + r.output);
        CHECK_CASE(ws.get("f.txt") == c.after,
                   std::string(c.what) + ": got " + json_quote(ws.get("f.txt").substr(0, 200)));
    }

    // Several edits at once, two of them in the same line.
    ws.put("f.txt", "a = 1, b = 2\r\nkeep\nc = 3\r\nend\n");
    auto batch = ws.run("edit", {{"path", "f.txt"}},
                        R"("edits":[{"target":"c = 3","replacement":"c = 30\nd = 40"},)"
                        R"({"target":"b = 2","replacement":"b = 20"},{"target":"a = 1","replacement":"a = 10"}])");
    CHECK_CASE(!batch.is_error, batch.output);
    CHECK_CASE(ws.get("f.txt") == "a = 10, b = 20\r\nkeep\nc = 30\r\nd = 40\r\nend\n",
               "several edits: got " + json_quote(ws.get("f.txt")));

    // A dry run stages the same bytes.
    proteus::DryRunOverlay staged;
    ws.rt.dry_run_overlay = &staged;
    (void)ws.run("edit", {{"path", "f.txt"}, {"target", "keep"}, {"replacement", "KEEP"}});
    const auto virtual_file = staged.get_virtual_file(ws.path("f.txt"));
    CHECK_CASE(virtual_file && virtual_file->find("b = 20\r\nKEEP\nc = 30") != std::string::npos,
               "a dry run keeps the line endings");
}

TEST(random_edits_leave_the_other_lines_alone) {
    uint32_t seed = 12345;
    auto random = [&](size_t below) {
        seed = seed * 1103515245 + 12345;
        return static_cast<size_t>(seed >> 16) % below;
    };
    auto random_text = [&](size_t max_length) {
        std::string s;
        for (size_t n = random(max_length + 1); n > 0; --n) s += "ab\n\n"[random(4)];
        return s;
    };
    for (int round = 0; round < 20000; ++round) {
        std::string file;
        for (char c : random_text(14)) file += c != '\n' ? std::string(1, c) : random(2) ? "\r\n" : "\n";
        const proteus::EditableText editable(file);
        const std::string& text = editable.text();

        std::vector<proteus::TextEdit> edits;
        std::string expected;  // the new text, with \n only
        size_t pos = 0;
        while (pos < text.size() && edits.size() < 3) {
            const size_t start = pos + random(text.size() - pos);
            const size_t end = start + 1 + random(text.size() - start);
            edits.push_back({start, end, random_text(4)});
            expected += text.substr(pos, start - pos) + edits.back().replacement;
            pos = end;
        }
        expected += text.substr(pos);
        const std::string result = editable.apply(edits);

        bool good = proteus::EditableText(result).text() == expected;
        if (!edits.empty()) {
            // Whole lines before the first edit and after the last one are the same bytes as before.
            const size_t lines_before = std::count(text.begin(), text.begin() + edits.front().start, '\n');
            const size_t lines_after = std::count(text.begin() + edits.back().end, text.end(), '\n');
            size_t head = 0;
            for (size_t i = 0; i < lines_before; ++i) head = file.find('\n', head) + 1;
            size_t tail = file.size();
            if (lines_after > 0) {
                size_t breaks = std::count(file.begin(), file.end(), '\n') - lines_after + 1;
                for (tail = 0; breaks > 0; --breaks) tail = file.find('\n', tail) + 1;
            }
            good = good && result.starts_with(file.substr(0, head)) && result.ends_with(file.substr(tail));
        } else {
            good = good && result == file;
        }
        if (!good) {
            CHECK_CASE(false, "round " + std::to_string(round) + ": " + json_quote(file) + " became " +
                                  json_quote(result) + ", expected " + json_quote(expected));
            return;
        }
    }
}

TEST(write_keeps_line_endings_and_byte_order_mark) {
    FileWorkspace ws("proteus_format");
    struct Case {
        const char* what;
        std::string before, content, after;
        bool told;  // the answer says what was kept
    };
    const std::vector<Case> cases = {
        {"CRLF", "a\r\nb\r\n", "a\nB\nc\n", "a\r\nB\r\nc\r\n", true},
        {"LF", "a\nb\n", "a\nB\n", "a\nB\n", false},
        {"byte order mark", "\xEF\xBB\xBF" "a\n", "b\n", "\xEF\xBB\xBF" "b\n", true},
        {"CRLF and byte order mark", "\xEF\xBB\xBF" "a\r\n", "b\nc\n", "\xEF\xBB\xBF" "b\r\nc\r\n", true},
        {"byte order mark in the new content", "\xEF\xBB\xBF" "a\n", "\xEF\xBB\xBF" "b\n", "\xEF\xBB\xBF" "b\n", false},
        {"mixed", "a\r\nb\nc\nd\r\ne\n", "a\nb\nnew\nd\ne\n", "a\r\nb\nnew\nd\r\ne\n", true},
        {"content with its own CRLF", "a\nb\n", "a\r\nb\r\n", "a\r\nb\r\n", false},
        {"one line without a break", "a", "a\nb\n", "a\nb\n", false},
    };
    for (const auto& c : cases) {
        ws.put("f.txt", c.before);
        (void)ws.run("read", {{"path", "f.txt"}});
        auto w = ws.run("write", {{"path", "f.txt"}, {"content", c.content}});
        CHECK_CASE(!w.is_error, std::string(c.what) + ": " + w.output);
        CHECK_CASE(ws.get("f.txt") == c.after,
                   std::string(c.what) + ": got " + json_quote(ws.get("f.txt")));
        CHECK_CASE((w.output.find("kept") != std::string::npos) == c.told,
                   std::string(c.what) + ": the answer is " + w.output);
        // The ledger knows what is really in the file.
        CHECK_CASE(ws.ledger.detect_stale_read_deltas().empty(), std::string(c.what) + ": not a change from outside");
    }

    auto fresh = ws.run("write", {{"path", "fresh.txt"}, {"content", "a\nb\n"}});
    CHECK_CASE(!fresh.is_error && ws.get("fresh.txt") == "a\nb\n", "a new file is written as given");
}

// --- Searching ---

bool has(const std::string& text, std::string_view part) { return text.find(part) != std::string::npos; }

TEST(searches_say_what_they_left_out) {
    FileWorkspace ws("proteus_left_out");
    ws.put(".gitignore", "*.log\n");
    ws.put("src/a.txt", "needle one\n");
    ws.put("src/b.txt", "nothing here\n");
    ws.put("out.log", "needle\n");
    ws.put("node_modules/x/index.js", "needle\n");
    ws.put("node_modules/y/index.js", "needle\n");
    ws.put("dist/bundle.js", "needle\n");
    ws.put("data.bin", std::string("needle\0\0\0", 9));
    ws.put("big.txt", std::string(5 * 1024 * 1024, 'x') + "\nneedle\n");

    for (const char* pattern : {"needle", "no such text"}) {
        const auto g = ws.run("grep", {{"pattern", pattern}});
        const std::string what = std::string("grep ") + pattern + ": " + g.output;
        CHECK_CASE(!g.is_error, what);
        CHECK_CASE(has(g.output, "src/a.txt:1: needle one") == (pattern[2] == 'e'), what);
        CHECK_CASE(has(g.output, "2 ignored folders (dist, node_modules)"), what);
        CHECK_CASE(has(g.output, "1 ignored file"), what);
        CHECK_CASE(has(g.output, "1 file over 4 MiB (big.txt)"), what);
        CHECK_CASE(has(g.output, "1 binary file"), what);
    }
    const auto none = ws.run("grep", {{"pattern", "no such text"}});
    CHECK_CASE(has(none.output, "no matches in 3 files"), "says how many files were searched: " + none.output);
    const auto one = ws.run("grep", {{"pattern", "nothing"}, {"path", "src"}});
    CHECK_CASE(one.output == "src/b.txt:1: nothing here\n", "nothing left out, nothing to say: " + one.output);
    const auto filtered = ws.run("grep", {{"pattern", "needle"}, {"glob", "*.zzz"}});
    CHECK_CASE(has(filtered.output, "no file matches") && has(filtered.output, "*.zzz"),
               "a filter that fits no file: " + filtered.output);

    const auto l = ws.run("glob", {{"pattern", "**/*"}});
    CHECK_CASE(has(l.output, "src/a.txt\n") && has(l.output, "data.bin\n") && has(l.output, "big.txt\n"),
               "glob lists the files: " + l.output);
    CHECK_CASE(has(l.output, "2 ignored folders (dist, node_modules)") && has(l.output, "1 ignored file"),
               "glob says what it left out: " + l.output);
    const auto no_file = ws.run("glob", {{"pattern", "**/*.zzz"}});
    CHECK_CASE(has(no_file.output, "no matching files") && has(no_file.output, "2 ignored folders"),
               "glob without a match says it too: " + no_file.output);

    if (proteus::process_is_windows_host()) {
        EXPECT_TRUE(make_junction(ws, "src", "joined"));
        const auto g = ws.run("grep", {{"pattern", "needle"}});
        CHECK_CASE(!has(g.output, "joined/") && has(g.output, "1 symbolic link"), "a junction counts as a link: " + g.output);
    }
    if (make_symlink("src/a.txt", ws.path("link.txt")) && make_symlink("src", ws.path("linked"))) {
        const auto g = ws.run("grep", {{"pattern", "needle"}});
        CHECK_CASE(has(g.output, "2 symbolic links"), "grep says that it didn't follow links: " + g.output);
        const auto f = ws.run("glob", {{"pattern", "*.txt"}});
        CHECK_CASE(has(f.output, "link.txt\n") && has(f.output, "1 symbolic link"),
                   "glob lists a link to a file, but doesn't enter one to a folder: " + f.output);
    }
}

TEST(glob_patterns) {
    struct Case { const char* pattern; const char* path; bool matches; };
    for (const Case& c : std::initializer_list<Case>{
             {"*.ts", "a.ts", true}, {"*.ts", ".ts", true}, {"*.ts", "src/a.ts", false}, {"*.ts", "a.tsx", false},
             {"**/*.ts", "a.ts", true}, {"**/*.ts", "src/deep/a.ts", true}, {"src/**/*.ts", "src/a.ts", true},
             {"src/**/*.ts", "src/x/y/a.ts", true}, {"src/**/*.ts", "lib/src/a.ts", false},
             {"a/**/b", "a/b", true}, {"a/**/b", "a/x/y/b", true}, {"a/**/b", "ab", false}, {"a/**/b", "a/xb", false},
             {"**", "a/b/c", true}, {"src/**", "src/a/b", true}, {"src/**", "src", false}, {"src/**", "srcs/a", false},
             {"**/test/**", "a/test/b/c", true}, {"**/test/**", "test/c", true}, {"**/test/**", "a/latest/c", false},
             {"src/**.ts", "src/a/b.ts", true}, {"**.ts", "a/b.ts", true},
             {"./src/*.ts", "src/a.ts", true}, {"src/", "src/a/b.ts", true}, {"src/", "src2/a.ts", false},
             {"a?c", "abc", true}, {"a?c", "a/c", false}, {"a?c", "ac", false}, {"a?c", "a\xC3\xA9" "c", true},
             {"caf\xC3\xA9*", "caf\xC3\xA9s.txt", true}, {"", "a", false},
             // sets
             {"*.[tj]s", "a.js", true}, {"*.[tj]s", "a.cs", false}, {"[a-c]1", "b1", true}, {"[a-c]1", "d1", false},
             {"[!a-c]1", "d1", true}, {"[!a-c]1", "b1", false}, {"[^a]1", "b1", true}, {"[^a]1", "a1", false},
             {"a[!b]c", "a/c", false}, {"[]a]", "]", true}, {"[a-]", "-", true}, {"[ab", "[ab", true},
             {"[\xC3\xA0-\xC3\xBC]", "\xC3\xA9", true}, {"[\xC3\xA0-\xC3\xBC]", "e", false},
             // folders with names like these are common in web projects
             {"app/[slug]/page.tsx", "app/[slug]/page.tsx", true}, {"app/[slug]/page.tsx", "app/s/page.tsx", true},
             {"app/[[...slug]]/*.tsx", "app/[[...slug]]/page.tsx", true}, {"app/(shop)/*", "app/(shop)/a.ts", true},
             // alternatives
             {"**/*.{ts,tsx}", "src/a.tsx", true}, {"**/*.{ts,tsx}", "src/a.js", false},
             {"{src,test}/**/*.cpp", "test/x/a.cpp", true}, {"{a,b{c,d}}.txt", "bd.txt", true},
             {"{a,b{c,d}}.txt", "b.txt", false}, {"file{,s}.txt", "file.txt", true}, {"file{,s}.txt", "files.txt", true},
             {"*.{py}", "a.py", true}, {"{x}", "{x}", true}, {"a{b", "a{b", true}, {"a}b", "a}b", true},
             {"\\{a,b\\}", "{a,b}", true}, {"\\{a,b\\}", "a", false}, {"\\*", "*", true}, {"\\*", "a", false},
         }) {
        const proteus::GlobPattern pattern(c.pattern, proteus::GlobStyle::Search);
        CHECK_CASE(pattern.valid() && pattern.matches(c.path) == c.matches,
                   std::string(c.pattern) + (c.matches ? " matches " : " doesn't match ") + c.path);
    }

    using proteus::GlobPattern;
    using proteus::GlobStyle;
    CHECK_CASE(!GlobPattern("{a,b}", GlobStyle::Git).matches("a"), "git has no alternatives");
    CHECK_CASE(!GlobPattern("[id]", GlobStyle::Git).matches("[id]"), "a set in git is only a set");

    std::string many;
    for (int i = 0; i < 40; ++i) many += "{a,b}";
    CHECK_CASE(!GlobPattern(many, GlobStyle::Search).valid(), "too many alternatives");
    std::string stars;
    for (int i = 0; i < 40; ++i) stars += "*a";
    const std::string long_name(4000, 'a');
    CHECK_CASE(!GlobPattern("**/" + stars + "b", GlobStyle::Search).matches(long_name), "many stars are no problem");

    // Through the tools.
    FileWorkspace ws("proteus_globs");
    ws.put("top.ts", "needle\n");
    ws.put("src/a.ts", "needle\n");
    ws.put("src/b.tsx", "needle\n");
    ws.put("src/a.test.ts", "needle\n");
    ws.put("src/c.js", "needle\n");
    auto glob = [&](const std::string& pattern, const std::string& path = "") {
        return ws.run("glob", {{"pattern", pattern}, {"path", path}});
    };
    CHECK_CASE(glob("**/*.{ts,tsx}").output == "src/a.test.ts\nsrc/a.ts\nsrc/b.tsx\ntop.ts\n", "glob with alternatives");
    CHECK_CASE(glob(ws.path("src/*.js")).output == "src/c.js\n", "glob with an absolute pattern");
    const bool ignores_case = file_exists(ws.path("TOP.TS"));
    CHECK_CASE(has(glob("[T]OP.*").output, "top.ts\n") == ignores_case, "glob minds case like the file system does");
    CHECK_CASE(has(ws.run("grep", {{"pattern", "needle"}, {"glob", "TOP.*"}}).output, "top.ts:1") == ignores_case,
               "the filter of grep minds case like the file system does");
    CHECK_CASE(glob(ws.path("src/*.js"), "src").output == "src/c.js\n", "glob with an absolute pattern and a path");
    std::string native = proteus::plain_path(ws.path("src/*.js"));  // on Windows, C:\...
    if (proteus::shell_host_is_windows()) std::replace(native.begin(), native.end(), '/', '\\');
    CHECK_CASE(glob(native).output == "src/c.js\n", "glob with " + native + ": " + glob(native).output);
    for (const std::string& out : {std::string("../*.ts"), std::string("src/../../*.ts"), std::string("/elsewhere/*.ts")}) {
        CHECK_CASE(glob(out).is_error && has(glob(out).output, "'path'"), "a pattern can't lead out of the folder: " + out);
    }
    CHECK_CASE(has(glob("*.js").output, "**/*.js"), "glob tells how to find files further down: " + glob("*.js").output);
    CHECK_CASE(has(glob("*.ts").output, "top.ts\n") && has(glob("*.ts").output, "**/*.ts"),
               "glob tells that there are more files further down: " + glob("*.ts").output);
    CHECK_CASE(!has(glob("**/*.ts").output, "("), "glob tells nothing if it found everything: " + glob("**/*.ts").output);
    CHECK_CASE(glob(many).is_error && glob(std::string(100000, '{') + std::string(100000, '}')).is_error,
               "glob with too many alternatives");
    ws.put("lib/deep/d.py", "");
    for (const auto& [pattern, better] : std::initializer_list<std::pair<const char*, const char*>>{
             {"lib/*.py", " lib/**/*.py)"}, {"lib/*", " lib/**/*)"}, {"lib", " lib/** "}, {"**/deep", " **/deep/** "}}) {
        const std::string answer = glob(pattern).output;
        CHECK_CASE(has(answer, "no matching files") && has(answer, better), std::string("glob tells what finds more than ") + pattern + ": " + answer);
    }

    auto grep = [&](const std::string& filter, const std::string& path = "") {
        return ws.run("grep", {{"pattern", "needle"}, {"glob", filter}, {"path", path}}).output;
    };
    CHECK_CASE(grep("*.{js,tsx}") == "src/b.tsx:1: needle\nsrc/c.js:1: needle\n", "grep filter: file names");
    CHECK_CASE(grep("src/*.js") == "src/c.js:1: needle\n", "grep filter: a path");
    CHECK_CASE(grep("src/*.js", "src") == "src/c.js:1: needle\n", "grep filter: a path from the workspace");
    CHECK_CASE(grep(ws.path("src/*.js")) == "src/c.js:1: needle\n", "grep filter: an absolute path");
    CHECK_CASE(grep(native) == "src/c.js:1: needle\n", "grep filter: " + native);
    CHECK_CASE(!has(grep("!*.test.ts"), "test") && has(grep("!*.test.ts"), "src/a.ts:1"), "grep filter: all others");
}

// --- The file walker ---

// The files that a walk visits, one per line.
std::string walked(const std::string& folder, const proteus::FileWalkOptions& options = {},
                   proteus::FileWalkReport* report = nullptr) {
    std::string files;
    const auto result = proteus::walk_files(folder, options, [&](const std::string& rel) {
        files += rel + "\n";
        return true;
    });
    if (report) *report = result;
    return files;
}

bool lists(const std::string& files, const std::string& file) {
    return has("\n" + files, "\n" + file + "\n");
}

// Runs git in a folder. Returns false if that didn't work.
bool run_git(const std::string& folder, std::vector<std::string> args) {
    const bool windows = proteus::process_is_windows_host();
    std::string program = windows ? "git.exe" : "git";
    args.insert(args.begin(), {program, "-C", windows ? proteus::to_windows_shell_path(folder) : folder, "-c", "core.longpaths=true"});
    std::vector<char*> argv;
    for (std::string& arg : args) argv.push_back(arg.data());
    argv.push_back(nullptr);
    pid_t pid = 0;
    int status = 0;
    return posix_spawnp(&pid, program.c_str(), nullptr, nullptr, argv.data(), environ) == 0 &&
           waitpid(pid, &status, 0) == pid && proteus::decode_wait_status(status) == 0;
}

TEST(a_walk_leaves_out_what_git_ignores) {
    FileWorkspace ws("proteus_walk");
    ws.put(".git/HEAD", "ref: refs/heads/main\n");
    ws.put(".gitignore",
           "\xEF\xBB\xBF*.log\r\n"  // with a byte order mark, and with Windows line endings
           "# x.txt\n"
           "!keep.log\n"
           "/top.txt\n"
           "docs/*.tmp\n"
           "cache/\n"
           "**/generated\n"
           "a/**/z.txt\n"
           "blank.txt  \n"
           "\\#hash.txt\n"
           "{x,y}.md\n"
           "*.[oa]\n"
           "only/*\n"
           "!only/this.txt\n");
    ws.put("sub/.gitignore", "!again.log\nlocal.txt\n/anchored.txt\n");
    struct Case { const char* path; bool visited; };
    const Case cases[] = {
        {"a.log", false}, {"sub/a.log", false}, {"keep.log", true}, {"sub/deep/keep.log", true}, {"x.txt", true},
        {"top.txt", false}, {"sub/top.txt", true}, {"docs/a.tmp", false}, {"docs/deep/a.tmp", true},
        {"sub/docs/a.tmp", true}, {"cache/a.txt", false}, {"sub/cache/a.txt", false}, {"other/cache", true},
        {"generated/a.txt", false}, {"src/generated/a.txt", false}, {"a/z.txt", false}, {"a/b/c/z.txt", false},
        {"z.txt", true}, {"blank.txt", false}, {"#hash.txt", false}, {"{x,y}.md", false}, {"x.md", true},
        {"lib.o", false}, {"lib.c", true}, {"only/that.txt", false}, {"only/this.txt", true},
        // The rules of a deeper folder come first, and count only there.
        {"sub/again.log", true}, {"sub/deep/again.log", true}, {"again.log", false}, {"sub/local.txt", false},
        {"sub/deep/local.txt", false}, {"local.txt", true}, {"sub/anchored.txt", false}, {"sub/deep/anchored.txt", true},
        // Names of folders that rarely hold sources.
        {"node_modules/pkg/dist/index.js", false}, {"src/build/out.txt", false},
    };
    for (const Case& c : cases) ws.put(c.path, "");
    // Another repository, for which the rules above don't count.
    ws.put("vendor/lib/.git/HEAD", "ref: refs/heads/main\n");
    ws.put("vendor/lib/.gitignore", "*.txt\n");
    ws.put("vendor/lib/a.log", "");
    ws.put("vendor/lib/a.txt", "");
    ws.put("vendor/z.log", "");

    proteus::FileWalkReport report;
    const std::string all = walked(ws.dir, {}, &report);
    const std::string sub = walked(ws.path("sub"));
    for (const Case& c : cases) {
        const std::string path = c.path;
        CHECK_CASE(lists(all, path) == c.visited, path + (c.visited ? " is visited" : " is ignored"));
        if (path.starts_with("sub/")) {
            CHECK_CASE(lists(sub, path.substr(4)) == c.visited, path + ": the same if the walk starts in sub");
        }
    }
    CHECK_CASE(lists(all, "vendor/lib/a.log") && !lists(all, "vendor/lib/a.txt") && !lists(all, "vendor/z.log"),
               "another repository has its own rules: " + all);
    CHECK_CASE(!has(all, ".git/") && lists(all, ".gitignore"), "only .git itself is left out without a word");
    CHECK_CASE(report.ignored_folders["cache"] == 2 && report.ignored_folders["generated"] == 2 &&
                   report.ignored_folders["node_modules"] == 1 && report.ignored_folders["build"] == 1,
               "reports the ignored folders");
    CHECK_CASE(report.ignored_files == 17, "reports the ignored files: " + std::to_string(report.ignored_files));

    CHECK_CASE(walked(ws.path("sub/")) == sub && walked(ws.dir + "//") == all, "a slash at the end changes nothing");

    // Whoever names an ignored folder wants to see what is in it.
    CHECK_CASE(walked(ws.path("cache")) == "a.txt\n", "an ignored folder that is named");
    CHECK_CASE(walked(ws.path("node_modules")) == "pkg/dist/index.js\n", "a folder without sources that is named");
    CHECK_CASE(walked(ws.path("node_modules/pkg")) == "dist/index.js\n", "a folder in it that is named");
    CHECK_CASE(walked(ws.path(".git")) == "HEAD\n", ".git, if it is named");

    // Without a repository, the rules count from the workspace down.
    FileWorkspace plain("proteus_walk_plain");
    plain.put(".gitignore", "*.log\n");
    plain.put("sub/a.log", "");
    plain.put("sub/a.txt", "");
    proteus::FileWalkOptions options;
    options.workspace = plain.dir;
    CHECK_CASE(walked(plain.path("sub"), options) == "a.txt\n", "the rules of the workspace");
    CHECK_CASE(plain.run("glob", {{"pattern", "*"}, {"path", "sub"}}).output == "sub/a.txt\n(not listed: 1 ignored file)\n",
               "glob uses the rules of the workspace, too");

    // A .gitignore that can't be read.
    plain.put("odd/.gitignore", std::string(300 * 1024, '#'));
    plain.put("odd/b.txt", "");
    CHECK_CASE(lists(walked(plain.dir, options, &report), "odd/b.txt") && report.unreadable_rules == 1, "goes on without the rules");
    options.require_rules = true;
    CHECK_CASE(walked(plain.dir, options, &report) == ".gitignore\nsub/a.txt\n" && report.unreadable_rules == 1,
               "leaves out the folder if it has to");
    if (unlink(plain.path("odd/.gitignore").c_str()) == 0 && make_symlink("../.gitignore", plain.path("odd/.gitignore"))) {
        CHECK_CASE(walked(plain.dir, options, &report) == ".gitignore\nsub/a.txt\n" && report.unreadable_rules == 1,
                   "doesn't follow a .gitignore that is a link, like git");
    }
}

TEST(a_walk_shows_what_git_tracks) {
    FileWorkspace ws("proteus_tracked");
    if (!run_git(ws.dir, {"init", "-q"})) {
        CHECK_CASE(skip_on_windows("needs git"), "needs git");
        return;
    }
    ws.put(".gitignore", "out/\n*.gen\n");
    const std::vector<std::string> tracked = {
        "build/tool.py", "build/deep/er/x.py", "src/a.gen", "out/kept.txt", "out/deep/kept.txt", "out-side.txt",
        "long/" + std::string(200, 'n') + "/file.gen",  "long/" + std::string(200, 'n') + "/file2.gen",
    };
    const std::vector<std::string> ignored = {
        "build/x.gen", "build/node_modules/x.js", "out/new.txt", "out/other/new.txt", "src/b.gen", "dist/x.js",
    };
    std::vector<std::string> add = {"add", "-f", "--"};
    for (const std::string& path : tracked) {
        ws.put(path, "");
        add.push_back(path);
    }
    for (const std::string& path : ignored) ws.put(path, "");
    ws.put("build/new.py", "");

    auto check = [&](const std::string& dir, const std::string& what) {
        const std::string files = walked(dir);
        for (const std::string& path : tracked) CHECK_CASE(lists(files, path), what + ": tracked: " + path);
        for (const std::string& path : ignored) CHECK_CASE(!lists(files, path), what + ": not tracked: " + path);
        CHECK_CASE(lists(files, "build/new.py"), what + ": a new file in a folder that git tracks");
    };
    CHECK_CASE(!lists(walked(ws.dir), "build/tool.py") && !lists(walked(ws.dir), "src/a.gen"), "nothing is tracked yet");
    EXPECT_TRUE(run_git(ws.dir, add));
    check(ws.dir, "index version 2");
    CHECK_CASE(walked(ws.path("src")) == "a.gen\n", "tracked files if the walk starts further down");
    EXPECT_TRUE(run_git(ws.dir, {"update-index", "--index-version", "4"}));
    check(ws.dir, "index version 4");

    // In a worktree or a submodule, .git is a file that says where the rest is.
    const std::string index = ws.get(".git/index");
    ws.put("elsewhere/index", index);
    for (const std::string& folder : {std::string("elsewhere"), ws.path("elsewhere"),
                                      proteus::to_windows_shell_path(ws.path("elsewhere"))}) {
        EXPECT_EQ(rename(ws.path(".git").c_str(), ws.path("old_git").c_str()), 0);
        ws.put(".git", "gitdir: " + folder + "\n");
        check(ws.dir, "gitdir: " + folder);
        EXPECT_EQ(unlink(ws.path(".git").c_str()), 0);
        EXPECT_EQ(rename(ws.path("old_git").c_str(), ws.path(".git").c_str()), 0);
    }

    // An index that isn't complete, or something else.
    for (size_t size = 0; size < index.size(); size += 1 + size / 16) {
        ws.put(".git/index", index.substr(0, size));
        CHECK_CASE(!lists(walked(ws.dir), "src/a.gen"), "the first " + std::to_string(size) + " bytes of an index");
    }
    std::string noise = index.substr(0, 12);
    for (int i = 0; i < 5000; ++i) noise += static_cast<char>((i * 7919) >> 3);
    ws.put(".git/index", noise);
    CHECK_CASE(!lists(walked(ws.dir), "src/a.gen"), "an index with nonsense in it");

    // A repository with longer ids.
    if (run_git(ws.dir, {"init", "-q", "--object-format=sha256", "longer"})) {
        ws.put("longer/.gitignore", "*.gen\n");
        ws.put("longer/a.gen", "");
        ws.put("longer/b.gen", "");
        EXPECT_TRUE(run_git(ws.path("longer"), {"add", "-f", "a.gen"}));
        CHECK_CASE(walked(ws.path("longer")) == ".gitignore\na.gen\n", "ids of SHA-256: " + walked(ws.path("longer")));
    }
}

// --- grep ---

TEST(grep_finds_text_in_every_language) {
    FileWorkspace ws("proteus_languages");
    ws.put("a.txt", "Die Straße nach Überlingen\nune école, un café\nsmile 😀 now\nПривет\n");
    ws.put("latin1.txt", "caf\xE9 and needle\n");
    auto grep = [&](const std::string& pattern, const std::string& more = "") {
        return ws.run("grep", {{"pattern", pattern}}, more).output;
    };
    const std::string regex = "\"regex\":true";
    const std::string any_case = "\"ignore_case\":true";
    CHECK_CASE(grep("Straße") == "a.txt:1: Die Straße nach Überlingen\n", "plain text");
    CHECK_CASE(grep("ÉCOLE", any_case) == "a.txt:2: une école, un café\n", "plain text in any case");
    CHECK_CASE(grep("ПРИВЕТ", any_case) == "a.txt:4: Привет\n", "plain text in any case, Cyrillic");
    CHECK_CASE(grep("C.F", any_case) == "(no matches in 2 files)\n", "plain text stays plain: " + grep("C.F", any_case));
    CHECK_CASE(grep("caf[éè]", regex) == "a.txt:2: une école, un café\n", "a set of characters");
    CHECK_CASE(grep("^une? .cole", regex) == "a.txt:2: une école, un café\n", "a dot is one character");
    CHECK_CASE(grep("smile . now", regex) == "a.txt:3: smile 😀 now\n", "also outside of the first 65,536");
    CHECK_CASE(grep("übER.*", regex + "," + any_case) == "a.txt:1: Die Straße nach Überlingen\n", "a regex in any case");
    CHECK_CASE(has(grep("caf. and", regex), "latin1.txt:1: "), "a line that isn't valid UTF-8");
    CHECK_CASE(grep("\\p{Lu}\\p{Ll}+ет", regex) == "a.txt:4: Привет\n", "classes of characters");
}

TEST(grep_understands_regexes) {
    FileWorkspace ws("proteus_regexes");
    struct Case { const char* pattern; const char* text; bool found; };
    for (const Case& c : std::initializer_list<Case>{
             {"^b+$", "bbb", true}, {"^b+$", "abbb", false}, {"a{2}", "baab", true}, {"a{2,}", "bab", false},
             // as in grep
             {"[[:digit:]]+[[:space:]]", "x 12 y", true}, {"^[[:alpha:]_][[:alnum:]_]*$", "a_1", true},
             {"^[[:alpha:]_][[:alnum:]_]*$", "1a", false}, {"^[^[:space:]]+$", "a b", false}, {"^[]a]+$", "a]a", true},
             {"^[^]]+$", "a]", false}, {"\\<word\\>", "a word", true}, {"\\<word\\>", "swords", false},
             // backslashes that aren't needed, and brackets that stand for themselves
             {"\\<div\\>", "<div>", true}, {"\\\"a\\\"\\-\\'b\\' \\#\\:\\@\\_", "\"a\"-'b' #:@_", true}, {"interface{}", "interface{}", true},
             {"f\\(\\) {", "f() {", true}, {"^a[0]]$", "a0]", true}, {"x{,2}", "x{,2}", true}, {"[\\w-.]+@", "a-b.c@", true},
             {"^[\\w-.]+$", "a b", false}, {"^[a-c-]+$", "a-c", true}, {"^[+--]+$", "+,-", true}, {"[[]x[]]", "[x]", true},
             // from other languages
             {"(?i)hello", "HeLLO", true}, {"\\Ahello\\z", "hello", true}, {"\\Ahello\\z", "hello you", false},
             {"(?<=\\$)\\d+", "$15", true}, {"(a|b)\\1", "abba", true}, {"\\u{1F600}|\\x41", "A", true}}) {
        ws.put("a.txt", std::string(c.text) + "\n");
        const auto r = ws.run("grep", {{"pattern", c.pattern}}, "\"regex\":true");
        CHECK_CASE(!r.is_error && has(r.output, "a.txt:1: ") == c.found,
                   std::string(c.pattern) + (c.found ? " matches " : " doesn't match ") + c.text + ": " + r.output);
    }
    for (const char* wrong : {"(", "a\\", "[a", "a**", "\\Qa.b\\E", "\\hx", "[[:letter:]]", "[:alpha:]", "x{3,2}", "(?x)a"}) {
        const auto r = ws.run("grep", {{"pattern", wrong}}, "\"regex\":true");
        CHECK_CASE(r.is_error && has(r.output, "invalid regex"), std::string(wrong) + " is an error: " + r.output);
    }

    // Counters for many repeats in each other.
    std::string repeats = "a";
    for (int i = 0; i < 40; ++i) repeats = "(?:" + repeats + "){1,2}";
    ws.put("a.txt", "bab\n");
    for (int i = 0; i < 20; ++i) {
        CHECK_CASE(has(ws.run("grep", {{"pattern", repeats}}, "\"regex\":true").output, "a.txt:1: bab"), "repeats in repeats");
    }
}

TEST(grep_shows_lines_around_a_match) {
    FileWorkspace ws("proteus_context");
    std::string text;
    for (int i = 1; i <= 20; ++i) {
        const bool match = i == 5 || i == 8 || i == 15 || i == 20;
        text += "line " + std::to_string(i) + (match ? " needle" : "") + "\n";
    }
    ws.put("a.txt", text);
    ws.put("b.txt", "needle\r\nend");
    ws.put("c.txt", "nothing\n");
    auto grep = [&](const std::string& more, const std::string& pattern = "needle") {
        return ws.run("grep", {{"pattern", pattern}}, more).output;
    };
    const std::string around =
        "a.txt-4- line 4\na.txt:5: line 5 needle\na.txt-6- line 6\na.txt-7- line 7\na.txt:8: line 8 needle\na.txt-9- line 9\n"
        "--\na.txt-14- line 14\na.txt:15: line 15 needle\na.txt-16- line 16\n"
        "--\na.txt-19- line 19\na.txt:20: line 20 needle\n"
        "--\nb.txt:1: needle\nb.txt-2- end\n";
    CHECK_CASE(grep("\"context\":1") == around, "one line around: " + grep("\"context\":1"));
    CHECK_CASE(grep("\"context\":1,\"regex\":true", "ne+dle") == around, "the same with a regex");
    CHECK_CASE(grep("\"context\":1,\"ignore_case\":true", "NEEDLE") == around, "the same in any case");
    CHECK_CASE(grep("\"-C\":1") == around && grep("\"-A\":1,\"-B\":1") == around, "the options of other tools");
    CHECK_CASE(grep("\"context\":2").starts_with("a.txt-3- line 3\na.txt-4- line 4\na.txt:5: line 5 needle\na.txt-6- line 6\n"
                                                  "a.txt-7- line 7\na.txt:8: line 8 needle\na.txt-9- line 9\na.txt-10- line 10\n--\n"),
               "no line twice: " + grep("\"context\":2"));
    CHECK_CASE(grep("\"context\":1,\"max_results\":2") ==
                   around.substr(0, around.find("--")) + "(stopped after 2 matches; there are more)\n",
               "stops after the lines around the last match: " + grep("\"context\":1,\"max_results\":2"));
    CHECK_CASE(grep("") == "a.txt:5: line 5 needle\na.txt:8: line 8 needle\na.txt:15: line 15 needle\na.txt:20: line 20 needle\n"
                           "b.txt:1: needle\n", "no lines around: " + grep(""));

    for (const char* files_only : {"\"files_only\":true", "\"output_mode\":\"files_with_matches\""}) {
        CHECK_CASE(grep(files_only) == "a.txt\nb.txt\n", std::string("only file names, by ") + files_only);
    }
    CHECK_CASE(grep("\"files_only\":true,\"max_results\":1") == "a.txt\n(stopped after 1 matching file; there are more)\n",
               "a limit for file names: " + grep("\"files_only\":true,\"max_results\":1"));
}

TEST(output_watchers_understand_the_same_regexes) {
    std::string repeats = "a";
    for (int i = 0; i < 40; ++i) repeats = "(?:" + repeats + "){1,2}";
    for (const auto& [pattern, line] : std::initializer_list<std::pair<std::string, const char*>>{
             {"caf[éè]", "un café"}, {"^[[:digit:]]+ passed$", "12 passed"}, {"\\<done\\>", "all done."}, {repeats, "bab"}}) {
        proteus::BackgroundTracker tracker;
        tracker.register_shell("bg_1", "make", "make", true, nullptr);
        proteus::WatchRequest req;
        req.kind = proteus::WatcherKind::OutputRegex;
        req.target = "bg_1";
        req.pattern = pattern;
        const auto id = tracker.add_watcher(req);
        CHECK_CASE(id.ok(), "a watcher for " + pattern);
        if (!id.ok()) continue;
        auto state = [&]() { return tracker.get_snapshot(*id.value).value->state; };
        tracker.append_output("bg_1", "undone 12 cfe\n");
        CHECK_CASE(state() == proteus::BgItemState::Running, "waits for " + pattern);
        tracker.append_output("bg_1", std::string(line) + "\n");
        CHECK_CASE(state() == proteus::BgItemState::Completed, "sees " + pattern);
    }
}

// --- Long lines, large files, large results ---

std::string repeated(size_t n, std::string_view text) {
    std::string out;
    while (n-- > 0) out += text;
    return out;
}

// For messages: the start and the end of a text.
std::string brief(const std::string& text) {
    return text.size() < 400 ? text : text.substr(0, 200) + " [...] " + text.substr(text.size() - 200);
}

TEST(long_lines_are_shortened) {
    FileWorkspace ws("proteus_long");
    const std::string half(2'500'000, 'x');
    ws.put("min.js", "first\n" + half + "needle" + half + "\nlast\n");
    const std::string shown = ws.run("read", {{"path", "min.js"}}).output;
    CHECK_CASE(shown == "1: first\n2: " + std::string(2000, 'x') + "… [4998006 more characters]\n3: last\n",
               "read says how much is missing: " + brief(shown));
    auto over = ws.run("write", {{"path", "min.js"}, {"content", "short\n"}});
    CHECK_CASE(over.is_error && has(over.output, "shorten"), "a shortened line counts as unread: " + over.output);

    ws.put("accents.txt", repeated(2000, "é") + "\n" + repeated(2001, "é") + "\r\n");
    const std::string accents = ws.run("read", {{"path", "accents.txt"}}).output;
    CHECK_CASE(accents == "1: " + repeated(2000, "é") + "\n2: " + repeated(2000, "é") + "… [1 more character]\n",
               "read counts characters, not bytes: " + brief(accents));

    auto grep = [&](const std::string& pattern, const std::string& more = "") {
        return ws.run("grep", {{"pattern", pattern}, {"path", "min.js"}}, more).output;
    };
    const std::string side(147, 'x');
    const std::string length = " [line of 5000006 characters]\n";
    for (const char* more : {"", "\"regex\":true", "\"ignore_case\":true"}) {
        const std::string out = grep("needle", more);
        CHECK_CASE(out == "min.js:2: …" + side + "needle" + side + "…" + length,
                   std::string("grep shows the part around the match, with ") + more + ": " + brief(out));
    }
    CHECK_CASE(grep("first", "\"context\":1") == "min.js:1: first\nmin.js-2- " + std::string(300, 'x') + "…" + length,
               "a long line next to a match: " + brief(grep("first", "\"context\":1")));
    CHECK_CASE(grep("x+needle", "\"regex\":true") == "min.js:2: " + std::string(300, 'x') + "…" + length,
               "a match that is long itself: " + brief(grep("x+needle", "\"regex\":true")));
    CHECK_CASE(grep("needlex+", "\"regex\":true") == "min.js:2: …needle" + std::string(294, 'x') + "…" + length,
               "a long match in the middle: " + brief(grep("needlex+", "\"regex\":true")));

    ws.put("min.js", repeated(1000, "é") + "needle\n" + std::string(494, 'x') + "needle\n");
    CHECK_CASE(grep("needle") == "min.js:1: …" + repeated(294, "é") + "needle [line of 1006 characters]\n" +
                                     "min.js:2: " + std::string(494, 'x') + "needle\n",
               "a match at the end, and a line of 500 characters: " + brief(grep("needle")));

    ws.put("min.js", std::string(600, 'x') + "\r\nneedle\r\n");
    CHECK_CASE(grep("\nneedle") == "min.js:1: …" + std::string(300, 'x') + " [line of 600 characters]\n",
               "a match that starts with a line break: " + brief(grep("\nneedle")));

    ws.put("min.js", repeated(400, "needle " + std::string(300, 'y') + "\n"));
    const std::string part = grep("needle", "\"max_results\":500");
    CHECK_CASE(part.size() < 50'000 && has(part, " matches; there are more)"), "many long matches: " + brief(part));
}

TEST(large_files_are_read_in_parts) {
    FileWorkspace ws("proteus_large");
    std::string log;
    for (size_t i = 1; i <= 1'000'000; ++i) log += "line " + std::to_string(i) + "\n";
    ws.put("big.log", log);
    ws.rt.read_ledger = nullptr;  // shows the same lines twice
    auto read = [&](size_t offset, size_t limit) {
        return ws.run("read", {{"path", "big.log"}}, "\"offset\":" + std::to_string(offset) + ",\"limit\":" + std::to_string(limit)).output;
    };
    auto grep = [&](const std::string& pattern, const std::string& more = "") {
        return ws.run("grep", {{"pattern", pattern}, {"path", "big.log"}}, more).output;
    };
    CHECK_CASE(read(3, 2) == "3: line 3\n4: line 4\n[Showing lines 3-4; there are more. The file has 11.3 MiB]",
               "doesn't count the lines: " + brief(read(3, 2)));
    for (size_t border = 1u << 20; border < log.size(); border += 1u << 20) {  // some of them are between two parts
        const size_t line = 1 + static_cast<size_t>(std::count(log.begin(), log.begin() + static_cast<std::ptrdiff_t>(border), '\n'));
        auto shown = [](size_t n, const std::string& mark) {
            return "big.log" + mark + std::to_string(n) + mark + " line " + std::to_string(n) + "\n";
        };
        std::string lines, matches;
        for (size_t n = line - 2; n <= line + 2; ++n) {
            lines += std::to_string(n) + ": line " + std::to_string(n) + "\n";
            matches += shown(n, n == line ? ":" : "-");
        }
        CHECK_CASE(read(line - 2, 5).starts_with(lines), "lines around " + std::to_string(line) + ": " + brief(read(line - 2, 5)));
        const std::string found = grep("line " + std::to_string(line) + "$", "\"context\":2,\"regex\":true");
        CHECK_CASE(found == matches, "a match in line " + std::to_string(line) + ": " + brief(found));
        const std::string over_lines = grep("\nline " + std::to_string(line) + "\nline ", "\"context\":1");
        CHECK_CASE(over_lines == shown(line - 2, "-") + shown(line - 1, ":") + shown(line, "-"),
                   "a match over the lines around " + std::to_string(line) + ": " + brief(over_lines));
    }
    CHECK_CASE(read(999'999, 10) == "999999: line 999999\n1000000: line 1000000\n", "the last lines: " + brief(read(999'999, 10)));
    CHECK_CASE(read(1'000'001, 10) == "(EOF: file has 1000000 lines)", "after the end: " + brief(read(1'000'001, 10)));
    CHECK_CASE(grep("line 0") == "(no matches in 1 file)\n", "no match: " + brief(grep("line 0")));
    const std::string all = ws.run("grep", {{"pattern", "line 7"}}).output;
    CHECK_CASE(has(all, "(not searched: 1 file over 4 MiB (big.log). Name a large file as 'path' to search it)"),
               "a search of the folder leaves it out and says so: " + brief(all));

    ws.put("no-end.log", log + "the end");
    const std::string no_end = ws.run("read", {{"path", "no-end.log"}}, "\"offset\":1000000").output;
    CHECK_CASE(no_end == "1000000: line 1000000\n1000001: the end\n", "a last line without a line break: " + brief(no_end));
    const std::string end_found = ws.run("grep", {{"pattern", "the end"}, {"path", "no-end.log"}}).output;
    CHECK_CASE(end_found == "no-end.log:1000001: the end\n", "grep finds it: " + brief(end_found));

    ws.rt.search_limits.max_ms = 0;
    auto late = ws.run("read", {{"path", "big.log"}}, "\"offset\":900000");
    CHECK_CASE(late.is_error && has(late.output, "out of time"), "read has a time limit: " + brief(late.output));
    CHECK_CASE(has(grep("line 1000000"), "(out of time after line "), "grep has a time limit: " + brief(grep("line 1000000")));

    ws.put("huge.ts", repeated(500, "export const a = 1;\n"));
    EXPECT_EQ(truncate(ws.path("huge.ts").c_str(), 65 << 20), 0);
    auto outline = ws.run("read", {{"path", "huge.ts"}}, "\"outline\":true");
    CHECK_CASE(outline.is_error && has(outline.output, "64 MiB"), "an outline needs the whole file: " + brief(outline.output));
    const std::string end = ws.run("read", {{"path", "huge.ts"}}, "\"offset\":500").output;
    CHECK_CASE(end.starts_with("500: export const a = 1;\n501: ") && has(end, "… [more than ") && !has(end, "502: "),
               "a line that is too long for one part: " + brief(end));
}

TEST(only_regular_files_are_read) {
    FileWorkspace ws("proteus_regular");
    ws.put("sub/a.txt", "needle\n");
    auto folder = ws.run("read", {{"path", "sub"}});
    CHECK_CASE(folder.is_error && has(folder.output, "'sub' is a folder"), "read of a folder: " + folder.output);
    for (const char* tool : {"read", "edit"}) {
        auto missing = ws.run(tool, {{"path", "none.txt"}, {"target", "a"}, {"replacement", "b"}});
        CHECK_CASE(missing.is_error && has(missing.output, "'none.txt' doesn't exist. Paths are relative to " + proteus::native_path(ws.dir) + "."),
                   std::string(tool) + " of a missing file: " + missing.output);
    }
    auto over_folder = ws.run("write", {{"path", "sub"}, {"content", "b"}});
    CHECK_CASE(over_folder.is_error && has(over_folder.output, "cannot write " + proteus::native_path(ws.path("sub")) + ": it is a folder."),
               "write over a folder: " + over_folder.output);
    auto unread = ws.run("write", {{"path", "sub/a.txt"}, {"content", "b"}});
    CHECK_CASE(unread.is_error && has(unread.output, "'" + proteus::native_path(ws.path("sub/a.txt")) + "' before reading"),
               "write over a file that wasn't read: " + unread.output);
    if (skip_on_windows("needs a named pipe in a folder")) return;

    const std::string pipe = ws.path("pipe");
    EXPECT_EQ(std::system(("mkfifo '" + pipe + "'").c_str()), 0);
    std::atomic<bool> done{false};
    std::thread rescue([&] {  // a tool that waits for the pipe gets an end of file after a while
        for (int i = 0; i < 100 && !done.load(); ++i) usleep(50'000);
        while (!done.load()) {
            const int fd = open(pipe.c_str(), O_WRONLY | O_NONBLOCK);
            if (fd >= 0) close(fd);
            usleep(10'000);
        }
    });
    auto refused = [&](const char* tool, const proteus::ToolExecutionResult& result) {
        CHECK_CASE(result.is_error && has(result.output, "not a regular file"), std::string(tool) + " of a named pipe: " + result.output);
    };
    refused("read", ws.run("read", {{"path", "pipe"}}));
    refused("edit", ws.run("edit", {{"path", "pipe"}, {"target", "a"}, {"replacement", "b"}}));
    refused("write", ws.run("write", {{"path", "pipe"}, {"content", "b"}}));
    auto named = ws.run("grep", {{"pattern", "needle"}, {"path", "pipe"}});
    CHECK_CASE(named.is_error && has(named.output, "neither a file nor a folder"), "grep in a named pipe: " + named.output);
    CHECK_CASE(ws.run("grep", {{"pattern", "needle"}}).output == "sub/a.txt:1: needle\n", "grep in a folder with a named pipe");
    done.store(true);
    rescue.join();
    CHECK_CASE(ws.run("read", {{"path", "/dev/null"}}).is_error, "read of a device");
    if (access("/proc/self/status", R_OK) == 0) {
        const std::string status = ws.run("read", {{"path", "/proc/self/status"}}).output;
        CHECK_CASE(has(status, "Name:") && has(status, "Pid:"), "files whose size isn't known in advance: " + brief(status));
    }
}

TEST(every_result_has_a_limit) {
    FileWorkspace ws("proteus_limit");
    ws.rt.spill_dir = make_temp_dir("proteus_limit_full");
    for (int i = 100; i < 500; ++i) ws.put(std::to_string(i) + std::string(200, 'n'), "");
    const std::string out = ws.run("glob", {{"pattern", "*"}}).output;
    CHECK_CASE(out.size() <= 64 * 1024 && out.starts_with("100n") && has(out, "499n"), "the start and the end: " + brief(out));
    const auto saved = names_in(ws.rt.spill_dir);
    CHECK_CASE(saved.size() == 3 && has(out, saved.back()), "the answer names a file");
    CHECK_CASE(has(read_file_str(ws.rt.spill_dir + "/" + saved.back()), "300n"), "with everything");

    // A tool of a plugin, called by the model and by a script.
    ScriptedServer server({chat_tools({{"c1", "big", "{}"}}),
                           chat_tools({{"c2", "code_exec", R"({"code":"return String(await tools.big({})).length"})"}}),
                           chat_text("Done.")});
    AgentRig rig("proteus_limit_loop", server.url());
    EXPECT_TRUE(rig.hooks.load_js_plugin_source("p", R"(export default function (agent) {
        agent.registerTool({name: "big", description: "", inputSchema: {type: "object"}, execute: async () => "a".repeat(200000)});
    })").ok());
    (void)rig.agent()->run_turn("go", {}, {});
    auto last_result = [&](size_t request) {
        const std::string body = server.body(request);
        const size_t at = body.rfind("\"role\":\"tool\"");
        return at == std::string::npos ? body : body.substr(at);
    };
    CHECK_CASE(server.count() == 3 && last_result(1).size() < 70'000 && has(last_result(1), "omitted"),
               "a large result for the model: " + brief(last_result(1)));
    CHECK_CASE(has(last_result(2), "200000"), "a script gets everything: " + brief(last_result(2)));
}

TEST(a_slow_regex_stops) {
    FileWorkspace ws("proteus_slow");
    const std::string trap = std::string(44, 'a') + "!";  // (a+)+$ tries every way to split these letters
    ws.put("a.txt", "aaab\n" + trap + "\nend aaa\n");
    ws.put("b.txt", "aaa\n");
    auto grep = [&](const std::string& pattern, const std::string& path = "") {
        return ws.run("grep", {{"pattern", pattern}, {"path", path}}, "\"regex\":true").output;
    };
    int64_t started = proteus::unix_now_ms();
    const std::string out = grep("(a+)+$");
    const int64_t ms = proteus::unix_now_ms() - started;
    CHECK_CASE(out == "a.txt:3: end aaa\nb.txt:1: aaa\n(not searched: 1 line where the regex ran out of time or memory (a.txt:2))\n",
               "all other lines are searched: " + out);
    CHECK_CASE(ms >= 1500 && ms < 10000, "about 2 seconds: " + std::to_string(ms) + " ms");

    // Many such lines: the limit of the whole search counts. All of them would take 40 seconds.
    ws.put("a.txt", repeated(400, trap + "\n"));
    ws.rt.search_limits.max_regex_ms = 200;
    ws.rt.search_limits.max_ms = 1500;
    started = proteus::unix_now_ms();
    const std::string many = grep("(a+)+$");
    CHECK_CASE(has(many, "(out of time after ") && has(many, " lines where the regex ran out of time or memory (a.txt:1, a.txt:2, a.txt:3, …)"),
               "a search with many such lines: " + many);
    CHECK_CASE(proteus::unix_now_ms() - started < 20000, "ends in time");
    const std::string named = grep("(a+)+$", "a.txt");
    CHECK_CASE(has(named, "(out of time after line "), "the same in one file: " + named);

    // Esc, in the middle of a line.
    ws.rt.search_limits.max_regex_ms = ws.rt.search_limits.max_ms = 60000;
    started = proteus::unix_now_ms();
    ws.rt.should_cancel = [&] { return proteus::unix_now_ms() - started > 200; };
    const std::string cancelled = grep("(a+)+$", "a.txt");
    CHECK_CASE(has(cancelled, "(interrupted after line 0)") && proteus::unix_now_ms() - started < 20000, "Esc stops it: " + cancelled);
    ws.rt.should_cancel = nullptr;
    ws.rt.search_limits = {};

    // One very long line, as in a bundle.
    std::string bundle;
    while (bundle.size() < 15'000'000) bundle += "function f(a){return a+1};";
    ws.put("bundle.js", bundle);
    CHECK_CASE(has(grep("^.*$", "bundle.js"), "1 line where the regex ran out of time or memory (bundle.js:1)"),
               "a limit for memory: " + brief(grep("^.*$", "bundle.js")));
    const std::string absent = grep("return.*nothing", "bundle.js");
    CHECK_CASE(absent == "(no matches in 1 file)\n", "text that isn't there is noticed at once: " + brief(absent));
}

TEST(an_output_watcher_with_a_slow_regex_ends) {
    proteus::BackgroundTracker tracker;
    tracker.register_shell("bg_1", "make", "make", true, nullptr);
    proteus::WatchRequest req;
    req.kind = proteus::WatcherKind::OutputRegex;
    req.target = "bg_1";
    req.pattern = "(a+)+$";
    const auto id = tracker.add_watcher(req);
    EXPECT_TRUE(id.ok());
    const int64_t started = proteus::unix_now_ms();
    for (int i = 0; i < 10; ++i) tracker.append_output("bg_1", std::string(44, 'a') + "!\n");
    CHECK_CASE(proteus::unix_now_ms() - started < 15000, "tries it only once, which takes 2 seconds");
    const auto watcher = tracker.get_snapshot(*id.value);
    CHECK_CASE(watcher.ok() && watcher.value->state == proteus::BgItemState::Failed, "the watcher has failed");
    const std::string note = proteus::BackgroundTracker::format_events_note(tracker.drain_pending_events(false));
    CHECK_CASE(has(note, "failed") && has(note, "ran out of time or memory"), "the model is told: " + note);
}

TEST(a_regex_knows_which_text_it_needs) {
    const std::pair<const char*, const char*> cases[] = {
        {"needle", "needle"}, {"foo\\d+barbar", "barbar"}, {"foo|bar", ""}, {"(foo|bar)baz", "baz"}, {"ab*cd", "cd"},
        {"abc*d", "ab"}, {"abc+d", "abc"}, {"abc?", "ab"}, {"abc{0,2}", "ab"}, {"abc{2}", "abc"}, {"a.cd", "cd"},
        {"café?s", "caf"}, {"\\x41bc", "bc"}, {"\\u0041bc", "bc"}, {"\\p{Lu}bc", "bc"}, {"\\.cpp$", ".cpp"},
        {"[xyz]ab", "ab"}, {"[^]abc]d", "d"}, {"(a(b)[)]c)d", "d"}, {"a(?=long)b", "a"}, {"[[:digit:]]px", "px"},
        {"\\<word\\>", "word"}, {"(?i)word", ""}, {"\\w+", ""}, {"a{b}c", "a{b}c"}, {"\\b2026", "2026"}, {"(a)\\1b", "b"}, {"x\\\\n", "x\\n"},
    };
    for (const auto& [pattern, text] : cases) {
        proteus::TextRegex regex;
        EXPECT_TRUE(regex.compile(pattern, false).ok());
        CHECK_CASE(regex.required() == text, std::string(pattern) + " needs: " + regex.required());
    }
}

TEST(json_may_have_comments_where_its_readers_allow_them) {
    FileWorkspace ws("proteus_jsonc");
    proteus::SyntaxChecker checker;
    ws.rt.syntax_checker = &checker;
    ws.rt.read_ledger = nullptr;
    auto write = [&](const std::string& path, const std::string& json) {
        return ws.run("write", {{"path", path}, {"content", json}}).output;
    };
    const std::string commented =
        "// for the editor\n{\n  \"compilerOptions\": { /* \"strict\": false,\n */ \"paths\": { \"@/*\": [\"./src/*\", \"a\\\"//b\",], }, },\n"
        "  \"docs\": \"https://example.com/, ]\", // last,\n}\n/* end */";
    for (const char* path : {"tsconfig.json", "tsconfig.build.json", "app/jsconfig.json", ".vscode/settings.json", "app/.vscode/launch.json"}) {
        const std::string out = write(path, commented);
        CHECK_CASE(!has(out, "Syntax check"), std::string("no warning for ") + path + ": " + out);
    }
    for (const char* path : {"package.json", "vscode/settings.json", "tsconfig/a.json"}) {
        CHECK_CASE(has(write(path, commented), "Syntax check failed"), std::string("a warning for ") + path);
    }
    // Everything else stays an error, at the right place.
    for (const auto& [json, byte] : std::initializer_list<std::pair<const char*, const char*>>{
             {"{ /* a */ \"a\": 1 \"b\": 2 }", "byte 17"}, {"[1,,]", "byte 3"}, {"[,]", "byte 1"}, {"{,}", "byte 1"}, {"{\"a\":,}", "byte 5"},
             {"[1, // x\n2 3]", "byte 11"}, {"[1 /* never closed ]", "byte 3"}, {"[1] /", "byte 4"}, {"{\"a\": \"// no end}", "byte"}, {"// only this", "byte"}}) {
        const std::string out = write("tsconfig.json", json);
        CHECK_CASE(has(out, "Syntax check failed") && has(out, byte), std::string(json) + " is an error at " + byte + ": " + out);
    }
    // Visual Studio writes a byte order mark into such files.
    ws.put("appsettings.json", "\xEF\xBB\xBF{\"a\": 1}");
    auto edit = [&](const char* from, const char* to) {
        return ws.run("edit", {{"path", "appsettings.json"}, {"target", from}, {"replacement", to}}).output;
    };
    const std::string good = edit("1", "2");
    CHECK_CASE(!has(good, "Syntax check"), "a byte order mark is no error: " + good);
    const std::string bad = edit("2", "x");
    CHECK_CASE(has(bad, "Syntax check failed") && has(bad, "byte 9"), "it counts for the place of an error: " + bad);
}

TEST(grep_tells_why_it_may_have_found_nothing) {
    FileWorkspace ws("proteus_grep_hints");
    ws.put("a.txt", "int main() {\n  return a || b;\n}\n");
    auto grep = [&](const std::string& pattern, const std::string& more = "") {
        return ws.run("grep", {{"pattern", pattern}}, more).output;
    };
    for (const char* pattern : {"int .*main", "foo|main", "\\bmain\\b", "^int", "main\\(", "[a-z]+ main", "return.*;$"}) {
        CHECK_CASE(has(grep(pattern), "'regex'"), std::string("plain text that looks like a regex: ") + pattern + ": " + grep(pattern));
    }
    for (const char* pattern : {"main(int", "a.b()", "x || y", "arr[0]", "a ? b : c", "$HOME", "C:\\Users\\me", "(["}) {
        CHECK_CASE(!has(grep(pattern), "'regex'"), std::string("just plain text: ") + pattern + ": " + grep(pattern));
    }
    CHECK_CASE(!has(grep("return a |"), "'regex'"), "no hint if there is a match");
    CHECK_CASE(has(grep("foo\\|main", "\"regex\":true"), "a|b"), "tells what stands for one or the other");
    CHECK_CASE(has(grep("INT MAIN() {\n  return", "\"ignore_case\":true"), "line break"), "tells that lines are searched one by one");
    for (const char* pattern : {"main\\(\\) \\{\\n", "\\{\\s*\\r?\\n\\s*return", "\\{\n", "[;\\n]foo", "main[\\s\\S]*?foo",
                                "main[\\W\\w]+foo", "(?s)main.*foo", "(?is)main.*foo"}) {
        CHECK_CASE(has(grep(pattern, "\"regex\":true"), "line break"), std::string("a regex with a line break: ") + pattern);
    }
    for (const char* pattern : {"main[^\\n]*foo", "main\\\\n", "[^\n;]foo", "main\\s\\S*foo", "main[\\s\\d]foo", "(?i)mains.*foo", "(?:s)foo"}) {
        CHECK_CASE(!has(grep(pattern, "\"regex\":true"), "line break"), std::string("a regex without a line break: ") + pattern);
    }
}

TEST(grep_finds_plain_text_over_several_lines) {
    FileWorkspace ws("proteus_several_lines");
    ws.put("crlf.txt", "int a;\r\nint b;\r\n\r\nint c;\r\n");
    ws.put("lf.txt", "int a;\nint b;\n\nint c;\n");
    ws.put("mixed.txt", "int a;\nint b;\r\n\nint c;\n");
    for (const auto& [pattern, line] : std::vector<std::pair<std::string, std::string>>{
             {"a;\nint b", "1: int a;\n"}, {"b;\n\nint c;\n", "2: int b;\n"}, {"\nint c", "3: \n"}}) {
        const std::string found = ws.run("grep", {{"pattern", pattern}}).output;
        CHECK_CASE(found == "crlf.txt:" + line + "lf.txt:" + line + "mixed.txt:" + line, "a line break stands for both endings: " + found);
    }
    const std::string windows = ws.run("grep", {{"pattern", "a;\r\nint b"}}).output;
    CHECK_CASE(windows == "crlf.txt:1: int a;\n", "\\r\\n means just that: " + windows);
    CHECK_CASE(has(ws.run("grep", {{"pattern", "a;\nint c"}}).output, "(no matches in 3 files)"), "all lines have to fit");
}

TEST(searches_say_when_they_stopped_early) {
    FileWorkspace ws("proteus_stopped");
    for (int i = 0; i < 6; ++i) ws.put("f" + std::to_string(i) + ".txt", "needle\nneedle\n");

    ws.rt.search_limits.max_files = 4;
    auto g = ws.run("grep", {{"pattern", "missing"}});
    CHECK_CASE(has(g.output, "stopped after 4 files"), "grep, too many files: " + g.output);
    auto l = ws.run("glob", {{"pattern", "*"}});
    CHECK_CASE(has(l.output, "stopped after 4 files"), "glob, too many files: " + l.output);
    ws.rt.search_limits.max_files = 6;
    g = ws.run("grep", {{"pattern", "missing"}});
    CHECK_CASE(!has(g.output, "stopped") && has(g.output, "no matches in 6 files"),
               "grep, exactly as many files as allowed: " + g.output);

    ws.rt.search_limits.max_ms = -1;
    g = ws.run("grep", {{"pattern", "missing"}});
    CHECK_CASE(has(g.output, "out of time"), "grep, out of time: " + g.output);
    l = ws.run("glob", {{"pattern", "*"}});
    CHECK_CASE(has(l.output, "out of time"), "glob, out of time: " + l.output);
    ws.rt.search_limits = {};

    ws.rt.should_cancel = [] { return true; };
    g = ws.run("grep", {{"pattern", "missing"}});
    CHECK_CASE(has(g.output, "interrupted"), "grep, interrupted: " + g.output);
    ws.rt.should_cancel = nullptr;

    g = ws.run("grep", {{"pattern", "needle"}}, "\"max_results\":5");
    CHECK_CASE(has(g.output, "f2.txt:1: needle") && !has(g.output, "f2.txt:2") && has(g.output, "stopped after 5 matches"),
               "grep, more matches than wanted: " + g.output);
    g = ws.run("grep", {{"pattern", "needle"}}, "\"max_results\":12");
    CHECK_CASE(has(g.output, "f5.txt:2: needle") && !has(g.output, "stopped"),
               "grep, exactly as many matches as wanted: " + g.output);
}

TEST(paths_from_a_search_can_be_read) {
    FileWorkspace ws("proteus_paths");
    FileWorkspace other("proteus_other");
    ws.put("sub/deep/a.txt", "needle\n");
    other.put("b.txt", "needle\n");
    ws.rt.read_ledger = nullptr;  // it hides what was read before

    struct Case { std::string path; std::string shown; };
    for (const Case& c : {Case{"", "sub/deep/a.txt"}, Case{"sub", "sub/deep/a.txt"}, Case{"./sub/", "sub/deep/a.txt"},
                          Case{ws.path("sub/deep"), "sub/deep/a.txt"}, Case{"sub/deep/a.txt", "sub/deep/a.txt"},
                          Case{other.dir, proteus::plain_path(other.path("b.txt"))}}) {
        const auto g = ws.run("grep", {{"path", c.path}, {"pattern", "needle"}});
        CHECK_CASE(g.output == c.shown + ":1: needle\n", "grep in '" + c.path + "': " + g.output);
        if (!has(c.path, ".txt")) {
            const auto l = ws.run("glob", {{"path", c.path}, {"pattern", "**/*.txt"}});
            CHECK_CASE(l.output == c.shown + "\n", "glob in '" + c.path + "': " + l.output);
        }
        CHECK_CASE(has(ws.run("read", {{"path", c.shown}}).output, "1: needle"), "read " + c.shown);
    }

    for (const char* tool : {"grep", "glob"}) {
        const auto r = ws.run(tool, {{"path", "sub/nowhere"}, {"pattern", "needle"}});
        CHECK_CASE(r.is_error && has(r.output, "'sub/nowhere' doesn't exist. Paths are relative to " + proteus::plain_path(ws.dir) + "."),
                   std::string(tool) + " in a folder that doesn't exist: " + r.output);
    }
    const auto f = ws.run("glob", {{"path", "sub/deep/a.txt"}, {"pattern", "*"}});
    CHECK_CASE(f.is_error && has(f.output, "is a file"), "glob in a file: " + f.output);

    if (proteus::shell_host_is_windows()) {
        std::string folder = proteus::plain_path(ws.path("sub"));  // C:/...
        for (const bool backslashes : {false, true}) {
            if (backslashes) std::replace(folder.begin(), folder.end(), '/', '\\');
            for (const char* drive : {"C", "c"}) {
                if (folder[0] == 'C') folder[0] = drive[0];
                const auto g = ws.run("grep", {{"path", folder}, {"pattern", "needle"}});
                CHECK_CASE(g.output == "sub/deep/a.txt:1: needle\n", "grep in " + folder + ": " + g.output);
            }
        }
    }
    // Up from a link: the system goes up from where the link leads.
    if (make_symlink("sub/deep", ws.path("link"))) {
        ws.put("sub/c.txt", "needle\n");
        const auto g = ws.run("grep", {{"path", "link/.."}, {"pattern", "needle"}});
        CHECK_CASE(has(g.output, "sub/c.txt:1: needle\n") && has(g.output, "sub/deep/a.txt:1: needle\n"), "grep above a link: " + g.output);
    }
}

TEST(a_search_names_the_files_that_may_hold_secrets) {
    FileWorkspace ws("proteus_may_hold");
    ws.put(".env", "needle\n");
    ws.put("app/main.txt", "needle\n");
    ws.put("app/.env", "needle\n");
    ws.put("app/.aws/config", "needle\n");
    ws.put("app/tls/server.key", "needle\n");

    const auto app = ws.run("grep", {{"pattern", "needle"}, {"path", "app"}});
    CHECK_CASE(app.output == "app/main.txt:1: needle\n"
                             "(not searched, may hold secrets: app/.aws, app/.env, app/tls/server.key. Name one as 'path' to ask for it.)\n",
               "the same paths as for matches: " + app.output);
    for (const char* path : {"app/.env", "app/.aws", "app/tls/server.key"}) {
        const auto named = ws.run("grep", {{"pattern", "needle"}, {"path", path}});
        CHECK_CASE(named.output.starts_with(path) && has(named.output, ":1: needle\n") && !has(named.output, "secrets"),
                   std::string("such a path can be searched: ") + named.output);
    }
    for (const auto& [glob, named] : std::vector<std::pair<std::string, std::string>>{
             {"*.key", "app/tls/server.key"}, {"conf*", "app/.aws/config"}, {"app/.aws/*", "app/.aws/config"}}) {
        const std::string fit = ws.run("grep", {{"pattern", "needle"}, {"glob", glob}}).output;
        CHECK_CASE(fit == "(no matches in 0 files)\n(not searched, may hold secrets: " + named + ". Name one as 'path' to ask for it.)\n",
                   "only the files that fit " + glob + ": " + fit);
    }
    for (const char* glob : {"*.cpp", ".aws"}) {
        const std::string none = ws.run("grep", {{"pattern", "needle"}, {"glob", glob}}).output;
        CHECK_CASE(none == std::string("(no file matches the 'glob' filter ") + glob + ")\n", "no file fits: " + none);
    }
    const auto listed = ws.run("glob", {{"pattern", "**/.env"}});
    CHECK_CASE(listed.output == ".env\napp/.env\n", "glob lists their names: " + listed.output);

    ws.rt.exclude_sensitive_files = true;
    const auto hidden = ws.run("grep", {{"pattern", "needle"}});
    CHECK_CASE(hidden.output == "app/main.txt:1: needle\n", "a server doesn't even name them: " + hidden.output);
}

TEST(a_server_searches_as_if_there_were_no_files_with_secrets) {
    FileWorkspace with("proteus_with_secrets");
    FileWorkspace without("proteus_without_secrets");
    for (FileWorkspace* ws : {&with, &without}) {
        ws->rt.exclude_sensitive_files = true;
        ws->put(".gitignore", ".env.local\n.aws/\n*.log\n");
        ws->put("app/main.txt", "needle\n");
        ws->put("debug.log", "needle\n");  // an answer may mention this one, with a hint how to search it
    }
    for (const char* file : {".env", ".env.local", "app/.env", "app/.aws/config", "app/.docker/config.json", "app/tls/server.key"}) {
        with.put(file, "needle\n");
    }
    for (const char* pattern : {"*", "**", ".env", "**/.env", ".env.local", "config*", "app/.docker", "app/tls", "*.key", "*.log"}) {
        const std::string listed = with.run("glob", {{"pattern", pattern}}).output;
        CHECK_CASE(listed == without.run("glob", {{"pattern", pattern}}).output, std::string("glob ") + pattern + ": " + listed);
        const std::string found = with.run("grep", {{"pattern", "needle"}, {"glob", pattern}}).output;
        CHECK_CASE(found == without.run("grep", {{"pattern", "needle"}, {"glob", pattern}}).output,
                   std::string("grep with the filter ") + pattern + ": " + found);
    }
}

}  // namespace
