// The file tools: read, write, edit, glob and grep.
#include "support.hpp"

#include "core/replay.hpp"
#include "security/permissions.hpp"
#include "store/store.hpp"
#include "tools/feedback.hpp"
#include "tools/text_format.hpp"
#include "tools/tools.hpp"

#include <algorithm>
#include <csignal>
#include <cstdint>
#include <dirent.h>
#include <initializer_list>
#include <string>
#include <string_view>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

std::string json_quote(std::string_view text) {
    std::string out = "\"";
    for (char c : text) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default: out.push_back(c);
        }
    }
    return out + "\"";
}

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

}  // namespace
