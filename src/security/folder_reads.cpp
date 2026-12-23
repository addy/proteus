#include "security/folder_reads.hpp"

#include "core/file_walk.hpp"
#include "core/program.hpp"
#include "core/result.hpp"
#include "security/path_policy.hpp"
#include "security/shell_command.hpp"
#include "store/store.hpp"
#include "tools/feedback.hpp"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace proteus {
namespace folder_reads_detail {

using Word = ProgramCall::Word;
using Flag = ProgramCall::Flag;
using Words = std::vector<Word>;
using Reads = std::vector<FolderRead>;

constexpr size_t kMaxFiles = 100000;

// Finds a word in a list separated by spaces.
static bool in_list(std::string_view list, std::string_view word) {
    if (word.empty()) return false;
    for (size_t at = list.find(word); at != std::string_view::npos; at = list.find(word, at + 1)) {
        const size_t end = at + word.size();
        if ((at == 0 || list[at - 1] == ' ') && (end == list.size() || list[end] == ' ')) return true;
    }
    return false;
}

static bool is_absolute(std::string_view path) {
    return path.starts_with('/') || path.starts_with('\\') || (path.size() > 1 && path[1] == ':' && std::isalpha(static_cast<unsigned char>(path[0])));
}

static bool has_wildcard(std::string_view text) { return text.find_first_of("*?[") != std::string_view::npos; }

static std::string name_of(std::string_view path) { return std::string(path.substr(path.find_last_of("/\\") + 1)); }

static std::string place(const std::string& folder, const std::string& path) { return is_absolute(path) ? path : join_path(folder, path); }

static bool is_folder(const std::string& path) {
    struct stat st {};
    return stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

static bool exists(const std::string& path) {
    struct stat st {};
    return lstat(path.c_str(), &st) == 0;
}

// ---------------------------------------------------------------------------
// What a command goes through
// ---------------------------------------------------------------------------

// For commands that don't open what a link leads to.
static FolderRead without_links() {
    FolderRead read;
    read.links = false;
    return read;
}

// The same for each of these folders, or for the one where the command runs.
static Reads in_folders(const Words& paths, const FolderRead& how) {
    Reads out;
    for (const Word& path : paths) {
        out.push_back(how);
        out.back().typed = path.text;
        out.back().expands = path.expands;
    }
    if (paths.empty()) {
        out.push_back(how);
        out.back().typed = ".";
    }
    return out;
}

// For commands that show names, and the content of some of these files.
static Reads with_content(Reads names) {
    const size_t count = names.size();
    for (size_t i = 0; i < count; ++i) {
        names.push_back(names[i]);
        names.back().content = true;
    }
    return names;
}

// The names that take the place of a wildcard, as in `echo private/*`.
static Reads names_in_place_of(const Words& words) {
    FolderRead read;
    read.content = false;
    read.itself = true;
    Words paths;
    std::copy_if(words.begin(), words.end(), std::back_inserter(paths), [](const Word& word) { return word.expands; });
    return paths.empty() ? Reads() : in_folders(paths, read);
}

static Words without_first(const Words& words, bool leave_out) {
    return leave_out && !words.empty() ? Words(words.begin() + 1, words.end()) : words;
}

// Patterns with a slash or a backslash mean something else to each version of a program.
static std::vector<std::string> plain_patterns(std::vector<std::string> patterns) {
    std::erase_if(patterns, [](const std::string& pattern) { return pattern.empty() || pattern.find_first_of("/\\") != std::string::npos; });
    return patterns;
}

static Reads of_grep(const ProgramCall& call) {
    const auto recurse = [&](std::string_view flag) {
        const std::vector<std::string> values = call.values(flag);
        return std::find(values.begin(), values.end(), "recurse") != values.end();
    };
    if (!call.has("-r -R --recursive --dereference-recursive") && !recurse("-d") && !recurse("--directories")) return {};
    FolderRead read = without_links();
    read.follows_links = call.has("-R --dereference-recursive");
    read.choice.not_folders = plain_patterns(call.values("--exclude-dir"));
    // If a file matches both, the order counts.
    const bool both = call.has("--include") && call.has("--exclude");
    const std::vector<std::string> only = call.values("--include");
    if (!both) read.choice.not_names = plain_patterns(call.values("--exclude"));
    if (!both && plain_patterns(only).size() == only.size()) read.choice.only = only;
    return in_folders(without_first(call.plain, !call.has("-e -f --regexp --file")), read);
}

// ripgrep knows best what it leaves out: by .gitignore and the like, by its own settings, by -g and by -t.
static Reads of_rg(const ProgramCall& call, const std::string& folder) {
    if (call.words.size() == 1 && call.has("--type-list --version -V --help -h")) return {};
    const Words paths = without_first(call.plain, !call.has("-e -f --regexp --file --files"));
    if (paths.empty() && call.after_pipe) return {};
    FolderRead read = without_links();
    read.content = !call.has("--files");
    if (!read.content && call.has("--json -l --files-with-matches --files-without-match -c --count --count-matches --type-list")) {
        return with_content(in_folders({}, read));  // which of them counts differs, and with it what the first word is
    }
    if (!call.only_reads || std::any_of(paths.begin(), paths.end(), [](const Word& path) { return path.expands; })) {
        read.links = read.follows_links = !call.only_reads || call.has("-L --follow");
        return in_folders(paths, read);
    }
    read.typed = ".";
    read.follows_links = call.has("-L --follow");
    read.base = folder;
    read.ask = {"rg", "--files", "--null", "--color=never"};
    for (const Flag& flag : call.flags) {
        if (!in_list("-g --glob --iglob -t --type -T --type-not -. --hidden --no-hidden -u --unrestricted --no-ignore --no-ignore-vcs "
                     "--no-ignore-parent --no-ignore-global --no-ignore-dot --no-ignore-exclude --no-ignore-files --ignore-file -L --follow -d "
                     "--max-depth --max-filesize --one-file-system --glob-case-insensitive --no-config --no-require-git",
                     flag.name)) {
            continue;
        }
        read.ask.push_back(flag.name);
        if (!flag.value.empty()) read.ask.push_back(flag.value);
    }
    read.ask.emplace_back("--");
    for (const Word& path : paths) {
        read.ask.push_back(path.text);
        read.below.push_back(place(folder, path.text));
    }
    return {read};
}

// These show nothing of what is in a file.
constexpr std::string_view kReadNoFiles = "echo printf ls stat rm rmdir chmod chown touch basename dirname realpath readlink test [ wc du";

// Whether a program goes into the folders whose names it gets.
static bool goes_into_folders(const std::vector<std::string>& words) {
    if (words.empty()) return false;
    const std::string program = name_of(words[0]);
    if (in_list("grep egrep fgrep", program)) {
        return std::any_of(words.begin() + 1, words.end(), [](const std::string& word) {
            return word.starts_with("--") ? word.starts_with("--r") || word.starts_with("--d") : word.starts_with('-') && word.find_first_of("rRd") != std::string::npos;
        });
    }
    if (program == "ls") return std::none_of(words.begin() + 1, words.end(), [](const std::string& word) { return word.starts_with('-') && !word.starts_with("--") && word.find('d') != std::string::npos; });
    return !in_list("cat head tail sed awk sort uniq cut strings xxd od nl tac file jq echo printf stat basename dirname realpath readlink test [ wc touch chmod chown rmdir "
                    "cksum sum md5sum sha1sum sha224sum sha256sum sha384sum sha512sum b2sum shasum", program);
}

// find and what stands for its files: which ones it shows, and whether it hands them to a program that reads them.
static Reads of_find(const ProgramCall& call) {
    const Words& words = call.words;
    FolderRead read;
    read.content = false;
    bool into_folders = call.readers.folders;
    Words paths;
    size_t i = 0;
    for (; i < words.size() && in_list("-H -L -P", words[i].text); ++i) read.follows_links = words[i].text == "-L";
    for (; i < words.size() && !words[i].text.starts_with('-') && !in_list("( ) ! ,", words[i].text); ++i) paths.push_back(words[i]);

    const auto text = [&](size_t k) { return k < words.size() ? std::string_view(words[k].text) : std::string_view(); };
    constexpr std::string_view kNames = "-name -iname", kPaths = "-path -wholename -ipath -iwholename";
    // -name x -prune -o ...: what comes after that never sees x. These two change that.
    const bool prunes = std::none_of(words.begin(), words.end(), [](const Word& word) { return in_list("-depth -d -mindepth -delete", word.text); });
    while (prunes) {
        size_t k = i;
        if (text(k) == "-type" && text(k + 1) == "d") k += 2;
        const bool name = in_list("-name", text(k)), path = in_list("-path -wholename", text(k));
        const std::string pattern(text(k + 1));
        k += 2;
        if (text(k) == "-type" && text(k + 1) == "d") k += 2;
        if ((!name && !path) || text(k) != "-prune" || !in_list("-o -or", text(k + 1))) break;
        (name ? read.choice.not_folders : read.choice.not_into).push_back(pattern);
        i = k + 2;
    }

    bool certain = true;  // each test has to be true for a file to be shown
    bool acted = false;   // tests that come later don't count any more
    FileChoice tests;
    bool not_exactly = false, not_in_any_case = false;  // how the names that it leaves out are compared
    bool files = true, folders = true, links = true;
    for (; i < words.size(); ++i) {
        bool is_not = false;
        for (; in_list("! -not", text(i)); ++i) is_not = !is_not;
        const std::string_view test = text(i);
        if (in_list("-o -or , ( )", test)) {
            certain = false;
        } else if (test == "-follow") {
            read.follows_links = true;
        } else if (test == "-maxdepth") {
            read.levels = std::max(std::atoi(std::string(text(++i)).c_str()) - 1, 0);
        } else if (in_list("-type -xtype", test)) {
            const std::string_view type = text(++i);
            if (is_not || acted) continue;
            if (type == "f") folders = false;
            if (type == "d") files = false;
            if (test == "-type" && (type == "f" || type == "d")) links = false;
        } else if (in_list(kNames, test) || in_list(kPaths, test)) {
            const bool any_case = test.starts_with("-i");
            const std::string pattern(text(++i));
            if (acted || pattern.find('\\') != std::string::npos) continue;
            tests.only_any_case = tests.only_any_case || (any_case && !is_not);
            if (is_not) (any_case ? not_in_any_case : not_exactly) = true;
            const bool name = in_list(kNames, test);
            if (is_not) (name ? tests.not_names : tests.not_paths).push_back(pattern);
            else if (name ? tests.only.empty() : tests.only_path.empty()) (name ? tests.only : tests.only_path).push_back(pattern);
        } else if (in_list("-exec -execdir -ok -okdir", test)) {
            if (!in_list(kReadNoFiles, name_of(text(i + 1)))) read.content = true;
            std::vector<std::string> started;
            for (size_t k = i + 1; k < words.size() && !in_list("; +", text(k)); ++k) started.push_back(words[k].text);
            into_folders = into_folders || goes_into_folders(started);
            while (i + 1 < words.size() && !in_list("; +", text(i))) ++i;
            acted = true;
        } else if (in_list("-print -print0 -ls -printf -fprint -fprint0 -fprintf -fls -delete -quit", test)) {
            acted = true;
        }
    }
    if (into_folders && (folders || !certain)) {
        // A program that gets the name of a folder goes into it by itself, whatever find leaves out below.
        certain = false;
        read.levels = -1;
        read.follows_links = true;
        read.choice = {};
    }
    if (certain) {
        tests.not_any_case = not_in_any_case && !not_exactly;
        tests.not_folders = std::move(read.choice.not_folders);
        tests.not_into = std::move(read.choice.not_into);
        read.choice = std::move(tests);
        read.files = files;
        read.folders = folders;
        read.links = links || read.follows_links;
    }
    const bool content = std::exchange(read.content, false);
    return content ? with_content(in_folders(paths, read)) : in_folders(paths, read);
}

static int number_in(const std::vector<std::string>& values, int otherwise) {
    return values.empty() || values.back().empty() || !std::isdigit(static_cast<unsigned char>(values.back()[0])) ? otherwise : std::atoi(values.back().c_str());
}

// findstr /s x src\*.txt goes through all folders below src.
static Reads of_findstr(const ProgramCall& call) {
    bool deep = false, pattern = false;
    Words specs;
    for (const Word& word : call.words) {
        std::string low = to_lower(word.text);
        if (low.size() > 1 && low[0] == '-') low[0] = '/';  // it takes both
        if (low.starts_with("/c:") || low.starts_with("/g:")) pattern = true;
        else if (low.starts_with('/')) deep = deep || (low.find(':') == std::string::npos && low != "/offline" && low.find('s') != std::string::npos);
        else if (!std::exchange(pattern, true)) continue;
        else specs.push_back(word);
    }
    if (!deep) return {};
    Reads out;
    for (const Word& spec : specs) {
        FolderRead read;
        read.follows_links = true;
        const std::string name = name_of(spec.text);
        // Windows also compares this with the short names: *.htm finds x.html.
        read.typed = spec.text.substr(0, spec.text.size() - name.size());
        if (read.typed.empty()) read.typed = ".";
        read.choice.only = {name == "*.*" ? "*" : name + "*"};
        read.choice.only_any_case = true;
        out.push_back(std::move(read));
    }
    return out;
}

// dir /s src\*.txt lists these files in all folders below src.
static Reads of_cmd_dir(const ProgramCall& call) {
    FolderRead read;
    read.content = false;
    read.follows_links = true;
    read.levels = 0;
    Words paths;
    for (const Word& word : call.words) {
        if (!word.text.starts_with('/')) paths.push_back(word);
        else if (to_lower(word.text).find("/s") != std::string::npos) read.levels = -1;
    }
    Reads out = in_folders(paths, read);
    for (FolderRead& next : out) {
        const std::string name = name_of(next.typed);
        if (read.levels == 0 || !has_wildcard(name)) continue;
        next.typed.resize(next.typed.size() - name.size());
        if (next.typed.empty()) next.typed = ".";
        next.expands = false;
        next.choice.only = {name == "*.*" ? "*" : name + "*"};  // short names count as well, so *.htm also finds x.html
        next.choice.only_any_case = true;
    }
    return out;
}

static Words paths_of_cmdlet(const ProgramCall& call) {
    Words out;
    for (const std::string& path : call.values("-path")) out.push_back({path, has_wildcard(path)});
    for (const std::string& path : call.values("-literalpath -lp")) out.push_back({path});
    return out;
}

static Reads of_get_childitem(const ProgramCall& call) {
    FolderRead read;
    read.content = false;
    read.follows_links = call.windows_powershell || call.has("-followsymlink");
    const bool deep = call.has("-recurse -r -s -depth");
    read.levels = deep ? number_in(call.values("-depth"), -1) : 0;
    read.files = !call.has("-directory -ad -d");
    read.folders = !call.has("-file -af");
    read.choice.only_any_case = read.choice.not_any_case = true;
    Words paths = paths_of_cmdlet(call);
    size_t next = 0;
    if (paths.empty() && !call.plain.empty()) {
        do paths.push_back(call.plain[next++]);
        while (next < call.plain.size() && call.plain[next].goes_on);
    }
    std::vector<std::string> filter = call.values("-filter");
    if (filter.empty() && next < call.plain.size()) filter.push_back(call.plain[next].text);
    // Windows compares a filter with the short names as well: *.htm also finds x.html.
    if (!filter.empty() && call.windows) filter.back() += "*";
    read.choice.only = filter.empty() ? call.values("-include") : filter;
    read.choice.not_names = call.values("-exclude");
    // src\*.cs with -Recurse finds these names in all folders, and s* all that is in src.
    for (Word& path : paths) {
        if (!deep || !path.expands) continue;
        const size_t slash = path.text.find_last_of("/\\", path.text.find_first_of("*?["));
        path = {slash == std::string::npos ? "." : path.text.substr(0, slash + 1), false};
    }
    return in_folders(paths, read);
}

// --- git ---

// Git can say itself which files a command is going to show. That is exact, also for deleted files, for renamed ones, for
// patterns and for what is ignored, and it takes as long as the command itself or less.

// What a command of git is about. Git has many ways to name a commit, and some of them can also lead to a folder or a file, whose
// name nobody knows then. So Proteus only understands the usual ones, and everything else leads to a question.
struct Git {
    const ProgramCall& call;
    std::string sub;     // "diff"
    std::string folder;  // where it runs
    std::string top;     // of the repository
    bool in_git_folder = false;  // it runs in .git or the like, which doesn't say where the files of the repository are

    // main~2, or HEAD:src with a path. The commit is "" for :src/a.txt, the file in the index.
    struct Revision {
        std::string commit;
        std::string path;
    };
    struct Revisions {
        std::vector<std::string> commits;
        std::vector<Revision> files;  // those with a path
        Reads checks;                 // these lead to a question unless git says that all of them are commits
    };

    FolderRead read(bool content, std::vector<std::string> ask, FolderRead::Lists lists = FolderRead::Lists::Paths) const {
        FolderRead out;
        out.typed = ".";
        out.content = content;
        out.may_ask = call.only_reads;
        out.ask = {"git", "--no-pager", "--no-optional-locks", "-c", "diff.relative=false", "-c", "color.ui=false"};
        out.ask.insert(out.ask.end(), ask.begin(), ask.end());
        out.lists = lists;
        out.base = top;
        return out;
    }

    // For what can show any file in the repository.
    FolderRead any_file(bool content) const {
        FolderRead out = read(content, {});
        out.unknown = true;
        if (in_git_folder) out.base.clear();
        return out;
    }

    // A name or an id, also with ~2 and ^1 after it. Not HEAD@{1}, HEAD^{tree}, HEAD^! and :/text.
    static bool is_plain_name(std::string_view word) {
        const std::string_view name = word.substr(0, word.find_first_of("~^"));
        if (word.find_first_not_of("~^0123456789", name.size()) != std::string_view::npos) return false;
        if (name == "@") return true;
        return !name.empty() && name[0] != '-' && name.find("..") == std::string_view::npos && std::all_of(name.begin(), name.end(), [](unsigned char c) {
            return std::isalnum(c) || c >= 0x80 || c == '.' || c == '_' || c == '/' || c == '-';
        });
    }

    // HEAD~2 and the like are always commits.
    static bool is_from_head(std::string_view word) {
        const std::string_view name = word.substr(0, word.find_first_of("~^"));
        return name == "HEAD" || name == "@";
    }

    // A path that starts at the top. Not one with ./ or .. in it, which can also be two revisions: HEAD:a..HEAD.
    static bool is_plain_path(std::string_view path) {
        if (path.empty()) return true;
        if (path[0] == ':' || path.find('\\') != std::string_view::npos || path.find("..") != std::string_view::npos) return false;
        if (path.ends_with('/')) path.remove_suffix(1);
        for (size_t at = 0; at <= path.size();) {
            const size_t end = std::min(path.find('/', at), path.size());
            const std::string_view part = path.substr(at, end - at);
            if (part.empty() || part == ".") return false;
            at = end + 1;
        }
        return true;
    }

    // These go from commit to commit, and leave out everything else.
    bool is_log() const { return in_list("log whatchanged reflog", sub) || sub == "stash list" || sub == "reflog show"; }

    // Two files or folders that git needn't know.
    bool is_without_repository() const {
        if (top.empty() || (in_list("diff grep", sub) && call.has("--no-index"))) return true;
        return sub == "diff" && std::any_of(call.plain.begin(), call.plain.end(), [&](const Word& word) {
            const std::string path = place(folder, word.text);
            return (is_absolute(word.text) || word.text.starts_with("..")) && exists(path) && !path_within(top, real_path(path).path);
        });
    }

    // Without a --, git takes a word for a revision if it can be one, and a word that is also a file is an error. No name of a
    // commit has a wildcard in it.
    bool is_path(size_t k) const {
        if (in_list("status ls-files", sub)) return true;
        if (sub == "describe") return false;
        if (call.dashes) return k >= *call.dashes;
        const std::string& text = call.plain[k].text;
        return exists(place(folder, text)) || text == ":/" || text.starts_with(":(") || text.starts_with(":!") || text.starts_with(":^") ||
               (has_wildcard(text) && text.find_first_of("^~:@{") == std::string::npos);
    }

    bool is_revision(size_t k) const {
        if (sub == "stash show") return false;  // these are always stashes
        if (sub == "ls-tree") return k == 0;
        if (sub == "cat-file") return k != 0 || call.plain.size() != 2 || !in_list("blob tree commit tag", call.plain[0].text);
        if (sub == "grep" && k == 0 && !call.has("-e -f")) return false;  // what it looks for
        return !is_path(k);
    }

    // Whether the shell can put something else in the place of a word: $x, or in PowerShell @x.
    bool has_unknown_words() const {
        const size_t from = sub == "grep" && !call.has("-e -f") ? 1 : 0;  // after what it looks for
        return std::any_of(call.plain.begin() + static_cast<std::ptrdiff_t>(std::min(from, call.plain.size())), call.plain.end(), [](const Word& word) {
            const std::string& text = word.text;
            if (text.find_first_of("$`{%") != std::string::npos) return true;
            return text.size() > 1 && text[0] == '@' && !std::strchr("~^:.", text[1]);
        });
    }

    // The one place that decides whether everything that a command is about is certainly a commit, or a path in one. If not,
    // there is nothing, and the command can show any file. Only after this do the places count that a command names, and flags
    // that keep it from showing changes.
    std::optional<Revisions> revisions() const {
        if (sub != "grep" && call.has("--not")) return std::nullopt;
        if (sub == "stash list" && !call.plain.empty()) return std::nullopt;  // git leaves out the --, so these are no paths
        if (!is_log() && sub != "describe" && call.has("--all --tags --remotes --glob --reflog -g --walk-reflogs")) return std::nullopt;  // tags can be files
        if ((is_log() || sub == "show") && call.has("-L")) return std::nullopt;  // also shows what the file was before it got its name
        if (call.has("--ignore-missing")) return std::nullopt;  // without a --, it ignores paths
        const std::vector<std::string> values = call.values("--ancestry-path --with-tree");
        if (std::any_of(values.begin(), values.end(), [](const std::string& value) { return !value.empty(); })) return std::nullopt;
        if (sub == "grep" && call.dashes == 0U && !call.has("-e -f")) return std::nullopt;  // then what follows can still be revisions
        if (has_unknown_words()) return std::nullopt;
        std::vector<std::string> words;
        for (size_t k = 0; k < call.plain.size(); ++k) {
            if (sub == "ls-tree" && call.plain[k].expands) return std::nullopt;  // it takes a wildcard for a name
            if (is_revision(k)) words.push_back(call.plain[k].text);
        }

        Revisions out;
        std::vector<std::string> unsure;
        const auto add_commit = [&](const std::string& name) {
            if (!is_plain_name(name)) return false;
            if (!is_from_head(name) && std::find(unsure.begin(), unsure.end(), name + "^{commit}") == unsure.end()) unsure.push_back(name + "^{commit}");
            return true;
        };
        for (const std::string& word : words) {
            if (const size_t colon = word.find(':'); colon != std::string::npos) {
                const Revision file{word.substr(0, colon), word.substr(colon + 1)};
                if (is_log() || !is_plain_path(file.path)) return std::nullopt;
                const std::string path = join_path(top, file.path);
                if (file.commit.empty() ? !exists(path) || is_folder(path) : !add_commit(file.commit)) return std::nullopt;
                out.files.push_back(file);
                continue;
            }
            if (const size_t dots = word.find(".."); dots != std::string::npos) {  // a..b and a...b, where nothing means HEAD
                const std::string from = word.substr(0, dots), to = word.substr(dots + (word.substr(dots, 3) == "..." ? 3 : 2));
                if ((!from.empty() && !add_commit(from)) || (!to.empty() && !add_commit(to))) return std::nullopt;
            } else if (!add_commit(word)) {
                return std::nullopt;
            }
            out.commits.push_back(word);
        }
        // With anything else next to them, paths would start in different folders.
        if (sub.starts_with("diff") && !out.files.empty() && (out.files.size() != 2 || call.plain.size() != 2 || call.dashes)) return std::nullopt;
        if (!unsure.empty()) {
            std::vector<std::string> ask = {"rev-list", "--no-walk", "--quiet"};
            ask.insert(ask.end(), unsure.begin(), unsure.end());
            ask.emplace_back("--");
            for (const bool content : {true, false}) out.checks.push_back(read(content, ask));
        }
        return out;
    }

    static void add_path(FolderRead& out, const Word& path) {
        out.ask.push_back(path.text);
        if (path.expands && has_wildcard(path.text)) out.ask.push_back(path.text + "/*");  // the shell puts the name of a folder there
    }

    // Adds the words of the command, with the flags that `keep` has in it, in their order. Not HEAD:src.
    void add_words(FolderRead& out, const Revisions& named, std::string_view keep) const {
        size_t next = 0;
        for (size_t k = 0; k <= call.plain.size(); ++k) {
            for (; next < call.flags.size() && call.flags[next].before == k; ++next) {
                const Flag& flag = call.flags[next];
                const bool number = flag.name.size() > 1 && std::isdigit(static_cast<unsigned char>(flag.name[1]));
                if (number ? sub == "whatchanged" : !in_list(keep, flag.name)) continue;
                out.ask.push_back(flag.name + (flag.value.empty() ? "" : (flag.name.starts_with("--") ? "=" : "") + flag.value));
            }
            if (k == call.dashes) out.ask.emplace_back("--");
            if (k == call.plain.size() || (is_revision(k) && call.plain[k].text.find(':') != std::string::npos)) continue;
            add_path(out, call.plain[k]);
        }
        add_places(out, named, 0);
    }

    // If the command names the folders that it is about, only what is in there counts. After HEAD:src, they start somewhere else.
    void add_places(FolderRead& out, const Revisions& named, size_t from) const {
        if (call.has("--follow") || !named.files.empty() || sub == "stash show") return;
        for (size_t k = from; k < call.plain.size(); ++k) {
            const std::string& text = call.plain[k].text;
            if (is_revision(k) || text.starts_with(":!") || text.starts_with(":^")) continue;  // these two leave something out
            if (text.starts_with(':') || has_wildcard(text)) {
                out.below.clear();
                return;
            }
            if (is_path(k)) out.below.push_back(place(folder, text));
        }
    }

    // The files in a folder of a commit, such as HEAD:src. Nothing if that is a file.
    FolderRead names_in(const Revision& in, bool deep) const {
        FolderRead out = read(false, {"ls-tree", deep ? "-rz" : "-z", "--name-only", "--full-tree", in.commit});
        if (!in.path.empty()) out.ask.push_back(in.path + (in.path.ends_with('/') ? "" : "/"));
        out.below = {join_path(top, in.path)};
        return out;
    }

    // Flags for changes that print names.
    static constexpr const char* kNames = "--raw --patch-with-raw --name-only --name-status";
    static constexpr const char* kNumbers =
        "--stat --stat-width --stat-name-width --stat-graph-width --stat-count --numstat --dirstat --dirstat-by-file -X --cumulative --summary --compact-summary "
        "--patch-with-stat";

    Reads changes(const Revisions& named) const {
        const bool log = is_log(), show = sub == "show", stash = sub == "stash show";
        const bool patch = call.has("-p --patch -U --unified -W --function-context --patch-with-raw --patch-with-stat --word-diff "
                                    "--color-words --check --binary -c --cc --remerge-diff --diff-merges") || (call.has("-u") && !stash);
        const bool numbers = call.has(kNumbers);
        const bool shows_patch = in_list("diff show", sub), shows_names = in_list("whatchanged diff-tree diff-index diff-files", sub);
        // With some of the flags for a patch, such as -W, the last four print names as well.
        const bool names = numbers || call.has(kNames) || (patch && shows_names);

        Reads out;
        for (const Revision& file : named.files) {
            if (file.commit.empty()) continue;
            out.push_back(names_in(file, !show));  // git show prints a file or a folder whatever its flags say
            if (show) continue;
            out.push_back(out.back());
            out.back().content = true;
        }
        if (!show && !named.files.empty()) return out;
        if (!patch && !names && !stash && (call.has("-s --no-patch --shortstat --quiet") || (!shows_patch && !shows_names))) return out;

        std::vector<std::string> start;
        const size_t space = sub.find(' ');
        start.push_back(sub == "whatchanged" ? "log" : sub.substr(0, space));
        if (space != std::string::npos) start.push_back(sub.substr(space + 1));
        start.insert(start.end(), {"--raw", "-z"});
        if (log || show) start.emplace_back("--format=");
        if (sub == "diff-tree") start.emplace_back("-r");
        if (stash && call.has("-u")) start.emplace_back("--include-untracked");
        // A merge has two parents or more. What git show and --cc list differs from all of them, but --stat and the like only count from the first.
        bool from_all = show;
        for (const Flag& flag : call.flags) {
            if (in_list("-c --cc", flag.name)) from_all = true;
            else if (in_list("-m --remerge-diff --no-diff-merges", flag.name)) from_all = false;
            else if (flag.name == "--diff-merges") from_all = in_list("c combined cc dense-combined", flag.value);
        }
        const bool from_first = numbers && from_all && sub != "diff";
        if (from_first) start.emplace_back("--diff-merges=first-parent");
        FolderRead all = read(patch || (shows_patch && !names), start, FolderRead::Lists::Changes);
        // The numbers for more than two commits are about a merge, too.
        all.unknown = all.unknown || (numbers && sub == "diff" && named.commits.size() > 2);
        if (!named.files.empty() && named.commits.empty() && !call.has("--branches --merge")) return out;

        // Everything else that ro_git() lets through only changes how it looks, or shows less.
        std::string keep =
            "-S -G -M -C -R -g -i -E -F -P --cached --staged --merge-base --diff-filter --pickaxe-all --pickaxe-regex --find-renames "
            "--find-copies --find-copies-harder --no-renames --ignore-submodules --root --skip --since --after --until --before "
            "--author --committer --grep --all-match --invert-grep --regexp-ignore-case --basic-regexp --extended-regexp --fixed-strings "
            "--perl-regexp --merges --no-merges --min-parents --max-parents --first-parent --all --branches --tags --remotes --glob "
            "--exclude --reflog --cherry-pick --cherry-mark --cherry --left-only --right-only --walk-reflogs --merge --boundary "
            "--simplify-by-decoration --full-history --dense --sparse --simplify-merges --show-pulls --date-order "
            "--author-date-order --topo-order --reverse --do-walk --follow --no-follow";
        // That one only counts commits with changes, and git log counts all. A number also ends --no-walk.
        if (sub != "whatchanged") keep += " -n --max-count --no-walk";
        if (!from_first) keep += " -m -c --cc --diff-merges --no-diff-merges --remerge-diff";
        add_words(all, named, keep);
        // Settings of git can make stash show the changes themselves.
        const bool both = (patch && names) || (stash && !patch);
        all.content = all.content && !both;
        for (FolderRead& next : both ? with_content({all}) : Reads{all}) out.push_back(std::move(next));
        return out;
    }

    Reads grep(const Revisions& named) const {
        const size_t from = call.has("-e -f") ? 0 : 1;
        Reads out;
        for (const Revision& file : named.files) {
            if (file.commit.empty()) continue;
            out.push_back(names_in(file, true));
            out.back().content = true;
        }
        for (const std::string& commit : named.commits) {
            out.push_back(read(true, {"ls-tree", "-r", "-z", "--name-only", "--full-tree", commit}));
            add_places(out.back(), named, from);
        }
        if (named.commits.empty() && named.files.empty()) {
            out.push_back(read(true, {"ls-files", "-z", "--full-name", "--cached"}));
            if (call.has("--untracked")) out.back().ask.emplace_back("--others");
            if (call.has("--untracked") && !call.has("--no-exclude-standard")) out.back().ask.emplace_back("--exclude-standard");
            out.back().ask.emplace_back("--");
            for (size_t k = from; k < call.plain.size(); ++k) add_path(out.back(), call.plain[k]);
            add_places(out.back(), named, from);
        }
        for (FolderRead& files : out) files.unknown = files.unknown || call.has("--recurse-submodules");
        return out;
    }

    Reads status(const Revisions& named) const {
        FolderRead out = read(false, {"status", "--porcelain=v1", "-z"}, FolderRead::Lists::Status);
        add_words(out, named, "-u --untracked-files --ignored --ignore-submodules --renames --no-renames --find-renames");
        if (!call.has("-v --verbose")) return {out};
        // The changes that -v shows are those of all files, whatever paths the command names.
        FolderRead changed = read(true, {"diff", "--raw", "-z", "HEAD"}, FolderRead::Lists::Changes);
        FolderRead names = changed;
        names.content = false;
        return {out, changed, names};
    }

    Reads ls_files(const Revisions& named) const {
        FolderRead out = read(false, {"ls-files", "-z", "--full-name"});
        // These look different, but show no other files.
        if (call.has("-s --stage -u --unmerged")) out.ask.emplace_back("--cached");
        add_words(out, named,
                  "-c -d -o -m -i -k -x -X --cached --deleted --others --modified --ignored --killed --directory --no-empty-directory "
                  "--exclude --exclude-from --exclude-per-directory --exclude-standard --recurse-submodules");
        return {out};
    }

    Reads ls_tree(const Revisions& named) const {
        if (!named.files.empty()) return {call.plain.size() == 1 && !named.files[0].commit.empty() ? names_in(named.files[0], call.has("-r")) : any_file(false)};
        FolderRead out = read(false, {"ls-tree", "-z", "--name-only", "--full-name"});
        add_words(out, named, "-r -t -d --full-tree");
        out.below.clear();
        return {out};
    }

    Reads cat_file(const Revisions& named) const {
        if (call.has("-t -e -s")) return {};
        if (call.has("--batch")) return {any_file(true), any_file(false)};
        Reads out;
        for (const Revision& file : named.files) {
            if (!file.commit.empty()) out.push_back(names_in(file, false));
        }
        if (call.plain.size() != 2 || call.plain[0].text != "tree") return out;
        for (const std::string& commit : named.commits) out.push_back(names_in({commit, ""}, false));
        return out;
    }

    // These change something, or show neither files nor their names. The names that they print while they change something don't count.
    bool shows_nothing() const {
        const std::string first = call.plain.empty() ? "" : call.plain[0].text;
        if (in_list("branch tag", sub)) {  // a tag can be a file, and %(raw) prints what is in it
            return std::none_of(call.flags.begin(), call.flags.end(), [&](const Flag& flag) {
                return flag.name.starts_with("--form") && (!call.understood || flag.value.find("raw") != std::string::npos);
            });
        }
        if (sub == "reflog") return in_list("expire delete exists", first) && (call.flags.empty() || call.flags[0].before > 0);  // after a flag, these are names
        if (sub == "bisect") return !in_list("visualize view", first);
        if (sub == "submodule") return in_list("add init update deinit sync set-branch set-url absorbgitdirs", first);
        // Git also takes the start of a long flag.
        const auto has = [&](std::string_view name) {
            return std::any_of(call.flags.begin(), call.flags.end(), [&](const Flag& flag) { return flag.name.size() > 2 && name.starts_with(flag.name); });
        };
        if (has("--show-current-patch") || has("--stdout")) return false;
        if (in_list("add checkout commit reset restore stash", sub) && (call.has("-p") || has("--patch"))) return false;
        if (in_list("add clean mv rm", sub) && (call.has("-n -i") || has("--dry-run") || has("--interactive"))) return false;
        if (sub == "commit" && (has("--dry-run") || has("--short") || has("--porcelain") || has("--long") || has("--interactive"))) return false;
        return in_list("add am apply checkout cherry cherry-pick clean clone commit commit-tree config count-objects fetch format-patch gc hash-object help init "
                       "ls-remote maintenance merge merge-base mv name-rev notes prune pull push rebase remote repack replace reset restore revert rm shortlog "
                       "show-branch show-ref stash switch symbolic-ref update-ref var verify-commit verify-tag version worktree write-tree", sub);
    }

    Reads all() const {
        if (shows_nothing()) return {};
        if (in_list("check-attr check-ignore rev-parse", sub)) return names_in_place_of(call.words);  // they print the names that they get
        const Reads any = {any_file(true), any_file(false)};
        if (!call.understood || !call.usual || in_git_folder) return any;
        if (is_without_repository()) {
            if (in_list("diff grep", sub) && has_unknown_words()) return any;
            if (sub == "diff") {
                FolderRead read = without_links();
                read.content = !call.has(kNames) && !call.has(kNumbers);
                return read.content ? in_folders(call.plain, read) : with_content(in_folders(call.plain, read));
            }
            if (sub != "grep") return {};
            const Words places = without_first(call.plain, !call.has("-e -f"));
            const bool patterns = std::any_of(places.begin(), places.end(), [](const Word& path) { return path.text.starts_with(':') || has_wildcard(path.text); });
            return in_folders(patterns ? Words() : places, without_links());
        }
        if (sub == "for-each-ref") {
            const std::vector<std::string> formats = call.values("--format");
            return std::any_of(formats.begin(), formats.end(), [](const std::string& format) { return format.find("raw") != std::string::npos; }) ? any : Reads();
        }
        if (in_list("fsck rev-list", sub)) return call.has("--name-objects --objects") ? Reads{any_file(false)} : Reads();
        if (in_list("blame annotate", sub)) return {};  // only the file that it names
        const bool known = in_list("diff show log whatchanged reflog diff-tree diff-index diff-files grep status ls-files ls-tree cat-file describe", sub);
        if (!known && !sub.starts_with("stash ") && !sub.starts_with("reflog ")) return any;

        const std::optional<Revisions> named = revisions();
        if (!named) return any;
        Reads out = named->checks;
        if (sub == "describe") return out;  // it finds the name of a file, too
        for (FolderRead& next : sub == "grep" ? grep(*named) : sub == "status" ? status(*named) : sub == "ls-files" ? ls_files(*named) :
                                sub == "ls-tree" ? ls_tree(*named) : sub == "cat-file" ? cat_file(*named) : changes(*named)) {
            out.push_back(std::move(next));
        }
        return out;
    }
};

static Reads all_reads(const ProgramCall& call, const std::string& folder) {
    const std::string& program = call.program;
    if (program.starts_with("git ")) {
        const GitPlace place = find_git(folder);
        return Git{call, program.substr(4), folder, place.top, !place.top.empty() && place.git_dir == place.top}.all();
    }
    if (in_list("grep egrep fgrep", program)) return of_grep(call);
    if (program == "rg") return of_rg(call, folder);
    if (program == "find") return of_find(call);
    if (program == "findstr") return of_findstr(call);
    if (program == "get-childitem") return of_get_childitem(call);
    if (in_list("echo printf stat file wc realpath readlink basename dirname cksum sum md5sum sha1sum sha224sum sha256sum sha384sum sha512sum b2sum shasum "
                "get-item get-itemproperty resolve-path", program)) return names_in_place_of(call.words);

    FolderRead read;
    if (program == "ag") {
        const Words paths = without_first(call.plain, !call.has("-g"));
        if (paths.empty() && call.after_pipe) return {};
        read = without_links();
        read.follows_links = call.has("-f --follow");
        return in_folders(paths, read);
    }
    if (program == "diff") {
        if (call.plain.empty()) return {};
        read.levels = call.has("-r --recursive") ? -1 : 0;
        read.follows_links = !call.has("--no-dereference");
        read.choice.not_names = read.choice.not_folders = plain_patterns(call.values("-x --exclude"));
        read.content = false;
        return with_content(in_folders(call.plain, read));
    }
    if (program == "select-string") {  // it has no such flag, but if one version gets it...
        if (!call.has("-recurse")) return {};
        Words paths = paths_of_cmdlet(call);
        for (const Word& path : without_first(call.plain, !call.has("-pattern"))) paths.push_back(path);
        return in_folders(paths, read);
    }

    read.content = false;
    if (in_list("ls dir vdir", program)) {
        if (call.has("-d --directory")) return names_in_place_of(call.words);
        read.levels = call.has("-R --recursive") ? -1 : 0;
        read.hidden = !call.understood || call.has("-a -A -f --all --almost-all");
        read.follows_links = call.has("-L --dereference");
        read.choice.not_names = read.choice.not_folders = plain_patterns(call.values("-I --ignore"));
        return in_folders(call.plain, read);
    }
    if (program == "cmd dir") return of_cmd_dir(call);
    if (program == "forfiles" || (program == "where" && std::any_of(call.words.begin(), call.words.end(), [](const Word& word) { return to_lower(word.text) == "/r"; }))) {
        read.levels = -1;
        read.follows_links = true;
        Words paths;
        for (size_t i = 0; i + 1 < call.words.size(); ++i) {
            if (in_list("/r /p", to_lower(call.words[i].text))) paths.push_back(call.words[i + 1]);
        }
        return program == "where" ? in_folders(paths, read) : with_content(in_folders(paths, read));
    }
    if (program == "cmd for") {  // for /r src %f in (*.txt) do ...
        if (call.words.empty() || to_lower(call.words[0].text) != "/r") return {};
        read.follows_links = true;
        const bool named = call.words.size() > 1 && !call.words[1].text.starts_with('%');
        return with_content(in_folders(named ? Words{call.words[1]} : Words(), read));
    }
    if (program == "tree") {
        Words paths = call.plain;
        if (call.windows) std::erase_if(paths, [](const Word& word) { return in_list("/f /a", to_lower(word.text)); });
        read.files = !call.has("-d");
        read.follows_links = call.has("-l");
        read.hidden = !call.understood || call.has("-a");
        read.levels = std::max(number_in(call.values("-L"), 0) - 1, -1);
        for (const std::string& patterns : call.values("-I")) {
            for (size_t at = 0; at <= patterns.size();) {
                const size_t end = std::min(patterns.find('|', at), patterns.size());
                read.choice.not_names.push_back(patterns.substr(at, end - at));
                at = end + 1;
            }
        }
        read.choice.not_names = read.choice.not_folders = plain_patterns(read.choice.not_names);
        return in_folders(paths, read);
    }
    if (program == "du") {
        if (call.has("-s --summarize")) return names_in_place_of(call.words);
        read.files = call.has("-a --all");
        read.follows_links = call.has("-L --dereference");
        return in_folders(call.plain, read);
    }
    if (in_list("fd fdfind", program)) {
        Words paths = without_first(call.plain, true);
        for (const std::string& path : call.values("--search-path --base-directory -C")) paths.push_back({path, false});
        read.follows_links = call.has("-L --follow");
        read.hidden = !call.understood || call.has("-H -u --hidden --unrestricted");
        return in_folders(paths, read);
    }
    return {};
}

// ---------------------------------------------------------------------------
// Whether a rule is about something in there
// ---------------------------------------------------------------------------

using Why = ClosedFile::Why;

static bool matches_any(const std::vector<std::string>& patterns, const std::string& name, bool any_case) {
    return std::any_of(patterns.begin(), patterns.end(), [&](const std::string& pattern) {
        return shcmd::wildcard_match(any_case ? to_lower(pattern) : pattern, any_case ? to_lower(name) : name);
    });
}

// Whether the command leaves out this file or folder by itself.
static bool is_left_out(const FolderRead& read, const std::string& rel, bool folder) {
    const FileChoice& choice = read.choice;
    if (!read.hidden && name_of(rel).starts_with('.')) return true;
    const std::string path = read.typed + (read.typed.ends_with('/') ? "" : "/") + rel;
    if (folder) return matches_any(choice.not_folders, name_of(rel), false) || matches_any(choice.not_into, path, false);
    if (!choice.only.empty() && !matches_any(choice.only, name_of(rel), choice.only_any_case)) return true;
    if (!choice.only_path.empty() && !matches_any(choice.only_path, path, choice.only_any_case)) return true;
    return matches_any(choice.not_names, name_of(rel), choice.not_any_case) || matches_any(choice.not_paths, path, choice.not_any_case);
}

class Search {
public:
    Search(const FileRules& rules, const FolderRead& read, int64_t deadline_ms) : all_(rules), read_(read), deadline_ms_(deadline_ms) {}

    std::optional<ClosedFile> run() {
        if (read_.folder.empty() || (read_.unknown && !read_.ask.empty() && read_.base.empty())) return closed(Why::Unknown, all_.first());
        if (read_.itself) {
            const std::string plain = plain_path(read_.folder);
            const std::string name = name_of(plain);
            if (exists(plain) && plain.size() > name.size()) look_at(all_.in(plain.substr(0, plain.size() - name.size())), name, plain);
            return found_;
        }
        PermissionRule rule;
        if (read_.ask.empty() && all_.path(read_.folder, &rule) != FileRules::Access::Open) return closed(Why::Found, rule, read_.folder);
        std::vector<std::string> places = read_.below;
        if (read_.unknown) places.clear();  // then the places in the command may not be what they seem
        if (places.empty()) places = {read_.ask.empty() ? read_.folder : read_.base};
        const bool possible = std::any_of(places.begin(), places.end(), [&](const std::string& path) { return all_.in(path).possible_in("", &rule); });
        const bool opens_links = read_.follows_links || (read_.content && read_.links && read_.ask.empty());
        if (!possible && !opens_links) return std::nullopt;
        if (!possible) rule = all_.first();  // a link can lead to any folder
        if (read_.unknown || (!read_.ask.empty() && !read_.may_ask)) return closed(Why::Unknown, rule);
        if (read_.ask.empty()) return look_through(read_.folder, rule);
        if (std::none_of(places.begin(), places.end(), is_folder) && read_.ask[0] == "rg") return std::nullopt;  // files that have a name in the command
        if (ask()) return found_;
        if (unix_now_ms() >= deadline_ms_) return closed(Why::TooMany, rule);
        // Without git, the command won't work either, but it could be another one with this name.
        if (read_.ask[0] != "rg") return closed(Why::Unknown, rule);
        for (const std::string& path : places) {
            if (look_through(path, rule)) break;
        }
        return found_;
    }

private:
    std::optional<ClosedFile> closed(Why why, const PermissionRule& rule, const std::string& path = "") {
        found_ = ClosedFile{why, rule, path, read_.content};
        return found_;
    }

    bool look_at(const FileRules& rules, const std::string& rel, const std::string& path) {
        PermissionRule rule;
        if (rules.file(rel, &rule) != FileRules::Access::Open) (void)closed(Why::Found, rule, path);
        return found_.has_value();
    }

    // Goes through this folder, and through those that links in it lead to if the command follows them.
    std::optional<ClosedFile> look_through(const std::string& start, const PermissionRule& possible) {
        visited_.insert(real_path(start).path);
        walk(start, read_, possible);
        FolderRead behind = read_;  // paths and levels count from the start, so they say nothing about these
        behind.levels = -1;
        behind.choice.only_path.clear();
        behind.choice.not_paths.clear();
        behind.choice.not_into.clear();
        while (!found_ && !links_.empty()) {
            const std::string link = std::move(links_.back());
            links_.pop_back();
            walk(link, behind, possible);
        }
        return found_;
    }

    // Whether a walk through a folder finds all files of another one that is inside it.
    static bool finds_all_of(const FolderRead& read, const std::string& folder, const std::string& inside) {
        if (!path_within(folder, inside) || read.levels >= 0 || !read.choice.only_path.empty() || !read.choice.not_paths.empty() || !read.choice.not_into.empty()) return false;
        const std::string rel = path_below(folder, inside);
        for (size_t end = 0; end != std::string::npos && !rel.empty();) {
            end = rel.find('/', end + 1);
            if (is_left_out(read, rel.substr(0, end), true)) return false;
        }
        return true;
    }

    // Whether a link leads to a folder that it is in itself. Programs don't go around in circles.
    static bool leads_back(std::string link, const std::string& target) {
        for (size_t slash = link.rfind('/'); slash != std::string::npos && slash > 0; slash = link.rfind('/')) {
            link.resize(slash);
            if (same_path(real_path(link).path, target)) return true;
        }
        return false;
    }

    std::optional<ClosedFile> walk(const std::string& start, const FolderRead& read, const PermissionRule& possible) {
        const std::string folder = real_path(start).path;
        const std::string shown = plain_path(start);
        if (!is_folder(folder)) return std::nullopt;
        const FileRules rules = all_.in(start);
        FileWalkOptions options;
        options.everything = true;
        options.max_files = kMaxFiles;
        options.deadline_ms = deadline_ms_;
        if (read.levels >= 0) options.max_depth = read.levels;
        options.should_cancel = [this] { return found_.has_value(); };
        // A link to a file can lead anywhere, so whoever opens those needs all folders.
        const bool opens_links = read.follows_links || (read.content && read.links);
        options.skip = [&, opens_links](const std::string& rel, bool is_a_folder) {
            if (is_left_out(read, rel, is_a_folder)) return true;
            if (!is_a_folder) return false;
            if (!read.content && read.folders && !is_left_out(read, rel, false) && look_at(rules, rel, join_path(shown, rel))) return true;
            return !opens_links && !rules.possible_in(rel);
        };
        options.link = [&](const std::string& rel) {
            const std::string path = join_path(shown, rel);
            const bool leads_to_folder = is_folder(path);
            if (found_ || is_left_out(read, rel, leads_to_folder) || is_left_out(read, rel, read.follows_links && leads_to_folder)) return;
            if (!read.content && read.links && (leads_to_folder ? read.folders : read.files) && look_at(rules, rel, path)) return;
            PermissionRule rule;
            if (!leads_to_folder) {
                if (opens_links && all_.path(path, &rule) != FileRules::Access::Open) (void)closed(Why::Found, rule, path);
                return;
            }
            if (!read.follows_links || (read.levels >= 0 && std::count(rel.begin(), rel.end(), '/') >= read.levels)) return;
            if (all_.path(path, &rule) != FileRules::Access::Open) return (void)closed(Why::Found, rule, path);
            const std::string target = real_path(path).path;
            const bool is_new = !finds_all_of(read, folder, target) && visited_.insert(target).second;
            // If the same files are there under another name, a rule can still be about this one.
            if (is_new || (rules.possible_in(rel) && !leads_back(path, target))) links_.push_back(path);
        };
        const FileWalkReport report = walk_files(folder, options, [&](const std::string& rel) {
            return !((read.content || read.files) && look_at(rules, rel, join_path(shown, rel)));
        });
        using End = FileWalkReport::End;
        const bool all = report.end == End::Complete && (read.levels >= 0 || report.too_deep == 0);
        if (!found_ && !all) return closed(Why::TooMany, possible);
        return found_;
    }

    // Looks at the files that the program lists. Returns false if it didn't work.
    bool ask() {
        int pipe[2]{-1, -1};
        if (unix_now_ms() >= deadline_ms_ || !open_pipe(pipe)) return false;
        ProgramStart start;
        start.argv = read_.ask;
        start.env = build_sanitized_env_storage();
        start.cwd = read_.folder;
        start.out = pipe[1];
        start.own_group = start.ends_with_us = true;
        auto program = start_program(start);
        ::close(pipe[1]);
        PipeReader out(pipe[0]);
        if (!program.ok()) return false;

        base_rules_ = all_.in(read_.base);
        std::string text;
        bool got_text = false;
        const auto printed = [&](std::string_view part) {
            got_text = true;
            text += part;
            size_t at = 0;
            for (size_t end = text.find('\0'); end != std::string::npos && !found_ && !late_; end = text.find('\0', at)) {
                listed(std::string_view(text).substr(at, end - at));
                late_ = ++listed_ % 64 == 0 && unix_now_ms() >= deadline_ms_;
                at = end + 1;
            }
            text.erase(0, at);
        };
        int exit_code = -1;
        bool ended = false;
        for (int64_t pause = 1; !ended && !found_ && unix_now_ms() < deadline_ms_; pause = std::min<int64_t>(pause * 2, 20)) {
            const int64_t left = deadline_ms_ - unix_now_ms();
            out.read_for(std::clamp<int64_t>(left, 0, out.is_open() ? 20 : pause), printed);
            ended = program.value->has_ended(&exit_code);
        }
        if (!ended) {
            program.value->kill_all();
            for (int i = 0; i < 100 && !program.value->has_ended(&exit_code); ++i) usleep(1000);
        }
        // What it printed last. Something that it has left running can keep the pipe open.
        for (got_text = ended; got_text && !found_ && out.is_open() && unix_now_ms() < deadline_ms_;) {
            got_text = false;
            out.read_for(0, printed);
        }
        if (found_) return true;
        const bool nothing_there = read_.ask[0] == "rg" && exit_code == 1;
        return ended && !late_ && !(got_text && out.is_open()) && (exit_code == 0 || nothing_there);
    }

    // One entry of the list. git diff --raw has ":100644 100644 1a2b... 3c4d... M" before the path, or before two of them if a
    // file was renamed or copied. A file can have a name like that, so the order counts.
    void listed(std::string_view entry) {
        if (paths_left_ > 0) {
            --paths_left_;
        } else if (read_.lists == FolderRead::Lists::Changes) {
            while (entry.starts_with('\n')) entry.remove_prefix(1);
            if (entry.starts_with(':')) {
                submodule_ = entry.substr(0, 24).find("160000") != std::string_view::npos;
                const std::string_view status = entry.substr(entry.rfind(' ') + 1);
                paths_left_ = !entry.starts_with("::") && (status.starts_with('R') || status.starts_with('C')) ? 2 : 1;  // :: is about a merge
                return;
            }
        }
        // git status has two letters before each path. After one that was renamed or copied comes the old path, without any.
        if (read_.lists == FolderRead::Lists::Status && !std::exchange(old_name_, false) && entry.size() > 3) {
            old_name_ = entry.substr(0, 2).find_first_of("RC") != std::string_view::npos;
            entry.remove_prefix(3);
        }
        look_at_listed(entry);
    }

    // How a path in the list starts: "./src/" and "src" are the same, and so are "." and nothing.
    static std::string as_listed(std::string_view path) {
        std::string out(path);
        if (shell_host_is_windows()) out = normalize_slashes(std::move(out));
        while (out.size() > 1 && out.ends_with('/')) out.pop_back();
        while (out.starts_with("./")) out.erase(0, 2);
        return out == "." ? "" : out;
    }

    void look_at_listed(std::string_view entry) {
        const std::string rel = as_listed(entry);
        if (rel.empty() || found_) return;
        if (read_.ask[0] == "rg") return look_at_listed_by_rg(rel);
        PermissionRule rule;
        if (goes_up(rel)) {
            const std::string path = plain_path(place(read_.base, rel));
            if (all_.path(path, &rule) != FileRules::Access::Open) (void)closed(Why::Found, rule, path);
            return;
        }
        const std::string path = join_path(read_.base, rel);
        if ((read_.lists == FolderRead::Lists::Paths && !is_in_places(path)) || look_at(base_rules_, rel, path)) return;
        if (submodule_ && base_rules_.possible_in(rel, &rule)) (void)closed(Why::Unknown, rule);  // settings of git can make it show those files, too
    }

    static bool goes_up(const std::string& path) { return is_absolute(path) || path.starts_with("../") || path.find("/../") != std::string::npos; }

    // Its paths start as the command has them. The rules for each place are looked up once: a real path takes long on Windows.
    void look_at_listed_by_rg(const std::string& rel) {
        if (rg_places_.empty()) {
            auto word = std::find(read_.ask.begin(), read_.ask.end(), "--");
            for (const std::string& folder : read_.below) {
                if (word != read_.ask.end() && ++word != read_.ask.end()) rg_places_.push_back({as_listed(*word), all_.in(folder)});
            }
            if (rg_places_.empty()) rg_places_.push_back({"", base_rules_});
        }
        PermissionRule rule;
        bool known = false;
        const auto path = [&] { return plain_path(place(read_.base, rel)); };
        for (const auto& [start, rules] : rg_places_) {
            if (start.empty() ? goes_up(rel) : !rel.starts_with(start) || rel.size() == start.size() || rel[start.size()] != '/') continue;
            known = true;
            if (rules.file(start.empty() ? rel : rel.substr(start.size() + 1), &rule) != FileRules::Access::Open) return (void)closed(Why::Found, rule, path());
        }
        // It follows links if it's told to. Then the rules are also about the place that they lead to.
        if (known && !(read_.follows_links && leads_away(path()))) return;
        if (all_.path(path(), &rule) != FileRules::Access::Open) (void)closed(Why::Found, rule, path());
    }

    // Whether the command is about this file. Git has the real path of the repository, but a command can go through a link.
    bool is_in_places(const std::string& path) {
        if (places_.empty()) {
            for (const std::string& place : read_.below) {
                places_.push_back(plain_path(place));
                places_.push_back(real_path(place).path);
            }
        }
        return places_.empty() || std::any_of(places_.begin(), places_.end(), [&](const std::string& place) { return path_within(place, path); });
    }

    // Whether a file is a link, or in a folder behind one.
    bool leads_away(const std::string& path) {
        const std::string parent = path.substr(0, path.rfind('/'));
        const auto [known, is_new] = behind_link_.try_emplace(parent, false);  // the list goes back and forth between folders
        if (is_new) {
            const std::string below = path_below(read_.base, parent);
            known->second = !same_path(real_path(parent).path, below.empty() ? real_path(read_.base).path : join_path(real_path(read_.base).path, below));
        }
        struct stat st {};
        return known->second || (lstat(path.c_str(), &st) == 0 && S_ISLNK(st.st_mode));
    }

    const FileRules& all_;
    const FolderRead& read_;
    const int64_t deadline_ms_;
    FileRules base_rules_;
    bool submodule_ = false;  // the next path is one
    int paths_left_ = 0;      // that belong to the last entry of git diff --raw
    bool old_name_ = false;   // the next path is that of a file before it was renamed
    std::vector<std::string> places_;  // that the command names, in each spelling
    struct Place {
        std::string start;  // of the paths in the list
        FileRules rules;
    };
    std::vector<Place> rg_places_;
    std::map<std::string, bool> behind_link_;  // folders
    std::set<std::string> visited_;   // real paths of folders
    std::vector<std::string> links_;  // to folders that are next
    size_t listed_ = 0;
    bool late_ = false;
    std::optional<ClosedFile> found_;
};

}  // namespace folder_reads_detail

bool goes_into_folders(const std::vector<std::string>& words) { return folder_reads_detail::goes_into_folders(words); }

bool reads_no_files(std::string_view program) { return folder_reads_detail::in_list(folder_reads_detail::kReadNoFiles, program); }

bool ProgramCall::has(std::string_view names) const {
    return std::any_of(flags.begin(), flags.end(), [&](const Flag& flag) { return folder_reads_detail::in_list(names, flag.name); });
}

std::vector<std::string> ProgramCall::values(std::string_view names) const {
    std::vector<std::string> out;
    for (const Flag& flag : flags) {
        if (folder_reads_detail::in_list(names, flag.name)) out.push_back(flag.value);
    }
    return out;
}

std::string FolderRead::key() const {
    std::string out = folder;
    const auto add = [&](const std::vector<std::string>& texts) {
        for (const std::string& text : texts) (out += text) += '\0';
        out += '\1';
    };
    add({"", typed, base, std::to_string(levels)});
    for (const bool flag : {content, itself, files, folders, links, hidden, follows_links, unknown, may_ask, choice.only_any_case, choice.not_any_case}) out += flag ? '1' : '0';
    for (const auto* texts : {&choice.only, &choice.only_path, &choice.not_names, &choice.not_paths, &choice.not_folders, &choice.not_into, &ask, &below}) add(*texts);
    return out;
}

std::vector<FolderRead> folder_reads(const ProgramCall& call, const std::string& folder) {
    std::vector<FolderRead> out = folder_reads_detail::all_reads(call, folder);
    if (call.readers.files) out = folder_reads_detail::with_content(std::move(out));
    for (FolderRead& read : out) {
        // Some of these names are those of folders.
        if (!call.readers.folders || !read.folders || !read.ask.empty()) continue;
        read.levels = -1;
        read.follows_links = true;
        read.choice = {};
    }
    if (!call.understood) {
        for (FolderRead& read : out) read.choice = {};
    }
    if (!call.understood && !out.empty() && out[0].ask.empty() && !out[0].itself) {
        // What looks like a folder can be the value of a flag.
        out.push_back(out[0]);
        out.back().typed = ".";
        out.back().expands = false;
    }
    return out;
}

std::string closed_file_in_words(const ClosedFile& file, const std::string& workspace_dir, bool with_path) {
    const PermissionRule& rule = file.rule;
    const std::string by = std::string(": ") + permission_effect_name(rule.effect) + " " + (rule.tool_pattern.empty() ? "*" : rule.tool_pattern) + " " +
                           (rule.target_pattern.empty() ? "**" : rule.target_pattern);
    const std::string verb = file.content ? "reading " : "listing ";
    std::string out = rule.effect == PermissionEffect::Deny ? "a rule forbids " + verb : "a rule says to ask before " + verb;
    if (file.why == ClosedFile::Why::TooMany) return out + "some files, and looking for them here takes too long" + by;
    if (file.why == ClosedFile::Why::Unknown) return out + "some files, and this command may show them" + by;
    if (!with_path) return out + "a file that this command shows" + by;
    const std::string path = plain_path(file.path);
    const std::string workspace = path_within(workspace_dir, path) ? workspace_dir : real_path(workspace_dir).path;
    const std::string name = path_below(workspace, path);
    return out + (name.empty() ? path : name) + by;
}

std::optional<ClosedFile> find_closed_file(const FileRules& rules, const FolderRead& read, int64_t deadline_ms) {
    if (!rules.any()) return std::nullopt;
    return folder_reads_detail::Search(rules, read, deadline_ms).run();
}

std::optional<ClosedFile> FolderLookups::find(const FileRules& rules, const FolderRead& read) {
    if (!rules.any()) return std::nullopt;
    const std::string by = rules.key();
    std::lock_guard<std::mutex> lock(mu_);
    const std::string key = by + '\2' + read.key();
    if (const auto known = found_.find(key); known != found_.end()) return known->second;
    int64_t& spent = spent_ms_[by];
    const int64_t start = unix_now_ms();
    std::optional<ClosedFile> out = find_closed_file(rules, read, start + max_ms_ - spent);
    spent = std::min(spent + unix_now_ms() - start, max_ms_);
    return found_[key] = std::move(out);
}

}  // namespace proteus
