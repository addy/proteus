#include "security/delete_guard.hpp"

#include "core/result.hpp"
#include "security/path_policy.hpp"
#include "security/permissions.hpp"
#include "security/shell_scan.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <sys/stat.h>
#include <utility>
#include <vector>

namespace proteus {

namespace delguard {

constexpr const char* kWorkspace = "the workspace";

struct Protected {
    std::string path;
    std::string what;
};

static bool letter(char c) { return std::isalpha(static_cast<unsigned char>(c)) != 0; }

static bool among(const char* list, std::string_view word) {
    if (word.empty()) return false;
    std::string_view l(list);
    for (size_t p = l.find(word); p != std::string_view::npos; p = l.find(word, p + 1)) {
        size_t e = p + word.size();
        if ((p == 0 || l[p - 1] == ' ') && (e == l.size() || l[e] == ' ')) return true;
    }
    return false;
}

static std::string home_folder(bool windows) {
    for (const char* n : {windows ? "USERPROFILE" : "HOME", windows ? "HOME" : "USERPROFILE"}) {
        if (const char* v = std::getenv(n); v && *v) return plain_path(v);
    }
    return "";
}

// The part of a path that isn't a name: "/", "C:/", or 0 for a relative path.
static size_t root_of(std::string_view p) {
    if (p.size() >= 2 && letter(p[0]) && p[1] == ':') return p.size() >= 3 && p[2] == '/' ? 3 : 2;
    return p.starts_with('/') ? 1 : 0;
}

struct Guard {
    std::vector<Protected> kept;
    std::string home;

    Guard(const ShellContext& ctx, const std::string& main_workspace) : home(home_folder(ctx.windows)) {
        add_with_parents(home, "the home folder");
        add_with_parents(ctx.workspace_dir, kWorkspace);
        add_with_parents(main_workspace, kWorkspace);
    }

    void add_with_parents(const std::string& folder, const std::string& what) {
        if (folder.empty()) return;
        for (std::string p : {plain_path(folder), real_path(folder).path}) {
            std::string label = what;
            while (root_of(p) != 0 && p.size() > root_of(p)) {
                kept.push_back({p, label});
                label = "a folder that contains " + what;
                size_t slash = p.find_last_of('/');
                p = p.substr(0, slash < root_of(p) ? root_of(p) : slash);
            }
        }
    }

    // A name that matches everything in its folder: *, .*, *.*, {*,.*}, .[!.]*
    static bool matches_all(std::string_view name) {
        if (name.find('*') == std::string_view::npos) return false;
        for (char c : name) {
            if (!std::strchr("*.?[]!^{},", c)) return false;
        }
        return true;
    }

    // With `spares`, the command leaves something out by name. That is a usual way to empty a workspace.
    std::string check(std::string target, const std::string& cwd, bool windows, std::string_view shell,
                      bool spares) const {
        target = trim(target);
        if (target.empty() || target.find("$()") != std::string::npos) return "";
        for (char& c : target) {
            if (c == '\\') c = '/';
        }
        if (target.starts_with("//?/")) target = target.substr(4);
        if (target.starts_with("/cygdrive/") && target.size() >= 11) target = target.substr(9);
        if (target == "~" || target.starts_with("~/")) {
            if (home.empty()) return "";
            target = home + target.substr(1);
        } else if (target.starts_with("~+")) {
            target = "." + target.substr(2);
        }
        if (target.find('$') != std::string::npos || target.find('%') != std::string::npos) return "";
        if (root_of(target) == 0 || (root_of(target) == 2 && target.size() > 2)) {
            if (cwd.empty()) return "";
            target = join_path(cwd, target);  // relative to where the command runs
        }
        // `dir/*` empties the folder, which comes to the same thing.
        std::string path = plain_path(target);
        bool contents = target.size() > 1 && target.back() == '/';
        while (path.size() > root_of(path)) {
            size_t slash = path.find_last_of('/');
            if (!matches_all(std::string_view(path).substr(slash + 1))) break;
            path = path.substr(0, slash < root_of(path) ? root_of(path) : slash);
            contents = true;
        }
        if (path.empty()) return "";
        // Windows drives as WSL sees them.
        if (windows && path.size() >= 6 && path.starts_with("/mnt/") && letter(path[5]) &&
            (path.size() == 6 || path[6] == '/')) {
            const char drive = static_cast<char>(std::toupper(static_cast<unsigned char>(path[5])));
            path = plain_path(std::string{drive, ':'} + (path.size() == 6 ? "/" : path.substr(6)));
        }
        if (path == "/") return "\"/\"";
        if (path.size() <= 3 && path.size() >= 2 && letter(path[0]) && path[1] == ':') return "the drive " + path.substr(0, 2);
        // /c, but not in the shells that Windows brings along: there it is a folder.
        if (windows && path.size() == 2 && path[0] == '/' && letter(path[1]) &&
            !among("powershell pwsh cmd nu", shell)) {
            return "the drive " + path;
        }
        // Drives as WSL and macOS mount them.
        if (path.size() == 6 && path.starts_with("/mnt/") && letter(path[5])) return "the drive " + path;
        if (path.starts_with("/Volumes/") && path.find('/', 9) == std::string::npos) return "the drive " + path;

        const bool glob = path.find_first_of("*?") != std::string::npos;
        // Deleting a link removes the link, not what it leads to.
        const size_t last = path.find_last_of('/');
        const std::string real = glob ? path
                                 : contents || last == std::string::npos
                                     ? real_path(path).path
                                     : join_path(real_path(path.substr(0, last < root_of(path) ? root_of(path) : last)).path,
                                                 path.substr(last + 1));
        for (const Protected& k : kept) {
            if (spares && k.what == kWorkspace) continue;
            if (same_path(k.path, path) || same_path(k.path, real)) return k.what + " (" + k.path + ")";
            if (glob && (glob_match(path, k.path) ||
                         (paths_ignore_case() && glob_match(to_lower(path), to_lower(k.path))))) {
                return k.what + " (" + k.path + ")";
            }
        }
        return "";
    }
};

struct Deletion {
    bool recursive = false;
    bool spares = false;  // deletes all but what it names
    std::vector<std::string> targets;
};

// What a filter lets through, the least first.
enum class Passes : uint8_t {
    Named,  // only what it names
    Rest,   // all but what it names
    All,
};

static Passes named(std::string pattern) {
    std::erase(pattern, '/');  // ./* and */* match everything too
    return Guard::matches_all(pattern) ? Passes::All : Passes::Named;
}

static std::string program_name(std::string w) {
    w = to_lower(w);
    if (w.starts_with('^')) w.erase(0, 1);
    size_t slash = w.find_last_of("/\\");
    // rd/s/q has its flags attached.
    if (slash != std::string::npos && !w.starts_with("rd/") && !w.starts_with("rmdir/") &&
        !w.starts_with("del/") && !w.starts_with("erase/")) {
        w = w.substr(slash + 1);
    }
    if (w.ends_with(".exe")) w.resize(w.size() - 4);
    return w;
}

// rm, for bash and the like and for Nushell.
static Deletion unix_rm(const std::vector<std::string>& w) {
    Deletion d;
    bool only_targets = false;
    for (size_t i = 1; i < w.size(); ++i) {
        const std::string& a = w[i];
        if (only_targets || a.size() < 2 || a[0] != '-') {
            d.targets.push_back(a);
        } else if (a == "--") {
            only_targets = true;
        } else if (a[1] == '-') {
            if (a.size() >= 3 && std::string_view("--recursive").starts_with(a)) d.recursive = true;
        } else if (a.find_first_of("rR") != std::string::npos) {
            d.recursive = true;
        }
    }
    return d;
}

// The items of a list in PowerShell: `a, b` may be one word or several.
static std::vector<std::string> list_items(std::string_view word) {
    std::vector<std::string> out;
    for (size_t at = 0; at < word.size();) {
        const size_t end = std::min(word.find(',', at), word.size());
        if (end > at) out.emplace_back(word.substr(at, end - at));
        at = end + 1;
    }
    return out;
}

// Reads -Filter, -Include or -Exclude and moves `i` to the end of its value. nullopt for anything else.
static std::optional<Passes> ps_filter(const std::vector<std::string>& w, size_t& i) {
    const size_t colon = w[i].find(':');
    const std::string name = to_lower(w[i].substr(0, colon));
    const bool leaves_out = name.size() >= 3 && std::string_view("-exclude").starts_with(name);
    if (!leaves_out && !(name.size() >= 3 && std::string_view("-filter").starts_with(name)) &&
        !(name.size() >= 4 && std::string_view("-include").starts_with(name))) {
        return std::nullopt;
    }
    std::string value = colon == std::string::npos ? "" : w[i].substr(colon + 1);
    // A list may be several words: a, b
    for (bool more = value.empty(); i + 1 < w.size() && (more || value.ends_with(',') || w[i + 1].starts_with(','));) {
        value += w[++i];
        more = false;
    }
    if (leaves_out) return Passes::Rest;
    Passes out = Passes::Named;
    for (const std::string& item : list_items(value)) out = std::max(out, named(item));
    return out;
}

static Deletion filtered(Deletion d, Passes passes) {
    if (passes == Passes::Named) d.targets.clear();
    d.spares = d.spares || passes == Passes::Rest;
    return d;
}

// Remove-Item and its aliases. `piped` is what Get-ChildItem or Get-Item handed over.
static Deletion remove_item(const std::vector<std::string>& w, const Deletion& piped) {
    Deletion d;
    Passes passes = Passes::All;
    for (size_t i = 1; i < w.size(); ++i) {
        std::string low = to_lower(w[i]);
        if (low.size() < 2 || low[0] != '-') {
            for (std::string& t : list_items(w[i])) d.targets.push_back(std::move(t));
            continue;
        }
        if (const std::optional<Passes> filter = ps_filter(w, i)) {
            passes = std::min(passes, *filter);
            continue;
        }
        std::string name = low.substr(1, low.find(':') == std::string::npos ? std::string::npos : low.find(':') - 1);
        const bool off = low.ends_with(":$false");
        if (!off && !name.empty() && std::string_view("recurse").starts_with(name)) d.recursive = true;
        else if (name == "rf" || name == "fr") d.recursive = true;
        else if (among("erroraction ea stream", name) && low.find(':') == std::string::npos) ++i;
    }
    if (d.targets.empty() && !piped.targets.empty()) {
        d.targets = piped.targets;
        d.spares = piped.spares;
        d.recursive = d.recursive || piped.recursive;
    }
    return filtered(std::move(d), passes);
}

// Get-ChildItem and Get-Item: the folders they hand over, or folder/* for what is in them.
static Deletion list_item(const std::vector<std::string>& w, bool contents) {
    Deletion d;
    Passes passes = Passes::All;
    bool only_files = false;
    const std::string below = contents ? "/*" : "";
    for (size_t i = 1; i < w.size(); ++i) {
        const std::string flag = to_lower(w[i]);
        if (!flag.starts_with('-')) {
            for (const std::string& t : list_items(w[i])) d.targets.push_back(t + below);
        } else if (const std::optional<Passes> filter = ps_filter(w, i)) {
            passes = std::min(passes, *filter);
        } else if (flag == "-attributes") {
            passes = Passes::Named;
            ++i;
        } else if (flag == "-file") {
            only_files = true;
        } else if (flag.size() > 1 && std::string_view("-recurse").starts_with(flag)) {
            d.recursive = true;
        } else if (among("-erroraction -ea -depth", flag)) {
            ++i;
        }
    }
    if (only_files && !d.recursive) passes = Passes::Named;
    if (d.targets.empty() && contents) d.targets.push_back("./*");  // also for an empty path
    return filtered(std::move(d), passes);
}

// rd /s and del /s
static Deletion cmd_delete(const std::vector<std::string>& w) {
    Deletion d;
    for (size_t i = 0; i < w.size(); ++i) {
        std::string low = to_lower(w[i]);
        size_t slash = i == 0 ? low.find('/') : (low.starts_with('/') ? 0 : std::string::npos);
        if (slash != std::string::npos && (i == 0 || low.size() <= 3 || low.find('/', 1) != std::string::npos)) {
            for (size_t s = slash; s != std::string::npos; s = low.find('/', s + 1)) {
                if (s + 1 < low.size() && low[s + 1] == 's' && (s + 2 == low.size() || low[s + 2] == '/')) {
                    d.recursive = true;
                }
            }
        } else if (i > 0) {
            d.targets.push_back(w[i]);
        }
    }
    return d;
}

// Goes through the tests of `find` the way it does, to see how much of its folders it deletes.
class FindTests {
public:
    FindTests(const std::vector<std::string>& words, size_t from) : w_(words), i_(from) { (void)any_of(Passes::All); }

    std::optional<Passes> deleted() const { return deleted_; }

private:
    bool more() const { return i_ < w_.size(); }
    std::string next() { return more() ? w_[i_++] : std::string(); }

    // What a test turns down. Not everything, even if it lets everything through as far as we know: files
    // and folders count as everything.
    static Passes turned_down(Passes p) {
        return p == Passes::Named ? Passes::Rest : p == Passes::Rest ? Passes::Named : Passes::All;
    }

    // Tests with -o between them. `reach` is what gets as far as here.
    Passes any_of(Passes reach) {
        Passes out = all_of(reach);
        while (more() && among("-o -or ,", w_[i_])) {
            const bool only_the_rest = next() != ",";
            out = std::max(out, all_of(only_the_rest ? std::min(reach, turned_down(out)) : reach));
        }
        return out;
    }

    Passes all_of(Passes reach) {
        Passes out = Passes::All;
        while (more() && !among("-o -or , )", w_[i_])) {
            bool negated = false;
            for (; more() && among("! -not -a -and", w_[i_]); ++i_) negated = negated != among("! -not", w_[i_]);
            const Passes passed = one(std::min(reach, out));
            out = std::min(out, negated ? turned_down(passed) : passed);
        }
        return out;
    }

    Passes one(Passes reach) {
        const std::string test = next();
        if (test == "(") {
            if (++depth_ > 50) i_ = w_.size();
            const Passes passed = any_of(reach);
            --depth_;
            (void)next();  // the closing one
            return passed;
        }
        if (test == "-delete") {
            deleted_ = std::max(deleted_.value_or(reach), reach);
            return Passes::All;
        }
        if (among("-exec -execdir -ok -okdir", test)) {
            std::vector<std::string> run;
            while (more() && w_[i_] != ";" && !(w_[i_] == "+" && w_[i_ - 1] == "{}")) run.push_back(next());
            const bool at_once = next() == "+";  // then the program's answer isn't a test
            run = without_wrappers(std::move(run));
            // Nobody knows how many files another program says yes to.
            if (run.empty() || program_name(run[0]) != "rm") return at_once ? Passes::All : Passes::Rest;
            deleted_ = std::max(deleted_.value_or(reach), reach);
            return Passes::All;
        }
        if (among("-type -xtype", test)) {
            // Links, sockets and the like: what they lead to stays.
            const std::string kinds = next();
            return !kinds.empty() && kinds.find_first_not_of("lpsbcD,") == std::string::npos ? Passes::Named : Passes::All;
        }
        if (among("-name -iname -path -ipath -wholename -iwholename -regex -iregex", test)) return named(next());
        if (among("-mindepth -maxdepth -printf -fprint -fprint0 -fls -regextype", test)) {
            (void)next();
            return Passes::All;
        }
        if (test == "-fprintf") {
            (void)next();
            (void)next();
            return Passes::All;
        }
        if (among("-depth -d -xdev -x -mount -follow -print -print0 -ls -prune -quit -true -daystart -noleaf "
                  "-ignore_readdir_race -warn -nowarn", test)) {
            return Passes::All;
        }
        if (!among("-empty -readable -writable -executable -nouser -nogroup -false", test)) (void)next();  // its value
        return Passes::Named;
    }

    const std::vector<std::string>& w_;
    size_t i_;
    int depth_ = 0;
    std::optional<Passes> deleted_;
};

// find <folders> ... -delete, or with -exec rm
static Deletion find_delete(const std::vector<std::string>& w) {
    Deletion d;
    size_t i = 1;
    while (i < w.size() && among("-L -H -P", w[i])) ++i;
    for (; i < w.size() && !w[i].starts_with('-') && w[i] != "!" && w[i] != "("; ++i) d.targets.push_back(w[i]);
    if (d.targets.empty()) d.targets.push_back(".");
    const std::optional<Passes> passes = FindTests(w, i).deleted();
    d.recursive = passes.has_value();
    return filtered(std::move(d), passes.value_or(Passes::All));
}

// Why a command may run in a folder, the most certain first.
enum class Why : uint8_t {
    Certain,
    Failed,   // a `cd` before it has to fail
    Skipped,  // a `cd` before it has to be skipped
    Lost,     // it isn't clear at all where it runs
};

// A folder that a command may run in.
struct Place {
    std::string path;
    Why why = Why::Certain;
    std::string cd{};       // the one that has to fail, or "" if it is too long to repeat
    std::string unset{};    // a variable without a value that led here
    bool imagined = false;  // doesn't exist now; stands for everything below it as well
};
using Places = std::vector<Place>;

static void add(Places& to, const Place& p) {
    for (Place& t : to) {
        if (t.path != p.path) continue;
        if (p.why < t.why) {
            t.why = p.why;
            t.cd = p.cd;
        }
        if (p.unset.empty()) t.unset.clear();
        t.imagined = t.imagined || p.imagined;
        return;
    }
    to.push_back(p);
}

static Places both(Places a, const Places& b) {
    for (const Place& p : b) add(a, p);
    return a;
}

// The same places, for a command after a `cd` that was skipped.
static Places skipped(Places places) {
    for (Place& p : places) {
        if (p.why == Why::Certain) p.why = Why::Skipped;
    }
    return places;
}

static std::string kind_of(const ShellContext& shell) {
    return !shell.kind.empty() ? shell.kind : shell.windows ? "powershell" : "bash";
}

static bool is_powershell(std::string_view kind) { return kind == "powershell" || kind == "pwsh"; }
static bool is_posix(std::string_view kind) { return !is_powershell(kind) && !among("cmd fish nu", kind); }

// cd.. and cd\ are single words that work in cmd and PowerShell, and so is cd~ in PowerShell 7. cmd takes
// any path like that.
static std::vector<std::string> split_cd(std::vector<std::string> w, std::string_view kind) {
    const std::string low = w.empty() ? "" : to_lower(w[0]);
    if (is_powershell(kind) && low == "cd~") w[0] = "cd";
    const size_t at = low.find_first_of("./\\");
    if (at == std::string::npos) return w;
    if ((kind == "cmd" && among("cd chdir", low.substr(0, at))) || (is_powershell(kind) && among("cd.. cd\\", low))) {
        const std::string rest = w[0].substr(at);
        w[0].resize(at);
        w.insert(w.begin() + 1, rest);
    }
    return w;
}

// A `cd`, pushd or popd, in any shell.
struct Cd {
    std::string to{};     // "" is the home folder
    std::string typed{};  // see Place::cd
    std::string unset{};
    bool back = false;    // to one of the folders before: cd -
    bool push = false;
    bool pop = false;
    bool unsure = false;  // may have no effect even if the folder exists
    bool stops = false;   // nothing else runs if it fails
};

static Cd read_cd(const std::string& prog, const std::vector<std::string>& w, std::string_view kind) {
    Cd cd;
    cd.push = prog == "pushd" || prog == "push-location";
    cd.pop = prog == "popd" || prog == "pop-location";
    bool any_drive = kind != "cmd";
    for (size_t i = 1; i < w.size(); ++i) {
        const std::string& a = w[i];
        if (a.empty()) {
            cd.to = ".";  // cd "" stays where it is
        } else if (kind == "cmd" && to_lower(a) == "/d") {
            any_drive = true;
        } else if (((a[0] == '-' || a[0] == '+') && a.find_first_not_of("0123456789", 1) == std::string::npos) ||
                   among("~- $OLDPWD ${OLDPWD}", a)) {
            cd.back = true;
        } else if (is_powershell(kind) && a[0] == '-') {
            const std::string low = to_lower(a);
            const std::string name = low.substr(0, low.find(':'));
            std::string value = name.size() < low.size() ? low.substr(name.size() + 1) : "";
            if (value.empty() && i + 1 < w.size() &&
                among("-erroraction -ea -warningaction -wa -informationaction -infa -errorvariable -ev "
                      "-warningvariable -wv -outvariable -ov -stackname", name)) {
                value = to_lower(w[++i]);
            }
            if (name == "-erroraction" || name == "-ea") cd.stops = value == "stop";
        } else if (a[0] != '-') {
            // Several words are one name in cmd. Elsewhere they are a mistake, or only the first one counts.
            if (cd.to.empty()) cd.to = a;
            else if (kind == "cmd") cd.to += " " + a;
            else cd.unsure = true;
        }
    }
    if (cd.to.empty() && !cd.back) {
        if (cd.push) cd.back = true;
        if (kind == "cmd" || is_powershell(kind)) cd.unsure = true;  // may stay where it is
    }
    // Without /d, cmd stays on its drive.
    if (!any_drive && !cd.push && root_of(cd.to) >= 2) cd.unsure = true;
    return cd;
}

// Goes through a command line the way its shell does and keeps every folder a command may run in.
// After && a `cd` has worked. Otherwise it may have failed, and then the folder is still the old one.
class FolderTracker {
public:
    FolderTracker(Places start, const Guard& guard) : start_(std::move(start)), home_(guard.home) {
        for (const Protected& k : guard.kept) add(everywhere_, {k.path, Why::Lost});
    }

    // Gets ready for commands[at], or for the end. Returns false after setting `at` back to the start of
    // a loop that may run again from another folder.
    bool reach(const std::vector<ScannedCommand>& commands, size_t& at) {
        static const std::vector<ScannedGroup> kNone;
        const bool end_of_text = at >= commands.size();
        const std::vector<ScannedGroup>& groups = end_of_text ? kNone : commands[at].groups;
        size_t same = 0;
        while (same < levels_.size() && same < groups.size() && groups[same].id == levels_[same].group.id) ++same;
        while (levels_.size() > same) {
            Level& l = levels_.back();
            const Places all = both(l.entered, both(l.aside, both(l.worked, l.failed)));
            if (l.group.repeats && !l.lost && (lost_ || all.size() > l.entered.size())) {
                if (all.size() > kMany || ++repeats_ > 50) lost_ = true;
                at = l.at;
                l = Level(l.group, l.kind, at, lost_ ? everywhere_ : all);
                l.lost = lost_;
                l.moved = true;
                return false;
            }
            leave();
        }
        for (; same < groups.size(); ++same) {
            if (same == 0) {  // the text, or another way to read it
                seen_ = start_;
                pushed_.clear();
                gone_.clear();
                movers_.clear();
            }
            const ScannedGroup& g = groups[same];
            const Places from = same == 0 ? start_ : apart(g) ? look_ahead(g.joined_by) : next(g.joined_by);
            levels_.push_back(Level(g, kind_of(commands[at].shell), at, from));
            levels_.back().lost = lost_;
        }
        return true;
    }

    // Where the next command may run. `op` is what stands before it.
    const Places& next(std::string_view op) {
        Level& l = levels_.back();
        if (goes_on(op)) {
            l.from = l.worked;
        } else if (op == "||") {
            l.from = lost_ ? both(l.failed, everywhere_) : l.failed;
        } else if (op == "|") {
            l.worked = both(l.worked, l.from);
            l.failed = both(l.failed, l.from);
        } else if (op == "else") {
            l.from = l.otherwise;
        } else if (op == "then" || op == "until") {
            const Places yes = op == "then" ? l.worked : l.failed;
            l.aside = both(l.aside, skipped(op == "then" ? l.failed : l.worked));
            start_chain(yes);
        } else {
            Places all = both(l.worked, l.failed);
            if (op == "&" && l.kind != "cmd") all = both(all, l.first);  // that ran in the background
            if (all.size() > kMany) {
                lost_ = true;
                all.clear();
            }
            if (lost_) all = both(all, everywhere_);
            start_chain(all);
        }
        return l.from;
    }

    // A command that stays where it is.
    void stay(std::string_view op) {
        const Places from = levels_.back().from;
        end(op, from, from);
    }

    // Nothing after this command runs, up to the end of its group.
    void stop(std::string_view op) { end(op, {}, {}); }

    // `break` or `continue`. Returns false outside of loops.
    bool leave_loop(std::string_view op) {
        size_t k = levels_.size();
        while (k > 0 && !levels_[k - 1].group.repeats) {
            if (levels_[--k].group.own_shell) return false;
        }
        if (k == 0) return false;
        levels_[k - 1].aside = both(levels_[k - 1].aside, levels_.back().from);
        stop(op);
        return true;
    }

    // Whether this is a function that has a `cd` in it.
    bool moves(const std::string& function) const {
        for (const std::string& m : movers_) {
            if (m == function) return true;
        }
        return false;
    }

    void lose_track(std::string_view op) {
        lost_ = true;
        const Places any = both(levels_.back().from, everywhere_);
        end(op, any, any);
    }

    void move(const Cd& cd, bool negated, std::string_view op) {
        Level& l = levels_.back();
        l.moved = true;
        if (op == "&&") l.failed = skipped(l.failed);
        if (op == "||") l.worked = skipped(l.worked);
        Places worked, failed;
        for (const Place& p : l.from) {
            if (cd.back || cd.pop || cd.unsure) {
                add(worked, p);
                add(failed, p);
            }
            if (cd.back || cd.pop) continue;
            const std::string path = lead(cd.to, p.path);
            const bool there = is_folder(path);
            if (!p.imagined || !path_within(p.path, path)) {
                add(worked, {path, p.why, p.cd, cd.unset.empty() ? p.unset : cd.unset, !there});
            }
            // `missing/..` fails, although what it comes to is there.
            if (!cd.stops && (!there || !is_folder(typed_path(cd.to, p.path)))) {
                add(failed, {p.path, Why::Failed, cd.typed, p.unset, p.imagined});
            }
            if (p.imagined) add(worked, p);
        }
        if (cd.back) worked = both(worked, seen_);
        if (cd.pop) worked = both(worked, pushed_);
        if (cd.push) remember(pushed_, l.from);
        remember(seen_, worked);
        if (negated) end(op, failed, worked);
        else end(op, worked, failed);
    }

    void deleted(const std::string& path) { gone_.push_back(path); }

    // The folder that `to` means for a command in `from`.
    std::string lead(const std::string& to, const std::string& from) const {
        return plain_path(typed_path(to, from));
    }

private:
    static constexpr size_t kMany = 24;

    struct Level {
        Level(ScannedGroup g, std::string shell, size_t first_command, const Places& start)
            : group(std::move(g)), kind(std::move(shell)), at(first_command), entered(start), first(start),
              from(start), worked(start) {}

        ScannedGroup group;
        std::string kind;
        size_t at;          // its first command
        Places entered;     // where it starts
        Places first;       // where the current chain of && and || started
        Places from;        // where its last command ran
        Places worked;      // where that leaves us if it worked
        Places failed;      // and if it failed, or one before it did
        Places aside;       // where a condition wasn't met or a loop was left early
        Places otherwise;   // where an `else` starts
        Places branches;    // where the branches so far end
        std::string if_op;  // what stands before the first branch, and the state then
        Places if_from, if_worked, if_failed;
        bool moved = false;
        bool lost = false;  // it wasn't clear where it starts
    };

    // Whether this is a part of a command that can't lead the command itself somewhere else.
    static bool apart(const ScannedGroup& g) { return g.in_command && g.own_shell; }

    // next() without going on
    Places look_ahead(std::string_view op) {
        const Level now = levels_.back();
        const Places from = next(op);
        levels_.back() = now;
        return from;
    }

    // PowerShell runs a pipeline in one shell, so a `cd` in it stays. Nushell stops at the first error.
    bool goes_on(std::string_view op) const {
        const std::string& kind = levels_.back().kind;
        return op == "&&" || (op == "|" && is_powershell(kind)) || (kind == "nu" && (op == ";" || op == "\n"));
    }

    void remember(Places& folders, const Places& more) const {
        folders = both(folders, more);
        if (folders.size() > 2 * kMany) folders = everywhere_;
    }

    void start_chain(const Places& from) {
        Level& l = levels_.back();
        l.first = l.from = from;
        l.worked.clear();
        l.failed.clear();
    }

    void end(std::string_view op, const Places& worked, const Places& failed) {
        Level& l = levels_.back();
        if (goes_on(op)) {
            l.worked = worked;
            l.failed = both(l.failed, failed);
        } else if (op == "||") {
            l.worked = both(l.worked, worked);
            l.failed = failed;
        } else if (op == "|") {
            l.worked = both(both(l.worked, worked), l.from);
            l.failed = both(both(l.failed, failed), l.from);
        } else {
            l.worked = worked;
            l.failed = failed;
        }
    }

    void leave() {
        const Level done = std::move(levels_.back());
        levels_.pop_back();
        if (levels_.empty() || apart(done.group)) return;
        Level& l = levels_.back();
        const Places before = l.from;
        Places ended = both(done.worked, both(done.failed, done.aside));
        Places otherwise = done.aside;
        if (!done.group.function.empty()) {  // that was only its definition
            if (done.moved) movers_.push_back(done.group.function);
            ended = before;
        } else if (done.group.own_shell) {
            ended = before;
        } else {
            l.moved = l.moved || done.moved;
            // Of a `case` each branch starts in the same place. Elsewhere it isn't that clear.
            if (done.group.skipped) otherwise = is_posix(done.kind) ? before : both(before, ended);
        }
        if (done.group.joined_by == "else") {
            l.from = l.if_from;  // take back what the branch before it did: only one of them runs
            l.worked = l.if_worked;
            l.failed = l.if_failed;
        } else {
            l.if_op = done.group.joined_by;
            l.if_from = l.from;
            l.if_worked = l.worked;
            l.if_failed = l.failed;
            l.branches.clear();
        }
        l.branches = both(l.branches, ended);
        const Places now = both(l.branches, skipped(otherwise));
        end(l.if_op, now, now);
        l.otherwise = otherwise;
    }

    std::string typed_path(std::string to, const std::string& from) const {
        for (char& ch : to) {
            if (ch == '\\') ch = '/';
        }
        if (to.empty() || to == "~" || to.starts_with("~/")) to = home_ + (to.empty() ? "" : to.substr(1));
        return root_of(to) != 0 ? to : join_path(from, to);
    }

    bool is_folder(const std::string& path) const {
        for (const std::string& g : gone_) {
            if (path_within(g, path)) return false;
        }
        struct stat st {};
        return stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
    }

    Places start_;
    std::string home_;
    std::vector<Level> levels_;
    Places seen_;                      // every folder so far
    Places pushed_;                    // every folder that pushd left
    std::vector<std::string> gone_;    // deleted earlier in the same command line
    std::vector<std::string> movers_;  // functions with a `cd` in them
    int repeats_ = 0;
    // There were too many folders to tell them apart. From then on, whatever isn't tied to a `cd` with
    // && may run in any of the protected ones.
    bool lost_ = false;
    Places everywhere_;
};

static std::string explain(const std::string& what, const Place& p, const std::string& unset,
                           std::string_view kind) {
    if (!unset.empty()) {
        return unset + " has no value, so this would delete " + what +
               ". Every command starts in a new shell, so set the variable in the same command.";
    }
    const std::string name_it = ". Name what you want to delete more exactly.";
    if (p.why == Why::Skipped) return "if the `cd` before it is skipped, this would delete " + what + name_it;
    if (p.why == Why::Lost) return "it isn't clear which folder this runs in, and it may delete " + what + name_it;
    if (p.why == Why::Certain) return "this would delete " + what + name_it;

    // Windows PowerShell has no &&.
    const bool stop = kind == "powershell";
    const bool repeat = !p.cd.empty() && !(stop && to_lower(p.cd).find(" -e") != std::string::npos);
    std::string out = "if " + (p.cd.empty() ? "the `cd` before it" : "`" + p.cd + "`") + " fails, this would delete " + what + ". ";
    if (repeat) out += "Write `" + p.cd + (stop ? " -ErrorAction Stop; ...`" : " && ...`");
    else out += stop ? "Give that `cd` the option `-ErrorAction Stop`" : "Join them with `&&`";
    return out + ", so that nothing else runs then.";
}

}  // namespace delguard

std::string why_delete_is_refused(std::string_view cmd, const ShellContext& ctx,
                                  const std::string& main_workspace) {
    using namespace delguard;
    // Most commands don't delete anything.
    std::string low = to_lower(cmd);
    bool maybe = false;
    for (const char* w : {"rm", "rd", "ri", "del", "erase", "remove-item", "-delete", "$'"}) {
        maybe = maybe || low.find(w) != std::string::npos;
    }
    if (!maybe) return "";

    const Guard guard(ctx, main_workspace);
    const std::string cwd = ctx.cwd.empty() ? ctx.workspace_dir : ctx.cwd;
    Places start;
    add(start, {plain_path(cwd)});
    add(start, {real_path(cwd).path});
    FolderTracker folders(std::move(start), guard);
    Deletion piped;  // what goes down the pipe to be deleted
    const std::vector<ScannedCommand> commands = scan_shell_commands(cmd, ctx, true);
    for (size_t at = 0; at <= commands.size(); ++at) {
        while (!folders.reach(commands, at)) {}
        if (at == commands.size()) break;
        const ScannedCommand& c = commands[at];
        const std::string kind = kind_of(c.shell);
        const bool ps = is_powershell(kind);
        const std::string& op = c.joined_by;
        const Places from = folders.next(op);
        if (op != "|") piped = {};

        std::vector<std::string> w = without_wrappers(c.words);
        const size_t wrappers = c.words.size() - w.size();
        w = split_cd(std::move(w), kind);
        const std::string prog = w.empty() ? "" : program_name(w[0]);
        bool negated = false;
        bool other_process = false;
        for (size_t i = 0; i < wrappers; ++i) {
            if (among("! not", c.words[i])) negated = !negated;
            if (among("sudo doas env nice ionice timeout stdbuf xargs nohup setsid winpty caffeinate exec busybox",
                      c.words[i])) {
                other_process = true;
            }
        }
        const bool drive = w.size() == 1 && w[0].size() == 2 && letter(w[0][0]) && w[0][1] == ':';
        if (drive || among("cd chdir pushd popd set-location sl push-location pop-location", prog)) {
            Cd cd = drive ? Cd{.to = w[0] + "/"} : read_cd(prog, w, kind);
            if (drive || other_process) cd.unsure = true;
            if (!c.unset.empty()) cd.unset = c.unset[0];
            const size_t written = c.source.find(w[0]);
            if (written != std::string::npos && c.source.size() <= 80 && c.source.find('\n') == std::string::npos) {
                cd.typed = c.source.substr(written);
            }
            folders.move(cd, negated, op);
            continue;
        }
        if (!w.empty() && folders.moves(w[0])) {
            folders.lose_track(op);
            continue;
        }
        bool in_function = ps;
        for (const ScannedGroup& g : c.groups) in_function = in_function || !g.function.empty();
        if (!other_process && (prog == "exit" || (in_function && prog == "return") || (ps && prog == "throw"))) {
            folders.stop(op);
            continue;
        }
        if (among("break continue", prog) && folders.leave_loop(op)) continue;
        folders.stay(op);
        if (ps && among("get-childitem gci dir ls get-item gi", prog)) {
            piped = list_item(w, !among("get-item gi", prog));
            continue;
        }

        Deletion d;
        if (ps && among("remove-item ri rm rmdir rd del erase", prog)) {
            d = remove_item(w, piped);
        } else if (prog == "rm") {
            d = unix_rm(w);
        } else if (prog.starts_with("rd") || prog.starts_with("rmdir") || prog.starts_with("del") ||
                   prog.starts_with("erase")) {
            if (kind == "cmd") d = cmd_delete(w);
        } else if (prog == "find") {
            d = find_delete(w);
        }
        piped = {};
        if (!d.recursive) continue;
        std::erase(d.targets, "");  // from a variable without a value
        const Place* worst = nullptr;
        std::string what;
        for (const Place& p : from) {
            for (const std::string& t : d.targets) {
                const std::string hit = guard.check(t, p.path, ctx.windows, kind, d.spares);
                if (hit.empty() || (worst != nullptr && worst->why <= p.why)) continue;
                worst = &p;
                what = hit;
            }
        }
        if (worst != nullptr) return explain(what, *worst, c.unset.empty() ? worst->unset : c.unset[0], kind);
        if (d.spares) continue;  // the folder itself stays
        for (const Place& p : from) {
            for (const std::string& t : d.targets) folders.deleted(folders.lead(t, p.path));
        }
    }
    return "";
}

}  // namespace proteus
