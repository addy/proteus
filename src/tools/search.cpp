#include "tools/search.hpp"

#include "core/file_walk.hpp"
#include "core/glob_pattern.hpp"
#include "core/process_util.hpp"
#include "core/replay.hpp"
#include "libregexp.h"
#include "quickjs.h"
#include "security/path_policy.hpp"
#include "tools/text_format.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <set>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace proteus {
namespace search_detail {

constexpr size_t kMaxListedFiles = 500;
constexpr int64_t kMaxSearchedBytes = 4 * 1024 * 1024;

std::string number_of(size_t n, std::string_view one, std::string_view many) {
    return std::to_string(n) + " " + std::string(n == 1 ? one : many);
}

// Such as "a, b, c, …", with at most `max` names.
std::string some_names(const std::vector<std::string>& names, size_t max) {
    std::string out;
    for (size_t i = 0; i < names.size() && i < max; ++i) out += (i > 0 ? ", " : "") + names[i];
    return names.size() > max ? out + ", …" : out;
}

bool is_home_folder(const std::string& folder) {
    for (const char* name : {"HOME", "USERPROFILE"}) {
        const char* home = std::getenv(name);
        if (home && *home && same_path(home, folder)) return true;
    }
    return false;
}

// Turns an absolute pattern into one for paths below `folder`, if it leads there.
std::string pattern_below(const std::string& folder, std::string pattern) {
    if (process_is_windows_host()) {
        std::replace(pattern.begin(), pattern.end(), '\\', '/');
        const bool absolute = pattern.starts_with('/') || pattern.find(":/") == 1;
        return absolute ? path_below(folder, pattern) : pattern;
    }
    return pattern.starts_with(folder + "/") ? pattern.substr(folder.size() + 1) : pattern;
}

// One search: where it looks, and what it leaves out.
class Search {
public:
    // `reads` says whether the answer shows what is in the files, not only their names.
    Search(const ToolRuntime& rt, std::string path, bool reads) : rt_(rt) {
        while (path.starts_with("./")) path.erase(0, 2);
        if (path == ".") path.clear();
        base_ = resolve_workspace_path(rt.workspace_dir, path);
        if ((base_ + "/").find("/../") != std::string::npos) base_ = real_path(base_).path;  // up from where a link leads
        shown_base_ = path_below(rt.workspace_dir, base_);
        // The same spelling as for a path that is relative to the workspace.
        if (path_within(rt.workspace_dir, base_)) base_ = resolve_workspace_path(rt.workspace_dir, shown_base_);
        real_base_ = path_below(real_path(rt.workspace_dir).path, real_path(base_).path);
        // Files that may hold secrets are passed over, unless the user agreed to search this very folder.
        const bool secret = is_secret("");
        skip_secrets_ = rt.exclude_sensitive_files || (reads && !secret);
        if (rt.dry_run_overlay) {
            is_file_ = rt.dry_run_overlay->has_virtual_file(base_);
            for (const std::string& staged : rt.dry_run_overlay->staged_paths()) {
                const std::string file = normalize_slashes(staged);
                if (file.starts_with(base_ + "/")) staged_.insert(file);
            }
        }

        struct stat st {};
        if (rt.exclude_sensitive_files && secret) {
            error_ = "'" + path + "' may hold secrets and can't be searched.";
        } else if (is_file_ || !staged_.empty()) {
            // Exists in the dry run, if not on disk.
        } else if (stat(base_.c_str(), &st) != 0) {
            error_ = errno == ENOENT || errno == ENOTDIR
                         ? "'" + path + "' doesn't exist. Paths are relative to " + plain_path(rt.workspace_dir) + "."
                         : "'" + path + "' can't be searched: " + std::strerror(errno);
        } else if (S_ISREG(st.st_mode)) {
            is_file_ = true;
        } else if (!S_ISDIR(st.st_mode)) {
            error_ = "'" + path + "' is neither a file nor a folder.";
        } else if (access(base_.c_str(), R_OK) != 0) {
            error_ = "'" + path + "' can't be read: " + std::strerror(errno);
        }
    }

    const std::string& error() const { return error_; }
    bool is_file() const { return is_file_; }

    // Turns an absolute pattern into one for paths below the folder. A pattern can't lead out of the
    // folder, because the user approves a search by its 'path'.
    Status fit(std::string& pattern) const {
        pattern = pattern_below(base_, std::move(pattern));
        const bool absolute = pattern.empty() || pattern.starts_with('/') || pattern.find(":/") == 1;
        if (!absolute && ("/" + pattern + "/").find("/../") == std::string::npos) return Status::Ok();
        return Status::Err("the pattern leads out of the folder. Name the folder to search as 'path'.");
    }

    // Where a file is, and its name in the answer: relative to the workspace, or absolute outside of it.
    // `rel` is its path below the folder, or empty if the search is about a single file.
    std::string path(const std::string& rel) const { return join_path(base_, rel); }
    std::string shown(const std::string& rel) const { return join_path(shown_base_, rel); }

    // Visits the file or the files in the folder, also those that exist only in a dry run. The search
    // ends when `visit` returns false.
    void each_file(FileWalkOptions options, const std::function<bool(const std::string& rel)>& visit) {
        if (is_file_) {
            (void)visit("");
            return;
        }
        options.workspace = normalize_slashes(rt_.workspace_dir);
        options.max_files = rt_.search_limits.max_files;
        if (is_home_folder(base_)) {
            options.max_files = std::min<size_t>(options.max_files, 2000);
            options.max_depth = 3;
        }
        max_depth_ = options.max_depth;
        options.deadline_ms = unix_now_ms() + rt_.search_limits.max_ms;
        options.should_cancel = rt_.should_cancel;
        if (skip_secrets_) {
            options.skip = [this, relevant = options.relevant](const std::string& rel, bool) {
                if (!is_secret(rel)) return false;
                staged_.erase(path(rel));
                if (!relevant || relevant(rel)) secrets_.push_back(shown(rel));
                return true;
            };
        }
        walk_ = walk_files(base_, options, [&](const std::string& rel) {
            staged_.erase(path(rel));
            return visit(rel);
        });
        if (walk_.end != FileWalkReport::End::Complete) return;
        for (const std::string& staged : std::exchange(staged_, {})) {
            const std::string rel = staged.substr(base_.size() + 1);
            ++walk_.files;
            if (options.relevant && !options.relevant(rel)) continue;
            if (options.skip && options.skip(rel, false)) continue;
            if (!visit(rel)) return;
        }
    }

    // How many files the search looked at.
    size_t files() const { return is_file_ ? 1 : walk_.files; }

    std::vector<std::string> too_large;
    std::vector<std::string> unreadable;
    size_t binary = 0;

    // The last lines of the answer: why the search ended early, and what it left out.
    std::string notes(std::string_view verb, bool found) const {
        using End = FileWalkReport::End;
        std::string out;
        const std::string rest = " Name a smaller folder as 'path' to search the rest.)\n";
        if (walk_.end == End::TooManyFiles) {
            out += "(stopped after " + number_of(walk_.files, "file", "files") + "." + rest;
        } else if (walk_.end == End::OutOfTime) {
            out += "(out of time after " + number_of(walk_.files, "file", "files") + "." + rest;
        } else if (walk_.end == End::Cancelled) {
            out += "(interrupted after " + number_of(walk_.files, "file", "files") + ")\n";
        }

        std::vector<std::string> parts;
        auto add = [&](size_t n, std::string_view one, std::string_view many, const std::vector<std::string>& names = {}) {
            if (n > 0) parts.push_back(number_of(n, one, many) + (names.empty() ? "" : " (" + some_names(names, 3) + ")"));
        };
        std::vector<std::pair<size_t, std::string>> by_count;
        size_t folders = 0;
        for (const auto& [name, count] : walk_.ignored_folders) {
            by_count.emplace_back(count, name);
            folders += count;
        }
        std::stable_sort(by_count.begin(), by_count.end(),
                         [](const auto& a, const auto& b) { return a.first > b.first; });
        std::vector<std::string> names;
        for (auto& [count, name] : by_count) {
            if (!rt_.exclude_sensitive_files || !is_sensitive_secret_path(name)) names.push_back(std::move(name));
        }
        add(folders, "ignored folder", "ignored folders", names);
        add(walk_.ignored_files, "ignored file", "ignored files");
        add(too_large.size(), "file over 4 MiB", "files over 4 MiB", too_large);
        add(binary, "binary file", "binary files");
        add(walk_.links, "symbolic link", "symbolic links");
        add(unreadable.size() + walk_.unreadable_folders, "file or folder that can't be read",
            "files or folders that can't be read", unreadable);
        const std::string deep = " more than " + number_of(static_cast<size_t>(max_depth_), "level", "levels") + " down";
        add(walk_.too_deep, "folder" + deep, "folders" + deep);
        if (!parts.empty()) {
            out += "(" + std::string(verb) + ": ";
            for (size_t i = 0; i < parts.size(); ++i) out += (i > 0 ? ", " : "") + parts[i];
            if (!found && folders > 0) out += ". Name an ignored folder as 'path' to search it";
            out += ")\n";
        }
        if (!secrets_.empty() && !rt_.exclude_sensitive_files) {
            out += "(not searched, may hold secrets: " + some_names(secrets_, 5) + ". Name one as 'path' to ask for it.)\n";
        }
        return out;
    }

private:
    // Also checks where the file really is, if the folder was reached through a link.
    bool is_secret(const std::string& rel) const {
        return is_sensitive_secret_path(shown(rel)) ||
               (real_base_ != shown_base_ && is_sensitive_secret_path(join_path(real_base_, rel)));
    }

    const ToolRuntime& rt_;
    std::string base_;
    std::string shown_base_;
    std::string real_base_;  // like shown_base_, after following links
    std::string error_;
    bool is_file_ = false;
    bool skip_secrets_ = false;
    std::vector<std::string> secrets_;  // files and folders that were passed over
    std::set<std::string> staged_;  // files of a dry run that the walk hasn't seen yet
    int max_depth_ = 0;
    FileWalkReport walk_;
};

// The 'glob' argument of grep: a pattern for file names or, with a slash, for paths. With a ! in front
// it stands for all other files.
class FileFilter {
public:
    FileFilter(std::string pattern, const std::string& workspace) : active_(!pattern.empty()), others_(pattern.starts_with('!')) {
        if (others_) pattern.erase(0, 1);
        pattern_ = GlobPattern(fold_case(pattern_below(workspace, std::move(pattern))), GlobStyle::Search);
    }

    bool valid() const { return pattern_.valid(); }
    bool fits(const std::string& rel, const std::string& shown) const {
        if (!active_) return true;
        const std::string path = fold_case(rel);
        return (pattern_.matches(path.substr(path.rfind('/') + 1)) || pattern_.matches(path) ||
                pattern_.matches(fold_case(shown))) != others_;
    }

private:
    bool active_;
    bool others_;
    GlobPattern pattern_{"", GlobStyle::Search};
};

// A regular expression that is applied to one line at a time.
class LineRegex {
public:
    LineRegex() = default;
    LineRegex(const LineRegex&) = delete;
    LineRegex& operator=(const LineRegex&) = delete;
    ~LineRegex() {
        if (code_) lre_realloc(ctx_, code_, 0);
        if (ctx_) JS_FreeContext(ctx_);
        if (rt_) JS_FreeRuntime(rt_);
    }

    Status compile(const std::string& pattern, bool ignore_case) {
        rt_ = JS_NewRuntime();
        ctx_ = rt_ ? JS_NewContextRaw(rt_) : nullptr;
        if (!ctx_) return Status::Err("failed to initialize regex engine");
        int length = 0;
        char problem[128]{};
        code_ = lre_compile(&length, problem, sizeof(problem), pattern.c_str(), pattern.size(),
                            ignore_case ? LRE_FLAG_IGNORECASE : 0, ctx_);
        if (!code_) return Status::Err("invalid regex: " + std::string(problem));
        captures_.resize(static_cast<size_t>(std::max(lre_get_capture_count(code_), 1)) * 2);
        return Status::Ok();
    }

    bool matches(std::string_view line) {
        return lre_exec(captures_.data(), code_, reinterpret_cast<const uint8_t*>(line.data()), 0,
                        static_cast<int>(line.size()), 0, ctx_) == 1;
    }

private:
    JSRuntime* rt_ = nullptr;
    JSContext* ctx_ = nullptr;
    uint8_t* code_ = nullptr;
    std::vector<uint8_t*> captures_;
};

// `lower` has no capital letters.
bool contains_ignoring_case(std::string_view text, std::string_view lower) {
    return std::search(text.begin(), text.end(), lower.begin(), lower.end(), [](char a, char b) {
               return static_cast<char>(std::tolower(static_cast<unsigned char>(a))) == b;
           }) != text.end();
}

size_t count_lines(std::string_view text) {
    return static_cast<size_t>(std::count(text.begin(), text.end(), '\n'));
}

// Calls `found` with the number and the text of each line that matches, until it returns false.
bool each_match(std::string_view data, const GrepRequest& req, LineRegex& regex, const std::string& lower,
                const std::function<bool(size_t number, std::string_view line)>& found) {
    size_t number = 1;
    size_t pos = 0;
    while (pos < data.size()) {
        if (!req.regex && !req.ignore_case) {
            // Jumps to the next hit, because most files have none.
            const void* hit = memmem(data.data() + pos, data.size() - pos, req.pattern.data(), req.pattern.size());
            if (!hit) return true;
            const size_t at = static_cast<size_t>(static_cast<const char*>(hit) - data.data());
            const size_t before = data.rfind('\n', at);
            const size_t start = at == 0 || before == std::string_view::npos ? 0 : before + 1;
            number += count_lines(data.substr(pos, std::max(start, pos) - pos));
            pos = std::max(start, pos);
        }
        const size_t nl = data.find('\n', pos);
        std::string_view line = data.substr(pos, nl == std::string_view::npos ? nl : nl - pos);
        if (line.ends_with('\r')) line.remove_suffix(1);
        const bool hit = req.regex         ? regex.matches(line)
                         : req.ignore_case ? contains_ignoring_case(line, lower)
                                           : true;
        if (hit && !found(number, line)) return false;
        if (nl == std::string_view::npos) return true;
        pos = nl + 1;
        ++number;
    }
    return true;
}

}  // namespace search_detail

ToolExecutionResult glob_files(const ToolRuntime& rt, const GlobRequest& req) {
    using namespace search_detail;
    Search search(rt, req.path, false);
    if (!search.error().empty()) return {"Error: " + search.error(), true, "", "allow"};
    if (search.is_file()) {
        return {"Error: '" + req.path + "' is a file. Name a folder as 'path', or leave it out.", true, "", "allow"};
    }

    std::string wanted = req.pattern;
    if (Status st = search.fit(wanted); !st.ok()) return {"Error: " + st.error->message, true, "", "allow"};
    const GlobPattern pattern(fold_case(wanted), GlobStyle::Search);
    if (!pattern.valid()) return {"Error: the pattern has too many alternatives in {}", true, "", "allow"};
    // What the pattern may have been meant to find: files further down, or those in a folder.
    std::string wider = wanted;
    if (wanted.find("**") == std::string::npos) wider.insert(wanted.rfind('/') + 1, "**/");
    const std::string inside = wanted + "/**";
    const GlobPattern wider_pattern(fold_case(wider), GlobStyle::Search);
    const GlobPattern inside_pattern(fold_case(inside), GlobStyle::Search);

    std::string out;
    size_t listed = 0;
    bool any_wider = false;
    bool any_inside = false;
    bool more = false;
    FileWalkOptions options;
    options.links_to_files = true;
    options.relevant = [&](const std::string& rel) {
        const std::string path = fold_case(rel);
        if (pattern.matches(path)) return true;
        any_wider = any_wider || wider_pattern.matches(path);
        any_inside = any_inside || inside_pattern.matches(path);
        return false;
    };
    search.each_file(options, [&](const std::string& rel) {
        more = listed == kMaxListedFiles;
        if (more) return false;
        out += search.shown(rel) + "\n";
        ++listed;
        return true;
    });
    if (more) out += "(stopped after " + std::to_string(listed) + " matching files; there are more)\n";
    if (listed == 0) out = "(no matching files among " + std::to_string(search.files()) + ")\n";
    if (any_wider) out += "(files further down match " + wider + ")\n";
    else if (any_inside && listed == 0) out += "(it matches only folders. " + inside + " lists the files in them)\n";
    return {out + search.notes("not listed", listed > 0), false, "", "allow"};
}

ToolExecutionResult grep_files(const ToolRuntime& rt, const GrepRequest& req) {
    using namespace search_detail;
    LineRegex regex;
    if (req.regex) {
        if (Status st = regex.compile(req.pattern, req.ignore_case); !st.ok()) {
            return {"Error: " + st.error->message, true, "", "allow"};
        }
    }
    Search search(rt, req.path, true);
    if (!search.error().empty()) return {"Error: " + search.error(), true, "", "allow"};

    const FileFilter filter(req.glob, normalize_slashes(rt.workspace_dir));
    if (!filter.valid()) return {"Error: the 'glob' filter has too many alternatives in {}", true, "", "allow"};

    const std::string lower = to_lower(req.pattern);
    std::string out;
    size_t matches = 0;
    size_t searched = 0;
    bool any_file = false;
    bool more = false;
    FileWalkOptions options;
    options.relevant = [&](const std::string& rel) {
        const bool fits = filter.fits(rel, search.shown(rel));
        any_file = any_file || fits;
        return fits;
    };
    search.each_file(options, [&](const std::string& rel) {
        const std::string path = search.path(rel);
        const std::string shown = search.shown(rel);
        std::string data;
        auto staged = rt.dry_run_overlay ? rt.dry_run_overlay->get_virtual_file(path) : std::nullopt;
        if (staged) {
            data = std::move(*staged);
        } else {
            struct stat st {};
            if (!search.is_file() && has_binary_extension(path)) {
                ++search.binary;
                return true;
            }
            if (stat(path.c_str(), &st) == 0 && st.st_size > kMaxSearchedBytes) {
                search.too_large.push_back(shown);
                return true;
            }
            auto raw = OverlayFS::read_raw_file(path);
            if (!raw.ok()) {
                search.unreadable.push_back(shown);
                return true;
            }
            data = std::move(*raw.value);
        }
        if (looks_binary(data)) {
            ++search.binary;
            return true;
        }
        ++searched;
        return each_match(data, req, regex, lower, [&](size_t number, std::string_view line) {
            more = matches == req.max_results;
            if (more) return false;
            out += shown + ":" + std::to_string(number) + ": ";
            out.append(line);
            out += '\n';
            ++matches;
            return true;
        });
    });

    if (more) out += "(stopped after " + number_of(matches, "match", "matches") + "; there are more)\n";
    if (matches == 0) {
        const bool misfit = !req.glob.empty() && !search.is_file() && !any_file;
        out = misfit ? "(no file matches the 'glob' filter " + req.glob + ")\n"
                     : "(no matches in " + number_of(searched, "file", "files") + ")\n";
    }
    return {out + search.notes("not searched", matches > 0), false, "", "allow"};
}

}  // namespace proteus
