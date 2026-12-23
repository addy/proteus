#include "tools/search.hpp"

#include "core/file_read.hpp"
#include "core/file_walk.hpp"
#include "core/glob_pattern.hpp"
#include "core/process_util.hpp"
#include "core/replay.hpp"
#include "core/text_regex.hpp"
#include "security/file_rules.hpp"
#include "security/path_policy.hpp"
#include "tools/line_search.hpp"
#include "tools/text_format.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <optional>
#include <set>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace proteus {
namespace search_detail {

constexpr size_t kMaxListedFiles = 500;
constexpr size_t kMaxSearchedBytes = 4 * 1024 * 1024;  // a larger file is searched only if it is named, part by part
constexpr size_t kMaxShownBytes = 48 * 1024;

bool is_home_folder(const std::string& folder) {
    for (const char* name : {"HOME", "USERPROFILE"}) {
        const char* home = std::getenv(name);
        if (home && *home && same_path(home, folder)) return true;
    }
    return false;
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
        real_folder_ = real_path(base_).path;
        real_base_ = path_below(real_path(rt.workspace_dir).path, real_folder_);
        own_folder_ = real_path(user_config_dir()).path;
        // Files that may hold secrets are passed over, unless the user agreed to search this very folder.
        if (rt.permissions) {
            rules_ = rt.permissions->file_rules(reads ? "grep" : "glob", base_, true, rt.workspace_dir);
            name_rules_ = reads && rules_.any() ? rt.permissions->file_rules("glob", base_, false, rt.workspace_dir) : rules_;
        }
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
        deadline_ms_ = unix_now_ms() + rt_.search_limits.max_ms;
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
        options.deadline_ms = deadline_ms_;
        options.should_cancel = rt_.should_cancel;
        if (rules_.any() && options.relevant) {
            // The answer doesn't tell whether such a file fits, because that could tell its name.
            options.relevant = [this, relevant = std::move(options.relevant)](const std::string& rel) {
                return (access_to(rel) != Access::Open && !may_name(rel)) || relevant(rel);
            };
        }
        if (rt_.exclude_sensitive_files) {  // the answer is as if these files weren't there
            options.relevant = [this, relevant = std::move(options.relevant)](const std::string& rel) {
                const bool secret = is_secret(rel);
                if (secret) ++hidden_;
                return !secret && (!relevant || relevant(rel));
            };
        }
        if (skip_secrets_) {
            // With a filter, the answer names the files that fit, also those in a folder such as .aws.
            const bool enter_folders = options.relevant && !rt_.exclude_sensitive_files;
            options.skip = [this, enter_folders](const std::string& rel, bool is_folder) {
                if (!is_secret(rel) || (is_folder && enter_folders)) return false;
                staged_.erase(path(rel));
                secrets_.push_back(shown(rel));
                return true;
            };
        }
        if (name_rules_.any()) options.may_name = [this](const std::string& rel) { return may_name(rel); };
        if (rules_.any()) {
            options.skip = [this, skip = std::move(options.skip)](const std::string& rel, bool is_folder) {
                return leave_out(rel, is_folder) || (skip && skip(rel, is_folder));
            };
        }
        walk_ = walk_files(base_, options, [&](const std::string& rel) {
            staged_.erase(path(rel));
            return visit(rel);
        });
        if (rt_.exclude_sensitive_files) {
            std::erase_if(walk_.ignored_folders, [](const auto& folder) { return is_sensitive_secret_path(folder.first); });
        }
        if (walk_.end != FileWalkReport::End::Complete) return;
        for (const std::string& staged : std::exchange(staged_, {})) {
            const std::string rel = staged.substr(base_.size() + 1);
            ++walk_.files;
            if (options.relevant && !options.relevant(rel)) continue;
            if (options.skip && options.skip(rel, false)) continue;
            if (!visit(rel)) return;
        }
    }

    // Whether the search may go on in a file.
    bool may_go_on() {
        if (rt_.should_cancel && rt_.should_cancel()) stopped_ = FileWalkReport::End::Cancelled;
        else if (unix_now_ms() > deadline_ms_) stopped_ = FileWalkReport::End::OutOfTime;
        return !stopped_;
    }

    // How many files the search looked at.
    size_t files() const { return is_file_ ? 1 : walk_.files - hidden_; }

    std::vector<std::string> too_large;
    std::vector<std::string> unreadable;
    std::vector<std::string> too_hard;  // lines, such as "a.txt:12"
    size_t binary = 0;
    size_t line = 0;  // the last line that was searched, if the search is about one file

    // The last lines of the answer: why the search ended early, and what it left out.
    std::string notes(std::string_view verb, bool found) const {
        using End = FileWalkReport::End;
        std::string out;
        const End end = stopped_.value_or(walk_.end);
        const std::string done = is_file_ ? "line " + std::to_string(line) : number_of(files(), "file", "files");
        const std::string rest = is_file_ ? ")\n" : ". Name a smaller folder as 'path' to search the rest.)\n";
        if (end == End::TooManyFiles) out += "(stopped after " + done + rest;
        if (end == End::OutOfTime) out += "(out of time after " + done + rest;
        if (end == End::Cancelled) out += "(interrupted after " + done + ")\n";

        std::vector<std::string> parts = ignored_in_words(walk_);
        auto add = [&](size_t n, std::string_view one, std::string_view many, const std::vector<std::string>& names = {}) {
            if (n > 0) parts.push_back(number_of(n, one, many) + (names.empty() ? "" : " (" + some_names(names, 3) + ")"));
        };
        add(too_large.size(), "file over 4 MiB", "files over 4 MiB", too_large);
        add(binary, "binary file", "binary files");
        add(too_hard.size(), "line where the regex ran out of time or memory", "lines where the regex ran out of time or memory", too_hard);
        add(walk_.links, "symbolic link", "symbolic links");
        add(unreadable.size() + walk_.unreadable_folders, "file or folder that can't be read",
            "files or folders that can't be read", unreadable);
        const std::string deep = " more than " + number_of(static_cast<size_t>(max_depth_), "level", "levels") + " down";
        add(walk_.too_deep, "folder" + deep, "folders" + deep);
        if (!parts.empty()) {
            out += "(" + std::string(verb) + ": ";
            for (size_t i = 0; i < parts.size(); ++i) out += (i > 0 ? ", " : "") + parts[i];
            std::string which = !walk_.ignored_folders.empty() ? "an ignored folder" : "";
            if (!too_large.empty()) which += which.empty() ? "a large file" : " or a large file";
            if (!found && !which.empty()) out += ". Name " + which + " as 'path' to search it";
            out += ")\n";
        }
        const std::string offer = ". Name one as 'path' to ask for it.";
        if (forbidden_.any()) out += "(" + std::string(verb) + ", a rule forbids it: " + forbidden_.in_words() + ")\n";
        if (asks_.any()) {
            const bool can_ask = !asks_.names.empty() && !rt_.exclude_sensitive_files;
            out += "(" + std::string(verb) + ", a rule says to ask first: " + asks_.in_words() + (can_ask ? offer : "") + ")\n";
        }
        if (!secrets_.empty() && !rt_.exclude_sensitive_files) {
            out += "(not searched, may hold secrets: " + some_names(secrets_, 5) + offer + ")\n";
        }
        return out;
    }

private:
    using Access = FileRules::Access;

    // What was passed over because of a rule. There can be a rule against telling the names, too.
    struct LeftOut {
        std::vector<std::string> names;
        size_t files = 0;
        size_t folders = 0;

        bool any() const { return !names.empty() || files + folders > 0; }
        std::string in_words() const {
            std::string out = some_names(names, 5);
            if (folders > 0) out += (out.empty() ? "" : ", ") + number_of(folders, "folder", "folders");
            if (files > 0) out += (out.empty() ? "" : ", ") + number_of(files, "file", "files");
            return out;
        }
    };

    Access access_to(const std::string& rel) {
        if (last_ != rel) {
            last_ = rel;
            last_access_ = rules_.file(rel);
        }
        return last_access_;
    }
    bool may_name(const std::string& rel) const { return name_rules_.file(rel) == Access::Open; }

    bool leave_out(const std::string& rel, bool is_folder) {
        const Access found = is_folder ? rules_.folder(rel) : access_to(rel);
        if (found == Access::Open) return false;
        if (!is_folder) {
            ++hidden_;
            staged_.erase(path(rel));
            // A dry run can have more files in a folder that the walk has passed over.
            for (size_t i = rel.find('/'); i != std::string::npos; i = rel.find('/', i + 1)) {
                if (closed_folders_.contains(rel.substr(0, i))) return true;
            }
        } else {
            closed_folders_.insert(rel);
        }
        LeftOut& list = found == Access::Denied ? forbidden_ : asks_;
        if (may_name(rel)) list.names.push_back(shown(rel));
        else ++(is_folder ? list.folders : list.files);
        return true;
    }

    // Also checks where the file really is, if the folder was reached through a link.
    bool is_secret(const std::string& rel) const {
        return is_sensitive_secret_path(shown(rel)) ||
               (real_base_ != shown_base_ && is_sensitive_secret_path(join_path(real_base_, rel))) ||
               is_own_secret_file(own_folder_, join_path(real_folder_, rel));
    }

    const ToolRuntime& rt_;
    std::string base_;
    std::string shown_base_;
    std::string real_base_;    // like shown_base_, after following links
    std::string real_folder_;  // like base_, after following links
    std::string own_folder_;   // where Proteus keeps this user's settings
    std::string error_;
    bool is_file_ = false;
    bool skip_secrets_ = false;
    std::vector<std::string> secrets_;  // files and folders that were passed over
    size_t hidden_ = 0;                 // files that don't count as searched
    FileRules rules_;                   // for this search
    FileRules name_rules_;              // for the names of what it leaves out
    std::string last_ = "/";            // the file that was looked up last,
    Access last_access_ = Access::Open;  // and the answer
    LeftOut forbidden_;
    LeftOut asks_;
    std::set<std::string> closed_folders_;  // that were passed over because of a rule
    std::set<std::string> staged_;  // files of a dry run that the walk hasn't seen yet
    int max_depth_ = 0;
    int64_t deadline_ms_ = 0;
    FileWalkReport walk_;
    std::optional<FileWalkReport::End> stopped_;  // why the search ended inside a file
};

size_t count_lines(std::string_view text) {
    return static_cast<size_t>(std::count(text.begin(), text.end(), '\n'));
}

// Where the line starts that is `lines` lines before the one that starts at `pos`, or 0.
size_t lines_before(std::string_view text, size_t pos, size_t lines) {
    for (; lines > 0 && pos > 0; --lines) pos = pos < 2 ? 0 : text.rfind('\n', pos - 2) + 1;
    return pos;
}

// Whether a regex asks for a line break: as \n, as the character itself, with a set such as [\s\S], or with
// the flag s, which lets a dot stand for it. [^\n] doesn't.
bool has_line_break(std::string_view regex) {
    for (const char* any : {"[\\s\\S]", "[\\S\\s]", "[\\d\\D]", "[\\D\\d]", "[\\w\\W]", "[\\W\\w]"}) {
        if (regex.find(any) != std::string_view::npos) return true;
    }
    const std::string_view flags = regex.substr(0, regex.starts_with("(?") ? regex.find_first_not_of("ims", 2) : 0);
    if (flags.find('s') != std::string_view::npos && regex.substr(flags.size()).starts_with(')')) return true;

    bool none_of = false;  // in [^...]
    for (size_t i = 0; i < regex.size(); ++i) {
        const bool escape = regex[i] == '\\' && i + 1 < regex.size();
        if (escape) ++i;
        if (!none_of && regex[i] == (escape ? 'n' : '\n')) return true;
        if (!escape && regex[i] == '[') none_of = none_of || regex.substr(i + 1).starts_with('^');
        if (!escape && regex[i] == ']') none_of = false;
    }
    return false;
}

// Why a search may have found nothing although the text is there.
std::string hint(const GrepRequest& req) {
    const bool line_break = req.regex ? has_line_break(req.pattern) : req.ignore_case && count_lines(req.pattern) > 0;
    if (line_break) return "(lines are searched one by one, so the pattern can't match a line break)\n";
    if (req.regex) {
        const bool escaped_bar = req.pattern.find("\\|") != std::string::npos;
        return escaped_bar ? "(\\| stands for the character |. To find a or b, write a|b)\n" : "";
    }
    TextRegex signs;
    TextRegex pattern;
    const bool looks_like_regex =
        signs.compile(R"(\\[bBdDsSwW.()[\]{}|*+?^$]|\.[*+]|[\])][*+?]|\[\^|\[(a-z|A-Z|0-9)|\w\|\w|^\^|[^\s({]\$$|\(\?)", false).ok() &&
        signs.find(req.pattern) && pattern.compile(req.pattern, false).ok();
    return looks_like_regex ? "(the pattern was taken as plain text. If it is a regex, set 'regex' to true)\n" : "";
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
    Search search(rt, req.path, true);
    LineMatcher matcher;
    if (const Status st = matcher.compile(req.pattern, req.regex, req.ignore_case, rt.search_limits.max_regex_ms, [&] { return !search.may_go_on(); }); !st.ok()) {
        return {"Error: invalid regex: " + st.error->message, true, "", "allow"};
    }
    if (!search.error().empty()) return {"Error: " + search.error(), true, "", "allow"};

    const FileFilter filter(req.glob, normalize_slashes(rt.workspace_dir));
    if (!filter.valid()) return {"Error: the 'glob' filter has too many alternatives in {}", true, "", "allow"};

    LinePrinter printer(req.context);
    const size_t line_breaks = req.regex || req.ignore_case ? 0 : count_lines(req.pattern);  // in a match
    size_t matches = 0;  // or files with matches, if only those are wanted
    size_t searched = 0;
    bool any_file = req.glob.empty();  // that fits the filter
    bool more = false;
    FileWalkOptions options;
    if (!req.glob.empty()) {
        options.relevant = [&](const std::string& rel) {
            const bool fits = filter.fits(rel, search.shown(rel));
            any_file = any_file || fits;
            return fits;
        };
    }
    search.each_file(options, [&](const std::string& rel) {
        const std::string path = search.path(rel);
        const std::string shown = search.shown(rel);
        std::string text;                    // whole lines: all of the file, or a part of a large one
        std::unique_ptr<LineReader> reader;  // delivers the parts
        auto staged = rt.dry_run_overlay ? rt.dry_run_overlay->get_virtual_file(path) : std::nullopt;
        if (staged) {
            text = std::move(*staged);
        } else {
            if (!search.is_file() && has_binary_extension(path)) {
                ++search.binary;
                return true;
            }
            auto opened = LineReader::open(path);
            if (opened.ok()) reader = std::move(*opened.value);
            if (reader && !search.is_file() && reader->size() > kMaxSearchedBytes) {
                search.too_large.push_back(shown);
                return true;
            }
            if (!reader || !reader->read(text, kMaxSearchedBytes).ok()) {
                search.unreadable.push_back(shown);
                return true;
            }
        }
        if (looks_binary(text)) {
            ++search.binary;
            return true;
        }
        ++searched;

        printer.start_file(shown);
        size_t at = 0;
        size_t number = 1;  // of the line that starts there
        auto move_to = [&](size_t next) {
            number += count_lines(std::string_view(text).substr(at, next - at));
            at = next;
        };
        while (true) {
            while (const auto match = matcher.find(text, at)) {
                if (match->search != TextRegex::End::Complete) {
                    move_to(match->line.start);
                    search.line = number - 1;
                    if (match->search == TextRegex::End::Stopped) {
                        printer.finish(text, at);
                        return false;
                    }
                    search.too_hard.push_back(shown + ":" + std::to_string(number));
                    move_to(match->line.next);
                    continue;
                }
                more = matches == req.max_results || printer.out.size() > kMaxShownBytes;
                if (more) {
                    printer.finish(text, match->line.start);
                    return false;
                }
                ++matches;
                if (req.files_only) {
                    printer.out += shown + "\n";
                    return true;
                }
                move_to(match->line.start);
                printer.add(text, *match, number);
                move_to(match->line.next);
            }
            if (!reader || reader->at_end()) {
                printer.finish(text, text.size());
                return true;
            }

            // The search goes on where a match can start that goes over into the next part.
            const size_t next = text.ends_with('\n') ? std::max(at, lines_before(text, text.size(), line_breaks)) : text.size();
            printer.finish(text, next);
            move_to(next);
            search.line = number - 1;
            if (!search.may_go_on()) return false;
            // The last lines stay, because they may come right before the next match.
            const size_t keep = lines_before(text, next, req.context);
            printer.forget(keep);
            text.erase(0, keep);
            at = next - keep;
            if (!reader->read(text, kMaxSearchedBytes).ok()) {
                search.unreadable.push_back(shown);
                return true;
            }
        }
    });

    std::string out = std::move(printer.out);
    if (more) {
        out += "(stopped after " + (req.files_only ? number_of(matches, "matching file", "matching files") : number_of(matches, "match", "matches")) +
               "; there are more)\n";
    }
    if (matches == 0) {
        const bool misfit = !search.is_file() && !any_file;
        out = misfit ? "(no file matches the 'glob' filter " + req.glob + ")\n"
                     : "(no matches in " + number_of(searched, "file", "files") + ")\n" + hint(req);
    }
    return {out + search.notes("not searched", matches > 0), false, "", "allow"};
}

}  // namespace proteus
