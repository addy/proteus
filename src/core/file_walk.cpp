#include "core/file_walk.hpp"

#include "core/file_read.hpp"
#include "core/git_files.hpp"
#include "core/result.hpp"
#include "core/win_files.hpp"
#include "security/path_policy.hpp"
#include "store/store.hpp"

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <dirent.h>
#include <optional>
#include <sys/stat.h>
#include <unordered_set>
#include <utility>
#include <vector>

namespace proteus {
namespace file_walk_detail {

bool is_folder_without_sources(std::string_view name) {
    static const std::unordered_set<std::string_view> kNames = {
        "node_modules", ".cache", ".bun", ".cargo", ".rustup", ".npm",
        ".pnpm-store", ".yarn", ".venv", "venv", "__pycache__", ".mypy_cache",
        ".pytest_cache", "target", "dist", "build", ".next", ".nuxt", ".turbo",
        ".parcel-cache", ".gradle", ".idea", ".vscode", "AppData", "Library",
        ".local", ".agents", ".Trash", "$RECYCLE.BIN",
    };
    return kNames.contains(name);
}

struct Entry {
    std::string name;
    unsigned char type = DT_UNKNOWN;
    bool may_be_junction = true;
};

std::string path_in(const std::string& folder, std::string_view name) {
    std::string path = folder;
    if (!path.ends_with('/')) path += '/';
    return path.append(name);
}

// Where the names below a folder start in a path.
size_t start_below(const std::string& folder) { return folder.size() + (folder.ends_with('/') ? 0 : 1); }

bool read_folder(const std::string& folder, std::vector<Entry>& entries) {
    entries.clear();
    DIR* dir = opendir(folder.c_str());
    if (!dir) return false;
    while (const dirent* ent = readdir(dir)) {
        const std::string_view name = ent->d_name;
        if (name == "." || name == "..") continue;
        unsigned char type = ent->d_type;
        struct stat st {};
        if (type == DT_UNKNOWN && lstat(path_in(folder, name).c_str(), &st) == 0) {
            if (S_ISREG(st.st_mode)) type = DT_REG;
            if (S_ISDIR(st.st_mode)) type = DT_DIR;
            if (S_ISLNK(st.st_mode)) type = DT_LNK;
        }
        entries.push_back({std::string(name), type});
    }
    closedir(dir);
    return true;
}

bool list_folder(const std::string& folder, std::vector<Entry>& entries) {
    const bool listed = windows_list_folder(folder, [&](WindowsEntry found) {
        const unsigned char type = found.link ? DT_LNK : found.folder ? DT_DIR : DT_REG;
        entries.push_back({std::move(found.name), type, found.marked});
    });
    if (!listed && !read_folder(folder, entries)) return false;
    std::sort(entries.begin(), entries.end(),
              [](const Entry& a, const Entry& b) { return a.name < b.name; });
    return true;
}

// The folder whose .gitignore is the first that counts: the top of the repository, or else the workspace.
std::string top_folder(const std::string& folder, const std::string& workspace) {
    struct stat st {};
    for (std::string at = folder; !at.empty(); at.resize(at.rfind('/'))) {
        if (stat(path_in(at, ".git").c_str(), &st) == 0) return at;
        if (at.find('/') == std::string::npos) break;
    }
    return !workspace.empty() && folder.starts_with(path_in(workspace, "")) ? workspace : folder;
}

class Walk {
public:
    Walk(std::string folder, const FileWalkOptions& options,
         const std::function<bool(const std::string&)>& visit)
        : folder_(std::move(folder)), options_(options), visit_(visit) {}

    FileWalkReport run() {
        if (options_.everything) names_count_ = false;
        else look_above();
        (void)walk_folder(folder_, 0, false);
        return report_;
    }

private:
    using End = FileWalkReport::End;

    struct Repository {
        std::string top;
        size_t first_rules = 0;               // in rules_; those before belong to another repository
        std::optional<TrackedFiles> tracked;  // read when it's needed
    };

    bool end(End reason) {
        report_.end = reason;
        return false;
    }

    // Reads the rules from further up. They don't count if they ignore the folder itself, because then
    // it was asked for by its name.
    void look_above() {
        repository_.top = top_folder(folder_, options_.workspace);
        bool ignored = false;
        for (size_t at = repository_.top.size(); at < folder_.size();) {
            (void)add_rules(folder_.substr(0, at));
            const size_t name = folder_.find_first_not_of('/', at);
            at = std::min(folder_.find('/', name), folder_.size());
            const std::string path = folder_.substr(0, at);
            ignored = ignored || is_ignored(path, true) || path.substr(name) == ".git";
            if (ignored || is_folder_without_sources(path.substr(name))) names_count_ = false;
        }
        if (ignored) rules_.clear();
    }

    // These return false when the walk has ended.
    bool may_go_on() {
        if (options_.should_cancel && options_.should_cancel()) return end(End::Cancelled);
        if (options_.deadline_ms != 0 && unix_now_ms() >= options_.deadline_ms) return end(End::OutOfTime);
        return true;
    }

    // `only_tracked` is for a folder that is ignored, but has files in it that git tracks.
    bool walk_folder(const std::string& folder, int depth, bool only_tracked) {
        if (!may_go_on()) return false;
        std::vector<Entry> entries;
        if (!list_folder(folder, entries)) {
            ++report_.unreadable_folders;
            return true;
        }
        auto contains = [&](std::string_view name) {
            return std::any_of(entries.begin(), entries.end(), [&](const Entry& entry) { return entry.name == name; });
        };
        const size_t rules_above = rules_.size();
        std::optional<Repository> outer;
        const bool by_rules = !options_.everything;
        if (by_rules && folder != repository_.top && contains(".git")) {
            outer = std::exchange(repository_, Repository{folder, rules_above, std::nullopt});
            only_tracked = false;
        }
        if (by_rules && contains(".gitignore") && !add_rules(folder)) {
            ++report_.unreadable_rules;
            if (options_.require_rules) entries.clear();
        }

        bool go_on = true;
        for (size_t i = 0; go_on && i < entries.size(); ++i) {
            const Entry& entry = entries[i];
            if (by_rules && entry.name == ".git") continue;
            const std::string path = path_in(folder, entry.name);
            go_on = may_go_on();
            if (go_on && entry.type == DT_DIR) go_on = enter(path, entry, depth, only_tracked);
            if (go_on && entry.type == DT_REG) go_on = look_at(path, false, only_tracked);
            if (go_on && entry.type == DT_LNK) go_on = look_at(path, true, only_tracked);
        }
        rules_.erase(rules_.begin() + static_cast<std::ptrdiff_t>(rules_above), rules_.end());
        if (outer) repository_ = std::move(*outer);
        return go_on;
    }

    bool enter(const std::string& path, const Entry& entry, int depth, bool only_tracked) {
        const bool ignored = only_tracked || is_ignored(path, true);
        if ((ignored || (names_count_ && is_folder_without_sources(entry.name))) && !is_tracked(path)) {
            const bool named = !options_.may_name || options_.may_name(path.substr(start_below(folder_)));
            ++report_.ignored_folders[named ? entry.name : ""];
            return true;
        }
        if (entry.may_be_junction && is_junction(path)) {
            pass_over_link(path);
            return true;
        }
        if (options_.skip && options_.skip(path.substr(start_below(folder_)), true)) return true;
        if (depth < options_.max_depth) return walk_folder(path, depth + 1, ignored);
        ++report_.too_deep;
        return true;
    }

    bool look_at(const std::string& path, bool link, bool only_tracked) {
        const std::string rel = path.substr(start_below(folder_));
        struct stat st {};
        const bool file = !link || (stat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode));
        if (file) {
            if (report_.files == options_.max_files) return end(End::TooManyFiles);
            ++report_.files;
            if (options_.relevant && !options_.relevant(rel)) return true;
        }
        if ((only_tracked || is_ignored(path, false)) && !is_tracked(path)) {
            ++report_.ignored_files;
            return true;
        }
        if (link && !(file && options_.links_to_files)) {
            pass_over_link(path);
            return true;
        }
        if (options_.skip && options_.skip(rel, false)) return true;
        return visit_(rel) || end(End::Stopped);
    }

    void pass_over_link(const std::string& path) {
        ++report_.links;
        if (options_.link) options_.link(path.substr(start_below(folder_)));
    }

    // Returns false if there is a .gitignore that can't be read.
    bool add_rules(const std::string& folder) {
        const auto text = read_regular_file(path_in(folder, ".gitignore"), 256 * 1024, false);
        if (!text.ok()) return text.error->code == ENOENT;
        rules_.emplace_back(start_below(folder), IgnoreRules(*text.value));
        return true;
    }

    // The deepest folder with a rule for the path decides.
    bool is_ignored(const std::string& path, bool is_folder) const {
        if (rules_.size() == repository_.first_rules) return false;
        const std::string folded = fold_case(path);
        for (size_t i = rules_.size(); i > repository_.first_rules; --i) {
            const auto& [start, rules] = rules_[i - 1];
            if (const auto ignore = rules.ignore(std::string_view(folded).substr(start), is_folder)) return *ignore;
        }
        return false;
    }

    bool is_tracked(const std::string& path) {
        if (!repository_.tracked) repository_.tracked.emplace(repository_.top);
        return repository_.tracked->has(fold_case(path.substr(start_below(repository_.top))));
    }

    const std::string folder_;
    const FileWalkOptions& options_;
    const std::function<bool(const std::string&)>& visit_;
    Repository repository_;
    std::vector<std::pair<size_t, IgnoreRules>> rules_;  // each with where the names below its folder start
    bool names_count_ = true;                            // whether is_folder_without_sources() counts
    FileWalkReport report_;
};

}  // namespace file_walk_detail

FileWalkReport walk_files(const std::string& folder, const FileWalkOptions& options,
                          const std::function<bool(const std::string& rel)>& visit) {
    // Without slashes at the end, except for the one in / and C:/.
    const size_t end = std::max(folder.find_last_not_of('/') + 1, folder.find('/') + 1);
    return file_walk_detail::Walk(folder.substr(0, end), options, visit).run();
}

std::string number_of(size_t n, std::string_view one, std::string_view many) {
    return std::to_string(n) + " " + std::string(n == 1 ? one : many);
}

std::string some_names(const std::vector<std::string>& names, size_t max) {
    std::string out;
    for (size_t i = 0; i < names.size() && i < max; ++i) out += (i > 0 ? ", " : "") + names[i];
    return names.size() > max ? out + ", …" : out;
}

std::vector<std::string> ignored_in_words(const FileWalkReport& report) {
    std::vector<std::pair<size_t, std::string>> by_count;
    size_t folders = 0;
    for (const auto& [name, count] : report.ignored_folders) {
        if (!name.empty()) by_count.emplace_back(count, name);
        folders += count;
    }
    std::stable_sort(by_count.begin(), by_count.end(),
                     [](const auto& a, const auto& b) { return a.first > b.first; });
    std::vector<std::string> names;
    for (auto& [count, name] : by_count) names.push_back(std::move(name));
    std::vector<std::string> out;
    if (folders > 0) {
        out.push_back(number_of(folders, "ignored folder", "ignored folders") + (names.empty() ? "" : " (" + some_names(names, 3) + ")"));
    }
    if (report.ignored_files > 0) out.push_back(number_of(report.ignored_files, "ignored file", "ignored files"));
    return out;
}

bool has_binary_extension(std::string_view name) {
    static const std::unordered_set<std::string> kExtensions = {
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".svgz",
        ".pdf", ".zip", ".gz", ".bz2", ".xz", ".zst", ".tar", ".7z", ".rar",
        ".exe", ".dll", ".so", ".dylib", ".com", ".o", ".a", ".obj", ".lib",
        ".pdb", ".wasm", ".ttf", ".otf", ".woff", ".woff2", ".eot",
        ".db", ".sqlite", ".sqlite3", ".pyc", ".pyo", ".class", ".jar",
        ".mp3", ".mp4", ".wav", ".ogg", ".mov", ".avi", ".mkv", ".webm",
    };
    const size_t dot = name.rfind('.');
    return dot != std::string_view::npos && kExtensions.contains(to_lower(name.substr(dot)));
}

}  // namespace proteus
