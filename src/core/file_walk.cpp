#include "core/file_walk.hpp"

#include "core/result.hpp"
#include "overlay/overlay.hpp"
#include "security/path_policy.hpp"
#include "security/permissions.hpp"
#include "store/store.hpp"

#include <algorithm>
#include <dirent.h>
#include <sys/stat.h>
#include <unordered_set>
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

std::vector<std::string> load_ignore_patterns(const std::string& folder) {
    std::vector<std::string> patterns;
    auto raw = OverlayFS::read_raw_file(join_path(folder, ".gitignore"));
    if (!raw.ok()) return patterns;
    std::string_view rest = *raw.value;
    while (!rest.empty()) {
        const size_t nl = rest.find('\n');
        std::string line = trim(rest.substr(0, nl));
        rest.remove_prefix(nl == std::string_view::npos ? rest.size() : nl + 1);
        if (line.empty() || line[0] == '#' || line[0] == '!') continue;
        while (line.size() > 1 && line.back() == '/') line.pop_back();
        if (line.starts_with("./")) line = line.substr(2);
        if (line.starts_with("/")) line = line.substr(1);
        patterns.push_back(line);
        patterns.push_back("**/" + line);
    }
    return patterns;
}

struct Entry {
    std::string name;
    unsigned char type = DT_UNKNOWN;
};

bool list_folder(const std::string& path, std::vector<Entry>& entries) {
    DIR* dir = opendir(path.c_str());
    if (!dir) return false;
    while (const dirent* ent = readdir(dir)) {
        const std::string_view name = ent->d_name;
        if (name == "." || name == "..") continue;
        unsigned char type = ent->d_type;
        struct stat st {};
        if (type == DT_UNKNOWN && lstat(join_path(path, name).c_str(), &st) == 0) {
            if (S_ISREG(st.st_mode)) type = DT_REG;
            if (S_ISDIR(st.st_mode)) type = DT_DIR;
            if (S_ISLNK(st.st_mode)) type = DT_LNK;
        }
        entries.push_back({std::string(name), type});
    }
    closedir(dir);
    std::sort(entries.begin(), entries.end(),
              [](const Entry& a, const Entry& b) { return a.name < b.name; });
    return true;
}

class Walk {
public:
    Walk(const std::string& folder, const FileWalkOptions& options,
         const std::function<bool(const std::string&)>& visit)
        : folder_(folder), options_(options), visit_(visit), patterns_(load_ignore_patterns(folder)) {}

    FileWalkReport run() {
        (void)walk_folder("", 0);
        return report_;
    }

private:
    using End = FileWalkReport::End;

    bool end(End reason) {
        report_.end = reason;
        return false;
    }

    // These return false when the walk has ended.
    bool may_go_on() {
        if (options_.should_cancel && options_.should_cancel()) return end(End::Cancelled);
        if (options_.deadline_ms != 0 && unix_now_ms() >= options_.deadline_ms) return end(End::OutOfTime);
        return true;
    }

    bool walk_folder(const std::string& rel, int depth) {
        if (!may_go_on()) return false;
        std::vector<Entry> entries;
        if (!list_folder(rel.empty() ? folder_ : join_path(folder_, rel), entries)) {
            ++report_.unreadable_folders;
            return true;
        }
        for (const Entry& entry : entries) {
            if (!may_go_on()) return false;
            const std::string below = rel.empty() ? entry.name : rel + "/" + entry.name;
            if (entry.type == DT_DIR && !enter(entry.name, below, depth)) return false;
            if (entry.type == DT_REG && !look_at(below, false)) return false;
            if (entry.type == DT_LNK && !look_at(below, true)) return false;
        }
        return true;
    }

    bool enter(const std::string& name, const std::string& rel, int depth) {
        if (name == ".git") return true;
        if (is_folder_without_sources(name) || is_ignored(rel)) {
            ++report_.ignored_folders[name];
            return true;
        }
        if (is_junction(join_path(folder_, rel))) {
            ++report_.links;
            return true;
        }
        if (options_.skip && options_.skip(rel, true)) return true;
        if (depth < options_.max_depth) return walk_folder(rel, depth + 1);
        ++report_.too_deep;
        return true;
    }

    bool look_at(const std::string& rel, bool link) {
        struct stat st {};
        const bool file = !link || (stat(join_path(folder_, rel).c_str(), &st) == 0 && S_ISREG(st.st_mode));
        if (file) {
            if (report_.files == options_.max_files) return end(End::TooManyFiles);
            ++report_.files;
            if (options_.relevant && !options_.relevant(rel)) return true;
        }
        if (is_ignored(rel)) {
            ++report_.ignored_files;
            return true;
        }
        if (link && !(file && options_.links_to_files)) {
            ++report_.links;
            return true;
        }
        if (options_.skip && options_.skip(rel, false)) return true;
        return visit_(rel) || end(End::Stopped);
    }

    bool is_ignored(const std::string& rel) const {
        return std::any_of(patterns_.begin(), patterns_.end(),
                           [&](const std::string& pattern) { return glob_match(pattern, rel); });
    }

    const std::string& folder_;
    const FileWalkOptions& options_;
    const std::function<bool(const std::string&)>& visit_;
    const std::vector<std::string> patterns_;
    FileWalkReport report_;
};

}  // namespace file_walk_detail

FileWalkReport walk_files(const std::string& folder, const FileWalkOptions& options,
                          const std::function<bool(const std::string& rel)>& visit) {
    return file_walk_detail::Walk(folder, options, visit).run();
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
