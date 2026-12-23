#include "core/file_watch.hpp"

#include "security/path_policy.hpp"
#include "store/store.hpp"
#include "tools/feedback.hpp"

#include <algorithm>
#include <sys/stat.h>
#include <utility>

namespace proteus {
namespace file_watch_detail {

// The order in which a walk visits files. It goes name by name, so all of a/ comes before a.txt.
bool visited_before(std::string_view a, std::string_view b) {
    const auto [x, y] = std::mismatch(a.begin(), a.end(), b.begin(), b.end());
    if (x == a.end() || y == b.end()) return y != b.end();
    const auto rank = [](char c) { return c == '/' ? -1 : static_cast<int>(static_cast<unsigned char>(c)); };
    return rank(*x) < rank(*y);
}

std::string absolute_path(std::string path) {
    if ((path + "/").find("/../") != std::string::npos) path = real_path(path).path;  // up from where a link leads
    return plain_path(path);
}

}  // namespace file_watch_detail

bool WatchedFiles::covers(std::string_view name) const {
    return !until_ || !file_watch_detail::visited_before(*until_, name);
}

FileChanges WatchedFiles::update(WatchedFiles now) {
    using file_watch_detail::visited_before;
    FileChanges changes;
    auto old = files_.begin();
    const auto end = files_.end();
    for (const File& file : now.files_) {
        for (; old != end && visited_before(old->name, file.name); ++old) changes.deleted.push_back(old->name);
        if (old == end || old->name != file.name) {
            if (covers(file.name)) changes.created.push_back(file.name);
            continue;
        }
        if (old->size != file.size || old->mtime_ns != file.mtime_ns || old->ino != file.ino) {
            changes.modified.push_back(file.name);
        }
        ++old;
    }
    for (; old != end && now.covers(old->name); ++old) changes.deleted.push_back(old->name);

    // A look that ran out of time says nothing about the rest, so what was known about it stays.
    const bool out_of_time = now.walk_.end == FileWalkReport::End::OutOfTime;
    if (out_of_time && (!until_ || visited_before(*now.until_, *until_))) {
        now.until_ = until_;
        for (; old != end; ++old) {
            if (now.files_.size() == limits_.max_files) {
                now.until_ = now.files_.back().name;
                break;
            }
            now.files_.push_back(std::move(*old));
        }
    }
    *this = std::move(now);
    return changes;
}

std::string WatchedFiles::status() const {
    if (!exists_) return "waiting for it to be created";
    return "watching " + number_of(files_.size(), "file", "files") + (until_ ? ", and there are more" : "");
}

std::string WatchedFiles::notes() const {
    using End = FileWalkReport::End;
    std::string out;
    if (until_ && until_->empty()) {
        out += "(watches nothing yet, because it found no file within " + std::to_string(limits_.max_ms / 1000) +
               " s. Name a smaller folder.)\n";
    } else if (until_) {
        const std::string limit = walk_.end == End::OutOfTime
                                      ? "it can look at in " + std::to_string(limits_.max_ms / 1000) + " s"
                                      : std::to_string(limits_.max_files);
        out += "(watches only " + (names_hidden_ ? "some of the files" : "the files up to " + *until_) + ", because there are more than " + limit +
               ". Name a smaller folder to watch the rest.)\n";
    }
    std::vector<std::string> parts = ignored_in_words(walk_);
    auto add = [&](size_t n, std::string_view one, std::string_view many) {
        if (n > 0) parts.push_back(number_of(n, one, many));
    };
    add(walk_.links, "symbolic link", "symbolic links");
    add(walk_.unreadable_folders, "folder that can't be read", "folders that can't be read");
    add(walk_.too_deep, "folder too far down", "folders too far down");
    if (!parts.empty()) {
        out += "(not watched: ";
        for (size_t i = 0; i < parts.size(); ++i) out += (i > 0 ? ", " : "") + parts[i];
        out += std::string(walk_.ignored_folders.empty() ? "" : ". Name an ignored folder to watch it") + ")\n";
    }
    if (!out.empty()) out.pop_back();
    return out;
}

FileWatch::FileWatch(std::string path, const std::string& pattern, const std::string& workspace, FileWatchLimits limits, NameRules rules)
    : workspace_(file_watch_detail::absolute_path(workspace)),
      path_(file_watch_detail::absolute_path(std::move(path))),
      shown_(path_below(workspace_, path_)),
      filter_(pattern, workspace_),
      limits_(limits),
      rules_(std::move(rules)) {
    if (path_within(workspace_, path_)) path_ = join_path(workspace_, shown_);  // the same spelling
}

WatchedFiles FileWatch::look(const std::function<bool()>& should_cancel) const {
    WatchedFiles found;
    found.limits_ = limits_;
    auto add = [&](const std::string& path, const std::string& name) {
        const FileStamp stamp = stat_file_stamp(path);
        if (stamp.valid) found.files_.push_back({name, stamp.size, stamp.mtime_ns, stamp.ino});
        return stamp.valid;
    };
    struct stat st {};
    if (!add(path_, path_)) {
        found.exists_ = stat(path_.c_str(), &st) == 0;
        if (S_ISDIR(st.st_mode)) {
            std::string last;  // the file that was looked at last
            FileWalkOptions options;
            options.workspace = workspace_;
            options.max_files = limits_.max_files;
            options.deadline_ms = unix_now_ms() + limits_.max_ms;
            options.should_cancel = should_cancel;
            options.links_to_files = true;
            const FileRules names = rules();
            found.names_hidden_ = names.any();
            if (names.any()) options.may_name = [&names](const std::string& rel) { return names.file(rel) == FileRules::Access::Open; };
            options.relevant = [&](const std::string& rel) {
                last = rel;
                return filter_.fits(rel, join_path(shown_, rel));
            };
            found.walk_ = walk_files(path_, options, [&](const std::string& rel) {
                (void)add(join_path(path_, rel), rel);
                return true;
            });
            if (found.walk_.end != FileWalkReport::End::Complete) found.until_ = last;
            // The notes don't mention folders that may hold secrets.
            std::erase_if(found.walk_.ignored_folders,
                          [](const auto& folder) { return is_sensitive_secret_path(folder.first); });
        }
    }
    return found;
}

void FileWatch::hide_names(FileChanges& changes, const FileRules& rules) const {
    if (!rules.any()) return;
    for (auto* names : {&changes.created, &changes.modified, &changes.deleted}) {
        // Whoever watches a single file has named it.
        changes.unnamed += std::erase_if(*names, [&](const std::string& name) { return name != path_ && rules.file(name) != FileRules::Access::Open; });
    }
}

}  // namespace proteus
