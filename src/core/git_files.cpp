#include "core/git_files.hpp"

#include "core/file_read.hpp"
#include "core/result.hpp"

#include <algorithm>
#include <cstdint>
#include <sys/stat.h>
#include <utility>

namespace proteus {

IgnoreRules::IgnoreRules(std::string_view content) {
    const std::string folded = fold_case(content);
    std::string_view text = folded;
    if (text.starts_with("\xEF\xBB\xBF")) text.remove_prefix(3);
    while (!text.empty()) {
        const size_t end = std::min(text.find('\n'), text.size());
        std::string_view line = text.substr(0, end);
        text.remove_prefix(std::min(end + 1, text.size()));

        if (line.ends_with('\r')) line.remove_suffix(1);
        while (line.ends_with(' ') && !line.ends_with("\\ ")) line.remove_suffix(1);
        if (line.starts_with('#')) continue;
        const bool ignore = !line.starts_with('!');
        if (!ignore) line.remove_prefix(1);
        const bool folders_only = line.ends_with('/');
        if (folders_only) line.remove_suffix(1);
        const bool in_any_folder = line.find('/') == std::string_view::npos;
        if (line.starts_with('/')) line.remove_prefix(1);
        if (line.empty()) continue;
        rules_.push_back({GlobPattern(line, GlobStyle::Git), ignore, folders_only, in_any_folder});
    }
}

std::optional<bool> IgnoreRules::ignore(std::string_view path, bool is_folder) const {
    const std::string_view name = path.substr(path.rfind('/') + 1);
    for (auto rule = rules_.rbegin(); rule != rules_.rend(); ++rule) {
        if (rule->folders_only && !is_folder) continue;
        if (rule->pattern.matches(rule->in_any_folder ? name : path)) return rule->ignore;
    }
    return std::nullopt;
}

namespace git_files_detail {

// The folder with git's own files. In a worktree or a submodule, .git is a file that says where it is.
std::string git_folder(const std::string& top) {
    const std::string path = join_path(top, ".git");
    const auto text = read_regular_file(path, 64 * 1024);
    if (!text.ok()) return path;
    constexpr std::string_view kKey = "gitdir:";
    const std::string folder = text.value->starts_with(kKey) ? trim(text.value->substr(kKey.size())) : "";
    const bool absolute = folder.starts_with('/') || folder.find(':') == 1;
    return absolute ? folder : join_path(top, folder);
}

// Reads the paths in an index file. Returns false if `data` isn't one with ids of this length.
// The format: https://git-scm.com/docs/index-format
bool read_index(std::string_view data, size_t id_bytes, std::vector<std::string>& paths) {
    auto number = [&](size_t at, size_t bytes) {
        uint32_t value = 0;
        for (size_t i = 0; i < bytes; ++i) value = value << 8 | static_cast<unsigned char>(data[at + i]);
        return value;
    };
    paths.clear();
    if (data.size() < 12 || !data.starts_with("DIRC")) return false;
    const uint32_t version = number(4, 4);
    if (version < 2 || version > 4) return false;

    std::string path;
    size_t at = 12;
    for (uint32_t left = number(8, 4); left > 0; --left) {
        const size_t start = at;
        at += 40 + id_bytes + 2;  // times, size and so on, the id, and the flags
        if (at > data.size()) return false;
        const uint32_t flags = number(at - 2, 2);
        if (version >= 3 && (flags & 0x4000) != 0) at += 2;  // there are more flags
        size_t kept = 0;
        if (version == 4) {
            // A path starts like the one before it, without so many bytes at the end.
            size_t cut = 0;
            for (bool more = true; more; ++at) {
                if (at >= data.size()) return false;
                const size_t byte = number(at, 1);
                more = (byte & 0x80) != 0;
                cut = (cut << 7 | (byte & 0x7F)) + (more ? 1 : 0);
            }
            if (cut > path.size()) return false;
            kept = path.size() - cut;
        }
        const size_t end = data.find('\0', at);
        if (end == std::string_view::npos) return false;
        path.resize(kept);
        path += data.substr(at, end - at);
        if ((flags & 0xFFF) != std::min<size_t>(path.size(), 0xFFF)) return false;
        paths.push_back(path);
        at = version == 4 ? end + 1 : start + ((end - start + 8) & ~size_t{7});
    }
    return true;
}

}  // namespace git_files_detail

TrackedFiles::TrackedFiles(const std::string& top) {
    const auto index = read_regular_file(join_path(git_files_detail::git_folder(top), "index"), size_t{1} << 30);
    if (!index.ok()) return;
    if (!git_files_detail::read_index(*index.value, 20, paths_) &&  // SHA-1
        !git_files_detail::read_index(*index.value, 32, paths_)) {  // SHA-256
        paths_.clear();
    }
    for (std::string& path : paths_) path = fold_case(path);
    std::sort(paths_.begin(), paths_.end());
}

bool TrackedFiles::has(std::string path) const {
    if (std::binary_search(paths_.begin(), paths_.end(), path)) return true;
    path += '/';
    const auto first = std::lower_bound(paths_.begin(), paths_.end(), path);
    return first != paths_.end() && first->starts_with(path);
}

}  // namespace proteus
