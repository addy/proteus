#include "core/saved_sessions.hpp"

#include "core/process_util.hpp"
#include "core/result.hpp"
#include "security/path_policy.hpp"
#include "security/permissions.hpp"

#include <algorithm>
#include <cstdlib>

namespace proteus {

std::vector<SessionRecord> folder_first(std::vector<SessionRecord> sessions, const std::string& folder) {
    std::stable_partition(sessions.begin(), sessions.end(), [&](const SessionRecord& s) { return same_path(s.workspace_path, folder); });
    return sessions;
}

std::string last_used_text(const SessionRecord& session, int64_t now_sec) {
    if (session.open_elsewhere) return "open";
    const int64_t seconds = now_sec - session.updated_at;
    if (seconds < 60) return "now";
    if (seconds < 3600) return std::to_string(seconds / 60) + " min";
    if (seconds < 86400) return std::to_string(seconds / 3600) + " h";
    const int64_t days = seconds / 86400;
    return days < 365 ? std::to_string(days) + " d" : std::to_string(days / 365) + " y";
}

std::string folder_text(const std::string& folder) {
    const bool windows = process_is_windows_host();
    const char* home = std::getenv(windows ? "USERPROFILE" : "HOME");
    std::string text = home && *home && path_within(home, folder) ? join_path("~", path_below(home, folder)) : native_path(folder);
    if (windows) std::replace(text.begin(), text.end(), '/', '\\');
    return sanitize_terminal_preview(text);
}

std::string title_text(const SessionRecord& session) {
    std::string text;
    for (const char c : session.title) {
        const bool space = c == ' ' || c == '\n' || c == '\r' || c == '\t';
        if (!space) text += c;
        else if (!text.empty() && !text.ends_with(' ')) text += ' ';
    }
    if (text.ends_with(' ')) text.pop_back();
    return (session.parent_session_id.empty() ? "" : "(subagent) ") + (text.empty() ? "(no title)" : sanitize_terminal_preview(text));
}

std::string session_lines(const std::vector<SessionRecord>& sessions, int64_t now_sec) {
    const auto letters = [](const std::string& text) {
        return static_cast<size_t>(std::count_if(text.begin(), text.end(), [](char c) { return (c & 0xC0) != 0x80; }));
    };
    std::vector<std::vector<std::string>> lines;
    std::vector<size_t> widths(4);
    for (const auto& s : sessions) {
        const std::string age = last_used_text(s, now_sec);
        lines.push_back({s.id, std::string(age.size() < 6 ? 6 - age.size() : 0, ' ') + age, folder_text(s.workspace_path),
                         s.provider + "/" + s.model, title_text(s)});
        // A single long path doesn't push the titles of all other lines out of the window.
        for (size_t i = 0; i < widths.size(); ++i) widths[i] = std::max(widths[i], std::min<size_t>(letters(lines.back()[i]), 40));
    }
    std::string out;
    for (const auto& line : lines) {
        for (size_t i = 0; i < widths.size(); ++i) {
            out += line[i] + std::string(2 + std::max(widths[i], letters(line[i])) - letters(line[i]), ' ');
        }
        out += line.back() + "\n";
    }
    return out;
}

}  // namespace proteus
