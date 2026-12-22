#include "core/saved_sessions.hpp"

#include "core/process_util.hpp"
#include "core/result.hpp"
#include "security/path_policy.hpp"
#include "security/permissions.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <sys/stat.h>
#include <unistd.h>

namespace proteus {

namespace {

constexpr const char* kSessionsUsage =
    "Usage: proteus sessions                 List the saved sessions, those of this folder first\n"
    "       proteus sessions prune [options]\n\n"
    "prune deletes the sessions that haven't been used for a while, with everything that belongs to them, and gives\n"
    "the space back to the disk. It shows them first and asks. Proteus never deletes a session on its own.\n\n"
    "  --older-than <days>  How long they haven't been used (default: 30)\n"
    "  --yes                Don't ask\n"
    "  --db <path>          Use another database\n";

std::string prune_size_text(int64_t bytes) {
    if (bytes < 1000000) return std::to_string((bytes + 999) / 1000) + " KB";
    const bool gigabytes = bytes >= 1000000000;
    const int64_t tenths = bytes / (gigabytes ? 100000000 : 100000);
    return std::to_string(tenths / 10) + "." + std::to_string(tenths % 10) + (gigabytes ? " GB" : " MB");
}

// "2 sessions, 3 of their subagents and 48 empty ones"
std::string prune_count_text(const std::vector<SessionTree>& sessions) {
    size_t used = 0, subagents = 0, empty = 0;
    for (const auto& tree : sessions) {
        if (tree.empty) empty += tree.ids.size();
        else ++used, subagents += tree.ids.size() - 1;
    }
    std::vector<std::string> parts;
    if (used) parts.push_back(std::to_string(used) + (used == 1 ? " session" : " sessions"));
    if (subagents) parts.push_back(std::to_string(subagents) + " of " + (used == 1 ? "its" : "their") + " subagents");
    if (empty) parts.push_back(std::to_string(empty) + (used ? empty == 1 ? " empty one" : " empty ones" : empty == 1 ? " empty session" : " empty sessions"));
    std::string text;
    for (size_t i = 0; i < parts.size(); ++i) text += (i == 0 ? "" : i + 1 == parts.size() ? " and " : ", ") + parts[i];
    return text;
}

bool prune_answered_yes() {
    std::fflush(stdout);
    char answer[64]{};
    if (!std::fgets(answer, sizeof(answer), stdin)) std::fputs("\n", stdout);
    return answer[0] == 'y' || answer[0] == 'Y';
}

int prune_sessions(Store& store, int64_t days, bool yes) {
    const int64_t now = unix_now_sec(), before = now - days * 86400;
    const auto found = store.unused_sessions(before);
    if (!found.ok()) {
        std::fprintf(stderr, "Error: %s\n", found.error->message.c_str());
        return 1;
    }
    std::vector<SessionTree> unused;
    std::vector<SessionRecord> shown;
    std::string open;
    for (const auto& tree : *found.value) {
        if (tree.session.open_elsewhere) {
            open += (open.empty() ? "" : ", ") + sanitize_terminal_preview(tree.session.id);
            continue;
        }
        unused.push_back(tree);
        if (!tree.empty) shown.push_back(tree.session);
    }
    const auto space = store.space_without(unused);
    if (!space.ok()) {
        std::fprintf(stderr, "Error: %s\n", space.error->message.c_str());
        return 1;
    }

    const std::string age = "more than " + std::to_string(days) + (days == 1 ? " day" : " days") + " ago";
    if (unused.empty()) std::fprintf(stdout, "There is no session to delete that was last used %s.\n", age.c_str());
    if (!shown.empty()) std::fprintf(stdout, "Last used %s:\n\n%s\n", age.c_str(), session_lines(shown, now).c_str());
    if (!open.empty()) std::fprintf(stdout, "Open in another Proteus, so not deleted: %s\n", open.c_str());
    const bool ask = !yes && isatty(STDIN_FILENO) && isatty(STDOUT_FILENO);
    if (!unused.empty()) {
        std::fprintf(stdout, "Deleting %s frees about %s.\n", prune_count_text(unused).c_str(), prune_size_text(*space.value).c_str());
        if (ask) std::fputs("This can't be undone. Delete them? [y/N] ", stdout);
        if (!yes && !(ask && prune_answered_yes())) {
            std::fprintf(stdout, "Nothing has been deleted.%s\n", ask ? "" : " To delete them, add --yes.");
            return 0;
        }
    } else if (*space.value < 1000000) {
        return 0;
    } else {
        // Such as after a disk was too full for the last step below.
        std::fprintf(stdout, "%s of the database are unused.%s\n", prune_size_text(*space.value).c_str(),
                     yes || ask ? "" : " To give them back to the disk, add --yes.");
        if (!yes && !ask) return 0;
    }

    const int64_t size = store.size();
    const auto gone = store.delete_sessions(unused, before);
    if (!gone.ok()) {
        std::fprintf(stderr, "Error: nothing has been deleted: %s\n", gone.error->message.c_str());
        return 1;
    }
    if (const size_t kept = unused.size() - gone.value->size(); kept > 0) {
        std::fprintf(stdout, "%zu of them %s been used or opened in the meantime, so not deleted.\n", kept, kept == 1 ? "has" : "have");
    }
    if (!unused.empty()) std::fprintf(stdout, "Deleted %s.\n", gone.value->empty() ? "nothing" : prune_count_text(*gone.value).c_str());
    if (!unused.empty() && gone.value->empty()) return 0;
    std::fflush(stdout);
    if (const auto st = store.give_back_space(); !st.ok()) {
        std::fprintf(stderr, "Error: the space couldn't be given back to the disk: %s\nNew sessions will use it. To try again, run: "
                             "proteus sessions prune\n", st.error->message.c_str());
        return 1;
    }
    std::fprintf(stdout, "The database takes %s now, before %s.\n", prune_size_text(store.size()).c_str(), prune_size_text(size).c_str());
    return 0;
}

}  // namespace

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
        lines.push_back({sanitize_terminal_preview(s.id), std::string(age.size() < 6 ? 6 - age.size() : 0, ' ') + age, folder_text(s.workspace_path),
                         sanitize_terminal_preview(s.provider + "/" + s.model), title_text(s)});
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

int print_sessions(Store& store, const std::string& folder) {
    auto res = store.list_sessions();
    if (!res.ok()) {
        std::fprintf(stderr, "Error: %s\n", res.error->message.c_str());
        return 1;
    }
    auto sessions = folder_first(std::move(*res.value), folder);
    if (sessions.empty()) {
        std::fprintf(stdout, "No saved sessions.\n");
        return 0;
    }
    // In a terminal, more of them would push the newest off the screen.
    const size_t all = sessions.size(), shown = isatty(STDOUT_FILENO) ? std::min<size_t>(all, 30) : all;
    sessions.resize(shown);
    std::fputs(session_lines(sessions, unix_now_sec()).c_str(), stdout);
    if (shown < all) std::fprintf(stdout, "%zu more. See them all with: proteus --sessions | more\n", all - shown);
    return 0;
}

int run_sessions_command(const std::vector<std::string>& args, const std::string& usual_db, const std::string& folder) {
    bool prune = false, yes = false;
    int64_t days = 30;
    std::string named_db;
    for (size_t i = 0; i < args.size(); ++i) {
        const std::string& arg = args[i];
        const std::string value = i + 1 < args.size() ? args[i + 1] : "";
        if (arg == "-h" || arg == "--help") {
            std::fputs(kSessionsUsage, stdout);
            return 0;
        } else if (arg == "prune" && !prune) {
            prune = true;
        } else if (arg == "--db" && !value.empty()) {
            named_db = value;
            ++i;
        } else if (arg == "--yes" && prune) {
            yes = true;
        } else if (arg == "--older-than" && prune) {
            if (value.empty() || value.size() > 5 || value.find_first_not_of("0123456789") != std::string::npos) {
                std::fputs("Error: --older-than needs a number of days, such as 30\n", stderr);
                return 2;
            }
            days = std::atoi(value.c_str());
            ++i;
        } else {
            std::fprintf(stderr, "Unknown argument for proteus sessions: %s\n%s", arg.c_str(), kSessionsUsage);
            return 2;
        }
    }

    // Opening a database that doesn't exist would create it.
    const std::string db = named_db.empty() ? usual_db : named_db;
    struct stat st {};
    if (stat(own_path(db).c_str(), &st) != 0 && errno == ENOENT) {
        if (named_db.empty()) std::fputs("No saved sessions.\n", stdout);
        else std::fprintf(stderr, "Error: There is no database %s\n", native_path(db).c_str());
        return named_db.empty() ? 0 : 1;
    }
    Store store;
    if (const auto opened = store.open(db); !opened.ok()) {
        std::fprintf(stderr, "Error: Can't open the database %s: %s\n", native_path(db).c_str(), opened.error->message.c_str());
        return 1;
    }
    return prune ? prune_sessions(store, days, yes) : print_sessions(store, folder);
}

}  // namespace proteus
