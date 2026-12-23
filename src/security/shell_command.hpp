#pragma once

#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace proteus {

bool shell_host_is_windows();

struct FolderRead;     // security/folder_reads.hpp
class FolderLookups;

// The shell that will run a command, and where it starts. Quoting differs between shells, so a
// check is only valid for the shell that really gets the text.
struct ShellContext {
    std::string kind{};           // ResolvedShell::kind; "" is this system's default shell
    std::string workspace_dir{};  // "" when unknown
    std::string cwd{};            // "" is the workspace
    bool windows = shell_host_is_windows();
    // Whether a rule says that this file or folder, an absolute path, may not be read without a question. Empty if there
    // are no such rules, or if only the command itself matters.
    std::function<bool(const std::string& path)> closed{};
    // The same for files that a command shows without naming them, such as those in a folder that it goes through. This may
    // take a moment: it looks into the folder.
    std::function<bool(const FolderRead& read)> closed_in{};
    std::shared_ptr<FolderLookups> looked_up{};  // what `closed_in` has found out so far
};

namespace shcmd {
// Matches *, ? and sets such as [a-z] the way shells do. * also stands for slashes.
bool wildcard_match(std::string_view pattern, std::string_view name);
}  // namespace shcmd

struct ShellWord {
    std::string text;               // what the program receives, before wildcards expand
    bool quoted = false;            // some of it was quoted or escaped
    bool glob = false;              // has a live wildcard
    bool leading_glob = false;      // starts with one, so it may expand to something like a flag
    bool tilde = false;             // starts with a live ~
    bool loose_list = false;        // PowerShell: a list written with quotes or spaces
    size_t quote_at = std::string::npos;  // where in `text` the first quoted part starts
    std::vector<std::string> list;  // PowerShell: the elements of a,b,c
};

// One command of a chain or pipeline.
struct ShellPart {
    std::vector<ShellWord> words;
    std::string source;
    std::string joined_by;  // what stands before it: "" for the first, then ; | || && or a new line
};

struct ShellScript {
    bool understood = false;  // false: something in it isn't implemented here, so the caller asks
    bool multiline = false;
    std::vector<ShellPart> parts;
};

// Splits a command the way its shell does. Implements plain words, quotes, ; | || && and
// redirections to the null device. Variables, substitutions, comments, blocks and redirections to
// files are not understood.
ShellScript parse_shell_command(std::string_view cmd, const ShellContext& ctx);

// True only if every program in the command is on a list, with flags that are known to be harmless.
// Not if one of them names a file or folder that is `closed`, or shows such a file without naming it.
bool is_readonly_shell_command(std::string_view cmd, const ShellContext& ctx);

// Whether any command in the text, also one that does more than read, names a file or folder that is `closed`, or shows such a
// file without naming it. It goes by what looks like a path and by programs that it knows, so it finds neither what another
// program or a script opens on its own nor what is in a variable.
bool shows_closed_file(std::string_view cmd, const ShellContext& ctx);

// Whether a command may open a file with keys, such as .env. Finds too much rather than too little, so use it only where a
// match makes things stricter.
bool may_name_secret(std::string_view cmd, const ShellContext& ctx);

// What one part of a chain does, for comparing it with saved rules.
struct ShellStep {
    std::vector<std::string> words;  // each in one spelling, however it was quoted
    std::string source;              // as it was written
    bool readonly = false;
    bool closed = false;          // names or shows a file that is `closed`
    bool changes_folder = false;  // cd
    bool at_home = false;         // runs in the workspace folder itself
    bool in_project = false;      // runs in the workspace or below it
};
struct ShellSteps {
    bool understood = false;
    std::vector<ShellStep> steps;
};
ShellSteps shell_command_steps(std::string_view cmd, const ShellContext& ctx);

// "posix" or "powershell", or the shell's own name if its commands aren't split.
std::string shell_syntax_name(const ShellContext& ctx);

// The repository git would use from a folder: the folder that holds .git, and where .git leads.
struct GitPlace {
    std::string top;
    std::string git_dir;  // "" when there is none
};
GitPlace find_git(const std::string& dir);
std::string read_first_line(const std::string& path);

// True if git run in `dir` uses the repository of `workspace_dir`, and not one that is stored
// among the project's files.
bool same_git_repository(const std::string& workspace_dir, const std::string& dir);

}  // namespace proteus
