#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace proteus {

bool shell_host_is_windows();

// The shell that will run a command, and where it starts. Quoting differs between shells, so a
// check is only valid for the shell that really gets the text.
struct ShellContext {
    std::string kind{};           // ResolvedShell::kind; "" is this system's default shell
    std::string workspace_dir{};  // "" when unknown
    std::string cwd{};            // "" is the workspace
    bool windows = shell_host_is_windows();
};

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

// False if the shell could receive the command in another form than it was written in. On Windows that
// depends on how backslashes and double quotes are passed on. Such a command isn't judged here: it
// asks.
bool arrives_unchanged(std::string_view cmd, const ShellContext& ctx);

// Splits a command the way its shell does. Implements plain words, quotes, ; | || && and
// redirections to the null device. Variables, substitutions, comments, blocks and redirections to
// files are not understood.
ShellScript parse_shell_command(std::string_view cmd, const ShellContext& ctx);

// True only if every program in the command is on a list, with flags that are known to be harmless.
bool is_readonly_shell_command(std::string_view cmd, const ShellContext& ctx);

// True if git run in `dir` uses the repository of `workspace_dir`, and not one that is stored
// among the project's files.
bool same_git_repository(const std::string& workspace_dir, const std::string& dir);

}  // namespace proteus
