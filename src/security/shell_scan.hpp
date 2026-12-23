#pragma once

#include "security/shell_command.hpp"

#include <string>
#include <string_view>
#include <vector>

namespace proteus {

// A part of a command line with commands of its own: (...), {...}, $(...), if ... fi, bash -c "...".
// Each branch of an if or a case is a group too.
struct ScannedGroup {
    int id = 0;               // no two groups of a scan have the same
    bool own_shell = false;   // a subshell or another process: a `cd` in it ends with it
    bool in_command = false;  // not a command itself but a part of one: $(...), or the text after bash -c
    bool repeats = false;     // may be the body of a loop
    bool skipped = false;     // may not run, although what stands before it does
    std::string function{};   // its name, if this is the body of one
    std::string joined_by{};  // what stands before it, as in ScannedCommand; "else" for another branch
};

// One command found somewhere in a shell command line.
struct ScannedCommand {
    std::vector<std::string> words;  // without quotes; the home and current folder are filled in
    std::vector<std::string> unset;  // variables in it that have no value, only with `fill_in`
    std::string source;
    // What stands before it in its group: ; | || && & or a new line. "then" if it only runs when that
    // worked, "until" if only when it failed. "" at the start and after another group.
    std::string joined_by;
    std::vector<ScannedGroup> groups;  // around it, outermost first; the first one is the whole text
    ShellContext shell;     // the shell that runs it, which may be nested: bash -c "..."
};

// Finds every command in a command line, also in substitutions, blocks and nested shells, for every
// shell Proteus supports. Unlike parse_shell_command it never gives up and may find too much, so use
// it only where a match makes things stricter. `fill_in` is for finding out what a command does here: it
// puts the values of environment variables into the words, and nothing for variables that certainly have
// no value. It also leaves out here-documents that are only text.
std::vector<ScannedCommand> scan_shell_commands(std::string_view cmd, const ShellContext& ctx,
                                                bool fill_in = false);

// False if the text has constructs that scan_shell_commands may split in the wrong place. Check this
// first where a missed part would matter.
bool splits_plainly(std::string_view cmd, const ShellContext& ctx);

// The words without sudo, env, VAR=value, $x = and the like in front.
std::vector<std::string> without_wrappers(std::vector<std::string> words);

// Whether a text fits a pattern in which * stands for any text, also one with slashes, and ? for one character.
bool fits_wildcards(std::string_view pattern, std::string_view text);

// Whether a deny or ask rule's pattern matches the command or any part of it.
bool shell_pattern_hits(std::string_view pattern, std::string_view cmd, const ShellContext& ctx);

}  // namespace proteus
