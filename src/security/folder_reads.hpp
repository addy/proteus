#pragma once

#include "security/file_rules.hpp"

#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// Commands that show files without naming them: those in a folder, as `grep -r x .` does, or those that git knows, as
// `git diff` does. First comes what a command goes through, and then whether a rule is about something in there.

namespace proteus {

// A command with its flags told apart from the rest.
struct ProgramCall {
    struct Word {
        std::string text;
        bool expands = false;  // file names may take its place
        bool goes_on = false;  // PowerShell: the next element of a,b,c
    };
    struct Flag {
        std::string name;  // -x or --name, and in PowerShell -name in lower case
        std::string value;
        size_t before = 0;  // how many of the plain words come first
    };
    std::string program;  // "grep", "git diff" or "get-childitem"; "" if it isn't one that this is about
    std::vector<Word> words;  // everything after the program
    std::vector<Word> plain;  // what isn't a flag
    std::vector<Flag> flags;
    std::optional<size_t> dashes;  // how many plain words come before the --, if there is one
    bool understood = false;       // all flags are known
    bool unknown_path = false;     // one of the words starts with a ~ that nobody can tell the path of
    bool usual = true;             // git: nothing before its command changes what that is about, such as --git-dir, GIT_DIR=x or xargs
    bool only_reads = false;       // so Proteus may start the same program to ask it for the names
    bool after_pipe = false;       // reads what another command prints
    // What another command does with the names that this one shows.
    struct Readers {
        bool files = false;    // it reads the files,
        bool folders = false;  // and goes into the folders
    };
    Readers readers;
    bool windows = false;
    bool windows_powershell = false;  // the old one, which follows links

    bool has(std::string_view names) const;  // any of these flags, separated by spaces
    std::vector<std::string> values(std::string_view names) const;
};

// Files of a folder that a command leaves out by itself. Only what is certain is in here. The patterns are those of a shell,
// and * also stands for a slash.
struct FileChoice {
    std::vector<std::string> only;       // the name of a file has to match one of these, if there are any
    std::vector<std::string> only_path;  // and its path, which starts with what the command calls the folder
    std::vector<std::string> not_names;
    std::vector<std::string> not_paths;
    std::vector<std::string> not_folders;  // names of folders that it doesn't go into
    std::vector<std::string> not_into;     // and their paths
    bool only_any_case = false;
    bool not_any_case = false;
};

// Whether a program shows nothing of what is in the files that it gets, such as ls.
bool reads_no_files(std::string_view program);

// Whether a command goes into the folders whose names it gets, such as grep -r.
bool goes_into_folders(const std::vector<std::string>& words);

// Files that a command shows without naming them.
struct FolderRead {
    std::string typed;     // the folder as it stands in the command
    bool expands = false;  // file names may take its place
    std::string folder;    // the folder itself, an absolute path; "" if nobody knows where it is

    bool content = true;  // it shows what is in the files, or else only their names
    bool itself = false;  // only the name of `folder`, which may be a file
    int levels = -1;      // how many levels of folders below this one it goes through; -1 for all
    bool files = true;    // whether it shows the names of files,
    bool folders = true;  // those of folders,
    bool links = true;    // and those of links. For content: whether it opens a file through a link to it,
    bool hidden = true;   // and whether it shows what starts with a dot
    bool follows_links = false;
    FileChoice choice;
    bool unknown = false;  // nobody can tell which files these are, so `below` doesn't count

    // For files that the program lists itself: its name and its arguments. It runs in `folder`.
    enum class Lists { Paths, Changes, Status };
    std::vector<std::string> ask;
    bool may_ask = true;  // whether it may start. If not, nobody can tell what is in the list
    Lists lists = Lists::Paths;
    std::string base;                // where the paths in the list start
    std::vector<std::string> below;  // folders and files that hold everything in the list, if that is known

    std::string key() const;  // the same for the same files
};

// What a command goes through if it runs in this folder. Nothing for one that only shows files that it names.
std::vector<FolderRead> folder_reads(const ProgramCall& call, const std::string& folder);

// A file that a command is about to show although a rule forbids it or wants a question.
struct ClosedFile {
    enum class Why {
        Found,
        TooMany,  // there may be one, but looking for it takes too long
        Unknown,  // there may be one, but nobody can tell
    };
    Why why = Why::Found;
    PermissionRule rule;
    std::string path;     // "" unless one was found
    bool content = true;  // the rule is about what is in the file, or else about its name
};

// For the question about a command, in the middle of a sentence. The paths start in the workspace. Without `with_path` it
// doesn't tell the name of the file.
std::string closed_file_in_words(const ClosedFile& file, const std::string& workspace_dir, bool with_path);

// The first such file. The rules are those for `read` if the command shows content, and those for `glob` if it shows names.
std::optional<ClosedFile> find_closed_file(const FileRules& rules, const FolderRead& read, int64_t deadline_ms);

// Remembers what it has found, because a command is looked at several times before it runs. It has to be a new one for every
// command: a file that appears after that counts for the next one.
class FolderLookups {
public:
    // The time is for all that a command goes through. After that, it leads to a question.
    explicit FolderLookups(int64_t max_ms = 200) : max_ms_(max_ms) {}
    std::optional<ClosedFile> find(const FileRules& rules, const FolderRead& read);

private:
    const int64_t max_ms_;
    std::mutex mu_;
    std::map<std::string, std::optional<ClosedFile>> found_;
    std::map<std::string, int64_t> spent_ms_;  // for each set of rules
};

}  // namespace proteus
