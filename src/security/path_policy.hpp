#pragma once

#include <string>
#include <string_view>

namespace proteus {

// Returns true if any path segment matches sensitive secret files/directories
// (.env*, .ssh, .aws, id_rsa*, id_ed25519*, id_ecdsa*, id_dsa*, *.key, *.pem,
// *.p12, *.pfx, .netrc, .git-credentials), case-insensitively. So do the files in Proteus' own folders
// that hold keys, logins or conversations.
bool is_sensitive_secret_path(std::string_view path);

// Proteus' own folder for this user, "" without a home folder.
std::string user_config_dir();

// Whether `real` is a file with keys, logins or conversations in that folder. Both are real paths, so this
// also finds the files if the folder has been moved to a place that is_sensitive_secret_path() doesn't know.
bool is_own_secret_file(std::string_view own_folder, std::string_view real);

// The same path without ".", ".." and doubled slashes, worked out without looking at the disk.
std::string plain_path(std::string_view path);

// The name Windows really opens: it ignores dots and blanks at the end of a name, and a ":stream".
std::string windows_plain_name(std::string_view path);

struct RealPath {
    std::string path;     // absolute, with forward slashes; C:/... on Windows
    bool certain = true;  // false if a link on the way can't be followed
};

// Where an absolute path leads once links and ".." are followed, in the order that the system does it.
// Works for files that don't exist yet. Never touches \\host\share paths, because that alone would
// contact the other computer.
RealPath real_path(std::string_view absolute);

// True for a Windows folder that is really a link to another one (a junction). Links that every
// system calls links are left to lstat().
bool is_junction(const std::string& folder);

bool paths_ignore_case();  // on Windows and macOS

// Comparisons that ignore case where the file system does.
bool same_path(std::string_view a, std::string_view b);
bool path_within(std::string_view folder, std::string_view path);
// The part of `path` below `folder`; `path` itself when it is somewhere else.
std::string path_below(std::string_view folder, std::string_view path);

// One spelling per path, for comparing: lower case where case doesn't matter, /c/x as c:/x.
std::string path_key(std::string_view path);

}  // namespace proteus
