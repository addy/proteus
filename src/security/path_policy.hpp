#pragma once

#include <string>
#include <string_view>

namespace proteus {

// Returns true if any path segment matches sensitive secret files/directories
// (.env*, .ssh, .aws, id_rsa*, id_ed25519*, id_ecdsa*, id_dsa*, *.key, *.pem,
// *.p12, *.pfx, .netrc, .git-credentials), case-insensitively.
bool is_sensitive_secret_path(std::string_view path);

// The same path without ".", ".." and doubled slashes, worked out without looking at the disk.
std::string plain_path(std::string_view path);

// The name Windows really opens: it ignores dots and blanks at the end of a name, and a ":stream".
std::string windows_plain_name(std::string_view path);

// Ignores case where the file system does.
bool same_path(std::string_view a, std::string_view b);

// One spelling per path, for comparing: lower case where case doesn't matter, /c/x as c:/x.
std::string path_key(std::string_view path);

}  // namespace proteus
