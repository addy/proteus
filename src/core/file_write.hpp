#pragma once

#include "core/result.hpp"

#include <string>
#include <string_view>

namespace proteus {

// Creates a file, or gives an existing one new content. Afterwards the file either has all of
// `content`, or it is as it was before and the error says why.
//
// If `path` is a symbolic link, the file behind it is written and the link stays. Permissions and
// owner stay the same too. The folder must exist, and on Windows also the file behind a link with "..".
Status write_whole_file(const std::string& path, std::string_view content);

}  // namespace proteus
