#pragma once

#include "core/result.hpp"

#include <cstddef>
#include <string>

namespace proteus {

// Reads a whole file. Only regular files, because a named pipe or a device may never end. A file with
// more than `max_bytes` is an error, too. The error's code is errno, or -1 for these two.
Result<std::string> read_regular_file(const std::string& path, size_t max_bytes, bool follow_link = true);

}  // namespace proteus
