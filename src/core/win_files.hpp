#pragma once

#include <cstdint>
#include <functional>
#include <string>

// What Windows itself says about files.
//
// Cosmopolitan's readdir() and stat() open every file for that. It takes ten times as long, and Windows
// has each new file checked for viruses first: 3 ms for every one of them.
//
// On other systems, these functions return false.

namespace proteus {

// A path as Cosmopolitan's own file functions pass it on to Windows, or nothing if it is too long.
std::u16string windows_native_path(const std::string& path);

struct WindowsEntry {
    std::string name;
    bool folder = false;
    bool link = false;    // a symbolic link
    bool marked = false;  // a folder that may lead somewhere else, see is_junction()
};

// Lists a folder in any order, without . and .. and without system files, which readdir() leaves out as
// well. Returns false if that didn't work.
bool windows_list_folder(const std::string& folder, const std::function<void(WindowsEntry)>& add);

// The size and the time of the last change, also while a program has the file open. Returns false if
// it isn't a regular file or can't be found, and for links.
bool windows_file_state(const std::string& path, int64_t& size, int64_t& mtime_ns);

}  // namespace proteus
