#include "core/win_files.hpp"

#if defined(__COSMOPOLITAN__) && defined(__x86_64__)

#include "core/utf8.hpp"

#include <climits>
#include <cosmo.h>
#include <libc/nt/dll.h>
#include <libc/nt/enum/fileflagandattributes.h>
#include <libc/nt/errors.h>
#include <libc/nt/files.h>
#include <libc/nt/runtime.h>
#include <libc/nt/struct/win32fileattributedata.h>
#include <libc/nt/struct/win32finddata.h>
#include <string_view>
#include <utility>

extern "C" int __mkntpath2(const char* path, char16_t* out, int flags);

namespace proteus {
namespace win_files_detail {

constexpr uint32_t kJunction = 0xA0000003;       // IO_REPARSE_TAG_MOUNT_POINT
constexpr uint32_t kLeadsElsewhere = 0x20000000;  // the bit that all tags of links have

int64_t unix_ns(int64_t windows_time) { return (windows_time - 116444736000000000) * 100; }

int64_t join(uint32_t high, uint32_t low) { return static_cast<int64_t>(static_cast<uint64_t>(high) << 32 | low); }

}  // namespace win_files_detail

std::u16string windows_native_path(const std::string& path) {
    std::u16string out(PATH_MAX, u'\0');
    const int n = __mkntpath2(path.c_str(), out.data(), -1);
    out.resize(n > 0 ? static_cast<size_t>(n) : 0);
    return out;
}

bool windows_list_folder(const std::string& folder, const std::function<void(WindowsEntry)>& add) {
    using namespace win_files_detail;
    if (!IsWindows()) return false;
    const std::u16string all = windows_native_path(folder + (folder.ends_with('/') ? "*" : "/*"));
    // Proteus has folders of its own that Windows doesn't know, such as /zip.
    if (all.size() < 4 || (all[1] != u':' && all[1] != u'\\')) return false;
    NtWin32FindData found;
    constexpr int kWithoutShortNames = 1;
    const int64_t search = FindFirstFileEx(all.c_str(), kWithoutShortNames, &found, 0, nullptr, kNtFindFirstExLargeFetch);
    if (search == -1) return false;
    do {
        const std::u16string_view name = found.cFileName;
        if (name == u"." || name == u".." || (found.dwFileAttributes & kNtFileAttributeSystem)) continue;
        const bool marked = found.dwFileAttributes & kNtFileAttributeReparsePoint;
        const bool link = marked && (found.dwReserved0 & kLeadsElsewhere) && found.dwReserved0 != kJunction;
        add({utf16_to_utf8(name), (found.dwFileAttributes & kNtFileAttributeDirectory) != 0, link, marked});
    } while (FindNextFile(search, &found));
    const bool complete = GetLastError() == kNtErrorNoMoreFiles;
    (void)FindClose(search);
    return complete;
}

bool windows_file_state(const std::string& path, int64_t& size, int64_t& mtime_ns) {
    using namespace win_files_detail;
    if (!IsWindows()) return false;
    const std::u16string native = windows_native_path(path);
    uint32_t attributes = 0;
    // Newer versions of Windows 11 have a function that doesn't even open the file.
    using ByName = int(__attribute__((__ms_abi__))*)(const char16_t*, int, void*, uint32_t);
    static const ByName by_name =
        reinterpret_cast<ByName>(GetProcAddress(GetModuleHandle("KERNEL32.DLL"), "GetFileInformationByName"));
    struct {  // FILE_STAT_BASIC_INFORMATION
        int64_t id, created, accessed, written, changed, allocated, size;
        uint32_t attributes, tag, links, device, characteristics, reserved;
        int64_t volume, long_id[2];
    } info{};
    static_assert(sizeof(info) == 104);
    NtWin32FileAttributeData data{};
    if (by_name && by_name(native.c_str(), 3, &info, sizeof(info))) {
        attributes = info.attributes;
        size = info.size;
        mtime_ns = unix_ns(info.written);
    } else if (GetFileAttributesEx(native.c_str(), 0, &data)) {
        attributes = data.dwFileAttributes;
        size = join(data.nFileSizeHigh, data.nFileSizeLow);
        mtime_ns = unix_ns(join(data.ftLastWriteTime.dwHighDateTime, data.ftLastWriteTime.dwLowDateTime));
    } else {
        return false;
    }
    return (attributes & (kNtFileAttributeDirectory | kNtFileAttributeDevice | kNtFileAttributeReparsePoint)) == 0;
}

}  // namespace proteus

#else

namespace proteus {

std::u16string windows_native_path(const std::string&) { return {}; }
bool windows_list_folder(const std::string&, const std::function<void(WindowsEntry)>&) { return false; }
bool windows_file_state(const std::string&, int64_t&, int64_t&) { return false; }

}  // namespace proteus

#endif
