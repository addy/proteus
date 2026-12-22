#include "tui/clipboard.hpp"

#include "core/program.hpp"
#include "core/utf8.hpp"
#include "mcp/oauth.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <vector>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#include <libc/nt/dll.h>
#include <libc/nt/runtime.h>
#endif

namespace proteus::tui {

namespace {

bool clip_is_set(const char* variable) {
    const char* value = std::getenv(variable);
    return value && *value;
}

// Gives the text to a program as its input.
bool clip_copy_with(std::vector<std::string> argv, std::string_view text) {
    std::FILE* input = std::tmpfile();  // a pipe holds only the beginning of a long text
    if (!input) return false;
    bool copied = false;
    if (std::fwrite(text.data(), 1, text.size(), input) == text.size() && std::fflush(input) == 0 &&
        lseek(fileno(input), 0, SEEK_SET) == 0) {
        ProgramStart start;
        start.argv = std::move(argv);
        start.in = fileno(input);
        const auto end = run_program(std::move(start), 2000, [](std::string_view) {});
        copied = end.ok() && !end.value->timed_out && end.value->exit_code == 0;
    }
    std::fclose(input);
    return copied;
}

#ifdef __COSMOPOLITAN__

#define PROTEUS_CLIP_MSABI __attribute__((__ms_abi__))

bool clip_copy_on_windows(std::string_view text) {
    std::u16string wide;
    for (const char16_t c : utf8_to_utf16(text)) {
        if (c == u'\n' && !wide.ends_with(u'\r')) wide += u'\r';  // the programs there expect it
        wide += c;
    }
    const int64_t user32 = LoadLibrary(u"user32.dll"), kernel32 = GetModuleHandle("KERNEL32.DLL");
    const auto open = reinterpret_cast<int(PROTEUS_CLIP_MSABI*)(int64_t)>(GetProcAddress(user32, "OpenClipboard"));
    const auto empty = reinterpret_cast<int(PROTEUS_CLIP_MSABI*)()>(GetProcAddress(user32, "EmptyClipboard"));
    const auto set = reinterpret_cast<void*(PROTEUS_CLIP_MSABI*)(uint32_t, void*)>(GetProcAddress(user32, "SetClipboardData"));
    const auto close = reinterpret_cast<int(PROTEUS_CLIP_MSABI*)()>(GetProcAddress(user32, "CloseClipboard"));
    const auto alloc = reinterpret_cast<void*(PROTEUS_CLIP_MSABI*)(uint32_t, uint64_t)>(GetProcAddress(kernel32, "GlobalAlloc"));
    const auto lock = reinterpret_cast<void*(PROTEUS_CLIP_MSABI*)(void*)>(GetProcAddress(kernel32, "GlobalLock"));
    const auto unlock = reinterpret_cast<int(PROTEUS_CLIP_MSABI*)(void*)>(GetProcAddress(kernel32, "GlobalUnlock"));
    const auto free = reinterpret_cast<void*(PROTEUS_CLIP_MSABI*)(void*)>(GetProcAddress(kernel32, "GlobalFree"));
    if (!open || !empty || !set || !close || !alloc || !lock || !unlock || !free) return false;

    bool is_open = open(0) != 0;
    for (int tries = 0; !is_open && tries < 25; ++tries) {  // another program may be using it just now
        usleep(20 * 1000);
        is_open = open(0) != 0;
    }
    if (!is_open) return false;
    constexpr uint32_t kMovable = 2, kUnicodeText = 13;
    const size_t bytes = (wide.size() + 1) * sizeof(char16_t);
    void* memory = alloc(kMovable, bytes);
    bool copied = false;
    if (void* to = memory ? lock(memory) : nullptr) {
        std::memcpy(to, wide.c_str(), bytes);
        unlock(memory);
        copied = empty() && set(kUnicodeText, memory);  // from now on, the memory belongs to Windows
    }
    if (memory && !copied) free(memory);
    close();
    return copied;
}

#endif

}  // namespace

bool copy_to_clipboard(std::string_view text) {
    const bool remote = clip_is_set("SSH_CONNECTION") || clip_is_set("SSH_CLIENT") || clip_is_set("SSH_TTY");
    std::vector<std::vector<std::string>> programs;
#ifdef __COSMOPOLITAN__
    if (IsWindows()) return !remote && clip_copy_on_windows(text);
    // It goes by the locale how pbcopy reads its input.
    if (IsXnu() && !remote) programs.push_back({"env", "LC_ALL=en_US.UTF-8", "pbcopy"});
#endif
    if (clip_is_set("WAYLAND_DISPLAY") && !remote) programs.push_back({"wl-copy", "--type", "text/plain"});
    if (clip_is_set("DISPLAY") && !remote) programs.push_back({"xclip", "-selection", "clipboard", "-in"});
    if (clip_is_set("TMUX")) programs.push_back({"tmux", "load-buffer", "-w", "-"});  // passes it on to the terminal
    for (auto& program : programs) {
        if (clip_copy_with(std::move(program), text)) return true;
    }
    return false;
}

std::string terminal_copy_request(std::string_view text) {
    return "\x1b]52;c;" + base64_encode(reinterpret_cast<const unsigned char*>(text.data()), text.size()) + "\x07";
}

}  // namespace proteus::tui
