#include "core/piped_input.hpp"

#include "core/agent_loop.hpp"
#include "core/process_util.hpp"
#include "core/utf8.hpp"
#include "llm/model_facts.hpp"
#include "llm/provider.hpp"
#include "store/store.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <poll.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#include <libc/nt/dll.h>
#include <libc/nt/enum/fileinfobyhandleclass.h>
#include <libc/nt/enum/filetype.h>
#include <libc/nt/files.h>
#include <libc/nt/ipc.h>
#include <libc/nt/runtime.h>
#endif

namespace proteus {

namespace {

constexpr int kPipedWaitSeconds = 3;
constexpr size_t kPipedMost = 64 << 20;      // for a model whose limits Proteus doesn't know
constexpr size_t kPipedCountUpTo = 1 << 30;  // some programs never stop
constexpr std::string_view kPipedTag = "piped-input";
constexpr uint32_t kPipedUtf8 = 65001;  // the code page that stands for UTF-8

#if defined(__COSMOPOLITAN__) && defined(__x86_64__)

// Git Bash can have a window without a console. Programs of Windows then get its keyboard as a pipe with a name like
// \msys-1888ae32e00d56aa-pty0-from-master.
bool piped_from_git_bash_window() {
    if (!IsWindows()) return false;
    struct {
        uint32_t bytes;
        char16_t text[500];
    } name{};
    if (!GetFileInformationByHandleEx(GetStdHandle(kNtStdInputHandle), kNtFileNameInfo, &name, sizeof(name))) return false;
    const std::u16string_view text(name.text, std::min<size_t>(name.bytes / 2, 500));
    return (text.starts_with(u"\\msys-") || text.starts_with(u"\\cygwin-")) && text.find(u"-pty") != std::u16string_view::npos;
}

// Whether read() returns at once. Cosmopolitan's poll() doesn't know that for every kind of input.
bool piped_can_read() {
    const int64_t input = GetStdHandle(kNtStdInputHandle);
    uint32_t bytes = 0;
    // PeekNamedPipe() fails once no program can write to the pipe any more.
    return GetFileType(input) != kNtFileTypePipe || !PeekNamedPipe(input, nullptr, 0, nullptr, &bytes, nullptr) || bytes > 0;
}

// Text that isn't UTF-8 has one of the old code pages. Console programs print in one, and files are saved in another.
std::string piped_from_code_page(const std::string& bytes, bool is_file, uint32_t& code_page) {
    using CodePage = uint32_t(__attribute__((__ms_abi__))*)();
    using Convert = int(__attribute__((__ms_abi__))*)(uint32_t, uint32_t, const char*, int, char16_t*, int);
    const int64_t kernel = GetModuleHandle("KERNEL32.DLL");
    const auto get = reinterpret_cast<CodePage>(GetProcAddress(kernel, is_file ? "GetACP" : "GetOEMCP"));
    const auto convert = reinterpret_cast<Convert>(GetProcAddress(kernel, "MultiByteToWideChar"));
    if (get && convert) code_page = get();
    if (code_page == kPipedUtf8) return bytes;
    const int size = static_cast<int>(bytes.size());
    std::u16string text(static_cast<size_t>(convert(code_page, 0, bytes.data(), size, nullptr, 0)), 0);
    (void)convert(code_page, 0, bytes.data(), size, text.data(), static_cast<int>(text.size()));
    return utf16_to_utf8(text);
}

#else

bool piped_from_git_bash_window() { return false; }
bool piped_can_read() { return true; }
std::string piped_from_code_page(const std::string& bytes, bool, uint32_t&) { return bytes; }

#endif

// Waits for the first byte or the end of the input. Returns false if neither comes in time.
bool piped_wait() {
    const int64_t until = unix_now_ms() + kPipedWaitSeconds * 1000;
    while (true) {
        const int64_t left = std::max<int64_t>(until - unix_now_ms(), 0);
        if (process_is_windows_host()) {
            if (piped_can_read()) return true;
            if (left == 0) return false;
            usleep(10000);
        } else {
            struct pollfd input {STDIN_FILENO, POLLIN, 0};
            const int ready = poll(&input, 1, static_cast<int>(left));
            if (ready == 0) return false;
            if (ready > 0 || errno != EINTR) return true;  // if something is wrong with it, read() says what
        }
    }
}

// Reads stdin to its end, but keeps no more than `limit` allows. `size` counts all of it.
Result<std::string> piped_read(size_t limit, size_t& size) {
    std::string bytes;
    std::vector<char> part(65536);
    while (size < kPipedCountUpTo) {
        const ssize_t n = read(STDIN_FILENO, part.data(), part.size());
        if (n > 0) {
            size += static_cast<size_t>(n);
            if (size <= limit) bytes.append(part.data(), static_cast<size_t>(n));
        } else if (n < 0 && errno == EAGAIN) {
            struct pollfd input {STDIN_FILENO, POLLIN, 0};
            (void)poll(&input, 1, -1);
        } else if (n == 0 || errno == EBADF) {  // EBADF: Proteus was started without any stdin
            break;
        } else if (errno != EINTR) {
            return Result<std::string>::Err(std::string("Can't read the piped input: ") + std::strerror(errno));
        }
    }
    return Result<std::string>::Ok(std::move(bytes));
}

std::string piped_size(size_t bytes) {
    if (bytes < 1024) return std::to_string(bytes) + (bytes == 1 ? " byte" : " bytes");
    if (bytes >= 10240) return format_image_size(bytes);
    const size_t tenths = bytes * 10 / 1024;
    return std::to_string(tenths / 10) + "." + std::to_string(tenths % 10) + " KB";
}

// Makes UTF-8 of what has arrived. `remark` tells the user about bytes that weren't.
std::string piped_text(const std::string& bytes, std::string& remark) {
    size_t replaced = 0;
    std::string text = to_valid_utf8(bytes, &replaced);
    if (replaced > 0 && process_is_windows_host() && !has_utf16_bom(bytes) && !mostly_utf8(bytes)) {
        struct stat st {};
        const bool is_file = fstat(STDIN_FILENO, &st) == 0 && S_ISREG(st.st_mode);
        uint32_t code_page = kPipedUtf8;
        text = to_valid_utf8(piped_from_code_page(bytes, is_file, code_page), &replaced);
        if (code_page != kPipedUtf8) {
            remark = "The input isn't UTF-8, so Proteus reads it in code page " + std::to_string(code_page) + ".";
        }
    }
    if (replaced > 0) {
        remark += std::string(remark.empty() ? "" : " ") + "Not all of the input is text. The model gets � in " +
                  std::to_string(replaced) + (replaced == 1 ? " place." : " places.");
    }
    while (text.starts_with("\xEF\xBB\xBF")) text.erase(0, 3);  // the byte order mark, which Windows PowerShell can send twice
    return text;
}

}  // namespace

PipedLimit piped_limit(AgentLoop& agent) {
    const ModelFacts model = agent.model();
    // How much ordinary text this many tokens are, by the same estimate as for the length of a conversation
    const auto text_of = [&](int64_t tokens) {
        return static_cast<size_t>(std::max<int64_t>(tokens, 0) * (model.family == ModelFamily::Claude ? 5 : 8) / 2);
    };
    if (const int64_t window = agent.config().context_window; window > 0) {
        const int64_t taken = agent.prefix_tokens();
        const size_t room = text_of(window - taken);
        return {room, "The context window is set to " + std::to_string(window) + " tokens, and the system prompt and the tools take about " +
                          std::to_string(taken) + " of them. That leaves room for " + format_image_size(room) + " of text."};
    }
    if (model.known) {
        // Only what can't fit, whatever the text looks like. For the rest, the provider decides, because it counts exactly.
        return {static_cast<size_t>(model.max_prompt) * 8, "The model takes " + std::to_string(model.max_prompt) + " tokens, which is about " +
                                                               format_image_size(text_of(model.max_prompt)) + " of text."};
    }
    return {kPipedMost, "Proteus sends at most " + format_image_size(kPipedMost) + "."};
}

Result<PrintPrompt> read_print_prompt(const std::string& prompt, const PipedLimit& limit) {
    using R = Result<PrintPrompt>;
    const bool is_prompt = prompt == "-";
    if (!is_prompt) {
        if (isatty(STDIN_FILENO) || piped_from_git_bash_window()) return R::Ok({prompt, ""});
        // A shell reads a script or a list line by line, so its position is past the start. The rest of it is no input for us.
        struct stat st {};
        const off_t position = fstat(STDIN_FILENO, &st) == 0 && S_ISREG(st.st_mode) ? lseek(STDIN_FILENO, 0, SEEK_CUR) : 0;
        if (position > 0) {
            return R::Ok({prompt, position >= st.st_size ? "" : "Another program has already read from the file on stdin, so Proteus leaves "
                                                                "the rest alone. To add it to the prompt, use: cat | proteus ..."});
        }
        if (!piped_wait()) {
            return R::Ok({prompt, "Nothing arrived on stdin within " + std::to_string(kPipedWaitSeconds) +
                                      " seconds, so Proteus goes on without it. Close stdin to skip this wait."});
        }
    }
    size_t size = 0;
    const auto bytes = piped_read(limit.bytes, size);
    if (!bytes.ok()) return R::Err(bytes.error->message);
    if (size > limit.bytes || size >= kPipedCountUpTo) {
        return R::Err("The piped input is too large: " + (size < kPipedCountUpTo ? piped_size(size) : "more than 1 GB") + ". " + limit.why);
    }
    PrintPrompt out;
    const std::string text = piped_text(*bytes.value, out.remark);
    if (is_prompt) {
        out.text = trim(text);
    } else if (trim(text).empty()) {
        out.text = prompt;
    } else {
        // The end of the block has to be unmistakable, also after a text about piped input.
        std::string tag(kPipedTag);
        for (int i = 2; text.find("</" + tag + ">") != std::string::npos; ++i) tag = std::string(kPipedTag) + "-" + std::to_string(i);
        out.text = prompt + (prompt.empty() ? "" : "\n\n") + "<" + tag + ">\n" + text + (text.ends_with('\n') ? "" : "\n") + "</" + tag + ">";
        // Said every time, because a loop that reads a list would otherwise lose the rest of it without a word.
        out.remark = "Added " + piped_size(size) + " of piped input to the prompt." + (out.remark.empty() ? "" : " ") + out.remark;
    }
    return R::Ok(std::move(out));
}

bool mostly_utf8(std::string_view bytes) {
    size_t characters = 0, bad = 0;
    for (size_t pos = 0; pos < bytes.size();) {
        const size_t start = pos;
        (void)utf8_next(bytes, pos);
        if (pos - start > 1) ++characters;
        else if (static_cast<unsigned char>(bytes[start]) >= 0x80) ++bad;
    }
    return bad <= characters;
}

std::string_view before_piped_input(std::string_view prompt) {
    const std::string tag = "<" + std::string(kPipedTag);
    return prompt.starts_with(tag) ? std::string_view() : prompt.substr(0, prompt.find("\n\n" + tag));
}

}  // namespace proteus
