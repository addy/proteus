#include "tui/editor.hpp"

#include "core/file_read.hpp"
#include "core/file_write.hpp"
#include "core/process_util.hpp"
#include "core/utf8.hpp"
#include "store/store.hpp"
#include "tools/text_format.hpp"
#include "tui/terminal_guard.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <string_view>
#include <unistd.h>

namespace proteus::tui {
namespace {

constexpr size_t kEditorMaxBytes = 16u << 20;

// If an editor in the background reaches for the terminal, the system stops all of its group. Proteus only waits for the
// editor then, and has to go on, so that a signal can end it. A handler does that, because the editor would inherit SIG_IGN.
class EditorCantStopUs {
public:
    EditorCantStopUs() {
        struct sigaction nothing {};
        nothing.sa_handler = [](int) {};
        nothing.sa_flags = SA_RESTART;
        (void)sigaction(SIGTTIN, &nothing, &read_);
        (void)sigaction(SIGTTOU, &nothing, &write_);
    }
    ~EditorCantStopUs() {
        if (ending_signal() != 0) return;  // Proteus ignores them then
        (void)sigaction(SIGTTIN, &read_, nullptr);
        (void)sigaction(SIGTTOU, &write_, nullptr);
    }
    EditorCantStopUs(const EditorCantStopUs&) = delete;
    EditorCantStopUs& operator=(const EditorCantStopUs&) = delete;

private:
    struct sigaction read_ {}, write_ {};
};

// The words of a command on Windows. All of it can also be the path of one program.
std::vector<std::string> editor_words(const std::string& command, const ProgramPlaces& places) {
    if (find_program(command, places).ok()) return {command};
    std::vector<std::string> words;
    char quote = '\0';
    bool in_word = false;
    for (const char c : command) {
        const bool blank = quote == '\0' && (c == ' ' || c == '\t');
        if (!blank && !in_word) words.emplace_back();
        in_word = !blank;
        if (quote == '\0' ? c == '"' || c == '\'' : c == quote) quote = quote == '\0' ? c : '\0';
        else if (!blank) words.back() += c;
    }
    return words;
}

// A new file that only the user can read.
Status editor_write_file(const std::string& path, std::string_view content) {
    const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) return Status::Err(std::strerror(errno));
    close(fd);
    return write_whole_file(path, content);
}

}  // namespace

EditorSignals::EditorSignals() {
    struct sigaction nothing {};
    nothing.sa_handler = [](int) {};  // with SIG_IGN, the editor would ignore the signal too
    nothing.sa_flags = SA_RESTART;
    (void)sigaction(SIGINT, &nothing, &interrupt_);
    (void)sigaction(SIGQUIT, &nothing, &quit_);
}

EditorSignals::~EditorSignals() {
    // A Ctrl+C from the last moment can still be waiting for a thread. Ignoring the signal discards it.
    (void)signal(SIGINT, SIG_IGN);
    (void)signal(SIGQUIT, SIG_IGN);
    (void)sigaction(SIGINT, &interrupt_, nullptr);
    (void)sigaction(SIGQUIT, &quit_, nullptr);
}

std::string users_editor() {
    return choose_editor(original_env_value("VISUAL"), original_env_value("EDITOR"), process_is_windows_host());
}

std::string choose_editor(const std::string& visual, const std::string& editor, bool windows) {
    for (const std::string& choice : {trim(visual), trim(editor)}) {
        if (!choice.empty()) return choice;
    }
    return windows ? "notepad" : "";
}

ProgramStart editor_start(const std::string& command, const std::string& file, const std::string& folder,
                          const ProgramPlaces& places) {
    ProgramStart start;
    start.cwd = folder;
    if (!places.windows) {
        // The trap keeps the shell there when Ctrl+C is pressed in the editor. The editor itself still gets the signal.
        start.argv = {"/bin/sh", "-c", "trap : INT QUIT\n" + command + " \"$@\"", command, file};
        return start;
    }
    std::vector<std::string>& words = start.argv;
    words = editor_words(command, places);
    // Windows 11 opens the Store's Notepad instead of this one. That happens inside the program that starts it, and an
    // exception there would end Proteus, although Windows handles it and opens the old Notepad. So cmd.exe starts it.
    // It can't work in a network folder, but Notepad doesn't need the folder.
    if (const auto program = words.empty() ? Result<std::string>::Err("") : find_program(words[0], places);
        program.ok() && to_lower(*program.value).ends_with("\\notepad.exe")) {
        std::vector<std::string> arguments(words.begin() + 1, words.end());
        arguments.push_back(file);
        if (auto line = batch_file_arguments(*program.value, arguments); line.ok()) {
            start.argv = {places.system + "\\cmd.exe"};
            start.raw_arguments = std::move(*line.value);
            start.cwd = places.system;
            return start;
        }
    }
    words.push_back(file);
    return start;
}

bool program_has_window(std::string_view start_of_file) {
    const auto number_at = [&](size_t pos, size_t bytes) {
        size_t n = 0;
        for (size_t i = pos + bytes; i-- > pos;) {
            n = n * 256 + (i < start_of_file.size() ? static_cast<unsigned char>(start_of_file[i]) : 0);
        }
        return n;
    };
    const size_t header = number_at(0x3c, 4);
    constexpr std::string_view kSignature("PE\0\0", 4);
    constexpr size_t kGraphical = 2;  // IMAGE_SUBSYSTEM_WINDOWS_GUI
    return header < start_of_file.size() && start_of_file.substr(header).starts_with(kSignature) &&
           number_at(header + 92, 2) == kGraphical;
}

bool editor_has_window(const std::string& command, const ProgramPlaces& places) {
    if (!places.windows) return false;
    const std::vector<std::string> words = editor_words(command, places);
    const auto program = find_program(words.empty() ? "" : words[0], places);
    if (!program.ok()) return false;
    const auto has = [&](const char* option) { return std::find(words.begin() + 1, words.end(), option) != words.end(); };
    const bool command_file = to_lower(*program.value).ends_with(".cmd");
    if (has("--wait") || (has("-w") && command_file)) return true;  // `nano -w` means something else
    const int fd = open(own_path(*program.value).c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    std::string start(4096, '\0');
    const ssize_t size = read(fd, start.data(), start.size());
    close(fd);
    return size > 0 && program_has_window(std::string_view(start).substr(0, static_cast<size_t>(size)));
}

Result<std::string> edit_text(const std::string& text, const std::string& command, const std::string& folder,
                              bool has_window) {
    using R = Result<std::string>;
    const ProgramPlaces places = system_program_places();
    // The Notepad of Windows 11 would show and save a .md file as formatted text.
    const bool notepad = to_lower(command).find("notepad") != std::string::npos;
    const std::string path = own_path(temp_folder()) + "/proteus_" + generate_id("prompt") + (notepad ? ".txt" : ".md");
    std::string shown = native_path(path);
    if (places.windows) std::replace(shown.begin(), shown.end(), '/', '\\');

    const std::string before = text.empty() || text.ends_with('\n') ? text : text + "\n";
    if (const Status written = editor_write_file(path, before); !written.ok()) {
        (void)std::remove(path.c_str());
        return R::Err("Can't write " + shown + " for the editor: " + written.error->message);
    }

    ProgramStart start = editor_start(command, shown, folder, places);
    if (!has_window) {  // for one with a window, even cmd.exe would change the modes of the terminal
        start.in = STDIN_FILENO;
        start.out = STDOUT_FILENO;
        start.err = STDERR_FILENO;
    }
    const EditorCantStopUs going_on;
    auto editor = start_program(start);
    if (!editor.ok()) {
        (void)std::remove(path.c_str());
        return R::Err("Can't open the editor. " + editor.error->message);
    }
    int exit_code = 0;
    while (!editor.value->has_ended(&exit_code)) {
        if (ending_signal() != 0) return R::Err("Proteus has to end.");  // the file stays, because the editor can still save it
        usleep(10000);
    }

    auto content = read_regular_file(path, kEditorMaxBytes);
    std::string problem;
    if (exit_code == 127 && !places.windows) problem = "Can't open the editor. " + command + " wasn't found.";
    else if (exit_code != 0) problem = "The editor ended with exit code " + std::to_string(exit_code) + ".";
    else if (!content.ok()) problem = "Can't read what the editor has saved: " + content.error->message + ".";
    if (!problem.empty()) {
        problem += " The prompt is as it was.";
        const bool saved = content.ok() ? *content.value != before : content.error->code != ENOENT;
        if (saved) return R::Err(problem + " The text from the editor is in " + shown);
    }
    (void)std::remove(path.c_str());
    if (!problem.empty()) return R::Err(problem);
    if (*content.value == before) return R::Ok(text);
    std::string edited = EditableText(to_valid_utf8(std::move(*content.value))).text();
    edited.resize(edited.find_last_not_of('\n') + 1);  // npos + 1 is 0
    return R::Ok(std::move(edited));
}

}  // namespace proteus::tui
