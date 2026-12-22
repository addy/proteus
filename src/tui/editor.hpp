// Lets the user write a prompt in an editor of their own.
#pragma once

#include "core/program.hpp"
#include "core/result.hpp"

#include <csignal>
#include <string>

namespace proteus::tui {

// While this lives, Ctrl+C doesn't end Proteus. It is for the editor while that has the terminal, but the system tells
// every program there. So this has to live from before the terminal is lent until it is taken back.
class EditorSignals {
public:
    EditorSignals();
    ~EditorSignals();
    EditorSignals(const EditorSignals&) = delete;
    EditorSignals& operator=(const EditorSignals&) = delete;

private:
    struct sigaction interrupt_ {}, quit_ {};
};

// The command that starts the editor: what $VISUAL says, or else $EDITOR, or else Notepad on Windows. "" if there is none.
std::string users_editor();
std::string choose_editor(const std::string& visual, const std::string& editor, bool windows);

// What to start for a file. The command can have options, as in `code --wait`. As with Git, a shell reads it, except on
// Windows, where it can also be the path of a program with blanks in it.
ProgramStart editor_start(const std::string& command, const std::string& file, const std::string& folder,
                          const ProgramPlaces& places);

// Whether the editor has a window of its own and doesn't need the terminal. Only on Windows, a program says so in its
// header. An editor that has to be told to wait, as in `code --wait`, has a window, too.
bool editor_has_window(const std::string& command, const ProgramPlaces& places);
bool program_has_window(std::string_view start_of_file);

// Opens a text in the editor, and returns what was saved once the editor has ended. The editor works in `folder` and has
// the terminal, unless it has a window, so nothing else may use the terminal meanwhile. After an error the text is to
// stay as it was. If something was saved nevertheless, the error says where it is.
Result<std::string> edit_text(const std::string& text, const std::string& command, const std::string& folder,
                              bool has_window = false);

}  // namespace proteus::tui
