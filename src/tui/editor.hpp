// Lets the user write a prompt in an editor of their own.
#pragma once

#include "core/program.hpp"
#include "core/result.hpp"

#include <string>

namespace proteus::tui {

// The command that starts the editor: what $VISUAL says, or else $EDITOR, or else Notepad on Windows. "" if there is none.
std::string users_editor();
std::string choose_editor(const std::string& visual, const std::string& editor, bool windows);

// What to start for a file. The command can have options, as in `code --wait`. As with Git, a shell reads it, except on
// Windows, where it can also be the path of a program with blanks in it.
ProgramStart editor_start(const std::string& command, const std::string& file, const std::string& folder,
                          const ProgramPlaces& places);

// Opens a text in the editor, and returns what was saved once the editor has ended. The editor works in `folder` and has
// the terminal, so nothing else may use it meanwhile. After an error the text is to stay as it was. If something was
// saved nevertheless, the error says where it is.
Result<std::string> edit_text(const std::string& text, const std::string& command, const std::string& folder);

}  // namespace proteus::tui
