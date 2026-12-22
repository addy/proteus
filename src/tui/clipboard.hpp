#pragma once

#include <string>
#include <string_view>

namespace proteus::tui {

// Puts text into the clipboard with what the system has for that: a function of Windows, or a program on macOS, Linux
// and in tmux. False if there is nothing that works. So it is over SSH, where the clipboard of this computer is of no use.
bool copy_to_clipboard(std::string_view text);

// Asks the terminal to do it (OSC 52), which works over SSH, too. It doesn't answer, and not every terminal does it.
std::string terminal_copy_request(std::string_view text);

}  // namespace proteus::tui
