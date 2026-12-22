#pragma once

#include <string_view>

// Gives the terminal back when a signal ends Proteus while the TUI has it. TerminalSession takes care of this, so a
// loop that waits for keys only has to end when ending_signal() says so. If a shell has stopped Proteus, the terminal
// belongs to that shell and stays as it is.

namespace proteus::tui {

// Remembers the modes that the terminal has now, and `undo`, the text that takes back what the TUI writes. From now on
// they are used if a signal ends Proteus. After a crash that is all that happens. SIGTERM, SIGHUP, SIGINT and SIGQUIT let
// Proteus end in order: the handler calls `wake`, which may only use what is allowed in signal handlers. A second signal
// ends Proteus at once if the first one is more than a second old. False: these modes can't be read.
bool guard_terminal(std::string_view undo, void (*wake)());

// Changes the text, after the TUI has changed something else.
void set_terminal_undo(std::string_view undo);

// Gives this thread a stack for the handler of a crash, which it needs if its own one is full. The thread that calls
// guard_terminal() has it. On Windows, the system ends Proteus at once if any other thread has no stack left.
void guard_this_thread();

// Gives the terminal back without a signal, unless one has already done it, and ends the guard.
void release_terminal();

// Only sets the modes from before, for a program that gets the terminal for a while. False if there is no terminal.
bool restore_terminal_modes();

// For a terminal that has disappeared: Proteus ends as if SIGHUP had said so.
void end_without_terminal();

// Whether a signal has given the terminal back. Then nothing may be written to it any more.
bool terminal_is_given_back();

// The signal that Proteus should end for, 0 if there is none.
int ending_signal();

}  // namespace proteus::tui
