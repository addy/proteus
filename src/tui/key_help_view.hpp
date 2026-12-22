// The steps to a key, on the welcome screen.
#pragma once

#include "core/key_help.hpp"
#include "tui/terminal.hpp"

namespace proteus::tui {

// Without enough room, blank lines go first. If that isn't enough, the last line says that something is missing.
void draw_key_help(CellBuffer& buf, Rect area, const KeyHelp& help, const Theme& theme);

}  // namespace proteus::tui
