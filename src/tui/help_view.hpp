#pragma once

#include "tui/terminal.hpp"

#include <string>
#include <utility>
#include <vector>

namespace proteus::tui {

struct PaletteEntry {
    std::string command;      // e.g. "/compact"
    std::string category;     // "built-in", or "plugin:" and the plugin's name
    std::string description;
};

// All commands and keys in groups, for /help. The keys are a table in help_view.cpp.
class HelpView {
public:
    void show(const std::vector<PaletteEntry>& commands);
    bool handle(const InputEvent& ev);  // false if it should close
    void draw(CellBuffer& buf, const Theme& theme);

private:
    struct Group {
        std::string title;
        std::vector<std::pair<std::string, std::string>> rows;  // a command or a key, and what it does
    };

    std::vector<Group> groups_;
    int top_ = 0;   // the first line on the screen
    int last_ = 0;  // the same after scrolling to the end
    int page_ = 1;  // how many lines fit
};

}  // namespace proteus::tui
