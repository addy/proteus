#include "tui/key_help_view.hpp"

#include "tui/markdown.hpp"

#include <algorithm>
#include <iterator>
#include <string>
#include <utility>
#include <vector>

namespace proteus::tui {

void draw_key_help(CellBuffer& buf, Rect area, const KeyHelp& help, const Theme& theme) {
    if (area.w <= 0 || area.h <= 0) return;
    std::vector<StyledLine> lines;
    const auto add = [&](const std::string& text, Rgb color) {
        for (auto& line : render_plain_wrapped(text, area.w, make_style(color, theme.bg))) lines.push_back(std::move(line));
    };
    add(help.missing, theme.warning);
    add("", theme.fg);
    for (const auto& line : help.steps) add(line.text, line.to_copy ? theme.accent : theme.fg);

    const size_t room = static_cast<size_t>(area.h);
    while (lines.size() > room) {
        const auto blank = std::find_if(lines.rbegin(), lines.rend(), [](const StyledLine& line) { return line.spans.empty(); });
        if (blank == lines.rend()) break;
        lines.erase(std::next(blank).base());
    }
    if (lines.size() > room) {
        lines.resize(room - 1);
        add("… A larger window shows the rest.", theme.muted);
    }
    for (size_t i = 0; i < std::min(lines.size(), room); ++i) {
        draw_styled_line(buf, area.x, area.y + static_cast<int>(i), area.w, lines[i], theme.bg);
    }
}

}  // namespace proteus::tui
