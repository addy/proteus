#include "tui/help_view.hpp"

#include "tui/markdown.hpp"

#include <algorithm>
#include <string_view>

namespace proteus::tui {

namespace {

struct HelpKeys {
    const char* title;
    std::vector<std::pair<const char*, const char*>> keys;
};

struct HelpCommands {
    const char* title;
    std::vector<std::string_view> commands;
};

// What is used all the time comes first, so that it is there without scrolling.
const HelpKeys kHelpBasics = {
    "Basics",
    {{"Enter", "Send the prompt. While Proteus works, the model gets it with its next step"},
     {"Ctrl+J", "New line. In many terminals, Shift+Enter works, too"},
     {"/", "Choose a command"},
     {"@", "Choose a file of this project, to name it in the prompt"},
     {"!", "Run a command in the shell. The model sees it and its output"},
     {"Ctrl+O", "Show everything, or less again: output of tools, changes, thoughts, a provider's answer"},
     {"Esc", "Stop Proteus. If messages wait, take them back first"},
     {"Ctrl+C", "Stop Proteus, or clear the prompt. Twice in a row: leave"}},
};

const std::vector<HelpCommands> kHelpCommands = {
    {"Commands: model", {"/model", "/provider", "/effort"}},
    {"Commands: conversation", {"/new", "/sessions", "/compact", "/clear", "/copy", "/image", "/paste"}},
    {"Commands: permissions and checks", {"/mode", "/permissions", "/dry-run", "/verify"}},
    {"Commands: work in the background", {"/tasks", "/triggers", "/every", "/on-change", "/on-fail"}},
    {"Commands: extensions", {"/mcp", "/skills", "/hooks", "/promoted"}},
    {"Commands: window", {"/steps", "/sidebar", "/expand", "/help", "/exit"}},
};

const std::vector<HelpKeys> kHelpKeys = {
    {"Keys: writing",
     {{"↑, ↓", "Earlier prompts"},
      {"Ctrl+R", "Search earlier prompts"},
      {"Ctrl+X", "Write the prompt in your own editor ($VISUAL or $EDITOR)"},
      {"Ctrl+V, Alt+V", "Paste an image or a text"},
      {"Ctrl+←, Ctrl+→", "Move by a word"},
      {"Ctrl+W", "Delete the word before the cursor"},
      {"Ctrl+U", "Delete the line"},
      {"Ctrl+S", "Stop Proteus, and send the draft and all waiting messages at once"}}},
    {"Keys: looking around",
     {{"PgUp, PgDn", "Scroll, like the mouse wheel"},
      {"End", "Go back to the newest line after that"},
      {"Ctrl+F", "Show all of a row that leaves something out"},
      {"Shift+↑, Shift+↓", "Select a row. Enter then shows all of it"},
      {"Ctrl+P", "Search all commands"},
      {"Ctrl+B", "Sidebar: session, instructions, MCP servers, skills, hooks"},
      {"Ctrl+T", "Work in the background"},
      {"Ctrl+G", "Steps of the plan"},
      {"Ctrl+L", "Draw the screen again"}}},
    {"Keys: when Proteus asks for approval",
     {{"y", "Allow it once"},
      {"s", "Allow it for this session"},
      {"a, then Enter", "Always allow it in this project"},
      {"n", "Say no, and tell Proteus what to do instead"},
      {"v", "Show everything that is being approved"}}},
};

}  // namespace

void HelpView::show(const std::vector<PaletteEntry>& commands) {
    groups_.clear();
    top_ = 0;
    const auto add_keys = [this](const HelpKeys& keys) { groups_.push_back({keys.title, {keys.keys.begin(), keys.keys.end()}}); };
    std::vector<PaletteEntry> left = commands;
    const auto take = [&left](Group& group, const auto& wanted) {
        for (const PaletteEntry& entry : left) {
            if (wanted(entry)) group.rows.emplace_back(entry.command, entry.description);
        }
        std::erase_if(left, wanted);
    };

    add_keys(kHelpBasics);
    for (const HelpCommands& row : kHelpCommands) {
        Group group{row.title, {}};
        for (const std::string_view name : row.commands) {
            take(group, [&](const PaletteEntry& entry) { return entry.command == name && entry.category == "built-in"; });
        }
        groups_.push_back(std::move(group));
    }
    while (!left.empty()) {  // those of plugins, and the ones that the table lacks
        const std::string from = left.front().category;
        Group group{from.starts_with("plugin:") ? "Plugin " + from.substr(7) : "More commands", {}};
        take(group, [&](const PaletteEntry& entry) { return entry.category == from; });
        groups_.push_back(std::move(group));
    }
    for (const HelpKeys& keys : kHelpKeys) add_keys(keys);
}

bool HelpView::handle(const InputEvent& ev) {
    int by = 0;
    if (ev.kind == InputEvent::Kind::Mouse) {
        by = ev.mouse_kind == MouseKind::WheelUp ? -3 : ev.mouse_kind == MouseKind::WheelDown ? 3 : 0;
    } else if (ev.kind == InputEvent::Kind::Key) {
        const int page = std::max(1, page_ - 1);  // one line stays
        switch (ev.key) {
            case KeyCode::Escape:
            case KeyCode::Enter: return false;
            case KeyCode::Up: by = -1; break;
            case KeyCode::Down: by = 1; break;
            case KeyCode::PageUp: by = -page; break;
            case KeyCode::PageDown: by = page; break;
            case KeyCode::Home: by = -last_; break;
            case KeyCode::End: by = last_; break;
            default: break;
        }
    }
    top_ = std::clamp(top_ + by, 0, last_);
    return true;
}

void HelpView::draw(CellBuffer& buf, const Theme& theme) {
    const int width = std::min(buf.cols() - 4, 96), room = width - 4, names = std::min(18, room / 2);
    const CellStyle title = make_style(theme.accent, theme.panel_bg, kAttrBold), name = make_style(theme.accent, theme.panel_bg);
    const CellStyle text = make_style(theme.fg, theme.panel_bg), muted = make_style(theme.muted, theme.panel_bg);

    std::vector<StyledLine> lines;
    for (const Group& group : groups_) {
        if (!lines.empty()) lines.emplace_back();
        lines.push_back({{{group.title, title}}});
        for (const auto& [what, does] : group.rows) {
            std::string left = what;
            if (display_width(what) + 2 > names) {  // the command of a plugin can have any length
                for (StyledLine& line : render_plain_wrapped(what, std::max(1, room), name)) lines.push_back(std::move(line));
                left.clear();
            }
            for (StyledLine& line : render_plain_wrapped(does, std::max(1, room - names), text)) {
                left.append(static_cast<size_t>(std::max(0, names - display_width(left))), ' ');
                line.spans.insert(line.spans.begin(), StyledSpan{left, name});
                lines.push_back(std::move(line));
                left.clear();
            }
        }
    }

    const int height = std::min(buf.rows() - 2, static_cast<int>(lines.size()) + 2);
    const Rect box{(buf.cols() - width) / 2, (buf.rows() - height) / 2, width, height};
    page_ = std::max(1, height - 2);
    last_ = std::max(0, static_cast<int>(lines.size()) - page_);
    top_ = std::min(top_, last_);
    buf.draw_box(box, name, text, true, "Help (↑↓ scroll, Esc closes)", &title);
    for (int i = 0; i < page_ && top_ + i < static_cast<int>(lines.size()); ++i) {
        int x = box.x + 2;
        const int end = x + room;
        for (const StyledSpan& span : lines[static_cast<size_t>(top_ + i)].spans) x += buf.put_text(x, box.y + 1 + i, end - x, span.text, span.style);
    }
    if (top_ < last_) buf.put_text(box.x + 2, box.y + height - 1, room, " ↓ " + std::to_string(last_ - top_) + " more ", muted);
}

}  // namespace proteus::tui
