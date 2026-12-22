#include "tui/session_list.hpp"

#include "core/saved_sessions.hpp"
#include "security/path_policy.hpp"

#include <algorithm>

namespace proteus::tui {

namespace {

constexpr int kNewSession = -1;

// The end of a path, because that is what tells folders apart: "…/projects/proteus".
std::string end_of_path(const std::string& path, int max_cols) {
    if (display_width(path) <= max_cols) return path;
    const auto letters = split_graphemes(path);
    size_t at = path.size();
    int cols = 1;
    for (auto it = letters.rbegin(); it != letters.rend() && cols + it->width <= max_cols; ++it) {
        cols += it->width;
        at -= it->bytes.size();
    }
    if (const size_t name = path.find_first_of("/\\", at); name != std::string::npos && name + 1 < path.size()) at = name;
    return "…" + path.substr(at);
}

}  // namespace

void SessionList::show(std::vector<SessionRecord> sessions, const std::string& folder, const std::string& current_id) {
    entries_.clear();
    for (auto& session : sessions) {
        Entry e;
        e.title = title_text(session);
        e.folder = folder_text(session.workspace_path);
        e.words = to_lower(e.title + "\n" + e.folder + "\n" + session.provider + "/" + session.model);
        if (same_path(session.workspace_path, folder)) e.folder.clear();
        e.current = session.id == current_id;
        e.session = std::move(session);
        entries_.push_back(std::move(e));
    }
    query_.clear();
    filter();
}

// Every word has to be there somewhere. IDs are random, so a short word would be in many of them. They count only from their
// beginning. Selects the first session that isn't open already, here or in another Proteus.
void SessionList::filter() {
    std::vector<std::string> words(1);
    for (const char c : to_lower(query_)) {
        if (c != ' ') words.back() += c;
        else words.emplace_back();
    }
    rows_.clear();
    if (query_.empty()) rows_.push_back(kNewSession);
    for (size_t i = 0; i < entries_.size(); ++i) {
        const std::string &text = entries_[i].words, id = to_lower(entries_[i].session.id);
        const auto matches = [&](const std::string& word) {
            return text.find(word) != std::string::npos || (word.size() > 4 && id.starts_with(word));
        };
        if (std::all_of(words.begin(), words.end(), matches)) rows_.push_back(static_cast<int>(i));
    }
    const auto first = std::find_if(rows_.begin(), rows_.end(), [&](int row) {
        if (row == kNewSession) return false;
        const Entry& e = entries_[static_cast<size_t>(row)];
        return !e.current && !e.session.open_elsewhere;
    });
    selected_ = first == rows_.end() ? 0 : static_cast<int>(first - rows_.begin());
    top_ = 0;
}

const SessionRecord* SessionList::selected() const {
    if (selected_ >= static_cast<int>(rows_.size())) return nullptr;
    const int row = rows_[static_cast<size_t>(selected_)];
    return row == kNewSession ? nullptr : &entries_[static_cast<size_t>(row)].session;
}

void SessionList::mark_open_elsewhere() {
    if (selected()) entries_[static_cast<size_t>(rows_[static_cast<size_t>(selected_)])].session.open_elsewhere = true;
}

SessionList::Choice SessionList::handle(const InputEvent& ev) {
    const int last = static_cast<int>(rows_.size()) - 1;
    const auto select = [&](int row) {
        selected_ = std::clamp(row, 0, std::max(0, last));
        return Choice::None;
    };
    if (ev.kind == InputEvent::Kind::Mouse) {
        if (ev.mouse_kind == MouseKind::WheelUp) return select(selected_ - 3);
        if (ev.mouse_kind == MouseKind::WheelDown) return select(selected_ + 3);
        return Choice::None;
    }
    if (ev.kind == InputEvent::Kind::Paste || (ev.key == KeyCode::Char && !(ev.mods & (kModCtrl | kModAlt)))) {
        for (const char c : ev.text) query_ += c == '\n' || c == '\r' || c == '\t' ? ' ' : c;
        filter();
        return Choice::None;
    }
    switch (ev.key) {
        case KeyCode::Up: return select(selected_ == 0 ? last : selected_ - 1);
        case KeyCode::Down: return select(selected_ == last ? 0 : selected_ + 1);
        case KeyCode::PageUp: return select(selected_ - page_);
        case KeyCode::PageDown: return select(selected_ + page_);
        case KeyCode::Home: return select(0);
        case KeyCode::End: return select(last);
        case KeyCode::Escape: return Choice::Close;
        case KeyCode::Enter: return rows_.empty() ? Choice::None : selected() ? Choice::Open : Choice::New;
        case KeyCode::Backspace:
            query_.resize(prev_grapheme_offset(query_, query_.size()));
            filter();
            return Choice::None;
        default: return Choice::None;
    }
}

void SessionList::draw(CellBuffer& buf, const Theme& theme, int64_t now_sec) {
    const int needed = static_cast<int>(entries_.size()) + 7;  // with the new session, the filter, the details and the frame
    const int width = std::min(buf.cols() - 4, 100), height = std::min({buf.rows() - 2, 30, needed});
    const Rect box{(buf.cols() - width) / 2, (buf.rows() - height) / 2, width, height};
    const CellStyle title = make_style(theme.accent, theme.panel_bg, kAttrBold);
    const CellStyle muted = make_style(theme.muted, theme.panel_bg), border = make_style(theme.border, theme.panel_bg);
    buf.draw_box(box, make_style(theme.accent, theme.panel_bg), make_style(theme.fg, theme.panel_bg), true,
                 "Sessions (Enter opens, Esc closes)", &title);

    const int x = box.x + 2, room = width - 4;
    const size_t found = rows_.size() - (query_.empty() ? 1 : 0);
    const std::string count = (query_.empty() ? "" : std::to_string(found) + " of ") + std::to_string(entries_.size());
    const int input = room - 2 - display_width(count) - 2;
    buf.put_text(x, box.y + 1, 2, "> ", make_style(theme.fg, theme.panel_bg, kAttrBold));
    if (query_.empty()) buf.put_text(x + 2, box.y + 1, input, "type to filter", muted);
    else buf.put_text(x + 2, box.y + 1, input, query_, make_style(theme.fg, theme.panel_bg, kAttrBold));
    buf.set_cursor(x + 2 + std::min(display_width(query_), std::max(0, input)), box.y + 1, true);
    buf.put_text(x + room - display_width(count), box.y + 1, display_width(count), count, muted);
    buf.draw_hline(box.x + 1, box.y + 2, width - 2, border);

    // The last line has what doesn't fit into the list.
    const bool details = height >= 8;
    page_ = std::max(1, height - 4 - (details ? 2 : 0));
    top_ = std::min(top_, std::max(0, static_cast<int>(rows_.size()) - page_));
    top_ = std::clamp(top_, selected_ - page_ + 1, selected_);
    for (int i = 0; i < page_ && top_ + i < static_cast<int>(rows_.size()); ++i) {
        draw_row(buf, theme, Rect{box.x + 1, box.y + 3 + i, width - 2, 1}, static_cast<size_t>(top_ + i), now_sec);
    }
    if (rows_.empty()) buf.put_text(x, box.y + 3, room, "No session has all of these words.", muted);
    if (!details) return;
    buf.draw_hline(box.x + 1, box.y + height - 3, width - 2, border);
    const SessionRecord* s = selected();
    if (s && s->open_elsewhere) {
        const std::string text = "Open in another Proteus. To go on with it here, close it there first.";
        buf.put_text(x, box.y + height - 2, room, truncate_display(text, room), make_style(theme.warning, theme.panel_bg));
    } else if (s) {
        const std::string effort = s->effort && !s->effort->empty() ? " (" + *s->effort + ")" : "";
        const std::string text = s->id + "  " + s->provider + "/" + s->model + effort + "  ";
        const int used = buf.put_text(x, box.y + height - 2, room, text, muted);
        buf.put_text(x + used, box.y + height - 2, room - used, end_of_path(folder_text(s->workspace_path), room - used), muted);
    }
}

void SessionList::draw_row(CellBuffer& buf, const Theme& theme, Rect line, size_t row, int64_t now_sec) const {
    const bool selected = static_cast<int>(row) == selected_;
    const Rgb bg = selected ? theme.selection_bg : theme.panel_bg;
    const uint8_t attrs = selected ? (theme.selection_bg.is_default() ? kAttrBold | kAttrReverse : kAttrBold) : kAttrNone;
    const auto style = [&](Rgb fg) { return make_style(attrs & kAttrReverse ? theme.accent : fg, bg, attrs); };
    buf.fill_rect(line, style(theme.fg));
    const int x = line.x + 1;
    int room = line.w - 2;
    if (rows_[row] == kNewSession) {
        buf.put_text(x, line.y, room, "+ New Session", style(theme.success));
        return;
    }
    const Entry& e = entries_[static_cast<size_t>(rows_[row])];
    const std::string age = last_used_text(e.session, now_sec);
    buf.put_text(x + room - display_width(age), line.y, display_width(age), age, style(e.session.open_elsewhere ? theme.warning : theme.muted));
    room -= 8;
    if (!e.folder.empty()) {
        const int cols = std::min(32, room / 3);
        buf.put_text(x + room - cols, line.y, cols, end_of_path(e.folder, cols), style(theme.muted));
        room -= cols + 2;
    }
    if (e.current) buf.put_text(x, line.y, 2, "● ", style(theme.accent));
    buf.put_text(x + 2, line.y, room - 2, truncate_display(e.title, room - 2), style(theme.fg));
}

}  // namespace proteus::tui
