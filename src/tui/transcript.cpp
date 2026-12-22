#include "tui/transcript.hpp"

#include "core/utf8.hpp"
#include "tui/tui_app.hpp"
#include "yyjson.h"

#include <algorithm>
#include <charconv>
#include <cstdlib>
#include <utility>

namespace proteus::tui {

int TranscriptScroll::last_top() const { return std::max(0, lines_ - height_); }

int TranscriptScroll::height_of(size_t row) const {
    return (row + 1 < rows_.size() ? rows_[row + 1].line : lines_) - rows_[row].line;
}

int TranscriptScroll::place(std::vector<TranscriptRow> rows, int lines, int width, int height, size_t content) {
    rows_ = std::move(rows);
    lines_ = lines;
    width_ = width;
    height_ = height;
    if (at_end_) {
        top_ = last_top();
        seen_content_ = content;
    } else {
        top_ = std::min(find_kept_line(), last_top());
        new_output_ = new_output_ || content != seen_content_;
    }
    return top_;
}

int TranscriptScroll::find_kept_line() const {
    size_t row = 0;
    for (size_t i = 0; i < rows_.size() && rows_[i].item <= kept_.item; ++i) {
        row = i;
        if (rows_[i].item != kept_.item || rows_[i].group_header != kept_.group_header) continue;
        const int height = height_of(i);
        // In another width, the text is wrapped anew.
        const int line = width_ == kept_width_ ? kept_.line : kept_.line * height / kept_height_;
        return rows_[i].line + std::max(0, std::min(line, height - 1));
    }
    return rows_.empty() ? 0 : rows_[row].line;  // it is in a closed group now
}

void TranscriptScroll::move(int lines) {
    const int top = std::clamp(top_ + lines, 0, last_top());
    if (top == last_top()) return to_end();
    at_end_ = false;
    top_ = top;
    size_t row = rows_.size() - 1;
    while (row > 0 && rows_[row].line > top) --row;
    kept_ = rows_[row];
    kept_.line = top - rows_[row].line;
    kept_height_ = std::max(1, height_of(row));
    kept_width_ = width_;
}

void TranscriptScroll::to_end() {
    at_end_ = true;
    new_output_ = false;
    top_ = last_top();
}

void TranscriptScroll::show(int line, int count) {
    int top = std::max(top_, line + count - height_ + 1);  // the last line of the view can say that there is new output
    top = std::min(top, line);
    if (top != top_) move(top - top_);
}

namespace {

std::string row_script(const std::string& args_json) {
    yyjson_doc* doc = yyjson_read(args_json.c_str(), args_json.size(), 0);
    yyjson_val* code = yyjson_obj_get(yyjson_doc_get_root(doc), "code");
    std::string out = yyjson_is_str(code) ? yyjson_get_str(code) : "";
    yyjson_doc_free(doc);
    return out;
}

// "name: value" lines. A text keeps its line breaks, everything else stays JSON.
std::string row_arguments(const std::string& args_json) {
    yyjson_doc* doc = yyjson_read(args_json.c_str(), args_json.size(), 0);
    yyjson_val* root = yyjson_doc_get_root(doc);
    std::string out;
    size_t i = 0, count = 0;
    yyjson_val *key = nullptr, *value = nullptr;
    yyjson_obj_foreach(root, i, count, key, value) {
        out += (out.empty() ? "" : "\n") + std::string(yyjson_get_str(key)) + ": ";
        if (yyjson_is_str(value)) {
            out.append(yyjson_get_str(value), yyjson_get_len(value));
        } else if (char* json = yyjson_val_write(value, 0, nullptr)) {
            out += json;
            std::free(json);
        }
    }
    const bool is_object = yyjson_is_obj(root);
    yyjson_doc_free(doc);
    return is_object ? out : args_json;
}

std::string_view without_last_empty_lines(std::string_view text) {
    const size_t last = text.find_last_not_of(" \t\r\n");
    return text.substr(0, last == std::string_view::npos ? 0 : last + 1);
}

std::vector<StyledLine> script_lines(std::string_view script, int width, const Theme& theme) {
    std::vector<StyledLine> out;
    SyntaxState state;
    for (size_t at = 0; at <= script.size();) {
        const size_t end = std::min(script.find('\n', at), script.size());
        StyledLine line = SyntaxHighlighter::highlight_line("ts", script.substr(at, end - at), state, theme, theme.code_bg);
        line.has_line_bg = true;
        line.line_bg = theme.code_bg;
        for (auto& row : wrap_styled_line(line, width)) out.push_back(std::move(row));
        at = end + 1;
    }
    return out;
}

}  // namespace

std::vector<RowPart> tool_row_parts(const TranscriptItem& item, int width, const Theme& theme) {
    std::vector<RowPart> parts;
    const std::string script = item.tool_name == "code_exec" ? row_script(item.tool_args) : "";
    if (!script.empty()) {
        parts.push_back({script_lines(without_last_empty_lines(script), width, theme), 18});
    } else if (item.tool_name != "code_exec" && item.diff_preview.empty()) {
        const std::string arguments = row_arguments(item.tool_args);
        if (!arguments.empty()) {
            parts.push_back({render_plain_wrapped(arguments, width, make_style(theme.muted, theme.bg), true, theme.bg), 3});
        }
    }
    if (!item.diff_preview.empty()) {
        parts.push_back({render_unified_diff(without_last_empty_lines(item.diff_preview), width, theme), 24});
    }
    const std::string_view output = without_last_empty_lines(item.tool_output);
    if (!output.empty()) {
        const CellStyle style = make_style(item.is_error ? theme.error : theme.fg, theme.code_bg);
        // Whoever typed a command wants to read all that it has printed.
        const size_t most = item.typed ? output.size() : 16;
        // What went wrong is mostly at the end, and the exit code is in the first line.
        parts.push_back({render_plain_wrapped(output, width, style, true, theme.code_bg), most, item.is_error});
    }
    return parts;
}

int cut_row_part(RowPart& part, const Theme& theme) {
    // A note in the place of a single line would save nothing.
    if (part.lines.size() <= part.most + 1) return -1;
    const size_t missing = part.lines.size() - part.most;
    const size_t at = part.with_last_lines ? 1 : part.most;
    StyledLine note;
    note.has_line_bg = true;
    note.line_bg = part.lines[at].line_bg;
    note.spans.push_back({"… (+" + std::to_string(missing) + " lines · Ctrl+F shows all)",
                          make_style(theme.muted, note.line_bg, kAttrItalic)});
    const auto first = part.lines.begin() + static_cast<std::ptrdiff_t>(at);
    part.lines.erase(first, first + static_cast<std::ptrdiff_t>(missing));
    part.lines.insert(part.lines.begin() + static_cast<std::ptrdiff_t>(at), std::move(note));
    return static_cast<int>(at);
}

bool add_paragraph(std::string& reply, std::string_view text) {
    const size_t start = text.find_first_not_of("\r\n");
    if (start == std::string_view::npos) return false;
    reply.resize(reply.find_last_not_of("\r\n") + 1);
    if (!reply.empty()) reply += "\n\n";
    reply += text.substr(start);
    return true;
}

std::string reply_text(const Message& reply) {
    std::string text;
    std::string_view rest = reply.text;
    bool apart = false;
    for (const ReplyPart& part : reply.parts) {
        if (part.kind != ReplyPart::Kind::Text) {
            apart = true;
            continue;
        }
        const std::string_view words = rest.substr(0, part.size);
        rest.remove_prefix(words.size());
        if (!apart) text += words;
        else if (add_paragraph(text, words)) apart = false;
    }
    return text.append(rest);
}

namespace {

// The characters of a text that the screen shows. It leaves out control characters and all others that take no room.
std::string shown_characters(std::string_view text) {
    std::string shown;
    for (const GraphemeSlice& character : split_graphemes(text)) {
        if (character.width > 0 || character.bytes == "\t" || character.bytes == "\n") shown += character.bytes;
        else if (character.bytes == "\r\n") shown += '\n';
    }
    return to_valid_utf8(std::move(shown));
}

// Without the empty lines before and after it. The indentation of its first line stays.
std::string answer_to_copy(const TranscriptItem& item) {
    const std::string text = shown_characters(item.text);
    const size_t first = text.find_first_not_of(" \t\n");
    if (first == std::string::npos) return "";
    return std::string(without_last_empty_lines(text)).substr(text.rfind('\n', first) + 1);  // npos + 1 is 0
}

}  // namespace

Result<CopiedText> text_to_copy(const std::vector<TranscriptItem>& items, std::string_view code_block) {
    using R = Result<CopiedText>;
    CopiedText out;
    const auto answer = std::find_if(items.rbegin(), items.rend(), [&out](const TranscriptItem& item) {
        if (item.kind == TranscriptItem::Kind::Assistant) out.text = answer_to_copy(item);
        return !out.text.empty();
    });
    if (answer == items.rend()) return R::Err("There is no answer to copy yet.");
    out.name = answer->running ? "the answer so far" : "the last answer";
    if (!code_block.empty()) {
        size_t number = 0;
        const auto [end, error] = std::from_chars(code_block.data(), code_block.data() + code_block.size(), number);
        if (error != std::errc() || end != code_block.data() + code_block.size() || number == 0) {
            return R::Err("Type /copy for the last answer, or /copy 2 for its second code block.");
        }
        const std::vector<std::string> blocks = code_blocks(answer->text);
        if (number > blocks.size()) {
            return R::Err(blocks.empty()       ? "There is no code block in " + out.name + "."
                          : blocks.size() == 1 ? "There is only one code block in " + out.name + "."
                                               : "There are only " + std::to_string(blocks.size()) + " code blocks in " + out.name + ".");
        }
        out.text = shown_characters(blocks[number - 1]);
        out.name = "code block " + std::to_string(number) + " of " + out.name;
        if (trim(out.text).empty()) return R::Err("There is nothing in " + out.name + ".");
    }
    const auto lines = std::count(out.text.begin(), out.text.end(), '\n') + 1;
    out.name += lines == 1 ? " (1 line)" : " (" + std::to_string(lines) + " lines)";
    return R::Ok(std::move(out));
}

namespace {

StyledSpan row_state(const TranscriptItem& item, const Theme& theme, Rgb bg) {
    if (item.in_background) return {"  → background", make_style(theme.muted, bg)};
    if (item.running) return {"  running", make_style(theme.warning, bg)};
    if (item.is_error) return {"  ✖", make_style(theme.error, bg)};
    return {"  ✓", make_style(theme.success, bg)};
}

std::vector<StyledLine> all_row_lines(const std::vector<TranscriptItem>& items, size_t first, size_t end, int width,
                                      const Theme& theme) {
    std::vector<StyledLine> out;
    const auto add = [&](std::vector<StyledLine> lines) {
        if (lines.empty()) return;
        if (!out.empty()) out.emplace_back();
        for (auto& line : lines) out.push_back(std::move(line));
    };
    for (size_t i = first; i < end && i < items.size(); ++i) {
        const TranscriptItem& item = items[i];
        if (item.kind != TranscriptItem::Kind::ToolCard) {
            for (const std::string* text : {&item.reasoning, &item.text}) {
                const std::string_view shown = without_last_empty_lines(*text);
                if (!shown.empty()) add(render_markdown(shown, width, theme, theme.bg));
            }
            if (!item.details.empty()) add(render_plain_wrapped(item.details, width, make_style(theme.muted, theme.bg), true, theme.bg));
            continue;
        }
        if (end - first > 1) {
            StyledLine heading;
            heading.spans = {{item.tool_name, make_style(theme.accent, theme.bg, kAttrBold)}, row_state(item, theme, theme.bg)};
            add({heading});
        }
        for (RowPart& part : tool_row_parts(item, width, theme)) add(std::move(part.lines));
        if (item.running) add(render_plain_wrapped(item.live_output, width, make_style(theme.muted, theme.bg)));
    }
    return out;
}

}  // namespace

void RowView::open(size_t first_item, size_t end_item, bool at_end) {
    first_ = first_item;
    end_ = end_item;
    top_ = 0;
    at_end_ = at_end;
    width_ = 0;
}

void RowView::scroll_to(int top) {
    const int last = std::max(0, static_cast<int>(lines_.size()) - height_);
    top_ = std::clamp(top, 0, last);
    at_end_ = last > 0 && top_ == last;
}

RowView::Choice RowView::handle(const InputEvent& ev) {
    if (ev.kind == InputEvent::Kind::Mouse) {
        if (ev.mouse_kind == MouseKind::WheelUp) scroll_to(top_ - 3);
        if (ev.mouse_kind == MouseKind::WheelDown) scroll_to(top_ + 3);
        return Choice::None;
    }
    if (ev.kind != InputEvent::Kind::Key) return Choice::None;
    const bool shift = ev.mods & kModShift, ctrl = ev.mods & kModCtrl;
    const int page = std::max(1, height_ - 1);
    switch (ev.key) {
        case KeyCode::Up:
            if (shift) return Choice::Previous;
            scroll_to(top_ - 1);
            break;
        case KeyCode::Down:
            if (shift) return Choice::Next;
            scroll_to(top_ + 1);
            break;
        case KeyCode::PageUp: scroll_to(top_ - page); break;
        case KeyCode::PageDown: scroll_to(top_ + page); break;
        case KeyCode::Home: scroll_to(0); break;
        case KeyCode::End: scroll_to(static_cast<int>(lines_.size())); break;
        case KeyCode::Left: return Choice::Previous;
        case KeyCode::Right: return Choice::Next;
        case KeyCode::Escape: return Choice::Close;
        case KeyCode::Char:
            if (ctrl ? ev.text == "f" || ev.text == "c" : ev.text == "q") return Choice::Close;
            break;
        default: break;
    }
    return Choice::None;
}

void RowView::draw(CellBuffer& buf, Rect r, const Theme& theme, const std::vector<TranscriptItem>& items,
                   std::string_view title, std::string_view place) {
    const int width = std::max(4, r.w);
    size_t content = 1;
    for (size_t i = first_; i < end_ && i < items.size(); ++i) {
        const TranscriptItem& it = items[i];
        content += it.text.size() + it.reasoning.size() + it.tool_output.size() + it.diff_preview.size() + it.live_output.size() +
                   (it.running ? 1 : 0);
    }
    if (width != width_ || content != content_ || (first_ < items.size() && items[first_].running)) {
        lines_ = all_row_lines(items, first_, end_, width, theme);
        width_ = width;
        content_ = content;
    }
    height_ = std::max(1, r.h - 2);
    const int total = static_cast<int>(lines_.size());
    scroll_to(at_end_ ? total : top_);

    const CellStyle muted = make_style(theme.muted, theme.panel_bg);
    buf.fill_rect(r, make_style(theme.fg, theme.bg));
    buf.fill_rect(Rect{r.x, r.y, r.w, 1}, muted);
    buf.fill_rect(Rect{r.x, r.y + r.h - 1, r.w, 1}, muted);
    const int place_width = display_width(place);
    StyledSpan state;
    if (end_ - first_ == 1 && first_ < items.size() && items[first_].kind == TranscriptItem::Kind::ToolCard) {
        state = row_state(items[first_], theme, theme.panel_bg);
    }
    const int title_room = std::max(4, r.w - 4 - place_width - display_width(state.text));
    int x = r.x + 1;
    x += buf.put_text(x, r.y, title_room, truncate_display(title, title_room), make_style(theme.accent, theme.panel_bg, kAttrBold));
    buf.put_text(x, r.y, std::max(0, r.x + r.w - 1 - x), state.text, state.style);
    buf.put_text(r.x + r.w - 1 - place_width, r.y, place_width, place, muted);

    for (int row = 0; row < height_ && top_ + row < total; ++row) {
        // From the edge, so that selecting text with the mouse copies nothing else.
        draw_styled_line(buf, r.x, r.y + 1 + row, width, lines_[static_cast<size_t>(top_ + row)], theme.bg);
    }
    std::string keys = "←/→ other rows  ·  Esc back";
    if (total > height_) {
        keys = "lines " + std::to_string(top_ + 1) + "–" + std::to_string(std::min(total, top_ + height_)) + " of " +
               std::to_string(total) + "  ·  ↑/↓ PgUp/PgDn Home/End scroll  ·  " + keys;
    }
    buf.put_text(r.x + 1, r.y + r.h - 1, width - 2, truncate_display(keys, width - 2), muted);
}

}  // namespace proteus::tui
