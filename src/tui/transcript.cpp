#include "tui/transcript.hpp"

#include <algorithm>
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

}  // namespace proteus::tui
