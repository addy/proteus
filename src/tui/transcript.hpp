// The parts of the transcript that need no terminal: which lines of it are in view.
#pragma once

#include <cstddef>
#include <vector>

namespace proteus::tui {

// Where a row of the transcript starts. A closed group of rows is only its header, an open one starts with it.
struct TranscriptRow {
    size_t item = 0;  // the first one that it shows
    bool group_header = false;
    int line = 0;
};

// Which lines of the transcript are in view. It follows the end until somebody scrolls up. Then the line at the top stays
// there, whatever is added below or changes its height above, until they are back at the end.
class TranscriptScroll {
public:
    // Once per frame. Returns the line at the top. `content` is a number that changes when there is more to read.
    int place(std::vector<TranscriptRow> rows, int lines, int width, int height, size_t content);
    void move(int lines);  // up is negative
    void to_end();

    bool at_end() const { return at_end_; }
    int last_top() const;  // the line at the top when the end is in view
    bool has_new_output() const { return new_output_ && top_ < last_top(); }  // below the view, since they scrolled up

private:
    int height_of(size_t row) const;
    int find_kept_line() const;

    std::vector<TranscriptRow> rows_;
    int lines_ = 0, width_ = 0, height_ = 0;
    int top_ = 0;
    bool at_end_ = true;
    bool new_output_ = false;
    size_t seen_content_ = 0;

    // The line that stays at the top, counted from the start of its row, and how high and wide the row was then.
    TranscriptRow kept_;
    int kept_height_ = 1, kept_width_ = 0;
};

}  // namespace proteus::tui
