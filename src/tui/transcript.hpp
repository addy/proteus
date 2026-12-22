// The parts of the transcript that need no terminal: what is in view, what a row shows, and the view of a single row.
#pragma once

#include "core/result.hpp"
#include "llm/provider.hpp"
#include "tui/markdown.hpp"
#include "tui/terminal.hpp"

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace proteus::tui {

struct TranscriptItem;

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
    void show(int line, int count);  // moves as little as it takes to have these lines in view, the first one above all

    bool at_end() const { return at_end_; }
    int top() const { return top_; }
    int last_top() const;  // the line at the top when the end is in view
    int height() const { return height_; }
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

// What a tool row shows when it is open: its script or arguments, its diff, its output.
struct RowPart {
    std::vector<StyledLine> lines;
    size_t most = 0;             // of them, the transcript shows this many
    bool with_last_lines = false;  // the first one and the last ones, instead of the first ones
};
std::vector<RowPart> tool_row_parts(const TranscriptItem& item, int width, const Theme& theme);

// Leaves only what the transcript shows, with a line that says how many are missing. Returns where that line is, or -1.
int cut_row_part(RowPart& part, const Theme& theme);

// Adds a text to a reply in which something else came before it, such as a tool call: after an empty line. False if the
// text has only line ends, so that the next one still has to stand apart.
bool add_paragraph(std::string& reply, std::string_view text);

// What a saved reply says, with such empty lines.
std::string reply_text(const Message& reply);

// What /copy takes: the last answer, or with a number one of its code blocks.
struct CopiedText {
    std::string text;
    std::string name;  // such as "code block 2 of the last answer (5 lines)"
};
Result<CopiedText> text_to_copy(const std::vector<TranscriptItem>& items, std::string_view code_block);

// Everything that a row has to show, on the whole screen. A group shows the rows in it one after another.
class RowView {
public:
    enum class Choice { None, Close, Previous, Next };

    void open(size_t first_item, size_t end_item, bool at_end);
    void close() { end_ = 0; }
    bool is_open() const { return end_ > 0; }
    size_t item() const { return first_; }
    Choice handle(const InputEvent& ev);
    // `place` says which row this is, such as "3 of 12".
    void draw(CellBuffer& buf, Rect r, const Theme& theme, const std::vector<TranscriptItem>& items, std::string_view title,
              std::string_view place);

private:
    void scroll_to(int top);

    size_t first_ = 0, end_ = 0;
    int top_ = 0, height_ = 1;
    bool at_end_ = false;
    std::vector<StyledLine> lines_;
    int width_ = 0;       // that the lines were made for
    size_t content_ = 0;  // the same
};

}  // namespace proteus::tui
