// The prompt that the user is writing: its text and images, the cursor, and the prompts from before
// that Up and Down go through. It knows neither the terminal nor the agent, so that it can be tested
// without them.
#pragma once

#include "llm/provider.hpp"
#include "tui/terminal.hpp"

#include <cstddef>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace proteus::tui {

struct Prompt {
    std::string text;
    std::vector<ImageAttachment> images;

    bool empty() const { return text.empty() && images.empty(); }
};

// What Enter does with a text that begins with a slash.
struct SlashText {
    enum class Kind { Prompt, Command, Typo } kind = Kind::Prompt;
    std::string word;     // the first one
    std::string closest;  // for a typo: the command that was probably meant, or ""
};
SlashText read_slash_text(std::string_view text, const std::vector<std::string>& commands);

class Composer {
public:
    const std::string& text() const { return shown_.text; }
    const std::vector<ImageAttachment>& images() const { return shown_.images; }
    size_t cursor() const { return cursor_; }
    bool empty() const { return shown_.empty(); }

    // The text as rows of the screen. A long line goes on in the next row, between words where possible.
    struct Row {
        size_t start = 0;
        size_t end = 0;        // without the line end
        bool goes_on = false;  // the next row belongs to the same line
    };
    void set_columns(int columns) { columns_ = columns; }
    const std::vector<Row>& rows() const;
    struct Place {
        size_t row = 0;
        int column = 0;  // behind a full row it is the number of columns
    };
    Place cursor_place() const;

    // What a key has done. Recalled: another prompt is there now.
    enum class Did { Nothing, Moved, Changed, Recalled };
    Did key(const InputEvent& ev);
    // Whether the key makes a new line: Ctrl+J, Enter after a backslash, or Enter with Shift, Alt or Ctrl.
    // Few terminals tell the last three from Enter alone.
    bool is_new_line(const InputEvent& ev) const;

    void paste(std::string_view text);  // line ends can be of any kind
    // Replaces what is between start and the cursor.
    void replace(size_t start, std::string_view text);

    void attach(ImageAttachment image) { shown_.images.push_back(std::move(image)); }
    std::vector<ImageAttachment> take_images();

    // Both empty the composer, and Up brings the prompt back. clear() returns whether there was one.
    Prompt take();
    bool clear();
    // Like take(), but the images stay for the next prompt.
    std::string take_command();
    // For a prompt that couldn't be sent. It comes before the draft.
    void put_back(Prompt prompt);

private:
    void insert(std::string_view text);
    Did up_or_down(bool up);
    void show(size_t place);
    void start_over(Prompt newest);
    void remember(Prompt prompt);

    Prompt shown_;
    size_t cursor_ = 0;  // a byte offset in the text

    std::vector<Prompt> history_;  // oldest first
    size_t place_ = 0;             // the one that is shown. history_.size() is the draft
    std::map<size_t, Prompt> changed_;  // the draft, and prompts of the history that the user has changed

    // What Up and Down go on with, until something else is done.
    bool browsing_ = false;  // the history, however many rows a prompt has
    int goal_column_ = -1;   // the column they started from, or -1

    int columns_ = 0;  // 0: unknown, so rows are as long as the lines
    mutable std::vector<Row> rows_;  // of rows_text_ in rows_columns_
    mutable std::string rows_text_;
    mutable int rows_columns_ = 0;
};

}  // namespace proteus::tui
