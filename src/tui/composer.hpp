// The prompt that the user is writing: its text and images, the cursor, and the prompts from before
// that Up and Down go through. It knows neither the terminal nor the agent, so that it can be tested
// without them.
#pragma once

#include "llm/provider.hpp"
#include "tui/terminal.hpp"

#include <atomic>
#include <cstddef>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace proteus::tui {

// What Enter does with a text that begins with a slash.
struct SlashText {
    enum class Kind { Prompt, Command, Typo } kind = Kind::Prompt;
    std::string word;     // the first one
    std::string closest;  // for a typo: the command that was probably meant, or ""
};
SlashText read_slash_text(std::string_view text, const std::vector<std::string>& commands);

// The command in a text that begins with an exclamation mark, which can be empty. Nothing if the text is a prompt.
std::optional<std::string> shell_command_in(std::string_view text);

// The text as a prompt. One that begins like a command gets a space in front, so that Enter sends it.
std::string as_prompt(std::string text);

// Where the text of prompts stays when Proteus ends.
struct PromptArchive {
    std::function<std::optional<std::vector<std::string>>()> load;  // the oldest first, or nothing if it has to be tried again
    std::function<void(const std::string& text)> add;
};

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
    // Whether the shell for commands goes on in the next line after a backslash. Then the backslash is a part of the
    // command and stays when Enter makes a new line. Everywhere else it goes away.
    void set_shell_joins_lines(bool joins) { shell_joins_lines_ = joins; }

    // Line ends can be of any kind. A text that begins with an exclamation mark gets a space in front.
    void paste(std::string_view text);
    // Replaces what is between start and the cursor.
    void replace(size_t start, std::string_view text);
    // Replaces the whole text. If nothing is left, Up brings the old one back. Like paste(), it makes no new command.
    void rewrite(std::string_view text);

    void attach(ImageAttachment image) { shown_.images.push_back(std::move(image)); }
    std::vector<ImageAttachment> take_images();

    // Both empty the composer, and Up brings the prompt back. clear() returns whether there was one. take() leaves out
    // the blanks around the text. Only one that keeps it from being a command stays, also when the prompt comes back.
    Prompt take();
    bool clear();
    // Like take(), but the images stay for the next prompt.
    std::string take_command();
    // For a prompt that couldn't be sent. It comes before the draft. A command can't be a part of a prompt, so it makes
    // way: put_back() returns true, and Up brings it back.
    bool put_back(Prompt prompt);

    // From now on, the history begins with the prompts from there, and new ones go there.
    void keep_history_in(PromptArchive archive) { archive_ = std::move(archive); }
    // An earlier prompt that has every word of a query, in any order and case. It is valid until the next one is sent.
    struct Found {
        size_t place = 0;  // in the history
        size_t match = 0;  // where in its text the first of the words is
    };
    std::vector<Found> find_earlier(std::string_view query);  // the newest first
    // The prompt in a line of the screen, which begins near the match if that would be out of sight.
    std::string line_of(const Found& found, int columns) const;
    // Puts it in the place of the draft. Up brings the draft back.
    void use(const Found& found);

private:
    void insert(std::string_view text);
    Did up_or_down(bool up);
    void show(size_t place);
    void start_over(Prompt newest);
    void remember(Prompt prompt);
    void load_older();

    Prompt shown_;
    size_t cursor_ = 0;  // a byte offset in the text

    PromptArchive archive_;        // load is empty once it has been called
    std::vector<Prompt> history_;  // oldest first, and each text once
    size_t place_ = 0;             // the one that is shown. history_.size() is the draft
    std::map<size_t, Prompt> changed_;  // the draft, and prompts of the history that the user has changed

    // What Up and Down go on with, until something else is done.
    bool browsing_ = false;  // the history, however many rows a prompt has
    int goal_column_ = -1;   // the column they started from, or -1

    bool shell_joins_lines_ = false;
    int columns_ = 0;  // 0: unknown, so rows are as long as the lines
    mutable std::vector<Row> rows_;  // of rows_text_ in rows_columns_
    mutable std::string rows_text_;
    mutable int rows_columns_ = 0;
};

// Prompts that were sent while a turn was running. The interface adds them and takes them back, and the thread of the
// turn hands them to the model, so both can call everything here at any time.
class WaitingPrompts {
public:
    void add(Prompt prompt);
    size_t size() const;
    bool empty() const { return size() == 0; }
    std::string preview() const;  // the oldest in one line

    std::optional<Prompt> take_newest();
    // All of them as one, the oldest first. Nothing if there are none.
    std::optional<Prompt> take();

    // The same for the next step of a turn, but nothing if the turn is to stop: it may end before the model has read
    // them.
    std::optional<Prompt> hand_over(const std::atomic<bool>& stop);
    // Stops the turn, so that the next one can begin with them. Returns false and stops nothing if none is waiting,
    // because the model has them already.
    bool interrupt(std::atomic<bool>& stop);

private:
    std::optional<Prompt> join();

    mutable std::mutex mu_;
    std::deque<Prompt> prompts_;  // the oldest first
};

}  // namespace proteus::tui
