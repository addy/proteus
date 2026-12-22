// Tells the user, who may be looking elsewhere, that Proteus needs an answer or has finished.
#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace proteus::tui {

// How the terminal is asked to tell the user.
enum class NotifyBy : uint8_t {
    Status,   // not at all: it follows the program status (OSC 7501) and has settings of its own for that
    Message,  // OSC 9, a notification with a text
    Bell,
};

// What the environment says about the terminal.
struct TerminalNames {
    std::string term;             // TERM
    std::string program;          // TERM_PROGRAM
    bool in_multiplexer = false;  // it passes on the bell, and maybe nothing else
};
TerminalNames terminal_names();

// `follows_status`: the terminal has said so itself.
NotifyBy notify_by(const TerminalNames& names, bool follows_status);

// What to send to the terminal. Control characters in the text are left out.
std::string notification(NotifyBy by, std::string_view text);

// Decides whether the user has to be told. They don't while they are looking at the terminal. If it doesn't report its
// focus, a key that was pressed a moment ago says that they are there.
class Attention {
public:
    // The terminal reports its focus from now on. The user has just started Proteus there, so it has the focus.
    void expect_focus_reports();
    void focus_changed(bool here) { focus_ = here ? Focus::Here : Focus::Elsewhere; }
    void user_was_there(int64_t now_ms) { seen_ms_ = now_ms; }

    void work_begins(int64_t now_ms);  // does nothing while earlier work goes on
    // Whether to tell the user that the work is over, which they want to know if it took long.
    bool work_ends(int64_t now_ms);

    void question_opens() { question_ = true; }
    void question_closes() { question_ = false; }
    // Whether to tell the user about the question that is open. True once at most; ask again until it is answered.
    bool question_is_due(int64_t now_ms);

private:
    enum class Focus : uint8_t { Unknown, Here, Elsewhere };
    bool looks_elsewhere(int64_t now_ms) const;

    Focus focus_ = Focus::Unknown;
    int64_t seen_ms_ = 0;
    int64_t work_began_ms_ = 0;
    bool working_ = false;
    bool question_ = false;  // open, and the user may not know it
};

}  // namespace proteus::tui
