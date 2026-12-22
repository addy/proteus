#pragma once

#include "store/store.hpp"
#include "tui/terminal.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace proteus::tui {

// The list of saved sessions, for /sessions and --resume. It only knows what it shows and what is selected. TuiApp opens
// what the user has chosen.
class SessionList {
public:
    enum class Choice { None, Close, New, Open };

    // `sessions` in the order in which they are shown. The folder is shown for those that aren't from `folder`.
    void show(std::vector<SessionRecord> sessions, const std::string& folder, const std::string& current_id);
    // What the key or the mouse did. With Open, selected() is the session. The caller has to make sure that it isn't open in
    // another Proteus, because that may have changed since the list was made.
    Choice handle(const InputEvent& ev);
    const SessionRecord* selected() const;
    void mark_open_elsewhere();  // the selected one
    void draw(CellBuffer& buf, const Theme& theme, int64_t now_sec);

private:
    struct Entry {
        SessionRecord session;
        std::string title;
        std::string folder;  // "" if it is the one where Proteus runs
        std::string words;   // what the filter looks at, in lower case
        bool current = false;
    };
    void filter();
    void draw_row(CellBuffer& buf, const Theme& theme, Rect line, size_t row, int64_t now_sec) const;

    std::vector<Entry> entries_;
    std::string query_;
    std::vector<int> rows_;  // indexes of the entries that match, or -1 for a new session
    int selected_ = 0;
    int top_ = 0;    // the first row on the screen
    int page_ = 1;   // how many rows fit there
};

}  // namespace proteus::tui
