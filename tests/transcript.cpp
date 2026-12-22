#include "support.hpp"

#include "tui/terminal.hpp"

#include <string>

using namespace proteus;
using namespace proteus::tui;

TEST(control_characters_from_outside_never_reach_the_terminal) {
    // U+009B starts a control sequence like ESC [, U+0085 a new line, and U+009D a message like the title.
    const std::string text = "a\xC2\x9B" "31mb\xC2\x85" "c\x1B[1md\x7F\xC2\x9D" "e";
    CellBuffer buf(20, 1);
    EXPECT_EQ(buf.put_text(0, 0, 20, text, CellStyle{}), 11);
    EXPECT_EQ(buffer_row_text(buf, 0), "a31mbc[1mde         ");
    EXPECT_EQ(display_width(text), 11);
    EXPECT_EQ(DiffRenderer{}.render(buf).find("\xC2"), std::string::npos);

    // Where they start and end: U+007F to U+009F. The next one is a space.
    for (const char* control : {"\x7F", "\xC2\x80", "\xC2\x9F"}) EXPECT_EQ(int(grapheme_cell_width(control)), 0);
    for (const char* visible : {"~", "\xC2\xA0", "\xC2\xA1"}) EXPECT_EQ(int(grapheme_cell_width(visible)), 1);

    // A byte that isn't a character is shown as one that can't be read. Alone, 0x9B can mean the same as U+009B.
    buf.clear(CellStyle{});
    EXPECT_EQ(buf.put_text(0, 0, 20, "a\x9B" "31m", CellStyle{}), 5);
    EXPECT_EQ(buffer_row_text(buf, 0).substr(0, 7), "a\xEF\xBF\xBD" "31m");

    EXPECT_EQ(terminal_title("a\x1B]0;b\x07" "c\xC2\x9C\r\nd \xC3\x9C"), "\x1B]0;a]0;bcd \xC3\x9C\x07");
}
