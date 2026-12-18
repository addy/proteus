#pragma once

#include "core/result.hpp"
#include "overlay/overlay.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace proteus::tui {

struct Rgb {
    uint8_t r = 0;
    uint8_t g = 0;
    uint8_t b = 0;

    bool operator==(const Rgb& o) const { return r == o.r && g == o.g && b == o.b; }
    bool operator!=(const Rgb& o) const { return !(*this == o); }
};

Rgb blend_rgb(Rgb a, Rgb b, float t);
bool parse_hex_rgb(std::string_view hex, Rgb& out);

struct Theme {
    std::string name = "proteus-default";
    Rgb bg{15, 17, 26};
    Rgb surface{22, 27, 38};
    Rgb panel_bg{19, 23, 33};
    Rgb selection_bg{33, 47, 74};
    Rgb fg{230, 237, 243};
    Rgb muted{125, 133, 144};
    Rgb accent{88, 166, 255};
    Rgb success{63, 185, 80};
    Rgb warning{210, 153, 34};
    Rgb error{248, 81, 73};
    Rgb border{48, 54, 61};

    // Syntax & diff highlights
    Rgb syn_keyword{255, 123, 114};
    Rgb syn_string{165, 214, 255};
    Rgb syn_comment{139, 148, 158};
    Rgb syn_number{121, 192, 255};
    Rgb syn_type{255, 166, 87};
    Rgb syn_func{210, 168, 255};
    Rgb diff_add_bg{18, 43, 28};
    Rgb diff_del_bg{54, 22, 26};
    Rgb code_bg{13, 16, 23};

    static Theme load(const OverlayFS* overlay = nullptr);
};

// Style bitflags
constexpr uint8_t kAttrNone      = 0;
constexpr uint8_t kAttrBold      = 1 << 0;
constexpr uint8_t kAttrDim       = 1 << 1;
constexpr uint8_t kAttrItalic    = 1 << 2;
constexpr uint8_t kAttrUnderline = 1 << 3;
constexpr uint8_t kAttrReverse   = 1 << 4;

struct CellStyle {
    Rgb fg{};
    Rgb bg{};
    bool has_fg = false;
    bool has_bg = false;
    uint8_t attrs = kAttrNone;

    bool operator==(const CellStyle& o) const {
        return has_fg == o.has_fg && has_bg == o.has_bg && attrs == o.attrs &&
               (!has_fg || fg == o.fg) && (!has_bg || bg == o.bg);
    }
    bool operator!=(const CellStyle& o) const { return !(*this == o); }
};

inline CellStyle make_style(Rgb fg, Rgb bg, uint8_t attrs = kAttrNone) {
    return CellStyle{fg, bg, true, true, attrs};
}

inline CellStyle make_fg(Rgb fg, uint8_t attrs = kAttrNone) {
    return CellStyle{fg, {}, true, false, attrs};
}

// Unicode grapheme clustering & terminal cell width (backed by libgrapheme 2.0.2).
struct GraphemeSlice {
    std::string_view bytes;
    uint8_t width = 1;
};

uint8_t grapheme_cell_width(std::string_view grapheme);
std::vector<GraphemeSlice> split_graphemes(std::string_view utf8);
int display_width(std::string_view utf8);
std::string truncate_display(std::string_view utf8, int max_cols, std::string_view ellipsis = "…");
size_t prev_grapheme_offset(std::string_view utf8, size_t byte_pos);
size_t next_grapheme_offset(std::string_view utf8, size_t byte_pos);

struct Rect {
    int x = 0;
    int y = 0;
    int w = 0;
    int h = 0;

    bool empty() const { return w <= 0 || h <= 0; }
    bool contains(int px, int py) const {
        return px >= x && px < x + w && py >= y && py < y + h;
    }
};

struct Cell {
    std::string text = " ";
    CellStyle style;
    uint8_t width = 1;
    bool continuation = false;

    bool operator==(const Cell& o) const {
        return width == o.width && continuation == o.continuation &&
               style == o.style && text == o.text;
    }
    bool operator!=(const Cell& o) const { return !(*this == o); }
};

class CellBuffer {
public:
    CellBuffer() = default;
    CellBuffer(int cols, int rows);

    void resize(int cols, int rows);
    void clear(const CellStyle& base_style);

    int cols() const { return cols_; }
    int rows() const { return rows_; }

    const Cell& at(int x, int y) const;
    Cell& at_mut(int x, int y);

    void set_cell(int x, int y, std::string_view grapheme, uint8_t width, const CellStyle& style);
    void fill_rect(Rect r, const CellStyle& style, std::string_view ch = " ");
    int put_text(int x, int y, int max_cols, std::string_view utf8, const CellStyle& style);
    void draw_hline(int x, int y, int w, const CellStyle& style, std::string_view ch = "─");
    void draw_vline(int x, int y, int h, const CellStyle& style, std::string_view ch = "│");
    void draw_box(Rect r,
                  const CellStyle& border_style,
                  const CellStyle& fill_style,
                  bool rounded = true,
                  std::string_view title = "",
                  const CellStyle* title_style = nullptr);

    void set_cursor(int x, int y, bool visible) {
        cursor_x_ = x;
        cursor_y_ = y;
        cursor_visible_ = visible;
    }
    int cursor_x() const { return cursor_x_; }
    int cursor_y() const { return cursor_y_; }
    bool cursor_visible() const { return cursor_visible_; }

private:
    void clear_wide_overlap(int x, int y);

    int cols_ = 0;
    int rows_ = 0;
    std::vector<Cell> cells_;
    int cursor_x_ = 0;
    int cursor_y_ = 0;
    bool cursor_visible_ = false;
};

// Double-buffered minimal ANSI diff renderer wrapped in DEC Mode 2026 synchronized output.
class DiffRenderer {
public:
    void invalidate() { force_full_ = true; }
    std::string render(const CellBuffer& frame);

private:
    CellBuffer prev_;
    bool force_full_ = true;
    int prev_cx_ = -1;
    int prev_cy_ = -1;
    bool prev_cvis_ = false;
};

// Keyboard, paste, mouse, and resize input events.
constexpr uint8_t kModShift = 1 << 0;
constexpr uint8_t kModAlt   = 1 << 1;
constexpr uint8_t kModCtrl  = 1 << 2;
constexpr uint8_t kModSuper = 1 << 3;

enum class KeyCode {
    None,
    Char,
    Enter,
    Backspace,
    Tab,
    BackTab,
    Escape,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PageUp,
    PageDown,
    Delete,
    Insert,
    F1,
    F2,
    F3,
    F4,
    F5,
    F6,
    F7,
    F8,
    F9,
    F10,
    F11,
    F12,
};

enum class MouseKind {
    Press,
    Release,
    Drag,
    WheelUp,
    WheelDown,
};

struct InputEvent {
    enum class Kind { Key, Paste, Mouse, Resize };

    Kind kind = Kind::Key;
    KeyCode key = KeyCode::None;
    uint8_t mods = 0;
    std::string text;  // UTF-8 char (KeyCode::Char) or pasted payload (Kind::Paste)

    MouseKind mouse_kind = MouseKind::Press;
    int mouse_button = 0;
    int mouse_x = 0;
    int mouse_y = 0;

    int cols = 0;
    int rows = 0;
};

// Pure byte-stream parser supporting UTF-8, VT CSI/SS3, Kitty CSI u, bracketed paste, and SGR 1006 mouse.
class InputParser {
public:
    void feed(std::string_view bytes, std::vector<InputEvent>& out);
    // Call when a short timeout expires after a lone trailing ESC byte to emit KeyCode::Escape.
    void flush_pending_escape(std::vector<InputEvent>& out);
    bool has_pending_escape() const { return !in_paste_ && buf_ == "\x1b"; }

private:
    std::string buf_;
    bool in_paste_ = false;
    std::string paste_buf_;
};

// RAII alternate-screen TTY session with raw mode, SIGWINCH, and wakeable poll loop.
class TerminalSession {
public:
    TerminalSession() = default;
    ~TerminalSession();

    TerminalSession(const TerminalSession&) = delete;
    TerminalSession& operator=(const TerminalSession&) = delete;

    Status enter();
    void leave();
    bool active() const { return active_; }

    void query_size(int& cols, int& rows) const;
    void write_all(std::string_view data) const;

    // Thread-safe wakeup for poll_events() when background agent threads emit UI updates.
    void wake() const;

    // Polls stdin + wake pipe + SIGWINCH for up to timeout_ms, appending decoded events to `out`.
    // Returns true if woken by input, resize, or wake().
    bool poll_events(int timeout_ms, std::vector<InputEvent>& out);

private:
    bool active_ = false;
    int wake_fds_[2] = {-1, -1};
    InputParser parser_;
    void* saved_termios_ = nullptr;
};

}  // namespace proteus::tui
