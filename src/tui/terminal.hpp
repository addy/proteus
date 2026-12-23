#pragma once

#include "core/result.hpp"
#include "overlay/overlay.hpp"

#include <cstdint>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

namespace proteus::tui {

enum class ColorMode : uint8_t {
    Default = 0,  // Inherit terminal's native default fg/bg color
    Ansi16  = 1,  // Standard 16-color terminal palette (0..15)
    True    = 2,  // Explicit 24-bit Truecolor RGB
};

struct Rgb {
    uint8_t r = 0;
    uint8_t g = 0;
    uint8_t b = 0;
    ColorMode mode = ColorMode::True;

    static constexpr Rgb terminal_default() { return Rgb{0, 0, 0, ColorMode::Default}; }
    static constexpr Rgb ansi(uint8_t idx) { return Rgb{idx, 0, 0, ColorMode::Ansi16}; }

    bool is_default() const { return mode == ColorMode::Default; }

    bool operator==(const Rgb& o) const {
        if (mode != o.mode) return false;
        if (mode == ColorMode::Default) return true;
        if (mode == ColorMode::Ansi16) return r == o.r;
        return r == o.r && g == o.g && b == o.b;
    }
    bool operator!=(const Rgb& o) const { return !(*this == o); }
};

Rgb blend_rgb(Rgb a, Rgb b, float t);
bool parse_hex_rgb(std::string_view hex, Rgb& out);
bool parse_theme_color(std::string_view spec, Rgb& out);

struct Theme {
    std::string name = "pelagic";
    // Defaults inherit the user's native terminal background/foreground with the
    // Pelagic Seafoam Truecolor palette so colors stay consistent across terminals.
    Rgb bg = Rgb::terminal_default();
    Rgb surface = Rgb::terminal_default();
    Rgb panel_bg = Rgb::terminal_default();
    Rgb selection_bg = Rgb::terminal_default();
    Rgb fg = Rgb::terminal_default();
    Rgb muted = Rgb{0x8E, 0x95, 0xA9};
    Rgb accent = Rgb{0x5E, 0xEA, 0xD4};
    Rgb success = Rgb{0x4A, 0xDE, 0x80};
    Rgb warning = Rgb{0xFB, 0xBF, 0x24};
    Rgb error = Rgb{0xFB, 0x71, 0x85};
    Rgb border = Rgb{0x4B, 0x52, 0x63};

    // Syntax & diff highlights
    Rgb syn_keyword = Rgb{0xC0, 0x84, 0xFC};
    Rgb syn_string = Rgb{0x86, 0xEF, 0xAC};
    Rgb syn_comment = Rgb{0x6B, 0x72, 0x80};
    Rgb syn_number = Rgb{0xFD, 0xBA, 0x74};
    Rgb syn_type = Rgb{0x5E, 0xEA, 0xD4};
    Rgb syn_func = Rgb{0x7D, 0xD3, 0xFC};
    Rgb diff_add_bg = Rgb::terminal_default();
    Rgb diff_del_bg = Rgb::terminal_default();
    Rgb code_bg = Rgb::terminal_default();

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
std::string_view display_end(std::string_view utf8, int max_cols);  // as much of the end as fits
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
    enum class Kind { Key, Paste, Mouse, Resize, Focus };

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

    bool focused = false;  // Kind::Focus: whether the terminal has got the focus or lost it
};

// Pure byte-stream parser supporting UTF-8, VT CSI/SS3, Kitty CSI u, bracketed paste, SGR 1006 mouse, and focus.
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

// Terminal capability probe results (Kitty Graphics Protocol + OSC 11 background polarity).
struct TerminalCapabilities {
    bool kitty_graphics = false;
    bool reports_focus = false;   // each change of it. Many also say at the start whether they have it
    bool follows_status = false;  // understands OSC 7501, see set_program_status()
    bool bg_known = false;
    bool light_bg = false;
    int cell_px_w = 0;  // 0 if TIOCGWINSZ does not report pixel dimensions
    int cell_px_h = 0;
};

// Pure helpers for Kitty Graphics Protocol & terminal capability probing.
void parse_terminal_probe_response(std::string_view resp, TerminalCapabilities& caps);
std::string kitty_encode_transmit_png(uint32_t image_id, std::string_view png_bytes);
std::string kitty_encode_place(uint32_t image_id, uint32_t placement_id,
                               int x, int y, int cols, int rows);
std::string kitty_encode_delete(uint32_t image_id, uint32_t placement_id = 0,
                                bool free_data = false);

// The text in the key events of a Windows console. A character that isn't on the keyboard layout, such as a
// dash, a curly quote or an emoji, arrives when Alt goes up, as if its number had been typed on the number pad.
class WindowsKeyText {
public:
    void add(bool down, uint16_t virtual_key, uint16_t utf16, std::string& utf8);
    void reset() { high_ = 0; }

private:
    uint16_t high_ = 0;  // the first half of a character that takes two events
};

// Whether tmux, screen or Zellij is between Proteus and the terminal. They answer questions themselves, and pass on only
// what they know.
bool in_multiplexer();

// `text` for a message to the terminal: valid UTF-8 without control characters.
std::string message_text(std::string_view text);

// The sequence that sets the title of the window.
std::string terminal_title(std::string_view title);

// RAII alternate-screen TTY session with raw mode, SIGWINCH, and wakeable poll loop. If a signal ends Proteus, the
// terminal is given back, too (see terminal_guard.hpp).
class TerminalSession {
public:
    TerminalSession() = default;
    ~TerminalSession();

    TerminalSession(const TerminalSession&) = delete;
    TerminalSession& operator=(const TerminalSession&) = delete;

    Status enter(std::string_view title = "proteus");
    void leave();
    bool active() const { return active_; }
    void set_title(std::string_view title) const;
    void set_program_status(std::string_view state, std::string_view kind = "") const;

    // Non-blocking startup probe (DA1-terminated, ~2 ms typical, bounded at timeout_ms).
    void probe_capabilities(int timeout_ms = 80);
    const TerminalCapabilities& capabilities() const { return caps_; }

    void query_size(int& cols, int& rows) const;
    void query_cell_pixels(int& cell_w, int& cell_h) const;
    void write_all(std::string_view data) const;

    // Thread-safe wakeup for poll_events() when background agent threads emit UI updates.
    void wake() const;

    // Drops everything typed so far.
    void discard_input();

    // Gives the terminal to another program, in the modes that Proteus found. Until the program shows something itself,
    // the screen has only `text`. Nothing may read or draw before take_back(), which drops what was typed meanwhile.
    // With `only_screen`, the modes of the keys stay ours, for a program that has a window of its own. Otherwise Ctrl+C
    // would reach everything that Proteus has started on Windows.
    void lend(std::string_view text, bool only_screen = false);
    void take_back();

    // Polls stdin + wake pipe + SIGWINCH for up to timeout_ms, appending decoded events to `out`.
    // Returns true if woken by input, resize, or wake().
    bool poll_events(int timeout_ms, std::vector<InputEvent>& out);
    // Events that somebody has got and that are for others. They come first at the next call.
    void put_back(std::vector<InputEvent> events) {
        buffered_events_.insert(buffered_events_.begin(), std::make_move_iterator(events.begin()), std::make_move_iterator(events.end()));
    }

private:
    std::string undo_text() const;
    bool set_own_modes();

    bool active_ = false;
    bool title_pushed_ = false;
    bool nt_console_active_ = false;
    uint32_t last_nt_mouse_buttons_ = 0;
    WindowsKeyText key_text_;
    int wake_fds_[2] = {-1, -1};
    int64_t pending_escape_since_ms_ = 0;
    InputParser parser_;
    TerminalCapabilities caps_;
    std::vector<InputEvent> buffered_events_;
};

enum class ClipboardKind : uint8_t {
    Empty = 0,
    Image = 1,
    Text = 2,
    Error = 3,
};

struct ClipboardReadResult {
    ClipboardKind kind = ClipboardKind::Empty;
    std::string data;   // Raw image bytes (Image) or UTF-8 string (Text)
    std::string label;  // Optional filename when copied from Finder / Explorer
    std::string error;  // Diagnostic message when kind == Error
};

// Reads an image (or falls back to plain text) from the host OS clipboard
// (Windows PowerShell STA / macOS pngpaste+osascript / Linux wl-paste+xclip).
ClipboardReadResult read_os_clipboard(int timeout_ms = 5000);

}  // namespace proteus::tui
