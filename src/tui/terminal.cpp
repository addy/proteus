#include "tui/terminal.hpp"

#include "core/process_util.hpp"
#include "core/program.hpp"
#include "core/utf8.hpp"
#include "mcp/oauth.hpp"
#include "tui/terminal_guard.hpp"

extern "C" {
#include "grapheme.h"
#include "core/json_compact.hpp"
}

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#include <wchar.h>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#include <libc/nt/console.h>
#include <libc/nt/enum/consolemodeflags.h>
#include <libc/nt/events.h>
#include <libc/nt/runtime.h>
#include <libc/nt/struct/inputrecord.h>
// From libc/nt/synchronization.h, which C++ can't include: its C11 atomics macros break <atomic>.
extern "C" uint32_t WaitForMultipleObjects(uint32_t count, const int64_t* handles, bool32 all, uint32_t milliseconds);
#endif

namespace proteus::tui {

namespace {

std::atomic<bool> g_sigwinch_flag{false};
std::atomic<int> g_wake_write_fd{-1};
std::atomic<int64_t> g_wake_event{0};  // instead on Windows, where nothing waits for the console and a pipe at once

// Ends the wait in poll_events(). Signal handlers call it, too.
void wake_terminal() {
#ifdef __COSMOPOLITAN__
    if (const int64_t event = g_wake_event.load(std::memory_order_relaxed); event != 0) {
        (void)SetEvent(event);
        return;
    }
#endif
    int fd = g_wake_write_fd.load(std::memory_order_relaxed);
    if (fd >= 0) {
        char b = 'W';
        ssize_t r = write(fd, &b, 1);
        (void)r;
    }
}

void sigwinch_handler(int) {
    g_sigwinch_flag.store(true, std::memory_order_relaxed);
    wake_terminal();
}

uint8_t hex_nibble(char c, bool& ok) {
    if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
    ok = false;
    return 0;
}

bool is_combining_mark(uint32_t cp) {
    return (cp >= 0x0300 && cp <= 0x036F) ||
           (cp >= 0x1AB0 && cp <= 0x1AFF) ||
           (cp >= 0x1DC0 && cp <= 0x1DFF) ||
           (cp >= 0x20D0 && cp <= 0x20FF) ||
           (cp >= 0xFE00 && cp <= 0xFE0F) ||
           (cp >= 0xFE20 && cp <= 0xFE2F) ||
           (cp >= 0xE0100 && cp <= 0xE01EF) ||
           cp == 0x200B || cp == 0x200C || cp == 0x200D || cp == 0xFEFF;
}

bool is_wide_codepoint(uint32_t cp) {
    return (cp >= 0x1100 && cp <= 0x115F) ||
           cp == 0x2329 || cp == 0x232A ||
           (cp >= 0x2E80 && cp <= 0x303E) ||
           (cp >= 0x3040 && cp <= 0xA4CF) ||
           (cp >= 0xAC00 && cp <= 0xD7A3) ||
           (cp >= 0xF900 && cp <= 0xFAFF) ||
           (cp >= 0xFE10 && cp <= 0xFE19) ||
           (cp >= 0xFE30 && cp <= 0xFE6F) ||
           (cp >= 0xFF00 && cp <= 0xFF60) ||
           (cp >= 0xFFE0 && cp <= 0xFFE6) ||
           (cp >= 0x1F1E6 && cp <= 0x1F1FF) ||  // Regional indicator flags
           (cp >= 0x1F300 && cp <= 0x1FAFF) ||  // Emoji & pictographs
           (cp >= 0x20000 && cp <= 0x3FFFD);    // CJK Extension B+
}

bool is_emoji_presentation_default(uint32_t cp) {
    return (cp >= 0x1F300 && cp <= 0x1FAFF) ||
           (cp >= 0x1F1E6 && cp <= 0x1F1FF) ||
           (cp >= 0x231A && cp <= 0x231B) ||
           (cp >= 0x23E9 && cp <= 0x23EC) ||
           cp == 0x23F0 || cp == 0x23F3 ||
           (cp >= 0x25FD && cp <= 0x25FE) ||
           cp == 0x2614 || cp == 0x2615 ||
           (cp >= 0x2648 && cp <= 0x2653) ||
           cp == 0x267F || cp == 0x2693 || cp == 0x26A1 ||
           (cp >= 0x26AA && cp <= 0x26AB) ||
           (cp >= 0x26BD && cp <= 0x26BE) ||
           (cp >= 0x26C4 && cp <= 0x26C5) ||
           cp == 0x26CE || cp == 0x26D4 || cp == 0x26EA ||
           (cp >= 0x26F2 && cp <= 0x26F3) ||
           cp == 0x26F5 || cp == 0x26FA || cp == 0x26FD ||
           cp == 0x2705 || (cp >= 0x270A && cp <= 0x270B) ||
           cp == 0x2728 || cp == 0x274C || cp == 0x274E ||
           (cp >= 0x2753 && cp <= 0x2755) || cp == 0x2757 ||
           (cp >= 0x2795 && cp <= 0x2797) || cp == 0x27B0 ||
           cp == 0x27BF || cp == 0x2B1B || cp == 0x2B1C ||
           cp == 0x2B50 || cp == 0x2B55;
}

void append_uint(std::string& out, int v) {
    char tmp[16];
    int n = std::snprintf(tmp, sizeof(tmp), "%d", v);
    if (n > 0) out.append(tmp, static_cast<size_t>(n));
}

void emit_sgr(std::string& out, const CellStyle& st) {
    out += "\x1b[0";
    if (st.attrs & kAttrBold) out += ";1";
    if (st.attrs & kAttrDim) out += ";2";
    if (st.attrs & kAttrItalic) out += ";3";
    if (st.attrs & kAttrUnderline) out += ";4";
    if (st.attrs & kAttrReverse) out += ";7";
    if (st.has_fg) {
        if (st.fg.mode == ColorMode::Ansi16) {
            out.push_back(';');
            append_uint(out, st.fg.r < 8 ? (30 + st.fg.r) : (90 + (st.fg.r - 8)));
        } else if (st.fg.mode == ColorMode::True) {
            out += ";38;2;";
            append_uint(out, st.fg.r);
            out.push_back(';');
            append_uint(out, st.fg.g);
            out.push_back(';');
            append_uint(out, st.fg.b);
        }
    }
    if (st.has_bg) {
        if (st.bg.mode == ColorMode::Ansi16) {
            out.push_back(';');
            append_uint(out, st.bg.r < 8 ? (40 + st.bg.r) : (100 + (st.bg.r - 8)));
        } else if (st.bg.mode == ColorMode::True) {
            out += ";48;2;";
            append_uint(out, st.bg.r);
            out.push_back(';');
            append_uint(out, st.bg.g);
            out.push_back(';');
            append_uint(out, st.bg.b);
        }
    }
    out.push_back('m');
}

void encode_cp_utf8(uint32_t cp, std::string& out) {
    char buf[8];
    size_t n = grapheme_encode_utf8(cp, buf, sizeof(buf));
    if (n > 0 && n <= sizeof(buf)) {
        out.append(buf, n);
    }
}

uint8_t decode_kitty_mods(int mod_param) {
    if (mod_param <= 1) return 0;
    int m = mod_param - 1;
    uint8_t out = 0;
    if (m & 1) out |= kModShift;
    if (m & 2) out |= kModAlt;
    if (m & 4) out |= kModCtrl;
    if (m & 8) out |= kModSuper;
    return out;
}

int utf8_expected_len(unsigned char lead) {
    if (lead < 0x80) return 1;
    if ((lead & 0xE0) == 0xC0) return 2;
    if ((lead & 0xF0) == 0xE0) return 3;
    if ((lead & 0xF8) == 0xF0) return 4;
    return 1;
}

}  // namespace

Rgb blend_rgb(Rgb a, Rgb b, float t) {
    if (t <= 0.0f) return a;
    if (t >= 1.0f) return b;
    auto mix = [t](uint8_t x, uint8_t y) -> uint8_t {
        float v = static_cast<float>(x) * (1.0f - t) + static_cast<float>(y) * t;
        if (v < 0.0f) v = 0.0f;
        if (v > 255.0f) v = 255.0f;
        return static_cast<uint8_t>(v + 0.5f);
    };
    return Rgb{mix(a.r, b.r), mix(a.g, b.g), mix(a.b, b.b)};
}

bool parse_hex_rgb(std::string_view hex, Rgb& out) {
    if (!hex.empty() && hex[0] == '#') hex.remove_prefix(1);
    if (hex.size() != 6) return false;
    bool ok = true;
    uint8_t r = static_cast<uint8_t>((hex_nibble(hex[0], ok) << 4) | hex_nibble(hex[1], ok));
    uint8_t g = static_cast<uint8_t>((hex_nibble(hex[2], ok) << 4) | hex_nibble(hex[3], ok));
    uint8_t b = static_cast<uint8_t>((hex_nibble(hex[4], ok) << 4) | hex_nibble(hex[5], ok));
    if (!ok) return false;
    out = Rgb{r, g, b, ColorMode::True};
    return true;
}

bool parse_theme_color(std::string_view spec, Rgb& out) {
    std::string s = to_lower(trim(spec));
    if (s.empty()) return false;
    if (s == "default" || s == "none" || s == "terminal" || s == "inherit") {
        out = Rgb::terminal_default();
        return true;
    }
    if (s.starts_with("ansi:")) {
        int idx = std::atoi(s.c_str() + 5);
        if (idx >= 0 && idx <= 15) {
            out = Rgb::ansi(static_cast<uint8_t>(idx));
            return true;
        }
        return false;
    }
    struct Named { const char* name; uint8_t idx; };
    const Named kNames[] = {
        {"black", 0}, {"red", 1}, {"green", 2}, {"yellow", 3},
        {"blue", 4}, {"magenta", 5}, {"cyan", 6}, {"white", 7},
        {"gray", 8}, {"grey", 8}, {"bright_black", 8},
        {"bright_red", 9}, {"bright_green", 10}, {"bright_yellow", 11},
        {"bright_blue", 12}, {"bright_magenta", 13}, {"bright_cyan", 14}, {"bright_white", 15},
    };
    for (const auto& n : kNames) {
        if (s == n.name) {
            out = Rgb::ansi(n.idx);
            return true;
        }
    }
    return parse_hex_rgb(s, out);
}

Theme Theme::load(const OverlayFS* overlay) {
    Theme t;
    if (!overlay) return t;
    auto f = overlay->read_overlay_file("themes/default.json");
    if (!f.ok()) return t;

    yyjson_doc* doc = yyjson_read(f.value->content.c_str(), f.value->content.size(), 0);
    if (!doc) return t;
    yyjson_val* root = yyjson_doc_get_root(doc);
    if (yyjson_val* n = yyjson_obj_get(root, "name"); yyjson_is_str(n)) {
        t.name = yyjson_get_str(n);
    }
    if (yyjson_val* pal = yyjson_obj_get(root, "palette"); yyjson_is_obj(pal)) {
        auto load_col = [&](const char* key, Rgb& dst) {
            yyjson_val* v = yyjson_obj_get(pal, key);
            if (yyjson_is_str(v)) (void)parse_theme_color(yyjson_get_str(v), dst);
        };
        load_col("bg", t.bg);
        load_col("fg", t.fg);
        load_col("muted", t.muted);
        load_col("accent", t.accent);
        load_col("success", t.success);
        load_col("warning", t.warning);
        load_col("error", t.error);
        load_col("border", t.border);

        // Derive subtle surface/code/diff tints only when the theme specifies explicit Truecolor RGB.
        if (t.bg.mode == ColorMode::True) {
            Rgb bdr = (t.border.mode == ColorMode::True) ? t.border : Rgb{48, 54, 61};
            Rgb acc = (t.accent.mode == ColorMode::True) ? t.accent : Rgb{88, 166, 255};
            Rgb suc = (t.success.mode == ColorMode::True) ? t.success : Rgb{63, 185, 80};
            Rgb err = (t.error.mode == ColorMode::True) ? t.error : Rgb{248, 81, 73};
            t.surface = blend_rgb(t.bg, bdr, 0.28f);
            t.panel_bg = blend_rgb(t.bg, bdr, 0.16f);
            t.selection_bg = blend_rgb(t.bg, acc, 0.25f);
            t.code_bg = blend_rgb(t.bg, Rgb{0, 0, 0}, 0.22f);
            t.diff_add_bg = blend_rgb(t.bg, suc, 0.16f);
            t.diff_del_bg = blend_rgb(t.bg, err, 0.18f);
        }

        // Allow optional explicit overrides in custom themes (terminal or Truecolor)
        load_col("surface", t.surface);
        load_col("panel_bg", t.panel_bg);
        load_col("selection_bg", t.selection_bg);
        load_col("code_bg", t.code_bg);
        load_col("diff_add_bg", t.diff_add_bg);
        load_col("diff_del_bg", t.diff_del_bg);
        load_col("syn_keyword", t.syn_keyword);
        load_col("syn_string", t.syn_string);
        load_col("syn_comment", t.syn_comment);
        load_col("syn_number", t.syn_number);
        load_col("syn_type", t.syn_type);
        load_col("syn_func", t.syn_func);
    }
    yyjson_doc_free(doc);
    return t;
}

uint8_t grapheme_cell_width(std::string_view grapheme) {
    if (grapheme.empty()) return 0;
    if (grapheme.size() == 1) {
        unsigned char c = static_cast<unsigned char>(grapheme[0]);
        if (c < 0x20 || c == 0x7F) return 0;
        if (c < 0x80) return 1;
    }

    uint_least32_t first_cp = 0;
    bool has_first = false;
    bool has_fe0f = false;
    bool has_fe0e = false;
    bool has_zwj = false;
    bool has_keycap = false;
    bool any_wide = false;

    size_t off = 0;
    while (off < grapheme.size()) {
        uint_least32_t cp = 0;
        size_t consumed = grapheme_decode_utf8(grapheme.data() + off, grapheme.size() - off, &cp);
        if (consumed == 0) break;
        off += consumed;

        if (!has_first) {
            first_cp = cp;
            has_first = true;
        }
        if (cp == 0xFE0F) has_fe0f = true;
        else if (cp == 0xFE0E) has_fe0e = true;
        else if (cp == 0x200D) has_zwj = true;
        else if (cp == 0x20E3) has_keycap = true;
        if (is_wide_codepoint(cp)) any_wide = true;
    }

    if (!has_first) return 0;
    if (first_cp < 0x20 || (first_cp >= 0x7F && first_cp <= 0x9F)) return 0;  // control characters
    if (has_zwj || has_keycap) return 2;
    if (has_fe0e) return 1;
    if (has_fe0f && (first_cp >= 0x2000 || first_cp == 0x00A9 || first_cp == 0x00AE)) return 2;
    if (is_emoji_presentation_default(first_cp) || any_wide) return 2;
    if (is_combining_mark(first_cp)) return 0;

    int w = wcwidth(static_cast<wchar_t>(first_cp));
    if (w < 0) return 1;
    if (w > 2) return 2;
    return static_cast<uint8_t>(w);
}

namespace {

// How many bytes belong to the grapheme at `pos`. In ASCII, which most text is, every character is one.
size_t grapheme_length(std::string_view utf8, size_t pos) {
    const auto is_ascii = [&](size_t i) { return i >= utf8.size() || static_cast<unsigned char>(utf8[i]) < 0x80; };
    if (is_ascii(pos) && is_ascii(pos + 1) && utf8[pos] >= ' ') return 1;
    const size_t step = grapheme_next_character_break_utf8(utf8.data() + pos, utf8.size() - pos);
    return std::clamp<size_t>(step, 1, utf8.size() - pos);
}

}  // namespace

std::vector<GraphemeSlice> split_graphemes(std::string_view utf8) {
    std::vector<GraphemeSlice> out;
    size_t pos = 0;
    while (pos < utf8.size()) {
        const size_t step = grapheme_length(utf8, pos);
        std::string_view g = utf8.substr(pos, step);
        out.push_back(GraphemeSlice{g, grapheme_cell_width(g)});
        pos += step;
    }
    return out;
}

int display_width(std::string_view utf8) {
    int total = 0;
    size_t pos = 0;
    while (pos < utf8.size()) {
        const size_t step = grapheme_length(utf8, pos);
        total += grapheme_cell_width(utf8.substr(pos, step));
        pos += step;
    }
    return total;
}

std::string truncate_display(std::string_view utf8, int max_cols, std::string_view ellipsis) {
    if (max_cols <= 0) return "";
    if (display_width(utf8) <= max_cols) return std::string(utf8);

    int ell_w = display_width(ellipsis);
    int budget = max_cols - ell_w;
    if (budget <= 0) {
        // Fit as many graphemes of ellipsis as possible, or plain cut
        std::string res;
        int w = 0;
        for (const auto& g : split_graphemes(utf8)) {
            if (w + g.width > max_cols) break;
            res.append(g.bytes.data(), g.bytes.size());
            w += g.width;
        }
        return res;
    }

    std::string res;
    int w = 0;
    for (const auto& g : split_graphemes(utf8)) {
        if (w + g.width > budget) break;
        res.append(g.bytes.data(), g.bytes.size());
        w += g.width;
    }
    res.append(ellipsis.data(), ellipsis.size());
    return res;
}

size_t prev_grapheme_offset(std::string_view utf8, size_t byte_pos) {
    if (byte_pos == 0 || utf8.empty()) return 0;
    if (byte_pos > utf8.size()) byte_pos = utf8.size();
    size_t pos = 0;
    size_t prev = 0;
    while (pos < byte_pos) {
        prev = pos;
        size_t step = grapheme_next_character_break_utf8(utf8.data() + pos, utf8.size() - pos);
        if (step == 0) step = 1;
        pos += step;
    }
    return prev;
}

size_t next_grapheme_offset(std::string_view utf8, size_t byte_pos) {
    if (byte_pos >= utf8.size()) return utf8.size();
    size_t step = grapheme_next_character_break_utf8(utf8.data() + byte_pos, utf8.size() - byte_pos);
    if (step == 0) step = 1;
    return std::min(utf8.size(), byte_pos + step);
}

std::string_view display_end(std::string_view utf8, int max_cols) {
    size_t start = 0;
    for (int too_wide = display_width(utf8) - max_cols; too_wide > 0 && start < utf8.size();) {
        const size_t next = next_grapheme_offset(utf8, start);
        too_wide -= grapheme_cell_width(utf8.substr(start, next - start));
        start = next;
    }
    return utf8.substr(start);
}

// ---------------------------------------------------------------------------
// CellBuffer
// ---------------------------------------------------------------------------

CellBuffer::CellBuffer(int cols, int rows) {
    resize(cols, rows);
}

void CellBuffer::resize(int cols, int rows) {
    cols_ = std::max(0, cols);
    rows_ = std::max(0, rows);
    cells_.assign(static_cast<size_t>(cols_) * static_cast<size_t>(rows_), Cell{});
}

void CellBuffer::clear(const CellStyle& base_style) {
    Cell blank;
    blank.text = " ";
    blank.style = base_style;
    blank.width = 1;
    blank.continuation = false;
    std::fill(cells_.begin(), cells_.end(), blank);
    cursor_visible_ = false;
}

const Cell& CellBuffer::at(int x, int y) const {
    return cells_[static_cast<size_t>(y) * static_cast<size_t>(cols_) + static_cast<size_t>(x)];
}

Cell& CellBuffer::at_mut(int x, int y) {
    return cells_[static_cast<size_t>(y) * static_cast<size_t>(cols_) + static_cast<size_t>(x)];
}

void CellBuffer::clear_wide_overlap(int x, int y) {
    if (x < 0 || x >= cols_ || y < 0 || y >= rows_) return;
    Cell& c = at_mut(x, y);
    if (c.continuation && x > 0) {
        Cell& prev = at_mut(x - 1, y);
        prev.text = " ";
        prev.width = 1;
        prev.continuation = false;
        c.text = " ";
        c.width = 1;
        c.continuation = false;
    } else if (c.width == 2 && x + 1 < cols_) {
        Cell& next = at_mut(x + 1, y);
        if (next.continuation) {
            next.text = " ";
            next.width = 1;
            next.continuation = false;
        }
    }
}

void CellBuffer::set_cell(int x, int y, std::string_view grapheme, uint8_t width, const CellStyle& style) {
    if (x < 0 || x >= cols_ || y < 0 || y >= rows_) return;
    if (width == 0) return;
    if (width == 2 && x + 1 >= cols_) {
        // Wide grapheme doesn't fit on last column; place space instead.
        clear_wide_overlap(x, y);
        Cell& c = at_mut(x, y);
        c.text = " ";
        c.style = style;
        c.width = 1;
        c.continuation = false;
        return;
    }

    clear_wide_overlap(x, y);
    if (width == 2) clear_wide_overlap(x + 1, y);

    Cell& c = at_mut(x, y);
    if (grapheme.empty() || (grapheme.size() == 1 && static_cast<unsigned char>(grapheme[0]) < 0x20)) {
        c.text = " ";
    } else {
        c.text.assign(grapheme.data(), grapheme.size());
        if (static_cast<unsigned char>(grapheme[0]) >= 0x80) c.text = to_valid_utf8(std::move(c.text));
    }
    c.style = style;
    c.width = width;
    c.continuation = false;

    if (width == 2) {
        Cell& cont = at_mut(x + 1, y);
        cont.text.clear();
        cont.style = style;
        cont.width = 0;
        cont.continuation = true;
    }
}

void CellBuffer::fill_rect(Rect r, const CellStyle& style, std::string_view ch) {
    if (r.empty()) return;
    int x0 = std::max(0, r.x);
    int y0 = std::max(0, r.y);
    int x1 = std::min(cols_, r.x + r.w);
    int y1 = std::min(rows_, r.y + r.h);
    uint8_t w = grapheme_cell_width(ch);
    if (w == 0) w = 1;
    for (int y = y0; y < y1; ++y) {
        for (int x = x0; x < x1; x += w) {
            set_cell(x, y, ch, w, style);
        }
    }
}

int CellBuffer::put_text(int x, int y, int max_cols, std::string_view utf8, const CellStyle& style) {
    if (y < 0 || y >= rows_ || max_cols <= 0 || x >= cols_) return 0;
    int written = 0;
    size_t pos = 0;
    while (pos < utf8.size() && written < max_cols) {
        size_t step = grapheme_next_character_break_utf8(utf8.data() + pos, utf8.size() - pos);
        if (step == 0) step = 1;
        if (pos + step > utf8.size()) step = utf8.size() - pos;
        std::string_view g = utf8.substr(pos, step);
        pos += step;

        if (g == "\n" || g == "\r") break;
        if (g == "\t") {
            int spaces = std::min(2, max_cols - written);
            for (int i = 0; i < spaces; ++i) {
                if (x + written >= 0 && x + written < cols_) set_cell(x + written, y, " ", 1, style);
                ++written;
            }
            continue;
        }
        uint8_t w = grapheme_cell_width(g);
        if (w == 0) continue;
        if (written + w > max_cols) break;
        if (x + written >= 0 && x + written < cols_) {
            set_cell(x + written, y, g, w, style);
        }
        written += w;
    }
    return written;
}

void CellBuffer::draw_hline(int x, int y, int w, const CellStyle& style, std::string_view ch) {
    if (y < 0 || y >= rows_ || w <= 0) return;
    int x0 = std::max(0, x);
    int x1 = std::min(cols_, x + w);
    for (int cx = x0; cx < x1; ++cx) {
        set_cell(cx, y, ch, 1, style);
    }
}

void CellBuffer::draw_vline(int x, int y, int h, const CellStyle& style, std::string_view ch) {
    if (x < 0 || x >= cols_ || h <= 0) return;
    int y0 = std::max(0, y);
    int y1 = std::min(rows_, y + h);
    for (int cy = y0; cy < y1; ++cy) {
        set_cell(x, cy, ch, 1, style);
    }
}

void CellBuffer::draw_box(Rect r,
                          const CellStyle& border_style,
                          const CellStyle& fill_style,
                          bool rounded,
                          std::string_view title,
                          const CellStyle* title_style) {
    if (r.w < 2 || r.h < 2) return;
    if (r.w > 2 && r.h > 2) {
        fill_rect(Rect{r.x + 1, r.y + 1, r.w - 2, r.h - 2}, fill_style);
    }

    const char* tl = rounded ? "╭" : "┌";
    const char* tr = rounded ? "╮" : "┐";
    const char* bl = rounded ? "╰" : "└";
    const char* br = rounded ? "╯" : "┘";

    set_cell(r.x, r.y, tl, 1, border_style);
    set_cell(r.x + r.w - 1, r.y, tr, 1, border_style);
    set_cell(r.x, r.y + r.h - 1, bl, 1, border_style);
    set_cell(r.x + r.w - 1, r.y + r.h - 1, br, 1, border_style);

    draw_hline(r.x + 1, r.y, r.w - 2, border_style, "─");
    draw_hline(r.x + 1, r.y + r.h - 1, r.w - 2, border_style, "─");
    draw_vline(r.x, r.y + 1, r.h - 2, border_style, "│");
    draw_vline(r.x + r.w - 1, r.y + 1, r.h - 2, border_style, "│");

    if (!title.empty() && r.w > 4) {
        const CellStyle& ts = title_style ? *title_style : border_style;
        std::string pill = " " + truncate_display(title, r.w - 6) + " ";
        put_text(r.x + 2, r.y, r.w - 4, pill, ts);
    }
}

// ---------------------------------------------------------------------------
// DiffRenderer (DEC Mode 2026 Synchronized Output)
// ---------------------------------------------------------------------------

namespace {

// Looks like a cell that nothing was written to.
bool diff_is_empty(const Cell& c) {
    return (c.text.empty() || c.text == " ") && !c.continuation && (!c.style.has_bg || c.style.bg.is_default()) &&
           (c.style.attrs & (kAttrUnderline | kAttrReverse)) == 0;
}

}  // namespace

std::string DiffRenderer::render(const CellBuffer& frame) {
    const int cols = frame.cols();
    const int rows = frame.rows();
    if (cols <= 0 || rows <= 0) return "";

    bool full = force_full_ || prev_.cols() != cols || prev_.rows() != rows;
    std::string body;
    body.reserve(full ? static_cast<size_t>(cols * rows * 4) : 1024);

    bool has_active_style = false;
    CellStyle active_style;
    int cur_x = -1;
    int cur_y = -1;
    bool any_cell_change = false;

    for (int y = 0; y < rows; ++y) {
        int used = -1;  // where the empty rest of the row begins
        for (int x = 0; x < cols; ++x) {
            const Cell& c = frame.at(x, y);
            if (c.continuation) continue;

            if (!full && c == prev_.at(x, y)) continue;
            any_cell_change = true;
            if (used < 0) {
                used = cols;
                while (used > 0 && diff_is_empty(frame.at(used - 1, y))) --used;
            }

            if (cur_y != y || cur_x != x) {
                body += "\x1b[";
                append_uint(body, y + 1);
                body.push_back(';');
                append_uint(body, x + 1);
                body.push_back('H');
                cur_x = x;
                cur_y = y;
            }

            if (x >= used) {
                // Somebody who selects the row with the mouse would copy spaces, but not what was erased.
                body += "\x1b[0m\x1b[K";
                has_active_style = false;
                break;
            }

            if (!has_active_style || c.style != active_style) {
                emit_sgr(body, c.style);
                active_style = c.style;
                has_active_style = true;
            }

            if (c.text.empty()) {
                body.push_back(' ');
            } else {
                body.append(c.text);
            }
            cur_x += (c.width > 0 ? c.width : 1);
        }
    }

    bool cursor_changed = full ||
                          frame.cursor_visible() != prev_cvis_ ||
                          (frame.cursor_visible() &&
                           (frame.cursor_x() != prev_cx_ || frame.cursor_y() != prev_cy_));

    if (!any_cell_change && !cursor_changed) {
        return "";
    }

    std::string out;
    out.reserve(body.size() + 64);
    out += "\x1b[?2026h";  // Begin DEC Mode 2026 synchronized update
    out += "\x1b[?25l";    // Hide cursor during frame paint
    if (full) {
        out += "\x1b[0m\x1b[H";
    }
    out += body;
    out += "\x1b[0m";

    if (frame.cursor_visible()) {
        int cx = std::clamp(frame.cursor_x(), 0, cols - 1);
        int cy = std::clamp(frame.cursor_y(), 0, rows - 1);
        out += "\x1b[";
        append_uint(out, cy + 1);
        out.push_back(';');
        append_uint(out, cx + 1);
        out += "H\x1b[?25h";
    }
    out += "\x1b[?2026l";  // End DEC Mode 2026 synchronized update

    prev_ = frame;
    force_full_ = false;
    prev_cx_ = frame.cursor_x();
    prev_cy_ = frame.cursor_y();
    prev_cvis_ = frame.cursor_visible();
    return out;
}

// ---------------------------------------------------------------------------
// InputParser
// ---------------------------------------------------------------------------

void InputParser::flush_pending_escape(std::vector<InputEvent>& out) {
    if (!in_paste_ && buf_ == "\x1b") {
        InputEvent ev;
        ev.kind = InputEvent::Kind::Key;
        ev.key = KeyCode::Escape;
        out.push_back(std::move(ev));
        buf_.clear();
    }
}

void InputParser::feed(std::string_view bytes, std::vector<InputEvent>& out) {
    buf_.append(bytes.data(), bytes.size());

    constexpr std::string_view kPasteStart = "\x1b[200~";
    constexpr std::string_view kPasteEnd   = "\x1b[201~";

    while (!buf_.empty()) {
        if (in_paste_) {
            size_t end_pos = buf_.find(kPasteEnd);
            if (end_pos != std::string::npos) {
                paste_buf_.append(buf_.data(), end_pos);
                buf_.erase(0, end_pos + kPasteEnd.size());
                in_paste_ = false;
                InputEvent ev;
                ev.kind = InputEvent::Kind::Paste;
                ev.text = std::move(paste_buf_);
                paste_buf_.clear();
                out.push_back(std::move(ev));
                continue;
            }
            // Keep trailing bytes that might be a prefix of kPasteEnd
            size_t keep = std::min(buf_.size(), kPasteEnd.size() - 1);
            if (buf_.size() > keep) {
                paste_buf_.append(buf_.data(), buf_.size() - keep);
                buf_.erase(0, buf_.size() - keep);
            }
            return;
        }

        unsigned char b0 = static_cast<unsigned char>(buf_[0]);

        // Escape sequence
        if (b0 == 0x1B) {
            if (buf_.size() == 1) return;  // Wait for next byte or flush_pending_escape()

            // Bracketed paste start
            if (buf_.size() < kPasteStart.size() &&
                kPasteStart.starts_with(std::string_view(buf_))) {
                return;  // wait for rest of paste start marker
            }
            if (std::string_view(buf_).starts_with(kPasteStart)) {
                buf_.erase(0, kPasteStart.size());
                in_paste_ = true;
                paste_buf_.clear();
                continue;
            }

            char b1 = buf_[1];

            // OSC sequence: ESC ] ... (BEL or ST) — swallow terminal responses (e.g. OSC 11).
            if (b1 == ']') {
                size_t end_pos = std::string::npos;
                size_t end_len = 0;
                for (size_t i = 2; i < buf_.size(); ++i) {
                    if (buf_[i] == '\x07') {
                        end_pos = i;
                        end_len = 1;
                        break;
                    }
                    if (buf_[i] == '\x1b' && i + 1 < buf_.size() && buf_[i + 1] == '\\') {
                        end_pos = i;
                        end_len = 2;
                        break;
                    }
                }
                if (end_pos != std::string::npos) {
                    buf_.erase(0, end_pos + end_len);
                    continue;
                }
                if (buf_.size() < 4096) return;  // wait for OSC terminator
                buf_.erase(0, 2);
                continue;
            }

            // APC / DCS / PM / SOS string sequences: ESC (_|P|^|X) ... ST — swallow (e.g. Kitty Graphics).
            if (b1 == '_' || b1 == 'P' || b1 == '^' || b1 == 'X') {
                size_t st = buf_.find("\x1b\\", 2);
                if (st != std::string::npos) {
                    buf_.erase(0, st + 2);
                    continue;
                }
                if (buf_.size() < 4096) return;  // wait for ST terminator
                buf_.erase(0, 2);
                continue;
            }

            // CSI sequence: ESC [
            if (b1 == '[') {
                size_t i = 2;
                while (i < buf_.size() && !(buf_[i] >= 0x40 && buf_[i] <= 0x7E)) {
                    ++i;
                }
                if (i >= buf_.size()) return;  // incomplete CSI
                char final_ch = buf_[i];
                std::string params = buf_.substr(2, i - 2);
                buf_.erase(0, i + 1);

                // SGR 1006 Mouse: CSI < b ; x ; y M/m
                if (!params.empty() && params[0] == '<' && (final_ch == 'M' || final_ch == 'm')) {
                    const char* p0 = params.c_str() + 1;
                    char* e1 = nullptr;
                    char* e2 = nullptr;
                    char* e3 = nullptr;
                    long b_l = std::strtol(p0, &e1, 10);
                    long mx_l = (e1 && *e1 == ';') ? std::strtol(e1 + 1, &e2, 10) : 0;
                    long my_l = (e2 && *e2 == ';') ? std::strtol(e2 + 1, &e3, 10) : 0;
                    if (e1 != p0 && e1 && *e1 == ';' && e2 != e1 + 1 && e2 && *e2 == ';' && e3 != e2 + 1) {
                        int b = static_cast<int>(b_l);
                        int mx = static_cast<int>(mx_l);
                        int my = static_cast<int>(my_l);
                        InputEvent ev;
                        ev.kind = InputEvent::Kind::Mouse;
                        ev.mouse_x = std::max(0, mx - 1);
                        ev.mouse_y = std::max(0, my - 1);
                        if (b & 4) ev.mods |= kModShift;
                        if (b & 8) ev.mods |= kModAlt;
                        if (b & 16) ev.mods |= kModCtrl;
                        if (b & 64) {
                            ev.mouse_kind = (b & 1) ? MouseKind::WheelDown : MouseKind::WheelUp;
                        } else if (b & 32) {
                            ev.mouse_kind = MouseKind::Drag;
                            ev.mouse_button = b & 3;
                        } else {
                            ev.mouse_kind = (final_ch == 'M') ? MouseKind::Press : MouseKind::Release;
                            ev.mouse_button = b & 3;
                        }
                        out.push_back(std::move(ev));
                    }
                    continue;
                }

                // Focus: CSI I when the terminal gets it, CSI O when it loses it
                if (params.empty() && (final_ch == 'I' || final_ch == 'O')) {
                    InputEvent ev;
                    ev.kind = InputEvent::Kind::Focus;
                    ev.focused = final_ch == 'I';
                    out.push_back(std::move(ev));
                    continue;
                }

                // Kitty keyboard protocol: CSI key[:shifted[:base]] [; mod[:event_type]] u
                if (final_ch == 'u') {
                    int cp = 0;
                    int mod_param = 1;
                    int ev_type = 1;
                    size_t semi = params.find(';');
                    std::string p1 = (semi == std::string::npos) ? params : params.substr(0, semi);
                    std::string p2 = (semi == std::string::npos) ? "" : params.substr(semi + 1);
                    if (size_t col = p1.find(':'); col != std::string::npos) p1 = p1.substr(0, col);
                    cp = std::atoi(p1.c_str());
                    if (!p2.empty()) {
                        if (size_t col = p2.find(':'); col != std::string::npos) {
                            mod_param = std::atoi(p2.substr(0, col).c_str());
                            ev_type = std::atoi(p2.substr(col + 1).c_str());
                        } else {
                            mod_param = std::atoi(p2.c_str());
                        }
                    }
                    if (ev_type == 3) continue;  // ignore key-release events

                    InputEvent ev;
                    ev.kind = InputEvent::Kind::Key;
                    ev.mods = decode_kitty_mods(mod_param);
                    if (cp == 13) ev.key = KeyCode::Enter;
                    else if (cp == 27) ev.key = KeyCode::Escape;
                    else if (cp == 9) ev.key = (ev.mods & kModShift) ? KeyCode::BackTab : KeyCode::Tab;
                    else if (cp == 127 || cp == 8) ev.key = KeyCode::Backspace;
                    else if (cp >= 32) {
                        ev.key = KeyCode::Char;
                        encode_cp_utf8(static_cast<uint32_t>(cp), ev.text);
                    }
                    if (ev.key != KeyCode::None) out.push_back(std::move(ev));
                    continue;
                }

                // Standard CSI keys (arrows, Home/End, PageUp/PageDown, Delete, BackTab, F-keys)
                int p1 = 0, p2 = 1;
                if (!params.empty()) {
                    size_t semi = params.find(';');
                    if (semi == std::string::npos) {
                        p1 = std::atoi(params.c_str());
                    } else {
                        p1 = std::atoi(params.substr(0, semi).c_str());
                        p2 = std::atoi(params.substr(semi + 1).c_str());
                    }
                }
                InputEvent ev;
                ev.kind = InputEvent::Kind::Key;
                ev.mods = decode_kitty_mods(p2);

                switch (final_ch) {
                    case 'A': ev.key = KeyCode::Up; break;
                    case 'B': ev.key = KeyCode::Down; break;
                    case 'C': ev.key = KeyCode::Right; break;
                    case 'D': ev.key = KeyCode::Left; break;
                    case 'H': ev.key = KeyCode::Home; break;
                    case 'F': ev.key = KeyCode::End; break;
                    case 'Z': ev.key = KeyCode::BackTab; ev.mods |= kModShift; break;
                    case 'P': ev.key = KeyCode::F1; break;
                    case 'Q': ev.key = KeyCode::F2; break;
                    case 'R': ev.key = KeyCode::F3; break;
                    case 'S': ev.key = KeyCode::F4; break;
                    case '~':
                        switch (p1) {
                            case 1: case 7: ev.key = KeyCode::Home; break;
                            case 2: ev.key = KeyCode::Insert; break;
                            case 3: ev.key = KeyCode::Delete; break;
                            case 4: case 8: ev.key = KeyCode::End; break;
                            case 5: ev.key = KeyCode::PageUp; break;
                            case 6: ev.key = KeyCode::PageDown; break;
                            case 15: ev.key = KeyCode::F5; break;
                            case 17: ev.key = KeyCode::F6; break;
                            case 18: ev.key = KeyCode::F7; break;
                            case 19: ev.key = KeyCode::F8; break;
                            case 20: ev.key = KeyCode::F9; break;
                            case 21: ev.key = KeyCode::F10; break;
                            case 23: ev.key = KeyCode::F11; break;
                            case 24: ev.key = KeyCode::F12; break;
                            default: break;
                        }
                        break;
                    default:
                        break;
                }
                if (ev.key != KeyCode::None) out.push_back(std::move(ev));
                continue;
            }

            // SS3 sequence: ESC O <char>
            if (b1 == 'O') {
                if (buf_.size() < 3) return;
                char b2 = buf_[2];
                buf_.erase(0, 3);
                InputEvent ev;
                ev.kind = InputEvent::Kind::Key;
                switch (b2) {
                    case 'A': ev.key = KeyCode::Up; break;
                    case 'B': ev.key = KeyCode::Down; break;
                    case 'C': ev.key = KeyCode::Right; break;
                    case 'D': ev.key = KeyCode::Left; break;
                    case 'H': ev.key = KeyCode::Home; break;
                    case 'F': ev.key = KeyCode::End; break;
                    case 'P': ev.key = KeyCode::F1; break;
                    case 'Q': ev.key = KeyCode::F2; break;
                    case 'R': ev.key = KeyCode::F3; break;
                    case 'S': ev.key = KeyCode::F4; break;
                    default: break;
                }
                if (ev.key != KeyCode::None) out.push_back(std::move(ev));
                continue;
            }

            // ESC + Enter (Alt+Enter -> newline in terminals without Kitty protocol)
            if (b1 == '\r' || b1 == '\n') {
                buf_.erase(0, 2);
                InputEvent ev;
                ev.kind = InputEvent::Kind::Key;
                ev.key = KeyCode::Enter;
                ev.mods = kModAlt;
                out.push_back(std::move(ev));
                continue;
            }

            // ESC + ESC
            if (b1 == 0x1B) {
                buf_.erase(0, 1);
                InputEvent ev;
                ev.kind = InputEvent::Kind::Key;
                ev.key = KeyCode::Escape;
                out.push_back(std::move(ev));
                continue;
            }

            // ESC + Backspace (Alt+Backspace)
            if (b1 == 0x7F || b1 == 0x08) {
                buf_.erase(0, 2);
                InputEvent ev;
                ev.kind = InputEvent::Kind::Key;
                ev.key = KeyCode::Backspace;
                ev.mods = kModAlt;
                out.push_back(std::move(ev));
                continue;
            }

            // Alt + printable ASCII
            if (static_cast<unsigned char>(b1) >= 0x20 && static_cast<unsigned char>(b1) < 0x7F) {
                buf_.erase(0, 2);
                InputEvent ev;
                ev.kind = InputEvent::Kind::Key;
                ev.key = KeyCode::Char;
                ev.mods = kModAlt;
                ev.text.push_back(b1);
                out.push_back(std::move(ev));
                continue;
            }

            // Otherwise emit Escape and leave next byte to be parsed
            buf_.erase(0, 1);
            InputEvent ev;
            ev.kind = InputEvent::Kind::Key;
            ev.key = KeyCode::Escape;
            out.push_back(std::move(ev));
            continue;
        }

        // Control keys
        if (b0 == '\r') {
            buf_.erase(0, buf_.size() > 1 && buf_[1] == '\n' ? 2 : 1);  // some send both for Enter
            InputEvent ev;
            ev.kind = InputEvent::Kind::Key;
            ev.key = KeyCode::Enter;
            out.push_back(std::move(ev));
            continue;
        }
        if (b0 == '\t') {
            buf_.erase(0, 1);
            InputEvent ev;
            ev.kind = InputEvent::Kind::Key;
            ev.key = KeyCode::Tab;
            out.push_back(std::move(ev));
            continue;
        }
        if (b0 == 0x7F || b0 == 0x08) {
            buf_.erase(0, 1);
            InputEvent ev;
            ev.kind = InputEvent::Kind::Key;
            ev.key = KeyCode::Backspace;
            out.push_back(std::move(ev));
            continue;
        }
        if (b0 >= 0x01 && b0 <= 0x1A) {
            buf_.erase(0, 1);
            InputEvent ev;
            ev.kind = InputEvent::Kind::Key;
            ev.key = KeyCode::Char;
            ev.mods = kModCtrl;
            ev.text.push_back(static_cast<char>('a' + (b0 - 1)));
            out.push_back(std::move(ev));
            continue;
        }
        if (b0 < 0x20) {
            buf_.erase(0, 1);
            continue;
        }

        // Regular UTF-8 character
        int need = utf8_expected_len(b0);
        if (static_cast<int>(buf_.size()) < need) return;  // wait for rest of UTF-8 sequence
        InputEvent ev;
        ev.kind = InputEvent::Kind::Key;
        ev.key = KeyCode::Char;
        ev.text = buf_.substr(0, static_cast<size_t>(need));
        buf_.erase(0, static_cast<size_t>(need));
        out.push_back(std::move(ev));
    }
}

// ---------------------------------------------------------------------------
// Kitty Graphics Protocol & Terminal Capability Probe Helpers
// ---------------------------------------------------------------------------

namespace {

bool parse_hex_channel_to_u8(std::string_view hex, uint8_t& out) {
    if (hex.empty() || hex.size() > 4) return false;
    uint32_t v = 0;
    for (char c : hex) {
        bool ok = true;
        uint8_t nib = hex_nibble(c, ok);
        if (!ok) return false;
        v = (v << 4) | nib;
    }
    if (hex.size() == 1) out = static_cast<uint8_t>(v * 17u);
    else if (hex.size() == 2) out = static_cast<uint8_t>(v);
    else if (hex.size() == 3) out = static_cast<uint8_t>(v >> 4);
    else out = static_cast<uint8_t>(v >> 8);
    return true;
}

bool has_da1_reply(std::string_view s) {
    size_t pos = 0;
    while ((pos = s.find("\x1b[?", pos)) != std::string_view::npos) {
        size_t i = pos + 3;
        size_t digits = 0;
        while (i < s.size() && ((s[i] >= '0' && s[i] <= '9') || s[i] == ';')) {
            if (s[i] >= '0' && s[i] <= '9') ++digits;
            ++i;
        }
        if (digits > 0 && i < s.size() && s[i] == 'c') return true;
        pos += 3;
    }
    return false;
}

}  // namespace

void parse_terminal_probe_response(std::string_view resp, TerminalCapabilities& caps) {
    // 1. Kitty Graphics query response: ESC _ G <ctrl>;OK ESC '\'
    size_t pos = 0;
    while ((pos = resp.find("\x1b_G", pos)) != std::string_view::npos) {
        size_t end = resp.find("\x1b\\", pos + 3);
        if (end == std::string_view::npos) break;
        std::string_view body = resp.substr(pos + 3, end - (pos + 3));
        size_t semi = body.find(';');
        if (semi != std::string_view::npos) {
            std::string_view ctrl = body.substr(0, semi);
            std::string_view msg = body.substr(semi + 1);
            bool id_match = (ctrl == "i=31" || ctrl.starts_with("i=31,") ||
                             ctrl.ends_with(",i=31") ||
                             ctrl.find(",i=31,") != std::string_view::npos);
            if (id_match && msg == "OK") {
                caps.kitty_graphics = true;
            }
        }
        pos = end + 2;
    }

    // 2. OSC 11 terminal background RGB response: ESC ] 11;rgb:RRRR/GGGG/BBBB (BEL or ST)
    size_t osc = resp.find("\x1b]11;rgb:");
    if (osc != std::string_view::npos) {
        size_t start = osc + 9;
        size_t end = start;
        while (end < resp.size() && resp[end] != '\x07' && resp[end] != '\x1b') {
            ++end;
        }
        std::string_view spec = resp.substr(start, end - start);
        size_t s1 = spec.find('/');
        size_t s2 = (s1 == std::string_view::npos) ? std::string_view::npos : spec.find('/', s1 + 1);
        if (s1 != std::string_view::npos && s2 != std::string_view::npos) {
            uint8_t r = 0, g = 0, b = 0;
            if (parse_hex_channel_to_u8(spec.substr(0, s1), r) &&
                parse_hex_channel_to_u8(spec.substr(s1 + 1, s2 - s1 - 1), g) &&
                parse_hex_channel_to_u8(spec.substr(s2 + 1), b)) {
                double lum = 0.2126 * static_cast<double>(r) +
                             0.7152 * static_cast<double>(g) +
                             0.0722 * static_cast<double>(b);
                caps.bg_known = true;
                caps.light_bg = (lum > 140.0);
            }
        }
    }

    // 3. CSI 16 t cell pixel size response: ESC [ 6 ; <height> ; <width> t
    size_t csi = 0;
    while ((csi = resp.find("\x1b[6;", csi)) != std::string_view::npos) {
        size_t i = csi + 4;
        int h = 0, w = 0;
        size_t h_digits = 0, w_digits = 0;
        while (i < resp.size() && resp[i] >= '0' && resp[i] <= '9') {
            h = h * 10 + (resp[i] - '0');
            ++h_digits;
            ++i;
        }
        if (h_digits > 0 && i < resp.size() && resp[i] == ';') {
            ++i;
            while (i < resp.size() && resp[i] >= '0' && resp[i] <= '9') {
                w = w * 10 + (resp[i] - '0');
                ++w_digits;
                ++i;
            }
            if (w_digits > 0 && i < resp.size() && resp[i] == 't' && h > 0 && w > 0) {
                caps.cell_px_h = h;
                caps.cell_px_w = w;
                break;
            }
        }
        csi += 4;
    }

    // 4. The mode for focus reports, which is on by now (1) or always is (3): ESC [ ? 1004 ; <state> $ y
    for (const char* on : {"\x1b[?1004;1$y", "\x1b[?1004;3$y"}) {
        if (resp.find(on) != std::string_view::npos) caps.reports_focus = true;
    }

    // 5. OSC 7501 query response: ESC ] 7501 ; ? ...
    if (resp.find("\x1b]7501;?") != std::string_view::npos) caps.follows_status = true;
}

std::string kitty_encode_transmit_png(uint32_t image_id, std::string_view png_bytes) {
    if (png_bytes.empty() || image_id == 0) return "";
    std::string b64 = proteus::base64_encode(
        reinterpret_cast<const unsigned char*>(png_bytes.data()), png_bytes.size());
    constexpr size_t kChunk = 4096;
    std::string out;
    out.reserve(b64.size() + 128);

    size_t offset = 0;
    bool first = true;
    while (offset < b64.size()) {
        size_t take = std::min(kChunk, b64.size() - offset);
        bool more = (offset + take) < b64.size();
        if (first) {
            out += "\x1b_Ga=t,f=100,t=d,i=";
            append_uint(out, static_cast<int>(image_id));
            out += ",q=2,m=";
            out.push_back(more ? '1' : '0');
            out.push_back(';');
            first = false;
        } else {
            out += "\x1b_Gm=";
            out.push_back(more ? '1' : '0');
            out.push_back(';');
        }
        out.append(b64.data() + offset, take);
        out += "\x1b\\";
        offset += take;
    }
    return out;
}

std::string kitty_encode_place(uint32_t image_id, uint32_t placement_id,
                               int x, int y, int cols, int rows) {
    if (image_id == 0) return "";
    std::string out;
    out.reserve(96);
    out += "\x1b[s\x1b[";
    append_uint(out, std::max(0, y) + 1);
    out.push_back(';');
    append_uint(out, std::max(0, x) + 1);
    out += "H\x1b_Ga=p,i=";
    append_uint(out, static_cast<int>(image_id));
    if (placement_id > 0) {
        out += ",p=";
        append_uint(out, static_cast<int>(placement_id));
    }
    if (cols > 0) {
        out += ",c=";
        append_uint(out, cols);
    }
    if (rows > 0) {
        out += ",r=";
        append_uint(out, rows);
    }
    out += ",z=1,C=1,q=2\x1b\\\x1b[u";
    return out;
}

std::string kitty_encode_delete(uint32_t image_id, uint32_t placement_id, bool free_data) {
    if (image_id == 0) return "";
    std::string out;
    out.reserve(48);
    out += "\x1b_Ga=d,d=";
    out.push_back(free_data ? 'I' : 'i');
    out += ",i=";
    append_uint(out, static_cast<int>(image_id));
    if (!free_data && placement_id > 0) {
        out += ",p=";
        append_uint(out, static_cast<int>(placement_id));
    }
    out += ",q=2\x1b\\";
    return out;
}

// ---------------------------------------------------------------------------
// TerminalSession (RAII alternate-screen driver)
// ---------------------------------------------------------------------------

namespace {

// Enter alt screen, hide cursor, enable bracketed paste, SGR 1006 mouse, focus reports, Kitty keyboard mode. The second
// one undoes all of it except the alt screen.
constexpr std::string_view kTermOwnScreen = "\x1b[?1049h\x1b[?25l\x1b[?2004h\x1b[?1000h\x1b[?1006h\x1b[?1004h\x1b[>1u";
constexpr std::string_view kTermPlainScreen = "\x1b[<u\x1b[?1004l\x1b[?1006l\x1b[?1000l\x1b[?2004l\x1b[0m\x1b[?25h";

}  // namespace

TerminalSession::~TerminalSession() {
    leave();
}

bool in_multiplexer() {
    for (const char* name : {"TMUX", "STY", "ZELLIJ"}) {
        if (const char* value = std::getenv(name); value && *value) return true;
    }
    return false;
}

std::string message_text(std::string_view text) {
    std::string clean;
    for (size_t pos = 0; pos < text.size();) {
        const size_t start = pos;
        const char32_t c = utf8_next(text, pos);
        if (c >= 0x20 && (c < 0x7F || c > 0x9F)) clean += to_valid_utf8(std::string(text.substr(start, pos - start)));
    }
    return clean;
}

std::string terminal_title(std::string_view title) { return "\x1b]0;" + message_text(title) + '\x07'; }

void TerminalSession::set_title(std::string_view title) const { write_all(terminal_title(title)); }

static std::string term_status(std::string_view state, std::string_view kind) {
    std::string seq = "\x1b]7501;state=";
    seq.append(state.data(), state.size());
    if (!kind.empty()) {
        seq += ":kind=";
        seq.append(kind.data(), kind.size());
    }
    return seq + ":app=proteus\x1b\\";
}

void TerminalSession::set_program_status(std::string_view state, std::string_view kind) const {
    if (!state.empty()) write_all(term_status(state, kind));
}

// Takes back what enter() has written. A signal can come in the middle of a frame or a message, so this ends both first.
std::string TerminalSession::undo_text() const {
    std::string seq = "\x1b\\\x1b[?2026l";
    // Clear Rex OSC 7501 program status and free Kitty graphics before leaving alt screen.
    seq += term_status("clear", "");
    if (caps_.kitty_graphics) seq += "\x1b_Ga=d,d=A,q=2\x1b\\";
    // Then exit alt screen, and restore previous terminal title if we pushed one.
    seq += kTermPlainScreen;
    seq += title_pushed_ ? "\x1b[?1049l\x1b]0;\x07\x1b[23;0t" : "\x1b[?1049l";
    return seq;
}

Status TerminalSession::enter(std::string_view title) {
    if (active_) return Status::Ok();
    if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)) {
        return Status::Err("TUI requires an interactive TTY on stdin and stdout");
    }

    // Only push/set terminal title when caller requested one (lets multiplexers like Pleroma/Rex keep theirs).
    title_pushed_ = !title.empty();
    if (!guard_terminal(undo_text(), wake_terminal)) return Status::Err("tcgetattr failed");
    if (!set_own_modes()) {
        release_terminal();
        return Status::Err("tcsetattr(raw) failed");
    }

#ifdef __COSMOPOLITAN__
    // Never closed: a thread or a signal may still use it when the terminal has been given back.
    if (nt_console_active_ && g_wake_event.load() == 0) g_wake_event.store(CreateEvent(nullptr, false, false, nullptr));
#endif
    if (pipe(wake_fds_) == 0) {
        for (int i = 0; i < 2; ++i) {
            int fl = fcntl(wake_fds_[i], F_GETFL, 0);
            if (fl >= 0) (void)fcntl(wake_fds_[i], F_SETFL, fl | O_NONBLOCK);
        }
        g_wake_write_fd.store(wake_fds_[1], std::memory_order_relaxed);
    }

    g_sigwinch_flag.store(false, std::memory_order_relaxed);
    struct sigaction sa{};
    sa.sa_handler = sigwinch_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGWINCH, &sa, nullptr);

    if (title_pushed_) write_all("\x1b[22;0t");
    write_all(kTermOwnScreen);
    if (title_pushed_) set_title(title);
    active_ = true;
    return Status::Ok();
}

// Raw input. The terminal has the modes from before now, and the guard knows them.
bool TerminalSession::set_own_modes() {
    termios raw{};
    if (tcgetattr(STDIN_FILENO, &raw) != 0) return false;
    raw.c_iflag &= ~static_cast<tcflag_t>(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON);
    raw.c_oflag &= ~static_cast<tcflag_t>(OPOST);
    raw.c_lflag &= ~static_cast<tcflag_t>(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    raw.c_cflag &= ~static_cast<tcflag_t>(CSIZE | PARENB);
    raw.c_cflag |= CS8;
    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 0;
    if (tcsetattr(STDIN_FILENO, TCSANOW, &raw) != 0) return false;

    // On Windows, clear ENABLE_QUICK_EDIT_MODE (which steals clicks for selection) and enable
    // ENABLE_VIRTUAL_TERMINAL_INPUT so Rex/ConPTY delivers SGR 1006 mouse, Kitty keys, and APC replies.
#ifdef __COSMOPOLITAN__
    if (IsWindows()) {
        const int64_t hin = GetStdHandle(kNtStdInputHandle);
        const int64_t hout = GetStdHandle(kNtStdOutputHandle);
        uint32_t in_mode = 0, out_mode = 0;
        nt_console_active_ = GetConsoleMode(hin, &in_mode) && GetConsoleMode(hout, &out_mode);
        if (nt_console_active_) {
            SetConsoleMode(hin, kNtEnableVirtualTerminalInput | kNtEnableMouseInput | kNtEnableWindowInput |
                                    kNtEnableExtendedFlags);
            SetConsoleMode(hout, out_mode | kNtEnableVirtualTerminalProcessing);
        }
    }
#endif
    last_nt_mouse_buttons_ = 0;
    key_text_.reset();
    if (terminal_is_given_back()) (void)restore_terminal_modes();  // a signal has come in between
    return true;
}

void TerminalSession::lend(std::string_view text, bool only_screen) {
    if (!active_) return;
    if (caps_.kitty_graphics) write_all("\x1b_Ga=d,d=A,q=2\x1b\\");
    write_all(std::string(kTermPlainScreen) + "\x1b[2J\x1b[H" + std::string(text) + "\r\n");
    if (!only_screen) (void)restore_terminal_modes();
}

void TerminalSession::take_back() {
    if (!active_ || terminal_is_given_back()) return;
    if (!restore_terminal_modes() || !set_own_modes()) return;
    // The output can break off in the middle of a sequence: if an editor is killed, but also because the system throws
    // away what the terminal hasn't read yet when Ctrl+C is a signal. Some sequences hide all that follows, up to this end.
    write_all("\x1b\\");
    // An editor that was killed has left its own modes on: for the input, for keys, for the mouse, and for the focus.
    write_all("\x1b[>4m\x1b[?1l\x1b>\x1b[?1002l\x1b[?1003l\x1b[?1004l");
    discard_input();
    write_all(kTermOwnScreen);  // after that, some terminals say at once whether they have the focus
}

void TerminalSession::leave() {
    if (!active_) return;
    active_ = false;

    release_terminal();
    g_wake_write_fd.store(-1, std::memory_order_relaxed);
    signal(SIGWINCH, SIG_DFL);
    title_pushed_ = false;
    nt_console_active_ = false;
    key_text_.reset();
    last_nt_mouse_buttons_ = 0;

    for (int i = 0; i < 2; ++i) {
        if (wake_fds_[i] >= 0) {
            close(wake_fds_[i]);
            wake_fds_[i] = -1;
        }
    }
}

void TerminalSession::query_size(int& cols, int& rows) const {
    struct winsize ws{};
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0 && ws.ws_row > 0) {
        cols = ws.ws_col;
        rows = ws.ws_row;
        return;
    }
    cols = 100;
    rows = 30;
}

void TerminalSession::query_cell_pixels(int& cell_w, int& cell_h) const {
    struct winsize ws{};
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 &&
        ws.ws_col > 0 && ws.ws_row > 0 && ws.ws_xpixel > 0 && ws.ws_ypixel > 0) {
        cell_w = static_cast<int>(ws.ws_xpixel / ws.ws_col);
        cell_h = static_cast<int>(ws.ws_ypixel / ws.ws_row);
        return;
    }
    cell_w = 0;
    cell_h = 0;
}

void TerminalSession::probe_capabilities(int timeout_ms) {
    caps_ = TerminalCapabilities{};
    if (!active_) return;
    query_cell_pixels(caps_.cell_px_w, caps_.cell_px_h);

    std::string query;
    if (!in_multiplexer()) {
        // Non-destructive 1x1 Kitty graphics query (id=31)
        query += "\x1b_Gi=31,s=1,v=1,a=q,t=d,f=24;AAAA\x1b\\";
    }
    // OSC 11 background query + optional cell pixel query (for ConPTY/TIOCGWINSZ=0) + DA1 sentinel.
    query += "\x1b]11;?\x1b\\";
    if (caps_.cell_px_w <= 0 || caps_.cell_px_h <= 0) {
        query += "\x1b[16t";
    }
    // Whether the terminal reports its focus and follows the program status. The console of Windows answers itself, too.
    if (!nt_console_active_ && !in_multiplexer()) query += "\x1b[?1004$p\x1b]7501;?\x1b\\";
    query += "\x1b[c";

    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(10, timeout_ms));
    std::string resp;
    resp.reserve(256);

#ifdef __COSMOPOLITAN__
    if (IsWindows() && nt_console_active_) {
        int64_t hin = GetStdHandle(kNtStdInputHandle);
        int64_t hout = GetStdHandle(kNtStdOutputHandle);
        uint32_t written = 0;
        WriteFile(hout, query.data(), static_cast<uint32_t>(query.size()), &written, nullptr);

        while (resp.size() < 2048) {
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) break;
            uint32_t avail = 0;
            if (GetNumberOfConsoleInputEvents(hin, &avail) && avail > 0) {
                struct NtInputRecord recs[64];
                uint32_t got = 0;
                uint32_t want = (avail > 64) ? 64 : avail;
                if (ReadConsoleInput(hin, recs, want, &got)) {
                    for (uint32_t i = 0; i < got; ++i) {
                        if (recs[i].EventType != kNtKeyEvent) continue;
                        const auto& key = recs[i].Event.KeyEvent;
                        key_text_.add(key.bKeyDown, key.wVirtualKeyCode, key.uChar.UnicodeChar, resp);
                    }
                    if (has_da1_reply(resp)) break;
                } else {
                    break;
                }
            } else {
                usleep(1000);
            }
        }
    } else
#endif
    {
        write_all(query);
        while (true) {
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) break;
            int rem_ms = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            if (rem_ms <= 0) break;

            struct pollfd pfd{};
            pfd.fd = STDIN_FILENO;
            pfd.events = POLLIN;
            int rc = poll(&pfd, 1, rem_ms);
            if (rc <= 0) break;
            if (pfd.revents & POLLIN) {
                char buf[512];
                ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
                if (n > 0) {
                    resp.append(buf, static_cast<size_t>(n));
                    if (has_da1_reply(resp)) break;
                } else {
                    break;
                }
            }
        }
    }

    if (!resp.empty()) {
        parse_terminal_probe_response(resp, caps_);
        // Feed raw bytes into InputParser so APC/OSC/DA1 are cleanly discarded while
        // preserving any real user keystrokes typed during the probe window.
        parser_.feed(resp, buffered_events_);
    }
    if (caps_.kitty_graphics) set_terminal_undo(undo_text());
}

void WindowsKeyText::add(bool down, uint16_t virtual_key, uint16_t utf16, std::string& utf8) {
    constexpr uint16_t kAltKey = 0x12;
    if (utf16 == 0 || (!down && virtual_key != kAltKey)) return;
    if (utf16 >= 0xD800 && utf16 <= 0xDBFF) {
        high_ = utf16;
        return;
    }
    uint32_t cp = utf16;
    if (utf16 >= 0xDC00 && utf16 <= 0xDFFF && high_ != 0) {
        cp = 0x10000u + ((static_cast<uint32_t>(high_ - 0xD800u) << 10) | static_cast<uint32_t>(utf16 - 0xDC00u));
    }
    high_ = 0;
    encode_cp_utf8(cp, utf8);
}

void TerminalSession::write_all(std::string_view data) const {
    const char* p = data.data();
    size_t left = data.size();
    while (left > 0 && !terminal_is_given_back()) {
        ssize_t n = write(STDOUT_FILENO, p, left);
        if (n > 0) {
            p += n;
            left -= static_cast<size_t>(n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
}

void TerminalSession::wake() const { wake_terminal(); }

void TerminalSession::discard_input() {
    buffered_events_.clear();
    parser_ = InputParser{};
    pending_escape_since_ms_ = 0;
    key_text_.reset();
#ifdef __COSMOPOLITAN__
    if (IsWindows()) {
        (void)FlushConsoleInputBuffer(GetStdHandle(kNtStdInputHandle));
        return;
    }
#endif
    (void)tcflush(STDIN_FILENO, TCIFLUSH);
}

bool TerminalSession::poll_events(int timeout_ms, std::vector<InputEvent>& out) {
    if (!active_) return false;
    if (!buffered_events_.empty()) {
        for (auto& ev : buffered_events_) out.push_back(std::move(ev));
        buffered_events_.clear();
        return true;
    }
    auto steady_ms = []() -> int64_t {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now().time_since_epoch())
            .count();
    };
    constexpr int64_t kEscFlushMs = 25;

    int eff_timeout = timeout_ms;
    if (parser_.has_pending_escape()) {
        int64_t now_ms = steady_ms();
        if (pending_escape_since_ms_ == 0) pending_escape_since_ms_ = now_ms;
        int64_t rem_esc = kEscFlushMs - (now_ms - pending_escape_since_ms_);
        eff_timeout = static_cast<int>(std::clamp<int64_t>(rem_esc, 0, std::max(0, timeout_ms)));
    } else {
        pending_escape_since_ms_ = 0;
    }

    auto maybe_flush_escape = [&](bool got_stdin, bool& woken_flag) {
        if (!parser_.has_pending_escape()) {
            pending_escape_since_ms_ = 0;
            return;
        }
        int64_t now_ms = steady_ms();
        if (pending_escape_since_ms_ == 0) {
            pending_escape_since_ms_ = now_ms;
            return;
        }
        if (!got_stdin && (now_ms - pending_escape_since_ms_) >= kEscFlushMs) {
            parser_.flush_pending_escape(out);
            pending_escape_since_ms_ = 0;
            woken_flag = true;
        }
    };

#ifdef __COSMOPOLITAN__
    if (IsWindows() && nt_console_active_) {
        int64_t hin = GetStdHandle(kNtStdInputHandle);
        const int64_t handles[] = {hin, g_wake_event.load(std::memory_order_relaxed)};
        auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(std::max(0, eff_timeout));
        bool woken = false;
        std::string raw_utf8;

        while (true) {
            bool got_stdin = false;
            uint32_t avail = 0;
            if (!GetNumberOfConsoleInputEvents(hin, &avail)) {
                end_without_terminal();
                return true;
            }
            if (avail > 0) {
                struct NtInputRecord recs[64];
                uint32_t got = 0;
                uint32_t want = (avail > 64) ? 64 : avail;
                if (ReadConsoleInput(hin, recs, want, &got)) {
                    for (uint32_t i = 0; i < got; ++i) {
                        const auto& rec = recs[i];
                        if (rec.EventType == kNtKeyEvent) {
                            const auto& key = rec.Event.KeyEvent;
                            key_text_.add(key.bKeyDown, key.wVirtualKeyCode, key.uChar.UnicodeChar, raw_utf8);
                        } else if (rec.EventType == kNtWindowBufferSizeEvent) {
                            InputEvent rev;
                            rev.kind = InputEvent::Kind::Resize;
                            query_size(rev.cols, rev.rows);
                            out.push_back(rev);
                            woken = true;
                        } else if (rec.EventType == kNtMouseEvent) {
                            const auto& me = rec.Event.MouseEvent;
                            if (me.dwEventFlags & kNtMouseWheeled) {
                                int16_t delta = static_cast<int16_t>((me.dwButtonState >> 16) & 0xFFFF);
                                if (delta != 0) {
                                    InputEvent mev;
                                    mev.kind = InputEvent::Kind::Mouse;
                                    mev.mouse_x = std::max(0, static_cast<int>(me.dwMousePosition.X));
                                    mev.mouse_y = std::max(0, static_cast<int>(me.dwMousePosition.Y));
                                    mev.mouse_kind = (delta > 0) ? MouseKind::WheelUp : MouseKind::WheelDown;
                                    out.push_back(mev);
                                    woken = true;
                                }
                            } else if ((me.dwEventFlags & kNtMouseMoved) == 0) {
                                uint32_t pressed = me.dwButtonState & ~last_nt_mouse_buttons_;
                                uint32_t released = last_nt_mouse_buttons_ & ~me.dwButtonState;
                                last_nt_mouse_buttons_ = me.dwButtonState;
                                auto emit_btn = [&](uint32_t mask, int btn, MouseKind mk) {
                                    if (mask) {
                                        InputEvent mev;
                                        mev.kind = InputEvent::Kind::Mouse;
                                        mev.mouse_x = std::max(0, static_cast<int>(me.dwMousePosition.X));
                                        mev.mouse_y = std::max(0, static_cast<int>(me.dwMousePosition.Y));
                                        mev.mouse_button = btn;
                                        mev.mouse_kind = mk;
                                        if (me.dwControlKeyState & kNtShiftPressed) mev.mods |= kModShift;
                                        if (me.dwControlKeyState & (kNtLeftAltPressed | kNtRightAltPressed))
                                            mev.mods |= kModAlt;
                                        if (me.dwControlKeyState & (kNtLeftCtrlPressed | kNtRightCtrlPressed))
                                            mev.mods |= kModCtrl;
                                        out.push_back(mev);
                                        woken = true;
                                    }
                                };
                                emit_btn(pressed & kNtFromLeft1stButtonPressed, 0, MouseKind::Press);
                                emit_btn(released & kNtFromLeft1stButtonPressed, 0, MouseKind::Release);
                            }
                        }
                    }
                    if (!raw_utf8.empty()) {
                        parser_.feed(raw_utf8, out);
                        raw_utf8.clear();
                        got_stdin = true;
                        woken = true;
                        if (parser_.has_pending_escape()) {
                            if (pending_escape_since_ms_ == 0) pending_escape_since_ms_ = steady_ms();
                        } else {
                            pending_escape_since_ms_ = 0;
                        }
                    }
                }
            }

            maybe_flush_escape(got_stdin, woken);
            if (woken) return true;
            const auto left = std::chrono::ceil<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
            if (left.count() <= 0) break;
            const uint32_t ended_by = WaitForMultipleObjects(2, handles, false, static_cast<uint32_t>(left.count()));
            // A signal doesn't end this wait. Its handler runs with the next call that looks for signals, such as this one.
            sigset_t none;
            sigemptyset(&none);
            (void)sigprocmask(SIG_BLOCK, &none, nullptr);
            if (ended_by == 1) return true;  // wake_terminal()
            if (ended_by == UINT32_MAX) usleep(4000);  // it can't wait for these, so it looks again soon
        }

        maybe_flush_escape(false, woken);
        return woken;
    }
#endif

    struct pollfd fds[2]{};
    nfds_t nfds = 1;
    fds[0].fd = STDIN_FILENO;
    fds[0].events = POLLIN;
    if (wake_fds_[0] >= 0) {
        fds[1].fd = wake_fds_[0];
        fds[1].events = POLLIN;
        nfds = 2;
    }

    int rc = poll(fds, nfds, eff_timeout);
    bool woken = false;
    bool got_stdin = false;

    if (g_sigwinch_flag.exchange(false, std::memory_order_relaxed)) {
        InputEvent rev;
        rev.kind = InputEvent::Kind::Resize;
        query_size(rev.cols, rev.rows);
        out.push_back(rev);
        woken = true;
    }

    if (rc > 0) {
        if (nfds == 2 && (fds[1].revents & POLLIN)) {
            char drain[64];
            while (read(wake_fds_[0], drain, sizeof(drain)) > 0) {}
            woken = true;
        }
        const short gone = POLLHUP | POLLERR | POLLNVAL;
        if (fds[0].revents & (POLLIN | gone)) {
            char buf[512];
            ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
            if (n < 0 ? errno != EINTR && errno != EAGAIN : n == 0 && (fds[0].revents & gone)) {
                end_without_terminal();
                return true;
            }
            if (n > 0) {
                parser_.feed(std::string_view(buf, static_cast<size_t>(n)), out);
                got_stdin = true;
                woken = true;
                if (parser_.has_pending_escape()) {
                    if (pending_escape_since_ms_ == 0) pending_escape_since_ms_ = steady_ms();
                } else {
                    pending_escape_since_ms_ = 0;
                }
            }
        }
    }

    maybe_flush_escape(got_stdin, woken);
    return woken;
}

namespace {

bool clip_is_windows_host() {
#ifdef __COSMOPOLITAN__
    return IsWindows();
#elif defined(_WIN32)
    return true;
#else
    return false;
#endif
}

bool clip_is_macos_host() {
#ifdef __COSMOPOLITAN__
    return IsXnu();
#elif defined(__APPLE__)
    return true;
#else
    return false;
#endif
}

std::string clip_temp_path(const char* ext) {
    std::string dir = "/tmp";
    for (const char* var : {"TMPDIR", "TEMP", "TMP"}) {
        if (const char* v = std::getenv(var); v && *v) {
            dir = normalize_slashes(v);
            while (dir.size() > 1 && dir.back() == '/') dir.pop_back();
            break;
        }
    }
    unsigned char raw[6]{};
    if (getrandom(raw, sizeof(raw), 0) != static_cast<ssize_t>(sizeof(raw))) {
        auto t = std::chrono::steady_clock::now().time_since_epoch().count();
        std::memcpy(raw, &t, sizeof(raw));
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string suffix;
    suffix.reserve(12);
    for (unsigned char b : raw) {
        suffix.push_back(kHex[b >> 4]);
        suffix.push_back(kHex[b & 0x0F]);
    }
    return dir + "/proteus_clip_" + suffix + ext;
}

std::string clip_to_win_path(std::string_view p) {
    std::string out(p);
    if (out.size() >= 3 && out[0] == '/' &&
        std::isalpha(static_cast<unsigned char>(out[1])) && out[2] == '/') {
        out = std::string(1, static_cast<char>(std::toupper(static_cast<unsigned char>(out[1])))) +
              ":" + out.substr(2);
    }
    for (char& c : out) {
        if (c == '/') c = '\\';
    }
    return out;
}

bool clip_read_file_capped(const std::string& path, std::string& out, size_t cap_bytes) {
    struct stat st {};
    if (stat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) return false;
    if (static_cast<size_t>(st.st_size) > cap_bytes) return false;
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return false;
    out.assign(static_cast<size_t>(st.st_size), '\0');
    size_t got = std::fread(out.data(), 1, out.size(), f);
    std::fclose(f);
    out.resize(got);
    return !out.empty();
}

// Runs a short-lived clipboard helper binary with bounded wait.
// Returns child exit code (>= 0), or -1 if spawn failed / timed out / signalled.
int clip_run_helper(const std::vector<std::string>& args,
                    int timeout_ms,
                    std::string* stdout_out = nullptr,
                    size_t stdout_cap = 20u * 1024u * 1024u) {
    if (args.empty()) return -1;

    int pipefd[2] = {-1, -1};
    if (stdout_out) {
        if (!open_pipe(pipefd)) return -1;
        int fl = fcntl(pipefd[0], F_GETFL, 0);
        if (fl >= 0) (void)fcntl(pipefd[0], F_SETFL, fl | O_NONBLOCK);
    }
    ProgramStart start;
    start.argv = args;
    start.out = pipefd[1];
    auto started = start_program(start);
    if (stdout_out) close(pipefd[1]);
    if (!started.ok()) {
        if (stdout_out) close(pipefd[0]);
        return -1;
    }
    const pid_t pid = started.value->pid();

    auto deadline = std::chrono::steady_clock::now() +
                    std::chrono::milliseconds(std::max(100, timeout_ms));
    int status = 0;
    bool exited = false;
    char buf[8192];

    while (true) {
        if (stdout_out && pipefd[0] >= 0) {
            struct pollfd pfd {};
            pfd.fd = pipefd[0];
            pfd.events = POLLIN;
            (void)poll(&pfd, 1, 20);
            while (true) {
                ssize_t n = read(pipefd[0], buf, sizeof(buf));
                if (n > 0) {
                    size_t add = std::min(static_cast<size_t>(n),
                                          stdout_cap > stdout_out->size()
                                              ? (stdout_cap - stdout_out->size())
                                              : 0u);
                    if (add > 0) stdout_out->append(buf, add);
                } else {
                    break;
                }
            }
        }
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            exited = true;
            break;
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            started.value->kill_all();
            waitpid(pid, &status, 0);
            break;
        }
        if (!stdout_out) usleep(15000);
    }

    if (stdout_out && pipefd[0] >= 0) {
        while (true) {
            ssize_t n = read(pipefd[0], buf, sizeof(buf));
            if (n > 0) {
                size_t add = std::min(static_cast<size_t>(n),
                                      stdout_cap > stdout_out->size()
                                          ? (stdout_cap - stdout_out->size())
                                          : 0u);
                if (add > 0) stdout_out->append(buf, add);
            } else {
                break;
            }
        }
        close(pipefd[0]);
    }

    if (!exited) return -1;
    return decode_wait_status(status);
}

}  // namespace

ClipboardReadResult read_os_clipboard(int timeout_ms) {
    ClipboardReadResult res;
    constexpr size_t kCap = 20u * 1024u * 1024u;

    if (clip_is_windows_host()) {
        std::string tmp_posix = clip_temp_path(".bin");
        std::string tmp_win = clip_to_win_path(tmp_posix);
        // Single-threaded apartment (.NET Clipboard API requires -STA).
        // Exit codes: 0 = image written, 3 = empty, 4 = UTF-8 text written, 5 = error.
        std::string ps =
            "$ErrorActionPreference='Stop';"
            "$p='" + tmp_win + "';"
            "try {"
            " Add-Type -AssemblyName System.Windows.Forms;"
            " Add-Type -AssemblyName System.Drawing;"
            " if ([System.Windows.Forms.Clipboard]::ContainsData('PNG')) {"
            "  $ms=[System.Windows.Forms.Clipboard]::GetData('PNG');"
            "  if ($ms -is [System.IO.MemoryStream]) {"
            "   [System.IO.File]::WriteAllBytes($p,$ms.ToArray()); exit 0"
            "  }"
            " }"
            " if ([System.Windows.Forms.Clipboard]::ContainsImage()) {"
            "  $img=[System.Windows.Forms.Clipboard]::GetImage();"
            "  if ($img -ne $null) {"
            "   $img.Save($p,[System.Drawing.Imaging.ImageFormat]::Png); exit 0"
            "  }"
            " }"
            " if ([System.Windows.Forms.Clipboard]::ContainsFileDropList()) {"
            "  $fl=[System.Windows.Forms.Clipboard]::GetFileDropList();"
            "  foreach ($f in $fl) {"
            "   if ($f -match '\\.(png|jpe?g|webp|gif)$' -and (Test-Path -LiteralPath $f)) {"
            "    [System.IO.File]::Copy($f,$p,$true);"
            "    [Console]::Out.Write([System.IO.Path]::GetFileName($f)); exit 0"
            "   }"
            "  }"
            " }"
            " if ([System.Windows.Forms.Clipboard]::ContainsText()) {"
            "  $t=[System.Windows.Forms.Clipboard]::GetText();"
            "  if ($t.Length -gt 0) {"
            "   [System.IO.File]::WriteAllText($p,$t,(New-Object System.Text.UTF8Encoding $false)); exit 4"
            "  }"
            " }"
            " exit 3"
            "} catch { exit 5 }";

        std::string out_label;
        int code = clip_run_helper(
            {"powershell.exe", "-NoProfile", "-NonInteractive", "-STA", "-Command", ps},
            timeout_ms, &out_label, 4096);
        std::string bytes;
        bool has_file = clip_read_file_capped(tmp_posix, bytes, kCap);
        std::remove(tmp_posix.c_str());

        if (code == 0 && has_file) {
            res.kind = ClipboardKind::Image;
            res.data = std::move(bytes);
            res.label = trim(out_label);
            return res;
        }
        if (code == 4 && has_file) {
            res.kind = ClipboardKind::Text;
            res.data = std::move(bytes);
            return res;
        }
        if (code == 3) {
            res.kind = ClipboardKind::Empty;
            return res;
        }
        res.kind = ClipboardKind::Error;
        res.error = "Unable to read Windows clipboard (use /image <path> or drag-and-drop)";
        return res;
    }

    if (clip_is_macos_host()) {
        std::string tmp_png = clip_temp_path(".png");
        // 1. Fast path: pngpaste (if installed)
        if (clip_run_helper({"pngpaste", tmp_png}, timeout_ms) == 0 &&
            clip_read_file_capped(tmp_png, res.data, kCap)) {
            std::remove(tmp_png.c_str());
            res.kind = ClipboardKind::Image;
            return res;
        }
        std::remove(tmp_png.c_str());

        // 2. Built-in osascript (PNGf / JPEG / TIFF->sips / Finder image file)
        std::string tmp_raw = clip_temp_path(".img");
        std::string osa =
            "try\n"
            "  set d to the clipboard as «class PNGf»\n"
            "  set f to open for access POSIX file \"" + tmp_png + "\" with write permission\n"
            "  write d to f\n"
            "  close access f\n"
            "  return \"PNG\"\n"
            "on error\n"
            "  try\n"
            "    set d to the clipboard as JPEG picture\n"
            "    set f to open for access POSIX file \"" + tmp_raw + "\" with write permission\n"
            "    write d to f\n"
            "    close access f\n"
            "    return \"RAW\"\n"
            "  on error\n"
            "    try\n"
            "      set d to the clipboard as TIFF picture\n"
            "      set f to open for access POSIX file \"" + tmp_raw + "\" with write permission\n"
            "      write d to f\n"
            "      close access f\n"
            "      return \"TIFF\"\n"
            "    on error\n"
            "      try\n"
            "        return \"FILE:\" & (POSIX path of (the clipboard as «class furl»))\n"
            "      on error\n"
            "        return \"NONE\"\n"
            "      end try\n"
            "    end try\n"
            "  end try\n"
            "end try";
        std::string tag;
        int orc = clip_run_helper({"osascript", "-e", osa}, timeout_ms, &tag, 4096);
        tag = trim(tag);
        if (orc == 0 && tag == "PNG" && clip_read_file_capped(tmp_png, res.data, kCap)) {
            std::remove(tmp_png.c_str());
            std::remove(tmp_raw.c_str());
            res.kind = ClipboardKind::Image;
            return res;
        }
        if (orc == 0 && tag == "RAW" && clip_read_file_capped(tmp_raw, res.data, kCap)) {
            std::remove(tmp_png.c_str());
            std::remove(tmp_raw.c_str());
            res.kind = ClipboardKind::Image;
            return res;
        }
        if (orc == 0 && tag == "TIFF") {
            if (clip_run_helper({"sips", "-s", "format", "png", tmp_raw, "--out", tmp_png},
                                timeout_ms) == 0 &&
                clip_read_file_capped(tmp_png, res.data, kCap)) {
                std::remove(tmp_png.c_str());
                std::remove(tmp_raw.c_str());
                res.kind = ClipboardKind::Image;
                return res;
            }
        }
        std::remove(tmp_png.c_str());
        std::remove(tmp_raw.c_str());
        if (orc == 0 && tag.starts_with("FILE:")) {
            std::string fp = trim(tag.substr(5));
            std::string lo = to_lower(fp);
            if ((lo.ends_with(".png") || lo.ends_with(".jpg") || lo.ends_with(".jpeg") ||
                 lo.ends_with(".webp") || lo.ends_with(".gif")) &&
                clip_read_file_capped(fp, res.data, kCap)) {
                res.kind = ClipboardKind::Image;
                size_t sl = fp.find_last_of('/');
                res.label = (sl == std::string::npos) ? fp : fp.substr(sl + 1);
                return res;
            }
        }

        // 3. Fallback to plain text via pbpaste
        std::string txt;
        if (clip_run_helper({"pbpaste"}, timeout_ms, &txt, 1024u * 1024u) == 0 && !txt.empty()) {
            res.kind = ClipboardKind::Text;
            res.data = std::move(txt);
            return res;
        }
        res.kind = ClipboardKind::Empty;
        return res;
    }

    // Linux / BSD: Wayland (wl-paste) or X11 (xclip)
    const char* wayland = std::getenv("WAYLAND_DISPLAY");
    const char* display = std::getenv("DISPLAY");
    if (wayland && *wayland) {
        for (const char* mime : {"image/png", "image/jpeg", "image/webp", "image/gif"}) {
            std::string bytes;
            if (clip_run_helper({"wl-paste", "--no-newline", "--type", mime},
                                timeout_ms, &bytes, kCap) == 0 &&
                !bytes.empty()) {
                res.kind = ClipboardKind::Image;
                res.data = std::move(bytes);
                return res;
            }
        }
        std::string txt;
        if (clip_run_helper({"wl-paste", "--no-newline"}, timeout_ms, &txt, 1024u * 1024u) == 0 &&
            !txt.empty()) {
            res.kind = ClipboardKind::Text;
            res.data = std::move(txt);
            return res;
        }
        res.kind = ClipboardKind::Empty;
        return res;
    }
    if (display && *display) {
        for (const char* mime : {"image/png", "image/jpeg", "image/webp", "image/gif"}) {
            std::string bytes;
            if (clip_run_helper({"xclip", "-selection", "clipboard", "-t", mime, "-o"},
                                timeout_ms, &bytes, kCap) == 0 &&
                !bytes.empty()) {
                res.kind = ClipboardKind::Image;
                res.data = std::move(bytes);
                return res;
            }
        }
        std::string txt;
        if (clip_run_helper({"xclip", "-selection", "clipboard", "-o"},
                            timeout_ms, &txt, 1024u * 1024u) == 0 &&
            !txt.empty()) {
            res.kind = ClipboardKind::Text;
            res.data = std::move(txt);
            return res;
        }
        res.kind = ClipboardKind::Empty;
        return res;
    }

    res.kind = ClipboardKind::Error;
    res.error = "No desktop clipboard available (use /image <path> or drag-and-drop)";
    return res;
}

}  // namespace proteus::tui
