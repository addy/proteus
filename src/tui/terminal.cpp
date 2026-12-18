#include "tui/terminal.hpp"

extern "C" {
#include "grapheme.h"
#include "yyjson.h"
}

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>
#include <wchar.h>

namespace proteus::tui {

namespace {

std::atomic<bool> g_sigwinch_flag{false};
std::atomic<int> g_wake_write_fd{-1};

void sigwinch_handler(int) {
    g_sigwinch_flag.store(true, std::memory_order_relaxed);
    int fd = g_wake_write_fd.load(std::memory_order_relaxed);
    if (fd >= 0) {
        char b = 'W';
        ssize_t r = write(fd, &b, 1);
        (void)r;
    }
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

std::vector<GraphemeSlice> split_graphemes(std::string_view utf8) {
    std::vector<GraphemeSlice> out;
    size_t pos = 0;
    while (pos < utf8.size()) {
        size_t step = grapheme_next_character_break_utf8(utf8.data() + pos, utf8.size() - pos);
        if (step == 0) step = 1;
        if (pos + step > utf8.size()) step = utf8.size() - pos;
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
        size_t step = grapheme_next_character_break_utf8(utf8.data() + pos, utf8.size() - pos);
        if (step == 0) step = 1;
        if (pos + step > utf8.size()) step = utf8.size() - pos;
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
        for (int x = 0; x < cols; ++x) {
            const Cell& c = frame.at(x, y);
            if (c.continuation) continue;

            if (!full && c == prev_.at(x, y)) continue;
            any_cell_change = true;

            if (cur_y != y || cur_x != x) {
                body += "\x1b[";
                append_uint(body, y + 1);
                body.push_back(';');
                append_uint(body, x + 1);
                body.push_back('H');
                cur_x = x;
                cur_y = y;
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
                    int b = 0, mx = 1, my = 1;
                    if (std::sscanf(params.c_str() + 1, "%d;%d;%d", &b, &mx, &my) == 3) {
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
        if (b0 == '\r' || b0 == '\n') {
            buf_.erase(0, 1);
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
// TerminalSession (RAII alternate-screen driver)
// ---------------------------------------------------------------------------

TerminalSession::~TerminalSession() {
    leave();
}

void TerminalSession::set_title(std::string_view title) const {
    std::string seq = "\x1b]0;";
    for (char c : title) {
        if (static_cast<unsigned char>(c) >= 0x20 && c != 0x7F) seq.push_back(c);
    }
    seq.push_back('\x07');
    write_all(seq);
}

Status TerminalSession::enter(std::string_view title) {
    if (active_) return Status::Ok();
    if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)) {
        return Status::Err("TUI requires an interactive TTY on stdin and stdout");
    }

    auto* orig = new termios{};
    if (tcgetattr(STDIN_FILENO, orig) != 0) {
        delete orig;
        return Status::Err("tcgetattr failed");
    }
    saved_termios_ = orig;

    termios raw = *orig;
    raw.c_iflag &= ~static_cast<tcflag_t>(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON);
    raw.c_oflag &= ~static_cast<tcflag_t>(OPOST);
    raw.c_lflag &= ~static_cast<tcflag_t>(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    raw.c_cflag &= ~static_cast<tcflag_t>(CSIZE | PARENB);
    raw.c_cflag |= CS8;
    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 0;

    if (tcsetattr(STDIN_FILENO, TCSANOW, &raw) != 0) {
        delete orig;
        saved_termios_ = nullptr;
        return Status::Err("tcsetattr(raw) failed");
    }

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

    // Push title, enter alt screen, hide cursor, enable bracketed paste, SGR 1006 mouse, Kitty keyboard mode.
    write_all("\x1b[22;0t\x1b[?1049h\x1b[?25l\x1b[?2004h\x1b[?1000h\x1b[?1006h\x1b[>1u");
    if (!title.empty()) {
        set_title(title);
    }
    active_ = true;
    return Status::Ok();
}

void TerminalSession::leave() {
    if (!active_) return;
    active_ = false;

    g_wake_write_fd.store(-1, std::memory_order_relaxed);
    signal(SIGWINCH, SIG_DFL);

    // Pop Kitty keyboard mode, disable mouse, disable bracketed paste, reset SGR, show cursor,
    // exit alt screen, and restore previous terminal title.
    write_all("\x1b[<u\x1b[?1006l\x1b[?1000l\x1b[?2004l\x1b[0m\x1b[?25h\x1b[?1049l\x1b]0;\x07\x1b[23;0t");

    if (saved_termios_) {
        auto* orig = static_cast<termios*>(saved_termios_);
        (void)tcsetattr(STDIN_FILENO, TCSANOW, orig);
        delete orig;
        saved_termios_ = nullptr;
    }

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

void TerminalSession::write_all(std::string_view data) const {
    const char* p = data.data();
    size_t left = data.size();
    while (left > 0) {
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

void TerminalSession::wake() const {
    if (wake_fds_[1] >= 0) {
        char b = 'U';
        ssize_t r = write(wake_fds_[1], &b, 1);
        (void)r;
    }
}

bool TerminalSession::poll_events(int timeout_ms, std::vector<InputEvent>& out) {
    if (!active_) return false;
    int eff_timeout = parser_.has_pending_escape() ? std::min(timeout_ms, 25) : timeout_ms;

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
        if (fds[0].revents & POLLIN) {
            char buf[512];
            ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
            if (n > 0) {
                parser_.feed(std::string_view(buf, static_cast<size_t>(n)), out);
                woken = true;
            }
        }
    } else if (rc == 0 && parser_.has_pending_escape()) {
        parser_.flush_pending_escape(out);
        woken = true;
    }

    return woken;
}

}  // namespace proteus::tui
