#include "tui/markdown.hpp"

#include <algorithm>
#include <cctype>
#include <cstddef>

namespace proteus::tui {

namespace {

bool is_ident_start(char c) {
    unsigned char u = static_cast<unsigned char>(c);
    return std::isalpha(u) || u == '_' || u == '$';
}

bool is_ident_char(char c) {
    unsigned char u = static_cast<unsigned char>(c);
    return std::isalnum(u) || u == '_' || u == '$';
}

std::string to_lower_ascii(std::string_view s) {
    std::string out(s.size(), '\0');
    for (size_t i = 0; i < s.size(); ++i) {
        out[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(s[i])));
    }
    return out;
}

bool contains_sorted(const std::string_view* arr, size_t n, std::string_view word) {
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int cmp = arr[mid].compare(word);
        if (cmp == 0) return true;
        if (cmp < 0) lo = mid + 1;
        else hi = mid;
    }
    return false;
}

bool contains_sorted_icase(const std::string_view* arr, size_t n, std::string_view word) {
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        std::string_view a = arr[mid];
        size_t min_len = a.size() < word.size() ? a.size() : word.size();
        int cmp = 0;
        for (size_t i = 0; i < min_len; ++i) {
            unsigned char ca = static_cast<unsigned char>(a[i]);
            unsigned char cb = static_cast<unsigned char>(std::tolower(static_cast<unsigned char>(word[i])));
            if (ca != cb) {
                cmp = ca < cb ? -1 : 1;
                break;
            }
        }
        if (cmp == 0 && a.size() != word.size()) cmp = a.size() < word.size() ? -1 : 1;
        if (cmp == 0) return true;
        if (cmp < 0) lo = mid + 1;
        else hi = mid;
    }
    return false;
}

template <size_t N>
bool in_table(const std::string_view (&arr)[N], std::string_view word) {
    return contains_sorted(arr, N, word);
}

bool is_keyword(std::string_view lang, std::string_view word) {
    if (lang == "cpp") {
        static constexpr std::string_view k[] = {
            "auto", "break", "case", "catch", "class", "const", "constexpr", "continue",
            "default", "delete", "do", "else", "enum", "explicit", "extern", "false",
            "for", "friend", "if", "inline", "mutable", "namespace", "new", "noexcept",
            "nullptr", "operator", "override", "private", "protected", "public", "return",
            "sizeof", "static", "struct", "switch", "template", "this", "throw", "true",
            "try", "typedef", "typename", "union", "using", "virtual", "volatile", "while",
        };
        return in_table(k, word);
    }
    if (lang == "ts") {
        static constexpr std::string_view k[] = {
            "as", "async", "await", "break", "case", "catch", "class", "const", "continue",
            "default", "delete", "do", "else", "enum", "export", "extends", "false",
            "finally", "for", "from", "function", "if", "implements", "import", "in",
            "instanceof", "interface", "let", "new", "null", "of", "private", "protected",
            "public", "readonly", "return", "static", "super", "switch", "this", "throw",
            "true", "try", "type", "typeof", "undefined", "var", "void", "while", "yield",
        };
        return in_table(k, word);
    }
    if (lang == "py") {
        static constexpr std::string_view k[] = {
            "False", "None", "True", "and", "as", "assert", "async", "await", "break",
            "class", "continue", "def", "del", "elif", "else", "except", "finally", "for",
            "from", "global", "if", "import", "in", "is", "lambda", "nonlocal", "not",
            "or", "pass", "raise", "return", "try", "while", "with", "yield",
        };
        return in_table(k, word);
    }
    if (lang == "sh") {
        static constexpr std::string_view k[] = {
            "case", "do", "done", "elif", "else", "esac", "export", "fi", "for", "function",
            "if", "in", "local", "return", "set", "then", "unset", "until", "while",
        };
        return in_table(k, word);
    }
    if (lang == "sql") {
        static constexpr std::string_view k[] = {
            "and", "as", "by", "create", "delete", "desc", "distinct", "drop", "from",
            "group", "having", "in", "index", "inner", "insert", "into", "is", "join",
            "left", "limit", "not", "null", "on", "or", "order", "primary", "select",
            "set", "table", "unique", "update", "values", "where",
        };
        return contains_sorted_icase(k, sizeof(k) / sizeof(k[0]), word);
    }
    if (lang == "rs") {
        static constexpr std::string_view k[] = {
            "Self", "as", "async", "await", "break", "const", "continue", "crate", "else",
            "enum", "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop",
            "match", "mod", "move", "mut", "pub", "ref", "return", "self", "static",
            "struct", "super", "trait", "true", "type", "unsafe", "use", "where", "while",
        };
        return in_table(k, word);
    }
    if (lang == "go") {
        static constexpr std::string_view k[] = {
            "break", "case", "chan", "const", "continue", "default", "defer", "else",
            "fallthrough", "false", "for", "func", "go", "goto", "if", "import", "interface",
            "map", "nil", "package", "range", "return", "select", "struct", "switch", "true",
            "type", "var",
        };
        return in_table(k, word);
    }
    if (lang == "json") {
        return word == "true" || word == "false" || word == "null";
    }
    return false;
}

bool is_builtin_type(std::string_view lang, std::string_view word) {
    if (lang == "cpp") {
        static constexpr std::string_view t[] = {
            "bool", "char", "double", "float", "int", "int16_t", "int32_t", "int64_t",
            "int8_t", "long", "short", "size_t", "ssize_t", "std", "string", "string_view",
            "uint16_t", "uint32_t", "uint64_t", "uint8_t", "unsigned", "vector", "void",
        };
        return in_table(t, word);
    }
    if (lang == "ts") {
        static constexpr std::string_view t[] = {
            "Array", "Map", "Promise", "Record", "Set", "any", "boolean", "never",
            "number", "object", "string", "symbol", "unknown",
        };
        return in_table(t, word);
    }
    if (lang == "rs") {
        static constexpr std::string_view t[] = {
            "Option", "Result", "String", "Vec", "bool", "char", "f32", "f64", "i16",
            "i32", "i64", "i8", "isize", "str", "u16", "u32", "u64", "u8", "usize",
        };
        return in_table(t, word);
    }
    if (lang == "go") {
        static constexpr std::string_view t[] = {
            "any", "bool", "byte", "error", "float32", "float64", "int", "int32", "int64",
            "rune", "string", "uint", "uint32", "uint64",
        };
        return in_table(t, word);
    }
    return false;
}

void push_span(StyledLine& out, std::string_view text, const CellStyle& st) {
    if (text.empty()) return;
    if (!out.spans.empty() && out.spans.back().style == st) {
        out.spans.back().text.append(text.data(), text.size());
    } else {
        out.spans.push_back(StyledSpan{std::string(text), st});
    }
}

// A part of a line: text in one style, or a run of "*" or "_".
struct MdPiece {
    std::string_view text;
    CellStyle style;
    char marker = '\0';  // of a run
    size_t run = 0;      // its length at first. The part that has found its counterpart is taken off `text`
    bool opens = false, closes = false;
    bool in_word = false;  // a letter or a digit follows
};

// Where a run of asterisks or underscores can begin or end something. This is stricter than CommonMark, because models
// also write pointers, products and file patterns without backticks: "int *a", "2*x*y", "src/*.cpp".
void md_set_sides(MdPiece& piece, std::string_view text, size_t at) {
    const auto look = [&](size_t i) { return i < text.size() ? text[i] : ' '; };
    const auto is_space = [](char c) { return c == ' ' || c == '\t'; };
    const auto is_word = [](char c) { return std::isalnum(static_cast<unsigned char>(c)) != 0; };
    const auto is_one_of = [](char c, std::string_view list) { return list.find(c) != std::string_view::npos; };
    const char before = at > 0 ? text[at - 1] : ' ';
    const char after = look(at + piece.run), next = look(at + piece.run + 1);
    const bool in_path = after == '/' || (after == '.' && is_word(next));

    piece.in_word = is_word(after);
    piece.opens = !is_space(after) && !is_word(before) && !is_one_of(before, "\\.)]}") && !is_one_of(after, ")]},;") &&
                  !(before == '/' && !is_word(after)) && !(in_path && (piece.run == 1 || !is_word(next)));
    const bool after_word = is_word(before) || static_cast<unsigned char>(before) >= 0x80;
    piece.closes = !is_space(before) && !is_one_of(before, "([{") && !(before == ',' && !is_space(after)) &&
                   (after_word ? !(piece.marker == '_' && piece.in_word) : !piece.in_word && !in_path);
}

// Finds the runs that belong together, and makes what is between them bold or italic.
void md_match_runs(std::vector<MdPiece>& pieces) {
    for (size_t last = 0; last < pieces.size(); ++last) {
        MdPiece& closer = pieces[last];
        if (!closer.closes) continue;
        bool has_space = false;
        for (size_t first = last; first-- > 0 && last - first < 500 && !closer.text.empty();) {
            MdPiece& opener = pieces[first];
            has_space = has_space || opener.text.find(' ') != std::string_view::npos;
            if (!opener.opens || opener.marker != closer.marker) continue;
            // CommonMark's rule for "**a*b**", where the one in the middle belongs to neither of the others
            if ((opener.run + closer.run) % 3 == 0 && opener.run % 3 != 0) continue;
            if (closer.in_word && has_space) break;  // "*p and a*b"
            const size_t count = std::min({opener.text.size(), closer.text.size(), size_t{2}});
            if (closer.marker == '_') {
                const std::string_view name = pieces[first + 1].text;
                const bool is_name = first + 2 == last && std::all_of(name.begin(), name.end(), is_ident_char);
                if (count < 2 || is_name) {  // "__init__"
                    opener.opens = false;
                    break;
                }
            }
            for (size_t i = first + 1; i < last; ++i) {
                pieces[i].style.attrs |= count == 2 ? kAttrBold : kAttrItalic;
                pieces[i].opens = pieces[i].closes = false;
            }
            opener.text.remove_suffix(count);
            closer.text.remove_prefix(count);
            if (opener.text.empty()) {
                opener.opens = false;
            } else {
                ++first;  // there may be more to close, as in "***a***"
            }
        }
    }
}

// Whether a backslash only says that the character after it means nothing, as in "snake\_case". In a path like
// C:\temp\*.log it belongs to the text.
bool md_is_escape(std::string_view text, size_t at) {
    if (at + 1 >= text.size() || std::string_view("*_`").find(text[at + 1]) == std::string_view::npos) return false;
    const size_t start = text.find_last_of(" \t(\"'", at) + 1;
    const std::string_view word = text.substr(start, at - start);
    if (word == "." || word == ".." || (word.size() > 1 && word[1] == ':')) return false;
    for (size_t i = 0; i + 1 < word.size(); ++i) {
        if (word[i] == '\\' && std::isalnum(static_cast<unsigned char>(word[i + 1]))) return false;
    }
    return true;
}

size_t md_run_length(std::string_view text, size_t at) {
    return std::min(text.find_first_not_of(text[at], at), text.size()) - at;
}

// The next run of exactly this many backticks
size_t md_find_backticks(std::string_view text, size_t from, size_t count) {
    for (size_t at = text.find('`', from); at != std::string_view::npos;) {
        const size_t length = md_run_length(text, at);
        if (length == count) return at;
        at = text.find('`', at + length);
    }
    return std::string_view::npos;
}

void parse_inline_markdown(std::string_view text,
                           const CellStyle& base,
                           const Theme& theme,
                           StyledLine& out) {
    std::vector<MdPiece> pieces;
    size_t plain = 0;  // where the text begins that isn't in `pieces` yet
    const auto add = [&](std::string_view part, const CellStyle& style) {
        if (!part.empty()) pieces.push_back({part, style});
    };
    const auto add_plain = [&](size_t end, size_t next) {
        add(text.substr(plain, end - plain), base);
        plain = next;
    };

    for (size_t i = 0; i < text.size();) {
        const char c = text[i];
        if (c == '\\' && md_is_escape(text, i)) {
            add_plain(i, i + 1);
            i += 2;
            continue;
        }

        // Inline code: `...`, or with more backticks if there are some in it
        if (c == '`') {
            const size_t count = md_run_length(text, i);
            const size_t end = md_find_backticks(text, i + count, count);
            if (end == std::string_view::npos) {
                i += count;
                continue;
            }
            std::string_view code = text.substr(i + count, end - i - count);
            if (code.size() > 2 && code.front() == ' ' && code.back() == ' ') code = code.substr(1, code.size() - 2);
            const CellStyle style = make_style(theme.accent, theme.code_bg, base.attrs);
            const std::string_view pad = theme.code_bg.is_default() ? "" : " ";
            add_plain(i, end + count);
            add(pad, style);
            add(code, style);
            add(pad, style);
            i = end + count;
            continue;
        }

        // Bold: **...** and __...__, italic: *...*
        if (c == '*' || c == '_') {
            const size_t count = md_run_length(text, i);
            if (c == '*' || count > 1) {
                add_plain(i, i + count);
                MdPiece piece{text.substr(i, count), base, c, count};
                md_set_sides(piece, text, i);
                pieces.push_back(piece);
            }
            i += count;
            continue;
        }

        // Link: [label](url)
        if (c == '[') {
            const size_t close_br = text.find(']', i + 1);
            const size_t close_par = close_br != std::string_view::npos && text.substr(close_br + 1).starts_with('(')
                                         ? text.find(')', close_br + 2)
                                         : std::string_view::npos;
            if (close_par != std::string_view::npos) {
                const std::string_view label = text.substr(i + 1, close_br - i - 1);
                const std::string_view url = text.substr(close_br + 2, close_par - close_br - 2);
                CellStyle ls = base;
                ls.fg = theme.accent;
                ls.has_fg = true;
                ls.attrs |= kAttrUnderline;
                add_plain(i, close_par + 1);
                add(label, ls);
                if (!url.empty() && url != label) {
                    CellStyle us = base;
                    us.fg = theme.muted;
                    us.has_fg = true;
                    add(" (", us);
                    add(url, us);
                    add(")", us);
                }
                i = close_par + 1;
                continue;
            }
        }
        ++i;
    }
    add_plain(text.size(), text.size());

    md_match_runs(pieces);
    for (const MdPiece& piece : pieces) push_span(out, piece.text, piece.style);
}

bool is_horizontal_rule(std::string_view trimmed) {
    if (trimmed.size() < 3) return false;
    char ch = trimmed[0];
    if (ch != '-' && ch != '*' && ch != '_') return false;
    int count = 0;
    for (char c : trimmed) {
        if (c == ch) ++count;
        else if (c != ' ') return false;
    }
    return count >= 3;
}

std::string_view ltrim_sv(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
    return s;
}

std::string_view rtrim_sv(std::string_view s) {
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) s.remove_suffix(1);
    return s;
}

// Takes the first line off `rest`, without its line end.
std::string_view md_take_line(std::string_view& rest) {
    const size_t end = std::min(rest.find('\n'), rest.size());
    std::string_view line = rest.substr(0, end);
    rest.remove_prefix(std::min(end + 1, rest.size()));
    if (line.ends_with('\r')) line.remove_suffix(1);
    return line;
}

// Finds out which lines are code. A code block begins with a line of at least three backticks or tildes. It ends with one
// that has at least as many, and nothing else.
class MdFences {
public:
    enum class Line { Text, Begin, Code, End };

    // Takes the indentation of the code block off a line of code.
    Line read(std::string_view& line) {
        const size_t start = std::min(line.find_first_not_of(" \t"), line.size());
        const std::string_view rest = line.substr(start);
        const char mark = rest.empty() ? '\0' : rest[0];
        const size_t length = std::min(rest.find_first_not_of(mark), rest.size());
        const std::string_view after = rtrim_sv(ltrim_sv(rest.substr(length)));
        if (mark_ != '\0') {
            if (mark == mark_ && length >= length_ && after.empty() && start <= indent_.size() + 3) {
                mark_ = '\0';
                return Line::End;
            }
            size_t same = 0;
            while (same < std::min(start, indent_.size()) && line[same] == indent_[same]) ++same;
            line.remove_prefix(same);
            return Line::Code;
        }
        const bool begins = (mark == '`' && after.find('`') == std::string_view::npos) || mark == '~';
        if (!begins || length < 3) return Line::Text;
        mark_ = mark;
        length_ = length;
        indent_ = line.substr(0, start);
        info_ = after;
        return Line::Begin;
    }

    std::string_view info() const { return info_; }  // what follows the backticks, for example "ts"

private:
    char mark_ = '\0';  // of the code block that we are in
    size_t length_ = 0;
    std::string_view indent_, info_;
};

enum class MdAlign { Left, Center, Right };

// The cells of a row in a table. "\|" and a "|" in code belong to their cell. What is too much stays in the last one.
std::vector<std::string> md_table_cells(std::string_view row, size_t most) {
    row = rtrim_sv(ltrim_sv(row));
    if (row.starts_with('|')) row.remove_prefix(1);
    if (row.ends_with('|') && !row.ends_with("\\|")) row.remove_suffix(1);
    std::vector<std::string> cells(1);
    size_t code_end = 0;
    for (size_t i = 0; i < row.size(); ++i) {
        if (row[i] == '`' && i >= code_end) {
            const size_t count = md_run_length(row, i), end = md_find_backticks(row, i + count, count);
            code_end = (end == std::string_view::npos ? i : end) + count;
        }
        if (row[i] == '\\' && i + 1 < row.size() && row[i + 1] == '|') {
            cells.back() += row[++i];
        } else if (row[i] == '|' && i >= code_end && cells.size() < most) {
            cells.emplace_back();
        } else {
            cells.back() += row[i] == '\t' ? ' ' : row[i];
        }
    }
    for (std::string& cell : cells) cell = std::string(rtrim_sv(ltrim_sv(cell)));
    return cells;
}

// How the columns are aligned, if this is the line below the header of a table, such as "|---|:-:|".
std::vector<MdAlign> md_table_columns(std::string_view line) {
    if (line.find('-') == std::string_view::npos || line.find_first_not_of("|:- \t") != std::string_view::npos) return {};
    std::vector<MdAlign> columns;
    for (std::string_view cell : md_table_cells(line, std::string::npos)) {
        const bool left = cell.starts_with(':'), right = cell.size() > 1 && cell.ends_with(':');
        cell = cell.substr(left, cell.size() - left - right);
        if (cell.empty() || cell.find_first_not_of('-') != std::string_view::npos) return {};
        columns.push_back(!right ? MdAlign::Left : left ? MdAlign::Center : MdAlign::Right);
    }
    return columns;
}

int md_width(const StyledLine& line) {
    int width = 0;
    for (const StyledSpan& span : line.spans) width += display_width(span.text);
    return width;
}

// The first row is the header. Every row has at most as many cells as there are columns.
void md_add_table(const std::vector<std::vector<std::string>>& rows, const std::vector<MdAlign>& columns, int width,
                  const Theme& theme, Rgb bg, std::vector<StyledLine>& out) {
    const size_t count = columns.size();
    const CellStyle plain = make_style(theme.fg, bg), border = make_style(theme.border, bg);
    const auto add_line = [&](StyledLine line) {
        line.has_line_bg = true;
        line.line_bg = bg;
        out.push_back(std::move(line));
    };

    std::vector<StyledLine> cells(rows.size() * count);
    std::vector<int> widths(count, 1);
    for (size_t i = 0; i < cells.size(); ++i) {
        const std::vector<std::string>& row = rows[i / count];
        if (i % count >= row.size()) continue;
        parse_inline_markdown(row[i % count], make_style(theme.fg, bg, i < count ? kAttrBold : kAttrNone), theme, cells[i]);
        widths[i % count] = std::max(widths[i % count], md_width(cells[i]));
    }

    // If there isn't enough room, narrow columns still get what they need, and the wide ones share the rest.
    std::vector<size_t> narrow_first(count);
    for (size_t c = 0; c < count; ++c) narrow_first[c] = c;
    std::stable_sort(narrow_first.begin(), narrow_first.end(), [&](size_t a, size_t b) { return widths[a] < widths[b]; });
    int room = width - 3 * (static_cast<int>(count) - 1);
    bool fits = true;
    for (size_t i = 0; i < count; ++i) {
        int& column = widths[narrow_first[i]];
        const int share = room / static_cast<int>(count - i);
        fits = fits && (column <= share || share >= 8);
        column = std::max(1, std::min(column, share));
        room -= column;
    }

    if (!fits) {  // then each row is a list: "Name: a.cpp", "Size: 12"
        const StyledSpan indent{"  ", plain};
        const bool only_header = rows.size() == 1;
        for (size_t i = only_header ? 0 : count; i < cells.size(); ++i) {
            if (i > count && i % count == 0) add_line({});
            if (cells[i].spans.empty()) continue;
            StyledLine line = cells[i % count];
            if (!only_header) {
                push_span(line, line.spans.empty() ? "" : ": ", plain);
                for (const StyledSpan& span : cells[i].spans) push_span(line, span.text, span.style);
            }
            for (StyledLine& part : wrap_styled_line(line, width, &indent)) add_line(std::move(part));
        }
        return;
    }

    for (size_t r = 0; r < rows.size(); ++r) {
        std::vector<std::vector<StyledLine>> parts;
        size_t height = 1;
        for (size_t c = 0; c < count; ++c) {
            parts.push_back(wrap_styled_line(cells[r * count + c], widths[c]));
            height = std::max(height, parts.back().size());
        }
        for (size_t k = 0; k < height; ++k) {
            StyledLine line;
            int missing = 0;  // spaces that are only written if something follows
            for (size_t c = 0; c < count; ++c) {
                if (c > 0) {
                    push_span(line, std::string(static_cast<size_t>(missing), ' ') + " │", border);
                    missing = 1;
                }
                if (k >= parts[c].size() || parts[c][k].spans.empty()) {
                    missing += widths[c];
                    continue;
                }
                const int free = std::max(0, widths[c] - md_width(parts[c][k]));
                const int left = columns[c] == MdAlign::Left ? 0 : columns[c] == MdAlign::Right ? free : free / 2;
                push_span(line, std::string(static_cast<size_t>(missing + left), ' '), plain);
                for (const StyledSpan& span : parts[c][k].spans) push_span(line, span.text, span.style);
                missing = free - left;
            }
            add_line(std::move(line));
        }
        if (r > 0) continue;
        std::string rule;
        for (size_t c = 0; c < count; ++c) {
            if (c > 0) rule += "─┼─";
            for (int i = 0; i < widths[c]; ++i) rule += "─";
        }
        StyledLine line;
        push_span(line, rule, border);
        add_line(std::move(line));
    }
}

}  // namespace

std::string SyntaxHighlighter::normalize_lang(std::string_view raw_lang) {
    std::string l = to_lower_ascii(rtrim_sv(ltrim_sv(raw_lang)));
    if (l == "c++" || l == "cc" || l == "cxx" || l == "hpp" || l == "h" || l == "c") return "cpp";
    if (l == "typescript" || l == "tsx" || l == "js" || l == "jsx" || l == "javascript" || l == "mjs") return "ts";
    if (l == "python" || l == "py3") return "py";
    if (l == "bash" || l == "zsh" || l == "shell" || l == "powershell" || l == "ps1") return "sh";
    if (l == "jsonc" || l == "jsonl") return "json";
    if (l == "rust") return "rs";
    if (l == "golang") return "go";
    if (l == "patch") return "diff";
    return l;
}

StyledLine SyntaxHighlighter::highlight_line(std::string_view raw_lang,
                                             std::string_view line,
                                             SyntaxState& state,
                                             const Theme& theme,
                                             Rgb code_bg) {
    std::string lang = normalize_lang(raw_lang);
    StyledLine out;
    out.has_line_bg = true;
    out.line_bg = code_bg;

    // Unified diff highlighting
    if (lang == "diff") {
        if (line.starts_with("+++") || line.starts_with("---")) {
            push_span(out, line, make_style(theme.muted, code_bg, kAttrBold));
            return out;
        }
        if (line.starts_with("@@")) {
            push_span(out, line, make_style(theme.accent, code_bg, kAttrBold));
            return out;
        }
        if (line.starts_with("+")) {
            out.line_bg = theme.diff_add_bg;
            push_span(out, line, make_style(theme.success, theme.diff_add_bg));
            return out;
        }
        if (line.starts_with("-")) {
            out.line_bg = theme.diff_del_bg;
            push_span(out, line, make_style(theme.error, theme.diff_del_bg));
            return out;
        }
        push_span(out, line, make_style(theme.muted, code_bg));
        return out;
    }

    CellStyle st_plain = make_style(theme.fg, code_bg);
    CellStyle st_kw = make_style(theme.syn_keyword, code_bg, kAttrBold);
    CellStyle st_str = make_style(theme.syn_string, code_bg);
    CellStyle st_com = make_style(theme.syn_comment, code_bg, kAttrItalic);
    CellStyle st_num = make_style(theme.syn_number, code_bg);
    CellStyle st_type = make_style(theme.syn_type, code_bg);
    CellStyle st_func = make_style(theme.syn_func, code_bg);
    CellStyle st_key = make_style(theme.accent, code_bg);

    bool c_comments = (lang == "cpp" || lang == "ts" || lang == "rs" || lang == "go" || lang == "json");
    bool hash_comments = (lang == "py" || lang == "sh");
    bool sql_comments = (lang == "sql");

    size_t i = 0;
    while (i < line.size()) {
        // Continuing multi-line block comment /* ... */
        if (state.in_block_comment) {
            size_t end = line.find("*/", i);
            if (end == std::string_view::npos) {
                push_span(out, line.substr(i), st_com);
                return out;
            }
            push_span(out, line.substr(i, end + 2 - i), st_com);
            state.in_block_comment = false;
            i = end + 2;
            continue;
        }

        // Continuing Python triple-quoted string
        if (state.in_triple_quote) {
            std::string marker(3, state.triple_quote_char);
            size_t end = line.find(marker, i);
            if (end == std::string_view::npos) {
                push_span(out, line.substr(i), st_str);
                return out;
            }
            push_span(out, line.substr(i, end + 3 - i), st_str);
            state.in_triple_quote = false;
            i = end + 3;
            continue;
        }

        // C-style // line comment
        if (c_comments && i + 1 < line.size() && line[i] == '/' && line[i + 1] == '/') {
            push_span(out, line.substr(i), st_com);
            return out;
        }
        // C-style /* block comment
        if (c_comments && i + 1 < line.size() && line[i] == '/' && line[i + 1] == '*') {
            size_t end = line.find("*/", i + 2);
            if (end == std::string_view::npos) {
                push_span(out, line.substr(i), st_com);
                state.in_block_comment = true;
                return out;
            }
            push_span(out, line.substr(i, end + 2 - i), st_com);
            i = end + 2;
            continue;
        }
        // Hash # comment (Python/Shell)
        if (hash_comments && line[i] == '#') {
            push_span(out, line.substr(i), st_com);
            return out;
        }
        // SQL -- comment
        if (sql_comments && i + 1 < line.size() && line[i] == '-' && line[i + 1] == '-') {
            push_span(out, line.substr(i), st_com);
            return out;
        }
        // C/C++ preprocessor directive (#include, #define, ...)
        if (lang == "cpp" && line[i] == '#') {
            size_t j = i + 1;
            while (j < line.size() && is_ident_char(line[j])) ++j;
            push_span(out, line.substr(i, j - i), st_kw);
            i = j;
            continue;
        }

        // Python triple-quoted strings
        if (lang == "py" && i + 2 < line.size() &&
            ((line[i] == '"' && line[i + 1] == '"' && line[i + 2] == '"') ||
             (line[i] == '\'' && line[i + 1] == '\'' && line[i + 2] == '\''))) {
            char q = line[i];
            std::string marker(3, q);
            size_t end = line.find(marker, i + 3);
            if (end == std::string_view::npos) {
                push_span(out, line.substr(i), st_str);
                state.in_triple_quote = true;
                state.triple_quote_char = q;
                return out;
            }
            push_span(out, line.substr(i, end + 3 - i), st_str);
            i = end + 3;
            continue;
        }

        // Quoted strings
        if (line[i] == '"' || line[i] == '\'' || (lang == "ts" && line[i] == '`')) {
            char q = line[i];
            size_t j = i + 1;
            while (j < line.size()) {
                if (line[j] == '\\' && j + 1 < line.size()) {
                    j += 2;
                    continue;
                }
                if (line[j] == q) {
                    ++j;
                    break;
                }
                ++j;
            }
            // In JSON, highlight object keys differently from string values
            bool is_json_key = false;
            if (lang == "json" && q == '"') {
                size_t k = j;
                while (k < line.size() && (line[k] == ' ' || line[k] == '\t')) ++k;
                if (k < line.size() && line[k] == ':') is_json_key = true;
            }
            push_span(out, line.substr(i, j - i), is_json_key ? st_key : st_str);
            i = j;
            continue;
        }

        // Numbers
        if (std::isdigit(static_cast<unsigned char>(line[i])) &&
            (i == 0 || !is_ident_char(line[i - 1]))) {
            size_t j = i + 1;
            while (j < line.size() &&
                   (std::isalnum(static_cast<unsigned char>(line[j])) || line[j] == '.' || line[j] == '_')) {
                ++j;
            }
            push_span(out, line.substr(i, j - i), st_num);
            i = j;
            continue;
        }

        // Identifiers / keywords / types / function calls
        if (is_ident_start(line[i])) {
            size_t j = i + 1;
            while (j < line.size() && is_ident_char(line[j])) ++j;
            std::string_view word = line.substr(i, j - i);
            if (is_keyword(lang, word)) {
                push_span(out, word, st_kw);
            } else if (is_builtin_type(lang, word)) {
                push_span(out, word, st_type);
            } else if (j < line.size() && line[j] == '(') {
                push_span(out, word, st_func);
            } else {
                push_span(out, word, st_plain);
            }
            i = j;
            continue;
        }

        // Punctuation / whitespace
        size_t j = i + 1;
        while (j < line.size()) {
            char c = line[j];
            if (is_ident_start(c) || std::isdigit(static_cast<unsigned char>(c)) ||
                c == '"' || c == '\'' || c == '`' || c == '/' || c == '#' || c == '-') {
                break;
            }
            ++j;
        }
        push_span(out, line.substr(i, j - i), st_plain);
        i = j;
    }

    return out;
}

// ---------------------------------------------------------------------------
// Grapheme-aware wrapping
// ---------------------------------------------------------------------------

std::vector<StyledLine> wrap_styled_line(const StyledLine& line,
                                         int width,
                                         const StyledSpan* cont_prefix) {
    if (width <= 0) return {};
    if (line.spans.empty()) {
        StyledLine empty;
        empty.has_line_bg = line.has_line_bg;
        empty.line_bg = line.line_bg;
        return {empty};
    }

    // Flatten spans into grapheme atoms so wrapping never breaks UTF-8 or styles.
    struct Atom {
        std::string_view bytes;
        CellStyle style;
        uint8_t width = 1;
        bool is_space = false;
    };
    std::vector<Atom> atoms;
    for (const auto& sp : line.spans) {
        auto gs = split_graphemes(sp.text);
        for (const auto& g : gs) {
            if (g.bytes == "\t") {
                atoms.push_back(Atom{" ", sp.style, 1, true});
                atoms.push_back(Atom{" ", sp.style, 1, true});
                continue;
            }
            if (g.width == 0) continue;
            bool spc = (g.bytes == " ");
            atoms.push_back(Atom{g.bytes, sp.style, g.width, spc});
        }
    }

    if (atoms.empty()) {
        StyledLine empty;
        empty.has_line_bg = line.has_line_bg;
        empty.line_bg = line.line_bg;
        return {empty};
    }

    std::vector<StyledLine> out;
    int prefix_w = cont_prefix ? display_width(cont_prefix->text) : 0;
    if (prefix_w >= width) prefix_w = 0;

    size_t idx = 0;
    bool first_row = true;
    while (idx < atoms.size()) {
        StyledLine row;
        row.has_line_bg = line.has_line_bg;
        row.line_bg = line.line_bg;

        int col = 0;
        if (!first_row && cont_prefix && prefix_w > 0) {
            row.spans.push_back(*cont_prefix);
            col = prefix_w;
        }
        int avail = std::max(1, width - col);

        // Scan how many atoms fit in `avail` columns, remembering last space break
        size_t end = idx;
        size_t last_space = std::string::npos;
        int used = 0;
        while (end < atoms.size()) {
            if (used + atoms[end].width > avail) break;
            if (atoms[end].is_space) last_space = end;
            used += atoms[end].width;
            ++end;
        }

        if (end == idx) {
            // Single wide grapheme wider than avail: force progress
            end = idx + 1;
        } else if (end < atoms.size() && last_space != std::string::npos && last_space > idx) {
            // Word-wrap cleanly at the last space
            end = last_space + 1;
        }

        // Trim trailing space on wrapped rows
        size_t emit_end = end;
        if (end < atoms.size()) {
            while (emit_end > idx && atoms[emit_end - 1].is_space) --emit_end;
        }

        for (size_t k = idx; k < emit_end; ++k) {
            push_span(row, atoms[k].bytes, atoms[k].style);
        }
        out.push_back(std::move(row));
        idx = end;
        first_row = false;
    }

    return out;
}

// ---------------------------------------------------------------------------
// Incremental Markdown & Unified Diff Renderers
// ---------------------------------------------------------------------------

std::vector<StyledLine> render_markdown(std::string_view markdown,
                                        int width,
                                        const Theme& theme,
                                        Rgb base_bg,
                                        int code_width) {
    if (width < 4) width = 4;
    if (code_width < width) code_width = width;
    std::vector<StyledLine> result;

    MdFences fences;
    std::string_view code_lang;
    SyntaxState syn_state{};

    // A line above and one below the code. It has nothing at its sides, because that would be copied with it.
    const auto add_code_border = [&](std::string_view label) {
        StyledLine line;
        line.has_line_bg = line.is_code = true;
        line.line_bg = theme.code_bg;
        const CellStyle style = make_style(theme.border, theme.code_bg);
        int drawn = 0;
        if (!label.empty()) {
            const std::string text = truncate_display(label, code_width - 8);
            push_span(line, "── ", style);
            push_span(line, text, make_style(theme.accent, theme.code_bg, kAttrBold));
            push_span(line, " ", style);
            drawn = 4 + display_width(text);
        }
        std::string bar;
        for (; drawn < code_width; ++drawn) bar += "─";
        push_span(line, bar, style);
        result.push_back(std::move(line));
    };

    size_t pos = 0;
    while (pos <= markdown.size()) {
        size_t nl = markdown.find('\n', pos);
        std::string_view raw_line =
            (nl == std::string_view::npos) ? markdown.substr(pos) : markdown.substr(pos, nl - pos);
        if (!raw_line.empty() && raw_line.back() == '\r') raw_line.remove_suffix(1);

        const MdFences::Line kind = fences.read(raw_line);
        std::string_view trimmed = ltrim_sv(raw_line);

        if (kind == MdFences::Line::Text && nl != std::string_view::npos && trimmed.find('|') != std::string_view::npos) {
            std::string_view rest = markdown.substr(nl + 1);
            const std::vector<MdAlign> columns = md_table_columns(md_take_line(rest));
            std::vector<std::vector<std::string>> rows;
            if (!columns.empty()) rows.push_back(md_table_cells(raw_line, std::string::npos));
            if (!rows.empty() && rows[0].size() == columns.size()) {
                for (std::string_view next = rest; !next.empty(); rest = next) {
                    const std::string_view row = md_take_line(next);
                    if (row.find('|') == std::string_view::npos) break;
                    rows.push_back(md_table_cells(row, columns.size()));
                }
                md_add_table(rows, columns, width, theme, base_bg, result);
                if (rest.empty() && !markdown.ends_with('\n')) break;
                pos = markdown.size() - rest.size();
                continue;
            }
        }

        if (kind == MdFences::Line::Begin) {
            const std::string_view info = fences.info();
            code_lang = info.substr(0, info.find_first_of(" \t"));
            syn_state = SyntaxState{};
            add_code_border(info.empty() ? "code" : info);
        } else if (kind == MdFences::Line::End) {
            add_code_border("");
        } else if (kind == MdFences::Line::Code) {
            StyledLine code_line =
                SyntaxHighlighter::highlight_line(code_lang, raw_line, syn_state, theme, theme.code_bg);
            code_line.has_line_bg = true;
            for (auto& w : wrap_styled_line(code_line, code_width)) {
                w.is_code = true;
                result.push_back(std::move(w));
            }
        } else if (trimmed.empty()) {
            StyledLine blank;
            blank.has_line_bg = true;
            blank.line_bg = base_bg;
            result.push_back(std::move(blank));
        } else if (is_horizontal_rule(rtrim_sv(trimmed))) {
            StyledLine hr;
            hr.has_line_bg = true;
            hr.line_bg = base_bg;
            std::string bar;
            for (int k = 0; k < width; ++k) bar += "─";
            push_span(hr, bar, make_style(theme.border, base_bg));
            result.push_back(std::move(hr));
        } else if (trimmed[0] == '#') {
            int level = 0;
            while (level < static_cast<int>(trimmed.size()) && trimmed[static_cast<size_t>(level)] == '#') {
                ++level;
            }
            if (level <= 6 && static_cast<size_t>(level) < trimmed.size() &&
                trimmed[static_cast<size_t>(level)] == ' ') {
                std::string_view heading = ltrim_sv(trimmed.substr(static_cast<size_t>(level) + 1));
                StyledLine hl;
                hl.has_line_bg = true;
                hl.line_bg = base_bg;
                Rgb col = (level <= 2) ? theme.accent : theme.fg;
                uint8_t attrs = kAttrBold | (level == 1 ? kAttrUnderline : kAttrNone);
                if (level == 1) push_span(hl, "▌ ", make_style(theme.accent, base_bg, kAttrBold));
                parse_inline_markdown(heading, make_style(col, base_bg, attrs), theme, hl);
                auto wrapped = wrap_styled_line(hl, width);
                for (auto& w : wrapped) result.push_back(std::move(w));
            } else {
                StyledLine pl;
                pl.has_line_bg = true;
                pl.line_bg = base_bg;
                parse_inline_markdown(raw_line, make_style(theme.fg, base_bg), theme, pl);
                auto wrapped = wrap_styled_line(pl, width);
                for (auto& w : wrapped) result.push_back(std::move(w));
            }
        } else if (trimmed.starts_with("> ") || trimmed == ">") {
            std::string_view body = trimmed.size() >= 2 ? trimmed.substr(2) : "";
            StyledLine bq;
            bq.has_line_bg = true;
            bq.line_bg = base_bg;
            push_span(bq, "▎ ", make_style(theme.accent, base_bg));
            parse_inline_markdown(body, make_style(theme.muted, base_bg, kAttrItalic), theme, bq);
            StyledSpan cont{"▎ ", make_style(theme.accent, base_bg)};
            auto wrapped = wrap_styled_line(bq, width, &cont);
            for (auto& w : wrapped) result.push_back(std::move(w));
        } else {
            // Check unordered list (- , * , + ) or ordered list (1. )
            size_t indent = 0;
            while (indent < raw_line.size() && raw_line[indent] == ' ') ++indent;
            std::string_view rest = raw_line.substr(indent);
            bool is_ul = rest.size() >= 2 &&
                         (rest[0] == '-' || rest[0] == '*' || rest[0] == '+') &&
                         rest[1] == ' ';
            size_t ol_digits = 0;
            while (ol_digits < rest.size() && std::isdigit(static_cast<unsigned char>(rest[ol_digits]))) {
                ++ol_digits;
            }
            bool is_ol = ol_digits > 0 && ol_digits + 1 < rest.size() &&
                         rest[ol_digits] == '.' && rest[ol_digits + 1] == ' ';

            if (is_ul || is_ol) {
                StyledLine li;
                li.has_line_bg = true;
                li.line_bg = base_bg;
                std::string pad(std::min<size_t>(indent, 8), ' ');
                std::string bullet = is_ul ? "• " : (std::string(rest.substr(0, ol_digits + 1)) + " ");
                std::string_view content = is_ul ? rest.substr(2) : rest.substr(ol_digits + 2);
                push_span(li, pad, make_style(theme.fg, base_bg));
                push_span(li, bullet, make_style(theme.accent, base_bg, kAttrBold));
                parse_inline_markdown(content, make_style(theme.fg, base_bg), theme, li);

                std::string cont_pad(pad.size() + static_cast<size_t>(display_width(bullet)), ' ');
                StyledSpan cont{cont_pad, make_style(theme.fg, base_bg)};
                auto wrapped = wrap_styled_line(li, width, &cont);
                for (auto& w : wrapped) result.push_back(std::move(w));
            } else {
                StyledLine pl;
                pl.has_line_bg = true;
                pl.line_bg = base_bg;
                parse_inline_markdown(raw_line, make_style(theme.fg, base_bg), theme, pl);
                auto wrapped = wrap_styled_line(pl, width);
                for (auto& w : wrapped) result.push_back(std::move(w));
            }
        }

        if (nl == std::string_view::npos) break;
        pos = nl + 1;
    }

    return result;
}

std::vector<std::string> code_blocks(std::string_view markdown) {
    std::vector<std::string> blocks;
    MdFences fences;
    bool first_line = false;
    while (!markdown.empty()) {
        std::string_view line = md_take_line(markdown);
        const MdFences::Line kind = fences.read(line);
        if (kind == MdFences::Line::Begin) {
            blocks.emplace_back();
        } else if (kind == MdFences::Line::Code) {
            if (!first_line) blocks.back() += '\n';
            blocks.back() += line;
        }
        first_line = kind == MdFences::Line::Begin;
    }
    return blocks;
}

std::vector<StyledLine> render_unified_diff(std::string_view diff_text,
                                            int width,
                                            const Theme& theme) {
    if (width < 4) width = 4;
    std::vector<StyledLine> out;
    SyntaxState st{};
    size_t pos = 0;
    while (pos <= diff_text.size()) {
        size_t nl = diff_text.find('\n', pos);
        std::string_view line =
            (nl == std::string_view::npos) ? diff_text.substr(pos) : diff_text.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        StyledLine hl = SyntaxHighlighter::highlight_line("diff", line, st, theme, theme.code_bg);
        auto wrapped = wrap_styled_line(hl, width);
        for (auto& w : wrapped) out.push_back(std::move(w));
        if (nl == std::string_view::npos) break;
        pos = nl + 1;
    }
    return out;
}

std::vector<StyledLine> render_plain_wrapped(std::string_view text,
                                             int width,
                                             const CellStyle& style,
                                             bool fill_bg,
                                             Rgb bg) {
    if (width < 1) width = 1;
    std::vector<StyledLine> out;
    size_t pos = 0;
    while (pos <= text.size()) {
        size_t nl = text.find('\n', pos);
        std::string_view line =
            (nl == std::string_view::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        StyledLine sl;
        sl.has_line_bg = fill_bg;
        sl.line_bg = bg;
        if (!line.empty()) sl.spans.push_back(StyledSpan{std::string(line), style});
        auto wrapped = wrap_styled_line(sl, width);
        for (auto& w : wrapped) out.push_back(std::move(w));
        if (nl == std::string_view::npos) break;
        pos = nl + 1;
    }
    return out;
}

int draw_styled_line(CellBuffer& buf,
                     int x,
                     int y,
                     int width,
                     const StyledLine& line,
                     Rgb fallback_bg) {
    if (y < 0 || y >= buf.rows() || width <= 0) return 0;
    Rgb bg = line.has_line_bg ? line.line_bg : fallback_bg;
    if (line.has_line_bg) {
        CellStyle fill;
        fill.has_bg = true;
        fill.bg = bg;
        buf.fill_rect(Rect{x, y, width, 1}, fill);
    }

    int col = 0;
    for (const auto& sp : line.spans) {
        if (col >= width) break;
        CellStyle st = sp.style;
        if (!st.has_bg) {
            st.has_bg = true;
            st.bg = bg;
        }
        col += buf.put_text(x + col, y, width - col, sp.text, st);
    }
    return col;
}

}  // namespace proteus::tui
