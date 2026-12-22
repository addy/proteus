#pragma once

#include "tui/terminal.hpp"

#include <string>
#include <string_view>
#include <vector>

namespace proteus::tui {

struct StyledSpan {
    std::string text;
    CellStyle style;
};

struct StyledLine {
    std::vector<StyledSpan> spans;
    bool has_line_bg = false;
    Rgb line_bg{};
    bool is_code = false;  // belongs to a code block, or is the line above or below it
};

// Multi-line state for incremental state-machine syntax highlighting.
struct SyntaxState {
    bool in_block_comment = false;
    bool in_triple_quote = false;
    char triple_quote_char = 0;
};

// Custom zero-dependency state-machine syntax highlighter (extensible interface).
class SyntaxHighlighter {
public:
    static std::string normalize_lang(std::string_view raw_lang);

    static StyledLine highlight_line(std::string_view lang,
                                     std::string_view line,
                                     SyntaxState& state,
                                     const Theme& theme,
                                     Rgb code_bg);
};

// Wraps a StyledLine to `width` terminal columns at grapheme/word boundaries.
std::vector<StyledLine> wrap_styled_line(const StyledLine& line,
                                         int width,
                                         const StyledSpan* cont_prefix = nullptr);

// Renders incremental/streaming Markdown (headings, lists, blockquotes, inline styles,
// fenced syntax-highlighted code blocks, and fenced diffs) wrapped to `width` columns.
// `code_width` is for code blocks, if they have more room.
std::vector<StyledLine> render_markdown(std::string_view markdown,
                                        int width,
                                        const Theme& theme,
                                        Rgb base_bg,
                                        int code_width = 0);

// The code in each code block, as the model wrote it.
std::vector<std::string> code_blocks(std::string_view markdown);

// Renders a unified diff (e.g., from edit/write tool diff_preview) with red/green highlights.
std::vector<StyledLine> render_unified_diff(std::string_view diff_text,
                                            int width,
                                            const Theme& theme);

// Renders plain text wrapped to `width` with uniform styling.
std::vector<StyledLine> render_plain_wrapped(std::string_view text,
                                             int width,
                                             const CellStyle& style,
                                             bool fill_bg = false,
                                             Rgb bg = {});

// Paints a StyledLine into a CellBuffer row (filling full width if line.has_line_bg).
int draw_styled_line(CellBuffer& buf,
                     int x,
                     int y,
                     int width,
                     const StyledLine& line,
                     Rgb fallback_bg);

}  // namespace proteus::tui
