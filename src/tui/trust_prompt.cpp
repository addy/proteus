#include "tui/trust_prompt.hpp"

#include "core/program.hpp"
#include "tui/terminal_guard.hpp"

#include <algorithm>
#include <chrono>
#include <cstdlib>

namespace proteus::tui {

namespace {

// How long the keyboard has to be quiet before a key counts.
constexpr int64_t kTrustPromptPauseMs = 500;

struct TrustPromptOption {
    ProjectAnswer answer;
    const char* label;
    const char* hint;
};
constexpr TrustPromptOption kTrustPromptOptions[] = {
    {ProjectAnswer::Trust, "Trust it", "Use the folder until one of its files changes"},
    {ProjectAnswer::Continue, "Continue without it", "Only its skills load"},
    {ProjectAnswer::Quit, "Quit", ""},
};
constexpr int kTrustPromptOptionCount = 3;

// Breaks text into lines of at most width cells, at spaces where that works. Nothing is cut off.
std::vector<std::string> trust_prompt_wrap(const std::string& text, int width) {
    std::vector<std::string> out;
    std::string line;
    int used = 0;
    size_t space = std::string::npos;  // where the line can break
    for (const auto& g : split_graphemes(text)) {
        while (used > 0 && used + g.width > width) {
            std::string rest;
            if (space != std::string::npos) {
                rest = line.substr(space + 1);
                line.resize(space);
            }
            out.push_back(std::move(line));
            line = std::move(rest);
            used = display_width(line);
            space = std::string::npos;
        }
        if (g.bytes == " " && used > 0) space = line.size();
        line.append(g.bytes);
        used += g.width;
    }
    out.push_back(std::move(line));
    return out;
}

}  // namespace

TrustPrompt::TrustPrompt(ProjectQuestion question, Theme theme, int64_t opened_ms)
    : question_(std::move(question)), theme_(std::move(theme)), last_input_ms_(opened_ms) {}

void TrustPrompt::layout(int width) {
    if (width == layout_width_) return;
    layout_width_ = width;
    lines_.clear();
    const CellStyle plain = make_style(theme_.fg, theme_.bg);
    const CellStyle strong = make_style(theme_.accent, theme_.bg, kAttrBold);
    const CellStyle alert = make_style(theme_.warning, theme_.bg);
    auto add = [&](const std::string& text, int indent, const CellStyle& style) {
        if (width < 24) indent = 0;  // no room to spare
        const int hang = indent > 0 ? indent + 2 : 0;  // for the further lines of the same text
        for (auto& l : trust_prompt_wrap(text, std::max(1, width - hang))) {
            lines_.push_back({std::move(l), indent, style});
            indent = hang;
        }
    };

    add("Trust this project's .proteus folder?", 0, make_style(theme_.fg, theme_.bg, kAttrBold));
    add(question_.path, 0, plain);
    add("", 0, plain);
    add(question_.reason, 0, plain);
    for (const auto& change : question_.changes) add(change, 2, alert);
    add("", 0, plain);
    if (question_.effects.empty()) {
        add("Right now its files don't change anything.", 0, plain);
    } else {
        add("If you trust it, it does what is listed here. What it runs can read your files and "
            "environment variables, including keys.", 0, plain);
    }
    std::string group;
    for (const auto& e : question_.effects) {
        if (e.group != group) {
            group = e.group;
            add("", 0, plain);
            add(group, 0, strong);
        }
        add((e.is_new ? "(new) " : "") + e.text, 2, e.is_new ? alert : plain);
    }
}

void TrustPrompt::render(CellBuffer& buf) {
    const CellStyle plain = make_style(theme_.fg, theme_.bg);
    const CellStyle muted = make_style(theme_.muted, theme_.bg);
    const CellStyle strong = make_style(theme_.accent, theme_.bg, kAttrBold);
    buf.clear(plain);

    const int margin = buf.cols() >= 60 ? 2 : 0;
    const int width = std::min(buf.cols() - 2 * margin, 110);
    layout(width);

    // The answers always stay in view; the list above them scrolls.
    const bool roomy = buf.rows() >= 10;
    const int footer = kTrustPromptOptionCount + (roomy ? 2 : 0);
    const int top = roomy ? 1 : 0;
    page_ = std::max(1, buf.rows() - footer - top);
    const int total = static_cast<int>(lines_.size());
    scroll_ = std::clamp(scroll_, 0, std::max(0, total - page_));
    for (int i = 0; i < page_ && scroll_ + i < total; ++i) {
        const Line& l = lines_[static_cast<size_t>(scroll_ + i)];
        buf.put_text(margin + l.indent, top + i, width - l.indent, l.text, l.style);
    }
    const int below = std::max(0, total - scroll_ - page_);
    if (below == 0) seen_all_ = true;

    int y = std::max(1, buf.rows() - footer);
    if (roomy) {
        buf.draw_hline(margin, y, width, make_style(theme_.border, theme_.bg));
        if (below > 0) {
            buf.put_text(margin + 2, y, width - 2, " " + std::to_string(below) + " more lines below ",
                         make_style(theme_.warning, theme_.bg));
        }
        ++y;
    }
    for (int i = 0; i < kTrustPromptOptionCount; ++i, ++y) {
        const TrustPromptOption& o = kTrustPromptOptions[i];
        const bool on = i == selected_;
        const bool must_scroll = o.answer == ProjectAnswer::Trust && !seen_all_;
        int x = margin + buf.put_text(margin, y, width, on ? "› " : "  ", strong);
        buf.put_text(x, y, width - 2, o.label, on ? strong : plain);
        buf.put_text(x + 22, y, width - 24, must_scroll ? "First shows the full list" : o.hint,
                     muted);
    }
    if (roomy) {
        buf.put_text(margin, y, width, "↑↓ choose   Enter confirm   Esc quit   PgUp/PgDn scroll", muted);
    }
}

std::optional<ProjectAnswer> TrustPrompt::handle(const InputEvent& ev, int64_t now_ms) {
    if (ev.kind == InputEvent::Kind::Resize || ev.kind == InputEvent::Kind::Focus) return std::nullopt;
    if (ev.kind == InputEvent::Kind::Mouse) {
        if (ev.mouse_kind == MouseKind::WheelUp) scroll_ = std::max(0, scroll_ - 3);
        if (ev.mouse_kind == MouseKind::WheelDown) scroll_ += 3;
        return std::nullopt;
    }
    settled_ = settled_ || now_ms - last_input_ms_ >= kTrustPromptPauseMs;
    last_input_ms_ = now_ms;
    if (!settled_ || ev.kind != InputEvent::Kind::Key) return std::nullopt;

    const bool interrupt = ev.key == KeyCode::Char && ev.mods == kModCtrl && ev.text == "c";
    if (ev.key == KeyCode::Escape || interrupt) return ProjectAnswer::Quit;
    if (ev.mods != 0) return std::nullopt;
    switch (ev.key) {
        case KeyCode::Up:
            selected_ = std::max(0, selected_ - 1);
            break;
        case KeyCode::Down:
            selected_ = std::min(kTrustPromptOptionCount - 1, selected_ + 1);
            break;
        case KeyCode::PageUp:
            scroll_ = std::max(0, scroll_ - page_);
            break;
        case KeyCode::PageDown:
            scroll_ += page_;
            break;
        case KeyCode::Enter: {
            const ProjectAnswer answer = kTrustPromptOptions[selected_].answer;
            if (answer != ProjectAnswer::Trust || seen_all_) return answer;
            scroll_ += page_;
            break;
        }
        default:
            break;
    }
    return std::nullopt;
}

ProjectAnswer ask_project_trust(const ProjectQuestion& question, const OverlayFS& overlay) {
    auto now_ms = []() -> int64_t {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now().time_since_epoch())
            .count();
    };
    TerminalSession term;
    const char* agent = std::getenv("PLEROMA_AGENT");  // such a host keeps its own title
    if (!term.enter(agent && *agent ? "" : "proteus").ok()) return ProjectAnswer::NotAsked;
    term.discard_input();
    term.set_program_status("blocked", "permission");

    TrustPrompt prompt(question, Theme::load(&overlay), now_ms());
    DiffRenderer renderer;
    CellBuffer buf;
    std::vector<InputEvent> events;
    while (true) {
        int cols = 0;
        int rows = 0;
        term.query_size(cols, rows);
        if (cols != buf.cols() || rows != buf.rows()) {
            buf.resize(cols, rows);
            renderer.invalidate();
        }
        prompt.render(buf);
        term.write_all(renderer.render(buf));
        events.clear();
        (void)term.poll_events(250, events);
        if (const int sig = ending_signal(); sig != 0) {
            term.leave();
            end_programs_and_die(sig);
        }
        for (const auto& ev : events) {
            if (auto answer = prompt.handle(ev, now_ms())) {
                term.leave();
                return *answer;
            }
        }
    }
}

}  // namespace proteus::tui
