#include "tui/attention.hpp"

#include <cstdlib>

#include "tui/terminal.hpp"

namespace proteus::tui {

namespace {

constexpr int64_t kLongWorkMs = 30'000;
constexpr int64_t kStillThereMs = 5'000;  // so long after a key, the user is taken to be there

}  // namespace

TerminalNames terminal_names() {
    const auto variable = [](const char* name) {
        const char* value = std::getenv(name);
        return std::string(value ? value : "");
    };
    return {.term = variable("TERM"), .program = variable("TERM_PROGRAM"), .in_multiplexer = in_multiplexer()};
}

NotifyBy notify_by(const TerminalNames& names, bool follows_status) {
    if (names.in_multiplexer) return NotifyBy::Bell;
    if (follows_status || names.program == "rex" || names.term == "xterm-rex") return NotifyBy::Status;
    // Those whose documentation says that they show OSC 9. Elsewhere, it can mean something else.
    for (const char* known : {"iTerm.app", "WezTerm", "ghostty"}) {
        if (names.program == known) return NotifyBy::Message;
    }
    for (const char* known : {"xterm-kitty", "xterm-ghostty", "wezterm", "foot", "foot-extra"}) {
        if (names.term == known) return NotifyBy::Message;
    }
    return NotifyBy::Bell;
}

std::string notification(NotifyBy by, std::string_view text) {
    if (by == NotifyBy::Status) return "";
    if (by == NotifyBy::Bell) return "\a";
    return "\x1b]9;" + message_text(text) + "\x1b\\";
}

void Attention::expect_focus_reports() {
    if (focus_ == Focus::Unknown) focus_ = Focus::Here;
}

bool Attention::looks_elsewhere(int64_t now_ms) const {
    if (focus_ == Focus::Unknown) return now_ms - seen_ms_ >= kStillThereMs;
    return focus_ == Focus::Elsewhere;
}

void Attention::work_begins(int64_t now_ms) {
    if (!working_) work_began_ms_ = now_ms;
    working_ = true;
}

bool Attention::work_ends(int64_t now_ms) {
    const bool took_long = working_ && now_ms - work_began_ms_ > kLongWorkMs;
    working_ = false;
    return took_long && looks_elsewhere(now_ms);
}

bool Attention::question_is_due(int64_t now_ms) {
    if (focus_ == Focus::Here) question_ = false;  // they see it
    if (!question_ || !looks_elsewhere(now_ms)) return false;
    question_ = false;
    return true;
}

}  // namespace proteus::tui
