#include "tui/composer.hpp"

#include "core/result.hpp"

#include <algorithm>
#include <iterator>
#include <utility>

namespace proteus::tui {

namespace {

// Images are large, so only the newest prompts of the history keep theirs.
constexpr size_t kComposerMaxImageBytes = 64 * 1024 * 1024;

constexpr uint8_t kComposerModifiers = kModShift | kModAlt | kModCtrl;

bool composer_same_prompt(const Prompt& a, const Prompt& b) {
    return a.text == b.text &&
           std::equal(a.images.begin(), a.images.end(), b.images.begin(), b.images.end(),
                      [](const ImageAttachment& x, const ImageAttachment& y) { return x.label == y.label; });
}

// The byte offset in line of the character at column col, or the end of a shorter line.
size_t composer_offset_at_column(std::string_view line, int col) {
    size_t off = 0;
    int width = 0;
    while (off < line.size()) {
        const size_t next = next_grapheme_offset(line, off);
        width += display_width(line.substr(off, next - off));
        if (width > col) break;
        off = next;
    }
    return off;
}

}  // namespace

void Composer::insert(std::string_view text) {
    shown_.text.insert(cursor_, text);
    cursor_ += text.size();
}

void Composer::paste(std::string_view text) {
    std::string clean;
    clean.reserve(text.size());
    for (size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '\r') {
            clean.push_back('\n');
            if (i + 1 < text.size() && text[i + 1] == '\n') ++i;
        } else {
            clean.push_back(text[i]);
        }
    }
    insert(clean);
}

void Composer::replace(size_t start, std::string_view text) {
    start = std::min(start, cursor_);
    shown_.text.replace(start, cursor_ - start, text);
    cursor_ = start + text.size();
}

std::vector<ImageAttachment> Composer::take_images() { return std::exchange(shown_.images, {}); }

bool Composer::is_new_line(const InputEvent& ev) const {
    if (ev.kind != InputEvent::Kind::Key) return false;
    if (ev.key == KeyCode::Char) return (ev.mods & kModCtrl) && ev.text == "j";
    if (ev.key != KeyCode::Enter) return false;
    if (ev.mods & kComposerModifiers) return true;
    size_t backslashes = 0;  // two of them stand for one that is meant
    while (backslashes < cursor_ && shown_.text[cursor_ - 1 - backslashes] == '\\') ++backslashes;
    return backslashes % 2 == 1;
}

Composer::Did Composer::key(const InputEvent& ev) {
    if (ev.kind != InputEvent::Kind::Key) return Did::Nothing;
    std::string& text = shown_.text;
    const auto ctrl = [&](char c) {
        return ev.key == KeyCode::Char && (ev.mods & kModCtrl) && ev.text.size() == 1 && ev.text[0] == c;
    };
    // The line with the cursor.
    const size_t start = cursor_ == 0 ? 0 : text.rfind('\n', cursor_ - 1) + 1;  // npos + 1 is 0
    const size_t end = std::min(text.find('\n', cursor_), text.size());
    const std::string_view line = std::string_view(text).substr(start, end - start);

    if (is_new_line(ev)) {
        const bool replaces_backslash = ev.key == KeyCode::Enter && !(ev.mods & kComposerModifiers);
        replace(cursor_ - (replaces_backslash ? 1 : 0), "\n");
        return Did::Changed;
    }
    if (ev.key == KeyCode::Backspace) {
        if (cursor_ > 0) {
            const size_t to = cursor_ == start ? start - 1 : start + prev_grapheme_offset(line, cursor_ - start);
            text.erase(to, cursor_ - to);
            cursor_ = to;
        } else if (!shown_.images.empty()) {
            shown_.images.pop_back();  // they are shown before the text
        } else {
            return Did::Nothing;
        }
        return Did::Changed;
    }
    if (ev.key == KeyCode::Delete) {
        if (cursor_ == text.size()) return Did::Nothing;
        text.erase(cursor_, next_grapheme_offset(text, cursor_) - cursor_);
        return Did::Changed;
    }
    if (ctrl('u')) {
        if (text.empty()) {
            if (shown_.images.empty()) return Did::Nothing;
            shown_.images.clear();
        } else if (start < end) {
            text.erase(start, end - start);
            cursor_ = start;
        } else {  // an empty line goes away, so that the key can clear one line after the other
            cursor_ = start > 0 ? start - 1 : 0;
            text.erase(cursor_, 1);
        }
        return Did::Changed;
    }
    if (ctrl('w')) {
        if (cursor_ == 0) return Did::Nothing;
        size_t to = cursor_;
        while (to > start && text[to - 1] == ' ') --to;
        while (to > start && text[to - 1] != ' ') --to;
        if (to == cursor_) --to;  // the end of the line before
        text.erase(to, cursor_ - to);
        cursor_ = to;
        return Did::Changed;
    }
    if (ev.key == KeyCode::Left) {
        if (cursor_ > 0) cursor_ = cursor_ == start ? start - 1 : start + prev_grapheme_offset(line, cursor_ - start);
        return Did::Moved;
    }
    if (ev.key == KeyCode::Right) {
        cursor_ = next_grapheme_offset(text, cursor_);
        return Did::Moved;
    }
    if (ev.key == KeyCode::Home || ctrl('a')) {
        cursor_ = start;
        return Did::Moved;
    }
    if (ev.key == KeyCode::End || ctrl('e')) {
        cursor_ = end;
        return Did::Moved;
    }
    if (ev.key == KeyCode::Up || ev.key == KeyCode::Down) {
        const bool up = ev.key == KeyCode::Up;
        if (up ? start == 0 : end == text.size()) {
            if (up ? place_ == 0 : place_ == history_.size()) return Did::Nothing;
            show(up ? place_ - 1 : place_ + 1);
            return Did::Recalled;
        }
        const int col = display_width(line.substr(0, cursor_ - start));
        const size_t to = !up ? end + 1 : start == 1 ? 0 : text.rfind('\n', start - 2) + 1;
        const size_t to_end = std::min(text.find('\n', to), text.size());
        cursor_ = to + composer_offset_at_column(std::string_view(text).substr(to, to_end - to), col);
        return Did::Moved;
    }
    if (ev.key == KeyCode::Char && !(ev.mods & (kModCtrl | kModAlt))) {
        insert(ev.text);
        return Did::Changed;
    }
    return Did::Nothing;
}

void Composer::show(size_t place) {
    // What is there now is kept, unless the history has it anyway.
    if (place_ < history_.size() ? composer_same_prompt(shown_, history_[place_]) : shown_.empty()) {
        changed_.erase(place_);
    } else {
        changed_[place_] = std::move(shown_);
    }
    place_ = place;
    const auto changed = changed_.find(place);
    shown_ = changed != changed_.end() ? changed->second : place < history_.size() ? history_[place] : Prompt{};
    cursor_ = shown_.text.size();
}

Prompt Composer::take() {
    Prompt prompt = shown_;
    prompt.text = trim(prompt.text);
    start_over(prompt);
    return prompt;
}

bool Composer::clear() {
    if (empty()) return false;
    start_over(std::move(shown_));
    return true;
}

void Composer::start_over(Prompt newest) {
    // Nothing that was typed gets lost: drafts and changed prompts go into the history too.
    for (auto& [place, prompt] : changed_) {
        if (place != place_) remember(std::move(prompt));
    }
    remember(std::move(newest));
    changed_.clear();
    place_ = history_.size();
    shown_ = {};
    cursor_ = 0;
}

void Composer::remember(Prompt prompt) {
    if (trim(prompt.text).empty() && prompt.images.empty()) return;
    if (!history_.empty() && history_.back().text == prompt.text) history_.pop_back();
    history_.push_back(std::move(prompt));

    size_t bytes = 0;
    for (auto it = history_.rbegin(); it != history_.rend(); ++it) {
        for (const auto& image : it->images) bytes += image.base64_data.size();
        if (bytes > kComposerMaxImageBytes) it->images.clear();
    }
}

void Composer::put_back(Prompt prompt) {
    if (place_ != history_.size()) show(history_.size());
    if (!prompt.text.empty() && !shown_.text.empty()) prompt.text += "\n\n";
    shown_.text.insert(0, prompt.text);
    cursor_ += prompt.text.size();
    shown_.images.insert(shown_.images.begin(), std::make_move_iterator(prompt.images.begin()),
                         std::make_move_iterator(prompt.images.end()));
}

}  // namespace proteus::tui
