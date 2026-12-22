#include "tui/composer.hpp"

#include "core/result.hpp"
#include "core/utf8.hpp"

#include <algorithm>
#include <cctype>
#include <climits>
#include <iterator>
#include <unistd.h>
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

// A character: how many columns CellBuffer::put_text() gives it, and where the next one begins.
struct ComposerCharacter {
    int columns = 1;
    size_t next = 0;
};

ComposerCharacter composer_character_at(std::string_view text, size_t pos) {
    const auto byte = [&](size_t i) { return static_cast<unsigned char>(text[i]); };
    if (text[pos] == '\t') return {2, pos + 1};
    if (byte(pos) >= 0x20 && byte(pos) < 0x7f && (pos + 1 == text.size() || byte(pos + 1) < 0x80)) return {1, pos + 1};
    const size_t next = next_grapheme_offset(text, pos);
    return {display_width(text.substr(pos, next - pos)), next};
}

// Adds the rows of the line that begins at start and ends with the text.
void composer_wrap_line(std::string_view text, size_t start, int columns, std::vector<Composer::Row>& rows) {
    size_t gap = start;  // the last place between two words, or the start of the row
    int used = 0;
    int used_before_gap = 0;
    for (size_t pos = start; pos < text.size();) {
        const ComposerCharacter c = composer_character_at(text, pos);
        const bool blank = text[pos] == ' ' || text[pos] == '\t';
        const bool wide = c.columns > 1 && !blank;  // Chinese, Japanese or an emoji: both sides are a gap
        if (wide) {
            gap = pos;
            used_before_gap = used;
        }
        if (!blank && used + c.columns > columns && pos > start) {  // blanks may stand over the edge
            const size_t end = gap > start ? gap : pos;
            used = gap > start ? used - used_before_gap : 0;
            rows.push_back({start, end, true});
            start = gap = end;
            used_before_gap = 0;
        }
        used += c.columns;
        pos = c.next;
        if (blank || wide) {
            gap = pos;
            used_before_gap = used;
        }
    }
    rows.push_back({start, text.size(), false});
}

// The character of the row at that column, or the last place in a shorter row.
size_t composer_offset_at_column(std::string_view text, const Composer::Row& row, int column) {
    text = text.substr(0, row.end);
    size_t pos = row.start;
    size_t last = row.start;
    for (int used = 0; pos < row.end;) {
        const ComposerCharacter c = composer_character_at(text, pos);
        used += c.columns;
        if (used > column) return pos;
        last = pos;
        pos = c.next;
    }
    return row.goes_on ? last : pos;  // the end of a row that goes on is the start of the next one
}

bool composer_in_word(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || static_cast<unsigned char>(c) >= 0x80;
}

// How many letters to add, leave out, change, or swap with their neighbour to get from one word to the other.
size_t composer_count_typos(std::string_view a, std::string_view b) {
    std::vector<size_t> before, last(b.size() + 1), row(b.size() + 1);
    for (size_t j = 0; j <= b.size(); ++j) last[j] = j;
    for (size_t i = 1; i <= a.size(); ++i) {
        row[0] = i;
        for (size_t j = 1; j <= b.size(); ++j) {
            row[j] = std::min({last[j] + 1, row[j - 1] + 1, last[j - 1] + (a[i - 1] == b[j - 1] ? 0 : 1)});
            if (i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1]) {
                row[j] = std::min(row[j], before[j - 2] + 1);
            }
        }
        before = last;
        last = row;
    }
    return last.back();
}

// The command that was probably meant, or "". Short names allow one typo, longer ones two.
std::string composer_closest_command(std::string_view word, const std::vector<std::string>& commands) {
    const std::string typed = to_lower(word);
    std::string closest;
    size_t limit = typed.size() / 3 + 1;
    for (const std::string& command : commands) {
        const std::string name = to_lower(command);
        const bool begun = typed.size() > 3 && name.starts_with(typed);
        const size_t typos = begun ? 1 : composer_count_typos(typed, name);
        if (typos < limit) {
            closest = command;
            limit = typos;
        }
    }
    return closest;
}

}  // namespace

std::optional<std::string> shell_command_in(std::string_view text) {
    if (!text.starts_with('!')) return std::nullopt;
    return trim(text.substr(1));
}

SlashText read_slash_text(std::string_view text, const std::vector<std::string>& commands) {
    constexpr std::string_view kSpace = " \t\r\n";
    SlashText out;
    const size_t start = std::min(text.find_first_not_of(kSpace), text.size());
    const size_t end = std::min(text.find_first_of(kSpace, start), text.size());
    out.word = std::string(text.substr(start, end - start));
    if (start > 0 || !out.word.starts_with('/')) return out;  // a space in front says that it is meant as text
    if (std::find(commands.begin(), commands.end(), out.word) != commands.end()) {
        out.kind = SlashText::Kind::Command;
        return out;
    }
    // A path or a comment can't be a command.
    const bool name = std::all_of(out.word.begin() + 1, out.word.end(), [](unsigned char c) {
        return std::isalnum(c) || c == '-' || c == '_';
    });
    if (!name || (out.word.size() > 1 && access(out.word.c_str(), F_OK) == 0)) return out;

    out.closest = composer_closest_command(out.word, commands);
    const bool alone = text.find_first_not_of(kSpace, end) == std::string_view::npos;
    if (alone || !out.closest.empty()) out.kind = SlashText::Kind::Typo;
    return out;
}

const std::vector<Composer::Row>& Composer::rows() const {
    if (!rows_.empty() && rows_columns_ == columns_ && rows_text_ == shown_.text) return rows_;
    rows_.clear();
    rows_columns_ = columns_;
    rows_text_ = shown_.text;
    const std::string_view text = rows_text_;
    size_t start = 0;
    size_t end = 0;
    do {
        end = std::min(text.find('\n', start), text.size());
        composer_wrap_line(text.substr(0, end), start, columns_ > 0 ? columns_ : INT_MAX, rows_);
        start = end + 1;
    } while (end < text.size());
    return rows_;
}

Composer::Place Composer::cursor_place() const {
    Place at;
    at.row = rows().size() - 1;
    while (rows_[at.row].start > cursor_) --at.row;
    const std::string_view before = std::string_view(shown_.text).substr(0, cursor_);
    for (size_t pos = rows_[at.row].start; pos < cursor_;) {
        const ComposerCharacter c = composer_character_at(before, pos);
        at.column += c.columns;
        pos = c.next;
    }
    if (columns_ > 0) at.column = std::min(at.column, columns_);
    return at;
}

void Composer::insert(std::string_view text) { replace(cursor_, text); }

void Composer::paste(std::string_view text) {
    // Only an exclamation mark that the user types makes a command. A pasted one can begin a picture in Markdown.
    std::string clean = cursor_ == 0 && text.starts_with('!') ? " " : "";
    clean.reserve(text.size() + 1);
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
    browsing_ = false;
    goal_column_ = -1;
}

void Composer::rewrite(std::string_view text) {
    if (text.empty()) (void)take_command();
    const bool new_mark = text.starts_with('!') && !shell_command_in(shown_.text);
    cursor_ = shown_.text.size();
    replace(0, (new_mark ? " " : "") + std::string(text));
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

Composer::Did Composer::up_or_down(bool up) {
    const std::vector<Row>& all = rows();
    const Place at = cursor_place();
    if (browsing_ || (up ? at.row == 0 : at.row + 1 == all.size())) {
        if (up && place_ == 0) load_older();
        if (up ? place_ == 0 : place_ == history_.size()) return Did::Nothing;
        show(up ? place_ - 1 : place_ + 1);
        browsing_ = place_ < history_.size();
        return Did::Recalled;
    }
    if (goal_column_ < 0) goal_column_ = at.column;
    cursor_ = composer_offset_at_column(shown_.text, all[up ? at.row - 1 : at.row + 1], goal_column_);
    return Did::Moved;
}

Composer::Did Composer::key(const InputEvent& ev) {
    if (ev.kind != InputEvent::Kind::Key) return Did::Nothing;
    if (ev.key == KeyCode::Up || ev.key == KeyCode::Down) return up_or_down(ev.key == KeyCode::Up);
    browsing_ = false;
    goal_column_ = -1;
    std::string& text = shown_.text;
    const auto ctrl = [&](char c) {
        return ev.key == KeyCode::Char && (ev.mods & kModCtrl) && ev.text.size() == 1 && ev.text[0] == c;
    };
    // The line with the cursor.
    const size_t start = cursor_ == 0 ? 0 : text.rfind('\n', cursor_ - 1) + 1;  // npos + 1 is 0
    const size_t end = std::min(text.find('\n', cursor_), text.size());
    const std::string_view line = std::string_view(text).substr(start, end - start);

    if (is_new_line(ev)) {
        const bool after_backslash = ev.key == KeyCode::Enter && !(ev.mods & kComposerModifiers);
        const bool stays = shell_joins_lines_ && shell_command_in(text);
        replace(cursor_ - (after_backslash && !stays ? 1 : 0), "\n");
        return Did::Changed;
    }
    const bool by_word = ev.mods & (kModCtrl | kModAlt);
    if (ctrl('w') || (ev.key == KeyCode::Backspace && by_word)) {
        if (cursor_ == 0) return Did::Nothing;
        size_t to = cursor_;
        while (to > start && text[to - 1] == ' ') --to;
        while (to > start && text[to - 1] != ' ') --to;
        if (to == cursor_) --to;  // the end of the line before
        text.erase(to, cursor_ - to);
        cursor_ = to;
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
    const auto alt = [&](char c) {
        return ev.key == KeyCode::Char && ev.mods == kModAlt && ev.text.size() == 1 && ev.text[0] == c;
    };
    if ((ev.key == KeyCode::Left && by_word) || alt('b')) {
        while (cursor_ > 0 && !composer_in_word(text[cursor_ - 1])) --cursor_;
        while (cursor_ > 0 && composer_in_word(text[cursor_ - 1])) --cursor_;
        return Did::Moved;
    }
    if ((ev.key == KeyCode::Right && by_word) || alt('f')) {
        while (cursor_ < text.size() && !composer_in_word(text[cursor_])) ++cursor_;
        while (cursor_ < text.size() && composer_in_word(text[cursor_])) ++cursor_;
        return Did::Moved;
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
    goal_column_ = -1;
}

Prompt Composer::take() {
    std::string text = trim(shown_.text);
    const bool like_command = text.starts_with('/') || text.starts_with('!');
    if (like_command && !shown_.text.starts_with(text)) text.insert(0, " ");
    shown_.text = std::move(text);
    Prompt prompt = shown_;
    start_over(prompt);
    return prompt;
}

std::string Composer::take_command() {
    auto images = take_images();
    Prompt command = take();
    shown_.images = std::move(images);
    return std::move(command.text);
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
    browsing_ = false;
    goal_column_ = -1;
}

void Composer::remember(Prompt prompt) {
    if (trim(prompt.text).empty() && prompt.images.empty()) return;
    if (!prompt.text.empty()) {
        std::erase_if(history_, [&](const Prompt& p) { return p.text == prompt.text; });
        if (archive_.add) archive_.add(prompt.text);
    }
    history_.push_back(std::move(prompt));

    size_t bytes = 0;
    for (auto it = history_.rbegin(); it != history_.rend(); ++it) {
        for (const auto& image : it->images) bytes += image.base64_data.size();
        if (bytes > kComposerMaxImageBytes) it->images.clear();
    }
}

bool Composer::put_back(Prompt prompt) {
    if (place_ != history_.size()) show(history_.size());
    const bool makes_way = shell_command_in(shown_.text).has_value();
    if (makes_way) (void)take_command();
    browsing_ = false;
    goal_column_ = -1;
    if (!prompt.text.empty() && !shown_.text.empty()) prompt.text += "\n\n";
    shown_.text.insert(0, prompt.text);
    cursor_ += prompt.text.size();
    shown_.images.insert(shown_.images.begin(), std::make_move_iterator(prompt.images.begin()),
                         std::make_move_iterator(prompt.images.end()));
    return makes_way;
}

void Composer::load_older() {
    if (!archive_.load) return;
    auto texts = archive_.load();
    if (!texts) return;
    archive_.load = nullptr;
    std::vector<Prompt> older;
    for (std::string& text : *texts) {
        const auto same = [&](const Prompt& p) { return p.text == text; };
        std::erase_if(older, same);  // a long one that was sent twice
        if (std::none_of(history_.begin(), history_.end(), same)) older.push_back({std::move(text), {}});
    }
    history_.insert(history_.begin(), std::make_move_iterator(older.begin()), std::make_move_iterator(older.end()));
    place_ += older.size();
    std::map<size_t, Prompt> changed;
    for (auto& [place, prompt] : changed_) changed.emplace(place + older.size(), std::move(prompt));
    changed_ = std::move(changed);
}

std::vector<Composer::Found> Composer::find_earlier(std::string_view query) {
    load_older();
    std::vector<std::string> words;
    for (size_t end = 0;;) {
        const size_t start = query.find_first_not_of(' ', end);
        if (start == std::string_view::npos) break;
        end = std::min(query.find(' ', start), query.size());
        words.push_back(to_lower(query.substr(start, end - start)));
    }
    std::vector<Found> found;
    for (size_t place = history_.size(); place-- > 0;) {
        const std::string text = to_lower(history_[place].text);
        size_t first = words.empty() ? 0 : std::string::npos;
        const bool all = !text.empty() && std::all_of(words.begin(), words.end(), [&](const std::string& word) {
            const size_t at = text.find(word);
            first = std::min(first, at);
            return at != std::string::npos;
        });
        if (all) found.push_back({place, first});
    }
    return found;
}

std::string Composer::line_of(const Found& found, int columns) const {
    if (found.place >= history_.size() || columns < 1) return "";
    const std::string_view text = history_[found.place].text;
    const size_t width = static_cast<size_t>(columns);
    // Bytes are never fewer than columns, so a match near the beginning is in sight.
    size_t start = 0;
    if (found.match > width * 3 / 4) {
        start = found.match - width / 4;
        const size_t gap = text.substr(0, found.match).find_first_of(" \t\n", start);
        if (gap != std::string_view::npos) start = gap + 1;
        while (start < found.match && (static_cast<unsigned char>(text[start]) & 0xC0) == 0x80) ++start;
    }
    std::string line = start > 0 ? "…" : "";
    for (const char c : utf8_prefix(text.substr(start), width * 8)) {
        const bool blank = c == ' ' || c == '\t' || c == '\n';
        if (!blank) line.push_back(c);
        else if (!line.ends_with(' ')) line.push_back(' ');
    }
    return truncate_display(line, columns);
}

void Composer::use(const Found& found) {
    if (found.place >= history_.size()) return;
    Prompt prompt = history_[found.place];
    start_over(std::move(shown_));
    shown_ = std::move(prompt);
    cursor_ = shown_.text.size();
}

void WaitingPrompts::add(Prompt prompt) {
    std::lock_guard<std::mutex> lk(mu_);
    prompts_.push_back(std::move(prompt));
}

size_t WaitingPrompts::size() const {
    std::lock_guard<std::mutex> lk(mu_);
    return prompts_.size();
}

std::string WaitingPrompts::preview() const {
    std::lock_guard<std::mutex> lk(mu_);
    if (prompts_.empty()) return "";
    const Prompt& oldest = prompts_.front();
    std::string line = oldest.images.empty() ? "" : "[" + std::to_string(oldest.images.size()) + " image(s)] ";
    std::string_view text = oldest.text;
    if (text.starts_with(' ')) text.remove_prefix(1);  // it is only for the composer
    line += utf8_prefix(text, 1000);                   // wider than any screen
    std::replace_if(line.begin(), line.end(), [](char c) { return c == '\n' || c == '\t'; }, ' ');
    return line;
}

std::optional<Prompt> WaitingPrompts::take_newest() {
    std::lock_guard<std::mutex> lk(mu_);
    if (prompts_.empty()) return std::nullopt;
    Prompt newest = std::move(prompts_.back());
    prompts_.pop_back();
    return newest;
}

std::optional<Prompt> WaitingPrompts::take() {
    std::lock_guard<std::mutex> lk(mu_);
    return join();
}

std::optional<Prompt> WaitingPrompts::hand_over(const std::atomic<bool>& stop) {
    std::lock_guard<std::mutex> lk(mu_);
    if (stop.load()) return std::nullopt;
    return join();
}

bool WaitingPrompts::interrupt(std::atomic<bool>& stop) {
    std::lock_guard<std::mutex> lk(mu_);
    if (prompts_.empty()) return false;
    stop.store(true);
    return true;
}

std::optional<Prompt> WaitingPrompts::join() {
    if (prompts_.empty()) return std::nullopt;
    Prompt all;
    for (Prompt& p : prompts_) {
        const std::string text = trim(p.text);  // without a space that is only for the composer
        if (!text.empty()) all.text += (all.text.empty() ? "" : "\n\n") + text;
        all.images.insert(all.images.end(), std::make_move_iterator(p.images.begin()), std::make_move_iterator(p.images.end()));
    }
    prompts_.clear();
    return all;
}

}  // namespace proteus::tui
