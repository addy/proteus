#include "js/ts_stripper.hpp"

#include "core/thread_stack.hpp"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <iterator>
#include <set>
#include <utility>
#include <vector>

namespace proteus {

namespace {

enum class TsKind : uint8_t { End, Name, PrivateName, Number, Text, Template, Regex, Sign };

struct TsToken {
    TsKind kind = TsKind::End;
    size_t start = 0;
    size_t end = 0;
    bool on_new_line = false;
    bool goes_on = false;  // a piece of a template that ends with "${"
};

// The signs with more than one character, longer ones first. ">" is always read alone, because
// "Map<string, Set<number>>" ends with two of them.
constexpr std::string_view kTsSigns[] = {"...", "===", "!==", "**=", "<<=", "&&=", "||=", "?\?=", "=>", "==",
                                         "!=",  "<=",  "&&",  "||",  "??",  "?.",  "++",  "--",  "+=", "-=",
                                         "*=",  "/=",  "%=",  "&=",  "|=",  "^=",  "<<",  "**"};

// These can't be names of variables or types.
constexpr std::string_view kTsReserved[] = {
    "break",  "case",   "catch",  "class",      "const",  "continue", "debugger", "default", "delete",
    "do",     "else",   "enum",   "export",     "extends", "false",   "finally",  "for",     "function",
    "if",     "import", "in",     "instanceof", "new",    "null",     "return",   "super",   "switch",
    "this",   "throw",  "true",   "try",        "typeof", "var",      "void",     "while",   "with"};

// Reads TypeScript as TypeScript's own parser does, to find the parts that only describe types. It leaves what it
// doesn't understand as it is, and QuickJS then says what is wrong with it.
class TypeStripper {
public:
    TypeStripper(std::string_view source, std::string_view export_target)
        : src_(source), export_target_(export_target), tok_(scan(0)) {}

    StrippedScript run(bool valid_javascript) {
        while (tok_.kind != TsKind::End) {
            const auto before = static_cast<std::ptrdiff_t>(edits_.size());
            if (statement()) continue;
            next();
            if (!valid_javascript) continue;
            // It's right as JavaScript, but not as TypeScript. So what was read as "<A, B>" are two comparisons.
            edits_.erase(std::remove_if(edits_.begin() + before, edits_.end(), [&](const Edit& e) { return at(e.start) == '<'; }), edits_.end());
        }
        return {result(valid_javascript), unsupported_, has_default_export_};
    }

private:
    static constexpr size_t kNone = std::string_view::npos;
    static constexpr const char* kUseReturn = " isn't supported in a script. Use `return` to give back the result.";
    static constexpr int kMaxDepth = 200;  // of nested code, because each level takes some of the stack, up to 2 KB

    struct Edit {
        size_t start;
        size_t end;
        std::string text;    // stands where the removed part started
        bool in_javascript;  // also made in a source that is valid JavaScript
    };

    struct Place {
        TsToken tok;
        size_t last_end;
        size_t edits;
    };

    class Level {
    public:
        explicit Level(TypeStripper& stripper) : stripper_(stripper) { ++stripper_.depth_; }
        ~Level() { --stripper_.depth_; }
        bool too_deep() const {
            return stripper_.depth_ > kMaxDepth || reinterpret_cast<uintptr_t>(__builtin_frame_address(0)) < stripper_.stack_end_;
        }

    private:
        TypeStripper& stripper_;
    };

    // --- Tokens ---

    char at(size_t i) const { return i < src_.size() ? src_[i] : '\0'; }
    std::string_view text(const TsToken& t) const { return src_.substr(t.start, t.end - t.start); }
    bool is_digit(size_t i) const { return std::isdigit(static_cast<unsigned char>(at(i))); }

    // The length of the white space at a place, 0 if there is none. Some of it is beyond ASCII: the no-break space, the
    // byte order mark, and two kinds of line breaks.
    size_t space(size_t i) const {
        const char c = at(i);
        if (c == ' ' || (c >= '\t' && c <= '\r')) return 1;
        const std::string_view rest = src_.substr(std::min(i, src_.size()), 3);
        if (rest.starts_with("\xc2\xa0")) return 2;
        return rest == "\xef\xbb\xbf" || rest == "\xe2\x80\xa8" || rest == "\xe2\x80\xa9" ? 3 : 0;
    }

    bool is_name_char(size_t i) const {
        const auto c = static_cast<unsigned char>(at(i));
        return std::isalnum(c) || c == '_' || c == '$' || c == '\\' || (c >= 0x80 && space(i) == 0);
    }

    bool has_line_break(size_t start, size_t end) const {
        return src_.substr(start, end - start).find_first_of("\r\n") != kNone;
    }

    // The next token from a place on. A "/" is always read as a sign, see regex().
    TsToken scan(size_t i) const {
        TsToken t;
        for (;;) {  // white space and comments
            const size_t length = space(i);
            size_t end = i + length;
            if (at(i) == '/' && at(i + 1) == '/') {
                end = std::min(src_.find_first_of("\r\n", i), src_.size());
            } else if (at(i) == '/' && at(i + 1) == '*') {
                const size_t close = src_.find("*/", i + 2);
                end = close == kNone ? src_.size() : close + 2;
            }
            if (end == i) break;
            if (has_line_break(i, end) || (length == 3 && at(i) == '\xe2')) t.on_new_line = true;
            i = end;
        }
        t.start = i;
        t.end = i + 1;
        const char c = at(i);
        if (i >= src_.size()) {
            t.end = i;
            t.on_new_line = true;
        } else if (is_digit(i) || (c == '.' && is_digit(i + 1))) {
            t.kind = TsKind::Number;
            const bool is_hex = c == '0' && (at(i + 1) == 'x' || at(i + 1) == 'X');
            bool has_point = c == '.';
            for (; t.end < src_.size(); ++t.end) {
                const char d = src_[t.end];
                const char before = src_[t.end - 1];
                const bool is_exponent = (d == '+' || d == '-') && !is_hex && (before == 'e' || before == 'E');
                if (!is_name_char(t.end) && !is_exponent && (d != '.' || has_point)) break;
                has_point = has_point || d == '.';
            }
        } else if (is_name_char(i) || (c == '#' && is_name_char(i + 1))) {
            t.kind = c == '#' ? TsKind::PrivateName : TsKind::Name;
            while (is_name_char(t.end)) ++t.end;
        } else if (c == '"' || c == '\'') {
            t.kind = TsKind::Text;
            while (t.end < src_.size() && src_[t.end] != c && src_[t.end] != '\n') {
                const bool escapes = src_[t.end] == '\\';
                t.end += escapes && src_.substr(t.end + 1, 2) == "\r\n" ? 3 : escapes ? 2 : 1;
            }
            t.end = std::min(t.end + 1, src_.size());
        } else if (c == '`') {
            return template_piece(t);
        } else {
            t.kind = TsKind::Sign;
            for (const std::string_view sign : kTsSigns) {
                if (src_.substr(i, sign.size()) != sign) continue;
                if (sign != "?." || !is_digit(i + 2)) t.end = i + sign.size();
                break;
            }
        }
        return t;
    }

    // A piece of a template: from the backtick at its start, or from the "}" after a value, to the next "${" or the end
    TsToken template_piece(TsToken t) const {
        t.kind = TsKind::Template;
        for (size_t i = t.start + 1; i < src_.size(); ++i) {
            if (src_[i] == '\\') {
                ++i;
            } else if (src_[i] == '`' || (src_[i] == '$' && at(i + 1) == '{')) {
                t.goes_on = src_[i] == '$';
                t.end = i + (t.goes_on ? 2 : 1);
                return t;
            }
        }
        return scan(src_.size());
    }

    void next() {
        last_end_ = tok_.end;
        tok_ = scan(tok_.end);
    }

    TsToken peek() const { return scan(tok_.end); }

    bool is(const TsToken& t, std::string_view what) const {
        return (t.kind == TsKind::Name || t.kind == TsKind::Sign) && text(t) == what;
    }
    bool is(std::string_view what) const { return is(tok_, what); }

    bool is_one_of(const TsToken& t, std::initializer_list<std::string_view> list) const {
        return std::any_of(list.begin(), list.end(), [&](std::string_view what) { return is(t, what); });
    }
    bool is_one_of(std::initializer_list<std::string_view> list) const { return is_one_of(tok_, list); }

    bool is_name(const TsToken& t) const {
        return t.kind == TsKind::Name &&
               std::find(std::begin(kTsReserved), std::end(kTsReserved), text(t)) == std::end(kTsReserved);
    }

    bool eat(std::string_view what) {
        if (!is(what)) return false;
        next();
        return true;
    }

    // --- Going back, where only a later token shows what something is ---

    Place here() const { return {tok_, last_end_, edits_.size()}; }

    void go_back(const Place& place) {
        tok_ = place.tok;
        last_end_ = place.last_end;
        edits_.erase(edits_.begin() + static_cast<std::ptrdiff_t>(place.edits), edits_.end());
        forget_unsupported_since(tok_.start);
    }

    template <typename F>
    bool attempt(F read) {
        const Place start = here();
        if (read()) return true;
        go_back(start);
        return false;
    }

    template <typename F>
    bool looks_like(F read) {
        const Place start = here();
        const bool yes = read();
        go_back(start);
        return yes;
    }

    // --- Edits ---

    void cut(size_t start, size_t end, std::string text = "", bool in_javascript = false) {
        edits_.push_back({start, end, std::move(text), in_javascript});
    }

    void cut_token() {
        cut(tok_.start, tok_.end);
        next();
    }

    // Takes out a whole statement or member. The semicolon keeps apart what was before and after it.
    bool cut_all_since(size_t start) {
        cut(start, last_end_, ";");
        return true;
    }

    void cant_run(size_t at, std::string_view what) {
        if (!unsupported_.empty()) return;
        unsupported_at_ = at;
        const std::string_view before = src_.substr(0, at);
        unsupported_ = "line " + std::to_string(1 + std::count(before.begin(), before.end(), '\n')) + ": ";
        unsupported_ += what;
    }

    void forget_unsupported_since(size_t start) {
        if (unsupported_at_ >= start) unsupported_.clear();
    }

    std::string result(bool valid_javascript) const {
        std::string out(src_);
        std::vector<const Edit*> additions;
        for (const Edit& e : edits_) {
            if (valid_javascript && !e.in_javascript) continue;
            if (e.start == e.end) {
                additions.push_back(&e);
                continue;
            }
            for (size_t i = e.start; i < e.end; ++i) {
                if (out[i] != '\n' && out[i] != '\r') out[i] = ' ';
            }
            if (!e.text.empty()) out[e.start] = e.text[0];
        }
        // From the end on, so that the places of the others stay right
        std::stable_sort(additions.begin(), additions.end(),
                         [](const Edit* a, const Edit* b) { return a->start > b->start; });
        for (const Edit* e : additions) out.insert(e->start, e->text);
        return out;
    }

    // --- Statements ---

    bool statement() {
        const Level level(*this);
        if (level.too_deep()) return false;
        for (;;) {  // again after an "else" and after a label
            if (is("{")) return block();
            if (eat(";")) return true;
            if (tok_.kind != TsKind::Name) break;

            const size_t start = tok_.start;
            const TsToken after = peek();
            if (eat("if")) {
                if (!condition() || !statement()) return false;
                if (!eat("else")) return true;
                continue;
            }
            if (is("enum") || (is("const") && is(after, "enum"))) return enum_declaration(start);
            if (is_one_of({"var", "const"}) || is_let()) return variables() && end_of_statement();
            if (is("function") || is_async_function()) return function(true);
            if (is("class")) return class_definition();
            if (is("abstract") && is(after, "class") && !after.on_new_line) {
                cut_token();
                return class_definition();
            }
            if (is_only_a_type()) {
                if (is("declare")) return declaration_without_code(start);
                return is("type") ? type_alias(start) : interface_declaration(start);
            }
            if (is_one_of({"namespace", "module"}) && !after.on_new_line &&
                (is_name(after) || after.kind == TsKind::Text)) {
                return namespace_declaration(start);
            }
            if (is("import") && !is_one_of(after, {"(", "."})) return import_declaration(start);
            if (is("export")) return export_declaration(start);
            if (is("for")) return for_loop();
            if (eat("while") || eat("with")) return condition() && statement();
            if (eat("do")) {
                if (!statement() || !eat("while") || !condition()) return false;
                eat(";");
                return true;
            }
            if (eat("return") || eat("throw")) return end_of_statement() || (expression() && end_of_statement());
            if (eat("break") || eat("continue")) {
                if (is_name(tok_) && !tok_.on_new_line) next();
                return end_of_statement();
            }
            if (is("switch")) return switch_statement();
            if (is("try")) return try_statement();
            if (!is_name(tok_) || !is(after, ":")) break;
            next();
            next();
        }
        return expression() && end_of_statement();
    }

    bool end_of_statement() { return eat(";") || is("}") || tok_.on_new_line; }

    bool block() {
        if (!eat("{")) return false;
        while (!eat("}")) {
            if (tok_.kind == TsKind::End || !statement()) return false;
        }
        return true;
    }

    bool condition() { return eat("(") && expression() && eat(")"); }

    // "let" can also be the name of a variable.
    bool is_let() const { return is("let") && (is_name(peek()) || is_one_of(peek(), {"[", "{"})); }

    bool is_async_function() const { return is("async") && is(peek(), "function") && !peek().on_new_line; }

    bool starts_declaration(const TsToken& t) const {
        return is_one_of(t, {"const", "let", "var", "function", "async", "class", "abstract", "interface", "type", "enum",
                             "namespace", "module"});
    }

    // Whether an interface, a type or a "declare" starts here. All three words can also be names.
    bool is_only_a_type() const {
        const TsToken after = peek();
        if (after.on_new_line) return false;
        if (is("declare")) return is(after, "global") || starts_declaration(after);
        return is_one_of({"interface", "type"}) && is_name(after);
    }

    // In the head of a "for", "in" isn't an operator.
    bool variables(bool has_in = true) {
        do {
            next();
            if (!binding()) return false;
            if (is("!")) cut_token();
            if (!annotation()) return false;
            if (eat("=") && !assignment(has_in)) return false;
        } while (is(","));
        return true;
    }

    bool for_loop() {
        next();
        eat("await");
        if (!eat("(")) return false;
        if (!is(";")) {
            const bool declares = is_one_of({"var", "const"}) || is_let();
            if (!(declares ? variables(false) : expression(false))) return false;
        }
        if (eat("of") || eat("in")) {
            if (!expression()) return false;
        } else {
            if (!eat(";") || !(is(";") || expression())) return false;
            if (!eat(";") || !(is(")") || expression())) return false;
        }
        return eat(")") && statement();
    }

    bool switch_statement() {
        next();
        if (!condition() || !eat("{")) return false;
        while (!eat("}")) {
            if (eat("default")) {
                if (!eat(":")) return false;
            } else if (eat("case")) {
                if (!expression() || !eat(":")) return false;
            } else if (tok_.kind == TsKind::End || !statement()) {
                return false;
            }
        }
        return true;
    }

    bool try_statement() {
        next();
        if (!block()) return false;
        if (eat("catch")) {
            if (eat("(") && !(binding() && annotation() && eat(")"))) return false;
            if (!block()) return false;
        }
        return !eat("finally") || block();
    }

    bool interface_declaration(size_t start) {
        next();
        next();
        if (is("<") && !type_parameters()) return false;
        if (is("extends") && !types_after_word()) return false;
        return is("{") && brackets() && cut_all_since(start);
    }

    bool type_alias(size_t start) {
        next();
        next();
        if (is("<") && !type_parameters()) return false;
        return eat("=") && type() && end_of_statement() && cut_all_since(start);
    }

    bool enum_declaration(size_t start) {
        eat("const");
        next();
        if (!is_name(tok_)) return false;
        const std::string name(text(tok_));
        cant_run(start, "`enum " + name + "` isn't supported. Use a plain object, such as `const " + name +
                            " = { Red: 0, Green: 1 };`");
        next();
        return is("{") && brackets();
    }

    bool namespace_declaration(size_t start) {
        cant_run(start, "a namespace isn't supported. Use a plain object.");
        next();
        do {
            next();
        } while (eat("."));
        return is("{") ? brackets() : end_of_statement();
    }

    // "declare const x: string": it exists elsewhere, so nothing of it is code.
    bool declaration_without_code(size_t start) {
        next();
        if (eat("global") ? !brackets() : !statement()) return false;
        forget_unsupported_since(start);
        return cut_all_since(start);
    }

    bool import_declaration(size_t start) {
        next();
        const bool only_types = is("type") && !is_one_of(peek(), {",", "from"});
        if (!only_types) cant_run(start, "`import` isn't supported, because " + std::string(kNoModules));
        while (tok_.kind != TsKind::Text) {
            if (tok_.kind == TsKind::End || is(";")) return false;
            next();
        }
        next();
        return end_of_statement() && (!only_types || cut_all_since(start));
    }

    // Nobody imports a plugin or a tool, so "export" does nothing in it, except in "export default".
    bool export_declaration(size_t start) {
        next();
        const bool only_types = is("type") && is_one_of(peek(), {"{", "*"});
        if (only_types || is_one_of({"{", "*"})) {  // "export type { A, B } from './types'"
            do {
                if (!is("{")) {
                    next();
                } else if (!brackets()) {
                    return false;
                }
            } while (!is(";") && !tok_.on_new_line);
            if (!only_types && export_target_.empty()) cant_run(start, "`export`" + std::string(kUseReturn));
            return end_of_statement() && (!only_types || cut_all_since(start));
        }
        const bool is_default = eat("default");
        const bool is_type = is_only_a_type();
        if (!is_type && export_target_.empty()) {
            cant_run(start, (is_default ? "`export default`" : "`export`") + std::string(kUseReturn));
            return false;
        }
        if (!is_type && !is_default && !starts_declaration(tok_)) return false;
        cut(start, last_end_, "", true);
        if (!is_default || is_type) return statement();

        has_default_export_ = true;
        const std::string target(export_target_);
        const size_t value = tok_.start;
        std::string name;
        const bool declares = looks_like([&] {
            eat("abstract");
            eat("async");
            if (!eat("function") && !eat("class")) return false;
            eat("*");
            if (is_name(tok_)) name = text(tok_);
            return true;
        });
        if (declares ? !statement() : !(expression() && end_of_statement())) return false;
        if (!name.empty()) {  // the rest of the script can use the name, too
            cut(last_end_, last_end_, ";" + target + " = " + name + ";", true);
        } else {
            cut(value, value, target + " = ", true);
            if (declares) cut(last_end_, last_end_, ";", true);
        }
        return true;
    }

    // --- Functions and classes ---

    // "async function* name<T>(a: A): B { ... }". Without a body, it only says how the function can be called.
    bool function(bool is_statement) {
        const size_t start = tok_.start;
        eat("async");
        next();
        eat("*");
        if (tok_.kind == TsKind::Name) next();
        if (!signature()) return false;
        if (is("{") || !is_statement) return block();
        return end_of_statement() && cut_all_since(start);
    }

    // "<T>(a: A, b?: B): C"
    bool signature() {
        if (is("<") && !type_parameters()) return false;
        if (!parameters()) return false;
        const size_t start = tok_.start;
        if (!eat(":")) return true;
        if (!return_type()) return false;
        cut(start, last_end_);
        return true;
    }

    bool parameters() {
        if (!eat("(")) return false;
        while (!is(")")) {
            const size_t start = tok_.start;
            if (is("this")) {  // it says what "this" is in the function, and isn't a parameter
                next();
                if (!is(":") || !annotation()) return false;
                eat(",");
                cut(start, last_end_);
                continue;
            }
            while (is_one_of({"public", "private", "protected", "readonly", "override"}) && is_name(peek())) next();
            if (tok_.start != start) {
                cant_run(start, "`" + std::string(src_.substr(start, tok_.end - start)) +
                                    "` in the parameters of a constructor isn't supported. Declare the field in "
                                    "the class, and set it in the constructor.");
            }
            eat("...");
            if (!binding()) return false;
            if (is("?")) {
                cut_token();
                if (!is_one_of({":", ",", ")"})) return false;
            }
            if (!annotation()) return false;
            if (eat("=") && !assignment()) return false;
            if (!eat(",")) break;
        }
        return eat(")");
    }

    // The name of a variable, or a pattern such as "{ a, b: [c, ...d] = [] }"
    bool binding() {
        const Level level(*this);
        if (level.too_deep()) return false;
        if (is_name(tok_)) {
            next();
            return true;
        }
        const bool is_list = is("[");
        const std::string_view close = is_list ? "]" : "}";
        if (!eat("[") && !eat("{")) return false;
        while (!eat(close)) {
            if (is_list && eat(",")) continue;
            if (eat("...") || is_list) {
                eat("...");
                if (!binding()) return false;
            } else if (!property_name() || (eat(":") && !binding())) {
                return false;
            }
            if (eat("=") && !assignment()) return false;
            if (!is(close) && !eat(",")) return false;
        }
        return true;
    }

    bool property_name() {
        if (eat("[")) return assignment() && eat("]");
        if (tok_.kind == TsKind::End || tok_.kind == TsKind::Template || tok_.kind == TsKind::Sign) return false;
        next();
        return true;
    }

    bool class_definition() {
        const Level level(*this);
        if (level.too_deep()) return false;
        next();
        if (is_name(tok_) && !is("implements")) next();
        if (is("<") && !type_parameters()) return false;
        if (eat("extends")) {
            if (!operand()) return false;
            const size_t start = tok_.start;
            if (is("<")) {
                if (!type_arguments()) return false;
                cut(start, last_end_);
            }
        }
        if (is("implements")) {
            const size_t start = tok_.start;
            if (!types_after_word()) return false;
            cut(start, last_end_);
        }
        if (!eat("{")) return false;
        while (!eat("}")) {
            if (tok_.kind == TsKind::End || !member()) return false;
        }
        return true;
    }

    bool member() {
        if (eat(";")) return true;
        const size_t start = tok_.start;
        bool only_type = false;
        while (tok_.kind == TsKind::Name) {
            const TsToken after = peek();
            // Each of these words can also be a name, as in "static = 1" and "get() {}".
            if (is_one_of(after, {"(", "<", "=", ";", ":", "?", "!", "}", ","})) break;
            if (is("static") && is(after, "{")) {
                next();
                return block();
            }
            if (is_one_of({"static", "async", "get", "set", "accessor"})) {
                next();
                continue;
            }
            const bool is_type_word =
                is_one_of({"public", "private", "protected", "readonly", "override", "declare", "abstract"});
            if (!is_type_word || after.on_new_line) break;
            only_type = only_type || is_one_of({"declare", "abstract"});
            cut_token();
        }
        eat("*");
        if (is("[") && looks_like([&] { return eat("[") && is_name(tok_) && is(peek(), ":"); })) {
            only_type = true;  // "[key: string]: T"
            if (!brackets()) return false;
        } else if (!property_name()) {
            return false;
        }
        if (is_one_of({"?", "!"})) cut_token();
        if (is_one_of({"(", "<"})) {
            if (!signature()) return false;
            if (is("{")) return block();
            only_type = true;
        } else {
            const size_t colon = tok_.start;
            const bool has_type = is(":");
            if (!annotation()) return false;
            // Without the semicolon, a field with the name "get" would become a part of the next member.
            if (has_type && !is("=")) cut(colon, colon + 1, ";");
            if (eat("=") && !assignment()) return false;
        }
        if (!end_of_statement()) return false;
        return !only_type || cut_all_since(start);
    }

    // --- Expressions ---

    bool expression(bool has_in = true) {
        do {
            if (!assignment(has_in)) return false;
        } while (eat(","));
        return true;
    }

    // An expression without a comma. Between "?" and ":", an arrow function has a return type only if another ":" comes
    // after it: "a ? (b) : c => d" has none.
    bool assignment(bool has_in = true, bool before_colon = false) {
        const Level level(*this);
        if (level.too_deep()) return false;
        for (;;) {
            bool is_arrow = false;
            if (!arrow_function(has_in, before_colon, is_arrow)) return false;
            if (is_arrow) return true;
            if (eat("yield")) {
                eat("*");
                if (tok_.on_new_line || !starts_expression()) return true;
                continue;
            }
            if (!operation(has_in)) return false;
            if (eat("?")) {
                if (!assignment(true, true) || !eat(":")) return false;
            } else if (!eat_assignment_operator()) {
                return true;
            }
        }
    }

    // Operands with operators between them. "a + b as number * 2" is "(a + b) * 2", so without the type, what belongs to
    // an "as" can need parentheses.
    bool operation(bool has_in) {
        size_t left = tok_.start;  // where it would start
        int loosest = kTightest;   // the operator in it that binds the least
        if (!operand()) return false;
        for (;;) {
            const size_t end = last_end_;
            const bool has_type = is_one_of({"as", "satisfies"}) && !tok_.on_new_line;
            if (has_type && !assertion()) return false;
            join_greater();
            const int strength = strength_of_operator(has_in);
            if (has_type) {
                if (strength <= loosest && !is("**")) continue;
                cut(left, left, "(");
                cut(end, end, ")");
                loosest = kTightest;
                continue;
            }
            if (strength == 0) return true;
            next();
            if (strength < kComparison) {
                left = tok_.start;
                loosest = kTightest;
            } else {
                loosest = std::min(loosest, strength);
            }
            if (!operand()) return false;
        }
    }

    // How tight the operator here binds, or 0 if there is none. An "as" binds like a comparison.
    static constexpr int kComparison = 2;
    static constexpr int kTightest = 6;
    int strength_of_operator(bool has_in) const {
        if (!is_operator(has_in)) return 0;
        if (is("**")) return kTightest;
        if (is_one_of({"*", "/", "%"})) return 5;
        if (is_one_of({"+", "-"})) return 4;
        if (is_one_of({"<<", ">>", ">>>"})) return 3;
        return is_one_of({"<", ">", "<=", ">=", "instanceof", "in"}) ? kComparison : 1;
    }

    // "x as T" and "x satisfies T"
    bool assertion() {
        const size_t start = tok_.start;
        next();
        if (!eat("const") && !type()) return false;
        // The type ends the expression here. Without it, the expression would go on in the next line.
        const bool ends = tok_.on_new_line && (is_one_of({"(", "["}) || tok_.kind == TsKind::Template);
        cut(start, last_end_, ends ? ";" : "");
        return true;
    }

    // Signs such as ">" and ">>=", which were read as single characters
    void join_greater() {
        if (!is(">")) return;
        for (const std::string_view sign : {">>>=", ">>>", ">>=", ">>", ">="}) {
            if (src_.substr(tok_.start, sign.size()) != sign) continue;
            tok_.end = tok_.start + sign.size();
            return;
        }
    }

    bool is_operator(bool has_in) const {
        return (has_in && is("in")) ||
               is_one_of({"instanceof", "+", "-", "*", "/", "%", "**", "<<", ">>", ">>>", "&", "|", "^", "&&", "||", "??",
                          "==", "!=", "===", "!==", "<", ">", "<=", ">="});
    }

    bool eat_assignment_operator() {
        if (!is_one_of({"=", "+=", "-=", "*=", "/=", "%=", "**=", "<<=", ">>=", ">>>=", "&=", "|=", "^=", "&&=", "||=",
                        "?\?="})) {
            return false;
        }
        next();
        return true;
    }

    bool starts_expression() const {
        if (tok_.kind == TsKind::End) return false;
        return tok_.kind != TsKind::Sign ||
               is_one_of({"(", "[", "{", "+", "-", "!", "~", "++", "--", "/", "/=", "<", "..."});
    }

    // Reads an arrow function if there is one here. Returns false if there is a mistake in it.
    bool arrow_function(bool has_in, bool before_colon, bool& is_arrow) {
        const TsToken after = peek();
        const bool is_async = is("async") && !after.on_new_line && (is_name(after) || is_one_of(after, {"(", "<"}));
        if (!is_async && !is_one_of({"(", "<"}) && !(is_name(tok_) && is(after, "=>"))) return true;
        const Place start = here();
        if (no_arrow_.count(start.tok.start) > 0) return true;

        bool has_type = false;
        bool is_right = false;
        is_arrow = arrow_head(is_async, has_type);
        if (is_arrow) is_right = is("{") ? block() : assignment(has_in, before_colon);
        if (is_arrow && has_type && before_colon) is_arrow = is_right && is(":");
        if (is_arrow) return is_right;
        no_arrow_.insert(start.tok.start);
        go_back(start);
        return true;
    }

    // "async <T>(a: A, b?: B): C =>"
    bool arrow_head(bool is_async, bool& has_type) {
        if (is_async) next();
        if (is_name(tok_)) {
            next();
        } else {
            const size_t types = tok_.start;
            if (is("<") && !type_parameters()) return false;
            const size_t open = tok_.start;
            if (!parameters()) return false;
            const size_t close = last_end_ - 1;
            // A line break isn't allowed before "=>" and after "async", so the parentheses move over the types.
            if (has_line_break(types, open)) {
                cut(open, open + 1);
                cut(types, types + 1, "(");
            }
            const size_t colon = tok_.start;
            if (eat(":")) {
                has_type = true;
                if (!return_type()) return false;
                cut(colon, last_end_);
                if (has_line_break(close, last_end_)) {
                    cut(close, close + 1);
                    cut(last_end_ - 1, last_end_, ")");
                }
            }
        }
        return !tok_.on_new_line && eat("=>");
    }

    // A value with everything around it that belongs to it, such as "-new Map<string, number>(x).size!"
    bool operand() {
        for (;;) {
            if (is_one_of({"<", "<<"})) return cast();
            if (eat("new")) {
                if (!eat(".")) continue;
                next();  // "new.target"
                return after_value();
            }
            if (!is_one_of({"+", "-", "!", "~", "++", "--", "typeof", "void", "delete", "await"})) break;
            next();
        }
        return value() && after_value();
    }

    // "<T>x"
    bool cast() {
        const Level level(*this);
        if (level.too_deep()) return false;
        const size_t start = tok_.start;
        next();
        if (!(eat("const") || type()) || !eat(">")) return false;
        // Without the type, "{" could start a block, and the others a declaration. Nothing in the line of a "return" would
        // mean that it returns nothing.
        const bool needs_parentheses = is_one_of({"{", "function", "class"}) || is_async_function() || has_line_break(start, tok_.start);
        cut(start, last_end_, needs_parentheses ? "(" : "");
        if (!operand()) return false;
        if (needs_parentheses) cut(last_end_, last_end_, ")");
        return true;
    }

    bool value() {
        switch (tok_.kind) {
            case TsKind::Number:
            case TsKind::Text:
            case TsKind::PrivateName:
                next();
                return true;
            case TsKind::Template:
                return template_text(false);
            case TsKind::Name:
                if (is("function") || is_async_function()) return function(false);
                if (is("class")) return class_definition();
                if (!is_name(tok_) && !is_one_of({"this", "super", "null", "true", "false", "import"})) return false;
                next();
                return true;
            case TsKind::Sign:
                if (is("(")) return list(")");
                if (is("[")) return list("]");
                if (is("{")) return object();
                return is_one_of({"/", "/="}) && regex();
            default:
                return false;
        }
    }

    bool after_value() {
        for (;;) {
            if (is_one_of({"<", "<<"})) {
                if (!attempt([&] { return type_arguments_of_call(); })) return true;
            } else if (eat(".")) {
                if (tok_.kind != TsKind::Name && tok_.kind != TsKind::PrivateName) return false;
                next();
            } else if (eat("?.")) {
                if (tok_.kind == TsKind::Name || tok_.kind == TsKind::PrivateName) next();
            } else if (is("(")) {
                if (!list(")")) return false;
            } else if (is("[")) {
                if (!list("]")) return false;
            } else if (tok_.kind == TsKind::Template) {
                if (!template_text(false)) return false;
            } else if (is("!") && !tok_.on_new_line) {
                cut_token();
            } else {
                if (is_one_of({"++", "--"}) && !tok_.on_new_line) next();
                return true;
            }
        }
    }

    // The "<A, B>" of "f<A, B>(x)". If this isn't a comparison is decided by what comes after it, as in TypeScript.
    bool type_arguments_of_call() {
        const size_t start = tok_.start;
        if (!type_arguments() || at(last_end_) == '=') return false;  // "a < b >= c"
        const bool is_call = is("(") || tok_.kind == TsKind::Template;
        if (!is_call) {
            if (is_one_of({"<", ">", "+", "-"})) return false;
            const bool ends = tok_.on_new_line || is_operator(true) || is_one_of({"as", "satisfies"});
            if (!ends && starts_expression()) return false;
        }
        cut(start, last_end_, "", is_call || tok_.on_new_line);
        return true;
    }

    // "(a, ...b)" or "[a, , b]"
    bool list(std::string_view close) {
        next();
        while (!eat(close)) {
            if (eat(",")) continue;
            eat("...");
            if (!assignment()) return false;
            if (!is(",") && !is(close)) return false;
        }
        return true;
    }

    bool object() {
        next();
        while (!eat("}")) {
            if (eat("...")) {
                if (!assignment()) return false;
            } else {
                while (is_one_of({"get", "set", "async"}) && !is_one_of(peek(), {"(", "<", ",", ":", "}", "="})) next();
                eat("*");
                if (!property_name()) return false;
                if (is_one_of({"(", "<"})) {
                    if (!signature() || !block()) return false;
                } else if ((eat(":") || eat("=")) && !assignment()) {
                    return false;
                }
            }
            if (!is("}") && !eat(",")) return false;
        }
        return true;
    }

    bool template_text(bool in_type) {
        while (tok_.goes_on) {
            next();
            if (!(in_type ? type() : expression()) || !is("}")) return false;
            tok_ = template_piece({.start = tok_.start});
        }
        if (tok_.kind != TsKind::Template) return false;
        next();
        return true;
    }

    // Reads a regular expression from the "/" on.
    bool regex() {
        bool in_class = false;
        for (size_t i = tok_.start + 1; i < src_.size() && src_[i] != '\n'; ++i) {
            if (src_[i] == '\\') {
                ++i;
            } else if (src_[i] == '[') {
                in_class = true;
            } else if (src_[i] == ']') {
                in_class = false;
            } else if (src_[i] == '/' && !in_class) {
                do {
                    ++i;
                } while (is_name_char(i));
                tok_.end = i;
                next();
                return true;
            }
        }
        return false;
    }

    // --- Types ---

    // ": T"
    bool annotation() {
        const size_t start = tok_.start;
        if (!eat(":")) return true;
        if (!type()) return false;
        cut(start, last_end_);
        return true;
    }

    // Also "x is T", "asserts x" and "asserts x is T"
    bool return_type() {
        TsToken after = peek();
        if (is("asserts") && after.kind == TsKind::Name && !after.on_new_line) {
            next();
            after = peek();
        }
        if (tok_.kind == TsKind::Name && is(after, "is") && !after.on_new_line) {
            next();
            next();
        }
        return type();
    }

    bool type() {
        const Level level(*this);
        if (level.too_deep()) return false;
        if (!union_type()) return false;
        if (tok_.on_new_line || !eat("extends")) return true;
        // "A extends B ? C : D", where B can be "infer X extends Y"
        if (!union_type() || (eat("extends") && !union_type())) return false;
        return eat("?") && type() && eat(":") && type();
    }

    bool union_type() {
        if (!eat("|")) eat("&");
        do {
            if (!array_type()) return false;
        } while (eat("|") || eat("&"));
        return true;
    }

    // "keyof T[]" or "T['a'][number]"
    bool array_type() {
        bool is_inferred = false;
        while (is_one_of({"keyof", "unique", "readonly", "infer"})) {
            const TsToken after = peek();
            const bool is_name_of_type = after.kind == TsKind::End || is(after, "extends") ||
                                         (after.kind == TsKind::Sign && !is_one_of(after, {"(", "[", "{"}));
            if (is_name_of_type) break;
            is_inferred = is("infer");
            next();
        }
        if (is_one_of({"<", "new"}) || (is("abstract") && is(peek(), "new")) || starts_function_type()) {
            eat("abstract");
            eat("new");
            if (is("<") && !type_parameters()) return false;
            return parameters() && eat("=>") && return_type();
        }
        if (!single_type()) return false;
        while (is("[") && !tok_.on_new_line) {
            next();
            if (!is("]") && !type()) return false;
            if (!eat("]")) return false;
        }
        // "infer X extends Y", if it isn't the start of "infer X extends Y ? A : B"
        if (is_inferred) attempt([&] { return eat("extends") && union_type() && !is("?"); });
        return true;
    }

    // A "(" can also stand around a type.
    bool starts_function_type() {
        return is("(") && looks_like([&] {
                   next();
                   if (is_one_of({")", "..."})) return true;
                   if (is_one_of({"{", "["})) {
                       if (!brackets()) return false;
                   } else {
                       if (tok_.kind != TsKind::Name) return false;
                       next();
                   }
                   return is_one_of({":", ",", "?", "="}) || (eat(")") && is("=>"));
               });
    }

    bool single_type() {
        if (tok_.kind == TsKind::Template) return template_text(true);
        eat("-");
        if (tok_.kind == TsKind::Number || tok_.kind == TsKind::Text) {
            next();
            return true;
        }
        if (is("{")) return brackets();
        if (is("[")) return tuple_type();
        if (eat("(")) return type() && eat(")");

        const bool is_of_value = eat("typeof");
        bool is_built_in = false;  // so that the "<" of "x as number < 5" is a comparison
        if (eat("import")) {
            if (!is("(") || !brackets()) return false;
        } else {
            is_built_in = !is_of_value && is_one_of({"any", "unknown", "number", "bigint", "boolean", "string", "symbol", "object", "never",
                                                     "void", "undefined", "null", "this", "true", "false"});
            if (!is_name(tok_) && !is_built_in && !is("this")) return false;
            next();
        }
        while (eat(".")) {
            if (tok_.kind != TsKind::Name) return false;
            next();
            is_built_in = false;
        }
        const bool has_arguments = is("<") || (is("<<") && !is_of_value);
        return is_built_in || tok_.on_new_line || !has_arguments || type_arguments();
    }

    // "[a: string, b?: number, ...string[]]"
    bool tuple_type() {
        next();
        while (!eat("]")) {
            eat("...");
            const auto label = [&] {
                next();
                eat("?");
                return eat(":");
            };
            if (tok_.kind == TsKind::Name) attempt(label);
            if (!type()) return false;
            eat("?");
            if (!is("]") && !eat(",")) return false;
        }
        return true;
    }

    // "<A, B>" after the name of a function or type
    bool type_arguments() {
        if (is("<<")) tok_.end = tok_.start + 1;
        do {
            next();
            if (!type()) return false;
        } while (is(","));
        return eat(">");
    }

    // "<T extends A = B, const U>" where a function, class or type is declared
    bool type_parameters() {
        const size_t start = tok_.start;
        next();
        while (!eat(">")) {
            while (is_one_of({"const", "in", "out"}) && peek().kind == TsKind::Name && !is(peek(), "extends")) next();
            if (!is_name(tok_)) return false;
            next();
            if (eat("extends") && !type()) return false;
            if (eat("=") && !type()) return false;
            if (!is(">") && !eat(",")) return false;
        }
        cut(start, last_end_);
        return true;
    }

    // "extends A, B" and "implements A, B"
    bool types_after_word() {
        do {
            next();
            if (!type()) return false;
        } while (is(","));
        return true;
    }

    // Everything from an opening bracket to the one that closes it
    bool brackets() {
        int open = 0;
        do {
            if (tok_.kind == TsKind::End) return false;
            if (tok_.kind == TsKind::Template) {
                if (!template_text(true)) return false;
                continue;
            }
            if (is_one_of({"(", "[", "{"})) ++open;
            if (is_one_of({")", "]", "}"})) --open;
            next();
        } while (open > 0);
        return true;
    }

    std::string_view src_;
    std::string_view export_target_;
    TsToken tok_;
    size_t last_end_ = 0;  // where the token before this one ended
    int depth_ = 0;
    uintptr_t stack_end_ = reinterpret_cast<uintptr_t>(__builtin_frame_address(0)) - stack_for_script(1024 * 1024);
    std::vector<Edit> edits_;
    std::set<size_t> no_arrow_;  // places where no arrow function starts, so that it isn't tried again and again
    std::string unsupported_;
    size_t unsupported_at_ = 0;
    bool has_default_export_ = false;
};

}  // namespace

StrippedScript strip_typescript_types(std::string_view source, std::string_view export_target, bool valid_javascript) {
    return TypeStripper(source, export_target).run(valid_javascript);
}

}  // namespace proteus
