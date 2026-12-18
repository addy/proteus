#include "js/ts_stripper.hpp"

#include <cctype>
#include <vector>

namespace proteus {

namespace {

enum class TokKind {
    Ident,
    Number,
    String,    // '...', "...", `...`
    Punct,     // single or multi-char punctuator
    Whitespace,
    Comment,
};

struct Token {
    TokKind kind = TokKind::Whitespace;
    size_t start = 0;
    size_t len = 0;
    std::string_view text(std::string_view src) const { return src.substr(start, len); }
};

bool is_ident_start(char c) {
    unsigned char u = static_cast<unsigned char>(c);
    return std::isalpha(u) || c == '_' || c == '$' || u >= 0x80;
}

bool is_ident_cont(char c) {
    unsigned char u = static_cast<unsigned char>(c);
    return std::isalnum(u) || c == '_' || c == '$' || u >= 0x80;
}

bool regex_can_follow(const std::vector<Token>& toks, std::string_view src) {
    for (int i = static_cast<int>(toks.size()) - 1; i >= 0; --i) {
        if (toks[i].kind == TokKind::Whitespace || toks[i].kind == TokKind::Comment) continue;
        std::string_view t = toks[i].text(src);
        if (toks[i].kind == TokKind::Ident) {
            return t == "return" || t == "case" || t == "throw" || t == "typeof" ||
                   t == "void" || t == "delete" || t == "in" || t == "of" || t == "await" ||
                   t == "yield" || t == "new" || t == "else" || t == "do";
        }
        if (toks[i].kind == TokKind::Punct) {
            return t != ")" && t != "]" && t != "}" && t != "++" && t != "--";
        }
        return false;
    }
    return true;
}

std::vector<Token> tokenize(std::string_view src) {
    std::vector<Token> toks;
    size_t i = 0;
    const size_t n = src.size();

    while (i < n) {
        char c = src[i];
        // Whitespace
        if (std::isspace(static_cast<unsigned char>(c))) {
            size_t s = i;
            while (i < n && std::isspace(static_cast<unsigned char>(src[i]))) ++i;
            toks.push_back({TokKind::Whitespace, s, i - s});
            continue;
        }
        // Line comment
        if (c == '/' && i + 1 < n && src[i + 1] == '/') {
            size_t s = i;
            i += 2;
            while (i < n && src[i] != '\n') ++i;
            toks.push_back({TokKind::Comment, s, i - s});
            continue;
        }
        // Block comment
        if (c == '/' && i + 1 < n && src[i + 1] == '*') {
            size_t s = i;
            i += 2;
            while (i + 1 < n && !(src[i] == '*' && src[i + 1] == '/')) ++i;
            if (i + 1 < n) i += 2;
            else i = n;
            toks.push_back({TokKind::Comment, s, i - s});
            continue;
        }
        // Regex literal
        if (c == '/' && regex_can_follow(toks, src)) {
            size_t s = i++;
            bool in_class = false;
            while (i < n) {
                if (src[i] == '\\' && i + 1 < n) {
                    i += 2;
                    continue;
                }
                if (src[i] == '[') in_class = true;
                else if (src[i] == ']') in_class = false;
                else if (src[i] == '/' && !in_class) {
                    ++i;
                    while (i < n && is_ident_cont(src[i])) ++i;
                    break;
                } else if (src[i] == '\n') {
                    break;
                }
                ++i;
            }
            toks.push_back({TokKind::String, s, i - s});
            continue;
        }
        // String / Template literal
        if (c == '\'' || c == '"' || c == '`') {
            char q = c;
            size_t s = i++;
            int tmpl_brace_depth = 0;
            while (i < n) {
                if (src[i] == '\\' && i + 1 < n) {
                    i += 2;
                    continue;
                }
                if (q == '`') {
                    if (src[i] == '$' && i + 1 < n && src[i + 1] == '{') {
                        ++tmpl_brace_depth;
                        i += 2;
                        continue;
                    }
                    if (tmpl_brace_depth > 0) {
                        if (src[i] == '{') ++tmpl_brace_depth;
                        else if (src[i] == '}') --tmpl_brace_depth;
                        ++i;
                        continue;
                    }
                }
                if (src[i] == q) {
                    ++i;
                    break;
                }
                ++i;
            }
            toks.push_back({TokKind::String, s, i - s});
            continue;
        }
        // Identifier
        if (is_ident_start(c)) {
            size_t s = i++;
            while (i < n && is_ident_cont(src[i])) ++i;
            toks.push_back({TokKind::Ident, s, i - s});
            continue;
        }
        // Number
        if (std::isdigit(static_cast<unsigned char>(c))) {
            size_t s = i++;
            while (i < n && (std::isalnum(static_cast<unsigned char>(src[i])) ||
                             src[i] == '.' || src[i] == '_')) {
                ++i;
            }
            toks.push_back({TokKind::Number, s, i - s});
            continue;
        }
        // Multi-char punctuators we care about
        if (i + 1 < n) {
            std::string_view two = src.substr(i, 2);
            if (two == "=>" || two == "==" || two == "!=" || two == "<=" || two == ">=" ||
                two == "&&" || two == "||" || two == "??" || two == "?." || two == "++" ||
                two == "--") {
                toks.push_back({TokKind::Punct, i, 2});
                i += 2;
                continue;
            }
        }
        toks.push_back({TokKind::Punct, i, 1});
        ++i;
    }
    return toks;
}

void blank_range(std::string& out, size_t start, size_t end) {
    if (end > out.size()) end = out.size();
    for (size_t k = start; k < end; ++k) {
        if (out[k] != '\n' && out[k] != '\r') out[k] = ' ';
    }
}

bool has_newline_between(const std::vector<Token>& toks,
                         std::string_view src,
                         size_t a,
                         size_t b) {
    for (size_t k = a + 1; k < b; ++k) {
        if (toks[k].text(src).find('\n') != std::string_view::npos) return true;
    }
    return false;
}

size_t next_sig(const std::vector<Token>& toks, size_t idx) {
    size_t k = idx + 1;
    while (k < toks.size() &&
           (toks[k].kind == TokKind::Whitespace || toks[k].kind == TokKind::Comment)) {
        ++k;
    }
    return k;
}

int prev_sig(const std::vector<Token>& toks, size_t idx) {
    for (int k = static_cast<int>(idx) - 1; k >= 0; --k) {
        if (toks[k].kind != TokKind::Whitespace && toks[k].kind != TokKind::Comment) return k;
    }
    return -1;
}

// Consumes a TypeScript type expression starting at token `idx`, returning the index of the
// first token AFTER the type expression.
size_t scan_type_expr(const std::vector<Token>& toks,
                      std::string_view src,
                      size_t idx,
                      bool stop_at_arrow,
                      bool stop_at_eq,
                      bool stop_at_lbrace_body) {
    int angle = 0;
    int paren = 0;
    int bracket = 0;
    int brace = 0;
    size_t k = idx;
    bool expect_atom = true;

    while (k < toks.size()) {
        if (toks[k].kind == TokKind::Whitespace || toks[k].kind == TokKind::Comment) {
            ++k;
            continue;
        }
        std::string_view t = toks[k].text(src);

        if (angle == 0 && paren == 0 && bracket == 0 && brace == 0) {
            if (t == "," || t == ";" || t == ")" || t == "]" || t == "}") break;
            if (stop_at_eq && t == "=") break;
            if (stop_at_arrow && t == "=>") break;
            if (stop_at_lbrace_body && t == "{" && !expect_atom) break;

            // Stop at newline if we already have a complete type and next token isn't a type continuation.
            if (!expect_atom && k > idx &&
                t != "|" && t != "&" && t != "." && t != "[" && t != "<" && t != "=>" &&
                t != "extends" && t != "is") {
                if (t == "{" && stop_at_lbrace_body) break;
                break;
            }
        }

        if (t == "<") {
            ++angle;
            expect_atom = true;
        } else if (t == ">") {
            if (angle > 0) {
                --angle;
                expect_atom = false;
            } else {
                break;
            }
        } else if (t == "(") {
            ++paren;
            expect_atom = true;
        } else if (t == ")") {
            if (paren > 0) {
                --paren;
                expect_atom = false;
            } else {
                break;
            }
        } else if (t == "[") {
            ++bracket;
            expect_atom = true;
        } else if (t == "]") {
            if (bracket > 0) {
                --bracket;
                expect_atom = false;
            } else {
                break;
            }
        } else if (t == "{") {
            ++brace;
            expect_atom = true;
        } else if (t == "}") {
            if (brace > 0) {
                --brace;
                expect_atom = false;
            } else {
                break;
            }
        } else if (t == "|" || t == "&" || t == "." || t == "=>" || t == "keyof" ||
                   t == "typeof" || t == "readonly" || t == "infer" || t == "extends") {
            expect_atom = true;
        } else {
            expect_atom = false;
        }
        ++k;
    }
    return k;
}

// Checks if `<` at idx opens a generic type list `<T, U extends V>` followed by `(` or `{`.
size_t match_generic_angles(const std::vector<Token>& toks, std::string_view src, size_t idx) {
    if (idx >= toks.size() || toks[idx].text(src) != "<") return 0;
    int depth = 1;
    size_t k = idx + 1;
    while (k < toks.size() && depth > 0) {
        if (toks[k].kind != TokKind::Whitespace && toks[k].kind != TokKind::Comment) {
            std::string_view t = toks[k].text(src);
            if (t == "<") ++depth;
            else if (t == ">") --depth;
            else if (t == ";" || (t == "{" && depth == 1 && k == idx + 1)) return 0;
        }
        ++k;
    }
    if (depth != 0) return 0;
    return k;
}

bool is_statement_boundary(const std::vector<Token>& toks, std::string_view src, size_t idx) {
    int p = prev_sig(toks, idx);
    if (p < 0) return true;
    std::string_view pt = toks[p].text(src);
    if (pt == ";" || pt == "{" || pt == "}" || pt == "export") return true;
    return has_newline_between(toks, src, static_cast<size_t>(p), idx);
}

// Finds the matching `)` for `(` at open_idx.
size_t find_matching_paren(const std::vector<Token>& toks, std::string_view src, size_t open_idx) {
    int depth = 1;
    size_t k = open_idx + 1;
    while (k < toks.size() && depth > 0) {
        if (toks[k].kind == TokKind::Punct) {
            std::string_view t = toks[k].text(src);
            if (t == "(") ++depth;
            else if (t == ")") --depth;
        }
        ++k;
    }
    return (depth == 0) ? (k - 1) : toks.size();
}

}  // namespace

std::string strip_typescript_types(std::string_view ts_src) {
    std::string out(ts_src);
    auto toks = tokenize(ts_src);
    const size_t n = toks.size();

    for (size_t i = 0; i < n; ++i) {
        if (toks[i].kind == TokKind::Whitespace || toks[i].kind == TokKind::Comment ||
            toks[i].kind == TokKind::String) {
            continue;
        }
        std::string_view t = toks[i].text(ts_src);

        // 1. `interface Foo { ... }` (optionally preceded by `export`)
        if (toks[i].kind == TokKind::Ident && t == "interface" &&
            is_statement_boundary(toks, ts_src, i)) {
            size_t start_tok = i;
            int p = prev_sig(toks, i);
            if (p >= 0 && toks[p].text(ts_src) == "export") start_tok = static_cast<size_t>(p);

            size_t k = next_sig(toks, i);
            while (k < n && toks[k].text(ts_src) != "{") ++k;
            if (k < n) {
                int depth = 1;
                ++k;
                while (k < n && depth > 0) {
                    if (toks[k].kind == TokKind::Punct) {
                        if (toks[k].text(ts_src) == "{") ++depth;
                        else if (toks[k].text(ts_src) == "}") --depth;
                    }
                    ++k;
                }
                size_t end_byte = (k > 0) ? (toks[k - 1].start + toks[k - 1].len) : ts_src.size();
                blank_range(out, toks[start_tok].start, end_byte);
                i = (k > 0) ? (k - 1) : i;
                continue;
            }
        }

        // 2. `type Foo = ...;` (optionally preceded by `export`)
        if (toks[i].kind == TokKind::Ident && t == "type" &&
            is_statement_boundary(toks, ts_src, i)) {
            size_t name_idx = next_sig(toks, i);
            if (name_idx < n && toks[name_idx].kind == TokKind::Ident) {
                size_t after_name = next_sig(toks, name_idx);
                if (after_name < n && toks[after_name].text(ts_src) == "<") {
                    size_t after_gen = match_generic_angles(toks, ts_src, after_name);
                    if (after_gen > 0) after_name = next_sig(toks, after_gen - 1);
                }
                if (after_name < n && toks[after_name].text(ts_src) == "=") {
                    size_t start_tok = i;
                    int p = prev_sig(toks, i);
                    if (p >= 0 && toks[p].text(ts_src) == "export") {
                        start_tok = static_cast<size_t>(p);
                    }
                    size_t k = next_sig(toks, after_name);
                    int brace = 0, paren = 0, bracket = 0, angle = 0;
                    while (k < n) {
                        if (toks[k].kind == TokKind::Whitespace || toks[k].kind == TokKind::Comment) {
                            ++k;
                            continue;
                        }
                        std::string_view kt = toks[k].text(ts_src);
                        if (brace == 0 && paren == 0 && bracket == 0 && angle == 0) {
                            if (kt == ";") {
                                ++k;
                                break;
                            }
                            if (k > after_name + 1 &&
                                has_newline_between(toks, ts_src, k - 1, k) &&
                                kt != "|" && kt != "&") {
                                break;
                            }
                        }
                        if (kt == "{") ++brace;
                        else if (kt == "}" && brace > 0) --brace;
                        else if (kt == "(") ++paren;
                        else if (kt == ")" && paren > 0) --paren;
                        else if (kt == "[") ++bracket;
                        else if (kt == "]" && bracket > 0) --bracket;
                        else if (kt == "<") ++angle;
                        else if (kt == ">" && angle > 0) --angle;
                        ++k;
                    }
                    size_t end_byte =
                        (k > 0) ? (toks[k - 1].start + toks[k - 1].len) : ts_src.size();
                    blank_range(out, toks[start_tok].start, end_byte);
                    i = (k > 0) ? (k - 1) : i;
                    continue;
                }
            }
        }

        // 3. `import type ...`
        if (toks[i].kind == TokKind::Ident && t == "import") {
            size_t nx = next_sig(toks, i);
            if (nx < n && toks[nx].text(ts_src) == "type") {
                size_t k = nx;
                while (k < n && toks[k].text(ts_src) != ";" &&
                       !has_newline_between(toks, ts_src, i, k)) {
                    ++k;
                }
                if (k < n && toks[k].text(ts_src) == ";") ++k;
                size_t end_byte = (k > 0) ? (toks[k - 1].start + toks[k - 1].len) : ts_src.size();
                blank_range(out, toks[i].start, end_byte);
                i = (k > 0) ? (k - 1) : i;
                continue;
            }
        }

        // 4. `const/let/var x: Type = ...`
        if (toks[i].kind == TokKind::Ident && (t == "const" || t == "let" || t == "var")) {
            size_t id = next_sig(toks, i);
            if (id < n && toks[id].kind == TokKind::Ident) {
                size_t colon = next_sig(toks, id);
                if (colon < n && toks[colon].text(ts_src) == ":") {
                    size_t after = scan_type_expr(toks, ts_src, colon + 1, false, true, false);
                    if (after > colon + 1) {
                        size_t end_byte = toks[after - 1].start + toks[after - 1].len;
                        blank_range(out, toks[colon].start, end_byte);
                        i = after - 1;
                        continue;
                    }
                }
            }
        }

        // 5. Function declaration / expression / arrow parameter list & return type:
        //    `function foo<T>(a: string, b?: number): Promise<void> {`
        //    `async (a: string): Promise<any> =>`
        if (toks[i].kind == TokKind::Ident && t == "function") {
            size_t k = next_sig(toks, i);
            if (k < n && toks[k].text(ts_src) == "*") k = next_sig(toks, k);
            if (k < n && toks[k].kind == TokKind::Ident) k = next_sig(toks, k);
            // Strip generic `<T, U>` on function declaration
            if (k < n && toks[k].text(ts_src) == "<") {
                size_t after_g = match_generic_angles(toks, ts_src, k);
                if (after_g > 0) {
                    blank_range(out, toks[k].start, toks[after_g - 1].start + toks[after_g - 1].len);
                    k = next_sig(toks, after_g - 1);
                }
            }
        }

        // Check `(` that belongs to a function / method / arrow parameter list
        if (toks[i].kind == TokKind::Punct && t == "(") {
            size_t close = find_matching_paren(toks, ts_src, i);
            if (close < n) {
                size_t after_close = next_sig(toks, close);
                bool is_param_list = false;
                int p = prev_sig(toks, i);
                if (p >= 0) {
                    std::string_view pt = toks[p].text(ts_src);
                    if (pt == "function" || pt == "async" || pt == "catch") is_param_list = true;
                    if (toks[p].kind == TokKind::Ident) {
                        int pp = prev_sig(toks, static_cast<size_t>(p));
                        if (pp >= 0 && (toks[pp].text(ts_src) == "function" ||
                                        toks[pp].text(ts_src) == "*")) {
                            is_param_list = true;
                        }
                    }
                }
                if (after_close < n &&
                    (toks[after_close].text(ts_src) == "=>" ||
                     toks[after_close].text(ts_src) == ":")) {
                    // Verify `:` after `)` leads to `=>` or `{` (not a ternary `cond ? (x) : y`)
                    if (toks[after_close].text(ts_src) == "=>") {
                        is_param_list = true;
                    } else {
                        size_t after_ret =
                            scan_type_expr(toks, ts_src, after_close + 1, true, false, true);
                        size_t body_tok = (after_ret < n &&
                                           (toks[after_ret].kind == TokKind::Whitespace ||
                                            toks[after_ret].kind == TokKind::Comment))
                                              ? next_sig(toks, after_ret)
                                              : after_ret;
                        if (body_tok < n && (toks[body_tok].text(ts_src) == "=>" ||
                                             toks[body_tok].text(ts_src) == "{")) {
                            is_param_list = true;
                            // Strip return type `: RetType`
                            blank_range(out, toks[after_close].start,
                                        toks[after_ret - 1].start + toks[after_ret - 1].len);
                        }
                    }
                }

                if (is_param_list) {
                    // Strip `: Type` and optional `?` on parameters at depth 0 inside `(...)`
                    int depth = 0;
                    for (size_t k = i + 1; k < close; ++k) {
                        if (toks[k].kind == TokKind::Whitespace || toks[k].kind == TokKind::Comment)
                            continue;
                        std::string_view kt = toks[k].text(ts_src);
                        if (kt == "(" || kt == "[" || kt == "{") {
                            ++depth;
                            continue;
                        }
                        if (kt == ")" || kt == "]" || kt == "}") {
                            if (depth > 0) --depth;
                            continue;
                        }
                        if (depth == 0 && kt == "?") {
                            size_t nx = next_sig(toks, k);
                            if (nx <= close &&
                                (toks[nx].text(ts_src) == ":" || toks[nx].text(ts_src) == "," ||
                                 toks[nx].text(ts_src) == ")")) {
                                blank_range(out, toks[k].start, toks[k].start + toks[k].len);
                            }
                        } else if (depth == 0 && kt == ":") {
                            size_t after_pt = scan_type_expr(toks, ts_src, k + 1, false, true, false);
                            if (after_pt > k + 1) {
                                size_t end_b = toks[after_pt - 1].start + toks[after_pt - 1].len;
                                blank_range(out, toks[k].start, end_b);
                                k = after_pt - 1;
                            }
                        }
                    }
                }
            }
        }

        // 6. `expr as Type` / `expr satisfies Type` (skip `import ... as ...` / `export ... as ...`)
        if (toks[i].kind == TokKind::Ident && (t == "as" || t == "satisfies")) {
            int p = prev_sig(toks, i);
            bool in_import_export = false;
            if (p >= 0 && (toks[p].text(ts_src) == "*" || toks[p].text(ts_src) == "default")) {
                in_import_export = true;
            }
            if (!in_import_export && p >= 0 && !has_newline_between(toks, ts_src, static_cast<size_t>(p), i)) {
                size_t after_t = scan_type_expr(toks, ts_src, i + 1, false, true, true);
                if (after_t > i + 1) {
                    size_t end_b = toks[after_t - 1].start + toks[after_t - 1].len;
                    blank_range(out, toks[i].start, end_b);
                    i = after_t - 1;
                    continue;
                }
            }
        }
    }

    return out;
}

std::string rewrite_export_default(std::string_view js_src, std::string_view target_global) {
    auto toks = tokenize(js_src);
    std::string out(js_src);

    for (size_t i = 0; i < toks.size(); ++i) {
        if (toks[i].kind == TokKind::Ident && toks[i].text(js_src) == "export") {
            size_t nx = next_sig(toks, i);
            if (nx < toks.size() && toks[nx].kind == TokKind::Ident &&
                toks[nx].text(js_src) == "default") {
                size_t replace_start = toks[i].start;
                size_t replace_end = toks[nx].start + toks[nx].len;
                out.replace(replace_start, replace_end - replace_start,
                            std::string(target_global) + " =");
                break;
            }
        }
    }
    return out;
}

}  // namespace proteus
