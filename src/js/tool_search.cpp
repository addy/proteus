#include "js/tool_search.hpp"

#include "core/json_compact.hpp"
#include "core/utf8.hpp"
#include "mcp/mcp_content.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <functional>
#include <span>
#include <utility>

namespace proteus {

namespace {

// --- The type of a JSON schema in TypeScript ---

// Text of a tool on one line, cut between two words.
std::string ts_line(std::string_view text, size_t most_bytes) {
    std::string line = mcp_line(text, 1 << 20);
    if (line.size() <= most_bytes) return line;
    const size_t space = line.rfind(' ', most_bytes);
    utf8_truncate(line, space != std::string::npos && space > most_bytes / 2 ? space : most_bytes);
    return line + "...";
}

std::string ts_json(yyjson_val* value) {
    char* raw = yyjson_val_write(value, 0, nullptr);
    std::string json = raw ? raw : "null";
    std::free(raw);
    return json;
}

bool ts_is_name(std::string_view text) {
    const auto fits = [](unsigned char c) { return std::isalnum(c) || c == '_' || c == '$'; };
    return !text.empty() && !std::isdigit(static_cast<unsigned char>(text[0])) && std::all_of(text.begin(), text.end(), fits);
}

// How much of a schema a declaration shows.
struct TsDetail {
    size_t comment;  // bytes of each description, 0 for none
    size_t values;   // of those that are allowed
    int depth;       // of objects in objects
};

class TsTypeWriter {
public:
    // `field` is what the properties of an object are.
    TsTypeWriter(yyjson_val* root, const TsDetail& detail, size_t most_bytes, const char* field)
        : root_(root), detail_(detail), most_bytes_(most_bytes), field_(field) {}

    std::string type(yyjson_val* schema, bool* is_union = nullptr) {
        std::vector<std::string> types;
        add_types(schema, types);
        if (std::find(types.begin(), types.end(), "any") != types.end()) types = {"any"};
        if (is_union) *is_union = types.size() > 1;
        return join(types, " | ");
    }

    bool is_too_long() const { return used_ > most_bytes_; }
    bool leaves_out_fields() const { return leaves_out_fields_; }
    bool leaves_out_words() const { return leaves_out_words_; }

private:
    struct Property {
        std::string text;     // "state?: string;"
        std::string comment;  // one line, or empty
    };

    static constexpr int kMostLevels = 40;
    static constexpr size_t kMostNameBytes = 200;  // of a parameter or of an allowed value

    static std::string join(const std::vector<std::string>& parts, const char* between) {
        std::string out;
        for (const auto& part : parts) out += (out.empty() ? "" : between) + part;
        return out;
    }

    static void add(std::vector<std::string>& types, std::string type) {
        if (std::find(types.begin(), types.end(), type) == types.end()) types.push_back(std::move(type));
    }

    // Adds each type that a value of this schema can have.
    void add_types(yyjson_val* schema, std::vector<std::string>& types) {
        used_ += 5;
        if (!yyjson_is_obj(schema) || level_ == kMostLevels) return add(types, "any");
        ++level_;
        yyjson_val* kinds = yyjson_obj_get(schema, "anyOf");
        if (!kinds) kinds = yyjson_obj_get(schema, "oneOf");
        yyjson_val* all = yyjson_obj_get(schema, "allOf");
        yyjson_val* name = yyjson_obj_get(schema, "type");
        // Next to a type of its own, the kinds only say more about it, such as which parameters go together.
        const bool is_object = yyjson_equals_str(name, "object");
        const bool has_own_type = yyjson_obj_get(schema, "properties") || (yyjson_is_str(name) && !is_object);
        if (yyjson_obj_get(schema, "$ref")) {
            yyjson_val* target = definition(schema);
            if (target && std::find(open_.begin(), open_.end(), target) == open_.end()) {
                open_.push_back(target);
                add_types(target, types);
                open_.pop_back();
            } else {
                add(types, "any");  // it would never end
            }
        } else if (yyjson_val* values = yyjson_obj_get(schema, "enum"); yyjson_arr_size(values) > 0) {
            add_values(values, types);
        } else if (yyjson_val* value = yyjson_obj_get(schema, "const")) {
            const std::string json = ts_json(value);
            add(types, json.size() > kMostNameBytes ? "any" : json);
        } else if (yyjson_arr_size(kinds) > 0 && !has_own_type) {
            add_kinds(kinds, types);
            if (is_object && types == std::vector<std::string>{"any"}) types = {"Record<string, any>"};
        } else if (yyjson_arr_size(all) == 1 && !has_own_type) {
            add_types(yyjson_arr_get_first(all), types);
        } else if (yyjson_arr_size(all) > 0) {
            add(types, intersection(schema, all));
        } else if (yyjson_is_arr(name)) {
            size_t i = 0, max = 0;
            yyjson_val* one = nullptr;
            yyjson_arr_foreach(name, i, max, one) add(types, plain_type(yyjson_is_str(one) ? yyjson_get_str(one) : "?", schema));
        } else {
            add(types, plain_type(yyjson_is_str(name) ? yyjson_get_str(name) : "", schema));
        }
        if (yyjson_is_true(yyjson_obj_get(schema, "nullable"))) add(types, "null");
        --level_;
    }

    void add_kinds(yyjson_val* kinds, std::vector<std::string>& types) {
        size_t i = 0, max = 0;
        yyjson_val* kind = nullptr;
        yyjson_arr_foreach(kinds, i, max, kind) {
            if (is_too_long()) return add(types, "any");
            add_types(kind, types);
        }
    }

    void add_values(yyjson_val* values, std::vector<std::string>& types) {
        size_t i = 0, max = 0, more = 0;
        yyjson_val* value = nullptr;
        bool has_null = false, only_text = true;
        yyjson_arr_foreach(values, i, max, value) {
            std::string json = ts_json(value);
            if (yyjson_is_null(value)) {
                has_null = true;
            } else if (types.size() < detail_.values && json.size() <= kMostNameBytes) {
                used_ += json.size() + 3;
                add(types, std::move(json));
            } else {
                ++more;
                only_text = only_text && yyjson_is_str(value);
            }
        }
        if (more > 0) add(types, (only_text ? "string /* " : "any /* ") + std::to_string(more) + (more == 1 ? " more value */" : " more values */"));
        if (has_null) add(types, "null");
    }

    std::string intersection(yyjson_val* schema, yyjson_val* all) {
        std::vector<std::string> parts;
        const auto add_part = [&](const std::string& part, bool is_union) {
            if (part != "any") parts.push_back(is_union ? "(" + part + ")" : part);
        };
        if (yyjson_obj_get(schema, "properties")) add_part(object(schema), false);
        size_t i = 0, max = 0;
        yyjson_val* one = nullptr;
        yyjson_arr_foreach(all, i, max, one) {
            if (is_too_long()) break;
            bool is_union = false;
            const std::string part = type(one, &is_union);
            add_part(part, is_union);
        }
        if (parts.empty()) return "any";
        return parts.size() == 1 ? parts[0] : "(" + join(parts, " & ") + ")";
    }

    std::string plain_type(std::string_view name, yyjson_val* schema) {
        if (name == "string" || name == "number" || name == "boolean" || name == "null") return std::string(name);
        if (name == "integer") return "number";
        if (name == "array" || (name.empty() && yyjson_obj_get(schema, "items"))) return array(schema);
        if (name == "object" || (name.empty() && yyjson_obj_get(schema, "properties"))) return object(schema);
        return "any";
    }

    std::string array(yyjson_val* schema) {
        yyjson_val* items = yyjson_obj_get(schema, "items");
        yyjson_val* fixed = yyjson_is_arr(items) ? items : yyjson_obj_get(schema, "prefixItems");
        if (yyjson_arr_size(fixed) > 0) {
            std::vector<std::string> types;
            size_t i = 0, max = 0;
            yyjson_val* item = nullptr;
            yyjson_arr_foreach(fixed, i, max, item) {
                if (!is_too_long()) types.push_back(type(item));
            }
            return "[" + join(types, ", ") + "]";
        }
        bool is_union = false;
        const std::string item = type(items, &is_union);
        return is_union ? "(" + item + ")[]" : item + "[]";
    }

    std::string object(yyjson_val* schema) {
        yyjson_val* properties = yyjson_obj_get(schema, "properties");
        if (yyjson_obj_size(properties) == 0) {
            yyjson_val* others = yyjson_obj_get(schema, "additionalProperties");
            if (yyjson_is_obj(others)) return "Record<string, " + type(others) + ">";
            return properties ? "{}" : "Record<string, any>";
        }
        if (depth_ == detail_.depth) {
            leaves_out_fields_ = true;
            return "object";
        }
        std::set<std::string_view> required;
        size_t i = 0, max = 0;
        yyjson_val* key = nullptr;
        yyjson_val* value = nullptr;
        yyjson_arr_foreach(yyjson_obj_get(schema, "required"), i, max, value) {
            if (yyjson_is_str(value)) required.insert(yyjson_get_str(value));
        }

        ++depth_;
        std::vector<Property> shown;
        size_t more = 0;
        for (const bool is_required : {true, false}) {
            yyjson_obj_foreach(properties, i, max, key, value) {
                const std::string_view name = yyjson_get_str(key);
                if (required.count(name) != is_required) continue;
                if (is_too_long() || name.size() > kMostNameBytes) {
                    ++more;
                    continue;
                }
                std::string text = (ts_is_name(name) ? std::string(name) : ts_json(key)) + (is_required ? ": " : "?: ");
                used_ += text.size() + 2;
                text += type(value) + ";";
                shown.push_back({std::move(text), comment(value)});
            }
        }
        if (more > 0) {
            leaves_out_fields_ = true;
            shown.push_back({"/* " + std::to_string(more) + " more " + field_ + (more == 1 ? " */" : "s */"), ""});
        }
        const std::string out = lay_out(shown);
        --depth_;
        return out;
    }

    // On one line, or with a line for each if there is something to say about one. A line comment can have any text
    // without line breaks.
    std::string lay_out(const std::vector<Property>& properties) const {
        const bool on_lines = std::any_of(properties.begin(), properties.end(), [](const Property& p) {
            return !p.comment.empty() || p.text.find('\n') != std::string::npos;
        });
        const std::string margin(static_cast<size_t>(2 * depth_), ' ');
        std::string out = "{";
        for (const auto& p : properties) {
            out += (on_lines ? "\n" + margin : " ") + p.text;
            if (!p.comment.empty()) out += " // " + p.comment;
        }
        if (on_lines) return out + "\n" + margin.substr(2) + "}";
        if (out.ends_with(';')) out.pop_back();
        return out + " }";
    }

    std::string comment(yyjson_val* schema) {
        const std::string words = description(schema);
        if (words.empty()) return "";
        if (detail_.comment == 0) {
            leaves_out_words_ = true;
            return "";
        }
        std::string line = ts_line(words, detail_.comment);
        used_ += line.size() + 4;
        return line;
    }

    // Its own, or that of the definition it stands for.
    std::string description(yyjson_val* schema) const {
        for (int i = 0; i < 5 && schema; ++i) {
            if (std::string words = json_str(schema, "description"); !words.empty()) return words;
            yyjson_val* all = yyjson_obj_get(schema, "allOf");
            schema = yyjson_arr_size(all) == 1 ? yyjson_arr_get_first(all) : definition(schema);
        }
        return "";
    }

    // What a "$ref" such as "#/$defs/State" refers to, if it is in the same schema.
    yyjson_val* definition(yyjson_val* schema) const {
        const std::string ref = json_str(schema, "$ref");
        if (!ref.starts_with('#')) return nullptr;
        yyjson_val* found = root_;
        for (size_t at = 1; at < ref.size() && found;) {
            const size_t end = std::min(ref.find('/', at + 1), ref.size());
            std::string key = ref.substr(at + 1, end - at - 1);
            for (const auto& [code, sign] : {std::pair{"~1", "/"}, std::pair{"~0", "~"}}) {
                for (size_t i = 0; (i = key.find(code, i)) != std::string::npos; ++i) key.replace(i, 2, sign);
            }
            found = yyjson_obj_get(found, key.c_str());
            at = end;
        }
        return found;
    }

    yyjson_val* root_;
    const TsDetail detail_;
    const size_t most_bytes_;
    const char* const field_;
    size_t used_ = 0;
    int level_ = 0, depth_ = 0;
    bool leaves_out_fields_ = false, leaves_out_words_ = false;
    std::vector<yyjson_val*> open_;  // the definitions that we are inside of
};

struct TsType {
    std::string text;
    bool leaves_something_out = false;  // that `verbose` would show
};

// If one of the details is too long, the next one is tried.
TsType ts_type(yyjson_val* schema, std::span<const TsDetail> details, size_t most_bytes, const char* field, bool with_words) {
    TsType out;
    for (const TsDetail& detail : details) {
        TsTypeWriter writer(schema, detail, most_bytes, field);
        out.text = writer.type(schema);
        out.leaves_something_out = writer.leaves_out_fields() || (with_words && writer.leaves_out_words());
        if (!writer.is_too_long()) break;
    }
    return out;
}

constexpr size_t kTsMostInFull = 16000;  // bytes of a type

TsType ts_parameters(std::string_view schema_json, bool verbose) {
    static constexpr TsDetail kBrief[] = {{80, 20, 8}, {40, 20, 8}, {0, 20, 8}, {0, 10, 2}, {0, 5, 1}};
    static constexpr TsDetail kFull[] = {{1000, 500, 20}, {200, 200, 20}, {80, 100, 8}, {0, 20, 2}};
    yyjson_doc* doc = yyjson_read(schema_json.data(), schema_json.size(), 0);
    if (!doc) return {"Record<string, any>"};
    TsType out = verbose ? ts_type(yyjson_doc_get_root(doc), kFull, kTsMostInFull, "parameter", true)
                         : ts_type(yyjson_doc_get_root(doc), kBrief, 1600, "parameter", true);
    yyjson_doc_free(doc);
    return out;
}

// What a script gets from a tool. Few tools say so.
TsType ts_result(std::string_view schema_json, bool verbose) {
    static constexpr TsDetail kBrief[] = {{0, 10, 4}, {0, 5, 2}, {0, 5, 1}};
    static constexpr TsDetail kFull[] = {{200, 100, 10}, {80, 50, 6}, {0, 20, 3}};
    yyjson_doc* doc = yyjson_read(schema_json.data(), schema_json.size(), 0);
    if (!doc) return {"any"};
    yyjson_val* properties = yyjson_obj_get(yyjson_doc_get_root(doc), "properties");
    yyjson_val* wrapped = yyjson_obj_size(properties) == 1 ? yyjson_obj_get(properties, "result") : nullptr;
    const std::string kind = json_str(wrapped, "type");
    TsType out{"any"};
    // A simple value in there arrives as its text. See read_mcp_content().
    if (!wrapped || kind == "array" || kind == "object") {
        out = verbose ? ts_type(yyjson_doc_get_root(doc), kFull, kTsMostInFull, "field", true)
                      : ts_type(yyjson_doc_get_root(doc), kBrief, 400, "field", false);
    }
    yyjson_doc_free(doc);
    return out;
}

// --- The search ---

// The words of a name or a text in lower case. "getJiraIssue" has three.
std::vector<std::string> search_split(std::string_view text) {
    std::vector<std::string> words;
    bool in_word = false, after_small = false;
    for (const char ch : text) {
        const auto c = static_cast<unsigned char>(ch);
        if (c < 0x80 && !std::isalnum(c)) {
            in_word = false;
            continue;
        }
        if (!in_word || (after_small && std::isupper(c))) words.emplace_back();
        in_word = true;
        after_small = !std::isupper(c);
        words.back().push_back(static_cast<char>(std::tolower(c)));
    }
    return words;
}

std::string search_glue(const std::vector<std::string>& words) {
    std::string out;
    for (const auto& word : words) out += word;
    return out;
}

// A word without its ending, so that "issues" finds "issue" and "created" finds "create".
std::string_view search_stem(std::string_view word) {
    const auto cut = [&](std::string_view ending, size_t left) {
        if (!word.ends_with(ending) || word.size() < ending.size() + left) return false;
        word.remove_suffix(ending.size());
        return true;
    };
    if (!cut("ies", 4) && !cut("ing", 4) && !cut("ed", 4) && !word.ends_with("ss") && !word.ends_with("us") && !word.ends_with("is")) {
        if (word.ends_with("ches") || word.ends_with("shes") || word.ends_with("sses") || word.ends_with("xes")) cut("es", 2);
        else cut("s", 2);
    }
    cut("e", 4);
    return word;
}

// 3 if a text has this word, 2 if one of its words starts with it, 1 if it is somewhere inside, and otherwise 0.
int search_find(std::string_view stem, const std::vector<std::string>& words) {
    int best = 0;
    for (const auto& word : words) {
        if (word.starts_with(stem)) {
            const size_t rest = word.size() - stem.size();
            if (rest <= (stem.size() > 3 ? 3 : 0) || (rest == 1 && word.back() == 's')) return 3;
            if (stem.size() > 2) best = 2;
        } else if (stem.size() > 3 && word.find(stem) != std::string::npos) {
            best = std::max(best, 1);
        }
    }
    return best;
}

// One of the words that somebody looks for.
struct SearchWord {
    std::string whole;               // "createissue"
    std::vector<std::string> parts;  // "create" and "issue"
};

std::vector<SearchWord> search_words(std::string_view query) {
    static const std::set<std::string_view> kEmptyWords = {
        "a", "an", "all", "and", "any", "by", "can", "do", "for", "from", "how", "i", "in", "is", "it", "me",
        "my", "of", "on", "or", "that", "the", "to", "which", "with", "mcp", "tool", "tools"};
    std::vector<SearchWord> words, empty_words;
    std::string one;
    const auto add = [&] {
        SearchWord word{to_lower(one), search_split(one)};
        one.clear();
        const auto is_same = [&](const SearchWord& other) { return other.whole == word.whole; };
        if (word.whole.empty() || std::any_of(words.begin(), words.end(), is_same)) return;
        (kEmptyWords.count(word.whole) ? empty_words : words).push_back(std::move(word));
    };
    for (const char c : utf8_prefix(query, 1000)) {
        if (static_cast<unsigned char>(c) >= 0x80 || std::isalnum(static_cast<unsigned char>(c))) one.push_back(c);
        else add();
    }
    add();
    return words.empty() ? empty_words : words;
}

struct SearchTool {
    std::string accessor;
    std::string_view name, server, description, schema;
    std::string_view declaration = {};  // for one that is always the same
    std::string_view output = {};       // the schema of what it returns
    int words = 0, weight = 0;          // how well it fits
};

void search_rate(SearchTool& tool, const std::vector<SearchWord>& words, const std::string& glued_query) {
    constexpr size_t kMostDescription = 2000;
    const auto name = search_split(tool.name), server = search_split(tool.server);
    const auto description = search_split(utf8_prefix(tool.description, kMostDescription));
    const std::string glued_name = search_glue(name);
    const auto rate = [&](std::string_view word) {
        const std::string_view stem = search_stem(word);
        int in_name = search_find(stem, name);
        if (in_name == 0 && stem.size() > 3 && glued_name.find(stem) != std::string::npos) in_name = 1;
        return 4 * in_name + 2 * search_find(stem, server) + search_find(stem, description);
    };
    for (const auto& word : words) {
        int best = rate(word.whole);
        if (word.parts.size() > 1) {
            int least = INT32_MAX;
            for (const auto& part : word.parts) least = std::min(least, rate(part));
            best = std::max(best, least);
        }
        tool.words += best > 0;
        tool.weight += best;
    }
    const std::string with_server = search_glue(server) + glued_name;
    if (glued_query == glued_name || glued_query == with_server || glued_query == "mcp" + with_server || glued_query == "tools" + glued_name) {
        tool.weight += 1000;
    }
}

std::string search_accessor(const std::string& server, const std::string& tool) {
    std::string out = "mcp";
    for (const std::string* name : {&server, &tool}) {
        if (ts_is_name(*name)) {
            out += "." + *name;
            continue;
        }
        yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
        yyjson_mut_doc_set_root(doc, yyjson_mut_str(doc, name->c_str()));
        out += "[" + serialize_mut(doc) + "]";
        yyjson_mut_doc_free(doc);
    }
    return out;
}

void add_session_functions(std::vector<SearchTool>& tools) {
    static constexpr std::pair<const char*, const char*> kFunctions[] = {
        {"query sql sqlite read-only tool_audit messages session_kv repo_files repo_symbols",
         "session.query(sql: string, params?: any[], limits?: { max_rows?: number }): "
         "Promise<{ columns: string[]; rows: Record<string, any>[]; truncated: boolean; duration_ms: number }>; "
         "// Read-only :memory: SQL over tool_audit, messages, session_kv, repo_files, repo_symbols\n"},
        {"querySchema sql schema tables columns",
         "session.querySchema(): { tables: Array<{ name: string; description: string; columns: Array<{ name: string; type: string }> }>; notes: string }; "
         "// Describe session.query tables\n"},
        {"promoteTool promote micro-tool save persist tool",
         "session.promoteTool(spec: { name: string; description: string; schema?: object; scope?: \"session\" | \"project\" | \"user\"; expose?: \"codemode\" | \"direct\"; read_only?: boolean; overwrite?: boolean; code: string }): Promise<any>; "
         "// Promote a reusable TS/JS micro-tool (governed by tool:promote permission)\n"},
        {"listPromotedTools list promoted micro-tools",
         "session.listPromotedTools(): Promise<any[]>; // List promoted micro-tools\n"},
        {"deletePromotedTool delete remove promoted micro-tool",
         "session.deletePromotedTool(name: string, scope?: \"session\" | \"project\" | \"user\"): Promise<{ deleted: boolean; name: string; scope: string }>; "
         "// Delete a promoted micro-tool\n"},
    };
    for (const auto& [words, declaration] : kFunctions) {
        const std::string_view text = declaration, about = words;
        tools.push_back({std::string(text.substr(0, text.find('('))), about.substr(0, about.find(' ')), "session", about, "", text});
    }
}

std::string search_names(const std::vector<std::string>& names) {
    constexpr size_t kShown = 15;
    std::string out;
    for (size_t i = 0; i < names.size() && i < kShown; ++i) out += (i > 0 ? ", " : "") + names[i];
    if (names.size() > kShown) out += " and " + std::to_string(names.size() - kShown) + " more";
    return out;
}

}  // namespace

std::string search_tools_ts_declarations(const std::vector<ToolSpec>& builtin_and_plugin_tools,
                                         const std::vector<McpToolInfo>& mcp_tools,
                                         std::string_view query,
                                         std::string_view server_filter,
                                         int max_results,
                                         bool verbose,
                                         std::set<std::string>* seen_tools) {
    const std::string server = to_lower(trim(server_filter));
    const size_t most = static_cast<size_t>(std::clamp(max_results, 1, 200));

    std::vector<SearchTool> tools;
    std::set<std::string> servers;
    if (server.empty()) {
        for (const auto& t : builtin_and_plugin_tools) tools.push_back({"tools." + t.name, t.name, "", t.description, t.input_schema_json});
    }
    for (const auto& t : mcp_tools) {
        servers.insert(t.server_name);
        if (!server.empty() && to_lower(t.server_name) != server) continue;
        tools.push_back({search_accessor(t.server_name, t.name), t.name, t.server_name, t.description, t.input_schema_json, "", t.output_schema_json});
    }
    if (server.empty()) add_session_functions(tools);
    if (tools.empty() && !server.empty()) {
        const std::vector<std::string> names(servers.begin(), servers.end());
        return "(no matching tools found: there is no MCP server with this name that has tools" +
               (names.empty() ? "" : ". Those that do: " + search_names(names)) + ")";
    }

    const std::vector<SearchWord> words = search_words(query);
    if (!words.empty()) {
        const std::string glued_query = search_glue(search_split(query));
        for (auto& tool : tools) search_rate(tool, words, glued_query);
        std::erase_if(tools, [](const SearchTool& tool) { return tool.words == 0; });
        std::stable_sort(tools.begin(), tools.end(), [](const SearchTool& a, const SearchTool& b) {
            return a.words != b.words ? a.words > b.words : a.weight > b.weight;
        });
    }
    if (tools.empty()) return "(no matching tools found)";

    // Those that don't have all the words only fill up a short list.
    constexpr size_t kEnough = 5;
    std::string out;
    std::vector<std::string> already, shortened;
    size_t listed = 0, more = 0, more_with_some_words = 0;
    for (const auto& tool : tools) {
        const bool has_all_words = tool.words == static_cast<int>(words.size());
        if (!has_all_words && listed + already.size() >= std::min(kEnough, most)) {
            ++more_with_some_words;
            continue;
        }
        // It counts as new when its server has changed it.
        const size_t digest = std::hash<std::string>{}(std::string(tool.description) + "\n" + std::string(tool.schema) + "\n" + std::string(tool.output));
        const std::string key = tool.accessor + " " + std::to_string(digest);
        if (!verbose && seen_tools && seen_tools->count(key) > 0) {
            already.push_back(tool.accessor);
            continue;
        }
        if (listed == most) {
            ++more;
            continue;
        }
        ++listed;
        if (seen_tools) seen_tools->insert(key);
        if (!tool.declaration.empty()) {
            out += tool.declaration;
            continue;
        }
        const TsType parameters = ts_parameters(tool.schema, verbose), result = ts_result(tool.output, verbose);
        if (parameters.leaves_something_out || result.leaves_something_out) shortened.push_back(tool.accessor);
        out += tool.accessor + "(args: " + parameters.text + "): Promise<" + result.text + ">; // ";
        if (!tool.server.empty()) out += "[" + std::string(tool.server) + "] ";
        out += ts_line(tool.description, verbose ? SIZE_MAX : 160) + "\n";
    }

    if (!already.empty()) {
        out += "// Already declared earlier in this session (pass verbose: true for full signatures): " + search_names(already) + "\n";
    }
    if (!shortened.empty()) out += "// verbose: true shows more about: " + search_names(shortened) + "\n";
    if (more > 0) {
        out += "// " + std::to_string(more) + (more == 1 ? " more tool matches. " : " more tools match. ") +
               (seen_tools && !verbose ? "Repeat the search to see the next ones, or narrow it.\n" : "Narrow the search, or raise max_results.\n");
    } else if (more_with_some_words > 0) {
        out += "// " + std::to_string(more_with_some_words) + (more_with_some_words == 1 ? " more tool matches" : " more tools match") +
               " only some of the words. Fewer words find them.\n";
    }
    return out;
}

}  // namespace proteus
