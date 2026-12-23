#include "tools/tools.hpp"

#include "core/bg_tracker.hpp"
#include "core/file_read.hpp"
#include "core/file_write.hpp"
#include "core/process_util.hpp"
#include "core/program.hpp"
#include "core/replay.hpp"
#include "core/utf8.hpp"
#include "llm/provider_auth.hpp"
#include "core/json_compact.hpp"
#include "security/file_rules.hpp"
#include "tools/line_search.hpp"
#include "tools/search.hpp"
#include "tools/text_format.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <initializer_list>
#include <memory>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#endif

namespace proteus {

namespace {

static std::string json_get_str(yyjson_val* obj, const char* key, const char* def = "") {
    if (!obj) return def;
    yyjson_val* v = yyjson_obj_get(obj, key);
    return yyjson_is_str(v) ? yyjson_get_str(v) : def;
}

static bool json_has_str_alias(yyjson_val* obj, std::initializer_list<const char*> keys) {
    if (!obj || !yyjson_is_obj(obj)) return false;
    for (const char* k : keys) {
        yyjson_val* v = yyjson_obj_get(obj, k);
        if (yyjson_is_str(v)) return true;
    }
    return false;
}

static std::string json_get_str_alias(yyjson_val* obj,
                                      std::initializer_list<const char*> keys,
                                      const char* def = "") {
    if (!obj || !yyjson_is_obj(obj)) return def;
    for (const char* k : keys) {
        yyjson_val* v = yyjson_obj_get(obj, k);
        if (yyjson_is_str(v)) return yyjson_get_str(v);
    }
    return def;
}

static bool json_parse_number(yyjson_val* v, double& out) {
    if (!v) return false;
    if (yyjson_is_sint(v)) {
        out = static_cast<double>(yyjson_get_sint(v));
        return true;
    }
    if (yyjson_is_uint(v)) {
        out = static_cast<double>(yyjson_get_uint(v));
        return true;
    }
    if (yyjson_is_real(v)) {
        double d = yyjson_get_real(v);
        if (!std::isfinite(d)) return false;
        out = d;
        return true;
    }
    if (yyjson_is_str(v)) {
        const char* s = yyjson_get_str(v);
        if (!s || *s == '\0') return false;
        char* end = nullptr;
        errno = 0;
        double d = std::strtod(s, &end);
        while (end && std::isspace(static_cast<unsigned char>(*end))) ++end;
        if (errno == 0 && end && end != s && *end == '\0' && std::isfinite(d)) {
            out = d;
            return true;
        }
    }
    return false;
}

static int64_t json_get_i64(yyjson_val* obj, const char* key, int64_t def = 0) {
    if (!obj) return def;
    yyjson_val* v = yyjson_obj_get(obj, key);
    if (yyjson_is_sint(v)) return yyjson_get_sint(v);
    if (yyjson_is_uint(v)) return static_cast<int64_t>(yyjson_get_uint(v));
    return def;
}

// A whole number, also as a text. Nothing if the tools can't use it.
static std::optional<int64_t> json_whole_number(yyjson_val* v) {
    if (yyjson_is_sint(v)) return yyjson_get_sint(v);
    if (yyjson_is_uint(v)) return static_cast<int64_t>(yyjson_get_uint(v));
    if (yyjson_is_real(v)) {
        const double d = yyjson_get_real(v);
        if (std::isfinite(d)) return static_cast<int64_t>(d);
    }
    if (yyjson_is_str(v) && yyjson_get_len(v) > 0) {
        char* end = nullptr;
        errno = 0;
        const long long parsed = std::strtoll(yyjson_get_str(v), &end, 10);
        while (std::isspace(static_cast<unsigned char>(*end))) ++end;
        if (errno == 0 && *end == '\0') return static_cast<int64_t>(parsed);
    }
    return std::nullopt;
}

static int64_t json_get_i64_alias(yyjson_val* obj,
                                  std::initializer_list<const char*> keys,
                                  int64_t def = 0) {
    for (const char* k : keys) {
        if (const auto number = json_whole_number(yyjson_obj_get(obj, k))) return *number;
    }
    return def;
}

static int64_t json_get_timeout_ms(yyjson_val* obj,
                                   int64_t def_ms,
                                   std::string* err_out = nullptr) {
    if (!obj || !yyjson_is_obj(obj)) return def_ms;
    auto validate = [&](const char* key, double raw_val, double scale) -> int64_t {
        if (raw_val <= 0.0) {
            if (err_out) {
                *err_out = std::string("Error: '") + key + "' must be a positive number (got " +
                           std::to_string(raw_val) + ")";
                return -1;
            }
            return def_ms;
        }
        double scaled = raw_val * scale;
        if (!std::isfinite(scaled) || scaled > 3600000.0) return 3600000;
        int64_t ms = static_cast<int64_t>(scaled + 0.5);
        if (ms < 500) ms = 500;
        return ms;
    };

    for (const char* k : {"timeout_ms", "timeout_msec"}) {
        yyjson_val* v = yyjson_obj_get(obj, k);
        if (!v || yyjson_is_null(v)) continue;
        double d = 0.0;
        if (!json_parse_number(v, d)) {
            if (err_out) {
                *err_out = std::string("Error: '") + k + "' must be a positive number";
                return -1;
            }
            return def_ms;
        }
        return validate(k, d, 1.0);
    }
    for (const char* k : {"timeout", "timeout_seconds", "timeout_sec"}) {
        yyjson_val* v = yyjson_obj_get(obj, k);
        if (!v || yyjson_is_null(v)) continue;
        double d = 0.0;
        if (!json_parse_number(v, d)) {
            if (err_out) {
                *err_out = std::string("Error: '") + k + "' must be a positive number";
                return -1;
            }
            return def_ms;
        }
        return validate(k, d, 1000.0);
    }
    return def_ms;
}

static bool key_matches_list(std::string_view key, std::initializer_list<const char*> list) {
    for (const char* s : list) {
        if (key == s) return true;
    }
    return false;
}

static bool is_known_param_or_alias(
    std::string_view key,
    std::initializer_list<std::pair<const char*, const char*>> expected_params) {
    for (const auto& [pname, _] : expected_params) {
        if (key == pname) return true;
        std::string_view p(pname);
        if (p == "path" &&
            key_matches_list(key, {"file_path", "filePath", "filename", "file", "absolute_path"})) {
            return true;
        }
        if (p == "offset" && key_matches_list(key, {"start_line", "line"})) return true;
        if (p == "limit" && key_matches_list(key, {"lines", "max_lines"})) return true;
        if (p == "content" && key_matches_list(key, {"contents", "text", "data"})) return true;
        if (p == "target" &&
            key_matches_list(key, {"old_string", "oldText", "old_str", "old"})) {
            return true;
        }
        if (p == "replacement" &&
            key_matches_list(key, {"new_string", "newText", "new_str", "new"})) {
            return true;
        }
        if (p == "command" && key_matches_list(key, {"cmd", "script"})) return true;
        if (p == "timeout_ms" &&
            key_matches_list(key, {"timeout_msec", "timeout", "timeout_seconds", "timeout_sec"})) {
            return true;
        }
    }
    return false;
}

static std::string format_missing_args_error(
    std::string_view tool_name,
    yyjson_val* args,
    std::initializer_list<std::pair<const char*, const char*>> expected_params,
    std::initializer_list<const char*> missing_params) {
    std::string out = "Error: " + std::string(tool_name) + " missing required parameter(s): ";
    bool first = true;
    for (const char* m : missing_params) {
        if (!first) out += ", ";
        out += "'";
        out += m;
        out += "'";
        first = false;
    }
    out += ".";

    if (args && yyjson_is_obj(args)) {
        std::vector<std::string> unknown;
        size_t idx = 0;
        size_t max = 0;
        yyjson_val* k = nullptr;
        yyjson_val* v = nullptr;
        yyjson_obj_foreach(args, idx, max, k, v) {
            (void)v;
            if (!yyjson_is_str(k)) continue;
            std::string_view kn(yyjson_get_str(k));
            if (!is_known_param_or_alias(kn, expected_params)) {
                unknown.emplace_back(kn);
            }
        }
        if (!unknown.empty()) {
            out += " Unknown parameter(s) received: ";
            for (size_t i = 0; i < unknown.size(); ++i) {
                if (i > 0) out += ", ";
                out += "'" + unknown[i] + "'";
            }
            out += ".";
        }
    }

    out += " Expected parameters for " + std::string(tool_name) + ": ";
    first = true;
    for (const auto& [pname, desc] : expected_params) {
        if (!first) out += "; ";
        out += pname;
        if (desc && *desc != '\0') {
            out += " (";
            out += desc;
            out += ")";
        }
        first = false;
    }
    out += ".";
    return out;
}

static bool json_get_bool(yyjson_val* obj, const char* key, bool def = false) {
    if (!obj) return def;
    yyjson_val* v = yyjson_obj_get(obj, key);
    if (yyjson_is_bool(v)) return yyjson_get_bool(v);
    return def;
}

// A parameter that tools also take under other names. The documented name comes first.
struct ToolParameter {
    std::vector<std::string> tools;
    enum class Kind { Text, Flag, Number, Any } kind;
    std::vector<const char*> names;
};

static const std::vector<ToolParameter>& tool_parameters() {
    using enum ToolParameter::Kind;
    static const std::vector<ToolParameter> all{
        {{"read", "write", "edit", "glob", "grep"}, Text, {"path", "file_path", "filePath", "filename", "file", "absolute_path"}},
        {{"read"}, Number, {"offset", "start_line", "line"}},
        {{"read"}, Number, {"limit", "lines", "max_lines"}},
        {{"write"}, Text, {"content", "contents", "text", "data"}},
        {{"edit"}, Text, {"target", "old_string", "oldText", "old_str", "old"}},
        {{"edit"}, Text, {"replacement", "new_string", "newText", "new_str", "new"}},
        {{"grep"}, Text, {"glob", "include"}},
        {{"grep"}, Flag, {"ignore_case", "-i"}},
        {{"grep"}, Number, {"context", "-C"}},
        {{"grep"}, Number, {"max_results", "head_limit"}},
        {{"shell"}, Text, {"command", "cmd", "script"}},
        {{"shell", "watch", "bg_wait"}, Any, {"timeout_ms", "timeout_msec"}},
        {{"shell", "watch", "bg_wait"}, Any, {"timeout", "timeout_seconds", "timeout_sec"}},
        {{"watch"}, Number, {"delay_ms", "delay_msec"}},
        {{"watch"}, Number, {"delay", "delay_seconds", "duration_seconds"}},
        {{"watch"}, Number, {"interval_ms", "interval_msec"}},
        {{"watch"}, Number, {"interval", "interval_seconds"}},
        {{"watch"}, Text, {"target", "task_id", "path", "id"}},
        {{"watch"}, Text, {"pattern", "glob"}},
        {{"bg_inspect", "bg_wait", "bg_cancel"}, Text, {"id", "task_id"}},
    };
    return all;
}

// Copies the arguments of a call, or one of the "edits" in them.
static yyjson_mut_val* with_usual_names(yyjson_mut_doc* doc, yyjson_val* object, const std::string& tool, bool& changed) {
    std::map<std::string, std::string> usual;  // "" for a name that the tool doesn't look at
    for (const ToolParameter& p : tool_parameters()) {
        if (std::find(p.tools.begin(), p.tools.end(), tool) == p.tools.end()) continue;
        const auto counts = [&](const char* name) {
            yyjson_val* value = yyjson_obj_get(object, name);
            switch (p.kind) {
                case ToolParameter::Kind::Text: return yyjson_is_str(value);
                case ToolParameter::Kind::Flag: return yyjson_is_bool(value);
                case ToolParameter::Kind::Number: return json_whole_number(value).has_value();
                case ToolParameter::Kind::Any: return value != nullptr && !yyjson_is_null(value);
            }
            return false;
        };
        const auto used = std::find_if(p.names.begin(), p.names.end(), counts);
        if (used == p.names.end()) continue;
        for (const char* name : p.names) usual[name] = name == *used ? p.names[0] : "";
    }

    yyjson_mut_val* out = yyjson_mut_obj(doc);
    std::set<std::string> seen;
    size_t i = 0, n = 0;
    yyjson_val* key = nullptr;
    yyjson_val* value = nullptr;
    yyjson_obj_foreach(object, i, n, key, value) {
        const std::string name(yyjson_get_str(key), yyjson_get_len(key));
        const auto known = usual.find(name);
        const std::string& shown = known == usual.end() ? name : known->second;
        // See drop_repeated_names().
        if ((shown.empty() && !name.empty()) || !seen.insert(shown).second) {
            changed = true;
            continue;
        }
        changed |= shown != name;
        yyjson_mut_val* copy = nullptr;
        if (tool == "edit" && name == "edits" && yyjson_is_arr(value)) {
            copy = yyjson_mut_arr(doc);
            size_t j = 0, m = 0;
            yyjson_val* one = nullptr;
            yyjson_arr_foreach(value, j, m, one) {
                yyjson_mut_arr_append(copy, yyjson_is_obj(one) ? with_usual_names(doc, one, tool, changed) : yyjson_val_mut_copy(doc, one));
            }
        } else {
            copy = yyjson_val_mut_copy(doc, value);
        }
        yyjson_mut_obj_add(out, yyjson_mut_strncpy(doc, shown.data(), shown.size()), copy);
    }
    return out;
}

// A name can be there twice. Then Proteus takes the first value, and other programs the last one. So only the first stays,
// at every level. Returns whether that has changed anything.
static bool drop_repeated_names(yyjson_mut_val* value) {
    bool dropped = false;
    std::vector<yyjson_mut_val*> open{value};  // no recursion, because a model can nest them as deep as it likes
    while (!open.empty()) {
        yyjson_mut_val* const at = open.back();
        open.pop_back();
        if (yyjson_mut_is_arr(at)) {
            size_t i = 0, n = 0;
            yyjson_mut_val* item = nullptr;
            yyjson_mut_arr_foreach(at, i, n, item) {
                if (yyjson_mut_is_ctn(item)) open.push_back(item);
            }
        } else if (yyjson_mut_is_obj(at)) {
            std::set<std::string_view> seen;
            yyjson_mut_obj_iter all = yyjson_mut_obj_iter_with(at);
            while (yyjson_mut_val* key = yyjson_mut_obj_iter_next(&all)) {
                yyjson_mut_val* const item = yyjson_mut_obj_iter_get_val(key);
                if (!seen.emplace(yyjson_mut_get_str(key), yyjson_mut_get_len(key)).second) {
                    (void)yyjson_mut_obj_iter_remove(&all);
                    dropped = true;
                } else if (yyjson_mut_is_ctn(item)) {
                    open.push_back(item);
                }
            }
        }
    }
    return dropped;
}

static std::string format_elapsed_suffix(int64_t elapsed_ms) {
    if (elapsed_ms < 10000) return "";
    char buf[64];
    if (elapsed_ms >= 60000) {
        int64_t total_sec = elapsed_ms / 1000;
        int64_t mins = total_sec / 60;
        int64_t secs = total_sec % 60;
        std::snprintf(buf, sizeof(buf), " [took %lldm%02llds]",
                      static_cast<long long>(mins), static_cast<long long>(secs));
    } else {
        double secs = static_cast<double>(elapsed_ms) / 1000.0;
        std::snprintf(buf, sizeof(buf), " [took %.1fs]", secs);
    }
    return buf;
}

static bool is_absolute_path(std::string_view p) {
    if (p.empty()) return false;
    if (p[0] == '/' || p[0] == '\\') return true;
    if (p.size() >= 2 && std::isalpha(static_cast<unsigned char>(p[0])) && p[1] == ':') return true;
    return false;
}

static std::vector<std::string> split_lines(std::string_view text) {
    std::vector<std::string> lines;
    size_t pos = 0;
    while (pos <= text.size()) {
        size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) {
            if (pos < text.size()) {
                std::string line(text.substr(pos));
                if (!line.empty() && line.back() == '\r') line.pop_back();
                lines.push_back(std::move(line));
            }
            break;
        }
        std::string line(text.substr(pos, nl - pos));
        if (!line.empty() && line.back() == '\r') line.pop_back();
        lines.push_back(std::move(line));
        pos = nl + 1;
    }
    return lines;
}

static std::string make_tool_diff_preview(const std::string& path,
                                          std::string_view old_text,
                                          std::string_view new_text) {
    UnifiedDiffOptions opts;
    opts.context_lines = 2;
    opts.max_changed_lines_per_side = 0;  // The TUI cuts the diff itself, and can show all of it.
    opts.max_output_bytes = 0;
    return build_unified_diff(path, old_text, new_text, opts);
}

static std::string strip_html_to_text(std::string_view html) {
    std::string out;
    out.reserve(html.size() / 2);
    bool in_tag = false;
    bool in_script = false;
    bool in_style = false;
    bool last_space = false;

    for (size_t i = 0; i < html.size(); ++i) {
        char c = html[i];
        if (!in_tag && c == '<') {
            in_tag = true;
            std::string tag_head = to_lower(html.substr(i + 1, 10));
            if (tag_head.starts_with("script")) in_script = true;
            else if (tag_head.starts_with("/script")) in_script = false;
            else if (tag_head.starts_with("style")) in_style = true;
            else if (tag_head.starts_with("/style")) in_style = false;
            else if (tag_head.starts_with("p") || tag_head.starts_with("br") ||
                     tag_head.starts_with("div") || tag_head.starts_with("li") ||
                     tag_head.starts_with("h1") || tag_head.starts_with("h2") ||
                     tag_head.starts_with("h3") || tag_head.starts_with("tr")) {
                if (!out.empty() && out.back() != '\n') out.push_back('\n');
                last_space = true;
            }
            continue;
        }
        if (in_tag) {
            if (c == '>') in_tag = false;
            continue;
        }
        if (in_script || in_style) continue;

        if (c == '&') {
            std::string_view rem = html.substr(i);
            if (rem.starts_with("&amp;"))  { out.push_back('&'); i += 4; last_space = false; continue; }
            if (rem.starts_with("&lt;"))   { out.push_back('<'); i += 3; last_space = false; continue; }
            if (rem.starts_with("&gt;"))   { out.push_back('>'); i += 3; last_space = false; continue; }
            if (rem.starts_with("&quot;")) { out.push_back('"'); i += 5; last_space = false; continue; }
            if (rem.starts_with("&nbsp;")) { out.push_back(' '); i += 5; last_space = true; continue; }
        }

        if (c == '\r') continue;
        if (c == '\n') {
            if (!out.empty() && out.back() != '\n') out.push_back('\n');
            last_space = true;
        } else if (std::isspace(static_cast<unsigned char>(c))) {
            if (!last_space) {
                out.push_back(' ');
                last_space = true;
            }
        } else {
            out.push_back(c);
            last_space = false;
        }
    }
    return trim(out);
}

static bool is_windows_host() {
#ifdef __COSMOPOLITAN__
    return IsWindows();
#elif defined(_WIN32)
    return true;
#else
    return false;
#endif
}

struct PreparedShell {
    ProgramStart start;
    std::string script_path;  // temporary file with the command, to be deleted when it has run
    std::string kind;         // see ResolvedShell
};

static Result<PreparedShell> prepare_shell(const std::string& command,
                                           const std::string& cwd,
                                           bool use_sandbox,
                                           const std::string& shell_spec,
                                           const std::string& temp_dir) {
    using R = Result<PreparedShell>;
    const ResolvedShell resolved = resolve_shell_spec(shell_spec);
    auto call = prepare_shell_call(resolved, command, temp_dir, is_windows_host());
    if (!call.ok()) return R::Err(call.error->message);
    PreparedShell shell;
    shell.kind = resolved.kind;
    shell.script_path = std::move(call.value->script_path);
    // Its input is always the null device, so that it never takes keys meant for the TUI.
    shell.start.argv = std::move(call.value->argv);
    shell.start.raw_arguments = std::move(call.value->raw_arguments);
    // Strips LLM API keys unless listed in PROTEUS_PASS_KEYS.
    shell.start.env = build_sanitized_env_storage();
    shell.start.cwd = cwd;
    if (use_sandbox && os_sandbox_supported()) {
        shell.start.before_exec = [cwd] { (void)apply_child_os_sandbox(cwd, false); };
    }
    return R::Ok(std::move(shell));
}

}  // namespace

std::string usual_tool_args(const std::string& tool_name, const std::string& args_json) {
    yyjson_doc* args = yyjson_read(args_json.data(), args_json.size(), 0);
    if (!yyjson_is_obj(yyjson_doc_get_root(args))) {
        yyjson_doc_free(args);
        return args_json;
    }
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    bool changed = false;
    yyjson_mut_doc_set_root(doc, with_usual_names(doc, yyjson_doc_get_root(args), tool_name, changed));
    // Of grep's two parameters for this, one is a word.
    if (yyjson_val* mode = yyjson_obj_get(yyjson_doc_get_root(args), "output_mode"); tool_name == "grep" && yyjson_is_str(mode)) {
        yyjson_mut_val* root = yyjson_mut_doc_get_root(doc);
        if (!yyjson_mut_is_bool(yyjson_mut_obj_get(root, "files_only"))) {
            yyjson_mut_obj_put(root, yyjson_mut_str(doc, "files_only"), yyjson_mut_bool(doc, yyjson_equals_str(mode, "files_with_matches")));
        }
        (void)yyjson_mut_obj_remove_str(root, "output_mode");
        changed = true;
    }
    changed |= drop_repeated_names(yyjson_mut_doc_get_root(doc));
    const std::string out = changed ? serialize_mut(doc) : args_json;
    yyjson_mut_doc_free(doc);
    yyjson_doc_free(args);
    return out;
}

std::string tool_call_folder(const std::string& workspace_dir, const std::string& tool_name, const std::string& args_json) {
    if (tool_name != "shell") return workspace_dir;
    yyjson_doc* args = yyjson_read(args_json.data(), args_json.size(), 0);
    const std::string cwd = json_get_str(yyjson_doc_get_root(args), "cwd");
    yyjson_doc_free(args);
    return cwd.empty() ? workspace_dir : resolve_workspace_path(workspace_dir, cwd);
}

// What a command prints. Up to 16 MB stay in memory. More goes to a file as it is, while only its
// beginning and its end stay here.
class ShellOutput {
public:
    ShellOutput(std::string folder, const PreparedShell& shell)
        : folder_(std::move(folder)),
          shell_(shell.kind),
          script_(shell.script_path.empty() ? "" : shell.start.argv.back()) {}
    ~ShellOutput() {
        if (file_) std::fclose(file_);
    }
    ShellOutput(const ShellOutput&) = delete;
    ShellOutput& operator=(const ShellOutput&) = delete;

    void add(std::string_view text) {
        size_ += text.size();
        if (size_ <= kInMemory) {
            start_ += text;
            return;
        }
        if (end_.empty()) {
            saved_ = 0;
            path_.clear();
            file_ = create_output_file(folder_, "sh", &path_);
            save(start_);
            end_ = start_.substr(start_.size() - kPart);
            start_.resize(kPart);
            start_.shrink_to_fit();
        }
        save(text);
        end_ += text;
        if (end_.size() > 2 * kPart) end_.erase(0, end_.size() - kPart);
    }

    // The end of the output, as the command has printed it.
    std::string_view last(size_t max_bytes) const { return utf8_suffix(end_.empty() ? start_ : end_, max_bytes); }

    // Output without what comes from the way that the command was started. An error message of bash begins
    // with the path of our temporary file. With `bash -c`, the name of the shell stands there.
    std::string plain(std::string_view printed) const {
        std::string out = without_exit_code_script(printed);
        for (size_t at = 0; !script_.empty() && (at = out.find(script_, at)) != std::string::npos; at += shell_.size()) {
            out.replace(at, script_.size(), shell_);
        }
        return out;
    }

    // The last lines that aren't empty, for the user to look at.
    std::string last_lines(size_t count) const {
        std::string_view end = last(4096);
        if (end.size() < size_) {
            const size_t next = end.find_first_of("\r\n") + 1;
            if (next < end.size()) end.remove_prefix(next);  // the rest of a line
        }
        std::string text = sanitize_terminal_preview(to_valid_utf8(terminal_text(plain(end))));
        std::replace(text.begin(), text.end(), '\t', ' ');
        std::string lines;
        for (std::string_view rest = text; !rest.empty() && count > 0;) {
            const size_t start = rest.rfind('\n') + 1;  // 0 for the first line
            const std::string_view line = rest.substr(start);
            if (line.find_first_not_of(' ') != std::string_view::npos) {
                lines.insert(0, std::string(line) + (lines.empty() ? "" : "\n"));
                --count;
            }
            rest = rest.substr(0, start == 0 ? 0 : start - 1);
        }
        return lines;
    }

    // Whether the file with all of the output is in this folder, or will be if a running command prints more.
    bool needs(const std::string& folder, bool running) const { return folder_ == folder && (file_ || running); }

    // The output so far as the model gets it: readable, and if it's long, shortened and with the path of a
    // file that has all of it.
    std::string shown(size_t max_chars) {
        const auto [text, saved] = readable(max_chars);
        return shorten_output(text, max_chars, saved);
    }

    // The same, but only the end of a long output. The file is in `folder`.
    std::string shown_end(size_t max_chars, const std::string& folder) {
        if (!file_ && folder != folder_) {
            folder_ = folder;
            path_.clear();
        }
        const auto [text, saved] = readable(max_chars);
        if (text.size() <= max_chars) return shorten_output(text, max_chars, saved);
        std::string_view end = utf8_suffix(text, max_chars);
        if (const size_t line = end.find('\n') + 1; line != 0 && line < end.size()) end.remove_prefix(line);
        return "... [the end of " + std::to_string(size_) + " bytes of output" + (saved.empty() ? "" : "; " + saved) +
               "] ...\n" + std::string(end);
    }

private:
    static constexpr size_t kInMemory = 16 << 20, kPart = 256 << 10;
    static constexpr uint64_t kMaxSaved = 1 << 30;

    struct Readable {
        std::string text;
        std::string saved;  // where the file is, if the text is longer than wanted
    };

    Readable readable(size_t max_chars) {
        if (end_.empty()) {
            const std::string text = terminal_text(plain(start_));
            std::string folded = collapse_repeated_lines(text);
            const bool fits = folded.size() <= max_chars;
            return {std::move(folded), fits ? "" : save_so_far(text)};
        }
        const std::string start = start_.substr(0, utf8_complete_length(start_));
        const std::string end = end_.substr(utf8_broken_start(end_));
        const std::string missing = std::to_string(size_ - start.size() - end.size());
        Readable out{clean_terminal_output(plain(start + "\n... [" + missing + " bytes left out] ...\n" + end)), ""};
        if (file_ && std::fflush(file_) != 0) broken_ = true;
        if (broken_) std::remove(path_.c_str());
        else if (!path_.empty() && access(path_.c_str(), R_OK) == 0) {
            out.saved = (saved_ < size_ ? "first GB of the output" : "full output") + (" saved to " + native_path(path_));
        }
        return out;
    }

    // Saves the output so far. A running command prints more later, and that goes to the same file.
    std::string save_so_far(const std::string& text) {
        if (path_.empty() || saved_ != size_) {
            FILE* f = path_.empty() ? create_output_file(folder_, "sh", &path_) : std::fopen(path_.c_str(), "wbe");
            const bool written = f && std::fwrite(text.data(), 1, text.size(), f) == text.size();
            if (f && (std::fclose(f) != 0 || !written)) {
                std::remove(path_.c_str());
                path_.clear();
            }
            if (!f || path_.empty()) return "";
            saved_ = size_;
        }
        return "full output saved to " + native_path(path_);
    }

    void save(std::string_view text) {
        text = text.substr(0, kMaxSaved - saved_);
        if (!file_ || text.empty()) return;
        saved_ += text.size();
        if (std::fwrite(text.data(), 1, text.size(), file_) != text.size()) broken_ = true;
    }

    std::string folder_, path_, start_, end_;
    std::string shell_, script_;  // the path that the shell got, if it got a temporary file
    uint64_t size_ = 0, saved_ = 0;
    FILE* file_ = nullptr;
    bool broken_ = false;
};

// A command that runs, and what belongs to it.
struct RunningCommand {
    std::string command;
    std::string script_path;  // see PreparedShell
    int64_t started_at_ms;
    StartedProgram program;
    PipeReader pipe;
    std::unique_ptr<ShellOutput> output;  // what it has printed so far
};

// --- Background tasks ---

namespace {

constexpr int64_t kTaskPatienceMs = 2000;    // how long a task may take to end when it's asked to
constexpr int64_t kLeavingPatienceMs = 500;  // the same when Proteus ends

}  // namespace

// A command in the background. A thread of its own reads what it prints, stops it when somebody asks
// for that, and looks after the programs that it leaves running.
struct BackgroundTask {
    std::string id;
    std::string command;
    int64_t started_at_ms = 0;
    std::thread thread;

    std::mutex mu;  // for everything below
    std::condition_variable changed;
    std::unique_ptr<ShellOutput> output;
    bool running = true;       // the shell, or whoever else can print to our pipe
    bool killed = false;
    bool detached = false;     // something it started got away, and still holds the pipe
    bool left_running = false; // it has finished, but some programs that it started still run
    bool settled = false;      // there is nothing left to stop, and the tracker knows it
    bool leaving = false;      // Proteus ends
    int exit_code = -1;
    int64_t finished_at_ms = 0;
    int64_t stop_by_ms = 0;    // 0: nobody wants to stop it

    // Stops the task and all it started: gently at first, and after `patience_ms` for good. Doesn't wait.
    void stop(int64_t patience_ms) {
        std::lock_guard<std::mutex> lock(mu);
        const int64_t by = unix_now_ms() + patience_ms;
        stop_by_ms = stop_by_ms == 0 ? by : std::min(stop_by_ms, by);
        changed.notify_all();
    }

    void look_after(StartedProgram program, PipeReader pipe, const std::string& script_path,
                    BackgroundTracker* tracker);
};

void BackgroundTask::look_after(StartedProgram program, PipeReader pipe, const std::string& script_path,
                                BackgroundTracker* tracker) {
    auto wants_to_stop = [&] {
        std::lock_guard<std::mutex> lock(mu);
        return stop_by_ms;
    };
    bool shell_runs = true, asked = false;
    int code = -1;
    // Returns whether everything has ended.
    auto stop_programs = [&](int64_t by) {
        if (!asked) program.ask_to_stop();
        asked = true;
        if (!shell_runs && !program.anything_runs()) return true;
        if (is_windows_host() || unix_now_ms() >= by) program.kill_all();
        return false;
    };

    int64_t all_ended_ms = 0;
    while (shell_runs || pipe.is_open()) {
        const int64_t by = wants_to_stop();
        if (by != 0 && stop_programs(by)) {
            if (all_ended_ms == 0) all_ended_ms = unix_now_ms();
            if (unix_now_ms() - all_ended_ms > 300) break;
        }
        pipe.read_for(by != 0 ? 10 : 50, [&](std::string_view text) {
            {
                std::lock_guard<std::mutex> lock(mu);
                output->add(text);
                if (leaving) return;
            }
            if (tracker) tracker->append_output(id, text);
        });
        if (shell_runs && program.has_ended(&code)) shell_runs = false;
    }
    if (!script_path.empty()) std::remove(script_path.c_str());

    bool left = program.anything_runs();
    for (int i = 0; i < 10 && left; ++i) {  // some helpers end a moment after the shell
        usleep(10000);
        left = program.anything_runs();
    }
    program.outlive_us();
    std::string tail;
    bool report = false;
    {
        std::lock_guard<std::mutex> lock(mu);
        running = false;
        killed = asked;
        detached = pipe.is_open();
        left_running = left;
        exit_code = code;
        finished_at_ms = unix_now_ms();
        tail = output->plain(output->last(4096));
        report = tracker && !leaving;
    }
    if (report) {
        const BgItemState state = asked ? BgItemState::Cancelled
                                  : code == 0 ? BgItemState::Completed
                                              : BgItemState::Failed;
        tracker->finish_item(id, state, code, asked ? "killed" : "exit " + std::to_string(code),
                             clean_terminal_output(tail));
    }

    asked = false;
    while (left) {
        int64_t by = 0;
        {
            std::unique_lock<std::mutex> lock(mu);
            changed.wait_for(lock, std::chrono::seconds(1), [&] { return stop_by_ms != 0 || leaving; });
            if (leaving && stop_by_ms == 0) return;
            by = stop_by_ms;
        }
        left = by != 0 ? !stop_programs(by) : program.anything_runs();
        if (by != 0 && left) usleep(10000);
    }
    std::lock_guard<std::mutex> lock(mu);
    left_running = false;
    settled = true;
    changed.notify_all();
}

ShellTaskManager::~ShellTaskManager() {
    std::lock_guard<std::mutex> lock(mu_);
    for (auto& [_, task] : tasks_) {
        bool runs = false;
        {
            std::lock_guard<std::mutex> task_lock(task->mu);
            task->leaving = true;
            runs = task->running;
            task->changed.notify_all();
        }
        if (runs) task->stop(kLeavingPatienceMs);
    }
    for (auto& [_, task] : tasks_) task->thread.join();
    tasks_.clear();
    for (const std::string& folder : folders_) remove_output_folder(folder);
}

void ShellTaskManager::delete_folder(const std::string& folder) {
    if (folder.empty()) return;
    std::lock_guard<std::mutex> lock(mu_);
    const bool needed = std::any_of(tasks_.begin(), tasks_.end(), [&](const auto& entry) {
        std::lock_guard<std::mutex> task_lock(entry.second->mu);
        return entry.second->output->needs(folder, entry.second->running);
    });
    if (needed) folders_.push_back(folder);
    else remove_output_folder(folder);
}

Result<std::string> ShellTaskManager::start_background(const std::string& command,
                                                       const std::string& cwd,
                                                       bool use_sandbox,
                                                       const std::string& label,
                                                       bool notify_on_complete,
                                                       const std::string& shell,
                                                       const std::string& output_folder) {
    using R = Result<std::string>;
    auto prepared = prepare_shell(command, cwd, use_sandbox, shell, "");
    if (!prepared.ok()) return R::Err(prepared.error->message);
    const std::string script_path = prepared.value->script_path;
    int fds[2]{-1, -1};
    if (!open_pipe(fds)) return R::Err(std::string("pipe() failed: ") + std::strerror(errno));
    ProgramStart& start = prepared.value->start;
    start.out = start.err = fds[1];
    start.own_group = start.ends_with_us = true;
    auto program = start_program(start);
    close(fds[1]);
    PipeReader pipe(fds[0]);
    if (!program.ok()) {
        if (!script_path.empty()) std::remove(script_path.c_str());
        return R::Err(program.error->message);
    }
    return R::Ok(take_over({command, script_path, unix_now_ms(), std::move(*program.value), std::move(pipe),
                            std::make_unique<ShellOutput>(output_folder, *prepared.value)},
                           label, notify_on_complete));
}

std::string ShellTaskManager::take_over(RunningCommand command, const std::string& label, bool notify_on_complete) {
    auto task = std::make_shared<BackgroundTask>();
    task->id = generate_id("bg");
    task->command = command.command;
    task->started_at_ms = command.started_at_ms;
    task->output = std::move(command.output);
    if (tracker_) {
        tracker_->register_shell(task->id, task->command, label, notify_on_complete,
                                 [weak = std::weak_ptr<BackgroundTask>(task)] {
                                     if (auto t = weak.lock()) t->stop(kTaskPatienceMs);
                                 },
                                 task->started_at_ms);
        tracker_->append_output(task->id, task->output->last(BackgroundTracker::kMaxOutputBytes));
    }
    std::lock_guard<std::mutex> lock(mu_);
    tasks_[task->id] = task;
    task->thread = std::thread([t = task.get(), command = std::move(command), tracker = tracker_]() mutable {
        t->look_after(std::move(command.program), std::move(command.pipe), command.script_path, tracker);
    });
    return task->id;
}

std::shared_ptr<BackgroundTask> ShellTaskManager::find(const std::string& task_id) const {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = tasks_.find(task_id);
    return it == tasks_.end() ? nullptr : it->second;
}

Result<std::string> ShellTaskManager::get_status(const std::string& task_id) const {
    const auto t = find(task_id);
    if (!t) return Result<std::string>::Err("Unknown background task: " + task_id);
    std::lock_guard<std::mutex> lock(t->mu);
    const int64_t end_ms = t->running ? unix_now_ms() : t->finished_at_ms;
    std::string out = "task_id: " + t->id +
                      "\nstatus: " + (t->running ? "running" : t->killed ? "killed" : "finished") +
                      "\nexit_code: " + std::to_string(t->exit_code) +
                      "\nelapsed_ms: " + std::to_string(end_ms - t->started_at_ms) +
                      "\ncommand: " + std::string(utf8_prefix(t->command, 400));
    if (t->left_running) out += "\nPrograms that it started are still running. shell_kill stops them.";
    return Result<std::string>::Ok(std::move(out));
}

Result<std::string> ShellTaskManager::get_output(const std::string& task_id, size_t max_bytes,
                                                 const std::string& folder) const {
    const auto t = find(task_id);
    if (!t) return Result<std::string>::Err("Unknown background task: " + task_id);
    std::lock_guard<std::mutex> lock(t->mu);
    return Result<std::string>::Ok(t->output->shown_end(max_bytes, folder));
}

Result<std::string> ShellTaskManager::kill_task(const std::string& task_id) {
    using R = Result<std::string>;
    const auto t = find(task_id);
    if (!t) return R::Err("Unknown background task: " + task_id);
    std::unique_lock<std::mutex> lock(t->mu);
    if (t->settled) return R::Ok("Background task " + task_id + " had already ended");
    const bool had_finished = !t->running;
    lock.unlock();
    t->stop(kTaskPatienceMs);
    lock.lock();
    if (!t->changed.wait_for(lock, std::chrono::milliseconds(kTaskPatienceMs + 3000), [&] { return t->settled; })) {
        return R::Err("Background task " + task_id + " doesn't end");
    }
    if (had_finished) return R::Ok("Stopped what background task " + task_id + " had left running");
    return R::Ok("Killed background task: " + task_id +
                 (t->detached ? "\nBut a program that it started has detached itself, and still runs." : ""));
}

std::vector<std::string> ShellTaskManager::list_ids() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<std::string> out;
    for (const auto& [k, _] : tasks_) out.push_back(k);
    return out;
}

// --- Shell Resolution & Tool Specs ---

static std::string shell_basename_lower(std::string_view p) {
    size_t sep = p.find_last_of("/\\");
    std::string base = (sep == std::string_view::npos) ? std::string(p) : std::string(p.substr(sep + 1));
    base = to_lower(base);
    if (base.size() > 4 && base.ends_with(".exe")) {
        base.resize(base.size() - 4);
    }
    return base;
}

ResolvedShell resolve_shell_spec(std::string_view spec, bool windows_host) {
    std::string raw = trim(spec);
    std::string low = to_lower(raw);

    if (low.empty() || low == "auto") {
        if (windows_host) {
            return ResolvedShell{
                "powershell.exe",
                {"-NoProfile", "-NonInteractive", "-Command"},
                "powershell",
                "powershell.exe (Windows PowerShell 5.1)",
            };
        }
        // Always default to POSIX/bash rather than $SHELL so non-POSIX user shells
        // (e.g. fish, nushell, tcsh) never break standard shell syntax.
        const char* sh = (!is_windows_host() && access("/bin/bash", X_OK) == 0) ? "/bin/bash" : "/bin/sh";
        std::string kind = (std::string_view(sh) == "/bin/bash") ? "bash" : "sh";
        return ResolvedShell{sh, {"-c"}, kind, sh};
    }

    if (low == "gash" || low == "gash.exe") {
        std::string prog = windows_host ? "gash.exe" : "gash";
        return ResolvedShell{
            prog,
            {"-c"},
            "gash",
            windows_host ? "gash.exe (bash on Windows)" : "gash",
        };
    }

    if (low == "powershell" || low == "powershell.exe") {
        return ResolvedShell{
            "powershell.exe",
            {"-NoProfile", "-NonInteractive", "-Command"},
            "powershell",
            "powershell.exe (Windows PowerShell 5.1)",
        };
    }

    if (low == "pwsh" || low == "pwsh.exe") {
        std::string prog = windows_host ? "pwsh.exe" : "pwsh";
        return ResolvedShell{
            prog,
            {"-NoProfile", "-NonInteractive", "-Command"},
            "pwsh",
            windows_host ? "pwsh.exe (PowerShell 7)" : "pwsh",
        };
    }

    if (low == "nu" || low == "nu.exe" || low == "nushell") {
        std::string prog = windows_host ? "nu.exe" : "nu";
        return ResolvedShell{
            prog,
            {"--no-config-file", "-c"},
            "nu",
            windows_host ? "nu.exe (Nushell)" : "nu (Nushell)",
        };
    }

    if (low == "cmd" || low == "cmd.exe") {
        return ResolvedShell{"cmd.exe", {"/d", "/s", "/c"}, "cmd", "cmd.exe"};
    }

    if (windows_host && (low == "bash" || low == "bash.exe" || low == "sh" || low == "sh.exe")) {
        const std::string name = low.starts_with("bash") ? "bash" : "sh";
        std::string prog = is_windows_host() ? find_windows_bash(name) : "";
        std::string label = name + " (Git Bash on Windows)";
        if (prog.empty()) {
            // Whatever PATH has, which may be the bash.exe of WSL.
            auto found = find_program(name + ".exe");
            prog = found.ok() ? *found.value : name + ".exe";
            if (is_wsl_bash(prog)) label = "bash (WSL)";
        }
        return ResolvedShell{prog, {"-c"}, name, label};
    }

    if (low == "bash" || low == "bash.exe") {
        const char* prog = (!is_windows_host() && access("/bin/bash", X_OK) == 0) ? "/bin/bash" : "bash";
        return ResolvedShell{prog, {"-c"}, "bash", prog};
    }

    // Another name or a path: the last part of it tells which shell it is.
    std::string prog = (raw.find('\\') != std::string::npos) ? normalize_slashes(raw) : raw;
    const std::string label = native_path(prog);
    std::string base = shell_basename_lower(raw);
    if (base == "powershell") {
        return ResolvedShell{prog, {"-NoProfile", "-NonInteractive", "-Command"}, "powershell", label};
    }
    if (base == "pwsh") {
        return ResolvedShell{prog, {"-NoProfile", "-NonInteractive", "-Command"}, "pwsh", label};
    }
    if (base == "cmd") {
        return ResolvedShell{prog, {"/d", "/s", "/c"}, "cmd", label};
    }
    if (base == "nu" || base == "nushell") {
        return ResolvedShell{prog, {"--no-config-file", "-c"}, "nu", label};
    }
    if (base == "gash") {
        return ResolvedShell{prog, {"-c"}, "gash", label};
    }
    if (base == "bash") {
        return ResolvedShell{prog, {"-c"}, "bash", label};
    }
    if (base == "sh" || base == "dash" || base == "ash") {
        return ResolvedShell{prog, {"-c"}, "sh", label};
    }
    if (base == "zsh") {
        return ResolvedShell{prog, {"-c"}, "zsh", label};
    }
    if (base == "fish") {
        return ResolvedShell{prog, {"-c"}, "fish", label};
    }
    return ResolvedShell{prog, {"-c"}, "custom", label};
}

ResolvedShell resolve_shell_spec(std::string_view spec) {
    return resolve_shell_spec(spec, is_windows_host());
}

Status check_shell(std::string_view option, const std::string& spec) {
    static const Choices choices{{"auto", "gash", "bash", "sh", "powershell", "pwsh", "nu", "cmd"}};
    const std::string name = trim(spec);
    if (name.empty() || find_program(resolve_shell_spec(name).program).ok()) return Status::Ok();
    if (!choices.find(name).empty()) return Status::Err(std::string(option) + ": There is no " + to_lower(name) + " on this computer.");
    std::vector<std::string> words = choices.words;
    words.push_back("the path of a shell");
    return Status::Err(std::string(option) + " can be " + list_words(words) + ". There is no \"" + sanitize_terminal_preview(name) + "\"." +
                       did_you_mean(name, choices.words));
}

ToolShell pick_tool_shell(const std::string& setting, const ProgramPlaces& places) {
    const std::string name = to_lower(trim(setting));
    if (!name.empty() && name != "auto") return {setting, ""};
    if (!places.windows) return {setting, "auto"};
    auto gash = find_program("gash.exe", places);
    if (!gash.ok()) return {setting, "auto: gash isn't on PATH"};
    return {std::move(*gash.value), "auto: gash is on PATH"};
}

ToolShell pick_tool_shell(const std::string& setting) {
    return pick_tool_shell(setting, system_program_places());
}

std::string new_shell_notice(Store& store, const ToolShell& shell, bool used_before) {
    // Whoever has named gash in the settings knows it already, also when the setting is removed later.
    if (resolve_shell_spec(shell.spec).kind != "gash" || !store.first_time("commands-run-in-gash")) return "";
    if (shell.why.empty() || !used_before) return "";
    return "Commands now run in gash, because it is on PATH. It starts much faster than PowerShell, but rules and "
           "approvals for PowerShell commands may not match there. To go back, set \"shell\": \"powershell\" in "
           "config.json.";
}

// Writes the command to a new file in `dir` and returns the full path of the file.
static Result<std::string> write_shell_script(const std::string& command, std::string dir) {
    using R = Result<std::string>;
    if (dir.empty()) dir = temp_folder();
    std::string path = join_path(normalize_slashes(dir), "proteus_" + generate_id("sh") + ".sh");
    (void)ensure_parent_dirs(path);
    char full[4096]{};
    if (realpath(dir.c_str(), full)) path = join_path(normalize_slashes(full), path.substr(path.rfind('/') + 1));

    const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    bool ok = fd >= 0;
    for (size_t written = 0; ok && written < command.size();) {
        const ssize_t n = write(fd, command.data() + written, command.size() - written);
        if (n > 0) written += static_cast<size_t>(n);
        else ok = n < 0 && errno == EINTR;
    }
    const int err = errno;
    if (fd >= 0) close(fd);
    if (ok) return R::Ok(std::move(path));
    if (fd >= 0) std::remove(path.c_str());
    return R::Err("Can't write the command to a temporary file (" + native_path(path) + "): " + std::strerror(err));
}

// PowerShell ends with 1 whenever the last command failed. This passes on the exit code of a program.
// In PowerShell 5.1, a program that ends with 0 also counts as failed if its error output is
// redirected. The first line break ends a comment, the second one follows a backtick.
static constexpr const char* kPowerShellExitCode =
    "\n\n;if(-not $?){$host.SetShouldExit($(if(Test-Path Variable:LASTEXITCODE){"
    "if($LASTEXITCODE -ne 0){$LASTEXITCODE}"
    "elseif($Error.Count -and $Error[0].FullyQualifiedErrorId -like 'NativeCommandError*'){0}"
    "else{1}}else{1}))}";

std::string without_exit_code_script(std::string_view output) {
    const std::string_view added = std::string_view(kPowerShellExitCode).substr(2);
    const std::string_view start = added.substr(0, added.find("$("));
    auto is_space = [](char c) { return std::isspace(static_cast<unsigned char>(c)) != 0; };
    std::string out;
    for (size_t at = 0; (at = output.find(start, at)) != std::string_view::npos;) {
        // PowerShell wraps the text to the width of the console.
        size_t o = at, a = 0;
        while (a < added.size() && o < output.size()) {
            if (is_space(added[a])) ++a;
            else if (is_space(output[o])) ++o;
            else if (added[a] == output[o]) ++a, ++o;
            else break;
        }
        if (a < added.size()) {
            ++at;
            continue;
        }
        while (at > 0 && (output[at - 1] == '\n' || output[at - 1] == '\r')) --at;
        out += output.substr(0, at);
        output.remove_prefix(o);
        at = 0;
    }
    return out += output;
}

Result<ShellCall> prepare_shell_call(const ResolvedShell& rs,
                                     const std::string& command,
                                     const std::string& temp_dir,
                                     bool windows_host) {
    using R = Result<ShellCall>;
    ShellCall call;
    call.argv.push_back(rs.program);

    const bool takes_a_script = rs.kind == "bash" || rs.kind == "sh" || rs.kind == "gash" ||
                                rs.kind == "zsh" || rs.kind == "fish";
    if (windows_host && takes_a_script) {
        // With -c, bash keeps a single backslash at the very end. At the end of a file it needs two for that.
        const size_t slashes = command.size() - (command.find_last_not_of('\\') + 1);
        const bool one_more = slashes % 2 == 1 && (rs.kind == "bash" || rs.kind == "sh");
        auto script = write_shell_script(one_more ? command + '\\' : command, temp_dir);
        if (!script.ok()) return R::Err(script.error->message);
        call.script_path = std::move(*script.value);
        std::string path = to_windows_shell_path(call.script_path);
        if (is_wsl_bash(rs.program) && path.size() > 2 && path[1] == ':') {
            path = std::string("/mnt/") + static_cast<char>(std::tolower(static_cast<unsigned char>(path[0]))) +
                   path.substr(2);
        }
        call.argv.push_back(std::move(path));
        return R::Ok(std::move(call));
    }

    call.argv.insert(call.argv.end(), rs.prefix_args.begin(), rs.prefix_args.end());
    if (windows_host && rs.kind == "cmd") {
        const std::string text = command.substr(0, command.find_last_not_of("\r\n") + 1);
        if (text.find_first_of("\r\n") != std::string::npos) {
            return R::Err("cmd.exe runs only the first line of a command, and this one has more. "
                          "Join the lines with & or &&, or put them into a .cmd file");
        }
        call.raw_arguments = "\"" + text + "\"";  // cmd.exe removes exactly these two quotes
        return R::Ok(std::move(call));
    }
    const bool powershell = rs.kind == "powershell" || rs.kind == "pwsh";
    call.argv.push_back(windows_host && powershell ? command + kPowerShellExitCode : command);
    return R::Ok(std::move(call));
}

std::string describe_shell_tool(std::string_view shell_spec, bool windows_host) {
    ResolvedShell rs = resolve_shell_spec(shell_spec, windows_host);
    std::string lead;
    if (windows_host && rs.kind == "gash") {
        lead = "Execute a non-interactive POSIX/bash shell command via gash on Windows "
               "(supports &&, ||, pipes, $(...), quotes, and Git for Windows Unix tools). "
               "Use forward slashes for Windows paths (e.g. C:/Users/...); do NOT use unquoted backslashes (C:\\...) or MSYS /c/... drive paths (gash is native Win32). "
               "Use POSIX commands rather than PowerShell cmdlets unless invoking `powershell.exe -NoProfile -File ...` or `-Command ...`.";
    } else if (windows_host && is_wsl_bash(rs.program)) {
        lead = "Execute a non-interactive bash command in Linux (WSL). The Windows drives are in /mnt, e.g. /mnt/c.";
    } else if (windows_host && (rs.kind == "bash" || rs.display_label == "sh (Git Bash on Windows)")) {
        lead = "Execute a non-interactive POSIX/bash shell command via Git Bash on Windows (supports &&, ||, pipes, and Unix tools).";
    } else if (rs.kind == "powershell") {
        lead = "Execute a non-interactive Windows PowerShell 5.1 command (use ';' instead of '&&').";
    } else if (rs.kind == "pwsh") {
        lead = "Execute a non-interactive PowerShell 7 (pwsh) command.";
    } else if (rs.kind == "nu") {
        lead = "Execute a non-interactive Nushell command (use Nushell syntax, e.g. `^cmd` for externals and `;` to chain).";
    } else if (rs.kind == "cmd") {
        lead = "Execute a non-interactive Windows cmd.exe command. It has to be a single line (join commands with & or &&).";
    } else if (rs.kind == "fish") {
        lead = "Execute a non-interactive fish shell command (" + rs.display_label + ").";
    } else {
        lead = "Execute a non-interactive POSIX/bash shell command (" + rs.display_label + ").";
    }
    return lead +
           " A command that isn't done after 120s goes on as a background task, and you get its ID and its output so far. "
           "Set another limit with 'timeout' (seconds) or 'timeout_ms' (milliseconds), at most 3600s. "
           "It is stopped instead if a script runs it, or if you can't use shell_output, shell_kill, and bg_wait or shell_status. "
           "What it leaves running in the background doesn't hold up the result. "
           "Set background=true to spawn a tracked background task and return its task handle immediately (auto-notifies on completion).";
}

std::string resolve_workspace_path(const std::string& workspace_dir, std::string_view input_path) {
    if (input_path.empty()) return normalize_slashes(workspace_dir);
    std::string p = normalize_slashes(std::string(input_path));
    if (p.starts_with("/zip") || is_absolute_path(p)) {
        return p;
    }
    return normalize_slashes(join_path(workspace_dir, p));
}

std::vector<ToolSpec> builtin_tool_specs(std::string_view shell_spec) {
    return {
        {
            "read",
            "Read a text file with line numbers, or pass outline=true for a declaration outline or symbol='<name>' to read a specific declaration. Supports workspace files and /zip/ bundled assets.",
            R"JSON({"type":"object","properties":{"path":{"type":"string","description":"File path (relative to workspace or absolute)"},"offset":{"type":"integer","description":"1-based starting line number (default 1)"},"limit":{"type":"integer","description":"Maximum number of lines to read (default 400)"},"outline":{"type":"boolean","description":"Return a compact line-numbered declaration outline instead of full contents (default false)"},"symbol":{"type":"string","description":"Locate and return a specific function/class/struct declaration and its body"}},"required":["path"]})JSON",
        },
        {
            "write",
            "Create or overwrite a file, automatically creating parent directories. An existing file keeps its line endings and byte order mark.",
            R"JSON({"type":"object","properties":{"path":{"type":"string","description":"Target file path"},"content":{"type":"string","description":"Full file contents to write"}},"required":["path","content"]})JSON",
        },
        {
            "edit",
            "Replace an exact target string in an existing file, or apply an atomic batch of non-overlapping edits via 'edits: [{target, replacement, replace_all?}]'. Lines you don't change keep their line endings.",
            R"JSON({"type":"object","properties":{"path":{"type":"string","description":"File path to edit"},"target":{"type":"string","description":"Exact text to replace (single-hunk mode)"},"replacement":{"type":"string","description":"Replacement text (single-hunk mode)"},"replace_all":{"type":"boolean","description":"Replace every occurrence (default false)"},"edits":{"type":"array","description":"Atomic batch of non-overlapping edits validated together against the original file","items":{"type":"object","properties":{"target":{"type":"string","description":"Exact text to replace"},"replacement":{"type":"string","description":"Replacement text"},"replace_all":{"type":"boolean","description":"Replace every occurrence of this hunk (default false)"}},"required":["target","replacement"]}}},"required":["path"]})JSON",
        },
        {
            "glob",
            "Find files matching a glob pattern. Leaves out what .gitignore names and says so. Paths in the answer are relative to the workspace.",
            R"JSON({"type":"object","properties":{"pattern":{"type":"string","description":"Glob pattern such as **/*.{cpp,hpp} or src/*.hpp"},"path":{"type":"string","description":"Optional root directory (defaults to workspace)"}},"required":["pattern"]})JSON",
        },
        {
            "grep",
            "Search the lines of files for plain text or a regex. Leaves out what .gitignore names and says so. Paths in the answer are relative to the workspace.",
            R"JSON({"type":"object","properties":{"pattern":{"type":"string","description":"Search pattern"},"path":{"type":"string","description":"Optional directory or file path (defaults to workspace)"},"glob":{"type":"string","description":"Optional filter for files, such as *.{ts,tsx} or src/**/*.py. A ! in front leaves them out"},"regex":{"type":"boolean","description":"The pattern is a regex in JavaScript syntax, not plain text (default false)"},"ignore_case":{"type":"boolean","description":"Case-insensitive match (default false)"},"context":{"type":"integer","description":"Lines to show before and after each match (default 0, at most 20)"},"files_only":{"type":"boolean","description":"Only the names of files with a match (default false)"},"max_results":{"type":"integer","description":"Maximum matches to return (default 100, at most 500)"}},"required":["pattern"]})JSON",
        },
        {
            "web_fetch",
            "Fetch a URL over HTTP/HTTPS using Proteus's embedded mbedTLS stack and return readable text.",
            R"JSON({"type":"object","properties":{"url":{"type":"string","description":"HTTP or HTTPS URL"},"max_bytes":{"type":"integer","description":"Maximum bytes to return (default 24576)"}},"required":["url"]})JSON",
        },
        {
            "shell",
            describe_shell_tool(shell_spec, is_windows_host()),
            R"JSON({"type":"object","properties":{"command":{"type":"string","description":"Command to execute"},"cwd":{"type":"string","description":"Optional working directory"},"timeout":{"type":"number","description":"Time limit in seconds (default 120, max 3600)"},"timeout_ms":{"type":"integer","description":"Time limit in milliseconds (default 120000, max 3600000)"},"background":{"type":"boolean","description":"Run as a tracked background task and return a task handle immediately (default false)"},"label":{"type":"string","description":"Optional short display label for the background tracker"},"notify":{"type":"boolean","description":"Emit a reactive completion notification when a background shell finishes (default true)"}},"required":["command"]})JSON",
        },
        {
            "shell_status",
            "Check status and exit code of a background shell task.",
            R"JSON({"type":"object","properties":{"task_id":{"type":"string","description":"Background task ID returned by shell"}},"required":["task_id"]})JSON",
        },
        {
            "shell_output",
            "Read what a background shell task has printed so far. Of long output you get the end, and the path of a file with all of it.",
            R"JSON({"type":"object","properties":{"task_id":{"type":"string","description":"Background task ID"},"max_bytes":{"type":"integer","description":"Maximum tail bytes (default 16384)"}},"required":["task_id"]})JSON",
        },
        {
            "shell_kill",
            "Stop a background shell task with everything that it started.",
            R"JSON({"type":"object","properties":{"task_id":{"type":"string","description":"Background task ID"}},"required":["task_id"]})JSON",
        },
        {
            "watch",
            "Create a local reactive watcher tracked in the background system. Kinds: 'output' (match regex/substring on a background shell or subagent output stream), 'exit' (notify when a tracked task ID or OS PID exits), 'file' (watch a file or directory + optional glob for create/modify/delete changes; in a directory, what .gitignore names is left out), or 'timer' (one-shot or recurring interval timer). Watchers emit notifications automatically without polling. Optional on_trigger='turn' binds an autonomous follow-up turn (requires explicit permission).",
            R"JSON({"type":"object","properties":{"kind":{"type":"string","enum":["output","exit","file","timer"],"description":"Watcher type: output, exit, file, or timer"},"target":{"type":"string","description":"Task ID (for output/exit), numeric PID (for exit), or file/dir path (for file)"},"pattern":{"type":"string","description":"Regex/substring pattern (for output) or filter for files such as *.{ts,tsx} or src/**/*.py (for file). A ! in front of a filter leaves them out"},"regex":{"type":"boolean","description":"The output pattern is a regex in JavaScript syntax (default true)"},"ignore_case":{"type":"boolean","description":"Case-insensitive output matching (default false)"},"from_start":{"type":"boolean","description":"For output watchers, scan already-buffered output from start (default true)"},"delay_ms":{"type":"integer","description":"Initial delay in ms for timer watchers"},"interval_ms":{"type":"integer","description":"Repeat interval in ms (timer) or poll interval in ms (file, default 500, longer if there are many files)"},"timeout_ms":{"type":"integer","description":"Optional watcher timeout in ms"},"repeat":{"type":"boolean","description":"Keep watching after first trigger up to max_triggers (default false)"},"max_triggers":{"type":"integer","description":"Max trigger count when repeat=true (default 10)"},"label":{"type":"string","description":"Optional short display label"},"notify":{"type":"boolean","description":"Emit reactive notification/wakeup when triggered (default true)"},"on_trigger":{"type":"string","enum":["notify","turn"],"description":"Action on trigger: 'notify' (default passive note) or 'turn' (autonomous follow-up turn)"},"prompt":{"type":"string","description":"Prompt template required when on_trigger='turn' (supports {{event}}, {{target}}, {{summary}}, {{match}}, {{exit_code}}, {{count}})"},"only_on_failure":{"type":"boolean","description":"For exit watchers with on_trigger='turn', only fire on non-zero exit or failure/timeout (default false)"},"max_auto_turns":{"type":"integer","description":"Hard cap on auto-turns for this watcher (default 5, clamped 1..50)"},"cooldown_ms":{"type":"integer","description":"Minimum ms between auto-turns to coalesce bursts (default 5000, min 250)"}},"required":["kind"]})JSON",
        },
        {
            "bg_list",
            "List all tracked background shells, async subagents, and watchers with live status, elapsed time, and progress.",
            R"JSON({"type":"object","properties":{"kind":{"type":"string","enum":["all","shell","subagent","watcher"],"description":"Optional kind filter (default all)"},"active_only":{"type":"boolean","description":"Only show currently running items (default false)"}}})JSON",
        },
        {
            "bg_inspect",
            "Inspect full status, metadata, recent activity/output tail, and result of a tracked background shell, async subagent, or watcher.",
            R"JSON({"type":"object","properties":{"id":{"type":"string","description":"Tracked item ID (e.g. bg_..., sa_..., w_...)"},"tail_lines":{"type":"integer","description":"Maximum recent lines to include (default 40)"}},"required":["id"]})JSON",
        },
        {
            "bg_wait",
            "Block cleanly (no polling loop) until one or more tracked background shells, async subagents, or watchers complete/trigger, or timeout_ms elapses.",
            R"JSON({"type":"object","properties":{"ids":{"type":"array","items":{"type":"string"},"description":"List of item IDs to wait on (omit to wait for any active background item)"},"id":{"type":"string","description":"Single item ID to wait on"},"mode":{"type":"string","enum":["any","all"],"description":"Wait for 'any' or 'all' specified IDs (default 'all' when multiple IDs given, else 'any')"},"timeout_ms":{"type":"integer","description":"Maximum wait duration in ms (default 30000, max 3600000)"},"timeout":{"type":"number","description":"Maximum wait duration in seconds"}}})JSON",
        },
        {
            "bg_cancel",
            "Cancel or kill a running background shell, async subagent, or watcher by ID (or pass id='all' to cancel all active background items).",
            R"JSON({"type":"object","properties":{"id":{"type":"string","description":"Tracked item ID or 'all'"}},"required":["id"]})JSON",
        },
    };
}

ShellContext shell_context_for(const std::string& workspace_dir,
                               const std::string& shell_spec,
                               std::string_view cwd_arg) {
    ShellContext ctx;
    if (!trim(shell_spec).empty()) ctx.kind = resolve_shell_spec(shell_spec).kind;
    ctx.workspace_dir = normalize_slashes(workspace_dir);
    if (!cwd_arg.empty()) ctx.cwd = resolve_workspace_path(workspace_dir, cwd_arg);
    return ctx;
}

PermissionRequest build_builtin_permission_request(const std::string& workspace_dir,
                                                   const std::string& tool_name,
                                                   const std::string& args_json,
                                                   const std::string& shell_spec) {
    PermissionRequest req;
    req.tool_name = tool_name;
    yyjson_doc* doc = yyjson_read(args_json.c_str(), args_json.size(), 0);
    yyjson_val* root = doc ? yyjson_doc_get_root(doc) : nullptr;

    if (tool_name == "read" || tool_name == "write" || tool_name == "edit" ||
        tool_name == "glob" || tool_name == "grep") {
        std::string p = json_get_str_alias(
            root, {"path", "file_path", "filePath", "filename", "file", "absolute_path"});
        req.target = resolve_workspace_path(workspace_dir, p);
        std::string asked = plain_path(req.target);
        resolve_file_request(req, workspace_dir);
        req.summary = tool_name + " " + req.target;
        if (!same_path(asked, req.target)) {
            req.summary = tool_name + " " + asked + ", which leads to " + req.target;
        } else if (!req.file.certain) {
            req.summary += ", which goes through a link that can't be followed";
        }
    } else if (tool_name == "shell") {
        req.target = json_get_str_alias(root, {"command", "cmd", "script"});
        req.summary = "Run shell command";
        req.details = req.target;
        req.shell = shell_context_for(workspace_dir, shell_spec, json_get_str(root, "cwd"));
    } else if (tool_name == "web_fetch") {
        req.target = json_get_str(root, "url");
        req.summary = "Fetch URL";
    } else if (tool_name == "watch") {
        std::string wk = to_lower(trim(json_get_str(root, "kind")));
        std::string tgt = trim(json_get_str_alias(root, {"target", "task_id", "path", "id"}));
        std::string on_trig = to_lower(trim(json_get_str(root, "on_trigger", "notify")));
        std::string target_label = tgt.empty() ? wk : (wk + ":" + tgt);
        if (on_trig == "turn") {
            std::string prompt = json_get_str(root, "prompt");
            req.tool_name = "watch:auto_turn";
            req.target = target_label + "@" + sha256_hex(prompt).substr(0, 12);
            req.summary = "Bind autonomous watcher trigger on " + target_label;
            req.details = std::move(prompt);
        } else {
            req.target = target_label;
            req.summary = "Watch " + req.target;
        }
    } else if (tool_name == "bg_list" || tool_name == "bg_inspect" ||
               tool_name == "bg_wait" || tool_name == "bg_cancel") {
        req.target = json_get_str_alias(root, {"id", "task_id"});
        req.summary = tool_name + (req.target.empty() ? "" : (" " + req.target));
    } else {
        req.target = json_get_str(root, "task_id");
        req.summary = tool_name + " " + req.target;
    }

    if (doc) yyjson_doc_free(doc);
    return req;
}

std::string why_no_search(const PermissionEngine* permissions, const std::string& workspace_dir, const std::string& tool) {
    if (!permissions || permissions->allows_at_once(build_builtin_permission_request(workspace_dir, tool, "{}"))) return "";
    return "The rules for `" + tool + "` don't allow it without a question.";
}

PermissionRequest build_verify_script_request(const PermissionEngine& permissions,
                                              const std::string& path,
                                              const std::string& content) {
    const std::string sha = sha256_hex(content);
    PermissionRequest req{
        "verify_script",
        normalize_slashes(path),
        "Run verification pipeline (sha256:" + sha.substr(0, 12) + ")",
        "sha256: " + sha + "\n\n" + sanitize_terminal_preview(utf8_prefix(content, 4096)),
    };
    bool always_asks = false;
    const PermissionEffect for_path = permissions.evaluate_with_meta(req, &always_asks);
    if (for_path != PermissionEffect::Deny && !always_asks) req.target += "@" + sha;
    return req;
}

// Cleans what `read` shows. The result says so, because writing that text back would change the file.
static ToolExecutionResult finish_read(std::string shown) {
    size_t replaced = 0;
    shown = to_valid_utf8(std::move(shown), &replaced);
    if (replaced > 0) {
        if (shown.back() != '\n') shown.push_back('\n');
        shown += "[" + std::to_string(replaced) +
                 " byte(s) above are not valid UTF-8 and are shown as \uFFFD. The file still has the "
                 "original bytes. To keep them, change it with `edit` and leave \uFFFD out of the "
                 "target and the replacement; `write` would lose them.]";
    }
    return {std::move(shown), false, "", "allow"};
}

constexpr size_t kReadWholeBytes = 8 * 1024 * 1024;     // of a larger file, `read` loads only a part
constexpr size_t kReadOutlineBytes = 64 * 1024 * 1024;  // declarations can be anywhere in the file
constexpr size_t kReadShownBytes = 48 * 1024;

// Why a file can't be read.
static std::string file_error_text(const ToolRuntime& rt, const std::string& path, const Error& error) {
    const std::string start = "Error: '" + path + "' ";
    if (error.code == ENOENT || error.code == ENOTDIR) return start + "doesn't exist. Paths are relative to " + native_path(rt.workspace_dir) + ".";
    if (error.code == EISDIR) return start + "is a folder. `glob` lists the files in it.";
    return start + "can't be read: " + error.message + ".";
}

static ToolExecutionResult run_read_tool(const ToolRuntime& rt, yyjson_val* args) {
    std::string raw_path = json_get_str_alias(
        args, {"path", "file_path", "filePath", "filename", "file", "absolute_path"});
    if (raw_path.empty()) {
        return {format_missing_args_error(
                    "read", args,
                    {{"path", "required file path"},
                     {"offset", "1-based start line, default 1"},
                     {"limit", "max lines, default 400"},
                     {"outline", "bool, return declaration outline"},
                     {"symbol", "declaration name to extract"}},
                    {"path"}),
                true, "", "allow"};
    }
    std::string path = resolve_workspace_path(rt.workspace_dir, raw_path);
    int64_t offset = json_get_i64_alias(args, {"offset", "start_line", "line"}, 1);
    int64_t limit = json_get_i64_alias(args, {"limit", "lines", "max_lines"}, 400);
    bool outline = json_get_bool(args, "outline", false);
    std::string symbol = json_get_str(args, "symbol");
    if (offset < 1) offset = 1;
    if (limit < 1) limit = 1;
    if (limit > 2000) limit = 2000;

    const bool needs_all = outline || !symbol.empty();
    std::string text;                    // whole lines: all of the file, or a part of a large one
    std::unique_ptr<LineReader> reader;  // delivers the parts. None for a file that is staged in a dry run
    FileStamp stamp;
    if (auto staged = rt.dry_run_overlay ? rt.dry_run_overlay->get_virtual_file(path) : std::nullopt) {
        text = std::move(*staged);
    } else {
        stamp = stat_file_stamp(path);
        auto opened = LineReader::open(path);
        if (!opened.ok()) return {file_error_text(rt, raw_path, *opened.error), true, "", "allow"};
        reader = std::move(*opened.value);
        const Status st = reader->read(text, needs_all ? kReadOutlineBytes : kReadWholeBytes);
        if (!st.ok()) return {file_error_text(rt, raw_path, *st.error), true, "", "allow"};
    }
    if (looks_binary(text)) {
        const size_t size = reader ? std::max(reader->size(), text.size()) : text.size();
        return {"Error: file appears to be binary (" + std::to_string(size) + " bytes)", true, "", "allow"};
    }
    const bool whole = !reader || reader->at_end();
    const std::string dry_run_note = reader ? "" : "[dry-run virtual buffer]";

    // Outline & symbol modes never count as full reads for the overwrite guard.
    if (needs_all) {
        if (!whole) {
            return {"Error: '" + raw_path + "' is larger than 64 MiB. Find the place with `grep`, and read it with 'offset' and 'limit'.",
                    true, "", "allow"};
        }
        const auto lines = split_lines(text);
        auto found = outline ? Result<std::string>::Ok(extract_file_outline(raw_path, lines))
                             : extract_file_symbol(raw_path, lines, symbol);
        if (!found.ok()) return {"Error: " + found.error->message, true, "", "allow"};
        return finish_read(*found.value + (reader ? "" : "\n" + dry_run_note));
    }

    // Lines are counted from 1. How many a large file has isn't known.
    const auto count_lines_in = [](std::string_view part) {
        const auto breaks = static_cast<size_t>(std::count(part.begin(), part.end(), '\n'));
        return breaks + (part.empty() || part.ends_with('\n') ? 0 : 1);
    };
    const size_t total = whole ? count_lines_in(text) : 0;
    const std::string sha = reader && whole ? sha256_hex(text) : "";
    const size_t first = static_cast<size_t>(offset);
    size_t last = first + static_cast<size_t>(limit) - 1;
    const auto after_the_end = [&](size_t lines) -> ToolExecutionResult {
        return {"(EOF: file has " + std::to_string(lines) + " lines)" + (reader ? "" : " " + dry_run_note), false, "", "allow"};
    };
    if (whole && first > total) {
        if (reader && total == 0 && rt.read_ledger && stamp.valid) rt.read_ledger->record_read(path, stamp, sha, 1, 0, 0, text);
        return after_the_end(total);
    }
    if (whole) last = std::min(last, total);

    if (reader && rt.read_ledger && rt.enable_feedback && stamp.valid &&
        rt.read_ledger->check_and_mark_repeated_read(path, stamp, sha, first, last)) {
        std::string note = "Not shown again: lines " + std::to_string(first) + "-" +
                           std::to_string(last) + " of " + raw_path +
                           " are already in context and unchanged (call read once more to force re-display).";
        return {rt.session_tag.empty() ? note : wrap_harness_note(rt.session_tag, "note", note),
                false, "", "allow"};
    }

    std::string out;
    std::vector<std::pair<size_t, size_t>> complete;  // the lines that are shown without a gap
    size_t number = 0;                                // the last line looked at
    size_t shown_to = 0;
    bool more = false;
    bool full = false;
    bool line_goes_on = false;  // a line so long that it comes in several parts
    const int64_t deadline_ms = unix_now_ms() + rt.search_limits.max_ms;
    while (true) {
        const bool last_part = !reader || reader->at_end();
        for (size_t at = 0; at < text.size() && !more;) {
            const TextLine line = line_at(text, at);
            at = line.next;
            if (std::exchange(line_goes_on, !last_part && text[line.next - 1] != '\n')) continue;
            if (++number < first) continue;
            bool shortened = false;
            std::string shown = std::to_string(number) + ": " +
                                line_start(std::string_view(text).substr(line.start, line.end - line.start), shortened) + "\n";
            if (line_goes_on) shown.insert(shown.rfind('[') + 1, "more than ");
            full = number <= last && !out.empty() && out.size() + shown.size() > kReadShownBytes;
            more = full || number > last;
            if (more) break;
            out += shown;
            shown_to = number;
            if (shortened) continue;
            if (complete.empty() || complete.back().second + 1 != number) complete.emplace_back(number, number);
            complete.back().second = number;
        }
        if (more || last_part) break;
        if (rt.should_cancel && rt.should_cancel()) return {"Error: interrupted", true, "", "allow"};
        if (number < first && unix_now_ms() > deadline_ms) {
            return {"Error: out of time after " + std::to_string(number) + " lines. Line " + std::to_string(first) + " comes later in the file.",
                    true, "", "allow"};
        }
        text.clear();
        if (const Status st = reader->read(text, kReadWholeBytes); !st.ok()) {
            return {file_error_text(rt, raw_path, *st.error), true, "", "allow"};
        }
    }
    if (shown_to == 0) return after_the_end(number);

    if (full) out += "...(truncated at 48 KiB)\n";
    if (more) {
        out += "[Showing lines " + std::to_string(first) + "-" + std::to_string(shown_to);
        if (whole) {
            out += " of " + std::to_string(total) + "]";
        } else {
            const size_t tenths = reader->size() * 10 / (1024 * 1024);
            out += "; there are more. The file has " + std::to_string(tenths / 10) + "." + std::to_string(tenths % 10) + " MiB]";
        }
    }
    if (!reader) out += (out.ends_with('\n') ? "" : "\n") + dry_run_note;

    if (reader && rt.read_ledger && stamp.valid) {
        const size_t lines = whole ? total : more ? SIZE_MAX : number;
        const std::string_view content = whole ? std::string_view(text) : "";
        if (complete.empty()) complete.emplace_back(1, 0);  // no line is known completely
        for (const auto& [from, to] : complete) rt.read_ledger->record_read(path, stamp, sha, from, to, lines, content);
    }
    return finish_read(std::move(out));
}

// Whether an answer about another call may quote this file.
static bool may_show_file(const ToolRuntime& rt, const std::string& path) { return !rt.permissions || rt.permissions->may_show(path, rt.workspace_dir); }

static std::string closest_lines(const ToolRuntime& rt, const std::string& path, const std::string& content, const std::string& target) {
    return may_show_file(rt, path) ? find_closest_match_hint(content, target)
                                   : "The closest lines aren't shown, because a rule for `read` covers this file.";
}

static ToolExecutionResult run_write_tool(const ToolRuntime& rt, yyjson_val* args) {
    std::string raw_path = json_get_str_alias(
        args, {"path", "file_path", "filePath", "filename", "file", "absolute_path"});
    bool has_content = json_has_str_alias(args, {"content", "contents", "text", "data"});
    std::string content = json_get_str_alias(args, {"content", "contents", "text", "data"});
    if (raw_path.empty() || !has_content) {
        auto expected = std::initializer_list<std::pair<const char*, const char*>>{
            {"path", "required target file path"},
            {"content", "required full file contents"}};
        if (raw_path.empty() && !has_content) {
            return {format_missing_args_error("write", args, expected, {"path", "content"}),
                    true, "", "allow"};
        }
        if (raw_path.empty()) {
            return {format_missing_args_error("write", args, expected, {"path"}),
                    true, "", "allow"};
        }
        return {format_missing_args_error("write", args, expected, {"content"}),
                true, "", "allow"};
    }
    std::string path = resolve_workspace_path(rt.workspace_dir, raw_path);

    // Models leave out \r and the byte order mark, so what the file had is put back in.
    std::string kept;
    auto wrote = [&](const char* verb) {
        return verb + std::to_string(content.size()) + " bytes to " + raw_path +
               (kept.empty() ? "" : " (kept its " + kept + ")");
    };

    if (rt.dry_run_overlay) {
        bool already_staged = rt.dry_run_overlay->has_virtual_file(path);
        std::string old_content;
        bool existed_orig = false;
        FileStamp orig_stamp;
        if (already_staged) {
            old_content = *rt.dry_run_overlay->get_virtual_file(path);
        } else {
            // Write-before-read guard still protects unread/stale real files on first touch.
            if (rt.read_ledger) {
                auto guard = rt.read_ledger->check_write_allowed(path);
                if (!guard.ok()) {
                    return {"Error: " + guard.error->message, true, "", "allow"};
                }
            }
            orig_stamp = stat_file_stamp(path);
            if (auto prev = read_regular_file(path, SIZE_MAX); prev.ok()) {
                existed_orig = true;
                old_content = std::move(*prev.value);
            }
        }
        content = keep_text_format(old_content, std::move(content), kept);
        Status st = rt.dry_run_overlay->set_virtual_file(path, old_content, existed_orig,
                                                         orig_stamp, content);
        if (!st.ok()) {
            return {"Error: " + st.error->message, true, "", "allow"};
        }
        std::string msg = wrote("[dry-run] Would write ");
        std::string diff = make_tool_diff_preview(raw_path, old_content, content);
        return {std::move(msg), false, std::move(diff), "allow"};
    }

    // Write-before-read guard protects against accidentally clobbering unread/stale files.
    if (rt.read_ledger) {
        auto guard = rt.read_ledger->check_write_allowed(path);
        if (!guard.ok()) {
            return {"Error: " + guard.error->message, true, "", "allow"};
        }
    }

    std::string old_content;
    if (auto prev = read_regular_file(path, SIZE_MAX); prev.ok()) {
        old_content = std::move(*prev.value);
    }
    content = keep_text_format(old_content, std::move(content), kept);

    auto mk = ensure_parent_dirs(path);
    if (!mk.ok()) return {"Error: " + mk.error->message, true, "", "allow"};
    Status written = write_whole_file(path, content);
    if (!written.ok()) return {"Error: " + written.error->message, true, "", "allow"};

    if (rt.read_ledger) {
        rt.read_ledger->record_harness_write(path, content);
    }

    std::string msg = wrote("Wrote ");
    if (rt.syntax_checker && rt.enable_feedback) {
        std::string note = rt.syntax_checker->check_and_format_note(rt.workspace_dir, path, may_show_file(rt, path));
        if (!note.empty()) {
            msg += "\n" + (rt.session_tag.empty() ? note
                                                  : wrap_harness_note(rt.session_tag, "note", note));
        }
    }

    std::string diff = make_tool_diff_preview(raw_path, old_content, content);
    return {std::move(msg), false, std::move(diff), "allow"};
}

static ToolExecutionResult run_edit_tool(const ToolRuntime& rt, yyjson_val* args) {
    const std::initializer_list<std::pair<const char*, const char*>> expected_params = {
        {"path", "required file path"},
        {"target", "exact text to replace (single-hunk mode)"},
        {"replacement", "replacement text (single-hunk mode)"},
        {"replace_all", "bool, replace all occurrences (default false)"},
        {"edits", "array of {target, replacement} for atomic batch edit"}};

    std::string raw_path = json_get_str_alias(
        args, {"path", "file_path", "filePath", "filename", "file", "absolute_path"});
    if (raw_path.empty()) {
        return {format_missing_args_error("edit", args, expected_params, {"path"}),
                true, "", "allow"};
    }

    yyjson_val* edits_val = yyjson_obj_get(args, "edits");
    bool has_edits_field = (edits_val != nullptr && !yyjson_is_null(edits_val));
    std::string target_raw =
        json_get_str_alias(args, {"target", "old_string", "oldText", "old_str", "old"});
    bool has_repl =
        json_has_str_alias(args, {"replacement", "new_string", "newText", "new_str", "new"});
    std::string replacement_raw =
        json_get_str_alias(args, {"replacement", "new_string", "newText", "new_str", "new"});
    bool replace_all = json_get_bool(args, "replace_all", false);

    if (!has_edits_field) {
        bool has_target = !target_raw.empty();
        if (!has_target && !has_repl) {
            return {format_missing_args_error("edit", args, expected_params,
                                              {"target", "replacement"}),
                    true, "", "allow"};
        }
        if (!has_target) {
            return {format_missing_args_error("edit", args, expected_params, {"target"}),
                    true, "", "allow"};
        }
        if (!has_repl) {
            return {format_missing_args_error("edit", args, expected_params, {"replacement"}),
                    true, "", "allow"};
        }
    } else if (!target_raw.empty()) {
        return {"Error: provide either 'edits' (batch mode) or 'target'/'replacement' (single-hunk mode), not both. No edit was applied; the file is unchanged.",
                true, "", "allow"};
    }

    std::string path = resolve_workspace_path(rt.workspace_dir, raw_path);
    std::string orig;
    FileStamp orig_stamp;
    bool edit_from_virtual = false;
    if (rt.dry_run_overlay) {
        if (auto vf = rt.dry_run_overlay->get_virtual_file(path); vf.has_value()) {
            edit_from_virtual = true;
            orig = std::move(*vf);
        }
    }
    if (!edit_from_virtual) {
        if (rt.dry_run_overlay) orig_stamp = stat_file_stamp(path);
        auto orig_res = read_regular_file(path, SIZE_MAX);
        if (!orig_res.ok()) return {file_error_text(rt, raw_path, *orig_res.error), true, "", "allow"};
        orig = std::move(*orig_res.value);
    }
    const EditableText editable(orig);
    const std::string& orig_lf = editable.text();

    std::vector<TextEdit> text_edits;
    bool batch_mode = false;

    if (has_edits_field) {
        batch_mode = true;
        if (!yyjson_is_arr(edits_val) || yyjson_arr_size(edits_val) == 0) {
            return {"Error: 'edits' must be a non-empty array of {target, replacement} objects. No edit was applied; the file is unchanged.",
                    true, "", "allow"};
        }

        struct PlannedEdit {
            size_t index = 0;
            size_t start = 0;
            size_t end = 0;
            std::string replacement_lf;
        };
        std::vector<PlannedEdit> planned;
        std::vector<std::string> errors;
        size_t n = yyjson_arr_size(edits_val);
        planned.reserve(n);

        auto format_dup_locations = [&](std::string_view needle) -> std::string {
            size_t occ = 0;
            size_t pos = 0;
            std::vector<size_t> line_nums;
            size_t cur_line = 1;
            size_t scan_pos = 0;
            while (true) {
                size_t f = orig_lf.find(needle, pos);
                if (f == std::string::npos) break;
                ++occ;
                if (line_nums.size() < 5) {
                    while (scan_pos < f) {
                        if (orig_lf[scan_pos] == '\n') ++cur_line;
                        ++scan_pos;
                    }
                    line_nums.push_back(cur_line);
                }
                pos = f + std::max<size_t>(1, needle.size());
            }
            std::string s = std::to_string(occ) + " occurrences at lines ";
            for (size_t li = 0; li < line_nums.size(); ++li) {
                if (li > 0) s += ", ";
                s += std::to_string(line_nums[li]);
            }
            if (occ > line_nums.size()) s += ", ...";
            return s;
        };

        for (size_t i = 0; i < n; ++i) {
            yyjson_val* item = yyjson_arr_get(edits_val, i);
            std::string prefix = "edits[" + std::to_string(i) + "]: ";
            if (!yyjson_is_obj(item)) {
                errors.push_back(prefix + "must be an object with 'target' and 'replacement'");
                continue;
            }
            std::string t_raw =
                json_get_str_alias(item, {"target", "old_string", "oldText", "old_str", "old"});
            bool item_has_repl =
                json_has_str_alias(item, {"replacement", "new_string", "newText", "new_str", "new"});
            std::string r_raw =
                json_get_str_alias(item, {"replacement", "new_string", "newText", "new_str", "new"});
            bool item_replace_all = json_get_bool(item, "replace_all", replace_all);
            if (t_raw.empty()) {
                errors.push_back(prefix + "'target' must be non-empty");
                continue;
            }
            if (!item_has_repl) {
                errors.push_back(prefix + "'replacement' is required");
                continue;
            }
            std::string t_lf = editable.normalize(t_raw);
            std::string r_lf = editable.normalize(r_raw);
            if (t_lf.empty()) {
                errors.push_back(prefix + "'target' must be non-empty");
                continue;
            }
            if (t_lf == r_lf) {
                errors.push_back(prefix + "no-op edit ('target' and 'replacement' are identical)");
                continue;
            }
            size_t first = orig_lf.find(t_lf);
            if (first == std::string::npos) {
                std::string msg = prefix + "target string not found in " + raw_path;
                std::string hint = closest_lines(rt, path, orig_lf, t_lf);
                if (!hint.empty()) msg += "\n" + hint;
                errors.push_back(std::move(msg));
                continue;
            }
            if (item_replace_all) {
                size_t pos = first;
                while (pos != std::string::npos) {
                    planned.push_back(PlannedEdit{i, pos, pos + t_lf.size(), r_lf});
                    pos = orig_lf.find(t_lf, pos + t_lf.size());
                }
                continue;
            }
            if (orig_lf.find(t_lf, first + 1) != std::string::npos) {
                errors.push_back(prefix + "target string appears multiple times (" +
                                 format_dup_locations(t_lf) + ") in " + raw_path +
                                 "; provide more surrounding context or set replace_all=true");
                continue;
            }
            planned.push_back(PlannedEdit{i, first, first + t_lf.size(), std::move(r_lf)});
        }

        std::sort(planned.begin(), planned.end(), [](const PlannedEdit& a, const PlannedEdit& b) {
            if (a.start != b.start) return a.start < b.start;
            if (a.end != b.end) return a.end < b.end;
            return a.index < b.index;
        });
        size_t max_end = 0;
        size_t max_end_idx = 0;
        for (size_t k = 0; k < planned.size(); ++k) {
            if (k > 0 && planned[k].start < max_end) {
                errors.push_back("edits[" + std::to_string(max_end_idx) +
                                 "] and edits[" + std::to_string(planned[k].index) +
                                 "]: overlapping target spans");
            }
            if (k == 0 || planned[k].end > max_end) {
                max_end = planned[k].end;
                max_end_idx = planned[k].index;
            }
        }

        if (!errors.empty()) {
            std::string err =
                "Error: edit failed; no edit was applied and the file is unchanged.\n";
            for (const auto& e : errors) {
                err += "- " + e + "\n";
            }
            return {std::move(err), true, "", "allow"};
        }

        for (auto& pe : planned) {
            text_edits.push_back({pe.start, pe.end, std::move(pe.replacement_lf)});
        }
    } else {
        std::string target_lf = editable.normalize(target_raw);
        std::string replacement_lf = editable.normalize(replacement_raw);
        if (target_lf.empty()) {
            return {"Error: 'target' must be non-empty. No edit was applied; the file is unchanged.",
                    true, "", "allow"};
        }
        if (target_lf == replacement_lf) {
            return {"Error: no-op edit ('target' and 'replacement' are identical). No edit was applied; the file is unchanged.",
                    true, "", "allow"};
        }

        size_t first = orig_lf.find(target_lf);
        if (first == std::string::npos) {
            std::string msg = "Error: target string not found in " + raw_path + ".";
            std::string hint = closest_lines(rt, path, orig_lf, target_lf);
            if (!hint.empty()) msg += "\n" + hint;
            msg += "\nNo edit was applied; the file is unchanged.";
            return {std::move(msg), true, "", "allow"};
        }

        if (replace_all) {
            for (size_t pos = first; pos != std::string::npos;
                 pos = orig_lf.find(target_lf, pos + target_lf.size())) {
                text_edits.push_back({pos, pos + target_lf.size(), replacement_lf});
            }
        } else {
            if (orig_lf.find(target_lf, first + 1) != std::string::npos) {
                size_t occ = 0;
                size_t pos = 0;
                std::vector<size_t> line_nums;
                size_t cur_line = 1;
                size_t scan_pos = 0;
                while (true) {
                    size_t f = orig_lf.find(target_lf, pos);
                    if (f == std::string::npos) break;
                    ++occ;
                    if (line_nums.size() < 5) {
                        while (scan_pos < f) {
                            if (orig_lf[scan_pos] == '\n') ++cur_line;
                            ++scan_pos;
                        }
                        line_nums.push_back(cur_line);
                    }
                    pos = f + std::max<size_t>(1, target_lf.size());
                }
                std::string locs = std::to_string(occ) + " occurrences at lines ";
                for (size_t li = 0; li < line_nums.size(); ++li) {
                    if (li > 0) locs += ", ";
                    locs += std::to_string(line_nums[li]);
                }
                if (occ > line_nums.size()) locs += ", ...";
                return {"Error: target string appears multiple times (" + locs +
                            ") in " + raw_path +
                            "; provide more surrounding context or set replace_all=true. No edit was applied; the file is unchanged.",
                        true, "", "allow"};
            }
            text_edits.push_back({first, first + target_lf.size(), std::move(replacement_lf)});
        }
    }

    const size_t count = text_edits.size();
    std::string updated = editable.apply(text_edits);

    if (rt.dry_run_overlay) {
        Status st = rt.dry_run_overlay->set_virtual_file(path, orig, /*existed_originally=*/true,
                                                         orig_stamp, updated);
        if (!st.ok()) {
            return {"Error: " + st.error->message, true, "", "allow"};
        }
        std::string diff = make_tool_diff_preview(raw_path, orig, updated);
        size_t added_lines = 0;
        size_t removed_lines = 0;
        for (const auto& dl : split_lines(diff)) {
            if (dl.starts_with("+") && !dl.starts_with("+++")) ++added_lines;
            else if (dl.starts_with("-") && !dl.starts_with("---")) ++removed_lines;
        }
        std::string msg = "[dry-run] Would " +
                          std::string(batch_mode ? "apply " : "replace ") +
                          std::to_string(count) +
                          std::string(batch_mode ? " edit(s) in " : " occurrence(s) in ") +
                          raw_path + " (+" + std::to_string(added_lines) + "/-" +
                          std::to_string(removed_lines) + " lines).";
        return {std::move(msg), false, std::move(diff), "allow"};
    }

    Status written = write_whole_file(path, updated);
    if (!written.ok()) return {"Error: " + written.error->message, true, "", "allow"};

    if (rt.read_ledger) {
        rt.read_ledger->record_harness_write(path, updated, &orig);
    }

    std::string diff = make_tool_diff_preview(raw_path, orig, updated);
    size_t added_lines = 0;
    size_t removed_lines = 0;
    for (const auto& dl : split_lines(diff)) {
        if (dl.starts_with("+") && !dl.starts_with("+++")) ++added_lines;
        else if (dl.starts_with("-") && !dl.starts_with("---")) ++removed_lines;
    }
    // Keep full unified diff in `diff_preview` for the TUI, while returning a compact summary
    // to the LLM so edits don't double-pay for the same code already present in tool_call args.
    std::string msg =
        (batch_mode ? ("Applied " + std::to_string(count) + " edit(s) in ")
                    : ("Replaced " + std::to_string(count) + " occurrence(s) in ")) +
        raw_path + " (+" + std::to_string(added_lines) + "/-" + std::to_string(removed_lines) +
        " lines).";
    if (rt.syntax_checker && rt.enable_feedback) {
        std::string note = rt.syntax_checker->check_and_format_note(rt.workspace_dir, path, may_show_file(rt, path));
        if (!note.empty()) {
            msg += "\n" + (rt.session_tag.empty() ? note
                                                  : wrap_harness_note(rt.session_tag, "note", note));
        }
    }
    return {std::move(msg), false, std::move(diff), "allow"};
}

static std::string search_path_arg(yyjson_val* args) {
    return json_get_str_alias(args, {"path", "file_path", "filePath", "filename", "file", "absolute_path"});
}

static ToolExecutionResult run_glob_tool(const ToolRuntime& rt, yyjson_val* args) {
    GlobRequest req;
    req.path = search_path_arg(args);
    req.pattern = json_get_str(args, "pattern");
    if (req.pattern.empty()) {
        return {format_missing_args_error("glob", args,
                                          {{"pattern", "required glob pattern"},
                                           {"path", "optional root directory"}},
                                          {"pattern"}),
                true, "", "allow"};
    }
    return glob_files(rt, req);
}

static ToolExecutionResult run_grep_tool(const ToolRuntime& rt, yyjson_val* args) {
    GrepRequest req;
    req.path = search_path_arg(args);
    req.pattern = json_get_str(args, "pattern");
    if (req.pattern.empty()) {
        return {format_missing_args_error("grep", args,
                                          {{"pattern", "required search pattern"},
                                           {"path", "optional directory or file path"},
                                           {"glob", "optional file glob filter"},
                                           {"regex", "bool, regex in JavaScript syntax"},
                                           {"ignore_case", "bool, case-insensitive"},
                                           {"context", "int, lines around each match"},
                                           {"files_only", "bool, only file names"},
                                           {"max_results", "int, default 100"}},
                                          {"pattern"}),
                true, "", "allow"};
    }
    // Some models use the names that these options have in other tools.
    req.glob = json_get_str_alias(args, {"glob", "include"});
    req.regex = json_get_bool(args, "regex", false);
    req.ignore_case = json_get_bool(args, "ignore_case", json_get_bool(args, "-i"));
    const int64_t context = std::max({json_get_i64_alias(args, {"context", "-C"}), json_get_i64(args, "-A"), json_get_i64(args, "-B")});
    req.context = static_cast<size_t>(std::clamp<int64_t>(context, 0, 20));
    req.files_only = json_get_bool(args, "files_only", json_get_str(args, "output_mode") == "files_with_matches");
    req.max_results = static_cast<size_t>(std::clamp<int64_t>(json_get_i64_alias(args, {"max_results", "head_limit"}, 100), 1, 500));
    return grep_files(rt, req);
}

static ToolExecutionResult run_web_fetch_tool(const ToolRuntime& rt, yyjson_val* args) {
    if (!rt.http) return {"Error: HttpClient unavailable", true, "", "allow"};
    std::string url = json_get_str(args, "url");
    if (url.empty()) return {"Error: 'url' is required", true, "", "allow"};
    int64_t max_bytes = json_get_i64(args, "max_bytes", 24576);
    if (max_bytes < 512) max_bytes = 512;
    if (max_bytes > 131072) max_bytes = 131072;

    HttpRequest req;
    req.method = "GET";
    req.should_cancel = rt.should_cancel;
    req.url = url;
    req.timeout_ms = 25000;
    req.insecure_skip_verify = rt.insecure_skip_verify;
    auto res = rt.http->request(req);
    if (!res.ok()) return {"Error: " + res.error->message, true, "", "allow"};

    std::string ct = to_lower(res.value->meta.get_header("content-type"));
    std::string body = to_valid_utf8(std::move(res.value->body));
    if (ct.find("html") != std::string::npos) body = strip_html_to_text(body);
    if (body.size() > static_cast<size_t>(max_bytes)) {
        utf8_truncate(body, static_cast<size_t>(max_bytes));
        body += "\n...(truncated)";
    }
    std::string hdr = "HTTP " + std::to_string(res.value->meta.status_code) + " " +
                      res.value->meta.status_text + "\n\n";
    bool is_err = res.value->meta.status_code >= 400;
    return {hdr + body, is_err, "", "allow"};
}

// How much of its output a command shows the model.
constexpr size_t kShownOutputBytes = 14336;

// The user sees the last lines while a command runs. Those of a short command would only flicker.
constexpr size_t kLiveLines = 4;
constexpr int64_t kLiveAfterMs = 1000, kLiveEveryMs = 200;

static std::string seconds_text(int64_t ms) {
    const std::string tenths = ms % 1000 >= 100 ? "." + std::to_string(ms % 1000 / 100) : "";
    return std::to_string(ms / 1000) + tenths + " s";
}

// Whether the model has a tool for its background tasks, and no rule always refuses it.
static bool can_use(const ToolRuntime& rt, const char* tool) {
    if (rt.has_tool && !rt.has_tool(tool)) return false;
    PermissionRequest request;
    request.tool_name = tool;
    request.target = generate_id("bg");  // like the ID that the task would get, because a rule can be for bg_*
    return !rt.permissions || rt.permissions->evaluate(request) != PermissionEffect::Deny;
}

// What the model can do with a background task, and what else it has to know about it.
static std::string about_task(const ToolRuntime& rt) {
    std::string out;
    const auto add = [&](const char* tool, const char* what) {
        if (!can_use(rt, tool)) return false;
        out.append(out.empty() ? "\n" : ", ").append(tool).append(what);
        return true;
    };
    if (!add("bg_wait", " waits until it has ended")) add("shell_status", " tells whether it has ended");
    add("shell_output", " shows its output");
    add("shell_kill", " stops it");
    if (!out.empty()) out += ".";
    const std::string& note = rt.shell_tasks->note();
    return note.empty() ? out : out + "\n" + note;
}

static ToolExecutionResult run_shell_tool(const ToolRuntime& rt, yyjson_val* args, bool for_script) {
    std::string command = json_get_str_alias(args, {"command", "cmd", "script"});
    if (command.empty()) {
        return {format_missing_args_error(
                    "shell", args,
                    {{"command", "required shell command"},
                     {"cwd", "optional working directory"},
                     {"timeout", "time limit in seconds (default 120, max 3600)"},
                     {"timeout_ms", "time limit in milliseconds (default 120000, max 3600000)"},
                     {"background", "bool, run as background task"}},
                    {"command"}),
                true, "", "allow"};
    }
    if (rt.dry_run_overlay &&
        !is_readonly_shell_command(command, shell_context_for(rt.workspace_dir, rt.shell,
                                                              json_get_str(args, "cwd")))) {
        rt.dry_run_overlay->record_skipped_command(command, "mutating shell command");
        return {"[dry-run] Skipped mutating shell command: " + sanitize_terminal_preview(command),
                false, "", "allow"};
    }
    std::string cwd = resolve_workspace_path(rt.workspace_dir, json_get_str(args, "cwd"));
    int64_t def_timeout_ms = (rt.default_shell_timeout_ms > 0) ? rt.default_shell_timeout_ms : 120000;
    if (def_timeout_ms < 500) def_timeout_ms = 500;
    if (def_timeout_ms > 3600000) def_timeout_ms = 3600000;
    std::string timeout_err;
    int64_t timeout_ms = json_get_timeout_ms(args, def_timeout_ms, &timeout_err);
    if (!timeout_err.empty()) {
        return {std::move(timeout_err), true, "", "allow"};
    }
    if (timeout_ms < 500) timeout_ms = 500;
    if (timeout_ms > 3600000) timeout_ms = 3600000;

    const bool background = json_get_bool(args, "background", false);
    const bool use_sandbox = rt.permissions && rt.permissions->sandbox_enabled();
    const std::string label = json_get_str(args, "label");
    const bool notify = json_get_bool(args, "notify", true);

    if (background) {
        if (!rt.shell_tasks) {
            return {"Error: background shell task manager unavailable", true, "", "allow"};
        }
        auto id = rt.shell_tasks->start_background(command, cwd, use_sandbox, label, notify, rt.shell, rt.spill_dir);
        if (!id.ok()) return {"Error: " + id.error->message, true, "", "allow"};
        // Usually it knows all that, and is told when the task has ended.
        const bool usual = rt.shell_tasks->note().empty() && can_use(rt, "bg_wait");
        return {"Started background shell task: " + *id.value + (usual ? "" : about_task(rt)), false, "", "allow",
                /*only_read=*/false, /*in_background=*/true};
    }

    auto prepared = prepare_shell(command, cwd, use_sandbox, rt.shell, rt.spill_dir);
    if (!prepared.ok()) return {"Error: " + prepared.error->message, true, "", "allow"};
    const std::string script_path = prepared.value->script_path;
    auto output = std::make_unique<ShellOutput>(rt.spill_dir, *prepared.value);
    const int64_t started = unix_now_ms();
    std::string task_id, shown;
    std::function<void(StartedProgram, PipeReader)> go_on;
    // A script would leave tasks behind that nobody looks after. Its commands are stopped, and so are those
    // of a model that couldn't see what became of a task, or couldn't stop it.
    const bool can_look_after_it = can_use(rt, "shell_output") && can_use(rt, "shell_kill") &&
                                   (can_use(rt, "bg_wait") || can_use(rt, "shell_status"));
    if (rt.shell_tasks && !for_script && !rt.workspace_is_temporary && can_look_after_it) {
        go_on = [&](StartedProgram program, PipeReader pipe) {
            shown = output->shown(kShownOutputBytes);
            task_id = rt.shell_tasks->take_over(
                {command, script_path, started, std::move(program), std::move(pipe), std::move(output)}, label, notify);
        };
    }
    bool new_output = false;
    int64_t next_look = started + kLiveAfterMs;
    const auto printed = [&](std::string_view text) {
        output->add(text);
        new_output = true;
    };
    const auto cancelled = [&] {  // asked many times a second
        if (rt.on_output && new_output && unix_now_ms() >= next_look) {
            rt.on_output(output->last_lines(kLiveLines));
            new_output = false;
            next_look = unix_now_ms() + kLiveEveryMs;
        }
        return rt.should_cancel && rt.should_cancel();
    };
    auto end = run_program(std::move(prepared.value->start), timeout_ms, printed, cancelled, go_on);
    if (!task_id.empty()) {
        return {"Still running after " + seconds_text(timeout_ms) + ". The command goes on in the background as task " +
                    task_id + "." + about_task(rt) +
                    (shown.empty() ? "\nIt has printed nothing so far." : "\nIts output so far:\n" + shown),
                false, "", "allow", /*only_read=*/false, /*in_background=*/true};
    }
    const std::string elapsed = format_elapsed_suffix(unix_now_ms() - started);
    if (!script_path.empty()) std::remove(script_path.c_str());
    if (!end.ok()) return {"Error: " + end.error->message, true, "", "allow"};
    shown = output->shown(kShownOutputBytes);
    if (end.value->cancelled) {
        return {"Error: command cancelled by user" + elapsed + (shown.empty() ? "" : "\n" + shown), true, "", "allow"};
    }
    if (end.value->timed_out) {
        const std::string background = rt.workspace_is_temporary ? "" : ", or set background=true";
        return {"Error: command timed out after " + std::to_string(timeout_ms) + " ms" + elapsed +
                    "\nIf the command needs longer, re-run with a larger timeout (seconds) or timeout_ms" + background + ".\n" +
                    shown,
                true, "", "allow"};
    }
    const int code = end.value->exit_code;
    return {"exit_code: " + std::to_string(code) + elapsed + "\n" + shown, code != 0, "", "allow"};
}

ToolExecutionResult execute_builtin_tool(const ToolRuntime& rt,
                                         const std::string& tool_name,
                                         const std::string& args_json,
                                         const std::string& parent_call_id) {
    std::string decision_label = "allow";
    const std::vector<ToolSpec> specs = builtin_tool_specs(rt.shell);
    const bool exists = std::any_of(specs.begin(), specs.end(), [&](const ToolSpec& spec) { return spec.name == tool_name; });
    if (rt.permissions && exists) {
        auto preq = build_builtin_permission_request(rt.workspace_dir, tool_name, args_json, rt.shell);
        // When watch(on_trigger="turn") remaps preq.tool_name to "watch:auto_turn", also enforce
        // any locked Deny / disabled_tools policy targeting the base "watch" tool using the plain
        // target (without the "@<prompt_hash>" suffix appended for watch:auto_turn scoping).
        if (tool_name == "watch" && preq.tool_name == "watch:auto_turn") {
            std::string base_target = preq.target;
            if (size_t at = base_target.rfind('@'); at != std::string::npos) {
                base_target.resize(at);
            }
            PermissionRequest base_req;
            base_req.tool_name = "watch";
            base_req.target = base_target;
            base_req.summary = "Watch " + base_target;
            if (rt.permissions->evaluate(base_req) == PermissionEffect::Deny) {
                auto base_dec = rt.permissions->check(base_req);
                ToolExecutionResult denied{"Permission denied: " + base_dec.reason, true, "",
                                           base_dec.decision_label};
                if (rt.store && rt.store->is_open() && !rt.session_id.empty()) {
                    ToolAuditRecord aud;
                    aud.session_id = rt.session_id;
                    aud.parent_call_id = parent_call_id;
                    aud.tool_name = tool_name;
                    aud.args_json = args_json;
                    aud.decision = base_dec.decision_label;
                    aud.duration_ms = 0;
                    aud.result_summary = denied.output;
                    aud.is_error = true;
                    (void)rt.store->log_tool_audit(aud);
                }
                return denied;
            }
        }
        // Nobody asks about a command that the user has typed. What is denied stays denied.
        const bool no_question = rt.typed_by_user && rt.permissions->evaluate(preq) != PermissionEffect::Deny;
        auto dec = no_question ? PermissionDecision{true, "allow_once", ""} : rt.permissions->check(preq, rt.hook_verdict);
        decision_label = dec.decision_label;
        if (!dec.allowed) {
            ToolExecutionResult denied{"Permission denied: " + dec.reason, true, "",
                                       decision_label};
            if (rt.store && rt.store->is_open() && !rt.session_id.empty()) {
                ToolAuditRecord aud;
                aud.session_id = rt.session_id;
                aud.parent_call_id = parent_call_id;
                aud.tool_name = tool_name;
                aud.args_json = args_json;
                aud.decision = decision_label;
                aud.duration_ms = 0;
                aud.result_summary = denied.output;
                aud.is_error = true;
                (void)rt.store->log_tool_audit(aud);
            }
            return denied;
        }
    }

    // Measure actual tool execution duration (excluding interactive human approval wait time).
    int64_t t0 = unix_now_ms();

    yyjson_doc* doc = yyjson_read(args_json.c_str(), args_json.size(), 0);
    yyjson_val* args = doc ? yyjson_doc_get_root(doc) : nullptr;
    if (!args || !yyjson_is_obj(args)) {
        if (doc) yyjson_doc_free(doc);
        return {"Error: tool arguments must be a JSON object", true, "", decision_label};
    }

    ToolExecutionResult res;
    if (!exists) res = {"Error: There is no tool named '" + tool_name + "'.", true, "", decision_label};
    else if (tool_name == "read") res = run_read_tool(rt, args);
    else if (tool_name == "write") res = run_write_tool(rt, args);
    else if (tool_name == "edit") res = run_edit_tool(rt, args);
    else if (tool_name == "glob") res = run_glob_tool(rt, args);
    else if (tool_name == "grep") res = run_grep_tool(rt, args);
    else if (tool_name == "web_fetch") res = run_web_fetch_tool(rt, args);
    else if (tool_name == "shell") {
        res = run_shell_tool(rt, args, /*for_script=*/!parent_call_id.empty());
        res.only_read = is_readonly_shell_command(
            json_get_str_alias(args, {"command", "cmd", "script"}),
            shell_context_for(rt.workspace_dir, rt.shell, json_get_str(args, "cwd")));
    }
    else if (tool_name == "shell_status") {
        std::string id = json_get_str(args, "task_id");
        auto s = rt.shell_tasks ? rt.shell_tasks->get_status(id)
                                : Result<std::string>::Err("Task manager unavailable");
        res = s.ok() ? ToolExecutionResult{*s.value, false, "", decision_label}
                     : ToolExecutionResult{"Error: " + s.error->message, true, "", decision_label};
    } else if (tool_name == "shell_output") {
        std::string id = json_get_str(args, "task_id");
        const int64_t max_bytes = std::clamp<int64_t>(json_get_i64(args, "max_bytes", 16384), 0, kMaxToolResultBytes - 1024);
        auto s = rt.shell_tasks ? rt.shell_tasks->get_output(id, static_cast<size_t>(max_bytes), rt.spill_dir)
                                : Result<std::string>::Err("Task manager unavailable");
        res = s.ok() ? ToolExecutionResult{*s.value, false, "", decision_label}
                     : ToolExecutionResult{"Error: " + s.error->message, true, "", decision_label};
    } else if (tool_name == "shell_kill") {
        std::string id = json_get_str(args, "task_id");
        auto s = rt.shell_tasks ? rt.shell_tasks->kill_task(id)
                                : Result<std::string>::Err("Task manager unavailable");
        res = s.ok() ? ToolExecutionResult{*s.value, false, "", decision_label}
                     : ToolExecutionResult{"Error: " + s.error->message, true, "", decision_label};
    } else if (tool_name == "watch") {
        if (!rt.bg_tracker) {
            res = {"Error: background tracker unavailable", true, "", decision_label};
        } else {
            std::string kstr = to_lower(trim(json_get_str(args, "kind")));
            WatchRequest wreq;
            if (kstr == "output") wreq.kind = WatcherKind::OutputRegex;
            else if (kstr == "exit") wreq.kind = WatcherKind::ProcessExit;
            else if (kstr == "file") wreq.kind = WatcherKind::FileChange;
            else if (kstr == "timer") wreq.kind = WatcherKind::Timer;
            else {
                res = {"Error: watch 'kind' must be one of: output, exit, file, timer", true, "", decision_label};
                goto done_builtin_tool;
            }
            wreq.target = json_get_str_alias(args, {"target", "task_id", "path", "id"});
            wreq.pattern = json_get_str_alias(args, {"pattern", "glob"});
            wreq.label = json_get_str(args, "label");
            wreq.workspace_dir = rt.workspace_dir;
            if (wreq.kind == WatcherKind::FileChange && !wreq.target.empty() && rt.permissions) {
                // It tells names, as glob does. So a rule for glob decides here as well, if there is one for this folder.
                PermissionRequest names;
                names.tool_name = "glob";
                names.target = resolve_workspace_path(rt.workspace_dir, wreq.target);
                names.summary = "Watch " + names.target;
                resolve_file_request(names, rt.workspace_dir);
                if (rt.permissions->file_rules("glob", names.target, false, rt.workspace_dir).path(names.file.requested) != FileRules::Access::Open) {
                    if (const auto dec = rt.permissions->check(names); !dec.allowed) {
                        decision_label = dec.decision_label;
                        res = {"Permission denied: " + dec.reason, true, "", decision_label};
                        goto done_builtin_tool;
                    }
                }
                wreq.name_rules = name_rules(*rt.permissions, rt.workspace_dir);
            }
            wreq.should_cancel = rt.should_cancel;
            wreq.use_regex = json_get_bool(args, "regex", true);
            wreq.ignore_case = json_get_bool(args, "ignore_case", false);
            wreq.from_start = json_get_bool(args, "from_start", true);
            wreq.repeat = json_get_bool(args, "repeat", false);
            wreq.notify = json_get_bool(args, "notify", true);
            wreq.max_triggers = static_cast<int>(json_get_i64(args, "max_triggers", wreq.repeat ? 10 : 1));
            wreq.delay_ms = json_get_i64_alias(args, {"delay_ms", "delay_msec"}, 0);
            if (wreq.delay_ms <= 0) {
                int64_t delay_s = json_get_i64_alias(args, {"delay", "delay_seconds", "duration_seconds"}, 0);
                if (delay_s > 0) wreq.delay_ms = delay_s * 1000;
            }
            wreq.interval_ms = json_get_i64_alias(args, {"interval_ms", "interval_msec"}, 0);
            if (wreq.interval_ms <= 0) {
                int64_t iv_s = json_get_i64_alias(args, {"interval", "interval_seconds"}, 0);
                if (iv_s > 0) wreq.interval_ms = iv_s * 1000;
            }
            std::string to_err;
            wreq.timeout_ms = json_get_timeout_ms(args, 0, &to_err);
            if (!to_err.empty()) {
                res = {std::move(to_err), true, "", decision_label};
                goto done_builtin_tool;
            }
            std::string on_trig = to_lower(trim(json_get_str(args, "on_trigger", "notify")));
            if (on_trig == "notify" || on_trig.empty()) {
                wreq.trigger.action = WatchTriggerAction::NotifyOnly;
            } else if (on_trig == "turn") {
                std::string prompt_tpl = json_get_str(args, "prompt");
                if (trim(prompt_tpl).empty()) {
                    res = {"Error: watch with on_trigger='turn' requires a non-empty 'prompt' template", true, "", decision_label};
                    goto done_builtin_tool;
                }
                wreq.trigger.action = WatchTriggerAction::WakeTurn;
                wreq.trigger.prompt_template = std::move(prompt_tpl);
                wreq.trigger.only_on_failure = json_get_bool(args, "only_on_failure", false);
                wreq.trigger.max_auto_turns = static_cast<int>(
                    std::clamp<int64_t>(json_get_i64(args, "max_auto_turns", 5), 1, 50));
                wreq.trigger.cooldown_ms = std::clamp<int64_t>(
                    json_get_i64(args, "cooldown_ms", 5000), 250, 86400000);
                wreq.trigger.pause_on_user_input = json_get_bool(args, "pause_on_user_input", true);
            } else {
                res = {"Error: watch 'on_trigger' must be one of: notify, turn", true, "", decision_label};
                goto done_builtin_tool;
            }
            auto wid = rt.bg_tracker->add_watcher(wreq);
            if (!wid.ok()) {
                res = {"Error: " + wid.error->message, true, "", decision_label};
            } else {
                auto snap = rt.bg_tracker->get_snapshot(*wid.value);
                std::string msg = "Started watcher: " + *wid.value;
                if (snap.ok()) {
                    msg += " (" + std::string(watcher_kind_name(snap.value->watcher_kind));
                    if (snap.value->trigger_action == WatchTriggerAction::WakeTurn) {
                        msg += " · [AUTO " + std::to_string(snap.value->auto_turns_dispatched) + "/" +
                               std::to_string(snap.value->max_auto_turns) + "]";
                    }
                    msg += " · " + snap.value->title + " · " + snap.value->detail + ")";
                    if (!snap.value->notes.empty()) msg += "\n" + snap.value->notes;
                }
                res = {std::move(msg), false, "", decision_label};
            }
        }
    } else if (tool_name == "bg_list") {
        if (!rt.bg_tracker) {
            res = {"Error: background tracker unavailable", true, "", decision_label};
        } else {
            std::string kfilter = to_lower(trim(json_get_str(args, "kind", "all")));
            bool active_only = json_get_bool(args, "active_only", false);
            auto all = rt.bg_tracker->list_snapshots(/*include_dismissed=*/true);
            std::vector<BgItemSnapshot> filtered;
            for (auto& s : all) {
                if (kfilter == "shell" && s.kind != BgItemKind::Shell) continue;
                if (kfilter == "subagent" && s.kind != BgItemKind::Subagent) continue;
                if (kfilter == "watcher" && s.kind != BgItemKind::Watcher) continue;
                filtered.push_back(std::move(s));
            }
            res = {BackgroundTracker::format_item_list(filtered, active_only), false, "", decision_label};
        }
    } else if (tool_name == "bg_inspect") {
        if (!rt.bg_tracker) {
            res = {"Error: background tracker unavailable", true, "", decision_label};
        } else {
            std::string id = json_get_str_alias(args, {"id", "task_id"});
            if (id.empty()) {
                res = {"Error: bg_inspect requires 'id'", true, "", decision_label};
            } else {
                int64_t tl = json_get_i64(args, "tail_lines", 40);
                if (tl < 1) tl = 1;
                if (tl > 200) tl = 200;
                auto snap = rt.bg_tracker->get_snapshot(id);
                res = snap.ok()
                          ? ToolExecutionResult{BackgroundTracker::format_item_detail(
                                                    *snap.value, static_cast<size_t>(tl)),
                                                false, "", decision_label}
                          : ToolExecutionResult{"Error: " + snap.error->message, true, "", decision_label};
            }
        }
    } else if (tool_name == "bg_wait") {
        if (!rt.bg_tracker) {
            res = {"Error: background tracker unavailable", true, "", decision_label};
        } else {
            std::vector<std::string> ids;
            if (yyjson_val* arr = yyjson_obj_get(args, "ids"); yyjson_is_arr(arr)) {
                size_t i = 0, m = 0;
                yyjson_val* v = nullptr;
                yyjson_arr_foreach(arr, i, m, v) {
                    if (yyjson_is_str(v)) ids.emplace_back(yyjson_get_str(v));
                }
            }
            std::string single_id = json_get_str_alias(args, {"id", "task_id", "ids"});
            if (!single_id.empty()) ids.push_back(std::move(single_id));

            std::string mode = to_lower(trim(json_get_str(args, "mode")));
            bool wait_all = mode.empty() ? (ids.size() > 1) : (mode == "all");
            std::string to_err;
            int64_t timeout_ms = json_get_timeout_ms(args, 30000, &to_err);
            if (!to_err.empty()) {
                res = {std::move(to_err), true, "", decision_label};
                goto done_builtin_tool;
            }
            auto wr = rt.bg_tracker->wait_for(ids, wait_all, timeout_ms, rt.should_cancel,
                                              /*include_auto_turns=*/false);
            if (!wr.unknown.empty()) {
                res = {"Error: Unknown background item: " + some_names(wr.unknown, 5) + ". bg_list shows what there is.",
                       true, "", decision_label};
                goto done_builtin_tool;
            }
            std::string out;
            if (wr.cancelled) {
                out = "Wait cancelled.\n";
            } else if (wr.timed_out) {
                out = "Wait timed out after " + std::to_string(timeout_ms) + " ms.\n";
            } else {
                out = "Wait satisfied.\n";
            }
            if (!wr.events.empty()) {
                out += BackgroundTracker::format_events_note(wr.events) + "\n";
            }
            if (!wr.items.empty()) {
                out += "\nItems:\n" + BackgroundTracker::format_item_list(wr.items, false);
                for (const auto& s : wr.items) {
                    if (!bg_state_is_terminal(s.state) || s.result_summary.empty()) continue;
                    std::string sn = s.result_summary;
                    if (sn.size() > 1200) {
                        // How a command ends says more than how it began.
                        sn = s.kind == BgItemKind::Shell
                                 ? "(shell_output has all of it) ...\n" + std::string(utf8_suffix(sn, 1200))
                                 : std::string(utf8_prefix(sn, 1200)) + "\n...(use bg_inspect)";
                    }
                    out += "\n[" + s.id + " summary]\n" + sn + "\n";
                }
            }
            res = {std::move(out), wr.cancelled, "", decision_label};
        }
    } else if (tool_name == "bg_cancel") {
        if (!rt.bg_tracker) {
            res = {"Error: background tracker unavailable", true, "", decision_label};
        } else {
            std::string id = json_get_str_alias(args, {"id", "task_id"});
            if (id.empty()) {
                res = {"Error: bg_cancel requires 'id'", true, "", decision_label};
            } else if (id == "all") {
                size_t n = rt.bg_tracker->cancel_all();
                res = {"Cancelled " + std::to_string(n) + " active background item(s).", false, "",
                       decision_label};
            } else {
                auto st = rt.bg_tracker->cancel_item(id);
                res = st.ok() ? ToolExecutionResult{"Cancelled background item: " + id, false, "",
                                                    decision_label}
                              : ToolExecutionResult{"Error: " + st.error->message, true, "",
                                                    decision_label};
            }
        }
    } else {
        res = {"Error: unknown built-in tool: " + tool_name, true, "", decision_label};
    }

done_builtin_tool:
    res.output = to_valid_utf8(std::move(res.output));
    if (tool_name != "web_fetch") {  // has a limit of its own, max_bytes
        res.output = shape_large_output(res.output, rt.spill_dir, tool_name, kMaxToolResultBytes);
    }
    res.decision_label = decision_label;
    yyjson_doc_free(doc);

    if (rt.store && rt.store->is_open() && !rt.session_id.empty()) {
        ToolAuditRecord aud;
        aud.session_id = rt.session_id;
        aud.parent_call_id = parent_call_id;
        aud.tool_name = tool_name;
        aud.args_json = args_json;
        aud.decision = decision_label;
        aud.duration_ms = unix_now_ms() - t0;
        aud.result_summary = utf8_prefix(res.output, 512);
        aud.is_error = res.is_error;
        (void)rt.store->log_tool_audit(aud);
    }

    return res;
}

}  // namespace proteus
