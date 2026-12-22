#include "mcp/mcp_client.hpp"
#include "security/github_tokens.hpp"
#include "security/project_trust.hpp"
#include "tools/feedback.hpp"

#include "core/json_compact.hpp"
#include "core/utf8.hpp"
#include "core/version.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

namespace proteus {

namespace {

// Error codes of rpc_request().
constexpr int kMcpcServerEnded = -1001;  // after it got the request, or may have got it
constexpr int kMcpcNoAnswer = -1002;
constexpr int kMcpcNotReceived = -1003;  // the server had ended, or forgotten the session. It can be asked again
constexpr int kMcpcStopped = -1004;      // by us

constexpr const char* kMcpcStoppedText = "The server was stopped";
constexpr int kMcpcLazyConnectMs = 15000;  // for a call that needs a server which isn't connected

#define j_str  proteus::json_str
#define j_i64  proteus::json_i64
#define j_bool proteus::json_bool

static std::string val_to_json(yyjson_val* v) {
    if (!v) return "null";
    size_t len = 0;
    char* raw = yyjson_val_write(v, 0, &len);
    std::string out;
    if (raw) {
        out.assign(raw, len);
        std::free(raw);
    }
    return out;
}

static std::string mut_to_json(yyjson_mut_doc* doc) {
    size_t len = 0;
    char* raw = yyjson_mut_write(doc, 0, &len);
    std::string out;
    if (raw) {
        out.assign(raw, len);
        std::free(raw);
    }
    return out;
}

// Expands ${ENV_VAR} references inside mcp.json header/env values.
static std::string expand_env_vars(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '$' && i + 2 < in.size() && in[i + 1] == '{') {
            size_t close = in.find('}', i + 2);
            if (close != std::string_view::npos) {
                out += original_env_value(std::string(in.substr(i + 2, close - i - 2)));
                i = close;
                continue;
            }
        }
        out.push_back(in[i]);
    }
    return out;
}

static bool defines_mcp_server(const McpServerConfig& cfg) {
    return !cfg.url.empty() || !cfg.command.empty();
}

// With only_switches, takes over just "disabled" and "expose", from entries without url and command,
// for servers that out already has.
static void merge_mcp_json(const std::string& raw,
                           std::map<std::string, McpServerConfig>& out,
                           bool expand_env = true,
                           bool only_switches = false) {
    yyjson_doc* doc = yyjson_read(raw.c_str(), raw.size(), 0);
    if (!doc) return;
    auto value = [&](const std::string& s) { return expand_env ? expand_env_vars(s) : s; };
    yyjson_val* root = yyjson_doc_get_root(doc);
    yyjson_val* servers = yyjson_obj_get(root, "mcpServers");
    if (!yyjson_is_obj(servers)) servers = yyjson_obj_get(root, "servers");
    if (!yyjson_is_obj(servers)) {
        yyjson_doc_free(doc);
        return;
    }

    size_t idx = 0, max = 0;
    yyjson_val* key = nullptr;
    yyjson_val* val = nullptr;
    yyjson_obj_foreach(servers, idx, max, key, val) {
        if (!yyjson_is_str(key) || !yyjson_is_obj(val)) continue;
        std::string name = yyjson_get_str(key);
        if (only_switches && (!j_str(val, "url").empty() || !j_str(val, "command").empty() ||
                              !out.count(name))) {
            continue;
        }
        McpServerConfig& cfg = out[name];
        cfg.name = name;

        if (yyjson_val* d = yyjson_obj_get(val, "disabled"); yyjson_is_bool(d)) {
            cfg.disabled = yyjson_get_bool(d);
        }
        if (std::string exp = j_str(val, "expose"); !exp.empty()) {
            cfg.expose = exp;
        }
        // One server is never a mix of the project's settings and the user's.
        if (only_switches || cfg.from_project) continue;

        if (std::string url = j_str(val, "url"); !url.empty()) {
            cfg.transport = McpTransportKind::StreamableHttp;
            cfg.url = value(url);
        }
        if (std::string cmd = j_str(val, "command"); !cmd.empty()) {
            cfg.transport = McpTransportKind::Stdio;
            cfg.command = value(cmd);
        }

        if (yyjson_val* args = yyjson_obj_get(val, "args"); yyjson_is_arr(args)) {
            cfg.args.clear();
            size_t ai = 0, am = 0;
            yyjson_val* av = nullptr;
            yyjson_arr_foreach(args, ai, am, av) {
                if (yyjson_is_str(av)) cfg.args.push_back(value(yyjson_get_str(av)));
            }
        }
        if (yyjson_val* env = yyjson_obj_get(val, "env"); yyjson_is_obj(env)) {
            size_t ei = 0, em = 0;
            yyjson_val* ek = nullptr;
            yyjson_val* ev = nullptr;
            yyjson_obj_foreach(env, ei, em, ek, ev) {
                if (yyjson_is_str(ek) && yyjson_is_str(ev)) {
                    cfg.env[yyjson_get_str(ek)] = value(yyjson_get_str(ev));
                }
            }
        }
        auto merge_headers = [&](const char* field) {
            if (yyjson_val* hdrs = yyjson_obj_get(val, field); yyjson_is_obj(hdrs)) {
                size_t hi = 0, hm = 0;
                yyjson_val* hk = nullptr;
                yyjson_val* hv = nullptr;
                yyjson_obj_foreach(hdrs, hi, hm, hk, hv) {
                    if (yyjson_is_str(hk) && yyjson_is_str(hv)) {
                        cfg.headers[yyjson_get_str(hk)] = value(yyjson_get_str(hv));
                    }
                }
            }
        };
        merge_headers("headers");
        merge_headers("http_headers");
        if (yyjson_val* oa = yyjson_obj_get(val, "oauth"); yyjson_is_obj(oa)) {
            if (std::string cid = j_str(oa, "client_id"); !cid.empty())
                cfg.oauth.client_id = value(cid);
            if (std::string cs = j_str(oa, "client_secret"); !cs.empty())
                cfg.oauth.client_secret = value(cs);
            if (std::string sc = j_str(oa, "scope"); !sc.empty()) cfg.oauth.scope = sc;
            if (int64_t cp = j_i64(oa, "callback_port", 0); cp > 0)
                cfg.oauth.callback_port = static_cast<int>(cp);
            if (std::string ch = j_str(oa, "callback_host"); !ch.empty())
                cfg.oauth.callback_host = ch;
            if (std::string ru = j_str(oa, "redirect_uri"); !ru.empty())
                cfg.oauth.redirect_uri = value(ru);
            if (j_bool(oa, "insecure_skip_verify", false)) cfg.oauth.insecure_skip_verify = true;
        }
        // Propagate configured server HTTP headers (e.g. X-Grafana-URL) into OAuth discovery.
        cfg.oauth.extra_headers = cfg.headers;
    }
    yyjson_doc_free(doc);
}

// The variable with a GitHub token that this entry would send to an address where such tokens may
// not go, or empty.
static std::string misdirected_github_token(const McpServerConfig& unexpanded,
                                            const std::string& url,
                                            const std::vector<std::string>& own_urls) {
    if (unexpanded.transport != McpTransportKind::StreamableHttp || is_github_url(url)) return "";
    for (const auto& own : own_urls) {
        if (is_same_server(url, own)) return "";
    }
    for (const auto& var : mcp_server_variables(unexpanded)) {
        if (is_github_token_variable(var)) return var;
    }
    return "";
}

// Adds a project's servers. One with the name of a server of the user's replaces it as a whole, unless
// it has to stay off.
static void add_project_servers(const std::string& json,
                                const std::string& explicit_json,
                                const std::string& own_file,
                                std::map<std::string, McpServerConfig>& out) {
    const auto named = parse_mcp_servers(explicit_json, true);
    auto unexpanded = parse_mcp_servers(json, false);
    std::vector<std::string> own_urls;
    for (const auto& [_, own] : out) own_urls.push_back(own.url);
    for (const auto& [_, own] : named) own_urls.push_back(own.url);

    merge_mcp_json(json, out, true, /*only_switches=*/true);
    for (auto& [name, entry] : parse_mcp_servers(json, true)) {
        // The user's own server stays when the file on the command line is about it.
        auto n = named.find(name);
        const bool kept = n != named.end() && (out.count(name) || defines_mcp_server(n->second));
        if (kept || !defines_mcp_server(entry)) continue;
        if (const std::string var = misdirected_github_token(unexpanded[name], entry.url, own_urls);
            !var.empty()) {
            const auto mine = out.find(name);
            const bool mine_runs = mine != out.end() && !mine->second.disabled;
            const std::string notice = printable_line(
                "Your GitHub token $" + var + " isn't sent to " + printable_host(entry.url) +
                ", so this project's MCP server '" + name + "' stays off" +
                (mine_runs ? ", and yours is used" : "") + ". To allow it, add a server with that address to " +
                printable_path(own_file) + " (it can be disabled there).");
            if (mine != out.end()) {
                mine->second.held_back = notice;
                continue;
            }
            entry = unexpanded[name];  // without the values of its variables
            entry.disabled = true;
            entry.held_back = notice;
        }
        entry.from_project = true;
        out[name] = std::move(entry);
    }
}

static std::string build_jsonrpc_request(int64_t id,
                                         const std::string& method,
                                         const std::string& params_json) {
    std::string p = params_json.empty() ? "{}" : params_json;
    return "{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) + ",\"method\":\"" + method +
           "\",\"params\":" + p + "}";
}

static std::string build_jsonrpc_notification(const std::string& method,
                                              const std::string& params_json) {
    if (params_json.empty()) {
        return "{\"jsonrpc\":\"2.0\",\"method\":\"" + method + "\"}";
    }
    return "{\"jsonrpc\":\"2.0\",\"method\":\"" + method + "\",\"params\":" + params_json + "}";
}

static std::string build_jsonrpc_result(const std::string& id_json,
                                        const std::string& result_json) {
    return "{\"jsonrpc\":\"2.0\",\"id\":" + id_json + ",\"result\":" + result_json + "}";
}

static std::string build_jsonrpc_error(const std::string& id_json,
                                       int code,
                                       const std::string& msg) {
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_int(doc, root, "code", code);
    yyjson_mut_obj_add_str(doc, root, "message", msg.c_str());
    std::string err_obj = mut_to_json(doc);
    yyjson_mut_doc_free(doc);
    return "{\"jsonrpc\":\"2.0\",\"id\":" + id_json + ",\"error\":" + err_obj + "}";
}

}  // namespace

std::map<std::string, McpServerConfig> parse_mcp_servers(const std::string& json, bool expand_env) {
    std::map<std::string, McpServerConfig> out;
    merge_mcp_json(json, out, expand_env);
    return out;
}

std::set<std::string> mcp_server_variables(const McpServerConfig& unexpanded) {
    const McpServerConfig& s = unexpanded;
    std::vector<std::string> texts = {s.url, s.command, s.oauth.client_id, s.oauth.client_secret,
                                      s.oauth.redirect_uri};
    texts.insert(texts.end(), s.args.begin(), s.args.end());
    for (const auto& [_, v] : s.env) texts.push_back(v);
    for (const auto& [_, v] : s.headers) texts.push_back(v);
    std::set<std::string> names;
    for (const auto& text : texts) {
        for (size_t p = text.find("${"); p != std::string::npos; p = text.find("${", p + 2)) {
            const size_t end = text.find('}', p);
            if (end == std::string::npos) break;
            names.insert(text.substr(p + 2, end - p - 2));
        }
    }
    return names;
}

Result<std::map<std::string, McpServerConfig>> load_mcp_configs(
    const OverlayFS& overlay,
    const std::string& explicit_mcp_json,
    bool strict_explicit) {
    std::map<std::string, McpServerConfig> out;
    std::string explicit_json;
    if (!explicit_mcp_json.empty()) {
        auto raw = OverlayFS::read_raw_file(explicit_mcp_json);
        if (!raw.ok()) return Result<std::map<std::string, McpServerConfig>>::Err(raw.error->message);
        explicit_json = std::move(*raw.value);
    }
    if (!strict_explicit) {
        for (Layer layer : {Layer::Zip, Layer::User, Layer::Project}) {
            auto raw = overlay.read_layer_file(layer, "mcp.json");
            if (!raw.ok()) continue;
            if (layer == Layer::Project && !overlay.project_is_home()) {
                add_project_servers(*raw.value, explicit_json,
                                    join_path(overlay.raw_user_root(), "mcp.json"), out);
            } else {
                merge_mcp_json(*raw.value, out);
            }
        }
    }
    if (!explicit_json.empty()) merge_mcp_json(explicit_json, out);
    return Result<std::map<std::string, McpServerConfig>>::Ok(std::move(out));
}

std::string serialize_mcp_schemas_json(
    const std::map<std::string, std::vector<McpToolInfo>>& tools_by_server) {
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_val* servers = yyjson_mut_obj(doc);
    yyjson_mut_obj_add_val(doc, root, "servers", servers);

    // Keep parsed schema docs alive until serialization finishes.
    std::vector<yyjson_doc*> schema_docs;

    for (const auto& [sname, tools] : tools_by_server) {
        yyjson_mut_val* arr = yyjson_mut_arr(doc);
        for (const auto& t : tools) {
            yyjson_mut_val* obj = yyjson_mut_obj(doc);
            yyjson_mut_obj_add_strcpy(doc, obj, "name", t.name.c_str());
            yyjson_mut_obj_add_strcpy(doc, obj, "description", t.description.c_str());
            if (!t.input_schema_json.empty()) {
                yyjson_doc* sd = yyjson_read(t.input_schema_json.c_str(),
                                             t.input_schema_json.size(), 0);
                if (sd) {
                    yyjson_mut_val* copied = yyjson_val_mut_copy(doc, yyjson_doc_get_root(sd));
                    if (copied) {
                        yyjson_mut_obj_add_val(doc, obj, "inputSchema", copied);
                    } else {
                        yyjson_mut_obj_add_val(doc, obj, "inputSchema", yyjson_mut_obj(doc));
                    }
                    schema_docs.push_back(sd);
                } else {
                    yyjson_mut_obj_add_val(doc, obj, "inputSchema", yyjson_mut_obj(doc));
                }
            } else {
                yyjson_mut_obj_add_val(doc, obj, "inputSchema", yyjson_mut_obj(doc));
            }
            yyjson_mut_arr_append(arr, obj);
        }
        yyjson_mut_obj_add_val(doc, servers, sname.c_str(), arr);
    }

    std::string out = mut_to_json(doc);
    yyjson_mut_doc_free(doc);
    for (yyjson_doc* sd : schema_docs) yyjson_doc_free(sd);
    return out;
}

Result<std::map<std::string, std::vector<McpToolInfo>>> parse_mcp_schemas_json(
    std::string_view json_str_in) {
    yyjson_doc* doc = yyjson_read(json_str_in.data(), json_str_in.size(), 0);
    if (!doc) {
        return Result<std::map<std::string, std::vector<McpToolInfo>>>::Err(
            "Invalid JSON in mcp-schemas.json");
    }
    yyjson_val* root = yyjson_doc_get_root(doc);
    yyjson_val* servers = yyjson_is_obj(root) ? yyjson_obj_get(root, "servers") : nullptr;
    if (!yyjson_is_obj(servers)) {
        yyjson_doc_free(doc);
        return Result<std::map<std::string, std::vector<McpToolInfo>>>::Err(
            "mcp-schemas.json must contain a 'servers' object");
    }

    std::map<std::string, std::vector<McpToolInfo>> out;
    size_t si = 0, sn = 0;
    yyjson_val* skey = nullptr;
    yyjson_val* sval = nullptr;
    yyjson_obj_foreach(servers, si, sn, skey, sval) {
        if (!yyjson_is_str(skey) || !yyjson_is_arr(sval)) continue;
        std::string sname = yyjson_get_str(skey);
        auto& list = out[sname];
        size_t ti = 0, tn = 0;
        yyjson_val* tv = nullptr;
        yyjson_arr_foreach(sval, ti, tn, tv) {
            if (!yyjson_is_obj(tv)) continue;
            McpToolInfo info;
            info.server_name = sname;
            info.name = j_str(tv, "name");
            info.description = j_str(tv, "description");
            if (yyjson_val* sch = yyjson_obj_get(tv, "inputSchema")) {
                info.input_schema_json = val_to_json(sch);
            } else if (yyjson_val* sch2 = yyjson_obj_get(tv, "input_schema")) {
                info.input_schema_json = val_to_json(sch2);
            } else {
                info.input_schema_json = "{}";
            }
            if (!info.name.empty()) list.push_back(std::move(info));
        }
    }
    yyjson_doc_free(doc);
    return Result<std::map<std::string, std::vector<McpToolInfo>>>::Ok(std::move(out));
}

// --- McpClient ---

McpClient::McpClient(McpServerConfig cfg, const HttpClient* http, OAuthManager* oauth)
    : cfg_(std::move(cfg)), http_(http), oauth_(oauth) {}

McpClient::~McpClient() { disconnect(); }

// A server's text as part of an error, which has only one line.
static std::string mcpc_one_line(std::string_view text) {
    std::string line;
    for (const char c : clean_terminal_output(text)) {
        const bool space = c == ' ' || c == '\n' || c == '\t' || c == '\r';
        if (!space) line += c;
        else if (!line.empty() && line.back() != ' ') line += ' ';
    }
    return trim(line);
}

std::string main_error_line(std::string_view output) {
    auto starts_with_any = [](std::string_view line, std::initializer_list<std::string_view> starts) {
        return std::any_of(starts.begin(), starts.end(), [&](std::string_view s) { return line.starts_with(s); });
    };
    auto contains_any = [](std::string_view line, std::initializer_list<std::string_view> words) {
        return std::any_of(words.begin(), words.end(),
                           [&](std::string_view w) { return line.find(w) != std::string_view::npos; });
    };
    std::string any, last, error, typed;
    for (size_t at = 0; at < output.size();) {
        const size_t end = std::min(output.find('\n', at), output.size());
        const std::string_view raw = output.substr(at, end - at);
        at = end + 1;
        const std::string line = trim(raw);
        if (line.empty()) continue;
        any = line;
        if (raw.starts_with("  ") || raw[0] == '\t') continue;  // source code, or a place in it
        std::string lower = to_lower(line);
        if (lower.starts_with("node.js v")) continue;
        for (const char* npm : {"npm error ", "npm err! "}) {
            if (lower.starts_with(npm)) lower.erase(0, std::strlen(npm));
        }
        if (lower != to_lower(line) &&
            starts_with_any(lower, {"code ", "syscall ", "path ", "errno ", "dest ", "a complete log "})) {
            continue;
        }
        last = line;
        // Such as "ValueError: ..." and "Error [ERR_MODULE_NOT_FOUND]: ...".
        const std::string name = lower.substr(0, std::min(lower.find(": "), lower.find(" [")));
        if (name != lower && name.find(' ') == std::string::npos &&
            (name.ends_with("error") || name.ends_with("exception") || name == "fatal" || name == "panic")) {
            typed = line;
        }
        if (error.empty() &&
            contains_any(lower, {"error", "exception", "fatal", "panic", "fail", "can't", "cannot", "could not",
                                 "not found", "not recognized", "denied", "missing", "invalid", "required"})) {
            error = line;
        }
    }
    for (const std::string* line : {&typed, &error, &last, &any}) {
        if (line->empty()) continue;
        return line->size() <= 300 ? *line : std::string(utf8_prefix(*line, 300)) + "…";
    }
    return "";
}

Status McpClient::connect_stdio() {
    int to_child[2]{-1, -1};
    int from_child[2]{-1, -1};
    int errors[2]{-1, -1};
    if (!open_pipe(to_child) || !open_pipe(from_child) || !open_pipe(errors)) {
        for (const int fd : {to_child[0], to_child[1], from_child[0], from_child[1], errors[0], errors[1]}) {
            if (fd >= 0) close(fd);
        }
        return Status::Err("pipe() failed for stdio MCP server " + cfg_.name);
    }

    ProgramStart start;
    start.argv = {cfg_.command};
    start.argv.insert(start.argv.end(), cfg_.args.begin(), cfg_.args.end());
    // Always sanitize inherited environment (scrub LLM provider API keys) and merge server env.
    start.env = build_sanitized_env_storage(cfg_.env);
    start.in = to_child[0];
    start.out = from_child[1];
    start.err = errors[1];  // not our own, so that banners of npx or node never corrupt the TUI
    start.own_group = true;
    start.ends_with_us = true;
    auto started = start_program(start);
    close(to_child[0]);
    close(from_child[1]);
    close(errors[1]);
    PipeReader error_pipe(errors[0]);
    if (!started.ok()) {
        close(to_child[1]);
        close(from_child[0]);
        return Status::Err("The server didn't start: " + started.error->message);
    }

    {
        std::lock_guard<std::mutex> dlk(disconnect_mu_);
        {
            std::lock_guard<std::mutex> clk(child_mu_);
            child_ = std::move(*started.value);
            exit_code_.reset();
        }
        child_stdin_ = to_child[1];
        child_stdout_ = from_child[0];
        connected_.store(true);
        read_errors_.store(true);
        errors_thread_ = std::thread([this, pipe = std::move(error_pipe)]() mutable { read_errors(std::move(pipe)); });
        reader_thread_ = std::thread(&McpClient::stdio_reader_loop, this);
    }
    return Status::Ok();
}

// Reads the error output until it ends or disconnect() has seen enough. The server never has to wait.
void McpClient::read_errors(PipeReader pipe) {
    while (pipe.is_open() && read_errors_.load()) {
        pipe.read_for(100, [this](std::string_view text) { remember_printed(text); });
    }
    read_errors_.store(false);
}

void McpClient::remember_printed(std::string_view text) {
    std::lock_guard<std::mutex> lk(printed_mu_);
    printed_.append(text);
    if (printed_.size() > 65536) printed_.erase(0, printed_.size() - 32768);
}

std::string McpClient::printed() const {
    std::string raw;
    {
        std::lock_guard<std::mutex> lk(printed_mu_);
        raw = printed_;
    }
    const std::string text = trim(to_valid_utf8(clean_terminal_output(raw)));
    if (text.size() <= 4096) return text;
    const std::string_view end = utf8_suffix(text, 4096);
    const size_t line = end.find('\n');
    return std::string(line < 1024 ? end.substr(line + 1) : end);
}

bool McpClient::has_ended(int* exit_code) {
    std::lock_guard<std::mutex> lk(child_mu_);
    int code = 0;
    if (!exit_code_ && child_.pid() > 0 && child_.has_ended(&code)) {
        exit_code_ = code;
        child_.kill_all();  // what it has left running
        child_ = StartedProgram();
    }
    if (exit_code_) *exit_code = *exit_code_;
    return exit_code_.has_value();
}

Error McpClient::why_it_ended() {
    std::lock_guard<std::mutex> lk(end_mu_);
    if (!end_reason_.empty()) return {end_reason_, kMcpcServerEnded};
    int code = 0;
    bool ended = has_ended(&code);
    for (int i = 0; i < 50 && !ended && !stopped_.load(); ++i) {
        usleep(10000);
        ended = has_ended(&code);
    }
    for (int i = 0; i < 20 && read_errors_.load() && !stopped_.load(); ++i) usleep(10000);
    if (stopped_.load()) return {kMcpcStoppedText, kMcpcStopped};
    const std::string line = main_error_line(printed());
    end_reason_ = (ended ? "The server ended with exit code " + std::to_string(code) : "The server closed the connection") +
                  (line.empty() ? "" : ": " + line);
    return {end_reason_, kMcpcServerEnded};
}

void McpClient::stdio_reader_loop() {
    std::string line_buf;
    char buf[4096];
    while (connected_.load()) {
        struct pollfd pfd {};
        pfd.fd = child_stdout_;
        pfd.events = POLLIN;
        int pr = poll(&pfd, 1, 50);
        if (pr == 0) continue;
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (!(pfd.revents & (POLLIN | POLLHUP | POLLERR))) continue;
        ssize_t n = read(child_stdout_, buf, sizeof(buf));
        if (n > 0) {
            for (ssize_t i = 0; i < n; ++i) {
                char c = buf[i];
                if (c == '\n') {
                    if (!line_buf.empty() && line_buf.back() == '\r') line_buf.pop_back();
                    if (!line_buf.empty()) {
                        if (!handle_incoming_message(line_buf)) remember_printed(line_buf + "\n");
                        line_buf.clear();
                    }
                } else {
                    line_buf.push_back(c);
                }
            }
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }

    // Nobody will answer those who still wait.
    connected_.store(false);
    const Error reason = why_it_ended();
    std::lock_guard<std::mutex> lk(pending_mu_);
    for (auto& [_, p] : pending_) {
        std::lock_guard<std::mutex> plk(p->mu);
        p->done = true;
        p->is_error = true;
        p->error_code = reason.code;
        p->payload = reason.message;
        p->cv.notify_all();
    }
    pending_.clear();
}

Status McpClient::stdio_send_line(const std::string& json_line) {
    std::lock_guard<std::mutex> lk(write_mu_);
    if (child_stdin_ < 0) return Status::Err("MCP stdio pipe closed");
    std::string framed = json_line + "\n";
    size_t sent = 0;
    while (sent < framed.size()) {
        ssize_t n = write(child_stdin_, framed.data() + sent, framed.size() - sent);
        if (n > 0) {
            sent += static_cast<size_t>(n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return Status::Err(std::string("MCP stdio write failed: ") + std::strerror(errno));
        }
    }
    return Status::Ok();
}

Status McpClient::send_server_reply(const std::string& reply_json) {
    if (cfg_.transport == McpTransportKind::Stdio) {
        return stdio_send_line(reply_json);
    }
    auto res = http_post_jsonrpc(reply_json, false, 15000);
    return res.ok() ? Status::Ok() : Status::Err(res.error->message);
}

void McpClient::handle_server_request(const std::string& id_json,
                                      const std::string& method,
                                      const std::string& params_json) {
    if (method == "ping") {
        (void)send_server_reply(build_jsonrpc_result(id_json, "{}"));
        return;
    }

    if (method == "sampling/createMessage") {
        if (!sampling_cb_) {
            (void)send_server_reply(
                build_jsonrpc_error(id_json, -32601, "Sampling handler not configured"));
            return;
        }
        McpSamplingRequest sreq;
        sreq.server_name = cfg_.name;
        yyjson_doc* pdoc = yyjson_read(params_json.c_str(), params_json.size(), 0);
        if (pdoc) {
            yyjson_val* root = yyjson_doc_get_root(pdoc);
            sreq.system_prompt = j_str(root, "systemPrompt");
            sreq.max_tokens = static_cast<int>(std::clamp<int64_t>(j_i64(root, "maxTokens", 1024), 0, INT32_MAX));
            yyjson_val* msgs = yyjson_obj_get(root, "messages");
            if (msgs) {
                sreq.messages_json = val_to_json(msgs);
                if (yyjson_is_arr(msgs) && yyjson_arr_size(msgs) > 0) {
                    yyjson_val* last = yyjson_arr_get_last(msgs);
                    yyjson_val* content = yyjson_obj_get(last, "content");
                    if (yyjson_is_obj(content)) {
                        sreq.user_prompt_preview = j_str(content, "text");
                    } else if (yyjson_is_str(content)) {
                        sreq.user_prompt_preview = yyjson_get_str(content);
                    }
                }
            }
            yyjson_doc_free(pdoc);
        }

        auto sres = sampling_cb_(sreq);
        if (!sres.ok()) {
            (void)send_server_reply(build_jsonrpc_error(id_json, -32000, sres.error->message));
            return;
        }

        yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
        yyjson_mut_val* root = yyjson_mut_obj(doc);
        yyjson_mut_doc_set_root(doc, root);
        yyjson_mut_obj_add_str(doc, root, "role", "assistant");
        yyjson_mut_val* content = yyjson_mut_obj(doc);
        yyjson_mut_obj_add_str(doc, content, "type", "text");
        yyjson_mut_obj_add_str(doc, content, "text", sres.value->text.c_str());
        yyjson_mut_obj_add_val(doc, root, "content", content);
        yyjson_mut_obj_add_str(doc, root, "model", sres.value->model.c_str());
        yyjson_mut_obj_add_str(doc, root, "stopReason", sres.value->stop_reason.c_str());
        std::string rjson = mut_to_json(doc);
        yyjson_mut_doc_free(doc);
        (void)send_server_reply(build_jsonrpc_result(id_json, rjson));
        return;
    }

    if (method == "elicitation/create") {
        McpElicitationRequest ereq;
        ereq.server_name = cfg_.name;
        yyjson_doc* pdoc = yyjson_read(params_json.c_str(), params_json.size(), 0);
        if (pdoc) {
            yyjson_val* root = yyjson_doc_get_root(pdoc);
            ereq.message = j_str(root, "message");
            if (yyjson_val* sch = yyjson_obj_get(root, "requestedSchema")) {
                ereq.requested_schema_json = val_to_json(sch);
            }
            yyjson_doc_free(pdoc);
        }

        McpElicitationResponse eres = elicitation_cb_ ? elicitation_cb_(ereq)
                                                      : default_cli_elicitation_prompt(ereq);
        std::string res_json = "{\"action\":\"" + eres.action + "\"";
        if (eres.action == "accept" && !eres.content_json.empty()) {
            res_json += ",\"content\":" + eres.content_json;
        }
        res_json += "}";
        (void)send_server_reply(build_jsonrpc_result(id_json, res_json));
        return;
    }

    (void)send_server_reply(build_jsonrpc_error(id_json, -32601, "Unsupported client method: " + method));
}

bool McpClient::handle_incoming_message(const std::string& json_msg,
                                        std::string* inline_response_out,
                                        bool* inline_is_error_out,
                                        int64_t expected_id) {
    const std::string clean = clean_json_text(json_msg);
    yyjson_doc* doc = yyjson_read(clean.c_str(), clean.size(), 0);
    if (!doc) return false;
    yyjson_val* root = yyjson_doc_get_root(doc);
    if (!yyjson_is_obj(root)) {
        yyjson_doc_free(doc);
        return false;
    }

    yyjson_val* method_v = yyjson_obj_get(root, "method");
    yyjson_val* id_v = yyjson_obj_get(root, "id");

    // Server-initiated request (has both method and id)
    if (yyjson_is_str(method_v) && id_v != nullptr) {
        std::string method = yyjson_get_str(method_v);
        std::string id_json = val_to_json(id_v);
        std::string params_json = val_to_json(yyjson_obj_get(root, "params"));
        yyjson_doc_free(doc);
        handle_server_request(id_json, method, params_json);
        return true;
    }

    // Server notification (method without id)
    if (yyjson_is_str(method_v)) {
        yyjson_doc_free(doc);
        return true;
    }

    // Response to our RPC request
    if (id_v != nullptr && (yyjson_is_sint(id_v) || yyjson_is_uint(id_v))) {
        int64_t id = yyjson_is_sint(id_v) ? yyjson_get_sint(id_v)
                                          : static_cast<int64_t>(yyjson_get_uint(id_v));
        yyjson_val* err_v = yyjson_obj_get(root, "error");
        yyjson_val* res_v = yyjson_obj_get(root, "result");
        bool is_err = (err_v != nullptr);
        std::string payload;
        if (is_err) {
            std::string emsg = j_str(err_v, "message");
            payload = emsg.empty() ? val_to_json(err_v) : emsg;
        } else {
            payload = val_to_json(res_v);
        }
        yyjson_doc_free(doc);

        if (inline_response_out && id == expected_id) {
            *inline_response_out = std::move(payload);
            if (inline_is_error_out) *inline_is_error_out = is_err;
            return true;
        }

        std::shared_ptr<PendingRpc> waiter;
        {
            std::lock_guard<std::mutex> lk(pending_mu_);
            if (auto it = pending_.find(id); it != pending_.end()) {
                waiter = it->second;
                pending_.erase(it);
            }
        }
        if (waiter) {
            std::lock_guard<std::mutex> plk(waiter->mu);
            waiter->done = true;
            waiter->is_error = is_err;
            waiter->payload = std::move(payload);
            waiter->cv.notify_all();
        }
        return true;
    }

    yyjson_doc_free(doc);
    return true;
}

Result<std::string> McpClient::http_post_jsonrpc(const std::string& json_body,
                                                 bool expect_response,
                                                 int timeout_ms,
                                                 bool send_once) {
    if (!http_) return Result<std::string>::Err("HttpClient unavailable");
    if (!connected_.load()) return Result<std::string>::Err(kMcpcStoppedText, kMcpcNotReceived);

    auto do_post = [&](const std::string& bearer,
                       std::string& www_auth_out,
                       int& status_out) -> Result<std::string> {
        HttpRequest req;
        req.method = "POST";
        req.url = cfg_.url;
        req.timeout_ms = timeout_ms;
        req.should_cancel = [this] { return !connected_.load(); };
        req.insecure_skip_verify = cfg_.oauth.insecure_skip_verify;
        bool sent = false;
        req.send_once = send_once;
        req.on_sent = [&sent] { sent = true; };
        req.headers.emplace_back("Content-Type", "application/json");
        req.headers.emplace_back("Accept", "application/json, text/event-stream");
        req.headers.emplace_back("MCP-Protocol-Version", "2025-06-18");

        bool has_auth_hdr = false;
        for (const auto& [k, v] : cfg_.headers) {
            if (to_lower(k) == "authorization") has_auth_hdr = true;
            req.headers.emplace_back(k, v);
        }
        if (!bearer.empty() && !has_auth_hdr) {
            req.headers.emplace_back("Authorization", "Bearer " + bearer);
        }
        bool in_session = false;
        {
            std::lock_guard<std::mutex> lk(http_mu_);
            if (!session_id_.empty()) {
                req.headers.emplace_back("Mcp-Session-Id", session_id_);
                in_session = true;
            }
        }
        req.body = json_body;

        // Extract expected request id for SSE response matching.
        int64_t expected_id = -1;
        if (expect_response) {
            if (yyjson_doc* d = yyjson_read(json_body.c_str(), json_body.size(), 0)) {
                expected_id = j_i64(yyjson_doc_get_root(d), "id", -1);
                yyjson_doc_free(d);
            }
        }

        status_out = 0;
        bool is_sse = false;
        std::string raw_body;
        std::string sse_result;
        bool sse_is_error = false;
        bool got_sse_reply = false;

        SseParser sse([&](const SseEvent& ev) {
            if (!ev.data.empty()) {
                std::string r;
                bool is_err = false;
                handle_incoming_message(ev.data, &r, &is_err, expected_id);
                if (!r.empty()) {
                    sse_result = std::move(r);
                    sse_is_error = is_err;
                    got_sse_reply = true;
                    return false;  // Stop reading SSE stream as soon as RPC reply arrives
                }
            }
            return true;
        });

        auto meta_res = http_->request_stream(
            req,
            [&](const HttpResponseMeta& meta) {
                status_out = meta.status_code;
                www_auth_out = meta.get_header("www-authenticate");
                std::string sid = meta.get_header("mcp-session-id");
                if (!sid.empty()) {
                    std::lock_guard<std::mutex> lk(http_mu_);
                    session_id_ = sid;
                }
                std::string ct = to_lower(meta.get_header("content-type"));
                is_sse = (ct.find("text/event-stream") != std::string::npos);
                return true;
            },
            [&](std::string_view chunk) {
                if (is_sse && status_out >= 200 && status_out < 300) {
                    return sse.feed(chunk);
                }
                raw_body.append(chunk);
                return true;
            });

        if (status_out == 401) {
            return Result<std::string>::Err("HTTP 401 Unauthorized", 401);
        }
        if (!meta_res.ok()) {
            if (!connected_.load()) return Result<std::string>::Err(kMcpcStoppedText, kMcpcStopped);
            return Result<std::string>::Err(meta_res.error->message, sent ? kMcpcServerEnded : -1);
        }
        if (status_out == 202 || !expect_response) {
            return Result<std::string>::Ok("{}");
        }
        if (status_out < 200 || status_out >= 300) {
            // For a session that the server doesn't know, the specification asks for 404. Some servers
            // answer with 400 and "No valid session ID provided".
            const bool forgotten =
                in_session && (status_out == 404 ||
                               (status_out == 400 && to_lower(raw_body).find("session") != std::string::npos));
            return Result<std::string>::Err("MCP HTTP " + std::to_string(status_out) + ": " +
                                            trim(raw_body),
                                            forgotten ? kMcpcNotReceived : status_out);
        }
        if (is_sse) {
            sse.finish();
            if (!got_sse_reply) {
                return Result<std::string>::Err("MCP SSE stream closed without RPC response", kMcpcServerEnded);
            }
            if (sse_is_error) return Result<std::string>::Err("MCP error: " + sse_result);
            return Result<std::string>::Ok(std::move(sse_result));
        }

        // Standard JSON response body
        std::string inline_res;
        bool inline_err = false;
        handle_incoming_message(raw_body, &inline_res, &inline_err, expected_id);
        if (inline_err) return Result<std::string>::Err("MCP error: " + inline_res);
        if (!inline_res.empty()) return Result<std::string>::Ok(std::move(inline_res));
        return Result<std::string>::Ok(std::move(raw_body));
    };

    // Load cached/valid OAuth token if we don't have one yet.
    std::string bearer;
    {
        std::lock_guard<std::mutex> lk(http_mu_);
        bearer = bearer_token_;
    }
    if (bearer.empty() && oauth_) {
        auto tok = oauth_->get_valid_token(cfg_.oauth_server());
        if (tok.ok() && tok.value->has_value()) {
            bearer = (*tok.value)->access_token;
            std::lock_guard<std::mutex> lk(http_mu_);
            bearer_token_ = bearer;
        }
    }

    std::string www_auth;
    int status = 0;
    auto first = do_post(bearer, www_auth, status);
    if (first.ok() || status != 401 || !oauth_) {
        return first;
    }

    // 401 Unauthorized -> first try a silent refresh if we have a stored refresh_token.
    if (auto ref = oauth_->try_refresh_stored_token(cfg_.oauth_server());
        ref.ok() && ref.value->has_value()) {
        std::string refreshed_tok = (*ref.value)->access_token;
        {
            std::lock_guard<std::mutex> lk(http_mu_);
            bearer_token_ = refreshed_tok;
        }
        status = 0;
        www_auth.clear();
        auto retry = do_post(refreshed_tok, www_auth, status);
        if (retry.ok() || status != 401) return retry;
    }

    if (!allow_interactive_oauth_.load()) {
        return Result<std::string>::Err(
            "Authentication required (run: /mcp auth " + cfg_.name + " or proteus auth " +
                cfg_.name + ")",
            401);
    }

    // Interactive OAuth 2.1 DCR/CIMD + PKCE flow and retry once!
    OAuthConfig ocfg = cfg_.oauth;
    if (ocfg.extra_headers.empty() && !cfg_.headers.empty()) {
        ocfg.extra_headers = cfg_.headers;
    }
    auto auth_res = oauth_->authenticate(cfg_.oauth_server(), www_auth, ocfg);
    if (!auth_res.ok()) {
        return Result<std::string>::Err("MCP OAuth failed for '" + cfg_.name + "': " +
                                        auth_res.error->message);
    }
    {
        std::lock_guard<std::mutex> lk(http_mu_);
        bearer_token_ = auth_res.value->access_token;
    }
    return do_post(auth_res.value->access_token, www_auth, status);
}

Result<std::string> McpClient::rpc_request(const std::string& method,
                                           const std::string& params_json,
                                           int timeout_ms) {
    int64_t id = next_id_.fetch_add(1);
    std::string req_json = build_jsonrpc_request(id, method, params_json);

    if (cfg_.transport == McpTransportKind::StreamableHttp) {
        return http_post_jsonrpc(req_json, true, timeout_ms, /*send_once=*/method == "tools/call");
    }

    auto waiter = std::make_shared<PendingRpc>();
    {
        std::lock_guard<std::mutex> lk(pending_mu_);
        pending_[id] = waiter;
    }

    auto stop_waiting = [&] {
        std::lock_guard<std::mutex> lk(pending_mu_);
        pending_.erase(id);
    };
    const bool was_running = connected_.load();
    if (!was_running || !stdio_send_line(req_json).ok()) {
        stop_waiting();
        const Error reason = why_it_ended();
        // If we have stopped the server while it was reading this, nobody wants it to go on.
        const bool given_up = was_running && reason.code == kMcpcStopped;
        return Result<std::string>::Err(reason.message, given_up ? kMcpcStopped : kMcpcNotReceived);
    }
    std::unique_lock<std::mutex> plk(waiter->mu);
    bool ready = waiter->cv.wait_for(plk, std::chrono::milliseconds(timeout_ms),
                                     [&]() { return waiter->done; });
    if (!ready) {
        plk.unlock();  // the reader takes these locks in the opposite order
        stop_waiting();
        const std::string limit = timeout_ms < 1000 ? std::to_string(timeout_ms) + " ms"
                                  : timeout_ms < 2000 ? "1 second"
                                                      : std::to_string(timeout_ms / 1000) + " seconds";
        return Result<std::string>::Err("The server didn't answer within " + limit, kMcpcNoAnswer);
    }
    if (waiter->is_error) {
        if (waiter->error_code != -1) return Result<std::string>::Err(waiter->payload, waiter->error_code);
        return Result<std::string>::Err("MCP error (" + method + "): " + waiter->payload);
    }
    return Result<std::string>::Ok(std::move(waiter->payload));
}

Status McpClient::rpc_notify(const std::string& method, const std::string& params_json) {
    std::string msg = build_jsonrpc_notification(method, params_json);
    if (cfg_.transport == McpTransportKind::StreamableHttp) {
        auto res = http_post_jsonrpc(msg, false, 15000);
        return res.ok() ? Status::Ok() : Status::Err(res.error->message);
    }
    return stdio_send_line(msg);
}

Status McpClient::connect(bool allow_interactive_oauth, int init_timeout_ms) {
    if (connected_.load()) return Status::Ok();
    if (stopped_.load()) return Status::Err(kMcpcStoppedText, kMcpcStopped);
    allow_interactive_oauth_.store(allow_interactive_oauth);

    if (cfg_.transport == McpTransportKind::Stdio) {
        auto st = connect_stdio();
        if (!st.ok()) return st;
    } else {
        connected_.store(true);
    }
    if (stopped_.load()) {  // before there was anything to stop
        disconnect();
        return Status::Err(kMcpcStoppedText, kMcpcStopped);
    }

    const std::string init_params =
        R"({"protocolVersion":"2025-06-18","capabilities":{"sampling":{},"elicitation":{}},"clientInfo":{"name":"proteus","version":")" +
        std::string(kVersion) + R"("}})";
    auto init_res = rpc_request("initialize", init_params, init_timeout_ms);
    if (!init_res.ok()) {
        int err_code = init_res.error->code;
        std::string err_msg = init_res.error->message;
        if (err_code == kMcpcNoAnswer) {
            const std::string output = printed();
            if (!output.empty()) err_msg += ". It last printed: " + trim(output.substr(output.rfind('\n') + 1));
        }
        disconnect();
        return Status::Err(mcpc_one_line(err_msg), err_code);
    }

    if (yyjson_doc* d = yyjson_read(init_res.value->c_str(), init_res.value->size(), 0)) {
        yyjson_val* si = yyjson_obj_get(yyjson_doc_get_root(d), "serverInfo");
        std::string sname = j_str(si, "name");
        std::string sver = j_str(si, "version");
        if (!sname.empty()) {
            server_info_ = sname + (sver.empty() ? "" : (" " + sver));
        }
        yyjson_doc_free(d);
    }

    (void)rpc_notify("notifications/initialized", "");
    return Status::Ok();
}

void McpClient::disconnect() {
    std::lock_guard<std::mutex> dlk(disconnect_mu_);
    stopped_.store(true);
    connected_.store(false);
    auto with_child = [this](auto&& what) {
        std::lock_guard<std::mutex> clk(child_mu_);
        what(child_);
        return child_.pid() > 0;
    };
    {
        // If a server doesn't read a long request, whoever sends it waits until the server ends.
        std::unique_lock<std::mutex> wlk(write_mu_, std::try_to_lock);
        for (int i = 0; i < 10 && !wlk.owns_lock(); ++i) {
            usleep(15000);
            (void)wlk.try_lock();
        }
        if (!wlk.owns_lock()) {
            with_child([](StartedProgram& child) { child.kill_all(); });
            wlk.lock();
        }
        if (child_stdin_ >= 0) {
            close(child_stdin_);
            child_stdin_ = -1;
        }
    }
    // The whole group, so that what npx has started ends too. Closing its input was the first sign.
    if (with_child([](StartedProgram& child) { child.ask_to_stop(); })) {
        int code = 0;
        for (int i = 0; i < 10 && !has_ended(&code); ++i) usleep(15000);
        with_child([](StartedProgram& child) { child.kill_all(); });
        for (int i = 0; i < 200 && !has_ended(&code); ++i) usleep(10000);
        with_child([](StartedProgram& child) { child = StartedProgram(); });
    }
    read_errors_.store(false);
    if (errors_thread_.joinable()) errors_thread_.join();
    if (reader_thread_.joinable() && reader_thread_.get_id() != std::this_thread::get_id()) {
        reader_thread_.join();
    }
    if (child_stdout_ >= 0) {
        close(child_stdout_);
        child_stdout_ = -1;
    }
}

Result<std::vector<McpToolInfo>> McpClient::list_tools() {
    auto res = rpc_request("tools/list", "{}");
    if (!res.ok()) return Result<std::vector<McpToolInfo>>::Err(res.error->message, res.error->code);

    std::vector<McpToolInfo> out;
    yyjson_doc* doc = yyjson_read(res.value->c_str(), res.value->size(), 0);
    if (!doc) return Result<std::vector<McpToolInfo>>::Err("Invalid JSON from tools/list");
    yyjson_val* tools = yyjson_obj_get(yyjson_doc_get_root(doc), "tools");
    if (yyjson_is_arr(tools)) {
        size_t i = 0, max = 0;
        yyjson_val* item = nullptr;
        yyjson_arr_foreach(tools, i, max, item) {
            McpToolInfo t;
            t.server_name = cfg_.name;
            t.name = j_str(item, "name");
            t.description = j_str(item, "description");
            yyjson_val* sch = yyjson_obj_get(item, "inputSchema");
            t.input_schema_json = sch ? val_to_json(sch) : R"({"type":"object","properties":{}})";
            if (!t.name.empty()) out.push_back(std::move(t));
        }
    }
    yyjson_doc_free(doc);
    return Result<std::vector<McpToolInfo>>::Ok(std::move(out));
}

Result<std::string> McpClient::call_tool(const std::string& tool_name,
                                         const std::string& args_json) {
    std::string a = args_json.empty() ? "{}" : args_json;
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_str(doc, root, "name", tool_name.c_str());
    std::string prefix = mut_to_json(doc);
    yyjson_mut_doc_free(doc);
    // Inject raw JSON object as "arguments"
    if (!prefix.empty() && prefix.back() == '}') prefix.pop_back();
    std::string params = prefix + ",\"arguments\":" + a + "}";

    auto res = rpc_request("tools/call", params, 60000);
    if (!res.ok()) return res;

    // Unwrap MCP content[] array into readable output while preserving structured content.
    yyjson_doc* rdoc = yyjson_read(res.value->c_str(), res.value->size(), 0);
    if (!rdoc) return res;
    yyjson_val* rroot = yyjson_doc_get_root(rdoc);
    bool is_err = j_bool(rroot, "isError", false);
    yyjson_val* content = yyjson_obj_get(rroot, "content");
    std::string text;
    if (yyjson_is_arr(content)) {
        size_t i = 0, max = 0;
        yyjson_val* part = nullptr;
        yyjson_arr_foreach(content, i, max, part) {
            std::string ptype = j_str(part, "type");
            if (ptype == "text") {
                if (!text.empty()) text.push_back('\n');
                text += j_str(part, "text");
            } else {
                if (!text.empty()) text.push_back('\n');
                text += val_to_json(part);
            }
        }
    }
    if (text.empty()) text = *res.value;
    yyjson_doc_free(rdoc);
    if (is_err) return Result<std::string>::Err(text);
    return Result<std::string>::Ok(std::move(text));
}

Result<std::vector<McpResourceInfo>> McpClient::list_resources() {
    auto res = rpc_request("resources/list", "{}");
    if (!res.ok()) return Result<std::vector<McpResourceInfo>>::Err(res.error->message);

    std::vector<McpResourceInfo> out;
    yyjson_doc* doc = yyjson_read(res.value->c_str(), res.value->size(), 0);
    if (!doc) return Result<std::vector<McpResourceInfo>>::Err("Invalid JSON from resources/list");
    yyjson_val* items = yyjson_obj_get(yyjson_doc_get_root(doc), "resources");
    if (yyjson_is_arr(items)) {
        size_t i = 0, max = 0;
        yyjson_val* item = nullptr;
        yyjson_arr_foreach(items, i, max, item) {
            McpResourceInfo r;
            r.server_name = cfg_.name;
            r.uri = j_str(item, "uri");
            r.name = j_str(item, "name");
            r.description = j_str(item, "description");
            r.mime_type = j_str(item, "mimeType");
            if (!r.uri.empty()) out.push_back(std::move(r));
        }
    }
    yyjson_doc_free(doc);
    return Result<std::vector<McpResourceInfo>>::Ok(std::move(out));
}

Result<std::string> McpClient::read_resource(const std::string& uri) {
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_str(doc, root, "uri", uri.c_str());
    std::string params = mut_to_json(doc);
    yyjson_mut_doc_free(doc);

    auto res = rpc_request("resources/read", params);
    if (!res.ok()) return res;

    yyjson_doc* rdoc = yyjson_read(res.value->c_str(), res.value->size(), 0);
    if (!rdoc) return res;
    yyjson_val* contents = yyjson_obj_get(yyjson_doc_get_root(rdoc), "contents");
    std::string out;
    if (yyjson_is_arr(contents)) {
        size_t i = 0, max = 0;
        yyjson_val* c = nullptr;
        yyjson_arr_foreach(contents, i, max, c) {
            if (!out.empty()) out.push_back('\n');
            std::string t = j_str(c, "text");
            out += t.empty() ? val_to_json(c) : t;
        }
    }
    if (out.empty()) out = *res.value;
    yyjson_doc_free(rdoc);
    return Result<std::string>::Ok(std::move(out));
}

Result<std::vector<McpPromptInfo>> McpClient::list_prompts() {
    auto res = rpc_request("prompts/list", "{}");
    if (!res.ok()) return Result<std::vector<McpPromptInfo>>::Err(res.error->message);

    std::vector<McpPromptInfo> out;
    yyjson_doc* doc = yyjson_read(res.value->c_str(), res.value->size(), 0);
    if (!doc) return Result<std::vector<McpPromptInfo>>::Err("Invalid JSON from prompts/list");
    yyjson_val* items = yyjson_obj_get(yyjson_doc_get_root(doc), "prompts");
    if (yyjson_is_arr(items)) {
        size_t i = 0, max = 0;
        yyjson_val* item = nullptr;
        yyjson_arr_foreach(items, i, max, item) {
            McpPromptInfo p;
            p.server_name = cfg_.name;
            p.name = j_str(item, "name");
            p.description = j_str(item, "description");
            if (yyjson_val* args = yyjson_obj_get(item, "arguments")) {
                p.arguments_json = val_to_json(args);
            }
            if (!p.name.empty()) out.push_back(std::move(p));
        }
    }
    yyjson_doc_free(doc);
    return Result<std::vector<McpPromptInfo>>::Ok(std::move(out));
}

Result<std::string> McpClient::get_prompt(const std::string& prompt_name,
                                          const std::string& args_json) {
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_str(doc, root, "name", prompt_name.c_str());
    std::string prefix = mut_to_json(doc);
    yyjson_mut_doc_free(doc);
    if (!prefix.empty() && prefix.back() == '}') prefix.pop_back();
    std::string a = args_json.empty() ? "{}" : args_json;
    return rpc_request("prompts/get", prefix + ",\"arguments\":" + a + "}");
}

// --- Default Interactive Elicitation Prompt ---

McpElicitationResponse default_cli_elicitation_prompt(const McpElicitationRequest& req) {
    if (!isatty(STDIN_FILENO)) {
        return McpElicitationResponse{"decline", "{}"};
    }
    std::fprintf(stderr, "\n[MCP Elicitation from '%s']\n  %s\n",
                 req.server_name.c_str(), req.message.c_str());
    std::fprintf(stderr, "  Respond? [a]ccept / [d]ecline / [c]ancel: ");
    std::fflush(stderr);

    char line[512]{};
    if (!std::fgets(line, sizeof(line), stdin)) {
        return McpElicitationResponse{"cancel", "{}"};
    }
    std::string ans = to_lower(trim(line));
    if (ans == "c" || ans == "cancel") return McpElicitationResponse{"cancel", "{}"};
    if (ans != "a" && ans != "accept") return McpElicitationResponse{"decline", "{}"};

    yyjson_mut_doc* out_doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* out_obj = yyjson_mut_obj(out_doc);
    yyjson_mut_doc_set_root(out_doc, out_obj);

    if (yyjson_doc* sdoc = yyjson_read(req.requested_schema_json.c_str(),
                                       req.requested_schema_json.size(), 0)) {
        yyjson_val* props = yyjson_obj_get(yyjson_doc_get_root(sdoc), "properties");
        if (yyjson_is_obj(props)) {
            size_t idx = 0, max = 0;
            yyjson_val* k = nullptr;
            yyjson_val* v = nullptr;
            yyjson_obj_foreach(props, idx, max, k, v) {
                if (!yyjson_is_str(k) || !yyjson_is_obj(v)) continue;
                const char* fname = yyjson_get_str(k);
                std::string ftype = j_str(v, "type");
                std::string fdesc = j_str(v, "description");
                std::fprintf(stderr, "  %s (%s)%s: ", fname, ftype.c_str(),
                             fdesc.empty() ? "" : (" - " + fdesc).c_str());
                std::fflush(stderr);
                if (!std::fgets(line, sizeof(line), stdin)) break;
                std::string val = trim(line);
                if (ftype == "boolean") {
                    yyjson_mut_obj_add_bool(out_doc, out_obj, fname,
                                            to_lower(val) == "true" || to_lower(val) == "y" ||
                                                val == "1");
                } else if (ftype == "integer") {
                    yyjson_mut_obj_add_int(out_doc, out_obj, fname, std::atoll(val.c_str()));
                } else if (ftype == "number") {
                    yyjson_mut_obj_add_real(out_doc, out_obj, fname, std::atof(val.c_str()));
                } else {
                    yyjson_mut_obj_add_strcpy(out_doc, out_obj, fname, val.c_str());
                }
            }
        }
        yyjson_doc_free(sdoc);
    }

    std::string cjson = mut_to_json(out_doc);
    yyjson_mut_doc_free(out_doc);
    return McpElicitationResponse{"accept", std::move(cjson)};
}

// --- McpManager ---

McpManager::McpManager(const HttpClient* http, Store* store, PermissionEngine* permissions)
    : http_(http), store_(store), permissions_(permissions), oauth_(*http, store) {}

McpManager::~McpManager() { shutdown(); }

void McpManager::set_sampling_handler(McpClient::SamplingHandler h) {
    std::lock_guard<std::mutex> lk(mu_);
    sampling_cb_ = std::move(h);
    for (auto& [_, c] : clients_) {
        if (c) c->set_sampling_handler(sampling_cb_);
    }
}

void McpManager::set_elicitation_handler(McpClient::ElicitationHandler h) {
    std::lock_guard<std::mutex> lk(mu_);
    elicitation_cb_ = std::move(h);
    for (auto& [_, c] : clients_) {
        if (c) c->set_elicitation_handler(elicitation_cb_);
    }
}

Status McpManager::load_configs(const OverlayFS& overlay,
                                const std::string& explicit_mcp_json,
                                bool strict_explicit) {
    auto res = load_mcp_configs(overlay, explicit_mcp_json, strict_explicit);
    if (!res.ok()) return Status::Err(res.error->message);
    std::lock_guard<std::mutex> lk(mu_);
    configs_ = std::move(*res.value);
    statuses_.clear();
    for (const auto& [name, cfg] : configs_) {
        McpServerStatus st;
        st.state = cfg.disabled ? McpServerState::Disabled : McpServerState::Disconnected;
        statuses_[name] = std::move(st);
    }
    if (!strict_explicit) {
        schema_cache_.clear();
        if (auto raw = overlay.read_zip_file("mcp-schemas.json"); raw.ok()) {
            auto parsed = parse_mcp_schemas_json(*raw.value);
            if (parsed.ok()) schema_cache_ = std::move(*parsed.value);
        }
    }
    return Status::Ok();
}

size_t McpManager::load_schema_cache_from_overlay(const OverlayFS& overlay) {
    auto raw = overlay.read_zip_file("mcp-schemas.json");
    if (!raw.ok()) return 0;
    auto res = load_schema_cache_json(*raw.value);
    return res.ok() ? *res.value : 0;
}

Result<size_t> McpManager::load_schema_cache_json(std::string_view json_str_in) {
    auto parsed = parse_mcp_schemas_json(json_str_in);
    if (!parsed.ok()) return Result<size_t>::Err(parsed.error->message);
    size_t count = 0;
    std::lock_guard<std::mutex> lk(mu_);
    schema_cache_ = std::move(*parsed.value);
    for (const auto& [_, list] : schema_cache_) count += list.size();
    return Result<size_t>::Ok(count);
}

size_t McpManager::cached_schema_tool_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    size_t count = 0;
    for (const auto& [_, list] : schema_cache_) count += list.size();
    return count;
}

bool McpManager::is_cached_codemode(const std::string& name) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto cit = configs_.find(name);
    if (cit == configs_.end() || cit->second.disabled || cit->second.expose != "codemode") {
        return false;
    }
    auto sit = schema_cache_.find(name);
    return sit != schema_cache_.end() && !sit->second.empty();
}

std::map<std::string, std::vector<McpToolInfo>> McpManager::live_tools_by_server() const {
    std::lock_guard<std::mutex> lk(mu_);
    return cached_tools_;
}

void McpManager::add_server_config(McpServerConfig cfg) {
    std::lock_guard<std::mutex> lk(mu_);
    std::string name = cfg.name;
    McpServerStatus st;
    st.state = cfg.disabled ? McpServerState::Disabled : McpServerState::Disconnected;
    statuses_[name] = std::move(st);
    configs_[name] = std::move(cfg);
}

Status McpManager::connect_server(const std::string& name,
                                  bool allow_interactive_oauth,
                                  int init_timeout_ms) {
    for (;;) {
        AttemptPtr attempt;
        bool is_new = false;
        {
            std::lock_guard<std::mutex> lk(mu_);
            attempt = attempt_for(name, is_new);
        }
        if (is_new) {
            return make_attempt(name, attempt, allow_interactive_oauth, init_timeout_ms, /*recovering=*/false);
        }
        const Status st = wait_for_attempt(attempt, init_timeout_ms);
        // If only a login is missing, an attempt that may open a browser is worth it.
        if (st.ok() || st.error->code != 401 || !allow_interactive_oauth) return st;
    }
}

McpManager::AttemptPtr McpManager::attempt_for(const std::string& name, bool& is_new) {
    AttemptPtr& attempt = attempts_[name];
    is_new = !attempt;
    if (is_new) attempt = std::make_shared<ConnectAttempt>();
    return attempt;
}

Status McpManager::make_attempt(const std::string& name,
                                const AttemptPtr& attempt,
                                bool allow_interactive_oauth,
                                int init_timeout_ms,
                                bool recovering) {
    const Status result = start_server(name, allow_interactive_oauth, init_timeout_ms, recovering);
    std::lock_guard<std::mutex> lk(mu_);
    attempt->result = result;
    attempt->done = true;
    attempts_.erase(name);
    connect_cv_.notify_all();
    return result;
}

Status McpManager::wait_for_attempt(const AttemptPtr& attempt, int timeout_ms) {
    std::unique_lock<std::mutex> lk(mu_);
    connect_cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms > 0 ? timeout_ms : kMcpcLazyConnectMs),
                         [&] { return attempt->done || shutting_down_.load(); });
    if (attempt->done) return attempt->result;
    return Status::Err(shutting_down_.load() ? kMcpcStoppedText : "It is still connecting");
}

Status McpManager::start_server(const std::string& name,
                                bool allow_interactive_oauth,
                                int init_timeout_ms,
                                bool recovering) {
    std::shared_ptr<McpClient> client, previous;
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (shutting_down_.load()) return Status::Err(kMcpcStoppedText, kMcpcStopped);
        auto it = configs_.find(name);
        if (it == configs_.end()) return Status::Err("Unknown MCP server: " + name);
        if (it->second.disabled) {
            statuses_[name] = McpServerStatus{McpServerState::Disabled, "", "", 0, ""};
            return Status::Err("MCP server is disabled: " + name);
        }
        client = std::make_shared<McpClient>(it->second, http_, &oauth_);
        if (sampling_cb_) client->set_sampling_handler(sampling_cb_);
        if (elicitation_cb_) client->set_elicitation_handler(elicitation_cb_);
        connecting_clients_[name] = client;  // from now on, shutdown() stops it
        if (auto cit = clients_.find(name); cit != clients_.end()) {
            previous = std::move(cit->second);
            clients_.erase(cit);
        }
        if (previous && recovering && it->second.transport == McpTransportKind::StreamableHttp) {
            // Other calls may still get their answers in the old session.
            std::erase_if(left_clients_, [](const auto& left) { return left.expired(); });
            left_clients_.push_back(previous);
            previous.reset();
        }
        McpServerStatus& status = statuses_[name];
        status.state = McpServerState::Connecting;
        status.error.clear();
        status.output.clear();
    }
    if (previous) previous->disconnect();
    previous.reset();

    auto st = client->connect(allow_interactive_oauth, init_timeout_ms);
    std::vector<McpToolInfo> tools_vec;
    if (st.ok()) {
        auto tools = client->list_tools();
        if (tools.ok()) {
            tools_vec = std::move(*tools.value);
        } else if (const int code = tools.error->code;
                   code == kMcpcServerEnded || code == kMcpcNotReceived || code == kMcpcStopped) {
            client->disconnect();  // it has ended right after its first answer
            st = Status::Err(tools.error->message, code);
        }
    }

    std::lock_guard<std::mutex> lk(mu_);
    connecting_clients_.erase(name);
    McpServerStatus ms;
    if (st.ok()) {
        ms.state = McpServerState::Connected;
        ms.server_info = client->server_info();
        ms.tool_count = tools_vec.size();
        cached_tools_[name] = std::move(tools_vec);
        clients_[name] = std::move(client);
    } else {
        ms.state = (st.error->code == 401) ? McpServerState::AuthRequired : McpServerState::Error;
        ms.error = st.error->message;
        ms.output = client->printed();
        cached_tools_.erase(name);
    }
    statuses_[name] = std::move(ms);
    return st;
}

Result<std::shared_ptr<McpClient>> McpManager::working_client(const std::string& name,
                                                              const std::shared_ptr<McpClient>& broken,
                                                              bool& is_new) {
    using Found = Result<std::shared_ptr<McpClient>>;
    AttemptPtr attempt;
    bool is_ours = false;
    {
        std::lock_guard<std::mutex> lk(mu_);
        is_new = broken != nullptr;
        if (auto it = clients_.find(name); it != clients_.end() && it->second != broken && it->second->is_connected()) {
            return Found::Ok(it->second);
        }
        auto cfg = configs_.find(name);
        if (cfg == configs_.end()) return Found::Err("There is no MCP server named " + name);
        if (cfg->second.disabled) return Found::Err("The MCP server " + name + " is disabled");
        attempt = attempt_for(name, is_ours);
    }
    is_new = true;
    const Status st = is_ours ? make_attempt(name, attempt, /*allow_interactive_oauth=*/false, kMcpcLazyConnectMs,
                                             /*recovering=*/true)
                              : wait_for_attempt(attempt, kMcpcLazyConnectMs);
    std::string problem = st.ok() ? kMcpcStoppedText : st.error->message;
    if (st.ok()) {
        std::lock_guard<std::mutex> lk(mu_);
        if (auto it = clients_.find(name); it != clients_.end()) return Found::Ok(it->second);
    }
    return Found::Err("The MCP server " + name + " isn't available: " + problem);
}

template <typename T>
Result<T> McpManager::ask_server(const std::string& name, const std::function<Result<T>(McpClient&)>& ask) {
    std::shared_ptr<McpClient> client;
    for (;;) {
        bool is_new = false;
        auto found = working_client(name, client, is_new);
        if (!found.ok()) return Result<T>::Err(found.error->message);
        client = std::move(*found.value);
        auto answer = ask(*client);
        if (answer.ok() || answer.error->code != kMcpcNotReceived || is_new) return answer;
    }
}

std::vector<std::string> McpManager::connect_all(std::vector<std::string>* errors_out,
                                                 bool allow_interactive_oauth,
                                                 int init_timeout_ms,
                                                 bool skip_cached_codemode) {
    std::vector<std::string> targets;
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (const auto& [name, cfg] : configs_) {
            if (cfg.disabled) continue;
            if (skip_cached_codemode && cfg.expose == "codemode") {
                auto sit = schema_cache_.find(name);
                if (sit != schema_cache_.end() && !sit->second.empty()) continue;
            }
            targets.push_back(name);
        }
    }
    if (targets.empty()) return {};

    // Connect enabled MCP servers in parallel (bounded concurrency) for fast startup.
    std::atomic<size_t> next_idx{0};
    std::mutex out_mu;
    std::vector<std::string> connected;
    std::vector<std::string> errs;

    size_t n_workers = std::min<size_t>(targets.size(), 8);
    std::vector<std::thread> workers;
    workers.reserve(n_workers);
    for (size_t w = 0; w < n_workers; ++w) {
        workers.emplace_back([&]() {
            while (!shutting_down_.load()) {
                size_t i = next_idx.fetch_add(1);
                if (i >= targets.size()) break;
                const std::string& name = targets[i];
                auto st = connect_server(name, allow_interactive_oauth, init_timeout_ms);
                std::lock_guard<std::mutex> lk(out_mu);
                if (st.ok()) {
                    connected.push_back(name);
                } else {
                    errs.push_back(name + ": " + st.error->message);
                }
            }
        });
    }
    for (auto& t : workers) {
        if (t.joinable()) t.join();
    }
    if (errors_out) {
        std::sort(errs.begin(), errs.end());
        for (auto& e : errs) errors_out->push_back(std::move(e));
    }
    return connected;
}

void McpManager::connect_all_async(std::function<void(const std::string& name)> on_update,
                                   bool allow_interactive_oauth,
                                   int init_timeout_ms,
                                   bool skip_cached_codemode) {
    std::vector<std::pair<std::string, AttemptPtr>> targets;
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (const auto& [name, cfg] : configs_) {
            if (cfg.disabled) continue;
            if (skip_cached_codemode && cfg.expose == "codemode") {
                auto sit = schema_cache_.find(name);
                if (sit != schema_cache_.end() && !sit->second.empty()) continue;
            }
            bool is_new = false;
            AttemptPtr attempt = attempt_for(name, is_new);
            if (!is_new) continue;
            targets.emplace_back(name, std::move(attempt));
            statuses_[name].state = McpServerState::Connecting;
            statuses_[name].error.clear();
            statuses_[name].output.clear();
        }
    }
    if (targets.empty()) return;

    std::lock_guard<std::mutex> blk(bg_mu_);
    bg_threads_.emplace_back([this, targets = std::move(targets), on_update = std::move(on_update),
                              allow_interactive_oauth, init_timeout_ms]() {
        std::atomic<size_t> next_idx{0};
        size_t n_workers = std::min<size_t>(targets.size(), 8);
        std::vector<std::thread> workers;
        workers.reserve(n_workers);
        for (size_t w = 0; w < n_workers; ++w) {
            workers.emplace_back([&]() {
                while (true) {
                    size_t i = next_idx.fetch_add(1);
                    if (i >= targets.size()) break;
                    const auto& [name, attempt] = targets[i];
                    (void)make_attempt(name, attempt, allow_interactive_oauth, init_timeout_ms, /*recovering=*/false);
                    if (on_update && !shutting_down_.load()) {
                        on_update(name);
                    }
                }
            });
        }
        for (auto& t : workers) {
            if (t.joinable()) t.join();
        }
    });
}

void McpManager::join_bg_threads() {
    std::vector<std::thread> threads;
    {
        std::lock_guard<std::mutex> blk(bg_mu_);
        threads.swap(bg_threads_);
    }
    for (auto& t : threads) {
        if (t.joinable()) t.join();
    }
}

void McpManager::disconnect_server(const std::string& name, McpServerState new_state) {
    std::shared_ptr<McpClient> client;
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (auto it = clients_.find(name); it != clients_.end()) {
            client = std::move(it->second);
            clients_.erase(it);
        }
        cached_tools_.erase(name);
        if (configs_.count(name)) {
            statuses_[name] = McpServerStatus{new_state, "", "", 0, ""};
        }
    }
    if (client) client->disconnect();
}

void McpManager::shutdown() {
    shutting_down_.store(true);
    std::vector<std::shared_ptr<McpClient>> to_stop;
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (auto& [_, c] : connecting_clients_) {
            if (c) to_stop.push_back(c);
        }
        for (auto& [_, c] : clients_) {
            if (c) to_stop.push_back(c);
        }
        for (auto& left : left_clients_) {
            if (auto c = left.lock()) to_stop.push_back(std::move(c));
        }
    }
    connect_cv_.notify_all();
    std::vector<std::thread> stopping;  // all at once, because each may take a moment
    for (auto& c : to_stop) stopping.emplace_back([&c] { c->disconnect(); });
    for (auto& t : stopping) t.join();
    join_bg_threads();
    {
        std::lock_guard<std::mutex> lk(mu_);
        clients_.clear();
        connecting_clients_.clear();
    }
}

std::string McpManager::server_output(const std::string& name) const {
    std::shared_ptr<McpClient> client;
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (auto it = clients_.find(name); it != clients_.end()) client = it->second;
        else if (auto st = statuses_.find(name); st != statuses_.end()) return st->second.output;
    }
    return client ? client->printed() : "";
}

std::string McpManager::server_output_report(const std::string& name) const {
    const std::string output = server_output(name);
    if (output.empty() || server_status(name).error.find(output) != std::string::npos) return "";
    std::string report = name + " has printed:";
    for (size_t at = 0; at < output.size();) {
        const size_t end = std::min(output.find('\n', at), output.size());
        report += "\n  " + output.substr(at, end - at);
        at = end + 1;
    }
    return report;
}

McpClient* McpManager::get_client(const std::string& name) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = clients_.find(name);
    return (it == clients_.end()) ? nullptr : it->second.get();
}

std::shared_ptr<McpClient> McpManager::get_client_shared(const std::string& name) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = clients_.find(name);
    return (it == clients_.end()) ? nullptr : it->second;
}

std::map<std::string, McpServerStatus> McpManager::status_snapshot() const {
    std::lock_guard<std::mutex> lk(mu_);
    return statuses_;
}

McpServerStatus McpManager::server_status(const std::string& name) const {
    std::lock_guard<std::mutex> lk(mu_);
    if (auto it = statuses_.find(name); it != statuses_.end()) return it->second;
    return {};
}

std::string McpManager::make_qualified_tool_name(std::string_view server, std::string_view tool) {
    return "mcp__" + std::string(server) + "__" + std::string(tool);
}

bool McpManager::parse_qualified_tool_name(std::string_view full_name,
                                           std::string& server_out,
                                           std::string& tool_out) {
    if (!full_name.starts_with("mcp__")) return false;
    std::string_view rest = full_name.substr(5);
    size_t sep = rest.find("__");
    if (sep == std::string_view::npos || sep == 0 || sep + 2 >= rest.size()) return false;
    server_out = std::string(rest.substr(0, sep));
    tool_out = std::string(rest.substr(sep + 2));
    return true;
}

std::vector<McpToolInfo> McpManager::all_tools() {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<McpToolInfo> out;
    for (const auto& [_, list] : cached_tools_) {
        for (const auto& t : list) out.push_back(t);
    }
    // Surface embedded schema cache entries ONLY for active (configured & enabled) servers
    // that have not connected live yet.
    for (const auto& [sname, list] : schema_cache_) {
        if (cached_tools_.count(sname) > 0) continue;
        auto cfg_it = configs_.find(sname);
        if (cfg_it == configs_.end() || cfg_it->second.disabled) continue;
        for (const auto& t : list) out.push_back(t);
    }
    return out;
}

std::vector<ToolSpec> McpManager::direct_tool_specs() {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<ToolSpec> out;
    for (const auto& [sname, list] : cached_tools_) {
        auto cfg_it = configs_.find(sname);
        if (cfg_it != configs_.end() && cfg_it->second.expose == "codemode") {
            continue;  // Surfaced on demand via tool_search + code_exec (mcp.<server>.<tool>)
        }
        for (const auto& t : list) {
            ToolSpec spec;
            spec.name = make_qualified_tool_name(sname, t.name);
            spec.description = "[MCP:" + sname + "] " + t.description;
            spec.input_schema_json = t.input_schema_json;
            out.push_back(std::move(spec));
        }
    }
    return out;
}

Result<std::string> McpManager::call_tool(const std::string& server_name,
                                          const std::string& tool_name,
                                          const std::string& args_json) {
    auto answer = ask_server<std::string>(
        server_name, [&](McpClient& client) { return client.call_tool(tool_name, args_json); });
    if (!answer.ok() && answer.error->code == kMcpcServerEnded) {
        answer.error->message += "\nThe call isn't repeated, because the server may have carried it out.";
    }
    return answer;
}

Result<std::string> McpManager::read_resource(const std::string& server_name, const std::string& uri) {
    return ask_server<std::string>(server_name, [&](McpClient& client) { return client.read_resource(uri); });
}

ToolExecutionResult McpManager::execute_tool(const std::string& server_name,
                                             const std::string& tool_name,
                                             const std::string& args_json,
                                             const std::string& session_id,
                                             const std::string& parent_call_id,
                                             const std::string* hook_question) {
    int64_t t0 = unix_now_ms();
    std::string perm_tool_name = "mcp:" + server_name + ":" + tool_name;
    std::string decision_label = "allow";

    if (permissions_) {
        PermissionRequest preq;
        preq.tool_name = perm_tool_name;
        preq.target = server_name + "/" + tool_name;
        preq.summary = "Call MCP tool " + server_name + "." + tool_name;
        preq.details = args_json;
        auto dec = permissions_->check(preq, hook_question);
        decision_label = dec.decision_label;
        if (!dec.allowed) {
            ToolExecutionResult denied{"Permission denied: " + dec.reason, true, "",
                                       decision_label};
            if (store_ && store_->is_open() && !session_id.empty()) {
                ToolAuditRecord aud;
                aud.session_id = session_id;
                aud.parent_call_id = parent_call_id;
                aud.tool_name = perm_tool_name;
                aud.args_json = args_json;
                aud.decision = decision_label;
                aud.duration_ms = unix_now_ms() - t0;
                aud.result_summary = denied.output;
                aud.is_error = true;
                (void)store_->log_tool_audit(aud);
            }
            return denied;
        }
    }

    // Reset timer after interactive permission check so tool_audit.duration_ms reflects execution time.
    t0 = unix_now_ms();

    auto call_res = call_tool(server_name, tool_name, args_json);
    ToolExecutionResult out =
        call_res.ok()
            ? ToolExecutionResult{std::move(*call_res.value), false, "", decision_label}
            : ToolExecutionResult{"Error: " + call_res.error->message, true, "", decision_label};

    if (store_ && store_->is_open() && !session_id.empty()) {
        ToolAuditRecord aud;
        aud.session_id = session_id;
        aud.parent_call_id = parent_call_id;
        aud.tool_name = perm_tool_name;
        aud.args_json = args_json;
        aud.decision = decision_label;
        aud.duration_ms = unix_now_ms() - t0;
        aud.result_summary = utf8_prefix(out.output, 512);
        aud.is_error = out.is_error;
        (void)store_->log_tool_audit(aud);
    }
    return out;
}

}  // namespace proteus
