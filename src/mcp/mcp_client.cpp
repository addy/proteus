#include "mcp/mcp_client.hpp"
#include "llm/provider.hpp"
#include "security/github_tokens.hpp"
#include "security/project_trust.hpp"
#include "tools/feedback.hpp"

#include "core/json_compact.hpp"
#include "core/json_file.hpp"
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
#include <set>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

namespace proteus {

namespace {

// Error codes of rpc_request().
constexpr int kMcpcServerEnded = -1001;  // after it got the request, or may have got it
constexpr int kMcpcNoAnswer = -1002;     // in time
constexpr int kMcpcNotReceived = -1003;  // the server had ended, or forgotten the session. It can be asked again
constexpr int kMcpcStopped = -1004;      // by us
constexpr int kMcpcNotRead = -1005;      // the server runs, but hasn't read the request in time
constexpr int kMcpcGivenUp = -1006;      // by the user, after the server got the request
constexpr int kMcpcTooLong = -1007;      // the answer, so we haven't read it
constexpr int kMcpcNoMethod = -1008;     // the server doesn't know such a request
constexpr int kMcpcCancelled = -2;       // by the user, before that

constexpr const char* kMcpcStoppedText = "The server was stopped";
constexpr const char* kMcpcCancelledText = "Cancelled by user";
constexpr const char* kMcpcTooLongText = "The server's answer is larger than 16 MiB, so it wasn't read";
constexpr int kMcpcLazyConnectMs = 15000;   // for a call that needs a server which isn't connected
constexpr int kMcpcPostMs = 15000;          // for a message over HTTP that has no answer
constexpr int kMcpcSendMs = 60000;          // for each wait until a server over HTTP takes more of a request
constexpr int kMcpcLastWordsMs = 300;       // for messages that are under way when we disconnect
constexpr int kMcpcRenewPauseMs = 1000;     // the least between two looks at the tools of a server that has changed them
constexpr int kMcpcMostRenewPauseMs = 60000;
constexpr int kMcpcRenewWaitMs = 2000;      // for the tools that a call has changed
// For the stream on which a server over HTTP can say something outside of a call:
constexpr int kMcpcListenPauseMs = 1000;    // the least before we open it again. It doubles if that doesn't last
constexpr int kMcpcMostListenPauseMs = 5 * 60000;
constexpr int kMcpcLongStreamMs = 10000;
constexpr int kMcpcMostSilenceMs = 5 * 60000;  // then the connection may be dead
constexpr size_t kMcpcMostQuestions = 8;    // of one server at the same time
constexpr size_t kMcpcMostWaiting = 1000;   // answers to a server that doesn't read them

// How much a server can send. What is longer is cut if that doesn't change its meaning, and refused otherwise.
constexpr size_t kMcpcMostMessage = 16 * 1024 * 1024;
constexpr size_t kMcpcMostErrorPage = 64 * 1024;    // of a web server
constexpr size_t kMcpcMostError = 8 * 1024;
constexpr size_t kMcpcMostErrorLine = 500;
constexpr size_t kMcpcMostId = 1000;                // of a request of the server's
constexpr size_t kMcpcMostSampling = 256 * 1024;
constexpr size_t kMcpcMostFormText = 4000;
constexpr size_t kMcpcMostFormSchema = 64 * 1024;
constexpr size_t kMcpcMostFormFields = 50;
constexpr size_t kMcpcMostInstructions = 300;
constexpr size_t kMcpcMostTools = 2000;
constexpr size_t kMcpcMostResources = 2000;
constexpr int kMcpcMostPages = 100;                 // of a list
constexpr size_t kMcpcMostToolName = 200;
constexpr size_t kMcpcMostToolDescription = 16 * 1024;
constexpr size_t kMcpcMostToolSchema = 256 * 1024;
constexpr int kMcpcMostToolSchemaDepth = 100;

int64_t mcpc_now_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

// "300 ms", "1 second", "90 seconds", "10 minutes", "2 hours"
std::string mcpc_time_text(int64_t ms) {
    const int64_t s = ms / 1000;
    const auto count = [](int64_t n, const char* unit) { return std::to_string(n) + " " + unit + (n == 1 ? "" : "s"); };
    if (ms < 1000) return std::to_string(ms) + " ms";
    if (s >= 3600 && s % 3600 == 0) return count(s / 3600, "hour");
    if (s >= 120 && s % 60 == 0) return count(s / 60, "minute");
    return count(s, "second");
}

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

static std::string mcpc_cut(std::string text, size_t most_bytes) {
    if (text.size() <= most_bytes) return text;
    utf8_truncate(text, most_bytes);
    return text + "...";
}

// How deep the objects and lists of a JSON text lie in each other.
static int mcpc_json_depth(std::string_view json) {
    int depth = 0, most = 0;
    bool in_string = false;
    for (size_t i = 0; i < json.size(); ++i) {
        const char c = json[i];
        if (c == '\\') ++i;  // only strings have them
        else if (c == '"') in_string = !in_string;
        else if (!in_string && (c == '{' || c == '[')) most = std::max(most, ++depth);
        else if (!in_string && (c == '}' || c == ']')) --depth;
    }
    return most;
}

namespace {

// Reads a message that is too long to keep, only to find out whose it is. Its id can stand anywhere.
class McpcLongMessage {
public:
    void read(std::string_view text) {
        for (const char c : text) {
            if (broken_) return;
            const int depth = depth_;
            if (in_string_) {
                if (escaped_) escaped_ = false;
                else if (c == '\\') escaped_ = true;
                else if (c == '"') in_string_ = false;
            } else if (depth == 0) {
                if (c == ' ' || c == '\t' || c == '\r') continue;
                broken_ = started_ || c != '{';  // something else that the server has printed
                started_ = true;
                depth_ = 1;
            } else if (c == '"') {
                in_string_ = true;
            } else if (c == '{' || c == '[') {
                ++depth_;
            } else if (c == '}' || c == ']') {
                --depth_;
            }
            if (depth != 1) continue;
            if (depth_ == 0 || (c == ',' && !in_string_)) end_field();
            else if (field_.size() <= kMcpcMostId) field_ += c;
        }
    }
    bool is_message() const { return started_ && !broken_ && depth_ == 0; }
    bool is_request() const { return is_request_; }
    const std::string& id() const { return id_; }  // as JSON, or "" without one

private:
    // `field_` is the start of one of the message's own fields, such as "id": 7
    void end_field() {
        const std::string json = "{" + std::exchange(field_, "") + "}";
        const std::string_view name = std::string_view(json).substr(json.find_first_not_of(" \t\r", 1));
        if (!name.starts_with("\"id\"") && !name.starts_with("\"method\"")) return;
        yyjson_doc* doc = yyjson_read(json.data(), json.size(), 0);
        yyjson_val* root = yyjson_doc_get_root(doc);
        if (yyjson_val* id = yyjson_obj_get(root, "id")) id_ = val_to_json(id);
        if (yyjson_obj_get(root, "method")) is_request_ = true;
        yyjson_doc_free(doc);
    }

    std::string field_, id_;
    int depth_ = 0;
    bool started_ = false, broken_ = false, in_string_ = false, escaped_ = false, is_request_ = false;
};

}  // namespace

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

// What one mcp.json adds to the servers in `out`. With `only_switches`, that is just "disabled" and "expose", from entries
// without url and command, for servers that `out` already has.
struct McpJsonMerge {
    std::map<std::string, McpServerConfig>& out;
    std::vector<std::string>& mistakes;
    std::map<std::string, std::string>& places;  // of the entries that neither have a url nor a command so far
    bool expand_env = true;
    bool only_switches = false;
};

static bool stays_off(const McpServerConfig& cfg) { return cfg.disabled || (cfg.args_unusable && cfg.transport == McpTransportKind::Stdio); }

// Reads all but the switches.
static void read_mcp_server(const JsonFile& file, JsonSettings& entry, McpServerConfig& to, std::vector<std::string>& mistakes, bool expand_env) {
    const auto expanded = [&](const std::string& text) { return expand_env ? expand_env_vars(text) : text; };
    (void)entry.any("type");  // Other programs need it. Here, the address or the command says it.
    std::string command, url;
    if (entry.text("command", command) && !command.empty()) {
        to.transport = McpTransportKind::Stdio;
        to.command = expanded(command);
    }
    if (entry.text("url", url) && !url.empty()) {
        if (!command.empty()) {
            entry.wrong("isn't used, because there is also a \"command\".");
        } else {
            to.transport = McpTransportKind::StreamableHttp;
            to.url = expanded(url);
        }
    }
    if (yyjson_val* timeout = entry.any("timeout")) {
        const double ms = yyjson_is_num(timeout) ? yyjson_get_num(timeout) : 0;
        if (ms >= 1000) to.timeout_ms = static_cast<int>(std::min<double>(ms, INT32_MAX));
        else entry.wrong("has to be a number of milliseconds, at least 1000.");
    }
    if (yyjson_val* args = entry.any("args")) {
        to.args.clear();
        size_t i = 0, n = 0;
        yyjson_val* arg = nullptr;
        yyjson_arr_foreach(args, i, n, arg) {
            if (yyjson_is_str(arg)) to.args.push_back(expanded(yyjson_get_str(arg)));
        }
        to.args_unusable = !yyjson_is_arr(args) || to.args.size() != yyjson_arr_size(args);
        if (to.args_unusable) entry.wrong("has to be a list of texts, from [ to ]. The server stays off, because it would do something else without them.");
    }
    const auto add_texts = [&](const char* name, std::map<std::string, std::string>& values) {
        std::map<std::string, std::string> added;
        entry.named_texts(name, added);
        for (const auto& [key, value] : added) values[key] = expanded(value);
    };
    add_texts("env", to.env);
    add_texts("headers", to.headers);
    add_texts("http_headers", to.headers);
    if (yyjson_val* oauth = entry.object("oauth")) {
        JsonSettings from(file, oauth, mistakes);
        const auto text = [&](const char* name, std::string& value, bool has_variables) {
            std::string typed;
            if (from.text(name, typed) && !typed.empty()) value = has_variables ? expanded(typed) : typed;
        };
        // mcp_server_variables() has to know each text with variables.
        text("client_id", to.oauth.client_id, true);
        text("client_secret", to.oauth.client_secret, true);
        text("scope", to.oauth.scope, false);
        text("callback_host", to.oauth.callback_host, false);
        text("redirect_uri", to.oauth.redirect_uri, true);
        if (const auto port = from.number("callback_port", 0, 65535); port && *port > 0) to.oauth.callback_port = static_cast<int>(*port);
        if (bool skip = false; from.flag("insecure_skip_verify", skip) && skip) to.oauth.insecure_skip_verify = true;
        from.check_names();
    }
    // Propagate configured server HTTP headers (e.g. X-Grafana-URL) into OAuth discovery.
    to.oauth.extra_headers = to.headers;
}

static void merge_mcp_json(const std::string& source, const JsonFile& file, const McpJsonMerge& merge) {
    JsonSettings from(file, file.root(), merge.mistakes);
    yyjson_val* servers = from.object("mcpServers");
    yyjson_val* others = from.object("servers");
    if (!servers) servers = others;
    else if (others) from.wrong("isn't used, because there is also \"mcpServers\".");
    if (yyjson_obj_get(file.root(), "mcpServers") || yyjson_obj_get(file.root(), "servers")) {
        from.check_names();
    } else if (yyjson_obj_size(file.root()) > 0) {
        merge.mistakes.push_back(source + ": There is no \"mcpServers\" in this file, so Proteus takes no server from it.");
    }

    static const Choices kExpose{{"codemode", "direct", "both"}};
    std::set<std::string> seen;
    size_t idx = 0, max = 0;
    yyjson_val* key = nullptr;
    yyjson_val* val = nullptr;
    JsonSettings entries(file, servers, merge.mistakes, true, true);
    yyjson_obj_foreach(servers, idx, max, key, val) {
        const std::string name = yyjson_get_str(key);
        if ((is_note(key) && !yyjson_is_obj(val)) || !seen.insert(name).second) continue;
        yyjson_val* found = entries.object(name.c_str());
        if (!found) continue;
        const auto defines = [&](const char* field) { return yyjson_get_len(yyjson_obj_get(found, field)) > 0; };
        const bool defined = defines("url") || defines("command");
        if (merge.only_switches && (defined || !merge.out.count(name))) continue;

        JsonSettings entry(file, found, merge.mistakes);
        McpServerConfig& cfg = merge.out[name];
        cfg.name = name;
        // One server is never a mix of the project's settings and the user's.
        const bool switches = merge.only_switches || cfg.from_project;
        McpServerConfig unused;
        read_mcp_server(file, entry, switches ? unused : cfg, merge.mistakes, merge.expand_env);
        if (yyjson_val* off = entry.any("disabled")) {
            cfg.disabled = !yyjson_is_false(off);
            if (!yyjson_is_bool(off)) entry.wrong(std::string("has to be true or false") + (yyjson_is_str(off) ? ", without quotes" : "") + ". Until then, the server stays off.");
        }
        std::string expose;
        if (entry.choice("expose", expose, kExpose) && !expose.empty()) cfg.expose = expose;
        for (const std::string& setting : entry.used()) {
            if (!switches || setting == "disabled" || setting == "expose") cfg.from[setting] = source;
        }
        entry.check_names();

        if (defined) merge.places.erase(name);
        else if (!defines_mcp_server(cfg)) merge.places[name] = file.place(key);
    }
    entries.check_names();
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
static void add_project_servers(const std::string& source,
                                const JsonFile& file,
                                const JsonFile* explicit_file,
                                const std::string& own_file,
                                const McpJsonMerge& merge) {
    std::map<std::string, McpServerConfig>& out = merge.out;
    std::map<std::string, McpServerConfig> named, unexpanded, theirs;
    std::vector<std::string> told_below;
    std::map<std::string, std::string> places;
    if (explicit_file) merge_mcp_json("", *explicit_file, {named, told_below, places});
    merge_mcp_json(source, file, {unexpanded, told_below, places, /*expand_env=*/false});
    std::vector<std::string> own_urls;
    for (const auto& [_, own] : out) own_urls.push_back(own.url);
    for (const auto& [_, own] : named) own_urls.push_back(own.url);

    merge_mcp_json(source, file, {out, told_below, places, true, /*only_switches=*/true});
    places.clear();
    merge_mcp_json(source, file, {theirs, merge.mistakes, places});
    for (const auto& [name, place] : places) {
        if (!out.count(name) && !stays_off(theirs[name])) merge.places[name] = place;
    }
    for (auto& [name, entry] : theirs) {
        // The user's own server stays when the file on the command line is about it.
        auto n = named.find(name);
        const bool kept = n != named.end() && (out.count(name) || defines_mcp_server(n->second));
        if (kept || !defines_mcp_server(entry)) continue;
        if (const std::string var = misdirected_github_token(unexpanded[name], entry.url, own_urls);
            !var.empty()) {
            const auto mine = out.find(name);
            const bool have_one = mine != out.end() && defines_mcp_server(mine->second);
            const bool mine_runs = have_one && !stays_off(mine->second);
            const std::string notice = printable_line(
                "Your GitHub token $" + var + " isn't sent to " + printable_host(entry.url) +
                ", so this project's MCP server '" + name + "' stays off" +
                (mine_runs ? ", and yours is used" : "") + ". To allow it, add a server with that address to " +
                printable_path(own_file) + " (it can be disabled there).");
            if (have_one) {
                mine->second.held_back = notice;
                continue;
            }
            entry = unexpanded[name];  // without the values of its variables
            entry.disabled = true;
            entry.held_back = notice;
        }
        entry.from_project = true;
        out[name] = std::move(entry);
        merge.places.erase(name);  // the user's entry without a program is gone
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
    std::vector<std::string> mistakes;
    std::map<std::string, std::string> places;
    merge_mcp_json("mcp.json", JsonFile("mcp.json", json), {out, mistakes, places, expand_env});
    for (auto& [name, cfg] : out) cfg.disabled = stays_off(cfg);
    return out;
}

static std::string mcp_server_without_program(const std::string& place) { return place + ": This server has neither a \"url\" nor a \"command\", so Proteus leaves it out."; }

Result<std::vector<std::string>> check_mcp_json(const std::string& path, const std::string& json) {
    const JsonFile file(printable_path(path), json);
    if (!file.root()) return Result<std::vector<std::string>>::Err(file.problem());
    std::map<std::string, McpServerConfig> servers;
    std::vector<std::string> mistakes;
    std::map<std::string, std::string> places;
    merge_mcp_json(printable_path(path), file, {servers, mistakes, places, /*expand_env=*/false});
    for (const auto& [name, place] : places) {
        if (!stays_off(servers[name])) mistakes.push_back(mcp_server_without_program(place));
    }
    return Result<std::vector<std::string>>::Ok(std::move(mistakes));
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
    bool strict_explicit,
    std::vector<std::string>* mistakes) {
    using Servers = std::map<std::string, McpServerConfig>;
    Servers out;
    std::vector<std::string> nobody_asks;
    std::vector<std::string>& told = mistakes ? *mistakes : nobody_asks;
    std::map<std::string, std::string> places;
    const McpJsonMerge merge{out, told, places};

    const std::string explicit_name = printable_path(explicit_mcp_json);
    std::optional<JsonFile> explicit_file;
    if (!explicit_mcp_json.empty()) {
        const auto raw = OverlayFS::read_raw_file(explicit_mcp_json);
        if (!raw.ok()) return Result<Servers>::Err(raw.error->message);
        explicit_file.emplace(explicit_name, *raw.value);
        if (!explicit_file->root()) return Result<Servers>::Err(explicit_file->problem());
    }
    for (const Layer layer : {Layer::Zip, Layer::User, Layer::Project}) {
        if (strict_explicit) break;
        const auto raw = overlay.read_layer_file(layer, "mcp.json");
        if (!raw.ok() && raw.error->code == kErrNoFile) continue;
        const std::string source = printable_path(join_path(overlay.layer_root(layer), "mcp.json"));
        const JsonFile file(source, raw.value.value_or(""));
        if (!file.root()) told.push_back((raw.ok() ? file.problem() : raw.error->message) + ". Proteus uses nothing from this file.");
        else if (layer != Layer::Project || overlay.project_is_home()) merge_mcp_json(source, file, merge);
        else add_project_servers(source, file, explicit_file ? &*explicit_file : nullptr, join_path(overlay.raw_user_root(), "mcp.json"), merge);
    }
    if (explicit_file) merge_mcp_json(explicit_name, *explicit_file, merge);
    for (auto& [name, cfg] : out) cfg.disabled = stays_off(cfg);

    for (const auto& [name, place] : places) {
        const auto server = out.find(name);
        if (server != out.end() && server->second.disabled) continue;
        if (server != out.end()) out.erase(server);
        told.push_back(mcp_server_without_program(place));
    }
    return Result<Servers>::Ok(std::move(out));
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

// --- McpCallLimit ---

void McpCallLimit::progress(int64_t now_ms) {
    since_ms_ = now_ms;
    progress_ = true;
}

void McpCallLimit::restart(int64_t now_ms) { since_ms_ = now_ms; }

int64_t McpCallLimit::left_ms(int64_t now_ms, bool waits_for_us) const {
    const int64_t longest = start_ms_ + longest_ms() - now_ms;
    return waits_for_us ? longest : std::min(longest, since_ms_ + timeout_ms_ - now_ms);
}

std::string McpCallLimit::why_over(int64_t now_ms) const {
    if (now_ms - start_ms_ >= longest_ms()) {
        return std::string(progress_ ? "The server kept reporting progress, but didn't answer within "
                                     : "The server didn't answer within ") + mcpc_time_text(longest_ms());
    }
    return (progress_ ? "The server reported progress, but then nothing for " : "The server didn't answer within ") +
           mcpc_time_text(timeout_ms_);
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
        writer_thread_ = std::thread(&McpClient::stdio_writer_loop, this);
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

std::string McpClient::end_reason() const {
    std::lock_guard<std::mutex> lk(end_mu_);
    return end_reason_;
}

void McpClient::stdio_reader_loop() {
    std::string line;
    std::optional<McpcLongMessage> long_message;  // instead of `line`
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
            for (std::string_view text(buf, static_cast<size_t>(n)); !text.empty();) {
                const size_t end = std::min(text.find('\n'), text.size());
                const std::string_view part = text.substr(0, end);
                if (long_message) {
                    long_message->read(part);
                } else if (line.append(part); line.size() > kMcpcMostMessage) {
                    long_message.emplace().read(line);
                    line = std::string();
                }
                if (end == text.size()) break;
                text.remove_prefix(end + 1);
                if (long_message) {
                    if (long_message->is_message()) refuse_long_message(long_message->id(), long_message->is_request());
                    long_message.reset();
                    continue;
                }
                if (line.ends_with('\r')) line.pop_back();
                if (!line.empty() && !handle_incoming_message(line)) remember_printed(line + "\n");
                line.clear();
            }
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }

    // Nobody will answer those who still wait.
    connected_.store(false);
    {
        std::lock_guard<std::mutex> lk(calls_mu_);
        outgoing_cv_.notify_all();
    }
    const Error reason = why_it_ended();
    if (reason.code == kMcpcServerEnded && ended_cb_) ended_cb_();
    std::unique_lock<std::mutex> lk(calls_mu_);
    // The writer knows best whether the server got the last request.
    calls_cv_.wait_for(lk, std::chrono::milliseconds(500), [this] { return !writing_; });
    for (auto& [_, call] : calls_) {
        if (!call->started || call->done) continue;
        call->done = true;
        call->is_error = true;
        call->error_code = reason.code;
        call->payload = reason.message;
    }
    for (auto& question : questions_) question->over.store(true);
    calls_cv_.notify_all();
}

static bool mcpc_write_all(int fd, std::string_view text) {
    while (!text.empty()) {
        const ssize_t n = write(fd, text.data(), text.size());
        if (n > 0) text.remove_prefix(static_cast<size_t>(n));
        else if (n == 0 || errno != EINTR) return false;
    }
    return true;
}

void McpClient::stdio_writer_loop() {
    std::unique_lock<std::mutex> lk(calls_mu_);
    for (;;) {
        outgoing_cv_.wait(lk, [this] { return !connected_.load() || !outgoing_.empty(); });
        if (!connected_.load()) return;
        const Outgoing next = std::move(outgoing_.front());
        outgoing_.pop_front();
        if (next.call) next.call->started = true;
        writing_ = true;
        lk.unlock();
        const bool ok = mcpc_write_all(child_stdin_, next.line);
        lk.lock();
        writing_ = false;
        // Without its end, the server can't have understood a message.
        if (next.call) (ok ? next.call->sent : next.call->started) = ok;
        if (!ok) write_failed_ = true;
        calls_cv_.notify_all();
        if (!ok) return;
    }
}

bool McpClient::stdio_queue(const std::string& json, const CallPtr& call) {
    if (!connected_.load() || write_failed_) return false;
    outgoing_.push_back({json + "\n", call});
    outgoing_cv_.notify_one();
    return true;
}

Result<std::string> McpClient::stdio_request(const CallPtr& call,
                                             const std::string& json,
                                             const std::function<bool()>& should_cancel) {
    std::unique_lock<std::mutex> lk(calls_mu_);
    const bool was_running = stdio_queue(json, call);
    bool cancelled = false;
    while (!call->done) {
        if (!call->started && (!connected_.load() || write_failed_)) {
            lk.unlock();
            const Error reason = why_it_ended();
            // If we have stopped the server while the request was waiting, nobody wants it to go on.
            const bool given_up = was_running && reason.code == kMcpcStopped;
            return Result<std::string>::Err(reason.message, given_up ? kMcpcStopped : kMcpcNotReceived);
        }
        const int64_t left_ms = call->limit.left_ms(mcpc_now_ms(), waits_for_us(call->id));
        if (cancelled || left_ms <= 0) return give_up(call, cancelled);
        calls_cv_.wait_for(lk, std::chrono::milliseconds(should_cancel ? std::min<int64_t>(left_ms, 25) : left_ms));
        if (!should_cancel || call->done) continue;
        lk.unlock();
        cancelled = should_cancel();
        lk.lock();
    }
    return answer_of(*call);
}

Result<std::string> McpClient::answer_of(Call& call) {
    if (!call.is_error) return Result<std::string>::Ok(std::move(call.payload));
    const bool is_the_servers = call.error_code == -1 || call.error_code == kMcpcNoMethod;
    return Result<std::string>::Err(is_the_servers ? "MCP error (" + call.method + "): " + call.payload : call.payload, call.error_code);
}

Result<std::string> McpClient::give_up(const CallPtr& call, bool by_user) {
    call->done = true;
    const auto queued = std::find_if(outgoing_.begin(), outgoing_.end(), [&](const Outgoing& o) { return o.call == call; });
    if (queued != outgoing_.end()) {
        outgoing_.erase(queued);
    } else if (call->started || call->sent) {
        tell_server_to_stop(*call, by_user ? "The user cancelled the call" : "The client's time limit is over");
    }
    if (by_user) return Result<std::string>::Err(kMcpcCancelledText, call->sent ? kMcpcGivenUp : kMcpcCancelled);
    if (call->sent) return Result<std::string>::Err(call->limit.why_over(mcpc_now_ms()), kMcpcNoAnswer);
    return Result<std::string>::Err("The server didn't read the request within " + mcpc_time_text(call->timeout_ms), kMcpcNotRead);
}

void McpClient::tell_server_to_stop(const Call& call, const char* reason) {
    if (call.method == "initialize") return;  // the specification doesn't allow it
    const std::string notice = build_jsonrpc_notification(
        "notifications/cancelled", "{\"requestId\":" + std::to_string(call.id) + ",\"reason\":\"" + reason + "\"}");
    if (cfg_.transport == McpTransportKind::Stdio) {
        (void)stdio_queue(notice);
    } else {
        (void)posting_.start([this, notice] { (void)http_post_jsonrpc(notice, nullptr, nullptr, /*last_words=*/true); });
    }
}

// --- Questions of the server ---

bool McpClient::waits_for_us(int64_t call) const {
    return std::any_of(questions_.begin(), questions_.end(), [&](const QuestionPtr& q) {
        return !q->over.load() && (q->for_call == 0 || q->for_call == call);
    });
}

void McpClient::reply_to_server(const std::string& reply_json) {
    if (cfg_.transport == McpTransportKind::Stdio) {
        std::lock_guard<std::mutex> lk(calls_mu_);
        if (outgoing_.size() < kMcpcMostWaiting) (void)stdio_queue(reply_json);
    } else {
        (void)posting_.start([this, reply_json] { (void)http_post_jsonrpc(reply_json); }, kMcpcMostWaiting);
    }
}

void McpClient::end_question(Question& question) {
    if (question.over.exchange(true)) return;
    for (auto& [id, call] : calls_) {
        if (question.for_call == 0 || question.for_call == id) call->limit.restart(mcpc_now_ms());
    }
    calls_cv_.notify_all();
}

void McpClient::end_questions_of(int64_t call) {
    for (auto& question : questions_) {
        const bool can_be_for_it = question->calls.erase(call) > 0;
        if (can_be_for_it && question->calls.empty()) end_question(*question);
    }
}

void McpClient::close_question(const QuestionPtr& question) {
    std::lock_guard<std::mutex> lk(calls_mu_);
    end_question(*question);
    std::erase(questions_, question);
}

void McpClient::handle_server_request(const std::string& id_json,
                                      const std::string& method,
                                      const std::string& params_json,
                                      int64_t for_call) {
    const bool sampling = method == "sampling/createMessage";
    if (id_json.size() > kMcpcMostId) return;  // the answer would have to repeat it
    if (method == "ping") return reply_to_server(build_jsonrpc_result(id_json, "{}"));
    if (!sampling && method != "elicitation/create") {
        return reply_to_server(build_jsonrpc_error(id_json, -32601, "Unsupported client method: " + mcp_line(method)));
    }

    // Each on a thread of its own, because an answer can take minutes, and other messages come meanwhile.
    auto question = std::make_shared<Question>();
    question->id = id_json;
    question->for_call = for_call;
    {
        std::lock_guard<std::mutex> lk(calls_mu_);
        if (stopped_.load()) return;  // disconnect() has ended the others, and would wait for this one
        if (for_call != 0) question->calls.insert(for_call);
        for (const auto& [id, call] : calls_) {
            const bool can_ask = call->method == "tools/call" || call->method == "resources/read" || call->method == "prompts/get";
            if (for_call == 0 && can_ask && !call->done) question->calls.insert(id);
        }
        questions_.push_back(question);
    }
    const bool started = answering_.start([this, question, sampling, params_json] {
        const std::string answer = sampling ? answer_sampling(question, params_json) : answer_elicitation(question, params_json);
        if (!question->withdrawn.load()) {
            if (cfg_.transport == McpTransportKind::Stdio) reply_to_server(answer);
            else (void)http_post_jsonrpc(answer);
        }
        close_question(question);
    }, kMcpcMostQuestions);
    if (started) return;
    close_question(question);
    reply_to_server(build_jsonrpc_error(id_json, -32000, "Too many requests at the same time"));
}

std::string McpClient::answer_sampling(const QuestionPtr& question, const std::string& params_json) {
    if (params_json.size() > kMcpcMostSampling) {
        return build_jsonrpc_error(question->id, -32602, "The request is too large. It can have 256 KiB");
    }
    McpSamplingRequest sreq;
    sreq.server_name = cfg_.name;
    sreq.cancelled = [question] { return question->over.load(); };
    SamplingHandler ask;
    {
        std::lock_guard<std::mutex> lk(calls_mu_);
        sreq.during_call = question->for_call != 0 || !calls_.empty();
        ask = sampling_cb_;
    }
    if (!ask) return build_jsonrpc_error(question->id, -32601, "Sampling handler not configured");
    if (yyjson_doc* pdoc = yyjson_read(params_json.c_str(), params_json.size(), 0)) {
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

    auto sres = ask(sreq);
    if (!sres.ok()) return build_jsonrpc_error(question->id, -32000, sres.error->message);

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
    const std::string rjson = mut_to_json(doc);
    yyjson_mut_doc_free(doc);
    return build_jsonrpc_result(question->id, rjson);
}

std::string McpClient::answer_elicitation(const QuestionPtr& question, const std::string& params_json) {
    McpElicitationRequest ereq;
    ereq.server_name = cfg_.name;
    ereq.cancelled = [question] { return question->over.load(); };
    size_t fields = 0;
    if (yyjson_doc* pdoc = yyjson_read(params_json.c_str(), params_json.size(), 0)) {
        yyjson_val* root = yyjson_doc_get_root(pdoc);
        ereq.message = mcpc_cut(j_str(root, "message"), kMcpcMostFormText);
        if (yyjson_val* sch = yyjson_obj_get(root, "requestedSchema")) ereq.requested_schema_json = val_to_json(sch);
        fields = yyjson_obj_size(yyjson_obj_get(yyjson_obj_get(root, "requestedSchema"), "properties"));
        yyjson_doc_free(pdoc);
    }
    if (fields > kMcpcMostFormFields || ereq.requested_schema_json.size() > kMcpcMostFormSchema) {
        return build_jsonrpc_error(question->id, -32602, "The form is too large. It can have 50 fields and 64 KiB");
    }

    ElicitationHandler ask;
    {
        std::lock_guard<std::mutex> lk(calls_mu_);
        ask = elicitation_cb_;
    }
    const McpElicitationResponse eres = ask ? ask(ereq) : default_cli_elicitation_prompt(ereq);
    std::string res_json = "{\"action\":\"" + eres.action + "\"";
    if (eres.action == "accept" && !eres.content_json.empty()) {
        // Over stdio, a message ends with its line, so the content is written anew.
        const JsonFile content("the answer", eres.content_json);
        if (!content.root()) return build_jsonrpc_error(question->id, -32603, "The answer can't be read");
        res_json += ",\"content\":" + val_to_json(content.root());
    }
    return build_jsonrpc_result(question->id, res_json + "}");
}

// Servers that know JSON-RPC 1.0 send "error": null together with a result.
static yyjson_val* mcpc_error_in(yyjson_val* message) {
    yyjson_val* error = yyjson_obj_get(message, "error");
    return yyjson_is_null(error) ? nullptr : error;
}

// Reads the answer to a request of ours. Needs calls_mu_.
static void mcpc_read_answer(yyjson_val* message, bool& is_error, int& error_code, std::string& payload) {
    yyjson_val* error = mcpc_error_in(message);
    is_error = error != nullptr;
    error_code = j_i64(error, "code") == -32601 ? kMcpcNoMethod : -1;  // others could be mistaken for ours
    payload = error ? j_str(error, "message") : val_to_json(yyjson_obj_get(message, "result"));
    if (payload.empty()) payload = val_to_json(error);
    if (is_error) payload = mcpc_cut(std::move(payload), kMcpcMostError);
}

void McpClient::refuse_long_message(const std::string& id_json, bool is_request) {
    if (is_request) {
        if (!id_json.empty()) reply_to_server(build_jsonrpc_error(id_json, -32600, "The message is larger than 16 MiB"));
        return;
    }
    std::lock_guard<std::mutex> lk(calls_mu_);
    for (auto& [id, call] : calls_) {
        if (call->done || std::to_string(id) != id_json) continue;
        call->done = true;
        call->is_error = true;
        call->error_code = kMcpcTooLong;
        call->payload = kMcpcTooLongText;
        calls_cv_.notify_all();
    }
}

bool McpClient::handle_incoming_message(const std::string& json_msg, int64_t for_call) {
    const std::string clean = clean_json_text(json_msg);
    yyjson_doc* doc = yyjson_read(clean.c_str(), clean.size(), 0);
    if (!doc) return false;
    yyjson_val* root = yyjson_doc_get_root(doc);
    if (!yyjson_is_obj(root)) {
        // Version 2025-03-26 has batches.
        bool known = false;
        size_t i = 0, n = 0;
        yyjson_val* message = nullptr;
        yyjson_arr_foreach(root, i, n, message) {
            if (yyjson_is_obj(message) && handle_incoming_message(val_to_json(message), for_call)) known = true;
        }
        yyjson_doc_free(doc);
        return known;
    }

    const std::string method = j_str(root, "method");
    yyjson_val* id_v = yyjson_obj_get(root, "id");
    yyjson_val* params = yyjson_obj_get(root, "params");
    if (!method.empty() && id_v != nullptr) {
        const std::string id_json = val_to_json(id_v);
        const std::string params_json = val_to_json(params);
        yyjson_doc_free(doc);
        handle_server_request(id_json, method, params_json, for_call);
        return true;
    }

    if (method == "notifications/progress") {
        yyjson_val* token = yyjson_obj_get(params, "progressToken");
        std::lock_guard<std::mutex> lk(calls_mu_);
        const auto call = yyjson_is_int(token) ? calls_.find(yyjson_get_sint(token)) : calls_.end();
        if (call != calls_.end()) call->second->limit.progress(mcpc_now_ms());
    } else if (method == "notifications/cancelled") {
        const std::string id_json = val_to_json(yyjson_obj_get(params, "requestId"));
        std::lock_guard<std::mutex> lk(calls_mu_);
        for (auto& question : questions_) {
            if (question->id != id_json) continue;
            question->withdrawn.store(true);
            end_question(*question);
        }
    } else if (method == "notifications/tools/list_changed") {
        tools_have_changed();
    } else if (method.empty() && yyjson_is_int(id_v)) {
        const int64_t id = yyjson_get_sint(id_v);
        // Over HTTP, the answer comes on the connection of its request.
        if (cfg_.transport == McpTransportKind::StreamableHttp && id != for_call) {
            yyjson_doc_free(doc);
            return true;
        }
        bool is_error = false;
        int error_code = -1;
        std::string payload;
        mcpc_read_answer(root, is_error, error_code, payload);
        std::lock_guard<std::mutex> lk(calls_mu_);
        if (const auto it = calls_.find(id); it != calls_.end() && !it->second->done) {
            it->second->done = true;
            it->second->is_error = is_error;
            it->second->error_code = error_code;
            it->second->payload = std::move(payload);
            calls_cv_.notify_all();
        }
    }
    yyjson_doc_free(doc);
    return true;
}

void McpClient::tools_have_changed() {
    tools_outdated_.store(true);
    if (tools_changed_cb_) tools_changed_cb_();
}

HttpRequest McpClient::http_request(const char* method, const std::string& token, bool* in_session) {
    HttpRequest req;
    req.method = method;
    req.url = cfg_.url;
    req.insecure_skip_verify = cfg_.oauth.insecure_skip_verify;
    for (const auto& [k, v] : cfg_.headers) req.headers.emplace_back(k, v);
    if (!token.empty()) req.headers.emplace_back("Authorization", "Bearer " + token);
    std::lock_guard<std::mutex> lk(http_mu_);
    if (!protocol_.empty()) req.headers.emplace_back("MCP-Protocol-Version", protocol_);
    if (!session_id_.empty()) req.headers.emplace_back("Mcp-Session-Id", session_id_);
    if (in_session) *in_session = !session_id_.empty();
    return req;
}

OAuthAccess McpClient::login_for_request(const std::string& refused, const std::function<bool()>& should_cancel) {
    const bool own_header = std::any_of(cfg_.headers.begin(), cfg_.headers.end(),
                                        [](const auto& header) { return to_lower(header.first) == "authorization"; });
    return oauth_ && !own_header ? oauth_->access(cfg_.oauth_server(), refused, should_cancel) : OAuthAccess{};
}

// Whether a server that answers with 400 doesn't know the session any more. The specification has 404 for that, but some
// say "Bad Request: No valid session ID provided". A call is sent again then, so nothing else counts: servers can have
// sessions of their own, and may have carried out the call.
static bool mcpc_knows_no_session(const std::string& body, int64_t call) {
    std::string said = body;
    if (yyjson_doc* doc = yyjson_read(body.data(), body.size(), 0)) {
        yyjson_val* root = yyjson_doc_get_root(doc);
        yyjson_val* id = yyjson_obj_get(root, "id");
        const bool answers_the_call = yyjson_is_int(id) && yyjson_get_sint(id) == call;
        for (std::string text : {j_str(root, "message"), j_str(root, "error"), j_str(yyjson_obj_get(root, "error"), "message")}) {
            if (!text.empty()) said = std::move(text);
        }
        yyjson_doc_free(doc);
        if (answers_the_call) return false;
    }
    said = to_lower(trim(said));
    for (const std::string_view start : {"error: ", "bad request: "}) {
        if (said.starts_with(start)) said.erase(0, start.size());
    }
    if (said.ends_with('.')) said.pop_back();
    const auto is_one_of = [&](std::initializer_list<const char*> texts) {
        return std::any_of(texts.begin(), texts.end(), [&](const char* text) { return said == text; });
    };
    // These can have one more word behind them: "provided", or the ID.
    const auto starts_with_one_of = [&](std::initializer_list<std::string_view> texts) {
        return std::any_of(texts.begin(), texts.end(), [&](std::string_view text) {
            if (!said.starts_with(text)) return false;
            std::string_view rest = std::string_view(said).substr(text.size());
            if (!rest.empty() && rest[0] != ':' && rest[0] != ' ') return false;
            while (rest.starts_with(':') || rest.starts_with(' ')) rest.remove_prefix(1);
            return rest.find_first_of(" \t\r\n") == std::string_view::npos;
        });
    };
    return said.find("mcp-session-id") != std::string::npos ||
           starts_with_one_of({"no valid session id", "invalid session id", "invalid or missing session id", "missing or invalid session id",
                               "invalid or expired session id", "unknown session id", "session id not found"}) ||
           is_one_of({"session not found", "session expired", "invalid session", "unknown session", "server not initialized"});
}

Result<std::string> McpClient::http_post_jsonrpc(const std::string& json_body,
                                                 const CallPtr& call,
                                                 const std::function<bool()>& should_cancel,
                                                 bool last_words) {
    using Answer = Result<std::string>;
    if (!http_) return Answer::Err("HttpClient unavailable");
    const auto may_post = [&] { return connected_.load() || (last_words && mcpc_now_ms() < last_words_until_ms_.load()); };
    if (!may_post()) return Answer::Err(kMcpcStoppedText, kMcpcNotReceived);

    const auto is_done = [&] {
        if (!call) return false;
        std::lock_guard<std::mutex> lk(calls_mu_);
        return call->done;
    };
    enum class End { None, Stopped, Cancelled, TimeUp };
    End end = End::None;
    const auto has_ended = [&] {
        if (end != End::None) return true;
        if (!may_post()) {
            end = End::Stopped;
        } else if (should_cancel && should_cancel()) {
            end = End::Cancelled;
        } else if (call) {
            std::lock_guard<std::mutex> lk(calls_mu_);
            if (!call->done && call->limit.left_ms(mcpc_now_ms(), waits_for_us(call->id)) <= 0) end = End::TimeUp;
        }
        return end != End::None;
    };

    const auto ended = [&]() -> Answer {
        if (end == End::Stopped || !call) return Answer::Err(kMcpcStoppedText, kMcpcStopped);
        std::lock_guard<std::mutex> lk(calls_mu_);
        return give_up(call, end == End::Cancelled);
    };

    auto do_post = [&](const std::string& bearer,
                       std::string& www_auth_out,
                       int& status_out) -> Answer {
        bool in_session = false, sent = false;
        HttpRequest req = http_request("POST", bearer, &in_session);
        req.timeout_ms = call ? std::min(call->timeout_ms, kMcpcSendMs) : kMcpcPostMs;
        if (call) req.answer_timeout_ms = INT32_MAX;  // has_ended() knows better
        req.should_cancel = has_ended;
        req.send_once = call && call->method == "tools/call";
        req.on_sent = [&] {
            sent = true;
            if (!call) return;
            std::lock_guard<std::mutex> lk(calls_mu_);
            call->sent = true;
        };
        req.headers.emplace_back("Content-Type", "application/json");
        req.headers.emplace_back("Accept", "application/json, text/event-stream");
        req.body = json_body;

        status_out = 0;
        bool is_sse = false, too_long = false;
        std::string raw_body;

        SseParser sse([&](const SseEvent& ev) {
            if (!ev.data.empty()) handle_incoming_message(ev.data, call ? call->id : 0);
            return !is_done();  // Stop reading SSE stream as soon as RPC reply arrives
        }, kMcpcMostMessage);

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
                const bool ok = status_out >= 200 && status_out < 300;
                if (is_sse && ok) return sse.feed(chunk);
                raw_body.append(chunk);
                too_long = ok && raw_body.size() > kMcpcMostMessage;
                return !too_long && (ok || raw_body.size() < kMcpcMostErrorPage);
            });

        if (is_sse) sse.finish();
        if (is_done()) return answer_of(*call);
        if (end != End::None) {
            status_out = 0;
            return ended();
        }
        if (status_out == 401) {
            std::lock_guard<std::mutex> lk(calls_mu_);
            if (call) call->sent = false;  // the server hasn't looked at the request
            return Answer::Err("HTTP 401 Unauthorized", 401);
        }
        if (!meta_res.ok()) return Answer::Err(meta_res.error->message, sent ? kMcpcServerEnded : -1);
        if (status_out < 200 || status_out >= 300) {
            const bool forgotten =
                in_session && (status_out == 404 || (status_out == 400 && mcpc_knows_no_session(raw_body, call ? call->id : 0)));
            return Answer::Err("MCP HTTP " + std::to_string(status_out) + ": " + mcp_line(raw_body, kMcpcMostErrorLine),
                               forgotten ? kMcpcNotReceived : status_out);
        }
        if (status_out == 202 || !call) return Answer::Ok("{}");
        if (too_long || sse.is_too_long()) return Answer::Err(kMcpcTooLongText, kMcpcTooLong);
        if (is_sse) return Answer::Err("MCP SSE stream closed without RPC response", kMcpcServerEnded);

        // Standard JSON response body. It answers this request, even if it has another id.
        handle_incoming_message(raw_body, call->id);
        if (is_done()) return answer_of(*call);
        if (yyjson_doc* doc = yyjson_read(raw_body.c_str(), raw_body.size(), 0)) {
            yyjson_val* root = yyjson_doc_get_root(doc);
            const bool is_answer = yyjson_obj_get(root, "result") || mcpc_error_in(root);
            std::lock_guard<std::mutex> lk(calls_mu_);
            if (is_answer) mcpc_read_answer(root, call->is_error, call->error_code, call->payload);
            yyjson_doc_free(doc);
            if (is_answer) return answer_of(*call);
        }
        return Answer::Ok(std::move(raw_body));
    };

    std::string www_auth, refused, problem;
    int status = 0;
    for (;;) {
        const OAuthAccess login = login_for_request(refused, has_ended);
        if (has_ended()) {
            if (end != End::TimeUp) return ended();
            return Answer::Err("The login for " + cfg_.name + " couldn't be renewed within " + mcpc_time_text(call->timeout_ms));
        }
        problem = login.problem;
        if (!refused.empty() && login.token.empty()) break;
        www_auth.clear();
        auto answer = do_post(login.token, www_auth, status);
        if (status != 401 || !oauth_) return answer;
        if (login.token.empty() || login.is_new || !problem.empty()) break;
        refused = login.token;
    }

    if (!problem.empty()) return Answer::Err("The login for " + cfg_.name + " couldn't be renewed: " + problem);
    if (!call || !allow_interactive_oauth_.load()) {
        return Answer::Err(
            "Authentication required (run: /mcp auth " + cfg_.name + " or proteus auth " +
                cfg_.name + ")",
            401);
    }

    // Interactive OAuth 2.1 DCR/CIMD + PKCE flow and retry once!
    OAuthConfig ocfg = cfg_.oauth;
    if (ocfg.extra_headers.empty() && !cfg_.headers.empty()) {
        ocfg.extra_headers = cfg_.headers;
    }
    ocfg.should_cancel = [&] { return !may_post() || (should_cancel && should_cancel()); };
    auto auth_res = oauth_->authenticate(cfg_.oauth_server(), www_auth, ocfg);
    if (!auth_res.ok()) {
        return Answer::Err("MCP OAuth failed for '" + cfg_.name + "': " +
                           auth_res.error->message);
    }
    {  // the user has taken their time
        std::lock_guard<std::mutex> lk(calls_mu_);
        call->limit.restart(mcpc_now_ms());
    }
    return do_post(auth_res.value->access_token, www_auth, status);
}

void McpClient::listen() {
    const std::function<bool()> stopped = [this] { return stopped_.load(); };
    std::string refused;
    int64_t pause_ms = 0;
    for (bool again = false; !stopped(); again = true) {
        const OAuthAccess login = login_for_request(refused, stopped);
        const bool may_ask = refused.empty() || !login.token.empty();
        if (!may_ask && login.problem.empty()) return;  // the user has to sign in, and that connects the server again

        int status = 0;
        bool is_open = false;
        const int64_t start_ms = mcpc_now_ms();
        SseParser sse([this](const SseEvent& ev) {
            if (!ev.data.empty()) handle_incoming_message(ev.data);
            return true;
        }, kMcpcMostMessage);
        if (may_ask) {
            HttpRequest req = http_request("GET", login.token);
            req.headers.emplace_back("Accept", "text/event-stream");
            req.timeout_ms = kMcpcPostMs;
            req.answer_timeout_ms = kMcpcMostSilenceMs;
            req.should_cancel = stopped;
            (void)http_->request_stream(
                req,
                [&](const HttpResponseMeta& meta) {
                    status = meta.status_code;
                    is_open = status == 200 && to_lower(meta.get_header("content-type")).find("text/event-stream") != std::string::npos;
                    if (is_open && again) tools_have_changed();  // maybe, while there was no stream
                    return is_open;
                },
                [&](std::string_view chunk) { return sse.feed(chunk); });
        }
        if (status == 401) {
            if (login.token.empty() || login.is_new) return;
            refused = login.token;
            continue;
        }
        // The server has no such stream, or has forgotten the session. Then the next call gets a new one.
        if (status == 404 || status == 405 || status == 501) return;

        const int64_t least_ms = std::clamp<int64_t>(sse.retry_ms(), kMcpcListenPauseMs, kMcpcMostListenPauseMs);
        const bool has_lasted = is_open && mcpc_now_ms() - start_ms >= kMcpcLongStreamMs;
        pause_ms = has_lasted ? least_ms : std::clamp<int64_t>(2 * pause_ms, least_ms, kMcpcMostListenPauseMs);
        std::unique_lock<std::mutex> lk(calls_mu_);
        calls_cv_.wait_for(lk, std::chrono::milliseconds(pause_ms), stopped);
    }
}

McpClient::Call::Call(int64_t id_, const std::string& method_, int timeout_ms_)
    : id(id_), method(method_), timeout_ms(timeout_ms_), limit(timeout_ms_, mcpc_now_ms()) {}

Result<std::string> McpClient::rpc_request(const std::string& method,
                                           const std::string& params_json,
                                           int timeout_ms,
                                           const std::function<bool()>& should_cancel) {
    const auto call = std::make_shared<Call>(next_id_.fetch_add(1), method, timeout_ms);
    std::string params = params_json.empty() ? "{}" : params_json;
    if (method == "tools/call" || method == "resources/read") {  // the server may report progress
        params.pop_back();
        params += (params == "{" ? "" : ",") + ("\"_meta\":{\"progressToken\":" + std::to_string(call->id)) + "}}";
    }
    const std::string request = build_jsonrpc_request(call->id, method, params);
    {
        std::lock_guard<std::mutex> lk(calls_mu_);
        calls_[call->id] = call;
    }
    auto answer = cfg_.transport == McpTransportKind::Stdio ? stdio_request(call, request, should_cancel)
                                                            : http_post_jsonrpc(request, call, should_cancel);
    std::lock_guard<std::mutex> lk(calls_mu_);
    calls_.erase(call->id);
    end_questions_of(call->id);
    return answer;
}

Status McpClient::rpc_notify(const std::string& method, const std::string& params_json) {
    const std::string msg = build_jsonrpc_notification(method, params_json);
    if (cfg_.transport == McpTransportKind::Stdio) {
        std::lock_guard<std::mutex> lk(calls_mu_);
        return stdio_queue(msg) ? Status::Ok() : Status::Err("MCP stdio pipe closed");
    }
    auto res = http_post_jsonrpc(msg);
    return res.ok() ? Status::Ok() : Status::Err(res.error->message);
}

// The versions of the protocol are dates.
static bool mcpc_is_version(const std::string& text) {
    if (text.size() != 10) return false;
    for (size_t i = 0; i < text.size(); ++i) {
        if (i == 4 || i == 7 ? text[i] != '-' : !std::isdigit(static_cast<unsigned char>(text[i]))) return false;
    }
    return true;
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

    const std::string init_params = std::string(R"({"protocolVersion":")") + kMcpProtocolVersion +
        R"(","capabilities":{"sampling":{},"elicitation":{}},"clientInfo":{"name":"proteus","version":")" + kVersion + R"("}})";
    auto init_res = rpc_request("initialize", init_params, init_timeout_ms);
    if (!init_res.ok()) {
        int err_code = init_res.error->code;
        std::string err_msg = init_res.error->message;
        if (err_code == kMcpcNoAnswer) {
            const std::string output = printed();
            if (!output.empty()) err_msg += ". It last printed: " + trim(output.substr(output.rfind('\n') + 1));
        }
        disconnect();
        return Status::Err(mcp_line(mcpc_one_line(err_msg), kMcpcMostErrorLine), err_code);
    }

    std::string agreed;
    if (yyjson_doc* d = yyjson_read(init_res.value->c_str(), init_res.value->size(), 0)) {
        agreed = j_str(yyjson_doc_get_root(d), "protocolVersion");
        yyjson_val* tools = yyjson_obj_get(yyjson_obj_get(yyjson_doc_get_root(d), "capabilities"), "tools");
        says_it_has_tools_ = tools != nullptr;
        says_when_they_change_ = j_bool(tools, "listChanged", false);
        yyjson_val* si = yyjson_obj_get(yyjson_doc_get_root(d), "serverInfo");
        const std::string sname = mcp_line(j_str(si, "name"), 100);
        const std::string sver = mcp_line(j_str(si, "version"), 50);
        if (!sname.empty()) {
            server_info_ = sname + (sver.empty() ? "" : (" " + sver));
        }
        instructions_ = mcp_line(j_str(yyjson_doc_get_root(d), "instructions"), kMcpcMostInstructions);
        yyjson_doc_free(d);
    }
    {
        std::lock_guard<std::mutex> lk(http_mu_);
        protocol_ = mcpc_is_version(agreed) ? agreed : kMcpProtocolVersion;
    }

    (void)rpc_notify("notifications/initialized", "");
    if (cfg_.transport == McpTransportKind::StreamableHttp && says_when_they_change_) {
        std::lock_guard<std::mutex> dlk(disconnect_mu_);
        if (!stopped_.load()) listener_thread_ = std::thread(&McpClient::listen, this);
    }
    return Status::Ok();
}

void McpClient::disconnect() {
    std::lock_guard<std::mutex> dlk(disconnect_mu_);
    stopped_.store(true);
    last_words_until_ms_.store(mcpc_now_ms() + kMcpcLastWordsMs);
    const bool was_connected = connected_.exchange(false);
    auto with_child = [this](auto&& what) {
        std::lock_guard<std::mutex> clk(child_mu_);
        what(child_);
        return child_.pid() > 0;
    };
    {
        std::unique_lock<std::mutex> lk(calls_mu_);
        for (auto& question : questions_) question->over.store(true);
        // A server over HTTP goes on without us, but not with what we have asked it for.
        for (auto& [_, call] : calls_) {
            const bool http = cfg_.transport == McpTransportKind::StreamableHttp;
            if (http && was_connected && call->sent && !call->done) tell_server_to_stop(*call, "The client has ended");
        }
        outgoing_.clear();
        outgoing_cv_.notify_all();
        calls_cv_.notify_all();
        // If a server doesn't read a long request, the writer waits until the server ends.
        if (!calls_cv_.wait_for(lk, std::chrono::milliseconds(150), [this] { return !writing_; })) {
            with_child([](StartedProgram& child) { child.kill_all(); });
        }
    }
    if (listener_thread_.joinable()) listener_thread_.join();
    if (writer_thread_.joinable()) writer_thread_.join();
    if (child_stdin_ >= 0) {
        close(child_stdin_);
        child_stdin_ = -1;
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
    if (reader_thread_.joinable()) reader_thread_.join();
    if (child_stdout_ >= 0) {
        close(child_stdout_);
        child_stdout_ = -1;
    }
    answering_.finish();
    posting_.finish();
}

// More words for an error of a request that has the server's own limit.
static Result<std::string> mcpc_with_timeout_hint(Result<std::string> res) {
    if (!res.ok() && (res.error->code == kMcpcNoAnswer || res.error->code == kMcpcNotRead)) {
        res.error->message += ". A longer \"timeout\" in mcp.json gives it more time.";
    }
    return res;
}

// Reads the parts of a result. If they say nothing, its JSON has to do.
static McpContent mcpc_read_result(const std::string& json, const char* key, const std::string& folder, bool* is_error = nullptr) {
    McpContent out;
    if (yyjson_doc* doc = yyjson_read(json.data(), json.size(), 0)) {
        yyjson_val* root = yyjson_doc_get_root(doc);
        out = read_mcp_content(yyjson_obj_get(root, key), folder, yyjson_obj_get(root, "structuredContent"));
        if (is_error) *is_error = j_bool(root, "isError", false);
        yyjson_doc_free(doc);
    }
    if (out.text.empty()) out.text = json;
    return out;
}

// Proteus's own notes name tools, as in "New tools: `mcp__docs__search`". A name that could end the quotation, or that
// can't be shown as it is, doesn't fit there. Without the strange characters, it would be another one.
static bool mcpc_is_tool_name(const std::string& name) {
    return !name.empty() && name == mcp_line(name, kMcpcMostToolName) && name.find_first_of("\"`<>\\") == std::string::npos;
}

// The JSON of a tool's schema, or nothing if there is none or it is larger than it could be of use.
static std::string mcpc_tool_schema(yyjson_val* schema) {
    std::string json = schema ? val_to_json(schema) : "";
    if (json.size() > kMcpcMostToolSchema || mcpc_json_depth(json) > kMcpcMostToolSchemaDepth) json.clear();
    return json;
}

// The parameters that get the rest of a list, or nothing if there is no more.
static std::string mcpc_next_page(yyjson_val* result) {
    yyjson_val* cursor = yyjson_obj_get(result, "nextCursor");
    return yyjson_get_len(cursor) > 0 ? "{\"cursor\":" + val_to_json(cursor) + "}" : "";
}

Result<std::vector<McpToolInfo>> McpClient::list_tools(int timeout_ms) {
    using Tools = Result<std::vector<McpToolInfo>>;
    tools_outdated_.store(false);
    const int64_t until = mcpc_now_ms() + timeout_ms;
    std::vector<McpToolInfo> out;
    std::set<std::string> names;
    std::string params = "{}";
    for (int page = 0; page < kMcpcMostPages && out.size() < kMcpcMostTools; ++page) {
        const int64_t left_ms = std::max<int64_t>(until - mcpc_now_ms(), 1);
        const auto res = rpc_request("tools/list", params, static_cast<int>(left_ms));
        if (!res.ok()) {
            const int code = res.error->code;
            const bool is_lost = code == kMcpcServerEnded || code == kMcpcNotReceived || code == kMcpcStopped || code == 401;
            if (code == kMcpcNoMethod || (!says_it_has_tools_ && !is_lost)) break;
            if (code == kMcpcNoAnswer) return Tools::Err("It took longer than " + mcpc_time_text(timeout_ms), code);
            return Tools::Err(res.error->message, code);
        }
        yyjson_doc* doc = yyjson_read(res.value->c_str(), res.value->size(), 0);
        if (!doc) return Tools::Err("Invalid JSON from tools/list");
        yyjson_val* tools = yyjson_obj_get(yyjson_doc_get_root(doc), "tools");
        bool is_new = false;
        size_t i = 0, max = 0;
        yyjson_val* item = nullptr;
        yyjson_arr_foreach(tools, i, max, item) {
            McpToolInfo t;
            t.server_name = cfg_.name;
            t.name = j_str(item, "name");
            if (!names.insert(t.name).second) continue;
            is_new = true;
            if (!mcpc_is_tool_name(t.name)) continue;
            t.description = mcpc_cut(j_str(item, "description"), kMcpcMostToolDescription);
            yyjson_val* parameters = yyjson_obj_get(item, "inputSchema");
            t.input_schema_json = mcpc_tool_schema(parameters);
            if (t.input_schema_json.empty()) t.input_schema_json = parameters ? R"({"type":"object"})" : R"({"type":"object","properties":{}})";
            t.output_schema_json = mcpc_tool_schema(yyjson_obj_get(item, "outputSchema"));
            out.push_back(std::move(t));
            if (out.size() == kMcpcMostTools) break;
        }
        const std::string next = mcpc_next_page(yyjson_doc_get_root(doc));
        const bool is_empty = yyjson_arr_size(tools) == 0;
        yyjson_doc_free(doc);
        // Some servers name a next page although they always send the same one.
        if (next.empty() || next == params || (!is_new && !is_empty)) break;
        params = next;
    }
    return Tools::Ok(std::move(out));
}

// Arguments are text from the model, a script or the user. Returns them as one object on one line, with the same values,
// also if a number is larger than ours can be.
static Result<std::string> mcpc_arguments(const std::string& text) {
    if (text.find_first_not_of(" \t\r\n") == std::string::npos) return Result<std::string>::Ok("{}");
    yyjson_doc* doc = yyjson_read(text.data(), text.size(), YYJSON_READ_NUMBER_AS_RAW);
    if (!doc) {  // a script can have cut a character in half
        const std::string clean = clean_json_text(text);
        doc = yyjson_read(clean.data(), clean.size(), YYJSON_READ_NUMBER_AS_RAW);
    }
    yyjson_val* root = yyjson_doc_get_root(doc);
    std::string object = yyjson_is_obj(root) ? val_to_json(root) : "";
    yyjson_doc_free(doc);
    if (object.empty()) return Result<std::string>::Err("The arguments have to be one JSON object. These aren't: " + mcp_line(text, 200));
    return Result<std::string>::Ok(std::move(object));
}

// The parameters of a request for a tool or a prompt.
static Result<std::string> mcpc_params_for(const std::string& name, const std::string& arguments) {
    auto object = mcpc_arguments(arguments);
    if (!object.ok()) return object;
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_str(doc, root, "name", name.c_str());
    yyjson_mut_obj_add_val(doc, root, "arguments", yyjson_mut_rawn(doc, object.value->data(), object.value->size()));
    std::string params = serialize_mut(doc);
    yyjson_mut_doc_free(doc);
    return Result<std::string>::Ok(std::move(params));
}

Result<McpContent> McpClient::call_tool(const std::string& tool_name,
                                        const std::string& args_json,
                                        const std::function<bool()>& should_cancel,
                                        const std::string& folder) {
    const auto params = mcpc_params_for(tool_name, args_json);
    if (!params.ok()) return Result<McpContent>::Err(params.error->message);
    auto res = mcpc_with_timeout_hint(rpc_request("tools/call", *params.value, cfg_.timeout_ms, should_cancel));
    if (!res.ok()) return Result<McpContent>::Err(res.error->message, res.error->code);

    bool is_err = false;
    McpContent content = mcpc_read_result(*res.value, "content", folder, &is_err);
    return is_err ? Result<McpContent>::Err(std::move(content.text)) : Result<McpContent>::Ok(std::move(content));
}

Result<std::vector<McpResourceInfo>> McpClient::list_resources(const std::function<bool()>& should_cancel) {
    using Resources = Result<std::vector<McpResourceInfo>>;
    std::vector<McpResourceInfo> out;
    std::set<std::string> uris;
    std::string params = "{}";
    const int64_t until = mcpc_now_ms() + cfg_.timeout_ms;
    for (int page = 0; page < kMcpcMostPages && out.size() < kMcpcMostResources; ++page) {
        const int64_t left_ms = std::max<int64_t>(until - mcpc_now_ms(), 1);
        const auto res = mcpc_with_timeout_hint(rpc_request("resources/list", params, static_cast<int>(left_ms), should_cancel));
        if (!res.ok() && res.error->code == kMcpcNoMethod) break;  // it has none
        if (!res.ok()) return Resources::Err(res.error->message, res.error->code);
        yyjson_doc* doc = yyjson_read(res.value->c_str(), res.value->size(), 0);
        if (!doc) return Resources::Err("Invalid JSON from resources/list");
        yyjson_val* items = yyjson_obj_get(yyjson_doc_get_root(doc), "resources");
        const size_t had = uris.size();
        size_t i = 0, max = 0;
        yyjson_val* item = nullptr;
        yyjson_arr_foreach(items, i, max, item) {
            McpResourceInfo r;
            r.server_name = cfg_.name;
            r.uri = j_str(item, "uri");
            if (r.uri.empty() || out.size() == kMcpcMostResources || !uris.insert(r.uri).second) continue;
            r.name = j_str(item, "name");
            r.description = mcpc_cut(j_str(item, "description"), kMcpcMostToolDescription);
            r.mime_type = j_str(item, "mimeType");
            out.push_back(std::move(r));
        }
        std::string next = mcpc_next_page(yyjson_doc_get_root(doc));
        const bool says_it_again = uris.size() == had && yyjson_arr_size(items) > 0;
        yyjson_doc_free(doc);
        if (next.empty() || next == params || says_it_again) break;
        params = std::move(next);
    }
    return Resources::Ok(std::move(out));
}

Result<McpContent> McpClient::read_resource(const std::string& uri,
                                            const std::function<bool()>& should_cancel,
                                            const std::string& folder) {
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_str(doc, root, "uri", uri.c_str());
    std::string params = mut_to_json(doc);
    yyjson_mut_doc_free(doc);

    auto res = mcpc_with_timeout_hint(rpc_request("resources/read", params, cfg_.timeout_ms, should_cancel));
    if (!res.ok()) return Result<McpContent>::Err(res.error->message, res.error->code);
    return Result<McpContent>::Ok(mcpc_read_result(*res.value, "contents", folder));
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
    const auto params = mcpc_params_for(prompt_name, args_json);
    return params.ok() ? rpc_request("prompts/get", *params.value) : params;
}

// --- Default Interactive Elicitation Prompt ---

McpElicitationResponse default_cli_elicitation_prompt(const McpElicitationRequest& req) {
    if (!isatty(STDIN_FILENO)) {
        return McpElicitationResponse{"decline", "{}"};
    }
    TerminalQuestion terminal(req.cancelled);
    if (!terminal.is_open()) return McpElicitationResponse{"cancel", "{}"};
    std::fprintf(stderr, "\n[MCP Elicitation from '%s']\n", mcp_line(req.server_name).c_str());
    // The bar tells the server's lines from ours.
    const std::string message = sanitize_terminal_preview(req.message);
    for (size_t at = 0; at < message.size();) {
        const size_t end = std::min(message.find('\n', at), message.size());
        std::fprintf(stderr, "  | %s\n", message.substr(at, end - at).c_str());
        at = end + 1;
    }
    std::fprintf(stderr, "  Respond? [a]ccept / [d]ecline / [c]ancel: ");

    auto line = terminal.read_line();
    if (!line) return McpElicitationResponse{"cancel", "{}"};
    std::string ans = to_lower(trim(*line));
    if (ans == "c" || ans == "cancel") return McpElicitationResponse{"cancel", "{}"};
    if (ans != "a" && ans != "accept") return McpElicitationResponse{"decline", "{}"};

    yyjson_mut_doc* out_doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* out_obj = yyjson_mut_obj(out_doc);
    yyjson_mut_doc_set_root(out_doc, out_obj);

    yyjson_doc* sdoc = yyjson_read(req.requested_schema_json.c_str(), req.requested_schema_json.size(), 0);
    if (sdoc) {
        yyjson_val* props = yyjson_obj_get(yyjson_doc_get_root(sdoc), "properties");
        const auto is_required = [&](const char* name) {
            size_t i = 0, n = 0;
            yyjson_val* one = nullptr;
            yyjson_arr_foreach(yyjson_obj_get(yyjson_doc_get_root(sdoc), "required"), i, n, one) {
                if (yyjson_equals_str(one, name)) return true;
            }
            return false;
        };
        if (yyjson_is_obj(props)) {
            size_t idx = 0, max = 0;
            yyjson_val* k = nullptr;
            yyjson_val* v = nullptr;
            yyjson_obj_foreach(props, idx, max, k, v) {
                if (!yyjson_is_str(k) || !yyjson_is_obj(v)) continue;
                const char* fname = yyjson_get_str(k);
                std::string ftype = j_str(v, "type");
                std::string fdesc = j_str(v, "description");
                std::fprintf(stderr, "  %s (%s)%s: ", mcp_line(fname).c_str(), mcp_line(ftype).c_str(),
                             fdesc.empty() ? "" : (" - " + mcp_line(fdesc)).c_str());
                line = terminal.read_line();
                if (!line) break;
                std::string val = trim(*line);
                if (val.empty() && !is_required(fname)) continue;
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
    }

    std::string cjson = mut_to_json(out_doc);
    yyjson_mut_doc_free(out_doc);
    yyjson_doc_free(sdoc);  // the names of the fields in the answer are still in it
    if (!line) return McpElicitationResponse{"cancel", "{}"};
    return McpElicitationResponse{"accept", std::move(cjson)};
}

// --- McpManager ---

McpManager::McpManager(const HttpClient* http, Store* store, PermissionEngine* permissions)
    : http_(http), store_(store), permissions_(permissions), oauth_(http, store) {}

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

void McpManager::set_update_handler(std::function<void(const std::string& name)> h) {
    std::lock_guard<std::mutex> lk(mu_);
    update_cb_ = std::move(h);
}

Status McpManager::load_configs(const OverlayFS& overlay,
                                const std::string& explicit_mcp_json,
                                bool strict_explicit,
                                std::vector<std::string>* mistakes) {
    auto res = load_mcp_configs(overlay, explicit_mcp_json, strict_explicit, mistakes);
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

Status McpManager::wait_for_attempt(const AttemptPtr& attempt,
                                    int timeout_ms,
                                    const std::function<bool()>& should_cancel) {
    const int64_t until = mcpc_now_ms() + (timeout_ms > 0 ? timeout_ms : kMcpcLazyConnectMs);
    std::unique_lock<std::mutex> lk(mu_);
    while (!attempt->done) {
        if (shutting_down_.load()) return Status::Err(kMcpcStoppedText);
        const int64_t left_ms = until - mcpc_now_ms();
        if (left_ms <= 0) return Status::Err("It is still connecting");
        connect_cv_.wait_for(lk, std::chrono::milliseconds(should_cancel ? std::min<int64_t>(left_ms, 25) : left_ms));
        if (!should_cancel) continue;
        lk.unlock();
        const bool cancelled = should_cancel();
        lk.lock();
        if (cancelled && !attempt->done) return Status::Err(kMcpcCancelledText, kMcpcCancelled);
    }
    return attempt->result;
}

Status McpManager::start_server(const std::string& name,
                                bool allow_interactive_oauth,
                                int init_timeout_ms,
                                bool recovering) {
    std::shared_ptr<McpClient> client, previous, left;  // the end of a client may take a moment, so never under the lock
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
        client->set_tools_changed_handler([this, name, from = client.get()] { tools_have_changed(name, from); });
        client->set_ended_handler([this, name, from = client.get()] { server_has_ended(name, from); });
        connecting_clients_[name] = client;  // from now on, shutdown() stops it
        if (auto cit = clients_.find(name); cit != clients_.end()) {
            previous = std::move(cit->second);
            clients_.erase(cit);
        }
        if (previous && recovering && it->second.transport == McpTransportKind::StreamableHttp) {
            // Other calls may still get their answers in the old session.
            std::erase_if(left_clients_, [](const auto& left) { return left.expired(); });
            left_clients_.push_back(previous);
            left = std::move(previous);
        }
        McpServerStatus& status = statuses_[name];
        status.state = McpServerState::Connecting;
        status.error.clear();
        status.output.clear();
    }
    if (previous) previous->disconnect();
    previous.reset();
    left.reset();

    auto st = client->connect(allow_interactive_oauth, init_timeout_ms);
    std::vector<McpToolInfo> tools_vec;
    if (st.ok()) {
        auto tools = client->list_tools();
        if (tools.ok()) {
            tools_vec = std::move(*tools.value);
        } else {
            const int code = tools.error->code;
            const bool is_gone = code == kMcpcServerEnded || code == kMcpcNotReceived || code == kMcpcStopped;
            const std::string what = is_gone || code == 401 ? "" : "The list of tools couldn't be read: ";
            client->disconnect();
            st = Status::Err(what + mcp_line(mcpc_one_line(tools.error->message), kMcpcMostErrorLine), code);
        }
    }

    const McpClient* const from = client.get();
    std::unique_lock<std::mutex> lk(mu_);
    connecting_clients_.erase(name);
    McpServerStatus ms;
    // From now on, the client's handlers find it in `clients_`.
    const bool outdated = st.ok() && client->tools_are_outdated();
    if (st.ok()) {
        ms.state = McpServerState::Connected;
        ms.server_info = client->server_info();
        ms.instructions = client->instructions();
        ms.tool_count = tools_vec.size();
        cached_tools_[name] = std::move(tools_vec);
        clients_[name] = client;
    } else {
        ms.state = (st.error->code == 401) ? McpServerState::AuthRequired : McpServerState::Error;
        ms.error = st.error->message;
        ms.output = client->printed();
        cached_tools_.erase(name);
    }
    statuses_[name] = std::move(ms);
    lk.unlock();
    if (outdated) tools_have_changed(name, from);
    if (st.ok() && !client->is_connected()) server_has_ended(name, from);
    return st;
}

void McpManager::server_has_ended(const std::string& name, const McpClient* client) {
    const std::string why = client->end_reason();
    if (why.empty()) return;  // its handler comes later
    {
        std::lock_guard<std::mutex> lk(mu_);
        const auto now = clients_.find(name);
        if (now == clients_.end() || now->second.get() != client) return;
        // Its tools stay known, because the next call starts it again.
        statuses_[name].state = McpServerState::Error;
        statuses_[name].error = why;
    }
    tell_of_update(name);
}

void McpManager::tell_of_update(const std::string& name) {
    std::function<void(const std::string&)> tell;
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (!shutting_down_.load()) tell = update_cb_;
    }
    if (tell) tell(name);
}

void McpManager::tools_have_changed(const std::string& name, const McpClient* from) {
    std::lock_guard<std::mutex> lk(mu_);
    const auto client = clients_.find(name);
    // While it is being connected, start_server() takes care of it.
    if (client == clients_.end() || client->second.get() != from || renewing_.count(name)) return;
    if (connecting_.start([this, name] { renew_tools(name); })) renewing_[name] = true;
}

void McpManager::renew_tools(const std::string& name) {
    int pause_ms = kMcpcRenewPauseMs;
    for (;;) {
        std::shared_ptr<McpClient> client;  // its end may take a moment, and mustn't come while we hold the lock
        std::unique_lock<std::mutex> lk(mu_);
        const auto found = clients_.find(name);
        if (shutting_down_.load() || found == clients_.end() || !found->second->tools_are_outdated()) {
            renewing_.erase(name);
            connect_cv_.notify_all();
            return;
        }
        client = found->second;
        renewing_[name] = true;
        lk.unlock();
        auto tools = client->list_tools();
        lk.lock();
        renewing_[name] = false;
        bool is_new = false;
        // After an error, those that we know have to do.
        if (const auto now = clients_.find(name); tools.ok() && now != clients_.end() && now->second == client) {
            auto& known = cached_tools_[name];
            is_new = known != *tools.value;
            known = std::move(*tools.value);
            statuses_[name].tool_count = known.size();
        }
        connect_cv_.notify_all();
        lk.unlock();
        if (is_new) tell_of_update(name);
        // A server that says it for no reason is asked less and less often.
        pause_ms = is_new ? kMcpcRenewPauseMs : std::min(2 * pause_ms, kMcpcMostRenewPauseMs);
        lk.lock();
        connect_cv_.wait_for(lk, std::chrono::milliseconds(pause_ms), [this] { return shutting_down_.load(); });
    }
}

void McpManager::wait_for_new_tools(const std::string& name, const std::function<bool()>& should_cancel) {
    const int64_t until = mcpc_now_ms() + kMcpcRenewWaitMs;
    std::unique_lock<std::mutex> lk(mu_);
    while (mcpc_now_ms() < until && !shutting_down_.load()) {
        const auto renewal = renewing_.find(name);
        if (renewal == renewing_.end() || !renewal->second) return;
        connect_cv_.wait_for(lk, std::chrono::milliseconds(25));
        lk.unlock();
        const bool cancelled = should_cancel && should_cancel();
        lk.lock();
        if (cancelled) return;
    }
}

Result<std::shared_ptr<McpClient>> McpManager::working_client(const std::string& name,
                                                              const std::shared_ptr<McpClient>& broken,
                                                              const std::function<bool()>& should_cancel,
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
    if (is_ours) {
        // It goes on when the caller has stopped waiting: the next call needs the server, too.
        const auto connect = [this, name, attempt] {
            (void)make_attempt(name, attempt, /*allow_interactive_oauth=*/false, kMcpcLazyConnectMs, /*recovering=*/true);
            tell_of_update(name);
        };
        if (!connecting_.start(connect)) connect();  // after shutdown(), so it only says that
    }
    const Status st = wait_for_attempt(attempt, is_ours ? INT32_MAX : kMcpcLazyConnectMs, should_cancel);
    if (!st.ok() && st.error->code == kMcpcCancelled) return Found::Err(st.error->message, kMcpcCancelled);
    std::string problem = st.ok() ? kMcpcStoppedText : st.error->message;
    if (st.ok()) {
        std::lock_guard<std::mutex> lk(mu_);
        if (auto it = clients_.find(name); it != clients_.end()) return Found::Ok(it->second);
    }
    return Found::Err("The MCP server " + name + " isn't available: " + problem);
}

template <typename T>
Result<T> McpManager::ask_server(const std::string& name,
                                 const std::function<bool()>& should_cancel,
                                 const std::function<Result<T>(McpClient&)>& ask) {
    std::shared_ptr<McpClient> client;
    for (;;) {
        bool is_new = false;
        auto found = working_client(name, client, should_cancel, is_new);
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
            statuses_[name].state = McpServerState::Connecting;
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

    const auto connect = [this, targets = std::move(targets), on_update = std::move(on_update),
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
    };
    if (!connecting_.start(connect)) connect();  // after shutdown(), when nothing starts any more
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
    connecting_.finish();
    oauth_.finish();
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

std::string McpManager::waiting_text() const {
    constexpr size_t kMostNames = 3;
    std::vector<std::string> names;
    size_t more = 0;
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (const auto& [name, status] : statuses_) {
            if (status.state != McpServerState::Connecting) continue;
            if (names.size() < kMostNames) names.push_back(name);
            else ++more;
        }
    }
    if (names.empty()) return "";
    if (more > 0) names.push_back(std::to_string(more) + " more");
    std::string text = names.size() == 1 ? "Waiting for the MCP server " : "Waiting for the MCP servers ";
    for (size_t i = 0; i < names.size(); ++i) {
        if (i > 0) text += i + 1 == names.size() ? " and " : ", ";
        text += names[i];
    }
    return text + "…";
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

bool McpManager::split_tool_name(std::string_view full_name, std::string& server_out, std::string& tool_out) const {
    if (!parse_qualified_tool_name(full_name, server_out, tool_out)) return false;
    size_t longest = 0;
    for (const auto& [name, cfg] : configs_) {
        const std::string start = make_qualified_tool_name(name, "");
        if (cfg.disabled || name.size() < longest || !full_name.starts_with(start) || full_name.size() == start.size()) continue;
        longest = name.size();
        server_out = name;
        tool_out = std::string(full_name.substr(start.size()));
    }
    return true;
}

bool McpManager::find_server_of_tool(std::string_view full_name, std::string& server_out, std::string& tool_out) const {
    std::lock_guard<std::mutex> lk(mu_);
    return split_tool_name(full_name, server_out, tool_out);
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

std::map<std::string, McpManager::Summary> McpManager::summaries() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::map<std::string, Summary> out;
    for (const auto& [name, tools] : schema_cache_) {
        const auto cfg = configs_.find(name);
        if (cfg != configs_.end() && !cfg->second.disabled) out[name].tools = tools.size();
    }
    for (const auto& [name, tools] : cached_tools_) out[name].tools = tools.size();
    for (const auto& [name, status] : statuses_) out[name].instructions = status.instructions;
    std::erase_if(out, [](const auto& server) { return server.second.tools == 0 && server.second.instructions.empty(); });
    return out;
}

std::vector<ToolSpec> McpManager::direct_tool_specs() {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<ToolSpec> out;
    std::set<std::string> own_names, sent_names;
    std::string server, tool;
    for (const auto& [sname, list] : cached_tools_) {
        auto cfg_it = configs_.find(sname);
        if (cfg_it != configs_.end() && cfg_it->second.expose == "codemode") {
            continue;  // Surfaced on demand via tool_search + code_exec (mcp.<server>.<tool>)
        }
        for (const auto& t : list) {
            ToolSpec spec;
            spec.name = make_qualified_tool_name(sname, t.name);
            if (!split_tool_name(spec.name, server, tool) || server != sname) continue;  // a call finds another one
            own_names.insert(spec.name);
            spec.description = "[MCP:" + sname + "] " + t.description;
            spec.input_schema_json = t.input_schema_json;
            out.push_back(std::move(spec));
        }
    }
    // A provider refuses a list with two tools of the same name. The model gets the one that a call finds.
    std::erase_if(out, [&](const ToolSpec& spec) {
        const std::string sent = provider_tool_name(spec.name);
        return (sent != spec.name && own_names.count(sent) > 0) || !sent_names.insert(sent).second;
    });
    return out;
}

Result<McpContent> McpManager::call_tool(const std::string& server_name,
                                         const std::string& tool_name,
                                         const std::string& args_json,
                                         const std::function<bool()>& should_cancel,
                                         const std::string& folder) {
    auto answer = ask_server<McpContent>(server_name, should_cancel, [&](McpClient& client) {
        return client.call_tool(tool_name, args_json, should_cancel, folder);
    });
    const int code = answer.ok() ? 0 : answer.error->code;
    if (code == kMcpcServerEnded) {
        answer.error->message += "\nThe call isn't repeated, because the server may have carried it out.";
    } else if (code == kMcpcNoAnswer || code == kMcpcGivenUp) {
        answer.error->message += "\nThe server was told to stop, but may have carried out the call.";
    } else if (code == kMcpcTooLong) {
        answer.error->message += ".\nThe server has probably carried out the call.";
    }
    wait_for_new_tools(server_name, should_cancel);
    return answer;
}

Result<std::vector<McpResourceInfo>> McpManager::list_resources(const std::string& server_name, const std::function<bool()>& should_cancel) {
    return ask_server<std::vector<McpResourceInfo>>(server_name, should_cancel,
                                                    [&](McpClient& client) { return client.list_resources(should_cancel); });
}

Result<McpContent> McpManager::read_resource(const std::string& server_name,
                                             const std::string& uri,
                                             const std::function<bool()>& should_cancel,
                                             const std::string& folder) {
    return ask_server<McpContent>(server_name, should_cancel,
                                  [&](McpClient& client) { return client.read_resource(uri, should_cancel, folder); });
}

ToolExecutionResult McpManager::execute_tool(const std::string& server_name,
                                             const std::string& tool_name,
                                             const std::string& args_json,
                                             const std::string& session_id,
                                             const std::string& parent_call_id,
                                             const HookVerdict* hook_verdict,
                                             const std::function<bool()>& should_cancel,
                                             const std::string& folder) {
    int64_t start_ms = unix_now_ms();
    std::string perm_tool_name = "mcp:" + server_name + ":" + tool_name;
    std::string decision_label = "allow";
    const auto finished = [&](ToolExecutionResult out) {
        if (store_ && store_->is_open() && !session_id.empty()) {
            ToolAuditRecord aud;
            aud.session_id = session_id;
            aud.parent_call_id = parent_call_id;
            aud.tool_name = perm_tool_name;
            aud.args_json = args_json;
            aud.decision = decision_label;
            aud.duration_ms = unix_now_ms() - start_ms;
            aud.result_summary = utf8_prefix(out.output, 512);
            aud.is_error = out.is_error;
            (void)store_->log_tool_audit(aud);
        }
        return out;
    };

    // Nobody is asked about a call that can't be made.
    if (const auto arguments = mcpc_arguments(args_json); !arguments.ok()) {
        return finished({"Error: " + arguments.error->message, true, "", decision_label});
    }

    if (permissions_) {
        PermissionRequest preq;
        preq.tool_name = perm_tool_name;
        preq.target = server_name + "/" + tool_name;
        preq.summary = "Call MCP tool " + server_name + "." + tool_name;
        preq.details = args_json;
        auto dec = permissions_->check(preq, hook_verdict);
        decision_label = dec.decision_label;
        if (!dec.allowed) return finished({"Permission denied: " + dec.reason, true, "", decision_label});
    }

    start_ms = unix_now_ms();  // the time that the user has taken for the answer isn't the tool's

    auto call_res = call_tool(server_name, tool_name, args_json, should_cancel, folder);
    const bool from_script = !parent_call_id.empty();
    ToolExecutionResult out =
        call_res.ok()
            ? ToolExecutionResult{from_script ? call_res.value->for_scripts() : std::move(call_res.value->text), false, "", decision_label}
            : ToolExecutionResult{"Error: " + call_res.error->message, true, "", decision_label};
    if (call_res.ok()) out.images = std::move(call_res.value->images);
    return finished(std::move(out));
}

McpWaitNotice::McpWaitNotice(const McpManager& servers, std::function<void(const std::string& text)> say)
    : thread_([this, &servers, say = std::move(say)] {
          std::unique_lock<std::mutex> lk(mu_);
          if (cv_.wait_for(lk, std::chrono::seconds(1), [this] { return over_; })) return;
          lk.unlock();
          const std::string text = servers.waiting_text();
          if (!text.empty()) say(text);
      }) {}

McpWaitNotice::~McpWaitNotice() {
    {
        std::lock_guard<std::mutex> lk(mu_);
        over_ = true;
    }
    cv_.notify_all();
    thread_.join();
}

}  // namespace proteus
