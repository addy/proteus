#include "mcp/mcp_client.hpp"

#include "yyjson.h"

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;

namespace proteus {

namespace {

static std::string j_str(yyjson_val* obj, const char* key) {
    if (!obj) return "";
    yyjson_val* v = yyjson_obj_get(obj, key);
    return yyjson_is_str(v) ? yyjson_get_str(v) : "";
}

static int64_t j_i64(yyjson_val* obj, const char* key, int64_t def = 0) {
    if (!obj) return def;
    yyjson_val* v = yyjson_obj_get(obj, key);
    if (yyjson_is_sint(v)) return yyjson_get_sint(v);
    if (yyjson_is_uint(v)) return static_cast<int64_t>(yyjson_get_uint(v));
    return def;
}

static bool j_bool(yyjson_val* obj, const char* key, bool def = false) {
    if (!obj) return def;
    yyjson_val* v = yyjson_obj_get(obj, key);
    return yyjson_is_bool(v) ? yyjson_get_bool(v) : def;
}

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
                std::string name(in.substr(i + 2, close - i - 2));
                if (const char* v = std::getenv(name.c_str())) out += v;
                i = close;
                continue;
            }
        }
        out.push_back(in[i]);
    }
    return out;
}

static void merge_mcp_json(const std::string& raw,
                           std::map<std::string, McpServerConfig>& out) {
    yyjson_doc* doc = yyjson_read(raw.c_str(), raw.size(), 0);
    if (!doc) return;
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
        McpServerConfig& cfg = out[name];
        cfg.name = name;

        if (yyjson_val* d = yyjson_obj_get(val, "disabled"); yyjson_is_bool(d)) {
            cfg.disabled = yyjson_get_bool(d);
        }
        if (std::string exp = j_str(val, "expose"); !exp.empty()) {
            cfg.expose = exp;
        }

        if (std::string url = j_str(val, "url"); !url.empty()) {
            cfg.transport = McpTransportKind::StreamableHttp;
            cfg.url = expand_env_vars(url);
        }
        if (std::string cmd = j_str(val, "command"); !cmd.empty()) {
            cfg.transport = McpTransportKind::Stdio;
            cfg.command = expand_env_vars(cmd);
        }

        if (yyjson_val* args = yyjson_obj_get(val, "args"); yyjson_is_arr(args)) {
            cfg.args.clear();
            size_t ai = 0, am = 0;
            yyjson_val* av = nullptr;
            yyjson_arr_foreach(args, ai, am, av) {
                if (yyjson_is_str(av)) cfg.args.push_back(expand_env_vars(yyjson_get_str(av)));
            }
        }
        if (yyjson_val* env = yyjson_obj_get(val, "env"); yyjson_is_obj(env)) {
            size_t ei = 0, em = 0;
            yyjson_val* ek = nullptr;
            yyjson_val* ev = nullptr;
            yyjson_obj_foreach(env, ei, em, ek, ev) {
                if (yyjson_is_str(ek) && yyjson_is_str(ev)) {
                    cfg.env[yyjson_get_str(ek)] = expand_env_vars(yyjson_get_str(ev));
                }
            }
        }
        if (yyjson_val* hdrs = yyjson_obj_get(val, "headers"); yyjson_is_obj(hdrs)) {
            size_t hi = 0, hm = 0;
            yyjson_val* hk = nullptr;
            yyjson_val* hv = nullptr;
            yyjson_obj_foreach(hdrs, hi, hm, hk, hv) {
                if (yyjson_is_str(hk) && yyjson_is_str(hv)) {
                    cfg.headers[yyjson_get_str(hk)] = expand_env_vars(yyjson_get_str(hv));
                }
            }
        }
        if (yyjson_val* oa = yyjson_obj_get(val, "oauth"); yyjson_is_obj(oa)) {
            if (std::string cid = j_str(oa, "client_id"); !cid.empty())
                cfg.oauth.client_id = expand_env_vars(cid);
            if (std::string cs = j_str(oa, "client_secret"); !cs.empty())
                cfg.oauth.client_secret = expand_env_vars(cs);
            if (std::string sc = j_str(oa, "scope"); !sc.empty()) cfg.oauth.scope = sc;
            if (int64_t cp = j_i64(oa, "callback_port", 0); cp > 0)
                cfg.oauth.callback_port = static_cast<int>(cp);
            if (j_bool(oa, "insecure_skip_verify", false)) cfg.oauth.insecure_skip_verify = true;
        }
    }
    yyjson_doc_free(doc);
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

Result<std::map<std::string, McpServerConfig>> load_mcp_configs(
    const OverlayFS& overlay,
    const std::string& explicit_mcp_json) {
    std::map<std::string, McpServerConfig> out;
    const std::string* roots[] = {&overlay.zip_root(), &overlay.user_root(), &overlay.project_root()};
    for (const std::string* r : roots) {
        if (r->empty()) continue;
        if (auto raw = OverlayFS::read_raw_file(join_path(*r, "mcp.json")); raw.ok()) {
            merge_mcp_json(*raw.value, out);
        }
    }
    if (!explicit_mcp_json.empty()) {
        auto raw = OverlayFS::read_raw_file(explicit_mcp_json);
        if (!raw.ok()) return Result<std::map<std::string, McpServerConfig>>::Err(raw.error->message);
        merge_mcp_json(*raw.value, out);
    }
    return Result<std::map<std::string, McpServerConfig>>::Ok(std::move(out));
}

// --- McpClient ---

McpClient::McpClient(McpServerConfig cfg, const HttpClient* http, OAuthManager* oauth)
    : cfg_(std::move(cfg)), http_(http), oauth_(oauth) {}

McpClient::~McpClient() { disconnect(); }

Status McpClient::connect_stdio() {
    int to_child[2]{-1, -1};
    int from_child[2]{-1, -1};
    if (pipe(to_child) != 0 || pipe(from_child) != 0) {
        if (to_child[0] >= 0) { close(to_child[0]); close(to_child[1]); }
        if (from_child[0] >= 0) { close(from_child[0]); close(from_child[1]); }
        return Status::Err("pipe() failed for stdio MCP server " + cfg_.name);
    }

    std::vector<std::string> argv_s;
    argv_s.push_back(cfg_.command);
    for (const auto& a : cfg_.args) argv_s.push_back(a);
    std::vector<char*> argv;
    for (auto& s : argv_s) argv.push_back(s.data());
    argv.push_back(nullptr);

    // Build merged environment if server specifies custom env vars.
    std::vector<std::string> env_s;
    std::vector<char*> envp;
    char** use_env = environ;
    if (!cfg_.env.empty()) {
        std::map<std::string, std::string> merged;
        if (environ) {
            for (char** e = environ; *e; ++e) {
                std::string_view sv(*e);
                size_t eq = sv.find('=');
                if (eq != std::string_view::npos) {
                    merged[std::string(sv.substr(0, eq))] = std::string(sv.substr(eq + 1));
                }
            }
        }
        for (const auto& [k, v] : cfg_.env) merged[k] = v;
        env_s.reserve(merged.size());
        for (const auto& [k, v] : merged) env_s.push_back(k + "=" + v);
        for (auto& s : env_s) envp.push_back(s.data());
        envp.push_back(nullptr);
        use_env = envp.data();
    }

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addclose(&actions, to_child[1]);
    posix_spawn_file_actions_addclose(&actions, from_child[0]);
    posix_spawn_file_actions_adddup2(&actions, to_child[0], STDIN_FILENO);
    posix_spawn_file_actions_adddup2(&actions, from_child[1], STDOUT_FILENO);
    posix_spawn_file_actions_addclose(&actions, to_child[0]);
    posix_spawn_file_actions_addclose(&actions, from_child[1]);

    pid_t pid = -1;
    int rc = posix_spawnp(&pid, argv[0], &actions, nullptr, argv.data(), use_env);
    posix_spawn_file_actions_destroy(&actions);
    close(to_child[0]);
    close(from_child[1]);

    if (rc != 0) {
        close(to_child[1]);
        close(from_child[0]);
        return Status::Err("Failed to spawn MCP server '" + cfg_.name + "' (" + cfg_.command +
                           "): " + std::strerror(rc));
    }

    child_pid_ = pid;
    child_stdin_ = to_child[1];
    child_stdout_ = from_child[0];
    connected_.store(true);
    reader_thread_ = std::thread(&McpClient::stdio_reader_loop, this);
    return Status::Ok();
}

void McpClient::stdio_reader_loop() {
    std::string line_buf;
    char buf[4096];
    while (true) {
        ssize_t n = read(child_stdout_, buf, sizeof(buf));
        if (n > 0) {
            for (ssize_t i = 0; i < n; ++i) {
                char c = buf[i];
                if (c == '\n') {
                    if (!line_buf.empty() && line_buf.back() == '\r') line_buf.pop_back();
                    if (!line_buf.empty()) {
                        handle_incoming_message(line_buf);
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

    // Wake any waiting callers with EOF error.
    connected_.store(false);
    std::lock_guard<std::mutex> lk(pending_mu_);
    for (auto& [_, p] : pending_) {
        std::lock_guard<std::mutex> plk(p->mu);
        p->done = true;
        p->is_error = true;
        p->payload = "MCP stdio server closed stdout";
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
            sreq.max_tokens = static_cast<int>(j_i64(root, "maxTokens", 1024));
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

void McpClient::handle_incoming_message(const std::string& json_msg,
                                        std::string* inline_response_out,
                                        bool* inline_is_error_out,
                                        int64_t expected_id) {
    yyjson_doc* doc = yyjson_read(json_msg.c_str(), json_msg.size(), 0);
    if (!doc) return;
    yyjson_val* root = yyjson_doc_get_root(doc);
    if (!yyjson_is_obj(root)) {
        yyjson_doc_free(doc);
        return;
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
        return;
    }

    // Server notification (method without id)
    if (yyjson_is_str(method_v)) {
        yyjson_doc_free(doc);
        return;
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
            return;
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
        return;
    }

    yyjson_doc_free(doc);
}

Result<std::string> McpClient::http_post_jsonrpc(const std::string& json_body,
                                                 bool expect_response,
                                                 int timeout_ms) {
    if (!http_) return Result<std::string>::Err("HttpClient unavailable");

    auto do_post = [&](const std::string& bearer,
                       std::string& www_auth_out,
                       int& status_out) -> Result<std::string> {
        HttpRequest req;
        req.method = "POST";
        req.url = cfg_.url;
        req.timeout_ms = timeout_ms;
        req.insecure_skip_verify = cfg_.oauth.insecure_skip_verify;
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
        {
            std::lock_guard<std::mutex> lk(http_mu_);
            if (!session_id_.empty()) {
                req.headers.emplace_back("Mcp-Session-Id", session_id_);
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

        if (!meta_res.ok()) return Result<std::string>::Err(meta_res.error->message);
        if (status_out == 401) {
            return Result<std::string>::Err("HTTP 401 Unauthorized", 401);
        }
        if (status_out == 202 || !expect_response) {
            return Result<std::string>::Ok("{}");
        }
        if (status_out < 200 || status_out >= 300) {
            return Result<std::string>::Err("MCP HTTP " + std::to_string(status_out) + ": " +
                                            trim(raw_body),
                                            status_out);
        }
        if (is_sse) {
            sse.finish();
            if (!got_sse_reply) {
                return Result<std::string>::Err("MCP SSE stream closed without RPC response");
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
        auto tok = oauth_->get_valid_token(cfg_.name, cfg_.oauth.insecure_skip_verify);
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

    // 401 Unauthorized -> trigger OAuth 2.1 DCR + PKCE flow and retry once!
    auto auth_res = oauth_->authenticate(cfg_.name, cfg_.url, www_auth, cfg_.oauth);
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
        return http_post_jsonrpc(req_json, true, timeout_ms);
    }

    auto waiter = std::make_shared<PendingRpc>();
    {
        std::lock_guard<std::mutex> lk(pending_mu_);
        pending_[id] = waiter;
    }

    auto send_st = stdio_send_line(req_json);
    if (!send_st.ok()) {
        std::lock_guard<std::mutex> lk(pending_mu_);
        pending_.erase(id);
        return Result<std::string>::Err(send_st.error->message);
    }

    std::unique_lock<std::mutex> plk(waiter->mu);
    bool ready = waiter->cv.wait_for(plk, std::chrono::milliseconds(timeout_ms),
                                     [&]() { return waiter->done; });
    if (!ready) {
        std::lock_guard<std::mutex> lk(pending_mu_);
        pending_.erase(id);
        return Result<std::string>::Err("MCP RPC timeout (" + method + ") on server '" +
                                        cfg_.name + "'");
    }
    if (waiter->is_error) {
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

Status McpClient::connect() {
    if (connected_.load()) return Status::Ok();

    if (cfg_.transport == McpTransportKind::Stdio) {
        auto st = connect_stdio();
        if (!st.ok()) return st;
    } else {
        connected_.store(true);
    }

    const std::string init_params =
        R"({"protocolVersion":"2025-06-18","capabilities":{"sampling":{},"elicitation":{}},"clientInfo":{"name":"proteus","version":"0.1.0-m2"}})";
    auto init_res = rpc_request("initialize", init_params, 25000);
    if (!init_res.ok()) {
        disconnect();
        return Status::Err("MCP initialize failed for '" + cfg_.name + "': " +
                           init_res.error->message);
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
    connected_.store(false);
    if (child_stdin_ >= 0) {
        close(child_stdin_);
        child_stdin_ = -1;
    }
    if (child_pid_ > 0) {
        kill(child_pid_, SIGTERM);
    }
    if (reader_thread_.joinable()) {
        reader_thread_.join();
    }
    if (child_stdout_ >= 0) {
        close(child_stdout_);
        child_stdout_ = -1;
    }
    if (child_pid_ > 0) {
        int st = 0;
        waitpid(child_pid_, &st, 0);
        child_pid_ = -1;
    }
}

Result<std::vector<McpToolInfo>> McpClient::list_tools() {
    auto res = rpc_request("tools/list", "{}");
    if (!res.ok()) return Result<std::vector<McpToolInfo>>::Err(res.error->message);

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

Status McpManager::load_configs(const OverlayFS& overlay, const std::string& explicit_mcp_json) {
    auto res = load_mcp_configs(overlay, explicit_mcp_json);
    if (!res.ok()) return Status::Err(res.error->message);
    configs_ = std::move(*res.value);
    return Status::Ok();
}

void McpManager::add_server_config(McpServerConfig cfg) {
    std::string name = cfg.name;
    configs_[name] = std::move(cfg);
}

Status McpManager::connect_server(const std::string& name) {
    auto it = configs_.find(name);
    if (it == configs_.end()) return Status::Err("Unknown MCP server: " + name);
    if (it->second.disabled) return Status::Err("MCP server is disabled: " + name);

    auto client = std::make_unique<McpClient>(it->second, http_, &oauth_);
    if (sampling_cb_) client->set_sampling_handler(sampling_cb_);
    if (elicitation_cb_) client->set_elicitation_handler(elicitation_cb_);

    auto st = client->connect();
    if (!st.ok()) return st;

    if (auto tools = client->list_tools(); tools.ok()) {
        cached_tools_[name] = std::move(*tools.value);
    }
    clients_[name] = std::move(client);
    return Status::Ok();
}

std::vector<std::string> McpManager::connect_all(std::vector<std::string>* errors_out) {
    std::vector<std::string> connected;
    for (const auto& [name, cfg] : configs_) {
        if (cfg.disabled) continue;
        auto st = connect_server(name);
        if (st.ok()) {
            connected.push_back(name);
        } else if (errors_out) {
            errors_out->push_back(name + ": " + st.error->message);
        }
    }
    return connected;
}

McpClient* McpManager::get_client(const std::string& name) {
    auto it = clients_.find(name);
    return (it == clients_.end()) ? nullptr : it->second.get();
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
    std::vector<McpToolInfo> out;
    for (const auto& [_, list] : cached_tools_) {
        for (const auto& t : list) out.push_back(t);
    }
    return out;
}

std::vector<ToolSpec> McpManager::direct_tool_specs() {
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

ToolExecutionResult McpManager::execute_tool(const std::string& server_name,
                                             const std::string& tool_name,
                                             const std::string& args_json,
                                             const std::string& session_id,
                                             const std::string& parent_call_id) {
    int64_t t0 = unix_now_ms();
    std::string perm_tool_name = "mcp:" + server_name + ":" + tool_name;
    std::string decision_label = "allow";

    if (permissions_) {
        PermissionRequest preq;
        preq.tool_name = perm_tool_name;
        preq.target = server_name + "/" + tool_name;
        preq.summary = "Call MCP tool " + server_name + "." + tool_name;
        preq.details = args_json;
        auto dec = permissions_->check(preq);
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

    McpClient* c = get_client(server_name);
    if (!c) {
        return {"Error: MCP server not connected: " + server_name, true, "", decision_label};
    }

    auto call_res = c->call_tool(tool_name, args_json);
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
        aud.result_summary = out.output.size() > 512 ? out.output.substr(0, 512) : out.output;
        aud.is_error = out.is_error;
        (void)store_->log_tool_audit(aud);
    }
    return out;
}

}  // namespace proteus
