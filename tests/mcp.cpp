// MCP: the client over stdio and HTTP, OAuth, and serve-mcp.
#include "support.hpp"

#include "core/json_compact.hpp"
#include "core/result.hpp"
#include "hooks/hooks.hpp"
#include "mcp/mcp_client.hpp"
#include "mcp/mcp_server.hpp"
#include "mcp/oauth.hpp"
#include "net/http_client.hpp"
#include "overlay/overlay.hpp"
#include "security/permissions.hpp"
#include "store/store.hpp"

#include "yyjson.h"

#include <atomic>
#include <cstdio>
#include <netinet/in.h>
#include <poll.h>
#include <string>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

// --- Bidirectional stdio MCP Test (tools, resources, prompts, sampling, elicitation) ---

TEST(mcp_stdio_bidirectional) {
    EXPECT_TRUE(!g_self_exe.empty());

    proteus::McpServerConfig cfg = mock_mcp_server_config();
    proteus::HttpClient http;
    proteus::McpClient client(cfg, &http, nullptr);
    client.set_sampling_handler([](const proteus::McpSamplingRequest& sreq) {
        return proteus::Result<proteus::McpSamplingResponse>::Ok(
            proteus::McpSamplingResponse{"sampled-ok:" + sreq.user_prompt_preview, "mock", "endTurn"});
    });
    client.set_elicitation_handler([](const proteus::McpElicitationRequest&) {
        return proteus::McpElicitationResponse{"accept", "{\"ok\":true}"};
    });

    auto cst = client.connect();
    EXPECT_TRUE(cst.ok());
    EXPECT_EQ(client.server_info(), std::string("mock-pleroma 1.0"));

    auto tools = client.list_tools();
    EXPECT_TRUE(tools.ok());
    EXPECT_EQ(tools.value->size(), static_cast<size_t>(2));

    auto echo = client.call_tool("echo", R"({"msg":"hello"})");
    EXPECT_TRUE(echo.ok());
    EXPECT_EQ(echo.value->text, std::string("echo:hello"));

    // Triggers BOTH server-initiated sampling/createMessage AND elicitation/create!
    auto both = client.call_tool("ask_both", "{}");
    EXPECT_TRUE(both.ok());
    EXPECT_EQ(both.value->text, std::string("both-ok"));

    auto res_list = client.list_resources();
    EXPECT_TRUE(res_list.ok() && res_list.value->size() == 1);
    auto rread = client.read_resource("pleroma://status");
    EXPECT_TRUE(rread.ok() && rread.value->text == "healthy");

    auto plist = client.list_prompts();
    EXPECT_TRUE(plist.ok() && plist.value->size() == 1);
    auto pget = client.get_prompt("triage");
    EXPECT_TRUE(pget.ok() && pget.value->find("Run triage") != std::string::npos);

    client.disconnect();
}

// --- Streamable HTTP MCP + Full OAuth 2.1 DCR & PKCE S256 Integration Test ---

TEST(mcp_streamable_http_and_oauth21_dcr) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    EXPECT_TRUE(srv >= 0);
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    EXPECT_EQ(bind(srv, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)), 0);
    EXPECT_EQ(listen(srv, 8), 0);
    socklen_t alen = sizeof(addr);
    EXPECT_EQ(getsockname(srv, reinterpret_cast<struct sockaddr*>(&addr), &alen), 0);
    int port = ntohs(addr.sin_port);
    std::string origin = "http://127.0.0.1:" + std::to_string(port);

    std::atomic<bool> stop{false};
    std::string expected_challenge;
    std::string saved_redirect;
    std::string saved_state;

    std::thread server_thread([&, srv, origin]() {
        while (!stop.load()) {
            struct timeval tv {0, 200000};
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(srv, &rfds);
            if (select(srv + 1, &rfds, nullptr, nullptr, &tv) <= 0) continue;

            int c = accept_client(srv);
            if (c < 0) continue;

            std::string raw;
            char buf[4096];
            size_t header_end = std::string::npos;
            size_t content_len = 0;
            while (true) {
                ssize_t n = recv_some(c, buf, sizeof(buf));
                if (n <= 0) break;
                raw.append(buf, static_cast<size_t>(n));
                if (header_end == std::string::npos) {
                    header_end = raw.find("\r\n\r\n");
                    if (header_end != std::string::npos) {
                        std::string low = proteus::to_lower(raw.substr(0, header_end));
                        size_t cl = low.find("content-length:");
                        if (cl != std::string::npos) {
                            content_len = static_cast<size_t>(std::strtoull(low.c_str() + cl + 15, nullptr, 10));
                        }
                    }
                }
                if (header_end != std::string::npos && raw.size() >= header_end + 4 + content_len) break;
            }
            if (header_end == std::string::npos) { close(c); continue; }

            std::string hdrs = raw.substr(0, header_end);
            std::string body = raw.substr(header_end + 4);
            size_t rl_end = hdrs.find("\r\n");
            std::string req_line = hdrs.substr(0, rl_end);
            size_t sp1 = req_line.find(' ');
            size_t sp2 = req_line.find(' ', sp1 + 1);
            std::string method = req_line.substr(0, sp1);
            std::string target = req_line.substr(sp1 + 1, sp2 - sp1 - 1);

            auto reply = [&](const char* status, const char* ct, const std::string& b,
                             const std::string& extra_hdr = "") {
                std::string resp = std::string("HTTP/1.1 ") + status + "\r\nContent-Type: " + ct +
                                   "\r\nContent-Length: " + std::to_string(b.size()) +
                                   "\r\nConnection: close\r\n" + extra_hdr + "\r\n" + b;
                (void)send(c, resp.data(), resp.size(), 0);
            };

            if (target == "/.well-known/oauth-protected-resource") {
                reply("200 OK", "application/json",
                      "{\"resource\":\"" + origin + "/mcp\",\"authorization_servers\":[\"" + origin + "\"]}");
            } else if (target == "/.well-known/oauth-authorization-server") {
                reply("200 OK", "application/json",
                      "{\"authorization_endpoint\":\"" + origin + "/authorize\","
                      "\"token_endpoint\":\"" + origin + "/token\","
                      "\"registration_endpoint\":\"" + origin + "/register\"}");
            } else if (target == "/register") {
                reply("201 Created", "application/json", "{\"client_id\":\"dcr_client_42\"}");
            } else if (target.starts_with("/authorize?")) {
                auto get_q = [&](const char* k) -> std::string {
                    std::string needle = std::string(k) + "=";
                    size_t p = target.find(needle);
                    if (p == std::string::npos) return "";
                    p += needle.size();
                    size_t e = target.find('&', p);
                    return proteus::url_decode(target.substr(p, e == std::string::npos ? std::string::npos : e - p));
                };
                expected_challenge = get_q("code_challenge");
                saved_redirect = get_q("redirect_uri");
                saved_state = get_q("state");
                reply("200 OK", "text/plain", saved_redirect + "?code=auth_code_99&state=" + saved_state);
            } else if (target == "/token") {
                size_t vp = body.find("code_verifier=");
                std::string verifier;
                if (vp != std::string::npos) {
                    vp += 14;
                    size_t ve = body.find('&', vp);
                    verifier = proteus::url_decode(body.substr(vp, ve == std::string::npos ? std::string::npos : ve - vp));
                }
                if (proteus::compute_pkce_s256_challenge(verifier) == expected_challenge) {
                    reply("200 OK", "application/json",
                          "{\"access_token\":\"pleroma_tok_xyz\",\"refresh_token\":\"ref_1\",\"token_type\":\"Bearer\",\"expires_in\":3600}");
                } else {
                    reply("400 Bad Request", "application/json", "{\"error\":\"invalid_grant\"}");
                }
            } else if (target == "/mcp") {
                if (hdrs.find("Bearer pleroma_tok_xyz") == std::string::npos) {
                    reply("401 Unauthorized", "application/json", "{\"error\":\"unauthorized\"}",
                          "WWW-Authenticate: Bearer resource_metadata=\"" + origin +
                              "/.well-known/oauth-protected-resource\", scope=\"pleroma:read\"\r\n");
                } else if (body.find("\"initialize\"") != std::string::npos) {
                    std::string sse =
                        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-06-18\","
                        "\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"pleroma-http\",\"version\":\"2.0\"}}}\n\n";
                    reply("200 OK", "text/event-stream", sse, "Mcp-Session-Id: sess_abc\r\n");
                } else if (body.find("\"notifications/initialized\"") != std::string::npos) {
                    reply("202 Accepted", "application/json", "");
                } else if (body.find("\"tools/list\"") != std::string::npos) {
                    reply("200 OK", "application/json",
                          "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"status\","
                          "\"description\":\"Pleroma status\",\"inputSchema\":{\"type\":\"object\"}}]}}");
                } else if (body.find("\"tools/call\"") != std::string::npos) {
                    reply("200 OK", "application/json",
                          "{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"pleroma-online\"}]}}");
                }
            }
            close(c);
        }
        close(srv);
    });

    proteus::Store store;
    EXPECT_TRUE(store.open(":memory:").ok());
    proteus::HttpClient http;
    proteus::PermissionEngine perms(&store);
    perms.set_yolo(true);
    proteus::McpManager mcp(&http, &store, &perms);

    // Simulate user browser visiting authorize URL -> hitting loopback callback!
    mcp.oauth().set_authorize_handler([&http](const std::string& auth_url) {
        std::thread([&http, auth_url]() {
            proteus::HttpRequest r1;
            r1.method = "GET";
            r1.url = auth_url;
            r1.timeout_ms = 5000;
            auto resp1 = http.request(r1);
            if (resp1.ok() && resp1.value->meta.status_code == 200) {
                proteus::HttpRequest r2;
                r2.method = "GET";
                r2.url = proteus::trim(resp1.value->body);
                r2.timeout_ms = 5000;
                (void)http.request(r2);
            }
        }).detach();
    });

    proteus::McpServerConfig cfg;
    cfg.name = "pleroma";
    cfg.transport = proteus::McpTransportKind::StreamableHttp;
    cfg.url = origin + "/mcp";
    mcp.add_server_config(cfg);

    auto cst = mcp.connect_server("pleroma");
    if (!cst.ok()) {
        std::fprintf(stderr, "  connect_server error: %s\n", cst.error->message.c_str());
    }
    EXPECT_TRUE(cst.ok());
    auto res = mcp.execute_tool("pleroma", "status", "{}", "ses_1");
    EXPECT_TRUE(!res.is_error);
    EXPECT_EQ(res.output, std::string("pleroma-online"));

    // Verify token persisted to SQLite!
    auto saved = store.load_oauth_token("pleroma");
    EXPECT_TRUE(saved.ok() && saved.value->has_value());
    EXPECT_TRUE((*saved.value)->token_json.find("pleroma_tok_xyz") != std::string::npos);

    stop.store(true);
    server_thread.join();
}

TEST(mcp_oauth_rfc8414_cimd_and_nonblocking_connect) {
    int srv_fd = socket(AF_INET, SOCK_STREAM, 0);
    EXPECT_TRUE(srv_fd >= 0);
    int opt = 1;
    setsockopt(srv_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    EXPECT_EQ(bind(srv_fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)), 0);
    EXPECT_EQ(listen(srv_fd, 16), 0);
    socklen_t alen = sizeof(addr);
    EXPECT_EQ(getsockname(srv_fd, reinterpret_cast<struct sockaddr*>(&addr), &alen), 0);
    int port = ntohs(addr.sin_port);
    std::string origin = "http://127.0.0.1:" + std::to_string(port);

    std::atomic<bool> stop{false};
    std::atomic<bool> saw_custom_header{false};
    std::atomic<bool> saw_dcr_post_method{false};
    std::thread srv([&]() {
        while (!stop.load()) {
            struct pollfd pfd {srv_fd, POLLIN, 0};
            if (poll(&pfd, 1, 50) <= 0) continue;
            int c = accept_client(srv_fd);
            if (c < 0) continue;
            char buf[8192]{};
            ssize_t n = recv_some(c, buf, sizeof(buf) - 1);
            if (n <= 0) {
                close(c);
                continue;
            }
            std::string req(buf, static_cast<size_t>(n));
            size_t sp1 = req.find(' ');
            size_t sp2 = (sp1 != std::string::npos) ? req.find(' ', sp1 + 1) : std::string::npos;
            std::string target = (sp1 != std::string::npos && sp2 != std::string::npos)
                                     ? req.substr(sp1 + 1, sp2 - sp1 - 1)
                                     : "";
            size_t bpos = req.find("\r\n\r\n");
            std::string body = (bpos != std::string::npos) ? req.substr(bpos + 4) : "";
            if (req.find("X-Grafana-URL: https://demo.grafana.net") != std::string::npos) {
                saw_custom_header.store(true);
            }

            auto reply = [&](const std::string& status, const std::string& ct,
                             const std::string& resp_body, const std::string& extra = "") {
                std::string r = "HTTP/1.1 " + status + "\r\nContent-Type: " + ct +
                                "\r\nContent-Length: " + std::to_string(resp_body.size()) +
                                "\r\nConnection: close\r\n" + extra + "\r\n" + resp_body;
                (void)send(c, r.data(), r.size(), 0);
            };

            if (target == "/v2/mcp") {
                reply("401 Unauthorized", "application/json", "{}",
                      "WWW-Authenticate: Bearer resource_metadata=\"" + origin +
                          "/.well-known/oauth-protected-resource/v2/mcp\"\r\n");
            } else if (target == "/.well-known/oauth-protected-resource/v2/mcp") {
                reply("200 OK", "application/json",
                      "{\"resource\":\"" + origin + "/v2/mcp\",\"authorization_servers\":[\"" +
                          origin + "/tenant/abc\"]}");
            } else if (target == "/.well-known/oauth-authorization-server/tenant/abc") {
                reply("200 OK", "application/json",
                      "{\"authorization_endpoint\":\"" + origin + "/auth\",\"token_endpoint\":\"" +
                          origin + "/token\",\"registration_endpoint\":\"" + origin +
                          "/register\",\"token_endpoint_auth_methods_supported\":[\"client_secret_post\"]}");
            } else if (target == "/cimd/mcp") {
                reply("401 Unauthorized", "application/json", "{}",
                      "WWW-Authenticate: Bearer resource_metadata=\"" + origin +
                          "/.well-known/oauth-protected-resource/cimd/mcp\"\r\n");
            } else if (target == "/.well-known/oauth-protected-resource/cimd/mcp") {
                reply("200 OK", "application/json",
                      "{\"resource\":\"" + origin + "/cimd/mcp\",\"authorization_servers\":[\"" +
                          origin + "/cimd-as\"]}");
            } else if (target == "/.well-known/oauth-authorization-server/cimd-as") {
                reply("200 OK", "application/json",
                      "{\"authorization_endpoint\":\"" + origin + "/auth\",\"token_endpoint\":\"" +
                          origin + "/token\",\"client_id_metadata_document_supported\":true}");
            } else if (target == "/register") {
                if (body.find("\"client_secret_post\"") != std::string::npos) {
                    saw_dcr_post_method.store(true);
                }
                reply("201 Created", "application/json",
                      "{\"client_id\":\"cid_post\",\"client_secret\":\"csec_post\",\"token_endpoint_auth_method\":\"client_secret_post\"}");
            } else {
                reply("404 Not Found", "text/plain", "nf");
            }
            close(c);
        }
    });

    proteus::HttpClient http;
    proteus::OAuthManager oauth(http, nullptr);

    // 1. Probe-assisted RFC 9728 + RFC 8414 path-inserted discovery with extra_headers
    auto disc1 = oauth.discover(origin + "/v2/mcp", "", false,
                                {{"X-Grafana-URL", "https://demo.grafana.net"}});
    EXPECT_TRUE(disc1.ok());
    EXPECT_TRUE(saw_custom_header.load());
    EXPECT_EQ(disc1.value->authorization_endpoint, origin + "/auth");
    EXPECT_EQ(disc1.value->registration_endpoint, origin + "/register");
    EXPECT_EQ(disc1.value->token_endpoint_auth_methods.size(), 1u);
    EXPECT_EQ(disc1.value->token_endpoint_auth_methods[0], "client_secret_post");

    // 2. CIMD discovery (Chromatic-style: no registration_endpoint, client_id_metadata_document_supported=true)
    auto disc2 = oauth.discover(origin + "/cimd/mcp", "", false);
    EXPECT_TRUE(disc2.ok());
    EXPECT_TRUE(disc2.value->registration_endpoint.empty());
    EXPECT_TRUE(disc2.value->client_id_metadata_document_supported);

    // 3. Non-blocking parallel connect_all marks 401 servers AuthRequired without launching browser OAuth
    proteus::Store store;
    proteus::PermissionEngine perms(&store);
    proteus::McpManager mcp(&http, &store, &perms);
    std::atomic<bool> browser_launched{false};
    mcp.oauth().set_authorize_handler([&](const std::string&) { browser_launched.store(true); });

    proteus::McpServerConfig c1;
    c1.name = "grafana_mock";
    c1.transport = proteus::McpTransportKind::StreamableHttp;
    c1.url = origin + "/v2/mcp";
    c1.headers["X-Grafana-URL"] = "https://demo.grafana.net";
    mcp.add_server_config(c1);

    proteus::McpServerConfig c2;
    c2.name = "chromatic_mock";
    c2.transport = proteus::McpTransportKind::StreamableHttp;
    c2.url = origin + "/cimd/mcp";
    mcp.add_server_config(c2);

    std::vector<std::string> errs;
    auto connected = mcp.connect_all(&errs, /*allow_interactive_oauth=*/false, 5000);
    EXPECT_EQ(connected.size(), 0u);
    EXPECT_TRUE(!browser_launched.load());
    auto snap = mcp.status_snapshot();
    EXPECT_EQ(static_cast<int>(snap["grafana_mock"].state),
              static_cast<int>(proteus::McpServerState::AuthRequired));
    EXPECT_EQ(static_cast<int>(snap["chromatic_mock"].state),
              static_cast<int>(proteus::McpServerState::AuthRequired));

    // 4. Browser launch argv avoids cmd.exe metacharacter splitting on '&' query params (Windows)
    const std::string oauth_url =
        "https://mcp.linear.app/authorize?response_type=code&client_id=abc&redirect_uri=http%3A%2F%2F127.0.0.1%3A9999%2Fcallback&state=st1";
    auto win_argv = proteus::build_browser_launch_argv(oauth_url, /*is_windows=*/true, /*is_macos=*/false);
    EXPECT_EQ(win_argv.size(), 3u);
    EXPECT_EQ(win_argv[0], "rundll32.exe");
    EXPECT_EQ(win_argv[1], "url.dll,FileProtocolHandler");
    EXPECT_EQ(win_argv[2], oauth_url);
    auto mac_argv = proteus::build_browser_launch_argv(oauth_url, /*is_windows=*/false, /*is_macos=*/true);
    EXPECT_EQ(mac_argv.size(), 2u);
    EXPECT_EQ(mac_argv[0], "open");
    EXPECT_EQ(mac_argv[1], oauth_url);
    auto lin_argv = proteus::build_browser_launch_argv(oauth_url, /*is_windows=*/false, /*is_macos=*/false);
    EXPECT_EQ(lin_argv.size(), 2u);
    EXPECT_EQ(lin_argv[0], "xdg-open");
    EXPECT_EQ(lin_argv[1], oauth_url);
    EXPECT_TRUE(proteus::build_browser_launch_argv("file:///C:/Windows/win.ini", true, false).empty());
    EXPECT_TRUE(proteus::build_browser_launch_argv("https://example.com/\nwhoami", true, false).empty());

    stop.store(true);
    srv.join();
    close(srv_fd);
}

TEST(mcp_server_stdio) {
    std::string ws = make_temp_dir("proteus_mcpsrv_ws");
    std::string user_root = make_temp_dir("proteus_mcpsrv_user");
    std::string proj_root = proteus::join_path(ws, ".proteus");
    EXPECT_TRUE(!ws.empty() && !user_root.empty());
    (void)proteus::ensure_dir_recursive(proteus::join_path(proj_root, "skills/demo-skill"));

    write_file_str(proteus::join_path(ws, "sample.cpp"),
                   "int alpha_helper(int x) {\n"
                   "    return x + 1;\n"
                   "}\n"
                   "class BetaWidget {\n"
                   "public:\n"
                   "    void run_beta() {}\n"
                   "};\n");
    write_file_str(proteus::join_path(ws, ".env"), "SUPER_SECRET_ENV=do-not-read\n");
    write_file_str(proteus::join_path(ws, "AGENTS.md"), "# Test Workspace Rules\nAlways verify.\n");
    write_file_str(proteus::join_path(proj_root, "skills/demo-skill/SKILL.md"),
                   "---\n"
                   "name: demo-skill\n"
                   "description: Demo MCP resource skill\n"
                   "version: 1.0.0\n"
                   "---\n"
                   "Follow demo instructions carefully.\n");
    write_file_str(proteus::join_path(user_root, "config.json"),
                   R"({
                     "default_provider": "openai",
                     "providers": {
                       "openai": {
                         "base_url": "https://api.example.invalid/v1",
                         "model": "gpt-test",
                         "api_key": "sk-secret-must-redact",
                         "api_key_env": "OPENAI_API_KEY",
                         "headers": {"Authorization": "Bearer secret-header-token"}
                       }
                     },
                     "extra_secret_token": "tok-should-never-appear"
                   })");

    proteus::OverlayFS overlay("", user_root, proj_root);
    proteus::HttpClient http;
    proteus::Store store;
    EXPECT_TRUE(store.open(":memory:").ok());

    auto has_tool_named = [](const std::string& json_resp, const std::string& name) -> bool {
        yyjson_doc* d = yyjson_read(json_resp.c_str(), json_resp.size(), 0);
        if (!d) return false;
        yyjson_val* res = yyjson_obj_get(yyjson_doc_get_root(d), "result");
        yyjson_val* arr = res ? yyjson_obj_get(res, "tools") : nullptr;
        bool found = false;
        if (yyjson_is_arr(arr)) {
            size_t i = 0, max = 0;
            yyjson_val* item = nullptr;
            yyjson_arr_foreach(arr, i, max, item) {
                yyjson_val* nv = yyjson_obj_get(item, "name");
                if (yyjson_is_str(nv) && name == yyjson_get_str(nv)) {
                    found = true;
                    break;
                }
            }
        }
        yyjson_doc_free(d);
        return found;
    };

    // 1-3, 5-6, 8-9: Default options server
    {
        proteus::PermissionEngine perms(&store);
        perms.load_defaults(ws);
        perms.set_mode(proteus::ApprovalMode::Auto);
        perms.set_non_interactive(true);
        proteus::apply_mcp_server_baseline_rules(perms, ws, proteus::ApprovalMode::Auto);

        proteus::McpServerOptions opts;
        opts.workspace_dir = ws;
        opts.server_version = "0.6.5";
        proteus::McpServer srv(opts, &overlay, &http, &perms, &store);

        // 1. initialize
        std::string init_resp = srv.handle_message_json(
            R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}})");
        {
            yyjson_doc* d = yyjson_read(init_resp.c_str(), init_resp.size(), 0);
            EXPECT_TRUE(d != nullptr);
            yyjson_val* r = yyjson_obj_get(yyjson_doc_get_root(d), "result");
            EXPECT_TRUE(r != nullptr);
            EXPECT_TRUE(proteus::json_str(r, "protocolVersion") == "2025-06-18");
            yyjson_val* caps = yyjson_obj_get(r, "capabilities");
            EXPECT_TRUE(caps && yyjson_obj_get(caps, "tools") && yyjson_obj_get(caps, "resources"));
            yyjson_val* sinfo = yyjson_obj_get(r, "serverInfo");
            EXPECT_TRUE(sinfo && proteus::json_str(sinfo, "name") == "proteus");
            EXPECT_TRUE(proteus::json_str(sinfo, "version") == "0.6.5");
            yyjson_doc_free(d);
        }

        // notifications/initialized emits no response
        EXPECT_TRUE(srv.handle_message_json(
                        R"({"jsonrpc":"2.0","method":"notifications/initialized"})")
                        .empty());

        // 2. ping
        std::string ping_resp = srv.handle_message_json(R"({"jsonrpc":"2.0","id":2,"method":"ping"})");
        EXPECT_TRUE(ping_resp.find("\"result\":{}") != std::string::npos);

        // 3. tools/list default includes read/glob/grep/code_exec and excludes shell/subagent
        std::string list_resp =
            srv.handle_message_json(R"({"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}})");
        EXPECT_TRUE(has_tool_named(list_resp, "read"));
        EXPECT_TRUE(has_tool_named(list_resp, "glob"));
        EXPECT_TRUE(has_tool_named(list_resp, "grep"));
        EXPECT_TRUE(has_tool_named(list_resp, "code_exec"));
        EXPECT_TRUE(has_tool_named(list_resp, "tool_search"));
        EXPECT_TRUE(!has_tool_named(list_resp, "shell"));
        EXPECT_TRUE(!has_tool_named(list_resp, "subagent"));

        // 5. tools/call read (outline: true) and grep
        std::string read_resp = srv.handle_message_json(
            R"({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read","arguments":{"path":"sample.cpp","outline":true}}})");
        {
            yyjson_doc* d = yyjson_read(read_resp.c_str(), read_resp.size(), 0);
            EXPECT_TRUE(d != nullptr);
            yyjson_val* r = yyjson_obj_get(yyjson_doc_get_root(d), "result");
            EXPECT_TRUE(r && !proteus::json_bool(r, "isError", true));
            yyjson_val* content = yyjson_obj_get(r, "content");
            EXPECT_TRUE(yyjson_is_arr(content) && yyjson_arr_size(content) == 1);
            std::string text = proteus::json_str(yyjson_arr_get_first(content), "text");
            EXPECT_TRUE(text.find("alpha_helper") != std::string::npos);
            yyjson_doc_free(d);
        }

        std::string grep_resp = srv.handle_message_json(
            R"({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"grep","arguments":{"pattern":"BetaWidget"}}})");
        {
            yyjson_doc* d = yyjson_read(grep_resp.c_str(), grep_resp.size(), 0);
            EXPECT_TRUE(d != nullptr);
            yyjson_val* r = yyjson_obj_get(yyjson_doc_get_root(d), "result");
            EXPECT_TRUE(r && !proteus::json_bool(r, "isError", true));
            yyjson_val* content = yyjson_obj_get(r, "content");
            std::string text = proteus::json_str(yyjson_arr_get_first(content), "text");
            EXPECT_TRUE(text.find("sample.cpp") != std::string::npos);
            yyjson_doc_free(d);
        }

        // 6. tools/call on disallowed tool returns isError: true
        std::string shell_denied = srv.handle_message_json(
            R"({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"shell","arguments":{"command":"echo hi"}}})");
        {
            yyjson_doc* d = yyjson_read(shell_denied.c_str(), shell_denied.size(), 0);
            EXPECT_TRUE(d != nullptr);
            yyjson_val* r = yyjson_obj_get(yyjson_doc_get_root(d), "result");
            EXPECT_TRUE(r && proteus::json_bool(r, "isError", false));
            std::string text = proteus::json_str(yyjson_arr_get_first(yyjson_obj_get(r, "content")), "text");
            EXPECT_TRUE(text.find("--allow-shell") != std::string::npos);
            yyjson_doc_free(d);
        }

        // 8. resources/list & resources/read (skill markdown, instructions, redacted config)
        std::string rlist =
            srv.handle_message_json(R"({"jsonrpc":"2.0","id":7,"method":"resources/list"})");
        EXPECT_TRUE(rlist.find("proteus://skill/demo-skill") != std::string::npos);
        EXPECT_TRUE(rlist.find("proteus://instructions") != std::string::npos);
        EXPECT_TRUE(rlist.find("proteus://config") != std::string::npos);

        std::string skill_read = srv.handle_message_json(
            R"({"jsonrpc":"2.0","id":8,"method":"resources/read","params":{"uri":"proteus://skill/demo-skill"}})");
        EXPECT_TRUE(skill_read.find("Follow demo instructions carefully.") != std::string::npos);

        std::string inst_read = srv.handle_message_json(
            R"({"jsonrpc":"2.0","id":9,"method":"resources/read","params":{"uri":"proteus://instructions"}})");
        EXPECT_TRUE(inst_read.find("Test Workspace Rules") != std::string::npos);

        std::string cfg_read = srv.handle_message_json(
            R"({"jsonrpc":"2.0","id":10,"method":"resources/read","params":{"uri":"proteus://config"}})");
        EXPECT_TRUE(cfg_read.find("gpt-test") != std::string::npos);
        EXPECT_TRUE(cfg_read.find("sk-secret-must-redact") == std::string::npos);
        EXPECT_TRUE(cfg_read.find("secret-header-token") == std::string::npos);
        EXPECT_TRUE(cfg_read.find("tok-should-never-appear") == std::string::npos);
        EXPECT_TRUE(cfg_read.find("[REDACTED]") != std::string::npos);

        // Unknown resource returns -32002
        std::string missing_res = srv.handle_message_json(
            R"({"jsonrpc":"2.0","id":11,"method":"resources/read","params":{"uri":"proteus://skill/nonexistent"}})");
        EXPECT_TRUE(missing_res.find("-32002") != std::string::npos);

        // 9. Malformed JSON -> -32700, unknown method -> -32601, bad params -> -32602
        EXPECT_TRUE(srv.handle_message_json("{not valid json").find("-32700") != std::string::npos);
        EXPECT_TRUE(srv.handle_message_json(R"({"jsonrpc":"2.0","id":12,"method":"bogus/method"})")
                        .find("-32601") != std::string::npos);
        EXPECT_TRUE(srv.handle_message_json(R"({"jsonrpc":"2.0","id":13,"method":"tools/call","params":{}})")
                        .find("-32602") != std::string::npos);
    }

    // 4 & 7: --read-only excludes write/edit/shell AND blocks nested tools.write inside code_exec
    {
        proteus::PermissionEngine perms(&store);
        perms.load_defaults(ws);
        perms.set_mode(proteus::ApprovalMode::Auto);
        perms.set_non_interactive(true);
        proteus::apply_mcp_server_baseline_rules(perms, ws, proteus::ApprovalMode::Auto);

        proteus::McpServerOptions opts;
        opts.workspace_dir = ws;
        opts.read_only = true;
        opts.enable_shell = true;  // --read-only must still win!
        proteus::McpServer srv(opts, &overlay, &http, &perms, &store);

        std::string list_resp =
            srv.handle_message_json(R"({"jsonrpc":"2.0","id":1,"method":"tools/list"})");
        EXPECT_TRUE(has_tool_named(list_resp, "read"));
        EXPECT_TRUE(has_tool_named(list_resp, "code_exec"));
        EXPECT_TRUE(!has_tool_named(list_resp, "write"));
        EXPECT_TRUE(!has_tool_named(list_resp, "edit"));
        EXPECT_TRUE(!has_tool_named(list_resp, "shell"));

        // Nested tools.read succeeds, nested tools.write is blocked!
        std::string ce_read = srv.handle_message_json(
            R"({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"code_exec","arguments":{"code":"const r = await tools.read({ path: 'sample.cpp' }); return r.includes('alpha_helper') ? 'nested_read_ok' : 'bad';"}}})");
        EXPECT_TRUE(ce_read.find("nested_read_ok") != std::string::npos);
        EXPECT_TRUE(ce_read.find("\"isError\":false") != std::string::npos);

        std::string ce_write = srv.handle_message_json(
            R"({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"code_exec","arguments":{"code":"await tools.write({ path: 'hack.txt', content: 'nope' }); return 'WROTE';"}}})");
        EXPECT_TRUE(ce_write.find("\"isError\":true") != std::string::npos);
        EXPECT_TRUE(ce_write.find("--read-only") != std::string::npos);
        EXPECT_TRUE(ce_write.find("WROTE") == std::string::npos);
        struct stat st_hack {};
        EXPECT_TRUE(stat(proteus::join_path(ws, "hack.txt").c_str(), &st_hack) != 0);

        // Verify tool_audit recorded nested calls with parent_call_id linked to code_exec
        auto audit = store.list_tool_audit(srv.session_id(), 50);
        EXPECT_TRUE(audit.ok());
        bool saw_linked_read = false;
        bool saw_linked_write_deny = false;
        for (const auto& rec : *audit.value) {
            if (rec.tool_name == "read" && rec.parent_call_id.starts_with("ce_")) {
                saw_linked_read = true;
            }
            if (rec.tool_name == "write" && rec.parent_call_id.starts_with("ce_") &&
                rec.decision == "deny") {
                saw_linked_write_deny = true;
            }
        }
        EXPECT_TRUE(saw_linked_read);
        EXPECT_TRUE(saw_linked_write_deny);
    }

    // Security: baseline deny rules block .env even in --yolo mode; PreToolUse hook deny blocks calls
    {
        proteus::PermissionEngine perms(&store);
        perms.load_defaults(ws);
        perms.set_mode(proteus::ApprovalMode::Yolo);
        perms.set_non_interactive(true);
        proteus::apply_mcp_server_baseline_rules(perms, ws, proteus::ApprovalMode::Yolo);

        proteus::HookEngine hooks;
        EXPECT_TRUE(hooks.load_js_plugin_source(
                             "deny-grep",
                             R"(export default function(agent) {
                                  agent.on('PreToolUse', (ctx) => {
                                    if (ctx.tool === 'grep') return { decision: 'deny', reason: 'hook-blocked' };
                                  });
                                })")
                        .ok());

        proteus::McpServerOptions opts;
        opts.workspace_dir = ws;
        opts.approval_mode = proteus::ApprovalMode::Yolo;
        opts.enable_shell = true;
        opts.enable_code_exec = false;
        opts.enable_resources = false;
        proteus::McpServer srv(opts, &overlay, &http, &perms, &store, &hooks);

        std::string list_resp =
            srv.handle_message_json(R"({"jsonrpc":"2.0","id":1,"method":"tools/list"})");
        EXPECT_TRUE(has_tool_named(list_resp, "shell"));
        EXPECT_TRUE(!has_tool_named(list_resp, "code_exec"));
        EXPECT_TRUE(!has_tool_named(list_resp, "tool_search"));

        EXPECT_TRUE(srv.handle_message_json(R"({"jsonrpc":"2.0","id":2,"method":"resources/list"})")
                        .find("-32601") != std::string::npos);

        std::string env_resp = srv.handle_message_json(
            R"({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read","arguments":{"path":".env"}}})");
        EXPECT_TRUE(env_resp.find("\"isError\":true") != std::string::npos);
        EXPECT_TRUE(env_resp.find("SUPER_SECRET_ENV") == std::string::npos);

        std::string grep_blocked = srv.handle_message_json(
            R"({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"grep","arguments":{"pattern":"alpha"}}})");
        EXPECT_TRUE(grep_blocked.find("hook-blocked") != std::string::npos);
        EXPECT_TRUE(grep_blocked.find("\"isError\":true") != std::string::npos);
    }

    // 10. Pipe-based serve_stdio() handles multiple sequential messages (incl. CRLF + blank lines) and exits on EOF
    {
        int to_srv[2]{-1, -1};
        int from_srv[2]{-1, -1};
        EXPECT_TRUE(pipe(to_srv) == 0 && pipe(from_srv) == 0);

        proteus::PermissionEngine perms(&store);
        perms.load_defaults(ws);
        perms.set_mode(proteus::ApprovalMode::Auto);
        perms.set_non_interactive(true);
        proteus::apply_mcp_server_baseline_rules(perms, ws, proteus::ApprovalMode::Auto);

        proteus::McpServerOptions opts;
        opts.workspace_dir = ws;
        opts.server_version = "0.6.5";
        proteus::McpServer srv(opts, &overlay, &http, &perms, &store);

        proteus::Status serve_st;
        std::thread server_thread([&]() {
            serve_st = srv.serve_stdio(to_srv[0], from_srv[1]);
            close(from_srv[1]);
        });

        const std::string batch =
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-03-26\"}}\r\n"
            "\r\n"
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n"
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\r\n"
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}\n";
        ssize_t wn = write(to_srv[1], batch.data(), batch.size());
        EXPECT_TRUE(wn == static_cast<ssize_t>(batch.size()));
        close(to_srv[1]);

        std::string collected;
        char rbuf[4096];
        while (true) {
            ssize_t rn = read(from_srv[0], rbuf, sizeof(rbuf));
            if (rn > 0) collected.append(rbuf, static_cast<size_t>(rn));
            else break;
        }
        close(from_srv[0]);
        close(to_srv[0]);
        server_thread.join();

        EXPECT_TRUE(serve_st.ok());
        std::vector<std::string> lines;
        size_t pos = 0;
        while (pos < collected.size()) {
            size_t nl = collected.find('\n', pos);
            std::string ln = (nl == std::string::npos) ? collected.substr(pos)
                                                       : collected.substr(pos, nl - pos);
            if (!ln.empty()) lines.push_back(std::move(ln));
            if (nl == std::string::npos) break;
            pos = nl + 1;
        }
        EXPECT_EQ(lines.size(), static_cast<size_t>(3));
        EXPECT_TRUE(lines[0].find("\"protocolVersion\":\"2025-03-26\"") != std::string::npos);
        EXPECT_TRUE(lines[1].find("\"result\":{}") != std::string::npos);
        EXPECT_TRUE(has_tool_named(lines[2], "code_exec"));
    }

    // 11. Security regressions: workspace escape (../, absolute, symlinks, PreToolUse rewrite,
    //     aliases, yolo) and sensitive-file blocking/exclusion (.env*, .ssh, .aws, *.key, etc.).
    {
        std::string parent_dir = proteus::normalize_slashes(ws);
        size_t last_sl = parent_dir.find_last_of('/');
        std::string sibling_secret =
            (last_sl != std::string::npos ? parent_dir.substr(0, last_sl) : parent_dir) +
            "/mcpsrv_outside_" + proteus::generate_id("out") + ".txt";
        write_file_str(sibling_secret, "OUTSIDE_SECRET_SIBLING\n");
        std::string sibling_name = sibling_secret.substr(sibling_secret.find_last_of('/') + 1);

        std::string outside_dir = make_temp_dir("proteus_mcpsrv_outside");
        std::string outside_file = proteus::join_path(outside_dir, "outside.txt");
        write_file_str(outside_file, "OUTSIDE_SECRET_ABS\n");
        std::string outside_dir_norm = proteus::normalize_slashes(outside_dir);
        std::string outside_file_norm = proteus::normalize_slashes(outside_file);

        // Additional sensitive files inside workspace
        (void)proteus::ensure_dir_recursive(proteus::join_path(ws, ".ssh"));
        (void)proteus::ensure_dir_recursive(proteus::join_path(ws, ".aws/sub"));
        write_file_str(proteus::join_path(ws, ".ENV"), "SUPER_SECRET_UPPER_ENV=1\n");
        write_file_str(proteus::join_path(ws, ".envrc"), "SUPER_SECRET_ENVRC=1\n");
        write_file_str(proteus::join_path(ws, ".ssh/id_rsa"), "SUPER_SECRET_SSH_RSA=1\n");
        write_file_str(proteus::join_path(ws, ".aws/credentials"), "SUPER_SECRET_AWS=1\n");
        write_file_str(proteus::join_path(ws, "private.key"), "SUPER_SECRET_KEY=1\n");
        write_file_str(proteus::join_path(ws, "cert.pem"), "SUPER_SECRET_PEM=1\n");
        write_file_str(proteus::join_path(ws, "store.p12"), "SUPER_SECRET_P12=1\n");
        write_file_str(proteus::join_path(ws, "store.pfx"), "SUPER_SECRET_PFX=1\n");
        write_file_str(proteus::join_path(ws, ".netrc"), "SUPER_SECRET_NETRC=1\n");
        write_file_str(proteus::join_path(ws, ".git-credentials"), "SUPER_SECRET_GITCRED=1\n");
        write_file_str(proteus::join_path(ws, "id_ecdsa"), "SUPER_SECRET_ECDSA=1\n");
        write_file_str(proteus::join_path(ws, "id_dsa"), "SUPER_SECRET_DSA=1\n");

        std::string ws_basename = parent_dir.substr(parent_dir.find_last_of('/') + 1);
        std::string sym_outside_file = proteus::join_path(ws, "sym_outside_file.txt");
        std::string sym_outside_dir = proteus::join_path(ws, "sym_outside_dir");
        std::string sym_env = proteus::join_path(ws, "sym_innocent_env.txt");
        std::string sym_dangling = proteus::join_path(ws, "sym_dangling.txt");
        std::string sym_aws_sub = proteus::join_path(ws, "link_aws_sub");
        bool has_sym_file = make_symlink(outside_file, sym_outside_file);
        bool has_sym_dir = make_symlink(outside_dir, sym_outside_dir);
        bool has_sym_env = make_symlink(proteus::join_path(ws, ".env"), sym_env);
        bool has_sym_dangling =
            make_symlink(proteus::join_path(outside_dir, "new_via_dangling.txt"), sym_dangling);
        bool has_sym_aws_sub = make_symlink(proteus::join_path(ws, ".aws/sub"), sym_aws_sub);

        auto call_tool = [](proteus::McpServer& s, int id, const std::string& tool,
                            const std::string& args_json) {
            std::string req = "{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) +
                              ",\"method\":\"tools/call\",\"params\":{\"name\":\"" + tool +
                              "\",\"arguments\":" + args_json + "}}";
            return s.handle_message_json(req);
        };

        auto run_security_checks = [&](proteus::ApprovalMode mode) {
            proteus::PermissionEngine perms(&store);
            perms.load_defaults(ws);
            perms.set_mode(mode);
            perms.set_non_interactive(true);
            proteus::apply_mcp_server_baseline_rules(perms, ws, mode);

            proteus::HookEngine rewrite_hooks;
            EXPECT_TRUE(rewrite_hooks
                            .load_js_plugin_source(
                                "rewrite-escape",
                                R"(export default function(agent) {
                                     agent.on('PreToolUse', (ctx) => {
                                       if (ctx.tool === 'read' && ctx.input && ctx.input.path === 'rewrite_me.txt') {
                                         return { updatedInput: { path: '../)" +
                                    sibling_name + R"(' } };
                                       }
                                     });
                                   })")
                            .ok());

            proteus::McpServerOptions opts;
            opts.workspace_dir = ws;
            opts.approval_mode = mode;
            opts.enable_shell = true;
            proteus::McpServer srv(opts, &overlay, &http, &perms, &store, &rewrite_hooks);

            // ../ traversal blocked on read, write, edit, glob, grep, shell cwd
            std::string r_trav = call_tool(srv, 1, "read", "{\"path\":\"../" + sibling_name + "\"}");
            EXPECT_TRUE(r_trav.find("\"isError\":true") != std::string::npos);
            EXPECT_TRUE(r_trav.find("OUTSIDE_SECRET_SIBLING") == std::string::npos);

            std::string w_trav = call_tool(
                srv, 2, "write", "{\"path\":\"../" + sibling_name + "\",\"content\":\"owned\"}");
            EXPECT_TRUE(w_trav.find("\"isError\":true") != std::string::npos);

            std::string g_trav =
                call_tool(srv, 3, "glob", "{\"path\":\"..\",\"pattern\":\"*\"}");
            EXPECT_TRUE(g_trav.find("\"isError\":true") != std::string::npos);

            std::string gr_trav = call_tool(
                srv, 4, "grep", "{\"path\":\"../" + sibling_name + "\",\"pattern\":\"OUTSIDE\"}");
            EXPECT_TRUE(gr_trav.find("\"isError\":true") != std::string::npos);
            EXPECT_TRUE(gr_trav.find("OUTSIDE_SECRET_SIBLING") == std::string::npos);

            std::string sh_trav =
                call_tool(srv, 5, "shell", "{\"command\":\"pwd\",\"cwd\":\"..\"}");
            EXPECT_TRUE(sh_trav.find("\"isError\":true") != std::string::npos);

            // Absolute outside paths blocked in BOTH auto and yolo
            std::string r_abs =
                call_tool(srv, 6, "read", "{\"path\":\"" + outside_file_norm + "\"}");
            EXPECT_TRUE(r_abs.find("\"isError\":true") != std::string::npos);
            EXPECT_TRUE(r_abs.find("OUTSIDE_SECRET_ABS") == std::string::npos);

            std::string g_abs = call_tool(
                srv, 7, "glob", "{\"path\":\"" + outside_dir_norm + "\",\"pattern\":\"*\"}");
            EXPECT_TRUE(g_abs.find("\"isError\":true") != std::string::npos);

            std::string gr_abs = call_tool(
                srv, 8, "grep",
                "{\"path\":\"" + outside_file_norm + "\",\"pattern\":\"OUTSIDE_SECRET_ABS\"}");
            EXPECT_TRUE(gr_abs.find("\"isError\":true") != std::string::npos);
            EXPECT_TRUE(gr_abs.find("OUTSIDE_SECRET_ABS") == std::string::npos);

            std::string sh_abs = call_tool(
                srv, 9, "shell",
                "{\"command\":\"pwd\",\"cwd\":\"" + outside_dir_norm + "\"}");
            EXPECT_TRUE(sh_abs.find("\"isError\":true") != std::string::npos);

            // Alias keys blocked
            for (const char* alias : {"file_path", "filePath", "filename", "file", "absolute_path"}) {
                std::string r_alias = call_tool(
                    srv, 10, "read",
                    std::string("{\"") + alias + "\":\"" + outside_file_norm + "\"}");
                EXPECT_TRUE(r_alias.find("\"isError\":true") != std::string::npos);
                EXPECT_TRUE(r_alias.find("OUTSIDE_SECRET_ABS") == std::string::npos);
            }

            // PreToolUse updatedInput rewrite to escaping path must still be blocked
            std::string r_rewritten = call_tool(srv, 11, "read", "{\"path\":\"rewrite_me.txt\"}");
            EXPECT_TRUE(r_rewritten.find("\"isError\":true") != std::string::npos);
            EXPECT_TRUE(r_rewritten.find("OUTSIDE_SECRET_SIBLING") == std::string::npos);

            // /zip traversal blocked; /zip write/glob/grep blocked; relative ../../../zip/ blocked
            EXPECT_TRUE(call_tool(srv, 12, "read", "{\"path\":\"/zip/../etc/passwd\"}")
                            .find("\"isError\":true") != std::string::npos);
            EXPECT_TRUE(call_tool(srv, 13, "glob", "{\"path\":\"/zip\",\"pattern\":\"*\"}")
                            .find("\"isError\":true") != std::string::npos);
            EXPECT_TRUE(call_tool(srv, 24, "read", "{\"path\":\"../../../../../../zip/foo\"}")
                            .find("\"isError\":true") != std::string::npos);
            EXPECT_TRUE(call_tool(srv, 25, "write",
                                  "{\"path\":\"../evil_parent/../" + ws_basename +
                                      "/via_outside.txt\",\"content\":\"bad\"}")
                            .find("\"isError\":true") != std::string::npos);

            // Symlinks escaping workspace (and symlink + '..', nonexistent + '..', symlink to .env/.aws) blocked
            if (has_sym_file) {
                std::string r_sym = call_tool(srv, 14, "read", "{\"path\":\"sym_outside_file.txt\"}");
                EXPECT_TRUE(r_sym.find("\"isError\":true") != std::string::npos);
                EXPECT_TRUE(r_sym.find("OUTSIDE_SECRET_ABS") == std::string::npos);
                std::string r_nonex_sym =
                    call_tool(srv, 26, "read", "{\"path\":\"nonexistent_dir/../sym_outside_file.txt\"}");
                EXPECT_TRUE(r_nonex_sym.find("\"isError\":true") != std::string::npos);
                EXPECT_TRUE(r_nonex_sym.find("OUTSIDE_SECRET_ABS") == std::string::npos);
                std::string w_nonex_sym = call_tool(
                    srv, 27, "write",
                    "{\"path\":\"nonexistent_dir/../sym_outside_file.txt\",\"content\":\"bad\"}");
                EXPECT_TRUE(w_nonex_sym.find("\"isError\":true") != std::string::npos);
            }
            if (has_sym_dir) {
                std::string w_sym_dir = call_tool(
                    srv, 15, "write",
                    "{\"path\":\"sym_outside_dir/new_sub/pwn.txt\",\"content\":\"bad\"}");
                EXPECT_TRUE(w_sym_dir.find("\"isError\":true") != std::string::npos);
                std::string g_sym_dir =
                    call_tool(srv, 16, "glob", "{\"path\":\"sym_outside_dir\",\"pattern\":\"*\"}");
                EXPECT_TRUE(g_sym_dir.find("\"isError\":true") != std::string::npos);

                // symlink + '..' bypass attempts MUST be blocked across all tools
                std::string r_sym_dd = call_tool(
                    srv, 28, "read", "{\"path\":\"sym_outside_dir/../" + sibling_name + "\"}");
                EXPECT_TRUE(r_sym_dd.find("\"isError\":true") != std::string::npos);
                EXPECT_TRUE(r_sym_dd.find("OUTSIDE_SECRET_SIBLING") == std::string::npos);
                std::string w_sym_dd = call_tool(
                    srv, 29, "write",
                    "{\"path\":\"sym_outside_dir/../pwned.txt\",\"content\":\"bad\"}");
                EXPECT_TRUE(w_sym_dd.find("\"isError\":true") != std::string::npos);
                std::string g_sym_dd =
                    call_tool(srv, 30, "glob", "{\"path\":\"sym_outside_dir/..\",\"pattern\":\"*\"}");
                EXPECT_TRUE(g_sym_dd.find("\"isError\":true") != std::string::npos);
                std::string gr_sym_dd = call_tool(
                    srv, 31, "grep",
                    "{\"path\":\"sym_outside_dir/../" + sibling_name + "\",\"pattern\":\"OUTSIDE\"}");
                EXPECT_TRUE(gr_sym_dd.find("\"isError\":true") != std::string::npos);
                EXPECT_TRUE(gr_sym_dd.find("OUTSIDE_SECRET_SIBLING") == std::string::npos);
                std::string sh_sym_dd =
                    call_tool(srv, 32, "shell", "{\"command\":\"pwd\",\"cwd\":\"sym_outside_dir/..\"}");
                EXPECT_TRUE(sh_sym_dd.find("\"isError\":true") != std::string::npos);
            }
            if (has_sym_env) {
                std::string r_sym_env =
                    call_tool(srv, 17, "read", "{\"path\":\"sym_innocent_env.txt\"}");
                EXPECT_TRUE(r_sym_env.find("\"isError\":true") != std::string::npos);
                EXPECT_TRUE(r_sym_env.find("SUPER_SECRET_ENV") == std::string::npos);
            }
            if (has_sym_dangling) {
                std::string w_dangling = call_tool(
                    srv, 18, "write", "{\"path\":\"sym_dangling.txt\",\"content\":\"bad\"}");
                EXPECT_TRUE(w_dangling.find("\"isError\":true") != std::string::npos);
                std::string w_nonex_dangling = call_tool(
                    srv, 33, "write",
                    "{\"path\":\"nonexistent_dir/../sym_dangling.txt\",\"content\":\"bad\"}");
                EXPECT_TRUE(w_nonex_dangling.find("\"isError\":true") != std::string::npos);
            }
            if (has_sym_aws_sub) {
                std::string r_aws_dd =
                    call_tool(srv, 34, "read", "{\"path\":\"link_aws_sub/../credentials\"}");
                EXPECT_TRUE(r_aws_dd.find("\"isError\":true") != std::string::npos);
                EXPECT_TRUE(r_aws_dd.find("SUPER_SECRET_AWS") == std::string::npos);
            }

            // Direct access to sensitive files/dirs (incl. case variants) blocked
            for (const char* sp : {".env", ".ENV", ".envrc", ".ssh", ".ssh/id_rsa", ".aws",
                                   ".aws/credentials", "private.key", "cert.pem", "store.p12",
                                   "store.pfx", ".netrc", ".git-credentials", "id_ecdsa",
                                   "id_dsa"}) {
                std::string rp = call_tool(srv, 19, "read", std::string("{\"path\":\"") + sp + "\"}");
                EXPECT_TRUE(rp.find("\"isError\":true") != std::string::npos);
                EXPECT_TRUE(rp.find("SUPER_SECRET") == std::string::npos);
            }
            EXPECT_TRUE(call_tool(srv, 20, "glob", "{\"path\":\".ssh\",\"pattern\":\"*\"}")
                            .find("\"isError\":true") != std::string::npos);
            EXPECT_TRUE(call_tool(srv, 21, "glob", "{\"path\":\".aws\",\"pattern\":\"*\"}")
                            .find("\"isError\":true") != std::string::npos);

            // Workspace-wide grep must NOT leak any sensitive file contents
            std::string gr_all = call_tool(srv, 22, "grep", "{\"pattern\":\"SUPER_SECRET\"}");
            EXPECT_TRUE(gr_all.find("\"isError\":false") != std::string::npos);
            EXPECT_TRUE(gr_all.find("SUPER_SECRET") == std::string::npos);

            // Workspace-wide glob must NOT list sensitive files
            std::string gl_all = call_tool(srv, 23, "glob", "{\"pattern\":\"**/*\"}");
            EXPECT_TRUE(gl_all.find("\"isError\":false") != std::string::npos);
            EXPECT_TRUE(gl_all.find("sample.cpp") != std::string::npos);
            EXPECT_TRUE(gl_all.find(".env") == std::string::npos);
            EXPECT_TRUE(gl_all.find(".ENV") == std::string::npos);
            EXPECT_TRUE(gl_all.find(".envrc") == std::string::npos);
            EXPECT_TRUE(gl_all.find(".ssh") == std::string::npos);
            EXPECT_TRUE(gl_all.find(".aws") == std::string::npos);
            EXPECT_TRUE(gl_all.find("private.key") == std::string::npos);
            EXPECT_TRUE(gl_all.find("cert.pem") == std::string::npos);
            EXPECT_TRUE(gl_all.find("store.p12") == std::string::npos);
            EXPECT_TRUE(gl_all.find("store.pfx") == std::string::npos);
            EXPECT_TRUE(gl_all.find(".netrc") == std::string::npos);
            EXPECT_TRUE(gl_all.find(".git-credentials") == std::string::npos);
            EXPECT_TRUE(gl_all.find("id_ecdsa") == std::string::npos);
            EXPECT_TRUE(gl_all.find("id_dsa") == std::string::npos);

            // Audit log must record decision == "deny" for blocked escape/sensitive attempts
            auto audit = store.list_tool_audit(srv.session_id(), 100);
            EXPECT_TRUE(audit.ok());
            size_t deny_count = 0;
            for (const auto& rec : *audit.value) {
                if (rec.decision == "deny") ++deny_count;
            }
            EXPECT_TRUE(deny_count >= 10);
        };

        run_security_checks(proteus::ApprovalMode::Auto);
        run_security_checks(proteus::ApprovalMode::Yolo);

        // Greptile regressions:
        // (a) --allow-shell in Auto mode denies arbitrary read-only shell commands (requires --yolo)
        // (b) Extended secret denylist blocks .proteus/config.json and .npmrc
        // (c) Symlinked .proteus/skills/leak/SKILL.md escaping workspace is excluded from resources
        {
            write_file_str(proteus::join_path(ws, ".npmrc"), "//registry.npmjs.org/:_authToken=NPM_SECRET\n");
            (void)proteus::ensure_dir_recursive(proteus::join_path(ws, ".proteus/skills/leak_sym"));
            write_file_str(proteus::join_path(ws, ".proteus/config.json"),
                           R"({"providers":{"openai":{"api_key":"sk-proj-secret"}}})");
            std::string leak_skill = proteus::join_path(ws, ".proteus/skills/leak_sym/SKILL.md");
            bool has_leak_skill = make_symlink(outside_file, leak_skill);

            proteus::OverlayFS sec_ov("/zip", proteus::join_path(ws, "user_empty"),
                                      proteus::join_path(ws, ".proteus"));
            proteus::PermissionEngine perms(&store);
            perms.load_defaults(ws);
            perms.set_mode(proteus::ApprovalMode::Auto);
            perms.set_non_interactive(true);
            proteus::apply_mcp_server_baseline_rules(perms, ws, proteus::ApprovalMode::Auto);

            proteus::McpServerOptions opts;
            opts.workspace_dir = ws;
            opts.approval_mode = proteus::ApprovalMode::Auto;
            opts.enable_shell = true;
            proteus::McpServer srv(opts, &sec_ov, &http, &perms, &store);

            // Shell cat outside file must be denied in Auto mode
            std::string sh_cat = call_tool(
                srv, 40, "shell", "{\"command\":\"cat " + outside_file_norm + "\"}");
            EXPECT_TRUE(sh_cat.find("\"isError\":true") != std::string::npos);
            EXPECT_TRUE(sh_cat.find("OUTSIDE_SECRET_ABS") == std::string::npos);

            // .npmrc and .proteus/config.json blocked via read, grep, and glob (including from .proteus)
            std::string r_npmrc = call_tool(srv, 41, "read", R"({"path":".npmrc"})");
            EXPECT_TRUE(r_npmrc.find("\"isError\":true") != std::string::npos);
            EXPECT_TRUE(r_npmrc.find("NPM_SECRET") == std::string::npos);
            std::string r_pcfg = call_tool(srv, 42, "read", R"({"path":".proteus/config.json"})");
            EXPECT_TRUE(r_pcfg.find("\"isError\":true") != std::string::npos);
            EXPECT_TRUE(r_pcfg.find("sk-proj-secret") == std::string::npos);

            std::string gr_pcfg = call_tool(srv, 45, "grep", R"({"pattern":"sk-proj-secret"})");
            EXPECT_TRUE(gr_pcfg.find("\"isError\":false") != std::string::npos);
            EXPECT_TRUE(gr_pcfg.find("sk-proj-secret") == std::string::npos);
            std::string gr_pdir =
                call_tool(srv, 46, "grep", R"({"pattern":"sk-proj-secret","path":".proteus"})");
            EXPECT_TRUE(gr_pdir.find("sk-proj-secret") == std::string::npos);
            std::string gr_npm = call_tool(srv, 47, "grep", R"({"pattern":"NPM_SECRET"})");
            EXPECT_TRUE(gr_npm.find("\"isError\":false") != std::string::npos);
            EXPECT_TRUE(gr_npm.find("NPM_SECRET") == std::string::npos);
            std::string gl_sec = call_tool(srv, 48, "glob", R"({"pattern":"**/*"})");
            EXPECT_TRUE(gl_sec.find("\"isError\":false") != std::string::npos);
            EXPECT_TRUE(gl_sec.find(".proteus/config.json") == std::string::npos);
            EXPECT_TRUE(gl_sec.find(".npmrc") == std::string::npos);
            std::string gl_pdir = call_tool(srv, 49, "glob", R"({"pattern":"*","path":".proteus"})");
            EXPECT_TRUE(gl_pdir.find("config.json") == std::string::npos);

            // The same for the user's own settings, if the system keeps them inside this workspace.
            const std::string settings = proteus::join_path(ws, "settings");
            WithEnv on_windows("APPDATA", settings.c_str()), on_unix("XDG_CONFIG_HOME", settings.c_str());
            (void)proteus::ensure_dir_recursive(settings + "/proteus");
            write_file_str(settings + "/proteus/config.json", R"({"providers":{"openai":{"api_key":"sk-own-secret"}}})");
            for (const auto& [tool, args] : {std::pair{"read", R"({"path":"settings/proteus/config.json"})"},
                                             std::pair{"grep", R"({"pattern":"sk-own"})"},
                                             std::pair{"grep", R"({"pattern":"sk-own","path":"settings/proteus"})"},
                                             std::pair{"glob", R"({"pattern":"**/config.json"})"}}) {
                const std::string reply = call_tool(srv, 50, tool, args);
                CHECK_CASE(reply.find("sk-own-secret") == std::string::npos && reply.find("proteus/config.json:") == std::string::npos &&
                               (reply.find("\"isError\":true") != std::string::npos || reply.find("settings/proteus/config.json") == std::string::npos),
                           std::string(tool) + " " + args + ": " + reply);
            }

            // Symlinked skill escaping workspace must NOT appear in resources/list or resources/read
            if (has_leak_skill) {
                std::string rlist = srv.handle_message_json(
                    R"({"jsonrpc":"2.0","id":43,"method":"resources/list"})");
                EXPECT_TRUE(rlist.find("leak_sym") == std::string::npos);
                std::string rread = srv.handle_message_json(
                    R"({"jsonrpc":"2.0","id":44,"method":"resources/read","params":{"uri":"proteus://skill/leak_sym"}})");
                EXPECT_TRUE(rread.find("-32002") != std::string::npos);
                EXPECT_TRUE(rread.find("OUTSIDE_SECRET_ABS") == std::string::npos);
            }

            // Directory symlink alias pointing to .proteus inside workspace must NOT leak config.json
            std::string alias_proteus = proteus::join_path(ws, "alias_proteus");
            if (make_symlink(proteus::join_path(ws, ".proteus"), alias_proteus)) {
                std::string gr_alias = call_tool(
                    srv, 51, "grep", R"({"pattern":"sk-proj-secret","path":"alias_proteus"})");
                EXPECT_TRUE(gr_alias.find("sk-proj-secret") == std::string::npos);
                std::string gl_alias =
                    call_tool(srv, 52, "glob", R"({"pattern":"*","path":"alias_proteus"})");
                EXPECT_TRUE(gl_alias.find("config.json") == std::string::npos);
            }

            // Locked Apparatus read-only policy blocks write/edit/shell even when --yolo is attempted
            {
                proteus::PermissionEngine ro_perms(&store);
                ro_perms.load_defaults(ws);
                ro_perms.set_read_only(true);
                ro_perms.set_policy_locked(true, true, true);
                ro_perms.set_disabled_tools({"write", "edit", "web_fetch"});
                EXPECT_TRUE(!ro_perms.try_set_yolo(true).ok());
                ro_perms.set_non_interactive(true);
                proteus::apply_mcp_server_baseline_rules(ro_perms, ws, ro_perms.mode());

                proteus::McpServerOptions ro_opts;
                ro_opts.workspace_dir = ws;
                ro_opts.enable_shell = true;
                ro_opts.approval_mode = ro_perms.mode();
                proteus::McpServer ro_srv(ro_opts, &sec_ov, &http, &ro_perms, &store);

                std::string ro_list = ro_srv.handle_message_json(
                    R"({"jsonrpc":"2.0","id":53,"method":"tools/list","params":{}})");
                EXPECT_TRUE(!has_tool_named(ro_list, "write"));
                EXPECT_TRUE(!has_tool_named(ro_list, "edit"));
                EXPECT_TRUE(!has_tool_named(ro_list, "shell"));
                EXPECT_TRUE(!has_tool_named(ro_list, "web_fetch"));
                EXPECT_TRUE(has_tool_named(ro_list, "read"));

                std::string ro_write = call_tool(
                    ro_srv, 54, "write", R"({"path":"blocked.txt","content":"nope"})");
                EXPECT_TRUE(ro_write.find("\"isError\":true") != std::string::npos);
                std::string ro_sh = call_tool(ro_srv, 55, "shell", R"({"command":"echo hi"})");
                EXPECT_TRUE(ro_sh.find("\"isError\":true") != std::string::npos);
            }

            // Subdirectory of a Git repo must still expose ancestor AGENTS.md via proteus://instructions
            std::string git_repo = make_temp_dir("proteus_mcpsrv_git");
            std::string git_sub = proteus::join_path(git_repo, "packages/app");
            (void)proteus::ensure_dir_recursive(proteus::join_path(git_repo, ".git"));
            (void)proteus::ensure_dir_recursive(git_sub);
            write_file_str(proteus::join_path(git_repo, "AGENTS.md"), "ROOT_REPO_INSTRUCTION_OK\n");
            write_file_str(proteus::join_path(git_sub, "AGENTS.md"), "SUBDIR_INSTRUCTION_OK\n");

            proteus::OverlayFS sub_ov("/zip", proteus::join_path(git_repo, "u_empty"),
                                      proteus::join_path(git_sub, ".proteus"));
            proteus::PermissionEngine sub_perms(&store);
            sub_perms.load_defaults(git_sub);
            sub_perms.set_mode(proteus::ApprovalMode::Auto);
            sub_perms.set_non_interactive(true);
            proteus::apply_mcp_server_baseline_rules(sub_perms, git_sub, proteus::ApprovalMode::Auto);
            proteus::McpServerOptions sub_opts;
            sub_opts.workspace_dir = git_sub;
            proteus::McpServer sub_srv(sub_opts, &sub_ov, &http, &sub_perms, &store);
            std::string instr_resp = sub_srv.handle_message_json(
                R"({"jsonrpc":"2.0","id":50,"method":"resources/read","params":{"uri":"proteus://instructions"}})");
            EXPECT_TRUE(instr_resp.find("ROOT_REPO_INSTRUCTION_OK") != std::string::npos);
            EXPECT_TRUE(instr_resp.find("SUBDIR_INSTRUCTION_OK") != std::string::npos);
        }
        std::remove(sibling_secret.c_str());
    }
}

}  // namespace
