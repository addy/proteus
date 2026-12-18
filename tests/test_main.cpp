#include "core/agent_loop.hpp"
#include "core/result.hpp"
#include "hooks/hooks.hpp"
#include "js/code_mode.hpp"
#include "js/ts_stripper.hpp"
#include "llm/provider.hpp"
#include "mcp/mcp_client.hpp"
#include "mcp/oauth.hpp"
#include "net/http_client.hpp"
#include "overlay/overlay.hpp"
#include "pack/pack.hpp"
#include "security/permissions.hpp"
#include "store/store.hpp"
#include "tools/tools.hpp"

#include "yyjson.h"

#include <arpa/inet.h>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <netinet/in.h>
#include <string>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#endif

namespace {

int g_passed = 0;
int g_failed = 0;
std::string g_self_exe;

#define EXPECT_TRUE(cond)                                                              \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            std::fprintf(stderr, "  FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond);   \
            ++g_failed;                                                                \
            return;                                                                    \
        }                                                                              \
    } while (0)

#define EXPECT_EQ(a, b)                                                                \
    do {                                                                               \
        if ((a) != (b)) {                                                              \
            std::fprintf(stderr, "  FAIL [%s:%d]: %s != %s\n", __FILE__, __LINE__,     \
                         #a, #b);                                                      \
            ++g_failed;                                                                \
            return;                                                                    \
        }                                                                              \
    } while (0)

void run_test(const char* name, void (*fn)()) {
    int before = g_failed;
    fn();
    if (g_failed == before) {
        ++g_passed;
        std::fprintf(stdout, "  PASS %s\n", name);
    } else {
        std::fprintf(stderr, "  FAIL %s\n", name);
    }
}

std::string make_temp_dir(const char* prefix) {
    std::string tmp_base = "/tmp";
    if (const char* t = std::getenv("TMPDIR"); t && *t) {
        tmp_base = proteus::normalize_slashes(t);
    } else if (const char* t = std::getenv("TEMP"); t && *t) {
        tmp_base = proteus::normalize_slashes(t);
    }
    std::string tmpl = proteus::join_path(tmp_base, std::string(prefix) + "_XXXXXX");
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    char* dir = mkdtemp(buf.data());
    return dir ? std::string(dir) : "";
}

void write_file_str(const std::string& path, const std::string& content) {
    FILE* f = std::fopen(path.c_str(), "wb");
    if (f) {
        std::fwrite(content.data(), 1, content.size(), f);
        std::fclose(f);
    }
}

// --- Mock stdio MCP server mode (proteus-tests.com --mock-mcp-stdio) ---
// Exercises initialize, tools/list, tools/call, resources, prompts, AND server-initiated
// sampling/createMessage + elicitation/create over real stdio pipes!
int run_mock_mcp_stdio_server() {
    char line[16384];
    auto send_line = [](const std::string& s) {
        std::fwrite(s.data(), 1, s.size(), stdout);
        std::fputc('\n', stdout);
        std::fflush(stdout);
    };

    while (std::fgets(line, sizeof(line), stdin)) {
        std::string req = proteus::trim(line);
        if (req.empty()) continue;
        yyjson_doc* doc = yyjson_read(req.c_str(), req.size(), 0);
        if (!doc) continue;
        yyjson_val* root = yyjson_doc_get_root(doc);
        yyjson_val* m = yyjson_obj_get(root, "method");
        yyjson_val* idv = yyjson_obj_get(root, "id");
        if (!yyjson_is_str(m) || !idv) {
            yyjson_doc_free(doc);
            continue;
        }
        std::string method = yyjson_get_str(m);
        int64_t id = yyjson_is_sint(idv) ? yyjson_get_sint(idv)
                                         : static_cast<int64_t>(yyjson_get_uint(idv));
        yyjson_val* params = yyjson_obj_get(root, "params");

        if (method == "initialize") {
            send_line("{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) +
                      ",\"result\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":"
                      "{\"tools\":{},\"resources\":{},\"prompts\":{}},\"serverInfo\":"
                      "{\"name\":\"mock-pleroma\",\"version\":\"1.0\"}}}");
        } else if (method == "tools/list") {
            send_line("{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) +
                      ",\"result\":{\"tools\":["
                      "{\"name\":\"echo\",\"description\":\"Echo message\","
                      "\"inputSchema\":{\"type\":\"object\",\"properties\":{\"msg\":{\"type\":\"string\"}}}},"
                      "{\"name\":\"ask_both\",\"description\":\"Trigger sampling and elicitation\","
                      "\"inputSchema\":{\"type\":\"object\",\"properties\":{}}}"
                      "]}}");
        } else if (method == "tools/call") {
            yyjson_val* nv = params ? yyjson_obj_get(params, "name") : nullptr;
            std::string tname = yyjson_is_str(nv) ? yyjson_get_str(nv) : "";
            if (tname == "echo") {
                yyjson_val* av = params ? yyjson_obj_get(params, "arguments") : nullptr;
                yyjson_val* mv = av ? yyjson_obj_get(av, "msg") : nullptr;
                std::string msg = yyjson_is_str(mv) ? yyjson_get_str(mv) : "";
                send_line("{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) +
                          ",\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"echo:" + msg + "\"}]}}");
            } else if (tname == "ask_both") {
                // Server-initiated sampling/createMessage
                send_line("{\"jsonrpc\":\"2.0\",\"id\":9001,\"method\":\"sampling/createMessage\","
                          "\"params\":{\"messages\":[{\"role\":\"user\",\"content\":{\"type\":\"text\",\"text\":\"ping\"}}],\"maxTokens\":32}}");
                std::string samp_reply;
                if (std::fgets(line, sizeof(line), stdin)) samp_reply = proteus::trim(line);

                // Server-initiated elicitation/create
                send_line("{\"jsonrpc\":\"2.0\",\"id\":9002,\"method\":\"elicitation/create\","
                          "\"params\":{\"message\":\"Enter token?\",\"requestedSchema\":{\"type\":\"object\",\"properties\":{\"ok\":{\"type\":\"boolean\"}}}}}");
                std::string elic_reply;
                if (std::fgets(line, sizeof(line), stdin)) elic_reply = proteus::trim(line);

                bool got_samp = samp_reply.find("sampled-ok") != std::string::npos;
                bool got_elic = elic_reply.find("\"accept\"") != std::string::npos;
                send_line("{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) +
                          ",\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"" +
                          std::string(got_samp && got_elic ? "both-ok" : "failed") + "\"}]}}");
            }
        } else if (method == "resources/list") {
            send_line("{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) +
                      ",\"result\":{\"resources\":[{\"uri\":\"pleroma://status\",\"name\":\"Status\",\"mimeType\":\"text/plain\"}]}}");
        } else if (method == "resources/read") {
            send_line("{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) +
                      ",\"result\":{\"contents\":[{\"uri\":\"pleroma://status\",\"text\":\"healthy\"}]}}");
        } else if (method == "prompts/list") {
            send_line("{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) +
                      ",\"result\":{\"prompts\":[{\"name\":\"triage\",\"description\":\"Triage Pleroma\"}]}}");
        } else if (method == "prompts/get") {
            send_line("{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) +
                      ",\"result\":{\"messages\":[{\"role\":\"user\",\"content\":{\"type\":\"text\",\"text\":\"Run triage\"}}]}}");
        }
        yyjson_doc_free(doc);
    }
    return 0;
}

// --- 1. Milestone 1 Core Tests ---

void test_zip_vfs_assets() {
    auto plat = proteus::get_platform_info();
    EXPECT_TRUE(plat.has_zip_fs);

    auto overlay = proteus::OverlayFS("/zip", "", "");
    auto ca = overlay.load_ca_bundle();
    EXPECT_TRUE(ca.ok());
    EXPECT_TRUE(ca.value->content.find("BEGIN CERTIFICATE") != std::string::npos);

    auto sys = overlay.read_overlay_file("prompts/system.md");
    EXPECT_TRUE(sys.ok());
    EXPECT_EQ(sys.value->layer, proteus::Layer::Zip);

    auto skills = overlay.list_skills();
    bool found_hello = false;
    for (const auto& s : skills) {
        if (s.name == "hello-proteus") {
            found_hello = true;
            EXPECT_EQ(s.layer, proteus::Layer::Zip);
        }
    }
    EXPECT_TRUE(found_hello);
}

void test_overlay_precedence() {
    std::string base = make_temp_dir("proteus_ov");
    EXPECT_TRUE(!base.empty());
    std::string user_dir = base + "/user";
    std::string proj_dir = base + "/proj";
    proteus::ensure_dir_recursive(user_dir + "/skills/hello");
    proteus::ensure_dir_recursive(proj_dir + "/skills/hello");

    write_file_str(user_dir + "/skills/hello/SKILL.md",
                   "---\nname: hello-proteus\ndescription: User override\n---\nUser body\n");
    write_file_str(proj_dir + "/skills/hello/SKILL.md",
                   "---\nname: hello-proteus\ndescription: Project override\n---\nProject body\n");

    proteus::OverlayFS overlay("/zip", user_dir, proj_dir);
    auto skills = overlay.list_skills();
    bool found = false;
    for (const auto& s : skills) {
        if (s.name == "hello-proteus") {
            found = true;
            EXPECT_EQ(s.layer, proteus::Layer::Project);
            EXPECT_EQ(s.description, std::string("Project override"));
        }
    }
    EXPECT_TRUE(found);
}

void test_sse_and_provider_adapters() {
    std::string text, thinking, tool_name, tool_args;
    proteus::ProviderStreamDecoder dec(
        proteus::ProviderKind::Anthropic,
        [&](const proteus::StreamEvent& ev) {
            if (ev.kind == proteus::StreamEventKind::TextDelta) text += ev.text;
            if (ev.kind == proteus::StreamEventKind::ReasoningDelta) thinking += ev.text;
            if (ev.kind == proteus::StreamEventKind::ToolCallStart) tool_name = ev.tool_name;
            if (ev.kind == proteus::StreamEventKind::ToolCallArgDelta) tool_args += ev.text;
            return true;
        });

    const char* s =
        "event: content_block_delta\n"
        "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"ok\"}}\n\n"
        "event: content_block_delta\n"
        "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Hi!\"}}\n\n"
        "event: content_block_start\n"
        "data: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"read\"}}\n\n"
        "event: content_block_delta\n"
        "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\\\"x\\\"}\"}}\n\n"
        "event: content_block_stop\n"
        "data: {\"type\":\"content_block_stop\"}\n\n";

    EXPECT_TRUE(dec.feed(s));
    EXPECT_TRUE(dec.finish());
    EXPECT_EQ(thinking, std::string("ok"));
    EXPECT_EQ(text, std::string("Hi!"));
    EXPECT_EQ(tool_name, std::string("read"));
    EXPECT_EQ(tool_args, std::string("{\"path\":\"x\"}"));

    // Verify tool schemas serialize across all 4 providers
    proteus::CompletionRequest creq;
    creq.model = "test-model";
    creq.messages.push_back(proteus::Message{proteus::Role::User, "hi", {}, {}});
    creq.tools = proteus::builtin_tool_specs();
    for (auto pk : {proteus::ProviderKind::Anthropic, proteus::ProviderKind::OpenAIChat,
                    proteus::ProviderKind::OpenAIResponses, proteus::ProviderKind::Gemini}) {
        creq.provider = pk;
        auto req = proteus::build_provider_http_request(creq);
        EXPECT_TRUE(req.ok());
        EXPECT_TRUE(req.value->body.find("read") != std::string::npos);
    }
}

// --- 2. SQLite Store Tests ---

void test_sqlite_store() {
    std::string dir = make_temp_dir("proteus_db");
    EXPECT_TRUE(!dir.empty());
    proteus::Store store;
    EXPECT_TRUE(store.open(dir + "/state.db").ok());

    auto ses = store.create_session(dir, "anthropic", "claude-test", "Test title");
    EXPECT_TRUE(ses.ok());
    auto loaded = store.get_session(ses.value->id);
    EXPECT_TRUE(loaded.ok());
    EXPECT_EQ(loaded.value->title, std::string("Test title"));

    auto m1 = store.append_message(ses.value->id, "user", "{\"text\":\"hello\"}", 10, 0);
    EXPECT_TRUE(m1.ok());
    auto m2 = store.append_message(ses.value->id, "assistant", "{\"text\":\"world\"}", 0, 5, m1.value->id);
    EXPECT_TRUE(m2.ok());
    auto msgs = store.load_messages(ses.value->id);
    EXPECT_TRUE(msgs.ok());
    EXPECT_EQ(msgs.value->size(), static_cast<size_t>(2));
    EXPECT_EQ((*msgs.value)[1].parent_msg_id, m1.value->id);

    proteus::ToolAuditRecord aud;
    aud.session_id = ses.value->id;
    aud.tool_name = "mcp:pleroma:search";
    aud.args_json = "{\"q\":\"test\"}";
    aud.decision = "allow_session";
    aud.duration_ms = 42;
    aud.result_summary = "ok";
    EXPECT_TRUE(store.log_tool_audit(aud).ok());
    auto audits = store.list_tool_audit(ses.value->id);
    EXPECT_TRUE(audits.ok());
    EXPECT_EQ(audits.value->size(), static_cast<size_t>(1));

    EXPECT_TRUE(store.kv_set(ses.value->id, "cursor", "\"abc\"").ok());
    auto kv = store.kv_get(ses.value->id, "cursor");
    EXPECT_TRUE(kv.ok() && kv.value->has_value());
    EXPECT_EQ(**kv.value, std::string("\"abc\""));

    EXPECT_TRUE(store.save_oauth_token("pleroma", "{\"access_token\":\"tok123\"}", 9999999999).ok());
    auto tok = store.load_oauth_token("pleroma");
    EXPECT_TRUE(tok.ok() && tok.value->has_value());
    EXPECT_TRUE((*tok.value)->token_json.find("tok123") != std::string::npos);
}

// --- 3. Permission Engine Tests ---

void test_permission_engine() {
    proteus::Store store;
    EXPECT_TRUE(store.open(":memory:").ok());
    proteus::PermissionEngine perms(&store);
    perms.load_defaults("/ws");

    // Workspace read allowed by default
    EXPECT_EQ(perms.evaluate({"read", "/ws/src/main.cpp", "", ""}), proteus::PermissionEffect::Allow);
    // Sensitive .env requires Ask even inside workspace
    EXPECT_EQ(perms.evaluate({"read", "/ws/.env", "", ""}), proteus::PermissionEffect::Ask);
    // Destructive rm -rf /* is explicitly Denied even under --yolo
    perms.set_yolo(true);
    auto d1 = perms.check({"shell", "rm -rf /", "", ""});
    EXPECT_TRUE(!d1.allowed);
    // Non-denied Ask tool passes under --yolo
    auto d2 = perms.check({"mcp:pleroma:post", "pleroma/post", "", ""});
    EXPECT_TRUE(d2.allowed);
    EXPECT_EQ(d2.decision_label, std::string("yolo"));

    // Test interactive Always Allow persistence to SQLite
    perms.set_yolo(false);
    perms.set_ask_callback([](const proteus::PermissionRequest&) {
        return proteus::ApprovalResult{proteus::UserApproval::AllowAlways, ""};
    });
    auto d3 = perms.check({"mcp:pleroma:search", "pleroma/search", "", ""});
    EXPECT_TRUE(d3.allowed);
    EXPECT_EQ(d3.decision_label, std::string("allow_always"));

    // Fresh engine loading from SQLite automatically allows it without prompting
    proteus::PermissionEngine perms2(&store);
    perms2.load_defaults("/ws");
    EXPECT_TRUE(perms2.load_from_store().ok());
    EXPECT_EQ(perms2.evaluate({"mcp:pleroma:search", "pleroma/search", "", ""}),
              proteus::PermissionEffect::Allow);
}

// --- 4. Pure-C++ Tools & Shell Tests ---

void test_builtin_tools_and_shell() {
    std::string ws = make_temp_dir("proteus_tools");
    EXPECT_TRUE(!ws.empty());
    write_file_str(ws + "/.gitignore", "ignored.txt\n");
    write_file_str(ws + "/ignored.txt", "secret_ignored\n");

    proteus::PermissionEngine perms;
    perms.load_defaults(ws);
    perms.set_yolo(true);
    proteus::ShellTaskManager tasks;
    proteus::ToolRuntime rt{ws, nullptr, nullptr, &perms, nullptr, &tasks, "ses_test"};

    // write
    auto w = proteus::execute_builtin_tool(
        rt, "write", R"({"path":"sub/hello.txt","content":"alpha\nbeta\ngamma\n"})");
    EXPECT_TRUE(!w.is_error);

    // read
    auto r = proteus::execute_builtin_tool(
        rt, "read", R"({"path":"sub/hello.txt","offset":2,"limit":2})");
    EXPECT_TRUE(!r.is_error);
    EXPECT_TRUE(r.output.find("2: beta") != std::string::npos);

    // edit
    auto e = proteus::execute_builtin_tool(
        rt, "edit", R"({"path":"sub/hello.txt","target":"beta","replacement":"BETA_EDITED"})");
    EXPECT_TRUE(!e.is_error);
    EXPECT_TRUE(e.output.find("+BETA_EDITED") != std::string::npos);

    // glob (honors .gitignore)
    auto g = proteus::execute_builtin_tool(rt, "glob", R"({"pattern":"**/*.txt"})");
    EXPECT_TRUE(!g.is_error);
    EXPECT_TRUE(g.output.find("sub/hello.txt") != std::string::npos);
    EXPECT_TRUE(g.output.find("ignored.txt") == std::string::npos);

    // grep (literal & regex)
    auto gr = proteus::execute_builtin_tool(
        rt, "grep", R"({"pattern":"BETA_[A-Z]+","regex":true})");
    EXPECT_TRUE(!gr.is_error);
    EXPECT_TRUE(gr.output.find("sub/hello.txt:2: BETA_EDITED") != std::string::npos);

    // shell (foreground)
    auto sh = proteus::execute_builtin_tool(rt, "shell", R"({"command":"echo proteus_shell_ok"})");
    EXPECT_TRUE(!sh.is_error);
    EXPECT_TRUE(sh.output.find("proteus_shell_ok") != std::string::npos);

    // shell (background + status + output)
    auto bg = proteus::execute_builtin_tool(
        rt, "shell", R"({"command":"echo bg_hello","background":true})");
    EXPECT_TRUE(!bg.is_error);
    size_t pos = bg.output.find("bg_");
    EXPECT_TRUE(pos != std::string::npos);
    std::string tid = proteus::trim(bg.output.substr(pos));
    for (int i = 0; i < 40; ++i) {
        auto st = proteus::execute_builtin_tool(rt, "shell_status", "{\"task_id\":\"" + tid + "\"}");
        if (st.output.find("status: finished") != std::string::npos) break;
        usleep(50000);
    }
    auto out = proteus::execute_builtin_tool(rt, "shell_output", "{\"task_id\":\"" + tid + "\"}");
    EXPECT_TRUE(!out.is_error);
    EXPECT_TRUE(out.output.find("bg_hello") != std::string::npos);
}

// --- 5. Bidirectional stdio MCP Test (tools, resources, prompts, sampling, elicitation) ---

void test_mcp_stdio_bidirectional() {
    EXPECT_TRUE(!g_self_exe.empty());

    proteus::McpServerConfig cfg;
    cfg.name = "mock-pleroma";
    cfg.transport = proteus::McpTransportKind::Stdio;

#ifdef __COSMOPOLITAN__
    // On WSL2 without APE binfmt_misc, run our own test APE through ape-x86_64.elf if present.
    struct stat st {};
    if (IsLinux() && stat("/proc/sys/fs/binfmt_misc/WSLInterop", &st) == 0 &&
        stat("/proc/sys/fs/binfmt_misc/APE", &st) != 0 &&
        stat("third_party/cosmocc/bin/ape-x86_64.elf", &st) == 0) {
        cfg.command = "third_party/cosmocc/bin/ape-x86_64.elf";
        cfg.args = {g_self_exe, "--mock-mcp-stdio"};
    } else {
        cfg.command = g_self_exe;
        cfg.args = {"--mock-mcp-stdio"};
    }
#else
    cfg.command = g_self_exe;
    cfg.args = {"--mock-mcp-stdio"};
#endif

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
    EXPECT_EQ(*echo.value, std::string("echo:hello"));

    // Triggers BOTH server-initiated sampling/createMessage AND elicitation/create!
    auto both = client.call_tool("ask_both", "{}");
    EXPECT_TRUE(both.ok());
    EXPECT_EQ(*both.value, std::string("both-ok"));

    auto res_list = client.list_resources();
    EXPECT_TRUE(res_list.ok() && res_list.value->size() == 1);
    auto rread = client.read_resource("pleroma://status");
    EXPECT_TRUE(rread.ok() && *rread.value == "healthy");

    auto plist = client.list_prompts();
    EXPECT_TRUE(plist.ok() && plist.value->size() == 1);
    auto pget = client.get_prompt("triage");
    EXPECT_TRUE(pget.ok() && pget.value->find("Run triage") != std::string::npos);

    client.disconnect();
}

// --- 6. Streamable HTTP MCP + Full OAuth 2.1 DCR & PKCE S256 Integration Test ---

void test_mcp_streamable_http_and_oauth21_dcr() {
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

            int c = accept(srv, nullptr, nullptr);
            if (c < 0) continue;

            std::string raw;
            char buf[4096];
            size_t header_end = std::string::npos;
            size_t content_len = 0;
            while (true) {
                ssize_t n = recv(c, buf, sizeof(buf), 0);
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
            proteus::HttpRequest r1{"GET", auth_url, {}, "", 5000, false};
            auto resp1 = http.request(r1);
            if (resp1.ok() && resp1.value->meta.status_code == 200) {
                proteus::HttpRequest r2{"GET", proteus::trim(resp1.value->body), {}, "", 5000, false};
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

// --- 7. End-to-End Multi-Turn AgentLoop Test (LLM -> Tool -> SQLite -> Resume) ---

void test_agent_loop_multi_turn() {
    std::string ws = make_temp_dir("proteus_loop");
    EXPECT_TRUE(!ws.empty());
    write_file_str(ws + "/note.txt", "magic_secret_42\n");

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    EXPECT_TRUE(srv >= 0);
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    EXPECT_EQ(bind(srv, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)), 0);
    EXPECT_EQ(listen(srv, 4), 0);
    socklen_t alen = sizeof(addr);
    EXPECT_EQ(getsockname(srv, reinterpret_cast<struct sockaddr*>(&addr), &alen), 0);
    int port = ntohs(addr.sin_port);

    std::atomic<int> req_count{0};
    std::thread server_thread([&, srv]() {
        for (int turn = 0; turn < 2; ++turn) {
            int c = accept(srv, nullptr, nullptr);
            if (c < 0) break;
            std::string raw;
            char buf[4096];
            size_t header_end = std::string::npos;
            size_t clen = 0;
            while (true) {
                ssize_t n = recv(c, buf, sizeof(buf), 0);
                if (n <= 0) break;
                raw.append(buf, static_cast<size_t>(n));
                if (header_end == std::string::npos) {
                    header_end = raw.find("\r\n\r\n");
                    if (header_end != std::string::npos) {
                        std::string low = proteus::to_lower(raw.substr(0, header_end));
                        size_t p = low.find("content-length:");
                        if (p != std::string::npos) clen = static_cast<size_t>(std::strtoull(low.c_str() + p + 15, nullptr, 10));
                    }
                }
                if (header_end != std::string::npos && raw.size() >= header_end + 4 + clen) break;
            }
            ++req_count;

            std::string sse;
            if (turn == 0) {
                sse =
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\","
                    "\"type\":\"function\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\\\"note.txt\\\"}\"}}]}}]}\n\n"
                    "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n"
                    "data: [DONE]\n\n";
            } else {
                bool saw_content = raw.find("magic_secret_42") != std::string::npos;
                std::string ans = saw_content ? "Found magic_secret_42!" : "Missing tool output";
                sse = "data: {\"choices\":[{\"delta\":{\"content\":\"" + ans +
                      "\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":20,\"completion_tokens\":5}}\n\n"
                      "data: [DONE]\n\n";
            }
            std::string resp = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: " +
                               std::to_string(sse.size()) + "\r\nConnection: close\r\n\r\n" + sse;
            (void)send(c, resp.data(), resp.size(), 0);
            close(c);
        }
        close(srv);
    });

    proteus::Store store;
    EXPECT_TRUE(store.open(ws + "/state.db").ok());
    proteus::HttpClient http;
    proteus::PermissionEngine perms(&store);
    perms.load_defaults(ws);
    proteus::ShellTaskManager tasks;

    proteus::AgentConfig acfg;
    acfg.provider = proteus::ProviderKind::OpenAIChat;
    acfg.base_url = "http://127.0.0.1:" + std::to_string(port);
    acfg.model = "mock-gpt";
    acfg.workspace_dir = ws;

    proteus::AgentLoop agent(acfg, &http, nullptr, &store, &perms, &tasks, nullptr);
    EXPECT_TRUE(agent.init_session().ok());
    auto res = agent.run_turn("Read note.txt", {});
    server_thread.join();

    EXPECT_TRUE(res.ok());
    EXPECT_EQ(req_count.load(), 2);
    EXPECT_EQ(res.value->tool_calls_executed, 1);
    EXPECT_EQ(res.value->final_text, std::string("Found magic_secret_42!"));

    // Resume session in a new AgentLoop and verify persisted history + audit log!
    proteus::AgentLoop resumed(acfg, &http, nullptr, &store, &perms, &tasks, nullptr);
    EXPECT_TRUE(resumed.init_session(agent.session_id()).ok());
    EXPECT_EQ(resumed.messages().size(), static_cast<size_t>(4));  // user, assistant(tool), tool, assistant(final)
    auto audits = store.list_tool_audit(agent.session_id());
    EXPECT_TRUE(audits.ok() && audits.value->size() == 1);
    EXPECT_EQ((*audits.value)[0].tool_name, std::string("read"));
}

// --- 8. Milestone 3: TypeScript Type-Stripper Tests ---

void test_ts_type_stripper() {
    const std::string ts =
        "interface Post {\n"
        "  id: string;\n"
        "  title: string;\n"
        "}\n"
        "type ResultList = Post[] | null;\n"
        "const count: number = 3;\n"
        "const fn = async (items: Post[], limit?: number): Promise<string> => {\n"
        "  const label = (items[0].title as string) + ':' + count;\n"
        "  return label;\n"
        "};\n";

    std::string js = proteus::strip_typescript_types(ts);
    // Exact line count preserved!
    size_t ts_lines = 0, js_lines = 0;
    for (char c : ts) if (c == '\n') ++ts_lines;
    for (char c : js) if (c == '\n') ++js_lines;
    EXPECT_EQ(ts_lines, js_lines);
    EXPECT_TRUE(js.find("interface Post") == std::string::npos);
    EXPECT_TRUE(js.find("ResultList") == std::string::npos);
    EXPECT_TRUE(js.find("const count") != std::string::npos);

    // Run stripped TS inside QuickJS-NG to verify valid ES2023 execution!
    proteus::CodeModeEngine cm(nullptr, nullptr, nullptr);
    auto res = cm.execute(ts + "return await fn([{ id: '1', title: 'proteus' }]);", "s", "c");
    EXPECT_TRUE(!res.is_error);
    EXPECT_EQ(res.output, std::string("proteus:3"));
}

// --- 9. Milestone 3: Code Mode Sandbox, MCP Proxy, KV State, Timeout & Hook Governance ---

void test_code_mode_sandbox_and_governance() {
    std::string ws = make_temp_dir("proteus_cm");
    EXPECT_TRUE(!ws.empty());
    write_file_str(ws + "/hello.txt", "world_from_file\n");

    proteus::Store store;
    EXPECT_TRUE(store.open(ws + "/state.db").ok());
    proteus::HttpClient http;
    proteus::PermissionEngine perms(&store);
    perms.load_defaults(ws);
    perms.set_yolo(true);

    // Connect our mock stdio MCP server
    proteus::McpManager mcp(&http, &store, &perms);
    proteus::McpServerConfig mcfg;
    mcfg.name = "pleroma";
    mcfg.transport = proteus::McpTransportKind::Stdio;
    mcfg.expose = "codemode";
#ifdef __COSMOPOLITAN__
    struct stat st {};
    if (IsLinux() && stat("/proc/sys/fs/binfmt_misc/WSLInterop", &st) == 0 &&
        stat("/proc/sys/fs/binfmt_misc/APE", &st) != 0 &&
        stat("third_party/cosmocc/bin/ape-x86_64.elf", &st) == 0) {
        mcfg.command = "third_party/cosmocc/bin/ape-x86_64.elf";
        mcfg.args = {g_self_exe, "--mock-mcp-stdio"};
    } else {
        mcfg.command = g_self_exe;
        mcfg.args = {"--mock-mcp-stdio"};
    }
#else
    mcfg.command = g_self_exe;
    mcfg.args = {"--mock-mcp-stdio"};
#endif
    mcp.add_server_config(mcfg);
    EXPECT_TRUE(mcp.connect_server("pleroma").ok());

    // Register a JS PreToolUse hook that blocks mcp:pleroma:ask_both but allows mcp:pleroma:echo!
    proteus::HookEngine hooks(&mcp);
    EXPECT_TRUE(hooks.load_js_plugin_source(
        "pleroma-guard",
        R"TS(
        export default function (agent: any) {
          agent.on("PreToolUse", (ctx: any) => {
            if (ctx.tool === "mcp:pleroma:ask_both") {
              return { decision: "deny", reason: "ask_both blocked by pleroma-guard" };
            }
          });
        }
        )TS").ok());

    proteus::ShellTaskManager tasks;
    proteus::AgentConfig acfg;
    acfg.workspace_dir = ws;
    acfg.model = "mock";
    proteus::AgentLoop agent(acfg, &http, nullptr, &store, &perms, &tasks, &mcp, &hooks);
    EXPECT_TRUE(agent.init_session().ok());

    // 1. tool_search discovers TypeScript signatures for Code Mode
    auto ts_decls = agent.dispatch_tool_governed("tool_search", R"({"server":"pleroma"})");
    EXPECT_TRUE(!ts_decls.is_error);
    EXPECT_TRUE(ts_decls.output.find("mcp.pleroma.echo") != std::string::npos);

    // 2. code_exec runs TypeScript calling tools.read + mcp.pleroma.echo + session.state + verifying no OS globals
    std::string script =
        "const noOs: boolean = (typeof os === 'undefined' && typeof std === 'undefined');\n"
        "const txt: string = await tools.read({ path: 'hello.txt' });\n"
        "const echoed: string = await mcp.pleroma.echo({ msg: 'codemode' });\n"
        "session.state.set('last_echo', echoed);\n"
        "const fromKv = session.state.get('last_echo');\n"
        "return { noOs, hasFile: txt.includes('world_from_file'), echoed, fromKv };\n";
    yyjson_mut_doc* d = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* r = yyjson_mut_obj(d);
    yyjson_mut_doc_set_root(d, r);
    yyjson_mut_obj_add_str(d, r, "code", script.c_str());
    size_t jlen = 0;
    char* jraw = yyjson_mut_write(d, 0, &jlen);
    std::string exec_args(jraw, jlen);
    std::free(jraw);
    yyjson_mut_doc_free(d);

    auto ce = agent.dispatch_tool_governed("code_exec", exec_args);
    EXPECT_TRUE(!ce.is_error);
    EXPECT_TRUE(ce.output.find("\"noOs\":true") != std::string::npos);
    EXPECT_TRUE(ce.output.find("\"hasFile\":true") != std::string::npos);
    EXPECT_TRUE(ce.output.find("\"fromKv\":\"echo:codemode\"") != std::string::npos);

    // Verify nested tool calls linked via parent_call_id in SQLite tool_audit!
    auto audits = store.list_tool_audit(agent.session_id(), 50);
    EXPECT_TRUE(audits.ok());
    bool saw_nested_mcp = false;
    for (const auto& a : *audits.value) {
        if (a.tool_name == "mcp:pleroma:echo" && !a.parent_call_id.empty()) saw_nested_mcp = true;
    }
    EXPECT_TRUE(saw_nested_mcp);

    // 3. Verify PreToolUse hook STILL governs blocked MCP calls made inside Code Mode!
    auto blocked = agent.dispatch_tool_governed(
        "code_exec", R"({"code":"await mcp.pleroma.ask_both({});"})");
    EXPECT_TRUE(blocked.is_error);
    EXPECT_TRUE(blocked.output.find("pleroma-guard") != std::string::npos);

    // 4. Verify infinite loop timeout aborts sandbox cleanly!
    auto timed_out = agent.dispatch_tool_governed(
        "code_exec", R"({"code":"while (true) {}","timeout_ms":250})");
    EXPECT_TRUE(timed_out.is_error);
    EXPECT_TRUE(timed_out.output.find("timed out") != std::string::npos);
}

// --- 10. Milestone 3: Dual Hook Engine (JS Plugins + External Shell JSON Hooks) ---

void test_dual_hook_engine() {
    proteus::HookEngine hooks;
    EXPECT_TRUE(hooks.load_js_plugin_source(
        "demo-plugin",
        R"TS(
        export default function (agent: any) {
          agent.setStatusSlot("mode", "proteus-m3");
          agent.registerTool({
            name: "greet_plugin",
            description: "Custom JS plugin tool",
            inputSchema: { type: "object", properties: { who: { type: "string" } } },
            execute: async (args: { who?: string }) => "hello " + (args.who ?? "world"),
          });
          agent.registerCommand("ping", "Ping command", (ui: any, arg: string) => {
            ui.notify("pong:" + arg);
          });
          agent.on("PostToolUse", (ctx: any) => {
            if (ctx.tool === "greet_plugin") {
              return { updatedOutput: String(ctx.output) + " [post-hooked]" };
            }
          });
        }
        )TS").ok());

    auto slots = hooks.status_slots();
    EXPECT_EQ(slots["mode"], std::string("proteus-m3"));
    EXPECT_TRUE(hooks.has_plugin_tool("greet_plugin"));
    auto tres = hooks.execute_plugin_tool("greet_plugin", R"({"who":"mac"})");
    EXPECT_TRUE(!tres.is_error && tres.output == "hello mac");

    auto cres = hooks.invoke_plugin_command("ping", "42");
    EXPECT_TRUE(cres.ok() && *cres.value == "pong:42");

    // PostToolUse mutation
    auto post = hooks.fire(proteus::HookEvent::PostToolUse,
                           R"({"tool":"greet_plugin","output":"hello mac"})", "greet_plugin");
    EXPECT_TRUE(post.updated_output.has_value());
    EXPECT_EQ(*post.updated_output, std::string("hello mac [post-hooked]"));

    // External shell hook: fail-closed on non-zero exit
    proteus::ShellHookSpec sh_fail;
    sh_fail.event = proteus::HookEvent::PreToolUse;
    sh_fail.matcher = "shell|danger_*";
    sh_fail.command = "exit 1";
    sh_fail.fail_closed = true;
    hooks.add_shell_hook(sh_fail);

    auto denied = hooks.fire(proteus::HookEvent::PreToolUse, R"({"tool":"danger_op"})", "danger_op");
    EXPECT_EQ(denied.action, proteus::HookAction::Deny);

    // Non-matching tool is unaffected
    auto ok = hooks.fire(proteus::HookEvent::PreToolUse, R"({"tool":"read"})", "read");
    EXPECT_TRUE(ok.action != proteus::HookAction::Deny);
}

// --- 11. Milestone 3: /compact with PreCompact Hook & In-Process Subagent ---

void test_compact_and_inprocess_subagent() {
    std::string ws = make_temp_dir("proteus_sub");
    EXPECT_TRUE(!ws.empty());

    // Mock OpenAI SSE server answering child subagent turn
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    EXPECT_TRUE(srv >= 0);
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    EXPECT_EQ(bind(srv, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)), 0);
    EXPECT_EQ(listen(srv, 4), 0);
    socklen_t alen = sizeof(addr);
    EXPECT_EQ(getsockname(srv, reinterpret_cast<struct sockaddr*>(&addr), &alen), 0);
    int port = ntohs(addr.sin_port);

    std::thread server_thread([srv]() {
        int c = accept(srv, nullptr, nullptr);
        if (c >= 0) {
            char buf[4096];
            (void)recv(c, buf, sizeof(buf), 0);
            std::string sse =
                "data: {\"choices\":[{\"delta\":{\"content\":\"subagent_report_ok\"},\"finish_reason\":\"stop\"}]}\n\n"
                "data: [DONE]\n\n";
            std::string resp = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: " +
                               std::to_string(sse.size()) + "\r\nConnection: close\r\n\r\n" + sse;
            (void)send(c, resp.data(), resp.size(), 0);
            close(c);
        }
        close(srv);
    });

    proteus::Store store;
    EXPECT_TRUE(store.open(ws + "/state.db").ok());
    proteus::HttpClient http;
    proteus::PermissionEngine perms(&store);
    perms.load_defaults(ws);
    perms.set_yolo(true);
    proteus::HookEngine hooks;
    EXPECT_TRUE(hooks.load_js_plugin_source(
        "compact-pin",
        R"JS(
        export default function(agent) {
          agent.on("PreCompact", () => ({ extraContext: "INVARIANT: keep Pleroma port 4000" }));
        }
        )JS").ok());

    proteus::ShellTaskManager tasks;
    proteus::AgentConfig acfg;
    acfg.provider = proteus::ProviderKind::OpenAIChat;
    acfg.base_url = "http://127.0.0.1:" + std::to_string(port);
    acfg.model = "mock";
    acfg.workspace_dir = ws;

    proteus::AgentLoop agent(acfg, &http, nullptr, &store, &perms, &tasks, nullptr, &hooks);
    EXPECT_TRUE(agent.init_session().ok());

    // Invoke in-process subagent tool
    auto sres = agent.dispatch_tool_governed(
        "subagent", R"({"prompt":"Check status","role":"researcher"})");
    server_thread.join();
    EXPECT_TRUE(!sres.is_error);
    EXPECT_EQ(sres.output, std::string("subagent_report_ok"));

    // Verify child session recorded in SQLite with parent_session_id == agent.session_id()
    auto all_ses = store.list_sessions(10);
    EXPECT_TRUE(all_ses.ok());
    bool found_child = false;
    for (const auto& s : *all_ses.value) {
        if (s.parent_session_id == agent.session_id()) found_child = true;
    }
    EXPECT_TRUE(found_child);

    // Seed messages and verify offline /compact fires PreCompact hook and preserves invariants!
    for (int i = 0; i < 4; ++i) {
        (void)store.append_message(agent.session_id(), "user", "{\"text\":\"msg\"}");
    }
    proteus::AgentLoop reloaded(acfg, &http, nullptr, &store, &perms, &tasks, nullptr, &hooks);
    EXPECT_TRUE(reloaded.init_session(agent.session_id()).ok());
    auto cres = reloaded.compact("", false);
    EXPECT_TRUE(cres.ok());
    EXPECT_EQ(cres.value->messages_before, static_cast<size_t>(4));
    EXPECT_EQ(cres.value->messages_after, static_cast<size_t>(3));  // 1 summary + 2 tail
    EXPECT_TRUE(cres.value->summary_text.find("INVARIANT: keep Pleroma port 4000") != std::string::npos);
}

// --- 12. Milestone 3: Self-Packing APE (`pack`) + Executing the Repacked Binary! ---

void test_pack_subcommand_roundtrip() {
    std::string dir = make_temp_dir("proteus_pack");
    EXPECT_TRUE(!dir.empty());

    // Create custom skill + custom TS hook to bundle into a standalone APE!
    proteus::ensure_dir_recursive(dir + "/pleroma-skill");
    write_file_str(dir + "/pleroma-skill/SKILL.md",
                   "---\nname: pleroma-ops\ndescription: Packed Pleroma ops skill\n---\nPacked body\n");
    write_file_str(dir + "/pleroma-guard.ts",
                   "export default function(agent: any) { agent.setStatusSlot('pleroma', 'packed-ok'); }\n");

    // Locate proteus.com alongside proteus-tests.com (works from any CWD).
    std::string self_dir;
    if (size_t sl = g_self_exe.find_last_of('/'); sl != std::string::npos) {
        self_dir = g_self_exe.substr(0, sl);
    }
    std::string src_ape = self_dir.empty() ? "build/proteus.com" : (self_dir + "/proteus.com");
    struct stat st {};
    if (stat(src_ape.c_str(), &st) != 0) {
        src_ape = self_dir.empty() ? "build/proteus-dev.com" : (self_dir + "/proteus-dev.com");
    }
    EXPECT_EQ(stat(src_ape.c_str(), &st), 0);

    proteus::PackOptions popts;
    popts.source_ape_path = src_ape;
    popts.output_path = dir + "/proteus-pleroma.com";
    popts.add_skills.push_back(dir + "/pleroma-skill");
    popts.add_hooks.push_back(dir + "/pleroma-guard.ts");

    auto pres = proteus::pack_ape_binary(popts);
    EXPECT_TRUE(pres.ok());
    EXPECT_TRUE(pres.value->added_entries >= 2);
    EXPECT_TRUE(pres.value->preserved_entries > 0);

    // Execute the newly repacked standalone APE binary and verify /zip/ skills, cacert.pem, and TS hook!
    proteus::PermissionEngine perms;
    perms.set_yolo(true);
    proteus::ShellTaskManager tasks;
    proteus::ToolRuntime rt{dir, nullptr, nullptr, &perms, nullptr, &tasks, "ses_pack"};

    std::string run_cmd;
#ifdef __COSMOPOLITAN__
    if (IsWindows()) {
        std::string win_out = popts.output_path;
        // Convert Cosmo /C/... path to native Windows C:/... for PowerShell.
        if (win_out.size() >= 3 && win_out[0] == '/' &&
            std::isalpha(static_cast<unsigned char>(win_out[1])) && win_out[2] == '/') {
            win_out = std::string(1, win_out[1]) + ":" + win_out.substr(2);
        }
        run_cmd = "& '" + win_out + "' --info";
    } else if (IsLinux() && stat("/proc/sys/fs/binfmt_misc/WSLInterop", &st) == 0 &&
               stat("/proc/sys/fs/binfmt_misc/APE", &st) != 0 &&
               stat("third_party/cosmocc/bin/ape-x86_64.elf", &st) == 0) {
        char cwd[4096]{};
        (void)getcwd(cwd, sizeof(cwd));
        run_cmd = std::string(cwd) + "/third_party/cosmocc/bin/ape-x86_64.elf '" +
                  popts.output_path + "' --info";
    } else {
        run_cmd = "'" + popts.output_path + "' --info";
    }
#else
    run_cmd = "'" + popts.output_path + "' --info";
#endif

    yyjson_mut_doc* d = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* r = yyjson_mut_obj(d);
    yyjson_mut_doc_set_root(d, r);
    yyjson_mut_obj_add_str(d, r, "command", run_cmd.c_str());
    size_t len = 0;
    char* raw = yyjson_mut_write(d, 0, &len);
    std::string sh_args(raw, len);
    std::free(raw);
    yyjson_mut_doc_free(d);

    auto exec_res = proteus::execute_builtin_tool(rt, "shell", sh_args);
    EXPECT_TRUE(!exec_res.is_error);
    EXPECT_TRUE(exec_res.output.find("pleroma-ops") != std::string::npos);
    EXPECT_TRUE(exec_res.output.find("pleroma: packed-ok") != std::string::npos);
    EXPECT_TRUE(exec_res.output.find("/zip/certs/cacert.pem") != std::string::npos);
}

}  // namespace

int main(int argc, char** argv) {
    if (argc >= 2 && std::strcmp(argv[1], "--mock-mcp-stdio") == 0) {
        return run_mock_mcp_stdio_server();
    }

    auto plat = proteus::get_platform_info();
    g_self_exe = !plat.exe_path.empty() ? plat.exe_path : (argc > 0 ? argv[0] : "");

    std::fprintf(stdout, "Running Proteus Milestone 3 tests on %s/%s...\n",
                 plat.os_name.c_str(), plat.arch_name.c_str());

    run_test("zip_vfs_assets", test_zip_vfs_assets);
    run_test("overlay_precedence", test_overlay_precedence);
    run_test("sse_and_provider_adapters", test_sse_and_provider_adapters);
    run_test("sqlite_store", test_sqlite_store);
    run_test("permission_engine", test_permission_engine);
    run_test("builtin_tools_and_shell", test_builtin_tools_and_shell);
    run_test("mcp_stdio_bidirectional", test_mcp_stdio_bidirectional);
    run_test("mcp_streamable_http_and_oauth21_dcr", test_mcp_streamable_http_and_oauth21_dcr);
    run_test("agent_loop_multi_turn", test_agent_loop_multi_turn);
    run_test("ts_type_stripper", test_ts_type_stripper);
    run_test("code_mode_sandbox_and_governance", test_code_mode_sandbox_and_governance);
    run_test("dual_hook_engine", test_dual_hook_engine);
    run_test("compact_and_inprocess_subagent", test_compact_and_inprocess_subagent);
    run_test("pack_subcommand_roundtrip", test_pack_subcommand_roundtrip);

    std::fprintf(stdout, "\nSummary: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
