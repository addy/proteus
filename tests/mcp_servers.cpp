// MCP servers that end, forget us, take their time or send a lot, and how Proteus gets along with them.
#include "support.hpp"
#include "mock_model.hpp"

#include "core/json_compact.hpp"
#include "core/result.hpp"
#include "mcp/mcp_client.hpp"
#include "net/http_client.hpp"

#include "yyjson.h"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <poll.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

bool has(const std::string& text, std::string_view part) { return text.find(part) != std::string::npos; }

// Waits up to 10 seconds.
bool wait_until(const std::function<bool()>& what) {
    for (int i = 0; i < 1000 && !what(); ++i) usleep(10000);
    return what();
}

// --- JSON-RPC, seen from a server ---

struct RpcMessage {
    std::string method, id;  // the id as JSON, empty in a notification
    std::string tool, text;  // of tools/call: its name, and the "text" of its arguments
};

RpcMessage read_rpc(const std::string& json) {
    RpcMessage m;
    yyjson_doc* doc = yyjson_read(json.data(), json.size(), 0);
    if (!doc) return m;
    yyjson_val* root = yyjson_doc_get_root(doc);
    m.method = proteus::json_str(root, "method");
    if (yyjson_val* id = yyjson_obj_get(root, "id")) {
        char* raw = yyjson_val_write(id, 0, nullptr);
        m.id = raw ? raw : "";
        std::free(raw);
    }
    yyjson_val* params = yyjson_obj_get(root, "params");
    m.tool = proteus::json_str(params, "name");
    m.text = proteus::json_str(yyjson_obj_get(params, "arguments"), "text");
    yyjson_doc_free(doc);
    return m;
}

std::string rpc_result(const std::string& id, const std::string& result) {
    return R"({"jsonrpc":"2.0","id":)" + id + R"(,"result":)" + result + "}";
}

std::string text_result(const std::string& text) {
    return R"({"content":[{"type":"text","text":)" + json_quote(text) + "}]}";
}

const char* const kHello =
    R"({"protocolVersion":"2025-06-18","capabilities":{"tools":{},"resources":{}},"serverInfo":{"name":"notes","version":"1"}})";
const char* const kTools = R"({"tools":[{"name":"echo","description":"Says it again","inputSchema":{"type":"object"}}]})";

// --- A server over stdio ---

// It writes down what happens to it, one line each: "start", and the name of every tool that it is asked to
// run. Its tools: "echo" says its text again. "leave" answers and ends. "crash" ends without an answer.
// With "one start", it doesn't start again.
TEST_PROGRAM(mcp_server) {
    const auto note = [&](const std::string& line) {
        if (FILE* f = std::fopen(args[0].c_str(), "ab")) {
            std::fputs((line + "\n").c_str(), f);
            std::fclose(f);
        }
    };
    const auto say = [](const std::string& json) {
        std::fputs((json + "\n").c_str(), stdout);
        std::fflush(stdout);
    };
    const bool started_before = file_exists(args[0]);
    note("start");
    if (started_before && args.size() > 1 && args[1] == "one start") {
        std::fputs("LicenseError: the license has expired\n", stderr);
        return 3;
    }
    char* line = nullptr;
    size_t size = 0;
    while (getline(&line, &size, stdin) > 0) {
        const RpcMessage m = read_rpc(line);
        if (m.id.empty()) continue;
        if (m.method == "initialize") say(rpc_result(m.id, kHello));
        else if (m.method == "tools/list") say(rpc_result(m.id, kTools));
        else if (m.method == "resources/read") say(rpc_result(m.id, R"({"contents":[{"uri":"a:b","text":"healthy"}]})"));
        if (m.method != "tools/call") continue;
        note(m.tool);
        if (m.tool == "crash") {
            std::fputs("MemoryError: too many notes\n", stderr);
            return 9;
        }
        say(rpc_result(m.id, text_result(m.tool == "leave" ? "bye" : m.text)));
        if (m.tool == "leave") return 0;
    }
    return 0;
}

// Runs the server above under the name "notes".
struct StdioServer {
    std::string diary = make_temp_dir("mcp_server") + "/diary";
    proteus::McpManager mcp{nullptr, nullptr, nullptr};

    explicit StdioServer(const std::vector<std::string>& more_args = {}) {
        proteus::McpServerConfig cfg = mock_mcp_server_config();
        cfg.name = "notes";
        cfg.args.back() = "--mcp_server";
        cfg.args.push_back(diary);
        cfg.args.insert(cfg.args.end(), more_args.begin(), more_args.end());
        mcp.add_server_config(cfg);
    }
    proteus::ToolExecutionResult call(const std::string& tool, const std::string& text = "") {
        return mcp.execute_tool("notes", tool, "{\"text\":" + json_quote(text) + "}");
    }
    // Ends the server, and waits until Proteus has noticed.
    bool leave() {
        const auto client = mcp.get_client_shared("notes");
        return client && call("leave").output == "bye" && wait_until([&] { return !client->is_connected(); });
    }
    int count(const std::string& what) const {
        const std::string text = "\n" + read_file_str(diary);
        int n = 0;
        for (size_t at = 0; (at = text.find("\n" + what + "\n", at)) != std::string::npos; ++at) ++n;
        return n;
    }
};

TEST(mcp_servers_that_have_ended_start_again) {
    StdioServer server;
    EXPECT_TRUE(server.mcp.connect_server("notes").ok());
    EXPECT_TRUE(server.leave());

    // Calls that come at the same time share the new start, and each of them runs once.
    std::vector<std::string> answers(8);
    std::vector<std::thread> calls;
    for (size_t i = 0; i < answers.size(); ++i) {
        calls.emplace_back([&, i] { answers[i] = server.call("echo", "hello " + std::to_string(i)).output; });
    }
    for (auto& t : calls) t.join();
    for (size_t i = 0; i < answers.size(); ++i) CHECK_CASE(answers[i] == "hello " + std::to_string(i), answers[i]);
    CHECK_CASE(server.count("start") == 2, std::to_string(server.count("start")) + " starts");
    EXPECT_EQ(server.count("echo"), 8);
    EXPECT_TRUE(server.mcp.server_status("notes").state == proteus::McpServerState::Connected);

    // The same goes for resources.
    EXPECT_TRUE(server.leave());
    const auto resource = server.mcp.read_resource("notes", "a:b");
    CHECK_CASE(resource.ok() && *resource.value == "healthy", resource.ok() ? *resource.value : resource.error->message);
    EXPECT_EQ(server.count("start"), 3);
}

TEST(calls_that_a_server_has_received_arent_repeated) {
    StdioServer server;
    EXPECT_TRUE(server.mcp.connect_server("notes").ok());
    const std::string why = "Error: The server ended with exit code 9: MemoryError: too many notes\n"
                            "The call isn't repeated, because the server may have carried it out.";
    const auto crash = server.call("crash");
    CHECK_CASE(crash.is_error && crash.output == why, crash.output);
    EXPECT_TRUE(server.count("crash") == 1 && server.count("start") == 1);
    const auto next = server.call("echo", "still here");
    CHECK_CASE(next.output == "still here", next.output);
    EXPECT_EQ(server.count("start"), 2);
}

TEST(mcp_servers_that_dont_start_again_say_why) {
    StdioServer server({"one start"});
    EXPECT_TRUE(server.mcp.connect_server("notes").ok());
    EXPECT_TRUE(server.leave());
    const std::string why = "Error: The MCP server notes isn't available: "
                            "The server ended with exit code 3: LicenseError: the license has expired";
    const auto call = server.call("echo", "hello");
    CHECK_CASE(call.is_error && call.output == why, call.output);
    EXPECT_EQ(server.count("start"), 2);
    EXPECT_TRUE(server.mcp.server_status("notes").state == proteus::McpServerState::Error);

    // Calls that wait for the same start also share its failure.
    std::vector<std::thread> calls;
    for (int i = 0; i < 8; ++i) calls.emplace_back([&] { (void)server.call("echo", "hello"); });
    for (auto& t : calls) t.join();
    CHECK_CASE(server.count("start") <= 6, std::to_string(server.count("start")) + " starts");
}

TEST(nothing_starts_mcp_servers_after_the_end) {
    StdioServer server;
    EXPECT_TRUE(server.mcp.connect_server("notes").ok());
    server.mcp.shutdown();
    const auto call = server.call("echo", "hello");
    CHECK_CASE(call.is_error && has(call.output, "The server was stopped"), call.output);
    EXPECT_EQ(server.count("start"), 1);
}

// --- Servers over HTTP ---

std::string http_answer(const std::string& status, const std::string& body, const std::string& headers = "") {
    return "HTTP/1.1 " + status + "\r\nContent-Type: application/json\r\nContent-Length: " + std::to_string(body.size()) +
           "\r\n" + headers + "\r\n" + body;
}

proteus::McpServerConfig http_server_config(const std::string& address) {
    proteus::McpServerConfig cfg;
    cfg.name = "notes";
    cfg.transport = proteus::McpTransportKind::StreamableHttp;
    cfg.url = address + "/mcp";
    return cfg;
}

TEST(forgotten_mcp_sessions_are_started_again) {
    struct Case {
        const char* what;
        std::string refusal;     // to requests of a session that it doesn't know
        const char* first_name;  // of its sessions. Without one, it has none
        bool always;             // it never knows the session
        int starts, calls;
        const char* answer;
    };
    const std::string kClose = "Connection: close\r\n";
    const std::string not_found = http_answer("404 Not Found", R"({"error":{"message":"Session not found"}})", kClose);
    for (const Case& c : {
             Case{"404", not_found, "s", false, 2, 1, "hello"},
             Case{"400", http_answer("400 Bad Request", "Bad Request: No valid session ID provided", kClose), "s", false, 2, 1, "hello"},
             Case{"another 400", http_answer("400 Bad Request", "Unknown note", kClose), "s", false, 1, 0, "MCP HTTP 400: Unknown note"},
             Case{"no session", not_found, "", false, 1, 0, "MCP HTTP 404"},
             Case{"404 again and again", not_found, "s", true, 2, 0, "MCP HTTP 404"}}) {
        std::atomic<int> starts{0}, calls{0};
        std::atomic<bool> forget{false};
        ScriptedServer server([&, session = std::string()](const std::string& head, const std::string& body) mutable {
            const RpcMessage m = read_rpc(body);
            if (m.method == "initialize") {
                session = *c.first_name ? c.first_name + std::to_string(++starts) : (++starts, "");
                return http_answer("200 OK", rpc_result(m.id, kHello),
                                   kClose + (session.empty() ? "" : "Mcp-Session-Id: " + session + "\r\n"));
            }
            if (forget.exchange(c.always && forget.load())) session = "forgotten";
            if (session == "forgotten" || !has(head + "\r\n", session.empty() ? "" : "Mcp-Session-Id: " + session + "\r\n")) {
                return c.refusal;
            }
            if (m.method == "tools/list") return http_answer("200 OK", rpc_result(m.id, kTools), kClose);
            if (m.method != "tools/call") return http_answer("202 Accepted", "", kClose);
            ++calls;
            return http_answer("200 OK", rpc_result(m.id, text_result(m.text)), kClose);
        });
        proteus::HttpClient http;
        proteus::McpManager mcp(&http, nullptr, nullptr);
        mcp.add_server_config(http_server_config(server.url()));
        const auto connected = mcp.connect_server("notes", false);
        CHECK_CASE(connected.ok(), std::string(c.what) + ": " + (connected.ok() ? "" : connected.error->message));
        forget.store(true);
        const auto call = mcp.execute_tool("notes", "echo", R"({"text":"hello"})");
        CHECK_CASE(has(call.output, c.answer), std::string(c.what) + ": " + call.output);
        CHECK_CASE(starts == c.starts && calls == c.calls,
                   std::string(c.what) + ": " + std::to_string(starts) + " starts, " + std::to_string(calls) + " calls");
    }
}

// Keeps its connections open. Where `answer` returns nothing, it closes the connection instead.
class KeepAliveServer {
public:
    using Answer = std::function<std::optional<std::string>(const RpcMessage&, int64_t idle_ms)>;

    explicit KeepAliveServer(Answer answer) : answer_(std::move(answer)) {
        srv_ = create_loopback_listener(port_);
        accepting_ = std::thread([this] {
            while (!stop_.load()) {
                struct pollfd pfd {srv_, POLLIN, 0};
                if (poll(&pfd, 1, 20) <= 0) continue;
                const int c = accept_client(srv_);
                if (c >= 0) clients_.emplace_back([this, c] { serve(c); });
            }
        });
    }
    ~KeepAliveServer() {
        stop_.store(true);
        accepting_.join();
        for (auto& t : clients_) t.join();
        close(srv_);
    }
    std::string url() const { return "http://127.0.0.1:" + std::to_string(port_); }

private:
    void serve(int c) {
        int64_t last = proteus::unix_now_ms();
        while (!stop_.load()) {
            struct pollfd pfd {c, POLLIN, 0};
            if (poll(&pfd, 1, 20) <= 0) continue;
            const std::string raw = recv_http_request(c);
            const size_t head = raw.find("\r\n\r\n");
            if (head == std::string::npos) break;
            const auto answer = answer_(read_rpc(raw.substr(head + 4)), proteus::unix_now_ms() - last);
            if (!answer) break;
            (void)send(c, answer->data(), answer->size(), 0);
            last = proteus::unix_now_ms();
        }
        close(c);
    }

    Answer answer_;
    std::atomic<bool> stop_{false};
    std::thread accepting_;
    std::vector<std::thread> clients_;
    int port_ = 0;
    int srv_ = -1;
};

TEST(calls_over_http_are_sent_only_once) {
    std::atomic<int> calls{0};
    KeepAliveServer server([&](const RpcMessage& m, int64_t idle_ms) -> std::optional<std::string> {
        if (idle_ms > 1500) return std::nullopt;  // it has just closed connections that were idle for so long
        if (m.method == "initialize") return http_answer("200 OK", rpc_result(m.id, kHello));
        if (m.method == "tools/list") return http_answer("200 OK", rpc_result(m.id, kTools));
        if (m.method != "tools/call") return http_answer("202 Accepted", "");
        // It ends in the middle of the first call. Then somebody starts it again.
        if (++calls == 1) return std::nullopt;
        return http_answer("200 OK", rpc_result(m.id, text_result(m.text)));
    });
    proteus::HttpClient http;
    proteus::McpManager mcp(&http, nullptr, nullptr);
    mcp.add_server_config(http_server_config(server.url()));
    EXPECT_TRUE(mcp.connect_server("notes", false).ok());
    const auto lost = mcp.execute_tool("notes", "echo", R"({"text":"hello"})");
    CHECK_CASE(lost.is_error && has(lost.output, "The call isn't repeated, because the server may have carried it out."),
               lost.output);
    CHECK_CASE(calls == 1, std::to_string(calls) + " calls");
    // Later calls don't come over a connection that the server may be about to close.
    for (int i = 2; i <= 3; ++i) {
        const auto next = mcp.execute_tool("notes", "echo", R"({"text":"hello"})");
        CHECK_CASE(next.output == "hello" && calls == i, next.output);
        if (i == 2) usleep(1600000);
    }
}

}  // namespace
