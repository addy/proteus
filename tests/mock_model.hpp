// A model server that answers from a script, and an agent that talks to it.
//
//     ScriptedServer server({chat_tools({{"call_1", "read", R"({"path":"a.txt"})"}}), chat_text("Done.")});
//     AgentRig rig("name-of-the-folder", server.url());
//     auto agent = rig.agent();
//
// server.body(i) is the body of request number i, and server.head(i) its request line and headers.
// Instead of a script, a server can also have a function that makes each reply from the request.
#pragma once

#include "support.hpp"

#include "core/agent_loop.hpp"
#include "core/bg_tracker.hpp"
#include "hooks/hooks.hpp"
#include "llm/provider.hpp"
#include "mcp/oauth.hpp"
#include "net/http_client.hpp"
#include "overlay/overlay.hpp"
#include "security/permissions.hpp"
#include "store/store.hpp"
#include "tools/tools.hpp"

#include "yyjson.h"

#include <array>
#include <atomic>
#include <cstdlib>
#include <functional>
#include <memory>
#include <mutex>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

// Answers each connection with the next scripted reply, byte for byte, and keeps the request
// bodies. Requests beyond the script get HTTP 400, so one request too many can't hang a test.
class ScriptedServer {
public:
    using Answer = std::function<std::string(const std::string& head, const std::string& body)>;

    explicit ScriptedServer(std::vector<std::string> replies) : replies_(std::move(replies)) { start(); }
    explicit ScriptedServer(Answer answer) : answer_(std::move(answer)) { start(); }
    ~ScriptedServer() {
        stop_.store(true);
        thread_.join();
        close(srv_);
    }

    std::string url() const { return "http://127.0.0.1:" + std::to_string(port_); }
    size_t count() {
        std::lock_guard<std::mutex> lk(mu_);
        return bodies_.size();
    }
    std::string body(size_t i) {
        std::lock_guard<std::mutex> lk(mu_);
        return i < bodies_.size() ? bodies_[i] : "";
    }
    std::string head(size_t i) {  // request line and headers
        std::lock_guard<std::mutex> lk(mu_);
        return i < heads_.size() ? heads_[i] : "";
    }

private:
    void start() {
        srv_ = create_loopback_listener(port_);
        thread_ = std::thread([this]() { run(); });
    }
    void run() {
        while (!stop_.load()) {
            struct pollfd pfd {srv_, POLLIN, 0};
            if (poll(&pfd, 1, 20) <= 0) continue;
            int c = accept(srv_, nullptr, nullptr);
            if (c < 0) continue;
            std::string raw = recv_http_request(c);
            std::string reply = "HTTP/1.1 400 Unexpected request\r\nContent-Length: 0\r\n"
                                "Connection: close\r\n\r\n";
            {
                std::lock_guard<std::mutex> lk(mu_);
                size_t head = raw.find("\r\n\r\n");
                heads_.push_back(raw.substr(0, head));
                bodies_.push_back(head == std::string::npos ? "" : raw.substr(head + 4));
                if (answer_) reply = answer_(heads_.back(), bodies_.back());
                else if (bodies_.size() <= replies_.size()) reply = replies_[bodies_.size() - 1];
            }
            size_t sent = 0;
            while (sent < reply.size()) {
                ssize_t n = send(c, reply.data() + sent, reply.size() - sent, 0);
                if (n <= 0) break;
                sent += static_cast<size_t>(n);
            }
            close(c);
        }
    }

    std::vector<std::string> replies_;
    Answer answer_;
    std::vector<std::string> heads_;
    std::vector<std::string> bodies_;
    std::mutex mu_;
    std::atomic<bool> stop_{false};
    std::thread thread_;
    int port_ = 0;
    int srv_ = -1;
};

inline std::string json_quote(const std::string& s) {
    yyjson_mut_doc* d = yyjson_mut_doc_new(nullptr);
    yyjson_mut_doc_set_root(d, yyjson_mut_strn(d, s.data(), s.size()));
    size_t len = 0;
    char* raw = yyjson_mut_write(d, 0, &len);
    std::string out = raw ? std::string(raw, len) : "";
    std::free(raw);
    yyjson_mut_doc_free(d);
    return out;
}

// JSON takes only valid UTF-8, so this is the check that decides whether text can be sent.
inline bool is_sendable(const std::string& s) { return !json_quote(s).empty(); }

inline bool is_valid_json(const std::string& s) {
    yyjson_doc* d = yyjson_read(s.data(), s.size(), 0);
    bool ok = d != nullptr;
    if (d) yyjson_doc_free(d);
    return ok;
}

inline std::string sse_http(const std::string& events, size_t missing_bytes = 0) {
    return "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: " +
           std::to_string(events.size() + missing_bytes) + "\r\nConnection: close\r\n\r\n" + events;
}

// A PNG of this size, as far as its header says.
inline std::string png_image(int width, int height) {
    const auto number = [](int n) {
        return std::string{static_cast<char>(n >> 24), static_cast<char>(n >> 16), static_cast<char>(n >> 8), static_cast<char>(n)};
    };
    return "\x89PNG\r\n\x1a\n" + std::string("\0\0\0\rIHDR", 8) + number(width) + number(height) + "and so on";
}

inline std::string base64_of(const std::string& raw) {
    return proteus::base64_encode(reinterpret_cast<const unsigned char*>(raw.data()), raw.size());
}

// What an MCP server returns for a picture of a page.
inline std::string image_result(const std::string& image, const std::string& more = "") {
    return R"({"content":[{"type":"text","text":"The page"},{"type":"image","mimeType":"image/png","data":")" + base64_of(image) +
           "\"}]" + more + "}";
}

// Complete OpenAI Chat replies: a text, or one tool call per {id, name, arguments}.
inline std::string chat_text(const std::string& text) {
    return sse_http("data: {\"choices\":[{\"delta\":{\"content\":" + json_quote(text) +
                    "},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n");
}

inline std::string chat_tools(const std::vector<std::array<std::string, 3>>& calls) {
    std::string events;
    for (const auto& c : calls) {
        events += "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":" +
                  json_quote(c[0]) + ",\"type\":\"function\",\"function\":{\"name\":" +
                  json_quote(c[1]) + ",\"arguments\":" + json_quote(c[2]) + "}}]}}]}\n\n";
    }
    return sse_http(events + "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n"
                             "data: [DONE]\n\n");
}

// Everything an AgentLoop needs, with approvals off and a scratch folder and database.
struct AgentRig {
    std::string ws;
    proteus::Store store;
    proteus::HttpClient http;
    proteus::PermissionEngine perms{&store};
    proteus::ShellTaskManager tasks;
    proteus::BackgroundTracker tracker;
    proteus::HookEngine hooks;
    proteus::OverlayFS overlay{"", "", ""};
    proteus::McpManager* mcp = nullptr;
    proteus::AgentConfig cfg;

    explicit AgentRig(const std::string& name, const std::string& base_url) {
        ws = make_temp_dir(name.c_str());
        (void)store.open(ws + "/state.db");
        perms.load_defaults(ws);
        perms.set_yolo(true);
        tasks.set_tracker(&tracker);
        cfg.provider = proteus::ProviderKind::OpenAIChat;
        cfg.base_url = base_url;
        cfg.api_key = "test";
        cfg.model = "mock";
        cfg.workspace_dir = ws;
        cfg.shell = "/bin/sh";
    }
    std::unique_ptr<proteus::AgentLoop> agent(const std::string& resume_id = "") {
        auto a = std::make_unique<proteus::AgentLoop>(cfg, &http, &overlay, &store, &perms, &tasks,
                                                      mcp, &hooks, &tracker);
        (void)a->init_session(resume_id);
        return a;
    }
};
