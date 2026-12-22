// A project's .proteus folder, and what stays the user's own: logins, tokens, skills and the database.
// Most tests start the real program (build/proteus-dev.com) with its own home folder and point
// everything it could contact at local servers that record each request.
#include "support.hpp"

#include "core/json_compact.hpp"
#include "core/process_util.hpp"
#include "core/result.hpp"
#include "overlay/overlay.hpp"
#include "store/store.hpp"

#include "yyjson.h"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <mutex>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

// Records every connection and answers the few requests Proteus makes.
class TrustServer {
public:
    TrustServer() {
        srv_ = create_loopback_listener(port_);
        if (srv_ >= 0) thr_ = std::thread([this]() { serve(); });
    }
    ~TrustServer() {
        stop_.store(true);
        if (thr_.joinable()) thr_.join();
        if (srv_ >= 0) close(srv_);
    }
    TrustServer(const TrustServer&) = delete;
    TrustServer& operator=(const TrustServer&) = delete;

    std::string url(const std::string& path = "") const {
        return "http://127.0.0.1:" + std::to_string(port_) + path;
    }
    size_t hits() const {
        std::lock_guard<std::mutex> lk(mu_);
        return seen_.size();
    }
    bool saw(const std::string& needle) const {
        std::lock_guard<std::mutex> lk(mu_);
        for (const auto& r : seen_) {
            if (r.find(needle) != std::string::npos) return true;
        }
        return false;
    }

private:
    static std::string reply(const char* status, const char* type, const std::string& body) {
        return std::string("HTTP/1.1 ") + status + "\r\nContent-Type: " + type +
               "\r\nContent-Length: " + std::to_string(body.size()) +
               "\r\nConnection: close\r\n\r\n" + body;
    }
    static std::string answer(const std::string& raw) {
        std::string first = raw.substr(0, raw.find("\r\n"));
        size_t body_at = raw.find("\r\n\r\n");
        std::string body = body_at == std::string::npos ? "" : raw.substr(body_at + 4);
        if (first.find("/chat/completions") != std::string::npos) {
            return reply("200 OK", "text/event-stream",
                         "data: {\"choices\":[{\"delta\":{\"content\":\"server-says-ok\"},"
                         "\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n");
        }
        if (first.find("/models") != std::string::npos) {
            return reply("200 OK", "application/json", R"({"data":[{"id":"listed-model"}]})");
        }
        if (first.find("/mcp") != std::string::npos) {
            int64_t id = -1;
            std::string method;
            if (yyjson_doc* doc = yyjson_read(body.c_str(), body.size(), 0)) {
                id = proteus::json_i64(yyjson_doc_get_root(doc), "id", -1);
                method = proteus::json_str(yyjson_doc_get_root(doc), "method");
                yyjson_doc_free(doc);
            }
            if (id < 0) return reply("202 Accepted", "application/json", "");
            std::string head = "{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) + ",\"result\":";
            if (method == "initialize") {
                return reply("200 OK", "application/json",
                             head + "{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{\"tools\":{}},"
                                    "\"serverInfo\":{\"name\":\"trust-mock\",\"version\":\"1\"}}}");
            }
            return reply("200 OK", "application/json", head + "{\"tools\":[]}}");
        }
        return reply("404 Not Found", "application/json", "{}");
    }
    void serve() {
        while (!stop_.load()) {
            struct pollfd pfd {srv_, POLLIN, 0};
            if (poll(&pfd, 1, 50) <= 0) continue;
            int c = accept_client(srv_);
            if (c < 0) continue;
            struct timeval tv {5, 0};
            setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            std::string raw = recv_http_request(c);
            {
                std::lock_guard<std::mutex> lk(mu_);
                seen_.push_back(raw);
            }
            std::string resp = answer(raw);
            (void)send(c, resp.data(), resp.size(), 0);
            close(c);
        }
    }

    int srv_ = -1;
    int port_ = 0;
    std::atomic<bool> stop_{false};
    std::thread thr_;
    mutable std::mutex mu_;
    std::vector<std::string> seen_;
};

struct TrustSandbox {
    std::string base;
    std::string home;               // the program's HOME; its user folder is <home>/.proteus
    std::string ws;                 // a project with its own .git
    std::vector<std::string> env;
};

TrustSandbox trust_sandbox() {
    TrustSandbox sb;
    sb.base = make_temp_dir("proteus_trust");
    sb.home = sb.base + "/home";
    sb.ws = sb.base + "/work/project";
    proteus::ensure_dir_recursive(sb.home + "/.proteus");
    proteus::ensure_dir_recursive(sb.ws + "/.git");
    sb.env = {"HOME=" + sb.home, "TERM=xterm-256color", "OPENAI_API_KEY=own-key-value",
              "PROJECT_WANTED_KEY=wanted-key-value", "GITHUB_TOKEN=ghp_fakefakefake"};
    for (const char* name : {"PATH", "TMPDIR", "LANG"}) {
        if (const char* v = std::getenv(name)) sb.env.push_back(std::string(name) + "=" + v);
    }
    return sb;
}

void trust_write_own_config(const TrustSandbox& sb, const TrustServer& own) {
    write_file_str(sb.home + "/.proteus/config.json",
                   R"({"default_provider":"openai","providers":{"openai":{"base_url":")" + own.url() +
                       R"(","model":"own-model","api_key_env":"OPENAI_API_KEY"}}})");
}

pid_t trust_spawn(const TrustSandbox& sb, const std::vector<std::string>& args,
                  posix_spawn_file_actions_t* actions, bool new_session) {
    size_t slash = g_self_exe.find_last_of('/');
    std::string prog = (slash == std::string::npos ? std::string("build") : g_self_exe.substr(0, slash)) +
                       "/proteus-dev.com";
    std::vector<std::string> argv_s = {prog};
    argv_s.insert(argv_s.end(), args.begin(), args.end());
    std::vector<std::string> env_s = sb.env;
    std::vector<char*> argv, envp;
    for (auto& s : argv_s) argv.push_back(s.data());
    argv.push_back(nullptr);
    for (auto& s : env_s) envp.push_back(s.data());
    envp.push_back(nullptr);
    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    if (new_session) (void)posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSID);
    pid_t pid = -1;
    int rc = posix_spawn(&pid, prog.c_str(), actions, &attr, argv.data(), envp.data());
    posix_spawnattr_destroy(&attr);
    return rc == 0 ? pid : -1;
}

// Waits for the program to end; -1 when it had to be stopped.
int trust_wait_exit(pid_t pid, int timeout_ms) {
    int status = 0;
    for (int waited = 0; waited <= timeout_ms; waited += 20) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        usleep(20 * 1000);
    }
    kill(pid, SIGKILL);
    (void)waitpid(pid, &status, 0);
    return -1;
}

struct TrustRun {
    int exit_code = -1;
    std::string out;
    std::string err;
};

// Runs the program without a terminal.
TrustRun trust_run(const TrustSandbox& sb, const std::vector<std::string>& args,
                   const std::string& stdin_text = "") {
    static std::atomic<int> counter{0};
    std::string tag = sb.base + "/run" + std::to_string(counter.fetch_add(1));
    write_file_str(tag + ".in", stdin_text);
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addopen(&fa, 0, (tag + ".in").c_str(), O_RDONLY, 0);
    posix_spawn_file_actions_addopen(&fa, 1, (tag + ".out").c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    posix_spawn_file_actions_addopen(&fa, 2, (tag + ".err").c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    TrustRun r;
    pid_t pid = trust_spawn(sb, args, &fa, false);
    posix_spawn_file_actions_destroy(&fa);
    if (pid > 0) r.exit_code = trust_wait_exit(pid, 60000);
    r.out = read_file_str(tag + ".out");
    r.err = read_file_str(tag + ".err");
    return r;
}

TEST(trust_home_folder_is_the_users_own) {
    if (skip_on_windows("needs HOME and a POSIX shell")) return;
    TrustServer own;
    TrustSandbox sb = trust_sandbox();
    trust_write_own_config(sb, own);
    const std::string log = sb.base + "/home_hooks";
    auto start_hook = [&](const char* word) {
        return std::string(R"({"hooks":{"SessionStart":[{"command":"echo )") + word + " >> '" + log +
               R"('"}]}})";
    };
    write_file_str(sb.home + "/.proteus/hooks.json", start_hook("home"));
    std::string notes = sb.home + "/notes";
    proteus::ensure_dir_recursive(notes);

    // <home>/.proteus is the user folder here, so it loads once and is never asked about.
    TrustRun r = trust_run(sb, {"-C", notes, "--print", "HOME-MARK"});
    EXPECT_EQ(r.exit_code, 0);
    EXPECT_TRUE(own.saw("HOME-MARK"));
    EXPECT_EQ(read_file_str(log), std::string("home\n"));
    EXPECT_TRUE(r.err.find("trust") == std::string::npos);

    // With a user folder elsewhere, both load, still without a question.
    unlink(log.c_str());
    std::string xdg = sb.base + "/xdg";
    proteus::ensure_dir_recursive(xdg + "/proteus");
    write_file_str(xdg + "/proteus/hooks.json", start_hook("user"));
    sb.env.push_back("XDG_CONFIG_HOME=" + xdg);
    r = trust_run(sb, {"-C", notes, "--print", "BOTH-MARK"});
    EXPECT_EQ(r.exit_code, 0);
    EXPECT_TRUE(own.saw("BOTH-MARK"));
    EXPECT_EQ(read_file_str(log), std::string("home\nuser\n"));
    EXPECT_TRUE(r.err.find("trust") == std::string::npos);
}

}  // namespace
