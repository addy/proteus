// The agent loop: turns, compaction, subagents, plan steps, and replies or tools that are cut off.
#include "mock_model.hpp"
#include "support.hpp"

#include "core/agent_loop.hpp"
#include "core/bg_tracker.hpp"
#include "core/json_compact.hpp"
#include "core/result.hpp"
#include "hooks/hooks.hpp"
#include "llm/provider.hpp"
#include "mcp/mcp_client.hpp"
#include "mcp/mcp_server.hpp"
#include "net/http_client.hpp"
#include "overlay/overlay.hpp"
#include "security/permissions.hpp"
#include "store/store.hpp"
#include "tools/feedback.hpp"
#include "tools/tools.hpp"
#include "tui/terminal.hpp"
#include "tui/tui_app.hpp"

#include "yyjson.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

// --- End-to-End Multi-Turn AgentLoop Test (LLM -> Tool -> SQLite -> Resume) ---

TEST(agent_loop_multi_turn) {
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
            int c = accept_client(srv);
            if (c < 0) break;
            std::string raw;
            char buf[4096];
            size_t header_end = std::string::npos;
            size_t clen = 0;
            while (true) {
                ssize_t n = recv_some(c, buf, sizeof(buf));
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

// --- Milestone 3: /compact with PreCompact Hook & In-Process Subagent ---

TEST(compact_and_inprocess_subagent) {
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
        int c = accept_client(srv);
        if (c >= 0) {
            (void)recv_http_request(c);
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

    // Seed messages and verify that /compact fires the PreCompact hook, whose invariants go to the model as they are
    for (int i = 0; i < 4; ++i) {
        (void)store.append_message(agent.session_id(), i % 2 ? "assistant" : "user", "{\"text\":\"msg\"}");
    }
    ScriptedServer summarizer({chat_text("SUMMARY"), chat_text("ok")});
    acfg.base_url = summarizer.url();
    proteus::AgentLoop reloaded(acfg, &http, nullptr, &store, &perms, &tasks, nullptr, &hooks);
    EXPECT_TRUE(reloaded.init_session(agent.session_id()).ok());
    auto cres = reloaded.compact();
    EXPECT_TRUE(cres.ok());
    EXPECT_EQ(cres.value->messages_before, static_cast<size_t>(4));
    EXPECT_EQ(cres.value->messages_after, static_cast<size_t>(3));  // 1 summary + 2 tail
    EXPECT_TRUE(reloaded.run_turn("go on", {}).ok());
    EXPECT_TRUE(summarizer.body(1).find("INVARIANT: keep Pleroma port 4000") != std::string::npos);
}

// --- Loop Resilience, Prompt Cache Tokens, Factual Meter & Opt-In Finish Gate ---

TEST(loop_resilience_meter_and_finish_gate) {
    std::string ws = make_temp_dir("proteus_resil");
    EXPECT_TRUE(!ws.empty());
    write_file_str(ws + "/target.txt", "before\n");

    // Part A: cache_read_tokens, repeated-failure loop warning, <proteus-meter, finish_gate fires once
    {
        int port = 0;
        int srv = create_loopback_listener(port);
        EXPECT_TRUE(srv >= 0);

        std::atomic<bool> saw_loop_note{false};
        std::atomic<bool> saw_meter{false};
        std::atomic<bool> saw_cache_pct{false};
        std::atomic<bool> saw_gate{false};

        std::thread server_thr([&]() {
            for (int turn = 0; turn < 5; ++turn) {
                int c = accept_client(srv);
                if (c < 0) break;
                std::string raw = recv_http_request(c);
                std::string sse;
                if (turn == 0 || turn == 1) {
                    // Fail twice with identical read call on nonexistent file
                    sse =
                        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"tc_" +
                        std::to_string(turn) +
                        "\",\"type\":\"function\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\\\"missing_xyz.txt\\\"}\"}}]}}]}\n\n"
                        "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}],"
                        "\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":20,\"prompt_tokens_details\":{\"cached_tokens\":600}}}\n\n"
                        "data: [DONE]\n\n";
                } else if (turn == 2) {
                    if (raw.find("Repeated failure detected") != std::string::npos &&
                        raw.find("<proteus-note ") != std::string::npos) {
                        saw_loop_note.store(true);
                    }
                    if (raw.find("<proteus-meter ") != std::string::npos) saw_meter.store(true);
                    if (raw.find("cache 60%") != std::string::npos) saw_cache_pct.store(true);
                    // Now edit target.txt without running a shell check
                    sse =
                        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"tc_edit\","
                        "\"type\":\"function\",\"function\":{\"name\":\"edit\",\"arguments\":\"{\\\"path\\\":\\\"target.txt\\\",\\\"target\\\":\\\"before\\\",\\\"replacement\\\":\\\"after\\\"}\"}}]}}]}\n\n"
                        "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}],"
                        "\"usage\":{\"prompt_tokens\":1200,\"completion_tokens\":30,\"prompt_tokens_details\":{\"cached_tokens\":720}}}\n\n"
                        "data: [DONE]\n\n";
                } else if (turn == 3) {
                    // Attempt to finalize without verifying -> finish_gate should fire once
                    sse =
                        "data: {\"choices\":[{\"delta\":{\"content\":\"initial_done\"},\"finish_reason\":\"stop\"}],"
                        "\"usage\":{\"prompt_tokens\":1300,\"completion_tokens\":10}}\n\n"
                        "data: [DONE]\n\n";
                } else {
                    if (raw.find("Before finalizing, verify your changes") != std::string::npos) {
                        saw_gate.store(true);
                    }
                    sse =
                        "data: {\"choices\":[{\"delta\":{\"content\":\"verified_done\"},\"finish_reason\":\"stop\"}],"
                        "\"usage\":{\"prompt_tokens\":1400,\"completion_tokens\":10}}\n\n"
                        "data: [DONE]\n\n";
                }
                send_sse_response(c, sse);
                close(c);
            }
            close(srv);
        });

        proteus::Store store;
        EXPECT_TRUE(store.open(ws + "/state_a.db").ok());
        proteus::HttpClient http;
        proteus::PermissionEngine perms(&store);
        perms.load_defaults(ws);
        perms.set_yolo(true);
        proteus::ShellTaskManager tasks;

        proteus::AgentConfig acfg;
        acfg.provider = proteus::ProviderKind::OpenAIChat;
        acfg.base_url = "http://127.0.0.1:" + std::to_string(port);
        acfg.model = "mock-gpt";
        acfg.workspace_dir = ws;
        acfg.enable_feedback = true;
        acfg.enable_meter = true;
        acfg.finish_gate = true;

        proteus::AgentLoop agent(acfg, &http, nullptr, &store, &perms, &tasks, nullptr);
        EXPECT_TRUE(agent.init_session().ok());
        auto res = agent.run_turn("Do work", {});
        server_thr.join();

        EXPECT_TRUE(res.ok());
        EXPECT_TRUE(res.value->total_cache_read_tokens > 0);
        EXPECT_EQ(res.value->total_cache_read_tokens, static_cast<int64_t>(1920));
        EXPECT_TRUE(res.value->last_context_tokens > 0);
        EXPECT_EQ(res.value->turns_executed, 5);
        EXPECT_EQ(res.value->final_text, std::string("verified_done"));
        EXPECT_TRUE(saw_loop_note.load());
        EXPECT_TRUE(saw_meter.load());
        EXPECT_TRUE(saw_cache_pct.load());
        EXPECT_TRUE(saw_gate.load());
    }

    // Part B: finish_gate does NOT fire if a passing shell command ran after the edit
    {
        int port = 0;
        int srv = create_loopback_listener(port);
        EXPECT_TRUE(srv >= 0);
        std::atomic<int> req_count{0};

        std::thread server_thr([&]() {
            for (int turn = 0; turn < 3; ++turn) {
                int c = accept_client(srv);
                if (c < 0) break;
                (void)recv_http_request(c);
                ++req_count;
                std::string sse;
                if (turn == 0) {
                    sse =
                        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"tc_e2\","
                        "\"type\":\"function\",\"function\":{\"name\":\"edit\",\"arguments\":\"{\\\"path\\\":\\\"target.txt\\\",\\\"target\\\":\\\"after\\\",\\\"replacement\\\":\\\"final\\\"}\"}}]}}]}\n\n"
                        "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n"
                        "data: [DONE]\n\n";
                } else if (turn == 1) {
                    sse =
                        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"tc_sh\","
                        "\"type\":\"function\",\"function\":{\"name\":\"shell\",\"arguments\":\"{\\\"command\\\":\\\"echo check_ok\\\"}\"}}]}}]}\n\n"
                        "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n"
                        "data: [DONE]\n\n";
                } else {
                    sse =
                        "data: {\"choices\":[{\"delta\":{\"content\":\"clean_finish\"},\"finish_reason\":\"stop\"}]}\n\n"
                        "data: [DONE]\n\n";
                }
                send_sse_response(c, sse);
                close(c);
            }
            close(srv);
        });

        proteus::Store store;
        EXPECT_TRUE(store.open(ws + "/state_b.db").ok());
        proteus::HttpClient http;
        proteus::PermissionEngine perms(&store);
        perms.load_defaults(ws);
        perms.set_yolo(true);
        proteus::ShellTaskManager tasks;

        proteus::AgentConfig acfg;
        acfg.provider = proteus::ProviderKind::OpenAIChat;
        acfg.base_url = "http://127.0.0.1:" + std::to_string(port);
        acfg.model = "mock-gpt";
        acfg.workspace_dir = ws;
        acfg.finish_gate = true;

        proteus::AgentLoop agent(acfg, &http, nullptr, &store, &perms, &tasks, nullptr);
        EXPECT_TRUE(agent.init_session().ok());
        auto res = agent.run_turn("Edit and verify", {});
        server_thr.join();

        EXPECT_TRUE(res.ok());
        EXPECT_EQ(req_count.load(), 3);
        EXPECT_EQ(res.value->turns_executed, 3);
        EXPECT_EQ(res.value->final_text, std::string("clean_finish"));
    }
}

// --- Step-Gated Pruning with Spill-to-Disk, Safe Compact & Auto-Compaction ---

const char* test_role_str(proteus::Role r) {
    switch (r) {
        case proteus::Role::User: return "user";
        case proteus::Role::Assistant: return "assistant";
        case proteus::Role::Tool: return "tool";
    }
    return "user";
}

proteus::Message make_text_msg(proteus::Role r, std::string text) {
    proteus::Message m;
    m.role = r;
    m.text = std::move(text);
    return m;
}

TEST(step_gated_pruning_and_auto_compact) {
    std::string ws = make_temp_dir("proteus_prune");
    EXPECT_TRUE(!ws.empty());
    std::string spill_dir = ws + "/spill";

    // 1. Step-gated fold_aged_tool_results with spill_dir + next_prune_at_tokens
    std::vector<proteus::Message> msgs;
    std::string big_log;
    big_log.reserve(8000);
    for (int i = 0; i < 80; ++i) {
        big_log += "build step " + std::to_string(i) + " processing compilation unit number " +
                   std::to_string(i) + " with verbose output padding line\n";
    }
    for (int i = 0; i < 16; ++i) {
        if (i == 0) {
            proteus::Message am;
            am.role = proteus::Role::Assistant;
            std::string big_file(4000, 'x');
            am.tool_calls.push_back(
                {"w_0", "write", "{\"path\":\"src/big.ts\",\"content\":\"" + big_file + "\"}", ""});
            msgs.push_back(std::move(am));
        }
        proteus::Message tm;
        tm.role = proteus::Role::Tool;
        tm.tool_results.push_back({"id_" + std::to_string(i), "shell", big_log, false});
        msgs.push_back(std::move(tm));
    }

    int64_t next_prune = 0;
    auto fr1 = proteus::fold_aged_tool_results(msgs, /*cache_cold=*/false,
                                               /*turns_since_last_fold=*/0,
                                               /*total_requests=*/1,
                                               /*keep_recent=*/12,
                                               /*min_context_tokens=*/5000,
                                               spill_dir,
                                               &next_prune,
                                               /*step_tokens=*/10000);
    EXPECT_TRUE(fr1.folded_count == 5);  // 4 aged tool results + 1 aged write tool_call args_json
    EXPECT_TRUE(fr1.tokens_saved > 0);
    EXPECT_TRUE(next_prune > proteus::estimate_messages_tokens(msgs));
    EXPECT_TRUE(msgs[0].tool_calls[0].args_json.find("\"_folded\"") != std::string::npos);
    EXPECT_TRUE(msgs[0].tool_calls[0].args_json.find("src/big.ts") != std::string::npos);

    const std::string& folded0 = msgs[1].tool_results[0].content;
    EXPECT_TRUE(folded0.starts_with("[Folded "));
    const std::string marker = "full output saved to ";
    size_t mp = folded0.find(marker);
    EXPECT_TRUE(mp != std::string::npos);
    size_t path_start = mp + marker.size();
    size_t path_end = folded0.find(']', path_start);
    EXPECT_TRUE(path_end != std::string::npos);
    std::string spill_path = folded0.substr(path_start, path_end - path_start);
    EXPECT_TRUE(file_exists(spill_path));
    EXPECT_EQ(read_file_str(spill_path), big_log);

    // Subsequent call below next_prune_at_tokens must be skipped (prefix-cache stable)
    proteus::Message extra_tm;
    extra_tm.role = proteus::Role::Tool;
    extra_tm.tool_results.push_back({"id_16", "shell", big_log, false});
    msgs.push_back(std::move(extra_tm));
    EXPECT_TRUE(proteus::estimate_messages_tokens(msgs) < next_prune);
    auto fr2 = proteus::fold_aged_tool_results(msgs, /*cache_cold=*/false,
                                               /*turns_since_last_fold=*/0,
                                               /*total_requests=*/2,
                                               /*keep_recent=*/12,
                                               /*min_context_tokens=*/5000,
                                               spill_dir,
                                               &next_prune,
                                               /*step_tokens=*/10000);
    EXPECT_EQ(fr2.folded_count, static_cast<size_t>(0));

    // 2. compact() never splits Assistant tool_calls from Role::Tool and preserves head + recent pre-tail
    {
        int port = 0;
        int srv = create_loopback_listener(port);
        EXPECT_TRUE(srv >= 0);
        std::atomic<bool> saw_head{false};
        std::atomic<bool> saw_pre_tail{false};

        std::thread server_thr([&]() {
            int c = accept_client(srv);
            if (c >= 0) {
                std::string raw = recv_http_request(c);
                if (raw.find("HEAD_GOAL_MARKER") != std::string::npos) saw_head.store(true);
                if (raw.find("RECENT_PRE_TAIL_MARKER") != std::string::npos) saw_pre_tail.store(true);
                std::string sse =
                    "data: {\"choices\":[{\"delta\":{\"content\":\"## Goal\\nHEAD_GOAL_MARKER\\n## Completed Work\\nRECENT_PRE_TAIL_MARKER\"},\"finish_reason\":\"stop\"}]}\n\n"
                    "data: [DONE]\n\n";
                send_sse_response(c, sse);
                close(c);
            }
            close(srv);
        });

        proteus::Store store;
        EXPECT_TRUE(store.open(ws + "/compact.db").ok());
        auto ses = store.create_session(ws, "openai", "mock-gpt", "compact test");
        EXPECT_TRUE(ses.ok());

        auto append = [&](const proteus::Message& m) {
            EXPECT_TRUE(store.append_message(ses.value->id, test_role_str(m.role),
                                             proteus::serialize_message_json(m), 0, 0)
                            .ok());
        };

        // Head goal + >32KB of filler so head+tail transcript windowing is exercised
        append(make_text_msg(proteus::Role::User, "HEAD_GOAL_MARKER build feature X"));
        std::string filler(20000, 'x');
        append(make_text_msg(proteus::Role::Assistant, filler));
        append(make_text_msg(proteus::Role::Assistant, filler));
        append(make_text_msg(proteus::Role::User, "RECENT_PRE_TAIL_MARKER keep constraint Y"));

        // Tail of 4 messages where messages[size - 4] is Role::Tool -> compact must back up split
        // to keep the paired Assistant(tool_calls) + Role::Tool together!
        proteus::Message tc_a;
        tc_a.role = proteus::Role::Assistant;
        tc_a.tool_calls.push_back({"call_pair_1", "read", R"({"path":"a.txt"})", ""});
        append(tc_a);

        proteus::Message tr_a;
        tr_a.role = proteus::Role::Tool;
        tr_a.tool_results.push_back({"call_pair_1", "read", "content_a", false});
        append(tr_a);

        proteus::Message tc_b;
        tc_b.role = proteus::Role::Assistant;
        tc_b.tool_calls.push_back({"call_pair_2", "read", R"({"path":"b.txt"})", ""});
        append(tc_b);

        proteus::Message tr_b;
        tr_b.role = proteus::Role::Tool;
        tr_b.tool_results.push_back({"call_pair_2", "read", "content_b", false});
        append(tr_b);

        append(make_text_msg(proteus::Role::Assistant, "done_tail"));

        proteus::HttpClient http;
        proteus::PermissionEngine perms(&store);
        proteus::ShellTaskManager tasks;
        proteus::AgentConfig acfg;
        acfg.provider = proteus::ProviderKind::OpenAIChat;
        acfg.base_url = "http://127.0.0.1:" + std::to_string(port);
        acfg.model = "mock-gpt";
        acfg.workspace_dir = ws;

        proteus::AgentLoop agent(acfg, &http, nullptr, &store, &perms, &tasks, nullptr);
        EXPECT_TRUE(agent.init_session(ses.value->id).ok());
        auto cres = agent.compact();
        server_thr.join();

        EXPECT_TRUE(cres.ok());
        EXPECT_TRUE(saw_head.load());
        EXPECT_TRUE(saw_pre_tail.load());
        EXPECT_TRUE(agent.messages().size() >= 2);
        // Kept tail immediately after checkpoint must NOT be an orphaned Role::Tool
        EXPECT_TRUE(agent.messages()[1].role != proteus::Role::Tool);
        EXPECT_EQ(agent.messages()[1].role, proteus::Role::Assistant);
        EXPECT_TRUE(!agent.messages()[1].tool_calls.empty());
        EXPECT_EQ(agent.messages()[2].role, proteus::Role::Tool);
        EXPECT_EQ(agent.messages()[2].tool_results[0].tool_call_id,
                  agent.messages()[1].tool_calls[0].id);
    }

    // 3. Auto-compaction triggers automatically in run_turn() past context_window * auto_compact_percent
    {
        int port = 0;
        int srv = create_loopback_listener(port);
        EXPECT_TRUE(srv >= 0);
        std::atomic<bool> saw_compact_req{false};
        std::atomic<bool> saw_summary_in_turn{false};

        std::thread server_thr([&]() {
            for (int i = 0; i < 2; ++i) {
                int c = accept_client(srv);
                if (c < 0) break;
                std::string raw = recv_http_request(c);
                std::string sse;
                if (i == 0) {
                    if (raw.find("Conversation to compact:") != std::string::npos) {
                        saw_compact_req.store(true);
                    }
                    sse =
                        "data: {\"choices\":[{\"delta\":{\"content\":\"## Goal\\nCompacted ok\"},\"finish_reason\":\"stop\"}]}\n\n"
                        "data: [DONE]\n\n";
                } else {
                    if (raw.find("[Session Compaction Summary]") != std::string::npos) {
                        saw_summary_in_turn.store(true);
                    }
                    sse =
                        "data: {\"choices\":[{\"delta\":{\"content\":\"after_auto_compact\"},\"finish_reason\":\"stop\"}]}\n\n"
                        "data: [DONE]\n\n";
                }
                send_sse_response(c, sse);
                close(c);
            }
            close(srv);
        });

        proteus::Store store;
        EXPECT_TRUE(store.open(ws + "/autocompact.db").ok());
        auto ses = store.create_session(ws, "openai", "mock-gpt", "auto compact");
        EXPECT_TRUE(ses.ok());

        std::string chunk(1200, 'a');
        for (int i = 0; i < 8; ++i) {
            proteus::Message m = make_text_msg(
                i % 2 == 0 ? proteus::Role::User : proteus::Role::Assistant,
                "msg_" + std::to_string(i) + " " + chunk);
            EXPECT_TRUE(store.append_message(ses.value->id, test_role_str(m.role),
                                             proteus::serialize_message_json(m), 0, 0)
                            .ok());
        }

        proteus::HttpClient http;
        proteus::PermissionEngine perms(&store);
        proteus::ShellTaskManager tasks;
        proteus::AgentConfig acfg;
        acfg.provider = proteus::ProviderKind::OpenAIChat;
        acfg.base_url = "http://127.0.0.1:" + std::to_string(port);
        acfg.model = "mock-gpt";
        acfg.workspace_dir = ws;
        acfg.context_window = 2000;
        acfg.auto_compact_percent = 50;  // 1000 token threshold; seeded history is > 2400 tokens

        proteus::AgentLoop agent(acfg, &http, nullptr, &store, &perms, &tasks, nullptr);
        EXPECT_TRUE(agent.init_session(ses.value->id).ok());
        size_t before_count = agent.messages().size();
        auto res = agent.run_turn("Continue please", {});
        server_thr.join();

        EXPECT_TRUE(res.ok());
        EXPECT_TRUE(saw_compact_req.load());
        EXPECT_TRUE(saw_summary_in_turn.load());
        EXPECT_EQ(res.value->final_text, std::string("after_auto_compact"));
        EXPECT_TRUE(agent.messages().size() < before_count);
    }
}

// --- Parallel Read-Only Tool Batching & Subagent Git Worktree Isolation ---

TEST(parallel_tools_and_subagent_worktree) {
    std::string ws = make_temp_dir("proteus_par");
    EXPECT_TRUE(!ws.empty());
    write_file_str(ws + "/alpha.txt", "alpha_needle_123\n");
    write_file_str(ws + "/beta.txt", "beta_other\n");

    // 1. Parallel batch execution of read + glob + grep in one turn preserves exact result order
    {
        int port = 0;
        int srv = create_loopback_listener(port);
        EXPECT_TRUE(srv >= 0);

        std::thread server_thr([&]() {
            for (int turn = 0; turn < 2; ++turn) {
                int c = accept_client(srv);
                if (c < 0) break;
                std::string raw = recv_http_request(c);
                std::string sse;
                if (turn == 0) {
                    sse =
                        "data: {\"choices\":[{\"delta\":{\"tool_calls\":["
                        "{\"index\":0,\"id\":\"p_read\",\"type\":\"function\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\\\"alpha.txt\\\"}\"}},"
                        "{\"index\":1,\"id\":\"p_glob\",\"type\":\"function\",\"function\":{\"name\":\"glob\",\"arguments\":\"{\\\"pattern\\\":\\\"*.txt\\\"}\"}},"
                        "{\"index\":2,\"id\":\"p_grep\",\"type\":\"function\",\"function\":{\"name\":\"grep\",\"arguments\":\"{\\\"pattern\\\":\\\"alpha_needle_123\\\"}\"}}"
                        "]}}]}\n\n"
                        "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n"
                        "data: [DONE]\n\n";
                } else {
                    bool ok = raw.find("alpha_needle_123") != std::string::npos &&
                              raw.find("beta.txt") != std::string::npos;
                    sse = std::string("data: {\"choices\":[{\"delta\":{\"content\":\"") +
                          (ok ? "parallel_all_ok" : "parallel_missing") +
                          "\"},\"finish_reason\":\"stop\"}]}\n\n"
                          "data: [DONE]\n\n";
                }
                send_sse_response(c, sse);
                close(c);
            }
            close(srv);
        });

        proteus::Store store;
        EXPECT_TRUE(store.open(ws + "/par.db").ok());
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
        auto res = agent.run_turn("Inspect workspace", {});
        server_thr.join();

        EXPECT_TRUE(res.ok());
        EXPECT_EQ(res.value->tool_calls_executed, 3);
        EXPECT_EQ(res.value->final_text, std::string("parallel_all_ok"));

        // Verify exact order of tool_results in the persisted Role::Tool message
        bool found_tool_msg = false;
        for (const auto& m : agent.messages()) {
            if (m.role == proteus::Role::Tool) {
                found_tool_msg = true;
                EXPECT_EQ(m.tool_results.size(), static_cast<size_t>(3));
                EXPECT_EQ(m.tool_results[0].tool_call_id, std::string("p_read"));
                EXPECT_EQ(m.tool_results[0].tool_name, std::string("read"));
                EXPECT_TRUE(!m.tool_results[0].is_error);
                EXPECT_TRUE(m.tool_results[0].content.find("alpha_needle_123") != std::string::npos);

                EXPECT_EQ(m.tool_results[1].tool_call_id, std::string("p_glob"));
                EXPECT_EQ(m.tool_results[1].tool_name, std::string("glob"));
                EXPECT_TRUE(!m.tool_results[1].is_error);
                EXPECT_TRUE(m.tool_results[1].content.find("beta.txt") != std::string::npos);

                EXPECT_EQ(m.tool_results[2].tool_call_id, std::string("p_grep"));
                EXPECT_EQ(m.tool_results[2].tool_name, std::string("grep"));
                EXPECT_TRUE(!m.tool_results[2].is_error);
                EXPECT_TRUE(m.tool_results[2].content.find("alpha.txt:1:") != std::string::npos);
            }
        }
        EXPECT_TRUE(found_tool_msg);
    }

    // 2. subagent with worktree: true inside a temporary git repo
    if (!skip_on_windows("needs a POSIX shell")) {
        std::string repo = make_temp_dir("proteus_wt_repo");
        EXPECT_TRUE(!repo.empty());
        write_file_str(repo + "/hello.txt", "original_value\n");

        proteus::PermissionEngine perms;
        perms.load_defaults(repo);
        perms.set_yolo(true);
        proteus::ShellTaskManager tasks;
        proteus::ToolRuntime rt;
        rt.workspace_dir = repo;
        rt.permissions = &perms;
        rt.shell_tasks = &tasks;

        auto git_init = proteus::execute_builtin_tool(
            rt, "shell",
            R"JSON({"command":"git init && git config user.name test && git config user.email test@example.com && git add hello.txt && git commit -m init"})JSON");
        EXPECT_TRUE(!git_init.is_error);

        int port = 0;
        int srv = create_loopback_listener(port);
        EXPECT_TRUE(srv >= 0);

        std::thread server_thr([&]() {
            for (int turn = 0; turn < 2; ++turn) {
                int c = accept_client(srv);
                if (c < 0) break;
                (void)recv_http_request(c);
                std::string sse;
                if (turn == 0) {
                    sse =
                        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"wt_edit\","
                        "\"type\":\"function\",\"function\":{\"name\":\"edit\",\"arguments\":\"{\\\"path\\\":\\\"hello.txt\\\",\\\"target\\\":\\\"original_value\\\",\\\"replacement\\\":\\\"worktree_modified\\\"}\"}}]}}]}\n\n"
                        "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n"
                        "data: [DONE]\n\n";
                } else {
                    sse =
                        "data: {\"choices\":[{\"delta\":{\"content\":\"child_wt_done\"},\"finish_reason\":\"stop\"}]}\n\n"
                        "data: [DONE]\n\n";
                }
                send_sse_response(c, sse);
                close(c);
            }
            close(srv);
        });

        proteus::Store store;
        EXPECT_TRUE(store.open(repo + "/wt.db").ok());
        proteus::HttpClient http;
        proteus::AgentConfig acfg;
        acfg.provider = proteus::ProviderKind::OpenAIChat;
        acfg.base_url = "http://127.0.0.1:" + std::to_string(port);
        acfg.model = "mock-gpt";
        acfg.workspace_dir = repo;

        proteus::AgentLoop parent(acfg, &http, nullptr, &store, &perms, &tasks, nullptr);
        EXPECT_TRUE(parent.init_session().ok());
        auto sres = parent.dispatch_tool_governed(
            "subagent", R"JSON({"prompt":"edit hello.txt","worktree":true})JSON");
        server_thr.join();

        EXPECT_TRUE(!sres.is_error);
        EXPECT_TRUE(sres.output.find("child_wt_done") != std::string::npos);
        EXPECT_TRUE(sres.output.find("[Worktree Changes]") != std::string::npos);
        EXPECT_TRUE(sres.output.find("worktree_modified") != std::string::npos);
        // Parent workspace file must remain untouched
        EXPECT_EQ(read_file_str(repo + "/hello.txt"), std::string("original_value\n"));

        // Worktree must have been cleaned up (only the primary repo worktree remains)
        auto wt_list = proteus::execute_builtin_tool(
            rt, "shell", R"JSON({"command":"git worktree list --porcelain | grep -c '^worktree '"})JSON");
        EXPECT_TRUE(!wt_list.is_error);
        EXPECT_TRUE(wt_list.output.find("\n1") != std::string::npos);
    }
}

TEST(live_step_tracker_and_tui_strip) {
    std::string ws = make_temp_dir("proteus_step_tracker");
    proteus::HttpClient http;
    proteus::OverlayFS overlay("", "", "");
    proteus::Store store;
    EXPECT_TRUE(store.open(ws + "/steps.db").ok());
    proteus::PermissionEngine perms(&store);
    perms.load_defaults(ws);
    proteus::BackgroundTracker tracker;
    proteus::ShellTaskManager shells;
    shells.set_tracker(&tracker);

    proteus::AgentConfig acfg;
    acfg.workspace_dir = ws;
    acfg.enable_tools = true;
    acfg.enable_instructions = false;

    proteus::AgentLoop agent(acfg, &http, &overlay, &store, &perms, &shells, nullptr, nullptr, &tracker);
    EXPECT_TRUE(agent.init_session().ok());
    std::string sid = agent.session_id();

    // Validation errors
    auto bad1 = agent.dispatch_tool_governed("update_steps", R"JSON({"steps":[{"title":"","status":"pending"}]})JSON");
    EXPECT_TRUE(bad1.is_error);
    auto bad2 = agent.dispatch_tool_governed("update_steps", R"JSON({"steps":[{"title":"Step","status":"bogus"}]})JSON");
    EXPECT_TRUE(bad2.is_error);

    // Valid update_steps call persists into SQLite session_kv
    auto ok = agent.dispatch_tool_governed(
        "update_steps",
        R"JSON({"steps":[
            {"title":"Investigate toolchain size levers","status":"done"},
            {"title":"Trim third-party library configs","status":"done"},
            {"title":"Switch release build flags","status":"in_progress"},
            {"title":"Verify tests and binary sizes","status":"pending"}
        ]})JSON");
    EXPECT_TRUE(!ok.is_error);
    EXPECT_EQ(agent.steps().size(), static_cast<size_t>(4));
    EXPECT_EQ(agent.steps()[2].status, proteus::StepStatus::InProgress);

    // Resuming the same session restores the checklist automatically!
    EXPECT_TRUE(store.append_message(sid, "user", R"({"text":"Plan it"})").ok());
    proteus::AgentLoop resumed(acfg, &http, &overlay, &store, &perms, &shells, nullptr, nullptr, &tracker);
    EXPECT_TRUE(resumed.init_session(sid).ok());
    EXPECT_EQ(resumed.steps().size(), static_cast<size_t>(4));
    EXPECT_EQ(resumed.steps()[0].title, std::string("Investigate toolchain size levers"));
    EXPECT_EQ(resumed.steps()[2].status, proteus::StepStatus::InProgress);

    // Render TUI with BOTH above-the-prompt steps strip AND below-the-prompt bg shell strip!
    tracker.register_shell("bg_steps_1", "make -j1 test", "test-suite", true, nullptr);
    proteus::tui::TuiContext tctx;
    tctx.agent = &resumed;
    tctx.bg_tracker = &tracker;
    proteus::tui::TuiApp app(tctx);
    app.set_steps_preview(resumed.steps(), "Targeting cosmopolitan build optimizations...");

    proteus::tui::CellBuffer buf;
    app.render_frame(buf, 110, 32);

    auto row_text = [&](int y) {
        std::string out;
        for (int x = 0; x < buf.cols(); ++x) {
            const auto& c = buf.at(x, y);
            if (!c.continuation) out += c.text;
        }
        return out;
    };

    int header_row = -1;
    int first_step_row = -1;
    int active_step_row = -1;
    int prompt_row = -1;
    int bg_row = -1;
    for (int y = 0; y < buf.rows() - 1; ++y) {
        std::string line = row_text(y);
        if (line.find("2/4 steps") != std::string::npos) header_row = y;
        if (line.find("└") != std::string::npos &&
            line.find("Investigate toolchain size levers") != std::string::npos) {
            first_step_row = y;
        }
        if (line.find("Switch release build flags") != std::string::npos) active_step_row = y;
        if (line.find("❯") != std::string::npos) prompt_row = y;
        if (line.find("$make -j1 test") != std::string::npos) bg_row = y;
    }

    EXPECT_TRUE(header_row >= 0);
    EXPECT_EQ(first_step_row, header_row + 1);
    EXPECT_TRUE(active_step_row > first_step_row);
    EXPECT_TRUE(prompt_row > active_step_row);
    EXPECT_TRUE(bg_row > prompt_row);
    EXPECT_TRUE(bg_row < buf.rows() - 1);

    // Ctrl+G hides step strip; Ctrl+G again shows it back
    proteus::tui::InputEvent ctrl_g;
    ctrl_g.kind = proteus::tui::InputEvent::Kind::Key;
    ctrl_g.key = proteus::tui::KeyCode::Char;
    ctrl_g.mods = proteus::tui::kModCtrl;
    ctrl_g.text = "g";
    EXPECT_TRUE(app.steps_visible());
    EXPECT_TRUE(app.handle_event(ctrl_g));
    EXPECT_TRUE(!app.steps_visible());
    EXPECT_TRUE(app.handle_event(ctrl_g));
    EXPECT_TRUE(app.steps_visible());

    // Post-goals lifecycle:
    // 1. All steps marked done collapses to a 1-line summary (no stale tree list)
    std::vector<proteus::PlanStep> all_done = {
        {"Step A", proteus::StepStatus::Done},
        {"Step B", proteus::StepStatus::Done},
    };
    app.set_steps_preview(all_done, "old stale reasoning");
    // Reset any manual force-expand by syncing fresh preview on a fresh TuiApp
    proteus::tui::TuiApp app_done(tctx);
    app_done.set_steps_preview(all_done, "old stale reasoning");
    app_done.render_frame(buf, 110, 32);
    int done_hdr_row = -1;
    bool saw_tree_row = false;
    for (int y = 0; y < buf.rows() - 1; ++y) {
        std::string line = row_text(y);
        if (line.find("2/2 steps") != std::string::npos) {
            done_hdr_row = y;
            EXPECT_TRUE(line.find("old stale reasoning") == std::string::npos);
        }
        if (line.find("└") != std::string::npos && line.find("Step A") != std::string::npos) {
            saw_tree_row = true;
        }
    }
    EXPECT_TRUE(done_hdr_row >= 0);
    EXPECT_TRUE(!saw_tree_row);

    // 2. Completing a turn with all steps done auto-clears AgentLoop::steps() and SQLite KV
    int port = 0;
    int srv = create_loopback_listener(port);
    EXPECT_TRUE(srv >= 0);
    std::thread server_thr([&]() {
        for (int i = 0; i < 2; ++i) {
            int c = accept_client(srv);
            if (c < 0) break;
            (void)recv_http_request(c);
            if (i == 0) {
                std::string sse =
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_us_done\",\"type\":\"function\",\"function\":{\"name\":\"update_steps\",\"arguments\":\"{\\\"steps\\\":[{\\\"title\\\":\\\"Ship fix\\\",\\\"status\\\":\\\"done\\\"}]}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n"
                    "data: [DONE]\n\n";
                send_sse_response(c, sse);
            } else {
                std::string sse =
                    "data: {\"choices\":[{\"delta\":{\"content\":\"All shipped!\"},\"finish_reason\":\"stop\"}]}\n\n"
                    "data: [DONE]\n\n";
                send_sse_response(c, sse);
            }
            close(c);
        }
        close(srv);
    });

    acfg.provider = proteus::ProviderKind::OpenAIChat;
    acfg.base_url = "http://127.0.0.1:" + std::to_string(port);
    acfg.api_key = "test-key";
    acfg.model = "test-model";
    proteus::AgentLoop done_agent(acfg, &http, &overlay, &store, &perms, &shells, nullptr, nullptr, &tracker);
    EXPECT_TRUE(done_agent.init_session().ok());
    std::string done_sid = done_agent.session_id();
    int cb_calls = 0;
    bool last_cb_empty = false;
    proteus::AgentCallbacks cbs;
    cbs.on_steps_updated = [&](const std::vector<proteus::PlanStep>& st) {
        ++cb_calls;
        last_cb_empty = st.empty();
    };
    auto tr = done_agent.run_turn("Finish the task", cbs);
    server_thr.join();
    EXPECT_TRUE(tr.ok());
    EXPECT_TRUE(cb_calls >= 2);
    EXPECT_TRUE(last_cb_empty);
    EXPECT_TRUE(done_agent.steps().empty());

    // Resuming that session does not resurrect the finished checklist
    proteus::AgentLoop resumed_done(acfg, &http, &overlay, &store, &perms, &shells, nullptr, nullptr, &tracker);
    EXPECT_TRUE(resumed_done.init_session(done_sid).ok());
    EXPECT_TRUE(resumed_done.steps().empty());
}

// --- Text That Isn't UTF-8 ---

const char* const kBad = "\xEF\xBF\xBD";  // U+FFFD, which stands for a byte that isn't UTF-8

TEST(outside_text_is_valid_utf8) {
    const std::string e_acute = "\xC3\xA9";
    std::string many_e;  // two bytes per character, so a cut at an odd offset splits one
    for (int i = 0; i < 40000; ++i) many_e += e_acute;

    // 1. One bad byte in a tool result: the next request, the saved row, the next prompt and the
    //    resumed session all work, and `read` tells the model that it changed the text.
    {
        ScriptedServer server({
            chat_tools({{"c1", "read", R"({"path":"legacy.txt"})"}}),
            chat_text("read it"),
            chat_text("still here"),
            chat_text("resumed"),
        });
        AgentRig rig("proteus_utf8", server.url());
        write_file_str(rig.ws + "/legacy.txt", "caf\xE9 au lait\r\nplain\r\n");
        auto agent = rig.agent();
        CHECK_CASE(agent->run_turn("Read legacy.txt", {}).ok(), "turn with a bad byte in a result");
        CHECK_CASE(is_valid_json(server.body(1)), "request after a bad byte in a result");
        CHECK_CASE(server.body(1).find("caf" + std::string(kBad) + " au lait") != std::string::npos,
                   "the rest of the line reaches the model");
        CHECK_CASE(server.body(1).find("not valid UTF-8") != std::string::npos,
                   "read says that it replaced bytes");
        // A prompt can hold bad bytes too.
        CHECK_CASE(agent->run_turn("caf\xE9?", {}).ok(), "prompt with a bad byte");
        CHECK_CASE(is_valid_json(server.body(2)), "request for a prompt with a bad byte");
        auto rows = rig.store.load_messages(agent->session_id());
        bool rows_ok = rows.ok() && rows.value->size() == 6;
        for (const auto& r : *rows.value) rows_ok = rows_ok && is_valid_json(r.content_json);
        CHECK_CASE(rows_ok, "every message is saved as valid JSON");
        auto resumed = rig.agent(agent->session_id());
        CHECK_CASE(resumed->messages().size() == 6, "every message is loaded again");
        CHECK_CASE(resumed->run_turn("go on", {}).ok(), "turn after resuming");
    }

    // 2. Every kind of tool output, including text that Proteus itself has to shorten.
    {
        AgentRig rig("proteus_utf8_tools", "http://127.0.0.1:9");
        write_file_str(rig.ws + "/legacy.txt", "caf\xE9 au lait\n");
        write_file_str(rig.ws + "/legacy.cpp", "int f\xE9() {\n    return 1;\n}\n");
        write_file_str(rig.ws + "/long.txt", "x" + many_e);
        auto agent = rig.agent();
        struct Case {
            const char* what;
            const char* tool;
            std::string args;
        };
        const Case cases[] = {
            {"grep hit", "grep", R"({"pattern":"au lait"})"},
            {"read outline", "read", R"({"path":"legacy.cpp","outline":true})"},
            {"shell output", "shell", R"({"command":"printf 'caf\\351 au lait'"})"},
            {"long shell output", "shell", R"({"command":"cat long.txt"})"},
            {"half a surrogate pair from a script", "code_exec",
             R"({"code":"return 'half: ' + '\\u{1F600}'.slice(0, 1);"})"},
            {"long script output", "code_exec", R"({"code":"return 'x' + '\\u00e9'.repeat(40000);"})"},
            {"long script log", "code_exec",
             R"({"code":"console.log('x' + '\\u00e9'.repeat(40000)); return 1;"})"},
            {"edit hint", "edit", R"({"path":"legacy.txt","target":"au  lait","replacement":"x"})"},
        };
        for (const auto& c : cases) {
            auto res = agent->dispatch_tool_governed(c.tool, c.args);
            CHECK_CASE(!res.output.empty() && is_sendable(res.output), c.what);
        }
        // The audit log keeps the first 512 bytes of each result; one bad row broke every query.
        auto q = agent->dispatch_tool_governed(
            "code_exec",
            R"({"code":"return await session.query('SELECT result_summary FROM tool_audit');"})");
        CHECK_CASE(!q.is_error && is_sendable(q.output), "session.query over the audit log: " + q.output.substr(0, 90));
    }

    // 3. Background output arrives in pieces that can end inside a character.
    {
        proteus::BackgroundTracker tracker;
        tracker.register_shell("bg_utf8", "run", "", true, nullptr);
        tracker.append_output("bg_utf8", "caf\xC3");
        tracker.append_output("bg_utf8", "\xA9 ok\ncaf\xE9 bad\n");
        tracker.append_output("bg_utf8", "x" + many_e.substr(0, 9001));  // one long, open line
        tracker.append_output("bg_utf8", many_e.substr(1, 401) + "\n");
        tracker.finish_item("bg_utf8", proteus::BgItemState::Completed, 0, "", "x" + many_e + "x");
        auto snap = tracker.get_snapshot("bg_utf8");
        auto detail = proteus::BackgroundTracker::format_item_detail(*snap.value, 100);
        CHECK_CASE(is_sendable(detail), "background task details");
        CHECK_CASE(detail.find("caf" + e_acute + " ok") != std::string::npos,
                   "a character that arrives in two pieces stays whole");
        CHECK_CASE(is_sendable(proteus::BackgroundTracker::format_events_note(tracker.drain_pending_events())),
                   "background completion note");
        CHECK_CASE(is_sendable(*tracker.get_output("bg_utf8", 1000).value), "end of the output");
    }

    // 4. Hooks: a decision with a bad byte still counts, and reasons and results are clean.
    {
        proteus::HookEngine hooks;
        auto add = [&](const char* matcher, const char* command) {
            proteus::ShellHookSpec spec;
            spec.event = proteus::HookEvent::PreToolUse;
            spec.matcher = matcher;
            spec.command = command;
            spec.exec_mode = proteus::HookExecMode::Shell;
            hooks.add_shell_hook(spec);
        };
        if (!skip_on_windows("needs /bin/sh")) {
            hooks.set_shell("/bin/sh");
            add("json", R"(cat >/dev/null; printf '{"decision":"deny","reason":"caf\351"}')");
            add("exit2", R"(cat >/dev/null; printf 'caf\351' >&2; exit 2)");
            for (const char* tool : {"json", "exit2"}) {
                auto out = hooks.fire(proteus::HookEvent::PreToolUse, "{}", tool);
                CHECK_CASE(out.action == proteus::HookAction::Deny && is_sendable(out.reason) &&
                               out.reason.find("caf") != std::string::npos,
                           std::string("hook that denies with a bad byte: ") + tool);
            }
        }
        CHECK_CASE(hooks.load_js_plugin_source("half", R"JS(
            export default function (agent) {
              agent.on("PostToolUse", () => ({ updatedOutput: "half: " + "\u{1F600}".slice(0, 1) }));
            })JS").ok(), "plugin loads");
        auto post = hooks.fire(proteus::HookEvent::PostToolUse, "{}", "any");
        CHECK_CASE(post.updated_output.has_value() && is_sendable(*post.updated_output),
                   "plugin that returns half a surrogate pair");
    }

    // 5. Instruction files and skills: old encodings, UTF-16 from PowerShell, and both size limits.
    {
        const std::string text = "# Regeln\nGr\xC3\xBC\xC3\x9F" "e \xF0\x9F\x98\x80\n";
        std::string utf16le, utf16be;
        for (char16_t u : std::u16string(u"\uFEFF# Regeln\nGr\u00FC\u00DFe \U0001F600\n")) {
            char lo = static_cast<char>(u & 0xFF), hi = static_cast<char>(u >> 8);
            utf16le += {lo, hi};
            utf16be += {hi, lo};
        }
        struct Case {
            const char* what;
            std::string content;
            std::string expect;
        };
        const Case cases[] = {
            {"Windows-1252", "Gr\xFC\xDF" "e", "Gr" + std::string(kBad) + kBad + "e"},
            {"UTF-16LE", utf16le, proteus::trim(text)},
            {"UTF-16BE", utf16be, proteus::trim(text)},
            {"cut at 32 KB", "x" + many_e, ""},
        };
        for (const auto& c : cases) {
            std::string dir = make_temp_dir("proteus_utf8_inst");
            write_file_str(dir + "/AGENTS.md", c.content);
            auto files = proteus::OverlayFS("", "", "").load_instruction_files(dir);
            CHECK_CASE(files.size() == 1 && is_sendable(files[0].content) &&
                           (c.expect.empty() || files[0].content == c.expect),
                       std::string("AGENTS.md: ") + c.what);
        }
        // Two files of 32 KB leave less than the third one needs.
        std::string root = make_temp_dir("proteus_utf8_total");
        proteus::ensure_dir_recursive(root + "/.git");
        proteus::ensure_dir_recursive(root + "/a/b");
        write_file_str(root + "/AGENTS.md", many_e.substr(0, 32000));
        write_file_str(root + "/a/AGENTS.md", many_e.substr(0, 32000));
        write_file_str(root + "/a/b/AGENTS.md", "x" + many_e.substr(0, 9000));
        auto files = proteus::OverlayFS("", "", "").load_instruction_files(root + "/a/b");
        CHECK_CASE(files.size() == 3 && is_sendable(files.back().content), "AGENTS.md: cut at 64 KB in total");

        auto skill = proteus::parse_skill_markdown("---\nname: legacy\ndescription: caf\xE9\n---\nna\xEFve\n",
                                                   "legacy", "x/SKILL.md", "x", proteus::Layer::Project);
        CHECK_CASE(skill.ok() && is_sendable(skill.value->description) && is_sendable(skill.value->body),
                   "skill");
    }

    // 6. A request that can't be encoded is an error, for every protocol. It is never empty.
    for (auto kind : {proteus::ProviderKind::Anthropic, proteus::ProviderKind::OpenAIChat,
                      proteus::ProviderKind::OpenAIResponses, proteus::ProviderKind::Gemini}) {
        proteus::CompletionRequest creq;
        creq.provider = kind;
        creq.model = "mock";
        creq.messages.push_back(make_text_msg(proteus::Role::User, "caf\xE9"));
        CHECK_CASE(!proteus::build_provider_http_request(creq).ok(),
                   std::string("unencodable request: ") + proteus::provider_kind_name(kind));
        creq.messages = {make_text_msg(proteus::Role::User, "hi")};
        creq.prompt_cache_key = "x" + many_e.substr(0, 200);
        CHECK_CASE(proteus::build_provider_http_request(creq).ok(), "long session ID");
    }

    // 7. Compaction shortens tool results before it sends them.
    {
        ScriptedServer server({chat_text("SUMMARY")});
        AgentRig rig("proteus_utf8_compact", server.url());
        rig.cfg.context_window = 9000;
        auto agent = rig.agent();
        std::string sid = agent->session_id();
        for (int i = 0; i < 4; ++i) {
            proteus::Message call = make_text_msg(proteus::Role::Assistant, "");
            call.tool_calls.push_back({"c" + std::to_string(i), "read", "{}", ""});
            proteus::Message result;
            result.role = proteus::Role::Tool;
            result.tool_results.push_back({"c" + std::to_string(i), "read", "x" + many_e.substr(0, 20000), false});
            (void)rig.store.append_message(sid, "user", R"({"text":"go"})");
            (void)rig.store.append_message(sid, "assistant", proteus::serialize_message_json(call));
            (void)rig.store.append_message(sid, "tool", proteus::serialize_message_json(result));
        }
        auto res = rig.agent(sid)->compact();
        CHECK_CASE(res.ok() && res.value->summary_text == "SUMMARY" && is_valid_json(server.body(0)) &&
                       server.body(0).find("bytes left out") != std::string::npos,
                   "compaction request");
    }

    // 8. serve-mcp answers with valid JSON.
    {
        std::string ws = make_temp_dir("proteus_utf8_mcp");
        proteus::ensure_dir_recursive(ws + "/.proteus/skills/legacy");
        write_file_str(ws + "/legacy.txt", "caf\xE9 au lait\n");
        write_file_str(ws + "/.proteus/skills/legacy/SKILL.md", "---\nname: legacy\n---\nna\xEFve\n");
        proteus::OverlayFS overlay("", "", ws + "/.proteus");
        proteus::HttpClient http;
        proteus::PermissionEngine perms;
        perms.load_defaults(ws);
        proteus::McpServerOptions opts;
        opts.workspace_dir = ws;
        proteus::McpServer srv(opts, &overlay, &http, &perms, nullptr);
        for (const char* req : {
                 R"({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","arguments":{"path":"legacy.txt"}}})",
                 R"({"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"proteus://skill/legacy"}})"}) {
            CHECK_CASE(is_valid_json(srv.handle_message_json(req)), std::string("serve-mcp reply to ") + req);
        }
    }

    // 9. Up and Down in the composer land between characters.
    {
        using namespace proteus::tui;
        proteus::OverlayFS overlay("/zip", "", "");
        proteus::PermissionEngine perms;
        TuiContext ctx;
        ctx.overlay = &overlay;
        ctx.permissions = &perms;
        const std::string e5 = many_e.substr(0, 10);
        struct Case {
            const char* what;
            std::string text;
            std::vector<KeyCode> keys;
        };
        const Case cases[] = {
            {"Up", e5 + "\nabcde", {KeyCode::Up}},
            {"Down", "abc\n" + e5, {KeyCode::Up, KeyCode::Down}},
        };
        for (const auto& c : cases) {
            TuiApp app(ctx);
            InputEvent ev;
            ev.kind = InputEvent::Kind::Paste;
            ev.text = c.text;
            (void)app.handle_event(ev);
            ev.kind = InputEvent::Kind::Key;
            ev.text.clear();
            for (KeyCode k : c.keys) {
                ev.key = k;
                (void)app.handle_event(ev);
            }
            ev.key = KeyCode::Char;
            ev.text = "X";
            (void)app.handle_event(ev);
            CHECK_CASE(app.composer_text().size() == c.text.size() + 1 && is_sendable(app.composer_text()),
                       std::string("typing after ") + c.what);
        }
    }

    // 10. An MCP server that sends a bad byte: the call is answered, not dropped.
    {
        proteus::McpServerConfig cfg = mock_mcp_server_config();
        proteus::HttpClient http;
        proteus::McpClient client(cfg, &http, nullptr);
        CHECK_CASE(client.connect().ok(), "mock MCP server");
        for (const char* tool : {"latin1", "half_emoji"}) {
            auto res = client.call_tool(tool, "{}");
            CHECK_CASE(res.ok() && res.value->text == "caf" + std::string(kBad),
                       std::string("MCP result: ") + tool);
        }
    }
}

// --- Interrupted Tools ---

// The rules that the provider APIs enforce on a conversation: each tool call has one result before
// anything else follows, and no assistant message is empty. Returns the first problem in a request.
std::string history_problem(proteus::ProviderKind kind, const std::string& body) {
    yyjson_doc* doc = yyjson_read(body.data(), body.size(), 0);
    if (!doc) return "not JSON";
    std::string problem;
    std::vector<std::string> open_calls;
    auto fail = [&](const std::string& what) {
        if (problem.empty()) problem = what;
    };
    auto str = [](yyjson_val* obj, const char* key) -> std::string {
        const char* s = yyjson_get_str(yyjson_obj_get(obj, key));
        return s ? s : "";
    };
    auto on_result = [&](const std::string& id) {
        auto it = std::find(open_calls.begin(), open_calls.end(), id);
        if (it == open_calls.end()) fail("result without a call: " + id);
        else open_calls.erase(it);
    };
    auto on_text = [&](bool assistant, const std::string& text) {
        if (!open_calls.empty()) fail("call without a result: " + open_calls.front());
        if (assistant && text.empty()) fail("empty assistant message");
    };

    yyjson_val* root = yyjson_doc_get_root(doc);
    yyjson_val *msg = nullptr, *part = nullptr;
    size_t i = 0, n = 0, j = 0, m = 0;
    switch (kind) {
        case proteus::ProviderKind::Anthropic:
            yyjson_arr_foreach(yyjson_obj_get(root, "messages"), i, n, msg) {
                bool assistant = str(msg, "role") == "assistant";
                yyjson_val* content = yyjson_obj_get(msg, "content");
                if (yyjson_arr_size(content) == 0) on_text(assistant, str(msg, "content"));
                yyjson_arr_foreach(content, j, m, part) {
                    std::string type = str(part, "type");
                    if (type == "tool_use") open_calls.push_back(str(part, "id"));
                    else if (type == "tool_result") on_result(str(part, "tool_use_id"));
                    else on_text(assistant, str(part, "text"));
                }
            }
            break;
        case proteus::ProviderKind::OpenAIChat:
            yyjson_arr_foreach(yyjson_obj_get(root, "messages"), i, n, msg) {
                std::string role = str(msg, "role"), text = str(msg, "content");
                yyjson_val* calls = yyjson_obj_get(msg, "tool_calls");
                if (role == "tool") on_result(str(msg, "tool_call_id"));
                else if (!text.empty() || !calls) on_text(role == "assistant", text);
                yyjson_arr_foreach(calls, j, m, part) open_calls.push_back(str(part, "id"));
            }
            break;
        case proteus::ProviderKind::OpenAIResponses:
            yyjson_arr_foreach(yyjson_obj_get(root, "input"), i, n, msg) {
                std::string type = str(msg, "type");
                if (type == "function_call") open_calls.push_back(str(msg, "call_id"));
                else if (type == "function_call_output") on_result(str(msg, "call_id"));
                else on_text(str(msg, "role") == "assistant", str(msg, "content"));
            }
            break;
        case proteus::ProviderKind::Gemini:
            yyjson_arr_foreach(yyjson_obj_get(root, "contents"), i, n, msg) {
                yyjson_arr_foreach(yyjson_obj_get(msg, "parts"), j, m, part) {
                    if (yyjson_val* call = yyjson_obj_get(part, "functionCall")) open_calls.push_back(str(call, "id"));
                    else if (yyjson_val* res = yyjson_obj_get(part, "functionResponse")) on_result(str(res, "id"));
                    else on_text(str(msg, "role") == "model", str(part, "text"));
                }
            }
            break;
    }
    if (!open_calls.empty()) fail("call without a result: " + open_calls.front());
    yyjson_doc_free(doc);
    return problem;
}

// A complete reply that is just a text, in the given protocol.
std::string text_reply(proteus::ProviderKind kind, const std::string& text) {
    const std::string t = json_quote(text);
    switch (kind) {
        case proteus::ProviderKind::Anthropic:
            return sse_http("data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":" + t +
                            "}}\n\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n"
                            "data: {\"type\":\"message_stop\"}\n\n");
        case proteus::ProviderKind::OpenAIChat: return chat_text(text);
        case proteus::ProviderKind::OpenAIResponses:
            return sse_http("data: {\"type\":\"response.output_text.delta\",\"delta\":" + t + "}\n\n"
                            "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n");
        case proteus::ProviderKind::Gemini:
            return sse_http("data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":" + t +
                            "}]},\"finishReason\":\"STOP\"}]}\n\n");
    }
    return "";
}

std::string dump_history(const std::vector<proteus::Message>& messages) {
    std::string out;
    for (const auto& m : messages) {
        out += std::to_string(static_cast<int>(m.role)) + proteus::serialize_message_json(m) + "\n";
    }
    return out;
}

// What another Proteus would load if this one were killed right now. Reads a copy of the files:
// on Windows, two connections to one database in the same process can lock each other out for good.
std::vector<proteus::Message> history_on_disk(const AgentRig& rig, const std::string& session_id) {
    const std::string db = rig.ws + "/state.db", copy = rig.ws + "/copy.db";
    for (const char* suffix : {"-journal", "", "-wal", "-shm"}) (void)unlink((copy + suffix).c_str());
    for (const char* suffix : {"-journal", "", "-wal"}) {
        if (file_exists(db + suffix)) write_file_str(copy + suffix, read_file_str(db + suffix));
    }
    proteus::Store store;
    (void)store.open(copy);
    proteus::AgentLoop other(rig.cfg, nullptr, nullptr, &store, nullptr, nullptr, nullptr);
    (void)other.init_session(session_id);
    return other.messages();
}

TEST(interrupted_tools_keep_the_session_usable) {
    using proteus::Message;
    using proteus::Role;

    // 1. Sessions that 0.7.1 left behind load and go on, with every provider: killed during a tool,
    //    a result with a bad byte (saved as an empty row), an empty reply, a result without a call.
    for (auto kind : {proteus::ProviderKind::Anthropic, proteus::ProviderKind::OpenAIChat,
                      proteus::ProviderKind::OpenAIResponses, proteus::ProviderKind::Gemini}) {
        const std::string name = proteus::provider_kind_name(kind);
        ScriptedServer server({text_reply(kind, "still here")});
        AgentRig rig("proteus_broken_session", server.url());
        rig.cfg.provider = kind;
        std::string sid = rig.store.create_session(rig.ws, name, "mock").value->id;
        const std::vector<std::pair<const char*, const char*>> rows = {
            {"user", R"({"text":"one"})"},
            {"assistant", R"({"text":"two tools","tool_calls":[{"id":"c1","name":"read","args_json":"{}"},{"id":"c2","name":"write","args_json":"{}"}]})"},
            {"tool", R"({"tool_results":[{"tool_call_id":"c1","tool_name":"read","content":"FIRST RESULT","is_error":false}]})"},
            {"user", R"({"text":"two"})"},
            {"assistant", R"({"tool_calls":[{"id":"c3","name":"read","args_json":"{}"}]})"},
            {"tool", ""},
            {"assistant", "{}"},
            {"user", R"({"text":"three"})"},
            {"tool", R"({"tool_results":[{"tool_call_id":"gone","tool_name":"read","content":"ORPHAN","is_error":false}]})"},
            {"assistant", R"({"tool_calls":[{"id":"c4","name":"shell","args_json":"{}"}]})"},
        };
        for (const auto& [role, content] : rows) (void)rig.store.append_message(sid, role, content);
        auto agent = rig.agent(sid);
        auto res = agent->run_turn("go on", {});
        CHECK_CASE(res.ok() && res.value->final_text == "still here", name + ": the session goes on");
        CHECK_CASE(history_problem(kind, server.body(0)).empty(),
                   name + ": " + history_problem(kind, server.body(0)));
        CHECK_CASE(server.body(0).find("FIRST RESULT") != std::string::npos &&
                       server.body(0).find("ORPHAN") == std::string::npos,
                   name + ": results that belong to a call are kept, others are not");
        CHECK_CASE(server.body(0).find("may have partly run") != std::string::npos,
                   name + ": the model learns that a call was interrupted");
        CHECK_CASE(dump_history(history_on_disk(rig, sid)) == dump_history(agent->messages()),
                   name + ": loading the session again gives the same history");
    }

    // 2. Esc between two tools: the first result is kept, the second call is marked, and the next
    //    prompt works. Meanwhile, the first result is on disk while the second tool runs.
    {
        ScriptedServer server({
            chat_tools({{"c1", "write", R"({"path":"a.txt","content":"A"})"},
                        {"c2", "write", R"({"path":"b.txt","content":"B"})"},
                        {"c3", "write", R"({"path":"c.txt","content":"C"})"}}),
            chat_text("still here"),
        });
        AgentRig rig("proteus_esc", server.url());
        auto agent = rig.agent();
        std::vector<Message> during_c2;
        bool cancelled = false;
        proteus::AgentCallbacks cbs;
        cbs.should_cancel = [&]() { return cancelled; };
        cbs.on_tool_start = [&](const proteus::ToolCall& tc) {
            if (tc.id == "c2") during_c2 = history_on_disk(rig, agent->session_id());
        };
        cbs.on_tool_end = [&](const proteus::ToolCall& tc, const proteus::ToolExecutionResult&) {
            if (tc.id == "c2") cancelled = true;
        };
        CHECK_CASE(!agent->run_turn("write three files", cbs).ok(), "Esc ends the turn");
        CHECK_CASE(during_c2.size() == 3 && during_c2[2].tool_results.size() == 3 &&
                       during_c2[2].tool_results[0].content.starts_with("Wrote 1 bytes") &&
                       during_c2[2].tool_results[1].content.find("may have partly run") != std::string::npos,
                   "the first result is on disk while the second tool runs");
        CHECK_CASE(proteus::OverlayFS::read_raw_file(rig.ws + "/b.txt").ok() &&
                       !proteus::OverlayFS::read_raw_file(rig.ws + "/c.txt").ok(),
                   "Esc stops before the third tool");
        CHECK_CASE(dump_history(history_on_disk(rig, agent->session_id())) == dump_history(agent->messages()),
                   "Esc: the history on disk is the one in memory");
        cancelled = false;
        CHECK_CASE(agent->run_turn("go on", cbs).ok(), "the prompt after Esc");
        const auto& msgs = agent->messages();
        CHECK_CASE(history_problem(rig.cfg.provider, server.body(1)).empty(),
                   "after Esc: " + history_problem(rig.cfg.provider, server.body(1)));
        CHECK_CASE(msgs.size() == 5 && msgs[2].tool_results.size() == 3 && !msgs[2].tool_results[1].is_error &&
                       msgs[2].tool_results[2].is_error &&
                       msgs[2].tool_results[2].content.find("did not run") != std::string::npos,
                   "Esc: finished calls keep their result, the rest are marked");
    }

    // 3. Calls that run at the same time: a quick result is on disk before the slow call ends.
    {
        ScriptedServer server({
            chat_tools({{"c1", "read", R"({"path":"a.txt"})"},
                        {"c2", "code_exec", R"({"code":"const t = Date.now(); while (Date.now() - t < 1500) {} return 'slow';"})"}}),
            chat_text("done"),
        });
        AgentRig rig("proteus_parallel_save", server.url());
        write_file_str(rig.ws + "/a.txt", "QUICK\n");
        auto agent = rig.agent();
        std::atomic<bool> ended{false};
        std::atomic<bool> saved_early{false};
        std::thread watcher([&]() {
            while (!ended.load() && !saved_early.load()) {
                auto h = history_on_disk(rig, agent->session_id());
                if (!ended.load() && h.size() == 3 && h[2].tool_results.size() == 2 &&
                    h[2].tool_results[0].content.find("QUICK") != std::string::npos &&
                    h[2].tool_results[1].is_error) {
                    saved_early.store(true);
                }
                usleep(30000);
            }
        });
        proteus::AgentCallbacks cbs;
        cbs.on_tool_end = [&](const proteus::ToolCall&, const proteus::ToolExecutionResult&) { ended.store(true); };
        CHECK_CASE(agent->run_turn("go", cbs).ok(), "turn with a parallel batch");
        ended.store(true);
        watcher.join();
        CHECK_CASE(saved_early.load(), "a quick result is on disk while a slow call runs");
        auto rows = rig.store.load_messages(agent->session_id());
        CHECK_CASE(rows.value->size() == 4, "early saves don't add rows");
        CHECK_CASE(dump_history(history_on_disk(rig, agent->session_id())) == dump_history(agent->messages()),
                   "parallel batch: the history on disk is the one in memory");
    }

    // 4. repair_history: results follow the order of the calls, one for each, and repairing twice
    //    changes nothing.
    {
        Message calls = make_text_msg(Role::Assistant, "");
        calls.tool_calls = {{"a", "read", "{}", ""}, {"b", "read", "{}", ""}, {"a", "read", "{}", ""}};
        Message res1, res2;
        res1.role = res2.role = Role::Tool;
        res1.tool_results = {{"b", "read", "B", false}, {"a", "read", "A1", false}};
        res2.tool_results = {{"a", "read", "A2", false}, {"a", "read", "A3", false}};
        std::vector<Message> h = {make_text_msg(Role::User, "u"), calls, res1, res2,
                                  make_text_msg(Role::Assistant, " \n"), make_text_msg(Role::User, "v")};
        proteus::repair_history(h);
        CHECK_CASE(h.size() == 4 && h[2].tool_results.size() == 3 && h[2].tool_results[0].content == "A1" &&
                       h[2].tool_results[1].content == "B" && h[2].tool_results[2].content == "A2",
                   "one result per call, in the order of the calls");
        std::string once = dump_history(h);
        proteus::repair_history(h);
        CHECK_CASE(dump_history(h) == once, "repairing twice changes nothing");
    }
}

// --- Replies That Are Cut Off ---

// The events of a reply in each provider's protocol: a piece of text, a tool call that isn't closed,
// and the end of the reply, either normal or at the output limit.
std::string reply_text(proteus::ProviderKind kind, const std::string& text) {
    const std::string t = json_quote(text);
    switch (kind) {
        case proteus::ProviderKind::Anthropic:
            return "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":" + t + "}}\n\n";
        case proteus::ProviderKind::OpenAIChat: return "data: {\"choices\":[{\"delta\":{\"content\":" + t + "}}]}\n\n";
        case proteus::ProviderKind::OpenAIResponses:
            return "data: {\"type\":\"response.output_text.delta\",\"delta\":" + t + "}\n\n";
        case proteus::ProviderKind::Gemini:
            return "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":" + t + "}]}}]}\n\n";
    }
    return "";
}

std::string reply_call(proteus::ProviderKind kind, const std::string& id, const std::string& name,
                       const std::string& args) {
    const std::string i = json_quote(id), n = json_quote(name), a = json_quote(args);
    switch (kind) {
        case proteus::ProviderKind::Anthropic:
            return "data: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"tool_use\",\"id\":" + i +
                   ",\"name\":" + n + "}}\n\ndata: {\"type\":\"content_block_delta\",\"delta\":"
                   "{\"type\":\"input_json_delta\",\"partial_json\":" + a + "}}\n\n";
        case proteus::ProviderKind::OpenAIChat:
            return "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":" + i +
                   ",\"function\":{\"name\":" + n + ",\"arguments\":" + a + "}}]}}]}\n\n";
        case proteus::ProviderKind::OpenAIResponses:
            return "data: {\"type\":\"response.output_item.added\",\"item\":{\"type\":\"function_call\",\"call_id\":" + i +
                   ",\"name\":" + n + "}}\n\ndata: {\"type\":\"response.function_call_arguments.delta\",\"delta\":" + a + "}\n\n";
        case proteus::ProviderKind::Gemini:  // sends calls in one piece
            return "data: {\"candidates\":[{\"content\":{\"parts\":[{\"functionCall\":{\"id\":" + i + ",\"name\":" + n +
                   ",\"args\":" + args + "}}]}}]}\n\n";
    }
    return "";
}

std::string reply_end(proteus::ProviderKind kind, bool at_limit) {
    switch (kind) {
        case proteus::ProviderKind::Anthropic:
            return std::string("data: {\"type\":\"content_block_stop\"}\n\ndata: {\"type\":\"message_delta\",\"delta\":"
                               "{\"stop_reason\":\"") + (at_limit ? "max_tokens" : "end_turn") +
                   "\"}}\n\ndata: {\"type\":\"message_stop\"}\n\n";
        case proteus::ProviderKind::OpenAIChat:
            return std::string("data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"") +
                   (at_limit ? "length" : "stop") + "\"}]}\n\ndata: [DONE]\n\n";
        case proteus::ProviderKind::OpenAIResponses:
            return at_limit ? "data: {\"type\":\"response.incomplete\",\"response\":{\"status\":\"incomplete\","
                              "\"incomplete_details\":{\"reason\":\"max_output_tokens\"}}}\n\n"
                            : "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n";
        case proteus::ProviderKind::Gemini:
            return std::string("data: {\"candidates\":[{\"finishReason\":\"") + (at_limit ? "MAX_TOKENS" : "STOP") +
                   "\"}]}\n\n";
    }
    return "";
}

// Runs the checks for one provider and returns the ones that failed.
std::vector<std::string> cut_reply_problems(proteus::ProviderKind kind) {
    using proteus::Message;
    const std::string name = proteus::provider_kind_name(kind);
    const bool gemini = kind == proteus::ProviderKind::Gemini;
    const std::string args = R"({"path":"a.txt","content":"A"})";
    const std::string half_args = args.substr(0, 20);
    std::vector<std::string> failed;
    auto check = [&](bool ok, const std::string& what) {
        if (!ok) failed.push_back(name + ": " + what);
    };
    struct Rig : AgentRig {
        Rig(const ScriptedServer& s, proteus::ProviderKind k) : AgentRig("proteus_cut", s.url()) { cfg.provider = k; }
        bool wrote() const { return proteus::OverlayFS::read_raw_file(ws + "/a.txt").ok(); }
    };

    // The connection is lost after some text: the body is shorter than declared, or the end event is
    // missing. The text stays in the history, and the next prompt works.
    for (size_t missing : {size_t(500), size_t(0)}) {
        ScriptedServer server({sse_http(reply_text(kind, "The fix is"), missing), text_reply(kind, "continued")});
        Rig rig(server, kind);
        auto agent = rig.agent();
        auto res = agent->run_turn("go", {});
        check(!res.ok() && res.error->code == proteus::kErrConnectionLost, "a lost connection is an error");
        check(server.count() == 1, "no retry after text was shown");
        const auto& h = agent->messages();
        check(h.size() == 2 && h[1].text.starts_with("The fix is") && h[1].text.find("cut off") != std::string::npos,
              "the partial text is kept and marked");
        check(dump_history(history_on_disk(rig, agent->session_id())) == dump_history(h), "the partial text is saved");
        auto next = agent->run_turn("go on", {});
        check(next.ok() && next.value->final_text == "continued" && history_problem(kind, server.body(1)).empty() &&
                  server.body(1).find("The fix is") != std::string::npos,
              "the next prompt works");
    }
    // Lost before anything was shown: tried again.
    {
        const bool anthropic = kind == proteus::ProviderKind::Anthropic;
        ScriptedServer server({sse_http(anthropic ? "data: {\"type\":\"message_start\",\"message\":{\"usage\":"
                                                    "{\"input_tokens\":7}}}\n\n" : "", 500),
                               text_reply(kind, "second try")});
        Rig rig(server, kind);
        int usage_events = 0;
        proteus::AgentCallbacks cbs;
        cbs.on_raw_event = [&](const proteus::StreamEvent& ev) {
            if (ev.kind == proteus::StreamEventKind::Usage) ++usage_events;
        };
        auto res = rig.agent()->run_turn("go", cbs);
        check(res.ok() && res.value->final_text == "second try" && server.count() == 2, "retry if nothing was shown");
        check(usage_events == 0, "events of the lost reply aren't reported");
    }
    // A tool call never runs if the reply isn't complete, even if the call itself seems to be.
    for (const std::string& a : {half_args, args}) {
        if (gemini && a == half_args) continue;
        ScriptedServer server({sse_http(reply_call(kind, "c1", "write", a), 500)});
        Rig rig(server, kind);
        auto agent = rig.agent();
        auto res = agent->run_turn("go", {});
        check(!res.ok() && res.error->code == proteus::kErrConnectionLost && !rig.wrote(),
              "a tool call in a lost reply doesn't run");
        check(agent->messages().size() == 1, "a tool call in a lost reply isn't kept");
    }
    // The end event has arrived: the answer is complete, even if the server drops the connection.
    {
        ScriptedServer server({sse_http(reply_text(kind, "done") + reply_end(kind, false), 500)});
        Rig rig(server, kind);
        auto res = rig.agent()->run_turn("go", {});
        check(res.ok() && res.value->final_text == "done" && proteus::turn_problem(res).message.empty(),
              "a reply with its end event is complete");
    }
    // Output limit in a text.
    {
        ScriptedServer server({sse_http(reply_text(kind, "The first part") + reply_end(kind, true)),
                               text_reply(kind, "the rest")});
        Rig rig(server, kind);
        auto agent = rig.agent();
        auto res = agent->run_turn("go", {});
        check(res.ok() && res.value->final_text == "The first part" &&
                  proteus::turn_problem(res).kind == "output_limit",
              "an answer that reached the output limit is marked");
        res = agent->run_turn("go on", {});
        check(res.ok() && proteus::turn_problem(res).message.empty() &&
                  server.body(1).find("The first part") != std::string::npos,
              "the answer after it isn't marked");
    }
    if (gemini) return failed;

    // Output limit inside a tool call: it doesn't run, and the model is told to split the work.
    const std::string cut = sse_http(reply_text(kind, "Writing.") + reply_call(kind, "c1", "write", half_args) +
                                     reply_end(kind, true));
    {
        ScriptedServer server({cut, text_reply(kind, "in parts")});
        Rig rig(server, kind);
        std::vector<std::string> notices;
        proteus::AgentCallbacks cbs;
        cbs.on_notice = [&](const std::string& n) { notices.push_back(n); };
        auto res = rig.agent()->run_turn("go", cbs);
        check(res.ok() && res.value->final_text == "in parts" && proteus::turn_problem(res).message.empty(),
              "the turn goes on after a cut tool call");
        check(!rig.wrote() && res.value->tool_calls_executed == 0, "a cut tool call doesn't run");
        check(notices.size() == 1 && notices[0].find("output limit") != std::string::npos, "the user is warned");
        check(history_problem(kind, server.body(1)).empty() &&
                  server.body(1).find("Split the work") != std::string::npos,
              "the model is told to split the work");
    }
    {
        ScriptedServer server({cut, cut, cut, text_reply(kind, "too late")});
        Rig rig(server, kind);
        auto res = rig.agent()->run_turn("go", {});
        check(!res.ok() && proteus::turn_problem(res).kind == "output_limit" && server.count() == 3 && !rig.wrote(),
              "three cut tool calls in a row end the turn");
    }
    // A complete call before the cut one runs.
    {
        ScriptedServer server({sse_http(reply_call(kind, "c1", "write", args) + reply_call(kind, "c2", "write", half_args) +
                                        reply_end(kind, true)),
                               text_reply(kind, "ok")});
        Rig rig(server, kind);
        auto agent = rig.agent();
        auto res = agent->run_turn("go", {});
        check(res.ok() && rig.wrote() && res.value->tool_calls_executed == 1, "a complete call before the cut runs");
        check(agent->messages().size() == 4 && agent->messages()[1].tool_calls.size() == 1 &&
                  history_problem(kind, server.body(1)).empty() &&
                  server.body(1).find("Split the work") != std::string::npos,
              "the cut call after a complete one is reported");
    }
    return failed;
}

struct CliRun {
    int code = -1;
    std::string out, err;
};

// Runs the program like a user would, with its files in `ws`.
CliRun run_proteus_cli(const std::string& ws, const std::string& url, const std::string& extra_args) {
    const std::string cmd = "HOME='" + ws + "' XDG_CONFIG_HOME='" + ws + "' sh '" + program_to_test() + "' --print go -C '" + ws +
                            "' --provider anthropic --base-url " + url + " --api-key x --model mock --no-mcp " +
                            extra_args + " >'" + ws + "/out.txt' 2>'" + ws + "/err.txt' </dev/null";
    CliRun run;
    int st = std::system(cmd.c_str());
    if (WIFEXITED(st)) run.code = WEXITSTATUS(st);
    run.out = proteus::OverlayFS::read_raw_file(ws + "/out.txt").value.value_or("");
    run.err = proteus::OverlayFS::read_raw_file(ws + "/err.txt").value.value_or("");
    return run;
}

TEST(cut_replies_are_reported) {
    using Kind = proteus::ProviderKind;

    // 1. Every provider: lost connections and the output limit.
    {
        const Kind kinds[] = {Kind::Anthropic, Kind::OpenAIChat, Kind::OpenAIResponses, Kind::Gemini};
        std::vector<std::string> failed[4];
        std::vector<std::thread> threads;
        for (int i = 0; i < 4; ++i) threads.emplace_back([&, i]() { failed[i] = cut_reply_problems(kinds[i]); });
        for (auto& t : threads) t.join();
        for (const auto& list : failed) {
            for (const auto& what : list) CHECK_CASE(false, what);
        }
    }

    // 2. HTTP: a body that is shorter than declared is an error, for every request.
    {
        const std::string ok = "HTTP/1.1 200 OK\r\nConnection: close\r\n";
        ScriptedServer server({
            ok + "Content-Length: 500\r\n\r\nhello",
            ok + "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
            ok + "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n",  // complete but for the last line break
            ok + "\r\nhello",                                              // ends with the connection
        });
        proteus::HttpClient http;
        std::string got;
        for (int i = 0; i < 4; ++i) {
            proteus::HttpRequest req;
            req.url = server.url();
            auto res = http.request(req);
            got += res.ok() ? "[" + res.value->body + "]" : "error,";
        }
        CHECK_CASE(got == "error,error,[hello][hello]", "HTTP bodies: " + got);
    }

    // 3. HTTP 200 with something that isn't a reply, such as a login page: a clear error at once.
    //    An HTTP error stays one, even if its body is cut.
    {
        const std::string page = "<html><title>Sign in</title></html>";
        ScriptedServer server({
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: " + std::to_string(page.size()) +
                "\r\nConnection: close\r\n\r\n" + page,
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 500\r\nConnection: close\r\n\r\nbad key",
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 500\r\nConnection: close\r\n\r\nno token",
        });
        AgentRig rig("proteus_not_a_reply", server.url());
        auto res = rig.agent()->run_turn("go", {});
        CHECK_CASE(!res.ok() && res.error->message.find("text/html") != std::string::npos &&
                       res.error->message.find("Sign in") != std::string::npos && server.count() == 1,
                   "a login page instead of a reply: " + (res.ok() ? "taken for a reply" : res.error->message));
        res = rig.agent()->run_turn("go", {});
        CHECK_CASE(!res.ok() && res.error->details.starts_with("HTTP 401 Unauthorized: bad key"), "HTTP 401 with a cut body");

        proteus::McpServerConfig cfg;
        cfg.name = "remote";
        cfg.transport = proteus::McpTransportKind::StreamableHttp;
        cfg.url = server.url();
        proteus::HttpClient http;
        auto st = proteus::McpClient(cfg, &http, nullptr).connect();
        CHECK_CASE(!st.ok() && st.error->message.find("401") != std::string::npos, "MCP: HTTP 401 with a cut body");
    }

    // 4. Compaction shows nothing while it runs, so it can always try again.
    {
        ScriptedServer server({sse_http(reply_text(Kind::OpenAIChat, "half a sum"), 500), chat_text("SUMMARY")});
        AgentRig rig("proteus_cut_compact", server.url());
        std::string sid = rig.agent()->session_id();
        for (int i = 0; i < 8; ++i) {
            (void)rig.store.append_message(sid, i % 2 ? "assistant" : "user", R"({"text":"words"})");
        }
        auto res = rig.agent(sid)->compact();
        CHECK_CASE(res.ok() && res.value->summary_text == "SUMMARY" && server.count() == 2,
                   "compaction: " + (res.ok() ? res.value->summary_text : res.error->message));
    }

    // 5. A subagent's cut answer is marked for the agent that asked for it.
    const std::string limit_reply = sse_http(reply_text(Kind::OpenAIChat, "The first part") +
                                             reply_end(Kind::OpenAIChat, true));
    {
        ScriptedServer server({chat_tools({{"c1", "subagent", R"({"prompt":"look around"})"}}), limit_reply, chat_text("ok")});
        AgentRig rig("proteus_cut_subagent", server.url());
        CHECK_CASE(rig.agent()->run_turn("go", {}).ok() &&
                       server.body(2).find("answer was cut off at the output limit") != std::string::npos,
                   "a subagent's cut answer");
    }

    // 6. proteus watch counts a cut answer as an error.
    {
        ScriptedServer server({limit_reply});
        AgentRig rig("proteus_cut_watch", server.url());
        auto agent = rig.agent();
        proteus::WatchLoopOptions opts;
        opts.max_auto_turns = 1;
        opts.watch_req.kind = proteus::WatcherKind::Timer;
        opts.watch_req.delay_ms = 50;
        opts.watch_req.trigger.action = proteus::WatchTriggerAction::WakeTurn;
        opts.watch_req.trigger.prompt_template = "tick";
        auto res = proteus::run_reactive_watch_loop(*agent, rig.tracker, nullptr, opts, {});
        CHECK_CASE(res.ok() && res.value->auto_turns_executed == 1 && res.value->errors == 1, "proteus watch");
    }

    // 7. The TUI shows a notice.
    for (const auto& [reply, notice] : {std::pair<std::string, std::string>{limit_reply, "output limit"},
                                        {sse_http(reply_text(Kind::OpenAIChat, "The fix is"), 500), "connection ended"}}) {
        ScriptedServer server({reply});
        AgentRig rig("proteus_cut_tui", server.url());
        auto agent = rig.agent();
        proteus::tui::TuiContext ctx;
        ctx.agent = agent.get();
        ctx.overlay = &rig.overlay;
        ctx.permissions = &rig.perms;
        proteus::tui::TuiApp app(ctx);
        proteus::tui::InputEvent ev;
        ev.kind = proteus::tui::InputEvent::Kind::Paste;
        ev.text = "go";
        (void)app.handle_event(ev);
        ev.kind = proteus::tui::InputEvent::Kind::Key;
        ev.key = proteus::tui::KeyCode::Enter;
        ev.text.clear();
        (void)app.handle_event(ev);
        bool shown = false;
        for (int i = 0; i < 200 && !shown; ++i) {
            usleep(20000);
            app.notify_tool_start_for_test({"t", "read", "{}", ""});  // also handles the waiting events
            for (const auto& it : app.items()) {
                shown = shown || (it.kind == proteus::tui::TranscriptItem::Kind::Notice &&
                                  it.text.find(notice) != std::string::npos);
            }
        }
        CHECK_CASE(shown, "TUI notice: " + notice);
    }

    // 8. --print: exit code 1, the partial text on stdout, the reason on stderr, and in jsonl output
    //    a line that says that the answer is incomplete, followed only by the result.
    if (!skip_on_windows("needs /bin/sh")) {
        const std::string lost = sse_http(reply_text(Kind::Anthropic, "The fix is"), 500);
        const std::string limit = sse_http(reply_text(Kind::Anthropic, "The first part") + reply_end(Kind::Anthropic, true));
        struct Case {
            std::string reply, args;
            CliRun run;
        } cases[] = {{lost, "", {}}, {lost, "--output-format jsonl", {}}, {limit, "", {}},
                     {limit, "--output-format jsonl", {}}, {text_reply(Kind::Anthropic, "all of it"), "", {}}};
        std::vector<std::thread> threads;
        for (auto& c : cases) {
            threads.emplace_back([&c]() {
                ScriptedServer server({c.reply});
                c.run = run_proteus_cli(make_temp_dir("proteus_cut_cli"), server.url(), c.args);
            });
        }
        for (auto& t : threads) t.join();
        auto ends_as_incomplete = [](const std::string& out, const std::string& reason) {
            const size_t at = out.find("\n{\"type\":\"incomplete\",\"reason\":\"" + reason + "\"");
            const size_t next = at == std::string::npos ? at : out.find('\n', at + 1);
            return next != std::string::npos && out.substr(next + 1).starts_with(R"({"type":"result","is_error":true,"exit_code":1,)") &&
                   out.find('\n', next + 1) == out.size() - 1;
        };
        const CliRun& r0 = cases[0].run;
        CHECK_CASE(r0.code == 1 && r0.out.starts_with("The fix is") && r0.err.find("connection ended") != std::string::npos,
                   "--print, lost connection: " + std::to_string(r0.code) + " | " + r0.out + " | " + r0.err);
        const CliRun& r1 = cases[1].run;
        CHECK_CASE(r1.code == 1 && ends_as_incomplete(r1.out, "connection_lost") && r1.err.find("connection ended") != std::string::npos,
                   "--print jsonl, lost connection: " + r1.out);
        const CliRun& r2 = cases[2].run;
        CHECK_CASE(r2.code == 1 && r2.out == "The first part\n" && r2.err.find("output limit") != std::string::npos,
                   "--print, output limit: " + std::to_string(r2.code) + " | " + r2.out + " | " + r2.err);
        const CliRun& r3 = cases[3].run;
        CHECK_CASE(r3.code == 1 && ends_as_incomplete(r3.out, "output_limit"), "--print jsonl, output limit: " + r3.out);
        const CliRun& r4 = cases[4].run;
        CHECK_CASE(r4.code == 0 && r4.out == "all of it\n" && r4.err.empty(), "--print, complete answer: " + r4.err);
    }
}

}  // namespace
