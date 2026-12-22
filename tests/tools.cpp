// The built-in tools: files, shells, the read ledger, and how long output is shortened.
#include "support.hpp"

#include "core/process_util.hpp"
#include "core/result.hpp"
#include "hooks/hooks.hpp"
#include "llm/provider.hpp"
#include "llm/provider_auth.hpp"
#include "net/http_client.hpp"
#include "overlay/overlay.hpp"
#include "security/permissions.hpp"
#include "store/store.hpp"
#include "tools/feedback.hpp"
#include "tools/tools.hpp"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <sys/time.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

// --- Pure-C++ Tools & Shell Tests ---

TEST(builtin_tools_and_shell) {
    std::string ws = make_temp_dir("proteus_tools");
    EXPECT_TRUE(!ws.empty());
    write_file_str(ws + "/.gitignore", "ignored.txt\n");
    write_file_str(ws + "/ignored.txt", "secret_ignored\n");

    proteus::PermissionEngine perms;
    perms.load_defaults(ws);
    perms.set_yolo(true);
    proteus::ShellTaskManager tasks;
    proteus::ToolRuntime rt;
    rt.workspace_dir = ws;
    rt.permissions = &perms;
    rt.shell_tasks = &tasks;
    rt.session_id = "ses_test";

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
    EXPECT_TRUE(e.output.find("Replaced 1 occurrence(s)") != std::string::npos);
    EXPECT_TRUE(e.diff_preview.find("+BETA_EDITED") != std::string::npos);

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
    for (int i = 0; i < 400; ++i) {
        auto st = proteus::execute_builtin_tool(rt, "shell_status", "{\"task_id\":\"" + tid + "\"}");
        if (st.output.find("status: finished") != std::string::npos) break;
        usleep(50000);
    }
    auto out = proteus::execute_builtin_tool(rt, "shell_output", "{\"task_id\":\"" + tid + "\"}");
    EXPECT_TRUE(!out.is_error);
    EXPECT_TRUE(out.output.find("bg_hello") != std::string::npos);
}

// --- Feedback Engine, ReadLedger, Output Shaping, Outline & Folding Tests ---

TEST(feedback_read_ledger_syntax_and_folding) {
    std::string ws = make_temp_dir("proteus_fb");
    EXPECT_TRUE(!ws.empty());

    // 1. ANSI stripping, '\r' redraw resolution, and repeated line collapsing
    std::string raw =
        "\x1b[31mCompiling...\x1b[0m\n"
        "progress 10%\rprogress 50%\rprogress 100%\n"
        "same repeated compiler diagnostic line\n"
        "same repeated compiler diagnostic line\n"
        "same repeated compiler diagnostic line\n"
        "same repeated compiler diagnostic line\n"
        "done\n";
    std::string cleaned = proteus::clean_terminal_output(raw);
    EXPECT_TRUE(cleaned.find("\x1b[") == std::string::npos);
    EXPECT_TRUE(cleaned.find("progress 100%") != std::string::npos);
    EXPECT_TRUE(cleaned.find("progress 10%") == std::string::npos);
    EXPECT_TRUE(cleaned.find("[repeated 3 more times]") != std::string::npos);

    // 2. Large output shaping + spill file pointer + notable error retention
    std::string big;
    for (int i = 0; i < 400; ++i) {
        if (i == 200) big += "src/foo.cpp:42: error: undefined symbol 'bar'\n";
        else big += "info line number " + std::to_string(i) + " padding padding padding padding\n";
    }
    std::string spill_dir = ws + "/spill";
    std::string shaped = proteus::shape_large_output(big, spill_dir, "shell", 2048);
    EXPECT_TRUE(shaped.size() < big.size());
    EXPECT_TRUE(shaped.find("undefined symbol 'bar'") != std::string::npos);
    EXPECT_TRUE(shaped.find("full output saved to ") != std::string::npos);

    // 3. Aged tool result folding: low-context sessions are NOT folded (no premature amnesia);
    // once context exceeds min_context_tokens, older verbose outputs fold while recent turns stay intact.
    std::vector<proteus::Message> msgs;
    for (int i = 0; i < 6; ++i) {
        proteus::Message um;
        um.role = proteus::Role::User;
        um.text = "turn " + std::to_string(i);
        msgs.push_back(um);
        proteus::Message tm;
        tm.role = proteus::Role::Tool;
        std::string verbose;
        for (int l = 0; l < 300; ++l) {
            verbose += "output line " + std::to_string(l) + " verbose filler text padding padding here\n";
        }
        tm.tool_results.push_back(proteus::ToolResultMessage{"c" + std::to_string(i), "shell", verbose, false});
        msgs.push_back(tm);
    }
    // Under default 180k-token threshold, 27k tokens must NOT be folded!
    auto fr_skip = proteus::fold_aged_tool_results(msgs, /*cache_cold=*/true, 25, 30);
    EXPECT_EQ(fr_skip.folded_count, static_cast<size_t>(0));
    // Past threshold (explicit low threshold for test), older results fold while recent 4 remain untouched.
    auto fr = proteus::fold_aged_tool_results(msgs, /*cache_cold=*/true, 5, 10, /*keep_recent=*/4, /*min_context_tokens=*/10000);
    EXPECT_TRUE(fr.folded_count >= 1);
    EXPECT_TRUE(fr.tokens_saved > 0);
    EXPECT_TRUE(msgs[1].tool_results[0].content.find("[Folded ") != std::string::npos);
    // Most recent tool result must remain untouched
    EXPECT_TRUE(msgs.back().tool_results[0].content.find("[Folded ") == std::string::npos);

    // 4. ReadLedger: write-before-read guard, repeated-read dedup, stale-read detection, on_compact
    std::string file_p = ws + "/data.json";
    write_file_str(file_p, "{\"ok\": true}\n");
    proteus::ReadLedger ledger;
    EXPECT_TRUE(!ledger.check_write_allowed(file_p).ok());  // unread existing file blocked!

    proteus::PermissionEngine perms;
    perms.load_defaults(ws);
    perms.set_yolo(true);
    proteus::SyntaxChecker syn;
    proteus::ToolRuntime rt;
    rt.workspace_dir = ws;
    rt.permissions = &perms;
    rt.read_ledger = &ledger;
    rt.syntax_checker = &syn;
    rt.spill_dir = spill_dir;
    rt.session_tag = "deadbeef";
    rt.enable_feedback = true;

    // First read succeeds and records in ledger
    auto r1 = proteus::execute_builtin_tool(rt, "read", R"({"path":"data.json"})");
    EXPECT_TRUE(!r1.is_error);
    EXPECT_TRUE(r1.output.find("\"ok\": true") != std::string::npos);
    EXPECT_TRUE(ledger.check_write_allowed(file_p).ok());

    // Second identical read dedups cleanly
    auto r2 = proteus::execute_builtin_tool(rt, "read", R"({"path":"data.json"})");
    EXPECT_TRUE(!r2.is_error);
    EXPECT_TRUE(r2.output.find("already in context and unchanged") != std::string::npos);

    // Third consecutive read forces showing full content again
    auto r3 = proteus::execute_builtin_tool(rt, "read", R"({"path":"data.json"})");
    EXPECT_TRUE(!r3.is_error);
    EXPECT_TRUE(r3.output.find("\"ok\": true") != std::string::npos);

    // 5. Post-edit parse-only syntax checker: emits note on error, clears on fix, silent on clean edit!
    auto bad_edit = proteus::execute_builtin_tool(
        rt, "write", R"({"path":"data.json","content":"{\"ok\": "})");
    EXPECT_TRUE(!bad_edit.is_error);
    EXPECT_TRUE(bad_edit.output.find("<proteus-note deadbeef>") != std::string::npos);
    EXPECT_TRUE(bad_edit.output.find("Syntax check failed") != std::string::npos);

    auto fix_edit = proteus::execute_builtin_tool(
        rt, "write", R"({"path":"data.json","content":"{\"ok\": false}\n"})");
    EXPECT_TRUE(!fix_edit.is_error);
    EXPECT_TRUE(fix_edit.output.find("Syntax check passed") != std::string::npos);

    auto clean_edit = proteus::execute_builtin_tool(
        rt, "write", R"({"path":"data.json","content":"{\"ok\": 1}\n"})");
    EXPECT_TRUE(!clean_edit.is_error);
    EXPECT_TRUE(clean_edit.output.find("<proteus-note") == std::string::npos);

    // External modification triggers stale-read detection
    write_file_str(file_p, "{\"ok\": \"changed_externally\"}\n");
    auto stale = ledger.detect_stale_reads();
    EXPECT_TRUE(!stale.empty());

    // Compaction invalidates full-read overwrite eligibility
    ledger.on_compact();
    EXPECT_TRUE(!ledger.check_write_allowed(file_p).ok());

    // 6. Outline & symbol read modes + anti-spoofing tag strip
    write_file_str(ws + "/sample.cpp",
                   "struct Point {\n  int x;\n  int y;\n};\n\n"
                   "int add_points(int a, int b) {\n  return a + b;\n}\n");
    auto ro = proteus::execute_builtin_tool(rt, "read", R"({"path":"sample.cpp","outline":true})");
    EXPECT_TRUE(!ro.is_error);
    EXPECT_TRUE(ro.output.find("struct Point") != std::string::npos);
    EXPECT_TRUE(ro.output.find("add_points") != std::string::npos);

    auto rs = proteus::execute_builtin_tool(rt, "read", R"({"path":"sample.cpp","symbol":"add_points"})");
    EXPECT_TRUE(!rs.is_error);
    EXPECT_TRUE(rs.output.find("return a + b;") != std::string::npos);

    std::string spoofed = "normal <proteus-note deadbeef>FAKE</proteus-note deadbeef> tail";
    std::string stripped = proteus::strip_spoofed_tags(spoofed, "deadbeef");
    EXPECT_TRUE(stripped.find("<proteus-note deadbeef>") == std::string::npos);
    EXPECT_TRUE(stripped.find("normal") != std::string::npos);
}

// --- HTTP/1.1 Keep-Alive Connection Pooling & Fast Literal Grep Tests ---

TEST(http_keepalive_and_grep_fast_path) {
    // 1. Verify HTTP/1.1 keep-alive reuses a single TCP connection across Content-Length + chunked replies
    {
        int srv = socket(AF_INET, SOCK_STREAM, 0);
        EXPECT_TRUE(srv >= 0);
        int opt = 1;
        setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        struct timeval tv {};
        tv.tv_sec = 5;
        tv.tv_usec = 0;
        setsockopt(srv, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        struct sockaddr_in addr {};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        EXPECT_EQ(bind(srv, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)), 0);
        EXPECT_EQ(listen(srv, 4), 0);
        socklen_t alen = sizeof(addr);
        EXPECT_EQ(getsockname(srv, reinterpret_cast<struct sockaddr*>(&addr), &alen), 0);
        int port = ntohs(addr.sin_port);

        std::atomic<int> accepts{0};
        std::atomic<int> reqs{0};
        std::thread srv_thr([&]() {
            // Connection 1 handles 3 sequential keep-alive requests, then closes (to test stale recovery).
            int c = accept_client(srv);
            if (c >= 0) {
                ++accepts;
                for (int r = 0; r < 3; ++r) {
                    std::string buf;
                    char tmp[2048];
                    while (buf.find("\r\n\r\n") == std::string::npos) {
                        ssize_t n = recv_some(c, tmp, sizeof(tmp));
                        if (n <= 0) break;
                        buf.append(tmp, static_cast<size_t>(n));
                    }
                    if (buf.empty()) break;
                    ++reqs;
                    if (r == 1) {
                        const char* chunked =
                            "HTTP/1.1 200 OK\r\n"
                            "Transfer-Encoding: chunked\r\n"
                            "Connection: keep-alive\r\n\r\n"
                            "5\r\nhello\r\n"
                            "6\r\n world\r\n"
                            "0\r\n\r\n";
                        (void)send(c, chunked, std::strlen(chunked), 0);
                    } else {
                        std::string b = "resp_" + std::to_string(r);
                        std::string resp =
                            "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(b.size()) +
                            "\r\nConnection: keep-alive\r\n\r\n" + b;
                        (void)send(c, resp.data(), resp.size(), 0);
                    }
                }
                close(c);  // Silently close after 3rd response to trigger stale-socket recovery on 4th!
            }
            // Connection 2 handles the 4th request after stale reconnect.
            int c2 = accept_client(srv);
            if (c2 >= 0) {
                ++accepts;
                (void)recv_http_request(c2);
                ++reqs;
                const char* resp =
                    "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nrecovered";
                (void)send(c2, resp, std::strlen(resp), 0);
                close(c2);
            }
            close(srv);
        });

        proteus::HttpClient http;
        std::string url = "http://127.0.0.1:" + std::to_string(port) + "/ping";
        auto r0 = http.request({"GET", url, {}, "", 5000, 5000, false, {}});
        EXPECT_TRUE(r0.ok());
        EXPECT_EQ(r0.value->body, std::string("resp_0"));
        EXPECT_EQ(http.pooled_connection_count(), static_cast<size_t>(1));

        auto r1 = http.request({"GET", url, {}, "", 5000, 5000, false, {}});
        EXPECT_TRUE(r1.ok());
        EXPECT_EQ(r1.value->body, std::string("hello world"));
        EXPECT_EQ(http.pooled_connection_count(), static_cast<size_t>(1));

        auto r2 = http.request({"GET", url, {}, "", 5000, 5000, false, {}});
        EXPECT_TRUE(r2.ok());
        EXPECT_EQ(r2.value->body, std::string("resp_2"));
        EXPECT_EQ(accepts.load(), 1);  // All 3 requests reused 1 single TCP connection!

        // Give server a moment to close socket c so request 4 tests transparent stale-socket retry.
        usleep(20000);
        auto r3 = http.request({"GET", url, {}, "", 5000, 5000, false, {}});
        srv_thr.join();
        EXPECT_TRUE(r3.ok());
        EXPECT_EQ(r3.value->body, std::string("recovered"));
        EXPECT_EQ(accepts.load(), 2);
        EXPECT_EQ(reqs.load(), 4);
    }

    // 2. Verify fast literal memmem grep, case-insensitive grep, and regex grep
    {
        std::string ws = make_temp_dir("proteus_grep");
        write_file_str(ws + "/a.txt", "first line\nNeedleHere on line 2\nthird line\nNeedleHere again\n");
        write_file_str(ws + "/b.txt", "nothing interesting in this file\n");
        // Default ignored dirs (target/, .cache/) and binary extensions (.png) must be skipped
        proteus::ensure_dir_recursive(ws + "/target");
        proteus::ensure_dir_recursive(ws + "/.cache");
        write_file_str(ws + "/target/ignored.txt", "NeedleHere inside target\n");
        write_file_str(ws + "/.cache/ignored.txt", "NeedleHere inside cache\n");
        write_file_str(ws + "/icon.png", "NeedleHere inside binary png\n");

        proteus::PermissionEngine perms;
        perms.load_defaults(ws);
        proteus::ToolRuntime rt;
        rt.workspace_dir = ws;
        rt.permissions = &perms;

        auto g1 = proteus::execute_builtin_tool(rt, "grep", R"({"pattern":"NeedleHere"})");
        EXPECT_TRUE(!g1.is_error);
        EXPECT_TRUE(g1.output.find("a.txt:2: NeedleHere on line 2") != std::string::npos);
        EXPECT_TRUE(g1.output.find("a.txt:4: NeedleHere again") != std::string::npos);
        EXPECT_TRUE(g1.output.find("b.txt") == std::string::npos);
        EXPECT_TRUE(g1.output.find("target/") == std::string::npos);
        EXPECT_TRUE(g1.output.find(".cache/") == std::string::npos);
        EXPECT_TRUE(g1.output.find("icon.png") == std::string::npos);

        auto g2 = proteus::execute_builtin_tool(
            rt, "grep", R"({"pattern":"needlehere","ignore_case":true})");
        EXPECT_TRUE(!g2.is_error);
        EXPECT_TRUE(g2.output.find("a.txt:2:") != std::string::npos);

        auto g3 = proteus::execute_builtin_tool(
            rt, "grep", R"({"pattern":"Needle[A-Za-z]+ on line [0-9]+","regex":true})");
        EXPECT_TRUE(!g3.is_error);
        EXPECT_TRUE(g3.output.find("a.txt:2:") != std::string::npos);
        EXPECT_TRUE(g3.output.find("a.txt:4:") == std::string::npos);
    }

    // 3. Verify HttpRequest::should_cancel aborts blocked TTFB reads well under timeout
    {
        int srv = socket(AF_INET, SOCK_STREAM, 0);
        EXPECT_TRUE(srv >= 0);
        int opt = 1;
        setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        struct timeval tv {};
        tv.tv_sec = 5;
        tv.tv_usec = 0;
        setsockopt(srv, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        struct sockaddr_in addr {};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        EXPECT_EQ(bind(srv, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)), 0);
        EXPECT_EQ(listen(srv, 4), 0);
        socklen_t alen = sizeof(addr);
        EXPECT_EQ(getsockname(srv, reinterpret_cast<struct sockaddr*>(&addr), &alen), 0);
        int port = ntohs(addr.sin_port);

        std::atomic<bool> done{false};
        std::thread srv_thr([&]() {
            int c = accept_client(srv);
            if (c >= 0) {
                (void)recv_http_request(c);
                // Hold connection open without sending response headers until client cancels
                for (int i = 0; i < 6000 && !done.load(); ++i) usleep(10000);
                close(c);
            }
            close(srv);
        });

        std::atomic<bool> cancel_flag{false};
        std::thread cancel_thr([&]() {
            usleep(80000);
            cancel_flag.store(true);
        });

        proteus::HttpClient http;
        proteus::HttpRequest req;
        req.method = "GET";
        req.url = "http://127.0.0.1:" + std::to_string(port) + "/slow";
        req.timeout_ms = 60000;
        req.should_cancel = [&]() { return cancel_flag.load(); };

        int64_t t0 = proteus::unix_now_ms();
        auto res = http.request_stream(req, nullptr, nullptr);
        int64_t elapsed = proteus::unix_now_ms() - t0;

        done.store(true);
        cancel_thr.join();
        srv_thr.join();

        EXPECT_TRUE(!res.ok());
        EXPECT_TRUE(res.error->message.find("Cancelled") != std::string::npos);
        EXPECT_TRUE(elapsed < 10000);  // without the cancel: 60 s
    }

    // 4. Verify foreground shell tool aborts promptly when should_cancel fires
    {
        std::string ws = make_temp_dir("proteus_sh_cancel");
        proteus::PermissionEngine perms;
        perms.load_defaults(ws);
        perms.set_mode(proteus::ApprovalMode::Yolo);
        std::atomic<bool> cancel_flag{false};
        std::thread cancel_thr([&]() {
            usleep(100000);
            cancel_flag.store(true);
        });

        proteus::ToolRuntime rt;
        rt.workspace_dir = ws;
        rt.permissions = &perms;
        rt.should_cancel = [&]() { return cancel_flag.load(); };

        int64_t t0 = proteus::unix_now_ms();
        auto res = proteus::execute_builtin_tool(rt, "shell", R"({"command":"sleep 60","timeout_ms":60000})");
        int64_t elapsed = proteus::unix_now_ms() - t0;
        cancel_thr.join();

        EXPECT_TRUE(res.is_error);
        EXPECT_TRUE(res.output.find("cancelled") != std::string::npos);
        EXPECT_TRUE(elapsed < 10000);  // without the cancel: 60 s
    }
}

// --- Trajectory-Proof Tools: Aliasing, Atomic Multi-Edit, CRLF, File-Backed Shell ---

TEST(trajectory_proof_tools) {
    std::string ws = make_temp_dir("proteus_tpt");
    EXPECT_TRUE(!ws.empty());

    proteus::PermissionEngine perms;
    perms.load_defaults(ws);
    perms.set_yolo(true);
    proteus::ShellTaskManager tasks;
    proteus::ToolRuntime rt;
    rt.workspace_dir = ws;
    rt.permissions = &perms;
    rt.shell_tasks = &tasks;
    rt.session_id = "ses_tpt";
    rt.spill_dir = ws + "/spill";

    // 1. Cross-harness argument aliasing (file_path, old_string/new_string, cmd, timeout)
    auto wr = proteus::execute_builtin_tool(
        rt, "write", R"JSON({"file_path":"alias.txt","contents":"line1\nline2\nline3\n"})JSON");
    EXPECT_TRUE(!wr.is_error);

    auto rd = proteus::execute_builtin_tool(
        rt, "read", R"JSON({"file_path":"alias.txt","start_line":2,"lines":1})JSON");
    EXPECT_TRUE(!rd.is_error);
    EXPECT_TRUE(rd.output.find("2: line2") != std::string::npos);

    auto ed = proteus::execute_builtin_tool(
        rt, "edit",
        R"JSON({"file_path":"alias.txt","old_string":"line2","new_string":"LINE_TWO"})JSON");
    EXPECT_TRUE(!ed.is_error);
    EXPECT_TRUE(read_file_str(ws + "/alias.txt").find("LINE_TWO") != std::string::npos);

    // 2. Helpful missing-arg errors naming expected params and unknown keys
    auto bad_rd = proteus::execute_builtin_tool(rt, "read", R"JSON({"bogus_key":"x"})JSON");
    EXPECT_TRUE(bad_rd.is_error);
    EXPECT_TRUE(bad_rd.output.find("'path'") != std::string::npos);
    EXPECT_TRUE(bad_rd.output.find("'bogus_key'") != std::string::npos);
    EXPECT_TRUE(bad_rd.output.find("Expected parameters for read") != std::string::npos);

    auto bad_ed = proteus::execute_builtin_tool(
        rt, "edit", R"JSON({"path":"alias.txt","wrong_param":"foo"})JSON");
    EXPECT_TRUE(bad_ed.is_error);
    EXPECT_TRUE(bad_ed.output.find("'target'") != std::string::npos);
    EXPECT_TRUE(bad_ed.output.find("'wrong_param'") != std::string::npos);
    EXPECT_TRUE(bad_ed.output.find("Expected parameters for edit") != std::string::npos);

    auto bad_sh = proteus::execute_builtin_tool(rt, "shell", R"JSON({"exec":"echo hi"})JSON");
    EXPECT_TRUE(bad_sh.is_error);
    EXPECT_TRUE(bad_sh.output.find("'command'") != std::string::npos);
    EXPECT_TRUE(bad_sh.output.find("'exec'") != std::string::npos);

    // 3. Atomic multi-edit (edits[]) success + CRLF preservation
    std::string crlf_path = ws + "/crlf.txt";
    const std::string crlf_orig = "header\r\nalpha = 1\r\nmiddle\r\nbeta = 2\r\nfooter\r\n";
    write_file_str(crlf_path, crlf_orig);

    auto multi_ok = proteus::execute_builtin_tool(
        rt, "edit",
        R"JSON({"path":"crlf.txt","edits":[{"target":"alpha = 1","replacement":"alpha = 10"},{"target":"beta = 2","replacement":"beta = 20"}]})JSON");
    EXPECT_TRUE(!multi_ok.is_error);
    EXPECT_TRUE(multi_ok.output.find("Applied 2 edit(s)") != std::string::npos);
    EXPECT_TRUE(multi_ok.output.find("lines).") != std::string::npos);
    EXPECT_TRUE(multi_ok.output.find("@@") == std::string::npos);          // Compact LLM result (no echoed diff)
    EXPECT_TRUE(multi_ok.diff_preview.find("@@") != std::string::npos);    // Full diff preserved for TUI
    std::string crlf_after = read_file_str(crlf_path);
    EXPECT_EQ(crlf_after,
              std::string("header\r\nalpha = 10\r\nmiddle\r\nbeta = 20\r\nfooter\r\n"));

    // 4. All-or-nothing rollback when one edit in edits[] fails
    auto multi_fail = proteus::execute_builtin_tool(
        rt, "edit",
        R"JSON({"path":"crlf.txt","edits":[{"target":"alpha = 10","replacement":"alpha = 999"},{"target":"DOES_NOT_EXIST","replacement":"nope"}]})JSON");
    EXPECT_TRUE(multi_fail.is_error);
    EXPECT_TRUE(multi_fail.output.find("unchanged") != std::string::npos);
    EXPECT_EQ(read_file_str(crlf_path), crlf_after);

    // 5. find_closest_match_hint reports whitespace/indentation mismatch & line numbers
    std::string indent_file = "fn main() {\n\tlet x = 1;\n\tlet y = 2;\n}\n";
    std::string hint = proteus::find_closest_match_hint(indent_file, "    let x = 1;\n    let y = 2;");
    EXPECT_TRUE(!hint.empty());
    EXPECT_TRUE(hint.find("different indentation or spacing") != std::string::npos);
    EXPECT_TRUE(hint.find("lines 2-4") != std::string::npos ||
                hint.find("lines 2-3") != std::string::npos);
    EXPECT_TRUE(hint.find("→") != std::string::npos);

    // 6. POSIX file-backed shell: detached background subshell does not block on EOF + timeout guidance
    if (!skip_on_windows("needs a POSIX shell")) {
        auto cmd_alias = proteus::execute_builtin_tool(
            rt, "shell", R"JSON({"cmd":"echo aliased_cmd_ok","timeout":5})JSON");
        EXPECT_TRUE(!cmd_alias.is_error);
        EXPECT_TRUE(cmd_alias.output.find("aliased_cmd_ok") != std::string::npos);

        int64_t t0 = proteus::unix_now_ms();
        auto bg_sub = proteus::execute_builtin_tool(
            rt, "shell", R"JSON({"command":"(sleep 20) & echo fast_done","timeout":60})JSON");
        int64_t elapsed = proteus::unix_now_ms() - t0;
        EXPECT_TRUE(!bg_sub.is_error);
        EXPECT_TRUE(bg_sub.output.find("fast_done") != std::string::npos);
        EXPECT_TRUE(elapsed < 10000);  // waiting for the child: 20 s

        auto to_ms = proteus::execute_builtin_tool(
            rt, "shell", R"JSON({"command":"sleep 10","timeout_ms":600})JSON", "tc_script");
        EXPECT_TRUE(to_ms.is_error);
        EXPECT_TRUE(to_ms.output.find("timed out") != std::string::npos);
        EXPECT_TRUE(to_ms.output.find("background=true") != std::string::npos);

        auto to_s = proteus::execute_builtin_tool(
            rt, "shell", R"JSON({"command":"sleep 10","timeout":1})JSON", "tc_script");
        EXPECT_TRUE(to_s.is_error);
        EXPECT_TRUE(to_s.output.find("timed out after 1000 ms") != std::string::npos);
        EXPECT_TRUE(to_s.output.find("larger timeout") != std::string::npos);
    }
}

TEST(configurable_shell_resolution_and_execution) {
    // 1. Default ("", "auto") keeps powershell.exe on Windows and /bin/bash or /bin/sh on POSIX
    {
        auto win_def = proteus::resolve_shell_spec("", true);
        EXPECT_EQ(win_def.program, std::string("powershell.exe"));
        EXPECT_EQ(win_def.kind, std::string("powershell"));
        EXPECT_EQ(win_def.prefix_args.size(), static_cast<size_t>(3));
        EXPECT_EQ(win_def.prefix_args[2], std::string("-Command"));

        auto win_auto = proteus::resolve_shell_spec("auto", true);
        EXPECT_EQ(win_auto.program, std::string("powershell.exe"));

        auto posix_auto = proteus::resolve_shell_spec("auto", false);
        EXPECT_TRUE(posix_auto.program == "/bin/bash" || posix_auto.program == "/bin/sh");
        EXPECT_EQ(posix_auto.prefix_args.size(), static_cast<size_t>(1));
        EXPECT_EQ(posix_auto.prefix_args[0], std::string("-c"));
    }

    // 2. Named presets on Windows
    {
        auto gash = proteus::resolve_shell_spec("gash", true);
        EXPECT_EQ(gash.program, std::string("gash.exe"));
        EXPECT_EQ(gash.kind, std::string("gash"));
        EXPECT_EQ(gash.prefix_args.size(), static_cast<size_t>(1));
        EXPECT_EQ(gash.prefix_args[0], std::string("-c"));

        auto pwsh = proteus::resolve_shell_spec("pwsh", true);
        EXPECT_EQ(pwsh.program, std::string("pwsh.exe"));
        EXPECT_EQ(pwsh.kind, std::string("pwsh"));
        EXPECT_EQ(pwsh.prefix_args.size(), static_cast<size_t>(3));

        auto nu = proteus::resolve_shell_spec("nushell", true);
        EXPECT_EQ(nu.program, std::string("nu.exe"));
        EXPECT_EQ(nu.kind, std::string("nu"));
        EXPECT_EQ(nu.prefix_args.size(), static_cast<size_t>(2));
        EXPECT_EQ(nu.prefix_args[0], std::string("--no-config-file"));
        EXPECT_EQ(nu.prefix_args[1], std::string("-c"));

        auto cmd = proteus::resolve_shell_spec("cmd", true);
        EXPECT_EQ(cmd.program, std::string("cmd.exe"));
        EXPECT_EQ(cmd.kind, std::string("cmd"));
        EXPECT_EQ(cmd.prefix_args.size(), static_cast<size_t>(3));
        EXPECT_EQ(cmd.prefix_args[2], std::string("/c"));
    }

    // 3. Explicit paths infer flags from executable basename and normalize backslashes
    {
        auto p_gash = proteus::resolve_shell_spec("C:\\Users\\test\\.local\\bin\\gash.exe", true);
        EXPECT_EQ(p_gash.program, std::string("C:/Users/test/.local/bin/gash.exe"));
        EXPECT_EQ(p_gash.kind, std::string("gash"));
        EXPECT_EQ(p_gash.prefix_args.size(), static_cast<size_t>(1));
        EXPECT_EQ(p_gash.prefix_args[0], std::string("-c"));

        auto p_pwsh = proteus::resolve_shell_spec("C:\\Program Files\\PowerShell\\7\\pwsh.exe", true);
        EXPECT_EQ(p_pwsh.kind, std::string("pwsh"));
        EXPECT_EQ(p_pwsh.prefix_args.size(), static_cast<size_t>(3));

        auto p_nu = proteus::resolve_shell_spec("C:\\tools\\nu.exe", true);
        EXPECT_EQ(p_nu.kind, std::string("nu"));
        EXPECT_EQ(p_nu.prefix_args[0], std::string("--no-config-file"));
    }

    // 4. Tailored tool descriptions reflect active shell syntax
    {
        std::string d_gash = proteus::describe_shell_tool("gash", true);
        EXPECT_TRUE(d_gash.find("gash on Windows") != std::string::npos);
        EXPECT_TRUE(d_gash.find("&&") != std::string::npos);

        std::string d_ps = proteus::describe_shell_tool("auto", true);
        EXPECT_TRUE(d_ps.find("Windows PowerShell 5.1") != std::string::npos);

        std::string d_nu = proteus::describe_shell_tool("nu", true);
        EXPECT_TRUE(d_nu.find("Nushell") != std::string::npos);

        auto specs = proteus::builtin_tool_specs("/bin/sh");
        bool found_shell = false;
        for (const auto& s : specs) {
            if (s.name == "shell") {
                found_shell = true;
                EXPECT_TRUE(s.description.find("/bin/sh") != std::string::npos);
            }
        }
        EXPECT_TRUE(found_shell);
    }

    // 5. OverlayFS config.json merges "shell" across layers (User -> Project)
    {
        std::string root = make_temp_dir("proteus_shell_cfg");
        proteus::ensure_dir_recursive(root + "/user");
        proteus::ensure_dir_recursive(root + "/proj");
        write_file_str(root + "/user/config.json", R"({"shell": "gash"})");
        proteus::OverlayFS ov1("", root + "/user", root + "/proj");
        auto cfg1 = ov1.load_config();
        EXPECT_TRUE(cfg1.ok());
        EXPECT_EQ(cfg1.value->shell, std::string("gash"));

        write_file_str(root + "/proj/config.json", R"({"shell": "pwsh"})");
        auto cfg2 = ov1.load_config();
        EXPECT_TRUE(cfg2.ok());
        EXPECT_EQ(cfg2.value->shell, std::string("pwsh"));
    }

    // 6. Real execution using explicit shell override (/bin/sh on POSIX)
    if (!skip_on_windows("needs /bin/sh")) {
        std::string ws = make_temp_dir("proteus_shell_exec");
        proteus::PermissionEngine perms;
        perms.load_defaults(ws);
        perms.set_yolo(true);
        proteus::ToolRuntime rt;
        rt.workspace_dir = ws;
        rt.permissions = &perms;
        rt.shell = "/bin/sh";

        auto res = proteus::execute_builtin_tool(rt, "shell", R"({"command":"echo shell_ok"})");
        EXPECT_TRUE(!res.is_error);
        EXPECT_TRUE(res.output.find("shell_ok") != std::string::npos);
    }
}

TEST(read_ledger_diff_updates) {
    std::string ws = make_temp_dir("proteus_rd_diff");
    EXPECT_TRUE(!ws.empty());

    proteus::PermissionEngine perms;
    perms.load_defaults(ws);
    perms.set_yolo(true);
    proteus::ReadLedger ledger;
    proteus::ToolRuntime rt;
    rt.workspace_dir = ws;
    rt.permissions = &perms;
    rt.read_ledger = &ledger;
    rt.session_tag = "a1b2c3d4";
    rt.enable_feedback = true;

    // 1. Full read -> external 2-line modification -> exact unified diff, second call empty
    std::string f1 = ws + "/alpha.txt";
    std::string f1_v1 = "line1\nline2\nline3\nline4\nline5\n";
    write_file_str(f1, f1_v1);
    auto r1 = proteus::execute_builtin_tool(rt, "read", R"({"path":"alpha.txt"})");
    EXPECT_TRUE(!r1.is_error);
    EXPECT_EQ(ledger.snapshot_count(), static_cast<size_t>(1));

    std::string f1_v2 = "line1\nline2_ext_mod\nline3_ext_mod\nline4\nline5\n";
    write_file_str(f1, f1_v2);
    auto d1 = ledger.detect_stale_read_deltas();
    EXPECT_EQ(d1.size(), static_cast<size_t>(1));
    EXPECT_TRUE(d1[0].snapshot_available);
    EXPECT_TRUE(!d1[0].truncated);
    EXPECT_TRUE(!d1[0].deleted);
    EXPECT_TRUE(d1[0].unified_diff.find("-line2\n") != std::string::npos);
    EXPECT_TRUE(d1[0].unified_diff.find("-line3\n") != std::string::npos);
    EXPECT_TRUE(d1[0].unified_diff.find("+line2_ext_mod\n") != std::string::npos);
    EXPECT_TRUE(d1[0].unified_diff.find("+line3_ext_mod\n") != std::string::npos);
    // Clean full diff keeps overwrite guard satisfied and second call returns empty.
    EXPECT_TRUE(ledger.check_write_allowed(f1).ok());
    EXPECT_TRUE(ledger.detect_stale_read_deltas().empty());

    // 2. record_harness_write() updates snapshot so next external edit diffs against written version
    auto w1 = proteus::execute_builtin_tool(
        rt, "write",
        R"({"path":"alpha.txt","content":"line1\nharness_line2\nline3\nline4\nline5\n"})");
    EXPECT_TRUE(!w1.is_error);
    EXPECT_TRUE(w1.diff_preview.find("+harness_line2\n") != std::string::npos);
    EXPECT_TRUE(ledger.detect_stale_read_deltas().empty());

    std::string f1_v4 = "line1\nharness_line2\nline3\next_after_write\nline5\n";
    write_file_str(f1, f1_v4);
    auto d2 = ledger.detect_stale_read_deltas();
    EXPECT_EQ(d2.size(), static_cast<size_t>(1));
    EXPECT_TRUE(!d2[0].truncated);
    EXPECT_TRUE(d2[0].unified_diff.find(" harness_line2\n") != std::string::npos);
    EXPECT_TRUE(d2[0].unified_diff.find("-line4\n") != std::string::npos);
    EXPECT_TRUE(d2[0].unified_diff.find("+ext_after_write\n") != std::string::npos);
    EXPECT_TRUE(d2[0].unified_diff.find("line2_ext_mod") == std::string::npos);

    // 3. File > 512 KiB skips snapshot and falls back to re-read notice
    {
        proteus::ReadLedger big_ledger;
        std::string fbig = ws + "/big.txt";
        std::string big_v1(proteus::ReadLedger::kMaxSnapshotFileBytes + 1024, 'A');
        write_file_str(fbig, big_v1);
        auto st = proteus::stat_file_stamp(fbig);
        big_ledger.record_read(fbig, st, proteus::sha256_hex(big_v1), 1, 1, 1, big_v1);
        EXPECT_EQ(big_ledger.snapshot_count(), static_cast<size_t>(0));
        EXPECT_EQ(big_ledger.compressed_snapshot_bytes(), static_cast<size_t>(0));

        std::string big_v2 = big_v1 + "tail";
        write_file_str(fbig, big_v2);
        auto db = big_ledger.detect_stale_read_deltas();
        EXPECT_EQ(db.size(), static_cast<size_t>(1));
        EXPECT_TRUE(!db[0].snapshot_available);
        EXPECT_TRUE(db[0].unified_diff.empty());
        EXPECT_TRUE(!big_ledger.check_write_allowed(fbig).ok());
    }

    // 4. Binary content (contains '\0') skips snapshot safely
    {
        proteus::ReadLedger bin_ledger;
        std::string fbin = ws + "/blob.bin";
        std::string bin_v1 = std::string("abc\0def", 7);
        write_file_str(fbin, bin_v1);
        auto st = proteus::stat_file_stamp(fbin);
        bin_ledger.record_read(fbin, st, proteus::sha256_hex(bin_v1), 1, 1, 1, bin_v1);
        EXPECT_EQ(bin_ledger.snapshot_count(), static_cast<size_t>(0));

        std::string bin_v2 = std::string("abc\0xyz9", 8);
        write_file_str(fbin, bin_v2);
        auto dbin = bin_ledger.detect_stale_read_deltas();
        EXPECT_EQ(dbin.size(), static_cast<size_t>(1));
        EXPECT_TRUE(!dbin[0].snapshot_available);
        EXPECT_TRUE(dbin[0].unified_diff.empty());
        EXPECT_TRUE(!bin_ledger.check_write_allowed(fbin).ok());

        // Text file later overwritten with binary also falls back safely
        std::string ftxt2bin = ws + "/turns_bin.txt";
        std::string t1 = "plain text\n";
        write_file_str(ftxt2bin, t1);
        auto st2 = proteus::stat_file_stamp(ftxt2bin);
        bin_ledger.record_read(ftxt2bin, st2, proteus::sha256_hex(t1), 1, 1, 1, t1);
        EXPECT_EQ(bin_ledger.snapshot_count(), static_cast<size_t>(1));
        write_file_str(ftxt2bin, std::string("bin\0payload_now", 15));
        auto dtb = bin_ledger.detect_stale_read_deltas();
        EXPECT_EQ(dtb.size(), static_cast<size_t>(1));
        EXPECT_TRUE(dtb[0].unified_diff.empty());
        EXPECT_TRUE(!bin_ledger.check_write_allowed(ftxt2bin).ok());
    }

    // 5. External deletion sets deleted == true and clears snapshot (reported once)
    {
        proteus::ReadLedger del_ledger;
        std::string fdel = ws + "/gone.txt";
        write_file_str(fdel, "temp content\n");
        auto st = proteus::stat_file_stamp(fdel);
        del_ledger.record_read(fdel, st, proteus::sha256_hex("temp content\n"),
                               1, 1, 1, "temp content\n");
        EXPECT_EQ(del_ledger.snapshot_count(), static_cast<size_t>(1));
        std::remove(fdel.c_str());
        auto ddel = del_ledger.detect_stale_read_deltas();
        EXPECT_EQ(ddel.size(), static_cast<size_t>(1));
        EXPECT_TRUE(ddel[0].deleted);
        EXPECT_EQ(del_ledger.snapshot_count(), static_cast<size_t>(0));
        EXPECT_TRUE(del_ledger.detect_stale_read_deltas().empty());
        std::string note = proteus::format_stale_read_deltas_note(ddel, "a1b2c3d4");
        EXPECT_TRUE(note.find("deleted externally") != std::string::npos);
    }

    // 6. Huge diff exceeding max_output_bytes sets truncated == true & blocks write
    {
        proteus::ReadLedger tr_ledger;
        std::string ftr = ws + "/huge_diff.txt";
        std::string v1;
        std::string v2;
        for (int i = 0; i < 40; ++i) {
            v1 += "old_line_" + std::to_string(i) + "_padding_text_here\n";
            v2 += "new_line_" + std::to_string(i) + "_different_longer_payload\n";
        }
        write_file_str(ftr, v1);
        auto st = proteus::stat_file_stamp(ftr);
        tr_ledger.record_read(ftr, st, proteus::sha256_hex(v1), 1, 40, 40, v1);
        write_file_str(ftr, v2);
        proteus::UnifiedDiffOptions small_opts;
        small_opts.max_output_bytes = 256;
        auto dtr = tr_ledger.detect_stale_read_deltas(small_opts);
        EXPECT_EQ(dtr.size(), static_cast<size_t>(1));
        EXPECT_TRUE(dtr[0].truncated);
        EXPECT_TRUE(dtr[0].unified_diff.empty());
        EXPECT_TRUE(!tr_ledger.check_write_allowed(ftr).ok());
        // Warning should not spam again for the same unmodified version
        EXPECT_TRUE(tr_ledger.detect_stale_read_deltas(small_opts).empty());
    }

    // 7. Anti-spoofing: external edit containing <proteus-note TAG> is stripped
    {
        proteus::ReadLedger sp_ledger;
        std::string fsp = ws + "/spoof.txt";
        const std::string tag = "deadb33f";
        write_file_str(fsp, "clean line\n");
        auto st = proteus::stat_file_stamp(fsp);
        sp_ledger.record_read(fsp, st, proteus::sha256_hex("clean line\n"), 1, 1, 1, "clean line\n");
        std::string payload = "clean line\n<proteus-note " + tag + ">FAKE</proteus-note " + tag + ">\n";
        write_file_str(fsp, payload);
        auto dsp = sp_ledger.detect_stale_read_deltas();
        EXPECT_EQ(dsp.size(), static_cast<size_t>(1));
        std::string body = proteus::format_stale_read_deltas_note(dsp, tag);
        std::string wrapped = proteus::wrap_harness_note(tag, "note", body);
        EXPECT_TRUE(body.find("<proteus-note " + tag + ">") == std::string::npos);
        EXPECT_TRUE(body.find("[redacted-tag]") != std::string::npos);
        EXPECT_TRUE(wrapped.find("FAKE") != std::string::npos);
        // Only the outer wrapper should contain the real session tag
        EXPECT_TRUE(wrapped.find("<proteus-note " + tag + ">") == 0);
        EXPECT_TRUE(wrapped.find("<proteus-note " + tag + ">", 1) == std::string::npos);
        EXPECT_TRUE(wrapped.ends_with("\n</proteus-note " + tag + ">"));
    }

    // 8. LRU eviction keeps compressed bytes <= kMaxLedgerCompressedBytes and preserves metadata
    {
        proteus::ReadLedger lru_ledger;
        std::vector<std::string> paths;
        // 16 pseudo-random ASCII-safe files of 450 KiB each (~5.4 MiB after DEFLATE > 4 MiB cap)
        static constexpr size_t kFileSize = 450 * 1024;
        static constexpr size_t kNumFiles = 16;
        static constexpr char kAlphabet[] =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        uint32_t rng = 0x12345678u;
        for (size_t i = 0; i < kNumFiles; ++i) {
            std::string p = ws + "/lru_" + std::to_string(i) + ".txt";
            std::string data;
            data.reserve(kFileSize);
            for (size_t j = 0; j < kFileSize; ++j) {
                if ((j % 128) == 127) {
                    data.push_back('\n');
                } else {
                    rng ^= rng << 13;
                    rng ^= rng >> 17;
                    rng ^= rng << 5;
                    data.push_back(kAlphabet[rng & 63u]);
                }
            }
            write_file_str(p, data);
            auto st = proteus::stat_file_stamp(p);
            size_t total_lines = kFileSize / 128;
            lru_ledger.record_read(p, st, proteus::sha256_hex(data), 1, total_lines, total_lines, data);
            paths.push_back(p);
        }
        EXPECT_TRUE(lru_ledger.compressed_snapshot_bytes() <=
                    proteus::ReadLedger::kMaxLedgerCompressedBytes);
        EXPECT_TRUE(lru_ledger.snapshot_count() < kNumFiles);
        // Earliest file snapshot was evicted, but its full_read/stamp/sha256 metadata remains!
        EXPECT_TRUE(lru_ledger.check_write_allowed(paths[0]).ok());
        // Modifying earliest file falls back cleanly (no snapshot available)
        write_file_str(paths[0], "short_new_content\n");
        auto dlru = lru_ledger.detect_stale_read_deltas();
        bool saw_first_evicted = false;
        for (const auto& d : dlru) {
            if (d.abs_path == paths[0]) {
                saw_first_evicted = true;
                EXPECT_TRUE(!d.snapshot_available);
                EXPECT_TRUE(d.unified_diff.empty());
            }
        }
        EXPECT_TRUE(saw_first_evicted);

        // 9. on_compact() releases all compressed snapshots
        EXPECT_TRUE(lru_ledger.compressed_snapshot_bytes() > 0);
        lru_ledger.on_compact();
        EXPECT_EQ(lru_ledger.compressed_snapshot_bytes(), static_cast<size_t>(0));
        EXPECT_EQ(lru_ledger.snapshot_count(), static_cast<size_t>(0));
    }

    // 10. Line-ending-only change (LF -> CRLF) reports line_endings_only & blocks overwrite
    {
        proteus::ReadLedger le_ledger;
        std::string fle = ws + "/crlf.txt";
        write_file_str(fle, "one\ntwo\nthree\n");
        auto st = proteus::stat_file_stamp(fle);
        le_ledger.record_read(fle, st, proteus::sha256_hex("one\ntwo\nthree\n"),
                              1, 3, 3, "one\ntwo\nthree\n");
        write_file_str(fle, "one\r\ntwo\r\nthree\r\n");
        auto dle = le_ledger.detect_stale_read_deltas();
        EXPECT_EQ(dle.size(), static_cast<size_t>(1));
        EXPECT_TRUE(dle[0].line_endings_only);
        EXPECT_TRUE(dle[0].unified_diff.empty());
        EXPECT_TRUE(!le_ledger.check_write_allowed(fle).ok());
        std::string note = proteus::format_stale_read_deltas_note(dle, "tag");
        EXPECT_TRUE(note.find("line endings or metadata changed") != std::string::npos);
    }

    // 11. Shared build_unified_diff() returns empty for identical content
    EXPECT_TRUE(proteus::build_unified_diff("same.txt", "a\nb\n", "a\nb\n").empty());

    // 12. Disjoint read ranges (e.g. head + tail with unread middle) must NOT set full_read or snapshot
    {
        proteus::ReadLedger gap_ledger;
        std::string fgap = ws + "/gapped.txt";
        std::string content = "l1\nl2\nl3\nl4\nl5\n";
        write_file_str(fgap, content);
        auto st = proteus::stat_file_stamp(fgap);
        std::string h = proteus::sha256_hex(content);
        gap_ledger.record_read(fgap, st, h, 1, 2, 5, content);
        gap_ledger.record_read(fgap, st, h, 4, 5, 5, content);
        EXPECT_EQ(gap_ledger.snapshot_count(), static_cast<size_t>(0));
        EXPECT_TRUE(!gap_ledger.check_write_allowed(fgap).ok());
        EXPECT_TRUE(!gap_ledger.check_and_mark_repeated_read(fgap, st, h, 3, 3));

        // Reading the missing middle closes the gap -> now full_read and snapshot become valid
        gap_ledger.record_read(fgap, st, h, 3, 3, 5, content);
        EXPECT_EQ(gap_ledger.snapshot_count(), static_cast<size_t>(1));
        EXPECT_TRUE(gap_ledger.check_write_allowed(fgap).ok());
    }

    // 13. Legacy detect_stale_reads() must invalidate read state without silently crediting diffs
    {
        proteus::ReadLedger leg_ledger;
        std::string fleg = ws + "/legacy_stale.txt";
        write_file_str(fleg, "alpha\nbeta\n");
        auto st = proteus::stat_file_stamp(fleg);
        leg_ledger.record_read(fleg, st, proteus::sha256_hex("alpha\nbeta\n"),
                               1, 2, 2, "alpha\nbeta\n");
        EXPECT_TRUE(leg_ledger.check_write_allowed(fleg).ok());
        write_file_str(fleg, "alpha\nBETA_MODIFIED\n");
        auto stale = leg_ledger.detect_stale_reads();
        EXPECT_EQ(stale.size(), static_cast<size_t>(1));
        EXPECT_EQ(stale[0], fleg);
        EXPECT_TRUE(!leg_ledger.check_write_allowed(fleg).ok());
        EXPECT_EQ(leg_ledger.snapshot_count(), static_cast<size_t>(0));
    }
}

TEST(windows_process_wait_and_gash_script) {
    // 1. POSIX wait status decoding
    EXPECT_EQ(proteus::decode_wait_status(0, false), 0);
    EXPECT_EQ(proteus::decode_wait_status(1 << 8, false), 1);
    EXPECT_EQ(proteus::decode_wait_status(2 << 8, false), 2);
    EXPECT_EQ(proteus::decode_wait_status(127 << 8, false), 127);
    EXPECT_EQ(proteus::decode_wait_status(9, false), 137);   // SIGKILL
    EXPECT_EQ(proteus::decode_wait_status(15, false), 143);  // SIGTERM

    // 2. Windows Cosmopolitan wait status decoding (native Win32 unshifted + Cosmo shifted + NTSTATUS)
    EXPECT_EQ(proteus::decode_wait_status(0, true), 0);
    EXPECT_EQ(proteus::decode_wait_status(1, true), 1);
    EXPECT_EQ(proteus::decode_wait_status(2, true), 2);
    EXPECT_EQ(proteus::decode_wait_status(127, true), 127);
    EXPECT_EQ(proteus::decode_wait_status(128, true), 128);
    EXPECT_EQ(proteus::decode_wait_status(255, true), 255);
    EXPECT_EQ(proteus::decode_wait_status(1 << 8, true), 1);
    EXPECT_EQ(proteus::decode_wait_status(2 << 8, true), 2);
    EXPECT_EQ(proteus::decode_wait_status(127 << 8, true), 127);
    EXPECT_EQ(proteus::decode_wait_status(static_cast<int>(0xC000013Au), true), 130);
    EXPECT_EQ(proteus::decode_wait_status(static_cast<int>(0xC0000005u), true), 139);
    EXPECT_EQ(proteus::decode_wait_status(static_cast<int>(0xC0000094u), true), 136);

    // 3. Windows shell path conversion for native Win32 shells (gash.exe)
    EXPECT_EQ(proteus::to_windows_shell_path("/c/Users/addy/proj"), std::string("C:/Users/addy/proj"));
    EXPECT_EQ(proteus::to_windows_shell_path("C:\\Users\\addy\\proj"), std::string("C:/Users/addy/proj"));
    EXPECT_EQ(proteus::to_windows_shell_path("/tmp/proteus.sh"), std::string("/tmp/proteus.sh"));

    // 4. Windows gash prepares a temporary .sh script file instead of passing -c <cmd>
    {
        std::string tmp = make_temp_dir("proteus_gash_prep");
        auto rs = proteus::resolve_shell_spec("gash", true);
        std::string cmd = "git commit -m \"hello 'world'\" && echo \"ok\"";
        auto call = proteus::prepare_shell_call(rs, cmd, tmp, true);
        EXPECT_TRUE(call.ok());
        const auto& argv_out = call.value->argv;
        const std::string& script_path = call.value->script_path;
        EXPECT_TRUE(!script_path.empty());
        EXPECT_EQ(argv_out.size(), static_cast<size_t>(2));
        EXPECT_EQ(argv_out[0], std::string("gash.exe"));
        EXPECT_EQ(argv_out[1], proteus::to_windows_shell_path(script_path));
        EXPECT_TRUE(argv_out[1].find('\\') == std::string::npos);

        FILE* f = std::fopen(script_path.c_str(), "rb");
        EXPECT_TRUE(f != nullptr);
        std::string body;
        if (f) {
            char buf[512];
            size_t n = std::fread(buf, 1, sizeof(buf), f);
            body.assign(buf, n);
            std::fclose(f);
        }
        EXPECT_EQ(body, cmd);
        std::remove(script_path.c_str());
    }

    // 5. Non-Windows gash / POSIX sh keeps -c <cmd> without temp script
    {
        auto rs = proteus::resolve_shell_spec("/bin/sh", false);
        auto call = proteus::prepare_shell_call(rs, "echo \"hi\"", "", false);
        EXPECT_TRUE(call.ok());
        const auto& argv_out = call.value->argv;
        EXPECT_TRUE(call.value->script_path.empty());
        EXPECT_EQ(argv_out.size(), static_cast<size_t>(3));
        EXPECT_EQ(argv_out[1], std::string("-c"));
        EXPECT_EQ(argv_out[2], std::string("echo \"hi\""));
    }

    // 6. Windows gash shell tool description includes forward-slash guidance
    {
        std::string desc = proteus::describe_shell_tool("gash", true);
        EXPECT_TRUE(desc.find("C:/Users/...") != std::string::npos);
        EXPECT_TRUE(desc.find("/c/...") != std::string::npos);
    }

    // 7. Real shell execution verifies quoted strings, exact exit codes, and /dev/null stdin
    if (!skip_on_windows("needs /bin/sh")) {
        std::string ws = make_temp_dir("proteus_shell_quotes");
        proteus::PermissionEngine perms;
        perms.load_defaults(ws);
        perms.set_yolo(true);
        proteus::ToolRuntime rt;
        rt.workspace_dir = ws;
        rt.permissions = &perms;
        rt.spill_dir = ws;
        rt.shell = "/bin/sh";

        auto r_quote = proteus::execute_builtin_tool(
            rt, "shell", R"({"command":"printf '%s' \"hello 'nested' world\""})");
        EXPECT_TRUE(!r_quote.is_error);
        EXPECT_TRUE(r_quote.output.find("exit_code: 0") != std::string::npos);
        EXPECT_TRUE(r_quote.output.find("hello 'nested' world") != std::string::npos);

        auto r_exit2 = proteus::execute_builtin_tool(rt, "shell", R"({"command":"exit 2"})");
        EXPECT_TRUE(r_exit2.is_error);
        EXPECT_TRUE(r_exit2.output.find("exit_code: 2") != std::string::npos);

        // cat must get immediate EOF from /dev/null rather than blocking on parent stdin
        auto r_eof = proteus::execute_builtin_tool(
            rt, "shell", R"({"command":"cat","timeout_ms":3000})");
        EXPECT_TRUE(!r_eof.is_error);
        EXPECT_TRUE(r_eof.output.find("exit_code: 0") != std::string::npos);
    }

    // 8. Relative temp_dir in prepare_shell_call resolves to an absolute script path
    {
        auto rs = proteus::resolve_shell_spec("gash", true);
        auto call = proteus::prepare_shell_call(rs, "echo rel_ok", ".", true);
        EXPECT_TRUE(call.ok());
        const auto& argv_out = call.value->argv;
        const std::string& script_path = call.value->script_path;
        EXPECT_TRUE(!script_path.empty());
        bool is_abs = script_path[0] == '/' ||
                      (script_path.size() >= 2 && script_path[1] == ':');
        EXPECT_TRUE(is_abs);
        EXPECT_EQ(argv_out.size(), static_cast<size_t>(2));
        bool arg_abs = argv_out[1][0] == '/' ||
                       (argv_out[1].size() >= 2 && argv_out[1][1] == ':');
        EXPECT_TRUE(arg_abs);
        std::remove(script_path.c_str());
    }

    // 9. Hook wrapper exiting before a background helper prints decision JSON still enforces deny
    if (!skip_on_windows("needs /bin/sh")) {
        std::string hdir = make_temp_dir("proteus_hook_helper");
        std::string hcfg = proteus::join_path(hdir, "hooks.json");
        write_file_str(
            hcfg,
            R"({"hooks":{"PreToolUse":[{"command":"cat >/dev/null; (sleep 0.4; printf '{\"decision\":\"deny\",\"reason\":\"delayed helper deny\"}') &","timeoutMs":5000}]}})");
        proteus::HookEngine hooks;
        hooks.set_shell("/bin/sh");
        EXPECT_TRUE(hooks.load_hooks_json_explicit(hcfg).ok());
        auto ho = hooks.fire(proteus::HookEvent::PreToolUse, R"({"tool_name":"shell"})", "shell");
        EXPECT_TRUE(ho.action == proteus::HookAction::Deny);
        EXPECT_TRUE(ho.reason.find("delayed helper deny") != std::string::npos);

        // Exit-2 hook with a lingering background pipe holder exceeding timeoutMs must still deny
        std::string hcfg2 = proteus::join_path(hdir, "hooks_exit2.json");
        write_file_str(
            hcfg2,
            R"({"hooks":{"PreToolUse":[{"command":"cat >/dev/null; sleep 3 & echo exit2_holder_deny >&2; exit 2","timeoutMs":600}]}})");
        proteus::HookEngine hooks2;
        hooks2.set_shell("/bin/sh");
        EXPECT_TRUE(hooks2.load_hooks_json_explicit(hcfg2).ok());
        auto ho2 = hooks2.fire(proteus::HookEvent::PreToolUse, R"({"tool_name":"shell"})", "shell");
        EXPECT_TRUE(ho2.action == proteus::HookAction::Deny);
        EXPECT_TRUE(ho2.reason.find("exit2_holder_deny") != std::string::npos);

        // failClosed hook that emits Ask and then stalls past timeoutMs must Deny (not Ask)
        std::string hcfg3 = proteus::join_path(hdir, "hooks_fc_ask.json");
        write_file_str(
            hcfg3,
            R"({"hooks":{"PreToolUse":[{"command":"cat >/dev/null; printf '{\"decision\":\"ask\",\"reason\":\"maybe\"}'; sleep 3","timeoutMs":400,"failClosed":true}]}})");
        proteus::HookEngine hooks3;
        hooks3.set_shell("/bin/sh");
        EXPECT_TRUE(hooks3.load_hooks_json_explicit(hcfg3).ok());
        auto ho3 = hooks3.fire(proteus::HookEvent::PreToolUse, R"({"tool_name":"shell"})", "shell");
        EXPECT_TRUE(ho3.action == proteus::HookAction::Deny);
    }
}

TEST(cache_friendly_folding_compiler_clean_and_edit_diags) {
    std::string ws = make_temp_dir("proteus_perf_fixes");
    EXPECT_TRUE(!ws.empty());
    std::string spill_dir = ws + "/spill";

    // 1. Folding read results records folded_read_paths, avoids redundant pruned_*.log spill,
    //    and ReadLedger::forget_ranges() eliminates false "already in context" dedups while
    //    keeping check_write_allowed() intact.
    std::string sample_path = ws + "/sample.cpp";
    std::string sample_body;
    for (int i = 1; i <= 260; ++i) {
        sample_body += "int fn_" + std::to_string(i) + "() { return " + std::to_string(i) + "; } // padding line text\n";
    }
    write_file_str(sample_path, sample_body);

    proteus::ReadLedger ledger;
    proteus::PermissionEngine perms;
    perms.load_defaults(ws);
    perms.set_yolo(true);
    proteus::ToolRuntime rt;
    rt.workspace_dir = ws;
    rt.permissions = &perms;
    rt.read_ledger = &ledger;
    rt.spill_dir = spill_dir;
    rt.session_tag = "abcd1234";
    rt.enable_feedback = true;

    auto r1 = proteus::execute_builtin_tool(rt, "read", R"({"path":"sample.cpp"})");
    EXPECT_TRUE(!r1.is_error);
    EXPECT_TRUE(r1.output.find("fn_1()") != std::string::npos);

    // Confirm dedup triggers while still in context
    auto r_dedup = proteus::execute_builtin_tool(rt, "read", R"({"path":"sample.cpp"})");
    EXPECT_TRUE(!r_dedup.is_error);
    EXPECT_TRUE(r_dedup.output.find("already in context") != std::string::npos);

    // Simulate aged conversation where the read result gets folded
    std::vector<proteus::Message> msgs;
    {
        proteus::Message am;
        am.role = proteus::Role::Assistant;
        am.tool_calls.push_back({"tc_read_1", "read", R"({"path":"sample.cpp"})", ""});
        msgs.push_back(std::move(am));
        proteus::Message tm;
        tm.role = proteus::Role::Tool;
        tm.tool_results.push_back({"tc_read_1", "read", r1.output, false});
        msgs.push_back(std::move(tm));
    }
    for (int i = 0; i < 6; ++i) {
        proteus::Message tm;
        tm.role = proteus::Role::Tool;
        tm.tool_results.push_back({"tc_pad_" + std::to_string(i), "shell", "ok", false});
        msgs.push_back(std::move(tm));
    }
    auto fr = proteus::fold_aged_tool_results(msgs, /*cache_cold=*/true, 0, 10,
                                              /*keep_recent=*/4, /*min_context_tokens=*/1000,
                                              spill_dir, nullptr, 10000);
    EXPECT_EQ(fr.folded_count, static_cast<size_t>(1));
    EXPECT_EQ(fr.folded_read_paths.size(), static_cast<size_t>(1));
    EXPECT_EQ(fr.folded_read_paths[0], std::string("sample.cpp"));
    EXPECT_TRUE(msgs[1].tool_results[0].content.find("Folded earlier read result for sample.cpp") !=
                std::string::npos);
    EXPECT_TRUE(msgs[1].tool_results[0].content.find("pruned_") == std::string::npos);

    // Notify ReadLedger of folded ranges -> next read returns real content immediately
    ledger.forget_ranges(sample_path);
    EXPECT_TRUE(ledger.check_write_allowed(sample_path).ok());  // write safety still intact
    auto r_after = proteus::execute_builtin_tool(rt, "read", R"({"path":"sample.cpp"})");
    EXPECT_TRUE(!r_after.is_error);
    EXPECT_TRUE(r_after.output.find("fn_1()") != std::string::npos);
    EXPECT_TRUE(r_after.output.find("already in context") == std::string::npos);

    // 2. clean_terminal_output collapses runs of 3+ verbose compiler invocations while preserving
    //    compiler diagnostics and test summary lines.
    std::string build_log;
    for (int i = 0; i < 16; ++i) {
        build_log +=
            "third_party/cosmocc/bin/x86_64-unknown-cosmo-c++ -mcosmo -std=gnu++20 "
            "-fno-exceptions -fno-rtti -Wall -Wextra -Wno-unused-parameter -Isrc "
            "-Ithird_party/yyjson/src -Ithird_party/sqlite -Ithird_party/quickjs "
            "-c src/mod_" + std::to_string(i) + ".cpp -o build/obj/mod_" + std::to_string(i) + ".o\n";
    }
    build_log += "src/mod_7.cpp:42:10: error: undeclared identifier 'oops'\n";
    build_log += "Summary: 46 passed, 1 failed\n";
    std::string cleaned_build = proteus::clean_terminal_output(build_log);
    EXPECT_TRUE(cleaned_build.size() < build_log.size() / 2);
    EXPECT_TRUE(cleaned_build.find("[collapsed 14 compiler command lines]") != std::string::npos);
    EXPECT_TRUE(cleaned_build.find("undeclared identifier 'oops'") != std::string::npos);
    EXPECT_TRUE(cleaned_build.find("Summary: 46 passed, 1 failed") != std::string::npos);

    // 3. edit reports exact occurrence line numbers on duplicates and supports replace_all in edits[]
    std::string dup_path = ws + "/dup.txt";
    write_file_str(dup_path, "line1\nTOKEN\nline3\nTOKEN\nline5\nTOKEN\n");

    auto e_single = proteus::execute_builtin_tool(
        rt, "edit", R"({"path":"dup.txt","target":"TOKEN","replacement":"REPL"})");
    EXPECT_TRUE(e_single.is_error);
    EXPECT_TRUE(e_single.output.find("3 occurrences at lines 2, 4, 6") != std::string::npos);

    auto e_batch_err = proteus::execute_builtin_tool(
        rt, "edit", R"({"path":"dup.txt","edits":[{"target":"TOKEN","replacement":"REPL"}]})");
    EXPECT_TRUE(e_batch_err.is_error);
    EXPECT_TRUE(e_batch_err.output.find("3 occurrences at lines 2, 4, 6") != std::string::npos);

    auto e_batch_ok = proteus::execute_builtin_tool(
        rt, "edit",
        R"({"path":"dup.txt","edits":[{"target":"TOKEN","replacement":"REPL","replace_all":true},{"target":"line1","replacement":"HEADER"}]})");
    EXPECT_TRUE(!e_batch_ok.is_error);
    EXPECT_EQ(read_file_str(dup_path), std::string("HEADER\nREPL\nline3\nREPL\nline5\nREPL\n"));
}

}  // namespace
