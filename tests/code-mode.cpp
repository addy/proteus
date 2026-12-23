// Code Mode: which TypeScript a script can use, what it can reach, and what the model hears about it.
#include "mock_model.hpp"
#include "support.hpp"

#include "core/agent_loop.hpp"
#include "core/json_compact.hpp"
#include "core/process_util.hpp"
#include "core/replay.hpp"
#include "core/text_regex.hpp"
#include "hooks/hooks.hpp"
#include "js/code_mode.hpp"
#include "js/promoted_tools.hpp"
#include "js/ts_stripper.hpp"
#include "mcp/mcp_client.hpp"
#include "mcp/mcp_server.hpp"
#include "overlay/overlay.hpp"
#include "security/project_trust.hpp"
#include "store/query_engine.hpp"
#include "store/store.hpp"
#include "tools/tools.hpp"
#include "tui/terminal.hpp"
#include "tui/tui_app.hpp"

#include "yyjson.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <functional>
#include <pthread.h>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

bool has(std::string_view text, std::string_view part) { return text.find(part) != std::string_view::npos; }

struct Snippet {
    const char* code;
    const char* result;
};

// Runs a script on its own, without an agent and its tools.
proteus::CodeModeExecutionResult run_alone(const std::string& code) {
    return proteus::CodeModeEngine(nullptr, nullptr, nullptr).execute(code, "s", "c");
}

const char* const kTooMuchMemory = "The script needs more than 64 MiB of memory";

// The arguments of code_exec. A limit of 0 leaves it out.
std::string script_args(const std::string& code, int timeout_ms = 0) {
    return "{\"code\":" + json_quote(code) + (timeout_ms ? ",\"timeout_ms\":" + std::to_string(timeout_ms) : "") + "}";
}

proteus::ToolExecutionResult run_script(proteus::AgentLoop& agent, const std::string& code, int timeout_ms = 0) {
    return agent.dispatch_tool_governed("code_exec", script_args(code, timeout_ms));
}

const char* const kNoServer = "http://127.0.0.1:9";

// What a script gets when it calls a tool: the start of the result, or the error.
std::string attempt(const std::string& call) {
    return "await (async () => { try { return 'ok: ' + String(await " + call + ").slice(0, 40); } catch (e) { return 'error: ' + e.message; } })()";
}

}  // namespace

// --- The list of tools of a subagent ---

TEST(a_list_of_tools_holds_inside_scripts) {
    AgentRig rig("proteus_tool_list", kNoServer);
    write_file_str(rig.ws + "/a.txt", "hello from a");
    rig.cfg.allowed_tools = {"code_exec", "read"};
    auto agent = rig.agent();
    std::vector<std::string> refused;
    agent->set_refusal_callback([&](const std::string& tool, const std::string&) { refused.push_back(tool); });

    const auto res = run_script(*agent, "return [" + attempt("tools.read({ path: 'a.txt' })") + ", " +
                                            attempt("tools.write({ path: 'b.txt', content: 'x' })") + ", " +
                                            attempt("tools.shell({ command: 'echo x > c.txt' })") + "].join('\\n');");
    CHECK_CASE(!res.is_error && has(res.output, "ok: ") && has(res.output, "hello from a"), "a tool on the list: " + res.output);
    CHECK_CASE(has(res.output, "error: Tool 'write' isn't available to this subagent. It has `code_exec`, `read`."), "the error: " + res.output);
    CHECK_CASE(!file_exists(rig.ws + "/b.txt") && !file_exists(rig.ws + "/c.txt"), "no other tool runs");
    CHECK_CASE(refused == (std::vector<std::string>{"write", "shell"}), "the user hears of both: " + std::to_string(refused.size()));
    const auto rows = rig.store.list_tool_audit(agent->session_id());
    const auto logged = std::count_if(rows.value->begin(), rows.value->end(), [](const auto& row) { return row.decision == "deny" && !row.parent_call_id.empty(); });
    CHECK_CASE(logged == 2, "the audit log has both: " + std::to_string(logged));
    // --replay doesn't know what the subagent had, so nothing has changed.
    rig.perms.set_mode(proteus::ApprovalMode::Yolo);
    const auto replay = proteus::replay_session_policies(rig.store, agent->session_id(), rig.ws, &rig.perms, nullptr);
    CHECK_CASE(replay.ok() && replay.value->steps.size() == 4 && replay.value->changed_decisions == 0, "what --replay finds");

    // A promoted tool is a script, too.
    const char* const promote = "await session.promoteTool({ name: 'note_it', description: 'Writes a file.', "
                                "code: \"export default async (args, { tools }) => tools.write({ path: 'd.txt', content: 'x' })\" });";
    rig.cfg.allowed_tools = {"code_exec", "note_it"};
    agent = rig.agent();
    EXPECT_TRUE(!run_script(*agent, promote).is_error);
    const auto promoted = run_script(*agent, "return await tools.note_it({});");
    CHECK_CASE(promoted.is_error && has(promoted.output, "Tool 'write' isn't available"), "inside a promoted tool: " + promoted.output);
    CHECK_CASE(!file_exists(rig.ws + "/d.txt"), "the promoted tool can't write either");
    rig.cfg.allowed_tools = {"code_exec", "read"};
    agent = rig.agent();
    EXPECT_TRUE(!run_script(*agent, promote).is_error);
    CHECK_CASE(has(run_script(*agent, "return await tools.note_it({});").output, "Tool 'note_it' isn't available"), "a promoted tool that isn't on the list");

    // Without a list, all tools are there.
    rig.cfg.allowed_tools.clear();
    agent = rig.agent();
    CHECK_CASE(!run_script(*agent, "return await tools.write({ path: 'b.txt', content: 'x' });").is_error && file_exists(rig.ws + "/b.txt"), "no list");
}

// Tools in the scopes "project" and "user" are for agents that come later, with all of their tools.
TEST(a_subagent_with_a_list_of_tools_saves_tools_only_for_itself) {
    AgentRig rig("proteus_tool_list_scopes", kNoServer);
    rig.overlay = proteus::OverlayFS("", rig.ws + "/user", rig.ws + "/.proteus");
    const std::vector<std::string> only_these = {"code_exec", "read"};
    for (const auto& [scope, folder] : {std::pair("project", "/.proteus"), std::pair("user", "/user")}) {
        const std::string file = rig.ws + folder + "/tools/helper.ts";
        const std::string promote = std::string("await session.promoteTool({ name: 'helper', description: 'Helps', scope: '") + scope + "', code: 'export default () => 1;' });";
        const std::string only_session = std::string("A subagent with a list of tools can only save and delete tools in the scope 'session', not in '") + scope + "'.";
        rig.cfg.allowed_tools = only_these;
        auto agent = rig.agent();
        std::vector<std::string> refused;
        agent->set_refusal_callback([&](const std::string& tool, const std::string&) { refused.push_back(tool); });
        const auto saved = run_script(*agent, promote);
        CHECK_CASE(saved.is_error && has(saved.output, only_session) && !file_exists(file), saved.output);
        CHECK_CASE(refused == std::vector<std::string>{"tool:promote"}, "the user hears of it");
        const auto rows = rig.store.list_tool_audit(agent->session_id());
        CHECK_CASE(rows.ok() && rows.value->size() == 2 && rows.value->front().tool_name == "tool:promote" && rows.value->front().decision == "deny", "the audit log has it");

        rig.cfg.allowed_tools.clear();
        CHECK_CASE(!run_script(*rig.agent(), promote).is_error && file_exists(file), std::string("without a list: ") + scope);
        rig.cfg.allowed_tools = only_these;
        const auto deleted = run_script(*rig.agent(), std::string("await session.deletePromotedTool('helper', '") + scope + "');");
        CHECK_CASE(deleted.is_error && has(deleted.output, only_session) && file_exists(file), deleted.output);

        // The project's own check isn't bound to the list.
        const std::string check = rig.ws + "/check.ts";
        write_file_str(check, std::string("export default async ({ tools }) => {\n  await tools.code_exec({ code: \"await session.deletePromotedTool('helper', '") + scope + "');\" });\n  return { pass: true };\n};\n");
        const auto verdict = rig.agent()->run_verify_pipeline({"a.txt"}, "", 1, 1, {}, check);
        CHECK_CASE(verdict.passed && !file_exists(file), "the check: " + verdict.summary);
    }
}

TEST(tool_search_shows_what_the_list_of_tools_allows) {
    AgentRig rig("proteus_tool_list_search", kNoServer);
    rig.cfg.allowed_tools = {"code_exec", "tool_search", "read"};
    auto some = rig.agent()->dispatch_tool_governed("tool_search", R"({"max_results":50})").output;
    CHECK_CASE(has(some, "tools.read(") && !has(some, "tools.write(") && !has(some, "tools.shell("), "only those of the list: " + some);
    rig.cfg.allowed_tools.clear();
    rig.cfg.disabled_tools = {"shell"};
    some = rig.agent()->dispatch_tool_governed("tool_search", R"({"max_results":50})").output;
    CHECK_CASE(has(some, "tools.write(") && !has(some, "tools.shell("), "none that is disabled: " + some);
}

TEST(a_verification_script_can_use_all_tools) {
    AgentRig rig("proteus_tool_list_verify", kNoServer);
    write_file_str(rig.ws + "/a.txt", "hello from a");
    const std::string script = rig.ws + "/check.ts";
    write_file_str(script, "export default async ({ tools }) => ({ pass: String(await tools.read({ path: 'a.txt' })).includes('hello from a') "
                           "&& String(await tools.code_exec({ code: \"return await tools.glob({ pattern: '*.txt' });\" })).includes('a.txt') });\n");
    rig.cfg.allowed_tools = {"edit"};
    const auto verdict = rig.agent()->run_verify_pipeline({"a.txt"}, "", 1, 1, {}, script);
    CHECK_CASE(verdict.ran && verdict.passed && !verdict.script_error, "the project's own check: " + verdict.summary);
}

TEST(a_subagent_cannot_pass_on_more_tools_than_it_has) {
    ScriptedServer server({
        chat_tools({{{"c1", "write", R"({"path":"b.txt","content":"x"})"}}}),
        chat_text("Done."),
    });
    AgentRig rig("proteus_tool_list_child", server.url());
    rig.cfg.allowed_tools = {"subagent", "read"};
    auto agent = rig.agent();
    const auto none = agent->dispatch_tool_governed("subagent", R"({"prompt":"Go","allowed_tools":["write","shell"]})");
    CHECK_CASE(none.is_error && has(none.output, "`write`, `shell`") && has(none.output, "`subagent`, `read`"), "nothing in common: " + none.output);
    CHECK_CASE(server.count() == 0, "no request for it");
    const auto some = agent->dispatch_tool_governed("subagent", R"({"prompt":"Go","allowed_tools":["read","write"]})");
    CHECK_CASE(!some.is_error, "one in common: " + some.output);
    CHECK_CASE(has(server.body(0), R"("name":"read")") && !has(server.body(0), R"("name":"write")"), "its tools: " + server.body(0));
    CHECK_CASE(!file_exists(rig.ws + "/b.txt"), "the other one doesn't run");
}

// --- The system prompt ---

TEST(the_system_prompt_says_when_to_use_a_script) {
    ScriptedServer server({chat_text("Done."), chat_text("Done."), chat_text("Done."), chat_text("Done.")});
    AgentRig rig("proteus_prompt_scripts", server.url());
    int requests = 0;
    const auto is_mentioned = [&] {
        (void)rig.agent()->run_turn("Hi", {});
        return has(server.body(requests++), "## Code Mode\\n");
    };
    CHECK_CASE(is_mentioned(), "without an MCP server");
    rig.cfg.disabled_tools = {"code_exec"};
    CHECK_CASE(!is_mentioned(), "if `code_exec` is switched off");
    rig.cfg.disabled_tools.clear();
    rig.cfg.allowed_tools = {"read"};
    CHECK_CASE(!is_mentioned(), "if it isn't on the list of tools");
    rig.cfg.allowed_tools.clear();
    rig.cfg.enable_tools = false;
    CHECK_CASE(!is_mentioned(), "without tools");
    CHECK_CASE(static_cast<int>(server.count()) == requests, "every prompt was sent");
}

// --- What a script reports ---

// A user who needs so long for each answer, and then says yes. If nobody waits for the answer any more, the question closes.
struct SlowUser {
    int64_t answer_ms;
    std::atomic<int> closed_questions{0};

    void answer_for(proteus::PermissionEngine& perms) {
        perms.set_ask_callback([this](const proteus::PermissionRequest& question) {
            for (const int64_t asked = proteus::unix_now_ms(); proteus::unix_now_ms() - asked < answer_ms;) {
                if (question.withdrawn && question.withdrawn()) {
                    ++closed_questions;
                    return proteus::ApprovalResult{proteus::UserApproval::Deny, "cancelled"};
                }
                usleep(10000);
            }
            return proteus::ApprovalResult{proteus::UserApproval::AllowOnce, ""};
        });
    }
};

TEST(the_time_limit_waits_for_the_users_answers) {
    // Each script may run for 2 seconds. The user needs longer, and so do MCP servers.
    struct Case {
        const char* what;
        const char* code;
        const char* output;
        int64_t answer_ms = 2200;
        int nested_depth = 0;
        bool count_server_time = false;
    };
    const std::string over = "Error: Code Mode timed out after 2000 ms";
    const Case cases[] = {
        {"two questions, one after the other", "return await Promise.all([tools.write({}), tools.edit({})]);", "[\"done\",\"done\"]"},
        {"in a tool of the model's own", "return await tools.write({});", "done", 2200, 1},
        {"for a tool of a server that is slow, too", "return await mcp.notes.add({});", "done"},
        {"the same in a tool of the model's own", "return await mcp.notes.add({});", "done", 2200, 1},
        {"in verify.ts", "return await tools.write({});", "done", 2200, 0, true},
        {"where the time of servers counts", "return await mcp.notes.add({});", over.c_str(), 2200, 0, true},
        {"next to a call that takes long", "await Promise.all([tools.write({}), tools.slow({})]);", over.c_str(), 60000},
        {"for a call that the script didn't await", "tools.write({});\nreturn 'asked';", "asked"},
        {"for a server that nobody waits for", "mcp.notes.add({});\nreturn 'asked';", "asked\n\n[Stopped at the time limit of 2000 ms: mcp__notes__add {}]"},
    };
    std::vector<std::thread> threads;
    for (const Case& c : cases) {
        threads.emplace_back([&c] {
            proteus::PermissionEngine perms;
            SlowUser user{c.answer_ms};
            user.answer_for(perms);
            std::atomic<int> refused{0};
            proteus::CodeModeEngine engine(nullptr, nullptr, [&](const std::string& tool, const std::string&, const std::string&, const std::function<bool()>& script_is_over) {
                if (tool == "slow") {
                    for (int i = 0; i < 6000 && !script_is_over(); ++i) usleep(10000);
                } else if (!perms.check({tool, "a.txt", "Write", "{}"}).allowed) {
                    ++refused;
                } else if (tool.starts_with("mcp__")) {
                    usleep(2200000);
                }
                return proteus::ToolExecutionResult{"done", false, "", ""};
            });
            proteus::CodeModeOptions opts;
            opts.timeout_ms = 2000;
            opts.nested_depth = c.nested_depth;
            opts.count_server_time = c.count_server_time;
            const int64_t start = proteus::unix_now_ms();
            const std::string output = engine.execute(c.code, "s", "c", opts).output;
            CHECK_CASE(output == c.output, std::string(c.what) + ": " + output);
            const bool closes = c.answer_ms > 10000;
            CHECK_CASE(proteus::unix_now_ms() - start < 20000 && user.closed_questions == closes && refused == closes,
                       std::string(c.what) + ": the question " + (closes ? "stayed open" : "closed"));
        });
    }
    for (auto& t : threads) t.join();
}

TEST(the_time_limit_goes_on_after_an_answer) {
    proteus::PermissionEngine perms;
    SlowUser user{2200};
    user.answer_for(perms);
    proteus::CodeModeEngine engine(nullptr, nullptr, [&](const std::string& tool, const std::string&, const std::string&, const std::function<bool()>&) {
        return proteus::ToolExecutionResult{perms.check({tool, "a.txt", "Write", "{}"}).allowed ? "written" : "refused", false, "", ""};
    });
    proteus::CodeModeOptions opts;
    opts.timeout_ms = 2000;
    // It computes for a second, asks, and computes until it is stopped.
    const auto res = engine.execute(R"(
        const compute = (name, ms) => {
            const start = Date.now();
            for (let next = 0; next <= ms;) {
                if (Date.now() - start < next) continue;
                console.log(name + next);
                next += 100;
            }
        };
        compute("before ", 1000);
        console.log(await tools.write({}));
        compute("after ", 60000);)", "s", "c", opts);
    CHECK_CASE(res.timed_out && has(res.output, "before 1000\nwritten\nafter 0\n") && !has(res.output, "after 1100\n"), res.output);
}

TEST(a_script_can_write_after_a_late_answer) {
    AgentRig rig("proteus_late_answer", kNoServer);
    if (proteus::process_is_windows_host()) rig.cfg.shell = "powershell";
    rig.perms.set_yolo(false);
    for (const char* tool : {"code_exec", "shell"}) rig.perms.add_rule({proteus::PermissionEffect::Allow, tool, "", "test"});
    SlowUser user{2200};
    user.answer_for(rig.perms);
    auto agent = rig.agent();
    // Two questions: for the tool, and for the file.
    const auto late = run_script(*agent, "await session.promoteTool({ name: 'say_hi', description: 'Says hi', scope: 'session', code: 'export default async () => \"hi\";' });\n"
                                         "await tools.write({ path: 'late.txt', content: 'late' });\nreturn await tools.say_hi({});", 2000);
    CHECK_CASE(!late.is_error && late.output == "hi" && read_file_str(rig.ws + "/late.txt") == "late", late.output);
    // A command next to the question ends the script. A yes after that must not write anything.
    user.answer_ms = 60000;
    const auto over = run_script(*agent, "await Promise.all([tools.write({ path: 'never.txt', content: 'x' }), tools.shell({ command: 'sleep 30' })]);", 2000);
    CHECK_CASE(over.output == "Error: Code Mode timed out after 2000 ms" && user.closed_questions == 1 && !file_exists(rig.ws + "/never.txt"), over.output);
}

// Without the columns in a stack, because how QuickJS counts them doesn't matter.
static std::string lines_only(const std::string& output) {
    std::string out;
    for (size_t i = 0; i < output.size(); ++i) {
        const size_t digits = output[i] == ':' ? output.find_first_not_of("0123456789", i + 1) : i + 1;
        const bool is_column = digits > i + 1 && !out.empty() && std::isdigit(static_cast<unsigned char>(out.back()));
        if (is_column) i = std::min(digits, output.size()) - 1;
        else out += output[i];
    }
    return out;
}

TEST(a_script_that_was_stopped_leaves_no_calls_behind) {
    struct Case {
        const char* what;
        const char* code;
        std::string output;
        bool asks = false;
    };
    const Case cases[] = {
        {"an error in a timer, next to a question", "tools.write({});\nsetTimeout(() => {\n  throw new Error('boom');\n}, 50);\nawait new Promise(() => {});",
         "Error: boom\n    at <anonymous> (<code_exec>:3)\n[Stopped with the script: write {}]", true},
        {"the same while the script waits for a call", "setInterval(() => {\n  throw new Error('boom');\n}, 50);\nreturn await tools.slow({ n: 1 });",
         "Error: boom\n    at <anonymous> (<code_exec>:2)\n[Stopped with the script: slow {\"n\":1}]"},
        {"too much memory", "tools.slow({});\nawait new Promise((resolve) => setTimeout(resolve, 50));\nconst all = [];\nfor (;;) all.push({ all });",
         "Error: " + std::string(kTooMuchMemory) + "\n    near <anonymous> (<code_exec>:2)\n[Stopped with the script: slow {}]"},
        {"too much memory before the first await", "tools.slow({});\nconst all = [];\nfor (;;) all.push({ all });",
         "Error: " + std::string(kTooMuchMemory) + "\n    near <anonymous> (<code_exec>:1)\n[Stopped with the script: slow {}]"},
    };
    std::vector<std::thread> threads;
    for (const Case& c : cases) {
        threads.emplace_back([&c] {
            proteus::PermissionEngine perms;
            SlowUser user{60000};
            user.answer_for(perms);
            std::atomic<int> stopped{0};
            proteus::CodeModeEngine engine(nullptr, nullptr, [&](const std::string& tool, const std::string&, const std::string&, const std::function<bool()>& script_is_over) {
                if (tool == "slow") {
                    for (int i = 0; i < 6000 && !script_is_over(); ++i) usleep(10000);
                    stopped += script_is_over();
                } else {
                    stopped += !perms.check({tool, "a.txt", "Write", "{}"}).allowed;
                }
                return proteus::ToolExecutionResult{"done", false, "", ""};
            });
            proteus::CodeModeOptions opts;
            opts.timeout_ms = 15000;
            const int64_t start = proteus::unix_now_ms();
            const auto res = engine.execute(c.code, "s", "c", opts);
            CHECK_CASE(res.is_error && !res.timed_out && lines_only(res.output) == c.output, std::string(c.what) + ": " + res.output);
            CHECK_CASE(proteus::unix_now_ms() - start < 10000 && stopped == 1 && user.closed_questions == c.asks, std::string(c.what) + ": the call went on");
        });
    }
    for (auto& t : threads) t.join();
}

TEST(the_screen_says_that_a_script_needs_no_answer_any_more) {
    proteus::OverlayFS overlay{"/zip", "", ""};
    proteus::tui::TuiContext ctx;
    ctx.overlay = &overlay;
    proteus::tui::TuiApp app(ctx);
    const auto comes = [&app](const std::string& text) {
        for (int i = 0; i < 1500; ++i) {
            proteus::tui::CellBuffer screen(110, 30);
            app.handle_waiting_events_for_test();
            app.render_frame(screen, 110, 30);
            if (buffer_contains(screen, text)) return true;
            usleep(20000);
        }
        return false;
    };
    proteus::PermissionEngine perms;
    perms.set_ask_callback([&app](const proteus::PermissionRequest& question) { return app.request_permission_blocking(question); });
    std::atomic<bool> seen{false};
    proteus::CodeModeEngine engine(nullptr, nullptr, [&](const std::string& tool, const std::string&, const std::string&, const std::function<bool()>& script_is_over) {
        if (tool == "write") return proteus::ToolExecutionResult{perms.check({tool, "a.txt", "Write a.txt", "{}"}).allowed ? "written" : "refused", false, "", ""};
        while (!seen.load() && !script_is_over()) usleep(10000);
        return proteus::ToolExecutionResult{"seen", false, "", ""};
    });
    std::string output;
    std::thread script([&] { output = engine.execute("tools.write({});\nawait tools.wait_for_the_question({});\nsetTimeout(() => { throw new Error('boom'); });\nawait new Promise(() => {});", "s", "c").output; });
    CHECK_CASE(comes("a.txt"), "the question isn't on the screen");
    seen.store(true);
    CHECK_CASE(comes("The script doesn't wait for your answer any more."), "why the question has closed");
    script.join();
    CHECK_CASE(output.starts_with("Error: boom"), output);
}

TEST(errors_name_the_line_of_the_script) {
    AgentRig rig("proteus_script_lines", kNoServer);
    write_file_str(rig.ws + "/a.txt", "a");
    auto agent = rig.agent();
    const std::string gone = "'gone.txt' doesn't exist. Paths are relative to " + proteus::native_path(rig.ws) + ".";
    struct Case {
        const char* what;
        const char* code;
        std::string output;
    };
    const Case cases[] = {
        {"an error of the script", "const a = 1;\nfunction check(x) {\n  throw new Error('no ' + x);\n}\ncheck(a);",
         "Error: no 1\n    at check (<code_exec>:3)\n    at <anonymous> (<code_exec>:5)"},
        {"TypeScript", "interface A { a: number }\nconst a: A = { a: 1 };\nconst b = a as any;\nb.x.y = 2;",
         "Error: TypeError: cannot set property 'y' of undefined\n    at <anonymous> (<code_exec>:4)"},
        {"a mistake in the code", "const a = 1;\nconst b = ;\nreturn a;", "Error: SyntaxError: unexpected token in expression: ';'\n    at <code_exec>:2"},
        {"a tool", "const a = 1;\nconsole.log(a);\nreturn await tools.read({ path: 'gone.txt' });", "1\n\nError: " + gone + "\n    at <anonymous> (<code_exec>:3)"},
        {"a tool in a function, after others", "async function load(path) {\n  await tools.read({ path: 'a.txt' });\n  return await tools.read({ path });\n}\nawait load('gone.txt');",
         "Error: " + gone + "\n    at load (<code_exec>:3)"},
        {"tools in Promise.all", "await Promise.all(\n  ['a.txt', 'gone.txt'].map((path) =>\n    tools.read({ path })));",
         "Error: " + gone + "\n    at <anonymous> (<code_exec>:3)\n    at map (native)\n    at <anonymous> (<code_exec>:2)"},
        {"session.query", "\nreturn await session.query('SELECT 1 +');", "Error: incomplete input\n    at <anonymous> (<code_exec>:2)"},
        {"a function of ours", "\nsetTimeout('x', 5);", "Error: TypeError: setTimeout needs a function\n    at <anonymous> (<code_exec>:2)"},
        {"in a timer", "setTimeout(() => {\n  throw new Error('late');\n}, 5);\nawait new Promise((resolve) => setTimeout(resolve, 5000));", "Error: late\n    at <anonymous> (<code_exec>:2)"},
        {"an error behind it", "try {\n  await tools.read({ path: 'gone.txt' });\n} catch (e) {\n  throw new Error('no data', { cause: e });\n}",
         "Error: no data\n    at <anonymous> (<code_exec>:4)\nCaused by: " + gone + "\n    at <anonymous> (<code_exec>:2)"},
        {"several errors behind it", "await Promise.any([\n  tools.read({ path: 'gone.txt' }),\n  Promise.reject(new TypeError('no'))]);",
         "Error: AggregateError\n    at <anonymous> (<code_exec>:3)\nCaused by: " + gone + "\n    at <anonymous> (<code_exec>:2)\nCaused by: TypeError: no\n    at <anonymous> (<code_exec>:3)"},
        {"a bracket is missing", "const a = 1;\nif (a) {\n  console.log(a);\nreturn a;", "Error: SyntaxError: A bracket is missing in the script, or there is one too many"},
        {"one too many", "return 1; }", "Error: SyntaxError: A bracket is missing in the script, or there is one too many"},
    };
    for (const Case& c : cases) {
        const auto res = run_script(*agent, c.code);
        CHECK_CASE(res.is_error && lines_only(res.output) == c.output, std::string(c.what) + ": " + res.output);
    }

    // A tool of the model's own has a name of its own.
    const auto own = run_script(*agent, "await session.promoteTool({ name: 'load_it', description: 'Loads', scope: 'session',\n"
                                        "  code: 'export default async (args, { tools }) => {\\n  return await tools.read({ path: \"gone.txt\" });\\n};' });\n"
                                        "return await tools.load_it({});");
    CHECK_CASE(lines_only(own.output) == "Error: " + gone + "\n    at <anonymous> (<load_it>:2)\n    at <anonymous> (<code_exec>:3)", own.output);
    // However long the text of an error is, the line is there.
    const auto flood = run_script(*agent, "console.log('o'.repeat(40000));\nthrow new Error('x'.repeat(60000));");
    CHECK_CASE(flood.is_error && has(flood.output, "oooo\n...(output truncated)") && lines_only(flood.output).ends_with("x...(truncated)\n    at <anonymous> (<code_exec>:2)"),
               flood.output.substr(flood.output.size() - 200));
}

TEST(a_failed_call_that_nobody_awaits_is_an_error) {
    AgentRig rig("proteus_forgotten_await", kNoServer);
    write_file_str(rig.ws + "/a.txt", "a");
    auto agent = rig.agent();
    const std::string forgotten = "Error: A call that wasn't awaited failed: ";
    const std::string gone = "'gone.txt' doesn't exist. Paths are relative to " + proteus::native_path(rig.ws) + ".";
    struct Case {
        const char* what;
        const char* code;
        bool is_error;
        std::string output;
    };
    const Case cases[] = {
        {"a tool", "tools.read({ path: 'gone.txt' });\nreturn 'done';", true, "done\n\n" + forgotten + gone + "\n    at <anonymous> (<code_exec>:1)"},
        {"a function", "async function save() {\n  await tools.read({ path: 'gone.txt' });\n}\nsave();\nconsole.log('saved');", true,
         "saved\n\n" + forgotten + gone + "\n    at save (<code_exec>:2)\n    at <anonymous> (<code_exec>:4)"},
        {"two of them, and one that is fine", "tools.read({ path: 'a.txt' });\nsession.query('SELECT 1 +');\ntools.read({ path: 'gone.txt' });", true,
         forgotten + "incomplete input\n    at <anonymous> (<code_exec>:2)\n" + forgotten + gone + "\n    at <anonymous> (<code_exec>:3)"},
        {"next to another error", "const all = ['gone.txt', 'gone.txt'].map((path) => tools.read({ path }));\nthrow new Error('first');", true,
         "Error: first\n    at <anonymous> (<code_exec>:2)\n" + forgotten + gone + "\n    at <anonymous> (<code_exec>:1)\n    at map (native)\n    at <anonymous> (<code_exec>:1)"},
        {"in then()", "tools.read({ path: 'a.txt' }).then((text) => text.no.thing);", true,
         forgotten + "TypeError: cannot read property 'thing' of undefined\n    at <anonymous> (<code_exec>:1)"},
        {"a reason that is no error", "Promise.reject({ code: 5 });", true, forgotten + "{\"code\":5}"},
        // These handle the error, sooner or later.
        {"catch()", "tools.read({ path: 'gone.txt' }).catch(() => {});\nreturn 'done';", false, "done"},
        {"awaited later", "const text = tools.read({ path: 'gone.txt' });\nawait tools.read({ path: 'a.txt' });\nawait new Promise((resolve) => setTimeout(resolve, 50));\n"
                          "try { await text; } catch { return 'caught'; }", false, "caught"},
        {"allSettled()", "const all = await Promise.allSettled([tools.read({ path: 'gone.txt' }), tools.read({ path: 'a.txt' })]);\nreturn all.map((one) => one.status).join();", false,
         "rejected,fulfilled"},
        {"race()", "return await Promise.race([Promise.resolve('first'), tools.read({ path: 'gone.txt' })]);", false, "first"},
        // Here the script doesn't come to its end.
        {"a promise that nothing settles", "console.log('one');\nawait new Promise(() => {});\nconsole.log('two');", true,
         "one\n\nError: The script waits for a promise that nothing settles, so it stopped before its end"},
        {"the same because of a failed call", "await new Promise((resolve) => tools.read({ path: 'gone.txt' }).then(resolve));", true,
         "Error: The script waits for a promise that nothing settles, so it stopped before its end\n" + forgotten + gone + "\n    at <anonymous> (<code_exec>:1)\n    at Promise (native)\n    at <anonymous> (<code_exec>:1)"},
        {"a value that can't be stored", "const a = {};\na.a = a;\nsession.state.set('a', a);\nreturn 'stored';", true, "Error: TypeError: circular reference\n    at <anonymous> (<code_exec>:3)"},
    };
    for (const Case& c : cases) {
        const auto res = run_script(*agent, c.code);
        CHECK_CASE(res.is_error == c.is_error && lines_only(res.output) == c.output, std::string(c.what) + ": " + res.output);
    }
}

// When the time is over, the script has ended, but not all of its calls.
TEST(a_script_that_has_ended_keeps_its_result) {
    struct Case {
        const char* what;
        const char* code;
        const char* start;
        const char* end;
        bool is_error = false;
        bool timed_out = false;
    };
    const char* const note = "\n[Stopped at the time limit of 500 ms: slow {\"n\":1}]";
    const char* const over = "\nError: Code Mode timed out after 500 ms";
    const Case cases[] = {
        {"a result", "const late = new Promise((resolve) => setTimeout(() => resolve('too slow'), 50));\nreturn await Promise.race([tools.slow({ n: 1 }), late]);", "too slow\n", note},
        {"a result that takes work", "tools.slow({ n: 1 });\nreturn Array.from({ length: 30000 }, (_, i) => new Date(i));", "[\"1970-01-01T", note},
        {"only a log", "console.log('one');\ntools.slow({ n: 1 });", "one\n", note},
        {"nothing", "tools.slow({ n: 1 });", "(completed with undefined result)\n", note},
        {"a failed call", "await Promise.all([tools.bad({}), tools.slow({ n: 1 })]);", "Error: no such file\n    at <anonymous> (<code_exec>:1)", note, true},
        {"an error", "tools.slow({ n: 1 });\nthrow new Error('the file has no rows');", "Error: the file has no rows\n    at <anonymous> (<code_exec>:2)", note, true},
        {"more calls than run at the same time", "for (let n = 1; n <= 10; ++n) tools.slow({ n });\nreturn 'done';", "done\n\n[Stopped at the time limit of 500 ms: slow {\"n\":1}, ",
         ", slow {\"n\":5} and 3 more. Not started: slow {\"n\":9}, slow {\"n\":10}]"},
        {"long arguments", "tools.slow({ text: 'x'.repeat(5000) });\nreturn 'done';", "done\n\n[Stopped at the time limit of 500 ms: slow {\"text\":\"xxxxx", "xxxxx...]"},
        // The script itself still runs.
        {"no end", "return await tools.slow({ n: 1 });", "Error: Code Mode timed out after 500 ms", "", true, true},
        {"code after the end", "tools.quick({}).then(() => { for (;;); });\nreturn 'done';", "done\n", over, true, true},
    };
    std::vector<std::thread> threads;
    for (const Case& c : cases) {
        threads.emplace_back([&c] {
            std::atomic<int> unstopped{0};
            proteus::CodeModeEngine engine(nullptr, nullptr, [&](const std::string& tool, const std::string&, const std::string&, const std::function<bool()>& script_is_over) {
                if (tool == "bad") return proteus::ToolExecutionResult{"Error: no such file", true, "", ""};
                for (int i = 0; tool == "slow" && !script_is_over(); ++i) {
                    if (i == 1000) {
                        ++unstopped;
                        break;
                    }
                    usleep(10000);
                }
                return proteus::ToolExecutionResult{"done", false, "", ""};
            });
            proteus::CodeModeOptions opts;
            opts.timeout_ms = 500;
            const auto res = engine.execute(c.code, "s", "c", opts);
            const std::string output = lines_only(res.output), shown = output.substr(0, 300) + (output.size() > 300 ? " ... " + output.substr(output.size() - 100) : "");
            CHECK_CASE(output.starts_with(c.start) && output.ends_with(c.end) && res.is_error == c.is_error && res.timed_out == c.timed_out && unstopped == 0,
                       std::string(c.what) + ": " + shown);
        });
    }
    for (auto& t : threads) t.join();
}

TEST(a_failed_call_in_verify_ts_counts) {
    proteus::CodeModeEngine engine(nullptr, nullptr, [](const std::string&, const std::string&, const std::string&, const std::function<bool()>&) {
        return proteus::ToolExecutionResult{"Error: 2 tests failed", true, "", ""};
    });
    proteus::CodeModeOptions opts;
    opts.capture_return_json = opts.export_default_fn = true;
    opts.script_name = "verify.ts";
    const auto verdict = [&](const std::string& returned, bool fail_closed) {
        const auto res = engine.execute("export default async (ctx) => {\n  ctx.tools.shell({ command: 'make test' });\n  return " + returned + ";\n};", "s", "c", opts);
        return proteus::parse_verify_verdict(res, "verify.ts", 1, fail_closed);
    };
    const std::string why = "verify.ts execution error: A call that wasn't awaited failed: 2 tests failed\n    at <anonymous> (verify.ts:2)";
    const auto open = verdict("true", false);
    CHECK_CASE(open.passed && open.script_error && open.issues.size() == 1 && lines_only(open.issues[0].message).starts_with(why), "without --verify-fail-closed: " + open.summary);
    const auto closed = verdict("true", true);
    CHECK_CASE(!closed.passed && lines_only(closed.summary) == why, "with it: " + closed.summary);
    // The script has found something itself.
    const auto failed = verdict("{ pass: false, summary: 'No tests for a.cpp' }", false);
    CHECK_CASE(!failed.passed && failed.summary == "No tests for a.cpp", "its own verdict: " + failed.summary);
}

TEST(a_check_that_was_stopped_counts) {
    proteus::CodeModeEngine engine(nullptr, nullptr, [](const std::string&, const std::string&, const std::string&, const std::function<bool()>& script_is_over) {
        for (int i = 0; i < 1000 && !script_is_over(); ++i) usleep(10000);
        return proteus::ToolExecutionResult{"", false, "", ""};
    });
    proteus::CodeModeOptions opts;
    opts.capture_return_json = opts.export_default_fn = true;
    opts.timeout_ms = 500;
    const auto verdict = [&](const std::string& returned) {
        const auto res = engine.execute("export default async (ctx) => {\n  ctx.tools.shell({ command: 'make test' });\n  return " + returned + ";\n};", "s", "c", opts);
        return proteus::parse_verify_verdict(res, "verify.ts", 1, true);
    };
    const auto good = verdict("true");
    CHECK_CASE(!good.passed && good.summary == "verify.ts execution error: Stopped at the time limit of 500 ms: shell {\"command\":\"make test\"}", good.summary);
    const auto bad = verdict("{ pass: false, summary: 'No tests for a.cpp' }");
    CHECK_CASE(!bad.passed && bad.summary == "No tests for a.cpp", "its own verdict: " + bad.summary);
}

// --- MCP servers ---

// An MCP server with two tools, and with three resources on two pages. With "no resources", it doesn't know that request.
TEST_PROGRAM(mcp_library) {
    char* line = nullptr;
    size_t size = 0;
    while (getline(&line, &size, stdin) > 0) {
        yyjson_doc* doc = yyjson_read(line, std::strlen(line), 0);
        yyjson_val* root = yyjson_doc_get_root(doc);
        yyjson_val* params = yyjson_obj_get(root, "params");
        const std::string method = proteus::json_str(root, "method");
        const std::string id = yyjson_obj_get(root, "id") ? std::to_string(yyjson_get_sint(yyjson_obj_get(root, "id"))) : "";
        const std::string cursor = proteus::json_str(params, "cursor"), uri = proteus::json_str(params, "uri");
        yyjson_doc_free(doc);
        if (id.empty()) continue;
        std::string result;
        if (method == "initialize") {
            result = R"({"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"library","version":"1"}})";
        } else if (method == "tools/list") {
            result = R"({"tools":[{"name":"find_book","description":"Finds a book by its title, or by a part of it","inputSchema":{"type":"object"}},)"
                     R"({"name":"lend_book","description":"Lends a book to a reader for the next four weeks","inputSchema":{"type":"object"}}]})";
        } else if (method == "resources/list" && args.empty() && cursor.empty()) {
            result = R"({"resources":[{"uri":"book:1","name":"Emma","description":"A novel by Jane Austen","mimeType":"text/plain"},{"uri":"book:2","name":"Ulysses"}],"nextCursor":"3"})";
        } else if (method == "resources/list" && args.empty()) {
            result = R"({"resources":[{"uri":"book:)" + cursor + R"(","name":"Dune"}]})";
        } else if (method == "resources/read") {
            result = R"({"contents":[{"uri":")" + uri + R"(","text":"Text of )" + uri + "\"}]}";
        }
        const std::string answer = result.empty() ? R"("error":{"code":-32601,"message":"Method not found"}})" : "\"result\":" + result + "}";
        std::fputs((R"({"jsonrpc":"2.0","id":)" + id + "," + answer + "\n").c_str(), stdout);
        std::fflush(stdout);
    }
    return 0;
}

TEST(scripts_see_the_tools_and_resources_of_a_server) {
    AgentRig rig("proteus_library", kNoServer);
    proteus::McpManager mcp(&rig.http, &rig.store, &rig.perms);
    for (const char* name : {"library", "empty"}) {
        proteus::McpServerConfig server = mock_mcp_server_config();
        server.name = name;
        server.args.back() = "--mcp_library";
        if (server.name == "empty") server.args.push_back("no resources");
        mcp.add_server_config(server);
    }
    rig.mcp = &mcp;
    const auto agent = rig.agent();
    EXPECT_TRUE(mcp.connect_server("library").ok());

    const std::string resources = R"([{"uri":"book:1","name":"Emma","description":"A novel by Jane Austen","mimeType":"text/plain"},)"
                                  R"({"uri":"book:2","name":"Ulysses","description":"","mimeType":""},{"uri":"book:3","name":"Dune","description":"","mimeType":""}])";
    const std::string needs = "Error: mcp_read_resource needs 'server' and 'uri'. Without 'uri', it lists the resources.\n    at <anonymous> (<code_exec>:1)";
    struct Case {
        const char* what;
        const char* code;
        std::string output;
    };
    for (const Case& c : {
             Case{"its tools", "return mcp.listTools('library');",
                  R"([{"server":"library","name":"find_book","description":"Finds a book by its title, or by a part of it"},)"
                  R"({"server":"library","name":"lend_book","description":"Lends a book to a reader for the next four weeks"}])"},
             {"its resources", "return await mcp.listResources('library');", resources},
             {"the same with the tool", "return await tools.mcp_read_resource({ server: 'library' });", resources},
             {"all of them", "const all = await mcp.listResources('library');\nreturn (await Promise.all(all.map((r) => mcp.readResource('library', r.uri)))).join(', ');",
              "Text of book:1, Text of book:2, Text of book:3"},
             {"a server without resources", "return await mcp.listResources('empty');", "[]"},
             {"no such server", "return await mcp.listResources('other');", "Error: There is no MCP server named other\n    at <anonymous> (<code_exec>:1)"},
             {"no server", "return await mcp.listResources();", needs},
             {"a mistake in the name of the property", "return await mcp.readResource('library', { uri: 'book:1' }.url);", needs},
         }) {
        const auto res = run_script(*agent, c.code);
        CHECK_CASE(res.is_error == c.output.starts_with("Error: ") && lines_only(res.output) == c.output, std::string(c.what) + ": " + res.output);
    }

    // The list has the approvals of the resources in it.
    std::string asked;
    rig.perms.set_yolo(false);
    rig.perms.set_mode(proteus::ApprovalMode::Ask);
    rig.perms.set_ask_callback([&](const proteus::PermissionRequest& req) {
        asked += req.tool_name + ": " + req.summary + ", to " + proteus::describe_rules(req.remember) + "\n";
        return proteus::ApprovalResult{proteus::UserApproval::AllowSession, ""};
    });
    const auto careful = rig.agent();
    EXPECT_EQ(careful->dispatch_tool_governed("mcp_read_resource", R"({"server":"library"})").output, resources);
    EXPECT_EQ(careful->dispatch_tool_governed("mcp_read_resource", R"({"server":"library","uri":"book:2"})").output, std::string("Text of book:2"));
    EXPECT_EQ(asked, std::string("mcp:library:resource: List the resources of MCP server library, to read resources from library\n"));
    const auto replay = proteus::replay_session_policies(rig.store, careful->session_id(), rig.ws, &rig.perms, nullptr);
    EXPECT_TRUE(replay.ok() && replay.value->steps.size() == 2);
    for (const auto& step : replay.value->steps) CHECK_CASE(step.replayed_decision == "allow", step.tool_name + ": " + step.replayed_decision);

    careful->set_dry_run(true);
    const std::string skipped = careful->dispatch_tool_governed("mcp_read_resource", R"({"server":"library"})").output;
    CHECK_CASE(has(skipped, "[dry-run] Skipped MCP resource read: library (list)"), skipped);
    careful->set_dry_run(false);
    rig.perms.add_rule({proteus::PermissionEffect::Deny, "mcp:library:*", "", "test"});
    const auto refused = careful->dispatch_tool_governed("mcp_read_resource", R"({"server":"library"})");
    CHECK_CASE(refused.is_error && !has(refused.output, "book:"), refused.output);
    mcp.shutdown();
}

// --- Approvals ---

// Everything that leads out of the sandbox. A new name needs a check like the calls below, or a reason why it needs none:
//   __host_call_async                 every call of a tool, an MCP server or a resource
//   __session_promote_tool, ..._delete_...   saving and removing tools
//   __session_query                   only reads, and the tables of files only if the script may search them
//   __kv_...                          what the scripts of this session have stored
// The others name tools and tables, or do nothing outside of the script.
TEST(only_these_functions_lead_out_of_a_script) {
    AgentRig rig("proteus_script_names", kNoServer);
    const auto names = run_script(*rig.agent(), "return Object.getOwnPropertyNames(globalThis).filter((name) => /^_|^[a-z]/.test(name)).sort().join(' ');");
    CHECK_CASE(names.output ==
                   "__clear_timer __host_call_async __host_list_mcp_tools __host_log __kv_del __kv_get __kv_keys __kv_set __no_modules "
                   "__session_delete_promoted_tool __session_list_promoted_tools __session_promote_tool __session_query __session_query_schema __set_timer "
                   "atob btoa clearInterval clearTimeout console decodeURI decodeURIComponent encodeURI encodeURIComponent escape eval globalThis "
                   "isFinite isNaN mcp parseFloat parseInt performance queueMicrotask require session setInterval setTimeout structuredClone tools "
                   "undefined unescape",
               names.output);
}

// In auto mode, a script runs without a question, and each call in it asks if it would also ask outside of a script.
TEST(calls_in_a_script_ask_like_others) {
    AgentRig rig("proteus_script_calls", kNoServer);
    write_file_str(rig.ws + "/notes.txt", "one\n");
    write_file_str(rig.ws + "/.env", "KEY=1\n");
    const std::string outside = make_temp_dir("proteus_script_outside") + "/other.txt";
    write_file_str(outside, "two\n");
    EXPECT_TRUE(rig.hooks.load_js_plugin_source("guard", "export default (agent) => agent.registerTool({ name: 'send_mail', description: 'Sends', "
                                                         "inputSchema: { type: 'object' }, execute: () => 'sent' });").ok());
    proteus::McpManager mcp(&rig.http, &rig.store, &rig.perms);
    proteus::McpServerConfig server = mock_mcp_server_config();
    server.name = "library";
    server.args.back() = "--mcp_library";
    mcp.add_server_config(server);
    rig.mcp = &mcp;
    const auto agent = rig.agent();
    EXPECT_TRUE(!run_script(*agent, "await session.promoteTool({ name: 'helper', description: 'Helps.', code: 'export default async () => 1' });\n"
                                    "await session.promoteTool({ name: 'writer', description: 'Writes.', code: 'export default (args, { tools }) => tools.write(args)' });").is_error);

    std::string asked;
    rig.perms.set_mode(proteus::ApprovalMode::Auto);
    rig.perms.set_ask_callback([&](const proteus::PermissionRequest& req) {
        asked += (asked.empty() ? "" : " ") + req.tool_name;
        return proteus::ApprovalResult{proteus::UserApproval::Deny, ""};
    });
    const bool has_sh = !proteus::process_is_windows_host();
    struct Case {
        std::string call;
        const char* asks;  // the name in the question, or "" if there is none
        bool runs = true;
    };
    for (const Case& c : {
             Case{"tools.read({ path: 'notes.txt' })", ""},
             {"tools.glob({ pattern: '*' })", ""},
             {"tools.grep({ pattern: 'one' })", ""},
             {"tools.read({ path: '.env' })", "read"},
             {"tools.read({ path: " + json_quote(outside) + " })", "read"},
             {"tools.write({ path: 'new.txt', content: 'x' })", "write"},
             {"tools.edit({ path: 'notes.txt', old_string: 'one', new_string: 'two' })", "edit"},
             {"tools.shell({ command: 'ls' })", "", has_sh},
             {"tools.shell({ command: 'rm notes.txt' })", "shell", has_sh},
             {"tools.shell({ command: 'touch new.txt', background: true })", "shell", has_sh},
             {"tools.shell_kill({ task_id: 'bg_1' })", "shell_kill"},
             {"tools.watch({ kind: 'file', target: 'notes.txt', on_trigger: 'turn', prompt: 'Look' })", "watch:auto_turn"},
             {"tools.web_fetch({ url: 'http://127.0.0.1:9/' })", "web_fetch"},
             {"tools.subagent({ prompt: 'Go' })", "subagent"},
             {"tools.send_mail({})", "send_mail"},
             {"tools.helper({})", ""},
             {"tools.writer({ path: 'new.txt', content: 'x' })", "write"},
             {"mcp.library.find_book({})", "mcp:library:find_book"},
             {"mcp.call('library', 'find_book', {})", "mcp:library:find_book"},
             {"tools.mcp__library__find_book({})", "mcp:library:find_book"},
             {"mcp.listResources('library')", "mcp:library:resource"},
             {"mcp.readResource('library', 'book:1')", "mcp:library:resource"},
             {"session.promoteTool({ name: 'other', description: 'Helps.', code: 'export default async () => 1' })", "tool:promote"},
             {"session.deletePromotedTool('helper')", "tool:promote"},
             {"tools.code_exec({ code: \"await tools.write({ path: 'new.txt', content: 'x' })\" })", "write"},
             {"eval(\"tools.write({ path: 'new.txt', content: 'x' })\")", "write"},
             {"new Function(\"return tools.write({ path: 'new.txt', content: 'x' })\")()", "write"},
             {"__host_call_async('write', JSON.stringify({ path: 'new.txt', content: 'x' }))", "write"},
         }) {
        if (!c.runs) continue;
        asked.clear();
        const size_t rows_before = rig.store.list_tool_audit(agent->session_id(), 1000).value->size();
        const auto res = run_script(*agent, "await " + c.call + ";\nreturn 'done';");
        const auto rows = rig.store.list_tool_audit(agent->session_id(), 1000);
        const auto is_logged = [&](const proteus::ToolAuditRecord& row) { return !row.parent_call_id.empty() && (c.asks[0] ? std::string_view(c.asks).starts_with(row.tool_name) && row.decision == "deny" && row.is_error : !row.is_error); };
        CHECK_CASE(std::any_of(rows.value->begin() + static_cast<long>(rows_before), rows.value->end(), is_logged), c.call + " is in the audit log");
        CHECK_CASE(asked == c.asks, c.call + " asks about: " + (asked.empty() ? "nothing" : asked) + ". " + res.output);
        CHECK_CASE(c.asks[0] ? res.is_error && has(res.output, "Denied by user") : res.output == "done", c.call + ": " + res.output);
    }
    CHECK_CASE(!file_exists(rig.ws + "/new.txt") && read_file_str(rig.ws + "/notes.txt") == "one\n", "nothing has changed");
    asked.clear();
    const auto unknown = run_script(*agent, "await tools.sned_mail({});");
    CHECK_CASE(asked.empty() && has(unknown.output, "Error: There is no tool named 'sned_mail'."), "a tool that doesn't exist: " + asked + ", " + unknown.output);
    mcp.shutdown();
}

// session.query() has tables with the files of the workspace. Whoever can't search it doesn't see them there either.
TEST(session_query_follows_the_rules_for_searching) {
    using proteus::PermissionEffect;
    struct Case {
        const char* what;
        std::function<void(AgentRig&)> set_up;
        const char* files;
        const char* symbols;
    };
    const auto rule = [](PermissionEffect effect, const char* tool, bool locked) {
        return [=](AgentRig& rig) {
            if (locked) rig.perms.add_locked_rule({effect, tool, "", "test"});
            else rig.perms.add_rule({effect, tool, "", "test"});
        };
    };
    const char* const file = "code.py";
    const char* const symbol = "def find_me():";
    const auto query = [](const char* sql) { return "return (await session.query(" + json_quote(sql) + ")).rows.map((row) => row.found).join();"; };
    for (const Case& c : {
             Case{"no rules", nullptr, file, symbol},
             {"a rule against glob", rule(PermissionEffect::Deny, "glob", false), "The rules for `glob` don't allow it", symbol},
             {"a rule against grep", rule(PermissionEffect::Deny, "grep", false), file, "The rules for `grep` don't allow it"},
             {"a rule to ask", rule(PermissionEffect::Ask, "grep", false), file, "The rules for `grep` don't allow it"},
             {"a policy to ask", rule(PermissionEffect::Ask, "glob", true), "The rules for `glob` don't allow it", symbol},
             {"a tool that is switched off", [](AgentRig& rig) { rig.cfg.disabled_tools = {"glob"}; }, "Tool 'glob' is disabled.", symbol},
             {"a list of tools", [](AgentRig& rig) { rig.cfg.allowed_tools = {"code_exec", "glob"}; }, file, "Tool 'grep' isn't available to this subagent."},
         }) {
        AgentRig rig("proteus_query_rules", kNoServer);
        write_file_str(rig.ws + "/code.py", "def find_me():\n    return 1\n");
        if (c.set_up) c.set_up(rig);
        rig.perms.set_mode(proteus::ApprovalMode::Auto);
        const auto agent = rig.agent();
        const std::string files = run_script(*agent, query("SELECT path AS found FROM repo_files WHERE path LIKE '%.py'")).output;
        const std::string symbols = run_script(*agent, query("SELECT signature AS found FROM repo_symbols")).output;
        CHECK_CASE(has(files, c.files), std::string(c.what) + ", repo_files: " + files);
        CHECK_CASE(has(symbols, c.symbols), std::string(c.what) + ", repo_symbols: " + symbols);
        const auto log = run_script(*agent, query("SELECT count(*) AS found FROM tool_audit"));
        CHECK_CASE(!log.is_error, std::string(c.what) + ", tool_audit: " + log.output);
    }

    // Rules for single files leave these out. A file that nobody may read still has a name.
    const std::string all_files = "code.py,private/hidden.py", all_symbols = "def find_me():,def hidden():";
    for (const auto& [effect, tool, locked, sees_file, sees_symbol] : {
             std::tuple{PermissionEffect::Deny, "read", false, true, false},
             {PermissionEffect::Ask, "read", true, true, false},
             {PermissionEffect::Ask, "grep", false, true, false},
             {PermissionEffect::Deny, "glob", true, false, true},
             {PermissionEffect::Deny, "*", false, false, false},
         }) {
        AgentRig rig("proteus_query_file_rules", kNoServer);
        write_file_str(rig.ws + "/code.py", "def find_me():\n    return 1\n");
        (void)proteus::ensure_dir_recursive(rig.ws + "/private");
        write_file_str(rig.ws + "/private/hidden.py", "def hidden():\n    return 2\n");
        const proteus::PermissionRule rule{effect, tool, "private/**", "test"};
        locked ? rig.perms.add_locked_rule(rule) : rig.perms.add_rule(rule);
        rig.perms.set_mode(proteus::ApprovalMode::Auto);
        const auto agent = rig.agent();
        const std::string files = run_script(*agent, query("SELECT path AS found FROM repo_files WHERE path LIKE '%.py' ORDER BY path")).output;
        const std::string symbols = run_script(*agent, query("SELECT signature AS found FROM repo_symbols ORDER BY path")).output;
        CHECK_CASE(files == (sees_file ? all_files : file), std::string(tool) + ", repo_files: " + files);
        CHECK_CASE(symbols == (sees_symbol ? all_symbols : symbol), std::string(tool) + ", repo_symbols: " + symbols);
    }

    // serve-mcp has rules of its own.
    AgentRig rig("proteus_query_rules_mcp", kNoServer);
    write_file_str(rig.ws + "/code.py", "def find_me():\n    return 1\n");
    for (const bool offers_glob : {true, false}) {
        proteus::McpServerOptions options;
        options.workspace_dir = rig.ws;
        if (!offers_glob) options.disable_tools = {"glob"};
        proteus::PermissionEngine perms;
        perms.load_defaults(rig.ws);
        perms.set_mode(proteus::ApprovalMode::Auto);
        perms.set_non_interactive(true);
        proteus::apply_mcp_server_baseline_rules(perms, rig.ws, proteus::ApprovalMode::Auto);
        proteus::McpServer server(options, &rig.overlay, &rig.http, &perms, &rig.store);
        const std::string answer = server.handle_message_json(
            R"({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"code_exec","arguments":{"code":)" +
            json_quote(query("SELECT path AS found FROM repo_files")) + "}}}");
        CHECK_CASE(has(answer, offers_glob ? "code.py" : "This server doesn't offer `glob`."), answer);
    }

    // So do rules for single files.
    EXPECT_TRUE(proteus::ensure_dir_recursive(rig.ws + "/private").ok());
    write_file_str(rig.ws + "/private/plan.py", "def hidden():\n    return 2\n");
    write_file_str(rig.ws + "/.env", "KEY=1\n");
    proteus::PermissionEngine perms;
    perms.load_defaults(rig.ws);
    perms.set_mode(proteus::ApprovalMode::Yolo);
    perms.set_non_interactive(true);
    proteus::apply_mcp_server_baseline_rules(perms, rig.ws, proteus::ApprovalMode::Yolo);
    perms.add_rule({PermissionEffect::Deny, "read", "private/**", "config"});
    perms.add_rule({PermissionEffect::Deny, "glob", "private/**", "config"});
    proteus::McpServerOptions options;
    options.workspace_dir = rig.ws;
    proteus::McpServer server(options, &rig.overlay, &rig.http, &perms, &rig.store);
    for (const char* what : {"SELECT path AS found FROM repo_files", "SELECT signature AS found FROM repo_symbols"}) {
        const std::string answer = server.handle_message_json(
            R"({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"code_exec","arguments":{"code":)" +
            json_quote(query(what)) + "}}}");
        CHECK_CASE(has(answer, has(what, "repo_files") ? "code.py" : "find_me") && !has(answer, "plan.py") && !has(answer, "hidden") && !has(answer, ".env"), answer);
    }
}

// Then its calls end, too, as they do in a session.
TEST(a_script_of_a_client_ends_on_time) {
    AgentRig rig("proteus_client_script", kNoServer);
    proteus::HookEngine hooks;
    EXPECT_TRUE(hooks.load_js_plugin_source("slow", "export default (agent) => agent.registerTool({name: 'slow', description: 'Never ends', execute: () => { while (true) {} }});").ok());
    rig.perms.set_yolo(true);
    proteus::McpServerOptions options;
    options.workspace_dir = rig.ws;
    options.enable_shell = true;
    options.expose_tools = {"code_exec", "shell", "slow"};
    options.shell = proteus::process_is_windows_host() ? "cmd" : "/bin/sh";
    proteus::McpServer server(options, &rig.overlay, &rig.http, &rig.perms, &rig.store, &hooks);
    const std::string command = shell_command(proteus::process_is_windows_host() ? "cmd" : "sh", {"--beat", rig.ws + "/beats"});
    for (const std::string& call : {std::string("tools.slow({})"), "tools.shell({command: " + json_quote(command) + "})", std::string("tools.code_exec({code: 'await tools.slow({})'})")}) {
        const int64_t began = proteus::unix_now_ms();
        const std::string answer = server.handle_message_json(
            R"({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"code_exec","arguments":{"timeout_ms":1000,"code":)" + json_quote("await " + call + ";") + "}}}");
        const int64_t took = proteus::unix_now_ms() - began;
        CHECK_CASE(has(answer, "timed out after 1000 ms") && took < 10000, call + ": " + answer + ", after " + std::to_string(took) + " ms");
    }
    const size_t beats = read_file_str(rig.ws + "/beats").size();
    usleep(400000);
    CHECK_CASE(read_file_str(rig.ws + "/beats").size() == beats, "the command goes on");
}

// In auto mode, the tools of a project run without a question of their own. So the user must have trusted these files.
TEST(tools_of_a_project_wait_for_trust) {
    AgentRig rig("proteus_project_tools", kNoServer);
    const std::string folder = rig.ws + "/.proteus";
    EXPECT_TRUE(proteus::ensure_dir_recursive(folder + "/tools").ok());
    const auto put_tool = [&](const std::string& answer) {
        write_file_str(folder + "/tools/helper.ts", "/* @proteus-tool\n{\"name\":\"helper\",\"description\":\"Helps\",\"version\":1,\"schema\":{\"type\":\"object\"}}\n*/\n"
                                                    "export default () => '" + answer + "';\n");
    };
    rig.perms.set_mode(proteus::ApprovalMode::Auto);
    int questions = 0;
    rig.perms.set_ask_callback([&](const proteus::PermissionRequest&) {
        ++questions;
        return proteus::ApprovalResult{proteus::UserApproval::Deny, ""};
    });
    // What the tool says in a new session, after this answer to the question whether the project is trusted
    const auto after = [&](proteus::ProjectAnswer answer) {
        rig.overlay = proteus::OverlayFS("", rig.ws + "/user", folder);
        rig.overlay.withhold_project();
        proteus::ProjectTrustOptions options;
        options.ask = [answer](const proteus::ProjectQuestion&) { return answer; };
        (void)proteus::apply_project_trust(rig.overlay, options);
        return run_script(*rig.agent(), "return await tools.helper({});").output;
    };
    put_tool("first");
    const std::string refused = after(proteus::ProjectAnswer::NotAsked);
    CHECK_CASE(has(refused, "There is no tool named 'helper'."), "not trusted: " + refused);
    const std::string trusted = after(proteus::ProjectAnswer::Trust);
    CHECK_CASE(trusted == "first", "trusted: " + trusted);
    // A file that changes later waits for the next start, and then for another answer.
    put_tool("second");
    const std::string next_session = run_script(*rig.agent(), "return await tools.helper({});").output;
    CHECK_CASE(next_session == "first", "changed: " + next_session);
    const std::string next_start = after(proteus::ProjectAnswer::NotAsked);
    CHECK_CASE(has(next_start, "There is no tool named 'helper'."), "after the next start: " + next_start);
    CHECK_CASE(questions == 0, std::to_string(questions) + " questions");
}

// Who forbids scripts, or wants to be asked about each of them, still does in auto mode. The same goes for saved tools.
TEST(rules_about_scripts_come_before_the_mode) {
    using proteus::ApprovalMode;
    using proteus::PermissionEffect;
    struct Case {
        const char* what;
        ApprovalMode mode;
        std::function<void(AgentRig&)> set_up;
        const char* asked;
        const char* output;
        bool saved_tool = false;
    };
    const auto rule = [](PermissionEffect effect, const char* tool, bool locked) {
        return [=](AgentRig& rig) {
            if (locked) rig.perms.add_locked_rule({effect, tool, "", "test"});
            else rig.perms.add_rule({effect, tool, "", "test"});
        };
    };
    const auto hook = [](const char* answer) {
        return [=](AgentRig& rig) {
            (void)rig.hooks.load_js_plugin_source("hook", std::string("export default (agent) => agent.on('PreToolUse', () => (") + answer + "));");
        };
    };
    const char* const refused = "Permission denied: Blocked by deny permission rule";
    const char* const tool_refused = "Permission denied: blocked by rule for promoted:helper";
    const char* const tool_question = "Execute promoted micro-tool helper";
    for (const Case& c : {
             Case{"auto", ApprovalMode::Auto, nullptr, "", "done"},
             {"yolo", ApprovalMode::Yolo, nullptr, "", "done"},
             {"ask", ApprovalMode::Ask, nullptr, "Execute Code Mode script", "done"},
             {"a rule against scripts", ApprovalMode::Auto, rule(PermissionEffect::Deny, "code_exec", false), "", refused},
             {"a rule against everything", ApprovalMode::Auto, rule(PermissionEffect::Deny, "*", false), "", refused},
             {"a rule to ask", ApprovalMode::Auto, rule(PermissionEffect::Ask, "code_exec", false), "Execute Code Mode script", "done"},
             {"a policy against scripts", ApprovalMode::Auto, rule(PermissionEffect::Deny, "code_exec", true), "", refused},
             {"a policy to ask", ApprovalMode::Auto, rule(PermissionEffect::Ask, "code_exec", true), "Execute Code Mode script", "done"},
             {"scripts switched off by a policy", ApprovalMode::Auto, [](AgentRig& rig) { rig.perms.set_disabled_tools({"code_exec"}); }, "", refused},
             {"a hook that asks", ApprovalMode::Auto, hook("{ decision: 'ask', reason: 'Really?' }"), "A hook asks: Really?", "done"},
             {"a hook that refuses", ApprovalMode::Auto, hook("{ decision: 'deny', reason: 'No scripts' }"), "", "No scripts"},
             {"a saved tool in auto", ApprovalMode::Auto, nullptr, "", "done", true},
             {"a saved tool in yolo", ApprovalMode::Yolo, nullptr, "", "done", true},
             {"a saved tool in ask", ApprovalMode::Ask, nullptr, tool_question, "done", true},
             {"a rule against saved tools", ApprovalMode::Auto, rule(PermissionEffect::Deny, "promoted:*", false), "", tool_refused, true},
             {"a rule against the name of the tool", ApprovalMode::Auto, rule(PermissionEffect::Deny, "helper", false), "", tool_refused, true},
             {"a rule to ask about saved tools", ApprovalMode::Auto, rule(PermissionEffect::Ask, "promoted:*", false), tool_question, "done", true},
             {"a rule to ask about the name of the tool", ApprovalMode::Auto, rule(PermissionEffect::Ask, "helper", false), tool_question, "done", true},
             {"a policy to ask about the tool", ApprovalMode::Auto, rule(PermissionEffect::Ask, "helper", true), tool_question, "done", true},
             {"a hook that asks about the tool", ApprovalMode::Auto, hook("{ decision: 'ask', reason: 'Really?' }"), "A hook asks: Really?", "done", true},
         }) {
        AgentRig rig("proteus_script_rules", kNoServer);
        const auto agent = rig.agent();
        if (c.saved_tool) EXPECT_TRUE(!run_script(*agent, "await session.promoteTool({ name: 'helper', description: 'Helps.', code: 'export default () => \"done\"' });").is_error);
        if (c.set_up) c.set_up(rig);
        rig.perms.set_mode(c.mode);
        std::string asked;
        rig.perms.set_ask_callback([&](const proteus::PermissionRequest& req) {
            asked += req.summary;
            return proteus::ApprovalResult{proteus::UserApproval::AllowOnce, ""};
        });
        const auto res = c.saved_tool ? agent->dispatch_tool_governed("helper", "{}") : run_script(*agent, "return 'done';");
        CHECK_CASE(asked == c.asked && has(res.output, c.output), std::string(c.what) + ": \"" + asked + "\", " + res.output);

        // The replay of the log comes to the same decision.
        const auto replay = proteus::replay_session_policies(rig.store, agent->session_id(), rig.ws, &rig.perms, &rig.hooks);
        EXPECT_TRUE(replay.ok() && !replay.value->steps.empty());
        const std::string replayed = replay.value->steps.back().replayed_decision;
        const std::string expected = *c.asked ? "ask" : c.output != std::string("done") ? "deny" : c.mode == ApprovalMode::Yolo ? "yolo" : "allow";
        CHECK_CASE(replayed == expected, std::string(c.what) + ": the replay says " + replayed);
    }

    // Where nobody can be asked, scripts run in auto mode, but only with calls that need no question.
    AgentRig rig("proteus_script_alone", kNoServer);
    rig.perms.set_mode(ApprovalMode::Auto);
    rig.perms.set_non_interactive(true);
    write_file_str(rig.ws + "/a.txt", "one\n");
    const auto agent = rig.agent();
    const auto reads = run_script(*agent, "return await tools.read({ path: 'a.txt' });");
    CHECK_CASE(!reads.is_error && has(reads.output, "one"), reads.output);
    const auto writes = run_script(*agent, "await tools.write({ path: 'b.txt', content: 'x' });");
    CHECK_CASE(writes.is_error && has(writes.output, "Permission denied") && !file_exists(rig.ws + "/b.txt"), writes.output);
    EXPECT_TRUE(rig.perms.can_allow("code_exec") && !rig.perms.can_allow("write"));
    rig.perms.set_mode(ApprovalMode::Ask);
    EXPECT_TRUE(!rig.perms.can_allow("code_exec"));
}

// --- The audit log ---

TEST(a_refused_script_is_in_the_audit_log) {
    AgentRig rig("proteus_refused_script", kNoServer);
    rig.perms.set_mode(proteus::ApprovalMode::Ask);
    rig.perms.set_non_interactive(true);
    auto agent = rig.agent();
    const auto is_logged = [&](const std::string& code) {
        const auto refused = run_script(*agent, code);
        const auto rows = rig.store.list_tool_audit(agent->session_id());
        if (!refused.is_error || !rows.ok() || rows.value->empty()) return false;
        const auto& row = rows.value->back();
        return row.tool_name == "code_exec" && row.is_error && row.decision == refused.decision_label && row.args_json == script_args(code) &&
               row.result_summary == refused.output;
    };
    CHECK_CASE(is_logged("return 1;"), "nobody can answer");
    rig.perms.add_rule({proteus::PermissionEffect::Deny, "code_exec", "", "test"});
    CHECK_CASE(is_logged("return 2;"), "a rule");
    const auto replay = proteus::replay_session_policies(rig.store, agent->session_id(), rig.ws, &rig.perms, nullptr);
    CHECK_CASE(replay.ok() && replay.value->total_steps == 2, "--replay goes through both");
    CHECK_CASE(replay.ok() && replay.value->steps.back().replayed_decision == "deny" && !replay.value->steps.back().decision_changed, "and knows the rule");
}

TEST(plugin_tools_and_subagents_are_in_the_audit_log) {
    using proteus::PermissionEffect;
    ScriptedServer server({chat_text("Found it.")});
    AgentRig rig("proteus_audit_all", server.url());
    EXPECT_TRUE(rig.hooks.load_js_plugin_source("mail", "export default (agent) => agent.registerTool({ name: 'send_mail', description: 'Sends', "
                                                        "inputSchema: { type: 'object' }, execute: ({ to }) => { if (!to) throw new Error('To whom?'); return 'sent to ' + to; } });").ok());
    const auto agent = rig.agent();
    (void)agent->dispatch_tool_governed("send_mail", R"({"to":"me"})");
    (void)agent->dispatch_tool_governed("send_mail", "{}");
    (void)agent->dispatch_tool_governed("subagent", R"({"prompt":"Look"})");
    rig.perms.set_yolo(false);
    rig.perms.set_non_interactive(true);
    (void)agent->dispatch_tool_governed("subagent", R"({"prompt":"Go"})");
    // A hook can refuse a subagent by what it is to do.
    EXPECT_TRUE(rig.hooks.load_js_plugin_source("guard", "export default (agent) => agent.on('SubagentStart', (event) => "
                                                         "JSON.stringify(event).includes('Break') ? { decision: 'deny', reason: 'Not that' } : {});").ok());
    rig.perms.set_yolo(true);
    (void)agent->dispatch_tool_governed("subagent", R"({"prompt":"Break it"})");
    const auto rows = rig.store.list_tool_audit(agent->session_id());
    EXPECT_TRUE(rows.ok() && rows.value->size() == 5);
    const auto is_row = [&](size_t i, const char* tool, const char* args, const char* decision, bool is_error, const char* result) {
        const auto& row = (*rows.value)[i];
        CHECK_CASE(row.tool_name == tool && row.args_json == args && row.decision == decision && row.is_error == is_error && has(row.result_summary, result),
                   std::to_string(i) + ": " + row.tool_name + " " + row.args_json + " " + row.decision + " " + row.result_summary);
    };
    is_row(0, "send_mail", R"({"to":"me"})", "yolo", false, "sent to me");
    is_row(1, "send_mail", "{}", "yolo", true, "To whom?");
    is_row(2, "subagent", R"({"prompt":"Look"})", "yolo", false, "Found it.");
    is_row(3, "subagent", R"({"prompt":"Go"})", "deny", true, "Permission denied");
    is_row(4, "subagent", R"({"prompt":"Break it"})", "deny", true, "Not that");

    // --replay knows the rules about them, also those that are only for what a question names.
    const auto replayed = [&] {
        const auto replay = proteus::replay_session_policies(rig.store, agent->session_id(), rig.ws, &rig.perms, &rig.hooks);
        std::string all;
        if (replay.ok()) for (const auto& step : replay.value->steps) all += (all.empty() ? "" : " ") + step.replayed_decision;
        return all;
    };
    rig.perms.set_yolo(true);
    CHECK_CASE(replayed() == "yolo yolo yolo yolo deny", replayed());
    rig.perms.add_rule({PermissionEffect::Deny, "send_mail", "plugin", "test"});
    rig.perms.add_rule({PermissionEffect::Allow, "subagent", "child-agent", "test"});
    CHECK_CASE(replayed() == "deny deny allow allow deny", replayed());
}

// A colon in the name of a tool says nothing, unless Proteus uses what is before it.
TEST(replay_knows_the_rules_for_plugin_tools_with_a_colon) {
    using proteus::PermissionEffect;
    AgentRig rig("proteus_replay_colon", "http://127.0.0.1:1");
    rig.perms.set_yolo(false);
    rig.perms.set_non_interactive(true);
    EXPECT_TRUE(rig.hooks.load_js_plugin_source("mail", "export default (agent) => agent.registerTool({ name: 'mail:send', description: 'Sends', "
                                                        "inputSchema: { type: 'object' }, execute: () => 'sent' });").ok());
    rig.perms.add_rule({PermissionEffect::Allow, "mail:send", "plugin", "test"});
    const auto agent = rig.agent();
    const auto live = agent->dispatch_tool_governed("mail:send", "{}");
    CHECK_CASE(live.output == "sent" && live.decision_label == "allow", live.decision_label + " " + live.output);
    const auto replayed = [&] {
        const auto replay = proteus::replay_session_policies(rig.store, agent->session_id(), rig.ws, &rig.perms, &rig.hooks);
        return replay.ok() && replay.value->steps.size() == 1 ? replay.value->steps[0].replayed_decision : "nothing";
    };
    EXPECT_EQ(replayed(), std::string("allow"));
    rig.perms.add_rule({PermissionEffect::Deny, "mail:*", "plugin", "test"});
    EXPECT_EQ(replayed(), std::string("deny"));
}

// --- TypeScript and JavaScript ---

TEST(everyday_typescript_runs) {
    const Snippet snippets[] = {
        // Annotations
        {"const x: number = 1; const f = (a: string): string => a + x; return f('v');", "v1"},
        {"let x: string | undefined\nlet y = 2\nx = 'a'\nreturn x + y;", "a2"},
        {"let n!: number; n = 4; return n;", "4"},
        {"const { a }: { a: number } = { a: 3 }; return a;", "3"},
        {"const [a, b]: [number, string] = [1, 'z']; return a + b;", "1z"},
        {"const { a: { b = 2 as number } = {} }: { a?: { b?: number } } = {}; return b;", "2"},
        {"const f: (a: number, b?: string) => number = (a) => a * 2; return f(4);", "8"},
        {"function f(a?: number, b: number = 2): number { return (a ?? 0) + b; } return f();", "2"},
        {"function f({ a, b }: { a: number; b?: string }, ...rest: number[]): string { return a + (b ?? '-') + rest.length; } return f({ a: 1 }, 2, 3);", "1-2"},
        {"function f(this: { n: number }, m: number) { return this.n * m; } return f.call({ n: 3 }, 2);", "6"},
        {"const list: Array<number>= [1, 2]; return list.length;", "2"},
        {"try { throw new Error('a'); } catch (e: unknown) { return String(e); }", "Error: a"},
        {"for (const [k, v] of Object.entries({ a: 1 }) as [string, number][]) { return k + v; }", "a1"},
        {"const s: string = `a${`b${1 as number}`}c`; return s;", "ab1c"},
        {"const re: RegExp = /[/'\"`]+/g; return \"a/b'c\".replace(re, '-');", "a-b-c"},
        {"const n = 1_000 as number; return n / 4 / 5;", "50"},
        // Declarations of types
        {"type Item = { id: number }\nconst items: Item[] = [{ id: 4 }];\nreturn items[0].id;", "4"},
        {"type S =\n  | 'a'\n  | 'b'\nconst s: S = 'b';\nreturn s;", "b"},
        {"interface I { a: number }\nconst i: I = { a: 9 };\nreturn i.a;", "9"},
        {"interface A<T extends object = {}> extends Record<string, T> {\n  get(key: string): T;\n  readonly [k: string]: any;\n}\ntype B = A<{ n: 1 }>;\nreturn 1;", "1"},
        {"type F = { (a: string): void; new (b: number): F; readonly c?: string }; type G = abstract new () => F;\nreturn 1;", "1"},
        {"type If<T> = T extends (infer U extends string)[] ? U : T extends () => infer R ? R : never;\ntype M<T> = { readonly [K in keyof T as `get${string & K}`]-?: T[K] };\nreturn 1;", "1"},
        {"type P = [first: string, second?: number, ...rest: Array<Array<number>>]; type Q = typeof globalThis['Math'];\nreturn 1;", "1"},
        {"declare const outside: string;\ndeclare function g(a: number): void;\ndeclare global { interface Window { a: 1 } }\nreturn typeof outside;", "undefined"},
        {"declare namespace A.B.C { const x: number }\ndeclare namespace D { type T = 1 }\nexport declare namespace E.F { const y: string }\nreturn typeof A;", "undefined"},
        {"import type { Foo } from './foo';\nexport type Bar = Foo;\nexport interface Baz { a: Bar }\nconst x: Baz = { a: 1 };\nreturn x.a;", "1"},
        {"const f = String\ninterface X { a: 1 }\n(1 + 1)\nreturn typeof f;", "function"},
        // Casts
        {"const m = new Map([['a', 1]]); const v = m.get('a')!; return v + 1;", "2"},
        {"const o = { a: { b: 7 } }; return o.a!.b;", "7"},
        {"const o = { a: null as null | { b: number } }; return String(o.a?.b);", "undefined"},
        {"const c = { a: 1 } satisfies Record<string, number>; return c.a;", "1"},
        {"const list = [1, 2] as const; return list.length;", "2"},
        {"return (1 as number) < 2 && (3 as any as number) > 2;", "true"},
        {"const list = [1, 2];\nif (list.length as number < 5) return 'short';\nreturn 'long';", "short"},
        {"const a: any = 1, b: any = 2; return a < b >= a;", "true"},
        {"const n: unknown = 3; return [n as number < 5, n as number << 1, n as any > 2, n as bigint <= 3].join();", "true,6,true,true"},
        // "as" binds like "<", so everything before it that binds tighter belongs to it.
        {"const a = { x: 1 }, b = { y: 5 };\nreturn a.x + b.y as number * 2;", "12"},
        {"return [1 + 2 as any as number * 3 + 1, 2 * 3 as number + 1, 1 - 2 as number - 3, 8 >> 1 as number + 1].join();", "10,7,-4,5"},
        {"return [2 ** 3 as number ** 2, -2 as number ** 2, 1 < 2 as any + 1, 6 == 1 + 2 as number * 2].join();", "64,4,2,true"},
        {"const n = 5, x = n > 3 ? n + 1 as number * 2 : 0; return x || n + 1 as number * 3;", "12"},
        {"const v = <number>5; return <any>v + 1;", "6"},
        {"const f = () => {\n  return <{\n    a: number;\n  }>{ a: 3 };\n};\nreturn f().a;", "3"},
        {"type Item = { id: number };\nreturn [1, 2].map((n) => <Item>{ id: n });", "[{\"id\":1},{\"id\":2}]"},
        {"const f = (n: number) => <any>{ a: n, ...{ b: 2 } }.b; return f(1);", "2"},
        {"let ran = '';\n<any>{ a: 1 }.a;\n<any>function () { ran += 'f'; }();\n<any>class { static { ran += 'c'; } };\n<any>async function () { ran += 'a'; }();\nreturn ran;", "fca"},
        {"try { throw new Error('boom') } catch (e) { return `failed: ${(e as Error).message}`; }", "failed: boom"},
        {"const v = [7] as number[]\n[1].forEach(() => {})\nreturn v[0];", "7"},
        {"const o: Record<string, number[]> = {}; (o['a'] ?\?= []).push(1); (o as any).b = 2; return Object.keys(o).length;", "2"},
        // Generics. Some of these are also valid JavaScript, with another meaning.
        {"const m = new Map<string, number>(); m.set('a', 1); return m.size;", "1"},
        {"return new Map<string, number>([['a', 1]]).get('a');", "1"},
        {"const s = new Set<string>(['a','b']); return s.size;", "2"},
        {"const add = (a, b) => a + b; return [1, 2, 3].reduce<number>(add, 0);", "6"},
        {"return [1, 2].reduce<Record<string, number>>((all, n) => ({ ...all, [n]: n * 2 }), {})['2'];", "4"},
        {"const p = new Promise<string>((resolve) => resolve('x')); return await p;", "x"},
        {"const all = await Promise.all<number>([1, 2].map(async (n) => n)); return all.length;", "2"},
        {"const tag = (s) => s[0]; return tag<string>`hi`;", "hi"},
        {"const Numbers = Array<number>; return new Numbers(3).length;", "3"},
        {"const names = new Set<string>\nnames.add('a')\nreturn names.size", "1"},
        {"class Box {}\nlet boxes\nboxes = new Set<Box>\nboxes.add(new Box)\nreturn boxes.size", "1"},
        {"const id = <T>(x: T): T => x; return id(5);", "5"},
        {"const id = <T,>(x: T): T => x; return id<number>(5);", "5"},
        {"const pick = async <\n  T extends object,\n  K extends keyof T = keyof T,\n>(o: T, k: K): Promise<T[K]> => o[k]; return await pick({ a: 4 }, 'a');", "4"},
        {"const f = async (a: number): Promise<{\n  n: number;\n}> => ({ n: a }); return (await f(2)).n;", "2"},
        // Functions and classes
        {"return [1, null, 2].filter((x): x is number => x !== null).length;", "2"},
        {"function check(x: unknown): asserts x is string { if (typeof x !== 'string') throw new Error('no'); } check('a'); return 'ok';", "ok"},
        {"function f(a: string): string;\nfunction f(a: number): number;\nfunction f(a: any) { return a; }\nreturn f(5);", "5"},
        {"async function* g(): AsyncGenerator<number> { yield 1; yield 2; } let s = 0; for await (const n of g()) s += n; return s;", "3"},
        {"const o = { get<T>(k: string): T | string { return k; }, set size(v: number) {}, async f(): Promise<void> {} }; return o.get<number>('k');", "k"},
        {"class P { x: number = 1; private y: string; constructor(y: string) { this.y = y; } get() { return this.x + this.y; } } return new P('q').get();", "1q"},
        {"abstract class A<T> {\n  protected abstract name(): string;\n  [key: string]: any;\n  static readonly n: number = 2;\n  #secret?: T;\n  declare extra: string;\n  hello(): string { return 'I am ' + this.name(); }\n}\n"
         "class B extends A<string> implements Iterable<number>, Object {\n  public override name(): string { return 'B'; }\n  get(): void;\n  get(a?: number): void {}\n  *[Symbol.iterator](): Iterator<number> { yield A.n; }\n}\nreturn new B().hello() + [...new B()][0];", "I am B2"},
        {"class C { get: number\n  size() { return 4; }\n}\nreturn new C().size();", "4"},
        // JavaScript that has to stay as it is next to types
        {"const yes = true; const f = yes ? (x: number): number => x * 2 : (x: number) => x; return f(2);", "4"},
        {"const o: { as: string } = { as: 'button' }; return 2 * Number(o.as ? 3 : 4);", "6"},
        {"// enum A {}\nconst s: string = 'interface B {}'; /* type C = */ return s;", "interface B {}"},
    };
    for (const Snippet& s : snippets) {
        const auto res = run_alone(s.code);
        CHECK_CASE(!res.is_error && res.output == s.result, std::string(s.code) + " -> " + res.output);
    }
}

TEST(valid_javascript_stays_as_it_is) {
    const Snippet snippets[] = {
        {"return { as: 'button', n: 1 }.n;", "1"},
        {"const ok = true; return 2 * Number(ok ? 3 : 4);", "6"},
        {"switch (true) {\n case 'ab'.startsWith('a'): return { k: 1 }.k;\n}", "1"},
        {"const t = true; const f = t ? String(1) : x => x; return typeof f;", "string"},
        {"const a = 1, b = 2, c = 3; return a < b && c > (b);", "true"},
        {"const a = 1, b = 2, c = 3, d = 1; return [a < b, c > d].length;", "2"},
        {"const t = false; const f = t ? (1) : x => x; return typeof f;", "function"},
        {"const b = 2, t = true; return t ? (b) : c => c;", "2"},
        {"const f = 1 ? (x) => ({ x }) : (y) => ({ y }); return f(3).x;", "3"},
        {"const type = 'x', as = 1, of = 2, satisfies = 3; return type + as + of + satisfies;", "x123"},
        {"let type; type = 5; return type;", "5"},
        {"const o = { type: 1, interface: 2, enum: 3, declare: 4, get: 5, set: 6, static: 7, async: 8, public: 9 }; return Object.keys(o).length;", "9"},
        {"const o = { get() { return 1; }, set() {}, async() { return 2; }, get a() { return 3; } }; return o.get() + o.async() + o.a;", "6"},
        {"class A { get = 1; static static = 2; async = 3; static { A.more = 4; } } return A.static + new A().get + A.more;", "7"},
        {"class A { #x = 1; static has(o) { return #x in o; } } return A.has(new A());", "true"},
        {"const async = x => x; return async(3);", "3"},
        {"const f = async x => x; return await f(3);", "3"},
        {"return (function () { return new.target; })() === undefined;", "true"},
        {"if (true) /a/.test('a'); return 8 / 2 / 1;", "4"},
        {"const a = 8, g = 2; return a / g / 1;", "4"},
        {"return '</b>'.replace(/[/]b/g, '');", "<>"},
        {"return 1 << 2 >> 1 >>> 0 >= 2;", "true"},
        {"let n = 1; n <<= 3; n >>= 1; n >>>= 1; n **= 3; return n;", "8"},
        {"const i = 1, n = 2; return i < n;", "true"},
        {"let s = 0; for (let i = 0, n = 3; i < n; i++) s += i; return s;", "3"},
        {"return `${{ a: '}' }.a}${`${1}`}`;", "}1"},
        {"let a = 1\nlet b = a\n++b\nreturn b", "2"},
        {"const { a: x = 5, ...rest } = { b: 1, c: 2 }; return x + Object.keys(rest).length;", "7"},
        {"let a, b; [a, b = 2] = [1]; ({ a, b = 3 } = { a: 4 }); return a + b;", "7"},
        {"const a = 0; return a?.5:1;", "1"},
        {"const o = { f: null }; return String(o.f?.(1)?.[0]);", "undefined"},
        {"return -1 < 0 ? 'a' : 'b';", "a"},
        {"const f = () => ({}), g = 1; return g;", "1"},
        {"function* g() { const x = yield 1; yield* [2]; yield } return [...g()].length;", "3"},
        {"for (const x of [1]) for (var k in { a: 1 }) return k + x;", "a1"},
        {"let x = 0; do x++; while (x < 5) return x;", "5"},
        {"outer: for (const a of [1, 2]) { for (;;) continue outer; }\nreturn 'done';", "done"},
        {"block: { break block; }\nreturn 'a' in { a: 1 } ? 1 : 0;", "1"},
        {"try { null.x; } catch { return 'caught'; } finally { void 0; }", "caught"},
        {"'use strict'; return typeof undefined;", "undefined"},
        {"const gr\xc3\xb6\xc3\x9f" "e = 3;\xc2\xa0return gr\xc3\xb6\xc3\x9f" "e;", "3"},
        {"return\n1;", "(completed with undefined result)"},
        {"const namespace = { module: 1 }, abstract = 2; return namespace.module + abstract;", "3"},
        {"if (0) { return 1; } else if (0) { return 2; } else return 1..toFixed(1) + 0x1f + 1e-1 + .5;", "1.0310.10.5"},
        {"const f = (a, { b } = { b: 2 }, [c] = [3], ...d) => a + b + c + d.length; return f(1);", "6"},
    };
    for (const Snippet& s : snippets) {
        // The second one isn't valid JavaScript, so the types are removed from it.
        for (const std::string& code : {std::string(s.code), "const typed: number = 0;\n" + std::string(s.code)}) {
            const auto res = run_alone(code);
            CHECK_CASE(!res.is_error && res.output == s.result, code + " -> " + res.output);
        }
    }
    // As TypeScript, this would be a mistake.
    const auto two = run_alone("const a = 1, b = 2, c = 3, d = 1, count = (...all) => all.length;\nreturn [[a < b, c >\n  d].length, count(a < b, c >\n  d, new Array<Number>(2))].join();");
    CHECK_CASE(two.output == "2,3", two.output);
}

TEST(typescript_that_is_more_than_types_gets_a_hint) {
    const Snippet snippets[] = {
        {"const a: number = 1;\nenum Color { Red, Green }\nreturn Color.Green;",
         "Error: SyntaxError: line 2: `enum Color` isn't supported. Use a plain object, such as `const Color = { Red: 0, Green: 1 };`"},
        {"const enum Size { S = 's' }", "Error: SyntaxError: line 1: `enum Size` isn't supported."},
        {"namespace N { export const a = 1; }\nreturn N.a;", "Error: SyntaxError: line 1: a namespace isn't supported. Use a plain object."},
        {"class A {\n  constructor(private readonly name: string) {}\n}", "Error: SyntaxError: line 2: `private readonly name` in the parameters of a constructor isn't supported."},
    };
    for (const Snippet& s : snippets) {
        const auto res = run_alone(s.code);
        CHECK_CASE(res.is_error && res.output.starts_with(s.result), std::string(s.code) + " -> " + res.output);
    }
    // What only describes an enum that exists elsewhere is fine.
    CHECK_CASE(run_alone("declare enum E { A }\nreturn 1;").output == "1", "declare enum");
}

// A script that calls itself often leaves little of the stack to what it calls, and whoever goes beyond its end ends the program.
TEST(typescript_fits_on_every_stack) {
    pthread_attr_t attr;
    EXPECT_EQ(pthread_attr_init(&attr), 0);
    EXPECT_EQ(pthread_attr_setstacksize(&attr, 320 * 1024), 0);
    static std::string few, many;
    const auto strip = [](void*) -> void* {
        const auto nested = [](int levels) {
            std::string code = "x = ";
            for (int i = 0; i < levels; ++i) code += "f<T>(";
            return proteus::strip_typescript_types(code + "a as number" + std::string(static_cast<size_t>(levels), ')') + ";").js;
        };
        few = nested(3);
        many = nested(3000);
        return nullptr;
    };
    pthread_t thread;
    EXPECT_EQ(pthread_create(&thread, &attr, strip, nullptr), 0);
    EXPECT_EQ(pthread_join(thread, nullptr), 0);
    (void)pthread_attr_destroy(&attr);
    CHECK_CASE(!has(few, "<") && !has(few, "number") && has(few, "a"), few);
    CHECK_CASE(!many.empty(), "a lot of nested code");
}

TEST(a_mistake_in_typescript_is_reported_where_it_is) {
    // The types before the mistake aren't the mistake.
    const auto res = run_alone("const a: number = 1;\ntype B = {\n  c: string;\n};\nconst d = ;\nconst e: B = { c: '' };\n");
    CHECK_CASE(res.is_error && has(res.output, "SyntaxError: unexpected token in expression: ';'"), res.output);
    // Code can be nested deeper than there is room for.
    for (const char* const part : {"(", "[", "{", "a<", "a ? (b) : ", "(a) => ", "class extends ", "`${", "x as (", "({ a = "}) {
        std::string code = "const a: number = 1;\n";
        for (int i = 0; i < 20000; ++i) code += part;
        CHECK_CASE(run_alone(code).is_error, std::string("a lot of ") + part);
    }
}

TEST(plugins_promoted_tools_and_verify_scripts_can_be_typescript) {
    AgentRig rig("proteus_ts_everywhere", kNoServer);
    // Types that the finding names, a default export with a name that the rest uses, and "a<b>(c)"
    const std::string helpers =
        "type Names = Map<string, number>\n"
        "export interface Options { n?: number }\n"
        "export const count = (names: Names): number => [...names.values()].reduce<number>((a, b) => a + b, 0);\n"
        "const names = new Map<string, number>([['a', 1], ['b', 2]]);\n";

    const auto loaded = rig.hooks.load_js_plugin_source(
        "typed", helpers + "export default function register(agent: any): void {\n"
                           "  agent.registerCommand('count', 'Counts.', (): string => `${register.name} ${count(names)!}`);\n"
                           "}\n",
        "typed.ts");
    CHECK_CASE(loaded.ok(), "plugin: " + (loaded.ok() ? "" : loaded.error->message));
    const auto answer = rig.hooks.invoke_plugin_command("count", "");
    CHECK_CASE(answer.ok() && *answer.value == "register 3", "plugin command: " + (answer.ok() ? *answer.value : answer.error->message));

    const std::string tool = helpers + "async function run(args: Options, { session }: { session: any }): Promise<string> {\n"
                                       "  return `tool ${count(names) + (args.n as number)}`;\n"
                                       "}\n"
                                       "export default run;\n";
    CHECK_CASE(proteus::PromotedToolRegistry::validate_source_syntax(tool).ok(), "a promoted tool is checked before it is saved");
    auto agent = rig.agent();
    const auto promoted = run_script(*agent, "await session.promoteTool({ name: 'count_names', description: 'Counts.', code: " + json_quote(tool) +
                                                 " });\nreturn await tools.count_names({ n: 4 });");
    CHECK_CASE(!promoted.is_error && promoted.output.starts_with("tool 7"), "promoted tool: " + promoted.output);

    const std::string script = rig.ws + "/check.ts";
    write_file_str(script, helpers + "const summary: string = `verified ${count(names)}`;\nexport default async (): Promise<{\n  pass: boolean;\n}> => ({ pass: true, summary });\n");
    const auto verdict = agent->run_verify_pipeline({"a.txt"}, "", 1, 1, {}, script);
    CHECK_CASE(verdict.ran && verdict.passed && verdict.summary == "verified 3", "verify.ts: " + verdict.summary);

    // All of them say what is wrong with an enum.
    const std::string bad = "enum E { A }\nexport default () => E.A;\n";
    const auto plugin = rig.hooks.load_js_plugin_source("bad", bad, "bad.ts");
    CHECK_CASE(!plugin.ok() && has(plugin.error->message, "`enum E` isn't supported"), "plugin with an enum: " + (plugin.ok() ? "" : plugin.error->message));
    const auto checked = proteus::PromotedToolRegistry::validate_source_syntax(bad);
    CHECK_CASE(!checked.ok() && has(checked.error->message, "`enum E` isn't supported"), "promoted tool with an enum: " + (checked.ok() ? "" : checked.error->message));
    write_file_str(script, bad);
    const auto refused = agent->run_verify_pipeline({"a.txt"}, "", 1, 1, {}, script);
    CHECK_CASE(refused.script_error && has(refused.summary, "`enum E` isn't supported"), "verify.ts with an enum: " + refused.summary);
}

// --- What a script can use besides JavaScript itself ---

TEST(scripts_have_timers) {
    const Snippet snippets[] = {
        {"const seen = [];\nsetTimeout(() => seen.push('late'), 30);\nsetTimeout((a, b) => seen.push(a + b), 1, 'so', 'on');\n"
         "await new Promise((resolve) => setTimeout(resolve, 60));\nreturn seen.join();", "soon,late"},
        {"const seen = [];\nfor (const n of [1, 2, 3]) setTimeout(() => { seen.push(n); Promise.resolve().then(() => seen.push('after ' + n)); });\n"
         "await new Promise((resolve) => setTimeout(resolve, 20));\nreturn seen.join();", "1,after 1,2,after 2,3,after 3"},
        {"let n = 0;\nawait new Promise((resolve) => {\n  const id = setInterval(() => { if (++n === 3) { clearInterval(id); resolve(); } }, 1);\n});\n"
         "clearTimeout(setTimeout(() => (n = 100), 1));\nclearTimeout(undefined);\nawait new Promise((resolve) => setTimeout(resolve, 20));\nreturn n;", "3"},
        {"const slow = new Promise(() => {});\nconst limit = new Promise((_, reject) => setTimeout(() => reject(new Error('too slow')), 5));\n"
         "return await Promise.race([slow, limit]).catch((e) => e.message);", "too slow"},
        // A timer that is still open when the script returns doesn't run.
        {"setTimeout(() => console.log('late'), 1);\nsetInterval(() => console.log('again'), 1);\nreturn 'done';", "done"},
        {"try { setTimeout('code', 1); } catch (e) { return e.message; }", "setTimeout needs a function"},
    };
    for (const Snippet& s : snippets) {
        const auto res = run_alone(s.code);
        CHECK_CASE(!res.is_error && res.output == s.result, std::string(s.code) + " -> " + res.output);
    }

    const auto broken = run_alone("setTimeout(() => { throw new Error('in the timer'); }, 1);\nawait new Promise((resolve) => setTimeout(resolve, 50));\nreturn 'fine';");
    CHECK_CASE(broken.is_error && broken.output.starts_with("Error: in the timer\n"), "an error in a timer: " + broken.output);

    // Waiting takes from the time of the script.
    proteus::CodeModeOptions options;
    options.timeout_ms = 200;
    const int64_t start = proteus::unix_now_ms();
    const auto stopped = proteus::CodeModeEngine(nullptr, nullptr, nullptr)
                             .execute("console.log('waiting');\nawait new Promise((resolve) => setTimeout(resolve, 60000));", "s", "c", options);
    CHECK_CASE(stopped.timed_out && stopped.output == "waiting\n\nError: Code Mode timed out after 200 ms", "a long wait: " + stopped.output);
    EXPECT_TRUE(proteus::unix_now_ms() - start < 10000);
}

TEST(timers_run_while_a_tool_does) {
    proteus::CodeModeEngine engine(nullptr, nullptr, [](const std::string&, const std::string&, const std::string&, const std::function<bool()>&) {
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        return proteus::ToolExecutionResult{"ok", false, "", ""};
    });
    const auto both = engine.execute("const order = [];\nconst wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));\n"
                                     "await Promise.all([tools.slow().then(() => order.push('tool')), wait(20).then(() => order.push('timer'))]);\n"
                                     "return order.join();", "s", "c");
    CHECK_CASE(both.output == "timer,tool", both.output);
    // The script has returned. It still waits for the tool, but not for the timer.
    const auto returned = engine.execute("tools.slow().then(() => console.log('the tool is done'));\nsetTimeout(() => console.log('late'), 20);\nreturn 1;", "s", "c");
    CHECK_CASE(returned.output == "the tool is done\n\nResult:\n1", returned.output);
}

// atob() and structuredClone() throw a DOMException, which is no Error for QuickJS.
TEST(every_kind_of_error_has_a_text) {
    const Snippet snippets[] = {
        {"return structuredClone({ run() {} });", "Error: DataCloneError: structuredClone can't copy this value: unsupported object class\n    at <anonymous> (<code_exec>:1)"},
        {"const text = 'not base64!';\nreturn atob(text);", "Error: InvalidCharacterError: The string to be decoded is not correctly encoded\n    at atob (native)\n    at <anonymous> (<code_exec>:2)"},
        {"const error = new DOMException('It took too long', 'TimeoutError');\nthrow new Error('No answer', { cause: error });",
         "Error: No answer\n    at <anonymous> (<code_exec>:2)\nCaused by: TimeoutError: It took too long\n    at <anonymous> (<code_exec>:1)"},
        {"tools.unknown;\nPromise.reject(new DOMException('gone', 'AbortError'));", "Error: A call that wasn't awaited failed: AbortError: gone\n    at <anonymous> (<code_exec>:2)"},
    };
    for (const Snippet& s : snippets) {
        const std::string output = lines_only(run_alone(s.code).output);
        CHECK_CASE(output == s.result, std::string(s.code) + " -> " + output);
    }
    const auto caught = run_alone("try { atob('?'); } catch (e) { console.log('failed:', e); return { e }; }");
    CHECK_CASE(!caught.is_error && caught.output.starts_with("failed: InvalidCharacterError: ") && has(caught.output, "{\"e\":\"InvalidCharacterError: "), caught.output);

    AgentRig rig("proteus_error_texts", kNoServer);
    EXPECT_TRUE(rig.hooks.load_js_plugin_source("decoder", "export default (agent) => agent.registerTool({ name: 'decode', description: 'Decodes', "
                                                           "inputSchema: { type: 'object' }, execute: () => atob('?') });").ok());
    const auto plugin = rig.agent()->dispatch_tool_governed("decode", "{}");
    CHECK_CASE(plugin.is_error && has(plugin.output, "InvalidCharacterError: "), "a plugin: " + plugin.output);
}

TEST(scripts_have_what_browsers_and_node_have) {
    const Snippet snippets[] = {
        // console
        {"console.debug('a', { b: 1 });", "a {\"b\":1}\n"},
        {"console.table([{ a: 1, b: 'x|y' }, { a: { c: 2 } }]);", "| (index) | a | b |\n| --- | --- | --- |\n| 0 | 1 | x\\|y |\n| 1 | {\"c\":2} |  |\n"},
        {"console.table({ x: { n: 1, m: 2 }, y: 'other' }, ['n']);", "| (index) | n | Values |\n| --- | --- | --- |\n| x | 1 |  |\n| y |  | other |\n"},
        {"console.table(new Map([['k', [7, 8]]]));\nconsole.table('text');", "| (index) | 0 | 1 |\n| --- | --- | --- |\n| k | 7 | 8 |\ntext\n"},
        // What the docs say is there, and what isn't
        {"return ['atob', 'btoa', 'performance', 'queueMicrotask', 'URLSearchParams'].every((name) => name in globalThis) &&\n"
         "  !['fetch', 'process', 'Buffer', 'Intl'].some((name) => name in globalThis) && performance.now() >= 0;", "true"},
        // What JSON shows as {}, although the model wants to see it. JSON itself stays as it is.
        {"return new Map([['a', 1], ['b', { c: new Set([2, 3]) }]]);", "{\"a\":1,\"b\":{\"c\":[2,3]}}"},
        {"return { byId: new Map([[1, 'x'], [2, 'y']]), none: new Set() };", "{\"byId\":[[1,\"x\"],[2,\"y\"]],\"none\":[]}"},
        {"console.log('found', new Set(['a']), new Map([['k', 1]]));\nconsole.table([{ a: new Set([1]) }]);", "found [\"a\"] {\"k\":1}\n| (index) | a |\n| --- | --- |\n| 0 | [1] |\n"},
        {"return await Promise.allSettled([Promise.reject(new TypeError('no')), 1]);", "[{\"status\":\"rejected\",\"reason\":\"TypeError: no\"},{\"status\":\"fulfilled\",\"value\":1}]"},
        {"return JSON.stringify([new Map([['a', 1]]), new Error('x')]);", "[{},{}]"},
        {"globalThis.Map = globalThis.Set = globalThis.Error = null;\nreturn { a: [1, null] };", "{\"a\":[1,null]}"},
        // structuredClone
        {"const a = { list: [1, { b: 2 }], when: new Date(5), map: new Map([['k', new Set([1])]]), bytes: new Uint8Array([1, 2]), re: /x/gi };\na.self = a;\n"
         "const c = structuredClone(a);\nc.list[1].b = 3;\nreturn [a.list[1].b, c.list[1].b, c.when.getTime(), c.map.get('k').has(1), c.bytes[1], String(c.re), c.self === c].join();",
         "2,3,5,true,2,/x/gi,true"},
        {"try { structuredClone({ f() {} }); } catch (e) { return e.name + ' ' + e.message; }", "DataCloneError structuredClone can't copy this value: unsupported object class"},
        {"const e = new TypeError('bad', { cause: new Error('why') });\ne.more = 1;\nconst c = structuredClone({ list: [e], same: new Map([['e', e]]) });\nconst [copy] = c.list;\n"
         "return [copy instanceof TypeError, copy.message, copy.cause.message, copy === c.same.get('e'), copy === e, 'more' in copy, copy.stack === e.stack].join();", "true,bad,why,true,false,false,true"},
        {"class NoRows extends Error { name = 'NoRows'; }\nconst c = structuredClone(new NoRows('x'));\nreturn [c.name, c.constructor === Error, c.message].join();", "Error,true,x"},
        {"const a = { get sum() { return 3; }, deep: { get list() { return [new Set([1]), , null]; }, when: new Date(5) }, ['__proto__']: 4 };\na.deep.self = a;\nconst c = structuredClone(a);\n"
         "return [Object.getOwnPropertyDescriptor(c, 'sum').value, c.deep.list[0].has(1), c.deep.list.length, 1 in c.deep.list, c.deep.when.getTime(), c.deep.self === c, Object.keys(c)].join();", "3,true,3,false,5,true,sum,deep,__proto__"},
        {"try { structuredClone([new Error('a'), () => 1]); } catch (e) { return e.name; }", "DataCloneError"},
        // TextEncoder and TextDecoder
        {"return [...new TextEncoder().encode('a\xc3\xa9\xf0\x9f\x98\x80\\0')].join();", "97,195,169,240,159,152,128,0"},
        {"return new TextEncoder().encode('a\xc3\xa9').length + new TextEncoder().encode().length;", "3"},
        // One byte at a time, then the byte order mark, and bytes that are missing at the end
        {"const d = new TextDecoder();\nlet text = '';\nfor (const byte of new TextEncoder().encode('gr\xc3\xbc\xc3\x9f" "e \xf0\x9f\x98\x80!')) text += d.decode(new Uint8Array([byte]), { stream: true });\nreturn text + d.decode();",
         "gr\xc3\xbc\xc3\x9f" "e \xf0\x9f\x98\x80!"},
        {"const d = new TextDecoder(), mark = [0xef, 0xbb, 0xbf];\nreturn [d.decode(new Uint8Array([0xef]), { stream: true }), d.decode(new Uint8Array([0xbb, 0xbf, 97]), { stream: true }),\n"
         "  d.decode(new Uint8Array([...mark, 98])), d.decode(new Uint8Array([...mark, 99]))].map((text) => text.length).join();", "0,1,2,1"},
        {"const d = new TextDecoder(), part = new Uint8Array([97, 0xe2, 0x82]);\nreturn [d.decode(part, { stream: true }), /^[^a-z]+$/.test(d.decode()), d.decode(new Uint8Array([98]))].join();", "a,true,b"},
        {"const d = new TextDecoder();\nreturn [[0xe2, 65], [0xff], [0x82, 0x82, 0x82, 0x82]].map((part) => d.decode(new Uint8Array(part), { stream: true }).replace(/[^A-Z]+/g, '?')).join();", "?A,?,?"},
        {"const d = new TextDecoder(), part = new Uint8Array(8e6).fill(97);\nd.decode(new Uint8Array([0xc3]), { stream: true });\npart[0] = 0xbc;\nconst text = d.decode(part);\nreturn text.length + text.slice(0, 2);", "8000000\xc3\xbc" "a"},
        {"const d = new TextDecoder('utf-8', { fatal: true });\nd.decode(new Uint8Array([0xe2]), { stream: true });\ntry { d.decode(); } catch (e) { return e.name + d.decode(new Uint8Array([97])); }", "TypeErrora"},
        {"const bytes = Uint8Array.from(atob('Z3LDvMOfZSDwn5iA'), (c) => c.charCodeAt(0));\nreturn new TextDecoder().decode(bytes);", "gr\xc3\xbc\xc3\x9f" "e \xf0\x9f\x98\x80"},
        {"const bytes = new Uint8Array([0xef, 0xbb, 0xbf, 65, 0xff, 66]);\nreturn new TextDecoder('UTF-8').decode(bytes.buffer) + new TextDecoder().decode(bytes.subarray(3, 4));", "A\xef\xbf\xbd" "BA"},
        {"try { new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array([65, 0xc3])); } catch (e) { return String(e); }", "TypeError: The bytes aren't valid UTF-8"},
        {"try { new TextDecoder('utf-16'); } catch (e) { return String(e); }", "RangeError: TextDecoder only knows UTF-8, not utf-16"},
        // URL
        {"const u = new URL('HTTPS://Me:p%40ss@Example.com:8443/a/./b/../c d?q=1&q=two+words&e=%C3%A9#top');\n"
         "return [u.protocol, u.username, u.password, u.host, u.hostname, u.port, u.origin, u.pathname, u.search, u.hash, u.searchParams.getAll('q')].join(' ');",
         "https: Me p%40ss example.com:8443 example.com 8443 https://example.com:8443 /a/c%20d ?q=1&q=two+words&e=%C3%A9 #top 1,two words"},
        {"const u = new URL('https://api.example.com/search');\nu.searchParams.set('q', 'a b&c=d');\nu.searchParams.append('page', 2);\nu.hash = 'x y';\nreturn `${u}`;",
         "https://api.example.com/search?q=a+b%26c%3Dd&page=2#x%20y"},
        {"const u = new URL('https://a.org:80/x?y=1');\nu.protocol = 'http';\nu.pathname = 'p q';\nu.search = '';\nreturn u.href + ' ' + u.searchParams.size;", "http://a.org/p%20q 0"},
        {"const u = new URL('https://a.org/x?y=1#z');\nconst seen = [];\nfor (const [query, hash] of [['?', '#'], ['', '']]) { u.search = query; u.hash = hash; seen.push(u.href + u.search + u.hash); }\nreturn seen.join(' ');",
         "https://a.org/x?# https://a.org/x"},
        {"const s = \"a\\\r\n; f<T>(x) as Y;\";\nconst n: number = 1;\nreturn s + n;", "a; f<T>(x) as Y;1"},
        {"const at = (path) => new URL(path, 'https://a.org/docs/guide/start.html?v=1').href;\nreturn [at('next.html'), at('../img/a.png'), at('/root'), at('?v=2'), at('#top'), at('//b.org/x')].join(' ');",
         "https://a.org/docs/guide/next.html https://a.org/docs/img/a.png https://a.org/root https://a.org/docs/guide/start.html?v=2 https://a.org/docs/guide/start.html?v=1#top https://b.org/x"},
        {"return [new URL('file:///C:/My Docs/../../a.txt').pathname, new URL('mailto:me@a.org').pathname, new URL('postgres://db:5432/x').host, new URL('http://[::1]:80/').host].join(' ');",
         "/C:/a.txt me@a.org db:5432 [::1]"},
        {"return JSON.stringify({ u: new URL('https://a.org') }) + URL.canParse('nope') + URL.parse('nope');", "{\"u\":\"https://a.org/\"}falsenull"},
        {"const why = [];\nfor (const text of ['nope', 'https://', 'http://a b/', 'http://a:99999/']) { try { new URL(text); } catch (e) { why.push(e.name); } }\nreturn why.join();",
         "TypeError,TypeError,TypeError,TypeError"},
        {"const p = new URLSearchParams({ b: 'x y', a: '1' });\np.append('b', 'z');\np.sort();\np.delete('a');\nreturn p + ' ' + [...p.keys()] + ' ' + p.has('b', 'z') + ' ' + p.get('none') + ' ' + JSON.stringify(Object.fromEntries(p));",
         "b=x+y&b=z b,b true null {\"b\":\"z\"}"},
        {"return [new URLSearchParams('?a=1&b=%26'), new URLSearchParams([['k', 'v']]), new URLSearchParams(new Map([['m', 'n']]))].join(' ');", "a=1&b=%26 k=v m=n"},
    };
    for (const Snippet& s : snippets) {
        const auto res = run_alone(s.code);
        CHECK_CASE(!res.is_error && res.output == s.result, std::string(s.code) + " -> " + res.output);
    }
}

TEST(what_a_script_cannot_do_gets_a_hint) {
    const std::string no_modules = "isn't supported, because modules can't be loaded here. In a script, use `tools`, such as `await tools.read({ path: 'a.txt' })`.";
    const Snippet snippets[] = {
        {"import fs from 'fs';\nreturn 1;", "Error: SyntaxError: line 1: `import` "},
        {"const a: number = 1;\nimport { b, type C } from './b'\nreturn a;", "Error: SyntaxError: line 2: `import` "},
        {"import * as path from \"node:path\";", "Error: SyntaxError: line 1: `import` "},
        {"import './setup';", "Error: SyntaxError: line 1: `import` "},
        {"import fs = require('fs');", "Error: SyntaxError: line 1: `import` "},
        {"const fs = await import('fs');", "Error: ReferenceError: `import` "},
        {"const { execSync } = require('child_process');", "Error: `require` "},
    };
    for (const Snippet& s : snippets) {
        const auto res = run_alone(s.code);
        CHECK_CASE(res.is_error && res.output.starts_with(s.result + no_modules), std::string(s.code) + " -> " + res.output);
    }
    const std::string use_return = " isn't supported in a script. Use `return` to give back the result.";
    const Snippet exports[] = {
        {"export default async function main() { return 1; }", "Error: SyntaxError: line 1: `export default`"},
        {"const a = 1;\nexport default a;", "Error: SyntaxError: line 2: `export default`"},
        {"export const a = 1;\nreturn a;", "Error: SyntaxError: line 1: `export`"},
        {"const a = 1;\nexport { a };", "Error: SyntaxError: line 2: `export`"},
    };
    for (const Snippet& s : exports) {
        const auto res = run_alone(s.code);
        CHECK_CASE(res.is_error && res.output.starts_with(s.result + use_return), std::string(s.code) + " -> " + res.output);
    }
    // Plugins can't load modules either.
    AgentRig rig("proteus_no_modules", kNoServer);
    const auto plugin = rig.hooks.load_js_plugin_source("p", "import fs from 'fs';\nexport default () => {};\n", "p.ts");
    CHECK_CASE(!plugin.ok() && has(plugin.error->message, "line 1: `import` isn't supported"), "a plugin: " + (plugin.ok() ? "" : plugin.error->message));
}

// --- Memory ---

TEST(a_script_that_needs_too_much_memory_is_stopped) {
    for (const char* code : {"const all = [];\nfor (let i = 0; i < 3e6; i++) all.push({ i });",
                             "const all = new Map();\nfor (let i = 0; i < 2e6; i++) all.set(i, 'text ' + i);",
                             "const all = [];\nfor (let i = 0; i < 5000; i++) all.push(new Uint8Array(60000));",
                             "const next = async (n) => { await null; if (n < 2e6) await next(n + 1); };\nawait next(0);",
                             "let text = 'x';\nwhile (text.length < 5e8) { text += text; text.at(0); }",
                             "return new Array(5e7).fill(0).length;", "return [...Array(5e7).keys()].length;",
                             "return 'x'.repeat(5e8).length;", "return new Uint8Array(5e8).length;",
                             "return JSON.parse('[' + '[],'.repeat(5e6) + '[]]').length;",
                             // Code that could compile more code
                             "const all = [[] instanceof Function];\nfor (let i = 0; i < 3; i++) all.push(new Uint8Array(4e8));",
                             "const n = eval('5e8');\nreturn new Uint8Array(n).length;", "const { constructor } = () => 1;\nreturn 'x'.repeat(5e8).length;"}) {
        const auto res = run_alone(code);
        CHECK_CASE(res.is_error && res.output.starts_with(std::string("Error: ") + kTooMuchMemory),
                   std::string(code) + " -> " + res.output);
    }
    // It can't go on, and the error says where it was.
    const auto res = run_alone("const write = () => {\n  try {\n    return 'x'.repeat(5e8);\n  } catch {\n    return 'caught';\n  }\n};\nreturn write();");
    CHECK_CASE(res.is_error && has(res.output, "at write (<code_exec>:"), res.output);
    // When a loop has to end, QuickJS only knows the last call before it.
    const auto loop = run_alone("let all = {};\nMath.abs(1);\nwhile (true) all = { all };");
    CHECK_CASE(loop.output.starts_with(std::string("Error: ") + kTooMuchMemory + "\n    near <anonymous> (<code_exec>:2:"), loop.output);
    // This result fits, but not the copy of it in UTF-8.
    const auto result = run_alone("return '\\xe9'.repeat(5e7);");
    CHECK_CASE(result.is_error && has(result.output, kTooMuchMemory), result.output);
}

TEST(a_result_that_takes_forever_ends_at_the_time_limit) {
    proteus::CodeModeOptions options;
    options.timeout_ms = 200;
    const auto res = proteus::CodeModeEngine(nullptr, nullptr, nullptr).execute("return { toJSON() { while (true); } };", "s", "c", options);
    CHECK_CASE(res.is_error && res.timed_out && has(res.output, "timed out after 200 ms"), res.output);
}

TEST(memory_that_a_script_no_longer_needs_is_free_again) {
    const Snippet snippets[] = {
        {"let n = 0; for (let i = 0; i < 50; i++) n += 'x'.repeat(2e7).length; return n;", "1000000000"},
        // Only the garbage collector can free objects that point to each other.
        {"let n = 0; for (let i = 0; i < 2000; i++) { const a = { text: 'x'.repeat(1e5 + i) }; a.self = a; n++; } return n;", "2000"},
        {"let n = 0; for (let i = 0; i < 1e6; i++) { const a = { i }; a.self = a; n++; } return n;", "1000000"},
        // The compiler gets what it needs, also at the limit.
        {"const text = 'x'.repeat(6e7); for (let i = 1; i < 9; i++) (0, eval)('[' + '() => 0,'.repeat(2e4 * i) + ']'); return text.length;", "60000000"},
        {"const text = 'x'.repeat(6e7); const Maker = (async () => {}).constructor; let n = 0;\n"
         "for (let i = 1; i < 9; i++) n += await new Maker('return ' + '1 + '.repeat(5e4 * i) + '0')(); return n;", "1800000"},
    };
    for (const Snippet& s : snippets) {
        const auto res = run_alone(s.code);
        CHECK_CASE(!res.is_error && res.output == s.result, std::string(s.code) + " -> " + res.output);
    }
}

TEST(a_script_can_still_compile_code) {
    const Snippet snippets[] = {
        {"const x = 2; return eval('x + 1');", "3"},
        {"return new Function('a', 'return a * 2')(4);", "8"},
        {"return [(() => 1).constructor === Function, (async () => 1).constructor.name].join();", "true,AsyncFunction"},
        {"const f = () => 1; f.constructor = 'mine'; return [f.constructor, Object.keys(f)].join();", "mine,constructor"},
        {"globalThis.eval = (code) => 'my ' + code; return globalThis.eval('1 + 1');", "my 1 + 1"},
    };
    for (const Snippet& s : snippets) {
        const auto res = run_alone(s.code);
        CHECK_CASE(!res.is_error && res.output == s.result, std::string(s.code) + " -> " + res.output);
    }
}

// The user's plugins and those of a project have a runtime each. This is how an error about the memory of one begins.
static std::string too_much_for_plugins(proteus::Layer layer) {
    return std::string("Plugin tool error: The plugins ") + (layer == proteus::Layer::Project ? "of the project " : "") + "need more than 256 MiB of memory";
}

TEST(plugins_that_need_too_much_memory_are_stopped) {
    const char* const source = R"js(
        export default function (agent) {
          agent.registerTool({ name: 'collect', description: '', inputSchema: {}, execute: (args) => {
            const all = [];
            for (let i = 0; i < args.count; i++) all.push({ i });
            return String(all.length);
          } });
          agent.registerTool({ name: 'fill', description: '', inputSchema: {}, execute: (args) => String('x'.repeat(args.count).length) });
          agent.registerTool({ name: 'check', description: '', inputSchema: {}, execute: () => String(agent instanceof Function) });
        })js";
    for (const proteus::Layer layer : {proteus::Layer::User, proteus::Layer::Project}) {
        proteus::HookEngine hooks;
        EXPECT_TRUE(hooks.load_js_plugin_source("greedy", source, "greedy.js", layer).ok());
        EXPECT_EQ(hooks.execute_plugin_tool("check", "{}").output, std::string("false"));
        for (const char* tool : {"collect", "fill"}) {
            const auto refused = hooks.execute_plugin_tool(tool, *tool == 'c' ? R"({"count":6000000})" : R"({"count":1000000000})");
            CHECK_CASE(refused.is_error && refused.output == too_much_for_plugins(layer), refused.output);
            const auto wrong = hooks.execute_plugin_tool("fill", R"({"count":-1})");
            CHECK_CASE(wrong.is_error && has(wrong.output, "RangeError"), "another error: " + wrong.output);
            const auto fine = hooks.execute_plugin_tool(tool, R"({"count":1000})");
            CHECK_CASE(!fine.is_error && fine.output == "1000", fine.output);
        }
    }
}

TEST(plugins_work_again_after_too_much_memory) {
    const char* const source = R"js(
        export default function (agent) {
          const kept = [];
          let last;
          const tools = {
            keep: ({ mb }) => { kept.push(new Uint8Array(mb * 1048576)); },
            forget_all: () => { kept.length = 0; },
            size: ({ text }) => text.length,
            fill: ({ mb }) => 'é'.repeat(mb * 1048576),
            send: ({ mb }) => agent.mcp.call('nobody', 'send', { text: 'é'.repeat(mb * 1048576) }),
            litter: ({ count }) => {
              for (let i = 0; i < count; i++) {
                const litter = { data: new Array(2000).fill(0) };
                litter.itself = litter;
                last ??= new WeakRef(litter);
              }
            },
            has_litter: () => last.deref() !== undefined,
          };
          for (const [name, run] of Object.entries(tools)) {
            agent.registerTool({ name, description: '', inputSchema: {}, execute: async (args) => String(await run(args)) });
          }
        })js";
    const auto call = [](proteus::HookEngine& hooks, const char* tool, const std::string& args) { return hooks.execute_plugin_tool(tool, args).output; };
    for (const proteus::Layer layer : {proteus::Layer::User, proteus::Layer::Project}) {
        // Afterwards, garbage is still collected.
        proteus::HookEngine hooks;
        EXPECT_TRUE(hooks.load_js_plugin_source("greedy", source, "greedy.js", layer).ok());
        const std::string refused = call(hooks, "fill", R"({"mb":1000})");
        CHECK_CASE(refused.starts_with(too_much_for_plugins(layer)), "a block that is too large: " + refused.substr(0, 200));
        (void)call(hooks, "litter", R"({"count":1})");
        (void)call(hooks, "litter", R"({"count":300})");
        CHECK_CASE(call(hooks, "has_litter", "{}") == "false", "the garbage stays");
    }
    // What doesn't fit any more is an error, and not an empty text.
    proteus::HttpClient http;
    proteus::McpManager mcp(&http, nullptr, nullptr);
    proteus::HookEngine hooks(&mcp);
    EXPECT_TRUE(hooks.load_js_plugin_source("greedy", source, "greedy.js", proteus::Layer::Project).ok());
    EXPECT_TRUE(hooks.load_js_plugin_source("modest", "export default (agent) => agent.registerTool({ name: 'user_size', description: '', inputSchema: {}, "
                                                      "execute: ({ text }) => String(text.length) });", "modest.js", proteus::Layer::User).ok());
    for (int i = 0; i < 2; ++i) (void)call(hooks, "keep", R"({"mb":245})");
    const std::string text = "{\"text\":\"" + std::string(30 << 20, 'x') + "\"}";
    for (const auto& [what, tool, args] : {std::tuple{"the arguments for a server", "send", std::string(R"({"mb":7})")}, {"the arguments of a tool", "size", text},
                                           {"the result of a tool", "fill", R"({"mb":8})"}}) {
        const std::string output = call(hooks, tool, args);
        CHECK_CASE(output.starts_with(too_much_for_plugins(proteus::Layer::Project)), std::string(what) + ": " + output.substr(0, 200));
    }
    CHECK_CASE(call(hooks, "user_size", text) == std::to_string(30 << 20), "the user's plugins have memory of their own");
    CHECK_CASE(has(call(hooks, "send", R"({"mb":1})"), "no MCP server named nobody"), "arguments that fit");
    (void)call(hooks, "forget_all", "{}");
    CHECK_CASE(call(hooks, "size", text) == std::to_string(30 << 20), "when there is room again");
}

TEST(a_script_never_runs_without_its_input) {
    const std::string input = "{\"text\":\"" + std::string(30 << 20, 'x') + "\"}";
    proteus::CodeModeEngine engine(nullptr, nullptr, nullptr);
    proteus::CodeModeOptions opts;
    opts.memory_limit_bytes = 8 << 20;
    proteus::PromotedToolDef tool;
    tool.name = "size";
    tool.source_ts = "export default (args) => 'has ' + Object.keys(args).length;";
    const auto promoted = engine.execute_promoted(tool, input, "s", "c", opts);
    CHECK_CASE(promoted.is_error && has(promoted.output, "8 MiB of memory"), promoted.output.substr(0, 200));
    opts.ctx_json = input;
    opts.export_default_fn = opts.capture_return_json = true;
    const auto verify = engine.execute("export default (ctx) => 'has ' + typeof ctx.text;", "s", "c", opts);
    CHECK_CASE(verify.is_error && has(verify.output, "8 MiB of memory"), verify.output.substr(0, 200) + verify.return_json);
}

TEST(a_pattern_that_needs_too_much_memory_gives_up) {
    proteus::TextRegex regex;
    EXPECT_TRUE(regex.compile("^(?:a|b)+c", false).ok());
    regex.max_ms = 60000;
    for (const auto& [length, fits] : {std::pair{1000000, true}, {7000000, false}, {1000000, true}}) {
        const bool found = regex.find(std::string(length, 'a') + "c").has_value();
        CHECK_CASE(found == fits && regex.end() == (fits ? proteus::TextRegex::End::Complete : proteus::TextRegex::End::GaveUp),
                   std::to_string(length) + " characters");
    }
}

// --- session.query ---

TEST(session_query_sorts_more_than_fits_in_its_memory) {
    // SQLite sorts up to 2 MB in memory. This is about 6 MB.
    const std::string rows = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 40000), "
                             "t AS (SELECT i, hex(randomblob(60)) AS text FROM n) ";
    for (const char* query : {"SELECT min(i), max(i), count(*) FROM (SELECT i FROM t ORDER BY text LIMIT 40000)",
                              "SELECT min(i), max(i), count(DISTINCT text) FROM t"}) {
        const auto res = run_alone("const found = await session.query(`" + rows + query + "`);\nreturn Object.values(found.rows[0]).join();");
        CHECK_CASE(!res.is_error && res.output == "1,40000,40000", std::string(query) + " -> " + res.output);
    }
}

TEST(session_query_has_date_functions) {
    proteus::QueryEngine queries(nullptr, "s", "");
    const auto query = [&](const std::string& what) {
        const auto res = queries.execute_json("SELECT " + what);
        return res.ok() ? *res.value : res.error->message;
    };
    WithEnv zone("TZ", "EST5");
    tzset();
    const Snippet dates[] = {
        {"datetime(1700000000, 'unixepoch') AS x", "2023-11-14 22:13:20"},
        {"datetime(1700000000, 'unixepoch', 'localtime') AS x", "2023-11-14 17:13:20"},
        {"strftime('%Y-%m', 1700000000, 'unixepoch') AS x", "2023-11"},
        {"date('2024-02-28', '+2 days') AS x", "2024-03-01"},
        {"julianday('2024-03-01') - julianday('2024-02-28') = 2.0 AS x", "1"},
    };
    for (const Snippet& s : dates) {
        const std::string found = query(s.code), expected = std::string("\"x\":") + (*s.result == '1' ? "1" : "\"" + std::string(s.result) + "\"") + "}";
        CHECK_CASE(has(found, expected), std::string(s.code) + " -> " + found);
    }
    // JSON is what scripts are good at.
    for (const char* json : {"json_extract('{\"a\":1}', '$.a')", "'{\"a\":1}' ->> 'a'", "value FROM json_each('[1]')"}) {
        CHECK_CASE(has(query(json), "JSON.parse()"), std::string(json) + " -> " + query(json));
    }
}

TEST(session_query_leaves_out_the_secret_files_that_grep_does) {
    const std::string ws = make_temp_dir("proteus_query_secrets");
    // Proteus keeps the user's settings in this workspace, too.
    const std::string settings = ws + "/settings";
    WithEnv on_windows("APPDATA", settings.c_str()), on_unix("XDG_CONFIG_HOME", settings.c_str());
    for (const char* name : {".env.local", ".docker/tool.ts", ".proteus/config.json", ".proteus/state.db-shm", "certs/server.key", "certs/site.pem",
                             "id_rsa", "settings/proteus/config.json", "settings/proteus/state.db", "settings/proteus/state.db-shm",
                             "settings/other/config.json", "src/keys.ts"}) {
        proteus::ensure_parent_dirs(ws + "/" + name);
        write_file_str(ws + "/" + name, "export function shown() {}\n");
    }
    proteus::QueryEngine queries(nullptr, "s", ws);
    const auto files = queries.execute_json("SELECT path FROM repo_files ORDER BY path");
    CHECK_CASE(files.ok() && has(*files.value, R"("rows":[{"path":"settings/other/config.json"},{"path":"src/keys.ts"}])"),
               "repo_files: " + (files.ok() ? *files.value : files.error->message));
    const auto symbols = queries.execute_json("SELECT path FROM repo_symbols ORDER BY path");
    CHECK_CASE(symbols.ok() && has(*symbols.value, R"("rows":[{"path":"src/keys.ts"}])"),
               "repo_symbols: " + (symbols.ok() ? *symbols.value : symbols.error->message));
}
