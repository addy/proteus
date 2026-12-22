// Code Mode: which TypeScript a script can use, what it can reach, and what the model hears about it.
#include "mock_model.hpp"
#include "support.hpp"

#include "core/agent_loop.hpp"
#include "overlay/overlay.hpp"
#include "store/store.hpp"
#include "tools/tools.hpp"

#include <string>
#include <string_view>
#include <vector>

namespace {

bool has(std::string_view text, std::string_view part) { return text.find(part) != std::string_view::npos; }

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
