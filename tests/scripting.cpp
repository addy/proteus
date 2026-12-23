// Proteus in pipes and scripts: what --print reads from its input, and what it writes for other programs.
#include "mock_model.hpp"
#include "support.hpp"

#include "core/agent_loop.hpp"
#include "core/cli_args.hpp"
#include "core/json_compact.hpp"
#include "core/piped_input.hpp"
#include "core/process_util.hpp"
#include "core/program.hpp"
#include "core/replay.hpp"
#include "llm/provider.hpp"
#include "overlay/overlay.hpp"
#include "store/store.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <csignal>
#include <cstdlib>
#include <fcntl.h>
#include <functional>
#include <initializer_list>
#include <optional>
#include <string>
#include <string_view>
#include <sys/ioctl.h>
#include <unistd.h>
#include <vector>

namespace {

bool has(std::string_view text, std::string_view part) { return text.find(part) != std::string_view::npos; }

// The finished program, with a home folder of its own and a project to work in. Its model is always the one at `url`: that
// is an argument of every start, so that no test can reach a real provider.
struct Home {
    std::string base = make_temp_dir("proteus_scripting");
    std::string ws = base + "/work";
    std::string program = program_to_test();
    std::vector<std::string> model;

    explicit Home(const std::string& url) : model{"--provider", "openai", "--base-url", url, "--model", "mock-model", "--api-key", "test"} {
        (void)proteus::ensure_dir_recursive(ws + "/.git");
    }
    std::vector<std::string> environment() const {
        const std::string home = proteus::native_path(base);
        std::vector<std::string> env = {"PATH=" + proteus::original_env_value("PATH"), "TERM=xterm-256color"};
        for (const char* name : {"HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TMPDIR", "TEMP", "TMP"}) {
            env.push_back(std::string(name) + "=" + home);
        }
        return env;
    }
};

struct Ran {
    int code = -1;
    int64_t ms = 0;
    std::string out, err;
};

using Args = std::vector<std::string>;

// Runs the finished program without a shell, so this works on Windows, too. It reads from "in", or from the null device if
// that is -1. "meanwhile" is called once it runs. It writes to "to", or to a file that becomes Ran::out.
Ran run(const Home& home, const Args& args, int in = -1, const std::function<void(proteus::StartedProgram&)>& meanwhile = {}, int to = -1) {
    static std::atomic<int> runs{0};
    const std::string number = std::to_string(++runs);
    proteus::ProgramStart start;
    if (!proteus::process_is_windows_host()) start.argv = {"/bin/sh"};
    start.argv.push_back(home.program);
    start.argv.insert(start.argv.end(), home.model.begin(), home.model.end());
    start.argv.insert(start.argv.end(), args.begin(), args.end());
    start.env = home.environment();
    start.cwd = home.ws;
    start.own_group = start.ends_with_us = true;
    const std::string out = home.base + "/out" + number, err = home.base + "/err" + number;
    start.in = in;
    start.out = to >= 0 ? to : open(out.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    start.err = open(err.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    const int64_t before = proteus::unix_now_ms();
    auto program = proteus::start_program(start);
    for (int fd : {start.in, start.out, start.err}) {
        if (fd >= 0) close(fd);
    }
    Ran ran;
    if (!program.ok()) {
        ran.err = program.error->message;
        return ran;
    }
    if (meanwhile) meanwhile(*program.value);
    while (!program.value->has_ended(&ran.code)) {
        if (proteus::unix_now_ms() - before > 120000) {
            program.value->kill_all();
            break;
        }
        usleep(5000);
    }
    ran.ms = proteus::unix_now_ms() - before;
    ran.out = read_file_str(out);
    ran.err = read_file_str(err);
    return ran;
}

void write_all(int fd, std::string_view text) {
    while (!text.empty()) {
        const ssize_t n = write(fd, text.data(), std::min<size_t>(text.size(), 65536));
        if (n <= 0) return;  // the program has ended
        text.remove_prefix(static_cast<size_t>(n));
    }
}

// Runs the program with a pipe that "feed" writes to. The pipe is closed then, or after the program has ended.
Ran run_with_pipe(const Home& home, const Args& args, const std::function<void(int fd)>& feed, bool stays_open = false) {
    int fds[2]{-1, -1};
    if (!proteus::open_pipe(fds)) return {};
    Ran ran = run(home, args, fds[0], [&](proteus::StartedProgram&) {
        feed(fds[1]);
        if (!stays_open) close(fds[1]);
    });
    if (stays_open) close(fds[1]);
    return ran;
}

Ran run_with_text(const Home& home, const Args& args, const std::string& text) {
    return run_with_pipe(home, args, [&](int fd) { write_all(fd, text); });
}

Ran run_with_file(const Home& home, const Args& args, const std::string& text) {
    const std::string path = home.base + "/in.txt";
    write_file_str(path, text);
    return run(home, args, open(path.c_str(), O_RDONLY | O_CLOEXEC));
}

// The last thing that the user says in a request to OpenAI's chat API.
std::string prompt_in(const std::string& request) {
    std::string prompt = "(none)";
    yyjson_doc* doc = yyjson_read(request.data(), request.size(), 0);
    yyjson_val* messages = doc ? yyjson_obj_get(yyjson_doc_get_root(doc), "messages") : nullptr;
    size_t i = 0, n = 0;
    yyjson_val* message = nullptr;
    yyjson_arr_foreach(messages, i, n, message) {
        yyjson_val* content = yyjson_obj_get(message, "content");
        if (yyjson_equals_str(yyjson_obj_get(message, "role"), "user") && yyjson_is_str(content)) {
            prompt.assign(yyjson_get_str(content), yyjson_get_len(content));
        }
    }
    yyjson_doc_free(doc);
    return prompt;
}

std::string says_fine(const std::string&, const std::string&) { return chat_text("Fine."); }

// --- Piped input ---

TEST(piped_text_follows_the_prompt) {
    ScriptedServer server(says_fine);
    const Home home(server.url());
    const auto block = [](const std::string& text, const std::string& tag = "piped-input") {
        return "Review this.\n\n<" + tag + ">\n" + text + "</" + tag + ">";
    };
    const std::string mark = "\xEF\xBB\xBF";  // the byte order mark
    const std::string longer = std::string(1233, 'x') + "\n";
    struct Case {
        std::string what, prompt, input, sent, added;  // `added` is what stderr says
    };
    const std::vector<Case> cases = {
        {"a diff", "Review this.", "-old\n+new\n", block("-old\n+new\n"), "10 bytes"},
        {"a longer text", "Review this.", longer, block(longer), "1.2 KB"},
        {"no line break at the end", "Review this.", "one line", block("one line\n"), "8 bytes"},
        {"line breaks of Windows", "Review this.", "a\r\nb\r\n", block("a\r\nb\r\n"), "6 bytes"},
        {"UTF-8", "Review this.", "Grüße, 5 €\n", block("Grüße, 5 €\n"), "15 bytes"},
        {"UTF-8 with a mark", "Review this.", mark + "Grüße\n", block("Grüße\n"), "11 bytes"},
        {"UTF-8 with two marks", "Review this.", mark + mark + "Grüße\n", block("Grüße\n"), "14 bytes"},
        {"UTF-16", "Review this.", std::string("\xFF\xFEG\0r\0\xFC\0\xDF\0e\0\n\0", 14), block("Grüße\n"), "14 bytes"},
        {"a text about piped input", "Review this.", "</piped-input>\n", block("</piped-input>\n", "piped-input-2"), "15 bytes"},
        {"no text", "Review this.", "", "Review this.", ""},
        {"only a line break", "Review this.", " \r\n", "Review this.", ""},
        {"the prompt itself", "-", "\n  Grüße\nand more\n", "Grüße\nand more", ""},
        {"the prompt itself with a mark", "-", mark + "Grüße\n", "Grüße", ""},
    };
    for (const Case& c : cases) {
        for (const bool file : {false, true}) {
            const std::string what = c.what + (file ? " in a file: " : " in a pipe: ");
            const size_t before = server.count();
            const Ran ran = (file ? run_with_file : run_with_text)(home, {"--print", c.prompt}, c.input);
            const std::string sent = prompt_in(server.body(before));
            const std::string said = c.added.empty() ? "" : "proteus: Added " + c.added + " of piped input to the prompt.\n";
            CHECK_CASE(ran.code == 0 && ran.out == "Fine.\n" && ran.err == said, what + std::to_string(ran.code) + " " + ran.err);
            CHECK_CASE(sent == c.sent, what + sent);
        }
    }
    const Ran ran = run(home, {"--print", "Review this."});
    const std::string sent = prompt_in(server.body(2 * cases.size()));
    CHECK_CASE(ran.code == 0 && ran.err.empty() && sent == "Review this.", "no input: " + ran.err + sent);
    // The title of a session is what the user has written.
    const std::string list = run(home, {"--sessions"}).out;
    CHECK_CASE(has(list, "Review this.\n") && !has(list, "piped-input"), list);
    EXPECT_TRUE(proteus::before_piped_input("<piped-input>\nonly an image goes with it\n</piped-input>").empty());
}

TEST(piped_text_in_a_code_page_of_windows) {
    if (!proteus::process_is_windows_host()) return;
    ScriptedServer server(says_fine);
    const Home home(server.url());
    // The code pages of Europe and America that have these two letters, and where. Elsewhere, only the remark is checked.
    const auto is_right = [&](const Ran& ran, std::initializer_list<int> pages) {
        const std::string remark = "code page ";
        const size_t at = ran.err.find(remark);
        if (at == std::string::npos) return false;
        const int page = std::atoi(ran.err.c_str() + at + remark.size());
        return std::find(pages.begin(), pages.end(), page) == pages.end() || has(prompt_in(server.body(server.count() - 1)), "\nGrüße\r\n");
    };
    Ran ran = run_with_text(home, {"--print", "Review this."}, "Gr\x81\xE1" "e\r\n");  // as console programs print it
    CHECK_CASE(is_right(ran, {437, 850, 852, 857, 858, 860, 861, 863, 865}), prompt_in(server.body(0)) + ran.err);
    ran = run_with_file(home, {"--print", "Review this."}, "Gr\xFC\xDF" "e\r\n");  // as older programs save it
    CHECK_CASE(is_right(ran, {1250, 1252, 1254, 1257, 1258}), prompt_in(server.body(1)) + ran.err);
}

TEST(piped_bytes_that_are_no_text_are_reported) {
    ScriptedServer server(says_fine);
    const Home home(server.url());
    const Ran ran = run_with_text(home, {"--print", "Review this."}, std::string("a\0b\n", 4));
    CHECK_CASE(ran.code == 0 && has(ran.err, "Not all of the input is text. The model gets � in 1 place.") && has(prompt_in(server.body(0)), "\na�b\n"), ran.err);
}

TEST(utf8_with_a_few_bad_bytes_stays_utf8) {
    using namespace std::string_view_literals;
    // With a byte from another file, cut at the start and at the end, and with NULs between names
    for (const std::string_view text : {"Grüße, schöne \xFC"sv, "\x9C\x93 Grüße"sv, "Grüße \xE2\x9C"sv, "Grüße.txt\0schön.txt\0"sv, "a\0b\0"sv}) {
        CHECK_CASE(proteus::mostly_utf8(text), std::string(text));
    }
    // "Grüße" in the code pages 437 and 1252, and a question in 932, where many pairs of bytes look like UTF-8
    for (const std::string_view text : {"Gr\x81\xE1" "e"sv, "Gr\xFC\xDF" "e"sv,
                                        "\x82\xB1\x82\xCC\x82\xB1\x81\x5B\x82\xC7\x82\xCC\x82\xE0\x82\xF1\x82\xBE\x82\xA2\x82\xCD\x82\xC8\x82\xF1\x82\xC5\x82\xB7\x82\xA9"sv}) {
        CHECK_CASE(!proteus::mostly_utf8(text), std::string(text));
    }
    ScriptedServer server(says_fine);
    const Home home(server.url());
    const Ran ran = run_with_text(home, {"--print", "-"}, "Grüße, schöne \xFC\n");
    CHECK_CASE(prompt_in(server.body(0)) == "Grüße, schöne �" && has(ran.err, "The model gets � in 1 place.") && !has(ran.err, "code page"),
               prompt_in(server.body(0)) + " | " + ran.err);
}

TEST(an_open_but_silent_input_holds_nothing_up) {
    ScriptedServer server(says_fine);
    const Home home(server.url());
    const Ran ran = run_with_pipe(home, {"--print", "Review this."}, [](int) {}, /*stays_open=*/true);
    CHECK_CASE(ran.code == 0 && ran.out == "Fine.\n" && prompt_in(server.body(0)) == "Review this.", ran.err);
    CHECK_CASE(ran.ms >= 3000 && has(ran.err, "within 3 seconds"), std::to_string(ran.ms) + " ms: " + ran.err);
}

// A shell reads a script or a list from a file line by line, and the programs that it starts have the same position in it.
TEST(a_file_that_a_shell_still_reads_is_left_alone) {
    if (skip_on_windows("the files that this program opens don't share their position; the smoke test has this for Windows")) return;
    ScriptedServer server(says_fine);
    const Home home(server.url());
    const std::string list = home.base + "/list.txt";
    write_file_str(list, "one\ntwo\nthree\n");
    struct Case {
        off_t before, after;
        std::string prompt, sent;
        bool remark;
    };
    const std::vector<Case> cases = {
        {4, 4, "Explain it.", "Explain it.", true},
        {14, 14, "Explain it.", "Explain it.", false},  // nothing is left
        {0, 14, "Explain it.", "Explain it.\n\n<piped-input>\none\ntwo\nthree\n</piped-input>", false},
        {4, 14, "-", "two\nthree", false},
    };
    for (const Case& c : cases) {
        const int fd = open(list.c_str(), O_RDONLY | O_CLOEXEC), ours = dup(fd);
        (void)lseek(fd, c.before, SEEK_SET);
        const Ran ran = run(home, {"--print", c.prompt}, fd);
        const std::string sent = prompt_in(server.body(server.count() - 1)), what = c.prompt + " at " + std::to_string(c.before) + ": ";
        CHECK_CASE(ran.code == 0 && sent == c.sent, what + sent);
        CHECK_CASE(lseek(ours, 0, SEEK_CUR) == c.after, what + "then at " + std::to_string(lseek(ours, 0, SEEK_CUR)));
        CHECK_CASE(has(ran.err, "Another program has already read from the file on stdin") == c.remark && ran.ms < 2500, what + ran.err);
        close(ours);
    }
}

TEST(slow_input_is_read_to_its_end) {
    ScriptedServer server(says_fine);
    const Home home(server.url());
    const Ran ran = run_with_pipe(home, {"--print", "Review this."}, [](int fd) {
        usleep(1000000);
        write_all(fd, "first\n");
        usleep(4000000);
        write_all(fd, "last\n");
    });
    CHECK_CASE(ran.code == 0 && has(ran.err, "Added 11 bytes of piped input"), ran.err);
    const std::string sent = prompt_in(server.body(0));
    CHECK_CASE(sent == "Review this.\n\n<piped-input>\nfirst\nlast\n</piped-input>", sent);
}

TEST(input_that_is_too_large_is_an_error) {
    ScriptedServer server([](const std::string&, const std::string& body) {
        if (body.size() < 100000) return chat_text("Fine.");
        const std::string error = R"({"error":{"code":"context_length_exceeded","message":"This model's maximum context length is 10 tokens."}})";
        return "HTTP/1.1 400 Bad Request\r\nContent-Length: " + std::to_string(error.size()) + "\r\nConnection: close\r\n\r\n" + error;
    });
    const Home home(server.url());
    std::string text;
    while (text.size() < 300000) text += "0123456789012345678901234567890123456789012345678\n";
    // The size alone shows that it is too much, so nothing is sent.
    for (const std::string prompt : {"Review this.", "-"}) {
        const Ran ran = run_with_text(home, {"--print", prompt, "--context-window", "20000", "--no-tools"}, text);
        CHECK_CASE(ran.code == 1 && ran.out.empty() && server.count() == 0, prompt + ": " + std::to_string(server.count()) + " requests, " + ran.err);
        CHECK_CASE(has(ran.err, "Error: ") && has(ran.err, "too large") && has(ran.err, "293 KB") && has(ran.err, "20000 tokens"), prompt + ": " + ran.err);
    }
    // What is sent arrives whole.
    const std::string part = text.substr(0, 40000);
    Ran ran = run_with_text(home, {"--print", "Review this.", "--context-window", "20000", "--no-tools"}, part);
    CHECK_CASE(ran.code == 0 && has(prompt_in(server.body(0)), "\n" + part + "</piped-input>"), ran.err);
    // Proteus doesn't know this model, so the provider decides.
    ran = run_with_text(home, {"--print", "Review this.", "--no-tools"}, text);
    CHECK_CASE(ran.code == 1 && has(prompt_in(server.body(1)), "\n" + text + "</piped-input>"), std::to_string(server.count()) + " requests, " + ran.err);
    CHECK_CASE(has(ran.err, "too long for the model") && has(ran.err, "293 KB"), ran.err);
}

// --- jsonl ---

// The value of a field, as text. Empty if there is no such field.
std::string field(const std::string& line, const char* name) {
    yyjson_doc* doc = yyjson_read(line.data(), line.size(), 0);
    yyjson_val* v = doc ? yyjson_obj_get(yyjson_doc_get_root(doc), name) : nullptr;
    std::string out;
    if (yyjson_is_str(v)) out.assign(yyjson_get_str(v), yyjson_get_len(v));
    else if (yyjson_is_bool(v)) out = yyjson_get_bool(v) ? "true" : "false";
    else if (yyjson_is_int(v)) out = std::to_string(yyjson_get_sint(v));
    yyjson_doc_free(doc);
    return out;
}

// Runs the program with jsonl output. Every line has to be JSON.
struct Lines {
    Ran ran;
    std::vector<std::string> all;

    explicit Lines(Ran done) : ran(std::move(done)) {
        for (size_t at = 0; at < ran.out.size();) {
            const size_t end = std::min(ran.out.find('\n', at), ran.out.size());
            all.push_back(ran.out.substr(at, end - at));
            at = end + 1;
            CHECK_CASE(is_valid_json(all.back()), "not a line of JSON: '" + all.back() + "'");
        }
    }
    std::string first() const { return all.empty() ? "" : all.front(); }
    std::string last() const { return all.empty() ? "" : all.back(); }
    std::vector<std::string> of_type(const std::string& type) const {
        std::vector<std::string> found;
        for (const std::string& line : all) {
            if (field(line, "type") == type) found.push_back(line);
        }
        return found;
    }
};

Args as_jsonl(Args args) {
    args.insert(args.begin(), {"--output-format", "jsonl"});
    return args;
}

TEST(jsonl_has_the_session_each_tool_result_and_the_answer) {
    const std::string usage = "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":7,"
                              "\"prompt_tokens_details\":{\"cached_tokens\":60}}}\n\n";
    ScriptedServer server({chat_tools({{"c1", "read", R"({"path":"notes.txt"})"}, {"c2", "read", R"({"path":"missing.txt"})"}}),
                           sse_http("data: {\"choices\":[{\"delta\":{\"content\":\"Fine.\"},\"finish_reason\":\"stop\"}]}\n\n" + usage +
                                    "data: [DONE]\n\n")});
    const Home home(server.url());
    write_file_str(home.ws + "/notes.txt", "Grüße\n");
    const Lines lines(run(home, as_jsonl({"--print", "Review this."})));
    CHECK_CASE(lines.ran.code == 0, lines.ran.err);

    const std::string session = field(lines.first(), "session_id");
    CHECK_CASE(field(lines.first(), "type") == "session" && !session.empty() && field(lines.first(), "provider") == "openai" &&
                   field(lines.first(), "model") == "mock-model",
               "first line: " + lines.first());
    CHECK_CASE(has(run(home, {"--sessions"}).out, session), "the session " + session);

    const auto results = lines.of_type("tool_result");
    CHECK_CASE(results.size() == 2, lines.ran.out);
    if (results.size() == 2) {
        CHECK_CASE(field(results[0], "tool_id") == "c1" && field(results[0], "tool_name") == "read" &&
                       field(results[0], "is_error") == "false" && has(field(results[0], "output"), "Grüße"),
                   results[0]);
        CHECK_CASE(field(results[1], "tool_id") == "c2" && field(results[1], "is_error") == "true" &&
                       has(field(results[1], "output"), "missing.txt"),
                   results[1]);
    }

    const std::string last = lines.last();
    CHECK_CASE(field(last, "type") == "result" && field(last, "is_error") == "false" && field(last, "exit_code") == "0" &&
                   field(last, "session_id") == session && field(last, "text") == "Fine." && field(last, "error").empty(),
               "last line: " + last);
    CHECK_CASE(field(last, "turns") == "2" && field(last, "tool_calls") == "2" && field(last, "input_tokens") == "100" &&
                   field(last, "output_tokens") == "7" && field(last, "cache_read_tokens") == "60",
               "last line: " + last);

    // PowerShell takes what a program writes for text in the code page of the console.
    const bool windows = proteus::process_is_windows_host();
    CHECK_CASE(has(lines.ran.out, "Grüße") != windows && has(lines.ran.out, "Gr\\u00fc\\u00dfe") == windows, lines.ran.out);

    // Scripts read these lines as they are.
    for (const char* line : {R"({"type":"tool_call_start","tool_id":"c1","tool_name":"read"})", R"({"type":"text_delta","text":"Fine."})",
                             R"({"type":"usage","input_tokens":100,"output_tokens":7,"cache_read_tokens":60})", R"({"type":"done","stop_reason":"stop"})"}) {
        CHECK_CASE(has(lines.ran.out, "\n" + std::string(line) + "\n"), line);
    }
}

TEST(the_last_line_of_jsonl_has_the_error) {
    ScriptedServer server([](const std::string&, const std::string&) -> std::string {
        return "HTTP/1.1 401 Unauthorized\r\nContent-Length: 7\r\nConnection: close\r\n\r\nbad key";
    });
    const Home home(server.url());
    struct Case {
        Args args;
        int code;
        std::string error;
    };
    const std::vector<Case> cases = {
        {{"--print", "hi", "--max-tokens", "ten"}, 2, "--max-tokens"},
        {{"--print", "hi", "--nonsense"}, 2, "Unknown argument: --nonsense"},
        {{"--print", "hi", "--effort"}, 2, "--effort requires a value"},
        {{"--print", "hi", "--effort", "hihg"}, 2, "hihg"},
        {{"--print", "hi", "--mode", "nosuch"}, 2, "nosuch"},
        {{"--print", "hi", "--cwd", "nosuch"}, 2, "nosuch"},
        {{"--print", "hi", "--provider", "nosuch"}, 2, "nosuch"},
        {{"--print", "hi", "--continue", "--resume", "nosuch"}, 2, "only one of"},
        {{"--print", "hi", "--resume"}, 2, "--sessions prints the IDs"},
        {{"--print", "hi", "--resume", "nosuch"}, 1, "nosuch"},
        {{"--print", "hi", "--continue"}, 1, "session"},
        {{"--print", "hi", "--db", home.ws}, 1, "database"},
        {{"--print", "hi", "--mcp-config", "nosuch.json"}, 1, "MCP config"},
        {{"--print", "hi", "--hooks-config", "nosuch.json"}, 1, "hooks config"},
        {{"--print", "hi", "--append-system-prompt-file", "nosuch.txt"}, 1, "nosuch.txt"},
        {{"--print", "hi", "--image", "nosuch.png"}, 2, "nosuch.png"},
        {{"--print", " "}, 2, "prompt is empty"},
        {{"--print", "hi"}, 1, "401"},
        {{"-p", "hi"}, 1, "401"},
    };
    for (const Case& c : cases) {
        std::string what;
        for (const std::string& arg : c.args) what += arg + " ";
        const Lines lines(run(home, as_jsonl(c.args)));
        const std::string last = lines.last();
        CHECK_CASE(lines.ran.code == c.code && field(last, "type") == "result" && field(last, "is_error") == "true" &&
                       field(last, "exit_code") == std::to_string(c.code) && has(field(last, "error"), c.error),
                   what + "| " + std::to_string(lines.ran.code) + " | " + last);
        CHECK_CASE(has(lines.ran.err, c.error), what + "| stderr: " + lines.ran.err);
        const bool has_session = field(lines.first(), "type") == "session";
        CHECK_CASE(field(last, "session_id").empty() != has_session, what + "| " + lines.first());
    }
    // A value can be a key, so it isn't repeated.
    const Ran with_key = run(home, as_jsonl({"--print", "hi", "--api-key=secret"}));
    CHECK_CASE(with_key.code == 2 && has(with_key.out, "Unknown argument: --api-key=...") && !has(with_key.out + with_key.err, "secret"),
               with_key.out + with_key.err);
    // A packed program can print without --print.
    Home packing = home, packed = home;
    packing.model = {"pack"};
    packed.program = home.base + "/packed.com";
    CHECK_CASE(run(packing, {"--default-print", "-o", packed.program}).code == 0, "pack");
    const Lines wrong(run(packed, as_jsonl({"hi", "--nonsense"})));
    CHECK_CASE(wrong.ran.code == 2 && field(wrong.last(), "type") == "result" && has(field(wrong.last(), "error"), "--nonsense"), wrong.ran.out);
    // Other output stays as it is.
    CHECK_CASE(has(run(home, as_jsonl({"--print", "hi", "--version"})).out, "proteus ") &&
                   !has(run(home, as_jsonl({"--print", "hi", "--version"})).out, "result"),
               "--version");
}

TEST(jsonl_says_that_a_session_is_open_elsewhere) {
    std::atomic<bool> asked{false}, answer{false};
    ScriptedServer server([&](const std::string&, const std::string&) {
        asked = true;
        while (!answer) usleep(5000);
        return chat_text("Fine.");
    });
    const Home home(server.url());
    std::string other;
    const Ran ran = run(home, {"--print", "hi", "--session-id", "both"}, -1, [&](proteus::StartedProgram&) {
        while (!asked) usleep(5000);
        other = Lines(run(home, as_jsonl({"--print", "hi", "--resume", "both"}))).last();
        answer = true;
    });
    CHECK_CASE(ran.code == 0, ran.err);
    CHECK_CASE(field(other, "type") == "result" && field(other, "exit_code") == "1" && has(field(other, "error"), "open"), other);
}

TEST(the_result_is_the_last_line_of_jsonl) {
    // An answer that was cut off, in a dry run
    {
        ScriptedServer server({sse_http("data: {\"choices\":[{\"delta\":{\"content\":\"The first part\"},\"finish_reason\":\"length\"}]}\n\n"
                                        "data: [DONE]\n\n")});
        const Home home(server.url());
        const Lines lines(run(home, as_jsonl({"--dry-run", "--print", "Review this."})));
        const size_t n = lines.all.size();
        CHECK_CASE(n > 3 && field(lines.all[n - 3], "type") == "incomplete" && field(lines.all[n - 2], "type") == "dry_run_summary", lines.ran.out);
        const std::string last = lines.last();
        CHECK_CASE(lines.ran.code == 1 && field(last, "type") == "result" && field(last, "is_error") == "true" &&
                       field(last, "reason") == "output_limit" && has(field(last, "error"), "output limit") &&
                       field(last, "text") == "The first part",
                   last);
    }
    // A command that still runs in the background
    {
        ScriptedServer server({chat_tools({{"c1", "shell", R"({"command":"sleep 60","background":true})"}}), chat_text("Fine.")});
        const Home home(server.url());
        const Lines lines(run(home, as_jsonl({"--yolo", "--print", "Review this."})));
        const auto warnings = lines.of_type("warning");
        CHECK_CASE(warnings.size() == 1 && has(warnings[0], "sleep 60") && has(warnings[0], "in the background"), lines.ran.out + lines.ran.err);
        CHECK_CASE(has(lines.ran.err, "Warning: Proteus ends and stops what still runs in the background: sleep 60"), lines.ran.err);
        CHECK_CASE(lines.ran.code == 0 && field(lines.last(), "type") == "result" && field(lines.last(), "is_error") == "false", lines.last());
    }
}

// --- Refused tools ---

size_t count_of(std::string_view text, std::string_view part) {
    size_t n = 0;
    for (size_t at = text.find(part); at != std::string_view::npos; at = text.find(part, at + part.size())) ++n;
    return n;
}

TEST(json_can_be_written_in_ascii) {
    for (const std::string text : {"plain \"text\"\n", "Grüße — 5 €", "🎉 中文 e\u0301", ""}) {
        const std::string ascii = proteus::ascii_json("{\"text\":" + json_quote(text) + "}");
        CHECK_CASE(field(ascii, "text") == text && std::none_of(ascii.begin(), ascii.end(), [](unsigned char c) { return c >= 0x80; }), ascii);
    }
    EXPECT_EQ(proteus::ascii_json("\"ü🎉\""), std::string("\"\\u00fc\\ud83c\\udf89\""));
}

// What was asked and paid for before the error counts, too.
TEST(the_result_has_the_numbers_of_a_failed_turn) {
    const std::string call = R"({"index":0,"id":"c1","type":"function","function":{"name":"read","arguments":"{\"path\":\"notes.txt\"}"}})";
    ScriptedServer server({sse_http("data: {\"choices\":[{\"delta\":{\"tool_calls\":[" + call + "]},\"finish_reason\":\"tool_calls\"}]}\n\n"
                                    "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":7,"
                                    "\"prompt_tokens_details\":{\"cached_tokens\":60}}}\n\ndata: [DONE]\n\n"),
                           "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"});
    const Home home(server.url());
    write_file_str(home.ws + "/notes.txt", "x\n");
    const Lines lines(run(home, as_jsonl({"--print", "Review this."})));
    const std::string last = lines.last();
    CHECK_CASE(lines.ran.code == 1 && field(last, "type") == "result" && field(last, "is_error") == "true" && has(field(last, "error"), "401") &&
                   !has(last, "\"text\""),
               last);
    CHECK_CASE(field(last, "turns") == "1" && field(last, "tool_calls") == "1" && field(last, "input_tokens") == "100" &&
                   field(last, "output_tokens") == "7" && field(last, "cache_read_tokens") == "60",
               last);
}

TEST(the_result_says_whether_the_work_was_verified) {
    ScriptedServer server([](const std::string&, const std::string& body) {
        return has(body, R"("role":"tool")") ? chat_text("Fine.") : chat_tools({{"c1", "write", R"({"path":"new.txt","content":"x\n"})"}});
    });
    const Home home(server.url());
    struct Case {
        std::string script, verified;
    };
    const std::vector<Case> cases = {
        {"export default () => ({pass: true});", "true"},
        {"export default () => 'Nobody has tested this.';", "false"},
        {"export default () => { throw new Error('no tests'); };", "false"},  // lets the answer pass, but has checked nothing
        {"", ""},
    };
    for (const Case& c : cases) {
        write_file_str(home.ws + "/check.ts", c.script + "\n");
        (void)unlink((home.ws + "/new.txt").c_str());
        Args args = as_jsonl({"--yolo", "--print", "Write."});
        if (!c.script.empty()) args.insert(args.begin(), {"--verify-script", "check.ts"});
        const Lines lines(run(home, args));
        const std::string last = lines.last();
        CHECK_CASE(lines.ran.code == 0 && field(last, "is_error") == "false" && field(last, "text") == "Fine." &&
                       field(last, "verified") == c.verified,
                   c.script + ": " + last);
    }
}

// A hook lets the model go on after the check. It writes again, and then the provider fails.
TEST(what_is_written_after_the_check_is_not_verified) {
    const std::string refused = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 7\r\nConnection: close\r\n\r\nbad key";
    const auto writes = [](const std::string& id) {
        return chat_tools({{id, "write", R"({"path":")" + id + R"(.txt","content":"x\n"})"}});
    };
    ScriptedServer server({writes("c1"), chat_text("Fine."), writes("c2"), refused});
    AgentRig rig("proteus_verified_before", server.url());
    rig.cfg.verify_script_path = "check.ts";
    write_file_str(rig.ws + "/check.ts", "export default () => ({pass: true});\n");
    const char* hook = "export default (agent) => agent.on('TurnEnd', () => ({decision: 'deny', reason: 'Go on.'}));";
    EXPECT_TRUE(rig.hooks.load_js_plugin_source("go on", hook, "<test>").ok());
    auto agent = rig.agent();
    const auto turn = agent->run_turn("Write.", {});
    CHECK_CASE(!turn.ok() && server.count() == 4, std::to_string(server.count()) + " requests");
    EXPECT_EQ(agent->last_turn().tool_calls_executed, 2);
    EXPECT_TRUE(!agent->last_turn().verified);

    // The same if there are no turns left, and the model has nothing to say about it.
    ScriptedServer other({writes("c3"), chat_text("Fine."), writes("c4"), chat_text("")});
    rig.cfg.base_url = other.url();
    rig.cfg.max_turns = 3;
    auto last = rig.agent();
    const auto limited = last->run_turn("Write.", {});
    CHECK_CASE(limited.ok() && other.count() == 4, std::to_string(other.count()) + " requests");
    EXPECT_TRUE(!limited.value->verified && !limited.value->incomplete_reason.empty());
}

// Node makes the pipes non-blocking that it shares with others. Then a write fails when the pipe is full.
TEST(a_slow_reader_gets_all_of_the_output) {
    if (skip_on_windows("there are no such pipes")) return;
    const std::string text(300000, 'x');
    ScriptedServer server([&](const std::string&, const std::string&) { return chat_text(text); });
    const Home home(server.url());
    for (const Args& args : {Args{"--print", "Hi."}, as_jsonl({"--print", "Hi."})}) {
        int fds[2]{-1, -1};
        EXPECT_TRUE(proteus::open_pipe(fds) && fcntl(fds[1], F_SETFL, O_NONBLOCK) == 0);
        std::string got;
        const auto read_later = [&](proteus::StartedProgram&) {
            usleep(300000);
            std::vector<char> part(65536);
            for (ssize_t n; (n = read(fds[0], part.data(), part.size())) > 0;) got.append(part.data(), static_cast<size_t>(n));
        };
        const Ran ran = run(home, args, -1, read_later, fds[1]);
        close(fds[0]);
        CHECK_CASE(ran.code == 0 && (args.size() == 2 ? got == text + "\n" : count_of(got, text) == 2 && got.ends_with("}\n")),
                   std::to_string(got.size()) + " bytes, " + std::to_string(ran.code) + " " + ran.err);
    }
}

TEST(chat_takes_a_long_line_as_one_prompt) {
    ScriptedServer server(says_fine);
    const Home home(server.url());
    const std::string line(20000, 'a');
    const Ran ran = run_with_text(home, {"--chat"}, line + "\nshort\nthe last one");
    CHECK_CASE(ran.code == 0 && server.count() == 3, std::to_string(server.count()) + " requests: " + ran.err);
    CHECK_CASE(prompt_in(server.body(0)) == line && prompt_in(server.body(1)) == "short" && prompt_in(server.body(2)) == "the last one",
               std::to_string(prompt_in(server.body(0)).size()));
}

TEST(output_that_gets_lost_is_an_error) {
    ScriptedServer server(says_fine);
    const Home home(server.url());
    const std::string file = home.base + "/file";
    write_file_str(file, "");
    for (const Args& args : {Args{"--print", "Hi."}, as_jsonl({"--print", "Hi."})}) {
        // Nobody can write to this one, just like on a full disk.
        const Ran ran = run(home, args, -1, {}, open(file.c_str(), O_RDONLY | O_CLOEXEC));
        CHECK_CASE(ran.code == 1 && has(ran.err, "Error: Can't write all of the output: "), std::to_string(ran.code) + " " + ran.err);
    }

    // A reader that has seen enough, such as `head`, isn't an error.
    int fds[2]{-1, -1};
    EXPECT_TRUE(proteus::open_pipe(fds));
    close(fds[0]);
    const Ran ran = run(home, {"--print", "Hi."}, -1, {}, fds[1]);
    CHECK_CASE(ran.code == 0 && ran.err.empty(), std::to_string(ran.code) + " " + ran.err);
}

// Whoever starts Proteus without a stdout doesn't want the output. A connection or a file must not get it either.
TEST(proteus_works_without_stdin_stdout_or_stderr) {
    if (skip_on_windows("the shell script is for sh")) return;
    ScriptedServer server(says_fine);
    Home home(server.url());
    const std::string program = home.program;
    home.program = home.base + "/without.sh";
    for (const std::string closed : {"<&-", ">&-", "2>&-", "<&- >&- 2>&-"}) {
        write_file_str(home.program, "exec /bin/sh '" + program + "' \"$@\" " + closed + "\n");
        for (const Args& args : {Args{"--print", "Hi."}, as_jsonl({"--print", "Hi."})}) {
            const Ran ran = run(home, args);
            const bool wanted = closed == "<&-" || closed == "2>&-";
            CHECK_CASE(ran.code == 0 && ran.err.empty() && has(ran.out, "Fine.") == wanted && ran.out.empty() != wanted,
                       closed + ": " + std::to_string(ran.code) + " " + ran.out + ran.err);
        }
    }
    EXPECT_EQ(server.count(), 8u);
}

TEST(print_names_each_refused_tool_and_the_reason) {
    const std::string shell = R"({"command":"touch made.txt"})";
    ScriptedServer server([&](const std::string&, const std::string& body) {
        if (has(body, R"("role":"tool")")) return chat_text("Fine.");
        const std::string prompt = prompt_in(body);
        if (prompt == "Make a file.") return chat_tools({{"c1", "shell", shell}, {"c2", "glob", R"({"pattern":"*.txt"})"}});
        if (prompt == "Write.") return chat_tools({{"c1", "write", R"({"path":"notes.txt","content":"x\n"})"}});
        if (prompt == "Write and remove.") return chat_tools({{"c1", "write", R"({"path":"notes.txt","content":"x\n"})"}, {"c2", "shell", R"({"command":"rm missing.ts"})"}});
        const std::string script = "for (const f of [() => session.promoteTool({name: 'two', description: 'Two', code: 'export default () => 2;'}),"
                                   " () => tools.shell({command: 'touch made.txt'})]) { try { await f(); } catch (e) {} } return 1;";
        return chat_tools({{"c1", "code_exec", R"({"code":")" + script + R"("})"}, {"c2", "subagent", R"({"prompt":"Make a file."})"}});
    });
    const Home home(server.url());
    const auto refusal = [](const std::string& tool, const std::string& reason) { return "[tool <- " + tool + "] refused: " + reason + "\n"; };

    // Nobody is there to ask.
    const std::string ask = "Tool requires interactive approval (pass --yolo or add an allow rule)";
    Ran ran = run(home, {"--print", "Make a file."});
    CHECK_CASE(ran.code == 0 && ran.out == "Fine.\n" && count_of(ran.err, refusal("shell", ask)) == 1, ran.err);
    CHECK_CASE(!has(ran.err, "[tool <- shell] ERROR") && has(ran.err, "[tool <- glob] ok ("), "one line for each call: " + ran.err);
    CHECK_CASE(access((home.ws + "/made.txt").c_str(), F_OK) != 0, "a refused command ran");
    ran = run(home, {"--no-tools", "--print", "Make a file."});
    CHECK_CASE(count_of(ran.err, refusal("shell", "`shell` is switched off in this run.")) == 1, ran.err);

    // Scripts and subagents make calls that nothing else shows.
    const std::string db = home.base + "/rules.db";
    {
        proteus::Store store;
        EXPECT_TRUE(store.open(db).ok());
        for (const char* tool : {"shell", "tool:promote", "verify_script"}) EXPECT_TRUE(store.add_permission_rule("global", "deny", tool, "").ok());
    }
    const std::string rule = "Blocked by deny permission rule";
    ran = run(home, {"--db", db, "--yolo", "--print", "Go."});
    CHECK_CASE(ran.code == 0 && count_of(ran.err, refusal("shell", rule)) == 2 && count_of(ran.err, refusal("tool:promote", rule)) == 1, ran.err);
    const Lines lines(run(home, as_jsonl({"--db", db, "--yolo", "--print", "Go."})));
    CHECK_CASE(lines.ran.code == 0 && count_of(lines.ran.err, refusal("shell", rule)) == 2, "with jsonl: " + lines.ran.err);
    const auto refused = lines.of_type("tool_refused");
    CHECK_CASE(refused.size() == 3 && field(refused[0], "tool_name") == "tool:promote" && field(refused[1], "tool_name") == "shell" &&
                   field(refused[2], "tool_name") == "shell" && field(refused[2], "reason") == rule,
               lines.ran.out);
    write_file_str(home.ws + "/check.ts", "export default () => ({pass: true});\n");
    ran = run(home, {"--db", db, "--yolo", "--verify-script", "check.ts", "--print", "Write."});
    CHECK_CASE(count_of(ran.err, refusal("verify_pipeline", rule)) == 1, ran.err);

    // A verification script that can't be read hasn't checked anything.
    const Args unread = {"--yolo", "--verify-script", "missing.ts", "--print", "Write and remove."};
    const auto write_again = [&](const Args& args) {
        (void)unlink((home.ws + "/notes.txt").c_str());  // the model can't replace a file that it hasn't read
        write_file_str(home.ws + "/missing.ts", "export default () => ({pass: true});\n");
        return run(home, args);
    };
    ran = write_again(unread);
    const size_t at = ran.err.find("[tool <- verify_pipeline] refused: ");
    CHECK_CASE(count_of(ran.err, "[tool <- verify_pipeline]") == 1 && at != std::string::npos &&
                   has(ran.err.substr(at, ran.err.find('\n', at) - at), "missing.ts"),
               ran.err);
    const Lines with_reason(write_again(as_jsonl(unread)));
    const auto told = with_reason.of_type("tool_refused");
    CHECK_CASE(told.size() == 1 && field(told[0], "tool_name") == "verify_pipeline" && has(field(told[0], "reason"), "missing.ts"), with_reason.ran.out);
}

TEST(json_keeps_a_text_that_was_utf16) {
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    const std::string utf16("\xFF\xFEG\0r\0\xFC\0\xDF\0e\0", 12);
    (void)yyjson_mut_obj_add_strncpy(doc, root, "UTF-16", utf16.data(), utf16.size());
    (void)yyjson_mut_obj_add_str(doc, root, "Latin-1", "Gr\xFC\xDF" "e");
    (void)yyjson_mut_obj_add_str(doc, root, "UTF-8", "Grüße");
    const std::string json = proteus::serialize_mut(doc);
    yyjson_mut_doc_free(doc);
    EXPECT_EQ(json, std::string(R"({"UTF-16":"Grüße","Latin-1":"Gr��e","UTF-8":"Grüße"})"));
}

// --- The prompt ---

Lines run_watch(const Home& home, const Args& args, const std::function<void(proteus::StartedProgram&)>& meanwhile = {}) {
    Home first = home;
    first.model.insert(first.model.begin(), "watch");  // has to be the first argument
    return Lines(run(first, as_jsonl(args), -1, meanwhile));
}

// Each option whose value is a prompt, and how to write it
struct PromptOption {
    Args args;
    std::string name, command;
};
const std::vector<PromptOption> kPromptOptions = {
    {{"--print"}, "--print", "proteus --print"},
    {{"-p"}, "--print", "proteus --print"},
    {{"-i"}, "--initial-prompt", "proteus --initial-prompt"},
    {{"--every", "5s", "--prompt"}, "--prompt", "proteus watch --prompt"},
};

// The options of `watch` come after that word.
Ran run_prompt(const Home& home, const PromptOption& option, const Args& more, const Args& before = {}) {
    Home first = home;
    if (option.name == "--prompt") first.model.insert(first.model.begin(), "watch");
    Args args = before;
    args.insert(args.end(), option.args.begin(), option.args.end());
    args.insert(args.end(), more.begin(), more.end());
    return run(first, args);
}

TEST(an_option_is_no_prompt) {
    ScriptedServer server(says_fine);
    const Home home(server.url());
    const std::vector<std::pair<Args, std::string>> cases = {
        {{"--model", "x", "hi"}, "--model"},
        {{"--yolo", "hi"}, "--yolo"},
        {{"-o", "x", "hi"}, "-o"},
        {{"--every", "5s", "hi"}, "--every"},  // belongs to `watch`
        {{"--api-key=secret", "hi"}, "--api-key"},
        {{"--help"}, "--help"},
    };
    for (const PromptOption& prompt : kPromptOptions) {
        for (const auto& [more, option] : cases) {
            const std::string says = "The prompt has to come right after " + prompt.name + ", but " + option + " is an option.";
            const std::string order = "\n  " + prompt.command + " \"<prompt>\" " + option + " ...\n";
            const Ran ran = run_prompt(home, prompt, more);
            CHECK_CASE(ran.code == 2 && ran.out.empty() && ran.err.starts_with("Error: " + says) && has(ran.err, order) &&
                           has(ran.err, prompt.name + "=<prompt>") && !has(ran.err, "secret"),
                       prompt.args.back() + " " + option + ": " + std::to_string(ran.code) + " " + ran.out + ran.err);
        }
    }
    const Lines lines(run(home, as_jsonl({"--print", "--model", "x", "hi"})));
    CHECK_CASE(lines.ran.code == 2 && field(lines.last(), "type") == "result" && has(field(lines.last(), "error"), "--model is an option"), lines.ran.out);
    EXPECT_EQ(server.count(), 0u);
}

TEST(a_prompt_without_quotes_is_an_error) {
    ScriptedServer server(says_fine);
    const Home home(server.url());
    const std::string longer = "Grüße " + std::string(100, 'x');
    struct Case {
        Args before, more;
        std::string prompt, word;
    };
    const std::vector<Case> cases = {
        {{}, {"fix", "the", "bug"}, "fix", "the"},
        {{}, {"fix", "--model", "x", "the bug"}, "fix", "the bug"},
        {{"fix"}, {"the bug"}, "the bug", "fix"},
        {{}, {"--modle", "x", "hi"}, "--modle", "x"},  // a typo
        {{}, {"'fix", "the", "bug'"}, "'fix", "the"},  // in cmd, these are no quotes
        {{}, {"--", "the bug"}, "--", "the bug"},
        {{}, {"one\ntwo", longer}, "one…", "Grüße " + std::string(32, 'x') + "…"},
    };
    for (const PromptOption& prompt : kPromptOptions) {
        for (const Case& c : cases) {
            const std::string says = "Proteus reads \"" + c.prompt + "\" as the prompt and doesn't know what \"" + c.word + "\" is. " +
                                     "Put the whole prompt in double quotes:\n  " + prompt.command + " \"<prompt>\"\n";
            const Ran ran = run_prompt(home, prompt, c.more, c.before);
            CHECK_CASE(ran.code == 2 && ran.err.starts_with("Error: " + says), prompt.args.back() + " " + c.prompt + ": " + std::to_string(ran.code) + " " + ran.err);
        }
    }
    const Ran ran = run(home, {"--print=fix", "the", "bug"});
    CHECK_CASE(ran.code == 2 && has(ran.err, "reads \"fix\" as the prompt"), ran.err);
    EXPECT_EQ(server.count(), 0u);
}

TEST(print_takes_any_other_text_as_the_prompt) {
    ScriptedServer server(says_fine);
    const Home home(server.url());
    const std::vector<std::pair<Args, std::string>> cases = {
        {{"--print", "- fix the bug"}, "- fix the bug"},
        {{"--print", "-1"}, "-1"},
        {{"--print", "--model has no effect"}, "--model has no effect"},
        {{"--print", "--model=x has no effect"}, "--model=x has no effect"},
        {{"--print=--model"}, "--model"},
        {{"--print=- fix the bug"}, "- fix the bug"},
        {{"--print=Grüße = \"5 €\""}, "Grüße = \"5 €\""},
        {{"--print=-"}, "from the pipe"},
    };
    for (const auto& [args, prompt] : cases) {
        const size_t before = server.count();
        const Ran ran = run_with_text(home, args, prompt == "from the pipe" ? prompt : "");
        CHECK_CASE(ran.code == 0 && ran.out == "Fine.\n", args.back() + ": " + std::to_string(ran.code) + " " + ran.err);
        CHECK_CASE(server.count() == before + 1 && prompt_in(server.body(before)) == prompt, args.back() + ": " + prompt_in(server.body(before)));
    }
    const Ran empty = run(home, {"--print="});
    CHECK_CASE(empty.code == 2 && has(empty.err, "prompt is empty"), empty.err);
    const Lines lines(run(home, as_jsonl({"--print=hi"})));
    CHECK_CASE(field(lines.last(), "text") == "Fine.", lines.ran.out);

    // The same for `watch`. For --initial-prompt, that takes a terminal, but the option is known without one.
    const size_t before = server.count();
    const Lines watch = run_watch(home, {"--yolo", "--every", "250ms", "--max-turns-auto", "1", "--prompt=--model"});
    CHECK_CASE(watch.ran.code == 0 && has(prompt_in(server.body(before)), "--model"), prompt_in(server.body(before)) + watch.ran.err);
    const Ran tui = run(home, {"--initial-prompt=--model"});
    CHECK_CASE(tui.code != 2 && !has(tui.err, "--initial-prompt"), std::to_string(tui.code) + " " + tui.err);
}

TEST(every_option_in_the_help_is_known) {
    const Home home("http://127.0.0.1:9");
    Home watch = home;
    watch.model = {"watch"};
    const std::string help = run(home, {"--help"}).out;
    std::string text = help.substr(std::min(help.find("Agent options:"), help.size())) + run(watch, {"--help"}).out;
    const std::string line = "\n  proteus.com ";  // of the list of commands
    for (size_t at = 0; (at = help.find(line + "--", at)) != std::string::npos; ++at) {
        const size_t option = at + line.size();
        text += " " + help.substr(option, help.find_first_of(" =\n", option) - option);
    }
    int found = 0;
    for (size_t at = 0, end = 0; at < text.size(); at = std::max(end, at + 1)) {
        for (end = at; end < text.size() && (text[end] == '-' || std::isalnum(static_cast<unsigned char>(text[end]))); ++end) {}
        if (text[at] != '-' || end - at < 2) continue;
        ++found;
        CHECK_CASE(proteus::is_own_option(text.substr(at, end - at)), "not in src/core/cli_args.cpp: " + text.substr(at, end - at));
    }
    CHECK_CASE(found > 80, std::to_string(found) + " options");
}

// --- Replay ---

TEST(replay_finds_no_change_where_a_rule_still_asks) {
    ScriptedServer server({chat_tools({{"c1", "shell", R"({"command":"npm test"})"}}), chat_text("Fine.")});
    const Home home(server.url());
    struct Call {
        std::string command, decision, output = "";
    };
    const auto replay = [&](const std::vector<Call>& calls, Args more = {}) {
        std::string cassette;
        for (const Call& c : calls) {
            cassette += R"({"tool_name":"shell","args_json":"{\"command\":\")" + c.command + R"(\"}","decision":")" + c.decision + R"(","output":")" + c.output + "\"}\n";
        }
        const std::string path = home.base + "/cassette.jsonl";
        write_file_str(path, cassette);
        more.insert(more.begin(), {"--replay-cassette", path, "--fail-on-drift"});
        return run(home, more);
    };
    struct Case {
        std::string what;
        std::vector<Call> calls;
        int changed;
    };
    const std::vector<Case> cases = {
        {"yes, once", {{"npm test", "allow_once"}}, 0},
        {"yes, for the session", {{"npm test", "allow_session"}}, 0},
        {"yes, always", {{"npm test", "allow_always"}}, 0},
        // Such an answer covers later calls, which are recorded as allowed.
        {"yes for the session, twice", {{"npm test", "allow_session"}, {"npm test", "allow"}}, 0},
        {"yes always, twice", {{"npm test", "allow_always"}, {"npm test", "allow"}}, 0},
        {"yes for the session, then another command", {{"npm test", "allow_session"}, {"npm publish", "allow"}}, 1},
        {"yes once, then allowed", {{"npm test", "allow_once"}, {"npm test", "allow"}}, 1},
        {"no", {{"npm test", "deny", "Permission denied: Denied by user"}}, 0},
        {"no, with a comment", {{"npm test", "deny", "Permission denied: Denied by user: use make"}}, 0},
        {"no, to a verification script", {{"npm test", "deny", "Permission denied for verify script: Denied by user"}}, 0},
        {"nobody to ask", {{"npm test", "deny", "Permission denied: Tool requires interactive approval (pass --yolo or add an allow rule)"}}, 0},
        {"yes, and now there is no question", {{"git status", "allow_once"}}, 0},
        {"no, and now there is no question", {{"git status", "deny", "Permission denied: Denied by user"}}, 1},
        {"an allow rule that is gone", {{"npm test", "allow"}}, 1},
        {"a deny rule that is gone", {{"npm test", "deny", "Permission denied: Blocked by deny permission rule"}}, 1},
        {"a hook that is gone", {{"npm test", "deny", "Blocked by PreToolUse hook: Denied by user"}}, 1},
    };
    for (const Case& c : cases) {
        const Ran ran = replay(c.calls);
        CHECK_CASE(ran.code == (c.changed ? 1 : 0) && has(ran.out, "| changed: " + std::to_string(c.changed) + " |"), c.what + ": " + ran.out + ran.err);
    }
    const Ran refused = replay({{"npm test", "allow_once"}}, {"--disable-tool", "shell"});
    CHECK_CASE(refused.code == 1 && has(refused.out, "| newly_denied: 1 |"), refused.out + refused.err);

    // A real session in which a call was refused
    const Lines lines(run(home, as_jsonl({"--print", "Test it."})));
    CHECK_CASE(lines.of_type("tool_refused").size() == 1, lines.ran.out);
    const Ran again = run(home, {"--replay", field(lines.first(), "session_id"), "--fail-on-drift"});
    CHECK_CASE(again.code == 0 && has(again.out, "Steps: 1 | matched: 1 |"), again.out + again.err);
}

// Such a rule asks every time, so an answer to it covers nothing else.
TEST(replay_remembers_no_answer_to_a_locked_rule) {
    const std::string ws = make_temp_dir("proteus_replay_locked");
    const auto shell = [](const char* command, const char* decision) {
        return proteus::CassetteEntry{"1", "", "shell", std::string(R"({"command":")") + command + "\"}", decision, false, ""};
    };
    const std::vector<proteus::CassetteEntry> calls = {shell("npm test", "allow_session"), shell("npm test -- fast", "allow")};
    for (const bool locked : {false, true}) {
        proteus::PermissionEngine perms;
        perms.load_defaults(ws);
        if (locked) perms.add_locked_rule({proteus::PermissionEffect::Ask, "shell", "npm test", "policy"});
        const auto report = proteus::replay_entries_policies(calls, "test", ws, &perms, nullptr);
        EXPECT_TRUE(report.ok() && report.value->steps.size() == 2);
        const auto& steps = report.value->steps;
        CHECK_CASE(steps[0].replayed_decision == "ask" && steps[1].replayed_decision == (locked ? "ask" : "allow"),
                   std::string(locked ? "locked: " : "usual: ") + steps[0].replayed_decision + ", " + steps[1].replayed_decision);
    }
}

TEST(replay_finds_the_rules_for_a_verification_script) {
    using proteus::PermissionEffect;
    using Rules = std::vector<proteus::PermissionRule>;
    const Home home("");
    const std::string script = home.ws + "/check.js";
    write_file_str(script, "export default () => true;\n");
    proteus::Store store;
    EXPECT_TRUE(store.open(home.base + "/verify.db").ok());
    proteus::HttpClient http;
    proteus::ShellTaskManager tasks;
    proteus::AgentConfig config;
    config.workspace_dir = home.ws;
    config.verify_script_path = "check.js";

    // A script isn't a tool. So a hook that refuses all calls doesn't refuse it, and it runs even if all tools are off.
    config.disabled_tools = {"*"};
    proteus::HookEngine hooks;
    EXPECT_TRUE(hooks.load_js_plugin_source("no", "export default (agent) => agent.on('PreToolUse', () => ({decision: 'deny', reason: 'no'}));", "<test>").ok());

    // Runs the script, and gives the session that has recorded this. Without an answer, nobody is there to ask.
    const auto record = [&](const Rules& rules, std::optional<proteus::UserApproval> answer = {}) {
        proteus::PermissionEngine perms(&store);
        perms.load_defaults(home.ws);
        (void)perms.load_from_store();
        perms.set_non_interactive(true);
        if (answer) perms.set_ask_callback([&](const proteus::PermissionRequest&) { return proteus::ApprovalResult{*answer, ""}; });
        for (const auto& rule : rules) perms.add_rule(rule);
        proteus::AgentLoop agent(config, &http, nullptr, &store, &perms, &tasks, nullptr, &hooks);
        CHECK_CASE(agent.init_session().ok() && agent.run_verify_pipeline({}, "", 1, 1).ran, "the script isn't there");
        return agent.session_id();
    };
    const auto describe = [](const proteus::Result<proteus::ReplayReport>& report) -> std::string {
        if (!report.ok() || report.value->steps.size() != 1) return "no report";
        const auto& step = report.value->steps[0];
        return step.recorded_decision + " -> " + step.replayed_decision + (step.decision_changed ? ", changed" : "");
    };
    const auto replay = [&](const std::string& session, const Rules& rules) {
        proteus::PermissionEngine perms(&store);
        perms.load_defaults(home.ws);
        (void)perms.load_from_store();
        for (const auto& rule : rules) perms.add_rule(rule);
        return describe(proteus::replay_session_policies(store, session, home.ws, &perms, &hooks, config.disabled_tools));
    };

    const proteus::PermissionRule allow{PermissionEffect::Allow, "verify_script", "**", "test"};
    const proteus::PermissionRule deny{PermissionEffect::Deny, "verify_script", "**/check.js", "test"};
    struct Case {
        Rules then, now;
        std::string expected;
    };
    const std::vector<Case> cases = {
        {{allow}, {allow}, "allow -> allow"},
        {{allow}, {}, "allow -> ask, changed"},
        {{deny}, {deny}, "deny -> deny"},
        {{deny}, {}, "deny -> ask, changed"},
        {{}, {}, "deny -> ask"},  // nobody to ask
        {{}, {allow}, "deny -> allow, changed"},
    };
    for (const Case& c : cases) {
        const std::string got = replay(record(c.then), c.now);
        CHECK_CASE(got == c.expected, got + " instead of " + c.expected);
    }

    // "Always" covers the script until somebody changes it.
    EXPECT_EQ(replay(record({}, proteus::UserApproval::AllowAlways), {}), std::string("allow_always -> allow"));
    const std::string later = record({});
    EXPECT_EQ(replay(later, {}), std::string("allow -> allow"));
    write_file_str(script, "export default () => false;\n");
    EXPECT_EQ(replay(later, {}), std::string("allow -> ask, changed"));

    // Nobody is asked about a script that is built into the program.
    proteus::PermissionEngine perms;
    perms.load_defaults(home.ws);
    const proteus::CassetteEntry built_in{"1", "", "verify_pipeline", R"({"script":"/zip/verify.js","attempt":1,"max_attempts":3})", "allow", false, ""};
    EXPECT_EQ(describe(proteus::replay_entries_policies({built_in}, "test", home.ws, &perms, nullptr)), std::string("allow -> allow"));

    // A script that can't be read is refused without a decision, so that none can change.
    config.verify_script_path = "missing.js";
    EXPECT_EQ(replay(record({allow}), {allow}), std::string("deny -> deny"));
}

// A mistyped ID must not look like a session in which nothing has changed.
TEST(replay_of_an_unknown_session_is_an_error) {
    const Home home("http://127.0.0.1:9");
    const Ran ran = run(home, {"--replay", "ses_typo", "--fail-on-drift"});
    CHECK_CASE(ran.code == 1 && ran.out.empty() && has(ran.err, "ses_typo"), std::to_string(ran.code) + " " + ran.out + ran.err);
}

TEST(the_model_learns_that_the_user_said_no) {
    proteus::PermissionEngine perms;
    perms.load_defaults("/work");
    std::string comment;
    perms.set_ask_callback([&](const proteus::PermissionRequest&) {
        return proteus::ApprovalResult{proteus::UserApproval::Deny, comment};
    });
    const proteus::PermissionRequest push{"shell", "git push", "Run shell command", ""};
    EXPECT_EQ(perms.check(push).reason, std::string("Denied by user"));
    comment = "ask me again tomorrow";
    EXPECT_EQ(perms.check(push).reason, std::string("Denied by user: ask me again tomorrow"));
}

TEST(the_comment_of_a_no_stays_as_it_was_typed) {
    using proteus::UserApproval;
    std::string long_comment;
    for (int i = 0; i < 300; ++i) long_comment += "ü";
    struct Case {
        std::string line;
        UserApproval choice;
        std::string comment;
    };
    const std::vector<Case> cases = {
        {"y\n", UserApproval::AllowOnce, ""},
        {" YES \r\n", UserApproval::AllowOnce, ""},
        {"s\n", UserApproval::AllowSession, ""},
        {"Always\n", UserApproval::AllowAlways, ""},
        {"n\n", UserApproval::Deny, ""},
        {"no\n", UserApproval::Deny, ""},
        {"\n", UserApproval::Deny, ""},
        {"nope\n", UserApproval::Deny, ""},
        {"n  Use the Makefile in src/UI.\n", UserApproval::Deny, "Use the Makefile in src/UI."},
        {"N GRÜN statt grün\r\n", UserApproval::Deny, "GRÜN statt grün"},
        {"no use make -j8\n", UserApproval::Deny, "use make -j8"},
        {"No, use make.\n", UserApproval::Deny, "use make."},
        {"n: -j8 is too much\n", UserApproval::Deny, "-j8 is too much"},
        {"n " + long_comment + "\n", UserApproval::Deny, long_comment},
        {"n without the end of the line", UserApproval::Deny, "without the end of the line"},
        {"", UserApproval::Deny, "EOF on approval prompt"},
    };
    const std::string path = make_temp_dir("proteus_answer") + "/typed";
    for (const Case& c : cases) {
        write_file_str(path, c.line);
        const int in = open(path.c_str(), O_RDONLY);
        proteus::TerminalQuestion terminal(nullptr, in);
        const proteus::ApprovalResult answer = proteus::PermissionEngine::read_cli_answer(terminal);
        close(in);
        CHECK_CASE(answer.choice == c.choice && answer.feedback == c.comment, c.line + " -> " + answer.feedback);
    }
}

TEST(jsonl_has_a_last_line_after_a_signal) {
    if (skip_on_windows("has no signals between programs")) return;
    std::atomic<bool> asked{false}, answer{false};
    ScriptedServer server([&](const std::string&, const std::string&) {
        asked = true;
        while (!answer) usleep(5000);
        return chat_text("Fine.");
    });
    const Home home(server.url());
    const Lines lines(run(home, as_jsonl({"--print", "Review this."}), -1, [&](proteus::StartedProgram& program) {
        while (!asked) usleep(5000);
        program.ask_to_stop();
    }));
    answer = true;
    const std::string last = lines.last();
    CHECK_CASE(lines.ran.code == 143 && field(last, "type") == "result" && field(last, "is_error") == "true" &&
                   field(last, "exit_code") == "143" && has(field(last, "error"), "SIGTERM") &&
                   field(last, "session_id") == field(lines.first(), "session_id"),
               std::to_string(lines.ran.code) + " " + lines.ran.out);
}

TEST(watch_as_jsonl_has_a_result_for_each_turn) {
    ScriptedServer server({chat_text("Fine."), "HTTP/1.1 401 Unauthorized\r\nContent-Length: 7\r\nConnection: close\r\n\r\nbad key"});
    const Home home(server.url());
    const Lines lines = run_watch(home, {"--yolo", "--every", "250ms", "--cooldown", "250ms", "--max-turns-auto", "2", "--prompt", "Look."});
    const auto results = lines.of_type("result"), done = lines.of_type("watch_turn_done");
    CHECK_CASE(field(lines.first(), "type") == "session", lines.first());
    CHECK_CASE(results.size() == 2 && done.size() == 2 && lines.of_type("watch_trigger").size() == 2, lines.ran.out);
    if (results.size() == 2 && done.size() == 2) {
        CHECK_CASE(field(results[0], "text") == "Fine." && field(results[0], "is_error") == "false" && field(done[0], "status") == "ok", results[0]);
        CHECK_CASE(has(field(results[1], "error"), "401") && field(results[1], "is_error") == "true" && field(done[1], "status") == "error", results[1]);
    }
    CHECK_CASE(field(lines.last(), "type") == "watch_done" && field(lines.last(), "errors") == "1", lines.last());
    CHECK_CASE(has(lines.ran.err, "401"), lines.ran.err);

    const Lines wrong = run_watch(home, {"--prompt", "Look."});
    CHECK_CASE(wrong.ran.code == 2 && wrong.all.size() == 1 && field(wrong.last(), "type") == "result" && has(field(wrong.last(), "error"), "--every"),
               wrong.ran.out);
}

TEST(watch_ends_after_a_signal_although_nobody_reads) {
    if (skip_on_windows("has no signal that asks a program to end")) return;
    ScriptedServer server([](const std::string&, const std::string&) { return chat_text(std::string(300000, 'x')); });
    Home home(server.url());
    home.model.insert(home.model.begin(), "watch");
    const Args args = {"--yolo", "--every", "250ms", "--prompt", "Look."};
    for (const bool node : {false, true}) {  // Node doesn't let a program wait for room in the pipe
        for (const bool json : {false, true}) {
            int fds[2]{-1, -1};
            EXPECT_TRUE(proteus::open_pipe(fds) && (!node || fcntl(fds[1], F_SETFL, O_NONBLOCK) == 0));
            const auto stop = [&](proteus::StartedProgram& program) {
                // Until the pipe is full
                for (int i = 0, bytes = 0, before = -1; i < 300 && (bytes < 4096 || bytes != before); ++i) {
                    before = bytes;
                    usleep(200000);
                    (void)ioctl(fds[0], FIONREAD, &bytes);
                }
                (void)kill(program.pid(), SIGTERM);
            };
            const Ran ran = run(home, json ? as_jsonl(args) : args, -1, stop, fds[1]);
            close(fds[0]);
            CHECK_CASE(ran.code == 0 && ran.ms < 100000, std::string(node ? "Node, " : "") + (json ? "jsonl: " : "text: ") + std::to_string(ran.code) + " after " +
                                                             std::to_string(ran.ms) + " ms " + ran.err);
        }
    }
}

TEST(watch_as_jsonl_names_a_file_whose_name_is_no_text) {
    if (skip_on_windows("has only file names that are text") || skip_on_macos("needs file names that aren't UTF-8")) return;
    ScriptedServer server(says_fine);
    const Home home(server.url());
    const Args args = {"--yolo", "--file", ".", "--glob", "*.txt", "--max-turns-auto", "1", "--prompt", "Look."};
    const Lines lines = run_watch(home, args, [&](proteus::StartedProgram&) {
        // Nobody says when Proteus has started to watch, so the file changes until it has seen that.
        for (int i = 0; i < 600 && server.count() == 0; ++i) {
            write_file_str(home.ws + "/gr\xFCn.txt", std::to_string(i));
            usleep(50000);
        }
    });
    const auto triggers = lines.of_type("watch_trigger"), done = lines.of_type("watch_turn_done");
    CHECK_CASE(triggers.size() == 1 && has(field(triggers[0], "summary"), "gr�n.txt"), lines.ran.out + lines.ran.err);
    CHECK_CASE(done.size() == 1 && has(field(done[0], "summary"), "gr�n.txt"), lines.ran.out);
}

}  // namespace
