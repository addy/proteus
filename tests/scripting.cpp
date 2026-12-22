// Proteus in pipes and scripts: what --print reads from its input, and what it writes for other programs.
#include "mock_model.hpp"
#include "support.hpp"

#include "core/piped_input.hpp"
#include "core/process_util.hpp"
#include "core/program.hpp"
#include "llm/provider.hpp"
#include "overlay/overlay.hpp"

#include <algorithm>
#include <fcntl.h>
#include <functional>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

namespace {

bool has(std::string_view text, std::string_view part) { return text.find(part) != std::string_view::npos; }

// The finished program, with a home folder of its own and a project to work in. Its model is always the one at `url`: that
// is an argument of every start, so that no test can reach a real provider.
struct Home {
    std::string base = make_temp_dir("proteus_scripting");
    std::string ws = base + "/work";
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
// that is -1. "meanwhile" is called once it runs.
Ran run(const Home& home, const Args& args, int in = -1, const std::function<void()>& meanwhile = {}) {
    proteus::ProgramStart start;
    if (!proteus::process_is_windows_host()) start.argv = {"/bin/sh"};
    start.argv.push_back(program_to_test());
    start.argv.insert(start.argv.end(), home.model.begin(), home.model.end());
    start.argv.insert(start.argv.end(), args.begin(), args.end());
    start.env = home.environment();
    start.cwd = home.ws;
    start.own_group = start.ends_with_us = true;
    const std::string out = home.base + "/out.txt", err = home.base + "/err.txt";
    start.in = in;
    start.out = open(out.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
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
    if (meanwhile) meanwhile();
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
    Ran ran = run(home, args, fds[0], [&] {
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
    // Both are the same in most code pages of Europe and America.
    ScriptedServer server(says_fine);
    const Home home(server.url());
    Ran ran = run_with_text(home, {"--print", "Review this."}, "Gr\x81\xE1" "e\r\n");  // as console programs print it
    CHECK_CASE(has(prompt_in(server.body(0)), "\nGrüße\r\n") && has(ran.err, "code page "), prompt_in(server.body(0)) + ran.err);
    ran = run_with_file(home, {"--print", "Review this."}, "Gr\xFC\xDF" "e\r\n");  // as older programs save it
    CHECK_CASE(has(prompt_in(server.body(1)), "\nGrüße\r\n") && has(ran.err, "code page 125"), prompt_in(server.body(1)) + ran.err);
}

TEST(piped_bytes_that_are_no_text_are_reported) {
    ScriptedServer server(says_fine);
    const Home home(server.url());
    const Ran ran = run_with_text(home, {"--print", "Review this."}, std::string("a\0b\n", 4));
    CHECK_CASE(ran.code == 0 && has(ran.err, "Not all of the input is text. The model gets � in 1 place.") && has(prompt_in(server.body(0)), "\na�b\n"), ran.err);
}

TEST(an_open_but_silent_input_holds_nothing_up) {
    ScriptedServer server(says_fine);
    const Home home(server.url());
    const Ran ran = run_with_pipe(home, {"--print", "Review this."}, [](int) {}, /*stays_open=*/true);
    CHECK_CASE(ran.code == 0 && ran.out == "Fine.\n" && prompt_in(server.body(0)) == "Review this.", ran.err);
    CHECK_CASE(ran.ms >= 3000 && has(ran.err, "within 3 seconds"), std::to_string(ran.ms) + " ms: " + ran.err);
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

}  // namespace
