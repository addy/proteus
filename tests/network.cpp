// Connections: HTTPS from many threads at once, busy providers, and addresses that don't answer.

#include "mock_model.hpp"
#include "support.hpp"
#include "tls_server.hpp"

#include "core/agent_loop.hpp"
#include "llm/provider.hpp"
#include "llm/retry.hpp"
#include "net/http_client.hpp"
#include "tui/tui_app.hpp"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <ctime>
#include <fcntl.h>
#include <map>
#include <memory>
#include <mutex>
#include <netdb.h>
#include <poll.h>
#include <set>
#include <string>
#include <sys/socket.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#endif

namespace {

// --- HTTPS ---

// All connections share the state of the crypto library, so it needs its locks.
TEST(https_from_many_threads) {
    TlsServer server([](TlsConnection& c) {
        (void)c.read_request();
        (void)c.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi");
    });
    proteus::HttpClient http;
    http.set_ca_bundle_pem(kTestCertificate);

    constexpr int kThreads = 8;
    constexpr int kRequests = 25;  // of each thread
    std::atomic<int> answered{0};
    std::mutex mu;
    std::set<std::string> errors;
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&] {
            for (int i = 0; i < kRequests; ++i) {
                proteus::HttpRequest request;
                request.url = server.url();
                request.headers = {{"Connection", "close"}};  // so that every request makes a new connection
                const auto answer = http.request(request);
                if (answer.ok() && answer.value->body == "hi") {
                    ++answered;
                    continue;
                }
                std::lock_guard<std::mutex> lk(mu);
                errors.insert(answer.ok() ? "another answer: " + answer.value->body : answer.error->message);
            }
        });
    }
    for (std::thread& t : threads) t.join();
    std::string what = std::to_string(answered.load()) + " of " + std::to_string(kThreads * kRequests) + " answered";
    for (const std::string& error : errors) what += "; " + error;
    CHECK_CASE(answered.load() == kThreads * kRequests, what);
}

// The same, but thousands of times in a moment: each TLS 1.3 connection keeps its keys in slots that all
// threads share. The test above may miss a race there, this one doesn't.
TEST(keys_from_many_threads) {
    EXPECT_EQ(psa_crypto_init(), PSA_SUCCESS);
    std::atomic<int> failed{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 8; ++t) {
        threads.emplace_back([&failed, t] {
            for (int i = 0; i < 2000; ++i) {
                psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
                psa_set_key_type(&attributes, PSA_KEY_TYPE_DERIVE);
                psa_set_key_algorithm(&attributes, PSA_ALG_HKDF(PSA_ALG_SHA_256));
                psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE | PSA_KEY_USAGE_EXPORT);
                const std::string secret = "key " + std::to_string(i) + " of thread " + std::to_string(t);
                char stored[64] = {};
                size_t size = 0;
                psa_key_id_t key = 0;
                const bool ok =
                    psa_import_key(&attributes, reinterpret_cast<const uint8_t*>(secret.data()), secret.size(), &key) ==
                        PSA_SUCCESS &&
                    psa_export_key(key, reinterpret_cast<uint8_t*>(stored), sizeof(stored), &size) == PSA_SUCCESS &&
                    std::string(stored, size) == secret && psa_destroy_key(key) == PSA_SUCCESS;
                if (!ok) ++failed;
            }
        });
    }
    for (std::thread& t : threads) t.join();
    CHECK_CASE(failed.load() == 0, std::to_string(failed.load()) + " of 16000 keys were lost or mixed up");
}

// --- Busy providers ---

using proteus::RequestFailure;
using FailureKind = proteus::RequestFailure::Kind;
using ApiKind = proteus::ProviderKind;

int64_t steady_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

// Short pauses, so that a test doesn't take minutes.
proteus::RetryLimits short_pauses() {
    proteus::RetryLimits limits;
    limits.first_pause_ms = 2;
    limits.longest_pause_ms = 10;
    return limits;
}

std::string http_answer(const std::string& status, const std::string& body, const std::string& headers = "") {
    return "HTTP/1.1 " + status + "\r\nContent-Type: application/json\r\n" + headers +
           "Content-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
}

const std::string kOverloaded = R"({"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}})";

// A complete reply with the text "ok".
std::string ok_reply(ApiKind kind) {
    switch (kind) {
        case ApiKind::Anthropic:
            return sse_http("data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n"
                            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n"
                            "data: {\"type\":\"message_stop\"}\n\n");
        case ApiKind::OpenAIResponses:
            return sse_http("data: {\"type\":\"response.output_text.delta\",\"delta\":\"ok\"}\n\n"
                            "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n");
        case ApiKind::Gemini:
            return sse_http("data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"ok\"}]},\"finishReason\":\"STOP\"}]}\n\n");
        case ApiKind::OpenAIChat: break;
    }
    return chat_text("ok");
}

struct Asked {
    proteus::Status status;
    std::string text;                         // of the reply
    std::vector<std::string> errors;          // error events
    std::vector<proteus::RetryPause> pauses;  // everything that was reported about pauses
    size_t requests = 0;
};

// Sends one prompt to a server that gives these answers.
Asked ask(ApiKind kind, std::vector<std::string> answers, const proteus::RetryLimits& limits = short_pauses()) {
    ScriptedServer server(std::move(answers));
    proteus::CompletionRequest request;
    request.provider = kind;
    request.base_url = server.url();
    request.api_key = "x";
    request.model = "mock";
    request.retry = limits;
    proteus::Message prompt;
    prompt.text = "hi";
    request.messages.push_back(prompt);
    Asked asked;
    request.on_pause = [&asked](const proteus::RetryPause& pause) { asked.pauses.push_back(pause); };
    asked.status = proteus::stream_completion(proteus::HttpClient(), request, [&asked](const proteus::StreamEvent& ev) {
        if (ev.kind == proteus::StreamEventKind::TextDelta) asked.text += ev.text;
        if (ev.kind == proteus::StreamEventKind::Error) asked.errors.push_back(ev.text);
        return true;
    });
    asked.requests = server.count();
    return asked;
}

struct ProgramRun {
    int code = -1;
    std::string out, err;
};

// Runs the finished program in an empty home folder. It sees only PATH and `env` from the environment.
ProgramRun run_program(const std::string& env, const std::string& args) {
    const std::string exe = program_to_test();
    const std::string home = make_temp_dir("proteus_net_home");
    proteus::ensure_dir_recursive(home + "/work/.git");
    const std::string cmd = "env -i PATH=\"$PATH\" HOME='" + home + "' " + env + " sh '" + exe + "' -C '" + home + "/work' --no-mcp " +
                            args + " >'" + home + "/out.txt' 2>'" + home + "/err.txt' </dev/null";
    ProgramRun run;
    const int st = std::system(cmd.c_str());
    if (WIFEXITED(st)) run.code = WEXITSTATUS(st);
    run.out = proteus::OverlayFS::read_raw_file(home + "/out.txt").value.value_or("");
    run.err = proteus::OverlayFS::read_raw_file(home + "/err.txt").value.value_or("");
    return run;
}

TEST(busy_providers_are_asked_again) {
    const struct {
        ApiKind kind;
        std::string answer, reason;
    } cases[] = {
        {ApiKind::Anthropic, http_answer("529 Overloaded", kOverloaded), "The provider is busy (HTTP 529: Overloaded)."},
        {ApiKind::Anthropic, http_answer("429 Too Many Requests", R"({"type":"error","error":{"type":"rate_limit_error","message":"Too fast"}})"),
         "The provider's rate limit is reached (HTTP 429: Too fast)."},
        {ApiKind::OpenAIChat, http_answer("429 Too Many Requests", R"({"error":{"message":"Too fast","type":"tokens","code":"rate_limit_exceeded"}})"),
         "The provider's rate limit is reached (HTTP 429: Too fast)."},
        {ApiKind::OpenAIResponses, http_answer("503 Service Unavailable", R"({"error":{"message":"Try later","type":"service_unavailable_error","code":"server_is_overloaded"}})"),
         "The provider is busy (HTTP 503: Try later)."},
        {ApiKind::Gemini, http_answer("429 Too Many Requests",
                                      R"({"error":{"code":429,"message":"You exceeded your current quota","status":"RESOURCE_EXHAUSTED","details":[)"
                                      R"({"violations":[{"quotaId":"GenerateRequestsPerMinutePerProjectPerModel"}]},{"retryDelay":"0.002s"}]}})"),
         "The provider's rate limit is reached (HTTP 429: You exceeded your current quota)."},
        {ApiKind::OpenAIChat, http_answer("503 Service Unavailable", "<html>busy</html>"), "The provider is busy (HTTP 503)."},
        // The same inside a reply, before it has said anything
        {ApiKind::Anthropic, sse_http("data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":7}}}\n\nevent: error\ndata: " + kOverloaded + "\n\n"),
         "The provider is busy (Overloaded)."},
        {ApiKind::OpenAIChat, sse_http("data: {\"error\":{\"code\":529,\"message\":\"Provider returned error\"}}\n\n"),
         "The provider is busy (Provider returned error)."},
        {ApiKind::OpenAIChat, sse_http("data: {\"error\":{\"code\":\"429\",\"message\":\"Slower\"}}\n\n"),
         "The provider's rate limit is reached (Slower)."},
        {ApiKind::OpenAIResponses, sse_http("data: {\"type\":\"error\",\"code\":\"server_is_overloaded\",\"message\":\"Try later\"}\n\n"),
         "The provider is busy (Try later)."},
        {ApiKind::OpenAIResponses, sse_http("data: {\"type\":\"response.failed\",\"response\":{\"error\":{\"code\":\"rate_limit_exceeded\",\"message\":\"Too fast\"}}}\n\n"),
         "The provider's rate limit is reached (Too fast)."},
        {ApiKind::Gemini, sse_http("data: {\"error\":{\"code\":503,\"message\":\"The model is overloaded\",\"status\":\"UNAVAILABLE\"}}\n\n"),
         "The provider is busy (The model is overloaded)."},
    };
    for (const auto& c : cases) {
        std::vector<std::string> answers(6, c.answer);
        answers.push_back(ok_reply(c.kind));
        const Asked asked = ask(c.kind, answers);
        CHECK_CASE(asked.status.ok() && asked.text == "ok" && asked.errors.empty() && asked.requests == 7,
                   c.reason + " " + std::to_string(asked.requests) + " requests, " +
                       (asked.status.ok() ? asked.text : asked.status.error->message));
        // Each pause is reported when it begins and when it is over.
        CHECK_CASE(asked.pauses.size() == 12 && asked.pauses[0].reason == c.reason && asked.pauses[0].ms > 0 &&
                       asked.pauses[1].reason.empty() && asked.pauses[1].ms == 0,
                   c.reason + " " + std::to_string(asked.pauses.size()) + " reports, " +
                       (asked.pauses.empty() ? "" : asked.pauses[0].reason));
    }

    // Other errors get three quick tries.
    for (const std::string& answer : {http_answer("500 Internal Server Error", R"({"error":{"message":"Oops"}})"),
                                      sse_http("data: {\"error\":{\"message\":\"Oops\",\"type\":\"server_error\"}}\n\n")}) {
        const Asked asked = ask(ApiKind::OpenAIChat, std::vector<std::string>(9, answer));
        CHECK_CASE(asked.requests == 4 && asked.pauses.size() == 6 && asked.pauses[0].reason.starts_with("The provider had an error ("),
                   "server errors: " + std::to_string(asked.requests) + " requests");
    }

    // The provider stays busy until the time is up.
    proteus::RetryLimits limits = short_pauses();
    limits.busy_ms = 60;
    for (const std::string& answer : {http_answer("529 Overloaded", kOverloaded), sse_http("event: error\ndata: " + kOverloaded + "\n\n")}) {
        const Asked asked = ask(ApiKind::Anthropic, std::vector<std::string>(200, answer), limits);
        CHECK_CASE(!asked.status.ok() && asked.requests > 1 && asked.requests < 200 &&
                       asked.status.error->message.starts_with("The provider is still busy after "),
                   "still busy: " + std::to_string(asked.requests) + " requests, " + (asked.status.ok() ? "ok" : asked.status.error->message));
    }
}

TEST(no_second_request_where_waiting_does_not_help) {
    auto stream_error = [](const std::string& error) { return sse_http("data: " + error + "\n\n"); };
    const struct {
        ApiKind kind;
        std::string answer, message;  // what the user reads
    } cases[] = {
        // No credit or quota left
        {ApiKind::OpenAIChat, http_answer("429 Too Many Requests", R"({"error":{"message":"No quota","type":"insufficient_quota","code":"insufficient_quota"}})"), "No quota"},
        {ApiKind::OpenAIChat, http_answer("429 Too Many Requests", R"({"error":{"message":"No credit","type":"insufficient_quota","code":"credit_balance_exhausted"}})"), "No credit"},
        {ApiKind::OpenAIResponses, http_answer("429 Too Many Requests", R"({"error":{"message":"Limit","code":"project_spend_limit_exceeded"}})"), "Limit"},
        {ApiKind::OpenAIResponses, stream_error(R"({"type":"error","code":"insufficient_quota","message":"No quota"})"), "No quota"},
        {ApiKind::Anthropic, http_answer("400 Bad Request", R"({"type":"error","error":{"type":"invalid_request_error","message":"Your credit balance is too low"}})"), "credit balance"},
        {ApiKind::Anthropic, http_answer("429 Too Many Requests", R"({"type":"error","error":{"type":"rate_limit_error","message":"Your credit balance is too low"}})"), "credit balance"},
        {ApiKind::Anthropic, http_answer("402 Payment Required", R"({"type":"error","error":{"type":"billing_error","message":"Pay"}})"), "Pay"},
        {ApiKind::Anthropic, http_answer("429 Too Many Requests", R"({"type":"error","error":{"type":"rate_limit_error","message":"Regain access on 2026-09-01",)"
                                                                 R"("details":{"error_code":"enforced_spend_limit_reached"}}})"), "Regain access on 2026-09-01"},
        {ApiKind::Gemini, http_answer("429 Too Many Requests", R"({"error":{"code":429,"message":"Daily quota","status":"RESOURCE_EXHAUSTED","details":[)"
                                                               R"({"violations":[{"quotaId":"GenerateRequestsPerDayPerProjectPerModel"}]},{"retryDelay":"9s"}]}})"), "Daily quota"},
        // One request that is larger than the limit
        {ApiKind::OpenAIChat, http_answer("429 Too Many Requests", R"({"error":{"message":"Request too large for this model","type":"tokens","code":"rate_limit_exceeded"}})"), "too large"},
        // The provider says so
        {ApiKind::Anthropic, http_answer("529 Overloaded", kOverloaded, "x-should-retry: false\r\n"), "Overloaded"},
        // Errors of the request itself
        {ApiKind::OpenAIChat, http_answer("400 Bad Request", R"({"error":{"message":"Bad field","type":"invalid_request_error"}})"), "Bad field"},
        {ApiKind::OpenAIChat, stream_error(R"({"error":{"message":"Bad field","type":"invalid_request_error"}})"), "Bad field"},
        // A part of the reply was shown already
        {ApiKind::Anthropic, sse_http("data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"half\"}}\n\ndata: " + kOverloaded + "\n\n"), "Overloaded"},
    };
    for (const auto& c : cases) {
        const Asked asked = ask(c.kind, {c.answer, ok_reply(c.kind)});
        const std::string told = !asked.status.ok() ? asked.status.error->message : asked.errors.empty() ? "" : asked.errors[0];
        CHECK_CASE(asked.requests == 1 && asked.pauses.empty() && told.find(c.message) != std::string::npos,
                   c.message + ": " + std::to_string(asked.requests) + " requests, " + told);
    }

    // A wait that is longer than Proteus waits: it stops at once and says when the provider answers again.
    for (const std::string header : {"retry-after: 8000\r\n", "x-should-retry: false\r\nretry-after: 8000\r\n",
                                     "Date: Wed, 21 Oct 2026 07:28:00 GMT\r\nretry-after: Wed, 21 Oct 2026 09:41:20 GMT\r\n"}) {
        const Asked asked = ask(ApiKind::Anthropic, {http_answer("429 Too Many Requests", R"({"error":{"message":"Limit reached"}})", header),
                                                     ok_reply(ApiKind::Anthropic)});
        const std::string told = asked.status.ok() ? asked.text : asked.status.error->message;
        CHECK_CASE(asked.requests == 1 && asked.pauses.empty() && told.starts_with("The provider accepts no more requests until ") &&
                       told.find(", in 2 h 14 min (HTTP 429: Limit reached).") != std::string::npos,
                   header + told);
    }
}

TEST(pauses_grow_and_follow_the_provider) {
    const RequestFailure busy{FailureKind::Busy, 0, "x"};
    const RequestFailure error{FailureKind::Error, 0, "x"};
    auto asks_for = [](int64_t wait_ms) { return RequestFailure{FailureKind::RateLimit, wait_ms, "x"}; };

    // Without advice, pauses double up to a minute. The last try is when ten minutes are over.
    for (const double random : {0.0, 0.5, 1.0}) {
        proteus::RetryPlan plan(3, {});
        int64_t now = 5000, expected = 1000;
        int tries = 0;
        while (tries < 100) {
            const auto step = plan.next(busy, now, 0, random);
            if (!step.again) {
                CHECK_CASE(now == 5000 + 600000 && step.message == "The provider is still busy after 10 min (x).",
                           std::to_string(now) + " " + step.message);
                break;
            }
            const int64_t pause = expected / 2 + static_cast<int64_t>(static_cast<double>(expected / 2) * random);
            CHECK_CASE(step.pause_ms == std::min<int64_t>(pause, 605000 - now),
                       "pause " + std::to_string(tries) + ": " + std::to_string(step.pause_ms) + " ms");
            now += step.pause_ms;
            expected = std::min<int64_t>(expected * 2, 60000);
            ++tries;
        }
        CHECK_CASE(tries > 10 && tries < 30, std::to_string(tries) + " tries");
    }

    // With advice, a pause is never shorter than that.
    for (const double random : {0.0, 1.0}) {
        proteus::RetryPlan plan(3, {});
        const auto step = plan.next(asks_for(120000), 0, 0, random);
        CHECK_CASE(step.again && step.pause_ms >= 120000 && step.pause_ms <= 125000, "retry-after: 120 gives " + std::to_string(step.pause_ms));
        // Five minutes later, there isn't enough time left for another eight.
        const auto later = plan.next(asks_for(480000), 300000, 0, random);
        CHECK_CASE(!later.again && later.message.find(", in 8 min (x).") != std::string::npos, "too late: " + later.message);
        CHECK_CASE(plan.next(asks_for(300000), 300000, 0, random).pause_ms == 300000, "exactly the time that is left");
    }

    // Errors and lost connections: a few quick tries, whether the provider was busy in between or not.
    {
        proteus::RetryPlan plan(2, {});
        CHECK_CASE(plan.next(error, 0, 0, 1).pause_ms == 1000 && plan.next(busy, 1000, 0, 1).again &&
                       plan.next(error, 2000, 0, 1).pause_ms == 2000 && !plan.next(error, 4000, 0, 1).again &&
                       plan.next(busy, 5000, 0, 1).again,
                   "two tries after an error");
        CHECK_CASE(!proteus::RetryPlan(0, {}).next(busy, 0, 0, 1).again, "max_retries = 0");
        CHECK_CASE(!proteus::RetryPlan(3, {}).next({FailureKind::Lasting, 0, "x"}, 0, 0, 1).again, "lasting errors");
    }

    // The ways to name a wait
    const std::string google = R"({"error":{"status":"RESOURCE_EXHAUSTED","details":[{"retryDelay":"12.5s"}]}})";
    const std::string later = "Wed, 21 Oct 2026 07:28:30 GMT";
    const struct {
        std::map<std::string, std::string> headers;
        std::string body;
        int64_t wait_ms;
    } waits[] = {
        {{{"retry-after", "7"}}, "", 7000},
        {{{"retry-after", " 1.5 "}}, "", 1500},
        {{{"retry-after-ms", "250"}, {"retry-after", "9"}}, "", 250},
        {{{"retry-after", later}, {"date", "Wed, 21 Oct 2026 07:28:00 GMT"}}, "", 30000},
        {{{"retry-after", later}}, "", 20000},
        {{{"retry-after", "Wed, 21 Oct 2026 07:00:00 GMT"}}, "", 0},
        {{{"retry-after", "Wed, 21 Foo 2026 07:28:30 GMT"}}, "", 0},
        {{{"retry-after", "soon"}}, "", 0},
        {{{"retry-after", "-5"}}, "", 0},
        {{{"retry-after", "nan"}}, "", 0},
        {{}, google, 12500},
        {{}, "", 0},
    };
    for (const auto& w : waits) {
        const auto failure = proteus::read_http_failure(429, w.headers, w.body, 1792567690);  // 07:28:10 on that day
        const std::string name = w.headers.empty() ? w.body : w.headers.rbegin()->second;
        CHECK_CASE(failure.kind == FailureKind::RateLimit && failure.wait_ms == w.wait_ms, name + ": " + std::to_string(failure.wait_ms));
    }

    // The time when the provider answers again is local time.
    setenv("TZ", "XYZ5", 1);  // five hours behind UTC
    tzset();
    for (const auto& [seconds, text] : {std::pair<int64_t, std::string>{8000, "until 04:42, in 2 h 14 min (x)."},
                                        {100000, "until 06:15 on Oct 22, in 27 h 47 min (x)."}}) {
        const auto step = proteus::RetryPlan(3, {}).next(asks_for(seconds * 1000), 0, 1792567690, 0);
        CHECK_CASE(!step.again && step.message == "The provider accepts no more requests " + text, step.message);
    }
    unsetenv("TZ");
    tzset();

    CHECK_CASE(proteus::duration_text(1) == "1 s" && proteus::duration_text(59000) == "59 s" && proteus::duration_text(60000) == "1 min" &&
                   proteus::duration_text(125000) == "2 min 5 s" && proteus::duration_text(7200000) == "2 h" &&
                   proteus::duration_text(8000000) == "2 h 14 min" && proteus::duration_text(3 * 86400000LL) == "3 days",
               "durations");
    // The provider's words go to the terminal, so they stay on one line and can't control it.
    const std::string words = "{\"error\":{\"message\":\"a\\n b\\" "u001b[2J" + std::string(500, 'x') + "\"}}";
    const std::string shown = proteus::read_http_failure(529, {}, words, 0).detail;
    CHECK_CASE(shown.starts_with("HTTP 529: a b") && shown.find('\x1b') == std::string::npos && shown.size() < 240, shown);
}

TEST(a_wait_can_be_cancelled) {
    const std::string busy = http_answer("529 Overloaded", kOverloaded, "retry-after: 300\r\n");
    // A prompt
    {
        ScriptedServer server({busy, chat_text("too late")});
        AgentRig rig("proteus_wait_cancel", server.url());
        auto agent = rig.agent();
        std::atomic<bool> cancel{false};
        std::vector<int64_t> pauses;
        agent->set_pause_callback([&](const proteus::RetryPause& pause) {
            pauses.push_back(pause.ms);
            cancel.store(true);
        });
        proteus::AgentCallbacks cbs;
        cbs.should_cancel = [&cancel]() { return cancel.load(); };
        const int64_t start = steady_ms();
        const auto res = agent->run_turn("go", cbs);
        CHECK_CASE(!res.ok() && res.error->message == "Cancelled by user" && server.count() == 1 && steady_ms() - start < 60000,
                   "a cancelled prompt");
        CHECK_CASE(pauses.size() == 2 && pauses[0] >= 300000 && pauses[1] == 0, "the end of a cancelled pause is reported");
    }
    // A compaction: the conversation stays as it was.
    {
        ScriptedServer server({busy, chat_text("too late")});
        AgentRig rig("proteus_wait_compact", server.url());
        const std::string sid = rig.agent()->session_id();
        for (int i = 0; i < 8; ++i) (void)rig.store.append_message(sid, i % 2 ? "assistant" : "user", R"({"text":"words"})");
        auto agent = rig.agent(sid);
        std::atomic<bool> cancel{false};
        agent->set_pause_callback([&cancel](const proteus::RetryPause&) { cancel.store(true); });
        const auto res = agent->compact("", [&cancel]() { return cancel.load(); });
        CHECK_CASE(!res.ok() && res.error->message == "Cancelled by user" && server.count() == 1, "a cancelled compaction");
        CHECK_CASE(agent->messages().size() == 8 && agent->messages()[0].text == "words",
                   "the conversation after it: " + std::to_string(agent->messages().size()) + " messages");
    }
}

TEST(waits_are_shown) {
    const std::string busy = http_answer("529 Overloaded", kOverloaded);
    const std::string busy_long = http_answer("529 Overloaded", kOverloaded, "retry-after: 90\r\n");
    using namespace proteus::tui;
    auto type = [](TuiApp& app, const std::string& text) {
        InputEvent ev;
        ev.kind = InputEvent::Kind::Paste;
        ev.text = text;
        (void)app.handle_event(ev);
        ev.kind = InputEvent::Kind::Key;
        ev.key = KeyCode::Enter;
        ev.text.clear();
        (void)app.handle_event(ev);
    };
    // Draws the screen until it shows the text.
    auto wait_for = [](TuiApp& app, CellBuffer& buf, const std::string& text) {
        for (int i = 0; i < 1000; ++i) {
            app.notify_tool_end_for_test({"", "update_steps", "{}", ""}, {});  // changes nothing, but handles the waiting events
            app.render_frame(buf, 160, 36);
            if (buffer_contains(buf, text)) return true;
            usleep(20000);
        }
        return false;
    };

    // The terminal interface counts down, for a prompt and for /compact, and Esc ends the wait.
    for (const std::string input : {"go", "/compact"}) {
        ScriptedServer server({busy_long, chat_text("too late")});
        AgentRig rig("proteus_wait_tui", server.url());
        const std::string sid = rig.agent()->session_id();
        for (int i = 0; i < 8; ++i) (void)rig.store.append_message(sid, i % 2 ? "assistant" : "user", R"({"text":"words"})");
        auto agent = rig.agent(sid);
        TuiContext ctx;
        ctx.agent = agent.get();
        ctx.overlay = &rig.overlay;
        ctx.permissions = &rig.perms;
        TuiApp app(ctx);
        CellBuffer buf(160, 36);
        type(app, input);
        CHECK_CASE(wait_for(app, buf, "(Esc cancels) · The provider is busy (HTTP 529: Overloaded)."), input + ": the reason");
        CHECK_CASE(buffer_contains(buf, "Trying again in 1 min"), input + ": the countdown");
        InputEvent esc;
        esc.kind = InputEvent::Kind::Key;
        esc.key = KeyCode::Escape;
        (void)app.handle_event(esc);
        CHECK_CASE(wait_for(app, buf, input == "go" ? "Turn cancelled." : "Compaction cancelled.") &&
                       !buffer_contains(buf, "Trying again") && server.count() == 1,
                   input + ": cancelled");
    }
    // After the pause, the screen is as it would be without it.
    {
        ScriptedServer server({chat_tools({{"c1", "glob", R"({"pattern":"*.none"})"}}), busy, chat_text("All done.")});
        AgentRig rig("proteus_wait_tui", server.url());
        rig.cfg.retry = short_pauses();
        auto agent = rig.agent();
        TuiContext ctx;
        ctx.agent = agent.get();
        ctx.overlay = &rig.overlay;
        ctx.permissions = &rig.perms;
        TuiApp app(ctx);
        CellBuffer buf(160, 36);
        type(app, "go");
        CHECK_CASE(wait_for(app, buf, "All done.") && !buffer_contains(buf, "Trying again"), "the reply after a pause");
        CHECK_CASE(app.items().size() == 3, std::to_string(app.items().size()) + " items: prompt, tool and reply");
    }
    // A subagent's wait is in its activity, and its parent hears of it.
    {
        ScriptedServer server({chat_tools({{"c1", "subagent", R"({"prompt":"look around"})"}}), busy, chat_text("found"), chat_text("ok")});
        AgentRig rig("proteus_wait_subagent", server.url());
        rig.cfg.retry = short_pauses();
        auto agent = rig.agent();
        std::vector<proteus::RetryPause> pauses;
        agent->set_pause_callback([&pauses](const proteus::RetryPause& pause) { pauses.push_back(pause); });
        CHECK_CASE(agent->run_turn("go", {}).ok() && server.count() == 4, "a subagent waits: " + std::to_string(server.count()) + " requests");
        CHECK_CASE(pauses.size() == 2 && pauses[0].of_subagent && pauses[0].reason.find("529") != std::string::npos,
                   "its parent hears of it: " + std::to_string(pauses.size()) + " reports");
        std::string activity;
        for (const auto& item : rig.tracker.list_snapshots()) {
            for (const auto& line : item.tail_lines) activity += line + "\n";
        }
        CHECK_CASE(activity.find("The provider is busy (HTTP 529: Overloaded). Trying again in 1 s.") != std::string::npos,
                   "its activity: " + activity);
    }
    // --print writes a line to stderr.
    if (!skip_on_windows("needs a POSIX shell to start the program")) {
        ScriptedServer server({busy, ok_reply(ApiKind::Anthropic)});
        const auto run = run_program("", "--print go --provider anthropic --api-key x --model mock --base-url " + server.url());
        CHECK_CASE(run.code == 0 && run.out.find("ok") != std::string::npos && server.count() == 2 &&
                       run.err.find("\nThe provider is busy (HTTP 529: Overloaded). Trying again in 1 s.\n") != std::string::npos,
                   "--print: " + std::to_string(run.code) + "\n" + run.out + "\n" + run.err);
    }
}

// --- Addresses that don't answer ---

using proteus::HttpRequest;

// Replaces the name lookup for as long as it exists.
struct FakeLookup {
    explicit FakeLookup(proteus::HostLookup lookup) { proteus::set_host_lookup_for_tests(std::move(lookup)); }
    ~FakeLookup() { proteus::set_host_lookup_for_tests(nullptr); }
};

// Makes sure that nobody answers at an address of this computer. While the queue of a listening socket is full,
// Linux and macOS ignore new connections to it. Windows takes two seconds to refuse one where nobody listens. On
// macOS, 127.0.0.1 is the only address of its kind, and nobody answers at the others anyway.
class SilentAddress {
public:
    explicit SilentAddress(const std::string& address, int port = 0) {  // 0 for any free port
        if (IsWindows()) return;
        struct addrinfo hints {};
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_flags = AI_NUMERICHOST;
        struct addrinfo* a = nullptr;
        if (getaddrinfo(address.c_str(), std::to_string(port).c_str(), &hints, &a) != 0) return;
        const int listener = socket(a->ai_family, SOCK_STREAM, 0);
        sockets_.push_back(listener);
        if (bind(listener, a->ai_addr, a->ai_addrlen) == 0 && listen(listener, 1) == 0 &&
            getsockname(listener, a->ai_addr, &a->ai_addrlen) == 0) {
            port_ = ntohs(reinterpret_cast<const struct sockaddr_in*>(a->ai_addr)->sin_port);  // the same place for IPv6
            for (int i = 0; i < 8; ++i) {
                const int fd = socket(a->ai_family, SOCK_STREAM, 0);
                sockets_.push_back(fd);
                (void)fcntl(fd, F_SETFL, O_NONBLOCK);
                (void)connect(fd, a->ai_addr, a->ai_addrlen);
                // Until the first one is complete, macOS would drop it for the next.
                struct pollfd waiting {listener, POLLIN, 0};
                if (i == 0) (void)poll(&waiting, 1, 10000);
            }
        }
        freeaddrinfo(a);
    }
    ~SilentAddress() {
        for (const int fd : sockets_) close(fd);
    }
    SilentAddress(const SilentAddress&) = delete;
    SilentAddress& operator=(const SilentAddress&) = delete;

    int port() const { return port_; }

private:
    std::vector<int> sockets_;
    int port_ = 0;
};

struct Answer {
    std::string text;  // the body, or what went wrong
    int64_t took_ms = 0;
};

Answer send_request(const HttpRequest& request) {
    proteus::HttpClient http;
    http.set_ca_bundle_pem(kTestCertificate);
    const int64_t start = steady_ms();
    const auto res = http.request(request);
    return {res.ok() ? res.value->body : res.error->message, steady_ms() - start};
}

TEST(the_next_address_gets_its_turn_soon) {
    ScriptedServer server(std::vector<std::string>(2, http_answer("200 OK", "hi")));
    const std::string port = server.url().substr(server.url().rfind(':') + 1);
    const SilentAddress v4("127.0.0.2", std::stoi(port)), v6("::1", std::stoi(port));
    std::vector<std::string> many(20, "::1");
    many.push_back("127.0.0.1");
    const struct {
        const char* name;
        std::vector<std::string> addresses;
    } cases[] = {
        {"the first address is silent", {"127.0.0.2", "127.0.0.1"}},
        {"all IPv6 addresses are silent", many},
    };
    for (const auto& c : cases) {
        const FakeLookup lookup([&c](const std::string&) { return c.addresses; });
        HttpRequest request;
        request.url = "http://model.test:" + port + "/";
        request.connect_timeout_ms = 4000;
        const Answer answer = send_request(request);
        CHECK_CASE(answer.text == "hi" && answer.took_ms < 3500,
                   std::string(c.name) + ": " + answer.text + " after " + std::to_string(answer.took_ms) + " ms");
    }
}

TEST(a_server_that_cannot_be_reached_is_given_up) {
    CHECK_CASE(HttpRequest().connect_timeout_ms == 10000, "ten seconds");
    const SilentAddress silent("127.0.0.1");
    const FakeLookup lookup([](const std::string&) { return std::vector<std::string>(8, "127.0.0.1"); });
    HttpRequest request;
    request.timeout_ms = 5000;
    request.connect_timeout_ms = 500;
    // All addresses together get that time.
    if (!skip_on_windows("no address of this computer stays silent there")) {
        const std::string server = "model.test:" + std::to_string(silent.port());
        request.url = "http://" + server + "/";
        const Answer answer = send_request(request);
        CHECK_CASE(answer.text == "TCP connect failed to " + server + " (no answer within 500 ms)" && answer.took_ms < 3500,
                   answer.text + " after " + std::to_string(answer.took_ms) + " ms");
    }
    int port = 0;
    const int listener = create_loopback_listener(port);  // takes connections, but never says a word
    request.url = "https://localhost:" + std::to_string(port) + "/";
    const Answer answer = send_request(request);
    CHECK_CASE(answer.text == "TLS handshake failed: no answer within 500 ms", answer.text);
    close(listener);
}

TEST(a_name_lookup_can_be_cancelled) {
    struct Shared {
        std::atomic<bool> started{false}, go_on{false}, finished{false};
    };
    const auto shared = std::make_shared<Shared>();  // the lookup may outlive this test
    const FakeLookup lookup([shared](const std::string&) {
        shared->started.store(true);
        for (int i = 0; i < 1000 && !shared->go_on.load(); ++i) usleep(10000);
        shared->finished.store(true);
        return std::vector<std::string>{"127.0.0.1"};
    });
    HttpRequest request;
    request.url = "http://model.test:1/";
    request.should_cancel = [shared] { return shared->started.load(); };
    Answer answer = send_request(request);
    CHECK_CASE(answer.text == "Cancelled by user" && !shared->finished.load(), "Esc during a lookup: " + answer.text);
    request.should_cancel = nullptr;
    request.connect_timeout_ms = 300;
    answer = send_request(request);
    CHECK_CASE(answer.text == "DNS lookup failed for model.test: no answer within 300 ms" && !shared->finished.load(),
               "a lookup without an answer: " + answer.text);
    shared->go_on.store(true);
}

TEST(sending_has_a_time_limit) {
    int port = 0;
    const int listener = create_loopback_listener(port);
    const std::string plain_url = "http://127.0.0.1:" + std::to_string(port) + "/";
    // Two servers that take the connection, but read nothing from it.
    {
        std::atomic<bool> done{false};
        TlsServer server([&done](TlsConnection&) {
            for (int i = 0; i < 1000 && !done.load(); ++i) usleep(10000);
        });
        for (const std::string& url : {server.url(), plain_url}) {
            for (const bool cancel : {false, true}) {
                HttpRequest request;
                request.method = "POST";
                request.url = url;
                request.body = std::string(32 << 20, 'x');  // more than fits into the buffers on the way
                request.timeout_ms = cancel ? 20000 : 300;
                if (cancel) request.should_cancel = [start = steady_ms()] { return steady_ms() - start > 300; };
                const Answer answer = send_request(request);
                CHECK_CASE(answer.text == (cancel ? "Cancelled by user" : "Socket write timed out") && answer.took_ms < 15000,
                           url + " " + answer.text + " after " + std::to_string(answer.took_ms) + " ms");
            }
        }
        done.store(true);
    }
    // A slow server gets everything, unchanged.
    {
        std::string body;
        for (int i = 0; body.size() < 3u << 20; ++i) body += std::to_string(i) + ",";
        std::string got;
        TlsServer server([&got](TlsConnection& c) {
            usleep(200000);
            got = c.read_request();
            (void)c.write(http_answer("200 OK", "got it"));
        });
        while (true) {  // connections of the first part that nobody has accepted
            struct pollfd pfd {listener, POLLIN, 0};
            if (poll(&pfd, 1, 0) <= 0) break;
            close(accept_client(listener));
        }
        std::thread plain([&got, listener] {
            const int c = accept_client(listener);
            usleep(200000);
            got = recv_http_request(c);
            const std::string answer = http_answer("200 OK", "got it");
            (void)send(c, answer.data(), answer.size(), 0);
            close(c);
        });
        for (const std::string& url : {server.url(), plain_url}) {
            HttpRequest request;
            request.method = "POST";
            request.url = url;
            request.body = body;
            const Answer answer = send_request(request);
            CHECK_CASE(answer.text == "got it" && got.ends_with("\r\n\r\n" + body),
                       url + " " + answer.text + ", " + std::to_string(got.size()) + " bytes");
        }
        plain.join();
    }
    close(listener);
}

}  // namespace
