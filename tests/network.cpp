// Connections: HTTPS from many threads at once, busy providers, addresses that don't answer, and proxies.

#include "mock_model.hpp"
#include "support.hpp"
#include "tls_server.hpp"

#include "core/agent_loop.hpp"
#include "core/process_util.hpp"
#include "core/version.hpp"
#include "llm/provider.hpp"
#include "llm/provider_auth.hpp"
#include "llm/retry.hpp"
#include "mcp/mcp_client.hpp"
#include "mcp/mcp_server.hpp"
#include "mcp/oauth.hpp"
#include "net/http_client.hpp"
#include "net/proxy.hpp"
#include "overlay/overlay.hpp"
#include "pack/pack.hpp"
#include "tui/tui_app.hpp"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <netdb.h>
#include <netinet/in.h>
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

// Sends one prompt. `in_pause` runs when a pause before another try begins.
Asked ask_at(ApiKind kind, const std::string& base_url, const proteus::RetryLimits& limits = short_pauses(),
             const std::function<void()>& in_pause = {}) {
    proteus::CompletionRequest request;
    request.provider = kind;
    request.base_url = base_url;
    request.api_key = "x";
    request.model = "mock";
    request.retry = limits;
    proteus::Message prompt;
    prompt.text = "hi";
    request.messages.push_back(prompt);
    Asked asked;
    request.on_pause = [&](const proteus::RetryPause& pause) {
        asked.pauses.push_back(pause);
        if (pause.ms > 0 && in_pause) in_pause();
    };
    proteus::HttpClient http;
    http.set_ca_bundle_pem(read_file_str("/zip/certs/cacert.pem"));
    asked.status = proteus::stream_completion(http, request, [&asked](const proteus::StreamEvent& ev) {
        if (ev.kind == proteus::StreamEventKind::TextDelta) asked.text += ev.text;
        if (ev.kind == proteus::StreamEventKind::Error) asked.errors.push_back(ev.text);
        return true;
    });
    return asked;
}

// The same for a server that gives these answers.
Asked ask(ApiKind kind, std::vector<std::string> answers, const proteus::RetryLimits& limits = short_pauses()) {
    ScriptedServer server(std::move(answers));
    Asked asked = ask_at(kind, server.url(), limits);
    asked.requests = server.count();
    return asked;
}

struct ProgramRun {
    int code = -1;
    std::string out, err;
    std::string home;  // its home folder, also with the files that hold `out` and `err`
};

// Runs the finished program in an empty home folder. It sees only PATH and `env` from the environment.
ProgramRun run_program(const std::string& env, const std::string& args) {
    const std::string exe = program_to_test();
    const std::string home = make_temp_dir("proteus_net_home");
    proteus::ensure_dir_recursive(home + "/work/.git");
    const std::string cmd = "env -i PATH=\"$PATH\" HOME='" + home + "' " + env + " sh '" + exe + "' -C '" + home + "/work' --no-mcp " +
                            args + " >'" + home + "/out.txt' 2>'" + home + "/err.txt' </dev/null";
    ProgramRun run;
    run.home = home;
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
                                      http_answer("524 A Timeout Occurred", "<html>Cloudflare</html>"),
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
        {ApiKind::OpenAIChat, http_answer("501 Not Implemented", R"({"error":{"message":"No streaming here"}})"), "No streaming here"},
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

// Copilot's token is only valid for minutes, so it can run out during a wait.
TEST(every_try_has_a_valid_copilot_token) {
    ScriptedServer server({http_answer("529 Overloaded", kOverloaded), chat_text("ok")});
    AgentRig rig("proteus_wait_copilot", server.url());
    const auto new_token = [&rig](const std::string& name) {
        const int64_t until = std::time(nullptr) + 1200;
        const std::string token = R"({"access_token":"tid=)" + name + R"(;proxy-ep=x","expires_at":)" + std::to_string(until) + "}";
        EXPECT_TRUE(rig.store.save_oauth_token(proteus::kCopilotOAuthStoreKey, token, until).ok());
        proteus::clear_provider_auth_caches();  // it holds the token that has run out
    };
    new_token("first");

    proteus::CompletionRequest request;
    request.provider = ApiKind::OpenAIChat;
    request.auth_kind = proteus::ProviderAuthKind::GitHubCopilot;
    request.store = &rig.store;
    request.base_url = server.url();
    request.model = "mock";
    request.retry = short_pauses();
    request.on_pause = [&](const proteus::RetryPause& pause) {
        if (pause.ms > 0) new_token("second");
    };
    const auto status = proteus::stream_completion(proteus::HttpClient(), request, {});
    const auto has_token = [&server](size_t i, const std::string& name) {
        return server.head(i).find("Bearer tid=" + name + ";") != std::string::npos;
    };
    CHECK_CASE(status.ok() && server.count() == 2, status.ok() ? std::to_string(server.count()) + " requests" : status.error->message);
    CHECK_CASE(has_token(0, "first") && has_token(1, "second"), server.head(0) + "\n" + server.head(1));
    proteus::clear_provider_auth_caches();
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
    // An MCP server may ask the model outside of a call. Esc doesn't end that, so nobody is told to press it.
    {
        ScriptedServer server({busy, chat_text("sampled")});
        AgentRig rig("proteus_wait_sampling", server.url());
        rig.cfg.retry = short_pauses();
        auto agent = rig.agent();
        size_t reports = 0;
        agent->set_pause_callback([&reports](const proteus::RetryPause&) { ++reports; });
        proteus::McpSamplingRequest request;
        request.server_name = "s";
        request.user_prompt_preview = "hi";
        const auto res = agent->make_mcp_sampling_handler()(request);
        CHECK_CASE(res.ok() && res.value->text == "sampled" && server.count() == 2 && reports == 0,
                   "sampling: " + std::to_string(server.count()) + " requests, " + std::to_string(reports) + " reports");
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

using Variables = std::vector<std::pair<std::string, std::string>>;

// Sets variables for as long as it exists. The others that name proxies are unset for that time.
class ProxyVariables {
public:
    explicit ProxyVariables(const Variables& variables) {
        for (const char* name : {"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "all_proxy", "no_proxy"}) {
            if (const char* value = std::getenv(name)) before_.emplace_back(name, value);
            names_.push_back(name);
        }
        for (const std::string& name : names_) unsetenv(name.c_str());
        for (const auto& [name, value] : variables) setenv(name.c_str(), value.c_str(), 1);
    }
    ~ProxyVariables() {
        for (const std::string& name : names_) unsetenv(name.c_str());
        for (const auto& [name, value] : before_) setenv(name.c_str(), value.c_str(), 1);
    }
    ProxyVariables(const ProxyVariables&) = delete;
    ProxyVariables& operator=(const ProxyVariables&) = delete;

private:
    std::vector<std::string> names_;
    Variables before_;
};

// Replaces the name lookup for as long as it exists. A proxy that the environment of the tests names would look up
// the names itself, so it is unset for that time.
struct FakeLookup {
    explicit FakeLookup(proteus::HostLookup lookup) { proteus::set_host_lookup_for_tests(std::move(lookup)); }
    ~FakeLookup() { proteus::set_host_lookup_for_tests(nullptr); }
    const ProxyVariables no_proxy{Variables{}};
};

// Makes sure that nobody answers at an address of this computer. While the queue of a listening socket is full,
// Linux and macOS ignore new connections to it. Windows refuses them, like any port where nobody listens. On macOS,
// 127.0.0.1 is the only address of its kind, and nobody answers at the others anyway.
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

struct sockaddr_in here(int port) {  // on this computer
    struct sockaddr_in at {};
    at.sin_family = AF_INET;
    at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    at.sin_port = htons(static_cast<uint16_t>(port));
    return at;
}

// A port of this computer where nobody listens before open(). One end of a connection holds it, so that no other
// program gets it. A socket that is only bound isn't enough: macOS ignores connections to it instead of refusing them.
class ClosedPort {
public:
    ClosedPort() : holder_(bound(0)) {
        int other = 0;
        listener_ = create_loopback_listener(other);
        const struct sockaddr_in to = here(other);
        struct sockaddr_in at {};
        socklen_t size = sizeof(at);
        CHECK_CASE(connect(holder_, reinterpret_cast<const struct sockaddr*>(&to), sizeof(to)) == 0 &&
                       getsockname(holder_, reinterpret_cast<struct sockaddr*>(&at), &size) == 0,
                   std::string("no closed port: ") + std::strerror(errno));
        number_ = ntohs(at.sin_port);
    }
    ~ClosedPort() { release(); }
    ClosedPort(const ClosedPort&) = delete;
    ClosedPort& operator=(const ClosedPort&) = delete;

    int number() const { return number_; }
    int open() {  // starts to listen, and returns the socket
        release();
        const int server = bound(number_);
        CHECK_CASE(listen(server, 8) == 0, std::string("listen: ") + std::strerror(errno));
        return server;
    }

private:
    static int bound(int port) {
        const int fd = socket(AF_INET, SOCK_STREAM, 0);
        const int on = 1;
        (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));  // the port may still have a connection that ends
        const struct sockaddr_in at = here(port);
        CHECK_CASE(bind(fd, reinterpret_cast<const struct sockaddr*>(&at), sizeof(at)) == 0,
                   "port " + std::to_string(port) + ": " + std::strerror(errno));
        return fd;
    }
    void release() {
        for (int* fd : {&listener_, &holder_}) {
            if (*fd >= 0) close(*fd);
            *fd = -1;
        }
    }

    int holder_ = -1;
    int listener_ = -1;
    int number_ = 0;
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

TEST(a_server_on_this_computer_that_is_not_running) {
    ClosedPort closed;
    const std::string port = std::to_string(closed.number());
    for (const std::string host : {"127.0.0.1", "localhost"}) {
        const std::string message = "No server is running at " + host + ":" + port + " (connection refused). Start it, or check the address";
        // One more try, in case it is just starting
        const Asked asked = ask_at(ApiKind::OpenAIChat, "http://" + host + ":" + port);
        const std::string told = asked.status.ok() ? "ok" : asked.status.error->message;
        CHECK_CASE(told == message && asked.pauses.size() == 2 && asked.pauses[0].reason == message + ".",
                   told + ", " + std::to_string(asked.pauses.size()) + " reports");
        // Windows would take two seconds for that.
        HttpRequest request;
        request.url = "http://" + host + ":" + port + "/";
        const Answer answer = send_request(request);
        CHECK_CASE(!IsWindows() || answer.took_ms < 1900, answer.text + " after " + std::to_string(answer.took_ms) + " ms");
    }
    std::thread late;
    const Asked asked = ask_at(ApiKind::OpenAIChat, "http://127.0.0.1:" + port, short_pauses(), [&] {
        if (late.joinable()) return;
        late = std::thread([server = closed.open()] {
            struct pollfd waiting {server, POLLIN, 0};
            if (poll(&waiting, 1, 20000) > 0) {
                const int client = accept_client(server);
                (void)recv_http_request(client);
                const std::string reply = chat_text("ok");
                (void)send(client, reply.data(), reply.size(), 0);
                close(client);
            }
            close(server);
        });
    });
    CHECK_CASE(asked.text == "ok" && asked.pauses.size() == 2, "a server that is just starting: " + (asked.status.ok() ? asked.text : asked.status.error->message));
    if (late.joinable()) late.join();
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

// Fetching a token for Copilot is a request of its own, and it can fail like any other.
TEST(a_copilot_token_is_asked_for_again) {
    const int64_t now = std::time(nullptr);
    const std::string new_token =
        http_answer("200 OK", R"({"token":"tid=new;proxy-ep=x","expires_at":)" + std::to_string(now + 1800) + "}");
    const std::string hang_up;
    struct Case {
        std::string name;
        std::vector<std::string> github;  // its answers; after the last one it hangs up
        size_t asked;
        std::string error;                // empty if the request works
    };
    const std::vector<Case> cases = {
        {"the connection is lost twice", {hang_up, hang_up, new_token}, 3, ""},
        {"GitHub has an error", {http_answer("502 Bad Gateway", "{}"), new_token}, 2, ""},
        {"no connection lasts", {}, 4, "Copilot token exchange failed: "},
        {"GitHub's error lasts", std::vector<std::string>(5, http_answer("502 Bad Gateway", "{}")), 4, "GitHub had an error (HTTP 502). Try again later, "},
        {"GitHub doesn't accept the login", {http_answer("401 Unauthorized", R"({"message":"Bad credentials"})")}, 1,
         "GitHub doesn't accept your login for Copilot; log in again with `proteus auth copilot`."},
        {"the account has no Copilot", {http_answer("403 Forbidden", "no access")}, 1,
         "Your GitHub account has no access to Copilot (HTTP 403: no access); see https://github.com/settings/copilot, or log in with another "
         "account: `proteus auth copilot`."},
    };
    const FakeLookup lookup([](const std::string&) { return std::vector<std::string>{"127.0.0.1"}; });
    for (const Case& c : cases) {
        std::atomic<size_t> asked{0};
        TlsServer github([&](TlsConnection& connection) {
            const size_t n = asked++;
            if (!connection.read_request().empty() && n < c.github.size()) (void)connection.write(c.github[n]);
        });
        ScriptedServer server({chat_text("ok")});
        AgentRig rig("proteus_copilot_token", server.url());
        const WithEnv home("HOME", rig.ws.c_str());  // without the logins of other programs
        const std::string login = R"({"access_token":"tid=old;proxy-ep=x","refresh_token":"login","enterprise_domain":"model.test:)" +
                                  std::to_string(github.port()) + R"(","expires_at":)" + std::to_string(now - 60) + "}";
        EXPECT_TRUE(rig.store.save_oauth_token(proteus::kCopilotOAuthStoreKey, login, now - 60).ok());
        proteus::clear_provider_auth_caches();

        proteus::CompletionRequest request;
        request.provider = ApiKind::OpenAIChat;
        request.auth_kind = proteus::ProviderAuthKind::GitHubCopilot;
        request.store = &rig.store;
        request.base_url = server.url();
        request.model = "mock";
        request.retry = short_pauses();
        proteus::HttpClient http;
        http.set_ca_bundle_pem(kTestCertificate);
        const auto status = proteus::stream_completion(http, request, {});
        const std::string error = status.ok() ? "" : status.error->message;
        CHECK_CASE(asked.load() == c.asked, c.name + ": GitHub was asked " + std::to_string(asked.load()) + " times");
        if (c.error.empty()) {
            CHECK_CASE(status.ok() && server.count() == 1 && server.head(0).find("Bearer tid=new;") != std::string::npos,
                       c.name + ": " + error);
        } else {
            CHECK_CASE(!status.ok() && error.starts_with(c.error) && server.count() == 0 &&
                           (error.find("proteus auth") != std::string::npos) == (c.error.find("proteus auth") != std::string::npos),
                       c.name + ": " + error);
        }
    }
    proteus::clear_provider_auth_caches();
}

// --- Proxies ---

std::string basic(const std::string& login) {
    return "Basic " + proteus::base64_encode(reinterpret_cast<const unsigned char*>(login.data()), login.size());
}

// How a request goes out: "direct", the name of the proxy, or an error.
std::string route(const Variables& variables, const std::string& url) {
    const ProxyVariables environment(variables);
    const auto u = proteus::parse_url(url);
    if (!u.ok()) return u.error->message;
    const auto proxy = proteus::ProxySettings::from_environment().find(u.value->scheme, u.value->host, u.value->port);
    if (!proxy.ok()) return proxy.error->message;
    return proxy.value->has_value() ? (*proxy.value)->name() : "direct";
}

TEST(the_environment_names_the_proxy) {
    const Variables all = {{"ALL_PROXY", "http://a:1"}};
    auto but = [](const std::string& exceptions) { return Variables{{"ALL_PROXY", "http://a:1"}, {"NO_PROXY", exceptions}}; };
    const struct {
        Variables variables;
        std::string url, way;
    } cases[] = {
        {{}, "https://model.test/", "direct"},
        {{{"HTTPS_PROXY", "http://s:1"}}, "https://model.test/", "s:1 (HTTPS_PROXY)"},
        {{{"HTTPS_PROXY", "http://s:1"}}, "http://model.test/", "direct"},
        {{{"HTTP_PROXY", "http://h:1"}}, "http://model.test/", "h:1 (HTTP_PROXY)"},
        {{{"HTTP_PROXY", "http://h:1"}}, "https://model.test/", "direct"},
        {all, "https://model.test/", "a:1 (ALL_PROXY)"},
        {all, "http://model.test/", "a:1 (ALL_PROXY)"},
        {{{"ALL_PROXY", "http://a:1"}, {"HTTPS_PROXY", "http://s:1"}}, "https://model.test/", "s:1 (HTTPS_PROXY)"},
        {{{"ALL_PROXY", "http://a:1"}, {"HTTPS_PROXY", " "}}, "https://model.test/", "a:1 (ALL_PROXY)"},
        // Ways to write an address
        {{{"HTTPS_PROXY", "s.example:3128"}}, "https://model.test/", "s.example:3128 (HTTPS_PROXY)"},
        {{{"HTTPS_PROXY", "HTTP://s.example/"}}, "https://model.test/", "s.example:80 (HTTPS_PROXY)"},
        {{{"HTTPS_PROXY", "http://me:secret@[fd00::1]:3128/"}}, "https://model.test/", "[fd00::1]:3128 (HTTPS_PROXY)"},
        // This computer
        {all, "http://localhost:11434/", "direct"},
        {all, "https://LOCALHOST./", "direct"},
        {all, "http://ollama.localhost/", "direct"},
        {all, "http://127.0.0.1:8080/", "direct"},
        {all, "http://127.8.9.1/", "direct"},
        {all, "http://127.1/", "direct"},
        {all, "http://[::1]:8080/", "direct"},
        {all, "http://[::ffff:127.0.0.1]/", "direct"},
        {all, "http://0.0.0.0:8000/", "direct"},
        {all, "http://localhost.example/", "a:1 (ALL_PROXY)"},
        {all, "http://127.0.0.1.example/", "a:1 (ALL_PROXY)"},
        {all, "http://128.0.0.1/", "a:1 (ALL_PROXY)"},
        // Exceptions
        {but("*"), "https://model.test/", "direct"},
        {but("model.test"), "https://model.test/", "direct"},
        {but("Model.Test."), "https://model.test/", "direct"},
        {but("model.test"), "https://eu.model.test/", "direct"},
        {but(".model.test"), "https://eu.model.test/", "direct"},
        {but("*.model.test"), "https://eu.model.test/", "direct"},
        {but("other.test, ,model.test"), "https://model.test/", "direct"},
        {but("other.test model.test"), "https://model.test/", "direct"},
        {but("del.test,model.tes,eu.model.test"), "https://model.test/", "a:1 (ALL_PROXY)"},
        {but("model.test:443"), "https://model.test/", "direct"},
        {but("model.test:8443"), "https://model.test/", "a:1 (ALL_PROXY)"},
        {but("10.1.2.3"), "http://10.1.2.3/", "direct"},
        {but("10.1.2.3:8080"), "http://10.1.2.3:8080/", "direct"},
        {but("10.1.2.3:8080"), "http://10.1.2.3/", "a:1 (ALL_PROXY)"},
        {but("10.0.0.0/8"), "http://10.1.2.3/", "direct"},
        {but("10.0.0.0/8"), "http://11.1.2.3/", "a:1 (ALL_PROXY)"},
        {but("10.0.0.0/33,10.0.0.0/x,10.0.0.0/"), "http://10.1.2.3/", "a:1 (ALL_PROXY)"},
        {but("192.168.4.0/22"), "http://192.168.7.255/", "direct"},
        {but("192.168.4.0/22"), "http://192.168.8.0/", "a:1 (ALL_PROXY)"},
        {but("fd00::/8"), "http://[fd12::1]/", "direct"},
        {but("fd00::/8"), "http://[fe80::1]/", "a:1 (ALL_PROXY)"},
        {but("0.0.0.0/0"), "http://[fe80::1]/", "a:1 (ALL_PROXY)"},
        {but("[fd12::1]:8080"), "http://[fd12:0::1]:8080/", "direct"},
        // Proxies of another kind only matter where one is needed.
        {{{"ALL_PROXY", "socks5h://me:secret@a:1"}}, "https://model.test/",
         "ALL_PROXY names a socks5h:// proxy, which Proteus doesn't support. Set HTTPS_PROXY to an http:// proxy, or NO_PROXY to * to connect directly"},
        {{{"HTTP_PROXY", "https://me:secret@a:1"}}, "http://model.test/",
         "HTTP_PROXY names an https:// proxy, which Proteus doesn't support. Set HTTP_PROXY to an http:// proxy, or NO_PROXY to * to connect directly"},
        {{{"ALL_PROXY", "socks5://a:1"}, {"HTTPS_PROXY", "http://s:1"}}, "https://model.test/", "s:1 (HTTPS_PROXY)"},
        {{{"ALL_PROXY", "socks5://a:1"}, {"NO_PROXY", "*"}}, "https://model.test/", "direct"},
        {{{"ALL_PROXY", "socks5://a:1"}}, "http://localhost:11434/", "direct"},
    };
    for (const auto& c : cases) {
        const std::string way = route(c.variables, c.url);
        std::string what = c.url + " with";
        for (const auto& [name, value] : c.variables) what += " " + name + "=" + value;
        CHECK_CASE(way == c.way, what + ": " + way);
    }
    if (!IsWindows()) {  // which doesn't tell these names apart
        const std::string way = route({{"https_proxy", "http://low:1"}, {"HTTPS_PROXY", "http://up:1"}}, "https://model.test/");
        CHECK_CASE(way == "low:1 (https_proxy)", "lower case first: " + way);
        const std::string none = route({{"ALL_PROXY", "http://a:1"}, {"no_proxy", "model.test"}, {"NO_PROXY", "other.test"}}, "https://model.test/");
        CHECK_CASE(none == "direct", "no_proxy: " + none);
    }
    // An address that makes no sense. The message can't show it, because it may hold a password.
    for (const std::string value : {"http://", "http://me:secret@", "http://me:secret@host:secret", "http://me:secret@ho st:1", "me:secret", "secret://a:1",
                                    "http://me:secret@[fd00::1", "http://me:secret@[fd00::1]secret", "http://me:secret@a:0", "http://me:secret@a:70000"}) {
        const std::string way = route({{"HTTPS_PROXY", value}}, "https://model.test/");
        CHECK_CASE(way.starts_with("HTTPS_PROXY isn't the address of a proxy.") && way.find("secret") == std::string::npos, value + ": " + way);
    }
    // Logins
    const struct {
        std::string url, login;
    } logins[] = {
        {"http://a:1", ""},
        {"http://me:pass@a:1", basic("me:pass")},
        {"me:pass@a:1", basic("me:pass")},
        {"http://me@a:1", basic("me:")},
        {"http://m%65%40corp:p%40ss+%3aw%6Frd@a:1", basic("me@corp:p@ss+:word")},
        {"http://me:p@ss/w#rd%@a:1", basic("me:p@ss/w#rd%")},
    };
    for (const auto& c : logins) {
        const ProxyVariables environment({{"HTTPS_PROXY", c.url}});
        const auto settings = proteus::ProxySettings::from_environment();
        const auto proxy = settings.find("https", "model.test", 443);
        CHECK_CASE(proxy.ok() && proxy.value->has_value() && (*proxy.value)->login == c.login && (*proxy.value)->name() == "a:1 (HTTPS_PROXY)", c.url);
        std::string info;
        for (const std::string& line : settings.describe()) info += line + "\n";
        CHECK_CASE(info == std::string("https: a:1 (HTTPS_PROXY)") + (c.login.empty() ? "" : ", with a login") + "\nhttp: (none)\ndirect: localhost\n", info);
    }
}

bool send_text(int fd, std::string_view text) {
    while (!text.empty()) {
        const ssize_t n = send(fd, text.data(), text.size(), 0);
        if (n <= 0) return false;
        text.remove_prefix(static_cast<size_t>(n));
    }
    return true;
}

// An HTTP proxy on this computer. It leads every CONNECT to the same port of this computer, and answers other
// requests itself. With a refusal, it answers everything with that.
class MockProxy {
public:
    explicit MockProxy(int target, std::string refusal = "") : target_(target), refusal_(std::move(refusal)) {
        srv_ = create_loopback_listener(port_);
        acceptor_ = std::thread([this] {
            while (!stop_.load()) {
                struct pollfd pfd {srv_, POLLIN, 0};
                if (poll(&pfd, 1, 20) <= 0) continue;
                const int client = accept_client(srv_);
                if (client >= 0) threads_.emplace_back([this, client] {
                    serve(client);
                    close(client);
                });
            }
        });
    }
    ~MockProxy() {
        stop_.store(true);
        acceptor_.join();
        for (std::thread& t : threads_) t.join();
        close(srv_);
    }
    MockProxy(const MockProxy&) = delete;
    MockProxy& operator=(const MockProxy&) = delete;

    std::string address() const { return "127.0.0.1:" + std::to_string(port_); }
    std::vector<std::string> requests() {  // each with its headers
        std::lock_guard<std::mutex> lk(mu_);
        return requests_;
    }

    static constexpr char kHangUp[] = "hang up";
    static constexpr char kSilence[] = "silence";

private:
    void serve(int client) {
        const std::string request = recv_http_request(client);
        {
            std::lock_guard<std::mutex> lk(mu_);
            requests_.push_back(request);
        }
        if (refusal_ == kHangUp) return;
        if (refusal_ == kSilence) {
            while (!stop_.load()) usleep(10000);
        } else if (!refusal_.empty()) {
            (void)send_text(client, refusal_);
        } else if (!request.starts_with("CONNECT ")) {
            (void)send_text(client, http_answer("200 OK", "from the proxy"));
        } else {
            const struct sockaddr_in to = here(target_);
            const int server = socket(AF_INET, SOCK_STREAM, 0);
            if (connect(server, reinterpret_cast<const struct sockaddr*>(&to), sizeof(to)) == 0 &&
                send_text(client, "HTTP/1.1 200 Connection established\r\nVia: 1.1 mock\r\n\r\n")) {
                pass_on(client, server);
            }
            close(server);
        }
    }
    void pass_on(int client, int server) {
        char buf[16384];
        while (!stop_.load()) {
            struct pollfd both[2] = {{client, POLLIN, 0}, {server, POLLIN, 0}};
            if (poll(both, 2, 20) <= 0) continue;
            for (int i = 0; i < 2; ++i) {
                if (both[i].revents == 0) continue;
                const ssize_t n = recv_some(both[i].fd, buf, sizeof(buf));
                if (n <= 0 || !send_text(both[1 - i].fd, std::string_view(buf, static_cast<size_t>(n)))) return;
            }
        }
    }

    int target_;
    std::string refusal_;
    std::mutex mu_;
    std::vector<std::string> requests_;
    std::list<std::thread> threads_;
    std::atomic<bool> stop_{false};
    int port_ = 0;
    int srv_ = -1;
    std::thread acceptor_;
};

TEST(requests_go_through_the_proxy) {
    std::mutex mu;
    std::vector<std::string> served;  // requests that reached the server
    TlsServer server([&](TlsConnection& c) {
        while (true) {
            const std::string request = c.read_request();
            if (request.empty()) return;
            {
                std::lock_guard<std::mutex> lk(mu);
                served.push_back(request);
            }
            if (!c.write("HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\nfrom the server")) return;
        }
    });
    MockProxy proxy(server.port());
    std::atomic<int> lookups{0};
    const FakeLookup lookup([&lookups](const std::string&) {
        ++lookups;
        return std::vector<std::string>{"127.0.0.1"};
    });
    const std::string url = "http://me:p%40ss@" + proxy.address();
    const std::string login = "\r\nProxy-Authorization: " + basic("me:p@ss") + "\r\n";
    auto get = [](const proteus::HttpClient& http, const std::string& address) {
        HttpRequest request;
        request.url = address;
        request.connect_timeout_ms = 2000;
        const auto res = http.request(request);
        return res.ok() ? res.value->body : res.error->message;
    };
    {
        const ProxyVariables environment({{"HTTPS_PROXY", url}, {"HTTP_PROXY", url}});
        proteus::HttpClient http;
        http.set_ca_bundle_pem(kTestCertificate);
        // Both requests take the same connection. Only the proxy gets the login, and it looks up the name.
        for (const char* path : {"/one", "/two"}) {
            const std::string text = get(http, std::string("https://model.test") + path);
            CHECK_CASE(text == "from the server", path + (": " + text));
        }
        auto asked = proxy.requests();
        CHECK_CASE(asked.size() == 1 && asked[0].starts_with("CONNECT model.test:443 HTTP/1.1\r\nHost: model.test:443\r\n") &&
                       asked[0].find(login) != std::string::npos,
                   std::to_string(asked.size()) + " requests to the proxy, " + (asked.empty() ? "" : asked[0]));
        CHECK_CASE(served.size() == 2 && served[0].starts_with("GET /one HTTP/1.1\r\nHost: model.test\r\n") &&
                       proteus::to_lower(served[0] + served[1]).find("proxy-") == std::string::npos,
                   std::to_string(served.size()) + " requests to the server, " + (served.empty() ? "" : served[0]));
        // Without TLS, the proxy gets the whole address.
        const struct {
            std::string url, start;
        } plain[] = {
            {"http://model.test/a?b=c", "GET http://model.test/a?b=c HTTP/1.1\r\nHost: model.test\r\n"},
            {"http://model.test:8080", "GET http://model.test:8080/ HTTP/1.1\r\nHost: model.test:8080\r\n"},
            {"http://[fd00::1]:8080/", "GET http://[fd00::1]:8080/ HTTP/1.1\r\nHost: [fd00::1]:8080\r\n"},
        };
        for (const auto& c : plain) {
            const std::string text = get(http, c.url);
            asked = proxy.requests();
            CHECK_CASE(text == "from the proxy" && asked.back().starts_with(c.start) && asked.back().find(login) != std::string::npos,
                       c.url + ": " + text + ", " + (asked.empty() ? "" : asked.back()));
        }
        CHECK_CASE(lookups.load() == 0, "Proteus looked up " + std::to_string(lookups.load()) + " names");
        // This computer doesn't need it.
        const std::string text = get(http, server.url());
        CHECK_CASE(text == "from the server" && proxy.requests().size() == asked.size(), server.url() + ": " + text);
    }
    {
        const ProxyVariables environment({{"HTTPS_PROXY", url}, {"NO_PROXY", "model.test"}});
        proteus::HttpClient http;
        http.set_ca_bundle_pem(kTestCertificate);
        const size_t before = proxy.requests().size();
        const std::string text = get(http, "https://eu.model.test:" + std::to_string(server.port()) + "/");
        CHECK_CASE(text == "from the server" && proxy.requests().size() == before && lookups.load() == 1, "NO_PROXY: " + text);
    }
}

TEST(a_proxy_that_refuses_is_explained) {
    const struct {
        std::string answer, message;  // {proxy} and {at} stand for its name and its address
        size_t requests;              // 1 where trying again doesn't help
        std::string scheme = "https", login = "";
    } cases[] = {
        {"HTTP/1.1 407 Login\r\nProxy-Authenticate: Basic realm=\"x\"\r\n\r\n",
         "The proxy {proxy} wants a login (HTTP 407). Set HTTPS_PROXY to http://user:password@{at}", 1},
        {"HTTP/1.1 407 Login\r\nProxy-Authenticate: Basic realm=\"x\"\r\n\r\n", "The proxy {proxy} doesn't accept the login (HTTP 407)", 1, "https", "me:secret@"},
        {"HTTP/1.1 407 Login\r\nProxy-Authenticate: Negotiate\r\nProxy-Authenticate: NTLM\r\n\r\n",
         "The proxy {proxy} wants a kind of login that Proteus doesn't support (HTTP 407). Proteus supports Basic", 1, "https", "me:secret@"},
        {http_answer("407 Login", "secret", "Proxy-Authenticate: Basic\r\n"), "The proxy {proxy} doesn't accept the login (HTTP 407)", 1, "http", "me:secret@"},
        {"HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\nsecret", "The proxy {proxy} doesn't allow a connection to model.test:443 (HTTP 403)", 1},
        {"HTTP/1.1 502 Bad Gateway\r\n\r\n", "The proxy {proxy} has no connection to model.test:443 (HTTP 502)", 4},
        {MockProxy::kHangUp, "The proxy {proxy} closed the connection without an answer", 4},
        {"\x05\xff", "The proxy {proxy} doesn't answer like an HTTP proxy", 1},
        {"220 mail.test ESMTP\r\n", "The proxy {proxy} doesn't answer like an HTTP proxy", 1},
    };
    for (const auto& c : cases) {
        MockProxy proxy(0, c.answer);
        const std::string variable = c.scheme == "https" ? "HTTPS_PROXY" : "HTTP_PROXY";
        const ProxyVariables environment({{variable, "http://" + c.login + proxy.address()}});
        const Asked asked = ask_at(ApiKind::Anthropic, c.scheme + "://model.test");
        std::string expected = c.message;
        for (const auto& [mark, text] : Variables{{"{proxy}", proxy.address() + " (" + variable + ")"}, {"{at}", proxy.address()}}) {
            if (const size_t at = expected.find(mark); at != std::string::npos) expected.replace(at, mark.size(), text);
        }
        const std::string told = asked.status.ok() ? "ok" : asked.status.error->message;
        CHECK_CASE(told == expected && proxy.requests().size() == c.requests && asked.pauses.size() == 2 * (c.requests - 1),
                   c.answer.substr(0, 30) + ": " + told + ", " + std::to_string(proxy.requests().size()) + " requests");
    }
    // One that never answers
    {
        MockProxy proxy(0, MockProxy::kSilence);
        const ProxyVariables environment({{"HTTPS_PROXY", proxy.address()}});
        HttpRequest request;
        request.url = "https://model.test/";
        request.timeout_ms = 300;
        Answer answer = send_request(request);
        CHECK_CASE(answer.text == "The proxy " + proxy.address() + " (HTTPS_PROXY) has no connection to model.test:443 (no answer within 300 ms)", answer.text);
        request.timeout_ms = 60000;
        request.should_cancel = [&proxy] { return !proxy.requests().empty(); };
        request.url = "https://eu.model.test/";
        answer = send_request(request);
        CHECK_CASE(answer.text == "Cancelled by user", "Esc: " + answer.text);
    }
    // One that isn't there
    {
        const ClosedPort closed;
        const std::string address = "127.0.0.1:" + std::to_string(closed.number());
        const ProxyVariables environment({{"HTTPS_PROXY", address}});
        HttpRequest request;
        request.url = "https://model.test/";
        const Answer answer = send_request(request);
        CHECK_CASE(answer.text.starts_with("The proxy " + address + " (HTTPS_PROXY) can't be reached: No server is running at " + address), answer.text);
    }
    // One that shows a certificate of its own
    {
        TlsServer server([](TlsConnection&) {});
        MockProxy proxy(server.port());
        const ProxyVariables environment({{"HTTPS_PROXY", proxy.address()}});
        const Asked asked = ask_at(ApiKind::Anthropic, "https://model.test");
        const std::string told = asked.status.ok() ? "ok" : asked.status.error->message;
        CHECK_CASE(told.starts_with("TLS handshake failed: certificate verification failed") && proxy.requests().size() == 1 &&
                       told.ends_with(". If a proxy replaces certificates, set SSL_CERT_FILE to a file with the certificate of the proxy"),
                   told + ", " + std::to_string(proxy.requests().size()) + " requests");
    }
}

TEST(nobody_sees_the_password_of_the_proxy) {
    if (skip_on_windows("needs a POSIX shell to start the program")) return;
    TlsServer server([](TlsConnection& c) {
        if (!c.read_request().empty()) (void)c.write(ok_reply(ApiKind::Anthropic));
    });
    MockProxy proxy(server.port());
    MockProxy strict(0, "HTTP/1.1 407 Login\r\nProxy-Authenticate: Basic\r\n\r\n");
    const std::string certificate = make_temp_dir("proteus_proxy_cert") + "/cert.pem";
    write_file_str(certificate, kTestCertificate);
    const std::string prompt = "--print go --provider anthropic --api-key x --model mock --base-url https://model.test";
    const struct {
        const char* name;
        std::string address, args;
        int code;
        std::string shown;
    } cases[] = {
        {"a proxy that works", proxy.address(), prompt, 0, "ok"},
        {"a login that is wrong", strict.address(), prompt, 1, "The proxy " + strict.address() + " (HTTPS_PROXY) doesn't accept the login (HTTP 407)"},
        {"--info", proxy.address(), "--info", 0, "\n  Proxy:        https: " + proxy.address() + " (HTTPS_PROXY), with a login\n                http: (none)\n"},
    };
    for (const auto& c : cases) {
        const auto run = run_program("SSL_CERT_FILE='" + certificate + "' HTTPS_PROXY='http://me:hunter2%40x@" + c.address + "'", c.args);
        CHECK_CASE(run.code == c.code && (run.out + run.err).find(c.shown) != std::string::npos,
                   std::string(c.name) + ": " + std::to_string(run.code) + "\n" + run.out + "\n" + run.err);
        // Neither in what it prints nor in any file that it leaves behind, such as the database
        const std::string search = "grep -rqaF -e hunter2 -e '" + basic("me:hunter2@x").substr(6) + "' '" + run.home + "'";
        const int st = std::system(search.c_str());
        CHECK_CASE(WIFEXITED(st) && WEXITSTATUS(st) == 1, std::string(c.name) + ": the password is in " + run.home);
    }
    CHECK_CASE(proxy.requests().size() == 1 && strict.requests().size() == 1,
               std::to_string(proxy.requests().size()) + " and " + std::to_string(strict.requests().size()) + " requests");
}

// --- Certificates ---

TEST(a_certificate_file_that_cannot_be_read_is_reported) {
    const std::string dir = make_temp_dir("proteus_certificates");
    const std::string missing = dir + "/missing.pem", company = dir + "/company.pem", builtin = "/zip/certs/cacert.pem";
    const std::string user = dir + "/user", own = user + "/certs/cacert.pem";  // a list in ~/.proteus
    proteus::ensure_dir_recursive(user + "/certs");
    for (const std::string& path : {company, own}) write_file_str(path, kTestCertificate);
    const std::string start = "SSL_CERT_FILE has no effect, because " + proteus::native_path(missing) + " can't be read. Proteus uses ";
    const std::string notice = start + "its built-in list of certificates.";
    const struct {
        std::string variable, option, user, used, notice;
    } cases[] = {
        {missing, "", "", builtin, notice},
        {missing, "", user, own, start + "the certificates in " + proteus::native_path(own) + "."},
        {missing, company, "", company, ""},  // --ca-bundle comes first
        {company, "", user, company, ""},
        {"", "", "", builtin, ""},
    };
    for (const auto& c : cases) {
        setenv("SSL_CERT_FILE", c.variable.c_str(), 1);
        std::string told;
        const auto list = proteus::OverlayFS("/zip", c.user, "").load_ca_bundle(c.option, &told);
        CHECK_CASE(list.ok() && list.value->resolved_path == c.used && told == c.notice,
                   "'" + c.variable + "', '" + c.option + "': " + (list.ok() ? list.value->resolved_path : list.error->message) + ", " + told);
    }
    unsetenv("SSL_CERT_FILE");

    if (skip_on_windows("needs a POSIX shell to start the program")) return;
    ScriptedServer server({ok_reply(ApiKind::Anthropic)});
    auto run = run_program("SSL_CERT_FILE='" + missing + "'",
                           "--print go --provider anthropic --api-key x --model mock --base-url " + server.url());
    const std::string line = "proteus: " + notice + "\n";
    CHECK_CASE(run.code == 0 && run.out.find("ok") != std::string::npos && run.err.find(line) != std::string::npos &&
                   run.err.find(line) == run.err.rfind(line),
               "--print: " + std::to_string(run.code) + "\n" + run.out + "\n" + run.err);
    run = run_program("SSL_CERT_FILE='" + missing + "'", "--info");
    CHECK_CASE(run.out.find("\n  CA Bundle:    [zip] " + builtin + " (") != std::string::npos &&
                   run.out.find(" bytes)\n                " + notice + "\n") != std::string::npos &&
                   run.err.find("SSL_CERT_FILE") == std::string::npos,
               "--info: " + run.out + "\n" + run.err);
}

// --- The version ---

TEST(servers_hear_the_version_of_the_program) {
    int port = 0;
    const int listener = create_loopback_listener(port);
    std::string got;
    std::thread server([&] {
        const int client = accept_client(listener);
        got = recv_http_request(client);
        (void)send_text(client, http_answer("200 OK", "hi"));
        close(client);
    });
    HttpRequest request;
    request.url = "http://127.0.0.1:" + std::to_string(port) + "/";
    const Answer answer = send_request(request);
    server.join();
    close(listener);
    const std::string version = proteus::kVersion;
    CHECK_CASE(answer.text == "hi" && got.find("\r\nUser-Agent: proteus/" + version + "\r\n") != std::string::npos, got);

    // MCP servers hear it when Proteus connects, and when it asks where to log in.
    const std::string about_us = R"("clientInfo":{"name":"proteus","version":")" + version + R"("})";
    const proteus::HttpClient http;
    for (const bool login : {false, true}) {
        ScriptedServer mcp(std::vector<std::string>{});
        proteus::McpServerConfig config;
        config.transport = proteus::McpTransportKind::StreamableHttp;
        config.url = mcp.url() + "/mcp";
        if (login) {
            (void)proteus::OAuthManager(http).discover(config.url, "");
        } else {
            (void)proteus::McpClient(config, &http, nullptr).connect(false);
        }
        CHECK_CASE(mcp.body(0).find(about_us) != std::string::npos, (login ? "login: " : "connect: ") + mcp.body(0));
    }
    // MCP clients hear it from serve-mcp.
    const proteus::OverlayFS overlay("/zip", "", "");
    proteus::PermissionEngine permissions;
    const std::string hello = proteus::McpServer({}, &overlay, &http, &permissions, nullptr)
                                  .handle_message_json(R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})");
    CHECK_CASE(hello.find(R"("serverInfo":{"name":"proteus","version":")" + version + R"("})") != std::string::npos, "serve-mcp: " + hello);
    // Packed programs name the one they were made with.
    proteus::PackOptions pack;
    pack.source_ape_path = program_to_test();
    pack.output_path = make_temp_dir("proteus_version") + "/packed.com";
    pack.apparatus_name = "packed";
    (void)proteus::pack_ape_binary(pack);
    const auto packed = proteus::inspect_ape_binary(pack.output_path);
    CHECK_CASE(packed.ok() && packed.value->apparatus.base_proteus_version == version,
               "pack: " + (packed.ok() ? packed.value->apparatus.base_proteus_version : packed.error->message));

    if (skip_on_windows("needs a POSIX shell to start the program")) return;
    const auto run = run_program("", "--version");
    CHECK_CASE(run.out.starts_with("proteus " + version + " ("), "--version: " + run.out + run.err);
}

}  // namespace
