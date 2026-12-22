// The model providers: protocols, sign-in, caching, retries and timeouts.
#include "support.hpp"

#include "core/agent_loop.hpp"
#include "core/json_compact.hpp"
#include "core/result.hpp"
#include "hooks/hooks.hpp"
#include "js/code_mode.hpp"
#include "llm/model_facts.hpp"
#include "llm/provider.hpp"
#include "llm/provider_auth.hpp"
#include "mcp/mcp_client.hpp"
#include "net/http_client.hpp"
#include "overlay/overlay.hpp"
#include "security/permissions.hpp"
#include "store/store.hpp"
#include "tools/tools.hpp"

#include "yyjson.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <netinet/in.h>
#include <poll.h>
#include <set>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/time.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

TEST(sse_and_provider_adapters) {
    std::string text, thinking, tool_name, tool_args;
    proteus::ProviderStreamDecoder dec(
        proteus::ProviderKind::Anthropic,
        [&](const proteus::StreamEvent& ev) {
            if (ev.kind == proteus::StreamEventKind::TextDelta) text += ev.text;
            if (ev.kind == proteus::StreamEventKind::ReasoningDelta) thinking += ev.text;
            if (ev.kind == proteus::StreamEventKind::ToolCallStart) tool_name = ev.tool_name;
            if (ev.kind == proteus::StreamEventKind::ToolCallArgDelta) tool_args += ev.text;
            return true;
        });

    const char* s =
        "event: content_block_delta\n"
        "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"ok\"}}\n\n"
        "event: content_block_delta\n"
        "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Hi!\"}}\n\n"
        "event: content_block_start\n"
        "data: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"read\"}}\n\n"
        "event: content_block_delta\n"
        "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\\\"x\\\"}\"}}\n\n"
        "event: content_block_stop\n"
        "data: {\"type\":\"content_block_stop\"}\n\n";

    EXPECT_TRUE(dec.feed(s));
    EXPECT_TRUE(dec.finish());
    EXPECT_EQ(thinking, std::string("ok"));
    EXPECT_EQ(text, std::string("Hi!"));
    EXPECT_EQ(tool_name, std::string("read"));
    EXPECT_EQ(tool_args, std::string("{\"path\":\"x\"}"));

    // Verify tool schemas serialize across all 4 providers
    proteus::CompletionRequest creq;
    creq.model = "test-model";
    {
        proteus::Message um;
        um.role = proteus::Role::User;
        um.text = "hi";
        creq.messages.push_back(std::move(um));
    }
    creq.tools = proteus::builtin_tool_specs();
    for (auto pk : {proteus::ProviderKind::Anthropic, proteus::ProviderKind::OpenAIChat,
                    proteus::ProviderKind::OpenAIResponses, proteus::ProviderKind::Gemini}) {
        creq.provider = pk;
        auto req = proteus::build_provider_http_request(creq);
        EXPECT_TRUE(req.ok());
        EXPECT_TRUE(req.value->body.find("read") != std::string::npos);
    }

    // Verify Gemini thoughtSignature capture/replay and thinkingConfig forwarding
    {
        std::string cap_sig;
        proteus::ProviderStreamDecoder dec(proteus::ProviderKind::Gemini,
            [&](const proteus::StreamEvent& ev) {
                if (ev.kind == proteus::StreamEventKind::ToolCallStart) {
                    cap_sig = ev.thought_signature;
                }
                return true;
            });
        dec.feed("data: {\"candidates\":[{\"content\":{\"parts\":[{\"functionCall\":{\"name\":\"read\",\"args\":{\"path\":\"a.txt\"}},\"thoughtSignature\":\"sig_abc123\"}]},\"finishReason\":\"STOP\"}]}\n\n");
        dec.finish();
        EXPECT_EQ(cap_sig, std::string("sig_abc123"));

        proteus::CompletionRequest greq;
        greq.provider = proteus::ProviderKind::Gemini;
        greq.model = "gemini-helium";
        greq.reasoning_effort = "high";
        proteus::Message am;
        am.role = proteus::Role::Assistant;
        am.tool_calls.push_back(proteus::ToolCall{"gcall_1", "read", "{\"path\":\"a.txt\"}", cap_sig});
        greq.messages.push_back(am);
        auto req = proteus::build_provider_http_request(greq);
        EXPECT_TRUE(req.ok());
        EXPECT_TRUE(req.value->body.find("\"thoughtSignature\":\"sig_abc123\"") != std::string::npos);
        EXPECT_TRUE(req.value->body.find("\"thinkingLevel\":\"high\"") != std::string::npos);
        EXPECT_TRUE(req.value->body.find("\"includeThoughts\":true") != std::string::npos);
        EXPECT_TRUE(req.value->body.find("\"maxOutputTokens\":65536") != std::string::npos);

        // Google answers requests for Gemini 2.5 Flash with a newer model, which takes a level too.
        greq.model = "gemini-2.5-flash";
        auto lreq = proteus::build_provider_http_request(greq);
        EXPECT_TRUE(lreq.ok());
        EXPECT_TRUE(lreq.value->body.find("\"thinkingLevel\":\"high\"") != std::string::npos);
        EXPECT_TRUE(lreq.value->body.find("thinkingBudget") == std::string::npos);
    }
}

// --- Bedrock Mantle (AWS SigV4) & GitHub Copilot Provider Tests ---

TEST(bedrock_sigv4_and_copilot_wirings) {
    // 1. Verify AWS SigV4 against official AWS SigV4 Test Suite vector (IAM ListUsers GET)
    {
        proteus::HttpRequest req;
        req.method = "GET";
        req.url = "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08";
        req.headers = {
            {"Content-Type", "application/x-www-form-urlencoded; charset=utf-8"},
        };
        proteus::AwsCredentials creds;
        creds.access_key_id = "AKIDEXAMPLE";
        creds.secret_access_key = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";

        auto st = proteus::sign_aws_sigv4(req, creds, "us-east-1", "iam", "20150830T123600Z");
        EXPECT_TRUE(st.ok());

        std::string auth;
        std::string amz_date;
        std::string payload_sha;
        for (const auto& [k, v] : req.headers) {
            std::string lk = proteus::to_lower(k);
            if (lk == "authorization") auth = v;
            else if (lk == "x-amz-date") amz_date = v;
            else if (lk == "x-amz-content-sha256") payload_sha = v;
        }
        EXPECT_EQ(amz_date, std::string("20150830T123600Z"));
        EXPECT_EQ(payload_sha,
                  std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
        EXPECT_TRUE(auth.find("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request") == 0);
        EXPECT_TRUE(auth.find("SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date") != std::string::npos);
        EXPECT_TRUE(auth.find("Signature=") != std::string::npos);
    }

    // 2. Verify Bedrock Mantle POST /openai/v1/responses + custom OpenAI-Project header + session token
    {
        proteus::CompletionRequest creq;
        creq.provider = proteus::ProviderKind::OpenAIResponses;
        creq.auth_kind = proteus::ProviderAuthKind::AwsSigV4;
        creq.provider_name = "bedrock-mantle";
        creq.base_url = "https://bedrock-mantle.us-east-1.api.aws/openai/v1";
        creq.model = "openai.gpt-6.3-astra";
        creq.extra_headers["OpenAI-Project"] = "proj_test123";
        {
            proteus::Message um;
            um.role = proteus::Role::User;
            um.text = "hello";
            creq.messages.push_back(std::move(um));
        }

        auto hreq = proteus::build_provider_http_request(creq);
        EXPECT_TRUE(hreq.ok());
        EXPECT_EQ(hreq.value->url, std::string("https://bedrock-mantle.us-east-1.api.aws/openai/v1/responses"));
        EXPECT_TRUE(hreq.value->body.find("\"store\":false") != std::string::npos);

        proteus::AwsCredentials creds{"AKIAIOSFODNN7EXAMPLE", "secret", "FwoGZXIvYXdzEBY", 0};
        auto st = proteus::sign_aws_sigv4(*hreq.value, creds, "us-east-1", "bedrock-mantle",
                                          "20261218T120000Z");
        EXPECT_TRUE(st.ok());
        std::string auth, sec_tok, proj;
        for (const auto& [k, v] : hreq.value->headers) {
            std::string lk = proteus::to_lower(k);
            if (lk == "authorization") auth = v;
            else if (lk == "x-amz-security-token") sec_tok = v;
            else if (lk == "openai-project") proj = v;
        }
        EXPECT_EQ(sec_tok, std::string("FwoGZXIvYXdzEBY"));
        EXPECT_EQ(proj, std::string("proj_test123"));
        EXPECT_TRUE(auth.find("/20261218/us-east-1/bedrock-mantle/aws4_request") != std::string::npos);
        EXPECT_TRUE(auth.find("openai-project") != std::string::npos);
        EXPECT_TRUE(auth.find("x-amz-security-token") != std::string::npos);
    }

    // 3. Verify ISO-8601 UTC parsing
    EXPECT_EQ(proteus::parse_iso8601_utc("2026-12-19T03:45:44+00:00"), int64_t(1797651944));
    EXPECT_EQ(proteus::parse_iso8601_utc("2026-12-19T03:45:44Z"), int64_t(1797651944));

    // 4. Verify GitHub Copilot proxy-ep base URL derivation & model protocol routing
    EXPECT_EQ(proteus::copilot_base_url_from_token("tid=abc;exp=999;proxy-ep=proxy.individual.githubcopilot.com;sku=plus"),
              std::string("https://api.individual.githubcopilot.com"));
    EXPECT_EQ(proteus::copilot_base_url_from_token("tid=abc;proxy-ep=proxy.business.githubcopilot.com"),
              std::string("https://api.business.githubcopilot.com"));
    EXPECT_EQ(proteus::copilot_base_url_from_token("tid=abc;proxy-ep=evil.example.com"),
              std::string("https://api.individual.githubcopilot.com"));

    EXPECT_EQ(proteus::choose_api("copilot", "auto", "", "claude-sonnet-5"), proteus::ProviderKind::Anthropic);
    EXPECT_EQ(proteus::choose_api("copilot", "auto", "", "gpt-6.1-sol"), proteus::ProviderKind::OpenAIResponses);
    EXPECT_EQ(proteus::choose_api("copilot", "auto", "", "gemini-4-neon"), proteus::ProviderKind::OpenAIChat);
    EXPECT_EQ(proteus::choose_api("copilot", "chat", "", "gpt-6.1-sol"), proteus::ProviderKind::OpenAIChat);

    // 5. Verify Copilot request construction: no /v1 prefix on OpenAI, Bearer on Anthropic, X-Initiator
    {
        proteus::CompletionRequest creq;
        creq.provider = proteus::ProviderKind::OpenAIResponses;
        creq.base_url = "https://api.individual.githubcopilot.com";
        creq.api_key = "tid=test";
        creq.model = "gpt-6.1-sol";
        creq.omit_v1_prefix = true;
        creq.add_copilot_headers = true;
        {
            proteus::Message um;
            um.role = proteus::Role::User;
            um.text = "hi";
            creq.messages.push_back(std::move(um));
        }

        auto r1 = proteus::build_provider_http_request(creq);
        EXPECT_TRUE(r1.ok());
        EXPECT_EQ(r1.value->url, std::string("https://api.individual.githubcopilot.com/responses"));
        std::string init1, int_id;
        for (const auto& [k, v] : r1.value->headers) {
            if (proteus::to_lower(k) == "x-initiator") init1 = v;
            if (proteus::to_lower(k) == "copilot-integration-id") int_id = v;
        }
        EXPECT_EQ(init1, std::string("user"));
        EXPECT_EQ(int_id, std::string("vscode-chat"));

        // Follow-up after tool result should switch X-Initiator to "agent"
        {
            proteus::Message tm;
            tm.role = proteus::Role::Tool;
            tm.tool_results.push_back({"c1", "read", "ok", false});
            creq.messages.push_back(std::move(tm));
        }
        auto r2 = proteus::build_provider_http_request(creq);
        EXPECT_TRUE(r2.ok());
        std::string init2;
        for (const auto& [k, v] : r2.value->headers) {
            if (proteus::to_lower(k) == "x-initiator") init2 = v;
        }
        EXPECT_EQ(init2, std::string("agent"));

        // Anthropic on Copilot uses /v1/messages with Authorization: Bearer (not x-api-key)
        creq.provider = proteus::ProviderKind::Anthropic;
        creq.model = "claude-sonnet-5";
        creq.anthropic_bearer_auth = true;
        auto r3 = proteus::build_provider_http_request(creq);
        EXPECT_TRUE(r3.ok());
        EXPECT_EQ(r3.value->url, std::string("https://api.individual.githubcopilot.com/v1/messages"));
        std::string auth3, xkey3;
        for (const auto& [k, v] : r3.value->headers) {
            if (proteus::to_lower(k) == "authorization") auth3 = v;
            if (proteus::to_lower(k) == "x-api-key") xkey3 = v;
        }
        EXPECT_EQ(auth3, std::string("Bearer tid=test"));
        EXPECT_TRUE(xkey3.empty());
    }

    // 6. Verify provider config overlay merging for bedrock-mantle headers & profile
    {
        std::string dir = make_temp_dir("proteus_cfg_prov");
        write_file_str(dir + "/config.json", R"JSON({
            "default_provider": "bedrock-mantle",
            "providers": {
                "bedrock-mantle": {
                    "aws_profile": "my-prof",
                    "aws_region": "us-west-2",
                    "headers": {
                        "OpenAI-Project": "proj_abc"
                    }
                }
            }
        })JSON");
        proteus::OverlayFS ov("/zip", dir, "");
        auto cfg = ov.load_config();
        EXPECT_TRUE(cfg.ok());
        EXPECT_EQ(cfg.value->default_provider, std::string("bedrock-mantle"));
        auto& bm = cfg.value->providers["bedrock-mantle"];
        EXPECT_EQ(bm.aws_profile, std::string("my-prof"));
        EXPECT_EQ(bm.aws_region, std::string("us-west-2"));
        EXPECT_EQ(bm.headers["OpenAI-Project"], std::string("proj_abc"));
    }
}

// --- Prompt Caching, Retries, Effort & Reasoning Replay Tests ---

TEST(caching_retries_effort_and_reasoning) {
    // 1. Anthropic cache_control + thinking, and which models get the thinking back
    {
        proteus::CompletionRequest creq;
        creq.provider = proteus::ProviderKind::Anthropic;
        creq.model = "claude-sonnet-5";
        creq.system_prompt = "You are a helpful agent.";
        creq.reasoning_effort = "high";
        creq.enable_prompt_cache = true;
        creq.tools = {proteus::ToolSpec{"read", "Read a file", R"({"type":"object"})"}};

        proteus::Message m1;
        m1.role = proteus::Role::User;
        m1.text = "Check main.cpp";
        proteus::Message m2;
        m2.role = proteus::Role::Assistant;
        m2.text = "Reading file.";
        m2.thinking = "Let me check main.cpp first.";
        m2.reasoning_model = "claude-sonnet-5";
        m2.parts_api = "anthropic";
        proteus::end_reply_part(m2, proteus::ReplyPart::Kind::Thinking, R"({"signature":"sig_abc_123"})");
        creq.messages = {m1, m2};

        auto hreq = proteus::build_provider_http_request(creq);
        EXPECT_TRUE(hreq.ok());
        EXPECT_TRUE(hreq.value->body.find("\"cache_control\":{\"type\":\"ephemeral\"}") != std::string::npos);
        EXPECT_TRUE(hreq.value->body.find("\"thinking\":{\"type\":\"adaptive\"") != std::string::npos);
        EXPECT_TRUE(hreq.value->body.find("\"output_config\":{\"effort\":\"high\"}") != std::string::npos);
        EXPECT_TRUE(hreq.value->body.find("\"signature\":\"sig_abc_123\"") != std::string::npos);
        EXPECT_TRUE(hreq.value->body.find("Let me check main.cpp first.") != std::string::npos);

        // Another Claude model gets it too, because the API leaves out what that model can't read.
        creq.model = "claude-opus-5";
        auto hreq2 = proteus::build_provider_http_request(creq);
        EXPECT_TRUE(hreq2.ok());
        EXPECT_TRUE(hreq2.value->body.find("sig_abc_123") != std::string::npos);

        // Other models with this API don't.
        creq.model = "kimi-k3";
        auto hreq3 = proteus::build_provider_http_request(creq);
        EXPECT_TRUE(hreq3.ok());
        EXPECT_TRUE(hreq3.value->body.find("sig_abc_123") == std::string::npos);

        // Sessions from Proteus 0.7 don't say how the reply was divided, so only its text goes back.
        creq.model = "claude-sonnet-5";
        creq.messages[1].parts.clear();
        creq.messages[1].thinking_signature = "sig_abc_123";
        auto hreq4 = proteus::build_provider_http_request(creq);
        EXPECT_TRUE(hreq4.ok());
        EXPECT_TRUE(hreq4.value->body.find("sig_abc_123") == std::string::npos);
        EXPECT_TRUE(hreq4.value->body.find("Reading file.") != std::string::npos);
    }

    // 2. OpenAI Responses prompt_cache_key + parallel_tool_calls + effort + encrypted reasoning replay
    {
        proteus::CompletionRequest creq;
        creq.provider = proteus::ProviderKind::OpenAIResponses;
        creq.model = "gpt-6.1-sol";
        creq.prompt_cache_key = "ses_cache_99";
        creq.reasoning_effort = "medium";
        creq.enable_prompt_cache = true;
        creq.tools = {proteus::ToolSpec{"read", "Read", R"({"type":"object"})"}};

        proteus::Message m1;
        m1.role = proteus::Role::User;
        m1.text = "Hello";
        proteus::Message m2;
        m2.role = proteus::Role::Assistant;
        m2.text = "Hi";
        m2.reasoning_model = "gpt-6.1-sol";
        m2.reasoning_items_json.push_back(R"({"type":"reasoning","id":"rs_1","encrypted_content":"enc_xyz"})");
        creq.messages = {m1, m2};

        auto hreq = proteus::build_provider_http_request(creq);
        EXPECT_TRUE(hreq.ok());
        EXPECT_TRUE(hreq.value->body.find("\"prompt_cache_key\":\"ses_cache_99\"") != std::string::npos);
        EXPECT_TRUE(hreq.value->body.find("\"parallel_tool_calls\":true") != std::string::npos);
        EXPECT_TRUE(hreq.value->body.find("\"effort\":\"medium\"") != std::string::npos);
        EXPECT_TRUE(hreq.value->body.find("reasoning.encrypted_content") != std::string::npos);
        EXPECT_TRUE(hreq.value->body.find("\"encrypted_content\":\"enc_xyz\"") != std::string::npos);
    }

    // 2b. OpenAI Chat takes the output limit from the model table & decodes cached_tokens
    {
        proteus::CompletionRequest creq;
        creq.provider = proteus::ProviderKind::OpenAIChat;
        creq.model = "gemini-4-neon";
        creq.base_url = "https://proxy.example/v1";
        creq.reasoning_effort = "high";
        proteus::Message m1;
        m1.role = proteus::Role::User;
        m1.text = "Hi";
        creq.messages = {m1};
        auto hreq = proteus::build_provider_http_request(creq);
        EXPECT_TRUE(hreq.ok());
        EXPECT_TRUE(hreq.value->body.find("\"max_tokens\":65536") != std::string::npos);
        EXPECT_TRUE(hreq.value->body.find("\"reasoning_effort\":\"high\"") != std::string::npos);

        int64_t cached = 0;
        proteus::ProviderStreamDecoder dec(
            proteus::ProviderKind::OpenAIChat,
            [&](const proteus::StreamEvent& ev) {
                if (ev.kind == proteus::StreamEventKind::Usage) cached = ev.cache_read_tokens;
                return true;
            });
        dec.feed("data: {\"choices\":[],\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":50,"
                 "\"prompt_tokens_details\":{\"cached_tokens\":800}}}\n\n");
        dec.finish();
        EXPECT_EQ(cached, static_cast<int64_t>(800));
    }

    // 3. HTTP 429 retry with Retry-After: 0 succeeds on 2nd attempt against local mock server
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

        std::atomic<int> attempts{0};
        std::thread srv_thr([&]() {
            for (int i = 0; i < 2; ++i) {
                int c = accept_client(srv);
                if (c < 0) break;
                (void)recv_http_request(c);
                int n = ++attempts;
                if (n == 1) {
                    const char* resp =
                        "HTTP/1.1 429 Too Many Requests\r\n"
                        "Retry-After: 0\r\n"
                        "Content-Length: 10\r\n"
                        "Connection: close\r\n\r\n"
                        "rate_limit";
                    (void)send(c, resp, std::strlen(resp), 0);
                } else {
                    std::string sse =
                        "data: {\"choices\":[{\"delta\":{\"content\":\"retry-ok\"},\"finish_reason\":\"stop\"}]}\n\n"
                        "data: [DONE]\n\n";
                    std::string resp =
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: " +
                        std::to_string(sse.size()) + "\r\nConnection: close\r\n\r\n" + sse;
                    (void)send(c, resp.data(), resp.size(), 0);
                }
                close(c);
            }
            close(srv);
        });

        proteus::HttpClient http;
        proteus::CompletionRequest creq;
        creq.provider = proteus::ProviderKind::OpenAIChat;
        creq.base_url = "http://127.0.0.1:" + std::to_string(port);
        creq.model = "mock";
        creq.max_retries = 2;
        {
            proteus::Message um;
            um.role = proteus::Role::User;
            um.text = "ping";
            creq.messages.push_back(std::move(um));
        }

        std::string got;
        auto st = proteus::stream_completion(http, creq, [&](const proteus::StreamEvent& ev) {
            if (ev.kind == proteus::StreamEventKind::TextDelta) got += ev.text;
            return true;
        });
        srv_thr.join();
        EXPECT_TRUE(st.ok());
        EXPECT_EQ(attempts.load(), 2);
        EXPECT_EQ(got, std::string("retry-ok"));
    }
}

// --- Gemini Protocol, Thinking, Schema, Context Sizing & Recovery Tests ---

TEST(gemini_optimizations_and_recovery) {
    // 1. Model-aware context windows
    EXPECT_EQ(proteus::model_facts("gemini", "gemini-4-neon").context_window, static_cast<int64_t>(1048576));
    EXPECT_EQ(proteus::model_facts("gemini", "gemini-3.8-flash").context_window, static_cast<int64_t>(1048576));
    EXPECT_EQ(proteus::model_facts("anthropic", "claude-sonnet-4").context_window, static_cast<int64_t>(200000));

    // 2. parametersJsonSchema, VALIDATED toolConfig, ID round-trip, thoughtSignature on text & cross-model fallback,
    //    and strict user/model contents normalization (leading model anchor + adjacent user merge)
    {
        proteus::CompletionRequest greq;
        greq.provider = proteus::ProviderKind::Gemini;
        greq.model = "gemini-4-neon";
        greq.reasoning_effort = "max";
        greq.tools.push_back(proteus::ToolSpec{
            "mcp_demo",
            "Demo MCP tool",
            R"JSON({"$schema":"http://json-schema.org/draft-07/schema#","type":"object","additionalProperties":false,"properties":{"x":{"type":"string"}},"required":["x"]})JSON",
        });

        // Leading assistant compaction summary (must be anchored with role="user")
        proteus::Message m0;
        m0.role = proteus::Role::Assistant;
        m0.text = "[Session Compaction Summary]\nGoal: test";
        m0.thinking_signature = "text_sig_001";
        m0.reasoning_model = "gemini-4-neon";
        greq.messages.push_back(m0);

        // User message
        {
            proteus::Message mu;
            mu.role = proteus::Role::User;
            mu.text = "Run demo";
            greq.messages.push_back(std::move(mu));
        }

        // Assistant turn from a DIFFERENT model (claude) with tool call -> must inject skip_thought_signature_validator
        proteus::Message m2;
        m2.role = proteus::Role::Assistant;
        m2.reasoning_model = "claude-sonnet-4";
        m2.tool_calls.push_back(proteus::ToolCall{"call_999", "mcp_demo", "{\"x\":\"hi\"}", ""});
        greq.messages.push_back(m2);

        // Tool result (error) followed directly by another User nudge -> must merge into one role="user" content
        proteus::Message m3;
        m3.role = proteus::Role::Tool;
        m3.tool_results.push_back(proteus::ToolResultMessage{"call_999", "mcp_demo", "boom", true});
        greq.messages.push_back(m3);
        {
            proteus::Message mu2;
            mu2.role = proteus::Role::User;
            mu2.text = "Try again";
            greq.messages.push_back(std::move(mu2));
        }

        auto req = proteus::build_provider_http_request(greq);
        EXPECT_TRUE(req.ok());
        const std::string& b = req.value->body;
        EXPECT_TRUE(b.find("\"parametersJsonSchema\"") != std::string::npos);
        EXPECT_TRUE(b.find("$schema") == std::string::npos);
        EXPECT_TRUE(b.find("\"additionalProperties\":false") != std::string::npos);
        EXPECT_TRUE(b.find("\"mode\":\"VALIDATED\"") != std::string::npos);
        EXPECT_TRUE(b.find("\"thinkingLevel\":\"xhigh\"") != std::string::npos);
        EXPECT_TRUE(b.find("\"includeThoughts\":true") != std::string::npos);
        EXPECT_TRUE(b.find("\"maxOutputTokens\":65536") != std::string::npos);
        EXPECT_TRUE(b.find("\"thoughtSignature\":\"text_sig_001\"") != std::string::npos);
        EXPECT_TRUE(b.find("\"thoughtSignature\":\"skip_thought_signature_validator\"") != std::string::npos);
        EXPECT_TRUE(b.find("\"id\":\"call_999\"") != std::string::npos);
        EXPECT_TRUE(b.find("\"error\":\"boom\"") != std::string::npos);

        // Verify strict role alternation & leading user role via yyjson
        yyjson_doc* jdoc = yyjson_read(b.c_str(), b.size(), 0);
        EXPECT_TRUE(jdoc != nullptr);
        yyjson_val* contents = yyjson_obj_get(yyjson_doc_get_root(jdoc), "contents");
        EXPECT_TRUE(yyjson_is_arr(contents));
        EXPECT_EQ(yyjson_arr_size(contents), static_cast<size_t>(5));
        std::string prev_role;
        size_t ci = 0, cm = 0;
        yyjson_val* item = nullptr;
        yyjson_arr_foreach(contents, ci, cm, item) {
            const char* r = yyjson_get_str(yyjson_obj_get(item, "role"));
            EXPECT_TRUE(r != nullptr);
            if (ci == 0) EXPECT_EQ(std::string(r), std::string("user"));
            EXPECT_TRUE(prev_role != std::string(r));
            prev_role = r;
        }
        yyjson_doc_free(jdoc);

        // Verify model-specific thinkingLevel clamps & caps:
        // gemini-3.8-flash clamps max -> high and off -> low
        greq.model = "gemini-3.8-flash";
        greq.reasoning_effort = "max";
        auto r38_max = proteus::build_provider_http_request(greq);
        EXPECT_TRUE(r38_max.ok());
        EXPECT_TRUE(r38_max.value->body.find("\"thinkingLevel\":\"high\"") != std::string::npos);

        greq.reasoning_effort = "off";
        auto r38_off = proteus::build_provider_http_request(greq);
        EXPECT_TRUE(r38_off.ok());
        EXPECT_TRUE(r38_off.value->body.find("\"thinkingLevel\":\"low\"") != std::string::npos);

        // gemini-4-carbon has no level above high, and its output isn't capped lower than the others'
        greq.model = "gemini-4-carbon";
        greq.reasoning_effort = "max";
        auto r_carbon = proteus::build_provider_http_request(greq);
        EXPECT_TRUE(r_carbon.ok());
        EXPECT_TRUE(r_carbon.value->body.find("\"thinkingLevel\":\"high\"") != std::string::npos);
        EXPECT_TRUE(r_carbon.value->body.find("\"maxOutputTokens\":65536") != std::string::npos);

        // Default effort still enables includeThoughts:true without forcing thinkingLevel
        greq.model = "gemini-4-neon";
        greq.reasoning_effort.clear();
        auto r_def = proteus::build_provider_http_request(greq);
        EXPECT_TRUE(r_def.ok());
        EXPECT_TRUE(r_def.value->body.find("\"includeThoughts\":true") != std::string::npos);
        EXPECT_TRUE(r_def.value->body.find("thinkingLevel") == std::string::npos);
    }

    // 3. Stream decoder: server functionCall.id, text thoughtSignature, thoughtsTokenCount, trailing usage,
    //    promptFeedback blockReason, and SAFETY finishReason
    {
        std::string got_id, got_text_sig, got_fc_sig;
        int64_t got_in = 0, got_out = 0, got_cache = 0;
        proteus::ProviderStreamDecoder dec(proteus::ProviderKind::Gemini,
            [&](const proteus::StreamEvent& ev) {
                if (ev.kind == proteus::StreamEventKind::ToolCallStart) {
                    got_id = ev.tool_id;
                    got_fc_sig = ev.thought_signature;
                } else if (ev.kind == proteus::StreamEventKind::ThinkingSignatureDelta) {
                    got_text_sig = ev.text;
                } else if (ev.kind == proteus::StreamEventKind::Usage) {
                    got_in = ev.input_tokens;
                    got_out = ev.output_tokens;
                    got_cache = ev.cache_read_tokens;
                }
                return true;
            });
        dec.feed(
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Checking\",\"thoughtSignature\":\"tsig_txt\"},{\"functionCall\":{\"id\":\"call_srv_42\",\"name\":\"read\",\"args\":{\"path\":\"x\"}},\"thoughtSignature\":\"tsig_fc\"}]}}]}\n\n"
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":500,\"candidatesTokenCount\":20,\"thoughtsTokenCount\":80,\"cachedContentTokenCount\":400}}\n\n"
            "data: {\"usageMetadata\":{\"promptTokenCount\":500,\"candidatesTokenCount\":25,\"thoughtsTokenCount\":85,\"cachedContentTokenCount\":420}}\n\n");
        dec.finish();
        EXPECT_EQ(got_id, std::string("call_srv_42"));
        EXPECT_EQ(got_text_sig, std::string("tsig_txt"));
        EXPECT_EQ(got_fc_sig, std::string("tsig_fc"));
        EXPECT_EQ(got_in, static_cast<int64_t>(500));
        EXPECT_EQ(got_out, static_cast<int64_t>(110));  // 25 candidates + 85 thoughts
        EXPECT_EQ(got_cache, static_cast<int64_t>(420));

        // promptFeedback blockReason
        std::string block_err;
        proteus::ProviderStreamDecoder bdec(proteus::ProviderKind::Gemini,
            [&](const proteus::StreamEvent& ev) {
                if (ev.kind == proteus::StreamEventKind::Error) block_err = ev.text;
                return true;
            });
        bdec.feed("data: {\"promptFeedback\":{\"blockReason\":\"SAFETY\"}}\n\n");
        bdec.finish();
        EXPECT_TRUE(block_err.find("SAFETY") != std::string::npos);
    }

    // 4. End-to-end mock Gemini server:
    //    (a) 400 unsupported thinkingLevel auto-fallback (xhigh -> high)
    //    (b) MALFORMED_FUNCTION_CALL auto-recovery in AgentLoop
    {
        int port = 0;
        int srv = create_loopback_listener(port);
        EXPECT_TRUE(srv >= 0);
        std::atomic<int> call_num{0};
        std::string req2_body;
        std::string req3_body;
        std::thread server_thr([&]() {
            for (int i = 0; i < 3; ++i) {
                int c = accept_client(srv);
                if (c < 0) break;
                std::string raw = recv_http_request(c);
                int n = ++call_num;
                if (n == 1) {
                    std::string err = R"JSON({"error":{"code":400,"message":"Thinking level XHIGH is not supported for this model."}})JSON";
                    std::string resp =
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: " +
                        std::to_string(err.size()) + "\r\nConnection: close\r\n\r\n" + err;
                    (void)send(c, resp.data(), resp.size(), 0);
                } else if (n == 2) {
                    req2_body = raw;
                    std::string sse =
                        "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"\"}]},\"finishReason\":\"MALFORMED_FUNCTION_CALL\"}]}\n\n";
                    send_sse_response(c, sse);
                } else {
                    req3_body = raw;
                    std::string sse =
                        "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Recovered cleanly!\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":120,\"candidatesTokenCount\":10,\"thoughtsTokenCount\":15,\"cachedContentTokenCount\":90}}\n\n";
                    send_sse_response(c, sse);
                }
                close(c);
            }
            close(srv);
        });

        std::string ws = make_temp_dir("proteus_gemini_rec");
        proteus::HttpClient http;
        proteus::OverlayFS overlay("", "", "");
        proteus::Store store;
        EXPECT_TRUE(store.open(ws + "/gem.db").ok());
        proteus::PermissionEngine perms(&store);
        perms.load_defaults(ws);
        perms.set_yolo(true);
        proteus::ShellTaskManager stasks;

        proteus::AgentConfig acfg;
        acfg.provider = proteus::ProviderKind::Gemini;
        acfg.provider_name = "gemini";
        acfg.base_url = "http://127.0.0.1:" + std::to_string(port);
        acfg.api_key = "test-key";
        acfg.model = "gemini-4-custom";
        acfg.reasoning_effort = "max";
        acfg.workspace_dir = ws;
        acfg.enable_tools = true;
        acfg.enable_instructions = false;

        proteus::AgentLoop agent(acfg, &http, &overlay, &store, &perms, &stasks, nullptr);
        EXPECT_TRUE(agent.init_session().ok());
        auto tr = agent.run_turn("Do the thing", {});
        server_thr.join();
        EXPECT_TRUE(tr.ok());
        EXPECT_EQ(tr.value->final_text, std::string("Recovered cleanly!"));
        EXPECT_EQ(call_num.load(), 3);
        EXPECT_TRUE(req2_body.find("\"thinkingLevel\":\"high\"") != std::string::npos);
        EXPECT_TRUE(req3_body.find("MALFORMED_FUNCTION_CALL") != std::string::npos);
        EXPECT_EQ(tr.value->total_output_tokens, static_cast<int64_t>(25));
        EXPECT_EQ(tr.value->total_cache_read_tokens, static_cast<int64_t>(90));
    }
}

// --- Copilot Perf, Tool Search Compaction, Concurrent Promise.all, Keep-Alive & Hook Parallelism ---

TEST(copilot_perf_and_concurrency_optimizations) {
    // 1. Cautious limits as long as Copilot hasn't reported its own + force_agent_initiator
    EXPECT_EQ(proteus::model_facts("copilot", "gemini-4-neon").max_prompt, static_cast<int64_t>(128000));
    {
        proteus::CompletionRequest req;
        req.provider = proteus::ProviderKind::OpenAIChat;
        req.model = "gemini-4-neon";
        req.base_url = "https://api.individual.githubcopilot.com";
        req.api_key = "tid=abc;proxy-ep=proxy.individual.githubcopilot.com";
        req.omit_v1_prefix = true;
        req.add_copilot_headers = true;
        {
            proteus::Message um;
            um.role = proteus::Role::User;
            um.text = "hello";
            req.messages.push_back(std::move(um));
        }

        auto h_user = proteus::build_provider_http_request(req);
        EXPECT_TRUE(h_user.ok());
        auto find_hdr = [](const proteus::HttpRequest& r, std::string_view key) -> std::string {
            for (const auto& [k, v] : r.headers) {
                if (proteus::to_lower(k) == proteus::to_lower(key)) return v;
            }
            return "";
        };
        EXPECT_EQ(find_hdr(*h_user.value, "X-Initiator"), std::string("user"));
        EXPECT_TRUE(h_user.value->body.find("\"max_tokens\":32768") != std::string::npos);

        req.force_agent_initiator = true;
        auto h_agent = proteus::build_provider_http_request(req);
        EXPECT_TRUE(h_agent.ok());
        EXPECT_EQ(find_hdr(*h_agent.value, "X-Initiator"), std::string("agent"));
    }

    // 2. Copilot /models capabilities.limits parsing + HttpClient::request gzip header
    {
        proteus::clear_provider_auth_caches();
        int srv = socket(AF_INET, SOCK_STREAM, 0);
        EXPECT_TRUE(srv >= 0);
        int opt = 1;
        setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        struct timeval tv {5, 0};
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

        bool saw_gzip_header = false;
        std::thread srv_thr([&]() {
            int c = accept_client(srv);
            if (c >= 0) {
                std::string req_buf;
                char tmp[2048];
                while (req_buf.find("\r\n\r\n") == std::string::npos) {
                    ssize_t n = recv_some(c, tmp, sizeof(tmp));
                    if (n <= 0) break;
                    req_buf.append(tmp, static_cast<size_t>(n));
                }
                saw_gzip_header =
                    proteus::to_lower(req_buf).find("accept-encoding: gzip") != std::string::npos;
                std::string body =
                    R"JSON({"data":[{"id":"gemini-4-neon","supported_endpoints":["/chat/completions"],"capabilities":{"limits":{"max_context_window_tokens":1048576,"max_prompt_tokens":128000,"max_output_tokens":64000}}}]})JSON";
                std::string resp =
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
                    std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
                (void)send(c, resp.data(), resp.size(), 0);
                close(c);
            }
            close(srv);
        });

        proteus::HttpClient http;
        proteus::ProviderConfig pcfg;
        pcfg.auth_mode = "copilot";
        pcfg.base_url = "http://127.0.0.1:" + std::to_string(port);
        pcfg.api_key = "tid=mock;proxy-ep=proxy.individual.githubcopilot.com";
        auto models = proteus::fetch_provider_models(http, nullptr, "copilot", pcfg, false);
        srv_thr.join();

        EXPECT_TRUE(models.ok());
        EXPECT_TRUE(saw_gzip_header);
        auto facts = proteus::model_facts("copilot", "gemini-4-neon");
        EXPECT_EQ(facts.context_window, static_cast<int64_t>(1048576));
        EXPECT_EQ(facts.max_prompt, static_cast<int64_t>(128000));
        EXPECT_EQ(facts.max_output, 64000);
        EXPECT_EQ(proteus::reported_model("copilot", "gemini-4-neon")->endpoints.size(), static_cast<size_t>(1));
        proteus::clear_provider_auth_caches();
        EXPECT_TRUE(!proteus::reported_model("copilot", "gemini-4-neon").has_value());
    }

    // 3. tool_search compact single-line descriptions + session deduplication + verbose mode
    {
        std::string huge_desc =
            "Fetches a Jira issue with extensive multi-paragraph documentation.\n\n"
            "- Supports view presets (compact, evidence, full)\n"
            "- Returns rich HTML or ADF fields\n"
            "- Extra filler text to exceed the 160-character single-line truncation limit by a wide margin so we verify compact trimming cleanly.";
        std::vector<proteus::McpToolInfo> mcp_tools = {
            {"atlassian", "getJiraIssue", huge_desc,
             R"JSON({"type":"object","properties":{"issueKey":{"type":"string"}},"required":["issueKey"]})JSON"},
            {"atlassian", "listJiraIssueComments", "List comments on a Jira issue.",
             R"JSON({"type":"object","properties":{"issueKey":{"type":"string"}},"required":["issueKey"]})JSON"},
        };
        std::set<std::string> seen;
        std::string first = proteus::search_tools_ts_declarations({}, mcp_tools, "jira", "atlassian",
                                                                 15, /*verbose=*/false, &seen);
        EXPECT_TRUE(first.find("mcp.atlassian.getJiraIssue(") != std::string::npos);
        EXPECT_TRUE(first.find("...") != std::string::npos);
        EXPECT_TRUE(first.find("wide margin") == std::string::npos);
        // Exactly 2 lines (no multi-line continuation dumps)
        EXPECT_EQ(std::count(first.begin(), first.end(), '\n'), 2);

        // Second overlapping query deduplicates already-declared tools
        std::string second = proteus::search_tools_ts_declarations({}, mcp_tools, "issue", "atlassian",
                                                                  15, /*verbose=*/false, &seen);
        EXPECT_TRUE(second.find("Already declared earlier") != std::string::npos);
        EXPECT_TRUE(second.find("(args:") == std::string::npos);

        // verbose=true bypasses dedup and returns full description
        std::string full = proteus::search_tools_ts_declarations({}, mcp_tools, "getJiraIssue",
                                                                "atlassian", 15, /*verbose=*/true, &seen);
        EXPECT_TRUE(full.find("wide margin") != std::string::npos);
    }

    // 4. True concurrent Promise.all inside code_exec
    {
        std::atomic<int> in_flight{0};
        std::atomic<int> max_in_flight{0};
        proteus::CodeModeEngine engine(
            nullptr, nullptr,
            [&](const std::string& tool_name, const std::string& args_json,
                const std::string&, const std::function<bool()>&) -> proteus::ToolExecutionResult {
                int cur = in_flight.fetch_add(1) + 1;
                int prev = max_in_flight.load();
                while (cur > prev && !max_in_flight.compare_exchange_weak(prev, cur)) {}
                // Wait until all four calls are in here, so that the result doesn't depend on speed.
                int64_t give_up = proteus::unix_now_ms() + 5000;
                while (max_in_flight.load() < 4 && proteus::unix_now_ms() < give_up) {
                    poll(nullptr, 0, 5);
                }
                in_flight.fetch_sub(1);
                if (tool_name == "mcp__demo__fail") {
                    return {"boom", true, "", "allow"};
                }
                return {"{\"tool\":\"" + tool_name + "\",\"args\":" + args_json + "}", false, "",
                        "allow"};
            });

        auto res = engine.execute(
            "const [a, b, c, d] = await Promise.all([\n"
            "  mcp.demo.one({ n: 1 }),\n"
            "  mcp.demo.two({ n: 2 }),\n"
            "  mcp.demo.three({ n: 3 }),\n"
            "  mcp.demo.fail({}).catch(e => ({ err: e.message })),\n"
            "]);\n"
            "return { nums: [a.args.n, b.args.n, c.args.n], err: d.err };",
            "ses_par", "ce_par");

        EXPECT_TRUE(!res.is_error);
        EXPECT_EQ(res.nested_tool_calls, 4);
        EXPECT_EQ(max_in_flight.load(), 4);
        EXPECT_TRUE(res.output.find("[1,2,3]") != std::string::npos);
        EXPECT_TRUE(res.output.find("boom") != std::string::npos);
    }

    // 5. HookEngine::has_tool_hooks() ignores status-slot-only plugins (like pleroma-status.ts)
    {
        proteus::HookEngine hooks;
        auto st = hooks.load_js_plugin_source(
            "pleroma-status",
            "export default function(agent) { agent.setStatusSlot('pleroma', 'archon:test'); }");
        EXPECT_TRUE(st.ok());
        EXPECT_EQ(hooks.loaded_plugins().size(), static_cast<size_t>(1));
        EXPECT_TRUE(!hooks.has_tool_hooks());

        auto st2 = hooks.load_js_plugin_source(
            "session-only",
            "export default function(agent) { agent.on('SessionStart', () => ({})); }");
        EXPECT_TRUE(st2.ok());
        EXPECT_TRUE(!hooks.has_tool_hooks());

        proteus::ShellHookSpec turn_end_sh;
        turn_end_sh.event = proteus::HookEvent::TurnEnd;
        turn_end_sh.command = "true";
        hooks.add_shell_hook(turn_end_sh);
        EXPECT_TRUE(!hooks.has_tool_hooks());

        auto st3 = hooks.load_js_plugin_source(
            "tool-guard",
            "export default function(agent) { agent.on('PreToolUse', () => ({})); }");
        EXPECT_TRUE(st3.ok());
        EXPECT_TRUE(hooks.has_tool_hooks());
    }

    // 6. Chunked SSE early-abort drains trailing 0\r\n\r\n so keep-alive socket returns to pool
    {
        int srv = socket(AF_INET, SOCK_STREAM, 0);
        EXPECT_TRUE(srv >= 0);
        int opt = 1;
        setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        struct timeval tv {5, 0};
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
            int c = accept_client(srv);
            if (c >= 0) {
                ++accepts;
                for (int r = 0; r < 2; ++r) {
                    std::string buf;
                    char tmp[2048];
                    while (buf.find("\r\n\r\n") == std::string::npos) {
                        ssize_t n = recv_some(c, tmp, sizeof(tmp));
                        if (n <= 0) break;
                        buf.append(tmp, static_cast<size_t>(n));
                    }
                    if (buf.empty()) break;
                    ++reqs;
                    const char* sse_chunked =
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: text/event-stream\r\n"
                        "Transfer-Encoding: chunked\r\n"
                        "Connection: keep-alive\r\n\r\n"
                        "13\r\ndata: {\"ok\":true}\n\n\r\n"
                        "0\r\n\r\n";
                    (void)send(c, sse_chunked, std::strlen(sse_chunked), 0);
                }
                close(c);
            }
            close(srv);
        });

        proteus::HttpClient http;
        proteus::HttpRequest hreq;
        hreq.method = "POST";
        hreq.url = "http://127.0.0.1:" + std::to_string(port) + "/mcp";
        hreq.body = "{}";
        for (int r = 0; r < 2; ++r) {
            bool saw_ok = false;
            auto res = http.request_stream(
                hreq,
                [](const proteus::HttpResponseMeta&) { return true; },
                [&](std::string_view chunk) {
                    if (chunk.find("\"ok\":true") != std::string_view::npos) {
                        saw_ok = true;
                        return false;  // Simulate MCP SseParser stopping on first RPC reply
                    }
                    return true;
                });
            EXPECT_TRUE(res.ok());
            EXPECT_TRUE(saw_ok);
            EXPECT_EQ(http.pooled_connection_count(), static_cast<size_t>(1));
        }
        srv_thr.join();
        EXPECT_EQ(accepts.load(), 1);
        EXPECT_EQ(reqs.load(), 2);
    }

    // 7. PermissionEngine serializes concurrent interactive prompts & re-evaluates AllowSession
    {
        proteus::PermissionEngine perms;
        perms.set_mode(proteus::ApprovalMode::Ask);
        std::atomic<int> prompt_calls{0};
        perms.set_ask_callback([&](const proteus::PermissionRequest&) {
            prompt_calls.fetch_add(1);
            poll(nullptr, 0, 50);
            return proteus::ApprovalResult{proteus::UserApproval::AllowSession, ""};
        });
        proteus::PermissionRequest preq{"mcp:atlassian:getJiraIssue", "atlassian/getJiraIssue",
                                        "Call MCP tool", "{}"};
        proteus::PermissionDecision d1, d2;
        std::thread t1([&]() { d1 = perms.check(preq); });
        std::thread t2([&]() { d2 = perms.check(preq); });
        t1.join();
        t2.join();
        EXPECT_TRUE(d1.allowed);
        EXPECT_TRUE(d2.allowed);
        EXPECT_EQ(prompt_calls.load(), 1);
    }
}

// --- A Request That May Already Have Run Is Not Sent Again ---

TEST(http_timeout_is_not_resent) {
    int port = 0;
    int srv = create_loopback_listener(port);
    EXPECT_TRUE(srv >= 0);

    std::mutex mu;
    std::vector<std::string> seen;  // the path of every request that reached the server
    std::atomic<bool> stop{false};
    std::vector<std::thread> conns;
    auto count = [&](const std::string& path) {
        std::lock_guard<std::mutex> lk(mu);
        return std::count(seen.begin(), seen.end(), path);
    };
    auto serve = [&](int c) {
        while (true) {
            std::string raw = recv_http_request(c);
            size_t sp = raw.find(' ');
            if (sp == std::string::npos) break;
            std::string path = raw.substr(sp + 1, raw.find(' ', sp + 1) - sp - 1);
            {
                std::lock_guard<std::mutex> lk(mu);
                seen.push_back(path);
            }
            if (path == "/slow") {
                while (!stop.load()) usleep(10000);
                break;
            }
            if (path == "/late") usleep(400 * 1000);
            if (path == "/closes" && count(path) == 1) break;
            if (path == "/resets" && count(path) == 1) {
                struct linger lg {1, 0};
                setsockopt(c, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
                break;
            }
            const char* ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
            (void)send(c, ok, std::strlen(ok), 0);
        }
        close(c);
    };
    std::thread acceptor([&]() {
        while (!stop.load()) {
            struct pollfd pfd {srv, POLLIN, 0};
            if (poll(&pfd, 1, 50) <= 0) continue;
            int c = accept(srv, nullptr, nullptr);
            if (c >= 0) conns.emplace_back(serve, c);
        }
        close(srv);
    });

    proteus::HttpClient http;
    auto post = [&](const std::string& path, int timeout_ms, bool with_cancel, int connect_timeout_ms = 120000) {
        proteus::HttpRequest req;
        req.method = "POST";
        req.url = "http://127.0.0.1:" + std::to_string(port) + path;
        req.body = R"({"charge_card":1})";
        req.timeout_ms = timeout_ms;
        req.connect_timeout_ms = connect_timeout_ms;
        if (with_cancel) req.should_cancel = []() { return false; };  // reads wait in poll()
        return http.request(req);
    };

    struct Case {
        const char* path;
        bool with_cancel;
        bool ok;
        int requests;
    };
    // No answer in time: the server may still be working on the request, so it is sent once.
    // Connection closed without a word: it was stale, so the request is sent again on a new one.
    const Case cases[] = {
        {"/slow", false, false, 1},
        {"/slow", true, false, 2},  // one more than after the first case
        {"/closes", false, true, 2},
        {"/resets", true, true, 2},
    };
    std::string failed;
    for (const auto& tc : cases) {
        bool warm = post("/warm", 3000, false).ok() && http.pooled_connection_count() == 1;
        auto res = post(tc.path, tc.ok ? 3000 : 300, tc.with_cancel);
        usleep(50000);
        bool timed_out = !res.ok() && res.error->message.find("timed out") != std::string::npos;
        if (!warm || res.ok() != tc.ok || count(tc.path) != tc.requests || (!tc.ok && !timed_out)) {
            failed += std::string(tc.path) + ": " + (res.ok() ? "ok" : res.error->message) + ", " +
                      std::to_string(count(tc.path)) + " request(s)\n";
        }
    }
    // The limit for connecting doesn't apply to the answer, which can take longer.
    for (const bool with_cancel : {false, true}) {
        http.clear_connection_pool();
        const auto res = post("/late", 3000, with_cancel, 200);
        if (!res.ok()) failed += "/late: " + res.error->message + "\n";
    }

    stop.store(true);
    acceptor.join();
    http.clear_connection_pool();
    for (auto& t : conns) t.join();
    if (!failed.empty()) std::fprintf(stderr, "%s", failed.c_str());
    EXPECT_TRUE(failed.empty());
}

}  // namespace
