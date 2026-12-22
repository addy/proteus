// The models: what Proteus knows about them, the requests that follow from it, and replies that
// aren't answers.
#include "mock_model.hpp"

#include "core/agent_loop.hpp"
#include "llm/model_facts.hpp"
#include "llm/provider.hpp"
#include "llm/provider_auth.hpp"
#include "overlay/overlay.hpp"
#include "tui/tui_app.hpp"

#include "sqlite3.h"
#include "yyjson.h"

#include <cstdint>
#include <cstdlib>
#include <map>
#include <string>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

using proteus::Effort;
using ApiKind = proteus::ProviderKind;

constexpr ApiKind kAllApis[] = {ApiKind::Anthropic, ApiKind::OpenAIChat, ApiKind::OpenAIResponses, ApiKind::Gemini};

// The value at a path such as "tools.0.name", written as JSON. Empty if there is none.
std::string json_at(const std::string& json, const std::string& path) {
    yyjson_doc* doc = yyjson_read(json.data(), json.size(), 0);
    yyjson_val* v = doc ? yyjson_doc_get_root(doc) : nullptr;
    for (size_t pos = 0; v && pos <= path.size();) {
        const size_t dot = std::min(path.find('.', pos), path.size());
        const std::string key = path.substr(pos, dot - pos);
        v = yyjson_is_arr(v) ? yyjson_arr_get(v, static_cast<size_t>(std::atoi(key.c_str()))) : yyjson_obj_get(v, key.c_str());
        pos = dot + 1;
    }
    std::string out;
    if (v) {
        size_t len = 0;
        char* raw = yyjson_val_write(v, 0, &len);
        if (raw) out.assign(raw, len);
        std::free(raw);
    }
    if (doc) yyjson_doc_free(doc);
    return out;
}

std::string header_of(const proteus::HttpRequest& req, const std::string& name) {
    for (const auto& [key, value] : req.headers) {
        if (proteus::to_lower(key) == name) return value;
    }
    return "";
}

std::string json_http(const std::string& status, const std::string& body) {
    return "HTTP/1.1 " + status + "\r\nContent-Type: application/json\r\nContent-Length: " + std::to_string(body.size()) +
           "\r\nConnection: close\r\n\r\n" + body;
}

// The events of a reply in each protocol: a text, a complete tool call, and the end with the
// provider's stop reason.
std::string sse_event(const std::string& json) { return "data: " + json + "\n\n"; }

std::string wire_text(ApiKind kind, const std::string& quoted) {
    switch (kind) {
        case ApiKind::Anthropic:
            return sse_event(R"({"type":"content_block_delta","delta":{"type":"text_delta","text":)" + quoted + "}}");
        case ApiKind::OpenAIChat: return sse_event(R"({"choices":[{"delta":{"content":)" + quoted + "}}]}");
        case ApiKind::OpenAIResponses: return sse_event(R"({"type":"response.output_text.delta","delta":)" + quoted + "}");
        case ApiKind::Gemini: return sse_event(R"({"candidates":[{"content":{"parts":[{"text":)" + quoted + "}]}}]}");
    }
    return "";
}

std::string wire_call(ApiKind kind, const std::string& name, const std::string& args) {
    const std::string n = json_quote(name), a = json_quote(args);
    switch (kind) {
        case ApiKind::Anthropic:
            return sse_event(R"({"type":"content_block_start","content_block":{"type":"tool_use","id":"c1","name":)" + n + "}}") +
                   sse_event(R"({"type":"content_block_delta","delta":{"type":"input_json_delta","partial_json":)" + a + "}}") +
                   sse_event(R"({"type":"content_block_stop"})");
        case ApiKind::OpenAIChat:
            return sse_event(R"({"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":)" + n +
                             ",\"arguments\":" + a + "}}]}}]}");
        case ApiKind::OpenAIResponses:
            return sse_event(R"({"type":"response.output_item.added","item":{"type":"function_call","call_id":"c1","name":)" + n + "}}") +
                   sse_event(R"({"type":"response.function_call_arguments.done","arguments":)" + a + "}");
        case ApiKind::Gemini:
            return sse_event(R"({"candidates":[{"content":{"parts":[{"functionCall":{"id":"c1","name":)" + n + ",\"args\":" +
                             args + "}}]}}]}");
    }
    return "";
}

std::string wire_end(ApiKind kind) {
    switch (kind) {
        case ApiKind::Anthropic: return sse_event(R"({"type":"message_delta","delta":{"stop_reason":"end_turn"}})");
        case ApiKind::OpenAIChat: return sse_event(R"({"choices":[{"delta":{},"finish_reason":"stop"}]})");
        case ApiKind::OpenAIResponses: return sse_event(R"({"type":"response.completed","response":{"status":"completed"}})");
        case ApiKind::Gemini: return sse_event(R"({"candidates":[{"finishReason":"STOP"}]})");
    }
    return "";
}

// The end of a reply that the output limit cut off.
std::string wire_cut(ApiKind kind) {
    switch (kind) {
        case ApiKind::Anthropic: return sse_event(R"({"type":"message_delta","delta":{"stop_reason":"max_tokens"}})");
        case ApiKind::OpenAIChat: return sse_event(R"({"choices":[{"delta":{},"finish_reason":"length"}]})");
        case ApiKind::OpenAIResponses:
            return sse_event(R"({"type":"response.incomplete","response":{"incomplete_details":{"reason":"max_output_tokens"}}})");
        case ApiKind::Gemini: return sse_event(R"({"candidates":[{"finishReason":"MAX_TOKENS"}]})");
    }
    return "";
}

std::string wire_answer(ApiKind kind, const std::string& text) {
    return sse_http(wire_text(kind, json_quote(text)) + wire_end(kind));
}

// Points an agent at a provider like `proteus --provider <name>` does, with the bundled config.json and the one
// in `user_dir`.
void choose_provider(proteus::AgentConfig& agent, const std::string& provider, const proteus::ProviderConfig& flags = {},
                     const std::string& user_dir = "") {
    const auto cfg = proteus::OverlayFS("/zip", user_dir, "").load_config();
    const std::string name = proteus::find_provider(*cfg.value, provider).value.value_or("");
    proteus::use_provider(agent, name, proteus::provider_settings(*cfg.value, name, flags));
}

proteus::AgentConfig agent_config_for(const std::string& provider, const proteus::ProviderConfig& flags = {},
                                      const std::string& user_dir = "") {
    proteus::AgentConfig agent;
    choose_provider(agent, provider, flags, user_dir);
    return agent;
}

// The first request of a session, for a given agent.
proteus::CompletionRequest first_request(const proteus::AgentConfig& agent, const std::string& effort = "") {
    proteus::CompletionRequest req = proteus::request_with_settings(agent);
    req.reasoning_effort = effort;
    req.system_prompt = "SYSTEM";
    req.prompt_cache_key = "ses_1";
    req.tools = {proteus::ToolSpec{"read", "Read a file", R"({"type":"object"})"}};
    proteus::Message msg;
    msg.text = "hi";
    req.messages.push_back(msg);
    return req;
}

std::string first_body(const std::string& provider, const std::string& model, const std::string& effort,
                       const std::string& api_mode = "", const std::string& base_url = "") {
    proteus::ProviderConfig flags;
    flags.model = model;
    flags.api_mode = api_mode;
    flags.base_url = base_url;
    auto http = proteus::build_provider_http_request(first_request(agent_config_for(provider, flags), effort));
    CHECK_CASE(http.ok(), "no request for " + provider + " " + model);
    return http.ok() ? http.value->body : "";
}

TEST(model_facts_are_found_by_every_name) {
    using proteus::model_facts;

    // With a date, a vendor, a region or Copilot's dots, a model is still the same one.
    const std::pair<const char*, const char*> same[] = {
        {"claude-opus-5-6", "us.anthropic.claude-opus-5-6-20261221-v1:0"},
        {"claude-opus-5-5", "anthropic.claude-opus-5-5"},
        {"claude-opus-4-6", "claude-opus-4.6"},
        {"claude-haiku-4-5", "claude-haiku-4-5-20251001"},
        {"claude-haiku-4-5", "claude-haiku-4-5@20251001"},
        {"gpt-6.2-sol", "openai/gpt-6.2-sol"},
        {"gpt-6.3-astra", "openai.gpt-6.3-astra"},
        {"gpt-5.4", "gpt-5.4-2026-03-05"},
        {"gpt-5.6-sol", "gpt-5.6"},
        {"gemini-3.8-flash", "models/Gemini-3.8-Flash "},
        {"gemini-3.8-flash", "gemini-2.5-pro"},  // Google answers with the newer model
    };
    for (const auto& [name, other] : same) {
        const auto a = model_facts("x", name), b = model_facts("x", other);
        CHECK_CASE(a.known && b.known && a.prices.input == b.prices.input && a.max_prompt == b.max_prompt &&
                       a.efforts == b.efforts && a.room == b.room,
                   std::string("the same model: ") + other);
    }
    for (const char* other : {"claude-opus-5-60", "gpt-5.4-mega", "gpt-6.2", "claude", "mock", ""}) {
        CHECK_CASE(!model_facts("x", other).known, std::string("not in the table: ") + other);
    }
    CHECK_CASE(model_facts("x", "claude-opus-5").prices.input == 5 && model_facts("x", "claude-opus-5-6").prices.input == 4,
               "similar names stay apart");

    // How long a conversation gets. 85% of that is where it is compacted.
    struct Case {
        const char *provider, *model;
        int64_t window, prompt, room;
        int max_output, cache_seconds;
    };
    const Case cases[] = {
        {"anthropic", "claude-opus-5-6", 1000000, 1000000, 235000, 128000, 300},
        {"anthropic", "claude-haiku-5-5", 1000000, 1000000, 88000, 128000, 300},  // five times the price above 100K
        {"anthropic", "claude-haiku-4-5", 200000, 200000, 200000, 64000, 300},
        {"openai", "gpt-6.2-sol", 1050000, 922000, 235000, 128000, 1800},
        {"gemini", "gemini-3.8-flash", 1048576, 1048576, 1048576, 65536, 300},
        {"gemini", "gemini-3.1-pro-preview", 1048576, 1048576, 176000, 65536, 300},  // more expensive above 200K
        // Not in the table: values that no model of the family is below.
        {"openai", "mock", 128000, 128000, 128000, 0, 300},
        {"anthropic", "claude-next-7", 200000, 200000, 200000, 0, 300},
        // Copilot, before it has reported its own limits.
        {"copilot", "claude-opus-5-6", 128000, 128000, 128000, 0, 300},
    };
    for (const Case& c : cases) {
        const auto f = model_facts(c.provider, c.model);
        CHECK_CASE(f.context_window == c.window && f.max_prompt == c.prompt && f.room == c.room &&
                       f.max_output == c.max_output && f.cache_seconds == c.cache_seconds,
                   std::string("limits of ") + c.model + ": " + std::to_string(f.max_prompt) + ", " +
                       std::to_string(f.room) + ", " + std::to_string(f.max_output));
    }

    // Copilot's list can leave a limit out. Then the cautious one stays.
    proteus::ReportedModel report;
    for (const int64_t prompt : {int64_t{0}, int64_t{264000}}) {
        report.max_prompt = prompt;
        proteus::remember_reported_model("copilot", "claude-opus-5-6", report);
        const auto f = model_facts("copilot", "claude-opus-5-6");
        CHECK_CASE(f.max_prompt == (prompt > 0 ? prompt : 128000) && f.default_output == 32768 && f.max_output == 0 &&
                       !f.accepts(proteus::Effort::Max),
                   "Copilot's list with a prompt limit of " + std::to_string(prompt) + ": " + std::to_string(f.max_prompt) + ", " +
                       std::to_string(f.default_output));
    }
    proteus::forget_reported_models();

    // Prices: long prompts cost more, for the whole request, and so does OpenAI on Bedrock.
    const auto near = [](double a, double b) { return a - b < 1e-9 && b - a < 1e-9; };
    const auto sol = model_facts("openai", "gpt-6.2-sol");
    CHECK_CASE(prices_for_prompt(sol, 272000).input == 2 && prices_for_prompt(sol, 272001).input == 4 &&
                   prices_for_prompt(sol, 272001).cache_read == 0.2 && prices_for_prompt(sol, 272001).output == 15,
               "the price of a long prompt");
    CHECK_CASE(near(model_facts("bedrock-mantle", "openai.gpt-6.3-astra").prices.output, 44), "the price on Bedrock");
}

TEST(default_models_get_a_complete_request) {
    struct Case {
        const char *provider, *url, *auth_header, *auth, *body;
    };
    const Case cases[] = {
        {"anthropic", "https://api.anthropic.com/v1/messages", "x-api-key", "KEY",
         R"({"model":"claude-opus-5-6","thinking":{"type":"adaptive","display":"summarized"},"max_tokens":128000,"stream":true,)"
         R"("system":[{"type":"text","text":"SYSTEM","cache_control":{"type":"ephemeral"}}],)"
         R"("tools":[{"name":"read","description":"Read a file","input_schema":{"type":"object"},"cache_control":{"type":"ephemeral"}}],)"
         R"("messages":[{"role":"user","content":[{"type":"text","text":"hi","cache_control":{"type":"ephemeral"}}]}]})"},
        {"openai", "https://api.openai.com/v1/responses", "authorization", "Bearer KEY",
         R"({"model":"gpt-6.2-sol","stream":true,"store":false,"prompt_cache_key":"ses_1",)"
         R"("include":["reasoning.encrypted_content"],"parallel_tool_calls":true,)"
         R"("tools":[{"type":"function","name":"read","description":"Read a file","parameters":{"type":"object"},"strict":false}],)"
         R"("input":[{"role":"developer","content":"SYSTEM"},{"role":"user","content":"hi"}]})"},
        {"gemini", "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.8-flash:streamGenerateContent?alt=sse",
         "x-goog-api-key", "KEY",
         R"({"system_instruction":{"parts":[{"text":"SYSTEM"}]},)"
         R"("tools":[{"function_declarations":[{"name":"read","description":"Read a file","parametersJsonSchema":{"type":"object"}}]}],)"
         R"("toolConfig":{"functionCallingConfig":{"mode":"VALIDATED"}},"contents":[{"role":"user","parts":[{"text":"hi"}]}],)"
         R"("generationConfig":{"maxOutputTokens":65536,"thinkingConfig":{"includeThoughts":true}}})"},
        {"bedrock-mantle", "https://bedrock-mantle.us-east-1.api.aws/openai/v1/responses", "authorization", "Bearer KEY",
         R"({"model":"openai.gpt-6.3-astra","stream":true,"store":false,"prompt_cache_key":"ses_1",)"
         R"("include":["reasoning.encrypted_content"],"max_output_tokens":32768,"parallel_tool_calls":true,)"
         R"("tools":[{"type":"function","name":"read","description":"Read a file","parameters":{"type":"object"},"strict":false}],)"
         R"("input":[{"role":"developer","content":"SYSTEM"},{"role":"user","content":"hi"}]})"},
    };
    for (const Case& c : cases) {
        proteus::ProviderConfig flags;
        flags.api_key = "KEY";
        const auto agent = agent_config_for(c.provider, flags);
        const auto req = proteus::build_provider_http_request(first_request(agent));
        CHECK_CASE(req.ok() && req.value->url == c.url, std::string(c.provider) + ": address " + (req.ok() ? req.value->url : ""));
        CHECK_CASE(req.ok() && header_of(*req.value, c.auth_header) == c.auth, std::string(c.provider) + ": key");
        CHECK_CASE(req.ok() && header_of(*req.value, "content-type") == "application/json", std::string(c.provider) + ": content type");
        CHECK_CASE(req.ok() && (std::string(c.provider) != "anthropic" || header_of(*req.value, "anthropic-version") == "2023-06-01"),
                   std::string(c.provider) + ": version");
        CHECK_CASE(req.ok() && req.value->body == c.body, std::string(c.provider) + ": body " + (req.ok() ? req.value->body : ""));

        // Without the bundled config.json, the defaults are the same.
        const auto bare = proteus::OverlayFS("", "", "").load_config();
        proteus::AgentConfig fallback;
        proteus::use_provider(fallback, c.provider, proteus::provider_settings(*bare.value, c.provider, flags));
        const auto same = proteus::build_provider_http_request(first_request(fallback));
        CHECK_CASE(same.ok() && req.ok() && same.value->url == req.value->url && same.value->body == req.value->body,
                   std::string(c.provider) + ": the same without config.json");
    }

    // Copilot's address and key come from its login, so this request goes to a server.
    ScriptedServer server({wire_answer(ApiKind::OpenAIResponses, "hello")});
    proteus::ProviderConfig flags;
    flags.base_url = server.url();
    flags.api_key = "tid=mock;proxy-ep=proxy.individual.githubcopilot.com";
    const auto st = proteus::stream_completion(proteus::HttpClient(), first_request(agent_config_for("copilot", flags)), {});
    const std::string head = proteus::to_lower(server.head(0));
    CHECK_CASE(st.ok() && head.starts_with("post /responses ") && head.find("authorization: bearer " + flags.api_key) != std::string::npos &&
                   head.find("copilot-integration-id: vscode-chat") != std::string::npos && head.find("x-initiator: user") != std::string::npos,
               "copilot: address, key and headers: " + head);
    CHECK_CASE(server.body(0) ==
                   R"({"model":"gpt-6.1-sol","stream":true,"store":false,"prompt_cache_key":"ses_1",)"
                   R"("include":["reasoning.encrypted_content"],"max_output_tokens":32768,"parallel_tool_calls":true,)"
                   R"("tools":[{"type":"function","name":"read","description":"Read a file","parameters":{"type":"object"},"strict":false}],)"
                   R"("input":[{"role":"system","content":"SYSTEM"},{"role":"user","content":"hi"}]})",
               "copilot: body " + server.body(0));
}

TEST(the_api_follows_provider_and_address) {
    using proteus::choose_api;
    struct Case {
        const char *provider, *mode, *base_url, *model;
        ApiKind expect;
    };
    const Case cases[] = {
        {"openai", "", "", "gpt-6.2-sol", ApiKind::OpenAIResponses},
        {"openai", "auto", "https://api.openai.com/v1", "gpt-6.2-sol", ApiKind::OpenAIResponses},
        {"openai", "", "https://EU.api.openai.com", "gpt-6.2-sol", ApiKind::OpenAIResponses},
        {"openai", "", "http://127.0.0.1:8080/v1", "gpt-6.2-sol", ApiKind::OpenAIChat},
        {"openai", "", "https://api.openai.com.example.org", "gpt-6.2-sol", ApiKind::OpenAIChat},
        {"openai", "chat", "", "gpt-6.2-sol", ApiKind::OpenAIChat},  // what the user asks for wins
        {"openai", "responses", "http://127.0.0.1:8080/v1", "local", ApiKind::OpenAIResponses},
        {"openai-responses", "", "http://127.0.0.1:8080/v1", "local", ApiKind::OpenAIResponses},
        {"openai-responses", "chat", "", "gpt-6.2-sol", ApiKind::OpenAIChat},
        {"openai-chat", "", "", "gpt-6.2-sol", ApiKind::OpenAIChat},
        {"my-server", "", "http://127.0.0.1:8080/v1", "local", ApiKind::OpenAIChat},
        {"my-server", "anthropic", "http://127.0.0.1:8080", "local", ApiKind::Anthropic},
        {"bedrock-mantle", "", "", "openai.gpt-6.3-astra", ApiKind::OpenAIResponses},
        {"bedrock-mantle", "", "", "anthropic.claude-opus-5-5", ApiKind::Anthropic},
        {"bedrock-mantle", "chat", "", "openai.gpt-6.3-astra", ApiKind::OpenAIChat},
        {"anthropic", "chat", "", "claude-opus-5-6", ApiKind::Anthropic},  // has only its own
        {"gemini", "chat", "", "gemini-3.8-flash", ApiKind::Gemini},
        // Entries of config.json that are called like this
        {"claude", "", "http://127.0.0.1:8080", "local", ApiKind::Anthropic},
        {"claude", "chat", "http://127.0.0.1:8080/v1", "local", ApiKind::OpenAIChat},
        {"google", "", "http://127.0.0.1:8080", "local", ApiKind::Gemini},
    };
    for (const Case& c : cases) {
        const ApiKind got = choose_api(c.provider, c.mode, c.base_url, c.model);
        CHECK_CASE(got == c.expect, std::string(c.provider) + " " + c.mode + " " + c.base_url + " " + c.model + ": " +
                                        proteus::provider_kind_name(got));
    }

    using proteus::is_official_address;
    CHECK_CASE(is_official_address(ApiKind::Anthropic, "https://api.anthropic.com/v1/") && is_official_address(ApiKind::Gemini, "") &&
                   !is_official_address(ApiKind::Anthropic, "http://127.0.0.1:8080") && !is_official_address(ApiKind::Gemini, "https://api.anthropic.com"),
               "a provider's own address");

    // `openai-responses` uses the settings of `openai`, but not the API that is chosen there.
    std::string dir = make_temp_dir("proteus_api_mode");
    write_file_str(dir + "/config.json", R"({"providers":{"openai":{"api_mode":"chat","model":"gpt-6-luna"}}})");
    CHECK_CASE(agent_config_for("openai", {}, dir).provider == ApiKind::OpenAIChat, "api_mode in config.json");
    const auto responses = agent_config_for("openai-responses", {}, dir);
    CHECK_CASE(responses.provider == ApiKind::OpenAIResponses && responses.model == "gpt-6-luna", "openai-responses with api_mode chat for openai");

    // Claude on Bedrock has a path of its own, whatever the configured address ends with.
    for (const char* base : {"", "https://bedrock-mantle.eu-west-1.api.aws/openai/v1", "https://bedrock-mantle.eu-west-1.api.aws/v1/",
                             "https://bedrock-mantle.eu-west-1.api.aws", "https://bedrock-mantle.eu-west-1.api.aws/anthropic",
                             "https://bedrock-mantle.eu-west-1.api.aws/anthropic/v1"}) {
        proteus::ProviderConfig flags;
        flags.model = "anthropic.claude-opus-5-5";
        flags.base_url = base;
        const auto req = proteus::build_provider_http_request(first_request(agent_config_for("bedrock-mantle", flags)));
        CHECK_CASE(req.ok() && req.value->url.ends_with(".api.aws/anthropic/v1/messages"), std::string("Claude on Bedrock: ") + base);
    }
}

TEST(effort_is_sent_as_the_model_takes_it) {
    struct Case {
        const char *provider, *model, *effort, *path, *expect;
    };
    const char* const kNone = "";
    const Case cases[] = {
        // Claude: adaptive thinking and a level. Where thinking can't be turned off, `off` is the lowest level.
        {"anthropic", "claude-opus-5-6", "", "output_config", kNone},
        {"anthropic", "claude-opus-5-6", "off", "output_config", R"({"effort":"low"})"},
        {"anthropic", "claude-opus-5-6", "off", "thinking", R"({"type":"adaptive","display":"summarized"})"},
        {"anthropic", "claude-opus-5-6", "xhigh", "output_config", R"({"effort":"xhigh"})"},
        {"anthropic", "claude-opus-5-6", "max", "output_config", R"({"effort":"max"})"},
        {"anthropic", "claude-opus-4-8", "off", "thinking", R"({"type":"disabled"})"},
        {"anthropic", "claude-opus-4-8", "off", "output_config", kNone},
        {"anthropic", "claude-opus-4-6", "xhigh", "output_config", R"({"effort":"high"})"},  // has no xhigh
        {"anthropic", "claude-opus-4-6", "max", "output_config", R"({"effort":"max"})"},
        {"anthropic", "claude-next-7", "max", "output_config", R"({"effort":"high"})"},  // not in the table
        {"anthropic", "claude-haiku-4-5", "high", "thinking", R"({"type":"enabled","budget_tokens":12288})"},
        {"anthropic", "claude-haiku-4-5", "high", "output_config", kNone},
        {"anthropic", "claude-haiku-4-5", "off", "thinking", kNone},
        {"anthropic", "claude-haiku-4-5", "", "thinking", kNone},
        // OpenAI
        {"openai", "gpt-6.2-sol", "max", "reasoning", R"({"effort":"max","summary":"auto"})"},
        {"openai", "gpt-6.2-sol", "off", "reasoning", R"({"effort":"low","summary":"auto"})"},
        {"openai", "gpt-6.2-sol", "", "reasoning", kNone},
        {"openai", "gpt-6-luna", "off", "reasoning", R"({"effort":"none"})"},
        {"openai", "gpt-6-luna", "off", "include", kNone},
        {"openai", "gpt-5.5", "max", "reasoning.effort", R"("xhigh")"},  // has no max
        {"openai", "gpt-4.1", "high", "reasoning", kNone},               // doesn't reason
        {"openai", "gpt-4.1", "high", "include", kNone},
        // Gemini
        {"gemini", "gemini-4-carbon", "max", "generationConfig.thinkingConfig.thinkingLevel", R"("high")"},
        {"gemini", "gemini-4-neon", "max", "generationConfig.thinkingConfig.thinkingLevel", R"("xhigh")"},
        {"gemini", "gemini-3.6-flash", "off", "generationConfig.thinkingConfig", R"({"thinkingLevel":"minimal"})"},
        {"gemini", "gemini-3.8-flash", "off", "generationConfig.thinkingConfig", R"({"thinkingLevel":"low"})"},
        {"gemini", "gemini-2.5-flash-lite", "off", "generationConfig.thinkingConfig", kNone},
        {"gemini", "gemini-2.5-flash-lite", "high", "generationConfig.thinkingConfig", R"({"thinkingBudget":12288,"includeThoughts":true})"},
        // Other models behind Anthropic's API, which always needs a limit
        {"anthropic", "gpt-6.2-sol", "", "max_tokens", "128000"},
        {"anthropic", "gpt-6.2-sol", "high", "thinking", R"({"type":"enabled","budget_tokens":12288})"},
        {"anthropic", "gpt-6.2-sol", "off", "thinking", kNone},
        {"anthropic", "gpt-9", "", "max_tokens", "16384"},
    };
    for (const Case& c : cases) {
        const std::string mode = std::string(c.provider) == "openai" ? "responses" : "";
        const std::string got = json_at(first_body(c.provider, c.model, c.effort, mode), c.path);
        CHECK_CASE(got == c.expect, std::string(c.model) + " at \"" + c.effort + "\", " + c.path + ": " + got);
    }

    // Chat Completions: fewer levels, and `max_completion_tokens` for OpenAI's models. With tools, some
    // of them must not reason at all.
    const auto chat = [](const char* model, const char* effort, const char* path, const char* url = "") {
        return json_at(first_body("openai", model, effort, "chat", url), path);
    };
    const char* const kLocal = "http://127.0.0.1:8080/v1";
    CHECK_CASE(chat("gpt-6-luna", "", "reasoning_effort") == R"("none")", "tools and reasoning in Chat");
    CHECK_CASE(chat("gpt-6.2-sol", "max", "reasoning_effort") == R"("xhigh")", "max in Chat");
    CHECK_CASE(chat("local", "max", "reasoning_effort", kLocal) == R"("high")", "max on another server");
    CHECK_CASE(chat("local", "off", "reasoning_effort", kLocal).empty(), "off on another server");
    CHECK_CASE(chat("local", "", "max_tokens", kLocal) == "16384", "output limit on another server");
    CHECK_CASE(chat("local", "high", "max_tokens", kLocal) == "32768", "output limit that also covers reasoning");
    proteus::ProviderConfig flags;
    flags.api_mode = "chat";
    flags.max_tokens = 5000;
    const auto limited = proteus::build_provider_http_request(first_request(agent_config_for("openai", flags)));
    CHECK_CASE(limited.ok() && json_at(limited.value->body, "max_completion_tokens") == "5000" &&
                   json_at(limited.value->body, "max_tokens").empty(),
               "the name of the output limit in Chat at OpenAI");

    // OpenAI can refuse summaries of the reasoning until it has verified an organization.
    ScriptedServer server({json_http("400 Bad Request", R"({"error":{"message":"Your organization must be verified to generate reasoning summaries."}})"),
                           wire_answer(ApiKind::OpenAIResponses, "fine")});
    AgentRig rig("proteus_no_summary", server.url());
    rig.cfg.provider = ApiKind::OpenAIResponses;
    rig.cfg.model = "gpt-6.2-sol";
    rig.cfg.reasoning_effort = "high";
    CHECK_CASE(rig.agent()->run_turn("hi", {}).ok() && json_at(server.body(0), "reasoning") == R"({"effort":"high","summary":"auto"})" &&
                   json_at(server.body(1), "reasoning") == R"({"effort":"high"})",
               "without summaries: " + json_at(server.body(1), "reasoning"));
}

TEST(tui_shows_what_the_model_takes) {
    AgentRig rig("proteus_tui_effort", "http://127.0.0.1:9");
    rig.cfg.provider = ApiKind::Anthropic;
    rig.cfg.provider_name = "anthropic";
    rig.cfg.model = "claude-opus-4-6";  // has max, but no xhigh
    auto agent = rig.agent();
    proteus::tui::TuiContext ctx;
    ctx.agent = agent.get();
    ctx.overlay = &rig.overlay;
    ctx.permissions = &rig.perms;
    proteus::tui::TuiApp app(ctx);
    const auto send = [&](const std::string& command) {
        proteus::tui::InputEvent ev;
        ev.kind = proteus::tui::InputEvent::Kind::Paste;
        ev.text = command;
        (void)app.handle_event(ev);
        ev.kind = proteus::tui::InputEvent::Kind::Key;
        ev.key = proteus::tui::KeyCode::Enter;
        ev.text.clear();
        (void)app.handle_event(ev);
    };
    const auto last_notice = [&]() { return app.items().empty() ? std::string() : app.items().back().text; };

    send("/effort xhigh");
    CHECK_CASE(last_notice() == "Reasoning effort set to xhigh (this model gets high)", "a level the model doesn't have: " + last_notice());
    send("/effort max");
    CHECK_CASE(last_notice() == "Reasoning effort set to max", "a level it has: " + last_notice());
    agent->set_model("mock");
    send("/effort off");
    CHECK_CASE(last_notice().find("none is sent") != std::string::npos, "a level that nobody knows: " + last_notice());
    agent->set_model("claude-opus-4-6");
    send("/provider antropic");
    CHECK_CASE(last_notice().starts_with("Unknown provider: antropic. ") && agent->config().provider_name == "anthropic",
               "an unknown provider: " + last_notice());
    send("/effort");
    proteus::tui::CellBuffer buf(120, 36);
    app.render_frame(buf, 120, 36);
    CHECK_CASE(buffer_contains(buf, "The model's default (high)") && buffer_contains(buf, "Maximum reasoning budget") &&
                   !buffer_contains(buf, "Deeper reasoning for long, hard tasks"),  // xhigh
               "the picker shows the levels of the model");
}

TEST(configured_limits_win) {
    std::string dir = make_temp_dir("proteus_limits");
    write_file_str(dir + "/config.json",
                   R"({"max_tokens":9000,"context_window":300000,"providers":{"anthropic":{"context_window":50000,"max_tokens":7000}}})");
    auto model_of = [](const proteus::AgentConfig& cfg) {
        return proteus::AgentLoop(cfg, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr).model();
    };
    const auto claude = model_of(agent_config_for("anthropic", {}, dir));
    CHECK_CASE(claude.max_prompt == 50000 && claude.room == 50000 && claude.default_output == 7000, "limits of the provider");
    const auto gpt = model_of(agent_config_for("openai", {}, dir));
    CHECK_CASE(gpt.max_prompt == 300000 && gpt.room == 300000 && gpt.default_output == 9000, "limits for all providers");

    // A flag wins over both, and it stays when the provider changes.
    proteus::ProviderConfig flags;
    flags.max_tokens = 4000;
    flags.context_window = 80000;
    proteus::AgentConfig agent = agent_config_for("anthropic", flags, dir);
    agent.max_tokens_explicit = agent.context_window_explicit = true;
    CHECK_CASE(model_of(agent).default_output == 4000 && model_of(agent).room == 80000, "limits from the command line");
    choose_provider(agent, "openai", {}, dir);
    CHECK_CASE(model_of(agent).default_output == 4000 && model_of(agent).room == 80000, "flags after a change of provider");
}

TEST(requests_on_the_side_keep_to_the_limits) {
    // The output limit of the request that summarises a conversation: 4,096 tokens, and room for thinking.
    struct Case {
        const char *what, *provider, *model;
        int users, reported;
        const char* expect;
        const char* on_demand = "";  // for Claude's own summary, which needs at least 16,000
    };
    const Case cases[] = {
        {"a model in the table", "anthropic", "claude-opus-5-6", 0, 0, "20480", "20480"},
        {"a model that doesn't think", "openai", "gpt-4.1", 0, 0, "4096"},
        {"an unknown model", "openai", "local-model", 0, 0, "16384"},
        {"the user's limit", "openai", "local-model", 8192, 0, "8192"},
        {"the user's limit for a known model", "anthropic", "claude-opus-5-6", 8192, 0, "8192", "16000"},
        {"a limit above the model's own", "anthropic", "claude-next-7", 50000, 10000, "10000", "10000"},
        {"the provider's limit", "anthropic", "claude-next-7", 0, 10000, "10000", "10000"},
    };
    for (const Case& c : cases) {
        const bool claude = std::string(c.provider) == "anthropic";
        // Claude is asked for its own summary first. This server just answers that request, so it gets ours too.
        ScriptedServer server(std::vector<std::string>(claude ? 2 : 1, wire_answer(claude ? ApiKind::Anthropic : ApiKind::OpenAIChat, "SUMMARY")));
        AgentRig rig("proteus_side_request", "");
        proteus::ProviderConfig flags;
        flags.base_url = server.url();
        flags.model = c.model;
        flags.max_tokens = c.users;
        choose_provider(rig.cfg, c.provider, flags);
        if (c.reported > 0) {
            proteus::ReportedModel report;
            report.max_output = c.reported;
            proteus::remember_reported_model(c.provider, c.model, report);
        }
        std::string sid = rig.agent()->session_id();
        for (int i = 0; i < 8; ++i) (void)rig.store.append_message(sid, i % 2 ? "assistant" : "user", R"({"text":"words"})");
        const auto res = rig.agent(sid)->compact();
        const std::string body = server.body(claude ? 1 : 0);
        const std::string limit = json_at(body, "max_tokens") + json_at(body, "max_completion_tokens");
        CHECK_CASE(res.ok() && res.value->summary_text == "SUMMARY" && limit == c.expect, std::string("summary, ") + c.what + ": " + limit);
        const std::string on_demand = claude ? json_at(server.body(0), "max_tokens") : "";
        CHECK_CASE(on_demand == c.on_demand, std::string("Claude's own summary, ") + c.what + ": " + on_demand);
        proteus::forget_reported_models();
    }

    // A request that an MCP server asks for: its own limit, and room for thinking, up to what the model can do.
    for (const auto& [asked, expect] : {std::pair<int, const char*>{1000, "17384"}, {128000, "128000"}, {INT32_MAX, "128000"}}) {
        ScriptedServer server({wire_answer(ApiKind::Anthropic, "hello")});
        AgentRig rig("proteus_sampling", "");
        proteus::ProviderConfig flags;
        flags.base_url = server.url();
        flags.model = "claude-opus-5-6";
        choose_provider(rig.cfg, "anthropic", flags);
        auto agent = rig.agent();
        proteus::McpSamplingRequest req;
        req.max_tokens = asked;
        req.user_prompt_preview = "hi";
        const auto res = agent->make_mcp_sampling_handler()(req);
        CHECK_CASE(res.ok() && json_at(server.body(0), "max_tokens") == expect,
                   "sampling, " + std::to_string(asked) + ": " + json_at(server.body(0), "max_tokens"));
    }
}

TEST(conversations_are_compacted_where_it_suits_the_model) {
    struct Case {
        ApiKind kind;
        const char* model;
        int64_t tokens, user_window;
        bool compacts;
    };
    const Case cases[] = {
        {ApiKind::Anthropic, "claude-opus-5-6", 190000, 0, false},
        {ApiKind::Anthropic, "claude-opus-5-6", 210000, 0, true},  // although its window has 1M tokens
        {ApiKind::Anthropic, "claude-opus-5-6", 210000, 1000000, false},
        {ApiKind::Anthropic, "claude-haiku-5-5", 80000, 0, true},
        {ApiKind::OpenAIResponses, "gpt-6.2-sol", 210000, 0, true},
        {ApiKind::Gemini, "gemini-3.8-flash", 500000, 0, false},
    };
    for (const Case& c : cases) {
        const std::string n = std::to_string(c.tokens);
        const std::string usage =
            c.kind == ApiKind::Anthropic ? sse_event(R"({"type":"message_start","message":{"usage":{"input_tokens":)" + n + "}}}")
            : c.kind == ApiKind::Gemini  ? sse_event(R"({"usageMetadata":{"promptTokenCount":)" + n + "}}")
                                         : "";
        std::string end = wire_end(c.kind);
        if (c.kind == ApiKind::OpenAIResponses) {
            end = sse_event(R"({"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":)" + n + "}}}");
        }
        ScriptedServer server({sse_http(usage + wire_call(c.kind, "read", R"({"path":"a.txt"})") + end),
                               wire_answer(c.kind, "one"), wire_answer(c.kind, "two"), wire_answer(c.kind, "three")});
        AgentRig rig("proteus_room", server.url());
        rig.cfg.provider = c.kind;
        rig.cfg.model = c.model;
        rig.cfg.context_window = c.user_window;
        std::string sid = rig.agent()->session_id();
        for (int i = 0; i < 8; ++i) (void)rig.store.append_message(sid, i % 2 ? "assistant" : "user", R"({"text":"words"})");
        const bool ok = rig.agent(sid)->run_turn("go", {}).ok();
        const bool compacted = server.body(1).find("Conversation to compact:") != std::string::npos ||
                               server.body(1).find(R"("compaction":{"type":"summarize"})") != std::string::npos;
        CHECK_CASE(ok && compacted == c.compacts, std::string(c.model) + " at " + n + " tokens, user's window " + std::to_string(c.user_window));
    }
}

TEST(limits_that_a_provider_reports_are_used) {
    proteus::HttpClient http;
    proteus::ProviderConfig pcfg;
    pcfg.api_key = "KEY";

    // Anthropic's model list has a path, a key header and a version header of its own.
    const auto sonnet = proteus::model_facts("anthropic", "claude-sonnet-5-6");
    {
        ScriptedServer server({json_http("200 OK", R"({"data":[{"type":"model","id":"claude-next-7","max_input_tokens":2000000,"max_tokens":256000,)"
                                                   R"("capabilities":{"effort":{"supported":true,"low":{"supported":true},"medium":{"supported":true},)"
                                                   R"("high":{"supported":true},"max":{"supported":true},"xhigh":null},"thinking":{"supported":true,)"
                                                   R"("types":{"adaptive":{"supported":true},"disabled":{"supported":true},"enabled":{"supported":false}}}}},)"
                                                   R"({"type":"model","id":"claude-haiku-5-5","max_input_tokens":1000000,"max_tokens":128000,"capabilities":{)"
                                                   R"("effort":{"low":{"supported":true}},"thinking":{"types":{"adaptive":{"supported":true}}}}},)"
                                                   R"({"type":"model","id":"claude-sonnet-5-6","max_input_tokens":900000,"max_tokens":128000,"capabilities":{)"
                                                   R"("thinking":{"types":{"adaptive":{"supported":true}}}}},)"
                                                   R"({"type":"model","id":"claude-old-1","max_input_tokens":null,"max_tokens":null}],"has_more":false})")});
        pcfg.base_url = server.url();
        const auto models = proteus::fetch_provider_models(http, nullptr, "anthropic", pcfg);
        const std::string head = proteus::to_lower(server.head(0));
        CHECK_CASE(models.ok() && models.value->size() == 4, "Anthropic's model list");
        CHECK_CASE(head.starts_with("get /v1/models?limit=1000 ") && head.find("x-api-key: key") != std::string::npos &&
                       head.find("anthropic-version: 2023-06-01") != std::string::npos && head.find("authorization") == std::string::npos,
                   "request for Anthropic's model list: " + head);
        const auto f = proteus::model_facts("anthropic", "claude-next-7");
        CHECK_CASE(f.max_prompt == 2000000 && f.room == 235000 && f.max_output == 256000 && f.default_output == 256000 && f.accepts(Effort::Max) &&
                       !f.accepts(Effort::XHigh) && f.accepts(Effort::Off),
                   "limits from Anthropic");
        CHECK_CASE(json_at(first_body("anthropic", "claude-next-7", "off"), "thinking") == R"({"type":"disabled"})", "levels from Anthropic");
        CHECK_CASE(proteus::model_facts("anthropic", "claude-old-1").max_prompt == 200000, "limits that Anthropic doesn't report");
        const auto haiku = proteus::model_facts("anthropic", "claude-haiku-5-5");
        CHECK_CASE(haiku.accepts(Effort::Off) && haiku.accepts(Effort::Low) && !haiku.accepts(Effort::High),
                   "a list that doesn't say whether thinking can be turned off");
        const auto silent = proteus::model_facts("anthropic", "claude-sonnet-5-6");
        CHECK_CASE(silent.max_prompt == 900000 && silent.efforts == sonnet.efforts && silent.accepts(Effort::High),
                   "a list that doesn't say anything about effort");
    }
    // Google
    {
        ScriptedServer server({json_http("200 OK", R"({"models":[{"name":"models/gemini-9-x","inputTokenLimit":2097152,"outputTokenLimit":1048576,)"
                                                   R"("supportedGenerationMethods":["generateContent"],"thinking":false}]})")});
        pcfg.base_url = server.url();
        (void)proteus::fetch_provider_models(http, nullptr, "gemini", pcfg);
        const auto f = proteus::model_facts("gemini", "gemini-9-x");
        CHECK_CASE(f.max_prompt == 2097152 && f.max_output == 1048576 && f.efforts == 0, "limits from Google");
        CHECK_CASE(json_at(first_body("gemini", "gemini-9-x", "high"), "generationConfig") == R"({"maxOutputTokens":65536})",
                   "a Gemini model that doesn't think");
    }
    // Copilot is asked before the first prompt, unless the TUI has already done it in the background. Its list
    // decides about the limits and about the API.
    struct Case {
        const char *model, *endpoints, *path, *system;
    };
    const Case cases[] = {
        {"some-model", R"(["/chat/completions","/responses"])", "POST /responses ", "input.0"},
        {"claude-odd", R"(["/chat/completions"])", "POST /chat/completions ", "messages.0"},
        {"claude-opus-5-5", R"(["/chat/completions","/v1/messages"])", "POST /v1/messages ", "system"},
    };
    for (size_t i = 0; i < 2 * std::size(cases); ++i) {
        const Case& c = cases[i / 2];
        const bool in_background = i % 2 != 0;
        proteus::forget_reported_models();
        const std::string list = R"({"data":[{"id":")" + std::string(c.model) + R"(","supported_endpoints":)" + c.endpoints +
                                 R"(,"capabilities":{"limits":{"max_context_window_tokens":400000,"max_prompt_tokens":264000,"max_output_tokens":64000},)"
                                 R"("supports":{"reasoning_effort":["low","medium","high"],"adaptive_thinking":true}}}]})";
        ScriptedServer server({json_http("200 OK", list), json_http("400 Bad Request", R"({"error":{"message":"mock"}})"),
                               json_http("400 Bad Request", R"({"error":{"message":"mock"}})")});
        AgentRig rig("proteus_copilot", "");
        proteus::ProviderConfig flags;
        flags.base_url = server.url();
        flags.api_key = "tid=mock;proxy-ep=proxy.individual.githubcopilot.com";
        flags.model = c.model;
        choose_provider(rig.cfg, "copilot", flags);
        rig.cfg.system_prompt = "SYSTEM";
        auto agent = rig.agent();
        if (in_background) (void)proteus::fetch_provider_models(rig.http, &rig.store, "copilot", flags);
        (void)agent->run_turn("hi", {});
        CHECK_CASE(server.head(0).starts_with("GET /models ") && server.head(1).starts_with(c.path),
                   std::string(c.model) + " on Copilot: " + server.head(1).substr(0, 40));
        CHECK_CASE(json_at(server.body(1), c.system).find("SYSTEM") != std::string::npos, std::string(c.model) + " on Copilot: system prompt");
        CHECK_CASE(server.body(1).find(R"(:64000,)") != std::string::npos, std::string(c.model) + " on Copilot: output limit");
        CHECK_CASE(agent->model().max_prompt == 264000, std::string(c.model) + " on Copilot: prompt limit");
        (void)agent->run_turn("again", {});
        CHECK_CASE(server.head(2).starts_with(c.path), std::string(c.model) + " on Copilot: the list is fetched once");
    }
    // Another provider is asked too, even if the last one didn't know the same model.
    {
        proteus::forget_reported_models();
        const std::string refused = json_http("400 Bad Request", R"({"error":{"message":"mock"}})");
        const std::string empty = json_http("200 OK", R"({"data":[]})");
        ScriptedServer first({empty, refused, refused}), second({empty, refused});
        AgentRig rig("proteus_copilot", "");
        proteus::ProviderConfig flags;
        flags.base_url = first.url();
        flags.api_key = "tid=mock;proxy-ep=proxy.individual.githubcopilot.com";
        flags.model = "some-model";
        choose_provider(rig.cfg, "copilot", flags);
        auto agent = rig.agent();
        (void)agent->run_turn("hi", {});
        (void)agent->run_turn("again", {});
        CHECK_CASE(first.head(0).starts_with("GET /models ") && first.head(2).starts_with("POST "),
                   "one provider is asked once: " + first.head(2).substr(0, 40));
        proteus::AgentConfig other;
        flags.base_url = second.url();
        choose_provider(other, "copilot", flags);
        proteus::ProviderConfig settings;
        settings.base_url = other.base_url;
        settings.api_key = other.api_key;
        settings.model = other.model;
        agent->set_provider("copilot", settings);
        (void)agent->run_turn("hi", {});
        CHECK_CASE(second.head(0).starts_with("GET /models ") && second.head(1).starts_with("POST "),
                   "the next provider is asked too: " + second.head(0).substr(0, 40));
    }
    proteus::forget_reported_models();
}

TEST(model_errors_say_what_to_change) {
    // From the provider's answer to the message for the user, over the whole way.
    struct Case {
        const char *what, *provider, *model, *status, *body, *expect;
    };
    const Case cases[] = {
        {"retired", "anthropic", "claude-sonnet-4-20250514", "404 Not Found",
         R"({"type":"error","error":{"type":"not_found_error","message":"model: claude-sonnet-4-20250514"}})",
         "claude-sonnet-4-20250514 was shut down on 2026-06-15; use claude-sonnet-5-5 instead (--model, /model, or \"model\" in config.json)."},
        {"unknown to Anthropic", "anthropic", "claude-opus-9", "404 Not Found",
         R"({"type":"error","error":{"type":"not_found_error","message":"model: claude-opus-9"}})",
         "The provider \"anthropic\" has no model \"claude-opus-9\" for this key; choose one that `proteus models anthropic` lists "
         "(--model, /model, or \"model\" in config.json)."},
        {"unknown to OpenAI", "openai", "gpt-9", "404 Not Found",
         R"({"error":{"message":"The model `gpt-9` does not exist or you do not have access to it.","type":"invalid_request_error","param":null,"code":"model_not_found"}})",
         "The provider \"openai\" has no model \"gpt-9\" for this key; choose one that `proteus models openai` lists "
         "(--model, /model, or \"model\" in config.json)."},
        {"unknown to Google", "gemini", "gemini-9", "404 Not Found",
         R"({"error":{"code":404,"message":"models/gemini-9 is not found for API version v1beta.","status":"NOT_FOUND"}})",
         "The provider \"gemini\" has no model \"gemini-9\" for this key; choose one that `proteus models gemini` lists "
         "(--model, /model, or \"model\" in config.json)."},
        {"data retention", "anthropic", "claude-opus-5-6", "400 Bad Request",
         R"({"type":"error","error":{"type":"invalid_request_error","message":"In order to access this model, your organization or workspace must have data retention enabled."}})",
         "claude-opus-5-6 needs an organization with 30-day data retention; turn that on in the Claude Console, or use claude-sonnet-5-6, "
         "which doesn't need it (--model, /model, or \"model\" in config.json)."},
        // These aren't about the model.
        {"data retention at OpenAI", "openai", "gpt-6.2-sol", "400 Bad Request", R"({"error":{"message":"Not available with zero data retention."}})",
         "The provider \"openai\" refused the request (HTTP 400: Not available with zero data retention)."},
        {"wrong address", "openai", "gpt-6.2-sol", "404 Not Found", R"({"error":{"message":"no such page"}})",
         "The provider \"openai\" has nothing at SERVER/v1/chat/completions (HTTP 404: no such page); check the base URL (--base-url, or \"base_url\" "
         "in config.json)."},
        {"wrong key", "anthropic", "claude-sonnet-4-20250514", "401 Unauthorized", R"({"type":"error","error":{"type":"authentication_error","message":"bad key"}})",
         "The provider \"anthropic\" doesn't accept the key from --api-key; check it, and start Proteus again."},
    };
    for (const Case& c : cases) {
        ScriptedServer server({json_http(c.status, c.body)});
        AgentRig rig("proteus_model_error", "");
        proteus::ProviderConfig flags;
        flags.base_url = server.url();
        flags.api_key = "KEY";
        flags.model = c.model;
        choose_provider(rig.cfg, c.provider, flags);
        const auto res = rig.agent()->run_turn("hi", {});
        std::string expect = c.expect;
        if (const size_t at = expect.find("SERVER"); at != std::string::npos) expect.replace(at, 6, server.url());
        CHECK_CASE(!res.ok() && res.error->message == expect, std::string(c.what) + ": " + (res.ok() ? "no error" : res.error->message));
        CHECK_CASE(!res.ok() && res.error->details == std::string("HTTP ") + c.status + ": " + c.body, std::string(c.what) + ": the provider's words");
    }

    proteus::CompletionRequest req;
    req.model = "gpt-4.1-mini";
    req.provider_name = "openai";
    const std::string body = R"({"error":{"message":"gone","code":"model_not_found"}})";
    CHECK_CASE(proteus::explain_model_error(req, 404, body, "2027-01-13").find("has no model") != std::string::npos, "the day before the shutdown");
    CHECK_CASE(proteus::explain_model_error(req, 404, body, "2027-01-14").starts_with("gpt-4.1-mini was shut down on 2027-01-14; use gpt-6-luna"),
               "the day of the shutdown");

    // Copilot's code for it, and tools in the wrong API.
    CHECK_CASE(!proteus::explain_model_error(req, 400, R"({"error":{"message":"The requested model is not supported.","code":"model_not_supported"}})", "2026-12-21").empty(),
               "unknown to Copilot");
    proteus::ProviderConfig flags;
    flags.api_mode = "chat";
    auto chat = first_request(agent_config_for("openai", flags));
    CHECK_CASE(proteus::explain_model_error(chat, 400, R"({"error":{"message":"Tools need /v1/responses."}})", "2026-12-21").find("remove --api-mode chat") != std::string::npos,
               "tools in Chat Completions");
    CHECK_CASE(proteus::explain_model_error(chat, 400, "<html>", "2026-12-21").empty(), "an answer that isn't JSON");
}

// All messages of a database, also those that aren't part of a conversation.
std::string stored_messages(const std::string& path) {
    std::string out;
    sqlite3* db = nullptr;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_open(path.c_str(), &db) == SQLITE_OK &&
        sqlite3_prepare_v2(db, "SELECT content_json FROM messages ORDER BY seq", -1, &stmt, nullptr) == SQLITE_OK) {
        while (sqlite3_step(stmt) == SQLITE_ROW) out += std::string(reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0))) + "\n";
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return out;
}

TEST(a_refusal_is_not_an_answer) {
    const std::string claude_refusal = sse_event(
        R"({"type":"message_delta","delta":{"stop_reason":"refusal","stop_sequence":null,"stop_details":{"type":"refusal",)"
        R"("category":"cyber","explanation":"This request was declined because it could enable cyber harm."}}})");
    struct Case {
        const char* what;
        ApiKind kind;
        std::string end;  // an event, or a whole HTTP answer
        const char* expect;
    };
    const Case cases[] = {
        {"Claude", ApiKind::Anthropic, claude_refusal,
         "The model declined to answer (cyber): This request was declined because it could enable cyber harm. The prompt was taken out"},
        {"Claude without a reason", ApiKind::Anthropic,
         sse_event(R"({"type":"message_delta","delta":{"stop_reason":"refusal","stop_details":{"type":"refusal","category":null,"explanation":null}}})"),
         "The model declined to answer. The prompt was taken out"},
        {"filter in Chat", ApiKind::OpenAIChat, sse_event(R"({"choices":[{"delta":{},"finish_reason":"content_filter"}]})"),
         "The provider's content filter stopped the answer."},
        {"filter in Responses", ApiKind::OpenAIResponses,
         sse_event(R"({"type":"response.incomplete","response":{"status":"incomplete","incomplete_details":{"reason":"content_filter"}}})"),
         "The provider's content filter stopped the answer."},
        {"policy in Responses", ApiKind::OpenAIResponses,
         sse_event(R"({"type":"response.failed","response":{"status":"failed","error":{"code":"invalid_prompt","message":"Flagged by our policy."}}})"),
         "The provider refused the request (invalid_prompt): Flagged by our policy."},
        {"policy as an HTTP error", ApiKind::OpenAIResponses,
         json_http("403 Forbidden", R"({"error":{"code":"misalignment_policy_violation","message":"Stopped for review."}})"),
         "The provider refused the request (misalignment_policy_violation): Stopped for review."},
        {"cyber policy", ApiKind::OpenAIResponses,
         sse_event(R"({"type":"response.failed","response":{"status":"failed","error":{"code":"cyber_policy","message":"Flagged for review."}}})"),
         "The provider refused the request (cyber_policy): Flagged for review."},
        {"filter at Azure", ApiKind::OpenAIChat,
         json_http("400 Bad Request", R"({"error":{"message":"The response was filtered","type":null,"param":"prompt","code":"content_filter","status":400}})"),
         "The provider refused the request (content_filter): The response was filtered."},
        {"filter in Gemini", ApiKind::Gemini,
         sse_event(R"({"candidates":[{"finishReason":"SAFETY","finishMessage":"Flagged as harmful."}]})"),
         "Gemini stopped the answer (SAFETY): Flagged as harmful."},
        {"prompt blocked by Gemini", ApiKind::Gemini, sse_event(R"({"promptFeedback":{"blockReason":"PROHIBITED_CONTENT"}})"),
         "Gemini blocked the prompt (PROHIBITED_CONTENT)."},
    };
    const std::string write_args = R"({"path":"a.txt","content":"A"})";

    for (const Case& c : cases) {
        const std::string name = c.what;
        const std::string refusal = c.end.starts_with("HTTP/")
                                        ? c.end
                                        : sse_http(wire_text(c.kind, R"("PARTIAL")") + wire_call(c.kind, "write", write_args) + c.end);
        // The first reply is refused: the prompt leaves the conversation, but its row stays.
        {
            ScriptedServer server({wire_answer(c.kind, "hello"), refusal, wire_answer(c.kind, "fine")});
            AgentRig rig("proteus_refused", server.url());
            rig.cfg.provider = c.kind;
            auto agent = rig.agent();
            (void)agent->run_turn("EARLIER", {});
            const auto res = agent->run_turn("REFUSED PROMPT", {});
            CHECK_CASE(!res.ok() && res.error->message.starts_with(c.expect) && proteus::turn_problem(res).kind == "refused",
                       name + ": " + (res.ok() ? "taken for an answer" : res.error->message));
            CHECK_CASE(!file_exists(rig.ws + "/a.txt"), name + ": a tool call of a refused reply doesn't run");
            CHECK_CASE(agent->messages().size() == 2, name + ": the conversation is as before");
            CHECK_CASE(rig.agent(agent->session_id())->messages().size() == 2, name + ": also after loading it again");
            const std::string rows = stored_messages(rig.ws + "/state.db");
            CHECK_CASE(rows.find("REFUSED PROMPT") != std::string::npos && rows.find("PARTIAL") == std::string::npos, name + ": rows");
            const auto query = agent->dispatch_tool_governed(
                "code_exec", R"({"code":"return await session.query('SELECT content_preview FROM messages');"})");
            CHECK_CASE(query.output.find("EARLIER") != std::string::npos && query.output.find("REFUSED") == std::string::npos,
                       name + ": session.query: " + query.output.substr(0, 200));
            CHECK_CASE(agent->run_turn("something else", {}).ok() && server.body(2).find("EARLIER") != std::string::npos &&
                           server.body(2).find("REFUSED PROMPT") == std::string::npos && server.body(2).find("PARTIAL") == std::string::npos,
                       name + ": the next prompt");
        }
        // The same if the model had to try again, because its first reply was cut off in a tool call.
        {
            const std::string cut = sse_http(wire_text(c.kind, R"("HALF")") + wire_call(c.kind, "write", "{}") + wire_cut(c.kind));
            ScriptedServer server({wire_answer(c.kind, "hello"), cut, refusal, wire_answer(c.kind, "fine")});
            AgentRig rig("proteus_refused_retry", server.url());
            rig.cfg.provider = c.kind;
            auto agent = rig.agent();
            (void)agent->run_turn("EARLIER", {});
            const auto res = agent->run_turn("REFUSED PROMPT", {});
            CHECK_CASE(!res.ok() && res.error->code == proteus::kErrRefused && server.body(2).find("reached the output limit") != std::string::npos,
                       name + ", at the second try: " + (res.ok() ? "taken for an answer" : res.error->message));
            CHECK_CASE(agent->messages().size() == 2 && rig.agent(agent->session_id())->messages().size() == 2,
                       name + ", at the second try: the conversation is as before");
            const bool next_ok = agent->run_turn("something else", {}).ok();
            const std::string next = server.body(3);
            CHECK_CASE(next_ok && next.find("EARLIER") != std::string::npos && next.find("REFUSED PROMPT") == std::string::npos &&
                           next.find("HALF") == std::string::npos && next.find("reached the output limit") == std::string::npos,
                       name + ", at the second try: the next prompt");
        }
        // Tools have already run: what they did stays in the conversation.
        {
            ScriptedServer server({sse_http(wire_call(c.kind, "write", write_args) + wire_end(c.kind)), refusal, wire_answer(c.kind, "fine")});
            AgentRig rig("proteus_refused_later", server.url());
            rig.cfg.provider = c.kind;
            auto agent = rig.agent();
            const auto res = agent->run_turn("REFUSED PROMPT", {});
            CHECK_CASE(!res.ok() && proteus::turn_problem(res).kind == "refused" &&
                           res.error->message.find("The work done so far was kept") != std::string::npos,
                       name + ", after a tool");
            CHECK_CASE(file_exists(rig.ws + "/a.txt") && agent->messages().size() == 3 && agent->messages()[2].role == proteus::Role::Tool,
                       name + ", after a tool: the conversation is kept");
            CHECK_CASE(agent->run_turn("go on", {}).ok() && server.body(2).find("REFUSED PROMPT") != std::string::npos &&
                           server.body(2).find("PARTIAL") == std::string::npos,
                       name + ", after a tool: the next prompt");
        }
    }

    // A hook has sent back a complete answer: that stays too.
    {
        ScriptedServer server({wire_answer(ApiKind::Anthropic, "DONE"), sse_http(claude_refusal)});
        AgentRig rig("proteus_refused_hook", server.url());
        rig.cfg.provider = ApiKind::Anthropic;
        (void)rig.hooks.load_js_plugin_source(
            "stop", "export default function(agent) { agent.on('TurnEnd', () => ({ decision: 'deny', reason: 'CHECK IT' })); }");
        auto agent = rig.agent();
        const auto res = agent->run_turn("THE PROMPT", {});
        CHECK_CASE(!res.ok() && res.error->code == proteus::kErrRefusedLater && agent->messages().size() == 3 &&
                       agent->messages()[1].text == "DONE",
                   "after a hook: " + (res.ok() ? "taken for an answer" : res.error->message));
    }

    // A model that declines in its own words has answered: the user can reply to it.
    const std::pair<ApiKind, std::string> declined[] = {
        {ApiKind::OpenAIChat, sse_event(R"({"choices":[{"delta":{"refusal":"I can't help with that."}}]})") + wire_end(ApiKind::OpenAIChat)},
        {ApiKind::OpenAIResponses, sse_event(R"({"type":"response.refusal.delta","delta":"I can't help with that."})") +
                                       sse_event(R"({"type":"response.output_item.done","item":{"type":"message","content":[{"type":"refusal","refusal":"I can't help with that."}]}})") +
                                       wire_end(ApiKind::OpenAIResponses)},
        {ApiKind::OpenAIResponses, sse_event(R"({"type":"response.output_item.done","item":{"type":"message","content":[{"type":"refusal","refusal":"I can't help with that."}]}})") +
                                       wire_end(ApiKind::OpenAIResponses)},
    };
    for (const auto& [kind, events] : declined) {
        ScriptedServer server({sse_http(events), wire_answer(kind, "fine")});
        AgentRig rig("proteus_declined", server.url());
        rig.cfg.provider = kind;
        auto agent = rig.agent();
        const auto res = agent->run_turn("THE PROMPT", {});
        CHECK_CASE(res.ok() && res.value->final_text == "I can't help with that." && proteus::turn_problem(res).kind == "refused",
                   std::string("declined: ") + (res.ok() ? res.value->final_text : res.error->message));
        const auto next = agent->run_turn("why?", {});
        CHECK_CASE(next.ok() && proteus::turn_problem(next).message.empty() && server.body(1).find("THE PROMPT") != std::string::npos &&
                       server.body(1).find("I can't help with that.") != std::string::npos,
                   "the prompt after a declined one");
    }

    // Other early stops aren't about the content. The prompt and the text so far stay.
    const std::pair<ApiKind, std::string> stopped[] = {
        {ApiKind::Gemini, sse_event(R"({"candidates":[{"finishReason":"OTHER"}]})")},
        {ApiKind::OpenAIResponses,
         sse_event(R"({"type":"response.incomplete","response":{"incomplete_details":{"reason":"reasoning_deadline_exceeded"}}})")},
    };
    for (const auto& [kind, end] : stopped) {
        ScriptedServer server({sse_http(wire_text(kind, R"("PARTIAL")") + end)});
        AgentRig rig("proteus_stopped", server.url());
        rig.cfg.provider = kind;
        auto agent = rig.agent();
        const auto res = agent->run_turn("THE PROMPT", {});
        CHECK_CASE(!res.ok() && proteus::turn_problem(res).kind.empty() && agent->messages().size() == 2 &&
                       agent->messages()[1].text.starts_with("PARTIAL"),
                   std::string("another early stop: ") + (res.ok() ? "taken for an answer" : res.error->message));
    }

    // A refusal is no summary either, and a subagent reports it to the agent that asked.
    const std::string filter = sse_http(wire_text(ApiKind::OpenAIChat, R"("half a summary")") + cases[2].end);
    {
        ScriptedServer server({filter});
        AgentRig rig("proteus_refused_compact", server.url());
        std::string sid = rig.agent()->session_id();
        for (int i = 0; i < 8; ++i) (void)rig.store.append_message(sid, i % 2 ? "assistant" : "user", R"({"text":"words"})");
        const auto agent = rig.agent(sid);
        CHECK_CASE(!agent->compact().ok() && agent->messages().size() == 8, "compaction");
    }
    {
        ScriptedServer server({chat_tools({{"c1", "subagent", R"({"prompt":"look around"})"}}), filter, chat_text("ok")});
        AgentRig rig("proteus_refused_subagent", server.url());
        CHECK_CASE(rig.agent()->run_turn("go", {}).ok() && server.body(2).find("content filter stopped the answer") != std::string::npos, "subagent");
    }

    // The TUI names what helps: Up brings a prompt back that was taken out.
    for (const bool after_tool : {false, true}) {
        std::vector<std::string> replies = {sse_http(claude_refusal)};
        if (after_tool) replies.insert(replies.begin(), sse_http(wire_call(ApiKind::Anthropic, "write", write_args) + wire_end(ApiKind::Anthropic)));
        ScriptedServer server(replies);
        AgentRig rig("proteus_refused_tui", server.url());
        rig.cfg.provider = ApiKind::Anthropic;
        auto agent = rig.agent();
        proteus::tui::TuiContext ctx;
        ctx.agent = agent.get();
        ctx.overlay = &rig.overlay;
        ctx.permissions = &rig.perms;
        proteus::tui::TuiApp app(ctx);
        const auto press = [&](proteus::tui::KeyCode key) {
            proteus::tui::InputEvent ev;
            ev.kind = proteus::tui::InputEvent::Kind::Key;
            ev.key = key;
            (void)app.handle_event(ev);
        };
        proteus::tui::InputEvent paste;
        paste.kind = proteus::tui::InputEvent::Kind::Paste;
        paste.text = "REFUSED PROMPT";
        (void)app.handle_event(paste);
        press(proteus::tui::KeyCode::Enter);
        std::string shown;
        for (int i = 0; i < 200 && shown.empty(); ++i) {
            usleep(20000);
            app.notify_tool_start_for_test({"t", "read", "{}", ""});  // also handles the waiting events
            for (const auto& it : app.items()) {
                if (it.text.find("could enable cyber harm") != std::string::npos) shown = it.text;
            }
        }
        const std::string hint = after_tool ? " (/model: change the model, /new: start a new session)"
                                            : " (Up: edit the prompt, /model: change the model, /new: start a new session)";
        press(proteus::tui::KeyCode::Up);
        CHECK_CASE(shown.find(hint) != std::string::npos && app.composer_text() == "REFUSED PROMPT",
                   "TUI: " + shown + " | " + app.composer_text());
    }
}

TEST(half_a_character_doesnt_cost_the_event) {
    // yyjson refuses an escape that stands for half a character. Only that half is replaced.
    for (ApiKind kind : kAllApis) {
        ScriptedServer server({sse_http(wire_text(kind, R"("half \ud83d emoji, whole \ud83d\ude00 one")") + wire_end(kind))});
        AgentRig rig("proteus_half", server.url());
        rig.cfg.provider = kind;
        const auto res = rig.agent()->run_turn("go", {});
        CHECK_CASE(res.ok() && res.value->final_text == "half \xEF\xBF\xBD emoji, whole \xF0\x9F\x98\x80 one",
                   std::string(proteus::provider_kind_name(kind)) + ": " + (res.ok() ? res.value->final_text : res.error->message));
    }
}

struct ProgramRun {
    int code = -1;
    std::string out, err;
};

// Runs the program like a user whose settings are `config` (for config.json) and `env`, and who types `input`.
ProgramRun run_program(const std::string& config, const std::string& env, const std::string& args, const std::string& input = "") {
    const std::string home = make_temp_dir("proteus_home");
    proteus::ensure_dir_recursive(home + "/.proteus");
    proteus::ensure_dir_recursive(home + "/work/.git");
    if (!config.empty()) write_file_str(home + "/.proteus/config.json", config);
    write_file_str(home + "/in.txt", input);
    const std::string cmd = "env -i PATH=\"$PATH\" HOME='" + home + "' " + env + " sh '" + program_to_test() + "' -C '" + home + "/work' --no-mcp " +
                            args + " >'" + home + "/out.txt' 2>'" + home + "/err.txt' <'" + home + "/in.txt'";
    ProgramRun run;
    const int st = std::system(cmd.c_str());
    if (WIFEXITED(st)) run.code = WEXITSTATUS(st);
    run.out = proteus::OverlayFS::read_raw_file(home + "/out.txt").value.value_or("");
    run.err = proteus::OverlayFS::read_raw_file(home + "/err.txt").value.value_or("");
    return run;
}

TEST(print_works_with_only_a_key) {
    if (skip_on_windows("needs a POSIX shell to start the program")) return;
    const std::string copilot_list = json_http(
        "200 OK", R"({"data":[{"id":"gpt-6.1-sol","supported_endpoints":["/responses"],"capabilities":{"limits":{"max_prompt_tokens":264000,"max_output_tokens":64000}}}]})");
    struct Case {
        std::string provider, env, address;
        ApiKind kind;
        std::string first_line, key_header;
        std::vector<std::pair<const char*, const char*>> body;  // path and value
        ProgramRun run;
        std::string problems;
    };
    std::vector<Case> cases = {
        {"anthropic", "ANTHROPIC_API_KEY=KEY", "", ApiKind::Anthropic, "POST /v1/messages ", "x-api-key: KEY",
         {{"model", R"("claude-opus-5-6")"}, {"max_tokens", "128000"}, {"thinking.type", R"("adaptive")"}}, {}, ""},
        {"openai", "OPENAI_API_KEY=KEY", "", ApiKind::OpenAIChat, "POST /v1/chat/completions ", "authorization: Bearer KEY",
         {{"model", R"("gpt-6.2-sol")"}, {"messages.0.role", R"("system")"}, {"max_tokens", ""}}, {}, ""},
        {"openai-responses", "OPENAI_API_KEY=KEY", "", ApiKind::OpenAIResponses, "POST /v1/responses ", "authorization: Bearer KEY",
         {{"model", R"("gpt-6.2-sol")"}, {"input.0.role", R"("developer")"}, {"instructions", ""}, {"tools.0.strict", "false"}}, {}, ""},
        {"gemini", "GEMINI_API_KEY=KEY", "", ApiKind::Gemini, "POST /v1beta/models/gemini-3.8-flash:streamGenerateContent?alt=sse ", "x-goog-api-key: KEY",
         {{"generationConfig.maxOutputTokens", "65536"}}, {}, ""},
        {"bedrock-mantle", "AWS_BEARER_TOKEN_BEDROCK=KEY", "/openai/v1", ApiKind::OpenAIResponses, "POST /openai/v1/responses ", "authorization: Bearer KEY",
         {{"model", R"("openai.gpt-6.3-astra")"}, {"input.0.role", R"("developer")"}, {"max_output_tokens", "32768"}}, {}, ""},
        {"copilot", "COPILOT_GITHUB_TOKEN='tid=mock;proxy-ep=x'", "", ApiKind::OpenAIResponses, "POST /responses ", "authorization: Bearer tid=mock;proxy-ep=x",
         {{"model", R"("gpt-6.1-sol")"}, {"input.0.role", R"("system")"}, {"max_output_tokens", "64000"}}, {}, ""},
    };
    std::vector<std::thread> threads;
    for (Case& c : cases) {
        threads.emplace_back([&c, &copilot_list]() {
            const bool copilot = c.provider == "copilot";
            std::vector<std::string> replies = {wire_answer(c.kind, "hello")};
            if (copilot) replies.insert(replies.begin(), copilot_list);
            ScriptedServer server(replies);
            c.run = run_program("", c.env, "--print hi --provider " + c.provider + " --base-url " + server.url() + c.address);
            const size_t i = copilot ? 1 : 0;
            const std::string head = server.head(i), body = server.body(i);
            if (!head.starts_with(c.first_line)) c.problems += " first line: " + head.substr(0, 60);
            if (proteus::to_lower(head).find(proteus::to_lower(c.key_header)) == std::string::npos) c.problems += " no " + c.key_header;
            for (const auto& [path, value] : c.body) {
                if (json_at(body, path) != value) c.problems += std::string(" ") + path + "=" + json_at(body, path).substr(0, 60);
            }
            if (json_at(body, c.kind == ApiKind::Gemini ? "tools.0.function_declarations.0.name" : "tools.0").empty()) c.problems += " no tools";
        });
    }
    for (auto& t : threads) t.join();
    for (const Case& c : cases) {
        CHECK_CASE(c.run.code == 0 && c.run.out == "hello\n", c.provider + ": " + std::to_string(c.run.code) + " " + c.run.out + c.run.err);
        CHECK_CASE(c.problems.empty(), c.provider + ":" + c.problems);
    }

    // A refusal ends with exit code 1, its reason on stderr, and a last line in jsonl output.
    const std::string refusal = sse_http(sse_event(
        R"({"type":"message_delta","delta":{"stop_reason":"refusal","stop_details":{"category":"bio","explanation":"Not allowed."}}})"));
    for (const char* format : {"text", "jsonl"}) {
        ScriptedServer server({refusal});
        const auto run = run_program("", "ANTHROPIC_API_KEY=KEY",
                                     std::string("--print hi --provider anthropic --output-format ") + format + " --base-url " + server.url());
        const bool jsonl = std::string(format) == "jsonl";
        CHECK_CASE(run.code == 1 && run.err.find("The model declined to answer (bio): Not allowed.") != std::string::npos &&
                       (jsonl ? run.out.find(R"({"type":"incomplete","reason":"refused","message":"The model declined)") != std::string::npos : run.out.empty()),
                   std::string("refusal in ") + format + " output: " + std::to_string(run.code) + " | " + run.out + " | " + run.err);
    }

    // Settings that can't work are named before anything is sent. A server at an address of its own needs no key.
    CHECK_CASE(run_program("", "", "--print hi --effort hihg").code == 2, "a mistyped effort");
    CHECK_CASE(run_program("", "", "--print hi --max-tokens 10k").code == 2, "a mistyped output limit");
    CHECK_CASE(run_program("", "", "--base-url http://127.0.0.1:9 --print ' '").code == 2, "a prompt of white space");
    const auto chat = run_program("", "", "--base-url http://127.0.0.1:9 --chat", "/effort hihg\n/effort high\n/exit\n");
    CHECK_CASE(chat.err.find("Unknown effort 'hihg'") != std::string::npos && chat.err.find("Effort: hihg") == std::string::npos &&
                   chat.err.find("Effort: high") != std::string::npos,
               "/effort in --chat: " + chat.err);
}

TEST(providers_can_have_any_name) {
    const std::string dir = make_temp_dir("proteus_names");
    write_file_str(dir + "/config.json", R"({"providers":{
        "My-Server":  {"base_url":"http://127.0.0.1:9/v1","model":"local-model","api_key":"OWN"},
        "My-Copilot": {"auth_mode":"copilot","model":"gpt-6.1-sol"},
        "claude":     {"base_url":"http://127.0.0.1:9","model":"local-claude","api_key":"OWN"},
        "google":     {"model":"gemini-4-neon"},
        "openai":     {"api_mode":"chat"},
        "openai-responses": {"model":"gpt-6.1-sol"}}})");
    const auto cfg = proteus::OverlayFS("/zip", dir, "").load_config();
    // A name as it is written, or else in upper or lower case, or else another name for a built-in provider.
    const std::pair<const char*, const char*> names[] = {
        {"My-Server", "My-Server"}, {"my-server", "My-Server"}, {"MY-COPILOT", "My-Copilot"}, {"claude", "claude"},
        {"Claude", "claude"},       {"google", "google"},       {"anthropic", "anthropic"},   {"OpenAI", "openai"},
        {"responses", "openai-responses"}, {"bedrock", "bedrock-mantle"}, {"github-copilot", "copilot"},
    };
    for (const auto& [typed, entry] : names) {
        const auto found = proteus::find_provider(*cfg.value, typed);
        CHECK_CASE(found.ok() && *found.value == entry, std::string(typed) + ": " + (found.ok() ? *found.value : found.error->message));
    }
    const auto unknown = proteus::find_provider(*cfg.value, "antropic");
    CHECK_CASE(!unknown.ok() && unknown.error->message ==
                   "Unknown provider: antropic. Choose one of these, or add it to config.json: "
                   "My-Copilot, My-Server, anthropic, bedrock-mantle, claude, copilot, gemini, google, openai, openai-responses",
               "an unknown name: " + (unknown.ok() ? *unknown.value : unknown.error->message));

    // An entry with an address of its own has only its own settings. Without one, it starts from the built-in
    // provider that it is another name for.
    const auto own = agent_config_for("claude", {}, dir);
    CHECK_CASE(own.base_url == "http://127.0.0.1:9" && own.api_key == "OWN" && own.model == "local-claude" && own.provider == ApiKind::Anthropic,
               "claude with an address of its own: " + own.base_url);
    const auto google = agent_config_for("google", {}, dir);
    CHECK_CASE(is_official_address(ApiKind::Gemini, google.base_url) && !google.base_url.empty() && google.model == "gemini-4-neon" &&
                   google.provider == ApiKind::Gemini,
               "google without an address of its own: " + google.base_url);
    for (const auto& [name, api] : {std::pair<const char*, ApiKind>{"openai", ApiKind::OpenAIChat},
                                    {"openai-responses", ApiKind::OpenAIResponses}, {"openai-chat", ApiKind::OpenAIChat}}) {
        const auto agent = agent_config_for(name, {}, dir);
        CHECK_CASE(agent.base_url == "https://api.openai.com" && agent.provider == api &&
                       agent.model == (agent.provider_name == "openai-responses" ? "gpt-6.1-sol" : "gpt-6.2-sol"),
                   std::string(name) + " shares the settings of openai: " + agent.base_url + " " + agent.model);
    }
    CHECK_CASE(agent_config_for("my-copilot", {}, dir).auth_kind == proteus::ProviderAuthKind::GitHubCopilot, "auth_mode of an own entry");
    // --info and the provider list read the entries, so those are complete too.
    CHECK_CASE(cfg.value->providers.at("google").api_key_env == "GEMINI_API_KEY", "the key of google, as --info shows it");

    // The model picker asks the server that belongs to the entry, in its way.
    {
        ScriptedServer server({json_http("200 OK", R"({"data":[{"id":"gpt-6.1-sol"}]})")});
        proteus::OverlayFS overlay("/zip", dir, "");
        AgentRig rig("proteus_picker", "");
        proteus::ProviderConfig flags;
        flags.base_url = server.url();
        flags.api_key = "tid=mock;proxy-ep=x";
        choose_provider(rig.cfg, "my-copilot", flags, dir);
        auto agent = rig.agent();
        proteus::tui::TuiContext ctx;
        ctx.agent = agent.get();
        ctx.overlay = &overlay;
        ctx.permissions = &rig.perms;
        ctx.http = &rig.http;
        ctx.store = &rig.store;
        proteus::tui::TuiApp app(ctx);
        proteus::tui::InputEvent ev;
        ev.kind = proteus::tui::InputEvent::Kind::Paste;
        ev.text = "/model";
        (void)app.handle_event(ev);
        ev.kind = proteus::tui::InputEvent::Kind::Key;
        ev.key = proteus::tui::KeyCode::Enter;
        ev.text.clear();
        (void)app.handle_event(ev);
        for (int i = 0; i < 200 && server.count() == 0; ++i) usleep(20000);
        const std::string head = proteus::to_lower(server.head(0));
        CHECK_CASE(head.starts_with("get /models ") && head.find("copilot-integration-id") != std::string::npos,
                   "the model picker: " + head.substr(0, 80));
    }

    // The same with the program.
    if (skip_on_windows("needs a POSIX shell to start the program")) return;
    for (const char* as : {"--provider My-Server", "--provider my-server", "default_provider"}) {
        ScriptedServer server({wire_answer(ApiKind::OpenAIChat, "hello")});
        const bool by_default = std::string(as) == "default_provider";
        const std::string config = std::string("{") + (by_default ? R"("default_provider":"My-Server",)" : "") +
                                   R"("providers":{"My-Server":{"base_url":")" + server.url() +
                                   R"(/v1","model":"local-model","api_key":"not-needed"}}})";
        const auto run = run_program(config, "", std::string("--print hi ") + (by_default ? "" : as));
        CHECK_CASE(run.code == 0 && run.out == "hello\n" && server.head(0).starts_with("POST /v1/chat/completions ") &&
                       json_at(server.body(0), "model") == R"("local-model")",
                   std::string(as) + ": " + std::to_string(run.code) + " " + run.err);
    }
    // Google's own variables are for Google, and for any address that the entry `gemini` has.
    for (const std::string name : {"google", "gemini", "Gemini"}) {
        ScriptedServer server({json_http("200 OK", R"({"models":[]})"), wire_answer(ApiKind::Gemini, "hello")});
        const std::string config = R"({"providers":{")" + name + R"(":{"base_url":")" + server.url() + R"(","model":"m"}}})";
        (void)run_program(config, "GOOGLE_API_KEY=SECRET", "models " + name);
        (void)run_program(config, "GOOGLE_API_KEY=SECRET", "--print hi --provider " + name);
        const auto info = run_program(config, "GOOGLE_API_KEY=SECRET", "--info");
        const bool expected = name != "google";
        const size_t line = info.out.find("- " + name + " ");
        const std::string shown = line == std::string::npos ? "" : info.out.substr(line, info.out.find('\n', line) - line);
        CHECK_CASE(server.head(0).starts_with("GET ") && server.head(1).starts_with("POST ") &&
                       (server.head(0).find("SECRET") != std::string::npos) == expected &&
                       (server.head(1).find("SECRET") != std::string::npos) == expected &&
                       (shown.find("key=set") != std::string::npos) == expected,
                   "$GOOGLE_API_KEY for " + name + ": " + server.head(0) + " | " + server.head(1) + " | " + shown);
    }
    // The command that an error suggests works.
    {
        ScriptedServer server({json_http("404 Not Found", R"({"error":{"message":"no such model","code":"model_not_found"}})"),
                               json_http("200 OK", R"({"data":[{"id":"another-model"}]})")});
        const std::string config = R"({"providers":{"My-Server":{"base_url":")" + server.url() + R"(/v1","model":"gone","api_key":"x"}}})";
        const auto run = run_program(config, "", "--print hi --provider my-server");
        const auto models = run_program(config, "", "models My-Server");
        CHECK_CASE(run.code == 1 && run.err.find("`proteus models My-Server`") != std::string::npos && models.code == 0 &&
                       models.out.find("another-model") != std::string::npos,
                   "the suggested command: " + run.err + models.err);
    }
    for (const char* args : {"--print hi --provider antropic", "models antropic"}) {
        const auto run = run_program("", "", args);
        CHECK_CASE(run.code == 2 && run.err.find("Unknown provider: antropic. Choose one of these") != std::string::npos,
                   std::string(args) + ": " + std::to_string(run.code) + " " + run.err);
    }
}

}  // namespace
