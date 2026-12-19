#include "llm/provider.hpp"

#include "yyjson.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <poll.h>

namespace proteus {

std::string canonical_provider_name(std::string_view name) {
    std::string n = to_lower(trim(name));
    if (n == "claude") return "anthropic";
    if (n == "google") return "gemini";
    if (n == "openai-chat" || n == "chat") return "openai";
    if (n == "responses") return "openai-responses";
    if (n == "bedrock" || n == "mantle" || n == "amazon-bedrock" || n == "bedrock_mantle") {
        return "bedrock-mantle";
    }
    if (n == "github-copilot" || n == "github_copilot" || n == "gh-copilot") {
        return "copilot";
    }
    return n;
}

ProviderKind infer_copilot_protocol(std::string_view model, std::string_view api_mode) {
    std::string mode = to_lower(trim(api_mode));
    if (mode == "anthropic" || mode == "messages") return ProviderKind::Anthropic;
    if (mode == "chat" || mode == "openai-chat" || mode == "completions") {
        return ProviderKind::OpenAIChat;
    }
    if (mode == "responses" || mode == "openai-responses") {
        return ProviderKind::OpenAIResponses;
    }

    std::string m = to_lower(trim(model));
    if (m.starts_with("claude")) return ProviderKind::Anthropic;
    if (m.starts_with("gpt-5") || m.starts_with("gpt-6") ||
        m.starts_with("grok") || m.starts_with("mai-") ||
        m.starts_with("o1") || m.starts_with("o3") || m.starts_with("o4")) {
        return ProviderKind::OpenAIResponses;
    }
    return ProviderKind::OpenAIChat;
}

Result<ProviderKind> parse_provider_kind(std::string_view name) {
    std::string n = canonical_provider_name(name);
    if (n == "anthropic") return Result<ProviderKind>::Ok(ProviderKind::Anthropic);
    if (n == "openai") return Result<ProviderKind>::Ok(ProviderKind::OpenAIChat);
    if (n == "openai-responses" || n == "bedrock-mantle")
        return Result<ProviderKind>::Ok(ProviderKind::OpenAIResponses);
    if (n == "copilot") return Result<ProviderKind>::Ok(ProviderKind::OpenAIResponses);
    if (n == "gemini") return Result<ProviderKind>::Ok(ProviderKind::Gemini);
    return Result<ProviderKind>::Err("Unknown provider: " + std::string(name));
}

const char* provider_kind_name(ProviderKind kind) {
    switch (kind) {
        case ProviderKind::Anthropic:       return "anthropic";
        case ProviderKind::OpenAIChat:      return "openai";
        case ProviderKind::OpenAIResponses: return "openai-responses";
        case ProviderKind::Gemini:          return "gemini";
    }
    return "unknown";
}

namespace {

static std::string strip_trailing_slash(std::string s) {
    while (!s.empty() && s.back() == '/') s.pop_back();
    return s;
}

static std::string serialize_mut_doc(yyjson_mut_doc* doc) {
    size_t len = 0;
    char* raw = yyjson_mut_write(doc, 0, &len);
    std::string out;
    if (raw) {
        out.assign(raw, len);
        std::free(raw);
    }
    return out;
}

static std::string json_str_or(yyjson_val* obj, const char* key) {
    if (!obj) return "";
    yyjson_val* v = yyjson_obj_get(obj, key);
    if (yyjson_is_str(v)) return yyjson_get_str(v);
    return "";
}

static int64_t json_i64_or(yyjson_val* obj, const char* key) {
    if (!obj) return 0;
    yyjson_val* v = yyjson_obj_get(obj, key);
    if (yyjson_is_sint(v)) return yyjson_get_sint(v);
    if (yyjson_is_uint(v)) return static_cast<int64_t>(yyjson_get_uint(v));
    return 0;
}

// Parses a JSON string and deep-copies it into a mutable yyjson_mut_doc (falling back to {}).
static yyjson_mut_val* parse_json_into_mut(yyjson_mut_doc* dst, const std::string& raw_json) {
    if (!raw_json.empty()) {
        yyjson_doc* tmp = yyjson_read(raw_json.c_str(), raw_json.size(), 0);
        if (tmp) {
            yyjson_mut_val* copied = yyjson_val_mut_copy(dst, yyjson_doc_get_root(tmp));
            yyjson_doc_free(tmp);
            if (copied) return copied;
        }
    }
    return yyjson_mut_obj(dst);
}

static yyjson_mut_val* make_ephemeral_cache_control(yyjson_mut_doc* doc) {
    yyjson_mut_val* cc = yyjson_mut_obj(doc);
    yyjson_mut_obj_add_str(doc, cc, "type", "ephemeral");
    return cc;
}

static bool is_retryable_http_status(int status) {
    return status == 429 || status == 500 || status == 502 || status == 503 ||
           status == 504 || status == 529;
}

static int parse_retry_after_ms(const std::string& hdr) {
    std::string t = trim(hdr);
    if (t.empty()) return 0;
    char* endp = nullptr;
    double secs = std::strtod(t.c_str(), &endp);
    if (endp == t.c_str() || secs <= 0.0) return 0;
    int ms = static_cast<int>(secs * 1000.0);
    return std::clamp(ms, 250, 15000);
}

static void set_or_replace_header(std::vector<std::pair<std::string, std::string>>& headers,
                                  const std::string& key,
                                  const std::string& val) {
    std::string lk = to_lower(key);
    for (auto& kv : headers) {
        if (to_lower(kv.first) == lk) {
            kv.second = val;
            return;
        }
    }
    headers.emplace_back(key, val);
}

}  // namespace

Result<HttpRequest> build_provider_http_request(const CompletionRequest& req) {
    if (req.model.empty()) {
        return Result<HttpRequest>::Err("Model name must not be empty");
    }

    HttpRequest http;
    http.method = "POST";
    http.timeout_ms = req.timeout_ms;
    http.insecure_skip_verify = req.insecure_skip_verify;
    http.headers.emplace_back("Content-Type", "application/json");
    http.headers.emplace_back("Accept", "text/event-stream");

    std::string base = strip_trailing_slash(req.base_url);
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);

    switch (req.provider) {
        case ProviderKind::Anthropic: {
            if (base.empty()) base = "https://api.anthropic.com";
            http.url = base.ends_with("/v1") ? (base + "/messages") : (base + "/v1/messages");
            if (!req.api_key.empty()) {
                if (req.anthropic_bearer_auth) {
                    http.headers.emplace_back("Authorization", "Bearer " + req.api_key);
                } else {
                    http.headers.emplace_back("x-api-key", req.api_key);
                }
            }
            http.headers.emplace_back("anthropic-version", "2023-06-01");

            yyjson_mut_obj_add_str(doc, root, "model", req.model.c_str());
            int eff_max_tokens = req.max_tokens > 0 ? req.max_tokens : 16384;
            std::string eff = to_lower(trim(req.reasoning_effort));
            if (!eff.empty() && eff != "off") {
                int budget = 6144;
                if (eff == "low") budget = 2048;
                else if (eff == "medium") budget = 6144;
                else if (eff == "high") budget = 12288;
                else if (eff == "max" || eff == "xhigh") budget = 24576;
                if (eff_max_tokens <= budget) eff_max_tokens = budget + 8192;
                yyjson_mut_val* th = yyjson_mut_obj(doc);
                yyjson_mut_obj_add_str(doc, th, "type", "enabled");
                yyjson_mut_obj_add_int(doc, th, "budget_tokens", budget);
                yyjson_mut_obj_add_val(doc, root, "thinking", th);
            }
            yyjson_mut_obj_add_int(doc, root, "max_tokens", eff_max_tokens);
            yyjson_mut_obj_add_bool(doc, root, "stream", true);
            if (!req.system_prompt.empty()) {
                if (req.enable_prompt_cache) {
                    yyjson_mut_val* sys_arr = yyjson_mut_arr(doc);
                    yyjson_mut_val* sb = yyjson_mut_obj(doc);
                    yyjson_mut_obj_add_str(doc, sb, "type", "text");
                    yyjson_mut_obj_add_str(doc, sb, "text", req.system_prompt.c_str());
                    yyjson_mut_obj_add_val(doc, sb, "cache_control", make_ephemeral_cache_control(doc));
                    yyjson_mut_arr_append(sys_arr, sb);
                    yyjson_mut_obj_add_val(doc, root, "system", sys_arr);
                } else {
                    yyjson_mut_obj_add_str(doc, root, "system", req.system_prompt.c_str());
                }
            }

            if (!req.tools.empty()) {
                yyjson_mut_val* tools = yyjson_mut_arr(doc);
                for (size_t ti = 0; ti < req.tools.size(); ++ti) {
                    const auto& t = req.tools[ti];
                    yyjson_mut_val* to = yyjson_mut_obj(doc);
                    yyjson_mut_obj_add_str(doc, to, "name", t.name.c_str());
                    yyjson_mut_obj_add_str(doc, to, "description", t.description.c_str());
                    yyjson_mut_obj_add_val(doc, to, "input_schema",
                                           parse_json_into_mut(doc, t.input_schema_json));
                    if (req.enable_prompt_cache && ti + 1 == req.tools.size()) {
                        yyjson_mut_obj_add_val(doc, to, "cache_control",
                                               make_ephemeral_cache_control(doc));
                    }
                    yyjson_mut_arr_append(tools, to);
                }
                yyjson_mut_obj_add_val(doc, root, "tools", tools);
            }

            yyjson_mut_val* msgs = yyjson_mut_arr(doc);
            for (size_t mi = 0; mi < req.messages.size(); ++mi) {
                const auto& m = req.messages[mi];
                bool mark_cache = req.enable_prompt_cache && (mi + 1 == req.messages.size());
                yyjson_mut_val* obj = yyjson_mut_obj(doc);
                if (m.role == Role::Tool) {
                    yyjson_mut_obj_add_str(doc, obj, "role", "user");
                    yyjson_mut_val* content = yyjson_mut_arr(doc);
                    for (size_t tri = 0; tri < m.tool_results.size(); ++tri) {
                        const auto& tr = m.tool_results[tri];
                        yyjson_mut_val* b = yyjson_mut_obj(doc);
                        yyjson_mut_obj_add_str(doc, b, "type", "tool_result");
                        yyjson_mut_obj_add_str(doc, b, "tool_use_id", tr.tool_call_id.c_str());
                        yyjson_mut_obj_add_str(doc, b, "content", tr.content.c_str());
                        if (tr.is_error) yyjson_mut_obj_add_bool(doc, b, "is_error", true);
                        if (mark_cache && tri + 1 == m.tool_results.size()) {
                            yyjson_mut_obj_add_val(doc, b, "cache_control",
                                                   make_ephemeral_cache_control(doc));
                        }
                        yyjson_mut_arr_append(content, b);
                    }
                    yyjson_mut_obj_add_val(doc, obj, "content", content);
                } else if (m.role == Role::Assistant &&
                           (!m.tool_calls.empty() ||
                            (!m.thinking.empty() && !m.thinking_signature.empty()))) {
                    yyjson_mut_obj_add_str(doc, obj, "role", "assistant");
                    yyjson_mut_val* content = yyjson_mut_arr(doc);
                    bool keep_thinking = !m.thinking.empty() && !m.thinking_signature.empty() &&
                                         (m.reasoning_model.empty() || m.reasoning_model == req.model);
                    if (keep_thinking) {
                        yyjson_mut_val* thb = yyjson_mut_obj(doc);
                        yyjson_mut_obj_add_str(doc, thb, "type", "thinking");
                        yyjson_mut_obj_add_str(doc, thb, "thinking", m.thinking.c_str());
                        yyjson_mut_obj_add_str(doc, thb, "signature", m.thinking_signature.c_str());
                        yyjson_mut_arr_append(content, thb);
                    }
                    yyjson_mut_val* last_non_think = nullptr;
                    if (!m.text.empty()) {
                        yyjson_mut_val* tb = yyjson_mut_obj(doc);
                        yyjson_mut_obj_add_str(doc, tb, "type", "text");
                        yyjson_mut_obj_add_str(doc, tb, "text", m.text.c_str());
                        yyjson_mut_arr_append(content, tb);
                        last_non_think = tb;
                    }
                    for (const auto& tc : m.tool_calls) {
                        yyjson_mut_val* b = yyjson_mut_obj(doc);
                        yyjson_mut_obj_add_str(doc, b, "type", "tool_use");
                        yyjson_mut_obj_add_str(doc, b, "id", tc.id.c_str());
                        yyjson_mut_obj_add_str(doc, b, "name", tc.name.c_str());
                        yyjson_mut_obj_add_val(doc, b, "input",
                                               parse_json_into_mut(doc, tc.args_json));
                        yyjson_mut_arr_append(content, b);
                        last_non_think = b;
                    }
                    if (mark_cache && last_non_think) {
                        yyjson_mut_obj_add_val(doc, last_non_think, "cache_control",
                                               make_ephemeral_cache_control(doc));
                    }
                    yyjson_mut_obj_add_val(doc, obj, "content", content);
                } else {
                    yyjson_mut_obj_add_str(doc, obj, "role",
                                           m.role == Role::Assistant ? "assistant" : "user");
                    if (mark_cache) {
                        yyjson_mut_val* content = yyjson_mut_arr(doc);
                        yyjson_mut_val* tb = yyjson_mut_obj(doc);
                        yyjson_mut_obj_add_str(doc, tb, "type", "text");
                        yyjson_mut_obj_add_str(doc, tb, "text", m.text.c_str());
                        yyjson_mut_obj_add_val(doc, tb, "cache_control",
                                               make_ephemeral_cache_control(doc));
                        yyjson_mut_arr_append(content, tb);
                        yyjson_mut_obj_add_val(doc, obj, "content", content);
                    } else {
                        yyjson_mut_obj_add_str(doc, obj, "content", m.text.c_str());
                    }
                }
                yyjson_mut_arr_append(msgs, obj);
            }
            yyjson_mut_obj_add_val(doc, root, "messages", msgs);
            break;
        }

        case ProviderKind::OpenAIChat: {
            if (base.empty()) base = "https://api.openai.com";
            if (req.omit_v1_prefix || base.ends_with("/v1")) {
                http.url = base + "/chat/completions";
            } else {
                http.url = base + "/v1/chat/completions";
            }
            if (!req.api_key.empty()) {
                http.headers.emplace_back("Authorization", "Bearer " + req.api_key);
            }

            yyjson_mut_obj_add_str(doc, root, "model", req.model.c_str());
            yyjson_mut_obj_add_bool(doc, root, "stream", true);
            std::string chat_eff = to_lower(trim(req.reasoning_effort));
            int eff_max = req.max_tokens;
            if (!chat_eff.empty() && chat_eff != "off") {
                if (chat_eff == "max" || chat_eff == "xhigh") chat_eff = "high";
                yyjson_mut_obj_add_strcpy(doc, root, "reasoning_effort", chat_eff.c_str());
                if (chat_eff == "high" && eff_max > 0 && eff_max < 32768) {
                    eff_max = 32768;
                }
            }
            if (eff_max > 0) {
                yyjson_mut_obj_add_int(doc, root, "max_tokens", eff_max);
            }
            yyjson_mut_val* stream_opts = yyjson_mut_obj(doc);
            yyjson_mut_obj_add_bool(doc, stream_opts, "include_usage", true);
            yyjson_mut_obj_add_val(doc, root, "stream_options", stream_opts);

            if (!req.tools.empty()) {
                yyjson_mut_obj_add_bool(doc, root, "parallel_tool_calls", true);
                yyjson_mut_val* tools = yyjson_mut_arr(doc);
                for (const auto& t : req.tools) {
                    yyjson_mut_val* to = yyjson_mut_obj(doc);
                    yyjson_mut_obj_add_str(doc, to, "type", "function");
                    yyjson_mut_val* fn = yyjson_mut_obj(doc);
                    yyjson_mut_obj_add_str(doc, fn, "name", t.name.c_str());
                    yyjson_mut_obj_add_str(doc, fn, "description", t.description.c_str());
                    yyjson_mut_obj_add_val(doc, fn, "parameters",
                                           parse_json_into_mut(doc, t.input_schema_json));
                    yyjson_mut_obj_add_val(doc, to, "function", fn);
                    yyjson_mut_arr_append(tools, to);
                }
                yyjson_mut_obj_add_val(doc, root, "tools", tools);
            }

            yyjson_mut_val* msgs = yyjson_mut_arr(doc);
            if (!req.system_prompt.empty()) {
                yyjson_mut_val* sys = yyjson_mut_obj(doc);
                yyjson_mut_obj_add_str(doc, sys, "role", "system");
                yyjson_mut_obj_add_str(doc, sys, "content", req.system_prompt.c_str());
                yyjson_mut_arr_append(msgs, sys);
            }
            for (const auto& m : req.messages) {
                if (m.role == Role::Tool) {
                    for (const auto& tr : m.tool_results) {
                        yyjson_mut_val* obj = yyjson_mut_obj(doc);
                        yyjson_mut_obj_add_str(doc, obj, "role", "tool");
                        yyjson_mut_obj_add_str(doc, obj, "tool_call_id", tr.tool_call_id.c_str());
                        yyjson_mut_obj_add_str(doc, obj, "content", tr.content.c_str());
                        yyjson_mut_arr_append(msgs, obj);
                    }
                } else {
                    yyjson_mut_val* obj = yyjson_mut_obj(doc);
                    yyjson_mut_obj_add_str(doc, obj, "role",
                                           m.role == Role::Assistant ? "assistant" : "user");
                    if (!m.text.empty() || m.tool_calls.empty()) {
                        yyjson_mut_obj_add_str(doc, obj, "content", m.text.c_str());
                    } else {
                        yyjson_mut_obj_add_null(doc, obj, "content");
                    }
                    // Copilot /chat/completions round-trips extended thinking via reasoning_opaque + reasoning_text.
                    if (m.role == Role::Assistant && req.add_copilot_headers && chat_eff != "off" &&
                        !m.thinking_signature.empty() &&
                        (m.reasoning_model.empty() || m.reasoning_model == req.model)) {
                        yyjson_mut_obj_add_str(doc, obj, "reasoning_opaque",
                                               m.thinking_signature.c_str());
                        if (!m.thinking.empty()) {
                            yyjson_mut_obj_add_str(doc, obj, "reasoning_text", m.thinking.c_str());
                        }
                    }
                    if (!m.tool_calls.empty()) {
                        yyjson_mut_val* tcs = yyjson_mut_arr(doc);
                        for (const auto& tc : m.tool_calls) {
                            yyjson_mut_val* tco = yyjson_mut_obj(doc);
                            yyjson_mut_obj_add_str(doc, tco, "id", tc.id.c_str());
                            yyjson_mut_obj_add_str(doc, tco, "type", "function");
                            yyjson_mut_val* fn = yyjson_mut_obj(doc);
                            yyjson_mut_obj_add_str(doc, fn, "name", tc.name.c_str());
                            yyjson_mut_obj_add_str(doc, fn, "arguments",
                                                   tc.args_json.empty() ? "{}" : tc.args_json.c_str());
                            yyjson_mut_obj_add_val(doc, tco, "function", fn);
                            yyjson_mut_arr_append(tcs, tco);
                        }
                        yyjson_mut_obj_add_val(doc, obj, "tool_calls", tcs);
                    }
                    yyjson_mut_arr_append(msgs, obj);
                }
            }
            yyjson_mut_obj_add_val(doc, root, "messages", msgs);
            break;
        }

        case ProviderKind::OpenAIResponses: {
            if (base.empty()) base = "https://api.openai.com";
            if (req.omit_v1_prefix || base.ends_with("/v1")) {
                http.url = base + "/responses";
            } else {
                http.url = base + "/v1/responses";
            }
            if (!req.api_key.empty()) {
                http.headers.emplace_back("Authorization", "Bearer " + req.api_key);
            }

            yyjson_mut_obj_add_str(doc, root, "model", req.model.c_str());
            yyjson_mut_obj_add_bool(doc, root, "stream", true);
            yyjson_mut_obj_add_bool(doc, root, "store", false);
            if (req.enable_prompt_cache && !req.prompt_cache_key.empty()) {
                std::string pck = req.prompt_cache_key.size() > 64
                                      ? req.prompt_cache_key.substr(0, 64)
                                      : req.prompt_cache_key;
                yyjson_mut_obj_add_strcpy(doc, root, "prompt_cache_key", pck.c_str());
            }
            std::string resp_eff = to_lower(trim(req.reasoning_effort));
            if (!resp_eff.empty() && resp_eff != "off") {
                if (resp_eff == "max") resp_eff = "xhigh";
                yyjson_mut_val* ro = yyjson_mut_obj(doc);
                yyjson_mut_obj_add_strcpy(doc, ro, "effort", resp_eff.c_str());
                yyjson_mut_obj_add_str(doc, ro, "summary", "auto");
                yyjson_mut_obj_add_val(doc, root, "reasoning", ro);
                yyjson_mut_val* inc = yyjson_mut_arr(doc);
                yyjson_mut_arr_add_str(doc, inc, "reasoning.encrypted_content");
                yyjson_mut_obj_add_val(doc, root, "include", inc);
            }
            if (req.max_tokens > 0) {
                int eff_max = req.max_tokens < 16 ? 16 : req.max_tokens;
                if ((resp_eff == "high" || resp_eff == "xhigh") && eff_max < 32768) {
                    eff_max = 32768;
                }
                yyjson_mut_obj_add_int(doc, root, "max_output_tokens", eff_max);
            }
            if (!req.system_prompt.empty()) {
                yyjson_mut_obj_add_str(doc, root, "instructions", req.system_prompt.c_str());
            }
            if (!req.tools.empty()) {
                yyjson_mut_obj_add_bool(doc, root, "parallel_tool_calls", true);
                yyjson_mut_val* tools = yyjson_mut_arr(doc);
                for (const auto& t : req.tools) {
                    yyjson_mut_val* to = yyjson_mut_obj(doc);
                    yyjson_mut_obj_add_str(doc, to, "type", "function");
                    yyjson_mut_obj_add_str(doc, to, "name", t.name.c_str());
                    yyjson_mut_obj_add_str(doc, to, "description", t.description.c_str());
                    yyjson_mut_obj_add_val(doc, to, "parameters",
                                           parse_json_into_mut(doc, t.input_schema_json));
                    yyjson_mut_arr_append(tools, to);
                }
                yyjson_mut_obj_add_val(doc, root, "tools", tools);
            }

            yyjson_mut_val* input = yyjson_mut_arr(doc);
            for (const auto& m : req.messages) {
                if (m.role == Role::Tool) {
                    for (const auto& tr : m.tool_results) {
                        yyjson_mut_val* item = yyjson_mut_obj(doc);
                        yyjson_mut_obj_add_str(doc, item, "type", "function_call_output");
                        yyjson_mut_obj_add_str(doc, item, "call_id", tr.tool_call_id.c_str());
                        yyjson_mut_obj_add_str(doc, item, "output", tr.content.c_str());
                        yyjson_mut_arr_append(input, item);
                    }
                } else {
                    if (m.role == Role::Assistant && !m.reasoning_items_json.empty() &&
                        (m.reasoning_model.empty() || m.reasoning_model == req.model)) {
                        for (const auto& rj : m.reasoning_items_json) {
                            yyjson_doc* rdoc = yyjson_read(rj.c_str(), rj.size(), 0);
                            if (rdoc) {
                                yyjson_mut_val* cp = yyjson_val_mut_copy(doc, yyjson_doc_get_root(rdoc));
                                yyjson_doc_free(rdoc);
                                if (cp) yyjson_mut_arr_append(input, cp);
                            }
                        }
                    }
                    if (!m.text.empty() || m.tool_calls.empty()) {
                        yyjson_mut_val* obj = yyjson_mut_obj(doc);
                        yyjson_mut_obj_add_str(doc, obj, "role",
                                               m.role == Role::Assistant ? "assistant" : "user");
                        yyjson_mut_obj_add_str(doc, obj, "content", m.text.c_str());
                        yyjson_mut_arr_append(input, obj);
                    }
                    for (const auto& tc : m.tool_calls) {
                        yyjson_mut_val* fc = yyjson_mut_obj(doc);
                        yyjson_mut_obj_add_str(doc, fc, "type", "function_call");
                        yyjson_mut_obj_add_str(doc, fc, "call_id", tc.id.c_str());
                        yyjson_mut_obj_add_str(doc, fc, "name", tc.name.c_str());
                        yyjson_mut_obj_add_str(doc, fc, "arguments",
                                               tc.args_json.empty() ? "{}" : tc.args_json.c_str());
                        yyjson_mut_arr_append(input, fc);
                    }
                }
            }
            yyjson_mut_obj_add_val(doc, root, "input", input);
            break;
        }

        case ProviderKind::Gemini: {
            if (base.empty()) base = "https://generativelanguage.googleapis.com";
            http.url = base + "/v1beta/models/" + req.model + ":streamGenerateContent?alt=sse";
            if (!req.api_key.empty()) {
                http.headers.emplace_back("x-goog-api-key", req.api_key);
            }

            if (!req.system_prompt.empty()) {
                yyjson_mut_val* sys = yyjson_mut_obj(doc);
                yyjson_mut_val* parts = yyjson_mut_arr(doc);
                yyjson_mut_val* p = yyjson_mut_obj(doc);
                yyjson_mut_obj_add_str(doc, p, "text", req.system_prompt.c_str());
                yyjson_mut_arr_append(parts, p);
                yyjson_mut_obj_add_val(doc, sys, "parts", parts);
                yyjson_mut_obj_add_val(doc, root, "system_instruction", sys);
            }

            if (!req.tools.empty()) {
                yyjson_mut_val* tools = yyjson_mut_arr(doc);
                yyjson_mut_val* wrap = yyjson_mut_obj(doc);
                yyjson_mut_val* fdecls = yyjson_mut_arr(doc);
                for (const auto& t : req.tools) {
                    yyjson_mut_val* fd = yyjson_mut_obj(doc);
                    yyjson_mut_obj_add_str(doc, fd, "name", t.name.c_str());
                    yyjson_mut_obj_add_str(doc, fd, "description", t.description.c_str());
                    yyjson_mut_obj_add_val(doc, fd, "parameters",
                                           parse_json_into_mut(doc, t.input_schema_json));
                    yyjson_mut_arr_append(fdecls, fd);
                }
                yyjson_mut_obj_add_val(doc, wrap, "function_declarations", fdecls);
                yyjson_mut_arr_append(tools, wrap);
                yyjson_mut_obj_add_val(doc, root, "tools", tools);
            }

            yyjson_mut_val* contents = yyjson_mut_arr(doc);
            for (const auto& m : req.messages) {
                yyjson_mut_val* c = yyjson_mut_obj(doc);
                yyjson_mut_val* parts = yyjson_mut_arr(doc);
                if (m.role == Role::Tool) {
                    yyjson_mut_obj_add_str(doc, c, "role", "user");
                    for (const auto& tr : m.tool_results) {
                        yyjson_mut_val* p = yyjson_mut_obj(doc);
                        yyjson_mut_val* fr = yyjson_mut_obj(doc);
                        yyjson_mut_obj_add_str(doc, fr, "name", tr.tool_name.c_str());
                        yyjson_mut_val* resp = yyjson_mut_obj(doc);
                        yyjson_mut_obj_add_str(doc, resp, "result", tr.content.c_str());
                        if (tr.is_error) yyjson_mut_obj_add_bool(doc, resp, "is_error", true);
                        yyjson_mut_obj_add_val(doc, fr, "response", resp);
                        yyjson_mut_obj_add_val(doc, p, "functionResponse", fr);
                        yyjson_mut_arr_append(parts, p);
                    }
                } else {
                    yyjson_mut_obj_add_str(doc, c, "role",
                                           m.role == Role::Assistant ? "model" : "user");
                    if (!m.text.empty() || m.tool_calls.empty()) {
                        yyjson_mut_val* p = yyjson_mut_obj(doc);
                        yyjson_mut_obj_add_str(doc, p, "text", m.text.c_str());
                        yyjson_mut_arr_append(parts, p);
                    }
                    for (const auto& tc : m.tool_calls) {
                        yyjson_mut_val* p = yyjson_mut_obj(doc);
                        yyjson_mut_val* fc = yyjson_mut_obj(doc);
                        yyjson_mut_obj_add_str(doc, fc, "name", tc.name.c_str());
                        yyjson_mut_obj_add_val(doc, fc, "args",
                                               parse_json_into_mut(doc, tc.args_json));
                        yyjson_mut_obj_add_val(doc, p, "functionCall", fc);
                        yyjson_mut_arr_append(parts, p);
                    }
                }
                yyjson_mut_obj_add_val(doc, c, "parts", parts);
                yyjson_mut_arr_append(contents, c);
            }
            yyjson_mut_obj_add_val(doc, root, "contents", contents);

            if (req.max_tokens > 0) {
                std::string gem_eff = to_lower(trim(req.reasoning_effort));
                int eff_max = req.max_tokens;
                if ((gem_eff == "high" || gem_eff == "max" || gem_eff == "xhigh") &&
                    eff_max < 32768) {
                    eff_max = 32768;
                }
                yyjson_mut_val* gen = yyjson_mut_obj(doc);
                yyjson_mut_obj_add_int(doc, gen, "maxOutputTokens", eff_max);
                yyjson_mut_obj_add_val(doc, root, "generationConfig", gen);
            }
            break;
        }
    }

    if (req.add_copilot_headers) {
        bool is_agent = !req.messages.empty() && req.messages.back().role != Role::User;
        for (const auto& [k, v] : build_copilot_headers(is_agent)) {
            set_or_replace_header(http.headers, k, v);
        }
    }
    for (const auto& [k, v] : req.extra_headers) {
        set_or_replace_header(http.headers, k, v);
    }

    http.body = serialize_mut_doc(doc);
    yyjson_mut_doc_free(doc);
    return Result<HttpRequest>::Ok(std::move(http));
}

// --- ProviderStreamDecoder ---

ProviderStreamDecoder::ProviderStreamDecoder(ProviderKind kind, StreamEventCallback cb)
    : kind_(kind),
      cb_(std::move(cb)),
      sse_([this](const SseEvent& ev) { return handle_sse(ev); }) {}

bool ProviderStreamDecoder::feed(std::string_view bytes) { return sse_.feed(bytes); }

bool ProviderStreamDecoder::finish() {
    bool ok = sse_.finish();
    if (ok && !done_emitted_) {
        if (active_tool_) {
            StreamEvent end_ev;
            end_ev.kind = StreamEventKind::ToolCallEnd;
            end_ev.tool_id = active_tool_id_;
            end_ev.tool_name = active_tool_name_;
            active_tool_ = false;
            emit(end_ev);
        }
        done_emitted_ = true;
        StreamEvent done;
        done.kind = StreamEventKind::Done;
        return emit(done);
    }
    return ok;
}

bool ProviderStreamDecoder::emit(const StreamEvent& ev) {
    if (!cb_) return true;
    return cb_(ev);
}

bool ProviderStreamDecoder::handle_sse(const SseEvent& ev) {
    switch (kind_) {
        case ProviderKind::Anthropic:       return handle_anthropic(ev);
        case ProviderKind::OpenAIChat:      return handle_openai_chat(ev);
        case ProviderKind::OpenAIResponses: return handle_openai_responses(ev);
        case ProviderKind::Gemini:          return handle_gemini(ev);
    }
    return true;
}

bool ProviderStreamDecoder::handle_anthropic(const SseEvent& ev) {
    if (ev.data.empty()) return true;
    yyjson_doc* doc = yyjson_read(ev.data.c_str(), ev.data.size(), 0);
    if (!doc) return true;
    yyjson_val* root = yyjson_doc_get_root(doc);
    std::string type = json_str_or(root, "type");
    if (type.empty()) type = ev.event;

    bool cont = true;
    if (type == "message_start") {
        yyjson_val* msg = yyjson_obj_get(root, "message");
        yyjson_val* usage = msg ? yyjson_obj_get(msg, "usage") : nullptr;
        if (usage) {
            StreamEvent u;
            u.kind = StreamEventKind::Usage;
            u.input_tokens = json_i64_or(usage, "input_tokens");
            u.output_tokens = json_i64_or(usage, "output_tokens");
            u.cache_read_tokens = json_i64_or(usage, "cache_read_input_tokens");
            cont = emit(u);
        }
    } else if (type == "content_block_start") {
        yyjson_val* cb = yyjson_obj_get(root, "content_block");
        std::string cb_type = json_str_or(cb, "type");
        if (cb_type == "tool_use") {
            active_tool_ = true;
            active_tool_id_ = json_str_or(cb, "id");
            active_tool_name_ = json_str_or(cb, "name");
            StreamEvent tc;
            tc.kind = StreamEventKind::ToolCallStart;
            tc.tool_id = active_tool_id_;
            tc.tool_name = active_tool_name_;
            cont = emit(tc);
        }
    } else if (type == "content_block_delta") {
        yyjson_val* delta = yyjson_obj_get(root, "delta");
        std::string dtype = json_str_or(delta, "type");
        if (dtype == "text_delta") {
            StreamEvent d;
            d.kind = StreamEventKind::TextDelta;
            d.text = json_str_or(delta, "text");
            if (!d.text.empty()) cont = emit(d);
        } else if (dtype == "thinking_delta") {
            StreamEvent d;
            d.kind = StreamEventKind::ReasoningDelta;
            d.text = json_str_or(delta, "thinking");
            if (!d.text.empty()) cont = emit(d);
        } else if (dtype == "signature_delta") {
            StreamEvent d;
            d.kind = StreamEventKind::ThinkingSignatureDelta;
            d.text = json_str_or(delta, "signature");
            if (!d.text.empty()) cont = emit(d);
        } else if (dtype == "input_json_delta") {
            StreamEvent d;
            d.kind = StreamEventKind::ToolCallArgDelta;
            d.tool_id = active_tool_id_;
            d.tool_name = active_tool_name_;
            d.text = json_str_or(delta, "partial_json");
            if (!d.text.empty()) cont = emit(d);
        }
    } else if (type == "content_block_stop") {
        if (active_tool_) {
            StreamEvent d;
            d.kind = StreamEventKind::ToolCallEnd;
            d.tool_id = active_tool_id_;
            d.tool_name = active_tool_name_;
            active_tool_ = false;
            cont = emit(d);
        }
    } else if (type == "message_delta") {
        yyjson_val* usage = yyjson_obj_get(root, "usage");
        if (usage) {
            StreamEvent u;
            u.kind = StreamEventKind::Usage;
            u.input_tokens = json_i64_or(usage, "input_tokens");
            u.output_tokens = json_i64_or(usage, "output_tokens");
            u.cache_read_tokens = json_i64_or(usage, "cache_read_input_tokens");
            cont = emit(u);
        }
        yyjson_val* delta = yyjson_obj_get(root, "delta");
        std::string sr = json_str_or(delta, "stop_reason");
        if (cont && !sr.empty()) {
            done_emitted_ = true;
            StreamEvent done;
            done.kind = StreamEventKind::Done;
            done.stop_reason = sr;
            cont = emit(done);
        }
    } else if (type == "message_stop") {
        if (!done_emitted_) {
            done_emitted_ = true;
            StreamEvent done;
            done.kind = StreamEventKind::Done;
            cont = emit(done);
        }
    } else if (type == "error") {
        yyjson_val* err = yyjson_obj_get(root, "error");
        StreamEvent e;
        e.kind = StreamEventKind::Error;
        e.text = json_str_or(err, "message");
        if (e.text.empty()) e.text = ev.data;
        cont = emit(e);
    }

    yyjson_doc_free(doc);
    return cont;
}

bool ProviderStreamDecoder::handle_openai_chat(const SseEvent& ev) {
    if (ev.data.empty()) return true;
    if (ev.data == "[DONE]") {
        if (active_tool_) {
            StreamEvent end_ev;
            end_ev.kind = StreamEventKind::ToolCallEnd;
            end_ev.tool_id = active_tool_id_;
            end_ev.tool_name = active_tool_name_;
            active_tool_ = false;
            emit(end_ev);
        }
        if (!done_emitted_) {
            done_emitted_ = true;
            StreamEvent done;
            done.kind = StreamEventKind::Done;
            return emit(done);
        }
        return true;
    }

    yyjson_doc* doc = yyjson_read(ev.data.c_str(), ev.data.size(), 0);
    if (!doc) return true;
    yyjson_val* root = yyjson_doc_get_root(doc);
    bool cont = true;

    if (yyjson_val* err = yyjson_obj_get(root, "error"); yyjson_is_obj(err)) {
        StreamEvent e;
        e.kind = StreamEventKind::Error;
        e.text = json_str_or(err, "message");
        if (e.text.empty()) e.text = ev.data;
        cont = emit(e);
        yyjson_doc_free(doc);
        return cont;
    }

    if (yyjson_val* choices = yyjson_obj_get(root, "choices"); yyjson_is_arr(choices)) {
        yyjson_val* c0 = yyjson_arr_get_first(choices);
        if (c0) {
            yyjson_val* delta = yyjson_obj_get(c0, "delta");
            if (delta) {
                std::string reasoning = json_str_or(delta, "reasoning_content");
                if (reasoning.empty()) reasoning = json_str_or(delta, "reasoning");
                if (reasoning.empty()) reasoning = json_str_or(delta, "reasoning_text");
                if (!reasoning.empty()) {
                    StreamEvent r;
                    r.kind = StreamEventKind::ReasoningDelta;
                    r.text = std::move(reasoning);
                    cont = emit(r);
                }

                std::string opaque = json_str_or(delta, "reasoning_opaque");
                if (cont && !opaque.empty() && !saw_reasoning_opaque_) {
                    saw_reasoning_opaque_ = true;
                    StreamEvent sig;
                    sig.kind = StreamEventKind::ThinkingSignatureDelta;
                    sig.text = std::move(opaque);
                    cont = emit(sig);
                }

                std::string content = json_str_or(delta, "content");
                if (cont && !content.empty()) {
                    StreamEvent t;
                    t.kind = StreamEventKind::TextDelta;
                    t.text = std::move(content);
                    cont = emit(t);
                }

                if (cont) {
                    yyjson_val* tcs = yyjson_obj_get(delta, "tool_calls");
                    if (yyjson_is_arr(tcs)) {
                        size_t idx = 0, max = 0;
                        yyjson_val* tc = nullptr;
                        yyjson_arr_foreach(tcs, idx, max, tc) {
                            std::string tid = json_str_or(tc, "id");
                            yyjson_val* fn = yyjson_obj_get(tc, "function");
                            std::string fname = json_str_or(fn, "name");
                            std::string args = json_str_or(fn, "arguments");
                            if (!tid.empty() || !fname.empty()) {
                                if (active_tool_) {
                                    StreamEvent end_ev;
                                    end_ev.kind = StreamEventKind::ToolCallEnd;
                                    end_ev.tool_id = active_tool_id_;
                                    end_ev.tool_name = active_tool_name_;
                                    cont = emit(end_ev);
                                }
                                active_tool_ = true;
                                if (!tid.empty()) active_tool_id_ = tid;
                                if (!fname.empty()) active_tool_name_ = fname;
                                StreamEvent st;
                                st.kind = StreamEventKind::ToolCallStart;
                                st.tool_id = active_tool_id_;
                                st.tool_name = active_tool_name_;
                                if (cont) cont = emit(st);
                            }
                            if (cont && !args.empty()) {
                                StreamEvent ad;
                                ad.kind = StreamEventKind::ToolCallArgDelta;
                                ad.tool_id = active_tool_id_;
                                ad.tool_name = active_tool_name_;
                                ad.text = std::move(args);
                                cont = emit(ad);
                            }
                        }
                    }
                }
            }

            std::string finish_reason = json_str_or(c0, "finish_reason");
            if (cont && !finish_reason.empty()) {
                if (active_tool_) {
                    StreamEvent end_ev;
                    end_ev.kind = StreamEventKind::ToolCallEnd;
                    end_ev.tool_id = active_tool_id_;
                    end_ev.tool_name = active_tool_name_;
                    active_tool_ = false;
                    cont = emit(end_ev);
                }
                if (cont && !done_emitted_) {
                    done_emitted_ = true;
                    StreamEvent done;
                    done.kind = StreamEventKind::Done;
                    done.stop_reason = std::move(finish_reason);
                    cont = emit(done);
                }
            }
        }
    }

    if (cont) {
        if (yyjson_val* usage = yyjson_obj_get(root, "usage"); yyjson_is_obj(usage)) {
            StreamEvent u;
            u.kind = StreamEventKind::Usage;
            u.input_tokens = json_i64_or(usage, "prompt_tokens");
            u.output_tokens = json_i64_or(usage, "completion_tokens");
            if (yyjson_val* pd = yyjson_obj_get(usage, "prompt_tokens_details"); yyjson_is_obj(pd)) {
                u.cache_read_tokens = json_i64_or(pd, "cached_tokens");
            }
            cont = emit(u);
        }
    }

    yyjson_doc_free(doc);
    return cont;
}

bool ProviderStreamDecoder::handle_openai_responses(const SseEvent& ev) {
    if (ev.data.empty()) return true;
    yyjson_doc* doc = yyjson_read(ev.data.c_str(), ev.data.size(), 0);
    if (!doc) return true;
    yyjson_val* root = yyjson_doc_get_root(doc);
    std::string type = json_str_or(root, "type");
    if (type.empty()) type = ev.event;

    bool cont = true;
    if (type == "response.output_text.delta") {
        StreamEvent d;
        d.kind = StreamEventKind::TextDelta;
        d.text = json_str_or(root, "delta");
        if (!d.text.empty()) cont = emit(d);
    } else if (type == "response.reasoning_summary_text.delta" ||
               type == "response.reasoning_text.delta") {
        StreamEvent d;
        d.kind = StreamEventKind::ReasoningDelta;
        d.text = json_str_or(root, "delta");
        if (!d.text.empty()) cont = emit(d);
    } else if (type == "response.output_item.added") {
        yyjson_val* item = yyjson_obj_get(root, "item");
        if (json_str_or(item, "type") == "function_call") {
            active_tool_ = true;
            active_tool_has_args_ = false;
            active_tool_id_ = json_str_or(item, "call_id");
            if (active_tool_id_.empty()) active_tool_id_ = json_str_or(item, "id");
            active_tool_name_ = json_str_or(item, "name");
            StreamEvent st;
            st.kind = StreamEventKind::ToolCallStart;
            st.tool_id = active_tool_id_;
            st.tool_name = active_tool_name_;
            cont = emit(st);
        }
    } else if (type == "response.function_call_arguments.delta") {
        StreamEvent d;
        d.kind = StreamEventKind::ToolCallArgDelta;
        d.tool_id = active_tool_id_;
        d.tool_name = active_tool_name_;
        d.text = json_str_or(root, "delta");
        if (!d.text.empty()) {
            active_tool_has_args_ = true;
            cont = emit(d);
        }
    } else if (type == "response.function_call_arguments.done") {
        if (active_tool_) {
            if (!active_tool_has_args_) {
                std::string full_args = json_str_or(root, "arguments");
                if (!full_args.empty()) {
                    StreamEvent ad;
                    ad.kind = StreamEventKind::ToolCallArgDelta;
                    ad.tool_id = active_tool_id_;
                    ad.tool_name = active_tool_name_;
                    ad.text = std::move(full_args);
                    active_tool_has_args_ = true;
                    cont = emit(ad);
                }
            }
            if (cont) {
                StreamEvent d;
                d.kind = StreamEventKind::ToolCallEnd;
                d.tool_id = active_tool_id_;
                d.tool_name = active_tool_name_;
                active_tool_ = false;
                active_tool_has_args_ = false;
                cont = emit(d);
            }
        }
    } else if (type == "response.output_item.done") {
        yyjson_val* item = yyjson_obj_get(root, "item");
        std::string itype = json_str_or(item, "type");
        if (itype == "reasoning" && item) {
            size_t rlen = 0;
            char* raw = yyjson_val_write(item, 0, &rlen);
            if (raw) {
                StreamEvent re;
                re.kind = StreamEventKind::ReasoningItem;
                re.text.assign(raw, rlen);
                std::free(raw);
                cont = emit(re);
            }
        } else if (active_tool_ && itype == "function_call") {
            if (!active_tool_has_args_) {
                std::string full_args = json_str_or(item, "arguments");
                if (!full_args.empty()) {
                    StreamEvent ad;
                    ad.kind = StreamEventKind::ToolCallArgDelta;
                    ad.tool_id = active_tool_id_;
                    ad.tool_name = active_tool_name_;
                    ad.text = std::move(full_args);
                    active_tool_has_args_ = true;
                    cont = emit(ad);
                }
            }
            if (cont) {
                StreamEvent d;
                d.kind = StreamEventKind::ToolCallEnd;
                d.tool_id = active_tool_id_;
                d.tool_name = active_tool_name_;
                active_tool_ = false;
                active_tool_has_args_ = false;
                cont = emit(d);
            }
        }
    } else if (type == "response.completed") {
        yyjson_val* resp = yyjson_obj_get(root, "response");
        yyjson_val* usage = resp ? yyjson_obj_get(resp, "usage") : nullptr;
        if (usage) {
            StreamEvent u;
            u.kind = StreamEventKind::Usage;
            u.input_tokens = json_i64_or(usage, "input_tokens");
            u.output_tokens = json_i64_or(usage, "output_tokens");
            if (yyjson_val* id = yyjson_obj_get(usage, "input_tokens_details"); yyjson_is_obj(id)) {
                u.cache_read_tokens = json_i64_or(id, "cached_tokens");
            }
            cont = emit(u);
        }
        if (cont && !done_emitted_) {
            done_emitted_ = true;
            StreamEvent done;
            done.kind = StreamEventKind::Done;
            done.stop_reason = json_str_or(resp, "status");
            cont = emit(done);
        }
    } else if (type == "error" || type == "response.failed") {
        StreamEvent e;
        e.kind = StreamEventKind::Error;
        e.text = json_str_or(root, "message");
        if (e.text.empty()) {
            e.text = json_str_or(yyjson_obj_get(root, "error"), "message");
        }
        if (e.text.empty()) {
            yyjson_val* resp = yyjson_obj_get(root, "response");
            e.text = json_str_or(yyjson_obj_get(resp, "error"), "message");
        }
        if (e.text.empty()) e.text = ev.data;
        cont = emit(e);
    }

    yyjson_doc_free(doc);
    return cont;
}

bool ProviderStreamDecoder::handle_gemini(const SseEvent& ev) {
    if (ev.data.empty()) return true;
    yyjson_doc* doc = yyjson_read(ev.data.c_str(), ev.data.size(), 0);
    if (!doc) return true;
    yyjson_val* root = yyjson_doc_get_root(doc);
    bool cont = true;

    if (yyjson_val* err = yyjson_obj_get(root, "error"); yyjson_is_obj(err)) {
        StreamEvent e;
        e.kind = StreamEventKind::Error;
        e.text = json_str_or(err, "message");
        if (e.text.empty()) e.text = ev.data;
        cont = emit(e);
        yyjson_doc_free(doc);
        return cont;
    }

    if (yyjson_val* cands = yyjson_obj_get(root, "candidates"); yyjson_is_arr(cands)) {
        yyjson_val* c0 = yyjson_arr_get_first(cands);
        if (c0) {
            yyjson_val* content = yyjson_obj_get(c0, "content");
            yyjson_val* parts = content ? yyjson_obj_get(content, "parts") : nullptr;
            if (yyjson_is_arr(parts)) {
                size_t idx = 0, max = 0;
                yyjson_val* p = nullptr;
                yyjson_arr_foreach(parts, idx, max, p) {
                    if (!cont) break;
                    yyjson_val* thought = yyjson_obj_get(p, "thought");
                    bool is_thought = yyjson_is_true(thought);
                    std::string text = json_str_or(p, "text");
                    if (!text.empty()) {
                        StreamEvent d;
                        d.kind = is_thought ? StreamEventKind::ReasoningDelta
                                            : StreamEventKind::TextDelta;
                        d.text = std::move(text);
                        cont = emit(d);
                    }
                    if (cont) {
                        if (yyjson_val* fc = yyjson_obj_get(p, "functionCall"); yyjson_is_obj(fc)) {
                            std::string fname = json_str_or(fc, "name");
                            std::string fid = generate_id("gcall");
                            StreamEvent st;
                            st.kind = StreamEventKind::ToolCallStart;
                            st.tool_id = fid;
                            st.tool_name = fname;
                            cont = emit(st);
                            if (cont) {
                                yyjson_val* args = yyjson_obj_get(fc, "args");
                                if (args) {
                                    size_t alen = 0;
                                    char* raw = yyjson_val_write(args, 0, &alen);
                                    if (raw) {
                                        StreamEvent ad;
                                        ad.kind = StreamEventKind::ToolCallArgDelta;
                                        ad.tool_id = fid;
                                        ad.tool_name = fname;
                                        ad.text.assign(raw, alen);
                                        std::free(raw);
                                        cont = emit(ad);
                                    }
                                }
                            }
                            if (cont) {
                                StreamEvent en;
                                en.kind = StreamEventKind::ToolCallEnd;
                                en.tool_id = fid;
                                en.tool_name = fname;
                                cont = emit(en);
                            }
                        }
                    }
                }
            }

            std::string finish = json_str_or(c0, "finishReason");
            if (cont && !finish.empty() && !done_emitted_) {
                if (yyjson_val* um = yyjson_obj_get(root, "usageMetadata"); yyjson_is_obj(um)) {
                    StreamEvent u;
                    u.kind = StreamEventKind::Usage;
                    u.input_tokens = json_i64_or(um, "promptTokenCount");
                    u.output_tokens = json_i64_or(um, "candidatesTokenCount");
                    u.cache_read_tokens = json_i64_or(um, "cachedContentTokenCount");
                    cont = emit(u);
                }
                if (cont) {
                    done_emitted_ = true;
                    StreamEvent done;
                    done.kind = StreamEventKind::Done;
                    done.stop_reason = std::move(finish);
                    cont = emit(done);
                }
            }
        }
    }

    yyjson_doc_free(doc);
    return cont;
}

Status stream_completion(const HttpClient& http,
                         const CompletionRequest& req,
                         const StreamEventCallback& cb) {
    CompletionRequest effective = req;

    std::string aws_region;
    std::string aws_service;
    if (effective.auth_kind == ProviderAuthKind::GitHubCopilot) {
        auto tok = resolve_copilot_token(http, effective.store, effective.api_key,
                                         effective.enterprise_domain,
                                         effective.insecure_skip_verify);
        if (!tok.ok()) {
            return Status::Err(tok.error->message);
        }
        effective.api_key = tok.value->access_token;
        if (effective.base_url.empty()) {
            effective.base_url = copilot_base_url_from_token(tok.value->access_token,
                                                             tok.value->enterprise_domain);
        }
        effective.omit_v1_prefix = true;
        effective.anthropic_bearer_auth = true;
        effective.add_copilot_headers = true;
    } else if (effective.auth_kind == ProviderAuthKind::AwsSigV4) {
        aws_region = resolve_aws_region(effective.aws_region, effective.aws_profile);
        aws_service = effective.aws_service.empty() ? "bedrock-mantle" : effective.aws_service;
        if (effective.base_url.empty()) {
            effective.base_url = "https://bedrock-mantle." + aws_region + ".api.aws/openai/v1";
        }
    }

    auto http_req = build_provider_http_request(effective);
    if (!http_req.ok()) {
        return Status::Err(http_req.error->message);
    }

    int max_attempts = std::clamp(effective.max_retries, 0, 5) + 1;
    for (int attempt = 0; attempt < max_attempts; ++attempt) {
        HttpRequest attempt_req = *http_req.value;
        if (effective.auth_kind == ProviderAuthKind::AwsSigV4 && effective.api_key.empty()) {
            auto creds = resolve_aws_credentials(effective.aws_profile);
            if (!creds.ok()) {
                return Status::Err(creds.error->message);
            }
            auto sign_st = sign_aws_sigv4(attempt_req, *creds.value, aws_region, aws_service);
            if (!sign_st.ok()) {
                return Status::Err(sign_st.error->message);
            }
        }

        bool emitted_any = false;
        bool user_cancelled = false;
        ProviderStreamDecoder decoder(effective.provider, [&](const StreamEvent& ev) {
            if (ev.kind == StreamEventKind::TextDelta ||
                ev.kind == StreamEventKind::ReasoningDelta ||
                ev.kind == StreamEventKind::ToolCallStart) {
                emitted_any = true;
            }
            bool cont = cb ? cb(ev) : true;
            if (!cont) user_cancelled = true;
            return cont;
        });

        int status_code = 0;
        std::string status_text;
        std::string retry_after_hdr;
        std::string err_body;

        auto meta_res = http.request_stream(
            attempt_req,
            [&](const HttpResponseMeta& meta) {
                status_code = meta.status_code;
                status_text = meta.status_text;
                retry_after_hdr = meta.get_header("retry-after");
                return true;
            },
            [&](std::string_view chunk) {
                if (status_code >= 200 && status_code < 300) {
                    return decoder.feed(chunk);
                }
                if (err_body.size() < 8192) {
                    err_body.append(chunk);
                }
                return true;
            });

        if (user_cancelled) {
            return Status::Ok();
        }

        bool can_retry = (attempt + 1 < max_attempts) && !emitted_any;
        if (!meta_res.ok()) {
            if (can_retry) {
                int delay_ms = 500 * (1 << attempt);
                poll(nullptr, 0, delay_ms);
                continue;
            }
            return Status::Err(meta_res.error->message, meta_res.error->code);
        }
        if (status_code < 200 || status_code >= 300) {
            if (can_retry && is_retryable_http_status(status_code)) {
                int delay_ms = parse_retry_after_ms(retry_after_hdr);
                if (delay_ms <= 0) delay_ms = 500 * (1 << attempt) + (attempt * 500);
                poll(nullptr, 0, delay_ms);
                continue;
            }
            std::string msg = "HTTP " + std::to_string(status_code) + " " + status_text;
            if (!err_body.empty()) msg += ": " + trim(err_body);
            return Status::Err(std::move(msg), status_code);
        }

        decoder.finish();
        return Status::Ok();
    }
    return Status::Err("Request failed after retries");
}

std::string format_stream_event_jsonl(const StreamEvent& ev) {
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);

    const char* type = "unknown";
    switch (ev.kind) {
        case StreamEventKind::TextDelta:              type = "text_delta"; break;
        case StreamEventKind::ReasoningDelta:         type = "reasoning_delta"; break;
        case StreamEventKind::ThinkingSignatureDelta: type = "thinking_signature_delta"; break;
        case StreamEventKind::ReasoningItem:          type = "reasoning_item"; break;
        case StreamEventKind::ToolCallStart:          type = "tool_call_start"; break;
        case StreamEventKind::ToolCallArgDelta:       type = "tool_call_arg_delta"; break;
        case StreamEventKind::ToolCallEnd:            type = "tool_call_end"; break;
        case StreamEventKind::Usage:                  type = "usage"; break;
        case StreamEventKind::Done:                   type = "done"; break;
        case StreamEventKind::Error:                  type = "error"; break;
    }
    yyjson_mut_obj_add_str(doc, root, "type", type);
    if (!ev.text.empty()) yyjson_mut_obj_add_str(doc, root, "text", ev.text.c_str());
    if (!ev.tool_id.empty()) yyjson_mut_obj_add_str(doc, root, "tool_id", ev.tool_id.c_str());
    if (!ev.tool_name.empty()) yyjson_mut_obj_add_str(doc, root, "tool_name", ev.tool_name.c_str());
    if (!ev.stop_reason.empty())
        yyjson_mut_obj_add_str(doc, root, "stop_reason", ev.stop_reason.c_str());
    if (ev.kind == StreamEventKind::Usage) {
        yyjson_mut_obj_add_int(doc, root, "input_tokens", ev.input_tokens);
        yyjson_mut_obj_add_int(doc, root, "output_tokens", ev.output_tokens);
        if (ev.cache_read_tokens > 0) {
            yyjson_mut_obj_add_int(doc, root, "cache_read_tokens", ev.cache_read_tokens);
        }
    }

    std::string out = serialize_mut_doc(doc);
    yyjson_mut_doc_free(doc);
    return out;
}

}  // namespace proteus
