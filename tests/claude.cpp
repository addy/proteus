// The conversation as the providers get it: what was sent stays as it was, replies come back unchanged, and a
// summary takes the place of older messages only if there is one. Also how a session goes on when Claude refuses it.
#include "mock_model.hpp"

#include "core/agent_loop.hpp"
#include "llm/provider.hpp"
#include "store/store.hpp"

#include "yyjson.h"

#include <algorithm>
#include <cstdlib>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <tuple>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

using ApiKind = proteus::ProviderKind;
using proteus::Message;
using proteus::Role;

constexpr ApiKind kApis[] = {ApiKind::Anthropic, ApiKind::OpenAIChat, ApiKind::OpenAIResponses, ApiKind::Gemini};

bool has(const std::string& text, const std::string& part) { return text.find(part) != std::string::npos; }

std::string text_at(yyjson_val* obj, const char* key) {
    const char* s = yyjson_get_str(yyjson_obj_get(obj, key));
    return s ? s : "";
}

// JSON with sorted keys and without cache markers, which no provider compares.
std::string canon(yyjson_val* v) {
    std::string out;
    size_t i = 0, n = 0;
    if (yyjson_is_arr(v)) {
        yyjson_val* e = nullptr;
        yyjson_arr_foreach(v, i, n, e) out += (i ? "," : "") + canon(e);
        return "[" + out + "]";
    }
    if (yyjson_is_obj(v)) {
        std::map<std::string, std::string> fields;
        yyjson_val *k = nullptr, *e = nullptr;
        yyjson_obj_foreach(v, i, n, k, e) {
            if (std::string(yyjson_get_str(k)) != "cache_control") fields[yyjson_get_str(k)] = canon(e);
        }
        for (const auto& [key, value] : fields) out += (out.empty() ? "" : ",") + json_quote(key) + ":" + value;
        return "{" + out + "}";
    }
    char* raw = v ? yyjson_val_write(v, 0, nullptr) : nullptr;
    if (raw) out = raw;
    std::free(raw);
    return out;
}

std::string canon(const std::string& json) {
    yyjson_doc* doc = yyjson_read(json.data(), json.size(), 0);
    std::string out = doc ? canon(yyjson_doc_get_root(doc)) : "not JSON: " + json;
    if (doc) yyjson_doc_free(doc);
    return out;
}

// The parts of a request that every later request has to repeat.
struct Request {
    std::string system, tools;
    std::vector<std::string> items;  // the conversation: messages, items or parts, as the API has them
    std::string problem;             // why any provider would refuse it
    bool wants_summary = false;
};

Request read_request(ApiKind kind, const std::string& body) {
    Request r;
    yyjson_doc* doc = yyjson_read(body.data(), body.size(), 0);  // takes only valid UTF-8
    if (!doc) {
        r.problem = "not valid JSON";
        return r;
    }
    yyjson_val* root = yyjson_doc_get_root(doc);
    std::vector<std::string> open_calls;
    auto fail = [&](const std::string& what) {
        if (r.problem.empty()) r.problem = what;
    };
    auto on_result = [&](const std::string& id, const std::string& content) {
        auto it = std::find(open_calls.begin(), open_calls.end(), id);
        if (it == open_calls.end()) fail("a result without a call: " + id);
        else open_calls.erase(it);
        if (content.empty()) fail("an empty result: " + id);
    };
    auto on_text = [&](const std::string& role, const std::string& text) {
        if (!open_calls.empty()) fail("a call without a result: " + open_calls.front());
        if (text.find_first_not_of(" \t\r\n") == std::string::npos) fail("an empty text from the " + role);
    };

    yyjson_val *msg = nullptr, *part = nullptr;
    size_t i = 0, n = 0, j = 0, m = 0;
    r.tools = canon(yyjson_obj_get(root, "tools"));
    r.wants_summary = has(body, "Conversation to compact:");
    switch (kind) {
        case ApiKind::Anthropic: {
            r.system = canon(yyjson_obj_get(root, "system"));
            r.wants_summary = r.wants_summary || yyjson_obj_get(root, "compaction");
            std::string last_type;
            yyjson_arr_foreach(yyjson_obj_get(root, "messages"), i, n, msg) {
                const std::string role = text_at(msg, "role");
                yyjson_val* content = yyjson_obj_get(msg, "content");
                if (yyjson_is_str(content)) on_text(role, text_at(msg, "content"));
                else if (yyjson_arr_size(content) == 0) fail("an empty message from the " + role);
                yyjson_arr_foreach(content, j, m, part) {
                    last_type = text_at(part, "type");
                    if (last_type == "text") on_text(role, text_at(part, "text"));
                    else if (last_type == "tool_use") open_calls.push_back(text_at(part, "id"));
                    else if (last_type == "tool_result") on_result(text_at(part, "tool_use_id"), text_at(part, "content"));
                    else if (role != "assistant") fail(last_type + " in a user message");
                }
                r.items.push_back(canon(msg));
            }
            if (has(last_type, "thinking")) fail("the request ends with a thinking block");
            break;
        }
        case ApiKind::OpenAIChat:
            yyjson_arr_foreach(yyjson_obj_get(root, "messages"), i, n, msg) {
                const std::string role = text_at(msg, "role");
                if (role == "system") {
                    r.system = canon(msg);
                    continue;
                }
                yyjson_val* calls = yyjson_obj_get(msg, "tool_calls");
                if (role == "tool") on_result(text_at(msg, "tool_call_id"), text_at(msg, "content"));
                else if (!calls || yyjson_is_str(yyjson_obj_get(msg, "content"))) on_text(role, text_at(msg, "content"));
                yyjson_arr_foreach(calls, j, m, part) open_calls.push_back(text_at(part, "id"));
                r.items.push_back(canon(msg));
            }
            break;
        case ApiKind::OpenAIResponses:
            r.system = canon(yyjson_obj_get(root, "instructions"));
            yyjson_arr_foreach(yyjson_obj_get(root, "input"), i, n, msg) {
                const std::string type = text_at(msg, "type"), role = text_at(msg, "role");
                if (role == "developer" || role == "system") {
                    r.system += canon(msg);
                    continue;
                }
                if (type == "function_call") open_calls.push_back(text_at(msg, "call_id"));
                else if (type == "function_call_output") on_result(text_at(msg, "call_id"), text_at(msg, "output"));
                else if (type != "reasoning") on_text(role, text_at(msg, "content"));
                r.items.push_back(canon(msg));
            }
            break;
        case ApiKind::Gemini:
            r.system = canon(yyjson_obj_get(root, "system_instruction"));
            // Neighbouring messages of one role are sent as one, so the parts are what stays the same.
            yyjson_arr_foreach(yyjson_obj_get(root, "contents"), i, n, msg) {
                const std::string role = text_at(msg, "role");
                yyjson_arr_foreach(yyjson_obj_get(msg, "parts"), j, m, part) {
                    if (yyjson_val* call = yyjson_obj_get(part, "functionCall")) {
                        open_calls.push_back(text_at(call, "id"));
                    } else if (yyjson_val* res = yyjson_obj_get(part, "functionResponse")) {
                        yyjson_val* out = yyjson_obj_get(res, "response");
                        on_result(text_at(res, "id"), text_at(out, "output") + text_at(out, "error"));
                    } else if (text_at(part, "thoughtSignature").empty()) {
                        on_text(role, text_at(part, "text"));
                    }
                    r.items.push_back(role + " " + canon(part));
                }
            }
            break;
    }
    if (!open_calls.empty()) fail("a call without a result: " + open_calls.front());
    if (r.items.empty()) fail("no messages");
    yyjson_doc_free(doc);
    return r;
}

// One block of a scripted reply.
struct Piece {
    enum Kind { Think, Hidden, Say, Call, Decline, Stall } kind;
    std::string a, b, c;  // the words, or the ID, name and arguments of a call
};
using Reply = std::vector<Piece>;

Piece think(std::string words) { return {Piece::Think, std::move(words), "", ""}; }
Piece hidden() { return {Piece::Hidden, "", "", ""}; }  // thinking that the provider doesn't show
Piece say(std::string words) { return {Piece::Say, std::move(words), "", ""}; }
Piece call(std::string id, std::string name, std::string args) {
    return {Piece::Call, std::move(id), std::move(name), std::move(args)};
}
Piece decline() { return {Piece::Decline, "", "", ""}; }
Piece stall() { return {Piece::Stall, "", "", ""}; }  // the rest of the reply never comes

struct Exchange {
    Request request;
    std::string head, body;
    std::string refused;              // the error that the provider answered with
    std::vector<std::string> reply;   // what the next request has to repeat after this one's items
    bool declined = false;
};

// A provider that is as strict as the real ones. It refuses requests that break the rules of its API. As Claude, it
// also signs each thinking block together with everything before it, and refuses the block if any of that has changed.
class StrictServer {
public:
    StrictServer(ApiKind kind, std::vector<Reply> script)
        : kind_(kind), script_(std::move(script)),
          server_([this](const std::string& head, const std::string& body) { return answer(head, body); }) {}

    std::string url() const { return server_.url(); }
    std::vector<Exchange> log() {
        std::lock_guard<std::mutex> lk(mu_);
        return log_;
    }

private:
    // What a thinking block belongs to. The blocks before it may be missing from the oldest on, but not from the middle.
    struct Issued {
        std::string block, prefix;
        std::vector<std::string> before;
    };

    static std::string error_http(const std::string& message) {
        const std::string body = R"({"type":"error","error":{"type":"invalid_request_error","message":)" + json_quote(message) + "}}";
        return "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: " + std::to_string(body.size()) +
               "\r\nConnection: close\r\n\r\n" + body;
    }

    std::string answer(const std::string& head, const std::string& body) {
        std::lock_guard<std::mutex> lk(mu_);
        Exchange x;
        x.head = proteus::to_lower(head);
        x.body = body;
        x.request = read_request(kind_, body);
        x.refused = x.request.problem;
        if (x.refused.empty() && kind_ == ApiKind::Anthropic) x.refused = check_claude(x);
        std::string http;
        if (x.refused.empty() && x.request.wants_summary) http = summary(x);
        else if (x.refused.empty() && next_ == script_.size()) x.refused = "the script is over";
        else if (x.refused.empty()) http = reply(script_[next_++], x);
        if (!x.refused.empty()) http = error_http(x.refused);
        log_.push_back(std::move(x));
        return http;
    }

    // Claude's rules for thinking blocks and compaction blocks.
    std::string check_claude(const Exchange& x) {
        yyjson_doc* doc = yyjson_read(x.body.data(), x.body.size(), 0);
        yyjson_val* root = yyjson_doc_get_root(doc);
        const std::string fixed = x.request.system + x.request.tools;
        const bool compact_beta = has(x.head, "compact-2026-09-04");
        prefix_.clear();
        present_.clear();
        std::string problem;
        if (yyjson_obj_get(root, "compaction") && !compact_beta) problem = "compaction: Extra inputs are not permitted";
        yyjson_val *msg = nullptr, *part = nullptr;
        size_t i = 0, n = 0, j = 0, m = 0;
        yyjson_arr_foreach(yyjson_obj_get(root, "messages"), i, n, msg) {
            const std::string role = text_at(msg, "role");
            prefix_ += "|" + role;
            yyjson_val* content = yyjson_obj_get(msg, "content");
            if (yyjson_is_str(content)) prefix_ += canon(content);
            yyjson_arr_foreach(content, j, m, part) {
                const std::string type = text_at(part, "type"), block = canon(part);
                const std::string at = "messages." + std::to_string(i) + ".content." + std::to_string(j) + ": ";
                if (type == "compaction") {
                    auto it = summaries_.find(text_at(part, "signature"));
                    if (!compact_beta) problem = at + "Input tag 'compaction' found using 'type' does not match any of the expected tags";
                    else if (i != 0 || m != 1) problem = at + "compaction_block_misplaced";
                    else if (it == summaries_.end() || it->second.block != block) problem = at + "compaction_signature_invalid";
                    else prefix_ = it->second.prefix;
                } else if (type == "thinking" || type == "redacted_thinking") {
                    const std::string id = text_at(part, type == "thinking" ? "signature" : "data");
                    auto it = issued_.find(id);
                    if (it == issued_.end() || it->second.block != block) {
                        problem = at + "Invalid `signature` in `thinking` block";
                    } else if (const auto& before = it->second.before;
                               it->second.prefix != fixed + prefix_ || present_.size() > before.size() ||
                               !std::equal(present_.rbegin(), present_.rend(), before.rbegin())) {
                        problem = at + "Invalid `signature` in `thinking` block. The block is bound to a different conversation. "
                                       "Remove the block, or set `thinking.block_binding.prefix_mismatch_behavior` to \"drop_block\".";
                    }
                    present_.push_back(id);
                } else {
                    prefix_ += block;
                }
                if (!problem.empty()) break;
            }
            if (!problem.empty()) break;
        }
        yyjson_doc_free(doc);
        return problem;
    }

    std::string summary(Exchange& x) {
        if (kind_ != ApiKind::Anthropic || !has(x.body, "\"compaction\"")) return reply({say("SUMMARY")}, x);
        const std::string id = "sum_" + std::to_string(++ids_);
        const std::string block = R"({"type":"compaction","content":"SUMMARY","signature":")" + id + "\"}";
        summaries_[id] = {canon(block), prefix_, {}};
        return sse_http(event(R"({"type":"message_start","message":{"usage":{"input_tokens":0,"output_tokens":0}}})") +
                        event(R"({"type":"content_block_start","index":0,"content_block":)" + block + "}") +
                        event(R"({"type":"content_block_stop","index":0})") +
                        event(R"({"type":"message_delta","delta":{"stop_reason":"compaction"},"usage":{"input_tokens":0,"output_tokens":0,)"
                              R"("iterations":[{"type":"compaction","input_tokens":900,"output_tokens":100}]}})") +
                        event(R"({"type":"message_stop"})"));
    }

    static std::string event(const std::string& json) { return "data: " + json + "\n\n"; }

    std::string reply(const Reply& pieces, Exchange& x) {
        std::string out;
        const bool stalls = !pieces.empty() && pieces.back().kind == Piece::Stall;
        const bool calls = std::any_of(pieces.begin(), pieces.end(), [](const Piece& p) { return p.kind == Piece::Call; });
        x.declined = !pieces.empty() && pieces.back().kind == Piece::Decline;
        const std::string tokens = std::to_string(x.body.size() / 4);
        switch (kind_) {
            case ApiKind::Anthropic: out = claude_reply(pieces, calls, x); break;
            case ApiKind::OpenAIChat: out = chat_reply(pieces, calls, tokens, x); break;
            case ApiKind::OpenAIResponses: out = responses_reply(pieces, calls, tokens, x); break;
            case ApiKind::Gemini: out = gemini_reply(pieces, calls, tokens, x); break;
        }
        if (stalls || x.declined) x.reply.clear();
        return sse_http(out, stalls ? 1000 : 0);
    }

    // The words of a text in two halves, as a stream would have them.
    static std::vector<std::string> halves(const std::string& words) {
        if (words.empty()) return {};
        const size_t half = words.size() / 2;
        return {json_quote(words.substr(0, half)), json_quote(words.substr(half))};
    }

    std::string claude_reply(const Reply& pieces, bool calls, Exchange& x) {
        const std::string fixed = x.request.system + x.request.tools;
        std::string prefix = prefix_ + "|assistant", blocks;
        std::vector<std::string> present = present_;
        // Most of the prompt comes from the cache, so input_tokens alone says little about its size.
        std::string out = event(R"({"type":"message_start","message":{"usage":{"input_tokens":10,"cache_read_input_tokens":)" +
                                std::to_string(x.body.size() / 8) + R"(,"cache_creation_input_tokens":)" +
                                std::to_string(x.body.size() / 8) + R"(,"output_tokens":1}}})");
        int index = 0;
        for (const Piece& p : pieces) {
            if (p.kind == Piece::Decline || p.kind == Piece::Stall) break;
            const std::string at = R"(,"index":)" + std::to_string(index++), n = std::to_string(++ids_);
            std::string start, block;
            std::vector<std::string> deltas;
            if (p.kind == Piece::Think) {
                start = R"({"type":"thinking","thinking":"","signature":""})";
                block = R"({"type":"thinking","thinking":)" + json_quote(p.a) + R"(,"signature":"sig_)" + n + "\"}";
                for (const auto& h : halves(p.a)) deltas.push_back(R"({"type":"thinking_delta","thinking":)" + h + "}");
                deltas.push_back(R"({"type":"signature_delta","signature":"sig_)" + n + "\"}");
            } else if (p.kind == Piece::Hidden) {
                start = block = R"({"type":"redacted_thinking","data":"sig_)" + n + "\"}";
            } else if (p.kind == Piece::Say) {
                start = R"({"type":"text","text":""})";
                block = R"({"type":"text","text":)" + json_quote(p.a) + "}";
                for (const auto& h : halves(p.a)) deltas.push_back(R"({"type":"text_delta","text":)" + h + "}");
            } else {
                const std::string head = R"({"type":"tool_use","id":)" + json_quote(p.a) + R"(,"name":)" + json_quote(p.b) +
                                         R"(,"caller":{"type":"direct"},"input":)";
                start = head + "{}}";
                block = head + p.c + "}";
                for (const auto& h : halves(p.c)) deltas.push_back(R"({"type":"input_json_delta","partial_json":)" + h + "}");
            }
            block = canon(block);
            if (p.kind == Piece::Think || p.kind == Piece::Hidden) {
                issued_["sig_" + n] = {block, fixed + prefix, present};
                present.push_back("sig_" + n);
            } else {
                prefix += block;
            }
            blocks += (blocks.empty() ? "" : ",") + block;
            out += event(R"({"type":"content_block_start")" + at + R"(,"content_block":)" + start + "}");
            for (const auto& d : deltas) out += event(R"({"type":"content_block_delta")" + at + R"(,"delta":)" + d + "}");
            if (&p + 1 != pieces.data() + pieces.size() && (&p + 1)->kind == Piece::Stall) return out;
            out += event(R"({"type":"content_block_stop")" + at + "}");
        }
        x.reply = {canon(R"({"role":"assistant","content":[)" + blocks + "]}")};
        const char* stop = x.declined ? "refusal" : calls ? "tool_use" : "end_turn";
        return out + event(std::string(R"({"type":"message_delta","delta":{"stop_reason":")") + stop + R"("},"usage":{"output_tokens":50}})") +
               event(R"({"type":"message_stop"})");
    }

    std::string chat_reply(const Reply& pieces, bool calls, const std::string& tokens, Exchange& x) {
        std::string out, text = "null", list;
        for (const Piece& p : pieces) {
            const char* key = p.kind == Piece::Think ? "reasoning_content" : "content";
            for (const auto& h : p.kind == Piece::Think || p.kind == Piece::Say ? halves(p.a) : std::vector<std::string>{}) {
                out += event(std::string(R"({"choices":[{"delta":{")") + key + "\":" + h + "}}]}");
            }
            if (p.kind == Piece::Say) text = json_quote(p.a);
            if (p.kind == Piece::Stall) return out;
            if (p.kind != Piece::Call) continue;
            const std::string made = R"({"id":)" + json_quote(p.a) + R"(,"type":"function","function":{"name":)" + json_quote(p.b) +
                                     R"(,"arguments":)" + json_quote(p.c) + "}}";
            out += event(R"({"choices":[{"delta":{"tool_calls":[)" + made + "]}}]}");
            list += (list.empty() ? "" : ",") + made;
        }
        x.reply = {canon(R"({"role":"assistant","content":)" + text + (list.empty() ? "" : R"(,"tool_calls":[)" + list + "]") + "}")};
        const char* stop = x.declined ? "content_filter" : calls ? "tool_calls" : "stop";
        return out + event(std::string(R"({"choices":[{"delta":{},"finish_reason":")") + stop + "\"}]}") +
               event(R"({"choices":[],"usage":{"prompt_tokens":)" + tokens + R"(,"completion_tokens":50}})") + "data: [DONE]\n\n";
    }

    std::string responses_reply(const Reply& pieces, bool calls, const std::string& tokens, Exchange& x) {
        std::string out;
        for (const Piece& p : pieces) {
            const std::string n = std::to_string(++ids_);
            std::string item;
            if (p.kind == Piece::Think || p.kind == Piece::Hidden) {
                for (const auto& h : halves(p.a)) out += event(R"({"type":"response.reasoning_summary_text.delta","delta":)" + h + "}");
                item = R"({"type":"reasoning","id":"rs_)" + n + R"(","encrypted_content":"enc_)" + n + R"(","summary":[)" +
                       (p.a.empty() ? "" : R"({"type":"summary_text","text":)" + json_quote(p.a) + "}") + "]}";
                x.reply.push_back(canon(item));
            } else if (p.kind == Piece::Say) {
                const std::string phase = calls ? "commentary" : "final_answer";
                out += event(R"({"type":"response.output_item.added","item":{"type":"message","id":"msg_)" + n + "\"}}");
                for (const auto& h : halves(p.a)) out += event(R"({"type":"response.output_text.delta","delta":)" + h + "}");
                item = R"({"type":"message","id":"msg_)" + n + R"(","role":"assistant","status":"completed","phase":")" + phase +
                       R"(","content":[{"type":"output_text","annotations":[],"text":)" + json_quote(p.a) + "}]}";
                x.reply.push_back(canon(R"({"role":"assistant","phase":")" + phase + R"(","content":)" + json_quote(p.a) + "}"));
            } else if (p.kind == Piece::Call) {
                const std::string made = R"("type":"function_call","call_id":)" + json_quote(p.a) + R"(,"name":)" + json_quote(p.b);
                const std::string args = R"(,"arguments":)" + json_quote(p.c) + "}";
                out += event(R"({"type":"response.output_item.added","item":{"id":"fc_)" + n + "\"," + made + "}}") +
                       event(R"({"type":"response.function_call_arguments.delta","delta":)" + json_quote(p.c) + "}") +
                       event(R"({"type":"response.function_call_arguments.done")" + args);
                item = R"({"id":"fc_)" + n + R"(","status":"completed",)" + made + args;
                x.reply.push_back(canon("{" + made + args));
            } else {
                break;
            }
            if (&p + 1 != pieces.data() + pieces.size() && (&p + 1)->kind == Piece::Stall) return out;
            out += event(R"({"type":"response.output_item.done","item":)" + item + "}");
        }
        const std::string usage = R"("usage":{"input_tokens":)" + tokens + R"(,"output_tokens":50}}})";
        if (x.declined) {
            return out + event(R"({"type":"response.incomplete","response":{"status":"incomplete","incomplete_details":{"reason":"content_filter"},)" + usage);
        }
        return out + event(R"({"type":"response.completed","response":{"status":"completed",)" + usage);
    }

    std::string gemini_reply(const Reply& pieces, bool calls, const std::string& tokens, Exchange& x) {
        std::string out, signature;
        auto part = [&](const std::string& json) { out += event(R"({"candidates":[{"content":{"role":"model","parts":[)" + json + "]}}]}"); };
        for (const Piece& p : pieces) {
            const std::string sig = R"("thoughtSignature":"tsig_)" + std::to_string(++ids_) + "\"";
            if (p.kind == Piece::Think) {
                for (const auto& h : halves(p.a)) part(R"({"thought":true,"text":)" + h + "}");
            } else if (p.kind == Piece::Say) {
                for (const auto& h : halves(p.a)) part(R"({"text":)" + h + "}");
                x.reply.push_back("model " + canon(R"({"text":)" + json_quote(p.a) + "}"));
                if (calls || pieces.back().kind == Piece::Stall) continue;
                // The signature of an answer comes at its end, in a part of its own.
                part(R"({"text":"",)" + sig + "}");
                x.reply.push_back("model " + canon(R"({"text":"",)" + sig + "}"));
            } else if (p.kind == Piece::Call) {
                const std::string made = R"({"functionCall":{"id":)" + json_quote(p.a) + R"(,"name":)" + json_quote(p.b) + R"(,"args":)" + p.c +
                                         "}" + (signature.empty() ? "," + sig : "") + "}";
                signature = sig;  // only the first of parallel calls has one
                part(made);
                x.reply.push_back("model " + canon(made));
            }
        }
        if (!pieces.empty() && pieces.back().kind == Piece::Stall) return out;
        return out + event(std::string(R"({"candidates":[{"finishReason":")") + (x.declined ? "SAFETY" : "STOP") +
                           R"("}],"usageMetadata":{"promptTokenCount":)" + tokens + R"(,"candidatesTokenCount":50}})");
    }

    ApiKind kind_;
    std::vector<Reply> script_;
    size_t next_ = 0;
    int ids_ = 0;
    std::vector<Exchange> log_;
    std::map<std::string, Issued> issued_, summaries_;  // by signature
    std::string prefix_;                                // of the request that is being answered
    std::vector<std::string> present_;                  // its thinking blocks
    std::mutex mu_;
    ScriptedServer server_;  // last, because its thread uses the others
};

std::string shortened(const std::string& s) { return s.size() <= 300 ? s : s.substr(0, 300) + "..."; }

// Checks a whole session. Each request has to repeat the one before it and the reply to that, and then only adds
// something. A summary may replace the oldest messages, and a prompt that was declined may go.
std::vector<std::string> session_problems(ApiKind kind, const std::vector<Exchange>& log) {
    std::vector<std::string> problems, expected;
    const Request* last = nullptr;
    bool summarized = false;
    for (size_t i = 0; i < log.size(); ++i) {
        const Exchange& x = log[i];
        const std::string at = "request " + std::to_string(i) + ": ";
        if (!x.refused.empty()) problems.push_back(at + "refused: " + x.refused);
        const std::vector<std::string>& items = x.request.items;
        const bool on_demand = x.request.wants_summary && kind == ApiKind::Anthropic;  // part of the conversation
        if (x.request.wants_summary && !on_demand) {
            summarized = true;
            continue;
        }
        if (last && x.request.system != last->system) problems.push_back(at + "the system prompt changed");
        if (last && x.request.tools != last->tools) problems.push_back(at + "the tools changed");
        if (on_demand) {
            if (items.size() > expected.size() || !std::equal(items.begin(), items.end(), expected.begin())) {
                problems.push_back(at + "the summary isn't about what was sent");
            }
            summarized = true;
            continue;
        }
        if (summarized) {
            // Behind the summary, the newest messages follow as they were. Other providers than Claude can't use the
            // reasoning in them any more, because it came after what is now a summary.
            std::vector<std::string> kept;
            for (const auto& item : expected) {
                if (kind != ApiKind::OpenAIResponses || !has(item, "\"type\":\"reasoning\"")) kept.push_back(item);
            }
            bool found = false;
            for (size_t from = 1; from <= kept.size() && !found; ++from) {
                const size_t n = kept.size() - from;
                found = n + 1 <= items.size() && std::equal(kept.begin() + static_cast<long>(from), kept.end(), items.begin() + 1);
            }
            if (items.empty() || !has(items[0], "SUMMARY")) problems.push_back(at + "no summary at the start");
            else if (!found) problems.push_back(at + "the messages behind the summary changed");
            summarized = false;
        } else {
            for (size_t k = 0; k < expected.size(); ++k) {
                if (k < items.size() && items[k] == expected[k]) continue;
                problems.push_back(at + "item " + std::to_string(k) + " changed from " + shortened(expected[k]) + " to " +
                                   (k < items.size() ? shortened(items[k]) : "nothing"));
                break;
            }
        }
        last = &x.request;
        if (x.declined) continue;
        expected = items;
        expected.insert(expected.end(), x.reply.begin(), x.reply.end());
    }
    return problems;
}

void use_api(AgentRig& rig, ApiKind kind) {
    rig.cfg.provider = kind;
    rig.cfg.provider_name = kind == ApiKind::Anthropic ? "anthropic" : kind == ApiKind::Gemini ? "gemini" : "openai";
    rig.cfg.model = kind == ApiKind::Anthropic         ? "claude-opus-5-6"
                    : kind == ApiKind::OpenAIResponses ? "gpt-6.2-sol"
                    : kind == ApiKind::Gemini          ? "gemini-3.8-flash"
                                                       : "mock";
}

// Points an agent at another provider, as /provider does.
void change_provider(proteus::AgentLoop& agent, ApiKind kind, const std::string& url) {
    AgentRig rig("proteus_names", url);
    use_api(rig, kind);
    proteus::ProviderConfig settings;
    settings.base_url = url;
    settings.api_key = "test";
    settings.model = rig.cfg.model;
    settings.api_mode = kind == ApiKind::OpenAIChat ? "chat" : kind == ApiKind::OpenAIResponses ? "responses" : "";
    agent.set_provider(rig.cfg.provider_name, settings);
}

TEST(replies_go_back_as_they_came) {
    for (const ApiKind kind : kApis) {
        const std::string api = std::string(proteus::provider_kind_name(kind)) + ": ";
        StrictServer server(kind, {
            {think("Two files."), say("I'll read both."), call("c1", "read", R"({"path":"a.txt"})"), think("And then?"),
             call("c2", "read", R"({"path":"b.txt"})")},
            {think(""), hidden(), say("One more."), call("c3", "read", R"({"path":"a.txt"})")},
            {think("The same."), say("They differ.")},
            {say("Bye.")},
        });
        AgentRig rig("proteus_replies", server.url());
        use_api(rig, kind);
        write_file_str(rig.ws + "/a.txt", "one\n");
        write_file_str(rig.ws + "/b.txt", "two\n");
        auto agent = rig.agent();
        std::string thinking;
        proteus::AgentCallbacks cbs;
        cbs.on_reasoning_delta = [&](std::string_view words) { thinking += words; };
        auto res = agent->run_turn("Compare a.txt and b.txt", cbs);
        CHECK_CASE(res.ok() && res.value->final_text == "They differ.", api + (res.ok() ? res.value->final_text : res.error->message));
        CHECK_CASE(agent->run_turn("Bye", {}).ok(), api + "the next prompt");
        for (const auto& problem : session_problems(kind, server.log())) CHECK_CASE(false, api + problem);

        // The user sees each thought as a paragraph, also after a restart.
        if (kind != ApiKind::Anthropic) continue;
        EXPECT_EQ(thinking, std::string("Two files.\n\nAnd then?The same."));
        const auto saved = proteus::deserialize_message_json("assistant", proteus::serialize_message_json(agent->messages()[1]));
        CHECK_CASE(saved.ok() && saved.value->thinking == "Two files.\n\nAnd then?", api + "the saved thinking");
        CHECK_CASE(saved.ok() && proteus::serialize_message_json(*saved.value) == proteus::serialize_message_json(agent->messages()[1]),
                   api + "a saved message comes back the same");
    }
}

TEST(a_session_can_change_its_model_in_every_direction) {
    for (const ApiKind from : kApis) {
        for (const ApiKind to : kApis) {
            if (from == to) continue;
            const std::string way = std::string(proteus::provider_kind_name(from)) + " to " + proteus::provider_kind_name(to) + ": ";
            StrictServer first(from, {
                {think("A file."), say("Reading."), call("a1", "read", R"({"path":"a.txt"})")},
                {think("Short."), say("It says one.")},
                {think("Back again."), say("Still one.")},
            });
            StrictServer second(to, {
                {think("My turn."), say("I'll look."), call("b1", "read", R"({"path":"a.txt"})")},
                {think("Right."), say("Yes, one.")},
            });
            AgentRig rig("proteus_change", first.url());
            write_file_str(rig.ws + "/a.txt", "one\n");
            auto agent = rig.agent();
            for (const auto& [kind, server, answer] : {std::tuple{from, &first, "It says one."}, std::tuple{to, &second, "Yes, one."},
                                                       std::tuple{from, &first, "Still one."}}) {
                change_provider(*agent, kind, server->url());
                const auto res = agent->run_turn("What does a.txt say?", {});
                CHECK_CASE(res.ok() && res.value->final_text == answer, way + (res.ok() ? res.value->final_text : res.error->message));
            }
            for (const auto& problem : session_problems(from, first.log())) CHECK_CASE(false, way + "first: " + problem);
            for (const auto& problem : session_problems(to, second.log())) CHECK_CASE(false, way + "second: " + problem);
            // What only the first provider can read stays there.
            for (const auto& x : second.log()) {
                CHECK_CASE(!has(x.body, "sig_") && !has(x.body, "enc_") && !has(x.body, "phase"), way + "no foreign fields");
                break;  // later requests have the second one's own
            }
        }
    }
}

}  // namespace
