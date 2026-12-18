#include "core/agent_loop.hpp"

#include "yyjson.h"

#include <cstdlib>

namespace proteus {

namespace {

static std::string j_str(yyjson_val* obj, const char* key) {
    if (!obj) return "";
    yyjson_val* v = yyjson_obj_get(obj, key);
    return yyjson_is_str(v) ? yyjson_get_str(v) : "";
}

static bool j_bool(yyjson_val* obj, const char* key) {
    if (!obj) return false;
    yyjson_val* v = yyjson_obj_get(obj, key);
    return yyjson_is_bool(v) ? yyjson_get_bool(v) : false;
}

static std::string role_to_str(Role r) {
    switch (r) {
        case Role::User:      return "user";
        case Role::Assistant: return "assistant";
        case Role::Tool:      return "tool";
    }
    return "user";
}

}  // namespace

std::string serialize_message_json(const Message& msg) {
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);

    if (!msg.text.empty()) {
        yyjson_mut_obj_add_str(doc, root, "text", msg.text.c_str());
    }
    if (!msg.tool_calls.empty()) {
        yyjson_mut_val* tcs = yyjson_mut_arr(doc);
        for (const auto& tc : msg.tool_calls) {
            yyjson_mut_val* o = yyjson_mut_obj(doc);
            yyjson_mut_obj_add_str(doc, o, "id", tc.id.c_str());
            yyjson_mut_obj_add_str(doc, o, "name", tc.name.c_str());
            yyjson_mut_obj_add_str(doc, o, "args_json", tc.args_json.c_str());
            yyjson_mut_arr_append(tcs, o);
        }
        yyjson_mut_obj_add_val(doc, root, "tool_calls", tcs);
    }
    if (!msg.tool_results.empty()) {
        yyjson_mut_val* trs = yyjson_mut_arr(doc);
        for (const auto& tr : msg.tool_results) {
            yyjson_mut_val* o = yyjson_mut_obj(doc);
            yyjson_mut_obj_add_str(doc, o, "tool_call_id", tr.tool_call_id.c_str());
            yyjson_mut_obj_add_str(doc, o, "tool_name", tr.tool_name.c_str());
            yyjson_mut_obj_add_str(doc, o, "content", tr.content.c_str());
            yyjson_mut_obj_add_bool(doc, o, "is_error", tr.is_error);
            yyjson_mut_arr_append(trs, o);
        }
        yyjson_mut_obj_add_val(doc, root, "tool_results", trs);
    }

    size_t len = 0;
    char* raw = yyjson_mut_write(doc, 0, &len);
    std::string out;
    if (raw) {
        out.assign(raw, len);
        std::free(raw);
    }
    yyjson_mut_doc_free(doc);
    return out;
}

Result<Message> deserialize_message_json(const std::string& role_str, const std::string& json) {
    Message msg;
    if (role_str == "assistant") msg.role = Role::Assistant;
    else if (role_str == "tool") msg.role = Role::Tool;
    else msg.role = Role::User;

    yyjson_doc* doc = yyjson_read(json.c_str(), json.size(), 0);
    if (!doc) return Result<Message>::Err("Corrupt message JSON in store");
    yyjson_val* root = yyjson_doc_get_root(doc);
    msg.text = j_str(root, "text");

    if (yyjson_val* tcs = yyjson_obj_get(root, "tool_calls"); yyjson_is_arr(tcs)) {
        size_t i = 0, max = 0;
        yyjson_val* item = nullptr;
        yyjson_arr_foreach(tcs, i, max, item) {
            ToolCall tc;
            tc.id = j_str(item, "id");
            tc.name = j_str(item, "name");
            tc.args_json = j_str(item, "args_json");
            msg.tool_calls.push_back(std::move(tc));
        }
    }
    if (yyjson_val* trs = yyjson_obj_get(root, "tool_results"); yyjson_is_arr(trs)) {
        size_t i = 0, max = 0;
        yyjson_val* item = nullptr;
        yyjson_arr_foreach(trs, i, max, item) {
            ToolResultMessage tr;
            tr.tool_call_id = j_str(item, "tool_call_id");
            tr.tool_name = j_str(item, "tool_name");
            tr.content = j_str(item, "content");
            tr.is_error = j_bool(item, "is_error");
            msg.tool_results.push_back(std::move(tr));
        }
    }

    yyjson_doc_free(doc);
    return Result<Message>::Ok(std::move(msg));
}

AgentLoop::AgentLoop(AgentConfig cfg,
                     const HttpClient* http,
                     const OverlayFS* overlay,
                     Store* store,
                     PermissionEngine* permissions,
                     ShellTaskManager* shell_tasks,
                     McpManager* mcp)
    : cfg_(std::move(cfg)),
      http_(http),
      overlay_(overlay),
      store_(store),
      permissions_(permissions),
      shell_tasks_(shell_tasks),
      mcp_(mcp) {}

Status AgentLoop::init_session(const std::string& resume_session_id) {
    messages_.clear();
    last_msg_id_.clear();

    if (!store_ || !store_->is_open()) {
        session_id_ = resume_session_id.empty() ? generate_id("ses") : resume_session_id;
        return Status::Ok();
    }

    if (!resume_session_id.empty()) {
        auto s = store_->get_session(resume_session_id);
        if (!s.ok()) return Status::Err(s.error->message);
        session_id_ = s.value->id;

        auto rows = store_->load_messages(session_id_);
        if (!rows.ok()) return Status::Err(rows.error->message);
        for (const auto& r : *rows.value) {
            auto m = deserialize_message_json(r.role, r.content_json);
            if (m.ok()) {
                messages_.push_back(std::move(*m.value));
                last_msg_id_ = r.id;
            }
        }
        return Status::Ok();
    }

    auto created = store_->create_session(cfg_.workspace_dir,
                                          provider_kind_name(cfg_.provider),
                                          cfg_.model);
    if (!created.ok()) return Status::Err(created.error->message);
    session_id_ = created.value->id;
    return Status::Ok();
}

void AgentLoop::persist_message(const Message& msg, int64_t tokens_in, int64_t tokens_out) {
    if (!store_ || !store_->is_open() || session_id_.empty()) return;
    std::string cjson = serialize_message_json(msg);
    auto res = store_->append_message(session_id_, role_to_str(msg.role), cjson,
                                      tokens_in, tokens_out, last_msg_id_);
    if (res.ok()) {
        last_msg_id_ = res.value->id;
    }
}

McpClient::SamplingHandler AgentLoop::make_mcp_sampling_handler() {
    return [this](const McpSamplingRequest& sreq) -> Result<McpSamplingResponse> {
        if (permissions_) {
            PermissionRequest preq;
            preq.tool_name = "mcp_sampling:" + sreq.server_name;
            preq.target = sreq.server_name;
            preq.summary = "Allow MCP server '" + sreq.server_name + "' to invoke LLM sampling";
            preq.details = sreq.user_prompt_preview;
            auto dec = permissions_->check(preq);
            if (!dec.allowed) {
                return Result<McpSamplingResponse>::Err("MCP sampling denied: " + dec.reason);
            }
        }

        if (!http_) return Result<McpSamplingResponse>::Err("HttpClient unavailable");

        CompletionRequest creq;
        creq.provider = cfg_.provider;
        creq.base_url = cfg_.base_url;
        creq.api_key = cfg_.api_key;
        creq.model = cfg_.model;
        creq.system_prompt = sreq.system_prompt;
        creq.max_tokens = sreq.max_tokens > 0 ? sreq.max_tokens : 1024;
        creq.insecure_skip_verify = cfg_.insecure_skip_verify;
        creq.messages.push_back(Message{Role::User, sreq.user_prompt_preview, {}, {}});

        std::string text;
        std::string stop = "endTurn";
        auto st = stream_completion(*http_, creq, [&](const StreamEvent& ev) {
            if (ev.kind == StreamEventKind::TextDelta) text += ev.text;
            if (ev.kind == StreamEventKind::Done && !ev.stop_reason.empty()) stop = ev.stop_reason;
            return true;
        });
        if (!st.ok()) return Result<McpSamplingResponse>::Err(st.error->message);
        return Result<McpSamplingResponse>::Ok(McpSamplingResponse{std::move(text), cfg_.model, stop});
    };
}

std::vector<ToolSpec> AgentLoop::collect_tools() const {
    if (!cfg_.enable_tools) return {};
    std::vector<ToolSpec> specs = builtin_tool_specs();
    if (mcp_) {
        auto mcp_specs = mcp_->direct_tool_specs();
        for (auto& s : mcp_specs) specs.push_back(std::move(s));

        if (!mcp_->configs().empty()) {
            specs.push_back(ToolSpec{
                "mcp_read_resource",
                "Read an MCP resource URI from a connected MCP server.",
                R"({"type":"object","properties":{"server":{"type":"string","description":"MCP server name"},"uri":{"type":"string","description":"Resource URI"}},"required":["server","uri"]})",
            });
        }
    }
    return specs;
}

ToolExecutionResult AgentLoop::dispatch_tool(const ToolCall& tc) {
    if (mcp_) {
        std::string srv, tool;
        if (McpManager::parse_qualified_tool_name(tc.name, srv, tool)) {
            return mcp_->execute_tool(srv, tool, tc.args_json, session_id_, "");
        }
        if (tc.name == "mcp_read_resource") {
            yyjson_doc* d = yyjson_read(tc.args_json.c_str(), tc.args_json.size(), 0);
            std::string server = d ? j_str(yyjson_doc_get_root(d), "server") : "";
            std::string uri = d ? j_str(yyjson_doc_get_root(d), "uri") : "";
            if (d) yyjson_doc_free(d);
            McpClient* c = mcp_->get_client(server);
            if (!c) return {"Error: MCP server not connected: " + server, true, "", "allow"};
            auto res = c->read_resource(uri);
            return res.ok() ? ToolExecutionResult{std::move(*res.value), false, "", "allow"}
                            : ToolExecutionResult{"Error: " + res.error->message, true, "", "allow"};
        }
    }

    ToolRuntime rt;
    rt.workspace_dir = cfg_.workspace_dir;
    rt.overlay = overlay_;
    rt.http = http_;
    rt.permissions = permissions_;
    rt.store = store_;
    rt.shell_tasks = shell_tasks_;
    rt.session_id = session_id_;
    return execute_builtin_tool(rt, tc.name, tc.args_json);
}

Result<TurnSummary> AgentLoop::run_turn(const std::string& user_prompt, const AgentCallbacks& cbs) {
    if (session_id_.empty()) {
        auto st = init_session();
        if (!st.ok()) return Result<TurnSummary>::Err(st.error->message);
    }

    Message user_msg;
    user_msg.role = Role::User;
    user_msg.text = user_prompt;
    messages_.push_back(user_msg);
    persist_message(user_msg);

    if (store_ && store_->is_open() && messages_.size() == 1) {
        std::string title = user_prompt.size() > 72 ? user_prompt.substr(0, 72) : user_prompt;
        (void)store_->update_session_title(session_id_, title);
    }

    auto tools = collect_tools();
    TurnSummary summary;

    for (int turn = 0; turn < cfg_.max_turns; ++turn) {
        ++summary.turns_executed;

        CompletionRequest creq;
        creq.provider = cfg_.provider;
        creq.base_url = cfg_.base_url;
        creq.api_key = cfg_.api_key;
        creq.model = cfg_.model;
        creq.system_prompt = cfg_.system_prompt;
        creq.messages = messages_;
        creq.tools = tools;
        creq.max_tokens = cfg_.max_tokens;
        creq.insecure_skip_verify = cfg_.insecure_skip_verify;

        Message assistant_msg;
        assistant_msg.role = Role::Assistant;
        ToolCall current_tc;
        bool in_tc = false;
        int64_t turn_in = 0, turn_out = 0;
        std::string stream_err;

        auto st = stream_completion(*http_, creq, [&](const StreamEvent& ev) {
            if (cbs.on_raw_event) cbs.on_raw_event(ev);

            switch (ev.kind) {
                case StreamEventKind::TextDelta:
                    assistant_msg.text += ev.text;
                    if (cbs.on_text_delta) cbs.on_text_delta(ev.text);
                    break;
                case StreamEventKind::ReasoningDelta:
                    if (cbs.on_reasoning_delta) cbs.on_reasoning_delta(ev.text);
                    break;
                case StreamEventKind::ToolCallStart:
                    if (in_tc) {
                        assistant_msg.tool_calls.push_back(current_tc);
                    }
                    in_tc = true;
                    current_tc = ToolCall{
                        ev.tool_id.empty() ? generate_id("tc") : ev.tool_id,
                        ev.tool_name,
                        "",
                    };
                    break;
                case StreamEventKind::ToolCallArgDelta:
                    if (in_tc) current_tc.args_json += ev.text;
                    break;
                case StreamEventKind::ToolCallEnd:
                    if (in_tc) {
                        if (current_tc.args_json.empty()) current_tc.args_json = "{}";
                        assistant_msg.tool_calls.push_back(current_tc);
                        in_tc = false;
                    }
                    break;
                case StreamEventKind::Usage:
                    if (ev.input_tokens > 0) turn_in = ev.input_tokens;
                    if (ev.output_tokens > 0) turn_out = ev.output_tokens;
                    break;
                case StreamEventKind::Error:
                    stream_err = ev.text;
                    break;
                case StreamEventKind::Done:
                    if (in_tc) {
                        if (current_tc.args_json.empty()) current_tc.args_json = "{}";
                        assistant_msg.tool_calls.push_back(current_tc);
                        in_tc = false;
                    }
                    break;
            }
            return true;
        });

        if (!st.ok()) return Result<TurnSummary>::Err(st.error->message, st.error->code);
        if (!stream_err.empty()) return Result<TurnSummary>::Err("Provider error: " + stream_err);

        summary.total_input_tokens += turn_in;
        summary.total_output_tokens += turn_out;

        messages_.push_back(assistant_msg);
        persist_message(assistant_msg, turn_in, turn_out);

        if (assistant_msg.tool_calls.empty()) {
            summary.final_text = assistant_msg.text;
            return Result<TurnSummary>::Ok(std::move(summary));
        }

        // Execute every tool call requested by the model.
        Message tool_msg;
        tool_msg.role = Role::Tool;
        for (const auto& tc : assistant_msg.tool_calls) {
            if (cbs.on_tool_start) cbs.on_tool_start(tc);
            ToolExecutionResult tr = dispatch_tool(tc);
            if (cbs.on_tool_end) cbs.on_tool_end(tc, tr);
            ++summary.tool_calls_executed;
            tool_msg.tool_results.push_back(ToolResultMessage{
                tc.id,
                tc.name,
                tr.output,
                tr.is_error,
            });
        }
        messages_.push_back(tool_msg);
        persist_message(tool_msg);
    }

    return Result<TurnSummary>::Err("Reached max_turns (" + std::to_string(cfg_.max_turns) +
                                    ") without final response");
}

}  // namespace proteus
