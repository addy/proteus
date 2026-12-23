#include "core/replay.hpp"

#include "core/file_write.hpp"
#include "core/json_compact.hpp"

#include "mcp/mcp_client.hpp"
#include "overlay/overlay.hpp"
#include "tools/tools.hpp"

#include "yyjson.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <set>
#include <sys/stat.h>
#include <unistd.h>

namespace proteus {
namespace replay_detail {

static std::string replay_j_str(yyjson_val* obj, const char* key, const char* def = "") {
    if (!obj || !yyjson_is_obj(obj)) return def;
    yyjson_val* v = yyjson_obj_get(obj, key);
    if (!v || !yyjson_is_str(v)) return def;
    const char* s = yyjson_get_str(v);
    size_t n = yyjson_get_len(v);
    return s ? std::string(s, n) : std::string(def);
}

static bool replay_j_bool(yyjson_val* obj, const char* key, bool def = false) {
    if (!obj || !yyjson_is_obj(obj)) return def;
    yyjson_val* v = yyjson_obj_get(obj, key);
    return (v && yyjson_is_bool(v)) ? yyjson_get_bool(v) : def;
}

static std::string canonical_replay_tool_name(const std::string& tool_name) {
    std::string srv, tool;
    if (McpManager::parse_qualified_tool_name(tool_name, srv, tool)) {
        return "mcp:" + srv + ":" + tool;
    }
    return tool_name;
}

static bool parse_mcp_colon_name(const std::string& tool_name,
                                 std::string& srv_out,
                                 std::string& tool_out) {
    if (!tool_name.starts_with("mcp:")) return false;
    std::string rest = tool_name.substr(4);
    size_t col = rest.find(':');
    if (col == std::string::npos || col == 0 || col + 1 >= rest.size()) return false;
    srv_out = rest.substr(0, col);
    tool_out = rest.substr(col + 1);
    return true;
}

static std::string make_replay_hook_payload(const std::string& session_id,
                                            const std::string& tool_name,
                                            const std::string& args_json,
                                            const std::string& parent_call_id,
                                            const std::string& cwd) {
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_strcpy(doc, root, "sessionId", session_id.c_str());
    yyjson_mut_obj_add_strcpy(doc, root, "session_id", session_id.c_str());
    if (!cwd.empty()) yyjson_mut_obj_add_strcpy(doc, root, "cwd", cwd.c_str());
    if (!tool_name.empty()) {
        yyjson_mut_obj_add_strcpy(doc, root, "tool", tool_name.c_str());
        yyjson_mut_obj_add_strcpy(doc, root, "tool_name", tool_name.c_str());
    }
    if (!args_json.empty()) {
        yyjson_mut_obj_add_strcpy(doc, root, "args", args_json.c_str());
        if (yyjson_doc* ad = yyjson_read(args_json.c_str(), args_json.size(), 0)) {
            yyjson_mut_val* cp = yyjson_val_mut_copy(doc, yyjson_doc_get_root(ad));
            if (cp) yyjson_mut_obj_add_val(doc, root, "input", cp);
            yyjson_mut_val* cp2 = yyjson_val_mut_copy(doc, yyjson_doc_get_root(ad));
            if (cp2) yyjson_mut_obj_add_val(doc, root, "tool_input", cp2);
            yyjson_doc_free(ad);
        }
    }
    if (!parent_call_id.empty()) {
        yyjson_mut_obj_add_strcpy(doc, root, "parentCallId", parent_call_id.c_str());
    }
    std::string out = serialize_mut(doc);
    yyjson_mut_doc_free(doc);
    return out;
}

static bool is_allow_decision(std::string_view d) {
    return d == "allow" || d == "allow_once" || d == "allow_session" ||
           d == "allow_always" || d == "allow_auto_ro" || d == "yolo";
}

static bool is_deny_decision(std::string_view d) {
    return d == "deny" || d == "denied" || d == "block" || d == "blocked";
}

// Whether a rule or a hook asked about this call: the user agreed or refused, or nobody was there to ask.
static bool was_asked(const CassetteEntry& e) {
    if (e.decision == "allow_once" || e.decision == "allow_session" || e.decision == "allow_always") return true;
    if (!is_deny_decision(e.decision) || !e.output.starts_with("Permission denied")) return false;
    const size_t colon = e.output.find(": ");
    if (colon == std::string::npos) return false;
    const std::string_view reason = std::string_view(e.output).substr(colon + 2);
    return reason.starts_with(kDeniedByUser) || reason.starts_with(kNobodyToAsk);
}

static std::string rel_display_path(const std::string& workspace_dir,
                                    const std::string& abs_path) {
    std::string ws = normalize_slashes(workspace_dir);
    std::string ap = normalize_slashes(abs_path);
    while (ws.size() > 1 && ws.back() == '/') ws.pop_back();
    if (!ws.empty() && ap.size() > ws.size() && ap.starts_with(ws) && ap[ws.size()] == '/') {
        return ap.substr(ws.size() + 1);
    }
    return ap;
}

static bool path_exists_any(const std::string& abs_path) {
    struct stat st {};
    return lstat(abs_path.c_str(), &st) == 0;
}

static std::string replay_norm_no_trailing_slash(std::string p) {
    p = normalize_slashes(std::move(p));
    while (p.size() > 1 && p.back() == '/') p.pop_back();
    return p;
}

static bool replay_is_within_dir(std::string_view dir, std::string_view path) {
    if (dir.empty()) return false;
    if (path == dir) return true;
    if (path.size() > dir.size() && path.starts_with(dir)) {
        if (dir == "/") return true;
        return path[dir.size()] == '/';
    }
    return false;
}

static bool replay_resolve_realpath(const std::string& path, std::string& out) {
    char* rp = realpath(path.c_str(), nullptr);
    if (!rp) return false;
    out = replay_norm_no_trailing_slash(rp);
    std::free(rp);
    return true;
}

static bool replay_has_dotdot_component(std::string_view p) {
    size_t i = 0;
    while (i < p.size()) {
        size_t sl = p.find('/', i);
        std::string_view seg = (sl == std::string_view::npos) ? p.substr(i) : p.substr(i, sl - i);
        if (seg == "..") return true;
        if (sl == std::string_view::npos) break;
        i = sl + 1;
    }
    return false;
}

static bool replay_is_abs_path(std::string_view p) {
    if (p.empty()) return false;
    if (p[0] == '/') return true;
    if (p.size() >= 3 && std::isalpha(static_cast<unsigned char>(p[0])) && p[1] == ':' &&
        (p[2] == '/' || p[2] == '\\')) {
        return true;
    }
    return false;
}

static std::string effect_to_replay_decision(PermissionEffect eff,
                                             const PermissionRequest& preq,
                                             bool is_locked_ask,
                                             PermissionEngine* permissions,
                                             const std::string& recorded) {
    if (eff == PermissionEffect::Deny) return "deny";
    if (eff == PermissionEffect::Allow) return "allow";
    if (!is_locked_ask && permissions) {
        ApprovalMode m = permissions->mode();
        if (m == ApprovalMode::Yolo) return "yolo";
        if (m == ApprovalMode::Auto && preq.tool_name == "shell" && permissions->only_reads(preq)) {
            return "allow_auto_ro";
        }
    }
    // Such an answer covers later calls, too. They are recorded as allowed. A locked rule asks every time.
    const bool covers_more = recorded == "allow_session" || recorded == "allow_always";
    if (permissions && covers_more && !is_locked_ask) permissions->approve_for_session(preq);
    return "ask";
}

static std::string extract_promote_target(const std::string& workspace_dir,
                                          const std::string& args_json) {
    std::string name;
    std::string scope = "session";
    if (yyjson_doc* d = yyjson_read(args_json.c_str(), args_json.size(), 0)) {
        yyjson_val* root = yyjson_doc_get_root(d);
        name = replay_j_str(root, "name");
        std::string sc = replay_j_str(root, "scope");
        if (!sc.empty()) scope = sc;
        yyjson_doc_free(d);
    }
    if (name.empty()) return scope + ":";
    if (scope == "session") return "session:" + name;
    if (scope == "project") {
        std::string base = normalize_slashes(join_path(workspace_dir, ".proteus/tools/" + name + ".ts"));
        return base;
    }
    return scope + ":" + name;
}

// Every tool that isn't Proteus's own. The plugin itself may be missing, for example on another computer.
static bool is_plugin_tool(const std::string& tool_name) {
    static const std::set<std::string> own_tools = [] {
        std::set<std::string> names = {"tool_search", "update_steps"};
        for (const ToolSpec& spec : builtin_tool_specs()) names.insert(spec.name);
        return names;
    }();
    return tool_name.find(':') == std::string::npos && tool_name != "verify_pipeline" && !own_tools.contains(tool_name);
}

static std::string evaluate_replay_permission(const std::string& workspace_dir,
                                              const std::string& tool_name,
                                              const std::string& args_json,
                                              PermissionEngine* permissions,
                                              const std::string& recorded) {
    if (!permissions) return "allow";

    std::string srv, mtool;
    if (McpManager::parse_qualified_tool_name(tool_name, srv, mtool) ||
        parse_mcp_colon_name(tool_name, srv, mtool)) {
        PermissionRequest preq;
        preq.tool_name = "mcp:" + srv + ":" + mtool;
        preq.target = srv + "/" + mtool;
        preq.summary = "Call MCP tool " + srv + "." + mtool;
        preq.details = args_json;
        // Whoever has read a resource has named its server, and its address or nothing else. A tool of that name has no such
        // arguments.
        if (yyjson_doc* d = mtool.ends_with("resource") ? yyjson_read(args_json.c_str(), args_json.size(), 0) : nullptr) {
            yyjson_val* root = yyjson_doc_get_root(d);
            std::string uri = replay_j_str(root, "uri");
            preq.reads_mcp_resource = (!uri.empty() || yyjson_obj_size(root) == 1) && preq.tool_name == "mcp:" + replay_j_str(root, "server") + ":resource";
            if (preq.reads_mcp_resource) preq.target = std::move(uri);
            yyjson_doc_free(d);
        }
        bool is_locked_ask = false;
        PermissionEffect eff = permissions->evaluate_with_meta(preq, &is_locked_ask);
        return effect_to_replay_decision(eff, preq, is_locked_ask, permissions, recorded);
    }

    if (tool_name == "code_exec") {
        PermissionRequest preq{"code_exec", "quickjs-ng", "Execute Code Mode script", args_json};
        bool is_locked_ask = false;
        PermissionEffect eff = permissions->evaluate_with_meta(preq, &is_locked_ask);
        return effect_to_replay_decision(eff, preq, is_locked_ask, permissions, recorded);
    }

    if (tool_name == "subagent" || is_plugin_tool(tool_name)) {
        PermissionRequest preq{tool_name, tool_name == "subagent" ? "child-agent" : "plugin", "Run " + tool_name, args_json};
        bool is_locked_ask = false;
        PermissionEffect eff = permissions->evaluate_with_meta(preq, &is_locked_ask);
        return effect_to_replay_decision(eff, preq, is_locked_ask, permissions, recorded);
    }

    if (tool_name.starts_with("promoted:")) {
        std::string pname = tool_name.substr(9);
        std::string target = "session:" + pname;
        PermissionRequest preq{tool_name, target, "Execute promoted micro-tool " + pname, args_json};
        PermissionRequest bare_req{pname, target, "Execute promoted micro-tool " + pname, args_json};
        bool locked_ask = false;
        bool bare_locked_ask = false;
        bool bare_explicit_ask = false;
        PermissionEffect eff = permissions->evaluate_with_meta(preq, &locked_ask);
        PermissionEffect bare_eff =
            permissions->evaluate_with_meta(bare_req, &bare_locked_ask, &bare_explicit_ask);
        if (eff == PermissionEffect::Deny || bare_eff == PermissionEffect::Deny) {
            return "deny";
        }
        if ((bare_locked_ask || (bare_explicit_ask && eff == PermissionEffect::Allow)) &&
            bare_eff == PermissionEffect::Ask) {
            return effect_to_replay_decision(bare_eff, bare_req, bare_locked_ask, permissions, recorded);
        }
        return effect_to_replay_decision(eff, preq, locked_ask, permissions, recorded);
    }

    if (tool_name == "tool:promote") {
        std::string target = extract_promote_target(workspace_dir, args_json);
        PermissionRequest preq{"tool:promote", target, "Promote micro-tool", args_json};
        bool is_locked_ask = false;
        PermissionEffect eff = permissions->evaluate_with_meta(preq, &is_locked_ask);
        return effect_to_replay_decision(eff, preq, is_locked_ask, permissions, recorded);
    }

    if (tool_name == "verify_pipeline") {
        std::string script, content;
        if (yyjson_doc* d = yyjson_read(args_json.c_str(), args_json.size(), 0)) {
            script = normalize_slashes(replay_j_str(yyjson_doc_get_root(d), "script"));
            yyjson_doc_free(d);
        }
        if (script.starts_with("/zip/")) return "allow";  // built into the program, so Proteus runs it without asking
        // An answer covers a script until somebody changes it, so what counts is the script as it is now. Other computers
        // aren't contacted for that.
        struct stat st {};
        if (!script.starts_with("//") && stat(script.c_str(), &st) == 0 && S_ISREG(st.st_mode)) {
            if (auto raw = OverlayFS::read_raw_file(script); raw.ok()) content = std::move(*raw.value);
        }
        const PermissionRequest preq = build_verify_script_request(*permissions, script, content);
        bool is_locked_ask = false;
        const PermissionEffect eff = permissions->evaluate_with_meta(preq, &is_locked_ask);
        return effect_to_replay_decision(eff, preq, is_locked_ask, permissions, recorded);
    }

    PermissionRequest preq = build_builtin_permission_request(workspace_dir, tool_name, args_json);
    if (tool_name == "watch" && preq.tool_name == "watch:auto_turn") {
        std::string base_target = preq.target;
        if (size_t at = base_target.rfind('@'); at != std::string::npos) {
            base_target.resize(at);
        }
        PermissionRequest base_req;
        base_req.tool_name = "watch";
        base_req.target = base_target;
        base_req.summary = "Watch " + base_target;
        if (permissions->evaluate(base_req) == PermissionEffect::Deny) {
            return "deny";
        }
    }
    bool is_locked_ask = false;
    PermissionEffect eff = permissions->evaluate_with_meta(preq, &is_locked_ask);
    return effect_to_replay_decision(eff, preq, is_locked_ask, permissions, recorded);
}

static std::string effective_hook_cwd(const std::string& workspace_dir,
                                      const std::string& tool_name,
                                      const std::string& args_json) {
    if (tool_name != "shell") return workspace_dir;
    yyjson_doc* sd = yyjson_read(args_json.c_str(), args_json.size(), 0);
    if (!sd) return workspace_dir;
    std::string arg_cwd = replay_j_str(yyjson_doc_get_root(sd), "cwd");
    yyjson_doc_free(sd);
    if (arg_cwd.empty()) return workspace_dir;
    return resolve_workspace_path(workspace_dir, arg_cwd);
}

}  // namespace replay_detail

Status write_file_atomic_checked(const std::string& abs_path, const std::string& content) {
    Status folders = ensure_parent_dirs(abs_path);
    return folders.ok() ? write_whole_file(abs_path, content) : folders;
}

Status export_session_cassette(Store& store,
                               const std::string& session_id,
                               const std::string& out_jsonl_path) {
    if (!store.is_open()) return Status::Err("Store is not open");
    if (session_id.empty()) return Status::Err("Session ID is empty");
    if (out_jsonl_path.empty()) return Status::Err("Output cassette path is empty");

    auto audit_res = store.list_tool_audit(session_id, 100000);
    if (!audit_res.ok()) return Status::Err(audit_res.error->message);

    std::string jsonl;
    jsonl.reserve(audit_res.value->size() * 256);
    for (const auto& rec : *audit_res.value) {
        yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
        yyjson_mut_val* root = yyjson_mut_obj(doc);
        yyjson_mut_doc_set_root(doc, root);
        yyjson_mut_obj_add_strcpy(doc, root, "id", rec.id.c_str());
        yyjson_mut_obj_add_strcpy(doc, root, "parent_call_id", rec.parent_call_id.c_str());
        yyjson_mut_obj_add_strcpy(doc, root, "tool_name", rec.tool_name.c_str());
        yyjson_mut_obj_add_strcpy(doc, root, "args_json", rec.args_json.c_str());
        yyjson_mut_obj_add_strcpy(doc, root, "decision", rec.decision.c_str());
        yyjson_mut_obj_add_bool(doc, root, "is_error", rec.is_error);
        yyjson_mut_obj_add_strcpy(doc, root, "output", rec.result_summary.c_str());
        jsonl += serialize_mut(doc);
        jsonl.push_back('\n');
        yyjson_mut_doc_free(doc);
    }

    return write_file_atomic_checked(out_jsonl_path, jsonl);
}

Result<std::vector<CassetteEntry>> load_cassette_jsonl(const std::string& cassette_jsonl_path) {
    auto raw = OverlayFS::read_raw_file(cassette_jsonl_path);
    if (!raw.ok()) return Result<std::vector<CassetteEntry>>::Err(raw.error->message);

    std::vector<CassetteEntry> entries;
    const std::string& text = *raw.value;
    size_t pos = 0;
    size_t line_no = 0;
    while (pos < text.size()) {
        size_t nl = text.find('\n', pos);
        size_t end = (nl == std::string::npos) ? text.size() : nl;
        std::string line = trim(std::string_view(text.data() + pos, end - pos));
        pos = (nl == std::string::npos) ? text.size() : (nl + 1);
        ++line_no;
        if (line.empty()) continue;

        yyjson_doc* doc = yyjson_read(line.c_str(), line.size(), 0);
        if (!doc) {
            return Result<std::vector<CassetteEntry>>::Err(
                "Invalid JSON in cassette at line " + std::to_string(line_no));
        }
        yyjson_val* root = yyjson_doc_get_root(doc);
        if (!root || !yyjson_is_obj(root)) {
            yyjson_doc_free(doc);
            return Result<std::vector<CassetteEntry>>::Err(
                "Expected JSON object in cassette at line " + std::to_string(line_no));
        }

        CassetteEntry e;
        e.id = replay_detail::replay_j_str(root, "id");
        e.parent_call_id = replay_detail::replay_j_str(root, "parent_call_id");
        e.tool_name = replay_detail::replay_j_str(root, "tool_name");
        e.args_json = replay_detail::replay_j_str(root, "args_json", "{}");
        if (e.args_json.empty()) e.args_json = "{}";
        e.decision = replay_detail::replay_j_str(root, "decision", "allow");
        e.is_error = replay_detail::replay_j_bool(root, "is_error", false);
        e.output = replay_detail::replay_j_str(root, "output");
        yyjson_doc_free(doc);

        if (e.tool_name.empty()) {
            return Result<std::vector<CassetteEntry>>::Err(
                "Missing tool_name in cassette at line " + std::to_string(line_no));
        }
        entries.push_back(std::move(e));
    }
    return Result<std::vector<CassetteEntry>>::Ok(std::move(entries));
}

Result<ReplayReport> replay_entries_policies(const std::vector<CassetteEntry>& entries,
                                             const std::string& source_id,
                                             const std::string& workspace_dir,
                                             PermissionEngine* permissions,
                                             HookEngine* hooks,
                                             const std::vector<std::string>& disabled_tools) {
    ReplayReport report;
    report.source_id = source_id;
    report.total_steps = entries.size();
    report.steps.reserve(entries.size());

    auto is_disabled = [&](const std::string& tname) -> bool {
        for (const auto& d : disabled_tools) {
            if (glob_match(d, tname)) return true;
            if (tname.starts_with("promoted:") && glob_match(d, tname.substr(9))) return true;
        }
        return false;
    };

    for (size_t i = 0; i < entries.size(); ++i) {
        const CassetteEntry& e = entries[i];
        std::string effective_args = e.args_json.empty() ? "{}" : e.args_json;
        std::string hook_name = replay_detail::canonical_replay_tool_name(e.tool_name);
        std::string hook_cwd =
            replay_detail::effective_hook_cwd(workspace_dir, e.tool_name, effective_args);

        ReplayStepResult step;
        step.index = i;
        step.audit_id = e.id;
        step.parent_call_id = e.parent_call_id;
        step.tool_name = e.tool_name;
        step.recorded_decision = e.decision.empty() ? "allow" : e.decision;

        // A verification script that couldn't be read was refused without a decision, so none can have changed. The same goes for
        // a tool that a subagent didn't have.
        const bool undecided = replay_detail::is_deny_decision(e.decision) &&
                               (e.tool_name == "verify_pipeline" ? !e.output.starts_with("Permission denied")
                                                                 : e.output.find(kNotOnToolList) != std::string::npos);
        bool hook_denied = false;
        bool hook_ask = false;
        if (e.tool_name == "verify_pipeline") {
            // A verification script isn't a tool, so no hook sees it, and it can't be switched off.
        } else if (is_disabled(e.tool_name) || is_disabled(hook_name)) {
            hook_denied = true;
            step.hook_reason = "disabled by policy";
            step.replayed_decision = "deny";
        } else if (hooks) {
            std::string payload = replay_detail::make_replay_hook_payload(
                source_id, hook_name, effective_args, e.parent_call_id, hook_cwd);
            HookOutcome ho = hooks->fire(HookEvent::PreToolUse, payload, hook_name);
            if (ho.updated_input.has_value()) {
                effective_args = *ho.updated_input;
            }
            if (e.tool_name == "subagent" && ho.action != HookAction::Deny) {
                const HookOutcome start = hooks->fire(
                    HookEvent::SubagentStart, replay_detail::make_replay_hook_payload(source_id, "subagent", effective_args, "", ""), "subagent");
                if (start.action == HookAction::Deny) ho = start;
            }
            if (ho.action == HookAction::Deny) {
                hook_denied = true;
                step.blocked_by_hook = true;
                step.hook_reason = ho.reason;
                step.replayed_decision = "deny";
            } else if (ho.action == HookAction::Ask) {
                hook_ask = true;
                step.hook_reason = ho.reason;
            }
        }

        if (undecided) {
            step.replayed_decision = step.recorded_decision;
        } else if (!hook_denied) {
            std::string perm_dec = replay_detail::evaluate_replay_permission(
                workspace_dir, e.tool_name, effective_args, permissions, step.recorded_decision);
            if (hook_ask && perm_dec != "deny" &&
                !(permissions && permissions->yolo())) {
                step.replayed_decision = "ask";
            } else {
                step.replayed_decision = std::move(perm_dec);
            }
        }

        auto decision_class = [](std::string_view d) -> int {
            if (replay_detail::is_allow_decision(d)) return 1;
            if (replay_detail::is_deny_decision(d)) return 2;
            if (d == "ask") return 3;
            return 0;
        };
        int rec_cls = decision_class(step.recorded_decision);
        int rep_cls = decision_class(step.replayed_decision);
        // The rule asked then and asks now, whatever the answer was.
        if (step.replayed_decision == "ask" && replay_detail::was_asked(e)) rec_cls = rep_cls;
        step.decision_changed = (rec_cls != 0 && rep_cls != 0)
                                    ? (rec_cls != rep_cls)
                                    : (step.replayed_decision != step.recorded_decision);
        if (step.decision_changed) {
            ++report.changed_decisions;
            bool was_allow = replay_detail::is_allow_decision(step.recorded_decision);
            bool was_deny = replay_detail::is_deny_decision(step.recorded_decision);
            bool now_allow = replay_detail::is_allow_decision(step.replayed_decision);
            bool now_deny = replay_detail::is_deny_decision(step.replayed_decision);
            if (!was_deny && now_deny) {
                ++report.newly_denied;
            } else if (!was_allow && now_allow) {
                ++report.newly_allowed;
            }
        } else {
            ++report.matched_decisions;
        }

        report.steps.push_back(std::move(step));
    }

    return Result<ReplayReport>::Ok(std::move(report));
}

Result<ReplayReport> replay_session_policies(Store& store,
                                             const std::string& session_id,
                                             const std::string& workspace_dir,
                                             PermissionEngine* permissions,
                                             HookEngine* hooks,
                                             const std::vector<std::string>& disabled_tools) {
    if (!store.is_open()) return Result<ReplayReport>::Err("Store is not open");
    if (session_id.empty()) return Result<ReplayReport>::Err("Session ID is empty");

    auto audit_res = store.list_tool_audit(session_id, 100000);
    if (!audit_res.ok()) return Result<ReplayReport>::Err(audit_res.error->message);
    if (audit_res.value->empty()) {
        if (const auto session = store.get_session(session_id); !session.ok()) return Result<ReplayReport>::Err(session.error->message);
    }

    std::vector<CassetteEntry> entries;
    entries.reserve(audit_res.value->size());
    for (const auto& rec : *audit_res.value) {
        CassetteEntry e;
        e.id = rec.id;
        e.parent_call_id = rec.parent_call_id;
        e.tool_name = rec.tool_name;
        e.args_json = rec.args_json;
        e.decision = rec.decision;
        e.is_error = rec.is_error;
        e.output = rec.result_summary;
        entries.push_back(std::move(e));
    }

    return replay_entries_policies(entries, session_id, workspace_dir, permissions, hooks,
                                   disabled_tools);
}

Result<ReplayReport> replay_cassette_policies(const std::string& cassette_jsonl_path,
                                              const std::string& workspace_dir,
                                              PermissionEngine* permissions,
                                              HookEngine* hooks,
                                              const std::vector<std::string>& disabled_tools) {
    auto entries_res = load_cassette_jsonl(cassette_jsonl_path);
    if (!entries_res.ok()) return Result<ReplayReport>::Err(entries_res.error->message);
    return replay_entries_policies(*entries_res.value, cassette_jsonl_path, workspace_dir,
                                   permissions, hooks, disabled_tools);
}

std::string format_replay_report_text(const ReplayReport& report) {
    std::string out;
    out += "Replay source: " + sanitize_terminal_preview(report.source_id) + "\n";
    out += "Steps: " + std::to_string(report.total_steps) +
           " | matched: " + std::to_string(report.matched_decisions) +
           " | changed: " + std::to_string(report.changed_decisions) +
           " | newly_denied: " + std::to_string(report.newly_denied) +
           " | newly_allowed: " + std::to_string(report.newly_allowed) + "\n";
    for (const auto& s : report.steps) {
        const char* marker = s.decision_changed ? "DRIFT" : "OK   ";
        out += "  [" + std::string(marker) + "] #" + std::to_string(s.index) + " " +
               sanitize_terminal_preview(s.tool_name);
        if (!s.parent_call_id.empty()) {
            out += " (via " + sanitize_terminal_preview(s.parent_call_id) + ")";
        }
        out += ": " + sanitize_terminal_preview(s.recorded_decision) + " -> " +
               sanitize_terminal_preview(s.replayed_decision);
        if (!s.hook_reason.empty()) {
            out += " [" + sanitize_terminal_preview(s.hook_reason) + "]";
        }
        out.push_back('\n');
    }
    return out;
}

std::string format_replay_report_jsonl(const ReplayReport& report) {
    std::string out;
    for (const auto& s : report.steps) {
        yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
        yyjson_mut_val* root = yyjson_mut_obj(doc);
        yyjson_mut_doc_set_root(doc, root);
        yyjson_mut_obj_add_str(doc, root, "type", "replay_step");
        yyjson_mut_obj_add_uint(doc, root, "index", s.index);
        yyjson_mut_obj_add_strcpy(doc, root, "audit_id", s.audit_id.c_str());
        yyjson_mut_obj_add_strcpy(doc, root, "parent_call_id", s.parent_call_id.c_str());
        yyjson_mut_obj_add_strcpy(doc, root, "tool_name", s.tool_name.c_str());
        yyjson_mut_obj_add_strcpy(doc, root, "recorded_decision", s.recorded_decision.c_str());
        yyjson_mut_obj_add_strcpy(doc, root, "replayed_decision", s.replayed_decision.c_str());
        yyjson_mut_obj_add_strcpy(doc, root, "hook_reason", s.hook_reason.c_str());
        yyjson_mut_obj_add_bool(doc, root, "decision_changed", s.decision_changed);
        yyjson_mut_obj_add_bool(doc, root, "blocked_by_hook", s.blocked_by_hook);
        out += serialize_mut(doc);
        out.push_back('\n');
        yyjson_mut_doc_free(doc);
    }
    yyjson_mut_doc* sdoc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* sroot = yyjson_mut_obj(sdoc);
    yyjson_mut_doc_set_root(sdoc, sroot);
    yyjson_mut_obj_add_str(sdoc, sroot, "type", "replay_summary");
    yyjson_mut_obj_add_strcpy(sdoc, sroot, "source_id", report.source_id.c_str());
    yyjson_mut_obj_add_uint(sdoc, sroot, "total_steps", report.total_steps);
    yyjson_mut_obj_add_uint(sdoc, sroot, "matched_decisions", report.matched_decisions);
    yyjson_mut_obj_add_uint(sdoc, sroot, "changed_decisions", report.changed_decisions);
    yyjson_mut_obj_add_uint(sdoc, sroot, "newly_denied", report.newly_denied);
    yyjson_mut_obj_add_uint(sdoc, sroot, "newly_allowed", report.newly_allowed);
    out += serialize_mut(sdoc);
    out.push_back('\n');
    yyjson_mut_doc_free(sdoc);
    return out;
}

// ---------------------------------------------------------------------------
// DryRunOverlay
// ---------------------------------------------------------------------------

std::string DryRunOverlay::normalize_key(const std::string& abs_path) {
    return normalize_slashes(abs_path);
}

size_t DryRunOverlay::entry_bytes_locked(const VirtualFileInfo& vf) const {
    return vf.original_content.size() + vf.new_content.size();
}

Status DryRunOverlay::set_virtual_file(const std::string& abs_path,
                                       std::string original_content,
                                       bool existed_originally,
                                       std::string new_content) {
    std::string key = normalize_key(abs_path);
    FileStamp st = existed_originally ? stat_file_stamp(key) : FileStamp{};
    return set_virtual_file(key, std::move(original_content), existed_originally, st,
                            std::move(new_content));
}

Status DryRunOverlay::set_virtual_file(const std::string& abs_path,
                                       std::string original_content,
                                       bool existed_originally,
                                       const FileStamp& original_stamp,
                                       std::string new_content) {
    std::string key = normalize_key(abs_path);
    std::lock_guard<std::mutex> lock(mu_);

    auto it = files_.find(key);
    if (it != files_.end()) {
        size_t old_bytes = entry_bytes_locked(it->second);
        size_t base_bytes = (total_bytes_ >= old_bytes) ? (total_bytes_ - old_bytes) : 0;
        size_t orig_sz = it->second.original_content.size();
        size_t new_sz = new_content.size();
        if (orig_sz > kMaxTotalBytes || new_sz > kMaxTotalBytes - orig_sz ||
            base_bytes > kMaxTotalBytes - (orig_sz + new_sz)) {
            return Status::Err(
                "Dry-run virtual overlay exceeded 16 MiB memory limit");
        }
        size_t projected = base_bytes + orig_sz + new_sz;
        it->second.new_content = std::move(new_content);
        total_bytes_ = projected;
        return Status::Ok();
    }

    if (original_content.size() > kMaxTotalBytes ||
        new_content.size() > kMaxTotalBytes - original_content.size() ||
        total_bytes_ > kMaxTotalBytes - (original_content.size() + new_content.size())) {
        return Status::Err(
            "Dry-run virtual overlay exceeded 16 MiB memory limit");
    }
    size_t add_bytes = original_content.size() + new_content.size();

    VirtualFileInfo vf;
    vf.abs_path = key;
    vf.original_content = std::move(original_content);
    vf.new_content = std::move(new_content);
    vf.original_stamp = original_stamp;
    vf.existed_originally = existed_originally;
    total_bytes_ += add_bytes;
    files_.emplace(std::move(key), std::move(vf));
    return Status::Ok();
}

std::optional<std::string> DryRunOverlay::get_virtual_file(const std::string& abs_path) const {
    std::string key = normalize_key(abs_path);
    std::lock_guard<std::mutex> lock(mu_);
    auto it = files_.find(key);
    if (it == files_.end()) return std::nullopt;
    return it->second.new_content;
}

bool DryRunOverlay::has_virtual_file(const std::string& abs_path) const {
    std::string key = normalize_key(abs_path);
    std::lock_guard<std::mutex> lock(mu_);
    return files_.find(key) != files_.end();
}

bool DryRunOverlay::existed_originally(const std::string& abs_path) const {
    std::string key = normalize_key(abs_path);
    std::lock_guard<std::mutex> lock(mu_);
    auto it = files_.find(key);
    return (it != files_.end()) ? it->second.existed_originally : false;
}

bool DryRunOverlay::has_changes() const {
    std::lock_guard<std::mutex> lock(mu_);
    return !files_.empty();
}

size_t DryRunOverlay::staged_file_count() const {
    std::lock_guard<std::mutex> lock(mu_);
    return files_.size();
}

size_t DryRunOverlay::total_virtual_bytes() const {
    std::lock_guard<std::mutex> lock(mu_);
    return total_bytes_;
}

std::vector<std::string> DryRunOverlay::staged_paths() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<std::string> out;
    out.reserve(files_.size());
    for (const auto& [k, _] : files_) out.push_back(k);
    return out;
}

std::vector<DryRunOverlay::VirtualFileInfo> DryRunOverlay::snapshot_files() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<VirtualFileInfo> out;
    out.reserve(files_.size());
    for (const auto& [_, vf] : files_) out.push_back(vf);
    return out;
}

std::string DryRunOverlay::build_combined_patch(const std::string& workspace_dir) const {
    std::lock_guard<std::mutex> lock(mu_);
    if (files_.empty()) return "";

    UnifiedDiffOptions opts;
    opts.context_lines = 3;
    opts.max_changed_lines_per_side = 0;  // unlimited so saved .patch files remain valid
    opts.max_output_bytes = 0;            // full patch across all staged files

    std::string patch;
    for (const auto& [_, vf] : files_) {
        std::string disp = replay_detail::rel_display_path(workspace_dir, vf.abs_path);
        std::string diff = build_unified_diff(disp, vf.original_content, vf.new_content, opts);
        if (diff.empty()) continue;
        if (!patch.empty() && patch.back() != '\n') patch.push_back('\n');
        patch += diff;
        if (!patch.empty() && patch.back() != '\n') patch.push_back('\n');
    }
    return patch;
}

Status DryRunOverlay::save_patch_to_workspace(const std::string& workspace_dir,
                                              const std::string& user_path,
                                              std::string* resolved_out) const {
    if (workspace_dir.empty()) {
        return Status::Err("Cannot save patch: workspace directory is empty");
    }
    std::string raw = trim(user_path);
    if (raw.empty()) raw = "dry-run.patch";
    std::string raw_norm = normalize_slashes(raw);
    if (replay_detail::replay_has_dotdot_component(raw_norm)) {
        return Status::Err("Refusing to save patch outside workspace (path contains '..'): " +
                           sanitize_terminal_preview(user_path));
    }

    std::string ws_norm = replay_detail::replay_norm_no_trailing_slash(workspace_dir);
    std::string real_ws = ws_norm;
    (void)replay_detail::replay_resolve_realpath(workspace_dir, real_ws);

    std::string candidate = replay_detail::replay_is_abs_path(raw_norm)
                                ? raw_norm
                                : normalize_slashes(join_path(ws_norm, raw_norm));
    candidate = replay_detail::replay_norm_no_trailing_slash(candidate);
    if (candidate == ws_norm || candidate == real_ws) {
        return Status::Err("Patch target must be a file path inside the workspace");
    }
    if (!replay_detail::replay_is_within_dir(ws_norm, candidate) &&
        !replay_detail::replay_is_within_dir(real_ws, candidate)) {
        return Status::Err("Refusing to save patch outside workspace: " +
                           sanitize_terminal_preview(user_path));
    }

    // Walk up to deepest existing ancestor and resolve realpath() to reject escaping symlinks.
    std::string probe = candidate;
    std::vector<std::string> suffix;
    std::string real_ancestor;
    while (!probe.empty()) {
        struct stat lst {};
        if (lstat(probe.c_str(), &lst) == 0) {
            if (S_ISLNK(lst.st_mode)) {
                std::string target_real;
                if (!replay_detail::replay_resolve_realpath(probe, target_real)) {
                    return Status::Err("Refusing to save patch through dangling symlink: " +
                                       sanitize_terminal_preview(user_path));
                }
                real_ancestor = std::move(target_real);
            } else if (!replay_detail::replay_resolve_realpath(probe, real_ancestor)) {
                return Status::Err("Cannot resolve patch target ancestor: " +
                                   sanitize_terminal_preview(probe));
            }
            break;
        }
        size_t sl = probe.rfind('/');
        if (sl == std::string::npos) break;
        if (sl == 0) {
            suffix.push_back(probe.substr(1));
            probe = "/";
        } else {
            suffix.push_back(probe.substr(sl + 1));
            probe.resize(sl);
        }
    }
    if (real_ancestor.empty() || !replay_detail::replay_is_within_dir(real_ws, real_ancestor)) {
        return Status::Err("Refusing to save patch outside workspace (symlink escape): " +
                           sanitize_terminal_preview(user_path));
    }

    std::string final_path = real_ancestor;
    for (auto it = suffix.rbegin(); it != suffix.rend(); ++it) {
        if (it->empty() || *it == ".") continue;
        if (*it == "..") {
            return Status::Err("Refusing to save patch outside workspace: " +
                               sanitize_terminal_preview(user_path));
        }
        if (final_path != "/") final_path.push_back('/');
        final_path += *it;
    }
    if (final_path == real_ws || !replay_detail::replay_is_within_dir(real_ws, final_path)) {
        return Status::Err("Refusing to save patch outside workspace: " +
                           sanitize_terminal_preview(user_path));
    }

    std::string patch = build_combined_patch(workspace_dir);
    if (patch.empty()) {
        return Status::Err("No staged dry-run file changes to save");
    }
    Status ws_st = write_file_atomic_checked(final_path, patch);
    if (!ws_st.ok()) return ws_st;
    if (resolved_out) *resolved_out = final_path;
    return Status::Ok();
}

Status DryRunOverlay::apply_to_disk(ReadLedger* read_ledger) {
    std::vector<VirtualFileInfo> snap;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (files_.empty()) return Status::Ok();
        snap.reserve(files_.size());
        for (const auto& [_, vf] : files_) snap.push_back(vf);
    }

    // Phase 1: verify EVERY staged file's disk state BEFORE writing ANY file.
    std::vector<std::string> conflicts;
    for (const auto& vf : snap) {
        if (vf.existed_originally) {
            FileStamp cur = stat_file_stamp(vf.abs_path);
            if (!cur.valid || cur != vf.original_stamp) {
                conflicts.push_back(vf.abs_path);
            }
        } else {
            if (replay_detail::path_exists_any(vf.abs_path)) {
                conflicts.push_back(vf.abs_path);
            }
        }
    }

    if (!conflicts.empty()) {
        std::string msg = "Dry-run apply aborted: external modification detected on ";
        for (size_t i = 0; i < conflicts.size(); ++i) {
            if (i > 0) msg += ", ";
            msg += sanitize_terminal_preview(conflicts[i]);
        }
        return Status::Err(std::move(msg));
    }

    // Phase 2: atomically write every staged file, unstaging each file as it succeeds so
    // any mid-phase failure leaves only unapplied files staged and reports what was already written.
    std::vector<std::string> applied_paths;
    for (const auto& vf : snap) {
        Status written = write_file_atomic_checked(vf.abs_path, vf.new_content);
        if (!written.ok()) {
            std::string msg = "Dry-run apply failed writing " +
                              sanitize_terminal_preview(vf.abs_path) + ": " + written.error->message;
            if (!applied_paths.empty()) {
                msg += " (already applied and unstaged: ";
                for (size_t i = 0; i < applied_paths.size(); ++i) {
                    if (i > 0) msg += ", ";
                    msg += sanitize_terminal_preview(applied_paths[i]);
                }
                msg += "; remaining staged files can be retried)";
            }
            return Status::Err(std::move(msg));
        }
        if (read_ledger) {
            read_ledger->record_harness_write(vf.abs_path, vf.new_content,
                                              vf.existed_originally ? &vf.original_content : nullptr);
        }
        applied_paths.push_back(vf.abs_path);
        {
            std::lock_guard<std::mutex> lock(mu_);
            auto it = files_.find(vf.abs_path);
            if (it != files_.end()) {
                size_t sz = entry_bytes_locked(it->second);
                total_bytes_ = (total_bytes_ >= sz) ? (total_bytes_ - sz) : 0;
                files_.erase(it);
                if (files_.empty()) total_bytes_ = 0;
            }
        }
    }

    return Status::Ok();
}

void DryRunOverlay::record_skipped_command(const std::string& cmd, const std::string& reason) {
    std::lock_guard<std::mutex> lock(mu_);
    skipped_cmds_.push_back(SkippedCommand{cmd, reason});
}

std::vector<std::string> DryRunOverlay::skipped_commands() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<std::string> out;
    out.reserve(skipped_cmds_.size());
    for (const auto& s : skipped_cmds_) out.push_back(s.command);
    return out;
}

std::vector<DryRunOverlay::SkippedCommand> DryRunOverlay::skipped_command_entries() const {
    std::lock_guard<std::mutex> lock(mu_);
    return skipped_cmds_;
}

std::string DryRunOverlay::summary() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::string out = "[dry-run] " + std::to_string(files_.size()) +
                      " staged file(s), " + std::to_string(skipped_cmds_.size()) +
                      " skipped command(s)/call(s), " + std::to_string(total_bytes_) +
                      " virtual bytes";
    for (const auto& sc : skipped_cmds_) {
        out += "\n  - skipped: " + sanitize_terminal_preview(sc.command) +
               " (" + sanitize_terminal_preview(sc.reason) + ")";
    }
    return out;
}

void DryRunOverlay::clear() {
    std::lock_guard<std::mutex> lock(mu_);
    files_.clear();
    skipped_cmds_.clear();
    total_bytes_ = 0;
}

}  // namespace proteus
