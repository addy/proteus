#include "security/permissions.hpp"

#include "core/json_compact.hpp"
#include "core/json_file.hpp"
#include "core/lock_unless.hpp"
#include "core/utf8.hpp"
#include "js/script_clock.hpp"
#include "security/delete_guard.hpp"
#include "security/file_rules.hpp"
#include "security/folder_reads.hpp"
#include "security/path_policy.hpp"
#include "security/project_trust.hpp"
#include "security/rule_order.hpp"
#include "security/shell_scan.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <poll.h>
#include <termios.h>
#include <unistd.h>
#include <utility>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#include <libc/calls/calls.h>
#endif

namespace proteus {

const char* permission_effect_name(PermissionEffect effect) {
    switch (effect) {
        case PermissionEffect::Allow: return "allow";
        case PermissionEffect::Ask:   return "ask";
        case PermissionEffect::Deny:  return "deny";
    }
    return "ask";
}

Result<PermissionEffect> parse_permission_effect(std::string_view sv) {
    std::string s = to_lower(trim(sv));
    if (s == "allow") return Result<PermissionEffect>::Ok(PermissionEffect::Allow);
    if (s == "ask")   return Result<PermissionEffect>::Ok(PermissionEffect::Ask);
    if (s == "deny")  return Result<PermissionEffect>::Ok(PermissionEffect::Deny);
    return Result<PermissionEffect>::Err("Invalid permission effect: " + std::string(sv));
}

const char* approval_mode_name(ApprovalMode mode) {
    switch (mode) {
        case ApprovalMode::Ask:  return "ask";
        case ApprovalMode::Auto: return "auto";
        case ApprovalMode::Yolo: return "yolo";
    }
    return "auto";
}

const Choices& approval_mode_choices() {
    static const Choices choices{{"ask", "auto", "yolo"}, {{"rules", "ask"}}};
    return choices;
}

Result<ApprovalMode> parse_approval_mode(std::string_view sv) {
    std::string s = to_lower(trim(sv));
    if (s == "ask" || s == "rules") return Result<ApprovalMode>::Ok(ApprovalMode::Ask);
    if (s == "auto") return Result<ApprovalMode>::Ok(ApprovalMode::Auto);
    if (s == "yolo") return Result<ApprovalMode>::Ok(ApprovalMode::Yolo);
    return Result<ApprovalMode>::Err("Invalid approval mode (expected ask, auto, or yolo): " +
                                     std::string(sv));
}

// Recursive glob matcher supporting ** (crosses '/'), * (non-'/'), and ?.
static bool glob_match_impl(std::string_view p, std::string_view t) {
    size_t pi = 0, ti = 0;
    while (pi < p.size()) {
        if (pi + 1 < p.size() && p[pi] == '*' && p[pi + 1] == '*') {
            pi += 2;
            if (pi < p.size() && p[pi] == '/') {
                // "**/x" matches both "x" and "a/b/x"
                if (glob_match_impl(p.substr(pi + 1), t.substr(ti))) return true;
                while (ti < t.size()) {
                    if (t[ti] == '/' && glob_match_impl(p.substr(pi + 1), t.substr(ti + 1))) {
                        return true;
                    }
                    ++ti;
                }
                return false;
            }
            for (size_t k = ti; k <= t.size(); ++k) {
                if (glob_match_impl(p.substr(pi), t.substr(k))) return true;
            }
            return false;
        }
        if (p[pi] == '*') {
            ++pi;
            for (size_t k = ti; k <= t.size(); ++k) {
                if (k > ti && t[k - 1] == '/') break;
                if (glob_match_impl(p.substr(pi), t.substr(k))) return true;
            }
            return false;
        }
        if (ti >= t.size()) return false;
        if (p[pi] == '?' && t[ti] != '/') {
            ++pi;
            ++ti;
        } else if (p[pi] == t[ti]) {
            ++pi;
            ++ti;
        } else {
            return false;
        }
    }
    return ti == t.size();
}

bool glob_match(std::string_view pattern, std::string_view text) {
    return glob_match_impl(pattern, text);
}

std::string sanitize_terminal_preview(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    size_t i = 0;
    while (i < text.size()) {
        unsigned char c = static_cast<unsigned char>(text[i]);
        // Keep printable ASCII plus \n and \t
        if (c == '\n' || c == '\t') {
            out.push_back(static_cast<char>(c));
            ++i;
            continue;
        }
        if (c < 0x20 || c == 0x7F) {
            char esc[8];
            std::snprintf(esc, sizeof(esc), "\\x%02x", static_cast<unsigned>(c));
            out += esc;
            ++i;
            continue;
        }
        // Check UTF-8 sequences for C1 controls (U+0080..U+009F) and dangerous bidi/zero-width chars.
        if (c >= 0x80) {
            uint32_t cp = 0;
            size_t len = 0;
            if ((c & 0xE0) == 0xC0 && i + 1 < text.size() &&
                (static_cast<unsigned char>(text[i + 1]) & 0xC0) == 0x80) {
                cp = ((c & 0x1F) << 6) | (static_cast<unsigned char>(text[i + 1]) & 0x3F);
                len = 2;
            } else if ((c & 0xF0) == 0xE0 && i + 2 < text.size() &&
                       (static_cast<unsigned char>(text[i + 1]) & 0xC0) == 0x80 &&
                       (static_cast<unsigned char>(text[i + 2]) & 0xC0) == 0x80) {
                cp = ((c & 0x0F) << 12) |
                     ((static_cast<unsigned char>(text[i + 1]) & 0x3F) << 6) |
                     (static_cast<unsigned char>(text[i + 2]) & 0x3F);
                len = 3;
            } else if ((c & 0xF8) == 0xF0 && i + 3 < text.size() &&
                       (static_cast<unsigned char>(text[i + 1]) & 0xC0) == 0x80 &&
                       (static_cast<unsigned char>(text[i + 2]) & 0xC0) == 0x80 &&
                       (static_cast<unsigned char>(text[i + 3]) & 0xC0) == 0x80) {
                cp = ((c & 0x07) << 18) |
                     ((static_cast<unsigned char>(text[i + 1]) & 0x3F) << 12) |
                     ((static_cast<unsigned char>(text[i + 2]) & 0x3F) << 6) |
                     (static_cast<unsigned char>(text[i + 3]) & 0x3F);
                len = 4;
            }
            if (len > 0) {
                bool dangerous = (cp >= 0x0080 && cp <= 0x009F) ||
                                 (cp >= 0x200B && cp <= 0x200F) ||
                                 (cp >= 0x202A && cp <= 0x202E) ||
                                 (cp >= 0x2066 && cp <= 0x2069) ||
                                 (cp == 0xFEFF);
                if (dangerous) {
                    char esc[12];
                    std::snprintf(esc, sizeof(esc), "\\u%04X", static_cast<unsigned>(cp));
                    out += esc;
                } else {
                    out.append(text.data() + i, len);
                }
                i += len;
                continue;
            }
        }
        out.push_back(static_cast<char>(c));
        ++i;
    }
    return out;
}

bool os_sandbox_supported() {
#ifdef __COSMOPOLITAN__
    return IsLinux() || IsOpenbsd();
#else
    return false;
#endif
}

const char* os_sandbox_label(bool enabled) {
    if (!enabled) return "rules-only";
#ifdef __COSMOPOLITAN__
    if (IsLinux()) return "landlock+seccomp";
    if (IsOpenbsd()) return "pledge+unveil";
#endif
    return "rules-only (unsupported on host OS)";
}

Status apply_child_os_sandbox(const std::string& workspace_dir, bool read_only) {
#ifdef __COSMOPOLITAN__
    if (!IsLinux() && !IsOpenbsd()) {
        return Status::Ok();  // Best-effort no-op on Windows & macOS
    }
    // Expose standard system binary/library paths read-only + /tmp rw + workspace.
    const char* ro_paths[] = {"/bin", "/usr", "/lib", "/lib64", "/etc", "/dev/null", "/dev/urandom"};
    for (const char* p : ro_paths) {
        (void)unveil(p, "rx");
    }
    (void)unveil("/tmp", "rwxc");
    if (!workspace_dir.empty()) {
        (void)unveil(workspace_dir.c_str(), read_only ? "rx" : "rwxc");
    }
    (void)unveil(nullptr, nullptr);
    const char* promises = read_only ? "stdio rpath proc exec" : "stdio rpath wpath cpath proc exec";
    if (pledge(promises, promises) != 0) {
        // Older kernels without seccomp/landlock: best-effort continue.
        return Status::Ok();
    }
#else
    (void)workspace_dir;
    (void)read_only;
#endif
    return Status::Ok();
}

PermissionEngine::PermissionEngine(Store* store) : store_(store) {}

namespace perm_detail {

static int approval_mode_rank(ApprovalMode m) {
    switch (m) {
        case ApprovalMode::Yolo: return 0;
        case ApprovalMode::Auto: return 1;
        case ApprovalMode::Ask:  return 2;
    }
    return 1;
}

static bool is_disabled_tool_match(const std::vector<std::string>& disabled,
                                   const std::string& tool_name) {
    for (const auto& t : disabled) {
        if (t == tool_name) return true;
        if (t.find('*') != std::string::npos || t.find('?') != std::string::npos) {
            if (glob_match(t, tool_name)) return true;
        }
    }
    return false;
}

// A script, or a saved tool, which is one. Each call in it is checked on its own.
static bool runs_script(std::string_view tool) { return tool == "code_exec" || tool.starts_with("promoted:"); }

static bool is_file_tool(std::string_view tool) {
    return tool == "read" || tool == "write" || tool == "edit" || tool == "glob" || tool == "grep";
}

static const char* why_not_remembered(const PermissionRequest& req) {
    if (req.tool_name == "shell") return "it runs outside the workspace";
    if (req.file.resolved) return "it goes through a link that can't be followed";
    return "there is no address to remember";
}

}  // namespace perm_detail

void resolve_file_request(PermissionRequest& req, const std::string& workspace_dir) {
    if (req.file.resolved || !perm_detail::is_file_tool(req.tool_name)) return;
    RealPath target = real_path(req.target);
    req.file.resolved = true;
    req.file.requested = req.target;
    req.file.workspace = real_path(workspace_dir).path;
    req.file.workspace_as_given = workspace_dir;
    req.file.certain = target.certain;
    std::string asked = path_below(workspace_dir, plain_path(req.target));
    if (shell_host_is_windows()) asked = windows_plain_name(asked);
    req.file.secret = is_sensitive_secret_path(path_below(req.file.workspace, target.path)) ||
                      is_sensitive_secret_path(asked) ||
                      is_own_secret_file(real_path(user_config_dir()).path, target.path);
    req.target = std::move(target.path);
}

Status PermissionEngine::try_set_mode(ApprovalMode mode) {
    std::lock_guard<std::mutex> lock(mu_);
    if (lock_yolo_ && mode == ApprovalMode::Yolo) {
        return Status::Err("Approval mode 'yolo' is disabled by locked Apparatus policy.");
    }
    if (lock_mode_ &&
        perm_detail::approval_mode_rank(mode) < perm_detail::approval_mode_rank(locked_mode_)) {
        return Status::Err(std::string("Cannot downgrade approval mode from locked '") +
                           approval_mode_name(locked_mode_) + "' to '" +
                           approval_mode_name(mode) + "'.");
    }
    mode_ = mode;
    return Status::Ok();
}

void PermissionEngine::set_mode(ApprovalMode mode) {
    auto st = try_set_mode(mode);
    if (!st.ok()) {
        std::fprintf(stderr, "[policy] %s\n", st.error->message.c_str());
    }
}

Status PermissionEngine::try_set_yolo(bool yolo) {
    std::lock_guard<std::mutex> lock(mu_);
    if (yolo) {
        if (lock_yolo_) {
            return Status::Err("Flag --yolo is disabled by locked Apparatus policy.");
        }
        if (lock_mode_ && perm_detail::approval_mode_rank(ApprovalMode::Yolo) <
                              perm_detail::approval_mode_rank(locked_mode_)) {
            return Status::Err(std::string("Cannot enable yolo when mode is locked to '") +
                               approval_mode_name(locked_mode_) + "'.");
        }
        mode_ = ApprovalMode::Yolo;
    } else if (mode_ == ApprovalMode::Yolo) {
        mode_ = ApprovalMode::Auto;
    }
    return Status::Ok();
}

void PermissionEngine::set_yolo(bool yolo) {
    auto st = try_set_yolo(yolo);
    if (!st.ok()) {
        std::fprintf(stderr, "[policy] %s\n", st.error->message.c_str());
    }
}

void PermissionEngine::set_policy_locked(bool locked, bool lock_yolo, bool lock_mode) {
    std::lock_guard<std::mutex> lock(mu_);
    policy_locked_ = locked;
    lock_yolo_ = lock_yolo;
    lock_mode_ = lock_mode;
    if (lock_yolo_ && mode_ == ApprovalMode::Yolo) {
        mode_ = ApprovalMode::Auto;
    }
    if (lock_mode_) {
        locked_mode_ = mode_;
    }
}

void PermissionEngine::set_read_only(bool read_only) {
    std::lock_guard<std::mutex> lock(mu_);
    read_only_ = read_only;
    if (read_only_) {
        lock_yolo_ = true;
        if (mode_ == ApprovalMode::Yolo) mode_ = ApprovalMode::Auto;
    }
}

void PermissionEngine::set_disabled_tools(std::vector<std::string> tools) {
    std::lock_guard<std::mutex> lock(mu_);
    locked_disabled_tools_ = std::move(tools);
}

void PermissionEngine::add_locked_rule(PermissionRule rule) {
    std::lock_guard<std::mutex> lock(mu_);
    rule.scope = "locked";
    locked_rules_.push_back(std::move(rule));
}

Status PermissionEngine::load_policy_from_json(std::string_view json_str_in,
                                               std::vector<std::string>* disabled_tools_out) {
    const JsonFile file("policy.json", json_str_in);
    yyjson_val* root = file.root();
    if (!root) return Status::Err(file.problem());

    // A rule that is left out, or that counts for more than it should, is worse than an error. So every mistake is one.
    std::vector<std::string> mistakes;
    JsonSettings policy(file, root, mistakes, /*null_is_unset=*/false);
    std::string mode_s;
    bool has_lock_yolo = false, has_lock_mode = false, has_read_only = false;
    policy.text("mode", mode_s);
    policy.flag("lock_yolo", has_lock_yolo);
    policy.flag("lock_mode", has_lock_mode);
    policy.flag("read_only", has_read_only);
    const std::vector<std::string> new_disabled = policy.texts("disabled_tools").value_or(std::vector<std::string>{});

    ApprovalMode parsed_mode = ApprovalMode::Auto;
    const bool mode_set = !mode_s.empty();
    if (mode_set) {
        auto pm = parse_approval_mode(mode_s);
        if (!pm.ok()) return Status::Err("policy.json: " + pm.error->message);
        parsed_mode = *pm.value;
    }

    std::vector<PermissionRule> new_rules;
    for (const auto& [key, effect] : {std::pair{"deny", PermissionEffect::Deny}, {"ask", PermissionEffect::Ask}, {"allow", PermissionEffect::Allow}}) {
        yyjson_val* rules = policy.any(key);
        if (rules && !yyjson_is_arr(rules)) policy.wrong("has to be a list, from [ to ].");
        size_t i = 0, n = 0;
        yyjson_val* entry = nullptr;
        yyjson_arr_foreach(rules, i, n, entry) {
            const size_t before = mistakes.size();
            std::string tool, target;
            JsonSettings rule(file, entry, mistakes, /*null_is_unset=*/false);
            rule.text("tool", tool);
            rule.text("target", target);
            rule.check_names();
            if (mistakes.size() == before && tool.empty()) policy.wrong("has a rule without a \"tool\": number " + std::to_string(i + 1) + ".");
            new_rules.push_back(PermissionRule{effect, std::move(tool), std::move(target), "locked"});
        }
    }
    policy.check_names();
    if (!mistakes.empty()) return Status::Err(mistakes.front());

    std::lock_guard<std::mutex> lock(mu_);
    for (auto& r : new_rules) locked_rules_.push_back(std::move(r));
    for (auto& d : new_disabled) {
        if (std::find(locked_disabled_tools_.begin(), locked_disabled_tools_.end(), d) ==
            locked_disabled_tools_.end()) {
            locked_disabled_tools_.push_back(d);
        }
        if (disabled_tools_out &&
            std::find(disabled_tools_out->begin(), disabled_tools_out->end(), d) ==
                disabled_tools_out->end()) {
            disabled_tools_out->push_back(d);
        }
    }

    if (mode_set) {
        if (!lock_mode_ ||
            perm_detail::approval_mode_rank(parsed_mode) >=
                perm_detail::approval_mode_rank(locked_mode_)) {
            mode_ = parsed_mode;
            if (lock_mode_) locked_mode_ = mode_;
        }
    }
    if (has_read_only) read_only_ = true;
    if (read_only_) {
        lock_yolo_ = true;
        for (const char* ro_t : {"write", "edit"}) {
            if (std::find(locked_disabled_tools_.begin(), locked_disabled_tools_.end(), ro_t) ==
                locked_disabled_tools_.end()) {
                locked_disabled_tools_.emplace_back(ro_t);
            }
            if (disabled_tools_out &&
                std::find(disabled_tools_out->begin(), disabled_tools_out->end(), ro_t) ==
                    disabled_tools_out->end()) {
                disabled_tools_out->emplace_back(ro_t);
            }
        }
    }
    if (has_lock_yolo || read_only_) lock_yolo_ = true;
    if (lock_yolo_ && mode_ == ApprovalMode::Yolo) mode_ = ApprovalMode::Auto;
    if (has_lock_mode) {
        if (!lock_mode_ ||
            perm_detail::approval_mode_rank(mode_) >=
                perm_detail::approval_mode_rank(locked_mode_)) {
            locked_mode_ = mode_;
        }
        lock_mode_ = true;
    }
    policy_locked_ = true;
    return Status::Ok();
}

void PermissionEngine::load_defaults(const std::string& workspace_dir) {
    std::lock_guard<std::mutex> lock(mu_);
    rules_.clear();
    workspace_dir_ = normalize_slashes(workspace_dir);

    rules_.push_back({PermissionEffect::Ask, "tool:promote", "", "default"});

    // Reading files inside the workspace is allowed too: see evaluate_with_meta.
    rules_.push_back({PermissionEffect::Allow, "shell_status", "", "default"});
    rules_.push_back({PermissionEffect::Allow, "shell_output", "", "default"});
    rules_.push_back({PermissionEffect::Allow, "bg_list", "", "default"});
    rules_.push_back({PermissionEffect::Allow, "bg_inspect", "", "default"});
    rules_.push_back({PermissionEffect::Allow, "bg_wait", "", "default"});
    rules_.push_back({PermissionEffect::Allow, "watch", "", "default"});
    rules_.push_back({PermissionEffect::Allow, "bg_cancel", "", "default"});
    rules_.push_back({PermissionEffect::Allow, "update_steps", "", "default"});
    rules_.push_back({PermissionEffect::Allow, "tool_search", "", "default"});
}

Status PermissionEngine::load_from_store() {
    if (!store_ || !store_->is_open()) return Status::Ok();
    auto res = store_->load_permission_rules();
    if (!res.ok()) {
        return Status::Err("Can't read the permission rules in " + printable_path(store_->path()) + ": " + res.error->message +
                           ". Proteus doesn't start without them, because one of them may be there to block something. "
                           "To use another database, start it with --db <path>.");
    }

    std::string workspace;
    {
        std::lock_guard<std::mutex> lock(mu_);
        workspace = workspace_dir_;
    }
    std::string project = "project:" + project_key(workspace);

    std::lock_guard<std::mutex> lock(mu_);
    project_ = std::move(project);
    for (const auto& r : *res.value) {
        auto eff = parse_permission_effect(r.effect);
        if (!eff.ok()) continue;
        if (*eff.value != PermissionEffect::Allow) {
            rules_.push_back(PermissionRule{*eff.value, r.tool_pattern, r.target_pattern, r.scope});
            continue;
        }
        std::optional<ApprovalRule> rule = decode_rule(r.tool_pattern, r.target_pattern);
        if (!rule) {
            old_rules_.push_back(r);
        } else if (r.scope == project_) {
            rule->id = r.id;
            approvals_.push_back(std::move(*rule));
        }
    }
    return Status::Ok();
}

void PermissionEngine::save_rules(const std::vector<ApprovalRule>& rules, bool for_good) {
    std::string project;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (project_.empty()) project_ = "project:" + project_key(workspace_dir_);
        project = project_;
    }
    for (ApprovalRule rule : rules) {
        rule.id = 0;
        {
            std::lock_guard<std::mutex> lock(mu_);
            bool known = false;
            for (const auto& r : approvals_) known = known || (same_rule(r, rule) && (r.id != 0 || !for_good));
            if (known) continue;
        }
        if (for_good && store_ && store_->is_open()) {
            // A rule that would come back different, such as one with a path that isn't UTF-8, lasts
            // for this session only.
            const std::string stored = encode_rule_target(rule);
            const std::optional<ApprovalRule> back = decode_rule(rule.tool, stored);
            if (back && same_rule(*back, rule)) {
                (void)store_->add_permission_rule(project, "allow", rule.tool, stored, &rule.id);
            }
        }
        std::lock_guard<std::mutex> lock(mu_);
        approvals_.push_back(std::move(rule));
    }
}

void PermissionEngine::approve_for_session(const PermissionRequest& req) {
    save_rules(rules_for_request(complete(req)), /*for_good=*/false);
}

std::vector<SavedRule> PermissionEngine::saved_rules() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<SavedRule> out;
    for (const auto& r : approvals_) {
        if (r.id != 0) out.push_back({std::to_string(r.id), SavedRule::State::Project, r.tool, describe_rule(r)});
    }
    int n = 0;
    for (const auto& r : approvals_) {
        if (r.id == 0) out.push_back({"s" + std::to_string(++n), SavedRule::State::Session, r.tool, describe_rule(r)});
    }
    for (const auto& r : old_rules_) {
        out.push_back({std::to_string(r.id), SavedRule::State::Old, r.tool_pattern,
                       r.target_pattern.empty() ? "anything" : r.target_pattern});
    }
    return out;
}

Result<int> PermissionEngine::remove_saved_rules(const std::string& which) {
    using R = Result<int>;
    int removed = 0;
    for (const SavedRule& r : saved_rules()) {
        const bool hit = which == "old"   ? r.state == SavedRule::State::Old
                         : which == "all" ? r.state != SavedRule::State::Old
                                          : r.id == which;
        if (!hit) continue;
        if (r.state != SavedRule::State::Session && store_ && store_->is_open()) {
            Status st = store_->delete_permission_rule(std::atoll(r.id.c_str()));
            if (!st.ok()) return R::Err(st.error->message);
        }
        std::lock_guard<std::mutex> lock(mu_);
        auto same_id = [&](const auto& x) { return std::to_string(x.id) == r.id; };
        if (r.state == SavedRule::State::Old) {
            old_rules_.erase(std::remove_if(old_rules_.begin(), old_rules_.end(), same_id), old_rules_.end());
        } else if (r.state == SavedRule::State::Project) {
            approvals_.erase(std::remove_if(approvals_.begin(), approvals_.end(), same_id), approvals_.end());
        } else {
            // Session rules have no number of their own: find it by what it says.
            for (auto it = approvals_.begin(); it != approvals_.end(); ++it) {
                if (it->id == 0 && it->tool == r.tool && describe_rule(*it) == r.text) {
                    approvals_.erase(it);
                    break;
                }
            }
        }
        ++removed;
        if (which != "old" && which != "all") break;
    }
    if (removed == 0 && which != "old" && which != "all") return R::Err("There is no saved approval " + which + ".");
    return R::Ok(removed);
}

Result<std::string> PermissionEngine::permissions_command(std::string_view arg) {
    using R = Result<std::string>;
    std::string a = trim(arg);
    if (a.starts_with("remove ") || a.starts_with("delete ") || a.starts_with("rm ")) {
        auto res = remove_saved_rules(trim(std::string_view(a).substr(a.find(' '))));
        if (!res.ok()) return R::Err(res.error->message);
        return R::Ok("Removed " + std::to_string(*res.value) + (*res.value == 1 ? " approval." : " approvals."));
    }
    if (!a.empty() && a != "list") {
        return R::Err("Usage: /permissions, /permissions remove <number>, /permissions remove old, "
                      "/permissions remove all");
    }
    std::vector<SavedRule> rules = saved_rules();
    std::string out;
    auto section = [&](SavedRule::State state, const char* title) {
        bool first = true;
        for (const SavedRule& r : rules) {
            if (r.state != state) continue;
            if (first) out += std::string(out.empty() ? "" : "\n") + title + "\n";
            first = false;
            out += "  " + r.id + "  " + r.tool + ": " + sanitize_terminal_preview(r.text) + "\n";
        }
    };
    section(SavedRule::State::Project, "Always allowed in this project:");
    section(SavedRule::State::Session, "Allowed for this session:");
    section(SavedRule::State::Old, "Old and inactive, saved by version 0.7.1 or earlier:");
    if (out.empty()) return R::Ok("No saved approvals. Answering a question with \"always\" saves one.");
    return R::Ok(out + "\nRemove one with /permissions remove <number>.");
}

std::string PermissionEngine::old_rules_notice() {
    size_t n = 0;
    {
        std::lock_guard<std::mutex> lock(mu_);
        n = old_rules_.size();
    }
    if (n == 0 || !store_ || !store_->first_time("old-permission-rules")) return "";
    return std::to_string(n) + (n == 1 ? " saved approval" : " saved approvals") +
           " from version 0.7.1 or earlier no longer " + (n == 1 ? "applies" : "apply") +
           ", because " + (n == 1 ? "it" : "they") +
           " covered more than the question said. Proteus will ask again. /permissions lists " +
           (n == 1 ? "it." : "them.");
}

void PermissionEngine::add_rule(PermissionRule rule) {
    std::lock_guard<std::mutex> lock(mu_);
    rules_.push_back(std::move(rule));
}

void PermissionEngine::add_readable_dir(const std::string& dir) {
    if (dir.empty()) return;
    std::lock_guard<std::mutex> lock(mu_);
    if (std::find(readable_dirs_.begin(), readable_dirs_.end(), dir) == readable_dirs_.end()) {
        readable_dirs_.push_back(dir);
    }
}

bool PermissionEngine::rule_matches(const PermissionRule& rule,
                                    const PermissionRequest& req) const {
    if (!rule.tool_pattern.empty() && !glob_match(rule.tool_pattern, req.tool_name)) {
        return false;
    }
    if (rule.target_pattern.empty()) return true;
    if (req.tool_name == "shell" && rule.effect != PermissionEffect::Allow &&
        !rule.target_pattern.starts_with("exact:") &&
        shell_pattern_hits(rule.target_pattern, req.target, req.shell)) {
        return true;
    }
    if (req.file.resolved) return rule_matches_file(FilePattern(rule.target_pattern), req, workspace_dir_, rule.effect);
    {
        std::string norm_target = normalize_slashes(req.target);
        if (rule.target_pattern.starts_with("exact:")) {
            std::string_view expected = std::string_view(rule.target_pattern).substr(6);
            if (norm_target != expected && req.target != expected) {
                return false;
            }
        } else if (!glob_match(rule.target_pattern, norm_target) &&
                   !glob_match(rule.target_pattern, req.target)) {
            return false;
        }
    }
    return true;
}

// Fills in what the request leaves out: where it leads, and which shell runs it.
PermissionRequest PermissionEngine::complete(const PermissionRequest& asked) const {
    PermissionRequest req = asked;
    std::string workspace;
    {
        std::lock_guard<std::mutex> lock(mu_);
        workspace = workspace_dir_;
    }
    resolve_file_request(req, workspace);
    if (req.tool_name == "shell") {
        if (req.shell.kind.empty()) req.shell.kind = default_shell_;
        if (req.shell.workspace_dir.empty()) req.shell.workspace_dir = workspace;
        // Always the rules of this moment, also if the request has been here before.
        look_up_files(req.shell, rules_for_command(req, "read"), rules_for_command(req, "glob"));
        // Then only locked rules matter, see shows_locked_file().
        if (mode() == ApprovalMode::Yolo) req.shell.closed_in = nullptr;
    }
    return req;
}

// Lets the checks of a command ask what these rules say about a file. `found` gets the first one that they close.
void PermissionEngine::look_up_files(ShellContext& shell, FileRules reading, FileRules naming, std::optional<ClosedFile>* found) const {
    shell.closed = nullptr;
    shell.closed_in = nullptr;
    if (!reading.any() && !naming.any()) return;
    if (!shell.looked_up) shell.looked_up = std::make_shared<FolderLookups>();
    const auto rules = std::make_shared<const std::pair<FileRules, FileRules>>(std::move(reading), std::move(naming));
    if (rules->first.any()) {
        shell.closed = [rules, found](const std::string& path) {
            PermissionRule rule = rules->first.first();
            if (!path.empty() && rules->first.path(path, &rule) == FileRules::Access::Open) return false;  // if nobody knows the path, it could be any file
            if (found && !*found) *found = ClosedFile{path.empty() ? ClosedFile::Why::Unknown : ClosedFile::Why::Found, rule, path};
            return true;
        };
    }
    // Git runs programs that the settings of a repository name. In the mode ask, nothing of that may start before an answer.
    const bool may_start_git = mode() != ApprovalMode::Ask;
    shell.closed_in = [rules, found, may_start_git, lookups = shell.looked_up](FolderRead read) {
        read.may_ask = read.may_ask && (may_start_git || read.ask.empty() || read.ask[0] != "git");
        const std::optional<ClosedFile> file = lookups->find(read.content ? rules->first : rules->second, read);
        if (found && !*found) *found = file;
        return file.has_value();
    };
}

FileRules PermissionEngine::rules_for_command(const PermissionRequest& req, const char* tool) const {
    return file_rules(tool, req.shell.workspace_dir, false, req.shell.workspace_dir);
}

bool PermissionEngine::only_reads(const PermissionRequest& req) const {
    const PermissionRequest full = complete(req);
    return is_readonly_shell_command(full.target, full.shell);
}

// Whatever it reads. This is what the read-only lock is about.
bool PermissionEngine::changes_nothing(const PermissionRequest& req) const {
    ShellContext ctx = req.shell;
    if (ctx.kind.empty()) ctx.kind = default_shell_;
    ctx.closed = nullptr;
    ctx.closed_in = nullptr;
    return is_readonly_shell_command(req.target, ctx);
}

// Whether a command names or shows a file that the policy of a packed program closes. Then it asks in every mode.
bool PermissionEngine::shows_locked_file(const PermissionRequest& req) const {
    ShellContext ctx = req.shell;
    look_up_files(ctx, rules_for_command(req, "read").only_locked(), rules_for_command(req, "glob").only_locked());
    return shows_closed_file(req.target, ctx);
}

// For the question about a command: the first file in it that a rule closes.
std::optional<ClosedFile> PermissionEngine::file_with_rule(const PermissionRequest& req) const {
    std::optional<ClosedFile> found;
    ShellContext ctx = req.shell;
    FileRules reading = rules_for_command(req, "read"), naming = rules_for_command(req, "glob");
    if (mode() == ApprovalMode::Yolo) {  // the others don't count then
        reading = reading.only_locked();
        naming = naming.only_locked();
    }
    look_up_files(ctx, std::move(reading), std::move(naming), &found);
    return shows_closed_file(req.target, ctx) ? found : std::nullopt;
}

// Whether a rule or an answer can allow single parts of a command.
bool PermissionEngine::allows_parts_of_commands() const {
    std::lock_guard<std::mutex> lock(mu_);
    const auto part = [](const PermissionRule& rule) {
        return rule.effect == PermissionEffect::Allow && (rule.tool_pattern.empty() || glob_match(rule.tool_pattern, "shell")) &&
               rule.target_pattern.find_first_of("*?") != std::string::npos;
    };
    return std::any_of(locked_rules_.begin(), locked_rules_.end(), part) || std::any_of(rules_.begin(), rules_.end(), part) ||
           std::any_of(approvals_.begin(), approvals_.end(), [](const ApprovalRule& rule) { return rule.tool == "shell"; });
}

std::string PermissionEngine::deletes_too_much(const PermissionRequest& req) const {
    std::string workspace;
    {
        std::lock_guard<std::mutex> lock(mu_);
        workspace = workspace_dir_;
    }
    return why_delete_is_refused(req.target, req.shell, workspace);
}

// Allow rules written as patterns. One without wildcards stands for that whole command. One with
// wildcards has to match each part of a chain, unless the part only reads.
bool PermissionEngine::shell_allowed(const std::vector<PermissionRule>& rules, const PermissionRequest& req,
                                     bool skip_defaults) const {
    std::vector<const PermissionRule*> patterns;
    for (const auto& r : rules) {
        if (r.effect != PermissionEffect::Allow || (skip_defaults && r.scope == "default")) continue;
        if (!r.tool_pattern.empty() && !glob_match(r.tool_pattern, req.tool_name)) continue;
        if (r.target_pattern.empty()) return true;
        if (r.target_pattern.starts_with("exact:") ||
            r.target_pattern.find_first_of("*?") == std::string::npos) {
            if (rule_matches(r, req)) return true;
        } else {
            patterns.push_back(&r);
        }
    }
    if (patterns.empty()) return false;
    auto covered = [&](const std::string& part) {
        for (const PermissionRule* r : patterns) {
            if (glob_match(r->target_pattern, part) || glob_match(r->target_pattern, normalize_slashes(part))) {
                return true;
            }
        }
        return false;
    };
    bool used = false;
    ShellSteps chain = shell_command_steps(req.target, req.shell);
    if (chain.understood) {
        for (const ShellStep& step : chain.steps) {
            const bool match = covered(step.source);
            if (!match && !step.readonly) return false;
            used = used || match;
        }
        return used;
    }
    // Variables, redirections to files and the like: every part has to match.
    if (!splits_plainly(req.target, req.shell)) return false;
    for (const ScannedCommand& part : scan_shell_commands(req.target, req.shell)) {
        if (!covered(part.source)) return false;
        used = true;
    }
    return used;
}

// One call, for answer_of_rules().
struct PermissionEngine::Call {
    const PermissionEngine& engine;
    const PermissionRequest& req;
    bool shell = req.tool_name == "shell";

    bool matches(const PermissionRule& rule) const { return engine.rule_matches(rule, req); }
    bool allows(const std::vector<PermissionRule>& rules, bool skip_defaults) const {
        if (shell) return engine.shell_allowed(rules, req, skip_defaults);
        return first_rule(rules, PermissionEffect::Allow, [&](const PermissionRule& rule) {
            return !(skip_defaults && rule.scope == "default") && matches(rule);
        }) != nullptr;
    }
    bool allowed(const std::vector<PermissionRule>& rules) const { return allows(rules, false); }
    bool allowed_by_user() const { return rules_cover(engine.approvals_, req) || allows(engine.rules_, true); }
    bool needs_question() const { return perm_detail::is_file_tool(req.tool_name) && (req.file.secret || !req.file.certain); }
    bool refused() const {
        if (perm_detail::is_disabled_tool_match(engine.locked_disabled_tools_, req.tool_name)) return true;
        if (!engine.read_only_) return false;
        return req.tool_name == "write" || req.tool_name == "edit" ||
               (req.tool_name == "tool:promote" && !req.target.starts_with("session:")) || (shell && !engine.changes_nothing(req));
    }
};

RuleAnswer<PermissionRule> PermissionEngine::rules_for_call(const PermissionRequest& req) const {
    const RuleAnswer<PermissionRule> answer = answer_of_rules(locked_rules_, rules_, Call{*this, req});
    if (req.tool_name != "grep") return answer;
    PermissionRequest as_read = req;
    as_read.tool_name = "read";
    return search_and_read(answer, answer_of_rules(locked_rules_, rules_, Call{*this, as_read}));
}

PermissionEffect PermissionEngine::evaluate(const PermissionRequest& req) const {
    return evaluate_with_meta(req, nullptr);
}

PermissionEffect PermissionEngine::evaluate_with_meta(const PermissionRequest& asked,
                                                      bool* locked_ask_out,
                                                      bool* explicit_ask_out) const {
    if (locked_ask_out) *locked_ask_out = false;
    if (explicit_ask_out) *explicit_ask_out = false;
    const PermissionRequest req = complete(asked);
    // Comes before every rule and mode.
    if (req.tool_name == "shell" && !deletes_too_much(req).empty()) return PermissionEffect::Deny;
    const bool shows_locked = req.tool_name == "shell" && shows_locked_file(req);
    // Looking through folders can take a moment, so it comes before the lock. What it finds stays in the request.
    if (req.shell.closed_in && allows_parts_of_commands()) (void)shell_command_steps(req.target, req.shell);
    std::lock_guard<std::mutex> lock(mu_);

    RuleAnswer<PermissionRule> answer = rules_for_call(req);
    if (shows_locked && answer.effect != PermissionEffect::Deny) answer = {PermissionEffect::Ask, nullptr, true};
    if (locked_ask_out) *locked_ask_out = answer.locked;
    if (explicit_ask_out) *explicit_ask_out = answer.effect == PermissionEffect::Ask;
    if (answer.effect) return *answer.effect;

    if (mode_ == ApprovalMode::Auto && perm_detail::runs_script(req.tool_name)) return PermissionEffect::Allow;

    // Looking around in the workspace, and in what is packed into the program, needs no question.
    if (req.tool_name == "read" || req.tool_name == "glob" || req.tool_name == "grep") {
        if (path_within(req.file.workspace, req.target) || path_within("/zip", req.target)) {
            return PermissionEffect::Allow;
        }
        for (const auto& dir : readable_dirs_) {
            if (path_within(real_path(dir).path, req.target)) return PermissionEffect::Allow;
        }
    }
    return PermissionEffect::Ask;
}

const PermissionRequest* PermissionEngine::for_promoted_tool(const PermissionRequest& full, const PermissionRequest& bare, bool hook_allows) const {
    bool always_asks = false, bare_always_asks = false, bare_rule_asks = false;
    const PermissionEffect effect = evaluate_with_meta(full, &always_asks);
    const PermissionEffect bare_effect = evaluate_with_meta(bare, &bare_always_asks, &bare_rule_asks);
    if (effect == PermissionEffect::Deny || bare_effect == PermissionEffect::Deny) return nullptr;
    // Nothing answers the question of a locked rule in advance, so that one comes first.
    if (always_asks || bare_effect != PermissionEffect::Ask) return &full;
    // A rule for the bare name counts, too, if nothing else would ask.
    const bool no_other_question = effect == PermissionEffect::Allow || hook_allows;
    return bare_always_asks || (bare_rule_asks && no_other_question) ? &bare : &full;
}

bool PermissionEngine::allows_at_once(const PermissionRequest& req) const {
    bool always_asks = false;
    const PermissionEffect effect = evaluate_with_meta(req, &always_asks);
    return effect == PermissionEffect::Allow || (effect == PermissionEffect::Ask && !always_asks && yolo());
}

// In the order of answer_of_rules().
bool PermissionEngine::can_allow(const std::string& tool, std::optional<ApprovalMode> in_mode, bool hook_may_approve) const {
    std::lock_guard<std::mutex> lock(mu_);
    const ApprovalMode mode = in_mode.value_or(mode_);
    const auto any = [&](const std::vector<PermissionRule>& rules, PermissionEffect effect, const auto& also) {
        const bool reads = tool == "grep" && effect != PermissionEffect::Allow;  // see search_and_read()
        return std::any_of(rules.begin(), rules.end(), [&](const PermissionRule& r) {
            const bool about = r.tool_pattern.empty() || glob_match(r.tool_pattern, tool) || (reads && glob_match(r.tool_pattern, "read"));
            return r.effect == effect && about && also(r);
        });
    };
    const auto every_call = [](const PermissionRule& r) { return r.target_pattern.empty() || r.target_pattern == "**"; };
    const auto some_calls = [](const PermissionRule&) { return true; };
    const auto not_by_default = [](const PermissionRule& r) { return r.scope != "default"; };

    if (perm_detail::is_disabled_tool_match(locked_disabled_tools_, tool)) return false;
    if (read_only_ && (tool == "write" || tool == "edit")) return false;
    if (any(locked_rules_, PermissionEffect::Deny, every_call) || any(rules_, PermissionEffect::Deny, every_call)) return false;
    if (!non_interactive_ || ask_cb_) return true;
    if (any(locked_rules_, PermissionEffect::Ask, every_call)) return false;
    if (mode == ApprovalMode::Yolo) return true;
    if (any(locked_rules_, PermissionEffect::Allow, some_calls) || any(rules_, PermissionEffect::Allow, not_by_default)) return true;
    if (std::any_of(approvals_.begin(), approvals_.end(), [&](const ApprovalRule& r) { return r.tool == tool; })) return true;
    if (any(rules_, PermissionEffect::Ask, every_call)) return false;
    if (hook_may_approve) return true;
    if (any(rules_, PermissionEffect::Allow, some_calls)) return true;
    return tool == "read" || tool == "glob" || tool == "grep" ||
           (mode == ApprovalMode::Auto && (tool == "shell" || perm_detail::runs_script(tool)));
}

TerminalQuestion::TerminalQuestion(std::function<bool()> withdrawn, int input) : withdrawn_(std::move(withdrawn)) {
    static std::mutex one_at_a_time;
    turn_ = lock_unless(one_at_a_time, withdrawn_);
    if (turn_ && withdrawn_ && withdrawn_()) turn_.unlock();
    if (input < 0) input = own_input_ = open("/dev/tty", O_RDONLY | O_CLOEXEC);
    input_ = input < 0 ? STDIN_FILENO : input;
}

TerminalQuestion::~TerminalQuestion() {
    if (own_input_ >= 0) close(own_input_);
}

std::optional<std::string> TerminalQuestion::read_line() {
    std::fflush(stderr);
    if (!turn_.owns_lock()) return std::nullopt;
    // What was typed before the question must not answer it.
    if (!std::exchange(cleared_, true) && isatty(input_)) (void)tcflush(input_, TCIFLUSH);
    for (;;) {
        if (withdrawn_ && withdrawn_()) {
            std::fputs("\n  Nobody waits for your answer any more.\n", stderr);
            return std::nullopt;
        }
        if (const size_t end = typed_.find('\n'); end != std::string::npos) {
            const std::string line = typed_.substr(0, end);
            typed_.erase(0, end + 1);
            return line;
        }
        if (withdrawn_) {
            struct pollfd pfd {input_, POLLIN, 0};
            if (poll(&pfd, 1, 100) <= 0) continue;
        }
        char buf[1024];
        const ssize_t n = read(input_, buf, sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            if (typed_.empty()) return std::nullopt;
            return std::exchange(typed_, "");  // the last line may have no end
        }
        typed_.append(buf, static_cast<size_t>(n));
    }
}

ApprovalResult PermissionEngine::default_cli_prompt(const PermissionRequest& req) {
    TerminalQuestion terminal(req.withdrawn);
    if (!terminal.is_open()) return ApprovalResult{UserApproval::Deny, "cancelled"};
    std::fprintf(stderr, "\n[Permission Required] %s\n",
                 sanitize_terminal_preview(req.tool_name).c_str());
    if (!req.summary.empty()) {
        std::fprintf(stderr, "  Action: %s\n", sanitize_terminal_preview(req.summary).c_str());
    }
    if (!req.target.empty()) {
        std::fprintf(stderr, "  Target: %s\n", sanitize_terminal_preview(req.target).c_str());
    }
    if (!req.details.empty() && req.details != req.target) {
        const std::string safe = sanitize_terminal_preview(req.details);
        const std::string_view shown = utf8_prefix(safe, 4000);
        std::fprintf(stderr, "  Preview:\n%.*s\n", static_cast<int>(shown.size()), shown.data());
        if (shown.size() < safe.size()) {
            const auto from = safe.begin() + static_cast<std::ptrdiff_t>(shown.size());
            const long long hidden = std::count(from, safe.end(), '\n') + 1;
            std::fprintf(stderr, "  ... %lld more line%s\n", hidden, hidden == 1 ? "" : "s");
        }
    }
    if (req.remember.empty()) {
        if (!req.cannot_remember.empty()) {
            std::fprintf(stderr, "  Only this once: %s.\n", req.cannot_remember.c_str());
        }
        std::fprintf(stderr, "  Allow? [y]es / [n]o: ");
    } else {
        std::fprintf(stderr, "  Session and always cover: %s\n",
                     sanitize_terminal_preview(describe_rules(req.remember)).c_str());
        std::fprintf(stderr, "  Allow? [y]es once / for this [s]ession / [a]lways in this project / [n]o: ");
    }

    return read_cli_answer(terminal);
}

ApprovalResult PermissionEngine::read_cli_answer(TerminalQuestion& terminal) {
    const auto line = terminal.read_line();
    if (!line) return ApprovalResult{UserApproval::Deny, "EOF on approval prompt"};
    const std::string typed = trim(*line);
    const std::string ans = to_lower(typed);
    if (ans == "y" || ans == "yes") return ApprovalResult{UserApproval::AllowOnce, ""};
    if (ans == "s" || ans == "session") return ApprovalResult{UserApproval::AllowSession, ""};
    if (ans == "a" || ans == "always") return ApprovalResult{UserApproval::AllowAlways, ""};
    // A no can have a comment for the model: "n use make", "No, use make"
    const size_t no = ans.starts_with("no") ? 2 : 1;
    if (ans.starts_with('n') && ans.size() > no && std::strchr(" \t,.:;!", ans[no])) {
        return ApprovalResult{UserApproval::Deny, trim(std::string_view(typed).substr(no + 1))};
    }
    return ApprovalResult{UserApproval::Deny, ""};
}

bool PermissionEngine::hook_can_approve(const PermissionRequest& req, bool a_rule_asks) const {
    if (a_rule_asks || req.tool_name != "shell") return !a_rule_asks;
    const PermissionRequest full = complete(req);
    return !may_name_secret(full.target, full.shell) && !shows_closed_file(full.target, full.shell);
}

PermissionDecision PermissionEngine::check(const PermissionRequest& asked, const HookVerdict* hook) {
    const TurnScope::WhyOver* const turn = TurnScope::current();
    PermissionDecision decision = decide(asked, hook, turn);
    // A hook of another call can have ended the turn while the user was asked about this one.
    if (std::string why = decision.allowed && turn ? (*turn)() : ""; !why.empty()) decision = {false, "deny", std::move(why)};
    return decision;
}

PermissionDecision PermissionEngine::decide(const PermissionRequest& asked, const HookVerdict* hook, const TurnScope::WhyOver* turn) {
    PermissionRequest req = complete(asked);
    const std::string* const hook_question = hook && !hook->allows ? &hook->question : nullptr;
    bool is_locked_ask = false, a_rule_asks = false;
    PermissionEffect eff = evaluate_with_meta(req, &is_locked_ask, &a_rule_asks);
    if (eff == PermissionEffect::Deny) {
        if (std::string why = req.tool_name == "shell" ? deletes_too_much(req) : ""; !why.empty()) {
            return PermissionDecision{false, "deny", "Refused in every mode: " + why};
        }
        if (read_only()) {
            if (req.tool_name == "write" || req.tool_name == "edit") {
                return PermissionDecision{false, "deny",
                                          "Blocked by read-only Apparatus policy"};
            }
            if (req.tool_name == "tool:promote" && !req.target.starts_with("session:")) {
                return PermissionDecision{false, "deny",
                                          "Blocked disk micro-tool promotion in read-only Apparatus"};
            }
            if (req.tool_name == "shell" && !changes_nothing(req)) {
                return PermissionDecision{false, "deny",
                                          "Blocked non-readonly shell command in read-only Apparatus"};
            }
        }
        return PermissionDecision{false, "deny", "Blocked by deny permission rule"};
    }
    if (eff == PermissionEffect::Allow && !hook_question) {
        return PermissionDecision{true, "allow", ""};
    }
    ApprovalMode cur_mode = mode();
    if (!is_locked_ask) {
        if (cur_mode == ApprovalMode::Yolo) {
            return PermissionDecision{true, "yolo", ""};
        }
        if (cur_mode == ApprovalMode::Auto && req.tool_name == "shell" && !hook_question && only_reads(req)) {
            return PermissionDecision{true, "allow_auto_ro", ""};
        }
    }
    if (hook && hook->allows && hook_can_approve(req, a_rule_asks)) return PermissionDecision{true, "allow_hook", ""};

    std::optional<ClosedFile> file = req.tool_name == "shell" ? file_with_rule(req) : std::nullopt;
    if (non_interactive_ && !ask_cb_) {
        // The model reads this, so it doesn't get names that a rule for `glob` hides.
        const bool tell = file && file->content && rules_for_command(req, "glob").path(file->path) == FileRules::Access::Open;
        const std::string why = file            ? closed_file_in_words(*file, req.shell.workspace_dir, tell)
                                : is_locked_ask ? "locked ask rule"
                                : hook_question ? "a hook asks for confirmation"
                                                : "pass --yolo or add an allow rule";
        return PermissionDecision{false, "deny", std::string(kNobodyToAsk) + " (" + why + ")"};
    }

    const ScriptClock::Question question;
    if (!req.withdrawn) {
        req.withdrawn = question.withdrawn();
        req.from_script = req.withdrawn != nullptr;
    }
    if (!req.withdrawn && QuestionScope::current()) req.withdrawn = *QuestionScope::current();
    if (req.withdrawn && turn) req.withdrawn = [turn, before = std::move(req.withdrawn)] { return before() || !(*turn)().empty(); };

    // Serialize interactive prompts across concurrent tool workers (e.g. Promise.all in code_exec)
    // and re-evaluate rules after acquiring the lock so AllowSession/AllowAlways/Yolo answers apply immediately.
    const int64_t before = unix_now_ms();
    const auto ask_lk = lock_unless(ask_mu_, req.withdrawn);
    if (!ask_lk.owns_lock()) return PermissionDecision{false, "deny", "Nobody waits for the answer any more"};
    if (req.shell.looked_up && unix_now_ms() - before > 1000) {
        // Somebody has answered another question first. The files can be different by now.
        req.shell.looked_up = nullptr;
        req = complete(req);
        file = file_with_rule(req);
    }
    {
        bool re_locked_ask = false;
        PermissionEffect re_eff = evaluate_with_meta(req, &re_locked_ask);
        if (re_eff == PermissionEffect::Deny) {
            return PermissionDecision{false, "deny", "Blocked by deny permission rule"};
        }
        if (re_eff == PermissionEffect::Allow && !hook_question) {
            return PermissionDecision{true, "allow", ""};
        }
        ApprovalMode re_mode = mode();
        if (!re_locked_ask) {
            if (re_mode == ApprovalMode::Yolo) {
                return PermissionDecision{true, "yolo", ""};
            }
            if (re_mode == ApprovalMode::Auto && req.tool_name == "shell" && !hook_question &&
                only_reads(req)) {
                return PermissionDecision{true, "allow_auto_ro", ""};
            }
        }
    }

    if (is_locked_ask) {
        req.cannot_remember = "the policy asks every time";
    } else if (hook_question) {
        req.cannot_remember = "a hook asks every time";
    } else {
        req.remember = rules_for_request(req);
        if (req.remember.empty()) req.cannot_remember = perm_detail::why_not_remembered(req);
    }

    if (hook_question) {
        req.summary = "A hook asks" + (hook_question->empty() ? "" : ": " + *hook_question);
    }
    if (file) req.summary = (hook_question ? req.summary + ". " : "") + "A" + closed_file_in_words(*file, req.shell.workspace_dir, true).substr(1);

    AskCallback cb = ask_cb_ ? ask_cb_ : default_cli_prompt;
    ApprovalResult ans = cb(req);
    if (req.remember.empty() &&
        (ans.choice == UserApproval::AllowSession || ans.choice == UserApproval::AllowAlways)) {
        ans.choice = UserApproval::AllowOnce;
    }

    switch (ans.choice) {
        case UserApproval::AllowOnce:
            return PermissionDecision{true, "allow_once", ""};
        case UserApproval::AllowSession:
            save_rules(req.remember, /*for_good=*/false);
            return PermissionDecision{true, "allow_session", ""};
        case UserApproval::AllowAlways:
            save_rules(req.remember, /*for_good=*/true);
            return PermissionDecision{true, "allow_always", ""};
        case UserApproval::Deny:
            return PermissionDecision{false, "deny", std::string(kDeniedByUser) + (ans.feedback.empty() ? "" : ": " + ans.feedback)};
    }
    return PermissionDecision{false, "deny", "Denied"};
}

}  // namespace proteus
