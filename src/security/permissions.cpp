#include "security/permissions.hpp"

#include <cstdio>
#include <cstring>
#include <unistd.h>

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

void PermissionEngine::load_defaults(const std::string& workspace_dir) {
    std::lock_guard<std::mutex> lock(mu_);
    rules_.clear();

    // Protect sensitive credential locations by requiring explicit confirmation/denial.
    rules_.push_back({PermissionEffect::Ask, "read", "**/.ssh/**", "default"});
    rules_.push_back({PermissionEffect::Ask, "read", "**/.aws/**", "default"});
    rules_.push_back({PermissionEffect::Ask, "read", "**/.env*", "default"});
    rules_.push_back({PermissionEffect::Deny, "shell", "rm -rf /*", "default"});
    rules_.push_back({PermissionEffect::Deny, "shell", "rm -rf ~*", "default"});

    // Safe read-only workspace inspection tools allowed by default.
    std::string ws_norm = normalize_slashes(workspace_dir);
    if (!ws_norm.empty()) {
        rules_.push_back({PermissionEffect::Allow, "read", ws_norm + "/**", "default"});
        rules_.push_back({PermissionEffect::Allow, "glob", ws_norm + "/**", "default"});
        rules_.push_back({PermissionEffect::Allow, "grep", ws_norm + "/**", "default"});
    }
    rules_.push_back({PermissionEffect::Allow, "read", "/zip/**", "default"});
    rules_.push_back({PermissionEffect::Allow, "glob", "", "default"});
    rules_.push_back({PermissionEffect::Allow, "grep", "", "default"});
    rules_.push_back({PermissionEffect::Allow, "shell_status", "", "default"});
    rules_.push_back({PermissionEffect::Allow, "shell_output", "", "default"});
    rules_.push_back({PermissionEffect::Allow, "tool_search", "", "default"});
}

Status PermissionEngine::load_from_store() {
    if (!store_ || !store_->is_open()) return Status::Ok();
    auto res = store_->load_permission_rules();
    if (!res.ok()) return Status::Err(res.error->message);

    std::lock_guard<std::mutex> lock(mu_);
    for (const auto& r : *res.value) {
        auto eff = parse_permission_effect(r.effect);
        if (!eff.ok()) continue;
        rules_.push_back(PermissionRule{*eff.value, r.tool_pattern, r.target_pattern, r.scope});
    }
    return Status::Ok();
}

void PermissionEngine::add_rule(PermissionRule rule) {
    std::lock_guard<std::mutex> lock(mu_);
    rules_.push_back(std::move(rule));
}

void PermissionEngine::add_session_allow(const std::string& tool_pattern,
                                         const std::string& target_pattern) {
    std::lock_guard<std::mutex> lock(mu_);
    session_rules_.push_back(
        PermissionRule{PermissionEffect::Allow, tool_pattern, target_pattern, "session"});
}

bool PermissionEngine::rule_matches(const PermissionRule& rule,
                                    const PermissionRequest& req) const {
    if (!rule.tool_pattern.empty() && !glob_match(rule.tool_pattern, req.tool_name)) {
        return false;
    }
    if (!rule.target_pattern.empty()) {
        std::string norm_target = normalize_slashes(req.target);
        if (!glob_match(rule.target_pattern, norm_target) &&
            !glob_match(rule.target_pattern, req.target)) {
            return false;
        }
    }
    return true;
}

PermissionEffect PermissionEngine::evaluate(const PermissionRequest& req) const {
    std::lock_guard<std::mutex> lock(mu_);

    // 1. Explicit Deny always wins.
    for (const auto& r : rules_) {
        if (r.effect == PermissionEffect::Deny && rule_matches(r, req)) {
            return PermissionEffect::Deny;
        }
    }

    // 2. Explicit Ask overrides general defaults (e.g. sensitive paths like .env / .ssh)
    //    unless a user/session/config Allow rule explicitly approved this exact tool/target.
    bool has_explicit_allow = false;
    for (const auto& r : session_rules_) {
        if (r.effect == PermissionEffect::Allow && rule_matches(r, req)) {
            has_explicit_allow = true;
            break;
        }
    }
    if (!has_explicit_allow) {
        for (const auto& r : rules_) {
            if (r.effect == PermissionEffect::Allow && r.scope != "default" &&
                rule_matches(r, req)) {
                has_explicit_allow = true;
                break;
            }
        }
    }
    if (has_explicit_allow) {
        return PermissionEffect::Allow;
    }

    for (const auto& r : rules_) {
        if (r.effect == PermissionEffect::Ask && rule_matches(r, req)) {
            return PermissionEffect::Ask;
        }
    }

    for (const auto& r : rules_) {
        if (r.effect == PermissionEffect::Allow && rule_matches(r, req)) {
            return PermissionEffect::Allow;
        }
    }

    return PermissionEffect::Ask;
}

ApprovalResult PermissionEngine::default_cli_prompt(const PermissionRequest& req) {
    std::fprintf(stderr, "\n[Permission Required] %s\n", req.tool_name.c_str());
    if (!req.summary.empty()) {
        std::fprintf(stderr, "  Action: %s\n", req.summary.c_str());
    }
    if (!req.target.empty()) {
        std::fprintf(stderr, "  Target: %s\n", req.target.c_str());
    }
    if (!req.details.empty()) {
        size_t lim = req.details.size() < 400 ? req.details.size() : 400;
        std::fprintf(stderr, "  Preview:\n%.*s%s\n", static_cast<int>(lim), req.details.data(),
                     req.details.size() > lim ? "\n  ..." : "");
    }
    std::fprintf(stderr, "  Allow? [y]es once / [s]ession / [a]lways / [n]o: ");
    std::fflush(stderr);

    FILE* in = std::fopen("/dev/tty", "r");
    bool close_in = (in != nullptr);
    if (!in) in = stdin;

    char line[256]{};
    bool ok = (std::fgets(line, sizeof(line), in) != nullptr);
    if (close_in) std::fclose(in);

    if (!ok) return ApprovalResult{UserApproval::Deny, "EOF on approval prompt"};
    std::string ans = to_lower(trim(line));
    if (ans == "y" || ans == "yes") return ApprovalResult{UserApproval::AllowOnce, ""};
    if (ans == "s" || ans == "session") return ApprovalResult{UserApproval::AllowSession, ""};
    if (ans == "a" || ans == "always") return ApprovalResult{UserApproval::AllowAlways, ""};
    if (ans.size() > 2 && ans[0] == 'n' && ans[1] == ' ') {
        return ApprovalResult{UserApproval::Deny, trim(std::string_view(ans).substr(2))};
    }
    return ApprovalResult{UserApproval::Deny, "Denied by user"};
}

PermissionDecision PermissionEngine::check(const PermissionRequest& req) {
    PermissionEffect eff = evaluate(req);
    if (eff == PermissionEffect::Deny) {
        return PermissionDecision{false, "deny", "Blocked by deny permission rule"};
    }
    if (eff == PermissionEffect::Allow) {
        return PermissionDecision{true, "allow", ""};
    }
    if (yolo_) {
        return PermissionDecision{true, "yolo", ""};
    }

    if (non_interactive_ && !ask_cb_) {
        return PermissionDecision{false, "deny",
                                  "Tool requires interactive approval (pass --yolo or add an allow rule)"};
    }

    AskCallback cb = ask_cb_ ? ask_cb_ : default_cli_prompt;
    ApprovalResult ans = cb(req);

    // Derive a sensible target pattern for session/always approvals.
    std::string target_pat;
    if (req.tool_name == "shell") {
        std::string cmd = trim(req.target);
        size_t sp = cmd.find(' ');
        target_pat = (sp == std::string::npos) ? cmd : cmd.substr(0, sp) + "*";
    }

    switch (ans.choice) {
        case UserApproval::AllowOnce:
            return PermissionDecision{true, "allow_once", ""};
        case UserApproval::AllowSession:
            add_session_allow(req.tool_name, target_pat);
            return PermissionDecision{true, "allow_session", ""};
        case UserApproval::AllowAlways:
            add_rule(PermissionRule{PermissionEffect::Allow, req.tool_name, target_pat, "global"});
            if (store_ && store_->is_open()) {
                (void)store_->add_permission_rule("global", "allow", req.tool_name, target_pat);
            }
            return PermissionDecision{true, "allow_always", ""};
        case UserApproval::Deny:
            return PermissionDecision{false, "deny",
                                      ans.feedback.empty() ? "Denied by user" : ans.feedback};
    }
    return PermissionDecision{false, "deny", "Denied"};
}

}  // namespace proteus
