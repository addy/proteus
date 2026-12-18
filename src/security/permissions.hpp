#pragma once

#include "core/result.hpp"
#include "store/store.hpp"

#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace proteus {

enum class PermissionEffect {
    Allow,
    Ask,
    Deny,
};

enum class ApprovalMode {
    Ask,   // prompt for every non-explicitly-allowed action
    Auto,  // auto-allow safe read-only shell pipelines + workspace reads; ask on writes/mutations
    Yolo,  // auto-approve all Ask rules (explicit Deny rules & Deny hooks still block)
};

const char* permission_effect_name(PermissionEffect effect);
Result<PermissionEffect> parse_permission_effect(std::string_view sv);
const char* approval_mode_name(ApprovalMode mode);
Result<ApprovalMode> parse_approval_mode(std::string_view sv);

struct PermissionRule {
    PermissionEffect effect = PermissionEffect::Ask;
    std::string tool_pattern;    // glob matched against tool name (e.g. "shell", "mcp:pleroma:*")
    std::string target_pattern;  // optional glob matched against path/command/url (empty => matches all)
    std::string scope;           // "default", "config", "session", "global"
};

struct PermissionRequest {
    std::string tool_name;
    std::string target;   // path, shell command, url, or mcp target
    std::string summary;  // short human description for approval prompt
    std::string details;  // optional preview (diff, command, sampling prompt)
};

enum class UserApproval {
    AllowOnce,
    AllowSession,
    AllowAlways,
    Deny,
};

struct ApprovalResult {
    UserApproval choice = UserApproval::Deny;
    std::string feedback;  // optional user message on deny
};

struct PermissionDecision {
    bool allowed = false;
    std::string decision_label;  // "allow", "allow_once", "allow_session", "allow_always", "yolo", "deny"
    std::string reason;
};

// Glob matching supporting *, **, and ? (path-separator aware for single *).
bool glob_match(std::string_view pattern, std::string_view text);

// Quote-aware static analyzer: returns true ONLY for demonstrably read-only shell pipelines.
bool is_readonly_shell_command(std::string_view cmd);

// Escapes terminal control chars (C0/C1/DEL, keeping \n/\t) and dangerous Unicode bidi/zero-width
// overrides so untrusted approval previews cannot spoof UI text or inject ANSI sequences.
std::string sanitize_terminal_preview(std::string_view text);

// Best-effort OS sandbox utilities (pledge + unveil on Linux/OpenBSD; rules-only elsewhere).
bool os_sandbox_supported();
const char* os_sandbox_label(bool enabled);
Status apply_child_os_sandbox(const std::string& workspace_dir, bool read_only);

class PermissionEngine {
public:
    using AskCallback = std::function<ApprovalResult(const PermissionRequest&)>;

    explicit PermissionEngine(Store* store = nullptr);

    void set_mode(ApprovalMode mode) {
        std::lock_guard<std::mutex> lock(mu_);
        mode_ = mode;
    }
    ApprovalMode mode() const {
        std::lock_guard<std::mutex> lock(mu_);
        return mode_;
    }

    void set_yolo(bool yolo) {
        std::lock_guard<std::mutex> lock(mu_);
        if (yolo) mode_ = ApprovalMode::Yolo;
        else if (mode_ == ApprovalMode::Yolo) mode_ = ApprovalMode::Auto;
    }
    bool yolo() const {
        std::lock_guard<std::mutex> lock(mu_);
        return mode_ == ApprovalMode::Yolo;
    }

    void set_sandbox_enabled(bool enabled) { sandbox_enabled_ = enabled; }
    bool sandbox_enabled() const { return sandbox_enabled_; }

    void set_non_interactive(bool non_interactive) { non_interactive_ = non_interactive; }
    void set_ask_callback(AskCallback cb) { ask_cb_ = std::move(cb); }

    // Loads sensible baseline defaults (allow read/glob/grep, ask on writes/shell/mcp, protect secrets).
    void load_defaults(const std::string& workspace_dir);

    // Loads persistent rules stored in SQLite.
    Status load_from_store();

    void add_rule(PermissionRule rule);
    void add_session_allow(const std::string& tool_pattern, const std::string& target_pattern);

    // Pure rule evaluation (without prompting user): Deny > Allow > Ask.
    PermissionEffect evaluate(const PermissionRequest& req) const;

    // Full check including yolo, interactive prompt (if Ask), and persistent/session rule recording.
    PermissionDecision check(const PermissionRequest& req);

    // Default interactive terminal prompt handler.
    static ApprovalResult default_cli_prompt(const PermissionRequest& req);

private:
    bool rule_matches(const PermissionRule& rule, const PermissionRequest& req) const;

    Store* store_ = nullptr;
    ApprovalMode mode_ = ApprovalMode::Auto;
    bool sandbox_enabled_ = false;
    bool non_interactive_ = false;
    AskCallback ask_cb_;
    std::vector<PermissionRule> rules_;
    std::vector<PermissionRule> session_rules_;
    mutable std::mutex mu_;
};

}  // namespace proteus
