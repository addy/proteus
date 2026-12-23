#pragma once

#include "core/result.hpp"
#include "core/typos.hpp"
#include "security/approval_rules.hpp"
#include "security/shell_command.hpp"
#include "store/store.hpp"

#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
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
const Choices& approval_mode_choices();

struct PermissionRule {
    PermissionEffect effect = PermissionEffect::Ask;
    std::string tool_pattern;    // glob matched against tool name (e.g. "shell", "mcp:pleroma:*")
    std::string target_pattern;  // optional glob matched against path/command/url (empty => matches all)
    std::string scope;           // "default", "config", "session", "global"
};

// The scope of the rules that serve-mcp adds for files that may hold secrets.
inline constexpr std::string_view kServeMcpScope = "serve_mcp_default";

// For read, write, edit, glob and grep: what the path in the request turned out to be.
struct FileTarget {
    bool resolved = false;    // the fields below are filled in, and `target` is the real path
    bool secret = false;      // on the list of secret files
    bool certain = true;      // false if a link on the way can't be followed
    std::string requested{};  // the path as it was asked for
    std::string workspace{};  // real path of the workspace the request belongs to
    std::string workspace_as_given{};
};

struct PermissionRequest {
    std::string tool_name;
    std::string target;   // path, shell command, url, or mcp target
    std::string summary;  // short human description for approval prompt
    std::string details;  // optional preview (diff, command, sampling prompt)
    ShellContext shell{};  // for shell commands: which shell runs it, and where
    FileTarget file{};

    // Filled in before the user is asked: the rules that "always" and "for this session" would save.
    std::vector<ApprovalRule> remember{};
    std::string cannot_remember{};  // why there are none

    // For questions that can end before the answer: true once nobody waits for it any more.
    std::function<bool()> withdrawn{};
    bool from_script = false;  // a script waits for the answer

    // To read a resource of an MCP server, with its address as the target. The name of the tool doesn't tell, because servers
    // name their tools themselves.
    bool reads_mcp_resource = false;
};

// Replaces the target of a file tool's request with the file it really leads to. Requests for other
// tools stay as they are.
void resolve_file_request(PermissionRequest& req, const std::string& workspace_dir);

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

// A saved rule, as listed by /permissions.
struct SavedRule {
    enum class State { Project, Session, Old };
    std::string id;  // what `/permissions remove` takes
    State state = State::Project;
    std::string tool;
    std::string text;
};

// How `reason` starts if the user said no (a comment follows after ": "), and if nobody was there to ask. Sessions are
// recorded with it, and the replay looks for it.
inline constexpr std::string_view kDeniedByUser = "Denied by user";
inline constexpr std::string_view kNobodyToAsk = "Tool requires interactive approval";

struct PermissionDecision {
    bool allowed = false;
    std::string decision_label;  // "allow", "allow_once", "allow_session", "allow_always", "allow_hook", "yolo", "deny"
    std::string reason;
};

// What hooks say about a call before the permission check.
struct HookVerdict {
    bool allows = false;     // a hook of the user approves it. If not, a hook wants the user to be asked
    std::string question{};  // why
};

// Glob matching supporting *, **, and ? (path-separator aware for single *).
bool glob_match(std::string_view pattern, std::string_view text);

// Escapes terminal control chars (C0/C1/DEL, keeping \n/\t) and dangerous Unicode bidi/zero-width
// overrides so untrusted approval previews cannot spoof UI text or inject ANSI sequences.
std::string sanitize_terminal_preview(std::string_view text);

// A question on the terminal, where there is no TUI. Only one at a time is open, the others wait in line.
class TerminalQuestion {
public:
    // `withdrawn` as in PermissionRequest. Reads from the terminal, or from stdin if there is none.
    explicit TerminalQuestion(std::function<bool()> withdrawn, int input = -1);
    ~TerminalQuestion();
    TerminalQuestion(const TerminalQuestion&) = delete;
    TerminalQuestion& operator=(const TerminalQuestion&) = delete;

    // False if nobody waited for the answer any more before it was this question's turn.
    bool is_open() const { return turn_.owns_lock(); }
    // What the user has typed, without the end of the line. Nothing once nobody waits for it, or at the end of the input.
    std::optional<std::string> read_line();

private:
    std::function<bool()> withdrawn_;
    std::unique_lock<std::mutex> turn_;
    int own_input_ = -1;
    int input_ = -1;
    bool cleared_ = false;
    std::string typed_;
};

// Best-effort OS sandbox utilities (pledge + unveil on Linux/OpenBSD; rules-only elsewhere).
bool os_sandbox_supported();
const char* os_sandbox_label(bool enabled);
Status apply_child_os_sandbox(const std::string& workspace_dir, bool read_only);

// While this exists, this thread carries out calls of a turn that a hook can end. Then `why_over` says so, and before that it
// is "". No other call may start from then on, and the question about one closes. The innermost one counts, because a
// subagent has turns of its own.
class TurnScope {
public:
    using WhyOver = std::function<std::string()>;

    explicit TurnScope(const WhyOver* why_over) : before_(std::exchange(current_, why_over)) {}
    ~TurnScope() { current_ = before_; }
    TurnScope(const TurnScope&) = delete;
    TurnScope& operator=(const TurnScope&) = delete;

    static const WhyOver* current() { return current_; }  // null if there is none

private:
    static inline thread_local const WhyOver* current_ = nullptr;
    const WhyOver* before_;
};

// While this exists, the questions of this thread are about something that `is_over` ends, and close then. One within
// another changes nothing. The question of a script closes when the script is over: see ScriptClock::Question.
class QuestionScope {
public:
    using IsOver = std::function<bool()>;

    explicit QuestionScope(const IsOver* is_over) : before_(current_) {
        if (!current_) current_ = is_over;
    }
    ~QuestionScope() { current_ = before_; }
    QuestionScope(const QuestionScope&) = delete;
    QuestionScope& operator=(const QuestionScope&) = delete;

    static const IsOver* current() { return current_; }  // for the other threads of a call

private:
    static inline thread_local const IsOver* current_ = nullptr;
    const IsOver* before_;
};

class FileRules;
struct ClosedFile;
template <class Rule>
struct RuleAnswer;

class PermissionEngine {
public:
    using AskCallback = std::function<ApprovalResult(const PermissionRequest&)>;

    explicit PermissionEngine(Store* store = nullptr);

    void set_mode(ApprovalMode mode);
    Status try_set_mode(ApprovalMode mode);
    ApprovalMode mode() const {
        std::lock_guard<std::mutex> lock(mu_);
        return mode_;
    }

    void set_yolo(bool yolo);
    Status try_set_yolo(bool yolo);
    bool yolo() const {
        std::lock_guard<std::mutex> lock(mu_);
        return mode_ == ApprovalMode::Yolo;
    }

    // D04 Apparatus policy locking & read-only enforcement.
    void set_policy_locked(bool locked, bool lock_yolo, bool lock_mode);
    void set_read_only(bool read_only);
    void set_disabled_tools(std::vector<std::string> tools);
    void add_locked_rule(PermissionRule rule);
    Status load_policy_from_json(std::string_view json_str,
                                 std::vector<std::string>* disabled_tools_out = nullptr);

    bool policy_locked() const {
        std::lock_guard<std::mutex> lock(mu_);
        return policy_locked_;
    }
    bool yolo_locked() const {
        std::lock_guard<std::mutex> lock(mu_);
        return lock_yolo_;
    }
    bool mode_locked() const {
        std::lock_guard<std::mutex> lock(mu_);
        return lock_mode_;
    }
    bool read_only() const {
        std::lock_guard<std::mutex> lock(mu_);
        return read_only_;
    }
    std::vector<std::string> disabled_tools() const {
        std::lock_guard<std::mutex> lock(mu_);
        return locked_disabled_tools_;
    }

    // The shell for requests that don't name one (ResolvedShell::kind; "" is the system's default).
    void set_default_shell(std::string kind) { default_shell_ = std::move(kind); }

    void set_sandbox_enabled(bool enabled) { sandbox_enabled_ = enabled; }
    bool sandbox_enabled() const { return sandbox_enabled_; }

    void set_non_interactive(bool non_interactive) { non_interactive_ = non_interactive; }
    void set_ask_callback(AskCallback cb) { ask_cb_ = std::move(cb); }

    // Loads sensible baseline defaults (allow read/glob/grep, ask on writes/shell/mcp, protect secrets).
    void load_defaults(const std::string& workspace_dir);

    // Loads the rules saved for this project. Call load_defaults() first.
    Status load_from_store();

    // Rules for this project and this session, and those that no longer apply because an older
    // version saved them.
    std::vector<SavedRule> saved_rules() const;
    // `which` is an id from saved_rules(), "old" or "all" (everything except the old ones).
    // Returns how many were removed.
    Result<int> remove_saved_rules(const std::string& which);
    // Runs `/permissions <arg>` and returns what to print.
    Result<std::string> permissions_command(std::string_view arg);
    // A message about rules that no longer apply, the first time there are any; "" otherwise.
    std::string old_rules_notice();

    void add_rule(PermissionRule rule);

    // A folder outside the workspace that may be read without asking, such as the one where Proteus
    // saves long command output.
    void add_readable_dir(const std::string& dir);

    // Whether a shell request is a command that only reads (see shell_command.hpp), and shows nothing that a rule closes.
    bool only_reads(const PermissionRequest& req) const;

    // Whether a hook of the user can answer the question about this call. Commands that may open a file with keys, or that
    // may name one which a rule closes to `read`, always need the user, as such calls of the file tools do.
    bool hook_can_approve(const PermissionRequest& req, bool a_rule_asks) const;

    // Whether any call of this tool can go ahead. If nobody can be asked, a rule or the mode has to allow it, or a hook of the
    // user: see hook_can_approve().
    bool can_allow(const std::string& tool, std::optional<ApprovalMode> in_mode = std::nullopt, bool hook_may_approve = false) const;

    // Pure rule evaluation (without prompting user): Deny > Allow > Ask.
    PermissionEffect evaluate(const PermissionRequest& req) const;
    PermissionEffect evaluate_with_meta(const PermissionRequest& req,
                                        bool* locked_ask_out,
                                        bool* explicit_ask_out = nullptr) const;

    // Rules can name a promoted tool in two ways: "promoted:name" and "name". Returns the one of these two requests that
    // check() has to decide, or null if a rule denies one of them.
    const PermissionRequest* for_promoted_tool(const PermissionRequest& full, const PermissionRequest& bare, bool hook_allows) const;

    // Whether check() would allow it without asking anybody.
    bool allows_at_once(const PermissionRequest& req) const;

    // What the rules say about the files in a folder that a search finds or a list shows (security/file_rules.hpp). `tool`
    // is grep if the content of the files shows, and glob if only their names do. After the user has `agreed` to a call for
    // this folder, rules that wanted this question don't ask again. A subagent can have another `workspace`, a copy of this
    // one. The rules count there as well, so say which one it is.
    FileRules file_rules(const std::string& tool, const std::string& folder, bool agreed = false, const std::string& workspace = "") const;
    // Whether `read` could show this file without a question, as far as rules for files go. For whatever shows a file that
    // no call has named.
    bool may_show(const std::string& path, const std::string& workspace = "") const;

    // Full check including yolo, interactive prompt (if Ask), and persistent/session rule recording.
    // If a hook wants a confirmation, the user is asked even if a rule allows the call, and that one answer
    // settles both. If a hook approves the call, there is no question, unless a rule asks or the call is about
    // a secret file. Deny rules always come first.
    // See also TurnScope and QuestionScope.
    PermissionDecision check(const PermissionRequest& req, const HookVerdict* hook = nullptr);

    // What an answer "for this session" to this request does.
    void approve_for_session(const PermissionRequest& req);

    // Default interactive terminal prompt handler.
    static ApprovalResult default_cli_prompt(const PermissionRequest& req);
    // Reads the line that the user types there.
    static ApprovalResult read_cli_answer(TerminalQuestion& terminal);

private:
    struct Call;
    PermissionDecision decide(const PermissionRequest& asked, const HookVerdict* hook, const TurnScope::WhyOver* turn);
    bool rule_matches(const PermissionRule& rule, const PermissionRequest& req) const;
    RuleAnswer<PermissionRule> rules_for_call(const PermissionRequest& req) const;
    bool shell_allowed(const std::vector<PermissionRule>& rules, const PermissionRequest& req,
                       bool skip_defaults) const;
    PermissionRequest complete(const PermissionRequest& asked) const;
    std::string deletes_too_much(const PermissionRequest& req) const;
    FileRules rules_for_command(const PermissionRequest& req, const char* tool) const;
    void look_up_files(ShellContext& shell, FileRules reading, FileRules naming, std::optional<ClosedFile>* found = nullptr) const;
    bool changes_nothing(const PermissionRequest& req) const;
    bool shows_locked_file(const PermissionRequest& req) const;
    std::optional<ClosedFile> file_with_rule(const PermissionRequest& req) const;
    bool allows_parts_of_commands() const;
    void save_rules(const std::vector<ApprovalRule>& rules, bool for_good);

    Store* store_ = nullptr;
    std::string default_shell_;
    std::string workspace_dir_;
    std::vector<std::string> readable_dirs_;
    ApprovalMode mode_ = ApprovalMode::Auto;
    ApprovalMode locked_mode_ = ApprovalMode::Auto;
    bool policy_locked_ = false;
    bool lock_yolo_ = false;
    bool lock_mode_ = false;
    bool read_only_ = false;
    bool sandbox_enabled_ = false;
    bool non_interactive_ = false;
    AskCallback ask_cb_;
    std::vector<PermissionRule> locked_rules_;
    std::vector<std::string> locked_disabled_tools_;
    std::vector<PermissionRule> rules_;
    std::vector<ApprovalRule> approvals_;  // answered "always" or "for this session"
    std::vector<StoredPermissionRule> old_rules_;
    std::string project_;
    mutable std::mutex mu_;
    mutable std::mutex ask_mu_;
};

}  // namespace proteus
