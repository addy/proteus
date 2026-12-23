#pragma once

#include "core/bg_tracker.hpp"
#include "core/replay.hpp"
#include "core/result.hpp"
#include "hooks/hooks.hpp"
#include "js/code_mode.hpp"
#include "js/promoted_tools.hpp"
#include "llm/provider.hpp"
#include "mcp/mcp_client.hpp"
#include "net/http_client.hpp"
#include "overlay/overlay.hpp"
#include "security/file_rules.hpp"
#include "security/permissions.hpp"
#include "store/store.hpp"
#include "tools/feedback.hpp"
#include "tools/tools.hpp"

#include <atomic>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <vector>

namespace proteus {

struct AgentConfig {
    ProviderKind provider = ProviderKind::OpenAIChat;
    ProviderAuthKind auth_kind = ProviderAuthKind::ApiKey;
    std::string provider_name;  // Display/config name (e.g. "bedrock-mantle", "copilot")
    std::string api_mode;       // the API that the user asked for, see choose_api()
    std::string base_url;
    std::string api_key;
    KeySource key_source;       // where that comes from, for the user
    std::string model;
    std::string system_prompt;
    std::string workspace_dir;
    bool workspace_is_temporary = false;  // it is deleted when the agent is done
    std::string aws_profile;
    std::string aws_region;
    std::string aws_service;
    std::string enterprise_domain;
    std::map<std::string, std::string> extra_headers;
    std::string reasoning_effort;  // "" (the model's default), "off", "low", "medium", "high", "xhigh", "max"
    RetryLimits retry;             // how long to wait for a busy provider
    int max_tokens = 0;            // output limit; 0: what suits the model
    bool max_tokens_explicit = false;  // from the command line, so it stays when the provider changes
    int max_turns = 0;  // <= 0 means unlimited (interactive default)
    int subagent_depth = 0;
    int max_subagent_depth = 2;
    std::string subagent_id, subagent_role;  // if this is one, for hooks
    int64_t context_window = 0;  // 0: what suits the model
    bool context_window_explicit = false;  // from the command line, as above
    int auto_compact_percent = 85;
    int64_t default_shell_timeout_ms = 120000;
    std::string shell;  // "", "auto", "gash", "bash", "powershell", "pwsh", "nu", "cmd", or path
    std::vector<std::string> allowed_tools;   // empty => all tools enabled
    std::vector<std::string> disabled_tools;  // explicitly blocked tools (e.g. "subagent")
    bool enable_tools = true;
    bool enable_feedback = true;
    bool enable_meter = true;
    bool finish_gate = false;
    std::string verify_script_path;   // explicit --verify-script override
    int max_verify_retries = 2;       // capped 0..5
    bool verify_fail_closed = false;  // treat script runtime/timeout errors as failure
    bool enable_instructions = true;
    bool insecure_skip_verify = false;
    bool dry_run = false;

    std::string provider_label() const {
        return provider_name.empty() ? std::string(provider_kind_name(provider)) : provider_name;
    }
};

// The name of a provider as config.json has it: an entry with this name, or else one that differs only in
// case, or else the built-in provider that it is another name for, like "claude" for "anthropic".
// The error for any other name lists those that work.
Result<std::string> find_provider(const AppConfig& cfg, const std::string& name);

// The settings of a provider, with `flags` from the command line in place of those in config.json.
ProviderConfig provider_settings(const AppConfig& cfg, const std::string& name, const ProviderConfig& flags = {});

// Points an agent at a provider: address, API, model, key and limits. `name` comes from find_provider(). `store` may
// have a login for Copilot.
void use_provider(AgentConfig& agent, const std::string& name, const ProviderConfig& settings, Store* store = nullptr);

// A request with everything that the configuration decides, but without prompt, messages and tools.
CompletionRequest request_with_settings(const AgentConfig& cfg);

// Who wants a tool call. Scripts and promoted tools call for the one who started them.
enum class Caller {
    Model,
    User,          // a command typed after "!", so there is no question about it
    VerifyScript,  // the project's own check, so a list of tools that a subagent got isn't for it
};

struct AgentCallbacks {
    std::function<void(std::string_view)> on_text_delta;
    std::function<void(std::string_view)> on_reasoning_delta;
    std::function<void(const ToolCall&)> on_tool_start;
    std::function<void(const ToolCall&, const ToolExecutionResult&)> on_tool_end;
    // The last lines of a running shell command. Calls that run in parallel report from threads of their own.
    std::function<void(const ToolCall&, const std::string&)> on_tool_output;
    std::function<void(const std::vector<struct PlanStep>&)> on_steps_updated;
    std::function<void(const StreamEvent&)> on_raw_event;
    std::function<void(const std::string&)> on_notice;  // a problem that the user should know about
    std::function<void(const std::string&)> on_info;    // what Proteus does by itself, like compacting
    std::function<bool()> should_cancel;
    // What the user has written since the last request, if anything. It goes to the model with the next one.
    std::function<std::optional<Prompt>()> next_prompt;
};

enum class StepStatus {
    Pending,
    InProgress,
    Done,
    Skipped,
    Failed,
};

struct PlanStep {
    std::string title;
    StepStatus status = StepStatus::Pending;
};

const char* step_status_name(StepStatus st);
Result<StepStatus> parse_step_status(std::string_view sv);

struct TurnSummary {
    std::string final_text;
    std::string incomplete_reason;  // tells the user why final_text isn't the whole answer; empty if it is
    std::string incomplete_kind;    // the same for scripts, see TurnProblem
    bool declined = false;          // final_text says that the model won't do what was asked
    int turns_executed = 0;
    int tool_calls_executed = 0;
    int64_t total_input_tokens = 0;
    int64_t total_output_tokens = 0;
    int64_t total_cache_read_tokens = 0;
    int64_t last_context_tokens = 0;
    std::optional<bool> verified;  // whether a verification script let the answer pass, if there was one
};

// What went wrong in a turn. `kind` is "connection_lost", "output_limit", "turn_limit" or "stopped_by_hook" if the
// answer is incomplete, "refused" if the provider or the model refused, and empty for other errors.
// Both are empty after a complete answer.
struct TurnProblem {
    std::string kind;
    std::string message;
};
TurnProblem turn_problem(const Result<TurnSummary>& res);

// The line of the jsonl output that says that an answer is incomplete.
std::string format_incomplete_jsonl(const TurnProblem& problem);

enum class CompactCause {
    Asked,    // the user wants it
    Size,     // the conversation has become long
    TooLong,  // the model couldn't take it any more
};

struct CompactSummary : Checkpoint {
    std::string summary_text;  // "" if there was nothing to summarize yet. It can repeat secrets, so never show it
    std::string remark;        // something else that the user should know
    int64_t input_tokens = 0, output_tokens = 0, cache_read_tokens = 0;  // what the summary took
};

// Tells the user what a compaction has done.
std::string describe_compaction(const Checkpoint& done);
std::string describe_compaction(const CompactSummary& done);

// What every request of a session begins with. It stays the same, also after a restart: Claude's current
// models refuse a conversation whose beginning has changed, and providers cache only an unchanged one.
// What changes later is told at the end of the conversation.
struct FrozenPrefix {
    bool set = false;
    std::string system_prompt;
    std::vector<ToolSpec> tools;
    std::map<std::string, std::string> told;  // what the model knows: a name for each part and tool, and its digest
    bool outdated = false;                    // something was told since
    std::string lenient_at;  // the provider whose Claude may drop thinking that doesn't fit, see mend_conversation()
    std::string strict_at;   // the provider and model that compares thinking as Claude does, although it has another name
    bool reply_after_results = false;  // a server has refused a prompt there, see is_order_refused()
    bool unsaved = false;    // it couldn't be written to the database yet
};

// Serialization helpers for SQLite message persistence.
std::string serialize_message_json(const Message& msg);
Result<Message> deserialize_message_json(const std::string& role_str, const std::string& json);

// Turns `messages` into a conversation that every provider accepts, however the session ended:
// each tool call gets one result right after it, and a call without a result gets an error that says
// it was interrupted. Results without a call and empty assistant messages are left out.
// The same input always gives the same output, because providers cache the unchanged beginning.
void repair_history(std::vector<Message>& messages);

class AgentLoop {
public:
    AgentLoop(AgentConfig cfg,
              const HttpClient* http,
              const OverlayFS* overlay,
              Store* store,
              PermissionEngine* permissions,
              ShellTaskManager* shell_tasks,
              McpManager* mcp,
              HookEngine* hooks = nullptr,
              BackgroundTracker* bg_tracker = nullptr);
    ~AgentLoop();

    // Starts a fresh SQLite session (with optional parent_session_id) or resumes an existing one.
    // When create_if_missing is true and resume_session_id is provided, creates a session with that exact ID if absent.
    // A new session is in the database from the first message on. The session before that is closed. If it fails, that
    // one goes on. A resumed session doesn't get its own model here, see open_session().
    // Hooks run meanwhile: at the end of the session before, and at the start of this one. Between the two, `choose_model` can
    // give the new session another model than the one before had.
    using EndsHooks = std::function<bool(HookEvent)>;  // whether the user wants those of this event to end
    Status init_session(const std::string& resume_session_id = "",
                        const std::string& parent_session_id = "",
                        bool create_if_missing = false,
                        const EndsHooks& ends_hooks = nullptr,
                        const std::function<void()>& choose_model = nullptr);
    // `reason` is for hooks: "clear" or "resume" if another session follows.
    void close_session(const std::string& reason = "other", const EndsHooks& ends_hooks = nullptr);

    const AgentConfig& config() const { return cfg_; }
    // What the current model can do, with the limits that the user has set.
    ModelFacts model() const;
    // About how many tokens of every request go to the system prompt and the tools.
    int64_t prefix_tokens();
    PermissionEngine* permissions() const { return permissions_; }
    const std::string& session_id() const { return session_id_; }
    const std::string& output_folder() const { return spill_dir_; }  // for output that is too long. It goes with the session
    // What the model gets. After a compaction it begins with a summary.
    const std::vector<Message>& messages() const { return messages_; }
    // How many messages and, about, how many tokens that are. Other threads may ask while a turn is running.
    size_t message_count() const { return message_count_.load(); }
    int64_t context_size() const { return context_size_.load(); }
    // The size at which it is compacted. If that is turned off, it is the most that the model takes.
    int64_t context_limit() const;
    // Everything that was said in the session, for the user. Summaries are where they were written.
    std::vector<Message> transcript() const;
    std::vector<std::string> instruction_paths() const;  // the AGENTS.md files that the model has
    const PromotedToolRegistry& promoted_tools() const { return promoted_tools_; }
    PromotedToolRegistry& promoted_tools() { return promoted_tools_; }
    BackgroundTracker* bg_tracker() const { return bg_tracker_; }
    bool dry_run() const { return dry_run_.load(); }
    void set_dry_run(bool enabled) {
        dry_run_.store(enabled);
        cfg_.dry_run = enabled;
    }
    DryRunOverlay& dry_run_overlay() { return *dry_run_overlay_; }
    const DryRunOverlay& dry_run_overlay() const { return *dry_run_overlay_; }
    void set_shared_dry_run_overlay(std::shared_ptr<DryRunOverlay> overlay) {
        if (overlay) dry_run_overlay_ = std::move(overlay);
    }
    Status apply_dry_run_changes();
    std::vector<PlanStep> steps() const;
    void set_steps(std::vector<PlanStep> steps);

    // Live configuration switching (call while no turn is actively running).
    void set_model(std::string model);
    void set_reasoning_effort(std::string effort);
    void set_provider(const std::string& name, const ProviderConfig& settings);
    // If the provider lacks a key, looks for one in `cfg` and in the logins again, and says whether it is there now. Only
    // the key changes, and it has to belong to the address that this session uses.
    bool find_missing_key(const AppConfig& cfg);
    // Saves provider, model and effort for when the session is resumed. Every prompt does that too.
    void save_settings();

    // Builds MCP handlers wired to this AgentLoop's LLM provider, PermissionEngine, and HookEngine.
    McpClient::SamplingHandler make_mcp_sampling_handler();
    McpClient::ElicitationHandler make_mcp_elicitation_handler(
        McpClient::ElicitationHandler ui_prompt = nullptr);

    // Called before a request waits for its next try, and with an empty pause after that. For every request of
    // this agent: turns, compaction and MCP sampling. Its subagents also report here, each from its own thread.
    // Set it while no request is running.
    void set_pause_callback(std::function<void(const RetryPause&)> cb) { on_pause_ = std::move(cb); }

    // Called with the name and the reason for each tool call that is refused, by a rule, a hook, a setting or the user.
    // That includes the calls of scripts and of subagents, which come from other threads and can outlast a turn. Set it
    // while no turn is running.
    void set_refusal_callback(std::function<void(const std::string&, const std::string&)> cb) { on_refusal_ = std::move(cb); }

    // Runs a full agentic turn (PrePrompt -> streaming LLM -> governed tools/Code Mode -> TurnEnd).
    Result<TurnSummary> run_turn(const std::string& user_prompt,
                                 const AgentCallbacks& cbs,
                                 std::vector<ImageAttachment> images = {});

    // How far the last turn came, also if it ended with an error.
    const TurnSummary& last_turn() const { return last_turn_; }

    // Replaces all but the last messages by a summary that the model writes. PreCompact hooks can prevent that, or add
    // what has to stay word for word. Nothing changes if it fails or is cancelled. `wanted` is what the user wants the
    // summary to be about.
    Result<CompactSummary> compact(const std::string& wanted = "", const std::function<bool()>& should_cancel = {},
                                   CompactCause cause = CompactCause::Asked);

    // Public single-tool governed execution (used by direct tool calls AND Code Mode scripts).
    ToolExecutionResult dispatch_tool_governed(const std::string& tool_name,
                                               const std::string& args_json,
                                               const std::string& parent_call_id = "",
                                               const std::function<bool()>& should_cancel = nullptr,
                                               const std::function<void(const std::string&)>& on_output = nullptr,
                                               Caller caller = Caller::Model);

    // Runs a command that the user has typed. It has the rules and limits of the shell tool, but nobody asks whether it
    // may run. Unless it is denied, it joins the conversation with its output, and the model gets both with the next
    // prompt.
    ToolExecutionResult run_users_command(const std::string& command, const std::function<bool()>& should_cancel = {},
                                          const std::function<void(const std::string&)>& on_output = {});
    // Why no such command runs at all, or "".
    std::string why_no_commands() const;
    // The names of all tools but those of MCP servers, whether or not this session offers them.
    std::set<std::string> tool_names(const std::string& session_id) const;
    // What the user has to know if the last command couldn't be saved, or "". A turn tells it through its callbacks.
    std::string take_unsaved_notice();

    // Runs the discovered verify.ts/verify.js verification pipeline in QuickJS-NG.
    // Returns ran=false when no script is found (and no explicit script failed).
    VerifyVerdict run_verify_pipeline(const std::vector<std::string>& modified_files,
                                      const std::string& final_text,
                                      int attempt,
                                      int max_attempts,
                                      const AgentCallbacks& cbs = {},
                                      const std::string& script_override = "");
    // The same for /verify, which is not a part of any turn. `script_override` can be empty.
    VerifyVerdict verify_for_user(const std::string& script_override, const AgentCallbacks& cbs = {});

    // Relative paths modified during the current session (used by /verify in TUI).
    std::vector<std::string> last_modified_files() const;

    // Fallback: modified files reported by `git status --porcelain` in workspace_dir.
    std::vector<std::string> git_modified_files() const;

private:
    CompletionRequest make_base_completion_request() const;
    bool may_shorten_results() const;
    void prepare_history();
    // The whole conversation with its frozen beginning.
    CompletionRequest make_session_request() const;
    int64_t context_tokens() const;
    void measure_context();  // after every change of messages_
    int64_t estimate_tokens(std::span<const Message> messages, bool with_prefix) const;
    // For what turned out about a model at a provider.
    std::string model_here() const { return cfg_.provider_name + "/" + cfg_.model; }
    size_t messages_to_summarize(int64_t max_kept) const;
    struct Summary {
        std::string text, block;  // see Checkpoint::block
        int64_t input_tokens = 0, output_tokens = 0, cache_read_tokens = 0;
    };
    Result<Summary> write_summary(size_t count, const std::string& focus, const std::function<bool()>& should_cancel);
    Result<Summary> get_claudes_summary(size_t count, const std::string& focus, const std::function<bool()>& should_cancel);
    void keep_summary_as_text();
    void leave_out_thinking();
    bool mend_conversation(const Error& refusal, const AgentCallbacks& cbs);
    void add_to_next_message(const std::string& note);
    Result<std::string> run_prompt_hooks(const std::string& typed, const std::function<bool()>& should_cancel);
    // A prompt as the model gets it, and what Proteus tells the model about it.
    struct PromptInTurn {
        std::string text, note;
    };
    std::optional<PromptInTurn> add_prompt_in_turn(const AgentCallbacks& cbs);
    void keep_shown_images(ToolExecutionResult& res) const;
    void take_out_images(const std::vector<const ToolResultMessage*>& results, const std::string& why);
    bool take_out_refused_images(int status, const std::string& message, const AgentCallbacks& cbs);
    std::vector<ToolSpec> collect_tools() const;
    std::string own_tool_name(const std::string& name) const;
    std::set<std::string> reserved_tool_names() const;
    std::string why_only_for_session(ToolPromoteScope scope, Caller caller) const;
    Result<PromotedToolDef> promote_tool_governed(const std::string& spec_json,
                                                  const std::string& session_id,
                                                  const std::string& parent_call_id,
                                                  const std::function<bool()>& should_cancel,
                                                  Caller caller);
    Status delete_promoted_tool_governed(const std::string& name,
                                         const std::string& scope_str,
                                         const std::string& session_id,
                                         const std::string& parent_call_id,
                                         const std::function<bool()>& should_cancel,
                                         Caller caller);
    // The parts of the system prompt, each with a name that stays the same when its text changes.
    std::vector<std::pair<std::string, std::string>> prompt_sections() const;
    std::string system_prompt() const;
    void load_instructions();
    void delete_spill_dir();
    FrozenPrefix new_prefix() const;
    void freeze_prefix();
    bool restore_prefix(const SessionPrefix& saved);
    bool can_tell_changes() const;
    std::string tell_changes();
    std::string session_state_json() const;
    void save_session_state();
    ToolExecutionResult check_and_run_tool(const std::string& tool_name,
                                           const std::string& args_json,
                                           const std::string& parent_call_id,
                                           const std::function<bool()>& should_cancel,
                                           const std::function<void(const std::string&)>& on_output,
                                           Caller caller);
    // `hook_name` is the one that hooks and permission rules know, such as "mcp:docs:search".
    std::string why_unavailable(const std::string& tool_name, const std::string& hook_name, Caller caller) const;
    std::string why_no_files(const std::string& tool, Caller caller) const;  // see CodeModeOptions
    FileRules file_rules(const std::string& tool) const;                     // for the files of the workspace
    void tell_refusal(const std::string& tool_name, std::string_view output) const;
    // Fires an event with what every hook gets to know: the model, the approval mode, and which subagent this is. `facts`
    // are other texts for the input. Remembers it if a hook ends the turn.
    HookOutcome fire_hooks(HookEvent ev, const std::string& payload, const std::string& subject,
                           std::vector<std::pair<std::string, std::string>> facts = {},
                           const std::function<bool()>& should_cancel = nullptr) const;
    // Which hook has ended the turn with "continue": false, and why, or "". No call may start from then on.
    std::string why_turn_ended() const;
    void remember_stop(const HookOutcome& hooks) const;
    void forget_stop();
    ToolExecutionResult run_subagent_tool(const std::string& args_json,
                                          const std::function<bool()>& should_cancel = nullptr);
    ToolExecutionResult run_update_steps_tool(const std::string& args_json);
    void add_message(Message msg, int64_t tokens_in = 0, int64_t tokens_out = 0);
    void save_message(Message& msg, int64_t tokens_in = 0, int64_t tokens_out = 0);
    SessionRecord session_record() const;
    void save_session_row();
    bool write_message(Message& msg, int64_t tokens_in = 0, int64_t tokens_out = 0);
    bool save_what_is_missing();
    void save_prefix();
    void note_unsaved(const std::string& reason);
    void tell_unsaved(const AgentCallbacks& cbs);
    void persist_steps_locked();
    void ask_for_model_limits(const std::function<bool()>& should_cancel);
    int output_limit_for(int64_t answer_tokens, const std::string& effort) const;

    AgentConfig cfg_;
    const HttpClient* http_ = nullptr;
    const OverlayFS* overlay_ = nullptr;
    Store* store_ = nullptr;
    PermissionEngine* permissions_ = nullptr;
    ShellTaskManager* shell_tasks_ = nullptr;
    McpManager* mcp_ = nullptr;
    HookEngine* hooks_ = nullptr;
    BackgroundTracker* bg_tracker_ = nullptr;
    std::function<void(const RetryPause&)> on_pause_;
    std::function<void(const std::string&, const std::string&)> on_refusal_;

    std::string session_id_;
    std::shared_ptr<void> session_lock_;  // while this lives, no other Proteus can open the session
    std::string parent_session_id_;  // if this is a subagent
    std::string session_title_;
    std::string last_msg_id_;
    std::string session_extra_context_;
    std::string session_tag_;
    std::string next_note_;  // for the model, with the next prompt
    std::string no_compaction_;  // the provider and model that turned out not to have Claude's compaction on demand
    bool told_mended_ = false;
    bool told_unsaved_ = false;
    TurnSummary last_turn_;
    std::string unsaved_notice_;  // for the user, as soon as there is a way to tell
    std::string refused_row_;     // a prompt that the provider refused, until the database knows
    FrozenPrefix prefix_;
    std::string spill_dir_;
    bool session_started_ = false;
    std::vector<Message> messages_;
    std::vector<OverlayFile> loaded_instructions_;
    std::set<std::string> loaded_instruction_dirs_;
    mutable std::mutex inst_mu_;
    mutable std::mutex tool_search_mu_;
    std::set<std::string> seen_tool_search_decls_;
    mutable std::mutex steps_mu_;
    std::vector<PlanStep> steps_;
    mutable std::mutex mod_files_mu_;
    std::vector<std::string> last_modified_files_;
    std::set<std::string>* active_turn_modified_files_ = nullptr;
    bool* active_turn_verify_dirty_ = nullptr;
    bool* active_turn_edited_since_verify_ = nullptr;
    std::function<void(const std::vector<PlanStep>&)> active_steps_cb_;
    ReadLedger read_ledger_;
    SyntaxChecker syntax_checker_;
    PromotedToolRegistry promoted_tools_;
    std::atomic<bool> dry_run_{false};
    std::atomic<size_t> message_count_{0};
    std::atomic<int64_t> context_size_{0};
    std::shared_ptr<DryRunOverlay> dry_run_overlay_ = std::make_shared<DryRunOverlay>();
    int total_requests_ = 0;
    int turns_since_last_fold_ = 0;
    int64_t last_request_sec_ = 0;
    int64_t session_input_tokens_ = 0;
    int64_t session_output_tokens_ = 0;
    int64_t session_cache_read_tokens_ = 0;
    int64_t next_prune_at_tokens_ = 0;
    bool last_turn_cache_miss_ = false;
    std::string limits_asked_for_;  // the model whose limits the provider was last asked for
    mutable std::mutex stop_mu_;
    struct Stop {
        std::string reason;
        std::string text;  // with the hook
    };
    mutable std::optional<Stop> stop_;  // the first hook that has ended the turn
};

// The result of a command that the user ran, or nothing if the message is something else. It is between marks with the
// tag of the session.
std::optional<std::string> users_command_output(const Message& message, std::string* session_tag = nullptr);

struct WatchLoopOptions {
    WatchRequest watch_req;
    std::string shell_cmd;          // optional --cmd "<cmd>" to spawn & watch
    std::string shell_preset;
    bool use_sandbox = false;
    int max_auto_turns = 5;
    std::function<bool()> should_cancel;
    std::function<void(const BgItemSnapshot&)> on_started;  // the watcher is there
    std::function<void(const BgEvent&)> on_trigger_start;
    std::function<void(const BgEvent&, const Result<TurnSummary>&)> on_trigger_done;
};

struct WatchLoopSummary {
    int auto_turns_executed = 0;
    int errors = 0;
    bool cancelled = false;
    std::string watcher_id;
    std::string spawned_task_id;
};

// Daemonless foreground reactive loop backing `proteus watch` (and unit tests).
// Runs sequentially without nested run_turn() recursion; rebaselines file watchers after each turn.
Result<WatchLoopSummary> run_reactive_watch_loop(AgentLoop& agent,
                                                 BackgroundTracker& tracker,
                                                 ShellTaskManager* shell_tasks,
                                                 const WatchLoopOptions& opts,
                                                 const AgentCallbacks& turn_cbs);

}  // namespace proteus
