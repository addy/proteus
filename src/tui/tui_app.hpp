#pragma once

#include "core/agent_loop.hpp"
#include "core/key_help.hpp"
#include "core/provider_choice.hpp"
#include "core/sessions.hpp"
#include "hooks/hooks.hpp"
#include "mcp/mcp_client.hpp"
#include "overlay/overlay.hpp"
#include "security/permissions.hpp"
#include "store/store.hpp"
#include "tools/tools.hpp"
#include "tui/attention.hpp"
#include "tui/composer.hpp"
#include "tui/help_view.hpp"
#include "tui/markdown.hpp"
#include "tui/question_line.hpp"
#include "tui/session_list.hpp"
#include "tui/terminal.hpp"
#include "tui/transcript.hpp"

#include <atomic>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace proteus::tui {

struct TuiContext {
    std::string version = "0.6.4";
    AgentLoop* agent = nullptr;
    const HttpClient* http = nullptr;
    const OverlayFS* overlay = nullptr;
    Store* store = nullptr;
    bool remembers_choices = false;  // what is picked with /provider, /model and /effort is also for later starts
    SessionModel new_sessions;       // what they get until then. Picking something changes it
    ProviderChoice choice;           // if nobody has named a provider: the one that Proteus took, and why
    PermissionEngine* permissions = nullptr;
    ShellTaskManager* shell_tasks = nullptr;
    BackgroundTracker* bg_tracker = nullptr;
    McpManager* mcp = nullptr;
    HookEngine* hooks = nullptr;
    std::string editor;  // the command for Ctrl+X, "" if there is none. See users_editor()
};

struct TranscriptItem {
    enum class Kind {
        User,
        Assistant,
        ToolCard,
        Notice,
    };

    Kind kind = Kind::Notice;
    std::string text;
    std::string details;  // of an error: the provider's own words, which show when the row is open
    std::string reasoning;
    std::vector<std::string> image_labels;
    std::string tool_id;
    std::string tool_name;
    std::string tool_args;
    std::string tool_output;
    std::string diff_preview;
    std::string decision_label;
    std::string badge;
    bool running = false;
    bool is_error = false;
    bool expanded = false;
    bool only_read = false;  // see ToolExecutionResult; unknown (false) in resumed sessions
    bool in_background = false;  // the same
    std::string live_output;  // the last lines of a running command
    bool typed = false;      // a command that the user ran with !

    // Per-item render cache (invalidated only when width, state, or content changes).
    mutable int cached_width = -1;
    mutable bool cached_expanded = false;
    mutable bool cached_running = false;
    mutable bool cached_is_error = false;
    mutable bool cached_next_is_tool = false;
    mutable size_t cached_text_len = 0;
    mutable size_t cached_reasoning_len = 0;
    mutable size_t cached_output_len = 0;
    mutable size_t cached_diff_len = 0;
    mutable uint32_t cached_spinner_frame = 0;
    mutable int cached_card_rel_line = -1;
    mutable std::vector<StyledLine> cached_lines;
    mutable std::vector<int> cached_cut_lines;  // those that say how many more there are
};

struct ElicitationField {
    std::string key;
    std::string label;
    std::string description;
    std::string type = "string";  // "string", "number", "integer", "boolean", "enum"
    std::vector<std::string> enum_values;
    bool required = false;
    std::string value;
    bool bool_val = false;
    size_t enum_idx = 0;
};

class TuiApp {
public:
    explicit TuiApp(TuiContext ctx);
    ~TuiApp();

    TuiApp(const TuiApp&) = delete;
    TuiApp& operator=(const TuiApp&) = delete;

    // Runs the full interactive alternate-screen TUI until exit.
    int run();

    // Sets an initial user prompt (and optional CLI --image attachments) for TUI launch.
    void set_initial_prompt(std::string prompt) { initial_prompt_ = std::move(prompt); }
    void set_initial_images(std::vector<ImageAttachment> imgs) {
        for (auto& img : imgs) attach_image(std::move(img));
    }

    // Opens the list of sessions, for --resume without an ID. The one that is picked there gets the flags.
    void choose_session(ModelFlags flags);

    // Headless-testable rendering & event dispatch API.
    void render_frame(CellBuffer& buf, int cols, int rows);
    bool handle_event(const InputEvent& ev);

    // State inspection & test helpers.
    void sync_from_session();
    void add_notice(std::string text, bool is_error = false);
    void show_mistakes(std::vector<std::string> mistakes);
    void add_user_item(std::string text, std::vector<std::string> image_labels = {},
                       std::string badge = "");
    bool auto_turns_paused() const { return auto_turns_paused_; }
    size_t pending_auto_turn_count() const { return pending_auto_turns_.size(); }
    void poll_reactive_events() { maybe_launch_bg_wakeup(); }
    void attach_image(ImageAttachment img);
    size_t pending_image_count() const { return composer_.images().size(); }
    void add_assistant_item(std::string text, std::string reasoning = "");
    void add_tool_item(std::string id, std::string name, std::string args, ToolExecutionResult res);
    void handle_waiting_events_for_test() { drain_ui_events(); }  // what run() does all the time
    void send_initial_prompt_for_test() { send_initial_prompt(); }  // what run() does at the start
    void notify_tool_start_for_test(const ToolCall& tc);
    void notify_tool_end_for_test(const ToolCall& tc, const ToolExecutionResult& res);
    void notify_tool_output_for_test(const ToolCall& tc, const std::string& lines);

    void open_slash_palette();
    void open_session_switcher();
    void resume_session(const std::string& id);
    // Saves what was picked, for this session and for new ones. Returns the words that say so, or "".
    std::string save_choice(const ModelChoice& picked);
    std::string model_in_use() const;
    void open_permission_preview(const PermissionRequest& req);
    void open_elicitation_preview(const McpElicitationRequest& req);
    void open_model_picker();
    void open_provider_picker();
    void open_effort_picker();
    void open_mode_picker();
    void open_permissions_picker();
    void open_permission_action_picker(const std::string& rule_id);
    void open_mcp_picker(bool auth_only = false);
    void open_mcp_action_picker(const std::string& server_name);
    void toggle_bg_tray(bool force_open = false);
    void toggle_steps_strip();
    void set_steps_preview(std::vector<PlanStep> steps, std::string activity = "");
    void close_modal();

    bool sidebar_visible() const { return show_sidebar_; }
    bool all_expanded() const { return all_expanded_; }
    bool bg_tray_expanded() const { return bg_tray_expanded_; }
    bool steps_visible() const { return !steps_.empty() && !steps_hidden_; }
    const std::vector<PlanStep>& steps() const { return steps_; }
    bool has_modal() const { return modal_kind_ != ModalKind::None; }
    bool has_permission_dock() const { return perm_dock_active_; }
    // Opens the dialog the way a question from a running turn does.
    void open_permission_question(const PermissionRequest& req);
    void set_clock_for_test(std::function<int64_t()> clock) { clock_ = std::move(clock); }

    // For other threads: these ask the user and wait for the answer.
    ApprovalResult request_permission_blocking(const PermissionRequest& req);
    McpElicitationResponse request_elicitation_blocking(const McpElicitationRequest& req);

    std::string take_notification_for_test() { return std::exchange(last_notification_, ""); }
    const std::string& status_for_test() const { return last_status_; }
    bool has_dry_run_dock() const { return dry_run_dock_active_; }
    bool has_picker_dock() const { return picker_kind_ != PickerKind::None; }
    bool has_dock() const { return perm_dock_active_ || dry_run_dock_active_ || has_picker_dock(); }
    bool has_row_view() const { return row_view_.is_open(); }
    size_t queued_count() const { return waiting_.size(); }
    const std::string& composer_text() const { return composer_.text(); }
    const std::vector<TranscriptItem>& items() const { return items_; }

private:
    enum class ModalKind {
        None,
        SlashPalette,
        Elicitation,
        SessionSwitcher,
        Help,
    };

    enum class PickerKind {
        None,
        Model,
        Provider,
        Effort,
        Mode,
        Mcp,
        McpAction,
        McpAuthWait,
        Permissions,
        PermissionAction,
        History,
    };

    struct PickerOption {
        std::string id;
        std::string label;
        std::string detail;
        bool active = false;
        std::string icon;
        uint8_t icon_tone = 0;  // 0=muted, 1=success, 2=warning, 3=error
        std::string note = "";  // stands before the detail, but a search doesn't look at it
    };

    struct UiEvent {
        enum class Kind {
            TextDelta,
            ReasoningDelta,
            TextEnd,   // something else comes in the same reply, such as a tool call
            ReplyEnd,
            ToolStart,
            ToolOutput,
            ToolEnd,
            UsageDelta,
            TurnDone,
            TurnError,
            CompactDone,
            VerifyDone,
            CommandDone,  // a command that the user ran
            RequestPermission,
            RequestElicitation,
            ModelsLoaded,
            McpUpdated,
            McpAuthUrl,
            McpAuthDone,
            BgUpdated,
            BgWakeup,
            StepsUpdated,
            Notice,
            Pause,
            PromptHandedOver,  // the model gets what was waiting
        };
        Kind kind = Kind::TextDelta;
        std::string text;
        std::string details;  // of an error, as in TranscriptItem
        bool is_error = false;
        ToolCall tool_call;
        ToolExecutionResult tool_result;
        int64_t tokens_in = 0;
        int64_t tokens_out = 0;
        int64_t tokens_cache_read = 0;
        int64_t pause_until_ms = 0;  // Pause: 0 when it is over
        uint64_t fetch_gen = 0;
        std::vector<std::string> models;
        std::vector<PlanStep> steps;
        std::vector<std::string> image_labels;
    };

    using PermissionQuestions = QuestionLine<PermissionRequest, ApprovalResult>;
    using Forms = QuestionLine<McpElicitationRequest, McpElicitationResponse>;

    struct CardHitbox {
        int screen_y = 0;
        size_t item_index = 0;
        bool is_group = false;
        size_t group_end = 0;
        int lines = 1;          // that the row has here
        bool cut_note = false;  // the line that says how many lines are missing
    };

    // A row that can be selected and opened. An open group has the same first item as the row below it.
    struct RowId {
        static constexpr size_t kNone = static_cast<size_t>(-1);
        size_t item = kNone;
        bool group = false;
    };

    struct BgTrayHitbox {
        int screen_y = 0;
        std::string item_id;
    };

    enum class BgTrayFilter {
        All = 0,
        Subagents = 1,
        Shells = 2,
        Watchers = 3,
    };

    struct AutocompleteItem {
        std::string insert_text;
        std::string display;
        std::string hint;
    };

    // Worker lifecycle
    void start_turn_worker(std::string prompt, std::vector<ImageAttachment> images = {},
                           std::string user_badge = "");
    void start_compact_worker(std::string focus);
    bool restore_queued_prompts();  // false if there were none
    void start_verify_worker(std::string script_override);
    void start_command_worker(std::string command);
    void start_mcp_auth_worker(std::string server_name);
    void sign_out_of_mcp_server(const std::string& name);
    void join_worker();
    void join_models_worker();
    void join_mcp_auth_worker();
    void push_ui_event(UiEvent ev);
    void drain_ui_events();
    std::string pause_text() const;  // the countdown to the next try of a request, or ""
    void launch_next_queued_turn();
    bool go_on_after_job();  // returns whether the user has stopped the job
    bool forget_stop();      // the same
    void maybe_launch_bg_wakeup();

    // What Proteus is doing, for terminals that show it, and what the user is told while they look elsewhere
    void report_status(std::string_view state, std::string_view kind = "");
    void begin_work();
    void end_work(bool stopped, bool failed = false);  // does nothing if something from the queue has started
    void question_opens(std::string_view kind);
    void question_closes();
    void tell_about_question();  // as soon as that makes sense, and only once
    void tell_user(std::string what);

    BackgroundTracker* tracker() const;
    std::vector<BgItemSnapshot> collect_bg_tray_items(bool apply_filter) const;

    // Slash commands & completions
    std::vector<PaletteEntry> collect_palette_entries() const;
    std::vector<PaletteEntry> palette_matches() const;  // those that fit what was typed, the best ones first
    std::vector<std::string> command_names() const;
    void execute_slash_command(const std::string& raw_cmd);
    // The full path of a file in the user's folder, or "" if there is no such folder.
    std::string user_file(const std::string& name) const;
    void refresh_mcp_picker_options();
    void start_mcp_reconnect_worker(std::string server_name);
    void start_plugin_command(std::string name, std::string arg);
    void refresh_workspace_files();
    void update_autocomplete();
    bool accept_autocomplete();

    // Input handlers
    bool handle_modal_event(const InputEvent& ev);
    bool handle_permission_dock_event(const InputEvent& ev);
    bool handle_dry_run_dock_event(const InputEvent& ev);
    bool handle_picker_dock_event(const InputEvent& ev);
    bool picker_shows(const PickerOption& option) const;  // whether it fits what was typed
    std::vector<PickerOption> picker_matches() const;     // those that fit, names before the rest
    void open_history_picker();
    void search_history();
    bool handle_bg_tray_event(const InputEvent& ev);
    bool handle_composer_event(const InputEvent& ev);
    bool handle_ctrl_c();
    void edit_in_editor();
    bool paste_from_clipboard();
    void submit_composer();
    void explain_unsent(const SlashText& slash);
    // These answer the question that is on the screen, and close it.
    void resolve_permission(UserApproval choice, std::string feedback = "");
    void resolve_elicitation(const std::string& action);
    // Show the question that is open now, or none.
    void show_open_permission_question();
    void show_open_form();
    void close_permission_dock();
    void note_unneeded_answer(const std::string& who, bool stopped);

    // Rendering helpers
    void show_frame();
    std::string wait_for_hooks(const std::function<void(const AgentLoop::EndsHooks&)>& run);
    void draw_header(CellBuffer& buf, Rect r);
    void draw_transcript(CellBuffer& buf, Rect r);
    void draw_sidebar(CellBuffer& buf, Rect r);
    void draw_composer(CellBuffer& buf, Rect r);
    void draw_steps_strip(CellBuffer& buf, Rect r);
    void draw_queue_strip(CellBuffer& buf, Rect r);
    void draw_permission_dock(CellBuffer& buf, Rect r);
    void draw_dry_run_dock(CellBuffer& buf, Rect r);
    void draw_picker_dock(CellBuffer& buf, Rect r);
    void draw_bg_tray_compact(CellBuffer& buf, Rect r);
    void draw_bg_tray_expanded(CellBuffer& buf, Rect r);
    void draw_autocomplete_popup(CellBuffer& buf, Rect composer_rect);
    void draw_status_bar(CellBuffer& buf, Rect r);
    void draw_modal(CellBuffer& buf, int cols, int rows);
    int compute_permission_dock_height(int width, int max_h) const;
    int compute_dry_run_dock_height(int width, int max_h) const;
    // What a list says if nothing is in it, or if nothing fits what was typed.
    std::vector<StyledLine> empty_picker_text(int width) const;
    int compute_picker_dock_height(int max_h, int columns) const;
    int compute_steps_strip_height(int max_h) const;
    int compute_bg_tray_height(int max_h) const;

    void ensure_item_lines(const TranscriptItem& it, int content_w, bool next_is_tool) const;
    void build_transcript_lines(int content_w,
                                std::vector<const StyledLine*>& lines_out,
                                std::vector<CardHitbox>& card_hits_out,
                                std::vector<TranscriptRow>& rows_out) const;

    // Selecting a row of the transcript, and showing all of it
    std::vector<CardHitbox> openable_rows() const;
    static int find_row(const std::vector<CardHitbox>& rows, RowId id);  // or -1
    int row_in_view(const std::vector<CardHitbox>& rows) const;          // the lowest one, or -1
    void select_row(int step);
    void open_row();
    void open_row(const CardHitbox& row);
    void handle_row_view(const InputEvent& ev);
    void draw_row_view(CellBuffer& buf, Rect r);

    static std::vector<ElicitationField> parse_elicitation_schema(const std::string& schema_json);
    static std::string serialize_elicitation_fields(const std::vector<ElicitationField>& fields);

    TuiContext ctx_;
    Theme theme_;
    TerminalSession term_;
    DiffRenderer renderer_;
    CellBuffer frame_;
    std::string hooks_status_;  // while the interface waits for hooks

    int last_cols_ = 100;
    int last_rows_ = 30;
    std::atomic<bool> running_{true};
    bool show_sidebar_ = false;
    bool all_expanded_ = false;
    TranscriptScroll scroll_;
    int last_transcript_h_ = 10;
    int new_output_y_ = -1;  // the screen row that says there is new output, or -1
    RowView row_view_;
    RowId viewed_row_;
    RowId selected_row_;  // always in view; what is typed goes to the input box again and ends the selection
    uint32_t spinner_tick_ = 0;
    int64_t last_spinner_ms_ = 0;
    int64_t last_render_ms_ = 0;
    bool dirty_frame_ = true;

    Attention attention_;
    NotifyBy notify_by_ = NotifyBy::Bell;
    bool notifications_ = true;  // the setting
    std::string last_notification_;
    std::string last_status_;

    int64_t total_tokens_in_ = 0;
    int64_t total_tokens_out_ = 0;
    int64_t total_tokens_cache_read_ = 0;
    std::string transient_status_;
    std::string pause_reason_;     // why a request waits for its next try
    int64_t pause_until_ms_ = 0;   // 0: it doesn't
    bool pause_has_item_ = false;  // the pause has added an item to show itself in
    // How the next text or thinking of the turn goes on: in the same line, after an empty one, or in an item of its own.
    enum class NextText { SameLine, Paragraph, Item } next_text_ = NextText::SameLine;
    std::string initial_prompt_;
    bool initial_prompt_waiting_mcp_ = false;
    int64_t initial_prompt_wait_start_ms_ = 0;

    // Transcript & hitboxes
    std::vector<TranscriptItem> items_;
    std::set<size_t> expanded_group_starts_;
    mutable std::deque<StyledLine> group_header_lines_;
    std::vector<CardHitbox> card_hitboxes_;
    Rect last_transcript_rect_{};

    // Below-the-prompt background tracker tray & inspector state
    bool bg_tray_expanded_ = false;
    BgTrayFilter bg_tray_filter_ = BgTrayFilter::All;
    int bg_tray_selected_ = 0;
    std::string bg_tray_selected_id_;
    Rect last_bg_tray_rect_{};
    std::vector<BgTrayHitbox> bg_tray_hitboxes_;

    // Above-the-prompt live step tracker state
    std::vector<PlanStep> steps_;
    bool steps_hidden_ = false;
    bool steps_force_expanded_ = false;
    int64_t steps_started_ms_ = 0;
    int64_t steps_finished_ms_ = 0;
    std::string steps_activity_;
    std::string steps_reasoning_tail_;

    // Kitty Graphics Protocol welcome logo state (falls back to 8x6 Unicode when unsupported).
    static constexpr uint32_t kKittyLogoImageId = 77;
    static constexpr uint32_t kKittyLogoPlacementId = 1;
    bool kitty_logo_enabled_ = false;
    bool kitty_logo_transmitted_ = false;
    bool kitty_logo_placed_ = false;
    bool kitty_want_logo_ = false;
    Rect kitty_want_rect_{};
    Rect kitty_placed_rect_{};
    int kitty_cell_px_w_ = 0;
    int kitty_cell_px_h_ = 0;
    std::string kitty_logo_png_;

    Composer composer_;
    size_t composer_top_ = 0;  // the first row of it that is shown
    size_t next_image_seq_ = 1;
    std::vector<std::string> workspace_files_;
    bool workspace_files_loaded_ = false;

    // Ctrl+C asks for a second one before the program ends.
    static constexpr int64_t kLeaveAgainMs = 2000;
    int64_t leave_asked_ms_ = 0;
    bool leave_has_cleared_ = false;  // that Ctrl+C has emptied the composer
    bool asked_to_leave() const;
    std::string composer_hint() const;  // shown on the rule below the composer
    std::string unsent_text_;           // what Enter or Ctrl+S didn't send, and the hint that says why
    std::string unsent_hint_;
    std::string brief_hint_;  // until the next key
    std::string shell_name_;  // that runs the commands of the user

    std::vector<std::string> mistakes_;  // in config.json, when it was last read
    AppConfig read_config();

    KeyHelp key_help_;  // the steps to a key while the provider has none
    void check_key();
    void push_choice();
    void push_key_help();
    bool lacks_key();
    void send_initial_prompt();
    void push_notice(std::string text, bool is_error);
    void add_error(std::string text, std::string details);

    // What the user has written, until the history has it.
    struct UnsavedPrompt {
        std::string session_id, text;
    };
    std::deque<UnsavedPrompt> unsaved_prompts_;
    std::string prompt_folder_;
    void save_prompts(int wait_ms);

    // Inline @file / /cmd autocomplete popup
    bool ac_open_ = false;
    size_t ac_token_start_ = 0;
    int ac_selected_ = 0;
    bool ac_chosen_ = false;  // the user has moved the selection
    std::vector<AutocompleteItem> ac_items_;

    // Modal stack state
    ModalKind modal_kind_ = ModalKind::None;
    std::string palette_query_;
    int palette_selected_ = 0;
    SessionList session_list_;
    HelpView help_view_;
    ModelFlags session_flags_;  // from the command line, for the list that --resume opens

    // Message queueing while streaming
    WaitingPrompts waiting_;
    bool steer_requested_ = false;  // the turn stops for the sake of what is waiting
    // Esc takes waiting messages back, and only then stops the turn. One that comes when the messages have just gone
    // to the model was still meant for them.
    static constexpr int64_t kLateEscMs = 700;
    bool waiting_on_screen_ = false;
    int64_t waiting_left_ms_ = 0;  // when they disappeared from the screen because the model got them
    int64_t late_esc_ms_ = 0;
    bool esc_was_for_waiting();

    // Reactive watcher-to-turn queue & kill-switch
    struct PendingAutoTurn {
        std::string prompt;
        std::string watcher_id;
        std::string session_id;
        int trigger_index = 0;
        int trigger_max = 0;
        std::string title;
        bool pause_on_user_input = true;
    };
    static constexpr size_t kMaxPendingAutoTurns = 3;
    std::deque<PendingAutoTurn> pending_auto_turns_;
    std::string last_synced_session_id_;
    bool auto_turns_paused_ = false;
    std::string active_auto_turn_watcher_id_;
    bool has_active_auto_watcher() const;
    void enqueue_auto_turn_event(const BgEvent& ev);
    bool auto_turn_denied_by_policy(const std::string& target,
                                    const std::string& summary,
                                    const std::string& prompt) const;

    // Inline approval dock state (replaces centered permission modal)
    bool perm_dock_active_ = false;
    PermissionRequest active_perm_req_;
    int perm_selected_ = 0;  // 0=Once, 1=Session, 2=Always, 3=Deny
    bool perm_deny_typing_ = false;
    std::string perm_deny_feedback_;
    PermissionQuestions permission_questions_;
    PermissionQuestions::Ptr shown_permission_;

    // Someone who is typing when this dialog or a form opens goes on typing into the draft. It takes
    // answers once they pause.
    struct Opened {
        int64_t at_ms = 0;  // 0 if it takes them at once
        bool while_typing = false;
    };
    static constexpr int64_t kTypingPauseMs = 700;
    static constexpr int64_t kTypingRecentMs = 1000;
    static constexpr int64_t kOpenGraceMs = 250;
    std::function<int64_t()> clock_;
    int64_t now_ms() const;
    int64_t last_typed_ms_ = 0;
    Opened perm_opened_;
    Opened form_opened_;
    bool drawn_waiting_for_pause_ = false;
    Opened opens_now() const;
    bool waiting_for_typing_pause() const;  // of the two, the one in front
    bool type_into_draft(const InputEvent& ev);
    void draw_draft(CellBuffer& buf, int x, int y, int w, bool waiting) const;

    bool perm_full_view_ = false;  // the dialog fills the screen and shows everything
    int perm_scroll_ = 0;
    int perm_max_scroll_ = 0;
    std::vector<StyledLine> permission_preview_lines(int w) const;
    // The answers as they are shown, wrapped to the width: (answer, text).
    std::vector<std::pair<int, std::string>> permission_answer_rows(int w) const;
    void answer_permission(int row);

    void open_dry_run_dock();
    void keep_dry_run_changes();

    // Inline dry-run review dock state (/dry-run)
    bool dry_run_dock_active_ = false;
    int dry_run_dock_selected_ = 0;  // 0=Apply, 1=Discard, 2=Keep
    int dry_run_dock_scroll_ = 0;
    std::string dry_run_dock_diff_;
    std::string dry_run_dock_summary_;

    // Inline picker dock state (/model, /provider, /effort, /mode)
    PickerKind picker_kind_ = PickerKind::None;
    std::string picker_title_;
    std::string picker_query_;
    std::string picker_loading_note_;
    int picker_selected_ = 0;
    std::vector<PickerOption> picker_options_;
    std::vector<Composer::Found> found_prompts_;  // one for each option of the history
    int history_rows_ = 0;  // without a query, so that the list keeps its height while someone types
    std::atomic<uint64_t> models_fetch_gen_{0};
    std::thread models_worker_;
    std::string mcp_picker_server_;
    std::string permission_picker_id_;
    bool mcp_picker_auth_only_ = false;
    std::string mcp_auth_target_;
    std::string mcp_auth_url_;
    std::string mcp_auth_status_;

    // Elicitation modal state
    McpElicitationRequest active_elicit_req_;
    std::vector<ElicitationField> elicit_fields_;
    int elicit_focus_ = 0;
    // What of a form is on the screen. A block is a field with its name, its description and its value. The message is
    // part of the first one.
    struct FormView {
        struct Block {
            int from = 0, to = 0;  // its first line, and the one after its last
            int value = 0;         // the first line of its value
            int seen = 0;          // how many of its lines have been on the screen, from the first one on
        };
        std::vector<Block> blocks;
        int top = 0;  // the first line on the screen
        int height = 0, width = 0;
        bool typed = false;  // the end of the value has to be on the screen
    };
    FormView form_view_;
    Forms forms_;
    Forms::Ptr shown_form_;

    // Background worker & event queue
    std::atomic<bool> busy_{false};
    std::atomic<bool> cancel_requested_{false};
    std::atomic<bool> leaving_{false};
    std::thread worker_;
    std::atomic<bool> mcp_auth_busy_{false};
    std::atomic<bool> mcp_auth_cancel_{false};
    std::atomic<uint64_t> mcp_auth_gen_{0};
    std::thread mcp_auth_worker_;
    std::atomic<bool> plugin_busy_{false};
    std::atomic<bool> plugin_cancel_{false};
    std::string plugin_command_;  // the one that runs, or ran last
    std::thread plugin_worker_;
    std::atomic<bool> prewarm_cancel_{false};
    std::thread prewarm_worker_;
    std::mutex ev_mu_;
    std::deque<UiEvent> ev_queue_;
};

}  // namespace proteus::tui
