#pragma once

#include "core/result.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

struct sqlite3;

namespace proteus {

class SessionLocks;

constexpr int kStoreWaitMs = 5000;  // for a database that another program has locked

struct SessionRecord {
    std::string id;
    std::string parent_session_id;
    std::string workspace_path;  // where it was used last
    std::string title;
    std::string provider;  // these three as they were used last
    std::string model;
    std::optional<std::string> effort;  // "": the model's own default. Unknown for sessions from older versions
    int64_t created_at = 0;
    int64_t updated_at = 0;  // the last message, in lists the last use
    bool open_elsewhere = false;  // in another running Proteus. Lists of sessions have this
};

// A session with those of its subagents. They are only deleted together.
struct SessionTree {
    SessionRecord session;         // `updated_at` is the last use of any of them, `open_elsewhere` whether one of them is open
    std::vector<std::string> ids;  // of all of them
    // Without a message or a tool call. Older versions left one behind at every start. It can also be one that was never saved,
    // if something was written in it and not sent. Then there is only its ID.
    bool empty = true;
    int64_t bytes = 0;             // about what they take in the database
};

struct MessageRecord {
    std::string id;
    std::string session_id;
    std::string parent_msg_id;
    int64_t seq = 0;
    std::string role;          // "user", "assistant", "tool"
    std::string content_json;  // structured JSON payload for text/tool_calls/tool_results
    int64_t tokens_in = 0;
    int64_t tokens_out = 0;
    int64_t created_at = 0;
};

struct ToolAuditRecord {
    std::string id;
    std::string session_id;
    std::string parent_call_id;
    std::string tool_name;
    std::string args_json;
    std::string decision;  // "allow", "allow_once", "allow_session", "allow_always", "allow_hook", "deny", "yolo"
    int64_t duration_ms = 0;
    std::string result_summary;
    bool is_error = false;
    int64_t created_at = 0;
};

struct OAuthTokenRecord {
    std::string server_id;
    std::string token_json;
    int64_t expires_at = 0;
    int64_t updated_at = 0;
};

struct StoredPermissionRule {
    int64_t id = 0;
    std::string scope;          // "project:<path>"; "global" up to version 0.7.1
    std::string effect;         // "allow", "ask", "deny"
    std::string tool_pattern;
    std::string target_pattern;
    int64_t created_at = 0;
};

// What every request of a session begins with, and what Proteus has to know about it to go on.
struct SessionPrefix {
    std::string system_prompt;
    std::string tools_json;
    std::string state_json;
};

std::string generate_id(std::string_view prefix);
int64_t unix_now_sec();
int64_t unix_now_ms();

// Has to run before anything else uses SQLite. On Windows, it lets SQLite find the folder for its temporary files.
void prepare_sqlite();
Status ensure_parent_dirs(const std::string& file_path);
Status ensure_dir_recursive(const std::string& dir_path);

class Store {
public:
    Store() = default;
    ~Store();

    Store(const Store&) = delete;
    Store& operator=(const Store&) = delete;

    // Opens the database (or ":memory:"), creates it if there is none, and brings it up to date. If another program has locked
    // all of it, this waits for up to a minute, and calls `on_wait` once after the first second.
    Status open(const std::string& path, const std::function<void()>& on_wait = {});
    void close();
    bool is_open() const { return db_ != nullptr; }
    const std::string& path() const { return db_path_; }
    // The same file without links, "" for a database in memory. What several Proteus lock is next to it.
    const std::string& real_path() const { return real_path_; }

    // Sessions
    Result<SessionRecord> create_session(const std::string& workspace_path,
                                         const std::string& provider,
                                         const std::string& model,
                                         const std::string& title = "",
                                         const std::string& parent_session_id = "",
                                         const std::string& explicit_id = "",
                                         const std::optional<std::string>& effort = std::nullopt);
    Result<SessionRecord> get_session(const std::string& session_id);
    // The last used first, also those of subagents and of serve-mcp, but none without a message or a tool call.
    Result<std::vector<SessionRecord>> list_sessions(int limit = -1);
    // The conversations of the user, the last used first: sessions that have messages and weren't started by another one.
    Result<std::vector<SessionRecord>> sessions_to_resume();
    // Keeps a session for this Proteus as long as the result lives. It doesn't need a row. If another running Proteus has it
    // open, that is an error with the code kErrOpenElsewhere.
    Result<std::shared_ptr<void>> lock_session(const std::string& session_id);
    // Saves the folder, title, provider, model and effort of a session. Does nothing if it has no row yet.
    Status save_session_settings(const SessionRecord& session);

    // Pruning. Nothing else deletes a session.
    // The sessions that haven't been used since `before`, the last used first.
    Result<std::vector<SessionTree>> unused_sessions(int64_t before);
    // About how much smaller the database gets without them, with the space in it that is unused already.
    Result<int64_t> space_without(const std::vector<SessionTree>& sessions);
    // Deletes them with everything that belongs to them, except those that have been used or opened since they were listed.
    // Returns those that are gone. If a part of it fails, all of them are still there.
    Result<std::vector<SessionTree>> delete_sessions(const std::vector<SessionTree>& sessions, int64_t before);
    // Gives space that is unused in the database back to the disk.
    Status give_back_space();
    int64_t size();  // of the database, in bytes

    // Messages. A session gets its row with the first one: `session` has what the row says besides ID and times.
    Result<MessageRecord> append_message(const std::string& session_id,
                                         const std::string& role,
                                         const std::string& content_json,
                                         int64_t tokens_in = 0,
                                         int64_t tokens_out = 0,
                                         const std::string& parent_msg_id = "",
                                         const SessionRecord& session = {});
    Status update_message(const std::string& message_id, const std::string& content_json);
    // The conversation. A prompt that the provider refused isn't part of it, but keeps its row.
    Result<std::vector<MessageRecord>> load_messages(const std::string& session_id);
    // Takes a message and everything after it out of the conversation.
    Status refuse_messages_from(const std::string& message_id);

    // Tool audit log
    Status log_tool_audit(const ToolAuditRecord& rec);
    Result<std::vector<ToolAuditRecord>> list_tool_audit(const std::string& session_id,
                                                         int limit = 100);

    // Not in the session KV, because scripts can write there.
    Status save_session_prefix(const std::string& session_id, const SessionPrefix& prefix);
    Status update_session_state(const std::string& session_id, const std::string& state_json);
    Result<std::optional<SessionPrefix>> load_session_prefix(const std::string& session_id);

    // Session KV (for Code Mode session.state & plugin state)
    Status kv_set(const std::string& session_id,
                  const std::string& key,
                  const std::string& value_json);
    Result<std::optional<std::string>> kv_get(const std::string& session_id,
                                              const std::string& key);
    Status kv_del(const std::string& session_id, const std::string& key);
    Result<std::vector<std::string>> kv_keys(const std::string& session_id);

    // OAuth tokens
    Status save_oauth_token(const std::string& server_id,
                            const std::string& token_json,
                            int64_t expires_at);
    // Saves it only if `old_json` is what is stored. Returns whether it was.
    Result<bool> replace_oauth_token(const std::string& server_id,
                                     const std::string& old_json,
                                     const std::string& token_json,
                                     int64_t expires_at);
    Result<std::optional<OAuthTokenRecord>> load_oauth_token(const std::string& server_id);
    Result<std::vector<std::string>> list_oauth_server_ids();
    Result<int> delete_oauth_token(const std::string& server_id);  // how many there were

    // Permission rules
    Status add_permission_rule(const std::string& scope,
                               const std::string& effect,
                               const std::string& tool_pattern,
                               const std::string& target_pattern,
                               int64_t* id_out = nullptr);
    Result<std::vector<StoredPermissionRule>> load_permission_rules();
    Status delete_permission_rule(int64_t id);

    // True the first time it is asked about `key`, false ever after. For telling the user something
    // once.
    bool first_time(const std::string& key);

    // What the user has written in a folder, for the history of the interface. The newest 1000 prompts stay, each of
    // them once. One of more than 4 KiB that was sent isn't kept twice: when append_message() stores a message with
    // its text, the history keeps only the place. More than 1 MiB isn't kept at all. If a session is deleted, what was
    // written in it goes, too. Both fail if the database is still in use after about `wait_ms`.
    Status add_prompt(const std::string& session_id, const std::string& folder, const std::string& text,
                      int wait_ms = kStoreWaitMs);
    Result<std::vector<std::string>> load_prompts(const std::string& folder, int wait_ms = kStoreWaitMs);  // the oldest first

private:
    Status exec_sql_locked(const char* sql);
    // Does all of the work or, if a part of it fails, nothing.
    Status in_transaction_locked(const std::function<Status()>& work);
    Status upgrade_schema_locked();
    Result<std::vector<SessionRecord>> find_sessions(const std::string& condition, int limit);
    Result<std::vector<SessionTree>> unused_sessions_locked(int64_t before);
    void share_long_prompts_locked(const MessageRecord& message);

    sqlite3* db_ = nullptr;
    std::shared_ptr<SessionLocks> locks_;
    std::string db_path_, real_path_;
    mutable std::mutex mu_;
};

}  // namespace proteus
