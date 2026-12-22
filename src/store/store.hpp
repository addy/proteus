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

struct SessionRecord {
    std::string id;
    std::string parent_session_id;
    std::string workspace_path;  // where it was used last
    std::string title;
    std::string provider;  // these three as they were used last
    std::string model;
    std::optional<std::string> effort;  // "": the model's own default. Unknown for sessions from Proteus 0.7.1
    int64_t created_at = 0;
    int64_t updated_at = 0;  // the last message
    bool open_elsewhere = false;  // in another running Proteus. Lists of sessions have this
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
    std::string decision;  // "allow", "allow_once", "allow_session", "allow_always", "deny", "yolo"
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
Status ensure_parent_dirs(const std::string& file_path);
Status ensure_dir_recursive(const std::string& dir_path);

class Store {
public:
    Store() = default;
    ~Store();

    Store(const Store&) = delete;
    Store& operator=(const Store&) = delete;

    // Opens the database, creates it if there is none, and brings it up to date.
    Status open(const std::string& path);  // or ":memory:"
    void close();
    bool is_open() const { return db_ != nullptr; }
    const std::string& path() const { return db_path_; }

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

private:
    Status exec_sql_locked(const char* sql);
    // Does all of the work or, if a part of it fails, nothing.
    Status in_transaction_locked(const std::function<Status()>& work);
    Status upgrade_schema_locked();
    Result<std::vector<SessionRecord>> find_sessions(const std::string& condition, int limit);

    sqlite3* db_ = nullptr;
    std::shared_ptr<SessionLocks> locks_;
    std::string db_path_;
    mutable std::mutex mu_;
};

}  // namespace proteus
