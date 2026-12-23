#pragma once

#include "core/result.hpp"
#include "hooks/hooks.hpp"
#include "security/permissions.hpp"
#include "store/store.hpp"
#include "tools/feedback.hpp"

#include <cstddef>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace proteus {

// In the reason why a call was refused: the subagent has a list of tools, and this one isn't on it.
constexpr std::string_view kNotOnToolList = "' isn't available to this subagent.";

struct ReplayStepResult {
    size_t index = 0;
    std::string audit_id;
    std::string parent_call_id;
    std::string tool_name;
    std::string recorded_decision;
    std::string replayed_decision;   // from current HookEngine + PermissionEngine
    std::string hook_reason;
    bool decision_changed = false;
    bool blocked_by_hook = false;
};

struct ReplayReport {
    std::string source_id;           // session_id or cassette path
    size_t total_steps = 0;
    size_t matched_decisions = 0;
    size_t changed_decisions = 0;
    size_t newly_denied = 0;
    size_t newly_allowed = 0;
    std::vector<ReplayStepResult> steps;
};

struct CassetteEntry {
    std::string id;
    std::string parent_call_id;
    std::string tool_name;
    std::string args_json;
    std::string decision;
    bool is_error = false;
    std::string output;
    // For the hooks. A cassette from an older version doesn't have them.
    std::string session_id{};
    std::string model{};  // that the session used last
};

// Export a SQLite session's tool_audit sequence into a portable JSONL cassette.
Status export_session_cassette(Store& store,
                               const std::string& session_id,
                               const std::string& out_jsonl_path);

// Load entries from a portable JSONL cassette file (no state.db required).
Result<std::vector<CassetteEntry>> load_cassette_jsonl(const std::string& cassette_jsonl_path);

// Replay recorded audit steps through current HookEngine + PermissionEngine WITHOUT executing tools
// and WITHOUT blocking on interactive stdin prompts (Ask reports "ask" cleanly).
// Hooks get what the recording knows. Which subagent made a call isn't in it.
// If a rule asked about a call and still asks, nothing has changed, whatever the answer was. An answer "for this session"
// or "always" counts for the calls after it, so `permissions` has these rules afterwards, but doesn't save them.
Result<ReplayReport> replay_entries_policies(const std::vector<CassetteEntry>& entries,
                                             const std::string& source_id,
                                             const std::string& workspace_dir,
                                             PermissionEngine* permissions,
                                             HookEngine* hooks,
                                             const std::vector<std::string>& disabled_tools = {});

Result<ReplayReport> replay_session_policies(Store& store,
                                             const std::string& session_id,
                                             const std::string& workspace_dir,
                                             PermissionEngine* permissions,
                                             HookEngine* hooks,
                                             const std::vector<std::string>& disabled_tools = {});

Result<ReplayReport> replay_cassette_policies(const std::string& cassette_jsonl_path,
                                              const std::string& workspace_dir,
                                              PermissionEngine* permissions,
                                              HookEngine* hooks,
                                              const std::vector<std::string>& disabled_tools = {});

// Formatting helpers for CLI output (text or JSONL).
std::string format_replay_report_text(const ReplayReport& report);
std::string format_replay_report_jsonl(const ReplayReport& report);

// Atomic file write helper shared by DryRunOverlay::apply_to_disk and /dry-run save.
Status write_file_atomic_checked(const std::string& abs_path, const std::string& content);

// In-memory virtual filesystem overlay for --dry-run mode.
class DryRunOverlay {
public:
    static constexpr size_t kMaxTotalBytes = 16 * 1024 * 1024;  // 16 MiB RAM cap

    struct VirtualFileInfo {
        std::string abs_path;
        std::string original_content;
        std::string new_content;
        FileStamp original_stamp;
        bool existed_originally = false;
    };

    struct SkippedCommand {
        std::string command;
        std::string reason;
    };

    // Stores/updates a virtual file entry. On first touch of a normalized path, captures
    // original_content, existed_originally, and original_stamp from disk (or passed flag).
    // Subsequent updates preserve the original baseline and enforce the 16 MiB RAM cap.
    Status set_virtual_file(const std::string& abs_path,
                            std::string original_content,
                            bool existed_originally,
                            std::string new_content);

    // Convenience overload when caller already captured FileStamp on first touch.
    Status set_virtual_file(const std::string& abs_path,
                            std::string original_content,
                            bool existed_originally,
                            const FileStamp& original_stamp,
                            std::string new_content);

    // Returns virtual content if modified during dry-run, else std::nullopt.
    std::optional<std::string> get_virtual_file(const std::string& abs_path) const;
    bool has_virtual_file(const std::string& abs_path) const;
    bool existed_originally(const std::string& abs_path) const;

    bool has_changes() const;
    size_t staged_file_count() const;
    size_t total_virtual_bytes() const;
    std::vector<std::string> staged_paths() const;
    std::vector<VirtualFileInfo> snapshot_files() const;

    // Builds unified patch across all virtually modified files using build_unified_diff().
    std::string build_combined_patch(const std::string& workspace_dir) const;
    std::string combined_unified_diff(const std::string& workspace_dir) const {
        return build_combined_patch(workspace_dir);
    }
    // Atomically writes build_combined_patch(workspace_dir) to a path strictly inside workspace_dir
    // (rejects '..', outside absolute paths, and escaping symlinks via ancestor realpath checks).
    Status save_patch_to_workspace(const std::string& workspace_dir,
                                   const std::string& user_path,
                                   std::string* resolved_out = nullptr) const;
    std::string summary() const;

    // Atomically writes all virtual edits to disk (re-checking FileStamp for EVERY staged
    // file BEFORE writing any file; aborts with conflicting path(s) on external drift).
    Status apply_to_disk(ReadLedger* read_ledger = nullptr);

    void record_skipped_command(const std::string& cmd, const std::string& reason);
    std::vector<std::string> skipped_commands() const;
    std::vector<SkippedCommand> skipped_command_entries() const;
    void clear();

private:
    static std::string normalize_key(const std::string& abs_path);
    size_t entry_bytes_locked(const VirtualFileInfo& vf) const;

    mutable std::mutex mu_;
    std::map<std::string, VirtualFileInfo> files_;
    std::vector<SkippedCommand> skipped_cmds_;
    size_t total_bytes_ = 0;
};

}  // namespace proteus
