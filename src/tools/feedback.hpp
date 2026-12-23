#pragma once

#include "core/result.hpp"

#include <cstdint>
#include <cstdio>
#include <functional>
#include <map>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <utility>
#include <vector>

namespace proteus {

struct Message;  // forward decl from llm/provider.hpp
struct ToolResultMessage;
struct CompletionRequest;

// Generates a random 8-hex-char per-session nonce to prevent prompt-injection tag spoofing.
std::string generate_session_tag();
std::string wrap_harness_note(std::string_view tag, std::string_view kind, std::string_view body);
std::string strip_spoofed_tags(std::string_view text, std::string_view tag);

// What a terminal would show in the end: no escape sequences, and each line as it was last drawn.
std::string terminal_text(std::string_view raw);
// Folds 3+ repeated lines and 3+ compiler commands in a row.
std::string collapse_repeated_lines(const std::string& text);
// Both of these.
std::string clean_terminal_output(std::string_view raw);

// The folder for the saved output of a session. Nobody can guess its name. It's made when the first
// file is saved.
std::string new_output_folder(const std::string& session_id);
void remove_output_folder(const std::string& folder);

// Creates a private file for output in this folder and sets `path`.
FILE* create_output_file(const std::string& folder, std::string_view label, std::string* path, std::string_view extension = ".log");
// Saves a text there, or the content of any other file. Returns its path in the form that other programs know, or "" if
// that failed.
std::string save_output(std::string_view text, const std::string& folder, std::string_view label, std::string_view extension = ".log");

// Head + notable error/warning/test lines + tail of a text over max_chars. `saved` says where all of
// it is, like "full output saved to /tmp/x.log".
std::string shorten_output(std::string_view cleaned, size_t max_chars, const std::string& saved);
// Saves a text over max_chars in spill_dir and shortens it.
std::string shape_large_output(std::string_view cleaned,
                               const std::string& spill_dir,
                               std::string_view label,
                               size_t max_chars = 10240);

// Folds verbose tool output down to head(2) + notable lines(16) + tail(3).
// Returns empty string if folding does not cut size by at least 50%.
std::string fold_tool_output_text(std::string_view body, std::string_view header);

struct FoldResult {
    size_t folded_count = 0;
    int64_t tokens_saved = 0;
    std::vector<std::string> folded_read_paths;
};

// Rough token estimate across messages (text + thinking + tool calls + tool results).
int64_t estimate_messages_tokens(std::span<const Message> messages);

// Cache-aware aged tool-result folding (only triggers past min_context_tokens pressure,
// keeping the last keep_recent tool turns completely intact). When spill_dir is non-empty,
// full folded text is persisted to disk and referenced in the folded header. When
// next_prune_at_tokens is non-null, folding runs in prefix-cache-stable steps advancing
// by step_tokens after each prune pass.
FoldResult fold_aged_tool_results(std::vector<Message>& messages,
                                  bool cache_cold,
                                  int turns_since_last_fold,
                                  int total_requests,
                                  size_t keep_recent = 12,
                                  int64_t min_context_tokens = 180000,
                                  const std::string& spill_dir = "",
                                  int64_t* next_prune_at_tokens = nullptr,
                                  int64_t step_tokens = 60000);

// Puts back everything that fold_aged_tool_results() has shortened.
void unfold_tool_results(std::vector<Message>& messages);

// How many of the messages the model has answered already.
size_t count_answered(std::span<const Message> messages);

// The results whose images have to go, because a request to this provider can't hold them all. The oldest go first, until
// half of the room is free. Those that the model hasn't seen yet go only if there is no other way.
constexpr size_t kMostImageBytes = 18 * 1024 * 1024;  // in Base64, of all images in a request
std::vector<const ToolResultMessage*> images_without_room(std::span<const Message> messages, const CompletionRequest& here);

// Finds the closest whitespace-insensitive match window for a failed `edit` target.
// Returns a formatted line-numbered hint (tabs shown as '→') or "" if nothing close exists.
std::string find_closest_match_hint(std::string_view file_content,
                                    std::string_view target,
                                    size_t max_lines = 12);

// Fast lexical outline & symbol extraction for `read(outline=true)` / `read(symbol="...")`.
std::string extract_file_outline(std::string_view path,
                                 const std::vector<std::string>& lines,
                                 size_t max_entries = 120);
Result<std::string> extract_file_symbol(std::string_view path,
                                        const std::vector<std::string>& lines,
                                        std::string_view symbol,
                                        size_t max_lines = 150);

struct UnifiedDiffOptions {
    size_t context_lines = 2;
    size_t max_changed_lines_per_side = 80;
    size_t max_output_bytes = 4096;  // Hard cap for harness-note injection; 0 = unlimited
};

// Produces a compact unified diff. Empty return when texts are identical
// (or differ only in trailing '\r' line endings).
std::string build_unified_diff(std::string_view display_path,
                               std::string_view old_text,
                               std::string_view new_text,
                               const UnifiedDiffOptions& opts = {});

struct StaleReadDelta {
    std::string abs_path;
    std::string unified_diff;  // empty if too large, binary, or no snapshot stored
    bool snapshot_available = false;
    bool truncated = false;
    bool deleted = false;
    bool line_endings_only = false;
};

// Formats a list of stale-read deltas into a compact, anti-spoofing-sanitized note body
// (ready to be passed into wrap_harness_note(session_tag, "note", body)).
std::string format_stale_read_deltas_note(const std::vector<StaleReadDelta>& deltas,
                                          std::string_view session_tag);

struct FileStamp {
    int64_t size = -1;
    int64_t mtime_ns = 0;
    int64_t ctime_ns = 0;
    uint64_t ino = 0;
    uint64_t dev = 0;
    bool valid = false;

    bool operator==(const FileStamp& o) const {
        return valid == o.valid && size == o.size && mtime_ns == o.mtime_ns &&
               ctime_ns == o.ctime_ns && ino == o.ino && dev == o.dev;
    }
    bool operator!=(const FileStamp& o) const { return !(*this == o); }
};

// What stat() says about a regular file. Not valid for anything else.
FileStamp to_file_stamp(const struct stat& st);
FileStamp stat_file_stamp(const std::string& abs_path);

// Tracks read files for write-before-read safety, repeated-read dedup, and external stale-read warnings.
class ReadLedger {
public:
    static constexpr size_t kMaxSnapshotFileBytes = 512 * 1024;
    static constexpr size_t kMaxLedgerCompressedBytes = 4 * 1024 * 1024;

    void record_read(const std::string& abs_path,
                     const FileStamp& stamp,
                     const std::string& content_sha256,
                     size_t start_line,
                     size_t end_line,
                     size_t total_lines,
                     std::string_view full_content = {});

    // Returns true if this exact range was already shown for the unchanged file
    // (unless the model asks twice in a row, in which case it returns false so it can re-view).
    // `content_sha256` may be empty if only a part of the file has been read.
    bool check_and_mark_repeated_read(const std::string& abs_path,
                                      const FileStamp& stamp,
                                      const std::string& content_sha256,
                                      size_t start_line,
                                      size_t end_line);

    // Guards `write` against silently overwriting an unread or externally-modified non-empty file.
    Status check_write_allowed(const std::string& abs_path) const;

    // Updates stamp/hash/snapshot after Proteus's own write/edit so it won't trigger a stale-read warning.
    // For an edit, pass the old content: the model knows the whole new file only if it knew the old one.
    // Without it, the model supplied all of the new content.
    void record_harness_write(const std::string& abs_path, const std::string& new_content,
                              const std::string* old_content = nullptr);

    // Legacy wrapper returning stale file paths only. Always invalidates full_read/snapshot
    // without crediting diffs, since callers receive only paths and not diff contents.
    std::vector<std::string> detect_stale_reads();

    // Returns stale entries with compact unified diffs against the last-observed snapshot.
    // Updates each entry's snapshot to the newly observed content ONLY when full diff was emitted
    // cleanly (never on truncated/missing snapshots, so write-before-read safety remains strict).
    // There is no diff of a file for which `may_show` says no.
    std::vector<StaleReadDelta> detect_stale_read_deltas(const UnifiedDiffOptions& opts = {},
                                                         size_t max_total_bytes = 8192,
                                                         const std::function<bool(const std::string& path)>& may_show = {});

    // Snapshot memory accounting helpers.
    size_t compressed_snapshot_bytes() const;
    size_t snapshot_count() const;

    // Removes a single file entry (used before retrying a torn parallel read).
    void forget(const std::string& abs_path);

    // Clears in-context line ranges after `fold_aged_tool_results()` evicts a prior read,
    // so subsequent reads are never falsely deduplicated as "already in context" while
    // preserving stamp/sha256/snapshot for write-before-read and stale-read diff safety.
    void forget_ranges(const std::string& abs_path);

    // Resets full-read overwrite eligibility and frees compressed snapshots after compaction.
    void on_compact();
    void clear();

private:
    struct CompressedSnapshot {
        std::vector<uint8_t> deflated;  // raw DEFLATE via tdefl_compress_mem_to_heap
        size_t raw_size = 0;            // original byte length (for inflation sanity cap)
        bool valid = false;
    };

    struct Entry {
        FileStamp stamp;
        std::string sha256;
        bool full_read = false;
        size_t total_lines = 0;
        std::vector<std::pair<size_t, size_t>> ranges;  // inclusive 1-based line ranges
        size_t last_start = 0;
        size_t last_end = 0;
        bool last_was_deduped = false;
        FileStamp reported_stale_stamp;
        bool reported_deleted = false;
        CompressedSnapshot snapshot;
        uint64_t last_access_seq = 0;
    };

    std::vector<StaleReadDelta> detect_stale_read_deltas_impl(const UnifiedDiffOptions& opts,
                                                              size_t max_total_bytes,
                                                              bool credit_clean_diffs,
                                                              const std::function<bool(const std::string& path)>& may_show);
    void clear_entry_snapshot_locked(Entry& e);
    void set_entry_snapshot_locked(Entry& e, std::string_view content);
    void evict_snapshots_lru_locked();

    mutable std::mutex mu_;
    std::map<std::string, Entry> entries_;
    size_t total_compressed_bytes_ = 0;
    uint64_t access_seq_ = 0;
};

struct SyntaxCheckOutcome {
    bool ran = false;
    bool passed = true;
    std::string checker;
    std::string diagnostic;
};

// Deterministic parse-only post-edit syntax checker (only emits notes on failure or clearing a failure).
class SyntaxChecker {
public:
    SyntaxCheckOutcome check_file(const std::string& workspace_dir, const std::string& abs_path);

    // Runs check_file and returns a concise note ONLY on failure or when clearing a prior failure.
    // The details can quote the file, so the note has them only if `may_show`.
    std::string check_and_format_note(const std::string& workspace_dir, const std::string& abs_path, bool may_show = true);

    void clear();

private:
    std::vector<std::string> lookup_compile_flags(const std::string& workspace_dir,
                                                  const std::string& abs_path);

    std::mutex mu_;
    std::map<std::string, std::string> active_failures_;  // abs_path -> last failing checker
    // Cached compile_commands.json per workspace
    std::string cached_cdb_path_;
    FileStamp cached_cdb_stamp_;
    std::map<std::string, std::vector<std::string>> cached_cdb_flags_;
};

// Builds a sanitized child environment array (removing LLM provider API keys unless in PROTEUS_PASS_KEYS).
std::vector<std::string> build_sanitized_env_storage(
    const std::map<std::string, std::string>& extra_env = {});

}  // namespace proteus
