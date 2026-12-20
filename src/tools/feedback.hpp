#pragma once

#include "core/result.hpp"

#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace proteus {

struct Message;  // forward decl from llm/provider.hpp

// Generates a random 8-hex-char per-session nonce to prevent prompt-injection tag spoofing.
std::string generate_session_tag();
std::string wrap_harness_note(std::string_view tag, std::string_view kind, std::string_view body);
std::string strip_spoofed_tags(std::string_view text, std::string_view tag);

// Cleans ANSI/OSC escape sequences, resolves '\r' progress redraws, and folds 3+ repeated lines.
std::string clean_terminal_output(std::string_view raw);

// If cleaned output exceeds max_chars, saves full text to a private log file in spill_dir
// and returns head + notable error/warning/test lines + tail + file path pointer.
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
};

// Rough token estimate across messages (text + thinking + tool calls + tool results).
int64_t estimate_messages_tokens(const std::vector<Message>& messages);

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

struct FileStamp {
    int64_t size = -1;
    int64_t mtime_sec = 0;
    int64_t ctime_sec = 0;
    uint64_t ino = 0;
    uint64_t dev = 0;
    bool valid = false;

    bool operator==(const FileStamp& o) const {
        return valid == o.valid && size == o.size && mtime_sec == o.mtime_sec &&
               ctime_sec == o.ctime_sec && ino == o.ino && dev == o.dev;
    }
    bool operator!=(const FileStamp& o) const { return !(*this == o); }
};

FileStamp stat_file_stamp(const std::string& abs_path);

// Tracks read files for write-before-read safety, repeated-read dedup, and external stale-read warnings.
class ReadLedger {
public:
    void record_read(const std::string& abs_path,
                     const FileStamp& stamp,
                     const std::string& content_sha256,
                     size_t start_line,
                     size_t end_line,
                     size_t total_lines);

    // Returns true if this exact range was already shown for the unchanged file
    // (unless the model asks twice in a row, in which case it returns false so it can re-view).
    bool check_and_mark_repeated_read(const std::string& abs_path,
                                      const FileStamp& stamp,
                                      size_t start_line,
                                      size_t end_line);

    // Guards `write` against silently overwriting an unread or externally-modified non-empty file.
    Status check_write_allowed(const std::string& abs_path) const;

    // Updates stamp/hash after Proteus's own write/edit so it won't trigger a stale-read warning.
    void record_harness_write(const std::string& abs_path, const std::string& new_content);

    // Returns paths read earlier that were modified externally since last observation.
    std::vector<std::string> detect_stale_reads();

    // Removes a single file entry (used before retrying a torn parallel read).
    void forget(const std::string& abs_path);

    // Resets full-read overwrite eligibility after compaction.
    void on_compact();
    void clear();

private:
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
    };

    mutable std::mutex mu_;
    std::map<std::string, Entry> entries_;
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
    std::string check_and_format_note(const std::string& workspace_dir, const std::string& abs_path);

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
