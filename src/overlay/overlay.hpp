#pragma once

#include "core/result.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace proteus {

enum class Layer {
    Zip,
    User,
    Project,
    Explicit,
};

const char* layer_name(Layer layer);

enum class OverlayLock {
    None,
    Project,
    All,
};

const char* overlay_lock_name(OverlayLock lock);
Result<OverlayLock> parse_overlay_lock(std::string_view sv);

struct ApparatusManifest {
    int schema_version = 1;
    std::string name;
    std::string version;
    std::string description;
    std::string banner;
    std::string base_proteus_version;
    std::string built_at;
    bool read_only = false;
    bool lock_yolo = false;
    bool lock_mode = false;
    OverlayLock lock_overlay = OverlayLock::None;
    std::string default_mode;
    bool default_print = false;
    std::vector<std::string> disabled_tools;
    bool embedded_mcp_cache = false;
    std::string policy_sha256;
    std::map<std::string, std::string> entries_sha256;
};

Result<ApparatusManifest> parse_apparatus_manifest(std::string_view json_str);

struct PlatformInfo {
    std::string os_name;
    std::string arch_name;
    std::string exe_path;
    bool has_zip_fs = false;
};

struct OverlayFile {
    std::string content;
    std::string resolved_path;
    Layer layer = Layer::Zip;
};

struct Skill {
    std::string name;
    std::string description;
    std::string version;
    std::string body;
    std::string skill_md_path;
    std::string dir_path;
    Layer layer = Layer::Zip;
    std::vector<std::string> companion_files;
};

// What settings come from, by their names in config.json: a file, an option such as "--model", or a variable. A setting
// that isn't in here has its default.
using SettingSources = std::map<std::string, std::string>;

struct ProviderConfig {
    std::string base_url;
    std::string model;
    std::string effort;             // Optional default reasoning effort for this provider
    std::string api_key_env;
    std::string api_key;
    std::string api_key_from;       // where the key comes from, if not from config.json: "--api-key" or "--header"
    std::string api_mode;           // "chat", "responses" or "anthropic"; "" and "auto": see choose_api()
    std::string auth_mode;          // "api_key", "aws_sigv4", "copilot" (optional override)
    std::string aws_profile;        // AWS CLI profile for bedrock-mantle
    std::string aws_region;         // AWS region (e.g. "us-east-1")
    std::string aws_service;        // AWS SigV4 service (default "bedrock-mantle")
    std::string enterprise_domain;  // Optional GitHub Enterprise domain for copilot
    std::map<std::string, std::string> headers;  // Extra HTTP headers (e.g. OpenAI-Project)
    int64_t context_window = 0;     // In tokens; 0: the one from AppConfig
    int max_tokens = 0;             // Output limit; 0: the one from AppConfig
    SettingSources from;            // each header has an entry of its own: "headers.OpenAI-Project"
};

struct AppConfig {
    std::string default_provider = "openai";
    std::string default_effort;
    int max_turns = -1;  // -1 = unset (default 0 = unlimited); >0 caps turns
    int64_t context_window = 0;     // 0: what suits the model
    int max_tokens = 0;             // output limit; 0: what suits the model
    int auto_compact_percent = 85;
    int64_t shell_timeout_ms = 120000;
    std::string shell;  // "", "auto", "gash", "bash", "powershell", "pwsh", "nu", "cmd", or explicit path
    bool enable_meter = true;
    bool finish_gate = false;
    std::string verify_script_path;
    int max_verify_retries = 2;       // clamped 0..5
    bool verify_fail_closed = false;
    bool notifications = true;        // of the terminal interface
    std::map<std::string, ProviderConfig> providers;
    SettingSources from;
    std::vector<std::string> notices;   // for the user: settings of the project that don't take effect
    std::vector<std::string> mistakes;  // for the user: what is wrong in a config.json, and where
};

// What is wrong in this config.json, as in AppConfig::mistakes. path is what messages call the file.
std::vector<std::string> config_mistakes(const std::string& path, const std::string& json);

// Makes the source of a setting in `to` the same as in `from`.
void copy_source(const std::string& name, const SettingSources& from, SettingSources& to);

// `settings` with everything that `changes` has.
ProviderConfig with_changes(ProviderConfig settings, const ProviderConfig& changes);

// The settings of a provider. A name without an entry, such as "openai-responses", has those of the
// built-in provider behind it.
ProviderConfig provider_entry(const AppConfig& cfg, const std::string& name);

PlatformInfo get_platform_info();

// Out-of-line string-vector sort helper to avoid duplicating libc++ introsort across TUs.
void sort_strings(std::vector<std::string>& v);

// Parses a SKILL.md string (YAML frontmatter delimited by --- + markdown body).
Result<Skill> parse_skill_markdown(std::string_view content,
                                   std::string_view fallback_name,
                                   std::string_view skill_md_path,
                                   std::string_view dir_path,
                                   Layer layer);

// Where the project layer's files come from.
enum class ProjectSource {
    Disk,      // Read when needed: the user's own ~/.proteus, or roots given by code.
    Withheld,  // Left out until the user trusts the project. Its skills still load: they are text.
    Snapshot,  // The copy that was read when the user's answer was checked.
};

class OverlayFS {
public:
    // Auto-discovers /zip, user config dir, and project .proteus dir (walking up from cwd).
    // A project folder other than ~/.proteus starts out withheld; see security/project_trust.hpp.
    static OverlayFS create_default(std::string_view cwd_override = "");

    // Custom roots (useful for unit tests).
    OverlayFS(std::string zip_root, std::string user_root, std::string project_root);

    const std::string& zip_root() const { return zip_root_; }
    const std::string& user_root() const;
    const std::string& project_root() const;
    const std::string& raw_user_root() const { return user_root_; }
    const std::string& raw_project_root() const { return project_root_; }
    // Where the project's skills load from, also while the rest is withheld.
    const std::string& project_skills_root() const;
    // Root folder of one layer, empty when the layer is absent, locked or withheld.
    const std::string& layer_root(Layer layer) const;

    ProjectSource project_source() const { return project_source_; }
    // True when the project search found the user's own ~/.proteus.
    bool project_is_home() const { return project_is_home_; }
    // Leaves the project folder out, except for its skills.
    void withhold_project() {
        project_source_ = ProjectSource::Withheld;
        project_trusted_ = false;
    }
    // Uses this copy of the project's files (path below .proteus -> content) instead of the disk.
    // Without trust there is nothing in it, and the project's skills still replace no others.
    // `unread` has the files that are there, too, but couldn't be read.
    void use_project_snapshot(const std::map<std::string, std::string>& files, bool trusted = true,
                              const std::set<std::string>& unread = {});
    // Keeps the copy in step with a file that Proteus itself saved, or removed (no content).
    void update_project_snapshot(const std::string& rel_path,
                                 std::optional<std::string> content) const;

    OverlayLock lock_mode() const { return lock_mode_; }
    bool overlay_locked() const { return lock_mode_ != OverlayLock::None; }
    void set_lock_mode(OverlayLock mode) { lock_mode_ = mode; }

    const std::optional<ApparatusManifest>& apparatus_manifest() const { return apparatus_; }
    bool has_apparatus() const { return apparatus_.has_value() && !apparatus_->name.empty(); }

    // Reads a file directly from disk or /zip/... The error is kErrNoFile if there is none.
    static Result<std::string> read_raw_file(const std::string& path);

    // Reads a file strictly from the /zip/ layer (ignores user and project overrides).
    Result<std::string> read_zip_file(std::string_view rel_path) const;

    // Reads one file, or lists the names in one folder (sorted), of a single layer. If the layer doesn't have the file,
    // the error is kErrNoFile. A link that leads nowhere is a file that can't be read.
    Result<std::string> read_layer_file(Layer layer, std::string_view rel_path) const;
    // The names of the files and folders in a folder of this layer. If it is there but can't be read, `problem` says why.
    std::vector<std::string> list_layer_files(Layer layer, std::string_view rel_dir, std::string* problem = nullptr) const;

    // Resolves rel_path with precedence: Project -> User -> Zip.
    Result<OverlayFile> read_overlay_file(std::string_view rel_path) const;

    // Resolves CA bundle: explicit override -> SSL_CERT_FILE env -> overlay certs/cacert.pem. If the file in
    // SSL_CERT_FILE can't be read, `notice` gets a sentence about it for the user.
    Result<OverlayFile> load_ca_bundle(std::string_view explicit_path = "", std::string* notice = nullptr) const;

    // Discovers & merges skills across Zip -> User -> Project (higher layer overrides by name, except
    // that a project's skills override nothing until the project is trusted).
    std::vector<Skill> list_skills() const;

    // Loads & deep-merges config.json across Zip -> User -> Project.
    // Every provider entry in it is complete: the settings that a request will use.
    Result<AppConfig> load_config() const;
    // Only what config.json says in these layers. Everything else is empty. An error if one of them can't be read or isn't
    // valid JSON.
    Result<AppConfig> written_config(const std::vector<Layer>& layers) const;
    // The name and the default model of a program that was packed with its own, or "" for the usual Proteus.
    std::string packed_defaults() const;

    // Discovers hierarchical AGENTS.md / CLAUDE.md files:
    //   user global (~/.proteus/AGENTS.md) + git root down to workspace_dir (32KB/file, 64KB total).
    // Of the project's files, only those for which `may_read` says yes.
    using MayRead = std::function<bool(const std::string& path)>;
    std::vector<OverlayFile> load_instruction_files(const std::string& workspace_dir, const MayRead& may_read = {}) const;

    // Lazy-loads AGENTS.md / CLAUDE.md in subdirectories deeper than workspace_dir when a file is touched.
    std::vector<OverlayFile> find_subdir_instruction_files(
        const std::string& workspace_dir,
        const std::string& touched_path,
        std::set<std::string>& already_loaded_dirs,
        const MayRead& may_read = {}) const;

private:
    std::string zip_root_;
    std::string user_root_;
    std::string project_root_;
    std::string empty_root_;
    OverlayLock lock_mode_ = OverlayLock::None;
    std::optional<ApparatusManifest> apparatus_;

    struct Snapshot {
        struct File {
            std::string path;
            std::string content;
        };
        std::mutex mu;
        std::map<std::string, File> files;  // keyed by overlay_file_key(path)
        std::map<std::string, std::string> unread;  // the same keys -> path
    };
    ProjectSource project_source_ = ProjectSource::Disk;
    bool project_trusted_ = true;
    bool project_is_home_ = false;
    std::shared_ptr<Snapshot> snapshot_;

    void load_apparatus_from_zip();

    void scan_skills_in_layer(const std::string& root,
                              Layer layer,
                              std::map<std::string, Skill>& out) const;
};

}  // namespace proteus
