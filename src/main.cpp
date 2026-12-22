#include "core/agent_loop.hpp"
#include "core/replay.hpp"
#include "core/result.hpp"
#include "core/json_compact.hpp"
#include "core/piped_input.hpp"
#include "core/process_util.hpp"
#include "core/saved_sessions.hpp"
#include "core/sessions.hpp"
#include "core/utf8.hpp"
#include "core/version.hpp"
#include "core/win_process.hpp"
#include "hooks/hooks.hpp"
#include "hooks/zero_ape.hpp"
#include "js/code_mode.hpp"
#include "js/promoted_tools.hpp"
#include "llm/provider.hpp"
#include "llm/provider_auth.hpp"
#include "mcp/mcp_client.hpp"
#include "mcp/mcp_server.hpp"
#include "net/http_client.hpp"
#include "net/proxy.hpp"
#include "overlay/overlay.hpp"
#include "pack/pack.hpp"
#include "security/permissions.hpp"
#include "security/project_trust.hpp"
#include "store/store.hpp"
#include "tools/tools.hpp"
#include "tui/editor.hpp"
#include "tui/trust_prompt.hpp"
#include "tui/tui_app.hpp"

#include <algorithm>
#include <csignal>
#include <cstdint>
#include <yyjson.h>
#include <cstdio>
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

// Release builds compile with -fno-exceptions -fno-rtti; prevent Cosmopolitan's
// libcxx/libcxxabi from pulling ~260 KB of Itanium C++ demangler + DWARF unwinder.
#if defined(__COSMOPOLITAN__) && defined(NDEBUG)
extern "C" {
int __demangle(char*, const char*, size_t) noexcept { return -1; }
char* __cxa_demangle(const char*, char*, size_t*, int* status) {
    if (status) *status = -1;
    return nullptr;
}
int __gxx_personality_v0() { _Exit(134); }
void* __cxa_allocate_exception(size_t) { _Exit(134); }
void __cxa_free_exception(void*) {}
[[noreturn]] void __cxa_throw(void*, void*, void (*)(void*)) { _Exit(134); }
void* __cxa_begin_catch(void*) { _Exit(134); }
void __cxa_end_catch() {}
void __cxa_rethrow() { _Exit(134); }
void* __cxa_init_primary_exception(void*, void*, void (*)(void*)) { _Exit(134); }
void* __cxa_current_primary_exception() { return nullptr; }
void __cxa_increment_exception_refcount(void*) {}
void __cxa_decrement_exception_refcount(void*) {}
void __cxa_rethrow_primary_exception(void*) { _Exit(134); }
bool __cxa_uncaught_exception() { return false; }
int __cxa_uncaught_exceptions() { return 0; }
void _Unwind_Resume(void*) { _Exit(134); }
}  // extern "C"
namespace std {
[[noreturn]] void terminate() noexcept { _Exit(134); }
terminate_handler get_terminate() noexcept { return nullptr; }
terminate_handler set_terminate(terminate_handler) noexcept { return nullptr; }
new_handler get_new_handler() noexcept { return nullptr; }
new_handler set_new_handler(new_handler) noexcept { return nullptr; }
}  // namespace std
#endif

namespace {

using proteus::kVersion;

std::string get_cwd_str() {
    char buf[4096]{};
    if (getcwd(buf, sizeof(buf)) != nullptr) return proteus::normalize_slashes(buf);
    return ".";
}

// The database holds permission rules and logins, so it never comes from a project's folder.
std::string default_db_path(const proteus::OverlayFS& overlay) {
    if (!overlay.raw_user_root().empty()) {
        return proteus::join_path(overlay.raw_user_root(), "state.db");
    }
    return ":memory:";
}

// Opens the database, and returns whether Proteus can go on. One that the user has named has to work. If
// the usual one doesn't, nothing is saved.
bool open_database(proteus::Store& store, const std::string& path, bool named) {
    const auto opened = store.open(path, [] { std::fputs("Another program is using the database. Waiting for it...\n", stderr); });
    if (opened.ok()) return true;
    std::fprintf(stderr, "%s: Can't open the database %s: %s\n%s", named ? "Error" : "Warning",
                 proteus::native_path(path).c_str(), opened.error->message.c_str(),
                 named ? "" : "Nothing is saved after this run.\n");
    return !named;
}

void print_usage() {
    std::fprintf(
        stdout,
        "Proteus %s — Universal APE Agent Harness\n\n"
        "Usage:\n"
        "  proteus.com [opts]                           Launch interactive TUI (default on TTY)\n"
        "  proteus.com --tui [opts]                     Explicitly launch alternate-screen TUI\n"
        "  proteus.com --info                           Show platform, /zip/ overlay, certs, skills, hooks, MCPs\n"
        "  proteus.com --skills                         List merged skills across /zip/, user, and project\n"
        "  proteus.com --show-skill <name>              Print a skill's full content and metadata\n"
        "  proteus.com --sessions                       List saved sessions, those of this folder first\n"
        "  proteus.com sessions prune [--older-than <days>] [--yes]  Delete sessions that are no longer used (30 days)\n"
        "  proteus.com --audit <session_id>             Show tool & Code Mode audit log for a session\n"
        "  proteus.com --probe-https <url>              Verify TLS (mbedTLS + /zip/certs/cacert.pem)\n"
        "  proteus.com --print <prompt | -> [opts]      Run agentic turn (tools + Code Mode + hooks + MCPs)\n"
        "  <command> | proteus.com --print <prompt>     The same, with the output of the command after the prompt\n"
        "  proteus.com --chat [opts]                    Lightweight line-mode REPL (/compact, /status, plugins)\n"
        "  proteus.com pack [pack-opts] -o <out.com>    Mint a customized standalone universal APE binary\n"
        "  proteus.com hook <inspect|verify|patch> ...  Inspect, verify, or mint zero-ape hook binaries\n"
        "  proteus.com models [provider]                List available models from a provider (/models)\n"
        "  proteus.com mcp <list|tools|resources|read-resource|prompts|call|dump-schemas> ...\n"
        "  proteus.com serve-mcp [serve-opts]           Run stdio MCP server exposing native tools\n"
        "  proteus.com watch [watch-opts] [opts]        Run daemonless foreground reactive loop\n"
        "  proteus.com trust [path] | --list | --remove [path]  Allow a project's .proteus folder\n"
        "  proteus.com auth <copilot|server> | auth logout <copilot|server>\n\n"
        "Pack options:\n"
        "  --source <ape>             Source APE binary (defaults to running proteus.com)\n"
        "  --manifest <spec.json>     Declarative Apparatus build recipe (CLI flags override)\n"
        "  --add-skill <dir|SKILL.md> Bundle a skill into /zip/skills/ (repeatable)\n"
        "  --add-hook <file>          Bundle a .js/.ts plugin or hooks.json into /zip/ (repeatable)\n"
        "  --add-mcp <mcp.json>       Bundle default /zip/mcp.json\n"
        "  --set-prompt <system.md>   Override bundled /zip/prompts/system.md\n"
        "  --set-config <config.json> Override bundled /zip/config.json\n"
        "  --add-file <src:dest>      Bundle an arbitrary file into /zip/<dest> (repeatable)\n"
        "  --apparatus-name <name>    Set /zip/apparatus.json name\n"
        "  --apparatus-version <ver>  Set /zip/apparatus.json version\n"
        "  --apparatus-description <t> Set /zip/apparatus.json description\n"
        "  --apparatus-banner <text>  Custom startup/--info banner text\n"
        "  --lock-policy <policy.json> Embed locked /zip/policy.json rules\n"
        "  --read-only                Disable write/edit & enforce readonly shell (locks yolo)\n"
        "  --lock-yolo                Forbid --yolo, --mode yolo, and /mode yolo\n"
        "  --lock-mode                Forbid downgrading approval mode below locked policy\n"
        "  --lock-overlay <none|project|all> Restrict user/project overlay overrides\n"
        "  --default-mode <ask|auto|yolo>    Default runtime approval mode\n"
        "  --default-print            Default to headless print mode when given a prompt\n"
        "  --disable-tool <name>      Disable a tool in locked Apparatus policy (repeatable)\n"
        "  --embed-mcp-cache <json>   Embed credential-free /zip/mcp-schemas.json cache\n"
        "  --allow-secrets-unsafe     Bypass literal-secret preflight check when packing\n"
        "  --verify <file.com>        Inspect & verify Apparatus manifest, certs, and SHA-256\n"
        "  -o, --output <out.com>     Output standalone APE path\n\n"
        "Agent options:\n"
        "  --provider <anthropic|openai|openai-responses|gemini|bedrock-mantle|copilot>\n"
        "  --model <model>            --base-url <url>           --api-key <key>\n"
        "  --api-mode <auto|chat|responses|anthropic>\n"
        "  --aws-profile <profile>    --aws-region <region>      --enterprise <domain>\n"
        "  --header <Key:Value>       Extra HTTP header for LLM requests (repeatable)\n"
        "  --system <prompt>          --max-tokens <n>           --max-turns <n> (0=unlimited)\n"
        "  --context-window <n>       Override model context window size in tokens\n"
        "  --auto-compact-percent <n> Auto-compact threshold (0-100; 0 disables)\n"
        "  --no-meter                 Disable context window usage meter\n"
        "  --verify, --finish-gate    Enable finish gate / verify.ts pipeline before completing\n"
        "  --verify-script <path>     Explicit verify.ts/verify.js path (implies --verify)\n"
        "  --verify-retries <n>       Max verify pipeline retries (default: 2, range: 0-5)\n"
        "  --verify-fail-closed       Block completion if verify script throws or times out\n"
        "  --dry-run                  Preview edits in memory without modifying disk or running mutating shell/MCP\n"
        "  --replay <session_id>      Replay recorded SQLite session tool calls against current hooks & permissions\n"
        "  --replay-cassette <path>   Replay a JSONL cassette against current hooks & permissions\n"
        "  --export-cassette <session_id> -o <file.jsonl>  Export a session's tool audit log as a JSONL cassette\n"
        "  --fail-on-drift            Exit 1 if replay detects any permission/hook decision drift\n"
        "  --append-system-prompt-file <path>  Append file content to system prompt (repeatable)\n"
        "  --effort <off|minimal|low|medium|high|xhigh|max>  Set reasoning/thinking effort\n"
        "  --mode <auto|ask|yolo>     Approval mode (default: auto; --yolo aliases --mode yolo)\n"
        "  --shell <name|path>        Override shell (auto|gash|bash|powershell|pwsh|nu|cmd|path)\n"
        "  -i, --initial-prompt <p>   Launch interactive TUI and auto-submit an initial prompt\n"
        "  --image <path>             Attach an image file (PNG/JPEG/WebP/GIF; repeatable)\n"
        "  -C, --cwd <dir>            Change working directory before launching\n"
        "  --continue                 Go on with the last session of this folder (also with --print)\n"
        "  --resume [id]              Go on with a session; without an ID, choose it from a list (alias: --session <id>)\n"
        "  --session-id <id>          Start or resume a SQLite session with an explicit ID\n"
        "  --db <path>                Override SQLite DB path (default: ~/.proteus/state.db)\n"
        "  --mcp-config <path>        Load additional mcp.json file\n"
        "  --strict-mcp-config        Load only --mcp-config (ignore user/project/zip mcp.json)\n"
        "  --hooks-config <path>      Load explicit hooks.json file (repeatable)\n"
        "  --trust-project            Use this project's .proteus folder for this run (see: proteus trust)\n"
        "  --disable-tool <name>      Disable a built-in tool such as subagent (repeatable)\n"
        "  --no-tools / --no-mcp      Disable tools or skip MCP connection\n"
        "  --no-feedback              Disable post-edit syntax checks, read ledger & result folding\n"
        "  --no-instructions          Disable AGENTS.md / CLAUDE.md discovery\n"
        "  --yolo                     Auto-approve Ask permissions (explicit Deny & Deny hooks still block)\n"
        "  --sandbox                  Enable opt-in OS sandbox (pledge/unveil on Linux/OpenBSD)\n"
        "  --ca-bundle <path>         Override CA bundle (default: /zip/certs/cacert.pem)\n"
        "  --insecure                 Skip TLS cert verification (local dev only)\n"
        "  --output-format <text|jsonl>\n"
        "  --show-reasoning           Print reasoning/thinking deltas to stderr\n"
        "  --version                  Print version and exit\n",
        kVersion);
}

int cmd_pack(int argc, char** argv) {
    proteus::PackOptions cli_opts;
    std::string manifest_path;
    std::string verify_path;
    auto need = [&](int& i, const char* flag) -> std::string {
        if (i + 1 >= argc) {
            std::fprintf(stderr, "Error: %s requires a value\n", flag);
            std::exit(2);
        }
        return argv[++i];
    };
    for (int i = 2; i < argc; ++i) {
        std::string_view a(argv[i]);
        if (a == "-o" || a == "--output") cli_opts.output_path = need(i, "-o");
        else if (a == "--source") cli_opts.source_ape_path = need(i, "--source");
        else if (a == "--manifest") manifest_path = need(i, "--manifest");
        else if (a == "--verify" || a == "--verify-pack") verify_path = need(i, "--verify");
        else if (a == "--add-skill") cli_opts.add_skills.push_back(need(i, "--add-skill"));
        else if (a == "--add-hook") cli_opts.add_hooks.push_back(need(i, "--add-hook"));
        else if (a == "--add-mcp") cli_opts.add_mcp_json = need(i, "--add-mcp");
        else if (a == "--set-prompt") cli_opts.set_prompt_md = need(i, "--set-prompt");
        else if (a == "--set-config") cli_opts.set_config_json = need(i, "--set-config");
        else if (a == "--apparatus-name") cli_opts.apparatus_name = need(i, "--apparatus-name");
        else if (a == "--apparatus-version") cli_opts.apparatus_version = need(i, "--apparatus-version");
        else if (a == "--apparatus-description") cli_opts.apparatus_description = need(i, "--apparatus-description");
        else if (a == "--apparatus-banner") cli_opts.apparatus_banner = need(i, "--apparatus-banner");
        else if (a == "--lock-policy") cli_opts.lock_policy_json = need(i, "--lock-policy");
        else if (a == "--embed-mcp-cache") cli_opts.embed_mcp_cache_json = need(i, "--embed-mcp-cache");
        else if (a == "--lock-overlay") cli_opts.lock_overlay = need(i, "--lock-overlay");
        else if (a == "--default-mode") cli_opts.default_mode = need(i, "--default-mode");
        else if (a == "--default-print") cli_opts.default_print = true;
        else if (a == "--disable-tool") cli_opts.disable_tools.push_back(need(i, "--disable-tool"));
        else if (a == "--read-only") cli_opts.read_only = true;
        else if (a == "--lock-yolo") cli_opts.lock_yolo = true;
        else if (a == "--lock-mode") cli_opts.lock_mode = true;
        else if (a == "--allow-secrets-unsafe") cli_opts.allow_secrets_unsafe = true;
        else if (a == "--add-file") {
            std::string spec = need(i, "--add-file");
            // Split on last ':' (safe for Windows drive letters like C:\foo:bar/baz)
            size_t colon = spec.rfind(':');
            if (colon == std::string::npos || colon == 0 || colon + 1 >= spec.size()) {
                std::fprintf(stderr, "Error: --add-file expects <local_path>:<zip_dest_path>\n");
                return 2;
            }
            cli_opts.extra_files.emplace_back(spec.substr(0, colon), spec.substr(colon + 1));
        } else if (a == "-h" || a == "--help") {
            print_usage();
            return 0;
        } else {
            std::fprintf(stderr, "Unknown pack option: %s\n", argv[i]);
            return 2;
        }
    }

    if (!verify_path.empty()) {
        auto ins = proteus::inspect_ape_binary(verify_path);
        if (!ins.ok()) {
            std::fprintf(stderr, "Verify failed: %s\n", ins.error->message.c_str());
            return 1;
        }
        const auto& info = *ins.value;
        std::fprintf(stdout,
                     "APE Verification: %s\n"
                     "  Total size:   %zu bytes (%zu /zip/ entries)\n"
                     "  CA bundle:    %s (%zu bytes)\n"
                     "  Policy lock:  %s\n"
                     "  MCP schemas:  %s\n",
                     info.path.c_str(), info.total_bytes, info.total_entries,
                     info.has_ca_bundle ? "OK" : "MISSING", info.ca_bundle_bytes,
                     info.has_policy ? "present (/zip/policy.json)" : "none",
                     info.has_mcp_schemas ? "present (/zip/mcp-schemas.json)" : "none");
        if (info.has_apparatus) {
            const auto& m = info.apparatus;
            std::fprintf(stdout,
                         "  Apparatus:    %s %s\n"
                         "  Base Proteus: %s\n"
                         "  Overlay lock: %s\n"
                         "  Flags:        read_only=%s lock_yolo=%s lock_mode=%s default_print=%s\n",
                         m.name.empty() ? "(unnamed)" : m.name.c_str(),
                         m.version.c_str(),
                         m.base_proteus_version.c_str(),
                         proteus::overlay_lock_name(m.lock_overlay),
                         m.read_only ? "true" : "false",
                         m.lock_yolo ? "true" : "false",
                         m.lock_mode ? "true" : "false",
                         m.default_print ? "true" : "false");
            if (!m.description.empty()) {
                std::fprintf(stdout, "  Description:  %s\n", m.description.c_str());
            }
            if (!m.banner.empty()) {
                std::fprintf(stdout, "  Banner:       %s\n", m.banner.c_str());
            }
            if (!m.disabled_tools.empty()) {
                std::fprintf(stdout, "  Disabled:     ");
                for (size_t i = 0; i < m.disabled_tools.size(); ++i) {
                    std::fprintf(stdout, "%s%s", i ? ", " : "", m.disabled_tools[i].c_str());
                }
                std::fprintf(stdout, "\n");
            }
        } else {
            std::fprintf(stdout, "  Apparatus:    MISSING (no /zip/apparatus.json)\n");
        }
        std::fprintf(stdout, "  Skills:       %zu\n", info.skills.size());
        for (const auto& s : info.skills) std::fprintf(stdout, "    - %s\n", s.c_str());
        std::fprintf(stdout, "  Hooks:        %zu\n", info.hooks.size());
        for (const auto& h : info.hooks) std::fprintf(stdout, "    - %s\n", h.c_str());
        std::fprintf(stdout, "  SHA-256:      %s\n",
                     (info.has_apparatus && info.digests_valid)
                         ? "OK"
                         : (info.has_apparatus ? "MISMATCH" : "UNVERIFIED (missing manifest)"));
        for (const auto& mm : info.digest_mismatches) {
            std::fprintf(stderr, "  Digest error: %s\n", mm.c_str());
        }
        return (info.has_apparatus && info.has_ca_bundle && info.digests_valid) ? 0 : 1;
    }

    proteus::PackOptions opts = cli_opts;
    if (!manifest_path.empty()) {
        auto mres = proteus::load_pack_manifest_file(manifest_path);
        if (!mres.ok()) {
            std::fprintf(stderr, "Manifest error: %s\n", mres.error->message.c_str());
            return 1;
        }
        opts = std::move(*mres.value);
        // Apply CLI overrides on top of manifest values.
        if (!cli_opts.source_ape_path.empty()) opts.source_ape_path = cli_opts.source_ape_path;
        if (!cli_opts.output_path.empty()) opts.output_path = cli_opts.output_path;
        if (!cli_opts.add_mcp_json.empty()) opts.add_mcp_json = cli_opts.add_mcp_json;
        if (!cli_opts.set_prompt_md.empty()) opts.set_prompt_md = cli_opts.set_prompt_md;
        if (!cli_opts.set_config_json.empty()) opts.set_config_json = cli_opts.set_config_json;
        if (!cli_opts.apparatus_name.empty()) opts.apparatus_name = cli_opts.apparatus_name;
        if (!cli_opts.apparatus_version.empty()) opts.apparatus_version = cli_opts.apparatus_version;
        if (!cli_opts.apparatus_description.empty()) opts.apparatus_description = cli_opts.apparatus_description;
        if (!cli_opts.apparatus_banner.empty()) opts.apparatus_banner = cli_opts.apparatus_banner;
        if (!cli_opts.lock_policy_json.empty()) opts.lock_policy_json = cli_opts.lock_policy_json;
        if (!cli_opts.embed_mcp_cache_json.empty()) opts.embed_mcp_cache_json = cli_opts.embed_mcp_cache_json;
        if (!cli_opts.lock_overlay.empty()) opts.lock_overlay = cli_opts.lock_overlay;
        if (!cli_opts.default_mode.empty()) opts.default_mode = cli_opts.default_mode;
        if (cli_opts.default_print) opts.default_print = true;
        if (cli_opts.read_only) opts.read_only = true;
        if (cli_opts.lock_yolo) opts.lock_yolo = true;
        if (cli_opts.lock_mode) opts.lock_mode = true;
        if (cli_opts.allow_secrets_unsafe) opts.allow_secrets_unsafe = true;
        for (const auto& s : cli_opts.add_skills) opts.add_skills.push_back(s);
        for (const auto& h : cli_opts.add_hooks) opts.add_hooks.push_back(h);
        for (const auto& f : cli_opts.extra_files) opts.extra_files.push_back(f);
        for (const auto& dt : cli_opts.disable_tools) opts.disable_tools.push_back(dt);
    }

    if (opts.allow_secrets_unsafe) {
        std::fprintf(stderr, "Warning: --allow-secrets-unsafe enabled; skipping secret-leak guard.\n");
    }

    auto res = proteus::pack_ape_binary(opts);
    if (!res.ok()) {
        std::fprintf(stderr, "Pack failed: %s\n", res.error->message.c_str());
        return 1;
    }
    std::fprintf(stdout,
                 "Packed standalone APE: %s\n"
                 "  APE prefix:   %zu bytes\n"
                 "  Preserved:    %zu existing /zip/ entries\n"
                 "  Added/updated:%zu /zip/ entries\n"
                 "  Total size:   %zu bytes\n",
                 res.value->output_path.c_str(),
                 res.value->ape_prefix_bytes,
                 res.value->preserved_entries,
                 res.value->added_entries,
                 res.value->total_output_bytes);
    if (res.value->wrote_apparatus_manifest) {
        std::fprintf(stdout, "  Apparatus:    /zip/apparatus.json written\n");
        if (!res.value->policy_sha256.empty()) {
            std::fprintf(stdout, "  Policy SHA256:%s\n", res.value->policy_sha256.c_str());
        }
    }
    return 0;
}

// The setting `shell`, and where it comes from. --shell wins over PROTEUS_SHELL, which wins over config.json.
struct ShellSetting {
    std::string spec;
    const char* from;
};

ShellSetting shell_setting(const std::string& arg, const proteus::Result<proteus::AppConfig>& cfg) {
    if (!arg.empty()) return {arg, "--shell"};
    if (const char* env = std::getenv("PROTEUS_SHELL"); env && *env) return {env, "PROTEUS_SHELL"};
    return {cfg.ok() ? cfg.value->shell : std::string(), "config.json"};
}

// For modes that end by themselves: names what still runs in the background, because it is stopped now.
void warn_about_unfinished_tasks(const proteus::BackgroundTracker& tracker) {
    for (const auto& item : tracker.list_snapshots()) {
        if (item.kind == proteus::BgItemKind::Watcher || proteus::bg_state_is_terminal(item.state)) continue;
        std::fprintf(stderr, "Warning: Proteus ends and stops what still runs in the background: %s\n",
                     proteus::sanitize_terminal_preview(item.title).c_str());
    }
}

int cmd_info(const proteus::OverlayFS& overlay,
             const proteus::HookEngine& hooks,
             proteus::Store* store,
             const std::string& ca_override,
             const std::string& db_path,
             const std::string& mcp_cfg_path,
             bool strict_mcp,
             bool sandbox_enabled,
             const std::string& shell_override,
             const proteus::ProjectTrustResult& trust) {
    auto plat = proteus::get_platform_info();
    if (isatty(STDOUT_FILENO)) {
        std::fprintf(stdout,
                     "◢█\x1b[7;100m▎\x1b[0m███◣    \x1b[1mProteus %s\x1b[0m\n"
                     "██   ◥█◣   Platform:   %s/%s\n"
                     "██    \x1b[7;100m▁▁\x1b[0m   Executable: %s\n"
                     "\x1b[7;100m◢◤\x1b[0m█████◤   /zip/ VFS:  %s\n"
                     "\x1b[7;100m▔▔\x1b[0m         Sandbox:    %s\n"
                     "██         Code Mode:  QuickJS-NG (TS type-stripping, ephemeral sandbox)\n",
                     kVersion,
                     plat.os_name.c_str(), plat.arch_name.c_str(),
                     plat.exe_path.empty() ? "(unknown)" : plat.exe_path.c_str(),
                     plat.has_zip_fs ? "mounted" : "not mounted",
                     proteus::os_sandbox_label(sandbox_enabled));
    } else {
        std::fprintf(stdout, "Proteus %s\n", kVersion);
        std::fprintf(stdout, "  Platform:     %s/%s\n", plat.os_name.c_str(), plat.arch_name.c_str());
        std::fprintf(stdout, "  Executable:   %s\n",
                     plat.exe_path.empty() ? "(unknown)" : plat.exe_path.c_str());
        std::fprintf(stdout, "  /zip/ VFS:    %s\n", plat.has_zip_fs ? "mounted" : "not mounted");
        std::fprintf(stdout, "  Sandbox:      %s\n", proteus::os_sandbox_label(sandbox_enabled));
        std::fprintf(stdout, "  Code Mode:    QuickJS-NG (TS type-stripping, ephemeral sandbox)\n");
    }
    std::fprintf(stdout, "  TUI Engine:   Alternate-screen (DEC 2026 sync, Truecolor, libgrapheme, Kitty keys)\n");
    std::fprintf(stdout, "  SQLite DB:    %s\n", db_path.c_str());
    std::fprintf(stdout, "  Layers:\n");
    std::fprintf(stdout, "    [zip]       %s\n", overlay.zip_root().c_str());
    if (overlay.lock_mode() == proteus::OverlayLock::All) {
        std::fprintf(stdout, "    [user]      (locked/ignored by lock_overlay=all)\n");
    } else {
        std::fprintf(stdout, "    [user]      %s\n",
                     overlay.user_root().empty() ? "(none)" : overlay.user_root().c_str());
    }
    if (overlay.lock_mode() != proteus::OverlayLock::None) {
        std::fprintf(stdout, "    [proj]      (locked/ignored by lock_overlay=%s)\n",
                     proteus::overlay_lock_name(overlay.lock_mode()));
    } else {
        std::fprintf(stdout, "    [proj]      %s%s\n",
                     overlay.raw_project_root().empty() ? "(none)" : overlay.raw_project_root().c_str(),
                     trust.status.empty() ? "" : (" (" + trust.status + ")").c_str());
        if (!trust.skipped.empty()) {
            std::fprintf(stdout, "                Left out:");
            for (const auto& rel : trust.skipped) std::fprintf(stdout, " %s", rel.c_str());
            std::fprintf(stdout, "\n                Run 'proteus trust' to allow it, or pass --trust-project.\n");
        }
    }
    if (overlay.apparatus_manifest().has_value()) {
        const auto& am = *overlay.apparatus_manifest();
        std::fprintf(stdout, "  Apparatus:    %s%s%s\n",
                     am.name.empty() ? "(unnamed)" : am.name.c_str(),
                     am.version.empty() ? "" : (" " + am.version).c_str(),
                     am.description.empty() ? "" : (" — " + am.description).c_str());
        if (!am.banner.empty()) {
            std::fprintf(stdout, "  Banner:       %s\n", am.banner.c_str());
        }
        std::fprintf(stdout, "  Policy Lock:  read_only=%s lock_yolo=%s lock_mode=%s lock_overlay=%s\n",
                     am.read_only ? "true" : "false",
                     am.lock_yolo ? "true" : "false",
                     am.lock_mode ? "true" : "false",
                     proteus::overlay_lock_name(am.lock_overlay));
    }

    std::string ca_notice;
    auto ca = overlay.load_ca_bundle(ca_override, &ca_notice);
    if (ca.ok()) {
        std::fprintf(stdout, "  CA Bundle:    [%s] %s (%zu bytes)\n",
                     proteus::layer_name(ca.value->layer),
                     ca.value->resolved_path.c_str(),
                     ca.value->content.size());
    } else {
        std::fprintf(stdout, "  CA Bundle:    MISSING (%s)\n", ca.error->message.c_str());
    }
    if (!ca_notice.empty()) std::fprintf(stdout, "                %s\n", ca_notice.c_str());

    std::string proxies;
    for (const auto& line : proteus::ProxySettings::from_environment().describe()) {
        proxies += (proxies.empty() ? "" : "\n                ") + line;
    }
    std::fprintf(stdout, "  Proxy:        %s\n", proxies.empty() ? "(none)" : proxies.c_str());

    auto sys = overlay.read_overlay_file("prompts/system.md");
    if (sys.ok()) {
        std::fprintf(stdout, "  System Prompt:[%s] %s (%zu bytes)\n",
                     proteus::layer_name(sys.value->layer),
                     sys.value->resolved_path.c_str(),
                     sys.value->content.size());
    }

    auto insts = overlay.load_instruction_files(get_cwd_str());
    std::fprintf(stdout, "  Instructions: %zu AGENTS.md/CLAUDE.md file(s)\n", insts.size());
    for (const auto& inst : insts) {
        std::fprintf(stdout, "    - [%s] %s (%zu bytes)\n",
                     proteus::layer_name(inst.layer),
                     inst.resolved_path.c_str(),
                     inst.content.size());
    }

    auto skills = overlay.list_skills();
    std::fprintf(stdout, "  Skills:       %zu discovered\n", skills.size());
    for (const auto& s : skills) {
        std::fprintf(stdout, "    - %-18s [%s] %s\n",
                     s.name.c_str(),
                     proteus::layer_name(s.layer),
                     s.description.c_str());
    }

    std::set<std::string> reserved_ptools;
    for (const auto& bs : proteus::builtin_tool_specs("")) reserved_ptools.insert(bs.name);
    for (const auto& cs : proteus::code_mode_tool_specs()) reserved_ptools.insert(cs.name);
    reserved_ptools.insert("update_steps");
    reserved_ptools.insert("subagent");
    reserved_ptools.insert("mcp_read_resource");
    for (const auto& ps : hooks.plugin_tool_specs()) reserved_ptools.insert(ps.name);
    proteus::PromotedToolRegistry ptools;
    (void)ptools.reload(overlay, store, "", reserved_ptools, get_cwd_str());
    auto promoted = ptools.list();
    std::fprintf(stdout, "  Promoted:     %zu micro-tool(s)\n", promoted.size());
    for (const auto& pt : promoted) {
        const char* scope_lbl = pt.file_path.empty()
                                    ? "session"
                                    : (pt.layer == proteus::Layer::Project ? "project"
                                                                           : proteus::layer_name(pt.layer));
        std::fprintf(stdout, "    - %-18s [%s v%d %s] %s\n",
                     pt.name.c_str(),
                     scope_lbl,
                     pt.version,
                     pt.expose.c_str(),
                     proteus::sanitize_terminal_preview(pt.description).c_str());
    }

    auto plugins = hooks.loaded_plugins();
    std::fprintf(stdout, "  Hooks/Plugins:%zu JS/TS plugin(s), %zu shell hook(s)\n",
                 plugins.size(), hooks.shell_hook_count());
    for (const auto& p : plugins) {
        std::fprintf(stdout, "    - %-18s [%s] %s\n",
                     p.name.c_str(), proteus::layer_name(p.layer), p.path.c_str());
    }
    auto slots = hooks.status_slots();
    if (!slots.empty()) {
        std::fprintf(stdout, "  Status Slots:\n");
        for (const auto& [k, v] : slots) {
            std::fprintf(stdout, "    - %s: %s\n", k.c_str(), v.c_str());
        }
    }

    auto mcps = proteus::load_mcp_configs(overlay, mcp_cfg_path, strict_mcp);
    if (mcps.ok()) {
        std::fprintf(stdout, "  MCP Servers:  %zu configured\n", mcps.value->size());
        for (const auto& [name, m] : *mcps.value) {
            std::fprintf(stdout, "    - %-18s [%-5s %s] %s%s\n",
                         name.c_str(),
                         m.transport == proteus::McpTransportKind::Stdio ? "stdio" : "http",
                         m.expose.c_str(),
                         m.transport == proteus::McpTransportKind::Stdio ? m.command.c_str()
                                                                         : m.url.c_str(),
                         m.disabled ? " (disabled)" : "");
        }
    }

    auto cfg = overlay.load_config();
    {
        const ShellSetting setting = shell_setting(shell_override, cfg);
        const proteus::ToolShell shell = proteus::pick_tool_shell(setting.spec);
        std::fprintf(stdout, "  Shell:        %s [%s]\n",
                     proteus::resolve_shell_spec(shell.spec).display_label.c_str(),
                     shell.why.empty() ? setting.from : shell.why.c_str());
        if (shell.spec != setting.spec) {
            std::fprintf(stdout, "  Hook Shell:   %s\n",
                         proteus::resolve_shell_spec(setting.spec).display_label.c_str());
        }
    }
    if (cfg.ok()) {
        if (!cfg.value->default_effort.empty()) {
            std::fprintf(stdout, "  Providers (default: %s, effort: %s):\n",
                         cfg.value->default_provider.c_str(),
                         cfg.value->default_effort.c_str());
        } else {
            std::fprintf(stdout, "  Providers (default: %s):\n", cfg.value->default_provider.c_str());
        }
        if (const auto last = store ? proteus::last_choice(*store, overlay) : proteus::ModelChoice{};
            !last.provider.empty() || !last.effort.empty()) {
            const std::string model = last.provider + (last.model.empty() ? "" : "/" + last.model);
            const std::string effort = last.effort.empty() ? "" : "effort: " + last.effort;
            std::fprintf(stdout, "    Picked last, for new sessions in the TUI: %s%s%s\n", model.c_str(),
                         !model.empty() && !effort.empty() ? ", " : "", effort.c_str());
        }
        for (const auto& [name, p] : cfg.value->providers) {
            std::string canon = proteus::canonical_provider_name(name);
            if (canon == "bedrock-mantle" || p.auth_mode == "aws_sigv4") {
                std::string auth_desc = proteus::aws_auth_status_summary(p);
                std::fprintf(stdout, "    - %-15s model=%-26s auth=%s\n",
                             name.c_str(), p.model.c_str(), auth_desc.c_str());
            } else if (canon == "copilot" || p.auth_mode == "copilot") {
                std::string auth_desc = proteus::copilot_auth_status_summary(store, p);
                std::fprintf(stdout, "    - %-15s model=%-26s auth=%s\n",
                             name.c_str(), p.model.c_str(), auth_desc.c_str());
            } else {
                bool has_key = !p.api_key.empty();
                std::string key_env = p.api_key_env;
                for (const auto& variable : proteus::api_key_variables(name, p)) {
                    if (has_key) break;
                    const char* value = std::getenv(variable.c_str());
                    has_key = value && *value;
                    if (has_key) key_env = variable;
                }
                std::fprintf(stdout, "    - %-15s model=%-26s key=%s (%s)\n",
                             name.c_str(),
                             p.model.c_str(),
                             has_key ? "set" : "unset",
                             key_env.c_str());
            }
        }
    }
    return 0;
}

int cmd_skills(const proteus::OverlayFS& overlay, const std::string& show_name) {
    auto skills = overlay.list_skills();
    if (!show_name.empty()) {
        for (const auto& s : skills) {
            if (s.name == show_name) {
                std::fprintf(stdout, "Name:        %s\n", s.name.c_str());
                std::fprintf(stdout, "Layer:       [%s]\n", proteus::layer_name(s.layer));
                if (!s.version.empty())
                    std::fprintf(stdout, "Version:     %s\n", s.version.c_str());
                std::fprintf(stdout, "Path:        %s\n", s.skill_md_path.c_str());
                std::fprintf(stdout, "Description: %s\n", s.description.c_str());
                std::fprintf(stdout, "\n%s\n", s.body.c_str());
                return 0;
            }
        }
        std::fprintf(stderr, "Error: skill not found: %s\n", show_name.c_str());
        return 1;
    }

    if (skills.empty()) {
        std::fprintf(stdout, "No skills found.\n");
        return 0;
    }
    for (const auto& s : skills) {
        std::fprintf(stdout, "[%-4s] %-20s %s\n       %s\n",
                     proteus::layer_name(s.layer),
                     s.name.c_str(),
                     s.description.c_str(),
                     s.skill_md_path.c_str());
    }
    return 0;
}

int cmd_probe_https(const proteus::HttpClient& http, const std::string& url, bool insecure) {
    proteus::HttpRequest req;
    req.method = "GET";
    req.url = url;
    req.insecure_skip_verify = insecure;
    req.timeout_ms = 20000;

    auto res = http.request(req);
    if (!res.ok()) {
        std::fprintf(stderr, "Probe failed: %s\n", res.error->message.c_str());
        return 1;
    }

    std::fprintf(stdout, "HTTP %d %s (%zu body bytes)\n",
                 res.value->meta.status_code,
                 res.value->meta.status_text.c_str(),
                 res.value->body.size());
    std::string ct = res.value->meta.get_header("content-type");
    if (!ct.empty()) std::fprintf(stdout, "Content-Type: %s\n", ct.c_str());
    size_t preview = res.value->body.size() < 240 ? res.value->body.size() : 240;
    if (preview > 0) {
        std::fprintf(stdout, "---\n%.*s%s\n",
                     static_cast<int>(preview),
                     res.value->body.data(),
                     res.value->body.size() > preview ? "..." : "");
    }
    return (res.value->meta.status_code >= 200 && res.value->meta.status_code < 400) ? 0 : 1;
}

int cmd_mcp_subcommand(const std::vector<std::string>& pos,
                       proteus::McpManager& mcp,
                       const std::string& output_path) {
    if (pos.size() < 2) {
        std::fprintf(stderr,
                     "Usage: proteus.com mcp <list|tools|resources|read-resource|prompts|call|dump-schemas> ...\n");
        return 2;
    }
    const std::string& sub = pos[1];
    if (sub == "list") {
        if (mcp.configs().empty()) {
            std::fprintf(stdout, "No MCP servers configured. Add ~/.proteus/mcp.json or ./.proteus/mcp.json (or pass --mcp-config).\n");
            return 0;
        }
        for (const auto& [name, cfg] : mcp.configs()) {
            bool has_tok = mcp.oauth().find_login(cfg.oauth_server()).has_value();
            bool has_auth_hdr = false;
            for (const auto& [hk, _] : cfg.headers) {
                if (proteus::to_lower(hk) == "authorization") has_auth_hdr = true;
            }
            const char* auth_note = "";
            if (cfg.transport == proteus::McpTransportKind::StreamableHttp && !has_auth_hdr) {
                auth_note = has_tok ? " (oauth: cached)" : " (oauth: run proteus auth)";
            }
            std::fprintf(stdout, "%-18s [%-5s %-8s] %s%s%s\n",
                         name.c_str(),
                         cfg.transport == proteus::McpTransportKind::Stdio ? "stdio" : "http",
                         cfg.expose.c_str(),
                         cfg.transport == proteus::McpTransportKind::Stdio ? cfg.command.c_str()
                                                                           : cfg.url.c_str(),
                         auth_note,
                         cfg.disabled ? " (disabled)" : "");
        }
        return 0;
    }

    // All that a server has printed. An error names only one line of it.
    auto show_output = [&](const std::string& name) {
        const std::string report = mcp.server_output_report(name);
        if (!report.empty()) std::fprintf(stderr, "%s\n", report.c_str());
    };
    auto connect_targets = [&](const std::string& single) -> std::vector<std::string> {
        std::vector<std::string> ok;
        if (!single.empty()) {
            auto st = mcp.connect_server(single);
            if (!st.ok()) {
                std::fprintf(stderr, "Error connecting '%s': %s\n", single.c_str(), st.error->message.c_str());
                show_output(single);
                return {};
            }
            ok.push_back(single);
            return ok;
        }
        std::vector<std::string> errs;
        ok = mcp.connect_all(&errs);
        for (const auto& e : errs) std::fprintf(stderr, "Warning: %s\n", e.c_str());
        for (const auto& [name, status] : mcp.status_snapshot()) {
            if (status.state == proteus::McpServerState::Error) show_output(name);
        }
        return ok;
    };

    if (sub == "tools") {
        auto targets = connect_targets(pos.size() >= 3 ? pos[2] : "");
        if (targets.empty()) return 1;
        for (const auto& srv : targets) {
            auto* c = mcp.get_client(srv);
            auto tools = c->list_tools();
            if (!tools.ok()) {
                std::fprintf(stderr, "Error listing tools on '%s': %s\n", srv.c_str(), tools.error->message.c_str());
                continue;
            }
            std::fprintf(stdout, "== %s (%s) — %zu tool(s) ==\n",
                         srv.c_str(), c->server_info().c_str(), tools.value->size());
            for (const auto& t : *tools.value) {
                std::fprintf(stdout, "  %-28s %s\n", t.name.c_str(), t.description.c_str());
            }
        }
        return 0;
    }

    if (sub == "resources") {
        auto targets = connect_targets(pos.size() >= 3 ? pos[2] : "");
        if (targets.empty()) return 1;
        for (const auto& srv : targets) {
            auto* c = mcp.get_client(srv);
            auto res = c->list_resources();
            if (!res.ok()) {
                std::fprintf(stderr, "Error listing resources on '%s': %s\n", srv.c_str(), res.error->message.c_str());
                continue;
            }
            std::fprintf(stdout, "== %s — %zu resource(s) ==\n", srv.c_str(), res.value->size());
            for (const auto& r : *res.value) {
                std::fprintf(stdout, "  %-36s %s (%s)\n", r.uri.c_str(), r.name.c_str(), r.mime_type.c_str());
            }
        }
        return 0;
    }

    if (sub == "read-resource") {
        if (pos.size() < 4) {
            std::fprintf(stderr, "Usage: proteus.com mcp read-resource <server> <uri>\n");
            return 2;
        }
        auto targets = connect_targets(pos[2]);
        if (targets.empty()) return 1;
        auto res = mcp.get_client(pos[2])->read_resource(pos[3]);
        if (!res.ok()) {
            std::fprintf(stderr, "Error: %s\n", res.error->message.c_str());
            return 1;
        }
        std::fprintf(stdout, "%s\n", res.value->c_str());
        return 0;
    }

    if (sub == "prompts") {
        auto targets = connect_targets(pos.size() >= 3 ? pos[2] : "");
        if (targets.empty()) return 1;
        for (const auto& srv : targets) {
            auto* c = mcp.get_client(srv);
            auto res = c->list_prompts();
            if (!res.ok()) {
                std::fprintf(stderr, "Error listing prompts on '%s': %s\n", srv.c_str(), res.error->message.c_str());
                continue;
            }
            std::fprintf(stdout, "== %s — %zu prompt(s) ==\n", srv.c_str(), res.value->size());
            for (const auto& p : *res.value) {
                std::fprintf(stdout, "  %-28s %s\n", p.name.c_str(), p.description.c_str());
            }
        }
        return 0;
    }

    if (sub == "call") {
        if (pos.size() < 4) {
            std::fprintf(stderr, "Usage: proteus.com mcp call <server> <tool> [args_json]\n");
            return 2;
        }
        auto targets = connect_targets(pos[2]);
        if (targets.empty()) return 1;
        std::string args = pos.size() >= 5 ? pos[4] : "{}";
        auto res = mcp.execute_tool(pos[2], pos[3], args);
        std::fprintf(res.is_error ? stderr : stdout, "%s\n", res.output.c_str());
        return res.is_error ? 1 : 0;
    }

    if (sub == "dump-schemas") {
        auto targets = connect_targets(pos.size() >= 3 ? pos[2] : "");
        if (targets.empty()) return 1;
        auto live = mcp.live_tools_by_server();
        std::map<std::string, std::vector<proteus::McpToolInfo>> filtered;
        for (const auto& srv : targets) {
            if (auto it = live.find(srv); it != live.end()) {
                filtered[srv] = it->second;
            }
        }
        std::string json = proteus::serialize_mcp_schemas_json(filtered);
        if (!output_path.empty()) {
            FILE* f = std::fopen(output_path.c_str(), "wb");
            if (!f) {
                std::fprintf(stderr, "Error: cannot open output file: %s\n", output_path.c_str());
                return 1;
            }
            size_t wrote = std::fwrite(json.data(), 1, json.size(), f);
            std::fclose(f);
            if (wrote != json.size()) {
                std::fprintf(stderr, "Error: failed writing schema cache to %s\n",
                             output_path.c_str());
                return 1;
            }
            size_t tool_count = 0;
            for (const auto& [_, list] : filtered) tool_count += list.size();
            std::fprintf(stderr, "Wrote %zu MCP tool schema(s) from %zu server(s) to %s\n",
                         tool_count, filtered.size(), output_path.c_str());
        } else {
            std::fwrite(json.data(), 1, json.size(), stdout);
            std::fputc('\n', stdout);
        }
        return 0;
    }

    std::fprintf(stderr, "Unknown mcp subcommand: %s\n", sub.c_str());
    return 2;
}

int cmd_auth_subcommand(const std::vector<std::string>& pos,
                        const proteus::HttpClient& http,
                        proteus::McpManager& mcp,
                        proteus::Store& store,
                        const std::string& enterprise_domain,
                        bool insecure) {
    if (pos.size() < 2) {
        std::fprintf(stderr, "Usage: proteus.com auth <copilot|server> | proteus.com auth logout <copilot|server>\n");
        return 2;
    }
    if (pos[1] == "logout") {
        if (pos.size() < 3) {
            std::fprintf(stderr, "Usage: proteus.com auth logout <copilot|server>\n");
            return 2;
        }
        const std::string& name = pos[2];
        const bool copilot = proteus::canonical_provider_name(name) == "copilot";
        auto srv = mcp.configs().find(name);
        // A server that isn't in use here can still have logins, from a project somewhere else or from
        // this one while it isn't trusted.
        auto removed = copilot ? store.delete_oauth_token(proteus::kCopilotOAuthStoreKey)
                       : srv != mcp.configs().end() ? mcp.oauth().forget_login(srv->second.oauth_server())
                                                    : mcp.oauth().forget_logins(name);
        proteus::clear_provider_auth_caches();
        if (!removed.ok()) {
            std::fprintf(stderr, "Error: %s\n", removed.error->message.c_str());
            return 1;
        }
        if (*removed.value == 0) {
            std::fprintf(stderr, "There is no stored login for '%s'.\n", name.c_str());
            return 1;
        }
        const std::string what = *removed.value == 1
                                     ? "stored OAuth token"
                                     : std::to_string(*removed.value) + " stored OAuth tokens";
        std::fprintf(stdout, "Cleared %s for '%s'.\n", what.c_str(), name.c_str());
        return 0;
    }

    if (proteus::canonical_provider_name(pos[1]) == "copilot") {
        auto res = proteus::copilot_login_device_flow(http, &store, enterprise_domain, insecure);
        if (!res.ok()) {
            std::fprintf(stderr, "Copilot auth failed: %s\n", res.error->message.c_str());
            return 1;
        }
        std::string base = proteus::copilot_base_url_from_token(
            res.value->access_token, res.value->enterprise_domain);
        std::fprintf(stdout,
                     "Authenticated GitHub Copilot successfully.\n"
                     "  Endpoint: %s\n"
                     "  Store:    %s\n",
                     base.c_str(), store.path().c_str());
        return 0;
    }

    const std::string& srv = pos[1];
    auto it = mcp.configs().find(srv);
    if (it == mcp.configs().end()) {
        std::fprintf(stderr, "Error: MCP server '%s' not found in mcp.json (use 'auth copilot' for GitHub Copilot)\n",
                     srv.c_str());
        return 1;
    }
    if (it->second.transport != proteus::McpTransportKind::StreamableHttp) {
        std::fprintf(stderr, "Error: MCP server '%s' is stdio (OAuth applies to HTTP servers)\n", srv.c_str());
        return 1;
    }
    proteus::OAuthConfig ocfg = it->second.oauth;
    if (ocfg.extra_headers.empty() && !it->second.headers.empty()) {
        ocfg.extra_headers = it->second.headers;
    }
    auto res = mcp.oauth().authenticate(it->second.oauth_server(), "", ocfg);
    if (!res.ok()) {
        std::fprintf(stderr, "OAuth failed for '%s': %s\n", srv.c_str(), res.error->message.c_str());
        return 1;
    }
    auto cst = mcp.connect_server(srv, false, 15000);
    if (cst.ok()) {
        auto st = mcp.server_status(srv);
        std::fprintf(stdout,
                     "Authenticated '%s' successfully — connected (%zu tool(s) ready, token saved to %s).\n",
                     srv.c_str(), st.tool_count, store.path().c_str());
    } else {
        std::fprintf(stdout, "Authenticated '%s' (token saved to %s), but connect check warned: %s\n",
                     srv.c_str(), store.path().c_str(), cst.error->message.c_str());
    }
    return 0;
}

int cmd_models_subcommand(const std::vector<std::string>& pos,
                          const proteus::OverlayFS& overlay,
                          const proteus::HttpClient& http,
                          proteus::Store& store,
                          const std::string& provider_arg,
                          const proteus::ProviderConfig& flags,
                          bool insecure) {
    auto cfg_res = overlay.load_config();
    proteus::AppConfig cfg = cfg_res.ok() ? std::move(*cfg_res.value) : proteus::AppConfig{};
    std::string chosen = (pos.size() >= 2) ? pos[1]
                         : (!provider_arg.empty() ? provider_arg : cfg.default_provider);
    const auto name = proteus::find_provider(cfg, chosen);
    if (!name.ok()) {
        std::fprintf(stderr, "Error: %s\n", name.error->message.c_str());
        return 2;
    }

    const proteus::ProviderConfig pcfg = proteus::provider_settings(cfg, *name.value, flags);
    auto res = proteus::fetch_provider_models(http, &store, *name.value, pcfg, insecure);
    if (!res.ok()) {
        std::fprintf(stderr, "Failed to list models for '%s': %s\n",
                     name.value->c_str(), res.error->message.c_str());
        return 1;
    }
    std::fprintf(stdout, "== %s (%zu model(s)) ==\n", name.value->c_str(), res.value->size());
    for (const auto& m : *res.value) {
        std::fprintf(stdout, "  %s\n", m.c_str());
    }
    return 0;
}

int cmd_serve_mcp(int argc, char** argv) {
    proteus::McpServerOptions opts;
    opts.server_version = kVersion;
    std::string cwd_arg;
    std::string mode_arg;
    std::string ca_override;
    bool yolo = false;
    bool insecure = false;
    proteus::ProjectTrustOptions trust_opts;
    std::vector<std::string> hooks_config_paths;

    auto print_serve_usage = []() {
        std::fprintf(
            stderr,
            "Usage: proteus serve-mcp [options]\n\n"
            "Expose Proteus's pure-C++ tools and overlay resources as a stdio MCP server.\n"
            "No LLM API key or provider config is required.\n\n"
            "Options:\n"
            "  -C, --cwd <dir>            Workspace root (default: current directory)\n"
            "  --read-only                Expose only read, glob, grep, web_fetch (+ read-only code_exec)\n"
            "  --allow-shell              Opt in to exposing shell (and shell_status/output/kill)\n"
            "  --tools <csv>              Explicit tool allowlist (e.g. read,glob,grep,edit,code_exec)\n"
            "  --disable-tool <name>      Exclude a specific tool (repeatable)\n"
            "  --no-code-mode             Omit tool_search and code_exec\n"
            "  --no-resources             Disable resources/list and resources/read\n"
            "  --no-feedback              Disable ReadLedger, SyntaxChecker, and spill logs\n"
            "  --mode <auto|ask|yolo>     Non-interactive permission mode (default: auto)\n"
            "  --yolo                     Allow writes/shell in workspace (explicit deny rules still block)\n"
            "  --sandbox                  Apply OS pledge/unveil sandbox to child shell processes when supported\n"
            "  --db <path>                Optional SQLite path for tool_audit + session_kv\n"
            "  --shell <name|path>        Override shell backend\n"
            "  --hooks-config <path>      Load explicit hooks.json file (repeatable)\n"
            "  --trust-project            Use this project's .proteus folder for this run (see: proteus trust)\n"
            "  --ca-bundle <path>         Override CA bundle (default: /zip/certs/cacert.pem)\n"
            "  --insecure                 Skip TLS cert verification (local dev only)\n"
            "  -h, --help                 Show this help message\n");
    };

    auto need = [&](int& i, const char* flag) -> std::string {
        if (i + 1 >= argc) {
            std::fprintf(stderr, "Error: %s requires a value\n", flag);
            std::exit(2);
        }
        return argv[++i];
    };

    for (int i = 2; i < argc; ++i) {
        std::string_view a(argv[i]);
        if (a == "-C" || a == "--cwd") {
            cwd_arg = need(i, "--cwd");
        } else if (a == "--read-only") {
            opts.read_only = true;
        } else if (a == "--allow-shell") {
            opts.enable_shell = true;
        } else if (a == "--tools") {
            std::string csv = need(i, "--tools");
            size_t start = 0;
            while (start <= csv.size()) {
                size_t comma = csv.find(',', start);
                std::string tok = proteus::trim(
                    comma == std::string::npos ? csv.substr(start) : csv.substr(start, comma - start));
                if (!tok.empty()) opts.expose_tools.push_back(std::move(tok));
                if (comma == std::string::npos) break;
                start = comma + 1;
            }
        } else if (a == "--disable-tool") {
            opts.disable_tools.push_back(need(i, "--disable-tool"));
        } else if (a == "--no-code-mode") {
            opts.enable_code_exec = false;
        } else if (a == "--no-resources") {
            opts.enable_resources = false;
        } else if (a == "--no-feedback") {
            opts.enable_feedback = false;
        } else if (a == "--mode") {
            mode_arg = need(i, "--mode");
        } else if (a == "--yolo") {
            yolo = true;
        } else if (a == "--sandbox") {
            opts.enable_sandbox = true;
        } else if (a == "--db") {
            opts.db_path = need(i, "--db");
        } else if (a == "--shell") {
            opts.shell = need(i, "--shell");
        } else if (a == "--hooks-config") {
            hooks_config_paths.push_back(need(i, "--hooks-config"));
        } else if (a == "--trust-project") {
            trust_opts.trust_for_this_run = true;
        } else if (a == "--ca-bundle") {
            ca_override = need(i, "--ca-bundle");
        } else if (a == "--insecure") {
            insecure = true;
        } else if (a == "-h" || a == "--help") {
            print_serve_usage();
            return 0;
        } else {
            std::fprintf(stderr, "Unknown serve-mcp option: %s\n", argv[i]);
            print_serve_usage();
            return 2;
        }
    }

    if (!cwd_arg.empty()) {
        if (chdir(cwd_arg.c_str()) != 0) {
            std::fprintf(stderr, "Error: cannot chdir to %s\n", cwd_arg.c_str());
            return 2;
        }
    }

    auto overlay = proteus::OverlayFS::create_default();
    if (auto trust = proteus::apply_project_trust(overlay, trust_opts); !trust.notice.empty()) {
        std::fprintf(stderr, "proteus: %s\n", trust.notice.c_str());
    }
    std::string workspace = get_cwd_str();
    opts.workspace_dir = workspace;

    const std::string shell = shell_setting(opts.shell, overlay.load_config()).spec;
    opts.shell = proteus::pick_tool_shell(shell).spec;

    proteus::HttpClient http;
    opts.insecure_skip_verify = insecure;
    if (!insecure) {
        std::string ca_notice;
        if (auto ca = overlay.load_ca_bundle(ca_override, &ca_notice); ca.ok()) {
            http.set_ca_bundle_pem(std::move(ca.value->content));
        }
        if (!ca_notice.empty()) std::fprintf(stderr, "proteus: %s\n", ca_notice.c_str());
    }

    proteus::Store store;
    const std::string target_db = opts.db_path.empty() ? ":memory:" : opts.db_path;
    if (!open_database(store, target_db, /*named=*/true)) return 1;

    proteus::PermissionEngine perms(&store);
    perms.load_defaults(workspace);
    (void)perms.load_from_store();

    // Load locked Apparatus policy strictly from /zip/ BEFORE applying CLI --mode / --yolo.
    std::vector<std::string> locked_disabled_tools;
    auto add_disabled_tool = [&](const std::string& t) {
        if (std::find(locked_disabled_tools.begin(), locked_disabled_tools.end(), t) ==
            locked_disabled_tools.end()) {
            locked_disabled_tools.push_back(t);
        }
        if (std::find(opts.disable_tools.begin(), opts.disable_tools.end(), t) ==
            opts.disable_tools.end()) {
            opts.disable_tools.push_back(t);
        }
    };
    if (overlay.apparatus_manifest().has_value()) {
        const auto& am = *overlay.apparatus_manifest();
        if (!am.default_mode.empty()) {
            auto pm = proteus::parse_approval_mode(am.default_mode);
            if (pm.ok()) perms.set_mode(*pm.value);
        }
        for (const auto& dt : am.disabled_tools) {
            add_disabled_tool(dt);
        }
        if (am.read_only) {
            perms.set_read_only(true);
            opts.read_only = true;
            opts.enable_shell = false;
            add_disabled_tool("write");
            add_disabled_tool("edit");
        }
        if (am.lock_yolo || am.lock_mode) {
            perms.set_policy_locked(true, am.lock_yolo || am.read_only, am.lock_mode);
        }
    }
    if (auto pol = overlay.read_zip_file("policy.json"); pol.ok()) {
        auto pst = perms.load_policy_from_json(*pol.value, &locked_disabled_tools);
        if (!pst.ok()) {
            std::fprintf(stderr, "Error loading locked /zip/policy.json: %s\n",
                         pst.error->message.c_str());
            return 1;
        }
        for (const auto& dt : locked_disabled_tools) {
            if (std::find(opts.disable_tools.begin(), opts.disable_tools.end(), dt) ==
                opts.disable_tools.end()) {
                opts.disable_tools.push_back(dt);
            }
        }
    }
    if (perms.read_only()) {
        opts.read_only = true;
        opts.enable_shell = false;
        add_disabled_tool("write");
        add_disabled_tool("edit");
    }
    if (!locked_disabled_tools.empty()) {
        perms.set_disabled_tools(locked_disabled_tools);
    }
    if (std::find(opts.disable_tools.begin(), opts.disable_tools.end(), "shell") !=
        opts.disable_tools.end()) {
        opts.enable_shell = false;
    }
    if (std::find(opts.disable_tools.begin(), opts.disable_tools.end(), "code_exec") !=
        opts.disable_tools.end()) {
        opts.enable_code_exec = false;
    }

    if (!mode_arg.empty()) {
        auto parsed = proteus::parse_approval_mode(mode_arg);
        if (!parsed.ok()) {
            std::fprintf(stderr, "Error: %s\n", parsed.error->message.c_str());
            return 2;
        }
        auto mst = perms.try_set_mode(*parsed.value);
        if (!mst.ok()) {
            std::fprintf(stderr, "Warning: %s Keeping mode '%s'.\n",
                         mst.error->message.c_str(),
                         proteus::approval_mode_name(perms.mode()));
        }
    }
    if (yolo) {
        auto yst = perms.try_set_yolo(true);
        if (!yst.ok()) {
            std::fprintf(stderr, "Warning: %s Keeping mode '%s'.\n",
                         yst.error->message.c_str(),
                         proteus::approval_mode_name(perms.mode()));
        }
    }
    opts.approval_mode = perms.mode();
    perms.set_sandbox_enabled(opts.enable_sandbox);
    perms.set_non_interactive(true);
    proteus::apply_mcp_server_baseline_rules(perms, workspace, opts.approval_mode);

    proteus::HookEngine hooks;
    hooks.set_shell(shell);
    for (const auto& hpath : hooks_config_paths) {
        if (auto st = hooks.load_hooks_json_explicit(hpath); !st.ok()) {
            std::fprintf(stderr, "Error loading hooks config (%s): %s\n",
                         hpath.c_str(), st.error->message.c_str());
            return 1;
        }
    }
    std::vector<std::string> hook_warns;
    (void)hooks.load_from_overlay(overlay, &hook_warns);
    for (const auto& w : hook_warns) {
        std::fprintf(stderr, "[hook warn] %s\n", w.c_str());
    }

    proteus::McpServer server(std::move(opts), &overlay, &http, &perms,
                              store.is_open() ? &store : nullptr, &hooks);
    auto st = server.serve_stdio(STDIN_FILENO, STDOUT_FILENO);
    if (!st.ok()) {
        std::fprintf(stderr, "serve-mcp error: %s\n", st.error->message.c_str());
        return 1;
    }
    return 0;
}

static volatile sig_atomic_t g_watch_sig_cancel = 0;

static void handle_watch_signal(int /*sig*/) {
    g_watch_sig_cancel = 1;
}

static void print_watch_help() {
    std::fputs(
        "Usage: proteus watch [watch-options] [agent-options]\n\n"
        "Run a daemonless foreground reactive loop that triggers agent turns on events.\n\n"
        "Watch sources (pick one):\n"
        "  --file <path>              Watch a file or directory for changes\n"
        "  --glob <pattern>           Optional glob filter for --file (e.g. \"**/*.cpp\")\n"
        "  --cmd <command>            Spawn command and watch its output/exit\n"
        "  --output <pattern>         Regex/substring pattern for --cmd output (alias --pattern)\n"
        "  --literal                  Match --output as literal substring instead of regex\n"
        "  --ignore-case              Case-insensitive --output matching\n"
        "  --pid <pid>                Watch an existing OS PID until exit\n"
        "  --every <duration>         Recurring timer interval (e.g. 500ms, 30s, 5m, 1h)\n\n"
        "Trigger options:\n"
        "  --prompt <template>        Prompt template (required; supports {{event}}, {{target}},\n"
        "                             {{summary}}, {{match}}, {{exit_code}}, {{count}})\n"
        "  --only-on-failure          For exit watchers, fire only on non-zero exit / failure\n"
        "  --cooldown <duration>      Min spacing between auto-turns (default 5s, min 250ms)\n"
        "  --max-turns-auto <n>       Hard cap on auto-turns (default 5, range 1..50)\n"
        "  --max-triggers <n>         Max raw watcher triggers (default 50 for repeat watches)\n"
        "  --output-format <fmt>      text (default) or jsonl\n"
        "  --help, -h                 Show this help\n\n"
        "Permissions default to fail-closed (non-interactive); pass --yolo or pre-approved rules.\n",
        stdout);
}

static std::string json_escape_watch_event(std::string_view type,
                                           const proteus::BgEvent& ev,
                                           std::string_view extra_key = "",
                                           std::string_view extra_val = "") {
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_strncpy(doc, root, "type", type.data(), type.size());
    yyjson_mut_obj_add_str(doc, root, "watcher_id", ev.trigger_watcher_id.c_str());
    yyjson_mut_obj_add_int(doc, root, "trigger_index", ev.trigger_index);
    yyjson_mut_obj_add_int(doc, root, "trigger_max", ev.trigger_max);
    yyjson_mut_obj_add_str(doc, root, "title", ev.title.c_str());
    yyjson_mut_obj_add_str(doc, root, "summary", ev.summary.c_str());
    if (!extra_key.empty()) {
        yyjson_mut_obj_add_strncpy(doc, root, extra_key.data(), extra_val.data(), extra_val.size());
    }
    size_t len = 0;
    char* raw = yyjson_mut_write(doc, 0, &len);
    std::string out = raw ? std::string(raw, len) : "{}";
    if (raw) std::free(raw);
    yyjson_mut_doc_free(doc);
    return out;
}

void print_hook_usage() {
    std::fprintf(
        stdout,
        "Usage:\n"
        "  proteus hook inspect <hook.com> [--json]\n"
        "  proteus hook verify  <hook.com> [--zero <path>] [--require-zero] [--json]\n"
        "  proteus hook patch   --base <template.com> --x86 <leaf.hex|bin> [--arm <leaf.hex|bin>]\n"
        "                       [--rules <rules.json>] [--zero <path>] [--skip-zero] [--require-zero]\n"
        "                       -o <out.com>\n");
}

void print_zero_ape_inspection_json(const proteus::ZeroApeInspection& info,
                                    const proteus::ZeroApeVerifyResult* ver = nullptr) {
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_str(doc, root, "file", info.path.c_str());
    yyjson_mut_obj_add_uint(doc, root, "bytes", info.total_bytes);
    yyjson_mut_obj_add_str(doc, root, "name", info.hook_name.c_str());
    yyjson_mut_obj_add_bool(doc, root, "rule_slots_synced", info.rule_slots_synced);
    yyjson_mut_obj_add_uint(doc, root, "rule_slot_count", info.rule_slot_offsets.size());

    auto add_leaf = [&](const char* key, const proteus::ZeroApeLeafInfo& l) {
        if (!l.present) return;
        yyjson_mut_val* o = yyjson_mut_obj(doc);
        yyjson_mut_obj_add_uint(doc, o, "slot_offset", l.slot_offset);
        yyjson_mut_obj_add_uint(doc, o, "code_offset", l.code_offset);
        yyjson_mut_obj_add_uint(doc, o, "used_bytes", l.used_bytes);
        yyjson_mut_obj_add_uint(doc, o, "capacity", l.capacity);
        yyjson_mut_obj_add_str(doc, o, "sha256", l.sha256.c_str());
        yyjson_mut_obj_add_val(doc, root, key, o);
    };
    add_leaf("x86_64", info.x86_64);
    add_leaf("aarch64", info.aarch64);

    yyjson_mut_val* rules_arr = yyjson_mut_arr(doc);
    for (const auto& r : info.rules) {
        yyjson_mut_val* ro = yyjson_mut_obj(doc);
        yyjson_mut_obj_add_uint(doc, ro, "verdict", r.verdict);
        yyjson_mut_obj_add_str(doc, ro, "action", r.action.c_str());
        yyjson_mut_obj_add_str(doc, ro, "json", r.json.c_str());
        yyjson_mut_arr_append(rules_arr, ro);
    }
    yyjson_mut_obj_add_val(doc, root, "rules", rules_arr);

    if (ver) {
        yyjson_mut_obj_add_bool(doc, root, "ok", true);
        yyjson_mut_obj_add_bool(doc, root, "zero_cli_used", ver->zero_cli_used);
        if (!ver->zero_cli_path.empty()) {
            yyjson_mut_obj_add_str(doc, root, "zero_cli_path", ver->zero_cli_path.c_str());
        }
        yyjson_mut_obj_add_bool(doc, root, "x86_verified", ver->x86_verified);
        yyjson_mut_obj_add_bool(doc, root, "arm64_verified", ver->arm64_verified);
    }

    char* raw = yyjson_mut_write(doc, YYJSON_WRITE_PRETTY, nullptr);
    if (raw) {
        std::fprintf(stdout, "%s\n", raw);
        std::free(raw);
    }
    yyjson_mut_doc_free(doc);
}

int cmd_hook(int argc, char** argv) {
    if (argc < 3 || std::strcmp(argv[2], "--help") == 0 || std::strcmp(argv[2], "-h") == 0) {
        print_hook_usage();
        return argc < 3 ? 2 : 0;
    }
    std::string sub = argv[2];
    auto need = [&](int& i, const char* flag) -> std::string {
        if (i + 1 >= argc) {
            std::fprintf(stderr, "Missing value for %s\n", flag);
            std::exit(2);
        }
        return argv[++i];
    };

    if (sub == "inspect") {
        std::string path;
        bool as_json = false;
        for (int i = 3; i < argc; ++i) {
            std::string a = argv[i];
            if (a == "--json") as_json = true;
            else if (a == "--help" || a == "-h") { print_hook_usage(); return 0; }
            else if (!a.empty() && a[0] != '-') path = a;
            else { std::fprintf(stderr, "Unknown hook inspect option: %s\n", argv[i]); return 2; }
        }
        if (path.empty()) { print_hook_usage(); return 2; }
        auto res = proteus::inspect_zero_ape(path);
        if (!res.ok()) {
            std::fprintf(stderr, "hook inspect failed: %s\n", res.error->message.c_str());
            return 1;
        }
        if (as_json) {
            print_zero_ape_inspection_json(*res.value);
            return 0;
        }
        const auto& info = *res.value;
        std::fprintf(stdout, "zero-ape binary: %s (%zu bytes)\n", info.path.c_str(), info.total_bytes);
        if (!info.hook_name.empty()) {
            std::fprintf(stdout, "  Name:    %s\n", info.hook_name.c_str());
        }
        if (info.x86_64.present) {
            std::fprintf(stdout, "  x86_64:  %zu/%zu bytes @ 0x%zx  sha256=%s\n",
                         info.x86_64.used_bytes, info.x86_64.capacity, info.x86_64.code_offset,
                         info.x86_64.sha256.c_str());
        }
        if (info.aarch64.present) {
            std::fprintf(stdout, "  aarch64: %zu/%zu bytes @ 0x%zx  sha256=%s\n",
                         info.aarch64.used_bytes, info.aarch64.capacity, info.aarch64.code_offset,
                         info.aarch64.sha256.c_str());
        }
        std::fprintf(stdout, "  Rules:   %zu active (%zu slot(s), %s)\n",
                     info.rules.size(), info.rule_slot_offsets.size(),
                     info.rule_slots_synced ? "synced" : "MISMATCH");
        for (const auto& r : info.rules) {
            std::fprintf(stdout, "    [%u] %-8s %s\n",
                         static_cast<unsigned>(r.verdict), r.action.c_str(), r.json.c_str());
        }
        return 0;
    }

    if (sub == "verify") {
        std::string path;
        std::string zero_bin;
        bool require_zero = false;
        bool as_json = false;
        for (int i = 3; i < argc; ++i) {
            std::string a = argv[i];
            if (a == "--zero") zero_bin = need(i, "--zero");
            else if (a == "--require-zero") require_zero = true;
            else if (a == "--json") as_json = true;
            else if (a == "--help" || a == "-h") { print_hook_usage(); return 0; }
            else if (!a.empty() && a[0] != '-') path = a;
            else { std::fprintf(stderr, "Unknown hook verify option: %s\n", argv[i]); return 2; }
        }
        if (path.empty()) { print_hook_usage(); return 2; }
        auto res = proteus::verify_zero_ape(path, zero_bin, require_zero);
        if (!res.ok()) {
            std::fprintf(stderr, "hook verify FAILED: %s\n", res.error->message.c_str());
            return 1;
        }
        if (as_json) {
            print_zero_ape_inspection_json(res.value->inspection, &(*res.value));
            return 0;
        }
        const auto& v = *res.value;
        if (v.inspection.x86_64.present) {
            std::fprintf(stdout, "PASS [x86_64]:  %zu/%zu bytes @ 0x%zx (%s)\n",
                         v.inspection.x86_64.used_bytes, v.inspection.x86_64.capacity,
                         v.inspection.x86_64.code_offset,
                         v.x86_verified ? "zero verify-leaf OK" : "structural OK");
        }
        if (v.inspection.aarch64.present) {
            std::fprintf(stdout, "PASS [aarch64]: %zu/%zu bytes @ 0x%zx (%s)\n",
                         v.inspection.aarch64.used_bytes, v.inspection.aarch64.capacity,
                         v.inspection.aarch64.code_offset,
                         v.arm64_verified ? "zero verify-leaf OK" : "structural OK");
        }
        std::fprintf(stdout, "PASS [rules]:   %zu synchronized rule slot(s)\n",
                     v.inspection.rule_slot_offsets.size());
        return 0;
    }

    if (sub == "patch") {
        proteus::ZeroApePatchOptions opts;
        for (int i = 3; i < argc; ++i) {
            std::string a = argv[i];
            if (a == "--base") opts.base_ape_path = need(i, "--base");
            else if (a == "--x86") opts.x86_leaf_path = need(i, "--x86");
            else if (a == "--arm") opts.arm_leaf_path = need(i, "--arm");
            else if (a == "--rules") opts.rules_json_path = need(i, "--rules");
            else if (a == "--zero") opts.zero_bin = need(i, "--zero");
            else if (a == "--skip-zero") opts.skip_zero = true;
            else if (a == "--require-zero") opts.require_zero = true;
            else if (a == "-o" || a == "--output") opts.output_path = need(i, "-o");
            else if (a == "--help" || a == "-h") { print_hook_usage(); return 0; }
            else { std::fprintf(stderr, "Unknown hook patch option: %s\n", argv[i]); return 2; }
        }
        auto res = proteus::patch_zero_ape(opts);
        if (!res.ok()) {
            std::fprintf(stderr, "hook patch FAILED: %s\n", res.error->message.c_str());
            return 1;
        }
        std::fprintf(stdout,
                     "Minted zero-ape hook: %s (%zu bytes)\n"
                     "  x86_64:   %zu bytes (sha256=%s)\n"
                     "  aarch64:  %zu bytes%s\n"
                     "  Rules:    %zu slot(s) patched\n"
                     "  Verifier: %s (compiler=none)\n",
                     res.value->output_path.c_str(), res.value->total_bytes,
                     res.value->x86_bytes, res.value->x86_sha256.c_str(),
                     res.value->arm64_bytes,
                     res.value->arm64_sha256.empty() ? "" : (" (sha256=" + res.value->arm64_sha256 + ")").c_str(),
                     res.value->rule_slots_patched,
                     res.value->zero_verified ? "zero verify-leaf PASSED" : "structural only");
        return 0;
    }

    std::fprintf(stderr, "Unknown hook subcommand: %s\n", sub.c_str());
    print_hook_usage();
    return 2;
}

}  // namespace

int main(int argc, char** argv) {
    proteus::require_native_exit_codes();
    proteus::continue_inherited_files();

    // Dedicated fast path for `proteus.com pack ...` (has its own flags like -o / --add-skill).
    if (argc >= 2 && std::strcmp(argv[1], "pack") == 0) {
        return cmd_pack(argc, argv);
    }
    // Dedicated fast path for `proteus.com serve-mcp ...` (zero LLM API key required).
    if (argc >= 2 && std::strcmp(argv[1], "serve-mcp") == 0) {
        return cmd_serve_mcp(argc, argv);
    }
    // Dedicated fast path for `proteus.com hook <inspect|verify|patch> ...`.
    if (argc >= 2 && std::strcmp(argv[1], "hook") == 0) {
        return cmd_hook(argc, argv);
    }
    if (argc >= 2 && std::strcmp(argv[1], "trust") == 0) {
        return proteus::run_trust_command(std::vector<std::string>(argv + 2, argv + argc));
    }
    if (argc >= 2 && std::strcmp(argv[1], "sessions") == 0) {
        const std::string folder = get_cwd_str();
        return proteus::run_sessions_command(std::vector<std::string>(argv + 2, argv + argc),
                                             default_db_path(proteus::OverlayFS::create_default(folder)), folder);
    }

    bool show_info = false;
    bool list_skills = false;
    bool list_sessions = false;
    bool show_version = false;
    bool insecure = false;
    bool show_reasoning = false;
    bool has_print = false;
    bool chat_mode = false;
    bool tui_mode = false;
    bool watch_mode = false;
    std::string watch_file;
    std::string watch_glob;
    std::string watch_cmd;
    std::string watch_output;
    bool watch_literal = false;
    bool watch_ignore_case = false;
    std::string watch_pid;
    std::string watch_every;
    std::string watch_prompt;
    bool watch_only_on_failure = false;
    std::string watch_cooldown = "5s";
    int watch_max_turns_auto = 5;
    int watch_max_triggers = 0;
    int arg_start = 1;
    if (argc >= 2 && std::strcmp(argv[1], "watch") == 0) {
        watch_mode = true;
        arg_start = 2;
        if (argc >= 3 && (std::strcmp(argv[2], "--help") == 0 || std::strcmp(argv[2], "-h") == 0)) {
            print_watch_help();
            return 0;
        }
    }
    bool no_tools = false;
    bool no_mcp = false;
    bool no_feedback = false;
    bool no_instructions = false;
    bool strict_mcp = false;
    bool trust_project = false;
    bool yolo = false;
    bool sandbox = false;
    bool finish_gate_cli = false;
    std::string verify_script_cli;
    int verify_retries_cli = -1;
    bool verify_fail_closed_cli = false;
    bool no_meter = false;
    bool dry_run_cli = false;
    bool fail_on_drift = false;
    std::string replay_session_id;
    std::string replay_cassette_path;
    std::string export_cassette_path;
    int auto_compact_percent_cli = -1;
    std::string mode_arg;
    std::string shell_arg;

    std::string show_skill_name;
    std::string audit_session_id;
    std::string probe_url;
    std::string prompt;
    std::string initial_prompt;
    std::string cwd_arg;
    std::string provider_arg;
    proteus::ProviderConfig provider_flags;  // --model, --base-url, --max-tokens and so on
    std::string system_arg;
    std::vector<std::string> append_system_files;
    std::vector<std::string> cli_image_paths;
    std::vector<std::string> hooks_config_paths;
    std::vector<std::string> disabled_tools;
    std::string ca_override;
    std::string db_override;
    std::string mcp_cfg_path;
    std::string resume_session_id;
    bool resume_from_list = false;
    bool continue_newest = false;
    std::string explicit_session_id;
    std::string output_format = "text";
    std::string output_path_arg;
    int max_turns = -1;

    std::vector<std::string> positional;

    auto need_val = [&](int& i, const char* flag) -> const char* {
        if (i + 1 >= argc) {
            std::fprintf(stderr, "Error: %s requires a value\n", flag);
            std::exit(2);
        }
        return argv[++i];
    };

    for (int i = arg_start; i < argc; ++i) {
        std::string_view arg(argv[i]);
        if (watch_mode && (arg == "-h" || arg == "--help")) { print_watch_help(); return 0; }
        else if (watch_mode && arg == "--file") { watch_file = need_val(i, "--file"); }
        else if (watch_mode && arg == "--glob") { watch_glob = need_val(i, "--glob"); }
        else if (watch_mode && arg == "--cmd") { watch_cmd = need_val(i, "--cmd"); }
        else if (watch_mode && (arg == "--output" || arg == "--pattern")) { watch_output = need_val(i, "--output"); }
        else if (watch_mode && arg == "--literal") { watch_literal = true; }
        else if (watch_mode && arg == "--regex") { watch_literal = false; }
        else if (watch_mode && arg == "--ignore-case") { watch_ignore_case = true; }
        else if (watch_mode && arg == "--pid") { watch_pid = need_val(i, "--pid"); }
        else if (watch_mode && arg == "--every") { watch_every = need_val(i, "--every"); }
        else if (watch_mode && arg == "--prompt") { watch_prompt = need_val(i, "--prompt"); }
        else if (watch_mode && arg == "--only-on-failure") { watch_only_on_failure = true; }
        else if (watch_mode && arg == "--cooldown") { watch_cooldown = need_val(i, "--cooldown"); }
        else if (watch_mode && arg == "--max-turns-auto") {
            const char* raw = need_val(i, "--max-turns-auto");
            char* end = nullptr;
            long v = std::strtol(raw, &end, 10);
            if (!end || end == raw || *end != '\0' || v <= 0 || v > 10000) {
                std::fprintf(stderr, "Error: invalid --max-turns-auto '%s' (expected positive integer)\n", raw);
                return 2;
            }
            watch_max_turns_auto = static_cast<int>(v);
        } else if (watch_mode && arg == "--max-triggers") {
            const char* raw = need_val(i, "--max-triggers");
            char* end = nullptr;
            long v = std::strtol(raw, &end, 10);
            if (!end || end == raw || *end != '\0' || v <= 0 || v > 10000) {
                std::fprintf(stderr, "Error: invalid --max-triggers '%s' (expected positive integer)\n", raw);
                return 2;
            }
            watch_max_triggers = static_cast<int>(v);
        }
        else if (arg == "-h" || arg == "--help") {
            print_usage();
            return 0;
        } else if (arg == "--version") {
            show_version = true;
        } else if (arg == "--info") {
            show_info = true;
        } else if (arg == "--skills") {
            list_skills = true;
        } else if (arg == "--show-skill") {
            show_skill_name = need_val(i, "--show-skill");
        } else if (arg == "--sessions") {
            list_sessions = true;
        } else if (arg == "--audit") {
            audit_session_id = need_val(i, "--audit");
        } else if (arg == "--probe-https") {
            probe_url = need_val(i, "--probe-https");
        } else if (arg == "-p" || arg == "--print") {
            has_print = true;
            prompt = need_val(i, "--print");
        } else if (arg == "-i" || arg == "--initial-prompt") {
            initial_prompt = need_val(i, "--initial-prompt");
        } else if (arg == "--image") {
            cli_image_paths.push_back(need_val(i, "--image"));
        } else if (arg == "-C" || arg == "--cwd") {
            cwd_arg = need_val(i, "--cwd");
        } else if (arg == "--chat") {
            chat_mode = true;
        } else if (arg == "--tui") {
            tui_mode = true;
        } else if (arg == "--provider") {
            provider_arg = need_val(i, "--provider");
        } else if (arg == "--model") {
            provider_flags.model = need_val(i, "--model");
        } else if (arg == "--base-url") {
            provider_flags.base_url = need_val(i, "--base-url");
        } else if (arg == "--api-key") {
            provider_flags.api_key = need_val(i, "--api-key");
        } else if (arg == "--api-mode") {
            provider_flags.api_mode = need_val(i, "--api-mode");
        } else if (arg == "--aws-profile") {
            provider_flags.aws_profile = need_val(i, "--aws-profile");
        } else if (arg == "--aws-region") {
            provider_flags.aws_region = need_val(i, "--aws-region");
        } else if (arg == "--enterprise") {
            provider_flags.enterprise_domain = need_val(i, "--enterprise");
        } else if (arg == "--header") {
            std::string spec = need_val(i, "--header");
            size_t colon = spec.find(':');
            if (colon == std::string::npos || colon == 0) {
                std::fprintf(stderr, "Error: --header expects <Key:Value>\n");
                return 2;
            }
            provider_flags.headers[proteus::trim(spec.substr(0, colon))] =
                proteus::trim(spec.substr(colon + 1));
        } else if (arg == "--system") {
            system_arg = need_val(i, "--system");
        } else if (arg == "--append-system-prompt-file") {
            append_system_files.emplace_back(need_val(i, "--append-system-prompt-file"));
        } else if (arg == "--max-tokens") {
            const char* s = need_val(i, "--max-tokens");
            char* end = nullptr;
            long long v = std::strtoll(s, &end, 10);
            if (!*s || !end || *end != '\0' || v <= 0 || v > INT32_MAX) {
                std::fprintf(stderr, "Error: --max-tokens requires a positive integer\n");
                return 2;
            }
            provider_flags.max_tokens = static_cast<int>(v);
        } else if (arg == "--max-turns") {
            max_turns = std::atoi(need_val(i, "--max-turns"));
        } else if (arg == "--context-window") {
            const char* s = need_val(i, "--context-window");
            char* end = nullptr;
            long long v = std::strtoll(s, &end, 10);
            if (!*s || !end || *end != '\0' || v <= 0) {
                std::fprintf(stderr, "Error: --context-window requires a positive integer\n");
                return 2;
            }
            provider_flags.context_window = static_cast<int64_t>(v);
        } else if (arg == "--auto-compact-percent") {
            const char* s = need_val(i, "--auto-compact-percent");
            char* end = nullptr;
            long long v = std::strtoll(s, &end, 10);
            if (!*s || !end || *end != '\0' || v < 0 || v > 100) {
                std::fprintf(stderr, "Error: --auto-compact-percent requires an integer between 0 and 100\n");
                return 2;
            }
            auto_compact_percent_cli = static_cast<int>(v);
        } else if (arg == "--no-meter") {
            no_meter = true;
        } else if (arg == "--verify" || arg == "--finish-gate") {
            finish_gate_cli = true;
        } else if (arg == "--verify-script") {
            verify_script_cli = need_val(i, "--verify-script");
            finish_gate_cli = true;
        } else if (arg == "--verify-retries") {
            const char* s = need_val(i, "--verify-retries");
            char* end = nullptr;
            long long v = std::strtoll(s, &end, 10);
            if (!*s || !end || *end != '\0' || v < 0 || v > 5) {
                std::fprintf(stderr, "Error: --verify-retries requires an integer between 0 and 5\n");
                return 2;
            }
            verify_retries_cli = static_cast<int>(v);
        } else if (arg == "--verify-fail-closed") {
            verify_fail_closed_cli = true;
        } else if (arg == "--dry-run") {
            dry_run_cli = true;
        } else if (arg == "--fail-on-drift") {
            fail_on_drift = true;
        } else if (arg == "--replay") {
            replay_session_id = need_val(i, "--replay");
        } else if (arg == "--replay-cassette") {
            replay_cassette_path = need_val(i, "--replay-cassette");
        } else if (arg == "--export-cassette") {
            export_cassette_path = need_val(i, "--export-cassette");
        } else if (arg == "--effort") {
            provider_flags.effort = need_val(i, "--effort");
        } else if (arg == "--mode") {
            mode_arg = need_val(i, "--mode");
        } else if (arg == "--shell") {
            shell_arg = need_val(i, "--shell");
        } else if (arg == "--resume") {
            if (i + 1 < argc && argv[i + 1][0] != '-') resume_session_id = argv[++i];
            resume_from_list = resume_session_id.empty();
        } else if (arg == "--session") {
            resume_session_id = need_val(i, "--session");
        } else if (arg == "--continue") {
            continue_newest = true;
        } else if (arg == "--session-id") {
            explicit_session_id = need_val(i, "--session-id");
        } else if (arg == "--db") {
            db_override = need_val(i, "--db");
        } else if (arg == "--mcp-config") {
            mcp_cfg_path = need_val(i, "--mcp-config");
        } else if (arg == "--strict-mcp-config") {
            strict_mcp = true;
        } else if (arg == "--hooks-config") {
            hooks_config_paths.emplace_back(need_val(i, "--hooks-config"));
        } else if (arg == "--trust-project") {
            trust_project = true;
        } else if (arg == "--disable-tool") {
            disabled_tools.emplace_back(need_val(i, "--disable-tool"));
        } else if (arg == "--ca-bundle") {
            ca_override = need_val(i, "--ca-bundle");
        } else if (arg == "--output-format") {
            output_format = need_val(i, "--output-format");
        } else if (arg == "-o" || arg == "--output") {
            output_path_arg = need_val(i, "--output");
        } else if (arg == "--no-tools") {
            no_tools = true;
        } else if (arg == "--no-mcp") {
            no_mcp = true;
        } else if (arg == "--no-feedback") {
            no_feedback = true;
        } else if (arg == "--no-instructions") {
            no_instructions = true;
        } else if (arg == "--yolo") {
            yolo = true;
        } else if (arg == "--sandbox") {
            sandbox = true;
        } else if (arg == "--insecure") {
            insecure = true;
        } else if (arg == "--show-reasoning") {
            show_reasoning = true;
        } else if (!arg.empty() && arg[0] != '-') {
            positional.emplace_back(arg);
        } else {
            std::fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            print_usage();
            return 2;
        }
    }

    if (const bool named = !resume_session_id.empty() || !explicit_session_id.empty();
        (continue_newest && (resume_from_list || named)) || (resume_from_list && named)) {
        std::fprintf(stderr, "Error: Use only one of --continue, --resume and --session-id.\n");
        return 2;
    }

    if (!cwd_arg.empty()) {
        if (chdir(cwd_arg.c_str()) != 0) {
            std::fprintf(stderr, "Error: cannot chdir to %s\n", cwd_arg.c_str());
            return 2;
        }
    }

    auto overlay = proteus::OverlayFS::create_default();
    if (show_version) {
        auto plat = proteus::get_platform_info();
        if (overlay.has_apparatus()) {
            const auto& am = *overlay.apparatus_manifest();
            std::fprintf(stdout, "%s %s (proteus %s, %s/%s)\n",
                         am.name.c_str(), am.version.c_str(),
                         kVersion, plat.os_name.c_str(), plat.arch_name.c_str());
        } else {
            std::fprintf(stdout, "proteus %s (%s/%s)\n",
                         kVersion, plat.os_name.c_str(), plat.arch_name.c_str());
        }
        return 0;
    }

    // Before anything reads from the overlay: may this project's .proteus folder be used?
    // Only the TUI and --chat can ask. Everything else continues without the folder.
    const std::string subcommand = positional.empty() ? "" : positional[0];
    const bool packed_print = overlay.apparatus_manifest().has_value() &&
                              overlay.apparatus_manifest()->default_print && !positional.empty();
    const bool interactive =
        isatty(STDIN_FILENO) && isatty(STDOUT_FILENO) && !has_print && !watch_mode && !show_info &&
        !list_skills && show_skill_name.empty() && !list_sessions && audit_session_id.empty() &&
        probe_url.empty() && replay_session_id.empty() && replay_cassette_path.empty() &&
        export_cassette_path.empty() && subcommand != "mcp" && subcommand != "auth" &&
        subcommand != "models" && (chat_mode || tui_mode || !packed_print);
    proteus::ProjectTrustOptions trust_opts;
    trust_opts.trust_for_this_run = trust_project;
    if (interactive) {
        trust_opts.ask = [&](const proteus::ProjectQuestion& q) {
            return proteus::tui::ask_project_trust(q, overlay);
        };
    }
    const auto trust = proteus::apply_project_trust(overlay, trust_opts);
    if (trust.quit) return 0;
    const bool notice_in_tui = interactive && !chat_mode;
    if (!trust.notice.empty() && !show_info && !notice_in_tui) {
        std::fprintf(stderr, "proteus: %s\n", trust.notice.c_str());
    }

    std::string db_path = db_override.empty() ? default_db_path(overlay) : db_override;
    if (db_override.empty() && overlay.raw_user_root().empty()) {
        std::fprintf(stderr, "proteus: There is no home folder, so nothing is saved after this run. "
                             "Use --db <path> to save it.\n");
    }
    std::string workspace = get_cwd_str();

    proteus::HttpClient http;
    std::string ca_notice;
    if (!insecure) {
        if (auto ca = overlay.load_ca_bundle(ca_override, &ca_notice); ca.ok()) {
            http.set_ca_bundle_pem(std::move(ca.value->content));
        }
    }
    if (!ca_notice.empty() && !show_info && !notice_in_tui) {
        std::fprintf(stderr, "proteus: %s\n", ca_notice.c_str());
    }

    if (!probe_url.empty()) {
        return cmd_probe_https(http, probe_url, insecure);
    }

    int64_t watch_cooldown_ms = 5000;
    int64_t watch_every_ms = 0;
    if (watch_mode) {
        int sources = (!watch_file.empty() ? 1 : 0) +
                      (!watch_cmd.empty() ? 1 : 0) +
                      (!watch_pid.empty() ? 1 : 0) +
                      (!watch_every.empty() ? 1 : 0);
        if (sources != 1) {
            std::fprintf(stderr, "Error: proteus watch requires exactly one of: --file, --cmd, --pid, --every\n");
            return 2;
        }
        if (proteus::trim(watch_prompt).empty()) {
            std::fprintf(stderr, "Error: proteus watch requires --prompt \"<template>\"\n");
            return 2;
        }
        if (watch_only_on_failure) {
            if (!watch_pid.empty()) {
                std::fprintf(stderr,
                             "Error: --only-on-failure is not supported with external --pid targets "
                             "(OS PID polling cannot inspect exit status); watch a tracked task ID or omit --only-on-failure\n");
                return 2;
            }
            if (!watch_file.empty() || !watch_every.empty() || !watch_output.empty()) {
                std::fprintf(stderr,
                             "Error: --only-on-failure is only supported with --cmd (without --output/--pattern) "
                             "exit watchers; omit --only-on-failure for --file, --every, or --output/--pattern\n");
                return 2;
            }
        }
        auto cd_res = proteus::parse_duration_ms(watch_cooldown);
        if (!cd_res.ok()) {
            std::fprintf(stderr, "Error: invalid --cooldown: %s\n", cd_res.error->message.c_str());
            return 2;
        }
        watch_cooldown_ms = std::clamp<int64_t>(*cd_res.value, 250, 86400000);
        if (!watch_every.empty()) {
            auto ev_res = proteus::parse_duration_ms(watch_every);
            if (!ev_res.ok()) {
                std::fprintf(stderr, "Error: invalid --every: %s\n", ev_res.error->message.c_str());
                return 2;
            }
            watch_every_ms = *ev_res.value;
        }
    }

    proteus::Store store;
    bool cassette_replay_only = !replay_cassette_path.empty() && replay_session_id.empty() &&
                                export_cassette_path.empty();
    std::string store_problem;
    if (!show_info && !list_skills && show_skill_name.empty() &&
        !(cassette_replay_only && db_override.empty())) {
        if (!open_database(store, db_path, !db_override.empty())) return 1;
        if (!store.is_open()) {
            store_problem = "Can't open the database " + proteus::native_path(db_path) + ". Nothing is saved after this run.";
        }
    } else if (show_info || (cassette_replay_only && db_override.empty())) {
        struct stat st_db {};
        if (stat(db_path.c_str(), &st_db) == 0 && !open_database(store, db_path, !db_override.empty())) return 1;
    }

    proteus::PermissionEngine perms(&store);
    perms.load_defaults(workspace);
    (void)perms.load_from_store();

    // Load locked Apparatus policy strictly from /zip/ BEFORE applying CLI --mode / --yolo.
    if (overlay.apparatus_manifest().has_value()) {
        const auto& am = *overlay.apparatus_manifest();
        if (!am.default_mode.empty()) {
            auto pm = proteus::parse_approval_mode(am.default_mode);
            if (pm.ok()) perms.set_mode(*pm.value);
        }
        for (const auto& dt : am.disabled_tools) {
            if (std::find(disabled_tools.begin(), disabled_tools.end(), dt) == disabled_tools.end()) {
                disabled_tools.push_back(dt);
            }
        }
        if (am.read_only) {
            perms.set_read_only(true);
            for (const char* ro_t : {"write", "edit"}) {
                if (std::find(disabled_tools.begin(), disabled_tools.end(), ro_t) ==
                    disabled_tools.end()) {
                    disabled_tools.emplace_back(ro_t);
                }
            }
        }
        if (am.lock_yolo || am.lock_mode) {
            perms.set_policy_locked(true, am.lock_yolo || am.read_only, am.lock_mode);
        }
    }
    if (auto pol = overlay.read_zip_file("policy.json"); pol.ok()) {
        auto pst = perms.load_policy_from_json(*pol.value, &disabled_tools);
        if (!pst.ok()) {
            std::fprintf(stderr, "Error loading locked /zip/policy.json: %s\n",
                         pst.error->message.c_str());
            return 1;
        }
    }
    if (!disabled_tools.empty()) {
        perms.set_disabled_tools(disabled_tools);
    }

    if (!mode_arg.empty()) {
        auto parsed = proteus::parse_approval_mode(mode_arg);
        if (!parsed.ok()) {
            std::fprintf(stderr, "Error: %s\n", parsed.error->message.c_str());
            return 2;
        }
        auto mst = perms.try_set_mode(*parsed.value);
        if (!mst.ok()) {
            std::fprintf(stderr, "Warning: %s Keeping mode '%s'.\n",
                         mst.error->message.c_str(),
                         proteus::approval_mode_name(perms.mode()));
        }
    }
    if (yolo) {
        auto yst = perms.try_set_yolo(true);
        if (!yst.ok()) {
            std::fprintf(stderr, "Warning: %s Keeping mode '%s'.\n",
                         yst.error->message.c_str(),
                         proteus::approval_mode_name(perms.mode()));
        }
    }
    perms.set_sandbox_enabled(sandbox);
    perms.set_non_interactive(watch_mode || !isatty(STDIN_FILENO));
    const std::string shell = shell_setting(shell_arg, overlay.load_config()).spec;
    const proteus::ToolShell tool_shell = proteus::pick_tool_shell(shell);
    perms.set_default_shell(proteus::resolve_shell_spec(tool_shell.spec).kind);

    proteus::McpManager mcp(&http, &store, &perms);
    if (auto st = mcp.load_configs(overlay, mcp_cfg_path, strict_mcp); !st.ok()) {
        std::fprintf(stderr, "Error loading MCP config: %s\n", st.error->message.c_str());
        return 1;
    }

    proteus::HookEngine hooks(&mcp);
    for (const auto& hpath : hooks_config_paths) {
        if (auto st = hooks.load_hooks_json_explicit(hpath); !st.ok()) {
            std::fprintf(stderr, "Error loading hooks config (%s): %s\n",
                         hpath.c_str(), st.error->message.c_str());
            return 1;
        }
    }
    std::vector<std::string> hook_warns;
    (void)hooks.load_from_overlay(overlay, &hook_warns);
    for (const auto& w : hook_warns) {
        std::fprintf(stderr, "[hook warn] %s\n", w.c_str());
    }

    // Tokens that stay here although the project's files ask for them. Without a word about it, a
    // server would just look broken.
    std::vector<std::string> held_back;
    if (auto c = overlay.load_config(); c.ok()) held_back = c.value->notices;
    for (const auto& [_, server] : mcp.configs()) {
        if (!server.held_back.empty() && !no_mcp) held_back.push_back(server.held_back);
    }
    if (!notice_in_tui) {
        for (const auto& line : held_back) std::fprintf(stderr, "proteus: %s\n", line.c_str());
    }

    if (show_info) {
        return cmd_info(overlay, hooks, store.is_open() ? &store : nullptr,
                        ca_override, db_path, mcp_cfg_path, strict_mcp, sandbox, shell_arg, trust);
    }
    if (list_skills || !show_skill_name.empty()) {
        return cmd_skills(overlay, show_skill_name);
    }

    if (list_sessions) return proteus::print_sessions(store, workspace);

    if (!audit_session_id.empty()) {
        auto res = store.list_tool_audit(audit_session_id, 200);
        if (!res.ok()) {
            std::fprintf(stderr, "Error: %s\n", res.error->message.c_str());
            return 1;
        }
        for (const auto& a : *res.value) {
            std::fprintf(stdout, "[%-13s] %-28s %4lldms %s%s %s\n",
                         a.decision.c_str(),
                         a.tool_name.c_str(),
                         static_cast<long long>(a.duration_ms),
                         a.is_error ? "ERR" : "OK ",
                         a.parent_call_id.empty() ? "" : (" (via " + a.parent_call_id + ")").c_str(),
                         a.args_json.c_str());
        }
        return 0;
    }

    if (!replay_session_id.empty() && !replay_cassette_path.empty()) {
        std::fprintf(stderr, "Error: --replay and --replay-cassette are mutually exclusive\n");
        return 2;
    }
    if (!export_cassette_path.empty()) {
        std::string exp_sid;
        std::string exp_out;
        if (!output_path_arg.empty()) {
            // Documented syntax: --export-cassette <session_id> -o <file.jsonl>
            exp_sid = export_cassette_path;
            exp_out = output_path_arg;
        } else {
            // Fallback syntax: --export-cassette <file.jsonl> paired with --replay / --session
            exp_out = export_cassette_path;
            exp_sid = !replay_session_id.empty() ? replay_session_id
                    : (!explicit_session_id.empty() ? explicit_session_id
                                                    : resume_session_id);
        }
        if (exp_sid.empty()) {
            std::fprintf(stderr,
                         "Error: --export-cassette <session_id> requires -o <file.jsonl> "
                         "(or pair --export-cassette <file.jsonl> with --replay <id> or --session <id>)\n");
            return 2;
        }
        proteus::Status est = proteus::export_session_cassette(store, exp_sid, exp_out);
        if (!est.ok()) {
            std::fprintf(stderr, "Error exporting cassette: %s\n", est.error->message.c_str());
            return 1;
        }
        std::fprintf(stderr, "Exported cassette for session %s -> %s\n",
                     proteus::sanitize_terminal_preview(exp_sid).c_str(),
                     proteus::sanitize_terminal_preview(exp_out).c_str());
        if (replay_session_id.empty() && replay_cassette_path.empty()) {
            return 0;
        }
    }
    if (!replay_session_id.empty() || !replay_cassette_path.empty()) {
        auto rres = !replay_session_id.empty()
                        ? proteus::replay_session_policies(store, replay_session_id, workspace,
                                                           &perms, &hooks, disabled_tools)
                        : proteus::replay_cassette_policies(replay_cassette_path, workspace, &perms,
                                                            &hooks, disabled_tools);
        if (!rres.ok()) {
            std::fprintf(stderr, "Error replaying policy check: %s\n",
                         rres.error->message.c_str());
            return 1;
        }
        if (output_format == "jsonl") {
            std::string jl = proteus::format_replay_report_jsonl(*rres.value);
            std::fwrite(jl.data(), 1, jl.size(), stdout);
        } else {
            std::string txt = proteus::format_replay_report_text(*rres.value);
            std::fwrite(txt.data(), 1, txt.size(), stdout);
        }
        std::fflush(stdout);
        return (fail_on_drift && rres.value->changed_decisions > 0) ? 1 : 0;
    }

    if (!positional.empty() && positional[0] == "mcp") {
        return cmd_mcp_subcommand(positional, mcp, output_path_arg);
    }
    if (!positional.empty() && positional[0] == "auth") {
        return cmd_auth_subcommand(positional, http, mcp, store, provider_flags.enterprise_domain, insecure);
    }
    if (!positional.empty() && positional[0] == "models") {
        return cmd_models_subcommand(positional, overlay, http, store, provider_arg, provider_flags, insecure);
    }

    if (!has_print && !chat_mode && !tui_mode && !watch_mode) {
        if (overlay.apparatus_manifest().has_value() &&
            overlay.apparatus_manifest()->default_print &&
            (!positional.empty() || !isatty(STDIN_FILENO))) {
            has_print = true;
            if (!positional.empty()) {
                prompt = positional[0];
            } else {
                prompt = "-";
            }
        } else if (!initial_prompt.empty() || (isatty(STDIN_FILENO) && isatty(STDOUT_FILENO))) {
            tui_mode = true;
        } else if (!resume_from_list) {
            print_usage();
            return 0;
        }
    }
    if (resume_from_list && (!tui_mode || has_print || chat_mode || watch_mode)) {
        std::fprintf(stderr, "Error: Without an ID, --resume opens a list, and that needs the TUI. --sessions prints the IDs, "
                             "and --continue takes the last session of this folder.\n");
        return 2;
    }

    // Resolve LLM provider configuration
    auto cfg_res = overlay.load_config();
    proteus::AppConfig cfg = cfg_res.ok() ? std::move(*cfg_res.value) : proteus::AppConfig{};
    const proteus::ModelFlags model_flags{provider_arg, provider_flags};
    // Not in scripts: what somebody picks in the TUI must not change their model.
    const bool has_user = tui_mode || (chat_mode && isatty(STDIN_FILENO));
    if (has_user) proteus::use_last_choice(store, overlay, cfg, model_flags);
    const bool remembers = has_user && provider_flags.base_url.empty();  // another server may have other models
    const auto provider = proteus::find_provider(cfg, provider_arg.empty() ? cfg.default_provider : provider_arg);
    if (!provider.ok()) {
        std::fprintf(stderr, "Error: %s\n", provider.error->message.c_str());
        return 2;
    }
    const proteus::ProviderConfig pcfg = proteus::provider_settings(cfg, *provider.value, provider_flags);

    proteus::AgentConfig acfg;
    acfg.context_window = provider_flags.context_window;
    acfg.context_window_explicit = provider_flags.context_window > 0;
    acfg.max_tokens = provider_flags.max_tokens;
    acfg.max_tokens_explicit = provider_flags.max_tokens > 0;
    proteus::use_provider(acfg, *provider.value, pcfg);
    acfg.workspace_dir = workspace;
    std::string eff_effort = proteus::to_lower(proteus::trim(pcfg.effort));
    if (eff_effort == "default" || eff_effort == "none") eff_effort.clear();
    if (!eff_effort.empty() && !proteus::parse_effort(eff_effort)) {
        std::fprintf(stderr, "Error: unknown effort '%s' (use default, off, minimal, low, medium, high, xhigh or max)\n",
                     eff_effort.c_str());
        return 2;
    }
    acfg.reasoning_effort = eff_effort;
    acfg.max_turns = (max_turns >= 0) ? max_turns : (cfg.max_turns >= 0 ? cfg.max_turns : 0);
    acfg.auto_compact_percent = (auto_compact_percent_cli >= 0) ? auto_compact_percent_cli
                                                                : cfg.auto_compact_percent;
    int64_t eff_shell_timeout = (cfg.shell_timeout_ms > 0) ? cfg.shell_timeout_ms : 120000;
    if (const char* env_to = std::getenv("PROTEUS_SHELL_TIMEOUT_MS"); env_to && *env_to) {
        char* end = nullptr;
        long long v = std::strtoll(env_to, &end, 10);
        if (end && end != env_to && *end == '\0' && v > 0) {
            eff_shell_timeout = static_cast<int64_t>(v);
        }
    }
    acfg.default_shell_timeout_ms = eff_shell_timeout;
    acfg.shell = tool_shell.spec;
    hooks.set_shell(shell);
    acfg.enable_meter = no_meter ? false : cfg.enable_meter;
    acfg.finish_gate = finish_gate_cli ? true : cfg.finish_gate;
    acfg.verify_script_path = !verify_script_cli.empty() ? verify_script_cli : cfg.verify_script_path;
    acfg.max_verify_retries =
        (verify_retries_cli >= 0) ? verify_retries_cli : std::clamp(cfg.max_verify_retries, 0, 5);
    acfg.verify_fail_closed = verify_fail_closed_cli ? true : cfg.verify_fail_closed;
    acfg.disabled_tools = disabled_tools;
    acfg.enable_tools = !no_tools;
    acfg.enable_feedback = !no_feedback;
    acfg.enable_instructions = !no_instructions;
    acfg.insecure_skip_verify = insecure;
    acfg.dry_run = dry_run_cli;

    if (!system_arg.empty()) {
        acfg.system_prompt = system_arg;
    } else if (auto sys = overlay.read_overlay_file("prompts/system.md"); sys.ok()) {
        acfg.system_prompt = proteus::to_valid_utf8(std::move(sys.value->content));
    }
    for (const auto& spath : append_system_files) {
        auto raw = proteus::OverlayFS::read_raw_file(spath);
        if (!raw.ok()) {
            std::fprintf(stderr, "Error reading --append-system-prompt-file (%s): %s\n",
                         spath.c_str(), raw.error->message.c_str());
            return 1;
        }
        if (!raw.value->empty()) {
            if (!acfg.system_prompt.empty()) acfg.system_prompt += "\n\n";
            acfg.system_prompt += proteus::to_valid_utf8(std::move(*raw.value));
        }
    }

    proteus::BackgroundTracker bg_tracker;
    proteus::ShellTaskManager shell_tasks;
    shell_tasks.set_tracker(&bg_tracker);
    if (watch_mode) {
        shell_tasks.set_note("Once this turn is over, you learn of its end only when the watch triggers again, and "
                             "after the last turn Proteus stops everything in the background. So wait for what you need.");
    } else if (has_print) {
        shell_tasks.set_note("Proteus ends with your final answer and stops everything in the background then, "
                             "so wait for what you need.");
    }
    proteus::AgentLoop agent(acfg, &http, &overlay, &store, &perms, &shell_tasks,
                             no_mcp ? nullptr : &mcp, &hooks, &bg_tracker);
    // Subagents in the background use everything above, so they end before it does.
    const struct EndBackgroundWork {
        proteus::BackgroundTracker& tracker;
        proteus::McpManager& mcp;
        ~EndBackgroundWork() {
            (void)tracker.cancel_all();
            mcp.shutdown();  // a subagent may be waiting for an answer from a server
            tracker.shutdown();
        }
    } end_background_work{bg_tracker, mcp};
    const auto earlier = store.list_sessions(1);
    const bool used_before = earlier.ok() && !earlier.value->empty();
    proteus::SessionRequest request;
    request.id = !explicit_session_id.empty() ? explicit_session_id : resume_session_id;
    request.create = !explicit_session_id.empty();
    request.newest = continue_newest;
    request.scripted = !tui_mode && !chat_mode;
    const auto opened = proteus::open_session(agent, store, cfg, request, model_flags);
    if (!opened.ok()) {
        std::fprintf(stderr, "Error: %s\n", opened.error->message.c_str());
        return 1;
    }
    if (request.scripted && !opened.value->empty()) std::fprintf(stderr, "proteus: %s\n", opened.value->c_str());

    std::vector<std::string> mcp_errs;
    if (!no_mcp && !mcp.configs().empty()) {
        mcp.set_sampling_handler(agent.make_mcp_sampling_handler());
        mcp.set_elicitation_handler(agent.make_mcp_elicitation_handler());
        if (!tui_mode) {
            auto connected = mcp.connect_all(&mcp_errs, /*allow_interactive_oauth=*/false, 10000,
                                             /*skip_cached_codemode=*/true);
            size_t auth_needed = 0;
            for (const auto& [name, st] : mcp.status_snapshot()) {
                if (st.state == proteus::McpServerState::AuthRequired) ++auth_needed;
                if (st.state == proteus::McpServerState::Error) {
                    std::fprintf(stderr, "Warning: MCP server %s isn't available: %s\n", name.c_str(), st.error.c_str());
                }
            }
            if (chat_mode) {
                if (!connected.empty()) {
                    std::fprintf(stderr, "[mcp] Connected %zu server(s), %zu tool(s) ready for Code Mode.\n",
                                 connected.size(), mcp.all_tools().size());
                }
                if (auth_needed > 0) {
                    std::fprintf(stderr, "[mcp] %zu server(s) require OAuth (run: proteus auth <server>).\n",
                                 auth_needed);
                }
            }
        }
    }

    const std::string old_rules = perms.old_rules_notice();
    const std::string new_shell = proteus::new_shell_notice(store, tool_shell, used_before);
    for (const std::string& notice : {old_rules, new_shell}) {
        if (!notice.empty() && !tui_mode) std::fprintf(stderr, "%s\n", notice.c_str());
    }

    if (tui_mode) {
        proteus::tui::TuiContext tctx;
        tctx.version = kVersion;
        tctx.agent = &agent;
        tctx.http = &http;
        tctx.overlay = &overlay;
        tctx.store = &store;
        tctx.remembers_choices = remembers;
        tctx.new_sessions = {*provider.value, pcfg};
        tctx.permissions = &perms;
        tctx.shell_tasks = &shell_tasks;
        tctx.bg_tracker = &bg_tracker;
        tctx.mcp = no_mcp ? nullptr : &mcp;
        tctx.hooks = &hooks;
        tctx.editor = proteus::tui::users_editor();

        proteus::tui::TuiApp app(tctx);
        if (!cli_image_paths.empty()) {
            std::vector<proteus::ImageAttachment> init_imgs;
            for (const auto& ip : cli_image_paths) {
                auto img = proteus::load_image_attachment(ip);
                if (!img.ok()) {
                    std::fprintf(stderr, "Error loading --image %s: %s\n",
                                 ip.c_str(), img.error->message.c_str());
                    return 2;
                }
                init_imgs.push_back(std::move(*img.value));
            }
            app.set_initial_images(std::move(init_imgs));
        }
        if (!initial_prompt.empty()) {
            app.set_initial_prompt(std::move(initial_prompt));
        }
        if (!store_problem.empty()) app.add_notice(store_problem, true);
        if (!trust.notice.empty()) app.add_notice(trust.notice, false);
        if (!ca_notice.empty()) app.add_notice(ca_notice, true);
        for (const auto& line : held_back) app.add_notice(line, false);
        if (!old_rules.empty()) app.add_notice(old_rules);
        if (!new_shell.empty()) app.add_notice(new_shell);
        for (const auto& w : hook_warns) app.add_notice("[hook warn] " + w, true);
        for (const auto& e : mcp_errs) app.add_notice("[mcp warn] " + e, true);
        if (!opened.value->empty()) app.add_notice(*opened.value, true);
        if (resume_from_list) app.choose_session(model_flags);
        return app.run();
    }

    bool jsonl = (output_format == "jsonl");
    auto make_callbacks = [&]() {
        proteus::AgentCallbacks cbs;
        if (jsonl) {
            cbs.on_raw_event = [](const proteus::StreamEvent& ev) {
                std::string line = proteus::format_stream_event_jsonl(ev);
                std::fwrite(line.data(), 1, line.size(), stdout);
                std::fputc('\n', stdout);
                std::fflush(stdout);
            };
        } else {
            cbs.on_text_delta = [](std::string_view d) {
                std::fwrite(d.data(), 1, d.size(), stdout);
                std::fflush(stdout);
            };
            cbs.on_reasoning_delta = [&](std::string_view d) {
                if (show_reasoning) {
                    std::fwrite(d.data(), 1, d.size(), stderr);
                    std::fflush(stderr);
                }
            };
            cbs.on_tool_start = [](const proteus::ToolCall& tc) {
                std::fprintf(stderr, "\n[tool -> %s] %s\n", tc.name.c_str(), tc.args_json.c_str());
                std::fflush(stderr);
            };
            cbs.on_tool_end = [](const proteus::ToolCall& tc, const proteus::ToolExecutionResult& r) {
                std::fprintf(stderr, "[tool <- %s] %s (%zu bytes)\n",
                             tc.name.c_str(), r.is_error ? "ERROR" : "ok", r.output.size());
                std::fflush(stderr);
            };
        }
        cbs.on_notice = [](const std::string& text) {
            std::fprintf(stderr, "\nWarning: %s\n", text.c_str());
            std::fflush(stderr);
        };
        cbs.on_info = [](const std::string& text) {
            std::fprintf(stderr, "\n%s\n", text.c_str());
            std::fflush(stderr);
        };
        return cbs;
    };

    agent.set_pause_callback([](const proteus::RetryPause& pause) {
        if (pause.ms <= 0) return;
        std::fprintf(stderr, "\n%s%s Trying again in %s.\n", pause.of_subagent ? "Subagent: " : "", pause.reason.c_str(),
                     proteus::duration_text(pause.ms).c_str());
        std::fflush(stderr);
    });

    // Reports a turn that failed or whose answer is incomplete. Returns whether all went well.
    auto report_turn = [&](const proteus::Result<proteus::TurnSummary>& res) {
        const proteus::TurnProblem problem = proteus::turn_problem(res);
        if (problem.message.empty()) return true;
        if (jsonl && !problem.kind.empty()) {
            std::fprintf(stdout, "%s\n", proteus::format_incomplete_jsonl(problem).c_str());
            std::fflush(stdout);
        }
        std::fprintf(stderr, "\nError: %s\n", problem.message.c_str());
        return false;
    };

    if (watch_mode) {
        // Enforce locked disabled_tools and Deny rules on both "watch" and "watch:auto_turn".
        if (std::find(disabled_tools.begin(), disabled_tools.end(), "watch") != disabled_tools.end() ||
            std::find(disabled_tools.begin(), disabled_tools.end(), "watch:auto_turn") != disabled_tools.end()) {
            std::fprintf(stderr, "Error: proteus watch is denied by locked policy (watch disabled).\n");
            return 1;
        }
        proteus::PermissionRequest watch_req;
        watch_req.tool_name = "watch";
        watch_req.target = !watch_file.empty() ? ("file:" + watch_file)
                         : !watch_cmd.empty() ? ("cmd:" + watch_cmd)
                         : !watch_pid.empty() ? ("pid:" + watch_pid)
                                              : ("timer:" + watch_every);
        watch_req.summary = "Watch " + watch_req.target;
        proteus::PermissionRequest auto_req;
        auto_req.tool_name = "watch:auto_turn";
        auto_req.target = watch_req.target + "@" + proteus::sha256_hex(watch_prompt).substr(0, 12);
        auto_req.summary = "Run proteus watch loop";
        auto_req.details = watch_prompt;
        auto watch_dec = perms.check(watch_req);
        if (!watch_dec.allowed) {
            std::fprintf(stderr, "Error: proteus watch denied by permission policy: %s\n",
                         watch_dec.reason.c_str());
            return 1;
        }
        auto auto_dec = perms.check(auto_req);
        if (!auto_dec.allowed) {
            std::fprintf(stderr, "Error: proteus watch auto-turn denied by permission policy: %s\n",
                         auto_dec.reason.c_str());
            return 1;
        }

        proteus::WatchLoopOptions wopts;
        wopts.shell_cmd = watch_cmd;
        wopts.shell_preset = shell.empty() ? "auto" : shell;  // a command of the user's own, as in hooks
        wopts.use_sandbox = sandbox;
        wopts.max_auto_turns = std::clamp(watch_max_turns_auto > 0 ? watch_max_turns_auto : 5, 1, 50);
        wopts.watch_req.workspace_dir = workspace;
        wopts.watch_req.trigger.action = proteus::WatchTriggerAction::WakeTurn;
        wopts.watch_req.trigger.prompt_template = watch_prompt;
        wopts.watch_req.trigger.only_on_failure = watch_only_on_failure;
        wopts.watch_req.trigger.max_auto_turns = wopts.max_auto_turns;
        wopts.watch_req.trigger.cooldown_ms = watch_cooldown_ms;
        wopts.watch_req.use_regex = !watch_literal;
        wopts.watch_req.ignore_case = watch_ignore_case;

        if (!watch_file.empty()) {
            wopts.watch_req.kind = proteus::WatcherKind::FileChange;
            wopts.watch_req.target = watch_file;
            wopts.watch_req.pattern = watch_glob;
            wopts.watch_req.repeat = (watch_max_triggers != 1);
            wopts.watch_req.max_triggers = (watch_max_triggers > 0) ? watch_max_triggers : 50;
            wopts.watch_req.interval_ms = 500;
        } else if (!watch_cmd.empty()) {
            wopts.watch_req.pattern = watch_output;
            wopts.watch_req.kind = watch_output.empty()
                                       ? proteus::WatcherKind::ProcessExit
                                       : proteus::WatcherKind::OutputRegex;
            if (!watch_output.empty()) {
                wopts.watch_req.repeat = (watch_max_triggers != 1);
                wopts.watch_req.max_triggers = (watch_max_triggers > 0) ? watch_max_triggers : 50;
            }
        } else if (!watch_pid.empty()) {
            wopts.watch_req.kind = proteus::WatcherKind::ProcessExit;
            wopts.watch_req.target = watch_pid;
        } else {
            wopts.watch_req.kind = proteus::WatcherKind::Timer;
            wopts.watch_req.delay_ms = watch_every_ms;
            wopts.watch_req.interval_ms = watch_every_ms;
            wopts.watch_req.repeat = (watch_max_triggers != 1);
            wopts.watch_req.max_triggers = (watch_max_triggers > 0) ? watch_max_triggers : 50;
        }

        g_watch_sig_cancel = 0;
        std::signal(SIGINT, handle_watch_signal);
        std::signal(SIGTERM, handle_watch_signal);
        wopts.should_cancel = []() { return g_watch_sig_cancel != 0; };

        wopts.on_started = [](const proteus::BgItemSnapshot& watcher) {
            const std::string about = watcher.detail + (watcher.notes.empty() ? "" : "\n" + watcher.notes);
            std::fprintf(stderr, "[watch %s] %s\n", watcher.id.c_str(), proteus::sanitize_terminal_preview(about).c_str());
            std::fflush(stderr);
        };
        wopts.on_trigger_start = [&](const proteus::BgEvent& ev) {
            if (jsonl) {
                std::string line = json_escape_watch_event("watch_trigger", ev);
                std::fwrite(line.data(), 1, line.size(), stdout);
                std::fputc('\n', stdout);
                std::fflush(stdout);
            } else {
                std::string safe_title = proteus::sanitize_terminal_preview(ev.title);
                std::fprintf(stderr, "\n[watch %s auto %d/%d] %s\n",
                             ev.trigger_watcher_id.c_str(), ev.trigger_index,
                             ev.trigger_max, safe_title.c_str());
                std::fflush(stderr);
            }
        };
        wopts.on_trigger_done = [&](const proteus::BgEvent& ev,
                                    const proteus::Result<proteus::TurnSummary>& res) {
            const proteus::TurnProblem problem = proteus::turn_problem(res);
            if (jsonl) {
                std::string line = json_escape_watch_event(
                    "watch_turn_done", ev, "status",
                    !problem.kind.empty() ? "incomplete" : res.ok() ? "ok" : "error");
                std::fwrite(line.data(), 1, line.size(), stdout);
                std::fputc('\n', stdout);
                std::fflush(stdout);
            } else if (!problem.message.empty()) {
                std::fprintf(stderr, "[watch %s error] %s\n",
                             ev.trigger_watcher_id.c_str(), problem.message.c_str());
                std::fflush(stderr);
            } else if (!res.value->final_text.empty()) {
                std::fputc('\n', stdout);
                std::fflush(stdout);
            }
        };

        auto wres = proteus::run_reactive_watch_loop(agent, bg_tracker, &shell_tasks,
                                                     wopts, make_callbacks());
        if (!wres.ok()) {
            std::fprintf(stderr, "Error: %s\n", wres.error->message.c_str());
            return 1;
        }
        warn_about_unfinished_tasks(bg_tracker);
        if (jsonl) {
            yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
            yyjson_mut_val* root = yyjson_mut_obj(doc);
            yyjson_mut_doc_set_root(doc, root);
            yyjson_mut_obj_add_str(doc, root, "type", "watch_done");
            yyjson_mut_obj_add_str(doc, root, "watcher_id", wres.value->watcher_id.c_str());
            yyjson_mut_obj_add_int(doc, root, "auto_turns", wres.value->auto_turns_executed);
            yyjson_mut_obj_add_int(doc, root, "errors", wres.value->errors);
            yyjson_mut_obj_add_bool(doc, root, "cancelled", wres.value->cancelled);
            size_t len = 0;
            char* raw = yyjson_mut_write(doc, 0, &len);
            if (raw) {
                std::fwrite(raw, 1, len, stdout);
                std::fputc('\n', stdout);
                std::fflush(stdout);
                std::free(raw);
            }
            yyjson_mut_doc_free(doc);
        } else {
            std::fprintf(stderr, "[watch done] %d auto-turn(s), %d error(s)%s\n",
                         wres.value->auto_turns_executed, wres.value->errors,
                         wres.value->cancelled ? " (cancelled)" : "");
        }
        return (wres.value->errors > 0 && !wres.value->cancelled) ? 1 : 0;
    }

    if (has_print) {
        std::vector<proteus::ImageAttachment> cli_images;
        for (const auto& ip : cli_image_paths) {
            auto img = proteus::load_image_attachment(ip);
            if (!img.ok()) {
                std::fprintf(stderr, "Error loading --image %s: %s\n",
                             ip.c_str(), img.error->message.c_str());
                return 2;
            }
            cli_images.push_back(std::move(*img.value));
        }
        const auto is_empty = [&] { return proteus::trim(prompt).empty() && cli_images.empty(); };
        if (!is_empty()) {
            auto whole = proteus::read_print_prompt(prompt, proteus::piped_limit(agent));
            if (!whole.ok()) {
                std::fprintf(stderr, "Error: %s\n", whole.error->message.c_str());
                return 1;
            }
            if (!whole.value->remark.empty()) std::fprintf(stderr, "proteus: %s\n", whole.value->remark.c_str());
            prompt = std::move(whole.value->text);
        }
        if (is_empty()) {
            std::fprintf(stderr, "Error: prompt is empty\n");
            return 2;
        }
        auto res = agent.run_turn(prompt, make_callbacks(), std::move(cli_images));
        if (!jsonl && res.ok() && !res.value->final_text.empty()) {
            std::fputc('\n', stdout);
            std::fflush(stdout);
        }
        const bool turn_ok = report_turn(res);
        warn_about_unfinished_tasks(bg_tracker);
        if (!res.ok()) return 1;
        if (agent.dry_run()) {
            std::string summary = agent.dry_run_overlay().summary();
            if (jsonl) {
                yyjson_mut_doc* d = yyjson_mut_doc_new(nullptr);
                yyjson_mut_val* r = yyjson_mut_obj(d);
                yyjson_mut_doc_set_root(d, r);
                yyjson_mut_obj_add_str(d, r, "type", "dry_run_summary");
                yyjson_mut_obj_add_uint(d, r, "staged_files",
                                        agent.dry_run_overlay().staged_file_count());
                yyjson_mut_obj_add_uint(d, r, "skipped_commands",
                                        agent.dry_run_overlay().skipped_commands().size());
                yyjson_mut_obj_add_strcpy(d, r, "summary", summary.c_str());
                size_t len = 0;
                char* s = yyjson_mut_write(d, 0, &len);
                if (s) {
                    std::fwrite(s, 1, len, stdout);
                    std::fputc('\n', stdout);
                    std::fflush(stdout);
                    std::free(s);
                }
                yyjson_mut_doc_free(d);
            } else {
                std::fprintf(stderr, "\n%s\n",
                             proteus::sanitize_terminal_preview(summary).c_str());
                std::string diffs = agent.dry_run_overlay().combined_unified_diff(workspace);
                if (!diffs.empty()) {
                    std::fprintf(stderr, "\n%s",
                                 proteus::sanitize_terminal_preview(diffs).c_str());
                }
                std::fflush(stderr);
            }
        }
        return turn_ok ? 0 : 1;
    }

    // Interactive CLI chat mode (--chat)
    const char* pleroma_agent = std::getenv("PLEROMA_AGENT");
    bool chat_push_title = isatty(STDOUT_FILENO) && !(pleroma_agent && *pleroma_agent);
    if (chat_push_title) {
        std::fputs("\x1b[22;0t\x1b]0;proteus\x07", stdout);
        std::fflush(stdout);
    }
    if (overlay.has_apparatus()) {
        const auto& am = *overlay.apparatus_manifest();
        std::fprintf(stderr, "%s %s (Proteus %s) interactive session %s (%s / %s)\n",
                     am.name.c_str(), am.version.c_str(),
                     kVersion, agent.session_id().c_str(),
                     agent.config().provider_label().c_str(), agent.config().model.c_str());
        if (!am.banner.empty()) {
            std::fprintf(stderr, "%s\n", am.banner.c_str());
        }
    } else {
        std::fprintf(stderr, "Proteus %s interactive session %s (%s / %s)\n",
                     kVersion, agent.session_id().c_str(),
                     agent.config().provider_label().c_str(), agent.config().model.c_str());
    }
    if (!opened.value->empty()) std::fprintf(stderr, "%s\n", opened.value->c_str());
    std::fprintf(stderr, "Commands: /model, /effort, /mode, /permissions, /tasks, /compact, /status, /hooks, /exit");
    for (const auto& pc : hooks.plugin_commands()) {
        std::fprintf(stderr, ", /%s", pc.name.c_str());
    }
    std::fprintf(stderr, "\n");

    char line[8192];
    while (true) {
        std::fprintf(stderr, "\nproteus> ");
        std::fflush(stderr);
        if (!std::fgets(line, sizeof(line), stdin)) break;
        std::string input = proteus::trim(line);
        if (input.empty()) continue;
        if (input == "/exit" || input == "/quit") break;
        if (input.starts_with("/model ")) {
            std::string m = proteus::trim(input.substr(7));
            if (!m.empty()) {
                agent.set_model(m);
                agent.save_settings();
                const bool kept = remembers && proteus::remember_choice(store, overlay, {.provider = agent.config().provider_label(), .model = m});
                std::fprintf(stderr, "Model: %s/%s%s\n", agent.config().provider_label().c_str(), agent.config().model.c_str(),
                             kept ? ", also for new sessions" : "");
            }
            continue;
        }
        if (input.starts_with("/effort ")) {
            const std::string level = proteus::to_lower(proteus::trim(input.substr(8)));
            if (level != "default" && level != "none" && !proteus::parse_effort(level)) {
                std::fprintf(stderr, "Unknown effort '%s' (use default, off, minimal, low, medium, high, xhigh or max)\n", level.c_str());
                continue;
            }
            agent.set_reasoning_effort(level);
            agent.save_settings();
            const std::string effort = agent.config().reasoning_effort.empty() ? "default" : agent.config().reasoning_effort;
            const bool kept = remembers && proteus::remember_choice(store, overlay, {.effort = effort});
            std::fprintf(stderr, "Effort: %s%s\n", effort.c_str(), kept ? ", also for new sessions" : "");
            continue;
        }
        if (input.starts_with("/mode ")) {
            auto pm = proteus::parse_approval_mode(proteus::trim(input.substr(6)));
            if (!pm.ok()) std::fprintf(stderr, "%s\n", pm.error->message.c_str());
            else {
                auto mst = perms.try_set_mode(*pm.value);
                if (!mst.ok()) {
                    std::fprintf(stderr, "Error: %s (mode remains: %s)\n",
                                 mst.error->message.c_str(),
                                 proteus::approval_mode_name(perms.mode()));
                } else {
                    std::fprintf(stderr, "Mode: %s\n", proteus::approval_mode_name(*pm.value));
                }
            }
            continue;
        }
        if (input == "/permissions" || input.starts_with("/permissions ")) {
            auto pres = perms.permissions_command(std::string_view(input).substr(12));
            std::fprintf(stderr, "%s\n", pres.ok() ? pres.value->c_str() : pres.error->message.c_str());
            continue;
        }
        if (input == "/tasks" || input == "/bg") {
            auto items = bg_tracker.list_snapshots(/*include_dismissed=*/true);
            std::string listing = proteus::BackgroundTracker::format_item_list(items, false);
            std::fprintf(stderr, "%s\n", listing.c_str());
            continue;
        }
        if (input.starts_with("/bg cancel ")) {
            std::string target = proteus::trim(input.substr(11));
            if (target == "all") {
                size_t n = bg_tracker.cancel_all();
                std::fprintf(stderr, "Cancelled %zu active background item(s).\n", n);
            } else {
                auto st = bg_tracker.cancel_item(target);
                if (!st.ok()) std::fprintf(stderr, "Error: %s\n", st.error->message.c_str());
                else std::fprintf(stderr, "Cancelled %s.\n", target.c_str());
            }
            continue;
        }
        if (input == "/status" || input == "/session") {
            std::fprintf(stderr, "session: %s (%zu messages)\n",
                         agent.session_id().c_str(), agent.messages().size());
            for (const auto& [k, v] : hooks.status_slots()) {
                std::fprintf(stderr, "  slot[%s]: %s\n", k.c_str(), v.c_str());
            }
            continue;
        }
        if (input == "/hooks") {
            std::fprintf(stderr, "%zu JS/TS plugin(s), %zu shell hook(s)\n",
                         hooks.loaded_plugins().size(), hooks.shell_hook_count());
            for (const auto& p : hooks.loaded_plugins()) {
                std::fprintf(stderr, "  [%s] %s (%s)\n",
                             proteus::layer_name(p.layer), p.name.c_str(), p.path.c_str());
            }
            continue;
        }
        if (input == "/compact" || input.starts_with("/compact ")) {
            std::string focus = input.size() > 9 ? proteus::trim(input.substr(9)) : "";
            std::fprintf(stderr, "Compacting the conversation...\n");
            const auto res = agent.compact(focus);
            if (res.ok()) std::fprintf(stderr, "%s\n", proteus::describe_compaction(*res.value).c_str());
            else std::fprintf(stderr, "Error: %s\n", res.error->message.c_str());
            continue;
        }
        if (input[0] == '/') {
            size_t sp = input.find(' ');
            std::string cmd_name = (sp == std::string::npos) ? input.substr(1) : input.substr(1, sp - 1);
            std::string cmd_arg = (sp == std::string::npos) ? "" : proteus::trim(input.substr(sp + 1));
            if (hooks.has_plugin_command(cmd_name)) {
                auto pres = hooks.invoke_plugin_command(cmd_name, cmd_arg);
                if (!pres.ok()) std::fprintf(stderr, "Command error: %s\n", pres.error->message.c_str());
                else if (!pres.value->empty()) std::fprintf(stderr, "%s\n", pres.value->c_str());
                continue;
            }
        }

        auto res = agent.run_turn(input, make_callbacks());
        if (!jsonl && res.ok() && !res.value->final_text.empty()) {
            std::fputc('\n', stdout);
            std::fflush(stdout);
        }
        (void)report_turn(res);
    }
    if (chat_push_title) {
        std::fputs("\x1b]0;\x07\x1b[23;0t", stdout);
        std::fflush(stdout);
    }
    return 0;
}
