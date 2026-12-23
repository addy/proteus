#include "overlay/overlay.hpp"

#include "core/json_compact.hpp"
#include "core/json_file.hpp"
#include "core/process_util.hpp"
#include "core/utf8.hpp"
#include "llm/provider.hpp"
#include "security/github_tokens.hpp"
#include "security/path_policy.hpp"
#include "security/project_trust.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#endif

namespace proteus {

const char* layer_name(Layer layer) {
    switch (layer) {
        case Layer::Zip:      return "zip";
        case Layer::User:     return "user";
        case Layer::Project:  return "proj";
        case Layer::Explicit: return "explicit";
    }
    return "unknown";
}

const char* overlay_lock_name(OverlayLock lock) {
    switch (lock) {
        case OverlayLock::None:    return "none";
        case OverlayLock::Project: return "project";
        case OverlayLock::All:     return "all";
    }
    return "none";
}

Result<OverlayLock> parse_overlay_lock(std::string_view sv) {
    std::string s = to_lower(trim(sv));
    if (s.empty() || s == "none") return Result<OverlayLock>::Ok(OverlayLock::None);
    if (s == "project") return Result<OverlayLock>::Ok(OverlayLock::Project);
    if (s == "all") return Result<OverlayLock>::Ok(OverlayLock::All);
    return Result<OverlayLock>::Err(
        "Invalid lock_overlay value (expected none, project, or all): " + std::string(sv));
}

Result<ApparatusManifest> parse_apparatus_manifest(std::string_view json_str_in) {
    yyjson_doc* doc = yyjson_read(json_str_in.data(), json_str_in.size(), 0);
    if (!doc) {
        return Result<ApparatusManifest>::Err("Invalid JSON in apparatus manifest");
    }
    yyjson_val* root = yyjson_doc_get_root(doc);
    if (!yyjson_is_obj(root)) {
        yyjson_doc_free(doc);
        return Result<ApparatusManifest>::Err("Apparatus manifest root must be a JSON object");
    }

    ApparatusManifest m;
    m.schema_version = static_cast<int>(json_i64(root, "schema_version", 1));
    m.name = json_str(root, "name");
    m.version = json_str(root, "version");
    m.description = json_str(root, "description");
    m.banner = json_str(root, "banner");
    m.base_proteus_version = json_str(root, "base_proteus_version");
    m.built_at = json_str(root, "built_at");
    m.read_only = json_bool(root, "read_only", false);
    m.lock_yolo = json_bool(root, "lock_yolo", false);
    m.lock_mode = json_bool(root, "lock_mode", false);
    m.default_mode = json_str(root, "default_mode");
    m.default_print = json_bool(root, "default_print", false);
    m.embedded_mcp_cache = json_bool(root, "embedded_mcp_cache", false);
    m.policy_sha256 = json_str(root, "policy_sha256");

    std::string lo = json_str(root, "lock_overlay");
    if (!lo.empty()) {
        auto parsed_lo = parse_overlay_lock(lo);
        if (!parsed_lo.ok()) {
            yyjson_doc_free(doc);
            return Result<ApparatusManifest>::Err(parsed_lo.error->message);
        }
        m.lock_overlay = *parsed_lo.value;
    }

    if (yyjson_val* dt = yyjson_obj_get(root, "disabled_tools"); yyjson_is_arr(dt)) {
        size_t i = 0, n = 0;
        yyjson_val* v = nullptr;
        yyjson_arr_foreach(dt, i, n, v) {
            if (yyjson_is_str(v)) m.disabled_tools.emplace_back(yyjson_get_str(v));
        }
    }

    if (yyjson_val* entries = yyjson_obj_get(root, "entries_sha256"); yyjson_is_obj(entries)) {
        size_t i = 0, n = 0;
        yyjson_val* k = nullptr;
        yyjson_val* v = nullptr;
        yyjson_obj_foreach(entries, i, n, k, v) {
            if (yyjson_is_str(k) && yyjson_is_str(v)) {
                m.entries_sha256[yyjson_get_str(k)] = yyjson_get_str(v);
            }
        }
    }

    yyjson_doc_free(doc);
    return Result<ApparatusManifest>::Ok(std::move(m));
}

void sort_strings(std::vector<std::string>& v) {
    std::sort(v.begin(), v.end());
}

static bool path_exists_file(const std::string& path) {
    struct stat st {};
    if (stat(path.c_str(), &st) != 0) return false;
    return S_ISREG(st.st_mode);
}

static bool path_exists_dir(const std::string& path) {
    struct stat st {};
    if (stat(path.c_str(), &st) != 0) return false;
    return S_ISDIR(st.st_mode);
}

// True when both paths lead to the same folder, whatever links, letter case or drive notation
// they use.
static bool overlay_same_dir(const std::string& a, const std::string& b) {
    struct stat sa {};
    struct stat sb {};
    if (a.empty() || b.empty()) return false;
    if (stat(a.c_str(), &sa) != 0 || stat(b.c_str(), &sb) != 0) return false;
    return S_ISDIR(sa.st_mode) && sa.st_ino != 0 && sa.st_ino == sb.st_ino && sa.st_dev == sb.st_dev;
}

static std::string get_cwd_str() {
    char buf[4096];
    if (getcwd(buf, sizeof(buf)) != nullptr) {
        return normalize_slashes(std::string(buf));
    }
    return ".";
}

static std::string find_home_config_dir() {
    const char* var = "HOME";
#ifdef __COSMOPOLITAN__
    if (IsWindows()) var = "USERPROFILE";
#endif
    const char* home = std::getenv(var);
    return home && *home ? join_path(normalize_slashes(home), ".proteus") : "";
}

static std::string find_project_config_dir(std::string_view start_cwd) {
    std::string cur = start_cwd.empty() ? get_cwd_str() : normalize_slashes(std::string(start_cwd));
    for (int depth = 0; depth < 64 && !cur.empty(); ++depth) {
        std::string candidate = join_path(cur, ".proteus");
        if (path_exists_dir(candidate)) {
            return candidate;
        }
        // Stop walking upward at git root.
        if (path_exists_dir(join_path(cur, ".git")) || path_exists_file(join_path(cur, ".git"))) {
            break;
        }
        size_t slash = cur.find_last_of('/');
        if (slash == std::string::npos || slash == 0) {
            break;
        }
        // Stop at Windows drive root like "C:" or "/c"
        if (slash == 2 && cur[1] == ':') {
            break;
        }
        cur.resize(slash);
    }
    return "";
}

PlatformInfo get_platform_info() {
    PlatformInfo info;

#ifdef __COSMOPOLITAN__
    if (IsLinux())        info.os_name = "linux";
    else if (IsWindows()) info.os_name = "windows";
    else if (IsXnu())     info.os_name = "macos";
    else if (IsFreebsd()) info.os_name = "freebsd";
    else if (IsOpenbsd()) info.os_name = "openbsd";
    else if (IsNetbsd())  info.os_name = "netbsd";
    else                  info.os_name = "unknown";

    if (const char* exe = GetProgramExecutableName(); exe && *exe) {
        info.exe_path = exe;
    }
#elif defined(_WIN32)
    info.os_name = "windows";
#elif defined(__APPLE__)
    info.os_name = "macos";
#elif defined(__linux__)
    info.os_name = "linux";
#else
    info.os_name = "unix";
#endif

#if defined(__x86_64__) || defined(_M_X64)
    info.arch_name = "x86_64";
#elif defined(__aarch64__) || defined(_M_ARM64)
    info.arch_name = "aarch64";
#else
    info.arch_name = "unknown";
#endif

    // Check if Cosmopolitan's /zip/ virtual filesystem is mounted and readable.
    DIR* d = opendir("/zip");
    if (d != nullptr) {
        info.has_zip_fs = true;
        closedir(d);
    } else {
        info.has_zip_fs = path_exists_file("/zip/config.json") ||
                          path_exists_file("/zip/certs/cacert.pem");
    }

    return info;
}

static std::string strip_yaml_quotes(std::string s) {
    s = trim(s);
    if (s.size() >= 2 && ((s.front() == '"' && s.back() == '"') ||
                          (s.front() == '\'' && s.back() == '\''))) {
        return s.substr(1, s.size() - 2);
    }
    return s;
}

Result<Skill> parse_skill_markdown(std::string_view content,
                                   std::string_view fallback_name,
                                   std::string_view skill_md_path,
                                   std::string_view dir_path,
                                   Layer layer) {
    Skill skill;
    skill.name = std::string(fallback_name);
    skill.skill_md_path = std::string(skill_md_path);
    skill.dir_path = std::string(dir_path);
    skill.layer = layer;

    const std::string clean = to_valid_utf8(std::string(content));
    content = clean;

    // Strip UTF-8 BOM if present.
    if (content.size() >= 3 &&
        static_cast<unsigned char>(content[0]) == 0xEF &&
        static_cast<unsigned char>(content[1]) == 0xBB &&
        static_cast<unsigned char>(content[2]) == 0xBF) {
        content.remove_prefix(3);
    }

    auto starts_with_dash = [](std::string_view sv) {
        return sv.starts_with("---\n") || sv.starts_with("---\r\n");
    };

    if (starts_with_dash(content)) {
        size_t pos = content.find('\n');
        pos = (pos == std::string_view::npos) ? content.size() : pos + 1;
        bool closed = false;
        while (pos < content.size()) {
            size_t nl = content.find('\n', pos);
            std::string_view line = (nl == std::string_view::npos)
                                        ? content.substr(pos)
                                        : content.substr(pos, nl - pos);
            if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
            pos = (nl == std::string_view::npos) ? content.size() : nl + 1;

            if (line == "---" || line == "...") {
                closed = true;
                break;
            }
            if (line.empty() || line[0] == '#') continue;

            size_t colon = line.find(':');
            if (colon == std::string_view::npos) continue;
            std::string key = to_lower(trim(line.substr(0, colon)));
            std::string val = strip_yaml_quotes(std::string(line.substr(colon + 1)));

            if (key == "name" && !val.empty()) {
                skill.name = std::move(val);
            } else if (key == "description") {
                skill.description = std::move(val);
            } else if (key == "version") {
                skill.version = std::move(val);
            }
        }
        if (closed) {
            skill.body = trim(content.substr(pos));
        } else {
            skill.body = trim(content);
        }
    } else {
        skill.body = trim(content);
    }

    if (skill.name.empty()) {
        return Result<Skill>::Err("Skill has empty name: " + std::string(skill_md_path));
    }
    return Result<Skill>::Ok(std::move(skill));
}

OverlayFS OverlayFS::create_default(std::string_view cwd_override) {
    std::string user = user_config_dir();
    std::string project = find_project_config_dir(cwd_override);
    // Outside a repository the search can end at the home folder. Where that is also the user
    // folder, it loads once.
    if (overlay_same_dir(project, user)) project.clear();
    OverlayFS overlay("/zip", std::move(user), std::move(project));
    overlay.project_is_home_ = overlay_same_dir(overlay.project_root_, find_home_config_dir());
    if (!overlay.project_root_.empty() && !overlay.project_is_home_) overlay.withhold_project();
    return overlay;
}

OverlayFS::OverlayFS(std::string zip_root, std::string user_root, std::string project_root)
    : zip_root_(std::move(zip_root)),
      user_root_(std::move(user_root)),
      project_root_(std::move(project_root)) {
    if (project_root_.empty()) use_project_snapshot({});
    load_apparatus_from_zip();
}

void OverlayFS::load_apparatus_from_zip() {
    if (zip_root_.empty()) return;
    auto raw = read_raw_file(join_path(zip_root_, "apparatus.json"));
    if (!raw.ok()) return;
    auto parsed = parse_apparatus_manifest(*raw.value);
    if (!parsed.ok()) return;
    lock_mode_ = parsed.value->lock_overlay;
    apparatus_ = std::move(*parsed.value);
}

const std::string& OverlayFS::user_root() const {
    if (lock_mode_ == OverlayLock::All) return empty_root_;
    return user_root_;
}

const std::string& OverlayFS::project_root() const {
    if (project_source_ == ProjectSource::Withheld) return empty_root_;
    return project_skills_root();
}

const std::string& OverlayFS::project_skills_root() const {
    if (lock_mode_ != OverlayLock::None) return empty_root_;
    return project_root_;
}

const std::string& OverlayFS::layer_root(Layer layer) const {
    switch (layer) {
        case Layer::Zip:      return zip_root_;
        case Layer::User:     return user_root();
        case Layer::Project:  return project_root();
        case Layer::Explicit: break;
    }
    return empty_root_;
}

// File names match the way the host's file system matches them.
static std::string overlay_file_key(std::string_view path) {
#ifdef __COSMOPOLITAN__
    if (IsWindows() || IsXnu()) return to_lower(path);
#endif
    return std::string(path);
}

void OverlayFS::use_project_snapshot(const std::map<std::string, std::string>& files, bool trusted,
                                     const std::set<std::string>& unread) {
    project_source_ = ProjectSource::Snapshot;
    project_trusted_ = trusted;
    snapshot_ = std::make_shared<Snapshot>();
    for (const auto& [path, content] : files) {
        snapshot_->files[overlay_file_key(path)] = {path, content};
    }
    for (const auto& path : unread) snapshot_->unread[overlay_file_key(path)] = path;
}

void OverlayFS::update_project_snapshot(const std::string& rel_path,
                                        std::optional<std::string> content) const {
    if (project_source_ != ProjectSource::Snapshot) return;
    std::lock_guard<std::mutex> lk(snapshot_->mu);
    snapshot_->unread.erase(overlay_file_key(rel_path));  // either it is gone, or its content is known now
    if (content) {
        snapshot_->files[overlay_file_key(rel_path)] = {rel_path, std::move(*content)};
    } else {
        snapshot_->files.erase(overlay_file_key(rel_path));
    }
}

Result<std::string> OverlayFS::read_layer_file(Layer layer, std::string_view rel_path) const {
    if (layer == Layer::Project && project_source_ == ProjectSource::Snapshot) {
        if (lock_mode_ == OverlayLock::None) {
            std::lock_guard<std::mutex> lk(snapshot_->mu);
            auto it = snapshot_->files.find(overlay_file_key(rel_path));
            if (it != snapshot_->files.end()) return Result<std::string>::Ok(it->second.content);
            if (snapshot_->unread.count(overlay_file_key(rel_path))) {
                return Result<std::string>::Err("Can't read " + printable_path(join_path(project_root_, rel_path)));
            }
        }
        return Result<std::string>::Err("Not in the project folder: " + std::string(rel_path), kErrNoFile);
    }
    const std::string& root = layer_root(layer);
    if (root.empty()) {
        return Result<std::string>::Err(std::string("No folder for layer ") + layer_name(layer), kErrNoFile);
    }
    const std::string path = join_path(root, rel_path);
    auto raw = read_raw_file(path);
    struct stat st {};
    if (!raw.ok() && raw.error->code == kErrNoFile && lstat(path.c_str(), &st) == 0) {
        return Result<std::string>::Err("Can't read " + printable_path(path) + ": it is a link to a file that doesn't exist");
    }
    return raw;
}

std::vector<std::string> OverlayFS::list_layer_files(Layer layer, std::string_view rel_dir, std::string* problem) const {
    std::vector<std::string> names;
    if (layer == Layer::Project && project_source_ == ProjectSource::Snapshot) {
        if (lock_mode_ == OverlayLock::None) {
            const std::string prefix = overlay_file_key(rel_dir) + "/";
            std::lock_guard<std::mutex> lk(snapshot_->mu);
            const auto add = [&](const std::string& key, const std::string& path) {
                if (key.starts_with(prefix)) names.push_back(path.substr(prefix.size(), path.find('/', prefix.size()) - prefix.size()));
            };
            for (const auto& [key, file] : snapshot_->files) add(key, file.path);
            for (const auto& [key, path] : snapshot_->unread) add(key, path);
            if (problem && snapshot_->unread.count(overlay_file_key(rel_dir))) *problem = "Can't read " + printable_path(join_path(project_root_, rel_dir));
        }
    } else if (const std::string& root = layer_root(layer); !root.empty()) {
        const std::string folder = join_path(root, rel_dir);
        struct stat st {};
        if (DIR* dir = opendir(folder.c_str())) {
            while (struct dirent* ent = readdir(dir)) {
                std::string name(ent->d_name);
                if (name != "." && name != "..") names.push_back(std::move(name));
            }
            closedir(dir);
        } else if (const int why = errno; problem && lstat(folder.c_str(), &st) == 0) {
            *problem = "Can't read " + printable_path(folder) + ": " + (why == ENOENT ? "it is a link to a folder that doesn't exist" : std::strerror(why));
        }
    }
    sort_strings(names);
    names.erase(std::unique(names.begin(), names.end()), names.end());
    return names;
}

Result<std::string> OverlayFS::read_zip_file(std::string_view rel_path) const {
    if (zip_root_.empty()) {
        return Result<std::string>::Err("Zip root not configured", kErrNoFile);
    }
    return read_raw_file(join_path(zip_root_, rel_path));
}

Result<std::string> OverlayFS::read_raw_file(const std::string& path) {
    const auto cant_read = [&](int why) {
        return Result<std::string>::Err("Can't read " + printable_path(path) + ": " + std::strerror(why));
    };
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) {
        const int why = errno;
        if (why != ENOENT && why != ENOTDIR) return cant_read(why);
        return Result<std::string>::Err("Cannot open file: " + path, kErrNoFile);
    }

    std::string data;
    char buf[16384];
    while (true) {
        size_t n = std::fread(buf, 1, sizeof(buf), f);
        if (n > 0) {
            data.append(buf, n);
        }
        if (n < sizeof(buf)) {
            if (std::ferror(f)) {
                const int why = errno;
                std::fclose(f);
                return cant_read(why);
            }
            break;
        }
    }
    std::fclose(f);
    return Result<std::string>::Ok(std::move(data));
}

Result<OverlayFile> OverlayFS::read_overlay_file(std::string_view rel_path) const {
    for (Layer layer : {Layer::Project, Layer::User, Layer::Zip}) {
        auto res = read_layer_file(layer, rel_path);
        if (res.ok()) {
            OverlayFile f;
            f.content = std::move(*res.value);
            f.resolved_path = join_path(layer_root(layer), rel_path);
            f.layer = layer;
            return Result<OverlayFile>::Ok(std::move(f));
        }
    }
    return Result<OverlayFile>::Err("Overlay file not found: " + std::string(rel_path));
}

Result<OverlayFile> OverlayFS::load_ca_bundle(std::string_view explicit_path, std::string* notice) const {
    if (!explicit_path.empty()) {
        std::string p(explicit_path);
        auto res = read_raw_file(p);
        if (!res.ok()) return Result<OverlayFile>::Err(res.error->message);
        return Result<OverlayFile>::Ok(OverlayFile{std::move(*res.value), std::move(p), Layer::Explicit});
    }
    std::string unreadable;
    if (const char* env_ca = std::getenv("SSL_CERT_FILE"); env_ca && *env_ca) {
        std::string p(env_ca);
        auto res = read_raw_file(p);
        if (res.ok()) {
            return Result<OverlayFile>::Ok(OverlayFile{std::move(*res.value), std::move(p), Layer::Explicit});
        }
        unreadable = std::move(p);
    }
    auto list = read_overlay_file("certs/cacert.pem");
    if (notice && !unreadable.empty() && list.ok()) {
        *notice = "SSL_CERT_FILE has no effect, because " + native_path(unreadable) + " can't be read. Proteus uses " +
                  (list.value->layer == Layer::Zip ? "its built-in list of certificates"
                                                   : "the certificates in " + native_path(list.value->resolved_path)) + ".";
    }
    return list;
}

void OverlayFS::scan_skills_in_layer(const std::string& root,
                                     Layer layer,
                                     std::map<std::string, Skill>& out) const {
    if (root.empty()) return;
    std::string skills_dir = join_path(root, "skills");
    DIR* dir = opendir(skills_dir.c_str());
    if (!dir) return;

    while (struct dirent* ent = readdir(dir)) {
        std::string entry_name(ent->d_name);
        if (entry_name == "." || entry_name == "..") continue;
        // Strip trailing slash if a VFS returns directory names with '/'.
        while (!entry_name.empty() && entry_name.back() == '/') {
            entry_name.pop_back();
        }
        if (entry_name.empty()) continue;

        std::string subdir = join_path(skills_dir, entry_name);
        std::string skill_md = join_path(subdir, "SKILL.md");
        auto raw = read_raw_file(skill_md);
        if (!raw.ok()) continue;

        auto parsed = parse_skill_markdown(*raw.value, entry_name, skill_md, subdir, layer);
        if (!parsed.ok()) continue;

        // Enumerate companion files inside the skill directory.
        if (DIR* sdir = opendir(subdir.c_str())) {
            while (struct dirent* sent = readdir(sdir)) {
                std::string sname(sent->d_name);
                if (sname == "." || sname == ".." || sname == "SKILL.md") continue;
                parsed.value->companion_files.push_back(std::move(sname));
            }
            closedir(sdir);
            sort_strings(parsed.value->companion_files);
        }

        // Higher layers overwrite lower layers by canonical skill name.
        out[parsed.value->name] = std::move(*parsed.value);
    }
    closedir(dir);
}

std::vector<Skill> OverlayFS::list_skills() const {
    std::map<std::string, Skill> merged;
    // Ascending precedence so Project > User > Zip. Until a project is trusted, its skills only add names.
    if (!project_trusted_) scan_skills_in_layer(project_skills_root(), Layer::Project, merged);
    scan_skills_in_layer(zip_root_, Layer::Zip, merged);
    scan_skills_in_layer(user_root(), Layer::User, merged);
    if (project_trusted_) scan_skills_in_layer(project_skills_root(), Layer::Project, merged);

    std::vector<Skill> result;
    result.reserve(merged.size());
    for (auto& [_, skill] : merged) {
        result.push_back(std::move(skill));
    }
    return result;
}

static std::string overlay_expand_env_vars(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '$' && i + 2 < in.size() && in[i + 1] == '{') {
            size_t close = in.find('}', i + 2);
            if (close != std::string_view::npos) {
                std::string name(in.substr(i + 2, close - i - 2));
                if (const char* v = std::getenv(name.c_str())) out += v;
                i = close;
                continue;
            }
        }
        out.push_back(in[i]);
    }
    return out;
}

// The texts among the settings of a provider
static constexpr std::pair<const char*, std::string ProviderConfig::*> kProviderTexts[] = {
    {"base_url", &ProviderConfig::base_url},       {"model", &ProviderConfig::model},
    {"effort", &ProviderConfig::effort},           {"api_key_env", &ProviderConfig::api_key_env},
    {"api_key", &ProviderConfig::api_key},         {"api_mode", &ProviderConfig::api_mode},
    {"auth_mode", &ProviderConfig::auth_mode},     {"aws_profile", &ProviderConfig::aws_profile},
    {"aws_region", &ProviderConfig::aws_region},   {"aws_service", &ProviderConfig::aws_service},
    {"enterprise_domain", &ProviderConfig::enterprise_domain},
};

static void read_provider_settings(JsonSettings& from, ProviderConfig& to, bool expand_env, const std::string& file) {
    const auto expanded = [&](const std::string& text) { return expand_env ? overlay_expand_env_vars(text) : text; };
    from.text("base_url", to.base_url);
    from.text("model", to.model);
    from.choice("effort", to.effort, effort_choices());
    if (std::string variable; from.text("api_key_env", variable)) {
        const char* key = std::getenv(variable.c_str());
        if (variable.empty() || (key && *key) || (!may_be_key(variable) && variable.find_first_of("-.") == std::string::npos)) to.api_key_env = variable;
        else from.wrong("has to be the name of a variable, such as OPENAI_API_KEY. The key itself can be in \"api_key\".");
    }
    if (from.text("api_key", to.api_key)) to.api_key = expanded(to.api_key);
    from.choice("api_mode", to.api_mode, api_mode_choices());
    from.choice("auth_mode", to.auth_mode, Choices{{"api_key", "aws_sigv4", "copilot"}});
    from.text("aws_profile", to.aws_profile);
    from.text("aws_region", to.aws_region);
    from.text("aws_service", to.aws_service);
    from.text("enterprise_domain", to.enterprise_domain);
    if (const auto n = from.number("context_window", 1, INT64_MAX)) to.context_window = *n;
    if (const auto n = from.number("max_tokens", 1, INT32_MAX)) to.max_tokens = static_cast<int>(*n);
    std::map<std::string, std::string> headers;
    from.named_texts("headers", headers);
    for (const auto& name : from.used()) {
        if (name != "headers") to.from[name] = file;
    }
    for (const auto& [name, value] : headers) {
        to.headers[name] = expanded(value);
        to.from["headers." + name] = file;
    }
}

// Adds what is wrong in the file to cfg.mistakes. Returns false if it can't be read at all.
static bool merge_config_json(const std::string& path, const std::string& json_str, AppConfig& cfg, bool expand_env) {
    const std::string source = printable_path(path);
    const JsonFile file(source, json_str);
    if (!file.root()) {
        cfg.mistakes.push_back(file.problem() + ". Proteus uses nothing from this file.");
        return false;
    }
    JsonSettings from(file, file.root(), cfg.mistakes);
    from.text("default_provider", cfg.default_provider);
    from.choice("default_effort", cfg.default_effort, effort_choices());
    if (const auto n = from.number("max_turns", 0, INT32_MAX)) cfg.max_turns = static_cast<int>(*n);
    if (const auto n = from.number("context_window", 1, INT64_MAX)) cfg.context_window = *n;
    if (const auto n = from.number("max_tokens", 1, INT32_MAX)) cfg.max_tokens = static_cast<int>(*n);
    if (const auto n = from.number("auto_compact_percent", 0, 100)) cfg.auto_compact_percent = static_cast<int>(*n);
    if (const auto n = from.number("shell_timeout_ms", 1, INT64_MAX)) cfg.shell_timeout_ms = *n;
    from.text("shell", cfg.shell);
    from.flag("enable_meter", cfg.enable_meter);
    from.flag("finish_gate", cfg.finish_gate);
    from.text("verify_script", cfg.verify_script_path);
    if (const auto n = from.number("max_verify_retries", 0, INT64_MAX)) cfg.max_verify_retries = static_cast<int>(std::min<int64_t>(*n, 5));
    from.flag("verify_fail_closed", cfg.verify_fail_closed);
    from.flag("notifications", cfg.notifications);
    for (const auto& name : from.used()) cfg.from[name] = source;
    yyjson_val* providers = from.object("providers");

    // Settings that somebody has put one level too high or too low
    std::map<std::string, std::string> belongs_in_provider, belongs_at_top;
    JsonSettings none(file, nullptr, cfg.mistakes);
    ProviderConfig unused;
    read_provider_settings(none, unused, false, "");
    for (const auto& name : none.names()) belongs_in_provider[name] = "is a setting of a provider, so it belongs in its entry in \"providers\".";
    belongs_in_provider["provider"] = "is called \"default_provider\" here.";
    belongs_in_provider["effort"] = "is called \"default_effort\" here.";
    for (const auto& name : from.names()) belongs_at_top[name] = "belongs at the top of the file, next to \"providers\".";
    from.check_names(belongs_in_provider);

    size_t i = 0, n = 0;
    yyjson_val* name = nullptr;
    yyjson_val* value = nullptr;
    JsonSettings entries(file, providers, cfg.mistakes, true, true);
    std::set<std::string> seen;
    yyjson_obj_foreach(providers, i, n, name, value) {
        const char* provider = yyjson_get_str(name);
        if ((is_note(name) && !yyjson_is_obj(value)) || !seen.insert(provider).second) continue;
        yyjson_val* entry = entries.object(provider);
        if (!entry) continue;
        JsonSettings settings(file, entry, cfg.mistakes);
        read_provider_settings(settings, cfg.providers[provider], expand_env, source);
        settings.check_names(belongs_at_top);
    }
    entries.check_names();
    return true;
}

std::vector<std::string> config_mistakes(const std::string& path, const std::string& json) {
    AppConfig cfg;
    (void)merge_config_json(path, json, cfg, false);
    return cfg.mistakes;
}

void copy_source(const std::string& name, const SettingSources& from, SettingSources& to) {
    const auto source = from.find(name);
    if (source != from.end()) to[name] = source->second;
    else to.erase(name);
}

// `settings` with everything that `changes` has.
ProviderConfig with_changes(ProviderConfig settings, const ProviderConfig& changes) {
    const auto take = [&](const std::string& name, auto& setting, const auto& change) {
        setting = change;
        copy_source(name, changes.from, settings.from);
    };
    if (!changes.api_key_env.empty()) {  // or the key would win over the variable
        settings.api_key.clear();
        settings.from.erase("api_key");
    }
    for (const auto& [name, text] : kProviderTexts) {
        if (!(changes.*text).empty()) take(name, settings.*text, changes.*text);
    }
    if (changes.context_window > 0) take("context_window", settings.context_window, changes.context_window);
    if (changes.max_tokens > 0) take("max_tokens", settings.max_tokens, changes.max_tokens);
    for (const auto& [header, value] : changes.headers) take("headers." + header, settings.headers[header], value);
    return settings;
}

// What the built-in provider behind a name has: "claude" is another name for "anthropic", and
// "openai-responses" uses the settings of "openai", except for the API chosen there.
static ProviderConfig settings_behind(const AppConfig& cfg, const std::string& name) {
    const std::string builtin = canonical_provider_name(name);
    const bool shares_openai = builtin == "openai-responses" || builtin == "openai-chat";
    const auto it = cfg.providers.find(shares_openai ? "openai" : builtin);
    if (it == cfg.providers.end() || it->first == name) return {};
    ProviderConfig settings = it->second;
    if (shares_openai) {  // the name says which API
        settings.api_mode.clear();
        settings.from.erase("api_mode");
    }
    return settings;
}

ProviderConfig provider_entry(const AppConfig& cfg, const std::string& name) {
    const auto it = cfg.providers.find(name);
    return it != cfg.providers.end() ? it->second : settings_behind(cfg, name);
}

// An entry without an address of its own takes everything it leaves out from the provider behind its name.
static void complete_providers(AppConfig& cfg) {
    const AppConfig written = cfg;
    for (auto& [name, settings] : cfg.providers) {
        if (settings.base_url.empty()) settings = with_changes(settings_behind(written, name), settings);
    }
}

// The same as assets/config.json, for when that is absent. A test compares them.
static AppConfig built_in_config() {
    AppConfig cfg;
    cfg.default_provider = "openai";
    {
        ProviderConfig p;
        p.base_url = "https://api.anthropic.com";
        p.model = "claude-opus-5-6";
        p.api_key_env = "ANTHROPIC_API_KEY";
        cfg.providers["anthropic"] = std::move(p);
    }
    {
        ProviderConfig p;
        p.base_url = "https://api.openai.com";
        p.model = "gpt-6.2-sol";
        p.api_key_env = "OPENAI_API_KEY";
        cfg.providers["openai"] = std::move(p);
    }
    {
        ProviderConfig p;
        p.base_url = "https://generativelanguage.googleapis.com";
        p.model = "gemini-3.8-flash";
        p.api_key_env = "GEMINI_API_KEY";
        cfg.providers["gemini"] = std::move(p);
    }
    {
        ProviderConfig p;
        p.base_url = "https://bedrock-mantle.us-east-1.api.aws/openai/v1";
        p.model = "openai.gpt-6.3-astra";
        p.api_key_env = "AWS_BEARER_TOKEN_BEDROCK";
        p.auth_mode = "aws_sigv4";
        p.aws_region = "us-east-1";
        p.aws_service = "bedrock-mantle";
        cfg.providers["bedrock-mantle"] = std::move(p);
    }
    {
        ProviderConfig p;
        p.base_url = "";
        p.model = "gpt-6.1-sol";
        p.api_key_env = "COPILOT_GITHUB_TOKEN";
        p.auth_mode = "copilot";
        cfg.providers["copilot"] = std::move(p);
    }
    return cfg;
}

// What the packed file only repeats is still the default.
static void forget_usual_sources(AppConfig& cfg, const AppConfig& usual) {
    if (cfg.default_provider == usual.default_provider) cfg.from.erase("default_provider");
    for (const auto& [name, entry] : usual.providers) {
        ProviderConfig& packed = cfg.providers[name];
        for (const auto& [setting, text] : kProviderTexts) {
            if (packed.*text == entry.*text) packed.from.erase(setting);
        }
    }
}

Result<AppConfig> OverlayFS::load_config() const {
    AppConfig cfg = built_in_config();
    AppConfig own;  // without the project's changes
    bool has_project = false;
    for (Layer layer : {Layer::Zip, Layer::User, Layer::Project}) {
        auto raw = read_layer_file(layer, "config.json");
        if (raw.ok()) {
            has_project = layer == Layer::Project && !project_is_home_;
            if (has_project) own = cfg;
            // Only the packed /zip/ layer may name environment variables inside its values.
            merge_config_json(join_path(layer_root(layer), "config.json"), *raw.value, cfg, /*expand_env=*/layer == Layer::Zip);
            if (layer == Layer::Zip) forget_usual_sources(cfg, built_in_config());
        } else if (raw.error->code != kErrNoFile) {
            cfg.mistakes.push_back(raw.error->message + ". Proteus uses nothing from this file.");
        }
    }
    complete_providers(cfg);
    if (has_project) {
        // Last, because nothing may change an address or a key after this.
        complete_providers(own);
        keep_github_tokens_home(cfg, own, join_path(user_root_, "config.json"));
    }
    return Result<AppConfig>::Ok(std::move(cfg));
}

Result<AppConfig> OverlayFS::written_config(const std::vector<Layer>& layers) const {
    AppConfig cfg;
    cfg.default_provider.clear();
    for (const Layer layer : layers) {
        const auto raw = read_layer_file(layer, "config.json");
        if (!raw.ok() && raw.error->code != kErrNoFile) return Result<AppConfig>::Err(raw.error->message);
        if (raw.ok() && !merge_config_json(join_path(layer_root(layer), "config.json"), *raw.value, cfg, false)) {
            return Result<AppConfig>::Err(cfg.mistakes.back());
        }
    }
    return Result<AppConfig>::Ok(std::move(cfg));
}

std::string OverlayFS::packed_defaults() const {
    const auto text = [](const AppConfig& cfg) {
        const ProviderConfig entry = provider_entry(cfg, cfg.default_provider);
        return cfg.default_provider + "/" + entry.model + "/" + (entry.effort.empty() ? cfg.default_effort : entry.effort);
    };
    const AppConfig usual = built_in_config();
    AppConfig packed = usual;
    if (auto raw = read_layer_file(Layer::Zip, "config.json"); raw.ok()) merge_config_json("config.json", *raw.value, packed, false);
    const std::string name = has_apparatus() ? apparatus_->name + "/" : "";
    return name.empty() && text(packed) == text(usual) ? "" : name + text(packed);
}

namespace {

static constexpr size_t kMaxInstructionFileBytes = 32 * 1024;
static constexpr size_t kMaxInstructionTotalBytes = 64 * 1024;

static bool is_safe_regular_file(const std::string& path, const std::string& allowed_root) {
    struct stat lst {};
    if (lstat(path.c_str(), &lst) != 0) return false;
    if (S_ISLNK(lst.st_mode)) {
        // Resolve symlink and verify it stays inside allowed_root and points to a regular file.
        char rbuf[4096]{};
        char root_buf[4096]{};
        if (!realpath(path.c_str(), rbuf) || !realpath(allowed_root.c_str(), root_buf)) {
            return false;
        }
        // On Windows, realpath() takes a junction for a normal folder.
        const RealPath target = real_path(rbuf), root = real_path(root_buf);
        if (!target.certain || !root.certain || !path_within(root.path, target.path)) return false;
        struct stat st {};
        if (stat(rbuf, &st) != 0 || !S_ISREG(st.st_mode)) return false;
        return true;
    }
    return S_ISREG(lst.st_mode);
}

static bool try_read_dir_instruction(const std::string& dir,
                                     const std::string& boundary_root,
                                     Layer layer,
                                     size_t& total_bytes,
                                     std::vector<OverlayFile>& out,
                                     const OverlayFS::MayRead& may_read = {}) {
    if (dir.empty() || total_bytes >= kMaxInstructionTotalBytes) return false;
    const char* names[] = {"AGENTS.md", "CLAUDE.md"};
    for (const char* fname : names) {
        std::string full = join_path(dir, fname);
        if (!is_safe_regular_file(full, boundary_root) || (may_read && !may_read(full))) continue;
        auto raw = OverlayFS::read_raw_file(full);
        if (!raw.ok()) continue;
        std::string text = trim(to_valid_utf8(std::move(*raw.value)));
        if (text.empty()) return true;
        if (text.size() > kMaxInstructionFileBytes) {
            utf8_truncate(text, kMaxInstructionFileBytes);
            text += "\n[... truncated at 32 KB ...]";
        }
        if (total_bytes + text.size() > kMaxInstructionTotalBytes) {
            size_t rem = kMaxInstructionTotalBytes - total_bytes;
            if (rem < 128) return true;
            utf8_truncate(text, rem);
            text += "\n[... truncated at 64 KB total budget ...]";
        }
        total_bytes += text.size();
        out.push_back(OverlayFile{std::move(text), std::move(full), layer});
        return true;  // prefer AGENTS.md over CLAUDE.md in the same directory
    }
    return false;
}

static std::string find_git_root_for(const std::string& start_dir) {
    std::string cur = normalize_slashes(start_dir);
    while (cur.size() > 1 && cur.back() == '/') cur.pop_back();
    for (int depth = 0; depth < 64 && !cur.empty(); ++depth) {
        if (path_exists_dir(join_path(cur, ".git")) || path_exists_file(join_path(cur, ".git"))) {
            return cur;
        }
        size_t slash = cur.find_last_of('/');
        if (slash == std::string::npos || slash == 0) break;
        if (slash == 2 && cur[1] == ':') break;
        cur.resize(slash);
    }
    return normalize_slashes(start_dir);
}

}  // namespace

std::vector<OverlayFile> OverlayFS::load_instruction_files(const std::string& workspace_dir, const MayRead& may_read) const {
    std::vector<OverlayFile> out;
    size_t total_bytes = 0;

    // 1. User global instructions (~/.proteus/AGENTS.md or CLAUDE.md)
    if (!user_root().empty()) {
        (void)try_read_dir_instruction(user_root(), user_root(), Layer::User, total_bytes, out);
    }

    if (workspace_dir.empty()) return out;
    std::string ws = normalize_slashes(workspace_dir);
    while (ws.size() > 1 && ws.back() == '/') ws.pop_back();

    // 2. Walk from git root down to workspace_dir
    std::string root = find_git_root_for(ws);
    while (root.size() > 1 && root.back() == '/') root.pop_back();

    std::vector<std::string> chain;
    if (ws == root || !ws.starts_with(root + "/")) {
        chain.push_back(ws);
    } else {
        std::string cur = ws;
        while (true) {
            chain.push_back(cur);
            if (cur == root) break;
            size_t slash = cur.find_last_of('/');
            if (slash == std::string::npos || slash == 0) break;
            cur.resize(slash);
        }
        std::reverse(chain.begin(), chain.end());
    }

    for (const auto& dir : chain) {
        (void)try_read_dir_instruction(dir, root, Layer::Project, total_bytes, out, may_read);
    }
    return out;
}

std::vector<OverlayFile> OverlayFS::find_subdir_instruction_files(
    const std::string& workspace_dir,
    const std::string& touched_path,
    std::set<std::string>& already_loaded_dirs,
    const MayRead& may_read) const {
    std::vector<OverlayFile> out;
    if (workspace_dir.empty() || touched_path.empty()) return out;

    std::string ws = normalize_slashes(workspace_dir);
    while (ws.size() > 1 && ws.back() == '/') ws.pop_back();

    std::string target = normalize_slashes(touched_path);
    if (!target.starts_with("/") && !(target.size() >= 2 && target[1] == ':')) {
        target = join_path(ws, target);
    }
    if (!target.starts_with(ws + "/")) return out;

    // Parent directory of touched_path
    size_t last_slash = target.find_last_of('/');
    if (last_slash == std::string::npos || last_slash <= ws.size()) return out;
    std::string dir = target.substr(0, last_slash);

    std::vector<std::string> subdirs;
    while (dir.size() > ws.size() && dir.starts_with(ws + "/")) {
        if (!already_loaded_dirs.count(dir)) {
            subdirs.push_back(dir);
        }
        size_t slash = dir.find_last_of('/');
        if (slash == std::string::npos) break;
        dir.resize(slash);
    }
    std::reverse(subdirs.begin(), subdirs.end());

    size_t total_bytes = 0;
    for (const auto& sd : subdirs) {
        already_loaded_dirs.insert(sd);
        (void)try_read_dir_instruction(sd, ws, Layer::Project, total_bytes, out, may_read);
    }
    return out;
}

}  // namespace proteus
