#include "pack/pack.hpp"

#include "core/cli_args.hpp"
#include "core/json_compact.hpp"
#include "core/json_file.hpp"
#include "core/version.hpp"
#include "hooks/claude_code.hpp"
#include "hooks/hooks.hpp"
#include "js/code_mode.hpp"
#include "llm/provider_auth.hpp"
#include "mcp/mcp_client.hpp"
#include "miniz.h"
#include "overlay/overlay.hpp"
#include "security/permissions.hpp"
#include "security/project_trust.hpp"
#include "store/store.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <map>
#include <set>
#include <sys/stat.h>

namespace proteus {

namespace {

std::string basename_of(std::string_view p) {
    std::string s = normalize_slashes(std::string(p));
    size_t sl = s.find_last_of('/');
    return (sl == std::string::npos) ? s : s.substr(sl + 1);
}

void collect_dir_files(const std::string& abs_dir,
                       const std::string& arc_prefix,
                       std::map<std::string, std::string>& additions,
                       Status& err_out) {
    if (!err_out.ok()) return;
    DIR* d = opendir(abs_dir.c_str());
    if (!d) {
        err_out = Status::Err("Cannot open directory to pack: " + abs_dir);
        return;
    }
    std::vector<std::string> names;
    while (struct dirent* ent = readdir(d)) {
        std::string fn(ent->d_name);
        if (fn == "." || fn == "..") continue;
        names.push_back(std::move(fn));
    }
    closedir(d);
    sort_strings(names);

    for (const auto& fn : names) {
        std::string full = join_path(abs_dir, fn);
        std::string arc = arc_prefix.empty() ? fn : (arc_prefix + "/" + fn);
        struct stat st {};
        if (stat(full.c_str(), &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            collect_dir_files(full, arc, additions, err_out);
        } else if (S_ISREG(st.st_mode)) {
            auto raw = OverlayFS::read_raw_file(full);
            if (!raw.ok()) {
                err_out = Status::Err(raw.error->message);
                return;
            }
            additions[arc] = std::move(*raw.value);
        }
    }
}

void collect_parent_dirs(const std::string& arc_path, std::set<std::string>& dirs) {
    size_t pos = 0;
    while (true) {
        size_t sl = arc_path.find('/', pos);
        if (sl == std::string::npos) break;
        dirs.insert(arc_path.substr(0, sl + 1));
        pos = sl + 1;
    }
}

inline void put_le16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
}

inline void put_le32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

struct ZipEntryMeta {
    std::string name;
    bool is_dir = false;
    uint16_t method = 0;
    uint32_t crc32 = 0;
    uint32_t comp_size = 0;
    uint32_t uncomp_size = 0;
    uint32_t local_header_ofs = 0;
};

// Writes a Cosmopolitan-zipos-compatible ZIP entry (Unix OS 0x031E, Unix mode bits,
// flags=0 with NO extended data descriptors, exact CRC32 & sizes in local header).
bool write_zip_entry(FILE* out,
                     uint64_t& cur_ofs,
                     const std::string& name,
                     const void* data,
                     size_t len,
                     bool is_dir,
                     std::vector<ZipEntryMeta>& cd_entries) {
    ZipEntryMeta meta;
    meta.name = name;
    meta.is_dir = is_dir;
    meta.uncomp_size = static_cast<uint32_t>(len);
    meta.local_header_ofs = static_cast<uint32_t>(cur_ofs);

    const uint8_t* payload = static_cast<const uint8_t*>(data);
    size_t payload_len = len;
    void* compressed_buf = nullptr;

    if (!is_dir && len > 0) {
        meta.crc32 = static_cast<uint32_t>(
            mz_crc32(MZ_CRC32_INIT, static_cast<const unsigned char*>(data), len));
        size_t comp_len = 0;
        compressed_buf = tdefl_compress_mem_to_heap(data, len, &comp_len, TDEFL_DEFAULT_MAX_PROBES);
        if (compressed_buf && comp_len < len) {
            meta.method = 8;  // Deflate
            payload = static_cast<const uint8_t*>(compressed_buf);
            payload_len = comp_len;
        } else {
            if (compressed_buf) {
                mz_free(compressed_buf);
                compressed_buf = nullptr;
            }
            meta.method = 0;  // Store
        }
    } else {
        meta.method = 0;
        meta.crc32 = 0;
        payload = nullptr;
        payload_len = 0;
    }
    meta.comp_size = static_cast<uint32_t>(payload_len);

    uint8_t lfh[30]{};
    put_le32(lfh + 0, 0x04034B50u);  // Local file header signature
    put_le16(lfh + 4, meta.method ? 20u : 10u);
    put_le16(lfh + 6, 0u);  // General purpose bit flags = 0 (no data descriptor!)
    put_le16(lfh + 8, meta.method);
    put_le16(lfh + 10, 0u);          // mod time
    put_le16(lfh + 12, 0x5421u);     // mod date (2022-01-01)
    put_le32(lfh + 14, meta.crc32);
    put_le32(lfh + 18, meta.comp_size);
    put_le32(lfh + 22, meta.uncomp_size);
    put_le16(lfh + 26, static_cast<uint16_t>(name.size()));
    put_le16(lfh + 28, 0u);  // extra len

    bool ok = (std::fwrite(lfh, 1, sizeof(lfh), out) == sizeof(lfh)) &&
              (std::fwrite(name.data(), 1, name.size(), out) == name.size());
    if (ok && payload_len > 0) {
        ok = (std::fwrite(payload, 1, payload_len, out) == payload_len);
    }
    if (compressed_buf) mz_free(compressed_buf);

    if (ok) {
        cur_ofs += sizeof(lfh) + name.size() + payload_len;
        cd_entries.push_back(std::move(meta));
    }
    return ok;
}

bool write_zip_central_directory(FILE* out,
                                 uint64_t cd_offset,
                                 const std::vector<ZipEntryMeta>& entries) {
    uint64_t cd_size = 0;
    for (const auto& e : entries) {
        uint8_t cdh[46]{};
        put_le32(cdh + 0, 0x02014B50u);  // Central directory signature
        put_le16(cdh + 4, 0x031Eu);      // Version made by: Unix (3), ZIP 3.0
        put_le16(cdh + 6, e.method ? 20u : 10u);
        put_le16(cdh + 8, 0u);           // flags = 0
        put_le16(cdh + 10, e.method);
        put_le16(cdh + 12, 0u);          // mod time
        put_le16(cdh + 14, 0x5421u);     // mod date
        put_le32(cdh + 16, e.crc32);
        put_le32(cdh + 20, e.comp_size);
        put_le32(cdh + 24, e.uncomp_size);
        put_le16(cdh + 28, static_cast<uint16_t>(e.name.size()));
        put_le16(cdh + 30, 0u);  // extra len
        put_le16(cdh + 32, 0u);  // comment len
        put_le16(cdh + 34, 0u);  // disk start
        put_le16(cdh + 36, 0u);  // internal attrs
        uint32_t ext_attr = e.is_dir ? ((0040755u << 16) | 0x10u) : (0100644u << 16);
        put_le32(cdh + 38, ext_attr);
        put_le32(cdh + 42, e.local_header_ofs);

        if (std::fwrite(cdh, 1, sizeof(cdh), out) != sizeof(cdh) ||
            std::fwrite(e.name.data(), 1, e.name.size(), out) != e.name.size()) {
            return false;
        }
        cd_size += sizeof(cdh) + e.name.size();
    }

    uint8_t eocd[22]{};
    put_le32(eocd + 0, 0x06054B50u);  // EOCD signature
    put_le16(eocd + 4, 0u);
    put_le16(eocd + 6, 0u);
    put_le16(eocd + 8, static_cast<uint16_t>(entries.size()));
    put_le16(eocd + 10, static_cast<uint16_t>(entries.size()));
    put_le32(eocd + 12, static_cast<uint32_t>(cd_size));
    put_le32(eocd + 16, static_cast<uint32_t>(cd_offset));
    put_le16(eocd + 20, 0u);
    return std::fwrite(eocd, 1, sizeof(eocd), out) == sizeof(eocd);
}

}  // namespace

namespace pack_detail {

static std::string dirname_of(std::string_view p) {
    std::string s = normalize_slashes(std::string(p));
    size_t sl = s.find_last_of('/');
    if (sl == std::string::npos) return "";
    if (sl == 0) return "/";
    return s.substr(0, sl);
}

static bool is_abs_path(std::string_view p) {
    if (p.empty()) return false;
    if (p[0] == '/') return true;
    return p.size() >= 2 && std::isalpha(static_cast<unsigned char>(p[0])) && p[1] == ':';
}

static std::string resolve_manifest_rel(const std::string& base_dir, const std::string& path) {
    if (path.empty() || base_dir.empty() || is_abs_path(path)) return path;
    return join_path(base_dir, path);
}

static std::string utc_now_iso8601() {
    std::time_t now = std::time(nullptr);
    struct tm tmv {};
    gmtime_r(&now, &tmv);
    char buf[80]{};
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02dZ",
                  tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
                  tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
    return buf;
}

static bool is_secret_key_name(std::string_view key) {
    std::string k = to_lower(key);
    std::string norm;
    norm.reserve(k.size());
    for (char c : k) norm.push_back(c == '-' ? '_' : c);

    // Safe non-secret metadata/reference keys.
    if (norm == "api_key_env" || norm.ends_with("_env") || norm.ends_with("_tokens") ||
        norm == "max_tokens" || norm == "token_count" || norm == "token_type" ||
        norm == "token_endpoint" || norm == "token_url" || norm == "token_uri" ||
        norm == "context_window" || norm == "auto_compact_percent") {
        return false;
    }

    if (norm == "api_key" || norm == "apikey" || norm == "token" ||
        norm == "access_token" || norm == "refresh_token" || norm == "id_token" ||
        norm == "auth_token" || norm == "session_token" || norm == "bearer_token" ||
        norm == "secret" || norm == "client_secret" || norm == "password" ||
        norm == "passwd" || norm == "pwd" || norm == "authorization" ||
        norm == "proxy_authorization" || norm == "private_key" || norm == "bearer" ||
        norm == "credential" || norm == "credentials") {
        return true;
    }

    return norm.ends_with("_api_key") || norm.ends_with("_apikey") ||
           norm.ends_with("_token") || norm.ends_with("_secret") ||
           norm.ends_with("_password") || norm.ends_with("_passwd") ||
           norm.ends_with("_private_key") || norm.ends_with("_authorization") ||
           norm.ends_with("_access_key") || norm.ends_with("_secret_key") ||
           norm.find("_secret_") != std::string::npos ||
           norm.find("_password_") != std::string::npos ||
           norm.find("_api_key_") != std::string::npos;
}

static bool is_safe_env_placeholder(std::string_view val) {
    std::string s = trim(val);
    if (s.empty()) return true;
    // Allow optional auth scheme prefixes like "Bearer ${TOKEN}" or "Basic ${CREDS}".
    std::string low = to_lower(s);
    if (low.starts_with("bearer ")) s = trim(std::string_view(s).substr(7));
    else if (low.starts_with("basic ")) s = trim(std::string_view(s).substr(6));
    else if (low.starts_with("token ")) s = trim(std::string_view(s).substr(6));

    if (s.size() >= 4 && s.starts_with("${") && s.back() == '}') {
        std::string_view inner = std::string_view(s).substr(2, s.size() - 3);
        if (inner.empty() || inner.find('}') != std::string_view::npos ||
            inner.find(' ') != std::string_view::npos) {
            return false;
        }
        return true;
    }
    return false;
}

static Status scan_json_val_for_secrets(std::string_view entry_name,
                                        yyjson_val* val,
                                        const std::string& path) {
    if (!val) return Status::Ok();
    if (yyjson_is_obj(val)) {
        size_t i = 0, n = 0;
        yyjson_val* k = nullptr;
        yyjson_val* v = nullptr;
        yyjson_obj_foreach(val, i, n, k, v) {
            if (!yyjson_is_str(k)) continue;
            std::string ks(yyjson_get_str(k));
            std::string child = path.empty() ? ks : (path + "." + ks);
            if (is_secret_key_name(ks) && yyjson_is_str(v)) {
                std::string_view sv(yyjson_get_str(v), yyjson_get_len(v));
                if (!is_safe_env_placeholder(sv)) {
                    return Status::Err(
                        "Refusing to pack potential literal secret in " + std::string(entry_name) +
                        " at key '" + child + "' (use ${ENV_VAR} placeholder or pass --allow-secrets-unsafe)");
                }
            } else {
                Status st = scan_json_val_for_secrets(entry_name, v, child);
                if (!st.ok()) return st;
            }
        }
    } else if (yyjson_is_arr(val)) {
        size_t i = 0, n = 0;
        yyjson_val* elem = nullptr;
        yyjson_arr_foreach(val, i, n, elem) {
            Status st = scan_json_val_for_secrets(
                entry_name, elem, path + "[" + std::to_string(i) + "]");
            if (!st.ok()) return st;
        }
    }
    return Status::Ok();
}

static void dedup_push_str(std::vector<std::string>& vec, const std::string& s) {
    if (s.empty()) return;
    if (std::find(vec.begin(), vec.end(), s) == vec.end()) vec.push_back(s);
}

static bool has_apparatus_options(const PackOptions& opts) {
    return !opts.apparatus_name.empty() || !opts.apparatus_version.empty() ||
           !opts.apparatus_description.empty() || !opts.apparatus_banner.empty() ||
           !opts.lock_policy_json.empty() || !opts.embed_mcp_cache_json.empty() ||
           !opts.lock_overlay.empty() || !opts.default_mode.empty() || opts.default_print ||
           !opts.disable_tools.empty() || opts.read_only || opts.lock_yolo || opts.lock_mode;
}

static std::string build_apparatus_manifest_json(
    const PackOptions& opts,
    OverlayLock lock_overlay,
    const std::string& eff_default_mode,
    bool eff_read_only,
    bool eff_lock_yolo,
    bool eff_lock_mode,
    const std::vector<std::string>& eff_disabled_tools,
    bool has_mcp_cache,
    const std::string& policy_sha256,
    const std::map<std::string, std::string>& entries_sha256) {
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);

    yyjson_mut_obj_add_int(doc, root, "schema_version", 1);
    if (!opts.apparatus_name.empty()) {
        yyjson_mut_obj_add_strcpy(doc, root, "name", opts.apparatus_name.c_str());
    }
    if (!opts.apparatus_version.empty()) {
        yyjson_mut_obj_add_strcpy(doc, root, "version", opts.apparatus_version.c_str());
    }
    if (!opts.apparatus_description.empty()) {
        yyjson_mut_obj_add_strcpy(doc, root, "description", opts.apparatus_description.c_str());
    }
    if (!opts.apparatus_banner.empty()) {
        yyjson_mut_obj_add_strcpy(doc, root, "banner", opts.apparatus_banner.c_str());
    }
    yyjson_mut_obj_add_str(doc, root, "base_proteus_version", kVersion);
    std::string built = utc_now_iso8601();
    yyjson_mut_obj_add_strcpy(doc, root, "built_at", built.c_str());
    yyjson_mut_obj_add_bool(doc, root, "read_only", eff_read_only);
    yyjson_mut_obj_add_bool(doc, root, "lock_yolo", eff_lock_yolo);
    yyjson_mut_obj_add_bool(doc, root, "lock_mode", eff_lock_mode);
    yyjson_mut_obj_add_str(doc, root, "lock_overlay", overlay_lock_name(lock_overlay));
    if (!eff_default_mode.empty()) {
        yyjson_mut_obj_add_strcpy(doc, root, "default_mode", eff_default_mode.c_str());
    }
    yyjson_mut_obj_add_bool(doc, root, "default_print", opts.default_print);

    yyjson_mut_val* dt = yyjson_mut_arr(doc);
    for (const auto& t : eff_disabled_tools) {
        yyjson_mut_arr_add_strcpy(doc, dt, t.c_str());
    }
    yyjson_mut_obj_add_val(doc, root, "disabled_tools", dt);
    yyjson_mut_obj_add_bool(doc, root, "embedded_mcp_cache", has_mcp_cache);

    if (!policy_sha256.empty()) {
        yyjson_mut_obj_add_strcpy(doc, root, "policy_sha256", policy_sha256.c_str());
    }
    yyjson_mut_val* digests = yyjson_mut_obj(doc);
    for (const auto& [k, v] : entries_sha256) {
        yyjson_mut_obj_add_strcpy(doc, digests, k.c_str(), v.c_str());
    }
    yyjson_mut_obj_add_val(doc, root, "entries_sha256", digests);

    std::string out = serialize_mut(doc);
    yyjson_mut_doc_free(doc);
    return out;
}

static std::string synthesize_default_readonly_policy_json(
    const std::string& eff_default_mode,
    bool eff_lock_mode,
    const std::vector<std::string>& eff_disabled_tools) {
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);

    std::string mode = eff_default_mode.empty() ? "auto" : eff_default_mode;
    yyjson_mut_obj_add_strcpy(doc, root, "mode", mode.c_str());
    yyjson_mut_obj_add_bool(doc, root, "lock_yolo", true);
    yyjson_mut_obj_add_bool(doc, root, "lock_mode", eff_lock_mode);
    yyjson_mut_obj_add_bool(doc, root, "read_only", true);
    yyjson_mut_val* dt = yyjson_mut_arr(doc);
    for (const auto& t : eff_disabled_tools) {
        yyjson_mut_arr_add_strcpy(doc, dt, t.c_str());
    }
    yyjson_mut_obj_add_val(doc, root, "disabled_tools", dt);
    yyjson_mut_obj_add_val(doc, root, "allow", yyjson_mut_arr(doc));
    yyjson_mut_obj_add_val(doc, root, "deny", yyjson_mut_arr(doc));
    yyjson_mut_obj_add_val(doc, root, "ask", yyjson_mut_arr(doc));

    std::string out = serialize_mut(doc);
    yyjson_mut_doc_free(doc);
    return out;
}

}  // namespace pack_detail

Status scan_json_for_secrets(std::string_view entry_name, std::string_view json_str_in) {
    yyjson_doc* doc = yyjson_read(json_str_in.data(), json_str_in.size(), 0);
    if (!doc) {
        return Status::Err("Invalid JSON in " + std::string(entry_name));
    }
    Status st = pack_detail::scan_json_val_for_secrets(entry_name, yyjson_doc_get_root(doc), "");
    yyjson_doc_free(doc);
    return st;
}

Result<PackOptions> load_pack_manifest_file(const std::string& manifest_path) {
    auto raw = OverlayFS::read_raw_file(manifest_path);
    if (!raw.ok()) return Result<PackOptions>::Err(raw.error->message);

    yyjson_doc* doc = yyjson_read(raw.value->c_str(), raw.value->size(), 0);
    if (!doc) {
        return Result<PackOptions>::Err("Invalid JSON in pack manifest: " + manifest_path);
    }
    yyjson_val* root = yyjson_doc_get_root(doc);
    if (!yyjson_is_obj(root)) {
        yyjson_doc_free(doc);
        return Result<PackOptions>::Err("Pack manifest root must be a JSON object: " + manifest_path);
    }

    std::string base_dir = pack_detail::dirname_of(manifest_path);
    PackOptions opts;
    opts.manifest_path = manifest_path;

    opts.apparatus_name = json_str(root, "name");
    opts.apparatus_version = json_str(root, "version");
    opts.apparatus_description = json_str(root, "description");
    opts.apparatus_banner = json_str(root, "banner");
    opts.source_ape_path = pack_detail::resolve_manifest_rel(base_dir, json_str(root, "source"));
    opts.output_path = pack_detail::resolve_manifest_rel(base_dir, json_str(root, "output"));
    opts.set_prompt_md = pack_detail::resolve_manifest_rel(base_dir, json_str(root, "prompt"));
    opts.set_config_json = pack_detail::resolve_manifest_rel(base_dir, json_str(root, "config"));
    opts.add_mcp_json = pack_detail::resolve_manifest_rel(base_dir, json_str(root, "mcp"));
    opts.embed_mcp_cache_json =
        pack_detail::resolve_manifest_rel(base_dir, json_str(root, "mcp_cache"));
    opts.lock_policy_json = pack_detail::resolve_manifest_rel(base_dir, json_str(root, "policy"));
    opts.lock_overlay = json_str(root, "lock_overlay");
    opts.default_mode = json_str(root, "default_mode");
    opts.default_print = json_bool(root, "default_print", false);
    opts.read_only = json_bool(root, "read_only", false);
    opts.lock_yolo = json_bool(root, "lock_yolo", false);
    opts.lock_mode = json_bool(root, "lock_mode", false);
    opts.allow_secrets_unsafe = json_bool(root, "allow_secrets_unsafe", false);

    if (yyjson_val* arr = yyjson_obj_get(root, "skills"); yyjson_is_arr(arr)) {
        size_t i = 0, n = 0;
        yyjson_val* v = nullptr;
        yyjson_arr_foreach(arr, i, n, v) {
            if (yyjson_is_str(v)) {
                opts.add_skills.push_back(
                    pack_detail::resolve_manifest_rel(base_dir, yyjson_get_str(v)));
            }
        }
    }
    if (yyjson_val* arr = yyjson_obj_get(root, "hooks"); yyjson_is_arr(arr)) {
        size_t i = 0, n = 0;
        yyjson_val* v = nullptr;
        yyjson_arr_foreach(arr, i, n, v) {
            if (yyjson_is_str(v)) {
                opts.add_hooks.push_back(
                    pack_detail::resolve_manifest_rel(base_dir, yyjson_get_str(v)));
            }
        }
    }
    if (yyjson_val* arr = yyjson_obj_get(root, "disabled_tools"); yyjson_is_arr(arr)) {
        size_t i = 0, n = 0;
        yyjson_val* v = nullptr;
        yyjson_arr_foreach(arr, i, n, v) {
            if (yyjson_is_str(v)) {
                pack_detail::dedup_push_str(opts.disable_tools, yyjson_get_str(v));
            }
        }
    }
    if (yyjson_val* arr = yyjson_obj_get(root, "files"); yyjson_is_arr(arr)) {
        size_t i = 0, n = 0;
        yyjson_val* v = nullptr;
        yyjson_arr_foreach(arr, i, n, v) {
            if (yyjson_is_obj(v)) {
                std::string src = pack_detail::resolve_manifest_rel(base_dir, json_str(v, "src"));
                std::string dest = json_str(v, "dest");
                if (!src.empty() && !dest.empty()) opts.extra_files.emplace_back(src, dest);
            } else if (yyjson_is_str(v)) {
                std::string spec = yyjson_get_str(v);
                size_t colon = spec.rfind(':');
                if (colon != std::string::npos && colon > 0 && colon + 1 < spec.size()) {
                    opts.extra_files.emplace_back(
                        pack_detail::resolve_manifest_rel(base_dir, spec.substr(0, colon)),
                        spec.substr(colon + 1));
                }
            }
        }
    }

    yyjson_doc_free(doc);
    return Result<PackOptions>::Ok(std::move(opts));
}

Result<PackInspection> inspect_ape_binary(const std::string& path) {
    struct stat st {};
    if (stat(path.c_str(), &st) != 0) {
        return Result<PackInspection>::Err("Cannot stat APE binary: " + path);
    }

    PackInspection info;
    info.path = path;
    info.total_bytes = static_cast<size_t>(st.st_size);

    mz_zip_archive reader{};
    if (mz_zip_reader_init_file(&reader, path.c_str(), 0) != MZ_TRUE) {
        return Result<PackInspection>::Err("No valid ZIP payload found in: " + path);
    }

    std::map<std::string, std::string> files;
    mz_uint num_files = mz_zip_reader_get_num_files(&reader);
    info.total_entries = num_files;
    for (mz_uint i = 0; i < num_files; ++i) {
        mz_zip_archive_file_stat fstat{};
        if (!mz_zip_reader_file_stat(&reader, i, &fstat)) continue;
        std::string fname(fstat.m_filename);
        if (fstat.m_is_directory || (!fname.empty() && fname.back() == '/')) continue;

        size_t uncomp_len = 0;
        void* extracted = mz_zip_reader_extract_to_heap(&reader, i, &uncomp_len, 0);
        if (!extracted) {
            mz_zip_reader_end(&reader);
            return Result<PackInspection>::Err("Failed to extract zip entry: " + fname);
        }
        std::string content(static_cast<const char*>(extracted), uncomp_len);
        mz_free(extracted);

        if (fname == "certs/cacert.pem") {
            info.has_ca_bundle = !content.empty();
            info.ca_bundle_bytes = content.size();
        } else if (fname == "policy.json") {
            info.has_policy = true;
        } else if (fname == "mcp-schemas.json") {
            info.has_mcp_schemas = true;
        } else if (fname.starts_with("skills/") && fname.ends_with("/SKILL.md")) {
            std::string rest = fname.substr(7);
            size_t sl = rest.find('/');
            info.skills.push_back((sl == std::string::npos) ? rest : rest.substr(0, sl));
        } else if (fname == "hooks.json" || fname.starts_with("hooks/")) {
            info.hooks.push_back(fname);
        }
        files[fname] = std::move(content);
    }
    mz_zip_reader_end(&reader);

    sort_strings(info.skills);
    sort_strings(info.hooks);

    if (auto it = files.find("apparatus.json"); it != files.end()) {
        auto parsed = parse_apparatus_manifest(it->second);
        if (!parsed.ok()) {
            return Result<PackInspection>::Err("Invalid /zip/apparatus.json: " +
                                               parsed.error->message);
        }
        info.has_apparatus = true;
        info.apparatus = std::move(*parsed.value);

        for (const auto& [entry, expected_hash] : info.apparatus.entries_sha256) {
            auto fit = files.find(entry);
            if (fit == files.end()) {
                info.digest_mismatches.push_back(entry + ": missing");
                info.digests_valid = false;
                continue;
            }
            std::string actual_hash = sha256_hex(fit->second);
            if (to_lower(actual_hash) != to_lower(expected_hash)) {
                info.digest_mismatches.push_back(entry + ": expected " + expected_hash +
                                                 ", got " + actual_hash);
                info.digests_valid = false;
            }
        }
        if (!info.apparatus.entries_sha256.empty()) {
            for (const auto& [entry, _] : files) {
                if (entry == "apparatus.json") continue;
                if (info.apparatus.entries_sha256.count(entry) == 0) {
                    info.digest_mismatches.push_back(entry + ": unexpected untracked entry");
                    info.digests_valid = false;
                }
            }
        }
        if (!info.apparatus.policy_sha256.empty()) {
            auto pit = files.find("policy.json");
            if (pit == files.end()) {
                info.digest_mismatches.push_back("policy.json: missing");
                info.digests_valid = false;
            } else {
                std::string actual_pol = sha256_hex(pit->second);
                if (to_lower(actual_pol) != to_lower(info.apparatus.policy_sha256)) {
                    info.digest_mismatches.push_back("policy.json: expected " +
                                                     info.apparatus.policy_sha256 + ", got " +
                                                     actual_pol);
                    info.digests_valid = false;
                }
            }
        }
    }

    return Result<PackInspection>::Ok(std::move(info));
}

Result<PackResult> pack_ape_binary(const PackOptions& opts) {
    if (opts.output_path.empty()) {
        return Result<PackResult>::Err("pack requires -o <output_path.com>");
    }

    std::string src_path = opts.source_ape_path;
    if (src_path.empty()) {
        src_path = get_platform_info().exe_path;
    }
    if (src_path.empty()) {
        return Result<PackResult>::Err(
            "Could not determine source APE executable path (pass --source)");
    }

    if (normalize_slashes(src_path) == normalize_slashes(opts.output_path)) {
        return Result<PackResult>::Err(
            "Output path must differ from source binary (in-place overwrite is not allowed)");
    }

    // Collect all new/overridden entries.
    std::map<std::string, std::string> additions;
    std::vector<std::string> warnings;

    for (const auto& skill_dir : opts.add_skills) {
        std::string norm = normalize_slashes(skill_dir);
        struct stat st {};
        if (stat(norm.c_str(), &st) != 0) {
            return Result<PackResult>::Err("Skill path not found: " + skill_dir);
        }
        if (S_ISDIR(st.st_mode)) {
            std::string sname = basename_of(norm);
            Status st_walk = Status::Ok();
            collect_dir_files(norm, "skills/" + sname, additions, st_walk);
            if (!st_walk.ok()) return Result<PackResult>::Err(st_walk.error->message);
        } else if (S_ISREG(st.st_mode)) {
            auto raw = OverlayFS::read_raw_file(norm);
            if (!raw.ok()) return Result<PackResult>::Err(raw.error->message);
            auto parsed = parse_skill_markdown(*raw.value, "custom", norm, "", Layer::Explicit);
            std::string folder = parsed.ok() ? parsed.value->name : "custom";
            additions["skills/" + folder + "/SKILL.md"] = std::move(*raw.value);
        }
    }

    for (const auto& hook_path : opts.add_hooks) {
        auto raw = OverlayFS::read_raw_file(hook_path);
        if (!raw.ok()) return Result<PackResult>::Err(raw.error->message);
        std::string bn = basename_of(hook_path);
        if (bn != "hooks.json") {
            const std::string low = to_lower(bn);
            for (const char* ending : {".mjs", ".mts", ".cjs", ".cts"}) {
                if (low.ends_with(ending)) warnings.push_back(hook_path + " won't load as a plugin, because these have to be .js or .ts files.");
            }
            additions["hooks/" + bn] = std::move(*raw.value);
            continue;
        }
        // The packed program wouldn't start, or would lack a hook.
        const auto hooks = parse_hooks_json(*raw.value, hook_path, Layer::Zip);
        if (!hooks.ok()) return Result<PackResult>::Err(hooks.error->message);
        if (!hooks.value->unusable.empty()) return Result<PackResult>::Err(hooks.value->unusable.front());
        warnings.insert(warnings.end(), hooks.value->mistakes.begin(), hooks.value->mistakes.end());
        for (const auto& hook : hooks.value->hooks) {
            if (const std::string mistake = matcher_mistake(hook, own_tool_names()); !mistake.empty()) warnings.push_back(hook.place + ": " + mistake);
        }
        additions["hooks.json"] = std::move(*raw.value);
    }

    if (!opts.add_mcp_json.empty()) {
        auto raw = OverlayFS::read_raw_file(opts.add_mcp_json);
        if (!raw.ok()) return Result<PackResult>::Err(raw.error->message);
        const auto mistakes = check_mcp_json(opts.add_mcp_json, *raw.value);
        if (!mistakes.ok()) return Result<PackResult>::Err(mistakes.error->message);
        warnings.insert(warnings.end(), mistakes.value->begin(), mistakes.value->end());
        additions["mcp.json"] = std::move(*raw.value);
    }
    if (!opts.set_prompt_md.empty()) {
        auto raw = OverlayFS::read_raw_file(opts.set_prompt_md);
        if (!raw.ok()) return Result<PackResult>::Err(raw.error->message);
        additions["prompts/system.md"] = std::move(*raw.value);
    }
    if (!opts.set_config_json.empty()) {
        auto raw = OverlayFS::read_raw_file(opts.set_config_json);
        if (!raw.ok()) return Result<PackResult>::Err(raw.error->message);
        const JsonFile file(printable_path(opts.set_config_json), *raw.value);
        if (!file.root()) return Result<PackResult>::Err(file.problem());
        for (std::string& mistake : config_mistakes(opts.set_config_json, *raw.value)) warnings.push_back(std::move(mistake));
        additions["config.json"] = std::move(*raw.value);
    }
    if (!opts.lock_policy_json.empty()) {
        auto raw = OverlayFS::read_raw_file(opts.lock_policy_json);
        if (!raw.ok()) return Result<PackResult>::Err(raw.error->message);
        // Validate policy.json syntax and rules before packing.
        PermissionEngine validator;
        auto vst = validator.load_policy_from_json(*raw.value);
        if (!vst.ok()) return Result<PackResult>::Err("Invalid --lock-policy: " + vst.error->message);
        additions["policy.json"] = std::move(*raw.value);
    }
    if (!opts.embed_mcp_cache_json.empty()) {
        auto raw = OverlayFS::read_raw_file(opts.embed_mcp_cache_json);
        if (!raw.ok()) return Result<PackResult>::Err(raw.error->message);
        // Parse & re-serialize to guarantee credentials/headers/URLs are stripped.
        auto parsed_schemas = parse_mcp_schemas_json(*raw.value);
        if (!parsed_schemas.ok()) {
            return Result<PackResult>::Err("Invalid --embed-mcp-cache: " +
                                           parsed_schemas.error->message);
        }
        additions["mcp-schemas.json"] = serialize_mcp_schemas_json(*parsed_schemas.value);
    }
    for (const auto& [src_f, dst_arc] : opts.extra_files) {
        auto raw = OverlayFS::read_raw_file(src_f);
        if (!raw.ok()) return Result<PackResult>::Err(raw.error->message);
        std::string clean_arc = normalize_slashes(dst_arc);
        while (!clean_arc.empty() && clean_arc.front() == '/') clean_arc.erase(0, 1);
        additions[clean_arc] = std::move(*raw.value);
    }

    // Validate overlay lock and default mode before modifying anything.
    OverlayLock eff_lock_overlay = OverlayLock::None;
    if (!opts.lock_overlay.empty()) {
        auto parsed_lo = parse_overlay_lock(opts.lock_overlay);
        if (!parsed_lo.ok()) return Result<PackResult>::Err(parsed_lo.error->message);
        eff_lock_overlay = *parsed_lo.value;
    }
    std::string eff_default_mode;
    if (!opts.default_mode.empty()) {
        auto parsed_m = parse_approval_mode(opts.default_mode);
        if (!parsed_m.ok()) return Result<PackResult>::Err(parsed_m.error->message);
        eff_default_mode = approval_mode_name(*parsed_m.value);
    }
    if (opts.read_only && eff_default_mode == "yolo") {
        return Result<PackResult>::Err("Cannot combine --read-only with --default-mode yolo");
    }

    // Secret-leak preflight guard for all JSON entries being packed.
    if (!opts.allow_secrets_unsafe) {
        for (const auto& [arc, data] : additions) {
            std::string arc_low = to_lower(arc);
            if (arc_low == "config.json" || arc_low == "mcp.json" ||
                arc_low == "mcp-schemas.json" || arc_low == "policy.json" ||
                arc_low.ends_with(".json")) {
                auto sc = scan_json_for_secrets(arc, data);
                if (!sc.ok()) return Result<PackResult>::Err(sc.error->message);
            }
        }
    }

    // Read existing ZIP entries & locate the exact APE executable prefix boundary FIRST
    // so repacking an existing Apparatus preserves locked manifest settings and refreshes
    // SHA-256 digests across ALL entries (including preserved certs/cacert.pem).
    struct stat src_st {};
    if (stat(src_path.c_str(), &src_st) != 0) {
        return Result<PackResult>::Err("Cannot stat source APE: " + src_path);
    }
    uint64_t src_file_size = static_cast<uint64_t>(src_st.st_size);
    uint64_t ape_prefix_len = src_file_size;

    std::map<std::string, std::string> preserved_files;
    std::set<std::string> all_dirs;

    mz_zip_archive reader{};
    if (mz_zip_reader_init_file(&reader, src_path.c_str(), 0) == MZ_TRUE) {
        mz_uint num_files = mz_zip_reader_get_num_files(&reader);
        uint64_t min_ofs = src_file_size;
        for (mz_uint i = 0; i < num_files; ++i) {
            mz_zip_archive_file_stat fstat{};
            if (!mz_zip_reader_file_stat(&reader, i, &fstat)) continue;
            if (fstat.m_local_header_ofs < min_ofs) min_ofs = fstat.m_local_header_ofs;

            std::string fname(fstat.m_filename);
            if (fstat.m_is_directory || (!fname.empty() && fname.back() == '/')) {
                all_dirs.insert(fname);
                continue;
            }
            if (additions.count(fname) > 0) continue;  // Replaced by user override

            size_t uncomp_len = 0;
            void* extracted = mz_zip_reader_extract_to_heap(&reader, i, &uncomp_len, 0);
            if (!extracted) {
                mz_zip_reader_end(&reader);
                return Result<PackResult>::Err("Failed to extract existing zip entry: " + fname);
            }
            preserved_files[fname] = std::string(static_cast<const char*>(extracted), uncomp_len);
            mz_free(extracted);
            collect_parent_dirs(fname, all_dirs);
        }
        mz_zip_reader_end(&reader);
        if (num_files > 0 && min_ofs < src_file_size) {
            ape_prefix_len = min_ofs;
        }
    }

    // If repacking an existing Apparatus binary, merge its manifest defaults so locked
    // settings (lock_overlay, read_only, lock_yolo, lock_mode, disabled_tools) are preserved
    // and entry SHA-256 digests are refreshed whenever any tracked asset changes.
    bool has_base_manifest = false;
    ApparatusManifest base_manifest;
    if (auto bit = preserved_files.find("apparatus.json"); bit != preserved_files.end()) {
        auto parsed = parse_apparatus_manifest(bit->second);
        if (parsed.ok()) {
            base_manifest = std::move(*parsed.value);
            has_base_manifest = true;
        }
    }

    // Build / refresh /zip/apparatus.json manifest (and default read-only policy.json if needed).
    bool wrote_manifest = false;
    std::string policy_sha256;
    if (pack_detail::has_apparatus_options(opts) || has_base_manifest) {
        PackOptions eff_opts = opts;
        if (has_base_manifest) {
            if (eff_opts.apparatus_name.empty()) eff_opts.apparatus_name = base_manifest.name;
            if (eff_opts.apparatus_version.empty()) eff_opts.apparatus_version = base_manifest.version;
            if (eff_opts.apparatus_description.empty()) {
                eff_opts.apparatus_description = base_manifest.description;
            }
            if (eff_opts.apparatus_banner.empty()) eff_opts.apparatus_banner = base_manifest.banner;
            if (eff_opts.lock_overlay.empty()) eff_lock_overlay = base_manifest.lock_overlay;
            if (eff_default_mode.empty()) eff_default_mode = base_manifest.default_mode;
            if (!eff_opts.default_print) eff_opts.default_print = base_manifest.default_print;
        }

        std::vector<std::string> eff_disabled;
        if (has_base_manifest) {
            for (const auto& dt : base_manifest.disabled_tools) {
                pack_detail::dedup_push_str(eff_disabled, dt);
            }
        }
        for (const auto& dt : opts.disable_tools) {
            pack_detail::dedup_push_str(eff_disabled, dt);
        }

        bool eff_read_only = opts.read_only || (has_base_manifest && base_manifest.read_only);
        bool eff_lock_yolo = opts.lock_yolo || (has_base_manifest && base_manifest.lock_yolo);
        bool eff_lock_mode = opts.lock_mode || (has_base_manifest && base_manifest.lock_mode);
        if (eff_read_only && eff_default_mode == "yolo") {
            return Result<PackResult>::Err("Cannot combine --read-only with --default-mode yolo");
        }
        if (eff_read_only) {
            eff_lock_yolo = true;
            pack_detail::dedup_push_str(eff_disabled, "write");
            pack_detail::dedup_push_str(eff_disabled, "edit");
            if (additions.count("policy.json") == 0 && preserved_files.count("policy.json") == 0) {
                additions["policy.json"] = pack_detail::synthesize_default_readonly_policy_json(
                    eff_default_mode, eff_lock_mode, eff_disabled);
            }
        }

        const std::string* policy_data = nullptr;
        if (auto pit = additions.find("policy.json"); pit != additions.end()) {
            policy_data = &pit->second;
        } else if (auto pit2 = preserved_files.find("policy.json"); pit2 != preserved_files.end()) {
            policy_data = &pit2->second;
        }
        if (policy_data) {
            policy_sha256 = sha256_hex(*policy_data);
            // Also reflect locked flags from policy.json into apparatus.json summary.
            PermissionEngine pol_probe;
            if (pol_probe.load_policy_from_json(*policy_data).ok()) {
                if (pol_probe.read_only()) {
                    eff_read_only = true;
                    eff_lock_yolo = true;
                    pack_detail::dedup_push_str(eff_disabled, "write");
                    pack_detail::dedup_push_str(eff_disabled, "edit");
                }
                if (pol_probe.yolo_locked()) eff_lock_yolo = true;
                if (pol_probe.mode_locked()) eff_lock_mode = true;
                for (const auto& dt : pol_probe.disabled_tools()) {
                    pack_detail::dedup_push_str(eff_disabled, dt);
                }
            }
        }

        // A packed plugin or an MCP server may have a tool that isn't known here.
        for (const auto& name : eff_disabled) {
            const auto known = check_tool_names("Disabled tools", {name}, own_tool_names());
            if (!known.ok()) warnings.push_back(known.error->message);
        }

        // Remove stale apparatus.json from preserved_files since we emit a fresh manifest below.
        preserved_files.erase("apparatus.json");

        // Record SHA-256 digests across ALL final /zip/ entries (both preserved and added,
        // including certs/cacert.pem) so tampering or stripping any entry is detected by --verify.
        std::map<std::string, std::string> entries_sha256;
        for (const auto& [arc, data] : preserved_files) {
            if (arc == "apparatus.json") continue;
            entries_sha256[arc] = sha256_hex(data);
        }
        for (const auto& [arc, data] : additions) {
            if (arc == "apparatus.json") continue;
            entries_sha256[arc] = sha256_hex(data);
        }

        bool has_mcp_cache =
            additions.count("mcp-schemas.json") > 0 || preserved_files.count("mcp-schemas.json") > 0;
        additions["apparatus.json"] = pack_detail::build_apparatus_manifest_json(
            eff_opts, eff_lock_overlay, eff_default_mode, eff_read_only, eff_lock_yolo,
            eff_lock_mode, eff_disabled, has_mcp_cache, policy_sha256, entries_sha256);
        wrote_manifest = true;
    }

    for (const auto& [arc, _] : additions) {
        collect_parent_dirs(arc, all_dirs);
    }

    auto mk = ensure_parent_dirs(opts.output_path);
    if (!mk.ok()) return Result<PackResult>::Err(mk.error->message);

    std::string tmp_out = opts.output_path + ".tmp." + generate_id("pk");
    FILE* in_f = std::fopen(src_path.c_str(), "rb");
    FILE* out_f = std::fopen(tmp_out.c_str(), "wb");
    if (!in_f || !out_f) {
        if (in_f) std::fclose(in_f);
        if (out_f) std::fclose(out_f);
        return Result<PackResult>::Err("Failed to open files for APE pack");
    }

    // 1. Copy APE executable prefix [0 .. ape_prefix_len) verbatim.
    char copy_buf[65536];
    uint64_t remaining = ape_prefix_len;
    bool ok = true;
    while (remaining > 0) {
        size_t chunk = remaining < sizeof(copy_buf) ? static_cast<size_t>(remaining) : sizeof(copy_buf);
        size_t r = std::fread(copy_buf, 1, chunk, in_f);
        if (r != chunk || std::fwrite(copy_buf, 1, r, out_f) != r) {
            ok = false;
            break;
        }
        remaining -= r;
    }
    std::fclose(in_f);

    if (!ok) {
        std::fclose(out_f);
        std::remove(tmp_out.c_str());
        return Result<PackResult>::Err("Failed while copying APE executable prefix");
    }

    // 2. Write Cosmopolitan-compatible ZIP payload directly after APE prefix.
    uint64_t cur_ofs = ape_prefix_len;
    std::vector<ZipEntryMeta> cd_entries;
    cd_entries.reserve(all_dirs.size() + preserved_files.size() + additions.size());

    for (const auto& d : all_dirs) {
        if (!write_zip_entry(out_f, cur_ofs, d, nullptr, 0, true, cd_entries)) {
            ok = false;
            break;
        }
    }
    if (ok) {
        for (const auto& [name, data] : preserved_files) {
            if (!write_zip_entry(out_f, cur_ofs, name, data.data(), data.size(), false, cd_entries)) {
                ok = false;
                break;
            }
        }
    }
    if (ok) {
        for (const auto& [name, data] : additions) {
            if (!write_zip_entry(out_f, cur_ofs, name, data.data(), data.size(), false, cd_entries)) {
                ok = false;
                break;
            }
        }
    }
    if (ok) {
        ok = write_zip_central_directory(out_f, cur_ofs, cd_entries);
    }
    std::fclose(out_f);

    if (!ok) {
        std::remove(tmp_out.c_str());
        return Result<PackResult>::Err("Failed writing ZIP payload to packed APE");
    }

    chmod(tmp_out.c_str(), 0755);
    std::remove(opts.output_path.c_str());
    if (std::rename(tmp_out.c_str(), opts.output_path.c_str()) != 0) {
        std::string err = std::strerror(errno);
        std::remove(tmp_out.c_str());
        return Result<PackResult>::Err("Failed to move packed APE into place: " + err);
    }

    PackResult result;
    result.output_path = opts.output_path;
    result.ape_prefix_bytes = static_cast<size_t>(ape_prefix_len);
    result.preserved_entries = preserved_files.size();
    result.added_entries = additions.size();
    result.wrote_apparatus_manifest = wrote_manifest;
    result.policy_sha256 = std::move(policy_sha256);
    result.warnings = std::move(warnings);
    struct stat out_st {};
    if (stat(opts.output_path.c_str(), &out_st) == 0) {
        result.total_output_bytes = static_cast<size_t>(out_st.st_size);
    }
    return Result<PackResult>::Ok(std::move(result));
}

}  // namespace proteus
