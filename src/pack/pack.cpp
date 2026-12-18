#include "pack/pack.hpp"

#include "miniz.h"
#include "overlay/overlay.hpp"
#include "store/store.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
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
    std::sort(names.begin(), names.end());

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
        if (bn == "hooks.json") additions["hooks.json"] = std::move(*raw.value);
        else additions["hooks/" + bn] = std::move(*raw.value);
    }

    if (!opts.add_mcp_json.empty()) {
        auto raw = OverlayFS::read_raw_file(opts.add_mcp_json);
        if (!raw.ok()) return Result<PackResult>::Err(raw.error->message);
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
        additions["config.json"] = std::move(*raw.value);
    }
    for (const auto& [src_f, dst_arc] : opts.extra_files) {
        auto raw = OverlayFS::read_raw_file(src_f);
        if (!raw.ok()) return Result<PackResult>::Err(raw.error->message);
        std::string clean_arc = normalize_slashes(dst_arc);
        while (!clean_arc.empty() && clean_arc.front() == '/') clean_arc.erase(0, 1);
        additions[clean_arc] = std::move(*raw.value);
    }

    // Read existing ZIP entries & locate the exact APE executable prefix boundary.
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
    struct stat out_st {};
    if (stat(opts.output_path.c_str(), &out_st) == 0) {
        result.total_output_bytes = static_cast<size_t>(out_st.st_size);
    }
    return Result<PackResult>::Ok(std::move(result));
}

}  // namespace proteus
