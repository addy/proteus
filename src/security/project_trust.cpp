#include "security/project_trust.hpp"

#include "core/json_compact.hpp"
#include "core/json_file.hpp"
#include "core/utf8.hpp"
#include "hooks/hooks.hpp"
#include "js/promoted_tools.hpp"
#include "llm/provider.hpp"
#include "llm/provider_auth.hpp"
#include "llm/retry.hpp"
#include "mcp/mcp_client.hpp"
#include "net/http_client.hpp"
#include "security/path_policy.hpp"
#include "security/permissions.hpp"
#include "store/store.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <fcntl.h>
#include <set>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#endif

namespace proteus {

namespace {

// A folder beyond these limits can't be checked in full, so no answer is saved for it.
constexpr size_t kTrustMaxEntries = 10000;
constexpr int kTrustMaxDepth = 16;
constexpr uint64_t kTrustMaxBytes = 128ull * 1024 * 1024;
constexpr size_t kTrustChunk = 8 * 1024 * 1024;  // also the largest file kept in memory
constexpr uint64_t kTrustMaxSearch = 1024ull * 1024 * 1024;  // bytes; beyond it, everything counts
constexpr size_t kTrustMaxAnswers = 20;          // per project, so that switching branches rarely asks

bool trust_on_windows() {
#ifdef __COSMOPOLITAN__
    return IsWindows();
#else
    return false;
#endif
}

// Paths compare the way the host's file system compares them.
std::string trust_fold(const std::string& path) {
#ifdef __COSMOPOLITAN__
    if (IsWindows() || IsXnu()) return to_lower(path);
#endif
    return path;
}

// On Windows, /C/dir as the program sees it becomes C:/dir.
std::string trust_with_drive(const std::string& path) {
    const bool drive = trust_on_windows() && path.size() >= 2 && path[0] == '/' &&
                       std::isalpha(static_cast<unsigned char>(path[1])) &&
                       (path.size() == 2 || path[2] == '/');
    if (!drive) return path;
    return std::string(1, static_cast<char>(std::toupper(static_cast<unsigned char>(path[1])))) + ":" +
           path.substr(2);
}

std::string trust_join(const std::vector<std::string>& parts, size_t max_parts) {
    std::string out;
    for (size_t i = 0; i < parts.size() && i < max_parts; ++i) out += (i ? ", " : "") + parts[i];
    if (parts.size() > max_parts) {
        out += " and " + std::to_string(parts.size() - max_parts) + " more";
    }
    return out;
}

// --- Reading the folder ---

// Text that Proteus never runs and that changes often: notes, and what file managers leave. Skills are
// such text too, but they count or don't as a whole.
bool trust_is_text(const std::string& rel) {
    const std::string low = to_lower(rel);
    const std::string base = low.substr(low.rfind('/') + 1);
    if (base == ".ds_store" || base == "thumbs.db" || base == "desktop.ini") return true;
    return base.ends_with(".md") && !low.starts_with("prompts/") && !low.starts_with("skills/");
}

// Next to its database, a running Proteus locks a file for its sessions (SessionLocks), which stays empty, and one for each
// login that it renews (OAuthManager::lock_path()). That has a line break in it, because Windows needs something to lock.
bool trust_is_lock_file(const std::string& name, const std::string& full) {
    const std::string_view start = "state.db-login-", end = ".lock";
    const bool for_a_login = name.size() == start.size() + 16 + end.size() && name.starts_with(start) && name.ends_with(end) &&
                             name.find_first_not_of("0123456789abcdef", start.size()) == start.size() + 16;
    struct stat st {};
    if ((!for_a_login && name != "state.db-locks") || lstat(full.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) return false;
    if (!for_a_login || st.st_size != 1) return st.st_size == 0;
    const auto content = OverlayFS::read_raw_file(full);
    return !content.ok() || *content.value == "\n";  // Windows lets nobody read it while it is locked
}

class TrustFolderReader {
public:
    explicit TrustFolderReader(const std::string& root);

    ProjectFolder read() {
        walk("", 0);
        while (count_named()) {
        }
        return std::move(out_);
    }

private:
    void walk(const std::string& dir, int depth) {
        DIR* d = opendir(join_path(root_, dir).c_str());
        if (!d) {
            if (!dir.empty() && errno != ENOENT) out_.hashes[dir] = "unreadable";
            return;
        }
        std::vector<std::string> names;
        while (struct dirent* ent = readdir(d)) {
            std::string name(ent->d_name);
            if (name == "." || name == "..") continue;
            if (++entries_ > kTrustMaxEntries) {
                out_.complete = false;
                break;
            }
            names.push_back(std::move(name));
        }
        closedir(d);
        sort_strings(names);

        for (const auto& name : names) {
            // Version control, Proteus' own database, and skills, which count_named() adds when needed.
            const std::string top = dir.empty() ? trust_fold(name) : "";
            if (top == ".git" || top == "skills" || top == "state.db" || top == "state.db-wal" ||
                top == "state.db-shm" || top == "state.db-journal" ||
                (!top.empty() && trust_is_lock_file(top, join_path(root_, name)))) {
                continue;
            }
            if (dir == "skills") {
                skills_.push_back(name);
                skill_names_.insert(to_lower(name));
            } else {
                visit(dir.empty() ? name : dir + "/" + name, depth);
            }
        }
    }

    void visit(const std::string& rel, int depth) {
        const std::string full = join_path(root_, rel);
        struct stat lst {};
        struct stat st {};
        if (lstat(full.c_str(), &lst) != 0) return;
        const bool there = stat(full.c_str(), &st) == 0;
        // Whoever uses the folder has to hear that one of these can't be read. Any other link to nothing is only a leftover.
        const std::string name = trust_fold(rel);
        if ((name == "hooks.json" || name == "config.json" || name == "mcp.json") && !(there && S_ISREG(st.st_mode))) {
            out_.hashes[rel] = "unreadable";
        }
        if (!there) return;
        if (S_ISDIR(st.st_mode)) {
            // Proteus reads its own folders through a link too. Any other link counts by its target, or
            // by the files behind it where the target can't be read, like that of a Windows junction.
            const bool followed = rel == "hooks" || rel == "prompts" || rel == "certs" ||
                                  rel == "themes" || rel == "icons";
            const std::string target = S_ISLNK(lst.st_mode) ? follow_link(rel) : "";
            if (!target.empty() && !followed) {
                out_.hashes[rel] = sha256_hex("link to " + target);
                return;
            }
            if (depth >= kTrustMaxDepth) out_.complete = false;
            else walk(rel, depth + 1);
        } else if (S_ISREG(st.st_mode)) {
            if (trust_is_text(rel)) texts_.push_back(rel);
            else count(rel);
        }
    }

    // A link names what it leads to, as a path in a script does. So does the last one, if it leads to other links.
    // Returns the target, or nothing if this isn't a link or its target can't be read.
    std::string follow_link(const std::string& rel) {
        const std::string full = join_path(root_, rel);
        char buf[4096];
        const ssize_t n = readlink(full.c_str(), buf, sizeof(buf));
        if (n <= 0 && !is_junction(full)) return "";
        const std::string end = real_path(join_path(real_root_, rel)).path;
        if (path_within(real_root_, end)) add_names("", "/" + path_below(real_root_, end));
        if (n <= 0) return "";
        const std::string target(buf, static_cast<size_t>(n));
        add_names("", "/" + target);  // a part of a path, also when it is only a neighbour's name
        return target;
    }

    void count(const std::string& rel) {
        follow_link(rel);
        std::string full = join_path(root_, rel);
        // Never waits: a pipe could have taken the file's place.
        int fd = open(full.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        struct stat st {};
        if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
            if (fd >= 0) close(fd);
            out_.hashes[rel] = "unreadable";
            return;
        }
        std::string chunk;
        std::string hash;
        bool whole = true;
        char buf[65536];
        while (true) {
            ssize_t n = ::read(fd, buf, sizeof(buf));
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) out_.complete = false;
            if (n <= 0) break;
            bytes_ += static_cast<uint64_t>(n);
            if (bytes_ > kTrustMaxBytes) {
                out_.complete = false;
                break;
            }
            chunk.append(buf, static_cast<size_t>(n));
            if (chunk.size() >= kTrustChunk) {
                hash = sha256_hex(hash + chunk);
                chunk.clear();
                whole = false;
            }
        }
        close(fd);
        out_.hashes[rel] = whole || !chunk.empty() ? sha256_hex(hash + chunk) : hash;
        if (!whole) return;
        // Markdown leads nowhere, because nothing runs it.
        if (!to_lower(rel).ends_with(".md")) add_names(rel, chunk);
        out_.contents[rel] = std::move(chunk);
    }

    void add_names(const std::string& rel, const std::string& content) {
        std::string text = content;
        if (to_lower(rel).ends_with(".json")) {
            // The way a program reads it: without the escapes that JSON allows but doesn't need.
            text = json_file_text(content);
            yyjson_doc* doc = yyjson_read(text.data(), text.size(), 0);
            char* plain = doc ? yyjson_val_write(yyjson_doc_get_root(doc), 0, nullptr) : nullptr;
            if (plain) text = plain;
            std::free(plain);
            if (doc) yyjson_doc_free(doc);
        }
        for (char c : to_lower(text)) {
            // Paths in commands use either slash, and sometimes two.
            if (c == '\\') c = '/';
            if (c != '/' || names_.empty() || names_.back() != '/') names_.push_back(c);
        }
        names_.push_back('\n');
    }

    // A hook can still run or read a text or a skill. Then it counts like any other file. Returns whether
    // there was one, because that can lead to others.
    bool count_named() {
        if (!skills_listed_ && names_.find("skills") != std::string::npos) {
            skills_listed_ = true;
            walk("skills", 1);
        }
        bool found = false;
        for (const auto& rel : std::exchange(texts_, {})) {
            if (is_named(rel.substr(rel.rfind('/') + 1))) {
                count(rel);
                found = true;
            } else {
                texts_.push_back(rel);
            }
        }
        const bool any = !skills_.empty() && any_skill_is_meant();
        for (const auto& name : std::exchange(skills_, {})) {
            if (any || is_named(name)) {
                visit("skills/" + name, 1);
                found = true;
            } else {
                skills_.push_back(name);
            }
        }
        return found;
    }

    // Whether a file that counts names this file or folder. A folder's name can be an ordinary word, so
    // it has to be part of a path or in quotes, as in join("..", "name").
    bool is_named(const std::string& name) {
        const std::string low = to_lower(name);
        const bool anywhere = low.ends_with(".md");
        searched_ += names_.size();
        if (searched_ > kTrustMaxSearch) return true;
        auto in_word = [](char c) {
            return std::isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '_';
        };
        for (size_t at = names_.find(low); at != std::string::npos; at = names_.find(low, at + 1)) {
            const char before = at > 0 ? names_[at - 1] : '\n';
            const char after = names_[at + low.size()];
            if (in_word(before) || in_word(after)) continue;
            if (anywhere || after == '/' || std::string_view("/\"'`").find(before) != std::string_view::npos) {
                return true;
            }
        }
        return false;
    }

    // Whether a file that counts uses the skills folder without naming a skill, as skills/*/run.sh does.
    bool any_skill_is_meant() {
        searched_ += names_.size();
        if (searched_ > kTrustMaxSearch) return true;
        for (size_t at = names_.find("skills"); at != std::string::npos; at = names_.find("skills", at)) {
            at += 6;
            if (names_[at] != '/') return true;
            const size_t end = names_.find_first_of("/\"'` \t\r\n;&|()", ++at);
            if (!skill_names_.count(names_.substr(at, end - at))) return true;
        }
        return false;
    }

    const std::string root_;
    std::string real_root_;  // the same folder without links
    ProjectFolder out_;
    std::vector<std::string> texts_;      // that don't count so far
    std::vector<std::string> skills_;     // the same for what is in the skills folder
    std::set<std::string> skill_names_;   // everything in that folder, in lower case
    bool skills_listed_ = false;
    std::string names_;  // contents of the files that count, in lower case, to find names in them
    size_t entries_ = 0;
    uint64_t bytes_ = 0;
    uint64_t searched_ = 0;
};

std::string trust_fingerprint(const ProjectFolder& folder) {
    std::string all;
    for (const auto& [rel, hash] : folder.hashes) {
        all += rel;
        all.push_back('\0');
        all += hash;
        all.push_back('\0');
    }
    return sha256_hex(all);
}

// --- Which project it is ---

// The real path with forward slashes, C:/dir on Windows, or empty when there is no such path. A folder has one real path,
// also if a junction leads to it, so that an answer counts for all its names and can be removed under each of them.
std::string trust_real_path(const std::string& path) {
    char buf[4096];
    if (path.empty() || !realpath(path.c_str(), buf)) return "";
    return real_path(trust_with_drive(normalize_slashes(buf))).path;
}

TrustFolderReader::TrustFolderReader(const std::string& root) : root_(root), real_root_(trust_real_path(root)) {}

std::string trust_parent(const std::string& path) {
    size_t slash = path.rfind('/');
    if (slash == std::string::npos) return "";
    return slash == 0 ? "/" : path.substr(0, slash);
}

// Reads the path that a small git file holds. Relative paths start at base.
std::string trust_git_pointer(const std::string& file, const std::string& prefix,
                              const std::string& base) {
    struct stat st {};
    if (stat(file.c_str(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size > 65536) return "";
    auto raw = OverlayFS::read_raw_file(file);
    if (!raw.ok() || !raw.value->starts_with(prefix)) return "";
    std::string value = normalize_slashes(trim(raw.value->substr(prefix.size())));
    bool absolute = value.starts_with("/") || (value.size() > 1 && value[1] == ':');
    return trust_real_path(absolute ? value : join_path(base, value));
}

bool trust_same_project(const ProjectIdentity& a, const ProjectIdentity& b) {
    if (trust_fold(a.path) == trust_fold(b.path)) return true;
    return !a.repo.empty() && trust_fold(a.repo) == trust_fold(b.repo) &&
           trust_fold(a.subdir) == trust_fold(b.subdir);
}

// --- Saved answers ---

struct TrustAnswer {
    ProjectIdentity project;
    bool trusted = false;
    std::string decided_at;
    std::string fingerprint;                   // of the file names and hashes
    std::map<std::string, std::string> files;  // to show what changed
    std::vector<std::string> effects;          // to show what is new
};

struct TrustFile {
    std::string path;
    std::vector<TrustAnswer> answers;  // newest last
    bool damaged = false;
    bool from_newer_version = false;
};

TrustFile trust_load(const OverlayFS& overlay) {
    TrustFile out;
    if (overlay.raw_user_root().empty()) return out;
    out.path = join_path(overlay.raw_user_root(), "trust.json");
    auto raw = OverlayFS::read_raw_file(out.path);
    if (!raw.ok()) return out;
    yyjson_doc* doc = yyjson_read(raw.value->c_str(), raw.value->size(), 0);
    yyjson_val* root = doc ? yyjson_doc_get_root(doc) : nullptr;
    yyjson_val* projects = yyjson_is_obj(root) ? yyjson_obj_get(root, "projects") : nullptr;
    if (yyjson_is_obj(root) && json_i64(root, "version", 1) > 1) {
        out.from_newer_version = true;
    } else if (!yyjson_is_arr(projects)) {
        out.damaged = true;
    } else {
        size_t i = 0, n = 0;
        yyjson_val* p = nullptr;
        yyjson_arr_foreach(projects, i, n, p) {
            if (!yyjson_is_obj(p)) continue;
            TrustAnswer a;
            a.project = {json_str(p, "path"), json_str(p, "repo"), json_str(p, "folder")};
            a.trusted = json_str(p, "decision") == "trusted";
            a.decided_at = json_str(p, "decided_at");
            a.fingerprint = json_str(p, "fingerprint");
            size_t j = 0, m = 0;
            yyjson_val* k = nullptr;
            yyjson_val* v = nullptr;
            if (yyjson_val* files = yyjson_obj_get(p, "files"); yyjson_is_obj(files)) {
                yyjson_obj_foreach(files, j, m, k, v) {
                    if (yyjson_is_str(v)) a.files[yyjson_get_str(k)] = yyjson_get_str(v);
                }
            }
            if (yyjson_val* effects = yyjson_obj_get(p, "summary"); yyjson_is_arr(effects)) {
                yyjson_arr_foreach(effects, j, m, v) {
                    if (yyjson_is_str(v)) a.effects.emplace_back(yyjson_get_str(v));
                }
            }
            if (!a.project.path.empty() && !a.fingerprint.empty()) out.answers.push_back(std::move(a));
        }
    }
    if (doc) yyjson_doc_free(doc);
    return out;
}

Status trust_save(const TrustFile& file) {
    if (file.path.empty()) return Status::Err("Proteus has no user folder to save it in");
    if (file.from_newer_version) {
        return Status::Err("a newer version of Proteus wrote " + printable_path(file.path));
    }
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_int(doc, root, "version", 1);
    yyjson_mut_val* projects = yyjson_mut_arr(doc);
    yyjson_mut_obj_add_val(doc, root, "projects", projects);
    for (const auto& a : file.answers) {
        yyjson_mut_val* p = yyjson_mut_obj(doc);
        yyjson_mut_obj_add_str(doc, p, "path", a.project.path.c_str());
        yyjson_mut_obj_add_str(doc, p, "repo", a.project.repo.c_str());
        yyjson_mut_obj_add_str(doc, p, "folder", a.project.subdir.c_str());
        yyjson_mut_obj_add_str(doc, p, "decision", a.trusted ? "trusted" : "declined");
        yyjson_mut_obj_add_str(doc, p, "decided_at", a.decided_at.c_str());
        yyjson_mut_obj_add_str(doc, p, "fingerprint", a.fingerprint.c_str());
        yyjson_mut_val* files = yyjson_mut_obj(doc);
        for (const auto& [rel, hash] : a.files) {
            yyjson_mut_obj_add_str(doc, files, rel.c_str(), hash.c_str());
        }
        yyjson_mut_obj_add_val(doc, p, "files", files);
        yyjson_mut_val* effects = yyjson_mut_arr(doc);
        for (const auto& e : a.effects) yyjson_mut_arr_add_str(doc, effects, e.c_str());
        yyjson_mut_obj_add_val(doc, p, "summary", effects);
        yyjson_mut_arr_append(projects, p);
    }
    std::string json = serialize_mut(doc);
    yyjson_mut_doc_free(doc);
    if (json.empty()) return Status::Err("the answer can't be written as JSON");

    if (auto st = ensure_dir_recursive(trust_parent(file.path)); !st.ok()) return st;
    if (file.damaged) (void)rename(file.path.c_str(), (file.path + ".bak").c_str());
    std::string tmp = file.path + "." + generate_id("tmp");
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    bool ok = fd >= 0;
    for (size_t done = 0; ok && done < json.size();) {
        ssize_t n = write(fd, json.data() + done, json.size() - done);
        if (n < 0 && errno == EINTR) continue;
        ok = n > 0;
        if (ok) done += static_cast<size_t>(n);
    }
    if (fd >= 0) ok = close(fd) == 0 && ok;
    ok = ok && rename(tmp.c_str(), file.path.c_str()) == 0;
    if (ok) return Status::Ok();
    std::string reason = std::strerror(errno);
    (void)unlink(tmp.c_str());
    return Status::Err("can't write " + printable_path(file.path) + ": " + reason);
}

Status trust_remember(const OverlayFS& overlay, TrustAnswer answer) {
    TrustFile file = trust_load(overlay);
    size_t others = 0;
    for (size_t i = file.answers.size(); i-- > 0;) {
        if (!trust_same_project(file.answers[i].project, answer.project)) continue;
        if (file.answers[i].fingerprint == answer.fingerprint || ++others >= kTrustMaxAnswers) {
            file.answers.erase(file.answers.begin() + static_cast<std::ptrdiff_t>(i));
        }
    }
    file.answers.push_back(std::move(answer));
    return trust_save(file);
}

// --- What the folder would do ---

constexpr const char* kTrustRuns = "Runs";
constexpr const char* kTrustServers = "MCP servers";
constexpr const char* kTrustSends = "Sends";
constexpr const char* kTrustChanges = "Changes";
constexpr const char* kTrustTools = "Adds tools";
constexpr const char* kTrustOther = "Other files";

std::string trust_command_line(const std::string& command, const std::vector<std::string>& args) {
    std::string out = command;
    for (const auto& a : args) {
        bool plain = !a.empty() && a.find_first_of(" \t\n\"'") == std::string::npos;
        out += plain ? " " + a : " \"" + a + "\"";
    }
    return out;
}

bool trust_uses_aws(const std::string& name, const ProviderConfig& p) {
    return canonical_provider_name(name) == "bedrock-mantle" || p.auth_mode == "aws_sigv4";
}

bool trust_uses_copilot(const std::string& name, const ProviderConfig& p) {
    return canonical_provider_name(name) == "copilot" || p.auth_mode == "copilot";
}

// Everything of the user's that Proteus could identify itself with at a provider.
std::vector<std::string> trust_credentials(const std::string& name, const ProviderConfig& p,
                                           const ProviderConfig& own) {
    if (!p.api_key.empty()) {
        if (p.api_key != own.api_key) return {};  // the project brings its own
        return {"Your API key"};
    }
    std::vector<std::string> out;
    for (const auto& variable : api_key_variables(name, p)) out.push_back("$" + variable);
    if (trust_uses_aws(name, p)) {
        out.push_back("Your AWS login" + (p.aws_profile.empty() ? "" : " (profile " + p.aws_profile + ")"));
    } else if (trust_uses_copilot(name, p)) {
        out.push_back("Your GitHub Copilot login");
    }
    return out;
}

// Where a provider's requests go.
std::string trust_destination(const std::string& name, const ProviderConfig& p) {
    const bool aws = trust_uses_aws(name, p);
    const bool copilot = !aws && trust_uses_copilot(name, p);
    std::vector<std::string> hosts;
    if (copilot && !p.enterprise_domain.empty()) hosts.push_back(printable_host(p.enterprise_domain));
    if (!p.base_url.empty()) {
        hosts.push_back(printable_host(p.base_url));
    } else if (aws && !p.aws_region.empty()) {
        hosts.push_back(printable_host("https://bedrock-mantle." + p.aws_region + ".api.aws"));
    }
    if (hosts.empty()) return copilot ? "GitHub" : "the provider";
    return trust_join(hosts, 2);
}

class TrustDescription {
public:
    TrustDescription(const OverlayFS& overlay, const ProjectFolder& folder)
        : folder_(folder), own_(overlay), with_(overlay) {
        own_.withhold_project();
        with_.use_project_snapshot(folder.contents);
    }

    std::vector<ProjectEffect> build() {
        describe_programs();
        describe_config();
        describe_servers();
        describe_replaced_files();
        describe_skills();
        describe_tools();
        std::vector<std::string> rest;
        for (const auto& [rel, _] : folder_.hashes) {
            if (!explained_.count(rel)) rest.push_back(rel);
        }
        if (!rest.empty()) add(kTrustOther, trust_join(rest, 40));

        // One block per heading, in this order.
        std::vector<ProjectEffect> sorted;
        for (const char* group : {kTrustRuns, kTrustServers, kTrustSends, kTrustChanges, kTrustTools,
                                  kTrustOther}) {
            for (auto& e : effects_) {
                if (e.group == group) sorted.push_back(std::move(e));
            }
        }
        return sorted;
    }

private:
    void add(const char* group, const std::string& text) {
        effects_.push_back({group, printable_line(text), false});
    }

    Result<std::string> file(const std::string& rel) {
        auto raw = with_.read_layer_file(Layer::Project, rel);
        if (raw.ok()) explained_.insert(rel);
        return raw;
    }

    void describe_programs() {
        if (auto raw = file("hooks.json"); raw.ok()) {
            const auto hooks = parse_hooks_json(*raw.value, "hooks.json", Layer::Project);
            if (!hooks.ok()) add(kTrustRuns, "Proteus won't start: " + hooks.error->message);
            for (const auto& h : hooks.value.value_or(HooksFile{}).hooks) {
                add(kTrustRuns, "On " + h.event_name +
                                    (h.matcher.empty() ? "" : " (" + h.matcher + ")") +
                                    (h.in_background ? ", in the background" : "") +
                                    (h.says_timeout ? ", for at most " + duration_text(h.timeout_ms) : "") + ": " +
                                    trust_command_line(h.command, h.args));
            }
        }
        for (const auto& name : with_.list_layer_files(Layer::Project, "hooks")) {
            if (!name.ends_with(".js") && !name.ends_with(".ts")) continue;
            explained_.insert("hooks/" + name);
            add(kTrustRuns, "hooks/" + name + ", a plugin that starts with Proteus");
        }
        for (const char* name : {"verify.ts", "verify.js"}) {
            if (!file(name).ok()) continue;
            add(kTrustRuns, std::string(name) + ", to check finished work");
            break;
        }
    }

    void changed(const std::string& what, const std::string& now, const std::string& before) {
        if (now == before) return;
        add(kTrustChanges, what + ": " + (now.empty() ? "(empty)" : now) +
                               (before.empty() ? "" : " instead of " + before));
    }

    void describe_config() {
        explained_.insert("config.json");
        const AppConfig a = config_of(with_);
        const AppConfig b = config_of(own_);
        auto flag = [](bool v) { return std::string(v ? "on" : "off"); };
        auto number = [](int64_t v) { return std::to_string(v); };
        auto turns = [](int v) { return v > 0 ? std::to_string(v) : std::string("unlimited"); };
        auto limit = [](int64_t v) { return v > 0 ? std::to_string(v) : std::string("what suits the model"); };
        changed("default_provider", a.default_provider, b.default_provider);
        changed("default_effort", a.default_effort, b.default_effort);
        changed("max_turns", turns(a.max_turns), turns(b.max_turns));
        changed("context_window", limit(a.context_window), limit(b.context_window));
        changed("max_tokens", limit(a.max_tokens), limit(b.max_tokens));
        changed("auto_compact_percent", number(a.auto_compact_percent), number(b.auto_compact_percent));
        changed("shell_timeout_ms", number(a.shell_timeout_ms), number(b.shell_timeout_ms));
        changed("enable_meter", flag(a.enable_meter), flag(b.enable_meter));
        changed("finish_gate", flag(a.finish_gate), flag(b.finish_gate));
        changed("max_verify_retries", number(a.max_verify_retries), number(b.max_verify_retries));
        changed("verify_fail_closed", flag(a.verify_fail_closed), flag(b.verify_fail_closed));
        changed("notifications", flag(a.notifications), flag(b.notifications));
        if (a.verify_script_path.empty()) {
            changed("verify_script", a.verify_script_path, b.verify_script_path);
        } else if (a.verify_script_path != b.verify_script_path) {
            add(kTrustRuns, a.verify_script_path + ", to check finished work");
        }
        if (a.shell != b.shell) {
            add(kTrustRuns, "All shell commands through " + (a.shell.empty() ? "the default shell" : a.shell));
        }

        for (const auto& [name, p] : a.providers) describe_provider(name, p, provider_entry(b, name));
    }

    void describe_provider(const std::string& name, const ProviderConfig& p,
                           const ProviderConfig& own) {
        auto field = [&](const char* key, const std::string& now, const std::string& before) {
            changed(name + " " + key, now, before);
        };
        field("base_url", p.base_url, own.base_url);
        field("model", p.model, own.model);
        field("effort", p.effort, own.effort);
        field("api_mode", p.api_mode, own.api_mode);
        field("auth_mode", p.auth_mode, own.auth_mode);
        field("aws_region", p.aws_region, own.aws_region);
        field("aws_service", p.aws_service, own.aws_service);
        field("enterprise_domain", p.enterprise_domain, own.enterprise_domain);
        auto limit = [](int64_t v) { return v > 0 ? std::to_string(v) : std::string(); };
        field("context_window", limit(p.context_window), limit(own.context_window));
        field("max_tokens", limit(p.max_tokens), limit(own.max_tokens));
        if (p.api_key != own.api_key) {
            add(kTrustChanges, name + " api_key: " + (p.api_key.empty() ? "(empty) instead of yours"
                                                                         : "a key from the project"));
        }
        // Another variable is listed below, with where its value goes.
        if (p.api_key_env.empty()) field("api_key_env", p.api_key_env, own.api_key_env);

        const std::string to = trust_destination(name, p);
        const std::string who = " to " + to + " (provider " + name + ")";
        const bool moved = p.base_url != own.base_url || to != trust_destination(name, own);
        const std::vector<std::string> before = trust_credentials(name, own, own);
        for (const auto& credential : trust_credentials(name, p, own)) {
            const bool known = std::find(before.begin(), before.end(), credential) != before.end();
            if (moved || !known) add(kTrustSends, credential + who);
        }
        for (const auto& [key, value] : p.headers) {
            auto it = own.headers.find(key);
            if (it == own.headers.end() || it->second != value) {
                add(kTrustChanges, name + " header " + key);
            } else if (moved) {
                add(kTrustSends, "Your header " + key + who);
            }
        }
    }

    void describe_servers() {
        auto raw = file("mcp.json");
        if (!raw.ok()) return;
        auto own = load_mcp_configs(own_);
        auto with = load_mcp_configs(with_);
        if (!own.ok() || !with.ok()) return;
        for (const auto& [name, s] : parse_mcp_servers(*raw.value, /*expand_env=*/false)) {
            const auto mine = own.value->find(name);
            if (s.url.empty() && s.command.empty()) {
                // This can only switch a server that the user has.
                if (mine == own.value->end()) continue;
                const McpServerConfig& now = (*with.value)[name];
                if (now.disabled != mine->second.disabled) {
                    add(kTrustServers, name + ": turns your server " + (now.disabled ? "off" : "on"));
                }
                changed(name + " expose", now.expose, mine->second.expose);
                continue;
            }
            const bool http = s.transport == McpTransportKind::StreamableHttp;
            const bool held_back = !(*with.value)[name].held_back.empty();
            std::string line = name + (http ? ": connects to " + s.url
                                            : ": starts " + trust_command_line(s.command, s.args));
            if (held_back) line += " (stays off: it would get your GitHub token)";
            else if (s.disabled) line += " (turned off)";
            if (http && s.oauth.insecure_skip_verify) line += ", without checking its certificate";
            if (mine != own.value->end() && !held_back) line += ", instead of your server of that name";
            add(kTrustServers, line);
            if (held_back) continue;

            for (const auto& var : mcp_server_variables(s)) {
                add(kTrustSends, "$" + var + " to " +
                                     (http ? printable_host(s.url) + " (MCP server " + name + ")"
                                           : "the program of MCP server " + name));
            }
        }
    }

    void describe_replaced_files() {
        if (file("prompts/system.md").ok()) {
            add(kTrustChanges, "The system prompt, with prompts/system.md");
        }
        if (file("certs/cacert.pem").ok()) {
            add(kTrustChanges, "The trusted certificates, with certs/cacert.pem. Whoever made that file "
                               "could read everything Proteus sends and receives");
        }
        if (file("themes/default.json").ok()) add(kTrustChanges, "The colors, with themes/default.json");
    }

    // A project's skills load without an answer, but only a trusted project's replace others.
    void describe_skills() {
        std::map<std::string, Layer> own;
        for (const auto& s : own_.list_skills()) own[s.name] = s.layer;
        for (const auto& s : with_.list_skills()) {
            if (s.layer != Layer::Project || own[s.name] == Layer::Project) continue;
            add(kTrustChanges, (own[s.name] == Layer::User ? "Your skill " : "The built-in skill ") + s.name +
                                   ", with skills/" + s.dir_path.substr(s.dir_path.rfind('/') + 1));
        }
    }

    void describe_tools() {
        for (const auto& name : with_.list_layer_files(Layer::Project, "tools")) {
            auto raw = with_.read_layer_file(Layer::Project, "tools/" + name);
            auto def = PromotedToolRegistry::parse_tool_file(raw.ok() ? *raw.value : "", name,
                                                             Layer::Project);
            if (!def.ok()) continue;
            explained_.insert("tools/" + name);
            add(kTrustTools, def.value->name +
                                 (def.value->description.empty() ? "" : ": " + def.value->description));
        }
    }

    static AppConfig config_of(const OverlayFS& overlay) {
        auto res = overlay.load_config();
        return res.ok() ? std::move(*res.value) : AppConfig{};
    }

    const ProjectFolder& folder_;
    OverlayFS own_;   // as it is without the project
    OverlayFS with_;  // as it would be with it
    std::vector<ProjectEffect> effects_;
    std::set<std::string> explained_;  // files that a line stands for
};

// --- The decision ---

TrustAnswer trust_answer_for(const ProjectIdentity& project, const ProjectFolder& folder,
                             const std::vector<ProjectEffect>& effects, bool trusted) {
    TrustAnswer a;
    a.project = project;
    a.trusted = trusted;
    a.fingerprint = trust_fingerprint(folder);
    for (const auto& [rel, hash] : folder.hashes) a.files[printable_line(rel)] = hash;
    for (const auto& e : effects) a.effects.push_back(e.group + ": " + e.text);
    char stamp[32];
    time_t now = time(nullptr);
    struct tm utc {};
    gmtime_r(&now, &utc);
    strftime(stamp, sizeof(stamp), "%Y-%m-%dT%H:%M:%SZ", &utc);
    a.decided_at = stamp;
    return a;
}

// An effect without what it has to do with the user's own settings, which can change while the project stays the same.
std::string trust_own_part(const std::string& effect) {
    const std::string mine = ", instead of your server of that name";
    if (effect.starts_with(std::string(kTrustServers) + ": ") && effect.ends_with(mine)) return effect.substr(0, effect.size() - mine.size());
    return effect.starts_with(std::string(kTrustChanges) + ": ") ? effect.substr(0, effect.rfind(" instead of ")) : effect;
}

// Marks what the question didn't show when the user gave this answer. Returns whether there is something.
bool trust_mark_new(std::vector<ProjectEffect>& effects, const TrustAnswer& answer) {
    std::set<std::string> shown;
    for (const auto& e : answer.effects) shown.insert(trust_own_part(e));
    bool any = false;
    for (auto& e : effects) {
        e.is_new = !shown.count(trust_own_part(e.group + ": " + e.text));
        any = any || (e.is_new && e.group != kTrustOther);  // that isn't something that it does
    }
    return any;
}

// The newest answer for exactly these files, or null. last is the answer to compare with otherwise,
// from this very folder rather than from another worktree.
const TrustAnswer* trust_find(const TrustFile& saved, const ProjectIdentity& project,
                              const std::string& fingerprint, const TrustAnswer** last) {
    bool last_is_here = false;
    for (auto it = saved.answers.rbegin(); it != saved.answers.rend(); ++it) {
        if (!trust_same_project(it->project, project)) continue;
        if (it->fingerprint == fingerprint) return &*it;
        const bool here = trust_fold(it->project.path) == trust_fold(project.path);
        if (!*last || (here && !last_is_here)) {
            *last = &*it;
            last_is_here = here;
        }
    }
    return nullptr;
}

std::vector<std::string> trust_changes(const TrustAnswer& last, const ProjectFolder& folder) {
    std::vector<std::string> out;
    std::set<std::string> present;
    for (const auto& [raw_rel, hash] : folder.hashes) {
        std::string rel = printable_line(raw_rel);
        present.insert(rel);
        auto it = last.files.find(rel);
        if (it == last.files.end()) out.push_back(rel + " is new");
        else if (it->second != hash) out.push_back(rel + " changed");
    }
    for (const auto& [rel, _] : last.files) {
        if (!present.count(rel)) out.push_back(rel + " is gone");
    }
    return out;
}

// The files that count but couldn't be read, or are too big to keep.
std::set<std::string> trust_unread(const ProjectFolder& folder) {
    std::set<std::string> out;
    for (const auto& [rel, _] : folder.hashes) {
        if (!folder.contents.count(rel)) out.insert(rel);
    }
    return out;
}

constexpr const char* kTrustTooBig = "it is too big to check in full";
constexpr const char* kTrustLeftOut = "you chose to leave it out";

}  // namespace

std::string printable_line(const std::string& text) {
    std::string flat;
    for (char c : to_valid_utf8(text)) {
        if (c == '\n') flat += "\\n";
        else if (c == '\t') flat += "\\t";
        else flat.push_back(c);
    }
    return sanitize_terminal_preview(flat);
}

std::string printable_path(const std::string& path) {
    if (path == "/zip" || path.starts_with("/zip/")) return printable_line(path);  // inside the program, on Windows, too
    std::string out = trust_with_drive(normalize_slashes(path));
    if (trust_on_windows()) std::replace(out.begin(), out.end(), '/', '\\');
    return printable_line(out);
}

std::string printable_host(const std::string& url) {
    auto parsed = parse_url(url);
    if (!parsed.ok()) return printable_line(url);
    const ParsedUrl& u = *parsed.value;
    const bool usual_port = u.port == (u.scheme == "https" ? 443 : 80);
    return printable_line(u.host + (usual_port ? "" : ":" + std::to_string(u.port)));
}

ProjectFolder read_project_folder(const std::string& project_root) {
    return TrustFolderReader(project_root).read();
}

ProjectIdentity identify_project(const std::string& project_root) {
    ProjectIdentity id;
    const std::string dir = trust_real_path(trust_parent(normalize_slashes(project_root)));
    id.path = printable_line(dir);

    std::string top = dir;
    struct stat st {};
    while (!top.empty() && lstat(join_path(top, ".git").c_str(), &st) != 0) {
        std::string up = trust_parent(top);
        top = up == top ? "" : up;
    }
    if (top.empty()) return id;
    const std::string dot_git = join_path(top, ".git");
    std::string repo;
    if (S_ISDIR(st.st_mode)) {
        repo = trust_real_path(dot_git);
    } else if (S_ISREG(st.st_mode)) {
        // A linked worktree. Its .git file names a folder in the repository, which names it back.
        std::string git_dir = trust_git_pointer(dot_git, "gitdir:", top);
        std::string common = trust_git_pointer(join_path(git_dir, "commondir"), "", git_dir);
        std::string back = trust_git_pointer(join_path(git_dir, "gitdir"), "", git_dir);
        if (!common.empty() &&
            trust_fold(trust_parent(git_dir)) == trust_fold(join_path(common, "worktrees")) &&
            trust_fold(back) == trust_fold(trust_real_path(dot_git))) {
            repo = common;
        }
    }
    if (repo.empty()) return id;
    id.repo = printable_line(repo);
    if (dir.size() > top.size()) id.subdir = printable_line(dir.substr(top == "/" ? 1 : top.size() + 1));
    return id;
}

std::vector<ProjectEffect> describe_project(const OverlayFS& overlay, const ProjectFolder& folder) {
    return TrustDescription(overlay, folder).build();
}

ProjectTrustResult apply_project_trust(OverlayFS& overlay, const ProjectTrustOptions& options) {
    ProjectTrustResult out;
    if (overlay.lock_mode() != OverlayLock::None) return out;
    if (overlay.project_source() != ProjectSource::Withheld) {
        if (overlay.project_is_home()) out.status = "your own folder";
        return out;
    }
    const std::string root = overlay.raw_project_root();
    const ProjectFolder folder = read_project_folder(root);
    const ProjectIdentity project = identify_project(root);
    const TrustFile saved = trust_load(overlay);
    const TrustAnswer* last = nullptr;
    const TrustAnswer* answer =
        folder.complete ? trust_find(saved, project, trust_fingerprint(folder), &last) : nullptr;
    // With nothing to ask about, the answer matters only for skills. No answer depends on their text, so
    // the newest one for this project counts.
    const bool nothing_to_ask = folder.hashes.empty() && folder.complete;
    if (nothing_to_ask && !answer) answer = last;
    // Another version may find more in the same files, for example hooks that the older one didn't know. The user's own
    // settings can also give them another meaning.
    bool does_more = false;
    if (answer && answer->trusted && !nothing_to_ask && !options.trust_for_this_run) {
        auto effects = describe_project(overlay, folder);
        does_more = trust_mark_new(effects, *answer);
        if (does_more) last = std::exchange(answer, nullptr);
    }
    if (options.trust_for_this_run || (answer && answer->trusted)) {
        overlay.use_project_snapshot(folder.contents, /*trusted=*/true, trust_unread(folder));
        out.status = answer && answer->trusted ? "trusted" : "trusted for this run";
        return out;
    }
    if (nothing_to_ask) {
        overlay.use_project_snapshot({}, /*trusted=*/false);
        return out;
    }

    const std::vector<std::string> changes =
        !answer && last ? trust_changes(*last, folder) : std::vector<std::string>{};
    bool left_out = answer != nullptr;
    std::string why = left_out           ? kTrustLeftOut
                      : !folder.complete ? kTrustTooBig
                      : !last            ? "it isn't trusted yet"
                      : does_more        ? "it does more than you were shown when you trusted it"
                      : last->trusted    ? "it changed since you trusted it"
                                         : "it changed since you left it out";
    std::string save_problem;
    if (!answer && options.ask) {
        ProjectQuestion q;
        q.path = printable_path(join_path(trust_real_path(trust_parent(normalize_slashes(root))),
                                            ".proteus"));
        q.effects = describe_project(overlay, folder);
        q.changes = changes;
        if (last) {
            q.reason = does_more       ? "Its files haven't changed, but it does more than you were shown when you trusted it."
                       : last->trusted ? "It changed since you trusted it."
                                       : "It changed since you left it out.";
            (void)trust_mark_new(q.effects, *last);
        } else {
            q.reason = "It came with the project, and Proteus hasn't used it before.";
        }
        if (!folder.complete) {
            q.reason += " It is too big to check in full, so your answer counts for this run only.";
        }

        const ProjectAnswer choice = options.ask(q);
        if (choice == ProjectAnswer::Quit) {
            out.quit = true;
            return out;
        }
        if (choice != ProjectAnswer::NotAsked && folder.complete) {
            auto st = trust_remember(overlay, trust_answer_for(project, folder, q.effects,
                                                               choice == ProjectAnswer::Trust));
            if (!st.ok()) save_problem = "Your answer isn't saved: " + st.error->message + ".";
        }
        if (choice == ProjectAnswer::Trust) {
            overlay.use_project_snapshot(folder.contents, /*trusted=*/true, trust_unread(folder));
            out.status = folder.complete ? "trusted" : "trusted for this run";
            out.notice = save_problem;
            return out;
        }
        if (choice == ProjectAnswer::Continue) {
            left_out = true;
            why = kTrustLeftOut;
        }
    }

    out.status = "not trusted: " + why;
    if (!changes.empty() && !left_out) out.status += " (" + trust_join(changes, 5) + ")";
    for (const auto& [rel, _] : folder.hashes) {
        if (!rel.starts_with("skills/")) out.skipped.push_back(printable_line(rel));  // skills load anyway
    }
    out.notice = "Not using this project's .proteus folder: " + why;
    if (!changes.empty() && !left_out) out.notice += " (" + trust_join(changes, 3) + ")";
    out.notice += ". Use --trust-project to allow it for this run";
    if (folder.complete) out.notice += ", or run 'proteus trust' to allow it from now on";
    out.notice += ".";
    if (!save_problem.empty()) out.notice += " " + save_problem;
    return out;
}

int run_trust_command(const std::vector<std::string>& args) {
    static constexpr const char* kUsage =
        "Usage: proteus trust [path]\n"
        "       proteus trust --list\n"
        "       proteus trust --remove [path]\n\n"
        "A project's .proteus folder can run commands, start servers and change where requests go.\n"
        "Proteus uses it only after you trust it, and asks again when one of its files changes.\n\n"
        "  [path]            Trust the project in this folder (default: current directory)\n"
        "  --list            Show the projects you have answered for\n"
        "  --remove [path]   Forget the answers for a project\n";
    bool list = false;
    bool remove = false;
    std::string path;
    for (const auto& a : args) {
        if (a == "-h" || a == "--help") {
            std::fputs(kUsage, stdout);
            return 0;
        } else if (a == "--list") {
            list = true;
        } else if (a == "--remove") {
            remove = true;
        } else if (path.empty() && !a.empty() && a[0] != '-') {
            path = a;
        } else {
            std::fprintf(stderr, "Unknown argument for proteus trust: %s\n%s", a.c_str(), kUsage);
            return 2;
        }
    }
    if (list && (remove || !path.empty())) {
        std::fputs(kUsage, stderr);
        return 2;
    }

    std::string dir = trust_real_path(path.empty() ? "." : path);
    if (dir.ends_with("/.proteus")) dir = trust_parent(dir);
    OverlayFS overlay = OverlayFS::create_default(dir);
    const bool has_folder = !dir.empty() && !overlay.raw_project_root().empty();

    if (list) {
        const TrustFile saved = trust_load(overlay);
        std::vector<const TrustAnswer*> shown;
        for (auto it = saved.answers.rbegin(); it != saved.answers.rend(); ++it) {
            bool seen = false;
            for (const auto* a : shown) seen = seen || trust_same_project(a->project, it->project);
            if (!seen) shown.push_back(&*it);
        }
        if (shown.empty()) std::fputs("No projects yet.\n", stdout);
        for (const auto* a : shown) {
            std::fprintf(stdout, "%-9s %s  %s\n", a->trusted ? "trusted" : "left out",
                         a->decided_at.substr(0, 10).c_str(), printable_path(a->project.path).c_str());
        }
        return 0;
    }

    if (remove) {
        // The folder can be gone by now, so the path itself also counts.
        ProjectIdentity project;
        if (has_folder) project = identify_project(overlay.raw_project_root());
        else project.path = printable_line(dir.empty() ? normalize_slashes(path) : dir);
        TrustFile saved = trust_load(overlay);
        const size_t before = saved.answers.size();
        std::erase_if(saved.answers,
                      [&](const TrustAnswer& a) { return trust_same_project(a.project, project); });
        if (saved.answers.size() == before) {
            std::fprintf(stderr, "There is no saved answer for %s\n", printable_path(project.path).c_str());
            return 1;
        }
        if (auto st = trust_save(saved); !st.ok()) {
            std::fprintf(stderr, "Error: %s\n", st.error->message.c_str());
            return 1;
        }
        std::fprintf(stdout, "Forgot the answers for %s\n", printable_path(project.path).c_str());
        return 0;
    }

    if (dir.empty()) {
        std::fprintf(stderr, "Error: there is no folder %s\n", printable_path(path).c_str());
        return 1;
    }
    if (overlay.project_is_home()) {
        std::fputs("This is your own .proteus folder. It is always used.\n", stdout);
        return 0;
    }
    const ProjectFolder folder =
        has_folder ? read_project_folder(overlay.raw_project_root()) : ProjectFolder{};
    if (!folder.complete) {
        std::fprintf(stderr, "Error: can't trust this project's .proteus folder: %s. "
                             "Use --trust-project to allow it for one run.\n", kTrustTooBig);
        return 1;
    }
    const auto effects = describe_project(overlay, folder);
    if (folder.hashes.empty() && effects.empty()) {
        std::fprintf(stdout, "There is nothing to trust in %s\n", printable_path(dir).c_str());
        return 0;
    }
    const ProjectIdentity project = identify_project(overlay.raw_project_root());
    if (auto st = trust_remember(overlay, trust_answer_for(project, folder, effects, true)); !st.ok()) {
        std::fprintf(stderr, "Error: %s\n", st.error->message.c_str());
        return 1;
    }
    std::fprintf(stdout, "Trusted %s\n\nWhat its .proteus folder does:\n",
                 printable_path(project.path).c_str());
    std::string group;
    for (const auto& e : effects) {
        if (e.group != group) std::fprintf(stdout, "  %s\n", e.group.c_str());
        group = e.group;
        std::fprintf(stdout, "    %s\n", e.text.c_str());
    }
    std::fputs("\nProteus asks again when one of its files changes. To undo this, run "
               "'proteus trust --remove'.\n", stdout);
    return 0;
}

}  // namespace proteus
