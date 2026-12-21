#include "hooks/zero_ape.hpp"

#include "core/json_compact.hpp"
#include "core/process_util.hpp"
#include "llm/provider_auth.hpp"
#include "overlay/overlay.hpp"
#include "store/store.hpp"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;

namespace proteus {

namespace {

constexpr size_t kSlotHeaderLen = 16;
constexpr size_t kSlotMagicLen = 12;
constexpr char kX86Magic[kSlotMagicLen] = {'Z','A','P','E','x','8','6','_','V','2','\0','\0'};
constexpr char kArmMagic[kSlotMagicLen] = {'Z','A','P','E','a','r','m','_','V','2','\0','\0'};

constexpr size_t kMagicLen = 16;
constexpr char kRulMagic[kMagicLen] = "ZAPErul_SLOT_V1";

constexpr size_t kX86Capacity = 128;
constexpr size_t kArmCapacity = 256;
constexpr uint8_t kX86Trap = 0xCC;
constexpr uint8_t kArmTrap[4] = {0x00, 0x00, 0x20, 0xD4};  // brk #0

constexpr size_t kHookNameLen = 48;
constexpr size_t kMaxVerdicts = 16;
constexpr size_t kMaxJsonLen = 120;
constexpr size_t kEntrySize = 8 + kMaxJsonLen;                                      // 128
constexpr size_t kTableSize = kMagicLen + kHookNameLen + kMaxVerdicts * kEntrySize;  // 2112

constexpr int64_t kZeroVerifyTimeoutMs = 15000;
constexpr size_t kZeroVerifyMaxOutputBytes = 256 * 1024;

int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

std::string bytes_to_hex(const std::vector<uint8_t>& bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0x0F]);
    }
    return out;
}

template <size_t N>
std::vector<size_t> find_magic_offsets(const std::string& hay, const char (&magic)[N]) {
    std::vector<size_t> out;
    std::string_view needle(magic, N);
    size_t pos = 0;
    while (pos + N <= hay.size()) {
        size_t idx = hay.find(needle, pos);
        if (idx == std::string::npos) break;
        out.push_back(idx);
        pos = idx + 1;
    }
    return out;
}

uint16_t read_le16(const char* p) {
    return static_cast<uint16_t>(static_cast<uint8_t>(p[0])) |
           (static_cast<uint16_t>(static_cast<uint8_t>(p[1])) << 8);
}

void write_le16(char* p, uint16_t v) {
    p[0] = static_cast<char>(v & 0xFFu);
    p[1] = static_cast<char>((v >> 8) & 0xFFu);
}

bool x86_slack_is_traps(const uint8_t* slot, size_t used_len, size_t cap) {
    for (size_t i = used_len; i < cap; ++i) {
        if (slot[i] != kX86Trap) return false;
    }
    return true;
}

bool arm_slack_is_traps(const uint8_t* slot, size_t used_len, size_t cap) {
    if ((used_len % 4) != 0 || (cap % 4) != 0) return false;
    for (size_t i = used_len; i < cap; i += 4) {
        if (std::memcmp(slot + i, kArmTrap, 4) != 0) return false;
    }
    return true;
}

std::string action_name(uint8_t act) {
    switch (act) {
        case 0: return "continue";
        case 1: return "ask";
        case 2: return "deny";
        case 3: return "allow";
        default: return "unknown(" + std::to_string(act) + ")";
    }
}

int parse_action_code(std::string_view name) {
    std::string lo = to_lower(trim(name));
    if (lo == "continue") return 0;
    if (lo == "ask") return 1;
    if (lo == "deny" || lo == "block") return 2;
    if (lo == "allow") return 3;
    return -1;
}

bool is_exec_file(const std::string& path) {
    if (path.empty()) return false;
    struct stat st {};
    if (stat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) return false;
    if (!process_is_windows_host()) {
        return (st.st_mode & 0111) != 0;
    }
    return true;
}

std::string find_in_path(const std::string& name) {
    const char* path_env = std::getenv("PATH");
    if (!path_env || !*path_env) return "";
    std::string_view p(path_env);
    const char delim = process_is_windows_host() ? ';' : ':';
    size_t pos = 0;
    while (pos <= p.size()) {
        size_t sep = p.find(delim, pos);
        std::string_view dir = (sep == std::string_view::npos) ? p.substr(pos) : p.substr(pos, sep - pos);
        if (!dir.empty()) {
            std::string cand = join_path(std::string(dir), name);
            if (is_exec_file(cand)) return cand;
            if (process_is_windows_host() && !to_lower(name).ends_with(".exe")) {
                std::string cand_exe = cand + ".exe";
                if (is_exec_file(cand_exe)) return cand_exe;
            }
        }
        if (sep == std::string_view::npos) break;
        pos = sep + 1;
    }
    return "";
}

// Resolves the `zero` CLI binary.
// - If `explicit_bin` is non-empty, returns an error if it does not resolve to an executable
//   (never silently downgrades a typo in `--zero` to "not installed").
// - Otherwise auto-discovers via $ZERO_BIN, ~/.zerolang/bin/zero, or PATH; returns empty Ok("")
//   when absent so callers can honor `require_zero`.
Result<std::string> resolve_zero_cli(const std::string& explicit_bin) {
    if (!explicit_bin.empty()) {
        bool has_sep = (explicit_bin.find('/') != std::string::npos) ||
                       (explicit_bin.find('\\') != std::string::npos);
        if (has_sep) {
            if (is_exec_file(explicit_bin)) return Result<std::string>::Ok(explicit_bin);
            return Result<std::string>::Err("Specified --zero executable not found or not executable: " +
                                            explicit_bin);
        }
        if (is_exec_file(explicit_bin)) return Result<std::string>::Ok(explicit_bin);
        std::string found = find_in_path(explicit_bin);
        if (!found.empty()) return Result<std::string>::Ok(std::move(found));
        return Result<std::string>::Err("Specified --zero executable not found in PATH: " + explicit_bin);
    }

    if (const char* env = std::getenv("ZERO_BIN"); env && *env) {
        if (is_exec_file(env)) return Result<std::string>::Ok(std::string(env));
    }
    if (const char* home = std::getenv("HOME"); home && *home) {
        std::string cand = join_path(home, ".zerolang/bin/zero");
        if (is_exec_file(cand)) return Result<std::string>::Ok(std::move(cand));
    }
    std::string found = find_in_path("zero");
    return Result<std::string>::Ok(std::move(found));
}

bool waitpid_retry(pid_t pid, int* status_out, int options, pid_t* ret_out) {
    while (true) {
        pid_t r = waitpid(pid, status_out, options);
        if (r < 0 && errno == EINTR) continue;
        if (ret_out) *ret_out = r;
        return r >= 0;
    }
}

void append_capped(std::string& dst, const char* data, size_t n, size_t cap, bool& truncated) {
    if (dst.size() >= cap) {
        truncated = true;
        return;
    }
    size_t avail = cap - dst.size();
    if (n > avail) {
        dst.append(data, avail);
        truncated = true;
    } else {
        dst.append(data, n);
    }
}

Status run_zero_verify_leaf(const std::string& zero_bin,
                            const std::string& target,
                            const std::vector<uint8_t>& code) {
    int out_pipe[2]{-1, -1};
    int err_pipe[2]{-1, -1};
    if (pipe(out_pipe) != 0 || pipe(err_pipe) != 0) {
        if (out_pipe[0] >= 0) { close(out_pipe[0]); close(out_pipe[1]); }
        if (err_pipe[0] >= 0) { close(err_pipe[0]); close(err_pipe[1]); }
        return Status::Err("Failed to create pipes for zero verify-leaf");
    }
    (void)fcntl(out_pipe[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(err_pipe[0], F_SETFD, FD_CLOEXEC);

    std::string hex = bytes_to_hex(code);
    std::vector<std::string> argv_s = {zero_bin, "verify-leaf", "--hex", hex, "--json"};
    if (target != "linux-x86_64") {
        argv_s.push_back("--target");
        argv_s.push_back(target);
    }
    std::vector<char*> argv;
    for (auto& s : argv_s) argv.push_back(s.data());
    argv.push_back(nullptr);

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addclose(&actions, out_pipe[0]);
    posix_spawn_file_actions_addclose(&actions, err_pipe[0]);
    posix_spawn_file_actions_adddup2(&actions, out_pipe[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&actions, err_pipe[1], STDERR_FILENO);
    posix_spawn_file_actions_addclose(&actions, out_pipe[1]);
    posix_spawn_file_actions_addclose(&actions, err_pipe[1]);

    pid_t pid = -1;
    int rc = posix_spawnp(&pid, argv[0], &actions, nullptr, argv.data(), environ);
    posix_spawn_file_actions_destroy(&actions);
    close(out_pipe[1]);
    close(err_pipe[1]);
    if (rc != 0) {
        close(out_pipe[0]);
        close(err_pipe[0]);
        return Status::Err("Failed to spawn zero CLI '" + zero_bin + "': " + std::strerror(rc));
    }

    fcntl(out_pipe[0], F_SETFL, fcntl(out_pipe[0], F_GETFL, 0) | O_NONBLOCK);
    fcntl(err_pipe[0], F_SETFL, fcntl(err_pipe[0], F_GETFL, 0) | O_NONBLOCK);

    const int64_t deadline = unix_now_ms() + kZeroVerifyTimeoutMs;
    std::string stdout_buf, stderr_buf;
    bool stdout_truncated = false;
    bool stderr_truncated = false;
    bool timed_out = false;
    bool reaped = false;
    int status = 0;
    char buf[1024];
    bool out_open = true, err_open = true;

    while (out_open || err_open || !reaped) {
        int64_t rem = deadline - unix_now_ms();
        if (rem <= 0) {
            timed_out = true;
            if (!reaped) {
                terminate_process_tree(pid);
            }
            break;
        }

        if (out_open || err_open) {
            struct pollfd pfds[2]{};
            nfds_t nfds = 0;
            int oi = -1, ei = -1;
            if (out_open) { oi = nfds; pfds[nfds++] = {out_pipe[0], POLLIN, 0}; }
            if (err_open) { ei = nfds; pfds[nfds++] = {err_pipe[0], POLLIN, 0}; }
            int prc = poll(pfds, nfds, static_cast<int>(rem > 200 ? 200 : rem));
            if (prc > 0) {
                if (oi >= 0 && (pfds[oi].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
                    ssize_t n = read(out_pipe[0], buf, sizeof(buf));
                    if (n > 0) {
                        append_capped(stdout_buf, buf, static_cast<size_t>(n),
                                      kZeroVerifyMaxOutputBytes, stdout_truncated);
                    } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                        out_open = false;
                    } else if (pfds[oi].revents & (POLLHUP | POLLERR | POLLNVAL)) {
                        out_open = false;
                    }
                }
                if (ei >= 0 && (pfds[ei].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
                    ssize_t n = read(err_pipe[0], buf, sizeof(buf));
                    if (n > 0) {
                        append_capped(stderr_buf, buf, static_cast<size_t>(n),
                                      kZeroVerifyMaxOutputBytes, stderr_truncated);
                    } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                        err_open = false;
                    } else if (pfds[ei].revents & (POLLHUP | POLLERR | POLLNVAL)) {
                        err_open = false;
                    }
                }
            } else if (prc < 0 && errno != EINTR) {
                if (out_open) {
                    ssize_t n = read(out_pipe[0], buf, sizeof(buf));
                    if (n > 0) {
                        append_capped(stdout_buf, buf, static_cast<size_t>(n),
                                      kZeroVerifyMaxOutputBytes, stdout_truncated);
                    } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                        out_open = false;
                    }
                }
                if (err_open) {
                    ssize_t n = read(err_pipe[0], buf, sizeof(buf));
                    if (n > 0) {
                        append_capped(stderr_buf, buf, static_cast<size_t>(n),
                                      kZeroVerifyMaxOutputBytes, stderr_truncated);
                    } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                        err_open = false;
                    }
                }
                usleep(10000);
            }
        } else {
            usleep(10000);
        }

        if (!reaped) {
            pid_t wr = 0;
            if (!waitpid_retry(pid, &status, WNOHANG, &wr)) {
                int saved = errno;
                close(out_pipe[0]);
                close(err_pipe[0]);
                return Status::Err("waitpid failed for zero verify-leaf [" + target + "]: " +
                                   std::strerror(saved));
            }
            if (wr == pid) reaped = true;
        }
    }

    close(out_pipe[0]);
    close(err_pipe[0]);

    if (!reaped) {
        pid_t wr = 0;
        if (!waitpid_retry(pid, &status, 0, &wr)) {
            if (timed_out) {
                return Status::Err("zero verify-leaf [" + target + "] timed out after " +
                                   std::to_string(kZeroVerifyTimeoutMs) + " ms");
            }
            return Status::Err("waitpid failed for zero verify-leaf [" + target + "]: " +
                               std::strerror(errno));
        }
    }

    if (timed_out) {
        return Status::Err("zero verify-leaf [" + target + "] timed out after " +
                           std::to_string(kZeroVerifyTimeoutMs) + " ms");
    }
    if (stdout_truncated) {
        return Status::Err("zero verify-leaf [" + target + "] exceeded output cap (" +
                           std::to_string(kZeroVerifyMaxOutputBytes) + " bytes)");
    }

    int exit_code = decode_wait_status(status);
    yyjson_doc* doc = yyjson_read(stdout_buf.c_str(), stdout_buf.size(), 0);
    if (!doc) {
        std::string detail = trim(stderr_buf.empty() ? stdout_buf : stderr_buf);
        return Status::Err("zero verify-leaf [" + target + "] returned invalid JSON (exit " +
                           std::to_string(exit_code) + ")" +
                           (detail.empty() ? "" : (": " + detail)));
    }

    yyjson_val* root = yyjson_doc_get_root(doc);
    yyjson_val* ok_v = yyjson_obj_get(root, "ok");
    bool ok = yyjson_is_bool(ok_v) && yyjson_get_bool(ok_v);
    std::string msg;
    if (yyjson_val* mv = yyjson_obj_get(root, "message"); yyjson_is_str(mv)) {
        msg = yyjson_get_str(mv);
    }
    yyjson_doc_free(doc);

    if (ok && exit_code == 0) return Status::Ok();
    return Status::Err("zero verify-leaf [" + target + "] rejected leaf: " +
                       (msg.empty() ? trim(stdout_buf) : msg));
}

Result<std::vector<uint8_t>> load_leaf_file(const std::string& path) {
    auto raw = OverlayFS::read_raw_file(path);
    if (!raw.ok()) return Result<std::vector<uint8_t>>::Err(raw.error->message);
    if (path.ends_with(".hex")) {
        return parse_zerolang_hex(*raw.value);
    }
    if (raw.value->empty()) {
        return Result<std::vector<uint8_t>>::Err("Leaf binary file is empty: " + path);
    }
    std::vector<uint8_t> out(raw.value->size());
    std::memcpy(out.data(), raw.value->data(), out.size());
    return Result<std::vector<uint8_t>>::Ok(std::move(out));
}

bool parse_strict_verdict_key(std::string_view key, size_t& out_idx) {
    if (key.empty() || key.size() > 2) return false;
    size_t val = 0;
    for (char c : key) {
        if (c < '0' || c > '9') return false;
        val = val * 10 + static_cast<size_t>(c - '0');
    }
    if (val >= kMaxVerdicts) return false;
    out_idx = val;
    return true;
}

Result<std::string> encode_verdict_table_json(std::string_view json_text) {
    yyjson_doc* doc = yyjson_read(json_text.data(), json_text.size(), 0);
    if (!doc) return Result<std::string>::Err("Invalid rules JSON");
    yyjson_val* root = yyjson_doc_get_root(doc);
    if (!yyjson_is_obj(root)) {
        yyjson_doc_free(doc);
        return Result<std::string>::Err("Rules JSON root must be an object");
    }

    std::string name = "zero-ape-custom 0.1.0";
    if (yyjson_val* nv = yyjson_obj_get(root, "name"); nv != nullptr) {
        if (!yyjson_is_str(nv)) {
            yyjson_doc_free(doc);
            return Result<std::string>::Err("'name' field must be a string");
        }
        name = yyjson_get_str(nv);
    }
    if (!name.ends_with("\n")) name.push_back('\n');
    if (name.size() >= kHookNameLen) {
        yyjson_doc_free(doc);
        return Result<std::string>::Err("Hook name exceeds 47 bytes");
    }

    std::string table(kTableSize, '\0');
    std::memcpy(table.data(), kRulMagic, kMagicLen);
    std::memcpy(table.data() + kMagicLen, name.data(), name.size());

    yyjson_val* rules_obj = yyjson_obj_get(root, "rules");
    if (rules_obj && !yyjson_is_obj(rules_obj)) {
        yyjson_doc_free(doc);
        return Result<std::string>::Err("'rules' field must be an object mapping verdict index -> rule");
    }

    if (rules_obj) {
        size_t i = 0, m = 0;
        yyjson_val* k = nullptr;
        yyjson_val* v = nullptr;
        yyjson_obj_foreach(rules_obj, i, m, k, v) {
            if (!yyjson_is_str(k)) {
                yyjson_doc_free(doc);
                return Result<std::string>::Err("Rule key must be a string");
            }
            // Copy key before any error path frees `doc` (prevents UAF).
            std::string key_str(yyjson_get_str(k));
            size_t idx = 0;
            if (!parse_strict_verdict_key(key_str, idx)) {
                yyjson_doc_free(doc);
                return Result<std::string>::Err("Invalid verdict index (expected integer 0..15): '" +
                                                key_str + "'");
            }
            if (!yyjson_is_obj(v)) {
                yyjson_doc_free(doc);
                return Result<std::string>::Err("Rule entry for verdict '" + key_str +
                                                "' must be a JSON object");
            }

            std::string act_str = "continue";
            if (yyjson_val* av = yyjson_obj_get(v, "action"); av != nullptr) {
                if (!yyjson_is_str(av)) {
                    yyjson_doc_free(doc);
                    return Result<std::string>::Err("Rule 'action' for verdict '" + key_str +
                                                    "' must be a string");
                }
                act_str = yyjson_get_str(av);
            }
            int act = parse_action_code(act_str);
            if (act < 0) {
                yyjson_doc_free(doc);
                return Result<std::string>::Err("Unknown rule action: " + act_str);
            }

            std::string jline;
            if (yyjson_val* jv = yyjson_obj_get(v, "json"); jv != nullptr) {
                if (!yyjson_is_str(jv)) {
                    yyjson_doc_free(doc);
                    return Result<std::string>::Err("Rule 'json' for verdict '" + key_str +
                                                    "' must be a string");
                }
                jline = yyjson_get_str(jv);
            } else if (act != 0) {
                yyjson_mut_doc* md = yyjson_mut_doc_new(nullptr);
                yyjson_mut_val* mr = yyjson_mut_obj(md);
                yyjson_mut_doc_set_root(md, mr);
                std::string dec = (act == 1) ? "ask" : (act == 2) ? "deny" : "allow";
                yyjson_mut_obj_add_str(md, mr, "decision", dec.c_str());
                if (yyjson_val* rv = yyjson_obj_get(v, "reason"); rv != nullptr) {
                    if (!yyjson_is_str(rv)) {
                        yyjson_mut_doc_free(md);
                        yyjson_doc_free(doc);
                        return Result<std::string>::Err("Rule 'reason' for verdict '" + key_str +
                                                        "' must be a string");
                    }
                    if (*yyjson_get_str(rv)) {
                        yyjson_mut_obj_add_str(md, mr, "reason", yyjson_get_str(rv));
                    }
                }
                size_t len = 0;
                char* raw = yyjson_mut_write(md, 0, &len);
                if (raw) {
                    jline.assign(raw, len);
                    std::free(raw);
                }
                yyjson_mut_doc_free(md);
            }
            if (!jline.empty() && !jline.ends_with("\n")) jline.push_back('\n');
            if (jline.size() > kMaxJsonLen) {
                yyjson_doc_free(doc);
                return Result<std::string>::Err("Verdict " + std::to_string(idx) +
                                                " JSON exceeds 120 bytes (" +
                                                std::to_string(jline.size()) + ")");
            }

            size_t eofs = kMagicLen + kHookNameLen + idx * kEntrySize;
            table[eofs + 0] = static_cast<char>(act);
            table[eofs + 1] = static_cast<char>(jline.size());
            if (!jline.empty()) {
                std::memcpy(table.data() + eofs + 8, jline.data(), jline.size());
            }
        }
    }

    yyjson_doc_free(doc);
    return Result<std::string>::Ok(std::move(table));
}

}  // namespace

Result<std::vector<uint8_t>> parse_zerolang_hex(std::string_view text) {
    std::vector<uint8_t> bytes;
    size_t line_no = 0;
    size_t pos = 0;
    while (pos <= text.size()) {
        size_t nl = text.find('\n', pos);
        std::string_view line = (nl == std::string_view::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
        ++line_no;

        // Strip comments starting at ';' or '#'
        size_t cpos = line.find_first_of(";#");
        if (cpos != std::string_view::npos) line = line.substr(0, cpos);

        // Trim whitespace
        while (!line.empty() && (line.front() == ' ' || line.front() == '\t' || line.front() == '\r'))
            line.remove_prefix(1);
        while (!line.empty() && (line.back() == ' ' || line.back() == '\t' || line.back() == '\r'))
            line.remove_suffix(1);

        if (!line.empty()) {
            // Optional offset prefix "0000:"
            size_t colon = line.find(':');
            if (colon != std::string_view::npos) {
                std::string_view addr_s = line.substr(0, colon);
                size_t parsed_addr = 0;
                bool valid_addr = !addr_s.empty();
                for (char c : addr_s) {
                    int n = hex_nibble(c);
                    if (n < 0) { valid_addr = false; break; }
                    parsed_addr = (parsed_addr << 4) | static_cast<size_t>(n);
                }
                if (!valid_addr) {
                    return Result<std::vector<uint8_t>>::Err("Invalid offset prefix at line " +
                                                             std::to_string(line_no));
                }
                if (parsed_addr != bytes.size()) {
                    return Result<std::vector<uint8_t>>::Err(
                        "Offset mismatch at line " + std::to_string(line_no) + ": declared " +
                        std::to_string(parsed_addr) + ", actual " + std::to_string(bytes.size()));
                }
                line.remove_prefix(colon + 1);
            }

            // Read hex byte pairs separated by whitespace (or contiguous hex pairs)
            size_t i = 0;
            while (i < line.size()) {
                while (i < line.size() && (line[i] == ' ' || line[i] == '\t' || line[i] == '\r')) ++i;
                if (i >= line.size()) break;
                if (i + 1 >= line.size()) {
                    return Result<std::vector<uint8_t>>::Err("Odd hex digit at line " +
                                                             std::to_string(line_no));
                }
                int hi = hex_nibble(line[i]);
                int lo = hex_nibble(line[i + 1]);
                if (hi < 0 || lo < 0) {
                    return Result<std::vector<uint8_t>>::Err("Invalid hex byte at line " +
                                                             std::to_string(line_no));
                }
                bytes.push_back(static_cast<uint8_t>((hi << 4) | lo));
                i += 2;
            }
        }

        if (nl == std::string_view::npos) break;
        pos = nl + 1;
    }

    if (bytes.empty()) {
        return Result<std::vector<uint8_t>>::Err("Hex leaf contains 0 bytes");
    }
    return Result<std::vector<uint8_t>>::Ok(std::move(bytes));
}

Result<ZeroApeInspection> inspect_zero_ape(const std::string& ape_path) {
    auto raw = OverlayFS::read_raw_file(ape_path);
    if (!raw.ok()) return Result<ZeroApeInspection>::Err(raw.error->message);
    const std::string& data = *raw.value;

    ZeroApeInspection info;
    info.path = ape_path;
    info.total_bytes = data.size();

    auto x86_offs = find_magic_offsets(data, kX86Magic);
    auto arm_offs = find_magic_offsets(data, kArmMagic);
    auto rul_offs = find_magic_offsets(data, kRulMagic);

    if (x86_offs.empty() && arm_offs.empty()) {
        return Result<ZeroApeInspection>::Err("No zero-ape leaf slots found in: " + ape_path);
    }
    if (x86_offs.size() > 1) {
        return Result<ZeroApeInspection>::Err(
            "Duplicate x86_64 slot markers found (" + std::to_string(x86_offs.size()) + ")");
    }
    if (arm_offs.size() > 1) {
        return Result<ZeroApeInspection>::Err(
            "Duplicate aarch64 slot markers found (" + std::to_string(arm_offs.size()) + ")");
    }

    if (!x86_offs.empty()) {
        size_t off = x86_offs[0];
        if (off + kSlotHeaderLen + kX86Capacity > data.size()) {
            return Result<ZeroApeInspection>::Err("Truncated x86_64 zero-ape slot");
        }
        uint16_t cap = read_le16(data.data() + off + kSlotMagicLen);
        uint16_t used = read_le16(data.data() + off + kSlotMagicLen + 2);
        if (cap != kX86Capacity || used == 0 || used > cap) {
            return Result<ZeroApeInspection>::Err(
                "Invalid x86_64 slot header (capacity=" + std::to_string(cap) +
                ", used=" + std::to_string(used) + ")");
        }
        const uint8_t* slot_ptr =
            reinterpret_cast<const uint8_t*>(data.data() + off + kSlotHeaderLen);
        if (!x86_slack_is_traps(slot_ptr, used, cap)) {
            return Result<ZeroApeInspection>::Err(
                "x86_64 slot slack bytes past used_len are not 0xCC traps");
        }
        info.x86_64.present = true;
        info.x86_64.slot_offset = off;
        info.x86_64.code_offset = off + kSlotHeaderLen;
        info.x86_64.capacity = cap;
        info.x86_64.code.assign(slot_ptr, slot_ptr + used);
        info.x86_64.used_bytes = used;
        info.x86_64.sha256 = sha256_hex(std::string_view(
            reinterpret_cast<const char*>(info.x86_64.code.data()), info.x86_64.code.size()));
    }

    if (!arm_offs.empty()) {
        size_t off = arm_offs[0];
        if (off + kSlotHeaderLen + kArmCapacity > data.size()) {
            return Result<ZeroApeInspection>::Err("Truncated aarch64 zero-ape slot");
        }
        uint16_t cap = read_le16(data.data() + off + kSlotMagicLen);
        uint16_t used = read_le16(data.data() + off + kSlotMagicLen + 2);
        if (cap != kArmCapacity || used == 0 || used > cap || (used % 4) != 0) {
            return Result<ZeroApeInspection>::Err(
                "Invalid aarch64 slot header (capacity=" + std::to_string(cap) +
                ", used=" + std::to_string(used) + ")");
        }
        const uint8_t* slot_ptr =
            reinterpret_cast<const uint8_t*>(data.data() + off + kSlotHeaderLen);
        if (!arm_slack_is_traps(slot_ptr, used, cap)) {
            return Result<ZeroApeInspection>::Err(
                "aarch64 slot slack bytes past used_len are not brk #0 traps");
        }
        info.aarch64.present = true;
        info.aarch64.slot_offset = off;
        info.aarch64.code_offset = off + kSlotHeaderLen;
        info.aarch64.capacity = cap;
        info.aarch64.code.assign(slot_ptr, slot_ptr + used);
        info.aarch64.used_bytes = used;
        info.aarch64.sha256 = sha256_hex(std::string_view(
            reinterpret_cast<const char*>(info.aarch64.code.data()), info.aarch64.code.size()));
    }

    const size_t expected_rule_slots =
        (info.x86_64.present ? 1u : 0u) + (info.aarch64.present ? 1u : 0u);

    info.rule_slot_offsets = rul_offs;
    if (rul_offs.size() != expected_rule_slots) {
        info.rule_slots_synced = false;
    }

    if (!rul_offs.empty()) {
        for (size_t off : rul_offs) {
            if (off + kTableSize > data.size()) {
                return Result<ZeroApeInspection>::Err("Truncated verdict rule table slot");
            }
        }
        std::string_view ref(data.data() + rul_offs[0], kTableSize);
        for (size_t i = 1; i < rul_offs.size(); ++i) {
            if (std::string_view(data.data() + rul_offs[i], kTableSize) != ref) {
                info.rule_slots_synced = false;
                break;
            }
        }

        // Parse hook name
        const char* np = data.data() + rul_offs[0] + kMagicLen;
        size_t nlen = 0;
        while (nlen < kHookNameLen && np[nlen] != '\0') ++nlen;
        info.hook_name = trim(std::string_view(np, nlen));

        // Parse verdict entries
        const size_t base = rul_offs[0] + kMagicLen + kHookNameLen;
        for (size_t idx = 0; idx < kMaxVerdicts; ++idx) {
            const uint8_t* ent = reinterpret_cast<const uint8_t*>(data.data() + base + idx * kEntrySize);
            uint8_t act = ent[0];
            size_t jlen = ent[1];
            if (jlen > kMaxJsonLen) jlen = kMaxJsonLen;
            std::string jtxt = trim(std::string_view(reinterpret_cast<const char*>(ent + 8), jlen));
            if (act != 0 || !jtxt.empty()) {
                info.rules.push_back({static_cast<uint8_t>(idx), action_name(act), std::move(jtxt)});
            }
        }
    }

    return Result<ZeroApeInspection>::Ok(std::move(info));
}

Result<ZeroApeVerifyResult> verify_zero_ape(const std::string& ape_path,
                                            const std::string& zero_bin,
                                            bool require_zero) {
    auto ins = inspect_zero_ape(ape_path);
    if (!ins.ok()) return Result<ZeroApeVerifyResult>::Err(ins.error->message);

    ZeroApeVerifyResult out;
    out.inspection = std::move(*ins.value);

    const size_t expected_rule_slots =
        (out.inspection.x86_64.present ? 1u : 0u) + (out.inspection.aarch64.present ? 1u : 0u);
    if (out.inspection.rule_slot_offsets.size() != expected_rule_slots) {
        return Result<ZeroApeVerifyResult>::Err(
            "Rule table slot count mismatch: expected " + std::to_string(expected_rule_slots) +
            ", found " + std::to_string(out.inspection.rule_slot_offsets.size()));
    }
    if (!out.inspection.rule_slots_synced) {
        return Result<ZeroApeVerifyResult>::Err(
            "Fat APE rule table mismatch across architecture slots");
    }
    if (out.inspection.x86_64.present && out.inspection.x86_64.used_bytes == 0) {
        return Result<ZeroApeVerifyResult>::Err("x86_64 leaf slot is empty (all traps)");
    }
    if (out.inspection.aarch64.present &&
        (out.inspection.aarch64.used_bytes == 0 || (out.inspection.aarch64.used_bytes % 4) != 0)) {
        return Result<ZeroApeVerifyResult>::Err("aarch64 leaf slot is empty or misaligned");
    }

    auto zres = resolve_zero_cli(zero_bin);
    if (!zres.ok()) return Result<ZeroApeVerifyResult>::Err(zres.error->message);
    std::string zcli = std::move(*zres.value);
    if (zcli.empty()) {
        if (require_zero) {
            return Result<ZeroApeVerifyResult>::Err(
                "zero CLI not found (install zerolang or pass --zero <path>)");
        }
        return Result<ZeroApeVerifyResult>::Ok(std::move(out));
    }

    out.zero_cli_used = true;
    out.zero_cli_path = zcli;

    if (out.inspection.x86_64.present) {
        Status st = run_zero_verify_leaf(zcli, "linux-x86_64", out.inspection.x86_64.code);
        if (!st.ok()) return Result<ZeroApeVerifyResult>::Err(st.error->message);
        out.x86_verified = true;
    }
    if (out.inspection.aarch64.present) {
        Status st = run_zero_verify_leaf(zcli, "linux-aarch64", out.inspection.aarch64.code);
        if (!st.ok()) return Result<ZeroApeVerifyResult>::Err(st.error->message);
        out.arm64_verified = true;
    }

    return Result<ZeroApeVerifyResult>::Ok(std::move(out));
}

Result<ZeroApePatchResult> patch_zero_ape(const ZeroApePatchOptions& opts) {
    if (opts.skip_zero && opts.require_zero) {
        return Result<ZeroApePatchResult>::Err(
            "Cannot combine --skip-zero and --require-zero");
    }
    if (opts.base_ape_path.empty()) return Result<ZeroApePatchResult>::Err("--base template APE is required");
    if (opts.x86_leaf_path.empty()) return Result<ZeroApePatchResult>::Err("--x86 leaf file is required");
    if (opts.output_path.empty()) return Result<ZeroApePatchResult>::Err("-o / --output path is required");

    auto base_raw = OverlayFS::read_raw_file(opts.base_ape_path);
    if (!base_raw.ok()) return Result<ZeroApePatchResult>::Err(base_raw.error->message);
    std::string ape = std::move(*base_raw.value);

    auto x86_offs = find_magic_offsets(ape, kX86Magic);
    auto arm_offs = find_magic_offsets(ape, kArmMagic);
    auto rul_offs = find_magic_offsets(ape, kRulMagic);

    if (x86_offs.size() != 1) {
        return Result<ZeroApePatchResult>::Err(
            "Expected exactly 1 x86_64 slot in base APE, found " + std::to_string(x86_offs.size()));
    }
    if (arm_offs.size() > 1) {
        return Result<ZeroApePatchResult>::Err(
            "Duplicate aarch64 slot markers in base APE (" + std::to_string(arm_offs.size()) + ")");
    }
    if (!opts.arm_leaf_path.empty() && arm_offs.size() != 1) {
        return Result<ZeroApePatchResult>::Err(
            "Expected exactly 1 aarch64 slot in base APE, found " + std::to_string(arm_offs.size()));
    }

    const size_t expected_rule_slots = x86_offs.size() + arm_offs.size();
    if (!opts.rules_json_path.empty() && rul_offs.size() != expected_rule_slots) {
        return Result<ZeroApePatchResult>::Err(
            "Base APE rule table count mismatch: expected " + std::to_string(expected_rule_slots) +
            " slot(s), found " + std::to_string(rul_offs.size()));
    }

    auto x86_code = load_leaf_file(opts.x86_leaf_path);
    if (!x86_code.ok()) return Result<ZeroApePatchResult>::Err(x86_code.error->message);
    if (x86_code.value->empty() || x86_code.value->size() > kX86Capacity) {
        return Result<ZeroApePatchResult>::Err(
            "x86_64 leaf is " + std::to_string(x86_code.value->size()) +
            " bytes; must be 1..128 bytes");
    }

    std::vector<uint8_t> arm_code;
    if (!opts.arm_leaf_path.empty()) {
        auto ar = load_leaf_file(opts.arm_leaf_path);
        if (!ar.ok()) return Result<ZeroApePatchResult>::Err(ar.error->message);
        arm_code = std::move(*ar.value);
        if (arm_code.empty() || arm_code.size() > kArmCapacity || (arm_code.size() % 4) != 0) {
            return Result<ZeroApePatchResult>::Err(
                "aarch64 leaf size " + std::to_string(arm_code.size()) +
                " invalid for 256-byte 4-byte-aligned slot");
        }
    }

    bool zero_verified = false;
    if (!opts.skip_zero) {
        auto zres = resolve_zero_cli(opts.zero_bin);
        if (!zres.ok()) return Result<ZeroApePatchResult>::Err(zres.error->message);
        std::string zcli = std::move(*zres.value);
        if (zcli.empty()) {
            if (opts.require_zero) {
                return Result<ZeroApePatchResult>::Err(
                    "zero CLI not found (install zerolang, pass --zero <path>, or --skip-zero)");
            }
        } else {
            Status sx = run_zero_verify_leaf(zcli, "linux-x86_64", *x86_code.value);
            if (!sx.ok()) return Result<ZeroApePatchResult>::Err(sx.error->message);
            if (!arm_code.empty()) {
                Status sa = run_zero_verify_leaf(zcli, "linux-aarch64", arm_code);
                if (!sa.ok()) return Result<ZeroApePatchResult>::Err(sa.error->message);
            }
            zero_verified = true;
        }
    }

    // Splice x86_64 header (capacity + used_len) + leaf + 0xCC trap slack
    size_t xofs = x86_offs[0] + kSlotHeaderLen;
    if (xofs + kX86Capacity > ape.size()) {
        return Result<ZeroApePatchResult>::Err("Truncated x86_64 slot in base APE");
    }
    write_le16(ape.data() + x86_offs[0] + kSlotMagicLen, static_cast<uint16_t>(kX86Capacity));
    write_le16(ape.data() + x86_offs[0] + kSlotMagicLen + 2,
               static_cast<uint16_t>(x86_code.value->size()));
    std::memcpy(ape.data() + xofs, x86_code.value->data(), x86_code.value->size());
    std::memset(ape.data() + xofs + x86_code.value->size(), kX86Trap,
                kX86Capacity - x86_code.value->size());

    // Splice aarch64 header (capacity + used_len) + leaf + brk #0 trap slack
    if (!arm_code.empty()) {
        size_t aofs = arm_offs[0] + kSlotHeaderLen;
        if (aofs + kArmCapacity > ape.size()) {
            return Result<ZeroApePatchResult>::Err("Truncated aarch64 slot in base APE");
        }
        write_le16(ape.data() + arm_offs[0] + kSlotMagicLen, static_cast<uint16_t>(kArmCapacity));
        write_le16(ape.data() + arm_offs[0] + kSlotMagicLen + 2,
                   static_cast<uint16_t>(arm_code.size()));
        std::memcpy(ape.data() + aofs, arm_code.data(), arm_code.size());
        for (size_t p = arm_code.size(); p < kArmCapacity; p += 4) {
            std::memcpy(ape.data() + aofs + p, kArmTrap, 4);
        }
    }

    // Splice verdict rules table across ALL arch copies
    size_t rule_slots_patched = 0;
    if (!opts.rules_json_path.empty()) {
        auto rraw = OverlayFS::read_raw_file(opts.rules_json_path);
        if (!rraw.ok()) return Result<ZeroApePatchResult>::Err(rraw.error->message);
        auto tbl = encode_verdict_table_json(*rraw.value);
        if (!tbl.ok()) return Result<ZeroApePatchResult>::Err(tbl.error->message);
        for (size_t rofs : rul_offs) {
            if (rofs + kTableSize > ape.size()) {
                return Result<ZeroApePatchResult>::Err("Truncated rule table slot in base APE");
            }
            std::memcpy(ape.data() + rofs, tbl.value->data(), kTableSize);
            ++rule_slots_patched;
        }
    }

    // Exclusive, uniquely named sibling temp file (never follows symlinks or collides concurrently).
    // Preserve literal backslashes in POSIX filenames when computing the parent directory.
    const size_t sl = process_is_windows_host()
                          ? opts.output_path.find_last_of("/\\")
                          : opts.output_path.find_last_of('/');
    std::string out_dir = (sl == std::string::npos) ? "."
                        : (sl == 0 ? "/" : opts.output_path.substr(0, sl));
    std::string tmp_path;
    int fd = -1;
    int last_err = EEXIST;
    for (int attempt = 0; attempt < 32; ++attempt) {
        tmp_path = join_path(out_dir, "." + generate_id("zape_tmp") + ".tmp");
        fd = open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0755);
        if (fd >= 0) break;
        last_err = errno;
        if (last_err != EEXIST) break;
    }
    if (fd < 0) {
        return Result<ZeroApePatchResult>::Err("Cannot create temp output '" + tmp_path + "': " +
                                               std::strerror(last_err));
    }

    size_t written = 0;
    while (written < ape.size()) {
        ssize_t n = write(fd, ape.data() + written, ape.size() - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            int saved = errno;
            close(fd);
            (void)unlink(tmp_path.c_str());
            return Result<ZeroApePatchResult>::Err("Write failed: " + std::string(std::strerror(saved)));
        }
        written += static_cast<size_t>(n);
    }
    if (close(fd) != 0) {
        int saved = errno;
        (void)unlink(tmp_path.c_str());
        return Result<ZeroApePatchResult>::Err("Close failed: " + std::string(std::strerror(saved)));
    }
    (void)chmod(tmp_path.c_str(), 0755);
    if (rename(tmp_path.c_str(), opts.output_path.c_str()) != 0) {
        int saved = errno;
        (void)unlink(tmp_path.c_str());
        return Result<ZeroApePatchResult>::Err("Rename failed: " + std::string(std::strerror(saved)));
    }

    ZeroApePatchResult res;
    res.output_path = opts.output_path;
    res.total_bytes = ape.size();
    res.x86_bytes = x86_code.value->size();
    res.arm64_bytes = arm_code.size();
    res.rule_slots_patched = rule_slots_patched;
    res.zero_verified = zero_verified;
    res.x86_sha256 = sha256_hex(std::string_view(
        reinterpret_cast<const char*>(x86_code.value->data()), x86_code.value->size()));
    if (!arm_code.empty()) {
        res.arm64_sha256 = sha256_hex(std::string_view(
            reinterpret_cast<const char*>(arm_code.data()), arm_code.size()));
    }
    return Result<ZeroApePatchResult>::Ok(std::move(res));
}

}  // namespace proteus
