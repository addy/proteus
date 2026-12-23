#include "tools/feedback.hpp"

#include "core/process_util.hpp"
#include "core/program.hpp"
#include "core/utf8.hpp"
#include "core/win_files.hpp"

#include "llm/provider.hpp"
#include "llm/provider_auth.hpp"
#include "overlay/overlay.hpp"
#include "store/store.hpp"
#include "core/json_compact.hpp"
#include "tools/line_search.hpp"
#include "miniz.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <set>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#endif

extern char** environ;

namespace proteus {

namespace {

bool is_blank_line(std::string_view s) {
    return s.find_first_not_of(" \t\r") == std::string_view::npos;
}

bool is_notable_or_test_line(std::string_view line) {
    if (line.size() < 4) return false;
    std::string low = to_lower(line.substr(0, std::min<size_t>(line.size(), 300)));
    static constexpr std::string_view kWords[] = {
        "error", "fail", "fatal", "panic", "exception", "traceback",
        "warning", "assert", "undefined reference", "segmentation fault",
        "caused by", "abort", "passed", "test result", "tests ran",
        "--- pass", "--- fail", "summary:",
    };
    for (std::string_view w : kWords) {
        if (low.find(w) != std::string::npos) return true;
    }
    return false;
}

std::vector<std::string_view> split_lines_sv(std::string_view text) {
    std::vector<std::string_view> lines;
    size_t pos = 0;
    while (pos <= text.size()) {
        size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) {
            if (pos < text.size()) {
                std::string_view ln = text.substr(pos);
                if (!ln.empty() && ln.back() == '\r') ln.remove_suffix(1);
                lines.push_back(ln);
            }
            break;
        }
        std::string_view ln = text.substr(pos, nl - pos);
        if (!ln.empty() && ln.back() == '\r') ln.remove_suffix(1);
        lines.push_back(ln);
        pos = nl + 1;
    }
    return lines;
}

std::string file_ext_lower(std::string_view path) {
    size_t sl = path.find_last_of("/\\");
    size_t dot = path.rfind('.');
    if (dot == std::string_view::npos || (sl != std::string_view::npos && dot < sl)) return "";
    return to_lower(path.substr(dot));
}

// `path` starts with a slash.
bool is_sensitive_or_excluded_path(std::string_view path) {
    std::string low = to_lower(normalize_slashes(std::string(path)));
    static constexpr std::string_view kSkip[] = {
        "/.git/", "/node_modules/", "/.venv/", "/__pycache__/", "/vendor/",
        "/.ssh/", "/.aws/", "/.env", "/third_party/", "/build/",
    };
    for (std::string_view s : kSkip) {
        if (low.find(s) != std::string::npos) return true;
    }
    return false;
}

// Runs a short parse-only subprocess with scrubbed environment and bounded timeout.
Result<std::pair<int, std::string>> run_parse_checker_cmd(
    const std::vector<std::string>& argv_s,
    int timeout_ms) {
    using R = Result<std::pair<int, std::string>>;
    ProgramStart start;
    start.argv = argv_s;
    // Without this, the Python install manager for Windows downloads a Python if there is none.
    start.env = build_sanitized_env_storage({{"PYTHON_MANAGER_AUTOMATIC_INSTALL", "false"}});
    std::string out;
    auto end = run_program(std::move(start), timeout_ms, [&](std::string_view text) {
        out += text.substr(0, 8192 - std::min<size_t>(out.size(), 8192));
    });
    if (!end.ok()) return R::Err(end.error->message);
    if (end.value->timed_out) return R::Err("timeout");
    return R::Ok({end.value->exit_code, std::move(out)});
}

// The same for every way to write the path of a file.
std::string checked_path_key(const std::string& path) {
    const std::string key = native_path(normalize_slashes(path));
    return process_is_windows_host() ? to_lower(key) : key;
}

bool is_allowed_cxx_flag(std::string_view f) {
    // Strict allowlist: never allow @response-files, plugins, or code-executing flags.
    if (f.empty() || f[0] == '@') return false;
    if (f.starts_with("-I") || f.starts_with("-D") || f.starts_with("-U") ||
        f.starts_with("-std=") || f == "-fno-exceptions" || f == "-fno-rtti" ||
        f == "-isystem") {
        return true;
    }
    return false;
}

bool is_sensitive_env_key(std::string_view key) {
    static constexpr std::string_view kSecretKeys[] = {
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "COPILOT_GITHUB_TOKEN",
        "AWS_BEARER_TOKEN_BEDROCK",
        "OPENROUTER_API_KEY",
        "XAI_API_KEY",
        "GROQ_API_KEY",
        "DEEPSEEK_API_KEY",
        "AI_GATEWAY_API_KEY",
        "OPENCODE_API_KEY",
    };
    for (std::string_view k : kSecretKeys) {
        if (key == k) return true;
    }
    return false;
}

std::set<std::string> parse_pass_keys_env() {
    std::set<std::string> out;
    const char* raw = std::getenv("PROTEUS_PASS_KEYS");
    if (!raw || !*raw) return out;
    std::string_view sv(raw);
    size_t pos = 0;
    while (pos < sv.size()) {
        size_t comma = sv.find(',', pos);
        std::string_view item = (comma == std::string_view::npos)
                                    ? sv.substr(pos)
                                    : sv.substr(pos, comma - pos);
        pos = (comma == std::string_view::npos) ? sv.size() : comma + 1;
        std::string t = trim(item);
        if (!t.empty()) out.insert(std::move(t));
    }
    return out;
}

bool matches_word_boundary(std::string_view line, size_t pos, size_t len) {
    auto is_id = [](char c) {
        unsigned char u = static_cast<unsigned char>(c);
        return std::isalnum(u) || c == '_';
    };
    if (pos > 0 && is_id(line[pos - 1])) return false;
    if (pos + len < line.size() && is_id(line[pos + len])) return false;
    return true;
}

bool looks_like_declaration(std::string_view ext, std::string_view trimmed_line) {
    if (trimmed_line.empty()) return false;
    if (trimmed_line.starts_with("//") || trimmed_line.starts_with("/*") ||
        trimmed_line.starts_with("*") || trimmed_line.starts_with("#!")) {
        return false;
    }
    if (ext == ".md" || ext == ".markdown") {
        return trimmed_line.starts_with("#");
    }
    if (ext == ".py") {
        return trimmed_line.starts_with("def ") || trimmed_line.starts_with("async def ") ||
               trimmed_line.starts_with("class ");
    }
    if (ext == ".go") {
        return trimmed_line.starts_with("func ") || trimmed_line.starts_with("type ");
    }
    if (ext == ".rs") {
        return trimmed_line.starts_with("fn ") || trimmed_line.starts_with("pub fn ") ||
               trimmed_line.starts_with("pub async fn ") || trimmed_line.starts_with("async fn ") ||
               trimmed_line.starts_with("struct ") || trimmed_line.starts_with("pub struct ") ||
               trimmed_line.starts_with("enum ") || trimmed_line.starts_with("pub enum ") ||
               trimmed_line.starts_with("trait ") || trimmed_line.starts_with("pub trait ") ||
               trimmed_line.starts_with("impl ");
    }
    if (ext == ".js" || ext == ".ts" || ext == ".tsx" || ext == ".jsx" || ext == ".mjs") {
        return trimmed_line.starts_with("function ") || trimmed_line.starts_with("async function ") ||
               trimmed_line.starts_with("export function ") ||
               trimmed_line.starts_with("export async function ") ||
               trimmed_line.starts_with("export default function") ||
               trimmed_line.starts_with("class ") || trimmed_line.starts_with("export class ") ||
               trimmed_line.starts_with("interface ") || trimmed_line.starts_with("export interface ") ||
               trimmed_line.starts_with("type ") || trimmed_line.starts_with("export type ");
    }
    if (ext == ".sh" || ext == ".bash" || ext == ".zsh") {
        return trimmed_line.starts_with("function ") ||
               (trimmed_line.find("()") != std::string_view::npos &&
                trimmed_line.find('{') != std::string_view::npos);
    }
    // C/C++/Java/C# heuristic: top-level declarations & function headers
    if (trimmed_line.starts_with("class ") || trimmed_line.starts_with("struct ") ||
        trimmed_line.starts_with("enum ") || trimmed_line.starts_with("namespace ") ||
        trimmed_line.starts_with("template")) {
        return true;
    }
    if (!trimmed_line.starts_with("if") && !trimmed_line.starts_with("for") &&
        !trimmed_line.starts_with("while") && !trimmed_line.starts_with("switch") &&
        !trimmed_line.starts_with("return") && !trimmed_line.starts_with("else") &&
        !trimmed_line.starts_with("catch") && !trimmed_line.starts_with("#")) {
        size_t lp = trimmed_line.find('(');
        size_t rp = trimmed_line.rfind(')');
        if (lp != std::string_view::npos && rp != std::string_view::npos && rp > lp &&
            (trimmed_line.ends_with("{") || trimmed_line.ends_with("const {") ||
             trimmed_line.ends_with("override {") || trimmed_line.ends_with("noexcept {"))) {
            return true;
        }
    }
    return false;
}

}  // namespace

std::string generate_session_tag() {
    unsigned char raw[4]{};
    if (getrandom(raw, sizeof(raw), 0) != static_cast<ssize_t>(sizeof(raw))) {
        int64_t t = unix_now_ms();
        for (size_t i = 0; i < sizeof(raw); ++i) {
            raw[i] = static_cast<unsigned char>((t >> (i * 8)) ^ (i * 53 + 17));
        }
    }
    return hex_encode_lower(raw, sizeof(raw));
}

std::string wrap_harness_note(std::string_view tag, std::string_view kind, std::string_view body) {
    std::string name(kind);
    if (!tag.empty()) name.append(" ").append(tag);
    std::string out = "<proteus-" + name + ">\n";
    out.append(body);
    if (!body.empty() && body.back() != '\n') out.push_back('\n');
    out += "</proteus-" + name + ">";
    return out;
}

std::string strip_spoofed_tags(std::string_view text, std::string_view tag) {
    if (tag.empty() || text.find(tag) == std::string_view::npos) {
        return std::string(text);
    }
    std::string out(text);
    std::string needle(tag);
    size_t pos = 0;
    while ((pos = out.find(needle, pos)) != std::string::npos) {
        out.replace(pos, needle.size(), "[redacted-tag]");
        pos += 14;
    }
    return out;
}

std::string terminal_text(std::string_view raw) {
    std::string converted;
    if (has_utf16_bom(raw)) raw = converted = to_valid_utf8(std::string(raw));

    enum class St { Text, Esc, Csi, Osc, OscEsc, Charset };
    St st = St::Text;
    std::string cleaned;
    cleaned.reserve(raw.size());
    std::string cur_line;
    bool saw_cr = false;

    for (size_t i = 0; i < raw.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(raw[i]);
        switch (st) {
            case St::Esc:
                if (c == '[') st = St::Csi;
                else if (c == ']' || c == 'P' || c == 'X' || c == '^' || c == '_') st = St::Osc;
                else if (c >= 0x20 && c <= 0x2F) st = St::Charset;
                else st = St::Text;
                continue;
            case St::Charset:
                if (c < 0x20 || c > 0x2F) st = St::Text;
                continue;
            case St::Csi:
                if (c >= 0x40 && c <= 0x7E) st = St::Text;
                else if (c == 0x1B) st = St::Esc;
                continue;
            case St::Osc:
                if (c == 0x07) st = St::Text;
                else if (c == 0x1B) st = St::OscEsc;
                continue;
            case St::OscEsc:
                st = (c == '\\') ? St::Text : St::Osc;
                continue;
            case St::Text:
                break;
        }

        if (c == 0x1B) {
            st = St::Esc;
        } else if (c == '\r') {
            saw_cr = true;
        } else if (c == '\n') {
            saw_cr = false;
            cleaned.append(cur_line);
            cleaned.push_back('\n');
            cur_line.clear();
        } else if (c == '\b') {
            while (!cur_line.empty() && (static_cast<unsigned char>(cur_line.back()) & 0xC0) == 0x80) {
                cur_line.pop_back();
            }
            if (!cur_line.empty()) cur_line.pop_back();
        } else if (c == '\t' || (c >= 0x20 && c != 0x7F)) {
            if (saw_cr) {
                cur_line.clear();
                saw_cr = false;
            }
            cur_line.push_back(static_cast<char>(c));
        }
    }
    if (!cur_line.empty()) cleaned.append(cur_line);
    return to_valid_utf8(std::move(cleaned));
}

std::string collapse_repeated_lines(const std::string& cleaned) {
    // 1. Collapse runs of 3+ identical non-blank lines.
    std::string out;
    out.reserve(cleaned.size());
    size_t pos = 0;
    while (pos < cleaned.size()) {
        size_t nl = cleaned.find('\n', pos);
        if (nl == std::string::npos) {
            out.append(cleaned, pos, std::string::npos);
            break;
        }
        std::string_view line(cleaned.data() + pos, nl - pos);
        size_t next = nl + 1;
        size_t run = 1;
        while (next + line.size() < cleaned.size() && cleaned[next + line.size()] == '\n' &&
               std::string_view(cleaned.data() + next, line.size()) == line) {
            next += line.size() + 1;
            ++run;
        }
        out.append(line);
        out.push_back('\n');
        if (run >= 3 && !is_blank_line(line)) {
            std::string note = "... [repeated " + std::to_string(run - 1) + " more times] ...\n";
            if (note.size() < (run - 1) * (line.size() + 1)) {
                out += note;
            } else {
                for (size_t k = 1; k < run; ++k) {
                    out.append(line);
                    out.push_back('\n');
                }
            }
        } else {
            for (size_t k = 1; k < run; ++k) {
                out.append(line);
                out.push_back('\n');
            }
        }
        pos = next;
    }

    // 2. Collapse consecutive runs of 3+ verbose compiler/linker invocation echo lines
    // (preserving any line containing error/warning/PASS/FAIL diagnostics).
    auto is_verbose_compile_echo = [](std::string_view ln) -> bool {
        if (ln.size() < 160) return false;
        std::string low = to_lower(ln);
        if (low.find("error:") != std::string::npos ||
            low.find("warning:") != std::string::npos ||
            low.find("fatal:") != std::string::npos ||
            low.find("undefined reference") != std::string::npos ||
            low.find("pass ") != std::string::npos ||
            low.find("fail") != std::string::npos) {
            return false;
        }
        bool has_compiler =
            low.find("cosmoc") != std::string::npos ||
            low.find("clang") != std::string::npos ||
            low.find("gcc") != std::string::npos ||
            low.find("g++") != std::string::npos ||
            low.find("cc ") != std::string::npos ||
            low.find("c++ ") != std::string::npos ||
            low.find("rustc ") != std::string::npos;
        bool has_flags =
            (ln.find(" -c ") != std::string_view::npos ||
             ln.find(" -o ") != std::string_view::npos ||
             ln.find(" -I") != std::string_view::npos ||
             ln.find("-std=") != std::string_view::npos);
        return has_compiler && has_flags;
    };

    if (out.size() > 2048) {
        auto lines = split_lines_sv(out);
        bool any_collapsed = false;
        std::string compact;
        compact.reserve(out.size());
        size_t i = 0;
        while (i < lines.size()) {
            if (is_verbose_compile_echo(lines[i])) {
                size_t j = i + 1;
                while (j < lines.size() && is_verbose_compile_echo(lines[j])) ++j;
                size_t run = j - i;
                if (run >= 3) {
                    any_collapsed = true;
                    compact.append(utf8_prefix(lines[i], 200));
                    if (lines[i].size() > 200) compact += "...";
                    compact += "\n... [collapsed " + std::to_string(run - 2) +
                               " compiler command lines] ...\n";
                    compact.append(utf8_prefix(lines[j - 1], 200));
                    if (lines[j - 1].size() > 200) compact += "...";
                    compact.push_back('\n');
                    i = j;
                    continue;
                }
            }
            compact.append(lines[i]);
            if (i + 1 < lines.size() || (!out.empty() && out.back() == '\n')) {
                compact.push_back('\n');
            }
            ++i;
        }
        if (any_collapsed && compact.size() < out.size()) {
            out = std::move(compact);
        }
    }
    return out;
}

std::string clean_terminal_output(std::string_view raw) { return collapse_repeated_lines(terminal_text(raw)); }

std::string new_output_folder(const std::string& session_id) {
    return temp_folder() + "/proteus-spill-" + session_id + "-" + generate_session_tag();
}

void remove_output_folder(const std::string& folder) {
    DIR* dir = folder.empty() ? nullptr : opendir(folder.c_str());
    if (!dir) return;
    std::vector<std::string> files;
    while (const dirent* entry = readdir(dir)) {
        const std::string name = entry->d_name;
        if (name != "." && name != "..") files.push_back(join_path(folder, name));
    }
    closedir(dir);
    for (const std::string& file : files) (void)unlink(file.c_str());
    (void)rmdir(folder.c_str());
}

FILE* create_output_file(const std::string& folder, std::string_view label, std::string* path, std::string_view extension) {
    if (folder.empty()) return nullptr;
    (void)ensure_dir_recursive(folder);
    (void)chmod(folder.c_str(), 0700);
    *path = join_path(folder, generate_id(label).append(extension));
    const int fd = open(path->c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    FILE* f = fd < 0 ? nullptr : fdopen(fd, "wb");
    if (!f && fd >= 0) close(fd);
    if (!f) path->clear();
    return f;
}

std::string save_output(std::string_view text, const std::string& folder, std::string_view label, std::string_view extension) {
    std::string path;
    FILE* f = create_output_file(folder, label, &path, extension);
    if (!f) return "";
    const bool written = std::fwrite(text.data(), 1, text.size(), f) == text.size();
    if (std::fclose(f) == 0 && written) return native_path(path);
    std::remove(path.c_str());
    return "";
}

std::string shape_large_output(std::string_view cleaned,
                               const std::string& spill_dir,
                               std::string_view label,
                               size_t max_chars) {
    if (cleaned.size() <= max_chars) return std::string(cleaned);
    const std::string path = save_output(cleaned, spill_dir, label);
    return shorten_output(cleaned, max_chars, path.empty() ? "" : "full output saved to " + path);
}

std::string shorten_output(std::string_view cleaned, size_t max_chars, const std::string& saved) {
    if (cleaned.size() <= max_chars) {
        return std::string(cleaned) + (saved.empty() ? "" : "\n[" + saved + "]\n");
    }
    size_t head_budget = max_chars * 40 / 100;
    size_t tail_budget = max_chars * 40 / 100;

    size_t head_end = utf8_prefix(cleaned, head_budget).size();
    if (size_t nl = cleaned.rfind('\n', head_end); nl != std::string_view::npos && nl > head_budget / 2) {
        head_end = nl + 1;
    }

    size_t tail_start = cleaned.size() - utf8_suffix(cleaned, tail_budget).size();
    if (tail_start < head_end) tail_start = head_end;
    if (size_t nl = cleaned.find('\n', tail_start); nl != std::string_view::npos && nl + 1 < cleaned.size()) {
        tail_start = nl + 1;
    }

    // Extract up to 30 distinct notable error/warning/test lines from the omitted middle.
    std::string middle_notes;
    if (tail_start > head_end) {
        std::string_view mid = cleaned.substr(head_end, tail_start - head_end);
        auto mlines = split_lines_sv(mid);
        std::set<std::string> seen;
        size_t kept = 0;
        for (std::string_view ln : mlines) {
            if (kept >= 30 || middle_notes.size() >= 2400) break;
            ln = utf8_prefix(ln, 260);
            if (is_notable_or_test_line(ln)) {
                std::string s(ln);
                if (seen.insert(s).second) {
                    middle_notes += "  " + s + "\n";
                    ++kept;
                }
            }
        }
    }

    std::string out;
    out.reserve(max_chars + 512);
    out.append(cleaned.substr(0, head_end));
    if (!out.empty() && out.back() != '\n') out.push_back('\n');
    out += "\n... [omitted " + std::to_string(tail_start - head_end) + " chars of " +
           std::to_string(cleaned.size()) + " total";
    if (!saved.empty()) out += "; " + saved;
    out += "] ...\n";
    if (!middle_notes.empty()) {
        out += "[Notable lines from omitted section]:\n" + middle_notes;
    }
    out += "\n";
    out.append(cleaned.substr(tail_start));
    return out;
}

std::string fold_tool_output_text(std::string_view body, std::string_view header) {
    auto lines = split_lines_sv(body);
    while (!lines.empty() && is_blank_line(lines.back())) lines.pop_back();
    const size_t n = lines.size();
    if (n <= 8) return "";

    std::vector<bool> keep(n, false);
    for (size_t i = 0, k = 0; i < n && k < 2; ++i) {
        if (!is_blank_line(lines[i])) {
            keep[i] = true;
            ++k;
        }
    }
    for (size_t i = n, k = 0; i > 0 && k < 3; --i) {
        if (!is_blank_line(lines[i - 1])) {
            keep[i - 1] = true;
            ++k;
        }
    }
    for (size_t i = 0, pinned = 0; i < n && pinned < 16; ++i) {
        if (keep[i] || is_blank_line(lines[i]) || lines[i].size() > 260) continue;
        if (is_notable_or_test_line(lines[i])) {
            keep[i] = true;
            ++pinned;
        }
    }

    std::string out(header);
    for (size_t i = 0; i < n;) {
        out.push_back('\n');
        if (keep[i]) {
            out.append(lines[i]);
            ++i;
            continue;
        }
        size_t j = i;
        while (j < n && !keep[j]) ++j;
        out += "... (" + std::to_string(j - i) + (j - i == 1 ? " line" : " lines") + " folded) ...";
        i = j;
    }
    return (out.size() * 2 <= body.size()) ? out : "";
}

// What most models count. The newest ones of Claude count up to three times as much for a large image.
static int64_t image_tokens(const ImageAttachment& img) {
    constexpr int64_t kMost = 1600;
    const auto patches = [](int pixels) -> int64_t { return (static_cast<int64_t>(pixels) + 27) / 28; };
    return img.width > 0 ? std::min(kMost, patches(img.width) * patches(img.height)) : kMost;
}

int64_t estimate_messages_tokens(std::span<const Message> messages) {
    int64_t est_bytes = 0;
    for (const auto& m : messages) {
        est_bytes += static_cast<int64_t>(m.text.size() + m.thinking.size() + m.notes.size());
        for (const auto& tc : m.tool_calls) est_bytes += static_cast<int64_t>(tc.args_json.size());
        for (const auto& tr : m.tool_results) {
            est_bytes += static_cast<int64_t>(tr.content.size());
            for (const auto& img : tr.images) est_bytes += 4 * image_tokens(img);
        }
        est_bytes += static_cast<int64_t>(m.images.size()) * 4000;  // ~1k tokens/image estimate
    }
    return est_bytes / 4;
}

static std::string normalize_crlf_to_lf(std::string_view s) {
    if (s.find('\r') == std::string_view::npos) return std::string(s);
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\r' && i + 1 < s.size() && s[i + 1] == '\n') continue;
        out.push_back(s[i]);
    }
    return out;
}

static std::string collapse_ws_key(std::string_view line) {
    std::string out;
    out.reserve(line.size());
    bool in_ws = true;  // trims leading whitespace
    for (char c : line) {
        unsigned char uc = static_cast<unsigned char>(c);
        if (std::isspace(uc)) {
            if (!in_ws && !out.empty()) {
                out.push_back(' ');
                in_ws = true;
            }
        } else {
            out.push_back(c);
            in_ws = false;
        }
    }
    while (!out.empty() && out.back() == ' ') out.pop_back();
    return out;
}

std::string find_closest_match_hint(std::string_view file_content,
                                    std::string_view target,
                                    size_t max_lines) {
    std::string file_lf = normalize_crlf_to_lf(file_content);
    std::string target_lf = normalize_crlf_to_lf(target);
    if (!target_lf.empty() && target_lf.back() == '\n') target_lf.pop_back();

    auto file_lines = split_lines_sv(file_lf);
    auto want_lines = split_lines_sv(target_lf);
    if (file_lines.empty() || want_lines.empty()) return "";

    std::vector<std::string> keys;
    keys.reserve(want_lines.size());
    for (auto wl : want_lines) keys.push_back(collapse_ws_key(wl));

    size_t anchor = keys.size();
    for (size_t i = 0; i < keys.size(); ++i) {
        if (keys[i].size() >= 3) {
            anchor = i;
            break;
        }
    }
    if (anchor == keys.size()) {
        for (size_t i = 0; i < keys.size(); ++i) {
            if (!keys[i].empty()) {
                anchor = i;
                break;
            }
        }
    }
    if (anchor == keys.size()) return "";

    std::vector<std::string> file_keys;
    file_keys.reserve(file_lines.size());
    for (auto fl : file_lines) file_keys.push_back(collapse_ws_key(fl));

    bool has_best = false;
    size_t best_start = 0;
    size_t best_score = 0;

    for (size_t i = 0; i < file_keys.size(); ++i) {
        if (file_keys[i] != keys[anchor]) continue;
        size_t start = (i >= anchor) ? (i - anchor) : 0;
        size_t score = 0;
        for (size_t j = 0; j < keys.size(); ++j) {
            if (start + j < file_keys.size() && file_keys[start + j] == keys[j]) {
                ++score;
            }
        }
        if (!has_best || score > best_score) {
            has_best = true;
            best_start = start;
            best_score = score;
        }
    }

    if (!has_best) {
        std::string needle = keys[anchor].substr(0, std::min<size_t>(keys[anchor].size(), 40));
        if (needle.empty()) return "";
        for (size_t i = 0; i < file_keys.size(); ++i) {
            if (file_keys[i].find(needle) != std::string::npos) {
                has_best = true;
                best_start = (i >= anchor) ? (i - anchor) : 0;
                best_score = 0;
                break;
            }
        }
    }
    if (!has_best) return "";

    size_t span = std::min(std::max<size_t>(want_lines.size(), 3), max_lines);
    size_t from = best_start;
    size_t to = std::min(file_lines.size(), from + span);
    if (from >= to) return "";

    size_t width = std::to_string(to).size();
    std::string out;
    if (best_score == keys.size() && best_score > 0) {
        out += "The same lines exist with different indentation or spacing, lines ";
    } else {
        out += "Closest lines (" + std::to_string(best_score) + "/" + std::to_string(keys.size()) +
               " match ignoring whitespace), lines ";
    }
    out += std::to_string(from + 1) + "-" + std::to_string(to) + " (tabs shown as →):\n";

    char lbuf[32];
    for (size_t idx = from; idx < to; ++idx) {
        std::snprintf(lbuf, sizeof(lbuf), "%*zu| ", static_cast<int>(width), idx + 1);
        out += lbuf;
        for (char c : file_lines[idx]) {
            if (c == '\t') out += "→\t";
            else out.push_back(c);
        }
        if (idx + 1 < to) out.push_back('\n');
    }
    return out;
}

FoldResult fold_aged_tool_results(std::vector<Message>& messages,
                                  bool cache_cold,
                                  int turns_since_last_fold,
                                  int total_requests,
                                  size_t keep_recent,
                                  int64_t min_context_tokens,
                                  const std::string& spill_dir,
                                  int64_t* next_prune_at_tokens,
                                  int64_t step_tokens) {
    FoldResult res;
    if (keep_recent == 0) keep_recent = 1;

    // Gate on real context pressure so active investigations never suffer mid-turn amnesia
    // or needless prefix-cache invalidation when context utilization is still low.
    int64_t est_tokens = estimate_messages_tokens(messages);
    int64_t threshold = cache_cold ? (min_context_tokens * 3 / 4) : min_context_tokens;
    if (next_prune_at_tokens != nullptr) {
        if (*next_prune_at_tokens <= 0) *next_prune_at_tokens = min_context_tokens;
        int64_t step_gate = cache_cold ? (*next_prune_at_tokens * 3 / 4) : *next_prune_at_tokens;
        if (est_tokens < step_gate) return res;
    } else if (est_tokens < threshold) {
        return res;
    }

    // Keep the last `keep_recent` tool messages completely untouched.
    std::vector<size_t> tool_msg_indices;
    for (size_t i = 0; i < messages.size(); ++i) {
        if (messages[i].role == Role::Tool) tool_msg_indices.push_back(i);
    }
    if (tool_msg_indices.size() <= keep_recent) return res;
    size_t cutoff_msg = tool_msg_indices[tool_msg_indices.size() - keep_recent];

    // Map read tool_call_id -> raw path so folded read results can reference the source
    // file directly (avoiding duplicate double-numbered pruned_*.log spills) and notify ReadLedger.
    std::map<std::string, std::string> read_call_paths;
    for (size_t mi = 0; mi < cutoff_msg; ++mi) {
        if (messages[mi].role != Role::Assistant) continue;
        for (const auto& tc : messages[mi].tool_calls) {
            if (tc.name != "read" || tc.id.empty() || tc.args_json.empty()) continue;
            yyjson_doc* adoc = yyjson_read(tc.args_json.c_str(), tc.args_json.size(), 0);
            if (!adoc) continue;
            yyjson_val* aroot = yyjson_doc_get_root(adoc);
            if (yyjson_is_obj(aroot)) {
                for (const char* k : {"path", "file_path", "filePath", "filename", "file", "absolute_path"}) {
                    yyjson_val* pv = yyjson_obj_get(aroot, k);
                    if (yyjson_is_str(pv)) {
                        const char* ps = yyjson_get_str(pv);
                        if (ps && *ps) read_call_paths[tc.id] = ps;
                        break;
                    }
                }
            }
            yyjson_doc_free(adoc);
        }
    }

    struct Candidate {
        size_t msg_idx = 0;
        size_t item_idx = 0;
        bool is_tool_call_arg = false;
        std::string replacement;
        std::string header_base;
        bool is_read_fallback = false;
        std::string read_path;
        size_t orig_size = 0;
        int64_t saved_tokens = 0;
    };
    std::vector<Candidate> cands;
    int64_t total_saved = 0;
    size_t first_msg = messages.size();

    for (size_t mi = 0; mi < cutoff_msg; ++mi) {
        if (messages[mi].role == Role::Assistant) {
            for (size_t ci = 0; ci < messages[mi].tool_calls.size(); ++ci) {
                const auto& tc = messages[mi].tool_calls[ci];
                if ((tc.name != "write" && tc.name != "edit") || tc.args_json.size() < 1500) {
                    continue;
                }
                if (tc.args_json.find("\"_folded\"") != std::string::npos) continue;
                yyjson_doc* adoc = yyjson_read(tc.args_json.c_str(), tc.args_json.size(), 0);
                if (!adoc) continue;
                yyjson_val* aroot = yyjson_doc_get_root(adoc);
                std::string path;
                if (yyjson_is_obj(aroot)) {
                    for (const char* k : {"path", "file_path", "filePath", "filename"}) {
                        yyjson_val* pv = yyjson_obj_get(aroot, k);
                        if (yyjson_is_str(pv)) {
                            path = yyjson_get_str(pv);
                            break;
                        }
                    }
                }
                yyjson_doc_free(adoc);

                yyjson_mut_doc* mdoc = yyjson_mut_doc_new(nullptr);
                yyjson_mut_val* mroot = yyjson_mut_obj(mdoc);
                yyjson_mut_doc_set_root(mdoc, mroot);
                if (!path.empty()) {
                    yyjson_mut_obj_add_strcpy(mdoc, mroot, "path", path.c_str());
                }
                std::string note = "earlier " + tc.name + " payload omitted (" +
                                   std::to_string(tc.args_json.size()) +
                                   " bytes; file is on disk)";
                yyjson_mut_obj_add_strcpy(mdoc, mroot, "_folded", note.c_str());
                char* js = yyjson_mut_write(mdoc, 0, nullptr);
                std::string folded_json = js ? std::string(js) : "{}";
                if (js) std::free(js);
                yyjson_mut_doc_free(mdoc);

                if (folded_json.size() + 200 < tc.args_json.size()) {
                    int64_t saved =
                        static_cast<int64_t>((tc.args_json.size() - folded_json.size()) / 4);
                    total_saved += saved;
                    if (mi < first_msg) first_msg = mi;
                    cands.push_back(Candidate{mi, ci, true, std::move(folded_json), "", false, "",
                                              tc.args_json.size(), saved});
                }
            }
            continue;
        }
        if (messages[mi].role != Role::Tool) continue;
        for (size_t ti = 0; ti < messages[mi].tool_results.size(); ++ti) {
            const auto& tr = messages[mi].tool_results[ti];
            if (tr.content.size() < 1000) continue;
            if (tr.content.starts_with("[Folded ")) continue;

            std::string read_path;
            if (tr.tool_name == "read") {
                if (auto it = read_call_paths.find(tr.tool_call_id); it != read_call_paths.end()) {
                    read_path = it->second;
                }
            }

            std::string hdr_base;
            std::string folded;
            bool is_read_fb = false;
            if (tr.tool_name == "read" && !read_path.empty()) {
                is_read_fb = true;
                hdr_base = "[Folded earlier read result for " + read_path + " (" +
                           std::to_string(tr.content.size()) + " bytes)";
                folded = hdr_base + "; call `read` again if you need this file's contents]";
            } else {
                hdr_base = "[Folded earlier " + tr.tool_name + " output (" +
                           std::to_string(tr.content.size()) + " bytes)";
                folded = fold_tool_output_text(tr.content, hdr_base + "]");
                if (folded.empty() && tr.tool_name == "read") {
                    is_read_fb = true;
                    hdr_base = "[Folded earlier read result (" + std::to_string(tr.content.size()) +
                               " bytes)";
                    folded = hdr_base + "; call `read` again if you need this file's contents]";
                }
            }
            if (!folded.empty() && folded.size() + 200 < tr.content.size()) {
                int64_t saved = static_cast<int64_t>((tr.content.size() - folded.size()) / 4);
                total_saved += saved;
                if (mi < first_msg) first_msg = mi;
                cands.push_back(Candidate{mi, ti, false, std::move(folded), std::move(hdr_base),
                                          is_read_fb, std::move(read_path), tr.content.size(), saved});
            }
        }
    }

    if (cands.empty()) return res;
    if (total_saved < 2500) return res;

    if (!cache_cold && next_prune_at_tokens == nullptr) {
        if (cands.size() < 12 || total_saved < 10000 || turns_since_last_fold < 18) {
            return res;
        }
        // Estimate suffix tokens rewritten from first_msg onward.
        int64_t suffix_bytes = 0;
        for (size_t mi = first_msg; mi < messages.size(); ++mi) {
            suffix_bytes += static_cast<int64_t>(messages[mi].text.size());
            for (const auto& tc : messages[mi].tool_calls) {
                suffix_bytes += static_cast<int64_t>(tc.args_json.size());
            }
            for (const auto& tr : messages[mi].tool_results) {
                suffix_bytes += static_cast<int64_t>(tr.content.size());
            }
        }
        int64_t suffix_tokens = std::max<int64_t>(1, suffix_bytes / 4);
        double est_remaining = std::clamp(0.35 * static_cast<double>(total_requests), 8.0, 20.0);
        // Break-even check (write cache is ~1.25x-1.5x read; require comfortable margin).
        if (static_cast<double>(total_saved) * est_remaining <= 2.0 * static_cast<double>(suffix_tokens)) {
            return res;
        }
    }

    std::set<std::string> seen_folded_reads;
    for (auto& c : cands) {
        if (c.is_tool_call_arg) {
            ToolCall& tc = messages[c.msg_idx].tool_calls[c.item_idx];
            if (tc.unfolded_args.empty()) tc.unfolded_args = std::move(tc.args_json);
            tc.args_json = std::move(c.replacement);
            continue;
        }
        if (!c.read_path.empty() && seen_folded_reads.insert(c.read_path).second) {
            res.folded_read_paths.push_back(c.read_path);
        }
        ToolResultMessage& tr = messages[c.msg_idx].tool_results[c.item_idx];
        // Skip redundant spill for `read` when we already know the source file path on disk.
        if (!spill_dir.empty() && c.read_path.empty()) {
            std::string saved_path = save_output(tr.content, spill_dir, "pruned");
            if (!saved_path.empty()) {
                std::string old_hdr = c.header_base + (c.is_read_fallback ? "; " : "]");
                std::string new_hdr = c.header_base + "; full output saved to " + saved_path +
                                      (c.is_read_fallback ? "; " : "]");
                if (c.replacement.starts_with(old_hdr)) {
                    c.replacement.replace(0, old_hdr.size(), new_hdr);
                }
            }
        }
        if (tr.unfolded.empty()) tr.unfolded = std::move(tr.content);
        tr.content = std::move(c.replacement);
    }
    if (next_prune_at_tokens != nullptr) {
        int64_t post_est = estimate_messages_tokens(messages);
        int64_t eff_step = step_tokens > 0 ? step_tokens : 60000;
        *next_prune_at_tokens = std::max(min_context_tokens, post_est + eff_step);
    }
    res.folded_count = cands.size();
    res.tokens_saved = total_saved;
    return res;
}

size_t count_answered(std::span<const Message> messages) {
    size_t count = messages.size();
    while (count > 0 && messages[count - 1].role != Role::Assistant) --count;
    return count;
}

// platform.claude.com/docs/en/build-with-claude/vision, read on 2026-12-22: many models of Claude take 100 images, and with
// more than 20, none may have a side over 3000 pixels. Bedrock and Gemini take 20 MB for a whole request.
std::vector<const ToolResultMessage*> images_without_room(std::span<const Message> messages, const CompletionRequest& here) {
    constexpr int64_t kMostImages = 100, kMostNextToLarge = 20;
    constexpr int kLarge = 3000;
    int64_t count = 0, bytes = 0, large = 0;
    const auto add = [&](const ImageAttachment& img, int sign) {
        const bool is_large = img.width == 0 || std::max(img.width, img.height) > kLarge;
        count += sign;
        bytes += sign * static_cast<int64_t>(img.base64_data.size());
        if (is_large && here.provider == ProviderKind::Anthropic) large += sign;
    };
    const auto add_all = [&](const ToolResultMessage& tr, int sign) {
        const int64_t before = count;
        for (const auto& img : tr.images) {
            if (tool_image_problem(here, img).empty()) add(img, sign);
        }
        return count != before;
    };
    const auto fits_into = [&](int64_t part) {
        return count <= (large > 0 ? kMostNextToLarge : kMostImages) / part && bytes <= static_cast<int64_t>(kMostImageBytes) / part;
    };
    for (const auto& m : messages) {
        for (const auto& img : m.images) add(img, 1);
        for (const auto& tr : m.tool_results) add_all(tr, 1);
    }
    std::vector<const ToolResultMessage*> out;
    if (fits_into(1)) return out;
    const size_t answered = count_answered(messages);
    for (size_t i = 0; i < messages.size(); ++i) {
        for (const auto& tr : messages[i].tool_results) {
            if (fits_into(i < answered ? 2 : 1)) continue;
            if (add_all(tr, -1)) out.push_back(&tr);
        }
    }
    return out;
}

void unfold_tool_results(std::vector<Message>& messages) {
    for (auto& m : messages) {
        for (auto& tc : m.tool_calls) {
            if (!tc.unfolded_args.empty()) tc.args_json = std::exchange(tc.unfolded_args, "");
        }
        for (auto& tr : m.tool_results) {
            if (!tr.unfolded.empty()) tr.content = std::exchange(tr.unfolded, "");
        }
    }
}

std::string extract_file_outline(std::string_view path,
                                 const std::vector<std::string>& lines,
                                 size_t max_entries) {
    std::string ext = file_ext_lower(path);
    std::string out;
    size_t count = 0;
    char lnum[32];

    for (size_t i = 0; i < lines.size(); ++i) {
        std::string t = trim(lines[i]);
        if (!looks_like_declaration(ext, t)) continue;
        std::snprintf(lnum, sizeof(lnum), "%zu: ", i + 1);
        out += lnum;
        if (t.size() > 140) {
            out.append(utf8_prefix(t, 140));
            out += "...";
        } else {
            out += t;
        }
        out.push_back('\n');
        ++count;
        if (count >= max_entries) {
            out += "...(outline capped at " + std::to_string(max_entries) + " declarations)\n";
            break;
        }
    }
    if (count == 0) {
        return "(no declarations matched in " + std::string(path) + "; " +
               std::to_string(lines.size()) + " lines total — use offset/limit)";
    }
    out += "[Outline: " + std::to_string(count) + " declaration(s) across " +
           std::to_string(lines.size()) + " lines]";
    return out;
}

Result<std::string> extract_file_symbol(std::string_view path,
                                        const std::vector<std::string>& lines,
                                        std::string_view symbol,
                                        size_t max_lines) {
    if (symbol.empty()) return Result<std::string>::Err("symbol must not be empty");
    std::string ext = file_ext_lower(path);

    size_t hit_line = lines.size();
    for (size_t i = 0; i < lines.size(); ++i) {
        std::string t = trim(lines[i]);
        if (!looks_like_declaration(ext, t)) continue;
        size_t pos = t.find(symbol);
        if (pos != std::string::npos && matches_word_boundary(t, pos, symbol.size())) {
            hit_line = i;
            break;
        }
    }
    // Fallback: any word-boundary match on a non-comment line.
    if (hit_line == lines.size()) {
        for (size_t i = 0; i < lines.size(); ++i) {
            std::string t = trim(lines[i]);
            if (t.starts_with("//") || t.starts_with("#") || t.starts_with("*")) continue;
            size_t pos = t.find(symbol);
            if (pos != std::string::npos && matches_word_boundary(t, pos, symbol.size())) {
                hit_line = i;
                break;
            }
        }
    }
    if (hit_line == lines.size()) {
        return Result<std::string>::Err("Symbol '" + std::string(symbol) + "' not found in " +
                                        std::string(path));
    }

    size_t start = (hit_line > 2) ? (hit_line - 2) : 0;
    size_t end = std::min(lines.size(), hit_line + max_lines);

    // Try to stop cleanly at matching closing brace for brace languages.
    int brace_depth = 0;
    bool saw_open_brace = false;
    for (size_t i = hit_line; i < end; ++i) {
        for (char c : lines[i]) {
            if (c == '{') { ++brace_depth; saw_open_brace = true; }
            else if (c == '}' && brace_depth > 0) --brace_depth;
        }
        if (saw_open_brace && brace_depth == 0) {
            end = i + 1;
            break;
        }
    }

    std::string out;
    bool shortened = false;
    for (size_t i = start; i < end; ++i) {
        out += std::to_string(i + 1) + ": " + line_start(lines[i], shortened) + "\n";
    }
    out += "[Symbol '" + std::string(symbol) + "' lines " + std::to_string(start + 1) + "-" +
           std::to_string(end) + " of " + std::to_string(lines.size()) + "]";
    return Result<std::string>::Ok(std::move(out));
}

namespace feedback_diff_detail {

bool is_binary_sample(std::string_view data) {
    size_t check = data.size() < 4096 ? data.size() : 4096;
    for (size_t i = 0; i < check; ++i) {
        if (data[i] == '\0') return true;
    }
    return false;
}

size_t count_text_lines(std::string_view text) {
    if (text.empty()) return 0;
    size_t lines = 1 + static_cast<size_t>(std::count(text.begin(), text.end(), '\n'));
    if (text.back() == '\n' && lines > 0) --lines;
    return lines;
}

std::string build_unified_diff_impl(std::string_view display_path,
                                    std::string_view old_text,
                                    std::string_view new_text,
                                    const UnifiedDiffOptions& opts,
                                    bool* out_truncated) {
    if (out_truncated) *out_truncated = false;
    if (old_text == new_text) return "";

    auto a = split_lines_sv(old_text);
    auto b = split_lines_sv(new_text);

    size_t prefix = 0;
    while (prefix < a.size() && prefix < b.size() && a[prefix] == b[prefix]) ++prefix;
    if (prefix == a.size() && prefix == b.size()) return "";  // Only line endings differed

    size_t suffix = 0;
    while (suffix < a.size() - prefix && suffix < b.size() - prefix &&
           a[a.size() - 1 - suffix] == b[b.size() - 1 - suffix]) {
        ++suffix;
    }

    size_t ctx_start = (prefix > opts.context_lines) ? (prefix - opts.context_lines) : 0;
    size_t a_end = a.size() - suffix;
    size_t b_end = b.size() - suffix;
    size_t ctx_after = suffix < opts.context_lines ? suffix : opts.context_lines;

    std::string out;
    out.reserve(std::min<size_t>(opts.max_output_bytes ? opts.max_output_bytes : 4096, 4096));
    out += "--- ";
    out.append(display_path);
    out += "\n+++ ";
    out.append(display_path);
    out.push_back('\n');

    char hdr[128];
    std::snprintf(hdr, sizeof(hdr), "@@ -%zu,%zu +%zu,%zu @@\n",
                  ctx_start + 1, (a_end - ctx_start) + ctx_after,
                  ctx_start + 1, (b_end - ctx_start) + ctx_after);
    out += hdr;

    for (size_t i = ctx_start; i < prefix; ++i) {
        out.push_back(' ');
        out.append(a[i]);
        out.push_back('\n');
    }

    bool truncated = false;
    size_t cap = opts.max_changed_lines_per_side;
    size_t del_count = a_end - prefix;
    size_t del_limit = (cap > 0) ? std::min(del_count, cap) : del_count;
    for (size_t i = 0; i < del_limit; ++i) {
        out.push_back('-');
        out.append(a[prefix + i]);
        out.push_back('\n');
    }
    if (del_count > del_limit) {
        out += "-(...truncated)\n";
        truncated = true;
    }

    size_t add_count = b_end - prefix;
    size_t add_limit = (cap > 0) ? std::min(add_count, cap) : add_count;
    for (size_t i = 0; i < add_limit; ++i) {
        out.push_back('+');
        out.append(b[prefix + i]);
        out.push_back('\n');
    }
    if (add_count > add_limit) {
        out += "+(...truncated)\n";
        truncated = true;
    }

    for (size_t i = 0; i < ctx_after; ++i) {
        out.push_back(' ');
        out.append(a[a_end + i]);
        out.push_back('\n');
    }

    if (opts.max_output_bytes > 0 && out.size() > opts.max_output_bytes) {
        truncated = true;
        static constexpr std::string_view kMarker = "...(truncated)\n";
        if (opts.max_output_bytes <= kMarker.size()) {
            out.assign(kMarker.substr(0, opts.max_output_bytes));
        } else {
            size_t cut = opts.max_output_bytes - kMarker.size();
            size_t nl = out.rfind('\n', cut > 0 ? cut - 1 : 0);
            if (nl != std::string::npos && nl + 1 <= cut) {
                cut = nl + 1;
            }
            utf8_truncate(out, cut);
            out.append(kMarker);
        }
    }

    if (out_truncated) *out_truncated = truncated;
    return out;
}

bool compress_snapshot_bytes(std::string_view raw,
                             std::vector<uint8_t>& out_deflated,
                             size_t& out_raw_size) {
    out_deflated.clear();
    out_raw_size = 0;
    if (raw.size() > ReadLedger::kMaxSnapshotFileBytes) return false;
    if (is_binary_sample(raw)) return false;
    if (raw.empty()) {
        out_raw_size = 0;
        return true;
    }

    size_t comp_len = 0;
    void* buf = tdefl_compress_mem_to_heap(raw.data(), raw.size(), &comp_len, TDEFL_DEFAULT_MAX_PROBES);
    if (!buf || comp_len == 0) {
        if (buf) mz_free(buf);
        return false;
    }
    const auto* bytes = static_cast<const uint8_t*>(buf);
    out_deflated.assign(bytes, bytes + comp_len);
    mz_free(buf);
    out_raw_size = raw.size();
    return true;
}

Result<std::string> decompress_snapshot_bytes(const std::vector<uint8_t>& deflated,
                                              size_t raw_size) {
    if (raw_size > ReadLedger::kMaxSnapshotFileBytes) {
        return Result<std::string>::Err("snapshot exceeds max allowed size");
    }
    if (raw_size == 0) {
        return Result<std::string>::Ok("");
    }
    if (deflated.empty()) {
        return Result<std::string>::Err("snapshot buffer is empty");
    }
    size_t out_len = 0;
    void* raw = tinfl_decompress_mem_to_heap(deflated.data(), deflated.size(), &out_len, 0);
    if (!raw) {
        return Result<std::string>::Err("snapshot decompression failed");
    }
    if (out_len > ReadLedger::kMaxSnapshotFileBytes || out_len != raw_size) {
        mz_free(raw);
        return Result<std::string>::Err("snapshot size mismatch after decompression");
    }
    std::string out(static_cast<const char*>(raw), out_len);
    mz_free(raw);
    return Result<std::string>::Ok(std::move(out));
}

}  // namespace feedback_diff_detail

std::string build_unified_diff(std::string_view display_path,
                               std::string_view old_text,
                               std::string_view new_text,
                               const UnifiedDiffOptions& opts) {
    return feedback_diff_detail::build_unified_diff_impl(
        display_path, old_text, new_text, opts, nullptr);
}

std::string format_stale_read_deltas_note(const std::vector<StaleReadDelta>& deltas,
                                          std::string_view session_tag) {
    if (deltas.empty()) return "";
    std::string note = "Previously read file(s) changed externally on disk:\n";
    for (const auto& d : deltas) {
        std::string safe_path = strip_spoofed_tags(d.abs_path, session_tag);
        if (d.deleted) {
            note += "- " + safe_path + " (deleted externally)\n";
        } else if (d.line_endings_only) {
            note += "- " + safe_path + " (line endings or metadata changed; re-read before editing)\n";
        } else if (!d.unified_diff.empty() && !d.truncated) {
            std::string safe_diff = strip_spoofed_tags(d.unified_diff, session_tag);
            note += "- " + safe_path +
                    " (showing exact external diff since your last read; re-read only if you need surrounding context):\n";
            note += "```diff\n";
            note += safe_diff;
            if (!safe_diff.empty() && safe_diff.back() != '\n') note.push_back('\n');
            note += "```\n";
        } else {
            note += "- " + safe_path + " (changed externally; re-read before editing)\n";
        }
    }
    return to_valid_utf8(trim(note));
}

FileStamp to_file_stamp(const struct stat& st) {
    FileStamp fs;
    if (!S_ISREG(st.st_mode)) return fs;
    // Seconds wouldn't do: a file can be saved twice in one of them.
    const auto ns = [](const struct timespec& t) { return static_cast<int64_t>(t.tv_sec) * 1000000000 + t.tv_nsec; };
    fs.valid = true;
    fs.size = static_cast<int64_t>(st.st_size);
    fs.mtime_ns = ns(st.st_mtim);
    if (!process_is_windows_host()) {
        fs.ctime_ns = ns(st.st_ctim);
        fs.ino = static_cast<uint64_t>(st.st_ino);
        fs.dev = static_cast<uint64_t>(st.st_dev);
    }
    return fs;
}

FileStamp stat_file_stamp(const std::string& abs_path) {
    FileStamp fs;
    fs.valid = windows_file_state(abs_path, fs.size, fs.mtime_ns);
    if (fs.valid) return fs;
    struct stat st {};
    return stat(abs_path.c_str(), &st) == 0 ? to_file_stamp(st) : FileStamp{};
}

void ReadLedger::clear_entry_snapshot_locked(Entry& e) {
    size_t sz = e.snapshot.deflated.size();
    if (total_compressed_bytes_ >= sz) {
        total_compressed_bytes_ -= sz;
    } else {
        total_compressed_bytes_ = 0;
    }
    e.snapshot.deflated.clear();
    e.snapshot.deflated.shrink_to_fit();
    e.snapshot.raw_size = 0;
    e.snapshot.valid = false;
}

void ReadLedger::evict_snapshots_lru_locked() {
    while (total_compressed_bytes_ > kMaxLedgerCompressedBytes) {
        std::map<std::string, Entry>::iterator oldest = entries_.end();
        for (auto it = entries_.begin(); it != entries_.end(); ++it) {
            if (!it->second.snapshot.valid || it->second.snapshot.deflated.empty()) continue;
            if (oldest == entries_.end() ||
                it->second.last_access_seq < oldest->second.last_access_seq) {
                oldest = it;
            }
        }
        if (oldest == entries_.end()) break;
        clear_entry_snapshot_locked(oldest->second);
    }
}

void ReadLedger::set_entry_snapshot_locked(Entry& e, std::string_view content) {
    clear_entry_snapshot_locked(e);
    std::vector<uint8_t> deflated;
    size_t raw_size = 0;
    if (!feedback_diff_detail::compress_snapshot_bytes(content, deflated, raw_size)) {
        return;
    }
    if (deflated.size() > kMaxLedgerCompressedBytes) {
        return;
    }
    total_compressed_bytes_ += deflated.size();
    e.snapshot.deflated = std::move(deflated);
    e.snapshot.raw_size = raw_size;
    e.snapshot.valid = true;
    e.last_access_seq = ++access_seq_;
    evict_snapshots_lru_locked();
}

void ReadLedger::record_read(const std::string& abs_path,
                             const FileStamp& stamp,
                             const std::string& content_sha256,
                             size_t start_line,
                             size_t end_line,
                             size_t total_lines,
                             std::string_view full_content) {
    if (!stamp.valid) return;
    std::lock_guard<std::mutex> lk(mu_);
    Entry& e = entries_[abs_path];
    bool content_changed = (e.stamp != stamp || e.sha256 != content_sha256);
    if (content_changed) {
        e.ranges.clear();
        e.full_read = false;
        e.last_was_deduped = false;
        clear_entry_snapshot_locked(e);
    }
    e.stamp = stamp;
    e.sha256 = content_sha256;
    e.total_lines = total_lines;
    e.last_start = start_line;
    e.last_end = end_line;
    e.last_was_deduped = false;
    e.reported_stale_stamp = FileStamp{};
    e.reported_deleted = false;
    e.last_access_seq = ++access_seq_;

    if (total_lines == 0 || (start_line <= 1 && end_line >= total_lines)) {
        e.full_read = true;
        e.ranges = {{1, total_lines}};
    } else {
        if (start_line <= end_line) {
            e.ranges.emplace_back(start_line, end_line);
        }
        std::sort(e.ranges.begin(), e.ranges.end());
        std::vector<std::pair<size_t, size_t>> merged;
        for (const auto& r : e.ranges) {
            if (merged.empty() || r.first > merged.back().second + 1) {
                merged.push_back(r);
            } else {
                merged.back().second = std::max(merged.back().second, r.second);
            }
        }
        e.ranges = std::move(merged);
        if (e.ranges.size() == 1 && e.ranges.front().first <= 1 &&
            e.ranges.front().second >= total_lines) {
            e.full_read = true;
        }
    }

    if (e.full_read) {
        bool has_content_arg = (!full_content.empty() || stamp.size == 0);
        if (has_content_arg && (content_changed || !e.snapshot.valid)) {
            if (stamp.size >= 0 && static_cast<size_t>(stamp.size) <= kMaxSnapshotFileBytes &&
                full_content.size() <= kMaxSnapshotFileBytes) {
                set_entry_snapshot_locked(e, full_content);
            } else {
                clear_entry_snapshot_locked(e);
            }
        }
    }
}

bool ReadLedger::check_and_mark_repeated_read(const std::string& abs_path,
                                              const FileStamp& stamp,
                                              const std::string& content_sha256,
                                              size_t start_line,
                                              size_t end_line) {
    if (!stamp.valid) return false;
    std::lock_guard<std::mutex> lk(mu_);
    auto it = entries_.find(abs_path);
    if (it == entries_.end()) return false;
    Entry& e = it->second;
    if (e.stamp != stamp || (!content_sha256.empty() && e.sha256 != content_sha256)) return false;

    bool covered = false;
    for (const auto& r : e.ranges) {
        if (start_line >= r.first && end_line <= r.second) {
            covered = true;
            break;
        }
    }
    if (!covered) return false;

    // Asking twice in a row for the same range returns the actual content.
    if (e.last_was_deduped && e.last_start == start_line && e.last_end == end_line) {
        e.last_was_deduped = false;
        return false;
    }
    e.last_start = start_line;
    e.last_end = end_line;
    e.last_was_deduped = true;
    return true;
}

Status ReadLedger::check_write_allowed(const std::string& abs_path) const {
    FileStamp cur = stat_file_stamp(abs_path);
    if (!cur.valid || cur.size == 0) {
        return Status::Ok();  // New file or empty file -> always allowed
    }
    std::lock_guard<std::mutex> lk(mu_);
    auto it = entries_.find(abs_path);
    if (it == entries_.end() || !it->second.full_read) {
        return Status::Err("Refusing to overwrite existing non-empty file '" + native_path(abs_path) +
                           "' before reading its full current contents. Call `read` first (or use `edit`). "
                           "A line that `read` shortened counts as unread.");
    }
    if (it->second.stamp != cur) {
        // Verify by content SHA-256 in case only mtime touched without content change.
        auto raw = OverlayFS::read_raw_file(abs_path);
        if (!raw.ok() || sha256_hex(*raw.value) != it->second.sha256) {
            return Status::Err("File '" + native_path(abs_path) +
                               "' changed on disk since it was last read. Call `read` again before overwriting.");
        }
    }
    return Status::Ok();
}

void ReadLedger::record_harness_write(const std::string& abs_path, const std::string& new_content,
                                      const std::string* old_content) {
    FileStamp st = stat_file_stamp(abs_path);
    if (!st.valid) return;
    const std::string h = sha256_hex(new_content);
    const std::string old_h = old_content ? sha256_hex(*old_content) : "";
    size_t lines = feedback_diff_detail::count_text_lines(new_content);
    std::lock_guard<std::mutex> lk(mu_);
    (void)entries_[abs_path];
    for (auto& [path, e] : entries_) {
        // The same file can have been read under another name, through a symbolic link.
        if (path != abs_path && (st.ino == 0 || stat_file_stamp(path) != st)) continue;
        e.full_read = !old_content || (e.full_read && e.sha256 == old_h);
        e.ranges.clear();  // an edit can move lines
        if (!old_content) e.ranges.emplace_back(1, lines);
        e.stamp = st;
        e.sha256 = h;
        e.total_lines = lines;
        e.last_was_deduped = false;
        e.reported_stale_stamp = FileStamp{};
        e.reported_deleted = false;
        if (e.full_read && st.size >= 0 && static_cast<size_t>(st.size) <= kMaxSnapshotFileBytes &&
            new_content.size() <= kMaxSnapshotFileBytes) {
            set_entry_snapshot_locked(e, new_content);
        } else {
            clear_entry_snapshot_locked(e);
        }
    }
}

std::vector<std::string> ReadLedger::detect_stale_reads() {
    auto deltas = detect_stale_read_deltas_impl(UnifiedDiffOptions{}, 0, /*credit_clean_diffs=*/false, {});
    std::vector<std::string> stale;
    stale.reserve(deltas.size());
    for (auto& d : deltas) stale.push_back(std::move(d.abs_path));
    return stale;
}

std::vector<StaleReadDelta> ReadLedger::detect_stale_read_deltas(const UnifiedDiffOptions& opts,
                                                                 size_t max_total_bytes,
                                                                 const std::function<bool(const std::string&)>& may_show) {
    return detect_stale_read_deltas_impl(opts, max_total_bytes, /*credit_clean_diffs=*/true, may_show);
}

std::vector<StaleReadDelta> ReadLedger::detect_stale_read_deltas_impl(const UnifiedDiffOptions& opts,
                                                                      size_t max_total_bytes,
                                                                      bool credit_clean_diffs,
                                                                      const std::function<bool(const std::string&)>& may_show) {
    std::vector<StaleReadDelta> deltas;
    size_t emitted_diff_bytes = 0;
    std::lock_guard<std::mutex> lk(mu_);
    for (auto& [path, e] : entries_) {
        if (!e.stamp.valid) continue;
        FileStamp cur = stat_file_stamp(path);
        if (!cur.valid) {
            clear_entry_snapshot_locked(e);
            e.full_read = false;
            if (!e.reported_deleted) {
                e.reported_deleted = true;
                e.reported_stale_stamp = FileStamp{};
                StaleReadDelta d;
                d.abs_path = path;
                d.deleted = true;
                deltas.push_back(std::move(d));
            }
            continue;
        }
        if (cur == e.stamp) continue;

        bool have_raw = false;
        std::string new_content;
        std::string new_sha;
        if (cur.size == e.stamp.size && cur.size <= 2 * 1024 * 1024) {
            auto raw = OverlayFS::read_raw_file(path);
            if (raw.ok()) {
                new_sha = sha256_hex(*raw.value);
                if (new_sha == e.sha256) {
                    e.stamp = cur;
                    e.reported_deleted = false;
                    continue;
                }
                new_content = std::move(*raw.value);
                have_raw = true;
            }
        }

        if (!e.reported_deleted && cur == e.reported_stale_stamp) continue;

        StaleReadDelta d;
        d.abs_path = path;
        d.snapshot_available = e.snapshot.valid;

        if (!credit_clean_diffs || !e.full_read || !e.snapshot.valid || (may_show && !may_show(path))) {
            clear_entry_snapshot_locked(e);
            e.reported_stale_stamp = cur;
            e.reported_deleted = false;
            e.full_read = false;
            deltas.push_back(std::move(d));
            continue;
        }

        if (cur.size < 0 || static_cast<size_t>(cur.size) > kMaxSnapshotFileBytes) {
            clear_entry_snapshot_locked(e);
            e.reported_stale_stamp = cur;
            e.reported_deleted = false;
            e.full_read = false;
            d.truncated = true;
            deltas.push_back(std::move(d));
            continue;
        }

        if (!have_raw) {
            auto raw = OverlayFS::read_raw_file(path);
            if (!raw.ok()) {
                clear_entry_snapshot_locked(e);
                e.reported_stale_stamp = cur;
                e.reported_deleted = false;
                e.full_read = false;
                deltas.push_back(std::move(d));
                continue;
            }
            new_content = std::move(*raw.value);
            new_sha = sha256_hex(new_content);
            if (new_sha == e.sha256) {
                e.stamp = cur;
                e.reported_deleted = false;
                continue;
            }
        }

        if (new_content.size() > kMaxSnapshotFileBytes ||
            feedback_diff_detail::is_binary_sample(new_content)) {
            clear_entry_snapshot_locked(e);
            e.reported_stale_stamp = cur;
            e.reported_deleted = false;
            e.full_read = false;
            d.truncated = (new_content.size() > kMaxSnapshotFileBytes);
            deltas.push_back(std::move(d));
            continue;
        }

        e.last_access_seq = ++access_seq_;
        auto old_res = feedback_diff_detail::decompress_snapshot_bytes(
            e.snapshot.deflated, e.snapshot.raw_size);
        if (!old_res.ok()) {
            clear_entry_snapshot_locked(e);
            e.reported_stale_stamp = cur;
            e.reported_deleted = false;
            e.full_read = false;
            d.snapshot_available = false;
            deltas.push_back(std::move(d));
            continue;
        }

        bool diff_truncated = false;
        std::string diff = feedback_diff_detail::build_unified_diff_impl(
            path, *old_res.value, new_content, opts, &diff_truncated);

        if (!diff_truncated && diff.empty()) {
            // Content SHA changed but line-normalized text is identical (e.g. LF <-> CRLF).
            clear_entry_snapshot_locked(e);
            e.reported_stale_stamp = cur;
            e.reported_deleted = false;
            e.full_read = false;
            d.line_endings_only = true;
            deltas.push_back(std::move(d));
            continue;
        }

        bool fits_total = (max_total_bytes == 0 || emitted_diff_bytes + diff.size() <= max_total_bytes);
        if (diff_truncated || (opts.max_output_bytes > 0 && diff.size() > opts.max_output_bytes) ||
            !fits_total) {
            clear_entry_snapshot_locked(e);
            e.reported_stale_stamp = cur;
            e.reported_deleted = false;
            e.full_read = false;
            d.truncated = true;
            deltas.push_back(std::move(d));
            continue;
        }

        emitted_diff_bytes += diff.size();
        e.stamp = cur;
        e.sha256 = std::move(new_sha);
        e.total_lines = feedback_diff_detail::count_text_lines(new_content);
        e.ranges = {{1, e.total_lines}};
        e.full_read = true;
        e.last_was_deduped = false;
        e.reported_stale_stamp = FileStamp{};
        e.reported_deleted = false;
        set_entry_snapshot_locked(e, new_content);

        d.unified_diff = std::move(diff);
        d.truncated = false;
        deltas.push_back(std::move(d));
    }
    return deltas;
}

size_t ReadLedger::compressed_snapshot_bytes() const {
    std::lock_guard<std::mutex> lk(mu_);
    return total_compressed_bytes_;
}

size_t ReadLedger::snapshot_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    size_t n = 0;
    for (const auto& [_, e] : entries_) {
        if (e.snapshot.valid) ++n;
    }
    return n;
}

void ReadLedger::forget(const std::string& abs_path) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = entries_.find(abs_path);
    if (it != entries_.end()) {
        clear_entry_snapshot_locked(it->second);
        entries_.erase(it);
    }
}

void ReadLedger::forget_ranges(const std::string& abs_path) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = entries_.find(abs_path);
    if (it != entries_.end()) {
        it->second.ranges.clear();
        it->second.last_start = 0;
        it->second.last_end = 0;
        it->second.last_was_deduped = false;
    }
}

void ReadLedger::on_compact() {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto& [_, e] : entries_) {
        e.full_read = false;
        e.ranges.clear();
        e.last_was_deduped = false;
        clear_entry_snapshot_locked(e);
    }
    total_compressed_bytes_ = 0;
}

void ReadLedger::clear() {
    std::lock_guard<std::mutex> lk(mu_);
    entries_.clear();
    total_compressed_bytes_ = 0;
    access_seq_ = 0;
}

// --- SyntaxChecker ---

std::vector<std::string> SyntaxChecker::lookup_compile_flags(const std::string& workspace_dir,
                                                             const std::string& abs_path) {
    std::string cdb = join_path(workspace_dir, "compile_commands.json");
    FileStamp st = stat_file_stamp(cdb);
    if (!st.valid) return {};

    if (cdb != cached_cdb_path_ || st != cached_cdb_stamp_) {
        cached_cdb_path_ = cdb;
        cached_cdb_stamp_ = st;
        cached_cdb_flags_.clear();

        auto raw = OverlayFS::read_raw_file(cdb);
        if (raw.ok()) {
            yyjson_doc* doc = yyjson_read(raw.value->c_str(), raw.value->size(), 0);
            if (doc && yyjson_is_arr(yyjson_doc_get_root(doc))) {
                size_t i = 0, m = 0;
                yyjson_val* item = nullptr;
                yyjson_arr_foreach(yyjson_doc_get_root(doc), i, m, item) {
                    yyjson_val* fv = yyjson_obj_get(item, "file");
                    if (!yyjson_is_str(fv)) continue;
                    std::string fpath = checked_path_key(yyjson_get_str(fv));
                    std::vector<std::string> flags;
                    if (yyjson_val* args = yyjson_obj_get(item, "arguments"); yyjson_is_arr(args)) {
                        size_t ai = 0, am = 0;
                        yyjson_val* av = nullptr;
                        bool next_is_inc = false;
                        yyjson_arr_foreach(args, ai, am, av) {
                            if (!yyjson_is_str(av)) continue;
                            std::string s = yyjson_get_str(av);
                            if (next_is_inc) {
                                if (!s.empty() && s[0] != '@' && s[0] != '-') flags.push_back(s);
                                next_is_inc = false;
                                continue;
                            }
                            if (is_allowed_cxx_flag(s)) {
                                flags.push_back(s);
                                if (s == "-I" || s == "-D" || s == "-isystem") next_is_inc = true;
                            }
                        }
                    }
                    cached_cdb_flags_[fpath] = std::move(flags);
                }
            }
            if (doc) yyjson_doc_free(doc);
        }
    }

    std::string norm = checked_path_key(abs_path);
    auto it = cached_cdb_flags_.find(norm);
    if (it != cached_cdb_flags_.end()) return it->second;
    // Borrow flags from a neighbor in the same directory for headers/new files.
    size_t sl = norm.find_last_of('/');
    if (sl != std::string::npos) {
        std::string dir_prefix = norm.substr(0, sl + 1);
        for (const auto& [k, v] : cached_cdb_flags_) {
            if (k.starts_with(dir_prefix)) return v;
        }
    }
    return {};
}

// TypeScript and VS Code allow comments and trailing commas in these files.
static bool may_have_json_comments(const std::string& path) {
    const std::string lower = "/" + to_lower(path);
    const std::string name = lower.substr(lower.rfind('/') + 1);
    return name.starts_with("tsconfig") || name.starts_with("jsconfig") || lower.ends_with("/.vscode/" + name);
}

// Puts spaces in the place of comments and trailing commas, so that errors keep their position.
static void blank_json_comments(std::string& json) {
    char previous = '\0';              // the last character that is neither space nor in a comment
    size_t comma = std::string::npos;  // where it is, if it's a comma that may be a trailing one
    for (size_t i = 0; i < json.size(); ++i) {
        const char c = json[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        const bool line_comment = json.compare(i, 2, "//") == 0;
        if (line_comment || json.compare(i, 2, "/*") == 0) {
            size_t end = json.find(line_comment ? "\n" : "*/", i + 2);
            if (end == std::string::npos && !line_comment) return;  // never ends: an error
            end = line_comment ? std::min(end, json.size()) : end + 2;
            json.replace(i, end - i, end - i, ' ');
            i = end - 1;
            continue;
        }
        if ((c == '}' || c == ']') && comma != std::string::npos) json[comma] = ' ';
        const bool after_value = previous != '\0' && std::strchr("[{,:", previous) == nullptr;
        comma = c == ',' && after_value ? i : std::string::npos;
        previous = c;
        if (c == '"') {
            for (++i; i < json.size() && json[i] != '"'; ++i) {
                if (json[i] == '\\') ++i;
            }
        }
    }
}

SyntaxCheckOutcome SyntaxChecker::check_file(const std::string& workspace_dir,
                                             const std::string& abs_path) {
    SyntaxCheckOutcome out;
    if (abs_path.starts_with("/zip/")) return out;
    const std::string norm = native_path(normalize_slashes(abs_path));
    std::string path = checked_path_key(norm);
    if (!workspace_dir.empty()) {
        std::string folder = checked_path_key(workspace_dir);
        if (!folder.ends_with('/')) folder += '/';
        if (!path.starts_with(folder)) return out;  // Never auto-check files outside workspace
        path.erase(0, folder.size() - 1);  // the project itself may be in a folder called build
    }
    if (is_sensitive_or_excluded_path(path)) return out;

    std::string ext = file_ext_lower(norm);
    if (ext == ".json") {
        auto raw = OverlayFS::read_raw_file(abs_path);
        if (!raw.ok()) return out;
        out.ran = true;
        out.checker = "json";
        std::string& json = *raw.value;
        const size_t bom = json.starts_with("\xEF\xBB\xBF") ? 3 : 0;  // Visual Studio writes one
        if (may_have_json_comments(norm)) blank_json_comments(json);
        yyjson_read_err err{};
        yyjson_doc* doc = yyjson_read_opts(json.data() + bom, json.size() - bom, 0, nullptr, &err);
        if (doc) {
            yyjson_doc_free(doc);
            out.passed = true;
        } else {
            out.passed = false;
            out.diagnostic = "JSON parse error at byte " + std::to_string(bom + err.pos) + ": " +
                             (err.msg ? err.msg : "invalid JSON");
        }
        return out;
    }

    std::vector<std::vector<std::string>> cmds;  // the first one that works is used
    const bool windows = process_is_windows_host();
    if (ext == ".sh" || ext == ".bash") {
        out.checker = "bash -n";
        // The bash of WSL doesn't know this path.
        const std::string bash = windows ? find_windows_bash("bash") : "bash";
        if (bash.empty()) return out;
        cmds = {{bash, "-n", "--", norm}};
    } else if (ext == ".py") {
        out.checker = "python3 ast";
        cmds = {{"python3"}};
        // On Windows it is mostly called python, and python3 can be just a hint to the Microsoft Store.
        if (windows) cmds = {{"python3"}, {"python"}, {"py", "-3"}};
        // -I is isolated mode: only Python's own modules.
        for (auto& cmd : cmds) {
            cmd.insert(cmd.end(), {"-I", "-c",
                                   "import ast,sys; ast.parse(open(sys.argv[1],'rb').read(), sys.argv[1])",
                                   norm});
        }
    } else if (ext == ".js" || ext == ".mjs" || ext == ".cjs") {
        out.checker = "node --check";
        cmds = {{"node", "--check", norm}};
    } else if (ext == ".go") {
        out.checker = "gofmt -e";
        cmds = {{"gofmt", "-e", norm}};
    } else if (ext == ".c" || ext == ".cc" || ext == ".cpp" || ext == ".cxx") {
        bool is_c = (ext == ".c");
        out.checker = is_c ? "clang -fsyntax-only" : "clang++ -fsyntax-only";
        std::vector<std::string> cmd = {is_c ? "clang" : "clang++", "-fsyntax-only", "-fno-color-diagnostics"};
        bool has_std = false;
        auto flags = lookup_compile_flags(workspace_dir, abs_path);
        for (const auto& f : flags) {
            if (f.starts_with("-std=")) has_std = true;
            cmd.push_back(f);
        }
        if (!has_std && !is_c) cmd.push_back("-std=c++20");
        cmd.push_back("--");
        cmd.push_back(norm);
        cmds = {cmd};
    } else {
        return out;
    }

    // 1 and 2 stand for a syntax error, other codes for a tool that doesn't work.
    auto works = [](const Result<std::pair<int, std::string>>& r) {
        return r.ok() && r.value->first >= 0 && r.value->first <= 2;
    };
    const int64_t deadline = unix_now_ms() + 4000;
    auto res = run_parse_checker_cmd(cmds[0], 4000);
    for (size_t i = 1; i < cmds.size() && !works(res) && unix_now_ms() < deadline; ++i) {
        res = run_parse_checker_cmd(cmds[i], static_cast<int>(deadline - unix_now_ms()));
    }
    if (!works(res)) return out;  // Tool missing or timeout -> silent skip
    out.ran = true;
    out.passed = (res.value->first == 0);
    if (!out.passed) {
        std::string diag = trim(clean_terminal_output(res.value->second));
        if (diag.size() > 1500) {
            utf8_truncate(diag, 1500);
            diag += "\n...(truncated)";
        }
        out.diagnostic = std::move(diag);
    }
    return out;
}

std::string SyntaxChecker::check_and_format_note(const std::string& workspace_dir,
                                                 const std::string& abs_path,
                                                 bool may_show) {
    SyntaxCheckOutcome outcome = check_file(workspace_dir, abs_path);
    if (!outcome.ran) return "";

    std::lock_guard<std::mutex> lk(mu_);
    std::string disp = abs_path;
    std::string ws = normalize_slashes(workspace_dir);
    std::string norm = normalize_slashes(abs_path);
    if (!ws.empty() && norm.starts_with(ws + "/")) {
        disp = norm.substr(ws.size() + 1);
    }

    if (!outcome.passed) {
        active_failures_[norm] = outcome.checker;
        const std::string failed = "Syntax check failed (" + outcome.checker + ") on " + disp;
        return failed + (may_show ? ":\n" + outcome.diagnostic : ". The details aren't shown, because a rule for `read` covers this file.");
    }
    auto it = active_failures_.find(norm);
    if (it != active_failures_.end()) {
        active_failures_.erase(it);
        return "Syntax check passed (" + outcome.checker + ") on " + disp +
               ", clearing previous error.";
    }
    return "";  // Clean edit -> zero token cost!
}

void SyntaxChecker::clear() {
    std::lock_guard<std::mutex> lk(mu_);
    active_failures_.clear();
}

std::vector<std::string> build_sanitized_env_storage(
    const std::map<std::string, std::string>& extra_env) {
    auto pass_keys = parse_pass_keys_env();
    std::map<std::string, std::string> env_map;
    if (environ) {
        for (char** p = environ; *p; ++p) {
            std::string_view entry(*p);
            size_t eq = entry.find('=');
            if (eq == std::string_view::npos) continue;
            std::string k(entry.substr(0, eq));
            if (is_sensitive_env_key(k) && pass_keys.count(k) == 0) {
                continue;
            }
            env_map[k] = std::string(entry.substr(eq + 1));
        }
    }
    for (const auto& [k, v] : extra_env) {
        env_map[k] = v;
    }
    std::vector<std::string> out;
    out.reserve(env_map.size());
    for (const auto& [k, v] : env_map) {
        out.push_back(k + "=" + v);
    }
    return out;
}

}  // namespace proteus
