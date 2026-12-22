#include "llm/provider.hpp"

#include "core/json_compact.hpp"
#include "core/process_util.hpp"
#include "core/utf8.hpp"
#include "llm/error_text.hpp"
#include "mcp/oauth.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <sys/stat.h>
#include <tuple>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>
#endif

namespace proteus {

namespace {

constexpr size_t kMaxImageAttachmentBytes = 20u * 1024u * 1024u;
constexpr size_t kProvMostToolName = 64;
constexpr size_t kProvToolNameHash = 8;

bool prov_is_windows_host() {
#ifdef __COSMOPOLITAN__
    return IsWindows();
#elif defined(_WIN32)
    return true;
#else
    return false;
#endif
}

std::string prov_normalize_image_path(std::string_view raw) {
    std::string s = trim(raw);
    if (s.size() >= 2 &&
        ((s.front() == '"' && s.back() == '"') || (s.front() == '\'' && s.back() == '\''))) {
        s = s.substr(1, s.size() - 2);
    }
    if (s.starts_with("file://")) {
        s.erase(0, 7);
        // Handle file:///C:/... on Windows
        if (s.size() >= 3 && s[0] == '/' &&
            std::isalpha(static_cast<unsigned char>(s[1])) && s[2] == ':') {
            s.erase(0, 1);
        }
        // Minimal %20 decoding for common URI-encoded paths
        std::string dec;
        dec.reserve(s.size());
        for (size_t i = 0; i < s.size(); ++i) {
            if (s[i] == '%' && i + 2 < s.size() &&
                std::isxdigit(static_cast<unsigned char>(s[i + 1])) &&
                std::isxdigit(static_cast<unsigned char>(s[i + 2]))) {
                auto hx = [](char c) -> int {
                    if (c >= '0' && c <= '9') return c - '0';
                    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
                    return 10 + (c - 'A');
                };
                dec.push_back(static_cast<char>((hx(s[i + 1]) << 4) | hx(s[i + 2])));
                i += 2;
            } else {
                dec.push_back(s[i]);
            }
        }
        s = std::move(dec);
    }
    // Unescape POSIX shell-escaped spaces/chars when dragged into macOS/Linux terminals
    if (!prov_is_windows_host()) {
        std::string unesc;
        unesc.reserve(s.size());
        for (size_t i = 0; i < s.size(); ++i) {
            if (s[i] == '\\' && i + 1 < s.size() &&
                (s[i + 1] == ' ' || s[i + 1] == '(' || s[i + 1] == ')' ||
                 s[i + 1] == '\'' || s[i + 1] == '"' || s[i + 1] == '&')) {
                unesc.push_back(s[++i]);
            } else {
                unesc.push_back(s[i]);
            }
        }
        s = std::move(unesc);
    }
    // Expand leading ~/
    if (s.starts_with("~/") || s.starts_with("~\\")) {
        const char* home = std::getenv("HOME");
        if (!home || !*home) home = std::getenv("USERPROFILE");
        if (home && *home) {
            s = std::string(home) + s.substr(1);
        }
    }
    return own_path(s);
}

bool prov_has_image_ext(std::string_view p) {
    std::string lo = to_lower(p);
    return lo.ends_with(".png") || lo.ends_with(".jpg") || lo.ends_with(".jpeg") ||
           lo.ends_with(".webp") || lo.ends_with(".gif");
}

std::string prov_basename(std::string_view p) {
    size_t sl = p.find_last_of("/\\");
    return (sl == std::string_view::npos) ? std::string(p) : std::string(p.substr(sl + 1));
}

}  // namespace

std::string detect_image_mime(std::string_view raw_bytes) {
    if (raw_bytes.size() >= 8 &&
        static_cast<unsigned char>(raw_bytes[0]) == 0x89 &&
        raw_bytes[1] == 'P' && raw_bytes[2] == 'N' && raw_bytes[3] == 'G' &&
        static_cast<unsigned char>(raw_bytes[4]) == 0x0D &&
        static_cast<unsigned char>(raw_bytes[5]) == 0x0A &&
        static_cast<unsigned char>(raw_bytes[6]) == 0x1A &&
        static_cast<unsigned char>(raw_bytes[7]) == 0x0A) {
        return "image/png";
    }
    if (raw_bytes.size() >= 3 &&
        static_cast<unsigned char>(raw_bytes[0]) == 0xFF &&
        static_cast<unsigned char>(raw_bytes[1]) == 0xD8 &&
        static_cast<unsigned char>(raw_bytes[2]) == 0xFF) {
        return "image/jpeg";
    }
    if (raw_bytes.size() >= 6 &&
        (raw_bytes.substr(0, 6) == "GIF87a" || raw_bytes.substr(0, 6) == "GIF89a")) {
        return "image/gif";
    }
    if (raw_bytes.size() >= 12 &&
        raw_bytes.substr(0, 4) == "RIFF" && raw_bytes.substr(8, 4) == "WEBP") {
        return "image/webp";
    }
    return "";
}

std::pair<int, int> image_dimensions(std::string_view raw) {
    const auto at = [&](size_t i) { return i < raw.size() ? static_cast<int>(static_cast<unsigned char>(raw[i])) : 0; };
    const auto big = [&](size_t i) { return at(i) << 8 | at(i + 1); };
    const auto little = [&](size_t i) { return at(i) | at(i + 1) << 8; };
    const std::string mime = detect_image_mime(raw);
    if (mime == "image/png") {
        const auto number = [&](size_t i) { return big(i) < 0x8000 ? big(i) << 16 | big(i + 2) : 0; };
        return {number(16), number(20)};
    }
    if (mime == "image/gif") return {little(6), little(8)};
    if (mime == "image/webp") {
        const std::string_view kind = raw.substr(12, 4);
        if (kind == "VP8X") return {(little(24) | at(26) << 16) + 1, (little(27) | at(29) << 16) + 1};
        if (kind == "VP8L") return {(little(21) & 0x3FFF) + 1, (little(22) >> 6 | (at(24) & 0x0F) << 10) + 1};
        if (kind == "VP8 ") return {little(26) & 0x3FFF, little(28) & 0x3FFF};
    }
    if (mime == "image/jpeg") {
        for (size_t i = 2; i + 8 < raw.size() && at(i) == 0xFF;) {
            const int marker = at(i + 1);
            const bool starts_frame = marker >= 0xC0 && marker <= 0xCF && marker != 0xC4 && marker != 0xC8 && marker != 0xCC;
            if (starts_frame) return {big(i + 7), big(i + 5)};
            i += marker == 0xFF ? 1 : 2 + static_cast<size_t>(big(i + 2));  // a marker can have fill bytes before it
        }
    }
    return {0, 0};
}

std::string format_image_size(size_t bytes) {
    char buf[32];
    if (bytes >= 1024u * 1024u) {
        size_t tenths = (bytes * 10u) / (1024u * 1024u);
        std::snprintf(buf, sizeof(buf), "%zu.%zu MB", tenths / 10u, tenths % 10u);
    } else if (bytes >= 1024u) {
        std::snprintf(buf, sizeof(buf), "%zu KB", (bytes + 512u) / 1024u);
    } else {
        std::snprintf(buf, sizeof(buf), "%zu B", bytes);
    }
    return std::string(buf);
}

Result<ImageAttachment> make_image_attachment_from_bytes(std::string_view raw_bytes,
                                                         std::string_view label) {
    if (raw_bytes.empty()) {
        return Result<ImageAttachment>::Err("Image data is empty");
    }
    if (raw_bytes.size() > kMaxImageAttachmentBytes) {
        return Result<ImageAttachment>::Err(
            "Image exceeds 20 MB limit (" + format_image_size(raw_bytes.size()) + ")");
    }
    std::string mime = detect_image_mime(raw_bytes);
    if (mime.empty()) {
        return Result<ImageAttachment>::Err(
            "Unsupported image format (supported: PNG, JPEG, WebP, GIF)");
    }
    ImageAttachment out;
    out.mime_type = std::move(mime);
    out.base64_data = base64_encode(
        reinterpret_cast<const unsigned char*>(raw_bytes.data()), raw_bytes.size());
    out.label = std::string(label);
    out.byte_size = raw_bytes.size();
    std::tie(out.width, out.height) = image_dimensions(raw_bytes);
    return Result<ImageAttachment>::Ok(std::move(out));
}

Result<ImageAttachment> load_image_attachment(std::string_view path) {
    std::string norm = prov_normalize_image_path(path);
    if (norm.empty()) {
        return Result<ImageAttachment>::Err("Empty image path");
    }
    struct stat st {};
    if (stat(norm.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) {
        return Result<ImageAttachment>::Err("Image file not found: " + std::string(path));
    }
    if (st.st_size <= 0) {
        return Result<ImageAttachment>::Err("Image file is empty: " + std::string(path));
    }
    if (static_cast<size_t>(st.st_size) > kMaxImageAttachmentBytes) {
        return Result<ImageAttachment>::Err(
            "Image exceeds 20 MB limit (" + format_image_size(static_cast<size_t>(st.st_size)) + ")");
    }
    FILE* f = std::fopen(norm.c_str(), "rb");
    if (!f) {
        return Result<ImageAttachment>::Err("Cannot open image file: " + std::string(path));
    }
    std::string raw(static_cast<size_t>(st.st_size), '\0');
    size_t got = std::fread(raw.data(), 1, raw.size(), f);
    std::fclose(f);
    raw.resize(got);
    return make_image_attachment_from_bytes(raw, prov_basename(norm));
}

std::vector<std::string> extract_image_paths_from_paste(std::string_view pasted_text) {
    std::string s = trim(pasted_text);
    if (s.empty() || s.size() > 4096) return {};

    // First try treating the entire pasted string as a single path (handles unquoted Windows paths with spaces).
    auto try_one = [](std::string_view cand, std::string& resolved) -> bool {
        std::string norm = prov_normalize_image_path(cand);
        if (norm.empty() || !prov_has_image_ext(norm)) return false;
        struct stat st {};
        if (stat(norm.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) return false;
        resolved = std::move(norm);
        return true;
    };

    std::string single;
    if (try_one(s, single)) {
        return {std::move(single)};
    }

    // Otherwise split into shell-style tokens (supporting quoted paths and backslash-escaped spaces).
    std::vector<std::string> tokens;
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
        if (i >= s.size()) break;
        std::string tok;
        char quote = 0;
        if (s[i] == '"' || s[i] == '\'') {
            quote = s[i++];
            while (i < s.size() && s[i] != quote) tok.push_back(s[i++]);
            if (i < s.size() && s[i] == quote) ++i;
        } else {
            while (i < s.size() && !std::isspace(static_cast<unsigned char>(s[i]))) {
                if (s[i] == '\\' && i + 1 < s.size() && s[i + 1] == ' ' && !prov_is_windows_host()) {
                    tok.push_back(' ');
                    i += 2;
                } else {
                    tok.push_back(s[i++]);
                }
            }
        }
        if (!tok.empty()) tokens.push_back(std::move(tok));
    }
    if (tokens.empty()) return {};

    std::vector<std::string> resolved;
    resolved.reserve(tokens.size());
    for (const auto& t : tokens) {
        std::string r;
        if (!try_one(t, r)) return {};  // All tokens must be real image files; never hijack normal text!
        resolved.push_back(std::move(r));
    }
    return resolved;
}

std::string canonical_provider_name(std::string_view name) {
    std::string n = to_lower(trim(name));
    if (n == "claude") return "anthropic";
    if (n == "google") return "gemini";
    if (n == "chat") return "openai-chat";
    if (n == "responses") return "openai-responses";
    if (n == "bedrock" || n == "mantle" || n == "amazon-bedrock" || n == "bedrock_mantle") {
        return "bedrock-mantle";
    }
    if (n == "github-copilot" || n == "github_copilot" || n == "gh-copilot") {
        return "copilot";
    }
    return n;
}

bool is_official_address(ProviderKind api, std::string_view base_url) {
    if (base_url.empty()) return true;
    const auto url = parse_url(base_url);
    if (!url.ok()) return false;
    const std::string host = to_lower(url.value->host);
    if (api == ProviderKind::Anthropic) return host == "api.anthropic.com";
    if (api == ProviderKind::Gemini) return host == "generativelanguage.googleapis.com";
    return host == "api.openai.com" || host.ends_with(".api.openai.com");  // such as eu.api.openai.com
}

namespace {

ProviderKind prov_choose_copilot_api(std::string_view model) {
    if (auto report = reported_model("copilot", model); report && !report->endpoints.empty()) {
        auto serves = [&](std::string_view path) {
            return std::find(report->endpoints.begin(), report->endpoints.end(), path) != report->endpoints.end();
        };
        if (serves("/responses")) return ProviderKind::OpenAIResponses;
        if (serves("/v1/messages")) return ProviderKind::Anthropic;
        return ProviderKind::OpenAIChat;
    }
    const std::string m = to_lower(trim(model));
    if (m.starts_with("claude")) return ProviderKind::Anthropic;
    if (m.starts_with("gpt-5") || m.starts_with("gpt-6") || m.starts_with("grok") || m.starts_with("mai-")) {
        return ProviderKind::OpenAIResponses;
    }
    return ProviderKind::OpenAIChat;
}

}  // namespace

const Choices& api_mode_choices() {
    static const Choices choices{{"auto", "chat", "responses", "anthropic"},
                                 {{"openai-chat", "chat"}, {"completions", "chat"}, {"openai-responses", "responses"}, {"messages", "anthropic"}}};
    return choices;
}

ProviderKind choose_api(std::string_view provider, std::string_view api_mode,
                        std::string_view base_url, std::string_view model) {
    const std::string name = to_lower(trim(provider));
    if (name == "anthropic") return ProviderKind::Anthropic;
    if (name == "gemini") return ProviderKind::Gemini;

    const std::string mode = to_lower(trim(api_mode));
    if (mode == "chat" || mode == "openai-chat" || mode == "completions") return ProviderKind::OpenAIChat;
    if (mode == "responses" || mode == "openai-responses") return ProviderKind::OpenAIResponses;
    if (mode == "anthropic" || mode == "messages") return ProviderKind::Anthropic;

    const std::string builtin = canonical_provider_name(name);  // an entry in config.json can be called "claude"
    if (builtin == "anthropic") return ProviderKind::Anthropic;
    if (builtin == "gemini") return ProviderKind::Gemini;
    if (builtin == "copilot") return prov_choose_copilot_api(model);
    if (builtin == "bedrock-mantle") {
        return model_family(model) == ModelFamily::Claude ? ProviderKind::Anthropic : ProviderKind::OpenAIResponses;
    }
    if (builtin == "openai-chat") return ProviderKind::OpenAIChat;
    // OpenAI's current models can use tools only through the Responses API. Most other servers offer
    // only Chat Completions.
    if (builtin == "openai-responses" || is_official_address(ProviderKind::OpenAIResponses, base_url)) {
        return ProviderKind::OpenAIResponses;
    }
    return ProviderKind::OpenAIChat;
}

std::string provider_tool_name(const std::string& name) {
    std::string sent;
    for (const char c : name) {
        if (std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-') sent += c;
        else if ((c & 0xC0) != 0x80) sent += '_';  // one for each character
    }
    if (sent == name && !name.empty() && name.size() <= kProvMostToolName) return name;
    return sent.substr(0, kProvMostToolName - kProvToolNameHash - 1) + "_" + sha256_hex(name).substr(0, kProvToolNameHash);
}

const char* provider_kind_name(ProviderKind kind) {
    switch (kind) {
        case ProviderKind::Anthropic:       return "anthropic";
        case ProviderKind::OpenAIChat:      return "openai";
        case ProviderKind::OpenAIResponses: return "openai-responses";
        case ProviderKind::Gemini:          return "gemini";
    }
    return "unknown";
}

namespace {

static std::string prov_strip_trailing_slash(std::string s) {
    while (!s.empty() && s.back() == '/') s.pop_back();
    return s;
}

// Unlike serialize_mut(), this returns "" if some text isn't valid UTF-8, so that a request with
// such text becomes an error instead of being changed without notice.
static std::string serialize_mut_doc(yyjson_mut_doc* doc) {
    size_t len = 0;
    char* raw = yyjson_mut_write(doc, 0, &len);
    std::string out;
    if (raw) {
        out.assign(raw, len);
        std::free(raw);
    }
    return out;
}

static std::string json_str_or(yyjson_val* obj, const char* key) {
    if (!obj) return "";
    yyjson_val* v = yyjson_obj_get(obj, key);
    if (yyjson_is_str(v)) return yyjson_get_str(v);
    return "";
}

static int64_t json_i64_or(yyjson_val* obj, const char* key) {
    if (!obj) return 0;
    yyjson_val* v = yyjson_obj_get(obj, key);
    if (yyjson_is_sint(v)) return yyjson_get_sint(v);
    if (yyjson_is_uint(v)) return static_cast<int64_t>(yyjson_get_uint(v));
    return 0;
}

// Parses a JSON string and deep-copies it into a mutable yyjson_mut_doc (falling back to {}).
static yyjson_mut_val* parse_json_into_mut(yyjson_mut_doc* dst, const std::string& raw_json) {
    if (!raw_json.empty()) {
        yyjson_doc* tmp = yyjson_read(raw_json.c_str(), raw_json.size(), 0);
        if (tmp) {
            yyjson_mut_val* copied = yyjson_val_mut_copy(dst, yyjson_doc_get_root(tmp));
            yyjson_doc_free(tmp);
            if (copied) return copied;
        }
    }
    return yyjson_mut_obj(dst);
}

static void strip_legacy_gemini_schema_keys(yyjson_mut_val* val) {
    if (!val) return;
    if (yyjson_mut_is_obj(val)) {
        yyjson_mut_obj_remove_str(val, "$schema");
        yyjson_mut_obj_remove_str(val, "additionalProperties");
        yyjson_mut_obj_remove_str(val, "default");
        size_t idx = 0, max = 0;
        yyjson_mut_val* k = nullptr;
        yyjson_mut_val* v = nullptr;
        yyjson_mut_obj_foreach(val, idx, max, k, v) {
            (void)k;
            strip_legacy_gemini_schema_keys(v);
        }
    } else if (yyjson_mut_is_arr(val)) {
        size_t idx = 0, max = 0;
        yyjson_mut_val* item = nullptr;
        yyjson_mut_arr_foreach(val, idx, max, item) {
            strip_legacy_gemini_schema_keys(item);
        }
    }
}

static yyjson_mut_val* build_gemini_tool_schema(yyjson_mut_doc* dst,
                                                const std::string& raw_json,
                                                bool legacy_openapi) {
    yyjson_mut_val* s = parse_json_into_mut(dst, raw_json);
    if (!yyjson_mut_is_obj(s)) {
        s = yyjson_mut_obj(dst);
    }
    yyjson_mut_obj_remove_str(s, "$schema");
    if (!yyjson_mut_obj_get(s, "type")) {
        yyjson_mut_obj_add_str(dst, s, "type", "object");
    }
    if (legacy_openapi) {
        strip_legacy_gemini_schema_keys(s);
    }
    return s;
}

static bool prov_is_copilot(const CompletionRequest& req) {
    return req.add_copilot_headers || req.auth_kind == ProviderAuthKind::GitHubCopilot;
}

static bool prov_is_bedrock(const CompletionRequest& req) {
    return req.auth_kind == ProviderAuthKind::AwsSigV4 ||
           canonical_provider_name(req.provider_name) == "bedrock-mantle";
}

static ModelFacts prov_model_facts(const CompletionRequest& req) {
    if (prov_is_copilot(req)) return model_facts("copilot", req.model);
    if (prov_is_bedrock(req)) return model_facts("bedrock-mantle", req.model);
    return model_facts(req.provider_name.empty() ? provider_kind_name(req.provider) : req.provider_name, req.model);
}

// Bedrock has OpenAI's models under /openai/v1, but Claude under /anthropic/v1.
static std::string prov_bedrock_claude_base(std::string base) {
    if (base.ends_with("/anthropic/v1")) return base;
    for (std::string_view tail : {"/openai/v1", "/v1"}) {
        if (base.ends_with(tail)) {
            base.resize(base.size() - tail.size());
            break;
        }
    }
    return base.ends_with("/anthropic") ? base : base + "/anthropic";
}

// The last model from before Gemini 3 has neither validated calls nor required signatures, and takes no images from tools.
static bool prov_is_modern_gemini(const CompletionRequest& req) {
    return !to_lower(trim(req.model)).starts_with("gemini-2.5-flash-lite");
}

// The images of a tool's result that the model sees. Claude takes only text from a call that has failed.
static std::vector<const ImageAttachment*> prov_tool_images(const CompletionRequest& req, const ToolResultMessage& tr) {
    std::vector<const ImageAttachment*> out;
    for (const auto& img : tr.images) {
        if (!tr.is_error && tool_image_problem(req, img).empty()) out.push_back(&img);
    }
    return out;
}

static yyjson_mut_val* prov_claude_image(yyjson_mut_doc* doc, const ImageAttachment& img) {
    yyjson_mut_val* src = yyjson_mut_obj(doc);
    yyjson_mut_obj_add_str(doc, src, "type", "base64");
    yyjson_mut_obj_add_str(doc, src, "media_type", img.mime_type.c_str());
    yyjson_mut_obj_add_str(doc, src, "data", img.base64_data.c_str());
    yyjson_mut_val* block = yyjson_mut_obj(doc);
    yyjson_mut_obj_add_str(doc, block, "type", "image");
    yyjson_mut_obj_add_val(doc, block, "source", src);
    return block;
}

// How many tokens a model may think, if it takes a number and no level.
static int prov_thinking_budget(Effort effort) {
    return effort <= Effort::Low ? 2048 : effort == Effort::Medium ? 6144 : effort == Effort::High ? 12288 : 24576;
}

// These are the models with compaction on demand.
static bool prov_reads_compaction_blocks(const ModelFacts& facts) {
    return facts.family == ModelFamily::Claude && facts.thinking == ThinkingControl::Adaptive;
}

// Several betas go into one header.
static void prov_add_beta(std::vector<std::pair<std::string, std::string>>& headers, const std::string& beta) {
    for (auto& [key, value] : headers) {
        if (to_lower(key) != "anthropic-beta") continue;
        if (value.find(beta) == std::string::npos) value = beta.find(value) == std::string::npos ? value + "," + beta : beta;
        return;
    }
    headers.emplace_back("anthropic-beta", beta);
}

static void prov_add_claude_thinking(yyjson_mut_doc* doc, yyjson_mut_val* root, const ModelFacts& facts,
                                     const CompletionRequest& req, int max_tokens,
                                     std::vector<std::pair<std::string, std::string>>& headers) {
    const auto effort = effort_to_send(facts, req.reasoning_effort);
    yyjson_mut_val* thinking = yyjson_mut_obj(doc);
    if (facts.thinking == ThinkingControl::Adaptive) {
        if (effort == Effort::Off) {
            yyjson_mut_obj_add_str(doc, thinking, "type", "disabled");
        } else {
            yyjson_mut_obj_add_str(doc, thinking, "type", "adaptive");
            // Newer models leave their thinking out unless asked. Copilot's own client doesn't ask.
            if (!prov_is_copilot(req)) yyjson_mut_obj_add_str(doc, thinking, "display", "summarized");
            if (req.drop_unbound_thinking) {
                yyjson_mut_val* binding = yyjson_mut_obj(doc);
                yyjson_mut_obj_add_str(doc, binding, "prefix_mismatch_behavior", "drop_block");
                yyjson_mut_obj_add_val(doc, thinking, "block_binding", binding);
                prov_add_beta(headers, "thinking-binding-controls-2026-08-01");
            }
            if (effort) {
                yyjson_mut_val* output = yyjson_mut_obj(doc);
                yyjson_mut_obj_add_str(doc, output, "effort", effort_name(*effort));
                yyjson_mut_obj_add_val(doc, root, "output_config", output);
            }
        }
        yyjson_mut_obj_add_val(doc, root, "thinking", thinking);
        return;
    }
    // Earlier Claude models, and other models with this API, get a number of tokens. It has to be at
    // least 1,024 and leave room for the answer.
    if (!effort || *effort == Effort::Off || parse_effort(req.reasoning_effort) == Effort::Off) return;
    const int budget = std::min(prov_thinking_budget(*effort), max_tokens - 1024);
    if (budget < 1024) return;
    yyjson_mut_obj_add_str(doc, thinking, "type", "enabled");
    yyjson_mut_obj_add_int(doc, thinking, "budget_tokens", budget);
    yyjson_mut_obj_add_val(doc, root, "thinking", thinking);
}

static const char* prov_openai_effort_name(Effort effort) {
    return effort == Effort::Off ? "none" : effort_name(effort);
}

// The level for Chat Completions, which takes less than the Responses API.
static std::optional<Effort> prov_chat_effort(const ModelFacts& facts, const CompletionRequest& req) {
    auto effort = effort_to_send(facts, req.reasoning_effort);
    const bool openai_model = facts.family == ModelFamily::OpenAI;
    if (effort == Effort::Off && !openai_model) return std::nullopt;
    // OpenAI may refuse "max" here for a model that takes it in Responses, and other providers often
    // know only the levels up to "high".
    const Effort highest = openai_model && facts.known ? Effort::XHigh : Effort::High;
    if (effort && *effort > highest) effort = highest;
    if (!effort && !req.tools.empty() && facts.chat_tools == ChatTools::WithoutReasoning &&
        facts.default_effort != Effort::Off && !prov_is_copilot(req) &&
        is_official_address(req.provider, req.base_url)) {
        effort = Effort::Off;  // with tools, the model's default level would be an error
    }
    return effort;
}

// The fields of `obj` that aren't in `known`, and one more if it has a value. As a JSON object, or "" without any.
static std::string prov_other_fields(yyjson_val* obj, std::initializer_list<std::string_view> known,
                                     const char* key = "", const std::string& value = "") {
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* out = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, out);
    if (yyjson_is_obj(obj)) {
        size_t i = 0, n = 0;
        yyjson_val *k = nullptr, *v = nullptr;
        yyjson_obj_foreach(obj, i, n, k, v) {
            if (std::find(known.begin(), known.end(), yyjson_get_str(k)) != known.end()) continue;
            yyjson_mut_obj_add(out, yyjson_val_mut_copy(doc, k), yyjson_val_mut_copy(doc, v));
        }
    }
    if (!value.empty()) yyjson_mut_obj_add_str(doc, out, key, value.c_str());
    std::string json = yyjson_mut_obj_size(out) > 0 ? serialize_mut_doc(doc) : "";
    yyjson_mut_doc_free(doc);
    return json;
}

static void prov_add_tool_name(yyjson_mut_doc* doc, yyjson_mut_val* obj, const std::string& name) {
    yyjson_mut_obj_add_strcpy(doc, obj, "name", provider_tool_name(name).c_str());
}

static void prov_add_fields(yyjson_mut_doc* doc, yyjson_mut_val* obj, const std::string& fields) {
    yyjson_doc* src = fields.empty() ? nullptr : yyjson_read(fields.c_str(), fields.size(), 0);
    if (!src) return;
    size_t i = 0, n = 0;
    yyjson_val *k = nullptr, *v = nullptr;
    yyjson_obj_foreach(yyjson_doc_get_root(src), i, n, k, v) {
        yyjson_mut_obj_add(obj, yyjson_val_mut_copy(doc, k), yyjson_val_mut_copy(doc, v));
    }
    yyjson_doc_free(src);
}

// Between two thinking blocks in Message::thinking.
constexpr std::string_view kThinkingGap = "\n\n";

struct ProvReplyBlock {
    ReplyPart::Kind kind;
    std::string_view words;  // Text, Thinking, and the item of Reasoning
    const ToolCall* call;
    const std::string& more;
};

// The blocks of a reply. The API that they came through gets them as they were. Any other API gets one text and
// then the calls. Text that was added to a reply later follows its blocks.
static std::vector<ProvReplyBlock> prov_reply_blocks(const Message& m, ProviderKind api) {
    using Kind = ReplyPart::Kind;
    static const std::string nothing;
    std::vector<ProvReplyBlock> out;
    size_t text_at = 0, thinking_at = 0, items = 0, calls = 0;
    auto take = [](const std::string& from, size_t& at, size_t size) {
        const std::string_view words = std::string_view(from).substr(std::min(at, from.size()), size);
        at += size;
        return words;
    };
    if (m.parts_api == provider_kind_name(api)) {
        for (const ReplyPart& p : m.parts) {
            if (p.kind == Kind::Text) {
                out.push_back({p.kind, take(m.text, text_at, p.size), nullptr, p.more});
            } else if (p.kind == Kind::Thinking) {
                out.push_back({p.kind, take(m.thinking, thinking_at, p.size), nullptr, p.more});
                if (p.size > 0) thinking_at += kThinkingGap.size();
            } else if (p.kind == Kind::Reasoning) {
                if (items < m.reasoning_items_json.size()) out.push_back({p.kind, m.reasoning_items_json[items++], nullptr, p.more});
            } else if (p.kind == Kind::Call) {
                if (calls < m.tool_calls.size()) out.push_back({p.kind, {}, &m.tool_calls[calls++], p.more});
            } else {
                out.push_back({p.kind, {}, nullptr, p.more});
            }
        }
    }
    while (items < m.reasoning_items_json.size()) out.push_back({Kind::Reasoning, m.reasoning_items_json[items++], nullptr, nothing});
    if (text_at < m.text.size()) out.push_back({Kind::Text, take(m.text, text_at, m.text.size()), nullptr, nothing});
    while (calls < m.tool_calls.size()) out.push_back({Kind::Call, {}, &m.tool_calls[calls++], nothing});
    return out;
}

// A prompt with what Proteus adds to it. The prompt itself comes last.
static std::string prov_prompt_text(const Message& m) {
    const std::string text = m.text.empty() && !m.images.empty() ? "See attached image(s)." : m.text;
    return m.notes.empty() ? text : m.notes + "\n\n" + text;
}

// A prompt on the chat API: images and texts.
struct ProvChatPart {
    const ImageAttachment* image = nullptr;
    std::string text;
};

// The chat templates of some models insist that user and assistant take turns, so prompts in a row are one message there,
// each of them behind the one before it. `next` moves on to what follows them.
static std::vector<ProvChatPart> prov_chat_prompt(const std::vector<Message>& messages, size_t& next) {
    std::vector<ProvChatPart> parts;
    for (; next < messages.size() && messages[next].role == Role::User; ++next) {
        const Message& m = messages[next];
        for (const auto& img : m.images) parts.push_back({&img, ""});
        if (parts.empty() || parts.back().image) parts.push_back({nullptr, prov_prompt_text(m)});
        else parts.back().text += "\n\n" + prov_prompt_text(m);
    }
    return parts;
}

static bool prov_is_blank(std::string_view text) { return text.find_first_not_of(" \t\r\n") == std::string_view::npos; }

// What Claude gets back of a reply. It refuses a text of only white space, although it sometimes writes one. Its thinking
// belongs to exactly what came before it, so what follows such a text stays out too, and so does all thinking of a
// message that is marked. The newest thinking may be left out, if it stays out
// (platform.claude.com/docs/en/build-with-claude/preserved-thinking/change-tools-or-instructions).
// Earlier models don't compare, but need the thinking before their last tool calls.
static std::vector<ProvReplyBlock> prov_blocks_for_claude(const Message& m, bool compares) {
    const auto is_thinking = [](const ProvReplyBlock& b) {
        return b.kind == ReplyPart::Kind::Thinking || b.kind == ReplyPart::Kind::Hidden;
    };
    std::vector<ProvReplyBlock> out;
    bool changed = m.thinking_out;
    for (const auto& block : prov_reply_blocks(m, ProviderKind::Anthropic)) {
        const bool blank = block.kind == ReplyPart::Kind::Text && prov_is_blank(block.words);
        changed = changed || blank;
        if (!blank && !(is_thinking(block) && changed && compares)) out.push_back(block);
    }
    while (!out.empty() && is_thinking(out.back())) out.pop_back();  // a message can't end with it
    return out;
}

static yyjson_mut_val* make_ephemeral_cache_control(yyjson_mut_doc* doc) {
    yyjson_mut_val* cc = yyjson_mut_obj(doc);
    yyjson_mut_obj_add_str(doc, cc, "type", "ephemeral");
    return cc;
}

static void set_or_replace_header(std::vector<std::pair<std::string, std::string>>& headers,
                                  const std::string& key,
                                  const std::string& val) {
    std::string lk = to_lower(key);
    for (auto& kv : headers) {
        if (to_lower(kv.first) == lk) {
            kv.second = val;
            return;
        }
    }
    headers.emplace_back(key, val);
}

}  // namespace

// Where the next block of this kind begins in the message's text or thinking.
static size_t prov_next_part_at(const Message& reply, ReplyPart::Kind kind) {
    size_t at = 0;
    for (const auto& p : reply.parts) {
        if (p.kind == kind && p.size > 0) at += p.size + (kind == ReplyPart::Kind::Thinking ? kThinkingGap.size() : 0);
    }
    return at;
}

std::string_view append_thinking(Message& reply, std::string_view text) {
    const size_t before = reply.thinking.size();
    if (before < prov_next_part_at(reply, ReplyPart::Kind::Thinking)) reply.thinking += kThinkingGap;
    reply.thinking += text;
    return std::string_view(reply.thinking).substr(before);
}

void end_reply_part(Message& reply, ReplyPart::Kind kind, std::string more) {
    ReplyPart part{kind, 0, std::move(more)};
    if (kind == ReplyPart::Kind::Text || kind == ReplyPart::Kind::Thinking) {
        const size_t end = kind == ReplyPart::Kind::Text ? reply.text.size() : reply.thinking.size();
        const size_t at = prov_next_part_at(reply, kind);
        part.size = end > at ? end - at : 0;
    }
    reply.parts.push_back(std::move(part));
}

bool read_compaction_block(const std::string& json, std::string& summary, std::string& block) {
    yyjson_doc* doc = yyjson_read(json.c_str(), json.size(), 0);
    yyjson_val* root = yyjson_doc_get_root(doc);
    const bool found = json_str_or(root, "type") == "compaction";
    if (found) {
        summary = json_str_or(root, "content");
        block = prov_other_fields(root, {"content"});
    }
    yyjson_doc_free(doc);
    return found;
}

// Read on 2026-12-22: platform.claude.com/docs/en/build-with-claude/vision (limits) and .../tool-use/handle-tool-calls,
// OpenAI's openapi.yaml ("For tool messages, only type `text` is supported" in Chat Completions), and the discovery
// document of the Gemini API (FunctionResponseBlob).
std::string tool_image_problem(const CompletionRequest& req, const ImageAttachment& img) {
    constexpr size_t kMiB = 1024 * 1024;
    constexpr int kMostPixels = 8000;  // on a side
    const ModelFamily family = prov_model_facts(req).family;
    const bool takes_images = (req.provider == ProviderKind::Anthropic && family == ModelFamily::Claude) ||
                              (req.provider == ProviderKind::OpenAIResponses && family == ModelFamily::OpenAI) ||
                              (req.provider == ProviderKind::Gemini && prov_is_modern_gemini(req) && !req.gemini_compat_mode);
    // Another model could refuse the image, and with it the conversation. Copilot wants a header for images.
    if (!takes_images || prov_is_copilot(req)) return "this API takes only text from tools";
    const bool is_gif = img.mime_type == "image/gif";
    if (img.mime_type != "image/png" && img.mime_type != "image/jpeg" && img.mime_type != "image/webp" && !is_gif) {
        return "models only see PNG, JPEG, WebP and GIF";
    }
    if (is_gif && req.provider == ProviderKind::Gemini) return "this API takes no GIF from tools";
    const size_t most = prov_is_bedrock(req) ? 5 : 10;
    if (img.base64_data.size() > most * kMiB) return "this API takes at most " + std::to_string(most) + " MB for an image, in Base64";
    if (img.width > kMostPixels || img.height > kMostPixels) return "no side may have more than 8000 pixels";
    return "";
}

Result<HttpRequest> build_provider_http_request(const CompletionRequest& req) {
    if (req.model.empty()) {
        return Result<HttpRequest>::Err("Model name must not be empty");
    }

    HttpRequest http;
    http.method = "POST";
    http.timeout_ms = req.timeout_ms;
    http.insecure_skip_verify = req.insecure_skip_verify;
    http.should_cancel = req.should_cancel;
    http.headers.emplace_back("Content-Type", "application/json");
    http.headers.emplace_back("Accept", "text/event-stream");

    std::string base = prov_strip_trailing_slash(req.base_url);
    const ModelFacts facts = prov_model_facts(req);
    const int max_tokens = req.max_tokens > 0 ? req.max_tokens : default_output_limit(facts, req.reasoning_effort);
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);

    switch (req.provider) {
        case ProviderKind::Anthropic: {
            if (base.empty()) base = "https://api.anthropic.com";
            if (prov_is_bedrock(req)) base = prov_bedrock_claude_base(std::move(base));
            http.url = base.ends_with("/v1") ? (base + "/messages") : (base + "/v1/messages");
            if (!req.api_key.empty()) {
                if (req.anthropic_bearer_auth) {
                    http.headers.emplace_back("Authorization", "Bearer " + req.api_key);
                } else {
                    http.headers.emplace_back("x-api-key", req.api_key);
                }
            }
            http.headers.emplace_back("anthropic-version", "2023-06-01");

            yyjson_mut_obj_add_str(doc, root, "model", req.model.c_str());
            // This API needs a limit, also for models that get none in OpenAI's.
            const int limit = max_tokens > 0 ? max_tokens : facts.max_output > 0 ? facts.max_output : 16384;
            prov_add_claude_thinking(doc, root, facts, req, limit, http.headers);
            yyjson_mut_obj_add_int(doc, root, "max_tokens", limit);
            yyjson_mut_obj_add_bool(doc, root, "stream", true);
            if (!req.system_prompt.empty()) {
                if (req.enable_prompt_cache) {
                    yyjson_mut_val* sys_arr = yyjson_mut_arr(doc);
                    yyjson_mut_val* sb = yyjson_mut_obj(doc);
                    yyjson_mut_obj_add_str(doc, sb, "type", "text");
                    yyjson_mut_obj_add_str(doc, sb, "text", req.system_prompt.c_str());
                    yyjson_mut_obj_add_val(doc, sb, "cache_control", make_ephemeral_cache_control(doc));
                    yyjson_mut_arr_append(sys_arr, sb);
                    yyjson_mut_obj_add_val(doc, root, "system", sys_arr);
                } else {
                    yyjson_mut_obj_add_str(doc, root, "system", req.system_prompt.c_str());
                }
            }

            if (!req.tools.empty()) {
                yyjson_mut_val* tools = yyjson_mut_arr(doc);
                for (size_t ti = 0; ti < req.tools.size(); ++ti) {
                    const auto& t = req.tools[ti];
                    yyjson_mut_val* to = yyjson_mut_obj(doc);
                    prov_add_tool_name(doc, to, t.name);
                    yyjson_mut_obj_add_str(doc, to, "description", t.description.c_str());
                    yyjson_mut_obj_add_val(doc, to, "input_schema",
                                           parse_json_into_mut(doc, t.input_schema_json));
                    if (req.enable_prompt_cache && ti + 1 == req.tools.size()) {
                        yyjson_mut_obj_add_val(doc, to, "cache_control",
                                               make_ephemeral_cache_control(doc));
                    }
                    yyjson_mut_arr_append(tools, to);
                }
                yyjson_mut_obj_add_val(doc, root, "tools", tools);
                if (req.no_tools) {
                    yyjson_mut_val* choice = yyjson_mut_obj(doc);
                    yyjson_mut_obj_add_str(doc, choice, "type", "none");
                    yyjson_mut_obj_add_val(doc, root, "tool_choice", choice);
                }
            }

            // platform.claude.com/docs/en/build-with-claude/compaction-on-demand
            bool has_summary = req.summarize;
            if (req.summarize) {
                yyjson_mut_val* summarize = yyjson_mut_obj(doc);
                yyjson_mut_obj_add_str(doc, summarize, "type", "summarize");
                if (!req.summary_instructions.empty()) {
                    yyjson_mut_obj_add_str(doc, summarize, "instructions", req.summary_instructions.c_str());
                }
                yyjson_mut_obj_add_val(doc, root, "compaction", summarize);
            }

            // Every message keeps its form for good: a list of blocks, whether it is the last one or not. Claude
            // compares each thinking block with what came before it, and refuses the request if that has changed
            // (platform.claude.com/docs/en/build-with-claude/preserved-thinking/prefix-checks).
            yyjson_mut_val* msgs = yyjson_mut_arr(doc);
            for (const auto& m : req.messages) {
                yyjson_mut_val* content = yyjson_mut_arr(doc);
                const bool is_block = m.checkpoint && !m.checkpoint->block.empty() && prov_reads_compaction_blocks(facts);
                yyjson_mut_val* last = nullptr;  // the last block that may have a cache marker
                auto add_block = [&](const char* type) {
                    yyjson_mut_val* b = yyjson_mut_obj(doc);
                    yyjson_mut_obj_add_str(doc, b, "type", type);
                    yyjson_mut_arr_append(content, b);
                    return b;
                };
                for (const auto& tr : m.tool_results) {
                    last = add_block("tool_result");
                    yyjson_mut_obj_add_str(doc, last, "tool_use_id", tr.tool_call_id.c_str());
                    if (const auto images = prov_tool_images(req, tr); images.empty()) {
                        yyjson_mut_obj_add_str(doc, last, "content", tr.content.c_str());
                    } else {
                        yyjson_mut_val* parts = yyjson_mut_obj_add_arr(doc, last, "content");
                        yyjson_mut_val* text = yyjson_mut_arr_add_obj(doc, parts);
                        yyjson_mut_obj_add_str(doc, text, "type", "text");
                        yyjson_mut_obj_add_str(doc, text, "text", tr.content.c_str());
                        for (const ImageAttachment* img : images) yyjson_mut_arr_append(parts, prov_claude_image(doc, *img));
                    }
                    if (tr.is_error) yyjson_mut_obj_add_bool(doc, last, "is_error", true);
                }
                if (is_block) {
                    has_summary = true;
                    yyjson_mut_val* b = yyjson_mut_obj(doc);
                    prov_add_fields(doc, b, m.checkpoint->block);
                    const auto summary = std::string_view(m.text).substr(std::min(kSummaryMark.size(), m.text.size()));
                    yyjson_mut_obj_add_strn(doc, b, "content", summary.data(), summary.size());
                    yyjson_mut_arr_append(content, b);
                } else if (m.role == Role::User) {
                    for (const auto& img : m.images) yyjson_mut_arr_append(content, prov_claude_image(doc, img));
                    if (!m.notes.empty()) yyjson_mut_obj_add_str(doc, add_block("text"), "text", m.notes.c_str());
                    const bool only_images = m.text.empty() && !m.images.empty();
                    last = add_block("text");
                    yyjson_mut_obj_add_str(doc, last, "text", only_images ? "See attached image(s)." : m.text.c_str());
                }
                if (m.role == Role::Assistant) {
                    // Claude itself leaves out the thinking that a model can't read, and reads it again when that
                    // model is back. Other models get only their own.
                    const bool own = m.parts_api == provider_kind_name(req.provider) &&
                                     (facts.family == ModelFamily::Claude
                                          ? model_family(m.reasoning_model) == ModelFamily::Claude
                                          : m.reasoning_model == req.model && m.parts_provider == req.provider_name);
                    const bool compares = facts.thinking == ThinkingControl::Adaptive || req.compares_thinking;
                    for (const auto& part : prov_blocks_for_claude(m, compares)) {
                        yyjson_mut_val* b = nullptr;
                        if (part.kind == ReplyPart::Kind::Text) {
                            b = last = add_block("text");
                            yyjson_mut_obj_add_strn(doc, b, "text", part.words.data(), part.words.size());
                        } else if (part.kind == ReplyPart::Kind::Call) {
                            b = last = add_block("tool_use");
                            yyjson_mut_obj_add_str(doc, b, "id", part.call->id.c_str());
                            prov_add_tool_name(doc, b, part.call->name);
                            yyjson_mut_obj_add_val(doc, b, "input", parse_json_into_mut(doc, part.call->args_json));
                        } else if (part.kind == ReplyPart::Kind::Thinking && own) {
                            b = add_block("thinking");
                            yyjson_mut_obj_add_strn(doc, b, "thinking", part.words.data(), part.words.size());
                        } else if (part.kind != ReplyPart::Kind::Reasoning && own) {
                            b = yyjson_mut_obj(doc);
                            yyjson_mut_arr_append(content, b);
                        }
                        if (b && own) prov_add_fields(doc, b, part.more);
                    }
                }
                if (yyjson_mut_arr_size(content) == 0) continue;
                if (last && req.enable_prompt_cache && &m == &req.messages.back()) {
                    yyjson_mut_obj_add_val(doc, last, "cache_control", make_ephemeral_cache_control(doc));
                }
                yyjson_mut_val* obj = yyjson_mut_obj(doc);
                yyjson_mut_obj_add_str(doc, obj, "role", m.role == Role::Assistant || is_block ? "assistant" : "user");
                yyjson_mut_obj_add_val(doc, obj, "content", content);
                yyjson_mut_arr_append(msgs, obj);
            }
            yyjson_mut_obj_add_val(doc, root, "messages", msgs);
            if (has_summary) prov_add_beta(http.headers, "compact-2026-09-04");
            break;
        }

        case ProviderKind::OpenAIChat: {
            if (base.empty()) base = "https://api.openai.com";
            if (req.omit_v1_prefix || base.ends_with("/v1")) {
                http.url = base + "/chat/completions";
            } else {
                http.url = base + "/v1/chat/completions";
            }
            if (!req.api_key.empty()) {
                http.headers.emplace_back("Authorization", "Bearer " + req.api_key);
            }

            yyjson_mut_obj_add_str(doc, root, "model", req.model.c_str());
            yyjson_mut_obj_add_bool(doc, root, "stream", true);
            const std::string chat_eff = to_lower(trim(req.reasoning_effort));
            if (auto effort = prov_chat_effort(facts, req)) {
                yyjson_mut_obj_add_str(doc, root, "reasoning_effort", prov_openai_effort_name(*effort));
            }
            if (max_tokens > 0) {
                // OpenAI's reasoning models refuse the old name, wherever they run.
                const bool reasoning_model = facts.known && facts.family == ModelFamily::OpenAI && facts.efforts != 0;
                const bool new_name = !prov_is_copilot(req) && (is_official_address(req.provider, base) || reasoning_model);
                yyjson_mut_obj_add_int(doc, root, new_name ? "max_completion_tokens" : "max_tokens", max_tokens);
            }
            yyjson_mut_val* stream_opts = yyjson_mut_obj(doc);
            yyjson_mut_obj_add_bool(doc, stream_opts, "include_usage", true);
            yyjson_mut_obj_add_val(doc, root, "stream_options", stream_opts);

            if (!req.tools.empty()) {
                yyjson_mut_obj_add_bool(doc, root, "parallel_tool_calls", true);
                yyjson_mut_val* tools = yyjson_mut_arr(doc);
                for (const auto& t : req.tools) {
                    yyjson_mut_val* to = yyjson_mut_obj(doc);
                    yyjson_mut_obj_add_str(doc, to, "type", "function");
                    yyjson_mut_val* fn = yyjson_mut_obj(doc);
                    prov_add_tool_name(doc, fn, t.name);
                    yyjson_mut_obj_add_str(doc, fn, "description", t.description.c_str());
                    yyjson_mut_obj_add_val(doc, fn, "parameters",
                                           parse_json_into_mut(doc, t.input_schema_json));
                    yyjson_mut_obj_add_val(doc, to, "function", fn);
                    yyjson_mut_arr_append(tools, to);
                }
                yyjson_mut_obj_add_val(doc, root, "tools", tools);
                if (req.no_tools) yyjson_mut_obj_add_str(doc, root, "tool_choice", "none");
            }

            yyjson_mut_val* msgs = yyjson_mut_arr(doc);
            if (!req.system_prompt.empty()) {
                yyjson_mut_val* sys = yyjson_mut_obj(doc);
                yyjson_mut_obj_add_str(doc, sys, "role", "system");
                yyjson_mut_obj_add_str(doc, sys, "content", req.system_prompt.c_str());
                yyjson_mut_arr_append(msgs, sys);
            }
            for (size_t next = 0; next < req.messages.size();) {
                if (req.messages[next].role == Role::User) {
                    if (req.reply_after_results && next > 0 && req.messages[next - 1].role == Role::Tool) {
                        yyjson_mut_val* reply = yyjson_mut_obj(doc);
                        yyjson_mut_obj_add_str(doc, reply, "role", "assistant");
                        yyjson_mut_obj_add_str(doc, reply, "content", "OK.");
                        yyjson_mut_arr_append(msgs, reply);
                    }
                    const auto parts = prov_chat_prompt(req.messages, next);
                    yyjson_mut_val* obj = yyjson_mut_obj(doc);
                    yyjson_mut_obj_add_str(doc, obj, "role", "user");
                    if (parts.size() == 1) {
                        yyjson_mut_obj_add_strcpy(doc, obj, "content", parts[0].text.c_str());
                    } else {
                        yyjson_mut_val* content = yyjson_mut_arr(doc);
                        for (const ProvChatPart& p : parts) {
                            yyjson_mut_val* part = yyjson_mut_obj(doc);
                            yyjson_mut_obj_add_str(doc, part, "type", p.image ? "image_url" : "text");
                            if (p.image) {
                                yyjson_mut_val* iu = yyjson_mut_obj(doc);
                                const std::string data_url =
                                    "data:" + p.image->mime_type + ";base64," + p.image->base64_data;
                                yyjson_mut_obj_add_strcpy(doc, iu, "url", data_url.c_str());
                                yyjson_mut_obj_add_val(doc, part, "image_url", iu);
                            } else {
                                yyjson_mut_obj_add_strcpy(doc, part, "text", p.text.c_str());
                            }
                            yyjson_mut_arr_append(content, part);
                        }
                        yyjson_mut_obj_add_val(doc, obj, "content", content);
                    }
                    yyjson_mut_arr_append(msgs, obj);
                    continue;
                }
                const Message& m = req.messages[next++];
                if (m.role == Role::Tool) {
                    for (const auto& tr : m.tool_results) {
                        yyjson_mut_val* obj = yyjson_mut_obj(doc);
                        yyjson_mut_obj_add_str(doc, obj, "role", "tool");
                        yyjson_mut_obj_add_str(doc, obj, "tool_call_id", tr.tool_call_id.c_str());
                        yyjson_mut_obj_add_str(doc, obj, "content", tr.content.c_str());
                        yyjson_mut_arr_append(msgs, obj);
                    }
                } else {
                    yyjson_mut_val* obj = yyjson_mut_obj(doc);
                    yyjson_mut_obj_add_str(doc, obj, "role", "assistant");
                    if (!prov_is_blank(m.text) || m.tool_calls.empty()) {
                        yyjson_mut_obj_add_strcpy(doc, obj, "content", m.text.c_str());
                    } else {
                        yyjson_mut_obj_add_null(doc, obj, "content");
                    }
                    // Copilot /chat/completions round-trips extended thinking via reasoning_opaque + reasoning_text.
                    if (req.add_copilot_headers && chat_eff != "off" && !m.thinking_signature.empty() &&
                        (m.reasoning_model.empty() || m.reasoning_model == req.model)) {
                        yyjson_mut_obj_add_str(doc, obj, "reasoning_opaque",
                                               m.thinking_signature.c_str());
                        if (!m.thinking.empty()) {
                            yyjson_mut_obj_add_str(doc, obj, "reasoning_text", m.thinking.c_str());
                        }
                    }
                    if (!m.tool_calls.empty()) {
                        yyjson_mut_val* tcs = yyjson_mut_arr(doc);
                        for (const auto& tc : m.tool_calls) {
                            yyjson_mut_val* tco = yyjson_mut_obj(doc);
                            yyjson_mut_obj_add_str(doc, tco, "id", tc.id.c_str());
                            yyjson_mut_obj_add_str(doc, tco, "type", "function");
                            yyjson_mut_val* fn = yyjson_mut_obj(doc);
                            prov_add_tool_name(doc, fn, tc.name);
                            yyjson_mut_obj_add_str(doc, fn, "arguments",
                                                   tc.args_json.empty() ? "{}" : tc.args_json.c_str());
                            yyjson_mut_obj_add_val(doc, tco, "function", fn);
                            yyjson_mut_arr_append(tcs, tco);
                        }
                        yyjson_mut_obj_add_val(doc, obj, "tool_calls", tcs);
                    }
                    yyjson_mut_arr_append(msgs, obj);
                }
            }
            yyjson_mut_obj_add_val(doc, root, "messages", msgs);
            break;
        }

        case ProviderKind::OpenAIResponses: {
            if (base.empty()) base = "https://api.openai.com";
            if (req.omit_v1_prefix || base.ends_with("/v1")) {
                http.url = base + "/responses";
            } else {
                http.url = base + "/v1/responses";
            }
            if (!req.api_key.empty()) {
                http.headers.emplace_back("Authorization", "Bearer " + req.api_key);
            }

            yyjson_mut_obj_add_str(doc, root, "model", req.model.c_str());
            yyjson_mut_obj_add_bool(doc, root, "stream", true);
            yyjson_mut_obj_add_bool(doc, root, "store", false);
            if (req.enable_prompt_cache && !req.prompt_cache_key.empty()) {
                std::string pck(utf8_prefix(req.prompt_cache_key, 64));
                yyjson_mut_obj_add_strcpy(doc, root, "prompt_cache_key", pck.c_str());
            }
            const auto effort = effort_to_send(facts, req.reasoning_effort);
            if (effort) {
                yyjson_mut_val* ro = yyjson_mut_obj(doc);
                yyjson_mut_obj_add_str(doc, ro, "effort", prov_openai_effort_name(*effort));
                if (*effort != Effort::Off && !req.omit_reasoning_summary) {
                    yyjson_mut_obj_add_str(doc, ro, "summary", "auto");
                }
                yyjson_mut_obj_add_val(doc, root, "reasoning", ro);
            }
            // Nothing is stored at the provider, so the model's reasoning has to come back with each
            // request. That takes its encrypted form.
            if (will_think(facts, req.reasoning_effort)) {
                yyjson_mut_val* inc = yyjson_mut_arr(doc);
                yyjson_mut_arr_add_str(doc, inc, "reasoning.encrypted_content");
                yyjson_mut_obj_add_val(doc, root, "include", inc);
            }
            if (max_tokens > 0) {
                yyjson_mut_obj_add_int(doc, root, "max_output_tokens", std::max(max_tokens, 16));
            }
            // Since GPT-6.2, OpenAI puts `instructions` behind the input, where they are never cached.
            // A message at the start of the input is cached. Other servers may not know that role.
            const bool copilot = prov_is_copilot(req);
            const bool prompt_as_message = copilot || facts.family == ModelFamily::OpenAI;
            if (!req.system_prompt.empty() && !prompt_as_message) {
                yyjson_mut_obj_add_str(doc, root, "instructions", req.system_prompt.c_str());
            }
            if (!req.tools.empty()) {
                yyjson_mut_obj_add_bool(doc, root, "parallel_tool_calls", true);
                yyjson_mut_val* tools = yyjson_mut_arr(doc);
                for (const auto& t : req.tools) {
                    yyjson_mut_val* to = yyjson_mut_obj(doc);
                    yyjson_mut_obj_add_str(doc, to, "type", "function");
                    prov_add_tool_name(doc, to, t.name);
                    yyjson_mut_obj_add_str(doc, to, "description", t.description.c_str());
                    yyjson_mut_obj_add_val(doc, to, "parameters",
                                           parse_json_into_mut(doc, t.input_schema_json));
                    // Left out, this API tries strict mode, where no parameter is optional.
                    yyjson_mut_obj_add_bool(doc, to, "strict", false);
                    yyjson_mut_arr_append(tools, to);
                }
                yyjson_mut_obj_add_val(doc, root, "tools", tools);
                if (req.no_tools) yyjson_mut_obj_add_str(doc, root, "tool_choice", "none");
            }

            yyjson_mut_val* input = yyjson_mut_arr(doc);
            if (!req.system_prompt.empty() && prompt_as_message) {
                yyjson_mut_val* sys = yyjson_mut_obj(doc);
                yyjson_mut_obj_add_str(doc, sys, "role", copilot ? "system" : "developer");  // as in Copilot's own client
                yyjson_mut_obj_add_str(doc, sys, "content", req.system_prompt.c_str());
                yyjson_mut_arr_append(input, sys);
            }
            for (const auto& m : req.messages) {
                if (m.role == Role::Tool) {
                    for (const auto& tr : m.tool_results) {
                        yyjson_mut_val* item = yyjson_mut_obj(doc);
                        yyjson_mut_obj_add_str(doc, item, "type", "function_call_output");
                        yyjson_mut_obj_add_str(doc, item, "call_id", tr.tool_call_id.c_str());
                        if (const auto images = prov_tool_images(req, tr); images.empty()) {
                            yyjson_mut_obj_add_str(doc, item, "output", tr.content.c_str());
                        } else {
                            yyjson_mut_val* parts = yyjson_mut_obj_add_arr(doc, item, "output");
                            yyjson_mut_val* text = yyjson_mut_arr_add_obj(doc, parts);
                            yyjson_mut_obj_add_str(doc, text, "type", "input_text");
                            yyjson_mut_obj_add_str(doc, text, "text", tr.content.c_str());
                            for (const ImageAttachment* img : images) {
                                yyjson_mut_val* part = yyjson_mut_arr_add_obj(doc, parts);
                                yyjson_mut_obj_add_str(doc, part, "type", "input_image");
                                yyjson_mut_obj_add_strcpy(doc, part, "image_url", ("data:" + img->mime_type + ";base64," + img->base64_data).c_str());
                                yyjson_mut_obj_add_str(doc, part, "detail", "high");  // the default costs up to four times as much
                            }
                        }
                        yyjson_mut_arr_append(input, item);
                    }
                } else if (m.role == Role::Assistant) {
                    // OpenAI itself leaves out the reasoning that a model can't use. Other providers may refuse it.
                    const bool same_provider = m.parts.empty() || m.parts_provider == req.provider_name;
                    const bool same_model = m.reasoning_model.empty() || m.reasoning_model == req.model;
                    const bool own = same_provider && (same_model || (!m.parts.empty() && !copilot && facts.family == ModelFamily::OpenAI &&
                                                                      is_official_address(req.provider, req.base_url)));
                    for (const auto& part : prov_reply_blocks(m, req.provider)) {
                        yyjson_mut_val* item = yyjson_mut_obj(doc);
                        if (part.kind == ReplyPart::Kind::Text) {
                            // Reasoning can't go back without the item that it led to, even if that is white space.
                            if (same_provider && !m.parts.empty() ? part.words.empty() : prov_is_blank(part.words)) continue;
                            yyjson_mut_obj_add_str(doc, item, "role", "assistant");
                            yyjson_mut_obj_add_strn(doc, item, "content", part.words.data(), part.words.size());
                            // Without its phase, a comment between tool calls would look like a final answer.
                            if (same_provider) prov_add_fields(doc, item, part.more);
                        } else if (part.kind == ReplyPart::Kind::Call) {
                            yyjson_mut_obj_add_str(doc, item, "type", "function_call");
                            yyjson_mut_obj_add_str(doc, item, "call_id", part.call->id.c_str());
                            prov_add_tool_name(doc, item, part.call->name);
                            yyjson_mut_obj_add_str(doc, item, "arguments",
                                                   part.call->args_json.empty() ? "{}" : part.call->args_json.c_str());
                        } else if (own) {
                            prov_add_fields(doc, item, part.kind == ReplyPart::Kind::Reasoning ? std::string(part.words) : part.more);
                        }
                        if (yyjson_mut_obj_size(item) > 0) yyjson_mut_arr_append(input, item);
                    }
                } else {
                    if (!m.images.empty()) {
                        yyjson_mut_val* obj = yyjson_mut_obj(doc);
                        yyjson_mut_obj_add_str(doc, obj, "role", "user");
                        yyjson_mut_val* content = yyjson_mut_arr(doc);
                        for (const auto& img : m.images) {
                            yyjson_mut_val* ip = yyjson_mut_obj(doc);
                            yyjson_mut_obj_add_str(doc, ip, "type", "input_image");
                            std::string data_url =
                                "data:" + img.mime_type + ";base64," + img.base64_data;
                            yyjson_mut_obj_add_strcpy(doc, ip, "image_url", data_url.c_str());
                            yyjson_mut_arr_append(content, ip);
                        }
                        yyjson_mut_val* tp = yyjson_mut_obj(doc);
                        yyjson_mut_obj_add_str(doc, tp, "type", "input_text");
                        yyjson_mut_obj_add_strcpy(doc, tp, "text", prov_prompt_text(m).c_str());
                        yyjson_mut_arr_append(content, tp);
                        yyjson_mut_obj_add_val(doc, obj, "content", content);
                        yyjson_mut_arr_append(input, obj);
                    } else {
                        yyjson_mut_val* obj = yyjson_mut_obj(doc);
                        yyjson_mut_obj_add_str(doc, obj, "role", "user");
                        yyjson_mut_obj_add_strcpy(doc, obj, "content", prov_prompt_text(m).c_str());
                        yyjson_mut_arr_append(input, obj);
                    }
                }
            }
            yyjson_mut_obj_add_val(doc, root, "input", input);
            break;
        }

        case ProviderKind::Gemini: {
            if (base.empty()) base = "https://generativelanguage.googleapis.com";
            http.url = base + "/v1beta/models/" + req.model + ":streamGenerateContent?alt=sse";
            if (!req.api_key.empty()) {
                http.headers.emplace_back("x-goog-api-key", req.api_key);
            }

            const bool modern_gemini = prov_is_modern_gemini(req);
            const bool emit_call_ids = !req.gemini_compat_mode;

            if (!req.system_prompt.empty()) {
                yyjson_mut_val* sys = yyjson_mut_obj(doc);
                yyjson_mut_val* parts = yyjson_mut_arr(doc);
                yyjson_mut_val* p = yyjson_mut_obj(doc);
                yyjson_mut_obj_add_str(doc, p, "text", req.system_prompt.c_str());
                yyjson_mut_arr_append(parts, p);
                yyjson_mut_obj_add_val(doc, sys, "parts", parts);
                yyjson_mut_obj_add_val(doc, root, "system_instruction", sys);
            }

            if (!req.tools.empty()) {
                yyjson_mut_val* tools = yyjson_mut_arr(doc);
                yyjson_mut_val* wrap = yyjson_mut_obj(doc);
                yyjson_mut_val* fdecls = yyjson_mut_arr(doc);
                const char* schema_key = req.gemini_compat_mode ? "parameters" : "parametersJsonSchema";
                for (const auto& t : req.tools) {
                    yyjson_mut_val* fd = yyjson_mut_obj(doc);
                    prov_add_tool_name(doc, fd, t.name);
                    yyjson_mut_obj_add_str(doc, fd, "description", t.description.c_str());
                    yyjson_mut_obj_add_val(
                        doc, fd, schema_key,
                        build_gemini_tool_schema(doc, t.input_schema_json, req.gemini_compat_mode));
                    yyjson_mut_arr_append(fdecls, fd);
                }
                yyjson_mut_obj_add_val(doc, wrap, "function_declarations", fdecls);
                yyjson_mut_arr_append(tools, wrap);
                yyjson_mut_obj_add_val(doc, root, "tools", tools);

                if (req.no_tools || (modern_gemini && !req.gemini_compat_mode)) {
                    yyjson_mut_val* tcfg = yyjson_mut_obj(doc);
                    yyjson_mut_val* fcc = yyjson_mut_obj(doc);
                    yyjson_mut_obj_add_str(doc, fcc, "mode", req.no_tools ? "NONE" : "VALIDATED");
                    yyjson_mut_obj_add_val(doc, tcfg, "functionCallingConfig", fcc);
                    yyjson_mut_obj_add_val(doc, root, "toolConfig", tcfg);
                }
            }

            yyjson_mut_val* contents = yyjson_mut_arr(doc);
            std::string last_role;
            yyjson_mut_val* last_parts = nullptr;
            auto get_parts_for_role = [&](const char* role_cstr) -> yyjson_mut_val* {
                std::string r(role_cstr);
                // Gemini requires contents[0] to have role "user" (e.g. after compaction).
                if (last_role.empty() && r == "model") {
                    yyjson_mut_val* anchor = yyjson_mut_obj(doc);
                    yyjson_mut_obj_add_str(doc, anchor, "role", "user");
                    yyjson_mut_val* ap = yyjson_mut_arr(doc);
                    yyjson_mut_val* tp = yyjson_mut_obj(doc);
                    yyjson_mut_obj_add_str(doc, tp, "text", "[Session resumed after compaction]");
                    yyjson_mut_arr_append(ap, tp);
                    yyjson_mut_obj_add_val(doc, anchor, "parts", ap);
                    yyjson_mut_arr_append(contents, anchor);
                    last_role = "user";
                    last_parts = ap;
                }
                // Merge adjacent turns with the same Gemini role for strict user/model alternation.
                if (last_parts && last_role == r) {
                    return last_parts;
                }
                yyjson_mut_val* c = yyjson_mut_obj(doc);
                yyjson_mut_val* parts = yyjson_mut_arr(doc);
                yyjson_mut_obj_add_str(doc, c, "role", role_cstr);
                yyjson_mut_obj_add_val(doc, c, "parts", parts);
                yyjson_mut_arr_append(contents, c);
                last_role = std::move(r);
                last_parts = parts;
                return parts;
            };

            for (const auto& m : req.messages) {
                if (m.role == Role::Tool) {
                    if (m.tool_results.empty()) continue;
                    yyjson_mut_val* parts = get_parts_for_role("user");
                    for (const auto& tr : m.tool_results) {
                        yyjson_mut_val* p = yyjson_mut_obj(doc);
                        yyjson_mut_val* fr = yyjson_mut_obj(doc);
                        if (emit_call_ids && !tr.tool_call_id.empty() &&
                            !tr.tool_call_id.starts_with("gcall_")) {
                            yyjson_mut_obj_add_str(doc, fr, "id", tr.tool_call_id.c_str());
                        }
                        prov_add_tool_name(doc, fr, tr.tool_name);
                        yyjson_mut_val* resp = yyjson_mut_obj(doc);
                        if (tr.is_error) {
                            yyjson_mut_obj_add_str(doc, resp, "error", tr.content.c_str());
                        } else {
                            yyjson_mut_obj_add_str(doc, resp, "output", tr.content.c_str());
                        }
                        yyjson_mut_obj_add_val(doc, fr, "response", resp);
                        if (const auto images = prov_tool_images(req, tr); !images.empty()) {
                            yyjson_mut_val* blobs = yyjson_mut_obj_add_arr(doc, fr, "parts");
                            for (const ImageAttachment* img : images) {
                                yyjson_mut_val* blob = yyjson_mut_obj_add_obj(doc, yyjson_mut_arr_add_obj(doc, blobs), "inlineData");
                                yyjson_mut_obj_add_str(doc, blob, "mimeType", img->mime_type.c_str());
                                yyjson_mut_obj_add_str(doc, blob, "data", img->base64_data.c_str());
                                yyjson_mut_obj_add_str(doc, blob, "displayName", img->label.c_str());
                            }
                        }
                        yyjson_mut_obj_add_val(doc, p, "functionResponse", fr);
                        yyjson_mut_arr_append(parts, p);
                    }
                } else {
                    const char* role_cstr = (m.role == Role::Assistant) ? "model" : "user";
                    yyjson_mut_val* parts = get_parts_for_role(role_cstr);
                    bool same_model = m.reasoning_model.empty() || m.reasoning_model == req.model;
                    if (m.role == Role::User && !m.images.empty()) {
                        for (const auto& img : m.images) {
                            yyjson_mut_val* ip = yyjson_mut_obj(doc);
                            yyjson_mut_val* idata = yyjson_mut_obj(doc);
                            yyjson_mut_obj_add_str(doc, idata, "mimeType", img.mime_type.c_str());
                            yyjson_mut_obj_add_str(doc, idata, "data", img.base64_data.c_str());
                            yyjson_mut_obj_add_val(doc, ip, "inlineData", idata);
                            yyjson_mut_arr_append(parts, ip);
                        }
                    }
                    if (m.role == Role::User) {
                        yyjson_mut_val* p = yyjson_mut_obj(doc);
                        yyjson_mut_obj_add_strcpy(doc, p, "text", prov_prompt_text(m).c_str());
                        yyjson_mut_arr_append(parts, p);
                        continue;
                    }
                    bool has_any_valid_sig = false;
                    if (same_model) {
                        for (const auto& tc : m.tool_calls) {
                            if (!tc.thought_signature.empty()) {
                                has_any_valid_sig = true;
                                break;
                            }
                        }
                    }
                    for (const auto& part : prov_reply_blocks(m, req.provider)) {
                        yyjson_mut_val* p = yyjson_mut_obj(doc);
                        if (!part.call) {
                            // A signature can be on a text, on a summary of thoughts, or on an empty text at the end.
                            // Summaries without one don't have to go back.
                            const bool thought = part.kind == ReplyPart::Kind::Thinking;
                            if (!thought && part.kind != ReplyPart::Kind::Text) continue;
                            const bool is_signed = same_model && !part.more.empty();
                            if (!is_signed && (thought || prov_is_blank(part.words))) continue;
                            if (thought) yyjson_mut_obj_add_bool(doc, p, "thought", true);
                            yyjson_mut_obj_add_strn(doc, p, "text", part.words.data(), part.words.size());
                            if (same_model) prov_add_fields(doc, p, part.more);
                            if (same_model && m.parts.empty() && m.tool_calls.empty() && !m.thinking_signature.empty()) {
                                yyjson_mut_obj_add_str(doc, p, "thoughtSignature", m.thinking_signature.c_str());
                            }
                            yyjson_mut_arr_append(parts, p);
                            continue;
                        }
                        const ToolCall& tc = *part.call;
                        yyjson_mut_val* fc = yyjson_mut_obj(doc);
                        if (emit_call_ids && !tc.id.empty() && !tc.id.starts_with("gcall_")) {
                            yyjson_mut_obj_add_str(doc, fc, "id", tc.id.c_str());
                        }
                        prov_add_tool_name(doc, fc, tc.name);
                        yyjson_mut_obj_add_val(doc, fc, "args",
                                               parse_json_into_mut(doc, tc.args_json));
                        yyjson_mut_obj_add_val(doc, p, "functionCall", fc);
                        if (same_model && !tc.thought_signature.empty()) {
                            yyjson_mut_obj_add_str(doc, p, "thoughtSignature",
                                                   tc.thought_signature.c_str());
                        } else if (!has_any_valid_sig && &tc == &m.tool_calls[0] && modern_gemini) {
                            // Allows seamless mid-session model switching without 400 validation failure.
                            yyjson_mut_obj_add_str(doc, p, "thoughtSignature",
                                                   "skip_thought_signature_validator");
                        }
                        yyjson_mut_arr_append(parts, p);
                    }
                }
            }
            yyjson_mut_obj_add_val(doc, root, "contents", contents);

            yyjson_mut_val* gen = yyjson_mut_obj(doc);
            if (max_tokens > 0) yyjson_mut_obj_add_int(doc, gen, "maxOutputTokens", max_tokens);
            const auto effort = effort_to_send(facts, req.reasoning_effort);
            if (facts.thinking != ThinkingControl::None && effort != Effort::Off) {
                yyjson_mut_val* tc = yyjson_mut_obj(doc);
                if (effort && facts.thinking == ThinkingControl::Budget) {
                    yyjson_mut_obj_add_int(doc, tc, "thinkingBudget", prov_thinking_budget(*effort));
                } else if (effort) {
                    yyjson_mut_obj_add_str(doc, tc, "thinkingLevel", effort_name(*effort));
                }
                if (parse_effort(req.reasoning_effort) != Effort::Off) {
                    yyjson_mut_obj_add_bool(doc, tc, "includeThoughts", true);
                }
                yyjson_mut_obj_add_val(doc, gen, "thinkingConfig", tc);
            }
            yyjson_mut_obj_add_val(doc, root, "generationConfig", gen);
            break;
        }
    }

    if (req.add_copilot_headers) {
        bool is_agent = req.force_agent_initiator ||
                        (!req.messages.empty() && req.messages.back().role != Role::User);
        for (const auto& [k, v] : build_copilot_headers(is_agent)) {
            set_or_replace_header(http.headers, k, v);
        }
    }
    for (const auto& [k, v] : req.extra_headers) {
        if (to_lower(k) == "anthropic-beta") prov_add_beta(http.headers, v);
        else set_or_replace_header(http.headers, k, v);
    }

    http.body = serialize_mut_doc(doc);
    yyjson_mut_doc_free(doc);
    if (http.body.empty()) {
        return Result<HttpRequest>::Err("The request can't be encoded as JSON (some text in it isn't valid UTF-8)");
    }
    return Result<HttpRequest>::Ok(std::move(http));
}

// --- ProviderStreamDecoder ---

bool is_output_limit_stop(std::string_view stop_reason) {
    return stop_reason == "max_tokens" || stop_reason == "model_context_window_exceeded" ||  // Anthropic
           stop_reason == "length" ||                                                        // OpenAI Chat
           stop_reason == "max_output_tokens" ||                                             // OpenAI Responses
           stop_reason == "MAX_TOKENS";                                                      // Gemini
}

namespace {

// yyjson refuses text with half a character, such as the escape \ud83d without its second half. In
// that case only the half character is replaced, and the rest of the event counts.
yyjson_doc* prov_read_event(const std::string& data) {
    if (yyjson_doc* doc = yyjson_read(data.c_str(), data.size(), 0)) return doc;
    const std::string clean = clean_json_text(data);
    return yyjson_read(clean.c_str(), clean.size(), 0);
}

// The end of a reply that the provider stopped because of its content. `reason` is the provider's word
// for it, and `explanation` its text about it, if there is one.
StreamEvent prov_refused_event(std::string reason, std::string what, const std::string& explanation) {
    StreamEvent e;
    e.kind = StreamEventKind::Error;
    e.stop_reason = std::move(reason);
    e.text = std::move(what);
    if (!explanation.empty()) e.text += ": " + trim(explanation);
    if (!e.text.ends_with('.')) e.text += '.';
    return e;
}

// Error codes for input that breaks a policy. OpenAI's guide says not to send such input again. Sources,
// 2026-12-21: developers.openai.com/api/docs/guides/error-codes and .../safety-checks/cybersecurity, OpenAI's
// client Codex, and for "content_filter" learn.microsoft.com/azure/ai-foundry/openai/concepts/content-filter.
bool prov_is_policy_code(std::string_view code) {
    return code == "invalid_prompt" || code == "bio_policy" || code == "cyber_policy" ||
           code == "misalignment_policy_violation" || code == "content_policy_violation" ||
           code == "image_content_policy_violation" || code == "content_filter";
}

}  // namespace

ProviderStreamDecoder::ProviderStreamDecoder(ProviderKind kind, StreamEventCallback cb)
    : kind_(kind),
      cb_(std::move(cb)),
      sse_([this](const SseEvent& ev) { return handle_sse(ev); }) {}

bool ProviderStreamDecoder::feed(std::string_view bytes) { return sse_.feed(bytes); }

bool ProviderStreamDecoder::finish() {
    bool ok = sse_.finish();
    if (ok && kind_ == ProviderKind::Gemini && has_pending_gemini_usage_ &&
        (!gemini_usage_emitted_ ||
         pending_gemini_in_ != emitted_gemini_in_ ||
         pending_gemini_out_ != emitted_gemini_out_ ||
         pending_gemini_cache_ != emitted_gemini_cache_)) {
        StreamEvent u;
        u.kind = StreamEventKind::Usage;
        u.input_tokens = pending_gemini_in_;
        u.output_tokens = pending_gemini_out_;
        u.cache_read_tokens = pending_gemini_cache_;
        gemini_usage_emitted_ = true;
        emitted_gemini_in_ = pending_gemini_in_;
        emitted_gemini_out_ = pending_gemini_out_;
        emitted_gemini_cache_ = pending_gemini_cache_;
        ok = emit(u);
    }
    return ok;
}

bool ProviderStreamDecoder::emit(const StreamEvent& ev) {
    if (ev.kind == StreamEventKind::Done || ev.kind == StreamEventKind::Error) ended_ = true;
    if (ev.kind == StreamEventKind::Error && ev.stop_reason.empty()) failed_ = true;
    if (!cb_) return true;
    return cb_(ev);
}

bool ProviderStreamDecoder::end_part(ReplyPart::Kind kind, std::string more) {
    StreamEvent e;
    e.kind = StreamEventKind::PartEnd;
    e.part = kind;
    e.text = std::move(more);
    return emit(e);
}

bool ProviderStreamDecoder::handle_sse(const SseEvent& ev) {
    if (!ev.data.empty()) saw_event_ = true;
    bool cont = true;
    switch (kind_) {
        case ProviderKind::Anthropic:       cont = handle_anthropic(ev); break;
        case ProviderKind::OpenAIChat:      cont = handle_openai_chat(ev); break;
        case ProviderKind::OpenAIResponses: cont = handle_openai_responses(ev); break;
        case ProviderKind::Gemini:          cont = handle_gemini(ev); break;
    }
    if (failed_ && error_json_.empty()) error_json_ = ev.data;
    return cont;
}

bool ProviderStreamDecoder::handle_anthropic(const SseEvent& ev) {
    if (ev.data.empty()) return true;
    yyjson_doc* doc = prov_read_event(ev.data);
    if (!doc) return true;
    yyjson_val* root = yyjson_doc_get_root(doc);
    std::string type = json_str_or(root, "type");
    if (type.empty()) type = ev.event;

    // Claude counts the prompt in three parts. A later event may leave out the ones that haven't changed.
    const auto emit_usage = [&](yyjson_val* usage) {
        static constexpr const char* kParts[] = {"input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"};
        for (size_t k = 0; k < 3; ++k) {
            if (yyjson_is_int(yyjson_obj_get(usage, kParts[k]))) claude_prompt_[k] = json_i64_or(usage, kParts[k]);
        }
        StreamEvent u;
        u.kind = StreamEventKind::Usage;
        const auto add = [&u](int64_t fresh, int64_t read, int64_t written, int64_t output) {
            u.input_tokens += fresh + read + written;
            u.cache_read_tokens += read;
            u.cache_write_tokens += written;
            u.output_tokens += output;
        };
        add(claude_prompt_[0], claude_prompt_[1], claude_prompt_[2], json_i64_or(usage, "output_tokens"));
        yyjson_val* call = nullptr;
        size_t i = 0, n = 0;
        yyjson_arr_foreach(yyjson_obj_get(usage, "iterations"), i, n, call) {
            if (json_str_or(call, "type") != "compaction") continue;  // only these aren't in the numbers above
            add(json_i64_or(call, kParts[0]), json_i64_or(call, kParts[1]), json_i64_or(call, kParts[2]),
                json_i64_or(call, "output_tokens"));
        }
        return emit(u);
    };

    bool cont = true;
    if (type == "message_start") {
        if (yyjson_val* usage = yyjson_obj_get(yyjson_obj_get(root, "message"), "usage")) cont = emit_usage(usage);
    } else if (type == "content_block_start") {
        yyjson_val* cb = yyjson_obj_get(root, "content_block");
        std::string cb_type = json_str_or(cb, "type");
        in_part_ = true;
        part_signature_ = cb_type == "thinking" ? json_str_or(cb, "signature") : "";
        if (cb_type == "text") {
            part_kind_ = ReplyPart::Kind::Text;
            part_more_ = prov_other_fields(cb, {"type", "text"});
        } else if (cb_type == "thinking") {
            part_kind_ = ReplyPart::Kind::Thinking;
            part_more_ = prov_other_fields(cb, {"type", "thinking", "signature"});
        } else if (cb_type == "tool_use") {
            part_kind_ = ReplyPart::Kind::Call;
            part_more_ = prov_other_fields(cb, {"type", "id", "name", "input"});
        } else {
            part_kind_ = cb_type == "redacted_thinking" ? ReplyPart::Kind::Hidden : ReplyPart::Kind::Other;
            part_more_ = prov_other_fields(cb, {});
        }
        if (cb_type == "tool_use") {
            active_tool_ = true;
            active_tool_id_ = json_str_or(cb, "id");
            active_tool_name_ = json_str_or(cb, "name");
            StreamEvent tc;
            tc.kind = StreamEventKind::ToolCallStart;
            tc.tool_id = active_tool_id_;
            tc.tool_name = active_tool_name_;
            cont = emit(tc);
        }
    } else if (type == "content_block_delta") {
        yyjson_val* delta = yyjson_obj_get(root, "delta");
        std::string dtype = json_str_or(delta, "type");
        if (dtype == "text_delta") {
            StreamEvent d;
            d.kind = StreamEventKind::TextDelta;
            d.text = json_str_or(delta, "text");
            if (!d.text.empty()) cont = emit(d);
        } else if (dtype == "thinking_delta") {
            StreamEvent d;
            d.kind = StreamEventKind::ReasoningDelta;
            d.text = json_str_or(delta, "thinking");
            if (!d.text.empty()) cont = emit(d);
        } else if (dtype == "signature_delta") {
            StreamEvent d;
            d.kind = StreamEventKind::ThinkingSignatureDelta;
            d.text = json_str_or(delta, "signature");
            part_signature_ += d.text;
            if (!d.text.empty()) cont = emit(d);
        } else if (dtype == "input_json_delta") {
            StreamEvent d;
            d.kind = StreamEventKind::ToolCallArgDelta;
            d.tool_id = active_tool_id_;
            d.tool_name = active_tool_name_;
            d.text = json_str_or(delta, "partial_json");
            if (!d.text.empty()) cont = emit(d);
        }
    } else if (type == "content_block_stop") {
        if (active_tool_) {
            StreamEvent d;
            d.kind = StreamEventKind::ToolCallEnd;
            d.tool_id = active_tool_id_;
            d.tool_name = active_tool_name_;
            active_tool_ = false;
            cont = emit(d);
        }
        // A thinking block counts only with its signature, which comes last.
        const bool complete = part_kind_ == ReplyPart::Kind::Thinking ? !part_signature_.empty()
                              : part_kind_ == ReplyPart::Kind::Hidden || part_kind_ == ReplyPart::Kind::Other
                                  ? !part_more_.empty()
                                  : true;
        if (cont && in_part_ && complete) {
            if (!part_signature_.empty()) {
                yyjson_doc* more = part_more_.empty() ? nullptr : yyjson_read(part_more_.c_str(), part_more_.size(), 0);
                part_more_ = prov_other_fields(more ? yyjson_doc_get_root(more) : nullptr, {}, "signature", part_signature_);
                if (more) yyjson_doc_free(more);
            }
            cont = end_part(part_kind_, std::move(part_more_));
        }
        in_part_ = false;
    } else if (type == "message_delta") {
        if (yyjson_val* usage = yyjson_obj_get(root, "usage")) cont = emit_usage(usage);
        yyjson_val* delta = yyjson_obj_get(root, "delta");
        std::string sr = json_str_or(delta, "stop_reason");
        if (cont && !sr.empty()) {
            done_emitted_ = true;
            if (sr == "refusal") {
                yyjson_val* details = yyjson_obj_get(delta, "stop_details");
                const std::string category = json_str_or(details, "category");
                cont = emit(prov_refused_event(
                    sr, "The model declined to answer" + (category.empty() ? "" : " (" + category + ")"),
                    json_str_or(details, "explanation")));
            } else {
                StreamEvent done;
                done.kind = StreamEventKind::Done;
                done.stop_reason = sr;
                cont = emit(done);
            }
        }
    } else if (type == "message_stop") {
        if (!done_emitted_) {
            done_emitted_ = true;
            StreamEvent done;
            done.kind = StreamEventKind::Done;
            cont = emit(done);
        }
    } else if (type == "error") {
        yyjson_val* err = yyjson_obj_get(root, "error");
        StreamEvent e;
        e.kind = StreamEventKind::Error;
        e.text = json_str_or(err, "message");
        if (e.text.empty()) e.text = ev.data;
        cont = emit(e);
    }

    yyjson_doc_free(doc);
    return cont;
}

bool ProviderStreamDecoder::handle_openai_chat(const SseEvent& ev) {
    if (ev.data.empty()) return true;
    if (ev.data == "[DONE]") {
        if (active_tool_) {
            StreamEvent end_ev;
            end_ev.kind = StreamEventKind::ToolCallEnd;
            end_ev.tool_id = active_tool_id_;
            end_ev.tool_name = active_tool_name_;
            active_tool_ = false;
            emit(end_ev);
        }
        if (!done_emitted_) {
            done_emitted_ = true;
            StreamEvent done;
            done.kind = StreamEventKind::Done;
            return emit(done);
        }
        return true;
    }

    yyjson_doc* doc = prov_read_event(ev.data);
    if (!doc) return true;
    yyjson_val* root = yyjson_doc_get_root(doc);
    bool cont = true;

    if (yyjson_val* err = yyjson_obj_get(root, "error"); yyjson_is_obj(err)) {
        StreamEvent e;
        e.kind = StreamEventKind::Error;
        e.text = json_str_or(err, "message");
        if (e.text.empty()) e.text = ev.data;
        cont = emit(e);
        yyjson_doc_free(doc);
        return cont;
    }

    if (yyjson_val* choices = yyjson_obj_get(root, "choices"); yyjson_is_arr(choices)) {
        yyjson_val* c0 = yyjson_arr_get_first(choices);
        if (c0) {
            yyjson_val* delta = yyjson_obj_get(c0, "delta");
            if (delta) {
                std::string reasoning = json_str_or(delta, "reasoning_content");
                if (reasoning.empty()) reasoning = json_str_or(delta, "reasoning");
                if (reasoning.empty()) reasoning = json_str_or(delta, "reasoning_text");
                if (!reasoning.empty()) {
                    StreamEvent r;
                    r.kind = StreamEventKind::ReasoningDelta;
                    r.text = std::move(reasoning);
                    cont = emit(r);
                }

                std::string opaque = json_str_or(delta, "reasoning_opaque");
                if (cont && !opaque.empty() && !saw_reasoning_opaque_) {
                    saw_reasoning_opaque_ = true;
                    StreamEvent sig;
                    sig.kind = StreamEventKind::ThinkingSignatureDelta;
                    sig.text = std::move(opaque);
                    cont = emit(sig);
                }

                std::string content = json_str_or(delta, "content");
                if (std::string refusal = json_str_or(delta, "refusal"); !refusal.empty()) {
                    declined_ = true;
                    content += refusal;
                }
                if (cont && !content.empty()) {
                    StreamEvent t;
                    t.kind = StreamEventKind::TextDelta;
                    t.text = std::move(content);
                    cont = emit(t);
                }

                if (cont) {
                    yyjson_val* tcs = yyjson_obj_get(delta, "tool_calls");
                    if (yyjson_is_arr(tcs)) {
                        size_t idx = 0, max = 0;
                        yyjson_val* tc = nullptr;
                        yyjson_arr_foreach(tcs, idx, max, tc) {
                            std::string tid = json_str_or(tc, "id");
                            yyjson_val* fn = yyjson_obj_get(tc, "function");
                            std::string fname = json_str_or(fn, "name");
                            std::string args = json_str_or(fn, "arguments");
                            if (!tid.empty() || !fname.empty()) {
                                if (active_tool_) {
                                    StreamEvent end_ev;
                                    end_ev.kind = StreamEventKind::ToolCallEnd;
                                    end_ev.tool_id = active_tool_id_;
                                    end_ev.tool_name = active_tool_name_;
                                    cont = emit(end_ev);
                                }
                                active_tool_ = true;
                                if (!tid.empty()) active_tool_id_ = tid;
                                if (!fname.empty()) active_tool_name_ = fname;
                                StreamEvent st;
                                st.kind = StreamEventKind::ToolCallStart;
                                st.tool_id = active_tool_id_;
                                st.tool_name = active_tool_name_;
                                if (cont) cont = emit(st);
                            }
                            if (cont && !args.empty()) {
                                StreamEvent ad;
                                ad.kind = StreamEventKind::ToolCallArgDelta;
                                ad.tool_id = active_tool_id_;
                                ad.tool_name = active_tool_name_;
                                ad.text = std::move(args);
                                cont = emit(ad);
                            }
                        }
                    }
                }
            }

            std::string finish_reason = json_str_or(c0, "finish_reason");
            if (cont && !finish_reason.empty()) {
                if (active_tool_) {
                    StreamEvent end_ev;
                    end_ev.kind = StreamEventKind::ToolCallEnd;
                    end_ev.tool_id = active_tool_id_;
                    end_ev.tool_name = active_tool_name_;
                    active_tool_ = false;
                    cont = emit(end_ev);
                }
                if (cont && !done_emitted_) {
                    done_emitted_ = true;
                    if (finish_reason == "content_filter") {
                        cont = emit(prov_refused_event(finish_reason, "The provider's content filter stopped the answer", ""));
                    } else {
                        StreamEvent done;
                        done.kind = StreamEventKind::Done;
                        done.stop_reason = declined_ ? kDeclinedStop : std::move(finish_reason);
                        cont = emit(done);
                    }
                }
            }
        }
    }

    if (cont) {
        if (yyjson_val* usage = yyjson_obj_get(root, "usage"); yyjson_is_obj(usage)) {
            StreamEvent u;
            u.kind = StreamEventKind::Usage;
            u.input_tokens = json_i64_or(usage, "prompt_tokens");
            u.output_tokens = json_i64_or(usage, "completion_tokens");
            if (yyjson_val* pd = yyjson_obj_get(usage, "prompt_tokens_details"); yyjson_is_obj(pd)) {
                u.cache_read_tokens = json_i64_or(pd, "cached_tokens");
                u.cache_write_tokens = json_i64_or(pd, "cache_write_tokens");
            }
            cont = emit(u);
        }
    }

    yyjson_doc_free(doc);
    return cont;
}

bool ProviderStreamDecoder::handle_openai_responses(const SseEvent& ev) {
    if (ev.data.empty()) return true;
    yyjson_doc* doc = prov_read_event(ev.data);
    if (!doc) return true;
    yyjson_val* root = yyjson_doc_get_root(doc);
    std::string type = json_str_or(root, "type");
    if (type.empty()) type = ev.event;

    bool cont = true;
    if (type == "response.output_text.delta" || type == "response.refusal.delta") {
        if (type == "response.refusal.delta") declined_ = true;
        StreamEvent d;
        d.kind = StreamEventKind::TextDelta;
        d.text = json_str_or(root, "delta");
        if (!d.text.empty()) cont = emit(d);
    } else if (type == "response.reasoning_summary_text.delta" ||
               type == "response.reasoning_text.delta") {
        StreamEvent d;
        d.kind = StreamEventKind::ReasoningDelta;
        d.text = json_str_or(root, "delta");
        if (!d.text.empty()) cont = emit(d);
    } else if (type == "response.output_item.added") {
        yyjson_val* item = yyjson_obj_get(root, "item");
        if (json_str_or(item, "type") == "function_call") {
            active_tool_ = true;
            active_tool_has_args_ = false;
            active_tool_id_ = json_str_or(item, "call_id");
            if (active_tool_id_.empty()) active_tool_id_ = json_str_or(item, "id");
            active_tool_name_ = json_str_or(item, "name");
            StreamEvent st;
            st.kind = StreamEventKind::ToolCallStart;
            st.tool_id = active_tool_id_;
            st.tool_name = active_tool_name_;
            cont = emit(st);
        }
    } else if (type == "response.function_call_arguments.delta") {
        StreamEvent d;
        d.kind = StreamEventKind::ToolCallArgDelta;
        d.tool_id = active_tool_id_;
        d.tool_name = active_tool_name_;
        d.text = json_str_or(root, "delta");
        if (!d.text.empty()) {
            active_tool_has_args_ = true;
            cont = emit(d);
        }
    } else if (type == "response.function_call_arguments.done") {
        if (active_tool_) {
            if (!active_tool_has_args_) {
                std::string full_args = json_str_or(root, "arguments");
                if (!full_args.empty()) {
                    StreamEvent ad;
                    ad.kind = StreamEventKind::ToolCallArgDelta;
                    ad.tool_id = active_tool_id_;
                    ad.tool_name = active_tool_name_;
                    ad.text = std::move(full_args);
                    active_tool_has_args_ = true;
                    cont = emit(ad);
                }
            }
            if (cont) {
                StreamEvent d;
                d.kind = StreamEventKind::ToolCallEnd;
                d.tool_id = active_tool_id_;
                d.tool_name = active_tool_name_;
                active_tool_ = false;
                active_tool_has_args_ = false;
                cont = emit(d);
            }
        }
    } else if (type == "response.output_item.done") {
        yyjson_val* item = yyjson_obj_get(root, "item");
        std::string itype = json_str_or(item, "type");
        if (itype == "reasoning" && item) {
            size_t rlen = 0;
            char* raw = yyjson_val_write(item, 0, &rlen);
            if (raw) {
                StreamEvent re;
                re.kind = StreamEventKind::ReasoningItem;
                re.text.assign(raw, rlen);
                std::free(raw);
                cont = emit(re) && end_part(ReplyPart::Kind::Reasoning);
            }
        } else if (itype == "message") {
            size_t pi = 0, pmax = 0;
            yyjson_val* part = nullptr;
            yyjson_arr_foreach(yyjson_obj_get(item, "content"), pi, pmax, part) {
                if (declined_ || json_str_or(part, "type") != "refusal") continue;
                declined_ = true;
                StreamEvent d;
                d.kind = StreamEventKind::TextDelta;
                d.text = json_str_or(part, "refusal");
                if (!d.text.empty()) cont = emit(d);
            }
            if (cont) cont = end_part(ReplyPart::Kind::Text, prov_other_fields(nullptr, {}, "phase", json_str_or(item, "phase")));
        } else if (itype == "function_call") {
            if (active_tool_ && !active_tool_has_args_) {
                std::string full_args = json_str_or(item, "arguments");
                if (!full_args.empty()) {
                    StreamEvent ad;
                    ad.kind = StreamEventKind::ToolCallArgDelta;
                    ad.tool_id = active_tool_id_;
                    ad.tool_name = active_tool_name_;
                    ad.text = std::move(full_args);
                    active_tool_has_args_ = true;
                    cont = emit(ad);
                }
            }
            if (cont && active_tool_) {
                StreamEvent d;
                d.kind = StreamEventKind::ToolCallEnd;
                d.tool_id = active_tool_id_;
                d.tool_name = active_tool_name_;
                active_tool_ = false;
                active_tool_has_args_ = false;
                cont = emit(d);
            }
            if (cont) cont = end_part(ReplyPart::Kind::Call);
        } else if (yyjson_is_obj(item)) {
            cont = end_part(ReplyPart::Kind::Other, prov_other_fields(item, {}));
        }
    } else if (type == "response.completed" || type == "response.incomplete") {
        yyjson_val* resp = yyjson_obj_get(root, "response");
        yyjson_val* usage = resp ? yyjson_obj_get(resp, "usage") : nullptr;
        if (usage) {
            StreamEvent u;
            u.kind = StreamEventKind::Usage;
            u.input_tokens = json_i64_or(usage, "input_tokens");
            u.output_tokens = json_i64_or(usage, "output_tokens");
            if (yyjson_val* id = yyjson_obj_get(usage, "input_tokens_details"); yyjson_is_obj(id)) {
                u.cache_read_tokens = json_i64_or(id, "cached_tokens");
                u.cache_write_tokens = json_i64_or(id, "cache_write_tokens");
            }
            cont = emit(u);
        }
        if (cont && !done_emitted_) {
            done_emitted_ = true;
            const std::string reason = json_str_or(yyjson_obj_get(resp, "incomplete_details"), "reason");
            if (reason == "content_filter") {
                cont = emit(prov_refused_event(reason, "The provider's content filter stopped the answer", ""));
            } else if (!reason.empty() && !is_output_limit_stop(reason)) {
                StreamEvent e;
                e.kind = StreamEventKind::Error;
                e.text = "The provider ended the answer early (" + reason + ")";
                cont = emit(e);
            } else {
                StreamEvent done;
                done.kind = StreamEventKind::Done;
                done.stop_reason = !reason.empty() ? reason : declined_ ? kDeclinedStop : json_str_or(resp, "status");
                cont = emit(done);
            }
        }
    } else if (type == "error" || type == "response.failed") {
        std::string message, code;
        for (yyjson_val* err : {root, yyjson_obj_get(root, "error"),
                                yyjson_obj_get(yyjson_obj_get(root, "response"), "error")}) {
            if (message.empty()) message = json_str_or(err, "message");
            if (code.empty()) code = json_str_or(err, "code");
        }
        if (prov_is_policy_code(code)) {
            cont = emit(prov_refused_event(code, "The provider refused the request (" + code + ")", message));
        } else {
            StreamEvent e;
            e.kind = StreamEventKind::Error;
            e.text = message.empty() ? ev.data : message;
            cont = emit(e);
        }
    }

    yyjson_doc_free(doc);
    return cont;
}

bool ProviderStreamDecoder::handle_gemini(const SseEvent& ev) {
    if (ev.data.empty()) return true;
    yyjson_doc* doc = prov_read_event(ev.data);
    if (!doc) return true;
    yyjson_val* root = yyjson_doc_get_root(doc);
    bool cont = true;

    if (yyjson_val* err = yyjson_obj_get(root, "error"); yyjson_is_obj(err)) {
        StreamEvent e;
        e.kind = StreamEventKind::Error;
        e.text = json_str_or(err, "message");
        if (e.text.empty()) e.text = ev.data;
        cont = emit(e);
        yyjson_doc_free(doc);
        return cont;
    }

    // Track latest cumulative usageMetadata on every SSE frame (including trailing metadata-only chunks).
    if (yyjson_val* um = yyjson_obj_get(root, "usageMetadata"); yyjson_is_obj(um)) {
        pending_gemini_in_ = json_i64_or(um, "promptTokenCount");
        int64_t cand_tok = json_i64_or(um, "candidatesTokenCount");
        int64_t thought_tok = json_i64_or(um, "thoughtsTokenCount");
        pending_gemini_out_ = cand_tok + thought_tok;
        pending_gemini_cache_ = json_i64_or(um, "cachedContentTokenCount");
        has_pending_gemini_usage_ = true;
    }

    // Detect prompt-level blocks where Gemini returns promptFeedback without candidates.
    if (yyjson_val* pf = yyjson_obj_get(root, "promptFeedback"); yyjson_is_obj(pf)) {
        std::string block = json_str_or(pf, "blockReason");
        if (!block.empty()) {
            cont = emit(prov_refused_event(block, "Gemini blocked the prompt (" + block + ")",
                                           json_str_or(pf, "blockReasonMessage")));
            yyjson_doc_free(doc);
            return cont;
        }
    }

    if (yyjson_val* cands = yyjson_obj_get(root, "candidates"); yyjson_is_arr(cands)) {
        yyjson_val* c0 = yyjson_arr_get_first(cands);
        if (c0) {
            yyjson_val* content = yyjson_obj_get(c0, "content");
            yyjson_val* parts = content ? yyjson_obj_get(content, "parts") : nullptr;
            if (yyjson_is_arr(parts)) {
                size_t idx = 0, max = 0;
                yyjson_val* p = nullptr;
                yyjson_arr_foreach(parts, idx, max, p) {
                    if (!cont) break;
                    yyjson_val* thought = yyjson_obj_get(p, "thought");
                    bool is_thought = yyjson_is_true(thought);
                    yyjson_val* fc = yyjson_obj_get(p, "functionCall");
                    bool is_fc = yyjson_is_obj(fc);
                    std::string tsig = json_str_or(p, "thoughtSignature");
                    if (tsig.empty()) tsig = json_str_or(p, "thought_signature");

                    // Text comes in pieces. A thought, a call or a part with a signature of its own ends it.
                    if (open_text_ && (is_fc || is_thought || !tsig.empty())) {
                        open_text_ = false;
                        cont = end_part(ReplyPart::Kind::Text);
                    }
                    std::string text = json_str_or(p, "text");
                    if (cont && !text.empty()) {
                        if (!is_thought) open_text_ = true;
                        StreamEvent d;
                        d.kind = is_thought ? StreamEventKind::ReasoningDelta
                                            : StreamEventKind::TextDelta;
                        d.text = std::move(text);
                        cont = emit(d);
                    }
                    // Preserve thoughtSignature attached to text or trailing non-functionCall parts.
                    if (cont && !is_fc && !tsig.empty()) {
                        StreamEvent sig;
                        sig.kind = StreamEventKind::ThinkingSignatureDelta;
                        sig.text = tsig;
                        if (!is_thought) open_text_ = false;
                        cont = emit(sig) && end_part(is_thought ? ReplyPart::Kind::Thinking : ReplyPart::Kind::Text,
                                                     prov_other_fields(nullptr, {}, "thoughtSignature", tsig));
                    }
                    if (cont && is_fc) {
                        std::string fname = json_str_or(fc, "name");
                        std::string fid = json_str_or(fc, "id");
                        if (fid.empty()) fid = generate_id("gcall");
                        StreamEvent st;
                        st.kind = StreamEventKind::ToolCallStart;
                        st.tool_id = fid;
                        st.tool_name = fname;
                        st.thought_signature = std::move(tsig);
                        cont = emit(st);
                        if (cont) {
                            yyjson_val* args = yyjson_obj_get(fc, "args");
                            if (args) {
                                size_t alen = 0;
                                char* raw = yyjson_val_write(args, 0, &alen);
                                if (raw) {
                                    StreamEvent ad;
                                    ad.kind = StreamEventKind::ToolCallArgDelta;
                                    ad.tool_id = fid;
                                    ad.tool_name = fname;
                                    ad.text.assign(raw, alen);
                                    std::free(raw);
                                    cont = emit(ad);
                                }
                            }
                        }
                        if (cont) {
                            StreamEvent en;
                            en.kind = StreamEventKind::ToolCallEnd;
                            en.tool_id = fid;
                            en.tool_name = fname;
                            cont = emit(en) && end_part(ReplyPart::Kind::Call);
                        }
                    }
                }
            }

            std::string finish = json_str_or(c0, "finishReason");
            if (cont && !finish.empty() && !done_emitted_) {
                if (has_pending_gemini_usage_) {
                    StreamEvent u;
                    u.kind = StreamEventKind::Usage;
                    u.input_tokens = pending_gemini_in_;
                    u.output_tokens = pending_gemini_out_;
                    u.cache_read_tokens = pending_gemini_cache_;
                    gemini_usage_emitted_ = true;
                    emitted_gemini_in_ = pending_gemini_in_;
                    emitted_gemini_out_ = pending_gemini_out_;
                    emitted_gemini_cache_ = pending_gemini_cache_;
                    cont = emit(u);
                }
                // These end an answer. After the last two, run_turn asks for the tool call again.
                const bool ends_answer = finish == "STOP" || finish == "FINISH_REASON_UNSPECIFIED" ||
                                         is_output_limit_stop(finish) || finish == "MALFORMED_FUNCTION_CALL" ||
                                         finish == "UNEXPECTED_TOOL_CALL";
                // These are about the content (aistudio.google.com/api-reference/generate-content).
                const bool about_content = finish == "SAFETY" || finish == "RECITATION" || finish == "BLOCKLIST" ||
                                           finish == "PROHIBITED_CONTENT" || finish == "SPII" ||
                                           finish == "LANGUAGE" || finish == "ESCALATION";
                if (cont && !ends_answer) {
                    done_emitted_ = true;
                    StreamEvent e = prov_refused_event(finish, "Gemini stopped the answer (" + finish + ")",
                                                       json_str_or(c0, "finishMessage"));
                    if (!about_content) e.stop_reason.clear();
                    cont = emit(e);
                } else if (cont) {
                    done_emitted_ = true;
                    StreamEvent done;
                    done.kind = StreamEventKind::Done;
                    done.stop_reason = std::move(finish);
                    cont = emit(done);
                }
            }
        }
    }

    yyjson_doc_free(doc);
    return cont;
}

bool is_prompt_too_long(int http_status, const std::string& message) {
    if (http_status == 413) return true;
    if (http_status != 0 && http_status != 400 && http_status != 422) return false;
    const std::string text = to_lower(message);
    for (const char* words : {
             "prompt is too long", "exceed context limit",                               // Anthropic
             "context_length_exceeded", "exceeds the context window",                    // OpenAI
             "maximum context length",                                                   // most servers with OpenAI's API
             "exceeds the maximum number of tokens",                                     // Gemini
             "model_max_prompt_tokens_exceeded",                                         // Copilot
             "input is too long",                                                        // Bedrock
             "exceed_context_size", "available context size", "than the context length",  // llama.cpp, LM Studio
             "maximum prompt length", "model token limit",                               // xAI, Kimi
             "prompt exceeds max length", "context window exceeds limit"}) {             // Z.ai, MiniMax
        if (text.find(words) != std::string::npos) return true;
    }
    return false;
}

bool is_order_refused(const std::string& message) {
    std::string text = to_lower(message);
    for (size_t at; (at = text.find("\\u0027")) != std::string::npos;) text.replace(at, 6, "'");  // JSON that .NET has written
    // The chat templates of many models. Mistral's leave out tool calls and their results before they look at the order, so
    // a prompt behind a result is the second one in a row for them.
    return text.find("conversation roles must alternate") != std::string::npos ||
           text.find("unexpected role 'user' after role 'tool'") != std::string::npos;  // Mistral's own servers
}

std::string explain_model_error(const CompletionRequest& req, int http_status, const std::string& body,
                                std::string_view today) {
    yyjson_doc* doc = prov_read_event(body);
    yyjson_val* root = doc ? yyjson_doc_get_root(doc) : nullptr;
    if (yyjson_is_arr(root)) root = yyjson_arr_get_first(root);
    yyjson_val* err = yyjson_obj_get(root, "error");
    const std::string message = to_lower(json_str_or(err, "message"));
    const std::string type = json_str_or(err, "type");
    std::string code = json_str_or(err, "code");
    if (code.empty()) code = json_str_or(err, "status");  // Gemini, whose code is a number
    if (doc) yyjson_doc_free(doc);

    const std::string how = " (--model, /model, or \"model\" in config.json)";
    if (http_status == 400 && req.provider == ProviderKind::Anthropic && model_family(req.model) == ModelFamily::Claude &&
        message.find("data retention") != std::string::npos) {
        return req.model + " needs an organization with 30-day data retention; turn that on in the Claude "
               "Console, or use claude-sonnet-5-6, which doesn't need it" + how + ".";
    }

    // A wrong base URL also gives a 404, so it has to be about the model.
    const bool unknown_model =
        code == "model_not_found" || code == "model_not_supported" ||
        (http_status == 404 && (type == "not_found_error" || code == "NOT_FOUND" || code == "not_found") &&
         (message.find("model") != std::string::npos ||
          (req.provider == ProviderKind::Anthropic && is_official_address(req.provider, req.base_url))));
    if (unknown_model) {
        const std::string provider = req.provider_name.empty() ? provider_kind_name(req.provider) : req.provider_name;
        if (const RetiredModel* retired = retired_model(req.model, today)) {
            return req.model + " was shut down on " + std::string(retired->date) + "; use " +
                   std::string(retired->replacement) + " instead" + how + ".";
        }
        const ModelFamily family = !is_official_address(req.provider, req.base_url) ? ModelFamily::Other
                                   : req.provider == ProviderKind::Anthropic        ? ModelFamily::Claude
                                   : req.provider == ProviderKind::Gemini           ? ModelFamily::Gemini
                                                                                    : ModelFamily::OpenAI;
        std::string similar;
        for (const auto& name : similar_models(provider, family, req.model, today)) similar += (similar.empty() ? " Similar ones: " : ", ") + name;
        return "The provider \"" + provider + "\" has no model \"" + req.model + "\" for this key; choose one that `proteus models " +
               provider + "` lists" + how + "." + similar + (similar.empty() ? "" : ".");
    }

    if (http_status == 400 && req.provider == ProviderKind::OpenAIChat && !req.tools.empty() &&
        is_official_address(req.provider, req.base_url) && prov_model_facts(req).chat_tools != ChatTools::Yes &&
        message.find("responses") != std::string::npos) {
        return req.model + " can use tools only through OpenAI's Responses API; remove --api-mode chat, or "
               "\"api_mode\": \"chat\" from config.json.";
    }
    return "";
}

// YYYY-MM-DD
static std::string prov_utc_today() {
    const time_t now = static_cast<time_t>(unix_now_sec());
    struct tm t {};
    gmtime_r(&now, &t);
    char buf[40];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d", t.tm_year + 1900, t.tm_mon + 1, t.tm_mday);
    return buf;
}

Status stream_completion(const HttpClient& http,
                         const CompletionRequest& req,
                         const StreamEventCallback& cb) {
    if (req.key_source.kind == KeySource::Kind::Missing && req.auth_kind != ProviderAuthKind::GitHubCopilot) {
        return Status::Err(missing_key_error(req.provider_name, req.key_source), kErrLasting);
    }
    CompletionRequest effective = req;
    // Nothing may arrive for minutes while a model thinks. OpenAI's own client waits for five.
    const int patience_ms = effective.provider == ProviderKind::OpenAIResponses ? 300000
                            : effective.provider == ProviderKind::Gemini ||
                                      model_family(effective.model) == ModelFamily::Gemini
                                ? 180000
                                : 0;
    effective.timeout_ms = std::max(effective.timeout_ms, patience_ms);

    std::string aws_region;
    std::string aws_service;
    RetryPlan retries(effective.max_retries, effective.retry, effective.on_pause, effective.should_cancel);
    const auto use_copilot_token = [&]() {
        while (true) {
            auto tok = resolve_copilot_token(http, effective.store, req.api_key,
                                             effective.enterprise_domain,
                                             effective.insecure_skip_verify,
                                             effective.should_cancel);
            if (!tok.ok()) {
                const bool cancelled = effective.should_cancel && effective.should_cancel();
                if (!cancelled && retries.wait_for_next(read_connection_failure(*tok.error))) continue;
                return Status::Err(std::move(*tok.error));
            }
            effective.api_key = tok.value->access_token;
            if (effective.base_url.empty()) {
                effective.base_url = copilot_base_url_from_token(tok.value->access_token,
                                                                 tok.value->enterprise_domain);
            }
            return Status::Ok();
        }
    };
    if (effective.auth_kind == ProviderAuthKind::GitHubCopilot) {
        if (Status st = use_copilot_token(); !st.ok()) return st;
        effective.omit_v1_prefix = true;
        effective.anthropic_bearer_auth = true;
        effective.add_copilot_headers = true;
    } else if (effective.auth_kind == ProviderAuthKind::AwsSigV4) {
        aws_region = resolve_aws_region(effective.aws_region, effective.aws_profile);
        aws_service = effective.aws_service.empty() ? "bedrock-mantle" : effective.aws_service;
        if (effective.base_url.empty()) {
            effective.base_url = "https://bedrock-mantle." + aws_region + ".api.aws/openai/v1";
        }
    }

    auto http_req = build_provider_http_request(effective);
    if (!http_req.ok()) {
        return Status::Err(http_req.error->message);
    }
    std::map<std::string, std::string> own_names;  // of the tools that the API knows by another one
    for (const auto& tool : req.tools) {
        if (const std::string sent = provider_tool_name(tool.name); sent != tool.name) own_names.try_emplace(sent, tool.name);
    }

    const auto refused = [&]() {
        RefusedRequest request;
        request.provider = req.provider_name.empty() ? provider_kind_name(req.provider) : req.provider_name;
        request.api = req.provider;
        request.auth = req.auth_kind;
        request.base_url = req.base_url;
        request.url = http_req.value->url;
        request.key = req.key_source;
        request.has_key = !effective.api_key.empty();
        return request;
    };

    int gemini_compat_retries = 0;
    while (true) {
        if (effective.should_cancel && effective.should_cancel()) {
            return Status::Ok();
        }
        if (effective.auth_kind == ProviderAuthKind::GitHubCopilot) {
            // It is cached, but it can run out while the request waits for a busy provider.
            const std::string last_token = effective.api_key;
            if (Status st = use_copilot_token(); !st.ok()) return st;
            if (effective.api_key != last_token) {
                http_req = build_provider_http_request(effective);
                if (!http_req.ok()) return Status::Err(http_req.error->message);
            }
        }
        HttpRequest attempt_req = *http_req.value;
        attempt_req.should_cancel = effective.should_cancel;
        if (effective.auth_kind == ProviderAuthKind::AwsSigV4 && effective.api_key.empty()) {
            auto creds = resolve_aws_credentials(effective.aws_profile);
            if (!creds.ok()) {
                return Status::Err(creds.error->message);
            }
            auto sign_st = sign_aws_sigv4(attempt_req, *creds.value, aws_region, aws_service);
            if (!sign_st.ok()) {
                return Status::Err(sign_st.error->message);
            }
        }

        // Events wait here until there is something to show: a retry would report them again.
        std::vector<StreamEvent> held;
        bool shown = false;
        bool user_cancelled = false;
        auto deliver = [&](const StreamEvent& ev) {
            const auto tool = own_names.find(ev.tool_name);
            StreamEvent named = tool == own_names.end() ? StreamEvent{} : ev;
            if (tool != own_names.end()) named.tool_name = tool->second;
            bool cont = cb ? cb(tool == own_names.end() ? ev : named) : true;
            if (!cont) user_cancelled = true;
            return cont;
        };
        auto deliver_held = [&]() {
            for (const auto& ev : held) {
                if (!deliver(ev)) return false;
            }
            held.clear();
            return true;
        };
        const auto hold_or_deliver = [&](const StreamEvent& ev) {
            const bool visible = ev.kind == StreamEventKind::TextDelta ||
                                 ev.kind == StreamEventKind::ReasoningDelta ||
                                 ev.kind == StreamEventKind::ToolCallStart;
            if (!shown && (!visible || effective.hold_events)) {
                held.push_back(ev);
                return true;
            }
            shown = true;
            return deliver_held() && deliver(ev);
        };
        ProviderStreamDecoder decoder(effective.provider, [&](const StreamEvent& ev) {
            if (ev.kind != StreamEventKind::Error) return hold_or_deliver(ev);
            StreamEvent error = ev;
            error.text = hide_keys(ev.text, attempt_req);
            return hold_or_deliver(error);
        });

        int status_code = 0;
        std::string status_text;
        std::map<std::string, std::string> headers;
        std::string content_type;
        std::string err_body;

        auto meta_res = http.request_stream(
            attempt_req,
            [&](const HttpResponseMeta& meta) {
                if (effective.should_cancel && effective.should_cancel()) {
                    user_cancelled = true;
                    return false;
                }
                status_code = meta.status_code;
                status_text = meta.status_text;
                headers = meta.headers;
                content_type = to_lower(meta.get_header("content-type"));
                return true;
            },
            [&](std::string_view chunk) {
                if (effective.should_cancel && effective.should_cancel()) {
                    user_cancelled = true;
                    return false;
                }
                if ((status_code < 200 || status_code >= 300 || !decoder.saw_event()) &&
                    err_body.size() < 8192) {
                    err_body.append(chunk);
                }
                return status_code < 200 || status_code >= 300 || decoder.feed(chunk);
            });

        if (user_cancelled || (effective.should_cancel && effective.should_cancel())) {
            return Status::Ok();
        }

        // Waits until the request can be sent again. A reply that was shown in part isn't asked for again.
        auto again = [&](const RequestFailure& failure) { return !shown && retries.wait_for_next(failure); };
        if (status_code >= 200 && status_code < 300) {
            if (decoder.finish() && decoder.ended()) {
                if (!decoder.error_json().empty()) {
                    const std::string said = hide_keys(decoder.error_json(), attempt_req);
                    const RequestFailure failure = read_stream_failure(said);
                    if (again(failure)) continue;
                    const std::string& gave_up = retries.gave_up();
                    if (!gave_up.empty() || failure.cause != RequestFailure::Cause::Other) {
                        if (gave_up.empty()) (void)deliver_held();
                        return Status::Err(provider_error(refused(), failure, 0, answer_text(0, "", said), gave_up));
                    }
                }
                (void)deliver_held();
                return Status::Ok();
            }
            if (user_cancelled) return Status::Ok();
            if (meta_res.ok() && !decoder.saw_event() && !trim(err_body).empty() &&
                content_type.find("text/event-stream") == std::string::npos) {
                // For example the login page of a proxy. Asking again won't help.
                std::string start = to_valid_utf8(trim(hide_keys(err_body, attempt_req)));
                if (start.size() > 300) start = std::string(utf8_prefix(start, 300)) + "...";
                return Status::Err("HTTP " + std::to_string(status_code) + ", but the answer isn't from a "
                                   "model (content type: " + (content_type.empty() ? "none" : content_type) +
                                   "). Check the base URL and any proxy. It starts with: " + start);
            }
            std::string msg = "The connection ended before the reply was complete";
            if (!meta_res.ok() && meta_res.error->code != kErrConnectionLost) {
                msg += " (" + meta_res.error->message + ")";  // for example a timeout
            }
            if (again({RequestFailure::Kind::Lost, 0, msg})) continue;
            return Status::Err(std::move(msg), kErrConnectionLost);
        }
        if (!meta_res.ok() && status_code == 0) {
            if (again(read_connection_failure(*meta_res.error))) continue;
            return Status::Err(meta_res.error->message, meta_res.error->code);
        }
        if (status_code < 200 || status_code >= 300) {
            // OpenAI may refuse reasoning summaries to an organization that it hasn't verified.
            if (effective.provider == ProviderKind::OpenAIResponses && status_code == 400 &&
                !effective.omit_reasoning_summary && http_req.value->body.find("\"summary\":\"auto\"") != std::string::npos &&
                to_lower(err_body).find("summar") != std::string::npos) {
                effective.omit_reasoning_summary = true;
                auto next_req = build_provider_http_request(effective);
                if (next_req.ok()) {
                    http_req = std::move(next_req);
                    continue;
                }
            }
            // Automatic compatibility fallback for Gemini 400 errors (unsupported thinkingLevel or legacy proxy).
            if (effective.provider == ProviderKind::Gemini && status_code == 400 &&
                gemini_compat_retries < 2) {
                std::string low_err = to_lower(err_body);
                bool rebuilt = false;
                if (low_err.find("thinking level") != std::string::npos ||
                    low_err.find("thinkinglevel") != std::string::npos ||
                    low_err.find("thinking_level") != std::string::npos) {
                    std::string eff = to_lower(trim(effective.reasoning_effort));
                    if (eff == "max" || eff == "xhigh") effective.reasoning_effort = "high";
                    else if (eff == "off" || eff == "minimal") effective.reasoning_effort = "low";
                    else effective.reasoning_effort.clear();
                    rebuilt = true;
                } else if (!effective.gemini_compat_mode &&
                           (low_err.find("validated") != std::string::npos ||
                            low_err.find("parametersjsonschema") != std::string::npos ||
                            low_err.find("toolconfig") != std::string::npos ||
                            low_err.find("unknown name \"id\"") != std::string::npos)) {
                    effective.gemini_compat_mode = true;
                    rebuilt = true;
                }
                if (rebuilt) {
                    auto next_req = build_provider_http_request(effective);
                    if (next_req.ok()) {
                        http_req = std::move(next_req);
                        ++gemini_compat_retries;
                        continue;
                    }
                }
            }
            err_body = hide_keys(err_body, attempt_req);
            const RequestFailure failure = read_http_failure(status_code, headers, err_body, unix_now_sec());
            if (again(failure)) continue;
            const std::string answer = answer_text(status_code, hide_keys(status_text, attempt_req), err_body);
            if (retries.gave_up().empty()) {
                if (yyjson_doc* doc = prov_read_event(err_body)) {
                    yyjson_val* err = yyjson_obj_get(yyjson_doc_get_root(doc), "error");
                    const std::string code = json_str_or(err, "code");
                    const std::string message = json_str_or(err, "message");
                    yyjson_doc_free(doc);
                    if (prov_is_policy_code(code)) {
                        if (cb) (void)cb(prov_refused_event(code, "The provider refused the request (" + code + ")", message));
                        return Status::Ok();
                    }
                }
                if (std::string msg = explain_model_error(effective, status_code, err_body, prov_utc_today()); !msg.empty()) {
                    return Status::Err(Error{std::move(msg), status_code, answer});
                }
            }
            return Status::Err(provider_error(refused(), failure, status_code, answer, retries.gave_up()));
        }
    }
}

std::string format_stream_event_jsonl(const StreamEvent& ev) {
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);

    const char* type = "unknown";
    switch (ev.kind) {
        case StreamEventKind::TextDelta:              type = "text_delta"; break;
        case StreamEventKind::ReasoningDelta:         type = "reasoning_delta"; break;
        case StreamEventKind::ThinkingSignatureDelta: type = "thinking_signature_delta"; break;
        case StreamEventKind::ReasoningItem:          type = "reasoning_item"; break;
        case StreamEventKind::ToolCallStart:          type = "tool_call_start"; break;
        case StreamEventKind::ToolCallArgDelta:       type = "tool_call_arg_delta"; break;
        case StreamEventKind::ToolCallEnd:            type = "tool_call_end"; break;
        case StreamEventKind::PartEnd:                type = "part_end"; break;
        case StreamEventKind::Usage:                  type = "usage"; break;
        case StreamEventKind::Done:                   type = "done"; break;
        case StreamEventKind::Error:                  type = "error"; break;
    }
    yyjson_mut_obj_add_str(doc, root, "type", type);
    if (!ev.text.empty()) yyjson_mut_obj_add_str(doc, root, "text", ev.text.c_str());
    if (!ev.tool_id.empty()) yyjson_mut_obj_add_str(doc, root, "tool_id", ev.tool_id.c_str());
    if (!ev.tool_name.empty()) yyjson_mut_obj_add_str(doc, root, "tool_name", ev.tool_name.c_str());
    if (!ev.stop_reason.empty())
        yyjson_mut_obj_add_str(doc, root, "stop_reason", ev.stop_reason.c_str());
    if (ev.kind == StreamEventKind::Usage) {
        yyjson_mut_obj_add_int(doc, root, "input_tokens", ev.input_tokens);
        yyjson_mut_obj_add_int(doc, root, "output_tokens", ev.output_tokens);
        if (ev.cache_read_tokens > 0) {
            yyjson_mut_obj_add_int(doc, root, "cache_read_tokens", ev.cache_read_tokens);
        }
        if (ev.cache_write_tokens > 0) {
            yyjson_mut_obj_add_int(doc, root, "cache_write_tokens", ev.cache_write_tokens);
        }
    }

    std::string out = serialize_mut_doc(doc);
    yyjson_mut_doc_free(doc);
    return out;
}

}  // namespace proteus
