#include "llm/error_text.hpp"

#include "core/utf8.hpp"
#include "security/permissions.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <utility>
#include <vector>

namespace proteus {

namespace {

using ErrorCause = RequestFailure::Cause;

constexpr const char* kErrorLater = " Try again later, or use another model (--model or /model).";
constexpr const char* kErrorOtherProvider = ", or use another provider (--provider or /provider).";

// " (HTTP 403: Forbidden)", or nothing if the provider has said nothing.
std::string error_words(const RequestFailure& failure) {
    std::string out;
    if (!failure.detail.empty()) out.append(" (").append(failure.detail).append(")");
    return out;
}

// The key that the request had, for the middle of a sentence. Empty if it had none.
std::string error_key(const RefusedRequest& request) {
    using Kind = KeySource::Kind;
    switch (request.key.kind) {
        case Kind::Settings:
        case Kind::Environment: return "the key from " + request.key.from;
        case Kind::Login: return "your login";
        case Kind::OtherProgram: return "the login of another program";
        case Kind::AwsProfile: return "the AWS profile \"" + request.key.from + "\"";
        case Kind::Unknown:
        case Kind::Missing: break;
    }
    if (request.has_key) return "the key";
    return request.auth == ProviderAuthKind::AwsSigV4 ? "your AWS credentials" : "";
}

// What to do about a key that the provider doesn't accept, or about one that is missing. `words` may be empty.
std::string error_wrong_key(const RefusedRequest& request, const std::string& key, const std::string& words, bool official) {
    using Kind = KeySource::Kind;
    const Kind kind = request.key.kind;
    if (key.empty()) {
        if (request.key.from.empty()) {
            return "wants a key; give it one with --api-key, or name a variable that has it as \"api_key_env\" in config.json.";
        }
        return "wants a key; set " + request.key.from + ", and start Proteus again.";
    }
    std::string text = "doesn't accept " + key + words + "; ";
    if (kind == Kind::Login || kind == Kind::OtherProgram) return text + "log in again with `proteus auth copilot`.";
    if (request.auth == ProviderAuthKind::AwsSigV4 && kind != Kind::Settings && kind != Kind::Environment) {
        const auto is_set = [](const char* variable) {
            const char* value = std::getenv(variable);
            return value && *value;
        };
        if (kind != Kind::AwsProfile && is_set("AWS_ACCESS_KEY_ID") && is_set("AWS_SECRET_ACCESS_KEY")) {
            return text + "check AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and AWS_SESSION_TOKEN, or set AWS_BEARER_TOKEN_BEDROCK.";
        }
        return text + "log in again with `aws sso login" + (kind == Kind::AwsProfile ? " --profile " + request.key.from : "") +
               "`, or set AWS_BEARER_TOKEN_BEDROCK.";
    }
    if (official) return text + "check it, or create a new one at " + provider_pages(request.api).keys + ", and start Proteus again.";
    return text + "check it, and start Proteus again.";
}

// An address without a password and without its query, which can hold a key.
std::string error_address(std::string url) {
    url = url.substr(0, url.find('?'));
    const size_t host = url.find("://") == std::string::npos ? 0 : url.find("://") + 3;
    const size_t at = url.substr(0, url.find('/', host)).rfind('@');
    if (at != std::string::npos && at > host) url.erase(host, at + 1 - host);
    return url;
}

// Whether a word shows a part of the key. A provider often leaves only its first and last characters: "sk-pr***4x7Q".
bool error_shows_key(std::string_view word, std::string_view key) {
    // An ordinary word at the beginning of a key says nothing about it, such as "bedrock". It can also be the whole key, if
    // somebody has made one up for a server that needs none: "ollama" or "EMPTY".
    const auto ordinary = [](std::string_view text) {
        if (text.empty() || text.size() >= 12) return false;
        const auto all = [rest = text.substr(1)](int (*is)(int)) {
            return std::all_of(rest.begin(), rest.end(), [is](unsigned char c) { return is(c) || c == '-' || c == '_'; });
        };
        return std::isalpha(static_cast<unsigned char>(text[0])) && (all(std::islower) || all(std::isupper));
    };
    if (word == key) return !ordinary(word);
    if (key.size() < 8) return false;
    if (word.find(key) != std::string_view::npos) return true;
    size_t front = 0, back = 0;
    const size_t both = std::min(word.size(), key.size());
    while (front < both && word[front] == key[front]) ++front;
    while (back < both && word[word.size() - 1 - back] == key[key.size() - 1 - back]) ++back;
    const bool masked = word.find('*') != std::string_view::npos || word.find("..") != std::string_view::npos ||
                        std::any_of(word.begin(), word.end(), [](unsigned char c) { return c >= 0x80; });
    if (masked) return front >= 3 || back >= 3;
    return word.size() >= 4 && (back == word.size() || (front == word.size() && !ordinary(word)));
}

}  // namespace

const ProviderPages& provider_pages(ProviderKind api) {
    static constexpr ProviderPages kPages[] = {
        {ProviderKind::Anthropic, "ANTHROPIC_API_KEY", "https://platform.claude.com/keys/api-keys", "https://platform.claude.com/spending/billing"},
        {ProviderKind::Gemini, "GEMINI_API_KEY", "https://aistudio.google.com/api-keys", "https://aistudio.google.com/billing"},
        {ProviderKind::OpenAIChat, "OPENAI_API_KEY", "https://platform.openai.com/api-keys", "https://platform.openai.com/settings/organization/billing"},
    };
    for (const ProviderPages& pages : kPages) {
        if (pages.api == api) return pages;
    }
    return kPages[2];  // the Responses API is OpenAI's, too
}

std::string answer_text(int status, const std::string& status_text, const std::string& body) {
    std::string text;
    if (status != 0) text = "HTTP " + std::to_string(status) + (status_text.empty() ? "" : " " + status_text);
    if (const std::string words = trim(body); !words.empty()) text += (text.empty() ? "" : ": ") + words;
    return sanitize_terminal_preview(to_valid_utf8(std::move(text)));
}

Error provider_error(const RefusedRequest& request, const RequestFailure& failure, int status, std::string answer,
                     const std::string& gave_up) {
    Error error{"", status != 0 ? status : -1, std::move(answer)};
    if (!gave_up.empty()) {
        error.message = gave_up + kErrorLater;
        return error;
    }
    const std::string key = error_key(request);
    const std::string words = error_words(failure);
    const bool official = request.auth == ProviderAuthKind::ApiKey && is_official_address(request.api, request.base_url);
    const bool copilot = request.auth == ProviderAuthKind::GitHubCopilot;
    std::string text;
    switch (failure.cause) {
        case ErrorCause::WrongKey: text = error_wrong_key(request, key, "", official); break;
        case ErrorCause::KeyRefused: text = error_wrong_key(request, key, words, official); break;
        case ErrorCause::NoAccess:
            text = "denies access" + (key.empty() ? "" : " with " + key) + words + "; check your account there" + kErrorOtherProvider;
            break;
        case ErrorCause::NoCredit:
            text = "has no credit or quota left" + (key.empty() ? "" : " for " + key) + words + "; " +
                   (official  ? std::string("see ") + provider_pages(request.api).billing
                    : copilot ? std::string("see https://github.com/settings/copilot")
                              : std::string("check your account there")) +
                   kErrorOtherProvider;
            break;
        case ErrorCause::NoQuota:
            text = "has no quota for this model" + (key.empty() ? "" : " with " + key) + words + "; " +
                   (official ? std::string("see ") + provider_pages(request.api).billing : std::string("check your account there")) +
                   ", or use another model (--model or /model).";
            break;
        case ErrorCause::NoQuotaToday:
            text = "accepts no more requests for this model today" + words + "; try again tomorrow, or use another model (--model or /model).";
            break;
        case ErrorCause::RateLimit: text = "gets too many requests from you" + words + "." + kErrorLater; break;
        case ErrorCause::Busy: text = "is busy" + words + "." + kErrorLater; break;
        case ErrorCause::Error: text = "had an error" + words + "." + kErrorLater; break;
        case ErrorCause::Other:
            if ((status == 404 || status == 405) && !request.base_url.empty()) {
                text = "has nothing at " + error_address(request.url) + words +
                       "; check the base URL (--base-url, or \"base_url\" in config.json).";
            } else {
                text = "refused the request" + words + ".";
            }
            break;
    }
    error.message = "The provider \"" + request.provider + "\" " + text;
    return error;
}

Error copilot_login_error(const RequestFailure& failure, int status, std::string answer, bool given) {
    const std::string words = error_words(failure);
    const bool too_many = failure.cause == ErrorCause::RateLimit;
    std::string text;
    if (too_many || failure.cause == ErrorCause::Busy || failure.cause == ErrorCause::Error) {
        text = too_many ? "GitHub gets too many requests from you" : "GitHub had an error";
        text.append(words).append(". Try again later").append(kErrorOtherProvider);
        return {std::move(text), -1, std::move(answer)};
    }
    if (status == 401) {
        text = given ? "GitHub doesn't accept the token that is set for Copilot; set another COPILOT_GITHUB_TOKEN, or remove it and log in "
                       "with `proteus auth copilot`."
                     : "GitHub doesn't accept your login for Copilot; log in again with `proteus auth copilot`.";
    } else if (status == 403 || status == 404) {
        text = "Your GitHub account has no access to Copilot";
        text.append(words).append("; see https://github.com/settings/copilot, or log in with another account: `proteus auth copilot`.");
    } else {
        text = "GitHub refused the login for Copilot";
        text.append(words).append(".");
    }
    return {std::move(text), kErrLasting, std::move(answer)};
}

std::string hide_keys(std::string_view text, const HttpRequest& request) {
    std::vector<std::string> keys;
    for (const auto& [name, value] : request.headers) {
        const std::string header = to_lower(name);  // "authorization", "x-api-key", "x-amz-security-token", or one from --header
        const auto has = [&header](const char* part) { return header.find(part) != std::string::npos; };
        if (has("cookie")) {  // "theme=dark; session=opaque123"
            for (size_t from = 0; from < value.size();) {
                const size_t to = std::min(value.find(';', from), value.size());
                const std::string cookie = trim(value.substr(from, to - from));
                keys.push_back(cookie.substr(cookie.find('=') + 1));
                from = to + 1;
            }
        } else if (has("auth") || has("key") || has("token") || has("secret")) {
            keys.push_back(value.starts_with("Bearer ") ? value.substr(7) : value);
        }
    }
    const auto in_key = [](unsigned char c) {
        return std::isalnum(c) || c >= 0x80 || std::string_view("-_.*+/=").find(static_cast<char>(c)) != std::string_view::npos;
    };
    std::string out;
    size_t at = 0;
    while (at < text.size()) {
        size_t end = at;
        while (end < text.size() && in_key(static_cast<unsigned char>(text[end]))) ++end;
        std::string_view word = text.substr(at, end - at);
        if (word.ends_with('.')) word.remove_suffix(1);  // the end of the sentence
        // Also "key=sk-pr***4x7Q".
        const std::string_view value = word.substr(word.rfind('=') + 1);
        const bool hide = std::any_of(keys.begin(), keys.end(), [&](const std::string& key) {
            return !word.empty() && (error_shows_key(word, key) || (!value.empty() && error_shows_key(value, key)));
        });
        out += hide ? "[hidden]" : word;
        at += word.size();
        if (at < text.size()) out += text[at++];
    }
    return out;
}

std::string error_report(const Error& error) {
    return error.message + (error.details.empty() ? "" : "\nThe provider's answer: " + error.details);
}

}  // namespace proteus
