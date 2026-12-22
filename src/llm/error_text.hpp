// What the user reads when a provider refuses a request: one sentence that says what is wrong and what to do about it.
// The provider's own words stay in Error::details.
#pragma once

#include "llm/provider.hpp"

#include <string>
#include <string_view>

namespace proteus {

// The variable that everybody uses for a provider's key, and the pages where the provider makes keys and takes money.
struct ProviderPages {
    ProviderKind api;
    const char* variable;
    const char* keys;
    const char* billing;
};
const ProviderPages& provider_pages(ProviderKind api);

struct RefusedRequest {
    std::string provider;  // its name in config.json
    ProviderKind api = ProviderKind::OpenAIChat;
    ProviderAuthKind auth = ProviderAuthKind::ApiKey;
    std::string base_url;  // empty unless the user has set one
    std::string url;       // where the request went
    KeySource key;
    bool has_key = false;
};

// All that a provider has said: "HTTP 401 Unauthorized: {...}". The status is 0 for an error inside a reply.
std::string answer_text(int status, const std::string& status_text, const std::string& body);

// `answer` is that text, and `gave_up` is what the retries say about a provider that stays busy.
Error provider_error(const RefusedRequest& request, const RequestFailure& failure, int status, std::string answer,
                     const std::string& gave_up = "");

// The same for GitHub, which gives out the tokens for Copilot. `given` is for a login that the user has set as a token,
// not with `proteus auth copilot`.
Error copilot_login_error(const RequestFailure& failure, int status, std::string answer, bool given);

// Takes the keys of the request out of a text, also if only a few characters of one are left, as in "sk-pr***4x7Q".
std::string hide_keys(std::string_view text, const HttpRequest& request);

// The message with the provider's words below it, for a place that has no key to press for them.
std::string error_report(const Error& error);

}  // namespace proteus
