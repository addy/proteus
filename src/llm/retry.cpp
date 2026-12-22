#include "llm/retry.hpp"

#include "core/utf8.hpp"
#include "llm/provider.hpp"
#include "net/http_client.hpp"
#include "security/permissions.hpp"
#include "store/store.hpp"

#include "yyjson.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <initializer_list>
#include <poll.h>
#include <sys/random.h>

namespace proteus {

namespace {

using RetryKind = RequestFailure::Kind;

std::string retry_text(yyjson_val* object, const char* key) {
    yyjson_val* v = yyjson_obj_get(object, key);
    return yyjson_is_str(v) ? std::string(yyjson_get_str(v), yyjson_get_len(v)) : "";
}

// A number such as "12", "1.5" or "12s", in milliseconds. 0 if it isn't one.
int64_t retry_number_ms(const std::string& text, double unit_ms) {
    char* end = nullptr;
    const double value = std::strtod(text.c_str(), &end);
    if (end == text.c_str() || !(value > 0)) return 0;
    return static_cast<int64_t>(std::min(value * unit_ms, 365.0 * 86400 * 1000));
}

// "Wed, 21 Oct 2026 07:28:00 GMT" as seconds, or 0.
int64_t retry_http_date(const std::string& text) {
    static constexpr char kMonths[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    struct tm t {};
    char month[4] = {};
    const size_t comma = text.find(',');
    if (comma == std::string::npos ||
        std::sscanf(text.c_str() + comma + 1, "%d %3s %d %d:%d:%d", &t.tm_mday, month, &t.tm_year, &t.tm_hour,
                    &t.tm_min, &t.tm_sec) != 6 ||
        t.tm_year < 1970 || t.tm_year > 9999) {
        return 0;
    }
    const char* found = std::strstr(kMonths, month);
    if (std::strlen(month) != 3 || found == nullptr || (found - kMonths) % 3 != 0) return 0;
    t.tm_mon = static_cast<int>(found - kMonths) / 3;
    t.tm_year -= 1900;
    return static_cast<int64_t>(timegm(&t));
}

int64_t retry_wait_ms(const std::map<std::string, std::string>& headers, yyjson_val* error, int64_t now) {
    auto header = [&headers](const char* name) {
        const auto it = headers.find(name);
        return it == headers.end() ? std::string() : trim(it->second);
    };
    if (const int64_t ms = retry_number_ms(header("retry-after-ms"), 1); ms > 0) return ms;
    const std::string after = header("retry-after");
    if (const int64_t ms = retry_number_ms(after, 1000); ms > 0) return ms;
    if (const int64_t at = retry_http_date(after); at > 0) {
        const int64_t sent = retry_http_date(header("date"));  // the provider's clock may differ from ours
        return std::max<int64_t>(0, at - (sent > 0 ? sent : now)) * 1000;
    }
    // Google says it in the answer: {"error":{"details":[{"retryDelay":"12s"}]}}
    size_t i = 0, max = 0;
    yyjson_val* item = nullptr;
    yyjson_arr_foreach(yyjson_obj_get(error, "details"), i, max, item) {
        if (const int64_t ms = retry_number_ms(retry_text(item, "retryDelay"), 1000); ms > 0) return ms;
    }
    return 0;
}

// Whether Google names this reason: {"error":{"details":[{"reason":"API_KEY_INVALID"}]}}
bool retry_has_reason(yyjson_val* error, const char* reason) {
    size_t i = 0, max = 0;
    yyjson_val* item = nullptr;
    yyjson_arr_foreach(yyjson_obj_get(error, "details"), i, max, item) {
        if (retry_text(item, "reason") == reason) return true;
    }
    return false;
}

// Whether Google says that a quota for the whole day is used up.
bool retry_daily_quota(yyjson_val* error) {
    size_t i = 0, max = 0, k = 0, count = 0;
    yyjson_val* item = nullptr;
    yyjson_val* violation = nullptr;
    yyjson_arr_foreach(yyjson_obj_get(error, "details"), i, max, item) {
        yyjson_arr_foreach(yyjson_obj_get(item, "violations"), k, count, violation) {
            if (retry_text(violation, "quotaId").find("PerDay") != std::string::npos) return true;
        }
    }
    return false;
}

// Whether Google says "limit: 0". A free key has no quota at all for some models.
bool retry_limit_is_zero(const std::string& message) {
    constexpr std::string_view kZero = "limit: 0";
    const size_t at = message.find(kZero);
    if (at == std::string::npos) return false;
    std::string_view rest = std::string_view(message).substr(at + kZero.size());
    if (rest.starts_with('.')) rest.remove_prefix(1);  // "limit: 0.5"
    return rest.empty() || !std::isdigit(static_cast<unsigned char>(rest[0]));
}

// The provider's own words, on one line and not too long. They become a part of a sentence, so they have no full stop.
std::string retry_message(std::string_view body, yyjson_val* root, yyjson_val* error) {
    // GitHub has one text for people, and another one in the usual place.
    std::string text = retry_text(yyjson_obj_get(root, "error_details"), "message");
    if (text.empty()) text = retry_text(error, "message");
    if (text.empty()) text = retry_text(root, "error");
    if (text.empty() && root == nullptr && !trim(body).starts_with("<")) text = std::string(body);
    std::string line;
    for (const char c : trim(to_valid_utf8(std::move(text)))) {
        const bool space = c == ' ' || (c >= '\t' && c <= '\r');
        if (!space) line.push_back(c);
        else if (!line.empty() && line.back() != ' ') line.push_back(' ');
    }
    if (line.size() > 200) line = std::string(utf8_prefix(line, 200)) + "…";
    if (line.ends_with('.') && !line.ends_with("..")) line.pop_back();
    return sanitize_terminal_preview(line);
}

// `status` is 0 for an error inside a reply.
RequestFailure retry_read(int status, const std::map<std::string, std::string>& headers, std::string_view body,
                          int64_t now) {
    yyjson_doc* doc = yyjson_read(body.data(), body.size(), YYJSON_READ_ALLOW_INVALID_UNICODE);
    yyjson_val* root = doc ? yyjson_doc_get_root(doc) : nullptr;
    if (yyjson_is_arr(root)) root = yyjson_arr_get_first(root);
    yyjson_val* error = yyjson_obj_get(root, "error");
    if (!yyjson_is_obj(error)) error = yyjson_obj_get(yyjson_obj_get(root, "response"), "error");
    if (!yyjson_is_obj(error)) error = root;

    // Everything that names the kind of the error. Google's `code` is a number, like an HTTP status.
    std::string names;
    for (const char* key : {"type", "code", "status"}) names += to_lower(retry_text(error, key)) + " ";
    names += to_lower(retry_text(yyjson_obj_get(error, "details"), "error_code"));
    auto named = [&names](std::initializer_list<const char*> words) {
        return std::any_of(words.begin(), words.end(),
                           [&names](const char* word) { return names.find(word) != std::string::npos; });
    };
    if (status == 0) {
        yyjson_val* code = yyjson_obj_get(error, "code");
        status = yyjson_is_int(code) ? static_cast<int>(yyjson_get_int(code)) : std::atoi(retry_text(error, "code").c_str());
    }

    RequestFailure failure;
    failure.detail = retry_message(body, root, error);
    const std::string message = to_lower(failure.detail);
    // OpenAI also uses 429 for a single request that is larger than the limit.
    const auto says = [&message](const char* words) { return message.find(words) != std::string::npos; };
    const bool no_credit = status == 402 || named({"quota", "billing", "credit", "spend_limit", "usage_limit"}) ||
                           says("credit balance is too low") || says("insufficient balance");
    const bool refused = says("request too large") || is_order_refused(std::string(body));  // some servers use 500 for it
    const bool rate_limit = status == 429 || named({"rate_limit", "resource_exhausted", "slow_down", "too_many_requests"});
    const bool busy = status == 503 || status == 529 || named({"overloaded", "unavailable"});
    // Also what Cloudflare adds, 520 to 524. After 501 and 505, the same request would fail again.
    const bool server_error = (status >= 500 && status != 501 && status != 505) ||
                              (status == 0 && named({"server_error", "api_error", "internal", "timeout_error"}));
    const bool client_error = status >= 400 && status < 500 && status != 429;
    failure.wait_ms = client_error ? 0 : retry_wait_ms(headers, error, now);

    const auto advice = headers.find("x-should-retry");
    const std::string should_retry = advice == headers.end() ? "" : to_lower(trim(advice->second));
    // Google also names a short wait when the quota of the day is used up.
    const bool daily_quota = retry_daily_quota(error);
    const bool wait_for_tomorrow = daily_quota && failure.wait_ms < 3600 * 1000;
    const bool no_quota = rate_limit && retry_limit_is_zero(retry_text(error, "message"));
    if (no_credit || refused || no_quota || wait_for_tomorrow || should_retry == "false") {
        failure.kind = RetryKind::Lasting;
    } else if (client_error) {
        failure.kind = should_retry == "true" ? RetryKind::Error : RetryKind::Lasting;
    } else if (busy) {
        failure.kind = RetryKind::Busy;
    } else if (rate_limit) {
        failure.kind = RetryKind::RateLimit;
    } else if (server_error || should_retry == "true") {
        failure.kind = RetryKind::Error;
    }

    // Google and others don't use 401 for a wrong key, and OpenAI also uses it for other reasons.
    const bool wrong_key = retry_has_reason(error, "API_KEY_INVALID") || named({"invalid_api_key", "authentication_error"}) ||
                           (says("api key") && (says("invalid") || says("incorrect") || says("not valid") || says("expired") || says("leaked")));
    const bool aws_key = says("security token") || says("request signature");  // too old, or wrong
    // For a key that was leaked, Google says PERMISSION_DENIED.
    const bool no_access = says("member of an organization") || says("ip address") || (named({"permission"}) && !wrong_key && !aws_key);
    using Cause = RequestFailure::Cause;
    failure.cause = refused                              ? Cause::Other
                    : no_quota                           ? Cause::NoQuota
                    : no_credit                          ? Cause::NoCredit
                    : daily_quota                        ? Cause::NoQuotaToday
                    : rate_limit || says("rate limit")   ? Cause::RateLimit
                    : no_access                          ? Cause::NoAccess
                    : wrong_key                          ? Cause::WrongKey
                    : status == 401 || aws_key           ? Cause::KeyRefused
                    : status == 403                      ? Cause::NoAccess
                    : busy                               ? Cause::Busy
                    : server_error                       ? Cause::Error
                                                         : Cause::Other;
    if (doc) yyjson_doc_free(doc);
    return failure;
}

// "15:42", or "15:42 on Dec 23" if that isn't today. Rounded up, because it's too early before that.
std::string retry_clock(int64_t at, int64_t now) {
    const time_t times[] = {static_cast<time_t>(at + 59), static_cast<time_t>(now)};
    struct tm then {}, today {};
    char text[32] = {};
    if (!localtime_r(&times[0], &then) || !localtime_r(&times[1], &today) ||
        std::strftime(text, sizeof(text), "%H:%M", &then) == 0) {
        return "later";
    }
    std::string out = text;
    if (then.tm_yday != today.tm_yday || then.tm_year != today.tm_year) {
        (void)std::strftime(text, sizeof(text), " on %b ", &then);
        out += text + std::to_string(then.tm_mday);
    }
    return out;
}

int64_t retry_now_ms() {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

// From 0 to 1, so that several agents don't all come back at the same moment.
double retry_random() {
    uint32_t bits = 0;
    if (getrandom(&bits, sizeof(bits), 0) != static_cast<ssize_t>(sizeof(bits))) return 0.5;
    return bits / 4294967295.0;
}

}  // namespace

RequestFailure read_connection_failure(const Error& error) {
    const RetryKind kind = error.code == kErrLasting      ? RetryKind::Lasting
                           : error.code == kErrNotRunning ? RetryKind::NotRunning
                                                          : RetryKind::Lost;
    // GitHub's answer to a login for Copilot. What to do then is a second sentence, for the time after the last try.
    const size_t end = error.details.empty() ? std::string::npos : error.message.find(". ");
    return {kind, 0, error.message.substr(0, end)};
}

RequestFailure read_http_failure(int status, const std::map<std::string, std::string>& headers,
                                 std::string_view body, int64_t now) {
    RequestFailure failure = retry_read(status, headers, body, now);
    failure.detail = "HTTP " + std::to_string(status) + (failure.detail.empty() ? "" : ": " + failure.detail);
    return failure;
}

RequestFailure read_stream_failure(std::string_view event_json) { return retry_read(0, {}, event_json, 0); }

std::string duration_text(int64_t ms) {
    const int64_t s = (std::max<int64_t>(ms, 0) + 999) / 1000;
    if (s < 60) return std::to_string(s) + " s";
    if (s < 3600) return std::to_string(s / 60) + " min" + (s % 60 ? " " + std::to_string(s % 60) + " s" : "");
    const int64_t min = (s + 59) / 60;
    if (min < 48 * 60) return std::to_string(min / 60) + " h" + (min % 60 ? " " + std::to_string(min % 60) + " min" : "");
    return std::to_string((min + 12 * 60) / (24 * 60)) + " days";
}

RetryPlan::Step RetryPlan::next(const RequestFailure& failure, int64_t now_ms, int64_t clock, double random) {
    const bool rate_limit = failure.kind == RetryKind::RateLimit;
    const bool busy = rate_limit || failure.kind == RetryKind::Busy;
    if (busy && busy_since_ms_ < 0) busy_since_ms_ = now_ms;
    const int64_t busy_ms = busy_since_ms_ < 0 ? 0 : now_ms - busy_since_ms_;
    const int64_t left_ms = std::max<int64_t>(0, limits_.busy_ms - busy_ms);
    const std::string detail = failure.detail.empty() ? "." : " (" + failure.detail + ").";

    Step step;
    if (failure.wait_ms > left_ms) {
        step.message = "The provider accepts no more requests until " + retry_clock(clock + failure.wait_ms / 1000, clock) +
                       ", in " + duration_text(failure.wait_ms) + detail;
        return step;
    }
    if (failure.kind == RetryKind::Lasting || max_retries_ <= 0) return step;
    if (busy && left_ms == 0) {
        step.message = std::string(rate_limit ? "The provider's rate limit is still reached after "
                                              : "The provider is still busy after ") + duration_text(busy_ms) + detail;
        return step;
    }
    // One more try is enough for a server that is just starting.
    const int most = failure.kind == RetryKind::NotRunning ? 1 : max_retries_;
    if (!busy && quick_tries_ >= most) return step;

    const int tries = busy ? busy_tries_++ : quick_tries_++;
    const int64_t longest = std::min(limits_.longest_pause_ms, limits_.first_pause_ms << std::min(tries, 20));
    const auto between = [random](int64_t from, int64_t to) {
        return from + static_cast<int64_t>(static_cast<double>(to - from) * random);
    };
    const int64_t named = between(failure.wait_ms, failure.wait_ms + std::min<int64_t>(failure.wait_ms / 10, 5000));
    step.again = true;
    step.pause_ms = std::max<int64_t>({between(longest / 2, longest), named, 1});
    // The last try comes when the time is up, not before the provider wants it.
    if (busy) step.pause_ms = std::min(step.pause_ms, std::max(left_ms, failure.wait_ms));
    return step;
}

bool RetryPlan::wait_for_next(const RequestFailure& failure) {
    const Step step = next(failure, retry_now_ms(), unix_now_sec(), retry_random());
    gave_up_ = step.message;
    if (!step.again) return false;

    RetryPause pause;
    const std::string detail = failure.detail.empty() ? "." : " (" + failure.detail + ").";
    switch (failure.kind) {
        case RetryKind::Busy:      pause.reason = "The provider is busy" + detail; break;
        case RetryKind::RateLimit: pause.reason = "The provider's rate limit is reached" + detail; break;
        case RetryKind::Error:     pause.reason = "The provider had an error" + detail; break;
        default:                   pause.reason = failure.detail + "."; break;
    }
    pause.ms = step.pause_ms;
    if (on_pause_) on_pause_(pause);
    const int64_t until = retry_now_ms() + step.pause_ms;
    while (!(should_cancel_ && should_cancel_())) {
        const int64_t left = until - retry_now_ms();
        if (left <= 0) break;
        (void)poll(nullptr, 0, static_cast<int>(std::min<int64_t>(left, should_cancel_ ? 25 : 1000)));
    }
    if (on_pause_) on_pause_({});
    return true;
}

}  // namespace proteus
