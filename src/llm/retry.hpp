#pragma once

#include "core/result.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <string_view>
#include <utility>

// Decides whether a request to a model is sent again after it failed, and how long to wait before that.
// A busy provider is asked again for minutes. Everything else that may pass gets a few quick tries.

namespace proteus {

struct RetryLimits {
    int64_t busy_ms = 10 * 60 * 1000;     // how long to keep asking a provider that is busy
    int64_t first_pause_ms = 1000;        // pauses double from here
    int64_t longest_pause_ms = 60 * 1000;
};

// A pause before a request is sent again.
struct RetryPause {
    std::string reason;          // a sentence for the user; empty when the pause is over
    int64_t ms = 0;              // how long it takes; 0 when it is over
    bool of_subagent = false;    // a subagent waits, not the agent itself
};

struct RequestFailure {
    enum class Kind {
        Lasting,    // it would fail again, also because there is no credit or quota left
        NotRunning, // a server on this computer doesn't run
        Lost,       // no connection, or it ended too early
        Error,      // the provider had an error
        Busy,       // the provider has too much to do
        RateLimit,  // this account has sent too much for the moment
    };
    // What the user is told. A provider can say of each of them that another try makes no sense.
    enum class Cause {
        Other,
        WrongKey,
        KeyRefused,    // the provider's words say why: it is too old, or it may not do that
        NoAccess,      // the key is right, but this account may not do that
        NoCredit,      // also if a quota or a limit for spending is used up
        NoQuota,       // for this model, not even one request
        NoQuotaToday,  // only for this model, and until tomorrow
        RateLimit,
        Busy,
        Error,
    };
    Kind kind = Kind::Lasting;
    int64_t wait_ms = 0;  // how long the provider asks to wait; 0 if it doesn't say
    std::string detail;   // "HTTP 529: Overloaded"
    Cause cause = Cause::Other;
};

// Reads an error of the HTTP client, when there was no answer.
RequestFailure read_connection_failure(const Error& error);

// Reads an answer with an error status. Header names are in lower case. `now` is the time in seconds, for a
// `retry-after` that is a date.
RequestFailure read_http_failure(int status, const std::map<std::string, std::string>& headers,
                                 std::string_view body, int64_t now);

// Reads an error that came as an event of a reply.
RequestFailure read_stream_failure(std::string_view event_json);

// "23 s", "2 min 5 s", "2 h 13 min", "3 days"
std::string duration_text(int64_t ms);

// The tries of one request.
class RetryPlan {
public:
    RetryPlan(int max_retries, const RetryLimits& limits, std::function<void(const RetryPause&)> on_pause = {},
              std::function<bool()> should_cancel = {})
        : max_retries_(max_retries), limits_(limits), on_pause_(std::move(on_pause)),
          should_cancel_(std::move(should_cancel)) {}

    struct Step {
        bool again = false;
        int64_t pause_ms = 0;
        std::string message;  // why a busy provider isn't asked again; empty if its own answer says enough
    };
    // What to do after this failure. `now_ms` only has to grow, `clock` is the time of day in seconds, and
    // `random` is a number from 0 to 1.
    Step next(const RequestFailure& failure, int64_t now_ms, int64_t clock, double random);

    // Waits until the request can be sent again, or until the user cancels. Returns false if it isn't sent again.
    bool wait_for_next(const RequestFailure& failure);
    const std::string& gave_up() const { return gave_up_; }  // the message of the last step

private:
    int max_retries_;  // for everything but a busy provider
    RetryLimits limits_;
    std::function<void(const RetryPause&)> on_pause_;
    std::function<bool()> should_cancel_;
    int quick_tries_ = 0;
    int busy_tries_ = 0;
    int64_t busy_since_ms_ = -1;
    std::string gave_up_;
};

}  // namespace proteus
