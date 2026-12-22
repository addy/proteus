#pragma once

#include "store/store.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <functional>
#include <limits>
#include <utility>

namespace proteus {

// How long a script may still run. Its time stands still while it only waits for the user, or for MCP servers, because they
// have limits of their own. The first second of each call to a server counts, so that a script can't go on calling servers
// forever.
class ScriptClock {
public:
    static constexpr int64_t kNever = std::numeric_limits<int64_t>::max();

    // While this exists, this thread runs a call that a script waits for. `clock` is the one of the call or of the script,
    // and `is_over` says whether the script still waits. Scripts that start on this thread belong to the call: when they only
    // wait for the user or for servers, it does, too.
    class Nested {
    public:
        Nested(ScriptClock& clock, const std::function<bool()>& is_over)
            : clock_(clock), is_over_(is_over), before_(std::exchange(innermost_, this)) {}
        ~Nested() { innermost_ = before_; }
        Nested(const Nested&) = delete;
        Nested& operator=(const Nested&) = delete;

    private:
        friend class ScriptClock;
        ScriptClock& clock_;
        const std::function<bool()>& is_over_;
        const Nested* before_;
    };

    // While this exists, the call that runs on this thread waits for an answer of the user's.
    class Question {
    public:
        Question() {
            if (!call_) return;
            still_from_ = call_->clock_.still_from();
            call_->clock_.go_on();
            call_->clock_.stand_still(asked_at_, true);
        }
        ~Question() {
            if (!call_) return;
            call_->clock_.go_on();
            // A call to a server goes on from where it was.
            if (still_from_ != kNever) call_->clock_.stand_still(unix_now_ms() + std::max<int64_t>(0, still_from_ - asked_at_));
        }
        Question(const Question&) = delete;
        Question& operator=(const Question&) = delete;

        // True once the script is over, so that nobody waits for the answer. Empty without a script.
        std::function<bool()> withdrawn() const { return call_ ? call_->is_over_ : std::function<bool()>{}; }

    private:
        const Nested* call_ = innermost_;
        int64_t asked_at_ = unix_now_ms();
        int64_t still_from_ = kNever;
    };

    void start(int64_t limit_ms) {
        outer_ = innermost_ ? &innermost_->clock_ : nullptr;
        still_from_.store(kNever);
        ends_at_.store(unix_now_ms() + limit_ms);
    }

    // Other threads may ask, too.
    bool is_over() const { return left_ms() == 0; }
    int64_t left_ms() const {
        const int64_t still_from = still_from_.load();  // before ends_at_, because go_on() changes that one first
        return std::max<int64_t>(0, ends_at_.load() - std::min(unix_now_ms(), still_from));
    }

    // A call to a server begins. It lasts until go_on().
    void wait_for_server() { stand_still(unix_now_ms() + 1000); }

    // From then on the time stands still, until go_on(). With kNever it doesn't.
    void stand_still(int64_t from_ms, bool for_user = false) {
        still_from_.store(std::max(from_ms, unix_now_ms()));
        for_user_.store(for_user);
        if (outer_) outer_->stand_still(from_ms, for_user);
    }
    void go_on() {
        const int64_t still_for = unix_now_ms() - still_from_.load();
        if (still_for > 0 && ends_at_.load() != kNever) ends_at_.fetch_add(still_for);
        still_from_.store(kNever);
        if (outer_) outer_->go_on();
    }
    int64_t still_from() const { return still_from_.load(); }
    bool waits_for_user() const { return still_from() != kNever && for_user_.load(); }

private:
    static inline thread_local const Nested* innermost_ = nullptr;

    std::atomic<int64_t> ends_at_{kNever};
    std::atomic<int64_t> still_from_{kNever};
    std::atomic<bool> for_user_{false};
    ScriptClock* outer_ = nullptr;
};

}  // namespace proteus
