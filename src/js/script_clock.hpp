#pragma once

#include "store/store.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <limits>
#include <utility>

namespace proteus {

// How long a script may still run. Its time stands still while it only waits for MCP servers, because they have limits
// of their own. The first second of each call counts, so that a script can't go on calling servers forever.
class ScriptClock {
public:
    static constexpr int64_t kNever = std::numeric_limits<int64_t>::max();

    // While this exists, scripts that start on this thread belong to a call that the script of `outer` waits for. When
    // they only wait for servers, that one does, too.
    class Nested {
    public:
        explicit Nested(ScriptClock& outer) : before_(std::exchange(outer_script_, &outer)) {}
        ~Nested() { outer_script_ = before_; }
        Nested(const Nested&) = delete;
        Nested& operator=(const Nested&) = delete;

    private:
        ScriptClock* before_;
    };

    void start(int64_t limit_ms) {
        outer_ = outer_script_;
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
    void stand_still(int64_t from_ms) {
        still_from_.store(std::max(from_ms, unix_now_ms()));
        if (outer_) outer_->stand_still(from_ms);
    }
    void go_on() {
        const int64_t still_for = unix_now_ms() - still_from_.load();
        if (still_for > 0 && ends_at_.load() != kNever) ends_at_.fetch_add(still_for);
        still_from_.store(kNever);
        if (outer_) outer_->go_on();
    }
    int64_t still_from() const { return still_from_.load(); }

private:
    static inline thread_local ScriptClock* outer_script_ = nullptr;

    std::atomic<int64_t> ends_at_{kNever};
    std::atomic<int64_t> still_from_{kNever};
    ScriptClock* outer_ = nullptr;
};

}  // namespace proteus
