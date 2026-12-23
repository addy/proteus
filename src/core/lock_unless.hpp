#pragma once

#include <functional>
#include <mutex>
#include <unistd.h>

namespace proteus {

// Waits for a lock, but not longer than somebody waits for us: when `is_over` says that nobody does, it comes back without.
inline std::unique_lock<std::mutex> lock_unless(std::mutex& mu, const std::function<bool()>& is_over) {
    std::unique_lock<std::mutex> lk(mu, std::defer_lock);
    if (!is_over) lk.lock();
    while (!lk.owns_lock() && !lk.try_lock() && !is_over()) usleep(25000);
    return lk;
}

}  // namespace proteus
