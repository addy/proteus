#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <list>
#include <mutex>
#include <thread>
#include <utility>

namespace proteus {

// Threads for work that nobody waits for right away. Those that are done are cleaned up when the next one starts.
class BackgroundWork {
public:
    BackgroundWork() = default;
    ~BackgroundWork() { finish(); }
    BackgroundWork(const BackgroundWork&) = delete;
    BackgroundWork& operator=(const BackgroundWork&) = delete;

    // Returns false, and does nothing, if `at_most` others still run, or after finish().
    bool start(std::function<void()> work, size_t at_most = SIZE_MAX) {
        std::lock_guard<std::mutex> lk(mu_);
        for (auto it = pieces_.begin(); it != pieces_.end();) {
            if (!it->done.load()) {
                ++it;
                continue;
            }
            it->thread.join();
            it = pieces_.erase(it);
        }
        if (finished_ || pieces_.size() >= at_most) return false;
        Piece& piece = pieces_.emplace_back();
        piece.thread = std::thread([&piece, work = std::move(work)] {
            work();
            piece.done.store(true);
        });
        return true;
    }

    // Waits until all are done. Nothing starts any more afterwards.
    void finish() {
        std::list<Piece> rest;
        {
            std::lock_guard<std::mutex> lk(mu_);
            finished_ = true;
            rest.swap(pieces_);
        }
        for (Piece& piece : rest) piece.thread.join();
    }

private:
    struct Piece {
        std::thread thread;
        std::atomic<bool> done{false};
    };
    std::mutex mu_;
    std::list<Piece> pieces_;
    bool finished_ = false;
};

}  // namespace proteus
