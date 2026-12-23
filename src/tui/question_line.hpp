#pragma once

#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <utility>

namespace proteus::tui {

// Questions of other threads for the user. One of them is open, the others wait in line behind it. A question can end
// before the user has answered it, so an answer always says which question it is for.
template <typename Request, typename Answer>
class QuestionLine {
public:
    struct Question {
        Request request;
        std::optional<Answer> answer{};
        bool stopped = false;  // for the thread that draws: the user has stopped what it was for, so its end is no news
    };
    using Ptr = std::shared_ptr<Question>;

    // Waits for the answer, but only until is_over(): then nobody needs it any more, and there is none. Calls changed()
    // when this question opens, and when it closes without an answer.
    std::optional<Answer> ask(const Request& request,
                              const std::function<bool()>& is_over,
                              const std::function<void()>& changed) {
        const auto mine = std::make_shared<Question>(Question{request});
        bool opened = false;
        std::unique_lock<std::mutex> lk(mu_);
        if (closed_) return std::nullopt;
        const Asking asking(*this);
        line_.push_back(mine);
        for (;;) {
            lk.unlock();
            const bool withdrawn = is_over();
            lk.lock();
            const bool over = withdrawn || closed_;
            if (mine->answer) return std::move(mine->answer);
            const bool is_open = line_.front() == mine;
            if (over) std::erase(line_, mine);
            if (is_open && (over || !opened)) {
                opened = true;
                cv_.notify_all();
                lk.unlock();
                changed();
                lk.lock();
            }
            if (over) return std::nullopt;
            if (!mine->answer) cv_.wait_for(lk, std::chrono::milliseconds(50));
        }
    }

    // For the thread that draws: the question to show, if there is one.
    Ptr open() const {
        std::lock_guard<std::mutex> lk(mu_);
        return line_.empty() ? nullptr : line_.front();
    }

    // Returns false, and does nothing, if this question isn't open any more.
    bool answer(const Ptr& question, Answer answer) {
        std::lock_guard<std::mutex> lk(mu_);
        if (line_.empty() || line_.front() != question) return false;
        question->answer = std::move(answer);
        line_.pop_front();
        cv_.notify_all();
        return true;
    }

    // Ends all questions without an answer, also those that would come later. Nobody uses the line any more after that.
    void close() {
        std::unique_lock<std::mutex> lk(mu_);
        closed_ = true;
        cv_.notify_all();
        cv_.wait(lk, [this] { return asking_ == 0; });
    }

private:
    // Counts a thread that waits for an answer. It begins and ends while the thread holds mu_.
    struct Asking {
        QuestionLine& line;
        explicit Asking(QuestionLine& l) : line(l) { ++line.asking_; }
        ~Asking() {
            if (--line.asking_ == 0) line.cv_.notify_all();
        }
        Asking(const Asking&) = delete;
        Asking& operator=(const Asking&) = delete;
    };

    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::deque<Ptr> line_;
    int asking_ = 0;
    bool closed_ = false;
};

}  // namespace proteus::tui
