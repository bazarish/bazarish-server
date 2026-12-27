// Bazarish project (c) 2026
#include "RateLimiter.hpp"

namespace bazarish {

constexpr std::size_t kSweepAbove = 4096;

RateLimiter::RateLimiter(const std::size_t maxPerWindow, const std::int64_t windowSeconds)
    : maxPerWindow_(maxPerWindow)
    , windowSeconds_(windowSeconds)
{
}

// The wall clock may be set back: a window that starts in the future is no window.
bool RateLimiter::over(const Window& window, const std::int64_t now) const
{
    return now < window.start || now - window.start >= windowSeconds_;
}

bool RateLimiter::allow(const std::string& caller, const std::int64_t now)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    if (windows_.size() > kSweepAbove) {
        for (auto at = windows_.begin(); at != windows_.end();) {
            if (over(at->second, now)) {
                at = windows_.erase(at);
            } else {
                ++at;
            }
        }
    }
    Window& window = windows_[caller];
    if (over(window, now)) {
        window.start = now;
        window.count = 0;
    }
    if (window.count >= maxPerWindow_) {
        return false;
    }
    ++window.count;
    return true;
}

}  // namespace bazarish
