// Bazarish project (c) 2026
#include "Relay.hpp"

#include "TestUtil.hpp"

#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <algorithm>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <vector>

namespace {

constexpr char kFiller = 'x';
constexpr auto kQuickerThanDrain = bazarish::facade::kDrainFor / 4;
constexpr int kLingerTrials = 9;
constexpr std::chrono::milliseconds kServerGoneFor{100};
constexpr std::chrono::milliseconds kServerGoneStep{7};
constexpr std::chrono::milliseconds kEndsWithin{5};
constexpr std::chrono::milliseconds kFirstByteDeadline{50};
constexpr std::chrono::milliseconds kSilenceWatchedFor{2000};

class TalkativeStream {
public:
    std::size_t readSome(const bazarish::ByteBuffer buffer)
    {
        if (closed_.load()) {
            return 0;
        }
        std::fill(buffer.begin(), buffer.end(), kFiller);
        return buffer.size();
    }

    void writeAll(bazarish::ByteView) {}

    void close() { closed_.store(true); }

private:
    std::atomic<bool> closed_{false};
};

class ResetStream {
public:
    std::size_t readSome(bazarish::ByteBuffer) { throw std::runtime_error("connection reset by peer"); }

    void writeAll(bazarish::ByteView) {}

    void close() {}
};

class SilentStream {
public:
    std::size_t readSome(bazarish::ByteBuffer)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        closing_.wait(lock, [this]() { return closed_; });
        return 0;
    }

    void writeAll(bazarish::ByteView) {}

    void close()
    {
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            closed_ = true;
        }
        closing_.notify_all();
    }

private:
    std::mutex mutex_;
    std::condition_variable closing_;
    bool closed_ = false;
};

std::chrono::steady_clock::duration endAfterClientCloses(
    const std::chrono::milliseconds serverGoneFor)
{
    int ends[2] = {-1, -1};
    CHECK(::socketpair(AF_UNIX, SOCK_STREAM, 0, ends) == 0);
    CHECK(::close(ends[1]) == 0);
    SilentStream client;
    std::chrono::steady_clock::time_point ended;
    std::thread relaying([&client, &ends, &ended]() {
        bazarish::facade::relay(client, ends[0]);
        ended = std::chrono::steady_clock::now();
    });
    std::this_thread::sleep_for(serverGoneFor);
    const auto closed = std::chrono::steady_clock::now();
    client.close();
    relaying.join();
    CHECK(::close(ends[0]) == 0);
    return ended - closed;
}

}  // namespace

int main()
try {
    int ends[2] = {-1, -1};
    CHECK(::socketpair(AF_UNIX, SOCK_STREAM, 0, ends) == 0);
    ::close(ends[1]);

    TalkativeStream peer;
    const auto started = std::chrono::steady_clock::now();
    bazarish::facade::relay(peer, ends[0]);
    CHECK(std::chrono::steady_clock::now() - started < kQuickerThanDrain);
    CHECK(::close(ends[0]) == 0);

    {
        int broken[2] = {-1, -1};
        CHECK(::socketpair(AF_UNIX, SOCK_STREAM, 0, broken) == 0);
        ResetStream gone;
        std::thread relaying([&gone, &broken]() { bazarish::facade::relay(gone, broken[0]); });
        char byte = 0;
        CHECK(::read(broken[1], &byte, 1) == 0);
        CHECK(::close(broken[1]) == 0);
        relaying.join();
        CHECK(::close(broken[0]) == 0);
    }

    int quiet[2] = {-1, -1};
    CHECK(::socketpair(AF_UNIX, SOCK_STREAM, 0, quiet) == 0);
    SilentStream silent;
    const auto stopping = std::chrono::steady_clock::now();
    std::thread relaying([&silent, &quiet]() { bazarish::facade::relay(silent, quiet[0]); });
    silent.close();
    CHECK(::shutdown(quiet[0], SHUT_RDWR) == 0);
    relaying.join();
    CHECK(std::chrono::steady_clock::now() - stopping < kQuickerThanDrain);
    CHECK(::close(quiet[0]) == 0);
    CHECK(::close(quiet[1]) == 0);

    {
        int mute[2] = {-1, -1};
        CHECK(::socketpair(AF_UNIX, SOCK_STREAM, 0, mute) == 0);
        SilentStream speechless;
        std::atomic<bool> ended{false};
        std::thread relaying([&speechless, &mute, &ended]() {
            bazarish::facade::relay(speechless, mute[0], kFirstByteDeadline);
            ended.store(true);
        });
        const auto watchedUntil = std::chrono::steady_clock::now() + kSilenceWatchedFor;
        while (!ended.load() && std::chrono::steady_clock::now() < watchedUntil) {
            std::this_thread::sleep_for(kServerGoneStep);
        }
        const bool endedAlone = ended.load();
        speechless.close();
        CHECK(::shutdown(mute[0], SHUT_RDWR) == 0);
        relaying.join();
        CHECK(::close(mute[0]) == 0);
        CHECK(::close(mute[1]) == 0);
        CHECK(endedAlone);
    }

    std::vector<std::chrono::steady_clock::duration> lingered;
    for (int trial = 0; trial < kLingerTrials; ++trial) {
        lingered.push_back(endAfterClientCloses(kServerGoneFor + kServerGoneStep * trial));
    }
    std::sort(lingered.begin(), lingered.end());
    CHECK(lingered[lingered.size() / 2] < kEndsWithin);
    return 0;
} catch (...) {
    return testutil::failed();
}
