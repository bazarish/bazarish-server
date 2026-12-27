// Bazarish project (c) 2026
#include "RateLimiter.hpp"
#include "TestUtil.hpp"

#include <cstdio>
#include <cstdlib>

#include <cstdio>
#include <cstdlib>
#include <string>

using namespace bazarish;

int main()
try {
    RateLimiter limiter(3, 60);

    const std::string alice = "alice.b32.i2p";
    const std::string bob = "bob.b32.i2p";

    CHECK(limiter.allow(alice, 1000));
    CHECK(limiter.allow(alice, 1000));
    CHECK(limiter.allow(alice, 1000));
    CHECK(!limiter.allow(alice, 1000));
    CHECK(!limiter.allow(alice, 1059));

    CHECK(limiter.allow(bob, 1000));
    CHECK(limiter.allow(bob, 1030));
    CHECK(limiter.allow(bob, 1059));
    CHECK(!limiter.allow(bob, 1059));

    CHECK(limiter.allow(alice, 1060));
    CHECK(limiter.allow(alice, 1060));
    CHECK(limiter.allow(alice, 1060));
    CHECK(!limiter.allow(alice, 1060));

    constexpr std::int64_t kClockAhead = 3 * 3600;
    CHECK(limiter.allow(alice, 1060 + kClockAhead));
    CHECK(limiter.allow(alice, 1060 + kClockAhead));
    CHECK(limiter.allow(alice, 1060 + kClockAhead));
    CHECK(limiter.allow(alice, 1061));

    RateLimiter closed(0, 60);
    CHECK(!closed.allow(alice, 0));

    std::printf("TestRateLimiter OK\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
