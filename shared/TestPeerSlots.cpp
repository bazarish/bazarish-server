// Bazarish project (c) 2026
#include "PeerSlots.hpp"
#include "TestUtil.hpp"

#include <cstdio>
#include <optional>
#include <string>
#include <utility>
#include <vector>

using namespace bazarish::server;

namespace {

constexpr std::size_t kPerPeer = 2;

}

int main()
try {
    PeerSlots slots(kPerPeer);
    const std::string alice = "alice";
    const std::string bob = "bob";

    std::vector<PeerSlots::Held> aliceHolds;
    for (std::size_t i = 0; i < kPerPeer; ++i) {
        std::optional<PeerSlots::Held> taken = slots.take(alice);
        CHECK(taken.has_value());
        aliceHolds.push_back(std::move(*taken));
    }
    CHECK(slots.heldBy(alice) == kPerPeer);
    CHECK(!slots.take(alice).has_value());
    CHECK(slots.heldBy(alice) == kPerPeer);

    {
        const std::optional<PeerSlots::Held> bobs = slots.take(bob);
        CHECK(bobs.has_value());
        CHECK(slots.heldBy(bob) == 1);
    }
    CHECK(slots.heldBy(bob) == 0);

    aliceHolds.pop_back();
    CHECK(slots.heldBy(alice) == kPerPeer - 1);
    CHECK(slots.take(alice).has_value());
    aliceHolds.clear();
    CHECK(slots.heldBy(alice) == 0);

    PeerSlots closed(0);
    CHECK(!closed.take(alice).has_value());
    CHECK(closed.heldBy(alice) == 0);

    std::printf("TestPeerSlots OK\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
