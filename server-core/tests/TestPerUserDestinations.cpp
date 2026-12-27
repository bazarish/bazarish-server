// Bazarish project (c) 2026
#include "PerUserDestinations.hpp"
#include "TestRouter.hpp"
#include "TestUtil.hpp"

#include "DeliveryEngine.hpp"
#include "DiskStorage.hpp"

#include <bazarish/Log.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

using namespace bazarish;
using namespace bazarish::server;

namespace {

constexpr int kShortTermDays = 1;
constexpr int kLongTermDays = 2;
constexpr int kOutlivesLongStopDays = 10;
constexpr std::int64_t kLongStopDays = 7;
constexpr char kClosing[] = "i2p: closing destination";

class AnnouncingPipe {
public:
    explicit AnnouncingPipe(const std::size_t announced)
        : header_(nlohmann::json({{"op", "deliver"}, {"sealed", ""}, {"len", announced}}).dump() + "\n")
    {
    }

    std::size_t readSome(const ByteBuffer buffer)
    {
        if (headerRead_) {
            payloadAskedAfter_ = deadlines_.size();
            return 0;
        }
        headerRead_ = true;
        std::copy(header_.begin(), header_.end(), buffer.begin());
        return header_.size();
    }
    void writeAll(ByteView) {}
    void closeAfter(const std::chrono::seconds wait) { deadlines_.push_back(wait); }

    const std::vector<std::chrono::seconds>& deadlines() const { return deadlines_; }
    std::size_t payloadAskedAfter() const { return payloadAskedAfter_; }

private:
    const std::string header_;
    bool headerRead_ = false;
    std::size_t payloadAskedAfter_ = 0;
    std::vector<std::chrono::seconds> deadlines_;
};

std::string readFile(const std::filesystem::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

std::string fieldOf(const std::filesystem::path& path, const char* key)
{
    const nlohmann::json record = nlohmann::json::parse(readFile(path));
    return record.value(key, std::string());
}

}  // namespace

int main()
try {
    const testutil::ScratchDir scratch("peruserdest-test");
    const std::filesystem::path& root = scratch.path();
    DiskStorage storage(root);

    DeliveryEngine engine(storage, DeliveryEngineOptions{});

    const std::string alice = toBase32(Bytes(32, 0x01));
    const std::filesystem::path aliceFile = root / "i2p-user-dests" / alice;

    const bazarish::i2p::Keys master = bazarish::i2p::Keys::generate();
    const bazarish::i2p::Keys shortTerm = master.issueTransient(kShortTermDays);
    const bazarish::i2p::Keys longTerm = master.issueTransient(kLongTermDays);
    const bazarish::i2p::Keys otherMaster
        = bazarish::i2p::Keys::generate().issueTransient(kShortTermDays);
    const std::string transientA = toBase64(shortTerm.blob());
    const std::string transientB = toBase64(longTerm.blob());
    const std::string movedAway = toBase64(otherMaster.blob());
    const std::string addressA = bazarish::i2p::routingHost(shortTerm.publicBase64());
    const std::int64_t shortExpiry = shortTerm.transientExpires();
    const std::int64_t longExpiry = longTerm.transientExpires();
    const std::int64_t movedAwayExpiry = otherMaster.transientExpires();
    const std::int64_t today = static_cast<std::int64_t>(std::time(nullptr));
    CHECK(shortTerm.b33OfflineKeysCover(today, shortExpiry));
    CHECK(longTerm.b33OfflineKeysCover(today, longExpiry));
    const Bytes longBlob = longTerm.blob();
    const Bytes oneDayBlob = master.issueTransient(1).blob();
    const std::size_t perDay = (longBlob.size() - oneDayBlob.size()) / (kLongTermDays - 1);
    const std::string todayOnly = toBase64(Bytes(
        longBlob.begin(), longBlob.end() - static_cast<std::ptrdiff_t>(perDay * (kLongTermDays - 1))));
    CHECK(longExpiry > shortExpiry);

    const Key sealingA = Key::generateSealing();
    const Key sealingB = Key::generateSealing();
    const auto sealingOf = [](const std::filesystem::path& path) {
        return Key::fromPrivatePem(fieldOf(path, "sealingKey")).publicDer();
    };

    {
        PerUserDestinations guard(std::nullopt, engine, root, bazarish::i2p::Privacy::eMinimal, {}, {});
        const auto refused = [](const auto& call) {
            try {
                call();
            } catch (const std::exception&) {
                return true;
            }
            return false;
        };
        const std::string sealingPem = sealingA.privatePem();
        CHECK(refused([&] {
            guard.provision(alice, transientA, shortExpiry + 1, sealingPem);
        }));
        CHECK(refused([&] {
            guard.provision(alice, toBase64(master.blob()), shortExpiry, sealingPem);
        }));
        CHECK(refused([&] {
            guard.provision(alice, todayOnly, longExpiry, sealingPem);
        }));
        CHECK(refused([&] { guard.provision(alice, transientA, shortExpiry, ""); }));
        CHECK(refused([&] {
            guard.provision(alice, transientA, shortExpiry, Key::generateSigning().privatePem());
        }));
        CHECK(refused([&] {
            guard.provision(alice, transientA, shortExpiry, sealingA.kem().privatePem());
        }));
        CHECK(!std::filesystem::exists(aliceFile));
    }

    {
        PerUserDestinations dests(std::nullopt, engine, root, bazarish::i2p::Privacy::eMinimal, {}, {});

        const PerUserDestinations::Assignment served = dests.provision(
            alice, transientA, shortExpiry, sealingA.privatePem());
        CHECK(served.dest == addressA);
        CHECK(served.sealingKey->publicDer() == sealingA.publicDer());
        CHECK(readFile(aliceFile).find(transientA) != std::string::npos);
        CHECK(sealingOf(aliceFile) == sealingA.publicDer());
        CHECK(dests.size() == 1);
        CHECK(dests.assignmentFor(alice, shortExpiry - 1).state == "building");
        CHECK(dests.assignmentFor(alice, shortExpiry + 1).state == "expired");
        CHECK(dests.assignmentFor("nobody", shortExpiry - 1).state == "none");

        for (const std::size_t announced : {kMaxMessagePayloadBytes, 2 * kMaxMessagePayloadBytes}) {
            AnnouncingPipe pipe(announced);
            CHECK(dests.serveDirect(addressA, "sender", pipe));
            CHECK((pipe.deadlines()
                == std::vector<std::chrono::seconds>{kServeDeadline,
                    kServeDeadline
                        + std::chrono::seconds(kMaxMessagePayloadBytes / kSlowestDeliveryBytesPerSecond)}));
            CHECK(pipe.payloadAskedAfter() == pipe.deadlines().size());
        }

        CHECK(dests.provision(alice, transientB, longExpiry, sealingA.privatePem())
                  .dest
            == addressA);
        CHECK(dests.size() == 1);
        CHECK(readFile(aliceFile).find(transientB) != std::string::npos);
        CHECK(dests.assignmentFor(alice, shortExpiry - 1).sealingKey->publicDer()
            == sealingA.publicDer());

        dests.provision(alice, transientB, longExpiry, sealingB.privatePem());
        CHECK(dests.assignmentFor(alice, shortExpiry - 1).sealingKey->publicDer()
            == sealingB.publicDer());

        dests.provision(
            alice, movedAway, movedAwayExpiry, sealingA.privatePem());
        CHECK(dests.size() == 1);
        CHECK(dests.assignmentFor(alice, shortExpiry - 1).dest
            == bazarish::i2p::routingHost(otherMaster.publicBase64()));

        dests.forget(alice);
        CHECK(!std::filesystem::exists(aliceFile));
        CHECK(dests.size() == 0);
        CHECK(dests.assignmentFor(alice, shortExpiry - 1).sealingKey == nullptr);
        dests.provision(alice, transientA, shortExpiry, sealingA.privatePem());
        CHECK(dests.assignmentFor(alice, shortExpiry - 1).sealingKey->publicDer()
            == sealingA.publicDer());
        dests.forget(alice);
    }

    const std::string bob = toBase32(Bytes(32, 0x02));
    {
        PerUserDestinations writer(std::nullopt, engine, root, bazarish::i2p::Privacy::eMinimal, {}, {});
        writer.provision(alice, transientB, longExpiry, sealingA.privatePem());
        writer.provision(bob, transientA, shortExpiry, sealingB.privatePem());
    }
    std::filesystem::copy_file(aliceFile, aliceFile.string() + ".00ff.tmp");
    {
        PerUserDestinations reloaded(std::nullopt, engine, root, bazarish::i2p::Privacy::eMinimal, {}, {});
        reloaded.reloadPersisted(shortExpiry - bazarish::i2p::kDelegationLapseLeadSeconds);
        CHECK(reloaded.size() == 1);
        CHECK(reloaded.assignmentFor(alice, shortExpiry - 1).sealingKey->publicDer()
            == sealingA.publicDer());
        reloaded.forget(bob);
        reloaded.forget(alice);
    }

    {
        PerUserDestinations dests(std::nullopt, engine, root, bazarish::i2p::Privacy::eMinimal, {}, {});
        dests.provision(alice, transientA, shortExpiry, sealingA.privatePem());
        CHECK(dests.size() == 1);
        const std::int64_t goesDownAt = shortExpiry - bazarish::i2p::kDelegationLapseLeadSeconds;
        constexpr std::int64_t kAhead = 30;
        CHECK(dests.nextSweepIn(goesDownAt - kAhead) == std::chrono::seconds(kAhead));
        CHECK(dests.nextSweepIn(goesDownAt) == std::chrono::seconds(0));
        CHECK(dests.sweepExpired(goesDownAt - 1) == 0);
        CHECK(dests.size() == 1);
        CHECK(dests.sweepExpired(goesDownAt) == 1);
        CHECK(dests.size() == 0);
        CHECK(!std::filesystem::exists(aliceFile));
    }

    {
        bazarish::i2p::Router router(bazarish::i2p::offlineRouter(root / "router"));
        PerUserDestinations dests(router, engine, root, bazarish::i2p::Privacy::eMinimal, {}, {});
        dests.provision(alice, transientA, shortExpiry, sealingA.privatePem());
        bool closed = false;
        log::setTap([&closed](const log::Level, const std::string_view, const std::string_view message) {
            closed = closed || message.find(kClosing) != std::string_view::npos;
        });
        CHECK(dests.sweepExpired(shortExpiry - bazarish::i2p::kDelegationLapseLeadSeconds) == 1);
        log::setTap({});
        CHECK(closed);
    }

    {
        const bazarish::i2p::Keys lasting = master.issueTransient(kOutlivesLongStopDays);
        const std::string transientLasting = toBase64(lasting.blob());
        const std::int64_t startedAt = today;
        {
            PerUserDestinations writer(std::nullopt, engine, root, bazarish::i2p::Privacy::eMinimal, {}, {});
            writer.provision(alice, transientLasting, lasting.transientExpires(), sealingA.privatePem());
            writer.provision(bob, transientLasting, lasting.transientExpires(), sealingB.privatePem());
        }
        {
            PerUserDestinations shortStop(std::nullopt, engine, root, bazarish::i2p::Privacy::eMinimal, {}, {});
            shortStop.reloadPersisted(startedAt);
            CHECK(shortStop.size() == 2);
            CHECK(shortStop.dormantCount() == 0);
        }
        const std::int64_t backAt = startedAt + kLongStopDays * kSecondsPerDay + 1;
        {
            PerUserDestinations longStop(std::nullopt, engine, root, bazarish::i2p::Privacy::eMinimal, {}, {});
            longStop.reloadPersisted(backAt);
            CHECK(longStop.size() == 0);
            CHECK(longStop.dormantCount() == 2);
            CHECK(longStop.assignmentFor(alice, backAt).state == "none");
            longStop.primaryArrived(alice, backAt);
            CHECK(longStop.size() == 1);
            CHECK(longStop.assignmentFor(alice, backAt).sealingKey->publicDer() == sealingA.publicDer());
            longStop.forget(bob);
            CHECK(longStop.dormantCount() == 0);
            longStop.primaryArrived(bob, backAt);
            CHECK(longStop.size() == 1);
        }
        {
            PerUserDestinations nextDay(std::nullopt, engine, root, bazarish::i2p::Privacy::eMinimal, {}, {});
            nextDay.reloadPersisted(backAt + kSecondsPerDay);
            CHECK(nextDay.size() == 1);
            CHECK(nextDay.dormantCount() == 0);
            nextDay.forget(alice);
        }
    }

    std::printf("TestPerUserDestinations OK\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
