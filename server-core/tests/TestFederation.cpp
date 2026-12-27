// Bazarish project (c) 2026
#include "Federation.hpp"
#include "TestUtil.hpp"

#include "DeliveryEngine.hpp"
#include "DiskStorage.hpp"

#include <bazarish/Clock.hpp>
#include <bazarish/DeliveryEnvelope.hpp>
#include <bazarish/FederationFrame.hpp>
#include <bazarish/Hybrid.hpp>
#include <bazarish/KeyedSeal.hpp>
#include <bazarish/Limits.hpp>
#include <bazarish/Pass.hpp>
#include <bazarish/Resolve.hpp>

#include <nlohmann/json.hpp>

#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cstddef>
#include <cstdlib>
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <thread>

using namespace bazarish;
using namespace bazarish::server;

namespace {

constexpr std::int64_t kNow = 1780000000;
constexpr std::uint64_t kTinyQuotaBytes = 1024;
constexpr std::uint64_t kAmpleQuotaBytes = 50 * 1024 * 1024;
constexpr auto kNoDeadline = [](std::size_t) {};

struct SocketStream {
    int fd;
    explicit SocketStream(int f) : fd(f) {}
    ~SocketStream()
    {
        if (fd >= 0) {
            ::close(fd);
        }
    }
    SocketStream(const SocketStream&) = delete;
    SocketStream& operator=(const SocketStream&) = delete;

    std::size_t readSome(const ByteBuffer buffer)
    {
        const ssize_t got = ::read(fd, buffer.data(), buffer.size());
        if (got < 0) {
            throw std::runtime_error("socket read failed");
        }
        return static_cast<std::size_t>(got);
    }

    void readExact(const ByteBuffer buffer)
    {
        std::size_t got = 0;
        while (got < buffer.size()) {
            const ByteBuffer rest = buffer.subspan(got);
            const ssize_t r = ::read(fd, rest.data(), rest.size());
            if (r <= 0) {
                throw std::runtime_error("short read");
            }
            got += static_cast<std::size_t>(r);
        }
    }
    void writeAll(const ByteView data)
    {
        std::size_t off = 0;
        while (off < data.size()) {
            const ByteView rest = data.subspan(off);
            const ssize_t w = ::write(fd, rest.data(), rest.size());
            if (w < 0) {
                throw std::runtime_error("write error");
            }
            off += static_cast<std::size_t>(w);
        }
    }
};

struct Pending {
    Bytes toDer;
    DeliveryEnvelope envelope;
};

Pending makeSealed(const Key& sealingPublic, const std::string& kind,
    const std::string& mailbox, const std::string& deliveryId, const Bytes& pass)
{
    return Pending{sealingPublic.publicDer(), DeliveryEnvelope{kind, mailbox, deliveryId,
                                      kind == "content" ? std::optional<Bytes>(pass) : std::nullopt, {}, {}}};
}

const Bytes& answerKey()
{
    static const Bytes key = randomBytes(kDeliveryAnswerKeyBytes);
    return key;
}

Bytes sealWith(const Pending& pending, const Bytes& payload)
{
    DeliveryEnvelope envelope = pending.envelope;
    envelope.payloadDigest = keyDigest(payload);
    envelope.answerKey = answerKey();
    return sealDeliveryEnvelope(envelope, Key::fromPublicDer(pending.toDer));
}

const Key& servingKey()
{
    static const Key key = Key::generateSealing();
    return key;
}

FederationDeliverResult roundTrip(DeliveryEngine& engine, const Pending& pending, const Bytes& payload,
    const std::string& owner, const std::string& peer = std::string(),
    const Key& sealingKey = servingKey())
{
    int fds[2];
    CHECK(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
    SocketStream serverStream(fds[0]);
    SocketStream clientStream(fds[1]);

    std::thread serverThread([&engine, &serverStream, &sealingKey, &owner, &peer]() {
        federationServeOnce(serverStream, engine, kNow, peer, sealingKey, owner, GetCardFn{}, kNoDeadline);
    });
    const FederationDeliverResult result
        = federationSendDeliver(clientStream, sealWith(pending, payload), payload);
    serverThread.join();
    if (!result.deliveryId.empty()) {
        CHECK(deliveryAnswerHolds(answerKey(), result));
    }
    return result;
}

Bytes sealedCardQuery(const CardFetchQuery& query, const Bytes& cardKey)
{
    const std::string queryText = toJson(query).dump();
    return KeyedSeal(cardKey, kCardRequestLabel).seal(Bytes(queryText.begin(), queryText.end()));
}

// The reply as the dialling client reads it: opened under the key it sealed the query with.
FederationFetchResult roundTripCard(DeliveryEngine& engine, const CardFetchQuery& query,
    const GetCardFn& getCard, const std::string& owner, const Bytes& cardKey)
{
    int fds[2];
    CHECK(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
    SocketStream serverStream(fds[0]);
    SocketStream clientStream(fds[1]);

    std::thread serverThread([&engine, &serverStream, &getCard, &owner]() {
        federationServeOnce(
            serverStream, engine, kNow, std::string(), servingKey(), owner, getCard, kNoDeadline);
    });
    FederationFetchResult result
        = federationSendFetch(clientStream, "card", sealedCardQuery(query, cardKey));
    serverThread.join();
    if (result.ok) {
        const std::optional<SecretBytes> opened = KeyedSeal(cardKey, kCardReplyLabel).open(result.sealed);
        CHECK(opened.has_value());
        result.sealed = opened->bytes();
    }
    return result;
}

}  // namespace

int main()
try {
    const testutil::ScratchDir scratch("federation-test");
    const std::filesystem::path& root = scratch.path();
    DiskStorage storage(root);

    const std::string alice = toBase32(Bytes(32, 0x01));
    const Key sealingPublic = Key::fromPublicDer(servingKey().publicDer());
    DeliveryEngine engine(storage, DeliveryEngineOptions{});

    const Bytes secret = randomBytes(kDeliverySecretSize);
    const Bytes pass = deliveryPass(secret, std::string(52, 'b'));
    CHECK(storage.registerPasses(alice, {deliveryPassHandle(pass)}, kMaxPassesPerMailbox));

    const Bytes payload = {'f', 'e', 'd', '-', 'b', 'l', 'o', 'b'};

    {
        const Pending sealed = makeSealed(sealingPublic, "content", alice, "fmsg-1", pass);
        const FederationDeliverResult result = roundTrip(engine, sealed, payload, alice);
        CHECK(result.delivered);
        CHECK(storage.passCount(alice) == 1);
        CHECK(storage.getBlob(alice, "fmsg-1") == payload);
    }

    for (int i = 0; i < 100; ++i) {
        const Pending sealed = makeSealed(
            sealingPublic, "content", alice, "fmsg-again-" + std::to_string(i), pass);
        CHECK(roundTrip(engine, sealed, payload, alice).delivered);
    }
    CHECK(storage.passCount(alice) == 1);

    {
        const Pending sealed = makeSealed(sealingPublic, "content", alice, "fmsg-1", pass);
        const FederationDeliverResult result = roundTrip(engine, sealed, payload, alice);
        CHECK(result.delivered);
    }

    {
        const Bytes older = deliveryPass(randomBytes(kDeliverySecretSize), std::string(52, 'c'));
        CHECK(storage.registerPasses(alice, {sha256(older)}, kMaxPassesPerMailbox));
        const std::size_t held = storage.passCount(alice);
        for (const char* const id : {"fmsg-older", "fmsg-older-again"}) {
            const Pending sealed = makeSealed(sealingPublic, "content", alice, id, older);
            CHECK(roundTrip(engine, sealed, payload, alice).delivered);
            CHECK(storage.passCount(alice) == held);
            CHECK(storage.hasPass(alice, deliveryPassHandle(older)));
            CHECK(!storage.hasPass(alice, sha256(older)));
        }
        CHECK(storage.revokePasses(alice, {deliveryPassHandle(older)}) == 1);
        const Pending revoked = makeSealed(sealingPublic, "content", alice, "fmsg-older-revoked", older);
        CHECK(!roundTrip(engine, revoked, payload, alice).delivered);
    }

    {
        const Pending sealed = makeSealed(sealingPublic, "content", alice, "fmsg-2",
            deliveryPass(randomBytes(kDeliverySecretSize), std::string(52, 'b')));
        const FederationDeliverResult result = roundTrip(engine, sealed, payload, alice);
        CHECK(!result.delivered);
        CHECK(result.errorCode == "DELIVERY_REJECTED");
    }

    {
        const Pending sealed = makeSealed(sealingPublic, "content", alice, "fmsg-huge", pass);
        const FederationDeliverResult result
            = roundTrip(engine, sealed, Bytes(bazarish::kMaxMessagePayloadBytes + 1, 0x55), alice);
        CHECK(!result.delivered);
        CHECK(result.errorCode == "MESSAGE_TOO_LARGE");
    }

    {
        const Bytes stranger = deliveryPass(randomBytes(kDeliverySecretSize), std::string(52, 'z'));
        const Pending small
            = makeSealed(sealingPublic, "content", alice, "fmsg-probe-small", stranger);
        const FederationDeliverResult refusedSmall = roundTrip(engine, small, payload, alice);
        const Pending huge = makeSealed(sealingPublic, "content", alice, "fmsg-probe-huge", stranger);
        const FederationDeliverResult refusedHuge
            = roundTrip(engine, huge, Bytes(bazarish::kMaxMessagePayloadBytes + 1, 0x55), alice);
        CHECK(!refusedSmall.delivered);
        CHECK(!refusedHuge.delivered);
        CHECK(refusedHuge.errorCode == refusedSmall.errorCode);
        CHECK(refusedHuge.errorMessage == refusedSmall.errorMessage);
    }

    {
        const std::string newcomer = toBase32(Bytes(32, 0x66));
        const Pending sealed = makeSealed(sealingPublic, "contact", newcomer, "freq-big", {});
        const FederationDeliverResult result = roundTrip(engine, sealed,
            Bytes(bazarish::kMaxContactRequestBytes + 1, 0x55), newcomer);
        CHECK(!result.delivered);
        CHECK(result.errorCode == "CONTACT_REQUEST_TOO_LARGE");
    }

    {
        storage.setUserQuota(alice, kTinyQuotaBytes);
        const Pending sealed = makeSealed(sealingPublic, "content", alice, "fmsg-full", pass);
        const FederationDeliverResult result
            = roundTrip(engine, sealed, Bytes(kTinyQuotaBytes * 2, 0x77), alice);
        CHECK(!result.delivered);
        CHECK(result.errorCode == "STORAGE_FULL");
        CHECK(storage.passCount(alice) == 1);
        storage.setUserQuota(alice, kAmpleQuotaBytes);
    }

    {
        const Pending sealed = makeSealed(sealingPublic, "contact", alice, "freq-1", {});
        const FederationDeliverResult result = roundTrip(engine, sealed, Bytes(100, 0x33), alice);
        CHECK(result.delivered);
        CHECK(storage.getBlob(alice, "freq-1").size() == 100);
    }

    {
        storage.registerClient(alice, "client01", "install1", {}, {}, nowSeconds());
        const Pending sealed = makeSealed(sealingPublic, "contact", alice, "freq-replay", {});

        CHECK(roundTrip(engine, sealed, Bytes(100, 0x44), alice).delivered);
        CHECK(storage.hasBlob(alice, "freq-replay"));

        storage.ackBlob(alice, "freq-replay", "client01");
        CHECK(!storage.hasBlob(alice, "freq-replay"));

        CHECK(roundTrip(engine, sealed, Bytes(100, 0x44), alice).delivered);
        CHECK(!storage.hasBlob(alice, "freq-replay"));
    }

    {
        const Key wrong = Key::generateSealing();
        const Pending sealed = makeSealed(Key::fromPublicDer(wrong.publicDer()), "content", alice,
            "fmsg-3", pass);
        const FederationDeliverResult result = roundTrip(engine, sealed, payload, alice);
        CHECK(!result.delivered);
        CHECK(result.errorCode == "DELIVERY_REJECTED");
    }

    {
        const Key destKey = Key::generateSealing();
        const Pending sealed
            = makeSealed(Key::fromPublicDer(destKey.publicDer()), "content", alice, "fdest-1", pass);
        CHECK(roundTrip(engine, sealed, Bytes(50, 0x55), alice, {}, destKey).delivered);
        CHECK(storage.getBlob(alice, "fdest-1").size() == 50);

        const Pending sealedHome
            = makeSealed(Key::fromPublicDer(destKey.publicDer()), "content", alice, "fdest-2", pass);
        CHECK(!roundTrip(engine, sealedHome, Bytes(50, 0x55), alice).delivered);
    }

    {
        const std::string target = toBase32(Bytes(32, 0x46));
        const Bytes oversized(bazarish::kMaxContactRequestBytes + 1, 0x55);
        for (std::size_t i = 0; i <= bazarish::kContactRequestsPerMinute; ++i) {
            const FederationDeliverResult refused = roundTrip(engine,
                makeSealed(sealingPublic, "contact", target, "big-" + std::to_string(i), {}), oversized, target);
            CHECK(refused.errorCode == "CONTACT_REQUEST_TOO_LARGE");
        }
        CHECK(roundTrip(engine, makeSealed(sealingPublic, "contact", target, "fits", {}), Bytes(64, 0x41), target)
                  .delivered);
    }

    {
        const Bytes payload(64, 0x41);
        const Bytes oversized(bazarish::kMaxContactRequestBytes + 1, 0x55);
        const auto answers = [&](const std::string& owner, const std::string& mailbox) {
            const auto ask = [&](const std::string& id, const Bytes& named, const Bytes& carried) {
                const DeliveryEngine::Outcome outcome = engine.deliver(
                    sealWith(makeSealed(sealingPublic, "contact", mailbox, id, {}), named), carried, kNow,
                    servingKey(), owner, "peer-of-" + owner);
                return outcome.delivered ? std::string("delivered") : outcome.errorCode;
            };
            return std::vector<std::string>{ask("big", oversized, oversized), ask("forged", payload, Bytes(64, 0x42)),
                ask("first", payload, payload), ask("first", payload, payload), ask("second", payload, payload)};
        };
        const std::string served = toBase32(Bytes(32, 0x47));
        const std::vector<std::string> expected{
            "CONTACT_REQUEST_TOO_LARGE", "DELIVERY_REJECTED", "delivered", "delivered", "CONTACT_RATE_LIMITED"};
        CHECK(answers(served, served) == expected);
        CHECK(answers(toBase32(Bytes(32, 0x48)), toBase32(Bytes(32, 0x49))) == expected);
        CHECK(storage.listPending(served, "dev").size() == 1);
    }

    {
        const std::string stranger = toBase32(Bytes(32, 0x44));
        const Bytes payload(64, 0x41);
        for (std::size_t i = 0; i < bazarish::kContactRequestsPerMinute; ++i) {
            const FederationDeliverResult result = roundTrip(engine,
                makeSealed(sealingPublic, "contact", stranger, "cap-" + std::to_string(i), {}),
                payload, stranger);
            CHECK(result.delivered);
        }
        CHECK(storage.listPending(stranger, "dev").size()
            == bazarish::kContactRequestsPerMinute);

        const FederationDeliverResult refused = roundTrip(engine,
            makeSealed(sealingPublic, "contact", stranger, "cap-over", {}), payload, stranger);
        CHECK(!refused.delivered);
        CHECK(refused.errorCode == "CONTACT_RATE_LIMITED");

        const FederationDeliverResult refusedOther = roundTrip(engine,
            makeSealed(sealingPublic, "contact", toBase32(Bytes(32, 0x55)), "cap-other", {}),
            payload, stranger);
        CHECK(!refusedOther.delivered);
        CHECK(refusedOther.errorCode == refused.errorCode);

        CHECK(roundTrip(engine,
            makeSealed(sealingPublic, "contact", stranger, "cap-0", {}), payload, stranger)
                  .delivered);
    }

    {
        const std::string crowded = toBase32(Bytes(32, 0x45));
        const Bytes payload(64, 0x41);
        const auto ask = [&](const std::string& id, const std::int64_t at) {
            return engine.deliver(sealWith(makeSealed(sealingPublic, "contact", crowded, id, {}), payload), payload,
                at, servingKey(), crowded, std::string());
        };
        std::int64_t at = kNow;
        for (std::size_t i = 0; i < bazarish::kMaxPendingContactRequests; ++i) {
            CHECK(ask("crowd-" + std::to_string(i), at).delivered);
            at += kSecondsPerMinute;
        }
        const DeliveryEngine::Outcome refused = ask("crowd-over", at);
        CHECK(!refused.delivered);
        CHECK(refused.errorCode == "CONTACT_RATE_LIMITED");
        CHECK(ask("crowd-0", at).delivered);
    }

    {
        const std::string full = toBase32(Bytes(32, 0x46));
        storage.setUserQuota(full, kTinyQuotaBytes);
        const Bytes tooBig(kTinyQuotaBytes + 1, 0x41);
        const DeliveryEngine::Outcome refused = engine.deliver(
            sealWith(makeSealed(sealingPublic, "contact", full, "into-full", {}), tooBig), tooBig, kNow, servingKey(),
            full, std::string());
        CHECK(!refused.delivered);
        CHECK(refused.errorCode == "CONTACT_RATE_LIMITED");
    }

    {
        const Bytes payload(64, 0x41);
        const std::string source = "requester.b32.i2p";
        const auto request = [&](const std::string& to, const std::string& id) {
            return makeSealed(sealingPublic, "contact", to, id, {});
        };
        const std::string firstTo = toBase32(Bytes(32, 0x80));
        const Pending first = request(firstTo, "source-first");
        CHECK(roundTrip(engine, first, payload, firstTo, source).delivered);
        CHECK(roundTrip(engine, first, payload, firstTo, source).delivered);

        const FederationDeliverResult refused = roundTrip(
            engine, request(firstTo, "source-again"), payload, firstTo, source);
        CHECK(!refused.delivered);
        CHECK(refused.errorCode == "CONTACT_RATE_LIMITED");
        CHECK(roundTrip(engine, request(firstTo, "source-elsewhere"), payload, firstTo,
            "another.b32.i2p")
                  .delivered);

        const std::string secondTo = toBase32(Bytes(32, 0x81));
        CHECK(roundTrip(engine, request(secondTo, "source-second"), payload, secondTo, source)
                  .delivered);

        const Pending later = request(firstTo, "source-later");
        CHECK(!engine
                   .deliver(sealWith(later, payload), payload, kNow + kContactSourceMemorySeconds - 1, servingKey(),
                       firstTo, source)
                   .delivered);
        CHECK(engine
                  .deliver(sealWith(later, payload), payload, kNow + kContactSourceMemorySeconds, servingKey(),
                      firstTo, source)
                  .delivered);
        CHECK(roundTrip(engine, makeSealed(sealingPublic, "content", alice, "source-mail", pass),
            payload, alice, source)
                  .delivered);
    }

    {
        const std::int64_t later = kNow + kSecondsPerHour;
        const Bytes busySecret = randomBytes(kDeliverySecretSize);
        const Bytes busy = deliveryPass(busySecret, std::string(52, 'c'));
        const Bytes quiet = deliveryPass(randomBytes(kDeliverySecretSize), std::string(52, 'd'));
        CHECK(storage.registerPasses(
            alice, {deliveryPassHandle(busy), deliveryPassHandle(quiet)}, kMaxPassesPerMailbox));
        const Bytes payload(16, 0x42);
        const auto mail = [&](const Bytes& with, const std::string& id, const std::int64_t at) {
            return engine.deliver(sealWith(makeSealed(sealingPublic, "content", alice, id, with), payload), payload,
                at, servingKey(), alice, "bot.b32.i2p");
        };
        for (std::size_t i = 0; i < kMailPerPassPerMinute; ++i) {
            CHECK(mail(busy, "busy-" + std::to_string(i), later).delivered);
        }
        const DeliveryEngine::Outcome refused = mail(busy, "busy-over", later);
        CHECK(!refused.delivered);
        CHECK(refused.errorCode == "CONTACT_RATE_LIMITED");
        CHECK(mail(busy, "busy-0", later).delivered);
        CHECK(mail(quiet, "quiet-0", later).delivered);
        CHECK(mail(busy, "busy-over", later + kSecondsPerMinute).delivered);
    }

    {
        const std::string stranger = toBase32(Bytes(32, 0x33));
        const Bytes payload(64, 0x41);
        const Pending sealedForStranger
            = makeSealed(sealingPublic, "contact", stranger, "wrong-dest", {});
        const FederationDeliverResult answered
            = roundTrip(engine, sealedForStranger, payload, alice);
        CHECK(answered.delivered);
        CHECK(storage.listPending(stranger, "dev").empty());
        CHECK(storage.usage(stranger) == 0);

        const FederationDeliverResult real = roundTrip(engine,
            makeSealed(sealingPublic, "contact", stranger, "wrong-dest", {}), payload, stranger);
        CHECK(real.delivered);
        CHECK(storage.listPending(stranger, "dev").size() == 1);
    }

    {
        const Bytes cardDer(200, 0x5a);
        const Bytes aliceKey = newLinkKey();
        const GetCardFn getCard = [&](const std::string& fp) -> std::optional<HeldCard> {
            if (fp == alice) {
                return HeldCard{cardDer, aliceKey};
            }
            return std::nullopt;
        };

        const FederationFetchResult ok
            = roundTripCard(engine, CardFetchQuery{alice}, getCard, alice, aliceKey);
        CHECK(ok.ok);
        CHECK(ok.sealed == cardDer);

        const FederationFetchResult wrongKey
            = roundTripCard(engine, CardFetchQuery{alice}, getCard, alice, newLinkKey());
        CHECK(!wrongKey.ok);
        CHECK(wrongKey.errorCode == "CARD_UNKNOWN");

        const std::string cardless = toBase32(Bytes(32, 0x77));
        const FederationFetchResult unknown
            = roundTripCard(engine, CardFetchQuery{cardless}, getCard, cardless, aliceKey);
        CHECK(!unknown.ok);
        CHECK(unknown.errorCode == "CARD_UNKNOWN");

        const FederationFetchResult noFn
            = roundTripCard(engine, CardFetchQuery{alice}, GetCardFn{}, alice, aliceKey);
        CHECK(!noFn.ok);
        CHECK(noFn.errorCode == "CARD_UNKNOWN");

        const std::string bob = toBase32(Bytes(32, 0x0b));
        const GetCardFn nodeWide = [&](const std::string& fp) -> std::optional<HeldCard> {
            if (fp == alice || fp == bob) {
                return HeldCard{cardDer, aliceKey};
            }
            return std::nullopt;
        };
        const FederationFetchResult own
            = roundTripCard(engine, CardFetchQuery{alice}, nodeWide, alice, aliceKey);
        CHECK(own.ok);
        CHECK(own.sealed == cardDer);

        const FederationFetchResult neighbour
            = roundTripCard(engine, CardFetchQuery{bob}, nodeWide, alice, aliceKey);
        CHECK(!neighbour.ok);
        CHECK(neighbour.errorCode == "CARD_UNKNOWN");
        const FederationFetchResult absent = roundTripCard(
            engine, CardFetchQuery{toBase32(Bytes(32, 0x99))}, nodeWide, alice, aliceKey);
        CHECK(absent.errorCode == neighbour.errorCode);

        CHECK(sealedCardQuery(CardFetchQuery{alice}, aliceKey).size()
            == sealedCardQuery(CardFetchQuery{bob}, newLinkKey()).size());
        const Bytes onTheWire = sealedCardQuery(CardFetchQuery{alice}, aliceKey);
        CHECK(std::search(onTheWire.begin(), onTheWire.end(), alice.begin(), alice.end())
            == onTheWire.end());
    }

    {
        const Pending sealed = makeSealed(sealingPublic, "content", alice, "fmsg-answered", pass);
        const FederationDeliverResult result = roundTrip(engine, sealed, payload, alice);
        CHECK(result.delivered);
        CHECK(result.deliveryId == "fmsg-answered");
        CHECK(deliveryAnswerHolds(answerKey(), result));
        CHECK(!deliveryAnswerHolds(randomBytes(kDeliveryAnswerKeyBytes), result));
        FederationDeliverResult turned = result;
        turned.delivered = false;
        turned.errorCode = "MAILBOX_FULL";
        CHECK(!deliveryAnswerHolds(answerKey(), turned));

        const Pending swapped = makeSealed(sealingPublic, "content", alice, "fmsg-swapped", pass);
        Bytes other = payload;
        other.push_back(0x01);
        int fds[2];
        CHECK(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
        SocketStream serverStream(fds[0]);
        SocketStream clientStream(fds[1]);
        std::thread serverThread([&engine, &serverStream, &alice]() {
            federationServeOnce(serverStream, engine, kNow, std::string(), servingKey(), alice, GetCardFn{}, kNoDeadline);
        });
        const FederationDeliverResult refused = federationSendDeliver(clientStream, sealWith(swapped, payload), other);
        serverThread.join();
        CHECK(!refused.delivered);
        CHECK(refused.errorCode == "DELIVERY_REJECTED");
        CHECK(deliveryAnswerHolds(answerKey(), refused));
        CHECK(!storage.hasBlob(alice, "fmsg-swapped"));
    }

    {
        int fds[2];
        CHECK(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
        SocketStream serverStream(fds[0]);
        SocketStream clientStream(fds[1]);
        std::thread serverThread([&engine, &serverStream, &alice]() {
            federationServeOnce(
                serverStream, engine, kNow, std::string(), servingKey(), alice, GetCardFn{}, kNoDeadline);
        });
        const std::string truncated = "{\"op\":\"deli";
        CHECK(::write(fds[1], truncated.data(), truncated.size())
            == static_cast<ssize_t>(truncated.size()));
        CHECK(::shutdown(fds[1], SHUT_WR) == 0);
        std::string answer;
        char byte = 0;
        while (::read(fds[1], &byte, 1) == 1 && byte != '\n') {
            answer.push_back(byte);
        }
        serverThread.join();
        CHECK(!answer.empty());
        CHECK(answer.find("DELIVERY_REJECTED") != std::string::npos);
    }

    return 0;
} catch (...) {
    return testutil::failed();
}
