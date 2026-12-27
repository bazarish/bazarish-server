// Bazarish project (c) 2026
#include "GatewayLink.hpp"
#include "TestUtil.hpp"

#include "DeliveryEngine.hpp"
#include "DiskStorage.hpp"
#include "PerUserDestinations.hpp"

#include <TlsPipe.hpp>

#include <bazarish/Crypto.hpp>
#include <bazarish/DeliveryEnvelope.hpp>
#include <bazarish/FederationFrame.hpp>
#include <bazarish/Hybrid.hpp>
#include <bazarish/I2p.hpp>
#include <bazarish/Tls.hpp>

#include <nlohmann/json.hpp>

#include <netinet/in.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace bazarish;
using namespace bazarish::server;
namespace fs = std::filesystem;

namespace {

constexpr std::chrono::seconds kDeadline{5};
constexpr std::chrono::milliseconds kOutOfDescriptorsFor{300};
constexpr std::size_t kLineBytes = 64 * 1024;
constexpr int kDelegationDays = 1;
constexpr std::size_t kAccountIdBytes = 32;

const std::string kWatch = nlohmann::json({{"watch", true}}).dump() + "\n";

Bytes contactRequest(const Key& servingPublic, const std::string& mailbox, const std::string& id, const Bytes& payload)
{
    return bazarish::sealDeliveryEnvelope(bazarish::DeliveryEnvelope{"contact", mailbox, id, std::nullopt,
                                              bazarish::keyDigest(payload),
                                              bazarish::randomBytes(bazarish::kDeliveryAnswerKeyBytes)},
        servingPublic);
}

std::vector<std::string> listed(TlsPipe& pipe)
{
    const nlohmann::json line = nlohmann::json::parse(pipe.readLine(kLineBytes));
    std::vector<std::string> dests;
    for (const nlohmann::json& dest : line.at("dests")) {
        dests.push_back(dest.get<std::string>());
    }
    std::sort(dests.begin(), dests.end());
    return dests;
}

std::unique_ptr<TlsPipe> streamTo(const int port, const tls::Credential& server,
    const tls::Credential& gateway, const std::string& to, const std::string& from)
{
    std::unique_ptr<TlsPipe> pipe
        = TlsPipe::dial("127.0.0.1", port, server.pin, kDeadline, gateway);
    const std::string preface = nlohmann::json({{"to", to}, {"from", from}}).dump() + "\n";
    pipe->writeAll(bazarish::viewOf(preface));
    return pipe;
}

class Sender {
public:
    explicit Sender(TlsPipe& pipe)
        : pipe_(pipe)
    {
    }

    std::size_t readSome(const bazarish::ByteBuffer buffer) { return pipe_.readSome(buffer); }

    void readExact(const bazarish::ByteBuffer buffer)
    {
        std::size_t done = 0;
        while (done < buffer.size()) {
            const std::size_t got = pipe_.readSome(buffer.subspan(done));
            if (got == 0) {
                throw std::runtime_error("the server ended the stream early");
            }
            done += got;
        }
    }

    void writeAll(const bazarish::ByteView data) { pipe_.writeAll(data); }

private:
    TlsPipe& pipe_;
};

FederationDeliverResult deliver(TlsPipe& pipe, const Bytes& sealed, const Bytes& payload)
{
    Sender sender(pipe);
    return federationSendDeliver(sender, sealed, payload);
}

bool answeredOk(TlsPipe& pipe)
{
    return nlohmann::json::parse(pipe.readLine(kLineBytes)).value("ok", false);
}

bool cutOff(TlsPipe& pipe)
{
    try {
        (void)pipe.readLine(kLineBytes);
    } catch (const std::exception&) {
        return true;
    }
    return false;
}

}  // namespace

int main()
try {
    const testutil::ScratchDir scratch("gateway-link");
    const fs::path& root = scratch.path();
    DiskStorage storage(root / "storage");
    DeliveryEngine engine(storage, DeliveryEngineOptions{});
    std::unique_ptr<GatewayLink> linked;
    PerUserDestinations dests(std::nullopt, engine, root / "dests", i2p::Privacy::eMinimal, {},
        [&linked]() { linked->servedChanged(); });

    const tls::Credential server = tls::selfSigned(root / "server");
    const tls::Credential gateway = tls::selfSigned(root / "gateway");
    const tls::Credential stranger = tls::selfSigned(root / "stranger");

    linked = std::make_unique<GatewayLink>(
        server, std::vector<std::string>{gateway.pin}, [&dests]() { return dests.served(); },
        [&dests](const std::string& to, const std::string& from, TlsPipe& pipe) {
            return dests.serveDirect(to, from, pipe);
        });
    GatewayLink& link = *linked;
    const int port = link.start("127.0.0.1", 0);
    CHECK(port > 0);

    const std::string alice = toBase32(Bytes(kAccountIdBytes, 0x01));
    const std::string bob = toBase32(Bytes(kAccountIdBytes, 0x02));
    const i2p::Keys aliceKeys = i2p::Keys::generate().issueTransient(kDelegationDays);
    const i2p::Keys bobKeys = i2p::Keys::generate().issueTransient(kDelegationDays);
    const auto provisioned = [&dests](const std::string& user, const i2p::Keys& keys) {
        return dests.provision(user, toBase64(keys.blob()), keys.transientExpires(),
            Key::generateSealing().privatePem());
    };
    const PerUserDestinations::Assignment aliceServed = provisioned(alice, aliceKeys);

    {
        const std::unique_ptr<TlsPipe> refused
            = TlsPipe::dial("127.0.0.1", port, server.pin, kDeadline, stranger);
        refused->writeAll(bazarish::viewOf(kWatch));
        CHECK(cutOff(*refused));
    }

    const std::unique_ptr<TlsPipe> watch
        = TlsPipe::dial("127.0.0.1", port, server.pin, kDeadline, gateway);
    watch->writeAll(bazarish::viewOf(kWatch));
    CHECK(listed(*watch) == std::vector<std::string>{aliceServed.dest});

    const PerUserDestinations::Assignment bobServed = provisioned(bob, bobKeys);
    std::vector<std::string> both{aliceServed.dest, bobServed.dest};
    std::sort(both.begin(), both.end());
    CHECK(listed(*watch) == both);
    dests.forget(bob);
    CHECK(listed(*watch) == std::vector<std::string>{aliceServed.dest});

    {
        const std::unique_ptr<TlsPipe> gone
            = streamTo(port, server, gateway, bobServed.dest, "first-sender");
        CHECK(!answeredOk(*gone));
    }

    const Key servingPublic = Key::fromPublicDer(aliceServed.sealingKey->publicDer());
    const Bytes payload(kAccountIdBytes, 0x55);
    {
        const std::unique_ptr<TlsPipe> first
            = streamTo(port, server, gateway, aliceServed.dest, "first-sender");
        CHECK(answeredOk(*first));
        CHECK(deliver(*first, contactRequest(servingPublic, alice, "via-gateway-1", payload), payload)
                  .delivered);
    }
    {
        const std::unique_ptr<TlsPipe> again
            = streamTo(port, server, gateway, aliceServed.dest, "first-sender");
        CHECK(answeredOk(*again));
        const FederationDeliverResult limited
            = deliver(*again, contactRequest(servingPublic, alice, "via-gateway-2", payload), payload);
        CHECK(!limited.delivered);
        CHECK(limited.errorCode == "CONTACT_RATE_LIMITED");
    }
    {
        const std::unique_ptr<TlsPipe> other
            = streamTo(port, server, gateway, aliceServed.dest, "second-sender");
        CHECK(answeredOk(*other));
        CHECK(deliver(*other, contactRequest(servingPublic, alice, "via-gateway-2", payload), payload)
                  .delivered);
    }

    {
        const int client = ::socket(AF_INET, SOCK_STREAM, 0);
        CHECK(client >= 0);
        rlimit kept{};
        CHECK(::getrlimit(RLIMIT_NOFILE, &kept) == 0);
        const rlimit few{static_cast<rlim_t>(client) + 1, kept.rlim_max};
        CHECK(::setrlimit(RLIMIT_NOFILE, &few) == 0);
        std::vector<int> taken;
        for (int spare = ::dup(client); spare >= 0; spare = ::dup(client)) {
            taken.push_back(spare);
        }
        sockaddr_in at{};
        at.sin_family = AF_INET;
        at.sin_port = htons(static_cast<std::uint16_t>(port));
        at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        const int connected = ::connect(client, reinterpret_cast<const sockaddr*>(&at), sizeof(at));
        std::this_thread::sleep_for(kOutOfDescriptorsFor);
        CHECK(::setrlimit(RLIMIT_NOFILE, &kept) == 0);
        for (const int spare : taken) {
            CHECK(::close(spare) == 0);
        }
        CHECK(connected == 0 && ::close(client) == 0);
        const std::unique_ptr<TlsPipe> after
            = streamTo(port, server, gateway, aliceServed.dest, "third-sender");
        CHECK(answeredOk(*after));
    }

    link.setGateways({});
    CHECK(cutOff(*watch));

    link.stop();
    std::printf("TestGatewayLink: all checks passed\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
