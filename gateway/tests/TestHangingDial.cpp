// Bazarish project (c) 2026
#include "Conduit.hpp"
#include "Gateway.hpp"

#include <TlsPipe.hpp>

#include "TestRouter.hpp"
#include "TestUtil.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/Crypto.hpp>
#include <bazarish/I2p.hpp>
#include <bazarish/Tls.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>

#include <sys/socket.h>

#include <chrono>
#include <cstdio>
#include <exception>
#include <filesystem>
#include <future>
#include <memory>
#include <stop_token>
#include <string>
#include <thread>
#include <vector>

using namespace bazarish;
using namespace bazarish::gateway;
using boost::asio::ip::tcp;
using std::chrono::steady_clock;

namespace {

constexpr const char* kPath = "/3c7a90e1d5b2";
constexpr const char* kSilentDest = "fkc4nkqn6k2bwrqsgbabnkyx4g5s2cp3nvnrdnkqxz4bzcbzrfaa.b32.i2p";
constexpr std::chrono::seconds kLongDeadline{60};
constexpr std::chrono::seconds kShortDeadline{1};
constexpr std::chrono::seconds kEndsWithin{5};
constexpr std::chrono::milliseconds kHangsFor{300};
constexpr std::size_t kLineBytes = 1024;

class SilentListener {
public:
    SilentListener()
        : acceptor_(io_, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0))
    {
    }

    int port() const { return acceptor_.local_endpoint().port(); }

    int accept()
    {
        tcp::socket socket(io_);
        acceptor_.accept(socket);
        return socket.release();
    }

private:
    boost::asio::io_context io_;
    tcp::acceptor acceptor_;
};

template <typename Dial>
steady_clock::duration failsAfter(const Dial& dial)
{
    const steady_clock::time_point started = steady_clock::now();
    CHECK_THROWS(dial());
    return steady_clock::now() - started;
}

template <typename Dial>
void checkCalledOff(const Dial& dial)
{
    std::stop_source stop;
    std::jthread caller([&stop]() {
        std::this_thread::sleep_for(kHangsFor);
        stop.request_stop();
    });
    const steady_clock::duration took = failsAfter([&]() { dial(stop.get_token()); });
    CHECK(took >= kHangsFor && took < kEndsWithin);
    CHECK(failsAfter([&]() { dial(stop.get_token()); }) < kEndsWithin);
}

void checkGatewayStops(const std::filesystem::path& root, const std::string& pin)
{
    SilentListener silent;
    Settings settings;
    settings.listenHost = "127.0.0.1";
    settings.listenPort = 0;
    settings.basePath = kPath;
    settings.stateDir = root / "state";
    settings.notFoundBody = "<html>nothing</html>";
    settings.direct = {DirectRoute{kSilentDest, "127.0.0.1", silent.port(), pin}};

    i2p::Router engine(i2p::offlineRouter(root / "i2p"));
    Gateway gateway(settings, engine);
    i2p::RouterConfig borrowed;
    borrowed.backend = i2p::Backend::eGateway;
    borrowed.gatewayHost = "127.0.0.1";
    borrowed.gatewayPort = gateway.start();
    borrowed.gatewayPath = kPath;
    borrowed.gatewayFingerprint = gateway.fingerprint();
    borrowed.gatewayTls = false;
    i2p::Router client(borrowed);
    client.start();

    i2p::EndpointConfig dialling;
    dialling.privacy = i2p::Privacy::eMinimal;
    dialling.published = false;
    const std::shared_ptr<i2p::Endpoint> endpoint = client.createEndpoint(dialling);
    std::future<bool> opened = std::async(std::launch::async,
        [&endpoint]() { return endpoint->connect(kSilentDest, kLongDeadline) != nullptr; });
    CHECK(testutil::waitFor([&]() { return gateway.dials() > 0; }));
    std::this_thread::sleep_for(kHangsFor);

    const steady_clock::time_point stopping = steady_clock::now();
    gateway.stop();
    CHECK(steady_clock::now() - stopping < kEndsWithin);
    endpoint->stop();
    client.stop();
    CHECK(!opened.get());
}

}  // namespace

int main()
try {
    const testutil::ScratchDir scratch("gateway-hanging-dial");
    const std::filesystem::path& root = scratch.path();
    const tls::Credential own = tls::selfSigned(root / "gateway");
    const tls::Credential served = tls::selfSigned(root / "server");

    {
        SilentListener silent;
        const DirectRoute route{kSilentDest, "127.0.0.1", silent.port(), served.pin};
        checkCalledOff([&route](const std::stop_token& stop) { (void)overTls(route, kLongDeadline, stop); });
        CHECK(failsAfter([&route]() { (void)overTls(route, kShortDeadline, {}); }) < kEndsWithin);
    }

    SilentListener listener;
    const ServerLink link{"127.0.0.1", listener.port(), served.pin};
    std::vector<std::unique_ptr<server::TlsPipe>> held;
    const auto answers = [&](const std::string& answer) {
        return std::async(std::launch::async, [&listener, &served, &held, answer]() {
            held.push_back(server::TlsPipe::serve(AF_INET, listener.accept(), served, kLongDeadline));
            (void)held.back()->readLine(kLineBytes);
            if (!answer.empty()) {
                held.back()->writeAll(viewOf(answer));
            }
        });
    };
    const auto ask = [&](const std::chrono::seconds deadline, const std::stop_token& stop) {
        return overServer(link, own, kSilentDest, "sender", deadline, stop);
    };

    {
        const std::future<void> mute = answers({});
        CHECK(failsAfter([&]() { (void)ask(kShortDeadline, {}); }) < kEndsWithin);
        mute.wait();
    }
    {
        const std::future<void> mute = answers({});
        std::stop_source stop;
        std::jthread caller([&stop]() {
            std::this_thread::sleep_for(kHangsFor);
            stop.request_stop();
        });
        CHECK(failsAfter([&]() { (void)ask(kLongDeadline, stop.get_token()); }) < kEndsWithin);
        mute.wait();
    }
    {
        std::future<void> answering = answers("{\"ok\":true}\n");
        const std::unique_ptr<Conduit> open = ask(kShortDeadline, {});
        answering.get();
        std::this_thread::sleep_for(kShortDeadline + kHangsFor);
        const std::string late = "still open\n";
        open->writeAll(viewOf(late));
        CHECK(held.back()->readLine(kLineBytes) + "\n" == late);
    }

    checkGatewayStops(root, served.pin);

    std::printf("TestHangingDial ok\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
