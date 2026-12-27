// Bazarish project (c) 2026
#include "I2pFront.hpp"
#include "TestUtil.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/I2p.hpp>
#include <bazarish/I2pAddress.hpp>

#include <boost/asio/buffer.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/read_until.hpp>
#include <boost/asio/write.hpp>

#include <sys/socket.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <list>
#include <string>
#include <thread>

namespace asio = boost::asio;
using asio::ip::tcp;

namespace {

constexpr std::size_t kLimit = 2;
constexpr std::size_t kCallers = 5;
constexpr std::chrono::milliseconds kHeldFor{300};

tcp::endpoint anyLoopbackPort()
{
    return {asio::ip::make_address("127.0.0.1"), 0};
}

class SamBridge {
public:
    explicit SamBridge(const bazarish::i2p::Keys& keys)
        : door_(io_, anyLoopbackPort())
        , privateKeys_(bazarish::standardToI2pBase64(bazarish::toBase64(keys.blob())))
        , publicKeys_(keys.publicBase64())
        , accepting_([this]() { accept(); })
    {
    }

    ~SamBridge()
    {
        stopping_.store(true);
        (void)::shutdown(door_.native_handle(), SHUT_RDWR);
        accepting_.join();
        for (Served& served : served_) {
            (void)::shutdown(served.socket.native_handle(), SHUT_RDWR);
            served.thread.join();
        }
    }

    int port() const { return door_.local_endpoint().port(); }
    std::size_t delivered() const { return delivered_.load(); }
    std::size_t refused() const { return refused_.load(); }

private:
    struct Served {
        tcp::socket socket;
        std::thread thread;
    };

    void accept()
    {
        while (!stopping_.load()) {
            boost::system::error_code failed;
            tcp::socket socket = door_.accept(failed);
            if (failed) {
                return;
            }
            Served& served = served_.emplace_back(Served{std::move(socket), {}});
            served.thread = std::thread([this, &served]() { serve(served.socket); });
        }
    }

    void serve(tcp::socket& socket)
    {
        std::string asked;
        boost::system::error_code failed;
        bool carries = false;
        for (;;) {
            const std::size_t length = asio::read_until(socket, asio::dynamic_buffer(asked), '\n', failed);
            if (failed) {
                refused_ += carries && !stopping_.load() ? 1 : 0;
                return;
            }
            const std::string line = asked.substr(0, length);
            asked.erase(0, length);
            std::string answer;
            if (line.starts_with("HELLO")) {
                answer = "HELLO REPLY RESULT=OK VERSION=3.3\n";
            } else if (line.starts_with("SESSION CREATE")) {
                answer = "SESSION STATUS RESULT=OK DESTINATION=" + privateKeys_ + "\n";
            } else if (line.starts_with("NAMING LOOKUP")) {
                answer = "NAMING REPLY RESULT=OK NAME=ME VALUE=" + publicKeys_ + "\n";
            } else if (line.starts_with("STREAM ACCEPT")) {
                answer = "STREAM STATUS RESULT=OK\n";
                if (callers_.fetch_add(1) < kCallers) {
                    answer += bazarish::i2p::Keys::generate().publicBase64() + "\n";
                    carries = true;
                    ++delivered_;
                }
            }
            asio::write(socket, asio::buffer(answer), failed);
        }
    }

    asio::io_context io_;
    tcp::acceptor door_;
    const std::string privateKeys_;
    const std::string publicKeys_;
    std::atomic<bool> stopping_{false};
    std::atomic<std::size_t> callers_{0};
    std::atomic<std::size_t> delivered_{0};
    std::atomic<std::size_t> refused_{0};
    std::list<Served> served_;
    std::thread accepting_;
};

}  // namespace

int main()
try {
    const testutil::ScratchDir scratch("facade-limit");
    const bazarish::i2p::Keys keys = bazarish::i2p::Keys::generate();
    SamBridge bridge(keys);
    asio::io_context io;
    const tcp::acceptor listener(io, anyLoopbackPort());

    bazarish::facade::I2pFront::Options options;
    options.stateDir = scratch.path();
    options.localPort = listener.local_endpoint().port();
    options.samHost = "127.0.0.1";
    options.samPort = bridge.port();
    options.maxConnections = kLimit;
    bazarish::facade::I2pFront front(options, keys);
    front.start();
    CHECK(testutil::waitFor([&bridge]() { return bridge.delivered() == kCallers; }));
    CHECK(testutil::waitFor([&bridge]() { return bridge.refused() == kCallers - kLimit; }));
    std::this_thread::sleep_for(kHeldFor);
    CHECK(bridge.refused() == kCallers - kLimit);
    front.stop();

    std::printf("TestConnectionLimit ok\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
