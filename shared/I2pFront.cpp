// Bazarish project (c) 2026
#include "I2pFront.hpp"

#include "Relay.hpp"

#include <bazarish/Log.hpp>
#include <bazarish/PrivateFile.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <exception>
#include <utility>

namespace bazarish::server {

namespace {

constexpr int kAcceptTimeoutSeconds = 30;
constexpr std::size_t kMaxRelaysInFlight = 64;
constexpr char kLoopback[] = "127.0.0.1";

int connectLocal(const int port)
{
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<std::uint16_t>(port));
    if (::inet_pton(AF_INET, kLoopback, &addr.sin_addr) != 1
        || ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

}  // namespace

i2p::Keys I2pFront::keysAt(const std::filesystem::path& keysFile)
{
    if (std::filesystem::exists(keysFile)) {
        return i2p::Keys::fromBlob(readFileBytes(keysFile));
    }
    i2p::Keys made = i2p::Keys::generate();
    const Bytes blob = made.blob();
    writePrivateFile(keysFile, std::string(blob.begin(), blob.end()));
    log::info("made the keys of an I2P address in {}", keysFile.string());
    return made;
}

I2pFront::I2pFront(i2p::Router& router, const i2p::Keys& keys, const i2p::Privacy privacy,
    const std::string& label, const int localPort)
    : label_(label)
    , localPort_(localPort)
{
    address_ = i2p::routingHost(keys.publicBase64());
    i2p::EndpointConfig config;
    config.keys = keys;
    config.privacy = privacy;
    config.label = label;
    endpoint_ = router.createEndpoint(config);
    acceptThread_ = std::thread([this]() { acceptLoop(); });
    log::info("{} over I2P at {}", label_, address_);
}

I2pFront::~I2pFront()
{
    stop();
}

bool I2pFront::ready() const
{
    return endpoint_ && endpoint_->ready();
}

void I2pFront::stop()
{
    running_ = false;
    if (endpoint_) {
        endpoint_->stop();
    }
    if (acceptThread_.joinable()) {
        acceptThread_.join();
    }
    (void)reapRelays(true);
    endpoint_.reset();
}

std::size_t I2pFront::reapRelays(const bool all)
{
    std::list<Relay> done;
    std::size_t left = 0;
    {
        const std::lock_guard<std::mutex> lock(relaysMutex_);
        for (auto it = relays_.begin(); it != relays_.end();) {
            if (all || it->finished->load()) {
                done.splice(done.end(), relays_, it++);
            } else {
                ++it;
            }
        }
        left = relays_.size();
    }
    for (Relay& gone : done) {
        if (!gone.finished->load()) {
            gone.stream->close();
            (void)::shutdown(gone.fd, SHUT_RDWR);
        }
        gone.thread.join();
        if (::close(gone.fd) != 0) {
            log::warn("{} front: closing a relay's socket failed", label_);
        }
    }
    return left;
}

void I2pFront::acceptLoop()
{
    while (running_) {
        std::string peer;
        std::unique_ptr<i2p::Stream> stream;
        try {
            stream = endpoint_->accept(peer, std::chrono::seconds(kAcceptTimeoutSeconds));
        } catch (const std::exception& error) {
            if (running_) {
                log::error("the {} address takes no more streams: {}", label_, error.what());
            }
            return;
        }
        if (!stream) {
            continue;
        }
        if (reapRelays(false) >= kMaxRelaysInFlight) {
            log::warn("{} front: {} relays already in flight; refusing one", label_, kMaxRelaysInFlight);
            stream->close();
            continue;
        }
        const int fd = connectLocal(localPort_);
        if (fd < 0) {
            log::warn("{} front: the loopback listener refused the relay", label_);
            stream->close();
            continue;
        }
        const std::shared_ptr<i2p::Stream> held = std::move(stream);
        const std::shared_ptr<std::atomic<bool>> finished = std::make_shared<std::atomic<bool>>(false);
        const std::lock_guard<std::mutex> lock(relaysMutex_);
        relays_.push_back(Relay{std::thread([held, fd, finished]() {
                                    facade::relay(*held, fd);
                                    finished->store(true);
                                }),
            held, fd, finished});
    }
}

}  // namespace bazarish::server
