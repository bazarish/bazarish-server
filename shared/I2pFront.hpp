// Bazarish project (c) 2026
#pragma once

#include <bazarish/I2p.hpp>

#include <atomic>
#include <cstddef>
#include <filesystem>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

namespace bazarish::server {

// One destination whose streams are relayed to a loopback listener.
class I2pFront {
public:
    I2pFront(i2p::Router& router, const i2p::Keys& keys, i2p::Privacy privacy, const std::string& label,
        int localPort);
    ~I2pFront();

    I2pFront(const I2pFront&) = delete;
    I2pFront& operator=(const I2pFront&) = delete;

    std::string address() const { return address_; }
    bool ready() const;
    void stop();

    static i2p::Keys keysAt(const std::filesystem::path& keysFile);

private:
    struct Relay {
        std::thread thread;
        std::shared_ptr<i2p::Stream> stream;
        int fd = -1;
        std::shared_ptr<std::atomic<bool>> finished;
    };

    void acceptLoop();
    std::size_t reapRelays(bool all);

    const std::string label_;
    const int localPort_;
    std::shared_ptr<i2p::Endpoint> endpoint_;
    std::string address_;
    std::thread acceptThread_;
    std::atomic<bool> running_{true};
    std::mutex relaysMutex_;
    std::list<Relay> relays_;
};

}  // namespace bazarish::server
