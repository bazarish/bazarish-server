// Bazarish project (c) 2026
#pragma once

#include <bazarish/I2p.hpp>
#include <bazarish/Tls.hpp>

#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <stop_token>
#include <string>

namespace bazarish::gateway {

class Conduit {
public:
    virtual ~Conduit() = default;

    virtual std::size_t readSome(ByteBuffer buffer) = 0;
    virtual void writeAll(ByteView data) = 0;
    virtual void close() = 0;
    // Runs once the far end answers, at once if it has; on whichever thread learns it.
    virtual void whenAnswered(std::function<void()> handler) = 0;
};

struct DirectRoute {
    std::string dest;
    std::string host;
    int port = 0;
    std::string pin;
};

struct ServerLink {
    std::string host;
    int port = 0;
    std::string pin;

    friend bool operator==(const ServerLink&, const ServerLink&) = default;
};

std::unique_ptr<Conduit> overI2p(std::unique_ptr<i2p::Stream> stream);
std::unique_ptr<Conduit> overTls(
    const DirectRoute& route, std::chrono::seconds deadline, const std::stop_token& stop);
std::unique_ptr<Conduit> overServer(const ServerLink& server, const tls::Credential& own,
    const std::string& to, const std::string& from, std::chrono::seconds deadline,
    const std::stop_token& stop);

}  // namespace bazarish::gateway
