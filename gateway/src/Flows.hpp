// Bazarish project (c) 2026
#pragma once

#include "Conduit.hpp"

#include <bazarish/GatewayStreamBook.hpp>

#include <bazarish/Bytes.hpp>
#include <bazarish/I2p.hpp>
#include <bazarish/WebSocket.hpp>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace bazarish::gateway {

class Session;

struct StatusBell {
    void ring();

    std::mutex mutex;
    std::condition_variable rung;
    bool asked = false;
};

struct EndpointEntry {
    std::uint32_t id = 0;
    std::shared_ptr<i2p::Endpoint> endpoint;
    std::unique_ptr<i2p::EndpointWatch> watch;
    bool made = false;
    std::string target;
    std::string publicBase64;
    bool raw = false;
    bool published = false;
    bool realtime = false;
    bool readersOnly = false;
    std::vector<Bytes> readers;
    Bytes readerPublic;
    std::string identity;
    std::int64_t delegationExpires = 0;
    std::int64_t delegationAskedAt = 0;
    std::string host;
    http::SocketPtr socket;
    std::thread worker;
    std::atomic<bool> running{true};
    bool ready = false;
    int inboundTunnels = 0;
    int outboundTunnels = 0;
    int leaseSets = 0;
    std::atomic<bool> localRoute{false};
    bool reportedLocalRoute = false;
    bool changeAwaitsControl = false;
};

struct StreamEntry {
    std::uint32_t id = 0;
    std::uint32_t endpoint = 0;
    std::unique_ptr<Conduit> stream;
    std::weak_ptr<StreamEntry> peer;
    std::weak_ptr<Session> peerSession;
    Bytes waiting;
    bool endAfterDrain = false;
    // From the client, not yet taken by the far side; the stream's window bounds it.
    Bytes outgoing;
    bool endAfterWrite = false;
    StreamBook book;
    std::thread reader;
    std::thread writer;
    std::atomic<bool> running{true};
    std::atomic<bool> readerDone{false};
    std::atomic<bool> writerDone{false};
};

}  // namespace bazarish::gateway
