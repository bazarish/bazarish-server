// Bazarish project (c) 2026
#pragma once

#include "Sessions.hpp"

#include <bazarish/GatewayProtocol.hpp>
#include <bazarish/I2p.hpp>
#include <bazarish/I2pTorrents.hpp>

#include <condition_variable>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <thread>
#include <vector>

namespace bazarish::gateway {

// Sends a frame on the session's control socket; false when it has none.
using SendFn = std::function<bool(const Bytes& frame)>;

// Storage reads and writes a session's client answers, waited for by the router's disk thread.
class StorageExchange {
public:
    StorageExchange(std::weak_ptr<Session> session, SendFn send);

    bool read(std::uint32_t host, const i2p::TorrentHash& infoHash, std::uint64_t offset, std::uint8_t* data,
        std::size_t size);
    bool write(std::uint32_t host, const i2p::TorrentHash& infoHash, std::uint64_t offset, const std::uint8_t* data,
        std::size_t size);
    // A storage-data or storage-done; one for a request no longer waited for is dropped.
    void answered(const Frame& frame);
    void close();

private:
    struct Waiting {
        bool done = false;
        bool ok = false;
        Bytes data;
    };
    // Each frame's waiting entry, or nothing when they could not all be sent.
    bool exchange(const std::vector<std::pair<std::uint32_t, Bytes>>& asks,
        std::vector<std::shared_ptr<Waiting>>& answers);
    std::uint32_t nextId();

    const std::weak_ptr<Session> session_;
    const SendFn send_;
    std::mutex mutex_;
    std::condition_variable changed_;
    std::map<std::uint32_t, std::shared_ptr<Waiting>> waiting_;
    bool closed_ = false;
};

// The torrent hosts one session runs on the gateway's router.
class SessionTorrents {
public:
    SessionTorrents(i2p::Router& router, std::filesystem::path stateDir, std::weak_ptr<Session> session, SendFn send);
    ~SessionTorrents();
    SessionTorrents(const SessionTorrents&) = delete;
    SessionTorrents& operator=(const SessionTorrents&) = delete;

    void onFrame(const Frame& frame);
    void answered(const Frame& frame) { exchange_->answered(frame); }
    std::vector<std::uint32_t> hostIds() const;
    void pushStates();

private:
    struct Host {
        std::shared_ptr<i2p::TorrentHost> host;
        std::filesystem::path stateDir;
        // Torrents whose .torrent the client was given.
        std::set<i2p::TorrentHash> told;
    };

    void answer(const Frame& frame, const nlohmann::json& body);
    void refuse(const Frame& frame, Fault fault, const std::string& why);
    void open(const Frame& frame);
    void add(Host& host, std::uint32_t hostId, const nlohmann::json& body);
    std::shared_ptr<i2p::TorrentHost> hostOf(std::uint32_t id) const;

    i2p::Router& router_;
    const std::filesystem::path stateDir_;
    const SendFn send_;
    const std::shared_ptr<StorageExchange> exchange_;
    mutable std::mutex mutex_;
    std::map<std::uint32_t, Host> hosts_;
};

// Every session's torrents, their slow work on one thread and their states pushed on another.
class Torrents {
public:
    Torrents(i2p::Router& router, std::filesystem::path stateRoot);
    ~Torrents();
    Torrents(const Torrents&) = delete;
    Torrents& operator=(const Torrents&) = delete;

    static bool handles(FrameType type);
    void onFrame(const std::shared_ptr<Session>& session, const Frame& frame, SendFn send);
    std::vector<std::uint32_t> hostIds(const Session& session) const;
    void drop(const Session& session);
    void stop();

private:
    std::shared_ptr<SessionTorrents> of(const std::shared_ptr<Session>& session, SendFn send);
    void post(std::function<void()> work);
    void work();
    void pushLoop();

    i2p::Router& router_;
    const std::filesystem::path stateRoot_;
    mutable std::mutex mutex_;
    std::map<const Session*, std::shared_ptr<SessionTorrents>> sessions_;
    // Names each session's state folder.
    std::uint64_t opened_ = 0;
    std::condition_variable woken_;
    std::deque<std::function<void()>> queue_;
    bool stopping_ = false;
    std::thread worker_;
    std::thread pusher_;
};

}  // namespace bazarish::gateway
