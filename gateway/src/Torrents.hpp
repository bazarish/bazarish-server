// Bazarish project (c) 2026
#pragma once

#include "LocalCopy.hpp"
#include "Sessions.hpp"

#include <bazarish/GatewayProtocol.hpp>
#include <bazarish/I2p.hpp>
#include <bazarish/I2pTorrentPool.hpp>
#include <bazarish/I2pTorrents.hpp>

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace bazarish::gateway {

// Sends a frame on the session's control socket; false when it has none.
using SendFn = std::function<bool(const Bytes& frame)>;

struct Presence {
    bool retired = false;
    bool connected = false;
    bool active = false;
};
using PresenceFn = std::function<Presence(const Session& session)>;

class SessionTorrents;

struct LocalSeed {
    std::shared_ptr<SessionTorrents> owner;
    std::uint32_t host = 0;
    std::string address;
    Bytes torrentFile;
};
// A host of this gateway among peers that seeds the torrent whole.
using LocalSeedFn = std::function<std::optional<LocalSeed>(const std::vector<std::string>& peers,
    const i2p::TorrentHash& infoHash)>;

// Storage reads and writes a session's client answers, waited for by its hosts' disk threads.
class StorageExchange {
public:
    StorageExchange(std::weak_ptr<Session> session, SendFn send);

    bool read(std::uint32_t host, const i2p::TorrentHash& infoHash, std::uint64_t offset, ByteBuffer data);
    bool write(std::uint32_t host, const i2p::TorrentHash& infoHash, std::uint64_t offset, ByteView data);
    // A storage-data or storage-done; one for a request no longer waited for is dropped.
    void answered(const Frame& frame);
    // The host's waits end failed, and so does every later one.
    void cancel(std::uint32_t host);
    bool cancelled(std::uint32_t host) const;
    void close();

private:
    struct Waiting {
        std::uint32_t host = 0;
        bool done = false;
        bool ok = false;
        Bytes data;
    };
    bool exchange(std::uint32_t host, const std::vector<std::pair<std::uint32_t, Bytes>>& asks,
        std::vector<std::shared_ptr<Waiting>>& answers);
    std::uint32_t nextId();

    const std::weak_ptr<Session> session_;
    const SendFn send_;
    mutable std::mutex mutex_;
    std::condition_variable changed_;
    std::map<std::uint32_t, std::shared_ptr<Waiting>> waiting_;
    std::set<std::uint32_t> cancelled_;
    bool closed_ = false;
};

// The torrent hosts one session runs on the gateway's router.
class SessionTorrents {
public:
    SessionTorrents(i2p::Router& router, std::weak_ptr<Session> session, SendFn send, LocalSeedFn findSeed);
    ~SessionTorrents();
    SessionTorrents(const SessionTorrents&) = delete;
    SessionTorrents& operator=(const SessionTorrents&) = delete;

    std::shared_ptr<Session> session() const { return session_.lock(); }
    void onFrame(const Frame& frame);
    void requireRoom(const Frame& frame) const;
    // picked: the gateway chose the keys, and the answer carries them.
    void open(const Frame& frame, const i2p::OpenedTorrents& opened, bool picked);
    void refuse(const Frame& frame, Fault fault, const std::string& why);
    void answered(const Frame& frame) { exchange_->answered(frame); }
    bool holdWaiting();
    void releaseWaiting();
    std::optional<std::uint32_t> hostAt(const std::string& address) const;
    // The torrent's file when the host seeds it whole.
    std::optional<Bytes> seeds(std::uint32_t id, const i2p::TorrentHash& infoHash) const;
    i2p::TorrentStore storeOf(std::uint32_t id, const i2p::TorrentHash& infoHash) const;
    void serve(std::uint32_t id, const std::shared_ptr<LocalCopy>& copy);
    void stopHost(std::uint32_t id);
    std::vector<std::uint32_t> hostIds() const;
    // A new control socket: the states the last one carried may not have reached the client.
    void rejoined();
    void pushStates(const Presence& presence);

private:
    struct Host {
        std::shared_ptr<i2p::TorrentHost> host;
        std::string address;
        std::set<i2p::TorrentHash> torrents;
        // Torrents whose .torrent went out on a control socket.
        std::set<i2p::TorrentHash> told;
        std::string sentDocument;
        std::string sentProgress;
        std::map<i2p::TorrentHash, std::shared_ptr<LocalCopy>> copies;
        std::vector<std::shared_ptr<LocalCopy>> served;
        // Bytes ended copies moved, which the engine's counts do not hold.
        std::map<i2p::TorrentHash, std::uint64_t> copiedUp;
        std::map<i2p::TorrentHash, std::uint64_t> copiedDown;
        std::map<i2p::TorrentHash, i2p::TorrentAdd> fetches;
        // The peers the client named, and the local seeds a copy from failed.
        std::map<i2p::TorrentHash, std::set<std::string>> named;
        std::map<i2p::TorrentHash, std::set<std::string>> failed;
    };

    void answer(const Frame& frame, const nlohmann::json& body);
    void add(Host& host, std::uint32_t hostId, const nlohmann::json& body);
    std::shared_ptr<Host> hostOf(std::uint32_t id) const;
    std::size_t torrentCount() const;
    void pushHost(std::uint32_t id, const std::shared_ptr<Host>& host, const Presence& presence);
    void handOver();
    void seekSeeds();
    bool copyLocally(std::uint32_t hostId, Host& host, const i2p::TorrentAdd& add, const std::vector<std::string>& peers);
    void end(std::shared_ptr<LocalCopy> copy);

    i2p::Router& router_;
    const std::weak_ptr<Session> session_;
    const SendFn send_;
    const std::shared_ptr<StorageExchange> exchange_;
    const LocalSeedFn findSeed_;
    mutable std::mutex mutex_;
    std::map<std::uint32_t, std::shared_ptr<Host>> hosts_;
    // Stopped copies, released once their thread is out.
    std::vector<std::shared_ptr<LocalCopy>> ending_;
    std::chrono::steady_clock::time_point soughtAt_{};
    // Counts control sockets, so states that went out on a closing one are sent again.
    std::uint64_t generation_ = 0;
    std::size_t waiting_ = 0;
};

// Every session's torrents, their slow work on one thread and their states pushed on another.
class Torrents {
public:
    Torrents(i2p::Router& router, PresenceFn presence);
    ~Torrents();
    Torrents(const Torrents&) = delete;
    Torrents& operator=(const Torrents&) = delete;

    static bool handles(FrameType type);
    // Hosts opened ahead for a client that leaves the keys to the gateway; called once the router runs.
    void keepWarm(std::size_t depth);
    std::size_t warmHeld() const;
    // False when the frame was not taken: its session retired or the torrents stopped.
    bool onFrame(const std::shared_ptr<Session>& session, const Frame& frame, SendFn send);
    std::vector<std::uint32_t> hostIds(const Session& session) const;
    void rejoined(const Session& session);
    void drop(const Session& session);
    void stop();

private:
    std::shared_ptr<SessionTorrents> find(const Session& session) const;
    std::optional<LocalSeed> localSeed(const std::vector<std::string>& peers, const i2p::TorrentHash& infoHash) const;
    void open(const std::shared_ptr<SessionTorrents>& torrents, const Frame& frame);
    // Under keys the gateway picks: a warm host when one fits.
    i2p::OpenedTorrents pickedHost(const i2p::TorrentHostConfig& config);
    bool post(std::function<void()> work);
    void work();
    void pushLoop();

    i2p::Router& router_;
    const PresenceFn presence_;
    mutable std::mutex mutex_;
    std::shared_ptr<i2p::TorrentPool> warm_;
    std::map<std::uint64_t, std::shared_ptr<SessionTorrents>> sessions_;
    std::condition_variable woken_;
    std::deque<std::function<void()>> queue_;
    bool stopping_ = false;
    std::thread worker_;
    std::thread pusher_;
};

}  // namespace bazarish::gateway
