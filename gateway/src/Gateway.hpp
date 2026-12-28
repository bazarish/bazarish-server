// Bazarish project (c) 2026
#pragma once

#include <bazarish/GatewayChannel.hpp>
#include <bazarish/GatewayProtocol.hpp>
#include "AddressCheck.hpp"
#include "DestinationPool.hpp"
#include "Sessions.hpp"
#include "Settings.hpp"
#include "Torrents.hpp"

#include <bazarish/Auth.hpp>
#include <bazarish/Crypto.hpp>
#include <bazarish/HttpServer.hpp>
#include <bazarish/I2p.hpp>
#include <bazarish/WebSocket.hpp>

#include <LogFeed.hpp>
#include <LogRing.hpp>
#include <TlsPipe.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stop_token>
#include <thread>
#include <string>
#include <utility>

namespace bazarish::gateway {

struct OpsControl {
    std::filesystem::path configPath;
    std::function<void()> requestRestart;
    std::shared_ptr<server::LogRing> logRing = std::make_shared<server::LogRing>();
};

class Gateway {
public:
    Gateway(Settings settings, i2p::Router& router, OpsControl control = {});
    ~Gateway();
    Gateway(const Gateway&) = delete;
    Gateway& operator=(const Gateway&) = delete;

    int start();
    void stop();
    int port() const;

    std::size_t sockets() const;
    std::size_t rejoins() const { return rejoins_.load(); }
    std::size_t refusals() const { return refused_.load(); }
    std::size_t dials() const { return dials_.load(); }
    std::size_t lookups() const { return lookups_.load(); }
    std::size_t decoys() const { return decoys_.load(); }
    std::string fingerprint() const { return identity_.fingerprint(); }
    std::size_t pooled() const;

    nlohmann::json statusReport() const;
    nlohmann::json routerReport() const;
    nlohmann::json settingsReport() const;
    // Throws std::invalid_argument for a body it does not take.
    nlohmann::json changeSettings(const nlohmann::json& body);
    void restartNow();
    // Read from the file each time: a front's address is written there while the gateway runs.
    nlohmann::json addressesReport() const;
    // One of "add", "remove" and "check". Throws std::invalid_argument for a body it does not take.
    nlohmann::json changeAddresses(const nlohmann::json& body);
    void lapseDelegations(std::int64_t now);

private:
    http::Response notFound() const;
    bool admitted(const http::Request& request) const;
    http::Response decoy(const http::Request& request) const;
    std::optional<http::Response> operatorRefusal(const http::Request& request) const;
    http::Response health(const http::Request& request) const;
    http::Response settingsShown(const http::Request& request) const;
    http::Response routerShown(const http::Request& request) const;
    http::Response settingsChanged(const http::Request& request);
    http::Response restart(const http::Request& request);
    http::Response addressesAnswer(const http::Request& request, const std::function<nlohmann::json()>& answer);
    void addAddress(const nlohmann::json& asked);
    void removeAddress(const std::string& address);
    void writeAddresses(const std::vector<PublicAddress>& listed);
    void checkAddresses();
    void requireConfig() const;
    void bindOps();

    void rawOpened(const http::SocketPtr& raw);
    void rawMessage(const http::SocketPtr& raw, const std::vector<unsigned char>& message);
    void rawClosed(const http::SocketPtr& raw);
    std::vector<http::SocketPtr> lateOpenings() const;
    void noteFlags(const http::SocketPtr& raw, std::uint8_t flags);
    void handshake(const http::SocketPtr& raw, const Bytes& message);
    void establish(const http::SocketPtr& raw, std::shared_ptr<gateway::Records> records,
        const std::shared_ptr<Session>& session, bool resumed);
    void bindSession(const http::SocketPtr& socket, const std::shared_ptr<Session>& session,
        bool resumed);
    void topUpTickets(const std::shared_ptr<Session>& session, const http::SocketPtr& socket);
    void socketMessage(const http::SocketPtr& socket, const std::vector<unsigned char>& message);
    void socketClosed(const http::SocketPtr& socket);

    void onFrame(const http::SocketPtr& socket, Frame arrived);
    void onHello(const http::SocketPtr& socket, const Frame& frame);
    void onAttach(const http::SocketPtr& socket, const Frame& frame);
    void onResume(const std::shared_ptr<Session>& session, const http::SocketPtr& socket,
        const Frame& frame);
    void onEndpointCreate(const std::shared_ptr<Session>& session,
        const http::SocketPtr& socket, const Frame& frame);
    i2p::EndpointConfig shapeOf(bool raw, bool published, bool realtime) const;
    std::shared_ptr<i2p::Endpoint> endpointFor(const i2p::EndpointConfig& config);
    void onEndpointDelegate(const std::shared_ptr<Session>& session,
        const http::SocketPtr& socket, const Frame& frame);
    void onEndpointStop(const std::shared_ptr<Session>& session, const http::SocketPtr& socket,
        const Frame& frame);
    void onLeaseSetRefresh(const std::shared_ptr<Session>& session,
        const http::SocketPtr& socket, const Frame& frame);
    void onStreamOpen(const std::shared_ptr<Session>& session, const http::SocketPtr& socket,
        const Frame& frame);
    void onStreamData(const std::shared_ptr<Session>& session, const http::SocketPtr& socket,
        const Frame& frame);
    void onStreamCredit(const std::shared_ptr<Session>& session, const http::SocketPtr& socket,
        const Frame& frame);
    void onStreamEnd(const std::shared_ptr<Session>& session, const Frame& frame);
    void onRawSend(const std::shared_ptr<Session>& session, const http::SocketPtr& socket,
        const Frame& frame);
    void fail(const http::SocketPtr& socket, std::uint32_t ref, Fault fault,
        const std::string& why);
    SendFn sendTo(const std::shared_ptr<Session>& session);

    struct Connection {
        std::shared_ptr<Session> session;
        bool resumed = false;
        bool greeted = false;
        // Parts are joined per socket: those of a socket that closed never get their last frame.
        std::shared_ptr<FrameJoin> joined = std::make_shared<FrameJoin>();
    };

    std::shared_ptr<Session> sessionFor(const http::SocketPtr& socket) const;
    static http::SocketPtr laneOf(const Session& session, const StreamEntry& stream);
    static http::SocketPtr outletFor(const Session& session, const StreamEntry& stream);
    void tellAnswered(const std::shared_ptr<Session>& session, const std::shared_ptr<StreamEntry>& entry);
    static http::SocketPtr answerOn(const Session& session, const http::SocketPtr& asked);
    void replayDone(const std::shared_ptr<Session>& session);
    void afterReplay(const std::shared_ptr<Session>& session);
    http::SocketPtr laneFor(const Session& session, const Frame& frame) const;

    void reapDials(bool all);
    bool startWorkersLocked(
        const std::shared_ptr<Session>& session, const std::shared_ptr<StreamEntry>& entry);
    void endWithoutWorkers(const std::shared_ptr<Session>& session,
        const std::shared_ptr<StreamEntry>& entry, const http::SocketPtr& answerTo);
    void reapStreams(bool all);
    void acceptLoop(const std::shared_ptr<Session>& session,
        const std::shared_ptr<EndpointEntry>& entry);
    void datagramLoop(const std::shared_ptr<EndpointEntry>& entry);
    void readLoop(const std::shared_ptr<Session>& session,
        const std::shared_ptr<StreamEntry>& entry);
    void writeLoop(const std::shared_ptr<Session>& session,
        const std::shared_ptr<StreamEntry>& entry);
    void dial(const std::shared_ptr<Session>& session,
        const std::shared_ptr<EndpointEntry>& from, std::uint32_t stream, std::string host,
        std::chrono::seconds deadline, const http::SocketPtr& answerTo);
    void statusLoop();
    void linkLoop();
    void setServerLink(std::optional<ServerLink> link);
    std::optional<std::pair<ServerLink, tls::Credential>> serverFor(const std::string& host) const;
    bool reachesLocallyLocked(const std::string& host) const;
    void dropUnrouted();
    bool stopAsLost(const std::shared_ptr<Session>& session, std::uint32_t id);
    static void sendInPieces(http::Socket& socket, std::uint32_t id, const Bytes& data);
    std::shared_ptr<EndpointEntry> stopEndpoint(
        const std::shared_ptr<Session>& session, std::uint32_t id);
    void endStream(const std::shared_ptr<StreamEntry>& entry, bool reset);
    void joinTaken(std::thread& slot);
    void orphan(const std::shared_ptr<StreamEntry>& entry);
    void endAll(const std::vector<std::shared_ptr<StreamEntry>>& streams);
    void retire(const std::vector<std::shared_ptr<Session>>& sessions);
    void closeSockets(const std::shared_ptr<Session>& session);

    struct Local {
        std::weak_ptr<Session> session;
        std::weak_ptr<EndpointEntry> endpoint;
    };
    std::optional<DirectRoute> directFor(const std::string& host) const;
    std::shared_ptr<EndpointEntry> localFor(
        const std::string& host, std::shared_ptr<Session>& owner) const;
    std::size_t endpointsLocked() const;
    void unpublishLocked(const EndpointEntry& entry);
    bool goneHereLocked(const std::string& host);
    static bool readsLeaseSetOf(const EndpointEntry& from, const EndpointEntry& to);
    bool meetLocally(const std::shared_ptr<Session>& session,
        const std::shared_ptr<EndpointEntry>& from, std::uint32_t stream,
        const std::shared_ptr<Session>& owner, const std::shared_ptr<EndpointEntry>& to,
        const http::SocketPtr& answerTo);
    void pump(const std::shared_ptr<Session>& session,
        const std::shared_ptr<StreamEntry>& entry);
    void wakeFlows();

    Settings settings_;
    OpsControl control_;
    i2p::Router& router_;
    const Identity identity_;
    const Key sealing_;
    const Bytes card_;
    const gateway::Cover cover_;
    mutable shape::SystemRandom random_;
    http::Server server_;
    std::unique_ptr<http::Server> ops_;
    std::unique_ptr<server::LogFeed> logFeed_;
    std::unique_ptr<DestinationPool> streamPool_;
    std::unique_ptr<DestinationPool> callPool_;
    std::unique_ptr<DestinationPool> watchPool_;
    SessionStore sessions_;
    Torrents torrents_;
    mutable std::mutex mutex_;
    // A window, a control socket or a stop that a reader or an acceptor waits for, under mutex_.
    std::condition_variable flowChanged_;
    const std::shared_ptr<StatusBell> statusBell_ = std::make_shared<StatusBell>();
    mutable auth::ReplayCache operatorReplays_;
    std::map<http::SocketPtr, Connection> connections_;
    struct Opening {
        std::chrono::steady_clock::time_point openedAt;
        Bytes nonce;
        int missed = 0;
    };
    // A raw socket that has not yet joined a session or made one.
    std::map<http::SocketPtr, Opening> openings_;
    std::map<http::SocketPtr, std::shared_ptr<gateway::ChannelSocket>> channels_;
    std::map<std::string, Local> published_;
    std::map<std::string, std::chrono::steady_clock::time_point> goneHere_;
    mutable std::mutex directMutex_;
    std::vector<DirectRoute> direct_;
    mutable std::mutex linkMutex_;
    std::condition_variable linkChanged_;
    std::optional<ServerLink> serverLink_;
    std::optional<tls::Credential> own_;
    std::set<std::string> served_;
    std::shared_ptr<server::TlsPipe> watch_;
    std::thread link_;
    std::thread status_;
    std::atomic<std::size_t> rejoins_{0};
    std::atomic<std::size_t> refused_{0};
    std::atomic<std::size_t> dials_{0};
    std::atomic<std::size_t> lookups_{0};
    mutable std::atomic<std::size_t> decoys_{0};
    std::mutex dialMutex_;
    struct DialThread {
        std::thread thread;
        std::shared_ptr<std::atomic<bool>> done;
    };
    std::list<DialThread> dialThreads_;
    std::stop_source stopping_;
    // Ended by the client, under mutex_: joined once both of their threads are done.
    std::list<std::shared_ptr<StreamEntry>> ended_;
    std::int64_t startedAt_ = 0;
    std::atomic<bool> running_{false};
    std::mutex addressesMutex_;
    AddressCheck checks_;
};

}  // namespace bazarish::gateway
