// Bazarish project (c) 2026
#pragma once

#include "ServerSettings.hpp"
#include "DiskStorage.hpp"

#include <bazarish/Auth.hpp>
#include <bazarish/Bytes.hpp>
#include <bazarish/Clock.hpp>
#include <bazarish/Devices.hpp>
#include <bazarish/HttpServer.hpp>
#include <bazarish/I2p.hpp>
#include <LogFeed.hpp>
#include <LogRing.hpp>
#include <Restart.hpp>
#include <TunnelFace.hpp>

#include <nlohmann/json.hpp>

#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace bazarish::server {

class EventGate;

struct DestinationAssignment {
    std::string dest;
    std::string state;
    std::int64_t transientExpires = 0;
};

using AssignDestinationFn = std::function<DestinationAssignment(const std::string& user)>;

struct HttpApiOptions {
    std::shared_ptr<ServerSettings> settings;
    std::function<void()> requestRestart;
    std::string stateDirectory;
    std::string fingerprint;
    std::uint64_t defaultQuotaBytes = kDefaultQuotaBytes;
    std::vector<std::string> operatorFingerprints;
    std::string version;
    std::function<DestinationAssignment(const std::string& user,
        const std::string& transientB64, std::int64_t expiresUnix,
        const std::string& sealingKeyPem)>
        provisionI2pDest;
    std::function<void(const std::string& user)> forgetI2pDest;
    std::function<void(const std::string& user)> forgetCard;
    // None for an account its server service does not know; else the revocation its card carries.
    std::function<std::optional<Revocation>(const std::string& user)> accountRevocation;
    std::function<std::optional<Bytes>(const std::string& user)> accountCard;
    AssignDestinationFn assignDestination;
    std::function<void(const std::string& user)> primaryArrived;

    std::function<std::vector<Bytes>(std::size_t count)> reseedSample;
    std::function<std::uint64_t()> diskUsage;
    std::function<i2p::RouterStatus()> routerStatus;
    std::shared_ptr<const Identity> identity;
    std::shared_ptr<Key> sealingKey;
    Bytes serverCardDer;
    std::string tlsCertificate;
    std::string tlsKey;
    std::vector<std::string> opsClientPins;
    std::function<void(const std::vector<std::string>& gateways)> gatewaysChanged;
    std::shared_ptr<LogRing> logRing = std::make_shared<LogRing>();
};

class HttpApi {
public:
    HttpApi(DiskStorage& storage, EventGate& eventGate, HttpApiOptions options);
    ~HttpApi();

    HttpApi(const HttpApi&) = delete;
    HttpApi& operator=(const HttpApi&) = delete;

    std::function<void(const std::string& user)> overviewChanged() const;

    int bind(const std::string& host, int port);
    int bindOps(const std::string& host, int port);
    void wait();
    void stop();

private:
    void wakeUser(const std::string& user);
    nlohmann::json eventsAnswer(const std::string& user, nlohmann::json pending);
    nlohmann::json overviewOf(const std::string& user, const std::string& device);
    std::optional<bazarish::http::Response> admitted(
        const bazarish::http::Request& request, Caller& caller);
    bool admitsTunnel(const auth::DeviceCaller& caller) const;

    void setupRoutes();
    void setupOpsRoutes();
    std::string reseedArchive();

    void expiredSweepLoop();

    std::mutex reseedMutex_;
    std::string reseedSu3_;
    std::int64_t reseedPackedAt_ = 0;

    DiskStorage& storage_;
    EventGate& eventGate_;
    const std::shared_ptr<EventGate> overviewGate_;
    const HttpApiOptions options_;

    std::unique_ptr<bazarish::http::Server> http_;
    std::unique_ptr<bazarish::http::Server> ops_;
    std::unique_ptr<LogFeed> logFeed_;
    TunnelFace tunnel_;
    std::int64_t startedAt_ = 0;

    bazarish::StopGate stopGate_;
    std::thread janitorThread_;

    auth::ReplayCache replayCache_;
};

}  // namespace bazarish::server
