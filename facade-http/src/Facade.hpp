// Bazarish project (c) 2026
#pragma once

#include "FacadeSettings.hpp"

#include <ServicePorts.hpp>
#include <LogFeed.hpp>
#include <LogRing.hpp>
#include <Restart.hpp>
#include "Load.hpp"

#include <bazarish/Auth.hpp>
#include <bazarish/HttpServer.hpp>
#include <bazarish/I2p.hpp>

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace bazarish::facade {

inline constexpr const char* kDefaultUpstreamHost = ports::kLoopback;
inline constexpr int kDefaultMessagingPort = ports::kCorePort;
inline constexpr int kDefaultServerServicePort = ports::kServerServicePort;

struct Upstream {
    std::string host;
    int port = 0;
    std::string pin;
};

struct FacadeOptions {
    Upstream messaging{kDefaultUpstreamHost, kDefaultMessagingPort, {}};
    Upstream serverService{kDefaultUpstreamHost, kDefaultServerServicePort, {}};
    std::string address;
    std::shared_ptr<FacadeSettings> settings;
    std::function<void()> requestRestart;
    std::function<i2p::RouterStatus()> routerStatus;
    std::string stateDirectory;
    std::string version;
    std::vector<std::string> operatorFingerprints;
    std::string tlsCertificate;
    std::string tlsKey;
    std::vector<std::string> opsClientPins;
    bool externalRouter = false;
    std::shared_ptr<server::LogRing> logRing = std::make_shared<server::LogRing>();
};

class Facade {
public:
    explicit Facade(FacadeOptions options);
    ~Facade();

    Facade(const Facade&) = delete;
    Facade& operator=(const Facade&) = delete;

    int bind(const std::string& host, int port);
    int bindOps(const std::string& host, int port);
    int bindDirect(const std::string& host, int port);

    void wait();
    void stop();

private:
    void setupRoutes(bazarish::http::Server& server);
    void setupOpsRoutes();

    const FacadeOptions options_;
    // Before the servers: their requests still in flight hold these until the servers are gone.
    Load load_;
    bazarish::auth::ReplayCache operatorReplays_;
    bazarish::StopGate stopGate_;
    std::int64_t startedAt_ = 0;
    std::unique_ptr<bazarish::http::Server> http_;
    std::unique_ptr<bazarish::http::Server> ops_;
    std::unique_ptr<bazarish::http::Server> direct_;
    std::unique_ptr<server::LogFeed> logFeed_;
};

}  // namespace bazarish::facade
