// Bazarish project (c) 2026
#include "DeliveryEngine.hpp"

#include <ServicePorts.hpp>
#include <Health.hpp>
#include <LogRing.hpp>
#include <OpsSettings.hpp>
#include <Restart.hpp>
#include <ServiceReady.hpp>
#include <StateIdentity.hpp>

#include "DiskStorage.hpp"
#include "EventGate.hpp"
#include "GatewayLink.hpp"

#include "HttpApi.hpp"
#include "NodeCards.hpp"
#include "PerUserDestinations.hpp"
#include <CommandLine.hpp>

#include <BuildVersion.hpp>
#include <bazarish/Certificates.hpp>
#include <bazarish/Clock.hpp>
#include <bazarish/ConfigFile.hpp>
#include <bazarish/Crypto.hpp>
#include <bazarish/I2p.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/PrivateFile.hpp>
#include <bazarish/Tls.hpp>

#include <bazarish/HttpClient.hpp>
#include <nlohmann/json.hpp>

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <string>
#include <variant>

namespace {

namespace fs = std::filesystem;

constexpr const char* kDefaultHost = bazarish::ports::kLoopback;
constexpr int kDefaultPort = bazarish::ports::kCorePort;
constexpr int kDefaultOpsPort = bazarish::ports::kCoreOpsPort;

void printUsage()
{
    std::printf(
        "bazarish-server-core %s\n"
        "Usage: bazarish-server-core --config <path>\n"
        "       bazarish-server-core --version\n"
        "\n"
        "Everything this server runs on is in the config file - state directory,\n"
        "listen addresses, operator fingerprints, I2P settings - so there is\n"
        "one place to look and one place to change. The state directory holds the\n"
        "server keys and the content storage; keys are generated on first start.\n"
        "\n"
        "The server keeps no destination of its own: inbound federation arrives on\n"
        "each user's own I2P destination, which it operates from the transient that\n"
        "user delegated to it. A gateway linked over \"gatewayListen\" reaches the\n"
        "same destinations over pinned TLS. Clients reach this server through a facade.\n",
        bazarish::kBuildVersion);
}

using bazarish::nowSeconds;
using bazarish::readFileText;
using bazarish::writePrivateFile;

}  // namespace

int main(const int argc, const char** argv)
{
    const std::variant<fs::path, int> argument = bazarish::server::configArgument(
        argc, argv, std::string("bazarish-server-core ") + bazarish::kBuildVersion, printUsage);
    if (const int* const status = std::get_if<int>(&argument)) {
        return *status;
    }
    const fs::path configPath = std::get<fs::path>(argument);

    bazarish::ConfigView config(nlohmann::json::object());
    try {
        config = bazarish::ConfigView(bazarish::ConfigFile(configPath).read());
    } catch (const std::exception& error) {
        std::fprintf(stderr, "config: %s\n", error.what());
        return 2;
    }

    const fs::path stateDir(config.text("state"));
    if (stateDir.empty()) {
        std::fprintf(stderr, "config: \"state\" is required\n");
        return 2;
    }
    const bazarish::ConfigView::Endpoint listen
        = config.endpoint("listen").value_or(bazarish::ConfigView::Endpoint{kDefaultHost,
            kDefaultPort});
    const std::string host = listen.host;
    const int port = listen.port;
    const bazarish::ConfigView::Endpoint opsListen
        = config.endpoint("opsListen").value_or(bazarish::ConfigView::Endpoint{kDefaultHost,
            kDefaultOpsPort});
    bazarish::server::DeliveryEngineOptions engineOptions;
    const std::vector<std::string> operatorFingerprints = config.list("operators");
    const std::string serverServiceUrl = config.text("serverService.url");
    const std::string serverServicePin = config.text("serverService.pin");
    if (serverServiceUrl.empty() || serverServicePin.empty()) {
        std::fprintf(stderr, "config: serverService.url and serverService.pin are required\n");
        return 1;
    }
    const std::vector<std::string> opsClientPins = config.list("opsClients");
    const std::optional<bazarish::ConfigView::Endpoint> gatewayListen
        = config.endpoint("gatewayListen");
    const std::vector<std::string> gatewayPins = config.list("gateways");
    bazarish::i2p::Privacy privacy = bazarish::i2p::Privacy::eMax;
    bazarish::log::Level logLevel = bazarish::log::Level::eInfo;
    bazarish::i2p::I2pLogLevel i2pLogLevel = bazarish::i2p::I2pLogLevel::eNone;
    try {
        privacy = bazarish::server::configPrivacy(config, bazarish::i2p::Privacy::eMax);
        logLevel = bazarish::server::configLogLevel(config);
        i2pLogLevel = bazarish::server::configI2pLogLevel(config);
    } catch (const std::invalid_argument& error) {
        std::fprintf(stderr, "config: %s\n", error.what());
        return 2;
    }

    bazarish::log::setComponent("server-core");
    bazarish::log::setLevel(logLevel);
    const auto logRing = std::make_shared<bazarish::server::LogRing>();
    const bazarish::server::LogCapture logCapture(logRing);
    bazarish::i2p::setI2pLogLevel(i2pLogLevel);

    fs::create_directories(stateDir);
    const auto identity = std::make_shared<const bazarish::Identity>(
        bazarish::server::loadOrCreateIdentity(stateDir));
    const auto sealing = std::make_shared<bazarish::Key>(bazarish::server::loadOrCreateSealingKey(stateDir));

    bazarish::server::DiskStorage storage(stateDir / "storage");
    bazarish::server::EventGate eventGate;
    engineOptions.onDelivered = [&eventGate](const std::string& user) { eventGate.notify(user); };
    bazarish::server::DeliveryEngine engine(storage, engineOptions);

    const bazarish::tls::Credential credential = bazarish::tls::selfSigned(stateDir);
    std::printf("bazarish-server-core %s\n", bazarish::kBuildVersion);
    std::printf("server fingerprint: %s\n", identity->fingerprint().c_str());
    std::printf("server socket pin: %s\n", credential.pin.c_str());
    std::fflush(stdout);

    const bazarish::http::Url serverService = bazarish::http::parseUrl(serverServiceUrl);
    if (!serverService.tls) {
        std::fprintf(stderr, "config: serverService.url is an https:// URL\n");
        return 1;
    }
    bazarish::server::NodeCards nodeCards(
        {serverService.host, serverService.port, serverService.tls, serverServicePin}, identity);

    std::unique_ptr<bazarish::i2p::Router> router;
    std::unique_ptr<bazarish::server::PerUserDestinations> perUserDests;
    std::shared_ptr<bazarish::server::GatewayLink> gatewayLink;
    if (gatewayListen.has_value()) {
        gatewayLink = std::make_shared<bazarish::server::GatewayLink>(credential, gatewayPins,
            [&perUserDests]() { return perUserDests->served(); },
            [&perUserDests](const std::string& to, const std::string& from,
                bazarish::server::TlsPipe& pipe) {
                return perUserDests->serveDirect(to, from, pipe);
            });
    }
    {
        bazarish::log::info("starting embedded I2P router (building tunnels)...");
        bazarish::i2p::RouterConfig routerConfig;
        routerConfig.dataDir = stateDir / "i2p";
        routerConfig.role = bazarish::i2p::Role::eServer;
        router = std::make_unique<bazarish::i2p::Router>(routerConfig);

        // Weak: the link goes before the destinations, whose sweep may still tell it.
        const std::weak_ptr<bazarish::server::GatewayLink> told = gatewayLink;
        perUserDests = std::make_unique<bazarish::server::PerUserDestinations>(std::ref(*router),
            engine, stateDir, privacy,
            [&nodeCards](const std::string& user) { return nodeCards.card(user); },
            [told]() {
                if (const std::shared_ptr<bazarish::server::GatewayLink> link = told.lock()) {
                    link->servedChanged();
                }
            });
        perUserDests->reloadPersisted(nowSeconds());
        perUserDests->startSweeper();
    }

    const bazarish::Bytes card = bazarish::ServerCard::issue(*identity,
        bazarish::ServerCard::Service::eMessaging,
        bazarish::Key::fromPublicDer(sealing->publicDer()));

    bazarish::server::HttpApiOptions httpOptions;
    httpOptions.operatorFingerprints = operatorFingerprints;
    httpOptions.logRing = logRing;
    httpOptions.version = bazarish::kBuildVersion;
    httpOptions.defaultQuotaBytes = engineOptions.defaultQuotaBytes;
    httpOptions.reseedSample
        = [](const std::size_t count) { return bazarish::i2p::sampleRouterInfos(count); };
    httpOptions.diskUsage = [stateDir]() { return bazarish::health::treeBytes(stateDir); };
    httpOptions.routerStatus = [&router]() { return router->status(); };
    httpOptions.primaryArrived = [&perUserDests](const std::string& user) {
        perUserDests->primaryArrived(user, nowSeconds());
    };
    httpOptions.assignDestination
        = [&perUserDests](const std::string& user) -> bazarish::server::DestinationAssignment {
        const bazarish::server::PerUserDestinations::Assignment assigned
            = perUserDests->assignmentFor(user, nowSeconds());
        return {assigned.dest, assigned.state, assigned.transientExpires};
    };
    {
        httpOptions.provisionI2pDest = [&perUserDests](const std::string& user,
                                           const std::string& transientB64,
                                           const std::int64_t expiresUnix,
                                           const std::string& sealingKeyPem)
            -> bazarish::server::DestinationAssignment {
            const bazarish::server::PerUserDestinations::Assignment served
                = perUserDests->provision(user, transientB64, expiresUnix, sealingKeyPem);
            return {served.dest, served.state, served.transientExpires};
        };
        httpOptions.forgetI2pDest = [&perUserDests, &nodeCards](const std::string& user) {
            nodeCards.forget(user);
            perUserDests->forget(user);
        };
        httpOptions.forgetCard
            = [&nodeCards](const std::string& user) { nodeCards.forget(user); };
        httpOptions.accountRevocation
            = [&nodeCards](const std::string& user) { return nodeCards.revocation(user); };
        httpOptions.accountCard
            = [&nodeCards](const std::string& user) -> std::optional<bazarish::Bytes> {
            const std::optional<bazarish::server::HeldCard> held = nodeCards.card(user);
            if (!held.has_value()) {
                return std::nullopt;
            }
            return held->der;
        };
    }
    bazarish::server::ServerSettings::Values settingValues;
    settingValues.logLevel = config.text("logLevel").empty() ? "info" : config.text("logLevel");
    settingValues.i2pLogLevel = bazarish::i2p::i2pLogLevelName(i2pLogLevel);
    settingValues.i2pPrivacy = bazarish::i2p::privacyName(privacy);
    settingValues.listenHost = host;
    settingValues.listenPort = port;
    settingValues.serverServiceUrl = serverServiceUrl;
    settingValues.gatewayListenHost = gatewayListen.has_value() ? gatewayListen->host : "";
    settingValues.gatewayListenPort = gatewayListen.has_value() ? gatewayListen->port : 0;
    settingValues.gateways = gatewayPins;
    httpOptions.settings = std::make_shared<bazarish::server::ServerSettings>(
        configPath, settingValues);
    httpOptions.stateDirectory = stateDir.string();
    httpOptions.fingerprint = identity->fingerprint();
    httpOptions.sealingKey = sealing;
    httpOptions.serverCardDer = card;
    httpOptions.identity = identity;
    httpOptions.tlsCertificate = credential.certificate.string();
    httpOptions.tlsKey = credential.key.string();
    httpOptions.opsClientPins = opsClientPins;
    httpOptions.gatewaysChanged = [link = gatewayLink](const std::vector<std::string>& gateways) {
        if (link != nullptr) {
            link->setGateways(gateways);
        }
    };
    const auto restartHook = std::make_shared<std::function<void()>>();
    httpOptions.requestRestart = [restartHook]() { (*restartHook)(); };

    bazarish::server::HttpApi api(storage, eventGate, httpOptions);
    perUserDests->watchUsers(api.overviewChanged());

    bazarish::RestartSwitch restart([&api]() { api.stop(); });
    *restartHook = [&restart]() { restart.request(); };

    bazarish::log::info("listening on {}:{} (private channel for facades)", host, port);
    if (gatewayLink) {
        try {
            gatewayLink->start(gatewayListen->host, gatewayListen->port);
        } catch (const std::exception& error) {
            bazarish::log::error("failed to listen on {}:{} for gateways: {}",
                gatewayListen->host, gatewayListen->port, error.what());
            return 1;
        }
        bazarish::log::info("gateways reach this server on {}:{}", gatewayListen->host,
            gatewayListen->port);
    }

    if (api.bindOps(opsListen.host, opsListen.port) <= 0) {
        bazarish::log::error(
            "failed to listen on {}:{}", opsListen.host, opsListen.port);
        return 1;
    }
    if (api.bind(host, port) <= 0) {
        if (restart.requested()) {
            return bazarish::kRestartExitCode;
        }
        bazarish::log::error("failed to listen on {}:{}", host, port);
        return 1;
    }
    bazarish::announceReady();
    api.wait();
    return restart.requested() ? bazarish::kRestartExitCode : 0;
}
