// Bazarish project (c) 2026
#include "Facade.hpp"

#include <ServicePorts.hpp>
#include <LogRing.hpp>
#include <OpsSettings.hpp>
#include <Restart.hpp>

#include "FacadeAddress.hpp"
#include "I2pFront.hpp"
#include <CommandLine.hpp>

#include <BuildVersion.hpp>
#include <bazarish/ConfigFile.hpp>
#include <bazarish/I2p.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/Tls.hpp>

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <variant>

#include <arpa/inet.h>
#include <netinet/in.h>

namespace {

constexpr const char* kDefaultHost = bazarish::ports::kLoopback;
constexpr int kDefaultPort = bazarish::ports::kFacadePort;
constexpr int kDefaultTunnelQuantity = 16;
constexpr unsigned kLoopbackFirstOctet = 127;
constexpr unsigned kFirstOctetShift = 24;
constexpr int kMaxPort = 65535;
// A connection takes three descriptors of the 65536 the service is given.
constexpr std::int64_t kMostConnections = 16384;

bool loopbackIpv4(const std::string& host)
{
    in_addr address{};
    return ::inet_pton(AF_INET, host.c_str(), &address) == 1
        && (ntohl(address.s_addr) >> kFirstOctetShift) == kLoopbackFirstOctet;
}

void printUsage()
{
    std::printf(
        "bazarish-facade-http %s\n"
        "Usage: bazarish-facade-http --config <path>\n"
        "       bazarish-facade-http --version\n"
        "\n"
        "Forwards the sealed client tunnel and the public card of two backends - the\n"
        "messaging server (\"messaging\") and the server service (\"serverService\") - and\n"
        "the server service's login callback and /login/c/<nonce>; everything else is a\n"
        "bare 404. Everything it runs on is in the config file.\n"
        "\n"
        "Clients reach it through its own I2P destination: \"listen\" is the socket it\n"
        "relays to, kept on loopback. Its address is that destination, answered at /;\n"
        "the key is minted at the first start and kept in \"state\", because the\n"
        "address travels in the server descriptor. The admin panel can replace it.\n"
        "\"directListen\" serves the same over TLS to a gateway given a route here.\n"
        "\"opsListen\" adds a private socket serving the operator-signed health,\n"
        "settings and restart for the admin panel; it is never published to clients.\n"
        "\n"
        "The I2P router runs inside the process unless \"i2p.sam\" names one outside it:\n"
        "  \"i2p\": {\"sam\": {\"host\": \"127.0.0.1\", \"port\": 7656}}\n"
        "The host is a loopback IPv4 address (127.0.0.0/8), because the SAM bridge speaks\n"
        "in the clear; the port defaults to 7656. That router keeps its own log and\n"
        "status: \"i2p.logLevel\" is refused and the ops router status answers 503.\n",
        bazarish::kBuildVersion);
}

}  // namespace

int main(const int argc, const char** argv)
{
    const std::variant<std::filesystem::path, int> argument = bazarish::server::configArgument(
        argc, argv, std::string("bazarish-facade-http ") + bazarish::kBuildVersion, printUsage);
    if (const int* const status = std::get_if<int>(&argument)) {
        return *status;
    }
    const std::filesystem::path configPath = std::get<std::filesystem::path>(argument);
    bazarish::ConfigView config(nlohmann::json::object());
    try {
        config = bazarish::ConfigView(bazarish::ConfigFile(configPath).read());
    } catch (const std::exception& error) {
        std::fprintf(stderr, "config: %s\n", error.what());
        return 2;
    }

    const bazarish::ConfigView::Endpoint listen = config.endpoint("listen").value_or(
        bazarish::ConfigView::Endpoint{kDefaultHost, kDefaultPort});
    const std::optional<bazarish::ConfigView::Endpoint> ops = config.endpoint("opsListen");
    const std::optional<bazarish::ConfigView::Endpoint> direct
        = config.endpoint("directListen");
    const std::filesystem::path stateDir(config.text("state"));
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
    const int tunnelQuantity = static_cast<int>(
        config.number("i2p.tunnelQuantity", kDefaultTunnelQuantity));
    if (tunnelQuantity < 1 || tunnelQuantity > bazarish::i2p::kMaxTunnelQuantity) {
        std::fprintf(stderr, "config: i2p.tunnelQuantity is between 1 and %d\n",
            bazarish::i2p::kMaxTunnelQuantity);
        return 2;
    }
    const std::int64_t maxConnections
        = config.number("maxConnections", bazarish::facade::kDefaultMaxConnections);
    if (maxConnections < 1 || maxConnections > kMostConnections) {
        std::fprintf(stderr, "config: maxConnections is between 1 and %lld\n",
            static_cast<long long>(kMostConnections));
        return 2;
    }
    std::string samHost;
    int samPort = 0;
    if (config.has("i2p.sam")) {
        samHost = config.text("i2p.sam.host");
        samPort = static_cast<int>(config.number("i2p.sam.port", bazarish::i2p::kDefaultSamControlPort));
        if (!loopbackIpv4(samHost)) {
            std::fprintf(stderr, "config: i2p.sam.host is a loopback IPv4 address (127.0.0.0/8)\n");
            return 2;
        }
        if (samPort < 1 || samPort > kMaxPort) {
            std::fprintf(stderr, "config: i2p.sam.port is between 1 and %d\n", kMaxPort);
            return 2;
        }
        if (i2pLogLevel != bazarish::i2p::I2pLogLevel::eNone) {
            std::fprintf(stderr, "config: i2p.logLevel is for the router inside the process,"
                                 " not the one at i2p.sam\n");
            return 2;
        }
    }

    bazarish::facade::FacadeOptions options;
    options.version = bazarish::kBuildVersion;
    options.operatorFingerprints = config.list("operators");
    const auto readUpstream = [&config](
                                  const std::string& key, bazarish::facade::Upstream& upstream) {
        if (const std::optional<bazarish::ConfigView::Endpoint> named = config.endpoint(key);
            named.has_value()) {
            upstream.host = named->host;
            upstream.port = named->port;
            upstream.pin = config.text(key + ".pin");
        }
    };
    readUpstream("messaging", options.messaging);
    readUpstream("serverService", options.serverService);

    if (stateDir.empty()) {
        std::fprintf(stderr, "config: \"state\" is mandatory: the destination key must"
                             " persist,\nits address travels in the server descriptor\n");
        return 2;
    }
    std::optional<bazarish::facade::FacadeAddress> address;
    try {
        address = bazarish::facade::loadAddress(stateDir);
    } catch (const std::exception& error) {
        std::fprintf(stderr, "state: %s\n", error.what());
        return 2;
    }
    options.address = address->address();

    bazarish::log::setComponent("facade-http");
    bazarish::log::setLevel(logLevel);
    bazarish::i2p::setI2pLogLevel(i2pLogLevel);
    const auto logRing = std::make_shared<bazarish::server::LogRing>();
    const bazarish::server::LogCapture logCapture(logRing);
    options.logRing = logRing;

    bazarish::facade::FacadeSettings::Values settingValues;
    settingValues.logLevel = config.text("logLevel").empty() ? "info" : config.text("logLevel");
    settingValues.messagingHost = options.messaging.host;
    settingValues.messagingPort = options.messaging.port;
    settingValues.serverServiceHost = options.serverService.host;
    settingValues.serverServicePort = options.serverService.port;
    settingValues.listenHost = listen.host;
    settingValues.listenPort = listen.port;
    settingValues.opsHost = ops.has_value() ? ops->host : std::string();
    settingValues.opsPort = ops.has_value() ? ops->port : 0;
    settingValues.directHost = direct.has_value() ? direct->host : std::string();
    settingValues.directPort = direct.has_value() ? direct->port : 0;
    settingValues.i2pPrivacy = std::string(bazarish::i2p::privacyName(privacy));
    settingValues.i2pTunnelQuantity = tunnelQuantity;
    settingValues.i2pLogLevel = std::string(bazarish::i2p::i2pLogLevelName(i2pLogLevel));
    options.settings = std::make_shared<bazarish::facade::FacadeSettings>(
        configPath, settingValues);
    options.stateDirectory = stateDir.string();
    const bazarish::tls::Credential credential = bazarish::tls::selfSigned(stateDir);
    options.tlsCertificate = credential.certificate.string();
    options.tlsKey = credential.key.string();
    options.opsClientPins = config.list("opsClients");
    options.externalRouter = !samHost.empty();
    const auto restartHook = std::make_shared<std::function<void()>>();
    options.requestRestart = [restartHook]() {
        if (*restartHook) {
            (*restartHook)();
        }
    };

    bazarish::facade::I2pFront::Options frontOptions;
    frontOptions.stateDir = stateDir;
    frontOptions.localHost = listen.host == "0.0.0.0" ? std::string("127.0.0.1") : listen.host;
    frontOptions.localPort = listen.port;
    frontOptions.privacy = privacy;
    frontOptions.tunnelQuantity = tunnelQuantity;
    frontOptions.samHost = samHost;
    frontOptions.samPort = samPort;
    frontOptions.maxConnections = static_cast<std::size_t>(maxConnections);
    bazarish::facade::I2pFront i2pFront(frontOptions, address->keys);
    options.routerStatus = [&i2pFront]() { return i2pFront.routerStatus(); };

    bazarish::facade::Facade facade(options);

    bazarish::RestartSwitch restart([&facade]() { facade.stop(); });
    *restartHook = [&restart]() { restart.request(); };
    std::printf("bazarish-facade-http %s\n", bazarish::kBuildVersion);
    std::printf("facade socket pin: %s\n", credential.pin.c_str());
    std::fflush(stdout);
    bazarish::log::info("messaging -> {}:{}", options.messaging.host, options.messaging.port);
    bazarish::log::info(
        "server service -> {}:{}", options.serverService.host, options.serverService.port);

    if (ops.has_value()) {
        if (facade.bindOps(ops->host, ops->port) <= 0) {
            bazarish::log::error("failed to listen on {}:{} (ops)", ops->host, ops->port);
            return 1;
        }
        bazarish::log::info("ops listening on {}:{}", ops->host, ops->port);
    }

    if (direct.has_value()) {
        if (facade.bindDirect(direct->host, direct->port) <= 0) {
            bazarish::log::error(
                "failed to listen on {}:{} (direct)", direct->host, direct->port);
            return 1;
        }
        bazarish::log::info("direct listening on {}:{}", direct->host, direct->port);
    }

    bazarish::log::info("listening on {}:{}", listen.host, listen.port);
    if (facade.bind(listen.host, listen.port) <= 0) {
        bazarish::log::error("failed to listen on {}:{}", listen.host, listen.port);
        return 1;
    }

    bazarish::log::info("building the I2P destination for the facade API...");
    i2pFront.start();
    std::printf("i2p facade: %s\n", options.address.c_str());
    std::fflush(stdout);

    facade.wait();
    i2pFront.stop();
    return restart.requested() ? bazarish::kRestartExitCode : 0;
}
