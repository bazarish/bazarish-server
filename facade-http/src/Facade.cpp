// Bazarish project (c) 2026
#include "Facade.hpp"

#include <ServiceRoutes.hpp>
#include <Health.hpp>
#include <LoginRelay.hpp>
#include <OpsGate.hpp>
#include <OpsSettings.hpp>

#include "FacadeAddress.hpp"

#include <bazarish/RouterStatusJson.hpp>
#include <bazarish/Auth.hpp>
#include <bazarish/Clock.hpp>
#include <bazarish/ConfigFile.hpp>
#include <bazarish/Errors.hpp>
#include <bazarish/HeldWait.hpp>
#include <bazarish/HttpClient.hpp>
#include <bazarish/HttpResponses.hpp>
#include <bazarish/HttpServer.hpp>
#include <bazarish/I2p.hpp>
#include <bazarish/JsonRead.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/Tunnel.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <nlohmann/json.hpp>

#include <chrono>
#include <exception>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

namespace bazarish::facade {

namespace {

constexpr int kUpstreamTimeoutSeconds = 60;
constexpr int kFrontReadSlackSeconds = 30;

using bazarish::nowSeconds;

std::string pathOf(const std::string& target)
{
    return target.substr(0, target.find('?'));
}

std::optional<Upstream> upstreamFor(
    const FacadeOptions& options, const bazarish::http::Request& request)
{
    const std::string path = pathOf(request.target);
    const bool tunnel = request.method == "POST";
    const bool card = request.method == "GET";
    if ((tunnel && path == bazarish::tunnel::kTunnelPath)
        || (card && path == bazarish::tunnel::kServerCardPath)) {
        return options.messaging;
    }
    if ((tunnel && path == bazarish::tunnel::kNodeTunnelPath)
        || (card && path == bazarish::tunnel::kNodeCardPath)) {
        return options.serverService;
    }
    if ((tunnel && path == loginrelay::kCallbackPath)
        || (card && loginrelay::nonceAfter(path, loginrelay::kChallengePrefix))) {
        return options.serverService;
    }
    return std::nullopt;
}

bazarish::http::Response notFound()
{
    return {404, "", {}, ""};
}

bazarish::http::Response refusal(const int status, const std::string& message)
{
    return bazarish::http::errorResponse(status, bazarish::ErrorCode::eRequestFailed, message);
}

bazarish::http::Response gatewayFailure()
{
    return bazarish::http::errorResponse(
        502, bazarish::ErrorCode::eUpstreamUnavailable, "backend unreachable");
}

}  // namespace

Facade::Facade(FacadeOptions options)
    : options_(std::move(options))
    , startedAt_(nowSeconds())
{
}

Facade::~Facade()
{
    stop();
}

int Facade::bind(const std::string& host, const int port)
{
    bazarish::http::Server::Options options;
    options.host = host;
    options.port = port;
    options.readTimeout = std::chrono::seconds(kUpstreamTimeoutSeconds + kFrontReadSlackSeconds);
    http_ = std::make_unique<bazarish::http::Server>(options);
    setupRoutes(*http_);
    try {
        return http_->start();
    } catch (const std::exception& error) {
        bazarish::log::error("facade cannot listen on {}:{}: {}", host, port, error.what());
        return 0;
    }
}

int Facade::bindDirect(const std::string& host, const int port)
{
    bazarish::http::Server::Options options;
    options.host = host;
    options.port = port;
    options.readTimeout = std::chrono::seconds(kUpstreamTimeoutSeconds + kFrontReadSlackSeconds);
    options.certificate = options_.tlsCertificate;
    options.key = options_.tlsKey;
    direct_ = std::make_unique<bazarish::http::Server>(options);
    setupRoutes(*direct_);
    try {
        return direct_->start();
    } catch (const std::exception& error) {
        bazarish::log::error("cannot listen on {}:{}: {}", host, port, error.what());
        return 0;
    }
}

int Facade::bindOps(const std::string& host, const int port)
{
    bazarish::http::Server::Options options;
    options.host = host;
    options.port = port;
    options.threads = 1;
    options.certificate = options_.tlsCertificate;
    options.key = options_.tlsKey;
    if (options_.opsClientPins.empty()) {
        bazarish::log::error("the ops socket on {}:{} names no client pins (opsClients): refused", host, port);
        return 0;
    }
    options.clientPins = options_.opsClientPins;
    ops_ = std::make_unique<bazarish::http::Server>(options);
    setupOpsRoutes();
    try {
        return ops_->start();
    } catch (const std::exception& error) {
        bazarish::log::error("facade ops cannot listen on {}:{}: {}", host, port, error.what());
        return 0;
    }
}

void Facade::wait()
{
    stopGate_.wait();
}

void Facade::stop()
{
    stopGate_.stop();
    if (http_) {
        http_->stop();
    }
    if (direct_) {
        direct_->stop();
    }
    if (ops_) {
        ops_->stop();
    }
}

void Facade::setupRoutes(bazarish::http::Server& server)
{
    const auto handler = [this, &server](const bazarish::http::Request& request,
                             bazarish::http::Responder respond)
        -> std::optional<bazarish::http::Response> {
        load_.record(nowSeconds());
        const std::optional<Upstream> upstream = upstreamFor(options_, request);
        if (!upstream.has_value()) {
            return notFound();
        }
        const auto inFlight = std::make_shared<Load::InFlight>(load_);
        bazarish::http::ClientRequest forwarded;
        forwarded.method = request.method;
        forwarded.target = request.target;
        forwarded.headers = request.headers;
        forwarded.body = request.body;
        for (const char* const hop : {"host", "connection", "keep-alive", "proxy-connection",
                 "transfer-encoding", "content-length", "upgrade", "te", "trailer"}) {
            forwarded.headers.erase(hop);
        }

        boost::asio::co_spawn(
            server.executor(),
            [executor = server.executor(), upstream = *upstream,
                forwarded = std::move(forwarded), respond,
                inFlight]() -> boost::asio::awaitable<void> {
                bazarish::http::ClientOptions upstreamOptions;
                upstreamOptions.tls = true;
                upstreamOptions.pin = upstream.pin;
                upstreamOptions.connectTimeout = std::chrono::seconds(kUpstreamTimeoutSeconds);
                upstreamOptions.readTimeout
                    = std::chrono::seconds(kHeldWaitMaxSeconds + kUpstreamTimeoutSeconds);
                upstreamOptions.writeTimeout = std::chrono::seconds(kUpstreamTimeoutSeconds);
                const bazarish::http::Response answer = co_await bazarish::http::fetch(
                    executor, upstream.host, upstream.port, forwarded, upstreamOptions);
                respond(answer.status == 0 ? gatewayFailure() : answer);
            },
            boost::asio::detached);
        return std::nullopt;
    };

    for (const char* const method : {"GET", "POST", "PUT", "DELETE"}) {
        server.routeAsync(method, "*", handler);
    }
}

void Facade::setupOpsRoutes()
{
    const auto operatorOnly = [this](bazarish::http::Handler handler) {
        return bazarish::server::operatorOnly(
            options_.operatorFingerprints, operatorReplays_, std::move(handler));
    };

    logFeed_ = std::make_unique<server::LogFeed>(*ops_, routes::kOpsLogs, options_.logRing,
        server::operatorCheck(options_.operatorFingerprints, operatorReplays_));

    ops_->get("/healthz", operatorOnly([this](const bazarish::http::Request&) {
        const Load::Sample sample = load_.sample(nowSeconds());
        nlohmann::json report = bazarish::parseJson(
            health::reportJson("facade", options_.version, startedAt_, nowSeconds()));
        report["requestsLastMinute"] = sample.lastMinute;
        report["requestsLastHour"] = sample.lastHour;
        report["requestsLastDay"] = sample.lastDay;
        report["inFlight"] = sample.inFlight;
        return bazarish::http::Response{200, "application/json", {}, report.dump()};
    }));

    ops_->get(routes::kOpsRouter, operatorOnly([this](const bazarish::http::Request&) {
        try {
            return bazarish::http::Response{200, "application/json", {},
                i2p::routerStatusJson(options_.routerStatus()).dump()};
        } catch (const std::runtime_error& error) {
            return refusal(503, error.what());
        }
    }));

    ops_->get(routes::kOpsSettings, operatorOnly([this](const bazarish::http::Request&) {
        const FacadeSettings::Values values = options_.settings->get();
        return bazarish::http::Response{200, "application/json", {},
            nlohmann::json{
                {"logLevel", values.logLevel},
                {"address", options_.address},
                {"messaging", {{"host", values.messagingHost}, {"port", values.messagingPort}}},
                {"serverService",
                    {{"host", values.serverServiceHost}, {"port", values.serverServicePort}}},
                {"listen", {{"host", values.listenHost}, {"port", values.listenPort}}},
                {"opsListen", {{"host", values.opsHost}, {"port", values.opsPort}}},
                {"directListen", {{"host", values.directHost}, {"port", values.directPort}}},
                {"i2pPrivacy", values.i2pPrivacy},
                {"i2pTunnelQuantity", values.i2pTunnelQuantity},
                {"i2pTunnelQuantityMax", bazarish::i2p::kMaxTunnelQuantity},
                {"i2pLogLevel", values.i2pLogLevel},
                {"stateDirectory", options_.stateDirectory},
                {"version", options_.version},
            }
                .dump()};
    }));

    ops_->put(routes::kOpsSettings, operatorOnly([this](const bazarish::http::Request& request) {
        FacadeSettings::Values values = options_.settings->get();
        const nlohmann::json body = bazarish::parseJson(request.body);
        values.logLevel = bazarish::server::logLevelIn(body, values.logLevel);
        readEndpointInto(body, "messaging", values.messagingHost, values.messagingPort);
        readEndpointInto(body, "serverService", values.serverServiceHost, values.serverServicePort);
        readEndpointInto(body, "listen", values.listenHost, values.listenPort);
        readEndpointInto(body, "opsListen", values.opsHost, values.opsPort);
        readEndpointInto(body, "directListen", values.directHost, values.directPort);
        values.i2pPrivacy = bazarish::server::privacyIn(body, values.i2pPrivacy);
        values.i2pTunnelQuantity
            = bazarish::server::tunnelQuantityIn(body, values.i2pTunnelQuantity);
        values.i2pLogLevel = bazarish::server::i2pLogLevelIn(body, values.i2pLogLevel);
        if (options_.externalRouter
            && values.i2pLogLevel != bazarish::i2p::i2pLogLevelName(bazarish::i2p::I2pLogLevel::eNone)) {
            return refusal(409, "the I2P router is reached over SAM and keeps its own log");
        }

        const FacadeSettings::Values before = options_.settings->get();
        try {
            options_.settings->set(values);
        } catch (const std::exception& error) {
            return refusal(500, error.what());
        }
        bazarish::server::applyLogLevel(before.logLevel, values.logLevel);
        bazarish::server::applyI2pLogLevel(before.i2pLogLevel, values.i2pLogLevel);
        return bazarish::http::Response{200, "application/json", {},
            nlohmann::json{{"ok", true}}
                .dump()};
    }));

    ops_->post("/new-address", operatorOnly([this](const bazarish::http::Request&) {
        const FacadeAddress minted = mintAddress(options_.stateDirectory);
        bazarish::log::info(
            "new address minted, restarting to publish it: {}", minted.address());
        options_.requestRestart();
        return bazarish::http::Response{200, "application/json", {},
            nlohmann::json{{"address", minted.address()}, {"previousAddress", options_.address},
                {"restarting", true}}
                .dump()};
    }));

    ops_->post(routes::kOpsRestart, operatorOnly([this](const bazarish::http::Request&) {
        bazarish::log::info("restarting at the operator's request");
        options_.requestRestart();
        return bazarish::http::Response{200, "application/json", {}, R"({"restarting":true})"};
    }));
}

}  // namespace bazarish::facade
