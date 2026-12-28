// Bazarish project (c) 2026
#include "Gateway.hpp"

#include <FrontFiles.hpp>
#include <FrontSpec.hpp>
#include <ServiceRoutes.hpp>
#include <Health.hpp>
#include <OpsSettings.hpp>
#include <StateIdentity.hpp>

#include <BuildVersion.hpp>
#include <bazarish/RouterStatusJson.hpp>
#include <bazarish/Auth.hpp>
#include <bazarish/Clock.hpp>
#include <bazarish/Crypto.hpp>
#include <bazarish/Hmac.hpp>
#include <bazarish/I2pAddress.hpp>
#include <bazarish/JsonRead.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/Tls.hpp>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace bazarish::gateway {

namespace {

// A closed address's lease set is still found this long: i2pd's TUNNEL_EXPIRATION_TIMEOUT.
constexpr std::chrono::seconds kGoneHereMemory{660};

constexpr i2p::Privacy kCallPrivacy = i2p::Privacy::eMinimal;

constexpr std::chrono::seconds kServerHandshake{10};
constexpr std::size_t kMaxServedListBytes = 16 * 1024 * 1024;

constexpr std::size_t kMaxOpenings = 1024;
constexpr std::chrono::seconds kOpeningLimit{20};
constexpr std::size_t kMaxSessions = 4096;
constexpr std::size_t kMaxEndpoints = 16384;

http::Response opsRefusal(const int status, const std::string& message)
{
    return {status, "application/json", {}, nlohmann::json{{"error", {{"message", message}}}}.dump()};
}

Settings writtenSettings(const std::filesystem::path& configPath)
{
    return Settings::from(ConfigView(ConfigFile(configPath).read()));
}

nlohmann::json editable(const Settings& written)
{
    nlohmann::json direct = nlohmann::json::array();
    for (const DirectRoute& route : written.direct) {
        direct.push_back(
            {{"dest", route.dest}, {"host", route.host}, {"port", route.port}, {"pin", route.pin}});
    }
    return {
        {"logLevel", std::string(log::levelName(written.logLevel))},
        {"i2pPrivacy", std::string(i2p::privacyName(written.tunnelPrivacy))},
        {"i2pLogLevel", std::string(i2p::i2pLogLevelName(written.i2pLogLevel))},
        {"callPrivacy", std::string(i2p::privacyName(kCallPrivacy))},
        {"streamPool", written.streamPool},
        {"callPool", written.callPool},
        {"watchPool", written.watchPool},
        {"torrentPool", written.torrentPool},
        {"poolMax", kMaxPoolDepth},
        {"direct", direct},
        {"server", written.server.has_value()
                ? nlohmann::json{{"host", written.server->host}, {"port", written.server->port},
                    {"pin", written.server->pin}}
                : nlohmann::json(nullptr)},
        {"stateDirectory", written.stateDir.string()},
        {"version", kBuildVersion},
    };
}

constexpr std::size_t kLeaseSetKeyBytes = 32;
constexpr std::int64_t kDelegationAskLeadSeconds = 600;
constexpr std::int64_t kDelegationAskEverySeconds = 60;

Bytes fromI2pBase64(const std::string& text)
{
    return fromBase64(i2pToStandardBase64(text));
}

i2p::Keys delegationIn(const nlohmann::json& text)
{
    i2p::Keys keys = i2p::Keys::fromBlob(fromI2pBase64(text.get<std::string>()));
    i2p::requireUsableDelegation(keys, nowSeconds());
    return keys;
}

Bytes leaseSetKey(const nlohmann::json& text)
{
    Bytes raw = fromI2pBase64(text.get<std::string>());
    if (raw.size() != kLeaseSetKeyBytes) {
        throw std::invalid_argument("a lease-set key is 32 bytes");
    }
    return raw;
}

void readLeaseSetAuth(const nlohmann::json& body, i2p::EndpointConfig& config)
{
    if (body.contains("keys")) {
        const nlohmann::json& readers = body.at("readers");
        if (!readers.is_array() || readers.empty()) {
            throw std::invalid_argument("a destination of a key of its own names its readers");
        }
        if (readers.size() > i2p::kMaxLeaseSetReaders) {
            throw std::invalid_argument("a lease set names at most "
                + std::to_string(i2p::kMaxLeaseSetReaders) + " readers");
        }
        if (!config.published) {
            throw std::invalid_argument("a destination of a key of its own is published");
        }
        config.keys = delegationIn(body.at("keys"));
        for (const nlohmann::json& reader : readers) {
            config.leaseSetReaders.push_back(leaseSetKey(reader));
        }
    } else if (body.contains("readers")) {
        throw std::invalid_argument("readers belong to a destination of a key of its own");
    }
    if (body.contains("readerKey")) {
        config.leaseSetReaderKey = leaseSetKey(body.at("readerKey"));
    }
}

gateway::ChannelSocket& channelOf(const http::SocketPtr& socket)
{
    const auto channel = std::dynamic_pointer_cast<gateway::ChannelSocket>(socket);
    if (channel == nullptr) {
        throw std::logic_error("a session's socket is a channel");
    }
    return *channel;
}

void refuse(const http::SocketPtr& socket, const std::string& why)
{
    if (socket->open()) {
        bazarish::log::warn("a client's socket is closed: {}", why);
    }
    socket->close();
}

}  // namespace

Gateway::Gateway(Settings settings, i2p::Router& router, OpsControl control)
    : settings_(std::move(settings))
    , control_(std::move(control))
    , router_(router)
    , identity_(server::loadOrCreateIdentity(settings_.stateDir))
    , sealing_(server::loadOrCreateSealingKey(settings_.stateDir))
    , card_(gateway::issueCard(identity_, sealing_))
    , cover_(identity_.fingerprint())
    , server_([&]() {
        http::Server::Options options;
        options.host = settings_.listenHost;
        options.port = settings_.listenPort;
        options.serverName = settings_.serverName;
        options.refusal = notFound();
        return options;
    }())
    , sessions_(settings_.sessionTtlSeconds)
    , torrents_(router,
          [this](const Session& session) {
              const std::lock_guard<std::mutex> lock(mutex_);
              return Presence{session.retired, session.control != nullptr, session.clientActive};
          })
    , direct_(settings_.direct)
    , serverLink_(settings_.server)
    , startedAt_(nowSeconds())
    , checks_(settings_.basePath, identity_.fingerprint())
{
}

Gateway::~Gateway()
{
    stop();
}

std::size_t Gateway::sockets() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return connections_.size();
}

http::Response Gateway::notFound() const
{
    http::Response response;
    response.status = 404;
    response.contentType = "text/html";
    response.body = settings_.notFoundBody;
    return response;
}

bool Gateway::admitted(const http::Request& request) const
{
    return service::constantTimeEqual(request.path, settings_.basePath);
}

std::optional<http::Response> Gateway::operatorRefusal(const http::Request& request) const
{
    return http::operatorRefusal(request, nowSeconds(), settings_.operators, operatorReplays_);
}

nlohmann::json Gateway::statusReport() const
{
    std::size_t sessions = 0;
    std::size_t endpoints = 0;
    std::size_t streams = 0;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        std::set<std::shared_ptr<Session>> seen;
        for (const auto& [socket, connection] : connections_) {
            (void)socket;
            if (!seen.insert(connection.session).second) {
                continue;
            }
            ++sessions;
            endpoints += connection.session->endpoints.size();
            streams += connection.session->streams.size();
        }
    }
    const nlohmann::json extras = {
        {"listen", server::hostPort(settings_.listenHost, settings_.listenPort)},
        {"sessions", sessions},
        {"destinations", endpoints},
        {"streams", streams},
        {"sockets", sockets()},
        {"rejoins", rejoins()},
        {"refused", refusals()},
        {"dials", dials()},
        {"i2pd", i2p::routerVersion()},
    };
    return bazarish::parseJson(health::reportJson("gateway", kBuildVersion, startedAt_, nowSeconds(), extras.dump()));
}

nlohmann::json Gateway::routerReport() const
{
    return i2p::routerStatusJson(router_.status());
}

http::Response Gateway::health(const http::Request& request) const
{
    if (const std::optional<http::Response> refused = operatorRefusal(request);
        refused.has_value()) {
        return *refused;
    }
    return {200, "application/json", {}, statusReport().dump()};
}

http::Response Gateway::routerShown(const http::Request& request) const
{
    if (const std::optional<http::Response> refused = operatorRefusal(request);
        refused.has_value()) {
        return *refused;
    }
    return {200, "application/json", {}, routerReport().dump()};
}

void Gateway::requireConfig() const
{
    if (control_.configPath.empty()) {
        throw std::runtime_error("this gateway was started without a config file to write to");
    }
}

nlohmann::json Gateway::settingsReport() const
{
    requireConfig();
    return editable(writtenSettings(control_.configPath));
}

http::Response Gateway::settingsShown(const http::Request& request) const
{
    if (const std::optional<http::Response> refused = operatorRefusal(request);
        refused.has_value()) {
        return *refused;
    }
    if (control_.configPath.empty()) {
        return opsRefusal(503, "this gateway was started without a config file to write to");
    }
    return {200, "application/json", {}, settingsReport().dump()};
}

nlohmann::json Gateway::changeSettings(const nlohmann::json& body)
{
    requireConfig();
    std::vector<ConfigWrite> writes;
    std::optional<std::vector<DirectRoute>> direct;
    std::optional<std::optional<ServerLink>> link;
    std::optional<log::Level> logLevel;
    std::optional<i2p::I2pLogLevel> i2pLogLevel;
    try {
        if (body.contains("logLevel")) {
            const std::string named = server::logLevelIn(body, {});
            logLevel = log::levelFromString(named);
            writes.push_back({{"logLevel"}, named});
        }
        if (body.contains("i2pPrivacy")) {
            writes.push_back({{"i2p", "privacy"}, server::privacyIn(body, {})});
        }
        if (body.contains("i2pLogLevel")) {
            const std::string named = server::i2pLogLevelIn(body, {});
            i2pLogLevel = i2p::i2pLogLevelFromString(named);
            writes.push_back({{"i2p", "logLevel"}, named});
        }
        for (const char* const pool : {"stream", "call", "watch", "torrent"}) {
            const std::string key = std::string(pool) + "Pool";
            if (!body.contains(key)) {
                continue;
            }
            const int depth = body.at(key).get<int>();
            if (depth < 0 || depth > static_cast<int>(kMaxPoolDepth)) {
                throw std::invalid_argument(
                    "a pool holds between 0 and " + std::to_string(kMaxPoolDepth) + " destinations");
            }
            writes.push_back({{"pools", pool}, depth});
        }
        if (body.contains("direct")) {
            direct = directRoutesFrom(body.at("direct"));
            writes.push_back({{"direct"}, body.at("direct")});
        }
        if (body.contains("server")) {
            link = serverLinkFrom(body.at("server"));
            writes.push_back({{"server"}, body.at("server")});
        }
    } catch (const std::exception& error) {
        throw std::invalid_argument(error.what());
    }

    ConfigFile file(control_.configPath);
    for (const auto& [keys, value] : writes) {
        file.set(keys, value);
    }
    if (direct.has_value()) {
        {
            const std::lock_guard<std::mutex> lock(directMutex_);
            direct_ = std::move(*direct);
            bazarish::log::info("{} direct route(s) now", direct_.size());
        }
        dropUnrouted();
    }
    if (link.has_value()) {
        setServerLink(std::move(*link));
    }
    if (logLevel.has_value()) {
        log::setLevel(*logLevel);
    }
    if (i2pLogLevel.has_value()) {
        i2p::setI2pLogLevel(*i2pLogLevel);
    }
    return settingsReport();
}

http::Response Gateway::settingsChanged(const http::Request& request)
{
    if (const std::optional<http::Response> refused = operatorRefusal(request);
        refused.has_value()) {
        return *refused;
    }
    try {
        return {200, "application/json", {}, changeSettings(bazarish::parseJson(request.body)).dump()};
    } catch (const std::invalid_argument& error) {
        return opsRefusal(400, error.what());
    } catch (const std::exception& error) {
        return opsRefusal(503, error.what());
    }
}

void Gateway::restartNow()
{
    if (!control_.requestRestart) {
        throw std::runtime_error("this gateway cannot restart itself: it was started without a supervisor");
    }
    control_.requestRestart();
}

nlohmann::json Gateway::addressesReport() const
{
    requireConfig();
    const Settings written = writtenSettings(control_.configPath);
    const server::GatewayFronts fronts = server::gatewayFronts(settings_.stateDir);
    nlohmann::json shown = nlohmann::json::array();
    for (const PublicAddress& at : written.publicAddresses) {
        const auto front = std::ranges::find(fronts.applied, at.address, server::frontAddress);
        shown.push_back({{"address", at.address}, {"link", clientLink(written, at, identity_.fingerprint())},
            {"front", front == fronts.applied.end() ? nlohmann::json(nullptr) : server::frontSpecJson(*front)},
            {"check", checks_.report(at.address)}});
    }
    return {{"addresses", shown}, {"pending", fronts.pending.has_value()}, {"error", fronts.error}};
}

nlohmann::json Gateway::changeAddresses(const nlohmann::json& body)
{
    requireConfig();
    const std::lock_guard<std::mutex> lock(addressesMutex_);
    try {
        if (body.contains("add")) {
            addAddress(body.at("add"));
        } else if (body.contains("remove")) {
            removeAddress(body.at("remove").get<std::string>());
        } else if (body.contains("check")) {
            checkAddresses();
        } else {
            throw std::invalid_argument("the addresses take one of \"add\", \"remove\" and \"check\"");
        }
    } catch (const nlohmann::json::exception& error) {
        throw std::invalid_argument(error.what());
    }
    return addressesReport();
}

void Gateway::addAddress(const nlohmann::json& asked)
{
    std::vector<PublicAddress> listed = writtenSettings(control_.configPath).publicAddresses;
    server::GatewayFronts fronts = server::gatewayFronts(settings_.stateDir);
    std::vector<server::FrontSpec> specs = fronts.pending.value_or(fronts.applied);
    if (listed.size() >= server::kMaxFronts) {
        throw std::invalid_argument("a gateway has at most " + std::to_string(server::kMaxFronts) + " addresses");
    }
    if (!asked.contains("address")) {
        specs.push_back(server::frontSpecFrom(asked, server::FrontRole::eGateway));
        server::askGatewayFronts(settings_.stateDir, specs);
        return;
    }
    const std::string address = publicAddressFrom(asked.at("address").get<std::string>());
    if (std::ranges::find(listed, address, &PublicAddress::address) != listed.end()
        || std::ranges::find(specs, address, server::frontAddress) != specs.end()) {
        throw std::invalid_argument(address + " is in the list already");
    }
    listed.push_back({address, {}});
    writeAddresses(listed);
}

void Gateway::removeAddress(const std::string& address)
{
    const server::GatewayFronts fronts = server::gatewayFronts(settings_.stateDir);
    std::vector<server::FrontSpec> specs = fronts.pending.value_or(fronts.applied);
    if (std::erase_if(specs, [&](const server::FrontSpec& spec) { return server::frontAddress(spec) == address; }) > 0) {
        server::askGatewayFronts(settings_.stateDir, specs);
        return;
    }
    std::vector<PublicAddress> listed = writtenSettings(control_.configPath).publicAddresses;
    if (std::erase_if(listed, [&](const PublicAddress& at) { return at.address == address; }) == 0) {
        throw std::invalid_argument(address + " is not in the list");
    }
    writeAddresses(listed);
}

void Gateway::writeAddresses(const std::vector<PublicAddress>& listed)
{
    ConfigFile file(control_.configPath);
    for (const auto& [keys, value] : publicAddressWrites(file.read(), listed)) {
        file.set(keys, value);
    }
}

void Gateway::checkAddresses()
{
    checks_.start(writtenSettings(control_.configPath).publicAddresses);
}

http::Response Gateway::addressesAnswer(
    const http::Request& request, const std::function<nlohmann::json()>& answer)
{
    if (const std::optional<http::Response> refused = operatorRefusal(request); refused.has_value()) {
        return *refused;
    }
    try {
        return {200, "application/json", {}, answer().dump()};
    } catch (const std::invalid_argument& error) {
        return opsRefusal(400, error.what());
    } catch (const std::exception& error) {
        return opsRefusal(503, error.what());
    }
}

http::Response Gateway::restart(const http::Request& request)
{
    if (const std::optional<http::Response> refused = operatorRefusal(request);
        refused.has_value()) {
        return *refused;
    }
    if (!control_.requestRestart) {
        return opsRefusal(503, "this gateway cannot restart itself: it was started without a"
                               " supervisor");
    }
    bazarish::log::info("restarting at the operator's request");
    restartNow();
    return {200, "application/json", {}, R"({"restarting":true})"};
}

http::Response Gateway::decoy(const http::Request& request) const
{
    const bool resource
        = request.query(std::string(kDecoyResourceKey)) == kDecoyResourceValue;
    const std::size_t size = static_cast<std::size_t>(std::ceil(
        shape::draw(resource ? settings_.decoyResource : settings_.decoyPage, random_)));
    const Bytes noise = randomBytes(size);
    ++decoys_;
    http::Response response;
    response.status = 200;
    response.contentType = resource ? "image/jpeg" : "text/html";
    response.body.assign(noise.begin(), noise.end());
    return response;
}

int Gateway::start()
{
    http::SocketRoutes routes;
    routes.maxMessageBytes = gateway::kMaxRecordBytes;
    routes.silenceLimit = kSilenceLimit;
    routes.admit = [this](const http::Request& request) -> std::optional<http::Response> {
        if (!admitted(request)) {
            return notFound();
        }
        return std::nullopt;
    };
    routes.opened = [this](const http::SocketPtr& raw, const http::Request& request) {
        checks_.arrived(request.query(kCheckKey));
        rawOpened(raw);
    };
    routes.message
        = [this](const http::SocketPtr& raw, const std::vector<unsigned char>& message) {
              rawMessage(raw, message);
          };
    routes.closed = [this](const http::SocketPtr& raw) { rawClosed(raw); };
    server_.upgrade(settings_.basePath, std::move(routes));

    const http::Handler answer = [this](const http::Request& request) {
        if (!admitted(request)) {
            return notFound();
        }
        return decoy(request);
    };
    server_.route(http::kAnyMethod, "*", answer);
    streamPool_ = std::make_unique<DestinationPool>(
        router_, shapeOf(false, false, false), settings_.streamPool);
    callPool_ = std::make_unique<DestinationPool>(
        router_, shapeOf(true, true, true), settings_.callPool);
    watchPool_ = std::make_unique<DestinationPool>(router_, shapeOf(true, true, false),
        settings_.watchPool, DestinationPool::Use::eWatching);
    torrents_.keepWarm(settings_.torrentPool);
    bindOps();
    running_.store(true);
    const int bound = server_.start();
    bazarish::log::info("its fingerprint, which a link carries: {}", identity_.fingerprint());
    status_ = std::thread([this]() { statusLoop(); });
    link_ = std::thread([this]() { linkLoop(); });
    return bound;
}

void Gateway::bindOps()
{
    if (settings_.opsPort == 0) {
        return;
    }
    if (settings_.opsClients.empty()) {
        bazarish::log::info("no admin panel is linked: the ops socket stays closed");
        return;
    }
    const tls::Credential credential = tls::selfSigned(settings_.stateDir);
    http::Server::Options options;
    options.host = settings_.opsHost;
    options.port = settings_.opsPort;
    options.threads = 1;
    options.certificate = credential.certificate.string();
    options.key = credential.key.string();
    options.clientPins = settings_.opsClients;
    ops_ = std::make_unique<http::Server>(options);
    ops_->get("/healthz", [this](const http::Request& request) { return health(request); });
    ops_->get(routes::kOpsSettings,
        [this](const http::Request& request) { return settingsShown(request); });
    ops_->put(routes::kOpsSettings,
        [this](const http::Request& request) { return settingsChanged(request); });
    ops_->post(routes::kOpsRestart, [this](const http::Request& request) { return restart(request); });
    ops_->get(routes::kOpsRouter, [this](const http::Request& request) { return routerShown(request); });
    ops_->get(routes::kOpsAddresses, [this](const http::Request& request) {
        return addressesAnswer(request, [this]() { return addressesReport(); });
    });
    ops_->put(routes::kOpsAddresses, [this](const http::Request& request) {
        return addressesAnswer(request, [&]() { return changeAddresses(parseJson(request.body)); });
    });
    logFeed_ = std::make_unique<server::LogFeed>(*ops_, routes::kOpsLogs, control_.logRing,
        [this](const http::Request& request) { return operatorRefusal(request); });
    ops_->start();
    bazarish::log::info("ops listening on {}:{}, key {}", settings_.opsHost, settings_.opsPort,
        credential.pin);
}

void Gateway::stop()
{
    const bool wasRunning = running_.exchange(false);
    stopping_.request_stop();
    checks_.stop();
    statusBell_->ring();
    if (wasRunning && status_.joinable()) {
        status_.join();
    }
    {
        const std::lock_guard<std::mutex> lock(linkMutex_);
        if (watch_) {
            watch_->close();
        }
    }
    linkChanged_.notify_all();
    if (link_.joinable()) {
        link_.join();
    }
    std::vector<std::shared_ptr<Session>> held;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        held = sessions_.drain();
    }
    retire(held);
    torrents_.stop();
    reapStreams(true);
    reapDials(true);
    if (streamPool_) {
        streamPool_->stop();
    }
    if (watchPool_) {
        watchPool_->stop();
    }
    if (callPool_) {
        callPool_->stop();
    }
    server_.stop();
    if (ops_) {
        ops_->stop();
    }
}

int Gateway::port() const
{
    return server_.port();
}

std::size_t Gateway::pooled() const
{
    return (streamPool_ ? streamPool_->held() : 0) + (callPool_ ? callPool_->held() : 0)
        + (watchPool_ ? watchPool_->held() : 0) + torrents_.warmHeld();
}

i2p::EndpointConfig Gateway::shapeOf(const bool raw, const bool published, const bool realtime) const
{
    i2p::EndpointConfig config;
    const bool call = raw && realtime;
    config.traffic = raw ? i2p::Traffic::eRaw : i2p::Traffic::eStream;
    config.privacy = call ? kCallPrivacy : settings_.tunnelPrivacy;
    config.tunnelQuantity = call ? i2p::kCallTunnelQuantity : i2p::kDefaultTunnelQuantity;
    config.published = published;
    config.realtime = realtime;
    config.label = raw ? "raw" : "stream";
    return config;
}

std::shared_ptr<i2p::Endpoint> Gateway::endpointFor(const i2p::EndpointConfig& config)
{
    for (const std::reference_wrapper<DestinationPool> pool :
        {std::ref(*streamPool_), std::ref(*callPool_), std::ref(*watchPool_)}) {
        if (pool.get().fits(config)) {
            return pool.get().take(config);
        }
    }
    return router_.createEndpoint(config);
}

void Gateway::rawOpened(const http::SocketPtr& raw)
{
    const Bytes nonce = randomBytes(gateway::kOpeningNonceBytes);
    bool full = false;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        full = openings_.size() >= kMaxOpenings;
        if (!full) {
            openings_[raw] = Opening{std::chrono::steady_clock::now(), nonce};
        }
    }
    if (full) {
        ++refused_;
        refuse(raw, "the gateway holds as many openings as it may");
        return;
    }
    const Bytes card = cover_.seal(gateway::openingCard(card_, nonce));
    raw->send(std::vector<unsigned char>(card.begin(), card.end()));
}

void Gateway::rawMessage(const http::SocketPtr& raw, const std::vector<unsigned char>& message)
{
    std::shared_ptr<gateway::ChannelSocket> channel;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = channels_.find(raw);
        if (found != channels_.end()) {
            channel = found->second;
        }
    }
    if (channel == nullptr) {
        handshake(raw, Bytes(message.begin(), message.end()));
        return;
    }
    const std::optional<gateway::RecordBody> opened
        = channel->openRecord(Bytes(message.begin(), message.end()));
    if (!opened.has_value()) {
        refuse(raw, "a record that does not open");
        return;
    }
    noteFlags(raw, opened->flags);
    if ((opened->flags & gateway::kRecordAsks) != 0) {
        channel->answerProbe();
    }
    if (gateway::isFiller(*opened)) {
        return;
    }
    socketMessage(channel, std::vector<unsigned char>(opened->frame.begin(), opened->frame.end()));
    for (const Bytes& frame : opened->following) {
        socketMessage(channel, std::vector<unsigned char>(frame.begin(), frame.end()));
    }
}

void Gateway::noteFlags(const http::SocketPtr& raw, const std::uint8_t flags)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto channel = channels_.find(raw);
    if (channel == channels_.end()) {
        return;
    }
    const auto connection = connections_.find(channel->second);
    if (connection == connections_.end()) {
        return;
    }
    connection->second.session->clientActive = (flags & gateway::kRecordActive) != 0;
}

void Gateway::rawClosed(const http::SocketPtr& raw)
{
    std::shared_ptr<gateway::ChannelSocket> channel;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        openings_.erase(raw);
        const auto found = channels_.find(raw);
        if (found != channels_.end()) {
            channel = found->second;
            channels_.erase(found);
        }
    }
    if (channel != nullptr) {
        socketClosed(channel);
    }
}

std::vector<http::SocketPtr> Gateway::lateOpenings() const
{
    const std::chrono::steady_clock::time_point due = std::chrono::steady_clock::now() - kOpeningLimit;
    std::vector<http::SocketPtr> late;
    const std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& [raw, opening] : openings_) {
        if (opening.openedAt <= due) {
            late.push_back(raw);
        }
    }
    return late;
}

void Gateway::handshake(const http::SocketPtr& raw, const Bytes& message)
{
    const std::int64_t now = nowSeconds();
    const Bytes ticket = gateway::ticketOf(message);
    std::shared_ptr<Session> held;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        held = sessions_.holding(ticket, now);
    }
    if (held != nullptr) {
        const std::shared_ptr<gateway::Records> records
            = std::make_shared<gateway::Records>(held->key, ticket, gateway::Side::eGateway);
        const std::optional<Bytes> opened = records->open(gateway::joinRecordOf(message));
        bool spent = false;
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            spent = opened.has_value() && !held->retired && held->tickets.erase(std::string(ticket.begin(), ticket.end())) > 0;
        }
        if (spent) {
            const Bytes joined = gateway::makeJoined(*records);
            raw->send(std::vector<unsigned char>(joined.begin(), joined.end()));
            establish(raw, records, held, /*resumed=*/true);
            return;
        }
    }
    Bytes nonce;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = openings_.find(raw);
        if (found != openings_.end()) {
            nonce = found->second.nonce;
        }
    }
    if (const std::optional<Key> client = gateway::openHello(cover_, message, sealing_, nonce)) {
        gateway::Welcome welcome;
        welcome.sessionKey = SecretBytes(randomBytes(gateway::kSessionKeyBytes));
        welcome.salt = randomBytes(gateway::kTicketBytes);
        std::shared_ptr<Session> fresh;
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            if (running_.load() && sessions_.size() < kMaxSessions) {
                fresh = sessions_.open(now);
                fresh->key = welcome.sessionKey;
                welcome.tickets = fresh->issueTickets(gateway::kTicketsHeld);
            }
        }
        if (fresh == nullptr) {
            ++refused_;
            refuse(raw, "the gateway holds as many sessions as it may, or is stopping");
            return;
        }
        const Bytes answer = gateway::makeWelcome(cover_, welcome, *client, identity_);
        raw->send(std::vector<unsigned char>(answer.begin(), answer.end()));
        establish(raw,
            std::make_shared<gateway::Records>(
                welcome.sessionKey, welcome.salt, gateway::Side::eGateway),
            fresh, /*resumed=*/false);
        return;
    }
    bool again = false;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = openings_.find(raw);
        again = found != openings_.end() && found->second.missed++ == 0;
    }
    if (!again) {
        ++refused_;
        refuse(raw, "an opening that is neither a hello nor a join");
        return;
    }
    const Bytes refused = gateway::refusedJoin();
    raw->send(std::vector<unsigned char>(refused.begin(), refused.end()));
}

void Gateway::establish(const http::SocketPtr& raw, std::shared_ptr<gateway::Records> records,
    const std::shared_ptr<Session>& session, const bool resumed)
{
    const std::shared_ptr<gateway::ChannelSocket> channel
        = std::make_shared<gateway::ChannelSocket>(raw, std::move(records));
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        openings_.erase(raw);
        channels_[raw] = channel;
    }
    bindSession(channel, session, resumed);
}

void Gateway::bindSession(
    const http::SocketPtr& socket, const std::shared_ptr<Session>& session, const bool resumed)
{
    const std::int64_t now = nowSeconds();
    bool full = false;
    std::vector<std::shared_ptr<Session>> swept;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        swept = sessions_.sweep(now);
        Connection connection;
        connection.session = session;
        connection.resumed = resumed;
        if (resumed) {
            ++rejoins_;
        }
        if (session->full()) {
            full = true;
        } else {
            session->addSocket();
            connections_.emplace(socket, connection);
        }
    }
    retire(swept);
    for (const std::shared_ptr<Session>& gone : swept) {
        closeSockets(gone);
    }
    if (full) {
        const std::string why = "this session holds as many sockets as it may";
        fail(socket, 0, Fault::eRefused, why);
        refuse(socket, why);
    }
}

void Gateway::topUpTickets(const std::shared_ptr<Session>& session, const http::SocketPtr& socket)
{
    nlohmann::json tickets = nlohmann::json::array();
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const std::size_t held = session->tickets.size();
        if (held >= gateway::kTicketsHeld) {
            return;
        }
        for (const Bytes& ticket : session->issueTickets(gateway::kTicketsHeld - held)) {
            tickets.push_back(toBase64(ticket));
        }
    }
    socket->send(encodeJson(FrameType::eTickets, 0, {{"tickets", tickets}}));
}

void Gateway::endAll(const std::vector<std::shared_ptr<StreamEntry>>& streams)
{
    for (const std::shared_ptr<StreamEntry>& stream : streams) {
        stream->running.store(false);
    }
    wakeFlows();
    for (const std::shared_ptr<StreamEntry>& stream : streams) {
        if (stream->stream) {
            stream->stream->close();
        }
    }
    for (const std::shared_ptr<StreamEntry>& stream : streams) {
        joinTaken(stream->reader);
        joinTaken(stream->writer);
    }
}

void Gateway::retire(const std::vector<std::shared_ptr<Session>>& sessions)
{
    if (sessions.empty()) {
        return;
    }
    std::vector<std::shared_ptr<EndpointEntry>> endpoints;
    std::vector<std::shared_ptr<StreamEntry>> streams;
    bool publishedGone = false;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const std::shared_ptr<Session>& session : sessions) {
            for (const auto& [id, endpoint] : session->endpoints) {
                (void)id;
                publishedGone = publishedGone || endpoint->published;
                unpublishLocked(*endpoint);
                endpoint->running.store(false);
                endpoints.push_back(endpoint);
            }
            for (const auto& [id, stream] : session->streams) {
                (void)id;
                streams.push_back(stream);
            }
            session->endpoints.clear();
            session->streams.clear();
            session->retired = true;
        }
    }
    for (const std::shared_ptr<Session>& session : sessions) {
        torrents_.drop(*session);
    }
    for (const std::shared_ptr<StreamEntry>& stream : streams) {
        orphan(stream);
    }
    for (const std::shared_ptr<EndpointEntry>& endpoint : endpoints) {
        if (endpoint->endpoint) {
            endpoint->endpoint->stop();
        }
    }
    endAll(streams);
    for (const std::shared_ptr<EndpointEntry>& endpoint : endpoints) {
        joinTaken(endpoint->worker);
    }
    if (publishedGone) {
        dropUnrouted();
    }
}

void Gateway::closeSockets(const std::shared_ptr<Session>& session)
{
    std::vector<http::SocketPtr> held;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [socket, connection] : connections_) {
            if (connection.session == session) {
                held.push_back(socket);
            }
        }
    }
    for (const http::SocketPtr& socket : held) {
        refuse(socket, "its session sent no frame in time");
    }
}

void Gateway::socketClosed(const http::SocketPtr& socket)
{
    const std::int64_t now = nowSeconds();
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto found = connections_.find(socket);
    if (found == connections_.end()) {
        return;
    }
    const std::shared_ptr<Session> session = found->second.session;
    if (session->control == socket) {
        session->control.reset();
        bazarish::log::info("session {}: its control socket closed", session->serial);
    }
    for (auto& [id, endpoint] : session->endpoints) {
        (void)id;
        if (endpoint->socket == socket) {
            endpoint->socket.reset();
        }
    }
    session->removeSocket(now);
    connections_.erase(found);
}

void Gateway::fail(const http::SocketPtr& socket, const std::uint32_t ref, const Fault fault,
    const std::string& why)
{
    ++refused_;
    const nlohmann::json body = {{"code", faultName(fault)}, {"message", why}};
    socket->send(encodeJson(FrameType::eError, ref, body));
}

void Gateway::socketMessage(
    const http::SocketPtr& socket, const std::vector<unsigned char>& message)
{
    try {
        onFrame(socket, decode(message));
    } catch (const ProtocolError& error) {
        fail(socket, 0, error.fault(), error.what());
        refuse(socket, std::string("a frame that does not read: ") + error.what());
    } catch (const std::exception& error) {
        bazarish::log::warn("a frame ended badly: {}", error.what());
        fail(socket, 0, Fault::eInternal, "the gateway failed at this");
        socket->close();
    }
}

std::shared_ptr<Session> Gateway::sessionFor(const http::SocketPtr& socket) const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto found = connections_.find(socket);
    return found == connections_.end() ? nullptr : found->second.session;
}

http::SocketPtr Gateway::laneOf(const Session& session, const StreamEntry& stream)
{
    const auto found = session.endpoints.find(stream.endpoint);
    if (found != session.endpoints.end() && found->second->socket) {
        return found->second->socket;
    }
    return session.control;
}

http::SocketPtr Gateway::outletFor(const Session& session, const StreamEntry& stream)
{
    const http::SocketPtr lane = laneOf(session, stream);
    if (session.replayHeld && lane == session.control) {
        return nullptr;
    }
    return lane;
}

SendFn Gateway::sendTo(const std::shared_ptr<Session>& session)
{
    return [this, held = std::weak_ptr<Session>(session)](const Bytes& frame) {
        http::SocketPtr socket;
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            if (const std::shared_ptr<Session> session = held.lock()) {
                socket = session->control;
            }
        }
        if (socket == nullptr || !socket->open()) {
            return false;
        }
        socket->send(frame);
        return true;
    };
}

http::SocketPtr Gateway::answerOn(const Session& session, const http::SocketPtr& asked)
{
    if (asked != nullptr && asked->open()) {
        return asked;
    }
    return session.control;
}

void Gateway::replayDone(const std::shared_ptr<Session>& session)
{
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (!session->replayHeld) {
            return;
        }
        session->replayHeld = false;
    }
    afterReplay(session);
}

void Gateway::afterReplay(const std::shared_ptr<Session>& session)
{
    std::vector<std::shared_ptr<StreamEntry>> held;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [id, entry] : session->streams) {
            (void)id;
            held.push_back(entry);
        }
    }
    for (const std::shared_ptr<StreamEntry>& entry : held) {
        pump(session, entry);
        const std::lock_guard<std::mutex> lock(mutex_);
        if (const http::SocketPtr out = outletFor(*session, *entry)) {
            out->send(encodeCredit(entry->id, entry->book.consumedTotal()));
        }
    }
}

void Gateway::onFrame(const http::SocketPtr& socket, Frame arrived)
{
    if (arrived.type == FrameType::eHello) {
        onHello(socket, arrived);
        return;
    }
    std::shared_ptr<Session> session;
    std::shared_ptr<FrameJoin> joining;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = connections_.find(socket);
        if (found != connections_.end()) {
            session = found->second.session;
            session->heard();
            joining = found->second.joined;
        }
    }
    if (session == nullptr) {
        const std::string why = "this socket belongs to no session";
        fail(socket, arrived.ref, Fault::eUnknownId, why);
        refuse(socket, why);
        return;
    }
    const std::optional<Frame> joined = joining->take(std::move(arrived));
    if (!joined.has_value()) {
        return;
    }
    const Frame& frame = *joined;
    if (frame.type == FrameType::eEndpointCreate || frame.type == FrameType::eStreamOpen) {
        std::optional<Bytes> already;
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            already = session->answered(frame.ref);
        }
        if (already.has_value()) {
            socket->send(*already);
            return;
        }
    }
    if (const http::SocketPtr lane = laneFor(*session, frame);
        lane != nullptr && lane != socket) {
        fail(socket, frame.ref, Fault::eWrongLane, "that flow does not ride this socket");
        return;
    }
    if (frame.type != FrameType::eResume) {
        replayDone(session);
    }
    if (Torrents::handles(frame.type)) {
        if (!torrents_.onFrame(session, frame, sendTo(session))) {
            fail(socket, frame.ref, Fault::eRefused, "this session is closing");
        }
        return;
    }
    switch (frame.type) {
        case FrameType::eAttach: onAttach(socket, frame); return;
        case FrameType::eResume: onResume(session, socket, frame); return;
        case FrameType::eEndpointCreate: onEndpointCreate(session, socket, frame); return;
        case FrameType::eEndpointStop: onEndpointStop(session, socket, frame); return;
        case FrameType::eEndpointDelegate: onEndpointDelegate(session, socket, frame); return;
        case FrameType::eLeaseSetRefresh: onLeaseSetRefresh(session, socket, frame); return;
        case FrameType::eStreamOpen: onStreamOpen(session, socket, frame); return;
        case FrameType::eStreamData: onStreamData(session, socket, frame); return;
        case FrameType::eStreamCredit: onStreamCredit(session, socket, frame); return;
        case FrameType::eStreamClose:
        case FrameType::eStreamReset: onStreamEnd(session, frame); return;
        case FrameType::eRawSend: onRawSend(session, socket, frame); return;
        default: break;
    }
    fail(socket, frame.ref, Fault::eBadFrame,
        std::string(frameTypeName(frame.type)) + " is not a frame a client sends");
}

void Gateway::onHello(const http::SocketPtr& socket, const Frame& frame)
{
    const nlohmann::json body = bodyJson(frame);
    const int version = body.value("version", 0);
    if (version != kProtocolVersion) {
        fail(socket, frame.ref, Fault::eVersion,
            "this gateway speaks version " + std::to_string(kProtocolVersion));
        refuse(socket,
            "a hello in version " + std::to_string(version) + ", this gateway speaks "
                + std::to_string(kProtocolVersion));
        return;
    }

    Connection connection;
    http::SocketPtr replaced;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = connections_.find(socket);
        if (found == connections_.end()) {
            return;
        }
        if (found->second.greeted) {
            const std::string why = "this socket has already said hello";
            fail(socket, frame.ref, Fault::eBadFrame, why);
            refuse(socket, why);
            return;
        }
        found->second.greeted = true;
        found->second.session->heard();
        connection = found->second;
        replaced = connection.session->control;
        connection.session->control = socket;
        bazarish::log::info("session {}: a control socket joined{}", connection.session->serial,
            replaced ? ", replacing an open one" : "");
        flowChanged_.notify_all();
        connection.session->replayHeld = !connection.session->streams.empty();
    }

    nlohmann::json endpoints = nlohmann::json::array();
    nlohmann::json streams = nlohmann::json::array();
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [id, endpoint] : connection.session->endpoints) {
            endpoints.push_back({{"id", id}, {"kind", endpoint->raw ? "raw" : "stream"},
                {"ready", endpoint->ready}, {"host", endpoint->host},
                {"tunnelsIn", endpoint->inboundTunnels},
                {"tunnelsOut", endpoint->outboundTunnels}, {"leaseSets", endpoint->leaseSets},
                {"localRoute", endpoint->localRoute.load()}});
        }
        for (const auto& [id, stream] : connection.session->streams) {
            streams.push_back({{"id", id}, {"endpoint", stream->endpoint},
                {"received", stream->book.received()},
                {"finished", stream->book.finishedSending()}});
        }
    }

    if (replaced && replaced != socket) {
        replaced->close();
    }
    torrents_.rejoined(*connection.session);

    const nlohmann::json ready = {
        {"version", kProtocolVersion},
        {"i2pd", i2p::routerVersion()},
        {"capabilities",
            {{"routerCounters", false}, {"destinationCounters", true}, {"netDbSample", false},
                {"proxy", false}, {"offlineKeys", false}, {"warmPool", true}, {"torrents", true}}},
        {"resumed", connection.resumed},
        {"endpoints", endpoints},
        {"streams", streams},
        {"torrentHosts", torrents_.hostIds(*connection.session)},
    };
    topUpTickets(connection.session, socket);
    socket->send(encodeJson(FrameType::eReady, frame.ref, ready));
}

namespace {

constexpr std::chrono::seconds kAcceptWait{1};
constexpr std::chrono::milliseconds kDatagramWait{200};

std::shared_ptr<EndpointEntry> endpointOf(const Session& session, const std::uint32_t id)
{
    const auto found = session.endpoints.find(id);
    if (found == session.endpoints.end() || !found->second->made) {
        return nullptr;
    }
    return found->second;
}

std::shared_ptr<StreamEntry> streamOf(const Session& session, const std::uint32_t id)
{
    const auto found = session.streams.find(id);
    return found == session.streams.end() ? nullptr : found->second;
}

}  // namespace

http::SocketPtr Gateway::laneFor(const Session& session, const Frame& frame) const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    switch (frame.type) {
        case FrameType::eStreamData:
        case FrameType::eStreamCredit:
        case FrameType::eStreamClose:
        case FrameType::eStreamReset: {
            const std::shared_ptr<StreamEntry> entry = streamOf(session, frame.ref);
            return entry == nullptr ? nullptr : outletFor(session, *entry);
        }
        case FrameType::eRawSend: {
            const std::shared_ptr<EndpointEntry> entry = endpointOf(session, frame.ref);
            return entry == nullptr ? nullptr : entry->socket;
        }
        default:
            return nullptr;
    }
}

std::size_t Gateway::endpointsLocked() const
{
    std::size_t held = 0;
    for (const std::shared_ptr<Session>& session : sessions_.all()) {
        held += session->endpoints.size();
    }
    return held;
}

std::shared_ptr<EndpointEntry> Gateway::localFor(
    const std::string& host, std::shared_ptr<Session>& owner) const
{
    const auto found = published_.find(host);
    if (found == published_.end()) {
        return nullptr;
    }
    owner = found->second.session.lock();
    const std::shared_ptr<EndpointEntry> entry = found->second.endpoint.lock();
    if (owner == nullptr || entry == nullptr) {
        return nullptr;
    }
    return entry;
}

void Gateway::unpublishLocked(const EndpointEntry& entry)
{
    // A restarted client publishes the same host from a new session before the old one retires.
    const auto found = published_.find(entry.host);
    if (found == published_.end() || found->second.endpoint.lock().get() != &entry) {
        return;
    }
    published_.erase(found);
    if (entry.identity.empty()) {
        goneHere_[entry.host] = std::chrono::steady_clock::now() + kGoneHereMemory;
    }
}

bool Gateway::goneHereLocked(const std::string& host)
{
    const auto now = std::chrono::steady_clock::now();
    std::erase_if(goneHere_, [now](const auto& gone) { return gone.second <= now; });
    return goneHere_.count(host) > 0;
}

void Gateway::onEndpointCreate(const std::shared_ptr<Session>& session,
    const http::SocketPtr& socket, const Frame& frame)
{
    const auto askedAt = std::chrono::steady_clock::now();
    const nlohmann::json body = bodyJson(frame);
    const std::string kind = body.value("kind", std::string());
    if (kind != "stream" && kind != "raw") {
        fail(socket, frame.ref, Fault::eBadFrame, "a destination is for streams or for raw");
        return;
    }
    i2p::EndpointConfig config = shapeOf(
        kind == "raw", body.value("published", true), body.value("realtime", false));
    try {
        readLeaseSetAuth(body, config);
    } catch (const std::exception& error) {
        fail(socket, frame.ref, Fault::eBadFrame, error.what());
        return;
    }
    const std::string target = body.value("target", std::string());

    std::shared_ptr<EndpointEntry> entry;
    bool routable = false;
    bool local = false;
    std::size_t servedHere = 0;
    bool full = false;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (session->endpoints.count(frame.ref) > 0) {
            bazarish::log::info("session {}: destination {} asked again before it was answered",
                session->serial, frame.ref);
            return;
        }
        full = session->retired || session->endpoints.size() >= kMaxEndpointsPerSession
            || endpointsLocked() >= kMaxEndpoints;
    }
    if (full) {
        fail(socket, frame.ref, Fault::eRefused,
            "this session or the gateway holds as many destinations as it may");
        return;
    }
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        entry = std::make_shared<EndpointEntry>();
        entry->id = frame.ref;
        entry->raw = kind == "raw";
        entry->published = config.published;
        entry->realtime = config.realtime;
        entry->readersOnly = !config.leaseSetReaders.empty();
        entry->readers = config.leaseSetReaders;
        if (!config.leaseSetReaderKey.empty()) {
            entry->readerPublic = Key::fromRawX25519Private(config.leaseSetReaderKey).rawPublic();
        }
        if (config.keys.has_value()) {
            entry->identity = config.keys->publicBase64();
            entry->delegationExpires = config.keys->transientExpires();
        }
        routable = !entry->raw && !entry->published && !target.empty();
        local = routable && reachesLocallyLocked(target);
        if (routable && !local) {
            const std::lock_guard<std::mutex> listed(linkMutex_);
            servedHere = served_.size();
        }
        session->endpoints.emplace(entry->id, entry);
    }
    if (routable && !local) {
        bazarish::log::info(
            "a destination goes into I2P, not routed here; the server lists {}", servedHere);
    }
    std::shared_ptr<i2p::Endpoint> endpoint;
    std::string publicBase64;
    if (local) {
        publicBase64 = i2p::Keys::generate().publicBase64();
    } else {
        try {
            endpoint = endpointFor(config);
            publicBase64 = endpoint->publicBase64();
        } catch (const std::exception& error) {
            bazarish::log::warn("a destination was not made: {}", error.what());
            const Bytes refusal = encodeJson(FrameType::eError, frame.ref,
                {{"code", faultName(Fault::eRefused)}, {"message", error.what()}});
            ++refused_;
            {
                const std::lock_guard<std::mutex> lock(mutex_);
                session->endpoints.erase(frame.ref);
                session->remember(frame.ref, refusal);
            }
            socket->send(refusal);
            return;
        }
    }
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        entry->endpoint = endpoint;
        entry->publicBase64 = publicBase64;
        entry->host = endpoint ? endpoint->routingHost() : i2p::routingHost(publicBase64);
        if (local) {
            entry->target = target;
            entry->localRoute.store(true);
        }
        entry->made = true;
        if (endpoint) {
            entry->watch = std::make_unique<i2p::EndpointWatch>(
                *endpoint, [bell = statusBell_]() { bell->ring(); });
        }
        if (entry->published) {
            published_[entry->host] = Local{session, entry};
        }
        const Bytes answer
            = encodeJson(FrameType::eOk, frame.ref, {{"host", entry->host}, {"kind", kind}});
        session->remember(frame.ref, answer);
        const http::SocketPtr out = answerOn(*session, socket);
        if (out) {
            out->send(answer);
        }
        bazarish::log::info("session {}: {} destination {} made in {} ms{}", session->serial,
            kind, frame.ref,
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - askedAt)
                .count(),
            out ? "" : "; no socket to answer on, the answer waits for one");
    }
    statusBell_->ring();

    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (!entry->running.load()) {
            return;
        }
        try {
            if (entry->raw) {
                entry->worker
                    = std::thread([this, entry]() { datagramLoop(entry); });
            } else if (entry->published) {
                entry->worker
                    = std::thread([this, session, entry]() { acceptLoop(session, entry); });
            }
            return;
        } catch (const std::system_error& error) {
            bazarish::log::warn("no thread for a destination: {}", error.what());
            unpublishLocked(*entry);
            entry->running.store(false);
            session->endpoints.erase(entry->id);
        }
    }
    if (entry->endpoint) {
        entry->endpoint->stop();
    }
    if (const http::SocketPtr out = answerOn(*session, socket)) {
        out->send(encode(FrameType::eEndpointLost, entry->id));
    }
}

void Gateway::onEndpointDelegate(const std::shared_ptr<Session>& session,
    const http::SocketPtr& socket, const Frame& frame)
{
    std::optional<i2p::Keys> keys;
    try {
        keys = delegationIn(bodyJson(frame).at("keys"));
    } catch (const std::exception& error) {
        fail(socket, frame.ref, Fault::eBadFrame, error.what());
        return;
    }
    std::shared_ptr<EndpointEntry> entry;
    std::shared_ptr<i2p::Endpoint> endpoint;
    std::int64_t held = 0;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        entry = endpointOf(*session, frame.ref);
        if (entry != nullptr) {
            held = entry->delegationExpires;
            endpoint = entry->endpoint;
        }
    }
    if (entry == nullptr || held == 0 || endpoint == nullptr) {
        fail(socket, frame.ref, Fault::eNoEndpoint, "no presence address by that id on this session");
        return;
    }
    if (keys->publicBase64() != entry->identity) {
        fail(socket, frame.ref, Fault::eBadFrame, "a delegation for another address");
        return;
    }
    if (keys->transientExpires() <= held) {
        fail(socket, frame.ref, Fault::eBadFrame, "a delegation that ends no later than the one held");
        return;
    }
    endpoint->refreshOfflineSignature(*keys);
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        entry->delegationExpires = keys->transientExpires();
        entry->delegationAskedAt = 0;
    }
    socket->send(encode(FrameType::eOk, frame.ref));
}

void Gateway::onLeaseSetRefresh(const std::shared_ptr<Session>& session,
    const http::SocketPtr& socket, const Frame& frame)
{
    const nlohmann::json body = bodyJson(frame);
    const std::string host = body.value("host", std::string());
    if (host.empty()) {
        fail(socket, frame.ref, Fault::eBadFrame, "a lease set lookup names a host");
        return;
    }
    std::shared_ptr<i2p::Endpoint> endpoint;
    bool full = false;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const std::shared_ptr<EndpointEntry> entry
            = endpointOf(*session, body.value("endpoint", 0U));
        if (entry != nullptr) {
            endpoint = entry->endpoint;
        }
        full = session->retired || session->dialling.size() + session->looking >= kMaxDialsPerSession;
        if (endpoint != nullptr && !full) {
            ++session->looking;
        }
    }
    if (endpoint == nullptr) {
        fail(socket, frame.ref, Fault::eNoEndpoint, "no such destination on this session");
        return;
    }
    if (full) {
        fail(socket, frame.ref, Fault::eRefused, "this session has as many dials and lookups as it may");
        return;
    }
    reapDials(false);
    try {
        const std::shared_ptr<std::atomic<bool>> done = std::make_shared<std::atomic<bool>>(false);
        std::thread looking([this, session, endpoint, host, ref = frame.ref, socket, done]() {
            Bytes answer;
            try {
                answer = encodeJson(FrameType::eOk, ref,
                    leaseSetRefreshJson(router_.refreshLeaseSet(endpoint->routingHost(), host)));
            } catch (const std::exception& error) {
                bazarish::log::debug("a lease set lookup failed: {}", error.what());
                answer = encodeJson(FrameType::eError, ref,
                    {{"code", faultName(Fault::eUnreachable)}, {"message", error.what()}});
            }
            http::SocketPtr out;
            {
                const std::lock_guard<std::mutex> lock(mutex_);
                --session->looking;
                out = answerOn(*session, socket);
            }
            if (out) {
                out->send(answer);
            }
            done->store(true);
        });
        const std::lock_guard<std::mutex> lock(dialMutex_);
        dialThreads_.push_back(DialThread{std::move(looking), done});
    } catch (const std::system_error& error) {
        bazarish::log::warn("no thread for a lease set lookup: {}", error.what());
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            --session->looking;
        }
        fail(socket, frame.ref, Fault::eRefused, "the gateway has no room for another lookup");
    }
}

void Gateway::lapseDelegations(const std::int64_t now)
{
    std::vector<std::pair<std::shared_ptr<Session>, std::uint32_t>> lapsed;
    std::vector<std::pair<http::SocketPtr, Bytes>> asks;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const std::shared_ptr<Session>& session : sessions_.all()) {
            for (const auto& [id, entry] : session->endpoints) {
                const std::int64_t expires = entry->delegationExpires;
                if (expires == 0) {
                    continue;
                }
                if (i2p::delegationLapsed(expires, now)) {
                    lapsed.emplace_back(session, id);
                } else if (now >= expires - kDelegationAskLeadSeconds && session->control
                    && now - entry->delegationAskedAt >= kDelegationAskEverySeconds) {
                    entry->delegationAskedAt = now;
                    asks.emplace_back(session->control,
                        encodeJson(FrameType::eEndpointRenew, id, {{"expires", expires}}));
                }
            }
        }
    }
    for (const auto& [socket, frame] : asks) {
        socket->send(frame);
    }
    for (const auto& [session, id] : lapsed) {
        if (!stopAsLost(session, id)) {
            continue;
        }
        bazarish::log::info("a presence address outlived its delegation and was stopped");
    }
}

void Gateway::onEndpointStop(const std::shared_ptr<Session>& session,
    const http::SocketPtr& socket, const Frame& frame)
{
    const std::shared_ptr<EndpointEntry> entry = stopEndpoint(session, frame.ref);
    if (entry == nullptr) {
        fail(socket, frame.ref, Fault::eNoEndpoint, "no such destination on this session");
        return;
    }
    socket->send(encode(FrameType::eOk, frame.ref));
    if (entry->published) {
        dropUnrouted();
    }
}

std::shared_ptr<EndpointEntry> Gateway::stopEndpoint(
    const std::shared_ptr<Session>& session, const std::uint32_t id)
{
    std::shared_ptr<EndpointEntry> entry;
    std::vector<std::shared_ptr<StreamEntry>> orphans;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        entry = endpointOf(*session, id);
        if (entry == nullptr) {
            return nullptr;
        }
        entry->running.store(false);
        flowChanged_.notify_all();
        session->endpoints.erase(id);
        unpublishLocked(*entry);
        for (auto at = session->streams.begin(); at != session->streams.end();) {
            if (at->second->endpoint == id) {
                orphans.push_back(at->second);
                at = session->streams.erase(at);
            } else {
                ++at;
            }
        }
    }
    if (entry->endpoint) {
        entry->endpoint->stop();
    }
    for (const std::shared_ptr<StreamEntry>& stranded : orphans) {
        orphan(stranded);
    }
    endAll(orphans);
    joinTaken(entry->worker);
    return entry;
}

bool Gateway::stopAsLost(const std::shared_ptr<Session>& session, const std::uint32_t id)
{
    if (stopEndpoint(session, id) == nullptr) {
        return false;
    }
    http::SocketPtr control;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        control = session->control;
    }
    if (control) {
        control->send(encodeJson(FrameType::eEndpointLost, id, nlohmann::json::object()));
    }
    return true;
}

void Gateway::sendInPieces(http::Socket& socket, const std::uint32_t id, const Bytes& data)
{
    for (std::size_t at = 0; at < data.size(); at += kMaxBodyBytes) {
        const std::size_t piece = std::min(kMaxBodyBytes, data.size() - at);
        socket.send(encode(FrameType::eStreamData, id, ByteView(data).subspan(at, piece)));
    }
}

void Gateway::onRawSend(const std::shared_ptr<Session>& session, const http::SocketPtr& socket,
    const Frame& frame)
{
    const RawSend sent = decodeRawSend(frame);
    std::shared_ptr<EndpointEntry> from;
    std::shared_ptr<Session> peerSession;
    std::shared_ptr<EndpointEntry> peer;
    http::SocketPtr peerLane;
    bool gone = false;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        from = endpointOf(*session, frame.ref);
        if (from == nullptr) {
            fail(socket, frame.ref, Fault::eNoEndpoint, "no such destination on this session");
            return;
        }
        if (!from->raw) {
            fail(socket, frame.ref, Fault::eUnsupported, "that destination carries streams");
            return;
        }
        peer = localFor(sent.host, peerSession);
        if (peer != nullptr && (!peer->raw || !readsLeaseSetOf(*from, *peer))) {
            peer = nullptr;
        }
        if (peer != nullptr) {
            peerLane = peer->socket;
        }
        gone = peer == nullptr && goneHereLocked(sent.host);
    }
    if (gone) {
        return;
    }
    if (peer != nullptr) {
        from->localRoute.store(true);
        peer->localRoute.store(true);
        if (peerLane) {
            peerLane->send(encode(FrameType::eRawRecv, peer->id, sent.payload));
        }
        return;
    }
    from->endpoint->sendRawDatagram(sent.host, sent.payload);
}

void Gateway::datagramLoop(const std::shared_ptr<EndpointEntry>& entry)
{
    while (entry->running.load()) {
        std::vector<std::uint8_t> payload;
        try {
            payload = entry->endpoint->receiveRawDatagram(kDatagramWait);
        } catch (const std::exception& error) {
            bazarish::log::debug("datagrams stopped: {}", error.what());
            break;
        }
        if (payload.empty()) {
            continue;
        }
        if (payload.size() > kMaxBodyBytes) {
            continue;
        }
        http::SocketPtr out;
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            out = entry->socket;
        }
        if (!out) {
            continue;
        }
        out->send(encode(FrameType::eRawRecv, entry->id, Bytes(payload.begin(), payload.end())));
    }
}

void Gateway::onStreamOpen(const std::shared_ptr<Session>& session,
    const http::SocketPtr& socket, const Frame& frame)
{
    const nlohmann::json body = bodyJson(frame);
    const std::uint32_t endpointId = body.value("endpoint", 0U);
    const std::string host = body.value("host", std::string());
    const std::chrono::seconds deadline(body.value("deadline", 0));
    if (host.empty() || deadline.count() <= 0 || deadline > kMaxDialDeadline) {
        fail(socket, frame.ref, Fault::eBadFrame, "a dial names a host and a deadline");
        return;
    }
    std::shared_ptr<EndpointEntry> from;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        from = endpointOf(*session, endpointId);
        if (from == nullptr) {
            fail(socket, frame.ref, Fault::eNoEndpoint, "no such destination on this session");
            return;
        }
        if (from->raw) {
            fail(socket, frame.ref, Fault::eUnsupported, "that destination carries datagrams");
            return;
        }
        if (!from->target.empty() && host != from->target) {
            fail(socket, frame.ref, Fault::eRefused, "this destination dials only its target");
            return;
        }
        if (streamOf(*session, frame.ref) != nullptr) {
            fail(socket, frame.ref, Fault::eBadFrame, "that identifier is already a stream");
            return;
        }
        if (session->dialling.count(frame.ref) > 0) {
            return;
        }
        if (session->retired || session->dialling.size() + session->looking >= kMaxDialsPerSession
            || session->streams.size() >= kMaxStreamsPerSession) {
            fail(socket, frame.ref, Fault::eRefused, "this session has as many streams as it may");
            return;
        }
        session->dialling.insert(frame.ref);
    }
    std::shared_ptr<Session> owner;
    std::shared_ptr<EndpointEntry> to;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        to = localFor(host, owner);
        if (to != nullptr && (to->raw || !readsLeaseSetOf(*from, *to))) {
            to = nullptr;
        }
        if (to == nullptr && goneHereLocked(host)) {
            session->dialling.erase(frame.ref);
            fail(socket, frame.ref, Fault::eUnreachable, "that destination closed on this gateway");
            return;
        }
    }
    if (to != nullptr && meetLocally(session, from, frame.ref, owner, to, socket)) {
        const std::lock_guard<std::mutex> lock(mutex_);
        session->dialling.erase(frame.ref);
        return;
    }

    reapDials(false);
    reapStreams(false);
    try {
        const std::shared_ptr<std::atomic<bool>> done = std::make_shared<std::atomic<bool>>(false);
        std::thread dialling([this, session, from, ref = frame.ref, host, deadline, socket, done]() {
            dial(session, from, ref, host, deadline, socket);
            done->store(true);
        });
        {
            const std::lock_guard<std::mutex> lock(dialMutex_);
            dialThreads_.push_back(DialThread{std::move(dialling), done});
        }
        ++dials_;
    } catch (const std::system_error& error) {
        bazarish::log::warn("no thread for a dial: {}", error.what());
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            session->dialling.erase(frame.ref);
        }
        fail(socket, frame.ref, Fault::eRefused, "the gateway has no room for another dial");
    }
}

void Gateway::reapDials(const bool all)
{
    std::list<DialThread> finished;
    {
        const std::lock_guard<std::mutex> lock(dialMutex_);
        for (auto it = dialThreads_.begin(); it != dialThreads_.end();) {
            if (all || it->done->load()) {
                finished.splice(finished.end(), dialThreads_, it++);
            } else {
                ++it;
            }
        }
    }
    for (DialThread& dial : finished) {
        dial.thread.join();
    }
}

std::optional<DirectRoute> Gateway::directFor(const std::string& host) const
{
    const std::lock_guard<std::mutex> lock(directMutex_);
    for (const DirectRoute& route : direct_) {
        if (route.dest == host) {
            return route;
        }
    }
    return std::nullopt;
}

void Gateway::dial(const std::shared_ptr<Session>& session,
    const std::shared_ptr<EndpointEntry>& from, const std::uint32_t stream, std::string host,
    const std::chrono::seconds deadline, const http::SocketPtr& answerTo)
{
    const std::optional<DirectRoute> route = directFor(host);
    const std::optional<std::pair<ServerLink, tls::Credential>> server
        = route.has_value() ? std::nullopt : serverFor(host);
    const bool bypass = route.has_value() || server.has_value();
    std::unique_ptr<Conduit> opened;
    std::string why;
    if (!from->running.load() || !running_.load() || (!bypass && from->endpoint == nullptr)) {
        why = "the dialling destination stopped";
    } else {
        try {
            if (route.has_value()) {
                opened = overTls(*route, deadline, stopping_.get_token());
            } else if (server.has_value()) {
                opened = overServer(
                    server->first, server->second, host, from->publicBase64, deadline, stopping_.get_token());
            } else {
                const auto until = std::chrono::steady_clock::now() + deadline;
                why = "the host's lease set was not found within the deadline";
                for (auto left = deadline; opened == nullptr && left.count() > 0
                     && from->running.load() && running_.load();
                     left = std::chrono::duration_cast<std::chrono::seconds>(
                         until - std::chrono::steady_clock::now())) {
                    // A lookup with no floodfill to ask comes back empty at once, and again.
                    if (router_.floodfills() == 0) {
                        why = "the router knows no floodfill to look the host's lease set up with";
                        break;
                    }
                    ++lookups_;
                    opened = overI2p(from->endpoint->connect(host, left));
                }
            }
        } catch (const std::exception& error) {
            why = error.what();
        }
    }
    if (opened == nullptr) {
        bazarish::log::debug("a dial did not open: {}", why);
        const Bytes answer = encodeJson(FrameType::eStreamReset, stream,
            {{"code", faultName(Fault::eUnreachable)}, {"message", why}});
        http::SocketPtr out;
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            session->dialling.erase(stream);
            session->abandoned.erase(stream);
            session->remember(stream, answer);
            out = answerOn(*session, answerTo);
        }
        if (out) {
            out->send(answer);
        }
        return;
    }

    if (bypass) {
        from->localRoute.store(true);
    }
    std::shared_ptr<StreamEntry> entry = std::make_shared<StreamEntry>();
    entry->id = stream;
    entry->endpoint = from->id;
    entry->stream = std::move(opened);
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        session->dialling.erase(stream);
        if (session->retired || session->abandoned.erase(stream) > 0) {
            entry->stream->close();
            return;
        }
        session->streams.emplace(stream, entry);
        const Bytes answer = encode(FrameType::eStreamOpened, stream);
        session->remember(stream, answer);
        if (const http::SocketPtr out = answerOn(*session, answerTo)) {
            out->send(answer);
        }
    }
    entry->stream->whenAnswered([this, held = std::weak_ptr<Session>(session),
                                    answeredOn = std::weak_ptr<StreamEntry>(entry)]() {
        tellAnswered(held.lock(), answeredOn.lock());
    });
    bool working = false;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        working = !entry->running.load() || startWorkersLocked(session, entry);
    }
    if (!working) {
        endWithoutWorkers(session, entry, answerTo);
    }
}

void Gateway::tellAnswered(const std::shared_ptr<Session>& session, const std::shared_ptr<StreamEntry>& entry)
{
    if (session == nullptr || entry == nullptr) {
        return;
    }
    const std::lock_guard<std::mutex> lock(mutex_);
    if (!entry->running.load()) {
        return;
    }
    if (const http::SocketPtr out = outletFor(*session, *entry)) {
        out->send(encode(FrameType::eStreamAnswered, entry->id));
    }
}

bool Gateway::startWorkersLocked(
    const std::shared_ptr<Session>& session, const std::shared_ptr<StreamEntry>& entry)
{
    try {
        entry->reader = std::thread([this, session, entry]() { readLoop(session, entry); });
    } catch (const std::system_error& error) {
        bazarish::log::warn("no thread for a stream: {}", error.what());
        session->streams.erase(entry->id);
        return false;
    }
    try {
        entry->writer = std::thread([this, session, entry]() { writeLoop(session, entry); });
        return true;
    } catch (const std::system_error& error) {
        bazarish::log::warn("no thread for a stream: {}", error.what());
        session->streams.erase(entry->id);
        entry->writerDone.store(true);
        ended_.push_back(entry);
        return false;
    }
}

void Gateway::endWithoutWorkers(const std::shared_ptr<Session>& session,
    const std::shared_ptr<StreamEntry>& entry, const http::SocketPtr& answerTo)
{
    entry->running.store(false);
    entry->stream->close();
    http::SocketPtr out;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        out = answerOn(*session, answerTo);
    }
    if (out) {
        out->send(encodeJson(
            FrameType::eStreamReset, entry->id, {{"code", faultName(Fault::eRefused)}}));
    }
}

// The check an encrypted lease set makes in I2P: only a holder of a reader's secret gets in.
bool Gateway::readsLeaseSetOf(const EndpointEntry& from, const EndpointEntry& to)
{
    const auto reader = std::find(to.readers.begin(), to.readers.end(), from.readerPublic);
    return !to.readersOnly || (!from.readerPublic.empty() && reader != to.readers.end());
}

bool Gateway::meetLocally(const std::shared_ptr<Session>& session,
    const std::shared_ptr<EndpointEntry>& from, const std::uint32_t stream,
    const std::shared_ptr<Session>& owner, const std::shared_ptr<EndpointEntry>& to,
    const http::SocketPtr& answerTo)
{
    auto here = std::make_shared<StreamEntry>();
    auto there = std::make_shared<StreamEntry>();
    here->id = stream;
    here->endpoint = from->id;
    there->endpoint = to->id;
    here->peer = there;
    here->peerSession = owner;
    there->peer = here;
    there->peerSession = session;

    http::SocketPtr control;
    http::SocketPtr back;
    Bytes answer;
    bool full = false;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        control = owner->control;
        if (!control) {
            return false;
        }
        if (owner->streams.size() >= kMaxStreamsPerSession) {
            answer = encodeJson(FrameType::eStreamReset, stream,
                {{"code", faultName(Fault::eRefused)}, {"message", "the called session is full"}});
            session->remember(stream, answer);
            back = answerOn(*session, answerTo);
            full = true;
        } else {
            there->id = owner->ids().next();
            session->streams.emplace(here->id, here);
            owner->streams.emplace(there->id, there);
            answer = encode(FrameType::eStreamOpened, stream);
            session->remember(stream, answer);
            back = answerOn(*session, answerTo);
        }
    }
    if (full) {
        if (back) {
            back->send(answer);
        }
        return true;
    }
    from->localRoute.store(true);
    to->localRoute.store(true);
    if (back) {
        back->send(answer);
        back->send(encode(FrameType::eStreamAnswered, stream));
    }
    control->send(encodeJson(FrameType::eStreamInbound, there->id,
        {{"endpoint", to->id}, {"peer", from->publicBase64}}));
    return true;
}

void Gateway::pump(
    const std::shared_ptr<Session>& session, const std::shared_ptr<StreamEntry>& entry)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    flowChanged_.notify_all();
    const http::SocketPtr out = outletFor(*session, *entry);
    if (!out) {
        return;
    }
    std::size_t moved = 0;
    while (!entry->waiting.empty()) {
        const std::size_t piece
            = std::min({entry->book.room(), kMaxBodyBytes, entry->waiting.size()});
        if (piece == 0) {
            break;
        }
        const ByteView chunk = ByteView(entry->waiting).first(piece);
        entry->book.wrote(chunk);
        out->send(encode(FrameType::eStreamData, entry->id, chunk));
        entry->waiting.erase(
            entry->waiting.begin(), entry->waiting.begin() + static_cast<std::ptrdiff_t>(piece));
        moved += piece;
    }
    if (entry->waiting.empty() && entry->endAfterDrain) {
        entry->endAfterDrain = false;
        entry->book.finishSending();
        out->send(encode(FrameType::eStreamClose, entry->id));
    }
    const std::shared_ptr<StreamEntry> other = entry->peer.lock();
    const std::shared_ptr<Session> theirs = entry->peerSession.lock();
    if (moved > 0 && other != nullptr && theirs != nullptr) {
        other->book.consumed(moved);
        const http::SocketPtr back = outletFor(*theirs, *other);
        if (back) {
            back->send(encodeCredit(other->id, other->book.consumedTotal()));
        }
    }
}

void Gateway::acceptLoop(
    const std::shared_ptr<Session>& session, const std::shared_ptr<EndpointEntry>& entry)
{
    while (entry->running.load()) {
        std::string peer;
        std::unique_ptr<i2p::Stream> caller;
        try {
            caller = entry->endpoint->accept(peer, kAcceptWait);
        } catch (const std::exception& error) {
            bazarish::log::debug("accepting stopped: {}", error.what());
            break;
        }
        if (caller == nullptr) {
            continue;
        }
        std::shared_ptr<StreamEntry> inbound = std::make_shared<StreamEntry>();
        inbound->endpoint = entry->id;
        inbound->stream = overI2p(std::move(caller));
        bool full = false;
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            if (!entry->running.load() || session->retired) {
                break;
            }
            full = session->streams.size() >= kMaxStreamsPerSession;
            if (!full) {
                inbound->id = session->ids().next();
                session->streams.emplace(inbound->id, inbound);
            }
        }
        if (full) {
            bazarish::log::info("an inbound stream refused: the session is full");
            inbound->stream->close();
            continue;
        }
        http::SocketPtr control;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            flowChanged_.wait(lock,
                [&]() { return !entry->running.load() || session->control != nullptr; });
            control = session->control;
        }
        if (!control) {
            {
                const std::lock_guard<std::mutex> lock(mutex_);
                session->streams.erase(inbound->id);
            }
            inbound->stream->close();
            break;
        }
        control->send(encodeJson(FrameType::eStreamInbound, inbound->id,
            {{"endpoint", entry->id}, {"peer", peer}}));
        bool working = false;
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            working = !inbound->running.load() || startWorkersLocked(session, inbound);
        }
        if (!working) {
            endWithoutWorkers(session, inbound, control);
        }
    }
}

void Gateway::readLoop(
    const std::shared_ptr<Session>& session, const std::shared_ptr<StreamEntry>& entry)
{
    std::vector<unsigned char> buffer(kMaxBodyBytes);
    while (entry->running.load()) {
        std::size_t room = 0;
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            const std::size_t open = entry->book.room();
            room = open > entry->waiting.size()
                ? std::min(open - entry->waiting.size(), buffer.size())
                : 0;
        }
        if (room == 0) {
            pump(session, entry);
            std::unique_lock<std::mutex> lock(mutex_);
            flowChanged_.wait(lock, [&]() {
                return !entry->running.load() || entry->book.room() > entry->waiting.size();
            });
            continue;
        }
        std::size_t got = 0;
        try {
            got = entry->stream->readSome(ByteBuffer(buffer).first(room));
        } catch (const std::exception& error) {
            bazarish::log::debug("a stream stopped reading: {}", error.what());
            break;
        }
        if (got == 0) {
            break;
        }
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            entry->waiting.insert(entry->waiting.end(), buffer.begin(),
                buffer.begin() + static_cast<std::ptrdiff_t>(got));
        }
        pump(session, entry);
    }
    if (entry->running.load()) {
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            entry->endAfterDrain = true;
        }
        pump(session, entry);
    }
    entry->readerDone.store(true);
}

void Gateway::writeLoop(
    const std::shared_ptr<Session>& session, const std::shared_ptr<StreamEntry>& entry)
{
    for (;;) {
        Bytes taken;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            flowChanged_.wait(lock, [&]() {
                return !entry->running.load() || !entry->outgoing.empty() || entry->endAfterWrite;
            });
            if (!entry->running.load()) {
                break;
            }
            if (entry->outgoing.empty()) {
                entry->running.store(false);
                lock.unlock();
                wakeFlows();
                entry->stream->close();
                break;
            }
            taken.swap(entry->outgoing);
        }
        try {
            entry->stream->writeAll(taken);
        } catch (const std::exception& error) {
            bazarish::log::debug("a stream stopped writing: {}", error.what());
            const Bytes reset = encodeJson(FrameType::eStreamReset, entry->id,
                {{"code", faultName(Fault::eClosed)}, {"message", error.what()}});
            {
                const std::lock_guard<std::mutex> lock(mutex_);
                entry->outgoing.clear();
                const http::SocketPtr out = outletFor(*session, *entry);
                if (entry->running.exchange(false) && out) {
                    out->send(reset);
                }
            }
            wakeFlows();
            entry->stream->close();
            break;
        }
        entry->book.consumed(taken.size());
        const std::lock_guard<std::mutex> lock(mutex_);
        if (const http::SocketPtr out = outletFor(*session, *entry)) {
            out->send(encodeCredit(entry->id, entry->book.consumedTotal()));
        }
    }
    entry->writerDone.store(true);
}

void Gateway::onStreamData(const std::shared_ptr<Session>& session,
    const http::SocketPtr& socket, const Frame& frame)
{
    std::shared_ptr<StreamEntry> entry;
    std::shared_ptr<StreamEntry> peer;
    std::shared_ptr<Session> theirs;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        entry = streamOf(*session, frame.ref);
        if (entry != nullptr) {
            peer = entry->peer.lock();
            theirs = entry->peerSession.lock();
        }
    }
    if (entry == nullptr) {
        fail(socket, frame.ref, Fault::eUnknownId, "no such stream on this session");
        return;
    }
    entry->book.tookIn(frame.body.size());

    if (peer != nullptr && theirs != nullptr) {
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            peer->waiting.insert(peer->waiting.end(), frame.body.begin(), frame.body.end());
        }
        pump(theirs, peer);
        return;
    }

    if (!entry->stream) {
        fail(socket, frame.ref, Fault::eClosed, "that stream's far side has gone");
        return;
    }
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (!entry->running.load()) {
            return;
        }
        entry->outgoing.insert(entry->outgoing.end(), frame.body.begin(), frame.body.end());
    }
    flowChanged_.notify_all();
}

void Gateway::onStreamCredit(const std::shared_ptr<Session>& session,
    const http::SocketPtr& socket, const Frame& frame)
{
    std::shared_ptr<StreamEntry> entry;
    bool paired = false;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        entry = streamOf(*session, frame.ref);
        paired = entry != nullptr && !entry->peer.expired();
    }
    if (entry == nullptr) {
        fail(socket, frame.ref, Fault::eUnknownId, "no such stream on this session");
        return;
    }
    entry->book.peerCredited(decodeCredit(frame));
    if (paired) {
        pump(session, entry);
    } else {
        wakeFlows();
    }
}

void Gateway::onStreamEnd(const std::shared_ptr<Session>& session, const Frame& frame)
{
    std::shared_ptr<StreamEntry> entry;
    std::shared_ptr<StreamEntry> peer;
    std::shared_ptr<Session> theirs;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        entry = streamOf(*session, frame.ref);
        if (entry == nullptr && session->dialling.count(frame.ref) > 0) {
            session->abandoned.insert(frame.ref);
        }
        if (entry != nullptr) {
            session->streams.erase(frame.ref);
            peer = entry->peer.lock();
            theirs = entry->peerSession.lock();
            if (peer != nullptr && theirs != nullptr) {
                peer->endAfterDrain = true;
                peer->peer.reset();
            }
        }
    }
    if (entry == nullptr) {
        return;
    }
    if (peer != nullptr && theirs != nullptr) {
        pump(theirs, peer);
        return;
    }
    endStream(entry, frame.type == FrameType::eStreamReset);
}

void Gateway::joinTaken(std::thread& slot)
{
    std::thread taken;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        taken = std::move(slot);
    }
    if (taken.joinable()) {
        taken.join();
    }
}

void Gateway::orphan(const std::shared_ptr<StreamEntry>& entry)
{
    std::shared_ptr<StreamEntry> peer;
    std::shared_ptr<Session> theirs;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        peer = entry->peer.lock();
        theirs = entry->peerSession.lock();
        if (peer == nullptr || theirs == nullptr) {
            return;
        }
        peer->endAfterDrain = true;
        peer->peer.reset();
    }
    pump(theirs, peer);
}

void StatusBell::ring()
{
    {
        const std::lock_guard<std::mutex> lock(mutex);
        asked = true;
    }
    rung.notify_all();
}

// For a change made outside mutex_: taking it orders the change before any waiter's check.
void Gateway::wakeFlows()
{
    {
        const std::lock_guard<std::mutex> lock(mutex_);
    }
    flowChanged_.notify_all();
}

void Gateway::endStream(const std::shared_ptr<StreamEntry>& entry, const bool reset)
{
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (!entry->stream) {
            entry->readerDone.store(true);
            entry->writerDone.store(true);
        }
        if (reset) {
            entry->running.store(false);
            entry->outgoing.clear();
        } else {
            entry->endAfterWrite = true;
        }
        ended_.push_back(entry);
    }
    flowChanged_.notify_all();
    if (reset && entry->stream) {
        entry->stream->close();
    }
    reapStreams(false);
}

void Gateway::reapStreams(const bool all)
{
    std::vector<std::shared_ptr<StreamEntry>> finished;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (auto it = ended_.begin(); it != ended_.end();) {
            if (all || ((*it)->readerDone.load() && (*it)->writerDone.load())) {
                finished.push_back(std::move(*it));
                it = ended_.erase(it);
            } else {
                ++it;
            }
        }
    }
    endAll(finished);
}

void Gateway::onResume(const std::shared_ptr<Session>& session,
    const http::SocketPtr& socket, const Frame& frame)
{
    const nlohmann::json body = bodyJson(frame);
    const auto found = body.find("streams");
    if (found == body.end() || !found->is_array()) {
        fail(socket, frame.ref, Fault::eBadFrame, "a resume names the streams it is resuming");
        return;
    }
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const nlohmann::json& said : *found) {
            const std::uint32_t id = said.value("id", 0U);
            const std::shared_ptr<StreamEntry> entry = streamOf(*session, id);
            if (entry == nullptr) {
                continue;
            }
            const Bytes again = entry->book.replay(said.value("received", std::uint64_t{0}));
            if (const http::SocketPtr out = laneOf(*session, *entry)) {
                sendInPieces(*out, id, again);
            }
        }
        session->replayHeld = false;
    }
    afterReplay(session);
}

void Gateway::onAttach(const http::SocketPtr& socket, const Frame& frame)
{
    const std::shared_ptr<Session> session = sessionFor(socket);
    if (session == nullptr) {
        const std::string why = "this socket belongs to no session";
        fail(socket, frame.ref, Fault::eUnknownId, why);
        refuse(socket, why);
        return;
    }
    std::shared_ptr<EndpointEntry> endpoint;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        endpoint = endpointOf(*session, frame.ref);
        if (endpoint != nullptr) {
            endpoint->socket = socket;
        }
    }
    topUpTickets(session, socket);
    if (endpoint == nullptr) {
        fail(socket, frame.ref, Fault::eUnknownId, "no such destination on this session");
        return;
    }
    if (endpoint->raw && endpoint->realtime) {
        channelOf(socket).carryMedia();
    }
    socket->send(encodeJson(FrameType::eOk, frame.ref, nlohmann::json::object()));
}

void Gateway::statusLoop()
{
    while (running_.load()) {
        {
            std::unique_lock<std::mutex> lock(statusBell_->mutex);
            statusBell_->rung.wait_for(lock, kStatusPeriod,
                [this]() { return statusBell_->asked || !running_.load(); });
            statusBell_->asked = false;
        }
        if (!running_.load()) {
            break;
        }
        std::vector<std::shared_ptr<Session>> swept;
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            swept = sessions_.sweep(nowSeconds());
        }
        retire(swept);
        for (const std::shared_ptr<Session>& gone : swept) {
            closeSockets(gone);
        }
        for (const http::SocketPtr& late : lateOpenings()) {
            refuse(late, "an opening that made no session in time");
        }
        lapseDelegations(nowSeconds());

        std::vector<i2p::LocalDestination> local;
        try {
            local = router_.localDestinations();
        } catch (const std::exception& error) {
            bazarish::log::warn("the router's destinations could not be read: {}",
                error.what());
            continue;
        }

        std::vector<std::pair<http::SocketPtr, Bytes>> outgoing;
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            std::set<std::shared_ptr<Session>> seen;
            for (const auto& [socket, connection] : connections_) {
                (void)socket;
                const std::shared_ptr<Session>& session = connection.session;
                if (!seen.insert(session).second) {
                    continue;
                }
                for (const auto& [id, entry] : session->endpoints) {
                    bool ready = false;
                    int in = 0;
                    int out = 0;
                    int leases = 0;
                    if (entry->endpoint == nullptr) {
                        ready = entry->made;
                    }
                    for (const i2p::LocalDestination& destination : local) {
                        if (entry->endpoint != nullptr && destination.host == entry->host) {
                            ready = destination.ready;
                            in = destination.inboundTunnels;
                            out = destination.outboundTunnels;
                            leases = destination.remoteLeaseSets;
                            break;
                        }
                    }
                    if (!session->control) {
                        if (ready != entry->ready && !entry->changeAwaitsControl) {
                            entry->changeAwaitsControl = true;
                            bazarish::log::info("session {}: destination {} turned {} with no"
                                                " control socket to tell",
                                session->serial, id, ready ? "ready" : "unready");
                        }
                        continue;
                    }
                    entry->changeAwaitsControl = false;
                    const bool localRoute = entry->localRoute.load();
                    if (ready == entry->ready && in == entry->inboundTunnels
                        && out == entry->outboundTunnels && leases == entry->leaseSets
                        && localRoute == entry->reportedLocalRoute) {
                        continue;
                    }
                    if (!session->clientActive && ready == entry->ready) {
                        continue;
                    }
                    if (ready != entry->ready) {
                        bazarish::log::info("session {}: destination {} told {}, tunnels {} in"
                                            " and {} out",
                            session->serial, id, ready ? "ready" : "unready", in, out);
                    }
                    entry->ready = ready;
                    entry->inboundTunnels = in;
                    entry->outboundTunnels = out;
                    entry->leaseSets = leases;
                    entry->reportedLocalRoute = localRoute;
                    outgoing.emplace_back(session->control,
                        encodeJson(FrameType::eEndpointStatus, id,
                            {{"ready", ready}, {"host", entry->host}, {"tunnelsIn", in},
                                {"tunnelsOut", out}, {"leaseSets", leases},
                                {"localRoute", localRoute}}));
                }
            }
        }
        for (const auto& [socket, frame] : outgoing) {
            socket->send(frame);
        }
    }
}

void Gateway::setServerLink(std::optional<ServerLink> link)
{
    std::shared_ptr<server::TlsPipe> watching;
    {
        const std::lock_guard<std::mutex> lock(linkMutex_);
        if (serverLink_ == link) {
            return;
        }
        serverLink_ = std::move(link);
        watching = watch_;
    }
    if (watching) {
        watching->close();
    }
    linkChanged_.notify_all();
}

std::optional<std::pair<ServerLink, tls::Credential>> Gateway::serverFor(
    const std::string& host) const
{
    const std::lock_guard<std::mutex> lock(linkMutex_);
    if (!serverLink_.has_value() || !own_.has_value() || served_.count(host) == 0) {
        return std::nullopt;
    }
    return std::make_pair(*serverLink_, *own_);
}

bool Gateway::reachesLocallyLocked(const std::string& host) const
{
    const auto found = published_.find(host);
    if (found != published_.end()) {
        const std::shared_ptr<EndpointEntry> entry = found->second.endpoint.lock();
        if (entry != nullptr && !entry->raw) {
            return true;
        }
    }
    if (directFor(host).has_value()) {
        return true;
    }
    const std::lock_guard<std::mutex> lock(linkMutex_);
    return served_.count(host) > 0;
}

void Gateway::dropUnrouted()
{
    std::vector<std::pair<std::shared_ptr<Session>, std::uint32_t>> stranded;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const std::shared_ptr<Session>& session : sessions_.all()) {
            for (const auto& [id, entry] : session->endpoints) {
                if (!entry->target.empty() && !reachesLocallyLocked(entry->target)) {
                    stranded.emplace_back(session, id);
                }
            }
        }
    }
    for (const auto& [session, id] : stranded) {
        if (!stopAsLost(session, id)) {
            continue;
        }
        bazarish::log::info("a destination lost its route and was stopped");
    }
}

void Gateway::linkLoop()
{
    std::string lastFailure;
    while (running_.load()) {
        ServerLink link;
        tls::Credential own;
        {
            std::unique_lock<std::mutex> lock(linkMutex_);
            linkChanged_.wait(
                lock, [this]() { return !running_.load() || serverLink_.has_value(); });
            if (!running_.load()) {
                return;
            }
            if (!own_.has_value()) {
                own_ = tls::selfSigned(settings_.stateDir);
            }
            link = *serverLink_;
            own = *own_;
        }
        try {
            const std::shared_ptr<server::TlsPipe> pipe
                = server::TlsPipe::dial(link.host, link.port, link.pin, kServerHandshake, own, stopping_.get_token());
            {
                const std::lock_guard<std::mutex> lock(linkMutex_);
                watch_ = pipe;
                if (!running_.load() || serverLink_ != link) {
                    pipe->close();
                }
            }
            const std::string ask = nlohmann::json({{"watch", true}}).dump() + "\n";
            pipe->writeAll(viewOf(ask));
            bazarish::log::info("linked to the server at {}:{}", link.host, link.port);
            lastFailure.clear();
            for (;;) {
                const nlohmann::json listed
                    = bazarish::parseJson(pipe->readLine(kMaxServedListBytes));
                std::set<std::string> served;
                for (const nlohmann::json& dest : listed.at("dests")) {
                    served.insert(dest.get<std::string>());
                }
                const std::size_t count = served.size();
                {
                    const std::lock_guard<std::mutex> lock(linkMutex_);
                    served_ = std::move(served);
                }
                bazarish::log::info("the server serves {} destination(s)", count);
                dropUnrouted();
            }
        } catch (const std::exception& error) {
            if (running_.load() && lastFailure != error.what()) {
                lastFailure = error.what();
                bazarish::log::warn("the server link: {}", lastFailure);
            }
        }
        {
            const std::lock_guard<std::mutex> lock(linkMutex_);
            served_.clear();
            watch_.reset();
        }
        dropUnrouted();
        std::unique_lock<std::mutex> lock(linkMutex_);
        linkChanged_.wait_for(lock, kDialRetryDelay, [this]() { return !running_.load(); });
    }
}

}  // namespace bazarish::gateway
