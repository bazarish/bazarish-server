// Bazarish project (c) 2026
#include "Settings.hpp"

#include <FrontSpec.hpp>
#include <OpsSettings.hpp>

#include <bazarish/I2p.hpp>
#include <bazarish/Links.hpp>
#include <bazarish/PrivateFile.hpp>
#include <bazarish/Tls.hpp>

#include <algorithm>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>

namespace bazarish::gateway {

namespace {

constexpr const char* kNginxNotFound = "<html>\r\n"
                                       "<head><title>404 Not Found</title></head>\r\n"
                                       "<body>\r\n"
                                       "<center><h1>404 Not Found</h1></center>\r\n"
                                       "<hr><center>nginx</center>\r\n"
                                       "</body>\r\n"
                                       "</html>\r\n";

using KnownKeys = std::span<const std::string_view>;

constexpr std::string_view kTopKeys[] = {"listen", "basePath", "publicAddresses", "publicAddress", "publicPin", "state", "reseed", "decoy",
    "operators", "opsListen", "opsClients", "direct", "server", "i2p", "pools", "admin", "webListen",
    "sessionTtlSeconds", "logLevel", "notFound", "serverName"};
constexpr std::string_view kPublicAddressKeys[] = {"address", "pin"};
constexpr std::string_view kEndpointKeys[] = {"host", "port"};
constexpr std::string_view kI2pKeys[] = {"privacy", "logLevel"};
constexpr std::string_view kPoolKeys[] = {"stream", "call", "watch", "torrent"};
constexpr std::string_view kDecoyKeys[] = {"page", "resource"};
constexpr std::string_view kMixtureKeys[] = {"maxBytes", "parts"};
constexpr std::string_view kPartKeys[] = {"weight", "medianBytes", "sigma"};
constexpr std::string_view kRouteKeys[] = {"dest", "host", "port", "pin"};
constexpr std::string_view kServerKeys[] = {"host", "port", "pin"};

constexpr char kPublicAddresses[] = "publicAddresses";
constexpr char kSingleAddress[] = "publicAddress";
constexpr char kSinglePin[] = "publicPin";

constexpr const char* kSecureScheme = "https://";
constexpr const char* kPlainScheme = "http://";
constexpr const char* kNotInAuthority = "/?#& \t\r\n";

std::size_t poolDepth(const ConfigView& config, const std::string& path, const std::size_t fallback)
{
    const std::int64_t depth
        = config.number(path, static_cast<std::int64_t>(fallback));
    if (depth < 0 || depth > static_cast<std::int64_t>(kMaxPoolDepth)) {
        throw std::runtime_error("\"" + path + "\" is between 0 and "
            + std::to_string(kMaxPoolDepth));
    }
    return static_cast<std::size_t>(depth);
}

void onlyKnownKeys(const nlohmann::json& object, const std::string& where, const KnownKeys known)
{
    if (!object.is_object()) {
        throw std::runtime_error("\"" + where + "\" is an object");
    }
    for (const auto& item : object.items()) {
        if (std::find(known.begin(), known.end(), item.key()) == known.end()) {
            throw std::runtime_error("unknown config key \"" + where + "." + item.key() + "\"");
        }
    }
}

void onlyKnownSection(const nlohmann::json& document, const std::string& key, const KnownKeys known)
{
    if (document.contains(key)) {
        onlyKnownKeys(document.at(key), key, known);
    }
}

void onlyKnownConfig(const nlohmann::json& document)
{
    for (const auto& item : document.items()) {
        if (std::ranges::find(kTopKeys, item.key()) == std::ranges::end(kTopKeys)) {
            throw std::runtime_error("unknown config key \"" + item.key() + "\"");
        }
    }
    onlyKnownSection(document, "listen", kEndpointKeys);
    onlyKnownSection(document, "opsListen", kEndpointKeys);
    onlyKnownSection(document, "webListen", kEndpointKeys);
    onlyKnownSection(document, "i2p", kI2pKeys);
    onlyKnownSection(document, "pools", kPoolKeys);
    onlyKnownSection(document, "decoy", kDecoyKeys);
}

}  // namespace

shape::LogNormalMixture defaultDecoyPage()
{
    return {{{1, kDecoyPageMedianBytes, kDecoyPageSigma}}, kDecoyMinBytes, kDecoyMaxBytes};
}

shape::LogNormalMixture defaultDecoyResource()
{
    return {{{1, kDecoyResourceMedianBytes, kDecoyResourceSigma}}, kDecoyMinBytes, kDecoyMaxBytes};
}

shape::LogNormalMixture decoyMixtureFrom(const nlohmann::json& item, const std::string& name)
{
    const std::string where = "decoy." + name;
    onlyKnownKeys(item, where, kMixtureKeys);
    shape::LogNormalMixture mixture;
    mixture.min = kDecoyMinBytes;
    mixture.max = item.at("maxBytes").get<double>();
    for (const nlohmann::json& part : item.at("parts")) {
        onlyKnownKeys(part, where + ".parts", kPartKeys);
        mixture.parts.push_back({part.at("weight").get<double>(),
            part.at("medianBytes").get<double>(), part.at("sigma").get<double>()});
    }
    try {
        shape::validate(mixture);
    } catch (const std::invalid_argument& error) {
        throw std::runtime_error("\"" + where + "\": " + error.what());
    }
    return mixture;
}

std::string publicAddressFrom(const std::string& text)
{
    std::string rest;
    for (const char* const scheme : {kSecureScheme, kPlainScheme}) {
        if (text.starts_with(scheme)) {
            rest = text.substr(std::string(scheme).size());
        }
    }
    if (rest.empty() || rest.find_first_of(kNotInAuthority) != std::string::npos) {
        throw std::invalid_argument("a public address is http(s)://host or http(s)://host:port, "
                                    "with no path");
    }
    return text;
}

std::string clientLink(const Settings& settings, const PublicAddress& at, const std::string& fingerprint)
{
    return gatewayLink(at.address + settings.basePath, fingerprint, at.pin);
}

std::vector<PublicAddress> publicAddressesIn(const nlohmann::json& document)
{
    nlohmann::json listed = document.value(kPublicAddresses, nlohmann::json::array());
    if (!document.contains(kPublicAddresses)) {
        if (const std::string single = document.value(kSingleAddress, std::string()); !single.empty()) {
            listed.push_back({{"address", single}, {"pin", document.value(kSinglePin, std::string())}});
        }
    }
    if (!listed.is_array()) {
        throw std::runtime_error("\"publicAddresses\" is a list");
    }
    std::vector<PublicAddress> addresses;
    for (const nlohmann::json& item : listed) {
        onlyKnownKeys(item, kPublicAddresses, kPublicAddressKeys);
        PublicAddress at{publicAddressFrom(item.value("address", std::string())), item.value("pin", std::string())};
        if (!at.pin.empty() && (!tls::isPin(at.pin) || !at.address.starts_with(kSecureScheme))) {
            throw std::runtime_error("\"pin\" is the pin of the certificate an https address shows: 64 lowercase hex digits");
        }
        addresses.push_back(std::move(at));
    }
    return addresses;
}

std::vector<ConfigWrite> publicAddressWrites(
    const nlohmann::json& document, const std::vector<PublicAddress>& list)
{
    nlohmann::json listed = nlohmann::json::array();
    for (const PublicAddress& at : list) {
        listed.push_back({{"address", at.address}, {"pin", at.pin}});
    }
    std::vector<ConfigWrite> writes = {{{kPublicAddresses}, listed}};
    for (const char* const single : {kSingleAddress, kSinglePin}) {
        if (document.contains(single)) {
            writes.push_back({{single}, ""});
        }
    }
    return writes;
}

std::vector<DirectRoute> directRoutesFrom(const nlohmann::json& list)
{
    if (!list.is_array()) {
        throw std::runtime_error("\"direct\" is a list");
    }
    std::vector<DirectRoute> routes;
    for (const nlohmann::json& item : list) {
        onlyKnownKeys(item, "direct", kRouteKeys);
        DirectRoute route;
        route.dest = item.value("dest", std::string());
        route.host = item.value("host", std::string());
        route.port = item.value("port", 0);
        route.pin = item.value("pin", std::string());
        if (route.dest.empty() || route.host.empty() || route.port <= 0 || route.pin.empty()) {
            throw std::runtime_error(
                "\"direct\" names a destination, an address and the key it presents");
        }
        routes.push_back(std::move(route));
    }
    return routes;
}

std::optional<ServerLink> serverLinkFrom(const nlohmann::json& link)
{
    if (link.is_null()) {
        return std::nullopt;
    }
    onlyKnownKeys(link, "server", kServerKeys);
    ServerLink server;
    server.host = link.value("host", std::string());
    server.port = link.value("port", 0);
    server.pin = link.value("pin", std::string());
    if (server.host.empty() || server.port <= 0 || server.pin.empty()) {
        throw std::runtime_error("\"server\" names an address and the key it presents");
    }
    return server;
}

Settings Settings::from(const ConfigView& config)
{
    onlyKnownConfig(config.document());
    Settings settings;
    const std::optional<ConfigView::Endpoint> listen = config.endpoint("listen");
    if (listen.has_value()) {
        settings.listenHost = listen->host;
        settings.listenPort = listen->port;
    }

    settings.basePath = config.text("basePath");
    if (!server::isGatewayBasePath(settings.basePath)) {
        throw std::runtime_error(
            "\"basePath\" is mandatory: a slash and then lowercase hex digits only");
    }
    settings.publicAddresses = publicAddressesIn(config.document());
    settings.stateDir = std::filesystem::path(config.text("state"));
    if (settings.stateDir.empty()) {
        throw std::runtime_error("\"state\" is mandatory: the router keeps everything under it");
    }

    for (const std::string& url : config.list("reseed")) {
        if (!i2p::isReseedUrl(url)) {
            throw std::runtime_error("\"reseed\" holds " + url + ", not an https URL");
        }
        settings.reseedUrls.push_back(url);
    }

    if (const auto decoy = config.document().find("decoy"); decoy != config.document().end()) {
        if (const auto page = decoy->find("page"); page != decoy->end()) {
            settings.decoyPage = decoyMixtureFrom(*page, "page");
        }
        if (const auto resource = decoy->find("resource"); resource != decoy->end()) {
            settings.decoyResource = decoyMixtureFrom(*resource, "resource");
        }
    }

    for (const std::string& fingerprint : config.list("operators")) {
        settings.operators.push_back(fingerprint);
    }

    if (const std::optional<ConfigView::Endpoint> ops = config.endpoint("opsListen");
        ops.has_value()) {
        settings.opsHost = ops->host;
        settings.opsPort = ops->port;
    }
    for (const std::string& pin : config.list("opsClients")) {
        settings.opsClients.push_back(pin);
    }
    settings.admin = config.text("admin");
    if (const std::optional<ConfigView::Endpoint> web = config.endpoint("webListen"); web.has_value()) {
        settings.webHost = web->host;
        settings.webPort = web->port;
    }

    const nlohmann::json& document = config.document();
    if (document.contains("direct")) {
        settings.direct = directRoutesFrom(document.at("direct"));
    }
    if (document.contains("server")) {
        settings.server = serverLinkFrom(document.at("server"));
    }

    settings.tunnelPrivacy = server::configPrivacy(config, settings.tunnelPrivacy);
    settings.logLevel = server::configLogLevel(config);
    settings.i2pLogLevel = server::configI2pLogLevel(config);

    settings.streamPool = poolDepth(config, "pools.stream", kDefaultStreamPool);
    settings.callPool = poolDepth(config, "pools.call", kDefaultCallPool);
    settings.watchPool = poolDepth(config, "pools.watch", kDefaultWatchPool);
    settings.torrentPool = poolDepth(config, "pools.torrent", kDefaultTorrentPool);

    settings.sessionTtlSeconds
        = config.number("sessionTtlSeconds", kSessionTtl.count());
    if (settings.sessionTtlSeconds <= 0) {
        throw std::runtime_error("\"sessionTtlSeconds\" is a term, not a switch");
    }

    const std::string notFoundFile = config.text("notFound");
    settings.notFoundBody
        = notFoundFile.empty() ? std::string(kNginxNotFound) : readFileText(notFoundFile);
    const std::string serverName = config.text("serverName");
    if (!serverName.empty()) {
        settings.serverName = serverName;
    }
    return settings;
}

}  // namespace bazarish::gateway
