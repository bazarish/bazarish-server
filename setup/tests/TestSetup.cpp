// Bazarish project (c) 2026
#include "Setup.hpp"
#include "TestUtil.hpp"

#include <StateIdentity.hpp>

#include <bazarish/ConfigFile.hpp>
#include <bazarish/Links.hpp>
#include <bazarish/PrivateFile.hpp>
#include <bazarish/Tls.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

namespace {

namespace fs = std::filesystem;
using bazarish::setup::Kind;
using bazarish::setup::Layout;

constexpr const char* kCoreAddress = "10.0.0.1";
constexpr const char* kServiceAddress = "10.0.0.2";
constexpr const char* kFacadeAddress = "10.0.0.3";
constexpr const char* kGatewayAddress = "10.0.0.4";
constexpr const char* kOtherGatewayAddress = "10.0.0.5";
constexpr const char* kGatewayFront = "https://gw.example";

Layout layoutUnder(const fs::path& root)
{
    return {root / "etc", root / "state", "/assets/panel", "/assets/portal", ""};
}


std::string stateOf(const Layout& layout, const Kind kind)
{
    return bazarish::setup::configJson(layout, kind).at("state").get<std::string>();
}

std::string pinOf(const Layout& layout, const Kind kind)
{
    return bazarish::tls::selfSigned(stateOf(layout, kind)).pin;
}

std::string fingerprintOf(const Layout& layout, const Kind kind)
{
    return bazarish::server::loadOrCreateIdentity(stateOf(layout, kind)).fingerprint();
}

bool holds(const nlohmann::json& list, const std::string& entry)
{
    return std::find(list.begin(), list.end(), entry) != list.end();
}

std::string url(const std::string& host, const int port)
{
    return "https://" + host + ":" + std::to_string(port);
}

std::string socketUrl(const nlohmann::json& config, const std::string& key)
{
    return url(config.at(key).at("host").get<std::string>(), config.at(key).at("port").get<int>());
}

bool reaches(const nlohmann::json& link, const nlohmann::json& socket, const std::string& pin)
{
    return link.at("host") == socket.at("host") && link.at("port") == socket.at("port")
        && link.at("pin") == pin;
}

nlohmann::json entryOf(const nlohmann::json& panel, const std::string& name)
{
    for (const nlohmann::json& service : panel.at("services")) {
        if (service.at("name") == name) {
            return service;
        }
    }
    return nullptr;
}

bazarish::setup::Peer peerOf(const std::string& token)
{
    return bazarish::setup::peerFromToken(token);
}

void checkAllLinked(const Layout& layout)
{
    const nlohmann::json core = bazarish::setup::configJson(layout, Kind::eServerCore);
    const nlohmann::json service = bazarish::setup::configJson(layout, Kind::eServerService);
    const nlohmann::json facade = bazarish::setup::configJson(layout, Kind::eFacade);
    const nlohmann::json panel = bazarish::setup::configJson(layout, Kind::eAdminPanel);
    const nlohmann::json gateway = bazarish::setup::configJson(layout, Kind::eGateway);
    const std::string corePin = pinOf(layout, Kind::eServerCore);
    const std::string servicePin = pinOf(layout, Kind::eServerService);
    const std::string panelPin = pinOf(layout, Kind::eAdminPanel);
    const std::string panelFingerprint = fingerprintOf(layout, Kind::eAdminPanel);

    CHECK(core.at("operators").size() == 2);
    CHECK(holds(core.at("operators"), fingerprintOf(layout, Kind::eServerService)));
    CHECK(holds(core.at("operators"), panelFingerprint));
    CHECK(core.at("opsClients").size() == 2);
    CHECK(holds(core.at("opsClients"), servicePin));
    CHECK(holds(core.at("opsClients"), panelPin));
    CHECK(core.at("serverService").at("url") == socketUrl(service, "listen"));
    CHECK(core.at("serverService").at("pin") == servicePin);

    CHECK(reaches(service.at("messaging"), core.at("opsListen"), corePin));
    CHECK(service.at("portal").at("assets") == "/assets/portal");
    CHECK(reaches(facade.at("messaging"), core.at("listen"), corePin));
    CHECK(reaches(facade.at("serverService"), service.at("listen"), servicePin));

    for (const nlohmann::json* operated : {&service, &facade, &gateway}) {
        CHECK(operated->at("operators") == nlohmann::json::array({panelFingerprint}));
        CHECK(operated->at("opsClients") == nlohmann::json::array({panelPin}));
    }
    CHECK(gateway.at("basePath").get<std::string>().size() > 1);

    CHECK(panel.at("assets") == "/assets/panel");
    CHECK(!panel.contains("admin"));
    CHECK(panel.at("services").size() == 4);
    for (const Kind kind :
        {Kind::eServerCore, Kind::eServerService, Kind::eFacade, Kind::eGateway}) {
        const nlohmann::json entry = entryOf(panel, bazarish::setup::kindName(kind));
        CHECK(entry.is_object());
        CHECK(entry.at("kind") == bazarish::setup::kindName(kind));
        CHECK(entry.at("url") == socketUrl(bazarish::setup::configJson(layout, kind), "opsListen"));
        CHECK(entry.at("pin") == pinOf(layout, kind));
    }
    for (const Kind kind : bazarish::setup::kKinds) {
        CHECK(bazarish::setup::missing(layout, kind).empty());
    }
}

void checkOneHost(const fs::path& root, const std::vector<Kind>& order)
{
    const Layout layout = layoutUnder(root);
    for (const Kind kind : order) {
        CHECK(bazarish::setup::init(layout, kind).contains(kind));
    }
    checkAllLinked(layout);

    std::vector<std::string> written;
    for (const Kind kind : bazarish::setup::kKinds) {
        written.push_back(bazarish::setup::configJson(layout, kind).dump());
        CHECK(bazarish::setup::init(layout, kind).empty());
    }
    for (std::size_t at = 0; at < written.size(); ++at) {
        CHECK(bazarish::setup::configJson(layout, bazarish::setup::kKinds[at]).dump() == written.at(at));
    }
}

void checkListenRelinksHere(const fs::path& root)
{
    const Layout layout = layoutUnder(root);
    for (const Kind kind :
        {Kind::eServerCore, Kind::eServerService, Kind::eFacade, Kind::eAdminPanel}) {
        CHECK(!bazarish::setup::init(layout, kind).empty());
    }
    CHECK_THROWS(bazarish::setup::token(layout, Kind::eServerCore));
    CHECK_THROWS(bazarish::setup::listenOn(layout, Kind::eServerCore, "0.0.0.0"));
    CHECK_THROWS(bazarish::setup::listenOn(layout, Kind::eServerCore, "core.example"));
    CHECK_THROWS(bazarish::setup::listenOn(layout, Kind::eAdminPanel, kCoreAddress));

    const bazarish::setup::Changed changed
        = bazarish::setup::listenOn(layout, Kind::eServerCore, kCoreAddress);
    CHECK(changed
        == bazarish::setup::Changed({Kind::eServerCore, Kind::eServerService, Kind::eFacade,
            Kind::eAdminPanel}));
    const nlohmann::json core = bazarish::setup::configJson(layout, Kind::eServerCore);
    for (const char* key : {"listen", "opsListen", "gatewayListen"}) {
        CHECK(core.at(key).at("host") == kCoreAddress);
    }
    CHECK(bazarish::setup::configJson(layout, Kind::eServerService).at("messaging").at("host") == kCoreAddress);
    CHECK(bazarish::setup::configJson(layout, Kind::eFacade).at("messaging").at("host") == kCoreAddress);
    CHECK(entryOf(bazarish::setup::configJson(layout, Kind::eAdminPanel), "server-core").at("url")
        == socketUrl(core, "opsListen"));
    CHECK(bazarish::setup::configJson(layout, Kind::eFacade).at("serverService").at("host") == "127.0.0.1");
    CHECK(bazarish::setup::listenOn(layout, Kind::eServerCore, kCoreAddress).empty());
}

void checkHosts(const fs::path& root)
{
    const Layout coreHost = layoutUnder(root / "core");
    const Layout serviceHost = layoutUnder(root / "service");
    const Layout facadeHost = layoutUnder(root / "facade");
    const Layout gatewayHost = layoutUnder(root / "gateway");
    const Layout otherGatewayHost = layoutUnder(root / "other-gateway");

    CHECK(!bazarish::setup::init(coreHost, Kind::eServerCore).empty());
    CHECK(!bazarish::setup::init(coreHost, Kind::eAdminPanel).empty());
    CHECK(bazarish::setup::missing(coreHost, Kind::eServerCore)
        == std::vector<std::string>{"server-service"});
    CHECK(!bazarish::setup::listenOn(coreHost, Kind::eServerCore, kCoreAddress).empty());
    const std::string coreToken = bazarish::setup::token(coreHost, Kind::eServerCore);
    const std::string panelToken = bazarish::setup::token(coreHost, Kind::eAdminPanel);
    CHECK(coreToken.starts_with("server-core:"));
    CHECK(peerOf(coreToken).pin == pinOf(coreHost, Kind::eServerCore));
    CHECK_THROWS(bazarish::setup::join(coreHost, peerOf(coreToken)));
    CHECK_THROWS(peerOf("server-core"));
    CHECK_THROWS(peerOf("router:e30"));
    CHECK_THROWS(peerOf("server-core:e30"));
    CHECK_THROWS(bazarish::setup::join(layoutUnder(root / "empty"), peerOf(coreToken)));

    CHECK(!bazarish::setup::init(serviceHost, Kind::eServerService).empty());
    CHECK(bazarish::setup::missing(serviceHost, Kind::eServerService)
        == std::vector<std::string>{"server-core"});
    CHECK(bazarish::setup::join(serviceHost, peerOf(coreToken))
        == bazarish::setup::Changed{Kind::eServerService});
    CHECK(bazarish::setup::missing(serviceHost, Kind::eServerService).empty());
    const nlohmann::json service = bazarish::setup::configJson(serviceHost, Kind::eServerService);
    CHECK(service.at("messaging").at("host") == kCoreAddress);
    CHECK(service.at("messaging").at("port")
        == bazarish::setup::configJson(coreHost, Kind::eServerCore).at("opsListen").at("port"));
    CHECK(service.at("messaging").at("pin") == pinOf(coreHost, Kind::eServerCore));
    CHECK(!bazarish::setup::join(serviceHost, peerOf(panelToken)).empty());
    CHECK(bazarish::setup::configJson(serviceHost, Kind::eServerService).at("operators")
        == nlohmann::json::array({fingerprintOf(coreHost, Kind::eAdminPanel)}));
    CHECK(!bazarish::setup::listenOn(serviceHost, Kind::eServerService, kServiceAddress).empty());
    const std::string serviceToken = bazarish::setup::token(serviceHost, Kind::eServerService);

    CHECK(!bazarish::setup::join(coreHost, peerOf(serviceToken)).empty());
    const nlohmann::json core = bazarish::setup::configJson(coreHost, Kind::eServerCore);
    CHECK(core.at("serverService").at("url")
        == socketUrl(bazarish::setup::configJson(serviceHost, Kind::eServerService), "listen"));
    CHECK(holds(core.at("operators"), fingerprintOf(serviceHost, Kind::eServerService)));
    CHECK(holds(core.at("opsClients"), pinOf(serviceHost, Kind::eServerService)));
    CHECK(bazarish::setup::missing(coreHost, Kind::eServerCore).empty());
    CHECK(entryOf(bazarish::setup::configJson(coreHost, Kind::eAdminPanel), "server-service").at("url")
        == socketUrl(bazarish::setup::configJson(serviceHost, Kind::eServerService), "opsListen"));

    CHECK(!bazarish::setup::init(facadeHost, Kind::eFacade).empty());
    CHECK(!bazarish::setup::join(facadeHost, peerOf(coreToken)).empty());
    CHECK(bazarish::setup::missing(facadeHost, Kind::eFacade)
        == std::vector<std::string>{"server-service"});
    CHECK(!bazarish::setup::join(facadeHost, peerOf(serviceToken)).empty());
    CHECK(!bazarish::setup::join(facadeHost, peerOf(panelToken)).empty());
    CHECK(bazarish::setup::missing(facadeHost, Kind::eFacade).empty());
    const nlohmann::json facade = bazarish::setup::configJson(facadeHost, Kind::eFacade);
    CHECK(facade.at("messaging").at("host") == kCoreAddress);
    CHECK(facade.at("serverService").at("host") == kServiceAddress);
    CHECK(facade.at("operators")
        == nlohmann::json::array({fingerprintOf(coreHost, Kind::eAdminPanel)}));
    CHECK(!bazarish::setup::listenOn(facadeHost, Kind::eFacade, kFacadeAddress).empty());
    CHECK(!bazarish::setup::join(coreHost,
        peerOf(bazarish::setup::token(facadeHost, Kind::eFacade))).empty());
    CHECK(entryOf(bazarish::setup::configJson(coreHost, Kind::eAdminPanel), std::string("facade-") + kFacadeAddress)
              .at("pin")
        == pinOf(facadeHost, Kind::eFacade));

    for (const auto& [host, address] : {std::pair{gatewayHost, kGatewayAddress},
             std::pair{otherGatewayHost, kOtherGatewayAddress}}) {
        CHECK(!bazarish::setup::init(host, Kind::eGateway).empty());
        CHECK(!bazarish::setup::join(host, peerOf(panelToken)).empty());
        CHECK(!bazarish::setup::listenOn(host, Kind::eGateway, address).empty());
        CHECK(!bazarish::setup::join(coreHost,
            peerOf(bazarish::setup::token(host, Kind::eGateway))).empty());
        CHECK(entryOf(bazarish::setup::configJson(coreHost, Kind::eAdminPanel), std::string("gateway-") + address)
                  .is_object());
    }
    CHECK(bazarish::setup::join(coreHost,
        peerOf(bazarish::setup::token(gatewayHost, Kind::eGateway))).empty());
    CHECK(bazarish::setup::configJson(coreHost, Kind::eAdminPanel).at("services").size() == 5);

    CHECK(bazarish::setup::gatewayLinks(gatewayHost).empty());
    CHECK_THROWS(bazarish::setup::addGatewayAddress(gatewayHost, "gw.example/path", {}));
    CHECK_THROWS(bazarish::setup::addGatewayAddress(gatewayHost, "", {}));
    CHECK(bazarish::setup::addGatewayAddress(gatewayHost, kGatewayFront, {})
        == bazarish::setup::Changed{Kind::eGateway});
    const nlohmann::json gateway = bazarish::setup::configJson(gatewayHost, Kind::eGateway);
    CHECK(bazarish::setup::gatewayLinks(gatewayHost).at(0)
        == bazarish::gatewayLink(kGatewayFront + gateway.at("basePath").get<std::string>(),
            fingerprintOf(gatewayHost, Kind::eGateway), {}));
    CHECK(bazarish::setup::status(gatewayHost).at(0).at("links") == bazarish::setup::gatewayLinks(gatewayHost));

    const std::string pin(64, 'c');
    CHECK_THROWS(bazarish::setup::addGatewayAddress(gatewayHost, "http://gw.example", pin));
    CHECK(!bazarish::setup::addGatewayAddress(gatewayHost, kGatewayFront, pin).empty());
    CHECK(bazarish::setup::gatewayLinks(gatewayHost).at(0).ends_with("&pin=" + pin));
    CHECK(!bazarish::setup::addGatewayAddress(gatewayHost, "http://[200:1234::5]:8765", {}).empty());
    CHECK(bazarish::setup::gatewayLinks(gatewayHost).size() == 2);
    CHECK(bazarish::setup::gatewayLinks(gatewayHost).at(1).find("pin=") == std::string::npos);

    nlohmann::json older = gateway;
    older.erase("publicAddresses");
    older["publicAddress"] = kGatewayFront;
    older["publicPin"] = pin;
    bazarish::writeFileAtomic(bazarish::setup::configOf(gatewayHost, Kind::eGateway), older.dump());
    CHECK(bazarish::setup::gatewayAddresses(gatewayHost).size() == 1);
    CHECK(bazarish::setup::gatewayAddresses(gatewayHost).at(0) == (bazarish::gateway::PublicAddress{kGatewayFront, pin}));
    CHECK(!bazarish::setup::addGatewayAddress(gatewayHost, "https://second.example", {}).empty());
    CHECK(bazarish::setup::gatewayAddresses(gatewayHost).size() == 2);
    CHECK(bazarish::setup::configJson(gatewayHost, Kind::eGateway).at("publicAddress") == "");
}

void checkPortalAddress(const fs::path& root)
{
    const Layout layout = layoutUnder(root);
    CHECK(!bazarish::setup::init(layout, Kind::eServerService).empty());
    CHECK(bazarish::setup::portalUpstream(layout) == "127.0.0.1:8422");
    CHECK(bazarish::setup::setPortalAddress(layout, "https://portal.example.org", "")
        == bazarish::setup::Changed{Kind::eServerService});
    nlohmann::json portal = bazarish::setup::configJson(layout, Kind::eServerService).at("portal");
    CHECK(portal.at("links") == nlohmann::json::array({"https://portal.example.org"}));
    CHECK(portal.at("reseeds") == nlohmann::json::array({"https://portal.example.org/"}));
    CHECK(portal.at("listen").at("port") == 8422);

    bazarish::ConfigFile(bazarish::setup::configOf(layout, Kind::eServerService))
        .set({"portal", "reseeds"}, nlohmann::json::array({"https://seed.example/", "https://portal.example.org/"}));
    bazarish::ConfigFile(bazarish::setup::configOf(layout, Kind::eServerService))
        .set({"portal", "listen"}, {{"host", "10.0.0.5"}, {"port", 9000}});
    CHECK(bazarish::setup::portalUpstream(layout) == "10.0.0.5:9000");
    bazarish::setup::setPortalAddress(layout, "https://203.0.113.7:8443", "https://portal.example.org");
    portal = bazarish::setup::configJson(layout, Kind::eServerService).at("portal");
    CHECK(portal.at("links") == nlohmann::json::array({"https://203.0.113.7:8443"}));
    CHECK(portal.at("reseeds") == nlohmann::json::array({"https://seed.example/", "https://203.0.113.7:8443/"}));
    CHECK(portal.at("listen").at("port") == 9000);

    const auto config = [&layout]() { return bazarish::setup::configJson(layout, Kind::eServerService); };
    bazarish::ConfigFile(bazarish::setup::configOf(layout, Kind::eServerService))
        .set({"portal", "address"}, nlohmann::json::array({"https://203.0.113.7:8443", "https://own.example"}));
    CHECK(!bazarish::setup::dropPortalAddress(layout, "https://203.0.113.7:8443").empty());
    CHECK(config().at("portal").at("links").empty());
    CHECK(config().at("portal").at("address") == nlohmann::json::array({"https://own.example"}));
    CHECK(config().at("portal").at("reseeds") == nlohmann::json::array({"https://seed.example/"}));
    CHECK(config().at("portal").at("listen").at("port") == 9000);
    CHECK(!bazarish::setup::dropPortalAddress(layout, "https://own.example").empty());
    CHECK(!bazarish::ConfigView(config()).endpoint("portal.listen").has_value());
    CHECK(bazarish::setup::portalUpstream(layout) == "127.0.0.1:8422");
    bazarish::setup::setPortalAddress(layout, "https://portal.example.org", "");
    CHECK(config().at("portal").at("listen").at("port") == 8422);
}

void checkLinkedStateRefused(const fs::path& root)
{
    const Layout layout = layoutUnder(root);
    const fs::path elsewhere = root / "elsewhere";
    fs::create_directories(elsewhere);
    fs::create_directories(layout.stateDir);
    fs::create_directory_symlink(elsewhere, layout.stateDir / bazarish::setup::kindName(Kind::eGateway));
    CHECK_THROWS(bazarish::setup::init(layout, Kind::eGateway));
    CHECK(fs::is_empty(elsewhere));
    CHECK(!fs::exists(layout.configDir / (bazarish::setup::kindName(Kind::eGateway) + ".json")));
}

void eraseKey(const Layout& layout, const Kind kind, const char* const key)
{
    nlohmann::json config = bazarish::setup::configJson(layout, kind);
    CHECK(config.erase(key) == 1);
    bazarish::writeFileAtomic(bazarish::setup::configOf(layout, kind), config.dump());
}

void checkAbsentSockets(const fs::path& root)
{
    const Layout layout = layoutUnder(root);
    CHECK(!bazarish::setup::init(layout, Kind::eServerCore).empty());
    eraseKey(layout, Kind::eServerCore, "gatewayListen");
    CHECK(!bazarish::setup::init(layout, Kind::eFacade).empty());
    eraseKey(layout, Kind::eFacade, "opsListen");
    CHECK(!bazarish::setup::init(layout, Kind::eAdminPanel).empty());
    CHECK(reaches(bazarish::setup::configJson(layout, Kind::eFacade).at("messaging"),
        bazarish::setup::configJson(layout, Kind::eServerCore).at("listen"), pinOf(layout, Kind::eServerCore)));
    const nlohmann::json panel = bazarish::setup::configJson(layout, Kind::eAdminPanel);
    CHECK(entryOf(panel, "server-core").is_object());
    CHECK(entryOf(panel, "facade").is_null());
    CHECK(bazarish::setup::status(layout).size() == 3);
    CHECK(!bazarish::setup::listenOn(layout, Kind::eServerCore, kCoreAddress).empty());
    CHECK(!bazarish::setup::configJson(layout, Kind::eServerCore).contains("gatewayListen"));
    CHECK_THROWS(bazarish::setup::token(layout, Kind::eServerCore));
}

void checkInterruptedInit(const fs::path& root)
{
    const Layout layout = layoutUnder(root);
    CHECK(!bazarish::setup::init(layout, Kind::eServerCore).empty());
    const fs::path core = bazarish::setup::configOf(layout, Kind::eServerCore);
    const std::string kept = bazarish::readFileText(core);
    bazarish::writeFileAtomic(core, "{");
    CHECK_THROWS(bazarish::setup::init(layout, Kind::eServerService));
    CHECK(!bazarish::setup::installed(layout, Kind::eServerService));
    bazarish::writeFileAtomic(core, kept);

    const fs::path key = layout.stateDir / "server-service" / "ops-key.pem";
    fs::create_directories(key);
    CHECK_THROWS(bazarish::setup::init(layout, Kind::eServerService));
    CHECK(!bazarish::setup::installed(layout, Kind::eServerService));
    fs::remove(key);

    CHECK(!bazarish::setup::init(layout, Kind::eServerService).empty());
    CHECK(bazarish::setup::missing(layout, Kind::eServerService).empty());
    CHECK(bazarish::setup::missing(layout, Kind::eServerCore).empty());
}

}  // namespace

int main()
try {
    const testutil::ScratchDir scratch("setup-test");
    const fs::path& root = scratch.path();

    checkOneHost(root / "in-order",
        {Kind::eGateway, Kind::eServerCore, Kind::eServerService, Kind::eFacade,
            Kind::eAdminPanel});
    checkOneHost(root / "panel-first",
        {Kind::eAdminPanel, Kind::eFacade, Kind::eServerService, Kind::eGateway,
            Kind::eServerCore});
    checkListenRelinksHere(root / "relinked");
    checkHosts(root / "hosts");
    checkLinkedStateRefused(root / "linked");
    checkPortalAddress(root / "portal");
    checkAbsentSockets(root / "absent");
    checkInterruptedInit(root / "interrupted");

    std::printf("TestSetup OK\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
