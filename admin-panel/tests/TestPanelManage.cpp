// Bazarish project (c) 2026
#include "HttpApi.hpp"
#include "PanelSettings.hpp"

#include "HttpTestUtil.hpp"
#include "TestUtil.hpp"

#include <ServiceRoutes.hpp>

#include <bazarish/Crypto.hpp>
#include <bazarish/HttpServer.hpp>
#include <bazarish/JsonRead.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/ManageHello.hpp>
#include <bazarish/PrivateFile.hpp>
#include <bazarish/Tls.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <string>

using namespace bazarish;
using namespace bazarish::admin;

using testutil::call;
using testutil::sealedCall;
using testutil::Headers;
using testutil::signedHeaders;

namespace {

namespace http = bazarish::http;

constexpr int kNotFound = 404;
constexpr int kOk = 200;
constexpr int kUnauthorized = 401;
constexpr int kForbidden = 403;
constexpr char kInviteMark[] = "&invite=";
constexpr char kFacadeAddress[] = "aaaa.b32.i2p";
constexpr char kLogInstance[] = "run-1";
constexpr std::uint64_t kLogSeq = 7;

std::string nodeKeyOf(const int port)
{
    const http::ClientResponse card = call(port, "GET", peer::kCardPath);
    return peer::cardFingerprint(Bytes(card.body.begin(), card.body.end()));
}

http::ClientResponse signedCall(const int port, const Identity& key, const std::string& method,
    const std::string& target, const std::string& body = {})
{
    return sealedCall(port, method, target, testutil::signedHeadersTo(key, nodeKeyOf(port), method, target, body), body);
}

std::string secretOf(const std::string& link)
{
    const std::size_t at = link.find(kInviteMark);
    CHECK(at != std::string::npos);
    return link.substr(at + sizeof(kInviteMark) - 1);
}

http::Response json(const nlohmann::json& body)
{
    return http::Response{kOk, "application/json", {}, body.dump()};
}

bool administers(const std::filesystem::path& config, const Identity& key)
{
    const nlohmann::json admins = parseJson(readFileText(config)).at("admin");
    return std::find(admins.begin(), admins.end(), key.fingerprint()) != admins.end();
}

}  // namespace

int main()
try {
    log::setLevel(log::Level::eError);
    const testutil::ScratchDir scratch("panel-manage-test");
    const std::filesystem::path& root = scratch.path();
    const tls::Credential services = tls::selfSigned(root / "services");
    const tls::Credential panelKeys = tls::selfSigned(root / "panel");

    std::mutex guard;
    nlohmann::json front = {{"applied", nullptr}, {"pending", nullptr}, {"error", ""}};
    std::string logAsked;
    http::Server::Options gatewayOptions;
    gatewayOptions.certificate = services.certificate.string();
    gatewayOptions.key = services.key.string();
    gatewayOptions.port = 0;
    gatewayOptions.threads = 1;
    http::Server gateway(gatewayOptions);
    gateway.get(routes::kOpsAddresses, [&](const http::Request&) {
        const std::lock_guard<std::mutex> lock(guard);
        return json(front);
    });
    gateway.put(routes::kOpsAddresses, [&](const http::Request& request) {
        const std::lock_guard<std::mutex> lock(guard);
        front["pending"] = parseJson(request.body);
        return json(front);
    });
    gateway.get(routes::kOpsLogs, [&](const http::Request& request) {
        const std::lock_guard<std::mutex> lock(guard);
        logAsked = request.query("after");
        return json({{"instance", kLogInstance}, {"lines", {{{"seq", kLogSeq}, {"text", "up"}}}}});
    });
    const int gatewayPort = gateway.start();

    http::Server facade(gatewayOptions);
    facade.get(routes::kOpsSettings, [](const http::Request&) { return json({{"address", kFacadeAddress}}); });
    const int facadePort = facade.start();
    nlohmann::json described = nlohmann::json::array();
    http::Server node(gatewayOptions);
    node.put(routes::kAccountSettings, [&](const http::Request& request) {
        const std::lock_guard<std::mutex> lock(guard);
        described = parseJson(request.body).at("facades");
        return json({{"ok", true}});
    });
    const int nodePort = node.start();

    const Identity owner = Identity::generate();
    const Identity colleague = Identity::generate();
    const Identity stranger = Identity::generate();
    const std::filesystem::path configPath = root / "admin-panel.json";
    { std::ofstream(configPath) << "{}\n"; }
    Config initial;
    initial.admins = {owner.fingerprint()};
    initial.stateDir = root.string();
    initial.consumer = service::LoginConsumer{"Bazarish admin panel", {"http://127.0.0.1"}, "Administrator"};
    initial.services = {
        ServiceEntry{"edge", kGatewayKind, "https://127.0.0.1:" + std::to_string(gatewayPort), services.pin},
        ServiceEntry{"facade", kFacadeKind, "https://127.0.0.1:" + std::to_string(facadePort), services.pin},
        ServiceEntry{"service", kServerServiceKind, "https://127.0.0.1:" + std::to_string(nodePort), services.pin}};
    const auto settings = std::make_shared<PanelSettings>(configPath, initial);

    HttpApiOptions options;
    options.version = "test";
    options.assetsDirectory = std::filesystem::path(BAZARISH_PANEL_WEB_DIR);
    const Identity panelIdentity = Identity::generate();
    HttpApi api(settings, panelIdentity, panelKeys, options);
    const int i2p = api.bindManage();
    CHECK(call(i2p, "GET", "/api/me").status == kNotFound);
    const http::ClientResponse nodeCard = call(i2p, "GET", peer::kCardPath);
    const std::string nodeKey = peer::cardFingerprint(Bytes(nodeCard.body.begin(), nodeCard.body.end()));
    const int web = api.bind(testutil::kLoopback, 0);
    CHECK(i2p > 0 && web > 0);
    const std::string token = readFileText(root / kLocalTokenFile);

    const http::ClientResponse hello = sealedCall(i2p, "GET", kManageHelloPath);
    CHECK(hello.status == kOk);
    CHECK(parseJson(hello.body).at("kind") == kManageKindServer);
    CHECK(sealedCall(i2p, "GET", "/api/me").status == kUnauthorized);
    CHECK(signedCall(i2p, stranger, "GET", "/api/me").status == kUnauthorized);
    const http::ClientResponse me = signedCall(i2p, owner, "GET", "/api/me");
    CHECK(me.status == kOk);
    CHECK(parseJson(me.body).at("you") == owner.fingerprint());
    CHECK(sealedCall(i2p, "GET", "/api/me", signedHeaders(owner, "GET", "/api/me", {})).status == kUnauthorized);
    CHECK(sealedCall(i2p, "GET", "/api/me", testutil::signedHeadersTo(owner, stranger.fingerprint(), "GET", "/api/me", {}))
              .status
        == kUnauthorized);
    const Headers once = testutil::signedHeadersTo(owner, nodeKey, "GET", "/api/panel", {});
    CHECK(sealedCall(i2p, "GET", "/api/panel", once).status == kOk);
    CHECK(sealedCall(i2p, "GET", "/api/panel", once).status == kUnauthorized);

    CHECK(call(web, "POST", kLocalInvitePath, {}, "{}").status == kForbidden);
    CHECK(call(web, "POST", kLocalInvitePath, {{kLocalHeader, "nope"}}, "{}").status == kForbidden);
    CHECK(sealedCall(i2p, "POST", kLocalInvitePath, {{kLocalHeader, token}}, "{}").status != kOk);
    const http::ClientResponse local = call(web, "POST", kLocalInvitePath, {{kLocalHeader, token}}, "{}");
    CHECK(local.status == kOk);
    const std::string link = parseJson(local.body).at("link").get<std::string>();
    CHECK(link.find("serveradmin?v=1&dest=") != std::string::npos);
    CHECK(link.find("&key=" + nodeKey) != std::string::npos);

    CHECK(signedCall(i2p, colleague, "POST", "/api/admin/join", nlohmann::json{{"invite", "00"}}.dump()).status
        == kForbidden);
    const std::string right = nlohmann::json{{"invite", secretOf(link)}}.dump();
    CHECK(signedCall(i2p, colleague, "POST", "/api/admin/join", right).status == kOk);
    {
        const std::lock_guard<std::mutex> lock(guard);
        CHECK(described == nlohmann::json::array({kFacadeAddress}));
    }
    CHECK(signedCall(i2p, stranger, "POST", "/api/admin/join", right).status == kForbidden);
    CHECK(administers(configPath, owner) && administers(configPath, colleague));
    CHECK(!administers(configPath, stranger));
    CHECK(signedCall(i2p, colleague, "GET", "/api/me").status == kOk);

    CHECK(signedCall(i2p, stranger, "POST", "/api/admin/invite", "{}").status == kUnauthorized);
    const http::ClientResponse asked = signedCall(i2p, colleague, "POST", "/api/admin/invite", "{}");
    CHECK(asked.status == kOk);
    const std::string next = nlohmann::json{{"invite", secretOf(parseJson(asked.body).at("link").get<std::string>())}}.dump();
    CHECK(signedCall(i2p, stranger, "POST", "/api/admin/join", next).status == kOk);
    CHECK(administers(configPath, stranger));

    const http::ClientResponse device = signedCall(i2p, owner, "GET", "/api/device");
    CHECK(device.status == kOk);
    const std::string deviceLink = parseJson(device.body).at("link").get<std::string>();
    CHECK(deviceLink.find("serveradmin?v=1&dest=") != std::string::npos);
    CHECK(deviceLink.find(kInviteMark) == std::string::npos);

    const std::string asks = R"({"name": "gw.example.org", "port": 443, "tls": "selfsigned", "cover": "stub"})";
    CHECK(signedCall(i2p, owner, "PUT", "/api/service-addresses?service=edge", asks).status == kOk);
    const http::ClientResponse shown = signedCall(i2p, owner, "GET", "/api/service-addresses?service=edge");
    CHECK(shown.status == kOk);
    CHECK(parseJson(shown.body).at("pending").at("name") == "gw.example.org");
    CHECK(signedCall(i2p, owner, "GET", "/api/service-addresses?service=nowhere").status != kOk);

    const http::ClientResponse logs = signedCall(i2p, owner, "GET", "/api/service-logs?service=edge&after=3");
    CHECK(logs.status == kOk);
    CHECK(parseJson(logs.body).at("instance") == kLogInstance);
    CHECK(parseJson(logs.body).at("lines").at(0).at("seq") == kLogSeq);
    {
        const std::lock_guard<std::mutex> lock(guard);
        CHECK(logAsked == "3");
    }
    CHECK(signedCall(i2p, owner, "GET", "/api/service-logs?service=edge&after=x").status != kOk);

    api.stop();
    gateway.stop();
    std::printf("TestPanelManage: all checks passed\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
