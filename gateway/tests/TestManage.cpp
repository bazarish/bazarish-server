// Bazarish project (c) 2026
#include "Manage.hpp"

#include <FrontFiles.hpp>

#include "HttpTestUtil.hpp"
#include "TestUtil.hpp"

#include <bazarish/Clock.hpp>
#include <bazarish/ConfigFile.hpp>
#include <bazarish/Crypto.hpp>
#include <bazarish/JsonRead.hpp>
#include <bazarish/ManageHello.hpp>
#include <bazarish/Portal.hpp>
#include <bazarish/PrivateFile.hpp>

#include <nlohmann/json.hpp>

#include <atomic>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>

namespace fs = std::filesystem;
namespace http = bazarish::http;

using testutil::call;
using testutil::sealedCall;
using testutil::Headers;
using testutil::signedHeaders;

namespace {

constexpr int kNotFound = 404;
constexpr int kOk = 200;
constexpr int kBadRequest = 400;
constexpr int kUnauthorized = 401;
constexpr int kForbidden = 403;
constexpr int kConflict = 409;
constexpr char kInviteMark[] = "&invite=";

std::string secretOf(const std::string& link)
{
    const std::size_t at = link.find(kInviteMark);
    CHECK(at != std::string::npos);
    return link.substr(at + sizeof(kInviteMark) - 1);
}

std::string inviteLink(const int webPort, const std::string& token)
{
    const http::ClientResponse made
        = call(webPort, "POST", "/ui/admin/invite", {{bazarish::gateway::kLocalHeader, token}}, "{}");
    CHECK(made.status == kOk);
    return bazarish::parseJson(made.body).at("link").get<std::string>();
}

std::string nodeKeyOf(const int port)
{
    const http::ClientResponse card = call(port, "GET", bazarish::peer::kCardPath);
    return bazarish::peer::cardFingerprint(bazarish::Bytes(card.body.begin(), card.body.end()));
}

http::ClientResponse signedCall(const int port, const bazarish::Identity& key, const std::string& method,
    const std::string& target, const std::string& body = {})
{
    return sealedCall(port, method, target, testutil::signedHeadersTo(key, nodeKeyOf(port), method, target, body), body);
}

Headers signedIn(const int webPort, const bazarish::Identity& key, int* status, const Headers& extra = {})
{
    const http::ClientResponse state = call(webPort, "GET", "/ui/state");
    CHECK(state.status == kOk);
    const std::string challenge = bazarish::parseJson(state.body).at("challenge").get<std::string>();
    const nlohmann::json login
        = {{"challenge", challenge}, {"blob", bazarish::service::signLoginBlob(key, bazarish::nowSeconds(), challenge)}};
    const http::ClientResponse in = call(webPort, "POST", "/ui/login", extra, login.dump());
    *status = in.status;
    if (in.status != kOk) {
        return {};
    }
    const std::string cookie = in.headers.at("set-cookie");
    return Headers{{"Cookie", cookie.substr(0, cookie.find(';'))}};
}

}  // namespace

int main()
try {
    const testutil::ScratchDir scratch("gateway-manage");
    const fs::path config = scratch.path() / "gateway.json";
    {
        std::ofstream out(config);
        out << R"({"basePath": "/5ec2e7", "state": ")" << scratch.path().string() << R"("})";
    }
    std::atomic<int> restarts{0};
    nlohmann::json written = {{"streamPool", 4}};
    bazarish::gateway::ManageHooks hooks{
        []() { return nlohmann::json{{"sessions", 3}}; },
        [&written]() { return written; },
        [&written](const nlohmann::json& body) {
            if (!body.contains("streamPool") || !body.at("streamPool").is_number_integer()) {
                throw std::invalid_argument("no pool");
            }
            written["streamPool"] = body.at("streamPool");
            return written;
        },
        [&restarts]() { restarts.fetch_add(1); },
        []() { return std::string("https://bazari.sh/#gateway?v=1&url=https://gw.example.org/secret&fp=x"); }};
    bazarish::gateway::Manage manage(
        bazarish::gateway::Manage::Options{config, scratch.path(), {}, {}, testutil::kLoopback, 0}, hooks,
        std::make_shared<bazarish::server::LogRing>());
    manage.start();
    const int i2p = manage.managePort();
    CHECK(call(i2p, "GET", "/ui/status").status == kNotFound);
    const http::ClientResponse nodeCard = call(i2p, "GET", bazarish::peer::kCardPath);
    const std::string nodeKey
        = bazarish::peer::cardFingerprint(bazarish::Bytes(nodeCard.body.begin(), nodeCard.body.end()));
    const int web = manage.webPort();
    const std::string token = bazarish::readFileText(scratch.path() / bazarish::gateway::kLocalTokenFile);

    const bazarish::Identity owner = bazarish::Identity::generate();
    const bazarish::Identity stranger = bazarish::Identity::generate();

    const http::ClientResponse hello = sealedCall(i2p, "GET", bazarish::kManageHelloPath);
    CHECK(hello.status == kOk);
    CHECK(bazarish::parseJson(hello.body).at("kind") == bazarish::kManageKindGateway);
    CHECK(signedCall(i2p, owner, "GET", "/ui/status").status == kUnauthorized);
    CHECK(call(web, "POST", "/ui/admin/invite", {}, "{}").status == kForbidden);
    CHECK(call(web, "POST", "/ui/admin/invite", {{bazarish::gateway::kLocalHeader, "nope"}}, "{}").status
        == kForbidden);

    const std::string link = inviteLink(web, token);
    CHECK(link.find("gatewayadmin?v=1&dest=") != std::string::npos);
    CHECK(link.find("&key=" + nodeKey) != std::string::npos);
    const std::string secret = secretOf(link);

    const std::string wrong = nlohmann::json{{"invite", "00"}}.dump();
    CHECK(signedCall(i2p, owner, "POST", "/ui/admin/join", wrong).status == kForbidden);
    const std::string right = nlohmann::json{{"invite", secret}}.dump();
    CHECK(sealedCall(i2p, "POST", "/ui/admin/join", signedHeaders(owner, "POST", "/ui/admin/join", right), right).status
        == kForbidden);
    CHECK(sealedCall(i2p, "POST", "/ui/admin/join",
              testutil::signedHeadersTo(owner, stranger.fingerprint(), "POST", "/ui/admin/join", right), right)
              .status
        == kForbidden);
    CHECK(signedCall(i2p, owner, "POST", "/ui/admin/join", right).status == kOk);
    CHECK(signedCall(i2p, stranger, "POST", "/ui/admin/join", right).status == kForbidden);
    CHECK(bazarish::parseJson(bazarish::readFileText(config)).at("admin") == owner.fingerprint());
    CHECK(call(web, "POST", "/ui/admin/invite", {{bazarish::gateway::kLocalHeader, token}}, "{}").status
        == kConflict);

    const http::ClientResponse status = signedCall(i2p, owner, "GET", "/ui/status");
    CHECK(status.status == kOk);
    const nlohmann::json shown = bazarish::parseJson(status.body);
    CHECK(shown.at("sessions") == 3);
    CHECK(shown.at("link").get<std::string>().find("gw.example.org") != std::string::npos);
    CHECK(signedCall(i2p, stranger, "GET", "/ui/status").status == kUnauthorized);

    const Headers once = testutil::signedHeadersTo(owner, nodeKey, "GET", "/ui/settings", {});
    CHECK(sealedCall(i2p, "GET", "/ui/settings", once).status == kOk);
    CHECK(sealedCall(i2p, "GET", "/ui/settings", once).status == kUnauthorized);

    CHECK(signedCall(i2p, owner, "PUT", "/ui/settings", R"({"streamPool": "deep"})").status == kBadRequest);
    const http::ClientResponse pooled = signedCall(i2p, owner, "PUT", "/ui/settings", R"({"streamPool": 6})");
    CHECK(pooled.status == kOk);
    CHECK(bazarish::parseJson(pooled.body).at("streamPool") == 6);

    const http::ClientResponse bare = signedCall(i2p, owner, "GET", "/ui/front");
    CHECK(bare.status == kOk);
    CHECK(bazarish::parseJson(bare.body).at("pending").is_null());
    const std::string unsafe
        = R"({"name": "gw.example.org; include /etc/passwd", "port": 443, "tls": "selfsigned", "cover": "stub"})";
    CHECK(signedCall(i2p, owner, "PUT", "/ui/front", unsafe).status == kBadRequest);
    CHECK(!fs::exists(scratch.path() / bazarish::server::kGatewayFront.request));
    const std::string asked = R"({"name": "gw.example.org", "port": 443, "tls": "letsencrypt", "cover": "stub"})";
    const http::ClientResponse front = signedCall(i2p, owner, "PUT", "/ui/front", asked);
    CHECK(front.status == kOk);
    CHECK(bazarish::parseJson(front.body).at("pending").at("tls") == "letsencrypt");
    CHECK(bazarish::parseJson(bazarish::readFileText(scratch.path() / bazarish::server::kGatewayFront.request))
              .at("name")
        == "gw.example.org");

    CHECK(signedCall(i2p, owner, "POST", "/ui/restart", "{}").status == kOk);
    CHECK(restarts.load() == 1);

    int loginStatus = 0;
    CHECK(signedIn(web, stranger, &loginStatus).empty());
    CHECK(loginStatus == kUnauthorized);
    const Headers cookie = signedIn(web, owner, &loginStatus);
    CHECK(loginStatus == kOk);
    const http::ClientResponse device = call(web, "GET", "/ui/device", cookie);
    CHECK(device.status == kOk);
    CHECK(device.headers.count("cache-control") == 1 && device.headers.at("cache-control") == "no-store");
    const http::ClientResponse state = call(web, "GET", "/ui/state", cookie);
    CHECK(state.headers.count("cache-control") == 1 && state.headers.at("cache-control") == "no-store");
    const std::string deviceLink = bazarish::parseJson(device.body).at("link").get<std::string>();
    CHECK(deviceLink.find("gatewayadmin?v=1&dest=") != std::string::npos);
    CHECK(deviceLink.find(kInviteMark) == std::string::npos);
    CHECK(call(web, "GET", "/ui/device").status == kUnauthorized);
    CHECK(sealedCall(i2p, "GET", "/ui/device", signedHeaders(owner, "GET", "/ui/device", {})).status != kOk);

    manage.stop();

    const testutil::ScratchDir fresh("gateway-manage-web");
    const fs::path freshConfig = fresh.path() / "gateway.json";
    {
        std::ofstream out(freshConfig);
        out << R"({"basePath": "/5ec2e7", "state": ")" << fresh.path().string() << R"("})";
    }
    bazarish::gateway::Manage first(
        bazarish::gateway::Manage::Options{freshConfig, fresh.path(), {}, {}, testutil::kLoopback, 0}, hooks,
        std::make_shared<bazarish::server::LogRing>());
    first.start();
    signedIn(first.webPort(), stranger, &loginStatus);
    CHECK(loginStatus == kUnauthorized);
    const std::string firstToken = bazarish::readFileText(fresh.path() / bazarish::gateway::kLocalTokenFile);
    signedIn(first.webPort(), stranger, &loginStatus, {{bazarish::gateway::kLocalHeader, firstToken}});
    CHECK(loginStatus == kOk);
    CHECK(bazarish::parseJson(bazarish::readFileText(freshConfig)).at("admin") == stranger.fingerprint());
    signedIn(first.webPort(), owner, &loginStatus);
    CHECK(loginStatus == kUnauthorized);
    first.stop();

    std::printf("TestManage: all checks passed\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
