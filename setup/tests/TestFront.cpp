// Bazarish project (c) 2026
#include "Front.hpp"
#include "ListenPort.hpp"
#include "Setup.hpp"
#include "TestUtil.hpp"

#include <FrontFiles.hpp>

#include <bazarish/PrivateFile.hpp>
#include <bazarish/Tls.hpp>

#include <nlohmann/json.hpp>

#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

namespace fs = std::filesystem;
using bazarish::server::FrontCover;
using bazarish::server::FrontSpec;
using bazarish::server::FrontTls;

constexpr char kGateway[] = "127.0.0.1:8440";
constexpr int kOtherPort = 8443;
constexpr char kBasePath[] = "/0011aabb";

bool has(const std::string& text, const std::string& part)
{
    return text.find(part) != std::string::npos;
}

const bazarish::setup::FrontPaths kPaths{"/etc/nginx/conf.d/bazarish-gateway.conf", "/etc/bazarish/front",
    "/var/lib/bazarish-front/acme", "/usr/share/bazarish-gateway/cover", "/etc/letsencrypt/live"};
const bazarish::setup::FrontCertificate kCertificate{"/etc/bazarish/front/front.crt", "/etc/bazarish/front/front.key"};

bool namesSubject(const fs::path& certificate, const std::string& expected)
{
    const std::string pem = bazarish::readFileText(certificate);
    const std::unique_ptr<BIO, decltype(&BIO_free)> bio(
        BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), &BIO_free);
    CHECK(bio != nullptr);
    const std::unique_ptr<X509, decltype(&X509_free)> parsed(
        PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr), &X509_free);
    CHECK(parsed != nullptr);
    const EVP_PKEY* const key = X509_get0_pubkey(parsed.get());
    CHECK(key != nullptr && EVP_PKEY_is_a(key, "EC") == 1);
    const bool ip = X509_check_ip_asc(parsed.get(), expected.c_str(), 0) == 1;
    const bool host = X509_check_host(parsed.get(), expected.c_str(), expected.size(), 0, nullptr) == 1;
    return ip || host;
}

constexpr int kFreePort = 18443;
constexpr int kOtherFreePort = 18444;
constexpr int kExecutable = 0755;

void writeProgram(const fs::path& path, const std::string& body)
{
    std::ofstream(path) << "#!/bin/sh\n" << body;
    CHECK(::chmod(path.c_str(), kExecutable) == 0);
}

std::string selfSignedRequest(const std::string& name, const int port, const char* const cover)
{
    nlohmann::json asked = {{"name", name}, {"port", port}, {"tls", "selfsigned"}};
    if (cover != nullptr) {
        asked["cover"] = cover;
    }
    return asked.dump();
}

void checkRequests(const fs::path& root)
{
    const fs::path programs = root / "bin";
    fs::create_directories(programs);
    for (const char* const name : {"systemctl", "rc-update", "rc-service"}) {
        writeProgram(programs / name, "exit 0\n");
    }
    const std::string path = std::getenv("PATH");
    CHECK(::setenv("PATH", (programs.string() + ":" + path).c_str(), 1) == 0);

    const bazarish::setup::Layout layout{root / "etc", root / "state", "/assets/panel", "/assets/portal", ""};
    CHECK(!bazarish::setup::init(layout, bazarish::setup::Kind::eGateway).empty());
    CHECK(!bazarish::setup::init(layout, bazarish::setup::Kind::eServerService).empty());
    const fs::path gatewayState = root / "state" / "gateway";
    const fs::path portalState = root / "state" / "server-service";
    const bazarish::setup::FrontPaths gatewayPaths{
        root / "gateway.conf", root / "tls", root / "acme", root / "cover", root / "live"};
    const bazarish::setup::FrontPaths portalPaths{
        root / "portal.conf", root / "tls-portal", root / "acme", root / "cover", root / "live"};
    const auto apply = [&]() {
        return bazarish::setup::frontApply(layout, root / "front.lock", gatewayPaths, portalPaths);
    };
    const auto stateOf = [](const fs::path& state, const bazarish::server::FrontFiles& files) {
        return bazarish::server::frontState(state, files);
    };
    const auto gatewayFront = [&]() { return bazarish::server::gatewayFronts(gatewayState); };
    const auto nameOf = [](const std::vector<FrontSpec>& specs) { return specs.at(0).name; };
    const auto portalFront = [&]() { return stateOf(portalState, bazarish::server::kPortalFront); };
    const fs::path gatewayRequest = gatewayState / bazarish::server::kGatewayFront.request;

    {
        writeProgram(programs / "nginx",
            "mkdir '" + (root / "busy").string() + "' || exit 1\nsleep 0.3\nrmdir '" + (root / "busy").string()
                + "'\n");
        bazarish::writeFileAtomic(gatewayRequest, selfSignedRequest("gw.example.org", kFreePort, "stub"));
        bazarish::writeFileAtomic(portalState / bazarish::server::kPortalFront.request,
            selfSignedRequest("portal.example.org", kOtherFreePort, nullptr));
        std::thread other(apply);
        apply();
        other.join();
        CHECK(gatewayFront().error.empty());
        CHECK(portalFront().at("error") == "");
        CHECK(nameOf(gatewayFront().applied) == "gw.example.org");
        CHECK(portalFront().at("applied").at("name") == "portal.example.org");
        CHECK(bazarish::setup::gatewayAddresses(layout).at(0).address
            == "https://gw.example.org:" + std::to_string(kFreePort));
    }
    {
        const fs::path next = root / "next";
        bazarish::writeFileAtomic(next, selfSignedRequest("next.example.org", kFreePort, "stub"));
        writeProgram(programs / "nginx",
            "test ! -e '" + next.string() + "' || mv '" + next.string() + "' '" + gatewayRequest.string() + "'\n");
        bazarish::writeFileAtomic(gatewayRequest, selfSignedRequest("first.example.org", kFreePort, "stub"));
        apply();
        CHECK(nameOf(gatewayFront().applied) == "first.example.org");
        CHECK(nameOf(*gatewayFront().pending) == "next.example.org");
        apply();
        CHECK(nameOf(gatewayFront().applied) == "next.example.org");
        CHECK(!gatewayFront().pending.has_value());
    }
    {
        const fs::path seen = root / "seen";
        const fs::path taken = gatewayState / bazarish::server::kGatewayFront.taken;
        writeProgram(programs / "nginx", "cp '" + taken.string() + "' '" + seen.string() + "'\n");
        bazarish::writeFileAtomic(taken, selfSignedRequest("cut.example.org", kFreePort, "stub"));
        CHECK(nameOf(*gatewayFront().pending) == "cut.example.org");
        apply();
        CHECK(fs::exists(seen));
        CHECK(nameOf(gatewayFront().applied) == "cut.example.org");
        CHECK(!gatewayFront().pending.has_value());
    }
    {
        writeProgram(programs / "nginx", "exit 0\n");
        CHECK(!bazarish::setup::addGatewayAddress(layout, "https://hand.example", {}).empty());
        const nlohmann::json lan = nlohmann::json::parse(selfSignedRequest("192.168.1.5", kFreePort, "stub"));
        const nlohmann::json name = nlohmann::json::parse(selfSignedRequest("gw.example.org", kFreePort, "stub"));
        const nlohmann::json overlay
            = {{"name", "200:1234::5"}, {"port", kOtherFreePort}, {"tls", "none"}, {"cover", "notfound"}};
        const std::string pinBefore = bazarish::setup::gatewayAddresses(layout).at(0).pin;
        bazarish::writeFileAtomic(gatewayRequest, nlohmann::json::array({name, lan, overlay}).dump());
        apply();
        CHECK(gatewayFront().error.empty());
        CHECK(gatewayFront().applied.size() == 3);
        const std::vector<bazarish::gateway::PublicAddress> listed = bazarish::setup::gatewayAddresses(layout);
        CHECK(listed.size() == 4);
        CHECK(listed.at(0).pin == pinBefore && listed.at(1).pin == pinBefore);
        CHECK(listed.at(2).address == "http://[200:1234::5]:" + std::to_string(kOtherFreePort));
        CHECK(listed.at(2).pin.empty());
        CHECK(listed.at(3).address == "https://hand.example");
        const std::string site = bazarish::readFileText(gatewayPaths.site);
        CHECK(site.find("server_name 192.168.1.5;") < site.find("server_name gw.example.org;"));
        CHECK(site.find("map $http_upgrade") == site.rfind("map $http_upgrade"));

        const nlohmann::json clash = {{"name", "10.0.0.1"}, {"port", kFreePort}, {"tls", "none"}, {"cover", "stub"}};
        bazarish::writeFileAtomic(gatewayRequest, nlohmann::json::array({name, clash}).dump());
        apply();
        CHECK(has(gatewayFront().error, "TLS"));
        CHECK(bazarish::readFileText(gatewayPaths.site) == site);

        bazarish::writeFileAtomic(gatewayRequest, "[]");
        apply();
        CHECK(gatewayFront().applied.empty());
        CHECK(bazarish::setup::gatewayAddresses(layout).size() == 1);
        bazarish::writeFileAtomic(gatewayRequest, selfSignedRequest("cut.example.org", kFreePort, "stub"));
        apply();
    }
    {
        CHECK(fs::exists(portalPaths.site));
        const nlohmann::json asked
            = bazarish::server::frontRequested(portalState, bazarish::server::kPortalFront, {{"remove", true}});
        CHECK(!asked.at("pending").is_null());
        CHECK(apply().contains(bazarish::setup::Kind::eServerService));
        CHECK(portalFront().at("applied").is_null());
        CHECK(portalFront().at("pending").is_null());
        CHECK(portalFront().at("error") == "");
        CHECK(!fs::exists(portalPaths.site));
        const nlohmann::json portal
            = bazarish::setup::configJson(layout, bazarish::setup::Kind::eServerService).at("portal");
        CHECK(portal.at("links").empty() && portal.at("reseeds").empty() && portal.at("listen").is_null());
        bazarish::server::frontRequested(portalState, bazarish::server::kPortalFront,
            nlohmann::json::parse(selfSignedRequest("again.example.org", kOtherFreePort, nullptr)));
        apply();
        CHECK(portalFront().at("applied").at("name") == "again.example.org");
        CHECK(fs::exists(portalPaths.site));
    }
    {
        nlohmann::json config = bazarish::setup::configJson(layout, bazarish::setup::Kind::eGateway);
        config.erase("listen");
        bazarish::writeFileAtomic(
            bazarish::setup::configOf(layout, bazarish::setup::Kind::eGateway), config.dump());
        bazarish::writeFileAtomic(gatewayRequest, selfSignedRequest("mute.example.org", kFreePort, "stub"));
        apply();
        CHECK(has(gatewayFront().error, "listen"));
        CHECK(nameOf(gatewayFront().applied) == "cut.example.org");
        CHECK(!gatewayFront().pending.has_value());
    }
}

void checkTakenPort()
{
    const int holder = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(holder >= 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t length = sizeof(address);
    CHECK(::bind(holder, reinterpret_cast<const sockaddr*>(&address), length) == 0);
    CHECK(::listen(holder, 1) == 0);
    CHECK(::getsockname(holder, reinterpret_cast<sockaddr*>(&address), &length) == 0);
    const int port = ntohs(address.sin_port);
    CHECK(!bazarish::setup::nginxCanListen(AF_INET, port));
    ::close(holder);
    CHECK(bazarish::setup::nginxCanListen(AF_INET, port));
}

}  // namespace

int main()
try {
    const FrontSpec stub{"gw.example.org", 443, FrontTls::eSelfSigned, FrontCover::eStub, {}};
    const std::string stubSite = bazarish::setup::nginxSite({{stub, kCertificate}}, kBasePath, kGateway, kPaths);
    CHECK(has(stubSite, "listen 443 ssl;"));
    CHECK(has(stubSite, "location = /0011aabb {"));
    CHECK(has(stubSite, "proxy_pass http://127.0.0.1:8440;"));
    CHECK(has(stubSite, "root /usr/share/bazarish-gateway/cover;"));
    CHECK(has(stubSite, "ssl_certificate /etc/bazarish/front/front.crt;"));
    CHECK(!has(stubSite, "listen 80;"));
    CHECK(has(stubSite, "access_log off;"));
    CHECK(has(stubSite, "error_log /var/log/nginx/error.log crit;"));

    const FrontSpec encrypted{
        "gw.example.org", kOtherPort, FrontTls::eLetsEncrypt, FrontCover::eProxy, "https://example.com/"};
    const std::string encryptedSite
        = bazarish::setup::nginxSite({{encrypted, kCertificate}}, kBasePath, kGateway, kPaths);
    CHECK(has(encryptedSite, "listen 80;"));
    const bool ipv6 = fs::exists("/proc/net/if_inet6");
    CHECK(has(encryptedSite, "listen [::]:80;") == ipv6);
    CHECK(has(encryptedSite, "listen [::]:8443 ssl;") == ipv6);
    CHECK(has(encryptedSite, "root /var/lib/bazarish-front/acme;"));
    CHECK(has(encryptedSite, "return 301 https://gw.example.org:8443$request_uri;"));
    CHECK(has(encryptedSite, "proxy_pass https://example.com/;"));

    const FrontSpec hidden{"203.0.113.7", 443, FrontTls::eSelfSigned, FrontCover::eNotFound, {}};
    const std::string hiddenSite = bazarish::setup::nginxSite({{hidden, kCertificate}}, kBasePath, kGateway, kPaths);
    CHECK(has(hiddenSite, "return 404;"));
    CHECK(has(hiddenSite, "listen 443 ssl;"));
    CHECK(!has(hiddenSite, "[::]"));

    const FrontSpec overlay{"200:1234::5", 8765, FrontTls::eNone, FrontCover::eStub, {}};
    const std::string overlaySite = bazarish::setup::nginxSite({{overlay, std::nullopt}}, kBasePath, kGateway, kPaths);
    CHECK(has(overlaySite, "listen [::]:8765;"));
    CHECK(!has(overlaySite, "listen 8765;"));
    CHECK(!has(overlaySite, "ssl"));
    CHECK(has(overlaySite, "proxy_pass http://127.0.0.1:8440;"));
    CHECK_THROWS(bazarish::setup::nginxSite({{overlay, kCertificate}}, kBasePath, kGateway, kPaths));
    CHECK_THROWS(bazarish::setup::nginxSite({{stub, std::nullopt}}, kBasePath, kGateway, kPaths));
    CHECK(has(bazarish::setup::nginxSite({{stub, kCertificate}}, kBasePath, "[::1]:8440", kPaths),
        "proxy_pass http://[::1]:8440;"));

    const FrontSpec portal{"portal.example.org", 443, FrontTls::eLetsEncrypt, std::nullopt, {}};
    const std::string portalSite = bazarish::setup::portalSite(portal, "127.0.0.1:8422", kCertificate, kPaths);
    CHECK(has(portalSite, "listen 443 ssl;"));
    CHECK(has(portalSite, "location / {\n        proxy_pass http://127.0.0.1:8422;"));
    CHECK(has(portalSite, "root /var/lib/bazarish-front/acme;"));
    CHECK(!has(portalSite, "cover"));
    CHECK_THROWS(bazarish::setup::portalSite(portal, "127.0.0.1:8422", std::nullopt, kPaths));
    CHECK_THROWS(bazarish::setup::portalSite(portal, "127.0.0.1:8422;\n}\nserver { root /", kCertificate, kPaths));
    CHECK_THROWS(bazarish::setup::nginxSite({{stub, kCertificate}}, "/x { return 200; } location /y", kGateway, kPaths));
    for (const char* const wrong : {"/", "/secret", "/0011AABB", "/0011aabb/", "0011aabb", "/00:11"}) {
        CHECK_THROWS(bazarish::setup::nginxSite({{stub, kCertificate}}, wrong, kGateway, kPaths));
    }
    CHECK_THROWS(bazarish::setup::nginxSite({{stub, kCertificate}}, kBasePath, "127.0.0.1:8440; include /etc", kPaths));
    CHECK_THROWS(bazarish::server::frontSpecFrom(
        nlohmann::json{{"name", std::string("203.0.113.7\0;\n}", 15)}, {"port", 443}, {"tls", "selfsigned"}},
        bazarish::server::FrontRole::eGateway));

    checkTakenPort();

    const testutil::ScratchDir scratch("front");
    checkRequests(scratch.path() / "requests");
    {
        bazarish::setup::FrontPaths paths = kPaths;
        paths.letsEncryptLive = scratch.path() / "letsencrypt/live";
        const fs::path renewal = scratch.path() / "letsencrypt/renewal/gw.example.org.conf";
        fs::create_directories(renewal.parent_path());
        CHECK(bazarish::setup::certbotName(paths, "gw.example.org") == "gw.example.org");
        bazarish::writeFileAtomic(renewal, "webroot_path = " + paths.acmeRoot.string() + ",\n");
        CHECK(bazarish::setup::certbotName(paths, "gw.example.org") == "gw.example.org");
        bazarish::writeFileAtomic(renewal, "authenticator = nginx\n");
        CHECK(bazarish::setup::certbotName(paths, "gw.example.org") == "bazarish-gw.example.org");
    }
    const bazarish::setup::FrontCertificate named = bazarish::setup::frontSelfSigned(scratch.path() / "dns", stub);
    CHECK(namesSubject(named.certificate, "gw.example.org"));
    CHECK((fs::status(named.key).permissions() & fs::perms::others_read) == fs::perms::none);
    const std::string pin = bazarish::tls::pinOfCertificate(named.certificate);
    const std::string before = bazarish::readFileText(named.certificate);
    const bazarish::setup::FrontCertificate again = bazarish::setup::frontSelfSigned(scratch.path() / "dns", hidden);
    CHECK(bazarish::readFileText(named.certificate) == before);
    CHECK(namesSubject(again.certificate, "203.0.113.7"));
    CHECK(bazarish::tls::pinOfCertificate(again.certificate) == pin);
    bazarish::writeFileAtomic(named.key, "not a key");
    CHECK_THROWS(bazarish::setup::frontSelfSigned(scratch.path() / "dns", stub));
    CHECK(again.certificate != named.certificate);
    const bazarish::setup::FrontCertificate byIp = bazarish::setup::frontSelfSigned(scratch.path() / "ip", hidden);
    CHECK(namesSubject(byIp.certificate, "203.0.113.7"));
    CHECK(!namesSubject(byIp.certificate, "gw.example.org"));

    {
        const bazarish::setup::Layout layout{
            scratch.path() / "etc", scratch.path() / "state", "/assets/panel", "/assets/portal", ""};
        CHECK(!bazarish::setup::init(layout, bazarish::setup::Kind::eGateway).empty());
        const bazarish::setup::FrontPaths paths{scratch.path() / "site.conf", scratch.path() / "tls",
            scratch.path() / "acme", scratch.path() / "cover", scratch.path() / "live"};
        CHECK(bazarish::setup::frontApply(layout, scratch.path() / "front.lock", paths, paths).empty());
        const nlohmann::json kept = bazarish::setup::configJson(layout, bazarish::setup::Kind::eGateway);
        const auto stateAt = [&layout, &kept](const std::string& state) {
            nlohmann::json moved = kept;
            moved["state"] = state;
            bazarish::writeFileAtomic(
                bazarish::setup::configOf(layout, bazarish::setup::Kind::eGateway), moved.dump());
        };
        for (const std::string& wrong : {std::string("state/gateway"), (scratch.path() / "elsewhere").string(),
                 (scratch.path() / "state" / ".." / "elsewhere").string(), (scratch.path() / "state").string()}) {
            stateAt(wrong);
            CHECK_THROWS(bazarish::setup::frontApply(layout, scratch.path() / "front.lock", paths, paths));
        }
        stateAt(kept.at("state").get<std::string>());
        CHECK(bazarish::setup::frontApply(layout, scratch.path() / "front.lock", paths, paths).empty());
        const fs::path request
            = fs::path(kept.at("state").get<std::string>()) / bazarish::server::kGatewayFront.request;
        fs::create_directories(request.parent_path());
        int applied = 0;
        CHECK_THROWS(bazarish::setup::frontWatch(layout, [&applied, &request]() {
            ++applied;
            if (applied == 2) {
                throw std::runtime_error("seen");
            }
            bazarish::writeFileAtomic(request, "{}");
        }));
        CHECK(applied == 2);
    }

    std::printf("TestFront: all checks passed\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
