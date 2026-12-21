// Bazarish project (c) 2026
#include "HttpApi.hpp"
#include "PanelSettings.hpp"
#include "TestUtil.hpp"

#include <bazarish/Crypto.hpp>
#include <bazarish/Tls.hpp>
#include <bazarish/HttpClient.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/Portal.hpp>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <thread>

using namespace bazarish;
using namespace bazarish::admin;

namespace {

namespace http = bazarish::http;

constexpr int kMisdirected = 421;

std::string formEncoded(const std::string& text)
{
    std::string out;
    for (const unsigned char c : text) {
        if (c == '+') {
            out += "%2B";
        } else if (c == '/') {
            out += "%2F";
        } else if (c == '=') {
            out += "%3D";
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

}  // namespace

int main()
try {
    bazarish::log::setLevel(bazarish::log::Level::eError);
    const testutil::ScratchDir rootScratch("loginpage-test");
    const std::filesystem::path& root = rootScratch.path();
    const std::filesystem::path configPath = root / "admin-panel.json";
    { std::ofstream(configPath) << "{}\n"; }

    Config initial;
    initial.admins = {"jmqwewpdvbdns4x7ojmdxtznznkit6dhdt3ftaozjmkjb2cnmexq"};
    initial.consumer
        = service::LoginConsumer{"Bazarish admin panel",
            {"http://127.0.0.1", "https://Panel.Example:8443/admin"}, "Administrator"};
    const auto settings = std::make_shared<PanelSettings>(configPath, initial);
    const Identity identity = Identity::generate();

    HttpApiOptions options;
    options.version = "test";
    options.assetsDirectory = std::filesystem::path(BAZARISH_PANEL_WEB_DIR);
    const testutil::ScratchDir certificateScratch("login-page-test");
    const std::filesystem::path& certificateDir = certificateScratch.path();
    const bazarish::tls::Credential credential = bazarish::tls::selfSigned(certificateDir);
    HttpApi api(settings, identity, credential, options);
    const int port = api.bind("127.0.0.1", 0);
    CHECK(port > 0);
    std::thread serverThread([&api]() { api.wait(); });

    const std::string payload = R"("<script>alert(document.domain)</script>)";
    const std::string challenge = service::encodeLoginChallenge(payload);
    http::ClientRequest request;
    request.method = "POST";
    request.target = "/login";
    request.contentType = "application/x-www-form-urlencoded";
    request.body = "challenge=" + formEncoded(challenge) + "&blob=x";
    const http::ClientResponse refused = http::request("127.0.0.1", port, request, {});

    CHECK(refused.status == 401);
    CHECK(refused.body.find("is-error") != std::string::npos);
    CHECK(refused.body.find("<script>alert") == std::string::npos);
    CHECK(refused.body.find("&lt;script&gt;") != std::string::npos);

    const auto statusFor = [port](const std::string& host) {
        http::ClientRequest asked;
        asked.method = "GET";
        asked.target = "/login";
        asked.headers = {{"Host", host}};
        return http::request("127.0.0.1", port, asked, {}).status;
    };
    CHECK(statusFor("127.0.0.1:" + std::to_string(port)) != kMisdirected);
    CHECK(statusFor("localhost") != kMisdirected);
    CHECK(statusFor("panel.example") != kMisdirected);
    CHECK(statusFor("rebound.example") == kMisdirected);
    CHECK(statusFor("rebound.example:" + std::to_string(port)) == kMisdirected);

    api.stop();
    serverThread.join();
    std::printf("TestLoginPage OK\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
