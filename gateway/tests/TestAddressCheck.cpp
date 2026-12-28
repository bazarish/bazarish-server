// Bazarish project (c) 2026
#include "Gateway.hpp"

#include "TestRouter.hpp"
#include "TestUtil.hpp"

#include <FrontFiles.hpp>

#include <bazarish/ConfigFile.hpp>
#include <bazarish/HttpServer.hpp>
#include <bazarish/JsonRead.hpp>
#include <bazarish/PrivateFile.hpp>
#include <bazarish/Tls.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ssl.hpp>

#include <array>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <string>
#include <thread>

using namespace bazarish;
using namespace bazarish::gateway;

namespace {

constexpr const char* kPath = "/9d1c4b7e2f60";
constexpr int kNobodyPort = 1;
constexpr int kNotFound = 404;

std::string local(const int port)
{
    return "http://127.0.0.1:" + std::to_string(port);
}

nlohmann::json rowOf(const nlohmann::json& report, const std::string& address)
{
    for (const nlohmann::json& row : report.at("addresses")) {
        if (row.at("address") == address) {
            return row;
        }
    }
    return nullptr;
}

std::string stateOf(const Gateway& gateway, const std::string& address)
{
    const nlohmann::json check = rowOf(gateway.addressesReport(), address).at("check");
    return check.is_null() ? std::string() : check.at("state").get<std::string>();
}

// Takes one TLS connection and carries it to the gateway, as nginx does.
class TlsFront {
public:
    TlsFront(const tls::Credential& credential, const int gatewayPort)
        : context_(boost::asio::ssl::context::tls_server)
        , acceptor_(loop_, {boost::asio::ip::make_address("127.0.0.1"), 0})
    {
        context_.use_certificate_chain_file(credential.certificate.string());
        context_.use_private_key_file(credential.key.string(), boost::asio::ssl::context::pem);
        thread_ = std::thread([this, gatewayPort]() { serve(gatewayPort); });
    }
    ~TlsFront() { thread_.join(); }
    TlsFront(const TlsFront&) = delete;
    TlsFront& operator=(const TlsFront&) = delete;

    int port() const { return acceptor_.local_endpoint().port(); }

private:
    void serve(const int gatewayPort)
    {
        boost::asio::ssl::stream<boost::asio::ip::tcp::socket> client(loop_, context_);
        acceptor_.accept(client.next_layer());
        boost::system::error_code error;
        client.handshake(boost::asio::ssl::stream_base::server, error);
        if (error) {
            return;
        }
        std::array<char, 4096> piece{};
        const std::size_t head = client.read_some(boost::asio::buffer(piece), error);
        if (error) {
            return;
        }
        boost::asio::ip::tcp::socket gateway(loop_);
        gateway.connect({boost::asio::ip::make_address("127.0.0.1"), static_cast<std::uint16_t>(gatewayPort)});
        boost::asio::write(gateway, boost::asio::buffer(piece.data(), head));
        std::thread farewell([&client, &gateway]() {
            boost::system::error_code ignored;
            client.next_layer().wait(boost::asio::socket_base::wait_read, ignored);
            gateway.shutdown(boost::asio::socket_base::shutdown_both, ignored);
        });
        while (!error) {
            const std::size_t got = gateway.read_some(boost::asio::buffer(piece), error);
            if (got > 0) {
                boost::asio::write(client, boost::asio::buffer(piece.data(), got), error);
            }
        }
        farewell.join();
    }

    boost::asio::io_context loop_;
    boost::asio::ssl::context context_;
    boost::asio::ip::tcp::acceptor acceptor_;
    std::thread thread_;
};

struct Host {
    Host(const std::filesystem::path& root, i2p::Router& router)
        : config(root / "gateway.json")
        , gateway(written(root, config), router, OpsControl{config, {}})
        , port(gateway.start())
    {
        CHECK(port > 0);
    }

    static Settings written(const std::filesystem::path& root, const std::filesystem::path& config)
    {
        std::filesystem::create_directories(root / "state");
        const nlohmann::json document = {{"basePath", kPath}, {"state", (root / "state").string()}};
        writeFileAtomic(config, document.dump());
        Settings settings = Settings::from(ConfigView(document));
        settings.streamPool = settings.callPool = settings.watchPool = settings.torrentPool = 0;
        return settings;
    }

    std::filesystem::path config;
    Gateway gateway;
    int port;
};

}  // namespace

int main()
try {
    const testutil::ScratchDir scratch("gateway-address-check");
    i2p::Router router(i2p::offlineRouter(scratch.path() / "i2p"));
    Host ours(scratch.path() / "ours", router);
    Host other(scratch.path() / "other", router);
    Gateway& gateway = ours.gateway;

    CHECK(gateway.addressesReport().at("addresses").empty());
    const std::string here = local(ours.port);
    const std::string there = local(other.port);
    const std::string nowhere = local(kNobodyPort);
    for (const std::string& address : {here, there, nowhere}) {
        gateway.changeAddresses({{"add", {{"address", address}}}});
    }
    CHECK(gateway.addressesReport().at("addresses").size() == 3);
    CHECK(rowOf(gateway.addressesReport(), here).at("front").is_null());
    CHECK(rowOf(gateway.addressesReport(), here).at("link").get<std::string>().find(here + kPath) != std::string::npos);
    CHECK_THROWS(gateway.changeAddresses({{"add", {{"address", here}}}}));
    CHECK_THROWS(gateway.changeAddresses({{"add", {{"address", "http://127.0.0.1/path"}}}}));
    CHECK_THROWS(gateway.changeAddresses({{"add", {{"address", ""}}}}));
    CHECK_THROWS(gateway.changeAddresses({{"remove", "http://absent.example"}}));
    CHECK_THROWS(gateway.changeAddresses(nlohmann::json::object()));

    CHECK(stateOf(gateway, here).empty());
    gateway.changeAddresses({{"check", true}});
    CHECK(testutil::waitFor([&]() {
        return stateOf(gateway, here) != "running" && stateOf(gateway, there) != "running"
            && stateOf(gateway, nowhere) != "running";
    }));
    CHECK(stateOf(gateway, here) == "answers");
    CHECK(stateOf(gateway, there) == "stranger");
    CHECK(stateOf(gateway, nowhere) == "silent");
    CHECK(!rowOf(gateway.addressesReport(), nowhere).at("check").at("error").get<std::string>().empty());

    http::Server::Options plainOptions;
    plainOptions.host = "127.0.0.1";
    http::Server plain(plainOptions);
    plain.route(http::kAnyMethod, "*", [](const http::Request&) {
        http::Response response;
        response.status = kNotFound;
        return response;
    });
    const std::string elsewhere = local(plain.start());
    const tls::Credential credential = tls::selfSigned(scratch.path() / "front");
    const auto checkedOver = [&](const std::string& pin) {
        const TlsFront front(credential, ours.port);
        const std::string address = "https://127.0.0.1:" + std::to_string(front.port());
        ConfigFile(ours.config).set({"publicAddresses"},
            nlohmann::json::array({{{"address", address}, {"pin", pin}}, {{"address", elsewhere}, {"pin", ""}}}));
        gateway.changeAddresses({{"check", true}});
        CHECK(testutil::waitFor([&]() {
            return stateOf(gateway, address) != "running" && stateOf(gateway, elsewhere) != "running";
        }));
        CHECK(stateOf(gateway, elsewhere) == "stranger");
        return stateOf(gateway, address);
    };
    CHECK(checkedOver(credential.pin) == "answers");
    CHECK(checkedOver({}) == "answers");
    CHECK(checkedOver(std::string(64, 'a')) == "stranger");
    plain.stop();
    ConfigFile(ours.config).set({"publicAddresses"},
        nlohmann::json::array({{{"address", here}, {"pin", ""}}, {{"address", there}, {"pin", ""}},
            {{"address", nowhere}, {"pin", ""}}}));

    gateway.changeAddresses({{"remove", there}});
    CHECK(gateway.addressesReport().at("addresses").size() == 2);

    const std::filesystem::path state = scratch.path() / "ours" / "state";
    const auto asked = [&state]() {
        return parseJson(readFileText(state / server::kGatewayFront.request));
    };
    const nlohmann::json first
        = {{"name", "gw.example.org"}, {"port", 443}, {"tls", "letsencrypt"}, {"cover", "stub"}};
    const nlohmann::json second = {{"name", "200:1234::5"}, {"port", 8765}, {"tls", "none"}, {"cover", "stub"}};
    CHECK(gateway.changeAddresses({{"add", first}}).at("pending") == true);
    gateway.changeAddresses({{"add", second}});
    CHECK(asked() == nlohmann::json::array({first, second}));
    CHECK_THROWS(gateway.changeAddresses({{"add", first}}));
    CHECK(asked().size() == 2);
    gateway.changeAddresses({{"remove", "https://gw.example.org"}});
    CHECK(asked() == nlohmann::json::array({second}));

    gateway.changeAddresses({{"check", true}});
    gateway.stop();
    other.gateway.stop();
    std::printf("TestAddressCheck: all checks passed\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
