// Bazarish project (c) 2026
#include "Config.hpp"
#include "HttpApi.hpp"
#include "PanelSettings.hpp"
#include <CommandLine.hpp>

#include <BuildVersion.hpp>
#include <QrText.hpp>
#include <Restart.hpp>
#include <ServiceReady.hpp>
#include <StateIdentity.hpp>

#include <bazarish/Crypto.hpp>
#include <bazarish/HttpClient.hpp>
#include <bazarish/JsonRead.hpp>
#include <bazarish/PrivateFile.hpp>
#include <bazarish/I2p.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/Tls.hpp>

#include <cstdio>
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>

namespace {

namespace fs = std::filesystem;

constexpr char kInviteFlag[] = "--invite";
constexpr int kInviteArgc = 4;
constexpr int kHttpOk = 200;
constexpr int kSecondsPerMinute = 60;

void printUsage()
{
    std::printf(
        "bazarish-admin-panel %s\n"
        "Usage: bazarish-admin-panel --config <path>\n"
        "       bazarish-admin-panel --version\n"
        "\n"
        "Monitors and manages Bazarish services from one web interface. The panel\n"
        "signs every service call with its own identity (kept in <state>); put the\n"
        "printed fingerprint in each service's \"operators\" list. Sign in by signing\n"
        "the panel's challenge in your client; only an admin identity named in the\n"
        "config may sign in, and no backend needs to be online to log in.\n"
        "\n"
        "--invite asks the running panel for a one-time link that makes the\n"
        "account opening it in the Bazarish app an administrator of this panel.\n",
        bazarish::kBuildVersion);
}

int printInvite(const bazarish::admin::Config& config)
{
    const std::string token
        = bazarish::readFileText(fs::path(config.stateDir) / bazarish::admin::kLocalTokenFile);
    bazarish::http::ClientRequest request;
    request.method = "POST";
    request.target = bazarish::admin::kLocalInvitePath;
    request.headers[bazarish::admin::kLocalHeader] = token;
    request.contentType = "application/json";
    request.body = "{}";
    const bazarish::http::ClientResponse answer
        = bazarish::http::request(config.listenHost, config.listenPort, request, {});
    if (answer.status != kHttpOk) {
        std::fprintf(stderr, "the panel did not make an invite: %s %s\n", answer.error.c_str(), answer.body.c_str());
        return 1;
    }
    const std::string link = bazarish::parseJson(answer.body).at("link").get<std::string>();
    std::printf("%s\n%s\n", bazarish::server::qrText(link).c_str(), link.c_str());
    std::printf("\nOpen it in the Bazarish app (account settings, My servers) within %d minutes:\n"
                "the account that opens it administers this server. It works once.\n",
        static_cast<int>(bazarish::admin::kAdminInviteSeconds / kSecondsPerMinute));
    return 0;
}

}  // namespace

int main(const int argc, const char** argv)
{
    using namespace bazarish::admin;

    const bool invite = argc == kInviteArgc && std::string_view(argv[kInviteArgc - 1]) == kInviteFlag;
    const std::variant<std::filesystem::path, int> argument = bazarish::server::configArgument(
        invite ? argc - 1 : argc, argv, std::string("bazarish-admin-panel ") + bazarish::kBuildVersion, printUsage);
    if (const int* const status = std::get_if<int>(&argument)) {
        return *status;
    }
    const std::filesystem::path configPath = std::get<std::filesystem::path>(argument);

    Config config;
    try {
        config = Config::fromFile(configPath.string());
    } catch (const std::exception& error) {
        std::fprintf(stderr, "config: %s\n", error.what());
        return 2;
    }
    if (config.stateDir.empty() || config.assetsDir.empty()) {
        std::fprintf(stderr, "config: \"state\" and \"assets\" are required\n");
        return 2;
    }
    if (invite) {
        try {
            return printInvite(config);
        } catch (const std::exception& error) {
            std::fprintf(stderr, "invite: %s\n", error.what());
            return 1;
        }
    }

    fs::create_directories(config.stateDir);
    bazarish::i2p::RouterConfig routerConfig;
    routerConfig.dataDir = fs::path(config.stateDir) / "i2p";
    routerConfig.role = bazarish::i2p::Role::eClient;
    routerConfig.reseedUrls = config.reseedUrls;
    if (!config.samHost.empty()) {
        routerConfig.backend = bazarish::i2p::Backend::eSam;
        routerConfig.samHost = config.samHost;
        routerConfig.samControlPort = config.samPort;
    }
    const bazarish::i2p::Privacy privacy = config.privacy;
    const bazarish::Identity identity
        = bazarish::server::loadOrCreateIdentity(config.stateDir);
    const std::string host = config.listenHost;
    const int port = config.listenPort;

    HttpApiOptions options;
    options.version = bazarish::kBuildVersion;
    options.assetsDirectory = config.assetsDir;
    const bool unclaimed = config.admins.empty();
    const bazarish::tls::Credential credential = bazarish::tls::selfSigned(config.stateDir);
    const auto settings
        = std::make_shared<PanelSettings>(fs::path(configPath), std::move(config));
    const auto restartHook = std::make_shared<std::function<void()>>();
    options.requestRestart = [restartHook]() {
        if (*restartHook) {
            (*restartHook)();
        }
    };
    std::optional<HttpApi> api;
    try {
        api.emplace(settings, identity, credential, options);
    } catch (const std::exception& error) {
        std::fprintf(stderr, "panel not started: %s\n", error.what());
        return 2;
    }

    std::printf("bazarish-admin-panel %s\n", bazarish::kBuildVersion);
    std::printf("panel operator fingerprint: %s\n", identity.fingerprint().c_str());
    std::printf("put this fingerprint in each service's \"operators\" list\n");
    std::printf("panel socket pin: %s\n", credential.pin.c_str());
    std::printf("put this pin in each service's \"opsClients\" list\n");
    std::printf("listening on %s:%d\n", host.c_str(), port);
    std::fflush(stdout);
    if (unclaimed) {
        bazarish::log::warn("no administrator yet: open http://{}:{}/setup and sign in with the token"
                            " from manage.token in the state directory",
            host, port);
    }

    bazarish::RestartSwitch restart([&api]() { api->stop(); });
    *restartHook = [&restart]() { restart.request(); };

    bazarish::i2p::Router router(routerConfig);
    router.start();
    bazarish::log::info("router {} starting", bazarish::i2p::routerVersion());
    api->publish(router, privacy, api->bindManage());
    if (api->bind(host, port) <= 0) {
        if (restart.requested()) {
            return bazarish::kRestartExitCode;
        }
        std::fprintf(stderr, "failed to listen on %s:%d\n", host.c_str(), port);
        return 1;
    }
    bazarish::announceReady();
    api->wait();
    router.stop();
    return restart.requested() ? bazarish::kRestartExitCode : 0;
}
