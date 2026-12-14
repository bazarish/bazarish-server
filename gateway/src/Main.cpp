// Bazarish project (c) 2026
#include "Gateway.hpp"
#include "Manage.hpp"
#include "Settings.hpp"
#include <CommandLine.hpp>
#include <LogRing.hpp>

#include <BuildVersion.hpp>
#include <Restart.hpp>

#include <QrText.hpp>
#include <ServiceReady.hpp>

#include <bazarish/ConfigFile.hpp>
#include <bazarish/HttpClient.hpp>
#include <bazarish/I2p.hpp>
#include <bazarish/JsonRead.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/PrivateFile.hpp>

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <string>
#include <string_view>
#include <system_error>
#include <variant>

namespace {

constexpr std::chrono::seconds kRouterWarmup{120};
constexpr char kInviteFlag[] = "--invite";
constexpr char kWebDirectory[] = "web";
constexpr int kInviteArgc = 4;
constexpr int kHttpOk = 200;
constexpr int kSecondsPerMinute = 60;

void printUsage()
{
    std::printf("bazarish-gateway %s\n"
                "Usage: bazarish-gateway --config <path>\n"
                "       bazarish-gateway --config <path> --invite\n"
                "       bazarish-gateway --version\n"
                "\n"
                "Runs an I2P router for clients that do not run one. A client\n"
                "reaches it over one WebSocket per flow at a secret path, in a\n"
                "channel sealed to this gateway's key; everything else on this\n"
                "listener is a 404 from one template.\n"
                "\n"
                "\"basePath\" is mandatory and has no default: a gateway that came\n"
                "up without it would be one anybody could walk into. The key and\n"
                "its fingerprint live in \"state\". TLS, the public address and\n"
                "the cover site belong to the front this listens behind.\n"
                "\"operators\" names who may use \"opsListen\": health, settings\n"
                "and restart. The README has the rest.\n"
                "\n"
                "--invite asks the running gateway for a one-time link that makes\n"
                "the account opening it in the Bazarish app this gateway's\n"
                "administrator.\n",
        bazarish::kBuildVersion);
}

std::filesystem::path webDirectory(const char* const argv0)
{
    std::error_code failure;
    const std::filesystem::path self = std::filesystem::weakly_canonical(argv0, failure);
    if (!failure && self.has_parent_path()) {
        const std::filesystem::path beside = self.parent_path() / kWebDirectory;
        if (std::filesystem::is_directory(beside, failure)) {
            return beside;
        }
    }
    return std::filesystem::current_path() / kWebDirectory;
}

int printInvite(const bazarish::gateway::Settings& settings)
{
    if (!settings.webPort.has_value()) {
        std::fprintf(stderr, "this gateway has no \"webListen\" to ask for an invite\n");
        return 1;
    }
    const std::string token = bazarish::readFileText(settings.stateDir / bazarish::gateway::kLocalTokenFile);
    bazarish::http::ClientRequest request;
    request.method = "POST";
    request.target = "/ui/admin/invite";
    request.headers[bazarish::gateway::kLocalHeader] = token;
    request.contentType = "application/json";
    request.body = "{}";
    const bazarish::http::ClientResponse answer
        = bazarish::http::request(settings.webHost, *settings.webPort, request, {});
    if (answer.status != kHttpOk) {
        std::fprintf(stderr, "the gateway did not make an invite: %s %s\n", answer.error.c_str(),
            answer.body.c_str());
        return 1;
    }
    const std::string link = bazarish::parseJson(answer.body).at("link").get<std::string>();
    std::printf("%s\n%s\n", bazarish::server::qrText(link).c_str(), link.c_str());
    std::printf("\nOpen it in the Bazarish app (Settings, External gateway, Add your own server)\n"
                "within %d minutes: the account that opens it administers this gateway.\n"
                "It works once.\n",
        static_cast<int>(bazarish::gateway::kAdminInviteSeconds / kSecondsPerMinute));
    return 0;
}

}  // namespace

int main(const int argc, const char** argv)
{
    const bool invite = argc == kInviteArgc && std::string_view(argv[kInviteArgc - 1]) == kInviteFlag;
    const std::variant<std::filesystem::path, int> argument = bazarish::server::configArgument(
        invite ? argc - 1 : argc, argv, std::string("bazarish-gateway ") + bazarish::kBuildVersion, printUsage);
    if (const int* const status = std::get_if<int>(&argument)) {
        return *status;
    }
    const std::filesystem::path configPath = std::get<std::filesystem::path>(argument);

    bazarish::gateway::Settings settings;
    try {
        const bazarish::ConfigView config(
            bazarish::ConfigFile(configPath).read());
        settings = bazarish::gateway::Settings::from(config);
    } catch (const std::exception& error) {
        std::fprintf(stderr, "config: %s\n", error.what());
        return 2;
    }
    if (invite) {
        try {
            return printInvite(settings);
        } catch (const std::exception& error) {
            std::fprintf(stderr, "invite: %s\n", error.what());
            return 1;
        }
    }

    bazarish::log::setComponent("gateway");
    bazarish::log::setLevel(settings.logLevel);
    bazarish::i2p::setI2pLogLevel(settings.i2pLogLevel);
    const auto logRing = std::make_shared<bazarish::server::LogRing>();
    const bazarish::server::LogCapture logCapture(logRing);

    bazarish::StopGate stopped;
    const bazarish::SignalWaiter signalWaiter([&stopped]() { stopped.stop(); });

    std::filesystem::create_directories(settings.stateDir);
    bazarish::i2p::RouterConfig routerConfig;
    routerConfig.dataDir = settings.stateDir / "i2p";
    routerConfig.role = bazarish::i2p::Role::eClient;
    routerConfig.reseedUrls = settings.reseedUrls;

    bazarish::i2p::Router router(routerConfig);
    router.start();
    bazarish::log::info("router {} starting", bazarish::i2p::routerVersion());

    bazarish::RestartSwitch restart([&stopped]() { stopped.stop(); });
    bazarish::gateway::Gateway gateway(settings, router,
        bazarish::gateway::OpsControl{
            configPath, [&restart]() { restart.request(); }, logRing});
    const int port = gateway.start();
    bazarish::gateway::Manage manage(
        bazarish::gateway::Manage::Options{
            configPath, settings.stateDir, settings.admin, webDirectory(argv[0]), settings.webHost, settings.webPort},
        bazarish::gateway::ManageHooks{
            [&gateway]() {
                nlohmann::json status = gateway.statusReport();
                status["router"] = gateway.routerReport();
                return status;
            },
            [&gateway]() { return gateway.settingsReport(); },
            [&gateway](const nlohmann::json& body) { return gateway.changeSettings(body); },
            [&gateway]() { gateway.restartNow(); },
            [&gateway]() { return gateway.clientLinkNow(); }},
        logRing);
    manage.start();
    manage.publish(router, settings.tunnelPrivacy);
    bazarish::announceReady();
    std::printf("bazarish-gateway %s listening on %s:%d\n", bazarish::kBuildVersion, settings.listenHost.c_str(),
        port);
    std::fflush(stdout);

    if (!stopped.waitFor(kRouterWarmup)) {
        if (router.ready()) {
            bazarish::log::info("the router has tunnels");
        } else {
            bazarish::log::warn("the router still has no tunnels");
        }
        stopped.wait();
    }

    bazarish::log::info("stopping");
    manage.stop();
    gateway.stop();
    router.stop();
    return restart.requested() ? bazarish::kRestartExitCode : 0;
}
