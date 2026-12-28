// Bazarish project (c) 2026
#include "Front.hpp"
#include "Setup.hpp"

#include <ServicePorts.hpp>

#include <bazarish/Tls.hpp>

#include <sys/wait.h>

#include <cstdio>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <stdexcept>
#include <optional>
#include <string>
#include <vector>

namespace {

namespace fs = std::filesystem;
namespace setup = bazarish::setup;

constexpr const char* kConfigDir = "/etc/bazarish";
constexpr const char* kStateDir = "/var/lib/bazarish";
constexpr const char* kPanelAssets = "/usr/share/bazarish-admin-panel/web";
constexpr const char* kPortalAssets = "/usr/share/bazarish-server-service/portal";
constexpr const char* kSystemdRunning = "/run/systemd/system";
constexpr const char* kOpenRcRunning = "/run/openrc";
constexpr const char* kOpenRcBootLevel = "/etc/runlevels/default/";
constexpr const char* kServiceUser = "bazarish";
constexpr int kNotReady = 1;
constexpr const char* kGatewayProgram = "/usr/libexec/bazarish-gateway/bazarish-gateway";
constexpr const char* kPanelProgram = "/usr/libexec/bazarish-admin-panel/bazarish-admin-panel";
constexpr const char* kFrontSite = "bazarish-gateway.conf";
constexpr const char* kPortalSite = "bazarish-portal.conf";
constexpr const char* kNginxSites = "/etc/nginx/conf.d";
// Alpine reads conf.d outside the http block and its sites from here.
constexpr const char* kAlpineNginxSites = "/etc/nginx/http.d";
constexpr const char* kAcmeRoot = "/var/lib/bazarish-front/acme";
constexpr const char* kCoverRoot = "/usr/share/bazarish-gateway/cover";
constexpr const char* kFrontLock = "/run/bazarish-front.lock";
constexpr const char* kLetsEncryptLive = "/etc/letsencrypt/live";
constexpr int kFailed = 1;
constexpr int kUsage = 2;
constexpr int kJsonIndent = 2;

void printUsage()
{
    std::printf(
        "Usage: bazarish-setup init <service>\n"
        "       bazarish-setup ready <service>\n"
        "       bazarish-setup waiting\n"
        "       bazarish-setup status [--json]\n"
        "       bazarish-setup token <service>\n"
        "       bazarish-setup join <token>\n"
        "       bazarish-setup listen <service> <address>\n"
        "       bazarish-setup gateway-link [<public address> [<certificate>]]\n"
        "       bazarish-setup gateway-invite\n"
        "       bazarish-setup gateway-admin-reset\n"
        "       bazarish-setup invite\n"
        "       bazarish-setup panel-invite\n"
        "       bazarish-setup panel-admin-reset\n"
        "       bazarish-setup front-apply\n"
        "       bazarish-setup front-watch\n"
        "\n"
        "<service> is server-core, server-service, facade, admin-panel or gateway.\n"
        "\n"
        "init          writes the service's config and keys under %s and %s,\n"
        "              once, and links it with the services already on this host.\n"
        "ready         exits 0 when the service has every link it needs to start.\n"
        "waiting       says what each service here still waits for, and how to give it.\n"
        "status        what is installed here: its sockets, keys and links.\n"
        "token         one line with what another host needs of this service: where\n"
        "              to reach it and the key it presents.\n"
        "join          links the services on this host with the one a token names.\n"
        "listen        moves the sockets other hosts reach onto this address.\n"
        "gateway-link  prints the links clients take for this gateway, one for each of\n"
        "              its public addresses, after adding the one given. The PEM certificate the\n"
        "              address shows goes into the link, and clients then take no other;\n"
        "              its key must stay the same when it is renewed.\n"
        "gateway-invite  prints a one-time link that makes the account opening it\n"
        "              in the Bazarish app the gateway's administrator.\n"
        "gateway-admin-reset  forgets the gateway's administrator and prints an invite\n"
        "              for the next one.\n"
        "invite        prints the invite this host still waits for: the panel's,\n"
        "              or a gateway's that no panel manages; nothing once taken.\n"
        "panel-invite  prints a one-time link that makes the account opening it\n"
        "              in the Bazarish app an administrator of the admin panel.\n"
        "panel-admin-reset  forgets every administrator of the admin panel and\n"
        "              prints an invite for the next one.\n"
        "front-apply   makes the requested fronts of the gateway and the portal their\n"
        "              nginx sites; run by a .path unit when either asks.\n"
        "front-watch   stays and does front-apply when either asks; the OpenRC service.\n"
        "\n"
        "A changed service whose unit is enabled is restarted.\n",
        kConfigDir, kStateDir);
}

setup::Kind kindArgument(const std::string& name)
{
    const std::optional<setup::Kind> kind = setup::kindNamed(name);
    if (!kind.has_value()) {
        throw std::invalid_argument("\"" + name
            + "\" is none of server-core, server-service, facade, admin-panel, gateway");
    }
    return *kind;
}

int run(const std::string& command)
{
    const int status = std::system(command.c_str());
    if (status == -1 || !WIFEXITED(status)) {
        throw std::runtime_error("cannot run " + command);
    }
    return WEXITSTATUS(status);
}

void restart(const setup::Layout& layout, const setup::Changed& changed)
{
    for (const setup::Kind kind : changed) {
        const std::string unit = setup::unitOf(kind);
        if (fs::exists(kSystemdRunning)) {
            if (run("systemctl is-enabled --quiet " + unit) != 0) {
                continue;
            }
            if (run("systemctl restart " + unit) != 0) {
                throw std::runtime_error(unit + " did not restart: journalctl -u " + unit);
            }
        } else if (fs::exists(kOpenRcRunning)) {
            if (!fs::exists(kOpenRcBootLevel + unit) || !setup::missing(layout, kind).empty()) {
                continue;
            }
            if (run("rc-service " + unit + " restart") != 0) {
                throw std::runtime_error(unit + " did not restart: /var/log/bazarish/" + unit + ".log");
            }
        } else {
            std::printf("changed: %s\n", unit.c_str());
            continue;
        }
        std::printf("restarted: %s\n", unit.c_str());
    }
}

void tellMissing(const setup::Layout& layout, const setup::Kind kind)
{
    for (const std::string& wanted : setup::missing(layout, kind)) {
        std::printf("The %s starts once it is linked with a %s. On that host:\n"
                    "    bazarish-setup token %s\n"
                    "and here:\n"
                    "    bazarish-setup join <that token>\n",
            setup::kindName(kind).c_str(), wanted.c_str(), wanted.c_str());
    }
}

std::optional<setup::Kind> unclaimed(const setup::Layout& layout)
{
    if (setup::installed(layout, setup::Kind::eAdminPanel)) {
        if (setup::configJson(layout, setup::Kind::eAdminPanel).value("admin", nlohmann::json::array()).empty()) {
            return setup::Kind::eAdminPanel;
        }
        return std::nullopt;
    }
    if (setup::installed(layout, setup::Kind::eGateway)) {
        const nlohmann::json gateway = setup::configJson(layout, setup::Kind::eGateway);
        if (gateway.value("admin", std::string()).empty()
            && gateway.value("opsClients", nlohmann::json::array()).empty()) {
            return setup::Kind::eGateway;
        }
    }
    return std::nullopt;
}

void tellManagement(const setup::Layout& layout)
{
    if (unclaimed(layout).has_value()) {
        std::printf("This host is managed from the Bazarish app. Take its invite:\n"
                    "    bazarish-setup invite\n");
    }
}

int inviteOf(const setup::Layout& layout, const setup::Kind kind)
{
    const std::string program = kind == setup::Kind::eAdminPanel ? kPanelProgram : kGatewayProgram;
    return run(program + " --config " + setup::configOf(layout, kind).string() + " --invite");
}

void tellWaiting(const setup::Layout& layout)
{
    for (const setup::Kind kind : setup::kKinds) {
        if (setup::installed(layout, kind)) {
            tellMissing(layout, kind);
        }
    }
    tellManagement(layout);
}

void printStatus(const nlohmann::json& services)
{
    for (const nlohmann::json& service : services) {
        const bool ready = service.at("missing").empty();
        std::printf("%s (%s): %s\n", service.at("kind").get<std::string>().c_str(),
            service.at("unit").get<std::string>().c_str(), ready ? "ready" : "not linked yet");
        for (const auto& [key, socket] : service.at("sockets").items()) {
            std::printf("  %-14s %s:%d\n", key.c_str(), socket.at("host").get<std::string>().c_str(),
                socket.at("port").get<int>());
        }
        std::printf("  %-14s %s\n", "pin", service.at("pin").get<std::string>().c_str());
        if (service.contains("fingerprint")) {
            std::printf("  %-14s %s\n", "fingerprint",
                service.at("fingerprint").get<std::string>().c_str());
        }
        for (const nlohmann::json& wanted : service.at("missing")) {
            std::printf("  %-14s %s\n", "needs", wanted.get<std::string>().c_str());
        }
        if (service.contains("services")) {
            for (const nlohmann::json& listed : service.at("services")) {
                std::printf("  %-14s %s %s\n", "manages",
                    listed.at("name").get<std::string>().c_str(),
                    listed.at("url").get<std::string>().c_str());
            }
        }
        for (const nlohmann::json& link : service.value("links", nlohmann::json::array())) {
            std::printf("  %-14s %s\n", "link", link.get<std::string>().c_str());
        }
    }
}

void applyFronts(const setup::Layout& layout)
{
    const fs::path sites = fs::exists(kAlpineNginxSites) ? kAlpineNginxSites : kNginxSites;
    restart(layout,
        setup::frontApply(layout, kFrontLock,
            setup::FrontPaths{
                sites / kFrontSite, std::string(kConfigDir) + "/front", kAcmeRoot, kCoverRoot, kLetsEncryptLive},
            setup::FrontPaths{
                sites / kPortalSite, std::string(kConfigDir) + "/front-portal", kAcmeRoot, kCoverRoot, kLetsEncryptLive}));
}

int dispatch(const std::vector<std::string>& args)
{
    const setup::Layout layout{kConfigDir, kStateDir, kPanelAssets, kPortalAssets, kServiceUser};
    const std::string command = args.empty() ? std::string() : args.at(0);
    if (command == "init" && args.size() == 2) {
        const setup::Kind kind = kindArgument(args.at(1));
        restart(layout, setup::init(layout, kind));
        return 0;
    }
    if (command == "ready" && args.size() == 2) {
        const setup::Kind kind = kindArgument(args.at(1));
        return setup::installed(layout, kind) && setup::missing(layout, kind).empty()
            ? 0
            : kNotReady;
    }
    if (command == "status" && (args.size() == 1 || (args.size() == 2 && args.at(1) == "--json"))) {
        const nlohmann::json services = setup::status(layout);
        if (args.size() == 2) {
            std::printf("%s\n", services.dump(kJsonIndent).c_str());
        } else {
            printStatus(services);
        }
        return 0;
    }
    if (command == "token" && args.size() == 2) {
        std::printf("%s\n", setup::token(layout, kindArgument(args.at(1))).c_str());
        return 0;
    }
    if (command == "join" && args.size() == 2) {
        restart(layout, setup::join(layout, setup::peerFromToken(args.at(1))));
        tellWaiting(layout);
        return 0;
    }
    if (command == "waiting" && args.size() == 1) {
        tellWaiting(layout);
        return 0;
    }
    if (command == "listen" && args.size() == 3) {
        restart(layout, setup::listenOn(layout, kindArgument(args.at(1)), args.at(2)));
        return 0;
    }
    if (command == "gateway-link" && args.size() <= 3) {
        if (args.size() >= 2) {
            restart(layout, setup::addGatewayAddress(layout, args.at(1),
                args.size() == 3 ? bazarish::tls::pinOfCertificate(args.at(2)) : std::string()));
        }
        const std::vector<std::string> links = setup::gatewayLinks(layout);
        if (links.empty()) {
            throw std::invalid_argument(
                "the gateway has no public address yet: bazarish-setup gateway-link https://<its name>");
        }
        for (const std::string& link : links) {
            std::printf("%s\n", link.c_str());
        }
        return 0;
    }
    if (command == "gateway-invite" && args.size() == 1) {
        return inviteOf(layout, setup::Kind::eGateway);
    }
    if (command == "gateway-admin-reset" && args.size() == 1) {
        const setup::Changed changed = setup::resetGatewayAdmin(layout);
        restart(layout, changed);
        std::printf("The gateway has no administrator now.\n");
        return inviteOf(layout, setup::Kind::eGateway);
    }
    if (command == "invite" && args.size() == 1) {
        const std::optional<setup::Kind> waiting = unclaimed(layout);
        if (!waiting.has_value()) {
            std::printf(setup::installed(layout, setup::Kind::eAdminPanel)
                    ? "The panel has an administrator. Another one: bazarish-setup panel-invite\n"
                    : "Nothing here waits for an administrator\n");
            return 0;
        }
        return inviteOf(layout, *waiting);
    }
    if (command == "panel-invite" && args.size() == 1) {
        return inviteOf(layout, setup::Kind::eAdminPanel);
    }
    if (command == "panel-admin-reset" && args.size() == 1) {
        restart(layout, setup::resetPanelAdmins(layout));
        std::printf("The admin panel has no administrator now.\n");
        return inviteOf(layout, setup::Kind::eAdminPanel);
    }
    if (command == "front-apply" && args.size() == 1) {
        applyFronts(layout);
        return 0;
    }
    if (command == "front-watch" && args.size() == 1) {
        setup::frontWatch(layout, [&layout]() { applyFronts(layout); });
        return 0;
    }
    printUsage();
    return kUsage;
}

}  // namespace

int main(const int argc, const char** argv)
{
    try {
        return dispatch(std::vector<std::string>(argv + 1, argv + argc));
    } catch (const std::exception& error) {
        std::fprintf(stderr, "bazarish-setup: %s\n", error.what());
        return kFailed;
    }
}
