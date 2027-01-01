// Bazarish project (c) 2026
#pragma once

#include <filesystem>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include <Settings.hpp>

#include <nlohmann/json.hpp>

namespace bazarish::setup {

enum class Kind { eServerCore, eServerService, eFacade, eAdminPanel, eGateway };

inline constexpr Kind kKinds[]
    = {Kind::eServerCore, Kind::eServerService, Kind::eFacade, Kind::eAdminPanel, Kind::eGateway};

std::string kindName(Kind kind);
std::optional<Kind> kindNamed(const std::string& name);
std::string unitOf(Kind kind);

struct Layout {
    std::filesystem::path configDir;
    std::filesystem::path stateDir;
    std::filesystem::path panelAssets;
    std::filesystem::path portalAssets;
    // Empty leaves what setup writes to whoever runs it.
    std::string owner;
};

struct Socket {
    std::string host;
    int port = 0;

    bool operator==(const Socket&) const = default;
};

// What another service needs to reach and trust one service; a token carries one.
struct Peer {
    Kind kind = Kind::eServerCore;
    std::map<std::string, Socket> sockets;
    std::string pin;
    std::string fingerprint;
};

using Changed = std::set<Kind>;

std::filesystem::path configOf(const Layout& layout, Kind kind);
nlohmann::json configJson(const Layout& layout, Kind kind);
// Hands the path to the layout's owner; a no-op when it names none.
void own(const Layout& layout, const std::filesystem::path& path, bool recursive);

bool installed(const Layout& layout, Kind kind);
// Empty when the service has every link it needs to start.
std::vector<std::string> missing(const Layout& layout, Kind kind);

// Writes the service's config and keys once, and links it with the services already here.
Changed init(const Layout& layout, Kind kind);

Peer localPeer(const Layout& layout, Kind kind);
std::string token(const Layout& layout, Kind kind);
Peer peerFromToken(const std::string& text);
Changed join(const Layout& layout, const Peer& peer);

// Moves the sockets other hosts dial onto this address, and the links of the services here with them.
Changed listenOn(const Layout& layout, Kind kind, const std::string& address);

std::vector<gateway::PublicAddress> gatewayAddresses(const Layout& layout);
Changed setGatewayAddresses(const Layout& layout, const std::vector<gateway::PublicAddress>& addresses);
// An address in the list already gets the new pin.
Changed addGatewayAddress(const Layout& layout, const std::string& address, const std::string& pin);
std::vector<std::string> gatewayLinks(const Layout& layout);
// Frees the gateway for the next account an invite brings in.
Changed resetGatewayAdmin(const Layout& layout);
Changed resetPanelAdmins(const Layout& layout);
std::string portalUpstream(const Layout& layout);
Changed setPortalAddress(const Layout& layout, const std::string& address, const std::string& previous);
// The portal stops listening once no address of its own is left.
Changed dropPortalAddress(const Layout& layout, const std::string& address);

nlohmann::json status(const Layout& layout);

}  // namespace bazarish::setup
