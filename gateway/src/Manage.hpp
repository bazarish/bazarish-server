// Bazarish project (c) 2026
#pragma once

#include <I2pFront.hpp>
#include <LogFeed.hpp>
#include <LogRing.hpp>

#include <bazarish/Auth.hpp>
#include <bazarish/HttpServer.hpp>
#include <bazarish/I2p.hpp>
#include <bazarish/LoginChallenge.hpp>
#include <bazarish/PortalSession.hpp>
#include <bazarish/WebAssets.hpp>

#include <nlohmann/json.hpp>

#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>

namespace bazarish::gateway {

inline constexpr std::int64_t kAdminInviteSeconds = 10 * 60;
inline constexpr char kManageKeysFile[] = "manage.keys";
inline constexpr char kLocalTokenFile[] = "manage.token";
inline constexpr char kLocalHeader[] = "X-Bazarish-Local";
inline constexpr char kFrontRequestFile[] = "front.request";
inline constexpr char kFrontAppliedFile[] = "front.json";
inline constexpr char kFrontErrorFile[] = "front.error";

// What the management routes ask of the running gateway.
struct ManageHooks {
    std::function<nlohmann::json()> status;
    std::function<nlohmann::json()> settings;
    // Throws std::invalid_argument for a body it does not take.
    std::function<nlohmann::json(const nlohmann::json&)> changeSettings;
    std::function<void()> restart;
    // Empty until the gateway has a public address.
    std::function<std::string()> clientLink;
};

// The /ui routes on two faces: a loopback web page and an I2P address where every request is signed.
class Manage {
public:
    struct Options {
        std::filesystem::path configPath;
        std::filesystem::path stateDir;
        std::string admin;
        std::filesystem::path assets;
        std::string webHost;
        // Unset: no web face; 0 takes a free port.
        std::optional<int> webPort;
    };

    Manage(Options options, ManageHooks hooks, std::shared_ptr<server::LogRing> logRing);
    ~Manage();

    Manage(const Manage&) = delete;
    Manage& operator=(const Manage&) = delete;

    // The loopback listeners; the I2P face answers only once published.
    void start();
    void publish(i2p::Router& router, i2p::Privacy privacy);
    void stop();

    int managePort() const { return managePort_; }
    int webPort() const { return webPort_; }
    std::string manageAddress() const;

private:
    enum class Face { eWeb, eI2p };

    std::optional<std::string> admitted(Face face, const http::Request& request);
    void routes(http::Server& server, Face face);
    std::string admin() const;
    nlohmann::json inviteMade(std::int64_t now);
    void join(const std::string& secret, const std::string& fingerprint, std::int64_t now);
    std::string signIn(const std::string& challenge, const std::string& blob, std::int64_t now);
    void claimLocked(const std::string& fingerprint);
    nlohmann::json frontState() const;
    nlohmann::json frontRequested(const nlohmann::json& body);
    std::string link(const std::string& tail) const;

    const Options options_;
    const ManageHooks hooks_;
    const std::shared_ptr<server::LogRing> logRing_;
    service::LoginChallenge challenges_;
    service::PortalSession sessions_;
    std::unique_ptr<WebAssets> assets_;
    auth::ReplayCache replay_;
    mutable std::mutex mutex_;
    std::string admin_;
    std::map<std::string, std::int64_t> invites_;
    std::string localToken_;
    std::unique_ptr<http::Server> web_;
    std::unique_ptr<http::Server> manage_;
    std::unique_ptr<server::I2pFront> front_;
    std::unique_ptr<server::LogFeed> webLogs_;
    std::unique_ptr<server::LogFeed> manageLogs_;
    std::string address_;
    int managePort_ = 0;
    int webPort_ = 0;
};

}  // namespace bazarish::gateway
