// Bazarish project (c) 2026
#pragma once

#include "AdminAuth.hpp"
#include "AdminInvites.hpp"
#include "Config.hpp"
#include "LogWindows.hpp"
#include "PanelSettings.hpp"

#include <bazarish/Auth.hpp>
#include <bazarish/I2p.hpp>
#include <bazarish/SealedPeer.hpp>
#include <bazarish/Tls.hpp>
#include "PanelSessions.hpp"

#include <I2pFront.hpp>
#include <Restart.hpp>
#include <bazarish/WebAssets.hpp>

#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>

#include <nlohmann/json.hpp>

namespace bazarish::http {
class Server;
struct Request;
struct Response;
}

namespace bazarish {
class Identity;
}

namespace bazarish::admin {

inline constexpr char kManageKeysFile[] = "manage.keys";
inline constexpr char kLocalTokenFile[] = "manage.token";
inline constexpr char kManageNodeKeyFile[] = "manage-node.pem";
inline constexpr char kLocalInvitePath[] = "/api/admin/local-invite";
inline constexpr char kLocalHeader[] = "X-Bazarish-Local";

struct HttpApiOptions {
    std::string version;
    std::function<void()> requestRestart;
    std::int64_t sessionTtlSeconds = 3600;
    std::filesystem::path assetsDirectory;
};

class HttpApi {
public:
    HttpApi(std::shared_ptr<PanelSettings> settings, const Identity& identity,
        bazarish::tls::Credential credential,
        HttpApiOptions options);
    ~HttpApi();

    HttpApi(const HttpApi&) = delete;
    HttpApi& operator=(const HttpApi&) = delete;

    int bind(const std::string& host, int port);
    int bindManage();
    void publish(i2p::Router& router, i2p::Privacy privacy, int managePort);
    std::string manageAddress() const;
    void wait();
    void stop();
    std::size_t logWindowsOpen() const;

private:
    using Admit = std::function<std::optional<std::string>(const bazarish::http::Request&)>;

    void registerRoutes();
    void linkServices();
    void registerApi(bazarish::http::Server& server, const Admit& admit);
    std::optional<std::string> signedAdmin(const bazarish::http::Request& request);
    std::string adminLink(const std::string& invite) const;
    std::string keyedManageAddress() const;
    nlohmann::json inviteMade();
    std::optional<ServiceEntry> serviceOfKind(const std::string& kind) const;
    std::optional<ServiceEntry> serviceNamed(const std::string& name) const;
    std::optional<ServiceEntry> logSource(const bazarish::http::Request& request) const;
    bool sessionAdmin(const std::string& token);
    std::string loginFacade(const ServiceEntry& node);
    enum class SignInCode { eOffered, eShown };
    std::string loginForm(const std::string& error, bazarish::http::Response& response,
        SignInCode code = SignInCode::eOffered);

    void proxyToNode(bazarish::http::Response& response, const std::string& method,
        const std::string& path, const std::string& body);

    std::shared_ptr<PanelSettings> settings_;
    const Identity& identity_;
    bazarish::tls::Credential credential_;
    HttpApiOptions options_;
    AdminAuth auth_;
    PanelSessions sessions_;
    WebAssets assets_;
    LogWindows logWindows_;
    std::unique_ptr<bazarish::http::Server> http_;
    std::shared_ptr<const bazarish::peer::NodeKey> manageKey_;
    std::unique_ptr<bazarish::http::Server> manageRoutes_;
    std::unique_ptr<bazarish::http::Server> manage_;
    std::unique_ptr<server::I2pFront> front_;
    AdminInvites invites_;
    auth::ReplayCache replay_;
    std::string localToken_;
    mutable std::mutex addressMutex_;
    std::string manageAddress_;
    bazarish::StopGate stopGate_;
};

}  // namespace bazarish::admin
