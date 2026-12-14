// Bazarish project (c) 2026
#include "Manage.hpp"

#include <FrontSpec.hpp>
#include <QrSvg.hpp>

#include <BuildVersion.hpp>

#include <bazarish/Bytes.hpp>
#include <bazarish/ConfigFile.hpp>
#include <bazarish/Crypto.hpp>
#include <bazarish/HttpResponses.hpp>
#include <bazarish/JsonRead.hpp>
#include <bazarish/Links.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/PrivateFile.hpp>
#include <bazarish/Clock.hpp>

#include <stdexcept>
#include <system_error>
#include <utility>

namespace bazarish::gateway {

namespace {

namespace fs = std::filesystem;

constexpr std::size_t kSecretBytes = 16;
constexpr std::size_t kLocalTokenBytes = 32;
constexpr char kSessionCookie[] = "bazarish_gateway";
constexpr char kManageLabel[] = "Gateway management";
constexpr char kConsumerName[] = "Bazarish gateway";
constexpr char kConsumerRole[] = "Operator";
constexpr int kStatusBadRequest = 400;
constexpr int kStatusUnauthorized = 401;
constexpr int kStatusForbidden = 403;
constexpr int kStatusNotFound = 404;
constexpr int kStatusConflict = 409;
constexpr int kStatusUnavailable = 503;

http::Response failure(const int status, const std::string& why)
{
    return http::jsonResponse({{"error", why}}, status);
}

std::optional<nlohmann::json> jsonFile(const fs::path& path)
{
    std::error_code missing;
    if (!fs::exists(path, missing)) {
        return std::nullopt;
    }
    return bazarish::parseJson(readFileText(path));
}

std::string textFile(const fs::path& path)
{
    std::error_code missing;
    if (!fs::exists(path, missing)) {
        return {};
    }
    return readFileText(path);
}

}  // namespace

Manage::Manage(Options options, ManageHooks hooks, std::shared_ptr<server::LogRing> logRing)
    : options_(std::move(options))
    , hooks_(std::move(hooks))
    , logRing_(std::move(logRing))
    , challenges_(toHex(randomBytes(kSecretBytes)),
          service::LoginConsumer{kConsumerName,
              {"http://" + options_.webHost + ":" + std::to_string(options_.webPort.value_or(0))}, kConsumerRole})
    , sessions_(toHex(randomBytes(kSecretBytes)))
    , admin_(options_.admin)
{
    if (!options_.assets.empty()) {
        assets_ = std::make_unique<WebAssets>(options_.assets);
    }
}

Manage::~Manage()
{
    stop();
}

std::string Manage::manageAddress() const
{
    return address_;
}

std::string Manage::admin() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return admin_;
}

void Manage::claimLocked(const std::string& fingerprint)
{
    ConfigFile(options_.configPath).set({"admin"}, fingerprint);
    admin_ = fingerprint;
    invites_.clear();
    log::info("this gateway is now administered by {}", fingerprint);
}

std::string Manage::link(const std::string& tail) const
{
    return webLink(std::string(kGatewayAdminKind) + "d=" + address_ + tail);
}

nlohmann::json Manage::inviteMade(const std::int64_t now)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    if (!admin_.empty()) {
        throw std::runtime_error("this gateway already has its administrator");
    }
    std::erase_if(invites_, [now](const auto& held) { return held.second <= now; });
    const std::string secret = toHex(randomBytes(kSecretBytes));
    const std::int64_t expiresAt = now + kAdminInviteSeconds;
    invites_.emplace(secret, expiresAt);
    const std::string made = link("&i=" + secret);
    return {{"link", made}, {"expiresAt", expiresAt}, {"qr", qr::svg(made)}};
}

void Manage::join(const std::string& secret, const std::string& fingerprint, const std::int64_t now)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    if (!admin_.empty()) {
        throw std::runtime_error("this gateway already has its administrator");
    }
    const auto found = invites_.find(secret);
    if (found == invites_.end() || found->second <= now) {
        throw std::runtime_error("the invite is used or has expired");
    }
    invites_.erase(found);
    claimLocked(fingerprint);
}

std::string Manage::signIn(const std::string& challenge, const std::string& blob, const std::int64_t now)
{
    const std::string fingerprint = challenges_.verify(challenge, blob, now);
    const std::lock_guard<std::mutex> lock(mutex_);
    if (admin_.empty()) {
        claimLocked(fingerprint);
        return fingerprint;
    }
    if (fingerprint != admin_) {
        throw std::runtime_error("that key is not the administrator of this gateway");
    }
    return fingerprint;
}

std::optional<std::string> Manage::admitted(const Face face, const http::Request& request)
{
    const std::string held = admin();
    if (held.empty()) {
        return std::nullopt;
    }
    if (face == Face::eI2p) {
        try {
            return auth::authorizeRequest(http::collectAuthHeaders(request), nowSeconds(), request.method,
                request.target, Bytes(request.body.begin(), request.body.end()), {held}, replay_);
        } catch (const std::exception& error) {
            log::debug("a management call over I2P was refused: {}", error.what());
            return std::nullopt;
        }
    }
    try {
        const std::string fingerprint = sessions_.verify(request.cookie(kSessionCookie), nowSeconds());
        if (fingerprint != held) {
            return std::nullopt;
        }
        return fingerprint;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

nlohmann::json Manage::frontState() const
{
    const std::optional<nlohmann::json> applied = jsonFile(options_.stateDir / kFrontAppliedFile);
    const std::optional<nlohmann::json> pending = jsonFile(options_.stateDir / kFrontRequestFile);
    return {
        {"applied", applied.value_or(nullptr)},
        {"pending", pending.value_or(nullptr)},
        {"error", textFile(options_.stateDir / kFrontErrorFile)},
    };
}

nlohmann::json Manage::frontRequested(const nlohmann::json& body)
{
    const server::FrontSpec spec = server::frontSpecFrom(body);
    writeFileAtomic(options_.stateDir / kFrontRequestFile, server::frontSpecJson(spec).dump());
    log::info("the front is asked to become {}", server::frontAddress(spec));
    return frontState();
}

void Manage::routes(http::Server& server, const Face face)
{
    using Handler = std::function<http::Response(const http::Request&)>;
    const auto adminOnly = [this, face](const http::Request& request, const Handler& handler) {
        if (!admitted(face, request)) {
            return failure(kStatusUnauthorized, "sign in first");
        }
        try {
            return handler(request);
        } catch (const std::invalid_argument& error) {
            return failure(kStatusBadRequest, error.what());
        } catch (const std::exception& error) {
            return failure(kStatusUnavailable, error.what());
        }
    };

    server.get("/ui/state", [this, face](const http::Request& request) {
        const std::optional<std::string> in = admitted(face, request);
        nlohmann::json state = {{"claimed", !admin().empty()}, {"signedIn", in.has_value()}};
        if (face == Face::eWeb) {
            state["challenge"] = challenges_.issue(nowSeconds());
        }
        if (in) {
            state["version"] = kBuildVersion;
            state["you"] = *in;
            state["manageAddress"] = address_;
        }
        return http::jsonResponse(state);
    });

    server.get("/ui/status", [this, adminOnly](const http::Request& request) {
        return adminOnly(request, [this](const http::Request&) {
            nlohmann::json status = hooks_.status();
            status["link"] = hooks_.clientLink();
            status["manageAddress"] = address_;
            return http::jsonResponse(status);
        });
    });

    server.get("/ui/settings", [this, adminOnly](const http::Request& request) {
        return adminOnly(request, [this](const http::Request&) { return http::jsonResponse(hooks_.settings()); });
    });

    server.put("/ui/settings", [this, adminOnly](const http::Request& request) {
        return adminOnly(request, [this](const http::Request& call) {
            return http::jsonResponse(hooks_.changeSettings(bazarish::parseJson(call.body)));
        });
    });

    server.get("/ui/front", [this, adminOnly](const http::Request& request) {
        return adminOnly(request, [this](const http::Request&) { return http::jsonResponse(frontState()); });
    });

    server.put("/ui/front", [this, adminOnly](const http::Request& request) {
        return adminOnly(request, [this](const http::Request& call) {
            const nlohmann::json body = bazarish::parseJson(call.body);
            return http::jsonResponse(frontRequested(body));
        });
    });

    server.post("/ui/restart", [this, adminOnly](const http::Request& request) {
        return adminOnly(request, [this](const http::Request&) {
            log::info("restarting at the administrator's request");
            hooks_.restart();
            return http::jsonResponse({{"restarting", true}});
        });
    });

    if (face == Face::eI2p) {
        server.post("/ui/admin/join", [this](const http::Request& request) {
            try {
                const std::string fingerprint = auth::verifyRequest(http::collectAuthHeaders(request), nowSeconds(),
                    request.method, request.target, Bytes(request.body.begin(), request.body.end()), replay_);
                const nlohmann::json body = bazarish::parseJson(request.body);
                join(body.value("invite", std::string()), fingerprint, nowSeconds());
                return http::jsonResponse({{"ok", true}, {"you", fingerprint}});
            } catch (const std::exception& error) {
                log::warn("an administrator invite was refused: {}", error.what());
                return failure(kStatusForbidden, error.what());
            }
        });
        return;
    }

    server.post("/ui/admin/invite", [this](const http::Request& request) {
        if (localToken_.empty() || request.header(kLocalHeader) != localToken_) {
            return failure(kStatusForbidden, "only this host makes an invite");
        }
        try {
            return http::jsonResponse(inviteMade(nowSeconds()));
        } catch (const std::exception& error) {
            return failure(kStatusConflict, error.what());
        }
    });

    server.get("/ui/device", [this, adminOnly](const http::Request& request) {
        return adminOnly(request, [this](const http::Request&) {
            const std::string made = link({});
            return http::jsonResponse({{"link", made}, {"qr", qr::svg(made)}});
        });
    });

    server.post("/ui/login", [this](const http::Request& request) {
        try {
            const nlohmann::json body = bazarish::parseJson(request.body);
            const std::string fingerprint = signIn(
                body.value("challenge", std::string()), body.value("blob", std::string()), nowSeconds());
            http::Response response = http::jsonResponse({{"ok", true}});
            response.headers["Set-Cookie"] = std::string(kSessionCookie) + "="
                + sessions_.issue(fingerprint, nowSeconds()) + "; Path=/; HttpOnly; SameSite=Strict";
            return response;
        } catch (const std::exception& error) {
            log::warn("a sign-in to the gateway page was refused: {}", error.what());
            return failure(kStatusUnauthorized, error.what());
        }
    });

    server.post("/ui/logout", [this](const http::Request& request) {
        sessions_.revoke(request.cookie(kSessionCookie), nowSeconds());
        http::Response response = http::jsonResponse({{"ok", true}});
        response.headers["Set-Cookie"] = std::string(kSessionCookie) + "=; Path=/; HttpOnly; Max-Age=0";
        return response;
    });

    if (!assets_) {
        return;
    }
    server.get("/", [this, face](const http::Request& request) {
        http::Response response;
        response.contentType = "text/html; charset=utf-8";
        response.body = assets_->file(admitted(face, request) ? "index.html" : "login.html").body;
        return response;
    });
    server.get("/assets/{asset}", [this](const http::Request& request) {
        try {
            const WebAssets::File& file = assets_->file(request.captures.at(0));
            http::Response response;
            response.contentType = file.contentType;
            response.body = file.body;
            return response;
        } catch (const std::exception&) {
            return failure(kStatusNotFound, "no such file");
        }
    });
}

void Manage::start()
{
    http::Server::Options inner;
    inner.port = 0;
    inner.threads = 1;
    manage_ = std::make_unique<http::Server>(inner);
    routes(*manage_, Face::eI2p);
    manageLogs_ = std::make_unique<server::LogFeed>(*manage_, "/ui/logs", logRing_,
        [this](const http::Request& request) -> std::optional<http::Response> {
            if (!admitted(Face::eI2p, request)) {
                return failure(kStatusUnauthorized, "sign in first");
            }
            return std::nullopt;
        });
    managePort_ = manage_->start();
    if (managePort_ == 0) {
        throw std::runtime_error("cannot open the loopback listener behind the management address");
    }
    if (!options_.webPort.has_value()) {
        return;
    }
    localToken_ = toHex(randomBytes(kLocalTokenBytes));
    http::Server::Options web;
    web.host = options_.webHost;
    web.port = *options_.webPort;
    web.threads = 1;
    web.denyFraming = true;
    web_ = std::make_unique<http::Server>(web);
    routes(*web_, Face::eWeb);
    webLogs_ = std::make_unique<server::LogFeed>(*web_, "/ui/logs", logRing_,
        [this](const http::Request& request) -> std::optional<http::Response> {
            if (!admitted(Face::eWeb, request)) {
                return failure(kStatusUnauthorized, "sign in first");
            }
            return std::nullopt;
        });
    webPort_ = web_->start();
    if (webPort_ == 0) {
        throw std::runtime_error("cannot open the gateway page's listener");
    }
    writePrivateFile(options_.stateDir / kLocalTokenFile, localToken_);
    log::info("the gateway page listens on {}:{}", options_.webHost, webPort_);
}

void Manage::publish(i2p::Router& router, const i2p::Privacy privacy)
{
    front_ = std::make_unique<server::I2pFront>(
        router, server::I2pFront::keysAt(options_.stateDir / kManageKeysFile), privacy, kManageLabel, managePort_);
    address_ = front_->address();
    log::info("managed at {}", address_);
}

void Manage::stop()
{
    if (front_) {
        front_->stop();
    }
    webLogs_.reset();
    manageLogs_.reset();
    if (web_) {
        web_->stop();
    }
    if (manage_) {
        manage_->stop();
    }
}

}  // namespace bazarish::gateway
