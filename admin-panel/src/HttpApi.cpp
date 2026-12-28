// Bazarish project (c) 2026
#include "HttpApi.hpp"

#include <ServiceRoutes.hpp>
#include <LoginRelay.hpp>
#include <QrSvg.hpp>
#include <SignInScan.hpp>
#include <WebFace.hpp>

#include "ServiceSync.hpp"
#include "ServiceClient.hpp"

#include <bazarish/Address.hpp>
#include <bazarish/Auth.hpp>
#include <bazarish/Bytes.hpp>
#include <bazarish/Certificates.hpp>
#include <bazarish/Clock.hpp>
#include <bazarish/ConfigFile.hpp>
#include <bazarish/Crypto.hpp>
#include <bazarish/Hmac.hpp>
#include <bazarish/HttpServer.hpp>
#include <bazarish/I2pAddress.hpp>
#include <bazarish/JsonRead.hpp>
#include <bazarish/KeyedSeal.hpp>
#include <bazarish/Links.hpp>
#include <bazarish/ManageLink.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/ManageHello.hpp>
#include <bazarish/Percent.hpp>
#include <bazarish/PrivateFile.hpp>
#include <bazarish/WebAssets.hpp>
#include <bazarish/WebSocket.hpp>

#include <nlohmann/json.hpp>

#include <array>
#include <charconv>
#include <cstdint>
#include <exception>
#include <functional>
#include <future>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

using bazarish::server::clearCookie;
using bazarish::server::newSignInToken;
using bazarish::server::notice;
using bazarish::server::redirectTo;
using bazarish::server::sendHtml;
using bazarish::server::sendJson;
using bazarish::server::sendJsonText;
using bazarish::server::setCookie;
using bazarish::server::signInOffer;
using bazarish::server::signInScan;

namespace {

namespace http = bazarish::http;
namespace routes = bazarish::routes;

using bazarish::htmlEscape;
using bazarish::nowSeconds;
using bazarish::http::filled;

const char* const kCookieName = "adminsession";
const char* const kCookieAttributes = "; HttpOnly; SameSite=Strict; Path=/";
const char* const kSignInCookie = "adminsignin";
const char* const kSignInCookieAttributes = "; HttpOnly; SameSite=Strict; Path=/login";
const char* const kLogsSocketPath = "/api/logs";
const char* const kLogsPagePath = "/logs";
const char* const kManageLabel = "Panel management";
constexpr int kManageThreads = 4;
constexpr std::size_t kLocalTokenBytes = 32;
constexpr std::array<std::string_view, 3> kLoopbackHosts = {"localhost", "127.0.0.1", "[::1]"};
constexpr std::string_view kSchemeEnd = "://";

std::string hostOfPlace(const std::string& place)
{
    std::string_view rest = place;
    if (const std::size_t scheme = rest.find(kSchemeEnd); scheme != std::string_view::npos) {
        rest.remove_prefix(scheme + kSchemeEnd.size());
    }
    rest = rest.substr(0, rest.find('/'));
    if (rest.starts_with('[')) {
        return std::string(rest.substr(0, rest.find(']') + 1));
    }
    return std::string(rest.substr(0, rest.find(':')));
}

std::vector<std::string> panelHosts(const std::string& listenHost,
    const bazarish::service::LoginConsumer& consumer)
{
    std::vector<std::string> hosts(kLoopbackHosts.begin(), kLoopbackHosts.end());
    hosts.push_back(listenHost);
    for (const std::string& place : consumer.place) {
        hosts.push_back(hostOfPlace(place));
    }
    return hosts;
}

void sendError(http::Response& response, const int status, const std::string& message)
{
    sendJson(response, nlohmann::json{{"error", message}}, status);
}

void setSessionCookie(http::Response& response, const std::string& token)
{
    setCookie(response, kCookieName, token, kCookieAttributes);
}

void clearSessionCookie(http::Response& response)
{
    clearCookie(response, kCookieName, kCookieAttributes);
}

nlohmann::json linkErrorsOf(const bazarish::admin::GatewayLinking& linking)
{
    nlohmann::json errors = nlohmann::json::array();
    if (!linking.error.empty()) {
        errors.push_back(linking.error);
    }
    for (const bazarish::admin::GatewayRepoint& gateway : linking.gateways) {
        if (!gateway.error.empty()) {
            errors.push_back("gateway \"" + gateway.name + "\": " + gateway.error);
        }
    }
    return errors;
}

nlohmann::json syncedServices(const std::vector<bazarish::admin::ServiceEntry>& services,
    const bazarish::Identity& identity, const bazarish::tls::Credential& credential)
{
    nlohmann::json descriptors = nlohmann::json::array();
    const std::string error = bazarish::admin::publishFacades(services, identity, credential);
    if (!error.empty()) {
        descriptors.push_back(error);
    }
    return {{"descriptorErrors", descriptors},
        {"gatewayLinkErrors",
            linkErrorsOf(bazarish::admin::linkGateways(services, identity, credential))}};
}

std::string settingsPathOf(const std::string& kind)
{
    if (kind == bazarish::admin::kServerCoreKind) {
        return routes::kMessagingSettings;
    }
    if (kind == bazarish::admin::kServerServiceKind) {
        return routes::kAccountSettings;
    }
    if (kind == bazarish::admin::kFacadeKind || kind == bazarish::admin::kGatewayKind) {
        return routes::kOpsSettings;
    }
    return {};
}

std::string restartPathOf(const std::string& kind)
{
    if (kind == bazarish::admin::kServerCoreKind) {
        return routes::kMessagingRestart;
    }
    if (kind == bazarish::admin::kServerServiceKind) {
        return routes::kAccountRestart;
    }
    if (kind == bazarish::admin::kFacadeKind || kind == bazarish::admin::kGatewayKind) {
        return routes::kOpsRestart;
    }
    return {};
}

std::string routerPathOf(const std::string& kind)
{
    if (kind == bazarish::admin::kServerCoreKind) {
        return routes::kMessagingRouter;
    }
    if (kind == bazarish::admin::kFacadeKind || kind == bazarish::admin::kGatewayKind) {
        return routes::kOpsRouter;
    }
    return {};
}

std::string frontPathOf(const std::string& kind)
{
    return kind == bazarish::admin::kServerServiceKind ? routes::kAccountPortalFront : std::string();
}

std::string addressesPathOf(const std::string& kind)
{
    return kind == bazarish::admin::kGatewayKind ? routes::kOpsAddresses : std::string();
}

std::string logsPathOf(const std::string& kind)
{
    if (kind == bazarish::admin::kServerCoreKind) {
        return routes::kMessagingLogs;
    }
    if (kind == bazarish::admin::kServerServiceKind) {
        return routes::kAccountLogs;
    }
    if (kind == bazarish::admin::kFacadeKind || kind == bazarish::admin::kGatewayKind) {
        return routes::kOpsLogs;
    }
    return {};
}

std::optional<std::uint64_t> lineNumber(const std::string& text)
{
    if (text.empty()) {
        return 0;
    }
    std::uint64_t value = 0;
    const char* const end = text.data() + text.size();
    const std::from_chars_result parsed = std::from_chars(text.data(), end, value);
    if (parsed.ec != std::errc() || parsed.ptr != end) {
        return std::nullopt;
    }
    return value;
}

// A WebSocket upgrade is not held to the same-origin rule, so the panel holds it to it.
bool sameOrigin(const http::Request& request)
{
    const std::string host = request.header("Host");
    const std::string origin = request.header("Origin");
    if (host.empty()) {
        return false;
    }
    for (const char* const scheme : {"http://", "https://"}) {
        if (origin == scheme + host) {
            return true;
        }
    }
    return false;
}

http::Response refusal(const int status, const std::string& message)
{
    http::Response response;
    sendError(response, status, message);
    return response;
}

}  // namespace

namespace bazarish::admin {

HttpApi::HttpApi(std::shared_ptr<PanelSettings> settings, const Identity& identity,
    bazarish::tls::Credential credential, HttpApiOptions options)
    : settings_(std::move(settings))
    , identity_(identity)
    , credential_(std::move(credential))
    , options_(std::move(options))
    , auth_(settings_)
    , sessions_(options_.sessionTtlSeconds)
    , assets_(options_.assetsDirectory)
    , logWindows_(identity_, credential_)
{
}

HttpApi::~HttpApi() = default;

std::optional<ServiceEntry> HttpApi::serviceNamed(const std::string& name) const
{
    for (const ServiceEntry& service : settings_->get().services) {
        if (service.name == name) {
            return service;
        }
    }
    return std::nullopt;
}

std::optional<ServiceEntry> HttpApi::serviceOfKind(const std::string& kind) const
{
    for (const ServiceEntry& service : settings_->get().services) {
        if (service.kind == kind) {
            return service;
        }
    }
    return std::nullopt;
}

std::optional<ServiceEntry> HttpApi::logSource(const http::Request& request) const
{
    const std::string name = request.query("service");
    const std::string kind = request.query("kind");
    std::optional<ServiceEntry> service;
    if (!name.empty()) {
        service = serviceNamed(name);
    } else if (kind == kServerCoreKind || kind == kServerServiceKind) {
        service = serviceOfKind(kind);
    }
    if (!service.has_value() || logsPathOf(service->kind).empty()) {
        return std::nullopt;
    }
    return service;
}

bool HttpApi::sessionAdmin(const std::string& token)
{
    const std::optional<std::string> holder = sessions_.holder(token, nowSeconds());
    if (!holder.has_value()) {
        return false;
    }
    const std::vector<std::string> admins = settings_->get().admins;
    return std::find(admins.begin(), admins.end(), *holder) != admins.end();
}

std::string HttpApi::loginFacade(const ServiceEntry& node)
{
    const JsonResult settings
        = callJson(node, identity_, credential_, "GET", routes::kAccountSettings);
    if (!settings.ok) {
        bazarish::log::warn("sign-in shows no code: the server service did not answer ({})",
            failureText(settings));
        return {};
    }
    const nlohmann::json facades = bazarish::parseJson(settings.body).at("facades");
    if (facades.empty() || !isB32I2pHost(facades.front().get<std::string>())) {
        return {};
    }
    return facades.front().get<std::string>();
}

std::string HttpApi::loginForm(
    const std::string& error, http::Response& response, const SignInCode code)
{
    const std::int64_t now = nowSeconds();
    const std::optional<ServiceEntry> node = serviceOfKind(kServerServiceKind);
    const std::string facade = node.has_value() ? loginFacade(*node) : std::string();
    std::string scan;
    if (!facade.empty() && code == SignInCode::eOffered) {
        scan = signInOffer(assets_);
    } else if (!facade.empty()) {
        const std::string challenge = auth_.issueChallenge(now, loginrelay::callbackUrl(facade));
        const std::string token = newSignInToken();
        const Bytes key = newLinkKey();
        const JsonResult expected = callJson(*node, identity_, credential_, "POST",
            routes::kLoginExpect,
            nlohmann::json{{"challenge", challenge}, {"token", token}, {"key", linkKeyText(key)}}
                .dump());
        if (expected.ok) {
            setCookie(response, kSignInCookie, token, kSignInCookieAttributes);
            scan = signInScan(assets_, facade, challenge, key);
        } else {
            bazarish::log::warn("sign-in shows no code: the server service refused it ({})",
                failureText(expected));
        }
    }
    const std::string challenge = auth_.issueChallenge(now);
    return assets_.render("login.html",
        {
            {"challenge", htmlEscape(challenge)},
            {"error", notice(error, "is-error")},
            {"scan", scan},
        });
}

void HttpApi::proxyToNode(http::Response& response, const std::string& method,
    const std::string& path, const std::string& body)
{
    const std::optional<ServiceEntry> node = serviceOfKind(kServerServiceKind);
    if (!node.has_value()) {
        sendError(response, 503, "the panel lists no server service it can reach");
        return;
    }
    const JsonResult result = callJson(
        *node, identity_, credential_, method, path, body, method == "GET" ? kQuickAnswer : kSlowAnswer);
    if (result.status == 0) {
        bazarish::log::warn("server-service unreachable: {}", result.error);
        sendError(response, 502, result.error.empty() ? "server-service unreachable" : result.error);
        return;
    }
    sendJsonText(response, result.body, result.status);
}

void HttpApi::registerRoutes()
{
    for (const std::string& name : assets_.published()) {
        const WebAssets::File& file = assets_.file(name);
        http_->get("/" + name, [&file](const http::Request& request) {
            return serveWebAsset(file, request);
        });
    }

    const auto signedIn = [this](const http::Request& request) {
        return sessionAdmin(request.cookie(kCookieName));
    };

    const auto setupPage = [this](const std::string& error) {
        return assets_.render("setup.html",
            {
                {"challenge", auth_.issueChallenge(nowSeconds())},
                {"error", notice(error, "is-error")},
            });
    };

    http_->get("/setup", filled([this, setupPage](
                             const http::Request&, http::Response& response) {
        if (!settings_->unclaimed()) {
            redirectTo(response, "/login");
            return;
        }
        sendHtml(response, setupPage(std::string()));
    }));

    http_->post("/setup", filled([this, setupPage](
                              const http::Request& request, http::Response& response) {
        if (!settings_->unclaimed()) {
            redirectTo(response, "/login");
            return;
        }
        try {
            const std::string fingerprint = auth_.verify(
                request.param("challenge"), request.param("blob"), nowSeconds());
            if (localToken_.empty()
                || !bazarish::service::constantTimeEqual(request.param("token"), localToken_)) {
                throw std::runtime_error("the first sign-in needs this host's token");
            }
            if (!settings_->claim(fingerprint)) {
                redirectTo(response, "/login");
                return;
            }
            bazarish::log::info(
                "this panel is now administered by {}", bazarish::log::redact(fingerprint));
            setSessionCookie(response, sessions_.create(fingerprint, nowSeconds()));
            redirectTo(response, "/");
        } catch (const std::exception& error) {
            bazarish::log::warn("panel setup refused: {}", error.what());
            sendHtml(response, setupPage(error.what()), 401);
            return;
        }
        linkServices();
    }));

    http_->get("/login", filled([this, signedIn](
                             const http::Request& request, http::Response& response) {
        if (settings_->unclaimed()) {
            redirectTo(response, "/setup");
            return;
        }
        if (signedIn(request)) {
            redirectTo(response, "/");
            return;
        }
        sendHtml(response, loginForm(std::string(), response));
    }));

    http_->post("/login-scan", filled([this, signedIn](
                                   const http::Request& request, http::Response& response) {
        if (settings_->unclaimed()) {
            redirectTo(response, "/setup");
            return;
        }
        if (signedIn(request)) {
            redirectTo(response, "/");
            return;
        }
        sendHtml(response, loginForm(std::string(), response, SignInCode::eShown));
    }));

    http_->get("/login/wait", filled([this](const http::Request& request, http::Response& response) {
        const std::optional<ServiceEntry> node = serviceOfKind(kServerServiceKind);
        if (!node.has_value()) {
            sendJson(response, nlohmann::json{{"state", "gone"}});
            return;
        }
        const JsonResult claimed = callJson(*node, identity_, credential_, "POST", routes::kLoginClaim,
            nlohmann::json{{"nonce", request.query("nonce")},
                {"token", request.cookie(kSignInCookie)}}
                .dump());
        if (!claimed.ok) {
            sendError(response, 502, failureText(claimed));
            return;
        }
        const nlohmann::json claim = bazarish::parseJson(claimed.body);
        std::string state = claim.at("state").get<std::string>();
        if (state == "signed") {
            try {
                const std::string fingerprint = auth_.login(claim.at("challenge").get<std::string>(),
                    claim.at("blob").get<std::string>(), nowSeconds());
                setSessionCookie(response, sessions_.create(fingerprint, nowSeconds()));
                state = "signedIn";
            } catch (const std::exception& error) {
                bazarish::log::warn("panel sign-in refused: {}", error.what());
                state = "gone";
            }
        }
        sendJson(response, nlohmann::json{{"state", state}});
    }));

    http_->post("/login", filled([this](
                              const http::Request& request, http::Response& response) {
        if (settings_->unclaimed()) {
            redirectTo(response, "/setup");
            return;
        }
        try {
            const std::string fingerprint
                = auth_.login(request.param("challenge"), request.param("blob"), nowSeconds());
            setSessionCookie(response, sessions_.create(fingerprint, nowSeconds()));
            redirectTo(response, "/");
        } catch (const std::exception& error) {
            bazarish::log::warn("panel sign-in refused: {}", error.what());
            sendHtml(response, loginForm(error.what(), response), 401);
        }
    }));

    http_->post("/logout", filled([this](const http::Request& request, http::Response& response) {
        sessions_.destroy(request.cookie(kCookieName));
        clearSessionCookie(response);
        redirectTo(response, "/login");
    }));

    http_->get("/", filled([this, signedIn](
                        const http::Request& request, http::Response& response) {
        if (settings_->unclaimed()) {
            redirectTo(response, "/setup");
            return;
        }
        if (!signedIn(request)) {
            redirectTo(response, "/login");
            return;
        }
        sendHtml(response, assets_.render("index.html", {{"version", options_.version}}));
    }));

    http_->get(kLogsPagePath, filled([this, signedIn](
                                  const http::Request& request, http::Response& response) {
        if (!signedIn(request)) {
            redirectTo(response, "/login");
            return;
        }
        sendHtml(response, assets_.render("logs.html", {}));
    }));

    http::SocketRoutes logs;
    logs.admit = [this, signedIn](const http::Request& request) -> std::optional<http::Response> {
        if (!signedIn(request)) {
            return refusal(401, "not signed in");
        }
        if (!sameOrigin(request)) {
            return refusal(403, "a log window opens only from this panel's own pages");
        }
        const std::optional<std::uint64_t> after = lineNumber(request.query("after"));
        if (!after.has_value() || (*after > 0 && request.query("instance").empty())) {
            return refusal(400, "\"after\" is a line number of the named \"instance\"");
        }
        if (!logSource(request).has_value()) {
            return refusal(404, "the panel lists no such service");
        }
        return std::nullopt;
    };
    logs.opened = [this](const http::SocketPtr& socket, const http::Request& request) {
        const std::optional<ServiceEntry> service = logSource(request);
        if (!service.has_value()) {
            refuseLogWindow(*socket, "the panel lists no such service");
            return;
        }
        const std::string token = request.cookie(kCookieName);
        logWindows_.open(http_->executor(), socket,
            LogWindow{*service, logsPathOf(service->kind),
                lineNumber(request.query("after")).value_or(0), request.query("instance"),
                [this, token]() { return sessionAdmin(token); }});
    };
    http_->upgrade(kLogsSocketPath, std::move(logs));

    registerApi(*http_, [this](const http::Request& request) -> std::optional<std::string> {
        const std::string token = request.cookie(kCookieName);
        if (!sessionAdmin(token)) {
            return std::nullopt;
        }
        return sessions_.holder(token, nowSeconds());
    });

    http_->post(kLocalInvitePath, filled([this](const http::Request& request, http::Response& response) {
        if (localToken_.empty()
            || !bazarish::service::constantTimeEqual(
                request.header(bazarish::admin::kLocalHeader), localToken_)) {
            sendError(response, 403, "only this host makes an invite this way");
            return;
        }
        sendJson(response, inviteMade());
    }));
}

void HttpApi::registerApi(http::Server& server, const Admit& admit)
{
    server.get(kManageHelloPath, filled([this](const http::Request&, http::Response& response) {
        sendJson(response, nlohmann::json{{"kind", kManageKindServer}, {"version", options_.version}});
    }));

    const auto api = [admit](auto handler) {
        return filled([admit, handler](const http::Request& request, http::Response& response) {
            if (!admit(request).has_value()) {
                sendError(response, 401, "not signed in");
                return;
            }
            try {
                handler(request, response);
            } catch (const nlohmann::json::exception& error) {
                sendError(response, 400, error.what());
            }
        });
    };

    server.get("/api/services", api([this](const http::Request&, http::Response& response) {
        const std::vector<ServiceEntry> all = settings_->get().services;
        std::vector<std::future<HealthResult>> probes;
        probes.reserve(all.size());
        for (const ServiceEntry& service : all) {
            probes.push_back(std::async(std::launch::async,
                [this, service]() { return probeHealth(service, identity_, credential_); }));
        }
        nlohmann::json services = nlohmann::json::array();
        for (std::size_t i = 0; i < all.size(); ++i) {
            const HealthResult health = probes[i].get();
            services.push_back(nlohmann::json{
                {"name", all[i].name},
                {"kind", all[i].kind},
                {"url", all[i].url},
                {"up", health.reachable},
                {"status", health.status},
                {"error", health.error},
                {"latencyMs", health.latencyMs},
                {"version", health.version},
                {"uptimeSeconds", health.uptime},
                {"ramBytes", health.ramBytes},
                {"ramPeakBytes", health.ramPeakBytes},
                {"requestsLastMinute", health.requestsLastMinute},
                {"requestsLastHour", health.requestsLastHour},
                {"requestsLastDay", health.requestsLastDay},
                {"inFlight", health.inFlight},
                {"sessions", health.sessions},
                {"destinations", health.destinations},
                {"streams", health.streams},
                {"refused", health.refused},
                {"router", health.router},
            });
        }
        sendJson(response, nlohmann::json{{"services", services}});
    }));

    server.get("/api/users", api([this](const http::Request& request, http::Response& response) {
        std::string query = "/v1/account/users?q=" + percentEncode(request.query("q"))
            + "&state=" + percentEncode(request.query("state"));
        if (const std::string limit = request.query("limit"); !limit.empty()) {
            query += "&limit=" + percentEncode(limit);
        }
        if (const std::string offset = request.query("offset"); !offset.empty()) {
            query += "&offset=" + percentEncode(offset);
        }
        proxyToNode(response, "GET", query, std::string());
    }));

    server.post("/api/qr", api([](const http::Request& request, http::Response& response) {
        const nlohmann::json body = bazarish::parseJson(request.body);
        sendJson(response, nlohmann::json{{"svg", qr::svg(body.at("text").get<std::string>())}});
    }));

    server.post("/api/approve", api([this](const http::Request& request, http::Response& response) {
        const nlohmann::json body = bazarish::parseJson(request.body);
        proxyToNode(response, "POST", routes::kAccountApprove,
            nlohmann::json{{"user", body.at("user")}}.dump());
    }));

    server.post("/api/undelegate", api([this](
                                       const http::Request& request, http::Response& response) {
        const nlohmann::json body = bazarish::parseJson(request.body);
        proxyToNode(response, "POST", routes::kAccountUndelegate,
            nlohmann::json{{"user", body.at("user")},
                {"message", body.value("message", std::string())}}
                .dump());
    }));

    server.post("/api/delete", api([this](const http::Request& request, http::Response& response) {
        const nlohmann::json body = bazarish::parseJson(request.body);
        proxyToNode(response, "DELETE",
            "/v1/account/user?user=" + percentEncode(body.at("user").get<std::string>()), {});
    }));

    server.post("/api/ban", api([this](const http::Request& request, http::Response& response) {
        const nlohmann::json body = bazarish::parseJson(request.body);
        proxyToNode(response, "POST", routes::kAccountBan,
            nlohmann::json{{"user", body.at("user")}, {"reason", body.value("reason", std::string())}}
                .dump());
    }));

    server.post("/api/unban", api([this](const http::Request& request, http::Response& response) {
        const nlohmann::json body = bazarish::parseJson(request.body);
        proxyToNode(response, "POST", routes::kAccountUnban,
            nlohmann::json{{"user", body.at("user")}}.dump());
    }));

    server.get("/api/account", api([this](
                                   const http::Request& request, http::Response& response) {
        const std::optional<ServiceEntry> core = serviceOfKind(kServerCoreKind);
        if (!core.has_value()) {
            sendError(response, 503, "no server-core configured in this panel");
            return;
        }
        const JsonResult account = callJson(*core, identity_, credential_, "GET",
            "/v1/messaging/account?user=" + percentEncode(request.query("user")));
        if (account.status == 0) {
            bazarish::log::warn("server-core unreachable: {}", account.error);
            sendError(response, 502,
                account.error.empty() ? "server-core unreachable" : account.error);
            return;
        }
        sendJsonText(response, account.body, account.status);
    }));

    server.get("/api/settings", api([this](const http::Request&, http::Response& response) {
        const std::optional<ServiceEntry> node = serviceOfKind(kServerServiceKind);
        if (!node.has_value()) {
            sendError(response, 503, "the panel lists no server service it can reach");
            return;
        }
        const JsonResult settings
            = callJson(*node, identity_, credential_, "GET", routes::kAccountSettings);
        if (!settings.ok) {
            bazarish::log::warn("server-service settings unavailable: {}", settings.error);
            sendJsonText(response, settings.body, settings.status == 0 ? 502 : settings.status);
            return;
        }
        const JsonResult totals
            = callJson(*node, identity_, credential_, "GET", routes::kAccountTotals);
        if (!totals.ok) {
            bazarish::log::warn("server-service totals unavailable: {}", totals.error);
            sendJsonText(response, totals.body, totals.status == 0 ? 502 : totals.status);
            return;
        }
        nlohmann::json merged = bazarish::parseJson(settings.body);
        merged.update(bazarish::parseJson(totals.body));
        merged["diskUsedBytes"] = nullptr;
        merged["diskError"] = "no server-core configured in this panel";
        if (const std::optional<ServiceEntry> core = serviceOfKind(kServerCoreKind);
            core.has_value()) {
            const JsonResult disk
                = callJson(*core, identity_, credential_, "GET", routes::kMessagingStorage, {}, kSlowAnswer);
            if (disk.ok) {
                merged["diskUsedBytes"] = bazarish::parseJson(disk.body).at("usedBytes");
                merged["diskError"] = "";
            } else {
                bazarish::log::warn("storage usage unavailable: {}", disk.error);
                merged["diskError"] = disk.error.empty() ? "server-core unreachable" : disk.error;
            }
        }
        sendJson(response, merged);
    }));

    server.put("/api/settings", api([this](const http::Request& request, http::Response& response) {
        proxyToNode(response, "PUT", routes::kAccountSettings, request.body);
    }));

    const auto toService = [this](const http::Request& request, http::Response& response,
                               const std::string& method,
                               std::string (*const pathOf)(const std::string&)) {
        const std::string name = request.query("service");
        const std::string kind = request.query("kind");
        std::optional<ServiceEntry> service;
        if (!name.empty()) {
            service = serviceNamed(name);
        } else if (kind == kServerCoreKind || kind == kServerServiceKind) {
            service = serviceOfKind(kind);
        } else {
            sendError(response, 400,
                "the panel has one " + std::string(kServerCoreKind) + " and one "
                    + kServerServiceKind + "; anything else is asked for by name");
            return;
        }
        if (!service.has_value()) {
            sendError(response, 503,
                "the panel lists no " + (name.empty() ? kind : "\"" + name + "\"")
                    + " the panel can reach");
            return;
        }
        const std::string path = pathOf(service->kind);
        if (path.empty()) {
            sendError(response, 400, "a " + service->kind + " does not answer this here");
            return;
        }
        const JsonResult result
            = callJson(*service, identity_, credential_, method, path, request.body);
        if (result.status == 0) {
            bazarish::log::warn("{} unreachable: {}", service->name, result.error);
            sendError(response, 502,
                result.error.empty() ? service->name + " unreachable" : result.error);
            return;
        }
        const bool linksGateways = service->kind == kServerCoreKind || service->kind == kFacadeKind;
        if (method != "PUT" || !result.ok || !linksGateways) {
            sendJsonText(response, result.body, result.status);
            return;
        }
        nlohmann::json answer = bazarish::parseJson(result.body);
        answer["gatewayLinkErrors"]
            = linkErrorsOf(linkGateways(settings_->get().services, identity_, credential_));
        sendJson(response, answer, result.status);
    };

    server.get("/api/facades", api([this](const http::Request&, http::Response& response) {
        const std::vector<ServiceEntry> services = settings_->get().services;
        nlohmann::json described = nlohmann::json::array();
        std::string describedError = "the panel lists no server service";
        if (const std::optional<ServiceEntry> node = serviceOfKind(kServerServiceKind);
            node.has_value()) {
            const JsonResult shown
                = callJson(*node, identity_, credential_, "GET", routes::kAccountSettings);
            if (shown.ok) {
                described = bazarish::parseJson(shown.body).value(
                    "facades", nlohmann::json::array());
                describedError.clear();
            } else {
                describedError = failureText(shown);
            }
        }
        const std::vector<FacadeReport> reports = facadeReports(services, identity_, credential_);
        nlohmann::json facades = nlohmann::json::array();
        std::size_t next = 0;
        for (const ServiceEntry& service : services) {
            if (service.kind != kFacadeKind) {
                continue;
            }
            const FacadeReport& report = reports.at(next++);
            bool inDescriptor = false;
            for (const nlohmann::json& address : described) {
                inDescriptor
                    = inDescriptor || (!report.address.empty() && address == report.address);
            }
            facades.push_back({
                {"name", service.name},
                {"ops", service.url},
                {"address", report.address},
                {"error", report.error},
                {"inDescriptor", inDescriptor},
            });
        }
        sendJson(response,
            nlohmann::json{{"facades", facades}, {"descriptor", described},
                {"descriptorError", describedError}});
    }));

    server.post("/api/facade/new-address", api([this](const http::Request& request,
                                                  http::Response& response) {
        const std::vector<ServiceEntry> services = settings_->get().services;
        const std::optional<ServiceEntry> facade = serviceNamed(request.query("service"));
        if (!facade.has_value() || facade->kind != kFacadeKind) {
            sendError(response, 404, "the panel lists no such facade");
            return;
        }
        const JsonResult minted
            = callJson(*facade, identity_, credential_, "POST", "/new-address");
        if (!minted.ok) {
            sendError(response, minted.status == 0 ? 502 : minted.status, failureText(minted));
            return;
        }
        const nlohmann::json answer = bazarish::parseJson(minted.body);
        const std::string address = answer.at("address").get<std::string>();
        const std::string previous = answer.at("previousAddress").get<std::string>();
        bazarish::log::info("facade {} has a new address", facade->name);
        const std::string descriptorError
            = publishFacades(services, identity_, credential_, {{facade->name, address}});
        nlohmann::json gateways = nlohmann::json::array();
        for (const GatewayRepoint& repointed :
            repointGateways(services, previous, address, identity_, credential_)) {
            gateways.push_back({{"name", repointed.name}, {"changed", repointed.changed},
                {"error", repointed.error}});
        }
        sendJson(response,
            nlohmann::json{{"address", address}, {"descriptorError", descriptorError},
                {"gateways", gateways}});
    }));

    server.get("/api/service-settings", api([toService](
                                            const http::Request& request,
                                            http::Response& response) {
        toService(request, response, "GET", settingsPathOf);
    }));

    server.get("/api/service-router", api([toService](
                                          const http::Request& request,
                                          http::Response& response) {
        toService(request, response, "GET", routerPathOf);
    }));

    server.put("/api/service-settings", api([toService](
                                            const http::Request& request,
                                            http::Response& response) {
        toService(request, response, "PUT", settingsPathOf);
    }));

    server.post("/api/restart", api([toService](
                                    const http::Request& request, http::Response& response) {
        toService(request, response, "POST", restartPathOf);
    }));

    server.get("/api/panel", api([this](const http::Request&, http::Response& response) {
        const Config panel = settings_->get();
        sendJson(response,
            nlohmann::json{
                {"admins", panel.admins},
                {"consumer",
                    {{"name", panel.consumer.name}, {"place", panel.consumer.place},
                        {"role", panel.consumer.role}}},
                {"listen", {{"host", panel.listenHost}, {"port", panel.listenPort}}},
                {"services", servicesJson(panel.services)},
                {"fingerprint", identity_.fingerprint()},
                {"configPath", settings_->configPath().string()},
                {"stateDir", panel.stateDir},
                {"assetsDir", panel.assetsDir},
                {"version", options_.version},
            });
    }));

    server.post("/api/panel/restart", api([this](
                                          const http::Request&, http::Response& response) {
        if (!options_.requestRestart) {
            sendError(response, 503,
                "this panel cannot restart itself: it was started without a supervisor");
            return;
        }
        bazarish::log::info("restarting at the operator's request");
        options_.requestRestart();
        sendJson(response, nlohmann::json{{"restarting", true}});
    }));

    server.put("/api/panel", api([this](const http::Request& request, http::Response& response) {
        try {
            const nlohmann::json body = bazarish::parseJson(request.body);
            const Config panel = settings_->update([&body](Config& edited) {
                if (body.contains("admins")) {
                    std::vector<std::string> admins;
                    for (const nlohmann::json& entry : body.at("admins")) {
                        const std::string fingerprint = entry.get<std::string>();
                        if (fingerprint.empty()) {
                            continue;
                        }
                        if (!isFingerprint(fingerprint)) {
                            throw std::invalid_argument(
                                "not a 52-character fingerprint: " + fingerprint);
                        }
                        admins.push_back(fingerprint);
                    }
                    if (admins.empty()) {
                        throw std::invalid_argument("a panel needs at least one administrator");
                    }
                    edited.admins = std::move(admins);
                }
                if (body.contains("consumer")) {
                    const nlohmann::json& consumer = body.at("consumer");
                    service::LoginConsumer wanted;
                    wanted.name = consumer.value("name", edited.consumer.name);
                    wanted.place = consumer.value("place", edited.consumer.place);
                    wanted.role = consumer.value("role", edited.consumer.role);
                    try {
                        service::requireUsableConsumer(wanted);
                    } catch (const std::exception& error) {
                        throw std::invalid_argument(error.what());
                    }
                    edited.consumer = wanted;
                }
                readEndpointInto(body, "listen", edited.listenHost, edited.listenPort);
                if (body.contains("services")) {
                    edited.services = servicesFromJson(body.at("services"));
                }
            });
            nlohmann::json answer = syncedServices(panel.services, identity_, credential_);
            answer["admins"] = panel.admins;
            sendJson(response, answer);
        } catch (const std::invalid_argument& error) {
            sendError(response, 400, error.what());
        } catch (const nlohmann::json::exception& error) {
            sendError(response, 400, error.what());
        } catch (const std::exception& error) {
            sendError(response, 500, error.what());
        }
    }));

    server.put("/api/quota", api([this](const http::Request& request, http::Response& response) {
        const nlohmann::json body = bazarish::parseJson(request.body);
        proxyToNode(response, "PUT", routes::kAccountQuota,
            nlohmann::json{{"user", body.at("user")}, {"quotaBytes", body.at("quotaBytes")}}
                .dump());
    }));

    server.get("/api/me", filled([this, admit](const http::Request& request, http::Response& response) {
        const std::optional<std::string> you = admit(request);
        if (!you.has_value()) {
            sendError(response, 401, "not signed in");
            return;
        }
        sendJson(response,
            nlohmann::json{{"you", *you}, {"version", options_.version},
                {"manageAddress", keyedManageAddress()}});
    }));

    server.post("/api/admin/invite", api([this](const http::Request&, http::Response& response) {
        sendJson(response, inviteMade());
    }));

    server.get("/api/device", api([this](const http::Request&, http::Response& response) {
        const std::string made = adminLink({});
        sendJson(response, nlohmann::json{{"link", made}, {"qr", qr::svg(made)}});
    }));

    server.get("/api/service-front", api([toService](const http::Request& request, http::Response& response) {
        toService(request, response, "GET", frontPathOf);
    }));

    server.put("/api/service-front", api([toService](const http::Request& request, http::Response& response) {
        toService(request, response, "PUT", frontPathOf);
    }));

    server.get("/api/service-addresses", api([toService](const http::Request& request, http::Response& response) {
        toService(request, response, "GET", addressesPathOf);
    }));

    server.put("/api/service-addresses", api([toService](const http::Request& request, http::Response& response) {
        toService(request, response, "PUT", addressesPathOf);
    }));

    server.get("/api/service-logs", api([this](const http::Request& request, http::Response& response) {
        const std::optional<ServiceEntry> service = logSource(request);
        const std::optional<std::uint64_t> after = lineNumber(request.query("after"));
        if (!service.has_value() || !after.has_value()) {
            sendError(response, 404, "the panel lists no such service, or \"after\" is not a line number");
            return;
        }
        const JsonResult page = logsPage(*service, identity_, credential_,
            logsPathOf(service->kind) + "?after=" + std::to_string(*after));
        if (page.status == 0) {
            sendError(response, 502, page.error.empty() ? service->name + " unreachable" : page.error);
            return;
        }
        sendJsonText(response, page.body, page.status);
    }));
}

std::optional<std::string> HttpApi::signedAdmin(const http::Request& request)
{
    try {
        return auth::authorizeRequestTo(http::collectAuthHeaders(request), manageKey_->identity.fingerprint(),
            nowSeconds(), request.method, request.target, Bytes(request.body.begin(), request.body.end()),
            settings_->get().admins, replay_);
    } catch (const std::exception& error) {
        bazarish::log::debug("a panel call over I2P was refused: {}", error.what());
        return std::nullopt;
    }
}

std::string HttpApi::adminLink(const std::string& invite) const
{
    return manageLink(kServerAdminKind, manageAddress(), manageKey_->identity.fingerprint(), invite);
}

nlohmann::json HttpApi::inviteMade()
{
    const AdminInvite invite = invites_.issue(nowSeconds());
    const std::string made = adminLink(invite.secret);
    return {{"link", made}, {"expiresAt", invite.expiresAt}, {"qr", qr::svg(made)}};
}

int HttpApi::bindManage()
{
    manageKey_ = std::make_shared<const peer::NodeKey>(
        peer::loadOrMakeNodeKey(std::filesystem::path(settings_->get().stateDir) / kManageNodeKeyFile));
    http::Server::Options routes;
    routes.listen = false;
    routes.threads = kManageThreads;
    manageRoutes_ = std::make_unique<http::Server>(routes);
    manageRoutes_->start();
    http::Server::Options inner;
    inner.port = 0;
    inner.threads = kManageThreads;
    manage_ = std::make_unique<http::Server>(inner);
    peer::serve(*manage_, [key = manageKey_] { return key; }, *manageRoutes_);
    registerApi(*manageRoutes_, [this](const http::Request& request) { return signedAdmin(request); });
    manageRoutes_->post("/api/admin/join", filled([this](const http::Request& request, http::Response& response) {
        try {
            const std::string fingerprint = auth::verifyRequestTo(http::collectAuthHeaders(request),
                manageKey_->identity.fingerprint(), nowSeconds(), request.method, request.target,
                Bytes(request.body.begin(), request.body.end()), replay_);
            const nlohmann::json body = bazarish::parseJson(request.body);
            if (!invites_.take(body.value("invite", std::string()), nowSeconds())) {
                throw std::runtime_error("the invite is used or has expired");
            }
            if (settings_->addAdmin(fingerprint)) {
                bazarish::log::info(
                    "{} administers this panel now", bazarish::log::redact(fingerprint));
                linkServices();
            }
            sendJson(response, nlohmann::json{{"ok", true}, {"you", fingerprint}});
        } catch (const std::exception& error) {
            bazarish::log::warn("an administrator invite was refused: {}", error.what());
            sendError(response, 403, error.what());
        }
    }));
    const int port = manage_->start();
    if (port == 0) {
        throw std::runtime_error("cannot open the loopback listener behind the management address");
    }
    return port;
}

void HttpApi::linkServices()
{
    try {
        for (const nlohmann::json& failures : syncedServices(settings_->get().services, identity_, credential_)) {
            for (const nlohmann::json& failure : failures) {
                bazarish::log::warn("services not linked: {}", failure.get<std::string>());
            }
        }
    } catch (const std::exception& error) {
        bazarish::log::warn("the services were not written: {}", error.what());
    }
}

void HttpApi::publish(i2p::Router& router, const i2p::Privacy privacy, const int managePort)
{
    front_ = std::make_unique<server::I2pFront>(router,
        server::I2pFront::keysAt(std::filesystem::path(settings_->get().stateDir) / kManageKeysFile), privacy,
        kManageLabel, managePort);
    const std::string address = front_->address();
    {
        const std::lock_guard<std::mutex> lock(addressMutex_);
        manageAddress_ = address;
    }
    bazarish::log::info("managed at {}", address);
}

std::string HttpApi::keyedManageAddress() const
{
    const std::string address = manageAddress();
    if (!manageKey_ || address.empty()) {
        return {};
    }
    return peer::formatAddress(peer::Address{address, manageKey_->identity.fingerprint()});
}

std::string HttpApi::manageAddress() const
{
    const std::lock_guard<std::mutex> lock(addressMutex_);
    return manageAddress_;
}

int HttpApi::bind(const std::string& host, const int port)
{
    http::Server::Options options;
    options.denyFraming = true;
    options.host = host;
    options.port = port;
    options.hosts = panelHosts(host, settings_->get().consumer);
    http_ = std::make_unique<http::Server>(options);
    localToken_ = toHex(randomBytes(kLocalTokenBytes));
    writePrivateFile(std::filesystem::path(settings_->get().stateDir) / kLocalTokenFile, localToken_);
    registerRoutes();
    try {
        return http_->start();
    } catch (const std::exception& error) {
        bazarish::log::error("cannot listen on {}:{}: {}", host, port, error.what());
        return 0;
    }
}

std::size_t HttpApi::logWindowsOpen() const
{
    return logWindows_.count();
}

void HttpApi::wait()
{
    stopGate_.wait();
}

void HttpApi::stop()
{
    stopGate_.stop();
    if (front_) {
        front_->stop();
    }
    if (manage_) {
        manage_->stop();
    }
    if (manageRoutes_) {
        manageRoutes_->stop();
    }
    if (http_) {
        http_->stop();
    }
}

}  // namespace bazarish::admin
