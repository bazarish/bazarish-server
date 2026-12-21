// Bazarish project (c) 2026
#include "TunnelFace.hpp"

#include <bazarish/Clock.hpp>
#include <bazarish/Errors.hpp>
#include <bazarish/HttpResponses.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/Padding.hpp>
#include <bazarish/PlainText.hpp>
#include <bazarish/Tunnel.hpp>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <stdexcept>
#include <utility>

namespace bazarish::server {

namespace {

constexpr std::size_t kRefusalNoiseBytes = 64;

Bytes bodyBytes(const http::Request& request)
{
    return Bytes(request.body.begin(), request.body.end());
}

using http::errorResponse;

Caller refusal(http::Response response)
{
    Caller refused;
    refused.refused = std::move(response);
    return refused;
}

bool namesTunnel(const std::string& path)
{
    return path == tunnel::kTunnelPath || path == tunnel::kNodeTunnelPath;
}

}  // namespace

TunnelFace::TunnelFace(
    std::shared_ptr<Key> sealingKey, std::string serverFingerprint, Admits admits)
    : sealingKey_(std::move(sealingKey))
    , serverFingerprint_(std::move(serverFingerprint))
    , admits_(std::move(admits))
{
    if (serverFingerprint_.empty()) {
        throw std::invalid_argument("a tunnel answers for a server named by its fingerprint");
    }
    if (!admits_) {
        throw std::invalid_argument("a tunnel tells the accounts its server serves from strangers");
    }
}

void TunnelFace::serve(
    const http::Request& request, http::Server& routes, http::Responder respond)
{
    const Bytes frame(request.body.begin(), request.body.end());
    const auto refuse = [respond]() {
        http::Response response;
        response.contentType = "application/octet-stream";
        const Bytes noise = padToLadder(randomBytes(kRefusalNoiseBytes));
        response.body = std::string(noise.begin(), noise.end());
        respond(std::move(response));
    };
    const auto sealed = [respond](const Bytes& body) {
        http::Response response;
        response.contentType = "application/octet-stream";
        response.body = std::string(body.begin(), body.end());
        respond(std::move(response));
    };

    if (tunnel::isHello(frame)) {
        try {
            const tunnel::Hello hello = tunnel::openHello(frame, *sealingKey_);
            const auth::DeviceCaller caller = auth::verifyDeviceRequest(hello.signature,
                nowSeconds(), tunnel::kHelloMethod, tunnel::kHelloPath,
                tunnel::helloSigned(hello.secret, serverFingerprint_).bytes(), replays_);
            const SessionStore::Standing standing = admits_(caller)
                ? SessionStore::Standing::eKnown
                : SessionStore::Standing::eStranger;
            std::int64_t expiresUnix = 0;
            const std::string id
                = sessions_.open(caller, hello.secret, nowSeconds(), expiresUnix, standing);
            sessions_.setTunnelKey(id, tunnel::deriveTunnelKey(hello.secret, id));
            sealed(tunnel::sealWelcome({expiresUnix}, Key::fromPublicDer(hello.replyKeyDer)));
        } catch (const std::exception& error) {
            log::debug("a tunnel did not open: {}", error.what());
            refuse();
        }
        return;
    }

    std::string handle;
    std::optional<SessionStore::Session> session;
    try {
        handle = tunnel::handleOf(frame);
        session = sessions_.findByHandle(handle, nowSeconds());
    } catch (const std::exception& error) {
        log::debug("tunnel frame not addressed to any tunnel: {}", error.what());
        refuse();
        return;
    }
    if (!session.has_value() || session->tunnelKey.empty()) {
        log::debug("tunnel frame names a tunnel this server does not hold");
        refuse();
        return;
    }
    http::Request carried;
    try {
        const tunnel::Request inner
            = tunnel::decodeRequest(
                tunnel::open(frame, session->tunnelKey, tunnel::Direction::eRequest, handle));
        carried.method = inner.method;
        carried.path = inner.path;
        carried.target = inner.query.empty() ? inner.path : inner.path + "?" + inner.query;
        carried.body = std::string(inner.body.bytes().begin(), inner.body.bytes().end());
        for (const auto& [name, value] : inner.headers) {
            carried.headers[asciiLower(name)] = value;
        }
        if (!inner.contentType.empty()) {
            carried.headers["content-type"] = inner.contentType;
        }
    } catch (const std::exception& error) {
        log::debug("tunnel frame did not open: {}", error.what());
        refuse();
        return;
    }
    if (namesTunnel(carried.path)) {
        log::debug("a tunnel frame carried another tunnel frame");
        refuse();
        return;
    }
    const SecretBytes tunnelKey = session->tunnelKey;
    routes.dispatch(carried,
        [respond = std::move(respond), handle, tunnelKey](http::Response answer) {
            tunnel::Response inner;
            inner.status = answer.status;
            inner.contentType = answer.contentType;
            inner.body = Bytes(answer.body.begin(), answer.body.end());
            const Bytes body = tunnel::carry(
                handle, tunnelKey, tunnel::Direction::eAnswer, tunnel::encodeResponse(inner));
            http::Response outer;
            outer.contentType = "application/octet-stream";
            outer.body = std::string(body.begin(), body.end());
            respond(std::move(outer));
        });
}

Caller TunnelFace::authenticate(const http::Request& request)
{
    const auth::Headers authHeaders = http::collectAuthHeaders(request);
    if (auth::hasSessionHeaders(authHeaders)) {
        const std::string handle = authHeaders.at(auth::kHeaderSession);
        const std::optional<SessionStore::Session> session
            = sessions_.findByHandle(handle, nowSeconds());
        if (!session.has_value()) {
            return refusal(
                errorResponse(401, ErrorCode::eSessionInvalid, "unknown or expired session"));
        }
        try {
            const std::uint64_t seq = auth::verifyMac(authHeaders, session->key, nowSeconds(),
                request.method, request.target, bodyBytes(request));
            if (!sessions_.acceptSeq(handle, seq, nowSeconds())) {
                return refusal(
                    errorResponse(401, ErrorCode::eSessionInvalid, "sequence replayed"));
            }
        } catch (const std::exception& error) {
            return refusal(errorResponse(401, ErrorCode::eSessionInvalid, error.what()));
        }
        return Caller{session->caller.user, session->caller.device, session->caller.role,
            session->caller.certDer, std::nullopt};
    }
    try {
        const auth::DeviceCaller caller = auth::verifyDeviceRequest(authHeaders, nowSeconds(),
            request.method, request.target, bodyBytes(request), replays_);
        return Caller{caller.user, caller.device, caller.role, caller.certDer, std::nullopt};
    } catch (const std::exception& error) {
        return refusal(errorResponse(401, ErrorCode::eRequestFailed, error.what()));
    }
}

}  // namespace bazarish::server
