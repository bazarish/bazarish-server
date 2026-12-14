// Bazarish project (c) 2026
#include "NodeCards.hpp"

#include <ServiceRoutes.hpp>

#include <bazarish/KeyedSeal.hpp>
#include <bazarish/Auth.hpp>
#include <bazarish/Certificates.hpp>
#include <bazarish/Clock.hpp>
#include <bazarish/HttpClient.hpp>
#include <bazarish/JsonRead.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <stdexcept>

namespace bazarish::server {

namespace {

constexpr int kFound = 200;
constexpr int kNotFound = 404;

}  // namespace

NodeCards::NodeCards(NodeAddress node, std::shared_ptr<const Identity> identity)
    : node_(std::move(node))
    , identity_(std::move(identity))
{
    if (!node_.tls || node_.pin.empty()) {
        throw std::invalid_argument("the server service is reached over TLS with its key pinned");
    }
}

std::optional<HeldCard> NodeCards::card(const std::string& user)
{
    const std::optional<Held> found = held(user);
    if (!found.has_value()) {
        return std::nullopt;
    }
    return found->card;
}

std::optional<Revocation> NodeCards::revocation(const std::string& user)
{
    const std::optional<Held> found = held(user);
    if (!found.has_value()) {
        return std::nullopt;
    }
    return found->revocation;
}

std::optional<NodeCards::Held> NodeCards::held(const std::string& user)
{
    const std::int64_t now = nowSeconds();
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = cached_.find(user);
        if (found != cached_.end() && now - found->second.fetchedAt < kCacheSeconds) {
            return found->second;
        }
        const auto missing = unknown_.find(user);
        if (missing != unknown_.end() && now - missing->second < kUnknownCacheSeconds) {
            return std::nullopt;
        }
    }
    http::ClientRequest lookup;
    lookup.method = "GET";
    lookup.target = std::string(routes::kAccountCard) + "?user=" + user;
    lookup.headers = auth::signRequest(*identity_, now, "GET", lookup.target, {});
    http::ClientOptions options;
    options.tls = node_.tls;
    options.pin = node_.pin;
    options.connectTimeout = kTimeout;
    options.readTimeout = kTimeout;
    options.writeTimeout = kTimeout;
    const http::ClientResponse answer = http::request(node_.host, node_.port, lookup, options);
    if (answer.status == kNotFound) {
        const std::lock_guard<std::mutex> lock(mutex_);
        noteUnknownLocked(user, now);
        return std::nullopt;
    }
    if (answer.status != kFound) {
        throw std::runtime_error(
            "the server service answered a card lookup with HTTP " + std::to_string(answer.status));
    }
    const nlohmann::json found = parseJson(answer.body);
    Held fetched;
    fetched.fetchedAt = now;
    fetched.card = HeldCard{fromBase64(found.at("card").get<std::string>()),
        linkKeyFromText(found.at("cardKey").get<std::string>())};
    const ContactCard verified = ContactCard::verify(fetched.card.der);
    if (found.at("user").get<std::string>() != user || verified.fingerprint() != user) {
        throw std::runtime_error("the server service answered a card lookup with another account's card");
    }
    fetched.revocation = verified.revocation;
    const std::lock_guard<std::mutex> lock(mutex_);
    unknown_.erase(user);
    cached_[user] = fetched;
    return fetched;
}

void NodeCards::noteUnknownLocked(const std::string& user, const std::int64_t now)
{
    std::erase_if(unknown_, [now](const auto& held) { return now - held.second >= kUnknownCacheSeconds; });
    if (unknown_.size() >= kMaxUnknownHeld && unknown_.count(user) == 0) {
        const auto oldest = std::min_element(unknown_.begin(), unknown_.end(),
            [](const auto& left, const auto& right) { return left.second < right.second; });
        unknown_.erase(oldest);
    }
    unknown_[user] = now;
}

void NodeCards::forget(const std::string& user)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    cached_.erase(user);
    unknown_.erase(user);
}

}  // namespace bazarish::server
