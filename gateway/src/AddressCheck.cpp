// Bazarish project (c) 2026
#include "AddressCheck.hpp"

#include <FrontSpec.hpp>

#include <bazarish/Bytes.hpp>
#include <bazarish/Crypto.hpp>
#include <bazarish/GatewayChannel.hpp>
#include <bazarish/GatewayProtocol.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/Tls.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/ssl.hpp>
#include <boost/beast/websocket.hpp>
#include <boost/beast/websocket/ssl.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <exception>
#include <optional>
#include <stdexcept>
#include <utility>

namespace bazarish::gateway {

namespace {

namespace asio = boost::asio;
namespace beast = boost::beast;
namespace ssl = boost::asio::ssl;
using asio::ip::tcp;

constexpr std::size_t kTokenBytes = 16;
constexpr std::chrono::seconds kDialLimit{20};
constexpr char kHttps[] = "https://";
constexpr char kHttp[] = "http://";

struct Dialed {
    bool tls = false;
    std::string host;
    std::string port;
};

Dialed dialedFrom(const std::string& address)
{
    Dialed dialed;
    dialed.tls = address.starts_with(kHttps);
    std::string rest = address.substr(std::string(dialed.tls ? kHttps : kHttp).size());
    const std::size_t hostEnd = rest.starts_with('[') ? rest.find(']') : std::string::npos;
    const std::size_t colon = rest.find(':', hostEnd == std::string::npos ? 0 : hostEnd);
    dialed.port = colon != std::string::npos ? rest.substr(colon + 1)
        : std::to_string(dialed.tls ? server::kFrontDefaultPort : server::kFrontPlainPort);
    dialed.host = hostEnd == std::string::npos ? rest.substr(0, colon) : rest.substr(1, hostEnd - 1);
    return dialed;
}

template <class Stream>
asio::awaitable<Bytes> cardOver(Stream stream, const std::string authority, const std::string target)
{
    beast::websocket::stream<Stream> socket(std::move(stream));
    socket.read_message_max(kMaxRecordBytes);
    co_await socket.async_handshake(authority, target, asio::use_awaitable);
    beast::flat_buffer card;
    co_await socket.async_read(card, asio::use_awaitable);
    const auto* const bytes = static_cast<const unsigned char*>(card.data().data());
    co_return Bytes(bytes, bytes + card.size());
}

asio::awaitable<Bytes> cardAt(asio::io_context& loop, const PublicAddress at, const std::string target)
{
    const Dialed dialed = dialedFrom(at.address);
    const std::string authority = at.address.substr(std::string(dialed.tls ? kHttps : kHttp).size());
    tcp::resolver resolver(loop);
    const auto endpoints = co_await resolver.async_resolve(dialed.host, dialed.port, asio::use_awaitable);
    beast::tcp_stream plain(loop);
    plain.expires_after(kDialLimit);
    co_await plain.async_connect(endpoints, asio::use_awaitable);
    if (!dialed.tls) {
        co_return co_await cardOver(std::move(plain), authority, target);
    }
    ssl::context context(ssl::context::tls_client);
    beast::ssl_stream<beast::tcp_stream> secured(std::move(plain), context);
    // An address of an unknown key takes any certificate, as its link's client does.
    secured.set_verify_mode(ssl::verify_none);
    if (!server::isIpLiteral(dialed.host)
        && SSL_set_tlsext_host_name(secured.native_handle(), dialed.host.c_str()) != 1) {
        throw std::runtime_error("could not set the TLS server name");
    }
    co_await secured.async_handshake(ssl::stream_base::client, asio::use_awaitable);
    if (!at.pin.empty() && tls::pinOf(secured.native_handle()) != at.pin) {
        throw WrongGateway("the certificate there has another key");
    }
    co_return co_await cardOver(std::move(secured), authority, target);
}

}  // namespace

AddressCheck::AddressCheck(std::string basePath, std::string fingerprint)
    : basePath_(std::move(basePath))
    , fingerprint_(std::move(fingerprint))
{
}

AddressCheck::~AddressCheck()
{
    stop();
}

const char* AddressCheck::nameOf(const State state)
{
    switch (state) {
    case State::eRunning: return "running";
    case State::eAnswers: return "answers";
    case State::eSilent: return "silent";
    case State::eStranger: return "stranger";
    }
    throw std::logic_error("a check without a state");
}

void AddressCheck::start(const std::vector<PublicAddress>& addresses)
{
    const std::lock_guard<std::mutex> alone(workersMutex_);
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const bool running = std::any_of(results_.begin(), results_.end(),
            [](const auto& result) { return result.second.state == State::eRunning; });
        if (running) {
            return;
        }
        results_.clear();
        for (const PublicAddress& at : addresses) {
            results_[at.address] = Result{};
        }
    }
    workers_.clear();
    for (const PublicAddress& at : addresses) {
        workers_.emplace_back([this, at](const std::stop_token& stop) { run(stop, at); });
    }
}

AddressCheck::Result AddressCheck::dial(
    const std::stop_token& stop, const PublicAddress& at, const std::string& token) const
{
    asio::io_context loop;
    std::optional<Bytes> card;
    std::exception_ptr failure;
    asio::co_spawn(loop, cardAt(loop, at, basePath_ + "?" + kCheckKey + "=" + token),
        [&](const std::exception_ptr& error, Bytes got) {
            failure = error;
            card = std::move(got);
        });
    const std::stop_callback cut(stop, [&loop]() { loop.stop(); });
    loop.run_for(kDialLimit);
    try {
        if (failure) {
            std::rethrow_exception(failure);
        }
        if (!card.has_value()) {
            return {State::eSilent, "no answer in " + std::to_string(kDialLimit.count()) + " seconds"};
        }
        const std::optional<SecretBytes> uncovered = Cover(fingerprint_).open(*card);
        if (!uncovered.has_value()) {
            return {State::eStranger, "the card there is not this gateway's"};
        }
        (void)readOpeningCard(uncovered->bytes(), fingerprint_);
        return {State::eAnswers, {}};
    } catch (const WrongGateway& error) {
        return {State::eStranger, error.what()};
    } catch (const boost::system::system_error& error) {
        const bool declined = error.code() == beast::websocket::error::upgrade_declined;
        return {declined ? State::eStranger : State::eSilent, error.code().message()};
    } catch (const std::exception& error) {
        return {State::eSilent, error.what()};
    }
}

void AddressCheck::run(const std::stop_token& stop, const PublicAddress& at)
{
    const std::string token = toHex(randomBytes(kTokenBytes));
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        awaited_.insert(token);
    }
    Result result = dial(stop, at, token);
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const bool reached = awaited_.erase(token) == 0;
        if (result.state == State::eAnswers && !reached) {
            result = {State::eStranger, "another copy of this gateway answers there"};
        }
        results_[at.address] = result;
    }
    log::info("the check of a public address: {}{}{}", nameOf(result.state), result.error.empty() ? "" : ", ",
        result.error);
}

void AddressCheck::arrived(const std::string& token)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    (void)awaited_.erase(token);
}

nlohmann::json AddressCheck::report(const std::string& address) const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto found = results_.find(address);
    if (found == results_.end()) {
        return nullptr;
    }
    return {{"state", nameOf(found->second.state)}, {"error", found->second.error}};
}

void AddressCheck::stop()
{
    const std::lock_guard<std::mutex> alone(workersMutex_);
    for (std::jthread& worker : workers_) {
        worker.request_stop();
    }
    workers_.clear();
}

}  // namespace bazarish::gateway
