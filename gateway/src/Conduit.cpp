// Bazarish project (c) 2026
#include "Conduit.hpp"

#include <bazarish/JsonRead.hpp>

#include <TlsPipe.hpp>

#include <nlohmann/json.hpp>

#include <utility>

namespace bazarish::gateway {

namespace {

constexpr std::size_t kMaxAnswerBytes = 256;

class I2pConduit : public Conduit {
public:
    explicit I2pConduit(std::unique_ptr<i2p::Stream> stream)
        : stream_(std::move(stream))
    {
    }

    std::size_t readSome(const ByteBuffer buffer) override { return stream_->readSome(buffer); }

    void writeAll(const ByteView data) override { stream_->writeAll(data); }

    void close() override { stream_->close(); }

    void whenAnswered(std::function<void()> handler) override { stream_->whenAnswered(std::move(handler)); }

private:
    std::unique_ptr<i2p::Stream> stream_;
};

class TlsConduit : public Conduit {
public:
    explicit TlsConduit(std::unique_ptr<server::TlsPipe> pipe)
        : pipe_(std::move(pipe))
    {
    }

    std::size_t readSome(const ByteBuffer buffer) override { return pipe_->readSome(buffer); }

    void writeAll(const ByteView data) override { pipe_->writeAll(data); }

    void close() override { pipe_->close(); }

    // The handshake that opened the pipe was the far end's answer.
    void whenAnswered(std::function<void()> handler) override { handler(); }

private:
    std::unique_ptr<server::TlsPipe> pipe_;
};

}  // namespace

std::unique_ptr<Conduit> overI2p(std::unique_ptr<i2p::Stream> stream)
{
    if (stream == nullptr) {
        return nullptr;
    }
    return std::make_unique<I2pConduit>(std::move(stream));
}

std::unique_ptr<Conduit> overTls(
    const DirectRoute& route, const std::chrono::seconds deadline, const std::stop_token& stop)
{
    return std::make_unique<TlsConduit>(
        server::TlsPipe::dial(route.host, route.port, route.pin, deadline, std::nullopt, stop));
}

std::unique_ptr<Conduit> overServer(const ServerLink& server, const tls::Credential& own,
    const std::string& to, const std::string& from, const std::chrono::seconds deadline,
    const std::stop_token& stop)
{
    const std::chrono::steady_clock::time_point until = std::chrono::steady_clock::now() + deadline;
    std::unique_ptr<server::TlsPipe> pipe
        = server::TlsPipe::dial(server.host, server.port, server.pin, deadline, own, stop);
    const std::stop_callback calledOff(stop, [&held = *pipe]() { held.close(); });
    pipe->closeAfter(until - std::chrono::steady_clock::now());
    const std::string preface = nlohmann::json({{"to", to}, {"from", from}}).dump() + "\n";
    pipe->writeAll(viewOf(preface));
    if (!bazarish::parseJson(pipe->readLine(kMaxAnswerBytes)).value("ok", false)) {
        throw std::runtime_error("the server does not serve " + to);
    }
    pipe->keepOpen();
    return std::make_unique<TlsConduit>(std::move(pipe));
}

}  // namespace bazarish::gateway
