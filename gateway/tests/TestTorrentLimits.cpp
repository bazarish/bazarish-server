// Bazarish project (c) 2026
#include "Gateway.hpp"

#include "RawClient.hpp"
#include "TestRouter.hpp"
#include "TestUtil.hpp"

#include <bazarish/I2p.hpp>
#include <bazarish/I2pTorrents.hpp>

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

using namespace bazarish;
using namespace bazarish::gateway;
using namespace bazarish::gateway::raw;

namespace {

constexpr const char* kPath = "/0d7e5a3c9b21";
constexpr std::uint32_t kRefStep = 2;
constexpr std::uint32_t kFirstHost = 10;
constexpr std::uint32_t kFirstRef = 1000;
constexpr std::uint32_t kNoHost = 8;
// Several state pushes go by while the gateway has nothing new to tell.
constexpr int kQuietPeriods = 3;
constexpr std::chrono::milliseconds kRetry{200};
constexpr int kRetries = 50;

std::uint32_t g_ref = kFirstRef;

std::uint32_t nextRef()
{
    g_ref += kRefStep;
    return g_ref;
}

// The answer to ref, past the states pushed meanwhile.
Frame answerTo(Dialled& dialled, const std::uint32_t ref)
{
    for (;;) {
        const Frame frame = receive(dialled);
        if (frame.ref == ref && (frame.type == FrameType::eOk || frame.type == FrameType::eError)) {
            return frame;
        }
    }
}

std::string codeOf(const Frame& frame)
{
    return frame.type == FrameType::eOk ? "ok" : bodyJson(frame).value("code", std::string());
}

std::string keysText(const i2p::Keys& keys)
{
    return toBase64(keys.blob());
}

Frame openHost(Dialled& dialled, const std::uint32_t ref, const std::string& keys,
    const std::vector<std::string>& trackers = {})
{
    send(dialled, encodeJson(FrameType::eTorrentsOpen, ref, {{"keys", keys}, {"trackers", trackers}}));
    return answerTo(dialled, ref);
}

std::vector<std::string> names(const std::size_t count, const std::string& kind)
{
    std::vector<std::string> out;
    for (std::size_t i = 0; i < count; ++i) {
        out.push_back(kind + std::to_string(i) + ".b32.i2p");
    }
    return out;
}

std::string hashOf(const std::size_t n)
{
    i2p::TorrentHash hash{};
    for (std::size_t i = 0; i < sizeof(n); ++i) {
        hash[i] = static_cast<std::uint8_t>(n >> (i * 8));
    }
    return i2p::torrentHashText(hash);
}

std::string addCode(Dialled& dialled, const std::uint32_t host, const std::string& hash,
    const std::vector<std::string>& peers = {})
{
    const std::uint32_t ref = nextRef();
    send(dialled, encodeJson(FrameType::eTorrentAdd, ref,
                      {{"host", host}, {"infohash", hash}, {"peers", peers}}));
    return codeOf(answerTo(dialled, ref));
}

void close(Dialled& dialled)
{
    boost::system::error_code ignored;
    dialled.socket->close(websocket::close_code::normal, ignored);
    dialled.socket.reset();
}

}  // namespace

int main()
try {
    const testutil::ScratchDir scratch("gateway-torrent-limits-test");
    const std::filesystem::path& root = scratch.path();

    Settings settings;
    settings.listenHost = "127.0.0.1";
    settings.listenPort = 0;
    settings.basePath = kPath;
    settings.stateDir = root / "state";
    settings.notFoundBody = "<html>nothing</html>";

    i2p::Router engine(i2p::offlineRouter(root / "i2p"));
    engine.start();
    Gateway gateway(settings, engine);
    const int port = gateway.start();
    CHECK(port > 0);
    const std::string fingerprint = gateway.fingerprint();

    asio::io_context io;
    Seat first;
    Dialled one = dial(io, port, kPath, fingerprint, first, false);
    send(one, encodeJson(FrameType::eHello, 2, {{"version", kProtocolVersion}}));
    CHECK(receive(one).type == FrameType::eReady);

    const std::string shared = keysText(i2p::Keys::generate());
    CHECK(codeOf(openHost(one, kFirstHost, shared)) == "ok");
    CHECK(codeOf(openHost(one, kFirstHost, keysText(i2p::Keys::generate()))) == "bad-frame");
    CHECK(codeOf(openHost(one, nextRef(), shared)) == "refused");
    std::printf("TestTorrentLimits: a host's identifier and destination are taken once\n");

    CHECK(codeOf(openHost(one, nextRef(), keysText(i2p::Keys::generate()),
              names(kMaxTorrentTrackers + 1, "http://tracker")))
        == "refused");
    CHECK(addCode(one, kFirstHost, hashOf(0), names(kMaxTorrentPeers + 1, "peer")) == "refused");
    const std::uint32_t connecting = nextRef();
    send(one, encodeJson(FrameType::eTorrentConnect, connecting,
                  {{"host", kFirstHost}, {"infohash", hashOf(0)}, {"peers", names(kMaxTorrentPeers + 1, "peer")}}));
    CHECK(codeOf(answerTo(one, connecting)) == "refused");
    std::printf("TestTorrentLimits: trackers and peers past their caps are refused\n");

    for (std::size_t n = 0; n < kMaxTorrentsPerSession; ++n) {
        CHECK(addCode(one, kFirstHost, hashOf(n)) == "ok");
    }
    CHECK(addCode(one, kFirstHost, hashOf(0)) == "ok");
    CHECK(addCode(one, kFirstHost, hashOf(kMaxTorrentsPerSession)) == "refused");
    std::printf("TestTorrentLimits: a session runs at most kMaxTorrentsPerSession torrents\n");

    for (std::size_t n = 1; n < kMaxTorrentHostsPerSession; ++n) {
        CHECK(codeOf(openHost(one, nextRef(), keysText(i2p::Keys::generate()))) == "ok");
    }
    CHECK(codeOf(openHost(one, nextRef(), keysText(i2p::Keys::generate()))) == "refused");
    std::printf("TestTorrentLimits: a session runs at most kMaxTorrentHostsPerSession hosts\n");
    for (const auto& kept : std::filesystem::recursive_directory_iterator(root)) {
        const std::filesystem::path extension = kept.path().extension();
        CHECK(extension != ".torrent" && extension != ".magnet" && extension != ".resume" && extension != ".dht"
            && kept.path().filename() != "dht.dat");
    }
    std::printf("TestTorrentLimits: the gateway keeps nothing of its torrents on disk\n");

    std::this_thread::sleep_for(kQuietPeriods * kTorrentStatesPeriod);
    const std::uint32_t settled = nextRef();
    send(one, encodeJson(FrameType::eTorrentRemove, settled, {{"host", kNoHost}, {"infohash", hashOf(0)}}));
    CHECK(codeOf(answerTo(one, settled)) == "no-endpoint");
    std::this_thread::sleep_for(kQuietPeriods * kTorrentStatesPeriod);
    const std::uint32_t quiet = nextRef();
    send(one, encodeJson(FrameType::eTorrentRemove, quiet, {{"host", kNoHost}, {"infohash", hashOf(0)}}));
    const Frame next = receive(one);
    CHECK(next.ref == quiet && next.type == FrameType::eError);
    std::printf("TestTorrentLimits: states that did not change are not sent again\n");

    Seat second;
    Dialled two = dial(io, port, kPath, fingerprint, second, false);
    send(two, encodeJson(FrameType::eHello, 2, {{"version", kProtocolVersion}}));
    CHECK(receive(two).type == FrameType::eReady);
    CHECK(codeOf(openHost(two, kFirstHost, shared)) == "refused");
    close(one);
    bool taken = false;
    for (int attempt = 0; attempt < kRetries && !taken; ++attempt) {
        taken = codeOf(openHost(two, nextRef(), shared)) == "ok";
        if (!taken) {
            std::this_thread::sleep_for(kRetry);
        }
    }
    CHECK(taken);
    std::printf("TestTorrentLimits: a destination moves only from a session with no control socket\n");

    const nlohmann::json nearlyFull = {{"host", kFirstHost}, {"infohash", hashOf(0)},
        {"name", std::string(kMaxJoinedBytes - 2 * kMaxBodyBytes, 'n')}};
    const std::vector<Bytes> abandoned = encodeJsonParts(FrameType::eTorrentAdd, nextRef(), nearlyFull);
    for (std::size_t i = 0; i + 1 < abandoned.size(); ++i) {
        send(two, abandoned[i]);
    }
    close(two);
    Dialled three = dial(io, port, kPath, fingerprint, second, true);
    CHECK(three.socket != nullptr);
    send(three, encodeJson(FrameType::eHello, 2, {{"version", kProtocolVersion}}));
    CHECK(receive(three).type == FrameType::eReady);
    const std::uint32_t retried = nextRef();
    const std::vector<Bytes> again = encodeJsonParts(FrameType::eTorrentAdd, retried, nearlyFull);
    for (const Bytes& frame : again) {
        send(three, frame);
    }
    CHECK(answerTo(three, retried).ref == retried);
    std::printf("TestTorrentLimits: parts of a closed socket do not count against the next one\n");

    const std::uint32_t endpoint = nextRef();
    send(three, encode(FrameType::ePart, endpoint, Bytes(kMaxBodyBytes, 'x')));
    send(three, encodeRawSend(endpoint, "peer.b32.i2p", Bytes{1, 2}));
    const Frame refusal = receive(three);
    CHECK(refusal.type == FrameType::eError && bodyJson(refusal).value("code", std::string()) == "bad-frame");
    std::printf("TestTorrentLimits: parts end only in a JSON frame\n");

    gateway.stop();
    engine.stop();
    std::printf("TestTorrentLimits OK\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
