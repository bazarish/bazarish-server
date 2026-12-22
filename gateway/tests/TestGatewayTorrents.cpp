// Bazarish project (c) 2026
#include "Gateway.hpp"

#include "TestRouter.hpp"
#include "TestUtil.hpp"

#include <bazarish/I2p.hpp>
#include <bazarish/I2pTorrentPool.hpp>
#include <bazarish/I2pTorrents.hpp>

#include <openssl/evp.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <thread>
#include <vector>

using namespace bazarish;
using namespace bazarish::gateway;

namespace {

constexpr const char* kPath = "/5c1f02e9b7a4";
constexpr std::size_t kPieceBytes = 64 * 1024;
// Several pieces and a short last one.
constexpr std::size_t kFileBytes = 5 * kPieceBytes + 1234;
constexpr std::size_t kLongPieceBytes = 32 * 1024 * 1024;
constexpr char kPiecesTooLong[] = "pieces are longer than a gateway holds";
// The torrents meet over I2P itself, as no gateway shortcut joins two of them.
constexpr std::chrono::milliseconds kReadyLimit{300000};
constexpr std::chrono::milliseconds kTransferLimit{300000};
constexpr unsigned kSeed = 20261202;
constexpr char kGatewayTorrentsLabel[] = "Gateway torrents";
constexpr char kOwnTracker[] = "http://tracker.example.i2p/a";
constexpr std::chrono::seconds kRedial{15};
constexpr std::chrono::seconds kPoll{1};
// Pieces a fetch already holds in its part before it is added.
constexpr std::size_t kHeldPieces = 3;
// One request block a piece, so few bytes make many pieces.
constexpr std::size_t kSmallPieceBytes = 16 * 1024;
// Enough piece hashes for a torrent over a frame's cap.
constexpr std::size_t kLongFilePieces = 650;
constexpr std::size_t kLongFileBytes = kLongFilePieces * kSmallPieceBytes - 99;

i2p::RouterConfig borrowedFrom(const int port, const std::string& fingerprint)
{
    i2p::RouterConfig config;
    config.backend = i2p::Backend::eGateway;
    config.gatewayHost = "127.0.0.1";
    config.gatewayPort = port;
    config.gatewayPath = kPath;
    config.gatewayFingerprint = fingerprint;
    config.gatewayTls = false;
    return config;
}

Bytes randomBytes(const std::size_t size, std::mt19937& random)
{
    Bytes bytes(size);
    for (unsigned char& byte : bytes) {
        byte = static_cast<unsigned char>(random());
    }
    return bytes;
}

// A test cipher: each byte keyed by its torrent offset, the same call both ways.
void shuffle(const std::uint64_t offset, const ByteBuffer data)
{
    for (std::size_t i = 0; i < data.size(); ++i) {
        data[i] ^= static_cast<std::uint8_t>((offset + i) * 7 + 3);
    }
}

std::string sha1(const unsigned char* data, const std::size_t size)
{
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length = 0;
    CHECK(EVP_Digest(data, size, digest, &length, EVP_sha1(), nullptr) == 1);
    return std::string(reinterpret_cast<const char*>(digest), length);
}

// BEP 3: a single-file torrent of these bytes.
Bytes torrentOf(const std::string& name, const Bytes& content, const std::size_t pieceBytes = kPieceBytes)
{
    std::string pieces;
    for (std::size_t at = 0; at < content.size(); at += pieceBytes) {
        pieces += sha1(content.data() + at, std::min(pieceBytes, content.size() - at));
    }
    const std::string info = "d6:lengthi" + std::to_string(content.size()) + "e4:name" + std::to_string(name.size())
        + ":" + name + "12:piece lengthi" + std::to_string(pieceBytes) + "e6:pieces"
        + std::to_string(pieces.size()) + ":" + pieces + "e";
    const std::string torrent = "d4:info" + info + "e";
    return Bytes(torrent.begin(), torrent.end());
}

void write(const std::filesystem::path& path, const Bytes& bytes)
{
    std::filesystem::create_directories(path.parent_path());
    std::ofstream(path, std::ios::binary).write(reinterpret_cast<const char*>(bytes.data()),
        static_cast<std::streamsize>(bytes.size()));
}

Bytes read(const std::filesystem::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

// Asks the peer again while waiting, as a shelf does: its lease set may come after the first ask.
// Gives the seeds the fetch saw on the way.
std::optional<std::set<std::string>> fetchedFrom(
    i2p::TorrentHost& host, const i2p::TorrentHash& hash, const std::string& peer)
{
    std::set<std::string> seeds;
    const auto until = std::chrono::steady_clock::now() + kTransferLimit;
    auto dialed = std::chrono::steady_clock::now() - kRedial;
    while (std::chrono::steady_clock::now() < until) {
        for (const i2p::TorrentState& state : host.states()) {
            if (state.infoHash != hash) {
                continue;
            }
            for (const i2p::TorrentPeer& peer : state.peers) {
                if (peer.whole()) {
                    seeds.insert(peer.host);
                }
            }
            // As a shelf does: a torrent whose check failed after its last piece goes on fetching.
            if (state.length > 0 && state.left == 0 && state.phase == i2p::TorrentPhase::eSeeding) {
                return seeds;
            }
        }
        if (std::chrono::steady_clock::now() - dialed >= kRedial) {
            host.connect(hash, {peer});
            dialed = std::chrono::steady_clock::now();
        }
        std::this_thread::sleep_for(kPoll);
    }
    return std::nullopt;
}

std::shared_ptr<i2p::TorrentHost> hostOn(i2p::Router& router)
{
    i2p::TorrentHostConfig config;
    config.label = "test torrents";
    return router.openTorrents(config, i2p::Keys::generate());
}

}  // namespace

int main()
try {
    i2p::windowActive(true);
    i2p::userActed();
    const testutil::ScratchDir scratch("gateway-torrents-test");
    const std::filesystem::path& root = scratch.path();
    std::filesystem::create_directories(root);
    std::mt19937 random(kSeed);

    Settings settings;
    settings.listenHost = "127.0.0.1";
    settings.listenPort = 0;
    settings.basePath = kPath;
    settings.stateDir = root / "state";
    settings.notFoundBody = "<html>nothing</html>";

    i2p::RouterConfig engineConfig;
    engineConfig.dataDir = root / "i2p";
    i2p::Router engine(engineConfig);
    engine.start();
    Gateway gateway(settings, engine);
    const int port = gateway.start();
    CHECK(port > 0);

    i2p::Router alice(borrowedFrom(port, gateway.fingerprint()));
    alice.start();

    const std::shared_ptr<i2p::TorrentHost> hers = hostOn(alice);
    const std::shared_ptr<i2p::TorrentHost> his = hostOn(engine);
    CHECK(hers->host().find(".b32.i2p") != std::string::npos);
    CHECK(testutil::waitFor([&]() { return hers->ready() && his->ready(); }, kReadyLimit));

    {
        const auto warmHosts = [&engine, &hers]() {
            std::set<std::string> hosts;
            for (const i2p::LocalDestination& held : engine.localDestinations()) {
                if (held.label == kGatewayTorrentsLabel && !held.closing && held.host != hers->host()) {
                    hosts.insert(held.host);
                }
            }
            return hosts;
        };
        const std::set<std::string> warm = warmHosts();
        CHECK(warm.size() == kDefaultTorrentPool);
        const i2p::OpenedTorrents picked = alice.openTorrents(i2p::publicTorrentShape("Fetched file"));
        CHECK(warm.count(picked.host->host()) == 1);
        CHECK(picked.host->host() == i2p::routingHost(picked.keys.publicBase64(), false));
        CHECK(gateway.pooled() == settings.streamPool + settings.callPool + settings.watchPool + kDefaultTorrentPool);
        i2p::TorrentHostConfig own = i2p::publicTorrentShape("Fetched file");
        own.trackers.emplace_back(kOwnTracker);
        const i2p::OpenedTorrents unpooled = alice.openTorrents(own);
        CHECK(warm.count(unpooled.host->host()) == 0);
        CHECK(unpooled.host->host() == i2p::routingHost(unpooled.keys.publicBase64(), false));
        picked.host->stop();
        unpooled.host->stop();
        std::printf("TestGatewayTorrents: a client that leaves the keys to the gateway gets a host opened ahead\n");
    }

    {
        const Bytes plain = randomBytes(kFileBytes, random);
        const std::filesystem::path seeded = root / "alice-seeds" / "report.bin";
        write(seeded, plain);
        const Bytes torrent = torrentOf("report.bin", plain);
        const i2p::TorrentHash hash = i2p::readTorrentFile(torrent).infoHash;
        i2p::TorrentAdd share;
        share.torrentFile = torrent;
        share.infoHash = hash;
        share.dataPath = seeded;
        hers->add(share);
        const std::filesystem::path fetched = root / "bob-got" / "report.bin";
        i2p::TorrentAdd fetch;
        fetch.torrentFile = torrent;
        fetch.infoHash = hash;
        fetch.dataPath = fetched;
        fetch.peers = {hers->host()};
        his->add(fetch);
        CHECK(fetchedFrom(*his, hash, hers->host()).has_value());
        CHECK(testutil::waitFor([&]() { return read(fetched) == plain; }));
        std::printf("TestGatewayTorrents: a file kept by a gateway's client is fetched from the gateway\n");
    }

    {
        const Bytes plain = randomBytes(kFileBytes, random);
        const std::filesystem::path seeded = root / "bob-seeds" / "notes.bin";
        write(seeded, plain);
        const Bytes torrent = torrentOf("notes.bin", plain);
        const i2p::TorrentHash hash = i2p::readTorrentFile(torrent).infoHash;
        i2p::TorrentAdd share;
        share.torrentFile = torrent;
        share.infoHash = hash;
        share.dataPath = seeded;
        his->add(share);
        const std::filesystem::path fetched = root / "alice-got" / "notes.bin";
        Bytes part(kFileBytes, 0);
        std::copy(plain.begin(), plain.begin() + kHeldPieces * kPieceBytes, part.begin());
        write(std::filesystem::path(fetched).concat(".part"), part);
        i2p::TorrentAdd fetch;
        fetch.torrentFile = torrent;
        fetch.infoHash = hash;
        fetch.dataPath = fetched;
        hers->add(fetch);
        CHECK(testutil::waitFor([&]() {
            for (const i2p::TorrentState& state : hers->states()) {
                if (state.infoHash == hash) {
                    return state.left == kFileBytes - kHeldPieces * kPieceBytes;
                }
            }
            return false;
        }));
        std::printf("TestGatewayTorrents: the gateway starts a fetch with the pieces the client's part holds\n");
        CHECK(fetchedFrom(*hers, hash, his->host()).has_value());
        CHECK(testutil::waitFor([&]() { return read(fetched) == plain; }));
        CHECK(!std::filesystem::exists(std::filesystem::path(fetched).concat(".part")));
        std::printf("TestGatewayTorrents: a file fetched through a gateway lands in the client's file\n");
    }

    {
        const Bytes plain = randomBytes(kFileBytes, random);
        Bytes sealed = plain;
        shuffle(0, sealed);
        const std::filesystem::path seeded = root / "alice-seeds" / "secret.bin";
        write(seeded, plain);
        const Bytes torrent = torrentOf("secret.bin", sealed);
        const i2p::TorrentHash hash = i2p::readTorrentFile(torrent).infoHash;
        i2p::TorrentAdd share;
        share.torrentFile = torrent;
        share.infoHash = hash;
        share.dataPath = seeded;
        share.cipher = shuffle;
        hers->add(share);
        const std::filesystem::path fetched = root / "bob-got" / "secret.bin";
        i2p::TorrentAdd fetch;
        fetch.torrentFile = torrent;
        fetch.infoHash = hash;
        fetch.dataPath = fetched;
        fetch.peers = {hers->host()};
        his->add(fetch);
        CHECK(fetchedFrom(*his, hash, hers->host()).has_value());
        CHECK(testutil::waitFor([&]() { return read(fetched) == sealed; }));
        std::printf("TestGatewayTorrents: the gateway sees only what the client's cipher made\n");
    }

    {
        const Bytes plain = randomBytes(kLongFileBytes, random);
        const std::filesystem::path seeded = root / "alice-seeds" / "long.bin";
        write(seeded, plain);
        const Bytes torrent = torrentOf("long.bin", plain, kSmallPieceBytes);
        CHECK(toBase64(torrent).size() > kMaxBodyBytes);
        const i2p::TorrentHash hash = i2p::readTorrentFile(torrent).infoHash;
        i2p::TorrentAdd share;
        share.torrentFile = torrent;
        share.infoHash = hash;
        share.dataPath = seeded;
        hers->add(share);
        const std::filesystem::path fetched = root / "bob-got" / "long.bin";
        i2p::TorrentAdd fetch;
        fetch.torrentFile = torrent;
        fetch.infoHash = hash;
        fetch.dataPath = fetched;
        fetch.peers = {hers->host()};
        his->add(fetch);
        CHECK(fetchedFrom(*his, hash, hers->host()).has_value());
        CHECK(testutil::waitFor([&]() { return read(fetched) == plain; }));
        std::printf("TestGatewayTorrents: a torrent over the frame cap is shared through a gateway\n");
    }

    {
        const Bytes plain = randomBytes(kLongFileBytes, random);
        const std::filesystem::path seeded = root / "bob-seeds" / "wide.bin";
        write(seeded, plain);
        const Bytes torrent = torrentOf("wide.bin", plain, kSmallPieceBytes);
        const i2p::TorrentHash hash = i2p::readTorrentFile(torrent).infoHash;
        i2p::TorrentAdd share;
        share.torrentFile = torrent;
        share.infoHash = hash;
        share.dataPath = seeded;
        his->add(share);
        const std::filesystem::path fetched = root / "alice-got" / "wide.bin";
        i2p::TorrentAdd fetch;
        fetch.infoHash = hash;
        fetch.name = "wide.bin";
        fetch.dataPath = fetched;
        fetch.peers = {his->host()};
        hers->add(fetch);
        CHECK(fetchedFrom(*hers, hash, his->host()) == std::set<std::string>{his->host()});
        CHECK(testutil::waitFor([&]() { return read(fetched) == plain; }));
        std::printf("TestGatewayTorrents: a gateway fetches a torrent by its hash alone, from the seed it names\n");
    }

    {
        const Bytes plain = randomBytes(kFileBytes, random);
        const std::filesystem::path seeded = root / "bob-seeds" / "long.bin";
        write(seeded, plain);
        const Bytes torrent = torrentOf("long.bin", plain, kLongPieceBytes);
        const i2p::TorrentHash hash = i2p::readTorrentFile(torrent).infoHash;
        i2p::TorrentAdd fetch;
        fetch.torrentFile = torrent;
        fetch.infoHash = hash;
        fetch.dataPath = root / "alice-got" / "long.bin";
        bool refused = false;
        try {
            hers->add(fetch);
        } catch (const std::runtime_error& error) {
            refused = std::string(error.what()).find(kPiecesTooLong) != std::string::npos;
        }
        CHECK(refused);
        std::printf("TestGatewayTorrents: a gateway refuses a torrent whose pieces are too long\n");

        i2p::TorrentAdd share;
        share.torrentFile = torrent;
        share.infoHash = hash;
        share.dataPath = seeded;
        his->add(share);
        i2p::TorrentAdd byHash;
        byHash.infoHash = hash;
        byHash.name = "long.bin";
        byHash.dataPath = root / "alice-got" / "long-by-hash.bin";
        byHash.peers = {his->host()};
        hers->add(byHash);
        CHECK(testutil::waitFor([&]() {
            for (const i2p::TorrentState& state : hers->states()) {
                if (state.infoHash == hash && state.phase == i2p::TorrentPhase::eFailed) {
                    return state.error.find(kPiecesTooLong) != std::string::npos;
                }
            }
            return false;
        }, kTransferLimit));
        std::printf("TestGatewayTorrents: a gateway drops a torrent fetched by hash once its pieces show too long\n");
    }

    hers->stop();
    his->stop();
    alice.stop();
    gateway.stop();
    std::printf("TestGatewayTorrents passed\n");
    return 0;
} catch (const std::exception& e) {
    std::fprintf(stderr, "TestGatewayTorrents threw: %s\n", e.what());
    return 1;
}
