// Bazarish project (c) 2026
#include "Gateway.hpp"

#include "TestRouter.hpp"
#include "TestUtil.hpp"

#include <bazarish/I2p.hpp>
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
#include <string>

using namespace bazarish;
using namespace bazarish::gateway;

namespace {

constexpr const char* kPath = "/7d20c4b9e15a";
constexpr std::size_t kPieceBytes = 64 * 1024;
constexpr std::size_t kFileBytes = 5 * kPieceBytes + 1234;
// Far below what a fresh destination needs to be found in I2P at all.
constexpr std::chrono::milliseconds kLocalLimit{20000};
constexpr unsigned kSeed = 20261206;
// Long enough for a push of states to have looked for seeds.
constexpr std::chrono::milliseconds kQuietSpell{5000};
constexpr std::size_t kSpoiledPiece = 2;
// Unlike the zeros a part starts with.
constexpr std::uint8_t kSpoiledByte = 0xa5;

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
Bytes torrentOf(const std::string& name, const Bytes& content)
{
    std::string pieces;
    for (std::size_t at = 0; at < content.size(); at += kPieceBytes) {
        pieces += sha1(content.data() + at, std::min(kPieceBytes, content.size() - at));
    }
    const std::string info = "d6:lengthi" + std::to_string(content.size()) + "e4:name" + std::to_string(name.size())
        + ":" + name + "12:piece lengthi" + std::to_string(kPieceBytes) + "e6:pieces"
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

std::shared_ptr<i2p::TorrentHost> hostOn(i2p::Router& router)
{
    i2p::TorrentHostConfig config;
    config.label = "test torrents";
    return router.openTorrents(config, i2p::Keys::generate());
}

std::optional<i2p::TorrentState> stateOf(i2p::TorrentHost& host, const i2p::TorrentHash& hash)
{
    for (const i2p::TorrentState& state : host.states()) {
        if (state.infoHash == hash) {
            return state;
        }
    }
    return std::nullopt;
}

i2p::TorrentHash seed(i2p::TorrentHost& host, const std::filesystem::path& path, const Bytes& torrent,
    const i2p::TorrentCipherFn& cipher = {})
{
    const i2p::TorrentHash hash = i2p::readTorrentFile(torrent).infoHash;
    i2p::TorrentAdd share;
    share.torrentFile = torrent;
    share.infoHash = hash;
    share.dataPath = path;
    share.cipher = cipher;
    host.add(share);
    CHECK(testutil::waitFor([&]() {
        const std::optional<i2p::TorrentState> state = stateOf(host, hash);
        return state.has_value() && state->phase == i2p::TorrentPhase::eSeeding;
    }));
    return hash;
}

void fetch(i2p::TorrentHost& host, const i2p::TorrentHash& hash, const std::filesystem::path& path,
    const std::string& peer)
{
    i2p::TorrentAdd add;
    add.infoHash = hash;
    add.dataPath = path;
    add.peers = {peer};
    host.add(add);
}

}  // namespace

int main()
try {
    i2p::windowActive(true);
    i2p::userActed();
    const testutil::ScratchDir scratch("gateway-local-torrent-test");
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
    i2p::Router carol(borrowedFrom(port, gateway.fingerprint()));
    carol.start();
    const std::shared_ptr<i2p::TorrentHost> hers = hostOn(alice);
    const std::shared_ptr<i2p::TorrentHost> theirs = hostOn(carol);

    {
        const Bytes plain = randomBytes(kFileBytes, random);
        const std::filesystem::path seeded = root / "alice" / "report.bin";
        write(seeded, plain);
        const i2p::TorrentHash hash = seed(*hers, seeded, torrentOf("report.bin", plain));
        const std::filesystem::path fetched = root / "carol" / "report.bin";
        bool sawSeed = false;
        fetch(*theirs, hash, fetched, hers->host());
        CHECK(testutil::waitFor(
            [&]() {
                const std::optional<i2p::TorrentState> mine = stateOf(*theirs, hash);
                for (const i2p::TorrentPeer& peer : mine.has_value() ? mine->peers : std::vector<i2p::TorrentPeer>()) {
                    sawSeed = sawSeed || (peer.host == hers->host() && peer.whole());
                }
                return mine.has_value() && mine->phase == i2p::TorrentPhase::eSeeding && read(fetched) == plain;
            },
            kLocalLimit));
        CHECK(sawSeed);
        std::printf("TestLocalTorrent: a torrent seeded by a client of the gateway reaches another one inside it\n");
        CHECK(stateOf(*hers, hash)->uploaded >= kFileBytes);
        CHECK(stateOf(*theirs, hash)->downloaded >= kFileBytes);
        std::printf("TestLocalTorrent: the bytes moved stay in both sides' counts\n");
    }

    {
        const Bytes plain = randomBytes(kFileBytes, random);
        Bytes sealed = plain;
        shuffle(0, sealed);
        const std::filesystem::path seeded = root / "alice" / "secret.bin";
        write(seeded, plain);
        const i2p::TorrentHash hash = seed(*hers, seeded, torrentOf("secret.bin", sealed), shuffle);
        const std::filesystem::path fetched = root / "carol" / "secret.bin";
        fetch(*theirs, hash, fetched, hers->host());
        CHECK(testutil::waitFor([&]() { return read(fetched) == sealed; }, kLocalLimit));
        std::printf("TestLocalTorrent: a ciphered torrent moves as its ciphertext\n");
    }

    {
        const Bytes plain = randomBytes(kFileBytes, random);
        const std::filesystem::path seeded = root / "alice" / "spoiled.bin";
        write(seeded, plain);
        const i2p::TorrentHash hash = seed(*hers, seeded, torrentOf("spoiled.bin", plain));
        Bytes spoiled = plain;
        std::fill_n(spoiled.begin() + kSpoiledPiece * kPieceBytes, kPieceBytes, kSpoiledByte);
        write(seeded, spoiled);
        const std::filesystem::path fetched = root / "carol" / "spoiled.bin";
        fetch(*theirs, hash, fetched, hers->host());
        CHECK(testutil::waitFor(
            [&]() {
                const std::optional<i2p::TorrentState> mine = stateOf(*theirs, hash);
                return mine.has_value() && mine->left == kFileBytes - kSpoiledPiece * kPieceBytes;
            },
            kLocalLimit));
        const Bytes part = read(std::filesystem::path(fetched).concat(".part"));
        CHECK(part.size() == kFileBytes);
        CHECK(std::equal(part.begin(), part.begin() + kSpoiledPiece * kPieceBytes, plain.begin()));
        CHECK(!std::equal(part.begin() + kSpoiledPiece * kPieceBytes, part.begin() + (kSpoiledPiece + 1) * kPieceBytes,
            spoiled.begin() + kSpoiledPiece * kPieceBytes));
        std::printf("TestLocalTorrent: a piece that fails its hash is not written\n");
    }

    {
        const Bytes plain = randomBytes(kFileBytes, random);
        const Bytes torrent = torrentOf("later.bin", plain);
        const i2p::TorrentHash hash = i2p::readTorrentFile(torrent).infoHash;
        const std::filesystem::path fetched = root / "carol" / "later.bin";
        fetch(*theirs, hash, fetched, hers->host());
        CHECK(testutil::waitFor([&]() { return stateOf(*theirs, hash).has_value(); }));
        const std::filesystem::path seeded = root / "alice" / "later.bin";
        write(seeded, plain);
        seed(*hers, seeded, torrent);
        CHECK(testutil::waitFor([&]() { return read(fetched) == plain; }, kLocalLimit));
        std::printf("TestLocalTorrent: a fetch moves inside the gateway once its named peer seeds there\n");
    }

    {
        const Bytes plain = randomBytes(kFileBytes, random);
        const Bytes torrent = torrentOf("named.bin", plain);
        const std::filesystem::path seeded = root / "alice" / "named.bin";
        write(seeded, plain);
        const i2p::TorrentHash hash = seed(*hers, seeded, torrent);
        const std::filesystem::path fetched = root / "carol" / "named.bin";
        i2p::TorrentAdd add;
        add.infoHash = hash;
        add.dataPath = fetched;
        theirs->add(add);
        CHECK(testutil::waitFor([&]() { return stateOf(*theirs, hash).has_value(); }));
        CHECK(!testutil::waitFor([&]() { return read(fetched) == plain; }, kQuietSpell));
        theirs->connect(hash, {hers->host()});
        CHECK(testutil::waitFor([&]() { return read(fetched) == plain; }, kLocalLimit));
        std::printf("TestLocalTorrent: a fetch moves inside the gateway once it is told of a seed there\n");
    }

    hers->stop();
    theirs->stop();
    alice.stop();
    carol.stop();
    gateway.stop();
    std::printf("TestLocalTorrent passed\n");
    return 0;
} catch (const std::exception& e) {
    std::fprintf(stderr, "TestLocalTorrent threw: %s\n", e.what());
    return 1;
}
