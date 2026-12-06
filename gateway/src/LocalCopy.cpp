// Bazarish project (c) 2026
#include "LocalCopy.hpp"

#include <algorithm>
#include <stdexcept>

namespace bazarish::gateway {

namespace {

constexpr std::chrono::seconds kRateWindow{4};
constexpr std::size_t kBitsPerByte = 8;
// BEP 3: the bitfield's high bit is the first piece.
constexpr unsigned kHighBit = 0x80;

}  // namespace

LocalCopy::LocalCopy(const Bytes& torrentFile, i2p::TorrentAdd fetch, std::string source, std::string fetcher,
    i2p::TorrentStore from)
    : copy_(torrentFile, std::move(from), *fetch.store)
    , fetch_(std::move(fetch))
    , source_(std::move(source))
    , fetcher_(std::move(fetcher))
    , meta_(copy_.meta())
{
    if (meta_.infoHash != fetch_.infoHash) {
        throw std::invalid_argument("the seed's torrent is not the one fetched");
    }
    fetch_.torrentFile = torrentFile;
    const std::size_t bytes = (copy_.pieces() + kBitsPerByte - 1) / kBitsPerByte;
    have_ = fetch_.have.size() == bytes ? fetch_.have : Bytes(bytes, 0);
}

LocalCopy::~LocalCopy()
{
    stop();
    std::call_once(begun_, []() {});
    if (thread_.joinable()) {
        thread_.join();
    }
}

void LocalCopy::begin()
{
    std::call_once(begun_, [this]() { thread_ = std::thread([this]() { run(); }); });
}

void LocalCopy::stop()
{
    stopping_.store(true);
}

bool LocalCopy::has(const std::size_t index) const
{
    return (have_[index / kBitsPerByte] & (kHighBit >> (index % kBitsPerByte))) != 0;
}

void LocalCopy::run()
{
    for (std::size_t index = 0; index < copy_.pieces() && !stopping_.load(); ++index) {
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            if (has(index)) {
                continue;
            }
        }
        if (!copy_.copy(index)) {
            break;
        }
        const std::uint64_t bytes = copy_.pieceBytes(index);
        const std::lock_guard<std::mutex> lock(mutex_);
        have_[index / kBitsPerByte] |= static_cast<std::uint8_t>(kHighBit >> (index % kBitsPerByte));
        moved_ += bytes;
        const auto now = std::chrono::steady_clock::now();
        recent_.emplace_back(now, bytes);
        while (recent_.front().first < now - kRateWindow) {
            recent_.pop_front();
        }
    }
    ended_.store(true);
}

std::uint64_t LocalCopy::moved() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return moved_;
}

std::size_t LocalCopy::held() const
{
    std::size_t count = 0;
    for (std::size_t index = 0; index < copy_.pieces(); ++index) {
        count += has(index) ? 1 : 0;
    }
    return count;
}

std::uint64_t LocalCopy::rate() const
{
    const auto since = std::chrono::steady_clock::now() - kRateWindow;
    std::uint64_t bytes = 0;
    for (const auto& [at, moved] : recent_) {
        bytes += at >= since ? moved : 0;
    }
    return bytes / static_cast<std::uint64_t>(kRateWindow.count());
}

i2p::TorrentAdd LocalCopy::handover() const
{
    i2p::TorrentAdd add = fetch_;
    const std::lock_guard<std::mutex> lock(mutex_);
    add.whole = held() == copy_.pieces();
    add.have = add.whole ? Bytes() : have_;
    return add;
}

i2p::TorrentState LocalCopy::state() const
{
    i2p::TorrentState state;
    state.infoHash = meta_.infoHash;
    state.name = fetch_.name.empty() ? meta_.name : fetch_.name;
    state.length = meta_.length;
    state.phase = i2p::TorrentPhase::eDownloading;
    state.connections = 1;
    const std::lock_guard<std::mutex> lock(mutex_);
    std::uint64_t had = 0;
    std::uint64_t prefix = 0;
    bool leading = true;
    for (std::size_t index = 0; index < copy_.pieces(); ++index) {
        leading = leading && has(index);
        had += has(index) ? copy_.pieceBytes(index) : 0;
        prefix += leading ? copy_.pieceBytes(index) : 0;
    }
    state.left = meta_.length - std::min(had, meta_.length);
    state.prefix = std::min(prefix, meta_.length);
    state.downloaded = moved_;
    state.downloadRate = rate();
    state.have = have_;
    const auto pieces = static_cast<std::uint32_t>(copy_.pieces());
    state.peers.push_back(i2p::TorrentPeer{source_, pieces, pieces});
    return state;
}

void LocalCopy::addTo(i2p::TorrentState& seeding) const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    seeding.uploaded += moved_;
    seeding.uploadRate += rate();
    seeding.connections += 1;
    seeding.peers.push_back(
        i2p::TorrentPeer{fetcher_, static_cast<std::uint32_t>(held()), static_cast<std::uint32_t>(copy_.pieces())});
}

}  // namespace bazarish::gateway
