// Bazarish project (c) 2026
#pragma once

#include <bazarish/Bytes.hpp>
#include <bazarish/I2pTorrents.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <thread>
#include <utility>

namespace bazarish::gateway {

// A torrent fetched from a host of this gateway that seeds it whole, piece by piece between the two clients.
class LocalCopy {
public:
    LocalCopy(const Bytes& torrentFile, i2p::TorrentAdd fetch, std::string source, std::string fetcher,
        i2p::TorrentStore from);
    ~LocalCopy();
    LocalCopy(const LocalCopy&) = delete;
    LocalCopy& operator=(const LocalCopy&) = delete;

    const i2p::TorrentHash& infoHash() const { return fetch_.infoHash; }
    const std::string& source() const { return source_; }
    const Bytes& torrentFile() const { return fetch_.torrentFile; }
    bool ended() const { return ended_.load(); }
    std::uint64_t moved() const;
    // The fetch as the engine takes it on: with the pieces this copy moved.
    i2p::TorrentAdd handover() const;
    i2p::TorrentState state() const;
    void addTo(i2p::TorrentState& seeding) const;
    // The fetching client writes the pieces only once it holds the torrent's info.
    void begin();
    void stop();

private:
    void run();
    std::uint64_t rate() const;
    std::size_t held() const;
    bool has(std::size_t index) const;

    i2p::TorrentPieceCopy copy_;
    i2p::TorrentAdd fetch_;
    const std::string source_;
    const std::string fetcher_;
    const i2p::TorrentMeta meta_;
    mutable std::mutex mutex_;
    Bytes have_;
    std::uint64_t moved_ = 0;
    std::deque<std::pair<std::chrono::steady_clock::time_point, std::uint64_t>> recent_;
    std::atomic<bool> stopping_{false};
    std::atomic<bool> ended_{false};
    std::once_flag begun_;
    std::thread thread_;
};

}  // namespace bazarish::gateway
