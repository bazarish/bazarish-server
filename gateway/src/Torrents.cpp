// Bazarish project (c) 2026
#include "Torrents.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/Log.hpp>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>

namespace bazarish::gateway {

namespace {

constexpr char kHostLabel[] = "Gateway torrents";

}  // namespace

StorageExchange::StorageExchange(std::weak_ptr<Session> session, SendFn send)
    : session_(std::move(session))
    , send_(std::move(send))
{
}

std::uint32_t StorageExchange::nextId()
{
    const std::shared_ptr<Session> session = session_.lock();
    return session == nullptr ? 0 : session->ids().next();
}

bool StorageExchange::exchange(const std::vector<std::pair<std::uint32_t, Bytes>>& asks,
    std::vector<std::shared_ptr<Waiting>>& answers)
{
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (closed_) {
            return false;
        }
        for (const auto& [id, frame] : asks) {
            answers.push_back(std::make_shared<Waiting>());
            waiting_[id] = answers.back();
        }
    }
    const auto forget = [&]() {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [id, frame] : asks) {
            waiting_.erase(id);
        }
    };
    for (const auto& [id, frame] : asks) {
        if (!send_(frame)) {
            forget();
            return false;
        }
    }
    std::unique_lock<std::mutex> lock(mutex_);
    const bool all = changed_.wait_for(lock, kStorageDeadline, [&]() {
        return closed_ || std::all_of(answers.begin(), answers.end(), [](const auto& one) { return one->done; });
    });
    const bool answered = all && !closed_;
    lock.unlock();
    forget();
    return answered;
}

bool StorageExchange::read(const std::uint32_t host, const i2p::TorrentHash& infoHash, const std::uint64_t offset,
    std::uint8_t* const data, const std::size_t size)
{
    std::vector<std::pair<std::uint32_t, Bytes>> asks;
    std::vector<std::pair<std::size_t, std::size_t>> spans;
    for (std::size_t at = 0; at < size; at += kStorageChunkBytes) {
        const std::size_t length = std::min(kStorageChunkBytes, size - at);
        const std::uint32_t id = nextId();
        if (id == 0) {
            return false;
        }
        asks.emplace_back(id, encodeJson(FrameType::eStorageRead, id,
                                  {{"host", host}, {"infohash", i2p::torrentHashText(infoHash)},
                                      {"offset", offset + at}, {"length", length}}));
        spans.emplace_back(at, length);
    }
    std::vector<std::shared_ptr<Waiting>> answers;
    if (!exchange(asks, answers)) {
        return false;
    }
    for (std::size_t i = 0; i < spans.size(); ++i) {
        if (!answers[i]->ok || answers[i]->data.size() != spans[i].second) {
            return false;
        }
        std::memcpy(data + spans[i].first, answers[i]->data.data(), spans[i].second);
    }
    return true;
}

bool StorageExchange::write(const std::uint32_t host, const i2p::TorrentHash& infoHash, const std::uint64_t offset,
    const std::uint8_t* const data, const std::size_t size)
{
    std::vector<std::pair<std::uint32_t, Bytes>> asks;
    for (std::size_t at = 0; at < size; at += kStorageChunkBytes) {
        const std::size_t length = std::min(kStorageChunkBytes, size - at);
        const std::uint32_t id = nextId();
        if (id == 0) {
            return false;
        }
        StorageWrite chunk;
        chunk.host = host;
        chunk.infoHash = infoHash;
        chunk.offset = offset + at;
        chunk.data.assign(data + at, data + at + length);
        asks.emplace_back(id, encodeStorageWrite(id, chunk));
    }
    std::vector<std::shared_ptr<Waiting>> answers;
    return exchange(asks, answers)
        && std::all_of(answers.begin(), answers.end(), [](const auto& one) { return one->ok; });
}

void StorageExchange::answered(const Frame& frame)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto found = waiting_.find(frame.ref);
    if (found == waiting_.end()) {
        return;
    }
    Waiting& waiting = *found->second;
    if (frame.type == FrameType::eStorageData) {
        waiting.data = frame.body;
        waiting.ok = true;
    } else {
        waiting.ok = !bodyJson(frame).contains("fault");
    }
    waiting.done = true;
    changed_.notify_all();
}

void StorageExchange::close()
{
    const std::lock_guard<std::mutex> lock(mutex_);
    closed_ = true;
    changed_.notify_all();
}

SessionTorrents::SessionTorrents(
    i2p::Router& router, std::filesystem::path stateDir, std::weak_ptr<Session> session, SendFn send)
    : router_(router)
    , stateDir_(std::move(stateDir))
    , send_(send)
    , exchange_(std::make_shared<StorageExchange>(std::move(session), std::move(send)))
{
}

SessionTorrents::~SessionTorrents()
{
    exchange_->close();
    std::map<std::uint32_t, Host> hosts;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        hosts.swap(hosts_);
    }
    for (auto& [id, host] : hosts) {
        host.host->stop();
    }
    hosts.clear();
    std::error_code ignored;
    std::filesystem::remove_all(stateDir_, ignored);
}

void SessionTorrents::answer(const Frame& frame, const nlohmann::json& body)
{
    send_(encodeJson(FrameType::eOk, frame.ref, body));
}

void SessionTorrents::refuse(const Frame& frame, const Fault fault, const std::string& why)
{
    send_(encodeJson(FrameType::eError, frame.ref, {{"code", faultName(fault)}, {"message", why}}));
}

std::shared_ptr<i2p::TorrentHost> SessionTorrents::hostOf(const std::uint32_t id) const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto found = hosts_.find(id);
    return found == hosts_.end() ? nullptr : found->second.host;
}

std::vector<std::uint32_t> SessionTorrents::hostIds() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    std::vector<std::uint32_t> ids;
    for (const auto& [id, host] : hosts_) {
        ids.push_back(id);
    }
    return ids;
}

void SessionTorrents::open(const Frame& frame)
{
    const nlohmann::json body = bodyJson(frame);
    i2p::TorrentHostConfig config;
    config.label = kHostLabel;
    config.stateDir = stateDir_ / std::to_string(frame.ref);
    config.dht = body.value("dht", false);
    config.trackers = body.value("trackers", std::vector<std::string>());
    Host host;
    host.stateDir = config.stateDir;
    host.host = router_.openTorrents(config, i2p::Keys::fromBlob(fromBase64(body.at("keys").get<std::string>())));
    nlohmann::json opened = {{"host", host.host->host()}};
    if (const std::optional<i2p::DhtNode> node = host.host->dhtNode()) {
        opened["dhtPort"] = node->port;
    }
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        hosts_[frame.ref] = std::move(host);
    }
    answer(frame, opened);
}

void SessionTorrents::add(Host& host, const std::uint32_t hostId, const nlohmann::json& body)
{
    i2p::TorrentAdd add;
    if (body.contains("torrent")) {
        add.torrentFile = fromBase64(body.at("torrent").get<std::string>());
    }
    add.infoHash = i2p::torrentHashFromText(body.at("infohash").get<std::string>());
    add.name = body.value("name", std::string());
    add.peers = body.value("peers", std::vector<std::string>());
    add.sequential = body.value("sequential", false);
    add.whole = body.value("whole", false);
    if (body.contains("have")) {
        add.have = fromBase64(body.at("have").get<std::string>());
    }
    const std::weak_ptr<StorageExchange> exchange = exchange_;
    add.store = std::make_shared<const i2p::TorrentStore>(i2p::TorrentStore{
        [exchange, hostId, hash = add.infoHash](const std::uint64_t offset, std::uint8_t* const data,
            const std::size_t size) {
            const std::shared_ptr<StorageExchange> held = exchange.lock();
            return held != nullptr && held->read(hostId, hash, offset, data, size);
        },
        [exchange, hostId, hash = add.infoHash](const std::uint64_t offset, const std::uint8_t* const data,
            const std::size_t size) {
            const std::shared_ptr<StorageExchange> held = exchange.lock();
            return held != nullptr && held->write(hostId, hash, offset, data, size);
        }});
    host.host->add(add);
}

void SessionTorrents::onFrame(const Frame& frame)
{
    try {
        if (frame.type == FrameType::eTorrentsOpen) {
            open(frame);
            return;
        }
        const nlohmann::json body = bodyJson(frame);
        const std::uint32_t hostId = body.value("host", 0U);
        Host* host = nullptr;
        std::unique_lock<std::mutex> lock(mutex_);
        const auto found = hosts_.find(hostId);
        if (found != hosts_.end()) {
            host = &found->second;
        }
        lock.unlock();
        if (host == nullptr) {
            refuse(frame, Fault::eNoEndpoint, "no such torrent host on this session");
            return;
        }
        switch (frame.type) {
            case FrameType::eTorrentAdd:
                add(*host, hostId, body);
                break;
            case FrameType::eTorrentConnect:
                host->host->connect(i2p::torrentHashFromText(body.at("infohash").get<std::string>()),
                    body.at("peers").get<std::vector<std::string>>());
                break;
            case FrameType::eTorrentFindPeers: {
                const nlohmann::json& node = body.at("node");
                host->host->findPeers(i2p::torrentHashFromText(body.at("infohash").get<std::string>()),
                    i2p::DhtNode{node.at("host").get<std::string>(), node.at("port").get<std::uint16_t>()});
                break;
            }
            case FrameType::eTorrentDhtPeer:
                host->host->addDhtPeer(i2p::torrentHashFromText(body.at("infohash").get<std::string>()),
                    body.at("peer").get<std::string>());
                break;
            case FrameType::eTorrentRemove:
                host->host->remove(i2p::torrentHashFromText(body.at("infohash").get<std::string>()), false);
                break;
            case FrameType::eTorrentsStop: {
                host->host->stop();
                std::error_code ignored;
                std::filesystem::remove_all(host->stateDir, ignored);
                lock.lock();
                hosts_.erase(hostId);
                lock.unlock();
                break;
            }
            default:
                refuse(frame, Fault::eBadFrame, "not a torrent frame");
                return;
        }
        answer(frame, nlohmann::json::object());
    } catch (const std::exception& error) {
        refuse(frame, Fault::eRefused, error.what());
    }
}

void SessionTorrents::pushStates()
{
    std::vector<std::pair<std::uint32_t, std::shared_ptr<i2p::TorrentHost>>> hosts;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [id, host] : hosts_) {
            hosts.emplace_back(id, host.host);
        }
    }
    for (const auto& [id, host] : hosts) {
        nlohmann::json torrents = nlohmann::json::array();
        std::vector<i2p::TorrentHash> told;
        bool sent = false;
        try {
            for (const i2p::TorrentState& state : host->states()) {
                nlohmann::json one = torrentStateJson(state);
                bool known = false;
                {
                    const std::lock_guard<std::mutex> lock(mutex_);
                    const auto found = hosts_.find(id);
                    known = found != hosts_.end() && found->second.told.count(state.infoHash) > 0;
                }
                if (state.length > 0 && !known) {
                    const Bytes torrentFile = host->torrentFile(state.infoHash);
                    if (!torrentFile.empty()) {
                        one["torrent"] = toBase64(torrentFile);
                        told.push_back(state.infoHash);
                    }
                }
                torrents.push_back(std::move(one));
            }
            const std::vector<Bytes> frames
                = encodeJsonParts(FrameType::eTorrentStates, id, {{"ready", host->ready()}, {"torrents", torrents}});
            sent = std::all_of(frames.begin(), frames.end(), send_);
        } catch (const std::exception& error) {
            bazarish::log::debug("torrents: no states from a host: {}", error.what());
            continue;
        }
        if (sent) {
            const std::lock_guard<std::mutex> lock(mutex_);
            const auto found = hosts_.find(id);
            if (found != hosts_.end()) {
                found->second.told.insert(told.begin(), told.end());
            }
        }
    }
}

Torrents::Torrents(i2p::Router& router, std::filesystem::path stateRoot)
    : router_(router)
    , stateRoot_(std::move(stateRoot))
    , worker_([this]() { work(); })
    , pusher_([this]() { pushLoop(); })
{
}

Torrents::~Torrents()
{
    stop();
}

bool Torrents::handles(const FrameType type)
{
    switch (type) {
        case FrameType::eTorrentsOpen:
        case FrameType::eTorrentsStop:
        case FrameType::eTorrentAdd:
        case FrameType::eTorrentConnect:
        case FrameType::eTorrentFindPeers:
        case FrameType::eTorrentDhtPeer:
        case FrameType::eTorrentRemove:
        case FrameType::eStorageData:
        case FrameType::eStorageDone:
            return true;
        default:
            return false;
    }
}

std::shared_ptr<SessionTorrents> Torrents::of(const std::shared_ptr<Session>& session, SendFn send)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    std::shared_ptr<SessionTorrents>& held = sessions_[session.get()];
    if (held == nullptr) {
        held = std::make_shared<SessionTorrents>(
            router_, stateRoot_ / std::to_string(++opened_), session, std::move(send));
    }
    return held;
}

void Torrents::onFrame(const std::shared_ptr<Session>& session, const Frame& frame, SendFn send)
{
    const std::shared_ptr<SessionTorrents> torrents = of(session, std::move(send));
    if (frame.type == FrameType::eStorageData || frame.type == FrameType::eStorageDone) {
        torrents->answered(frame);
        return;
    }
    post([torrents, frame]() { torrents->onFrame(frame); });
}

std::vector<std::uint32_t> Torrents::hostIds(const Session& session) const
{
    std::shared_ptr<SessionTorrents> torrents;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = sessions_.find(&session);
        if (found == sessions_.end()) {
            return {};
        }
        torrents = found->second;
    }
    return torrents->hostIds();
}

void Torrents::drop(const Session& session)
{
    std::shared_ptr<SessionTorrents> torrents;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = sessions_.find(&session);
        if (found == sessions_.end()) {
            return;
        }
        torrents = std::move(found->second);
        sessions_.erase(found);
    }
    post([torrents = std::move(torrents)]() mutable { torrents.reset(); });
}

void Torrents::stop()
{
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (stopping_) {
            return;
        }
        stopping_ = true;
    }
    woken_.notify_all();
    worker_.join();
    pusher_.join();
    std::map<const Session*, std::shared_ptr<SessionTorrents>> sessions;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        sessions.swap(sessions_);
        queue_.clear();
    }
}

void Torrents::post(std::function<void()> work)
{
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (stopping_) {
            return;
        }
        queue_.push_back(std::move(work));
    }
    woken_.notify_all();
}

void Torrents::work()
{
    for (;;) {
        std::function<void()> next;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            woken_.wait(lock, [&]() { return stopping_ || !queue_.empty(); });
            if (stopping_) {
                return;
            }
            next = std::move(queue_.front());
            queue_.pop_front();
        }
        next();
    }
}

void Torrents::pushLoop()
{
    for (;;) {
        std::vector<std::shared_ptr<SessionTorrents>> sessions;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            if (woken_.wait_for(lock, kTorrentStatesPeriod, [&]() { return stopping_; })) {
                return;
            }
            for (const auto& [session, torrents] : sessions_) {
                sessions.push_back(torrents);
            }
        }
        for (const std::shared_ptr<SessionTorrents>& torrents : sessions) {
            torrents->pushStates();
        }
    }
}

}  // namespace bazarish::gateway
