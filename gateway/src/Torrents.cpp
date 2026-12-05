// Bazarish project (c) 2026
#include "Torrents.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/Log.hpp>

#include <algorithm>
#include <chrono>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>

namespace bazarish::gateway {

namespace {

constexpr char kHostLabel[] = "Gateway torrents";
constexpr char kInfoOverJoined[] = "the torrent's info is longer than a gateway carries";
constexpr std::size_t kListSeparatorBytes = 1;

void removeState(const std::filesystem::path& dir)
{
    std::error_code failed;
    std::filesystem::remove_all(dir, failed);
    if (failed) {
        bazarish::log::warn("torrents: {} was not removed: {}", dir.string(), failed.message());
    }
}

std::filesystem::path clearedRoot(std::filesystem::path root)
{
    std::filesystem::remove_all(root);
    return root;
}

template <typename List>
void requireAtMost(const List& list, const std::size_t most, const char* what)
{
    if (list.size() > most) {
        throw ProtocolError(Fault::eRefused, std::string("more than ") + std::to_string(most) + " " + what);
    }
}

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

bool StorageExchange::exchange(const std::uint32_t host, const std::vector<std::pair<std::uint32_t, Bytes>>& asks,
    std::vector<std::shared_ptr<Waiting>>& answers)
{
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (closed_ || cancelled_.count(host) > 0) {
            return false;
        }
        for (const auto& [id, frame] : asks) {
            answers.push_back(std::make_shared<Waiting>());
            answers.back()->host = host;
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

bool StorageExchange::read(
    const std::uint32_t host, const i2p::TorrentHash& infoHash, const std::uint64_t offset, const ByteBuffer data)
{
    std::vector<std::pair<std::uint32_t, Bytes>> asks;
    std::vector<ByteBuffer> spans;
    for (std::size_t at = 0; at < data.size(); at += kStorageChunkBytes) {
        const std::size_t length = std::min(kStorageChunkBytes, data.size() - at);
        const std::uint32_t id = nextId();
        if (id == 0) {
            return false;
        }
        asks.emplace_back(id, encodeJson(FrameType::eStorageRead, id,
                                  {{"host", host}, {"infohash", i2p::torrentHashText(infoHash)},
                                      {"offset", offset + at}, {"length", length}}));
        spans.push_back(data.subspan(at, length));
    }
    std::vector<std::shared_ptr<Waiting>> answers;
    if (!exchange(host, asks, answers)) {
        return false;
    }
    for (std::size_t i = 0; i < spans.size(); ++i) {
        if (!answers[i]->ok || answers[i]->data.size() != spans[i].size()) {
            return false;
        }
        std::copy(answers[i]->data.begin(), answers[i]->data.end(), spans[i].begin());
    }
    return true;
}

bool StorageExchange::write(
    const std::uint32_t host, const i2p::TorrentHash& infoHash, const std::uint64_t offset, const ByteView data)
{
    std::vector<std::pair<std::uint32_t, Bytes>> asks;
    for (std::size_t at = 0; at < data.size(); at += kStorageChunkBytes) {
        const ByteView chunkBytes = data.subspan(at, std::min(kStorageChunkBytes, data.size() - at));
        const std::uint32_t id = nextId();
        if (id == 0) {
            return false;
        }
        StorageWrite chunk;
        chunk.host = host;
        chunk.infoHash = infoHash;
        chunk.offset = offset + at;
        chunk.data.assign(chunkBytes.begin(), chunkBytes.end());
        asks.emplace_back(id, encodeStorageWrite(id, chunk));
    }
    std::vector<std::shared_ptr<Waiting>> answers;
    return exchange(host, asks, answers)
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
    if (waiting.done) {
        return;
    }
    if (frame.type == FrameType::eStorageData) {
        waiting.data = frame.body;
        waiting.ok = true;
    } else {
        waiting.ok = !bodyJson(frame).contains("fault");
    }
    waiting.done = true;
    changed_.notify_all();
}

void StorageExchange::cancel(const std::uint32_t host)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    cancelled_.insert(host);
    for (const auto& [id, waiting] : waiting_) {
        if (waiting->host == host) {
            waiting->ok = false;
            waiting->done = true;
        }
    }
    changed_.notify_all();
}

bool StorageExchange::cancelled(const std::uint32_t host) const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return cancelled_.count(host) > 0;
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
    , session_(session)
    , send_(send)
    , exchange_(std::make_shared<StorageExchange>(std::move(session), std::move(send)))
{
}

SessionTorrents::~SessionTorrents()
{
    exchange_->close();
    std::map<std::uint32_t, std::shared_ptr<Host>> hosts;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        hosts.swap(hosts_);
    }
    for (auto& [id, host] : hosts) {
        host->host->stop();
    }
    hosts.clear();
    removeState(stateDir_);
}

void SessionTorrents::answer(const Frame& frame, const nlohmann::json& body)
{
    if (!send_(encodeJson(FrameType::eOk, frame.ref, body))) {
        bazarish::log::info("torrents: the answer to a {} found no control socket", frameTypeName(frame.type));
    }
}

void SessionTorrents::refuse(const Frame& frame, const Fault fault, const std::string& why)
{
    if (!send_(encodeJson(FrameType::eError, frame.ref, {{"code", faultName(fault)}, {"message", why}}))) {
        bazarish::log::info("torrents: a refused {} found no control socket", frameTypeName(frame.type));
    }
}

std::shared_ptr<SessionTorrents::Host> SessionTorrents::hostOf(const std::uint32_t id) const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto found = hosts_.find(id);
    return found == hosts_.end() ? nullptr : found->second;
}

std::optional<std::uint32_t> SessionTorrents::hostAt(const std::string& address) const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& [id, host] : hosts_) {
        if (host->address == address) {
            return id;
        }
    }
    return std::nullopt;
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

std::size_t SessionTorrents::torrentCount() const
{
    std::size_t count = 0;
    for (const auto& [id, host] : hosts_) {
        count += host->torrents.size();
    }
    return count;
}

void SessionTorrents::rejoined()
{
    const std::lock_guard<std::mutex> lock(mutex_);
    ++generation_;
    for (const auto& [id, host] : hosts_) {
        host->sentDocument.clear();
        host->sentProgress.clear();
    }
}

void SessionTorrents::open(const Frame& frame, const i2p::Keys& keys, const std::string& address)
{
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (hosts_.count(frame.ref) > 0 || exchange_->cancelled(frame.ref)) {
            throw ProtocolError(Fault::eBadFrame, "that identifier is already a torrent host");
        }
        if (hosts_.size() >= kMaxTorrentHostsPerSession) {
            throw ProtocolError(Fault::eRefused, "this session runs as many torrent hosts as it may");
        }
    }
    const nlohmann::json body = bodyJson(frame);
    i2p::TorrentHostConfig config;
    config.label = kHostLabel;
    config.stateDir = stateDir_ / std::to_string(frame.ref);
    config.dht = body.value("dht", false);
    config.trackers = body.value("trackers", std::vector<std::string>());
    requireAtMost(config.trackers, kMaxTorrentTrackers, "trackers");
    const std::shared_ptr<Host> host = std::make_shared<Host>();
    host->stateDir = config.stateDir;
    host->address = address;
    host->host = router_.openTorrents(config, keys);
    nlohmann::json opened = {{"host", host->host->host()}};
    if (const std::optional<i2p::DhtNode> node = host->host->dhtNode()) {
        opened["dhtPort"] = node->port;
    }
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        hosts_[frame.ref] = host;
    }
    answer(frame, opened);
}

void SessionTorrents::stopHost(const std::uint32_t id)
{
    std::shared_ptr<Host> host;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = hosts_.find(id);
        if (found == hosts_.end()) {
            return;
        }
        host = std::move(found->second);
        hosts_.erase(found);
    }
    exchange_->cancel(id);
    host->host->stop();
    removeState(host->stateDir);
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
    requireAtMost(add.peers, kMaxTorrentPeers, "peers");
    add.sequential = body.value("sequential", false);
    add.whole = body.value("whole", false);
    if (body.contains("have")) {
        add.have = fromBase64(body.at("have").get<std::string>());
    }
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (host.torrents.count(add.infoHash) == 0 && torrentCount() >= kMaxTorrentsPerSession) {
            throw ProtocolError(Fault::eRefused, "this session runs as many torrents as it may");
        }
    }
    const std::weak_ptr<StorageExchange> exchange = exchange_;
    add.store = std::make_shared<const i2p::TorrentStore>(i2p::TorrentStore{
        [exchange, hostId, hash = add.infoHash](const std::uint64_t offset, const ByteBuffer data) {
            const std::shared_ptr<StorageExchange> held = exchange.lock();
            return held != nullptr && held->read(hostId, hash, offset, data);
        },
        [exchange, hostId, hash = add.infoHash](const std::uint64_t offset, const ByteView data) {
            const std::shared_ptr<StorageExchange> held = exchange.lock();
            return held != nullptr && held->write(hostId, hash, offset, data);
        }});
    host.host->add(add);
    const std::lock_guard<std::mutex> lock(mutex_);
    host.torrents.insert(add.infoHash);
}

void SessionTorrents::onFrame(const Frame& frame)
{
    try {
        const nlohmann::json body = bodyJson(frame);
        const std::uint32_t hostId = body.value("host", 0U);
        const std::shared_ptr<Host> host = hostOf(hostId);
        if (host == nullptr) {
            refuse(frame, Fault::eNoEndpoint, "no such torrent host on this session");
            return;
        }
        switch (frame.type) {
            case FrameType::eTorrentAdd:
                add(*host, hostId, body);
                break;
            case FrameType::eTorrentConnect: {
                const std::vector<std::string> peers = body.at("peers").get<std::vector<std::string>>();
                requireAtMost(peers, kMaxTorrentPeers, "peers");
                host->host->connect(i2p::torrentHashFromText(body.at("infohash").get<std::string>()), peers);
                break;
            }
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
            case FrameType::eTorrentRemove: {
                const i2p::TorrentHash hash = i2p::torrentHashFromText(body.at("infohash").get<std::string>());
                host->host->remove(hash, false);
                const std::lock_guard<std::mutex> lock(mutex_);
                host->torrents.erase(hash);
                host->told.erase(hash);
                break;
            }
            case FrameType::eTorrentsStop:
                stopHost(hostId);
                break;
            default:
                refuse(frame, Fault::eBadFrame, "not a torrent frame");
                return;
        }
        answer(frame, nlohmann::json::object());
    } catch (const ProtocolError& error) {
        refuse(frame, error.fault(), error.what());
    } catch (const std::exception& error) {
        refuse(frame, Fault::eRefused, error.what());
    }
}

void SessionTorrents::pushStates(const Presence& presence)
{
    if (!presence.connected) {
        return;
    }
    std::vector<std::pair<std::uint32_t, std::shared_ptr<Host>>> hosts;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [id, host] : hosts_) {
            hosts.emplace_back(id, host);
        }
    }
    for (const auto& [id, host] : hosts) {
        try {
            pushHost(id, host, presence);
        } catch (const std::exception& error) {
            bazarish::log::warn("torrents: no states from host {}: {}", id, error.what());
        }
    }
}

void SessionTorrents::pushHost(const std::uint32_t id, const std::shared_ptr<Host>& host, const Presence& presence)
{
    std::set<i2p::TorrentHash> told;
    std::uint64_t generation = 0;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        told = host->told;
        generation = generation_;
    }
    const bool ready = host->host->ready();
    const std::size_t envelope = nlohmann::json{{"ready", ready}, {"torrents", nlohmann::json::array()}}.dump().size();
    std::size_t bytes = envelope;
    nlohmann::json torrents = nlohmann::json::array();
    nlohmann::json progress = nlohmann::json::array();
    struct WithInfo {
        std::size_t index = 0;
        i2p::TorrentHash infoHash{};
        nlohmann::json state;
    };
    std::vector<WithInfo> withInfo;
    std::vector<i2p::TorrentHash> overJoined;
    for (i2p::TorrentState& state : host->host->states()) {
        std::optional<nlohmann::json> carried;
        if (state.length > 0 && told.count(state.infoHash) == 0) {
            const Bytes torrentFile = host->host->torrentFile(state.infoHash);
            if (!torrentFile.empty()) {
                nlohmann::json with = torrentStateJson(state);
                with["torrent"] = toBase64(torrentFile);
                if (envelope + with.dump().size() > kMaxJoinedBytes) {
                    state.phase = i2p::TorrentPhase::eFailed;
                    state.error = kInfoOverJoined;
                    overJoined.push_back(state.infoHash);
                } else {
                    carried = std::move(with);
                }
            }
        }
        nlohmann::json one = torrentStateJson(state);
        bytes += one.dump().size() + kListSeparatorBytes;
        progress.push_back({one.at("infohash"), one.at("phase"), one.at("error"), one.at("left"), one.at("uploaded"),
            one.at("downloaded")});
        if (carried.has_value()) {
            withInfo.push_back(WithInfo{torrents.size(), state.infoHash, std::move(*carried)});
        }
        torrents.push_back(std::move(one));
    }
    if (bytes > kMaxJoinedBytes) {
        throw std::length_error("the torrents' states are longer than a document");
    }
    std::vector<i2p::TorrentHash> telling;
    for (WithInfo& one : withInfo) {
        const std::size_t extra = one.state.dump().size() - torrents[one.index].dump().size();
        if (bytes + extra > kMaxJoinedBytes) {
            continue;
        }
        bytes += extra;
        telling.push_back(one.infoHash);
        torrents[one.index] = std::move(one.state);
    }
    const nlohmann::json document = {{"ready", ready}, {"torrents", std::move(torrents)}};
    const std::string documentText = document.dump();
    const std::string progressText = nlohmann::json{{"ready", ready}, {"torrents", progress}}.dump();
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (documentText == host->sentDocument) {
            return;
        }
        if (!presence.active && telling.empty() && overJoined.empty() && progressText == host->sentProgress) {
            return;
        }
    }
    const std::vector<Bytes> frames = encodeJsonParts(FrameType::eTorrentStates, id, document);
    if (!std::all_of(frames.begin(), frames.end(), send_)) {
        return;
    }
    for (const i2p::TorrentHash& hash : overJoined) {
        host->host->remove(hash, false);
    }
    const std::lock_guard<std::mutex> lock(mutex_);
    for (const i2p::TorrentHash& hash : overJoined) {
        host->torrents.erase(hash);
    }
    if (generation != generation_) {
        return;
    }
    host->sentDocument = documentText;
    host->sentProgress = progressText;
    host->told.insert(telling.begin(), telling.end());
}

Torrents::Torrents(i2p::Router& router, std::filesystem::path stateRoot, PresenceFn presence)
    : router_(router)
    , stateRoot_(clearedRoot(std::move(stateRoot)))
    , presence_(std::move(presence))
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

std::shared_ptr<SessionTorrents> Torrents::find(const Session& session) const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto found = sessions_.find(session.serial);
    return found == sessions_.end() ? nullptr : found->second;
}

bool Torrents::onFrame(const std::shared_ptr<Session>& session, const Frame& frame, SendFn send)
{
    const bool answer = frame.type == FrameType::eStorageData || frame.type == FrameType::eStorageDone;
    std::shared_ptr<SessionTorrents> torrents;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (stopping_) {
            return false;
        }
        const auto found = sessions_.find(session->serial);
        if (found != sessions_.end()) {
            torrents = found->second;
        } else if (!answer) {
            torrents = std::make_shared<SessionTorrents>(
                router_, stateRoot_ / std::to_string(session->serial), session, std::move(send));
            sessions_.emplace(session->serial, torrents);
        }
    }
    // Checked after the entry is in: a retire that came first is seen here, one that comes later drops it.
    if (presence_(*session).retired) {
        drop(*session);
        return false;
    }
    if (torrents == nullptr) {
        return true;
    }
    if (answer) {
        torrents->answered(frame);
        return true;
    }
    if (frame.type == FrameType::eTorrentsOpen) {
        return post([this, torrents, frame]() { open(torrents, frame); });
    }
    return post([torrents, frame]() { torrents->onFrame(frame); });
}

void Torrents::open(const std::shared_ptr<SessionTorrents>& torrents, const Frame& frame)
{
    try {
        const i2p::Keys keys = i2p::Keys::fromBlob(fromBase64(bodyJson(frame).at("keys").get<std::string>()));
        const std::string address = i2p::routingHost(keys.publicBase64(), false);
        if (torrents->hostAt(address).has_value()) {
            throw ProtocolError(Fault::eRefused, "that destination already runs torrents on this session");
        }
        std::vector<std::shared_ptr<SessionTorrents>> others;
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            for (const auto& [serial, held] : sessions_) {
                if (held != torrents) {
                    others.push_back(held);
                }
            }
        }
        for (const std::shared_ptr<SessionTorrents>& other : others) {
            const std::optional<std::uint32_t> id = other->hostAt(address);
            if (!id.has_value()) {
                continue;
            }
            const std::shared_ptr<Session> owner = other->session();
            if (owner != nullptr && presence_(*owner).connected) {
                throw ProtocolError(Fault::eRefused, "that destination runs torrents for another connected session");
            }
            other->stopHost(*id);
        }
        torrents->open(frame, keys, address);
    } catch (const ProtocolError& error) {
        torrents->refuse(frame, error.fault(), error.what());
    } catch (const std::exception& error) {
        torrents->refuse(frame, Fault::eRefused, error.what());
    }
}

std::vector<std::uint32_t> Torrents::hostIds(const Session& session) const
{
    const std::shared_ptr<SessionTorrents> torrents = find(session);
    return torrents == nullptr ? std::vector<std::uint32_t>() : torrents->hostIds();
}

void Torrents::rejoined(const Session& session)
{
    if (const std::shared_ptr<SessionTorrents> torrents = find(session)) {
        torrents->rejoined();
    }
}

void Torrents::drop(const Session& session)
{
    std::shared_ptr<SessionTorrents> torrents;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = sessions_.find(session.serial);
        if (found == sessions_.end()) {
            return;
        }
        torrents = std::move(found->second);
        sessions_.erase(found);
    }
    if (!post([torrents = std::move(torrents)]() mutable { torrents.reset(); })) {
        bazarish::log::debug("torrents: a dropped session's hosts stopped at once, the gateway stopping");
    }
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
    std::map<std::uint64_t, std::shared_ptr<SessionTorrents>> sessions;
    std::deque<std::function<void()>> queue;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        sessions.swap(sessions_);
        queue.swap(queue_);
    }
    queue.clear();
    sessions.clear();
}

bool Torrents::post(std::function<void()> work)
{
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (stopping_) {
            return false;
        }
        queue_.push_back(std::move(work));
    }
    woken_.notify_all();
    return true;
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
            for (const auto& [serial, torrents] : sessions_) {
                sessions.push_back(torrents);
            }
        }
        for (const std::shared_ptr<SessionTorrents>& torrents : sessions) {
            if (const std::shared_ptr<Session> session = torrents->session()) {
                torrents->pushStates(presence_(*session));
            }
        }
    }
}

}  // namespace bazarish::gateway
