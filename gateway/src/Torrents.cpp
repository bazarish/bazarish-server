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
constexpr char kPiecesTooLong[] = "the torrent's pieces are longer than a gateway holds";
constexpr std::size_t kMaxPieceBytes = 16 * 1024 * 1024;
constexpr std::size_t kListSeparatorBytes = 1;
constexpr std::chrono::seconds kSeedSearchPeriod{5};
constexpr std::size_t kMaxWaitingFramesPerSession = 16;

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
    i2p::Router& router, std::weak_ptr<Session> session, SendFn send, LocalSeedFn findSeed)
    : router_(router)
    , session_(session)
    , send_(send)
    , exchange_(std::make_shared<StorageExchange>(std::move(session), std::move(send)))
    , findSeed_(std::move(findSeed))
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

bool SessionTorrents::holdWaiting()
{
    const std::lock_guard<std::mutex> lock(mutex_);
    if (waiting_ >= kMaxWaitingFramesPerSession) {
        return false;
    }
    ++waiting_;
    return true;
}

void SessionTorrents::releaseWaiting()
{
    const std::lock_guard<std::mutex> lock(mutex_);
    --waiting_;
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

std::optional<Bytes> SessionTorrents::seeds(const std::uint32_t id, const i2p::TorrentHash& infoHash) const
{
    const std::shared_ptr<Host> host = hostOf(id);
    if (host == nullptr) {
        return std::nullopt;
    }
    for (const i2p::TorrentState& state : host->host->states()) {
        if (state.infoHash == infoHash && state.phase == i2p::TorrentPhase::eSeeding) {
            Bytes torrentFile = host->host->torrentFile(infoHash);
            return torrentFile.empty() ? std::nullopt : std::optional<Bytes>(std::move(torrentFile));
        }
    }
    return std::nullopt;
}

i2p::TorrentStore SessionTorrents::storeOf(const std::uint32_t id, const i2p::TorrentHash& infoHash) const
{
    const std::weak_ptr<StorageExchange> exchange = exchange_;
    return i2p::TorrentStore{
        [exchange, id, infoHash](const std::uint64_t offset, const ByteBuffer data) {
            const std::shared_ptr<StorageExchange> held = exchange.lock();
            return held != nullptr && held->read(id, infoHash, offset, data);
        },
        [exchange, id, infoHash](const std::uint64_t offset, const ByteView data) {
            const std::shared_ptr<StorageExchange> held = exchange.lock();
            return held != nullptr && held->write(id, infoHash, offset, data);
        }};
}

void SessionTorrents::serve(const std::uint32_t id, const std::shared_ptr<LocalCopy>& copy)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    if (const auto found = hosts_.find(id); found != hosts_.end()) {
        found->second->served.push_back(copy);
    }
}

void SessionTorrents::end(std::shared_ptr<LocalCopy> copy)
{
    copy->stop();
    const std::lock_guard<std::mutex> lock(mutex_);
    ending_.push_back(std::move(copy));
}

void SessionTorrents::handOver()
{
    std::vector<std::pair<std::shared_ptr<Host>, std::shared_ptr<LocalCopy>>> ended;
    std::vector<std::shared_ptr<LocalCopy>> released;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [id, host] : hosts_) {
            for (auto copy = host->copies.begin(); copy != host->copies.end();) {
                if (copy->second->ended()) {
                    host->copiedDown[copy->first] += copy->second->moved();
                    ended.emplace_back(host, std::move(copy->second));
                    copy = host->copies.erase(copy);
                } else {
                    ++copy;
                }
            }
        }
        const auto out = std::partition(
            ending_.begin(), ending_.end(), [](const std::shared_ptr<LocalCopy>& copy) { return !copy->ended(); });
        released.assign(std::make_move_iterator(out), std::make_move_iterator(ending_.end()));
        ending_.erase(out, ending_.end());
    }
    for (const auto& [host, copy] : ended) {
        const i2p::TorrentAdd add = copy->handover();
        if (!add.whole) {
            const std::lock_guard<std::mutex> lock(mutex_);
            host->failed[add.infoHash].insert(copy->source());
        }
        try {
            host->host->add(add);
        } catch (const std::exception& error) {
            bazarish::log::warn("torrents: a copied torrent did not reach the engine: {}", error.what());
        }
    }
}

bool SessionTorrents::copyLocally(
    const std::uint32_t hostId, Host& host, const i2p::TorrentAdd& add, const std::vector<std::string>& peers)
{
    std::optional<LocalSeed> seed = findSeed_(peers, add.infoHash);
    if (!seed.has_value() || (seed->owner.get() == this && seed->host == hostId)) {
        return false;
    }
    const auto copy = std::make_shared<LocalCopy>(
        seed->torrentFile, add, seed->address, host.address, seed->owner->storeOf(seed->host, add.infoHash));
    seed->owner->serve(seed->host, copy);
    const std::lock_guard<std::mutex> lock(mutex_);
    host.copies[add.infoHash] = copy;
    host.torrents.insert(add.infoHash);
    return true;
}

void SessionTorrents::seekSeeds()
{
    std::vector<std::pair<std::uint32_t, std::shared_ptr<Host>>> hosts;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        hosts.assign(hosts_.begin(), hosts_.end());
    }
    for (const auto& [id, host] : hosts) {
        for (const i2p::TorrentState& state : host->host->states()) {
            if (state.phase != i2p::TorrentPhase::eFetchingInfo && state.phase != i2p::TorrentPhase::eDownloading) {
                continue;
            }
            i2p::TorrentAdd add;
            std::set<std::string> peers;
            {
                const std::lock_guard<std::mutex> lock(mutex_);
                const auto fetch = host->fetches.find(state.infoHash);
                if (fetch == host->fetches.end() || host->copies.count(state.infoHash) > 0) {
                    continue;
                }
                add = fetch->second;
                peers = host->named[state.infoHash];
                for (const i2p::TorrentPeer& peer : state.peers) {
                    peers.insert(peer.host);
                }
                for (const std::string& gone : host->failed[state.infoHash]) {
                    peers.erase(gone);
                }
            }
            add.have = state.have;
            add.whole = false;
            if (peers.empty()) {
                continue;
            }
            const std::vector<std::string> candidates(peers.begin(), peers.end());
            if (!findSeed_(candidates, add.infoHash).has_value()) {
                continue;
            }
            host->host->remove(add.infoHash, false);
            bool moved = false;
            try {
                moved = copyLocally(id, *host, add, candidates);
            } catch (const std::exception& error) {
                bazarish::log::warn("torrents: a fetch did not move to a seed on this gateway: {}", error.what());
            }
            if (!moved) {
                host->host->add(add);
            }
        }
    }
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

void SessionTorrents::requireRoom(const Frame& frame) const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    if (hosts_.count(frame.ref) > 0 || exchange_->cancelled(frame.ref)) {
        throw ProtocolError(Fault::eBadFrame, "that identifier is already a torrent host");
    }
    if (hosts_.size() >= kMaxTorrentHostsPerSession) {
        throw ProtocolError(Fault::eRefused, "this session runs as many torrent hosts as it may");
    }
}

void SessionTorrents::open(const Frame& frame, const i2p::OpenedTorrents& opened, const bool picked)
{
    const std::shared_ptr<Host> host = std::make_shared<Host>();
    host->address = i2p::routingHost(opened.keys.publicBase64(), false);
    host->host = opened.host;
    nlohmann::json said = {{"host", host->host->host()}};
    if (picked) {
        said["keys"] = toBase64(opened.keys.blob());
    }
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        hosts_[frame.ref] = host;
    }
    answer(frame, said);
}

void SessionTorrents::stopHost(const std::uint32_t id)
{
    std::shared_ptr<Host> host;
    std::map<i2p::TorrentHash, std::shared_ptr<LocalCopy>> copies;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = hosts_.find(id);
        if (found == hosts_.end()) {
            return;
        }
        host = std::move(found->second);
        hosts_.erase(found);
        copies.swap(host->copies);
    }
    exchange_->cancel(id);
    for (auto& [hash, copy] : copies) {
        end(std::move(copy));
    }
    host->host->stop();
}

void SessionTorrents::add(Host& host, const std::uint32_t hostId, const nlohmann::json& body)
{
    i2p::TorrentAdd add;
    if (body.contains("torrent")) {
        add.torrentFile = fromBase64(body.at("torrent").get<std::string>());
        if (i2p::readTorrentFile(add.torrentFile).pieceLength > kMaxPieceBytes) {
            throw ProtocolError(Fault::eRefused, kPiecesTooLong);
        }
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
    add.store = std::make_shared<const i2p::TorrentStore>(storeOf(hostId, add.infoHash));
    bool held = false;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        held = host.torrents.count(add.infoHash) > 0;
        host.fetches[add.infoHash] = add;
        std::set<std::string>& named = host.named[add.infoHash];
        if (named.size() + add.peers.size() <= kMaxTorrentPeers) {
            named.insert(add.peers.begin(), add.peers.end());
        }
    }
    if (!held && copyLocally(hostId, host, add, add.peers)) {
        return;
    }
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
                const i2p::TorrentHash hash = i2p::torrentHashFromText(body.at("infohash").get<std::string>());
                {
                    const std::lock_guard<std::mutex> lock(mutex_);
                    std::set<std::string>& named = host->named[hash];
                    if (named.size() + peers.size() <= kMaxTorrentPeers) {
                        named.insert(peers.begin(), peers.end());
                    }
                }
                host->host->connect(hash, peers);
                break;
            }
            case FrameType::eTorrentRemove: {
                const i2p::TorrentHash hash = i2p::torrentHashFromText(body.at("infohash").get<std::string>());
                host->host->remove(hash, false);
                std::shared_ptr<LocalCopy> copy;
                {
                    const std::lock_guard<std::mutex> lock(mutex_);
                    host->torrents.erase(hash);
                    host->told.erase(hash);
                    host->copiedUp.erase(hash);
                    host->copiedDown.erase(hash);
                    host->fetches.erase(hash);
                    host->named.erase(hash);
                    host->failed.erase(hash);
                    if (const auto found = host->copies.find(hash); found != host->copies.end()) {
                        copy = std::move(found->second);
                        host->copies.erase(found);
                    }
                }
                if (copy != nullptr) {
                    end(std::move(copy));
                }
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
    handOver();
    if (const auto now = std::chrono::steady_clock::now(); now - soughtAt_ >= kSeedSearchPeriod) {
        soughtAt_ = now;
        seekSeeds();
    }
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
    std::map<i2p::TorrentHash, std::shared_ptr<LocalCopy>> copies;
    std::vector<std::shared_ptr<LocalCopy>> served;
    std::vector<std::shared_ptr<LocalCopy>> released;
    std::map<i2p::TorrentHash, std::uint64_t> copiedUp;
    std::map<i2p::TorrentHash, std::uint64_t> copiedDown;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        told = host->told;
        generation = generation_;
        copies = host->copies;
        for (std::shared_ptr<LocalCopy>& copy : host->served) {
            if (copy->ended()) {
                host->copiedUp[copy->infoHash()] += copy->moved();
                released.push_back(std::move(copy));
            } else {
                served.push_back(copy);
            }
        }
        std::erase(host->served, nullptr);
        copiedUp = host->copiedUp;
        copiedDown = host->copiedDown;
    }
    std::vector<i2p::TorrentState> states = host->host->states();
    for (i2p::TorrentState& state : states) {
        state.uploaded += copiedUp[state.infoHash];
        state.downloaded += copiedDown[state.infoHash];
        for (const std::shared_ptr<LocalCopy>& copy : served) {
            if (copy->infoHash() == state.infoHash) {
                copy->addTo(state);
            }
        }
    }
    for (const auto& [hash, copy] : copies) {
        states.push_back(copy->state());
    }
    const auto torrentFileOf = [&](const i2p::TorrentHash& hash) {
        const auto copy = copies.find(hash);
        return copy != copies.end() ? copy->second->torrentFile() : host->host->torrentFile(hash);
    };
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
    std::vector<i2p::TorrentHash> dropped;
    for (i2p::TorrentState& state : states) {
        std::optional<nlohmann::json> carried;
        if (state.length > 0 && told.count(state.infoHash) == 0) {
            const Bytes torrentFile = torrentFileOf(state.infoHash);
            if (!torrentFile.empty()) {
                nlohmann::json with = torrentStateJson(state);
                with["torrent"] = toBase64(torrentFile);
                if (i2p::readTorrentFile(torrentFile).pieceLength > kMaxPieceBytes) {
                    state.phase = i2p::TorrentPhase::eFailed;
                    state.error = kPiecesTooLong;
                    dropped.push_back(state.infoHash);
                } else if (envelope + with.dump().size() > kMaxJoinedBytes) {
                    state.phase = i2p::TorrentPhase::eFailed;
                    state.error = kInfoOverJoined;
                    dropped.push_back(state.infoHash);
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
        if (!presence.active && telling.empty() && dropped.empty() && progressText == host->sentProgress) {
            return;
        }
    }
    const std::vector<Bytes> frames = encodeJsonParts(FrameType::eTorrentStates, id, document);
    if (!std::all_of(frames.begin(), frames.end(), send_)) {
        return;
    }
    for (const i2p::TorrentHash& hash : dropped) {
        host->host->remove(hash, false);
    }
    const std::lock_guard<std::mutex> lock(mutex_);
    for (const i2p::TorrentHash& hash : dropped) {
        host->torrents.erase(hash);
    }
    if (generation != generation_) {
        return;
    }
    host->sentDocument = documentText;
    host->sentProgress = progressText;
    host->told.insert(telling.begin(), telling.end());
    for (const auto& [hash, copy] : copies) {
        if (host->told.count(hash) > 0) {
            copy->begin();
        }
    }
}

Torrents::Torrents(i2p::Router& router, PresenceFn presence)
    : router_(router)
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
            torrents = std::make_shared<SessionTorrents>(router_, session, std::move(send),
                [this](const std::vector<std::string>& peers, const i2p::TorrentHash& infoHash) {
                    return localSeed(peers, infoHash);
                });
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
    if (!torrents->holdWaiting()) {
        torrents->refuse(frame, Fault::eRefused, "this session has as many torrent frames waiting as it may");
        return true;
    }
    bool posted = false;
    if (frame.type == FrameType::eTorrentsOpen) {
        posted = post([this, torrents, frame]() {
            torrents->releaseWaiting();
            open(torrents, frame);
        });
    } else {
        posted = post([torrents, frame]() {
            torrents->releaseWaiting();
            torrents->onFrame(frame);
        });
    }
    if (!posted) {
        torrents->releaseWaiting();
    }
    return posted;
}

void Torrents::open(const std::shared_ptr<SessionTorrents>& torrents, const Frame& frame)
{
    try {
        torrents->requireRoom(frame);
        const nlohmann::json body = bodyJson(frame);
        i2p::TorrentHostConfig config;
        config.label = kHostLabel;
        config.trackers = body.value("trackers", std::vector<std::string>());
        requireAtMost(config.trackers, kMaxTorrentTrackers, "trackers");
        if (!body.contains("keys")) {
            torrents->open(frame, pickedHost(config), true);
            return;
        }
        const i2p::Keys keys = i2p::Keys::fromBlob(fromBase64(body.at("keys").get<std::string>()));
        if (!keys.signsAsIdentity()) {
            throw ProtocolError(Fault::eRefused, "the keys do not sign for their destination");
        }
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
        torrents->open(frame, i2p::OpenedTorrents{keys, router_.openTorrents(config, keys)}, false);
    } catch (const ProtocolError& error) {
        torrents->refuse(frame, error.fault(), error.what());
    } catch (const std::exception& error) {
        torrents->refuse(frame, Fault::eRefused, error.what());
    }
}

i2p::OpenedTorrents Torrents::pickedHost(const i2p::TorrentHostConfig& config)
{
    std::shared_ptr<i2p::TorrentPool> pool;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        pool = warm_;
    }
    return pool != nullptr && pool->fits(config) ? pool->take() : router_.openTorrents(config);
}

void Torrents::keepWarm(const std::size_t depth)
{
    auto pool = std::make_shared<i2p::TorrentPool>(router_, i2p::publicTorrentShape(kHostLabel), depth);
    const std::lock_guard<std::mutex> lock(mutex_);
    warm_ = std::move(pool);
}

std::size_t Torrents::warmHeld() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return warm_ != nullptr ? warm_->held() : 0;
}

std::optional<LocalSeed> Torrents::localSeed(
    const std::vector<std::string>& peers, const i2p::TorrentHash& infoHash) const
{
    std::vector<std::shared_ptr<SessionTorrents>> all;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [serial, torrents] : sessions_) {
            all.push_back(torrents);
        }
    }
    for (const std::string& peer : peers) {
        for (const std::shared_ptr<SessionTorrents>& torrents : all) {
            const std::optional<std::uint32_t> id = torrents->hostAt(peer);
            if (!id.has_value()) {
                continue;
            }
            if (std::optional<Bytes> torrentFile = torrents->seeds(*id, infoHash)) {
                return LocalSeed{torrents, *id, peer, std::move(*torrentFile)};
            }
        }
    }
    return std::nullopt;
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
    std::shared_ptr<i2p::TorrentPool> warm;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        warm.swap(warm_);
    }
    if (warm != nullptr) {
        warm->stop();
    }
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
