// Bazarish project (c) 2026
#include "SessionStore.hpp"

#include <bazarish/Auth.hpp>
#include <bazarish/Crypto.hpp>

#include <algorithm>
#include <climits>
#include <stdexcept>

namespace bazarish::server {

namespace {
constexpr std::int64_t kSweepIntervalSeconds = 300;
constexpr std::uint64_t kHandleWindow = 64;
constexpr std::size_t kJitterBytes = 2;
constexpr std::size_t kMaxSessionsPerDevice = 32;
constexpr std::size_t kMaxSessions = 16384;
}  // namespace

std::string SessionStore::open(const auth::DeviceCaller& caller, const SecretBytes& secret,
    const std::int64_t now, std::int64_t& outExpiresUnix, const Standing standing)
{
    const std::string id = auth::sessionIdOf(secret);
    const std::int64_t span
        = auth::kSessionMaxLifetimeSeconds - auth::kSessionMinLifetimeSeconds;
    const Bytes draw = randomBytes(kJitterBytes);
    const std::int64_t jitter
        = span > 0 ? static_cast<std::int64_t>(draw[0] << CHAR_BIT | draw[1]) % span : 0;
    Session session;
    session.id = id;
    session.caller = caller;
    session.key = auth::deriveSessionKey(secret, id);
    session.secret = secret;
    session.expiresUnix = now + auth::kSessionMinLifetimeSeconds + jitter;
    session.standing = standing;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = sessions_.find(id);
        if (found != sessions_.end() && found->second.expiresUnix > now) {
            if (found->second.caller.user != caller.user
                || found->second.caller.device != caller.device) {
                throw std::runtime_error("this session secret is already another device's");
            }
            outExpiresUnix = found->second.expiresUnix;
            return id;
        }
        sweepLocked(now);
        if (standing == Standing::eStranger) {
            makeRoomForStrangerLocked();
        } else if (sessions_.size() >= kMaxSessions) {
            throw std::runtime_error("this server holds as many sessions as it may");
        }
        const auto sameDevice = std::count_if(sessions_.begin(), sessions_.end(), [&caller](const auto& held) {
            return held.second.caller.user == caller.user && held.second.caller.device == caller.device;
        });
        if (static_cast<std::size_t>(sameDevice) >= kMaxSessionsPerDevice) {
            throw std::runtime_error("this device holds as many sessions as it may");
        }
        sessions_[id] = session;
        indexHandlesLocked(session);
    }
    outExpiresUnix = session.expiresUnix;
    return id;
}

void SessionStore::makeRoomForStrangerLocked()
{
    std::size_t strangers = 0;
    auto oldest = sessions_.end();
    for (auto it = sessions_.begin(); it != sessions_.end(); ++it) {
        if (it->second.standing != Standing::eStranger) {
            continue;
        }
        ++strangers;
        if (oldest == sessions_.end() || it->second.expiresUnix < oldest->second.expiresUnix) {
            oldest = it;
        }
    }
    if (strangers < kMaxStrangerSessions) {
        return;
    }
    forgetHandlesLocked(oldest->second);
    sessions_.erase(oldest);
}

void SessionStore::indexHandlesLocked(const Session& session)
{
    for (std::uint64_t seq = session.lastSeq + 1; seq <= session.lastSeq + kHandleWindow; ++seq) {
        handles_[auth::sessionHandle(session.secret, seq)] = session.id;
    }
}

void SessionStore::forgetHandlesLocked(const Session& session)
{
    for (std::uint64_t seq = session.lastSeq + 1; seq <= session.lastSeq + kHandleWindow; ++seq) {
        handles_.erase(auth::sessionHandle(session.secret, seq));
    }
}

void SessionStore::sweepLocked(const std::int64_t now)
{
    lastSweep_ = now;
    for (auto it = sessions_.begin(); it != sessions_.end();) {
        if (it->second.expiresUnix <= now) {
            forgetHandlesLocked(it->second);
            it = sessions_.erase(it);
        } else {
            ++it;
        }
    }
}

std::optional<SessionStore::Session> SessionStore::findByHandle(
    const std::string& handle, const std::int64_t now)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    if (now - lastSweep_ > kSweepIntervalSeconds) {
        sweepLocked(now);
    }
    const auto handle_ = handles_.find(handle);
    if (handle_ == handles_.end()) {
        return std::nullopt;
    }
    const auto found = sessions_.find(handle_->second);
    if (found == sessions_.end()) {
        handles_.erase(handle_);
        return std::nullopt;
    }
    if (found->second.expiresUnix <= now) {
        forgetHandlesLocked(found->second);
        sessions_.erase(found);
        return std::nullopt;
    }
    return found->second;
}

bool SessionStore::acceptSeq(
    const std::string& handle, const std::uint64_t seq, const std::int64_t now)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto handle_ = handles_.find(handle);
    if (handle_ == handles_.end()) {
        return false;
    }
    const auto found = sessions_.find(handle_->second);
    if (found == sessions_.end() || found->second.expiresUnix <= now) {
        return false;
    }
    if (seq <= found->second.lastSeq) {
        return false;
    }
    forgetHandlesLocked(found->second);
    found->second.lastSeq = seq;
    indexHandlesLocked(found->second);
    return true;
}

void SessionStore::setTunnelKey(const std::string& id, const SecretBytes& tunnelKey)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto found = sessions_.find(id);
    if (found != sessions_.end()) {
        found->second.tunnelKey = tunnelKey;
    }
}

std::size_t SessionStore::size() const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    return sessions_.size();
}

}  // namespace bazarish::server
