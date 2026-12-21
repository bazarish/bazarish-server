// Bazarish project (c) 2026
#include "PeerSlots.hpp"

#include <utility>

namespace bazarish::server {

PeerSlots::Held::Held(PeerSlots& slots, std::string peer)
    : slots_(slots)
    , peer_(std::move(peer))
{
}

PeerSlots::Held::Held(Held&& other) noexcept
    : slots_(other.slots_)
    , peer_(std::move(other.peer_))
    , held_(std::exchange(other.held_, false))
{
}

PeerSlots::Held::~Held()
{
    if (held_) {
        slots_.release(peer_);
    }
}

PeerSlots::PeerSlots(const std::size_t perPeer)
    : perPeer_(perPeer)
{
}

std::optional<PeerSlots::Held> PeerSlots::take(const std::string& peer)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    std::size_t& taken = held_[peer];
    if (taken >= perPeer_) {
        if (taken == 0) {
            held_.erase(peer);
        }
        return std::nullopt;
    }
    ++taken;
    return Held(*this, peer);
}

std::size_t PeerSlots::heldBy(const std::string& peer) const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto it = held_.find(peer);
    return it == held_.end() ? 0 : it->second;
}

void PeerSlots::release(const std::string& peer)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto it = held_.find(peer);
    if (--it->second == 0) {
        held_.erase(it);
    }
}

}
