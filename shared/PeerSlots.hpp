// Bazarish project (c) 2026
#pragma once

#include <cstddef>
#include <map>
#include <mutex>
#include <optional>
#include <string>

namespace bazarish::server {

class PeerSlots {
public:
    class Held {
    public:
        Held(Held&& other) noexcept;
        Held& operator=(Held&&) = delete;
        Held(const Held&) = delete;
        Held& operator=(const Held&) = delete;
        ~Held();

    private:
        friend class PeerSlots;
        Held(PeerSlots& slots, std::string peer);

        PeerSlots& slots_;
        std::string peer_;
        bool held_ = true;
    };

    explicit PeerSlots(std::size_t perPeer);

    PeerSlots(const PeerSlots&) = delete;
    PeerSlots& operator=(const PeerSlots&) = delete;

    std::optional<Held> take(const std::string& peer);
    std::size_t heldBy(const std::string& peer) const;

private:
    void release(const std::string& peer);

    const std::size_t perPeer_;
    mutable std::mutex mutex_;
    std::map<std::string, std::size_t> held_;
};

}
