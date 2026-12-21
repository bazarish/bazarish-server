// Bazarish project (c) 2026
#pragma once

#include "Flows.hpp"
#include <bazarish/GatewayChannel.hpp>
#include <bazarish/GatewayProtocol.hpp>

#include <bazarish/Bytes.hpp>
#include <bazarish/SecretBytes.hpp>

#include <chrono>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace bazarish::gateway {

inline constexpr std::chrono::seconds kFirstFrameWithin{30};

class Session {
public:
    Session(std::string cookie, std::int64_t now);

    const std::string& cookie() const { return cookie_; }
    Ids& ids() { return ids_; }

    void addSocket();
    void removeSocket(std::int64_t now);
    std::size_t sockets() const { return sockets_; }
    bool full() const { return sockets_ >= kMaxSocketsPerSession; }

    void heard() { heard_ = true; }
    bool expired(std::int64_t now, std::int64_t ttlSeconds) const;

    void remember(std::uint32_t ref, Bytes answer);
    std::optional<Bytes> answered(std::uint32_t ref) const;

    // Names the session in the log; the cookie never goes there.
    std::uint64_t serial = 0;
    http::SocketPtr control;
    // From ready on a rejoined control socket until the client resumes or sends anything else.
    bool replayHeld = false;
    std::map<std::uint32_t, std::shared_ptr<EndpointEntry>> endpoints;
    std::map<std::uint32_t, std::shared_ptr<StreamEntry>> streams;
    std::set<std::uint32_t> dialling;
    // Dials the client ended before they answered: one that opens after is closed, not told.
    std::set<std::uint32_t> abandoned;
    bool retired = false;
    // As the client's records and pings last said; an idle client hears only readiness change.
    bool clientActive = false;
    SecretBytes key;
    std::set<std::string> tickets;
    // Lease set lookups under way: each is a thread, counted with the dials.
    std::size_t looking = 0;

    std::vector<Bytes> issueTickets(std::size_t count);

private:
    std::string cookie_;
    Ids ids_;
    std::size_t sockets_ = 0;
    std::int64_t openedAt_ = 0;
    bool heard_ = false;
    std::int64_t aloneSince_ = 0;
    std::map<std::uint32_t, Bytes> answers_;
    std::deque<std::uint32_t> answerOrder_;
};

class SessionStore {
public:
    explicit SessionStore(std::int64_t ttlSeconds = kSessionTtl.count());

    std::shared_ptr<Session> open(std::int64_t now);
    // The live session a ticket was issued by; the ticket itself stays until it is spent.
    std::shared_ptr<Session> holding(const Bytes& ticket, std::int64_t now) const;

    std::vector<std::shared_ptr<Session>> sweep(std::int64_t now);
    std::vector<std::shared_ptr<Session>> drain();
    std::vector<std::shared_ptr<Session>> all() const;

    std::size_t size() const { return sessions_.size(); }

private:
    std::int64_t ttlSeconds_;
    std::uint64_t opened_ = 0;
    std::map<std::string, std::shared_ptr<Session>> sessions_;
};

}  // namespace bazarish::gateway
