// Bazarish project (c) 2026
#pragma once

#include "Config.hpp"

#include <OpsClient.hpp>

#include <chrono>
#include <cstdint>
#include <string>
#include <vector>

namespace bazarish {
class Identity;
}

namespace bazarish::tls {
struct Credential;
}

namespace bazarish::admin {

struct HealthResult {
    bool reachable = false;
    int status = 0;
    std::string error;
    long latencyMs = 0;
    std::string version;
    std::int64_t uptime = 0;
    std::uint64_t ramBytes = 0;
    std::uint64_t ramPeakBytes = 0;
    std::uint64_t requestsLastMinute = 0;
    std::uint64_t requestsLastHour = 0;
    std::uint64_t requestsLastDay = 0;
    std::uint64_t inFlight = 0;
    std::uint64_t sessions = 0;
    std::uint64_t destinations = 0;
    std::uint64_t streams = 0;
    std::uint64_t refused = 0;
    std::string router;
};

HealthResult probeHealth(const ServiceEntry& service, const Identity& identity,
    const tls::Credential& credential);

struct JsonResult {
    bool ok = false;
    int status = 0;
    std::string body;
    std::string error;
};

inline constexpr std::chrono::seconds kQuickAnswer{3};
inline constexpr std::chrono::seconds kSlowAnswer
    = server::kServiceToCore.connect + server::kServiceToCore.exchange + kQuickAnswer;

JsonResult callJson(const ServiceEntry& service, const Identity& identity,
    const tls::Credential& credential, const std::string& method, const std::string& path,
    const std::string& body = {}, std::chrono::seconds answerWithin = kQuickAnswer);

std::string failureText(const JsonResult& result);

JsonResult logsPage(const ServiceEntry& service, const Identity& identity, const tls::Credential& credential,
    const std::string& pathAndQuery);

// Held by the service until a line comes, so it waits longer than any other call.
server::OpsExchange logsExchange(const ServiceEntry& service, const Identity& identity,
    const tls::Credential& credential, const std::string& pathAndQuery);

}  // namespace bazarish::admin
