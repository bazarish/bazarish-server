// Bazarish project (c) 2026
#pragma once

#include <bazarish/Crypto.hpp>
#include <bazarish/HttpClient.hpp>

#include <chrono>
#include <string>

namespace bazarish::server {

struct OpsTarget {
    std::string url;
    std::string pin;
    std::string certificate;
    std::string key;
};

struct OpsTimeouts {
    std::chrono::seconds connect;
    std::chrono::seconds exchange;
};

inline constexpr OpsTimeouts kServiceToCore{std::chrono::seconds(5), std::chrono::seconds(30)};

struct OpsExchange {
    std::string host;
    int port = 0;
    http::ClientRequest request;
    http::ClientOptions options;
};

// The signature leaves out the query, as the receiving side does.
OpsExchange opsExchange(const OpsTarget& target, const Identity& signer,
    const std::string& method, const std::string& pathAndQuery, const std::string& body,
    const OpsTimeouts& timeouts);

http::ClientResponse opsCall(const OpsTarget& target, const Identity& signer,
    const std::string& method, const std::string& pathAndQuery, const std::string& body,
    const OpsTimeouts& timeouts);

}  // namespace bazarish::server
