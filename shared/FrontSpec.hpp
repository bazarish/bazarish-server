// Bazarish project (c) 2026
#pragma once

#include <nlohmann/json.hpp>

#include <cstddef>
#include <optional>
#include <string>
#include <vector>

namespace bazarish::server {

inline constexpr int kFrontDefaultPort = 443;
inline constexpr int kFrontPlainPort = 80;
inline constexpr std::size_t kMaxFronts = 16;

enum class FrontTls { eNone, eSelfSigned, eLetsEncrypt };
enum class FrontCover { eStub, eProxy, eNotFound };
// A gateway's front shows a cover at "/"; a portal's front is the portal itself, over TLS for its reseed.
enum class FrontRole { eGateway, ePortal };

struct FrontSpec {
    std::string name;
    int port = kFrontDefaultPort;
    FrontTls tls = FrontTls::eSelfSigned;
    std::optional<FrontCover> cover;
    std::string proxyTo;

    bool operator==(const FrontSpec&) const = default;
};

// Throws std::invalid_argument naming the field that is wrong.
FrontSpec frontSpecFrom(const nlohmann::json& body, FrontRole role);
nlohmann::json frontSpecJson(const FrontSpec& spec);
// A gateway has a list of fronts, a portal the one. An object for a gateway is what release 20261225 wrote.
std::vector<FrontSpec> frontSpecsFrom(const nlohmann::json& body, FrontRole role);
nlohmann::json frontSpecsJson(const std::vector<FrontSpec>& specs, FrontRole role);

bool isIpLiteral(const std::string& name);
bool isGatewayBasePath(const std::string& path);
bool isDnsName(const std::string& name);
bool isIpv6Literal(const std::string& name);
int frontStandardPort(FrontTls tls);
// "host:port", "[v6]:port" for an IPv6 literal.
std::string hostPort(const std::string& host, int port);
// "https://name" or "http://name:port"; "[v6]" for an IPv6 literal.
std::string frontAddress(const FrontSpec& spec);

}  // namespace bazarish::server
