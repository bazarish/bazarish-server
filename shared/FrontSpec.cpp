// Bazarish project (c) 2026
#include "FrontSpec.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <cctype>
#include <stdexcept>
#include <string_view>

namespace bazarish::server {

namespace {

// RFC 1035 2.3.4: a label is at most 63 octets, a name at most 255 with its length octets.
constexpr std::size_t kMaxLabelChars = 63;
constexpr std::size_t kMaxNameChars = 253;
constexpr std::size_t kMaxProxyChars = 2048;
constexpr int kMaxPort = 65535;
constexpr int kAcmeChallengePort = 80;
constexpr char kHttpsScheme[] = "https://";
constexpr char kHttpScheme[] = "http://";
constexpr std::string_view kBasePathDigits = "0123456789abcdef";

constexpr char kTlsNone[] = "none";
constexpr char kTlsSelfSigned[] = "selfsigned";
constexpr char kTlsLetsEncrypt[] = "letsencrypt";
constexpr char kCoverStub[] = "stub";
constexpr char kCoverProxy[] = "proxy";
constexpr char kCoverNotFound[] = "notfound";

std::string textField(const nlohmann::json& body, const char* key)
{
    if (!body.contains(key) || !body.at(key).is_string()) {
        throw std::invalid_argument(std::string("\"") + key + "\" is missing or not text");
    }
    return body.at(key).get<std::string>();
}

bool isLabel(const std::string& label)
{
    if (label.empty() || label.size() > kMaxLabelChars || label.front() == '-' || label.back() == '-') {
        return false;
    }
    return std::all_of(label.begin(), label.end(),
        [](const char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'; });
}

void checkProxy(const std::string& url)
{
    if (url.size() > kMaxProxyChars || url.rfind(kHttpsScheme, 0) != 0) {
        throw std::invalid_argument("\"proxyTo\" is not an https address");
    }
    const std::string rest = url.substr(sizeof(kHttpsScheme) - 1);
    const std::size_t hostEnd = rest.find_first_of(":/");
    const std::string host = rest.substr(0, hostEnd);
    if (!isDnsName(host)) {
        throw std::invalid_argument("\"proxyTo\" does not name a host");
    }
    const bool plain = std::all_of(rest.begin(), rest.end(), [](const char c) {
        return std::isalnum(static_cast<unsigned char>(c)) != 0 || std::string_view("-._~/:%").find(c)
            != std::string_view::npos;
    });
    if (!plain) {
        throw std::invalid_argument("\"proxyTo\" carries characters an address does not need");
    }
}

struct Taken {
    std::string name;
    int port = 0;
    bool plain = false;
};

// nginx tells sites on one port apart by name alone, and a port speaks TLS for all of them or for none.
void checkTogether(const std::vector<FrontSpec>& specs)
{
    std::vector<Taken> taken;
    const auto take = [&taken](const std::string& name, const int port, const bool plain) {
        for (const Taken& held : taken) {
            if (held.port != port) {
                continue;
            }
            if (held.name == name) {
                throw std::invalid_argument(name + " already uses port " + std::to_string(port));
            }
            if (held.plain != plain) {
                throw std::invalid_argument("port " + std::to_string(port) + " serves "
                    + (held.plain ? "plain HTTP" : "TLS") + " for " + held.name);
            }
        }
        taken.push_back({name, port, plain});
    };
    for (const FrontSpec& spec : specs) {
        take(spec.name, spec.port, spec.tls == FrontTls::eNone);
        if (spec.tls == FrontTls::eLetsEncrypt) {
            take(spec.name, kAcmeChallengePort, true);
        }
    }
}

std::string bracketed(const std::string& host)
{
    if (!isIpv6Literal(host)) {
        return host;
    }
    std::string text = "[";
    text += host;
    text += ']';
    return text;
}

}  // namespace

bool isGatewayBasePath(const std::string& path)
{
    return path.size() > 1 && path.front() == '/'
        && path.find_first_not_of(kBasePathDigits, 1) == std::string::npos;
}

bool isIpLiteral(const std::string& name)
{
    unsigned char address[sizeof(in6_addr)];
    return name.find('\0') == std::string::npos
        && (inet_pton(AF_INET, name.c_str(), address) == 1 || inet_pton(AF_INET6, name.c_str(), address) == 1);
}

bool isIpv6Literal(const std::string& name)
{
    unsigned char address[sizeof(in6_addr)];
    return name.find('\0') == std::string::npos && inet_pton(AF_INET6, name.c_str(), address) == 1;
}

int frontStandardPort(const FrontTls tls)
{
    return tls == FrontTls::eNone ? kFrontPlainPort : kFrontDefaultPort;
}

bool isDnsName(const std::string& name)
{
    if (name.empty() || name.size() > kMaxNameChars || name.find('.') == std::string::npos) {
        return false;
    }
    std::size_t start = 0;
    while (start <= name.size()) {
        const std::size_t dot = name.find('.', start);
        const std::size_t end = dot == std::string::npos ? name.size() : dot;
        if (!isLabel(name.substr(start, end - start))) {
            return false;
        }
        if (dot == std::string::npos) {
            break;
        }
        start = dot + 1;
    }
    return !isIpLiteral(name);
}

FrontSpec frontSpecFrom(const nlohmann::json& body, const FrontRole role)
{
    if (!body.is_object()) {
        throw std::invalid_argument("the front is not an object");
    }
    FrontSpec spec;
    spec.name = textField(body, "name");
    if (!isIpLiteral(spec.name) && !isDnsName(spec.name)) {
        throw std::invalid_argument("\"name\" is neither a domain name nor an IP address");
    }
    if (!body.contains("port") || !body.at("port").is_number_integer()) {
        throw std::invalid_argument("\"port\" is missing or not a number");
    }
    spec.port = body.at("port").get<int>();
    if (spec.port < 1 || spec.port > kMaxPort) {
        throw std::invalid_argument("\"port\" is not a port");
    }
    const std::string tls = textField(body, "tls");
    if (tls == kTlsNone) {
        spec.tls = FrontTls::eNone;
    } else if (tls == kTlsSelfSigned) {
        spec.tls = FrontTls::eSelfSigned;
    } else if (tls == kTlsLetsEncrypt) {
        spec.tls = FrontTls::eLetsEncrypt;
    } else {
        throw std::invalid_argument("\"tls\" is none of none, selfsigned and letsencrypt");
    }
    if (spec.tls == FrontTls::eLetsEncrypt && !isDnsName(spec.name)) {
        throw std::invalid_argument("a Let's Encrypt certificate needs a domain name");
    }
    if (spec.tls == FrontTls::eLetsEncrypt && spec.port == kAcmeChallengePort) {
        throw std::invalid_argument("port 80 answers the Let's Encrypt challenge");
    }
    if (role == FrontRole::ePortal) {
        if (spec.tls == FrontTls::eNone) {
            throw std::invalid_argument("a portal hands out its reseed over https only");
        }
        if (body.contains("cover") || body.contains("proxyTo")) {
            throw std::invalid_argument("a portal's front shows the portal, not a cover");
        }
        return spec;
    }
    const std::string cover = textField(body, "cover");
    if (cover == kCoverStub) {
        spec.cover = FrontCover::eStub;
    } else if (cover == kCoverProxy) {
        spec.cover = FrontCover::eProxy;
        spec.proxyTo = textField(body, "proxyTo");
        checkProxy(spec.proxyTo);
    } else if (cover == kCoverNotFound) {
        spec.cover = FrontCover::eNotFound;
    } else {
        throw std::invalid_argument("\"cover\" is none of stub, proxy and notfound");
    }
    return spec;
}

nlohmann::json frontSpecJson(const FrontSpec& spec)
{
    nlohmann::json out = {
        {"name", spec.name},
        {"port", spec.port},
        {"tls", spec.tls == FrontTls::eLetsEncrypt ? kTlsLetsEncrypt
                : spec.tls == FrontTls::eNone     ? kTlsNone
                                                  : kTlsSelfSigned},
    };
    if (!spec.cover.has_value()) {
        return out;
    }
    out["cover"] = *spec.cover == FrontCover::eProxy ? kCoverProxy
        : *spec.cover == FrontCover::eNotFound     ? kCoverNotFound
                                                   : kCoverStub;
    if (*spec.cover == FrontCover::eProxy) {
        out["proxyTo"] = spec.proxyTo;
    }
    return out;
}

std::vector<FrontSpec> frontSpecsFrom(const nlohmann::json& body, const FrontRole role)
{
    if (body.is_object()) {
        return {frontSpecFrom(body, role)};
    }
    if (!body.is_array()) {
        throw std::invalid_argument("the fronts are not a list");
    }
    if (role == FrontRole::ePortal && !body.empty()) {
        throw std::invalid_argument("a portal has one address");
    }
    if (body.size() > kMaxFronts) {
        throw std::invalid_argument("a gateway has at most " + std::to_string(kMaxFronts) + " addresses");
    }
    std::vector<FrontSpec> specs;
    for (const nlohmann::json& item : body) {
        specs.push_back(frontSpecFrom(item, role));
    }
    checkTogether(specs);
    return specs;
}

nlohmann::json frontSpecsJson(const std::vector<FrontSpec>& specs, const FrontRole role)
{
    if (role == FrontRole::ePortal && !specs.empty()) {
        return frontSpecJson(specs.at(0));
    }
    nlohmann::json out = nlohmann::json::array();
    for (const FrontSpec& spec : specs) {
        out.push_back(frontSpecJson(spec));
    }
    return out;
}

std::string hostPort(const std::string& host, const int port)
{
    std::string text = bracketed(host);
    text += ':';
    text += std::to_string(port);
    return text;
}

std::string frontAddress(const FrontSpec& spec)
{
    std::string address = spec.tls == FrontTls::eNone ? kHttpScheme : kHttpsScheme;
    address += bracketed(spec.name);
    if (spec.port != frontStandardPort(spec.tls)) {
        address += ':';
        address += std::to_string(spec.port);
    }
    return address;
}

}  // namespace bazarish::server
