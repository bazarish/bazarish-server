// Bazarish project (c) 2026
#pragma once

#include "Setup.hpp"

#include <FrontSpec.hpp>

#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace bazarish::setup {

struct FrontPaths {
    std::filesystem::path site;
    std::filesystem::path tlsDir;
    std::filesystem::path acmeRoot;
    std::filesystem::path coverRoot;
    std::filesystem::path letsEncryptLive;
};

struct FrontCertificate {
    std::filesystem::path certificate;
    std::filesystem::path key;
};

// The certificate is absent exactly when the front is plain HTTP.
std::string portalSite(const server::FrontSpec& spec, const std::string& portal,
    const std::optional<FrontCertificate>& certificate, const FrontPaths& paths);

// The certificate is absent exactly when the front is plain HTTP.
struct ServedFront {
    server::FrontSpec spec;
    std::optional<FrontCertificate> certificate;
};

std::string nginxSite(const std::vector<ServedFront>& fronts, const std::string& basePath,
    const std::string& gateway, const FrontPaths& paths);

// An ECDSA P-256 certificate naming the front: browsers and the clients' TLS take no Ed25519 one.
// One key serves every name: a client that dials an IP address sends no name to choose a key by.
FrontCertificate frontSelfSigned(const std::filesystem::path& directory, const server::FrontSpec& spec);

// The owner's own certificate for the name is left alone: its key may change at a renewal.
std::string certbotName(const FrontPaths& paths, const std::string& name);

// Runs apply at once and after every change in the state directories; returns only by an exception.
void frontWatch(const Layout& layout, const std::function<void()>& apply);

Changed frontApply(const Layout& layout, const std::filesystem::path& lockFile, const FrontPaths& gatewayPaths,
    const FrontPaths& portalPaths);

}  // namespace bazarish::setup
