// Bazarish project (c) 2026
#pragma once

#include "Setup.hpp"

#include <FrontSpec.hpp>

#include <filesystem>
#include <optional>
#include <string>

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
std::string nginxSite(const server::FrontSpec& spec, const std::string& basePath, const std::string& gateway,
    const std::optional<FrontCertificate>& certificate, const FrontPaths& paths);

// An ECDSA P-256 certificate naming the front: browsers and the clients' TLS take no Ed25519 one.
FrontCertificate frontSelfSigned(const std::filesystem::path& directory, const server::FrontSpec& spec);

// Takes the gateway's front.request, makes it the nginx site and answers in front.json or front.error.
void frontApply(const Layout& layout, const FrontPaths& paths);

}  // namespace bazarish::setup
