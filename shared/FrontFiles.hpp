// Bazarish project (c) 2026
#pragma once

#include "FrontSpec.hpp"

#include <nlohmann/json.hpp>

#include <filesystem>

namespace bazarish::server {

// A service asks for its front in one file; root's oneshot renames it and answers in the other two.
struct FrontFiles {
    const char* request;
    const char* taken;
    const char* applied;
    const char* error;
    FrontRole role;
};

inline constexpr FrontFiles kGatewayFront{
    "front.request", "front.taken", "front.json", "front.error", FrontRole::eGateway};
inline constexpr FrontFiles kPortalFront{
    "portal-front.request", "portal-front.taken", "portal-front.json", "portal-front.error", FrontRole::ePortal};

nlohmann::json frontState(const std::filesystem::path& stateDir, const FrontFiles& files);
// Throws std::invalid_argument for a front it does not take.
nlohmann::json frontRequested(const std::filesystem::path& stateDir, const FrontFiles& files, const nlohmann::json& body);

}  // namespace bazarish::server
