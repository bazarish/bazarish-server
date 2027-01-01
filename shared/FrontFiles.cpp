// Bazarish project (c) 2026
#include "FrontFiles.hpp"

#include <bazarish/JsonRead.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/PrivateFile.hpp>

#include <cerrno>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <system_error>

namespace bazarish::server {

namespace {

namespace fs = std::filesystem;

std::optional<std::string> textFile(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        if (errno == ENOENT) {
            return std::nullopt;
        }
        throw std::system_error(errno, std::generic_category(), "cannot read " + path.string());
    }
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

nlohmann::json jsonFile(const fs::path& path)
{
    const std::optional<std::string> text = textFile(path);
    return text.has_value() ? parseJson(*text) : nlohmann::json(nullptr);
}

nlohmann::json pendingFile(const fs::path& stateDir, const FrontFiles& files)
{
    const nlohmann::json asked = jsonFile(stateDir / files.request);
    return asked.is_null() ? jsonFile(stateDir / files.taken) : asked;
}

}  // namespace

nlohmann::json frontState(const fs::path& stateDir, const FrontFiles& files)
{
    const nlohmann::json applied = jsonFile(stateDir / files.applied);
    return {
        {"applied", applied.empty() ? nlohmann::json(nullptr) : applied},
        {"pending", pendingFile(stateDir, files)},
        {"error", textFile(stateDir / files.error).value_or(std::string())},
    };
}

nlohmann::json frontRequested(const fs::path& stateDir, const FrontFiles& files, const nlohmann::json& body)
{
    if (body.value("remove", false)) {
        writeFileAtomic(stateDir / files.request, nlohmann::json::array().dump());
        log::info("the front is asked to go");
        return frontState(stateDir, files);
    }
    const FrontSpec spec = frontSpecFrom(body, files.role);
    writeFileAtomic(stateDir / files.request, frontSpecJson(spec).dump());
    log::info("the front is asked to become {}", frontAddress(spec));
    return frontState(stateDir, files);
}

GatewayFronts gatewayFronts(const fs::path& stateDir)
{
    GatewayFronts fronts;
    if (const nlohmann::json applied = jsonFile(stateDir / kGatewayFront.applied); !applied.is_null()) {
        fronts.applied = frontSpecsFrom(applied, kGatewayFront.role);
    }
    if (const nlohmann::json pending = pendingFile(stateDir, kGatewayFront); !pending.is_null()) {
        fronts.pending = frontSpecsFrom(pending, kGatewayFront.role);
    }
    fronts.error = textFile(stateDir / kGatewayFront.error).value_or(std::string());
    return fronts;
}

void askGatewayFronts(const fs::path& stateDir, const std::vector<FrontSpec>& specs)
{
    const nlohmann::json asked = frontSpecsJson(specs, kGatewayFront.role);
    (void)frontSpecsFrom(asked, kGatewayFront.role);
    writeFileAtomic(stateDir / kGatewayFront.request, asked.dump());
    log::info("the gateway is asked to answer at {} address(es) of its own front", specs.size());
}

}  // namespace bazarish::server
