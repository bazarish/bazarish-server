// Bazarish project (c) 2026
#include "FrontFiles.hpp"

#include <bazarish/JsonRead.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/PrivateFile.hpp>

#include <optional>
#include <string>
#include <system_error>

namespace bazarish::server {

namespace {

namespace fs = std::filesystem;

std::optional<nlohmann::json> jsonFile(const fs::path& path)
{
    std::error_code missing;
    if (!fs::exists(path, missing)) {
        return std::nullopt;
    }
    return parseJson(readFileText(path));
}

std::string textFile(const fs::path& path)
{
    std::error_code missing;
    if (!fs::exists(path, missing)) {
        return {};
    }
    return readFileText(path);
}

}  // namespace

nlohmann::json frontState(const fs::path& stateDir, const FrontFiles& files)
{
    const std::optional<nlohmann::json> applied = jsonFile(stateDir / files.applied);
    const std::optional<nlohmann::json> pending = jsonFile(stateDir / files.request);
    return {
        {"applied", applied.value_or(nullptr)},
        {"pending", pending.value_or(nullptr)},
        {"error", textFile(stateDir / files.error)},
    };
}

nlohmann::json frontRequested(const fs::path& stateDir, const FrontFiles& files, const nlohmann::json& body)
{
    const FrontSpec spec = frontSpecFrom(body, files.role);
    writeFileAtomic(stateDir / files.request, frontSpecJson(spec).dump());
    log::info("the front is asked to become {}", frontAddress(spec));
    return frontState(stateDir, files);
}

}  // namespace bazarish::server
