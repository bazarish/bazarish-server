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

}  // namespace

nlohmann::json frontState(const fs::path& stateDir, const FrontFiles& files)
{
    nlohmann::json pending = jsonFile(stateDir / files.request);
    if (pending.is_null()) {
        pending = jsonFile(stateDir / files.taken);
    }
    return {
        {"applied", jsonFile(stateDir / files.applied)},
        {"pending", pending},
        {"error", textFile(stateDir / files.error).value_or(std::string())},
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
