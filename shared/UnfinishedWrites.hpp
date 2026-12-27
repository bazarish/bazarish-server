// Bazarish project (c) 2026
#pragma once

#include <filesystem>

namespace bazarish::server {

// The temporaries writeFileAtomic left when the process was killed; run before anything writes there.
void dropUnfinishedWrites(const std::filesystem::path& tree);

}  // namespace bazarish::server
