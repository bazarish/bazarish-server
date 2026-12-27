// Bazarish project (c) 2026
#include "UnfinishedWrites.hpp"

#include <bazarish/Log.hpp>

#include <vector>

namespace bazarish::server {

namespace {

namespace fs = std::filesystem;

constexpr char kTemporaryExtension[] = ".tmp";

}  // namespace

void dropUnfinishedWrites(const fs::path& tree)
{
    if (!fs::exists(tree)) {
        return;
    }
    std::vector<fs::path> left;
    for (const fs::directory_entry& entry : fs::recursive_directory_iterator(tree)) {
        if (entry.is_regular_file() && entry.path().extension() == kTemporaryExtension) {
            left.push_back(entry.path());
        }
    }
    for (const fs::path& path : left) {
        fs::remove(path);
    }
    if (!left.empty()) {
        log::info("dropped {} unfinished write(s) in {}", left.size(), tree.string());
    }
}

}  // namespace bazarish::server
