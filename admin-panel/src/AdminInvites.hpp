// Bazarish project (c) 2026
#pragma once

#include <cstdint>
#include <map>
#include <mutex>
#include <string>

namespace bazarish::admin {

inline constexpr std::int64_t kAdminInviteSeconds = 10 * 60;

struct AdminInvite {
    std::string secret;
    std::int64_t expiresAt = 0;
};

class AdminInvites {
public:
    AdminInvite issue(std::int64_t now);
    bool take(const std::string& secret, std::int64_t now);

private:
    std::mutex mutex_;
    std::map<std::string, std::int64_t> held_;
};

}  // namespace bazarish::admin
