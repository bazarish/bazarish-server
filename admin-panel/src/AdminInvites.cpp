// Bazarish project (c) 2026
#include "AdminInvites.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/Crypto.hpp>

namespace bazarish::admin {

namespace {

constexpr std::size_t kSecretBytes = 16;

}  // namespace

AdminInvite AdminInvites::issue(const std::int64_t now)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    std::erase_if(held_, [now](const auto& held) { return held.second <= now; });
    AdminInvite invite{toHex(randomBytes(kSecretBytes)), now + kAdminInviteSeconds};
    held_.emplace(invite.secret, invite.expiresAt);
    return invite;
}

bool AdminInvites::take(const std::string& secret, const std::int64_t now)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto found = held_.find(secret);
    if (found == held_.end()) {
        return false;
    }
    const bool live = found->second > now;
    held_.erase(found);
    return live;
}

}  // namespace bazarish::admin
