// Bazarish project (c) 2026
#include "ListenPort.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <charconv>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace bazarish::setup {

namespace {

namespace fs = std::filesystem;

// proc(5): /proc/net/tcp and tcp6, columns from 0; a listening socket has state 0A.
constexpr std::size_t kLocalColumn = 1;
constexpr std::size_t kStateColumn = 3;
constexpr std::size_t kInodeColumn = 9;
constexpr std::string_view kListening = "0A";
constexpr int kHex = 16;

template <typename Address>
bool bindFails(const int family, const Address& address)
{
    const int fd = ::socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        throw std::system_error(errno, std::generic_category(), "cannot open a socket");
    }
    const int on = 1;
    int failed = 0;
    if (::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) != 0
        || (family == AF_INET6 && ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on)) != 0)
        || ::bind(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
        failed = errno;
    }
    ::close(fd);
    if (failed != 0 && failed != EADDRINUSE) {
        throw std::system_error(failed, std::generic_category(), "cannot try the port");
    }
    return failed != 0;
}

bool taken(const int family, const int port)
{
    if (family == AF_INET6) {
        sockaddr_in6 address{};
        address.sin6_family = AF_INET6;
        address.sin6_port = htons(static_cast<in_port_t>(port));
        return bindFails(family, address);
    }
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<in_port_t>(port));
    return bindFails(family, address);
}

std::set<std::string> wildcardListeners(const int family, const int port)
{
    std::ifstream table(family == AF_INET6 ? "/proc/net/tcp6" : "/proc/net/tcp");
    std::set<std::string> links;
    std::string line;
    while (std::getline(table, line)) {
        std::istringstream words(line);
        std::vector<std::string> columns;
        for (std::string word; words >> word;) {
            columns.push_back(word);
        }
        if (columns.size() <= kInodeColumn || columns[kStateColumn] != kListening) {
            continue;
        }
        const std::string& local = columns[kLocalColumn];
        const std::size_t colon = local.find(':');
        int at = 0;
        if (colon == std::string::npos || local.find_first_not_of('0') < colon
            || std::from_chars(local.data() + colon + 1, local.data() + local.size(), at, kHex).ec != std::errc()) {
            continue;
        }
        if (at == port) {
            links.insert("socket:[" + columns[kInodeColumn] + "]");
        }
    }
    return links;
}

bool nginxHolds(const std::set<std::string>& links)
{
    std::error_code gone;
    for (const fs::directory_entry& process : fs::directory_iterator("/proc")) {
        std::ifstream comm(process.path() / "comm");
        std::string name;
        if (!std::getline(comm, name) || name != "nginx") {
            continue;
        }
        for (fs::directory_iterator file(process.path() / "fd", gone), end; !gone && file != end; file.increment(gone)) {
            std::error_code closed;
            if (links.contains(fs::read_symlink(file->path(), closed).string())) {
                return true;
            }
        }
    }
    return false;
}

}  // namespace

bool nginxCanListen(const int family, const int port)
{
    return !taken(family, port) || nginxHolds(wildcardListeners(family, port));
}

}  // namespace bazarish::setup
