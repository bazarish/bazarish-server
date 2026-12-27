// Bazarish project (c) 2026
#pragma once

#include <bazarish/Tls.hpp>

#include <bazarish/Bytes.hpp>

#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <stop_token>
#include <string>

namespace bazarish::server {

class TlsPipe {
    struct Impl;
    struct Made {
        explicit Made() = default;
    };

public:
    TlsPipe(Made, std::unique_ptr<Impl> impl);

    static std::unique_ptr<TlsPipe> dial(const std::string& host, int port,
        const std::string& pin, std::chrono::steady_clock::duration deadline,
        std::optional<std::reference_wrapper<const tls::Credential>> own = std::nullopt,
        const std::stop_token& stop = {});
    static std::unique_ptr<TlsPipe> serve(int protocolFamily, int socket,
        const tls::Credential& own, std::chrono::seconds deadline);

    ~TlsPipe();
    TlsPipe(const TlsPipe&) = delete;
    TlsPipe& operator=(const TlsPipe&) = delete;

    const std::string& peerPin() const;

    std::size_t readSome(ByteBuffer buffer);
    std::string readLine(std::size_t maxBytes);
    void writeAll(ByteView data);
    void close();
    void closeAfter(std::chrono::steady_clock::duration wait);
    void keepOpen();
    void whenEnded(std::function<void()> ended);

private:
    std::unique_ptr<Impl> impl_;
};

}  // namespace bazarish::server
