// Bazarish project (c) 2026
#pragma once

#include "DeliveryEngine.hpp"

#include <bazarish/Bytes.hpp>
#include <bazarish/Errors.hpp>
#include <bazarish/FederationFrame.hpp>
#include <bazarish/Limits.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/Resolve.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>

namespace bazarish::server {

struct HeldCard {
    Bytes der;
    Bytes key;
};
using GetCardFn = std::function<std::optional<HeldCard>(const std::string& fingerprint)>;

using ExpectFn = std::function<void(std::size_t announced)>;

void federationServeFrame(const std::string& headerLine, const ExpectFn& expect,
    const std::function<Bytes(std::size_t)>& readPayload,
    const std::function<void(const std::string&)>& writeReply, DeliveryEngine& engine,
    std::int64_t now, const Key& sealingKey, const std::string& owner, const GetCardFn& getCard,
    const std::string& peer);

inline constexpr std::size_t kDiscardChunkBytes = 64 * 1024;
inline constexpr std::size_t kMaxDiscardBytes = 4 * kMaxMessagePayloadBytes;

inline constexpr std::chrono::seconds kServeDeadline{45};
// The slowest a stream is still expected to carry a payload, as the sending client counts it.
inline constexpr std::size_t kSlowestDeliveryBytesPerSecond = 8 * 1024;

constexpr std::chrono::seconds serveDeadlineFor(const std::size_t announced)
{
    return kServeDeadline
        + std::chrono::seconds(std::min(announced, kMaxMessagePayloadBytes) / kSlowestDeliveryBytesPerSecond);
}

template <class Stream>
void federationServeOnce(Stream& stream, DeliveryEngine& engine, const std::int64_t now,
    const std::string& peerDest, const Key& sealingKey, const std::string& owner,
    const GetCardFn& getCard, const ExpectFn& expect)
{
    detail::FrameReader<Stream> reader(stream);
    try {
        const std::string headerLine = reader.line();
        federationServeFrame(
        headerLine, expect,
        [&reader](std::size_t len) {
            const std::size_t keep = std::min<std::size_t>(len, kMaxMessagePayloadBytes + 1);
            Bytes payload(keep);
            if (keep > 0) {
                reader.read(ByteBuffer(payload));
            }
            if (len > kMaxDiscardBytes) {
                throw std::runtime_error("a delivery claiming " + std::to_string(len)
                    + " bytes is not a message");
            }
            std::size_t left = len - keep;
            std::array<unsigned char, kDiscardChunkBytes> sink{};
            while (left > 0) {
                const std::size_t chunk = std::min<std::size_t>(left, sink.size());
                reader.read(ByteBuffer(sink).first(chunk));
                left -= chunk;
            }
            return payload;
        },
        [&stream](const std::string& line) { detail::writeFederationHeaderLine(stream, line); },
            engine, now, sealingKey, owner, getCard, peerDest);
    } catch (const std::exception& error) {
        bazarish::log::warn("serving a federation frame failed: {}", error.what());
        detail::writeFederationHeaderLine(stream,
            nlohmann::json({{"ok", false}, {"delivered", false},
                {"errorCode", std::string(bazarish::toString(bazarish::ErrorCode::eDeliveryRejected))}})
                .dump());
    }
}

}  // namespace bazarish::server
