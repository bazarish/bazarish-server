// Bazarish project (c) 2026
#include "QrText.hpp"

#include <qrencode.h>

#include <memory>
#include <stdexcept>

namespace bazarish::server {

namespace {

// ISO/IEC 18004: four light modules around the symbol; bit 0 of a module is dark.
constexpr int kQuietModules = 4;
constexpr unsigned char kDarkBit = 1;
// ECMA-48 SGR: black ink on white paper, whatever the terminal's own colours are.
constexpr char kPaper[] = "\x1b[30;47m";
constexpr char kPlain[] = "\x1b[0m";
constexpr char kBothDark[] = "\xe2\x96\x88";
constexpr char kTopDark[] = "\xe2\x96\x80";
constexpr char kBottomDark[] = "\xe2\x96\x84";
constexpr char kBothLight[] = " ";

}  // namespace

std::string qrText(const std::string& text)
{
    const std::unique_ptr<QRcode, decltype(&QRcode_free)> code(
        QRcode_encodeString8bit(text.c_str(), 0, QR_ECLEVEL_M), &QRcode_free);
    if (!code) {
        throw std::runtime_error("the text does not fit a QR code");
    }
    const int width = code->width;
    const auto dark = [&code, width](const int x, const int y) {
        if (x < 0 || y < 0 || x >= width || y >= width) {
            return false;
        }
        return (code->data[y * width + x] & kDarkBit) != 0;
    };
    std::string out;
    for (int y = -kQuietModules; y < width + kQuietModules; y += 2) {
        out += kPaper;
        for (int x = -kQuietModules; x < width + kQuietModules; ++x) {
            const bool top = dark(x, y);
            const bool bottom = dark(x, y + 1);
            out += top && bottom ? kBothDark : top ? kTopDark : bottom ? kBottomDark : kBothLight;
        }
        out += kPlain;
        out += '\n';
    }
    return out;
}

}  // namespace bazarish::server
