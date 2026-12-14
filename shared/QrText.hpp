// Bazarish project (c) 2026
#pragma once

#include <string>

namespace bazarish::server {

// A QR code a terminal shows: two module rows a line, dark on light.
std::string qrText(const std::string& text);

}  // namespace bazarish::server
