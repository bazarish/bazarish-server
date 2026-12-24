// Bazarish project (c) 2026
#pragma once

namespace bazarish::setup {

// Whether nginx has the port on every address of the family (AF_INET, AF_INET6) or can take it.
bool nginxCanListen(int family, int port);

}  // namespace bazarish::setup
