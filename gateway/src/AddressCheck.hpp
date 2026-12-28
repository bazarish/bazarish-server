// Bazarish project (c) 2026
#pragma once

#include "Settings.hpp"

#include <nlohmann/json.hpp>

#include <map>
#include <mutex>
#include <set>
#include <stop_token>
#include <string>
#include <thread>
#include <vector>

namespace bazarish::gateway {

// The query of the check's own request: a mark of the one check it was made for.
inline constexpr char kCheckKey[] = "check";

// Dials the gateway's own public addresses as a client does and tells which of them lead back here.
class AddressCheck {
public:
    AddressCheck(std::string basePath, std::string fingerprint);
    ~AddressCheck();
    AddressCheck(const AddressCheck&) = delete;
    AddressCheck& operator=(const AddressCheck&) = delete;

    // While a check runs, another call changes nothing.
    void start(const std::vector<PublicAddress>& addresses);
    void arrived(const std::string& token);
    // null for an address nobody checked yet.
    nlohmann::json report(const std::string& address) const;
    void stop();

private:
    enum class State { eRunning, eAnswers, eSilent, eStranger };

    struct Result {
        State state = State::eRunning;
        std::string error;
    };

    static const char* nameOf(State state);
    Result dial(const std::stop_token& stop, const PublicAddress& at, const std::string& token) const;
    void run(const std::stop_token& stop, const PublicAddress& at);

    const std::string basePath_;
    const std::string fingerprint_;
    mutable std::mutex mutex_;
    std::map<std::string, Result> results_;
    std::set<std::string> awaited_;
    std::mutex workersMutex_;
    std::vector<std::jthread> workers_;
};

}  // namespace bazarish::gateway
