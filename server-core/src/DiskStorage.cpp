// Bazarish project (c) 2026
#include "DiskStorage.hpp"

#include <UnfinishedWrites.hpp>

#include <bazarish/Address.hpp>
#include <bazarish/Clock.hpp>
#include <bazarish/ConfigFile.hpp>
#include <bazarish/Limits.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/Pass.hpp>
#include <bazarish/PrivateFile.hpp>

#include <nlohmann/json.hpp>

#include <set>
#include <algorithm>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <system_error>

namespace {

namespace fs = std::filesystem;

constexpr std::size_t kIdMaxLength = 64;

constexpr std::int64_t kContactWindowSeconds = 60;
// How stale a device's last ask may get before it is written down again.
constexpr std::int64_t kAskedStepSeconds = 3600;

constexpr char kDevicesDir[] = "devices";
constexpr char kDevicesVersionFile[] = "devices-version";
constexpr char kCertField[] = "cert";
constexpr char kSealingField[] = "sealing";
constexpr char kAskedAtField[] = "askedAt";
constexpr char kDepartureField[] = "departure";

bool isSafeId(const std::string& id)
{
    if (id.empty() || id.size() > kIdMaxLength) {
        return false;
    }
    for (const char c : id) {
        const bool ok
            = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
        if (!ok) {
            return false;
        }
    }
    return true;
}

void requireSafeId(const std::string& id)
{
    if (!isSafeId(id)) {
        throw std::invalid_argument("identifier has invalid format");
    }
}

std::int64_t arrivalOf(const nlohmann::json& meta)
{
    return meta.at("receivedAtMs").get<std::int64_t>();
}

std::vector<std::string> listDirectoryNames(const fs::path& dir)
{
    std::vector<std::string> names;
    if (!fs::exists(dir)) {
        return names;
    }
    for (const fs::directory_entry& entry : fs::directory_iterator(dir)) {
        names.push_back(entry.path().filename().string());
    }
    return names;
}

constexpr char kAddressedField[] = "for";

bool addressedElsewhere(const nlohmann::json& meta, const std::string& clientId)
{
    return meta.contains(kAddressedField)
        && meta.at(kAddressedField).get<std::string>() != clientId;
}

bool addressedTo(const nlohmann::json& meta, const std::string& clientId)
{
    return meta.contains(kAddressedField)
        && meta.at(kAddressedField).get<std::string>() == clientId;
}

bool ackedBy(const nlohmann::json& meta, const std::string& clientId)
{
    for (const nlohmann::json& entry : meta.at("acked")) {
        if (entry.get<std::string>() == clientId) {
            return true;
        }
    }
    return false;
}

bool ackedByAll(const nlohmann::json& meta, const std::vector<std::string>& clients)
{
    if (clients.empty()) {
        return false;
    }
    for (const std::string& clientId : clients) {
        if (!ackedBy(meta, clientId)) {
            return false;
        }
    }
    return true;
}

void createDirectoryDurably(const fs::path& directory)
{
    if (fs::exists(directory)) {
        return;
    }
    createDirectoryDurably(directory.parent_path());
    fs::create_directory(directory);
    bazarish::syncDirectory(directory.parent_path());
}

void writeMarker(const fs::path& path)
{
    std::ofstream marker(path, std::ios::binary | std::ios::trunc);
    if (!marker) {
        throw std::runtime_error("failed to create " + path.string());
    }
}

}  // namespace

namespace bazarish::server {

DiskStorage::DiskStorage(const fs::path& root)
    : root_(root)
{
    fs::create_directories(root_ / "users");
    dropUnfinishedWrites(root_ / "users");
}

void DiskStorage::watch(std::function<void(const std::string& user)> changed)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    changed_ = std::move(changed);
}

void DiskStorage::tellChanged(const std::string& user) const
{
    if (changed_) {
        changed_(user);
    }
}

void DiskStorage::watchDevices(std::function<void(const std::string& user)> changed)
{
    const std::lock_guard<std::mutex> lock(mutex_);
    devicesChanged_ = std::move(changed);
}

void DiskStorage::bumpDevicesLocked(const std::string& user)
{
    const fs::path path = userDir(user) / kDevicesVersionFile;
    const std::uint64_t version
        = fs::exists(path) ? std::stoull(readFileText(path)) + 1 : 1;
    writeFileAtomic(path, std::to_string(version));
    tellChanged(user);
    if (devicesChanged_) {
        devicesChanged_(user);
    }
}

fs::path DiskStorage::userDir(const std::string& user) const
{
    return root_ / "users" / user;
}

DiskStorage::RegisterResult DiskStorage::registerClient(const std::string& user,
    const std::string& clientId, const std::string& install, const Bytes& certDer,
    const Bytes& sealingDer, const std::int64_t now)
{
    requireFingerprint(user);
    requireSafeId(clientId);
    requireSafeId(install);
    const std::lock_guard<std::mutex> lock(mutex_);
    const fs::path clients = userDir(user) / "clients";
    const fs::path devices = userDir(user) / kDevicesDir;
    const fs::path entry = devices / (clientId + ".json");
    if (fs::exists(clients / clientId)) {
        return readFileText(clients / clientId) == install ? RegisterResult::eRegistered
                                                          : RegisterResult::eTaken;
    }
    if (fs::exists(entry) && readJsonFile(entry).contains(kDepartureField)) {
        return RegisterResult::eTaken;
    }
    if (listDirectoryNames(clients).size() >= kMaxKnownDevices) {
        return RegisterResult::eFull;
    }
    createDirectoryDurably(devices);
    createDirectoryDurably(clients);
    writeFileAtomic(entry,
        nlohmann::json{{kCertField, toBase64(certDer)}, {kSealingField, toBase64(sealingDer)},
            {kAskedAtField, now}}
            .dump());
    writeFileAtomic(clients / clientId, install);
    bumpDevicesLocked(user);
    return RegisterResult::eRegistered;
}

void DiskStorage::unregisterLocked(const std::string& user, const std::string& clientId)
{
    const fs::path clients = userDir(user) / "clients";
    std::vector<std::string> staying = listDirectoryNames(clients);
    staying.erase(std::remove(staying.begin(), staying.end(), clientId), staying.end());
    for (const std::string& blobId : listDirectoryNames(userDir(user) / "blobs")) {
        const fs::path metaPath = userDir(user) / "meta" / (blobId + ".json");
        if (!fs::exists(metaPath)) {
            continue;
        }
        const nlohmann::json meta = readJsonFile(metaPath);
        if (addressedTo(meta, clientId)
            || (!meta.contains(kAddressedField) && ackedByAll(meta, staying))) {
            removeItem(user, blobId);
        }
    }
    if (fs::remove(clients / clientId)) {
        syncDirectory(clients);
    }
}

void DiskStorage::unregisterClient(const std::string& user, const std::string& clientId)
{
    requireFingerprint(user);
    requireSafeId(clientId);
    const std::lock_guard<std::mutex> lock(mutex_);
    if (!fs::exists(userDir(user) / "clients" / clientId)) {
        return;
    }
    unregisterLocked(user, clientId);
    bumpDevicesLocked(user);
}

void DiskStorage::departClient(
    const std::string& user, const std::string& clientId, const Bytes& departure)
{
    requireFingerprint(user);
    requireSafeId(clientId);
    const std::lock_guard<std::mutex> lock(mutex_);
    const fs::path entry = userDir(user) / kDevicesDir / (clientId + ".json");
    if (!fs::exists(entry)) {
        throw std::runtime_error("a departure of a device this server does not list");
    }
    nlohmann::json held = readJsonFile(entry);
    held[kDepartureField] = toBase64(departure);
    writeFileAtomic(entry, held.dump());
    unregisterLocked(user, clientId);
    bumpDevicesLocked(user);
}

void DiskStorage::dropDevice(const std::string& user, const std::string& clientId)
{
    requireFingerprint(user);
    requireSafeId(clientId);
    const std::lock_guard<std::mutex> lock(mutex_);
    const fs::path entry = userDir(user) / kDevicesDir / (clientId + ".json");
    const bool registered = fs::exists(userDir(user) / "clients" / clientId);
    if (!registered && !fs::exists(entry)) {
        return;
    }
    unregisterLocked(user, clientId);
    if (fs::remove(entry)) {
        syncDirectory(entry.parent_path());
    }
    bumpDevicesLocked(user);
}

DiskStorage::DeviceList DiskStorage::deviceList(const std::string& user)
{
    requireFingerprint(user);
    const std::lock_guard<std::mutex> lock(mutex_);
    DeviceList list;
    const fs::path version = userDir(user) / kDevicesVersionFile;
    list.version = fs::exists(version) ? std::stoull(readFileText(version)) : 0;
    const fs::path devices = userDir(user) / kDevicesDir;
    for (const std::string& name : listDirectoryNames(devices)) {
        const nlohmann::json held = readJsonFile(devices / name);
        const std::string clientId = fs::path(name).stem().string();
        DeviceEntry entry;
        entry.certDer = fromBase64(held.at(kCertField).get<std::string>());
        entry.sealingDer = fromBase64(held.at(kSealingField).get<std::string>());
        entry.registered = fs::exists(userDir(user) / "clients" / clientId);
        if (held.contains(kDepartureField)) {
            entry.departure = fromBase64(held.at(kDepartureField).get<std::string>());
        }
        list.devices.push_back(std::move(entry));
    }
    return list;
}

std::uint64_t DiskStorage::devicesVersion(const std::string& user)
{
    requireFingerprint(user);
    const std::lock_guard<std::mutex> lock(mutex_);
    const fs::path version = userDir(user) / kDevicesVersionFile;
    return fs::exists(version) ? std::stoull(readFileText(version)) : 0;
}

void DiskStorage::noteAsked(const std::string& user, const std::string& clientId, const std::int64_t now)
{
    requireFingerprint(user);
    requireSafeId(clientId);
    const std::lock_guard<std::mutex> lock(mutex_);
    const fs::path entry = userDir(user) / kDevicesDir / (clientId + ".json");
    if (!fs::exists(entry)) {
        return;
    }
    nlohmann::json held = readJsonFile(entry);
    if (now - held.at(kAskedAtField).get<std::int64_t>() < kAskedStepSeconds) {
        return;
    }
    held[kAskedAtField] = now;
    // A full disk is no reason to keep the mail back: taking it is what frees the space.
    try {
        writeFileAtomic(entry, held.dump());
    } catch (const std::exception& error) {
        bazarish::log::warn("the visit of a device of {} was not written down: {}",
            bazarish::log::redact(user), error.what());
    }
}

std::vector<std::string> DiskStorage::listClients(const std::string& user)
{
    requireFingerprint(user);
    const std::lock_guard<std::mutex> lock(mutex_);
    return listDirectoryNames(userDir(user) / "clients");
}

bool DiskStorage::isClientRegistered(const std::string& user, const std::string& clientId)
{
    requireFingerprint(user);
    requireSafeId(clientId);
    const std::lock_guard<std::mutex> lock(mutex_);
    return fs::exists(userDir(user) / "clients" / clientId);
}

bool DiskStorage::registerPasses(
    const std::string& user, const std::vector<Bytes>& handles, const std::size_t cap)
{
    requireFingerprint(user);
    for (const Bytes& handle : handles) {
        if (handle.size() != bazarish::kDeliveryPassSize) {
            throw std::invalid_argument("delivery pass handle has wrong size");
        }
    }
    const std::lock_guard<std::mutex> lock(mutex_);
    const fs::path dir = userDir(user) / "passes";
    std::set<std::string> added;
    for (const Bytes& handle : handles) {
        std::error_code ec;
        if (!fs::exists(dir / toHex(handle), ec)) {
            added.insert(toHex(handle));
        }
    }
    if (listDirectoryNames(dir).size() + added.size() > cap) {
        return false;
    }
    createDirectoryDurably(dir);
    for (const Bytes& handle : handles) {
        writeMarker(dir / toHex(handle));
    }
    syncDirectory(dir);
    return true;
}

bool DiskStorage::hasPass(const std::string& user, const Bytes& handle)
{
    requireFingerprint(user);
    if (handle.size() != bazarish::kDeliveryPassSize) {
        return false;
    }
    const std::lock_guard<std::mutex> lock(mutex_);
    std::error_code error;
    return fs::exists(userDir(user) / "passes" / toHex(handle), error) && !error;
}

bool DiskStorage::renamePass(const std::string& user, const Bytes& from, const Bytes& to)
{
    requireFingerprint(user);
    if (from.size() != bazarish::kDeliveryPassSize || to.size() != bazarish::kDeliveryPassSize) {
        return false;
    }
    const std::lock_guard<std::mutex> lock(mutex_);
    const fs::path dir = userDir(user) / "passes";
    if (!fs::exists(dir / toHex(from))) {
        return false;
    }
    fs::rename(dir / toHex(from), dir / toHex(to));
    syncDirectory(dir);
    return true;
}

std::size_t DiskStorage::passCount(const std::string& user)
{
    requireFingerprint(user);
    const std::lock_guard<std::mutex> lock(mutex_);
    return listDirectoryNames(userDir(user) / "passes").size();
}

std::size_t DiskStorage::revokePasses(const std::string& user, const std::vector<Bytes>& handles)
{
    requireFingerprint(user);
    const std::lock_guard<std::mutex> lock(mutex_);
    const fs::path dir = userDir(user) / "passes";
    std::size_t dropped = 0;
    for (const Bytes& handle : handles) {
        if (handle.size() != bazarish::kDeliveryPassSize) {
            continue;
        }
        if (fs::remove(dir / toHex(handle))) {
            ++dropped;
        }
    }
    if (dropped > 0) {
        syncDirectory(dir);
    }
    return dropped;
}

DiskStorage::PutResult DiskStorage::putBlob(const std::string& user, const std::string& blobId,
    const Bytes& data, const std::string& deliveryClass, const std::uint64_t quotaBytes,
    const std::int64_t receivedAt, const std::optional<std::size_t> heldLimit)
{
    requireFingerprint(user);
    requireSafeId(blobId);
    const std::lock_guard<std::mutex> lock(mutex_);
    return putLocked(user, blobId, data, deliveryClass, quotaBytes, receivedAt, heldLimit, {}, {});
}

DiskStorage::PutResult DiskStorage::putSelfBlob(const std::string& user, const std::string& blobId,
    const Bytes& data, const std::uint64_t quotaBytes, const std::int64_t receivedAt,
    const std::string& writer)
{
    requireFingerprint(user);
    requireSafeId(blobId);
    requireSafeId(writer);
    const std::lock_guard<std::mutex> lock(mutex_);
    std::vector<std::string> readers = listDirectoryNames(userDir(user) / "clients");
    std::erase(readers, writer);
    if (readers.empty()) {
        return PutResult::eStored;
    }
    return putLocked(
        user, blobId, data, kDeviceDeliveryClass, quotaBytes, receivedAt, std::nullopt, {}, writer);
}

DiskStorage::PutResult DiskStorage::putAddressedBlob(const std::string& user,
    const std::string& blobId, const Bytes& data, const std::string& deliveryClass,
    const std::uint64_t quotaBytes, const std::int64_t receivedAt, const std::string& device)
{
    requireFingerprint(user);
    requireSafeId(blobId);
    requireSafeId(device);
    const std::lock_guard<std::mutex> lock(mutex_);
    return putLocked(
        user, blobId, data, deliveryClass, quotaBytes, receivedAt, std::nullopt, device, {});
}

DiskStorage::PutResult DiskStorage::putLocked(const std::string& user, const std::string& blobId,
    const Bytes& data, const std::string& deliveryClass, const std::uint64_t quotaBytes,
    const std::int64_t receivedAt, const std::optional<std::size_t> heldLimit,
    const std::string& addressedTo, const std::string& ackedBy)
{

    const fs::path blobs = userDir(user) / "blobs";
    const fs::path meta = userDir(user) / "meta";
    const fs::path seen = userDir(user) / "seen";
    if (fs::exists(blobs / blobId) || fs::exists(seen / blobId)) {
        return PutResult::eDuplicate;
    }
    if (heldLimit.has_value() && countHeldLocked(user, deliveryClass) >= *heldLimit) {
        return PutResult::eClassFull;
    }
    if (chargedLocked(user) + data.size() > quotaBytes) {
        return PutResult::eQuotaExceeded;
    }

    createDirectoryDurably(blobs);
    createDirectoryDurably(meta);
    createDirectoryDurably(seen);

    nlohmann::json metaBody = {
        {"receivedAtMs", nowMillis()},
        {"class", deliveryClass},
        {"acked", ackedBy.empty() ? nlohmann::json::array() : nlohmann::json::array({ackedBy})},
    };
    if (!addressedTo.empty()) {
        metaBody[kAddressedField] = addressedTo;
    }
    writeFileAtomic(meta / (blobId + ".json"), metaBody.dump());
    writeFileAtomic(blobs / blobId, data);
    writeFileAtomic(seen / blobId, std::to_string(receivedAt));
    tellChanged(user);
    return PutResult::eStored;
}

bool DiskStorage::hasBlob(const std::string& user, const std::string& blobId)
{
    requireFingerprint(user);
    requireSafeId(blobId);
    const std::lock_guard<std::mutex> lock(mutex_);
    return fs::exists(userDir(user) / "blobs" / blobId);
}

bool DiskStorage::isPendingFor(
    const std::string& user, const std::string& blobId, const std::string& clientId)
{
    requireFingerprint(user);
    requireSafeId(blobId);
    requireSafeId(clientId);
    const std::lock_guard<std::mutex> lock(mutex_);
    const fs::path metaPath = userDir(user) / "meta" / (blobId + ".json");
    if (!fs::exists(userDir(user) / "blobs" / blobId) || !fs::exists(metaPath)) {
        return false;
    }
    const nlohmann::json meta = readJsonFile(metaPath);
    return !addressedElsewhere(meta, clientId) && !ackedBy(meta, clientId);
}

bool DiskStorage::hasSeen(const std::string& user, const std::string& deliveryId)
{
    requireFingerprint(user);
    requireSafeId(deliveryId);
    const std::lock_guard<std::mutex> lock(mutex_);
    return fs::exists(userDir(user) / "seen" / deliveryId);
}

void DiskStorage::noteSeen(const std::string& user, const std::string& deliveryId, const std::int64_t receivedAt)
{
    requireFingerprint(user);
    requireSafeId(deliveryId);
    const std::lock_guard<std::mutex> lock(mutex_);
    const fs::path seen = userDir(user) / "seen";
    createDirectoryDurably(seen);
    writeFileAtomic(seen / deliveryId, std::to_string(receivedAt));
}

bool DiskStorage::allowContactRequest(const std::string& user, const std::int64_t now)
{
    requireFingerprint(user);
    const std::lock_guard<std::mutex> lock(mutex_);
    Window& window = contactWindows_[user];
    if (now - window.start >= kContactWindowSeconds) {
        window.start = now;
        window.count = 0;
    }
    if (window.count >= kContactRequestsPerMinute) {
        return false;
    }
    ++window.count;
    return true;
}

std::size_t DiskStorage::countHeld(const std::string& user, const std::string& deliveryClass)
{
    requireFingerprint(user);
    const std::lock_guard<std::mutex> lock(mutex_);
    return countHeldLocked(user, deliveryClass);
}

std::size_t DiskStorage::countHeldLocked(const std::string& user, const std::string& deliveryClass)
{
    std::size_t held = 0;
    for (const std::string& blobId : listDirectoryNames(userDir(user) / "blobs")) {
        const fs::path metaPath = userDir(user) / "meta" / (blobId + ".json");
        std::error_code ec;
        if (!fs::exists(metaPath, ec) || ec) {
            continue;
        }
        if (readJsonFile(metaPath).at("class").get<std::string>() == deliveryClass) {
            ++held;
        }
    }
    return held;
}

std::vector<DiskStorage::PendingEntry> DiskStorage::listPending(const std::string& user,
    const std::string& clientId)
{
    requireFingerprint(user);
    requireSafeId(clientId);
    const std::lock_guard<std::mutex> lock(mutex_);
    struct Waiting {
        std::int64_t arrivedAtMs = 0;
        PendingEntry entry;
    };
    std::vector<Waiting> waiting;
    for (const std::string& blobId : listDirectoryNames(userDir(user) / "blobs")) {
        const fs::path metaPath = userDir(user) / "meta" / (blobId + ".json");
        std::error_code ec;
        if (!fs::exists(metaPath, ec) || ec) {
            bazarish::log::warn("ignoring an item with no record in the mailbox of {}: {}",
                bazarish::log::redact(user), blobId);
            continue;
        }
        const nlohmann::json meta = readJsonFile(metaPath);
        if (!addressedElsewhere(meta, clientId) && !ackedBy(meta, clientId)) {
            waiting.push_back({arrivalOf(meta),
                PendingEntry{blobId, meta.at("class").get<std::string>(),
                    fs::file_size(userDir(user) / "blobs" / blobId)}});
        }
    }
    std::sort(waiting.begin(), waiting.end(), [](const Waiting& a, const Waiting& b) {
        if (a.arrivedAtMs != b.arrivedAtMs) {
            return a.arrivedAtMs < b.arrivedAtMs;
        }
        return a.entry.blobId < b.entry.blobId;
    });
    std::vector<PendingEntry> pending;
    pending.reserve(waiting.size());
    for (Waiting& item : waiting) {
        pending.push_back(std::move(item.entry));
    }
    return pending;
}

Bytes DiskStorage::getBlob(const std::string& user, const std::string& blobId)
{
    requireFingerprint(user);
    requireSafeId(blobId);
    const std::lock_guard<std::mutex> lock(mutex_);
    std::ifstream in(userDir(user) / "blobs" / blobId, std::ios::binary);
    if (!in) {
        throw std::runtime_error("no such blob");
    }
    return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

void DiskStorage::ackBlob(const std::string& user, const std::string& blobId,
    const std::string& clientId)
{
    requireFingerprint(user);
    requireSafeId(blobId);
    requireSafeId(clientId);
    const std::lock_guard<std::mutex> lock(mutex_);

    const fs::path metaPath = userDir(user) / "meta" / (blobId + ".json");
    if (!fs::exists(metaPath)) {
        return;
    }
    nlohmann::json meta = readJsonFile(metaPath);
    if (meta.contains(kAddressedField)) {
        if (addressedTo(meta, clientId)) {
            removeItem(user, blobId);
        }
        return;
    }
    const bool fresh = !ackedBy(meta, clientId);
    if (fresh) {
        meta.at("acked").push_back(clientId);
    }
    if (ackedByAll(meta, listDirectoryNames(userDir(user) / "clients"))) {
        removeItem(user, blobId);
    } else if (fresh) {
        writeFileAtomic(metaPath, meta.dump());
        tellChanged(user);
    }
}

void DiskStorage::forgetUser(const std::string& user)
{
    requireFingerprint(user);
    const std::lock_guard<std::mutex> lock(mutex_);
    if (fs::remove_all(userDir(user)) > 0) {
        syncDirectory(root_ / "users");
        tellChanged(user);
    }
}

void DiskStorage::purgeExpired(const std::int64_t receivedBefore, const std::int64_t storedBefore)
{
    std::vector<fs::path> users;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (!fs::exists(root_ / "users")) {
            return;
        }
        for (const fs::directory_entry& userEntry : fs::directory_iterator(root_ / "users")) {
            users.push_back(userEntry.path());
        }
    }
    const std::int64_t storedBeforeMs = storedBefore * kMillisPerSecond;
    for (const fs::path& userPath : users) {
        const std::lock_guard<std::mutex> lock(mutex_);
        const std::string user = userPath.filename().string();
        for (const std::string& blobId : listDirectoryNames(userPath / "blobs")) {
            const fs::path metaPath = userPath / "meta" / (blobId + ".json");
            std::error_code ec;
            if (fs::exists(metaPath, ec) && !ec && arrivalOf(readJsonFile(metaPath)) < storedBeforeMs) {
                removeItem(user, blobId);
            }
        }
        bool silenced = false;
        for (const std::string& name : listDirectoryNames(userPath / kDevicesDir)) {
            const std::string clientId = fs::path(name).stem().string();
            if (fs::exists(userPath / "clients" / clientId)
                && readJsonFile(userPath / kDevicesDir / name).at(kAskedAtField).get<std::int64_t>()
                    < storedBefore) {
                unregisterLocked(user, clientId);
                silenced = true;
            }
        }
        if (silenced) {
            bumpDevicesLocked(user);
        }
        for (const std::string& deliveryId : listDirectoryNames(userPath / "seen")) {
            const fs::path marker = userPath / "seen" / deliveryId;
            std::ifstream in(marker, std::ios::binary);
            std::int64_t receivedAt = 0;
            if (!(in >> receivedAt) || receivedAt < receivedBefore) {
                std::error_code ignored;
                fs::remove(marker, ignored);
            }
        }
    }
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (auto entry = contactWindows_.begin(); entry != contactWindows_.end();) {
            entry = entry->second.start < receivedBefore ? contactWindows_.erase(entry)
                                                         : std::next(entry);
        }
    }
}

std::uint64_t DiskStorage::usage(const std::string& user)
{
    requireFingerprint(user);
    const std::lock_guard<std::mutex> lock(mutex_);
    return usageLocked(user);
}

void DiskStorage::setUserQuota(const std::string& user, const std::uint64_t quotaBytes)
{
    requireFingerprint(user);
    const std::lock_guard<std::mutex> lock(mutex_);
    const fs::path path = userDir(user) / "quota";
    const std::string granted = std::to_string(quotaBytes);
    if (fs::exists(path) && readFileText(path) == granted) {
        return;
    }
    createDirectoryDurably(userDir(user));
    writeFileAtomic(path, granted);
    tellChanged(user);
}

std::uint64_t DiskStorage::userQuota(const std::string& user, const std::uint64_t fallback)
{
    requireFingerprint(user);
    const std::lock_guard<std::mutex> lock(mutex_);
    const fs::path path = userDir(user) / "quota";
    if (!fs::exists(path)) {
        return fallback;
    }
    return static_cast<std::uint64_t>(std::stoull(readFileText(path)));
}

std::uint64_t DiskStorage::chargedBytes(const std::string& user)
{
    requireFingerprint(user);
    const std::lock_guard<std::mutex> lock(mutex_);
    return chargedLocked(user);
}

std::uint64_t DiskStorage::chargedLocked(const std::string& user) const
{
    return usageLocked(user) + kSeenMarkerBytes * listDirectoryNames(userDir(user) / "seen").size();
}

std::uint64_t DiskStorage::usageLocked(const std::string& user) const
{
    std::uint64_t total = 0;
    const fs::path blobs = userDir(user) / "blobs";
    if (!fs::exists(blobs)) {
        return total;
    }
    for (const fs::directory_entry& entry : fs::directory_iterator(blobs)) {
        if (isSafeId(entry.path().filename().string())) {
            total += entry.file_size();
        }
    }
    return total;
}

// Blob first: a blob left without its record would still count against the quota.
void DiskStorage::removeItem(const std::string& user, const std::string& blobId)
{
    if (fs::remove(userDir(user) / "blobs" / blobId)) {
        syncDirectory(userDir(user) / "blobs");
    }
    if (fs::remove(userDir(user) / "meta" / (blobId + ".json"))) {
        syncDirectory(userDir(user) / "meta");
    }
    tellChanged(user);
}

}  // namespace bazarish::server
