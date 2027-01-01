// Bazarish project (c) 2026
#include "Front.hpp"
#include "ListenPort.hpp"

#include <FrontFiles.hpp>

#include <bazarish/Bytes.hpp>
#include <bazarish/ConfigFile.hpp>
#include <bazarish/JsonRead.hpp>
#include <bazarish/PrivateFile.hpp>
#include <bazarish/Tls.hpp>

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <system_error>
#include <vector>

namespace bazarish::setup {

namespace {

namespace fs = std::filesystem;

constexpr std::string_view kNginxWordChars
    = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_:/[]";

// Anything else could close the directive it sits in and open another, in a file root loads.
const std::string& nginxWord(const std::string& value, const std::string_view what)
{
    if (value.empty() || value.find_first_not_of(kNginxWordChars) != std::string::npos) {
        throw std::invalid_argument("front: " + std::string(what) + " carries characters nginx would read as syntax");
    }
    return value;
}

template <auto Free>
struct Freer {
    template <typename T>
    void operator()(T* const handle) const
    {
        Free(handle);
    }
};

using PkeyPtr = std::unique_ptr<EVP_PKEY, Freer<&EVP_PKEY_free>>;
using X509Ptr = std::unique_ptr<X509, Freer<&X509_free>>;
using NamePtr = std::unique_ptr<X509_NAME, Freer<&X509_NAME_free>>;
using ExtensionPtr = std::unique_ptr<X509_EXTENSION, Freer<&X509_EXTENSION_free>>;
using BignumPtr = std::unique_ptr<BIGNUM, Freer<&BN_free>>;
using BioPtr = std::unique_ptr<BIO, Freer<&BIO_free>>;

class Descriptor {
public:
    explicit Descriptor(const int fd)
        : fd_(fd)
    {
    }
    ~Descriptor()
    {
        if (fd_ >= 0) {
            ::close(fd_);
        }
    }
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;

    int get() const { return fd_; }

private:
    const int fd_;
};

void lockAlone(const Descriptor& file)
{
    while (::flock(file.get(), LOCK_EX) != 0) {
        if (errno != EINTR) {
            throw std::system_error(errno, std::generic_category(), "cannot wait for the other front");
        }
    }
}

constexpr char kCurve[] = "P-256";
constexpr std::size_t kSerialBytes = 16;
constexpr long kValidityDays = 3650;
constexpr long kSecondsPerDay = 24 * 60 * 60;
// X509_set_version takes the version number less one: 2 is v3.
constexpr long kVersionV3 = 2;
constexpr int kHttpPort = 80;
constexpr int kDefaultHttpsPort = 443;
constexpr int kStreamSeconds = 3600;
constexpr char kQuietLogs[] = "    access_log off;\n    error_log /var/log/nginx/error.log crit;\n";
constexpr char kCertificateSuffix[] = ".crt";
constexpr char kKeyName[] = "front.key";
constexpr char kSystemdRunning[] = "/run/systemd/system";
constexpr char kOpenRcRunning[] = "/run/openrc";
constexpr char kSelinuxEnforce[] = "/sys/fs/selinux/enforce";
constexpr char kIpv6Addresses[] = "/proc/net/if_inet6";
// Debian names it the first way, Fedora, EPEL and openSUSE the second.
constexpr std::array<const char*, 2> kCertbotTimers = {"certbot.timer", "certbot-renew.timer"};
constexpr std::size_t kEventBytes = 4096;
constexpr std::size_t kMaxRequestBytes = 64 * 1024;

std::string memoryText(BIO* const bio)
{
    char* data = nullptr;
    const long length = BIO_get_mem_data(bio, &data);
    if (length <= 0 || data == nullptr) {
        throw std::runtime_error("front: the PEM came out empty");
    }
    return std::string(data, static_cast<std::size_t>(length));
}

void addExtension(X509* const certificate, const int nid, const std::string& value)
{
    X509V3_CTX context;
    X509V3_set_ctx_nodb(&context);
    X509V3_set_ctx(&context, certificate, certificate, nullptr, nullptr, 0);
    const ExtensionPtr extension(X509V3_EXT_conf_nid(nullptr, &context, nid, value.c_str()));
    if (!extension || X509_add_ext(certificate, extension.get(), -1) != 1) {
        throw std::runtime_error("front: cannot add a certificate extension");
    }
}

int run(const std::string& command)
{
    const int status = std::system(command.c_str());
    if (status == -1 || !WIFEXITED(status)) {
        throw std::runtime_error("cannot run " + command);
    }
    return WEXITSTATUS(status);
}

void runOrThrow(const std::string& command, const std::string& why)
{
    if (run(command) != 0) {
        throw std::runtime_error(why);
    }
}

void startNginx()
{
    if (fs::exists(kSystemdRunning)) {
        runOrThrow("systemctl enable --quiet nginx", "nginx does not start at boot: systemctl enable nginx");
        runOrThrow("systemctl start nginx", "nginx did not start: journalctl -u nginx");
    } else if (fs::exists(kOpenRcRunning)) {
        runOrThrow("rc-update --quiet add nginx default", "nginx does not start at boot: rc-update add nginx");
        runOrThrow("rc-service --ifnotstarted nginx start", "nginx did not start: /var/log/nginx/error.log");
    }
}

bool nginxRuns()
{
    if (fs::exists(kSystemdRunning)) {
        return run("systemctl is-active --quiet nginx") == 0;
    }
    if (fs::exists(kOpenRcRunning)) {
        return run("rc-service --quiet nginx status > /dev/null 2>&1") == 0;
    }
    return true;
}

// The start checks the config itself; nginx -t before it would leave a pid file SELinux keeps from nginx.
void loadSites()
{
    const bool running = nginxRuns();
    if (running && run("nginx -t -q") != 0) {
        throw std::runtime_error("nginx refused the front's site: nginx -t");
    }
    startNginx();
    if (running) {
        runOrThrow("nginx -s reload", "nginx did not reload: /var/log/nginx/error.log");
    }
}

void renewAtSchedule()
{
    if (fs::exists(kSystemdRunning)) {
        for (const char* const timer : kCertbotTimers) {
            if (run(std::string("systemctl cat ") + timer + " > /dev/null 2>&1") == 0) {
                runOrThrow(std::string("systemctl enable --quiet --now ") + timer,
                    std::string("the certificate would not be renewed: systemctl status ") + timer);
                return;
            }
        }
        throw std::runtime_error("the certificate would not be renewed: certbot has no timer here");
    }
    if (fs::exists(kOpenRcRunning)) {
        runOrThrow("rc-update --quiet add crond default", "the certificate would not be renewed: rc-update add crond");
        runOrThrow("rc-service --ifnotstarted crond start", "the certificate would not be renewed: crond did not start");
    }
}

// SELinux keeps nginx from any upstream and from every port outside its own list.
void allowInSelinux(const int port)
{
    if (!fs::exists(kSelinuxEnforce)) {
        return;
    }
    runOrThrow("setsebool -P httpd_can_network_connect 1", "SELinux does not let nginx reach the service: setsebool");
    if (port == kHttpPort || port == kDefaultHttpsPort) {
        return;
    }
    const std::string named = " -t http_port_t -p tcp " + std::to_string(port);
    if (run("semanage port -a" + named + " 2> /dev/null") != 0) {
        runOrThrow("semanage port -m" + named, "SELinux does not let nginx take the port: semanage port");
    }
}

std::optional<std::string> siteText(const fs::path& site)
{
    if (!fs::exists(site)) {
        return std::nullopt;
    }
    return readFileText(site);
}

void putSite(const fs::path& site, const std::optional<std::string>& text)
{
    if (!text.has_value()) {
        fs::remove(site);
        return;
    }
    fs::create_directories(site.parent_path());
    writeFileAtomic(site, *text, fs::perms::owner_read | fs::perms::owner_write | fs::perms::group_read
            | fs::perms::others_read);
}

void installSite(const fs::path& site, const std::optional<std::string>& text)
{
    putSite(site, text);
    loadSites();
}

// The gateway's user writes the request: root reads it only as a small file of its own, never through a link.
std::string requestText(const fs::path& request)
{
    const Descriptor file(::open(request.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    if (file.get() < 0) {
        throw std::system_error(errno, std::generic_category(), "cannot open the front request");
    }
    struct stat status {};
    if (::fstat(file.get(), &status) != 0) {
        throw std::system_error(errno, std::generic_category(), "cannot read the front request's status");
    }
    if (!S_ISREG(status.st_mode) || static_cast<std::uintmax_t>(status.st_size) > kMaxRequestBytes) {
        throw std::invalid_argument("the front request is not a small file of its own");
    }
    std::string text(kMaxRequestBytes + 1, '\0');
    std::size_t got = 0;
    while (got < text.size()) {
        const ssize_t piece = ::read(file.get(), text.data() + got, text.size() - got);
        if (piece < 0 && errno == EINTR) {
            continue;
        }
        if (piece < 0) {
            throw std::system_error(errno, std::generic_category(), "cannot read the front request");
        }
        if (piece == 0) {
            break;
        }
        got += static_cast<std::size_t>(piece);
    }
    if (got > kMaxRequestBytes) {
        throw std::invalid_argument("the front request is not a small file of its own");
    }
    text.resize(got);
    return text;
}

std::string portSuffix(const int port)
{
    std::string suffix;
    if (port != kDefaultHttpsPort) {
        suffix += ':';
        suffix += std::to_string(port);
    }
    return suffix;
}

EVP_PKEY* readKey(const fs::path& path)
{
    const BioPtr bio(BIO_new_file(path.c_str(), "r"));
    return bio ? PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr) : nullptr;
}

std::string coverBlock(const server::FrontSpec& spec, const FrontPaths& paths)
{
    switch (spec.cover.value()) {
    case server::FrontCover::eStub:
        return "    location / {\n        root " + paths.coverRoot.string() + ";\n        index index.html;\n    }\n";
    case server::FrontCover::eProxy:
        return "    location / {\n        proxy_pass " + spec.proxyTo
            + ";\n        proxy_ssl_server_name on;\n    }\n";
    case server::FrontCover::eNotFound:
        return "    location / {\n        return 404;\n    }\n";
    }
    throw std::logic_error("a front cover without a site");
}

void answer(const Layout& layout, const fs::path& state, const char* const name, const std::string& text)
{
    const fs::path path = state / name;
    writeFileAtomic(path, text);
    own(layout, path, false);
}

void dropFile(const fs::path& path)
{
    std::error_code ignored;
    fs::remove(path, ignored);
}

// A domain may resolve to either family; Let's Encrypt prefers IPv6.
std::vector<int> familiesOf(const server::FrontSpec& spec)
{
    if (server::isIpv6Literal(spec.name)) {
        return {AF_INET6};
    }
    if (server::isDnsName(spec.name) && fs::exists(kIpv6Addresses)) {
        return {AF_INET, AF_INET6};
    }
    return {AF_INET};
}

// A reload keeps the old sites and says nothing when a port cannot be taken.
void requirePort(const server::FrontSpec& spec, const int port)
{
    for (const int family : familiesOf(spec)) {
        if (!nginxCanListen(family, port)) {
            throw std::runtime_error("port " + std::to_string(port) + " is taken by another program");
        }
    }
}

std::string listenLines(const server::FrontSpec& spec, const int port, const std::string& ssl)
{
    std::string lines;
    for (const int family : familiesOf(spec)) {
        lines += (family == AF_INET6 ? "    listen [::]:" : "    listen ") + std::to_string(port) + ssl + ";\n";
    }
    return lines;
}

std::string serverHead(
    const server::FrontSpec& spec, const std::optional<FrontCertificate>& certificate, const FrontPaths& paths)
{
    if (certificate.has_value() == (spec.tls == server::FrontTls::eNone)) {
        throw std::logic_error("a front's certificate goes with TLS and only with it");
    }
    nginxWord(spec.name, "the front's name");
    std::string site;
    if (spec.tls == server::FrontTls::eLetsEncrypt) {
        site += "server {\n" + listenLines(spec, kHttpPort, "") + "    server_name " + spec.name
            + ";\n" + kQuietLogs + "    location /.well-known/acme-challenge/ {\n        root " + paths.acmeRoot.string()
            + ";\n    }\n    location / {\n        return 301 https://" + spec.name + portSuffix(spec.port)
            + "$request_uri;\n    }\n}\n\n";
    }
    site += "server {\n" + listenLines(spec, spec.port, certificate.has_value() ? " ssl" : "") + "    server_name "
        + spec.name + ";\n" + kQuietLogs;
    if (certificate.has_value()) {
        site += "    ssl_certificate " + certificate->certificate.string() + ";\n    ssl_certificate_key "
            + certificate->key.string() + ";\n    ssl_protocols TLSv1.2 TLSv1.3;\n";
    }
    return site;
}

// Dropped however the work ends: a request nobody answers would be taken again without end.
class TakenRequest {
public:
    TakenRequest(const fs::path& request, fs::path taken)
        : path_(std::move(taken))
    {
        if (fs::exists(fs::symlink_status(request))) {
            fs::rename(request, path_);
        }
    }
    ~TakenRequest() { dropFile(path_); }
    TakenRequest(const TakenRequest&) = delete;
    TakenRequest& operator=(const TakenRequest&) = delete;

    const fs::path& path() const { return path_; }
    bool there() const { return fs::exists(fs::symlink_status(path_)); }

private:
    const fs::path path_;
};

using SiteFn = std::function<std::optional<std::string>(const std::vector<ServedFront>&)>;
using SettleFn = std::function<void(const std::vector<ServedFront>&)>;

std::optional<std::string> renewalText(const FrontPaths& paths, const std::string& certName)
{
    return siteText(paths.letsEncryptLive.parent_path() / "renewal" / (certName + ".conf"));
}

// A certificate got before keys were kept has to be got once more: certbot records the choice then.
bool keepsKey(const FrontPaths& paths, const std::string& certName)
{
    const std::optional<std::string> renewal = renewalText(paths, certName);
    return !renewal.has_value() || renewal->find("reuse_key = True") != std::string::npos;
}

FrontCertificate letsEncryptFiles(const FrontPaths& paths, const std::string& name)
{
    const fs::path live = paths.letsEncryptLive / certbotName(paths, name);
    return {live / "fullchain.pem", live / "privkey.pem"};
}

// An address that has its Let's Encrypt certificate goes on showing it: links carry the pin of its key.
std::optional<FrontCertificate> certificateNow(const FrontPaths& paths, const server::FrontSpec& spec)
{
    if (spec.tls == server::FrontTls::eNone) {
        return std::nullopt;
    }
    if (spec.tls == server::FrontTls::eLetsEncrypt) {
        const FrontCertificate held = letsEncryptFiles(paths, spec.name);
        if (fs::exists(held.certificate) && fs::exists(held.key)) {
            return held;
        }
    }
    return frontSelfSigned(paths.tlsDir, spec);
}

FrontCertificate letsEncrypt(const FrontPaths& paths, const std::string& name)
{
    fs::create_directories(paths.acmeRoot);
    const std::string certName = certbotName(paths, name);
    runOrThrow("certbot certonly --webroot -w " + paths.acmeRoot.string() + " --cert-name " + certName + " -d " + name
            + " --non-interactive --agree-tos --register-unsafely-without-email --key-type ecdsa --reuse-key"
            + (keepsKey(paths, certName) ? " --keep-until-expiring" : " --force-renewal")
            + " --deploy-hook 'nginx -s reload'",
        "Let's Encrypt gave no certificate for " + name
            + ": its DNS must point here and port 80 be open (/var/log/letsencrypt)");
    renewAtSchedule();
    return letsEncryptFiles(paths, name);
}

void applyRequest(const Layout& layout, const fs::path& state, const server::FrontFiles& files,
    const FrontPaths& paths, const SiteFn& siteOf, const SettleFn& settle)
{
    const TakenRequest request(state / files.request, state / files.taken);
    if (!request.there()) {
        return;
    }
    const std::optional<std::string> before = siteText(paths.site);
    try {
        const std::vector<server::FrontSpec> specs
            = server::frontSpecsFrom(parseJson(requestText(request.path())), files.role);
        std::vector<ServedFront> fronts;
        for (const server::FrontSpec& spec : specs) {
            requirePort(spec, spec.port);
            if (spec.tls == server::FrontTls::eLetsEncrypt) {
                requirePort(spec, kHttpPort);
            }
            allowInSelinux(spec.port);
            fronts.push_back({spec, certificateNow(paths, spec)});
        }
        installSite(paths.site, siteOf(fronts));
        const bool named = std::ranges::any_of(
            specs, [](const server::FrontSpec& spec) { return spec.tls == server::FrontTls::eLetsEncrypt; });
        if (named) {
            for (ServedFront& front : fronts) {
                if (front.spec.tls == server::FrontTls::eLetsEncrypt) {
                    front.certificate = letsEncrypt(paths, front.spec.name);
                }
            }
            installSite(paths.site, siteOf(fronts));
        }
        settle(fronts);
        answer(layout, state, files.applied, server::frontSpecsJson(specs, files.role).dump());
        dropFile(state / files.error);
        for (const server::FrontSpec& spec : specs) {
            std::printf("the front is %s\n", server::frontAddress(spec).c_str());
        }
    } catch (const std::exception& error) {
        std::string reason = error.what();
        if (siteText(paths.site) != before) {
            putSite(paths.site, before);
            try {
                loadSites();
            } catch (const std::exception& back) {
                reason += std::string("; the site that was there is not up either: ") + back.what();
            }
        }
        answer(layout, state, files.error, reason);
        std::fprintf(stderr, "bazarish-setup: %s\n", reason.c_str());
    }
}

fs::path stateUnder(const Layout& layout, const std::string& state)
{
    const fs::path path(state);
    if (!path.is_absolute()) {
        throw std::invalid_argument("front: the state directory " + state + " is not an absolute path");
    }
    const fs::path resolved = fs::weakly_canonical(path);
    const fs::path inside = resolved.lexically_relative(fs::weakly_canonical(layout.stateDir));
    if (inside.empty() || inside == "." || *inside.begin() == "..") {
        throw std::invalid_argument(
            "front: the state directory " + state + " is not under " + layout.stateDir.string());
    }
    return resolved;
}

// The addresses the operator set by hand stay beside those of the fronts.
void settleGateway(const Layout& layout, const fs::path& state, const std::vector<ServedFront>& fronts)
{
    std::vector<std::string> ours;
    for (const server::FrontSpec& spec : server::gatewayFronts(state).applied) {
        ours.push_back(server::frontAddress(spec));
    }
    std::vector<gateway::PublicAddress> addresses;
    for (const ServedFront& front : fronts) {
        addresses.push_back({server::frontAddress(front.spec),
            front.certificate.has_value() ? tls::pinOfCertificate(front.certificate->certificate) : std::string()});
        ours.push_back(addresses.back().address);
    }
    for (const gateway::PublicAddress& listed : gatewayAddresses(layout)) {
        if (std::ranges::find(ours, listed.address) == ours.end()) {
            addresses.push_back(listed);
        }
    }
    setGatewayAddresses(layout, addresses);
}

}  // namespace

std::string certbotName(const FrontPaths& paths, const std::string& name)
{
    const std::optional<std::string> renewal = renewalText(paths, name);
    const bool ours = !renewal.has_value() || renewal->find(paths.acmeRoot.string()) != std::string::npos;
    return ours ? name : "bazarish-" + name;
}

void frontWatch(const Layout& layout, const std::function<void()>& apply)
{
    const Descriptor inotify(::inotify_init1(IN_CLOEXEC));
    if (inotify.get() < 0) {
        throw std::system_error(errno, std::generic_category(), "cannot watch for front requests");
    }
    for (const Kind kind : {Kind::eGateway, Kind::eServerService}) {
        if (!installed(layout, kind)) {
            continue;
        }
        const fs::path state = stateUnder(layout, configJson(layout, kind).at("state").get<std::string>());
        if (::inotify_add_watch(inotify.get(), state.c_str(), IN_MOVED_TO | IN_CLOSE_WRITE) < 0) {
            throw std::system_error(errno, std::generic_category(), "cannot watch " + state.string());
        }
    }
    alignas(inotify_event) std::array<char, kEventBytes> events{};
    while (true) {
        apply();
        if (::read(inotify.get(), events.data(), events.size()) <= 0 && errno != EINTR) {
            throw std::system_error(errno, std::generic_category(), "cannot watch for front requests");
        }
    }
}

std::string nginxSite(const std::vector<ServedFront>& fronts, const std::string& basePath,
    const std::string& gateway, const FrontPaths& paths)
{
    if (!server::isGatewayBasePath(basePath)) {
        throw std::invalid_argument("front: the gateway's base path is a slash and lowercase hex digits");
    }
    // nginx shows a caller that sends no name the first site's certificate, and a client of an IP address sends none.
    std::vector<ServedFront> ordered = fronts;
    std::ranges::stable_partition(
        ordered, [](const ServedFront& front) { return server::isIpLiteral(front.spec.name); });
    std::string site = "map $http_upgrade $bazarish_upgrade {\n    default upgrade;\n    \"\" close;\n}\n";
    for (const ServedFront& front : ordered) {
        site += "\n" + serverHead(front.spec, front.certificate, paths) + "\n    location = "
            + nginxWord(basePath, "the gateway's base path") + " {\n        proxy_pass http://"
            + nginxWord(gateway, "the gateway's address")
            + ";\n        proxy_http_version 1.1;\n        proxy_set_header Upgrade $http_upgrade;\n"
              "        proxy_set_header Connection $bazarish_upgrade;\n        proxy_read_timeout "
            + std::to_string(kStreamSeconds) + "s;\n    }\n\n" + coverBlock(front.spec, paths) + "}\n";
    }
    return site;
}

std::string portalSite(const server::FrontSpec& spec, const std::string& portal,
    const std::optional<FrontCertificate>& certificate, const FrontPaths& paths)
{
    return serverHead(spec, certificate, paths) + "\n    location / {\n        proxy_pass http://"
        + nginxWord(portal, "the portal's address")
        + ";\n        proxy_set_header Host $host;\n        proxy_set_header X-Forwarded-Proto $scheme;\n    }\n}\n";
}

FrontCertificate frontSelfSigned(const fs::path& directory, const server::FrontSpec& spec)
{
    const FrontCertificate made{directory / (spec.name + kCertificateSuffix), directory / kKeyName};
    const PkeyPtr key(fs::exists(made.key) ? readKey(made.key) : EVP_EC_gen(kCurve));
    if (!key) {
        throw std::runtime_error("front: no P-256 key at " + made.key.string());
    }
    const X509Ptr certificate(X509_new());
    if (!certificate || X509_set_version(certificate.get(), kVersionV3) != 1) {
        throw std::runtime_error("front: cannot make a certificate");
    }
    const Bytes serial = randomBytes(kSerialBytes);
    const BignumPtr number(BN_bin2bn(serial.data(), static_cast<int>(serial.size()), nullptr));
    if (!number || BN_to_ASN1_INTEGER(number.get(), X509_get_serialNumber(certificate.get())) == nullptr) {
        throw std::runtime_error("front: cannot set the certificate serial");
    }
    if (X509_gmtime_adj(X509_getm_notBefore(certificate.get()), 0) == nullptr
        || X509_gmtime_adj(X509_getm_notAfter(certificate.get()), kValidityDays * kSecondsPerDay) == nullptr) {
        throw std::runtime_error("front: cannot set the certificate validity");
    }
    const NamePtr name(X509_NAME_new());
    if (!name
        || X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC,
               reinterpret_cast<const unsigned char*>(spec.name.c_str()), -1, -1, 0)
            != 1
        || X509_set_subject_name(certificate.get(), name.get()) != 1
        || X509_set_issuer_name(certificate.get(), name.get()) != 1
        || X509_set_pubkey(certificate.get(), key.get()) != 1) {
        throw std::runtime_error("front: cannot fill the certificate");
    }
    addExtension(certificate.get(), NID_subject_alt_name,
        (server::isIpLiteral(spec.name) ? "IP:" : "DNS:") + spec.name);
    if (X509_sign(certificate.get(), key.get(), EVP_sha256()) == 0) {
        throw std::runtime_error("front: cannot sign the certificate");
    }
    const BioPtr certificatePem(BIO_new(BIO_s_mem()));
    const BioPtr keyPem(BIO_new(BIO_s_mem()));
    if (!certificatePem || !keyPem || PEM_write_bio_X509(certificatePem.get(), certificate.get()) != 1
        || PEM_write_bio_PrivateKey(keyPem.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1) {
        throw std::runtime_error("front: cannot write the certificate");
    }
    fs::create_directories(directory);
    writeFileAtomic(made.certificate, memoryText(certificatePem.get()));
    writePrivateFile(made.key, memoryText(keyPem.get()));
    return made;
}

Changed frontApply(const Layout& layout, const fs::path& lockFile, const FrontPaths& gatewayPaths,
    const FrontPaths& portalPaths)
{
    const Descriptor lock(
        ::open(lockFile.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, S_IRUSR | S_IWUSR));
    if (lock.get() < 0) {
        throw std::system_error(errno, std::generic_category(), "cannot open " + lockFile.string());
    }
    lockAlone(lock);
    Changed changed;
    if (installed(layout, Kind::eGateway)) {
        const nlohmann::json config = configJson(layout, Kind::eGateway);
        const fs::path state = stateUnder(layout, config.at("state").get<std::string>());
        applyRequest(layout, state, server::kGatewayFront,
            gatewayPaths,
            [&](const std::vector<ServedFront>& fronts) {
                const std::optional<ConfigView::Endpoint> listen = ConfigView(config).endpoint("listen");
                if (!listen.has_value()) {
                    throw std::runtime_error("the gateway's config names no \"listen\" for its front to reach");
                }
                return nginxSite(fronts, config.at("basePath").get<std::string>(),
                    server::hostPort(listen->host, listen->port), gatewayPaths);
            },
            [&](const std::vector<ServedFront>& fronts) { settleGateway(layout, state, fronts); });
    }
    if (installed(layout, Kind::eServerService)) {
        const fs::path state
            = stateUnder(layout, configJson(layout, Kind::eServerService).at("state").get<std::string>());
        applyRequest(layout, state, server::kPortalFront, portalPaths,
            [&](const std::vector<ServedFront>& fronts) -> std::optional<std::string> {
                if (fronts.empty()) {
                    return std::nullopt;
                }
                return portalSite(fronts.at(0).spec, portalUpstream(layout), fronts.at(0).certificate, portalPaths);
            },
            [&](const std::vector<ServedFront>& fronts) {
                const std::optional<std::string> previous = siteText(state / server::kPortalFront.applied);
                const std::vector<server::FrontSpec> served = previous.has_value()
                    ? server::frontSpecsFrom(parseJson(*previous), server::FrontRole::ePortal)
                    : std::vector<server::FrontSpec>();
                const std::string before = served.empty() ? std::string() : server::frontAddress(served.at(0));
                changed.merge(fronts.empty() ? dropPortalAddress(layout, before)
                                             : setPortalAddress(layout, server::frontAddress(fronts.at(0).spec), before));
            });
    }
    return changed;
}

}  // namespace bazarish::setup
