// Bazarish project (c) 2026
#include "Gateway.hpp"

#include <bazarish/Clock.hpp>
#include <bazarish/Crypto.hpp>
#include <bazarish/GatewayChannel.hpp>
#include <bazarish/I2pAddress.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/HttpClient.hpp>
#include <bazarish/Tls.hpp>

#include "RawClient.hpp"
#include "TestRouter.hpp"
#include "TestUtil.hpp"

#include <utility>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/websocket.hpp>

#include <algorithm>
#include <chrono>
#include <deque>
#include <filesystem>
#include <memory>
#include <mutex>
#include <set>
#include <string_view>
#include <thread>
#include <string>
#include <vector>

namespace asio = boost::asio;
namespace beast = boost::beast;
namespace bhttp = boost::beast::http;
namespace websocket = boost::beast::websocket;
using asio::ip::tcp;
using namespace bazarish;
using namespace bazarish::gateway;
using namespace bazarish::gateway::raw;

namespace {

constexpr const char* kPath = "/f3a9c2e1b7d4";
constexpr const char* kHealthPath = "/healthz";
constexpr int kSweepGraceSeconds = 5;
constexpr int kDialDeadlineSeconds = 4;
constexpr std::chrono::seconds kOpeningWait{30};
// Routed to a socket that never answers the handshake: the dial runs out its deadline.
constexpr const char* kNowhere = "fkc4nkqn6k2bwrqsgbabnkyx4g5s2cp3nvnrdnkqxz4bzcbzrfaa.b32.i2p";
constexpr const char* kUncheckedPin = "a pin no handshake gets far enough to check";
constexpr double kPageMedian = 6000;
constexpr double kPageLow = 4000;
constexpr double kPageHigh = 9000;
constexpr double kResourceMedian = 600;
constexpr double kResourceHigh = 1500;
constexpr double kNarrowSigma = 0.2;
constexpr int kDecoyDraws = 24;
constexpr const char* kClosedLine = "a client's socket is closed: ";
constexpr std::size_t kGarbageBytes = 64;

class Warnings {
public:
    void add(const std::string_view message)
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        lines_.emplace_back(message);
    }

    std::size_t closedFor(const std::string& why) const
    {
        const std::string wanted = std::string(kClosedLine) + why;
        const std::lock_guard<std::mutex> lock(mutex_);
        return static_cast<std::size_t>(
            std::count_if(lines_.begin(), lines_.end(),
                [&wanted](const std::string& line) { return line.find(wanted) == 0; }));
    }

    bool anyContains(const std::string& part) const
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        return std::any_of(lines_.begin(), lines_.end(),
            [&part](const std::string& line) { return line.find(part) != std::string::npos; });
    }

private:
    mutable std::mutex mutex_;
    std::vector<std::string> lines_;
};

constexpr int kProbes = 16;
const auth::Headers kCrossSite = {{"Sec-Fetch-Site", "cross-site"}};

struct Answer {
    unsigned status = 0;
    std::string body;
    std::string contentType;
    std::string server;
};

Answer request(const int port, const std::string& method, const std::string& path,
    const auth::Headers& signed_ = {})
{
    asio::io_context io;
    tcp::socket socket(io);
    socket.connect(tcp::endpoint(asio::ip::make_address("127.0.0.1"),
        static_cast<unsigned short>(port)));
    bhttp::request<bhttp::string_body> out{bhttp::string_to_verb(method), path, 11};
    out.set(bhttp::field::host, "127.0.0.1");
    for (const auto& [name, value] : signed_) {
        out.set(name, value);
    }
    out.prepare_payload();
    bhttp::write(socket, out);
    beast::flat_buffer buffer;
    bhttp::response<bhttp::string_body> in;
    bhttp::read(socket, buffer, in);
    Answer answer;
    answer.status = in.result_int();
    answer.body = in.body();
    answer.contentType = std::string(in[bhttp::field::content_type]);
    answer.server = std::string(in[bhttp::field::server]);
    return answer;
}

int unusedPort()
{
    asio::io_context io;
    const tcp::acceptor door(io, tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0));
    return door.local_endpoint().port();
}

std::filesystem::path g_opsCallerDir;

http::ClientResponse askOps(const int port, const std::string& pin,
    const auth::Headers& signed_ = {})
{
    http::ClientRequest out;
    out.method = "GET";
    out.target = kHealthPath;
    out.headers = signed_;
    const tls::Credential caller = tls::selfSigned(g_opsCallerDir);
    http::ClientOptions options;
    options.tls = true;
    options.pin = pin;
    options.certificate = caller.certificate.string();
    options.key = caller.key.string();
    return http::request("127.0.0.1", port, out, options);
}

nlohmann::json greet(Dialled& dialled, const int version = kProtocolVersion)
{
    send(dialled, encodeJson(FrameType::eHello, 2, {{"version", version}}));
    const Frame answer = receive(dialled);
    return {{"type", static_cast<int>(answer.type)}, {"ref", answer.ref},
        {"body", bodyJson(answer)}};
}

}  // namespace

int main()
try {
    Warnings warnings;
    log::setTap([&warnings](const log::Level level, const std::string_view,
                    const std::string_view message) {
        if (level == log::Level::eWarn) {
            warnings.add(message);
        }
    });

    const testutil::ScratchDir scratch("gateway-test");
    const std::filesystem::path& root = scratch.path();
    std::filesystem::create_directories(root);

    Settings settings;
    settings.listenHost = "127.0.0.1";
    settings.listenPort = 0;
    settings.basePath = kPath;
    settings.stateDir = root / "state";
    settings.decoyPage = {{{1, kPageMedian, kNarrowSigma}}, kPageLow, kPageHigh};
    settings.decoyResource = {{{1, kResourceMedian, kNarrowSigma}}, 1, kResourceHigh};
    settings.notFoundBody = "<html>nothing</html>";
    settings.sessionTtlSeconds = 2;
    const Identity operatorIdentity = Identity::generate();
    settings.operators.push_back(operatorIdentity.fingerprint());
    settings.opsHost = "127.0.0.1";
    settings.opsPort = unusedPort();
    g_opsCallerDir = root / "ops-caller";
    settings.opsClients = {tls::selfSigned(g_opsCallerDir).pin};
    asio::io_context silentIo;
    const tcp::acceptor silent(silentIo, tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0));
    settings.direct = {DirectRoute{kNowhere, "127.0.0.1", silent.local_endpoint().port(),
        kUncheckedPin}};

    i2p::Router router(i2p::offlineRouter(root / "i2p"));

    Gateway gateway(settings, router);
    const int port = gateway.start();
    CHECK(port > 0);

    const Answer stranger = request(port, "GET", "/", {});
    CHECK(stranger.status == 404);
    CHECK(stranger.body == settings.notFoundBody);
    CHECK(stranger.server == settings.serverName);

    const Answer deepPath = request(port, "GET", std::string(kPath) + "/more");
    CHECK(deepPath.body == stranger.body);
    CHECK(deepPath.status == stranger.status);
    CHECK(deepPath.contentType == stranger.contentType);

    CHECK(request(port, "GET", std::string(kPath) + kHealthPath).body == stranger.body);

    const std::string longTarget = "/" + std::string(http::Server::Options{}.maxTargetBytes, 'z');
    for (const Answer& refused : {request(port, "GET", longTarget), request(port, "POST", "/", kCrossSite),
             request(port, "POST", kPath, kCrossSite)}) {
        CHECK(refused.status == stranger.status);
        CHECK(refused.body == stranger.body);
        CHECK(refused.contentType == stranger.contentType);
        CHECK(refused.server == stranger.server);
    }

    const std::string opsPin = tls::selfSigned(settings.stateDir).pin;
    CHECK(askOps(settings.opsPort, opsPin).status == 403);
    const Identity stranger2 = Identity::generate();
    CHECK(askOps(settings.opsPort, opsPin,
              auth::signRequest(stranger2, nowSeconds(), "GET", kHealthPath, Bytes()))
              .status
        == 403);
    const http::ClientResponse reported = askOps(settings.opsPort, opsPin,
        auth::signRequest(operatorIdentity, nowSeconds(), "GET", kHealthPath, Bytes()));
    CHECK(reported.status == 200);
    const nlohmann::json report = nlohmann::json::parse(reported.body);
    CHECK(report["service"] == "gateway");
    CHECK(report.contains("sessions"));
    CHECK(report.contains("destinations"));
    CHECK(report.contains("sockets"));
    CHECK(report["refused"] == 0);

    const std::string resourcePath = std::string(kPath) + "?" + std::string(kDecoyResourceKey)
        + "=" + std::string(kDecoyResourceValue);
    std::set<std::size_t> pageSizes;
    for (int draw = 0; draw < kDecoyDraws; ++draw) {
        const Answer page = request(port, "GET", kPath);
        const Answer pageAgain = request(port, "GET", std::string(kPath) + "?fast=false");
        const Answer resource = request(port, "GET", resourcePath);
        CHECK(page.status == 200);
        CHECK(resource.status == 200);
        CHECK(page.server == settings.serverName);
        CHECK(page.contentType == "text/html");
        CHECK(resource.contentType == "image/jpeg");
        for (const Answer& asPage : {page, pageAgain}) {
            CHECK(asPage.body.size() >= kPageLow);
            CHECK(asPage.body.size() <= kPageHigh);
        }
        CHECK(resource.body.size() <= kResourceHigh);
        CHECK(page.body != pageAgain.body);
        pageSizes.insert(page.body.size());
    }
    CHECK(pageSizes.size() > 1);

    asio::io_context io;

    Seat nobody;
    const Dialled refused = dial(io, port, kPath, Identity::generate().fingerprint(), nobody, false);
    CHECK(refused.socket == nullptr);

    const std::string fingerprint = gateway.fingerprint();
    Seat seat;
    Dialled first = dial(io, port, kPath, fingerprint, seat, false);
    CHECK(first.socket != nullptr);
    CHECK(seat.tickets.size() == kTicketsHeld);
    const nlohmann::json ready = greet(first);
    CHECK(ready["type"] == static_cast<int>(FrameType::eReady));
    CHECK(ready["ref"] == 2);
    CHECK(ready["body"]["version"] == kProtocolVersion);
    CHECK(ready["body"]["resumed"] == false);
    CHECK(ready["body"]["capabilities"]["routerCounters"] == false);
    CHECK(ready["body"]["capabilities"]["proxy"] == false);
    CHECK(ready["body"]["capabilities"]["offlineKeys"] == false);
    CHECK(!ready["body"].contains("session"));

    send(first, encodeJson(FrameType::eHello, 4, {{"version", kProtocolVersion}}));
    const Frame twice = receive(first);
    CHECK(twice.type == FrameType::eError);
    CHECK(bodyJson(twice)["code"] == "bad-frame");
    CHECK(testutil::waitFor(
        [&warnings]() { return warnings.closedFor("this socket has already said hello") == 1; }));

    boost::system::error_code ignored;
    first.socket->close(websocket::close_code::normal, ignored);
    first.socket.reset();

    const SecretBytes sessionKey = seat.key;
    Dialled again = dial(io, port, kPath, fingerprint, seat, true);
    CHECK(again.socket != nullptr);
    CHECK(seat.key == sessionKey);
    const nlohmann::json resumed = greet(again);
    CHECK(resumed["body"]["resumed"] == true);
    CHECK(seat.tickets.size() == kTicketsHeld);
    again.socket->close(websocket::close_code::normal, ignored);
    again.socket.reset();

    Seat forged{SecretBytes(randomBytes(kSessionKeyBytes)), {randomBytes(kTicketBytes)}};
    Dialled stale = dial(io, port, kPath, fingerprint, forged, true);
    CHECK(stale.socket != nullptr);
    CHECK(forged.key != sessionKey);
    const nlohmann::json fresh = greet(stale);
    CHECK(fresh["body"]["resumed"] == false);
    stale.socket->close(websocket::close_code::normal, ignored);
    stale.socket.reset();

    Seat older;
    Dialled ancient = dial(io, port, kPath, fingerprint, older, false);
    CHECK(ancient.socket != nullptr);
    const nlohmann::json refusal = greet(ancient, kProtocolVersion + 1);
    CHECK(refusal["type"] == static_cast<int>(FrameType::eError));
    CHECK(refusal["body"]["code"] == "version");
    CHECK(testutil::waitFor([&warnings]() {
        return warnings.closedFor("a hello in version " + std::to_string(kProtocolVersion + 1)
                   + ", this gateway speaks " + std::to_string(kProtocolVersion))
            == 1;
    }));
    ancient.socket.reset();

    Seat garbled;
    Dialled nonsense = dial(io, port, kPath, fingerprint, garbled, false);
    CHECK(nonsense.socket != nullptr);
    const Bytes garbage = {0x7F, 0x00, 0x00, 0x00, 0x01};
    send(nonsense, garbage);
    send(nonsense, garbage);
    const Frame complaint = receive(nonsense);
    CHECK(complaint.type == FrameType::eError);
    CHECK(bodyJson(complaint)["code"] == "bad-frame");
    CHECK(testutil::waitFor([&warnings]() {
        return warnings.closedFor("a frame that does not read: frame type does not exist") == 1;
    }));
    nonsense.socket.reset();

    {
        Seat probingSeat;
        Dialled probing = dial(io, port, kPath, fingerprint, probingSeat, false);
        CHECK(probing.socket != nullptr);
        shape::SystemRandom random;
        std::set<std::size_t> answerLengths;
        for (int asked = 0; asked < kProbes; ++asked) {
            writeRaw(*probing.socket, probing.records->seal(idleRecord(kRecordAsks, random)));
            const Bytes answer = readRaw(*probing.socket);
            answerLengths.insert(answer.size());
            const std::optional<Bytes> opened = probing.records->open(answer);
            CHECK(opened.has_value());
            const std::optional<RecordBody> body = unpadRecord(*opened);
            CHECK(body.has_value() && isFiller(*body) && body->flags == 0);
        }
        CHECK(answerLengths.size() > 1);
        writeRaw(*probing.socket, probing.records->seal(idleRecord(0, random)));
        CHECK(greet(probing)["type"] == static_cast<int>(FrameType::eReady));
    }
    Seat unsealed;
    Dialled forgedRecord = dial(io, port, kPath, fingerprint, unsealed, false);
    CHECK(forgedRecord.socket != nullptr);
    writeRaw(*forgedRecord.socket, randomBytes(kGarbageBytes));
    writeRaw(*forgedRecord.socket, randomBytes(kGarbageBytes));
    CHECK(testutil::waitFor(
        [&warnings]() { return warnings.closedFor("a record that does not open") == 1; }));
    forgedRecord.socket.reset();

    {
        tcp::socket raw(io);
        raw.connect(tcp::endpoint(asio::ip::make_address("127.0.0.1"),
            static_cast<unsigned short>(port)));
        websocket::stream<tcp::socket> stranger3(std::move(raw));
        stranger3.handshake("127.0.0.1", kPath);
        stranger3.binary(true);
        (void)readRaw(stranger3);
        writeRaw(stranger3, randomBytes(kGarbageBytes));
        (void)readRaw(stranger3);
        writeRaw(stranger3, randomBytes(kGarbageBytes));
        CHECK(testutil::waitFor([&warnings]() {
            return warnings.closedFor("an opening that is neither a hello nor a join") == 1;
        }));
    }
    {
        tcp::socket raw(io);
        raw.connect(tcp::endpoint(asio::ip::make_address("127.0.0.1"),
            static_cast<unsigned short>(port)));
        websocket::stream<tcp::socket> idle(std::move(raw));
        idle.handshake("127.0.0.1", kPath);
        idle.binary(true);
        (void)readRaw(idle);
        CHECK(testutil::waitFor([&idle, &warnings]() {
            boost::system::error_code pinged;
            idle.ping({}, pinged);
            return warnings.closedFor("an opening that made no session in time") >= 1;
        }, kOpeningWait));
    }
    {
        const auto opened = [&io, port]() {
            tcp::socket raw(io);
            raw.connect(tcp::endpoint(asio::ip::make_address("127.0.0.1"),
                static_cast<unsigned short>(port)));
            auto stream = std::make_unique<websocket::stream<tcp::socket>>(std::move(raw));
            stream->handshake("127.0.0.1", kPath);
            stream->binary(true);
            return stream;
        };
        const Cover cover(fingerprint);
        const auto first = opened();
        const Hello captured
            = makeHello(cover, readOpeningCard(cover.open(readRaw(*first))->bytes(), fingerprint));
        const auto second = opened();
        (void)readRaw(*second);
        writeRaw(*second, captured.message);
        CHECK(!openWelcome(cover, readRaw(*second), captured.ephemeral, fingerprint).has_value());
        writeRaw(*first, captured.message);
        CHECK(openWelcome(cover, readRaw(*first), captured.ephemeral, fingerprint).has_value());
    }
    for (const std::string& secret : {std::string(kPath), std::string("127.0.0.1"), fingerprint,
             toBase64(seat.key.bytes()), toBase64(unsealed.key.bytes())}) {
        CHECK(!warnings.anyContains(secret));
    }

    Seat twice2;
    Dialled twiceOver = dial(io, port, kPath, fingerprint, twice2, false);
    CHECK(twiceOver.socket != nullptr);
    (void)greet(twiceOver);

    std::set<std::string> warm;
    for (const i2p::LocalDestination& destination : router.localDestinations()) {
        warm.insert(destination.host);
    }
    CHECK(warm.size() == gateway.pooled());
    const nlohmann::json ask = {{"kind", "stream"},
        {"published", false}, {"realtime", false}};
    send(twiceOver, encodeJson(FrameType::eEndpointCreate, 6, ask));
    const Frame once = receive(twiceOver);
    CHECK(once.type == FrameType::eOk);
    CHECK(warm.count(bodyJson(once)["host"].get<std::string>()) == 1);
    CHECK(router.localDestinations().size() == gateway.pooled() + 1);
    send(twiceOver, encodeJson(FrameType::eEndpointCreate, 6, ask));
    const Frame repeat = receive(twiceOver);
    CHECK(repeat.type == FrameType::eOk);
    CHECK(bodyJson(repeat)["host"] == bodyJson(once)["host"]);
    const std::size_t pooledBefore = gateway.pooled();
    const nlohmann::json watching = {{"kind", "raw"}, {"published", true}, {"realtime", false},
        {"readerKey", standardToI2pBase64(toBase64(Key::generateX25519().rawPrivate()))}};
    send(twiceOver, encodeJson(FrameType::eEndpointCreate, 16, watching));
    const Frame watcher = receive(twiceOver);
    CHECK(watcher.type == FrameType::eOk);
    CHECK(warm.count(bodyJson(watcher)["host"].get<std::string>()) == 1);
    CHECK(gateway.pooled() == pooledBefore);
    twiceOver.socket->close(websocket::close_code::normal, ignored);
    twiceOver.socket.reset();

    const std::size_t refusedBefore = gateway.refusals();
    Seat askingSeat;
    Dialled asking = dial(io, port, kPath, fingerprint, askingSeat, false);
    CHECK(asking.socket != nullptr);
    (void)greet(asking);
    send(asking,
        encodeJson(FrameType::eEndpointCreate, 8,
            {{"kind", "stream"},
                {"published", false}, {"realtime", false}}));
    CHECK(receive(asking).type == FrameType::eOk);
    const nlohmann::json dialAsk = {{"endpoint", 8}, {"host", kNowhere},
        {"deadline", kDialDeadlineSeconds}};
    send(asking, encodeJson(FrameType::eStreamOpen, 10, dialAsk));
    send(asking, encodeJson(FrameType::eStreamOpen, 10, dialAsk));
    const Frame dialled = receive(asking);
    CHECK(dialled.type == FrameType::eStreamReset);
    CHECK(dialled.ref == 10);
    CHECK(gateway.dials() == 1);
    CHECK(gateway.refusals() == refusedBefore);
    {
        constexpr std::uint32_t kTooLongRef = 18;
        const nlohmann::json tooLong = {{"endpoint", 8}, {"host", "anything.b32.i2p"},
            {"deadline", kMaxDialDeadline.count() + 1}};
        send(asking, encodeJson(FrameType::eStreamOpen, kTooLongRef, tooLong));
        const Frame refusedLong = receive(asking);
        CHECK(refusedLong.type == FrameType::eError);
        CHECK(refusedLong.ref == kTooLongRef);
        CHECK(bodyJson(refusedLong)["code"] == "bad-frame");
        CHECK(gateway.dials() == 1);
    }
    {
        const i2p::Keys presence = i2p::Keys::generate();
        const nlohmann::json readers = nlohmann::json::array(
            {standardToI2pBase64(toBase64(Key::generateX25519().rawPublic()))});
        const nlohmann::json withMaster = {{"kind", "raw"}, {"published", true},
            {"keys", presence.privateBase64()}, {"readers", readers}};
        send(asking, encodeJson(FrameType::eEndpointCreate, 12, withMaster));
        const Frame refused = receive(asking);
        CHECK(refused.type == FrameType::eError);
        CHECK(bodyJson(refused)["code"] == "bad-frame");
        const nlohmann::json withDelegation = {{"kind", "raw"}, {"published", true},
            {"keys", presence.issueTransient(1).privateBase64()}, {"readers", readers}};
        send(asking, encodeJson(FrameType::eEndpointCreate, 14, withDelegation));
        const Frame made = receive(asking);
        CHECK(made.type == FrameType::eOk);
        CHECK(bodyJson(made)["host"] == i2p::routingHost(presence.publicBase64()));
    }
    asking.socket->close(websocket::close_code::normal, ignored);
    asking.socket.reset();

    Seat heldSeat;
    Dialled held = dial(io, port, kPath, fingerprint, heldSeat, false);
    CHECK(held.socket != nullptr);
    (void)greet(held);
    Seat doomed = heldSeat;
    send(held,
        encodeJson(FrameType::eEndpointCreate, 4,
            {{"kind", "stream"},
                {"published", true}, {"realtime", false}}));
    const Frame made = receive(held);
    CHECK(made.type == FrameType::eOk);
    CHECK(!bodyJson(made)["host"].get<std::string>().empty());
    held.socket->close(websocket::close_code::normal, ignored);
    held.socket.reset();

    const auto sweptBy = std::chrono::steady_clock::now()
        + std::chrono::seconds(settings.sessionTtlSeconds + kSweepGraceSeconds);
    while (router.localDestinations().size() != gateway.pooled()
        && std::chrono::steady_clock::now() < sweptBy) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    CHECK(router.localDestinations().size() == gateway.pooled());

    const SecretBytes doomedKey = doomed.key;
    Dialled after = dial(io, port, kPath, fingerprint, doomed, true);
    CHECK(after.socket != nullptr);
    CHECK(doomed.key != doomedKey);
    const nlohmann::json born = greet(after);
    CHECK(born["body"]["resumed"] == false);
    CHECK(born["body"]["endpoints"].empty());
    after.socket->close(websocket::close_code::normal, ignored);
    after.socket.reset();

    gateway.stop();
    log::setTap({});
    std::printf("TestGateway ok\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
