// Bazarish project (c) 2026
#include "AccountApi.hpp"
#include "HttpTestUtil.hpp"
#include "TestUtil.hpp"

#include "SubscriptionStore.hpp"

#include <LoginRelay.hpp>
#include <ServicePorts.hpp>
#include <bazarish/Auth.hpp>
#include <bazarish/Certificates.hpp>
#include <bazarish/Clock.hpp>
#include <bazarish/Crypto.hpp>
#include <bazarish/KeyedSeal.hpp>
#include <bazarish/Log.hpp>
#include <bazarish/LoginChallenge.hpp>

#include <bazarish/HttpClient.hpp>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <thread>
#include <vector>

using namespace bazarish;
using namespace bazarish::service;

namespace {

using testutil::Headers;
using testutil::signedHeaders;

namespace http = bazarish::http;

constexpr std::int64_t kHeldDelegationSeconds = 5 * 24 * 60 * 60;
using bazarish::nowSeconds;

http::ClientResponse call(const int port, const Identity& identity, const std::string& method,
    const std::string& target, const std::string& body = {})
{
    http::ClientRequest request;
    request.method = method;
    request.target = target;
    request.headers = signedHeaders(identity, method, target, body);
    request.body = body;
    if (!body.empty()) {
        request.contentType = "application/json";
    }
    return http::request("127.0.0.1", port, request, {});
}

nlohmann::json recordOf(const int opsPort, const Identity& panel, const std::string& user)
{
    const http::ClientResponse found = call(opsPort, panel, "GET", "/v1/account/users?q=" + user);
    CHECK(found.status == 200);
    const nlohmann::json body = nlohmann::json::parse(found.body);
    CHECK(body.at("total").get<std::size_t>() == 1);
    return body.at("users").at(0);
}

}  // namespace

int main()
try {
    const testutil::ScratchDir scratch("operator-test");
    const std::filesystem::path& root = scratch.path();
    SubscriptionStore store(root);
    GrantStore grants(root);

    const Identity panel = Identity::generate();
    const Identity stranger = Identity::generate();
    const std::int64_t now = nowSeconds();

    constexpr std::uint64_t kQuota = 20 * 1024 * 1024;
    AccountApiOptions options;
    options.opsClientPins = {"a pin a plain test socket never checks"};
    options.serverFingerprint = "server-fp";
    options.operatorFingerprints = {panel.fingerprint()};
    std::string quotaUser;
    std::uint64_t quotaPushed = 0;
    std::string revokedUser;
    options.publishI2pTransient = [](const std::string&, const std::string&, const std::int64_t,
                                      const AddressKeys&) -> std::optional<ServedDestination> {
        return ServedDestination{};
    };
    options.pushes = std::make_shared<PushQueue>(root, store, *options.userLocks,
        PushQueue::Delivery{
            .quota =
                [&](const std::string& user, const std::uint64_t quotaBytes) {
                    quotaUser = user;
                    quotaPushed = quotaBytes;
                    return PushOutcome::eDelivered;
                },
            .card = [](const std::string&) { return PushOutcome::eDelivered; },
            .takeDownAddress =
                [&](const std::string& user) {
                    revokedUser = user;
                    return PushOutcome::eDelivered;
                },
            .forget = [](const std::string&) { return PushOutcome::eDelivered; }});
    std::filesystem::create_directories(root);
    const std::filesystem::path configPath = root / "server-service.json";
    {
        std::ofstream config(configPath);
        config << "{}\n";
    }
    NodeSettings::Values initial;
    initial.loginConsumer
        = LoginConsumer{"Bazarish stand", {"http://127.0.0.1:8431"}, "Account owner"};
    initial.logLevel = "info";
    initial.defaultQuotaBytes = kQuota;
    const auto settings = std::make_shared<NodeSettings>(configPath, initial);
    options.settings = settings;
    options.logins = std::make_shared<LoginMailbox>();

    AccountApi api(store, grants, options);
    const int port = api.bind("127.0.0.1", 0);
    const int opsPort = api.bindOps("127.0.0.1", 0);
    CHECK(port > 0);
    std::thread serverThread([&api]() { api.wait(); });

    const std::string served = Identity::generate().fingerprint();
    const std::string waitingOne = Identity::generate().fingerprint();
    const std::string waitingTwo = Identity::generate().fingerprint();
    const std::string unknown = Identity::generate().fingerprint();
    grants.recordRegistration(served, now, true);
    grants.recordRegistration(waitingOne, now, false);
    grants.recordRegistration(waitingTwo, now, false);
    grants.grantSubscription(served, kQuota, now);
    std::vector<std::string> inOrder = {served, waitingOne, waitingTwo};
    std::sort(inOrder.begin(), inOrder.end());

    CHECK(call(opsPort, stranger, "GET", "/v1/account/users").status == 403);

    {
        const http::ClientResponse all = call(opsPort, panel, "GET", "/v1/account/users");
        CHECK(all.status == 200);
        const nlohmann::json body = nlohmann::json::parse(all.body);
        CHECK(body.at("total").get<std::size_t>() == 3);
        CHECK(body.at("users").size() == 3);
    }

    {
        const http::ClientResponse pending
            = call(opsPort, panel, "GET", "/v1/account/users?state=pending");
        CHECK(pending.status == 200);
        const nlohmann::json body = nlohmann::json::parse(pending.body);
        CHECK(body.at("total").get<std::size_t>() == 2);
        CHECK(body.at("users").at(0).at("approval").get<std::string>() == "pending");
    }

    {
        constexpr std::size_t kSearchStart = 8;
        constexpr std::size_t kSearchLength = 20;
        std::string needle = waitingTwo.substr(kSearchStart, kSearchLength);
        for (char& c : needle) {
            c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        }
        const http::ClientResponse found
            = call(opsPort, panel, "GET", "/v1/account/users?q=" + needle);
        CHECK(found.status == 200);
        const nlohmann::json body = nlohmann::json::parse(found.body);
        CHECK(body.at("total").get<std::size_t>() == 1);
        CHECK(body.at("users").at(0).at("user").get<std::string>() == waitingTwo);

        const http::ClientResponse none
            = call(opsPort, panel, "GET", "/v1/account/users?q=zzzznobodyhere");
        CHECK(nlohmann::json::parse(none.body).at("total").get<std::size_t>() == 0);
    }

    {
        const http::ClientResponse page
            = call(opsPort, panel, "GET", "/v1/account/users?limit=1&offset=1");
        CHECK(page.status == 200);
        const nlohmann::json body = nlohmann::json::parse(page.body);
        CHECK(body.at("total").get<std::size_t>() == 3);
        CHECK(body.at("users").size() == 1);
        CHECK(body.at("users").at(0).at("user").get<std::string>() == inOrder.at(1));
    }

    {
        const http::ClientResponse one
            = call(opsPort, panel, "GET", "/v1/account/users?q=" + served);
        CHECK(one.status == 200);
        const nlohmann::json body = nlohmann::json::parse(one.body);
        CHECK(body.at("total").get<std::size_t>() == 1);
        const nlohmann::json& record = body.at("users").at(0);
        CHECK(record.at("approval").get<std::string>() == "approved");
        CHECK(record.at("quotaBytes").get<std::uint64_t>() == kQuota);
        CHECK(!record.contains("grantPending"));

        CHECK(nlohmann::json::parse(call(opsPort, panel, "GET", "/v1/account/users?q=" + unknown).body)
                  .at("total")
            == 0);

        const nlohmann::json totals
            = nlohmann::json::parse(call(opsPort, panel, "GET", "/v1/account/totals").body);
        CHECK(totals.at("accounts").get<std::size_t>() == 3);
        CHECK(!nlohmann::json::parse(call(opsPort, panel, "GET", "/v1/account/settings").body)
                   .contains("accounts"));
    }

    {
        const std::uint64_t raised = 50 * 1024 * 1024;
        const std::string body
            = nlohmann::json{{"user", served}, {"quotaBytes", raised}}.dump();
        const http::ClientResponse set
            = call(opsPort, panel, "PUT", "/v1/account/quota", body);
        CHECK(set.status == 200);
        CHECK(nlohmann::json::parse(set.body).at("ok") == true);
        CHECK(quotaUser.empty());
        CHECK(quotaPushed == 0);
        CHECK(!recordOf(opsPort, panel, served).at("serverPending").get<bool>());
        CHECK(grants.peekSubscription(served)->quotaBytes == raised);

        const std::string missing
            = nlohmann::json{{"user", unknown}, {"quotaBytes", raised}}.dump();
        CHECK(call(opsPort, panel, "PUT", "/v1/account/quota", missing).status == 404);
        CHECK(call(opsPort, stranger, "PUT", "/v1/account/quota", body).status == 403);
    }

    {
        const std::string body = nlohmann::json{{"user", served},
            {"message", "Talk to the operator before this comes back."}}
                                     .dump();
        CHECK(call(opsPort, panel, "POST", "/v1/account/undelegate",
                   nlohmann::json{{"user", served}}.dump())
                  .status
            == 400);

        const std::int64_t delegatedUntil = nowSeconds() + kHeldDelegationSeconds;
        grants.setI2pTransient(served, delegatedUntil);
        const http::ClientResponse held
            = call(opsPort, panel, "POST", "/v1/account/undelegate", body);
        CHECK(held.status == 200);
        CHECK(revokedUser == served);
        const nlohmann::json record = recordOf(opsPort, panel, served);
        CHECK(!record.at("serverPending").get<bool>());
        CHECK(record.at("approval").get<std::string>() == "pending");
        CHECK(record.at("holdMessage").get<std::string>()
            == "Talk to the operator before this comes back.");
        CHECK(grants.peekApproval(served)->pending());
        CHECK(record.at("transientExpires").get<std::int64_t>() == 0);
        CHECK(record.at("heldUntil").get<std::int64_t>() == delegatedUntil);
        CHECK(call(opsPort, panel, "POST", "/v1/account/undelegate", body).status == 200);
        CHECK(grants.peekApproval(served)->heldUntil == delegatedUntil);
    }

    {
        const http::ClientResponse gone
            = call(opsPort, panel, "DELETE", "/v1/account/user?user=" + waitingOne);
        CHECK(gone.status == 200);
        CHECK(!grants.peekApproval(waitingOne).has_value());
        CHECK(nlohmann::json::parse(
                  call(opsPort, panel, "GET", "/v1/account/users?q=" + waitingOne).body)
                  .at("total")
            == 0);
    }

    {
        const std::string body
            = nlohmann::json{{"user", waitingTwo}, {"reason", "Spam"}}.dump();
        CHECK(call(opsPort, panel, "POST", "/v1/account/ban", body).status == 200);
        CHECK(!grants.peekApproval(waitingTwo).has_value());
        CHECK(grants.peekBan(waitingTwo)->reason == "Spam");

        const http::ClientResponse listed
            = call(opsPort, panel, "GET", "/v1/account/users?q=" + waitingTwo);
        const nlohmann::json record = nlohmann::json::parse(listed.body).at("users").at(0);
        CHECK(record.at("banned").get<bool>());
        CHECK(record.at("banReason").get<std::string>() == "Spam");

        const std::string bare = nlohmann::json{{"user", served}}.dump();
        CHECK(call(opsPort, panel, "POST", "/v1/account/ban", bare).status == 200);
        CHECK(grants.peekBan(served)->reason == "Banned");

        CHECK(call(opsPort, panel, "POST", "/v1/account/unban", body).status == 200);
        CHECK(!grants.peekBan(waitingTwo).has_value());
    }

    {
        const nlohmann::json banned = nlohmann::json::parse(
            call(opsPort, panel, "GET", "/v1/account/users?state=banned").body);
        CHECK(banned.at("total").get<std::size_t>() == 1);
        CHECK(banned.at("users").at(0).at("user").get<std::string>() == served);
        CHECK(banned.at("users").at(0).at("banned").get<bool>());

        const nlohmann::json everyone = nlohmann::json::parse(
            call(opsPort, panel, "GET", "/v1/account/users").body);
        CHECK(everyone.at("total").get<std::size_t>() == 1);
        CHECK(everyone.at("users").at(0).at("user").get<std::string>() == served);

        const nlohmann::json waiting = nlohmann::json::parse(
            call(opsPort, panel, "GET", "/v1/account/users?state=pending").body);
        CHECK(waiting.at("total").get<std::size_t>() == 0);
    }

    {
        const nlohmann::json shown
            = nlohmann::json::parse(call(opsPort, panel, "GET", "/v1/account/settings").body);
        CHECK(shown.at("loginConsumer").at("name").get<std::string>() == "Bazarish stand");
        CHECK(shown.at("loginConsumer").at("role").get<std::string>() == "Account owner");

        const std::string renamed = nlohmann::json{{"loginConsumer",
            {{"name", "Bazarish alpha"},
                {"place", {"https://alpha.example", "http://alpha.b32.i2p"}},
                {"role", "Alpha tester"}}}}
                                        .dump();
        CHECK(call(opsPort, panel, "PUT", "/v1/account/settings", renamed).status == 200);
        const std::vector<std::string> bothPlaces
            = {"https://alpha.example", "http://alpha.b32.i2p"};
        CHECK(settings->get().loginConsumer.place == bothPlaces);
        CHECK(settings->get().portalListenHost == bazarish::ports::kLoopback);
        CHECK(settings->get().portalListenPort == bazarish::ports::kPortalPort);

        std::ifstream written(configPath);
        const nlohmann::json onDisk = nlohmann::json::parse(written);
        CHECK(onDisk.at("portal").at("name").get<std::string>() == "Bazarish alpha");
        CHECK(onDisk.at("portal").at("address").at(0).get<std::string>()
            == "https://alpha.example");
        CHECK(onDisk.at("portal").at("address").at(1).get<std::string>()
            == "http://alpha.b32.i2p");
        CHECK(onDisk.at("portal").at("role").get<std::string>() == "Alpha tester");

        CHECK(bazarish::log::level() != bazarish::log::Level::eDebug);
        const std::string louder = nlohmann::json{{"logLevel", "debug"}}.dump();
        CHECK(call(opsPort, panel, "PUT", "/v1/account/settings", louder).status == 200);
        CHECK(bazarish::log::level() == bazarish::log::Level::eDebug);
        CHECK(settings->get().logLevel == "debug");
        const std::string nonsense = nlohmann::json{{"logLevel", "loud"}}.dump();
        CHECK(call(opsPort, panel, "PUT", "/v1/account/settings", nonsense).status == 400);
        const std::string quieter = nlohmann::json{{"logLevel", "info"}}.dump();
        CHECK(call(opsPort, panel, "PUT", "/v1/account/settings", quieter).status == 200);
        CHECK(bazarish::log::level() == bazarish::log::Level::eInfo);

        const std::string wiring
            = nlohmann::json{{"portalListen", {{"host", "0.0.0.0"}, {"port", 8531}}}}.dump();
        CHECK(call(opsPort, panel, "PUT", "/v1/account/settings", wiring).status == 200);
        std::ifstream rewritten(configPath);
        const nlohmann::json onDiskAgain = nlohmann::json::parse(rewritten);
        CHECK(onDiskAgain.at("portal").at("listen").at("port").get<int>() == 8531);
        const std::string badPort = nlohmann::json{{"listen", {{"port", 0}}}}.dump();
        CHECK(call(opsPort, panel, "PUT", "/v1/account/settings", badPort).status == 400);

        const std::string nameless = nlohmann::json{{"loginConsumer", {{"name", ""}}}}.dump();
        CHECK(call(opsPort, panel, "PUT", "/v1/account/settings", nameless).status == 400);
        CHECK(settings->get().loginConsumer.name == "Bazarish alpha");

        const std::string seeded = nlohmann::json{
            {"reseeds", {"https://seed.example/", "https://seed.example"}},
            {"portalLinks", {"https://portal.example", "https://portal.example/"}}}.dump();
        CHECK(call(opsPort, panel, "PUT", "/v1/account/settings", seeded).status == 200);
        const std::string plainSeed
            = nlohmann::json{{"reseeds", {"http://seed.example/"}}}.dump();
        CHECK(call(opsPort, panel, "PUT", "/v1/account/settings", plainSeed).status == 400);
        CHECK(settings->get().reseeds == std::vector<std::string>{"https://seed.example"});
        CHECK(settings->get().portalLinks == std::vector<std::string>{"https://portal.example"});
    }

    {
        LoginChallenge issuer("panel-secret",
            LoginConsumer{"Bazarish admin panel", {"https://panel.example"}, "Administrator"});
        const std::string challenge = issuer.issue(nowSeconds());
        const std::string nonce = loginrelay::nonceOf(challenge);
        const std::string expect
            = nlohmann::json{{"challenge", challenge}, {"token", "browser"},
                {"key", linkKeyText(newLinkKey())}}.dump();
        CHECK(call(opsPort, stranger, "POST", "/v1/login/expect", expect).status == 403);
        CHECK(call(opsPort, panel, "POST", "/v1/login/expect",
                  nlohmann::json{{"challenge", challenge}}.dump()).status == 400);
        CHECK(call(opsPort, panel, "POST", "/v1/login/expect",
                  nlohmann::json{{"challenge", challenge}, {"token", "browser"}}.dump())
                  .status
            == 400);
        CHECK(call(opsPort, panel, "POST", "/v1/login/expect", expect).status == 200);
        const auto claim = [&](const Identity& who, const std::string& token) {
            return call(opsPort, who, "POST", "/v1/login/claim",
                nlohmann::json{{"nonce", nonce}, {"token", token}}.dump());
        };
        CHECK(claim(stranger, "browser").status == 403);
        CHECK(nlohmann::json::parse(claim(panel, "other").body).at("state") == "gone");
        CHECK(nlohmann::json::parse(claim(panel, "browser").body).at("state") == "waiting");
        CHECK(options.logins->deliver(nonce, challenge, "blob", nowSeconds()));
        const nlohmann::json taken = nlohmann::json::parse(claim(panel, "browser").body);
        CHECK(taken.at("state") == "signed");
        CHECK(taken.at("challenge") == challenge && taken.at("blob") == "blob");
        CHECK(nlohmann::json::parse(claim(panel, "browser").body).at("state") == "gone");
    }

    api.stop();
    serverThread.join();
    std::printf("TestOperatorApi: all checks passed\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
