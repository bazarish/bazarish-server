// Bazarish project (c) 2026
#include "FrontSpec.hpp"
#include "TestUtil.hpp"

#include <cstdio>

using namespace bazarish;
using namespace bazarish::server;

int main()
try {
    CHECK(isDnsName("gw.example.org"));
    CHECK(!isDnsName("localhost"));
    CHECK(!isDnsName("Gw.example.org"));
    CHECK(!isDnsName("-a.example.org"));
    CHECK(!isDnsName("a..example.org"));
    CHECK(!isDnsName("1.2.3.4"));
    CHECK(!isDnsName("a.b;rm -rf"));
    CHECK(isIpLiteral("203.0.113.7"));
    CHECK(isIpLiteral("2001:db8::1"));
    CHECK(!isIpLiteral("gw.example.org"));

    const nlohmann::json plain = {{"name", "203.0.113.7"}, {"port", 443}, {"tls", "selfsigned"}, {"cover", "stub"}};
    const FrontSpec spec = frontSpecFrom(plain, FrontRole::eGateway);
    CHECK(spec.name == "203.0.113.7");
    CHECK(spec.tls == FrontTls::eSelfSigned);
    CHECK(spec.cover == FrontCover::eStub);
    CHECK(frontSpecFrom(frontSpecJson(spec), FrontRole::eGateway) == spec);
    CHECK(frontAddress(spec) == "https://203.0.113.7");

    nlohmann::json v6 = plain;
    v6["name"] = "2001:db8::1";
    v6["port"] = 8443;
    CHECK(frontAddress(frontSpecFrom(v6, FrontRole::eGateway)) == "https://[2001:db8::1]:8443");

    nlohmann::json open = plain;
    open["tls"] = "none";
    open["port"] = 80;
    const FrontSpec bare = frontSpecFrom(open, FrontRole::eGateway);
    CHECK(bare.tls == FrontTls::eNone);
    CHECK(frontSpecFrom(frontSpecJson(bare), FrontRole::eGateway) == bare);
    CHECK(frontAddress(bare) == "http://203.0.113.7");
    open["name"] = "200:1234::5";
    open["port"] = 8765;
    CHECK(frontAddress(frontSpecFrom(open, FrontRole::eGateway)) == "http://[200:1234::5]:8765");

    nlohmann::json encrypted = plain;
    encrypted["tls"] = "letsencrypt";
    CHECK_THROWS(frontSpecFrom(encrypted, FrontRole::eGateway));
    encrypted["name"] = "gw.example.org";
    CHECK(frontSpecFrom(encrypted, FrontRole::eGateway).tls == FrontTls::eLetsEncrypt);
    encrypted["port"] = 80;
    CHECK_THROWS(frontSpecFrom(encrypted, FrontRole::eGateway));

    nlohmann::json proxied = plain;
    proxied["cover"] = "proxy";
    CHECK_THROWS(frontSpecFrom(proxied, FrontRole::eGateway));
    proxied["proxyTo"] = "http://cover.example.org";
    CHECK_THROWS(frontSpecFrom(proxied, FrontRole::eGateway));
    proxied["proxyTo"] = "https://cover.example.org/blog;return 200";
    CHECK_THROWS(frontSpecFrom(proxied, FrontRole::eGateway));
    proxied["proxyTo"] = "https://cover.example.org\n}";
    CHECK_THROWS(frontSpecFrom(proxied, FrontRole::eGateway));
    proxied["proxyTo"] = "https://cover.example.org/blog/";
    const FrontSpec cover = frontSpecFrom(proxied, FrontRole::eGateway);
    CHECK(cover.proxyTo == "https://cover.example.org/blog/");
    CHECK(frontSpecFrom(frontSpecJson(cover), FrontRole::eGateway) == cover);

    nlohmann::json wrong = plain;
    wrong["port"] = 0;
    CHECK_THROWS(frontSpecFrom(wrong, FrontRole::eGateway));
    wrong = plain;
    wrong["name"] = "gw.example.org; include /etc/passwd";
    CHECK_THROWS(frontSpecFrom(wrong, FrontRole::eGateway));
    wrong = plain;
    wrong["cover"] = "other";
    CHECK_THROWS(frontSpecFrom(wrong, FrontRole::eGateway));
    wrong = plain;
    wrong.erase("tls");
    CHECK_THROWS(frontSpecFrom(wrong, FrontRole::eGateway));

    const nlohmann::json portal = {{"name", "portal.example.org"}, {"port", 443}, {"tls", "selfsigned"}};
    const FrontSpec portalSpec = frontSpecFrom(portal, FrontRole::ePortal);
    CHECK(!portalSpec.cover.has_value());
    CHECK(!frontSpecJson(portalSpec).contains("cover"));
    CHECK(frontSpecFrom(frontSpecJson(portalSpec), FrontRole::ePortal) == portalSpec);
    CHECK_THROWS(frontSpecFrom(portal, FrontRole::eGateway));
    nlohmann::json plainPortal = portal;
    plainPortal["tls"] = "none";
    CHECK_THROWS(frontSpecFrom(plainPortal, FrontRole::ePortal));
    nlohmann::json coveredPortal = portal;
    coveredPortal["cover"] = "stub";
    CHECK_THROWS(frontSpecFrom(coveredPortal, FrontRole::ePortal));
    CHECK(frontSpecsFrom(nlohmann::json::array(), FrontRole::ePortal).empty());
    CHECK(frontSpecsJson({}, FrontRole::ePortal) == nlohmann::json::array());
    CHECK_THROWS(frontSpecsFrom(nlohmann::json::array({portal}), FrontRole::ePortal));

    const auto front = [](const char* const name, const int port, const char* const tls) {
        return nlohmann::json{{"name", name}, {"port", port}, {"tls", tls}, {"cover", "stub"}};
    };
    const auto together = [](const nlohmann::json& list) { return frontSpecsFrom(list, FrontRole::eGateway); };
    const nlohmann::json several = nlohmann::json::array({front("gw.example.org", 443, "letsencrypt"),
        front("192.168.1.5", 443, "selfsigned"), front("200:1234::5", 80, "none"), front("192.168.1.5", 80, "none")});
    CHECK(frontSpecsJson(together(several), FrontRole::eGateway) == several);
    CHECK(together(front("gw.example.org", 443, "selfsigned")).size() == 1);
    CHECK(together(nlohmann::json::array()).empty());
    CHECK_THROWS(together(nlohmann::json("gw.example.org")));
    CHECK_THROWS(together(nlohmann::json::array({front("a.example", 443, "none"), front("b.example", 443, "selfsigned")})));
    CHECK_THROWS(together(nlohmann::json::array({front("a.example", 443, "none"), front("a.example", 443, "none")})));
    CHECK_THROWS(together(nlohmann::json::array({front("a.example", 443, "letsencrypt"), front("a.example", 80, "none")})));
    CHECK_THROWS(together(nlohmann::json::array({front("a.example", 443, "letsencrypt"), front("b.example", 80, "selfsigned")})));
    nlohmann::json many = nlohmann::json::array();
    for (int port = 1; port <= static_cast<int>(kMaxFronts) + 1; ++port) {
        many.push_back(front("a.example", port, "none"));
    }
    CHECK_THROWS(together(many));

    std::printf("TestFrontSpec: all checks passed\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
