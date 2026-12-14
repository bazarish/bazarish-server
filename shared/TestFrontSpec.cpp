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
    const FrontSpec spec = frontSpecFrom(plain);
    CHECK(spec.name == "203.0.113.7");
    CHECK(spec.tls == FrontTls::eSelfSigned);
    CHECK(spec.cover == FrontCover::eStub);
    CHECK(frontSpecFrom(frontSpecJson(spec)) == spec);
    CHECK(frontAddress(spec) == "https://203.0.113.7");

    nlohmann::json v6 = plain;
    v6["name"] = "2001:db8::1";
    v6["port"] = 8443;
    CHECK(frontAddress(frontSpecFrom(v6)) == "https://[2001:db8::1]:8443");

    nlohmann::json open = plain;
    open["tls"] = "none";
    open["port"] = 80;
    const FrontSpec bare = frontSpecFrom(open);
    CHECK(bare.tls == FrontTls::eNone);
    CHECK(frontSpecFrom(frontSpecJson(bare)) == bare);
    CHECK(frontAddress(bare) == "http://203.0.113.7");
    open["name"] = "200:1234::5";
    open["port"] = 8765;
    CHECK(frontAddress(frontSpecFrom(open)) == "http://[200:1234::5]:8765");

    nlohmann::json encrypted = plain;
    encrypted["tls"] = "letsencrypt";
    CHECK_THROWS(frontSpecFrom(encrypted));
    encrypted["name"] = "gw.example.org";
    CHECK(frontSpecFrom(encrypted).tls == FrontTls::eLetsEncrypt);
    encrypted["port"] = 80;
    CHECK_THROWS(frontSpecFrom(encrypted));

    nlohmann::json proxied = plain;
    proxied["cover"] = "proxy";
    CHECK_THROWS(frontSpecFrom(proxied));
    proxied["proxyTo"] = "http://cover.example.org";
    CHECK_THROWS(frontSpecFrom(proxied));
    proxied["proxyTo"] = "https://cover.example.org/blog;return 200";
    CHECK_THROWS(frontSpecFrom(proxied));
    proxied["proxyTo"] = "https://cover.example.org\n}";
    CHECK_THROWS(frontSpecFrom(proxied));
    proxied["proxyTo"] = "https://cover.example.org/blog/";
    const FrontSpec cover = frontSpecFrom(proxied);
    CHECK(cover.proxyTo == "https://cover.example.org/blog/");
    CHECK(frontSpecFrom(frontSpecJson(cover)) == cover);

    nlohmann::json wrong = plain;
    wrong["port"] = 0;
    CHECK_THROWS(frontSpecFrom(wrong));
    wrong = plain;
    wrong["name"] = "gw.example.org; include /etc/passwd";
    CHECK_THROWS(frontSpecFrom(wrong));
    wrong = plain;
    wrong["cover"] = "other";
    CHECK_THROWS(frontSpecFrom(wrong));
    wrong = plain;
    wrong.erase("tls");
    CHECK_THROWS(frontSpecFrom(wrong));

    std::printf("TestFrontSpec: all checks passed\n");
    return 0;
} catch (...) {
    return testutil::failed();
}
