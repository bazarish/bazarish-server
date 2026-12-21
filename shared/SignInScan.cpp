// Bazarish project (c) 2026
#include "SignInScan.hpp"

#include "LoginRelay.hpp"
#include "QrSvg.hpp"

#include <bazarish/Bytes.hpp>

namespace bazarish::server {

std::string newSignInToken()
{
    return toHex(randomBytes(kSignInTokenBytes));
}

std::string signInOffer(WebAssets& assets)
{
    return assets.render("signin-scan.html", {{"code", assets.render("signin-ask.html", {})}});
}

std::string signInScan(WebAssets& assets, const std::string& facade,
    const std::string& challenge, const Bytes& key)
{
    const std::string nonce = loginrelay::nonceOf(challenge);
    const std::string code = assets.render("signin-code.html",
        {
            {"qr", qr::svg(loginrelay::challengeLink(facade, nonce, key))},
            {"nonce", nonce},
        });
    return assets.render("signin-scan.html", {{"code", code}});
}

}  // namespace bazarish::server
