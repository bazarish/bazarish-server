// Bazarish project (c) 2026
"use strict";

const el = (id) => document.getElementById(id);
const kPools = ["streamPool", "callPool", "watchPool", "torrentPool"];
const kPoolNames = {
    streamPool: N_("Streams"),
    callPool: N_("Calls"),
    watchPool: N_("Watching"),
    torrentPool: N_("Torrents"),
};
const kPrivacies = [["minimal", "minimal"], ["middle", "middle"], ["max", "max"]];
const kTlsKinds = [["selfsigned", N_("Self-signed")], ["letsencrypt", N_("Let's Encrypt")], ["none", N_("No TLS")]];
const kHttpsPort = 443;
const kHttpPort = 80;
const kCovers = [["stub", N_("Placeholder page")], ["proxy", N_("Another site")], ["notfound", N_("Not found")]];
const kFrontPoll = 3000;

function node(tag, className, text) {
    const made = document.createElement(tag);
    if (className) {
        made.className = className;
    }
    if (text !== undefined) {
        made.textContent = text;
    }
    return made;
}

function api(method, path, body) {
    return window.bazarishBusy.track(method, ask(method, path, body));
}

async function ask(method, path, body) {
    const answer = await fetch(path, {
        method,
        headers: body === undefined ? {} : {"Content-Type": "application/json"},
        body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (answer.status === 401) {
        location.href = "/";
        throw new Error(t("Sign in first"));
    }
    const parsed = await answer.json();
    if (!answer.ok) {
        throw new Error(parsed.error || answer.statusText);
    }
    return parsed;
}

function box(title) {
    const section = node("section", "panel-box");
    section.append(node("p", "view-title", t(title)));
    return section;
}

function pair(label, value) {
    const row = node("p", "step-note");
    row.append(node("span", "field-label", t(label)), node("span", "", value));
    return row;
}

function said(target, error) {
    target.replaceChildren(node("span", "error-text", error.message));
}

function choice(options, current) {
    const select = node("select", "field");
    for (const [value, label] of options) {
        const option = node("option", "", t(label));
        option.value = value;
        option.selected = value === current;
        select.append(option);
    }
    return select;
}

function qrPicture(svg) {
    const picture = node("img", "qr-picture");
    picture.alt = "";
    picture.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(svg);
    return picture;
}

function statusBox(status) {
    const section = box(N_("Status"));
    section.append(
        pair(N_("Sessions"), String(status.sessions)),
        pair(N_("Destinations"), String(status.destinations)),
        pair(N_("Streams"), String(status.streams)),
        pair(N_("I2P network"), status.router.v4.status),
        pair(N_("Tunnels in / out"), status.router.tunnels.inbound + " / " + status.router.tunnels.outbound));
    section.append(node("p", "field-label", t("Gateway link")));
    if (status.link) {
        section.append(node("pre", "copy", status.link), bazarishCopy.button(N_("Copy"), () => status.link));
    } else {
        section.append(node("p", "hint", t("Appears once the front is set up")));
    }
    return section;
}

function deviceBox(device) {
    const section = box(N_("Manage from your device"));
    section.append(
        node("p", "step-note", t("Scan it in the Bazarish app on the device of the administrator's account.")),
        qrPicture(device.qr),
        node("pre", "copy", device.link),
        bazarishCopy.button(N_("Copy"), () => device.link));
    return section;
}

function frontUrl(spec) {
    const plain = spec.tls === "none";
    const host = spec.name.includes(":") ? "[" + spec.name + "]" : spec.name;
    const standard = plain ? kHttpPort : kHttpsPort;
    return (plain ? "http://" : "https://") + host + (spec.port === standard ? "" : ":" + spec.port);
}

function frontBox(front, listen) {
    const section = box(N_("Address for devices"));
    const current = front.applied;
    if (current) {
        section.append(pair(N_("Address"), frontUrl(current) + " (" + listen + ")"));
    } else {
        section.append(node("p", "hint", t("Not set up yet")));
    }
    const shown = front.pending || current || {name: "", port: 443, tls: "selfsigned", cover: "stub"};
    const name = node("input", "field");
    name.value = shown.name;
    name.placeholder = "gw.example.org";
    const port = node("input", "field field-narrow");
    port.type = "number";
    port.value = shown.port;
    const tls = choice(kTlsKinds, shown.tls);
    tls.onchange = () => {
        const plain = tls.value === "none";
        if (Number(port.value) === (plain ? kHttpsPort : kHttpPort)) {
            port.value = plain ? kHttpPort : kHttpsPort;
        }
    };
    const cover = choice(kCovers, shown.cover);
    const proxyTo = node("input", "field");
    proxyTo.value = shown.proxyTo || "";
    proxyTo.placeholder = "https://example.com/";
    const proxyLabel = node("p", "field-label", t("Site to show"));
    const showProxy = () => {
        proxyLabel.hidden = proxyTo.hidden = cover.value !== "proxy";
    };
    cover.onchange = showProxy;
    showProxy();
    const outcome = node("p", "hint");
    if (front.pending) {
        outcome.textContent = t("Applying...");
        window.setTimeout(render, kFrontPoll);
    } else if (front.error) {
        outcome.replaceChildren(node("span", "error-text", front.error));
    }
    const apply = node("button", "btn", t("Apply"));
    apply.type = "button";
    apply.onclick = async () => {
        const asked = {name: name.value.trim(), port: Number(port.value), tls: tls.value, cover: cover.value};
        if (cover.value === "proxy") {
            asked.proxyTo = proxyTo.value.trim();
        }
        try {
            await api("PUT", "/ui/front", asked);
            render();
        } catch (error) {
            said(outcome, error);
        }
    };
    section.append(
        node("p", "field-label", t("Domain or IP address")), name,
        node("p", "field-label", t("Port")), port,
        node("p", "field-label", t("Certificate")), tls,
        node("p", "field-label", t("For other visitors")), cover,
        proxyLabel, proxyTo,
        node("p", "form-footer"), outcome);
    section.querySelector(".form-footer").append(apply);
    return section;
}

function tunnelsBox(settings) {
    const section = box(N_("Tunnels"));
    const privacy = choice(kPrivacies, settings.i2pPrivacy);
    section.append(node("p", "field-label", t("Privacy")), privacy, node("p", "field-label", t("Warm pools")));
    const inputs = {};
    for (const key of kPools) {
        const input = node("input", "field field-narrow");
        input.type = "number";
        input.min = "0";
        input.max = String(settings.poolMax);
        input.value = settings[key];
        inputs[key] = input;
        section.append(node("p", "field-label", t(kPoolNames[key])), input);
    }
    const outcome = node("p", "hint");
    const save = node("button", "btn", t("Save"));
    save.type = "button";
    save.onclick = async () => {
        const body = {i2pPrivacy: privacy.value};
        for (const key of kPools) {
            body[key] = Number(inputs[key].value);
        }
        try {
            await api("PUT", "/ui/settings", body);
            outcome.textContent = t("Saved, applied after a restart");
        } catch (error) {
            said(outcome, error);
        }
    };
    const restart = node("button", "btn btn-quiet", t("Restart"));
    restart.type = "button";
    restart.onclick = async () => {
        try {
            await api("POST", "/ui/restart", {});
            outcome.textContent = t("Restarting...");
        } catch (error) {
            said(outcome, error);
        }
    };
    const footer = node("p", "form-footer");
    footer.append(save, " ", restart);
    section.append(footer, outcome);
    return section;
}

function render() {
    return window.bazarishBusy.show(el("content"), language, null, async (page) => {
        const [state, status, device, front, settings] = await Promise.all([
            api("GET", "/ui/state"), api("GET", "/ui/status"), api("GET", "/ui/device"),
            api("GET", "/ui/front"), api("GET", "/ui/settings")]);
        el("version").textContent = state.version;
        const view = node("section", "view");
        view.append(statusBox(status), deviceBox(device), frontBox(front, status.listen), tunnelsBox(settings));
        page.append(view);
    });
}

el("signOut").onclick = async () => {
    await fetch("/ui/logout", {method: "POST"});
    location.href = "/";
};

el("languageSlot").append(languagePicker(render));
render();
