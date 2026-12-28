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
const kTlsKinds = [["selfsigned", N_("Self-signed")], ["letsencrypt", N_("Let's Encrypt")], ["none", N_("No TLS")],
    ["own", N_("Own web server")]];
const kHttpsPort = 443;
const kHttpPort = 80;
const kCovers = [["stub", N_("Placeholder page")], ["proxy", N_("Another site")], ["notfound", N_("Not found")]];
const kAddressPoll = 2000;
const kVerdicts = {
    running: [N_("Checking..."), "is-pending", ""],
    answers: [N_("Available"), "is-live", "\u2713 "],
    silent: [N_("Does not answer"), "is-banned", "\u2715 "],
    stranger: [N_("Another server answers"), "is-banned", "\u2715 "],
};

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
        pair(N_("Listens on"), status.listen),
        pair(N_("Sessions"), String(status.sessions)),
        pair(N_("Destinations"), String(status.destinations)),
        pair(N_("Streams"), String(status.streams)),
        pair(N_("I2P network"), status.router.v4.status),
        pair(N_("Tunnels in / out"), status.router.tunnels.inbound + " / " + status.router.tunnels.outbound));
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

function addressRow(row, change) {
    const line = node("div", "row is-static");
    const keys = node("div", "row-keys");
    const name = node("span", "row-key", row.address);
    name.title = row.address;
    keys.append(name);
    if (row.check) {
        const [text, kind, mark] = kVerdicts[row.check.state];
        const verdict = node("span", "tag " + kind, mark + t(text));
        verdict.title = row.check.error;
        keys.append(verdict);
    }
    const actions = node("div", "row-actions");
    const remove = node("button", "btn btn-quiet btn-copy", t("Remove"));
    remove.type = "button";
    remove.onclick = () => {
        if (window.confirm(t("Remove the address?") + "\n\n"
            + t("%1: devices that use this address lose the gateway", row.address))) {
            change({remove: row.address});
        }
    };
    actions.append(bazarishCopy.button(N_("Copy the link"), () => row.link), remove);
    line.append(keys, actions);
    return line;
}

function addressSheet(add) {
    const sheet = node("dialog", "crop-sheet");
    const tls = choice(kTlsKinds, "selfsigned");
    const nameLabel = node("p", "field-label");
    const name = node("input", "field");
    const portLabel = node("p", "field-label", t("Port"));
    const port = node("input", "field field-narrow");
    port.type = "number";
    port.value = kHttpsPort;
    const coverLabel = node("p", "field-label", t("For other visitors"));
    const cover = choice(kCovers, "stub");
    const proxyLabel = node("p", "field-label", t("Site to show"));
    const proxyTo = node("input", "field");
    proxyTo.placeholder = "https://example.com/";
    const follow = () => {
        const own = tls.value === "own";
        nameLabel.textContent = own ? t("Address") : t("Domain or IP address");
        name.placeholder = own ? "https://gateway.example" : "gw.example.org";
        for (const part of [portLabel, port, coverLabel, cover]) {
            part.hidden = own;
        }
        proxyLabel.hidden = proxyTo.hidden = own || cover.value !== "proxy";
    };
    tls.onchange = () => {
        const plain = tls.value === "none";
        if (Number(port.value) === (plain ? kHttpsPort : kHttpPort)) {
            port.value = plain ? kHttpPort : kHttpsPort;
        }
        follow();
    };
    cover.onchange = follow;
    follow();
    const outcome = node("p", "hint");
    const apply = node("button", "btn", t("Add"));
    apply.type = "button";
    apply.onclick = async () => {
        const asked = tls.value === "own" ? {address: name.value.trim()}
            : {name: name.value.trim(), port: Number(port.value), tls: tls.value, cover: cover.value};
        if (asked.cover === "proxy") {
            asked.proxyTo = proxyTo.value.trim();
        }
        apply.disabled = true;
        try {
            await add(asked);
            sheet.close();
        } catch (error) {
            said(outcome, error);
        }
        apply.disabled = false;
    };
    const close = node("button", "btn btn-quiet", t("Close"));
    close.type = "button";
    close.onclick = () => sheet.close();
    const footer = node("p", "form-footer");
    footer.append(apply, close);
    sheet.append(node("p", "view-title", t("New address")),
        node("p", "field-label", t("Certificate")), tls, nameLabel, name, portLabel, port, coverLabel, cover,
        proxyLabel, proxyTo, footer, outcome);
    sheet.addEventListener("close", () => sheet.remove());
    document.body.append(sheet);
    sheet.showModal();
}

function addressesBox(first) {
    const section = box(N_("Addresses"));
    const body = node("div");
    section.append(body);
    let shown = null;

    const refresh = async () => {
        if (!section.isConnected) {
            return;
        }
        try {
            draw(await ask("GET", "/ui/addresses"));
        } catch (error) {
            window.setTimeout(refresh, kAddressPoll);
        }
    };
    const put = async (body) => {
        const answer = await api("PUT", "/ui/addresses", body);
        draw(answer);
        return answer;
    };
    const check = () => {
        if (shown.addresses.length > 0) {
            put({check: true}).catch((error) => said(outcome, error));
        }
    };
    const outcome = node("p", "hint");
    const change = (asked) => put(asked).catch((error) => said(outcome, error));

    function draw(listed) {
        const applied = shown === null || shown.pending;
        shown = listed;
        const checking = listed.addresses.some((row) => row.check && row.check.state === "running");
        const rows = node("div", "rows");
        rows.append(...listed.addresses.map((row) => addressRow(row, change)));
        outcome.textContent = listed.pending ? t("Applying...")
            : listed.addresses.length === 0 ? t("Devices connect to the gateway at its address. It has none yet")
            : t("Checked from the server itself: a port closed from outside does not show here");
        if (listed.error && !listed.pending) {
            said(outcome, new Error(listed.error));
        }
        const again = node("button", "btn btn-quiet", t("Check"));
        again.type = "button";
        again.disabled = checking || listed.pending;
        again.hidden = listed.addresses.length === 0;
        again.onclick = check;
        const add = node("button", "btn", t("Add address"));
        add.type = "button";
        add.onclick = () => addressSheet(async (asked) => {
            const answer = await put({add: asked});
            if (!answer.pending) {
                check();
            }
        });
        const footer = node("p", "form-footer");
        footer.append(add, again);
        rows.hidden = listed.addresses.length === 0;
        body.replaceChildren(rows, outcome, footer);
        if (applied && !listed.pending) {
            check();
        } else if (listed.pending || checking) {
            window.setTimeout(refresh, kAddressPoll);
        }
    }
    draw(first);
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
        const [state, status, device, addresses, settings] = await Promise.all([
            api("GET", "/ui/state"), api("GET", "/ui/status"), api("GET", "/ui/device"),
            api("GET", "/ui/addresses"), api("GET", "/ui/settings")]);
        el("version").textContent = state.version;
        const view = node("section", "view");
        view.append(statusBox(status), addressesBox(addresses), deviceBox(device), tunnelsBox(settings));
        page.append(view);
    });
}

el("signOut").onclick = async () => {
    await fetch("/ui/logout", {method: "POST"});
    location.href = "/";
};

el("languageSlot").append(languagePicker(render));
render();
