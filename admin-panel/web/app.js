// Bazarish project (c) 2026
(function () {
    "use strict";

    var kHealthPollMs = 15000;
    var kSearchDebounceMs = 250;
    var kPageSize = 25;
    var kBytesPerMiB = 1024 * 1024;
    var kMinQuotaMiB = 1;
    var kMaxQuotaMiB = 1024 * 1024;
    var kSecondsPerMs = 1000;
    var kSecondsPerMinute = 60;
    var kSecondsPerHour = 3600;
    var kSecondsPerDay = 86400;
    var kMinutesPerHour = 60;
    var kHoursPerDay = 24;
    var kMinPort = 1;
    var kMaxPort = 65535;
    var kConsumerNameMax = 96;
    var kConsumerRoleMax = 48;
    var kDefaultHoldMessage = N_("Service for this account has been stopped");

    var content = document.getElementById("content");
    var page = content;
    var nav = document.getElementById("nav");
    var pollTimer = null;

    function errorText(data, status) {
        var error = data && data.error;
        if (typeof error === "string" && error) {
            return error;
        }
        if (error && typeof error.message === "string" && error.message) {
            return error.code ? error.message + " (" + error.code + ")" : error.message;
        }
        return "HTTP " + status;
    }

    function api(method, path, body) {
        return window.bazarishBusy.track(method, ask(method, path, body));
    }

    function ask(method, path, body) {
        return fetch(path, {
            method: method,
            headers: body ? { "Content-Type": "application/json" } : {},
            body: body ? JSON.stringify(body) : undefined,
            credentials: "same-origin"
        }).then(function (response) {
            if (response.status === 401) {
                window.location.href = "/login";
                throw new Error("signed out");
            }
            return response.json().catch(function () {
                throw new Error("HTTP " + response.status);
            }).then(function (data) {
                if (!response.ok) {
                    throw new Error(errorText(data, response.status));
                }
                return data;
            });
        });
    }

    function element(tag, className, text) {
        var node = document.createElement(tag);
        if (className) {
            node.className = className;
        }
        if (text !== undefined) {
            node.textContent = text;
        }
        return node;
    }

    function fact(label, value, beside) {
        var row = element("li");
        row.appendChild(element("span", "fact-label", t(label)));
        var side = element("span", "fact-value");
        side.appendChild(element("b", null, value));
        if (beside) {
            side.appendChild(beside);
        }
        row.appendChild(side);
        return row;
    }

    function isI2pUrl(url) {
        var withoutScheme = url.replace(/^[a-zA-Z]+:\/\//, "");
        var host = withoutScheme.split(/[:/]/)[0];
        return /\.b32\.i2p$/.test(host);
    }

    function humanBytes(bytes) {
        var units = [N_("B"), N_("KiB"), N_("MiB"), N_("GiB"), N_("TiB")];
        var value = Number(bytes) || 0;
        var unit = 0;
        while (value >= 1024 && unit + 1 < units.length) {
            value /= 1024;
            unit += 1;
        }
        return (value < 10 ? value.toFixed(1) : Math.round(value)) + " " + t(units[unit]);
    }

    function humanDate(unixSeconds) {
        if (!unixSeconds) {
            return t("never");
        }
        return new Date(unixSeconds * kSecondsPerMs).toISOString().replace("T", " ").slice(0, 16);
    }

    function notice(message, kind) {
        return element("p", "notice" + (kind ? " " + kind : ""), t(message));
    }

    function view(title) {
        var box = element("div", "view");
        box.appendChild(element("h1", "view-title", t(title)));
        page.appendChild(box);
        return box;
    }

    function present(key, title, draw, head) {
        return window.bazarishBusy.show(content, language + " " + key, t(title), function (target) {
            window.clearInterval(pollTimer);
            page = target;
            draw();
        }, head).then(function (drawn) {
            if (drawn) {
                window.dispatchEvent(new Event("scroll"));
            }
            return drawn;
        });
    }

    var kThousand = 1000;
    var kMillion = 1000 * kThousand;

    function humanCount(n) {
        var value = Number(n) || 0;
        if (value < kThousand) {
            return String(value);
        }
        return value < kMillion ? (value / kThousand).toFixed(1) + "k"
            : (value / kMillion).toFixed(1) + "M";
    }

    function settingsHref(service) {
        if (service.kind === "server-core") {
            return "#/settings/server";
        }
        if (service.kind === "server-service") {
            return "#/settings/addresses";
        }
        return "#/settings/" + (service.kind === "facade" ? "facades" : "gateways") + "/"
            + encodeURIComponent(service.name);
    }

    function serviceCard(service) {
        var card = element("div", "card");
        var head = element("div", "card-head");
        head.appendChild(element("i", "dot " + (service.up ? "is-up" : "is-down")));
        var name = element("a", "card-name item-link", service.name);
        name.href = settingsHref(service);
        head.appendChild(name);
        head.appendChild(element("span", "tag", service.up ? t("up") : t("down")));
        card.appendChild(head);

        var facts = element("ul", "facts");
        facts.appendChild(fact(N_("kind"), service.kind));
        facts.appendChild(fact(N_("address"), service.url));
        if (service.up) {
            facts.appendChild(fact(N_("version"), service.version || "-"));
            facts.appendChild(fact(N_("uptime"), uptimeText(service.uptimeSeconds)));
            facts.appendChild(fact(N_("memory"), t("%1 / %2 peak",
                humanBytes(service.ramBytes), humanBytes(service.ramPeakBytes))));
            if (service.kind === "facade") {
                facts.appendChild(fact(N_("requests"), t("%1/min %2/h %3/day",
                    humanCount(service.requestsLastMinute), humanCount(service.requestsLastHour),
                    humanCount(service.requestsLastDay))));
                facts.appendChild(fact(N_("in flight"), String(service.inFlight)));
            }
            if (service.kind === "gateway") {
                facts.appendChild(fact(N_("sessions"), humanCount(service.sessions)));
                facts.appendChild(fact(N_("destinations"), humanCount(service.destinations)));
                facts.appendChild(fact(N_("streams"), humanCount(service.streams)));
                facts.appendChild(fact(N_("refused"), humanCount(service.refused)));
                facts.appendChild(fact("i2pd", service.router || "-"));
            }
        } else {
            facts.appendChild(fact(N_("error"), (service.error || t("no answer"))
                + (service.status ? " (HTTP " + service.status + ")" : "")));
        }
        facts.appendChild(fact(N_("latency"), t("%1 ms", service.latencyMs)));
        card.appendChild(facts);
        return card;
    }

    function renderMonitoring() {
        present("monitoring", N_("monitoring"), drawMonitoring);
    }

    function drawMonitoring() {
        var box = view(N_("monitoring"));
        var groups = element("div");
        box.appendChild(groups);

        function load() {
            api("GET", "/api/services").then(function (data) {
                window.bazarishBusy.clear();
                groups.innerHTML = "";
                if (!data.services.length) {
                    groups.appendChild(linkedText("muted",
                        t("No services yet. Add them in [the Panel]"), kPanelSettings));
                    return;
                }
                var cards = element("div", "cards");
                data.services.forEach(function (service) {
                    cards.appendChild(serviceCard(service));
                });
                groups.appendChild(cards);
            }).catch(function (error) {
                window.bazarishBusy.tell(error.message, load);
            });
        }

        load();
        pollTimer = window.setInterval(load, kHealthPollMs);
    }

    function isDelegated(user) {
        return Boolean(user.transientExpires)
            && user.transientExpires * kSecondsPerMs > Date.now();
    }

    function isHeld(user) {
        return Boolean(user.heldUntil) && user.heldUntil * kSecondsPerMs > Date.now();
    }

    function stateTags(user) {
        var tags = element("span", "row-tags");
        if (user.banned) {
            tags.appendChild(element("span", "tag is-banned", t("banned")));
            return tags;
        }
        if (user.approval === "pending") {
            tags.appendChild(element("span", "tag is-pending", t("pending")));
        } else if (user.approval === "approved") {
            tags.appendChild(element("span", "tag is-approved", t("approved")));
        } else {
            tags.appendChild(element("span", "tag", t("no account")));
        }
        if (isDelegated(user)) {
            tags.appendChild(element("span", "tag is-live", t("delegated")));
        } else if (isHeld(user)) {
            tags.appendChild(element("span", "tag is-pending", t("out of service")));
        } else if (user.dest) {
            tags.appendChild(element("span", "tag is-pending", t("lapsed")));
        } else {
            tags.appendChild(element("span", "tag", t("no address")));
        }
        if (user.serverPending) {
            tags.appendChild(element("span", "tag is-pending", t("server not updated")));
        }
        return tags;
    }

    function section(box, title) {
        var block = element("section", "block");
        if (title) {
            block.appendChild(element("h3", "block-title", t(title)));
        }
        box.appendChild(block);
        return block;
    }

    function controls(block, hint) {
        var row = element("div", "controls");
        block.appendChild(row);
        if (hint) {
            block.appendChild(element("p", "hint", t(hint)));
        }
        return row;
    }

    function actionButton(label, kind, run) {
        var button = element("button", "btn " + kind, t(label));
        button.addEventListener("click", function () {
            button.disabled = true;
            run(function () {
                button.disabled = false;
            });
        });
        return button;
    }

    function userDetail(user, onChanged, onError, onGone) {
        var box = element("div", "detail");

        var head = element("div", "detail-head");
        head.appendChild(element("p", "detail-key", user.user));
        head.appendChild(window.bazarishCopy.icon(function () {
            return user.user;
        }, t("Copy the fingerprint")));
        box.appendChild(head);

        var facts = element("ul", "facts");
        var approvals = { pending: N_("pending"), approved: N_("approved"), none: N_("none") };
        facts.appendChild(fact(N_("approval"),
            user.banned ? t("banned") : t(approvals[user.approval] || user.approval)));
        if (user.banned) {
            facts.appendChild(fact(N_("reason"), user.banReason || "-"));
        }
        if (user.holdMessage) {
            facts.appendChild(fact(N_("message"), user.holdMessage));
        }
        facts.appendChild(fact(N_("registered"), humanDate(user.registeredAt)));
        if (user.approval === "pending") {
            facts.appendChild(fact(N_("waiting since"), humanDate(user.requestedAt)));
        }
        if (user.approval === "approved") {
            facts.appendChild(fact(N_("approved"), humanDate(user.approvedAt)));
        }
        facts.appendChild(fact(N_("account"),
            user.registered ? t("registered") : t("not redeemed yet")));
        facts.appendChild(fact(N_("address"), user.dest || t("none published"),
            user.dest ? window.bazarishCopy.icon(function () {
                return user.dest;
            }, t("Copy the address")) : null));
        facts.appendChild(fact(N_("delegation"),
            isDelegated(user) ? t("until %1", humanDate(user.transientExpires))
                : isHeld(user) ? t("out of service, until %1", humanDate(user.heldUntil))
                : (user.delegatedAt ? t("lapsed, last %1", humanDate(user.delegatedAt))
                    : t("none"))));
        var mailbox = fact(N_("mailbox"), "...");
        var devices = fact(N_("devices"), "...");
        facts.appendChild(mailbox);
        facts.appendChild(devices);
        api("GET", "/api/account?user=" + encodeURIComponent(user.user)).then(function (data) {
            mailbox.lastChild.textContent = t("%1 of %2",
                humanBytes(data.usedBytes), humanBytes(data.quotaBytes));
            devices.lastChild.textContent = String(data.devices);
        }).catch(function (error) {
            mailbox.lastChild.textContent = t("unknown (%1)", error.message);
            devices.lastChild.textContent = t("unknown");
        });
        if (user.sweepAt) {
            facts.appendChild(fact(N_("deletion date"), humanDate(user.sweepAt)));
        }
        box.appendChild(facts);

        if (user.banned) {
            controls(section(box, N_("Ban")), N_("The key may register again"))
                .appendChild(actionButton(N_("Lift the ban"), "btn-quiet", function (done) {
                    api("POST", "/api/unban", { user: user.user }).then(function () {
                        onChanged(t("Ban lifted"));
                    }).catch(function (error) {
                        done();
                        onError(error);
                    });
                }));
            return box;
        }

        var quotaBlock = section(box, N_("Storage quota"));
        var quotaRow = controls(quotaBlock);
        var quota = element("input", "field quota-input");
        quota.type = "number";
        quota.min = String(kMinQuotaMiB);
        quota.max = String(kMaxQuotaMiB);
        quota.step = "1";
        quota.value = String(Math.max(kMinQuotaMiB, Math.round(user.quotaBytes / kBytesPerMiB)));
        quotaRow.appendChild(quota);
        quotaRow.appendChild(element("span", "unit", t("MiB")));
        quotaRow.appendChild(actionButton(N_("Save"), "btn-quiet", function (done) {
            var megabytes = Number(quota.value);
            if (!Number.isFinite(megabytes) || megabytes < kMinQuotaMiB
                || megabytes > kMaxQuotaMiB) {
                done();
                onError(new Error(t("A quota is a whole number of MiB")));
                return;
            }
            api("PUT", "/api/quota", {
                user: user.user,
                quotaBytes: Math.round(megabytes) * kBytesPerMiB
            }).then(function () {
                onChanged(t("Quota set to %1 MiB", Math.round(megabytes)));
            }).catch(function (error) {
                done();
                onError(error);
            });
        }));

        var onHold = user.approval === "pending" && Boolean(user.holdMessage);
        if (user.approval === "pending") {
            controls(section(box, onHold ? N_("Back into service") : N_("Approval")),
                onHold ? N_("The app publishes the address again within a minute")
                    : N_("The account is served from now on"))
                .appendChild(actionButton(onHold ? N_("Return to service") : N_("Approve"), "",
                    function (done) {
                        api("POST", "/api/approve", { user: user.user }).then(function () {
                            onChanged(onHold ? t("Back in service") : t("Approved"));
                        }).catch(function (error) {
                            done();
                            onError(error);
                        });
                    }));
        }

        if (user.approval === "approved" || onHold) {
            var holdBlock = section(box,
                onHold ? N_("Message to the owner") : N_("Take out of service"));
            var holdRow = controls(holdBlock, onHold
                ? N_("Changes the message the owner sees. The account stays stopped.")
                : N_("Revokes the address. The account waits for approval again, and its owner sees"
                    + " this message."));
            var holdNote = element("input", "field");
            holdNote.type = "text";
            holdNote.value = onHold ? user.holdMessage : t(kDefaultHoldMessage);
            holdRow.appendChild(holdNote);
            holdRow.appendChild(actionButton(onHold ? N_("Update message") : N_("Undelegate"),
                "btn-quiet",
                function (done) {
                    if (!holdNote.value.trim()) {
                        done();
                        onError(new Error(t("Write why the account is stopped")));
                        return;
                    }
                    api("POST", "/api/undelegate", {
                        user: user.user,
                        message: holdNote.value.trim()
                    }).then(function () {
                        onChanged(onHold ? t("Message updated")
                            : t("Undelegated. The account is on hold."));
                    }).catch(function (error) {
                        done();
                        onError(error);
                    });
                }));
        }

        if (user.approval === "none") {
            section(box, N_("Approval")).appendChild(element("p", "hint",
                t("Registered on the portal but not opened in the app yet. Nothing to approve.")));
        }

        var removeBlock = section(box, N_("Delete"));
        controls(removeBlock,
            N_("Deletes the account. The key can register again."))
            .appendChild(actionButton(N_("Delete account"), "btn-danger", function (done) {
                if (!window.confirm(t("Delete this account? The key may register again."))) {
                    done();
                    return;
                }
                api("POST", "/api/delete", { user: user.user }).then(function () {
                    onGone(t("Account deleted"));
                }).catch(function (error) {
                    done();
                    onError(error);
                });
            }));

        var banRow = controls(section(box, N_("Ban")),
            N_("Deletes the account. The key cannot register again."));
        var banReason = element("input", "field");
        banReason.type = "text";
        banReason.placeholder = t("Reason shown to the key (default: Banned)");
        banRow.appendChild(banReason);
        banRow.appendChild(actionButton(N_("Ban key"), "btn-danger", function (done) {
            if (!window.confirm(t("Ban this key? It will not register here again."))) {
                done();
                return;
            }
            api("POST", "/api/ban", {
                user: user.user,
                reason: banReason.value.trim()
            }).then(function () {
                onGone(t("Key banned"));
            }).catch(function (error) {
                done();
                onError(error);
            });
        }));

        return box;
    }

    function renderUsers(selected) {
        present("users", N_("users"), function () {
            drawUsers(selected);
        }).then(function (drawn) {
            if (drawn) {
                content.querySelector(".search").focus();
            }
        });
    }

    function drawUsers(selected) {
        var box = view(N_("users"));

        var state = "all";
        var openUser = selected || null;
        var offset = 0;
        var total = 0;
        var loading = false;
        var exhausted = false;
        var listing = 0;

        var toolbar = element("div", "toolbar");
        var search = element("input", "field search");
        search.type = "search";
        search.placeholder = t("Search by fingerprint or address");
        search.autocomplete = "off";
        toolbar.appendChild(search);

        var chips = {};
        [[ "all", N_("all")], ["pending", N_("pending")], ["approved", N_("approved")],
            ["banned", N_("banned")]].forEach(function (pair) {
            var name = pair[0];
            var chip = element("button", "chip" + (name === state ? " is-on" : ""), t(pair[1]));
            chip.addEventListener("click", function () {
                state = name;
                Object.keys(chips).forEach(function (key) {
                    chips[key].className = "chip" + (key === state ? " is-on" : "");
                });
                reload();
            });
            chips[name] = chip;
            toolbar.appendChild(chip);
        });
        box.appendChild(toolbar);

        var flash = element("div", "flash-slot");
        box.appendChild(flash);
        var count = element("p", "muted", "");
        box.appendChild(count);
        var rows = element("div", "rows");
        box.appendChild(rows);
        var more = element("p", "muted more", "");
        box.appendChild(more);

        function say(message, kind) {
            flash.innerHTML = "";
            flash.appendChild(notice(message, kind));
        }

        function reload() {
            listing += 1;
            loading = false;
            offset = 0;
            exhausted = false;
            openRow = null;
            openDetail = null;
            rows.innerHTML = "";
            loadPage();
        }

        var openRow = null;
        var openDetail = null;

        function closeDetail() {
            if (openDetail) {
                openDetail.remove();
                openDetail = null;
            }
            if (openRow) {
                openRow.className = "row";
                openRow = null;
            }
        }

        function detailFor(user, row) {
            openRow = row;
            row.className = "row is-open";
            openDetail = userDetail(user, function (message) {
                say(message);
                reload();
            }, function (error) {
                say(error.message, "is-error");
            }, function (message) {
                openUser = null;
                setHash("#/users");
                say(message);
                reload();
            });
            rows.insertBefore(openDetail, row.nextSibling);
        }

        function addRow(user) {
            var row = element("button", "row");
            row.type = "button";
            var keys = element("span", "row-keys");
            keys.appendChild(element("span", "row-key", user.user));
            keys.appendChild(element("span", "row-dest", user.dest || t("no address published")));
            row.appendChild(keys);
            row.appendChild(stateTags(user));
            row.appendChild(element("span", "row-quota",
                t("%1 MiB", Math.round(user.quotaBytes / kBytesPerMiB))));
            row.addEventListener("click", function () {
                var opening = openUser !== user.user;
                closeDetail();
                openUser = opening ? user.user : null;
                setHash(openUser ? "#/users/" + openUser : "#/users");
                if (opening) {
                    detailFor(user, row);
                }
            });
            rows.appendChild(row);
            if (openUser === user.user) {
                detailFor(user, row);
            }
        }

        function loadPage() {
            if (loading || exhausted) {
                return;
            }
            loading = true;
            var asked = listing;
            more.textContent = t("Loading...");
            var query = "/api/users?q=" + encodeURIComponent(search.value.trim())
                + "&state=" + encodeURIComponent(state)
                + "&limit=" + kPageSize + "&offset=" + offset;
            api("GET", query).then(function (data) {
                if (asked !== listing) {
                    return;
                }
                loading = false;
                total = data.total;
                data.users.forEach(addRow);
                offset += data.users.length;
                exhausted = data.users.length === 0 || offset >= total;
                count.textContent = offset >= total
                    ? t("Accounts: %1", total)
                    : t("Accounts: %1 of %2", offset, total);
                more.textContent = exhausted ? "" : t("Scroll for more");
                if (!rows.children.length) {
                    rows.appendChild(element("p", "muted", t("Nothing here")));
                }
                if (!exhausted && more.offsetParent && more.getBoundingClientRect().top < window.innerHeight) {
                    loadPage();
                }
            }).catch(function (error) {
                if (asked !== listing) {
                    return;
                }
                loading = false;
                exhausted = true;
                more.textContent = "";
                say(error.message, "is-error");
            });
        }

        window.addEventListener("scroll", onScroll, { passive: true });
        function onScroll() {
            if (!content.contains(rows)) {
                window.removeEventListener("scroll", onScroll);
                return;
            }
            if (more.offsetParent && more.getBoundingClientRect().top < window.innerHeight) {
                loadPage();
            }
        }

        var debounce = null;
        search.addEventListener("input", function () {
            window.clearTimeout(debounce);
            debounce = window.setTimeout(reload, kSearchDebounceMs);
        });
        reload();
    }

    var kSettingsTabs = [
        { id: "panel", label: N_("Panel") },
        { id: "registration", label: N_("Registration") },
        { id: "portal", label: N_("Portal") },
        { id: "addresses", label: N_("Addresses") },
        { id: "accounts", label: N_("Accounts") },
        { id: "server", label: N_("Server") },
        { id: "facades", label: N_("Facades") },
        { id: "gateways", label: N_("Gateways") }
    ];
    var kTabKinds = {
        registration: "server-service",
        portal: "server-service",
        addresses: "server-service",
        accounts: "server-service",
        server: "server-core",
        facades: "facade",
        gateways: "gateway"
    };
    var kViewKinds = { users: "server-service" };
    var listedKinds = null;

    function listed(kind) {
        return !kind || listedKinds.indexOf(kind) >= 0;
    }

    function shownTabs() {
        return kSettingsTabs.filter(function (tab) { return listed(kTabKinds[tab.id]); });
    }

    function refreshKinds() {
        return api("GET", "/api/panel").then(function (data) {
            listedKinds = data.services.map(function (service) { return service.kind; });
            Array.prototype.forEach.call(nav.querySelectorAll("a"), function (link) {
                link.parentNode.hidden = !listed(kViewKinds[link.dataset.view]);
            });
        });
    }

    var kHttpPort = 80;
    var kHttpsPort = 443;
    var kFrontPollMs = 3000;
    var kTlsKinds = [
        { value: "selfsigned", label: N_("Self-signed"), hint: N_("Works with an IP address") },
        { value: "letsencrypt", label: N_("Let's Encrypt"),
            hint: N_("Needs a domain pointing to the server and port 80 open") },
        { value: "none", label: N_("No TLS"),
            hint: N_("For private networks and overlays such as Yggdrasil") },
        { value: "own", label: N_("Own web server"),
            hint: N_("For an address that a web server you set up yourself passes to the gateway") }
    ];
    var kPortalTlsKinds = kTlsKinds.slice(0, 2);
    var kAddressPollMs = 2000;
    var kVerdicts = {
        running: { text: N_("Checking..."), kind: "is-pending", mark: "" },
        answers: { text: N_("Available"), kind: "is-live", mark: "\u2713 " },
        silent: { text: N_("Does not answer"), kind: "is-banned", mark: "\u2715 " },
        stranger: { text: N_("Another server answers"), kind: "is-banned", mark: "\u2715 " }
    };
    var kCovers = [
        { value: "stub", label: N_("Placeholder page") },
        { value: "proxy", label: N_("Another site") },
        { value: "notfound", label: N_("Not found") }
    ];

    var kLogLevels = ["error", "warn", "info", "debug"];
    var kI2pLogLevels = ["none", "error", "warn", "info", "debug"];
    var kServiceKinds = ["server-core", "server-service", "facade", "gateway"];
    var kPrivacyLevels = ["minimal", "middle", "max"];
    var kRestartWaitMs = 10000;
    var kLogWindowWidth = 960;
    var kLogWindowHeight = 600;
    var logWindows = {};
    var kPanelSettings = "#/settings/panel";
    var kSvgNamespace = "http://www.w3.org/2000/svg";
    var kRestartIconPath = "M 20 12 A 8 8 0 1 1 17 5.7 M 15.83 1.88 L 17 5.7 L 13.18 6.88";
    var settingsTab = kSettingsTabs[0].id;
    var settingsItem = "";

    function closeButton(sheet) {
        var close = element("button", "btn btn-quiet", t("Close"));
        close.type = "button";
        close.addEventListener("click", function () { sheet.close(); });
        return close;
    }

    function openSheet(sheet) {
        sheet.addEventListener("close", function () { sheet.remove(); });
        document.body.appendChild(sheet);
        sheet.showModal();
    }

    function openQrSheet(svg) {
        var sheet = element("dialog", "qr-sheet");
        var picture = element("img", "qr-picture");
        picture.alt = t("QR code");
        picture.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(svg);
        sheet.addEventListener("click", function (event) {
            if (event.target === sheet) {
                sheet.close();
            }
        });
        sheet.appendChild(picture);
        sheet.appendChild(closeButton(sheet));
        openSheet(sheet);
        return sheet;
    }

    function openInviteSheet(invite) {
        var sheet = openQrSheet(invite.qr);
        sheet.classList.add("invite-sheet");
        var buttons = element("div", "controls");
        buttons.appendChild(window.bazarishCopy.button(t("Copy"), function () { return invite.link; }));
        buttons.appendChild(sheet.lastChild);
        sheet.appendChild(element("p", "hint", t("Open the link in the app of the account that will manage the server. It works once, for 10 minutes")));
        sheet.appendChild(element("p", "copy", invite.link));
        sheet.appendChild(buttons);
    }

    function showQr(text) {
        api("POST", "/api/qr", { text: text }).then(function (answer) {
            openQrSheet(answer.svg);
        }).catch(function (error) {
            window.alert(error.message);
        });
    }

    function shareButtons(row, text) {
        row.appendChild(window.bazarishCopy.button(t("Copy"), function () { return text; }));
        var qr = element("button", "btn btn-quiet btn-copy", "QR");
        qr.type = "button";
        qr.addEventListener("click", function () { showQr(text); });
        row.appendChild(qr);
    }

    function restartBadge() {
        var badge = element("span", "badge-restart");
        badge.title = t("Takes effect at the next start of the service");
        badge.setAttribute("role", "img");
        badge.setAttribute("aria-label", badge.title);
        var icon = document.createElementNS(kSvgNamespace, "svg");
        icon.setAttribute("viewBox", "0 0 24 24");
        icon.setAttribute("aria-hidden", "true");
        var path = document.createElementNS(kSvgNamespace, "path");
        path.setAttribute("d", kRestartIconPath);
        icon.appendChild(path);
        badge.appendChild(icon);
        return badge;
    }

    function linkedText(className, text, href) {
        var paragraph = element("p", className);
        var open = text.indexOf("[");
        var close = text.indexOf("]", open);
        if (open < 0 || close < 0) {
            throw new Error("a linked text marks its link with brackets: " + text);
        }
        paragraph.appendChild(document.createTextNode(text.slice(0, open)));
        var link = element("a", "item-link", text.slice(open + 1, close));
        link.href = href;
        paragraph.appendChild(link);
        paragraph.appendChild(document.createTextNode(text.slice(close + 1)));
        return paragraph;
    }

    function fieldRow(block, label, value, spec) {
        var options = spec || {};
        var row = controls(block, options.hint);
        row.appendChild(element("span", "control-label", t(label)));
        var input = element("input", "field" + (options.narrow ? " quota-input" : ""));
        input.type = options.type || "text";
        if (options.limit) {
            input.maxLength = options.limit;
        }
        if (options.min !== undefined) {
            input.min = String(options.min);
        }
        if (options.max !== undefined) {
            input.max = String(options.max);
        }
        if (options.placeholder) {
            input.placeholder = t(options.placeholder);
        }
        input.value = value === null || value === undefined ? "" : String(value);
        row.appendChild(input);
        if (options.unit) {
            row.appendChild(element("span", "unit", t(options.unit)));
        }
        if (options.restart) {
            row.appendChild(restartBadge());
        }
        return input;
    }

    function readOnlyRow(block, label, value, hint) {
        var row = controls(block, hint);
        row.appendChild(element("span", "control-label", t(label)));
        var unset = value === null || value === undefined || value === "";
        row.appendChild(element("span", "readonly" + (unset ? " is-unset" : ""),
            unset ? t("not set") : String(value)));
        return row;
    }

    function endpointRow(block, label, endpoint, hint, restart) {
        var value = endpoint || {};
        var row = controls(block, hint);
        row.appendChild(element("span", "control-label", t(label)));
        var host = element("input", "field");
        host.type = "text";
        host.value = value.host || "";
        host.placeholder = "127.0.0.1";
        row.appendChild(host);
        var port = element("input", "field quota-input");
        port.type = "number";
        port.min = String(kMinPort);
        port.max = String(kMaxPort);
        port.value = value.port ? String(value.port) : "";
        row.appendChild(port);
        if (restart) {
            row.appendChild(restartBadge());
        }
        return { host: host, port: port };
    }

    function chipRow(block, label, hint, choices, current, spec) {
        var options = spec || {};
        var row = controls(block, hint);
        if (label) {
            row.appendChild(element("span", "control-label", t(label)));
        }
        var chips = {};
        var picked = current;
        choices.forEach(function (choice) {
            var chip = element("button", "chip" + (choice.value === picked ? " is-on" : ""),
                choice.raw ? choice.label : t(choice.label));
            chip.addEventListener("click", function () {
                picked = choice.value;
                Object.keys(chips).forEach(function (key) {
                    chips[key].className = "chip" + (key === String(picked) ? " is-on" : "");
                });
                if (options.onPick) {
                    options.onPick(picked);
                }
            });
            chips[String(choice.value)] = chip;
            row.appendChild(chip);
        });
        if (options.restart) {
            row.appendChild(restartBadge());
        }
        return function () { return picked; };
    }

    function textareaBlock(block, label, value, placeholder, hint, tall) {
        block.appendChild(element("p", "field-label", t(label)));
        var area = element("textarea", "field" + (tall ? " field-tall" : ""));
        area.value = value || "";
        area.placeholder = t(placeholder);
        controls(block, hint).appendChild(area);
        return area;
    }

    function sameUrl(one, other) {
        return one.replace(/\/+$/, "") === other.replace(/\/+$/, "");
    }

    function linkList(block, links, reseeds) {
        block.appendChild(element("p", "field-label", t("Addresses")));
        var wrap = element("div", "link-list");
        var list = element("div", "link-rows");
        wrap.appendChild(list);
        controls(block, N_("Public portal addresses. Each also serves the reseed.")).appendChild(wrap);
        var rows = [];
        function addRow(address) {
            var row = element("div", "link-row");
            var url = element("input", "field");
            url.type = "text";
            url.placeholder = "https://host:port";
            url.value = address;
            var label = element("label", "link-reseed");
            var reseed = element("input");
            reseed.type = "checkbox";
            reseed.checked = reseeds.some(function (held) { return sameUrl(held, address); });
            label.appendChild(reseed);
            label.appendChild(document.createTextNode(t("Add to reseeds")));
            var drop = element("button", "chip", t("remove"));
            drop.type = "button";
            var entry = { url: url, reseed: reseed, dropped: false };
            function followScheme() {
                var secure = /^https:\/\//.test(url.value.trim());
                reseed.disabled = !secure;
                if (!secure) {
                    reseed.checked = false;
                }
            }
            url.addEventListener("input", followScheme);
            drop.addEventListener("click", function () {
                entry.dropped = true;
                row.remove();
            });
            followScheme();
            row.appendChild(url);
            row.appendChild(label);
            row.appendChild(drop);
            list.appendChild(row);
            rows.push(entry);
        }
        links.forEach(addRow);
        var add = element("button", "chip link-add", t("add address"));
        add.type = "button";
        add.addEventListener("click", function () { addRow(""); });
        wrap.appendChild(add);
        function kept() {
            return rows.filter(function (entry) {
                return !entry.dropped && entry.url.value.trim().length > 0;
            });
        }
        return {
            addresses: function () {
                return kept().map(function (entry) { return entry.url.value.trim(); });
            },
            reseeds: function () {
                var mine = links.concat(kept().map(function (entry) {
                    return entry.url.value.trim();
                }));
                var others = reseeds.filter(function (held) {
                    return !mine.some(function (link) { return sameUrl(link, held); });
                });
                return kept().filter(function (entry) { return entry.reseed.checked; })
                    .map(function (entry) { return entry.url.value.trim(); }).concat(others);
            }
        };
    }

    function linesOf(area) {
        return area.value.split("\n").map(function (line) {
            return line.trim();
        }).filter(function (line) {
            return line.length > 0;
        });
    }

    function saveFooter(form, note, gather) {
        var footer = element("div", "form-footer");
        var save = element("button", "btn", t("Save"));
        footer.appendChild(save);
        footer.appendChild(element("span", "hint", t(note)));
        form.appendChild(footer);
        save.addEventListener("click", function () {
            var call;
            try {
                call = gather();
            } catch (error) {
                footer.appendChild(notice(error.message, "is-error"));
                return;
            }
            if (!call) {
                return;
            }
            save.disabled = true;
            api(call.method, call.path, call.body).then(function (data) {
                if (call.after && call.after(data, footer)) {
                    save.disabled = false;
                    return;
                }
                renderSettings();
            }).catch(function (error) {
                save.disabled = false;
                footer.appendChild(notice(error.message, "is-error"));
            });
        });
        return footer;
    }

    function linkNotices(errors, at) {
        (errors || []).forEach(function (failed) {
            at.appendChild(notice(t("Saved, but the gateways were not linked: %1",
                failed), "is-error"));
        });
        return Boolean(errors && errors.length);
    }

    function serviceQuery(target) {
        return target.service ? "service=" + encodeURIComponent(target.service)
            : "kind=" + encodeURIComponent(target.kind);
    }

    function restartButton(footer, target) {
        var label = target.service || target.kind;
        var button = element("button", "chip", t("restart %1", label));
        button.addEventListener("click", function () {
            button.disabled = true;
            button.textContent = t("restarting %1...", label);
            api("POST", "/api/restart?" + serviceQuery(target))
                .then(function () {
                    window.setTimeout(renderSettings, kRestartWaitMs);
                })
                .catch(function (error) {
                    button.disabled = false;
                    button.textContent = t("restart %1", label);
                    footer.appendChild(notice(error.message, "is-error"));
                });
        });
        footer.appendChild(button);
    }

    function openLogs(target) {
        var name = "bazarish-logs:" + (target.service || target.kind);
        var known = logWindows[name];
        if (known && !known.closed) {
            known.focus();
            return;
        }
        logWindows[name] = window.open("/logs?" + serviceQuery(target), name,
            "popup,width=" + kLogWindowWidth + ",height=" + kLogWindowHeight);
    }

    function i2pLogChips(block, current) {
        return chipRow(block, N_("i2pd log"), N_("libi2pd log"),
            kI2pLogLevels.map(function (name) { return { value: name, label: name, raw: true }; }),
            current || "none");
    }

    function logsSection(form, target) {
        var block = section(form, N_("Logs"));
        var opener = element("a", "block-action", t("[open]"));
        opener.href = "/logs?" + serviceQuery(target);
        opener.addEventListener("click", function (event) {
            event.preventDefault();
            openLogs(target);
        });
        block.firstChild.appendChild(opener);
        return block;
    }

    function uptimeText(seconds) {
        var minutes = Math.floor(seconds / kSecondsPerMinute);
        var hours = Math.floor(seconds / kSecondsPerHour);
        if (seconds >= kSecondsPerDay) {
            return t("%1 d %2 h", Math.floor(seconds / kSecondsPerDay), hours % kHoursPerDay);
        }
        if (seconds >= kSecondsPerHour) {
            return t("%1 h %2 min", hours, minutes % kMinutesPerHour);
        }
        return t("%1 min", minutes);
    }

    function networkText(state) {
        if (!state) {
            return "";
        }
        var text = state.status + (state.testing ? ", " + t("testing") : "");
        return state.error ? text + ", " + state.error : text;
    }

    var kRouterServiceNames = {
        sam: "SAM",
        bob: "BOB",
        i2cp: "I2CP",
        httpproxy: N_("HTTP proxy"),
        socksproxy: N_("SOCKS proxy")
    };

    function routerSection(form, target) {
        var block = section(form, N_("I2P router"));
        api("GET", "/api/service-router?" + serviceQuery(target)).then(function (router) {
            readOnlyRow(block, N_("Ident"), router.ident);
            readOnlyRow(block, N_("Version"), router.version);
            readOnlyRow(block, N_("Uptime"), uptimeText(router.uptimeSeconds));
            readOnlyRow(block, "IPv4", networkText(router.v4));
            readOnlyRow(block, "IPv6", networkText(router.v6));
            readOnlyRow(block, N_("Caps"), router.caps);
            readOnlyRow(block, N_("Transit"), t(router.acceptsTransit ? N_("on") : N_("off")));
            readOnlyRow(block, N_("Floodfill"), t(router.floodfill ? N_("on") : N_("off")));
            router.addresses.forEach(function (address) {
                var at = (address.host || "?") + ":" + address.port;
                readOnlyRow(block, address.transport, address.published ? at : t("%1, not published", at));
            });
            var traffic = router.traffic;
            readOnlyRow(block, N_("Traffic"), t("received %1, sent %2, transit %3",
                humanBytes(traffic.receivedBytes), humanBytes(traffic.sentBytes),
                humanBytes(traffic.transitBytes)));
            readOnlyRow(block, N_("Per second"), t("received %1, sent %2, transit %3",
                humanBytes(traffic.receivedRate), humanBytes(traffic.sentRate),
                humanBytes(traffic.transitRate)));
            readOnlyRow(block, N_("Tunnels"), t("inbound %1, outbound %2, transit %3, built %4%",
                router.tunnels.inbound, router.tunnels.outbound, router.tunnels.transit,
                router.tunnelSuccessPercent));
            readOnlyRow(block, N_("NetDb"), t("routers %1, floodfills %2, lease sets %3",
                router.netDb.routers, router.netDb.floodfills, router.netDb.leaseSets));
            readOnlyRow(block, N_("Transport sessions"),
                "NTCP2 " + router.sessions.ntcp2 + ", SSU2 " + router.sessions.ssu2);
            router.services.forEach(function (service) {
                readOnlyRow(block, kRouterServiceNames[service.name], t("%1:%2, sessions: %3",
                    service.address, service.port, service.sessions.length));
                service.sessions.forEach(function (session) {
                    readOnlyRow(block, session.id, session.host);
                });
            });
        }).catch(function (error) {
            block.appendChild(notice(error.message, "is-error"));
        });
    }

    function frontUrl(spec) {
        var host = spec.name.indexOf(":") >= 0 ? "[" + spec.name + "]" : spec.name;
        return "https://" + host + (spec.port === kHttpsPort ? "" : ":" + spec.port);
    }

    function picker(choices, current) {
        var select = element("select", "field");
        choices.forEach(function (choice) {
            var option = element("option", null, t(choice.label));
            option.value = choice.value;
            option.selected = choice.value === current;
            select.appendChild(option);
        });
        return select;
    }

    function frontSheet(given, portal, label, send) {
        var shown = given || { name: "", port: kHttpsPort, tls: "selfsigned" };
        var sheet = element("dialog", "qr-sheet service-sheet");
        function labelled(title, control) {
            var label = element("label", "service-field");
            label.appendChild(element("span", "field-label", t(title)));
            label.appendChild(control);
            sheet.appendChild(label);
            return label;
        }
        var kinds = portal ? kPortalTlsKinds : kTlsKinds;
        var tls = picker(kinds, shown.tls);
        var tlsHint = element("span", "hint");
        labelled(N_("Certificate"), tls).appendChild(tlsHint);
        var name = element("input", "field");
        name.type = "text";
        name.value = shown.name;
        var nameTitle = labelled(N_("Domain or IP address"), name).firstChild;
        var port = element("input", "field");
        port.type = "number";
        port.min = String(kMinPort);
        port.max = String(kMaxPort);
        port.value = String(shown.port);
        var portField = labelled(N_("Port"), port);
        var cover = picker(kCovers, "stub");
        var proxyTo = element("input", "field");
        proxyTo.type = "text";
        proxyTo.placeholder = "https://example.com/";
        var coverField = null;
        var proxyField = null;
        if (!portal) {
            coverField = labelled(N_("For other visitors"), cover);
            proxyField = labelled(N_("Site to show"), proxyTo);
        }
        function follow() {
            var own = tls.value === "own";
            tlsHint.textContent = t(kinds[tls.selectedIndex].hint);
            nameTitle.textContent = own ? t("Address") : t("Domain or IP address");
            name.placeholder = own ? "https://gateway.example" : "";
            portField.hidden = own;
            if (!portal) {
                coverField.hidden = own;
                proxyField.hidden = own || cover.value !== "proxy";
            }
        }
        tls.addEventListener("change", function () {
            var plain = tls.value === "none";
            if (Number(port.value) === (plain ? kHttpsPort : kHttpPort)) {
                port.value = String(plain ? kHttpPort : kHttpsPort);
            }
            follow();
        });
        cover.addEventListener("change", follow);
        follow();

        function asked() {
            if (tls.value === "own") {
                return { address: name.value.trim() };
            }
            var spec = { name: name.value.trim(), port: Number(port.value), tls: tls.value };
            if (!portal) {
                spec.cover = cover.value;
                if (cover.value === "proxy") {
                    spec.proxyTo = proxyTo.value.trim();
                }
            }
            return spec;
        }

        var said = element("div");
        var footer = element("div", "form-footer");
        footer.appendChild(actionButton(label, "", function (done) {
            send(asked()).then(function () {
                sheet.close();
            }).catch(function (error) {
                said.replaceChildren(notice(error.message, "is-error"));
                done();
            });
        }));
        footer.appendChild(closeButton(sheet));
        sheet.appendChild(said);
        sheet.appendChild(footer);
        openSheet(sheet);
    }

    function addressRow(row, change) {
        var line = element("div", "address-row");
        var head = element("div", "controls");
        head.appendChild(element("span", "address-text", row.address));
        if (row.check) {
            var verdict = kVerdicts[row.check.state];
            var tag = element("span", "tag " + verdict.kind, verdict.mark + t(verdict.text));
            tag.title = row.check.error;
            head.appendChild(tag);
        }
        line.appendChild(head);
        var actions = element("div", "controls");
        shareButtons(actions, row.link);
        var remove = element("button", "btn btn-quiet btn-copy", t("Remove"));
        remove.type = "button";
        remove.addEventListener("click", function () {
            if (window.confirm(t("Remove the address?") + "\n\n"
                + t("%1: devices that use this address lose the gateway", row.address))) {
                change({ remove: row.address });
            }
        });
        actions.appendChild(remove);
        line.appendChild(actions);
        return line;
    }

    function addressRows(block, service) {
        var path = "/api/service-addresses?" + serviceQuery({ service: service });
        var box = element("div", "address-rows");
        block.appendChild(box);
        var shown = null;

        function put(body) {
            return api("PUT", path, body).then(function (answer) {
                draw(answer);
                return answer;
            });
        }
        function failed(error) {
            box.appendChild(notice(error.message, "is-error"));
        }
        function change(body) {
            put(body).catch(failed);
        }
        function check() {
            if (shown.addresses.length > 0) {
                change({ check: true });
            }
        }
        function load() {
            if (shown !== null && !content.contains(box)) {
                return;
            }
            api("GET", path).then(draw).catch(function (error) {
                if (shown === null) {
                    failed(error);
                } else {
                    window.setTimeout(load, kAddressPollMs);
                }
            });
        }
        function draw(listed) {
            var applied = shown === null || shown.pending;
            shown = listed;
            var checking = listed.addresses.some(function (row) {
                return row.check && row.check.state === "running";
            });
            box.replaceChildren();
            listed.addresses.forEach(function (row) {
                box.appendChild(addressRow(row, change));
            });
            box.appendChild(element("p", "hint", listed.pending ? t("Applying...")
                : listed.addresses.length === 0
                    ? t("Devices connect to the gateway at its address. It has none yet")
                    : t("Checked from the server itself: a port closed from outside does not show here")));
            if (listed.error && !listed.pending) {
                box.appendChild(notice(listed.error, "is-error"));
            }
            var row = element("div", "controls");
            var add = element("button", "chip", t("Add address"));
            add.type = "button";
            add.addEventListener("click", function () {
                frontSheet(null, false, N_("Add"), function (asked) {
                    return put({ add: asked }).then(function (answer) {
                        if (!answer.pending) {
                            check();
                        }
                    });
                });
            });
            row.appendChild(add);
            if (listed.addresses.length > 0) {
                var again = element("button", "chip", t("Check"));
                again.type = "button";
                again.disabled = checking || listed.pending;
                again.addEventListener("click", check);
                row.appendChild(again);
            }
            box.appendChild(row);
            if (applied && !listed.pending) {
                check();
            } else if (listed.pending || checking) {
                window.setTimeout(load, kAddressPollMs);
            }
        }
        load();
    }

    function frontRows(block, target, hint) {
        var path = "/api/service-front?" + serviceQuery(target);
        var box = element("div", "front-rows");
        block.appendChild(box);
        var waiting = false;

        function draw(front) {
            if (waiting && !front.pending && !front.error) {
                renderSettings();
                return;
            }
            waiting = Boolean(front.pending);
            box.replaceChildren();
            var row = readOnlyRow(box, N_("Web server"),
                front.pending ? t("Applying...") : front.applied ? frontUrl(front.applied) : "", hint);
            if (front.pending) {
                window.setTimeout(load, kFrontPollMs);
                return;
            }
            var change = element("button", "chip", t("Set up"));
            change.type = "button";
            change.addEventListener("click", function () {
                frontSheet(front.pending || front.applied, true, N_("Apply"), function (asked) {
                    return api("PUT", path, asked).then(draw);
                });
            });
            row.appendChild(change);
            if (front.applied) {
                var remove = element("button", "chip", t("Remove"));
                remove.type = "button";
                remove.addEventListener("click", function () {
                    if (window.confirm(t("Remove the address?") + "\n\n"
                        + t("%1: the portal and the reseed no longer open at this address", frontUrl(front.applied)))) {
                        api("PUT", path, { remove: true }).then(draw).catch(function (error) {
                            box.appendChild(notice(error.message, "is-error"));
                        });
                    }
                });
                row.appendChild(remove);
            }
            if (front.error) {
                box.appendChild(notice(front.error, "is-error"));
            }
        }

        function load() {
            if (waiting && !content.contains(box)) {
                return;
            }
            api("GET", path).then(draw).catch(function (error) {
                box.replaceChildren(notice(error.message, "is-error"));
                if (waiting) {
                    window.setTimeout(load, kFrontPollMs);
                }
            });
        }
        load();
    }

    function portRead(input, what) {
        var port = Number(input.value);
        if (!Number.isInteger(port) || port < kMinPort || port > kMaxPort) {
            throw new Error(t("%1 needs a port between %2 and %3", t(what), kMinPort, kMaxPort));
        }
        return port;
    }

    function renderSettings(wanted, item) {
        var tabs = shownTabs();
        if (wanted && tabs.some(function (tab) { return tab.id === wanted; })) {
            settingsTab = wanted;
            settingsItem = item || "";
        }
        if (!tabs.some(function (tab) { return tab.id === settingsTab; })) {
            settingsTab = tabs[0].id;
            settingsItem = "";
        }
        setHash("#/settings/" + settingsTab
            + (settingsItem ? "/" + encodeURIComponent(settingsItem) : ""));
        present("settings/" + settingsTab + "/" + settingsItem, N_("settings"), drawSettings, tabBar);
    }

    function tabBar() {
        var bar = element("nav", "tabs");
        shownTabs().forEach(function (tab) {
            var button = element("button", "tab" + (tab.id === settingsTab ? " is-on" : ""),
                t(tab.label));
            button.addEventListener("click", function () {
                renderSettings(tab.id);
            });
            bar.appendChild(button);
        });
        return bar;
    }

    function drawSettings() {
        var box = view(N_("settings"));
        box.appendChild(tabBar());
        var form = element("div", "panel-box");
        box.appendChild(form);

        if (settingsTab === "panel") {
            api("GET", "/api/panel").then(function (data) {
                form.innerHTML = "";
                renderPanelTab(form, data);
            }).catch(function (error) {
                form.innerHTML = "";
                form.appendChild(notice(error.message, "is-error"));
            });
            return;
        }

        function fill(path, render) {
            api("GET", path).then(function (data) {
                form.innerHTML = "";
                render(form, data);
            }).catch(function (error) {
                form.innerHTML = "";
                form.appendChild(notice(error.message, "is-error"));
            });
        }

        if (settingsTab === "server") {
            fill("/api/service-settings?kind=server-core", renderServerTab);
            return;
        }
        if (settingsTab === "facades" || settingsTab === "gateways") {
            var facades = settingsTab === "facades";
            if (!settingsItem) {
                fill(facades ? "/api/facades" : "/api/services",
                    facades ? renderFacadeList : renderGatewayList);
                return;
            }
            var name = settingsItem;
            fill("/api/service-settings?service=" + encodeURIComponent(name),
                function (box, data) {
                    (facades ? renderFacadePage : renderGatewayPage)(box, name, data);
                });
            return;
        }

        api("GET", "/api/settings").then(function (data) {
            form.innerHTML = "";
            if (settingsTab === "registration") {
                renderRegistrationTab(form, data);
            } else if (settingsTab === "portal") {
                renderPortalTab(form, data);
            } else if (settingsTab === "addresses") {
                renderAddressesTab(form, data);
            } else {
                renderAccountsTab(form, data);
            }
        }).catch(function (error) {
            form.innerHTML = "";
            form.appendChild(notice(error.message, "is-error"));
        });
    }

    function renderRegistrationTab(form, data) {
        var says;
        var how = section(form, N_("Registration"));
        var moderated = chipRow(how, "",
            N_("Open: accounts are served right after registration. Moderated: you approve"
                + " each one."),
            [{ value: false, label: N_("open") }, { value: true, label: N_("moderated") }],
            Boolean(data.requireApproval),
            { onPick: function (picked) { says.hidden = !picked; } });

        says = section(form, N_("Messages"));
        says.hidden = !data.requireApproval;
        var waiting = textareaBlock(says, N_("While waiting"), data.registrationMessage,
            N_("Contacts for approval"),
            N_("Shown to accounts waiting for approval"));

        var footer = saveFooter(form,
            N_("Applies at once"),
            function () {
                return {
                    method: "PUT", path: "/api/settings",
                    body: {
                        requireApproval: moderated(),
                        registrationMessage: waiting.value.trim()
                    }
                };
            });
        restartButton(footer, { kind: "server-service" });
    }

    function renderPortalTab(form, data) {
        frontRows(section(form, N_("Public address")), { kind: "server-service" },
            N_("The server sets up the web server and the certificate. The address also serves the reseed."));

        var consumer = data.loginConsumer || {};
        var signing = section(form, N_("Sign-in"));
        var name = fieldRow(signing, N_("Name"), consumer.name, {
            limit: kConsumerNameMax, placeholder: N_("The name of this site"),
            hint: N_("Shown in the app before signing in to the portal")
        });
        var addresses = (consumer.place || []).slice();
        (data.portalLinks || []).forEach(function (link) {
            if (!addresses.some(function (held) { return sameUrl(held, link); })) {
                addresses.push(link);
            }
        });
        var links = linkList(signing, addresses, data.reseeds || []);
        var role = fieldRow(signing, N_("Role"), consumer.role, {
            limit: kConsumerRoleMax, placeholder: N_("Account owner")
        });

        var reach = section(form, N_("Socket"));
        var listen = endpointRow(reach, N_("Listens on"), data.portalListen, "", true);

        var footer = saveFooter(form,
            N_("Applies now. Sockets change after a restart."),
            function () {
                var signer = {
                    name: name.value.trim(), place: links.addresses(), role: role.value.trim()
                };
                var missing = Object.keys(signer).filter(function (key) {
                    return signer[key].length === 0;
                });
                if (missing.length > 0) {
                    var fields = { name: N_("name"), place: N_("addresses"), role: N_("role") };
                    throw new Error(t("A sign-in challenge needs its %1", t(fields[missing[0]])));
                }
                var body = {
                    loginConsumer: signer,
                    portalLinks: links.addresses(),
                    reseeds: links.reseeds()
                };
                if (listen.host.value.trim() !== "" || listen.port.value.trim() !== "") {
                    body.portalListen = {
                        host: listen.host.value.trim(),
                        port: portRead(listen.port, N_("The portal"))
                    };
                }
                return { method: "PUT", path: "/api/settings", body: body };
            });
        restartButton(footer, { kind: "server-service" });
    }

    function renderAddressesTab(form, data) {
        var talk = logsSection(form, { kind: "server-service" });
        var level = chipRow(talk, N_("Log level"), N_("Applies at once"),
            kLogLevels.map(function (name) { return { value: name, label: name, raw: true }; }),
            data.logLevel || "info");

        var reach = section(form, N_("Connecting to the server"));
        var reported = data.facades || [];
        if (reported.length === 0) {
            readOnlyRow(reach, N_("Facades"), "");
        }
        reported.forEach(function (address, index) {
            readOnlyRow(reach, index === 0 ? N_("Facades") : "", address);
        });
        reach.appendChild(linkedText("hint", t("Appear in the list on their own and are set up in [the Panel]"),
            kPanelSettings));
        var reseeds = textareaBlock(reach, N_("Reseeds"), (data.reseeds || []).join("\n"),
            "https://host:port/<base path>",
            N_("One per line. Clients without an I2P router start from these."),
            true);
        var descriptorRow = readOnlyRow(reach, N_("Descriptor"), data.descriptor,
            N_("Used to connect clients"));
        if (data.descriptor) {
            shareButtons(descriptorRow, data.descriptor);
        }

        var wiring = section(form, N_("Server service"));
        var listen = endpointRow(wiring, "API", data.listen,
            N_("Facades and the messaging server connect here. Not public."),
            true);
        var messaging = endpointRow(wiring, N_("Messaging server"), data.messaging,
            N_("The server-core this server service works with"),
            true);

        var footer = saveFooter(form,
            N_("Applies now. Sockets change after a restart."),
            function () {
                var reseedList = linesOf(reseeds);
                var wrongReseed = reseedList.filter(isI2pUrl);
                if (wrongReseed.length > 0) {
                    throw new Error(t("A reseed cannot be a .b32.i2p address: %1", wrongReseed[0]));
                }
                return {
                    method: "PUT", path: "/api/settings",
                    body: {
                        reseeds: reseedList,
                        listen: {
                            host: listen.host.value.trim(),
                            port: portRead(listen.port, N_("The API listener"))
                        },
                        messaging: {
                            host: messaging.host.value.trim(),
                            port: portRead(messaging.port, N_("The messaging server"))
                        },
                        logLevel: level()
                    }
                };
            });
        restartButton(footer, { kind: "server-service" });
    }

    function renderAccountsTab(form, data) {
        var totals = element("ul", "facts");
        totals.appendChild(fact(N_("accounts"), String(data.accounts)));
        totals.appendChild(fact(N_("allocated by quota"), humanBytes(data.allocatedBytes)));
        totals.appendChild(fact(N_("on disk"), data.diskUsedBytes === null
            ? t("unknown (%1)", data.diskError)
            : humanBytes(data.diskUsedBytes)));
        form.appendChild(totals);

        var accounts = section(form, N_("New accounts"));
        var quota = fieldRow(accounts, N_("Storage"),
            Math.round(data.defaultQuotaBytes / kBytesPerMiB), {
                type: "number", narrow: true, min: kMinQuotaMiB, max: kMaxQuotaMiB, unit: N_("MiB"),
                hint: N_("Mailbox size for new accounts")
            });
        var ttl = fieldRow(accounts, N_("Delete when idle for"), data.idleDeleteDays, {
            type: "number", narrow: true, min: 0, unit: N_("days (0: forever)"),
            hint: N_("Accounts inactive this long are deleted")
        });

        saveFooter(form,
            N_("Applies at once"),
            function () {
                var megabytes = Number(quota.value);
                if (!Number.isFinite(megabytes) || megabytes < kMinQuotaMiB
                    || megabytes > kMaxQuotaMiB) {
                    throw new Error(t("Storage is a whole number of MiB"));
                }
                return {
                    method: "PUT", path: "/api/settings",
                    body: {
                        defaultQuotaBytes: Math.round(megabytes) * kBytesPerMiB,
                        idleDeleteDays: Math.max(0, Math.round(Number(ttl.value) || 0))
                    }
                };
            });
    }

    function renderServerTab(form, data) {
        var talk = logsSection(form, { kind: "server-core" });
        var level = chipRow(talk, N_("Log level"), N_("Applies at once"),
            kLogLevels.map(function (name) { return { value: name, label: name, raw: true }; }),
            data.logLevel || "info");
        var i2pLogLevel = i2pLogChips(talk, data.i2pLogLevel);

        var i2p = section(form, N_("I2P"));
        var privacy = chipRow(i2p, N_("Privacy"),
            N_("Tunnel length: minimal is one, max is three"),
            kPrivacyLevels.map(function (name) { return { value: name, label: name, raw: true }; }),
            data.i2pPrivacy || "max", { restart: true });

        var wiring = section(form, N_("Connections"));
        var listen = endpointRow(wiring, N_("Listens on"), data.listen,
            N_("The facade and the server service connect here. Not public."), true);
        var gatewaysAt = endpointRow(wiring, N_("Gateway socket"), data.gatewayListen,
            N_("Gateways connect here without I2P. Not public."), true);
        var node = fieldRow(wiring, N_("Server service"), data.serverService, {
            placeholder: "https://127.0.0.1:8421", restart: true
        });
        readOnlyRow(wiring, N_("Fingerprint"), data.fingerprint);
        readOnlyRow(wiring, N_("State"), data.stateDirectory);
        readOnlyRow(wiring, N_("Version"), data.version);

        routerSection(form, { kind: "server-core" });

        var footer = saveFooter(form,
            N_("Logging applies now, the rest after a restart"),
            function () {
                var body = {
                    logLevel: level(),
                    i2pLogLevel: i2pLogLevel(),
                    i2pPrivacy: privacy(),
                    listen: {
                        host: listen.host.value.trim(),
                        port: portRead(listen.port, N_("The messaging server"))
                    },
                    serverService: node.value.trim()
                };
                if (gatewaysAt.host.value.trim() !== "" || gatewaysAt.port.value !== "") {
                    body.gatewayListen = {
                        host: gatewaysAt.host.value.trim(),
                        port: portRead(gatewaysAt.port, N_("The gateways' socket"))
                    };
                }
                return {
                    method: "PUT",
                    path: "/api/service-settings?kind=server-core",
                    body: body,
                    after: function (answer, at) { return linkNotices(answer.gatewayLinkErrors, at); }
                };
            });
        restartButton(footer, { kind: "server-core" });
    }

    function itemHead(form, tab, label, name) {
        var back = element("a", "item-link item-back", t(label));
        back.href = "#/settings/" + tab;
        form.appendChild(back);
        form.appendChild(element("h2", "item-title", name));
    }

    function itemRow(list, name, href, value, tags) {
        var row = element("li");
        var link = element("a", "fact-label item-link", name);
        link.href = href;
        row.appendChild(link);
        var side = element("span", "fact-value");
        side.appendChild(element("b", null, value));
        tags.forEach(function (tag) {
            side.appendChild(element("span", "tag" + (tag.kind ? " " + tag.kind : ""), t(tag.text)));
        });
        row.appendChild(side);
        list.appendChild(row);
    }

    function renderFacadeList(form, data) {
        if (data.descriptorError) {
            form.appendChild(notice(t("The descriptor could not be read: %1", data.descriptorError),
                "is-error"));
        }
        if (!data.facades.length) {
            form.appendChild(linkedText("muted",
                t("No facades yet. Add them in [the Panel]"), kPanelSettings));
            return;
        }
        var list = element("ul", "facts");
        data.facades.forEach(function (facade) {
            var tags = facade.error ? [{ text: N_("down"), kind: "is-pending" }]
                : [facade.inDescriptor ? { text: N_("up"), kind: "is-approved" }
                    : { text: N_("not in the descriptor"), kind: "is-pending" }];
            itemRow(list, facade.name, "#/settings/facades/" + encodeURIComponent(facade.name),
                facade.error || facade.address, tags);
        });
        form.appendChild(list);
    }

    function renderFacadePage(form, name, data) {
        itemHead(form, "facades", N_("all facades"), name);
        var talk = logsSection(form, { service: name });
        var level = chipRow(talk, N_("Log level"), N_("Applies at once"),
            kLogLevels.map(function (level) { return { value: level, label: level, raw: true }; }),
            data.logLevel || "info");
        var i2pLogLevel = i2pLogChips(talk, data.i2pLogLevel);

        var address = section(form, N_("Address"));
        var shown = readOnlyRow(address, "I2P", data.address);
        var said = element("div");
        address.appendChild(said);
        controls(address, N_("Replaces the facade key. Clients with only the old address lose the server"
            + " until they get the new link.")).appendChild(actionButton(N_("New address"), "btn-danger",
            function (done) {
            if (!window.confirm(t("Give %1 a new address? Clients with only the old address lose the server until they get the new link.", name))) {
                done();
                return;
            }
            api("POST", "/api/facade/new-address?service=" + encodeURIComponent(name))
                .then(function (answer) {
                    shown.lastChild.textContent = answer.address;
                    said.innerHTML = "";
                    said.appendChild(notice(answer.descriptorError
                        ? t("The descriptor was not changed: %1", answer.descriptorError)
                        : t("The descriptor carries the new address"),
                        answer.descriptorError ? "is-error" : ""));
                    answer.gateways.forEach(function (gateway) {
                        if (gateway.error) {
                            said.appendChild(notice(t("Gateway %1 was not reached: %2",
                                gateway.name, gateway.error), "is-error"));
                        } else if (gateway.changed) {
                            said.appendChild(notice(t("Gateway %1 routes the new address directly",
                                gateway.name)));
                        }
                    });
                    done();
                }).catch(function (error) {
                    said.innerHTML = "";
                    said.appendChild(notice(error.message, "is-error"));
                    done();
                });
        }));

        var sockets = section(form, N_("Sockets"));
        var listen = endpointRow(sockets, "API", data.listen,
            N_("Not public"), true);
        var ops = endpointRow(sockets, N_("Operator"), data.opsListen,
            N_("This panel connects here. Not public."), true);
        var direct = endpointRow(sockets, N_("Direct"), data.directListen,
            N_("For gateways with a route to this facade, over TLS. Empty: off."), true);

        var backends = section(form, N_("Backends"));
        var messaging = endpointRow(backends, N_("Messaging server"), data.messaging, "", true);
        var serverService = endpointRow(backends, N_("Server service"), data.serverService, "", true);

        var i2p = section(form, N_("I2P"));
        var privacy = chipRow(i2p, N_("Privacy"),
            N_("Tunnel length: minimal is one, max is three"),
            kPrivacyLevels.map(function (level) { return { value: level, label: level, raw: true }; }),
            data.i2pPrivacy || "max", { restart: true });
        var tunnels = fieldRow(i2p, N_("Tunnels"), data.i2pTunnelQuantity, {
            type: "number", narrow: true, min: 1, max: data.i2pTunnelQuantityMax,
            unit: t("of %1", data.i2pTunnelQuantityMax), restart: true
        });

        var facts = section(form, N_("About"));
        readOnlyRow(facts, N_("State"), data.stateDirectory);
        readOnlyRow(facts, N_("Version"), data.version);
        routerSection(form, { service: name });

        var footer = saveFooter(form,
            N_("Logging applies now, the rest after a restart"),
            function () {
                var request = {
                    method: "PUT",
                    path: "/api/service-settings?service=" + encodeURIComponent(name),
                    after: function (answer, at) { return linkNotices(answer.gatewayLinkErrors, at); },
                    body: {
                        logLevel: level(),
                        listen: {
                            host: listen.host.value.trim(),
                            port: portRead(listen.port, N_("The API listener"))
                        },
                        opsListen: {
                            host: ops.host.value.trim(),
                            port: portRead(ops.port, N_("The operator listener"))
                        },
                        messaging: {
                            host: messaging.host.value.trim(),
                            port: portRead(messaging.port, N_("The messaging server"))
                        },
                        serverService: {
                            host: serverService.host.value.trim(),
                            port: portRead(serverService.port, N_("The server service"))
                        },
                        i2pLogLevel: i2pLogLevel(),
                        i2pPrivacy: privacy(),
                        i2pTunnelQuantity: Math.round(Number(tunnels.value) || 0)
                    }
                };
                if (direct.host.value.trim() !== "" || direct.port.value !== "") {
                    request.body.directListen = {
                        host: direct.host.value.trim(),
                        port: portRead(direct.port, N_("The direct listener"))
                    };
                }
                return request;
            });
        restartButton(footer, { service: name });
    }

    function renderGatewayList(form, data) {
        var mine = data.services.filter(function (service) {
            return service.kind === "gateway";
        });
        if (!mine.length) {
            form.appendChild(linkedText("muted",
                t("No gateways yet. Add them in [the Panel]"), kPanelSettings));
            return;
        }
        var list = element("ul", "facts");
        mine.forEach(function (gateway) {
            itemRow(list, gateway.name, "#/settings/gateways/" + encodeURIComponent(gateway.name),
                gateway.up ? t("sessions: %1, destinations: %2", humanCount(gateway.sessions),
                    humanCount(gateway.destinations))
                    : (gateway.error || t("no answer")),
                [gateway.up ? { text: N_("up"), kind: "is-approved" }
                    : { text: N_("down"), kind: "is-pending" }]);
        });
        form.appendChild(list);
    }

    function renderGatewayPage(form, name, data) {
        itemHead(form, "gateways", N_("all gateways"), name);
        var talk = logsSection(form, { service: name });
        var level = chipRow(talk, N_("Log level"), N_("Applies at once"),
            kLogLevels.map(function (level) { return { value: level, label: level, raw: true }; }),
            data.logLevel || "info");
        var i2pLogLevel = i2pLogChips(talk, data.i2pLogLevel);

        var tunnels = section(form, N_("Tunnels"));
        var privacy = chipRow(tunnels, N_("Privacy"), t("Tunnel length: minimal is one, max is three. Calls always use %1.",
            data.callPrivacy),
            kPrivacyLevels.map(function (level) { return { value: level, label: level, raw: true }; }),
            data.i2pPrivacy || "minimal", { restart: true });

        var pools = section(form, N_("Warm pools"));
        var streamPool = fieldRow(pools, N_("Streams"), data.streamPool, {
            type: "number", narrow: true, min: 0, max: data.poolMax,
            restart: true,
            hint: N_("Built in advance for connections, lookups and files. 0 builds them on demand.")
        });
        var callPool = fieldRow(pools, N_("Calls"), data.callPool, {
            type: "number", narrow: true, min: 0, max: data.poolMax,
            restart: true,
            hint: N_("Built in advance for calls")
        });
        var watchPool = fieldRow(pools, N_("Watching"), data.watchPool, {
            type: "number", narrow: true, min: 0, max: data.poolMax,
            restart: true,
            hint: N_("Built in advance for online status")
        });
        var torrentPool = fieldRow(pools, N_("Torrents"), data.torrentPool, {
            type: "number", narrow: true, min: 0, max: data.poolMax,
            restart: true,
            hint: N_("Built in advance for file transfers")
        });

        var routes = section(form, N_("Routes without I2P"));
        readOnlyRow(routes, N_("Server"),
            data.server ? data.server.host + ":" + data.server.port : "");
        if (!data.direct.length) {
            readOnlyRow(routes, N_("Facades"), "");
        }
        data.direct.forEach(function (route, index) {
            readOnlyRow(routes, index === 0 ? N_("Facades") : "",
                route.dest + " -> " + route.host + ":" + route.port);
        });

        addressRows(section(form, N_("Addresses")), name);

        var facts = section(form, N_("About"));
        readOnlyRow(facts, N_("State"), data.stateDirectory);
        readOnlyRow(facts, N_("Version"), data.version);
        routerSection(form, { service: name });

        function count(input, what, low, high) {
            var value = Number(input.value);
            if (!Number.isInteger(value) || value < low || value > high) {
                throw new Error(t("%1 is a whole number from %2 to %3", t(what), low, high));
            }
            return value;
        }

        var footer = saveFooter(form, N_("Logging applies now, the rest after a restart"),
            function () {
                return {
                    method: "PUT",
                    path: "/api/service-settings?service=" + encodeURIComponent(name),
                    body: {
                        logLevel: level(),
                        i2pLogLevel: i2pLogLevel(),
                        i2pPrivacy: privacy(),
                        streamPool: count(streamPool, N_("The stream pool"), 0, data.poolMax),
                        callPool: count(callPool, N_("The call pool"), 0, data.poolMax),
                        watchPool: count(watchPool, N_("The watch pool"), 0, data.poolMax),
                        torrentPool: count(torrentPool, N_("The torrent pool"), 0, data.poolMax)
                    }
                };
            });
        restartButton(footer, { service: name });
    }

    function renderPanelTab(form, data) {
        var who = section(form, N_("Access"));
        var admins = textareaBlock(who, N_("Administrators"), (data.admins || []).join("\n"),
            N_("52-character fingerprint"),
            N_("One fingerprint per line. The last one cannot be removed."));
        controls(who).appendChild(actionButton(N_("Invite an administrator"), "btn-quiet", function (done) {
            api("POST", "/api/admin/invite", {}).then(function (invite) {
                done();
                openInviteSheet(invite);
            }).catch(function (error) {
                done();
                who.appendChild(notice(error.message, "is-error"));
            });
        }));

        var consumer = data.consumer || {};
        var signing = section(form, N_("Sign-in"));
        var name = fieldRow(signing, N_("Name"), consumer.name, {
            limit: kConsumerNameMax, placeholder: N_("Bazarish admin panel"),
            hint: N_("Shown in the app before you sign in here")
        });
        var places = textareaBlock(signing, N_("Addresses"), (consumer.place || []).join("\n"),
            "http://host:port",
            N_("Panel addresses, one per line"));
        var role = fieldRow(signing, N_("Role"), consumer.role, {
            limit: kConsumerRoleMax, placeholder: N_("Administrator")
        });

        var serviceBlock = section(form, N_("Services this panel manages"));
        var rows = [];
        function serviceRow(service) {
            var wrap = element("div", "service");
            var row = element("div", "service-row");
            var summary = element("span", "service-summary");
            row.appendChild(summary);
            var edit = element("button", "chip", t("edit"));
            edit.type = "button";
            row.appendChild(edit);
            var drop = element("button", "chip", t("remove"));
            row.appendChild(drop);
            wrap.appendChild(row);

            var sheet = element("dialog", "qr-sheet service-sheet");
            function labelled(title, control) {
                var label = element("label", "service-field");
                label.appendChild(element("span", "field-label", t(title)));
                label.appendChild(control);
                sheet.appendChild(label);
            }
            var name = element("input", "field");
            name.type = "text";
            name.placeholder = "core";
            name.value = service ? service.name : "";
            labelled(N_("Name"), name);
            var kind = element("select", "field");
            kServiceKinds.forEach(function (known) {
                var option = document.createElement("option");
                option.value = known;
                option.textContent = known;
                if (service && service.kind === known) {
                    option.selected = true;
                }
                kind.appendChild(option);
            });
            labelled(N_("Kind"), kind);
            var url = element("input", "field");
            url.type = "text";
            url.placeholder = "https://127.0.0.1:8428";
            url.value = service ? service.url : "";
            labelled(N_("Address"), url);
            var pin = element("input", "field");
            pin.type = "text";
            pin.placeholder = t("TLS pin from the service's log");
            pin.value = service ? (service.pin || "") : "";
            labelled(N_("TLS pin"), pin);
            var close = element("button", "btn btn-quiet", t("Close"));
            close.type = "button";
            sheet.appendChild(close);
            wrap.appendChild(sheet);

            function describe() {
                var label = name.value.trim();
                summary.textContent = [label, kind.value === label ? "" : kind.value, url.value.trim()]
                    .filter(function (part) { return part; }).join(" · ");
            }
            describe();
            close.addEventListener("click", function () { sheet.close(); });
            sheet.addEventListener("close", describe);
            edit.addEventListener("click", function () { sheet.showModal(); });

            var entry = { name: name, kind: kind, url: url, pin: pin, dropped: false };
            drop.addEventListener("click", function () {
                var named = entry.name.value.trim() || t("this service");
                if (!window.confirm(t("Remove %1 from the panel? It is dropped when the list is"
                    + " saved.", named))) {
                    return;
                }
                entry.dropped = true;
                wrap.remove();
            });
            rows.push(entry);
            return wrap;
        }
        (data.services || []).forEach(function (service) {
            serviceBlock.appendChild(serviceRow(service));
        });
        var addRow = element("div", "controls");
        var add = element("button", "chip", t("add service"));
        add.addEventListener("click", function () {
            var added = serviceRow(null);
            serviceBlock.insertBefore(added, addRow);
            added.querySelector("dialog").showModal();
        });
        addRow.appendChild(add);
        serviceBlock.appendChild(addRow);
        serviceBlock.appendChild(element("p", "hint",
            t("Each service must list this panel's fingerprint as an operator. Clients try"
                + " facades in the listed order.")));

        var where = section(form, N_("Socket"));
        var listen = endpointRow(where, N_("Listens on"), data.listen, "", true);

        var facts = section(form, N_("About"));
        readOnlyRow(facts, N_("Fingerprint"), data.fingerprint);
        readOnlyRow(facts, N_("Config file"), data.configPath);
        readOnlyRow(facts, N_("State"), data.stateDir);
        readOnlyRow(facts, N_("Web files"), data.assetsDir);
        readOnlyRow(facts, N_("Version"), data.version);

        var footer = saveFooter(form,
            N_("Applies now. Sockets change after a restart."),
            function () {
                var list = linesOf(admins);
                if (list.length === 0) {
                    throw new Error(t("A panel needs at least one administrator"));
                }
                var kept = rows.filter(function (entry) {
                    return !entry.dropped;
                });
                var incomplete = kept.filter(function (entry) {
                    return !entry.name.value.trim() || !entry.url.value.trim()
                        || !entry.pin.value.trim();
                });
                if (incomplete.length > 0) {
                    throw new Error(t("A service needs a name, an https URL and a key"));
                }
                var names = {};
                var singles = {};
                kept.forEach(function (entry) {
                    var named = entry.name.value.trim();
                    if (names[named]) {
                        throw new Error(t("Two services are named %1", named));
                    }
                    names[named] = true;
                    if (entry.kind.value === "server-core" || entry.kind.value === "server-service") {
                        if (singles[entry.kind.value]) {
                            throw new Error(t("The panel already has a %1", entry.kind.value));
                        }
                        singles[entry.kind.value] = true;
                    }
                });
                var services = kept.map(function (entry) {
                    return {
                        name: entry.name.value.trim(),
                        kind: entry.kind.value,
                        url: entry.url.value.trim(),
                        pin: entry.pin.value.trim()
                    };
                });
                return {
                    method: "PUT", path: "/api/panel",
                    after: function (answer, at) {
                        refreshKinds().catch(function (error) {
                            at.appendChild(notice(error.message, "is-error"));
                        });
                        answer.descriptorErrors.forEach(function (failed) {
                            at.appendChild(notice(t("Saved, but the descriptor was not"
                                + " updated: %1", failed), "is-error"));
                        });
                        return linkNotices(answer.gatewayLinkErrors, at)
                            || answer.descriptorErrors.length > 0;
                    },
                    body: {
                        admins: list,
                        consumer: {
                            name: name.value.trim(),
                            place: linesOf(places),
                            role: role.value.trim()
                        },
                        listen: {
                            host: listen.host.value.trim(),
                            port: portRead(listen.port, N_("The panel"))
                        },
                        services: services
                    }
                };
            });
        var restart = element("button", "chip", t("restart panel"));
        restart.addEventListener("click", function () {
            restart.disabled = true;
            restart.textContent = t("restarting panel...");
            api("POST", "/api/panel/restart").then(function () {
                window.setTimeout(function () { window.location.reload(); }, kRestartWaitMs);
            }).catch(function (error) {
                restart.disabled = false;
                restart.textContent = t("restart panel");
                footer.appendChild(notice(error.message, "is-error"));
            });
        });
        footer.appendChild(restart);
    }

    var views = { monitoring: renderMonitoring, users: renderUsers, settings: renderSettings };

    var ownHashWrite = false;

    function setHash(value) {
        if (window.location.hash === value) {
            return;
        }
        ownHashWrite = true;
        window.location.hash = value;
    }

    function route() {
        window.clearInterval(pollTimer);
        pollTimer = null;
        if (listedKinds === null) {
            window.bazarishBusy.show(content, "", "", refreshKinds).then(function (known) {
                if (known) {
                    route();
                }
            });
            return;
        }
        var parts = (window.location.hash || "#/monitoring").replace("#/", "").split("/");
        var name = views[parts[0]] && listed(kViewKinds[parts[0]]) ? parts[0] : "monitoring";
        Array.prototype.forEach.call(nav.querySelectorAll("a"), function (link) {
            link.className = link.dataset.view === name ? "is-current" : "";
        });
        views[name](parts[1], parts[2] ? decodeURIComponent(parts[2]) : undefined);
    }

    document.getElementById("languageSlot").appendChild(languagePicker(route));

    window.addEventListener("hashchange", function () {
        if (ownHashWrite) {
            ownHashWrite = false;
            return;
        }
        route();
    });
    route();
})();
