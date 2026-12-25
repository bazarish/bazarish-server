// Bazarish project (c) 2026
"use strict";

window.bazarishBusy = (() => {
    const kShowAfterMs = 300;
    const kShowAtLeastMs = 500;
    const kBones = 4;
    const kept = new Map();
    let running = 0;
    let loading = 0;
    let turn = 0;
    let lost = null;
    let answeredAt = 0;
    let shown = {key: null, page: null};
    let pressed = null;

    const line = document.createElement("div");
    line.className = "busy-line";
    line.hidden = true;
    line.append(document.createElement("i"));
    document.body.append(line);
    let lineTimer = 0;

    const strip = document.createElement("div");
    strip.className = "busy-notice";
    strip.setAttribute("role", "status");
    strip.hidden = true;
    document.body.append(strip);

    document.addEventListener("click", (event) => {
        pressed = event.target.closest("button");
        window.setTimeout(() => { pressed = null; }, 0);
    }, true);

    function turnLine() {
        const wanted = running > 0;
        window.clearTimeout(lineTimer);
        if (wanted === !line.hidden) {
            return;
        }
        lineTimer = window.setTimeout(() => { line.hidden = running === 0; },
            wanted ? kShowAfterMs : kShowAtLeastMs);
    }

    function mark(button, on) {
        const held = Number(button.dataset.working || 0) + (on ? 1 : -1);
        button.dataset.working = String(held);
        button.classList.toggle("is-working", held > 0);
    }

    async function track(method, work) {
        const reading = method === "GET";
        const button = reading ? null : pressed;
        running += 1;
        loading += reading ? 1 : 0;
        if (button) {
            mark(button, true);
        }
        turnLine();
        try {
            const answer = await work;
            if (reading) {
                answeredAt = Date.now();
            }
            return answer;
        } catch (error) {
            if (reading && error instanceof TypeError) {
                lost = new Error(t("The server does not answer"));
                throw lost;
            }
            throw error;
        } finally {
            running -= 1;
            loading -= reading ? 1 : 0;
            if (button) {
                mark(button, false);
            }
            turnLine();
        }
    }

    async function settled() {
        for (let calm = 0; calm < 2; calm = loading === 0 ? calm + 1 : 0) {
            await new Promise((resume) => { window.setTimeout(resume, 0); });
        }
    }

    function bones(title, head) {
        const page = document.createElement("div");
        const view = document.createElement("section");
        view.className = "view";
        if (title !== null) {
            const name = document.createElement("h1");
            name.className = "view-title";
            const [text, crumbs] = [].concat(title);
            if (crumbs) {
                const small = document.createElement("span");
                small.className = "crumbs";
                small.textContent = crumbs;
                name.append(small);
            }
            name.append(text || "\u00a0");
            view.append(name);
        }
        if (head) {
            view.append(head());
        }
        for (let i = 0; i < kBones; ++i) {
            const box = document.createElement("div");
            box.className = "bone-box";
            box.append(document.createElement("i"), document.createElement("i"));
            view.append(box);
        }
        page.append(view);
        return page;
    }

    function clear() {
        strip.hidden = true;
        strip.replaceChildren();
    }

    function tell(text, again) {
        const words = document.createElement("span");
        words.textContent = text + (answeredAt > 0
            ? "\n" + t("Data as of %1", new Date(answeredAt).toLocaleTimeString([], {timeStyle: "short"})) : "");
        const retry = document.createElement("button");
        retry.type = "button";
        retry.className = "btn btn-quiet";
        retry.textContent = t("Retry");
        retry.onclick = again;
        strip.replaceChildren(words, retry);
        strip.hidden = false;
    }

    async function show(place, key, title, build, head) {
        const mine = ++turn;
        const again = () => show(place, key, title, build, head);
        clear();
        lost = null;
        const stand = shown.key === key && shown.page ? shown.page : kept.get(key) || bones(title, head);
        if (stand !== shown.page) {
            stand.inert = true;
        }
        const page = document.createElement("div");
        page.hidden = true;
        place.replaceChildren(page, stand);
        shown = {key, page: stand};
        try {
            await build(page);
            await settled();
        } catch (error) {
            lost = error;
        }
        if (mine !== turn) {
            return false;
        }
        if (lost) {
            page.remove();
            tell(lost.message, again);
            return false;
        }
        stand.remove();
        page.hidden = false;
        shown = {key, page};
        kept.set(key, page);
        return true;
    }

    return {track, show, tell, clear};
})();
