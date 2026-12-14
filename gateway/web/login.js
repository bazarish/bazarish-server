// Bazarish project (c) 2026
"use strict";

const el = (id) => document.getElementById(id);

let challenge = "";
let claimed = true;

async function start() {
    const state = await (await fetch("/ui/state")).json();
    if (state.signedIn) {
        location.href = "/";
        return;
    }
    challenge = state.challenge;
    claimed = state.claimed;
    el("challenge").textContent = challenge;
    el("unclaimed").hidden = state.claimed;
    el("signNote").hidden = !state.claimed;
    el("title").textContent = state.claimed ? t("Sign in") : t("First sign-in");
    el("signIn").textContent = state.claimed ? t("Sign in") : t("Sign in");
}

el("signIn").onclick = async () => {
    try {
        const headers = {"Content-Type": "application/json"};
        if (!claimed) {
            headers["X-Bazarish-Local"] = el("token").value.trim();
        }
        const answer = await fetch("/ui/login", {
            method: "POST",
            headers,
            body: JSON.stringify({challenge, blob: el("blob").value.trim()}),
        });
        const parsed = await answer.json();
        if (!answer.ok) {
            throw new Error(parsed.error || answer.statusText);
        }
        location.href = "/";
    } catch (error) {
        const reason = document.createElement("span");
        reason.className = "error-text";
        reason.textContent = error.message;
        el("signinError").replaceChildren(reason);
        await start();
    }
};

el("blob").addEventListener("keydown", (event) => {
    if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
        el("signIn").click();
    }
});

el("languageSlot").append(languagePicker(start));
start();
