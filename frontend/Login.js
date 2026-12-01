function buildChecks(box) {
    box.innerHTML =
        "<h2>Requirements (must pass)</h2><ul class='reqList'></ul>" +
        "<h2>Policy (recommended)</h2><ul class='polList'></ul>" +
        "<p class='strength'></p>";
    const reqUl = box.querySelector(".reqList");
    const polUl = box.querySelector(".polList");
    const strength = box.querySelector(".strength");

    const makeItems = (ul, rules) => rules.map((rule) => {
        const li = document.createElement("li");
        li.textContent = rule.text;
        ul.append(li);
        return li;
    });
    const reqItems = makeItems(reqUl, REQUIRED);
    const polItems = makeItems(polUl, POLICY);

    return function update(p, u, c) {
        let reqPassed = 0;
        let polPassed = 0;
        REQUIRED.forEach((rule, i) => {
            const ok = rule.test(p, u, c);
            if (ok) reqPassed++;
            reqItems[i].dataset.state = p === "" ? "idle" : ok ? "pass" : "fail";
        });
        POLICY.forEach((rule, i) => {
            const ok = rule.test(p, u, c);
            if (ok) polPassed++;
            polItems[i].dataset.state = p === "" ? "idle" : ok ? "pass" : "fail";
        });

        if (p === "") {
            strength.textContent = "";
        } else if (reqPassed < REQUIRED.length) {
            strength.textContent = "Strength: not accepted yet";
        } else if (polPassed === POLICY.length) {
            strength.textContent = "Strength: Strong";
        } else if (polPassed >= POLICY.length - 2) {
            strength.textContent = "Strength: Good";
        } else {
            strength.textContent = "Strength: Fair";
        }
        return reqPassed === REQUIRED.length;
    };
}


const $ = (id) => document.getElementById(id);

async function api(path, body) {
    const res = await fetch("/api/" + path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body || {})
    });
    return res.json();
}

const message = $("message");
const views = ["login", "signup", "forgot", "welcome"];
const steps = ["fgOptions", "fgAsk", "fgReset"];
let flash = null;
let method = "";
let resetName = "";
let resetEmail = "";

function say(text, ok) {
    message.textContent = text;
    message.className = text ? (ok ? "ok" : "error") : "";
}

function go(view, text) {
    flash = text ? { text: text, ok: true } : null;
    location.hash = view;
}

function step(name) {
    for (const id of steps) $(id).classList.toggle("hidden", id !== name);
}

const suChecks = buildChecks($("suChecks"));
const termsItem = document.createElement("li");
termsItem.textContent = "Accept the terms and conditions";
$("suChecks").querySelector(".reqList").append(termsItem);
const rsChecks = buildChecks($("rsChecks"));
for (const q of QUESTIONS) $("suQuestion").add(new Option(q, q));

function updateSignup() {
    const u = $("suUser").value.trim();
    const passOk = suChecks($("suPass").value, u, $("suConfirm").value);
    const emailOk = /^\S+@\S+\.\S+$/.test($("suEmail").value.trim());
    const accepted = $("suTerms").checked;

    termsItem.dataset.state = accepted ? "pass" : ($("suPass").value === "" ? "idle" : "fail");
    $("suButton").disabled = !(passOk && accepted && USER_RE.test(u) && emailOk && $("suAnswer").value.trim());
}

function updateReset() {
    $("rsButton").disabled = !rsChecks($("rsPass").value, resetName, $("rsConfirm").value);
}

async function show() {
    let view = location.hash.slice(1);
    if (!views.includes(view)) view = "login";
    let me = {};
    if (view === "welcome") {
        me = await (await fetch("/api/me")).json();
        if (!me.name) view = "login";
    }
    for (const id of views) $(id).classList.toggle("hidden", id !== view);
    for (const form of document.querySelectorAll("form")) form.reset();
    for (const field of document.querySelectorAll("[data-pw]")) field.type = "password";
    for (const eye of document.querySelectorAll(".eye")) eye.classList.remove("on");
    step("fgOptions");
    updateSignup();
    updateReset();
    if (me.name) $("welcomeText").textContent = "Welcome, " + me.name + ". You are logged in.";
    say(flash ? flash.text : "", flash ? flash.ok : false);
    flash = null;
}

$("signupForm").addEventListener("input", updateSignup);
$("resetForm").addEventListener("input", updateReset);

$("signupForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    const res = await api("signup", {
        username: $("suUser").value, email: $("suEmail").value, password: $("suPass").value,
        question: $("suQuestion").value, answer: $("suAnswer").value,
        terms: $("suTerms").checked
    });
    if (res.ok) go("login", res.message); else say(res.message);
});

$("loginForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    const res = await api("login", { username: $("loginUser").value, password: $("loginPass").value });
    if (res.ok) return go("welcome");
    say(res.message);
    $("loginPass").value = "";
});

$("logoutButton").addEventListener("click", async () => {
    await api("logout");
    go("login", "You are logged out.");
});

for (const button of document.querySelectorAll("[data-method]")) {
    button.addEventListener("click", () => {
        method = button.dataset.method;
        $("askTitle").textContent = method === "email" ? "Email code" : "Security question";
        step("fgAsk");
        say("");
    });
}

$("askForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    resetName = $("fgUser").value.trim().toLowerCase();
    resetEmail = $("fgEmail").value.trim().toLowerCase();
    const body = { username: resetName, email: resetEmail };

    if (method === "email") {
        const res = await api("forgot/email", body);
        $("proofLabel").textContent = "Code from your email";
        say(res.message, true);
    } else {
        const res = await api("forgot/question", body);
        $("proofLabel").textContent = res.question;
        say("Answer your security question to continue.", true);
    }
    step("fgReset");
    updateReset();
});

$("resetForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    const res = await api("reset", {
        username: resetName, email: resetEmail, method: method,
        proof: $("rsProof").value, password: $("rsPass").value
    });
    if (res.ok) go("login", res.message); else say(res.message);
});

for (const input of document.querySelectorAll("[data-pw]")) {
    const wrap = document.createElement("div");
    wrap.className = "pw";
    input.before(wrap);
    wrap.append(input);

    const eye = document.createElement("button");
    eye.type = "button";
    eye.className = "eye";
    eye.setAttribute("aria-label", "Show password");
    eye.addEventListener("click", () => {
        const show = input.type === "password";
        input.type = show ? "text" : "password";
        eye.classList.toggle("on", show);
        eye.setAttribute("aria-label", show ? "Hide password" : "Show password");
    });
    wrap.append(eye);
}

for (const button of document.querySelectorAll("[data-go]")) {
    button.addEventListener("click", () => { location.hash = button.dataset.go; });
}
for (const button of document.querySelectorAll("[data-step]")) {
    button.addEventListener("click", () => { step(button.dataset.step); say(""); });
}

window.addEventListener("hashchange", show);
show();
