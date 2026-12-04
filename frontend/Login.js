const pages = ["login", "signup", "forgot", "welcome"];
const forgotSteps = ["fgOptions", "fgAsk", "fgReset"];
let resetName = "";  // the username typed in forgot password
let loginLockUntil = 0;
let loginLockInterval = null;

function byId(id) {
    return document.getElementById(id);
}

async function sendToServer(path, data) {
    const response = await fetch("/api/" + path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(data || {})
    });
    return response.json();
}

// error
function showMessage(text, isGood) {
    const message = byId("message");
    message.textContent = text;
    if (text == "") {
        message.className = "";
    } else if (isGood) {
        message.className = "ok";
    } else {
        message.className = "error";
    }
}

function updateLoginLock() {
    const remaining = Math.ceil((loginLockUntil - Date.now()) / 1000);
    if (remaining <= 0) {
        clearInterval(loginLockInterval);
        loginLockInterval = null;
        loginLockUntil = 0;
        byId("loginUser").disabled = false;
        byId("loginPass").disabled = false;
        byId("loginForm").querySelector("button[type='submit']").disabled = false;
        if (!byId("login").classList.contains("hidden")) {
            showMessage("You can try logging in again.", true);
        }
        return;
    }

    if (!byId("login").classList.contains("hidden")) {
        showMessage("Too many attempts. Try again in " + remaining + " seconds.", false);
    }
}

function lockLogin(seconds) {
    loginLockUntil = Date.now() + seconds * 1000;
    byId("loginUser").disabled = true;
    byId("loginPass").disabled = true;
    byId("loginForm").querySelector("button[type='submit']").disabled = true;
    clearInterval(loginLockInterval);
    updateLoginLock();
    loginLockInterval = setInterval(updateLoginLock, 1000);
}



function showStep(stepId) {
    for (let i = 0; i < forgotSteps.length; i++) {
        if (forgotSteps[i] == stepId) {
            byId(forgotSteps[i]).classList.remove("hidden");
        } else {
            byId(forgotSteps[i]).classList.add("hidden");
        }
    }
}



// Shows one page and hides the others. The text is an optional good message.
function showPage(name, text) {
    for (let i = 0; i < pages.length; i++) {
        if (pages[i] == name) {
            byId(pages[i]).classList.remove("hidden");
        } else {
            byId(pages[i]).classList.add("hidden");
        }
    }

    const forms = document.querySelectorAll("form");
    for (let i = 0; i < forms.length; i++) {
        forms[i].reset();
    }
    const passwordFields = document.querySelectorAll("[data-pw]");
    for (let i = 0; i < passwordFields.length; i++) {
        passwordFields[i].type = "password";
    }
    const eyes = document.querySelectorAll(".eye");
    for (let i = 0; i < eyes.length; i++) {
        eyes[i].classList.remove("on");
    }

    resetName = "";
    showStep("fgOptions");
    updateSignup();
    updateReset();
    showMessage(text || "", true);
    showDatabase();
}

function showWelcome(name) {
    showPage("welcome");
    byId("welcomeText").textContent = "Welcome, " + name + ". You are logged in.";
}

function toggleEye(button) {
    const input = button.previousElementSibling;
    if (input.type == "password") {
        input.type = "text";
        button.classList.add("on");
    } else {
        input.type = "password";
        button.classList.remove("on");
    }
}

// ---------- Database view (demo mode) ----------
function toggleSecret(button) {
    const text = button.previousElementSibling;
    if (button.classList.contains("on")) {
        text.textContent = "********";
        button.classList.remove("on");
    } else {
        text.textContent = text.dataset.value;
        button.classList.add("on");
    }
}

function makeSecretCell(value) {
    const cell = document.createElement("td");
    if (value == "") {
        cell.textContent = "(not stored)";
        return cell;
    }
    const wrap = document.createElement("span");
    wrap.className = "pw secret";

    const text = document.createElement("span");
    text.textContent = "********";
    text.dataset.value = value;

    const eye = document.createElement("button");
    eye.type = "button";
    eye.className = "eye";
    eye.setAttribute("onclick", "toggleSecret(this)");
    eye.setAttribute("aria-label", "Show or hide");

    wrap.append(text);
    wrap.append(eye);
    cell.append(wrap);
    return cell;
}

function makeTable(headings, rows, secretColumns) {
    const table = document.createElement("table");
    const headRow = table.createTHead().insertRow();
    for (let i = 0; i < headings.length; i++) {
        const th = document.createElement("th");
        th.textContent = headings[i];
        headRow.append(th);
    }

    const body = table.createTBody();
    for (let i = 0; i < rows.length; i++) {
        const row = body.insertRow();
        for (let j = 0; j < rows[i].length; j++) {
            if (secretColumns.includes(j)) {
                row.append(makeSecretCell(String(rows[i][j])));
            } else {
                row.insertCell().textContent = rows[i][j];
            }
        }
    }
    return table;
}

async function showDatabase() {
    const panel = byId("dbPanel");
    const onWelcomePage = !byId("welcome").classList.contains("hidden");

    if (!onWelcomePage) {
        panel.classList.add("hidden");
        return;
    }

    const response = await fetch("/api/dbview");
    const data = await response.json();
    if (!data.logs) {
        panel.classList.add("hidden");
        return;
    }

    if (data.demo) {
        byId("dbNote").textContent = "Demo mode is on. Plain passwords are stored and shown. A real site never does this.";
        byId("dbUsersBox").classList.remove("hidden");
    } else {
        byId("dbNote").textContent = "Every signup, login, and reset is recorded here. Passwords stay hashed and are not stored.";
        byId("dbUsersBox").classList.add("hidden");
    }

    const userRows = [];
    for (let i = 0; i < data.users.length; i++) {
        const user = data.users[i];
        let lock = "none";
        if (user.locked_until > Date.now()) {
            lock = "until " + new Date(user.locked_until).toLocaleTimeString();
        }
        userRows.push([user.id, user.username, user.pass_hash.substring(0, 20) + "...",
            user.plain_password, user.question, user.fails, lock]);
    }

    const logRows = [];
    for (let i = 0; i < data.logs.length; i++) {
        const log = data.logs[i];
        logRows.push([new Date(log.time).toLocaleString(), log.username, log.result, log.password_entered]);
    }

    byId("dbUsers").textContent = "";
    byId("dbUsers").append(makeTable(
        ["id", "username", "pass_hash", "plain password", "security question", "fails", "locked"], userRows, [3]));
    byId("dbLogs").textContent = "";
    byId("dbLogs").append(makeTable(
        ["time", "username", "result", "password entered"], logRows, [3]));
    panel.classList.remove("hidden");
}

// ---------- Live checklist ----------
function stateOf(password, passed) {
    if (password == "") return "idle";
    if (passed) return "pass";
    return "fail";
}

function makeListHtml(results, password) {
    let html = "";
    for (let i = 0; i < results.length; i++) {
        html += "<li data-state='" + stateOf(password, results[i].passed) + "'>" + results[i].text + "</li>";
    }
    return html;
}

// Draws both lists. Returns true when every requirement passes.
// termsChecked is only given on the signup page. It adds the terms row.
function updateChecks(box, password, username, confirm, termsChecked) {
    const requirements = checkRequirements(password, username, confirm);
    const policy = checkPolicy(password);

    let requirementsOk = true;
    for (let i = 0; i < requirements.length; i++) {
        if (requirements[i].passed == false) requirementsOk = false;
    }

    let policyPassed = 0;
    for (let i = 0; i < policy.length; i++) {
        if (policy[i].passed) policyPassed++;
    }

    let termsRow = "";
    if (termsChecked != undefined) {
        let state = "pass";
        if (termsChecked == false) state = stateOf(password, false);
        termsRow = "<li data-state='" + state + "'>Accept the terms and conditions</li>";
    }

    let strength = "";
    if (password != "") {
        if (requirementsOk == false) {
            strength = "Strength: not accepted yet";
        } else if (policyPassed == policy.length) {
            strength = "Strength: Strong";
        } else if (policyPassed >= policy.length - 2) {
            strength = "Strength: Good";
        } else {
            strength = "Strength: Fair";
        }
    }

    box.innerHTML =
        "<h2>Requirements (must pass)</h2><ul class='reqList'>" + makeListHtml(requirements, password) + termsRow + "</ul>" +
        "<h2>Policy (recommended)</h2><ul class='polList'>" + makeListHtml(policy, password) + "</ul>" +
        "<p class='strength'>" + strength + "</p>";

    return requirementsOk;
}

function updateSignup() {
    const username = byId("suUser").value.trim();
    const password = byId("suPass").value;
    const confirm = byId("suConfirm").value;
    const termsChecked = byId("suTerms").checked;
    const answered = byId("suAnswer").value.trim() != "";

    const requirementsOk = updateChecks(byId("suChecks"), password, username, confirm, termsChecked);
    byId("suButton").disabled = !(requirementsOk && termsChecked && USER_RE.test(username) && answered);
}

function updateReset() {
    const requirementsOk = updateChecks(byId("rsChecks"), byId("rsPass").value, resetName, byId("rsConfirm").value);
    byId("rsButton").disabled = !requirementsOk;
}

// ---------- Forms ----------
async function signUp(event) {
    event.preventDefault();
    const result = await sendToServer("signup", {
        username: byId("suUser").value,
        password: byId("suPass").value,
        question: byId("suQuestion").value,
        answer: byId("suAnswer").value,
        terms: byId("suTerms").checked
    });
    if (result.ok) {
        showPage("login", result.message);
    } else {
        showMessage(result.message, false);
    }
}

async function logIn(event) {
    event.preventDefault();
    const result = await sendToServer("login", {
        username: byId("loginUser").value,
        password: byId("loginPass").value
    });
    if (result.ok) {
        showWelcome(result.name);
    } else {
        showMessage(result.message, false);
        if (result.retryAfter > 0) lockLogin(result.retryAfter);
        byId("loginPass").value = "";
    }
}

async function logOut() {
    await sendToServer("logout");
    showPage("login", "You are logged out.");
}

async function askQuestion(event) {
    event.preventDefault();
    resetName = byId("fgUser").value.trim().toLowerCase();
    const result = await sendToServer("forgot/question", { username: resetName });
    byId("proofLabel").textContent = result.question;
    showStep("fgReset");
    showMessage("Answer your security question to continue.", true);
    updateReset();
}

async function resetPassword(event) {
    event.preventDefault();
    const result = await sendToServer("reset", {
        username: resetName,
        answer: byId("rsProof").value,
        password: byId("rsPass").value
    });
    if (result.ok) {
        showPage("login", result.message);
    } else {
        showMessage(result.message, false);
    }
}

// ---------- Start ----------
async function start() {
    document.addEventListener("visibilitychange", function () {
        if (document.visibilityState == "visible" && loginLockInterval) updateLoginLock();
    });
    for (let i = 0; i < QUESTIONS.length; i++) {
        byId("suQuestion").add(new Option(QUESTIONS[i], QUESTIONS[i]));
    }
    const response = await fetch("/api/me");
    const data = await response.json();
    if (data.name) {
        showWelcome(data.name);
    } else {
        showPage("login");
    }
}

start();