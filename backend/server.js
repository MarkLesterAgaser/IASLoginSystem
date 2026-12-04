const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const express = require("express");
const { DatabaseSync } = require("node:sqlite");
const Rules = require("../frontend/rules.js");

const MAX_TRIES = 5;     
const LOCK_SECONDS = 60;  
// Demo mode stores and exposes plain passwords only when explicitly enabled.
const DEMO_MODE = process.env.DEMO_MODE == "on";

// Database
const databaseFolder = path.join(__dirname, "..", "database");
fs.mkdirSync(databaseFolder, { recursive: true });

const db = new DatabaseSync(path.join(databaseFolder, "users.db"));
db.exec(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    pass_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    question TEXT NOT NULL,
    answer_hash TEXT NOT NULL,
    fails INTEGER DEFAULT 0,
    locked_until INTEGER DEFAULT 0,
    reset_tries INTEGER DEFAULT 0,
    reset_locked_until INTEGER DEFAULT 0,
    terms_accepted_at INTEGER DEFAULT 0
)`);

const userColumns = db.prepare("PRAGMA table_info(users)").all();
if (!userColumns.some((column) => column.name == "plain_password")) {
    db.exec("ALTER TABLE users ADD COLUMN plain_password TEXT DEFAULT ''");
}

db.exec(`CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY,
    time INTEGER NOT NULL,
    username TEXT NOT NULL,
    result TEXT NOT NULL,
    password_entered TEXT DEFAULT ''
)`);

db.exec(`CREATE TABLE IF NOT EXISTS login_attempts (
    username TEXT PRIMARY KEY,
    fails INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0
)`);





// Functions
function hash(text, salt) {
    return crypto.scryptSync(text, salt, 64).toString("hex");
}

function clean(value) {
    return String(value || "").trim();
}

function fail(res, message, status, extra) {
    res.status(status || 400).json(Object.assign({ ok: false, message: message }, extra || {}));
}

function findUser(username) {
    return db.prepare("SELECT * FROM users WHERE username = ?").get(clean(username).toLowerCase());
}

function secondsLeft(time) {
    return Math.ceil((time - Date.now()) / 1000);
}

function writeLog(username, result, password) {
    db.prepare("INSERT INTO audit_log (time, username, result, password_entered) VALUES (?, ?, ?, ?)")
        .run(Date.now(), clean(username), result, DEMO_MODE ? String(password || "") : "");
}

const sessions = {};

function getSession(req) {
    const cookies = (req.headers.cookie || "").split("; ");
    for (let i = 0; i < cookies.length; i++) {
        if (cookies[i].startsWith("sid=")) {
            const token = cookies[i].slice(4);
            const session = sessions[token];
            if (session != undefined && session.until > Date.now()) {
                return { token: token, username: session.username };
            }
        }
    }
    return null;
}

// Server
const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, "..", "frontend")));
app.get("/", (req, res) => res.redirect("/Login.html"));

// Sign up
app.post("/api/signup", (req, res) => {
    const username = clean(req.body.username).toLowerCase();
    const password = String(req.body.password || "");
    const question = req.body.question;
    const answer = clean(req.body.answer).toLowerCase();

    if (!Rules.USER_RE.test(username)) return fail(res, "Username must be 4 to 20 letters, numbers or underscores.");
    if (!Rules.passwordIsValid(password, username, password)) return fail(res, "The password does not meet every requirement.");
    if (!Rules.QUESTIONS.includes(question) || answer == "") return fail(res, "Pick a security question and answer it.");
    if (findUser(username)) return fail(res, "That username is not available.");
    if (req.body.terms != true) return fail(res, "You must accept the terms and conditions.");

    const salt = crypto.randomBytes(16).toString("hex");
    db.prepare("INSERT INTO users (username, pass_hash, salt, question, answer_hash, terms_accepted_at, plain_password) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .run(username, hash(password, salt), salt, question, hash(answer, salt), Date.now(), DEMO_MODE ? password : "");
    writeLog(username, "Signup", password);
    res.json({ ok: true, message: "Account created. You can log in now." });
});

// Log in
app.post("/api/login", (req, res) => {
    const password = String(req.body.password || "");
    const username = clean(req.body.username).toLowerCase();
    const user = findUser(username);
    const attempt = db.prepare("SELECT fails, locked_until FROM login_attempts WHERE username = ?").get(username);
    const fails = attempt ? attempt.fails : (user ? user.fails : 0);
    const lockedUntil = attempt ? attempt.locked_until : (user ? user.locked_until : 0);

    if (lockedUntil > Date.now()) {
        const retryAfter = secondsLeft(lockedUntil);
        writeLog(username, "Blocked: account locked", password);
        return fail(res, "Too many attempts. Try again in " + retryAfter + " seconds.", 429, { retryAfter: retryAfter });
    }

    if (!user || hash(password, user.salt) != user.pass_hash) {
        let nextFails = fails + 1;
        let nextLockedUntil = 0;
        if (nextFails >= MAX_TRIES) {
            nextLockedUntil = Date.now() + LOCK_SECONDS * 1000;
            nextFails = 0;
        }
        db.prepare(`INSERT INTO login_attempts (username, fails, locked_until) VALUES (?, ?, ?)
            ON CONFLICT(username) DO UPDATE SET fails = excluded.fails, locked_until = excluded.locked_until`)
            .run(username, nextFails, nextLockedUntil);
        if (user) {
            db.prepare("UPDATE users SET fails = ?, locked_until = ? WHERE id = ?").run(nextFails, nextLockedUntil, user.id);
        }
        if (nextLockedUntil > Date.now()) {
            writeLog(username, "Blocked: account locked", password);
            return fail(res, "Too many attempts. Try again in " + LOCK_SECONDS + " seconds.", 429, { retryAfter: LOCK_SECONDS });
        }
        writeLog(username, user ? "Failed: wrong password" : "Failed: unknown user", password);
        return fail(res, "Invalid username or password.", 401);
    }

    db.prepare("DELETE FROM login_attempts WHERE username = ?").run(username);
    db.prepare("UPDATE users SET fails = 0, locked_until = 0 WHERE id = ?").run(user.id);
    writeLog(user.username, "Success", password);
    const token = crypto.randomBytes(32).toString("hex");
    sessions[token] = { username: user.username, until: Date.now() + 15 * 60 * 1000 };
    res.setHeader("Set-Cookie", "sid=" + token + "; HttpOnly; SameSite=Strict; Path=/; Max-Age=900");
    res.json({ ok: true, name: user.username });
});

// WhoAmI
app.get("/api/me", (req, res) => {
    const session = getSession(req);
    if (session) {
        res.json({ name: session.username });
    } else {
        res.json({});
    }
});

// Log out
app.post("/api/logout", (req, res) => {
    const session = getSession(req);
    if (session) delete sessions[session.token];
    res.setHeader("Set-Cookie", "sid=; Max-Age=0; Path=/");
    res.json({ ok: true });
});

// Forgot password
app.post("/api/forgot/question", (req, res) => {
    const user = findUser(req.body.username);
    const fakeQuestion = Rules.QUESTIONS[clean(req.body.username).length % Rules.QUESTIONS.length];
    if (user) {
        res.json({ ok: true, question: user.question });
    } else {
        res.json({ ok: true, question: fakeQuestion });
    }
});

// Forgot password reset
app.post("/api/reset", (req, res) => {
    const user = findUser(req.body.username);
    const answer = clean(req.body.answer).toLowerCase();
    const password = String(req.body.password || "");

    if (!user) return fail(res, "Wrong answer.");

    if (user.reset_locked_until > Date.now()) {
        return fail(res, "Too many wrong tries. Try again in " + secondsLeft(user.reset_locked_until) + " seconds.", 429);
    }

    if (hash(answer, user.salt) != user.answer_hash) {
        let tries = user.reset_tries + 1;
        let lockedUntil = 0;
        if (tries >= MAX_TRIES) {
            lockedUntil = Date.now() + LOCK_SECONDS * 1000;
            tries = 0;
        }
        db.prepare("UPDATE users SET reset_tries = ?, reset_locked_until = ? WHERE id = ?").run(tries, lockedUntil, user.id);
        writeLog(user.username, "Failed: wrong reset answer", answer);
        return fail(res, "Wrong answer.");
    }

    if (!Rules.passwordIsValid(password, user.username, password)) return fail(res, "The password does not meet every requirement.");

    db.prepare("UPDATE users SET pass_hash = ?, plain_password = ?, fails = 0, locked_until = 0, reset_tries = 0, reset_locked_until = 0 WHERE id = ?")
        .run(hash(password, user.salt), DEMO_MODE ? password : "", user.id);
    db.prepare("DELETE FROM login_attempts WHERE username = ?").run(user.username);
    writeLog(user.username, "Password reset", password);
    res.json({ ok: true, message: "Password updated. You can log in now." });
});

// The audit log shows only to logged in users. Users and plain passwords show only in demo mode.
app.get("/api/dbview", (req, res) => {
    if (!getSession(req)) {
        return fail(res, "Please log in first.", 401);
    }
    const logs = db.prepare("SELECT time, username, result, password_entered FROM audit_log ORDER BY id DESC LIMIT 50").all();
    let users = [];
    if (DEMO_MODE) {
        users = db.prepare("SELECT id, username, pass_hash, plain_password, question, fails, locked_until FROM users ORDER BY id").all();
    }
    res.json({ demo: DEMO_MODE, users: users, logs: logs });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log("Open http://localhost:" + PORT));