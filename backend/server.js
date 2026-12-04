const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const express = require("express");
const { DatabaseSync } = require("node:sqlite");
const Rules = require("../frontend/rules.js");

const MAX_TRIES = 5;      // wrong tries before a cooldown starts
const LOCK_SECONDS = 60;  // length of the cooldown

// ---------- Database ----------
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

// ---------- Helper functions ----------
function hash(text, salt) {
    return crypto.scryptSync(text, salt, 64).toString("hex");
}

function clean(value) {
    return String(value || "").trim();
}

function fail(res, message, status) {
    res.status(status || 400).json({ ok: false, message: message });
}

function findUser(username) {
    return db.prepare("SELECT * FROM users WHERE username = ?").get(clean(username).toLowerCase());
}

function secondsLeft(time) {
    return Math.ceil((time - Date.now()) / 1000);
}

// ---------- Sessions (kept in memory) ----------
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

// ---------- Web server ----------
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
    db.prepare("INSERT INTO users (username, pass_hash, salt, question, answer_hash, terms_accepted_at) VALUES (?, ?, ?, ?, ?, ?)")
        .run(username, hash(password, salt), salt, question, hash(answer, salt), Date.now());
    res.json({ ok: true, message: "Account created. You can log in now." });
});

// Log in
app.post("/api/login", (req, res) => {
    const password = String(req.body.password || "");
    const user = findUser(req.body.username);

    if (!user) return fail(res, "Invalid username or password.", 401);

    if (user.locked_until > Date.now()) {
        return fail(res, "Too many attempts. Try again in " + secondsLeft(user.locked_until) + " seconds.", 429);
    }

    if (hash(password, user.salt) != user.pass_hash) {
        let fails = user.fails + 1;
        let lockedUntil = 0;
        if (fails >= MAX_TRIES) {
            lockedUntil = Date.now() + LOCK_SECONDS * 1000;
            fails = 0;
        }
        db.prepare("UPDATE users SET fails = ?, locked_until = ? WHERE id = ?").run(fails, lockedUntil, user.id);
        return fail(res, "Invalid username or password.", 401);
    }

    db.prepare("UPDATE users SET fails = 0, locked_until = 0 WHERE id = ?").run(user.id);
    const token = crypto.randomBytes(32).toString("hex");
    sessions[token] = { username: user.username, until: Date.now() + 15 * 60 * 1000 };
    res.setHeader("Set-Cookie", "sid=" + token + "; HttpOnly; SameSite=Strict; Path=/; Max-Age=900");
    res.json({ ok: true, name: user.username });
});

// Who is logged in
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

// Forgot password, step 1: get the security question
app.post("/api/forgot/question", (req, res) => {
    const user = findUser(req.body.username);
    // An unknown username gets a made up question, so nobody learns which usernames exist.
    const fakeQuestion = Rules.QUESTIONS[clean(req.body.username).length % Rules.QUESTIONS.length];
    if (user) {
        res.json({ ok: true, question: user.question });
    } else {
        res.json({ ok: true, question: fakeQuestion });
    }
});

// Forgot password, step 2: check the answer and save the new password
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
        return fail(res, "Wrong answer.");
    }

    if (!Rules.passwordIsValid(password, user.username, password)) return fail(res, "The password does not meet every requirement.");

    db.prepare("UPDATE users SET pass_hash = ?, fails = 0, locked_until = 0, reset_tries = 0, reset_locked_until = 0 WHERE id = ?")
        .run(hash(password, user.salt), user.id);
    res.json({ ok: true, message: "Password updated. You can log in now." });
});

app.listen(3000, () => console.log("Open http://localhost:3000"));
