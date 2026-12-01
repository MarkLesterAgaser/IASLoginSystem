const path = require("path");
const express = require("express");
const Database = require("better-sqlite3");
const nodemailer = require("nodemailer");
const crypto = require("crypto");
const Rules = require("../frontend/rules.js");

const db = new Database(path.join(__dirname, "..", "database", "users.db"));
db.exec(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    email TEXT NOT NULL,
    pass_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    question TEXT NOT NULL,
    answer_hash TEXT NOT NULL,
    fails INTEGER DEFAULT 0,
    locked_until INTEGER DEFAULT 0,
    reset_hash TEXT,
    reset_until INTEGER DEFAULT 0,
    reset_tries INTEGER DEFAULT 0
)`);

try {
    db.exec("ALTER TABLE users ADD COLUMN reset_requested_at INTEGER DEFAULT 0");
} catch (error) {
    if (!error.message.includes("duplicate column name: reset_requested_at")) throw error;
}

try {
    db.exec("ALTER TABLE users ADD COLUMN terms_accepted_at INTEGER DEFAULT 0");
} catch (error) {
    if (!error.message.includes("duplicate column name: terms_accepted_at")) throw error;
}

const smtpPort = Number(process.env.SMTP_PORT || 465);
const mailer = process.env.SMTP_USER && process.env.SMTP_PASS
    ? nodemailer.createTransport({
        host: process.env.SMTP_HOST || "smtp.gmail.com",
        port: smtpPort,
        secure: smtpPort === 465,
        auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
    })
    : null;

if (mailer) {
    mailer.verify()
        .then(() => console.log("Email ready. Sending as " + (process.env.SMTP_FROM || process.env.SMTP_USER)))
        .catch((error) => console.error("Email login failed:", error.message));
} else {
    console.warn("SMTP_USER or SMTP_PASS is missing in .env. No emails will be sent.");
}

const hash = (text, salt) => crypto.scryptSync(text, salt, 64).toString("hex");
const sha = (text) => crypto.createHash("sha256").update(text).digest("hex");
const same = (a, b) => a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
const clean = (value) => String(value || "").trim();
const fail = (res, message, status = 400) => res.status(status).json({ ok: false, message });
const findUser = (name) => db.prepare("SELECT * FROM users WHERE username = ?").get(clean(name).toLowerCase());
const findByBoth = (username, email) =>
    db.prepare("SELECT * FROM users WHERE username = ? AND email = ?")
        .get(clean(username).toLowerCase(), clean(email).toLowerCase());

async function sendMail(to, subject, text) {
    if (!mailer) {
        console.log("Email is not set up. Nothing was sent to " + to + ".");
        return false;
    }
    try {
        const from = process.env.SMTP_FROM || process.env.SMTP_USER;
        const info = await mailer.sendMail({ from: '"Secure Login" <' + from + '>', to, subject, text });
        console.log("Email sent to " + to + " (" + info.response + ")");
        return true;
    } catch (error) {
        console.error("Email failed:", error.message);
        return false;
    }
}

const sessions = new Map();
function sessionOf(req) {
    const match = /(?:^|; )sid=([a-f0-9]+)/.exec(req.headers.cookie || "");
    const session = match && sessions.get(match[1]);
    return session && session.until > Date.now() ? { token: match[1], ...session } : null;
}

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, "..", "frontend")));
app.get("/", (req, res) => res.redirect("/Login.html"));

app.post("/api/signup", (req, res) => {
    const username = clean(req.body.username).toLowerCase();
    const email = clean(req.body.email).toLowerCase();
    const password = String(req.body.password || "");
    const answer = clean(req.body.answer).toLowerCase();

    if (!Rules.USER_RE.test(username)) return fail(res, "Username must be 4 to 20 letters, numbers or underscores.");
    if (!/^\S+@\S+\.\S+$/.test(email)) return fail(res, "Enter a valid email address.");
    if (!Rules.valid(password, username, password)) return fail(res, "The password does not meet every requirement.");
    if (!Rules.QUESTIONS.includes(req.body.question) || !answer) return fail(res, "Pick a security question and answer it.");
    if (findUser(username)) return fail(res, "That username is not available.");
    if (req.body.terms !== true) return fail(res, "You must accept the terms and conditions.");

    const salt = crypto.randomBytes(16).toString("hex");
    db.prepare("INSERT INTO users (username, email, pass_hash, salt, question, answer_hash, terms_accepted_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .run(username, email, hash(password, salt), salt, req.body.question, hash(answer, salt), Date.now());
    res.json({ ok: true, message: "Account created. You can log in now." });
});

app.post("/api/login", (req, res) => {
    const password = String(req.body.password || "");
    const user = findUser(req.body.username);

    if (user && user.locked_until > Date.now()) {
        return fail(res, "Too many attempts. Try again in " + Math.ceil((user.locked_until - Date.now()) / 1000) + " seconds.", 429);
    }
    const good = user ? same(hash(password, user.salt), user.pass_hash) : (hash(password, "0".repeat(32)), false);

    if (!good) {
        if (user) {
            const fails = user.fails + 1;
            db.prepare("UPDATE users SET fails = ?, locked_until = ? WHERE id = ?")
                .run(fails >= 5 ? 0 : fails, fails >= 5 ? Date.now() + 60000 : 0, user.id);
        }
        return fail(res, "Invalid username or password.", 401);
    }
    db.prepare("UPDATE users SET fails = 0, locked_until = 0 WHERE id = ?").run(user.id);
    const token = crypto.randomBytes(32).toString("hex");
    sessions.set(token, { username: user.username, until: Date.now() + 15 * 60000 });
    res.setHeader("Set-Cookie", "sid=" + token + "; HttpOnly; SameSite=Strict; Path=/; Max-Age=900");
    res.json({ ok: true });
});

app.get("/api/me", (req, res) => {
    const session = sessionOf(req);
    res.json(session ? { name: session.username } : {});
});

app.post("/api/logout", (req, res) => {
    const session = sessionOf(req);
    if (session) sessions.delete(session.token);
    res.setHeader("Set-Cookie", "sid=; Max-Age=0; Path=/");
    res.json({ ok: true });
});

app.post("/api/forgot/email", async (req, res) => {
    const user = findByBoth(req.body.username, req.body.email);
    if (user) {
        const code = String(crypto.randomInt(0, 1000000)).padStart(6, "0");
        db.prepare("UPDATE users SET reset_hash = ?, reset_until = ?, reset_tries = 0, reset_requested_at = ? WHERE id = ?")
            .run(sha(code), Date.now() + 5 * 60000, Date.now(), user.id);
        console.log("Account found for " + user.username + ". Database updated.");
        await sendMail(user.email, "Your Secure Login reset code",
            "Your reset code is " + code + ". It expires in 5 minutes. If you did not ask for it, ignore this email.");
    } else {
        console.log("No account matches that username and email. No email sent.");
    }
    res.json({ ok: true, message: "If the account exists, a code was sent to its email. It expires in 5 minutes." });
});

app.post("/api/forgot/question", (req, res) => {
    const user = findByBoth(req.body.username, req.body.email);
    const fake = Rules.QUESTIONS[clean(req.body.username).length % Rules.QUESTIONS.length];
    res.json({ ok: true, question: user ? user.question : fake });
});

app.post("/api/reset", (req, res) => {
    const user = findByBoth(req.body.username, req.body.email);
    const proof = clean(req.body.proof);
    const password = String(req.body.password || "");
    let ok = false;

    if (user && user.reset_tries < 5) {
        if (req.body.method === "email") {
            ok = user.reset_until > Date.now() && !!user.reset_hash && same(sha(proof), user.reset_hash);
        } else if (req.body.method === "question") {
            ok = same(hash(proof.toLowerCase(), user.salt), user.answer_hash);
        }
        if (!ok) db.prepare("UPDATE users SET reset_tries = reset_tries + 1 WHERE id = ?").run(user.id);
    }
    if (!ok) return fail(res, "Invalid or expired code or answer.");
    if (!Rules.valid(password, user.username, password)) return fail(res, "The password does not meet every requirement.");

    db.prepare("UPDATE users SET pass_hash = ?, fails = 0, locked_until = 0, reset_hash = NULL, reset_until = 0, reset_tries = 0 WHERE id = ?")
        .run(hash(password, user.salt), user.id);
    res.json({ ok: true, message: "Password updated. You can log in now." });
});

app.listen(3000, () => console.log("Open http://localhost:3000"));
