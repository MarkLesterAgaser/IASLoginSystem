const USER_RE = /^[A-Za-z0-9_]{4,20}$/;
const QUESTIONS = ["What is the name of your first dog?", "What is your favorite food?",
    "In what city were you born?", "What was the name of your first school?",
    "Who was your favorite teacher?"];
const COMMON = ["password", "password1", "password123", "123456", "12345678", "123456789",
    "qwerty", "qwerty123", "letmein", "admin", "welcome", "iloveyou", "abc123", "111111",
    "monkey", "dragon", "football", "p@ssw0rd", "passw0rd", "qwertyuiop"];

/* ---------- Password rules ---------- */

function hasSequence(p) {
    const rows = ["abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm"];
    const s = p.toLowerCase();
    for (const row of rows) {
        for (let i = 0; i <= row.length - 3; i++) {
            const part = row.slice(i, i + 3);
            if (s.includes(part) || s.includes([...part].reverse().join(""))) {
                return true;
            }
        }
    }
    return false;
}

const REQUIRED = [
    { text: "At least 12 characters", test: (p) => p.length >= 12 },
    { text: "At least 1 capital letter", test: (p) => /[A-Z]/.test(p) },
    { text: "At least 1 small letter", test: (p) => /[a-z]/.test(p) },
    { text: "At least 1 number", test: (p) => /\d/.test(p) },
    { text: "At least 1 symbol", test: (p) => /[^A-Za-z0-9\s]/.test(p) },
    { text: "No spaces", test: (p) => !/\s/.test(p) },
    { text: "Not the same as, or containing, the username",
      test: (p, u) => u.length === 0 || !p.toLowerCase().includes(u.toLowerCase()) },
    { text: "Not a common password", test: (p) => !COMMON.some((w) => p.toLowerCase().includes(w)) },
    { text: "Both passwords match", test: (p, u, c) => p === c }
];

const POLICY = [
    { text: "16 or more characters", test: (p) => p.length >= 16 },
    { text: "Number not at the end", test: (p) => !/\d$/.test(p) },
    { text: "Symbol not at the end", test: (p) => !/[^A-Za-z0-9]$/.test(p) },
    { text: "Capital not the only one at the front",
      test: (p) => !(/^[A-Z]/.test(p) && !/[A-Z]/.test(p.slice(1))) },
    { text: "No 3 repeated characters in a row (aaa)", test: (p) => !/(.)\1\1/.test(p) },
    { text: "No sequences (abc, 123, qwe)", test: (p) => !hasSequence(p) },
    { text: "No year (1999, 2024)", test: (p) => !/(19|20)\d{2}/.test(p) }
];

const Rules = {
    USER_RE, QUESTIONS, REQUIRED, POLICY,
    valid: (p, u, c) => REQUIRED.every((rule) => rule.test(p, u, c))
};
if (typeof module !== "undefined") module.exports = Rules;
