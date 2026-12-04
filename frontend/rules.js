// Password rules. The browser (Login.js) and the server (server.js) both use this file.

const USER_RE = /^[A-Za-z0-9_]{4,20}$/;

const QUESTIONS = [
    "What is the name of your first dog?",
    "What is your favorite food?",
    "In what city were you born?",
    "What was the name of your first school?",
    "Who was your favorite teacher?"
];

const COMMON_PASSWORDS = ["password", "password1", "password123", "123456", "12345678", "123456789",
    "qwerty", "qwerty123", "letmein", "admin", "welcome", "iloveyou", "abc123", "111111",
    "monkey", "dragon", "football", "p@ssw0rd", "passw0rd", "qwertyuiop"];

function hasCommonPassword(password) {
    const lower = password.toLowerCase();
    for (let i = 0; i < COMMON_PASSWORDS.length; i++) {
        if (lower.includes(COMMON_PASSWORDS[i])) {
            return true;
        }
    }
    return false;
}

// Finds 3 letters or numbers in a row, like abc, 321 or qwe.
function hasSequence(password) {
    const lower = password.toLowerCase();
    const rows = ["abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm"];

    for (let i = 0; i < rows.length; i++) {
        for (let j = 0; j < rows[i].length - 2; j++) {
            const forward = rows[i].substring(j, j + 3);
            const backward = forward.split("").reverse().join("");
            if (lower.includes(forward) || lower.includes(backward)) {
                return true;
            }
        }
    }
    return false;
}

// Rules that must pass. Returns a list of { text, passed }.
function checkRequirements(password, username, confirm) {
    return [
        { text: "At least 12 characters", passed: password.length >= 12 },
        { text: "At least 1 capital letter", passed: /[A-Z]/.test(password) },
        { text: "At least 1 small letter", passed: /[a-z]/.test(password) },
        { text: "At least 1 number", passed: /\d/.test(password) },
        { text: "At least 1 symbol", passed: /[^A-Za-z0-9\s]/.test(password) },
        { text: "No spaces", passed: !/\s/.test(password) },
        { text: "Not the same as, or containing, the username",
          passed: username == "" || !password.toLowerCase().includes(username.toLowerCase()) },
        { text: "Not a common password", passed: !hasCommonPassword(password) },
        { text: "Both passwords match", passed: password == confirm }
    ];
}

// Rules that are only recommended. They never block a signup.
function checkPolicy(password) {
    const capitalOnlyAtFront = /^[A-Z]/.test(password) && !/[A-Z]/.test(password.substring(1));

    return [
        { text: "16 or more characters", passed: password.length >= 16 },
        { text: "Number not at the end", passed: !/\d$/.test(password) },
        { text: "Symbol not at the end", passed: !/[^A-Za-z0-9]$/.test(password) },
        { text: "Capital not the only one at the front", passed: !capitalOnlyAtFront },
        { text: "No 3 repeated characters in a row (aaa)", passed: !/(.)\1\1/.test(password) },
        { text: "No sequences (abc, 123, qwe)", passed: !hasSequence(password) },
        { text: "No year (1999, 2024)", passed: !/(19|20)\d{2}/.test(password) }
    ];
}

function passwordIsValid(password, username, confirm) {
    const results = checkRequirements(password, username, confirm);
    for (let i = 0; i < results.length; i++) {
        if (results[i].passed == false) {
            return false;
        }
    }
    return true;
}

// This lets server.js use the file. The browser skips it.
if (typeof module != "undefined") {
    module.exports = { USER_RE: USER_RE, QUESTIONS: QUESTIONS, passwordIsValid: passwordIsValid };
}
