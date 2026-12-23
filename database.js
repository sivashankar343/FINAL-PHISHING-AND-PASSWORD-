// database.js - SQLite Database Setup for PhishGuard
const Database = require('better-sqlite3');
const path = require('path');

const DB_PATH = path.join(__dirname, 'users.db');
const db = new Database(DB_PATH);

db.pragma('journal_mode = WAL');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    secret_nickname TEXT NOT NULL DEFAULT 'unknown',
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL DEFAULT '',
    created_at TEXT DEFAULT (datetime('now')),
    last_login TEXT
  )
`);

// Ensure columns exist if upgrading from an older DB
for (const alterSql of [
    "ALTER TABLE users ADD COLUMN secret_nickname TEXT NOT NULL DEFAULT 'unknown'",
    "ALTER TABLE users ADD COLUMN salt TEXT NOT NULL DEFAULT ''",
]) {
    try {
        db.exec(alterSql);
    } catch {
        // Column already exists
    }
}

db.exec(`
  CREATE TABLE IF NOT EXISTS login_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    login_time TEXT DEFAULT (datetime('now')),
    ip_address TEXT,
    success INTEGER NOT NULL DEFAULT 1,
    FOREIGN KEY (user_id) REFERENCES users(id)
  )
`);

function createUser(username, email, passwordHash, secretNicknameHash = 'unknown') {
    const stmt = db.prepare(
        'INSERT INTO users (username, email, secret_nickname, password_hash, salt) VALUES (?, ?, ?, ?, ?)'
    );
    const result = stmt.run(username, email, secretNicknameHash, passwordHash, '');
    return result.lastInsertRowid;
}

function findUserByEmail(email) {
    return db.prepare('SELECT * FROM users WHERE email = ?').get(email);
}

function findUserById(id) {
    return db
        .prepare('SELECT id, username, email, created_at, last_login FROM users WHERE id = ?')
        .get(id);
}

function updateLastLogin(userId) {
    db.prepare("UPDATE users SET last_login = datetime('now') WHERE id = ?").run(userId);
}

function logLogin(userId, ipAddress, success) {
    db.prepare('INSERT INTO login_logs (user_id, ip_address, success) VALUES (?, ?, ?)').run(
        userId,
        ipAddress,
        success ? 1 : 0
    );
}

function getLoginHistory(userId) {
    return db
        .prepare(
            'SELECT login_time, ip_address, success FROM login_logs WHERE user_id = ? ORDER BY login_time DESC LIMIT 10'
        )
        .all(userId);
}

function emailExists(email) {
    return !!db.prepare('SELECT id FROM users WHERE email = ?').get(email);
}

module.exports = {
    db,
    createUser,
    findUserByEmail,
    findUserById,
    updateLastLogin,
    logLogin,
    getLoginHistory,
    emailExists,
};
