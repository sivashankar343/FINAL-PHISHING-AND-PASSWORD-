// database.js - SQLite Database Setup for PhishGuard
const Database = require('better-sqlite3');
const path = require('path');

const DB_PATH = path.join(__dirname, 'users.db');

// Initialize database
const db = new Database(DB_PATH);

// Enable WAL mode for better performance
db.pragma('journal_mode = WAL');

// Create users table
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    last_login DATETIME
  )
`);

// Create login_logs table to track login history
db.exec(`
  CREATE TABLE IF NOT EXISTS login_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    login_time DATETIME DEFAULT CURRENT_TIMESTAMP,
    ip_address TEXT,
    success INTEGER NOT NULL DEFAULT 1,
    FOREIGN KEY (user_id) REFERENCES users(id)
  )
`);

console.log('✅ Database initialized at:', DB_PATH);

// ─── Helper Functions ────────────────────────────────────────────────────────

/**
 * Create a new user
 */
function createUser(username, email, passwordHash) {
    const stmt = db.prepare(
        'INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)'
    );
    const result = stmt.run(username, email, passwordHash);
    return result.lastInsertRowid;
}

/**
 * Find a user by email
 */
function findUserByEmail(email) {
    const stmt = db.prepare('SELECT * FROM users WHERE email = ?');
    return stmt.get(email);
}

/**
 * Find a user by ID
 */
function findUserById(id) {
    const stmt = db.prepare('SELECT id, username, email, created_at, last_login FROM users WHERE id = ?');
    return stmt.get(id);
}

/**
 * Update last login timestamp
 */
function updateLastLogin(userId) {
    const stmt = db.prepare('UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?');
    stmt.run(userId);
}

/**
 * Log a login attempt
 */
function logLogin(userId, ipAddress, success) {
    const stmt = db.prepare(
        'INSERT INTO login_logs (user_id, ip_address, success) VALUES (?, ?, ?)'
    );
    stmt.run(userId, ipAddress, success ? 1 : 0);
}

/**
 * Get all users (admin view - no passwords)
 */
function getAllUsers() {
    const stmt = db.prepare('SELECT id, username, email, created_at, last_login FROM users ORDER BY created_at DESC');
    return stmt.all();
}

/**
 * Get login history for a user
 */
function getLoginHistory(userId) {
    const stmt = db.prepare(
        'SELECT login_time, ip_address, success FROM login_logs WHERE user_id = ? ORDER BY login_time DESC LIMIT 10'
    );
    return stmt.all(userId);
}

/**
 * Check if email already exists
 */
function emailExists(email) {
    const stmt = db.prepare('SELECT id FROM users WHERE email = ?');
    return !!stmt.get(email);
}

module.exports = {
    db,
    createUser,
    findUserByEmail,
    findUserById,
    updateLastLogin,
    logLogin,
    getAllUsers,
    getLoginHistory,
    emailExists
};
