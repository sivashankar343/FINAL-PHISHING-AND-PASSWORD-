/**
 * Zero-dependency standalone Node.js server (uses built-in node:http, node:sqlite, node:crypto).
 * Provides full authentication, security headers, path-traversal protection, and static serving.
 */
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import tls from 'node:tls';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DB_PATH = path.join(__dirname, 'users.db');

function loadEnvFile(envPath = path.join(__dirname, '.env')) {
    if (!fs.existsSync(envPath)) return {};
    const vars = {};
    const content = fs.readFileSync(envPath, 'utf8');
    for (const rawLine of content.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line || line.startsWith('#') || !line.includes('=')) continue;
        const idx = line.indexOf('=');
        const key = line.slice(0, idx).trim();
        const val = line.slice(idx + 1).trim();
        if (key) vars[key] = val;
    }
    return vars;
}

const MAX_BODY_BYTES = 262144; // 256 KB
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;
const STEP_TOKEN_TTL_MS = 5 * 60 * 1000;

const BLOCKED_STATIC_NAMES = new Set([
    '.env', 'users.db', 'users.db-wal', 'users.db-shm',
    'server.py', 'server.js', 'server-node.mjs', 'database.js',
    'email_config.py', 'package.json', 'package-lock.json', 'start-server.ps1',
]);
const BLOCKED_STATIC_PREFIXES = ['_backup_original', 'tests', '__pycache__', '.vscode', '.git'];

const MIME_TYPES = {
    '.html': 'text/html; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.mjs': 'application/javascript; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.svg': 'image/svg+xml',
    '.ico': 'image/x-icon',
};

function initDb(dbPath = DB_PATH) {
    const db = new DatabaseSync(dbPath);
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
        );
        CREATE TABLE IF NOT EXISTS login_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            login_time TEXT DEFAULT (datetime('now')),
            ip_address TEXT,
            success INTEGER NOT NULL DEFAULT 1,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS password_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL,
            platform TEXT,
            generated_password TEXT NOT NULL,
            strength TEXT,
            created_at TEXT DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            username TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS pending_step2 (
            step_token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );
    `);
    return db;
}

function buildPdfBuffer(lines) {
    const safeLines = lines.map((l) =>
        String(l).replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)')
    );
    let textOps = '';
    let y = 750;
    for (const line of safeLines) {
        textOps += `BT /F1 10 Tf 40 ${y} Td (${line}) Tj ET\n`;
        y -= 14;
        if (y < 50) break;
    }
    const stream = Buffer.from(textOps, 'latin1');
    const chunks = [];
    const offsets = [];
    let len = 0;
    const push = (str) => {
        const b = Buffer.isBuffer(str) ? str : Buffer.from(str, 'latin1');
        chunks.push(b);
        len += b.length;
    };
    push('%PDF-1.4\n');
    offsets.push(len); push('1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n');
    offsets.push(len); push('2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n');
    offsets.push(len); push('3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n');
    offsets.push(len); push(`4 0 obj\n<< /Length ${stream.length} >>\nstream\n`); push(stream); push('\nendstream\nendobj\n');
    offsets.push(len); push('5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n');
    const xrefOffset = len;
    push('xref\n0 6\n0000000000 65535 f \n');
    for (const off of offsets) {
        push(`${String(off).padStart(10, '0')} 00000 n \n`);
    }
    push(`trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`);
    return Buffer.concat(chunks);
}

function sendSmtpSslEmail({ from, appPassword, to, subject, body, pdfBuffer, filename = 'password_history.pdf' }) {
    return new Promise((resolve) => {
        const boundary = `----PhishGuard_${crypto.randomBytes(12).toString('hex')}`;
        const mime = [
            `From: PhishGuard Security <${from}>`,
            `To: ${to}`,
            `Subject: ${subject}`,
            'MIME-Version: 1.0',
            `Content-Type: multipart/mixed; boundary="${boundary}"`,
            '',
            `--${boundary}`,
            'Content-Type: text/plain; charset="utf-8"',
            '',
            body,
            '',
            `--${boundary}`,
            `Content-Type: application/pdf; name="${filename}"`,
            'Content-Transfer-Encoding: base64',
            `Content-Disposition: attachment; filename="${filename}"`,
            '',
            pdfBuffer.toString('base64').replace(/(.{76})/g, '$1\r\n'),
            `--${boundary}--`,
            '.',
        ].join('\r\n');

        const socket = tls.connect(465, 'smtp.gmail.com', { servername: 'smtp.gmail.com' });
        let step = 0;
        let buffer = '';
        const sendLine = (line) => socket.write(line + '\r\n');

        socket.setTimeout(15000, () => {
            socket.destroy();
            resolve({ ok: false, message: 'SMTP connection timed out.' });
        });
        socket.on('error', (err) => resolve({ ok: false, message: err.message }));
        socket.on('data', (chunk) => {
            buffer += chunk.toString('utf8');
            const lines = buffer.split('\r\n');
            buffer = lines.pop();
            for (const line of lines) {
                if (!line || /^\d{3}-/.test(line)) continue;
                const code = Number(line.slice(0, 3));
                if (step === 0 && code === 220) {
                    step = 1; sendLine('EHLO localhost');
                } else if (step === 1 && code === 250) {
                    step = 2; sendLine('AUTH LOGIN');
                } else if (step === 2 && code === 334) {
                    step = 3; sendLine(Buffer.from(from).toString('base64'));
                } else if (step === 3 && code === 334) {
                    step = 4; sendLine(Buffer.from(appPassword).toString('base64'));
                } else if (step === 4 && code === 235) {
                    step = 5; sendLine(`MAIL FROM:<${from}>`);
                } else if (step === 5 && code === 250) {
                    step = 6; sendLine(`RCPT TO:<${to}>`);
                } else if (step === 6 && code === 250) {
                    step = 7; sendLine('DATA');
                } else if (step === 7 && code === 354) {
                    step = 8; socket.write(mime + '\r\n');
                } else if (step === 8 && code === 250) {
                    step = 9; sendLine('QUIT');
                    socket.end();
                    resolve({ ok: true, message: `PDF sent to ${to}!` });
                } else if (code >= 400) {
                    socket.destroy();
                    resolve({ ok: false, message: `SMTP error: ${line}` });
                }
            }
        });
    });
}

function hashSecret(value, salt = crypto.randomBytes(32).toString('hex')) {
    const digest = crypto.pbkdf2Sync(value, salt, 310000, 32, 'sha256').toString('hex');
    return { digest, salt };
}

function verifySecret(value, storedHash, salt) {
    const { digest } = hashSecret(value, salt);
    const a = Buffer.from(digest, 'hex');
    const b = Buffer.from(storedHash, 'hex');
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
}

function hashNickname(nickname) {
    const { digest, salt } = hashSecret(nickname.trim().toLowerCase());
    return `pbkdf2$${salt}$${digest}`;
}

function verifyNickname(provided, stored) {
    if (stored.startsWith('pbkdf2$')) {
        const parts = stored.split('$');
        if (parts.length !== 3) return false;
        return verifySecret(provided.trim().toLowerCase(), parts[2], parts[1]);
    }
    const a = Buffer.from(stored.trim().toLowerCase());
    const b = Buffer.from(provided.trim().toLowerCase());
    return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function resolveSafeStaticPath(rootDir, urlPath) {
    let decoded;
    try {
        decoded = decodeURIComponent(urlPath).replace(/^\/+/, '');
    } catch {
        return null;
    }
    if (!decoded || decoded.includes('\0')) return null;
    const parts = decoded.replace(/\\/g, '/').split('/').filter(Boolean);
    if (parts.length === 0 || parts.some((p) => p === '.' || p === '..')) return null;
    if (BLOCKED_STATIC_PREFIXES.includes(parts[0]) || BLOCKED_STATIC_NAMES.has(parts[0].toLowerCase())) {
        return null;
    }
    const realRoot = fs.realpathSync(rootDir);
    const candidate = path.resolve(realRoot, ...parts);
    if (candidate !== realRoot && !candidate.startsWith(realRoot + path.sep)) {
        return null;
    }
    return candidate;
}

export function createServer({ dbPath = DB_PATH, rootDir = __dirname } = {}) {
    const db = initDb(dbPath);
    const rateLimits = new Map();

    function createSessionRow(userId, username) {
        const token = crypto.randomBytes(32).toString('hex');
        const expiresAt = Date.now() + SESSION_TTL_MS;
        db.prepare('INSERT INTO sessions (token, user_id, username, expires_at) VALUES (?, ?, ?, ?)').run(
            token,
            userId,
            username,
            expiresAt
        );
        return token;
    }

    function isRateLimited(ip, bucket, limit = 20, windowMs = 60000) {
        const now = Date.now();
        const key = `${ip}:${bucket}`;
        const hits = (rateLimits.get(key) || []).filter((t) => now - t < windowMs);
        if (hits.length >= limit) {
            rateLimits.set(key, hits);
            return true;
        }
        hits.push(now);
        rateLimits.set(key, hits);
        return false;
    }

    function sendJson(res, status, data, extraHeaders = {}) {
        const body = Buffer.from(JSON.stringify(data), 'utf8');
        res.writeHead(status, {
            'Content-Type': 'application/json; charset=utf-8',
            'Content-Length': body.length,
            'X-Content-Type-Options': 'nosniff',
            'X-Frame-Options': 'DENY',
            'Referrer-Policy': 'strict-origin-when-cross-origin',
            ...extraHeaders,
        });
        res.end(body);
    }

    function getSessionToken(req) {
        const cookie = req.headers.cookie || '';
        for (const part of cookie.split(';')) {
            const trimmed = part.trim();
            if (trimmed.startsWith('session=')) return trimmed.slice(8);
        }
        return null;
    }

    function getSession(req) {
        const token = getSessionToken(req);
        if (!token) return null;
        const sess = db.prepare('SELECT token, user_id, username, expires_at FROM sessions WHERE token = ?').get(token);
        if (!sess) return null;
        if (Date.now() > sess.expires_at) {
            db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
            return null;
        }
        return { token: sess.token, userId: sess.user_id, username: sess.username, expires: sess.expires_at };
    }

    function readJsonBody(req) {
        return new Promise((resolve) => {
            let size = 0;
            const chunks = [];
            req.on('data', (chunk) => {
                size += chunk.length;
                if (size > MAX_BODY_BYTES) {
                    resolve(null);
                    req.destroy();
                    return;
                }
                chunks.push(chunk);
            });
            req.on('end', () => {
                if (size === 0) return resolve({});
                try {
                    const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
                    resolve(parsed && typeof parsed === 'object' ? parsed : null);
                } catch {
                    resolve(null);
                }
            });
            req.on('error', () => resolve(null));
        });
    }

    const server = http.createServer(async (req, res) => {
        const parsedUrl = new URL(req.url || '/', 'http://127.0.0.1');
        const pathname = parsedUrl.pathname;
        const ip = req.socket.remoteAddress || '127.0.0.1';

        if (req.method === 'GET') {
            if (pathname === '/ai-password' || pathname === '/ai-password/') {
                res.writeHead(302, { Location: '/ai-password/index.html' });
                return res.end();
            }

            if (pathname.startsWith('/ai-password/')) {
                const aiRoot = path.join(rootDir, 'AI password');
                const safePath = resolveSafeStaticPath(aiRoot, pathname.slice('/ai-password/'.length));
                if (safePath && fs.existsSync(safePath) && fs.statSync(safePath).isFile()) {
                    const ext = path.extname(safePath).toLowerCase();
                    res.writeHead(200, {
                        'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
                        'X-Content-Type-Options': 'nosniff',
                        'X-Frame-Options': 'DENY',
                    });
                    return fs.createReadStream(safePath).pipe(res);
                }
                return sendJson(res, 404, { success: false, message: 'Not found' });
            }

            if (pathname === '/api/me') {
                const sess = getSession(req);
                if (!sess) return sendJson(res, 401, { success: false, message: 'Not authenticated' });
                const user = db
                    .prepare('SELECT id, username, email, created_at, last_login FROM users WHERE id = ?')
                    .get(sess.userId);
                if (!user) return sendJson(res, 401, { success: false, message: 'User not found' });
                return sendJson(res, 200, { success: true, user });
            }

            if (pathname === '/api/login-history') {
                const sess = getSession(req);
                if (!sess) return sendJson(res, 401, { success: false, message: 'Not authenticated' });
                const history = db
                    .prepare(
                        'SELECT login_time, ip_address, success FROM login_logs WHERE user_id = ? ORDER BY login_time DESC LIMIT 10'
                    )
                    .all(sess.userId);
                return sendJson(res, 200, { success: true, history });
            }

            if (pathname === '/api/request-history/pdf') {
                const sess = getSession(req);
                if (!sess) return sendJson(res, 401, { success: false, message: 'Not authenticated' });
                const user = db.prepare('SELECT email FROM users WHERE id = ?').get(sess.userId);
                if (!user) return sendJson(res, 404, { success: false, message: 'User not found' });
                const rows = db
                    .prepare('SELECT platform, generated_password, strength, created_at FROM password_history WHERE email = ? ORDER BY created_at DESC')
                    .all(user.email);
                const lines = [
                    'PhishGuard - Password History Report',
                    '==================================================',
                    `Email: ${user.email}`,
                    `Generated: ${new Date().toISOString()}`,
                    `Total saved passwords: ${rows.length}`,
                    '',
                ];
                rows.forEach((r, idx) => {
                    lines.push(`${idx + 1}. Platform: ${r.platform || 'General'}`);
                    lines.push(`   Password: ${r.generated_password}`);
                    lines.push(`   Strength: ${r.strength || 'N/A'} | Date: ${r.created_at}`);
                    lines.push('');
                });
                const pdf = buildPdfBuffer(lines);
                res.writeHead(200, {
                    'Content-Type': 'application/pdf',
                    'Content-Disposition': 'attachment; filename="password_history.pdf"',
                    'Content-Length': pdf.length,
                    'X-Content-Type-Options': 'nosniff',
                });
                return res.end(pdf);
            }

            if (pathname === '/' || pathname === '') {
                const sess = getSession(req);
                res.writeHead(302, { Location: sess ? '/index.html' : '/login.html' });
                return res.end();
            }

            const safePath = resolveSafeStaticPath(rootDir, pathname);
            if (safePath && fs.existsSync(safePath) && fs.statSync(safePath).isFile()) {
                const ext = path.extname(safePath).toLowerCase();
                res.writeHead(200, {
                    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
                    'X-Content-Type-Options': 'nosniff',
                    'X-Frame-Options': 'DENY',
                });
                return fs.createReadStream(safePath).pipe(res);
            }
            return sendJson(res, 404, { success: false, message: 'Not found' });
        }

        if (req.method === 'POST') {
            if (pathname === '/api/register') {
                if (isRateLimited(ip, 'register', 10)) {
                    return sendJson(res, 429, { success: false, message: 'Too many requests.' });
                }
                const body = await readJsonBody(req);
                if (!body) return sendJson(res, 400, { success: false, message: 'Invalid JSON payload.' });

                const username = String(body.username || '').trim();
                const email = String(body.email || '').trim().toLowerCase();
                const secretNickname = String(body.secret_nickname || '').trim();
                const password = String(body.password || '');

                if (!username || !email || !secretNickname || !password) {
                    return sendJson(res, 400, { success: false, message: 'All fields are required.' });
                }
                if (username.length < 2 || secretNickname.length < 3 || password.length < 8) {
                    return sendJson(res, 400, {
                        success: false,
                        message: 'Username >= 2, secret nickname >= 3, and password >= 8 characters required.',
                    });
                }
                if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
                    return sendJson(res, 400, { success: false, message: 'Please enter a valid email address.' });
                }
                if (db.prepare('SELECT id FROM users WHERE email = ?').get(email)) {
                    return sendJson(res, 409, { success: false, message: 'An account with this email already exists.' });
                }

                const { digest, salt } = hashSecret(password);
                const nickHash = hashNickname(secretNickname);
                const result = db
                    .prepare(
                        'INSERT INTO users (username, email, secret_nickname, password_hash, salt) VALUES (?, ?, ?, ?, ?)'
                    )
                    .run(username, email, nickHash, digest, salt);
                const userId = Number(result.lastInsertRowid);
                const token = createSessionRow(userId, username);

                return sendJson(
                    res,
                    201,
                    { success: true, message: 'Account created successfully!', user: { id: userId, username, email } },
                    { 'Set-Cookie': `session=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400` }
                );
            }

            if (pathname === '/api/login/step1') {
                if (isRateLimited(ip, 'login1', 15)) {
                    return sendJson(res, 429, { success: false, message: 'Too many attempts.' });
                }
                const body = await readJsonBody(req);
                if (!body) return sendJson(res, 400, { success: false, message: 'Invalid JSON payload.' });

                const email = String(body.email || '').trim().toLowerCase();
                const secretNickname = String(body.secret_nickname || '').trim();
                if (!email || !secretNickname) {
                    return sendJson(res, 400, { success: false, message: 'Email and secret nickname are required.' });
                }

                const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
                if (!user || !verifyNickname(secretNickname, user.secret_nickname)) {
                    return sendJson(res, 401, { success: false, message: 'Invalid email or secret nickname.' });
                }

                const stepToken = crypto.randomBytes(16).toString('hex');
                db.prepare('INSERT INTO pending_step2 (step_token, user_id, expires_at) VALUES (?, ?, ?)').run(
                    stepToken,
                    user.id,
                    Date.now() + STEP_TOKEN_TTL_MS
                );

                return sendJson(res, 200, {
                    success: true,
                    message: 'Step 1 verified! Please enter your password.',
                    step_token: stepToken,
                    username: user.username,
                });
            }

            if (pathname === '/api/login/step2') {
                if (isRateLimited(ip, 'login2', 15)) {
                    return sendJson(res, 429, { success: false, message: 'Too many attempts.' });
                }
                const body = await readJsonBody(req);
                if (!body) return sendJson(res, 400, { success: false, message: 'Invalid JSON payload.' });

                const stepToken = String(body.step_token || '');
                const password = String(body.password || '');
                if (!stepToken || !password) {
                    return sendJson(res, 400, { success: false, message: 'Missing step token or password.' });
                }

                const pending = db.prepare('SELECT step_token, user_id, expires_at FROM pending_step2 WHERE step_token = ?').get(stepToken);
                db.prepare('DELETE FROM pending_step2 WHERE step_token = ?').run(stepToken);
                if (!pending || Date.now() > pending.expires_at) {
                    return sendJson(res, 401, { success: false, message: 'Session expired. Please start login again.' });
                }

                const user = db.prepare('SELECT * FROM users WHERE id = ?').get(pending.user_id);
                if (!user) return sendJson(res, 401, { success: false, message: 'User not found.' });

                if (!verifySecret(password, user.password_hash, user.salt)) {
                    db.prepare('INSERT INTO login_logs (user_id, ip_address, success) VALUES (?, ?, 0)').run(user.id, ip);
                    return sendJson(res, 401, { success: false, message: 'Incorrect password.' });
                }

                db.prepare("UPDATE users SET last_login = datetime('now') WHERE id = ?").run(user.id);
                db.prepare('INSERT INTO login_logs (user_id, ip_address, success) VALUES (?, ?, 1)').run(user.id, ip);

                const token = createSessionRow(user.id, user.username);

                return sendJson(
                    res,
                    200,
                    {
                        success: true,
                        message: 'Login successful!',
                        user: { id: user.id, username: user.username, email: user.email },
                    },
                    { 'Set-Cookie': `session=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400` }
                );
            }

            if (pathname === '/api/logout') {
                const token = getSessionToken(req);
                if (token) db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
                return sendJson(
                    res,
                    200,
                    { success: true, message: 'Logged out.' },
                    { 'Set-Cookie': 'session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0' }
                );
            }

            if (pathname === '/api/profile') {
                const sess = getSession(req);
                if (!sess) return sendJson(res, 401, { success: false, message: 'Not authenticated' });
                const body = await readJsonBody(req);
                if (!body) return sendJson(res, 400, { success: false, message: 'Invalid JSON payload.' });

                const username = String(body.username || '').trim();
                if (username.length < 2 || username.length > 60) {
                    return sendJson(res, 400, { success: false, message: 'Name must be between 2 and 60 characters.' });
                }

                db.prepare('UPDATE users SET username = ? WHERE id = ?').run(username, sess.userId);
                db.prepare('UPDATE sessions SET username = ? WHERE token = ?').run(username, sess.token);

                const user = db
                    .prepare('SELECT id, username, email, created_at, last_login FROM users WHERE id = ?')
                    .get(sess.userId);
                return sendJson(res, 200, { success: true, message: 'Name updated successfully.', user });
            }

            if (pathname === '/api/change-password') {
                const sess = getSession(req);
                if (!sess) return sendJson(res, 401, { success: false, message: 'Not authenticated' });
                const body = await readJsonBody(req);
                if (!body) return sendJson(res, 400, { success: false, message: 'Invalid JSON payload.' });

                const currentPassword = String(body.currentPassword || '');
                const newPassword = String(body.newPassword || '');
                if (!currentPassword || !newPassword) {
                    return sendJson(res, 400, { success: false, message: 'Current and new passwords are required.' });
                }
                if (newPassword.length < 8 || newPassword.length > 128) {
                    return sendJson(res, 400, { success: false, message: 'New password must be between 8 and 128 characters.' });
                }

                const user = db.prepare('SELECT id, password_hash, salt FROM users WHERE id = ?').get(sess.userId);
                if (!user) return sendJson(res, 404, { success: false, message: 'User not found.' });

                if (!verifySecret(currentPassword, user.password_hash, user.salt)) {
                    return sendJson(res, 401, { success: false, message: 'Current password is incorrect.' });
                }

                const { digest, salt } = hashSecret(newPassword);
                db.prepare('UPDATE users SET password_hash = ?, salt = ? WHERE id = ?').run(digest, salt, sess.userId);

                return sendJson(res, 200, { success: true, message: 'Password updated in database.' });
            }

            if (pathname === '/api/save-password') {
                const sess = getSession(req);
                if (!sess) return sendJson(res, 401, { success: false, message: 'Not authenticated' });
                const body = await readJsonBody(req);
                if (!body) return sendJson(res, 400, { success: false, message: 'Invalid JSON payload.' });

                const user = db.prepare('SELECT email FROM users WHERE id = ?').get(sess.userId);
                if (!user) return sendJson(res, 404, { success: false, message: 'User not found.' });

                const platform = String(body.platform || 'General').trim();
                const password = String(body.password || '');
                const strength = String(body.strength || '').trim();
                if (!password) {
                    return sendJson(res, 400, { success: false, message: 'Password is required.' });
                }

                db.prepare(
                    'INSERT INTO password_history (email, platform, generated_password, strength) VALUES (?, ?, ?, ?)'
                ).run(user.email, platform, password, strength);

                return sendJson(res, 201, { success: true, message: 'Saved to your account history.' });
            }

            if (pathname === '/api/request-history') {
                const sess = getSession(req);
                if (!sess) return sendJson(res, 401, { success: false, message: 'Please log in first to email your password history.' });
                const body = await readJsonBody(req);
                if (!body) return sendJson(res, 400, { success: false, message: 'Invalid JSON payload.' });

                const user = db.prepare('SELECT email FROM users WHERE id = ?').get(sess.userId);
                if (!user) return sendJson(res, 404, { success: false, message: 'User not found.' });

                const targetEmail = String(body.email || user.email).trim().toLowerCase();
                const reason = String(body.reason || '').trim();
                if (!targetEmail || !reason) {
                    return sendJson(res, 400, { success: false, message: 'Email and reason are required.' });
                }
                if (targetEmail !== user.email.toLowerCase()) {
                    return sendJson(res, 403, { success: false, message: 'You can only request history for your logged-in email address.' });
                }

                const rows = db
                    .prepare('SELECT platform, generated_password, strength, created_at FROM password_history WHERE email = ? ORDER BY created_at DESC')
                    .all(user.email);

                if (rows.length === 0) {
                    return sendJson(res, 404, {
                        success: false,
                        message: 'No saved passwords found yet. Generate a password and click "Save to History" first.',
                    });
                }

                const env = loadEnvFile();
                const gmailUser = env.GMAIL_ADDRESS || process.env.GMAIL_ADDRESS || '';
                const gmailPass = env.GMAIL_APP_PASSWORD || process.env.GMAIL_APP_PASSWORD || '';
                if (!gmailUser || gmailUser === 'your_gmail@gmail.com' || !gmailPass || gmailPass.includes('xxxx')) {
                    return sendJson(res, 503, {
                        success: false,
                        message: 'Gmail SMTP is not configured in .env yet. You can download the PDF directly below.',
                    });
                }

                const lines = [
                    'PhishGuard - Password History Report',
                    '==================================================',
                    `Email: ${user.email}`,
                    `Generated: ${new Date().toISOString()}`,
                    `Total passwords: ${rows.length}`,
                    '',
                ];
                rows.forEach((r, idx) => {
                    lines.push(`${idx + 1}. Platform: ${r.platform || 'General'}`);
                    lines.push(`   Password: ${r.generated_password}`);
                    lines.push(`   Strength: ${r.strength || 'N/A'} | Date: ${r.created_at}`);
                    lines.push('');
                });

                const pdfBuffer = buildPdfBuffer(lines);
                const result = await sendSmtpSslEmail({
                    from: gmailUser,
                    appPassword: gmailPass,
                    to: user.email,
                    subject: 'Your Password History - PhishGuard',
                    body: `Hello,\n\nAttached is your PhishGuard Password History PDF.\nReason: ${reason}\n\nDelete this email after saving your passwords securely.`,
                    pdfBuffer,
                });

                return sendJson(res, result.ok ? 200 : 500, { success: result.ok, message: result.message });
            }
        }

        return sendJson(res, 404, { success: false, message: 'Not found' });
    });

    server.on('close', () => {
        try {
            db.close();
        } catch {
            // ignore
        }
    });

    return server;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    const port = Number(process.env.PORT) || 3000;
    const srv = createServer();
    srv.listen(port, '127.0.0.1', () => {
        console.log(`PhishGuard Standalone Node Server running at http://127.0.0.1:${port}`);
    });
}
