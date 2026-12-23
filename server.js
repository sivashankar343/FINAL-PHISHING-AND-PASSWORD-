// server.js - Hardened PhishGuard Express Authentication Server
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const path = require('path');
const {
    createUser,
    findUserByEmail,
    findUserById,
    updateLastLogin,
    logLogin,
    emailExists,
    getLoginHistory,
} = require('./database');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

// Security headers
app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
});

app.use(express.json({ limit: '256kb' }));
app.use(express.urlencoded({ extended: false, limit: '256kb' }));

app.use(
    session({
        secret: SESSION_SECRET,
        resave: false,
        saveUninitialized: false,
        cookie: {
            secure: process.env.NODE_ENV === 'production',
            httpOnly: true,
            sameSite: 'lax',
            maxAge: 24 * 60 * 60 * 1000,
        },
    })
);

// Block sensitive files from static serving
const BLOCKED_PREFIXES = ['/.env', '/users.db', '/_backup_original', '/server.', '/database.js', '/email_config.py', '/package'];
app.use((req, res, next) => {
    const lower = req.path.toLowerCase();
    if (BLOCKED_PREFIXES.some((p) => lower.startsWith(p))) {
        return res.status(403).json({ success: false, message: 'Forbidden' });
    }
    next();
});

// Serve .mjs files with proper MIME type
express.static.mime.define({ 'application/javascript': ['mjs'] });
app.use(express.static(__dirname));

function requireAuth(req, res, next) {
    if (req.session && req.session.userId) {
        return next();
    }
    return res.status(401).json({ success: false, message: 'Not authenticated' });
}

app.post('/api/register', async (req, res) => {
    try {
        const username = String(req.body.username || '').trim();
        const email = String(req.body.email || '').trim().toLowerCase();
        const secretNickname = String(req.body.secret_nickname || '').trim();
        const password = String(req.body.password || '');

        if (!username || !email || !password) {
            return res.status(400).json({ success: false, message: 'All fields are required.' });
        }
        if (username.length < 2) {
            return res.status(400).json({ success: false, message: 'Username must be at least 2 characters.' });
        }
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
            return res.status(400).json({ success: false, message: 'Please enter a valid email address.' });
        }
        if (password.length < 8) {
            return res.status(400).json({ success: false, message: 'Password must be at least 8 characters.' });
        }
        if (emailExists(email)) {
            return res.status(409).json({ success: false, message: 'An account with this email already exists.' });
        }

        const passwordHash = await bcrypt.hash(password, 12);
        const nicknameHash = secretNickname ? await bcrypt.hash(secretNickname.toLowerCase(), 10) : 'unknown';
        const userId = createUser(username, email, passwordHash, nicknameHash);

        req.session.userId = userId;
        req.session.username = username;

        res.status(201).json({
            success: true,
            message: 'Account created successfully!',
            user: { id: userId, username, email },
        });
    } catch (err) {
        console.error('Register error:', err.message);
        res.status(500).json({ success: false, message: 'Server error. Please try again.' });
    }
});

app.post('/api/login', async (req, res) => {
    try {
        const email = String(req.body.email || '').trim().toLowerCase();
        const password = String(req.body.password || '');
        const ip = req.ip || req.socket.remoteAddress;

        if (!email || !password) {
            return res.status(400).json({ success: false, message: 'Email and password are required.' });
        }

        const user = findUserByEmail(email);
        if (!user) {
            return res.status(401).json({ success: false, message: 'Invalid email or password.' });
        }

        const isMatch = await bcrypt.compare(password, user.password_hash);
        if (!isMatch) {
            logLogin(user.id, ip, false);
            return res.status(401).json({ success: false, message: 'Invalid email or password.' });
        }

        updateLastLogin(user.id);
        logLogin(user.id, ip, true);

        req.session.userId = user.id;
        req.session.username = user.username;

        res.json({
            success: true,
            message: 'Login successful!',
            user: { id: user.id, username: user.username, email: user.email },
        });
    } catch (err) {
        console.error('Login error:', err.message);
        res.status(500).json({ success: false, message: 'Server error. Please try again.' });
    }
});

app.post('/api/logout', (req, res) => {
    req.session.destroy((err) => {
        if (err) {
            return res.status(500).json({ success: false, message: 'Could not log out.' });
        }
        res.clearCookie('connect.sid');
        res.json({ success: true, message: 'Logged out successfully.' });
    });
});

app.get('/api/me', requireAuth, (req, res) => {
    const user = findUserById(req.session.userId);
    if (!user) {
        req.session.destroy(() => {});
        return res.status(401).json({ success: false, message: 'User not found.' });
    }
    res.json({ success: true, user });
});

app.get('/api/login-history', requireAuth, (req, res) => {
    const history = getLoginHistory(req.session.userId);
    res.json({ success: true, history });
});

app.get('/', (req, res) => {
    if (req.session && req.session.userId) {
        res.sendFile(path.join(__dirname, 'index.html'));
    } else {
        res.redirect('/login.html');
    }
});

if (require.main === module) {
    app.listen(PORT, '127.0.0.1', () => {
        console.log(`PhishGuard Express Server listening on http://127.0.0.1:${PORT}`);
    });
}

module.exports = app;
