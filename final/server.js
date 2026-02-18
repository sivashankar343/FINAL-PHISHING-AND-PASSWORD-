// server.js - PhishGuard Authentication Server
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const path = require('path');
const {
    createUser,
    findUserByEmail,
    findUserById,
    updateLastLogin,
    logLogin,
    emailExists,
    getLoginHistory
} = require('./database');

const app = express();
const PORT = 3000;

// ─── Middleware ───────────────────────────────────────────────────────────────
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Session configuration
app.use(session({
    secret: 'phishguard-secret-key-2026',
    resave: false,
    saveUninitialized: false,
    cookie: {
        secure: false, // set to true in production with HTTPS
        httpOnly: true,
        maxAge: 24 * 60 * 60 * 1000 // 24 hours
    }
}));

// Serve static files from the project directory
app.use(express.static(__dirname));

// ─── Auth Middleware ──────────────────────────────────────────────────────────
function requireAuth(req, res, next) {
    if (req.session && req.session.userId) {
        next();
    } else {
        res.status(401).json({ success: false, message: 'Not authenticated' });
    }
}

// ─── API Routes ───────────────────────────────────────────────────────────────

// Register
app.post('/api/register', async (req, res) => {
    try {
        const { username, email, password } = req.body;

        // Validate input
        if (!username || !email || !password) {
            return res.status(400).json({ success: false, message: 'All fields are required.' });
        }
        if (username.trim().length < 2) {
            return res.status(400).json({ success: false, message: 'Username must be at least 2 characters.' });
        }
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
            return res.status(400).json({ success: false, message: 'Please enter a valid email address.' });
        }
        if (password.length < 6) {
            return res.status(400).json({ success: false, message: 'Password must be at least 6 characters.' });
        }

        // Check if email already exists
        if (emailExists(email)) {
            return res.status(409).json({ success: false, message: 'An account with this email already exists.' });
        }

        // Hash password
        const saltRounds = 12;
        const passwordHash = await bcrypt.hash(password, saltRounds);

        // Create user
        const userId = createUser(username.trim(), email.toLowerCase(), passwordHash);

        // Auto-login after registration
        req.session.userId = userId;
        req.session.username = username.trim();

        console.log(`✅ New user registered: ${email} (ID: ${userId})`);

        res.status(201).json({
            success: true,
            message: 'Account created successfully!',
            user: { id: userId, username: username.trim(), email }
        });

    } catch (err) {
        console.error('Register error:', err);
        res.status(500).json({ success: false, message: 'Server error. Please try again.' });
    }
});

// Login
app.post('/api/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        const ip = req.ip || req.connection.remoteAddress;

        // Validate input
        if (!email || !password) {
            return res.status(400).json({ success: false, message: 'Email and password are required.' });
        }

        // Find user
        const user = findUserByEmail(email.toLowerCase());
        if (!user) {
            return res.status(401).json({ success: false, message: 'Invalid email or password.' });
        }

        // Compare password
        const isMatch = await bcrypt.compare(password, user.password_hash);
        if (!isMatch) {
            logLogin(user.id, ip, false);
            return res.status(401).json({ success: false, message: 'Invalid email or password.' });
        }

        // Update last login & log it
        updateLastLogin(user.id);
        logLogin(user.id, ip, true);

        // Set session
        req.session.userId = user.id;
        req.session.username = user.username;

        console.log(`✅ User logged in: ${email} (ID: ${user.id})`);

        res.json({
            success: true,
            message: 'Login successful!',
            user: { id: user.id, username: user.username, email: user.email }
        });

    } catch (err) {
        console.error('Login error:', err);
        res.status(500).json({ success: false, message: 'Server error. Please try again.' });
    }
});

// Logout
app.post('/api/logout', (req, res) => {
    req.session.destroy((err) => {
        if (err) {
            return res.status(500).json({ success: false, message: 'Could not log out.' });
        }
        res.clearCookie('connect.sid');
        res.json({ success: true, message: 'Logged out successfully.' });
    });
});

// Get current user (session check)
app.get('/api/me', requireAuth, (req, res) => {
    const user = findUserById(req.session.userId);
    if (!user) {
        req.session.destroy();
        return res.status(401).json({ success: false, message: 'User not found.' });
    }
    res.json({
        success: true,
        user: {
            id: user.id,
            username: user.username,
            email: user.email,
            created_at: user.created_at,
            last_login: user.last_login
        }
    });
});

// Get login history for current user
app.get('/api/login-history', requireAuth, (req, res) => {
    const history = getLoginHistory(req.session.userId);
    res.json({ success: true, history });
});

// ─── Page Routes ─────────────────────────────────────────────────────────────
// Redirect root to login if not authenticated
app.get('/', (req, res) => {
    if (req.session && req.session.userId) {
        res.sendFile(path.join(__dirname, 'index.html'));
    } else {
        res.redirect('/login.html');
    }
});

// ─── Start Server ─────────────────────────────────────────────────────────────
app.listen(PORT, () => {
    console.log('');
    console.log('🛡️  PhishGuard Server Running!');
    console.log(`🌐  Open: http://localhost:${PORT}`);
    console.log(`🔐  Login: http://localhost:${PORT}/login.html`);
    console.log('');
});
