# server.py - Hardened PhishGuard Authentication Server (Python + SQLite)
import sqlite3
import os
import hashlib
import secrets
import json
import smtplib
import time
from datetime import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, unquote
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.base import MIMEBase
from email import encoders

try:
    from email_config import GMAIL_ADDRESS, GMAIL_APP_PASSWORD, EMAIL_SENDER_NAME, EMAIL_SUBJECT
    EMAIL_CONFIGURED = bool(GMAIL_ADDRESS and GMAIL_ADDRESS != 'your_gmail@gmail.com')
except ImportError:
    GMAIL_ADDRESS = ''
    GMAIL_APP_PASSWORD = ''
    EMAIL_SENDER_NAME = 'PhishGuard Security'
    EMAIL_SUBJECT = 'Your Password History - PhishGuard'
    EMAIL_CONFIGURED = False

BASE_DIR = os.path.realpath(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, 'users.db')

MAX_BODY_BYTES = 262144  # 256 KB
SESSION_TTL_SECONDS = 86400
STEP_TOKEN_TTL_SECONDS = 300

BLOCKED_STATIC_NAMES = {
    '.env', 'users.db', 'users.db-wal', 'users.db-shm',
    'server.py', 'server.js', 'server-node.mjs', 'database.js',
    'email_config.py', 'package.json', 'package-lock.json', 'start-server.ps1',
}
BLOCKED_STATIC_PREFIXES = ('_backup_original', 'tests', '__pycache__', '.vscode', '.git')


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            secret_nickname TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            created_at TEXT DEFAULT (datetime('now')),
            last_login TEXT
        )
    ''')
    try:
        conn.execute("ALTER TABLE users ADD COLUMN secret_nickname TEXT NOT NULL DEFAULT 'unknown'")
    except Exception:
        pass
    conn.execute('''
        CREATE TABLE IF NOT EXISTS login_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            login_time TEXT DEFAULT (datetime('now')),
            ip_address TEXT,
            success INTEGER NOT NULL DEFAULT 1,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    ''')
    conn.execute('''
        CREATE TABLE IF NOT EXISTS password_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL,
            platform TEXT,
            generated_password TEXT NOT NULL,
            strength TEXT,
            created_at TEXT DEFAULT (datetime('now'))
        )
    ''')
    conn.commit()
    conn.close()


def hash_secret(secret_value, salt=None):
    if salt is None:
        salt = secrets.token_hex(32)
    digest = hashlib.pbkdf2_hmac('sha256', secret_value.encode('utf-8'), salt.encode('utf-8'), 310000)
    return digest.hex(), salt


def verify_secret(secret_value, stored_hash, salt):
    computed, _ = hash_secret(secret_value, salt)
    return secrets.compare_digest(computed, stored_hash)


def hash_nickname(nickname):
    digest, salt = hash_secret(nickname.strip().lower())
    return f'pbkdf2${salt}${digest}'


def verify_nickname(provided, stored):
    if stored.startswith('pbkdf2$'):
        parts = stored.split('$', 2)
        if len(parts) != 3:
            return False
        _, salt, digest = parts
        return verify_secret(provided.strip().lower(), digest, salt)
    # Legacy fallback for pre-existing plaintext rows
    return secrets.compare_digest(stored.strip().lower(), provided.strip().lower())


def resolve_safe_path(root_dir, url_path):
    """Resolve a URL path safely within root_dir, blocking traversal and sensitive files."""
    decoded = unquote(url_path).lstrip('/')
    if not decoded or '\x00' in decoded:
        return None
    parts = [p for p in decoded.replace('\\', '/').split('/') if p]
    if not parts or any(p in ('.', '..') for p in parts):
        return None
    if parts[0] in BLOCKED_STATIC_PREFIXES or parts[0].lower() in BLOCKED_STATIC_NAMES:
        return None
    candidate = os.path.realpath(os.path.join(root_dir, *parts))
    if candidate != root_dir and not candidate.startswith(root_dir + os.sep):
        return None
    return candidate


def _build_pdf_bytes(lines):
    content = '\n'.join(lines)
    safe = content.replace('\\', '\\\\').replace('(', '\\(').replace(')', '\\)')
    text_ops = ''
    y = 750
    for line in safe.split('\n'):
        text_ops += f'BT /F1 10 Tf 40 {y} Td ({line}) Tj ET\n'
        y -= 14
        if y < 50:
            break
    stream = text_ops.encode('latin-1', errors='replace')
    pdf = b'%PDF-1.4\n'
    offsets = []
    offsets.append(len(pdf)); pdf += b'1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n'
    offsets.append(len(pdf)); pdf += b'2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n'
    offsets.append(len(pdf)); pdf += b'3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n'
    offsets.append(len(pdf)); pdf += f'4 0 obj\n<< /Length {len(stream)} >>\nstream\n'.encode() + stream + b'\nendstream\nendobj\n'
    offsets.append(len(pdf)); pdf += b'5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n'
    xref_offset = len(pdf)
    pdf += b'xref\n0 6\n0000000000 65535 f \n'
    for off in offsets:
        pdf += f'{off:010d} 00000 n \n'.encode()
    pdf += f'trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n'.encode()
    return pdf


def generate_analysis_report_pdf(url, result):
    lines = [
        'PhishGuard - URL Structural Inspection Report',
        '=' * 52,
        'Inspected URL: ' + str(url),
        'Assessment: ' + str(result.get('assessmentLabel', result.get('riskText', 'Unknown'))),
        'Structural Score: ' + str(result.get('structuralScore', result.get('score', 0))) + '/100',
        'Verification: Local structural inspection only (NOT live safety verification)',
        'Generated: ' + datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        '',
        'Indicators:',
        '-' * 52,
    ]
    for ind in result.get('indicators', []):
        lines.append(f'[{str(ind.get("type", "info")).upper()}] {ind.get("title", "")}')
        lines.append(f'   {ind.get("description", "")}')
    return _build_pdf_bytes(lines)


def send_email_with_pdf(to_email, pdf_bytes, subject, body, filename='report.pdf'):
    if not EMAIL_CONFIGURED:
        return False, 'Email not configured. Configure .env with Gmail App Password.'
    try:
        msg = MIMEMultipart()
        msg['From'] = f'{EMAIL_SENDER_NAME} <{GMAIL_ADDRESS}>'
        msg['To'] = to_email
        msg['Subject'] = subject
        msg.attach(MIMEText(body, 'plain'))
        part = MIMEBase('application', 'octet-stream')
        part.set_payload(pdf_bytes)
        encoders.encode_base64(part)
        part.add_header('Content-Disposition', f'attachment; filename="{filename}"')
        msg.attach(part)
        with smtplib.SMTP_SSL('smtp.gmail.com', 465) as server:
            server.login(GMAIL_ADDRESS, GMAIL_APP_PASSWORD)
            server.sendmail(GMAIL_ADDRESS, to_email, msg.as_string())
        return True, 'Email sent successfully!'
    except Exception as e:
        return False, str(e)


sessions = {}
pending_step2 = {}
rate_limits = {}


def is_rate_limited(ip, bucket, limit=15, window_sec=60):
    now = time.time()
    key = (ip, bucket)
    hits = [t for t in rate_limits.get(key, []) if now - t < window_sec]
    if len(hits) >= limit:
        rate_limits[key] = hits
        return True
    hits.append(now)
    rate_limits[key] = hits
    return False


def create_session(user_id, username):
    token = secrets.token_hex(32)
    sessions[token] = {
        'user_id': user_id,
        'username': username,
        'expires': time.time() + SESSION_TTL_SECONDS,
    }
    return token


def get_session(token):
    sess = sessions.get(token)
    if not sess:
        return None
    if time.time() > sess['expires']:
        sessions.pop(token, None)
        return None
    return sess


class PhishGuardHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _send_security_headers(self):
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'strict-origin-when-cross-origin')

    def send_json(self, data, status=200, extra_headers=None):
        body = json.dumps(data).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self._send_security_headers()
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def send_file(self, filepath, content_type='text/html; charset=utf-8'):
        try:
            with open(filepath, 'rb') as f:
                content = f.read()
            self.send_response(200)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(content)))
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(content)
        except OSError:
            self.send_json({'success': False, 'message': 'Not found'}, 404)

    def get_session_token(self):
        cookie_header = self.headers.get('Cookie', '')
        for part in cookie_header.split(';'):
            part = part.strip()
            if part.startswith('session='):
                return part[8:]
        return None

    def require_session(self):
        token = self.get_session_token()
        sess = get_session(token) if token else None
        if not sess:
            self.send_json({'success': False, 'message': 'Not authenticated'}, 401)
            return None
        return sess

    def get_body(self):
        try:
            length = int(self.headers.get('Content-Length', 0))
        except ValueError:
            return None
        if length < 0 or length > MAX_BODY_BYTES:
            return None
        if length == 0:
            return {}
        try:
            raw = self.rfile.read(length).decode('utf-8')
            data = json.loads(raw)
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def get_content_type(self, path):
        ext = os.path.splitext(path)[1].lower()
        types = {
            '.html': 'text/html; charset=utf-8',
            '.css': 'text/css; charset=utf-8',
            '.js': 'application/javascript; charset=utf-8',
            '.mjs': 'application/javascript; charset=utf-8',
            '.json': 'application/json; charset=utf-8',
            '.png': 'image/png',
            '.jpg': 'image/jpeg',
            '.svg': 'image/svg+xml',
            '.ico': 'image/x-icon',
        }
        return types.get(ext, 'application/octet-stream')

    def do_GET(self):
        path = urlparse(self.path).path

        if path in ('/ai-password', '/ai-password/'):
            self.send_response(302)
            self.send_header('Location', '/ai-password/index.html')
            self.end_headers()
            return

        if path.startswith('/ai-password/'):
            ai_dir = os.path.realpath(os.path.join(BASE_DIR, 'AI password'))
            resolved = resolve_safe_path(ai_dir, path[len('/ai-password/'):])
            if resolved and os.path.isfile(resolved):
                self.send_file(resolved, self.get_content_type(resolved))
            else:
                self.send_json({'success': False, 'message': 'Not found'}, 404)
            return

        if path == '/api/me':
            sess = self.require_session()
            if not sess:
                return
            conn = get_db()
            user = conn.execute(
                'SELECT id, username, email, created_at, last_login FROM users WHERE id = ?',
                (sess['user_id'],),
            ).fetchone()
            conn.close()
            if not user:
                self.send_json({'success': False, 'message': 'User not found'}, 401)
                return
            self.send_json({'success': True, 'user': dict(user)})
            return

        if path == '/api/login-history':
            sess = self.require_session()
            if not sess:
                return
            conn = get_db()
            rows = conn.execute(
                'SELECT login_time, ip_address, success FROM login_logs WHERE user_id = ? ORDER BY login_time DESC LIMIT 10',
                (sess['user_id'],),
            ).fetchall()
            conn.close()
            self.send_json({'success': True, 'history': [dict(r) for r in rows]})
            return

        if path in ('/', ''):
            token = self.get_session_token()
            sess = get_session(token) if token else None
            self.send_response(302)
            self.send_header('Location', '/index.html' if sess else '/login.html')
            self.end_headers()
            return

        resolved = resolve_safe_path(BASE_DIR, path)
        if resolved and os.path.isfile(resolved):
            self.send_file(resolved, self.get_content_type(resolved))
        else:
            self.send_json({'success': False, 'message': 'Not found'}, 404)

    def do_POST(self):
        path = urlparse(self.path).path
        ip = self.client_address[0]

        if path == '/api/register':
            if is_rate_limited(ip, 'register', 10, 60):
                self.send_json({'success': False, 'message': 'Too many requests. Try again later.'}, 429)
                return
            body = self.get_body()
            if body is None:
                self.send_json({'success': False, 'message': 'Invalid JSON payload.'}, 400)
                return
            username = str(body.get('username') or '').strip()
            email = str(body.get('email') or '').strip().lower()
            secret_nickname = str(body.get('secret_nickname') or '').strip()
            password = str(body.get('password') or '')

            if not username or not email or not secret_nickname or not password:
                self.send_json({'success': False, 'message': 'All fields are required.'}, 400)
                return
            if len(username) < 2 or len(secret_nickname) < 3 or len(password) < 8:
                self.send_json({'success': False, 'message': 'Check minimum field lengths (password >= 8).'}, 400)
                return
            if '@' not in email or '.' not in email:
                self.send_json({'success': False, 'message': 'Please enter a valid email address.'}, 400)
                return

            conn = get_db()
            if conn.execute('SELECT id FROM users WHERE email = ?', (email,)).fetchone():
                conn.close()
                self.send_json({'success': False, 'message': 'An account with this email already exists.'}, 409)
                return

            pwd_hash, salt = hash_secret(password)
            nick_hash = hash_nickname(secret_nickname)
            cursor = conn.execute(
                'INSERT INTO users (username, email, secret_nickname, password_hash, salt) VALUES (?, ?, ?, ?, ?)',
                (username, email, nick_hash, pwd_hash, salt),
            )
            user_id = cursor.lastrowid
            conn.commit()
            conn.close()

            token = create_session(user_id, username)
            self.send_json(
                {'success': True, 'message': 'Account created successfully!', 'user': {'id': user_id, 'username': username, 'email': email}},
                201,
                {'Set-Cookie': f'session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL_SECONDS}'},
            )
            return

        if path == '/api/login/step1':
            if is_rate_limited(ip, 'login1', 15, 60):
                self.send_json({'success': False, 'message': 'Too many attempts. Try again later.'}, 429)
                return
            body = self.get_body()
            if body is None:
                self.send_json({'success': False, 'message': 'Invalid JSON payload.'}, 400)
                return
            email = str(body.get('email') or '').strip().lower()
            secret_nickname = str(body.get('secret_nickname') or '').strip()
            if not email or not secret_nickname:
                self.send_json({'success': False, 'message': 'Email and secret nickname are required.'}, 400)
                return

            conn = get_db()
            user = conn.execute('SELECT * FROM users WHERE email = ?', (email,)).fetchone()
            conn.close()
            if not user or not verify_nickname(secret_nickname, user['secret_nickname']):
                self.send_json({'success': False, 'message': 'Invalid email or secret nickname.'}, 401)
                return

            step_token = secrets.token_hex(16)
            pending_step2[step_token] = {
                'user_id': user['id'],
                'email': email,
                'expires': time.time() + STEP_TOKEN_TTL_SECONDS,
            }
            self.send_json({
                'success': True,
                'message': 'Step 1 verified! Please enter your password.',
                'step_token': step_token,
                'username': user['username'],
            })
            return

        if path == '/api/login/step2':
            if is_rate_limited(ip, 'login2', 15, 60):
                self.send_json({'success': False, 'message': 'Too many attempts. Try again later.'}, 429)
                return
            body = self.get_body()
            if body is None:
                self.send_json({'success': False, 'message': 'Invalid JSON payload.'}, 400)
                return
            step_token = str(body.get('step_token') or '')
            password = str(body.get('password') or '')
            if not step_token or not password:
                self.send_json({'success': False, 'message': 'Missing step token or password.'}, 400)
                return

            pending = pending_step2.pop(step_token, None)
            if not pending or time.time() > pending['expires']:
                self.send_json({'success': False, 'message': 'Session expired. Please start login again.'}, 401)
                return

            conn = get_db()
            user = conn.execute('SELECT * FROM users WHERE id = ?', (pending['user_id'],)).fetchone()
            if not user:
                conn.close()
                self.send_json({'success': False, 'message': 'User not found.'}, 401)
                return

            if not verify_secret(password, user['password_hash'], user['salt']):
                conn.execute('INSERT INTO login_logs (user_id, ip_address, success) VALUES (?, ?, 0)', (user['id'], ip))
                conn.commit()
                conn.close()
                self.send_json({'success': False, 'message': 'Incorrect password.'}, 401)
                return

            conn.execute('UPDATE users SET last_login = datetime("now") WHERE id = ?', (user['id'],))
            conn.execute('INSERT INTO login_logs (user_id, ip_address, success) VALUES (?, ?, 1)', (user['id'], ip))
            conn.commit()
            conn.close()

            token = create_session(user['id'], user['username'])
            self.send_json(
                {'success': True, 'message': 'Login successful!', 'user': {'id': user['id'], 'username': user['username'], 'email': user['email']}},
                200,
                {'Set-Cookie': f'session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL_SECONDS}'},
            )
            return

        if path == '/api/logout':
            token = self.get_session_token()
            if token:
                sessions.pop(token, None)
            self.send_json(
                {'success': True, 'message': 'Logged out.'},
                200,
                {'Set-Cookie': 'session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0'},
            )
            return

        if path == '/api/profile':
            sess = self.require_session()
            if not sess:
                return
            body = self.get_body()
            if body is None:
                self.send_json({'success': False, 'message': 'Invalid JSON payload.'}, 400)
                return
            username = str(body.get('username') or '').strip()
            if len(username) < 2 or len(username) > 60:
                self.send_json({'success': False, 'message': 'Name must be between 2 and 60 characters.'}, 400)
                return
            conn = get_db()
            conn.execute('UPDATE users SET username = ? WHERE id = ?', (username, sess['user_id']))
            conn.commit()
            user = conn.execute(
                'SELECT id, username, email, created_at, last_login FROM users WHERE id = ?',
                (sess['user_id'],),
            ).fetchone()
            conn.close()
            sess['username'] = username
            self.send_json({'success': True, 'message': 'Name updated successfully.', 'user': dict(user)})
            return

        if path == '/api/change-password':
            sess = self.require_session()
            if not sess:
                return
            body = self.get_body()
            if body is None:
                self.send_json({'success': False, 'message': 'Invalid JSON payload.'}, 400)
                return
            current_password = str(body.get('currentPassword') or '')
            new_password = str(body.get('newPassword') or '')
            if not current_password or not new_password:
                self.send_json({'success': False, 'message': 'Current and new passwords are required.'}, 400)
                return
            if len(new_password) < 8 or len(new_password) > 128:
                self.send_json({'success': False, 'message': 'New password must be between 8 and 128 characters.'}, 400)
                return
            conn = get_db()
            user = conn.execute('SELECT id, password_hash, salt FROM users WHERE id = ?', (sess['user_id'],)).fetchone()
            if not user:
                conn.close()
                self.send_json({'success': False, 'message': 'User not found.'}, 404)
                return
            if not verify_secret(current_password, user['password_hash'], user['salt']):
                conn.close()
                self.send_json({'success': False, 'message': 'Current password is incorrect.'}, 401)
                return
            pwd_hash, salt = hash_secret(new_password)
            conn.execute('UPDATE users SET password_hash = ?, salt = ? WHERE id = ?', (pwd_hash, salt, sess['user_id']))
            conn.commit()
            conn.close()
            self.send_json({'success': True, 'message': 'Password updated in database.'})
            return

        if path == '/api/send-report':
            sess = self.require_session()
            if not sess:
                return
            body = self.get_body()
            if body is None:
                self.send_json({'success': False, 'message': 'Invalid JSON payload.'}, 400)
                return
            url = body.get('url')
            result = body.get('result')
            if not url or not isinstance(result, dict):
                self.send_json({'success': False, 'message': 'URL and analysis result are required.'}, 400)
                return
            conn = get_db()
            user = conn.execute('SELECT email FROM users WHERE id = ?', (sess['user_id'],)).fetchone()
            conn.close()
            if not user:
                self.send_json({'success': False, 'message': 'User not found.'}, 404)
                return
            pdf_bytes = generate_analysis_report_pdf(url, result)
            ok, msg = send_email_with_pdf(
                user['email'],
                pdf_bytes,
                'PhishGuard Structural Inspection Report',
                f'Attached is your structural URL inspection report for: {url}',
                'phishguard_report.pdf',
            )
            self.send_json({'success': ok, 'message': msg}, 200 if ok else 500)
            return

        self.send_json({'success': False, 'message': 'Not found'}, 404)


if __name__ == '__main__':
    init_db()
    server = HTTPServer(('127.0.0.1', 3000), PhishGuardHandler)
    print('PhishGuard Server running at http://127.0.0.1:3000')
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()
