# server.py - PhishGuard Authentication Server (Python + SQLite) with 2-Step Login
import sqlite3
import os
import hashlib
import secrets
import json
import smtplib
import struct
from datetime import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, unquote
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.base import MIMEBase
from email import encoders

# Load email config
try:
    from email_config import GMAIL_ADDRESS, GMAIL_APP_PASSWORD, EMAIL_SENDER_NAME, EMAIL_SUBJECT
    EMAIL_CONFIGURED = GMAIL_ADDRESS != 'your_gmail@gmail.com'
except ImportError:
    GMAIL_ADDRESS = ''
    GMAIL_APP_PASSWORD = ''
    EMAIL_SENDER_NAME = 'PhishGuard Security'
    EMAIL_SUBJECT = 'Your Password History - PhishGuard'
    EMAIL_CONFIGURED = False

# ─── Database Setup ───────────────────────────────────────────────────────────
DB_PATH = os.path.join(os.path.dirname(__file__), 'users.db')

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    # Users table — now includes secret_nickname column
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
    # Add secret_nickname column if upgrading from old DB
    try:
        conn.execute("ALTER TABLE users ADD COLUMN secret_nickname TEXT NOT NULL DEFAULT 'unknown'")
    except Exception:
        pass  # Column already exists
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
    # Password history table — stores generated passwords per user email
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
    print('Database initialized at: ' + DB_PATH)

# ─── PDF Generation (pure Python, no external libs) ───────────────────────────
def generate_pdf(email, records):
    """Generate a simple PDF with password history. Returns bytes."""
    lines = []
    lines.append('PhishGuard - Password History Report')
    lines.append('=' * 50)
    lines.append('Email: ' + email)
    lines.append('Generated: ' + datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
    lines.append('Total passwords: ' + str(len(records)))
    lines.append('')
    lines.append('-' * 50)
    for i, r in enumerate(records, 1):
        lines.append(f'{i}. Platform: {r["platform"] or "General"}')
        lines.append(f'   Password: {r["generated_password"]}')
        lines.append(f'   Strength: {r["strength"] or "N/A"}')
        lines.append(f'   Date: {r["created_at"]}')
        lines.append('')
    lines.append('-' * 50)
    lines.append('IMPORTANT: Keep this file secure and delete after use.')
    lines.append('PhishGuard - Advanced Security Tools')

    # Build a minimal valid PDF manually
    content = '\n'.join(lines)
    # Escape special PDF chars
    safe = content.replace('\\', '\\\\').replace('(', '\\(').replace(')', '\\)')
    # Split into lines for PDF text rendering
    pdf_lines = safe.split('\n')
    text_ops = ''
    y = 750
    for line in pdf_lines:
        text_ops += f'BT /F1 10 Tf 40 {y} Td ({line}) Tj ET\n'
        y -= 14
        if y < 50:
            break  # simple single-page limit

    stream = text_ops.encode('latin-1', errors='replace')
    stream_len = len(stream)

    pdf = b'%PDF-1.4\n'
    offsets = []

    # Object 1: catalog
    offsets.append(len(pdf))
    pdf += b'1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n'

    # Object 2: pages
    offsets.append(len(pdf))
    pdf += b'2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n'

    # Object 3: page
    offsets.append(len(pdf))
    pdf += b'3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n'

    # Object 4: content stream
    offsets.append(len(pdf))
    pdf += f'4 0 obj\n<< /Length {stream_len} >>\nstream\n'.encode()
    pdf += stream
    pdf += b'\nendstream\nendobj\n'

    # Object 5: font
    offsets.append(len(pdf))
    pdf += b'5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n'

    # xref
    xref_offset = len(pdf)
    pdf += f'xref\n0 6\n0000000000 65535 f \n'.encode()
    for off in offsets:
        pdf += f'{off:010d} 00000 n \n'.encode()
    pdf += f'trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n'.encode()
    return pdf

# ─── Email Sending ────────────────────────────────────────────────────────────
def send_email_with_pdf(to_email, pdf_bytes, reason):
    if not EMAIL_CONFIGURED:
        return False, 'Email not configured. Please edit email_config.py first.'
    try:
        msg = MIMEMultipart()
        msg['From'] = f'{EMAIL_SENDER_NAME} <{GMAIL_ADDRESS}>'
        msg['To'] = to_email
        msg['Subject'] = EMAIL_SUBJECT

        body = f'''Hello,

You requested your password history from PhishGuard.
Reason provided: {reason}

Please find your password history attached as a PDF.

IMPORTANT SECURITY NOTICE:
- Delete this email after saving the PDF securely
- Never share your passwords with anyone
- Consider using a password manager

Stay safe,
PhishGuard Security Team
'''
        msg.attach(MIMEText(body, 'plain'))

        part = MIMEBase('application', 'octet-stream')
        part.set_payload(pdf_bytes)
        encoders.encode_base64(part)
        part.add_header('Content-Disposition', 'attachment; filename="password_history.pdf"')
        msg.attach(part)

        with smtplib.SMTP_SSL('smtp.gmail.com', 465) as server:
            server.login(GMAIL_ADDRESS, GMAIL_APP_PASSWORD)
            server.sendmail(GMAIL_ADDRESS, to_email, msg.as_string())
        return True, 'Email sent successfully!'
    except Exception as e:
        return False, str(e)

def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_hex(32)
    pwd_hash = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 310000)
    return pwd_hash.hex(), salt

def verify_password(password, stored_hash, salt):
    computed, _ = hash_password(password, salt)
    return secrets.compare_digest(computed, stored_hash)

# ─── Session Store (in-memory) ────────────────────────────────────────────────
sessions = {}
# Temporary store for step-1 verified users (email verified + nickname verified, awaiting password)
pending_step2 = {}

def create_session(user_id, username):
    token = secrets.token_hex(32)
    sessions[token] = {'user_id': user_id, 'username': username, 'created': datetime.now().isoformat()}
    return token

def get_session(token):
    return sessions.get(token)

def delete_session(token):
    sessions.pop(token, None)

# ─── HTTP Handler ─────────────────────────────────────────────────────────────
class PhishGuardHandler(BaseHTTPRequestHandler):

    def log_message(self, format, *args):
        pass

    def send_json(self, data, status=200, extra_headers=None):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', len(body))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def send_file(self, filepath, content_type='text/html'):
        try:
            with open(filepath, 'rb') as f:
                content = f.read()
            self.send_response(200)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', len(content))
            self.end_headers()
            self.wfile.write(content)
        except FileNotFoundError:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b'404 Not Found')

    def get_session_token(self):
        cookie_header = self.headers.get('Cookie', '')
        for part in cookie_header.split(';'):
            part = part.strip()
            if part.startswith('session='):
                return part[8:]
        return None

    def get_body(self):
        length = int(self.headers.get('Content-Length', 0))
        if length:
            return json.loads(self.rfile.read(length).decode())
        return {}

    def get_content_type(self, path):
        ext = os.path.splitext(path)[1].lower()
        types = {
            '.html': 'text/html', '.css': 'text/css',
            '.js': 'application/javascript', '.json': 'application/json',
            '.png': 'image/png', '.jpg': 'image/jpeg',
            '.svg': 'image/svg+xml', '.ico': 'image/x-icon',
        }
        return types.get(ext, 'application/octet-stream')

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == '/api/me':
            token = self.get_session_token()
            session = get_session(token) if token else None
            if not session:
                self.send_json({'success': False, 'message': 'Not authenticated'}, 401)
                return
            conn = get_db()
            user = conn.execute('SELECT id, username, email, created_at, last_login FROM users WHERE id = ?',
                                (session['user_id'],)).fetchone()
            conn.close()
            if not user:
                self.send_json({'success': False, 'message': 'User not found'}, 401)
                return
            self.send_json({'success': True, 'user': dict(user)})
            return

        if path == '/api/login-history':
            token = self.get_session_token()
            session = get_session(token) if token else None
            if not session:
                self.send_json({'success': False, 'message': 'Not authenticated'}, 401)
                return
            conn = get_db()
            rows = conn.execute(
                'SELECT login_time, ip_address, success FROM login_logs WHERE user_id = ? ORDER BY login_time DESC LIMIT 10',
                (session['user_id'],)
            ).fetchall()
            conn.close()
            self.send_json({'success': True, 'history': [dict(r) for r in rows]})
            return

        if path == '/' or path == '':
            token = self.get_session_token()
            session = get_session(token) if token else None
            self.send_response(302)
            self.send_header('Location', '/index.html' if session else '/login.html')
            self.end_headers()
            return

        base_dir = os.path.dirname(__file__)
        decoded_path = unquote(path.lstrip('/'))
        file_path = os.path.join(base_dir, decoded_path)
        if os.path.isfile(file_path):
            self.send_file(file_path, self.get_content_type(file_path))
        else:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b'404 Not Found')

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path

        # ── Register ──────────────────────────────────────────────────────────
        if path == '/api/register':
            body = self.get_body()
            username        = (body.get('username') or '').strip()
            email           = (body.get('email') or '').strip().lower()
            secret_nickname = (body.get('secret_nickname') or '').strip()
            password        = body.get('password') or ''

            if not username or not email or not secret_nickname or not password:
                self.send_json({'success': False, 'message': 'All fields are required.'}, 400)
                return
            if len(username) < 2:
                self.send_json({'success': False, 'message': 'Name must be at least 2 characters.'}, 400)
                return
            if '@' not in email or '.' not in email:
                self.send_json({'success': False, 'message': 'Please enter a valid email address.'}, 400)
                return
            if len(secret_nickname) < 3:
                self.send_json({'success': False, 'message': 'Secret nickname must be at least 3 characters.'}, 400)
                return
            if len(password) < 6:
                self.send_json({'success': False, 'message': 'Password must be at least 6 characters.'}, 400)
                return

            conn = get_db()
            if conn.execute('SELECT id FROM users WHERE email = ?', (email,)).fetchone():
                conn.close()
                self.send_json({'success': False, 'message': 'An account with this email already exists.'}, 409)
                return

            pwd_hash, salt = hash_password(password)
            cursor = conn.execute(
                'INSERT INTO users (username, email, secret_nickname, password_hash, salt) VALUES (?, ?, ?, ?, ?)',
                (username, email, secret_nickname, pwd_hash, salt)
            )
            user_id = cursor.lastrowid
            conn.commit()
            conn.close()

            token = create_session(user_id, username)
            print('New user registered: ' + email)

            self.send_response(201)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Set-Cookie', f'session={token}; Path=/; HttpOnly; Max-Age=86400')
            self.end_headers()
            self.wfile.write(json.dumps({
                'success': True,
                'message': 'Account created successfully!',
                'user': {'id': user_id, 'username': username, 'email': email}
            }).encode())
            return

        # ── Login Step 1: verify email + secret nickname ───────────────────────
        if path == '/api/login/step1':
            body = self.get_body()
            email           = (body.get('email') or '').strip().lower()
            secret_nickname = (body.get('secret_nickname') or '').strip()

            if not email or not secret_nickname:
                self.send_json({'success': False, 'message': 'Email and secret nickname are required.'}, 400)
                return

            conn = get_db()
            user = conn.execute('SELECT * FROM users WHERE email = ?', (email,)).fetchone()
            conn.close()

            # Use constant-time comparison to avoid timing attacks
            if not user or not secrets.compare_digest(
                user['secret_nickname'].lower(), secret_nickname.lower()
            ):
                self.send_json({'success': False, 'message': 'Invalid email or secret nickname.'}, 401)
                return

            # Step 1 passed — store a temporary token to link step1 → step2
            step_token = secrets.token_hex(16)
            pending_step2[step_token] = {'user_id': user['id'], 'email': email}

            self.send_json({
                'success': True,
                'message': 'Step 1 verified! Please enter your password.',
                'step_token': step_token,
                'username': user['username']
            })
            return

        # ── Login Step 2: verify password ─────────────────────────────────────
        if path == '/api/login/step2':
            body = self.get_body()
            step_token = body.get('step_token') or ''
            password   = body.get('password') or ''
            ip         = self.client_address[0]

            if not step_token or not password:
                self.send_json({'success': False, 'message': 'Missing step token or password.'}, 400)
                return

            pending = pending_step2.pop(step_token, None)
            if not pending:
                self.send_json({'success': False, 'message': 'Session expired. Please start login again.'}, 401)
                return

            conn = get_db()
            user = conn.execute('SELECT * FROM users WHERE id = ?', (pending['user_id'],)).fetchone()
            if not user:
                conn.close()
                self.send_json({'success': False, 'message': 'User not found.'}, 401)
                return

            if not verify_password(password, user['password_hash'], user['salt']):
                conn.execute('INSERT INTO login_logs (user_id, ip_address, success) VALUES (?, ?, 0)',
                             (user['id'], ip))
                conn.commit()
                conn.close()
                self.send_json({'success': False, 'message': 'Incorrect password.'}, 401)
                return

            conn.execute('UPDATE users SET last_login = datetime("now") WHERE id = ?', (user['id'],))
            conn.execute('INSERT INTO login_logs (user_id, ip_address, success) VALUES (?, ?, 1)',
                         (user['id'], ip))
            conn.commit()
            conn.close()

            token = create_session(user['id'], user['username'])
            print('User logged in: ' + user['email'])

            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Set-Cookie', f'session={token}; Path=/; HttpOnly; Max-Age=86400')
            self.end_headers()
            self.wfile.write(json.dumps({
                'success': True,
                'message': 'Login successful!',
                'user': {'id': user['id'], 'username': user['username'], 'email': user['email']}
            }).encode())
            return

        # ── Logout ────────────────────────────────────────────────────────────
        if path == '/api/logout':
            token = self.get_session_token()
            if token:
                delete_session(token)
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Set-Cookie', 'session=; Path=/; HttpOnly; Max-Age=0')
            self.end_headers()
            self.wfile.write(json.dumps({'success': True, 'message': 'Logged out.'}).encode())
            return

        # ── Save Generated Password ───────────────────────────────────────────
        if path == '/api/save-password':
            body = self.get_body()
            email    = (body.get('email') or '').strip().lower()
            platform = (body.get('platform') or '').strip()
            password = body.get('password') or ''
            strength = body.get('strength') or ''

            if not email or not password:
                self.send_json({'success': False, 'message': 'Email and password are required.'}, 400)
                return

            conn = get_db()
            conn.execute(
                'INSERT INTO password_history (email, platform, generated_password, strength) VALUES (?, ?, ?, ?)',
                (email, platform, password, strength)
            )
            conn.commit()
            conn.close()
            self.send_json({'success': True, 'message': 'Password saved to history.'})
            return

        # ── Request Password History (generates PDF + sends email) ────────────
        if path == '/api/request-history':
            body = self.get_body()
            email  = (body.get('email') or '').strip().lower()
            reason = (body.get('reason') or '').strip()

            if not email or not reason:
                self.send_json({'success': False, 'message': 'Email and reason are required.'}, 400)
                return
            if '@' not in email:
                self.send_json({'success': False, 'message': 'Please enter a valid email.'}, 400)
                return

            conn = get_db()
            rows = conn.execute(
                'SELECT platform, generated_password, strength, created_at FROM password_history WHERE email = ? ORDER BY created_at DESC',
                (email,)
            ).fetchall()
            conn.close()

            if not rows:
                self.send_json({'success': False, 'message': 'No password history found for this email.'}, 404)
                return

            records = [dict(r) for r in rows]
            pdf_bytes = generate_pdf(email, records)
            ok, msg = send_email_with_pdf(email, pdf_bytes, reason)

            if ok:
                self.send_json({'success': True, 'message': f'PDF with {len(records)} password(s) sent to {email}!'})
            else:
                self.send_json({'success': False, 'message': 'Could not send email: ' + msg}, 500)
            return

        self.send_json({'success': False, 'message': 'Not found'}, 404)



# ─── Start Server ─────────────────────────────────────────────────────────────
if __name__ == '__main__':
    init_db()
    server = HTTPServer(('localhost', 3000), PhishGuardHandler)
    print('')
    print('PhishGuard Server Running!')
    print('Open: http://localhost:3000')
    print('Login: http://localhost:3000/login.html')
    print('Press Ctrl+C to stop.')
    print('')
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print('\nServer stopped.')
        server.server_close()
