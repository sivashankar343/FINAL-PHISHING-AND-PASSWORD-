import os

# email_config.py — Gmail SMTP Configuration for PhishGuard
# Configure GMAIL_ADDRESS and GMAIL_APP_PASSWORD in '.env' (never commit real secrets).


def load_env():
    """Load key=value pairs from .env without crashing on comments or malformed lines."""
    env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), '.env')
    if not os.path.isfile(env_path):
        return
    with open(env_path, 'r', encoding='utf-8') as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line or line.startswith('#') or '=' not in line:
                continue
            key, value = line.split('=', 1)
            key = key.strip()
            value = value.strip()
            if key and key not in os.environ:
                os.environ[key] = value


load_env()

GMAIL_ADDRESS = os.getenv('GMAIL_ADDRESS', 'your_gmail@gmail.com')
GMAIL_APP_PASSWORD = os.getenv('GMAIL_APP_PASSWORD', 'xxxx xxxx xxxx xxxx')

EMAIL_SENDER_NAME = 'PhishGuard Security'
EMAIL_SUBJECT = 'Your Password History - PhishGuard'
