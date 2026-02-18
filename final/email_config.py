# email_config.py — Gmail SMTP Configuration for PhishGuard
# ─────────────────────────────────────────────────────────────
# HOW TO SET UP:
# 1. Go to https://myaccount.google.com/apppasswords
# 2. Sign in to the Gmail you want to send FROM
# 3. Select "Mail" + "Windows Computer" → Generate
# 4. Copy the 16-character app password and paste below
# ─────────────────────────────────────────────────────────────

GMAIL_ADDRESS = "your_gmail@gmail.com"   # <-- change this
GMAIL_APP_PASSWORD = "xxxx xxxx xxxx xxxx"  # <-- paste your app password here

# Email appearance
EMAIL_SENDER_NAME = "PhishGuard Security"
EMAIL_SUBJECT = "Your Password History - PhishGuard"
