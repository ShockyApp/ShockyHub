"""All settings come from environment variables (see .env.example)."""
import os
from pathlib import Path


def _flag(name: str, default: str) -> bool:
    return os.environ.get(name, default).strip().lower() in ("1", "true", "yes", "on")


DB_PATH = os.environ.get("DB_PATH", "data/shock.db")
FIRMWARE_DIR = Path(os.environ.get("FIRMWARE_DIR", "firmware/build"))  # filled by the Docker build
BASE_URL = os.environ.get("BASE_URL", "http://localhost:8000").rstrip("/")  # used in emailed links, never the Host header
SECURE_COOKIES = BASE_URL.startswith("https://")

REGISTRATION_OPEN = _flag("REGISTRATION_OPEN", "true")
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "").strip().lower()

CONTACT = os.environ.get("CONTACT", "").strip()  # shown on the terms and privacy page

TURNSTILE_SITE_KEY = os.environ.get("TURNSTILE_SITE_KEY", "")
TURNSTILE_SECRET = os.environ.get("TURNSTILE_SECRET", "")  # empty = captcha off (dev/tests only)

SMTP_HOST = os.environ.get("SMTP_HOST", "")  # empty = emails are logged instead of sent (dev/tests only)
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SMTP_USER", "")
SMTP_PASS = os.environ.get("SMTP_PASS", "")
SMTP_FROM = os.environ.get("SMTP_FROM", "Shocky <noreply@localhost>")

MAX_DURATION_MS = 30_000
# Per-account caps so one account can't fill the database
MAX_DEVICES, MAX_SHOCKERS, MAX_SHARES, MAX_KEYS = 10, 30, 50, 20
MAX_COMMANDS = 100, 10  # commands per seconds, for each account; stop doesn't count
MAX_SHARE_COMMANDS = (10, 10), (100, 600)  # the same for each share link, all its visitors together; both must allow it
MAX_LISTENERS = 20  # live API connections receiving events, per account
MAX_LOGS = 1000  # newest log entries kept per source (website, each key, each link), so one can't push out the others
MAX_LOGS_TOTAL = 10_000  # and per account, checked hourly
USERNAME_DAYS = 90  # between username changes; the first choice doesn't count
UNCONFIRMED_DAYS = 7  # then a sign-up that never confirmed its email is deleted
LOG_DAYS = 30  # and none older than this; terms.html states these numbers
