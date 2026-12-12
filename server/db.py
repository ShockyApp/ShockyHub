import hashlib
import secrets
import sqlite3
from pathlib import Path

from . import config

Path(config.DB_PATH).parent.mkdir(parents=True, exist_ok=True)
# One connection, used only from the event loop, so no locking needed. Endpoints and dependencies must all be async:
# FastAPI runs plain `def` ones in threads, and two threads on one connection get each other's rows (and logins).
db = sqlite3.connect(config.DB_PATH, check_same_thread=False, isolation_level=None)
db.row_factory = sqlite3.Row
db.executescript("""
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;  -- no disk sync per command; a power cut can lose the last few writes, not corrupt the file
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE, pw_hash TEXT NOT NULL,
    confirmed INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL,
    username TEXT,  -- permanent once confirmed, or chosen once after login if missing
    -- two-factor login: on once totp_last (the last 30 s step used, so a code works once) is set; recovery codes hashed, as JSON
    totp_secret TEXT, totp_last INTEGER, recovery_codes TEXT,
    invite TEXT);  -- token_hash of the invite an unconfirmed account signed up with
CREATE UNIQUE INDEX IF NOT EXISTS users_username ON users (username COLLATE NOCASE);
-- No account ID, email or original spelling is needed to prevent reuse.
CREATE TABLE IF NOT EXISTS retired_usernames (name_hash TEXT PRIMARY KEY) WITHOUT ROWID;
-- Invite links open the sign-up page while sign-ups are closed. Used up when the new account is confirmed, so a typo in
-- the email doesn't waste one. sent_to is only for the admin's list.
CREATE TABLE IF NOT EXISTS invites (
    id INTEGER PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, sent_to TEXT NOT NULL, expires_at REAL NOT NULL);
-- scopes: JSON subset of read/control. Control limits work like a share link's; shocker_ids NULL = all shockers
CREATE TABLE IF NOT EXISTS api_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, key_hash TEXT NOT NULL UNIQUE, scopes TEXT NOT NULL,
    shocker_ids TEXT, types TEXT NOT NULL, max_intensity INTEGER NOT NULL, max_duration_ms INTEGER NOT NULL,
    created_at REAL NOT NULL, last_used_at REAL,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY, expires_at REAL NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS email_tokens (
    token_hash TEXT PRIMARY KEY, purpose TEXT NOT NULL, expires_at REAL NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE);
-- AUTOINCREMENT so a deleted shocker's id is never reused by someone else's (share links store ids)
-- hotspot_pass: WPA2 password of the device's fallback setup hotspot. Shown to the owner, so stored in plain text;
-- it only guards the local hotspot, never the account or the server.
-- pair_hash/pair_expires: a short single-use pairing code, typed into the hotspot page and traded for a token.
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, hotspot_pass TEXT,
    pair_hash TEXT UNIQUE, pair_expires REAL);
CREATE TABLE IF NOT EXISTS shockers (
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, rf_id INTEGER NOT NULL,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE);
-- Every command sent to a shocker. via: web / api / share; label: key or share name; who: nickname or @username, never an email.
-- Shocker name is copied so the log still reads right after a shocker is deleted.
CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, shocker TEXT NOT NULL, type TEXT NOT NULL,
    intensity INTEGER NOT NULL, duration_ms INTEGER NOT NULL, via TEXT NOT NULL, label TEXT, who TEXT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS logs_user ON logs (user_id, id);
CREATE INDEX IF NOT EXISTS logs_source ON logs (user_id, via, label, id);
-- cooldown_s: wait after each action ends, for everyone using the link; busy_until: when its last action ends
-- Keep the first recipient in the original columns for compatibility. Additional names map to
-- account IDs (or null until first use). Never release a binding when an account is renamed.
CREATE TABLE IF NOT EXISTS shares (
    token TEXT PRIMARY KEY, name TEXT NOT NULL, shocker_ids TEXT NOT NULL, types TEXT NOT NULL,
    max_intensity INTEGER NOT NULL, max_duration_ms INTEGER NOT NULL, expires_at REAL,
    cooldown_s INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0, busy_until REAL NOT NULL DEFAULT 0,
    login_only INTEGER NOT NULL DEFAULT 0, username TEXT, username_id INTEGER, extra_accounts TEXT NOT NULL DEFAULT '{}',
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE);
""")

if not any(col["name"] == "extra_accounts" for col in db.execute("PRAGMA table_info(shares)")):
    db.execute("ALTER TABLE shares ADD COLUMN extra_accounts TEXT NOT NULL DEFAULT '{}'")


def new_hotspot_pass() -> str:
    """12 characters without look-alikes (no 0/o, 1/l/i), easy to type on a phone."""
    return "".join(secrets.choice("abcdefghjkmnpqrstuvwxyz23456789") for _ in range(12))


def looks(name: str | None) -> str | None:
    """Usernames that look the same give the same answer: bob and b0b, Iisa and lisa, sam_1 and sam-l."""
    return name and name.lower().translate(str.maketrans("01l5_", "oiis-")).replace("rn", "m")


db.create_function("looks", 1, looks, deterministic=True)  # for queries only: in an index, other SQLite tools couldn't write to the table


def one(sql: str, *args):
    return db.execute(sql, args).fetchone()


def rows(sql: str, *args) -> list[dict]:
    return [dict(r) for r in db.execute(sql, args)]


def sha(token: str) -> str:
    """Secrets (sessions, API keys, device tokens, email links) are stored hashed, so a leaked DB can't be replayed."""
    return hashlib.sha256(token.encode()).hexdigest()
