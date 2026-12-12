"""Accounts: register, email confirmation, login, password reset, sessions, API keys."""
import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import time
from urllib.parse import urlencode
from urllib.request import urlopen

from typing import Callable, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from . import config, link, mail
from .db import db, looks, one, rows, sha

router = APIRouter(prefix="/api/auth")
SESSION_SECONDS = 30 * 86400
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


# ---- passwords (stdlib scrypt, ~16 MB / ~50 ms per hash) ----

def _scrypt(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)


async def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    return f"scrypt${salt.hex()}${(await asyncio.to_thread(_scrypt, password, salt)).hex()}"


async def check_password(password: str, stored: str) -> bool:
    _, salt, digest = stored.split("$")
    return hmac.compare_digest((await asyncio.to_thread(_scrypt, password, bytes.fromhex(salt))).hex(), digest)


DUMMY_HASH = f"scrypt${'00' * 16}${_scrypt('x', bytes(16)).hex()}"  # checked for unknown emails, so timing doesn't reveal accounts


# ---- abuse protection ----

_hits: dict[str, list[float]] = {}


def allow(key: str, n: int, per: float) -> bool:
    # shortcut: in-memory, per process, resets on restart; fine for one container, use Redis if you ever run several
    now = time.time()
    recent = [t for t in _hits.get(key, ()) if t > now - per]  # .get: never store an empty list
    if len(_hits) > 50_000:
        for k in [k for k, v in _hits.items() if v[-1] < now - 3600]:
            del _hits[k]
    if len(recent) >= n:
        return False
    _hits[key] = recent + [now]
    return True


def limit(key: str, n: int, per: float):
    if not allow(key, n, per):
        raise HTTPException(429, "Too many attempts. Wait a while and try again")


def limit_commands(key: str, *limits: tuple[int, int]):
    """Never call this for a stop: stopping is always allowed."""
    if not all(allow(f"commands:{key}:{per}", n, per) for n, per in limits):
        raise HTTPException(429, "Too many commands. Slow down")


def client_ip(request: Request) -> str:
    # Trust X-Real-IP (set by nginx) only from a private/loopback peer, so a client hitting the port directly can't fake it
    peer = request.client.host if request.client else "?"
    try:
        trusted = ipaddress.ip_address(peer).is_private
    except ValueError:
        trusted = False
    return (trusted and request.headers.get("x-real-ip")) or peer


def client_net(request: Request) -> str:
    """What per-IP limits count. One home gets a whole block of IPv6 addresses, usually a /56, so that counts as one."""
    ip = client_ip(request)
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if parsed.version == 4 or parsed.ipv4_mapped:
        return str(getattr(parsed, "ipv4_mapped", None) or parsed)
    return str(ipaddress.ip_network((int(parsed), 56), strict=False))


async def verify_turnstile(token: str, ip: str):
    if not config.TURNSTILE_SECRET:
        return

    def call():
        data = urlencode({"secret": config.TURNSTILE_SECRET, "response": token, "remoteip": ip}).encode()
        with urlopen("https://challenges.cloudflare.com/turnstile/v0/siteverify", data, timeout=10) as r:
            return json.load(r)

    try:
        ok = (await asyncio.to_thread(call)).get("success")
    except Exception:
        ok = False
    if not ok:
        raise HTTPException(400, "The captcha check failed. Try again")


# ---- two-factor codes (set up in totp.py) ----

def totp_code(secret: str, step: int) -> str:
    digest = hmac.digest(base64.b32decode(secret), step.to_bytes(8, "big"), "sha1")
    at = digest[-1] & 15
    return f"{(int.from_bytes(digest[at:at + 4], 'big') & 0x7FFFFFFF) % 1_000_000:06}"


def match_step(secret: str, code: str, after: int = 0) -> int | None:
    """The 30 s step this code belongs to (now, or one either side for clock drift), if it's later than `after`."""
    code, now = re.sub(r"\s", "", code).encode(), int(time.time() // 30)
    return next((s for s in (now - 1, now, now + 1)
                 if s > after and hmac.compare_digest(totp_code(secret, s).encode(), code)), None)


def check_second_factor(user_id: int, code: str):
    """Accept an authenticator code or a recovery code, each only once. Does nothing if two-factor login is off."""
    user = one("SELECT totp_secret, totp_last, recovery_codes FROM users WHERE id = ?", user_id)  # fresh, so a code can't be raced
    if not user or user["totp_last"] is None:
        return
    limit(f"totp:{user_id}", 10, 900)
    if step := match_step(user["totp_secret"], code, user["totp_last"]):
        db.execute("UPDATE users SET totp_last = ? WHERE id = ?", (step, user_id))
        return
    left, used = json.loads(user["recovery_codes"]), sha(re.sub(r"[\s-]", "", code).lower())
    if used not in left:
        raise HTTPException(403, "Wrong code, or it was already used")
    left.remove(used)
    db.execute("UPDATE users SET recovery_codes = ? WHERE id = ?", (json.dumps(left), user_id))


# ---- sessions and the current user ----

def start_session(response: Response, user_id: int):
    token = secrets.token_urlsafe(32)
    db.execute("DELETE FROM sessions WHERE expires_at < ?", (time.time(),))
    db.execute("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
               (sha(token), user_id, time.time() + SESSION_SECONDS))
    response.set_cookie("session", token, max_age=SESSION_SECONDS, httponly=True,
                        secure=config.SECURE_COOKIES, samesite="lax")


def shown_name(user) -> str | None:
    """How other people see an account. The @ marks a real account: share-link nicknames can't start with one."""
    return f"@{user['username']}" if user["username"] else None


def is_admin(user) -> bool:
    return bool(config.ADMIN_EMAIL) and user["email"] == config.ADMIN_EMAIL


bearer = HTTPBearer(auto_error=False, description="An API key from the API tab, e.g. ss_...")
SCOPES = ("read", "control")


async def current_user(request: Request, cred: HTTPAuthorizationCredentials | None = Depends(bearer)) -> dict:
    """Session cookie (browser) or `Authorization: Bearer <API key>` (scripts).
    user["key"] is the API key row (None for the browser), so endpoints can check its permissions and limits."""
    user = key = None
    if cred:
        if key := one("SELECT * FROM api_keys WHERE key_hash = ?", sha(cred.credentials)):
            user = one("SELECT * FROM users WHERE id = ?", key["user_id"])
            db.execute("UPDATE api_keys SET last_used_at = ? WHERE id = ?", (time.time(), key["id"]))
    elif token := request.cookies.get("session"):
        # The cookie also comes along when another site on our domain (blog.example.com) posts here. WebSockets have no
        # method; live.py checks their origin
        if request.scope.get("method", "GET") not in ("GET", "HEAD") and request.headers.get("sec-fetch-site") in ("same-site", "cross-site"):
            raise HTTPException(403, "Requests from other sites aren't allowed")
        user = one("SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id "
                   "WHERE s.token_hash = ? AND s.expires_at > ?", sha(token), time.time())
    if not user or user["disabled"] or not user["confirmed"]:
        raise HTTPException(401, "Log in first, or send a valid API key as `Authorization: Bearer <key>`")
    return {**user, "key": key and {**key, "scopes": json.loads(key["scopes"])}}


def requires(scope: str):
    """Dependency: the browser can do anything; an API key needs this permission."""
    async def check(user: dict = Depends(current_user)) -> dict:
        if user["key"] and scope not in user["key"]["scopes"]:
            raise HTTPException(403, f"This API key doesn't have the '{scope}' permission")
        return user
    return check


async def browser_user(user: dict = Depends(current_user)) -> dict:
    """Account settings and API keys themselves can't be changed with an API key, so a leaked key can't escalate."""
    if user["key"]:
        raise HTTPException(403, "Do this on the website, not with an API key")
    return user


async def admin_user(user: dict = Depends(browser_user)) -> dict:
    if not is_admin(user):
        raise HTTPException(403, "Admins only")
    return user


async def need_password(user: dict, password: str):
    limit(f"password:{user['id']}", 10, 900)
    if not await check_password(password, user["pw_hash"]):
        raise HTTPException(403, "Wrong password")


async def end_account(user_id: int):
    """Log a user out everywhere and drop their devices' connections (used by disable and delete)."""
    db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    for d in rows("SELECT id FROM devices WHERE user_id = ?", user_id):
        await link.kick(d["id"])


async def erase_account(user_id: int):
    """Delete the account and retire its confirmed username in the same transaction."""
    await end_account(user_id)
    for d in rows("SELECT id FROM devices WHERE user_id = ?", user_id):
        link.logs.pop(d["id"], None)
    with db:
        db.execute("BEGIN IMMEDIATE")
        deleted = one("DELETE FROM users WHERE id = ? RETURNING confirmed, username", user_id)
        if deleted and deleted["confirmed"] and deleted["username"]:
            db.execute("INSERT OR IGNORE INTO retired_usernames VALUES (?)", (sha(looks(deleted["username"])),))
            db.execute("UPDATE logs SET who = 'Deleted user' WHERE who = ?", (shown_name(deleted),))


# ---- emailed one-time links (token goes in the URL fragment, so it never reaches server logs) ----

def make_token(user_id: int, purpose: str, hours: float) -> str:
    token = secrets.token_urlsafe(32)
    db.execute("DELETE FROM email_tokens WHERE user_id = ? AND purpose = ?", (user_id, purpose))  # only the newest link works
    db.execute("INSERT INTO email_tokens (token_hash, user_id, purpose, expires_at) VALUES (?, ?, ?, ?)",
               (sha(token), user_id, purpose, time.time() + hours * 3600))
    return token


def make_link(user_id: int, purpose: str, hours: float) -> str:
    return f"{config.BASE_URL}/{purpose}#{make_token(user_id, purpose, hours)}"


def link_user(token: str, purpose: str) -> int:
    row = one("SELECT user_id FROM email_tokens WHERE token_hash = ? AND purpose = ? AND expires_at > ?",
              sha(token), purpose, time.time())
    if not row:
        raise HTTPException(400, "This link is invalid or has expired")
    return row["user_id"]


def use_link(token: str, purpose: str) -> int:
    user_id = link_user(token, purpose)
    db.execute("DELETE FROM email_tokens WHERE token_hash = ?", (sha(token),))
    return user_id


_sending: set[asyncio.Task] = set()  # asyncio only keeps weak references to tasks


def send_capped(email: str, subject: str, body: Callable[[], str]):
    """At most 3 emails per address per hour. Over the cap we skip silently: an error here would reveal the account exists.
    Doesn't wait for the mail server, or a slow answer would reveal it too. body() only runs if the email is sent, so
    going over the cap doesn't replace the link in the last one."""
    async def send():
        if allow(f"mail:{email}", 3, 3600):
            await mail.send(email, subject, body())
    task = asyncio.create_task(send())
    _sending.add(task)
    task.add_done_callback(_sending.discard)


def send_confirm(user_id: int, email: str):
    send_capped(email, "Confirm your Shocky account", lambda:
                f"Confirm your email to finish creating your account:\n\n{make_link(user_id, 'confirm', 24)}\n\n"
                "The link works for 24 hours. If you didn't sign up, ignore this email.")


# ---- endpoints ----

class Credentials(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(min_length=1, max_length=200)
    turnstile: str = ""


class LoginCode(BaseModel):
    token: str = Field(max_length=100)
    code: str = Field(max_length=32)


class SignUp(Credentials):
    username: str = Field(max_length=100)
    invite: str = Field("", max_length=100)


class NewPassword(BaseModel):
    token: str = Field(max_length=100)
    password: str = Field(min_length=10, max_length=200)
    code: str = Field("", max_length=32)  # reset with two-factor on


class EmailOnly(BaseModel):
    email: str = Field(max_length=254)
    turnstile: str = ""


class Password(BaseModel):
    password: str = Field(max_length=200)


def clean_email(email: str) -> str:
    email = email.strip().lower()
    if not EMAIL_RE.match(email):
        raise HTTPException(400, "Enter a valid email address")
    return email


@router.get("/config")
async def public_config():
    return {"turnstile_site_key": config.TURNSTILE_SITE_KEY, "registration_open": config.REGISTRATION_OPEN,
            "contact": config.CONTACT}


def purge_invites():
    # a day late, so someone who signed up just in time can still confirm their email
    db.execute("DELETE FROM invites WHERE expires_at < ?", (time.time() - 86400,))


def purge_unconfirmed():
    # not while an emailed link still works: they may have just asked for a new one
    now = time.time()
    db.execute("DELETE FROM users WHERE confirmed = 0 AND created_at < ? AND id NOT IN (SELECT user_id FROM email_tokens WHERE expires_at > ?)",
               (now - config.UNCONFIRMED_DAYS * 86400, now))


# Names that sound like whoever runs the site. Only strong words match inside a longer name, and only at its start or end,
# so badminton and System-Shock are fine. l counts as i, because a capital I looks like one.
_ROLES = "admin|moderator|official|shocky|support"
RESERVED = re.compile((f"({_ROLES}).*|.*({_ROLES}|administrator)|(.*-)?(mods?|staff|owner)(-.*)?|"
                       "anonymous|api|deleted-?user|help|helpdesk|root|security|server|system|team|website").replace("l", "i"))


def is_reserved(name: str) -> bool:
    plain = name.lower().rstrip("0123456789-_").translate(str.maketrans("013457l_", "oieasti-"))  # 4dm1n, Admin_2
    return bool(RESERVED.fullmatch(plain) or RESERVED.fullmatch(plain.replace("-", "")))


def free_username(name: str, *, admin: bool = False) -> str:
    """Check a wanted username. Unconfirmed accounts can't hold one: they give it up here and choose again if they ever confirm."""
    name = name.strip()
    if not re.fullmatch(r"(?=.*[A-Za-z0-9])[A-Za-z0-9_-]{3,20}", name):
        raise HTTPException(400, "Use 3 to 20 letters, numbers, - or _ for your username, with at least one letter or number")
    if is_reserved(name) and not admin:
        raise HTTPException(400, "That username is reserved. Choose another")
    if (one("SELECT 1 FROM retired_usernames WHERE name_hash = ?", sha(looks(name)))
            or one("SELECT 1 FROM users WHERE looks(username) = looks(?) AND confirmed = 1", name)):
        raise HTTPException(409, "That username is taken, or looks too much like one that is")
    db.execute("UPDATE users SET username = NULL WHERE looks(username) = looks(?) AND confirmed = 0", (name,))
    return name


def activate(user_id: int, *, via_reset: bool = False):
    """Confirm an account, using up the invite it signed up with."""
    user = one("SELECT confirmed, invite FROM users WHERE id = ?", user_id)
    if user["confirmed"]:
        return
    if user["invite"] and not db.execute("DELETE FROM invites WHERE token_hash = ?", (user["invite"],)).rowcount \
            and not config.REGISTRATION_OPEN:
        raise HTTPException(403, "Your invite was cancelled, has expired or was already used. Ask for a new one")
    # A reset proves inbox access, but not who picked the original sign-up name.
    if via_reset:
        db.execute("UPDATE users SET username = NULL WHERE id = ?", (user_id,))
    db.execute("UPDATE users SET confirmed = 1, invite = NULL WHERE id = ?", (user_id,))


@router.post("/register")
async def register(body: SignUp, request: Request):
    ip = client_ip(request)
    limit(f"register:{client_net(request)}", 10, 3600)
    invite = sha(body.invite) if body.invite else None
    if invite and not one("SELECT 1 FROM invites WHERE token_hash = ? AND expires_at > ?", invite, time.time()):
        invite = None
    if not invite and not config.REGISTRATION_OPEN:
        raise HTTPException(403, "This invite was cancelled, has expired or was already used. Ask for a new one"
                            if body.invite else "Sign-ups are closed")
    await verify_turnstile(body.turnstile, ip)
    email = clean_email(body.email)
    if len(body.password) < 10:
        raise HTTPException(400, "Use a password of at least 10 characters")
    pw_hash = await hash_password(body.password)
    # No awaits from here until the account is written, so two sign-ups can't race for a name or email
    username = free_username(body.username)  # no exception for ADMIN_EMAIL here: it would show which email that is
    user = one("SELECT * FROM users WHERE email = ?", email)
    # Same answer whether or not the email exists, so sign-up can't be used to find accounts.
    if user and user["confirmed"]:
        send_capped(email, "Shocky sign-up attempt", lambda:
                    f"Someone tried to create an account with this email, but you already have one.\n\n"
                    f"Log in: {config.BASE_URL}/login\nForgot your password? {config.BASE_URL}/forgot")
    elif user:  # unconfirmed: never take this password (it may not be the owner's); the inbox owner sets one instead
        # A second sign-up can't choose a permanent name for the inbox owner.
        db.execute("UPDATE users SET username = NULL, invite = ? WHERE id = ?", (invite, user["id"]))
        send_capped(email, "Finish creating your Shocky account", lambda:
                    f"Set your password to finish creating your account:\n\n{make_link(user['id'], 'reset', 1)}\n\n"
                    "The link works for 1 hour. If you didn't sign up, ignore this email.")
    else:
        cur = db.execute("INSERT INTO users (email, pw_hash, created_at, username, invite) VALUES (?, ?, ?, ?, ?)",
                         (email, pw_hash, time.time(), username, invite))
        send_confirm(cur.lastrowid, email)
    return {"ok": True}


@router.post("/confirm")
async def confirm(body: NewPassword, response: Response):
    """Needs the sign-up password too, so an inbox owner can't confirm an account someone else made with their email."""
    user = one("SELECT id, pw_hash FROM users WHERE id = ?", link_user(body.token, "confirm"))
    limit(f"confirm:{user['id']}", 10, 900)
    if not await check_password(body.password, user["pw_hash"]):
        raise HTTPException(403, "Wrong password. Enter the one you signed up with, or use Forgot password")
    activate(link_user(body.token, "confirm"))
    user_id = use_link(body.token, "confirm")  # only now, so a typo doesn't burn the link
    start_session(response, user_id)
    return {"ok": True}


@router.post("/login")
async def login(body: Credentials, request: Request, response: Response):
    ip, email = client_ip(request), body.email.strip().lower()
    limit(f"login:{client_net(request)}", 10, 900)
    await verify_turnstile(body.turnstile, ip)
    limit(f"login:{email}", 10, 900)  # after the captcha, so junk requests can't lock someone out
    user = one("SELECT * FROM users WHERE email = ?", email)
    ok = await check_password(body.password, user["pw_hash"] if user else DUMMY_HASH) and user
    if ok and not user["confirmed"]:
        send_confirm(user["id"], email)
    # One answer for all of these. Otherwise you could sign up with someone's email and then log in: "confirm your email"
    # would mean it was free, "wrong password" that they already had an account
    if not ok or not user["confirmed"]:
        raise HTTPException(401, "Wrong email or password. If you just signed up, confirm your email first: check your inbox for the link")
    if user["disabled"]:
        raise HTTPException(403, "This account is disabled")
    if user["totp_last"] is not None:  # the token proves the captcha and password were right, so /login/code needs neither
        return {"ok": False, "totp": make_token(user["id"], "login", 10 / 60)}
    start_session(response, user["id"])
    return {"ok": True}


@router.post("/login/code")
async def login_code(body: LoginCode, response: Response):
    """Second step of a login with two-factor on."""
    try:
        user_id = link_user(body.token, "login")
    except HTTPException:
        raise HTTPException(401, "This login has expired. Go back and log in again")
    if one("SELECT disabled FROM users WHERE id = ?", user_id)["disabled"]:
        raise HTTPException(403, "This account is disabled")
    check_second_factor(user_id, body.code)
    use_link(body.token, "login")  # only now, so a typo doesn't mean starting over
    start_session(response, user_id)
    return {"ok": True}


@router.post("/logout")
async def logout(request: Request, response: Response):
    if token := request.cookies.get("session"):
        db.execute("DELETE FROM sessions WHERE token_hash = ?", (sha(token),))
    response.delete_cookie("session")
    return {"ok": True}


@router.post("/forgot")
async def forgot(body: EmailOnly, request: Request):
    ip = client_ip(request)
    limit(f"forgot:{client_net(request)}", 5, 3600)
    await verify_turnstile(body.turnstile, ip)
    email = clean_email(body.email)
    user = one("SELECT * FROM users WHERE email = ? AND disabled = 0", email)
    if user:
        send_capped(email, "Reset your Shocky password", lambda:
                    f"Set a new password here:\n\n{make_link(user['id'], 'reset', 1)}\n\n"
                    "The link works for 1 hour. If you didn't ask for this, ignore this email.")
    return {"ok": True}  # same answer either way


@router.post("/reset")
async def reset(body: NewPassword, response: Response):
    user_id = link_user(body.token, "reset")
    if one("SELECT totp_last FROM users WHERE id = ?", user_id)["totp_last"] is not None and not body.code:
        return {"ok": False, "totp": True}
    check_second_factor(user_id, body.code)  # else access to the inbox alone would get around two-factor login
    activate(user_id, via_reset=True)
    use_link(body.token, "reset")
    db.execute("UPDATE users SET pw_hash = ? WHERE id = ?", (await hash_password(body.password), user_id))
    db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))  # log out everywhere else
    db.execute("DELETE FROM email_tokens WHERE user_id = ?", (user_id,))  # and end logins still waiting for a code
    start_session(response, user_id)
    return {"ok": True}


@router.get("/me")
async def me(user: dict = Depends(current_user)):
    """Who you are, and the permissions of the API key you're using (null in the browser)."""
    key = user["key"] and {"name": user["key"]["name"], "scopes": user["key"]["scopes"]}
    # no email for API keys: apps and the people behind them don't need it
    return {"username": user["username"], "email": None if key else user["email"], "is_admin": is_admin(user), "key": key,
            "totp": user["totp_last"] is not None}


class Username(BaseModel):
    username: str = Field(max_length=100)


@router.post("/username")
async def set_username(body: Username, user: dict = Depends(browser_user)):
    limit(f"username:{user['id']}", 20, 3600)
    if user["username"] is not None:
        if body.username.strip() == user["username"]:
            return {"ok": True}  # safe retry of the original submission
        raise HTTPException(403, "Usernames are permanent and can’t be changed.")
    name = free_username(body.username, admin=is_admin(user))
    if not db.execute("UPDATE users SET username = ? WHERE id = ? AND username IS NULL", (name, user["id"])).rowcount:
        raise HTTPException(403, "This account already has a username.")
    return {"ok": True}


class NewKey(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    scopes: list[Literal["read", "control"]] = Field(min_length=1)
    shocker_ids: list[int] | None = Field(None, max_length=config.MAX_SHOCKERS, description="null = all, including ones added later")
    types: list[Literal["shock", "vibrate", "beep"]] = ["shock", "vibrate", "beep"]
    max_intensity: int = Field(100, ge=0, le=100)
    max_duration_ms: int = Field(config.MAX_DURATION_MS, ge=300, le=config.MAX_DURATION_MS)


@router.get("/keys")
async def list_keys(user: dict = Depends(browser_user)):
    keys = rows("SELECT id, name, scopes, shocker_ids, types, max_intensity, max_duration_ms, created_at, last_used_at "
                "FROM api_keys WHERE user_id = ? ORDER BY id", user["id"])
    for k in keys:
        k["scopes"], k["types"] = json.loads(k["scopes"]), json.loads(k["types"])
        k["shocker_ids"] = k["shocker_ids"] and json.loads(k["shocker_ids"])
    return keys


@router.post("/keys")
async def add_key(body: NewKey, user: dict = Depends(browser_user)):
    from .shares import owned_shockers  # here, not at the top: shares imports auth
    ids = None if body.shocker_ids is None else sorted(set(body.shocker_ids))
    if ids is not None and len(owned_shockers(user["id"], ids)) != len(ids):
        raise HTTPException(404, "No such shocker")
    if one("SELECT COUNT(*) n FROM api_keys WHERE user_id = ?", user["id"])["n"] >= config.MAX_KEYS:
        raise HTTPException(400, f"You can have up to {config.MAX_KEYS} API keys")
    key = "ss_" + secrets.token_urlsafe(32)
    db.execute("INSERT INTO api_keys (user_id, name, key_hash, scopes, shocker_ids, types, max_intensity, max_duration_ms, "
               "created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
               (user["id"], body.name, sha(key), json.dumps([s for s in SCOPES if s in body.scopes]),
                None if ids is None else json.dumps(ids), json.dumps(sorted(set(body.types))),
                body.max_intensity, body.max_duration_ms, time.time()))
    return {"key": key}  # shown once; only the hash is kept


@router.delete("/keys/{key_id}")
async def delete_key(key_id: int, user: dict = Depends(browser_user)):
    db.execute("DELETE FROM api_keys WHERE id = ? AND user_id = ?", (key_id, user["id"]))
    await link.revoke_tickets(user["id"])
    return {"ok": True}


@router.post("/delete-account")
async def delete_account(body: Password, response: Response, user: dict = Depends(browser_user)):
    await need_password(user, body.password)
    await erase_account(user["id"])
    response.delete_cookie("session")
    return {"ok": True}
