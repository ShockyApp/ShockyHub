"""Share links: an owner hands out limited control of some shockers. Managed on the website only, never with an API key.
Public endpoints need no login, unless the link is limited to accounts."""
import json
import math
import secrets
import time
import unicodedata
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from . import config, link
from .auth import allow, browser_user, current_user, limit_commands, shown_name
from .db import db, one, rows
from .devices import Control, check_limits, log

router = APIRouter(prefix="/api")


class NewShare(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    shocker_ids: list[int] = Field(min_length=1, max_length=config.MAX_SHOCKERS)
    types: list[Literal["shock", "vibrate", "beep"]] = Field(min_length=1)
    max_intensity: int = Field(ge=0, le=100)
    max_duration_ms: int = Field(ge=300, le=config.MAX_DURATION_MS)
    expires_hours: float | None = Field(None, gt=0, le=24 * 365)
    cooldown_s: int = Field(0, ge=0, le=86400, description="Wait after each action ends, shared by everyone using the link")
    login_only: bool = False
    username: str = Field("", pattern=r"^(@?[A-Za-z0-9_-]{3,20})?$")  # older clients
    usernames: list[Annotated[str, Field(pattern=r"^@?[A-Za-z0-9_-]{3,20}$")]] | None = Field(None, min_length=1)


class ShareSwitch(BaseModel):
    disabled: bool


def owned_shockers(user_id: int, ids: list[int]) -> list[dict]:
    if not ids:
        return []
    return rows(f"SELECT s.id, s.name, s.rf_id, s.device_id FROM shockers s JOIN devices d ON d.id = s.device_id "
                f"WHERE d.user_id = ? AND s.id IN ({','.join('?' * len(ids))})", user_id, *ids)


COLUMNS = ("name", "shocker_ids", "types", "max_intensity", "max_duration_ms", "expires_at", "cooldown_s",
           "login_only", "username", "username_id", "extra_accounts")


def account_values(accounts: dict) -> tuple:
    """Split the ordered allowlist into the original recipient and the remaining bindings."""
    first = next(iter(accounts), None)
    return first, accounts.pop(first, None), json.dumps(accounts)


def recipients(share) -> dict:
    if not share or not share["username"]:
        return {}
    return {share["username"]: share["username_id"], **json.loads(share["extra_accounts"])}


def share_values(body: NewShare, user: dict, old=None) -> tuple:
    """Checked values for COLUMNS. old: the link being edited."""
    ids = sorted(set(body.shocker_ids))
    if len(owned_shockers(user["id"], ids)) != len(ids):
        raise HTTPException(404, "No such shocker")
    if body.username and body.usernames:
        raise HTTPException(422, "Provide usernames or username, not both")
    names = body.usernames or ([body.username] if body.username else [])
    previous = {name.lower(): uid for name, uid in recipients(old).items()}
    accounts = {}
    seen = set()
    for raw in names:
        name = raw.removeprefix("@")
        key = name.lower()
        if key in seen:
            continue
        seen.add(key)
        if key not in previous:
            account = one("SELECT id FROM users WHERE username = ? COLLATE NOCASE AND confirmed = 1", name)
            previous[key] = account["id"] if account else None
        accounts[name] = previous[key]
    expires = time.time() + body.expires_hours * 3600 if body.expires_hours else None
    return (body.name, json.dumps(ids), json.dumps(sorted(set(body.types))), body.max_intensity, body.max_duration_ms, expires,
            body.cooldown_s, body.login_only, *account_values(accounts))


@router.post("/shares", include_in_schema=False)
async def add_share(body: NewShare, user: dict = Depends(browser_user)):
    values = share_values(body, user)
    if one("SELECT COUNT(*) n FROM shares WHERE user_id = ?", user["id"])["n"] >= config.MAX_SHARES:
        raise HTTPException(400, f"You can have up to {config.MAX_SHARES} share links")
    token = secrets.token_urlsafe(16)
    db.execute(f"INSERT INTO shares ({', '.join(COLUMNS)}, token, user_id) VALUES ({', '.join('?' * len(COLUMNS))}, ?, ?)",
               (*values, token, user["id"]))
    return {"token": token}


@router.put("/shares/{token}", include_in_schema=False)
async def edit_share(token: str, body: NewShare, user: dict = Depends(browser_user)):
    """Change a link's name and limits. The URL stays the same; expires_hours counts from now (null = never)."""
    old = one("SELECT username, username_id, extra_accounts FROM shares WHERE token = ? AND user_id = ?", token, user["id"])
    if not old:
        raise HTTPException(404, "No such share link")
    db.execute(f"UPDATE shares SET {', '.join(c + ' = ?' for c in COLUMNS)} WHERE token = ?", (*share_values(body, user, old), token))
    return {"ok": True}


@router.post("/shares/{token}", include_in_schema=False)
async def switch_share(token: str, body: ShareSwitch, user: dict = Depends(browser_user)):
    """Pause or unpause a link. It keeps its URL and settings."""
    cur = db.execute("UPDATE shares SET disabled = ? WHERE token = ? AND user_id = ?", (body.disabled, token, user["id"]))
    if not cur.rowcount:
        raise HTTPException(404, "No such share link")
    return {"ok": True}


@router.delete("/shares/{token}", include_in_schema=False)
async def delete_share(token: str, user: dict = Depends(browser_user)):
    db.execute("DELETE FROM shares WHERE token = ? AND user_id = ?", (token, user["id"]))
    return {"ok": True}


# ---- public ----

async def visitor(request: Request) -> dict | None:
    """The account a visitor is logged in with, if any."""
    try:
        return await current_user(request, None)
    except HTTPException:
        return None


def load_share(token: str, user: dict | None, stopping: bool = False):
    s = one("SELECT s.* FROM shares s JOIN users u ON u.id = s.user_id WHERE s.token = ? AND u.disabled = 0", token)
    if not s or (s["expires_at"] and s["expires_at"] < time.time()):
        raise HTTPException(404, "Link not found or expired")
    if s["disabled"] and not stopping:  # stopping is always allowed
        raise HTTPException(403, "This link is paused")
    if stopping or not (s["login_only"] or s["username"]) or (user and user["id"] == s["user_id"]):
        return s
    if not user:
        raise HTTPException(401, "Log in to use this link")
    accounts = recipients(s)
    if not accounts or user["id"] in accounts.values():
        return s
    for name, uid in accounts.items():
        if uid is None and name.lower() == (user["username"] or "").lower():
            accounts[name] = user["id"]
            db.execute("UPDATE shares SET username = ?, username_id = ?, extra_accounts = ? WHERE token = ?",
                       (*account_values(accounts), token))
            return s
    raise HTTPException(403, "Your account is not on this link’s access list")


def wait_s(s) -> float:
    """Seconds until the link takes its next action. Without a cooldown, a new action may replace a running one."""
    return max(0, s["busy_until"] + s["cooldown_s"] - time.time()) if s["cooldown_s"] else 0


@router.get("/s/{token}")
async def share_info(token: str, request: Request):
    s = load_share(token, await visitor(request))
    shockers = owned_shockers(s["user_id"], json.loads(s["shocker_ids"]))
    return {"name": s["name"], "types": json.loads(s["types"]), "max_intensity": s["max_intensity"],
            "max_duration_ms": s["max_duration_ms"], "expires_at": s["expires_at"],
            "cooldown_s": s["cooldown_s"], "wait_s": wait_s(s),
            "shockers": [{"id": x["id"], "name": x["name"], "online": x["device_id"] in link.online} for x in shockers]}


def clean_nickname(text: str) -> str:
    """Any language and emoji, but nothing invisible, text-flipping or piled up, and no @ (that marks real accounts)."""
    out, marks = "", 2  # marks: accents on the current letter; starts full, so a name can't begin with one
    for ch in unicodedata.normalize("NFKC", text):  # also turns fancy fonts and full-width letters into plain ones
        kind = unicodedata.category(ch)
        if ch.isspace():
            ch = " "
        elif (ch in "@\u034f\u115f\u1160\u2800" or kind in ("Cc", "Cf", "Co", "Cs")  # the codes: blanks that count as letters or symbols
              or kind == "Cn" and not 0x1F000 <= ord(ch) < 0x20000):  # unknown to this Python, but could be a new emoji
            continue
        if kind in ("Mn", "Me"):
            marks += 1
            if marks > 2:
                continue
        else:
            marks = 2 if ch == " " else 0
        out += ch
    return " ".join(out[:32].split())


class ShareControl(Control):
    nickname: str = Field("", max_length=32, description="Shown to the link's owner in their log")


@router.post("/s/{token}/control")
async def share_control(token: str, c: ShareControl, request: Request):
    user = await visitor(request)
    s = load_share(token, user, stopping=c.type == "stop")
    check_limits(s, c)
    # Re-check ownership at use time, not just at creation
    target = owned_shockers(s["user_id"], [c.shocker_id])
    if not target:
        raise HTTPException(403, "Shocker not allowed")
    if c.type != "stop":
        if wait := wait_s(s):
            raise HTTPException(429, f"Cooling down, wait {math.ceil(wait)} s")
        limit_commands(f"share:{token}", *config.MAX_SHARE_COMMANDS)  # per link, so visitors can't use up the owner's own allowance
        # Claimed before the await, so two presses at once can't both get through
        db.execute("UPDATE shares SET busy_until = ? WHERE token = ?", (time.time() + c.duration_ms / 1000, token))
    try:
        await link.send(target[0]["device_id"], target[0]["rf_id"], c.type, c.intensity, c.duration_ms)
    except HTTPException:
        if c.type != "stop":  # never reached the device, so it doesn't start a cooldown
            db.execute("UPDATE shares SET busy_until = ? WHERE token = ?", (s["busy_until"], token))
        raise
    # A logged-in visitor is named by their account, which can't be faked like a nickname
    who = (user and shown_name(user)) or clean_nickname(c.nickname) or None
    if c.type != "stop" or allow(f"stops:{token}", 10, 60):  # every stop is sent, but a flood of them can't fill the log
        log(s["user_id"], target[0]["name"], c, "share", s["name"], who)
    return {"ok": True, "wait_s": wait_s(one("SELECT busy_until, cooldown_s FROM shares WHERE token = ?", token) or s)}
