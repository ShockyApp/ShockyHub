"""Share links: an owner hands out limited control of some shockers. Public endpoints need no login."""
import json
import math
import secrets
import time
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from . import config, link
from .auth import current_user, limit_commands, requires, shown_name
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


class ShareSwitch(BaseModel):
    disabled: bool


def owned_shockers(user_id: int, ids: list[int]) -> list[dict]:
    if not ids:
        return []
    return rows(f"SELECT s.id, s.name, s.rf_id, s.device_id FROM shockers s JOIN devices d ON d.id = s.device_id "
                f"WHERE d.user_id = ? AND s.id IN ({','.join('?' * len(ids))})", user_id, *ids)


def share_values(body: NewShare, user: dict) -> tuple:
    """Checked column values (name, shocker_ids, types, max_intensity, max_duration_ms, expires_at, cooldown_s) for create and edit."""
    ids = sorted(set(body.shocker_ids))
    if len(owned_shockers(user["id"], ids)) != len(ids):
        raise HTTPException(404, "No such shocker")
    expires = time.time() + body.expires_hours * 3600 if body.expires_hours else None
    return (body.name, json.dumps(ids), json.dumps(sorted(set(body.types))), body.max_intensity, body.max_duration_ms, expires,
            body.cooldown_s)


@router.post("/shares")
async def add_share(body: NewShare, user: dict = Depends(requires("manage"))):
    values = share_values(body, user)
    if one("SELECT COUNT(*) n FROM shares WHERE user_id = ?", user["id"])["n"] >= config.MAX_SHARES:
        raise HTTPException(400, f"You can have up to {config.MAX_SHARES} share links")
    token = secrets.token_urlsafe(16)
    db.execute("INSERT INTO shares (name, shocker_ids, types, max_intensity, max_duration_ms, expires_at, cooldown_s, token, user_id) "
               "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (*values, token, user["id"]))
    return {"token": token}


@router.put("/shares/{token}")
async def edit_share(token: str, body: NewShare, user: dict = Depends(requires("manage"))):
    """Change a link's name and limits. The URL stays the same; expires_hours counts from now (null = never)."""
    values = share_values(body, user)
    cur = db.execute("UPDATE shares SET name = ?, shocker_ids = ?, types = ?, max_intensity = ?, max_duration_ms = ?, "
                     "expires_at = ?, cooldown_s = ? WHERE token = ? AND user_id = ?", (*values, token, user["id"]))
    if not cur.rowcount:
        raise HTTPException(404, "No such share link")
    return {"ok": True}


@router.post("/shares/{token}")
async def switch_share(token: str, body: ShareSwitch, user: dict = Depends(requires("manage"))):
    """Pause or unpause a link. It keeps its URL and settings."""
    cur = db.execute("UPDATE shares SET disabled = ? WHERE token = ? AND user_id = ?", (body.disabled, token, user["id"]))
    if not cur.rowcount:
        raise HTTPException(404, "No such share link")
    return {"ok": True}


@router.delete("/shares/{token}")
async def delete_share(token: str, user: dict = Depends(requires("manage"))):
    db.execute("DELETE FROM shares WHERE token = ? AND user_id = ?", (token, user["id"]))
    return {"ok": True}


# ---- public ----

def load_share(token: str, stopping: bool = False):
    s = one("SELECT s.* FROM shares s JOIN users u ON u.id = s.user_id WHERE s.token = ? AND u.disabled = 0", token)
    if not s or (s["expires_at"] and s["expires_at"] < time.time()):
        raise HTTPException(404, "Link not found or expired")
    if s["disabled"] and not stopping:  # stopping is always allowed
        raise HTTPException(403, "This link is paused")
    return s


def wait_s(s) -> float:
    """Seconds until the link takes its next action. Without a cooldown, a new action may replace a running one."""
    return max(0, s["busy_until"] + s["cooldown_s"] - time.time()) if s["cooldown_s"] else 0


@router.get("/s/{token}")
async def share_info(token: str):
    s = load_share(token)
    shockers = owned_shockers(s["user_id"], json.loads(s["shocker_ids"]))
    return {"name": s["name"], "types": json.loads(s["types"]), "max_intensity": s["max_intensity"],
            "max_duration_ms": s["max_duration_ms"], "expires_at": s["expires_at"],
            "cooldown_s": s["cooldown_s"], "wait_s": wait_s(s),
            "shockers": [{"id": x["id"], "name": x["name"], "online": x["device_id"] in link.online} for x in shockers]}


class ShareControl(Control):
    nickname: str = Field("", max_length=32, description="Shown to the link's owner in their log")


@router.post("/s/{token}/control")
async def share_control(token: str, c: ShareControl, request: Request):
    s = load_share(token, stopping=c.type == "stop")
    check_limits(s, c)
    # Re-check ownership at use time, not just at creation
    target = owned_shockers(s["user_id"], [c.shocker_id])
    if not target:
        raise HTTPException(403, "Shocker not allowed")
    if c.type != "stop":
        if wait := wait_s(s):
            raise HTTPException(429, f"Cooling down, wait {math.ceil(wait)} s")
        limit_commands(f"share:{token}")  # per link, so visitors can't use up the owner's own allowance
        # Claimed before the await, so two presses at once can't both get through
        db.execute("UPDATE shares SET busy_until = ? WHERE token = ?", (time.time() + c.duration_ms / 1000, token))
    try:
        await link.send(target[0]["device_id"], target[0]["rf_id"], c.type, c.intensity, c.duration_ms)
    except HTTPException:
        if c.type != "stop":  # never reached the device, so it doesn't start a cooldown
            db.execute("UPDATE shares SET busy_until = ? WHERE token = ?", (s["busy_until"], token))
        raise
    try:  # a logged-in visitor is named by their account, which can't be faked like a nickname
        who = shown_name(await current_user(request, None))
    except HTTPException:
        who = None
    who = who or c.nickname.strip().lstrip("@ ") or None
    log(s["user_id"], target[0]["name"], c, "share", s["name"], who)
    return {"ok": True, "wait_s": wait_s(one("SELECT busy_until, cooldown_s FROM shares WHERE token = ?", token) or s)}
