"""A user's devices and shockers, and controlling them. Every query is scoped to the logged-in user."""
import json
import secrets
import time
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from . import config, link
from .auth import client_net, limit, limit_commands, requires, shown_name
from .db import db, new_hotspot_pass, one, rows, sha

router = APIRouter(prefix="/api")


class Control(BaseModel):
    shocker_id: int
    type: Literal["shock", "vibrate", "beep", "stop"]
    intensity: int = Field(0, ge=0, le=100)
    duration_ms: int = Field(1000, ge=300, le=config.MAX_DURATION_MS)


class Named(BaseModel):
    name: str = Field(min_length=1, max_length=64)


class NewShocker(Named):
    device_id: int
    rf_id: int | None = Field(None, ge=0, le=65535)


def own_device(device_id: int, user: dict):
    d = one("SELECT * FROM devices WHERE id = ? AND user_id = ?", device_id, user["id"])
    if not d:
        raise HTTPException(404, "No such device")
    return d


@router.get("/state")
async def state(user: dict = Depends(requires("read"))):
    devices = rows("SELECT id, name, hotspot_pass FROM devices WHERE user_id = ? ORDER BY id", user["id"])
    for d in devices:
        d["online"] = d["id"] in link.online
        d["latency_ms"] = link.latency.get(d["id"])
        d["info"] = link.info.get(d["id"])  # fw, chip, pin, pins; None while offline
    shockers = rows("SELECT s.* FROM shockers s JOIN devices d ON d.id = s.device_id "
                    "WHERE d.user_id = ? ORDER BY s.id", user["id"])
    shares = rows("SELECT token, name, shocker_ids, types, max_intensity, max_duration_ms, expires_at, cooldown_s, disabled, login_only, username, extra_accounts "
                  "FROM shares WHERE user_id = ? ORDER BY name", user["id"])
    for s in shares:
        extra = json.loads(s.pop("extra_accounts"))
        s["usernames"] = [s["username"], *extra] if s["username"] else []
        s["shocker_ids"], s["types"] = json.loads(s["shocker_ids"]), json.loads(s["types"])
        if user["key"]:  # the token is all it takes to use a link, and a key mustn't get past its own limits that way
            s["token"] = None
    return {"devices": devices, "shockers": shockers, "shares": shares}


@router.post("/devices")
async def add_device(body: Named, user: dict = Depends(requires("control"))):
    if one("SELECT COUNT(*) n FROM devices WHERE user_id = ?", user["id"])["n"] >= config.MAX_DEVICES:
        raise HTTPException(400, f"You can have up to {config.MAX_DEVICES} devices")
    # Placeholder token nobody knows; the setup wizard sets a real one with /token
    cur = db.execute("INSERT INTO devices (user_id, name, token_hash, hotspot_pass) VALUES (?, ?, ?, ?)",
                     (user["id"], body.name, sha(secrets.token_urlsafe(32)), new_hotspot_pass()))
    return {"id": cur.lastrowid}


@router.post("/devices/{device_id}/token")
async def new_device_token(device_id: int, user: dict = Depends(requires("control"))):
    """New token for the setup wizard to write to the ESP32. The old one stops working right away.
    hotspot_pass goes to the ESP32 with it, for its fallback setup hotspot; it never changes."""
    d = own_device(device_id, user)
    token = secrets.token_urlsafe(32)
    db.execute("UPDATE devices SET token_hash = ? WHERE id = ?", (sha(token), device_id))
    await link.kick(device_id)
    return {"token": token, "hotspot_pass": d["hotspot_pass"]}


PAIR_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no 0/O, 1/I/L
PAIR_MINUTES = 30


def _pair_key(code: str) -> str:
    """K7QM-2X9P, k7qm2x9p and 'k7qm 2x9p' are the same code."""
    return "".join(ch for ch in code.upper() if ch.isalnum())


@router.post("/devices/{device_id}/pair-code")
async def new_pair_code(device_id: int, user: dict = Depends(requires("control"))):
    """Short code for the device's setup hotspot page. The device trades it at /api/pair for a token.
    Until then the current token keeps working, so the device stays online."""
    own_device(device_id, user)
    code = "".join(secrets.choice(PAIR_ALPHABET) for _ in range(8))
    expires = time.time() + PAIR_MINUTES * 60
    db.execute("UPDATE devices SET pair_hash = ?, pair_expires = ? WHERE id = ?", (sha(code), expires, device_id))
    return {"code": f"{code[:4]}-{code[4:]}", "expires_at": expires}


class PairCode(BaseModel):
    code: str = Field(max_length=32)


@router.post("/pair")
async def pair(body: PairCode, request: Request):
    """Called by the ESP32 itself: pairing code in, device token and hotspot password out. Single use."""
    limit(f"pair:{client_net(request)}", 20, 3600)  # 31^8 codes, 30 min life: guessing is hopeless at this rate
    d = one("SELECT d.id, d.hotspot_pass FROM devices d JOIN users u ON u.id = d.user_id "
            "WHERE d.pair_hash = ? AND d.pair_expires > ? AND u.disabled = 0", sha(_pair_key(body.code)), time.time())
    if not d:
        raise HTTPException(404, "Wrong or expired pairing code")
    token = secrets.token_urlsafe(32)
    db.execute("UPDATE devices SET token_hash = ?, pair_hash = NULL, pair_expires = NULL WHERE id = ?", (sha(token), d["id"]))
    await link.kick(d["id"])
    return {"token": token, "hotspot_pass": d["hotspot_pass"]}


class Pin(BaseModel):
    pin: int = Field(ge=0, le=48)
    unsafe: bool = Field(False, description="Also allow the device's `unsafe` pins, which can stop it starting or cut off USB")


@router.post("/devices/{device_id}/pin")
async def set_pin(device_id: int, body: Pin, user: dict = Depends(requires("control"))):
    """Move the TX pin on the live device. It checks the pin itself too, and reports back in its info."""
    own_device(device_id, user)
    ws, info = link.online.get(device_id), link.info.get(device_id)
    if not ws or not info:
        raise HTTPException(503, "Device offline")
    if body.pin not in info["pins"] + (info["unsafe"] if body.unsafe else []):
        raise HTTPException(400, f"GPIO {body.pin} isn't a safe output pin on the {info['chip']}")
    try:
        await ws.send_json({"set_pin": body.pin})
    except Exception:
        raise HTTPException(503, "Device offline")
    return {"ok": True}


@router.get("/devices/{device_id}/logs")
async def device_logs(device_id: int, user: dict = Depends(requires("read"))):
    """The device's recent log lines, oldest first (kept in memory, cleared by a server restart)."""
    own_device(device_id, user)
    return list(link.logs.get(device_id, []))


@router.delete("/devices/{device_id}")
async def delete_device(device_id: int, user: dict = Depends(requires("control"))):
    own_device(device_id, user)
    db.execute("DELETE FROM devices WHERE id = ?", (device_id,))
    link.logs.pop(device_id, None)
    await link.kick(device_id)
    return {"ok": True}


@router.post("/shockers")
async def add_shocker(body: NewShocker, user: dict = Depends(requires("control"))):
    own_device(body.device_id, user)
    n = one("SELECT COUNT(*) n FROM shockers s JOIN devices d ON d.id = s.device_id WHERE d.user_id = ?", user["id"])["n"]
    if n >= config.MAX_SHOCKERS:
        raise HTTPException(400, f"You can have up to {config.MAX_SHOCKERS} shockers")
    rf_id = body.rf_id if body.rf_id is not None else secrets.randbelow(65536)
    db.execute("INSERT INTO shockers (device_id, name, rf_id) VALUES (?, ?, ?)", (body.device_id, body.name, rf_id))
    return {"rf_id": rf_id}


@router.delete("/shockers/{shocker_id}")
async def delete_shocker(shocker_id: int, user: dict = Depends(requires("control"))):
    db.execute("DELETE FROM shockers WHERE id = ? AND device_id IN (SELECT id FROM devices WHERE user_id = ?)",
               (shocker_id, user["id"]))
    await link.revoke_tickets(user["id"])
    return {"ok": True}


def check_limits(rule, c: Control):
    """rule: a share link or API key row (shocker_ids JSON or NULL = all, types JSON, max_intensity, max_duration_ms)."""
    if rule["shocker_ids"] is not None and c.shocker_id not in json.loads(rule["shocker_ids"]):
        raise HTTPException(403, "Shocker not allowed")
    if c.type != "stop":  # stopping is always allowed
        if c.type not in json.loads(rule["types"]):
            raise HTTPException(403, f"{c.type.capitalize()} not allowed")
        if c.intensity > rule["max_intensity"] or c.duration_ms > rule["max_duration_ms"]:
            raise HTTPException(403, f"Over the limit (max {rule['max_intensity']}% for {rule['max_duration_ms']} ms)")


@router.post("/control")
async def control(c: Control, user: dict = Depends(requires("control"))):
    """Send one command. A new command replaces whatever the shocker is doing."""
    if user["key"]:
        check_limits(user["key"], c)
    s = one("SELECT s.name, s.rf_id, s.device_id FROM shockers s JOIN devices d ON d.id = s.device_id "
            "WHERE s.id = ? AND d.user_id = ?", c.shocker_id, user["id"])
    if not s:
        raise HTTPException(404, "No such shocker")
    if c.type != "stop":
        limit_commands(f"user:{user['id']}", config.MAX_COMMANDS)
    result = await link.send(s["device_id"], s["rf_id"], c.type, c.intensity, c.duration_ms)
    key = user["key"]
    log(user["id"], s["name"], c, "api" if key else "web", key and key["name"], shown_name(user))
    return result


def log(owner_id: int, shocker: str, c: Control, via: str, label: str | None, who: str | None):
    """Record a command that reached the device, keeping the newest MAX_LOGS per source."""
    intensity = 0 if c.type == "stop" else c.intensity  # stop is always vibrate 0 for 300 ms on the wire
    duration = 300 if c.type == "stop" else c.duration_ms
    entry = {"at": time.time(), "shocker": shocker, "type": c.type, "intensity": intensity, "duration_ms": duration,
             "via": via, "label": label, "who": who}
    db.execute("INSERT INTO logs (user_id, at, shocker, type, intensity, duration_ms, via, label, who) "
               "VALUES (:user_id, :at, :shocker, :type, :intensity, :duration_ms, :via, :label, :who)", {**entry, "user_id": owner_id})
    link.publish(owner_id, {"event": "command", "shocker_id": c.shocker_id, **entry})
    source = owner_id, via, label
    db.execute("DELETE FROM logs WHERE user_id = ? AND via = ? AND label IS ? AND id <= (SELECT id FROM logs "
               "WHERE user_id = ? AND via = ? AND label IS ? ORDER BY id DESC LIMIT 1 OFFSET ?)", (*source, *source, config.MAX_LOGS))


def log_local(owner_id: int, device_id: int, key_id: int, shocker_id: int, type_: int, intensity: int, duration_ms: int):
    """Record a command an app sent straight to the device. The device already checked the key's limits."""
    s = one("SELECT name FROM shockers WHERE id = ? AND device_id = ?", shocker_id, device_id)
    key = one("SELECT k.name, u.username FROM api_keys k JOIN users u ON u.id = k.user_id WHERE k.id = ? AND u.id = ?", key_id, owner_id)
    if s and key:
        kind = {n: name for name, n in link.TYPES.items()}[type_]
        c = Control(shocker_id=shocker_id, type=kind, intensity=intensity, duration_ms=duration_ms)
        log(owner_id, s["name"], c, "api", key["name"], shown_name(key))


def purge_logs():
    db.execute("DELETE FROM logs WHERE at < ?", (time.time() - config.LOG_DAYS * 86400,))
    db.execute("DELETE FROM logs WHERE id IN (SELECT id FROM (SELECT id, row_number() OVER (PARTITION BY user_id ORDER BY id DESC) n "
               "FROM logs) WHERE n > ?)", (config.MAX_LOGS_TOTAL,))


@router.get("/logs")
async def logs(limit: int = Query(200, ge=1, le=1000), via: Literal["web", "api", "share"] | None = None,
               label: str | None = Query(None, description="Only this key or share link, by name"), user: dict = Depends(requires("read"))):
    """Commands sent to your shockers, newest first: from the website, API keys and share links (with the nickname used)."""
    return rows("SELECT at, shocker, type, intensity, duration_ms, via, label, who FROM logs "
                "WHERE user_id = ? AND via = ifnull(?, via) AND label IS ifnull(?, label) ORDER BY id DESC LIMIT ?",
                user["id"], via, label, limit)


@router.post("/shockers/{shocker_id}/{type}")
async def quick_control(shocker_id: int, type: Literal["shock", "vibrate", "beep", "stop"],
                        intensity: int = Query(0, ge=0, le=100),
                        duration_ms: int = Query(1000, ge=300, le=config.MAX_DURATION_MS),
                        user: dict = Depends(requires("control"))):
    """Same as /api/control, but everything is in the URL: no JSON body needed.
    e.g. POST /api/shockers/3/vibrate?intensity=40&duration_ms=1500"""
    return await control(Control(shocker_id=shocker_id, type=type, intensity=intensity, duration_ms=duration_ms), user)
