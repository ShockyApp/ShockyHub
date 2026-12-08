"""Live API over WebSocket: send commands and get events as they happen, on one connection.

Connect to /ws/api and authenticate with one of:
  - `Authorization: Bearer <API key>` header (scripts),
  - {"auth": "<API key>"} as the first message (clients that can't set headers),
  - the website's session cookie (pages on this site).
Then send the same JSON as POST /api/control, plus an optional "id" echoed in the reply. With the read permission
you also receive {"event": "command", ...} for every command sent to your shockers (from any source, with share-link
nicknames) and {"event": "device", "id", "name", "online"} when a device connects or drops.
{"local": true} asks for each device's latency, and for tickets to send it commands over the local network.
"""
import asyncio
import hmac
import json
import struct
import time
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import ValidationError

from . import config, link
from .auth import current_user
from .db import one, rows, sha
from .devices import Control, control

router = APIRouter()
AUTH_TIMEOUT = 10


async def authenticate(ws: WebSocket) -> dict:
    if header := ws.headers.get("authorization", "").removeprefix("Bearer ").strip():
        return await current_user(ws, HTTPAuthorizationCredentials(scheme="Bearer", credentials=header))
    origin = ws.headers.get("origin")
    if ws.cookies.get("session") and (not origin or urlsplit(origin).netloc == urlsplit(config.BASE_URL).netloc):
        # Origin check: another site's page must not ride the visitor's session cookie
        return await current_user(ws, None)
    try:
        msg = json.loads(await asyncio.wait_for(ws.receive_text(), AUTH_TIMEOUT))
        key = msg["auth"]
    except (asyncio.TimeoutError, ValueError, KeyError, TypeError):
        raise HTTPException(401, 'Send your API key first: {"auth": "ss_..."}')
    return await current_user(ws, HTTPAuthorizationCredentials(scheme="Bearer", credentials=str(key)))


def still_allowed(ws: WebSocket, user: dict):
    """Re-checked before every event and command: the key or session must still exist and the account be enabled."""
    if user["key"]:
        return lambda: bool(one("SELECT 1 FROM api_keys k JOIN users u ON u.id = k.user_id "
                                "WHERE k.id = ? AND u.disabled = 0", user["key"]["id"]))
    token = sha(ws.cookies.get("session", ""))
    return lambda: bool(one("SELECT 1 FROM sessions s JOIN users u ON u.id = s.user_id "
                            "WHERE s.token_hash = ? AND s.expires_at > ? AND u.disabled = 0", token, time.time()))


def allowed_shockers(user: dict) -> list[dict]:
    key = user["key"]
    shockers = rows("SELECT s.id, s.name, s.device_id, s.rf_id FROM shockers s JOIN devices d ON d.id = s.device_id "
                    "WHERE d.user_id = ? ORDER BY s.id", user["id"])
    if key and key["shocker_ids"] is not None:
        allowed = json.loads(key["shocker_ids"])
        shockers = [s for s in shockers if s["id"] in allowed]
    return shockers


def local_info(user: dict) -> dict:
    """Each device's latency and, for firmware 10+, its local address and a ticket per shocker. The ticket holds the API
    key's limits and is only good with its signing key, so the device can enforce them by itself (see main.cpp)."""
    devices, key = {}, user["key"]
    for s in allowed_shockers(user):
        local = link.local.get(s["device_id"]) if key else None
        d = devices.setdefault(s["device_id"], {"id": s["device_id"], "latency_ms": link.latency.get(s["device_id"]),
                                                "ip": local and local["ip"], "tickets": []})
        if local:
            types = sum(1 << link.TYPES[t] for t in json.loads(key["types"]))
            ticket = struct.pack(">IIHHBB", key["id"], s["id"], s["rf_id"], key["max_duration_ms"], key["max_intensity"], types)
            d["tickets"].append({"shocker_id": s["id"], "ticket": list(ticket),
                                 "key": list(hmac.digest(local["secret"], ticket, "sha256"))})
    return {"event": "local", "devices": list(devices.values())}


def control_info(user: dict) -> dict:
    """What this connection may control, so apps can list the shockers and stay inside the key's limits."""
    key = user["key"]
    return {"shockers": [{"id": s["id"], "name": s["name"], "device_id": s["device_id"], "online": s["device_id"] in link.online}
                         for s in allowed_shockers(user)],
            "limits": {"types": json.loads(key["types"]) if key else list(link.TYPES),
                       "max_intensity": key["max_intensity"] if key else 100,
                       "max_duration_ms": key["max_duration_ms"] if key else config.MAX_DURATION_MS}}


async def handle(text: str, user: dict, can) -> dict:
    try:
        msg = json.loads(text)
        if not isinstance(msg, dict):
            raise ValueError
    except ValueError:
        return {"error": "Send JSON objects, like the body of POST /api/control", "status": 400}
    reply = {"id": msg["id"]} if "id" in msg else {}
    if not can("control"):
        return {**reply, "error": "This API key doesn't have the 'control' permission", "status": 403}
    if msg.get("local") is True:
        return {**reply, **local_info(user)}
    try:
        await control(Control.model_validate(msg), user)  # same checks, limits and logging as the HTTP endpoint
    except ValidationError as e:
        err = e.errors()[0]
        return {**reply, "error": f"{'.'.join(map(str, err['loc']))}: {err['msg']}", "status": 422}
    except HTTPException as e:
        return {**reply, "error": e.detail, "status": e.status_code}
    return {**reply, "ok": True}


@router.websocket("/ws/api")
async def api_ws(ws: WebSocket):
    await ws.accept()
    try:
        user = await authenticate(ws)
        listening = not user["key"] or "read" in user["key"]["scopes"]
        if listening and len(link.listeners.get(user["id"], {})) >= config.MAX_LISTENERS:  # every event goes to each of them
            raise HTTPException(429, f"You can have up to {config.MAX_LISTENERS} live connections that receive events")
    except (HTTPException, WebSocketDisconnect) as e:
        if isinstance(e, HTTPException):
            await ws.send_json({"event": "error", "error": e.detail, "status": e.status_code})
            await ws.close(code=1008)
        return

    def can(scope):
        return not user["key"] or scope in user["key"]["scopes"]

    allowed = still_allowed(ws, user)
    if listening:
        link.listeners[user["id"]][ws] = allowed
    await ws.send_json({"event": "hello", "username": user["username"], "listening": listening,
                        "scopes": user["key"]["scopes"] if user["key"] else list(("read", "control", "manage")),
                        **(control_info(user) if can("control") else {})})
    try:
        while True:
            text = await ws.receive_text()
            if not allowed():
                await ws.close(code=1008)
                return
            await ws.send_json(await handle(text, user, can))
    except WebSocketDisconnect:
        pass
    finally:
        link.listeners.get(user["id"], {}).pop(ws, None)
