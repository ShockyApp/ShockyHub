"""Live WebSocket connections: ESP32s (commands out) and API clients (events out, see live.py)."""
import asyncio
import ipaddress
import json
import secrets
import time
from collections import defaultdict, deque
from contextlib import suppress
from typing import Callable

from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect

from .db import one, rows, sha

router = APIRouter()
online: dict[int, WebSocket] = {}  # device_id -> live socket
latency: dict[int, int] = {}  # device_id -> last ping round trip in ms
info: dict[int, dict] = {}  # device_id -> {fw, chip, pin, pins} as the connected device reported it
# device_id -> {ip, secret} for local control (firmware 10+): apps on the device's network send commands straight to it,
# with tickets signed by this secret (see live.py). New for every connection, and whenever access is taken away.
local: dict[int, dict] = {}
# device_id -> its recent log lines. Memory only: survives the device dropping, not a server restart.
logs: dict[int, deque] = defaultdict(lambda: deque(maxlen=200))
TYPES = {"shock": 1, "vibrate": 2, "beep": 3}
# user_id -> {client socket: still_allowed()}; still_allowed is re-checked before every event, so a deleted key,
# logged-out session or disabled account stops receiving straight away
listeners: dict[int, dict[WebSocket, Callable[[], bool]]] = defaultdict(dict)


def publish(user_id: int, event: dict):
    """Send an event to this user's live API clients without making the caller wait on slow sockets."""
    for ws, allowed in list(listeners.get(user_id, {}).items()):
        if allowed():
            asyncio.get_running_loop().create_task(_deliver(user_id, ws, event))
        else:
            listeners[user_id].pop(ws, None)
            asyncio.get_running_loop().create_task(_close(ws))


async def _deliver(user_id: int, ws: WebSocket, event: dict):
    try:
        await ws.send_json(event)
    except Exception:
        listeners.get(user_id, {}).pop(ws, None)


async def _close(ws: WebSocket):
    with suppress(Exception):
        await ws.close(code=1008)


async def new_secret(device_id: int, ws: WebSocket, ip: str):
    secret = secrets.token_bytes(32)
    local[device_id] = {"ip": ip, "secret": secret}
    await ws.send_json({"local_key": list(secret)})


async def revoke_tickets(user_id: int):
    """Cancel every local control ticket. Apps that are still allowed fetch new ones within seconds."""
    for d in rows("SELECT id FROM devices WHERE user_id = ?", user_id):
        if d["id"] in local and d["id"] in online:
            try:
                await new_secret(d["id"], online[d["id"]], local[d["id"]]["ip"])
            except Exception:
                await kick(d["id"])


async def kick(device_id: int):
    local.pop(device_id, None)
    if ws := online.pop(device_id, None):
        with suppress(Exception):
            await ws.close()


async def send(device_id: int, rf_id: int, type_: str, intensity: int, duration_ms: int):
    ws = online.get(device_id)
    if not ws:
        raise HTTPException(503, "Device offline")
    # stop = vibrate at 0 for 300ms, overwriting whatever is running
    if type_ == "stop":
        msg = {"rf_id": rf_id, "type": TYPES["vibrate"], "intensity": 0, "duration_ms": 300}
    else:
        # 100 is allowed, but the shockers top out at 99
        msg = {"rf_id": rf_id, "type": TYPES[type_], "intensity": 0 if type_ == "beep" else min(intensity, 99),
               "duration_ms": duration_ms}
    try:
        await ws.send_json(msg)
    except Exception:
        raise HTTPException(503, "Device offline")
    return {"ok": True}


@router.websocket("/ws/device")
async def device_ws(ws: WebSocket):
    token = ws.headers.get("authorization", "").removeprefix("Bearer ")
    row = one("SELECT d.id, d.name, d.user_id FROM devices d JOIN users u ON u.id = d.user_id "
              "WHERE d.token_hash = ? AND u.disabled = 0", sha(token))
    if not row:
        await ws.close(code=1008)
        return
    await ws.accept()
    device_id = row["id"]
    old, online[device_id] = online.get(device_id), ws
    local.pop(device_id, None)
    if old:
        with suppress(Exception):
            await old.close()
    event = {"event": "device", "id": device_id, "name": row["name"]}
    publish(row["user_id"], {**event, "online": True})
    pinger = asyncio.create_task(_ping(ws))
    try:
        while True:
            msg = await ws.receive_text()
            if online.get(device_id) is not ws:
                continue  # replaced by a newer connection
            with suppress(ValueError, TypeError, AttributeError, KeyError):
                msg = json.loads(msg)
                if "pong" in msg:  # firmware 5+: our ping echoed back
                    latency[device_id] = max(0, _now_ms() - int(msg["pong"]))
                elif "log" in msg:  # firmware 6+: each log line
                    logs[device_id].append({"at": time.time(), "line": str(msg["log"])[:300]})
                elif isinstance(msg.get("info"), dict):  # firmware 6+: chip, TX pin and the pins it allows
                    i = msg["info"]
                    info[device_id] = {"fw": str(i.get("fw", ""))[:16], "chip": str(i.get("chip", ""))[:32],
                                       "pin": int(i["pin"]), "pins": [int(p) for p in i.get("pins", [])][:64],
                                       "unsafe": [int(p) for p in i.get("unsafe", [])][:64]}  # firmware 9+
                    if device_id not in local and "ip" in i and (ip := ipaddress.IPv4Address(i["ip"])).is_private:  # firmware 10+
                        await new_secret(device_id, ws, str(ip))
                elif "ran" in msg:  # firmware 10+: a local command, for the log and live events
                    from .devices import log_local  # here, not at the top: devices imports link
                    log_local(row["user_id"], device_id, *map(int, msg["ran"]))
    except WebSocketDisconnect:
        pass
    finally:
        pinger.cancel()
        if online.get(device_id) in (ws, None):  # None: kicked. Otherwise a newer connection took over
            online.pop(device_id, None)
            latency.pop(device_id, None)
            info.pop(device_id, None)
            local.pop(device_id, None)
            publish(row["user_id"], {**event, "online": False})


def _now_ms() -> int:
    return int(time.monotonic() * 1000)


async def _ping(ws: WebSocket):
    """Round-trip timer for the UI's latency readout; older firmware ignores these."""
    with suppress(Exception):
        while True:
            await ws.send_json({"ping": _now_ms()})
            await asyncio.sleep(10)
