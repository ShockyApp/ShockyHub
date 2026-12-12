import asyncio
import hmac
import inspect
import os
import re
import struct
import tempfile
import time

os.environ["DB_PATH"] = os.path.join(tempfile.mkdtemp(), "test.db")
os.environ["ADMIN_EMAIL"] = "admin@example.com"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from starlette.websockets import WebSocketDisconnect  # noqa: E402

from server import admin, auth, config, devices, link, live, mail, shares, totp  # noqa: E402
from server.db import db, sha  # noqa: E402
from server.main import app  # noqa: E402

PW = "correct horse battery"
sent: list[tuple[str, str, str]] = []


@pytest.fixture(autouse=True)
def capture_mail(monkeypatch):
    async def fake_send(to, subject, body):
        sent.append((to, subject, body))
    monkeypatch.setattr(mail, "send", fake_send)
    auth._hits.clear()


def link_token(purpose: str, to: str) -> str:
    body = [b for t, _, b in sent if t == to][-1]
    return re.search(rf"/{purpose}#(\S+)", body).group(1)


def make_key(c: TestClient, **kw) -> str:
    """API key for whoever is logged in; full access unless kw narrows it."""
    r = c.post("/api/auth/keys", json={"name": "test", "scopes": ["read", "control"], **kw})
    assert r.status_code == 200, r.text
    return r.json()["key"]


def details(email: str, **kw) -> dict:
    """Sign-up form, with a username made from the email."""
    return {"email": email, "password": PW, "username": re.sub(r"[^A-Za-z0-9]", "-", email.lower().replace("admin", "boss"))[:20], **kw}


def signup(c: TestClient, email: str, **kw) -> str:
    """Register + confirm (which logs in) + make a full API key. Returns the key."""
    assert c.post("/api/auth/register", json=details(email, **kw)).status_code == 200
    assert c.post("/api/auth/confirm", json={"token": link_token("confirm", email), "password": PW}).status_code == 200
    return make_key(c)


def bearer(key):
    return {"Authorization": "Bearer " + key}


def test_accounts_and_isolation():
    with TestClient(app) as c:
        assert c.get("/api/state").status_code == 401
        assert c.post("/api/auth/register", json=details("nope")).status_code == 400
        assert c.post("/api/auth/register", json=details("a@x.com", password="short")).status_code == 400

        # register, can't log in before confirming (and that resends the link), confirm logs you in
        assert c.post("/api/auth/register", json=details("Admin@Example.com")).status_code == 200
        r = c.post("/api/auth/login", json={"email": "admin@example.com", "password": PW})
        # same answer as for a wrong password: else signing up with someone's email would show if they have an account
        assert (r.status_code, r.json()) == (401, c.post("/api/auth/login", json={"email": "admin@example.com", "password": "x"}).json())
        assert len(sent) == 2
        token = link_token("confirm", "admin@example.com")
        # someone else's sign-up with your email: the link alone can't confirm it, and a wrong try doesn't burn it
        assert c.post("/api/auth/confirm", json={"token": token, "password": "not the sign-up password"}).status_code == 403
        assert c.post("/api/auth/confirm", json={"token": token, "password": PW}).status_code == 200
        assert c.post("/api/auth/confirm", json={"token": token, "password": PW}).status_code == 400  # single use
        assert c.get("/api/auth/me").json() == {"username": "boss-example-com", "email": "admin@example.com", "is_admin": True, "key": None,
                                                 "totp": False}
        key_a = make_key(c)

        # login / logout
        c.post("/api/auth/logout")
        assert c.get("/api/auth/me").status_code == 401
        assert c.post("/api/auth/login", json={"email": "admin@example.com", "password": "wrong password"}).status_code == 401
        assert c.post("/api/auth/login", json={"email": "ghost@example.com", "password": PW}).status_code == 401
        assert c.post("/api/auth/login", json={"email": "admin@example.com", "password": PW}).status_code == 200

        # registering a taken email answers the same but only sends a notice
        sent.clear()
        assert c.post("/api/auth/register", json=details("admin@example.com", username="someone")).status_code == 200
        assert "already have one" in sent[-1][2]

        auth._hits.clear()  # past the per-IP sign-up limit by now
        # re-registering an unconfirmed email never takes the new password; the inbox owner gets a set-password link
        c.post("/api/auth/register", json=details("u@example.com"))
        c.post("/api/auth/register", json=details("u@example.com", password="attacker password", username="unwanted"))
        assert c.post("/api/auth/login", json={"email": "u@example.com", "password": "attacker password"}).status_code == 401
        assert c.post("/api/auth/reset", json={"token": link_token("reset", "u@example.com"),
                                               "password": "owner password"}).status_code == 200
        assert c.get("/api/auth/me").json()["email"] == "u@example.com"
        assert c.get("/api/auth/me").json()["username"] is None
        assert c.post("/api/auth/username", json={"username": "chosen-once"}).status_code == 200
        assert c.post("/api/auth/username", json={"username": "replacement"}).status_code == 403
        c.post("/api/auth/login", json={"email": "admin@example.com", "password": PW})

        key_b = signup(c, "b@example.com", username="Bea")
        A, B = bearer(key_a), bearer(key_b)

        owner = TestClient(app)  # A's browser; c is B's
        owner.post("/api/auth/login", json={"email": "admin@example.com", "password": PW})

        # A sets up a device + shocker
        dev = c.post("/api/devices", json={"name": "esp"}, headers=A).json()["id"]
        c.post("/api/shockers", json={"device_id": dev, "name": "left leg", "rf_id": 4242}, headers=A)
        sa = c.get("/api/state", headers=A).json()["shockers"][0]["id"]

        # B can't see or touch any of it
        assert c.get("/api/state", headers=B).json()["shockers"] == []
        assert c.post("/api/control", json={"shocker_id": sa, "type": "beep"}, headers=B).status_code == 404
        assert c.post("/api/devices/%d/token" % dev, headers=B).status_code == 404
        assert c.post("/api/shockers", json={"device_id": dev, "name": "x"}, headers=B).status_code == 404
        assert c.post("/api/shares", json={"name": "x", "shocker_ids": [sa], "types": ["beep"],
                                           "max_intensity": 10, "max_duration_ms": 1000}).status_code == 404
        c.delete(f"/api/shockers/{sa}", headers=B)
        c.delete(f"/api/devices/{dev}", headers=B)
        assert len(c.get("/api/state", headers=A).json()["shockers"]) == 1

        # device link: token from the wizard endpoint, commands arrive, rotating kills the old token
        setup = c.post(f"/api/devices/{dev}/token", headers=A).json()
        dtoken, hotspot = setup["token"], setup["hotspot_pass"]
        # the hotspot password is per device, WPA2-sized, shown in state and stable across token rotations
        assert len(hotspot) == 12 and c.get("/api/state", headers=A).json()["devices"][0]["hotspot_pass"] == hotspot
        assert c.post(f"/api/devices/{dev}/token", headers=A).json()["hotspot_pass"] == hotspot
        # pairing code: owner-only, any spelling, single use, hands out a working token + the hotspot password
        assert c.post(f"/api/devices/{dev}/pair-code", headers=B).status_code == 404
        code = c.post(f"/api/devices/{dev}/pair-code", headers=A).json()["code"]
        assert len(code) == 9 and code[4] == "-"
        assert c.post("/api/pair", json={"code": "AAAA-AAAA"}).status_code == 404
        paired = c.post("/api/pair", json={"code": " " + code.lower().replace("-", " ")}).json()
        assert paired["hotspot_pass"] == hotspot
        with c.websocket_connect("/ws/device", headers={"Authorization": "Bearer " + paired["token"]}):
            pass
        assert c.post("/api/pair", json={"code": code}).status_code == 404  # used up
        dtoken = c.post(f"/api/devices/{dev}/token", headers=A).json()["token"]
        shock = {"shocker_id": sa, "type": "shock", "intensity": 50, "duration_ms": 1000}
        assert c.post("/api/control", json=shock, headers=A).status_code == 503  # offline
        assert c.post("/api/control", json={**shock, "intensity": 101}, headers=A).status_code == 422
        share = owner.post("/api/shares", json={
            "name": "friend", "shocker_ids": [sa], "types": ["vibrate", "beep"],
            "max_intensity": 30, "max_duration_ms": 2000}).json()["token"]
        assert c.get(f"/api/s/{share}").json()["shockers"] == [{"id": sa, "name": "left leg", "online": False}]

        with c.websocket_connect("/ws/device", headers={"Authorization": "Bearer " + dtoken}) as ws:
            # the server pings on connect; echoing it back gives the UI a latency readout
            ws.send_json({"pong": ws.receive_json()["ping"]})
            for _ in range(50):
                d = c.get("/api/state", headers=A).json()["devices"][0]
                if d["latency_ms"] is not None:
                    break
            assert d["online"] and 0 <= d["latency_ms"] < 5000

            # device reports its pins and log lines; the owner sees them and can move the TX pin
            ws.send_json({"info": {"fw": "0.1.10", "chip": "ESP32-C3", "pin": 4, "pins": [0, 1, 3, 4, 5], "unsafe": [2, 8]}})
            ws.send_json({"log": "[3s] Wi-Fi connected"})
            for _ in range(50):
                d = c.get("/api/state", headers=A).json()["devices"][0]
                if d["info"] and c.get(f"/api/devices/{dev}/logs", headers=A).json():
                    break
            assert d["info"] == {"fw": "0.1.10", "chip": "ESP32-C3", "pin": 4, "pins": [0, 1, 3, 4, 5], "unsafe": [2, 8]}
            assert c.get(f"/api/devices/{dev}/logs", headers=A).json()[-1]["line"] == "[3s] Wi-Fi connected"
            assert c.get(f"/api/devices/{dev}/logs", headers=B).status_code == 404
            assert c.post(f"/api/devices/{dev}/pin", json={"pin": 5}, headers=B).status_code == 404
            assert c.post(f"/api/devices/{dev}/pin", json={"pin": 9}, headers=A).status_code == 400  # not in its list
            assert c.post(f"/api/devices/{dev}/pin", json={"pin": 5}, headers=A).json() == {"ok": True}
            assert ws.receive_json() == {"set_pin": 5}
            pin = lambda **kw: c.post(f"/api/devices/{dev}/pin", json=kw, headers=A).status_code  # noqa: E731
            assert [pin(pin=8), pin(pin=12, unsafe=True), pin(pin=8, unsafe=True)] == [400, 400, 200]
            assert ws.receive_json() == {"set_pin": 8}

            assert c.post("/api/control", json=shock, headers=A).json() == {"ok": True}
            assert ws.receive_json() == {"rf_id": 4242, "type": 1, "intensity": 50, "duration_ms": 1000}

            url = f"/api/s/{share}/control"
            vib = {"shocker_id": sa, "type": "vibrate", "intensity": 30, "duration_ms": 2000}
            assert c.post(url, json={**vib, "type": "shock"}).status_code == 403
            assert c.post(url, json={**vib, "intensity": 31}).status_code == 403
            assert c.post(url, json={**vib, "duration_ms": 2001}).status_code == 403
            assert c.post(url, json=vib).status_code == 200
            assert ws.receive_json()["type"] == 2

            # editing keeps the URL and the new limits apply at once; other users can't edit it
            edit = {"name": "friend", "shocker_ids": [sa], "types": ["vibrate", "beep"], "max_intensity": 10, "max_duration_ms": 2000}
            assert c.put(f"/api/shares/{share}", json=edit).status_code == 404
            assert owner.put(f"/api/shares/{share}", json={**edit, "shocker_ids": [999]}).status_code == 404
            assert owner.put(f"/api/shares/{share}", json=edit).status_code == 200
            assert c.get(f"/api/s/{share}").json()["max_intensity"] == 10
            assert c.post(url, json=vib).status_code == 403
            assert owner.put(f"/api/shares/{share}", json={**edit, "max_intensity": 30}).status_code == 200
            assert c.post(url, json={"shocker_id": sa, "type": "stop"}).status_code == 200
            assert ws.receive_json() == {"rf_id": 4242, "type": 2, "intensity": 0, "duration_ms": 300}

            # paused: nothing but stop works, and an edit does not unpause it; only the owner can switch it
            switch = lambda off, who: who.post(f"/api/shares/{share}", json={"disabled": off}).status_code  # noqa: E731
            assert [switch(True, c), switch(True, owner)] == [404, 200]
            cool = {**edit, "max_intensity": 30, "cooldown_s": 60}
            assert owner.put(f"/api/shares/{share}", json=cool).status_code == 200
            assert [c.get(f"/api/s/{share}").status_code, c.post(url, json=vib).status_code] == [403, 403]
            assert c.post(url, json={"shocker_id": sa, "type": "stop"}).status_code == 200
            ws.receive_json()
            assert switch(False, owner) == 200

            # cooldown: counts from the end of the action, stop is exempt, a send that fails doesn't start it
            db.execute("UPDATE shares SET busy_until = 0")
            live = link.online.pop(dev)
            assert c.post(url, json=vib).status_code == 503
            link.online[dev] = live
            assert 61 < c.post(url, json=vib).json()["wait_s"] <= 62
            ws.receive_json()
            assert c.post(url, json=vib).status_code == 429
            assert 61 < c.get(f"/api/s/{share}").json()["wait_s"] <= 62
            assert c.post(url, json={"shocker_id": sa, "type": "stop"}).status_code == 200
            ws.receive_json()
            db.execute("UPDATE shares SET busy_until = ?", (time.time() - 61,))
            assert c.post(url, json=vib).status_code == 200
            ws.receive_json()
            assert owner.put(f"/api/shares/{share}", json={**cool, "cooldown_s": 0}).status_code == 200
            db.execute("DELETE FROM logs WHERE id > (SELECT MIN(id) + 2 FROM logs)")  # the log check below expects only what came before

            # log: an anonymous visitor is named by their nickname; a logged-in one (c is B here) by their
            # username, whatever nickname they send. Only A, the owner, sees it.
            anon = TestClient(app)
            assert anon.post(url, json={**vib, "nickname": "\u200b@Robin\uff20 "}).status_code == 200
            ws.receive_json()
            assert c.post(url, json={**vib, "nickname": "fake"}).status_code == 200
            ws.receive_json()
            assert anon.post(url, json={**vib, "nickname": "x" * 33}).status_code == 422
            # A rejected rename leaves the original account name in the logs.
            name = lambda n, **kw: c.post("/api/auth/username", json={"username": n}, **kw).status_code  # noqa: E731
            assert [name("bee", headers=B), name("Bea"), name("bea"), name("other")] == [403, 200, 403, 403]
            assert c.get("/api/auth/me").json()["username"] == "Bea"
            assert c.get("/api/auth/me", headers=B).json()["email"] is None
            log = c.get("/api/logs", headers=A).json()
            assert "@example.com" not in str(log)
            assert [(e["via"], e["label"], e["who"], e["type"]) for e in log[:5]] == [
                ("share", "friend", "@Bea", "vibrate"), ("share", "friend", "Robin", "vibrate"),
                ("share", "friend", "@Bea", "stop"), ("share", "friend", "@Bea", "vibrate"),
                ("api", "test", "@boss-example-com", "shock")]
            assert log[0]["shocker"] == "left leg" and log[0]["intensity"] == 30 and log[2]["duration_ms"] == 300
            assert c.get("/api/logs", headers=B).json() == []
            assert c.post("/api/control", json={**shock, "intensity": 100}, headers=A).json() == {"ok": True}
            assert ws.receive_json()["intensity"] == 99  # the most a shocker takes

            # API keys: permissions and limits (B is logged in, so log A back in to make A's keys)
            c.post("/api/auth/login", json={"email": "admin@example.com", "password": PW})
            ro = bearer(make_key(c, name="ro", scopes=["read"]))
            assert c.get("/api/state", headers=ro).status_code == 200
            assert c.post("/api/control", json=shock, headers=ro).status_code == 403
            assert c.post("/api/devices", json={"name": "x"}, headers=ro).status_code == 403
            assert c.get("/api/auth/me", headers=ro).json()["key"] == {"name": "ro", "scopes": ["read"]}
            lim = bearer(make_key(c, name="lim", scopes=["control"], shocker_ids=[sa], types=["vibrate"], max_intensity=20))
            assert c.get("/api/state", headers=lim).status_code == 403
            assert c.post("/api/control", json=shock, headers=lim).status_code == 403
            assert c.post(f"/api/shockers/{sa}/vibrate?intensity=21", headers=lim).status_code == 403
            assert c.post(f"/api/shockers/{sa}/vibrate?intensity=20&duration_ms=1500", headers=lim).status_code == 200
            assert ws.receive_json() == {"rf_id": 4242, "type": 2, "intensity": 20, "duration_ms": 1500}
            assert c.post(f"/api/shockers/{sa}/stop", headers=lim).status_code == 200  # stop always allowed
            ws.receive_json()
            assert c.post(f"/api/shockers/{sa}/vibrate?intensity=101", headers=lim).status_code == 422
            assert c.post("/api/auth/keys", json={"name": "x", "scopes": ["read"], "shocker_ids": [999]}).status_code == 404
            # keys can't manage keys or the account, so a leaked one can't escalate
            assert c.post("/api/auth/keys", json={"name": "x", "scopes": ["read"]}, headers=A).status_code == 403
            keys = {k["name"]: k for k in c.get("/api/auth/keys").json()}
            assert keys["lim"]["shocker_ids"] == [sa] and keys["lim"]["last_used_at"] and keys["test"]["shocker_ids"] is None
            c.delete(f"/api/auth/keys/{keys['lim']['id']}")
            assert c.post(f"/api/shockers/{sa}/stop", headers=lim).status_code == 401

        c.post(f"/api/devices/{dev}/token", headers=A)  # rotate
        with pytest.raises(WebSocketDisconnect):
            c.websocket_connect("/ws/device", headers={"Authorization": "Bearer " + dtoken}).__enter__()

        # admin: list users, disable B (B's key stops working), can't disable yourself
        assert c.get("/api/admin/users", headers=B).status_code == 403
        assert c.get("/api/admin/users", headers=A).status_code == 403  # browser only
        users = {u["email"]: u for u in c.get("/api/admin/users").json()}
        assert set(users) == {"admin@example.com", "b@example.com", "u@example.com"}
        b_id = users["b@example.com"]["id"]
        assert c.post(f"/api/admin/users/{users['admin@example.com']['id']}", json={"disabled": True}).status_code == 400
        assert c.post(f"/api/admin/users/{b_id}", json={"disabled": True}).status_code == 200
        assert c.get("/api/state", headers=B).status_code == 401
        assert c.post("/api/auth/login", json={"email": "b@example.com", "password": PW}).status_code == 403
        assert c.delete(f"/api/admin/users/{b_id}").status_code == 200

        # over the per-email cap, forgot still answers 200 (a 429 would reveal the account exists)
        auth._hits.clear()
        sent.clear()
        assert [c.post("/api/auth/forgot", json={"email": "admin@example.com"}).status_code for _ in range(4)] == [200] * 4
        assert len(sent) == 3
        # and going over it leaves the last emailed link working
        assert db.execute("SELECT 1 FROM email_tokens WHERE token_hash = ?", (sha(link_token("reset", "admin@example.com")),)).fetchone()

        # password reset logs out everywhere and replaces the password
        auth._hits.clear()
        sent.clear()
        assert c.post("/api/auth/forgot", json={"email": "nobody@example.com"}).status_code == 200
        assert sent == []  # same answer, no email
        c.post("/api/auth/forgot", json={"email": "admin@example.com"})
        assert c.post("/api/auth/reset", json={"token": link_token("reset", "admin@example.com"),
                                               "password": "a whole new password"}).status_code == 200
        assert c.get("/api/auth/me").json()["username"] == "boss-example-com"
        assert c.post("/api/auth/username", json={"username": "newadminname"}).status_code == 403
        assert c.post("/api/auth/login", json={"email": "admin@example.com", "password": PW}).status_code == 401
        assert c.get("/api/state", headers=A).status_code == 200  # API keys and share links keep working
        assert owner.get("/api/state").status_code == 401

        # share link dies with expiry
        db.execute("UPDATE shares SET expires_at = 1 WHERE token = ?", (share,))
        assert c.get(f"/api/s/{share}").status_code == 404

        # deleting the account takes devices with it
        assert c.post("/api/auth/delete-account", json={"password": "wrong"}).status_code == 403
        assert c.post("/api/auth/delete-account", json={"password": "a whole new password"}).status_code == 200
        assert c.get("/api/state", headers=A).status_code == 401
        assert db.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 0


def test_rate_limit_and_closed_signup(monkeypatch):
    with TestClient(app) as c:
        codes = [c.post("/api/auth/login", json={"email": "x@example.com", "password": "x"}).status_code for _ in range(11)]
        assert codes[:10] == [401] * 10 and codes[10] == 429
        monkeypatch.setattr(config, "REGISTRATION_OPEN", False)
        assert c.post("/api/auth/register", json=details("c@example.com")).status_code == 403
        assert c.get("/api/auth/config").json()["registration_open"] is False


def test_password_checks_are_limited():
    with TestClient(app) as c:
        c.post("/api/auth/register", json=details("guess@example.com"))
        wrong = {"token": link_token("confirm", "guess@example.com"), "password": "not the password"}
        assert [c.post("/api/auth/confirm", json=wrong).status_code for _ in range(11)] == [403] * 10 + [429]
        auth._hits.clear()
        c.post("/api/auth/confirm", json={**wrong, "password": PW})
        assert [c.post("/api/auth/delete-account", json={"password": "x"}).status_code for _ in range(11)] == [403] * 10 + [429]


def new_shocker(c: TestClient) -> tuple[int, str, dict]:
    """Device + shocker for whoever is logged in. Returns the shocker's id, the device's token and a share link body."""
    dev = c.post("/api/devices", json={"name": "esp"}).json()["id"]
    c.post("/api/shockers", json={"device_id": dev, "name": "s"})
    sid = c.get("/api/state").json()["shockers"][0]["id"]
    return sid, c.post(f"/api/devices/{dev}/token").json()["token"], {
        "name": "l", "shocker_ids": [sid], "types": ["beep"], "max_intensity": 0, "max_duration_ms": 1000}


def test_keys_cannot_touch_share_links():
    with TestClient(app) as c:
        key = bearer(signup(c, "keys@example.com"))
        _, _, body = new_shocker(c)
        token = c.post("/api/shares", json=body).json()["token"]
        assert c.get("/api/state").json()["shares"][0]["token"] == token
        assert c.get("/api/state", headers=key).json()["shares"][0]["token"] is None
        url = f"/api/shares/{token}"
        assert [r.status_code for r in (c.post("/api/shares", json=body, headers=key), c.put(url, json=body, headers=key),
                                        c.post(url, json={"disabled": True}, headers=key), c.delete(url, headers=key))] == [403] * 4


def test_share_username_list():
    with TestClient(app) as owner:
        signup(owner, "listowner@example.com")
        first, second, other, guest = [TestClient(app) for _ in range(4)]
        for client, name in [(first, "alice"), (second, "bob"), (other, "eve")]:
            signup(client, f"list{name}@example.com", username=name)
        _, _, body = new_shocker(owner)
        for invalid in [[], [""], ["alice", "bad name"], ["@@alice"]]:
            assert owner.post("/api/shares", json={**body, "usernames": invalid}).status_code == 422
        token = owner.post("/api/shares", json={**body, "usernames": ["@Alice", "alice", "BOB", "future"]}).json()["token"]
        url = f"/api/s/{token}"
        edit = f"/api/shares/{token}"

        def access():
            return [client.get(url).status_code for client in (guest, first, second, other, owner)]

        assert access() == [401, 200, 200, 403, 200]
        saved = owner.get("/api/state").json()["shares"][0]
        assert saved["usernames"] == ["Alice", "BOB", "future"]
        assert "extra_accounts" not in saved and "usernames" not in first.get(url).json()
        # Simulate a binding saved before usernames became permanent.
        db.execute("UPDATE users SET username = 'renamed' WHERE username = 'bob'")
        db.execute("UPDATE users SET username = 'bob' WHERE username = 'eve'")
        assert owner.put(edit, json={**body, "usernames": ["bob", "future"]}).status_code == 200
        assert access() == [401, 403, 200, 403, 200]
        future = TestClient(app)
        signup(future, "listfuture@example.com", username="future")
        assert future.get(url).status_code == 200
        assert future.post("/api/auth/username", json={"username": "alternate"}).status_code == 403
        assert future.get(url).status_code == 200
        assert owner.put(edit, json={**body, "login_only": True}).status_code == 200
        assert access() == [401, 200, 200, 200, 200]


def test_share_links_for_accounts():
    with TestClient(app) as c:
        people = {n: TestClient(app) for n in ("pal", "rival")}
        signup(c, "host@example.com")
        for n, p in people.items():
            signup(p, f"{n}@example.com", username=n)
        pal, rival, anon = people["pal"], people["rival"], TestClient(app)
        sid, dtoken, body = new_shocker(c)
        token = c.post("/api/shares", json={**body, "login_only": True}).json()["token"]
        edit = lambda **kw: c.put(f"/api/shares/{token}", json={**body, **kw}).json()  # noqa: E731
        who = lambda: [p.get(f"/api/s/{token}").status_code for p in (anon, pal, rival, c)]  # noqa: E731
        assert who() == [401, 200, 200, 200]
        press = lambda p, t="beep": p.post(f"/api/s/{token}/control", json={"shocker_id": sid, "type": t}).status_code  # noqa: E731
        with c.websocket_connect("/ws/device", headers=bearer(dtoken)):
            assert [press(anon), press(anon, "stop"), press(pal)] == [401, 200, 200]
            # the owner gets the same answer whether or not the username exists
            assert edit(username="nobody-here") == edit(username="@PAL") == {"ok": True}
            assert [press(anon), press(rival), press(pal), press(rival, "stop")] == [401, 403, 200, 200]
        assert who() == [401, 200, 403, 200]

        assert pal.post("/api/auth/username", json={"username": "pal2"}).status_code == 403
        assert rival.post("/api/auth/username", json={"username": "pal"}).status_code == 403
        assert who() == [401, 200, 403, 200]
        assert c.get("/api/state").json()["shares"][0]["username"] == "PAL"
        edit(username="PAL", name="renamed")
        assert who() == [401, 200, 403, 200]

        # a name nobody has yet goes to the first account with it that opens the link
        edit(username="later")
        assert who() == [401, 403, 403, 200]
        later = TestClient(app)
        signup(later, "later@example.com", username="Later")
        assert later.get(f"/api/s/{token}").status_code == 200
        assert c.post("/api/shares", json={**body, "username": "no spaces"}).status_code == 422
        edit()
        assert who() == [200] * 4


def test_one_link_cannot_wipe_the_log(monkeypatch):
    monkeypatch.setattr(config, "MAX_LOGS", 3)
    with TestClient(app) as c:
        signup(c, "logs@example.com")
        sid, dtoken, body = new_shocker(c)
        token = c.post("/api/shares", json=body).json()["token"]
        with c.websocket_connect("/ws/device", headers=bearer(dtoken)):
            c.post("/api/control", json={"shocker_id": sid, "type": "beep"})
            codes = [c.post(f"/api/s/{token}/control", json={"shocker_id": sid, "type": "beep"}).status_code for _ in range(11)]
            assert codes == [200] * 10 + [429]
            assert [e["via"] for e in c.get("/api/logs").json()] == ["share"] * 3 + ["web"]
            assert len(c.get("/api/logs?via=web").json()) == 1 and len(c.get("/api/logs?via=share&label=l").json()) == 3
            monkeypatch.setattr(config, "MAX_LOGS", 1000)
            assert {c.post(f"/api/s/{token}/control", json={"shocker_id": sid, "type": "stop"}).status_code for _ in range(30)} == {200}
            assert len(c.get("/api/logs").json()) == 14  # all 30 sent, 10 logged
        monkeypatch.setattr(config, "MAX_LOGS_TOTAL", 5)
        devices.purge_logs()
        assert len(c.get("/api/logs").json()) == 5


def test_other_sites_on_our_domain_cannot_use_the_cookie():
    with TestClient(app) as c:
        key = signup(c, "csrf@example.com")
        post = lambda site, **kw: c.post("/api/shockers/1/shock", headers={"Sec-Fetch-Site": site, **kw}).status_code  # noqa: E731
        assert [post("same-site"), post("cross-site"), post("same-origin"), post("cross-site", **bearer(key))] == [403, 403, 404, 404]


def test_emails_never_delay_the_answer(monkeypatch):
    async def stuck(*_):
        await asyncio.sleep(3)
    monkeypatch.setattr(mail, "send", stuck)
    with TestClient(app) as c:
        start = time.time()
        assert c.post("/api/auth/register", json=details("slow@example.com")).status_code == 200
        assert c.post("/api/auth/forgot", json={"email": "slow@example.com"}).status_code == 200
        assert time.time() - start < 2


def test_old_unconfirmed_accounts_are_deleted():
    with TestClient(app) as c:
        for n in ("old", "asked", "new"):
            c.post("/api/auth/register", json=details(f"{n}@purge.com"))
        db.execute("UPDATE users SET created_at = 1 WHERE email IN ('old@purge.com', 'asked@purge.com')")
        db.execute("DELETE FROM email_tokens WHERE user_id = (SELECT id FROM users WHERE email = 'old@purge.com')")
        auth.purge_unconfirmed()
        assert {r["email"] for r in db.execute("SELECT email FROM users WHERE email LIKE '%@purge.com'")} == {"asked@purge.com", "new@purge.com"}
        assert c.post("/api/auth/register", json=details("old@purge.com")).status_code == 200


@pytest.mark.parametrize("by_admin", [False, True])
def test_retired_usernames(by_admin):
    with TestClient(app) as c:
        name = "Bob_Atlas" if by_admin else "Bob_Studio"
        email = f"{name.lower()}@example.com"
        signup(c, email, username=name)
        if by_admin:
            uid = db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()["id"]
            assert admin_client().delete(f"/api/admin/users/{uid}").status_code == 200
        else:
            assert c.post("/api/auth/delete-account", json={"password": PW}).status_code == 200
        assert db.execute("SELECT 1 FROM users WHERE email = ?", (email,)).fetchone() is None
        assert db.execute("SELECT 1 FROM retired_usernames WHERE name_hash = ?", (sha(auth.looks(name)),)).fetchone()
        for spelling in (name, name.upper(), name.replace("Bob_", "B0b-")):
            assert c.post("/api/auth/register", json=details(email, username=spelling)).status_code == 409
        # The email can be used again. First-time username selection must check the same reservations.
        signup(c, email, username=name + "2")
        db.execute("UPDATE users SET username = NULL WHERE email = ?", (email,))
        assert c.post("/api/auth/username", json={"username": name}).status_code == 409
        assert c.post("/api/auth/username", json={"username": name + "3"}).status_code == 200


def test_admin_deleting_unconfirmed_signup_releases_name():
    with TestClient(app) as c:
        body = details("provisional@example.com", username="Provisional")
        assert c.post("/api/auth/register", json=body).status_code == 200
        uid = db.execute("SELECT id FROM users WHERE email = ?", (body["email"],)).fetchone()["id"]
        assert admin_client().delete(f"/api/admin/users/{uid}").status_code == 200
        assert c.post("/api/auth/register", json=body).status_code == 200


def test_reserved_usernames():
    for name in ("admin", "ADMIN", "4dm1n", "Admin_2", "ad-min", "the_admin", "administrator", "site-administrator", "shocky", "Sh0cky-Help",
                 "officiaI", "support", "mod", "mod-team", "site_staff", "0wner", "system", "Deleted-User", "heIp"):
        assert auth.is_reserved(name), name
    for name in ("badminton", "System-Shock", "stafford", "modest", "help-me", "shock", "lola", "12345", "guest", "sam"):
        assert not auth.is_reserved(name), name
    with TestClient(app) as c:
        for email in ("imp@example.com", "admin@example.com"):  # same answer, so it doesn't show who the admin is
            assert c.post("/api/auth/register", json=details(email, username="Admin")).status_code == 400
        assert c.post("/api/auth/register", json=details("imp@example.com", username="shocky")).status_code == 400


def test_lookalike_usernames():
    with TestClient(app) as c:
        for invalid in ("___", "---", "\u0430lice", "no spaces", "ab"):
            assert c.post("/api/auth/register", json=details("look@example.com", username=invalid)).status_code == 400
        signup(c, "look@example.com", username="Lisa_Bob")
        other = TestClient(app)
        for n in ("lisa_bob", "Iisa_bob", "1isa-b0b", "li5a_Bob"):
            assert other.post("/api/auth/register", json=details("look2@example.com", username=n)).status_code == 409, n
        assert c.post("/api/auth/username", json={"username": "lisa-bob"}).status_code == 403
        auth._hits.clear()
        # an unconfirmed sign-up can't hold a lookalike either, or both would exist once it confirms
        other.post("/api/auth/register", json=details("look2@example.com", username="z0rro"))
        other.post("/api/auth/register", json=details("look3@example.com", username="zorro"))
        assert db.execute("SELECT username FROM users WHERE email = 'look2@example.com'").fetchone()["username"] is None
        assert other.post("/api/auth/confirm", json={"token": link_token("confirm", "look2@example.com"), "password": PW}).status_code == 200
        assert other.post("/api/auth/username", json={"username": "Lisa_Bob"}).status_code == 409
        assert other.post("/api/auth/username", json={"username": "available"}).status_code == 200
        assert other.post("/api/auth/username", json={"username": "another"}).status_code == 403


def test_nicknames():
    for typed, shown in {
            "Jose\u0301": "José", "さくら": "さくら", "สวัสดี": "สวัสดี", "हिन्दी": "हिन्दी", "Kim \u2764\ufe0f": "Kim \u2764\ufe0f", "🦊": "🦊",
            "𝓪𝓭𝓶𝓲𝓷": "admin", "\uff20bob": "bob", "\u200b@bob": "bob", "a\u202eb\u2066c": "abc", "a \n\t b": "a b",
            "\u200b\u3164\u2800\U000e0041\ufe0f": "", "\u0301\u0301": "", "Z" + "\u0335" * 20 + "o": "Z\u0335\u0335o", "\ufdfa" * 32: None}.items():
        got = shares.clean_nickname(typed)
        assert len(got) <= 32 if shown is None else got == shown, (ascii(typed), ascii(got))


def test_one_ipv6_home_is_one_address():
    class Req:
        headers = {}
        def __init__(self, ip): self.client = type("C", (), {"host": ip})  # noqa: E704
    net = lambda ip: auth.client_net(Req(ip))  # noqa: E731
    assert net("2001:db8:1:200::1") == net("2001:db8:1:2ff:9::9") != net("2001:db8:1:300::1")
    assert [net("::ffff:1.2.3.4"), net("1.2.3.4"), net("testclient")] == ["1.2.3.4", "1.2.3.4", "testclient"]


def test_security_headers():
    with TestClient(app) as c:
        for path in ("/", "/login", "/s/x", "/terms", "/api/docs", "/api/state"):
            h = c.get(path).headers
            assert "frame-ancestors 'none'" in h["content-security-policy"] and h["x-content-type-options"] == "nosniff"
        csp, page = c.get("/").headers["content-security-policy"], c.get("/").text
        assert "'unsafe-inline'" not in csp.split("script-src")[1].split(";")[0]
        assert re.search(r"https://unpkg\.com/[^/]+/", page).group() in csp  # upgrade both together


def test_api_docs():
    with TestClient(app) as c:
        paths = c.get("/api/openapi.json").json()["paths"]
        assert "/api/shockers/{shocker_id}/{type}" in paths and "/api/control" in paths
        assert not any(p.startswith(("/api/auth", "/api/admin")) for p in paths)
        assert c.get("/api/docs").status_code == 200


def test_rate_limiter_survives_many_keys():
    auth._hits.update({f"k{i}": [0.0] for i in range(50_001)})
    assert auth.allow("new", 1, 60) and not auth.allow("new", 1, 60)
    assert len(auth._hits) < 100  # old keys were pruned


def test_x_real_ip_only_from_private_peer():
    with TestClient(app, client=("93.184.216.34", 1)) as c:  # public peer: header ignored, all 11 share one bucket
        codes = [c.post("/api/auth/login", headers={"X-Real-IP": f"1.1.1.{i}"},
                        json={"email": f"x{i}@example.com", "password": "x"}).status_code for i in range(11)]
        assert codes[-1] == 429
    auth._hits.clear()
    with TestClient(app, client=("10.0.0.2", 1)) as c:  # proxy on the LAN: header trusted
        codes = [c.post("/api/auth/login", headers={"X-Real-IP": f"1.1.1.{i}"},
                        json={"email": f"x{i}@example.com", "password": "x"}).status_code for i in range(11)]
        assert codes[-1] == 401


def test_live_api():
    with TestClient(app) as c:
        signup(c, "live@example.com")  # logged in as live@
        dev = c.post("/api/devices", json={"name": "esp"}).json()["id"]
        c.post("/api/shockers", json={"device_id": dev, "name": "left leg", "rf_id": 7})
        sid = c.get("/api/state").json()["shockers"][0]["id"]
        full = make_key(c, name="bot", scopes=["read", "control"], types=["vibrate", "beep"], max_intensity=50)
        quiet = make_key(c, name="quiet", scopes=["control"])
        dtoken = c.post(f"/api/devices/{dev}/token").json()["token"]

        def until(ws, kind):
            while (m := ws.receive_json()).get("event") != kind:
                pass
            return m

        with c.websocket_connect("/ws/api", headers={"Authorization": "Bearer " + full}) as api:
            assert api.receive_json() == {"event": "hello", "username": "live-example-com", "listening": True,
                                          "scopes": ["read", "control"],
                                          "shockers": [{"id": sid, "name": "left leg", "device_id": dev, "online": False}],
                                          "limits": {"types": ["beep", "vibrate"], "max_intensity": 50, "max_duration_ms": 30000}}
            with c.websocket_connect("/ws/device", headers={"Authorization": "Bearer " + dtoken}) as esp:
                assert "ping" in esp.receive_json()
                assert until(api, "device") == {"event": "device", "id": dev, "name": "esp", "online": True}

                api.send_json({"id": 1, "shocker_id": sid, "type": "vibrate", "intensity": 40, "duration_ms": 800})
                got = [api.receive_json(), api.receive_json()]  # the reply and the event, in either order
                assert {"id": 1, "ok": True} in got
                event = next(m for m in got if m.get("event") == "command")
                assert event["via"] == "api" and event["label"] == "bot" and event["intensity"] == 40 and event["shocker_id"] == sid
                assert esp.receive_json() == {"rf_id": 7, "type": 2, "intensity": 40, "duration_ms": 800}

                # the key's limits and validation apply; errors echo the id
                api.send_json({"id": 2, "shocker_id": sid, "type": "shock", "intensity": 10})
                assert api.receive_json() == {"id": 2, "error": "Shock not allowed", "status": 403}
                api.send_json({"id": 3, "shocker_id": sid, "type": "vibrate", "intensity": 120})
                assert api.receive_json()["status"] == 422
                api.send_text("not json")
                assert api.receive_json()["status"] == 400

                # a share-link use from someone else shows up live, with the nickname
                share = c.post("/api/shares", json={"name": "pal", "shocker_ids": [sid], "types": ["beep"],
                                                    "max_intensity": 0, "max_duration_ms": 1000}).json()["token"]
                TestClient(app).post(f"/api/s/{share}/control", json={"shocker_id": sid, "type": "beep", "nickname": "Kim"})
                esp.receive_json()
                e = until(api, "command")
                assert (e["via"], e["label"], e["who"], e["type"]) == ("share", "pal", "Kim", "beep")
            assert until(api, "device")["online"] is False
            # the server dropping the device (here: a new token) is an event too, and clears what it reported
            with c.websocket_connect("/ws/device", headers=bearer(dtoken)) as esp:
                esp.receive_json()
                assert until(api, "device")["online"] is True
                link.info[dev] = {"fw": "x"}
                c.post(f"/api/devices/{dev}/token")
                with pytest.raises(WebSocketDisconnect):
                    esp.receive_json()
            assert until(api, "device")["online"] is False and dev not in link.info

        # first-message auth (from a client without the site's cookie); a control-only key gets no events
        anon = TestClient(app)
        with anon.websocket_connect("/ws/api") as api:
            api.send_json({"auth": quiet})
            assert api.receive_json()["listening"] is False

        # hello only lists what the key may control, and nothing for a read-only key
        c.post("/api/shockers", json={"device_id": dev, "name": "cuff"})
        one_shocker = make_key(c, name="one", scopes=["control"], shocker_ids=[sid])
        reader = make_key(c, name="reader", scopes=["read"])
        with anon.websocket_connect("/ws/api", headers={"Authorization": "Bearer " + one_shocker}) as api:
            assert [s["id"] for s in api.receive_json()["shockers"]] == [sid]
        with anon.websocket_connect("/ws/api", headers={"Authorization": "Bearer " + reader}) as api:
            assert "shockers" not in api.receive_json()

        # a bad key is refused
        with anon.websocket_connect("/ws/api") as api:
            api.send_json({"auth": "ss_nope"})
            assert api.receive_json()["status"] == 401
            with pytest.raises(WebSocketDisconnect):
                api.receive_json()

        # the site's own session works; another site's page can't use it
        with c.websocket_connect("/ws/api") as api:
            assert api.receive_json()["event"] == "hello"
        with c.websocket_connect("/ws/api", headers={"Origin": "https://evil.example"}) as api:
            api.send_text("hi")
            assert api.receive_json()["status"] == 401

        # deleting the key cuts the socket off at its next message
        with c.websocket_connect("/ws/api", headers={"Authorization": "Bearer " + full}) as api:
            api.receive_json()
            kid = next(k["id"] for k in c.get("/api/auth/keys").json() if k["name"] == "bot")
            c.delete(f"/api/auth/keys/{kid}")
            api.send_json({"shocker_id": sid, "type": "stop"})
            with pytest.raises(WebSocketDisconnect):
                api.receive_json()


def admin_client() -> TestClient:
    """A logged-in admin session, whether or not another test already made the account."""
    uid = db.execute("INSERT INTO users (email, pw_hash, confirmed, created_at) VALUES ('admin@example.com', '', 1, 0) "
                     "ON CONFLICT (email) DO UPDATE SET confirmed = 1 RETURNING id").fetchone()["id"]
    db.execute("INSERT OR REPLACE INTO sessions (token_hash, expires_at, user_id) VALUES (?, 9e9, ?)", (sha("admin-session"), uid))
    return TestClient(app, cookies={"session": "admin-session"})


def test_admin_cannot_see_other_users_shocks():
    with TestClient(app) as c:
        owner = bearer(signup(c, "private@example.com"))
        dev = c.post("/api/devices", json={"name": "esp"}, headers=owner).json()["id"]
        c.post("/api/shockers", json={"device_id": dev, "name": "private shocker"}, headers=owner)
        sid = c.get("/api/state", headers=owner).json()["shockers"][0]["id"]
        token = c.post(f"/api/devices/{dev}/token", headers=owner).json()["token"]
        with c.websocket_connect("/ws/device", headers={"Authorization": "Bearer " + token}):
            assert c.post(f"/api/shockers/{sid}/beep", headers=owner).status_code == 200
        assert len(c.get("/api/logs", headers=owner).json()) == 1

        admin = admin_client()
        listed = next(u for u in admin.get("/api/admin/users").json() if u["email"] == "private@example.com")
        assert set(listed) == {"id", "username", "email", "confirmed", "disabled", "created_at", "devices"}
        assert "private shocker" not in admin.get("/api/state").text + admin.get("/api/logs").text
        assert admin.get(f"/api/devices/{dev}/logs").status_code == 404
        assert admin.post(f"/api/shockers/{sid}/beep").status_code == 404


def test_invite_while_signups_closed(monkeypatch):
    monkeypatch.setattr(config, "REGISTRATION_OPEN", False)

    def register(email, invite="", **kw):
        return c.post("/api/auth/register", json=details(email, invite=invite, **kw)).status_code

    def confirm(email):
        return c.post("/api/auth/confirm", json={"token": link_token("confirm", email), "password": PW}).status_code

    with TestClient(app) as c:
        admin, guest = admin_client(), {"email": "guest@example.com"}
        assert c.post("/api/admin/invite", json=guest).status_code == 401
        url = admin.post("/api/admin/invite", json=guest).json()["url"]
        token = link_token("register", "guest@example.com")
        assert url.endswith("/register#" + token)
        mails = len(sent)
        assert admin.post("/api/admin/invite", json=guest).status_code == 429  # double click: no second email
        assert len(sent) == mails
        assert [i["sent_to"] for i in admin.get("/api/admin/invites").json()] == ["guest@example.com"]

        assert [register("typo@example.com"), register("typo@example.com", "wrong")] == [403, 403]
        # a typo in the email wastes neither the invite nor the username, and they can use any email they like
        assert register("typo@example.com", token, username="guest") == 200
        assert register("other@example.com", token, username="Guest") == 200
        assert confirm("other@example.com") == 200
        me = c.get("/api/auth/me").json()
        assert (me["email"], me["username"]) == ("other@example.com", "Guest")
        assert c.post("/api/admin/invite", json={}).status_code == 403  # a normal user can't invite
        assert admin.get("/api/admin/invites").json() == []

        # one invite, one account: not through the confirm link, a password reset or a new sign-up
        auth._hits.clear()
        assert confirm("typo@example.com") == 403
        c.post("/api/auth/forgot", json={"email": "typo@example.com"})
        assert c.post("/api/auth/reset", json={"token": link_token("reset", "typo@example.com"), "password": PW}).status_code == 403
        assert register("third@example.com", token) == 403

        # without an email the link is only shown; cancelling it stops it
        mails = len(sent)
        token = admin.post("/api/admin/invite", json={}).json()["url"].split("#")[1]
        assert len(sent) == mails
        assert register("third@example.com", token, username="guest") == 409  # taken
        admin.delete(f"/api/admin/invites/{admin.get('/api/admin/invites').json()[0]['id']}")
        assert register("third@example.com", token) == 403

        auth._hits.clear()
        assert admin.post("/api/admin/invite", json={"email": "other@example.com"}).status_code == 409
        codes = [admin.post("/api/admin/invite", json={"email": f"g{i}@example.com"}).status_code for i in range(20)]
        assert codes == [200] * 19 + [429]


def test_deleting_an_account_leaves_nothing_behind():
    with TestClient(app) as c:
        owner, leaver = TestClient(app), TestClient(app)
        signup(owner, "stays@example.com")
        signup(leaver, "leaves@example.com", username="leaver")
        dev = leaver.post("/api/devices", json={"name": "esp"}).json()["id"]
        link.logs[dev].append({"at": 0, "line": "Wi-Fi name"})
        uid = db.execute("SELECT id FROM users WHERE email = 'stays@example.com'").fetchone()["id"]
        add = ("INSERT INTO logs (at, shocker, type, intensity, duration_ms, via, label, who, user_id) "
               "VALUES (?, 's', 'beep', 0, 300, 'share', 'l', ?, ?)")
        db.execute(add, (time.time(), "@leaver", uid))
        db.execute(add, (time.time() - 31 * 86400, "old", uid))
        db.execute(add, (time.time() - 29 * 86400, "recent", uid))
        devices.purge_logs()
        assert leaver.post("/api/auth/delete-account", json={"password": PW}).status_code == 200
        assert [e["who"] for e in owner.get("/api/logs").json()] == ["recent", "Deleted user"]
        assert dev not in link.logs
        assert c.get("/terms").status_code == 200


def test_two_factor_login(monkeypatch):
    # RFC 6238 test vectors (last 6 digits)
    rfc = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    assert [auth.totp_code(rfc, t // 30) for t in (59, 1111111109, 20000000000)] == ["287082", "081804", "353130"]

    clock = [time.time()]
    monkeypatch.setattr(auth.time, "time", lambda: clock[0])
    with TestClient(app) as c:
        signup(c, "2fa@example.com")
        other = TestClient(app)
        creds = {"email": "2fa@example.com", "password": PW}
        assert other.post("/api/auth/login", json=creds).json() == {"ok": True}

        assert c.post("/api/auth/totp/setup", json={"password": "wrong"}).status_code == 403
        r = c.post("/api/auth/totp/setup", json={"password": PW}).json()
        assert r["qr"].startswith("data:image/svg+xml")
        now = lambda: auth.totp_code(r["secret"], int(clock[0] // 30))  # noqa: E731
        bad = "000000" if now() != "000000" else "111111"
        assert other.post("/api/auth/login", json=creds).json() == {"ok": True}  # not on until a code is entered
        assert c.post("/api/auth/totp/enable", json={"code": bad}).status_code == 403
        recovery = c.post("/api/auth/totp/enable", json={"code": now()}).json()["recovery_codes"]
        assert len(recovery) == 8 and c.get("/api/auth/me").json()["totp"] is True
        assert other.get("/api/auth/me").status_code == 401  # logged out everywhere else
        assert c.post("/api/auth/totp/setup", json={"password": PW}).status_code == 409  # can't swap the key while it's on

        def login(code=""):
            auth._hits.clear()
            other.cookies.clear()
            r = other.post("/api/auth/login", json=creds)
            if code:
                r = other.post("/api/auth/login/code", json={"token": r.json()["totp"], "code": code})
            return r.status_code, other.get("/api/auth/me").status_code
        assert login() == (200, 401)  # right password, no code: asked for one, not logged in
        assert login(now()) == (403, 401)  # the code that turned it on is used up
        clock[0] += 60
        assert login(bad if bad != now() else "222222") == (403, 401)
        assert login(now()[:3] + " " + now()[3:]) == (200, 200)
        assert login(now()) == (403, 401)  # each code works once
        assert login(recovery[0].upper()) == (200, 200)
        assert login(recovery[0]) == (403, 401)

        # second step: a typo doesn't end it, it works once, and it runs out
        other.cookies.clear()
        auth._hits.clear()
        start = lambda: other.post("/api/auth/login", json=creds).json()["totp"]  # noqa: E731
        step = lambda token, code: other.post("/api/auth/login/code", json={"token": token, "code": code}).status_code  # noqa: E731
        token = start()
        assert [step("nope", recovery[3]), step(token, ""), step(token, recovery[3]), step(token, recovery[4])] == [401, 403, 200, 401]
        token = start()
        clock[0] += 601
        assert step(token, recovery[4]) == 401
        waiting = start()

        # a reset link alone doesn't get around it, and asking for the code doesn't burn the link
        other.cookies.clear()
        other.post("/api/auth/forgot", json={"email": "2fa@example.com"})
        reset = {"token": link_token("reset", "2fa@example.com"), "password": "a whole new password"}
        assert other.post("/api/auth/reset", json=reset).json() == {"ok": False, "totp": True}
        assert other.post("/api/auth/reset", json={**reset, "code": recovery[0]}).status_code == 403
        assert other.get("/api/auth/me").status_code == 401
        assert other.post("/api/auth/reset", json={**reset, "code": recovery[1]}).json() == {"ok": True}
        assert step(waiting, recovery[4]) == 401  # a login started with the old password is over

        # guessing is rate limited, even with the right code at the end
        auth._hits.clear()
        off = {"password": "a whole new password", "code": recovery[0]}
        assert other.post("/api/auth/totp/disable", json=off).status_code == 403
        for _ in range(9):
            other.post("/api/auth/totp/disable", json=off)
        assert other.post("/api/auth/totp/disable", json={**off, "code": recovery[2]}).status_code == 429
        auth._hits.clear()
        assert other.post("/api/auth/totp/disable", json={**off, "code": recovery[2]}).status_code == 200
        creds["password"] = "a whole new password"
        assert login() == (200, 200)


def test_nothing_runs_in_threads():
    """db.py's one connection isn't safe across threads: a plain `def` endpoint or dependency mixes up logins."""
    def calls(dep):
        yield dep.call
        for d in dep.dependencies:
            yield from calls(d)
    found = {f for m in (admin, auth, devices, link, live, shares, totp) for r in m.router.routes for f in calls(r.dependant)}
    assert auth.current_user in found
    assert not [f for f in found if not (inspect.iscoroutinefunction(f) or inspect.iscoroutinefunction(type(f).__call__))]


def test_command_limits(monkeypatch):
    monkeypatch.setattr(config, "MAX_COMMANDS", (2, 60))
    monkeypatch.setattr(config, "MAX_SHARE_COMMANDS", ((9, 10), (2, 60)))
    monkeypatch.setattr(config, "MAX_LISTENERS", 1)
    with TestClient(app) as c:
        key = signup(c, "busy@example.com")
        device = c.post("/api/devices", json={"name": "d"}).json()["id"]
        c.post("/api/shockers", json={"device_id": device, "name": "s"})
        sid = c.get("/api/state").json()["shockers"][0]["id"]
        share = c.post("/api/shares", json={"name": "l", "shocker_ids": [sid], "types": ["beep"], "max_intensity": 0,
                                            "max_duration_ms": 1000}).json()["token"]
        token = c.post(f"/api/devices/{device}/token").json()["token"]
        with c.websocket_connect("/ws/device", headers=bearer(token)):
            for url in (f"/api/s/{share}/control", "/api/control"):  # the link's visitors don't use up the owner's allowance
                def press(type_):
                    return c.post(url, json={"shocker_id": sid, "type": type_}).status_code
                assert [press("stop") for _ in range(3)] == [200] * 3  # stops don't count
                assert [press("beep") for _ in range(3)] == [200, 200, 429]
                assert press("stop") == 200  # and always get through

            with c.websocket_connect("/ws/api", headers=bearer(key)) as api:
                assert api.receive_json()["event"] == "hello"
                api.send_json({"shocker_id": sid, "type": "beep"})  # same allowance as over HTTP
                assert api.receive_json()["status"] == 429
                with c.websocket_connect("/ws/api", headers=bearer(key)) as extra:
                    assert extra.receive_json()["status"] == 429
            with c.websocket_connect("/ws/api", headers=bearer(key)) as api:  # closing one frees its place
                assert api.receive_json()["event"] == "hello"


def test_local_control():
    with TestClient(app) as c:
        signup(c, "local@example.com")
        dev = c.post("/api/devices", json={"name": "esp"}).json()["id"]
        for rf in (7, 8):
            c.post("/api/shockers", json={"device_id": dev, "name": f"rf{rf}", "rf_id": rf})
        sid = c.get("/api/state").json()["shockers"][0]["id"]
        key = make_key(c, name="osc", scopes=["read", "control"], shocker_ids=[sid], types=["shock"], max_intensity=30, max_duration_ms=2000)
        other = make_key(c, name="other", scopes=["read"])
        ids = {k["name"]: k["id"] for k in c.get("/api/auth/keys").json()}
        dtoken = c.post(f"/api/devices/{dev}/token").json()["token"]

        def tickets(api):
            api.send_json({"local": True})
            return api.receive_json()

        with c.websocket_connect("/ws/api", headers=bearer(key)) as api:
            api.receive_json()
            assert tickets(api)["devices"] == [{"id": dev, "latency_ms": None, "ip": None, "tickets": []}]
            with c.websocket_connect("/ws/device", headers=bearer(dtoken)) as esp:
                esp.receive_json()  # ping
                assert api.receive_json()["event"] == "device"
                board = {"fw": "0.1.10", "chip": "ESP32", "pin": 4, "pins": [4]}
                esp.send_json({"info": {**board, "ip": "8.8.8.8"}})  # not a local address: ignored
                esp.send_json({"info": {**board, "ip": "192.168.1.9"}})
                secret = bytes(esp.receive_json()["local_key"])
                d = tickets(api)["devices"][0]
                [t] = d["tickets"]  # only the key's own shocker, with the key's limits signed in
                assert d["ip"] == "192.168.1.9" and t["shocker_id"] == sid
                assert struct.unpack(">IIHHBB", bytes(t["ticket"])) == (ids["osc"], sid, 7, 2000, 30, 0b10)
                assert bytes(t["key"]) == hmac.digest(secret, bytes(t["ticket"]), "sha256")
                with c.websocket_connect("/ws/api", headers=bearer(other)) as reader:
                    reader.receive_json()
                    assert tickets(reader)["status"] == 403
                with c.websocket_connect("/ws/api") as site:  # a browser can't use tickets
                    site.receive_json()
                    assert all(d["tickets"] == [] for d in tickets(site)["devices"])

                # what the device ran locally is logged and sent to live clients; nonsense isn't
                for ran in ([ids["osc"], 999999, 1, 20, 500], [ids["osc"], sid, 9, 20, 500], [1], [ids["osc"], sid, 1, 20, 500]):
                    esp.send_json({"ran": ran})
                e = api.receive_json()
                assert (e["event"], e["shocker_id"], e["type"], e["intensity"], e["duration_ms"], e["via"], e["label"]) == (
                    "command", sid, "shock", 20, 500, "api", "osc")
                assert len(c.get("/api/logs").json()) == 1

                # taking any key away cancels all tickets
                c.delete(f"/api/auth/keys/{ids['other']}")
                assert bytes(esp.receive_json()["local_key"]) != secret
                assert tickets(api)["devices"][0]["tickets"][0]["key"] != t["key"]
            assert api.receive_json()["online"] is False
            assert tickets(api)["devices"][0]["tickets"] == []


def test_version():
    with TestClient(app) as c:
        assert c.get("/api/version").json() == {"version": config.VERSION}
