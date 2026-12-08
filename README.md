# Shocky

A small self-hosted shocker server. It is one Python container plus generic ESP32 firmware, and it drives CaiXianlin 433 MHz shockers. Anyone can sign up, add their own ESP32s and shockers, and hand out limited share links.

```
browser / API ──HTTPS──> Cloudflare ──> nginx ──> Shocky (Docker, :8000) <──wss── ESP32 ──433 MHz──> shockers
                                                 ShockyHub OSC on the same network ──UDP──┘
```

## Screenshots

![Shocker controls](docs/shockers.png)

<details>
<summary>More: a share link on a phone, share links, the log and devices</summary>

<img src="docs/share.png" alt="A share link opened on a phone, with its limits hatched on the sliders" width="360">

![Share links](docs/shares.png)
![Log of every command](docs/logs.png)
![Devices](docs/devices.png)

</details>

## Server

```sh
cp .env.example .env   # then fill it in, see the comments
docker compose up -d --build
```

The SQLite database is stored in `./data`.

Settings, all in `.env`:
- `BASE_URL`: the public address. Emailed links use it.
- `REGISTRATION_OPEN`: set it to `false` to stop new sign-ups. The admin can still make invite links in the **Users** list. Each one opens the sign-up page and works for one account, for 7 days.
- `ADMIN_EMAIL`: the account with this email gets the **Users** list, where it can invite people and disable or delete accounts.
- `CONTACT`: your name and email for the public terms and privacy page at `/terms`. Read that page and edit `server/static/terms.html` to fit your server.
- `TURNSTILE_SITE_KEY` and `TURNSTILE_SECRET`: Cloudflare Turnstile keys for the sign-up, login and forgot-password forms. `.env.example` has Cloudflare's always-pass test keys.
- `SMTP_*`: outgoing mail for confirmation and reset emails. Without `SMTP_HOST`, emails are printed to the container log instead, which is handy for development.

Put a reverse proxy in front with HTTPS. There's an nginx example in [nginx.example.conf](nginx.example.conf). It must pass `X-Real-IP`, because the login rate limits are per client IP. The server only believes that header from a private or loopback address (your proxy), so keep the proxy on the LAN or the same host.
The server sends its own security headers, including a Content-Security-Policy that only runs known scripts. Leave Cloudflare's Rocket Loader off, because it rewrites scripts. Restart the server after editing a script inside an HTML page.

Local dev:

```sh
uv run uvicorn server.main:app --reload
```

Tests: `uv run pytest`.

Code layout:
- `server/main.py` assembles the app.
- `totp.py` turns two-factor login on and off.
- `auth.py` handles accounts, sessions, Turnstile and email links.
- `devices.py` covers devices, shockers and control.
- `shares.py` handles share links.
- `admin.py` is the users list and invites.
- `link.py` holds the ESP32 WebSocket connections.
- `static/` has the pages: `app.html`, `auth.html`, `share.html`, `setup.js`, `ui.js` and `ui.css`.
- `logo/make_logo.py` generates `server/static/logo.svg`, the logo and favicon. Change its numbers and run `uv run python logo/make_logo.py`.

## Accounts

1. Sign up with a username, an email and a password of at least 10 characters. The username is the only name other users see; your email stays private, except to the admin. You can change the username under **Account**, once every 90 days. Names that sound like the people running the site, such as `admin` or `shocky-support`, are reserved for the admin, who can switch to one there.
2. Confirm your email with the link we send, and enter your password on that page. The link works for 24 hours. A sign-up that isn't confirmed is deleted after about a week.
3. Use **Forgot password** if you need to reset. Reset links work for 1 hour and log you out everywhere. Your API keys and share links keep working, so delete any you don't trust.
4. Optional: turn on **two-factor login** under **Account**. Logging in and resetting your password then need a code from an authenticator app, or one of 8 single-use recovery codes. API keys don't need one.

If someone loses both their phone and their recovery codes, check it's really them, then turn it off on the server:

```sh
docker compose exec shocky python -c "import sqlite3; c = sqlite3.connect('/data/shock.db'); c.execute('UPDATE users SET totp_secret = NULL, totp_last = NULL, recovery_codes = NULL WHERE email = ?', ('them@example.com',)); c.commit()"
```

Everything you add belongs to your account only. Each account can have up to 10 devices, 30 shockers, 50 share links and 20 API keys.

You can delete your account under **Account**.

## ESP32

Hardware we use:
- **ESP32:** [ESP32 DevKit (CP2102)](https://www.aliexpress.com/item/1005013186436956.html). Any ESP32, ESP32-S2, ESP32-S3 or ESP32-C3 board works, for example an S2 Mini, a C3 SuperMini or an S3 DevKitC. The flasher detects the chip and installs the matching build. On S2, S3 and C3 boards, use the port wired straight to the chip (on boards with two USB ports it is usually labelled USB, not UART). On an S2, pick the port again after flashing, because it shows up as a new device. Not supported: the ESP8266, which has no RMT peripheral, and the ESP32-C6, which needs a newer Arduino core.
- **433 MHz transmitter:** [this ASK module](https://www.aliexpress.com/item/1005008139958567.html). Other 433 MHz ASK transmitters should work too, such as the FS1000A or, better, an STX882 / H34A.
- **Shockers:** [CaiXianlin 433 MHz shockers](https://www.aliexpress.com/item/1005005133046985.html).

Wire the transmitter like this:
- VCC to 5V (or 3.3V)
- GND to GND
- DATA to a free GPIO (4 by default)

Solder a 17 cm wire to ANT as the antenna. It makes a big difference to range.

Everyone uses the same firmware, and it's set up from the browser (Chrome or Edge on a computer):
1. Under **Devices**, choose **Add device**. The setup steps open.
2. **Flash firmware:** plug the ESP32 in by USB, pick its port and click Install. Leave **Erase device** unticked to keep the settings of a board that's already set up.
3. **Connect:** when flashing finishes, the page connects by itself, reads the board's info and scans for Wi-Fi. If it doesn't, or you skipped flashing, click **Connect to ESP32**.
4. Pick your network (2.4 GHz only), enter its password and choose the TX pin.
5. **Save to ESP32:** this writes Wi-Fi, the pin, the server address and a fresh device token, then waits until the device comes online.

You can run setup again at any time, for example to change networks. Each run makes a new device token, so the old one stops working.

### Setup hotspot (no USB needed)

A flashed device that isn't set up yet opens an open Wi-Fi hotspot called `Shocky-XXXX` (`ShockyHub-XXXX` if it was flashed before the rename). To set it up from a phone:
1. On the device's card, open **Set up over Wi-Fi hotspot** and click **Make pairing code**. You get a short code like `K7QM-2X9P`. It works once, for 30 minutes.
2. Join the hotspot. The setup page opens by itself, or go to `10.1.1.1`.
3. Pick your Wi-Fi and enter its password. Enter the server address shown on the card (any Shocky server works), the pairing code and the TX pin, then save.

The device restarts, joins your Wi-Fi and sends the pairing code to the server (`POST /api/pair`). In return it gets its device token and hotspot password. If something goes wrong, such as a wrong Wi-Fi password, an unreachable server or an expired code, the hotspot comes back and its page says what went wrong.

For the **Server** field, a plain name like `shocks.example.com` means HTTPS on port 443. Use `http://192.168.1.5:8000` for a server on your LAN without TLS.

If a device that's already set up can't reach its Wi-Fi for 5 minutes, it opens the same hotspot. This time it's protected with the hotspot password shown on the device's card. Use it to switch to another network. You can leave the pairing code empty to keep the current pairing. While the hotspot is up, the device tries its saved Wi-Fi every minute. It skips a try while a phone is connected to the hotspot, so you aren't kicked off mid-setup. Once the Wi-Fi is back, the hotspot turns off.

The Devices page refreshes each device's status every 5 seconds. With firmware 5 or newer, it also shows latency: the round-trip time of a ping the server sends every 10 seconds.

With firmware 6 or newer, each device card also has:
- **TX pin:** a dropdown with the safe pins for that chip. A change takes effect right away, without a restart. With firmware 9 or newer, **I know what I'm doing** adds every other output pin except the flash chip's. Those can stop the ESP32 starting or cut off USB. The same switch is in USB setup and on the hotspot page.
- **Log:** the device's log, the same lines it prints over USB, refreshed every 5 seconds. Lines from while it was offline (booting, joining Wi-Fi, pairing) arrive once it reconnects, up to the last 20. The server keeps the last 200 lines per device in memory, so a server restart clears them.

With firmware 10 or newer, apps on the same network can send commands straight to the ESP32. See [Local control](#local-control).

The fallback hotspot always needs that password, so nobody nearby can repoint your device while its Wi-Fi is down. A device set up with firmware older than version 4 has no hotspot password yet. Set it up once more, over USB or the hotspot, to turn the fallback on.

The ESP32 connects out to `wss://<your host>/ws/device` and checks the server's certificate against the roots in `firmware/src/roots.h`. Those are the roots Cloudflare's certificates chain to. **Server address** in setup lets you point it at a LAN address over plain `ws://` instead.

Without the browser, flash with PlatformIO:

```sh
cd firmware && uvx platformio run -e esp32 -t upload -t monitor   # or -e esp32s2 / esp32s3 / esp32c3
```

Then type these JSON lines into the serial monitor:
- `{"cmd":"info"}`
- `{"cmd":"scan"}`
- `{"cmd":"set","ssid":"..","pass":"..","host":"..","port":443,"tls":true,"token":"..","pin":4,"ap_pass":".."}`

Get a token and the hotspot password (`ap_pass`) with `POST /api/devices/{id}/token`.

## Shockers

To add one, give it a name under **Add shocker**. Leave RF ID blank and a random one is picked. Then pair it:
1. Hold the shocker's power button until it beeps (pairing mode).
2. Press **Beep** on its card in the UI.

The shocker now listens to that RF ID.

## API

Make a key under the **API** tab. The tab also shows ready-to-copy examples with your real shocker IDs, and links to the interactive reference at `/api/docs`, where you can paste a key and try every call.

Each key has a name and its own permissions:

| Permission | Allows |
|---|---|
| `read` | seeing devices, shockers and logs, and live events |
| `control` | sending commands, within the key's limits, and adding, setting up and removing devices and shockers |

Control limits work like a share link's: which shockers, which types, max intensity and max duration. `stop` is always allowed. Keys can't create, change or use share links, create other keys, change the account or use the admin pages, so a leaked key can't do more than it was given. Delete a key and it stops working right away. The key list shows when each one was last used.

The quickest call puts everything in the URL:

```sh
curl -X POST -H "Authorization: Bearer $KEY" "https://shocks.example.com/api/shockers/3/vibrate?intensity=40&duration_ms=1500"
curl -X POST -H "Authorization: Bearer $KEY" https://shocks.example.com/api/shockers/3/stop
```

Or send JSON to `/api/control`:

```sh
curl -X POST https://shocks.example.com/api/control   -H "Authorization: Bearer $KEY" -H "Content-Type: application/json"   -d '{"shocker_id": 3, "type": "vibrate", "intensity": 40, "duration_ms": 1500}'
```

- `type` is one of `shock`, `vibrate`, `beep` or `stop`.
- `intensity` is 0–100 (default 0). The shockers top out at 99, so 100 does the same as 99.
- `duration_ms` is 300–30000 (default 1000).
- Sending a new command to a shocker replaces the one it is currently running.
- Each account can send 100 commands per 10 seconds. Each share link can send 10 per 10 seconds and 100 per 10 minutes, all its visitors together. `stop` doesn't count and is never limited.

Errors: 401 bad key · 403 not allowed by the key's permissions or limits · 404 no such shocker · 422 a value out of range · 429 too many commands · 503 the ESP32 is offline. The body is `{"detail": "..."}` with the reason.

### Live API (WebSocket)

`wss://shocks.example.com/ws/api` keeps one connection open for sending commands and getting events as they happen.

Log in with an `Authorization: Bearer <key>` header, or send `{"auth": "<key>"}` as the first message if your client can't set headers. The server answers with `{"event": "hello", "username": ..., "scopes": [...], "listening": true}`. With the `control` permission it also has `shockers` (the ones this key may use, each with `id`, `name`, `device_id` and `online`) and `limits` (`types`, `max_intensity` and `max_duration_ms`).

Send the same JSON as `/api/control`, with an optional `id`. The reply echoes the `id` back:

```
→ {"id": 1, "shocker_id": 3, "type": "vibrate", "intensity": 40, "duration_ms": 1500}
← {"id": 1, "ok": true}
← {"id": 2, "error": "Shock not allowed", "status": 403}
```

With the `read` permission you also get events. A `command` event arrives for every command sent to your shockers, whether it came from the website, an API key or a share link, and includes the share link's nickname. A `device` event arrives when an ESP32 connects or drops:

```
← {"event": "command", "shocker_id": 3, "shocker": "Collar", "type": "shock", "intensity": 25, "duration_ms": 1000,
   "via": "share", "label": "Alex", "who": "Robin", "at": 1796551771.2}
← {"event": "device", "id": 1, "name": "Bedroom ESP32", "online": false}
```

Commands get the same permission, limit and logging checks as over HTTP. Deleting the key, disabling the account or logging out closes the connection. An account can have up to 20 connections receiving events. Quick test: `uvx websocat -H "Authorization: Bearer $KEY" wss://shocks.example.com/ws/api`.

### Local control

An app on the same network as an ESP32 with firmware 10 or newer can send it commands directly, over UDP port 47832. [ShockyHub OSC](https://github.com/ssamjh/ShockyHub-OSC) does this by itself.

Send `{"local": true}` on the live API with a key that has the `control` permission. The answer lists each device with its `latency_ms` (server to ESP32 and back), its local `ip`, and a ticket for each shocker the key may use:

```
← {"event": "local", "devices": [{"id": 1, "latency_ms": 45, "ip": "192.168.1.9",
   "tickets": [{"shocker_id": 3, "ticket": [14 bytes], "key": [32 bytes]}]}]}
```

- Every packet is signed with the ticket's `key`. The ticket holds the API key's limits, and the ESP32 enforces them.
- A command works once, within 2 seconds of being sent. That goes by the ESP32's own clock, which is in every reply, so the app's clock doesn't matter.
- Tickets stop working when the ESP32 loses the server, or when you delete an API key or a shocker. Ask again for new ones.
- The ESP32 reports local commands to the server, so they're in the log and the live events. It doesn't report a local `stop`, so send those to the server too.
- The limit of 100 commands per 10 seconds doesn't apply to local commands.

The packet format is in `firmware/src/main.cpp`.

All endpoints:

| Method | Path | Permission | Purpose |
|---|---|---|---|
| GET | `/api/state` | read | Your devices (with `online`, `latency_ms` and `hotspot_pass`), shockers (with IDs) and share links. A link's `token` is always null for API keys |
| GET | `/api/logs?limit=200` | read | Commands sent to your shockers, newest first: source (`web`, `api`, `share`), key or link name, and who (`@username` for an account, or a share-link nickname). Add `&via=share&label=<name>` for one source |
| POST | `/api/control` | control | Send a command (JSON body) |
| POST | `/api/shockers/{id}/{type}` | control | Send a command (`?intensity=&duration_ms=`) |
| POST / DELETE | `/api/devices`, `/api/devices/{id}` | control | Add or remove a device |
| POST | `/api/devices/{id}/token` | control | Make a new device token (the old one stops working) |
| POST | `/api/devices/{id}/pair-code` | control | Make a pairing code for the setup hotspot (single use, 30 minutes) |
| POST | `/api/pair` | none | Used by the device: trades `{"code"}` for its token and hotspot password |
| POST | `/api/devices/{id}/pin` | control | Move the live device's TX pin (`{"pin": 5}`, one of the pins it reports; add `"unsafe": true` for its `unsafe` pins) |
| GET | `/api/devices/{id}/logs` | read | The device's recent log lines (last 200, kept in memory) |
| POST / DELETE | `/api/shockers`, `/api/shockers/{id}` | control | Add or remove a shocker |

Share links (no auth, limits enforced by the server):

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/s/{token}` | Get the link's shockers and limits |
| POST | `/api/s/{token}/control` | Send a command. Takes the same body as `/api/control` |

## Share links

Each link has:
- a set of shockers
- the allowed types (shock, vibrate, beep)
- a max intensity
- a max duration per action
- an optional cooldown after each action ends, shared by everyone using the link
- an optional expiry
- who can use it: anyone with the link, anyone logged in, or one account by username

Usernames aren't suggested or checked, so links can't be used to find out who has an account. Check the spelling. The link stays with that person if they change their username. If nobody has the name yet, it goes to the first account with that name that opens the link.

**Stop** is always allowed. Pausing or revoking a link takes effect immediately. A paused link keeps its URL and settings, so you can unpause it later.

## Safety

- The firmware stops every shocker when it loses the server connection.
- Every command ends with 300 ms of "vibrate 0" so the collar stops.
- Duration is capped at 30 s on both the server and the firmware.
