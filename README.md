# ShockyHub

The Shocky server: one Python container that drives CaiXianlin 433 MHz shockers through ESP32s running [ShockyFirmware](https://github.com/ShockyApp/ShockyFirmware). Anyone can sign up, add their own ESP32s and shockers, and hand out limited share links.

**Hosting a server, setting up devices and shockers, and the API reference are in the [Shocky wiki](https://wiki.shocky.app/).**

## Development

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

## Releasing

1. Commit the changes to `main` and push.
2. Push a version tag: `git tag v0.1.3 && git push origin v0.1.3`.

The **Docker** workflow builds the image and pushes it to `ghcr.io/shockyapp/shockyhub` as `:0.1.3`, `:0.1` and `:latest`. A tag with a suffix, like `v0.2.0-beta`, gets only its own tag and doesn't move `:latest`. Pushes without a tag build nothing.

The tag is the version. `version` in `pyproject.toml` stays `"0"`, because nothing reads it.

After the first release, make the package public so the image can be pulled without logging in: ShockyApp's **Packages** → `shockyhub` → **Package settings** → **Change visibility**.

Firmware is released separately, from its own repo, and the flasher picks it up without a new Hub release.
