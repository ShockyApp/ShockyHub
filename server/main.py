"""App assembly: routers, static files and page routes."""
import asyncio
import base64
import hashlib
import re
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from . import admin, auth, config, devices, link, live, shares, totp

STATIC = Path(__file__).parent / "static"


@asynccontextmanager
async def lifespan(app):
    async def purge():
        while True:
            devices.purge_logs()
            auth.purge_invites()
            auth.purge_unconfirmed()
            await asyncio.sleep(3600)
    task = asyncio.create_task(purge())
    yield
    task.cancel()


app = FastAPI(
    lifespan=lifespan,
    title="Shocky API", version="1", docs_url="/api/docs", redoc_url=None, openapi_url="/api/openapi.json",
    description="Make an API key under **API** on the website, then click **Authorize** and paste it. "
                "Keys can only do what their permissions (read, control) and limits allow; "
                "`stop` is always allowed.\n\n**Live API:** `wss://<this host>/ws/api` (WebSocket, not listed below). "
                "Authenticate with the Bearer header or `{\"auth\": \"<key>\"}` as the first message, send `/api/control` bodies "
                "(optional `id` is echoed), and with `read` receive `command` and `device` events live. Full guide: https://wiki.shocky.app/API")
for module in (devices, shares, link, live):
    app.include_router(module.router)
for module in (auth, totp, admin):  # browser-only, keep them out of the API docs
    app.include_router(module.router, include_in_schema=False)
app.mount("/static", StaticFiles(directory=STATIC), name="static")


# Pages' inline scripts are allowed by hash, read once at startup: restart the server after editing one.
# read_text turns CRLF into LF, like browsers do before hashing.
INLINE = " ".join(sorted({f"'sha256-{base64.b64encode(hashlib.sha256(js.encode()).digest()).decode()}'"
                          for f in STATIC.glob("*.html") for js in re.findall(r"<script>(.*?)</script>", f.read_text("utf-8"), re.S)}))
# The unpkg path must match the version in app.html. connect-src: the flasher downloads firmware from fw.shocky.app
CSP = ("default-src 'self'; connect-src 'self' https://fw.shocky.app; script-src {}; style-src 'self' 'unsafe-inline'{}; img-src 'self' data:{}; "
       "frame-src https://challenges.cloudflare.com; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
PAGE_CSP = CSP.format(f"'self' {INLINE} https://unpkg.com/esp-web-tools@10.5.2/ https://challenges.cloudflare.com", "", "")
DOCS_CSP = CSP.format("'self' 'unsafe-inline' https://cdn.jsdelivr.net", " https://cdn.jsdelivr.net", " https://fastapi.tiangolo.com")


@app.middleware("http")
async def headers(request, call_next):
    response = await call_next(request)
    response.headers.setdefault("Cache-Control", "no-cache")  # always revalidate (cheap 304), so a redeploy never leaves stale ui.js
    response.headers["Content-Security-Policy"] = DOCS_CSP if request.url.path == "/api/docs" else PAGE_CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"  # share-link tokens are in the URL path
    if config.SECURE_COOKIES:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


def page(name: str):
    async def handler():
        return FileResponse(STATIC / name)
    return handler


@app.get("/api/version", include_in_schema=False)
async def version():
    return {"version": config.VERSION}


app.get("/")(page("app.html"))
for path in ("/login", "/register", "/forgot", "/confirm", "/reset"):
    app.get(path)(page("auth.html"))
app.get("/terms")(page("terms.html"))
app.get("/s/{token}")(page("share.html"))
