"""App assembly: routers, static files and page routes."""
import asyncio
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
            await asyncio.sleep(3600)
    task = asyncio.create_task(purge())
    yield
    task.cancel()


app = FastAPI(
    lifespan=lifespan,
    title="Shocky API", version="1", docs_url="/api/docs", redoc_url=None, openapi_url="/api/openapi.json",
    description="Make an API key under **API** on the website, then click **Authorize** and paste it. "
                "Keys can only do what their permissions (read, control, manage) and limits allow; "
                "`stop` is always allowed.\n\n**Live API:** `wss://<this host>/ws/api` (WebSocket, not listed below). "
                "Authenticate with the Bearer header or `{\"auth\": \"<key>\"}` as the first message, send `/api/control` bodies "
                "(optional `id` is echoed), and with `read` receive `command` and `device` events live. See the README.")
for module in (devices, shares, link, live):
    app.include_router(module.router)
for module in (auth, totp, admin):  # browser-only, keep them out of the API docs
    app.include_router(module.router, include_in_schema=False)
app.mount("/static", StaticFiles(directory=STATIC), name="static")
if config.FIRMWARE_DIR.is_dir():
    app.mount("/firmware", StaticFiles(directory=config.FIRMWARE_DIR), name="firmware")


@app.middleware("http")
async def revalidate(request, call_next):
    response = await call_next(request)
    response.headers.setdefault("Cache-Control", "no-cache")  # always revalidate (cheap 304), so a redeploy never leaves stale ui.js
    return response


def page(name: str):
    async def handler():
        return FileResponse(STATIC / name)
    return handler


app.get("/")(page("app.html"))
for path in ("/login", "/register", "/forgot", "/confirm", "/reset"):
    app.get(path)(page("auth.html"))
app.get("/terms")(page("terms.html"))
app.get("/s/{token}")(page("share.html"))
