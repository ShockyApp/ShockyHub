"""Two-factor login: TOTP codes (RFC 6238, what authenticator apps use) and single-use recovery codes."""
import base64
import json
import secrets
from urllib.parse import quote

import segno
from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field

from .auth import Password, browser_user, check_password, check_second_factor, limit, match_step, start_session
from .db import db, new_hotspot_pass, sha

router = APIRouter(prefix="/api/auth/totp")


class Code(BaseModel):
    code: str = Field(max_length=32)


class PasswordAndCode(Password, Code):
    pass


async def need_password(user: dict, password: str):
    limit(f"password:{user['id']}", 10, 900)
    if not await check_password(password, user["pw_hash"]):
        raise HTTPException(403, "Wrong password")


@router.post("/setup")
async def setup(body: Password, user: dict = Depends(browser_user)):
    """Make a secret for the authenticator app. Nothing changes until /enable proves the app works."""
    await need_password(user, body.password)
    secret = base64.b32encode(secrets.token_bytes(20)).decode()
    if not db.execute("UPDATE users SET totp_secret = ? WHERE id = ? AND totp_last IS NULL", (secret, user["id"])).rowcount:
        raise HTTPException(409, "Two-factor login is already on")
    uri = f"otpauth://totp/Shocky:{quote(user['email'])}?secret={secret}&issuer=Shocky"
    return {"secret": secret, "qr": segno.make(uri, error="m").svg_data_uri(scale=4, border=4, light="#fff")}


@router.post("/enable")
async def enable(body: Code, response: Response, user: dict = Depends(browser_user)):
    if user["totp_last"] is not None or not user["totp_secret"]:
        raise HTTPException(409, "Start the setup again")
    limit(f"totp:{user['id']}", 10, 900)
    step = match_step(user["totp_secret"], body.code)
    if step is None:
        raise HTTPException(403, "Wrong code. Check that your phone's clock is right")
    codes = [new_hotspot_pass() for _ in range(8)]
    db.execute("UPDATE users SET totp_last = ?, recovery_codes = ? WHERE id = ?", (step, json.dumps([sha(c) for c in codes]), user["id"]))
    db.execute("DELETE FROM sessions WHERE user_id = ?", (user["id"],))  # log out everywhere that got in without a code
    start_session(response, user["id"])
    return {"recovery_codes": [f"{c[:4]}-{c[4:8]}-{c[8:]}" for c in codes]}


@router.post("/disable")
async def disable(body: PasswordAndCode, user: dict = Depends(browser_user)):
    await need_password(user, body.password)
    check_second_factor(user["id"], body.code)
    db.execute("UPDATE users SET totp_secret = NULL, totp_last = NULL, recovery_codes = NULL WHERE id = ?", (user["id"],))
    return {"ok": True}
