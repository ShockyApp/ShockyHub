"""Site admin (the account whose email is ADMIN_EMAIL): invite, list, disable and delete users."""
import secrets
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from . import config, mail
from .auth import admin_user, allow, clean_email, end_account, erase_account, limit
from .db import db, one, rows, sha

router = APIRouter(prefix="/api/admin")


class Disabled(BaseModel):
    disabled: bool


def other_user(user_id: int, me: dict):
    if user_id == me["id"]:
        raise HTTPException(400, "You can't do that to your own account")
    if not one("SELECT 1 FROM users WHERE id = ?", user_id):
        raise HTTPException(404, "No such user")


@router.get("/users")
async def users(me: dict = Depends(admin_user)):
    return rows("SELECT u.id, u.username, u.email, u.confirmed, u.disabled, u.created_at, "
                "(SELECT COUNT(*) FROM devices d WHERE d.user_id = u.id) AS devices "
                "FROM users u ORDER BY u.created_at DESC")


class Invite(BaseModel):
    email: str = Field("", max_length=254)  # where to send the link; empty = just show it


@router.post("/invite")
async def invite(body: Invite, me: dict = Depends(admin_user)):
    """A single-use link to the sign-up page that works while sign-ups are closed.
    One email per address per 10 minutes, 20 invites an hour in total."""
    limit("invite", 20, 3600)
    email = clean_email(body.email) if body.email.strip() else ""
    if email:
        if one("SELECT 1 FROM users WHERE email = ? AND confirmed = 1", email):
            raise HTTPException(409, "That email already has an account")
        if not allow(f"invite:{email}", 1, 600):
            raise HTTPException(429, "You just invited them. Wait 10 minutes before sending another")
    token = secrets.token_urlsafe(32)
    db.execute("INSERT INTO invites (token_hash, sent_to, expires_at) VALUES (?, ?, ?)", (sha(token), email, time.time() + 7 * 86400))
    url = f"{config.BASE_URL}/register#{token}"
    if email:
        await mail.send(email, "You're invited to Shocky",
                        f"Create your account here:\n\n{url}\n\n"
                        "The link works for one account, for 7 days. If you weren't expecting this, ignore this email.")
    return {"url": url}


@router.get("/invites")
async def invites(me: dict = Depends(admin_user)):
    return rows("SELECT id, sent_to, expires_at FROM invites WHERE expires_at > ? ORDER BY id DESC", time.time())


@router.delete("/invites/{invite_id}")
async def cancel_invite(invite_id: int, me: dict = Depends(admin_user)):
    db.execute("DELETE FROM invites WHERE id = ?", (invite_id,))
    return {"ok": True}


@router.post("/users/{user_id}")
async def set_disabled(user_id: int, body: Disabled, me: dict = Depends(admin_user)):
    other_user(user_id, me)
    db.execute("UPDATE users SET disabled = ? WHERE id = ?", (int(body.disabled), user_id))
    if body.disabled:
        await end_account(user_id)
    return {"ok": True}


@router.delete("/users/{user_id}")
async def delete_user(user_id: int, me: dict = Depends(admin_user)):
    other_user(user_id, me)
    await erase_account(user_id)
    return {"ok": True}
