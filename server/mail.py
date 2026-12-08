import asyncio
import logging
import smtplib
import ssl
from email.message import EmailMessage

from . import config

log = logging.getLogger("shocky.mail")


def _send(to: str, subject: str, body: str):
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = config.SMTP_FROM, to, subject
    msg.set_content(body)
    tls = ssl.create_default_context()
    if config.SMTP_PORT == 465:
        smtp = smtplib.SMTP_SSL(config.SMTP_HOST, config.SMTP_PORT, context=tls, timeout=20)
    else:
        smtp = smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=20)
    with smtp:
        if config.SMTP_PORT != 465:
            smtp.starttls(context=tls)  # always, never optional: else the password and reset links could go out in plain text
        if config.SMTP_USER:
            smtp.login(config.SMTP_USER, config.SMTP_PASS)
        smtp.send_message(msg)


async def send(to: str, subject: str, body: str):
    if not config.SMTP_HOST:
        log.warning("SMTP_HOST not set; email to %s not sent:\n%s\n%s", to, subject, body)
        return
    try:
        await asyncio.to_thread(_send, to, subject, body)
    except Exception:
        # Don't fail the request (or reveal anything about the account); the user can ask for another email.
        log.exception("sending email to %s failed", to)
