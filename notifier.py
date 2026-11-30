"""E-mail alerts. SMTP credentials come from environment variables (never the database).

    SMTP_HOST      e.g. smtp.gmail.com
    SMTP_PORT      default 587
    SMTP_USER      login user (optional for open relays)
    SMTP_PASSWORD  login password / app password
    SMTP_FROM      sender address (defaults to SMTP_USER)
    SMTP_SECURITY  starttls (default) | ssl | none
"""
import os
import re
import smtplib
import ssl
from email.message import EmailMessage

_EMAIL_RE = re.compile(r"^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$")


def parse_recipients(text):
    """Split a comma/semicolon separated string. Returns (valid, invalid)."""
    valid, invalid = [], []
    for item in re.split(r"[,;\s]+", text or ""):
        if not item:
            continue
        (valid if _EMAIL_RE.match(item) else invalid).append(item)
    return valid, invalid


def smtp_configured():
    return bool(os.environ.get("SMTP_HOST"))


def send_email(recipients, subject, body):
    """Send a plain-text e-mail. Returns (ok, message)."""
    if not recipients:
        return False, "No recipients configured."
    if not smtp_configured():
        return False, "SMTP_HOST environment variable is not set."

    host = os.environ["SMTP_HOST"]
    port = int(os.environ.get("SMTP_PORT", "587"))
    user = os.environ.get("SMTP_USER", "")
    password = os.environ.get("SMTP_PASSWORD", "")
    security = os.environ.get("SMTP_SECURITY", "starttls").lower()

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = os.environ.get("SMTP_FROM") or user or "network-monitor@localhost"
    msg["To"] = ", ".join(recipients)
    msg.set_content(body)

    try:
        context = ssl.create_default_context()
        if security == "ssl":
            server = smtplib.SMTP_SSL(host, port, timeout=15, context=context)
        else:
            server = smtplib.SMTP(host, port, timeout=15)
        with server:
            if security == "starttls":
                server.starttls(context=context)
            if user:
                server.login(user, password)
            server.send_message(msg)
        return True, f"Sent to {', '.join(recipients)}"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"[:300]
