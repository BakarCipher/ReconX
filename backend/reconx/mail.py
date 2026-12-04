"""Deliver account messages through TLS SMTP or a private local development outbox."""
import logging
import os
import secrets
import smtplib
import ssl
from email.message import EmailMessage
from pathlib import Path
from threading import BoundedSemaphore
from urllib.parse import urlsplit

from email_validator import EmailNotValidError, validate_email

logger = logging.getLogger(__name__)
slots = BoundedSemaphore(2)
LOOPBACK = {"127.0.0.1", "::1", "localhost"}


def base_url():
    return os.getenv("RECONX_PUBLIC_URL", "http://127.0.0.1:8800").rstrip("/")


def outbox_path():
    if override := os.getenv("RECONX_MAIL_DIR"):
        return Path(override)
    if os.name == "nt":
        return Path(os.getenv("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))) / "ReconX" / "outbox"
    return Path(os.getenv("XDG_STATE_HOME", str(Path.home() / ".local" / "state"))) / "reconx" / "outbox"


def delivery_mode():
    mode = os.getenv("RECONX_MAIL_MODE", "disabled")
    try:
        parsed = urlsplit(base_url())
        if parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment or not parsed.hostname:
            return "disabled"
        if mode == "local" and parsed.hostname in LOOPBACK and parsed.scheme in {"http", "https"}:
            return "local"
        if mode == "smtp" and os.getenv("RECONX_SMTP_HOST") and os.getenv("RECONX_SMTP_FROM"):
            validate_email(os.environ["RECONX_SMTP_FROM"], check_deliverability=False)
            if parsed.scheme == "https" or (parsed.scheme == "http" and parsed.hostname in LOOPBACK):
                return "smtp"
    except (ValueError, EmailNotValidError):
        pass
    return "disabled"


def send(address, subject, body, mode):
    if mode == "disabled":
        return False
    if not slots.acquire(blocking=False):
        logger.warning("ReconX account delivery temporarily busy")
        return False
    try:
        if mode == "local":
            directory = outbox_path()
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            if os.name != "nt" and directory.stat().st_mode & 0o077:
                raise PermissionError("Outbox requires owner-only permissions")
            filename = directory / (secrets.token_hex(16) + ".txt")
            with open(filename, "x", encoding="utf-8",
                      opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
                stream.write(f"To: {address}\nSubject: {subject}\n\n{body}\n")
            return True
        message = EmailMessage()
        message["From"] = os.environ["RECONX_SMTP_FROM"]
        message["To"] = address
        message["Subject"] = subject
        message.set_content(body)
        use_ssl = os.getenv("RECONX_SMTP_SSL") == "1"
        port = int(os.getenv("RECONX_SMTP_PORT", "465" if use_ssl else "587"))
        host = os.environ["RECONX_SMTP_HOST"]
        context = ssl.create_default_context()
        connection = (smtplib.SMTP_SSL(host, port, timeout=8, context=context) if use_ssl
                      else smtplib.SMTP(host, port, timeout=8))
        with connection as smtp:
            if not use_ssl:
                smtp.starttls(context=context)
            if username := os.getenv("RECONX_SMTP_USERNAME"):
                smtp.login(username, os.getenv("RECONX_SMTP_PASSWORD", ""))
            smtp.send_message(message)
        return True
    except (OSError, smtplib.SMTPException, ValueError):
        logger.warning("ReconX account delivery failed (%s mode)", mode)
        return False
    finally:
        slots.release()


def link_message(address, purpose, token, mode):
    reset = purpose == "reset"
    path = "reset-password" if reset else "verify-email"
    action = "Reset your password" if reset else "Verify your email address"
    deadline = "30 minutes" if reset else "24 hours"
    link = f"{base_url()}/{path}#token={token}"
    return send(address, f"ReconX | {action}", f"{action} using this one-time link:\n\n{link}\n\n"
                f"The link expires in {deadline}. You can ignore this message if you did not request it.", mode)

