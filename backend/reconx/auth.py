import argparse
import hashlib
import hmac
import os
import re
import secrets
import time
from threading import BoundedSemaphore

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from argon2.low_level import Type
from sqlalchemy import select

from .db import AuditLog, AuthEvent, Session, User

COOKIE = "reconx_session"
SESSION_SECONDS = 8 * 3600
REMEMBER_SECONDS = 30 * 24 * 3600
USERNAME = re.compile(r"[a-zA-Z0-9_.-]{3,64}")
TOKEN = re.compile(r"[a-zA-Z0-9_-]{43}")
HASHER = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2, type=Type.ID)
HASH_SLOTS = BoundedSemaphore(2)
DUMMY_HASH = HASHER.hash(secrets.token_urlsafe(24))


def strong_password(value):
    groups = sum(any(test(ch) for ch in value) for test in (
        str.islower, str.isupper, str.isdecimal, lambda ch: not ch.isalnum() and not ch.isspace()
    ))
    words = [word for word in value.split() if len(word) >= 2]
    return (14 <= len(value) <= 256 and len(set(value)) >= 6
            and (groups >= 3 or (len(value) >= 20 and len(words) >= 3)))


def password_hash(password):
    return HASHER.hash(password)


def verify(password, stored):
    try:
        if stored and not stored.startswith("$"):
            salt, expected = map(bytes.fromhex, stored.split(":", 1))
            digest = hashlib.scrypt(password.encode(), salt=salt, n=2**17, r=8, p=1, maxmem=256 * 1024**2)
            return hmac.compare_digest(digest, expected)
        valid = HASHER.verify(stored or DUMMY_HASH, password)
        return bool(stored and valid)
    except (InvalidHashError, VerificationError, ValueError):
        return False


def needs_rehash(stored):
    return not stored.startswith("$argon2id$") or HASHER.check_needs_rehash(stored)


def token_hash(value):
    return hashlib.sha256(value.encode()).hexdigest()


def audit(db, owner_id, action, subject):
    db.add(AuditLog(owner_id=owner_id, action=action, subject=str(subject)))


def event(db, action, request=None, user_id=None, actor_id=None):
    db.add(AuthEvent(user_id=user_id, actor_id=actor_id, action=action, client=client_ip(request) if request else None))


def client_ip(request):
    return request.client.host[:64] if request.client else "unknown"


def scan_eligible(user):
    return bool(user and user.account_status == "active" and (user.email is None or user.email_verified_at))


def setup():
    parser = argparse.ArgumentParser(description="Provision a trusted local ReconX account")
    parser.add_argument("--admin", action="store_true", help="Create an administrator")
    parser.add_argument("--promote", action="store_true", help="Promote an existing operator to administrator")
    options = parser.parse_args()
    username = os.environ.get("RECONX_USERNAME", "").strip()
    if not USERNAME.fullmatch(username):
        raise SystemExit("Set RECONX_USERNAME (3–64 letters, digits, ._-).")
    with Session.begin() as db:
        if options.promote:
            user = db.scalar(select(User).where(User.username == username))
            if not user or user.account_status != "active":
                raise SystemExit("An active account with this exact username is required.")
            user.role = "ADMIN"
            event(db, "admin_promoted_cli", user_id=user.id)
            print(f"Promoted ReconX user {username}.")
            return
        password = os.environ.get("RECONX_PASSWORD", "")
        if not strong_password(password):
            raise SystemExit("Set a strong RECONX_PASSWORD. Use 14+ characters with three character types, or a 20+ character passphrase with at least three words.")
        if db.scalar(select(User).where(User.username_key == username.lower())):
            raise SystemExit("The username already exists.")
        user = User(username=username, password_hash=password_hash(password), role="ADMIN" if options.admin else "USER")
        db.add(user)
        db.flush()
        event(db, "admin_created_cli" if options.admin else "operator_created_cli", user_id=user.id)
    print(f"Created ReconX user {username}.")


def session_expiry(remember=False):
    return int(time.time()) + (REMEMBER_SECONDS if remember else SESSION_SECONDS)


if __name__ == "__main__":
    setup()

