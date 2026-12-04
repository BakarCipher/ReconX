from collections import OrderedDict
from contextlib import contextmanager
from threading import Lock, RLock
from typing import Annotated, Literal
import os
import secrets
import time

from email_validator import EmailNotValidError, validate_email
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator, model_validator
from sqlalchemy import delete, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession

from . import auth, mail
from .db import AccountToken, AuthEvent, LoginSession, Scan, ScanEvent, SecurityPolicy, Session, User, now
from .policy import configured_scopes
from .scanner import worker
from .security_policy import effective_scopes, settings

router = APIRouter(prefix="/api")
secure_cookie = os.getenv("RECONX_SECURE_COOKIE") == "1"
attempts = OrderedDict()
rate_lock = Lock()
account_lock = RLock()
Password = Annotated[str, StringConstraints(min_length=1, max_length=256)]
Identity = Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=254)]
FullName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=100)]


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Credentials(Input):
    identifier: Identity | None = None
    username: Identity | None = None
    password: Password
    remember: bool = False

    @model_validator(mode="after")
    def one_identity(self):
        if bool(self.identifier) == bool(self.username):
            raise ValueError("Enter an email address or username.")
        return self


class ProfileInput(Input):
    full_name: FullName
    username: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=64)]

    @field_validator("username")
    @classmethod
    def valid_username(cls, value):
        if not auth.USERNAME.fullmatch(value):
            raise ValueError("Use 3–64 letters, digits, periods, hyphens, or underscores.")
        return value

    @field_validator("full_name")
    @classmethod
    def valid_full_name(cls, value):
        if not any(char.isalpha() for char in value) or any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("Enter your name on one line.")
        return value


class AddressInput(Input):
    email: Identity

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value):
        try:
            return email_key(value)
        except EmailNotValidError:
            raise ValueError("Enter a valid email address.") from None


class NewPassword(Input):
    password: Password
    confirm_password: Password

    @model_validator(mode="after")
    def valid_passwords(self):
        if self.password != self.confirm_password:
            raise ValueError("Passwords do not match.")
        if not auth.strong_password(self.password):
            raise ValueError("Use 14+ characters and three character types, or a passphrase of 20+ characters and three words.")
        return self


class RegisterInput(ProfileInput, AddressInput, NewPassword):
    accept_terms: Literal[True]

    @field_validator("accept_terms", mode="before")
    @classmethod
    def explicit_acceptance(cls, value):
        if value is not True:
            raise ValueError("Accept the terms to continue.")
        return value


class TokenInput(Input):
    token: Annotated[str, StringConstraints(pattern=r"^[a-zA-Z0-9_-]{43}$")]


class ResetInput(NewPassword, TokenInput):
    pass


class EmailChange(AddressInput):
    current_password: Password


class PasswordChange(NewPassword):
    current_password: Password


class StatusInput(Input):
    status: Literal["active", "suspended"]


class PolicyInput(Input):
    registration_enabled: bool
    scanning_enabled: bool
    scans_per_minute: int = Field(ge=1, le=10)
    approved_scopes: list[str] = Field(max_length=32)


def email_key(value):
    normalized = validate_email(value.strip(), check_deliverability=False).normalized.casefold()
    if len(normalized) > 254:
        raise EmailNotValidError("Email exceeds the supported length")
    return normalized


def limit(action, key, maximum, window):
    stamp = time.monotonic()
    with rate_lock:
        bucket = action, key
        start, count = attempts.get(bucket, (stamp, 0))
        if stamp - start >= window:
            start, count = stamp, 0
        if count >= maximum:
            raise HTTPException(429, "Too many requests. Try again later.",
                                headers={"Retry-After": str(max(1, int(window - (stamp - start))))})
        attempts[bucket] = (start, count + 1)
        attempts.move_to_end(bucket)
        if len(attempts) > 4096:
            attempts.popitem(last=False)


@contextmanager
def hash_slot():
    if not auth.HASH_SLOTS.acquire(blocking=False):
        raise HTTPException(429, "Authentication is busy. Try again shortly.")
    try:
        yield
    finally:
        auth.HASH_SLOTS.release()


def get_db():
    with Session() as db:
        yield db


Db = Annotated[DbSession, Depends(get_db)]


def current_session(request: Request, db: Db):
    raw = request.cookies.get(auth.COOKIE, "")
    if auth.TOKEN.fullmatch(raw):
        session = db.get(LoginSession, auth.token_hash(raw))
        if session and session.expires > time.time():
            return session
    raise HTTPException(401, "Sign in to access your workspace.")


CurrentSession = Annotated[LoginSession, Depends(current_session)]


def current_user(session: CurrentSession, db: Db):
    user = db.get(User, session.user_id)
    if user and user.account_status == "active":
        return user
    raise HTTPException(401, "Sign in to access your workspace.")


Owner = Annotated[User, Depends(current_user)]


def require_admin(user: Owner):
    if user.role != "ADMIN":
        raise HTTPException(403, "Administrator access is required.")
    return user


Admin = Annotated[User, Depends(require_admin)]


def public_user(user):
    return user.data("password_hash", "username_key")


def session_user(user, db):
    return {"username": user.username, "role": user.role,
            "email_verified": bool(user.email_verified_at), "verification_required": user.email is not None,
            "can_scan": auth.scan_eligible(user) and settings(db).scanning_enabled}


def clear_cookie(response):
    response.delete_cookie(auth.COOKIE, secure=secure_cookie, httponly=True, samesite="strict", path="/")


def invalidate(db, user_id):
    db.execute(delete(LoginSession).where(LoginSession.user_id == user_id))


def reject_conflict(db, message="That username or email address is already registered."):
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, message) from None


def new_token(db, user, purpose, email):
    raw = secrets.token_urlsafe(32)
    db.execute(delete(AccountToken).where(AccountToken.user_id == user.id, AccountToken.purpose == purpose))
    db.add(AccountToken(digest=auth.token_hash(raw), user_id=user.id, purpose=purpose,
                        email=email, expires=int(time.time()) + (1800 if purpose == "reset" else 86400)))
    return raw


def take_token(db, raw, purposes):
    token = db.get(AccountToken, auth.token_hash(raw))
    if token is None or token.purpose not in purposes or token.expires <= time.time():
        raise HTTPException(400, "This link is invalid or expired. Request a new link.")
    user = db.get(User, token.user_id)
    if not user or user.account_status != "active":
        raise HTTPException(400, "This link is invalid or expired. Request a new link.")
    claimed = db.execute(delete(AccountToken).where(AccountToken.digest == token.digest,
                         AccountToken.expires > int(time.time())).execution_options(synchronize_session=False))
    if claimed.rowcount != 1:
        raise HTTPException(400, "This link is invalid or expired. Request a new link.")
    return token, user


def delivery_result(email, purpose, token, mode):
    if mail.link_message(email, purpose, token, mode):
        return "local" if mode == "local" else "sent"
    return "unavailable"


def account_by_identity(db, identity):
    if "@" in identity:
        try:
            return db.scalar(select(User).where(User.email == email_key(identity)))
        except EmailNotValidError:
            return None
    return (db.scalar(select(User).where(User.username == identity))
            or db.scalar(select(User).where(User.username_key == identity.lower())))


@router.get("/auth/options")
def options(db: Db):
    return {"delivery": mail.delivery_mode(), "registration_enabled": settings(db).registration_enabled}


@router.post("/register", status_code=201)
def register(form: RegisterInput, request: Request, db: Db):
    limit("register", auth.client_ip(request), 5, 900)
    limit("register-global", "", 40, 900)
    if not settings(db).registration_enabled:
        raise HTTPException(403, "Account registration is closed.")
    mode = mail.delivery_mode()
    with hash_slot():
        digest = auth.password_hash(form.password)
    with account_lock:
        if db.scalar(select(User.id).where(or_(User.username_key == form.username.lower(), User.email == form.email))):
            raise HTTPException(409, "That username or email address is already registered.")
        user = User(username=form.username, full_name=form.full_name, email=form.email,
                    password_hash=digest, role="USER", terms_accepted_at=now())
        db.add(user)
        try:
            db.flush()
        except IntegrityError:
            db.rollback()
            raise HTTPException(409, "That username or email address is already registered.") from None
        auth.event(db, "account_registered", request, user.id)
        token = new_token(db, user, "verify", user.email) if mode != "disabled" else None
        reject_conflict(db)
    delivery = delivery_result(form.email, "verify", token, mode) if token else "unavailable"
    return {"username": user.username, "delivery": delivery}


@router.post("/login")
def login(form: Credentials, request: Request, response: Response, db: Db):
    limit("login", auth.client_ip(request), 12, 60)
    limit("login-global", "", 90, 60)
    identity = form.identifier or form.username
    user = account_by_identity(db, identity)
    stored = user.password_hash if user else None
    with hash_slot():
        valid = auth.verify(form.password, stored)
        replacement = auth.password_hash(form.password) if valid and auth.needs_rehash(stored) else None
    with account_lock:
        if user:
            db.refresh(user)
        if (not valid or not user or user.account_status != "active" or user.password_hash != stored):
            auth.event(db, "login_failed", request, user.id if user else None)
            db.commit()
            raise HTTPException(401, "The email, username, or password is incorrect.")
        if replacement:
            user.password_hash = replacement
            user.updated_at = now()
        user.last_login_at = now()
        token = secrets.token_urlsafe(32)
        db.execute(delete(LoginSession).where(LoginSession.expires <= int(time.time())))
        existing = request.cookies.get(auth.COOKIE, "")
        if auth.TOKEN.fullmatch(existing):
            db.execute(delete(LoginSession).where(LoginSession.token_hash == auth.token_hash(existing)))
        agent = "".join(ch for ch in request.headers.get("user-agent", "")[:240] if ch.isprintable())
        db.add(LoginSession(token_hash=auth.token_hash(token), public_id=secrets.token_hex(16), user_id=user.id,
                            expires=auth.session_expiry(form.remember), client=auth.client_ip(request), agent=agent))
        auth.event(db, "login_succeeded", request, user.id)
        db.commit()
    response.set_cookie(auth.COOKIE, token, max_age=auth.REMEMBER_SECONDS if form.remember else None,
                        httponly=True, secure=secure_cookie, samesite="strict", path="/")
    return session_user(user, db)


@router.get("/session")
def session(user: Owner, db: Db):
    return session_user(user, db)


@router.post("/logout")
def logout(request: Request, response: Response, db: Db, user: Owner, session: CurrentSession):
    db.execute(delete(LoginSession).where(LoginSession.token_hash == session.token_hash))
    auth.event(db, "logout", request, user.id)
    db.commit()
    clear_cookie(response)
    return {"ok": True}


@router.post("/email/resend")
def resend(request: Request, db: Db, user: Owner):
    limit("verify-account", str(user.id), 3, 900)
    limit("verify-ip", auth.client_ip(request), 12, 900)
    mode = mail.delivery_mode()
    if mode == "disabled":
        raise HTTPException(503, "Email verification delivery is unavailable. Contact your administrator.")
    with account_lock:
        db.refresh(user)
        if not user.email or user.email_verified_at or user.account_status != "active":
            raise HTTPException(409, "This account has no unverified email address.")
        address = user.email
        token = new_token(db, user, "verify", address)
        auth.event(db, "verification_requested", request, user.id)
        db.commit()
    return {"delivery": delivery_result(address, "verify", token, mode)}


@router.post("/email/verify")
def verify_email(form: TokenInput, request: Request, db: Db):
    limit("email-verify", auth.client_ip(request), 15, 900)
    with account_lock:
        token, user = take_token(db, form.token, {"verify", "email_change"})
        changing = token.purpose == "email_change"
        if not changing and user.email != token.email:
            raise HTTPException(400, "This link is invalid or expired. Request a new link.")
        previous = user.email if changing else None
        if changing:
            user.email = token.email
            invalidate(db, user.id)
            db.execute(delete(AccountToken).where(AccountToken.user_id == user.id,
                       AccountToken.purpose.in_(["verify", "reset"])))
        user.email_verified_at = user.updated_at = now()
        auth.event(db, "email_changed" if changing else "email_verified", request, user.id)
        reject_conflict(db, "This address cannot be verified. Request a new email change link.")
    if previous:
        mail.send(previous, "ReconX | Email address changed", "The email address on your ReconX account was changed.",
                  mail.delivery_mode())
    return {"ok": True, "email_changed": changing}


def deliver_reset(email, mode, allowed):
    # Work happens after the generic HTTP response, for both known and unknown addresses.
    if not allowed:
        return
    with account_lock, Session.begin() as db:
        user = db.scalar(select(User).where(User.email == email, User.account_status == "active"))
        if not user:
            return
        token = new_token(db, user, "reset", email)
        auth.event(db, "password_reset_requested", user_id=user.id)
    mail.link_message(email, "reset", token, mode)


@router.post("/forgot-password", status_code=202)
def forgot(form: AddressInput, request: Request, tasks: BackgroundTasks):
    limit("forgot-ip", auth.client_ip(request), 8, 900)
    limit("forgot-global", "", 60, 900)
    allowed = True
    try:
        limit("forgot-address", auth.token_hash(form.email), 3, 900)
    except HTTPException:
        allowed = False
    mode = mail.delivery_mode()
    if mode == "disabled":
        raise HTTPException(503, "Password reset delivery is unavailable. Contact your administrator.")
    tasks.add_task(deliver_reset, form.email, mode, allowed)
    return {"delivery": mode}


def change_password(db, user, hashed, request, action):
    user.password_hash = hashed
    user.updated_at = now()
    invalidate(db, user.id)
    db.execute(delete(AccountToken).where(AccountToken.user_id == user.id,
               AccountToken.purpose.in_(["reset", "email_change"])))
    auth.event(db, action, request, user.id)
    db.commit()


@router.post("/reset-password")
def reset(form: ResetInput, request: Request, response: Response, db: Db):
    limit("reset", auth.client_ip(request), 12, 900)
    with hash_slot():
        hashed = auth.password_hash(form.password)
    with account_lock:
        token, user = take_token(db, form.token, {"reset"})
        if user.email != token.email:
            raise HTTPException(400, "This link is invalid or expired. Request a new link.")
        cookie = request.cookies.get(auth.COOKIE, "")
        browser_session = db.get(LoginSession, auth.token_hash(cookie)) if auth.TOKEN.fullmatch(cookie) else None
        clear_browser = browser_session is not None and browser_session.user_id == user.id
        change_password(db, user, hashed, request, "password_reset")
    if clear_browser:
        clear_cookie(response)
    if user.email_verified_at:
        mail.send(token.email, "ReconX | Password reset", "Your ReconX password was reset and active sessions were revoked.",
                  mail.delivery_mode())
    return {"ok": True}


@router.get("/account/profile")
def profile(user: Owner):
    return public_user(user)


@router.post("/account/profile")
def update_profile(form: ProfileInput, request: Request, db: Db, user: Owner):
    limit("profile", str(user.id), 12, 900)
    with account_lock:
        db.refresh(user)
        if user.username != form.username:
            user.username = form.username
            user.username_key = form.username.lower()
        user.full_name = form.full_name
        user.updated_at = now()
        auth.event(db, "profile_updated", request, user.id)
        reject_conflict(db, "That username is already registered.")
    return public_user(user)


def verify_current(user, password):
    stored = user.password_hash
    with hash_slot():
        if not auth.verify(password, stored):
            raise HTTPException(400, "The current password is incorrect.")
    return stored


@router.post("/account/email")
def update_email(form: EmailChange, request: Request, db: Db, user: Owner):
    limit("change-email", str(user.id), 5, 900)
    mode = mail.delivery_mode()
    if mode == "disabled":
        raise HTTPException(503, "Email change delivery is unavailable. Contact your administrator.")
    stored = verify_current(user, form.current_password)
    with account_lock:
        db.refresh(user)
        if stored != user.password_hash or user.account_status != "active":
            raise HTTPException(409, "Your account changed. Try again.")
        if user.email == form.email:
            raise HTTPException(409, "This is already your email address.")
        if db.scalar(select(User.id).where(User.email == form.email)):
            raise HTTPException(409, "This email address is unavailable.")
        token = new_token(db, user, "email_change", form.email)
        auth.event(db, "email_change_requested", request, user.id)
        db.commit()
    return {"delivery": delivery_result(form.email, "email_change", token, mode)}


@router.post("/account/password")
def update_password(form: PasswordChange, request: Request, response: Response, db: Db, user: Owner):
    limit("change-password", str(user.id), 8, 900)
    stored = verify_current(user, form.current_password)
    if form.current_password == form.password:
        raise HTTPException(400, "Choose a different password.")
    with hash_slot():
        hashed = auth.password_hash(form.password)
    with account_lock:
        db.refresh(user)
        if stored != user.password_hash or user.account_status != "active":
            raise HTTPException(409, "Your account changed. Try again.")
        change_password(db, user, hashed, request, "password_changed")
    clear_cookie(response)
    if user.email and user.email_verified_at:
        mail.send(user.email, "ReconX | Password changed", "Your ReconX password changed and active sessions were revoked.",
                  mail.delivery_mode())
    return {"ok": True}


@router.get("/account/security")
def security(db: Db, user: Owner, session: CurrentSession):
    sessions = db.scalars(select(LoginSession).where(
        LoginSession.user_id == user.id, LoginSession.expires > int(time.time()))
        .order_by(LoginSession.created_at.desc())).all()
    events = db.scalars(select(AuthEvent).where(AuthEvent.user_id == user.id)
                        .order_by(AuthEvent.id.desc()).limit(20)).all()
    return {"sessions": [{**item.data("token_hash", "user_id"), "current": item.token_hash == session.token_hash}
                         for item in sessions], "events": [item.data("user_id", "actor_id") for item in events],
            "delivery": mail.delivery_mode()}


@router.post("/account/sessions/revoke-all")
def revoke_all(request: Request, response: Response, db: Db, user: Owner):
    with account_lock:
        invalidate(db, user.id)
        auth.event(db, "sessions_revoked_all", request, user.id)
        db.commit()
    clear_cookie(response)
    return {"ok": True}


@router.post("/account/sessions/{public_id}/revoke")
def revoke_one(public_id: str, request: Request, response: Response, db: Db, user: Owner, session: CurrentSession):
    row = db.scalar(select(LoginSession).where(LoginSession.user_id == user.id, LoginSession.public_id == public_id))
    if not row:
        raise HTTPException(404, "Session not found.")
    current = row.token_hash == session.token_hash
    db.delete(row)
    auth.event(db, "session_revoked", request, user.id)
    db.commit()
    if current:
        clear_cookie(response)
    return {"current": current}


@router.get("/admin/users")
def admin_users(db: Db, user: Admin, search: Annotated[str, Query(max_length=100)] = "",
                role: Literal["all", "USER", "ADMIN"] = "all",
                status: Literal["all", "active", "suspended"] = "all",
                offset: Annotated[int, Query(ge=0)] = 0):
    query = select(User)
    if search.strip():
        needle = search.strip().lower()
        query = query.where(or_(*(func.lower(column).contains(needle, autoescape=True)
                                  for column in (User.username, User.full_name, User.email))))
    if role != "all":
        query = query.where(User.role == role)
    if status != "all":
        query = query.where(User.account_status == status)
    results = db.scalars(query.order_by(User.id.desc()).offset(offset).limit(51)).all()
    return {"users": [public_user(item) for item in results[:50]], "more": len(results) > 50, "current_id": user.id}


@router.get("/admin/audit")
def admin_audit(db: Db, user: Admin, account_id: int | None = None):
    query = select(AuthEvent)
    if account_id is not None:
        query = query.where(AuthEvent.user_id == account_id)
    return [item.data() for item in db.scalars(query.order_by(AuthEvent.id.desc()).limit(100))]


@router.post("/admin/users/{user_id}/status")
def admin_status(user_id: int, form: StatusInput, request: Request, db: Db, user: Admin):
    if user_id == user.id:
        raise HTTPException(422, "You cannot change your own account status.")
    with worker.lock, account_lock:
        item = db.get(User, user_id)
        if not item:
            raise HTTPException(404, "Account not found.")
        if item.account_status == form.status:
            return public_user(item)
        item.account_status = form.status
        item.updated_at = now()
        stop = None
        if form.status == "suspended":
            invalidate(db, item.id)
            db.execute(delete(AccountToken).where(AccountToken.user_id == item.id))
            for scan in db.scalars(select(Scan).where(Scan.owner_id == item.id, Scan.status == "queued")):
                scan.status, scan.finished_at = "cancelled", now()
                db.add(ScanEvent(scan_id=scan.id, message="Scan cancelled because the operator was suspended."))
            if worker.active and db.get(Scan, worker.active[0]).owner_id == item.id:
                stop = worker.active[1]
        auth.event(db, "account_suspended" if form.status == "suspended" else "account_reactivated",
                   request, item.id, user.id)
        db.commit()
        if stop:
            stop.set()
    return public_user(item)


def policy_view(policy):
    return {"registration_enabled": policy.registration_enabled, "scanning_enabled": policy.scanning_enabled,
            "scans_per_minute": policy.scans_per_minute, "approved_scopes": [str(net) for net in effective_scopes(policy)],
            "scope_ceiling": [str(net) for net in configured_scopes()]}


@router.get("/admin/policy")
def get_policy(db: Db, user: Admin):
    return policy_view(settings(db))


@router.post("/admin/policy")
def update_policy(form: PolicyInput, request: Request, db: Db, user: Admin):
    from ipaddress import IPv4Network

    try:
        networks = sorted({IPv4Network(value.strip()) for value in form.approved_scopes})
    except ValueError:
        raise HTTPException(422, "Use canonical IPv4 CIDRs for approved scopes.") from None
    ceiling = configured_scopes()
    if not all(any(net.subnet_of(boundary) for boundary in ceiling) for net in networks):
        raise HTTPException(422, "Approved scopes must be within the server’s configured scope ceiling.")
    if form.scanning_enabled and not networks:
        raise HTTPException(422, "Add an approved scope before enabling scanning.")
    with worker.lock, account_lock:
        previous = settings(db)
        changed_scanning = (previous.scanning_enabled != form.scanning_enabled
                            or effective_scopes(previous) != networks)
        values = {"registration_enabled": form.registration_enabled, "scanning_enabled": form.scanning_enabled,
                  "scans_per_minute": form.scans_per_minute, "approved_scopes": [str(net) for net in networks]}
        policy = db.merge(SecurityPolicy(id=1, **values))
        auth.event(db, "security_policy_changed", request, actor_id=user.id)
        db.commit()
        if changed_scanning and worker.active:
            worker.active[1].set()
    return policy_view(policy)

