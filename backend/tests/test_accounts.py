import hashlib
import re
import time
from pathlib import Path

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy import text as sql

from reconx import accounts, auth, db
from reconx.db import AccountToken, AuthEvent, LoginSession, User
from .test_reconx import HEADERS, api, client, signin, target  # noqa: F401 (shared fixture)

PASSWORD = "Cobalt Atlas Orbit 42!"
NEXT_PASSWORD = "Silver Bridge Atlas 57!"


def registration(**overrides):
    return {"full_name": "Lab Operator", "username": "lab.operator", "email": "operator@example.com",
            "password": PASSWORD, "confirm_password": PASSWORD, "accept_terms": True, **overrides}


def login(client, identifier="lab.operator", password=PASSWORD, **extra):
    return client.post("/api/login", json={"identifier": identifier, "password": password, **extra})


def outbox_token(path, subject):
    messages = [file.read_text(encoding="utf-8") for file in path.glob("*.txt")]
    matching = [message for message in messages if subject in message]
    assert len(matching) == 1
    return re.search(r"#token=([a-zA-Z0-9_-]{43})", matching[0])[1]


def test_registration_uniqueness_roles_and_mail_availability(client):
    assert client.get("/api/account/profile").status_code == 401
    assert client.post("/api/register", json=registration(role="ADMIN")).status_code == 422
    weak = client.post("/api/register", json=registration(password="123456", confirm_password="123456"))
    assert weak.status_code == 422 and "123456" not in weak.text
    assert client.post("/api/register", json=registration(accept_terms=False)).status_code == 422
    created = client.post("/api/register", json=registration())
    assert created.status_code == 201 and created.json()["delivery"] == "unavailable"
    assert client.post("/api/register", json=registration(username="different", email="OPERATOR@example.com")).status_code == 409
    assert client.post("/api/register", json=registration(username="LAB.OPERATOR", email="other@example.com")).status_code == 409
    with accounts.Session() as session:
        user = session.scalar(select(User).where(User.username == "lab.operator"))
        assert user.role == "USER" and user.terms_accepted_at and user.email_verified_at is None
        assert user.password_hash.startswith("$argon2id$") and auth.verify(PASSWORD, user.password_hash)
    denied = login(client, password="invalid")
    missing = login(client, "unregistered")
    assert denied.status_code == missing.status_code == 401 and denied.json() == missing.json()
    signed = login(client, "OPERATOR@example.com", remember=True)
    assert signed.status_code == 200 and "Max-Age=2592000" in signed.headers["set-cookie"]
    assert signed.json()["can_scan"] is False
    assert client.get("/api/admin/users").status_code == 403
    assert client.post("/api/email/resend", json={}).status_code == 503
    assert client.post("/api/forgot-password", json={"email": "unknown@example.com"}).status_code == 503
    assert client.post("/api/logout", json={}).status_code == 200
    assert client.get("/api/session").status_code == 401


def test_verification_reset_and_email_change(client, monkeypatch, tmp_path):
    directory = tmp_path / "mail"
    monkeypatch.setenv("RECONX_MAIL_MODE", "local")
    monkeypatch.setenv("RECONX_MAIL_DIR", str(directory))
    monkeypatch.setenv("RECONX_PUBLIC_URL", "http://127.0.0.1:8800")
    assert client.post("/api/register", json=registration()).json()["delivery"] == "local"
    assert login(client).status_code == 200
    assert client.get("/api/session").json()["email_verified"] is False
    registered = target(client).json()
    scan = {"target_id": registered["id"], "name": "Scope test", "profile": "quick", "approved": True}
    assert client.post("/api/scans", json=scan).status_code == 403
    verify = outbox_token(directory, "Subject: ReconX | Verify your email address")
    with accounts.Session() as session:
        assert session.get(AccountToken, verify) is None
        assert session.get(AccountToken, auth.token_hash(verify)).purpose == "verify"
    assert client.post("/api/reset-password", json={"token": verify, "password": NEXT_PASSWORD,
                       "confirm_password": NEXT_PASSWORD}).status_code == 400
    assert client.post("/api/email/verify", json={"token": verify}).status_code == 200
    assert client.post("/api/email/verify", json={"token": verify}).status_code == 400
    assert client.get("/api/session").json()["can_scan"] is True

    second = TestClient(api.app, headers=HEADERS)
    assert login(second).status_code == 200
    listed = client.get("/api/account/security").json()["sessions"]
    assert len(listed) == 2 and all("token_hash" not in item for item in listed)
    other = next(item for item in listed if not item["current"])
    assert client.post(f"/api/account/sessions/{other['public_id']}/revoke", json={}).status_code == 200
    assert second.get("/api/session").status_code == 401
    assert login(second).status_code == 200

    known = client.post("/api/forgot-password", json={"email": "operator@example.com"})
    unknown = client.post("/api/forgot-password", json={"email": "unknown@example.com"})
    assert known.status_code == unknown.status_code == 202 and known.json() == unknown.json()
    reset = outbox_token(directory, "Subject: ReconX | Reset your password")
    payload = {"token": reset, "password": NEXT_PASSWORD, "confirm_password": NEXT_PASSWORD}
    assert client.post("/api/reset-password", json=payload).status_code == 200
    assert client.post("/api/reset-password", json=payload).status_code == 400
    assert second.get("/api/session").status_code == 401
    assert login(client).status_code == 401
    assert login(client, password=NEXT_PASSWORD).status_code == 200

    update = client.post("/api/account/profile", json={"full_name": "Updated Operator", "username": "updated.operator"})
    assert update.status_code == 200 and update.json()["full_name"] == "Updated Operator"
    assert client.post("/api/account/email", json={"email": "updated@example.com", "current_password": PASSWORD}).status_code == 400
    assert client.post("/api/account/email", json={"email": "updated@example.com", "current_password": NEXT_PASSWORD}).json()["delivery"] == "local"
    assert client.get("/api/account/profile").json()["email"] == "operator@example.com"
    change = next(file.read_text(encoding="utf-8") for file in directory.glob("*.txt")
                  if "To: updated@example.com" in file.read_text(encoding="utf-8"))
    token = re.search(r"#token=([a-zA-Z0-9_-]{43})", change)[1]
    assert client.post("/api/email/verify", json={"token": token}).json()["email_changed"]
    assert client.get("/api/session").status_code == 401
    assert login(client, "updated@example.com", NEXT_PASSWORD).status_code == 200
    assert client.get("/api/account/profile").json()["email_verified_at"]
    assert client.post("/api/account/sessions/revoke-all", json={}).status_code == 200
    assert client.get("/api/session").status_code == 401
    second.close()


def test_admin_suspension_and_scan_scope_policy(client, monkeypatch):
    with accounts.Session.begin() as session:
        admin = session.scalar(select(User).where(User.username == "separate"))
        admin.role = "ADMIN"
        admin_id = admin.id
        operator_id = session.scalar(select(User.id).where(User.username == "operator"))
    signin(client)
    local = target(client).json()
    wider = target(client, "192.168.0.7").json()
    admin_client = TestClient(api.app, headers=HEADERS)
    signin(admin_client, "separate")
    assert admin_client.get("/api/admin/users?search=operator&role=USER").json()["users"][0]["id"] == operator_id
    assert admin_client.post(f"/api/admin/users/{admin_id}/status", json={"status": "suspended"}).status_code == 422
    policy = {"registration_enabled": False, "scanning_enabled": True, "scans_per_minute": 1,
              "approved_scopes": ["127.0.0.1/32"]}
    assert admin_client.post("/api/admin/policy", json={**policy, "approved_scopes": ["8.8.8.8/32"]}).status_code == 422
    assert admin_client.post("/api/admin/policy", json=policy).status_code == 200
    assert client.post("/api/register", json=registration()).status_code == 403
    scan = {"target_id": wider["id"], "name": "Scope test", "profile": "quick", "approved": True}
    assert client.post("/api/scans", json=scan).status_code == 422
    monkeypatch.setattr("reconx.scanner.nmap", lambda *_: [])
    scan["target_id"] = local["id"]
    assert client.post("/api/scans", json=scan).status_code == 201
    assert client.post("/api/scans", json=scan).status_code == 429
    assert admin_client.get("/api/scans").json() == []
    assert admin_client.post(f"/api/admin/users/{operator_id}/status", json={"status": "suspended"}).status_code == 200
    assert client.post("/api/scans", json=scan).status_code == 401
    assert login(client, "operator", "example-long-test-password").status_code == 401
    assert admin_client.post(f"/api/admin/users/{operator_id}/status", json={"status": "active"}).status_code == 200
    signin(client)
    events = admin_client.get(f"/api/admin/audit?account_id={operator_id}").json()
    assert {"account_suspended", "account_reactivated"} <= {event["action"] for event in events}
    admin_client.close()


def test_token_expiry_rate_limit_and_legacy_rehash(client, monkeypatch, tmp_path):
    directory = tmp_path / "outbox"
    monkeypatch.setenv("RECONX_MAIL_MODE", "local")
    monkeypatch.setenv("RECONX_MAIL_DIR", str(directory))
    monkeypatch.setenv("RECONX_PUBLIC_URL", "http://127.0.0.1:8800")
    assert client.post("/api/register", json=registration()).status_code == 201
    token = outbox_token(directory, "Subject: ReconX | Verify your email address")
    salt = b"test legacy salt"
    legacy = hashlib.scrypt(PASSWORD.encode(), salt=salt, n=2**17, r=8, p=1, maxmem=256 * 1024**2)
    with accounts.Session.begin() as session:
        session.get(AccountToken, auth.token_hash(token)).expires = int(time.time()) - 1
        session.scalar(select(User).where(User.username == "lab.operator")).password_hash = f"{salt.hex()}:{legacy.hex()}"
    assert client.post("/api/email/verify", json={"token": token}).status_code == 400
    assert login(client).status_code == 200
    with accounts.Session() as session:
        assert session.scalar(select(User).where(User.username == "lab.operator")).password_hash.startswith("$argon2id$")
    for _ in range(3):
        assert client.post("/api/email/resend", json={}).status_code == 200
    assert client.post("/api/email/resend", json={}).status_code == 429
    for index in range(4):
        assert client.post("/api/register", json=registration(
            username=f"operator-{index}", email=f"operator-{index}@example.com")).status_code == 201
    assert client.post("/api/register", json=registration()).status_code == 429


def test_alembic_preserves_existing_users_sessions_and_history(tmp_path, monkeypatch):
    from sqlalchemy import create_engine

    engine = create_engine(f"sqlite:///{(tmp_path / 'migration.sqlite').as_posix()}")
    monkeypatch.setattr(db, "engine", engine)
    config = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    command.upgrade(config, "0430bada636e")
    with engine.begin() as connection:
        connection.execute(sql("INSERT INTO users (id,username,password_hash) VALUES (1,'Existing','original-hash'),(2,'existing','second-hash')"))
        connection.execute(sql("INSERT INTO sessions (token_hash,user_id,expires) VALUES ('old-token-hash',1,9999999999)"))
        connection.execute(sql("INSERT INTO audit_logs (owner_id,action,subject,at) VALUES (1,'scan_queued','42','2025-01-01')"))
    command.upgrade(config, "head")
    command.check(config)
    with engine.connect() as connection:
        assert connection.execute(sql("SELECT id, username, username_key, password_hash, role FROM users ORDER BY id")).all() == [
            (1, "Existing", "existing", "original-hash", "USER"), (2, "existing", "legacy:2", "second-hash", "USER")]
        old_session = connection.execute(sql("SELECT token_hash, user_id, public_id FROM sessions")).one()
        assert old_session[:2] == ("old-token-hash", 1) and len(old_session.public_id) == 32
        assert connection.execute(sql("SELECT subject FROM audit_logs")).scalar_one() == "42"
    engine.dispose()

