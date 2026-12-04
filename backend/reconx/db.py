import os
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import Boolean, ForeignKey, Integer, JSON, String, Text, UniqueConstraint, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

DEFAULT_DB = Path(__file__).resolve().parents[1] / "reconx.sqlite3"
DATABASE_URL = os.getenv("RECONX_DATABASE_URL", f"sqlite:///{DEFAULT_DB.as_posix()}")
engine = create_engine(DATABASE_URL, pool_pre_ping=True)
if engine.dialect.name == "sqlite":
    from sqlalchemy import event

    @event.listens_for(engine, "connect")
    def configure_sqlite(connection, _):
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA busy_timeout=5000")


Session = sessionmaker(engine, expire_on_commit=False)


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class Base(DeclarativeBase):
    def data(self, *exclude):
        return {column.key: getattr(self, column.key) for column in self.__table__.columns
                if column.key not in exclude}


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    username_key: Mapped[str | None] = mapped_column(String(80), unique=True, index=True,
                                                    default=lambda context: context.get_current_parameters()["username"].lower())
    full_name: Mapped[str | None] = mapped_column(String(100))
    email: Mapped[str | None] = mapped_column(String(254), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(200))
    role: Mapped[str] = mapped_column(String(8), default="USER", server_default="USER")
    account_status: Mapped[str] = mapped_column(String(12), default="active", server_default="active")
    email_verified_at: Mapped[str | None] = mapped_column(String(40))
    terms_accepted_at: Mapped[str | None] = mapped_column(String(40))
    created_at: Mapped[str | None] = mapped_column(String(40), default=now)
    updated_at: Mapped[str | None] = mapped_column(String(40), default=now)
    last_login_at: Mapped[str | None] = mapped_column(String(40))


class LoginSession(Base):
    __tablename__ = "sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    expires: Mapped[int] = mapped_column(Integer)
    public_id: Mapped[str | None] = mapped_column(String(32), unique=True, index=True)
    created_at: Mapped[str | None] = mapped_column(String(40), default=now)
    client: Mapped[str | None] = mapped_column(String(64))
    agent: Mapped[str | None] = mapped_column(String(240))


class AccountToken(Base):
    __tablename__ = "account_tokens"
    __table_args__ = (UniqueConstraint("user_id", "purpose"),)
    digest: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    purpose: Mapped[str] = mapped_column(String(20))
    email: Mapped[str] = mapped_column(String(254))
    expires: Mapped[int] = mapped_column(Integer)


class AuthEvent(Base):
    __tablename__ = "auth_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), index=True)
    actor_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    action: Mapped[str] = mapped_column(String(60))
    client: Mapped[str | None] = mapped_column(String(64))
    at: Mapped[str] = mapped_column(String(40), default=now)


class SecurityPolicy(Base):
    __tablename__ = "security_policy"
    id: Mapped[int] = mapped_column(primary_key=True)
    registration_enabled: Mapped[bool] = mapped_column(Boolean)
    scanning_enabled: Mapped[bool] = mapped_column(Boolean)
    scans_per_minute: Mapped[int] = mapped_column(Integer)
    approved_scopes: Mapped[list | None] = mapped_column(JSON)


class Scope(Base):
    __tablename__ = "authorized_scopes"
    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    networks: Mapped[list] = mapped_column(JSON)
    authorization: Mapped[str] = mapped_column(Text)


class Target(Base):
    __tablename__ = "targets"
    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    scope_id: Mapped[int] = mapped_column(ForeignKey("authorized_scopes.id"))
    name: Mapped[str] = mapped_column(String(100))
    address: Mapped[str] = mapped_column(String(253))
    description: Mapped[str] = mapped_column(Text)
    environment: Mapped[str] = mapped_column(String(30))
    created_at: Mapped[str] = mapped_column(String(40), default=now)


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[int] = mapped_column(primary_key=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), index=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    name: Mapped[str] = mapped_column(String(100))
    profile: Mapped[str] = mapped_column(String(30))
    ports: Mapped[str] = mapped_column(String(1600))
    identify: Mapped[bool] = mapped_column(Boolean)
    dns: Mapped[bool] = mapped_column(Boolean)
    status: Mapped[str] = mapped_column(String(24), default="queued", index=True)
    created_at: Mapped[str] = mapped_column(String(40), default=now)
    started_at: Mapped[str | None] = mapped_column(String(40))
    finished_at: Mapped[str | None] = mapped_column(String(40))
    scope: Mapped[list | None] = mapped_column(JSON)
    error: Mapped[str | None] = mapped_column(Text)


class ScanEvent(Base):
    __tablename__ = "scan_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    at: Mapped[str] = mapped_column(String(40), default=now)
    message: Mapped[str] = mapped_column(Text)


class Host(Base):
    __tablename__ = "hosts"
    __table_args__ = (UniqueConstraint("scan_id", "ip"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    ip: Mapped[str] = mapped_column(String(15), index=True)
    hostname: Mapped[str | None] = mapped_column(String(253))
    mac: Mapped[str | None] = mapped_column(String(20))
    vendor: Mapped[str | None] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(20))
    reason: Mapped[str | None] = mapped_column(String(80))
    observed_at: Mapped[str] = mapped_column(String(40), default=now)


class Port(Base):
    __tablename__ = "ports"
    __table_args__ = (UniqueConstraint("host_id", "number", "protocol"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id"), index=True)
    number: Mapped[int] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(10))
    state: Mapped[str] = mapped_column(String(30))
    reason: Mapped[str | None] = mapped_column(String(80))


class Service(Base):
    __tablename__ = "services"
    port_id: Mapped[int] = mapped_column(ForeignKey("ports.id"), primary_key=True)
    name: Mapped[str | None] = mapped_column(String(100))
    product: Mapped[str | None] = mapped_column(String(200))
    version: Mapped[str | None] = mapped_column(String(200))
    method: Mapped[str | None] = mapped_column(String(20))
    confidence: Mapped[int | None] = mapped_column(Integer)
    os_type: Mapped[str | None] = mapped_column(String(200))
    device_type: Mapped[str | None] = mapped_column(String(200))


class DnsRecord(Base):
    __tablename__ = "dns_records"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    query: Mapped[str] = mapped_column(String(253))
    kind: Mapped[str] = mapped_column(String(10))
    value: Mapped[str] = mapped_column(Text)
    ttl: Mapped[int] = mapped_column(Integer)


class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id"), index=True)
    port_id: Mapped[int] = mapped_column(ForeignKey("ports.id"))
    title: Mapped[str] = mapped_column(String(200))
    severity: Mapped[str] = mapped_column(String(20))
    category: Mapped[str] = mapped_column(String(40))
    evidence: Mapped[str] = mapped_column(Text)
    explanation: Mapped[str] = mapped_column(Text)
    mitigation: Mapped[str] = mapped_column(Text)
    detected_at: Mapped[str] = mapped_column(String(40), default=now)


class Report(Base):
    __tablename__ = "reports"
    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"))
    baseline_id: Mapped[int | None] = mapped_column(ForeignKey("scans.id"))
    kind: Mapped[str] = mapped_column(String(40))
    created_at: Mapped[str] = mapped_column(String(40), default=now)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    action: Mapped[str] = mapped_column(String(60))
    subject: Mapped[str] = mapped_column(String(120))
    at: Mapped[str] = mapped_column(String(40), default=now)

