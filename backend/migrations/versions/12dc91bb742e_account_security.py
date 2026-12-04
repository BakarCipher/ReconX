"""Add registration, account security, and revocable session metadata."""

import secrets

from alembic import op
import sqlalchemy as sa

revision = "12dc91bb742e"
down_revision = "0430bada636e"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("users") as batch:
        batch.add_column(sa.Column("username_key", sa.String(80), nullable=True))
        batch.add_column(sa.Column("full_name", sa.String(100)))
        batch.add_column(sa.Column("email", sa.String(254)))
        batch.add_column(sa.Column("role", sa.String(8), nullable=False, server_default="USER"))
        batch.add_column(sa.Column("account_status", sa.String(12), nullable=False, server_default="active"))
        for name in ("email_verified_at", "terms_accepted_at", "created_at", "updated_at", "last_login_at"):
            batch.add_column(sa.Column(name, sa.String(40)))

    db = op.get_bind()
    users = sa.table("users", sa.column("id"), sa.column("username"), sa.column("username_key"))
    used = set()
    for id, username in db.execute(sa.select(users.c.id, users.c.username).order_by(users.c.id)).all():
        key = username.lower()
        db.execute(users.update().where(users.c.id == id).values(username_key=key if key not in used else f"legacy:{id}"))
        used.add(key)
    # SQLite cannot rebuild the parent table with foreign keys enabled.
    # Use unique indexes and enforce non-null normalized usernames in application writes.
    op.create_index("ix_users_username_key", "users", ["username_key"], unique=True)
    op.create_index("ix_users_email", "users", ["email"], unique=True)

    with op.batch_alter_table("sessions") as batch:
        batch.add_column(sa.Column("public_id", sa.String(32)))
        batch.add_column(sa.Column("created_at", sa.String(40)))
        batch.add_column(sa.Column("client", sa.String(64)))
        batch.add_column(sa.Column("agent", sa.String(240)))
    sessions = sa.table("sessions", sa.column("token_hash"), sa.column("public_id"))
    for token_hash in db.scalars(sa.select(sessions.c.token_hash)).all():
        db.execute(sessions.update().where(sessions.c.token_hash == token_hash).values(public_id=secrets.token_hex(16)))
    op.create_index("ix_sessions_public_id", "sessions", ["public_id"], unique=True)

    op.create_table(
        "account_tokens",
        sa.Column("digest", sa.String(64), primary_key=True),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("purpose", sa.String(20), nullable=False),
        sa.Column("email", sa.String(254), nullable=False),
        sa.Column("expires", sa.Integer(), nullable=False),
        sa.UniqueConstraint("user_id", "purpose"),
    )
    op.create_index("ix_account_tokens_user_id", "account_tokens", ["user_id"])
    op.create_table(
        "auth_events",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id")),
        sa.Column("actor_id", sa.Integer(), sa.ForeignKey("users.id")),
        sa.Column("action", sa.String(60), nullable=False),
        sa.Column("client", sa.String(64)),
        sa.Column("at", sa.String(40), nullable=False),
    )
    op.create_index("ix_auth_events_user_id", "auth_events", ["user_id"])
    op.create_table(
        "security_policy",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("registration_enabled", sa.Boolean(), nullable=False),
        sa.Column("scanning_enabled", sa.Boolean(), nullable=False),
        sa.Column("scans_per_minute", sa.Integer(), nullable=False),
        sa.Column("approved_scopes", sa.JSON()),
    )


def downgrade():
    op.drop_table("security_policy")
    op.drop_table("auth_events")
    op.drop_table("account_tokens")
    op.drop_index("ix_sessions_public_id", table_name="sessions")
    for name in ("agent", "client", "created_at", "public_id"):
        op.drop_column("sessions", name)
    op.drop_index("ix_users_username_key", table_name="users")
    op.drop_index("ix_users_email", table_name="users")
    for name in ("last_login_at", "updated_at", "created_at", "terms_accepted_at", "email_verified_at",
                 "account_status", "role", "email", "full_name", "username_key"):
        op.drop_column("users", name)

