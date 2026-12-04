from alembic import context

from reconx.db import Base, DATABASE_URL, engine


def migrate(connection=None):
    options = {"connection": connection} if connection is not None else {"url": DATABASE_URL, "literal_binds": True}
    context.configure(**options, target_metadata=Base.metadata)
    with context.begin_transaction():
        context.run_migrations()


if context.is_offline_mode():
    migrate()
else:
    with engine.connect() as connection:
        migrate(connection)

