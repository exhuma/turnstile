"""
Alembic environment of the library's own tables.
"""

from alembic import context

import turnstile.models  # noqa: F401 - defines the tables
from turnstile.database import Base

context.configure(
    connection=context.config.attributes["connection"],
    target_metadata=Base.metadata,
    version_table="turnstile_version",
)
with context.begin_transaction():
    context.run_migrations()
