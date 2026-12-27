"""
Create and update the library's tables.
"""

from collections.abc import Callable

from alembic import command
from alembic.config import Config
from sqlalchemy import Engine


def upgrade(engine: Engine, revision: str = "head") -> None:
    """
    Bring the library's tables to *revision*, by default the newest.

    Call it before the application's own migrations, so that these can refer
    to the library's tables. The version is kept in ``turnstile_version``,
    apart from the application's.
    """
    _run(engine, command.upgrade, revision)


def downgrade(engine: Engine, revision: str) -> None:
    """
    Take the library's tables back to *revision*; ``base`` removes them.
    """
    _run(engine, command.downgrade, revision)


def _run(engine: Engine, action: _Command, revision: str) -> None:
    config = Config()
    config.set_main_option("script_location", "turnstile:migrations")
    with engine.begin() as connection:
        config.attributes["connection"] = connection
        action(config, revision)


type _Command = Callable[[Config, str], None]
