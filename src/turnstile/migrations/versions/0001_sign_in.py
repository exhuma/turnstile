"""
Add sessions, accounts and agent tokens.
"""

import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    """
    Apply the change.
    """
    op.create_table(
        "turnstile_started_sign_in",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "turnstile_browser_session",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ends_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("renew_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("renewing_until", sa.DateTime(timezone=True)),
    )
    for table in ("started_sign_in", "browser_session"):
        op.create_index(
            f"ix_turnstile_{table}_expires_at",
            f"turnstile_{table}",
            ["expires_at"],
        )
    op.create_table(
        "turnstile_account",
        sa.Column("subject", sa.String(255), primary_key=True),
        sa.Column("display_name", sa.String(200), nullable=False),
        sa.Column("email", sa.String(200), nullable=False),
        sa.Column("roles", sa.JSON(), nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True)),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "turnstile_agent_token",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "subject",
            sa.String(255),
            sa.ForeignKey("turnstile_account.subject", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("subject", "name"),
    )


def downgrade() -> None:
    """
    Undo the change.
    """
    for table in (
        "agent_token",
        "account",
        "browser_session",
        "started_sign_in",
    ):
        op.drop_table(f"turnstile_{table}")
