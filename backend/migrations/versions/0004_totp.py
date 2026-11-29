"""Two-factor authentication (TOTP) for accounts; required for administrators.

- users.totp_secret: the shared secret, set when enrollment starts.
- users.totp_enabled: true once the user confirmed a code from their app.
- users.totp_last_step: the 30-second time step of the last accepted code,
  so a code cannot be replayed.

The secret is stored in clear: anyone who can read the database (a backup,
a dump, a SQL injection) can generate valid codes. Better would be to encrypt
it with a key kept apart from the database, for example a separate
Kubernetes secret read by the app only, so the database alone is not enough.

Revision ID: 0004
Revises: 0003
"""

import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("totp_secret", sa.String(64), nullable=True))
    op.add_column(
        "users", sa.Column("totp_enabled", sa.Boolean(), nullable=False, server_default=sa.false())
    )
    op.add_column("users", sa.Column("totp_last_step", sa.BigInteger(), nullable=True))


def downgrade() -> None:
    op.drop_column("users", "totp_last_step")
    op.drop_column("users", "totp_enabled")
    op.drop_column("users", "totp_secret")
