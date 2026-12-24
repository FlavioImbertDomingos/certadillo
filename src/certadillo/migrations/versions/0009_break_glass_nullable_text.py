"""Break-glass text fields that may be empty are nullable

Oracle reads '' back as NULL, so an optional text field stored as '' in a
NOT NULL column fails there (see the note at the top of certadillo/db.py).

Revision ID: 0009
Revises: 0008
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0009'
down_revision = '0008'
branch_labels = None
depends_on = None

COLUMNS = (
    ('break_glass_secrets', 'protects', sa.String(length=255)),
    ('break_glass_secrets', 'description', sa.Text()),
    ('custodians', 'share_label', sa.String(length=64)),
    ('unlock_drills', 'notes', sa.Text()),
)


def upgrade() -> None:
    oracle = op.get_bind().dialect.name == "oracle"
    for table, column, type_ in COLUMNS:
        with op.batch_alter_table(table) as b:
            b.alter_column(column, existing_type=type_, nullable=True)
        # Oracle already stores '' as NULL, and cannot compare a CLOB (Text) with '='
        if not oracle:
            op.execute(sa.text(f"UPDATE {table} SET {column} = NULL WHERE {column} = ''"))  # noqa: S608 - names are the constants above


def downgrade() -> None:
    for table, column, type_ in COLUMNS:
        op.execute(sa.text(f"UPDATE {table} SET {column} = '-' WHERE {column} IS NULL"))  # noqa: S608 - constants
        with op.batch_alter_table(table) as b:
            b.alter_column(column, existing_type=type_, nullable=False)
