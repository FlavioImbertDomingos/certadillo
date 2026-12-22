"""Approve-ahead CA rollover and CA owners

Revision ID: 0006
Revises: 0005
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0006'
down_revision = '0005'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('cas') as b:
        b.add_column(sa.Column('standby', sa.Boolean(), nullable=False, server_default=sa.false()))
        b.add_column(sa.Column('successor_of', sa.String(length=120), nullable=True))
        b.add_column(sa.Column('owner', sa.String(length=120), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('cas') as b:
        b.drop_column('owner')
        b.drop_column('successor_of')
        b.drop_column('standby')
