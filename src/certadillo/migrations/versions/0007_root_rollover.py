"""Root rollover: cross and reverse link certificates

Revision ID: 0007
Revises: 0006
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0007'
down_revision = '0006'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('cas') as b:
        b.add_column(sa.Column('cross_cert_pem', sa.Text(), nullable=True))
        b.add_column(sa.Column('link_cert_pem', sa.Text(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('cas') as b:
        b.drop_column('link_cert_pem')
        b.drop_column('cross_cert_pem')
