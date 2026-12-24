"""Break-glass secrets, their custodians, and emergency-unlock drills

Revision ID: 0008
Revises: 0007
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import oracle

import certadillo.db

revision = '0008'
down_revision = '0007'
branch_labels = None
depends_on = None

TS = sa.DateTime(timezone=True).with_variant(oracle.TIMESTAMP(timezone=True), 'oracle')


def upgrade() -> None:
    op.create_table('break_glass_secrets',
    sa.Column('id', sa.Integer(), sa.Identity(always=False), nullable=False),
    sa.Column('name', sa.String(length=120), nullable=False),
    sa.Column('kind', sa.String(length=32), nullable=False),
    sa.Column('protects', sa.String(length=255), nullable=False),
    sa.Column('threshold', sa.Integer(), nullable=False),
    sa.Column('owner', sa.String(length=120), nullable=True),
    sa.Column('description', sa.Text(), nullable=False),
    sa.Column('created_at', TS, nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('name')
    )
    op.create_table('custodians',
    sa.Column('id', sa.Integer(), sa.Identity(always=False), nullable=False),
    sa.Column('secret_id', sa.Integer(), nullable=False),
    sa.Column('holder', sa.String(length=120), nullable=False),
    sa.Column('email', sa.String(length=255), nullable=True),
    sa.Column('principal', sa.String(length=120), nullable=True),
    sa.Column('share_label', sa.String(length=64), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('left_at', TS, nullable=True),
    sa.Column('added_by', sa.String(length=120), nullable=False),
    sa.Column('added_at', TS, nullable=False),
    sa.ForeignKeyConstraint(['secret_id'], ['break_glass_secrets.id'], ),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_custodians_secret_id'), 'custodians', ['secret_id'], unique=False)
    op.create_table('unlock_drills',
    sa.Column('id', sa.Integer(), sa.Identity(always=False), nullable=False),
    sa.Column('secret_id', sa.Integer(), nullable=False),
    sa.Column('held_at', TS, nullable=False),
    sa.Column('participants', sa.JSON().with_variant(certadillo.db.JSONText(), 'oracle'), nullable=False),
    sa.Column('outcome', sa.String(length=16), nullable=False),
    sa.Column('notes', sa.Text(), nullable=False),
    sa.Column('recorded_by', sa.String(length=120), nullable=False),
    sa.ForeignKeyConstraint(['secret_id'], ['break_glass_secrets.id'], ),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_unlock_drills_secret_id'), 'unlock_drills', ['secret_id'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_unlock_drills_secret_id'), table_name='unlock_drills')
    op.drop_table('unlock_drills')
    op.drop_index(op.f('ix_custodians_secret_id'), table_name='custodians')
    op.drop_table('custodians')
    op.drop_table('break_glass_secrets')
