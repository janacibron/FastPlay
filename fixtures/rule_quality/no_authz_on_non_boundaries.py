"""Regression fixture: migrations, ORM models, and tests are not request
boundaries, so 'Missing authorization' must not fire on them.

FastPlay bug: STRING_PATTERNS[38] = ['user_id', 'account_id', 'owner_id']
is a raw substring search. It fires on:
  - SQLAlchemy Column() declarations in ORM models
  - Alembic migration DDL (sa.Column('user_id', ...))
  - test files that construct model instances

Observed on Maharlika: 13 of 20 'Missing authorization' findings landed on
migrations, ORM model definitions, or test files. All false positives —
a column definition has no caller and no authorization decision.

This fixture asserts the CORRECT behaviour.
"""
from sqlalchemy import Column, Integer, String, ForeignKey, Enum, UniqueConstraint, Index


class RefreshTokenSession:
    """ORM model definition — not a request boundary."""

    __tablename__ = "refresh_token_sessions"
    __table_args__ = (
        UniqueConstraint("token_hash", name="uq_refresh_token_hash"),
        Index("ix_refresh_sessions_user_active", "user_id", "revoked_at"),
    )

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    token_hash = Column(String(64), nullable=False)
    family_id = Column(String(36), nullable=False, index=True)


class Inspection:
    """Enum value containing the substring 'test' — must not fire 'No tests'."""

    inspection_type = Column(
        Enum("inspection", "hold_point", "witness_point", "test_point", name="inspection_type"),
        nullable=False,
    )


# Alembic-style migration DDL — the exact shape that produced false positives.
def upgrade() -> None:
    """Migration body. No request boundary, no caller."""
    columns = [
        "sa.Column('id', sa.Integer(), nullable=False)",
        "sa.Column('user_id', sa.Integer(), nullable=False)",
        "sa.Column('account_id', sa.Integer(), nullable=True)",
    ]
    return columns


# Test-file shape: constructing model instances with user_id.
def _make_session(user_id):
    return RefreshTokenSession(user_id=user_id, token_hash="x" * 64)
