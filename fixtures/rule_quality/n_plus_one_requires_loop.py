"""Regression fixture: N+1 must require an actual repeated query in a loop.

FastPlay bug: STRING_PATTERNS[3] = ['execute(', 'cursor.execute('] fires on
ANY database call, with no loop context. Observed on Maharlika:
  - op.execute("ALTER TYPE ... ADD VALUE ...")  — Alembic DDL, not a query
  - db.execute(select(...))                    — a single lookup, no loop

This fixture asserts the CORRECT behaviour: a single DB call is not N+1;
a DB call inside a loop over records IS.
"""
import sqlalchemy
from sqlalchemy import select


# --- These must NOT be flagged as N+1 ---

def single_lookup(session, token_hash):
    """One query. Not N+1."""
    return session.execute(
        select(sqlalchemy.text("1")).where(sqlalchemy.text("hash = :h"))
    )


def migration_ddl():
    """Alembic DDL executed once at migration time. Not a query, not N+1."""
    op_execute("ALTER TYPE reminder_status ADD VALUE IF NOT EXISTS 'cancelled'")


def op_execute(sql):
    return sql


# --- This SHOULD be flagged as N+1 ---

def loop_over_records(session, records):
    """A query inside a loop over records — the real N+1 shape."""
    results = []
    for record in records:
        row = session.execute(
            select(sqlalchemy.text("1")).where(sqlalchemy.text("id = :i"))
        )
        results.append(row)
    return results
