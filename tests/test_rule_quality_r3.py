"""Rule-quality regression tests for FastPlay (part 2a: R3).

  R3  'N+1 DB queries' fires on single queries and on Alembic DDL

Run:  python -m pytest tests/test_rule_quality_r3.py -v
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastplay_memory import analyze_with_ast, detect_string_patterns  # noqa: E402


class TestR3NPlusOne:
    def test_single_query_is_not_n_plus_one(self):
        """One db.execute() call is not an N+1 query."""
        content = (
            "def single_lookup(session, token_hash):\n"
            "    return session.execute(\n"
            "        select(T).where(T.token_hash == token_hash)\n"
            "    )\n"
        )
        # The string layer must not fire on a bare 'execute(' any more.
        assert 3 not in detect_string_patterns(content), (
            "String layer still fires on a single query."
        )
        # The AST layer must not fire either — no loop, so no N+1.
        assert 3 not in analyze_with_ast(content, "x.py"), (
            "AST layer fired on a single query with no loop."
        )

    def test_migration_ddl_is_not_n_plus_one(self):
        """Alembic op.execute('ALTER TYPE ...') is DDL, not a query."""
        content = (
            "def upgrade():\n"
            '    op.execute("ALTER TYPE reminder_status ADD VALUE '
            "IF NOT EXISTS 'cancelled'\")\n"
        )
        assert 3 not in detect_string_patterns(content), (
            "String layer fired on Alembic DDL."
        )
        assert 3 not in analyze_with_ast(content, "alembic/versions/abc.py"), (
            "AST layer fired on Alembic DDL."
        )

    def test_query_inside_loop_is_n_plus_one(self):
        """The genuine N+1 shape must still be detected."""
        content = (
            "def loop_over_records(session, records):\n"
            "    results = []\n"
            "    for record in records:\n"
            "        row = session.execute(\n"
            "            select(T).where(T.id == record.id)\n"
            "        )\n"
            "        results.append(row)\n"
            "    return results\n"
        )
        assert 3 in analyze_with_ast(content, "x.py"), (
            "Pattern 3 missed a query inside a loop."
        )


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
