"""Rule-quality regression tests for FastPlay (part 1: R1, R2).

Pin the CORRECT behaviour for defects found by triaging the Maharlika scan.

  R1  'No tests' fires on test files and on enum values containing 'test'
  R2  'Missing authorization' fires on ORM models, migrations, and tests

Run:  python -m pytest tests/test_rule_quality.py -v
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastplay_memory import (  # noqa: E402
    PATTERN_META,
    analyze_file,
    detect_string_patterns,
)

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "rule_quality"


def _matches_for(fixture_name):
    """Run the full per-file pipeline and return the list of PatternMatch."""
    _info, matches = analyze_file(FIXTURES / fixture_name)
    return matches


class TestR1NoTests:
    def test_no_tests_never_fires_on_a_test_file(self):
        """A file that IS a test file must produce zero 'No tests' findings.

        Defect: STRING_PATTERNS[49] = ['test_'] is a raw substring search, so
        `def test_empty_log_verifies(...)` matches and is flagged as having no
        tests. Maharlika: 283 findings, 281 on test-named files.
        """
        matches = _matches_for("test_files_not_flagged.py")
        offenders = [m for m in matches if m.name == "No tests"]
        assert not offenders, (
            f"'No tests' fired {len(offenders)}x on a test file: "
            f"{[(m.line, m.snippet[:60]) for m in offenders]}"
        )

    def test_no_tests_does_not_fire_on_enum_value_containing_test(self):
        """Enum("...", "test_point") must not be read as a missing test."""
        content = (
            'INSPECTION_TYPES = ("inspection", "hold_point", '
            '"witness_point", "test_point")\n'
        )
        findings = detect_string_patterns(content)
        assert 49 not in findings, (
            "Pattern 49 fired on an enum value containing 'test'."
        )

    def test_no_tests_is_not_high_severity(self):
        """A missing-test observation is not a high-severity defect."""
        meta = PATTERN_META.get(49)
        assert meta is not None, "Pattern 49 missing from PATTERN_META"
        _name, _category, severity, _fix = meta
        assert severity != "high", (
            f"'No tests' is rated '{severity}'; must not be high."
        )


class TestR2MissingAuthorization:
    def test_no_authz_on_orm_model_definitions(self):
        """Column() declarations have no caller and no authz decision."""
        matches = _matches_for("no_authz_on_non_boundaries.py")
        offenders = [m for m in matches if m.name == "Missing authorization"]
        assert not offenders, (
            f"'Missing authorization' fired {len(offenders)}x: "
            f"{[(m.line, m.snippet[:60]) for m in offenders]}"
        )

    def test_no_authz_on_migration_ddl(self):
        """Alembic DDL must not be flagged as missing authorization."""
        content = (
            "def upgrade() -> None:\n"
            "    op.create_table('t',\n"
            "        sa.Column('user_id', sa.Integer(), nullable=False),\n"
            "        sa.Column('account_id', sa.Integer(), nullable=True),\n"
            "    )\n"
        )
        findings = detect_string_patterns(content)
        assert 38 not in findings, (
            "Pattern 38 fired on migration DDL."
        )

    def test_no_authz_on_test_files(self):
        """Test files constructing model instances are not request handlers."""
        content = (
            "def _make_session(user_id):\n"
            "    return RefreshTokenSession(user_id=user_id)\n"
        )
        findings = detect_string_patterns(content)
        assert 38 not in findings, (
            "Pattern 38 fired on a test helper."
        )


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
