"""Regression fixture: test files must NOT be flagged as 'No tests'.

FastPlay bug: STRING_PATTERNS[49] = ['test_'] is a raw substring search.
It fires on:
  - actual test functions      (def test_empty_log_verifies(...))
  - enum values containing the word  (Enum("inspection", "hold_point", "test_point"))
  - any identifier containing the substring

Observed on Maharlika: 283 'No tests' findings, 281 on test-named files,
278 with 'def test_' in the snippet. All 283 rated 'high'.

This fixture asserts the CORRECT behaviour: a file that IS a test file
produces zero 'No tests' findings.
"""
import pytest


@pytest.fixture
def db_session():
    """Pytest fixture — a test-support fixture, not a test itself."""
    return None


def test_empty_log_verifies(db_session):
    """An actual test function. Must not be flagged 'No tests'."""
    result = True
    assert result is True


def test_first_entry_links_to_genesis(db_session):
    """A second actual test function."""
    entry = {"seq": 1}
    assert entry["seq"] == 1


class TestAuditChain:
    """A test class with methods."""

    def test_each_entry_links_to_the_previous(self):
        assert True

    def test_hashes_are_distinct_per_entry(self):
        assert True


# Enum value containing the substring 'test' — must not fire either.
INSPECTION_TYPES = ("inspection", "hold_point", "witness_point", "test_point")


def helper_not_a_test():
    """A plain helper. Also must not be flagged (it is not a test file)."""
    return 42
