"""Golden snapshot test for FastPlay scanner fixtures.

Runs the AST detector on each fixture file and compares against golden.json.
Regenerate with: python tests/test_golden.py --regenerate
"""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastplay_memory import analyze_with_ast

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"
GOLDEN_FILE = FIXTURES_DIR / "golden.json"


def load_golden():
    return json.loads(GOLDEN_FILE.read_text(encoding="utf-8"))


def scan_fixture(filepath):
    content = filepath.read_text(encoding="utf-8")
    findings = analyze_with_ast(content)
    entries = []
    for pid, lines in sorted(findings.items()):
        for line in sorted(lines):
            entries.append([pid, line])
    return entries


def test_golden_matches_current_behavior():
    golden = load_golden()
    failures = []
    for fixture_path in sorted(FIXTURES_DIR.glob("*.py")):
        name = fixture_path.name
        actual = scan_fixture(fixture_path)
        expected = [tuple(e) for e in golden.get(name, [])]
        actual_tuples = [tuple(e) for e in actual]
        if actual_tuples != expected:
            failures.append(
                f"  {name}:\n"
                f"    expected: {expected}\n"
                f"    actual:   {actual_tuples}"
            )
    if failures:
        pytest.fail("Golden mismatch:\n" + "\n".join(failures))


def test_golden_covers_known_gaps():
    """Pin the known gaps so they don't silently disappear."""
    golden = load_golden()

    # Pattern 8 gap: self.method() recursion not detected
    sync_self = [tuple(e) for e in golden.get("sync_self_recursion.py", [])]
    assert (8, 4) not in sync_self, (
        "Pattern 8 now fires on sync self.rec() — update golden and remove this assertion"
    )

    async_self = [tuple(e) for e in golden.get("async_self_recursion.py", [])]
    assert (8, 5) not in async_self, (
        "Pattern 8 now fires on async self.rec() — update golden and remove this assertion"
    )

    # Pattern 16 gap: keyword-only params not counted
    kw_only = [tuple(e) for e in golden.get("keyword_only_params.py", [])]
    assert (16, 4) not in kw_only, (
        "Pattern 16 now fires on keyword-only params — update golden and remove this assertion"
    )

    # Pattern 16 gap: positional-only params not counted
    pos_only = [tuple(e) for e in golden.get("positional_only_params.py", [])]
    assert (16, 4) not in pos_only, (
        "Pattern 16 now fires on positional-only params — update golden and remove this assertion"
    )

    # Other-object recursion should NOT fire pattern 8
    other_obj = [tuple(e) for e in golden.get("other_object_recursion.py", [])]
    assert (8, 4) not in other_obj, (
        "Pattern 8 falsely fires on other-object method call — update golden"
    )
    assert (8, 5) not in other_obj, (
        "Pattern 8 falsely fires on other-object method call — update golden"
    )


def test_golden_covers_async_visitors():
    """Pin the async visitor fix so it can't silently regress."""
    golden = load_golden()

    # async def should be detected (pattern 18: missing docstring)
    async_patterns = [tuple(e) for e in golden.get("async_patterns.py", [])]
    assert (18, 4) in async_patterns, (
        "async def no longer detected — async visitor regressed"
    )

    # async for nested loops should be detected (pattern 2)
    # Note: async_patterns.py has async for inside async for, but the
    # nested loop detection requires _loop_depth >= 2 which needs
    # the async for to be inside another loop. The fixture has
    # async for inside async def, not inside another loop, so
    # pattern 2 may not fire. This is a known limitation.
    # The test_async_patterns.py tests cover the nested case.

    # async with should NOT trigger pattern 23 (resource not closed)
    assert (23, 4) not in async_patterns, (
        "async with falsely flagged as resource not closed — async with visitor regressed"
    )


if __name__ == "__main__":
    if "--regenerate" in sys.argv:
        golden = {}
        for fixture_path in sorted(FIXTURES_DIR.glob("*.py")):
            golden[fixture_path.name] = scan_fixture(fixture_path)
        GOLDEN_FILE.write_text(json.dumps(golden, indent=2) + "\n", encoding="utf-8")
        print(f"Golden regenerated: {GOLDEN_FILE}")
    else:
        sys.exit(pytest.main([__file__, "-v"]))
