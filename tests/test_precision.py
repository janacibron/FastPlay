"""Regression tests for the precision pass (pattern 26 / 54 / visit_While)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from fastplay_memory import analyze_with_ast, detect_string_patterns

def test_singleton_rebinding_not_memory_leak():
    src = "_log = None\ndef get():\n    global _log\n    if _log is None:\n        _log = object()\n    return _log\n"
    assert 54 not in analyze_with_ast(src)

def test_global_append_is_memory_leak():
    src = "CACHE = []\ndef add(x):\n    global CACHE\n    CACHE.append(x)\n"
    assert 54 in analyze_with_ast(src)

def test_global_append_then_clear_is_not_leak():
    src = "CACHE = []\ndef add(x):\n    global CACHE\n    CACHE.append(x)\n    CACHE.clear()\n"
    assert 54 not in analyze_with_ast(src)

def test_while_true_with_break_not_infinite():
    src = "def f():\n    while True:\n        x = input()\n        if x:\n            break\n"
    assert 26 not in analyze_with_ast(src)

def test_while_true_without_break_is_infinite():
    src = "def f():\n    while True:\n        x = input()\n"
    assert 26 in analyze_with_ast(src)

def test_break_in_nested_function_does_not_count():
    src = ("def f():\n    while True:\n        def g():\n            for i in []:\n                break\n        g()\n")
    assert 26 in analyze_with_ast(src)

def test_while_nested_in_for_is_nested_loop():
    src = "def f():\n    for i in a:\n        while x:\n            print(i)\n"
    assert 2 in analyze_with_ast(src)

def test_string_search_no_longer_flags_while_or_global():
    src = "while True:\n    pass\nglobal x\n"
    found = detect_string_patterns(src)
    flat = {pid for pids in found.values() for pid in pids}
    assert 26 not in flat
    assert 54 not in flat

def test_fixture_dirs_excluded_from_discovery():
    from fastplay_config import EXCLUDE_DIRS
    for d in ("fixtures", "benchmarks", "scans", "reports"):
        assert d in EXCLUDE_DIRS



def test_nested_function_inside_loop_is_not_n_plus_one():
    src = """def outer(session, records):
    for record in records:
        def helper():
            return session.execute(select(T).where(T.id == record.id))
        register(helper)
"""
    findings = analyze_with_ast(src, "probe.py")
    assert 3 not in findings


def test_nested_function_inside_with_detects_unmanaged_resource():
    src = """def outer():
    with open("outer.txt") as outer_file:
        def helper():
            f = open("inner.txt")
            return f
        register(helper)
"""
    findings = analyze_with_ast(src, "probe.py")
    assert 23 in findings
    assert findings[23] == [4]


def test_async_nested_function_inside_loop_is_not_n_plus_one():
    src = """async def outer(session, records):
    for record in records:
        async def helper():
            return await session.execute(select(T).where(T.id == record.id))
        register(helper)
"""
    findings = analyze_with_ast(src, "probe.py")
    assert 3 not in findings


def test_async_nested_function_inside_with_detects_unmanaged_resource():
    src = """async def outer():
    with open("outer.txt") as outer_file:
        async def helper():
            f = open("inner.txt")
            return f
        register(helper)
"""
    findings = analyze_with_ast(src, "probe.py")
    assert 23 in findings
    assert findings[23] == [4]


def test_nested_function_loop_depth_starts_at_function_boundary():
    src = """def outer():
    for outer_item in outer_items:
        def helper():
            for first in first_items:
                for second in second_items:
                    pass
        register(helper)
"""
    findings = analyze_with_ast(src, "probe.py")
    assert findings.get(2) == [5]


def test_enclosing_loop_state_restored_after_nested_function():
    src = """def outer(session, records):
    for record in records:
        def helper():
            return session.execute(select(T).where(T.id == record.id))
        register(helper)
        session.execute(select(T).where(T.id == record.id))
"""
    findings = analyze_with_ast(src, "probe.py")
    assert findings.get(3) == [6]


def test_enclosing_with_state_restored_after_nested_function():
    src = """def outer():
    with open("outer.txt") as outer_file:
        def helper():
            f = open("inner.txt")
            return f
        outer_other = open("also-managed-by-with-context.txt")
"""
    findings = analyze_with_ast(src, "probe.py")
    assert findings.get(23) == [4]
