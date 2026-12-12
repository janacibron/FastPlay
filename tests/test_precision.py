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
