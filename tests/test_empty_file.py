"""Regression: empty / function-less files must not flag 'No tests' (49)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from fastplay_memory import analyze_with_ast

def test_empty_file_no_no_tests():
    assert 49 not in analyze_with_ast("")

def test_constants_only_no_no_tests():
    assert 49 not in analyze_with_ast("X = 1\nY = 'a'\n")

def test_file_with_function_still_flags_no_tests():
    assert 49 in analyze_with_ast("def f():\n    return 1\n")
