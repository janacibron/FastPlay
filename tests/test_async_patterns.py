"""Tests for async function pattern detection in FastPlay AST scanner.

Covers patterns 8, 11, 12, 16, 18, 20, 31 for async functions.
Also covers pattern 41 self-match suppression.
"""
import ast
import sys
from pathlib import Path

# Add parent to path so we can import fastplay_memory
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastplay_memory import analyze_with_ast, ASTPatternDetector


# ---------------------------------------------------------------------------
# Async twin tests — each pattern that works for sync must work for async
# ---------------------------------------------------------------------------

def test_async_recursion_pattern_8():
    """Pattern 8: recursion without memoization — async version."""
    src = """
async def rec(n):
    return await rec(n-1)
"""
    findings = analyze_with_ast(src)
    assert 8 in findings, f"Pattern 8 (recursion) not detected in async function. Got: {findings.keys()}"


def test_async_long_method_pattern_11():
    """Pattern 11: long method (>30 lines) — async version."""
    src = """
async def long_async():
    x = 1
    x = 2
    x = 3
    x = 4
    x = 5
    x = 6
    x = 7
    x = 8
    x = 9
    x = 10
    x = 11
    x = 12
    x = 13
    x = 14
    x = 15
    x = 16
    x = 17
    x = 18
    x = 19
    x = 20
    x = 21
    x = 22
    x = 23
    x = 24
    x = 25
    x = 26
    x = 27
    x = 28
    x = 29
    x = 30
    x = 31
    return x
"""
    findings = analyze_with_ast(src)
    assert 11 in findings, f"Pattern 11 (long method) not detected in async function. Got: {findings.keys()}"


def test_async_long_params_pattern_16():
    """Pattern 16: long parameter list (>5) — async version."""
    src = """
async def many_params(a, b, c, d, e, f, g):
    return a
"""
    findings = analyze_with_ast(src)
    assert 16 in findings, f"Pattern 16 (long params) not detected in async function. Got: {findings.keys()}"


def test_async_missing_docstring_pattern_18():
    """Pattern 18: missing docstring — async version."""
    src = """
async def no_docstring():
    return 42
"""
    findings = analyze_with_ast(src)
    assert 18 in findings, f"Pattern 18 (missing docstring) not detected in async function. Got: {findings.keys()}"


def test_async_dead_code_pattern_20():
    """Pattern 20: dead code after return — async version."""
    src = """
async def dead():
    return 1
    print("unreachable")
"""
    findings = analyze_with_ast(src)
    assert 20 in findings, f"Pattern 20 (dead code) not detected in async function. Got: {findings.keys()}"


def test_async_mutable_default_pattern_31():
    """Pattern 31: mutable default args — async version."""
    src = """
async def bad_default(items=[]):
    return items
"""
    findings = analyze_with_ast(src)
    assert 31 in findings, f"Pattern 31 (mutable default) not detected in async function. Got: {findings.keys()}"


def test_async_method_in_class_pattern_12():
    """Pattern 12: god class — async methods should count toward method total."""
    src = """
class MyClass:
    def __init__(self):
        pass
    async def method1(self):
        pass
    async def method2(self):
        pass
    async def method3(self):
        pass
    async def method4(self):
        pass
    async def method5(self):
        pass
    async def method6(self):
        pass
    async def method7(self):
        pass
    async def method8(self):
        pass
    async def method9(self):
        pass
    async def method10(self):
        pass
    async def method11(self):
        pass
    async def method12(self):
        pass
    async def method13(self):
        pass
    async def method14(self):
        pass
    async def method15(self):
        pass
    async def method16(self):
        pass
"""
    findings = analyze_with_ast(src)
    assert 12 in findings, f"Pattern 12 (god class) not detected with async methods. Got: {findings.keys()}"


# ---------------------------------------------------------------------------
# Pattern 41 self-match suppression
# ---------------------------------------------------------------------------

def test_pattern_41_self_match_suppressed():
    """Pattern 41 should not fire on the scanner's own source code."""
    scanner_path = Path(__file__).resolve().parent.parent / "fastplay_memory.py"
    src = scanner_path.read_text(encoding="utf-8", errors="ignore")
    findings = analyze_with_ast(src)
    # The scanner's own source contains 'http://' literals in visit_Call/visit_Constant
    # These should NOT be flagged
    assert 41 not in findings, (
        f"Pattern 41 (HTTP without TLS) self-match not suppressed. "
        f"Lines: {findings.get(41, [])}"
    )


def test_pattern_41_still_detects_real_http():
    """Pattern 41 should still detect real http:// in non-scanner code."""
    src = """
def fetch_data():
    url = "http://example.com/api"
    return url
"""
    findings = analyze_with_ast(src)
    assert 41 in findings, f"Pattern 41 not detecting real http:// URL. Got: {findings.keys()}"


# ---------------------------------------------------------------------------
# Sync regression — ensure sync patterns still work
# ---------------------------------------------------------------------------

def test_sync_recursion_still_works():
    src = """
def rec(n):
    return rec(n-1)
"""
    findings = analyze_with_ast(src)
    assert 8 in findings


def test_sync_long_method_still_works():
    src = """
def long_sync():
    x = 1
    x = 2
    x = 3
    x = 4
    x = 5
    x = 6
    x = 7
    x = 8
    x = 9
    x = 10
    x = 11
    x = 12
    x = 13
    x = 14
    x = 15
    x = 16
    x = 17
    x = 18
    x = 19
    x = 20
    x = 21
    x = 22
    x = 23
    x = 24
    x = 25
    x = 26
    x = 27
    x = 28
    x = 29
    x = 30
    x = 31
    return x
"""
    findings = analyze_with_ast(src)
    assert 11 in findings


def test_sync_long_params_still_works():
    src = """
def many(a, b, c, d, e, f, g):
    return a
"""
    findings = analyze_with_ast(src)
    assert 16 in findings


def test_sync_missing_docstring_still_works():
    src = """
def no_doc():
    return 42
"""
    findings = analyze_with_ast(src)
    assert 18 in findings


def test_sync_dead_code_still_works():
    src = """
def dead():
    return 1
    print("unreachable")
"""
    findings = analyze_with_ast(src)
    assert 20 in findings


def test_sync_mutable_default_still_works():
    src = """
def bad(items=[]):
    return items
"""
    findings = analyze_with_ast(src)
    assert 31 in findings


# ---------------------------------------------------------------------------
# Edge cases
# ---------------------------------------------------------------------------

def test_async_with_docstring_no_pattern_18():
    """Async function WITH docstring should NOT trigger pattern 18."""
    src = '''
async def has_doc():
    """This is a docstring."""
    return 42
'''
    findings = analyze_with_ast(src)
    assert 18 not in findings, f"Pattern 18 falsely triggered on async with docstring. Got: {findings.get(18)}"


def test_async_with_five_params_no_pattern_16():
    """Async function with exactly 5 params should NOT trigger pattern 16."""
    src = """
async def five_params(a, b, c, d, e):
    return a
"""
    findings = analyze_with_ast(src)
    assert 16 not in findings, f"Pattern 16 falsely triggered on 5-param async. Got: {findings.get(16)}"


def test_async_with_no_mutable_default_no_pattern_31():
    """Async function with None default should NOT trigger pattern 31."""
    src = """
async def good_default(items=None):
    return items
"""
    findings = analyze_with_ast(src)
    assert 31 not in findings, f"Pattern 31 falsely triggered on None default. Got: {findings.get(31)}"


# ---------------------------------------------------------------------------
# async for / async with — separate node types
# ---------------------------------------------------------------------------

def test_async_for_nested_loops_pattern_2():
    """Pattern 2: nested async for loops should be detected."""
    src = """
async def f():
    async for i in aiter:
        async for j in biter:
            print(i, j)
"""
    findings = analyze_with_ast(src)
    assert 2 in findings, f"Pattern 2 (nested loops) not detected for async for. Got: {findings.keys()}"


def test_async_with_no_pattern_23():
    """Pattern 23: async with should NOT flag resource not closed."""
    src = """
async def f():
    async with aiofiles.open("file") as fh:
        data = await fh.read()
"""
    findings = analyze_with_ast(src)
    assert 23 not in findings, f"Pattern 23 falsely triggered on async with. Got: {findings.get(23)}"


def test_sync_with_still_no_pattern_23():
    """Pattern 23: sync with should still NOT flag resource not closed."""
    src = """
def f():
    with open("file") as fh:
        data = fh.read()
"""
    findings = analyze_with_ast(src)
    assert 23 not in findings, f"Pattern 23 falsely triggered on sync with. Got: {findings.get(23)}"


# ---------------------------------------------------------------------------
# AST-only pattern set — pinned so skipped_files can depend on it
# ---------------------------------------------------------------------------

def test_ast_only_pattern_set_is_exact():
    """The set of AST-only patterns must be exactly these IDs.

    These patterns have no string/regex/contextual emission path, so they
    vanish entirely when ast.parse fails. skipped_files will report them.

    Rule-quality patch: patterns 3 (N+1), 49 (No tests), and 59 (Timing
    attack) were moved from raw string search to AST detection, because the
    string forms produced systematic false positives (single queries flagged
    as N+1, test functions flagged as untested, hashed lookups flagged as
    timing attacks). They are now AST-only by design.
    """
    expected = {1, 3, 8, 11, 12, 16, 18, 20, 21, 22, 23, 31, 41, 49, 55, 59}
    # Derive from the code: run all four layers on a source that triggers
    # every AST-only pattern, and check that no other layer emits them.
    src = """
def rec(n):
    return rec(n-1)
def long_method():
    x = 1
    x = 2
    x = 3
    x = 4
    x = 5
    x = 6
    x = 7
    x = 8
    x = 9
    x = 10
    x = 11
    x = 12
    x = 13
    x = 14
    x = 15
    x = 16
    x = 17
    x = 18
    x = 19
    x = 20
    x = 21
    x = 22
    x = 23
    x = 24
    x = 25
    x = 26
    x = 27
    x = 28
    x = 29
    x = 30
    x = 31
    return x
def many_params(a, b, c, d, e, f, g):
    return a
def no_docstring():
    return 42
def dead_code():
    return 1
    print("unreachable")
def mutable_default(items=[]):
    return items
class GodClass:
    def __init__(self): pass
    def m1(self): pass
    def m2(self): pass
    def m3(self): pass
    def m4(self): pass
    def m5(self): pass
    def m6(self): pass
    def m7(self): pass
    def m8(self): pass
    def m9(self): pass
    def m10(self): pass
    def m11(self): pass
    def m12(self): pass
    def m13(self): pass
    def m14(self): pass
    def m15(self): pass
    def m16(self): pass
def resource_leak():
    f = open("file.txt")
    return f
def http_url():
    url = "http://example.com"
    return url
def io_in_loop():
    for i in range(10):
        f = open("file.txt")
        f.close()
try:
    x = 1
finally:
    pass
def bare_except():
    try:
        y = 1
    except:
        pass
def many_opens():
    a = open("a")
    b = open("b")
    c = open("c")
    d = open("d")
def db_call_in_loop(session, records):
    for record in records:
        session.execute(select(T).where(T.id == record.id))
def raw_secret_compare(stored_password, provided_password):
    return stored_password == provided_password
"""
    # Collect all layer outputs
    from fastplay_memory import detect_string_patterns, detect_contextual_patterns, detect_regex_patterns
    all_non_ast = set()
    for layer_fn in [detect_string_patterns, detect_contextual_patterns, detect_regex_patterns]:
        all_non_ast.update(layer_fn(src).keys())

    ast_findings = analyze_with_ast(src)
    ast_only = set(ast_findings.keys()) - all_non_ast

    assert ast_only == expected, (
        f"AST-only set mismatch.\n"
        f"  Missing from AST-only: {expected - ast_only}\n"
        f"  Extra in AST-only: {ast_only - expected}"
    )
