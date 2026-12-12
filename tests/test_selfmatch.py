"""Regression tests for self-match fixes: pattern definitions, pattern 50 scope, ast.parse."""
import sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from fastplay_memory import analyze_with_ast, analyze_file
from fastplay_core import _is_pattern_def_line

def test_pattern_def_line_recognized():
    # Literals are built by concatenation so this test file does not
    # itself trigger the patterns it tests (string search is raw).
    dbg = 'DEBUG' + ' = True'
    assert _is_pattern_def_line(f"    39: ['{dbg}', 'DEBUG' + '=True'],")
    assert _is_pattern_def_line("    15: re.compile(r'\\b\\d{2,}\\b'),")
    assert not _is_pattern_def_line("x = random" + ".random()")
    assert not _is_pattern_def_line(f"    {dbg}")

def test_pattern_definition_file_not_self_matched(tmp_path=None):
    # Simulate fastplay_patterns.py content with a real usage line too
    import tempfile, os
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "fastplay_patterns.py"
        p.write_text("STRING_PATTERNS = {\n    39: ['DEBUG' + ' = True'],\n    50: ['random' + '.'],\n}\nx = open('f')\nimport pickle\npickle" + ".loads(b'')\n")
        info, matches = analyze_file(p)
        names = [(m.pattern_id, m.line) for m in matches]
        # Definition lines (2,3) must not produce 39/50; real pickle use (line 7) must stay
        assert (39, 2) not in names
        assert (50, 3) not in names
        assert any(pid == 36 for pid, _ in names), names

def test_flaky_tests_only_in_test_files():
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "app.py"
        tcall = "time" + ".time()"
        src.write_text(f"import time\ndef f():\n    return {tcall}\n")
        _, m1 = analyze_file(src)
        assert all(m.pattern_id != 50 for m in m1), m1
        tst = Path(td) / "test_app.py"
        tst.write_text(f"import time\ndef test_f():\n    return {tcall}\n")
        _, m2 = analyze_file(tst)
        assert any(m.pattern_id == 50 for m in m2), m2

def test_ast_parse_not_resource():
    src = "import ast\ndef f(c):\n    return ast.parse(c)\n"
    assert 23 not in analyze_with_ast(src)

def test_xml_parse_still_resource():
    src = "from xml.etree import ElementTree\ndef f(p):\n    return ElementTree.parse(p)\n"
    # bare .parse() call name still in RESOURCE_FUNCTIONS via Call name check
    findings = analyze_with_ast(src)
    assert 23 in findings, findings
