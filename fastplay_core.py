from __future__ import annotations
import ast, json, os, re, sys, time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Dict, List, Optional, Any
from fastplay_config import *
from fastplay_patterns import STRING_PATTERNS, SAFE_REGEX, PATTERN_META
from fastplay_ast import ASTPatternDetector, analyze_with_ast, _is_test_file

_PATTERN_DEF_LINE = re.compile(r'^\s*\d+\s*:\s*(\[|\(|re\.compile|["\'])')

def _is_pattern_def_line(text: str) -> bool:
    """True for lines that DEFINE a pattern, e.g. `39: ['DEBUG = True'],`
    or `15: re.compile(...)`. Such lines contain the matched literal as a
    definition, not as usage — flagging them is self-matching noise."""
    return bool(_PATTERN_DEF_LINE.match(text))

def _filter_self_matches(filepath: Path, lines: list, pid: int, line_numbers: list) -> list:
    """Drop string/regex matches that are pattern definitions, and scope
    pattern 50 (Flaky tests) to test files only — `time.time()` in a CLI
    timer is not a flaky test."""
    out = []
    is_def_file = filepath.name in PATTERN_DEFINITION_FILES
    for ln in line_numbers:
        if is_def_file and 1 <= ln <= len(lines) and _is_pattern_def_line(lines[ln - 1]):
            continue
        if pid == 50 and not _is_test_file(str(filepath)):
            continue
        out.append(ln)
    return out

@dataclass
class FileInfo:
    path: str
    language: str
    lines: int = 0
    classes: int = 0
    functions: int = 0
    imports: List[str] = field(default_factory=list)
    patterns_found: List[str] = field(default_factory=list)
    pattern_match_counts: Dict[str, int] = field(default_factory=dict)
    complexity: int = 0
    docstring_count: int = 0
    comment_lines: int = 0
    blank_lines: int = 0


@dataclass
class PatternMatch:
    pattern_id: int
    name: str
    category: str
    severity: str
    file: str
    line: int = 0
    snippet: str = ""
    fix: str = ""


@dataclass
class ScanResult:
    target: str
    total_files: int = 0
    total_lines: int = 0
    languages: Dict[str, int] = field(default_factory=dict)
    files: List[FileInfo] = field(default_factory=list)
    patterns_detected: Dict[str, int] = field(default_factory=dict)
    patterns_match_counts: Dict[str, int] = field(default_factory=dict)
    top_imports: List[tuple] = field(default_factory=list)
    entry_points: List[str] = field(default_factory=list)
    pattern_matches: List[PatternMatch] = field(default_factory=list)
    category_summary: Dict[str, Dict[str, int]] = field(default_factory=dict)
    scan_time_ms: float = 0.0


@dataclass
class EnrichedUnderstanding:
    target: str
    scan: ScanResult = None
    memory_context: List[str] = field(default_factory=list)
    session_context: List[Dict] = field(default_factory=list)
    known_patterns: List[str] = field(default_factory=list)
    previous_findings: List[str] = field(default_factory=list)
    new_patterns: List[str] = field(default_factory=list)
    confirmed_patterns: List[str] = field(default_factory=list)
    false_positive_patterns: List[str] = field(default_factory=list)
    finding_states: Dict = field(default_factory=dict)
    contradictions: List[Dict] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    prioritized_fixes: List[Dict] = field(default_factory=list)
    summary: str = ""
    enriched: bool = False


# ---------------------------------------------------------------------------
# Fast pattern library lookup
# ---------------------------------------------------------------------------


def get_line_number(content: str, pos: int) -> int:
    """Get 1-indexed line number for a position in content."""
    return content[:pos].count('\n') + 1


def get_snippet(content: str, line: int, context: int = 1) -> str:
    """Get snippet around a line."""
    lines = content.split('\n')
    start = max(0, line - context - 1)
    end = min(len(lines), line + context)
    return '\n'.join(lines[start:end])


def detect_string_patterns(content: str) -> Dict[int, List[int]]:
    """Detect patterns using simple string search. Returns {pattern_id: [line_numbers]}."""
    findings = defaultdict(list)
    lines = content.split('\n')

    for pattern_id, keywords in STRING_PATTERNS.items():
        for kw in keywords:
            # Find all occurrences of keyword
            start = 0
            while True:
                pos = content.find(kw, start)
                if pos == -1:
                    break
                line = content[:pos].count('\n') + 1
                findings[pattern_id].append(line)
                start = pos + len(kw)

    return dict(findings)


def detect_regex_patterns(content: str) -> Dict[int, List[int]]:
    """Detect patterns using pre-compiled safe regex. Returns {pattern_id: [line_numbers]}."""
    findings = defaultdict(list)
    truncated = content[:MAX_CONTENT_BYTES]

    for pattern_id, regex in SAFE_REGEX.items():
        count = 0
        for m in regex.finditer(truncated):
            line = get_line_number(content, m.start())
            findings[pattern_id].append(line)
            count += 1
            if count >= MAX_MATCHES_PER_PATTERN:
                break

    return dict(findings)


def detect_contextual_patterns(content: str) -> Dict[int, List[int]]:
    """Detect patterns that need AST + context analysis."""
    findings = defaultdict(list)

    # Deep nesting > 4 levels
    lines = content.splitlines()
    max_indent = 0
    deep_lines = []
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped and not stripped.startswith('#') and not stripped.startswith('"""') and not stripped.startswith("'''"):
            indent = len(line) - len(line.lstrip())
            if indent > max_indent:
                max_indent = indent
            if indent >= 16:  # 4 levels of 4-space indent
                # Skip docstrings and nested data structures
                if not (stripped.startswith('"') or stripped.startswith("'") or stripped.startswith(')') or stripped.startswith(']') or stripped.startswith('}')):
                    deep_lines.append(i)

    if max_indent >= 16:
        findings[13] = deep_lines[:50]  # cap

    # Nested loops
    in_loop = False
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith('for ') or stripped.startswith('while '):
            if in_loop:
                findings[2].append(i)
            in_loop = True
        elif stripped and not stripped.startswith('#'):
            in_loop = False

    # I/O inside loops (AST-based, not string search)
    # Pattern 1 is now detected via AST: open() inside for/while but NOT inside with
    # See visit_Call in ASTPatternDetector

    # try/except in loops
    in_loop_depth = 0
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith('for ') or stripped.startswith('while '):
            in_loop_depth += 1
        elif stripped == 'try:':
            if in_loop_depth > 0:
                findings[6].append(i)
            in_loop_depth = max(0, in_loop_depth - 1)

    # God module > 500 lines (simple line count, no regex)
    if len(lines) > 500:
        findings[44] = [1]

    # Large test files > 500 lines
    if len(lines) > 500:
        findings[53] = [1]

    # Monolithic function > 50 lines (AST handles this for Python, but fallback for others)
    in_func = False
    func_start = 0
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith('def ') or stripped.startswith('function '):
            if in_func and (i - func_start) > 50:
                findings[48].append(func_start)
            in_func = True
            func_start = i
        elif stripped.startswith('def ') or stripped.startswith('class ') or (not stripped and in_func):
            if in_func and (i - func_start) > 50:
                findings[48].append(func_start)
            in_func = False

    return dict(findings)


def detect_ast_patterns(content: str, filepath: str = "") -> Dict[int, List[int]]:
    """Detect patterns using AST parsing (Python only)."""
    return analyze_with_ast(content, filepath)


# ---------------------------------------------------------------------------
# File analysis
# ---------------------------------------------------------------------------

def detect_language(filepath: Path) -> Optional[str]:
    ext = filepath.suffix.lower()
    lang_map = {
        '.py': 'Python', '.js': 'JavaScript', '.jsx': 'JavaScript',
        '.ts': 'TypeScript', '.tsx': 'TypeScript', '.java': 'Java',
        '.c': 'C', '.h': 'C', '.cpp': 'C++', '.hpp': 'C++',
        '.cc': 'C++', '.go': 'Go', '.rs': 'Rust',
        '.rb': 'Ruby', '.php': 'PHP', '.sh': 'Shell',
        '.bash': 'Shell', '.ps1': 'PowerShell', '.sql': 'SQL',
        '.css': 'CSS', '.scss': 'SCSS', '.html': 'HTML',
        '.htm': 'HTML', '.vue': 'Vue', '.svelte': 'Svelte',
    }
    return lang_map.get(ext)


def analyze_file(filepath: Path) -> tuple:
    """
    Analyze a single file. Returns (FileInfo, list_of_pattern_matches).
    Reads file ONCE and reuses content for all analyses.
    """
    try:
        content = filepath.read_text(encoding='utf-8', errors='ignore')
    except Exception:
        return None, []

    lines = content.splitlines()
    language = detect_language(filepath) or 'Unknown'

    info = FileInfo(
        path=str(filepath),
        language=language,
        lines=len(lines),
        blank_lines=sum(1 for l in lines if not l.strip()),
        comment_lines=sum(1 for l in lines if l.strip().startswith(('#', '//', '/*', '*', '*/', '<!--', '--'))),
    )

    # Count classes, functions, imports based on language
    if language == 'Python':
        info.classes = len(re.findall(r'^class\s+\w+', content, re.MULTILINE))
        info.functions = len(re.findall(r'^def\s+\w+', content, re.MULTILINE))
        info.imports = re.findall(r'^(?:from\s+([\w.]+)|import\s+([\w.]+))', content, re.MULTILINE)
        info.imports = [imp[0] or imp[1] for imp in info.imports if imp[0] or imp[1]]
        info.docstring_count = content.count('"""') // 2 + content.count("'''") // 2
        info.complexity = len(re.findall(r'\b(if|elif|else|for|while|with|try|except|and|or)\b', content))
    elif language in ('JavaScript', 'TypeScript', 'Java', 'C', 'C++', 'Go', 'Rust'):
        info.classes = len(re.findall(r'class\s+\w+', content))
        info.functions = len(re.findall(r'(?:function\s+\w+|(?:const|let|var)\s+\w+\s*=\s*(?:async\s*)?\(|def\s+\w+)', content))
        info.imports = re.findall(r'import\s+.*?from\s+[\'"]([\w@/]+)', content)
        info.complexity = len(re.findall(r'\b(if|else|for|while|switch|case|try|catch|&&|\|\|)\b', content))
    else:
        info.functions = len(re.findall(r'(?:def|function|func|fn)\s+\w+', content, re.I))
        info.classes = len(re.findall(r'class\s+\w+', content, re.I))

    # ---- Pattern detection (single pass) ----
    all_findings = defaultdict(list)  # pattern_id -> [line_numbers]

    # 1. String search (fastest)
    for pid, lines_list in detect_string_patterns(content).items():
        all_findings[pid].extend(_filter_self_matches(filepath, lines, pid, lines_list))

    # 2. Contextual patterns (fast line-by-line analysis)
    for pid, lines_list in detect_contextual_patterns(content).items():
        all_findings[pid].extend(lines_list)

    # 3. Safe regex (pre-compiled, truncated)
    for pid, lines_list in detect_regex_patterns(content).items():
        all_findings[pid].extend(_filter_self_matches(filepath, lines, pid, lines_list))

    # 4. AST parsing (Python only, most accurate for structural patterns)
    if language == 'Python':
        for pid, lines_list in detect_ast_patterns(content, str(filepath)).items():
            all_findings[pid].extend(lines_list)

    # Convert findings to PatternMatch objects
    matches = []
    total_matches = 0
    for pattern_id, line_numbers in all_findings.items():
        if pattern_id not in PATTERN_META:
            continue
        name, category, severity, fix = PATTERN_META[pattern_id]
        # Deduplicate lines and cap
        unique_lines = list(dict.fromkeys(line_numbers))  # preserve order, dedupe
        for line in unique_lines[:MAX_MATCHES_PER_PATTERN]:
            snippet = get_snippet(content, line)
            matches.append(PatternMatch(
                pattern_id=pattern_id,
                name=name,
                category=category,
                severity=severity,
                file=str(filepath),
                line=line,
                snippet=snippet,
                fix=fix,
            ))
            total_matches += 1
            if total_matches >= MAX_TOTAL_MATCHES:
                break
        if total_matches >= MAX_TOTAL_MATCHES:
            break

    # Update file info with pattern names and match counts.
    #
    # patterns_found is the set of pattern NAMES seen in this file (per-file
    # view). pattern_match_counts is the per-pattern MATCH count for this
    # file. Both are needed: summing patterns_found across files gives
    # "files containing pattern X", which is a different quantity from
    # "matches of pattern X" and was being reported under the same label.
    #
    # The match count is the number of matches actually emitted (after the
    # per-pattern cap), so it reconciles with prioritized_fixes.
    info.patterns_found = list(set(
        PATTERN_META[pid][0] for pid in all_findings if pid in PATTERN_META
    ))
    info.pattern_match_counts = Counter(m.name for m in matches)

    return info, matches


# ---------------------------------------------------------------------------
# File discovery
# ---------------------------------------------------------------------------

def discover_files(target: Path, max_files: int = 500, max_size_kb: int = 50) -> List[Path]:
    files = []
    max_bytes = max_size_kb * 1024
    # Exclude the scanner's own file to prevent false positives
    scanner_file = Path(__file__).resolve().name
    for root, dirs, filenames in os.walk(target):
        dirs[:] = [d for d in dirs if d not in EXCLUDE_DIRS]
        for fn in filenames:
            if fn.startswith('.'):
                continue
            # Skip the scanner's own file
            if fn == scanner_file and Path(root).resolve() == Path(__file__).resolve().parent:
                continue
            if detect_language(filepath := Path(root) / fn):
                try:
                    if filepath.stat().st_size > max_bytes:
                        continue
                except OSError:
                    pass
                files.append(filepath)
                if len(files) >= max_files:
                    return files
    return files


# ---------------------------------------------------------------------------
# Scanner engine
# ---------------------------------------------------------------------------

def scan_codebase(target: str, max_files: int = 500) -> ScanResult:
    start = time.time()
    target_path = Path(target)

    files = discover_files(target_path, max_files)

    # Parallel analysis — each worker reads file once and does all analyses
    file_infos = []
    all_matches = []
    with ThreadPoolExecutor(max_workers=8) as executor:
        futures = [executor.submit(analyze_file, f) for f in files]
        for future in futures:
            result = future.result()
            if result and result[0]:
                file_infos.append(result[0])
                all_matches.extend(result[1])

    # Aggregate
    languages = Counter()
    all_imports = Counter()
    all_patterns = Counter()          # files containing each pattern
    all_pattern_matches = Counter()   # actual matches of each pattern
    entry_points = []

    for fi in file_infos:
        languages[fi.language] += 1
        all_imports.update(fi.imports)
        all_patterns.update(fi.patterns_found)
        all_pattern_matches.update(fi.pattern_match_counts)

        # Heuristic entry points
        name = Path(fi.path).name.lower()
        if name in ('app.py', 'main.py', 'index.js', 'index.ts', 'server.py',
                     'manage.py', 'cli.py', 'main.go', 'program.cs', 'startup.py'):
            entry_points.append(fi.path)

    # Check for __name__ == '__main__' (quick check on small subset)
    for fi in file_infos[:50]:
        if 'if __name__' in Path(fi.path).read_text(encoding='utf-8', errors='ignore')[:2000]:
            entry_points.append(fi.path)

    # Category summary
    category_summary = defaultdict(lambda: defaultdict(int))
    for m in all_matches:
        category_summary[m.category][m.severity] += 1

    elapsed = time.time() - start

    return ScanResult(
        target=str(target_path),
        total_files=len(file_infos),
        total_lines=sum(fi.lines for fi in file_infos),
        languages=dict(languages),
        files=file_infos,
        patterns_detected=dict(all_patterns),
        patterns_match_counts=dict(all_pattern_matches),
        top_imports=all_imports.most_common(20),
        entry_points=entry_points,
        pattern_matches=all_matches,
        category_summary=dict(category_summary),
        scan_time_ms=round(elapsed * 1000, 2),
    )


# ---------------------------------------------------------------------------
# Enrichment engine
# ---------------------------------------------------------------------------

def enrich(scan: ScanResult, context: Dict) -> EnrichedUnderstanding:
    memory_items = context.get('memory', [])
    sessions = context.get('sessions', [])
    known_patterns = context.get('known_patterns', [])
    previous_findings = context.get('previous_findings', [])

    enriched = EnrichedUnderstanding(
        target=scan.target,
        scan=scan,
        memory_context=memory_items,
        session_context=sessions,
        known_patterns=known_patterns,
        previous_findings=previous_findings,
        enriched=len(memory_items) > 0 or len(sessions) > 0,
    )

    scanned_pattern_names = set(scan.patterns_detected.keys())
    known_set = set(known_patterns)

    enriched.new_patterns = sorted(scanned_pattern_names - known_set)

    # Finding states (rule-quality patch).
    #
    # A pattern match is a CANDIDATE, not a confirmed defect. The previous
    # version reported `confirmed_patterns` as the set of pattern names seen
    # in a prior context — which is a statement about the pattern library,
    # not about whether any individual finding is real. That made the field
    # meaningless as a validation signal and left `false_positives` at zero
    # even when the report contained demonstrable misclassifications.
    #
    # Every finding now carries an explicit state:
    #   candidate            — matched a rule, not yet reviewed
    #   reviewed_true_positive — a reviewer confirmed it
    #   reviewed_false_positive — a reviewer rejected it
    #   needs_context        — cannot be decided from the snippet alone
    #
    # `confirmed_patterns` is now the set of pattern names that have at least
    # one reviewed_true_positive finding. With no review data it is empty —
    # which is the honest answer.
    reviewed_true = set()
    reviewed_false = set()
    for f in context.get('reviewed_findings', []):
        state = f.get('state')
        pname = f.get('pattern_name')
        if not pname:
            continue
        if state == 'reviewed_true_positive':
            reviewed_true.add(pname)
        elif state == 'reviewed_false_positive':
            reviewed_false.add(pname)

    enriched.confirmed_patterns = sorted(reviewed_true)
    enriched.false_positive_patterns = sorted(reviewed_false)
    enriched.finding_states = {
        'candidate': sum(
            1 for m in scan.pattern_matches
        ),
        'reviewed_true_positive': len(reviewed_true),
        'reviewed_false_positive': len(reviewed_false),
        'needs_context': 0,
    }

    prioritized = []
    for m in sorted(scan.pattern_matches, key=lambda x: SEVERITY_ORDER.get(x.severity, 99)):
        prioritized.append({
            'id': m.pattern_id,
            'name': m.name,
            'category': m.category,
            'severity': m.severity,
            'file': str(Path(m.file).relative_to(scan.target)) if m.file.startswith(scan.target) else m.file,
            'line': m.line,
            'snippet': m.snippet[:200],
            'fix': m.fix,
        })
    enriched.prioritized_fixes = prioritized

    recs = []
    if scan.total_files == 0:
        recs.append("No supported source files found. Check path or extensions.")
    elif scan.total_lines > 50000:
        recs.append("Large codebase (>50k lines). Consider scanning specific subdirectories.")
    if not scan.entry_points:
        recs.append("No clear entry points detected. May be a library, not an application.")

    severity_counts = Counter(m.severity for m in scan.pattern_matches)
    if severity_counts.get('critical', 0) > 0:
        recs.append(f"🚨 {severity_counts['critical']} CRITICAL issues found — immediate action required!")
    if severity_counts.get('high', 0) > 0:
        recs.append(f"⚠️ {severity_counts['high']} HIGH severity issues — prioritize fixes")
    if severity_counts.get('medium', 0) > 5:
        recs.append(f"📋 {severity_counts['medium']} MEDIUM issues — schedule for next sprint")

    cat_counts = Counter(m.category for m in scan.pattern_matches)
    if cat_counts.get('Security', 0) > 0:
        recs.append(f"🔒 {cat_counts['Security']} security issues — review before production")
    if cat_counts.get('Performance', 0) > 3:
        recs.append(f"⚡ {cat_counts['Performance']} performance issues — profile and optimize")
    if cat_counts.get('Resource Management', 0) > 0:
        recs.append(f"💾 {cat_counts['Resource Management']} resource leaks — check in production")

    enriched.recommendations = recs

    parts = [
        f"Scanned {scan.target}: {scan.total_files} files, {scan.total_lines:,} lines.",
        f"Languages: {', '.join(f'{k} ({v})' for k, v in sorted(scan.languages.items(), key=lambda x: -x[1]))}.",
    ]
    if enriched.enriched:
        parts.append(f"Enriched with {len(memory_items)} memory items and {len(sessions)} session references.")
    if scan.pattern_matches:
        parts.append(f"Pattern Library: {len(scan.pattern_matches)} issues detected across {len(scan.category_summary)} categories.")
    enriched.summary = ' '.join(parts)

    return enriched


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

SCANNER_DIR = Path(__file__).resolve().parent
DEFAULT_SCANS_DIR = SCANNER_DIR / 'scans'
DEFAULT_REPORTS_DIR = SCANNER_DIR / 'reports'
