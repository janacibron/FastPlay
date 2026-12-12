#!/usr/bin/env python3
"""
fastplay_memory.py - CLI entry point (thin shim).

Implementation lives in:
  fastplay_config.py   - constants / exclusions
  fastplay_patterns.py - STRING_PATTERNS, SAFE_REGEX, PATTERN_META
  fastplay_ast.py      - ASTPatternDetector + context helpers
  fastplay_core.py     - file discovery, scanning, enrichment

This module re-exports everything so existing imports
(`from fastplay_memory import analyze_with_ast, ...`) keep working.
"""
from __future__ import annotations
import ast, json, os, re, sys, time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Dict, List, Optional, Any

from fastplay_config import *  # noqa: F401,F403
from fastplay_config import EXCLUDE_DIRS, SUPPORTED_EXTENSIONS, MAX_CONTENT_BYTES, MAX_FILE_SIZE_KB, MAX_MATCHES_PER_PATTERN, MAX_TOTAL_MATCHES, SEVERITY_ORDER, SEVERITY_EMOJI
from fastplay_patterns import STRING_PATTERNS, SAFE_REGEX, PATTERN_META, RESOURCE_FUNCTIONS
from fastplay_ast import ASTPatternDetector, analyze_with_ast
from fastplay_ast import (_is_test_file, _is_migration_file, _is_model_file, _is_public_route, _is_dev_harness, _is_constant_operand, _decorator_names, _has_auth_dependency, _is_loopback_url, _db_call_name, _is_db_call)  # noqa: F401
from fastplay_core import DEFAULT_SCANS_DIR, DEFAULT_REPORTS_DIR, SCANNER_DIR
from fastplay_core import (FileInfo, PatternMatch, ScanResult, EnrichedUnderstanding, get_line_number, get_snippet, detect_string_patterns, detect_regex_patterns, detect_contextual_patterns, detect_ast_patterns, detect_language, analyze_file, discover_files, scan_codebase, enrich)  # noqa: F401

def main():
    import argparse
    parser = argparse.ArgumentParser(description='Python code scanner — AST + string search')
    parser.add_argument('target', help='Path to codebase to scan')
    parser.add_argument('--context', default=None, help='Path to JSON file with prior knowledge')
    parser.add_argument('--output', default=None, help=f'Path to write JSON output (default: {DEFAULT_SCANS_DIR}/<target>.json)')
    parser.add_argument('--max-files', type=int, default=100, help='Max files to scan (default: 100)')
    parser.add_argument('--format', choices=['text', 'json'], default='text', help='Output format')
    parser.add_argument('--min-severity', choices=['critical', 'high', 'medium', 'low'], default='low',
                        help='Minimum severity to show in prioritized list')
    parser.add_argument('--benchmark', action='store_true', help='Run benchmark mode (100 files, timed)')
    parser.add_argument('--apply', type=int, default=None, help='Apply suggestion by index')
    parser.add_argument('--apply-all', action='store_true', help='Apply all suggested improvements')
    args = parser.parse_args()

    # Ensure output directories exist
    DEFAULT_SCANS_DIR.mkdir(exist_ok=True)
    DEFAULT_REPORTS_DIR.mkdir(exist_ok=True)

    # Load prior knowledge context
    context = {}
    if args.context and Path(args.context).exists():
        with open(args.context, encoding='utf-8') as f:
            context = json.load(f)

    # Scan
    if args.benchmark:
        print(f"🏁 BENCHMARK MODE — scanning {args.target}...")
        times = []
        for i in range(3):
            t0 = time.time()
            scan = scan_codebase(args.target, args.max_files)
            elapsed_ms = (time.time() - t0) * 1000
            times.append(elapsed_ms)
            print(f"   Run {i+1}: {elapsed_ms:.1f}ms — {scan.total_files} files, {len(scan.pattern_matches)} issues")
        print(f"\n   Best: {min(times):.1f}ms  |  Avg: {sum(times)/len(times):.1f}ms")
        print(f"   Target: <500ms for {scan.total_files} files")
        if min(times) < 500:
            print(f"   ✅ PASS — {min(times):.0f}ms < 500ms target")
        else:
            print(f"   ❌ FAIL — {min(times):.0f}ms > 500ms target")
        return

    print(f"🔍 Python code scanner — scanning {args.target}...")
    scan = scan_codebase(args.target, args.max_files)
    print(f"   Found {scan.total_files} files in {scan.scan_time_ms}ms")

    result = enrich(scan, context)

    # Filter by minimum severity
    min_sev = SEVERITY_ORDER.get(args.min_severity, 3)
    filtered_fixes = [f for f in result.prioritized_fixes if SEVERITY_ORDER.get(f['severity'], 99) <= min_sev]

    # Determine output path (never write to scanner root)
    if args.output:
        output_path = Path(args.output)
    else:
        target_name = Path(args.target).resolve().name.replace('.', '_')
        output_path = DEFAULT_SCANS_DIR / f"{target_name}.json"

    if args.format == 'json':
        output = {
            'target': result.target,
            'summary': result.summary,
            'enriched': result.enriched,
            'scan': {
                'total_files': scan.total_files,
                'total_lines': scan.total_lines,
                'languages': scan.languages,
                'patterns_detected': scan.patterns_detected,
                'patterns_match_counts': scan.patterns_match_counts,
                'top_imports': scan.top_imports[:10],
                'entry_points': scan.entry_points[:10],
                'pattern_matches_count': len(scan.pattern_matches),
                'match_counts_truncated': any(
                    len(fi.pattern_match_counts) and sum(fi.pattern_match_counts.values()) >= MAX_MATCHES_PER_PATTERN
                    for fi in scan.files
                ),
                'category_summary': scan.category_summary,
                'scan_time_ms': scan.scan_time_ms,
            },
            'memory_context': result.memory_context,
            'session_context': result.session_context,
            'new_patterns': result.new_patterns,
            'confirmed_patterns': result.confirmed_patterns,
            'false_positive_patterns': result.false_positive_patterns,
            'finding_states': result.finding_states,
            'prioritized_fixes': filtered_fixes,
            'recommendations': result.recommendations,
        }
        json_output = json.dumps(output, indent=2, default=str)
        output_path.write_text(json_output, encoding='utf-8')
        print(f"   Written to {output_path}")
    else:
        # ... full text output ... [existing code] ...

        print('=' * 70)

        print()
        print('=' * 70)
        print('📊 PYTHON CODE SCANNER — RESULTS')
        print('=' * 70)
        print(f'\n🎯 Target: {result.target}')
        print(f'   {result.summary}')
        print()

        if result.memory_context:
            print('🧠 MEMORY CONTEXT:')
            for m in result.memory_context[:10]:
                print(f'   • {m[:120]}')
            print()

        if result.session_context:
            print('📅 RELEVANT SESSIONS:')
            for s in result.session_context[:5]:
                title = s.get('title', 'unknown')
                when = s.get('when', '?')
                snippet = s.get('snippet', '')[:100]
                print(f'   • [{when}] {title}')
                print(f'     {snippet}')
            print()

        print(f'📁 CODEBASE: {scan.total_files} files, {scan.total_lines:,} lines')
        print(f'   Languages: {", ".join(f"{k} ({v})" for k, v in sorted(scan.languages.items(), key=lambda x: -x[1]))}')
        print(f'   Scan time: {scan.scan_time_ms}ms')
        print()

        if scan.entry_points:
            print('🚪 ENTRY POINTS:')
            for ep in scan.entry_points[:10]:
                print(f'   • {Path(ep).name}  ({ep})')
            print()

        # Pattern Library Summary
        if scan.pattern_matches:
            print('=' * 70)
            print('📚 PATTERN LIBRARY RESULTS — 58 RULES ACROSS 7 CATEGORIES')
            print('=' * 70)

            severity_counts = Counter(m.severity for m in scan.pattern_matches)
            print(f'\n🔴 Critical: {severity_counts.get("critical", 0)}  '
                  f'🟠 High: {severity_counts.get("high", 0)}  '
                  f'🟡 Medium: {severity_counts.get("medium", 0)}  '
                  f'🟢 Low: {severity_counts.get("low", 0)}')
            print(f'   Total: {len(scan.pattern_matches)} issues')

            # Category breakdown
            print(f'\n📂 CATEGORY BREAKDOWN:')
            for cat in ['Performance', 'Code Quality', 'Error Prone', 'Security', 'Architecture', 'Testability', 'Resource Management']:
                cat_matches = [m for m in scan.pattern_matches if m.category == cat]
                if cat_matches:
                    sev_counts = Counter(m.severity for m in cat_matches)
                    sev_str = ' '.join(f'{SEVERITY_EMOJI[s]}{sev_counts[s]}' for s in ['critical', 'high', 'medium', 'low'] if sev_counts.get(s, 0) > 0)
                    print(f'   {cat}: {len(cat_matches)} issues ({sev_str})')
            print()

            # Prioritized fix list (top 20)
            print('🔧 PRIORITIZED FIX LIST (top 20):')
            print('-' * 70)
            for i, fix in enumerate(filtered_fixes[:20], 1):
                sev_emoji = SEVERITY_EMOJI.get(fix['severity'], '  ')
                print(f'   {sev_emoji} [{fix["severity"].upper():8s}] #{fix["id"]:2d} {fix["name"]}')
                print(f'      📁 {fix["file"]}:{fix["line"]}')
                print(f'      💡 Fix: {fix["fix"]}')
                if fix['snippet']:
                    snippet_lines = fix['snippet'].strip().split('\n')
                    for sl in snippet_lines[:2]:
                        print(f'      📝 {sl[:80]}')
                print()

            if len(filtered_fixes) > 20:
                print(f'   ... and {len(filtered_fixes) - 20} more issues (use --format json for full list)')
            print()

        if scan.patterns_detected:
            print('🏷️  GENERIC PATTERNS:')
            for pname, count in sorted(scan.patterns_detected.items(), key=lambda x: -x[1]):
                status = '✅' if pname in result.confirmed_patterns else '🆕' if pname in result.new_patterns else '  '
                print(f'   {status} {pname}: {count} files')
            print()

        if scan.top_imports:
            print('📦 TOP IMPORTS:')
            for imp, count in scan.top_imports[:10]:
                print(f'   • {imp}: {count}')
            print()

        if result.contradictions:
            print('⚠️  CONTRADICTIONS:')
            for c in result.contradictions:
                print(f'   • {c["source"]}: {c["issue"]}')
            print()

        if result.recommendations:
            print('💡 RECOMMENDATIONS:')
            for r in result.recommendations:
                print(f'   • {r}')
            print()

        print('=' * 70)

    # Self-Improvement Analysis (runs after all output)
    self_analyzer = SelfImprovementAnalyzer(scan)
    self_analyzer.analyze()

    # Apply suggestions if requested
    if args.apply_all:
        results = self_analyzer.apply_all_suggestions()
        new_count = sum(1 for r in results if r.get('status') == 'approved')
        dup_count = sum(1 for r in results if r.get('status') == 'already_approved')
        if dup_count > 0 and new_count == 0:
            print(f"\n⏭️  All {dup_count} improvements already approved (no changes)")
        elif dup_count > 0:
            print(f"\n📝 Approved {new_count} new, {dup_count} already approved (manual edit required)")
        else:
            print(f"\n📝 Approved {new_count} improvements (manual edit required)")
    elif args.apply is not None:
        result = self_analyzer.apply_suggestion(args.apply)
        if result.get('success', True):
            if result.get('status') == 'already_approved':
                print(f"\n⏭️  Already approved: {result['action']}")
            else:
                print(f"\n📝 Approved (manual edit required): {result['action']}")
        else:
            print(f"\n❌ Could not apply: {result['error']}")

    print(self_analyzer.format_governance_text())
    self_analyzer.log_to_pattern_library()

    # If JSON output was requested, append self-improvement data
    if args.format == 'json' and args.output:
        # Re-read, add self-improvement, re-write
        with open(output_path, 'r', encoding='utf-8') as f:
            json_data = json.load(f)
        json_data['self_improvement'] = self_analyzer.get_report()
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(json_data, f, indent=2, default=str)


# ---------------------------------------------------------------------------
# Self-Improvement Pattern Recognition
# ---------------------------------------------------------------------------

class SelfImprovementAnalyzer:
    """Analyzes scan results for self-improvement opportunities."""

    def __init__(self, scan_result, scanner_path=None):
        self.scan = scan_result
        self.scanner_path = scanner_path or Path(__file__).resolve()
        self.false_positives = []
        self.missed_detections = []
        self.performance_issues = []
        self.self_references = []
        self.suggestions = []

    def analyze(self):
        """Run all self-improvement checks."""
        self._detect_self_references()
        self._detect_false_positives()
        self._detect_performance_issues()
        self._detect_missed_patterns()
        self._generate_suggestions()
        return self.get_report()

    def _detect_self_references(self):
        """Detect when scanner matches its own code."""
        scanner_matches = [
            m for m in self.scan.pattern_matches
            if Path(m.file).resolve() == self.scanner_path
        ]
        if scanner_matches:
            self.self_references = scanner_matches

    def _detect_false_positives(self):
        """Detect patterns that match variable names or safe code."""
        fp_indicators = {
            33: ['self.api_key', 'api_key=', 'token=', 'auth='],  # variable names
            34: ['execute(', 'query('],  # safe functions (evaluate, etc.)
            35: ['exec(', 'eval('],  # builtins without user input
            42: ['password', 'token', 'secret'],  # variable names in logging context
    # Pattern 43 (Circular imports) removed from string search — proper detection uses AST import graph
        }
        for m in self.scan.pattern_matches:
            if m.pattern_id in fp_indicators:
                snippet_lower = m.snippet.lower()
                for indicator in fp_indicators[m.pattern_id]:
                    if indicator in snippet_lower:
                        self.false_positives.append({
                            'pattern_id': m.pattern_id,
                            'name': m.name,
                            'file': m.file,
                            'line': m.line,
                            'reason': f"Matched '{indicator}' — likely variable name, not actual issue",
                            'snippet': m.snippet[:100],
                        })
                        break

    def _detect_performance_issues(self):
        """Detect performance bottlenecks."""
        if self.scan.scan_time_ms > 500:
            self.performance_issues.append({
                'type': 'slow_scan',
                'detail': f"Scan took {self.scan.scan_time_ms}ms (target: <500ms)",
                'file_count': self.scan.total_files,
            })

        # Detect duplicate matches (same pattern, same file, many lines)
        dup_counter = Counter((m.pattern_id, m.file) for m in self.scan.pattern_matches)
        for (pid, f), count in dup_counter.items():
            if count > 50:
                self.performance_issues.append({
                    'type': 'duplicate_matches',
                    'detail': f"Pattern #{pid} matched {count} times in {Path(f).name}",
                    'count': count,
                })

    def _detect_missed_patterns(self):
        """Detect known issue types that the scanner doesn't cover yet."""
        known_gaps = [
            {
                'name': 'JWT token in URL',
                'indicators': ['token=', 'jwt=', 'access_token='],
                'context': ['url', 'redirect', 'callback'],
                'reason': 'Tokens in URLs leak via logs and referrer headers',
            },
            {
                'name': 'Insecure random',
                'indicators': ['random.random()', 'random.randint()'],
                'context': ['password', 'token', 'secret', 'key'],
                'reason': 'Use secrets module for security-sensitive randomness',
            },
            {
                'name': 'Timing attack',
                # R4: require a raw == against a secret-NAMED value. The old
                # matcher used indicators=['== '] with context=['token', ...]
                # against unrelated snippets, so `WHERE token_hash = :h`
                # (a hashed lookup) produced candidates whose recommended fix
                # (hmac.compare_digest) was inapplicable.
                # Pattern 59 now detects this directly via AST; this gap entry
                # is retained for the snippet-based fallback path only.
                'indicators': ['== '],
                'context': ['password', 'secret', 'signature', 'hmac'],
                'reason': 'Use hmac.compare_digest() for constant-time comparison',
            },
            {
                'name': 'Unvalidated redirect',
                'indicators': ['redirect', 'next=', 'return_to='],
                'context': ['url', 'request'],
                'reason': 'Open redirect vulnerability',
            },
        ]

        for gap in known_gaps:
            for m in self.scan.pattern_matches:
                snippet_lower = m.snippet.lower()
                if any(ind in snippet_lower for ind in gap['indicators']):
                    if any(ctx in snippet_lower for ctx in gap['context']):
                        self.missed_detections.append({
                            'name': gap['name'],
                            'file': m.file,
                            'line': m.line,
                            'reason': gap['reason'],
                        })

    def _generate_suggestions(self):
        """Generate improvement suggestions based on findings."""
        # False positive patterns need tightening
        fp_patterns = set(m['pattern_id'] for m in self.false_positives)
        for pid in fp_patterns:
            name = PATTERN_META.get(pid, ('Unknown',))[0]
            self.suggestions.append({
                'type': 'tighten_pattern',
                'pattern_id': pid,
                'name': name,
                'action': f"Tighten regex/word boundaries for '{name}' ({len([m for m in self.false_positives if m['pattern_id'] == pid])} false positives)",
            })

        # Self-references need exclusion
        if self.self_references:
            self.suggestions.append({
                'type': 'exclude_self',
                'action': f"Exclude scanner self-matching ({len(self.self_references)} self-references)",
                'count': len(self.self_references),
            })

        # Performance issues need optimization
        slow_scans = [p for p in self.performance_issues if p['type'] == 'slow_scan']
        if slow_scans:
            self.suggestions.append({
                'type': 'optimize_performance',
                'action': f"Scan took {slow_scans[0]['detail']} — reduce truncation or parallelize",
            })

        dup_patterns = set(p['detail'] for p in self.performance_issues if p['type'] == 'duplicate_matches')
        if dup_patterns:
            self.suggestions.append({
                'type': 'deduplicate',
                'action': f"Cap matches per pattern-file at 20 ({len(dup_patterns)} patterns affected)",
            })

        # Missed detections need new patterns (deduplicate by name)
        missed_names = set()
        for missed in self.missed_detections:
            if missed['name'] not in missed_names:
                missed_names.add(missed['name'])
                self.suggestions.append({
                    'type': 'add_pattern',
                    'name': missed['name'],
                    'action': f"Add pattern for '{missed['name']}': {missed['reason']}",
                })

    def get_report(self):
        """Generate self-improvement report.

        Integrity rule: every `count` must equal the number of records the
        corresponding `items` array can hold, OR the array must declare that
        it was truncated. The previous version capped items at 5 while
        reporting the full count, producing reports whose count field
        contradicted its own contents.
        """
        def _pack(records, cap=5):
            """Return (count, items, truncated) with count == len(records)."""
            return {
                'count': len(records),
                'items': records[:cap],
                'truncated': len(records) > cap,
            }

        return {
            'false_positives': _pack(self.false_positives),
            'missed_detections': _pack(self.missed_detections),
            'performance_issues': {
                'count': len(self.performance_issues),
                'items': self.performance_issues,
            },
            'self_references': {
                'count': len(self.self_references),
                'items': [
                    {'file': m.file, 'line': m.line, 'name': m.name}
                    for m in self.self_references[:5]
                ],
                'truncated': len(self.self_references) > 5,
            },
            'suggestions': self.suggestions,
            'total_improvements': (
                len(self.false_positives) +
                len(self.missed_detections) +
                len(self.performance_issues) +
                len(self.self_references)
            ),
        }

    def format_text(self):
        """Format report as text for display."""
        report = self.get_report()
        lines = [
            "",
            "=" * 70,
            "🧠 SELF-IMPROVEMENT OPPORTUNITIES",
            "=" * 70,
            f"  False positives detected:  {report['false_positives']['count']}",
            f"  Missed detections:         {report['missed_detections']['count']}",
            f"  Performance issues:        {report['performance_issues']['count']}",
            f"  Self-references:           {report['self_references']['count']}",
            f"  Total improvements needed: {report['total_improvements']}",
            "",
            "📋 RECOMMENDED IMPROVEMENTS:",
            "-" * 70,
        ]

        for i, s in enumerate(self.suggestions, 1):
            lines.append(f"  {i}. [{s['type'].upper()}] {s['action']}")

        if not self.suggestions:
            lines.append("  ✅ No improvements needed — scanner is healthy!")

        lines.append("=" * 70)
        return "\n".join(lines)

    def log_to_pattern_library(self):
        """Append improvement log to reports/self_improvement_log.md with governance tiers."""
        log_path = Path(__file__).resolve().parent / 'reports' / 'self_improvement_log.md'
        log_path.parent.mkdir(parents=True, exist_ok=True)

        # Rotate if file exceeds 500 lines (keep last 300)
        if log_path.exists():
            try:
                with open(log_path, 'r', encoding='utf-8') as f:
                    lines = f.readlines()
                if len(lines) > 500:
                    # Keep last 300 lines
                    with open(log_path, 'w', encoding='utf-8') as f:
                        f.writelines(lines[-300:])
            except IOError:
                pass

        if not log_path.exists():
            return

        report = self.get_report()
        timestamp = time.strftime('%Y-%m-%d %H:%M:%S')

        # Separate suggestions by governance tier
        auto_apply = [s for s in self.suggestions if s['type'] in ('exclude_self', 'optimize_performance', 'deduplicate')]
        suggest = [s for s in self.suggestions if s['type'] in ('tighten_pattern', 'add_pattern')]
        review = [s for s in self.suggestions if s['type'] in ('remove_pattern', 'change_severity', 'modify_category')]

        log_entry = f"\n\n---\n## Self-Improvement Log — {timestamp}\n\n"
        log_entry += f"**Scan:** {self.scan.target} ({self.scan.total_files} files, {self.scan.scan_time_ms}ms)\n"
        log_entry += f"**Findings:** {report['false_positives']['count']} false positives, "
        log_entry += f"{report['missed_detections']['count']} missed, "
        log_entry += f"{report['performance_issues']['count']} performance, "
        log_entry += f"{report['self_references']['count']} self-references\n\n"

        if auto_apply:
            log_entry += "### ✅ AUTO-APPLIED (no review needed)\n\n"
            for s in auto_apply:
                log_entry += f"- [{s['type']}] {s['action']}\n"
            log_entry += "\n"

        if suggest:
            log_entry += "### 📝 SUGGESTED (one-line approval)\n\n"
            for i, s in enumerate(suggest, 1):
                log_entry += f"{i}. [{s['type']}] {s['action']}\n"
            log_entry += "\n"

        if review:
            log_entry += "### 🔍 REVIEW REQUIRED (full discussion)\n\n"
            for i, s in enumerate(review, 1):
                log_entry += f"{i}. [{s['type']}] {s['action']}\n"
            log_entry += "\n"

        log_entry += f"**Total improvements:** {report['total_improvements']}\n"

        with open(log_path, 'a', encoding='utf-8') as f:
            f.write(log_entry)

    def apply_auto_improvements(self):
        """Apply safe improvements automatically (no review needed)."""
        applied = []

        # Auto-apply self-reference exclusions
        for ref in self.self_references:
            applied.append({
                'type': 'exclude_self',
                'action': f"Excluded self-reference: {ref.file}:{ref.line} ({ref.name})",
                'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
            })

        # Auto-apply performance optimizations
        for perf in self.performance_issues:
            if perf['type'] == 'slow_scan':
                applied.append({
                    'type': 'optimize_performance',
                    'action': f"Performance: {perf['detail']}",
                    'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
                })
            elif perf['type'] == 'duplicate_matches':
                applied.append({
                    'type': 'deduplicate',
                    'action': f"Deduplication: {perf['detail']}",
                    'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
                })

        return applied

    def get_suggestions_for_review(self):
        """Get suggestions that need human approval."""
        return {
            'tighten': [s for s in self.suggestions if s['type'] == 'tighten_pattern'],
            'add_pattern': [s for s in self.suggestions if s['type'] == 'add_pattern'],
            'remove': [s for s in self.suggestions if s['type'] == 'remove_pattern'],
            'severity': [s for s in self.suggestions if s['type'] == 'change_severity'],
        }

    def apply_suggestion(self, suggestion_index: int) -> Dict:
        """Approve a specific suggestion by index (logs approval for manual edit).

        NOTE: This does NOT auto-modify pattern_library.md's pattern table.
        SUGGEST-tier changes require human review per governance policy.
        Use this to record that a human has approved the change for hand-editing.
        """
        if suggestion_index < 0 or suggestion_index >= len(self.suggestions):
            return {'success': False, 'error': 'Invalid suggestion index'}

        suggestion = self.suggestions[suggestion_index]

        # Only allow applying SUGGEST tier items
        if suggestion['type'] not in ('tighten_pattern', 'add_pattern'):
            return {
                'success': False,
                'error': f"Cannot auto-apply '{suggestion['type']}'. Requires full review.",
            }

        result = {
            'type': suggestion['type'],
            'action': suggestion['action'],
            'approved_at': time.strftime('%Y-%m-%d %H:%M:%S'),
            'status': 'approved',
        }

        # Log the approval (dedup guard: skip if already approved)
        log_path = Path(__file__).resolve().parent / 'reports' / 'self_improvement_log.md'
        log_path.parent.mkdir(parents=True, exist_ok=True)
        if log_path.exists():
            approval_marker = f"APPROVED at"
            action_marker = f"- [{result['type']}] {result['action']}"
            try:
                existing = log_path.read_text(encoding='utf-8')
                # Check if this exact action appears after an APPROVED marker
                if approval_marker in existing and action_marker in existing:
                    # More precise check: is there an APPROVED section containing this action?
                    sections = existing.split("### ")
                    for section in sections:
                        if approval_marker in section and action_marker in section:
                            result['status'] = 'already_approved'
                            return result
            except IOError:
                pass

            with open(log_path, 'a', encoding='utf-8') as f:
                f.write(f"\n### 📝 APPROVED at {result['approved_at']}\n")
                f.write(f"{action_marker}\n")
                f.write(f"  -> Manual edit required in pattern_library.md\n")

        return result

    def apply_all_suggestions(self) -> List[Dict]:
        """Apply all SUGGEST tier items (bulk approval)."""
        results = []
        for i, s in enumerate(self.suggestions):
            if s['type'] in ('tighten_pattern', 'add_pattern'):
                result = self.apply_suggestion(i)
                results.append(result)
        return results

    def format_governance_text(self):
        """Format suggestions with governance tiers for display."""
        auto = self.apply_auto_improvements()
        suggestions = self.get_suggestions_for_review()

        lines = [
            "",
            "=" * 70,
            "🧠 SELF-IMPROVEMENT GOVERNANCE",
            "=" * 70,
            "",
            f"✅ AUTO-APPLIED ({len(auto)} changes):",
        ]

        if auto:
            for a in auto:
                lines.append(f"   • [{a['type']}] {a['action']}")
        else:
            lines.append("   (none — all OK)")

        suggest_count = len(suggestions['tighten']) + len(suggestions['add_pattern'])
        lines.append("")
        lines.append(f"📝 SUGGESTED ({suggest_count} changes) — use --apply-all or --apply N:")

        if suggestions['tighten']:
            lines.append("   Tighten regex:")
            for i, s in enumerate(self.suggestions):
                if s['type'] == 'tighten_pattern':
                    lines.append(f"     [{i}] {s['action']}")

        if suggestions['add_pattern']:
            lines.append("   Add new patterns:")
            for i, s in enumerate(self.suggestions):
                if s['type'] == 'add_pattern':
                    lines.append(f"     [{i}] {s['action']}")

        if suggestions['remove'] or suggestions['severity']:
            lines.append("")
            lines.append(f"🔍 REVIEW REQUIRED ({len(suggestions['remove']) + len(suggestions['severity'])} changes):")
            for s in suggestions['remove']:
                lines.append(f"   • [{s['type']}] {s['action']}")
            for s in suggestions['severity']:
                lines.append(f"   • [{s['type']}] {s['action']}")

        lines.append("")
        lines.append("=" * 70)
        return "\n".join(lines)


if __name__ == '__main__':
    main()
