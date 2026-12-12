# FastPlay 4.1

**Deterministic Code Pattern Triage**

FastPlay is a lightweight, local code-pattern triage tool. It identifies potential code-quality, performance, error-prone, security, architecture, testability, and resource-management concerns.

FastPlay is intended to help developers prioritize manual review. It is not a security certification tool, a complete static-analysis platform, or a substitute for testing and code review.

## Detection approach

FastPlay combines several detection methods:

1. String-pattern matching.
2. Contextual pattern detection.
3. Precompiled regular-expression checks.
4. Python AST analysis for Python files.

The first three methods are used across recognized file types. Python files additionally receive AST-based structural analysis. Other languages do not receive Python-style AST analysis.

The release contains 58 registered pattern definitions across seven categories.

## Supported file types

FastPlay recognizes these extensions:

| Language or file type | Extensions |
|---|---|
| Python | `.py` |
| JavaScript | `.js`, `.jsx` |
| TypeScript | `.ts`, `.tsx` |
| Java | `.java` |
| C | `.c`, `.h` |
| C++ | `.cpp`, `.hpp`, `.cc` |
| Go | `.go` |
| Rust | `.rs` |
| Ruby | `.rb` |
| PHP | `.php` |
| Shell | `.sh`, `.bash` |
| PowerShell | `.ps1` |
| SQL | `.sql` |
| CSS / SCSS | `.css`, `.scss` |
| HTML | `.html`, `.htm` |
| Vue | `.vue` |
| Svelte | `.svelte` |

Recognition does not mean every pattern is implemented equally for every language.

## Installation

FastPlay's scanner core uses Python's standard library.

For running the test suite, install the development dependency:

```powershell
python -m pip install -r requirements-dev.txt
```

No minimum Python version is claimed by this release documentation. Use a compatible Python 3 installation.

## Usage

Run FastPlay against a directory:

```powershell
python fastplay_memory.py .
```

Display available options:

```powershell
python fastplay_memory.py --help
```

JSON output:

```powershell
python fastplay_memory.py . --format json
```

The CLI also supports context, output-path, file-count, severity, benchmark, and suggestion-approval options. Run `--help` for the exact options available in this release.

## Suggestion approval behavior

The `--apply` and `--apply-all` options do not automatically rewrite source files.

They record approval for eligible suggestions in the SUGGEST tier. Changes to source code must be made separately. Suggestions requiring human review are not automatically approved through these options.

Review proposed changes before applying them to a project.

## Important limitations

FastPlay is a triage aid. Findings are heuristic indicators and require human validation.

- A finding does not prove that a defect or vulnerability exists.
- No finding does not prove that code is safe or defect-free.
- Python AST analysis is limited to Python files.
- Other languages rely on string, contextual, and regex-based detection.
- The tool does not perform full taint analysis or interprocedural data-flow analysis.
- It does not build a complete cross-file call graph or import graph.
- It does not comprehensively analyze dependencies, package vulnerabilities, or deployment configuration.
- It is not a linter, type checker, or test-coverage measurement tool.
- Framework-specific behavior and application reachability may not be understood.
- A timing-sensitive comparison finding is a candidate for review, not proof of an exploitable timing attack.
- Pattern results can include false positives and false negatives.

For security-focused analysis, use dedicated tools such as Bandit, Semgrep, or CodeQL alongside code review and testing.

## Regression tests

Run the focused FastPlay test suite:

```powershell
python -m pytest -q tests
```

The release candidate previously passed **57 tests** after the CLI cleanup. Run the suite again against the final candidate before publication.

Passing tests demonstrate that the tested cases pass; they do not establish complete detector accuracy.

## License

FastPlay is distributed under the MIT License. See [LICENSE](LICENSE).

Copyright (c) 2026 Jan Michael Acibron.

Project brand: Pruweba.com.
