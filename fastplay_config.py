from __future__ import annotations
EXCLUDE_DIRS = {
    'venv', 'env', 'node_modules', '.git', '__pycache__',
    'site-packages', 'dist', 'build', 'egg-info', '.hg', '.svn',
    '.tox', '.mypy_cache', '.pytest_cache', '.next', '.nuxt',
    'out', 'target', 'bin', 'obj', '.vs', '.idea', '.vscode',
    'archive', '.archive',
    # Scanner's own non-source dirs: fixtures are deliberately vulnerable
    # test inputs, scans/reports are generated output, benchmarks and
    # vendored copies are not first-party source. Counting them produced
    # fixture N+1 / infinite-loop false positives as if they were real code.
    'fixtures', 'benchmarks', 'scans', 'reports', 'records', 'docs',
    'pqc_scanner', 'restore_point_clean',
    # Virtual-environment dirs. '.venv' was missing, so scans of projects
    # that use it analyzed third-party packages as first-party source.
    '.venv', '.env', 'virtualenv', '.virtualenv',
}

SUPPORTED_EXTENSIONS = {
    '.py', '.js', '.jsx', '.ts', '.tsx', '.java',
    '.c', '.h', '.cpp', '.hpp', '.cc', '.go', '.rs',
    '.rb', '.php', '.sh', '.bash', '.ps1', '.sql',
    '.css', '.scss', '.html', '.htm', '.vue', '.svelte'
}

MAX_CONTENT_BYTES = 5 * 1024        # Truncate to 5KB before regex
MAX_FILE_SIZE_KB = 50               # Skip files >50KB
MAX_MATCHES_PER_PATTERN = 50        # Cap matches per pattern
MAX_TOTAL_MATCHES = 500             # Global cap per file

# Files that DEFINE the scanner's own patterns. Their string/regex
# "matches" are definitions, not usage — but only definition-shaped
# lines are excluded (see _is_pattern_def_line in fastplay_core);
# real code in these files is still scanned by AST.
PATTERN_DEFINITION_FILES = {'fastplay_patterns.py'}

SEVERITY_ORDER = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}
SEVERITY_EMOJI = {'critical': '🔴', 'high': '🟠', 'medium': '🟡', 'low': '🟢'}
