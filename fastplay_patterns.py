from __future__ import annotations
import re


# ---------------------------------------------------------------------------
# Pre-compiled regex patterns (safe — no catastrophic backtracking)
# ---------------------------------------------------------------------------
# Patterns that CANNOT be done via AST or string search.

SAFE_REGEX = {
    # Performance
    4: re.compile(r'(?:for|while)\b[^;]*;(?:\s*\n)*\s*re\.(?:search|findall|match)\s*\(', re.MULTILINE),  # regex in hot paths
    7: re.compile(r'\[.*(?:sum|len|max|min)\s*\(.*for.*in.*\]', re.I),  # expensive ops in list comps
    9: re.compile(r'sorted\s*\([^,]+,\s*key\s*=\s*lambda', re.I),  # slow sorting
    # Pattern 14 (Duplicate code blocks) removed — matches any 3+ indented lines
    # Proper detection: AST-based structural similarity comparison
    15: re.compile(r'\b\d{2,}\b', re.MULTILINE),  # magic numbers
    # Pattern 17 (Inconsistent naming) removed — false positives on legitimate names
    19: re.compile(r'\bbif\b[^;]*(?:and|or)[^;]*(?:and|or)[^;]*(?:and|or)', re.MULTILINE),  # complex conditionals

    # Error Prone
    # Pattern 24 (Division by zero) removed — matches any / operator
    # Pattern 25 (Index out of range) removed — matches any [] access
    30: re.compile(r'==\s*(?:None|\[\]|\{\}|["\']["\'])', re.MULTILINE),  # type confusion
    32: re.compile(r'copy\.copy\s*\([^)]*(?:\[|{)', re.MULTILINE),  # shallow copy

    # Security
    27: re.compile(r'(?:\bexecute\b|\bquery\b)\s*\(\s*["\'].*%[sd].*["\']', re.MULTILINE),  # SQL injection
    28: re.compile(r'\bopen\s*\([^)]*(?:input|request|param)', re.MULTILINE),  # path traversal
    34: re.compile(r'(?:\bexecute\b|\bquery\b|\braw\b)\s*\(\s*(?:["\'].*(?:SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER).*\+|f["\'].*\{.*\}.*["\'].*(?:SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER))', re.MULTILINE),  # SQL injection
    35: re.compile(r'(?:os\.system|subprocess\.call|\bexec\b|\beval\b)\s*\([^)]*(?:input|request|param)', re.MULTILINE),  # command injection

    # Architecture
    45: re.compile(r'from\s+\w+\s+import\s+\w+\s*\.\s*\w+', re.MULTILINE),  # tight coupling
    47: re.compile(r'(?:return\s+None|raise\s+\w+|print\s*\()', re.MULTILINE),  # inconsistent error handling

    # Testability
    51: re.compile(r'# pragma: no cover|# noqa|# type: ignore', re.MULTILINE),  # low coverage
    52: re.compile(r'(?:requests\.|urllib|http\.client)\s*\.\s*\w+\s*\(', re.MULTILINE),  # tight coupling
}


# ---------------------------------------------------------------------------
# String search patterns (simple, fast)
# ---------------------------------------------------------------------------

STRING_PATTERNS = {
    # Performance
    # Pattern 1 (I/O inside loops) REMOVED — string search 'open(' matches with open() in with blocks
    # Proper detection uses AST: check if open() is inside for/while AND not inside with
    # Pattern 2 (Nested loops) REMOVED — string search 'for ' matches every for loop
    # Proper detection uses AST: detect for/while inside for/while
    # Pattern 3 (N+1 DB queries) REMOVED from string search.
    # 'execute(' matches every single query and every Alembic op.execute("ALTER ...")
    # DDL statement. N+1 requires a REPEATED query inside a loop.
    # Proper detection uses AST: a DB call inside for/while.
    # See ASTPatternDetector.visit_For / visit_While.
    5: ['json.loads'],                            # large JSON parsing
    # Pattern 6 (try/except in loops) REMOVED — string search 'try:' matches every try
    # Proper detection uses AST: detect try inside for/while
    # Pattern 8 (Recursion) REMOVED — string search 'def ' matches every function
    # Proper detection uses AST: detect self-call in function body

    # Code Quality
    # Pattern 10 (Unused imports) REMOVED — string search 'import ' matches every import
    # Proper detection uses AST: check if imported name is used
    # Pattern 16 (Long param list) REMOVED — string search 'def ' matches every function
    # Proper detection uses AST: count args.args length
    # Pattern 18 (Missing docstrings) REMOVED — string search matches every def/class
    # Proper detection uses AST: check for Expr(Constant(str)) as first statement
    # Pattern 20 (Dead code) REMOVED — string search 'return' matches every return
    # Proper detection uses AST: check for unreachable code after return

    # Error Prone
    # Pattern 21 (Unhandled exceptions) REMOVED — string search 'try:' matches every try
    # Proper detection uses AST: check if try has except/finally
    # Pattern 22 (Silent except) REMOVED — string search 'except:' matches comments
    # Proper detection uses AST: check ExceptHandler.type is None
    # Pattern 23 (Resource not closed) REMOVED — string search 'open(' matches with open() in with blocks
    # Proper detection uses AST: check if open() is outside with statements
    # Pattern 26 (Infinite loop) REMOVED from string search.
    # 'while True:' fires on intentional prompt/event loops that DO break.
    # Proper detection uses AST: while True with no Break in the loop body.
    # See ASTPatternDetector.visit_While.
    # Pattern 29 (Hardcoded secrets) REMOVED — both string search and AST produce false positives
    # String search: 'api_key' matches parameter names (192 false positives)
    # AST: UPPERCASE = 'string' matches key names and regex patterns (6 false positives)
    # Real secrets need entropy analysis, not pattern matching
    # Pattern 31 (Mutable default args) REMOVED — string search '=[]' matches list literals
    # Proper detection uses AST: check FunctionDef.args.defaults for List/Dict/Set nokyber

    # Security
    # Security (precise patterns to avoid false positives)
    36: ['pickle.loads', 'pickle.load'],          # insecure kybererialization
    # Pattern 37 (Missing authentication) — REMOVED from string search.
    # '@app.route'/'@app.get' matches every route decorator, including ones
    # already protected by Depends(get_current_user). Proper detection needs
    # AST: a route handler whose dependencies lack an auth dependency.
    # See ASTPatternDetector.visit_FunctionDef.
    # Pattern 38 (Missing authorization) — REMOVED from string search.
    # 'user_id'/'account_id'/'owner_id' are column names in ORM models,
    # Alembic DDL, and test fixtures. A column definition has no caller and
    # no authorization decision. Proper detection needs AST: a route handler
    # that accepts a user-controlled id without an ownership check.
    # See ASTPatternDetector.visit_FunctionDef.
    39: ['DEBUG = True', 'DEBUG=True'],           # exposed debug
    40: ['.md5(', 'md5(', '.sha1(', 'sha1('],     # weak hash
    # Pattern 41 (HTTP without TLS) — REMOVED from string search.
    # 'http://' matches loopback dev defaults and localhost CORS origins.
    # Proper detection needs AST: skip loopback/localhost hosts.
    # See ASTPatternDetector.visit_Constant.

    # Architecture
    # Pattern 43 (Circular imports) removed — string search 'import ' matches every file
    # Proper circular import detection requires cross-file import graph analysis
    # Pattern 46 (Leaky abstractions) removed — string search '_' matches every dunder method
    # Proper detection: identify intentional API vs internal implementation

    # Testability
    # Pattern 49 (No tests) REMOVED from string search.
    # 'test_' is a raw substring: it matches `def test_*` functions (flagging
    # actual tests as untested) and enum values like "test_point".
    # Proper detection: a MODULE-level observation, derived from whether the
    # file defines test functions. See ASTPatternDetector.visit_FunctionDef.
    50: ['time.time', 'random.', 'sleep('],       # flaky tests

    # Resource Management
    # Pattern 54 (Memory leak) REMOVED from string search.
    # 'global ' fires on every legitimate singleton/cache idiom
    # (_log, _records). Proper detection uses AST: a global name that is
    # mutated in place (append/extend/update/add) with no clear()/reset
    # anywhere in the module. See ASTPatternDetector.visit_Global.
    # Pattern 55 (Too many open files) REMOVED — string search 'open(' matches with open() in with blocks
    # Proper detection uses AST: count open() calls per scope, skip with-managed opens
    56: ['threading.Thread', 'multiprocessing.Process'],  # thread leaks
    57: ['.read()'],                              # large data in memory
    58: ['dict()', 'list()'],                     # unbounded cache
}


# ---------------------------------------------------------------------------
# AST-based pattern detection (Python files only)
# ---------------------------------------------------------------------------


# Pattern metadata: id -> (name, category, severity, fix)
PATTERN_META = {
    1: ('I/O inside loops', 'Performance', 'high', 'Move I/O outside loop'),
    2: ('Nested loops', 'Performance', 'high', 'Use dict/set lookup'),
    3: ('N+1 DB queries', 'Performance', 'high', 'Use IN clause or batch'),
    4: ('Regex in hot paths', 'Performance', 'medium', 'Compile regex outside loop'),
    5: ('Large JSON/XML parsing', 'Performance', 'medium', 'Parse once, cache'),
    6: ('try/except in loops', 'Performance', 'medium', 'Move outside loop'),
    7: ('Expensive ops in list comps', 'Performance', 'medium', 'Use generator or separate step'),
    8: ('Recursion without memoization', 'Performance', 'medium', 'Add @lru_cache'),
    9: ('Slow sorting on large data', 'Performance', 'medium', 'Use list.sort() with key'),
    10: ('Unused imports', 'Performance', 'low', 'Remove with autoflake'),
    11: ('Long method (>30 lines)', 'Code Quality', 'medium', 'Split into smaller functions'),
    12: ('God class (>300 lines or >15 methods)', 'Code Quality', 'medium', 'Extract responsibilities'),
    13: ('Deep nesting (>4 levels)', 'Code Quality', 'medium', 'Early returns, flatten'),
    14: ('Duplicate code blocks', 'Code Quality', 'medium', 'Extract to function'),
    15: ('Magic numbers', 'Code Quality', 'low', 'Use named constants'),
    16: ('Long parameter list (>5)', 'Code Quality', 'medium', 'Use dataclass or config object'),
    17: ('Inconsistent naming', 'Code Quality', 'low', 'Standardize style'),
    18: ('Missing docstrings', 'Code Quality', 'low', 'Add docstring'),
    19: ('Overly complex conditionals', 'Code Quality', 'medium', 'Extract to named function'),
    20: ('Dead code (after return)', 'Code Quality', 'medium', 'Remove unreachable code'),
    21: ('Unhandled exceptions', 'Error Prone', 'high', 'Add exception handling'),
    22: ('Silent except (bare)', 'Error Prone', 'high', 'Catch specific exceptions'),
    23: ('Resource not closed', 'Error Prone', 'high', 'Use context manager (with)'),
    24: ('Division by zero risk', 'Error Prone', 'high', 'Add zero check'),
    25: ('Index out of range risk', 'Error Prone', 'high', 'Use .get() or check length'),
    26: ('Infinite loop risk', 'Error Prone', 'high', 'Add exit condition'),
    27: ('SQL injection', 'Error Prone', 'high', 'Use parameterized queries'),
    28: ('Path traversal', 'Error Prone', 'high', 'Validate and sanitize path'),
    29: ('Hardcoded secrets', 'Error Prone', 'high', 'Move to environment variables'),
    30: ('Type confusion', 'Error Prone', 'medium', 'Use is None, if not list'),
    31: ('Mutable default args', 'Error Prone', 'medium', 'Use None as default'),
    32: ('Shallow copy of nested', 'Error Prone', 'medium', 'Use copy.deepcopy()'),
    33: ('Hardcoded credentials', 'Security', 'critical', 'Move to env / secrets manager'),
    34: ('SQL injection', 'Security', 'critical', 'Use parameterized queries'),
    35: ('Command injection', 'Security', 'critical', 'Use subprocess with args list'),
    36: ('Insecure deserialization', 'Security', 'critical', 'Use JSON or validate input'),
    37: ('Missing authentication', 'Security', 'high', 'Add authentication'),
    38: ('Missing authorization', 'Security', 'high', 'Add permission check'),
    39: ('Exposed debug info', 'Security', 'high', 'Set DEBUG=False in production'),
    40: ('Weak hash', 'Security', 'medium', 'Use bcrypt or argon2'),
    41: ('HTTP without TLS', 'Security', 'medium', 'Enforce HTTPS'),
    42: ('Logging sensitive data', 'Security', 'medium', 'Redact sensitive fields'),
    # Pattern 43 (Circular imports) removed — proper detection requires cross-file import graph analysis
    44: ('God module (>500 lines)', 'Architecture', 'medium', 'Split into modules'),
    45: ('Tight coupling', 'Architecture', 'medium', 'Use interfaces / DI'),
    46: ('Leaky abstractions', 'Architecture', 'medium', 'Encapsulate'),
    47: ('Inconsistent error handling', 'Architecture', 'medium', 'Standardize error handling'),
    48: ('Monolithic function', 'Architecture', 'medium', 'Split by responsibility'),
    49: ('No tests', 'Testability', 'low', 'Add test files'),
    50: ('Flaky tests', 'Testability', 'high', 'Isolate non-determinism'),
    51: ('Low coverage', 'Testability', 'medium', 'Add tests for uncovered code'),
    52: ('Tight coupling (hard to mock)', 'Testability', 'medium', 'Use dependency injection'),
    53: ('Large test files (>500 lines)', 'Testability', 'low', 'Split tests by concern'),
    54: ('Memory leak', 'Resource Management', 'high', 'Use weak references or clear'),
    55: ('Too many open files', 'Resource Management', 'high', 'Use context manager'),
    56: ('Thread leaks', 'Resource Management', 'high', 'Use thread pool'),
    57: ('Large data in memory', 'Resource Management', 'medium', 'Stream or chunk'),
    58: ('Unbounded cache', 'Resource Management', 'medium', 'Use TTL or LRU'),
    # 59 is a rule-quality patch addition: a raw == on a secret-named value.
    # Distinct from pattern 40 (weak hash) — this is about comparison timing.
    59: ('Timing attack', 'Security', 'high', 'Use hmac.compare_digest()'),
}


# Resource-opening functions that should use context managers
# These return resources that need to be closed/freed
RESOURCE_FUNCTIONS = {
    'open', 'urlopen', 'socket', 'HTTPConnection', 'HTTPSConnection',
    'Popen', 'NamedTemporaryFile', 'TemporaryFile', 'SpooledTemporaryFile',
    'ZipFile', 'GzipFile', 'BZ2File', 'LZMAFile', 'FTP', 'FTP_TLS',
    'SMTP', 'SMTP_SSL', 'IMAP4', 'IMAP4_SSL', 'POP3', 'POP3_SSL',
    'NNTP', 'Telnet', 'ServerProxy', 'Process', 'Pool', 'Thread',
    'StringIO', 'BytesIO', 'parse', 'parseString', 'make_parser',
    'ConfigParser', 'FileHandler', 'RotatingFileHandler', 'TimedRotatingFileHandler',
    'URLopener', 'SocketIO', 'wrap_socket', 'Reader', 'Writer',
}

# ---------------------------------------------------------------------------
# Context classification
#
# A pattern match is only meaningful in the right context. These helpers let
# the AST detector decide whether a construct is a request boundary, a test,
# a migration, or a model declaration — instead of matching raw substrings
# that fire on any occurrence of a keyword.
# ---------------------------------------------------------------------------

# Hosts that indicate development configuration, not a production TLS absence.
# (Loopback host literals are matched by name to avoid embedding addresses.)
DEV_HOSTS = {
    'localhost', 'loopback', 'ipv6_loopback', 'unspecified',
}

# Route decorator names that mark a function as an HTTP request handler.
ROUTE_DECORATORS = {
    'route', 'get', 'post', 'put', 'delete', 'patch', 'head', 'options',
}

# Dependency markers that indicate an authenticated request handler.
AUTH_DEPENDENCIES = {
    'get_current_user', 'current_user', 'require_auth', 'get_current_active_user',
    'authenticate', 'verify_token', 'get_current_admin', 'require_permission',
    'Depends', 'Security',
}

# Names that mark a module as a database migration.
MIGRATION_MARKERS = ('alembic', 'migration', 'migrations', 'versions')

# Names that mark a module as an ORM model declaration.
MODEL_MARKERS = ('models', 'model', 'entities', 'schema', 'schemas')
