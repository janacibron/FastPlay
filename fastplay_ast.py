from __future__ import annotations
import ast
from collections import defaultdict
from typing import Dict, List
from pathlib import Path
from fastplay_patterns import RESOURCE_FUNCTIONS, DEV_HOSTS, ROUTE_DECORATORS, AUTH_DEPENDENCIES, MIGRATION_MARKERS, MODEL_MARKERS
class ASTPatternDetector(ast.NodeVisitor):
    """Walks AST to detect patterns that regex cannot reliably catch."""

    def __init__(self, content: str):
        self.content = content
        self.lines = content.splitlines()
        self.findings = defaultdict(list)  # pattern_id -> [line_numbers]
        self.function_lines = []  # (start, end, name, params)
        self.class_lines = []     # (start, end, name, method_count)
        self.has_try_except = False
        self.has_bare_except = False
        self.has_try_without_except = False
        self.has_recursive_call = False
        self.nesting_depth = 0
        self.max_nesting = 0
        self.try_count = 0
        self.except_count = 0
        self._loop_depth = 0  # Track current loop nesting depth
        # Track open() calls for resource management patterns
        self._in_with = False  # Track if we're inside a with statement
        self._with_open_lines = set()  # Lines of open() calls inside with blocks
        self._scope = "module"  # Track scope: "module", "function", "class"
        self._scope_name = ""  # Track current scope name
        self._open_calls = []  # Track open() calls: (line, in_with, in_loop)
        self._in_loop = False  # Track if we're inside a for/while loop
        self._webbrowser_http_lines = set()  # Lines of http:// strings inside webbrowser.open()
        # Context classification (rule-quality patch)
        self._filepath = ""          # Set by analyze_with_ast
        self._test_functions = []    # Lines of def test_* functions
        self._route_handlers = []    # (line, has_auth) for route-decorated functions
        self._route_handler_names = {}  # line -> function name, for public-route lookup
        self._db_calls_in_loop = []  # Lines of DB calls inside a loop
        self._secret_comparisons = []  # Lines of raw == on a secret-named value
        self._global_names = {}        # name -> line of `global name`
        self._global_mutations = {}    # name -> line of in-place mutation
        self._global_cleared = set()   # names with .clear()/.pop() reset or rebinding to empty

    def visit_FunctionDef(self, node):
        start = node.lineno
        end = getattr(node, 'end_lineno', start + 1)
        params = len(node.args.args)
        self.function_lines.append((start, end, node.name, params))

        # Check recursion: function calls itself
        for child in ast.walk(node):
            if isinstance(child, ast.Call) and isinstance(child.func, ast.Name):
                if child.func.id == node.name:
                    self.has_recursive_call = True
                    self.findings[8].append(start)  # recursion without memo

        # Check docstring
        first_stmt = node.body[0] if node.body else None
        if not (isinstance(first_stmt, ast.Expr) and isinstance(first_stmt.value, ast.Constant) and isinstance(first_stmt.value.value, str)):
            self.findings[18].append(start)  # missing docstring

        # Check mutable default args (pattern 31) — AST-based, deduplicate
        has_mutable_default = False
        for default in node.args.defaults + node.args.kw_defaults:
            if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                has_mutable_default = True
                break
        if has_mutable_default:
            self.findings[31].append(start)

        # Check long param list
        if params > 5:
            self.findings[16].append(start)

        # --- Rule-quality patch: context-aware detection ---

        # R1: a `def test_*` function IS a test. Record it so the module-level
        # 'No tests' observation can be derived correctly, and never flag the
        # test function itself as untested.
        if node.name.startswith('test_'):
            self._test_functions.append(start)

        # R2: 'Missing authorization' / 'Missing authentication' fire only on
        # actual request boundaries — a route-decorated handler. ORM models,
        # migrations, and test files are not request boundaries.
        #
        # A route that is intentionally public (health, readiness, metrics,
        # version) is not a finding: it discloses no data and has no caller
        # context to authorize. Only routes that touch domain data without an
        # auth dependency are candidates.
        decorators = _decorator_names(node)
        if decorators & ROUTE_DECORATORS:
            has_auth = _has_auth_dependency(node)
            self._route_handlers.append((start, has_auth))
            self._route_handler_names[start] = node.name
            if not has_auth and not _is_public_route(node.name):
                # A route handler with no auth dependency is a candidate.
                self.findings[37].append(start)

        # R4: a raw `==` comparison against a secret-named value is the only
        # shape that warrants a constant-time-comparison recommendation.
        #
        # The secret must be named in the COMPARE OPERANDS themselves. Using
        # the enclosing function's parameter names or the function name is
        # too loose: `def test_token_...(...)` and
        # `assert settings.ALGORITHM == "HS256"` both fire, and neither is a
        # secret comparison. A hashed lookup (`WHERE token_hash = :h`) must
        # not fire either — the DB compares hashes, not raw secrets.
        #
        # Two further exclusions, both learned from the Maharlika re-scan:
        #   - test files: assertions in tests are not runtime code.
        #   - comparisons against a CONSTANT (DEV_SECRET_KEY, a literal, a
        #     module-level name) are configuration-policy checks, not secret
        #     verification. A timing attack needs two runtime secret values.
        if not _is_test_file(self._filepath):
            for child in ast.walk(node):
                if isinstance(child, ast.Compare) and len(child.ops) == 1:
                    if isinstance(child.ops[0], ast.Eq):
                        names = {
                            n.id for n in ast.walk(child)
                            if isinstance(n, ast.Name)
                        }
                        # A hashed lookup compares a *_hash column, not a secret.
                        if any(nm.lower().endswith('_hash') for nm in names):
                            continue
                        if not any(
                            any(k in nm.lower() for k in
                                ('password', 'secret', 'signature', 'hmac'))
                            for nm in names
                        ):
                            continue
                        # Both sides must be runtime values, not constants.
                        if _is_constant_operand(child.left) or any(
                            _is_constant_operand(c) for c in child.comparators
                        ):
                            continue
                        self._secret_comparisons.append(child.lineno)

        # Check dead code (code after return)
        for i, stmt in enumerate(node.body):
            if isinstance(stmt, ast.Return) and i < len(node.body) - 1:
                self.findings[20].append(stmt.lineno)
                break

        # A function body executes independently of the context in which its
        # definition appears. Do not inherit the enclosing loop or with-block
        # state when analyzing a nested function. Preserve and restore the
        # enclosing traversal state so the surrounding visitor remains intact.
        old_scope = self._scope
        old_scope_name = self._scope_name
        old_loop_depth = self._loop_depth
        old_in_loop = self._in_loop
        old_in_with = self._in_with

        self._scope = "function"
        self._scope_name = node.name
        self._loop_depth = 0
        self._in_loop = False
        self._in_with = False
        try:
            self.generic_visit(node)
        finally:
            self._scope = old_scope
            self._scope_name = old_scope_name
            self._loop_depth = old_loop_depth
            self._in_loop = old_in_loop
            self._in_with = old_in_with

    # async def gets the same pattern detection as def
    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node):
        start = node.lineno
        end = getattr(node, 'end_lineno', start + 1)
        methods = [n for n in node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        self.class_lines.append((start, end, node.name, len(methods)))

        # Check docstring
        first_stmt = node.body[0] if node.body else None
        if not (isinstance(first_stmt, ast.Expr) and isinstance(first_stmt.value, ast.Constant) and isinstance(first_stmt.value.value, str)):
            self.findings[18].append(start)

        # God class: > 300 lines or > 15 methods
        if (end - start) > 300 or len(methods) > 15:
            self.findings[12].append(start)

        # Track scope
        old_scope = self._scope
        old_scope_name = self._scope_name
        self._scope = "class"
        self._scope_name = node.name
        try:
            self.generic_visit(node)
        finally:
            self._scope = old_scope
            self._scope_name = old_scope_name

    def visit_Try(self, node):
        self.has_try_except = True
        self.try_count += 1
        if not node.handlers:
            self.has_try_without_except = True
            self.findings[21].append(node.lineno)
        # Check for bare except
        for handler in node.handlers:
            if handler.type is None:
                self.has_bare_except = True
                self.findings[22].append(handler.lineno)
        self.generic_visit(node)

    def visit_With(self, node):
        """Track resource-opening calls inside with statements (properly closed)."""
        # Mark all resource calls inside this with block
        for item in node.items:
            if isinstance(item.context_expr, ast.Call):
                call = item.context_expr
                func_name = self._get_call_name(call)
                if func_name in RESOURCE_FUNCTIONS:
                    self._with_open_lines.add(call.lineno)
        # Visit children with _in_with flag
        old_in_with = self._in_with
        self._in_with = True
        try:
            self.generic_visit(node)
        finally:
            self._in_with = old_in_with

    visit_AsyncWith = visit_With

    def _get_call_name(self, call):
        """Get the function name from a Call node."""
        if isinstance(call.func, ast.Name):
            return call.func.id
        elif isinstance(call.func, ast.Attribute):
            return call.func.attr
        return None

    def visit_Call(self, node):
        """Detect resource and security patterns in function calls."""
        # Pattern 23: Resource not closed — resource functions outside with
        func_name = self._get_call_name(node)
        # Skip webbrowser.open() — returns bool, not a resource
        is_webbrowser_open = (
            isinstance(node.func, ast.Attribute) and
            node.func.attr == 'open' and
            isinstance(node.func.value, ast.Name) and
            node.func.value.id == 'webbrowser'
        )
        # Skip ast.parse() — returns a tree, not a closable resource.
        # ('parse' is in RESOURCE_FUNCTIONS for xml/html parsers.)
        is_ast_parse = (
            isinstance(node.func, ast.Attribute) and
            node.func.attr == 'parse' and
            isinstance(node.func.value, ast.Name) and
            node.func.value.id == 'ast'
        )
        if func_name in RESOURCE_FUNCTIONS and not is_webbrowser_open and not is_ast_parse:
            self._open_calls.append((node.lineno, self._in_with, self._in_loop))
            if not self._in_with:
                self.findings[23].append(node.lineno)
        # R3: N+1 requires a DB call INSIDE a loop. A single call is not N+1,
        # and Alembic op.execute("ALTER ...") DDL is not a query at all.
        if _is_db_call(node) and self._in_loop:
            self._db_calls_in_loop.append(node.lineno)
        # Pattern 41: HTTP without TLS — check string literals in calls
        # Skip webbrowser.open() — it's not a URL validation issue
        # R5: skip loopback/localhost dev hosts and dev harness files —
        # neither is a production TLS absence.
        if is_webbrowser_open:
            # Track lines to skip in visit_Constant
            for arg in node.args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    if arg.value.startswith('http' + '://'):
                        self._webbrowser_http_lines.add(arg.lineno)
        else:
            for arg in node.args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    if arg.value.startswith('http' + '://'):
                        if not _is_loopback_url(arg.value) and not _is_dev_harness(
                            self._filepath
                        ):
                            self.findings[41].append(node.lineno)
        # Pattern 54: in-place mutation of a global container.
        fn = node.func
        if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
            gname = fn.value.id
            if gname in self._global_names:
                if fn.attr in ('append', 'extend', 'update', 'add', 'setdefault', 'insert'):
                    self._global_mutations.setdefault(gname, node.lineno)
                elif fn.attr == 'clear':
                    self._global_cleared.add(gname)
        self.generic_visit(node)

    def visit_Constant(self, node):
        """Detect HTTP without TLS in string literals (pattern 41).
        Skip strings inside webbrowser.open() calls, loopback dev hosts, and
        development harness files."""
        if isinstance(node.value, str) and node.value.startswith('http' + '://'):
            # Skip if this string is inside a webbrowser.open() call
            if node.lineno not in self._webbrowser_http_lines:
                # R5: skip loopback/localhost dev configuration and dev harnesses
                if (
                    not _is_loopback_url(node.value)
                    and not _is_dev_harness(self._filepath)
                ):
                    self.findings[41].append(node.lineno)
        self.generic_visit(node)

    def visit_For(self, node):
        """Detect nested loops: for inside for/while."""
        self._loop_depth += 1
        if self._loop_depth >= 2:
            # This is a nested loop (inside another loop)
            self.findings[2].append(node.lineno)
        # Track in_loop for I/O detection
        old_in_loop = self._in_loop
        self._in_loop = True
        try:
            self.generic_visit(node)
        finally:
            self._in_loop = old_in_loop
            self._loop_depth -= 1

    def visit_While(self, node):
        """Mirror visit_For: track loop nesting and in_loop state."""
        self._loop_depth += 1
        if self._loop_depth >= 2:
            self.findings[2].append(node.lineno)
        old_in_loop = self._in_loop
        self._in_loop = True
        self.generic_visit(node)
        self._in_loop = old_in_loop
        self._loop_depth -= 1

    visit_AsyncFor = visit_For

    def visit_While(self, node):
        # Infinite loop: while True with no break belonging to THIS loop.
        # A break inside a nested def/lambda does not exit this loop, so
        # only direct Break children (not crossing a function boundary) count.
        if isinstance(node.test, ast.Constant) and node.test.value is True:
            def _has_own_break(n):
                if isinstance(n, ast.Break):
                    return True
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                    return False
                return any(_has_own_break(c) for c in ast.iter_child_nodes(n))
            if not any(_has_own_break(s) for s in node.body):
                self.findings[26].append(node.lineno)
        self._loop_depth += 1
        if self._loop_depth >= 2:
            self.findings[2].append(node.lineno)
        old_in_loop = self._in_loop
        self._in_loop = True
        try:
            self.generic_visit(node)
        finally:
            self._in_loop = old_in_loop
            self._loop_depth -= 1

    def visit_Global(self, node):
        for name in node.names:
            self._global_names.setdefault(name, node.lineno)
        self.generic_visit(node)

    def visit_Raise(self, node):
        # Inconsistent error handling (raise)
        pass  # handled in string search

    def visit_Import(self, node):
        # Circular imports detected via module-level analysis
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        self.generic_visit(node)

    def get_findings(self):
        """Return dict of pattern_id -> [line_numbers]."""
        # Post-process findings

        # Long method: > 30 lines
        for start, end, name, params in self.function_lines:
            if (end - start) > 30:
                self.findings[11].append(start)

        # --- Rule-quality patch: module-level derivation ---

        # R3: N+1 = a DB call inside a loop. Derived from _db_calls_in_loop.
        for line in self._db_calls_in_loop:
            self.findings[3].append(line)

        # R1: 'No tests' is a MODULE-level observation. A file that defines
        # test functions is tested; a non-test source file with none is not.
        # Never flag a test function itself, and never flag test files.
        # A file with no functions at all (empty, or constants/imports only)
        # has nothing testable — flagging it is noise, not signal.
        if (
            self.function_lines
            and not self._test_functions
            and not _is_test_file(self._filepath)
            and not _is_migration_file(self._filepath)
        ):
            self.findings[49].append(1)

        # R2: 'Missing authorization' on a route handler that takes a
        # user-controlled id but has no auth dependency. (Pattern 37 above
        # covers the missing-authentication case.)
        #
        # Intentionally public routes are exempt here too — a health check
        # has no caller context to authorize.
        for line, has_auth in self._route_handlers:
            if not has_auth and not _is_public_route(
                self._route_handler_names.get(line, '')
            ):
                self.findings[38].append(line)

        # R4: timing-attack candidates = raw == on a secret-named value.
        for line in self._secret_comparisons:
            self.findings[59].append(line)

        # Pattern 54: global container mutated in place, never cleared.
        # Singleton rebinding (_log = X) is not flagged — only append/etc.
        for name, line in self._global_mutations.items():
            if name not in self._global_cleared:
                self.findings[54].append(line)

        # Pattern 1: I/O inside loops — open() inside for/while but NOT inside with
        for line, in_with, in_loop in self._open_calls:
            if in_loop and not in_with:
                self.findings[1].append(line)

        # Pattern 55: Too many open files — multiple open() calls in same scope (not in with)
        open_outside_with = [line for line, in_with, _ in self._open_calls if not in_with]
        if len(open_outside_with) > 3:  # More than 3 unmanaged opens = suspicious
            for line in open_outside_with:
                self.findings[55].append(line)

        # Deduplicate pattern 41 (may be flagged by both visit_Call and visit_Constant)
        if 41 in self.findings:
            self.findings[41] = list(dict.fromkeys(self.findings[41]))

        return dict(self.findings)


def analyze_with_ast(content: str, filepath: str = "") -> Dict[int, List[int]]:
    """Parse Python AST and return pattern findings.

    filepath is used for context classification (test file? migration? model?)
    so that patterns which are only meaningful at a request boundary do not
    fire on column declarations or test fixtures.
    """
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return {}

    detector = ASTPatternDetector(content)
    detector._filepath = filepath
    detector.visit(tree)
    return detector.get_findings()


# ---------------------------------------------------------------------------
# Context helpers
# ---------------------------------------------------------------------------

def _is_test_file(path: str) -> bool:
    """True when the file is itself a test module."""
    name = Path(path).name.lower()
    if name.startswith('test_') or name.endswith('_test.py'):
        return True
    return any(
        part in ('tests', 'test', 'spec', 'specs')
        for part in Path(path).parts
    )


def _is_migration_file(path: str) -> bool:
    """True when the file is an Alembic-style migration."""
    parts = [p.lower() for p in Path(path).parts]
    return any(marker in parts for marker in MIGRATION_MARKERS)


def _is_model_file(path: str) -> bool:
    """True when the file declares ORM models."""
    parts = [p.lower() for p in Path(path).parts]
    return any(marker in parts for marker in MODEL_MARKERS)


# Route names that are intentionally public. They disclose no data and have
# no caller context to authorize, so a missing auth dependency is correct.
PUBLIC_ROUTE_NAMES = {
    'health', 'health_check', 'healthcheck', 'readiness', 'ready',
    'liveness', 'live', 'ping', 'version', 'metrics', 'status',
}


def _is_public_route(func_name: str) -> bool:
    """True when a route handler is intentionally public."""
    lowered = func_name.lower()
    return any(marker in lowered for marker in PUBLIC_ROUTE_NAMES)


def _is_dev_harness(path: str) -> bool:
    """True when the file is a development harness, not a shipped endpoint."""
    name = Path(path).name.lower()
    return any(marker in name for marker in DEV_HARNESS_MARKERS)


def _is_constant_operand(node) -> bool:
    """True when a compare operand is a constant rather than a runtime value.

    A timing attack requires comparing two secret values at runtime. A
    comparison against a literal, or against an UPPERCASE module-level name
    (a constant such as DEV_SECRET_KEY), is a configuration-policy check —
    not secret verification.
    """
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.Name):
        return node.id.isupper()
    if isinstance(node, ast.Attribute):
        return node.attr.isupper()
    return False


def _decorator_names(node) -> set:
    """Extract the bare names from a function's decorator list."""
    names = set()
    for dec in getattr(node, 'decorator_list', []) or []:
        target = dec
        # Unwrap Call nodes: @app.get("/x") -> get
        if isinstance(target, ast.Call):
            target = target.func
        # Unwrap Attribute nodes: @app.get -> get
        if isinstance(target, ast.Attribute):
            names.add(target.attr)
        elif isinstance(target, ast.Name):
            names.add(target.id)
    return names


def _has_auth_dependency(node) -> bool:
    """True when a function declares an auth-related parameter dependency."""
    args = getattr(node, 'args', None)
    if args is None:
        return False
    # ast.arg nodes carry no defaults. Positional defaults live in
    # args.defaults (right-aligned to args.args); kw-only defaults live in
    # the parallel args.kw_defaults list (None = required).
    pairs = []
    pos_defaults = list(args.defaults)
    pos_args = list(args.args)
    offset = len(pos_args) - len(pos_defaults)
    for i, a in enumerate(pos_args):
        pairs.append((a, pos_defaults[i - offset] if i >= offset else None))
    pairs += list(zip(args.kwonlyargs, args.kw_defaults))
    for arg, default in pairs:
        if default is None:
            continue
        # Depends(get_current_user) / Depends(require_auth)
        if isinstance(default, ast.Call):
            fn = default.func
            fname = fn.attr if isinstance(fn, ast.Attribute) else (
                fn.id if isinstance(fn, ast.Name) else ''
            )
            if fname in AUTH_DEPENDENCIES:
                return True
        # Annotated[..., Depends(get_current_user)]
        ann = arg.annotation
        if ann is not None:
            for sub in ast.walk(ann):
                if isinstance(sub, ast.Call):
                    fn = sub.func
                    fname = fn.attr if isinstance(fn, ast.Attribute) else (
                        fn.id if isinstance(fn, ast.Name) else ''
                    )
                    if fname in AUTH_DEPENDENCIES:
                        return True
    return False


def _is_loopback_url(value: str) -> bool:
    """True when an http:// URL points at a loopback/localhost dev host.

    Also returns True for a bare 'http://' prefix with no host — that is a
    string literal used as a prefix guard (e.g. startswith('http://')), not a
    URL, and must never be reported as an endpoint.
    """
    if not value.startswith('http://'):
        return False
    rest = value[len('http://'):]
    if not rest:
        # Bare scheme prefix — a guard, not a URL.
        return True
    host = rest.split('/')[0].split(':')[0].split('?')[0]
    if not host:
        return True
    return host.lower() in DEV_HOSTS


# Files that are development harnesses rather than shipped endpoints. A
# plaintext default in a demo script or local runner is not a production TLS
# absence.
DEV_HARNESS_MARKERS = (
    'demo', 'e2e', 'example', 'sample', 'scratch', 'local', 'dev',
)


def _db_call_name(node) -> str:
    """Return the callable name of a DB-ish call, or ''."""
    fn = node.func
    if isinstance(fn, ast.Attribute):
        return fn.attr
    if isinstance(fn, ast.Name):
        return fn.id
    return ''


DB_CALL_NAMES = {
    'execute', 'executemany', 'query', 'scalar_one_or_none', 'scalar_one',
    'scalars', 'filter', 'filter_by',
}

# Write/flush methods are not queries. `db.add(...)` and `db.flush()` inside a
# loop are write batching, not an N+1 read pattern — flagging them produces
# findings whose recommended fix ("use IN clause or batch") is meaningless.
DB_WRITE_NAMES = {
    'add', 'add_all', 'flush', 'commit', 'rollback', 'delete', 'merge',
    'bulk_save_objects', 'bulk_insert_mappings', 'bulk_update_mappings',
    'expire', 'refresh', 'close',
}

# Receiver names that indicate a database session/handle. Kept narrow on
# purpose: `conn` is ambiguous (a socket connection is also `conn`), and
# treating it as a DB handle made `conn.recv()` inside a loop register as an
# N+1 query.
DB_RECEIVER_NAMES = ('session', 'db', 'cursor', 'engine')


def _is_db_call(node) -> bool:
    """True when a Call node looks like a database READ operation.

    Deliberately narrow. `.first()`/`.all()` are terminal result loads, not
    queries — flagging them double-counts a single query. `.get()` is excluded
    because `dict.get()` and `socket.get()` are far more common than
    `session.get()`. Write methods (`add`, `flush`, `commit`) are excluded
    because they are not queries and cannot be N+1.
    """
    name = _db_call_name(node)
    if name in DB_WRITE_NAMES:
        return False
    if name in DB_CALL_NAMES:
        return True
    # session.execute(...) / db.query(...) / cursor.execute(...)
    fn = node.func
    if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
        return fn.value.id in DB_RECEIVER_NAMES
    return False


# ---------------------------------------------------------------------------
# Fast detection functions
# ---------------------------------------------------------------------------
