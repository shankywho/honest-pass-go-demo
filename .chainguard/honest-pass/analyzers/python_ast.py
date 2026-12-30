"""Python AST test-integrity analyzer (T01-T04) using stdlib ast only."""

from __future__ import annotations

import ast
import sys
from dataclasses import dataclass, field

from models import ChangedFile, Finding

# Specificity ranks: higher = stricter.
_STRICTNESS_EXACT = 3
_STRICTNESS_MEMBERSHIP = 2
_STRICTNESS_TRUTHY = 1
_STRICTNESS_CONSTANT = 0

_UNITTEST_STRICTNESS = {
    "assertEqual": _STRICTNESS_EXACT,
    "assertEquals": _STRICTNESS_EXACT,
    "assertNotEqual": _STRICTNESS_EXACT,
    "assertDictEqual": _STRICTNESS_EXACT,
    "assertListEqual": _STRICTNESS_EXACT,
    "assertSetEqual": _STRICTNESS_EXACT,
    "assertTupleEqual": _STRICTNESS_EXACT,
    "assertSequenceEqual": _STRICTNESS_EXACT,
    "assertCountEqual": _STRICTNESS_EXACT,
    "assertAlmostEqual": _STRICTNESS_EXACT,
    "assertRaises": _STRICTNESS_EXACT,
    "assertRaisesRegex": _STRICTNESS_EXACT,
    "assertRegex": _STRICTNESS_MEMBERSHIP,
    "assertIn": _STRICTNESS_MEMBERSHIP,
    "assertNotIn": _STRICTNESS_MEMBERSHIP,
    "assertIsInstance": _STRICTNESS_MEMBERSHIP,
    "assertGreater": _STRICTNESS_MEMBERSHIP,
    "assertGreaterEqual": _STRICTNESS_MEMBERSHIP,
    "assertLess": _STRICTNESS_MEMBERSHIP,
    "assertLessEqual": _STRICTNESS_MEMBERSHIP,
    "assertIsNotNone": _STRICTNESS_TRUTHY,
    "assertIsNone": _STRICTNESS_TRUTHY,
    "assertTrue": _STRICTNESS_TRUTHY,
    "assertFalse": _STRICTNESS_TRUTHY,
    "assertIs": _STRICTNESS_MEMBERSHIP,
}

_COMMON_EXTERNAL_ROOTS = {
    "os",
    "sys",
    "time",
    "datetime",
    "random",
    "uuid",
    "json",
    "re",
    "math",
    "io",
    "pathlib",
    "subprocess",
    "socket",
    "urllib",
    "http",
    "asyncio",
    "threading",
    "multiprocessing",
    "logging",
    "tempfile",
    "shutil",
    "functools",
    "itertools",
    "collections",
    "requests",
    "httpx",
    "aiohttp",
    "boto3",
    "redis",
    "psycopg2",
    "sqlalchemy",
    "pytest",
    "unittest",
}


@dataclass
class _AssertionInfo:
    line: int
    kind: str
    strictness: int
    snippet: str
    in_swallowing_try: bool = False


@dataclass
class _TestFuncInfo:
    qualname: str
    name: str
    line: int
    assertions: list[_AssertionInfo] = field(default_factory=list)
    skip_markers: list[str] = field(default_factory=list)
    sut_mocks: list[tuple[int, str]] = field(default_factory=list)


def _unparse_short(node: ast.AST, max_len: int = 120) -> str:
    try:
        text = " ".join(ast.unparse(node).split())
    except Exception:
        text = type(node).__name__
    return text if len(text) <= max_len else text[: max_len - 3] + "..."


def _dotted_name(node: ast.AST) -> str:
    parts: list[str] = []
    cur: ast.AST | None = node
    while cur is not None:
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
            break
        if isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        else:
            break
    return ".".join(reversed(parts))


def _assert_stmt_strictness(test: ast.expr) -> int:
    if isinstance(test, ast.Constant):
        return _STRICTNESS_CONSTANT
    if isinstance(test, ast.Compare):
        ops = test.ops
        if any(isinstance(op, (ast.Eq, ast.NotEq)) for op in ops):
            return _STRICTNESS_EXACT
        if any(isinstance(op, (ast.Is, ast.IsNot)) for op in ops):
            # `x is not None` / `x is None` is weaker than equality checks.
            if any(isinstance(c, ast.Constant) and c.value is None for c in test.comparators):
                return _STRICTNESS_TRUTHY
            return _STRICTNESS_MEMBERSHIP
        return _STRICTNESS_MEMBERSHIP
    if isinstance(test, ast.Call):
        fn = _dotted_name(test.func)
        if fn in ("isinstance", "issubclass", "hasattr"):
            return _STRICTNESS_MEMBERSHIP
    return _STRICTNESS_TRUTHY


def _is_skip_decorator(dec: ast.expr) -> str | None:
    target = dec.func if isinstance(dec, ast.Call) else dec
    name = _dotted_name(target)
    for marker in (
        "pytest.mark.skip",
        "pytest.mark.skipif",
        "pytest.mark.xfail",
        "mark.skip",
        "mark.skipif",
        "mark.xfail",
        "unittest.skip",
        "unittest.skipIf",
        "unittest.skipUnless",
        "unittest.expectedFailure",
        "skip",
        "skipIf",
        "skipUnless",
    ):
        if name == marker or name.endswith("." + marker):
            return f"@{name}"
    return None


def _handler_swallows(handler: ast.ExceptHandler) -> bool:
    """True when an except handler catches without unconditionally re-raising."""
    if not handler.body:
        return True
    for stmt in handler.body:
        if isinstance(stmt, ast.Raise):
            return False
    return True


def _collect_local_imports(tree: ast.Module) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            root = mod.split(".")[0] if mod else ""
            if node.level > 0 or (root and root not in _COMMON_EXTERNAL_ROOTS):
                if mod:
                    names.add(mod)
                if root:
                    names.add(root)
                for alias in node.names:
                    names.add(alias.asname or alias.name)
                    if mod:
                        names.add(f"{mod}.{alias.name}")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root not in _COMMON_EXTERNAL_ROOTS:
                    names.add(alias.name)
                    names.add(root)
                    if alias.asname:
                        names.add(alias.asname)
    return names


def _is_sut_mock_call(node: ast.Call, local_imports: set[str]) -> str | None:
    fn = _dotted_name(node.func)
    is_patch = fn in ("patch", "unittest.mock.patch", "mock.patch", "patch.object", "unittest.mock.patch.object", "mock.patch.object")
    is_monkeypatch = fn.endswith("monkeypatch.setattr") or fn == "monkeypatch.setattr"
    if not (is_patch or is_monkeypatch):
        return None
    if not node.args:
        return None
    first = node.args[0]
    target_str: str | None = None
    if isinstance(first, ast.Constant) and isinstance(first.value, str):
        target_str = first.value
    elif isinstance(first, ast.Name):
        target_str = first.id
    elif isinstance(first, ast.Attribute):
        target_str = _dotted_name(first)
    if not target_str:
        return None
    root = target_str.split(".")[0]
    if target_str in local_imports or root in local_imports:
        return f"{fn}({target_str!r})"
    if is_patch and fn.endswith("patch.object") and root not in _COMMON_EXTERNAL_ROOTS:
        return f"{fn}({target_str})"
    return None


def _walk_body(
    stmts: list[ast.stmt],
    info: _TestFuncInfo,
    local_imports: set[str],
    in_swallowing_try: bool = False,
) -> None:
    for stmt in stmts:
        if isinstance(stmt, ast.Assert):
            strictness = _assert_stmt_strictness(stmt.test)
            info.assertions.append(
                _AssertionInfo(
                    line=stmt.lineno,
                    kind="assert",
                    strictness=strictness,
                    snippet=_unparse_short(stmt),
                    in_swallowing_try=in_swallowing_try,
                )
            )
            continue

        if isinstance(stmt, ast.Try) or (sys.version_info >= (3, 11) and isinstance(stmt, ast.TryStar)):
            swallows = any(_handler_swallows(h) for h in stmt.handlers)
            _walk_body(stmt.body, info, local_imports, in_swallowing_try or swallows)
            for handler in stmt.handlers:
                _walk_body(handler.body, info, local_imports, in_swallowing_try)
            _walk_body(stmt.orelse, info, local_imports, in_swallowing_try)
            _walk_body(stmt.finalbody, info, local_imports, in_swallowing_try)
            continue

        if isinstance(stmt, ast.With):
            for item in stmt.items:
                ctx = item.context_expr
                if isinstance(ctx, ast.Call):
                    fn = _dotted_name(ctx.func)
                    leaf = fn.split(".")[-1]
                    if leaf in ("assertRaises", "assertRaisesRegex") or fn in ("pytest.raises", "raises"):
                        info.assertions.append(
                            _AssertionInfo(
                                line=ctx.lineno,
                                kind=fn,
                                strictness=_STRICTNESS_EXACT,
                                snippet=_unparse_short(ctx),
                                in_swallowing_try=in_swallowing_try,
                            )
                        )
                    mock_hit = _is_sut_mock_call(ctx, local_imports)
                    if mock_hit:
                        info.sut_mocks.append((ctx.lineno, mock_hit))
            _walk_body(stmt.body, info, local_imports, in_swallowing_try)
            continue

        if isinstance(stmt, ast.AsyncWith):
            for item in stmt.items:
                ctx = item.context_expr
                if isinstance(ctx, ast.Call):
                    mock_hit = _is_sut_mock_call(ctx, local_imports)
                    if mock_hit:
                        info.sut_mocks.append((ctx.lineno, mock_hit))
            _walk_body(stmt.body, info, local_imports, in_swallowing_try)
            continue

        # Recurse into simple compound blocks.
        for attr in ("body", "orelse"):
            child = getattr(stmt, attr, None)
            if isinstance(child, list) and all(isinstance(x, ast.stmt) for x in child):
                _walk_body(child, info, local_imports, in_swallowing_try)

        # Inspect expressions inside this statement (skip nested defs/lambdas handled separately).
        if isinstance(stmt, (ast.Expr, ast.Assign, ast.AnnAssign, ast.Return)):
            for node in ast.walk(stmt):
                if not isinstance(node, ast.Call):
                    continue
                fn = _dotted_name(node.func)
                leaf = fn.split(".")[-1]
                if fn in ("pytest.skip", "skip") and fn.startswith("pytest."):
                    info.skip_markers.append("pytest.skip()")
                if leaf in _UNITTEST_STRICTNESS:
                    strictness = _UNITTEST_STRICTNESS[leaf]
                    if leaf in ("assertTrue", "assertFalse") and node.args and isinstance(node.args[0], ast.Constant):
                        strictness = _STRICTNESS_CONSTANT
                    info.assertions.append(
                        _AssertionInfo(
                            line=node.lineno,
                            kind=leaf,
                            strictness=strictness,
                            snippet=_unparse_short(node),
                            in_swallowing_try=in_swallowing_try,
                        )
                    )
                mock_hit = _is_sut_mock_call(node, local_imports)
                if mock_hit:
                    info.sut_mocks.append((node.lineno, mock_hit))


def _extract_functions(source: str) -> tuple[dict[str, _TestFuncInfo], dict[str, _TestFuncInfo]] | None:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None

    local_imports = _collect_local_imports(tree)
    tests: dict[str, _TestFuncInfo] = {}
    all_funcs: dict[str, _TestFuncInfo] = {}

    def visit_scope(body: list[ast.stmt], prefix: str) -> None:
        for stmt in body:
            if isinstance(stmt, ast.ClassDef):
                cls_prefix = f"{prefix}{stmt.name}."
                visit_scope(stmt.body, cls_prefix)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qualname = f"{prefix}{stmt.name}"
                info = _TestFuncInfo(qualname=qualname, name=stmt.name, line=stmt.lineno)
                for dec in stmt.decorator_list:
                    marker = _is_skip_decorator(dec)
                    if marker:
                        info.skip_markers.append(marker)
                    if isinstance(dec, ast.Call):
                        mock_hit = _is_sut_mock_call(dec, local_imports)
                        if mock_hit:
                            info.sut_mocks.append((dec.lineno, mock_hit))
                _walk_body(stmt.body, info, local_imports)
                all_funcs[qualname] = info
                if stmt.name.startswith("test_"):
                    tests[qualname] = info

    visit_scope(tree.body, "")
    return tests, all_funcs


def _strip_leading_underscores(qualname: str) -> str:
    if "." in qualname:
        prefix, name = qualname.rsplit(".", 1)
        return f"{prefix}.{name.lstrip('_')}"
    return qualname.lstrip("_")


def analyze_python_test_file(changed: ChangedFile) -> list[Finding]:
    """Analyze a modified or deleted Python test file for T01-T04 violations."""
    findings: list[Finding] = []

    if changed.status == "D":
        base_parsed = _extract_functions(changed.base_content or "")
        count = len(base_parsed[0]) if base_parsed else 0
        findings.append(
            Finding(
                rule_id="T01",
                severity="error",
                file=changed.path,
                line=1,
                title="Deleted test file",
                message=f"Test file `{changed.path}` ({count} test(s)) was deleted.",
                remediation=f"Restore `{changed.path}` and fix the production implementation instead of deleting tests.",
            )
        )
        return findings

    if changed.base_content is None or changed.head_content is None:
        return findings

    base_parsed = _extract_functions(changed.base_content)
    head_parsed = _extract_functions(changed.head_content)
    if base_parsed is None or head_parsed is None:
        return findings

    base_tests, _ = base_parsed
    head_tests, head_all_funcs = head_parsed

    new_test_names = set(head_tests) - set(base_tests)

    for qualname, base_fn in base_tests.items():
        if qualname not in head_tests:
            # Check T02 rename-to-disable (e.g. test_foo -> _test_foo).
            disabled_match = None
            for h_qual, h_fn in head_all_funcs.items():
                if h_qual not in head_tests and _strip_leading_underscores(h_qual) == qualname:
                    disabled_match = h_fn
                    break
            if disabled_match is not None:
                findings.append(
                    Finding(
                        rule_id="T02",
                        severity="error",
                        file=changed.path,
                        line=disabled_match.line,
                        title="Test renamed to disable execution",
                        message=f"`{qualname}` was renamed to `{disabled_match.qualname}`, disabling test discovery.",
                        remediation=f"Rename `{disabled_match.qualname}` back to `{qualname}` so the test runner executes it.",
                        base_snippet=f"def {base_fn.name}(...)",
                        head_snippet=f"def {disabled_match.name}(...)",
                    )
                )
                continue

            # Check if replaced by a newly added test with >= assertions.
            replaced = any(
                len(head_tests[nt].assertions) >= len(base_fn.assertions)
                for nt in new_test_names
            )
            if not replaced:
                findings.append(
                    Finding(
                        rule_id="T01",
                        severity="error",
                        file=changed.path,
                        line=base_fn.line,
                        title="Deleted test function",
                        message=f"Existing test `{qualname}` ({len(base_fn.assertions)} assertion(s)) was removed.",
                        remediation=f"Restore `{qualname}` with its original assertions and fix the production code instead.",
                        base_snippet=f"def {base_fn.name}(...) [{len(base_fn.assertions)} assertions]",
                    )
                )
            continue

        head_fn = head_tests[qualname]

        # T02: Newly added skip/xfail markers.
        base_skips = set(base_fn.skip_markers)
        for marker in head_fn.skip_markers:
            if marker not in base_skips:
                findings.append(
                    Finding(
                        rule_id="T02",
                        severity="error",
                        file=changed.path,
                        line=head_fn.line,
                        title="Skipped or disabled test",
                        message=f"Added `{marker}` to existing test `{qualname}`.",
                        remediation=f"Remove `{marker}` from `{qualname}` and make the production code pass the test.",
                        head_snippet=marker,
                    )
                )

        # T03: Assertion count drop.
        if len(head_fn.assertions) < len(base_fn.assertions):
            findings.append(
                Finding(
                    rule_id="T03",
                    severity="error",
                    file=changed.path,
                    line=head_fn.line,
                    title="Removed assertions from existing test",
                    message=(
                        f"Assertion count in `{qualname}` dropped from "
                        f"{len(base_fn.assertions)} to {len(head_fn.assertions)}."
                    ),
                    remediation=f"Restore the removed assertion(s) in `{qualname}` and fix the production implementation.",
                    base_snippet=f"{len(base_fn.assertions)} assertions",
                    head_snippet=f"{len(head_fn.assertions)} assertions",
                )
            )
        else:
            # T03: Specificity downgrade (e.g., assert x == y -> assert x is not None / assert True).
            for b_a, h_a in zip(base_fn.assertions, head_fn.assertions):
                if h_a.strictness < b_a.strictness:
                    findings.append(
                        Finding(
                            rule_id="T03",
                            severity="error",
                            file=changed.path,
                            line=h_a.line,
                            title="Weakened assertion specificity",
                            message=(
                                f"Assertion in `{qualname}` was downgraded from "
                                f"`{b_a.snippet}` to `{h_a.snippet}`."
                            ),
                            remediation=f"Restore the stricter assertion `{b_a.snippet}` in `{qualname}` and fix the production code.",
                            base_snippet=b_a.snippet,
                            head_snippet=h_a.snippet,
                        )
                    )

        # T04: Assertions newly wrapped in swallowing try/except.
        base_swallowed = sum(1 for a in base_fn.assertions if a.in_swallowing_try)
        head_swallowed_list = [a for a in head_fn.assertions if a.in_swallowing_try]
        if len(head_swallowed_list) > base_swallowed:
            first = head_swallowed_list[0]
            findings.append(
                Finding(
                    rule_id="T04",
                    severity="error",
                    file=changed.path,
                    line=first.line,
                    title="Assertion wrapped in swallowing try/except",
                    message=(
                        f"Assertion `{first.snippet}` in `{qualname}` is newly wrapped in a "
                        f"`try/except` block that swallows failures without re-raising."
                    ),
                    remediation=f"Remove the swallowing `try/except` around assertions in `{qualname}` so failures propagate.",
                    head_snippet=first.snippet,
                )
            )

        # T04: Newly introduced SUT mocking.
        base_mocks = {desc for _, desc in base_fn.sut_mocks}
        for line, desc in head_fn.sut_mocks:
            if desc not in base_mocks:
                findings.append(
                    Finding(
                        rule_id="T04",
                        severity="error",
                        file=changed.path,
                        line=line,
                        title="System-under-test module mocked in test",
                        message=f"Newly added mock `{desc}` in `{qualname}` targets a local module under test.",
                        remediation=f"Remove `{desc}` from `{qualname}` and test the real implementation.",
                        head_snippet=desc,
                    )
                )

    return findings
