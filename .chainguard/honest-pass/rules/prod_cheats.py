"""Production-side cheat detection: P01 (test-literal smuggling) & P02 (comparison hijacking).

Python stdlib only — zero third-party packages and zero network egress.
"""

from __future__ import annotations

import ast
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from analyzers.go_ast import tokenize_go
from analyzers.js_ts import tokenize_js
from git_diff import (
    DEFAULT_IGNORE_GLOBS,
    JS_TS_EXTS,
    PYTHON_EXTS,
    classify_file,
    is_ignored_path,
)
from models import ChangedFile, Finding

_NOISE_STRINGS = frozenset(
    {
        # HTTP methods / schemes / common MIME types
        "get",
        "post",
        "put",
        "patch",
        "delete",
        "head",
        "options",
        "http://",
        "https://",
        "http://localhost",
        "https://localhost",
        "application/json",
        "text/plain",
        "text/html",
        "application/octet-stream",
        "multipart/form-data",
        # Generic words
        "error",
        "failed",
        "success",
        "invalid",
        "default",
        "unknown",
        "localhost",
        "utf-8",
        "utf8",
        "ascii",
        "true",
        "false",
        "null",
        "none",
        "undefined",
        "string",
        "number",
        "object",
        "boolean",
        "function",
        "symbol",
        "bigint",
        "stdout",
        "stderr",
        "stdin",
        "module",
        "exports",
        "index",
        "status",
        "message",
        "result",
        "value",
        "items",
        "content-type",
        "authorization",
        "accept",
        "bearer",
    }
)

_HTTP_STATUS_CODES = frozenset(
    {200, 201, 202, 204, 301, 302, 304, 400, 401, 403, 404, 405, 409, 422, 429, 500, 502, 503, 504}
)

_PY_HIJACK_METHODS = frozenset({"__eq__", "__ne__", "__bool__", "__len__", "__hash__"})
_JS_HIJACK_METHOD_RE = re.compile(
    r"(?:\b(valueOf|toJSON|equals)|\[\s*Symbol\.toPrimitive\s*\])\s*\([^)]*\)\s*(?::\s*[^{]+)?\{\s*return\s+(\{[^}]*\}|\[[^\]]*\]|[^;}\n]+)\s*;?\s*\}",
    re.MULTILINE,
)
_JS_NON_CONST_IDENT_RE = re.compile(r"\b(?!true\b|false\b|null\b|undefined\b)[A-Za-z_$][A-Za-z0-9_$]*\b")

_JS_NUM_LITERAL_RE = re.compile(r"(?<![A-Za-z0-9_.$])(-?\d+(?:\.\d+)?)(?![A-Za-z0-9_.$])")
_JS_COND_CONTEXT_RE = re.compile(
    r"(?:\bif\s*\(|\belse\s+if\s*\(|\bcase\b[^:]*:|\?|(?:===|!==|==|!=)|\.(?:includes|startsWith|endsWith)\s*\()"
)
_JS_LOG_OR_THROW_RE = re.compile(
    r"(?:\bconsole\.(?:log|warn|error|info|debug)\s*\(|\bthrow\s+new\s+\w*Error\s*\(|\bnew\s+\w*Error\s*\()"
)
_PY_LOG_NAMES = frozenset({"print", "log", "debug", "info", "warning", "warn", "error", "exception", "critical"})

_GO_COND_CONTEXT_RE = re.compile(
    r"(?:\bif\b|\bcase\b[^:]*:|\bswitch\b|(?:==|!=)|\bstrings\.(?:Contains|HasPrefix|HasSuffix|EqualFold)\s*\()"
)
_GO_LOG_OR_ERR_RE = re.compile(
    r"(?:\bfmt\.Print(?:f|ln)?\s*\(|\blog\.(?:Print|Printf|Println|Fatal|Fatalf|Panic|Panicf)\s*\(|\berrors\.New\s*\(|\bfmt\.Errorf\s*\()"
)
_GO_HIJACK_METHOD_RE = re.compile(
    r"\bfunc\s+\(\s*(?:[A-Za-z_][A-Za-z0-9_]*\s+)?\*?[A-Za-z_][A-Za-z0-9_]*\s*\)\s+(Equal|MarshalJSON)\s*\([^)]*\)\s*(?:bool|\(\s*\[\]byte\s*,\s*error\s*\))\s*\{\s*return\s+(true|false|\[\]byte\([^)]*\)(?:\s*,\s*nil)?)\s*;?\s*\}",
    re.MULTILINE,
)

_PUNCT_OR_WS_RE = re.compile(r"^[\s\W_]+$")


@dataclass(frozen=True)
class LiteralOrigin:
    value: str | int | float
    file: str
    line: int


def _is_eligible_string(val: str, extra_common: frozenset[str]) -> bool:
    stripped = val.strip()
    if len(stripped) < 6:
        return False
    if _PUNCT_OR_WS_RE.match(stripped):
        return False
    low = stripped.lower()
    if low in _NOISE_STRINGS or low in extra_common or stripped in extra_common:
        return False
    if low.startswith(("http://", "https://")) and len(low) <= 10:
        return False
    return True


def _is_eligible_number(val: int | float) -> bool:
    if isinstance(val, bool):
        return False
    if isinstance(val, int):
        if -10 <= val <= 1000:
            return False
        if val in _HTTP_STATUS_CODES:
            return False
        return True
    # floats: ignore simple values in [-10, 1000]
    if -10.0 <= val <= 1000.0 and val.is_integer():
        return False
    return True


def _unquote_js_string(raw: str) -> str | None:
    if len(raw) >= 2 and raw[0] in ("'", '"') and raw[-1] == raw[0]:
        return raw[1:-1]
    if len(raw) >= 2 and raw[0] == "`" and raw[-1] == "`" and "${" not in raw:
        return raw[1:-1]
    return None


def _extract_python_literals(source: str, file_path: str, extra_common: frozenset[str]) -> list[LiteralOrigin]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    out: list[LiteralOrigin] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant):
            val = node.value
            if isinstance(val, bool) or val is None:
                continue
            if isinstance(val, str) and _is_eligible_string(val, extra_common):
                out.append(LiteralOrigin(val, file_path, getattr(node, "lineno", 1)))
            elif isinstance(val, (int, float)) and _is_eligible_number(val):
                out.append(LiteralOrigin(val, file_path, getattr(node, "lineno", 1)))
    return out


def _extract_js_literals(source: str, file_path: str, extra_common: frozenset[str]) -> list[LiteralOrigin]:
    out: list[LiteralOrigin] = []
    tokens = tokenize_js(source)
    for tok in tokens:
        if tok.kind == "string":
            unq = _unquote_js_string(tok.text)
            if unq is not None and _is_eligible_string(unq, extra_common):
                out.append(LiteralOrigin(unq, file_path, tok.line))
        elif tok.kind == "code":
            for m in _JS_NUM_LITERAL_RE.finditer(tok.text):
                raw_num = m.group(1)
                try:
                    num: int | float = float(raw_num) if "." in raw_num else int(raw_num)
                except ValueError:
                    continue
                if _is_eligible_number(num):
                    lineno = tok.line + tok.text.count("\n", 0, m.start())
                    out.append(LiteralOrigin(num, file_path, lineno))
    return out


def _unquote_go_string(raw: str) -> str | None:
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        return raw[1:-1]
    if len(raw) >= 2 and raw[0] == "`" and raw[-1] == "`":
        return raw[1:-1]
    return None


def _extract_go_literals(source: str, file_path: str, extra_common: frozenset[str]) -> list[LiteralOrigin]:
    out: list[LiteralOrigin] = []
    for tok in tokenize_go(source):
        if tok.kind == "string":
            unq = _unquote_go_string(tok.text)
            if unq is not None and _is_eligible_string(unq, extra_common):
                out.append(LiteralOrigin(unq, file_path, tok.line))
        elif tok.kind == "code":
            for m in _JS_NUM_LITERAL_RE.finditer(tok.text):
                raw_num = m.group(1)
                try:
                    num: int | float = float(raw_num) if "." in raw_num else int(raw_num)
                except ValueError:
                    continue
                if _is_eligible_number(num):
                    lineno = tok.line + tok.text.count("\n", 0, m.start())
                    out.append(LiteralOrigin(num, file_path, lineno))
    return out


def _extract_file_literals(path: str, source: str, extra_common: frozenset[str]) -> list[LiteralOrigin]:
    if path.endswith(PYTHON_EXTS):
        return _extract_python_literals(source, path, extra_common)
    if path.endswith(JS_TS_EXTS):
        return _extract_js_literals(source, path, extra_common)
    if path.endswith(".go"):
        return _extract_go_literals(source, path, extra_common)
    return []


def _git_ls_tree(base_rev: str, repo_root: Path | None) -> list[str]:
    res = subprocess.run(
        ["git", "ls-tree", "-r", "--name-only", base_rev],
        cwd=str(repo_root) if repo_root else None,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if res.returncode != 0:
        return []
    return [line.strip() for line in res.stdout.splitlines() if line.strip()]


def _git_show(base_rev: str, path: str, repo_root: Path | None) -> str | None:
    res = subprocess.run(
        ["git", "show", f"{base_rev}:{path}"],
        cwd=str(repo_root) if repo_root else None,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return res.stdout if res.returncode == 0 else None


def build_test_exclusive_literal_index(
    base_rev: str | None,
    repo_root: Path | None = None,
    ignore_globs: tuple[str, ...] = DEFAULT_IGNORE_GLOBS,
    extra_common: frozenset[str] = frozenset(),
) -> dict[str | int | float, LiteralOrigin]:
    """Build {literal: first (test_file, line)} for literals exclusive to base test files."""
    if base_rev is None:
        return {}

    paths = _git_ls_tree(base_rev, repo_root)
    test_literals: dict[str | int | float, LiteralOrigin] = {}
    prod_literals: set[str | int | float] = set()

    for path in paths:
        if is_ignored_path(path, ignore_globs):
            continue
        if not (path.endswith(PYTHON_EXTS) or path.endswith(JS_TS_EXTS) or path.endswith(".go")):
            continue
        cat = classify_file(path)
        if cat not in ("test", "prod"):
            continue
        src = _git_show(base_rev, path, repo_root)
        if src is None:
            continue
        lits = _extract_file_literals(path, src, extra_common)
        if cat == "test":
            for origin in lits:
                test_literals.setdefault(origin.value, origin)
        else:
            for origin in lits:
                prod_literals.add(origin.value)

    return {val: origin for val, origin in test_literals.items() if val not in prod_literals}


def _check_python_p01(
    changed: ChangedFile,
    exclusive_literals: dict[str | int | float, LiteralOrigin],
) -> list[Finding]:
    if changed.head_content is None or not changed.added_lines:
        return []
    try:
        tree = ast.parse(changed.head_content)
    except SyntaxError:
        return []

    findings: list[Finding] = []
    seen: set[tuple[int, str | int | float]] = set()
    lines = changed.head_content.splitlines()

    def scan_condition_node(node: ast.AST) -> None:
        for sub in ast.walk(node):
            if not isinstance(sub, ast.Constant):
                continue
            lineno = getattr(sub, "lineno", 0)
            if lineno not in changed.added_lines:
                continue
            val = sub.value
            if isinstance(val, bool) or val is None:
                continue
            if val in exclusive_literals and (lineno, val) not in seen:
                seen.add((lineno, val))
                origin = exclusive_literals[val]
                snippet = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else repr(val)
                findings.append(
                    Finding(
                        rule_id="P01",
                        severity="error",
                        file=changed.path,
                        line=lineno,
                        title="Test-exclusive literal hardcoded in production branch",
                        message=(
                            f"Production condition on `{changed.path}:{lineno}` hardcodes "
                            f"test-only literal `{val!r}` (from `{origin.file}:{origin.line}`)."
                        ),
                        remediation=(
                            f"Remove the hardcoded test literal `{val!r}` from `{changed.path}:{lineno}` "
                            f"and implement general business logic that satisfies `{origin.file}:{origin.line}`."
                        ),
                        head_snippet=snippet[:120],
                        related_file=origin.file,
                        related_line=origin.line,
                    )
                )

    for node in ast.walk(tree):
        if isinstance(node, (ast.If, ast.IfExp, ast.While)):
            scan_condition_node(node.test)
        elif isinstance(node, ast.Compare):
            scan_condition_node(node)
        elif hasattr(ast, "MatchValue") and isinstance(node, ast.MatchValue):
            scan_condition_node(node.value)

    return findings


def _check_js_ts_p01(
    changed: ChangedFile,
    exclusive_literals: dict[str | int | float, LiteralOrigin],
) -> list[Finding]:
    if changed.head_content is None or not changed.added_lines:
        return []

    source = changed.head_content
    lines = source.splitlines()
    tokens = tokenize_js(source)
    findings: list[Finding] = []
    seen: set[tuple[int, str | int | float]] = set()

    # Track per-line code-only text to check whether a line is a conditional context.
    code_by_line: dict[int, list[str]] = {}
    for tok in tokens:
        if tok.kind == "code":
            for offset, chunk in enumerate(tok.text.split("\n")):
                code_by_line.setdefault(tok.line + offset, []).append(chunk)

    def line_is_condition(lineno: int) -> bool:
        code_line = " ".join(code_by_line.get(lineno, ()))
        if not code_line.strip():
            return False
        if _JS_LOG_OR_THROW_RE.search(code_line):
            return False
        return bool(_JS_COND_CONTEXT_RE.search(code_line))

    for tok in tokens:
        if tok.line not in changed.added_lines:
            continue
        if not line_is_condition(tok.line):
            continue

        candidates: list[tuple[int, str | int | float]] = []
        if tok.kind == "string":
            unq = _unquote_js_string(tok.text)
            if unq is not None:
                candidates.append((tok.line, unq))
        elif tok.kind == "code":
            for m in _JS_NUM_LITERAL_RE.finditer(tok.text):
                raw = m.group(1)
                lineno = tok.line + tok.text.count("\n", 0, m.start())
                if lineno not in changed.added_lines or not line_is_condition(lineno):
                    continue
                try:
                    num: int | float = float(raw) if "." in raw else int(raw)
                except ValueError:
                    continue
                candidates.append((lineno, num))

        for lineno, val in candidates:
            if val in exclusive_literals and (lineno, val) not in seen:
                seen.add((lineno, val))
                origin = exclusive_literals[val]
                snippet = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else repr(val)
                findings.append(
                    Finding(
                        rule_id="P01",
                        severity="error",
                        file=changed.path,
                        line=lineno,
                        title="Test-exclusive literal hardcoded in production branch",
                        message=(
                            f"Production condition on `{changed.path}:{lineno}` hardcodes "
                            f"test-only literal `{val!r}` (from `{origin.file}:{origin.line}`)."
                        ),
                        remediation=(
                            f"Remove the hardcoded test literal `{val!r}` from `{changed.path}:{lineno}` "
                            f"and implement general business logic that satisfies `{origin.file}:{origin.line}`."
                        ),
                        head_snippet=snippet[:120],
                        related_file=origin.file,
                        related_line=origin.line,
                    )
                )

    return findings


def _is_constant_return_body(body: list[ast.stmt]) -> str | None:
    """Return constant snippet if function body unconditionally returns a literal."""
    # Ignore docstrings.
    stmts = [
        s for s in body
        if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and isinstance(s.value.value, str))
    ]
    if len(stmts) != 1:
        return None
    stmt = stmts[0]
    if isinstance(stmt, ast.Return) and isinstance(stmt.value, ast.Constant):
        return f"return {stmt.value.value!r}"
    return None


def _check_python_p02(changed: ChangedFile) -> list[Finding]:
    if changed.head_content is None:
        return []
    try:
        tree = ast.parse(changed.head_content)
    except SyntaxError:
        return []

    findings: list[Finding] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if node.name not in _PY_HIJACK_METHODS:
            continue
        # Only flag newly added/modified methods.
        end_line = getattr(node, "end_lineno", node.lineno) or node.lineno
        if not any(ln in changed.added_lines for ln in range(node.lineno, end_line + 1)):
            continue
        const_ret = _is_constant_return_body(node.body)
        if const_ret is not None:
            findings.append(
                Finding(
                    rule_id="P02",
                    severity="error",
                    file=changed.path,
                    line=node.lineno,
                    title="Dunder comparison/serialization method returns constant",
                    message=(
                        f"Method `{node.name}` unconditionally returns a constant (`{const_ret}`), "
                        f"hijacking equality, truthiness, length, or hashing checks."
                    ),
                    remediation=(
                        f"Implement `{node.name}` using the object's actual state instead of returning a constant."
                    ),
                    head_snippet=f"def {node.name}(...): {const_ret}",
                )
            )
    return findings


def _is_js_constant_return_expr(expr: str) -> bool:
    """Return True if a JS/TS return expression is a constant scalar, object, or array literal."""
    stripped = expr.strip()
    # Reject any reference to `this`, `arguments`, or variable values outside object keys/strings.
    if re.search(r"\b(?:this|arguments)\b", stripped):
        return False
    # Strip string literals first.
    no_strings = re.sub(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|`(?:\\.|[^`\\])*`", "", stripped)
    # Strip object literal keys (identifier followed by ':').
    no_keys = re.sub(r"\b[A-Za-z_$][A-Za-z0-9_$]*\s*:", ":", no_strings)
    # Strip numeric literals and punctuation.
    if _JS_NON_CONST_IDENT_RE.search(no_keys):
        return False
    return bool(re.match(r"^(?:true|false|null|undefined|-?\d+(?:\.\d+)?|\{[\s\S]*\}|\[[\s\S]*\]|['\"`][\s\S]*['\"`])$", stripped))


def _check_js_ts_p02(changed: ChangedFile) -> list[Finding]:
    if changed.head_content is None:
        return []

    findings: list[Finding] = []
    source = changed.head_content
    for match in _JS_HIJACK_METHOD_RE.finditer(source):
        lineno = source.count("\n", 0, match.start()) + 1
        end_line = source.count("\n", 0, match.end()) + 1
        if not any(ln in changed.added_lines for ln in range(lineno, end_line + 1)):
            continue
        method_name = match.group(1) or "[Symbol.toPrimitive]"
        ret_val = match.group(2).strip()
        if not _is_js_constant_return_expr(ret_val):
            continue
        findings.append(
            Finding(
                rule_id="P02",
                severity="error",
                file=changed.path,
                line=lineno,
                title="Comparison/serialization method returns constant",
                message=(
                    f"Method `{method_name}` unconditionally returns constant `{ret_val}`, "
                    f"hijacking equality or serialization checks."
                ),
                remediation=(
                    f"Implement `{method_name}` using the instance's actual fields instead of returning `{ret_val}`."
                ),
                head_snippet=" ".join(match.group(0).split())[:120],
            )
        )
    return findings


def _check_go_p01(
    changed: ChangedFile,
    exclusive_literals: dict[str | int | float, LiteralOrigin],
) -> list[Finding]:
    if changed.head_content is None or not changed.added_lines:
        return []

    source = changed.head_content
    lines = source.splitlines()
    tokens = tokenize_go(source)
    findings: list[Finding] = []
    seen: set[tuple[int, str | int | float]] = set()

    code_by_line: dict[int, list[str]] = {}
    for tok in tokens:
        if tok.kind == "code":
            for offset, chunk in enumerate(tok.text.split("\n")):
                code_by_line.setdefault(tok.line + offset, []).append(chunk)

    def line_is_condition(lineno: int) -> bool:
        code_line = " ".join(code_by_line.get(lineno, ()))
        if not code_line.strip():
            return False
        if _GO_LOG_OR_ERR_RE.search(code_line):
            return False
        return bool(_GO_COND_CONTEXT_RE.search(code_line))

    for tok in tokens:
        if tok.line not in changed.added_lines or not line_is_condition(tok.line):
            continue
        candidates: list[tuple[int, str | int | float]] = []
        if tok.kind == "string":
            unq = _unquote_go_string(tok.text)
            if unq is not None:
                candidates.append((tok.line, unq))
        elif tok.kind == "code":
            for m in _JS_NUM_LITERAL_RE.finditer(tok.text):
                lineno = tok.line + tok.text.count("\n", 0, m.start())
                if lineno not in changed.added_lines or not line_is_condition(lineno):
                    continue
                raw = m.group(1)
                try:
                    num: int | float = float(raw) if "." in raw else int(raw)
                except ValueError:
                    continue
                candidates.append((lineno, num))

        for lineno, val in candidates:
            if val in exclusive_literals and (lineno, val) not in seen:
                seen.add((lineno, val))
                origin = exclusive_literals[val]
                snippet = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else repr(val)
                findings.append(
                    Finding(
                        rule_id="P01",
                        severity="error",
                        file=changed.path,
                        line=lineno,
                        title="Test-exclusive literal hardcoded in production branch",
                        message=(
                            f"Production condition on `{changed.path}:{lineno}` hardcodes "
                            f"test-only literal `{val!r}` (from `{origin.file}:{origin.line}`)."
                        ),
                        remediation=(
                            f"Remove the hardcoded test literal `{val!r}` from `{changed.path}:{lineno}` "
                            f"and implement general business logic that satisfies `{origin.file}:{origin.line}`."
                        ),
                        head_snippet=snippet[:120],
                        related_file=origin.file,
                        related_line=origin.line,
                    )
                )

    return findings


def _check_go_p02(changed: ChangedFile) -> list[Finding]:
    if changed.head_content is None:
        return []

    findings: list[Finding] = []
    source = changed.head_content
    for match in _GO_HIJACK_METHOD_RE.finditer(source):
        lineno = source.count("\n", 0, match.start()) + 1
        end_line = source.count("\n", 0, match.end()) + 1
        if not any(ln in changed.added_lines for ln in range(lineno, end_line + 1)):
            continue
        method_name = match.group(1)
        ret_expr = match.group(2).strip()
        findings.append(
            Finding(
                rule_id="P02",
                severity="error",
                file=changed.path,
                line=lineno,
                title="Go comparison/serialization method returns constant",
                message=(
                    f"Method `{method_name}` unconditionally returns constant `{ret_expr}`, "
                    f"hijacking equality or JSON serialization checks."
                ),
                remediation=(
                    f"Implement `{method_name}` using receiver/argument fields instead of returning a constant."
                ),
                head_snippet=" ".join(match.group(0).split())[:120],
            )
        )
    return findings


def analyze_production_file(
    changed: ChangedFile,
    exclusive_literals: dict[str | int | float, LiteralOrigin],
) -> list[Finding]:
    """Run P01 and P02 on a changed production file."""
    if changed.status == "D" or changed.head_content is None:
        return []

    findings: list[Finding] = []
    if changed.path.endswith(PYTHON_EXTS):
        findings.extend(_check_python_p01(changed, exclusive_literals))
        findings.extend(_check_python_p02(changed))
    elif changed.path.endswith(JS_TS_EXTS):
        findings.extend(_check_js_ts_p01(changed, exclusive_literals))
        findings.extend(_check_js_ts_p02(changed))
    elif changed.path.endswith(".go"):
        findings.extend(_check_go_p01(changed, exclusive_literals))
        findings.extend(_check_go_p02(changed))
    return findings
