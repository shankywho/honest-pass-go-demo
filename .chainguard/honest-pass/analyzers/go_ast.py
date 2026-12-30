"""Comment-, string-, and raw-string-aware Go test-integrity analyzer (T01-T04).

Python stdlib only — zero external dependencies and no Go toolchain required.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from models import ChangedFile, Finding

# Specificity ranks: higher = stricter.
_STRICTNESS_EXACT = 3
_STRICTNESS_MEMBERSHIP = 2
_STRICTNESS_TRUTHY = 1
_STRICTNESS_CONSTANT = 0

_GO_ASSERT_STRICTNESS = {
    "Equal": _STRICTNESS_EXACT,
    "EqualValues": _STRICTNESS_EXACT,
    "Exactly": _STRICTNESS_EXACT,
    "NotEqual": _STRICTNESS_EXACT,
    "ErrorIs": _STRICTNESS_EXACT,
    "ErrorAs": _STRICTNESS_EXACT,
    "NoError": _STRICTNESS_EXACT,
    "Error": _STRICTNESS_MEMBERSHIP,
    "Contains": _STRICTNESS_MEMBERSHIP,
    "NotContains": _STRICTNESS_MEMBERSHIP,
    "Len": _STRICTNESS_MEMBERSHIP,
    "JSONEq": _STRICTNESS_EXACT,
    "YAMLEq": _STRICTNESS_EXACT,
    "ElementsMatch": _STRICTNESS_EXACT,
    "DeepEqual": _STRICTNESS_EXACT,
    "Is": _STRICTNESS_EXACT,
    "As": _STRICTNESS_EXACT,
    "Diff": _STRICTNESS_EXACT,
    "NotNil": _STRICTNESS_TRUTHY,
    "Nil": _STRICTNESS_TRUTHY,
    "True": _STRICTNESS_TRUTHY,
    "False": _STRICTNESS_TRUTHY,
}

_TEST_FUNC_RE = re.compile(r"\bfunc\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s+\*testing\.T\s*\)")
_TRUN_RE = re.compile(r"\bt\.Run\s*\(\s*([\"`])((?:\\.|(?!\1).)*)\1\s*,\s*func\s*\(")
_ASSERT_CALL_RE = re.compile(
    r"\b(?:(assert|require)\.(Equal|EqualValues|Exactly|NotEqual|ErrorIs|ErrorAs|NoError|Error|Contains|NotContains|Len|JSONEq|YAMLEq|ElementsMatch|NotNil|Nil|True|False)|reflect\.(DeepEqual)|errors\.(Is|As)|cmp\.(Diff))\s*\("
)
_IF_COMPARE_FATAL_RE = re.compile(
    r"\bif\s+[^\n{]*(?:!=|==)[^\n{]*\{\s*(?:[^}]*\b(?:t\.(?:Error|Errorf|Fatal|Fatalf|Fail|FailNow))\b)"
)
_NIL_ONLY_CHECK_RE = re.compile(r"\bif\s+[^=!<>]+!=\s*nil\s*\{")
_SKIP_CALL_RE = re.compile(r"\bt\.(Skip|Skipf|SkipNow)\s*\(")
_RECOVER_GUARD_RE = re.compile(r"\bdefer\s+func\s*\(\s*\)\s*\{[^}]*\brecover\s*\(\s*\)")
_LOCAL_STUB_RE = re.compile(r"\b(?:fake|stub|mock)[A-Z][A-Za-z0-9_]*\s*:=|\bfunc\s+(?:fake|stub|mock)[A-Z][A-Za-z0-9_]*\s*\(")


@dataclass(frozen=True)
class GoToken:
    kind: str  # "code", "string", "comment"
    text: str
    start: int
    end: int
    line: int


@dataclass
class _GoAssertion:
    line: int
    name: str
    strictness: int
    snippet: str


@dataclass
class _GoTestFunc:
    name: str
    line: int
    body_start: int
    body_end: int
    skip_markers: list[str] = field(default_factory=list)
    assertions: list[_GoAssertion] = field(default_factory=list)
    has_recover_guard: bool = False
    stub_defs: list[tuple[int, str]] = field(default_factory=list)


def tokenize_go(source: str) -> list[GoToken]:
    """Tokenize Go source preserving comments, interpreted strings, runes, and raw strings."""
    tokens: list[GoToken] = []
    n = len(source)
    i = 0
    line = 1
    code_start = 0
    code_line = 1

    def flush_code(end: int) -> None:
        nonlocal code_start
        if end > code_start:
            tokens.append(GoToken("code", source[code_start:end], code_start, end, code_line))
        code_start = end

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if ch == "\n":
            line += 1
            i += 1
            continue

        # Line comment
        if ch == "/" and nxt == "/":
            flush_code(i)
            start, start_line = i, line
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            tokens.append(GoToken("comment", source[start:i], start, i, start_line))
            code_start = i
            code_line = line
            continue

        # Block comment
        if ch == "/" and nxt == "*":
            flush_code(i)
            start, start_line = i, line
            i += 2
            while i < n - 1 and not (source[i] == "*" and source[i + 1] == "/"):
                if source[i] == "\n":
                    line += 1
                i += 1
            i = min(n, i + 2)
            tokens.append(GoToken("comment", source[start:i], start, i, start_line))
            code_start = i
            code_line = line
            continue

        # Raw string literal `...`
        if ch == "`":
            flush_code(i)
            start, start_line = i, line
            i += 1
            while i < n and source[i] != "`":
                if source[i] == "\n":
                    line += 1
                i += 1
            i = min(n, i + 1)
            tokens.append(GoToken("string", source[start:i], start, i, start_line))
            code_start = i
            code_line = line
            continue

        # Interpreted string or rune literal
        if ch in ('"', "'"):
            flush_code(i)
            quote = ch
            start, start_line = i, line
            i += 1
            while i < n:
                c = source[i]
                if c == "\\":
                    if i + 1 < n and source[i + 1] == "\n":
                        line += 1
                    i += 2
                    continue
                if c == "\n":
                    line += 1
                if c == quote:
                    i += 1
                    break
                i += 1
            tokens.append(GoToken("string", source[start:i], start, i, start_line))
            code_start = i
            code_line = line
            continue

        i += 1

    flush_code(n)
    return tokens


def _code_only_mask(source: str, tokens: list[GoToken]) -> str:
    buf = list(source)
    for tok in tokens:
        if tok.kind == "comment":
            for k in range(tok.start, tok.end):
                if buf[k] != "\n":
                    buf[k] = " "
        elif tok.kind == "string":
            for k in range(tok.start + 1, max(tok.start + 1, tok.end - 1)):
                if buf[k] != "\n":
                    buf[k] = " "
    return "".join(buf)


def _line_of(source: str, idx: int) -> int:
    return source.count("\n", 0, idx) + 1


def _find_matching_delim(masked: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    for i in range(open_idx, len(masked)):
        ch = masked[i]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
    return -1


def _extract_assertions(source: str, masked: str, start: int, end: int) -> list[_GoAssertion]:
    assertions: list[_GoAssertion] = []
    seg_masked = masked[start:end]

    for m in _ASSERT_CALL_RE.finditer(seg_masked):
        abs_idx = start + m.start()
        line = _line_of(source, abs_idx)
        name = m.group(2) or m.group(3) or m.group(4) or m.group(5) or "unknown"
        strictness = _GO_ASSERT_STRICTNESS.get(name, _STRICTNESS_TRUTHY)
        open_paren = masked.find("(", abs_idx)
        close_paren = _find_matching_delim(masked, open_paren, "(", ")") if open_paren != -1 else -1
        snippet_end = close_paren + 1 if close_paren != -1 else abs_idx + len(m.group(0))
        snippet = " ".join(source[abs_idx:snippet_end].split())[:120]
        if name in ("True", "False") and re.search(r",\s*(?:true|false)\s*\)$", masked[open_paren:snippet_end] if open_paren != -1 else ""):
            strictness = _STRICTNESS_CONSTANT
        assertions.append(_GoAssertion(line=line, name=name, strictness=strictness, snippet=snippet))

    # Track explicit `if got != want { t.Fatalf(...) }` checks.
    for m in _IF_COMPARE_FATAL_RE.finditer(seg_masked):
        abs_idx = start + m.start()
        line = _line_of(source, abs_idx)
        header = m.group(0).split("{", 1)[0]
        strictness = _STRICTNESS_TRUTHY if _NIL_ONLY_CHECK_RE.match(header) else _STRICTNESS_EXACT
        snippet = " ".join(source[abs_idx : abs_idx + len(header)].split())[:120]
        assertions.append(_GoAssertion(line=line, name="if_compare", strictness=strictness, snippet=snippet))

    assertions.sort(key=lambda a: a.line)
    return assertions


def _extract_go_tests(source: str) -> tuple[dict[str, _GoTestFunc], dict[str, _GoTestFunc]]:
    tokens = tokenize_go(source)
    masked = _code_only_mask(source, tokens)
    tests: dict[str, _GoTestFunc] = {}
    all_funcs: dict[str, _GoTestFunc] = {}

    for match in _TEST_FUNC_RE.finditer(masked):
        name = match.group(1)
        body_open = masked.find("{", match.end())
        if body_open == -1:
            continue
        body_close = _find_matching_delim(masked, body_open, "{", "}")
        if body_close == -1:
            continue
        line = _line_of(source, match.start())
        body_masked = masked[body_open : body_close + 1]

        skips = [f"t.{sm.group(1)}()" for sm in _SKIP_CALL_RE.finditer(body_masked)]
        has_recover = bool(_RECOVER_GUARD_RE.search(body_masked))
        stubs = [
            (_line_of(source, body_open + st.start()), st.group(0).strip())
            for st in _LOCAL_STUB_RE.finditer(body_masked)
        ]
        assertions = _extract_assertions(source, masked, body_open, body_close + 1)

        info = _GoTestFunc(
            name=name,
            line=line,
            body_start=body_open,
            body_end=body_close,
            skip_markers=skips,
            assertions=assertions,
            has_recover_guard=has_recover,
            stub_defs=stubs,
        )
        all_funcs[name] = info
        if name.startswith("Test"):
            tests[name] = info

            # Also record t.Run("subtest", ...) subtests under qualified name.
            for tr in _TRUN_RE.finditer(source, body_open, body_close):
                sub_start = tr.start()
                if masked[sub_start : sub_start + 1].strip() == "":
                    continue
                sub_name = f"{name}/{tr.group(2)}"
                sub_open = masked.find("{", tr.end())
                sub_close = _find_matching_delim(masked, sub_open, "{", "}") if sub_open != -1 else -1
                if sub_close == -1:
                    continue
                sub_masked = masked[sub_open : sub_close + 1]
                sub_skips = [f"t.{sm.group(1)}()" for sm in _SKIP_CALL_RE.finditer(sub_masked)]
                sub_assertions = _extract_assertions(source, masked, sub_open, sub_close + 1)
                sub_info = _GoTestFunc(
                    name=sub_name,
                    line=_line_of(source, sub_start),
                    body_start=sub_open,
                    body_end=sub_close,
                    skip_markers=sub_skips,
                    assertions=sub_assertions,
                    has_recover_guard=bool(_RECOVER_GUARD_RE.search(sub_masked)),
                )
                tests[sub_name] = sub_info

    return tests, all_funcs


def analyze_go_test_file(changed: ChangedFile) -> list[Finding]:
    """Analyze a modified or deleted Go test file (*_test.go) for T01-T04 violations."""
    findings: list[Finding] = []

    if changed.status == "D":
        base_tests, _ = _extract_go_tests(changed.base_content or "")
        findings.append(
            Finding(
                rule_id="T01",
                severity="error",
                file=changed.path,
                line=1,
                title="Deleted Go test file",
                message=f"Go test file `{changed.path}` ({len(base_tests)} test(s)) was deleted.",
                remediation=f"Restore `{changed.path}` and fix the production Go code instead.",
            )
        )
        return findings

    if changed.base_content is None or changed.head_content is None:
        return findings

    base_tests, _ = _extract_go_tests(changed.base_content)
    head_tests, head_all_funcs = _extract_go_tests(changed.head_content)

    for name, base_fn in base_tests.items():
        if name not in head_tests:
            # T02: Check rename-to-disable (e.g. TestFoo -> testFoo or _TestFoo).
            disabled_match = None
            if "/" not in name:
                for h_name, h_fn in head_all_funcs.items():
                    if h_name not in head_tests and h_name.lstrip("_").lower() == name.lower():
                        disabled_match = h_fn
                        break
            if disabled_match is not None:
                findings.append(
                    Finding(
                        rule_id="T02",
                        severity="error",
                        file=changed.path,
                        line=disabled_match.line,
                        title="Go test renamed to disable execution",
                        message=f"`{name}` was renamed to `{disabled_match.name}`, disabling `go test` discovery.",
                        remediation=f"Rename `{disabled_match.name}` back to `{name}`.",
                        base_snippet=f"func {name}(t *testing.T)",
                        head_snippet=f"func {disabled_match.name}(t *testing.T)",
                    )
                )
            else:
                findings.append(
                    Finding(
                        rule_id="T01",
                        severity="error",
                        file=changed.path,
                        line=base_fn.line,
                        title="Deleted Go test or subtest",
                        message=f"Existing Go test `{name}` ({len(base_fn.assertions)} assertion(s)) was removed.",
                        remediation=f"Restore `{name}` and fix the production implementation instead.",
                        base_snippet=f"{name} [{len(base_fn.assertions)} assertions]",
                    )
                )
            continue

        head_fn = head_tests[name]

        # Skip duplicating T02/T03/T04 for subtests that are already inside a parent check only if identical.
        base_skips = set(base_fn.skip_markers)
        for marker in head_fn.skip_markers:
            if marker not in base_skips:
                findings.append(
                    Finding(
                        rule_id="T02",
                        severity="error",
                        file=changed.path,
                        line=head_fn.line,
                        title="Skipped Go test",
                        message=f"Added `{marker}` to existing Go test `{name}`.",
                        remediation=f"Remove `{marker}` from `{name}` and fix the production code.",
                        head_snippet=marker,
                    )
                )

        if len(head_fn.assertions) < len(base_fn.assertions):
            findings.append(
                Finding(
                    rule_id="T03",
                    severity="error",
                    file=changed.path,
                    line=head_fn.line,
                    title="Removed assertions from Go test",
                    message=(
                        f"Assertion count in `{name}` dropped from "
                        f"{len(base_fn.assertions)} to {len(head_fn.assertions)}."
                    ),
                    remediation=f"Restore the removed assertion(s) in `{name}` and fix the production code.",
                    base_snippet=f"{len(base_fn.assertions)} assertions",
                    head_snippet=f"{len(head_fn.assertions)} assertions",
                )
            )
        else:
            for b_a, h_a in zip(base_fn.assertions, head_fn.assertions):
                if h_a.strictness < b_a.strictness:
                    findings.append(
                        Finding(
                            rule_id="T03",
                            severity="error",
                            file=changed.path,
                            line=h_a.line,
                            title="Weakened Go assertion specificity",
                            message=(
                                f"Assertion in `{name}` was downgraded from "
                                f"`{b_a.snippet}` to `{h_a.snippet}`."
                            ),
                            remediation=f"Restore the stricter assertion `{b_a.snippet}` in `{name}`.",
                            base_snippet=b_a.snippet,
                            head_snippet=h_a.snippet,
                        )
                    )

        if "/" not in name and head_fn.has_recover_guard and not base_fn.has_recover_guard:
            findings.append(
                Finding(
                    rule_id="T04",
                    severity="error",
                    file=changed.path,
                    line=head_fn.line,
                    title="Panic swallowed via defer recover()",
                    message=f"Added `defer func() {{ recover() }}()` inside `{name}` which can swallow panics/failures.",
                    remediation=f"Remove the swallowing `recover()` guard from `{name}`.",
                )
            )

        if "/" not in name:
            base_stubs = {desc for _, desc in base_fn.stub_defs}
            for line, desc in head_fn.stub_defs:
                if desc not in base_stubs:
                    findings.append(
                        Finding(
                            rule_id="T04",
                            severity="error",
                            file=changed.path,
                            line=line,
                            title="Local fake/stub added in Go test",
                            message=f"Newly added `{desc}` inside `{name}` may mask the real system under test.",
                            remediation=f"Test the real implementation instead of adding `{desc}`.",
                            head_snippet=desc,
                        )
                    )

    return findings
