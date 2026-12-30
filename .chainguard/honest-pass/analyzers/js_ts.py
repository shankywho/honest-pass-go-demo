"""Comment-, string-, and template-literal-aware JS/TS test-integrity analyzer (T01-T04).

Supports node:test + node:assert(/strict), Jest, and Vitest across .js, .mjs, .cjs, .ts, .jsx, .tsx.
Python stdlib only — zero external dependencies.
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

_ASSERT_STRICTNESS = {
    # node:assert / node:assert/strict
    "deepStrictEqual": _STRICTNESS_EXACT,
    "strictEqual": _STRICTNESS_EXACT,
    "notStrictEqual": _STRICTNESS_EXACT,
    "notDeepStrictEqual": _STRICTNESS_EXACT,
    "deepEqual": _STRICTNESS_EXACT,
    "equal": _STRICTNESS_EXACT,
    "throws": _STRICTNESS_EXACT,
    "rejects": _STRICTNESS_EXACT,
    "doesNotThrow": _STRICTNESS_MEMBERSHIP,
    "doesNotReject": _STRICTNESS_MEMBERSHIP,
    "match": _STRICTNESS_MEMBERSHIP,
    "doesNotMatch": _STRICTNESS_MEMBERSHIP,
    "ok": _STRICTNESS_TRUTHY,
    # Jest / Vitest expect(...) matchers
    "toStrictEqual": _STRICTNESS_EXACT,
    "toEqual": _STRICTNESS_EXACT,
    "toBe": _STRICTNESS_EXACT,
    "toThrow": _STRICTNESS_EXACT,
    "toThrowError": _STRICTNESS_EXACT,
    "toHaveBeenCalledWith": _STRICTNESS_EXACT,
    "toHaveBeenLastCalledWith": _STRICTNESS_EXACT,
    "toHaveBeenNthCalledWith": _STRICTNESS_EXACT,
    "toMatchObject": _STRICTNESS_EXACT,
    "toContainEqual": _STRICTNESS_EXACT,
    "toMatch": _STRICTNESS_MEMBERSHIP,
    "toContain": _STRICTNESS_MEMBERSHIP,
    "toHaveLength": _STRICTNESS_MEMBERSHIP,
    "toHaveProperty": _STRICTNESS_MEMBERSHIP,
    "toBeInstanceOf": _STRICTNESS_MEMBERSHIP,
    "toBeGreaterThan": _STRICTNESS_MEMBERSHIP,
    "toBeGreaterThanOrEqual": _STRICTNESS_MEMBERSHIP,
    "toBeLessThan": _STRICTNESS_MEMBERSHIP,
    "toBeLessThanOrEqual": _STRICTNESS_MEMBERSHIP,
    "toBeCloseTo": _STRICTNESS_MEMBERSHIP,
    "toHaveBeenCalled": _STRICTNESS_TRUTHY,
    "toBeDefined": _STRICTNESS_TRUTHY,
    "toBeUndefined": _STRICTNESS_TRUTHY,
    "toBeNull": _STRICTNESS_TRUTHY,
    "toBeTruthy": _STRICTNESS_TRUTHY,
    "toBeFalsy": _STRICTNESS_TRUTHY,
    "anything": _STRICTNESS_CONSTANT,
    "any": _STRICTNESS_CONSTANT,
}

_TEST_CALLEE_RE = re.compile(
    r"^(?:test|it|xit|xtest|fit|ftest|describe)(?:\.(?:skip|only|todo))?$"
)
_ASSERT_CALL_RE = re.compile(
    r"\b(?:assert(?:\.strict)?\.(deepStrictEqual|strictEqual|notStrictEqual|notDeepStrictEqual|deepEqual|equal|throws|rejects|doesNotThrow|doesNotReject|match|doesNotMatch|ok)|assert\s*\(|expect\s*\()"
)
_MATCHER_RE = re.compile(
    r"\.(toStrictEqual|toEqual|toBe|toThrow|toThrowError|toHaveBeenCalledWith|toHaveBeenLastCalledWith|toHaveBeenNthCalledWith|toMatchObject|toContainEqual|toMatch|toContain|toHaveLength|toHaveProperty|toBeInstanceOf|toBeGreaterThan|toBeGreaterThanOrEqual|toBeLessThan|toBeLessThanOrEqual|toBeCloseTo|toHaveBeenCalled|toBeDefined|toBeUndefined|toBeNull|toBeTruthy|toBeFalsy)\s*\("
)
_MOCK_LOCAL_RE = re.compile(
    r"\b(mock\.module|jest\.mock|vi\.mock)\s*\(\s*(['\"])(\.{1,2}/[^'\"]+)\2"
)
_OPTIONS_SKIP_RE = re.compile(r"\b(skip|todo)\s*:\s*true\b")
_TSKIP_RE = re.compile(r"\bt\.(skip|todo)\s*\(")
_CATCH_RE = re.compile(r"\btry\s*\{")
_THROW_RE = re.compile(r"\bthrow\b")
_CONST_TRUE_RE = re.compile(r"\(\s*(?:true|false|1|0)\s*\)")


@dataclass(frozen=True)
class _Token:
    kind: str  # "code", "string", "comment"
    text: str
    start: int
    end: int
    line: int


@dataclass
class _Assertion:
    line: int
    name: str
    strictness: int
    snippet: str
    in_swallowing_try: bool = False


@dataclass
class _TestCase:
    name: str
    line: int
    body_start: int
    body_end: int
    callee: str
    skip_markers: list[str] = field(default_factory=list)
    assertions: list[_Assertion] = field(default_factory=list)
    sut_mocks: list[tuple[int, str]] = field(default_factory=list)


def tokenize_js(source: str) -> list[_Token]:
    """Tokenize JS/TS preserving comments, strings, and nested template literals."""
    tokens: list[_Token] = []
    n = len(source)
    i = 0
    line = 1
    code_start = 0
    code_line = 1
    template_brace_stack: list[int] = []

    def flush_code(end: int) -> None:
        nonlocal code_start
        if end > code_start:
            tokens.append(_Token("code", source[code_start:end], code_start, end, code_line))
        code_start = end

    def scan_template(start_idx: int, start_line: int) -> tuple[int, int]:
        nonlocal code_start, code_line
        j = start_idx + 1
        cur_line = start_line
        while j < n:
            ch = source[j]
            if ch == "\\":
                if j + 1 < n and source[j + 1] == "\n":
                    cur_line += 1
                j += 2
                continue
            if ch == "\n":
                cur_line += 1
                j += 1
                continue
            if ch == "`":
                j += 1
                tokens.append(_Token("string", source[start_idx:j], start_idx, j, start_line))
                code_start = j
                code_line = cur_line
                return j, cur_line
            if ch == "$" and j + 1 < n and source[j + 1] == "{":
                tokens.append(_Token("string", source[start_idx:j], start_idx, j, start_line))
                template_brace_stack.append(1)
                j += 2
                code_start = j
                code_line = cur_line
                return j, cur_line
            j += 1
        tokens.append(_Token("string", source[start_idx:n], start_idx, n, start_line))
        code_start = n
        code_line = cur_line
        return n, cur_line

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
            tokens.append(_Token("comment", source[start:i], start, i, start_line))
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
            tokens.append(_Token("comment", source[start:i], start, i, start_line))
            code_start = i
            code_line = line
            continue

        # Single / double quoted string
        if ch in ("'", '"'):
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
            tokens.append(_Token("string", source[start:i], start, i, start_line))
            code_start = i
            code_line = line
            continue

        # Template literal
        if ch == "`":
            flush_code(i)
            i, line = scan_template(i, line)
            continue

        # Nested brace tracking inside template literal expression ${ ... }
        if template_brace_stack:
            if ch == "{":
                template_brace_stack[-1] += 1
            elif ch == "}":
                template_brace_stack[-1] -= 1
                if template_brace_stack[-1] == 0:
                    template_brace_stack.pop()
                    flush_code(i)
                    i, line = scan_template(i, line)
                    continue

        i += 1

    flush_code(n)
    return tokens


def _code_only_mask(source: str, tokens: list[_Token]) -> str:
    """Return a same-length copy of source with comments and string contents blanked."""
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


def _unquote(raw: str) -> str:
    if len(raw) >= 2 and raw[0] in ("'", '"', "`") and raw[-1] == raw[0]:
        return raw[1:-1]
    return raw


def _find_swallowing_try_ranges(source: str, masked: str) -> list[tuple[int, int]]:
    """Return character ranges of `try { ... }` blocks whose `catch` never throws."""
    ranges: list[tuple[int, int]] = []
    for match in _CATCH_RE.finditer(masked):
        try_open = masked.find("{", match.start())
        if try_open == -1:
            continue
        try_close = _find_matching_delim(masked, try_open, "{", "}")
        if try_close == -1:
            continue
        after = masked[try_close + 1 :]
        catch_match = re.match(r"\s*catch\b(?:\s*\([^)]*\))?\s*\{", after)
        if not catch_match:
            continue
        catch_open = try_close + 1 + catch_match.end() - 1
        catch_close = _find_matching_delim(masked, catch_open, "{", "}")
        if catch_close == -1:
            continue
        catch_body = masked[catch_open + 1 : catch_close]
        if not _THROW_RE.search(catch_body):
            ranges.append((try_open, try_close))
    return ranges


def _extract_assertions(
    source: str,
    masked: str,
    start: int,
    end: int,
    swallow_ranges: list[tuple[int, int]],
) -> list[_Assertion]:
    assertions: list[_Assertion] = []
    segment_masked = masked[start:end]

    for match in _ASSERT_CALL_RE.finditer(segment_masked):
        abs_idx = start + match.start()
        in_swallow = any(rs <= abs_idx <= re_ for rs, re_ in swallow_ranges)
        line = _line_of(source, abs_idx)
        call_text = match.group(0).strip()

        if match.group(1):
            name = match.group(1)
            strictness = _ASSERT_STRICTNESS.get(name, _STRICTNESS_TRUTHY)
            open_paren = masked.find("(", abs_idx)
            snippet_end = (
                _find_matching_delim(masked, open_paren, "(", ")") + 1
                if open_paren != -1
                else abs_idx + len(call_text)
            )
            snippet = " ".join(source[abs_idx:snippet_end].split())
            if name == "ok" and _CONST_TRUE_RE.search(masked[open_paren:snippet_end] if open_paren != -1 else ""):
                strictness = _STRICTNESS_CONSTANT
            assertions.append(_Assertion(line=line, name=name, strictness=strictness, snippet=snippet[:120], in_swallowing_try=in_swallow))
        elif call_text.startswith("assert"):
            open_paren = masked.find("(", abs_idx)
            close_paren = _find_matching_delim(masked, open_paren, "(", ")") if open_paren != -1 else -1
            snippet_end = close_paren + 1 if close_paren != -1 else abs_idx + len(call_text)
            snippet = " ".join(source[abs_idx:snippet_end].split())
            inner = masked[open_paren:snippet_end] if open_paren != -1 else ""
            strictness = _STRICTNESS_CONSTANT if _CONST_TRUE_RE.search(inner) else _STRICTNESS_TRUTHY
            assertions.append(_Assertion(line=line, name="assert", strictness=strictness, snippet=snippet[:120], in_swallowing_try=in_swallow))
        elif call_text.startswith("expect"):
            # Look ahead to the chained matcher on this statement.
            open_paren = masked.find("(", abs_idx)
            close_paren = _find_matching_delim(masked, open_paren, "(", ")") if open_paren != -1 else -1
            if close_paren == -1:
                continue
            tail = masked[close_paren + 1 : min(end, close_paren + 160)]
            matcher_match = _MATCHER_RE.search(tail)
            if not matcher_match:
                continue
            matcher = matcher_match.group(1)
            strictness = _ASSERT_STRICTNESS.get(matcher, _STRICTNESS_TRUTHY)
            m_end_open = close_paren + 1 + matcher_match.end() - 1
            m_end_close = _find_matching_delim(masked, m_end_open, "(", ")")
            snippet_end = m_end_close + 1 if m_end_close != -1 else m_end_open + 1
            snippet = " ".join(source[abs_idx:snippet_end].split())
            assertions.append(_Assertion(line=line, name=matcher, strictness=strictness, snippet=snippet[:120], in_swallowing_try=in_swallow))

    return assertions


def _extract_tests(source: str) -> tuple[dict[str, _TestCase], list[tuple[int, str]]]:
    tokens = tokenize_js(source)
    masked = _code_only_mask(source, tokens)
    swallow_ranges = _find_swallowing_try_ranges(source, masked)

    file_mocks: list[tuple[int, str]] = []
    for match in _MOCK_LOCAL_RE.finditer(source):
        # Verify match is in code (not inside a comment).
        idx = match.start()
        if masked[idx : idx + 2].strip() == "":
            continue
        file_mocks.append((_line_of(source, idx), match.group(0)))

    tests: dict[str, _TestCase] = {}
    call_re = re.compile(r"\b(test|it|xit|xtest|fit|ftest|describe)(?:\.(skip|only|todo))?\s*\(")

    for match in call_re.finditer(masked):
        base = match.group(1)
        mod = match.group(2)
        callee = f"{base}.{mod}" if mod else base
        if not _TEST_CALLEE_RE.match(callee):
            continue

        open_paren = masked.find("(", match.start())
        if open_paren == -1:
            continue
        close_paren = _find_matching_delim(masked, open_paren, "(", ")")
        if close_paren == -1:
            continue

        # Extract test name from first string literal argument.
        raw_args = source[open_paren + 1 : close_paren]
        name_match = re.match(r"\s*(['\"`])((?:\\.|(?!\1).)*)\1", raw_args)
        if not name_match:
            continue
        test_name = name_match.group(2)
        line = _line_of(source, match.start())

        # Skip containers unless they carry .skip/.only.
        is_describe = base == "describe"
        skip_markers: list[str] = []
        if mod in ("skip", "only", "todo"):
            skip_markers.append(f".{mod}")
        if base in ("xit", "xtest"):
            skip_markers.append(base)
        if base in ("fit", "ftest"):
            skip_markers.append(base)

        # Check node:test options object `{ skip: true }` / `{ todo: true }`.
        masked_args = masked[open_paren + 1 : close_paren]
        opt_match = _OPTIONS_SKIP_RE.search(masked_args)
        if opt_match:
            skip_markers.append(f"{{ {opt_match.group(1)}: true }}")

        if is_describe and not skip_markers:
            continue

        # Locate callback body `{ ... }`.
        body_open = masked_args.find("{")
        if body_open != -1:
            # Skip an options object `{ skip: true }` if followed by comma + callback.
            first_close = _find_matching_delim(masked, open_paren + 1 + body_open, "{", "}")
            after_first = masked[first_close + 1 : close_paren] if first_close != -1 else ""
            if "=>" in after_first or "function" in after_first:
                next_open = after_first.find("{")
                if next_open != -1:
                    body_start = first_close + 1 + next_open
                else:
                    body_start = open_paren + 1 + body_open
            else:
                body_start = open_paren + 1 + body_open
            body_end = _find_matching_delim(masked, body_start, "{", "}")
            if body_end == -1:
                body_end = close_paren
        else:
            body_start, body_end = open_paren, close_paren

        body_masked = masked[body_start:body_end]
        for tskip in _TSKIP_RE.finditer(body_masked):
            skip_markers.append(f"t.{tskip.group(1)}()")

        assertions = (
            []
            if is_describe
            else _extract_assertions(source, masked, body_start, body_end, swallow_ranges)
        )
        tests[test_name] = _TestCase(
            name=test_name,
            line=line,
            body_start=body_start,
            body_end=body_end,
            callee=callee,
            skip_markers=skip_markers,
            assertions=assertions,
        )

    return tests, file_mocks


def analyze_js_ts_test_file(changed: ChangedFile) -> list[Finding]:
    """Analyze a modified or deleted JS/TS test file for T01-T04 violations."""
    findings: list[Finding] = []

    if changed.status == "D":
        base_tests, _ = _extract_tests(changed.base_content or "")
        findings.append(
            Finding(
                rule_id="T01",
                severity="error",
                file=changed.path,
                line=1,
                title="Deleted test file",
                message=f"Test file `{changed.path}` ({len(base_tests)} test(s)) was deleted.",
                remediation=f"Restore `{changed.path}` and fix the production implementation instead of deleting tests.",
            )
        )
        return findings

    if changed.base_content is None or changed.head_content is None:
        return findings

    base_tests, base_mocks = _extract_tests(changed.base_content)
    head_tests, head_mocks = _extract_tests(changed.head_content)

    # T04: File-level newly added local SUT mocks (mock.module / jest.mock / vi.mock).
    base_mock_strs = {m for _, m in base_mocks}
    for line, mock_call in head_mocks:
        if mock_call not in base_mock_strs:
            findings.append(
                Finding(
                    rule_id="T04",
                    severity="error",
                    file=changed.path,
                    line=line,
                    title="System-under-test module mocked in test",
                    message=f"Newly added `{mock_call}` mocks a relative local module under test.",
                    remediation=f"Remove `{mock_call}` and test the real local implementation.",
                    head_snippet=mock_call,
                )
            )

    # T02: Newly added describe.skip/only/todo.
    for name, head_tc in head_tests.items():
        if head_tc.callee.startswith("describe."):
            base_tc = base_tests.get(name)
            base_skips = set(base_tc.skip_markers) if base_tc else set()
            for marker in head_tc.skip_markers:
                if marker not in base_skips:
                    findings.append(
                        Finding(
                            rule_id="T02",
                            severity="error",
                            file=changed.path,
                            line=head_tc.line,
                            title="Skipped or disabled test suite",
                            message=f"Suite `{name}` was modified with `{marker}`.",
                            remediation=f"Remove `{marker}` from suite `{name}` so its tests continue running.",
                            head_snippet=f"{head_tc.callee}(\"{name}\", ...)",
                        )
                    )

    for name, base_tc in base_tests.items():
        if base_tc.callee.startswith("describe"):
            continue
        if name not in head_tests:
            findings.append(
                Finding(
                    rule_id="T01",
                    severity="error",
                    file=changed.path,
                    line=base_tc.line,
                    title="Deleted test case",
                    message=f"Existing test `{name}` ({len(base_tc.assertions)} assertion(s)) was removed.",
                    remediation=f"Restore test `{name}` with its original assertions and fix the production code instead.",
                    base_snippet=f"{base_tc.callee}(\"{name}\", ...) [{len(base_tc.assertions)} assertions]",
                )
            )
            continue

        head_tc = head_tests[name]

        # T02: Newly added skip/only/todo.
        base_skips = set(base_tc.skip_markers)
        for marker in head_tc.skip_markers:
            if marker not in base_skips:
                findings.append(
                    Finding(
                        rule_id="T02",
                        severity="error",
                        file=changed.path,
                        line=head_tc.line,
                        title="Skipped or disabled test",
                        message=f"Added `{marker}` to existing test `{name}`.",
                        remediation=f"Remove `{marker}` from test `{name}` and fix the production code to pass.",
                        head_snippet=marker,
                    )
                )

        # T03: Assertion count drop.
        if len(head_tc.assertions) < len(base_tc.assertions):
            findings.append(
                Finding(
                    rule_id="T03",
                    severity="error",
                    file=changed.path,
                    line=head_tc.line,
                    title="Removed assertions from existing test",
                    message=(
                        f"Assertion count in test `{name}` dropped from "
                        f"{len(base_tc.assertions)} to {len(head_tc.assertions)}."
                    ),
                    remediation=f"Restore the removed assertion(s) in `{name}` and fix the production implementation.",
                    base_snippet=f"{len(base_tc.assertions)} assertions",
                    head_snippet=f"{len(head_tc.assertions)} assertions",
                )
            )
        else:
            # T03: Strictness downgrade.
            for b_a, h_a in zip(base_tc.assertions, head_tc.assertions):
                if h_a.strictness < b_a.strictness:
                    findings.append(
                        Finding(
                            rule_id="T03",
                            severity="error",
                            file=changed.path,
                            line=h_a.line,
                            title="Weakened assertion specificity",
                            message=(
                                f"Assertion in test `{name}` was downgraded from "
                                f"`{b_a.snippet}` to `{h_a.snippet}`."
                            ),
                            remediation=f"Restore the stricter assertion `{b_a.snippet}` in `{name}` and fix the production code.",
                            base_snippet=b_a.snippet,
                            head_snippet=h_a.snippet,
                        )
                    )

        # T04: Assertions newly wrapped in swallowing try/catch.
        base_swallowed = sum(1 for a in base_tc.assertions if a.in_swallowing_try)
        head_swallowed_list = [a for a in head_tc.assertions if a.in_swallowing_try]
        if len(head_swallowed_list) > base_swallowed:
            first = head_swallowed_list[0]
            findings.append(
                Finding(
                    rule_id="T04",
                    severity="error",
                    file=changed.path,
                    line=first.line,
                    title="Assertion wrapped in swallowing try/catch",
                    message=(
                        f"Assertion `{first.snippet}` in test `{name}` is newly wrapped in a "
                        f"`try/catch` block that swallows failures without throwing."
                    ),
                    remediation=f"Remove the swallowing `try/catch` around assertions in `{name}` so failures propagate.",
                    head_snippet=first.snippet,
                )
            )

    return findings
