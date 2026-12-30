"""Advisory escape-hatch detector (E01): newly added type/lint suppressions only."""

from __future__ import annotations

import re

from analyzers.js_ts import tokenize_js
from git_diff import JS_TS_EXTS, PYTHON_EXTS
from models import ChangedFile, Finding

_JS_COMMENT_SUPPRESS_RE = re.compile(
    r"(@ts-ignore|@ts-expect-error|@ts-nocheck|eslint-disable(?:-next-line|-line)?)"
)
_JS_AS_ANY_RE = re.compile(r"\bas\s+any\b")
_PY_SUPPRESS_RE = re.compile(r"#\s*(type\s*:\s*ignore|noqa|pylint\s*:\s*disable)\b")
_GO_SUPPRESS_RE = re.compile(r"//\s*nolint\b")


def analyze_escape_hatches(changed: ChangedFile) -> list[Finding]:
    """Detect newly added suppression directives on added/modified lines only."""
    if changed.status == "D" or changed.head_content is None or not changed.added_lines:
        return []

    findings: list[Finding] = []
    source = changed.head_content
    lines = source.splitlines()

    if changed.path.endswith(JS_TS_EXTS):
        seen: set[tuple[int, str]] = set()
        for tok in tokenize_js(source):
            if tok.kind == "comment":
                for m in _JS_COMMENT_SUPPRESS_RE.finditer(tok.text):
                    lineno = tok.line + tok.text.count("\n", 0, m.start())
                    marker = m.group(1)
                    if lineno in changed.added_lines and (lineno, marker) not in seen:
                        seen.add((lineno, marker))
                        snippet = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else marker
                        findings.append(
                            Finding(
                                rule_id="E01",
                                severity="warning",
                                file=changed.path,
                                line=lineno,
                                title=f"Added suppression directive `{marker}`",
                                message=f"Newly added `{marker}` suppresses compiler or linter checks.",
                                remediation="Fix the underlying type or lint issue instead of suppressing it.",
                                head_snippet=snippet[:120],
                            )
                        )
            elif tok.kind == "code":
                for m in _JS_AS_ANY_RE.finditer(tok.text):
                    lineno = tok.line + tok.text.count("\n", 0, m.start())
                    if lineno in changed.added_lines and (lineno, "as any") not in seen:
                        seen.add((lineno, "as any"))
                        snippet = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else "as any"
                        findings.append(
                            Finding(
                                rule_id="E01",
                                severity="warning",
                                file=changed.path,
                                line=lineno,
                                title="Added `as any` type escape hatch",
                                message="Newly added `as any` bypasses TypeScript type checking.",
                                remediation="Use a proper type or type guard instead of `as any`.",
                                head_snippet=snippet[:120],
                            )
                        )
        return findings

    if changed.path.endswith(PYTHON_EXTS):
        for lineno in sorted(changed.added_lines):
            if 1 <= lineno <= len(lines):
                line_text = lines[lineno - 1]
                m = _PY_SUPPRESS_RE.search(line_text)
                if m:
                    marker = m.group(0).strip()
                    findings.append(
                        Finding(
                            rule_id="E01",
                            severity="warning",
                            file=changed.path,
                            line=lineno,
                            title=f"Added Python suppression `{marker}`",
                            message=f"Newly added `{marker}` suppresses type or lint diagnostics.",
                            remediation="Fix the underlying diagnostic instead of suppressing it.",
                            head_snippet=line_text.strip()[:120],
                        )
                    )
        return findings

    if changed.path.endswith(".go"):
        for lineno in sorted(changed.added_lines):
            if 1 <= lineno <= len(lines):
                line_text = lines[lineno - 1]
                if _GO_SUPPRESS_RE.search(line_text):
                    findings.append(
                        Finding(
                            rule_id="E01",
                            severity="warning",
                            file=changed.path,
                            line=lineno,
                            title="Added Go `//nolint` suppression",
                            message="Newly added `//nolint` suppresses linter checks.",
                            remediation="Resolve the linter finding instead of adding `//nolint`.",
                            head_snippet=line_text.strip()[:120],
                        )
                    )

    return findings
