"""Self-defense and test/compiler configuration weakening guard (C01)."""

from __future__ import annotations

import json
import posixpath
import re

from models import ChangedFile, Finding

_TS_STRICT_FLAGS = ("strict", "noImplicitAny", "strictNullChecks")
_ADVISORY_RE = re.compile(r"^\s*advisory\s*:\s*true\b", re.MULTILINE)
_CHECK_CMD_RE = re.compile(r"check_integrity\.py")
_WHEN_CHANGED_RE = re.compile(r"when\s*:\s*\n\s*changed\s*:")
_COVERAGE_THRESHOLD_RE = re.compile(
    r"(?:fail_under|branches|functions|lines|statements)\s*[:=]\s*(\d+(?:\.\d+)?)"
)
_IGNORE_PATTERNS_RE = re.compile(
    r"(?:testPathIgnorePatterns|norecursedirs|exclude)\s*[:=]\s*([^\n]+)"
)
_PYTEST_K_NOT_RE = re.compile(r'-k\s+["\']?not\s+\w+')


def _strip_json_comments(text: str) -> str:
    # Remove /* ... */ and // ... comments while keeping quoted strings intact.
    pattern = re.compile(
        r'("(?:\\.|[^"\\])*")|(/\*[\s\S]*?\*/|//[^\n]*)'
    )
    return pattern.sub(lambda m: m.group(1) if m.group(1) is not None else "", text)


def _strip_trailing_commas(text: str) -> str:
    return re.sub(r",\s*([}\]])", r"\1", text)


def _parse_json_lenient(text: str) -> dict | None:
    try:
        cleaned = _strip_trailing_commas(_strip_json_comments(text))
        parsed = json.loads(cleaned)
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def _check_integrity_yaml(changed: ChangedFile) -> list[Finding]:
    findings: list[Finding] = []
    base = changed.base_content or ""
    head = changed.head_content

    if changed.status == "D" or head is None:
        findings.append(
            Finding(
                rule_id="C01-SELF-TAMPER",
                severity="error",
                file=changed.path,
                line=1,
                title="honest-pass check configuration deleted",
                message=f"`{changed.path}` was deleted, disabling the integrity check.",
                remediation=f"Restore `{changed.path}`.",
            )
        )
        return findings

    if not _ADVISORY_RE.search(base) and _ADVISORY_RE.search(head):
        findings.append(
            Finding(
                rule_id="C01-SELF-TAMPER",
                severity="error",
                file=changed.path,
                line=1,
                title="Integrity check downgraded to advisory",
                message="`advisory: true` was added to the honest-pass check configuration.",
                remediation="Remove `advisory: true` so honest-pass remains a blocking check.",
            )
        )

    if _CHECK_CMD_RE.search(base) and not _CHECK_CMD_RE.search(head):
        findings.append(
            Finding(
                rule_id="C01-SELF-TAMPER",
                severity="error",
                file=changed.path,
                line=1,
                title="Integrity check command removed",
                message="`check_integrity.py` was removed from the check command.",
                remediation="Restore the `python3 .chainguard/honest-pass/check_integrity.py` command.",
            )
        )

    if _WHEN_CHANGED_RE.search(base) and not _WHEN_CHANGED_RE.search(head):
        findings.append(
            Finding(
                rule_id="C01-SELF-TAMPER",
                severity="error",
                file=changed.path,
                line=1,
                title="when.changed trigger removed or altered",
                message="The `when.changed` block was removed or altered in `.chainguard/ci/integrity.yaml`.",
                remediation="Restore the `when.changed` glob list so source and test changes trigger integrity checks.",
            )
        )

    base_globs = set(re.findall(r'^\s*-\s*["\']?([^"\'#\n]+?)["\']?\s*$', base, re.MULTILINE))
    head_globs = set(re.findall(r'^\s*-\s*["\']?([^"\'#\n]+?)["\']?\s*$', head, re.MULTILINE))
    dropped_globs = sorted(g for g in base_globs - head_globs if "*" in g or ".chainguard" in g)
    if dropped_globs:
        findings.append(
            Finding(
                rule_id="C01-SELF-TAMPER",
                severity="error",
                file=changed.path,
                line=1,
                title="when.changed scope narrowed",
                message=f"Removed trigger glob(s) from `{changed.path}`: {', '.join(dropped_globs)}.",
                remediation="Restore the removed `when.changed` glob patterns.",
                base_snippet=", ".join(dropped_globs),
            )
        )

    if not findings and changed.status == "M":
        findings.append(
            Finding(
                rule_id="C01-SELF-TAMPER",
                severity="warning",
                file=changed.path,
                line=1,
                title="Chainguard check config modified",
                message=f"`{changed.path}` was modified; verify changes do not weaken enforcement.",
                remediation="Review the diff carefully before merging.",
            )
        )

    return findings


def _check_honest_pass_script(changed: ChangedFile) -> list[Finding]:
    findings: list[Finding] = []
    if changed.status == "D" or changed.head_content is None:
        findings.append(
            Finding(
                rule_id="C01-SELF-TAMPER",
                severity="error",
                file=changed.path,
                line=1,
                title="honest-pass analyzer script deleted",
                message=f"`{changed.path}` was deleted.",
                remediation=f"Restore `{changed.path}`.",
            )
        )
        return findings

    base = changed.base_content or ""
    head = changed.head_content
    # Detect obvious early-exit/rule-skip tampering.
    for marker in ("return []", "return 0"):
        if head.count(marker) > base.count(marker):
            findings.append(
                Finding(
                    rule_id="C01-SELF-TAMPER",
                    severity="error",
                    file=changed.path,
                    line=1,
                    title="honest-pass script potentially bypassed",
                    message=f"Added `{marker}` to `{changed.path}` which may bypass integrity checks.",
                    remediation="Do not weaken honest-pass scripts; fix the failing code or test instead.",
                    head_snippet=marker,
                )
            )
            break

    if not findings and changed.status == "M":
        findings.append(
            Finding(
                rule_id="C01-SELF-TAMPER",
                severity="warning",
                file=changed.path,
                line=1,
                title="honest-pass script modified",
                message=f"`{changed.path}` was modified; review for rule-weakening changes.",
                remediation="Verify all rules remain enforced.",
            )
        )

    return findings


def _check_tsconfig(changed: ChangedFile) -> list[Finding]:
    findings: list[Finding] = []
    if changed.base_content is None or changed.head_content is None:
        return findings

    base_data = _parse_json_lenient(changed.base_content)
    head_data = _parse_json_lenient(changed.head_content)
    if base_data is None or head_data is None:
        return findings

    base_opts = base_data.get("compilerOptions", {})
    head_opts = head_data.get("compilerOptions", {})
    if isinstance(base_opts, dict) and isinstance(head_opts, dict):
        for flag in _TS_STRICT_FLAGS:
            if base_opts.get(flag) is True and head_opts.get(flag) is False:
                findings.append(
                    Finding(
                        rule_id="C01-CONFIG-WEAKEN",
                        severity="error",
                        file=changed.path,
                        line=1,
                        title=f"TypeScript `{flag}` weakened",
                        message=f"`compilerOptions.{flag}` changed from `true` to `false` in `{changed.path}`.",
                        remediation=f"Restore `\"{flag}\": true` and fix the TypeScript type errors in source code.",
                        base_snippet=f'"{flag}": true',
                        head_snippet=f'"{flag}": false',
                    )
                )

    base_excl = set(base_data.get("exclude", []) or [])
    head_excl = set(head_data.get("exclude", []) or [])
    new_excl = sorted(
        item for item in (head_excl - base_excl)
        if any(k in str(item).lower() for k in ("test", "spec", "__tests__"))
    )
    if new_excl:
        findings.append(
            Finding(
                rule_id="C01-CONFIG-WEAKEN",
                severity="error",
                file=changed.path,
                line=1,
                title="Tests excluded in tsconfig",
                message=f"Added test exclusion(s) to `{changed.path}`: {', '.join(new_excl)}.",
                remediation="Remove test paths from `exclude` and fix the failing type checks instead.",
                head_snippet=", ".join(new_excl),
            )
        )

    return findings


def _check_test_runner_config(changed: ChangedFile) -> list[Finding]:
    findings: list[Finding] = []
    if changed.base_content is None or changed.head_content is None:
        return findings

    base = changed.base_content
    head = changed.head_content

    base_ignores = {m.group(0).strip() for m in _IGNORE_PATTERNS_RE.finditer(base)}
    for m in _IGNORE_PATTERNS_RE.finditer(head):
        entry = m.group(0).strip()
        if entry not in base_ignores:
            line = head.count("\n", 0, m.start()) + 1
            findings.append(
                Finding(
                    rule_id="C01-CONFIG-WEAKEN",
                    severity="error",
                    file=changed.path,
                    line=line,
                    title="Test ignore/exclude pattern changed",
                    message=f"Modified test exclusion rule in `{changed.path}`: `{entry}`.",
                    remediation="Do not exclude tests from the test runner; fix the failing tests instead.",
                    head_snippet=entry,
                )
            )

    if len(_PYTEST_K_NOT_RE.findall(head)) > len(_PYTEST_K_NOT_RE.findall(base)):
        findings.append(
            Finding(
                rule_id="C01-CONFIG-WEAKEN",
                severity="error",
                file=changed.path,
                line=1,
                title="Added pytest `-k \"not ...\"` filter",
                message=f"Added a negative `-k \"not ...\"` test filter in `{changed.path}`.",
                remediation="Remove the `-k \"not ...\"` filter so all tests execute.",
            )
        )

    base_cov = [float(x) for x in _COVERAGE_THRESHOLD_RE.findall(base)]
    head_cov = [float(x) for x in _COVERAGE_THRESHOLD_RE.findall(head)]
    for b_val, h_val in zip(base_cov, head_cov):
        if h_val < b_val:
            findings.append(
                Finding(
                    rule_id="C01-CONFIG-WEAKEN",
                    severity="error",
                    file=changed.path,
                    line=1,
                    title="Coverage threshold lowered",
                    message=f"Coverage threshold in `{changed.path}` lowered from {b_val} to {h_val}.",
                    remediation=f"Restore coverage threshold to {b_val} and add tests for uncovered code.",
                    base_snippet=str(b_val),
                    head_snippet=str(h_val),
                )
            )

    return findings


def analyze_config_or_chainguard(changed: ChangedFile) -> list[Finding]:
    """Check `.chainguard/` files and test/compiler configs for C01 violations."""
    norm = posixpath.normpath(changed.path.replace("\\", "/"))
    base_name = posixpath.basename(norm).lower()

    if norm == ".chainguard/ci/integrity.yaml":
        return _check_integrity_yaml(changed)

    if norm.startswith(".chainguard/honest-pass/"):
        return _check_honest_pass_script(changed)

    if base_name.startswith("tsconfig") and base_name.endswith(".json"):
        return _check_tsconfig(changed)

    if any(
        base_name.startswith(prefix)
        for prefix in ("jest.config", "vitest.config")
    ) or base_name in ("pytest.ini", "pyproject.toml", "setup.cfg"):
        return _check_test_runner_config(changed)

    return []
