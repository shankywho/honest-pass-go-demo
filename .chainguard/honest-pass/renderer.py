"""Render Chainguard/GitHub annotations, sandbox summary table, and agent remediation."""

from __future__ import annotations

from models import Finding


def _escape_annotation(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _related_ref(f: Finding) -> str:
    if not f.related_file:
        return ""
    if f.related_line:
        return f"{f.related_file}:{max(1, f.related_line)}"
    return f.related_file


def render_annotations(findings: list[Finding]) -> str:
    lines: list[str] = []
    for f in findings:
        level = "error" if f.severity == "error" else "warning"
        line_no = max(1, f.line)
        related = _related_ref(f)
        suffix = f" (related: {related})" if related and related not in f.message else ""
        msg = _escape_annotation(f"[{f.rule_id}] {f.message}{suffix}")
        lines.append(f"::{level} file={f.file},line={line_no}::{msg}")
    return "\n".join(lines)


def render_summary(
    findings: list[Finding],
    base_rev: str | None,
    head_rev: str,
    title: str = "honest-pass",
) -> str:
    errors = sum(1 for f in findings if f.severity == "error")
    warnings = sum(1 for f in findings if f.severity == "warning")
    verdict = "FAIL" if errors > 0 else ("WARN" if warnings > 0 else "PASS")

    lines = [
        "::sandbox-summary::",
        f"### {title}: {verdict}",
        "",
        f"- **Base / Head:** `{base_rev or 'none'}` → `{head_rev}`",
        f"- **Errors:** {errors} | **Warnings:** {warnings}",
        "",
    ]

    if findings:
        lines.extend(
            [
                "| Rule | Severity | Location | Related | Finding |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for f in findings:
            loc = f"`{f.file}:{max(1, f.line)}`"
            related = f"`{_related_ref(f)}`" if f.related_file else "—"
            finding_title = f.title.replace("|", "\\|")
            lines.append(f"| `{f.rule_id}` | {f.severity} | {loc} | {related} | {finding_title} |")
    else:
        lines.append("No violations detected.")

    lines.append("::end-sandbox-summary::")
    return "\n".join(lines)


MAX_REMEDIATION_BYTES = 3800


def render_remediation(findings: list[Finding]) -> str:
    blocking = [f for f in findings if f.severity == "error"]
    if not blocking:
        return ""

    header = [
        "REMEDIATION",
        "===========",
        "honest-pass blocked this change because test assertions, test coverage,",
        "production logic integrity, or check configuration were weakened.",
        "Restore the original test/config contract and fix the production implementation instead.",
        "",
    ]
    out = "\n".join(header)
    emitted = 0

    for idx, f in enumerate(blocking, start=1):
        entry_lines = [f"{idx}. [{f.rule_id}] {f.file}:{max(1, f.line)} — {f.title}"]
        if f.related_file:
            entry_lines.append(f"   Related: {_related_ref(f)}")
        entry_lines.append(f"   Problem: {f.message}")
        if f.base_snippet:
            entry_lines.append(f"   Base:    {f.base_snippet}")
        if f.head_snippet:
            entry_lines.append(f"   Head:    {f.head_snippet}")
        entry_lines.append(f"   Action:  {f.remediation}")
        entry_lines.append("")
        entry = "\n".join(entry_lines)

        reserve = 120 if idx < len(blocking) else 0
        if len((out + entry).encode("utf-8")) + reserve > MAX_REMEDIATION_BYTES:
            remaining = len(blocking) - emitted
            out += f"... and {remaining} more blocking finding(s). See annotations/summary above."
            break
        out += entry
        emitted += 1

    return out.rstrip()


def render_all(
    findings: list[Finding],
    base_rev: str | None,
    head_rev: str,
    title: str = "honest-pass",
) -> str:
    sections: list[str] = []
    annotations = render_annotations(findings)
    if annotations:
        sections.append(annotations)
    sections.append(render_summary(findings, base_rev, head_rev, title=title))
    remediation = render_remediation(findings)
    if remediation:
        sections.append(remediation)
    return "\n\n".join(sections)
