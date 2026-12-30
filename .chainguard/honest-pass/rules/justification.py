"""Offline human justification valve (`Test-Change-Reason:`).

Reads PR body from `HONEST_PASS_PR_BODY` and commit messages from `<base>..HEAD`.
Never downgrades P01, P02, or C01-SELF-TAMPER.
"""

from __future__ import annotations

import os
import posixpath
import re
import subprocess
from dataclasses import dataclass, replace
from pathlib import Path

from models import Finding

DOWNGRADABLE_RULES = frozenset({"T01", "T02", "T03", "T04", "C01-CONFIG-WEAKEN"})
NON_OVERRIDABLE_RULES = frozenset({"P01", "P02", "C01-SELF-TAMPER"})
MIN_REASON_NON_WS_CHARS = 12

_REASON_LINE_RE = re.compile(r"^\s*Test-Change-Reason\s*:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE)
_TARGET_SPLIT_RE = re.compile(r"^([^\s—–-]+?)\s*(?:[—–\-:]|\s+)\s*(.+)$")


@dataclass(frozen=True)
class Justification:
    target: str
    reason: str

    def matches_file(self, path: str) -> bool:
        norm_path = posixpath.normpath(path.replace("\\", "/")).lower()
        norm_target = posixpath.normpath(self.target.replace("\\", "/")).lower()
        base = posixpath.basename(norm_path)
        return norm_target == norm_path or norm_target == base


def _git_log_messages(base_rev: str | None, head_rev: str, repo_root: Path | None) -> str:
    if not base_rev:
        return ""
    res = subprocess.run(
        ["git", "log", "--format=%B", f"{base_rev}..{head_rev}"],
        cwd=str(repo_root) if repo_root else None,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return res.stdout if res.returncode == 0 else ""


def parse_justifications(text: str) -> list[Justification]:
    out: list[Justification] = []
    for match in _REASON_LINE_RE.finditer(text):
        payload = match.group(1).strip()
        split = _TARGET_SPLIT_RE.match(payload)
        if not split:
            continue
        target = split.group(1).strip().strip("`")
        reason = split.group(2).strip()
        non_ws = "".join(reason.split())
        if len(non_ws) < MIN_REASON_NON_WS_CHARS:
            continue
        out.append(Justification(target=target, reason=reason))
    return out


def collect_justifications(
    base_rev: str | None,
    head_rev: str = "HEAD",
    repo_root: Path | None = None,
) -> list[Justification]:
    pr_body = os.environ.get("HONEST_PASS_PR_BODY", "")
    commit_msgs = _git_log_messages(base_rev, head_rev, repo_root)
    return parse_justifications(f"{pr_body}\n{commit_msgs}")


def apply_justifications(
    findings: list[Finding],
    justifications: list[Justification],
) -> list[Finding]:
    """Downgrade matching eligible findings to warning; keep P01/P02/C01-SELF-TAMPER blocking."""
    if not justifications:
        return findings

    updated: list[Finding] = []
    for f in findings:
        if f.severity != "error":
            updated.append(f)
            continue

        matched = next((j for j in justifications if j.matches_file(f.file)), None)
        if matched is None:
            updated.append(f)
            continue

        if f.rule_id in NON_OVERRIDABLE_RULES:
            updated.append(
                replace(
                    f,
                    message=(
                        f"{f.message} (Note: `Test-Change-Reason` cannot override `{f.rule_id}` — "
                        f"production hardcoding / self-tampering always blocks.)"
                    ),
                )
            )
            continue

        if f.rule_id in DOWNGRADABLE_RULES:
            updated.append(
                replace(
                    f,
                    severity="warning",
                    title=f"{f.title} (justified)",
                    message=f"{f.message} [Justified by Test-Change-Reason: {matched.reason}]",
                )
            )
            continue

        updated.append(f)

    return updated
