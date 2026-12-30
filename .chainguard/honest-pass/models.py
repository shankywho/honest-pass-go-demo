"""Data models for honest-pass findings and changed files."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Finding:
    """A single deterministic integrity violation or warning."""

    rule_id: str
    severity: str  # "error" or "warning"
    file: str
    line: int
    title: str
    message: str
    remediation: str
    base_snippet: str | None = None
    head_snippet: str | None = None
    related_file: str | None = None
    related_line: int | None = None


@dataclass
class ChangedFile:
    """A file changed between base and head revisions."""

    status: str  # "A", "M", "D", "R"
    path: str
    category: str  # "test", "prod", "config", "chainguard", "other"
    old_path: str | None = None
    base_content: str | None = None
    head_content: str | None = None
    added_lines: set[int] = field(default_factory=set)
