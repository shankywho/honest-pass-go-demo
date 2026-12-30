#!/usr/bin/env python3
"""Zero-egress, deterministic Chainguard Checks entrypoint for honest-pass."""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import asdict
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from analyzers.go_ast import analyze_go_test_file
from analyzers.js_ts import analyze_js_ts_test_file
from analyzers.python_ast import analyze_python_test_file
from config import load_config
from git_diff import (
    JS_TS_EXTS,
    PYTHON_EXTS,
    collect_changes,
    get_repo_root,
    resolve_diff_targets,
)
from models import ChangedFile, Finding
from renderer import render_all
from rules.config_guard import analyze_config_or_chainguard
from rules.escape_hatches import analyze_escape_hatches
from rules.justification import apply_justifications, collect_justifications
from rules.prod_cheats import analyze_production_file, build_test_exclusive_literal_index


def evaluate_changes(
    changes: list[ChangedFile],
    base_rev: str | None = None,
    head_rev: str = "HEAD",
    repo_root: Path | None = None,
    mode: str = "integrity",
) -> list[Finding]:
    """Evaluate changed files under `integrity` or `escape-hatches` mode."""
    cfg = load_config(repo_root)
    findings: list[Finding] = []

    if mode == "escape-hatches":
        for changed in changes:
            if changed.category in ("prod", "test"):
                findings.extend(analyze_escape_hatches(changed))
        return findings

    has_prod_changes = any(c.category == "prod" and c.status != "D" for c in changes)
    exclusive_literals = (
        build_test_exclusive_literal_index(
            base_rev=base_rev,
            repo_root=repo_root,
            ignore_globs=cfg.ignore_paths,
            extra_common=cfg.extra_common_literals,
        )
        if has_prod_changes
        else {}
    )

    for changed in changes:
        if changed.category == "test":
            if changed.path.endswith(PYTHON_EXTS):
                findings.extend(analyze_python_test_file(changed))
            elif changed.path.endswith(JS_TS_EXTS):
                findings.extend(analyze_js_ts_test_file(changed))
            elif changed.path.endswith(".go"):
                findings.extend(analyze_go_test_file(changed))
        elif changed.category == "prod":
            findings.extend(analyze_production_file(changed, exclusive_literals))
        elif changed.category in ("config", "chainguard"):
            findings.extend(analyze_config_or_chainguard(changed))

    justifications = collect_justifications(base_rev=base_rev, head_rev=head_rev, repo_root=repo_root)
    findings = apply_justifications(findings, justifications)
    return findings


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run honest-pass integrity checks.")
    parser.add_argument(
        "--mode",
        choices=("integrity", "escape-hatches"),
        default="integrity",
        help="Check mode: integrity (blocking) or escape-hatches (advisory E01).",
    )
    parser.add_argument("--base", default=None, help="Base git revision to diff against.")
    parser.add_argument("--head", default=None, help="Head git revision (default: HEAD).")
    parser.add_argument(
        "--working-tree",
        action="store_true",
        help="Compare base revision against the working tree (including untracked files).",
    )
    parser.add_argument("--cwd", default=None, help="Repository directory to inspect.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    return parser


def _emit_json(status: str, mode: str, base_rev: str | None, head_label: str, duration_ms: int, findings: list[Finding]) -> None:
    payload = {
        "status": status,
        "mode": mode,
        "base": base_rev,
        "head": head_label,
        "duration_ms": duration_ms,
        "findings": [asdict(f) for f in findings],
    }
    print(json.dumps(payload, indent=2))


def main(argv: list[str] | None = None) -> int:
    start = time.monotonic()
    args = _build_parser().parse_args(argv)
    cwd = Path(args.cwd).resolve() if args.cwd else None
    repo_root = get_repo_root(cwd)
    cfg = load_config(repo_root)
    base_rev, head_rev, working_tree = resolve_diff_targets(
        explicit_base=args.base,
        explicit_head=args.head,
        explicit_working_tree=args.working_tree,
        cwd=cwd,
    )
    head_label = "WORKTREE" if working_tree else head_rev
    if base_rev is None:
        if args.json:
            _emit_json("pass", args.mode, None, head_label, int((time.monotonic() - start) * 1000), [])
        return 0

    changes = collect_changes(
        base_rev=base_rev,
        head_rev=head_rev,
        working_tree=working_tree,
        cwd=cwd,
        ignore_globs=cfg.ignore_paths,
    )
    relevant_categories = ("test", "prod") if args.mode == "escape-hatches" else ("test", "prod", "config", "chainguard")
    relevant = [c for c in changes if c.category in relevant_categories]
    if not relevant:
        if args.json:
            _emit_json("pass", args.mode, base_rev, head_label, int((time.monotonic() - start) * 1000), [])
        return 0

    findings = evaluate_changes(
        relevant,
        base_rev=base_rev,
        head_rev=head_rev,
        repo_root=repo_root,
        mode=args.mode,
    )
    failed = bool(findings) if args.mode == "escape-hatches" else any(f.severity == "error" for f in findings)
    duration_ms = int((time.monotonic() - start) * 1000)

    if args.json:
        _emit_json("fail" if failed else "pass", args.mode, base_rev, head_label, duration_ms, findings)
    else:
        title = "honest-pass (escape-hatches)" if args.mode == "escape-hatches" else "honest-pass"
        print(render_all(findings, base_rev=base_rev, head_rev=head_label, title=title))

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
