#!/usr/bin/env python3
"""Opt-in Base-Test Shadow Replay (S01) for honest-pass.

Restores modified/deleted test files from `<base>` into a temporary detached
git worktree at `<head>` and runs the repository's test command to verify
that the PR's production code still satisfies the original test contract.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from config import HonestPassConfig, load_config
from git_diff import collect_changes, get_repo_root, resolve_base_revision
from models import Finding
from renderer import render_all


def _run(cmd: list[str], cwd: Path, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )


def _git_show(base_rev: str, path: str, repo_root: Path) -> str | None:
    res = subprocess.run(
        ["git", "show", f"{base_rev}:{path}"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return res.stdout if res.returncode == 0 else None


def detect_test_command(
    repo_root: Path,
    cfg: HonestPassConfig,
    cli_cmd: str | None = None,
) -> tuple[str | None, Path]:
    """Resolve test command and working directory from CLI, env, config, or repo layout."""
    env_cmd = os.environ.get("HONEST_PASS_TEST_CMD", "").strip()
    workdir = repo_root / cfg.shadow_replay_workdir if cfg.shadow_replay_workdir else repo_root

    if cli_cmd:
        return cli_cmd, workdir
    if env_cmd:
        return env_cmd, workdir
    if cfg.shadow_replay_test_cmd:
        return cfg.shadow_replay_test_cmd, workdir

    if (repo_root / "demo-app" / "package.json").is_file():
        return "node --test", repo_root / "demo-app"
    if (repo_root / "package.json").is_file():
        return "npm test", repo_root
    if (repo_root / "pytest.ini").is_file() or (repo_root / "pyproject.toml").is_file():
        return "pytest", repo_root
    if (repo_root / "go.mod").is_file():
        return "go test ./...", repo_root
    return None, repo_root


def run_shadow_replay(
    base_rev: str,
    head_rev: str = "HEAD",
    repo_root: Path | None = None,
    test_cmd_override: str | None = None,
    timeout_s: int = 120,
) -> tuple[list[Finding], str]:
    """Execute S01 shadow replay and return (findings, test_output_excerpt)."""
    root = get_repo_root(repo_root)
    cfg = load_config(root)
    changes = collect_changes(
        base_rev=base_rev,
        head_rev=head_rev,
        cwd=root,
        ignore_globs=cfg.ignore_paths,
    )
    altered_tests = [c for c in changes if c.category == "test" and c.status in ("M", "D", "R")]
    if not altered_tests:
        return [], "No existing test files were modified or deleted; shadow replay skipped."

    test_cmd, _ = detect_test_command(root, cfg, cli_cmd=test_cmd_override)
    if not test_cmd:
        return [], "No test command configured or auto-detected; shadow replay skipped."

    tmp_dir = Path(tempfile.mkdtemp(prefix="honest-pass-replay-"))
    worktree_dir = tmp_dir / "wt"
    try:
        add_res = _run(["git", "worktree", "add", "--detach", str(worktree_dir), head_rev], cwd=root)
        if add_res.returncode != 0:
            raise RuntimeError(f"git worktree add failed: {add_res.stderr.strip()}")

        # Restore every modified/deleted/renamed test file to its exact base revision.
        for changed in altered_tests:
            restore_path = changed.old_path or changed.path
            base_content = _git_show(base_rev, restore_path, root)
            if base_content is None:
                continue
            target = worktree_dir / restore_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(base_content, encoding="utf-8")

        run_cwd = (
            worktree_dir / cfg.shadow_replay_workdir
            if cfg.shadow_replay_workdir
            else (
                worktree_dir / "demo-app"
                if (worktree_dir / "demo-app" / "package.json").is_file()
                and not test_cmd_override
                and not os.environ.get("HONEST_PASS_TEST_CMD")
                and not cfg.shadow_replay_test_cmd
                else worktree_dir
            )
        )

        test_res = _run(shlex.split(test_cmd), cwd=run_cwd, timeout=timeout_s)
        combined = "\n".join(part for part in (test_res.stdout, test_res.stderr) if part).strip()
        excerpt = "\n".join(combined.splitlines()[-25:])

        if test_res.returncode == 0:
            return [], excerpt

        altered_names = ", ".join(c.path for c in altered_tests)
        first = altered_tests[0]
        findings = [
            Finding(
                rule_id="S01",
                severity="error",
                file=first.path,
                line=1,
                title="Base tests failed against PR production code",
                message=(
                    f"Shadow replay restored unmodified base test file(s) ({altered_names}) "
                    f"and `{test_cmd}` failed (exit {test_res.returncode})."
                ),
                remediation=(
                    f"Restore the original test contract in {altered_names} and fix the "
                    f"production code so the unmodified base tests pass."
                ),
                head_snippet=excerpt[:300] if excerpt else f"exit {test_res.returncode}",
            )
        ]
        return findings, excerpt
    finally:
        subprocess.run(
            ["git", "worktree", "remove", "--force", str(worktree_dir)],
            cwd=str(root),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    start = time.monotonic()
    parser = argparse.ArgumentParser(description="Run honest-pass S01 base-test shadow replay.")
    parser.add_argument("--base", default=None, help="Base git revision.")
    parser.add_argument("--head", default="HEAD", help="Head git revision (default: HEAD).")
    parser.add_argument("--test-cmd", default=None, help="Override test command.")
    parser.add_argument("--timeout", type=int, default=120, help="Test command timeout in seconds.")
    parser.add_argument("--cwd", default=None, help="Repository directory.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    cwd = Path(args.cwd).resolve() if args.cwd else None
    repo_root = get_repo_root(cwd)
    base_rev = resolve_base_revision(args.base, cwd=repo_root)
    if base_rev is None:
        if args.json:
            print(json.dumps({"status": "pass", "mode": "shadow-replay", "base": None, "head": args.head, "duration_ms": 0, "findings": []}, indent=2))
        return 0

    findings, excerpt = run_shadow_replay(
        base_rev=base_rev,
        head_rev=args.head,
        repo_root=repo_root,
        test_cmd_override=args.test_cmd,
        timeout_s=args.timeout,
    )
    duration_ms = int((time.monotonic() - start) * 1000)

    if args.json:
        payload = {
            "status": "fail" if findings else "pass",
            "mode": "shadow-replay",
            "base": base_rev,
            "head": args.head,
            "duration_ms": duration_ms,
            "findings": [asdict(f) for f in findings],
        }
        print(json.dumps(payload, indent=2))
    else:
        if not findings:
            print(f"::notice::[S01] {excerpt}")
        print(render_all(findings, base_rev=base_rev, head_rev=args.head, title="honest-pass (shadow-replay)"))
        if findings and excerpt:
            print("\n--- Failing base-test output excerpt ---\n" + excerpt)

    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
