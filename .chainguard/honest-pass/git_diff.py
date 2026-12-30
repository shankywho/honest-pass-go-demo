"""Git diff extraction and file classification (Python stdlib only)."""

from __future__ import annotations

import os
import posixpath
import re
import subprocess
from fnmatch import fnmatch
from pathlib import Path

from models import ChangedFile

SOURCE_EXTS = (
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".go",
)

PYTHON_EXTS = (".py",)
JS_TS_EXTS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")

CONFIG_BASENAME_PATTERNS = (
    "package.json",
    "tsconfig*.json",
    "jest.config*",
    "vitest.config*",
    "pytest.ini",
    "pyproject.toml",
    "setup.cfg",
)

DEFAULT_IGNORE_GLOBS = ("evals/fixtures/**",)

_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def _run_git(args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def _git_ref_exists(ref: str, cwd: Path | None = None) -> bool:
    result = _run_git(["rev-parse", "--verify", "--quiet", ref], cwd=cwd)
    return result.returncode == 0


def _is_merge_commit(ref: str = "HEAD", cwd: Path | None = None) -> bool:
    result = _run_git(["rev-list", "--parents", "-n", "1", ref], cwd=cwd)
    if result.returncode != 0:
        return False
    parts = result.stdout.strip().split()
    return len(parts) >= 3


def has_working_tree_changes(cwd: Path | None = None) -> bool:
    """Return True if there are staged, unstaged, or untracked changes."""
    res = _run_git(["status", "--porcelain"], cwd=cwd)
    return res.returncode == 0 and bool(res.stdout.strip())


def resolve_diff_targets(
    explicit_base: str | None = None,
    explicit_head: str | None = None,
    explicit_working_tree: bool = False,
    cwd: Path | None = None,
) -> tuple[str | None, str, bool]:
    """Resolve (base_rev, head_rev, working_tree) for PR CI, Workspaces run-ci, or CLI."""
    if explicit_base is not None or explicit_head is not None or explicit_working_tree:
        base = resolve_base_revision(explicit_base, cwd=cwd)
        return base, explicit_head or "HEAD", explicit_working_tree

    env_base = os.environ.get("CHAINGUARD_BASE_REVISION", "").strip()
    if env_base and _git_ref_exists(env_base, cwd=cwd):
        return env_base, "HEAD", False

    if has_working_tree_changes(cwd=cwd):
        # On a feature branch ahead of origin/main, diff against origin/main so committed + dirty edits are checked.
        if _git_ref_exists("origin/main", cwd=cwd):
            ahead = _run_git(["rev-list", "--count", "origin/main..HEAD"], cwd=cwd)
            if ahead.returncode == 0 and int(ahead.stdout.strip() or "0") > 0:
                return "origin/main", "HEAD", True
        if _git_ref_exists("HEAD", cwd=cwd):
            return "HEAD", "HEAD", True

    base = resolve_base_revision(None, cwd=cwd)
    return base, "HEAD", False


def resolve_base_revision(
    explicit_base: str | None = None,
    cwd: Path | None = None,
) -> str | None:
    """Resolve base revision: CLI flag -> CHAINGUARD_BASE_REVISION -> HEAD^1 (merge) -> origin/main -> HEAD~1."""
    if explicit_base:
        return explicit_base if _git_ref_exists(explicit_base, cwd=cwd) else None

    env_base = os.environ.get("CHAINGUARD_BASE_REVISION", "").strip()
    if env_base and _git_ref_exists(env_base, cwd=cwd):
        return env_base

    if _is_merge_commit("HEAD", cwd=cwd) and _git_ref_exists("HEAD^1", cwd=cwd):
        return "HEAD^1"

    for fallback in ("origin/main", "HEAD~1"):
        if _git_ref_exists(fallback, cwd=cwd):
            return fallback

    return None


def get_repo_root(cwd: Path | None = None) -> Path:
    result = _run_git(["rev-parse", "--show-toplevel"], cwd=cwd)
    if result.returncode == 0 and result.stdout.strip():
        return Path(result.stdout.strip())
    return cwd or Path.cwd()


def is_ignored_path(path: str, ignore_globs: tuple[str, ...] = DEFAULT_IGNORE_GLOBS) -> bool:
    norm = posixpath.normpath(path.replace("\\", "/"))
    for pattern in ignore_globs:
        if fnmatch(norm, pattern):
            return True
        if pattern.endswith("/**") and norm.startswith(pattern[:-2]):
            return True
    return False


def is_test_path(path: str) -> bool:
    norm = posixpath.normpath(path.replace("\\", "/"))
    parts = [p.lower() for p in norm.split("/")]
    filename = parts[-1]

    if filename.endswith(".py"):
        if filename.startswith("test_") or filename.endswith("_test.py"):
            return True
        if any(p in ("test", "tests", "__tests__") for p in parts[:-1]) and filename != "__init__.py" and filename != "conftest.py":
            return True
        return False

    if filename.endswith("_test.go"):
        return True

    if filename.endswith(JS_TS_EXTS):
        if any(marker in filename for marker in (".test.", ".spec.")):
            return True
        if any(p in ("test", "tests", "__tests__") for p in parts[:-1]):
            return True

    return False


def is_config_path(path: str) -> bool:
    filename = posixpath.basename(path.replace("\\", "/")).lower()
    return any(fnmatch(filename, pattern.lower()) for pattern in CONFIG_BASENAME_PATTERNS)


def classify_file(path: str) -> str:
    norm = posixpath.normpath(path.replace("\\", "/"))
    if norm == ".chainguard" or norm.startswith(".chainguard/"):
        return "chainguard"
    if is_config_path(norm):
        return "config"
    if is_test_path(norm):
        return "test"
    if norm.endswith(SOURCE_EXTS):
        return "prod"
    return "other"


def _git_show(rev: str, path: str, cwd: Path | None = None) -> str | None:
    result = _run_git(["show", f"{rev}:{path}"], cwd=cwd)
    if result.returncode != 0:
        return None
    return result.stdout


def parse_added_lines(diff_text: str) -> set[int]:
    """Extract added/modified 1-indexed line numbers in HEAD from `git diff -U0`."""
    added: set[int] = set()
    for line in diff_text.splitlines():
        match = _HUNK_RE.match(line)
        if not match:
            continue
        start = int(match.group(1))
        count = int(match.group(2)) if match.group(2) is not None else 1
        if count == 0:
            continue
        for lineno in range(start, start + count):
            added.add(lineno)
    return added


def _diff_added_lines(
    base_rev: str,
    head_rev: str | None,
    path: str,
    old_path: str | None,
    working_tree: bool,
    cwd: Path | None,
) -> set[int]:
    range_args = [base_rev] if working_tree else [f"{base_rev}...{head_rev or 'HEAD'}"]
    args = ["diff", "-U0", *range_args, "--"]
    if old_path and old_path != path:
        args.extend([old_path, path])
    else:
        args.append(path)
    result = _run_git(args, cwd=cwd)
    if result.returncode != 0:
        return set()
    return parse_added_lines(result.stdout)


def _read_working_file(repo_root: Path, rel_path: str) -> str | None:
    full = repo_root / rel_path
    if not full.is_file():
        return None
    try:
        raw = full.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:8192]:
        return None
    return raw.decode("utf-8", errors="replace")


def collect_changes(
    base_rev: str | None,
    head_rev: str = "HEAD",
    working_tree: bool = False,
    cwd: Path | None = None,
    ignore_globs: tuple[str, ...] = DEFAULT_IGNORE_GLOBS,
) -> list[ChangedFile]:
    """Collect changed files with base/head contents and added line sets."""
    if base_rev is None:
        return []

    repo_root = get_repo_root(cwd)
    range_arg = [base_rev] if working_tree else [f"{base_rev}...{head_rev}"]
    name_status = _run_git(["diff", "--name-status", "-M", *range_arg], cwd=repo_root)
    if name_status.returncode != 0:
        return []

    changes: list[ChangedFile] = []
    for raw_line in name_status.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split("\t")
        status_code = parts[0]
        status = status_code[0]

        if status == "R" and len(parts) >= 3:
            old_path, path = parts[1], parts[2]
        elif len(parts) >= 2:
            old_path, path = None, parts[1]
        else:
            continue

        if is_ignored_path(path, ignore_globs):
            continue

        category = classify_file(path)
        if category == "other":
            changes.append(ChangedFile(status=status, path=path, old_path=old_path, category=category))
            continue

        if status == "A":
            base_content = None
        else:
            base_content = _git_show(base_rev, old_path or path, cwd=repo_root)

        if status == "D":
            head_content = None
        elif working_tree:
            head_content = _read_working_file(repo_root, path)
        else:
            head_content = _git_show(head_rev, path, cwd=repo_root)

        added_lines = (
            set()
            if status == "D"
            else _diff_added_lines(base_rev, head_rev, path, old_path, working_tree, repo_root)
        )

        changes.append(
            ChangedFile(
                status=status,
                path=path,
                old_path=old_path,
                category=category,
                base_content=base_content,
                head_content=head_content,
                added_lines=added_lines,
            )
        )

    # In working-tree mode, include untracked files so local testing sees them.
    if working_tree:
        untracked = _run_git(["ls-files", "--others", "--exclude-standard"], cwd=repo_root)
        seen = {c.path for c in changes}
        if untracked.returncode == 0:
            for raw_path in untracked.stdout.splitlines():
                path = raw_path.strip()
                if not path or path in seen or is_ignored_path(path, ignore_globs):
                    continue
                content = _read_working_file(repo_root, path)
                line_count = len(content.splitlines()) if content else 0
                changes.append(
                    ChangedFile(
                        status="A",
                        path=path,
                        old_path=None,
                        category=classify_file(path),
                        base_content=None,
                        head_content=content,
                        added_lines=set(range(1, line_count + 1)),
                    )
                )

    return changes
