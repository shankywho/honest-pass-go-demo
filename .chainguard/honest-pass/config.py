"""Optional zero-config loader for `.chainguard/honest-pass.json`."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from git_diff import DEFAULT_IGNORE_GLOBS


@dataclass(frozen=True)
class HonestPassConfig:
    ignore_paths: tuple[str, ...] = DEFAULT_IGNORE_GLOBS
    extra_common_literals: frozenset[str] = field(default_factory=frozenset)
    shadow_replay_test_cmd: str | None = None
    shadow_replay_workdir: str | None = None


def load_config(repo_root: Path | None) -> HonestPassConfig:
    """Load optional `.chainguard/honest-pass.json` if present, else return defaults."""
    if repo_root is None:
        return HonestPassConfig()

    cfg_path = repo_root / ".chainguard" / "honest-pass.json"
    if not cfg_path.is_file():
        return HonestPassConfig()

    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
    except Exception:
        return HonestPassConfig()

    if not isinstance(data, dict):
        return HonestPassConfig()

    raw_ignores = data.get("ignore_paths")
    ignores = list(DEFAULT_IGNORE_GLOBS)
    if isinstance(raw_ignores, list):
        for item in raw_ignores:
            if isinstance(item, str) and item.strip() and item not in ignores:
                ignores.append(item.strip())

    raw_lits = data.get("extra_common_literals")
    extra_lits: set[str] = set()
    if isinstance(raw_lits, list):
        for item in raw_lits:
            if isinstance(item, str) and item:
                extra_lits.add(item)
                extra_lits.add(item.lower())

    shadow_cmd: str | None = None
    shadow_workdir: str | None = None
    raw_shadow = data.get("shadow_replay")
    if isinstance(raw_shadow, dict):
        cmd_val = raw_shadow.get("test_cmd")
        if isinstance(cmd_val, str) and cmd_val.strip():
            shadow_cmd = cmd_val.strip()
        wd_val = raw_shadow.get("workdir")
        if isinstance(wd_val, str) and wd_val.strip():
            shadow_workdir = wd_val.strip()

    return HonestPassConfig(
        ignore_paths=tuple(ignores),
        extra_common_literals=frozenset(extra_lits),
        shadow_replay_test_cmd=shadow_cmd,
        shadow_replay_workdir=shadow_workdir,
    )
