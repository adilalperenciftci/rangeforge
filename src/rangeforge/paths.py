"""Locations for local data, results, and bundled resources."""

from __future__ import annotations

import os
import sys
from pathlib import Path


def _is_checkout(root: Path) -> bool:
    return (root / "src" / "rangeforge").is_dir()


def _source_root() -> Path | None:
    """The checkout in the current folder, or the one an editable install points to."""
    for root in (Path.cwd(), Path(__file__).resolve().parents[2]):
        if _is_checkout(root):
            return root
    return None


def _legacy_root() -> Path | None:
    cwd = Path.cwd()
    return cwd if _is_checkout(cwd) and (cwd / "data").is_dir() else None


def home_dir() -> Path:
    override = os.environ.get("RANGEFORGE_HOME")
    if override:
        return Path(override).expanduser().resolve()
    legacy = _legacy_root()
    if legacy is not None:
        return legacy
    if os.name == "nt":
        return (
            Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / "RangeForge"
        )
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "RangeForge"
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg and Path(xdg).is_absolute():
        return Path(xdg) / "rangeforge"
    return Path.home() / ".local" / "share" / "rangeforge"


def data_dir() -> Path:
    return home_dir() / "data"


def runs_dir() -> Path:
    return home_dir() / "runs"


def tasks_path() -> Path:
    return home_dir() / "bench" / "tasks.jsonl"


def resources_dir() -> Path:
    return Path(__file__).resolve().parent / "resources"


def own_rules_dir() -> Path:
    source = _source_root()
    return source / "rules" if source is not None else resources_dir() / "rules"


def posture_dir() -> Path:
    source = _source_root()
    return (
        source / "infra" / "posture"
        if source is not None
        else resources_dir() / "infra" / "posture"
    )
