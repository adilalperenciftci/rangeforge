"""Current ATT&CK ids and tactic slugs for pinned dataset labels."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TypedDict, cast

from rangeforge.source_pins import ATTACK_VERSION


class AttackData(TypedDict):
    attack_version: str
    revoked: dict[str, str]
    tactics: dict[str, list[str]]


_DATA = cast(
    AttackData, json.loads(Path(__file__).with_name("attack_data.json").read_text(encoding="utf-8"))
)
if _DATA["attack_version"] != ATTACK_VERSION:
    raise ValueError("ATT&CK table does not match pinned version")


def current_technique(technique: str) -> str:
    return _DATA["revoked"].get(technique, technique)


def tactic_slugs(technique: str) -> tuple[str, ...]:
    return tuple(_DATA["tactics"].get(current_technique(technique), ()))
