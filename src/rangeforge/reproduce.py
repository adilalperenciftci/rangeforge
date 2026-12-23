"""Canonical fields and exact comparisons for pinned coverage runs."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any, cast

from rangeforge import __version__
from rangeforge.coverage.replay import ReplayResult
from rangeforge.coverage.report import CoverageSummary
from rangeforge.source_pins import ATTACK_VERSION, DATASET_COMMIT, SIGMA_COMMIT


def expected_path() -> Path:
    return Path(__file__).with_name("expected_results.json")


def load_expected() -> dict[str, Any]:
    data = json.loads(expected_path().read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("expected results must be a JSON object")
    return cast(dict[str, Any], data)


def canonical_results(
    result: ReplayResult, summary: CoverageSummary, *, correlations_loaded: int
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "provenance": {
            "rangeforge_version": __version__,
            "sigma_commit": SIGMA_COMMIT,
            "dataset_commit": DATASET_COMMIT,
            "attack_version": ATTACK_VERSION,
        },
        "counts": {
            "rules_loaded": result.rules_loaded,
            "rules_failed": result.rules_failed,
            "correlations_loaded": correlations_loaded,
            "samples": summary.samples,
            "labelled": summary.labelled,
            "events": summary.events,
            "alerts": summary.alerts,
            "detected_any": summary.detected_any,
            "detected_labelled": summary.detected_labelled,
            "detected_labelled_unmapped": summary.detected_labelled_unmapped,
            "errors": summary.errors,
            "chance_permutations": summary.chance.permutations,
            "chance_seed": summary.chance.seed,
            "chance_mean": summary.chance.mean,
            "chance_low": summary.chance.low,
            "chance_high": summary.chance.high,
        },
        "samples": [
            sample.model_dump(mode="json", exclude={"seconds"})
            for sample in sorted(result.samples, key=lambda sample: sample.path)
        ],
    }


def _without_timing(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _without_timing(item) for key, item in value.items() if key != "seconds"}
    if isinstance(value, list):
        return [_without_timing(item) for item in value]
    return value


def _compare(expected: Any, actual: Any, path: str) -> Iterator[str]:
    if isinstance(expected, dict) and isinstance(actual, dict):
        for key in sorted(expected.keys() | actual.keys()):
            child = f"{path}.{key}"
            if key not in expected:
                yield f"{child}: unexpected {actual[key]!r}"
            elif key not in actual:
                yield f"{child}: missing; expected {expected[key]!r}"
            else:
                yield from _compare(expected[key], actual[key], child)
    elif isinstance(expected, list) and isinstance(actual, list):
        if len(expected) != len(actual):
            yield f"{path}.length: expected {len(expected)}, got {len(actual)}"
        for index, (left, right) in enumerate(zip(expected, actual, strict=False)):
            yield from _compare(left, right, f"{path}[{index}]")
    elif expected != actual:
        yield f"{path}: expected {expected!r}, got {actual!r}"


def differences(expected: dict[str, Any], actual: dict[str, Any]) -> list[str]:
    return list(_compare(_without_timing(expected), _without_timing(actual), "$"))
