"""Record the pinned per-capture replay result for rf reproduce."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from rangeforge.coverage.replay import ReplayResult, SampleResult
from rangeforge.coverage.report import summarize
from rangeforge.reproduce import canonical_results


def record(samples_path: Path, baseline_path: Path, output: Path) -> None:
    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    samples = [
        SampleResult.model_validate(json.loads(line))
        for line in samples_path.read_text(encoding="utf-8").splitlines()
        if line
    ]
    assert len(samples) == baseline["dataset"]["captures"]
    rules = baseline["sigma"]
    result = ReplayResult(
        rules_loaded=rules["rules_loaded"],
        rules_failed=rules["rules_failed"],
        samples=samples,
        seconds=0,
    )
    summary = summarize(result)
    expected = canonical_results(result, summary, correlations_loaded=rules["correlations_loaded"])
    for field in ("samples", "labelled", "events", "alerts", "detected_any", "errors"):
        assert expected["counts"][field] == baseline["coverage_run"][field], field
    output.write_text(
        json.dumps(expected, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"recorded {len(samples)} samples to {output}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("samples", type=Path)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    record(args.samples, args.baseline, args.output)
