"""Aggregate replay results into technique/tactic coverage numbers."""

from __future__ import annotations

import random
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from math import ceil

from rangeforge.attack import current_technique
from rangeforge.coverage.replay import ReplayResult, SampleResult, technique_hit
from rangeforge.source_pins import SIGMA_COMMIT, report_provenance
from rangeforge.stats import rate_with_interval


@dataclass
class TechniqueCoverage:
    technique: str
    samples: int = 0
    detected: int = 0
    """Samples where a rule tagged with this technique fired."""
    noisy: int = 0
    """Samples where some rule fired but none tagged with this technique."""
    rules: dict[str, int] = field(default_factory=dict)

    @property
    def rate(self) -> float:
        return self.detected / self.samples if self.samples else 0.0


@dataclass
class TacticCoverage:
    tactic: str
    samples: int = 0
    labelled: int = 0
    detected_any: int = 0
    detected_labelled: int = 0

    @property
    def rate_any(self) -> float:
        return self.detected_any / self.samples if self.samples else 0.0


@dataclass(frozen=True)
class ChanceBaseline:
    labelled: int
    permutations: int
    seed: int
    mean: float
    low: int
    high: int


def shuffled_label_baseline(
    samples: Iterable[SampleResult], *, permutations: int = 2000, seed: int = 20261223
) -> ChanceBaseline:
    if permutations <= 0:
        raise ValueError("permutations must be positive")
    labelled = [sample for sample in samples if sample.labels and not sample.error]
    labels = [sample.labels for sample in labelled]
    fired = [set(sample.techniques_fired) for sample in labelled]
    rng = random.Random(seed)  # noqa: S311 - fixed sampling for a reproducible comparison
    counts: list[int] = []
    for _ in range(permutations):
        shuffled = labels.copy()
        rng.shuffle(shuffled)
        counts.append(
            sum(
                any(technique_hit(label, hits) for label in sample_labels)
                for sample_labels, hits in zip(shuffled, fired, strict=True)
            )
        )
    counts.sort()
    return ChanceBaseline(
        labelled=len(labelled),
        permutations=permutations,
        seed=seed,
        mean=sum(counts) / permutations,
        low=counts[ceil(0.025 * permutations) - 1],
        high=counts[ceil(0.975 * permutations) - 1],
    )


@dataclass
class CoverageSummary:
    samples: int
    labelled: int
    events: int
    alerts: int
    detected_any: int
    detected_labelled: int
    detected_labelled_unmapped: int
    errors: int
    rules_loaded: int
    rules_failed: int
    seconds: float
    techniques: dict[str, TechniqueCoverage]
    current_techniques: dict[str, TechniqueCoverage]
    tactics: dict[str, TacticCoverage]
    top_rules: list[tuple[str, int]]
    missed: list[SampleResult]
    """Labelled samples where nothing fired at all."""
    chance: ChanceBaseline

    @property
    def valid_samples(self) -> int:
        return self.samples - self.errors

    @property
    def rate_any(self) -> float:
        return self.detected_any / self.valid_samples if self.valid_samples else 0.0

    @property
    def rate_labelled(self) -> float:
        return self.detected_labelled / self.labelled if self.labelled else 0.0

    @property
    def events_per_second(self) -> float:
        return self.events / self.seconds if self.seconds else 0.0


def summarize(result: ReplayResult) -> CoverageSummary:
    techniques: dict[str, TechniqueCoverage] = {}
    current_techniques: dict[str, TechniqueCoverage] = {}
    tactics: dict[str, TacticCoverage] = {}
    rule_hits: dict[str, int] = defaultdict(int)
    detected_any = detected_labelled = detected_labelled_unmapped = labelled = alerts = errors = 0
    missed: list[SampleResult] = []

    for sample in result.samples:
        alerts += sample.alerts
        if sample.error:
            errors += 1
            continue
        any_hit = sample.detected_any
        label_hit = sample.detected_labelled
        detected_any += any_hit
        if sample.labels:
            labelled += 1
            detected_labelled += label_hit
            detected_labelled_unmapped += sample.detected_labelled_unmapped
            if not any_hit:
                missed.append(sample)
        for title, count in sample.rules_fired.items():
            rule_hits[title] += count

        tactic = tactics.setdefault(
            sample.tactic or "unknown", TacticCoverage(sample.tactic or "unknown")
        )
        tactic.samples += 1
        tactic.labelled += bool(sample.labels)
        tactic.detected_any += any_hit
        tactic.detected_labelled += label_hit

        fired = set(sample.techniques_fired)
        for label in sample.labels:
            cov = techniques.setdefault(label, TechniqueCoverage(label))
            cov.samples += 1
            hit = technique_hit(label, fired)
            if hit:
                cov.detected += 1
                for title, count in sample.rules_fired.items():
                    cov.rules[title] = cov.rules.get(title, 0) + count
            elif any_hit:
                cov.noisy += 1

        for label in {current_technique(label) for label in sample.labels}:
            cov = current_techniques.setdefault(label, TechniqueCoverage(label))
            cov.samples += 1
            if technique_hit(label, fired):
                cov.detected += 1
                for title, count in sample.rules_fired.items():
                    cov.rules[title] = cov.rules.get(title, 0) + count
            elif any_hit:
                cov.noisy += 1

    return CoverageSummary(
        samples=len(result.samples),
        labelled=labelled,
        events=result.events,
        alerts=alerts,
        detected_any=detected_any,
        detected_labelled=detected_labelled,
        detected_labelled_unmapped=detected_labelled_unmapped,
        errors=errors,
        rules_loaded=result.rules_loaded,
        rules_failed=result.rules_failed,
        seconds=result.seconds,
        techniques=dict(sorted(techniques.items())),
        current_techniques=dict(sorted(current_techniques.items())),
        tactics=dict(sorted(tactics.items())),
        top_rules=sorted(rule_hits.items(), key=lambda kv: kv[1], reverse=True)[:25],
        missed=missed,
        chance=shuffled_label_baseline(result.samples),
    )


def to_markdown(
    summary: CoverageSummary,
    *,
    title: str = "Detection coverage",
    rules: str = f"SigmaHQ {SIGMA_COMMIT}",
) -> str:
    lines = [
        f"# {title}",
        "",
        report_provenance(rules),
        "",
        f"- Samples: **{summary.samples}** attempted, {summary.valid_samples} processed "
        f"({summary.labelled} with technique labels)",
        f"- Events replayed: **{summary.events:,}** in {summary.seconds:.1f}s "
        f"({summary.events_per_second:,.0f} ev/s)",
        f"- Rules: **{summary.rules_loaded}** loaded, {summary.rules_failed} failed to compile",
        f"- Alerts: **{summary.alerts:,}**",
        f"- Samples with any alert: "
        f"**{rate_with_interval(summary.detected_any, summary.valid_samples)}** "
        f"({summary.detected_any}/{summary.valid_samples})",
        f"- Labelled samples where the right technique fired: "
        f"**{rate_with_interval(summary.detected_labelled, summary.labelled)}** "
        f"({summary.detected_labelled}/{summary.labelled})",
        f"- Right technique without ATT&CK mapping: "
        f"{rate_with_interval(summary.detected_labelled_unmapped, summary.labelled)} "
        f"({summary.detected_labelled_unmapped}/{summary.labelled})",
        f"- Shuffled-label chance baseline ({summary.chance.permutations:,} permutations, "
        f"seed {summary.chance.seed}): mean {summary.chance.mean:.2f}/{summary.chance.labelled} "
        f"right-technique hits; central 95% of shuffles "
        f"{summary.chance.low}-{summary.chance.high}.",
        "- This comparison does not estimate detection on unseen attacks: these captures are old, "
        "public, and known to rule authors.",
        f"- Samples with errors: {summary.errors}",
        "",
        "## By tactic",
        "",
        "| tactic | samples | any alert | right technique |",
        "|---|---:|---:|---:|",
    ]
    for tactic in summary.tactics.values():
        lines.append(
            f"| {tactic.tactic} | {tactic.samples} | {tactic.detected_any}/{tactic.samples}; "
            f"{rate_with_interval(tactic.detected_any, tactic.samples)} | "
            f"{tactic.detected_labelled}/{tactic.labelled}; "
            f"{rate_with_interval(tactic.detected_labelled, tactic.labelled)} |"
        )
    lines += [
        "",
        "## By technique",
        "",
        "| technique | samples | detected | rate | noisy-only |",
        "|---|---:|---:|---:|---:|",
    ]
    for cov in summary.techniques.values():
        lines.append(
            f"| {cov.technique} | {cov.samples} | {cov.detected} | "
            f"{rate_with_interval(cov.detected, cov.samples)} | {cov.noisy} |"
        )
    lines += ["", "## Noisiest rules", "", "| rule | hits |", "|---|---:|"]
    for name, hits in summary.top_rules:
        lines.append(f"| {name} | {hits} |")
    if summary.missed:
        lines += ["", "## Labelled samples with no alert at all", ""]
        for sample in summary.missed:
            lines.append(f"- `{sample.path}` ({', '.join(sample.labels)}, {sample.events} events)")
    return "\n".join(lines) + "\n"
