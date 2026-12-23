from collections.abc import Iterator
from datetime import UTC, datetime

import pytest
from sigma.rule import SigmaRule

from rangeforge import __version__
from rangeforge.coverage import build_layer, replay_dataset, summarize, to_markdown
from rangeforge.datasets.catalog import DatasetEntry, DatasetSource
from rangeforge.detect import DetectionEngine
from rangeforge.schema.events import EventClass, Metadata, NormalizedEvent
from rangeforge.source_pins import ATTACK_VERSION, DATASET_COMMIT, SIGMA_COMMIT

SYSMON = "Microsoft-Windows-Sysmon/Operational"

RULE = """
title: Suspicious tool
tags: [attack.credential_access, attack.t1003.001]
logsource: {product: windows, category: process_creation}
detection:
  sel:
    Image|endswith: '\\\\tool.exe'
  condition: sel
"""


def _event(image: str, labels: tuple[str, ...], source: str) -> NormalizedEvent:
    return NormalizedEvent(
        time=datetime(2024, 1, 1, tzinfo=UTC),
        class_uid=EventClass.PROCESS_ACTIVITY,
        metadata=Metadata(product="t", uid="1", source_file=source, labels=labels),
        native={"Channel": SYSMON, "EventID": 1, "Image": image},
    )


class FakeSource(DatasetSource):
    name = "fake"

    def __init__(self) -> None:
        super().__init__()
        self._entries = [
            DatasetEntry(
                dataset="fake",
                path="a.evtx",
                url="x",
                tactic="credential-access",
                techniques=("T1003.001",),
            ),
            DatasetEntry(
                dataset="fake",
                path="b.evtx",
                url="x",
                tactic="credential-access",
                techniques=("T1003.002",),
            ),
            DatasetEntry(dataset="fake", path="c.evtx", url="x", tactic="execution", techniques=()),
            DatasetEntry(
                dataset="fake", path="d.evtx", url="x", tactic="execution", techniques=("T1059",)
            ),
        ]

    def entries(self) -> list[DatasetEntry]:
        return self._entries

    def replay(self, entry: DatasetEntry) -> Iterator[NormalizedEvent]:
        images = {
            "a.evtx": ["C:\\tool.exe", "C:\\ok.exe"],  # detected with right technique
            "b.evtx": ["C:\\tool.exe"],  # alert, but wrong technique (noisy)
            "c.evtx": ["C:\\ok.exe"],  # unlabelled, nothing fires
            "d.evtx": ["C:\\ok.exe"],  # labelled, nothing fires -> missed
        }
        for image in images[entry.path]:
            yield _event(image, entry.labels, entry.path)


def test_replay_and_summary() -> None:
    engine = DetectionEngine()
    engine.add_sigma(SigmaRule.from_yaml(RULE))
    result = replay_dataset(FakeSource(), engine)
    assert result.events == 5
    summary = summarize(result)

    assert summary.samples == 4
    assert summary.labelled == 3
    assert summary.detected_any == 2
    assert summary.detected_labelled == 1
    assert [s.path for s in summary.missed] == ["d.evtx"]
    assert summary.techniques["T1003.001"].detected == 1
    assert summary.techniques["T1003.002"].noisy == 1
    assert summary.tactics["credential-access"].detected_any == 2
    assert summary.top_rules == [("Suspicious tool", 2)]

    md = to_markdown(summary)
    assert f"RangeForge {__version__}" in md
    assert all(pin in md for pin in (SIGMA_COMMIT, DATASET_COMMIT, ATTACK_VERSION))
    assert "| T1003.001 | 1 | 1 | 100% (95% CI 21%-100%) | 0 |" in md
    assert "95% CI" in md
    assert "Shuffled-label chance baseline" in md
    assert "`d.evtx`" in md

    layer = build_layer(summary)
    scores = {t["techniqueID"]: t["score"] for t in layer["techniques"]}
    assert scores == {"T1003.001": 100, "T1003.002": 0, "T1059": 0}
    assert layer["domain"] == "enterprise-attack"
    metadata = {item["name"]: item["value"] for item in layer["metadata"]}
    assert metadata["rangeforge"] == __version__
    assert metadata["sigma_commit"] == SIGMA_COMMIT
    assert metadata["dataset_commit"] == DATASET_COMMIT
    assert metadata["attack_version"] == ATTACK_VERSION


def test_parent_technique_counts_as_hit() -> None:
    engine = DetectionEngine()
    engine.add_sigma(SigmaRule.from_yaml(RULE.replace("t1003.001", "t1003")))
    result = replay_dataset(FakeSource(), engine, entries=FakeSource().entries()[:1])
    assert result.samples[0].detected_labelled


def test_technique_hit_semantics() -> None:
    from rangeforge.coverage.replay import technique_hit

    assert technique_hit("T1003.001", {"T1003.001"})
    assert technique_hit("T1003.001", {"T1003"})
    assert technique_hit("T1003", {"T1003.004"})
    assert not technique_hit("T1003.002", {"T1003.001"})
    assert not technique_hit("T1059", {"T1003"})


@pytest.mark.parametrize(
    ("old", "current"),
    [
        ("T1070.001", "T1685.005"),
        ("T1562.001", "T1685"),
        ("T1562.002", "T1685.001"),
        ("T1562.004", "T1686"),
        ("T1562.006", "T1685"),
        ("T1574.002", "T1574.001"),
        ("T1178", "T1134.005"),
        ("T1186", "T1055.013"),
    ],
)
def test_revoked_attack_ids_match_both_ways(old: str, current: str) -> None:
    from rangeforge.coverage.replay import technique_hit

    assert technique_hit(old, {current})
    assert technique_hit(current, {old})
    assert not technique_hit("T1562.002", {"T1685.005"})


def test_revoked_coverage_keeps_original_and_navigator_uses_current() -> None:
    from rangeforge.coverage.replay import ReplayResult, SampleResult

    sample = SampleResult(
        dataset="fake",
        path="old.evtx",
        tactic="defense-evasion",
        labels=("T1070.001",),
        events=1,
        alerts=1,
        rules_fired={"Current rule": 1},
        techniques_fired={"T1685.005": 1},
        seconds=0.1,
    )
    summary = summarize(ReplayResult(rules_loaded=1, rules_failed=0, samples=[sample], seconds=0.1))
    assert sample.labels == ("T1070.001",)
    assert summary.detected_labelled == 1
    assert summary.detected_labelled_unmapped == 0
    md = to_markdown(summary)
    assert "T1070.001" in md
    assert "without ATT&CK mapping" in md
    layer = build_layer(summary)
    assert layer["versions"]["attack"] == ATTACK_VERSION
    assert [(item["techniqueID"], item["tactic"]) for item in layer["techniques"]] == [
        ("T1685.005", "defense-impairment")
    ]


def test_replay_correlation_is_independent_of_capture_order() -> None:
    from datetime import timedelta
    from pathlib import Path

    from tests.test_correlation import sec

    rules = Path(__file__).resolve().parents[1] / "rules" / "correlation"
    t0 = datetime(2024, 1, 1, 12, 0, tzinfo=UTC)

    class CorrelationSource(DatasetSource):
        name = "correlation"

        def entries(self) -> list[DatasetEntry]:
            return [
                DatasetEntry(dataset=self.name, path=f"{key}.evtx", url="x")
                for key in ("a", "b", "c")
            ]

        def replay(self, entry: DatasetEntry) -> Iterator[NormalizedEvent]:
            alice = {"TargetUserName": "alice"}
            bob = {"TargetUserName": "bob"}
            events = {
                "a.evtx": [sec(4625, t0 + timedelta(seconds=i), **alice) for i in range(3)],
                "b.evtx": [sec(4624, t0 + timedelta(seconds=5), LogonType=3, **alice)],
                "c.evtx": [
                    *[sec(4625, t0 + timedelta(seconds=20 + i), **bob) for i in range(3)],
                    sec(4624, t0 + timedelta(seconds=25), LogonType=3, **bob),
                ],
            }
            yield from events[entry.path]

    source = CorrelationSource()
    entries = {entry.path: entry for entry in source.entries()}
    orders = (
        ("a.evtx", "b.evtx", "c.evtx"),
        ("c.evtx", "b.evtx", "a.evtx"),
        ("b.evtx", "a.evtx", "c.evtx"),
    )
    runs = []
    for order in orders:
        engine = DetectionEngine()
        engine.load_paths([rules])
        result = replay_dataset(source, engine, entries=[entries[path] for path in order])
        runs.append({sample.path: (sample.alerts, sample.rules_fired) for sample in result.samples})
    assert runs[0] == runs[1] == runs[2]
    assert runs[0]["b.evtx"] == (1, {"Successful Logon": 1})
    assert runs[0]["c.evtx"][1]["Brute Force Followed By Successful Logon"] == 1


def test_wilson_interval_handles_extreme_rates() -> None:
    from rangeforge.stats import wilson_interval

    assert wilson_interval(0, 0) is None
    low, high = wilson_interval(0, 10)
    assert low == 0
    assert 0.27 < high < 0.28
    low, high = wilson_interval(10, 10)
    assert 0.72 < low < 0.73
    assert high == 1
    with pytest.raises(ValueError):
        wilson_interval(11, 10)


def test_label_shuffle_preserves_the_sample_population() -> None:
    from rangeforge.coverage.replay import SampleResult
    from rangeforge.coverage.report import shuffled_label_baseline

    samples = [
        SampleResult(
            dataset="fake",
            path="a.evtx",
            tactic=None,
            labels=("T1003.001",),
            events=1,
            alerts=1,
            techniques_fired={"T1003.001": 1},
            seconds=0.1,
        ),
        SampleResult(
            dataset="fake",
            path="b.evtx",
            tactic=None,
            labels=("T1059",),
            events=1,
            alerts=0,
            seconds=0.1,
        ),
    ]
    baseline = shuffled_label_baseline(samples, permutations=2000, seed=7)
    assert baseline == shuffled_label_baseline(samples, permutations=2000, seed=7)
    assert baseline.labelled == 2
    assert 0.45 < baseline.mean < 0.55
    assert baseline.low == 0 and baseline.high == 1
