from pathlib import Path
from types import SimpleNamespace

from typer.testing import CliRunner

from rangeforge import cli
from rangeforge.coverage.replay import ReplayResult, SampleResult
from rangeforge.coverage.report import summarize
from rangeforge.reproduce import canonical_results, differences, expected_path


def test_reproduction_ignores_timing_and_names_changed_fields() -> None:
    sample = SampleResult(
        dataset="fake",
        path="a.evtx",
        tactic="credential-access",
        labels=("T1003.001",),
        events=2,
        alerts=1,
        rules_fired={"Rule": 1},
        techniques_fired={"T1003.001": 1},
        seconds=0.1,
    )
    first = ReplayResult(rules_loaded=1, rules_failed=0, samples=[sample], seconds=0.5)
    second = ReplayResult(
        rules_loaded=1,
        rules_failed=0,
        samples=[sample.model_copy(update={"seconds": 99.0})],
        seconds=100.0,
    )
    expected = canonical_results(first, summarize(first), correlations_loaded=0)
    actual = canonical_results(second, summarize(second), correlations_loaded=0)
    assert differences(expected, actual) == []
    assert "seconds" not in str(actual)

    actual["counts"]["alerts"] = 2
    assert any("$.counts.alerts" in item for item in differences(expected, actual))


def test_expected_results_file_is_present() -> None:
    assert expected_path().is_file()
    assert expected_path().name == "expected_results.json"


def test_reproduce_exits_on_a_changed_capture(tmp_path: Path, monkeypatch) -> None:
    sample = SampleResult(
        dataset="fake",
        path="changed.evtx",
        tactic=None,
        labels=("T1059",),
        events=1,
        alerts=1,
        rules_fired={"Rule": 1},
        seconds=0.1,
    )
    result = ReplayResult(rules_loaded=1, rules_failed=0, samples=[sample], seconds=0.1)
    expected = canonical_results(result, summarize(result), correlations_loaded=0)
    expected["samples"][0]["alerts"] = 0

    class Source:
        def entries(self):
            return []

        def fetch_all(self, entries):
            return []

    monkeypatch.setattr(cli, "rules_pull", lambda **kwargs: None)
    monkeypatch.setattr(
        cli,
        "_load_engine",
        lambda paths: SimpleNamespace(stats=SimpleNamespace(correlations_loaded=0)),
    )
    monkeypatch.setattr("rangeforge.datasets.EvtxAttackSamples", Source)
    monkeypatch.setattr(
        "rangeforge.coverage.replay_dataset", lambda source, engine, entries: result
    )
    monkeypatch.setattr("rangeforge.reproduce.load_expected", lambda: expected)
    out = tmp_path / "reproduce"
    response = CliRunner().invoke(cli.app, ["reproduce", "--out", str(out)])
    assert response.exit_code == 1
    assert "$.samples[0].alerts" in response.output
    assert (out / "result.json").is_file()
