import json
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import orjson
import pytest
from typer.testing import CliRunner

from rangeforge import cli
from rangeforge.bench import load_tasks
from rangeforge.bench.prompt import Answer
from rangeforge.bench.runner import TaskResponse
from rangeforge.datasets.catalog import DatasetEntry
from rangeforge.harden import Snapshot, save_snapshot
from tests.test_coverage import RULE, FakeSource


def test_version_and_ingest_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    version = CliRunner().invoke(cli.app, ["--version"])
    assert version.exit_code == 0
    assert cli.__version__ in version.output

    capture = tmp_path / "sample.evtx"
    capture.write_bytes(b"")
    source = FakeSource()
    events = list(source.replay(source.entries()[0]))
    monkeypatch.setattr("rangeforge.ingest.iter_evtx", lambda path: iter(events))
    out = tmp_path / "events.jsonl"
    result = CliRunner().invoke(
        cli.app, ["ingest", str(capture), "--output", str(out), "--limit", "1"]
    )
    assert result.exit_code == 0, result.output
    assert "sample.evtx: 1 events" in result.output
    lines = out.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["native"]["Image"] == "C:\\tool.exe"


def test_dataset_filters_and_pull(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    entries = [
        DatasetEntry(
            dataset="fake",
            path="Execution/a.evtx",
            url="x",
            tactic="execution",
            techniques=("T1003.001",),
            size=2048,
        ),
        DatasetEntry(
            dataset="fake",
            path="Other/b.evtx",
            url="x",
            tactic="other",
            techniques=("T1059",),
            size=1024,
        ),
        DatasetEntry(
            dataset="fake", path="Execution/c.evtx", url="x", tactic="execution", size=512
        ),
    ]

    class Source:
        def __init__(self) -> None:
            self.cache = tmp_path / "cache"

        def entries(self) -> list[DatasetEntry]:
            return entries

        def fetch_all(self, selected: list[DatasetEntry]) -> list[Path]:
            paths = []
            for entry in selected:
                path = entry.local_path(self.cache)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"capture")
                paths.append(path)
            return paths

    monkeypatch.setattr("rangeforge.datasets.EvtxAttackSamples", Source)
    runner = CliRunner()
    listed = runner.invoke(
        cli.app, ["datasets", "list", "--tactic", "execution", "--technique", "T1003"]
    )
    assert listed.exit_code == 0
    assert "Execution/a.evtx" in listed.output
    assert "Execution/c.evtx" not in listed.output
    assert "Other/b.evtx" not in listed.output
    empty = runner.invoke(cli.app, ["datasets", "list", "--tactic", "missing"])
    assert "No samples match" in empty.output
    pulled = runner.invoke(cli.app, ["datasets", "pull", "--tactic", "execution", "--limit", "1"])
    assert pulled.exit_code == 0, pulled.output
    assert "1 files" in pulled.output
    assert entries[0].local_path(tmp_path / "cache").read_bytes() == b"capture"
    skipped = runner.invoke(cli.app, ["datasets", "pull", "--tactic", "missing"])
    assert skipped.exit_code == 0 and "No samples match" in skipped.output


def test_rules_stats_and_coverage_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    valid = rules / "valid.yml"
    valid.write_text(RULE, encoding="utf-8")
    (rules / "broken.yml").write_text("title: [not valid\n", encoding="utf-8")
    stats = CliRunner().invoke(cli.app, ["rules", "stats", str(rules)])
    assert stats.exit_code == 0, stats.output
    assert "1 rules compiled" in stats.output
    assert "broken.yml" in stats.output

    class Source(FakeSource):
        def is_cached(self, entry: DatasetEntry) -> bool:
            return True

    monkeypatch.setattr("rangeforge.datasets.EvtxAttackSamples", Source)
    out = tmp_path / "coverage"
    result = CliRunner().invoke(
        cli.app,
        ["coverage", "run", "--rules", str(valid), "--limit", "2", "--out", str(out)],
    )
    assert result.exit_code == 0, result.output
    assert "2" in result.output and "coverage" in result.output
    samples = [json.loads(line) for line in (out / "samples.jsonl").read_text().splitlines()]
    assert [(sample["path"], sample["alerts"]) for sample in samples] == [
        ("a.evtx", 1),
        ("b.evtx", 1),
    ]
    assert len((out / "alerts.jsonl").read_text().splitlines()) == 2
    assert "1/2" in (out / "summary.md").read_text(encoding="utf-8")
    assert (out / "navigator-layer.json").is_file()
    empty = CliRunner().invoke(
        cli.app,
        [
            "coverage",
            "run",
            "--rules",
            str(valid),
            "--tactic",
            "missing",
            "--out",
            str(tmp_path / "empty"),
        ],
    )
    assert empty.exit_code == 0 and "No samples match" in empty.output


def test_bench_build_and_report_without_a_model_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rule = tmp_path / "valid.yml"
    rule.write_text(RULE, encoding="utf-8")

    class Source(FakeSource):
        def is_cached(self, entry: DatasetEntry) -> bool:
            return True

    monkeypatch.setattr("rangeforge.datasets.EvtxAttackSamples", Source)
    tasks_path = tmp_path / "tasks.jsonl"
    built = CliRunner().invoke(
        cli.app,
        [
            "bench",
            "build",
            "--rules",
            str(rule),
            "--limit",
            "1",
            "--per-sample",
            "1",
            "--out",
            str(tasks_path),
        ],
    )
    assert built.exit_code == 0, built.output
    assert "Task set v2 SHA-256" in built.output
    tasks = load_tasks(tasks_path)
    assert len(tasks) == 1 and tasks[0].truth.verdict == "malicious"
    runs = tmp_path / "runs"
    runs.mkdir()
    response = TaskResponse(
        task_id=tasks[0].id,
        backend="scripted",
        model="fixture",
        answer=Answer(verdict="malicious", techniques=["T1003.001"]),
        raw_text="",
        latency_s=0.0,
    )
    (runs / "fixture.jsonl").write_bytes(orjson.dumps(response.model_dump(mode="json")) + b"\n")
    out = tmp_path / "leaderboard.md"
    report = CliRunner().invoke(
        cli.app,
        ["bench", "report", "--tasks", str(tasks_path), "--runs-dir", str(runs), "--out", str(out)],
    )
    assert report.exit_code == 0, report.output
    assert "scripted:fixture" in out.read_text(encoding="utf-8")
    assert "Task set v2 SHA-256" in out.read_text(encoding="utf-8")
    assert "written to" in report.output


def test_lab_status_uses_collector_results(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    inventory = tmp_path / "lab.yaml"
    inventory.write_text(
        "hosts:\n"
        "  win: {address: 192.0.2.1, os: windows, role: sensor}\n"
        "  lin: {address: 192.0.2.2, os: linux, role: sensor, ssh: {user: u, key_file: key}}\n"
        "  idle: {address: 192.0.2.3, os: linux, role: isolated}\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("RANGEFORGE_HOME", str(tmp_path / "home"))

    class Windows:
        def __init__(self, host: object, marks: object) -> None:
            pass

        def tail_record_ids(self) -> dict[str, int]:
            return {"Microsoft-Windows-Sysmon/Operational": 12}

    class Linux:
        def __init__(self, host: object, marks: object, inventory: object) -> None:
            pass

        def status(self) -> dict[str, str]:
            return {"enabled": "1", "rules": "4", "lost": "0"}

    monkeypatch.setattr("rangeforge.lab.collect.WindowsCollector", Windows)
    monkeypatch.setattr("rangeforge.lab.collect.AuditdCollector", Linux)
    result = CliRunner().invoke(cli.app, ["lab", "status", "--inventory", str(inventory)])
    assert result.exit_code == 0, result.output
    assert "Sysmon=12" in result.output
    assert "rules=4" in result.output
    assert "not collected" in result.output


def test_harden_drift_shows_saved_change(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RANGEFORGE_HOME", str(tmp_path / "home"))
    state = tmp_path / "home/data/state/posture"
    save_snapshot(
        Snapshot(
            host="unit",
            os="linux",
            taken_at=datetime(2024, 1, 1, tzinfo=UTC),
            posture={"setting": "off"},
        ),
        state,
    )
    save_snapshot(
        Snapshot(
            host="unit",
            os="linux",
            taken_at=datetime(2024, 1, 2, tzinfo=UTC),
            posture={"setting": "on"},
        ),
        state,
    )
    result = CliRunner().invoke(cli.app, ["harden", "drift", "unit"])
    assert result.exit_code == 0, result.output
    assert "1 changes" in result.output
    assert "setting" in result.output
    assert "off" in result.output and "on" in result.output


def test_ingest_reports_a_damaged_file_in_one_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(path: Path) -> Iterator[object]:
        raise RuntimeError("Failed to parse record number 1")
        yield

    capture = tmp_path / "damaged.evtx"
    capture.write_bytes(b"x")
    monkeypatch.setattr("rangeforge.ingest.iter_evtx", broken)
    result = CliRunner().invoke(cli.app, ["ingest", str(capture)])
    assert result.exit_code == 1
    assert "damaged.evtx: stopped after 0 events: Failed to parse record number 1" in result.output
    assert "Traceback" not in result.output
