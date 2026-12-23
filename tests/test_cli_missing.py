import json
from pathlib import Path

from typer.testing import CliRunner

from rangeforge import cli
from rangeforge.datasets import EvtxAttackSamples


def test_missing_rules_gives_fix_command(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(cli, "DEFAULT_RULE_DIRS", (tmp_path / "missing",))
    result = CliRunner().invoke(cli.app, ["rules", "stats"])
    assert result.exit_code == 1
    assert "rf rules pull" in result.output
    assert "Traceback" not in result.output
    assert len(result.output.strip().splitlines()) == 1


def test_missing_tasks_gives_fix_command(tmp_path: Path) -> None:
    result = CliRunner().invoke(
        cli.app, ["bench", "report", "--tasks", str(tmp_path / "missing.jsonl")]
    )
    assert result.exit_code == 1
    assert "rf bench build" in result.output
    assert "Traceback" not in result.output
    assert len(result.output.strip().splitlines()) == 1


def test_corrupt_task_set_gives_fix_command(tmp_path: Path) -> None:
    tasks = tmp_path / "tasks.jsonl"
    tasks.write_text("{}\n", encoding="utf-8")
    (tmp_path / "tasks.manifest.json").write_text(
        json.dumps({"schema_version": 1, "task_set_version": 2, "content_sha256": "bad"}),
        encoding="utf-8",
    )
    runs = tmp_path / "runs"
    runs.mkdir()
    (runs / "response.jsonl").write_text("{}\n", encoding="utf-8")
    for args in (
        ["bench", "run", "--backend", "scripted", "--tasks", str(tasks)],
        ["bench", "report", "--tasks", str(tasks), "--runs-dir", str(runs)],
    ):
        result = CliRunner().invoke(cli.app, args)
        assert result.exit_code == 1
        assert "Task set invalid" in result.output
        assert "rf bench build" in result.output
        assert "Traceback" not in result.output
        assert len(result.output.strip().splitlines()) == 1


def test_missing_lab_inventory_gives_fix_command(tmp_path: Path) -> None:
    result = CliRunner().invoke(
        cli.app, ["harden", "check", "--inventory", str(tmp_path / "missing.yaml")]
    )
    assert result.exit_code == 1
    assert "lab.example.yaml" in result.output
    assert "Traceback" not in result.output
    assert len(result.output.strip().splitlines()) == 1


def test_no_benchmark_responses_says_so(tmp_path: Path) -> None:
    tasks = tmp_path / "tasks.jsonl"
    tasks.write_text("")
    result = CliRunner().invoke(
        cli.app,
        ["bench", "report", "--tasks", str(tasks), "--runs-dir", str(tmp_path / "runs")],
    )
    assert result.exit_code == 0
    assert "No benchmark responses" in result.output


def test_missing_capture_gives_pull_command(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(cli, "_load_engine", lambda paths: None)
    monkeypatch.setattr(EvtxAttackSamples, "is_cached", lambda self, entry: False)
    out = tmp_path / "coverage"
    result = CliRunner().invoke(cli.app, ["coverage", "run", "--limit", "1", "--out", str(out)])
    assert result.exit_code == 1
    assert "rf datasets pull" in result.output
    assert "Traceback" not in result.output
    assert not out.exists()


def test_empty_inventory_says_no_hosts(tmp_path: Path) -> None:
    inventory = tmp_path / "lab.yaml"
    inventory.write_text("hosts: {}\n", encoding="utf-8")
    result = CliRunner().invoke(cli.app, ["harden", "check", "--inventory", str(inventory)])
    assert result.exit_code == 0
    assert "No sensor hosts to check" in result.output
