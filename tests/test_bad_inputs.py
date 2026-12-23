import hashlib
import json
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from rangeforge import cli
from rangeforge.coverage import replay_dataset, summarize
from rangeforge.datasets.catalog import DatasetEntry, DatasetSource
from rangeforge.datasets.evtx_attack_samples import EvtxAttackSamples
from rangeforge.detect import DetectionEngine
from rangeforge.ingest.auditd import iter_audit_lines
from rangeforge.ingest.evtx import iter_evtx, iter_evtx_records
from rangeforge.schema.events import EventClass, Metadata, NormalizedEvent
from tests.test_auditd import RAW
from tests.test_coverage import RULE, FakeSource


def test_truncated_evtx_record_is_error_and_next_capture_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cut = tmp_path / "cut.evtx"
    cut.write_bytes(b"ElfFile\x00" + bytes(0x11000 - 8))

    class Parser:
        def __init__(self, path: str) -> None:
            assert path == str(cut)

        def records_json(self) -> Iterator[dict[str, str]]:
            yield {"data": '{"Event": '}

    monkeypatch.setattr("rangeforge.ingest.evtx.PyEvtxParser", Parser)

    class Source(DatasetSource):
        name = "broken"

        def entries(self) -> list[DatasetEntry]:
            return [
                DatasetEntry(dataset=self.name, path=name, url="x", techniques=("T1003",))
                for name in ("cut.evtx", "good.evtx")
            ]

        def replay(self, entry: DatasetEntry) -> Iterator[NormalizedEvent]:
            if entry.path == "cut.evtx":
                yield from iter_evtx(cut)
            else:
                yield NormalizedEvent(
                    time=datetime(2024, 1, 1, tzinfo=UTC),
                    class_uid=EventClass.PROCESS_ACTIVITY,
                    metadata=Metadata(product="test", uid="1"),
                    native={"Image": "C:\\good.exe"},
                )

    result = replay_dataset(Source(cache=tmp_path), DetectionEngine())
    assert result.samples[0].events == 0
    assert result.samples[0].error and "cut.evtx" in result.samples[0].error
    assert result.samples[1].events == 1
    assert result.samples[1].error is None
    summary = summarize(result)
    assert summary.errors == 1
    assert summary.labelled == 1
    assert [sample.path for sample in summary.missed] == ["good.evtx"]


def test_evtx_partial_chunk_is_not_an_empty_capture(tmp_path: Path) -> None:
    path = tmp_path / "cut.evtx"
    path.write_bytes(b"ElfFile\x00" + bytes(4096 + 100 - 8))
    with pytest.raises(ValueError, match="truncated EVTX"):
        list(iter_evtx_records(path))


def test_broken_auditd_line_is_reported() -> None:
    lines = [RAW.splitlines()[0], "----", "type=SYSCALL msg=audit(broken): pid=1"]
    with pytest.raises(ValueError, match="audit line 3"):
        list(iter_audit_lines(lines))


def test_bad_auditd_host_does_not_abort_other_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    inventory = tmp_path / "lab.yaml"
    inventory.write_text(
        "hosts:\n"
        "  bad: {address: 192.0.2.1, os: linux, role: sensor}\n"
        "  good: {address: 192.0.2.2, os: linux, role: sensor}\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("RANGEFORGE_HOME", str(tmp_path / "home"))

    class Collector:
        skipped = ()

        def __init__(self, host: object, bookmarks: object, inventory: object) -> None:
            self.name = host.name

        def collect(self) -> Iterator[NormalizedEvent]:
            lines = [RAW.splitlines()[0]]
            if self.name == "bad":
                lines.append("type=SYSCALL msg=audit(broken): pid=1")
            yield from iter_audit_lines(lines, hostname=self.name)

    monkeypatch.setattr("rangeforge.lab.collect.AuditdCollector", Collector)
    out = tmp_path / "events"
    result = CliRunner().invoke(
        cli.app, ["lab", "collect", "--inventory", str(inventory), "--out", str(out)]
    )
    assert result.exit_code == 1
    assert "invalid audit line 2" in result.output
    assert "good: 1 new events" in result.output
    assert not (out / "bad.jsonl").read_bytes()
    assert len((out / "good.jsonl").read_text(encoding="utf-8").splitlines()) == 1


def test_reproduce_records_interrupted_download_and_runs_next_capture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Source(DatasetSource):
        name = "interrupted"

        def entries(self) -> list[DatasetEntry]:
            return [
                DatasetEntry(dataset=self.name, path=name, url="x")
                for name in ("cut.evtx", "good.evtx")
            ]

        def fetch_all(self, entries: list[DatasetEntry] | None = None) -> list[Path]:
            raise httpx.ReadError("interrupted download")

        def replay(self, entry: DatasetEntry) -> Iterator[NormalizedEvent]:
            if entry.path == "cut.evtx":
                raise httpx.ReadError("interrupted download")
            yield NormalizedEvent(
                time=datetime(2024, 1, 1, tzinfo=UTC),
                class_uid=EventClass.PROCESS_ACTIVITY,
                metadata=Metadata(product="test", uid="1"),
                native={"Image": "C:\\good.exe"},
            )

    monkeypatch.setattr("rangeforge.datasets.EvtxAttackSamples", Source)
    monkeypatch.setattr(cli, "rules_pull", lambda refresh, latest: None)
    monkeypatch.setattr(cli, "_load_engine", lambda paths: DetectionEngine())
    monkeypatch.setattr("rangeforge.reproduce.load_expected", lambda: {"samples": []})
    out = tmp_path / "reproduce"
    result = CliRunner().invoke(cli.app, ["reproduce", "--out", str(out)])
    assert result.exit_code == 1
    assert "$.samples.length" in result.output
    samples = [json.loads(line) for line in (out / "samples.jsonl").read_text().splitlines()]
    assert "ReadError: interrupted download" in samples[0]["error"]
    assert samples[1]["events"] == 1 and samples[1]["error"] is None


def test_invalid_rule_is_counted_while_valid_rule_still_fires(tmp_path: Path) -> None:
    (tmp_path / "valid.yml").write_text(RULE, encoding="utf-8")
    (tmp_path / "broken.yml").write_text("title: [not valid\n", encoding="utf-8")
    engine = DetectionEngine()
    engine.load_paths([tmp_path])
    assert engine.stats.rules_loaded == 1
    assert engine.stats.rules_failed == 1
    assert "broken.yml" in next(iter(engine.stats.failures))
    source = FakeSource()
    result = replay_dataset(source, engine, entries=source.entries()[:1])
    assert result.samples[0].alerts == 1
    assert summarize(result).rules_failed == 1


def test_interrupted_download_removes_partial_file(tmp_path: Path) -> None:
    data = b"complete capture"
    entry = DatasetEntry(
        dataset="evtx-attack-samples",
        path="Execution/cut.evtx",
        url="https://example.invalid/cut.evtx",
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
    )

    class BrokenStream(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            yield b"first chunk"
            raise httpx.ReadError("connection lost")

        def close(self) -> None:
            pass

    transport = httpx.MockTransport(lambda request: httpx.Response(200, stream=BrokenStream()))
    with httpx.Client(transport=transport) as client, pytest.raises(httpx.ReadError):
        EvtxAttackSamples(cache=tmp_path).fetch(entry, client=client)
    target = entry.local_path(tmp_path)
    assert not target.exists()
    assert not target.with_suffix(".evtx.part").exists()
