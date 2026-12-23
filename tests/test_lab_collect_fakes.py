import copy
from pathlib import Path

import orjson
import pytest

from rangeforge.lab.collect import (
    SELF_MARKER,
    AuditdCollector,
    Bookmarks,
    WindowsCollector,
    read_jsonl,
    write_jsonl,
)
from rangeforge.lab.inventory import Host, SshAuth, WinRmAuth
from rangeforge.lab.transport import RunResult
from tests.test_auditd import RAW
from tests.test_windows_normalize import SYSMON_1


def test_windows_collector_pages_and_drops_self_noise(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    channel = "Microsoft-Windows-Sysmon/Operational"
    host = Host(
        name="win",
        address="192.0.2.1",
        os="windows",
        channels=(channel,),
        winrm=WinRmAuth(credential_file=tmp_path / "credential"),
    )
    ordinary = copy.deepcopy(SYSMON_1)
    self_noise = copy.deepcopy(SYSMON_1)
    self_noise["Event"]["System"]["EventRecordID"] = 43
    self_noise["Event"]["EventData"] = {"ScriptBlockText": f"code {SELF_MARKER}"}
    batches = [
        RunResult(
            0, orjson.dumps(ordinary).decode() + "\n" + orjson.dumps(self_noise).decode(), ""
        ),
        RunResult(0, "", ""),
        RunResult(0, '{"c":"Security","n":43}\n', ""),
    ]
    scripts = []

    class Transport:
        def run_ps(self, script: str) -> RunResult:
            scripts.append(script)
            return batches.pop(0)

    monkeypatch.setattr("rangeforge.lab.collect.WinRmTransport", lambda host: Transport())
    marks = Bookmarks()
    collector = WindowsCollector(host, marks, batch=2)
    events = list(collector.collect())
    assert len(events) == 1 and events[0].process.pid == 1234
    assert marks.windows["win"][channel] == 43
    assert "$since = 0" in scripts[0] and "$since = 43" in scripts[1]
    assert collector.tail_record_ids() == {"Security": 43}


def test_windows_collector_reports_broken_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    host = Host(
        name="win",
        address="192.0.2.1",
        os="windows",
        channels=("Security",),
        winrm=WinRmAuth(credential_file=tmp_path / "credential"),
    )

    class Transport:
        def run_ps(self, script: str) -> RunResult:
            return RunResult(0, "{", "")

    monkeypatch.setattr("rangeforge.lab.collect.WinRmTransport", lambda host: Transport())
    with pytest.raises(ValueError, match="invalid JSON line 1"):
        list(WindowsCollector(host, Bookmarks()).collect())


def test_auditd_collector_uses_bookmark_and_status_with_fake_transport(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    host = Host(
        name="lin",
        address="192.0.2.2",
        os="linux",
        ssh=SshAuth(user="u", key_file=tmp_path / "key"),
    )
    commands = []

    class Transport:
        def run(self, command: str, *, sudo: bool = False) -> RunResult:
            commands.append((command, sudo))
            if command.startswith("env TZ=UTC"):
                return RunResult(0, RAW, "")
            if command == "auditctl -s":
                return RunResult(0, "enabled 1\nlost 0\n", "")
            return RunResult(0, "4\n", "")

    monkeypatch.setattr("rangeforge.lab.collect.SshTransport", lambda host, jump=None: Transport())
    marks = Bookmarks()
    collector = AuditdCollector(host, marks)
    events = list(collector.collect())
    assert len(events) == 3
    assert marks.linux["lin"] == "1793170343.000:3776"
    assert list(collector.collect()) == []
    assert "-ts today" in commands[0][0]
    assert "-ts 10/28/26" in commands[1][0]
    assert collector.status() == {"enabled": "1", "lost": "0", "rules": "4"}


def test_jsonl_roundtrip_and_bookmarks(tmp_path: Path) -> None:
    from rangeforge.ingest.auditd import iter_audit_lines

    event = next(iter_audit_lines([RAW.splitlines()[0]]))
    path = tmp_path / "events.jsonl"
    assert write_jsonl(iter([event]), path) == 1
    restored = list(read_jsonl(path))
    assert len(restored) == 1 and restored[0].metadata.uid == event.metadata.uid
    marks = Bookmarks(linux={"lin": event.metadata.uid or ""})
    state = tmp_path / "bookmarks.json"
    marks.save(state)
    assert Bookmarks.load(state) == marks
