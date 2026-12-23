import hashlib
import re
import subprocess
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from typer.testing import CliRunner

from rangeforge import cli
from rangeforge.coverage import ReplayResult, build_layer, summarize, to_markdown
from rangeforge.datasets.catalog import DatasetEntry
from rangeforge.datasets.evtx_attack_samples import EvtxAttackSamples
from rangeforge.harden import Snapshot
from rangeforge.source_pins import DATASET_COMMIT, SIGMA_COMMIT


def test_manifest_is_pinned_and_offline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def no_http(*args: object, **kwargs: object) -> None:
        raise AssertionError("dataset listing requested the network")

    monkeypatch.setattr(httpx, "Client", no_http)
    entries = EvtxAttackSamples(cache=tmp_path).entries()
    assert len(entries) == 270
    assert len({entry.path for entry in entries}) == len(entries)
    assert all("/4ceed2f4706daf601c212a8f91c113dd85349a2c/" in entry.url for entry in entries)
    assert all(
        entry.size is not None and re.fullmatch(r"[0-9a-f]{64}", entry.sha256) for entry in entries
    )


def test_fetch_rejects_wrong_hash(tmp_path: Path) -> None:
    expected = b"published release bytes"
    entry = DatasetEntry(
        dataset="evtx-attack-samples",
        path="Execution/example.evtx",
        url="https://example.invalid/example.evtx",
        size=len(expected),
        sha256=hashlib.sha256(expected).hexdigest(),
    )
    source = EvtxAttackSamples(cache=tmp_path)
    transport = httpx.MockTransport(lambda request: httpx.Response(200, content=b"wrong bytes"))
    with httpx.Client(transport=transport) as client, pytest.raises(ValueError, match="SHA-256"):
        source.fetch(entry, client=client)
    assert not entry.local_path(tmp_path).exists()
    assert not entry.local_path(tmp_path).with_suffix(".evtx.part").exists()


def test_rules_pull_pins_commit_unless_latest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    upstream = tmp_path / "upstream"
    subprocess.run(["git", "init", "-q", "-b", "main", str(upstream)], check=True)

    def git(*args: str) -> str:
        return subprocess.check_output(["git", "-C", str(upstream), *args], text=True).strip()

    git("config", "user.name", "Adil Alperen Ciftci")
    git("config", "user.email", "134228585+adilalperenciftci@users.noreply.github.com")
    rule = upstream / "rules" / "windows" / "one.yml"
    rule.parent.mkdir(parents=True)
    rule.write_text("title: pinned\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-qm", "Add first rule")
    pinned = git("rev-parse", "HEAD")
    rule.write_text("title: latest\n", encoding="utf-8")
    git("commit", "-qam", "Change rule")
    latest = git("rev-parse", "HEAD")

    checkout = tmp_path / "sigma"
    monkeypatch.setattr(cli, "SIGMA_CACHE", checkout)
    monkeypatch.setattr(cli, "SIGMA_COMMIT", pinned, raising=False)
    monkeypatch.setattr(cli, "SIGMA_REPO", upstream.as_uri(), raising=False)
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", f"url.{upstream.as_uri()}.insteadOf")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "https://github.com/SigmaHQ/sigma")

    runner = CliRunner()
    result = runner.invoke(cli.app, ["rules", "pull"])
    assert result.exit_code == 0, result.output
    assert (
        subprocess.check_output(
            ["git", "-C", str(checkout), "rev-parse", "HEAD"], text=True
        ).strip()
        == pinned
    )

    result = runner.invoke(cli.app, ["rules", "pull", "--latest"])
    assert result.exit_code == 0, result.output
    assert (
        subprocess.check_output(
            ["git", "-C", str(checkout), "rev-parse", "HEAD"], text=True
        ).strip()
        == latest
    )

    result = runner.invoke(cli.app, ["rules", "pull"])
    assert result.exit_code == 0, result.output
    assert (
        subprocess.check_output(
            ["git", "-C", str(checkout), "rev-parse", "HEAD"], text=True
        ).strip()
        == pinned
    )
    (checkout / "rules" / "windows" / "one.yml").write_text("title: dirty\n", encoding="utf-8")
    result = runner.invoke(cli.app, ["rules", "pull"])
    assert result.exit_code == 1
    assert "local changes" in result.output


def test_posture_report_names_only_the_release(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    host = SimpleNamespace(name="unit", os="windows", role="sensor")
    inventory = SimpleNamespace(hosts={"unit": host})
    snapshot = Snapshot(host="unit", os="windows", posture={})
    monkeypatch.setattr("rangeforge.lab.load_inventory", lambda path: inventory)
    monkeypatch.setattr("rangeforge.harden.collect_posture", lambda host, inventory: snapshot)

    report = tmp_path / "posture.md"
    inventory_path = tmp_path / "lab.yaml"
    inventory_path.write_text("hosts: {}\n", encoding="utf-8")
    result = CliRunner().invoke(
        cli.app,
        ["harden", "check", "--inventory", str(inventory_path), "--no-save", "--out", str(report)],
    )
    assert result.exit_code == 0, result.output
    text = report.read_text(encoding="utf-8")
    assert f"RangeForge {cli.__version__}" in text
    assert SIGMA_COMMIT not in text and DATASET_COMMIT not in text


def test_reports_name_the_rules_that_were_loaded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checkout = tmp_path / "sigma"
    monkeypatch.setattr(cli, "SIGMA_CACHE", checkout)
    assert cli._rules_version([tmp_path]) == "custom rules"
    assert cli._rules_version(None) == "unknown commit"

    subprocess.run(["git", "init", "-q", str(checkout)], check=True)
    rule = checkout / "one.yml"
    rule.write_text("title: other\n", encoding="utf-8")
    git = ["git", "-C", str(checkout), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    subprocess.run([*git, "add", "."], check=True)
    subprocess.run([*git, "commit", "-qm", "Add rule"], check=True)
    head = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
    assert cli._rules_version(None) == head
    rule.write_text("title: edited\n", encoding="utf-8")
    assert cli._rules_version(None) == f"{head} with local changes"

    summary = summarize(ReplayResult(rules_loaded=1, rules_failed=0, samples=(), seconds=0.0))
    assert f"SigmaHQ {SIGMA_COMMIT}" in to_markdown(summary)
    custom = to_markdown(summary, rules="custom rules")
    assert "custom rules" in custom and SIGMA_COMMIT not in custom
    layer = build_layer(summary, sigma_commit="custom rules")
    assert {"name": "sigma_commit", "value": "custom rules"} in layer["metadata"]


def test_fetch_rechecks_cached_sha(tmp_path: Path) -> None:
    expected = b"verified capture"
    entry = DatasetEntry(
        dataset="evtx-attack-samples",
        path="Execution/example.evtx",
        url="https://example.invalid/example.evtx",
        size=len(expected),
        sha256=hashlib.sha256(expected).hexdigest(),
    )
    target = entry.local_path(tmp_path)
    target.parent.mkdir(parents=True)
    target.write_bytes(b"x" * len(expected))
    requested = []

    def respond(request: httpx.Request) -> httpx.Response:
        requested.append(request.url)
        return httpx.Response(200, content=expected)

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        assert EvtxAttackSamples(cache=tmp_path).fetch(entry, client=client) == target
    assert target.read_bytes() == expected
    assert requested == [httpx.URL(entry.url)]
