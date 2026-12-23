import os
from pathlib import Path

from rangeforge.datasets import EvtxAttackSamples
from rangeforge.paths import (
    data_dir,
    home_dir,
    own_rules_dir,
    posture_dir,
    resources_dir,
    runs_dir,
)


def test_home_override_and_legacy_repository(tmp_path: Path, monkeypatch) -> None:
    repo = tmp_path / "repo"
    (repo / "src/rangeforge").mkdir(parents=True)
    (repo / "data").mkdir()
    monkeypatch.chdir(repo)
    monkeypatch.delenv("RANGEFORGE_HOME", raising=False)
    assert home_dir() == repo
    assert data_dir() == repo / "data"
    override = tmp_path / "override"
    monkeypatch.setenv("RANGEFORGE_HOME", str(override))
    assert home_dir() == override
    assert runs_dir() == override / "runs"
    assert EvtxAttackSamples().cache == override / "data" / "raw"


def test_home_uses_platform_user_data(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("RANGEFORGE_HOME", raising=False)
    if os.name == "nt":
        monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
        assert home_dir() == tmp_path / "local" / "RangeForge"
    else:
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
        assert home_dir() == tmp_path / "xdg" / "rangeforge"
    assert resources_dir().name == "resources"


def test_fresh_source_checkout_uses_its_rules(tmp_path: Path, monkeypatch) -> None:
    repo = tmp_path / "repo"
    (repo / "src/rangeforge").mkdir(parents=True)
    (repo / "rules").mkdir()
    monkeypatch.chdir(repo)
    assert own_rules_dir() == repo / "rules"


def test_editable_install_finds_its_files_from_another_folder(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    root = Path(__file__).resolve().parents[1]
    assert own_rules_dir() == root / "rules"
    assert posture_dir() == root / "infra" / "posture"
