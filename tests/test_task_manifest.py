import hashlib
import json
from pathlib import Path

import pytest
from sigma.rule import SigmaRule

from rangeforge.bench import build_tasks, load_tasks, save_tasks
from rangeforge.detect import DetectionEngine
from tests.test_coverage import RULE, FakeSource


def test_new_task_set_is_versioned_hashed_and_checked_on_load(tmp_path: Path) -> None:
    engine = DetectionEngine()
    engine.add_sigma(SigmaRule.from_yaml(RULE))
    tasks = build_tasks(FakeSource(), engine)
    path = tmp_path / "tasks.jsonl"
    assert save_tasks(tasks, path) == 1

    manifest = json.loads((tmp_path / "tasks.manifest.json").read_text(encoding="utf-8"))
    assert manifest["schema_version"] == 1
    assert manifest["task_set_version"] == 2
    assert manifest["task_count"] == 1
    assert manifest["content_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert load_tasks(path) == tasks

    path.write_bytes(path.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="task set hash mismatch"):
        load_tasks(path)


def test_legacy_task_file_remains_readable(tmp_path: Path) -> None:
    engine = DetectionEngine()
    engine.add_sigma(SigmaRule.from_yaml(RULE))
    tasks = build_tasks(FakeSource(), engine)
    path = tmp_path / "legacy.jsonl"
    path.write_text("\n".join(task.model_dump_json() for task in tasks) + "\n", encoding="utf-8")
    assert load_tasks(path) == tasks
