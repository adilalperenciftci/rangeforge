"""Freeze score-only v1 inputs and compare original with mapped scoring."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import types
from dataclasses import asdict
from pathlib import Path
from typing import Any

from rangeforge import __version__
from rangeforge.bench.runner import load_responses
from rangeforge.bench.score import score_responses
from rangeforge.bench.tasks import load_tasks
from rangeforge.coverage.replay import technique_hit
from rangeforge.source_pins import ATTACK_VERSION, DATASET_COMMIT, SIGMA_COMMIT, report_provenance

OLD_COMMIT = "4e2214e4fa94cc2123ac942d403da2b9c77d1241"
REPO = Path(__file__).resolve().parents[1]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def freeze(source: Path, dest: Path) -> None:
    tasks_path = source / "bench" / "tasks.jsonl"
    tasks = load_tasks(tasks_path)
    ids = {task.id for task in tasks}
    published = (source / "docs" / "results" / "leaderboard.md").read_text(encoding="utf-8")
    frozen: dict[str, Any] = {
        "schema_version": 1,
        "task_set_version": 1,
        "task_content_sha256": sha256(tasks_path),
        "source_commit": subprocess.check_output(
            ["git", "-C", str(source), "rev-parse", "HEAD"], text=True
        ).strip(),
        "tasks": [
            {
                "id": task.id,
                "verdict": task.truth.verdict,
                "techniques": list(task.truth.techniques),
                "tactic": task.truth.tactic,
            }
            for task in tasks
        ],
        "response_sets": [],
    }
    for path in sorted((source / "runs" / "bench").glob("*.jsonl")):
        all_rows = [
            json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line
        ]
        responses = load_responses(path)
        matched = [response for task_id, response in sorted(responses.items()) if task_id in ids]
        if not matched:
            continue
        model_name = f"{matched[0].backend}:{matched[0].model}"
        dates = sorted(row["at"][:10] for row in all_rows if row.get("at"))
        frozen["response_sets"].append(
            {
                "file": path.name,
                "source_sha256": sha256(path),
                "raw_rows": len(all_rows),
                "first_date": dates[0] if dates else None,
                "last_date": dates[-1] if dates else None,
                "published_v1": f"| {model_name} |" in published,
                "responses": [
                    {
                        "task_id": response.task_id,
                        "backend": response.backend,
                        "model": response.model,
                        "answer": (
                            {
                                "verdict": response.answer.verdict,
                                "confidence": response.answer.confidence,
                                "techniques": response.answer.techniques,
                                "tactic": response.answer.tactic,
                            }
                            if response.answer
                            else None
                        ),
                        "refused": response.refused,
                        "error": bool(response.error),
                        "latency_s": response.latency_s,
                        "input_tokens": response.input_tokens,
                        "output_tokens": response.output_tokens,
                        "cost_usd": response.cost_usd,
                    }
                    for response in matched
                ],
            }
        )
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(frozen, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def original_scorer() -> Any:
    source = subprocess.check_output(
        ["git", "-C", str(REPO), "show", f"{OLD_COMMIT}:src/rangeforge/bench/score.py"],
        text=True,
    )
    module = types.ModuleType("rangeforge_original_score")
    sys.modules[module.__name__] = module
    exec(compile(source, "score.py", "exec"), module.__dict__)  # noqa: S102 - fixed local revision
    module.technique_hit = lambda label, fired: technique_hit(label, fired, map_revoked=False)
    return module.score_responses


def score_fields(score: Any) -> dict[str, Any]:
    out = asdict(score)
    out.update(
        verdict_accuracy=score.verdict_accuracy,
        f1=score.f1,
        benign_accuracy=score.benign_accuracy,
        technique_exact_rate=score.technique_exact_rate,
        technique_family_rate=score.technique_family_rate,
        tactic_rate=score.tactic_rate,
        refusal_rate=score.refusal_rate,
        mean_latency=score.mean_latency,
        mean_cost=score.mean_cost,
    )
    return out


def rebuild(frozen_path: Path, result_path: Path, markdown_path: Path) -> None:
    frozen = json.loads(frozen_path.read_text(encoding="utf-8"))
    assert frozen["schema_version"] == 1 and frozen["task_set_version"] == 1
    tasks = [
        types.SimpleNamespace(
            id=task["id"],
            truth=types.SimpleNamespace(
                verdict=task["verdict"],
                techniques=task["techniques"],
                tactic=task["tactic"],
            ),
        )
        for task in frozen["tasks"]
    ]
    old_score = original_scorer()
    results = []
    for response_set in frozen["response_sets"]:
        responses = {
            response["task_id"]: types.SimpleNamespace(
                **{
                    **response,
                    "answer": (
                        types.SimpleNamespace(**response["answer"])
                        if response["answer"] is not None
                        else None
                    ),
                }
            )
            for response in response_set["responses"]
        }
        before = old_score(tasks, responses)
        after = score_responses(tasks, responses)
        assert before is not None and after is not None
        results.append(
            {
                "file": response_set["file"],
                "source_sha256": response_set["source_sha256"],
                "raw_rows": response_set["raw_rows"],
                "first_date": response_set["first_date"],
                "last_date": response_set["last_date"],
                "published_v1": response_set["published_v1"],
                "matched_tasks": len(responses),
                "original": score_fields(before),
                "mapped": score_fields(after),
            }
        )
    report = {
        "schema_version": 1,
        "scorer_provenance": {
            "rangeforge_version": __version__,
            "sigma_commit": SIGMA_COMMIT,
            "dataset_commit": DATASET_COMMIT,
            "attack_version": ATTACK_VERSION,
        },
        "task_set_version": frozen["task_set_version"],
        "task_content_sha256": frozen["task_content_sha256"],
        "frozen_input_sha256": sha256(frozen_path),
        "source_commit": frozen["source_commit"],
        "tasks": len(tasks),
        "malicious_tasks": sum(task.truth.verdict == "malicious" for task in tasks),
        "benign_tasks": sum(task.truth.verdict == "benign" for task in tasks),
        "response_sets": results,
    }
    result_path.parent.mkdir(parents=True, exist_ok=True)
    result_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    markdown_path.parent.mkdir(parents=True, exist_ok=True)
    markdown_path.write_text(to_markdown(report), encoding="utf-8")
    print(f"Rescored {len(results)} saved response sets for {len(tasks)} v1 tasks")


def to_markdown(report: dict[str, Any]) -> str:
    def rate_pair(old: dict[str, Any], new: dict[str, Any], field: str) -> str:
        return f"{old[field]:.0%} / {new[field]:.0%}"

    lines = [
        "# Rescored v1 benchmark responses",
        "",
        "Current scorer: "
        + report_provenance()
        + ". Historical v1 source commits were not recorded.",
        "",
        f"Task set v{report['task_set_version']} SHA-256 `{report['task_content_sha256']}`: "
        f"{report['tasks']} tasks ({report['malicious_tasks']} malicious, "
        f"{report['benign_tasks']} benign).",
        "",
        "The v1 malicious tasks were selected before ATT&CK mapping existed. "
        "These rows score saved responses; no models were run.",
        "",
        "| source | model | date | tasks | verdict old/new | exact technique old/new | "
        "family old/new | tactic old/new |",
        "|---|---|---|---:|---:|---:|---:|---:|",
    ]
    for row in sorted(
        report["response_sets"], key=lambda item: (not item["published_v1"], item["file"])
    ):
        old, new = row["original"], row["mapped"]
        source = "published v1" if row["published_v1"] else "later saved response"
        model = f"{new['backend']}:{new['model']}"
        lines.append(
            f"| {source} | {model} | {row['first_date']} | {new['tasks']} | "
            f"{rate_pair(old, new, 'verdict_accuracy')} | "
            f"{rate_pair(old, new, 'technique_exact_rate')} | "
            f"{rate_pair(old, new, 'technique_family_rate')} | "
            f"{rate_pair(old, new, 'tactic_rate')} |"
        )
    lines += [
        "",
        "The original score uses the scoring code at commit " + OLD_COMMIT + ". "
        "The mapped score uses the current scorer. Both use the same frozen task "
        "truth and saved answers. The task population is unchanged.",
        "",
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--freeze-from", type=Path)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--result", type=Path, required=True)
    parser.add_argument("--markdown", type=Path, required=True)
    args = parser.parse_args()
    if args.freeze_from:
        freeze(args.freeze_from, args.input)
    rebuild(args.input, args.result, args.markdown)
