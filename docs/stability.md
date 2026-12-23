# Stability in 1.0

This contract applies to the 1.0 series. A stable command keeps its name, listed options, exit meaning and listed JSON fields within that series. New optional fields may be added. JSON object key order and terminal formatting are not part of the contract.

## Commands and options

| Command | Stable options and arguments | Status |
|---|---|---|
| `rf --version` | `--version` | stable |
| `rf rules pull` | `--refresh`, `--latest` | stable |
| `rf rules stats` | optional rule paths | stable |
| `rf datasets list` | `--tactic`, `--technique` | stable |
| `rf datasets pull` | `--tactic`, `--limit` | stable |
| `rf coverage run` | `--rules`, `-r`, `--tactic`, `--limit`, `--out`, `--alerts`, `--no-alerts` | stable |
| `rf reproduce` | `--out` | stable |
| `rf bench build` | `--rules`, `-r`, `--benign`, `--tactic`, `--limit`, `--per-sample`, `--out` | stable |
| `rf bench report` | `--tasks`, `--runs-dir`, `--out` | stable |
| `rf ingest` | EVTX path, `--output`, `-o`, `--limit` | provisional |
| `rf lab status`, `rf lab collect` | all options | provisional; live transports were tested with fakes |
| `rf harden check`, `rf harden drift` | all options | provisional; no live lab was used for this release check |
| `rf bench run` | all options | provisional; backends have external dependencies and no model run was made for this release |

`--latest` explicitly selects the current upstream Sigma branch instead of the pinned commit. A default `rf reproduce` always selects the pin. The capture manifest fixes the dataset revision and verifies each downloaded file.

For stable commands, exit code `0` means the command completed. `rf reproduce` returns `0` only after an exact replay match. Exit code `1` means missing or corrupt input, a source error, or a replay mismatch. Exit code `2` is a command-line usage error. `rf coverage run` can finish with per-sample errors; inspect the report's error count before using a rate.

## JSON output

`rf reproduce --out DIR` writes `DIR/result.json` with `schema_version: 1`. The stable fields are:

| Object | Stable fields |
|---|---|
| root | `schema_version`, `provenance`, `counts`, `samples` |
| `provenance` | `rangeforge_version`, `sigma_commit`, `dataset_commit`, `attack_version` |
| `counts` | `rules_loaded`, `rules_failed`, `correlations_loaded`, `samples`, `labelled`, `events`, `alerts`, `detected_any`, `detected_labelled`, `detected_labelled_unmapped`, `errors`, `chance_permutations`, `chance_seed`, `chance_mean`, `chance_low`, `chance_high` |
| each `samples` item | `path`, `dataset`, `tactic`, `labels`, `events`, `alerts`, `rules_fired`, `techniques_fired`, `error` |

`rf bench build --out tasks.jsonl` writes `tasks.manifest.json` with `schema_version: 1`. Its stable fields are `schema_version`, `task_set_version`, `task_count`, `content_sha256`, `rangeforge_version`, `sigma_commit`, `dataset_commit` and `attack_version`. The hash covers the JSONL bytes, including newline separators. `rf bench report` prints the version and hash when this sidecar is present. Legacy task files without a manifest remain readable.

The Navigator layer follows its external format. Alert, event, task, response, bookmark and posture JSON records are provisional. Timing and display fields in Markdown and terminal output are provisional.
