# RangeForge

RangeForge reads Windows EVTX and Linux auditd telemetry, evaluates Sigma rules, and measures rule coverage against labelled captures. It also builds alert triage tasks, scores saved responses, collects lab telemetry and records read-only hardening posture. It does not generate attack traffic.

## Pinned replay

`rf reproduce` fetches the pinned SigmaHQ rules and EVTX-ATTACK-SAMPLES captures, verifies each capture against a packaged size and SHA-256 manifest, and compares every replay result with packaged expected results. It returns a nonzero exit code for a mismatch. Captures and rules retain their upstream licenses and are fetched at run time.

| Source | Pinned revision |
|---|---|
| RangeForge | 1.0.0 |
| SigmaHQ | `7e5653f48a85fd2e12f79f2ead7451776e49dce0` |
| EVTX-ATTACK-SAMPLES | `4ceed2f4706daf601c212a8f91c113dd85349a2c` |
| ATT&CK | 20.1 |

The expected replay contains these results:

| Measure | Pinned result |
|---|---:|
| Windows Sigma rules compiled | 2,429 |
| Captures | 270 |
| Events | 36,564 |
| Alerts | 1,026 |
| Captures with any alert | 202/270 (75%; Wilson 95% CI 69%-80%) |
| Captures with the labelled technique, original IDs | 103/270 (38%; Wilson 95% CI 33%-44%) |
| Captures with the labelled technique, mapped IDs | 107/270 (40%; Wilson 95% CI 34%-46%) |

A fixed-seed shuffle of the capture labels gives a mean of 15.765 right-technique hits across 2,000 permutations; the central 95% of shuffles is 9-23. This is a reference for label alignment, not an estimate of detection on unseen attacks. The full [coverage table](docs/results/coverage-summary.md) and [Navigator layer](docs/results/navigator-layer.json) carry the same source pins.

## Demos

These GIFs were rendered from local command output with [the repository renderer](tools/make_demo_gifs.py). Install the `demo` extra to re-render them. The live lab and benchmark demos are omitted because this release check did not collect lab telemetry or run a model.

| Rules at the pinned revision | Coverage on labelled captures |
|---|---|
| ![rules stats](docs/demo/rules-stats.gif) | ![coverage](docs/demo/coverage.gif) |

## Install and run

Create a Python 3.13 environment with uv, then install this checkout:

```bash
uv venv --python 3.13 .venv
source .venv/bin/activate
uv pip install -e ".[dev]"
rf reproduce
```

On Windows PowerShell, activate with `.\.venv\Scripts\Activate.ps1`. A wheel can also be installed and run outside the checkout. Data and results go to the user data directory, or to `RANGEFORGE_HOME` when set. The source checkout's existing `data/` cache remains usable.

```bash
rf rules pull
rf rules stats
rf datasets list --tactic credential-access
rf datasets pull
rf coverage run
```

`rf rules pull --latest` opts out of the Sigma pin. The normal path uses the pinned commit. `rf coverage run` writes a Markdown summary, per-capture JSONL and a Navigator layer. It reports malformed or unreadable captures as errors and excludes them from detection denominators.

For live collection or posture checks, copy [lab.example.yaml](lab.example.yaml) to a local `lab.yaml` and set host details. The example uses documentation addresses. Install the `lab` extra for SSH and WinRM transport dependencies. The [storage guide](docs/storage.md) describes local paths and packaged posture scripts.

## Benchmark

`rf bench build` creates tasks and a sidecar manifest with a task-set version and SHA-256 content hash. `rf bench report` scores saved responses against that task set. The [historical v1 leaderboard](docs/results/leaderboard.md) and [saved-response rescore](docs/results/v1-rescore.md) have their own provenance. Its malicious tasks were selected before ATT&CK ID mapping. The pinned v2 task set has no new model results.

The [benchmark method](docs/benchmark.md) explains task selection and scoring. No model call is needed for coverage or reproduction.

## Limits

These captures are old, public and known to rule authors. Their technique labels include curated assignments, and a tagged alert does not prove an attack was detected in an operational setting. The shuffled-label reference does not measure performance on new threats. The historical benchmark uses a different task population from the pinned task build. Live transports and model backends were tested with local fake I/O for this release; no live lab or model run was part of the release check.

The [stability contract](docs/stability.md) lists supported commands, exit codes and JSON fields. See the [changelog](CHANGELOG.md), [security policy](SECURITY.md), [citation file](CITATION.cff) and [roadmap](docs/roadmap.md).

## License

RangeForge is Apache-2.0. SigmaHQ rules are DRL 1.1 and EVTX-ATTACK-SAMPLES captures are GPL-3.0. The rule and capture files are not included in the wheel.
