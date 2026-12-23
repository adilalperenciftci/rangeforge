# RangeForge

A detection engineering lab that runs on a laptop. It replays recorded attack telemetry through Sigma rules, measures which ATT&CK techniques the rules catch, and tests how well language models triage the alerts.

It is strictly defensive. It reads logs, runs rules and scores the result. Nothing in this repository generates attack traffic.

```
EVTX captures ---+
live Windows  ---+--> ingest --> detect --+--> coverage: ATT&CK layer, gaps, noisy rules
live Linux    ---+    (OCSF)     (Sigma)  +--> bench: triage tasks, model scores
```

## What the SigmaHQ rules catch

2,429 rules (2,426 from SigmaHQ, 3 from this repository) against the 270 labelled captures of EVTX-ATTACK-SAMPLES, 36,564 events in total:

| | captures | share | 95% CI |
|---|---:|---:|---:|
| any rule fired | 202 | 75% | 69%-80% |
| a rule tagged with the right technique fired | 107 | 40% | 34%-46% |
| the same with shuffled labels, mean of 2,000 shuffles | 16 | 6% | |

So an alert on its own says little: in 95 of the 202 captures that raised one, no alert named the technique that was used. The captures are public and old, and rule authors know them. Don't read 40% as a detection rate for new attacks.

You can check these numbers with one command. `rf reproduce` downloads the pinned rules and captures, verifies every capture against a SHA-256 list, replays all of them and compares each result with the recorded one. It exits with 0 only on an exact match and takes a few minutes.

| ![rf rules stats](docs/demo/rules-stats.gif) | ![rf coverage run](docs/demo/coverage.gif) |
|---|---|

The [coverage table](docs/results/coverage-summary.md) lists every technique, the noisiest rules and the captures nothing caught. The [layer file](docs/results/navigator-layer.json) opens in the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/).

## How language models do as SOC analysts

154 alerts, 116 from attack captures and 38 from routine admin work in the lab. Every alert gets a fresh context and no tools. Latest run per model:

| model | correct verdict (95% CI) | admin noise dismissed | exact technique | cost per alert |
|---|---:|---:|---:|---:|
| Claude Opus 5.5 | 99% (95%-100%) | 37/38 | 100% | $0.0291 |
| Claude Sonnet 5.5 | 97% (94%-99%) | 37/38 | 100% | $0.0167 |
| GPT-6.3 Astra | 95% (90%-97%) | 38/38 | 97% | $0.0194 |
| GPT-6.2 Sol | 94% (89%-97%) | 38/38 | 93% | $0.0035 |
| Codex CLI default model | 93% (88%-96%) | 38/38 | 87% | n/a |
| GLM-5 | 92% (86%-95%) | 34/38 | 94% | n/a |
| Claude Haiku 5.5 | 90% (85%-94%) | 28/38 | 95% | $0.0017 |
| DeepSeek V3.2 | 82% (76%-88%) | 35/38 | 77% | n/a |

All runs, dates and response times are on the [leaderboard](docs/results/leaderboard.md). The [method](docs/benchmark.md) covers the weak points too. The main one: the alert shows the rule's own ATT&CK tags, so the technique column partly measures whether a model trusts the rule.

## Install

Python 3.12 or 3.13 on Linux or Windows. No lab is needed for anything in this section.

```bash
git clone https://github.com/adilalperenciftci/rangeforge && cd rangeforge
uv venv --python 3.13
source .venv/bin/activate          # Windows: .\.venv\Scripts\Activate.ps1
uv pip install -e .
rf reproduce
```

Then try it on your own rules or logs:

```bash
rf rules pull                                 # SigmaHQ at the pinned commit, --latest for upstream
rf datasets pull                              # the 270 captures, hash checked
rf coverage run --rules ./my-rules            # summary.md, samples.jsonl, navigator-layer.json
rf coverage run --tactic credential-access
rf ingest some.evtx -o events.jsonl
```

Reports name the rule commit that was loaded. Downloads and runs go to your user data folder, or to `RANGEFORGE_HOME` ([details](docs/storage.md)).

### With live hosts

Copy [lab.example.yaml](lab.example.yaml) to `lab.yaml`, fill in your hosts and install the extra with `uv pip install -e ".[lab]"`. Secrets are referenced by path and never stored in the file.

```bash
rf lab status
rf lab collect --detect                       # new events since the last run, rules applied
rf harden check --out posture.md              # 51 read-only checks, most with a CIS reference
rf harden drift windows                       # what changed since the previous snapshot
```

`infra/` has scripts that turn on Sysmon, audit policy, PowerShell logging and auditd rules on a target. The live commands are provisional in 1.0 because their tests use canned output, not real hosts.

### Benchmark a model

```bash
rf bench build --benign data/live/windows.jsonl
rf bench run -b ollama -m llama3.1:8b
rf bench report
```

Runs can be interrupted and continued. Backends exist for the Anthropic and OpenAI APIs, Ollama, and the Claude Code and Codex CLIs.

## How it works

Each event has two views. An OCSF-aligned one gives correlation and reports a stable shape, and a flat native one keeps the field names Sigma rules were written for, so rules run unmodified.

Rules are compiled once into Python predicates and evaluated in the process, indexed by event id. Correlation rules run in the stream, use event time instead of arrival time, tolerate events up to 30 seconds late, and start from a clean state for every capture.

Ground truth comes from outside. Coverage uses public captures: 142 take their technique label from the dataset's file names and 128 were labelled by hand. Benchmark tasks never show the model the file name or the label. The benign tasks are alerts the rules raised on the lab's own monitoring and provisioning.

[stability.md](docs/stability.md) lists the commands, exit codes and JSON fields that won't change within 1.x. Changes are in the [changelog](CHANGELOG.md), ideas for later in the [roadmap](docs/roadmap.md).

## Contributing

Issues and pull requests are welcome, especially dataset adapters, Linux rule coverage and model backends. Install `.[dev]` and run `ruff check .`, `ruff format .`, `mypy` and `pytest` first. CI runs the same on Linux and Windows. Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Maintainer

RangeForge is developed by Adil Alperen Çiftci, founder of [Yalın Office](https://yalinoffice.com.tr), and is published under the Yalın Office brand: <https://yalinoffice.com.tr/rangeforge>. To cite it, use [CITATION.cff](CITATION.cff).

## License

Apache-2.0. SigmaHQ rules (DRL 1.1) and EVTX-ATTACK-SAMPLES captures (GPL-3.0) are fetched from their projects at run time and are not part of this repository or the package. The ATT&CK id table is used under [MITRE's terms](src/rangeforge/ATTACK-LICENSE.txt).
