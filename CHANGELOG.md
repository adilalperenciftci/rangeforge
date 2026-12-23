# Changelog

## 1.0.0 (2026-12-23)

- `rf reproduce` replays all 270 captures with pinned rules and compares every result with the recorded one.
- SigmaHQ rules, captures and the ATT&CK table are pinned. Every capture is checked against a size and SHA-256 list. `rf rules pull --latest` still gets the newest rules, and reports name the commit that was loaded.
- Revoked ATT&CK ids in the dataset labels are mapped to their replacements. Four captures now count as detected with the right technique (107 instead of 103). The original labels are kept.
- Correlation rules start clean for every capture. Before this, the order of the captures could change the number of alerts.
- Coverage reports show 95% Wilson intervals and how many hits shuffled labels would give.
- The package runs outside the source checkout. Downloads and runs go to the user data folder or `RANGEFORGE_HOME`.
- Damaged EVTX files, rules and audit lines are counted and reported instead of being skipped in silence. The audit log reader handles the ENRICHED format explicitly.
- Benchmark task sets have a version and a content hash. The leaderboard has six more runs from December 2026.
- `lab.yaml` is no longer in the repository. Copy `lab.example.yaml` instead.

## 0.1.0

- Initial detection engine, coverage replay, lab collection, benchmark and posture checks.
