# Changelog

## 1.0.0 (unreleased)

- Pin SigmaHQ rules, EVTX-ATTACK-SAMPLES captures and the ATT&CK data used by reports. Verify capture sizes and SHA-256 hashes before replay.
- Map revoked ATT&CK technique IDs from the pinned STIX data while retaining original dataset labels.
- Reset correlation state between captures. Add Wilson intervals and a fixed-seed shuffled-label reference to coverage reports.
- Add `rf reproduce` to compare a full replay with packaged expected results. Keep data under `RANGEFORGE_HOME` or the user data directory when installed from a wheel.
- Report malformed inputs and interrupted downloads as errors. Exercise command paths and backend I/O with local fakes.
- Version and hash benchmark task sets. Rescore saved v1 responses with the mapped technique IDs; no new model runs are included.

## 0.1.0

- Initial detection engine, coverage replay, lab collection, benchmark and posture checks.
