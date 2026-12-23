# Roadmap

The release branch covers EVTX and auditd ingestion, Sigma rule evaluation, pinned EVTX replay, ATT&CK coverage reports, task construction, benchmark scoring, live lab collection and read-only posture checks.

The replay pins its rules and data and compares each capture with packaged expected results. Live transport tests use fake SSH and WinRM I/O; the local release check did not contact lab hosts. The v1 leaderboard is historical. A versioned v2 task set has no model responses.

Ideas for later releases:

- Add a second labelled telemetry source and measure differences from the pinned EVTX set.
- Cache rule compilation without changing rule semantics or source provenance.
- Extend package formats and test live transport behavior in a controlled lab.
- Define schemas for event, alert, task, response and posture JSON records before treating them as stable.
- Build and publish a separate benchmark population only after its inputs and selection rules are frozen.
