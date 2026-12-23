# Roadmap

1.0 covers EVTX and auditd ingestion, Sigma evaluation with correlation rules, the pinned replay, ATT&CK coverage reports, the triage benchmark, live collection and read-only posture checks.

Next, in no fixed order:

- A second labelled telemetry source, such as OTRF Security-Datasets, to see how much of the result depends on one dataset.
- Model runs on task set v2, which comes from the pinned captures, once it also has benign alerts.
- Tests of the live commands against real hosts, so they can move from provisional to stable.
- A cache for compiled rules.
- Fixed schemas for event, alert, task, response and posture records.
