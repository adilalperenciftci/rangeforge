# Model results on task set v1

154 alerts from the SigmaHQ Windows rules: 116 raised on labelled EVTX-ATTACK-SAMPLES captures and 38 raised by routine admin work in the lab. Every alert gets a fresh context and no tools. The first round ran on 2026-10-28 through the Claude Code and Codex CLIs, the second on 2026-12-16 through Amazon Bedrock. The Bedrock client is not part of this release. No reply was a refusal.

| model | run | correct verdicts | 95% CI | F1 | admin noise dismissed | exact technique | tactic | time per alert | cost per alert |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Claude Opus 5.5 | Bedrock, 2026-12-16 | 152/154 | 95%-100% | 0.991 | 37/38 | 116/116 | 86/114 | 10.0 s | $0.0291 |
| Claude Opus 5.5 | Claude Code CLI, 2026-10-28 | 152/154 | 95%-100% | 0.991 | 38/38 | 114/116 | 82/114 | 9.8 s | $0.0431 |
| Claude Sonnet 5.5 | Claude Code CLI, 2026-10-28 | 150/154 | 94%-99% | 0.983 | 37/38 | 113/116 | 82/114 | 10.5 s | $0.0298 |
| Claude Sonnet 5.5 | Bedrock, 2026-12-16 | 150/154 | 94%-99% | 0.983 | 37/38 | 116/116 | 81/114 | 9.4 s | $0.0167 |
| GPT-6.3 Astra | Bedrock, 2026-12-16 | 146/154 | 90%-97% | 0.964 | 38/38 | 112/116 | 79/114 | 10.7 s | $0.0194 |
| GPT-6.2 Sol | Bedrock, 2026-12-16 | 145/154 | 89%-97% | 0.960 | 38/38 | 108/116 | 76/114 | 5.1 s | $0.0035 |
| Codex CLI default model | Codex CLI, 2026-10-28 | 143/154 | 88%-96% | 0.950 | 38/38 | 101/116 | 79/114 | 12.7 s | n/a |
| GLM-5 | Bedrock, 2026-12-16 | 141/154 | 86%-95% | 0.943 | 34/38 | 109/116 | 79/114 | 7.1 s | n/a |
| Claude Haiku 5.5 | Claude Code CLI, 2026-10-28 | 139/154 | 85%-94% | 0.937 | 28/38 | 110/116 | 79/114 | 10.7 s | $0.0017 |
| DeepSeek V3.2 | Bedrock, 2026-12-16 | 127/154 | 76%-88% | 0.872 | 35/38 | 89/116 | 71/114 | 10.1 s | n/a |

With 154 alerts the intervals are wide. Opus and Sonnet can't be told apart here, and neither can GPT-6.3 Astra and GPT-6.2 Sol. Only DeepSeek V3.2 is clearly behind those four.

Haiku calls 10 of the 38 admin alerts malicious. All others miss at most 4.

The alert text includes the ATT&CK tags of the rule that fired, so the technique column partly measures whether a model trusts the rule. Cost is what the backend reports or what its token counts add up to; n/a means neither was available. [benchmark.md](../benchmark.md) has the method and its weak points.

The malicious alerts were picked before revoked ATT&CK ids were mapped, and the rule and capture commits of that build were not recorded. [v1-rescore.md](v1-rescore.md) scores the saved replies with the old and the new id matching. No result changed.
