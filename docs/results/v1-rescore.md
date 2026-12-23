# Rescored v1 benchmark responses

Current scorer: RangeForge 1.0.0; SigmaHQ 7e5653f48a85fd2e12f79f2ead7451776e49dce0; EVTX-ATTACK-SAMPLES 4ceed2f4706daf601c212a8f91c113dd85349a2c; ATT&CK 20.1. Historical v1 source commits were not recorded.

Task set v1 SHA-256 `bfba44186f71a1be979d09057028b22f716514cc21fabc761f8b2b7869a60ed4`: 154 tasks (116 malicious, 38 benign).

The v1 malicious tasks were selected before ATT&CK mapping existed. These rows score saved responses; no models were run.

| source | model | date | tasks | verdict old/new | exact technique old/new | family old/new | tactic old/new |
|---|---|---|---:|---:|---:|---:|---:|
| published v1 | claude-cli:claude-haiku-5-5 | 2026-10-28 | 154 | 90% / 90% | 95% / 95% | 95% / 95% | 69% / 69% |
| published v1 | claude-cli:claude-opus-5-5 | 2026-10-28 | 154 | 99% / 99% | 98% / 98% | 98% / 98% | 72% / 72% |
| published v1 | claude-cli:claude-sonnet-5-5 | 2026-10-28 | 154 | 97% / 97% | 97% / 97% | 97% / 97% | 72% / 72% |
| published v1 | codex-cli:codex-default | 2026-10-28 | 154 | 93% / 93% | 87% / 87% | 87% / 87% | 69% / 69% |
| later saved response | bedrock:deepseek.v3.2 | 2026-12-16 | 154 | 82% / 82% | 77% / 77% | 78% / 78% | 62% / 62% |
| later saved response | bedrock:us.anthropic.claude-opus-5-5 | 2026-12-16 | 154 | 99% / 99% | 100% / 100% | 100% / 100% | 75% / 75% |
| later saved response | bedrock:us.anthropic.claude-sonnet-5-5 | 2026-12-16 | 154 | 97% / 97% | 100% / 100% | 100% / 100% | 71% / 71% |
| later saved response | bedrock:us.openai.gpt-6.2-sol | 2026-12-16 | 154 | 94% / 94% | 93% / 93% | 93% / 93% | 67% / 67% |
| later saved response | bedrock:us.openai.gpt-6.3-astra | 2026-12-16 | 154 | 95% / 95% | 97% / 97% | 97% / 97% | 69% / 69% |
| later saved response | bedrock:zai.glm-5 | 2026-12-16 | 154 | 92% / 92% | 94% / 94% | 96% / 96% | 69% / 69% |

The original score uses the scoring code at commit 4e2214e4fa94cc2123ac942d403da2b9c77d1241. The mapped score uses the current scorer. Both use the same frozen task truth and saved answers. The task population is unchanged.
