# Micro-benchmark: `FirewallEngine.check_input`

- Generated: 2026-12-01T08:31:23.730545+00:00
- Python: CPython 3.12.12
- Platform: Windows 11
- CPU: Intel(R) Core(TM) i7-14700F (28 logical cores)
- Commit: unversioned
- Scope: Tier-1 pattern detectors only, single thread, includes event-loop dispatch.

| Size | Scenario | Decision | Findings | Short-circuit | Mean (us) | Median (us) | IQR (us) | Min (us) | Max (us) | Rounds |
|---|---|---|---:|---|---:|---:|---:|---:|---:|---:|
| 1024 B | clean | ALLOW | 0 | - | 96.1 | 91.5 | 4.6 | 85.5 | 1,702.5 | 11948 |
| 1024 B | mixed | REDACT | 8 | - | 368.0 | 351.0 | 29.3 | 318.1 | 979.2 | 3171 |
| 1024 B | pii | REDACT | 5 | - | 180.9 | 169.4 | 14.6 | 154.2 | 1,793.6 | 6407 |
| 1024 B | secret | BLOCK | 2 | api_keys | 75.0 | 69.7 | 3.4 | 64.2 | 1,726.3 | 15338 |
| 8192 B | clean | ALLOW | 0 | - | 658.4 | 638.0 | 35.4 | 592.8 | 2,507.0 | 1684 |
| 8192 B | mixed | REDACT | 8 | - | 1,586.9 | 1,559.6 | 98.1 | 1,444.9 | 3,294.8 | 681 |
| 8192 B | pii | REDACT | 5 | - | 933.0 | 909.3 | 54.2 | 834.7 | 1,583.1 | 1180 |
| 8192 B | secret | BLOCK | 2 | api_keys | 228.6 | 218.6 | 15.3 | 198.8 | 1,855.2 | 5116 |

Scenarios: `clean` = no sensitive data (but UUIDs, SHAs, paths as bait); `pii` = PII redacted; `secret` = API key blocks and short-circuits; `mixed` = secrets + PII under a redact-everything policy so every detector runs.
