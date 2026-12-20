# Native Go Fuzzing Results (Invariant I5 Adversarial Parser/Verifier Resilience)

- **Machine:** Intel(R) Core(TM) Ultra 5 225H (14 logical CPUs), 15.4 GB RAM, `windows/amd64`, `go1.27.3`
- **Timestamp (UTC):** `2026-12-19T08:36:33Z`
- **Commands:**
  - `go test -fuzz=FuzzParseLine -fuzztime=10s ./pkg/fslog`
  - `go test -fuzz=FuzzVerifySegmentBytes -fuzztime=10s ./pkg/fslog`

| Target | Fuzz Time | Wall Time | Workers | Baseline Seeds | Total Executions | New Interesting Inputs | Panics / Hangs / Failures | Status |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `FuzzParseLine` | 10s | 16.526s | 14 | 220 | 91,377 | 6 (total corpus: 226) | 0 | **PASS** |
| `FuzzVerifySegmentBytes` | 10s | 14.346s | 14 | 82 | 719,088 | 27 (total corpus: 109) | 0 | **PASS** |

- **Combined Executions:** **810,465** adversarial inputs tested across both targets with **0 panics, 0 hangs, and 0 failures** (fail-closed behavior preserved under arbitrary mutated byte streams).
