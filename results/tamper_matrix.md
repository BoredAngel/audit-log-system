# Tamper-Detection Matrix (12 Scenarios × 5 Variants)

- **Zero False Alarms:** PASS across all 5 variants (`B1`, `B2`, `Ablation`, `Ours Local`, `Ours + Witness W`).
- Generated automatically by `go test -v ./tests/...`.

| ID | Scenario | Target Invariant | Ablation Flag | B1 (Hash Chain) | B2 (Static HMAC) | Ablation | Ours (Local) | Ours (+ Witness W) | Error Code | Notes |
|---|---|---|---|---|---|---|---|---|---|---|
| S1 | Modify pre-compromise entry payload & re-chain (seq < s_p) | Forward integrity | `DisableI1` | Missed | Missed | Detected | **Detected** | **Detected** | `INVALID_MAC` | Pre-checkpoint keys erased |
| S1a | Fork attempt before checkpoint (j' < s_p, forged SEGMENT_HEADER) | Forward integrity (ratchet) | `-` | N/A | N/A | N/A | **Detected** | **Detected** | `INVALID_MAC` | Rejected: K_cur(j') erased |
| S1b | Fork inside unprotected PersistEveryN window (j' >= s_p) | Residual limit (PersistEveryN) | `-` | N/A | N/A | N/A | **Missed** | **Missed** | `-` | Documented residual window (§3.2/§3.5) |
| S2 | Delete middle pre-compromise entry & re-chain | I3 + Forward integrity | `DisableI1` | Missed | Missed | Detected | **Detected** | **Detected** | `SEQUENCE_GAP` | Sequence & chain break |
| S3 | Truncate tail within open epoch e_c (unsealed) | Residual limit | `DisableI1` | Missed | Missed | Missed | **Missed** | **Missed** | `-` | Documented open-epoch tail limit |
| S4a | Truncate whole sealed epochs & resume sealing | I1 (CVE-2023-31438) | `DisableI1` | Missed | Missed | Missed | **Detected** | **Detected** | `MISSING_EPOCH_SEAL` | I1 rejects missing intermediate seals |
| S4b | Truncate whole sealed epochs & silent stop | I1 (--grace) / Witness W | `DisableI1` | Missed | Missed | Missed | **Detected (--grace)** | **Detected** | `LOG_STALE / WITNESS_MISMATCH` | Local detects via --grace; +W always detects |
| S5 | Delete empty-epoch seal (epoch 1) | I1 (Empty-epoch seal) | `DisableI1` | N/A | N/A | Missed | **Detected** | **Detected** | `MISSING_EPOCH_SEAL` | Empty-epoch seals mandatory |
| S6 | Back-date forged entry into past epoch & seal with active key | I2 (CVE-2023-31439) | `DisableI2Lower+Upper` | Missed | Missed | Missed | **Detected** | **Detected** | `TIMESTAMP_TOO_OLD` | Two-sided epoch time bound |
| S7 | Reorder two pre-compromise entries & re-chain | I3 + Forward integrity | `DisableI1` | Missed | Missed | Detected | **Detected** | **Detected** | `SEQUENCE_GAP` | Seq/prev_tag/ratchet mismatch |
| S8 | Replay old valid rotated segment | I3 (Cross-segment link) | `DisableI3Links+I2Upper` | Missed | Missed | Missed | **Detected** | **Detected** | `SEGMENT_ID_MISMATCH` | SEGMENT_HEADER/CLOSE link rejects replay |
| S9a | Drop a rotated segment | I3 (Cross-segment link) | `DisableI3Links` | Missed | Missed | Missed | **Detected** | **Detected** | `SEGMENT_LINK_BROKEN` | Gap / prev_close_tag mismatch |
| S9b | Swap two rotated segments | I3 (Cross-segment link) | `DisableI3Links+I2Upper` | Missed | Missed | Missed | **Detected** | **Detected** | `SEGMENT_ID_MISMATCH` | Gap / prev_close_tag mismatch |
| S10 | Modify unauthenticated index.json to hide sealed entry | I4 (CVE-2023-31437) | `DisableI4` | Missed | Missed | Missed | **Prevented (I4)** | **Prevented (I4)** | `N/A (no index)` | Query scans verified canonical records only |
| S11 | Hostile/malformed input (case-folded dup keys, oversize, UTF-8, torn) | I5 (Hardened parser) | `DisableI5Strict` | Missed | Missed | Missed | **Detected** | **Detected** | `DUPLICATE_KEY` | Two-pass strict parser rejects fail-closed |
| S12 | Clock rollback injecting older timestamp within epoch | I2 (Monotonic timestamp) | `DisableI2Upper` | Missed | Missed | Missed | **Detected** | **Detected** | `CLOCK_ROLLBACK` | Verifier & live ClockGuard enforce monotonicity |
