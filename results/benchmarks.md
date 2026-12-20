# Statistical Benchmark Results (`fslog`)

## Machine Specification

- **OS / Arch:** `windows/amd64`
- **Go Version:** `go1.27.3`
- **CPU:** Intel(R) Core(TM) Ultra 5 225H (14 logical CPUs)
- **RAM:** 15.4 GB
- **Timestamp (UTC):** 2026-12-19T06:55:31Z
- **Payload Size:** 115 bytes

## 1. Write Throughput & `PersistEveryN` Tradeoff (Mean ± 95% Student-$t$ CI)

| Variant | Writers | Sync Mode | `PersistEveryN` | Entries/Run | Throughput (entries/s) | Min | Max | Runs |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| B1_HashChain | 1 | `SyncNone` | - | 2000 | **188958.7 ± 23778.6** | 145411.2 | 233642.1 | 10 |
| B1_HashChain | 4 | `SyncNone` | - | 2000 | **189380.1 ± 24337.6** | 154444.9 | 249193.2 | 10 |
| B1_HashChain | 1 | `SyncEveryEntry` | - | 128 | **1585.6 ± 123.9** | 1251.5 | 1845.1 | 10 |
| B1_HashChain | 4 | `SyncEveryEntry` | - | 128 | **1533.6 ± 98.9** | 1313.7 | 1700.7 | 10 |
| B2_StaticHMAC | 1 | `SyncNone` | - | 2000 | **192513.1 ± 28667.5** | 128744.0 | 258121.1 | 10 |
| B2_StaticHMAC | 4 | `SyncNone` | - | 2000 | **154316.1 ± 18164.7** | 116087.4 | 198216.1 | 10 |
| B2_StaticHMAC | 1 | `SyncEveryEntry` | - | 128 | **1541.3 ± 119.8** | 1262.6 | 1799.0 | 10 |
| B2_StaticHMAC | 4 | `SyncEveryEntry` | - | 128 | **1544.7 ± 106.5** | 1279.4 | 1723.3 | 10 |
| Ours_fslog | 1 | `SyncNone` | 64 | 2000 | **17655.3 ± 723.6** | 15164.6 | 18694.3 | 10 |
| Ours_fslog | 4 | `SyncNone` | 64 | 2000 | **15008.7 ± 467.2** | 14081.7 | 16260.8 | 10 |
| Ours_fslog | 1 | `SyncEpoch` | 64 | 2000 | **13698.7 ± 345.8** | 13025.7 | 14657.0 | 10 |
| Ours_fslog | 4 | `SyncEpoch` | 64 | 2000 | **12843.5 ± 667.5** | 10789.3 | 14513.3 | 10 |
| Ours_fslog | 1 | `SyncEveryEntry` | 1 | 128 | **251.0 ± 12.8** | 216.2 | 267.2 | 10 |
| Ours_fslog | 4 | `SyncEveryEntry` | 1 | 128 | **270.1 ± 13.7** | 237.2 | 311.7 | 10 |
| Ours_fslog | 1 | `SyncEveryEntry` | 64 | 128 | **1326.6 ± 81.1** | 1246.0 | 1634.6 | 10 |
| Ours_fslog | 4 | `SyncEveryEntry` | 64 | 128 | **1373.4 ± 67.1** | 1267.8 | 1555.1 | 10 |

> *Notes:* Under `SyncNone`, `B1`/`B2` perform zero `fsync` calls, whereas `Ours_fslog` atomically persists (`write + fsync + rename`) `state.json` every `PersistEveryN` entries to bound the forward-security checkpoint window. Under `SyncEpoch`, each 2,000-entry run crosses ~8 epoch boundaries (exercising `EPOCH_SEAL` + `state.json` `fsync`s).

## 2. Storage Overhead

| Metric | Bytes |
|---|---:|
| Raw JSON payload | 115 B |
| B1 (`hashchain`) entry line | 328 B |
| B2 (`statichmac`) entry line | 328 B |
| Ours (`fslog`) `ENTRY` line | 477 B (+362 B crypto/metadata) |
| Ours `EPOCH_SEAL` line | 362 B |
| Ours `SEGMENT_HEADER` line | 475 B |
| Ours `SEGMENT_CLOSE` line | 405 B |
| Ours `SEGMENT_HEADER + SEGMENT_CLOSE` pair | 880 B |
| 1-year empty-epoch seals (`Delta = 15m`, 35,040 seals) | 12684480 B (12.10 MiB) |

## 3. Full Verification Time vs. Log Size (Mean ± 95% Student-$t$ CI)

| Entries | Segments | Epoch Seals | Full Verify Time (ms) | Verify Throughput (entries/s) | Runs |
|---:|---:|---:|---:|---:|---:|
| 1000 | 2 | 9 | **11.54 ± 1.57** | 89528 ± 12185 | 10 |
| 10000 | 1 | 9 | **100.37 ± 6.29** | 100348 ± 6500 | 10 |
| 100000 | 10 | 9 | **967.39 ± 34.04** | 103604 ± 3779 | 10 |

## 4. 1-Year HKDF Epoch-Chain Replay (`Delta = 15m`, 35,040 Epochs)

- **Total Replay Time:** **16.89 ± 1.45 ms** (over 10 runs)
- **Per-Epoch Derivation Cost:** **482.1 ± 41.2 ns/epoch**
