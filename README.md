# `fslog` — Epoch-Sealed, Rotation-Safe Forward-Secure Audit Logging System

Zero-dependency Go Standard Library implementation (`go 1.27.3`, minimum `go 1.24` for `crypto/hkdf`) of an application-level forward-secure audit logging library and hardened offline verifier enforcing Invariants **I1–I5**.

## Directory Structure

```text
implementation/
├── go.mod                          # module fslog (Go stdlib only)
├── README.md                       # Build, test, CLI, archival verify & benchmark guide
├── pkg/
│   ├── fslog/                      # Core library (crypto, format, two-pass I5 parser, logger, verifier)
│   ├── witness/                    # Append-only FileWitness & non-blocking AsyncAnchorQueue
│   └── middleware/                 # Minimal synchronous net/http audit middleware
├── baselines/
│   ├── harness.go                  # Shared baseline interface
│   ├── hashchain/                  # B1: Plain SHA-256 hash chain (unkeyed)
│   └── statichmac/                 # B2: Static-key HMAC-SHA256 (no key evolution)
├── cmd/
│   ├── fslog-verify/main.go        # Standalone offline verifier & verified query CLI
│   └── bench/main.go               # Statistical benchmark runner (>=10 runs, 95% Student-t CI)
├── tests/
│   └── tamper_matrix_test.go       # 12-scenario tamper matrix x 5 variants + zero false alarms
└── results/
    ├── tamper_matrix.{csv,md}      # Auto-generated detection matrix
    └── benchmarks.{json,csv,md}    # Auto-generated statistical benchmark tables
```

## Build

```powershell
cd implementation
go build -o fslog-verify.exe ./cmd/fslog-verify
```

## Running Tests & Verification

### 1. Unit Tests + Race Detector
```powershell
go test -v -race ./...
```

### 2. 12-Scenario Tamper-Detection Matrix (B1, B2, Ablation, Ours Local, Ours + W)
Generates `results/tamper_matrix.csv` and `results/tamper_matrix.md`:
```powershell
go test -v ./tests/...
```

### 3. Native Go Fuzzing (Invariant I5 Adversarial Parser/Verifier Resilience)
```powershell
go test -fuzz=FuzzParseLine -fuzztime=10s ./pkg/fslog
go test -fuzz=FuzzVerifySegmentBytes -fuzztime=10s ./pkg/fslog
```

### 4. Statistical Benchmarks
Generates `results/benchmarks.json`, `results/benchmarks.csv`, and `results/benchmarks.md`:
```powershell
go run ./cmd/bench -runs=10 -out=./results
```

## `fslog-verify` CLI Usage & Archival Verification (`--grace` / `--now`)

```powershell
# 1. Historical / Archival verification (staleness check DISABLED by default — zero false alarms on old logs)
.\fslog-verify.exe verify --dir .\audit-logs --genesis .\verifier-secret\genesis.json

# 2. Live / Recent verification with staleness enforcement (ErrLogStale if lag > grace epochs)
.\fslog-verify.exe verify --dir .\audit-logs --genesis .\verifier-secret\genesis.json --grace 1

# 3. Archival snapshot staleness verification at a known archive cut-off timestamp
.\fslog-verify.exe verify --dir .\audit-logs --genesis .\verifier-secret\genesis.json --grace 1 --now 2026-12-18T12:00:00Z

# 4. Verification with external witness anchors + JSON output
.\fslog-verify.exe verify --dir .\audit-logs --genesis .\verifier-secret\genesis.json --witness .\witness.jsonl --json

# 5. Invariant I4 verified query (always performs full cryptographic verification before filtering in memory)
.\fslog-verify.exe query --dir .\audit-logs --genesis .\verifier-secret\genesis.json --contains "approve_transfer"
```

## Operational & Security Notes (Claim Boundaries)

- **Secret `genesis.json`:** `genesis.json` contains the root epoch key `E_0` and MUST reside **only** on the trusted offline verifier `V` (never stored on the logging host `H` after `Init`).
- **Exclude `state.json` from Backups & Snapshots:** `state.json` (mode `0600`) stores the active forward ratchet checkpoint `(E_{e+1}, K^{seal}_e, K^{seg}_e, K_cur, s_p)`. Automatic backups, VM snapshots, or copy-on-write filesystem snapshots can retain stale copies of `state.json` and undermine forward security; exclude `state.json` from all backup/snapshot mechanisms.
- **`PersistEveryN` Residual Window:** Completed entries written since the latest persisted ratchet checkpoint (`seq >= s_p`, up to `PersistEveryN - 1` completed entries before compromise, or `0` when `PersistEveryN = 1`) and entries in an unsealed open epoch remain within the documented post-compromise residual window. Set `PersistEveryN = 1` with `SyncEveryEntry` for strict per-entry forward security.
- **Durability Loss Window:** Under `SyncNone` or `SyncEpoch`, an abrupt OS crash may silently drop buffered entries not yet flushed to disk. Witness anchors bound undetected truncation only to the latest anchored epoch seal.
- **Best-Effort Erasure in Go:** `clear()` + `runtime.KeepAlive()` perform best-effort logical erasure; Go copying goroutine stacks, `crypto/hmac` internal pad buffers, OS swap, CoW filesystems, and SSD wear-leveling prevent claiming physical memory erasure.
- **Witness Trust Boundary:** `FileWitness` on the same host simulates a separate trust domain for experimental evaluation only; production deployments must anchor to an independent host, WORM storage, or external transparency log.
