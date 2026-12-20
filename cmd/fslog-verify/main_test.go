package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"fslog/pkg/fslog"
	"fslog/pkg/witness"
)

func TestCLIVerifySmoke(t *testing.T) {
	binName := "fslog-verify-test"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build fslog-verify: %v\n%s", err, out)
	}

	logDir := t.TempDir()
	genPath := filepath.Join(t.TempDir(), "genesis.json")
	witPath := filepath.Join(t.TempDir(), "witness.jsonl")
	fw, err := witness.NewFileWitness(witPath)
	if err != nil {
		t.Fatalf("NewFileWitness: %v", err)
	}

	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	delta := 10 * time.Minute
	clk := fslog.NewFakeClock(t0)
	g, err := fslog.NewGenesis("cli-smoke", t0, delta)
	if err != nil {
		t.Fatalf("NewGenesis: %v", err)
	}
	if err := fslog.SaveGenesis(genPath, g); err != nil {
		t.Fatalf("SaveGenesis: %v", err)
	}

	lg, err := fslog.Init(fslog.Config{
		Dir:      logDir,
		SyncMode: fslog.SyncEpoch,
		Clock:    clk,
		Witness:  fw,
	}, g)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	clk.Advance(time.Minute)
	_, _ = lg.Append(json.RawMessage(`{"actor":"alice","event":"login"}`))
	clk.Advance(delta)
	_, _ = lg.Append(json.RawMessage(`{"actor":"bob","event":"approve"}`))
	if err := lg.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// 1. Archive verify WITHOUT --grace -> exit 0.
	out, err := exec.Command(binPath, "verify", "--dir", logDir, "--genesis", genPath, "--witness", witPath).CombinedOutput()
	if err != nil {
		t.Fatalf("verify without --grace failed: %v\n%s", err, out)
	}
	if !strings.HasPrefix(string(out), "OK ") {
		t.Fatalf("expected OK output, got: %s", out)
	}

	// 2. Verify WITH --grace 1 and --now inside epoch 1 -> exit 0.
	nowOK := t0.Add(delta + 2*time.Minute).Format(time.RFC3339)
	out, err = exec.Command(binPath, "verify", "--dir", logDir, "--genesis", genPath, "--grace", "1", "--now", nowOK).CombinedOutput()
	if err != nil {
		t.Fatalf("verify with --grace and valid --now failed: %v\n%s", err, out)
	}

	// 3. Query subcommand (I4 verified query) -> returns matching entry.
	out, err = exec.Command(binPath, "query", "--dir", logDir, "--genesis", genPath, "--contains", "approve").CombinedOutput()
	if err != nil {
		t.Fatalf("query failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "approve") {
		t.Fatalf("query did not return matching entry: %s", out)
	}

	// 4. Silent stop beyond --grace (now in epoch 5 while last seal is epoch 0) -> non-zero + LOG_STALE.
	nowStale := t0.Add(5 * delta).Format(time.RFC3339)
	out, err = exec.Command(binPath, "verify", "--dir", logDir, "--genesis", genPath, "--grace", "1", "--now", nowStale, "--json").CombinedOutput()
	if err == nil {
		t.Fatalf("expected non-zero exit for stale log, got 0\n%s", out)
	}
	if !strings.Contains(string(out), "LOG_STALE") {
		t.Fatalf("expected LOG_STALE in output, got: %s", out)
	}

	// 4b. Nonexistent --witness path must fail closed (non-zero exit).
	missingWit := filepath.Join(t.TempDir(), "does-not-exist.jsonl")
	out, err = exec.Command(binPath, "verify", "--dir", logDir, "--genesis", genPath, "--witness", missingWit).CombinedOutput()
	if err == nil {
		t.Fatalf("expected non-zero exit for missing witness file, got 0\n%s", out)
	}

	// 5. Flip 1 byte in seg-000000.jsonl -> non-zero + structured JSON VerifyError.
	seg0 := filepath.Join(logDir, fslog.SegmentFilename(0))
	raw, _ := os.ReadFile(seg0)
	tampered := bytes.Replace(raw, []byte(`"alice"`), []byte(`"alica"`), 1)
	if err := os.WriteFile(seg0, tampered, 0o600); err != nil {
		t.Fatalf("tamper seg0: %v", err)
	}
	out, err = exec.Command(binPath, "verify", "--dir", logDir, "--genesis", genPath, "--json").CombinedOutput()
	if err == nil {
		t.Fatalf("expected non-zero exit for 1-byte tampered log, got 0\n%s", out)
	}
	if !strings.Contains(string(out), "PAYLOAD_HASH_MISMATCH") {
		t.Fatalf("expected PAYLOAD_HASH_MISMATCH in JSON output, got: %s", out)
	}
}
