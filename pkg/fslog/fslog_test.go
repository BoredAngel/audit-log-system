package fslog_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"fslog/pkg/fslog"
	"fslog/pkg/witness"
)

func newTestGenesis(t *testing.T, t0 time.Time, delta time.Duration) fslog.Genesis {
	t.Helper()
	g, err := fslog.NewGenesis("test-audit-log", t0, delta)
	if err != nil {
		t.Fatalf("NewGenesis: %v", err)
	}
	return g
}

func TestMultiSegmentRotationMidEpochAndEpochBoundary(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	delta := 10 * time.Minute
	clk := fslog.NewFakeClock(t0)
	g := newTestGenesis(t, t0, delta)

	lg, err := fslog.Init(fslog.Config{
		Dir:               dir,
		SyncMode:          fslog.SyncEpoch,
		MaxSegmentEntries: 3, // trigger mid-epoch rotations
		Clock:             clk,
	}, g)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}

	// Write 5 entries in epoch 0 (triggers mid-epoch rotation after entry 2 -> seg 1).
	for i := 0; i < 5; i++ {
		clk.Advance(30 * time.Second)
		if _, err := lg.Append(json.RawMessage(fmt.Sprintf(`{"event":"e0_%d"}`, i))); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	if lg.ActiveSegmentID() != 1 {
		t.Fatalf("expected active segment 1, got %d", lg.ActiveSegmentID())
	}

	// Write 1 more entry in epoch 0 (seg 1 now has 3 entries, hitting MaxSegmentEntries).
	clk.Advance(30 * time.Second)
	if _, err := lg.Append(json.RawMessage(`{"event":"e0_5"}`)); err != nil {
		t.Fatalf("Append 5: %v", err)
	}

	// Cross epoch boundary (epoch 0 -> epoch 1) AND hit rotation on next append (§3.3 boundary rule).
	clk.Advance(10 * time.Minute)
	if _, err := lg.Append(json.RawMessage(`{"event":"e1_0"}`)); err != nil {
		t.Fatalf("Append boundary: %v", err)
	}
	if lg.ActiveSegmentID() != 2 || lg.CurrentEpoch() != 1 {
		t.Fatalf("expected seg 2 epoch 1, got seg %d epoch %d", lg.ActiveSegmentID(), lg.CurrentEpoch())
	}

	// Also test explicit Rotate() across another epoch boundary (epoch 1 -> epoch 2).
	clk.Advance(10 * time.Minute)
	if err := lg.Rotate(); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	clk.Advance(time.Second)
	if _, err := lg.Append(json.RawMessage(`{"event":"e2_0"}`)); err != nil {
		t.Fatalf("Append e2_0: %v", err)
	}

	if err := lg.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Verify full log cleanly (zero false alarms).
	report, err := fslog.Verify(fslog.VerifyOptions{
		Dir:     dir,
		Genesis: g,
	})
	if err != nil {
		t.Fatalf("Verify failed on valid multi-segment log: %v", err)
	}
	if report.Segments != 4 || report.Entries != 8 || report.EpochSeals != 2 || report.LastSealedEpoch != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}

	// Ensure genesis.json was NOT written by host H into dir.
	if _, err := os.Stat(filepath.Join(dir, fslog.GenesisFilename)); !os.IsNotExist(err) {
		t.Fatalf("host directory must not contain genesis.json")
	}
}

func TestConsecutiveEmptyEpochsAndStalenessFlags(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	delta := 5 * time.Minute
	clk := fslog.NewFakeClock(t0)
	g := newTestGenesis(t, t0, delta)

	lg, err := fslog.Init(fslog.Config{
		Dir:      dir,
		SyncMode: fslog.SyncNone,
		Clock:    clk,
	}, g)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}

	clk.Advance(time.Minute)
	if _, err := lg.Append(json.RawMessage(`{"op":"start"}`)); err != nil {
		t.Fatalf("Append 0: %v", err)
	}

	// Jump 5 full epochs with ZERO entries in epochs 1, 2, 3, 4.
	clk.Advance(5 * delta)
	if _, err := lg.Append(json.RawMessage(`{"op":"resume"}`)); err != nil {
		t.Fatalf("Append 1: %v", err)
	}
	if err := lg.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Historical archive verify (without --grace): must PASS regardless of current time.
	rep, err := fslog.Verify(fslog.VerifyOptions{
		Dir:     dir,
		Genesis: g,
	})
	if err != nil {
		t.Fatalf("archive verify without grace failed: %v", err)
	}
	if rep.EpochSeals != 5 || rep.LastSealedEpoch != 4 || rep.Entries != 2 {
		t.Fatalf("unexpected report: %+v", rep)
	}

	// With --grace=1 and --now inside epoch 5: floor((now-t0)/delta) - 4 = 5 - 4 = 1 <= 1 -> PASS.
	grace := int64(1)
	if _, err := fslog.Verify(fslog.VerifyOptions{
		Dir:         dir,
		Genesis:     g,
		GraceEpochs: &grace,
		Now:         t0.Add(5*delta + 2*time.Minute),
	}); err != nil {
		t.Fatalf("verify within grace failed: %v", err)
	}

	// With --grace=1 and --now in epoch 7: 7 - 4 = 3 > 1 -> ErrLogStale.
	_, err = fslog.Verify(fslog.VerifyOptions{
		Dir:         dir,
		Genesis:     g,
		GraceEpochs: &grace,
		Now:         t0.Add(7*delta + time.Minute),
	})
	if !errors.Is(err, fslog.ErrLogStale) {
		t.Fatalf("expected ErrLogStale, got %v", err)
	}
}

func TestCrashRecoveryFastForwardAndTornTail(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 18, 14, 0, 0, 0, time.UTC)
	delta := 15 * time.Minute
	clk := fslog.NewFakeClock(t0)
	g := newTestGenesis(t, t0, delta)

	// PersistEveryN = 10: write 7 entries (seqs 0..6) so state.json stays at ratchet_seq = 0!
	lg, err := fslog.Init(fslog.Config{
		Dir:           dir,
		SyncMode:      fslog.SyncNone,
		PersistEveryN: 10,
		Clock:         clk,
	}, g)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	for i := 0; i < 7; i++ {
		clk.Advance(time.Second)
		if _, err := lg.Append(json.RawMessage(fmt.Sprintf(`{"n":%d}`, i))); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	// Simulate abrupt crash (no SEGMENT_CLOSE, state.json still at ratchet_seq=0).
	if err := lg.SimulateCrash(); err != nil {
		t.Fatalf("SimulateCrash: %v", err)
	}

	// Also append a mid-line torn write to seg-000000.jsonl (no trailing newline).
	seg0Path := filepath.Join(dir, fslog.SegmentFilename(0))
	f, err := os.OpenFile(seg0Path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open seg0: %v", err)
	}
	if _, err := f.WriteString(`{"type":"ENTRY","version":1,"truncated_mid_line`); err != nil {
		_ = f.Close()
		t.Fatalf("append torn bytes: %v", err)
	}
	_ = f.Close()

	// Verifier MUST reject pre-recovery torn tail fail-closed.
	_, err = fslog.Verify(fslog.VerifyOptions{Dir: dir, Genesis: g})
	if !errors.Is(err, fslog.ErrTrailingGarbage) {
		t.Fatalf("expected ErrTrailingGarbage on unrecovered torn tail, got %v", err)
	}

	// Open logger: must truncate torn tail, fast-forward K_cur across seqs 0..6, open seg-000001.
	clk.Advance(5 * time.Second)
	lg2, err := fslog.Open(fslog.Config{
		Dir:           dir,
		SyncMode:      fslog.SyncNone,
		PersistEveryN: 10,
		Clock:         clk,
	})
	if err != nil {
		t.Fatalf("Open after crash: %v", err)
	}
	if lg2.TornLinesTruncated() != 1 {
		t.Fatalf("expected TornLinesTruncated=1, got %d", lg2.TornLinesTruncated())
	}
	if lg2.NextSeq() != 7 || lg2.ActiveSegmentID() != 1 {
		t.Fatalf("expected next_seq=7 seg=1, got next_seq=%d seg=%d", lg2.NextSeq(), lg2.ActiveSegmentID())
	}

	// Append post-recovery entries on the exact same ratchet chain.
	for i := 7; i < 12; i++ {
		clk.Advance(time.Second)
		if _, err := lg2.Append(json.RawMessage(fmt.Sprintf(`{"n":%d}`, i))); err != nil {
			t.Fatalf("post-recovery Append %d: %v", i, err)
		}
	}
	if err := lg2.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Verifier must accept seamlessly with zero false alarms.
	rep, err := fslog.Verify(fslog.VerifyOptions{Dir: dir, Genesis: g})
	if err != nil {
		t.Fatalf("Verify after crash+fast-forward failed: %v", err)
	}
	if rep.Entries != 12 || rep.Segments != 2 || rep.LastSeq != 11 {
		t.Fatalf("unexpected report: %+v", rep)
	}
}

// TestWorkedExampleCrashEpoch5RestartEpoch8 tests §3.5's exact worked scenario:
// crash at epoch 5, wake up at epoch 8 -> catch-up seals 5, 6 (empty), 7 (empty), entries in epoch 8.
func TestWorkedExampleCrashEpoch5RestartEpoch8(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	delta := 10 * time.Minute
	clk := fslog.NewFakeClock(t0)
	g := newTestGenesis(t, t0, delta)

	lg, err := fslog.Init(fslog.Config{
		Dir:           dir,
		SyncMode:      fslog.SyncEpoch,
		PersistEveryN: 5,
		Clock:         clk,
	}, g)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}

	// Advance through epochs 0..5, writing entries in each epoch.
	for e := 0; e <= 5; e++ {
		clk.Set(t0.Add(time.Duration(e)*delta + time.Minute))
		for k := 0; k < 3; k++ {
			clk.Advance(5 * time.Second)
			if _, err := lg.Append(json.RawMessage(fmt.Sprintf(`{"epoch":%d,"k":%d}`, e, k))); err != nil {
				t.Fatalf("Append e=%d k=%d: %v", e, k, err)
			}
		}
	}
	if lg.CurrentEpoch() != 5 {
		t.Fatalf("expected epoch 5, got %d", lg.CurrentEpoch())
	}

	// Crash during epoch 5.
	if err := lg.SimulateCrash(); err != nil {
		t.Fatalf("SimulateCrash: %v", err)
	}

	// Wake up in epoch 8 (downtime across epochs 6 and 7).
	clk.Set(t0.Add(8*delta + 2*time.Minute))
	lg2, err := fslog.Open(fslog.Config{
		Dir:      dir,
		SyncMode: fslog.SyncEpoch,
		Clock:    clk,
	})
	if err != nil {
		t.Fatalf("Open at epoch 8: %v", err)
	}
	if lg2.CurrentEpoch() != 8 {
		t.Fatalf("expected caught-up epoch 8, got %d", lg2.CurrentEpoch())
	}

	clk.Advance(time.Second)
	if _, err := lg2.Append(json.RawMessage(`{"epoch":8,"k":0}`)); err != nil {
		t.Fatalf("Append epoch 8: %v", err)
	}
	if err := lg2.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	rep, err := fslog.Verify(fslog.VerifyOptions{Dir: dir, Genesis: g})
	if err != nil {
		t.Fatalf("Verify epoch 5->8 recovery failed: %v", err)
	}
	if rep.LastSealedEpoch != 7 || rep.EpochSeals != 8 || rep.Entries != 19 {
		t.Fatalf("unexpected report: %+v", rep)
	}
}

func TestCrashMidEpochTransitionFailClosed(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	delta := 10 * time.Minute
	clk := fslog.NewFakeClock(t0)
	g := newTestGenesis(t, t0, delta)

	lg, err := fslog.Init(fslog.Config{Dir: dir, SyncMode: fslog.SyncEpoch, Clock: clk}, g)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	clk.Advance(time.Minute)
	if _, err := lg.Append(json.RawMessage(`{"a":1}`)); err != nil {
		t.Fatalf("Append: %v", err)
	}
	// Advance to epoch 1 (writes EPOCH_SEAL(0) and persists state.json at epoch 1), then close.
	clk.Advance(delta)
	if _, err := lg.Append(json.RawMessage(`{"a":2}`)); err != nil {
		t.Fatalf("Append e1: %v", err)
	}
	if err := lg.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Simulate crash where EPOCH_SEAL(0) was lost from disk while epoch 1 entry remained:
	// strip EPOCH_SEAL line from seg-000000.jsonl -> verifier must fail closed with ErrMissingEpochSeal.
	segPath := filepath.Join(dir, fslog.SegmentFilename(0))
	raw, err := os.ReadFile(segPath)
	if err != nil {
		t.Fatalf("read seg0: %v", err)
	}
	var kept []byte
	for _, line := range splitNonEmptyLines(raw) {
		var hdr struct {
			Type string `json:"type"`
		}
		_ = json.Unmarshal(line, &hdr)
		if hdr.Type == fslog.TypeEpochSeal {
			continue
		}
		kept = append(kept, line...)
		kept = append(kept, '\n')
	}
	if err := os.WriteFile(segPath, kept, 0o600); err != nil {
		t.Fatalf("rewrite seg0: %v", err)
	}

	_, err = fslog.Verify(fslog.VerifyOptions{Dir: dir, Genesis: g})
	if !errors.Is(err, fslog.ErrMissingEpochSeal) {
		t.Fatalf("expected ErrMissingEpochSeal, got %v", err)
	}
}

func TestDowntimeExceedsMaxCatchupEpochs(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	delta := time.Second
	clk := fslog.NewFakeClock(t0)
	g := newTestGenesis(t, t0, delta)

	lg, err := fslog.Init(fslog.Config{
		Dir:              dir,
		MaxCatchupEpochs: 10,
		Clock:            clk,
	}, g)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	clk.Advance(100 * time.Millisecond)
	if _, err := lg.Append(json.RawMessage(`{"x":1}`)); err != nil {
		t.Fatalf("Append: %v", err)
	}
	if err := lg.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Jump 50 epochs (> MaxCatchupEpochs=10) and attempt Open.
	clk.Advance(50 * time.Second)
	_, err = fslog.Open(fslog.Config{
		Dir:              dir,
		MaxCatchupEpochs: 10,
		Clock:            clk,
	})
	if !errors.Is(err, fslog.ErrDowntimeExceeded) {
		t.Fatalf("expected ErrDowntimeExceeded, got %v", err)
	}
}

func TestClockRollbackDetectionMonotonicAndAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	delta := 15 * time.Minute
	clk := fslog.NewFakeClock(t0)
	g := newTestGenesis(t, t0, delta)

	lg, err := fslog.Init(fslog.Config{
		Dir:              dir,
		SyncMode:         fslog.SyncEveryEntry,
		MaxBackwardDrift: 500 * time.Millisecond,
		Clock:            clk,
	}, g)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}

	clk.Advance(10 * time.Second)
	if _, err := lg.Append(json.RawMessage(`{"ok":1}`)); err != nil {
		t.Fatalf("Append 1: %v", err)
	}

	// 1. Direct wall-clock rollback below high_water_ts -> ErrClockRollback without corrupting log.
	clk.Set(t0.Add(5 * time.Second))
	if _, err := lg.Append(json.RawMessage(`{"bad":"wall_back"}`)); !errors.Is(err, fslog.ErrClockRollback) {
		t.Fatalf("expected ErrClockRollback on wall jump back, got %v", err)
	}

	// 2. Monotonic step detector: wall moves forward only 10ms while monotonic advances 3s -> ErrClockRollback.
	clk.SetWallAndAdvanceMono(t0.Add(10*time.Second+10*time.Millisecond), 3*time.Second)
	if _, err := lg.Append(json.RawMessage(`{"bad":"mono_divergence"}`)); !errors.Is(err, fslog.ErrClockRollback) {
		t.Fatalf("expected ErrClockRollback on monotonic divergence, got %v", err)
	}

	// Restore valid forward wall+mono time matching monotonic elapsed (~3s after 10s -> 13s).
	clk.Set(t0.Add(13 * time.Second))
	if _, err := lg.Append(json.RawMessage(`{"ok":2}`)); err != nil {
		t.Fatalf("Append after recovery failed: %v", err)
	}
	if err := lg.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// 3. Across restart: roll wall clock back below persisted high_water_ts_ns (13s -> 11s) -> Open fails-stop.
	clk.Set(t0.Add(11 * time.Second))
	if _, err := fslog.Open(fslog.Config{Dir: dir, Clock: clk}); !errors.Is(err, fslog.ErrClockRollback) {
		t.Fatalf("expected ErrClockRollback on restart with rolled-back clock, got %v", err)
	}

	// Original log on disk must still verify cleanly!
	if _, err := fslog.Verify(fslog.VerifyOptions{Dir: dir, Genesis: g}); err != nil {
		t.Fatalf("Verify failed after rejected rollbacks: %v", err)
	}
}

func TestWitnessNonMonotonicAndNonBlockingBacklog(t *testing.T) {
	dir := t.TempDir()
	witPath := filepath.Join(t.TempDir(), "witness.jsonl")
	fw, err := witness.NewFileWitness(witPath)
	if err != nil {
		t.Fatalf("NewFileWitness: %v", err)
	}

	t0 := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	delta := time.Minute
	clk := fslog.NewFakeClock(t0)
	g := newTestGenesis(t, t0, delta)

	// Simulate witness outage during epoch transitions: Append MUST NOT block!
	fw.SetUnavailable(true)
	lg, err := fslog.Init(fslog.Config{
		Dir:              dir,
		SyncMode:         fslog.SyncNone,
		Clock:            clk,
		Witness:          fw,
		WitnessRetryWait: 10 * time.Millisecond,
	}, g)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}

	for e := 0; e < 3; e++ {
		clk.Set(t0.Add(time.Duration(e)*delta + 10*time.Second))
		if _, err := lg.Append(json.RawMessage(fmt.Sprintf(`{"e":%d}`, e))); err != nil {
			t.Fatalf("Append e=%d: %v", e, err)
		}
	}
	if lg.WitnessBacklog() < 2 {
		t.Fatalf("expected witness backlog >= 2 during outage, got %d", lg.WitnessBacklog())
	}

	// Bring witness back online and verify backlog drains cleanly.
	fw.SetUnavailable(false)
	deadline := time.Now().Add(2 * time.Second)
	for lg.WitnessBacklog() > 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if lg.WitnessBacklog() != 0 {
		t.Fatalf("expected witness backlog to drain to 0, got %d", lg.WitnessBacklog())
	}
	if err := lg.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Verify with witness succeeds.
	rep, err := fslog.Verify(fslog.VerifyOptions{
		Dir:     dir,
		Genesis: g,
		Witness: fw,
	})
	if err != nil {
		t.Fatalf("Verify with witness failed: %v", err)
	}
	if rep.WitnessAnchors != 2 {
		t.Fatalf("expected 2 witness anchors, got %d", rep.WitnessAnchors)
	}

	// Test non-monotonic witness rejection (replaying epoch 1 after epoch 1 was recorded).
	err = fw.RecordAnchor(witness.Anchor{
		LogID:      g.LogID,
		Epoch:      1,
		LastSeq:    1,
		HeadTagHex: "00",
		SealMACHex: "00",
	})
	if !errors.Is(err, fslog.ErrWitnessNonMonotonic) {
		t.Fatalf("expected ErrWitnessNonMonotonic, got %v", err)
	}
}

func TestConcurrentWritersZeroFalseAlarms(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 18, 16, 0, 0, 0, time.UTC)
	delta := time.Hour
	clk := fslog.NewFakeClock(t0)
	g := newTestGenesis(t, t0, delta)

	lg, err := fslog.Init(fslog.Config{
		Dir:               dir,
		SyncMode:          fslog.SyncNone,
		MaxSegmentEntries: 25,
		Clock:             clk,
	}, g)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}

	const writers = 4
	const perWriter = 30
	var wg sync.WaitGroup
	errCh := make(chan error, writers*perWriter)
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				clk.Advance(time.Millisecond)
				if _, err := lg.Append(json.RawMessage(fmt.Sprintf(`{"w":%d,"i":%d}`, id, i))); err != nil {
					errCh <- err
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent Append error: %v", err)
	}
	if err := lg.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	rep, err := fslog.Verify(fslog.VerifyOptions{Dir: dir, Genesis: g})
	if err != nil {
		t.Fatalf("Verify concurrent log failed: %v", err)
	}
	if rep.Entries != writers*perWriter {
		t.Fatalf("expected %d entries, got %d", writers*perWriter, rep.Entries)
	}
}

func TestPayloadHTMLSpecialCharsNoFalseAlarm(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 18, 17, 0, 0, 0, time.UTC)
	clk := fslog.NewFakeClock(t0)
	g := newTestGenesis(t, t0, 15*time.Minute)

	lg, err := fslog.Init(fslog.Config{Dir: dir, SyncMode: fslog.SyncEpoch, Clock: clk}, g)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	payloads := []string{
		`{"url":"/api/pay?from=A&to=B&amt=100","expr":"a < b && c > d","note":null}`,
		"{\"sep\":\"line\u2028para\u2029\",\"tag\":\"<b>ok</b>\"}",
	}
	for _, p := range payloads {
		clk.Advance(time.Second)
		if _, err := lg.Append(json.RawMessage(p)); err != nil {
			t.Fatalf("Append(%s): %v", p, err)
		}
	}
	if err := lg.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	rep, err := fslog.Verify(fslog.VerifyOptions{Dir: dir, Genesis: g})
	if err != nil {
		t.Fatalf("Verify failed on HTML/Unicode special-char payload: %v", err)
	}
	if rep.Entries != int64(len(payloads)) {
		t.Fatalf("expected %d entries, got %d", len(payloads), rep.Entries)
	}
}

func TestCrashAfterEpochSealBeforeStatePersist(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 18, 18, 0, 0, 0, time.UTC)
	delta := 10 * time.Minute
	clk := fslog.NewFakeClock(t0)
	g := newTestGenesis(t, t0, delta)

	lg, err := fslog.Init(fslog.Config{Dir: dir, SyncMode: fslog.SyncEpoch, PersistEveryN: 1, Clock: clk}, g)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	clk.Advance(time.Minute)
	if _, err := lg.Append(json.RawMessage(`{"e":0,"n":0}`)); err != nil {
		t.Fatalf("Append e0: %v", err)
	}
	// Snapshot state.json while still at epoch 0 (BEFORE EPOCH_SEAL(0) state persist).
	statePath := filepath.Join(dir, fslog.StateFilename)
	staleStateBytes, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read stale state.json: %v", err)
	}

	// Advance clock into epoch 1 so EPOCH_SEAL(0) is written to seg-000000.jsonl, then crash.
	clk.Advance(delta)
	if err := lg.AdvanceToNow(); err != nil {
		t.Fatalf("AdvanceToNow: %v", err)
	}
	if err := lg.SimulateCrash(); err != nil {
		t.Fatalf("SimulateCrash: %v", err)
	}

	// Roll state.json back to the epoch-0 snapshot, simulating crash right between
	// writing EPOCH_SEAL(0) and atomically renaming state.json to epoch 1.
	if err := os.WriteFile(statePath, staleStateBytes, 0o600); err != nil {
		t.Fatalf("restore stale state.json: %v", err)
	}

	clk.Advance(time.Second)
	lg2, err := fslog.Open(fslog.Config{Dir: dir, SyncMode: fslog.SyncEpoch, Clock: clk})
	if err != nil {
		t.Fatalf("Open after post-seal pre-persist crash failed: %v", err)
	}
	if lg2.CurrentEpoch() != 1 {
		t.Fatalf("expected recovered epoch 1, got %d", lg2.CurrentEpoch())
	}
	clk.Advance(time.Second)
	if _, err := lg2.Append(json.RawMessage(`{"e":1,"n":1}`)); err != nil {
		t.Fatalf("Append e1 after recovery: %v", err)
	}
	if err := lg2.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	rep, err := fslog.Verify(fslog.VerifyOptions{Dir: dir, Genesis: g})
	if err != nil {
		t.Fatalf("Verify after post-seal crash recovery failed: %v", err)
	}
	if rep.Entries != 2 || rep.EpochSeals != 1 || rep.Segments != 2 {
		t.Fatalf("unexpected report: %+v", rep)
	}
}

func TestCrashTornLine1OnRotatedSegment(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 18, 19, 0, 0, 0, time.UTC)
	clk := fslog.NewFakeClock(t0)
	g := newTestGenesis(t, t0, 15*time.Minute)

	lg, err := fslog.Init(fslog.Config{Dir: dir, SyncMode: fslog.SyncEpoch, PersistEveryN: 1, Clock: clk}, g)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	clk.Advance(time.Second)
	if _, err := lg.Append(json.RawMessage(`{"op":"before_rot"}`)); err != nil {
		t.Fatalf("Append: %v", err)
	}
	if err := lg.SimulateCrash(); err != nil {
		t.Fatalf("SimulateCrash: %v", err)
	}

	// Simulate crash mid-write of line 1 (SEGMENT_HEADER) on seg-000001.jsonl (no trailing newline).
	seg1Path := filepath.Join(dir, fslog.SegmentFilename(1))
	if err := os.WriteFile(seg1Path, []byte(`{"type":"SEGMENT_HEADER","version":1,"trunc`), 0o600); err != nil {
		t.Fatalf("write torn seg1: %v", err)
	}

	clk.Advance(2 * time.Second)
	lg2, err := fslog.Open(fslog.Config{Dir: dir, SyncMode: fslog.SyncEpoch, Clock: clk})
	if err != nil {
		t.Fatalf("Open with torn line-1 trailing segment failed: %v", err)
	}
	if lg2.ActiveSegmentID() != 1 || lg2.TornLinesTruncated() != 1 {
		t.Fatalf("expected active seg 1 and TornLinesTruncated=1, got seg=%d torn=%d", lg2.ActiveSegmentID(), lg2.TornLinesTruncated())
	}
	clk.Advance(time.Second)
	if _, err := lg2.Append(json.RawMessage(`{"op":"after_recover"}`)); err != nil {
		t.Fatalf("Append after recovery: %v", err)
	}
	if err := lg2.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	rep, err := fslog.Verify(fslog.VerifyOptions{Dir: dir, Genesis: g})
	if err != nil {
		t.Fatalf("Verify after torn line-1 recovery failed: %v", err)
	}
	if rep.Entries != 2 || rep.Segments != 2 {
		t.Fatalf("unexpected report: %+v", rep)
	}
}

func splitNonEmptyLines(raw []byte) [][]byte {
	var out [][]byte
	start := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\n' {
			if i > start {
				out = append(out, raw[start:i])
			}
			start = i + 1
		}
	}
	if start < len(raw) {
		out = append(out, raw[start:])
	}
	return out
}
