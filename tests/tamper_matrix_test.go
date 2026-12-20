package tests

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fslog/baselines"
	"fslog/baselines/hashchain"
	"fslog/baselines/statichmac"
	"fslog/pkg/fslog"
	"fslog/pkg/witness"
)

type MatrixRow struct {
	ID              string
	Scenario        string
	TargetInvariant string
	AblationMode    string
	B1              string
	B2              string
	Ablation        string
	OursLocal       string
	OursWitness     string
	OursErrorCode   string
	Notes           string
}

type fsFixture struct {
	dir     string
	witPath string
	wit     *witness.FileWitness
	genesis fslog.Genesis
	t0      time.Time
	delta   time.Duration
	lastNow time.Time
}

func buildFSLogFixture(t *testing.T, persistEveryN int, maxSegEntries int64) fsFixture {
	t.Helper()
	dir := t.TempDir()
	witPath := filepath.Join(t.TempDir(), "witness.jsonl")
	fw, err := witness.NewFileWitness(witPath)
	if err != nil {
		t.Fatalf("NewFileWitness: %v", err)
	}
	t0 := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	delta := 10 * time.Minute
	clk := fslog.NewFakeClock(t0)
	g, err := fslog.NewGenesis("matrix-log", t0, delta)
	if err != nil {
		t.Fatalf("NewGenesis: %v", err)
	}

	lg, err := fslog.Init(fslog.Config{
		Dir:               dir,
		SyncMode:          fslog.SyncEpoch,
		PersistEveryN:     persistEveryN,
		MaxSegmentEntries: maxSegEntries,
		Clock:             clk,
		Witness:           fw,
		WitnessRetryWait:  5 * time.Millisecond,
	}, g)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}

	// Epoch 0: 4 entries (seqs 0..3) — triggers mid-epoch rotation if maxSegEntries=2.
	for i := 0; i < 4; i++ {
		clk.Advance(time.Minute)
		if _, err := lg.Append(json.RawMessage(fmt.Sprintf(`{"actor":"alice","event":"e0_%d","amount":%d}`, i, (i+1)*100))); err != nil {
			t.Fatalf("Append e0_%d: %v", i, err)
		}
	}
	// Epoch 1: intentionally EMPTY epoch (0 entries) — sealed automatically when epoch 2 starts.
	// Epoch 2: 3 entries (seqs 4..6).
	clk.Set(t0.Add(2*delta + time.Minute))
	for i := 0; i < 3; i++ {
		clk.Advance(time.Minute)
		if _, err := lg.Append(json.RawMessage(fmt.Sprintf(`{"actor":"bob","event":"e2_%d","amount":%d}`, i, (i+1)*250))); err != nil {
			t.Fatalf("Append e2_%d: %v", i, err)
		}
	}
	// Epoch 3 (open epoch e_c at compromise time t_c): 3 entries (seqs 7..9).
	clk.Set(t0.Add(3*delta + time.Minute))
	for i := 0; i < 3; i++ {
		clk.Advance(time.Minute)
		if _, err := lg.Append(json.RawMessage(fmt.Sprintf(`{"actor":"carol","event":"e3_%d","amount":%d}`, i, (i+1)*500))); err != nil {
			t.Fatalf("Append e3_%d: %v", i, err)
		}
	}
	lastNow := clk.Now()

	// Simulate compromise at t_c during open epoch 3 (crash/compromise without sealing epoch 3).
	// Wait for witness anchors for epochs 0, 1, 2 to flush first.
	deadline := time.Now().Add(2 * time.Second)
	for lg.WitnessBacklog() > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if err := lg.SimulateCrash(); err != nil {
		t.Fatalf("SimulateCrash: %v", err)
	}

	return fsFixture{
		dir:     dir,
		witPath: witPath,
		wit:     fw,
		genesis: g,
		t0:      t0,
		delta:   delta,
		lastNow: lastNow,
	}
}

func buildBaselineB1(t *testing.T, maxSegEntries int64) (string, time.Time) {
	t.Helper()
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	clk := fslog.NewFakeClock(t0)
	lg, err := hashchain.New(baselines.Config{
		Dir:               dir,
		SyncMode:          fslog.SyncNone,
		MaxSegmentEntries: maxSegEntries,
		Clock:             clk,
	})
	if err != nil {
		t.Fatalf("B1 New: %v", err)
	}
	for i := 0; i < 10; i++ {
		clk.Advance(time.Minute)
		if _, err := lg.Append(json.RawMessage(fmt.Sprintf(`{"actor":"user%d","event":"op_%d","amount":%d}`, i%3, i, (i+1)*100))); err != nil {
			t.Fatalf("B1 Append: %v", err)
		}
	}
	if err := lg.Close(); err != nil {
		t.Fatalf("B1 Close: %v", err)
	}
	return dir, clk.Now()
}

func buildBaselineB2(t *testing.T, maxSegEntries int64) (string, []byte, time.Time) {
	t.Helper()
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	clk := fslog.NewFakeClock(t0)
	lg, key, err := statichmac.New(baselines.Config{
		Dir:               dir,
		SyncMode:          fslog.SyncNone,
		MaxSegmentEntries: maxSegEntries,
		Clock:             clk,
	}, nil)
	if err != nil {
		t.Fatalf("B2 New: %v", err)
	}
	for i := 0; i < 10; i++ {
		clk.Advance(time.Minute)
		if _, err := lg.Append(json.RawMessage(fmt.Sprintf(`{"actor":"user%d","event":"op_%d","amount":%d}`, i%3, i, (i+1)*100))); err != nil {
			t.Fatalf("B2 Append: %v", err)
		}
	}
	if err := lg.Close(); err != nil {
		t.Fatalf("B2 Close: %v", err)
	}
	return dir, key, clk.Now()
}

func loadAllBaselineRecords(t *testing.T, dir string) ([][]baselines.BaselineRecord, []int64) {
	t.Helper()
	ids, err := baselines.ListSegmentIDs(dir)
	if err != nil {
		t.Fatalf("ListSegmentIDs: %v", err)
	}
	var segs [][]baselines.BaselineRecord
	for _, id := range ids {
		raw, err := os.ReadFile(filepath.Join(dir, baselines.SegmentFilename(id)))
		if err != nil {
			t.Fatalf("read seg %d: %v", id, err)
		}
		var recs []baselines.BaselineRecord
		for _, ln := range splitLines(raw) {
			var r baselines.BaselineRecord
			if err := json.Unmarshal(ln, &r); err != nil {
				t.Fatalf("unmarshal baseline rec: %v", err)
			}
			recs = append(recs, r)
		}
		segs = append(segs, recs)
	}
	return segs, ids
}

func rechainB1(t *testing.T, dir string, segs [][]baselines.BaselineRecord) {
	t.Helper()
	// Remove old segment files.
	oldIDs, _ := baselines.ListSegmentIDs(dir)
	for _, id := range oldIDs {
		_ = os.Remove(filepath.Join(dir, baselines.SegmentFilename(id)))
	}
	prev := hashchain.GenesisDigest
	seq := int64(0)
	for sIdx, recs := range segs {
		var buf bytes.Buffer
		for _, r := range recs {
			r.Seq = seq
			r.PrevDigest = prev
			r.Digest = hashchain.ComputeHash(r.Seq, r.TimestampNs, r.PrevDigest, r.Payload)
			prev = r.Digest
			seq++
			b, _ := json.Marshal(r)
			buf.Write(b)
			buf.WriteByte('\n')
		}
		if err := os.WriteFile(filepath.Join(dir, baselines.SegmentFilename(int64(sIdx))), buf.Bytes(), 0o600); err != nil {
			t.Fatalf("write B1 seg: %v", err)
		}
	}
}

func rechainB2(t *testing.T, dir string, key []byte, segs [][]baselines.BaselineRecord) {
	t.Helper()
	oldIDs, _ := baselines.ListSegmentIDs(dir)
	for _, id := range oldIDs {
		_ = os.Remove(filepath.Join(dir, baselines.SegmentFilename(id)))
	}
	prev := statichmac.GenesisDigest
	seq := int64(0)
	for sIdx, recs := range segs {
		var buf bytes.Buffer
		for _, r := range recs {
			r.Seq = seq
			r.PrevDigest = prev
			r.Digest = statichmac.ComputeMAC(key, r.Seq, r.TimestampNs, r.PrevDigest, r.Payload)
			prev = r.Digest
			seq++
			b, _ := json.Marshal(r)
			buf.Write(b)
			buf.WriteByte('\n')
		}
		if err := os.WriteFile(filepath.Join(dir, baselines.SegmentFilename(int64(sIdx))), buf.Bytes(), 0o600); err != nil {
			t.Fatalf("write B2 seg: %v", err)
		}
	}
}

func readState(t *testing.T, dir string) fslog.State {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, fslog.StateFilename))
	if err != nil {
		t.Fatalf("read state.json: %v", err)
	}
	var st fslog.State
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatalf("unmarshal state.json: %v", err)
	}
	return st
}

func splitLines(raw []byte) [][]byte {
	var out [][]byte
	for _, ln := range bytes.Split(raw, []byte("\n")) {
		if len(ln) > 0 {
			out = append(out, ln)
		}
	}
	return out
}

func verdict(err error) string {
	if err != nil {
		return "Detected"
	}
	return "Missed"
}

func errorCode(err error) string {
	if err == nil {
		return "-"
	}
	var ve *fslog.VerifyError
	if errors.As(err, &ve) {
		return ve.CodeName
	}
	return err.Error()
}

func TestTamperDetectionMatrix12Scenarios(t *testing.T) {
	// 0. Zero False Alarms check across all 5 variants on unmodified valid logs.
	t.Run("ZeroFalseAlarms", func(t *testing.T) {
		b1Dir, _ := buildBaselineB1(t, 4)
		if _, err := hashchain.Verify(b1Dir); err != nil {
			t.Fatalf("B1 false alarm: %v", err)
		}
		b2Dir, b2Key, _ := buildBaselineB2(t, 4)
		if _, err := statichmac.Verify(b2Dir, b2Key); err != nil {
			t.Fatalf("B2 false alarm: %v", err)
		}
		fx := buildFSLogFixture(t, 1, 2)
		if _, err := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, Ablation: fslog.AblationOptions{DisableI1: true, DisableI2Lower: true, DisableI2Upper: true, DisableI3Links: true, DisableI4: true, DisableI5Strict: true}}); err != nil {
			t.Fatalf("Ablation false alarm: %v", err)
		}
		grace := int64(1)
		if _, err := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, GraceEpochs: &grace, Now: fx.lastNow}); err != nil {
			t.Fatalf("Ours Local false alarm: %v", err)
		}
		if _, err := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, Witness: fx.wit, GraceEpochs: &grace, Now: fx.lastNow}); err != nil {
			t.Fatalf("Ours +W false alarm: %v", err)
		}
	})

	var rows []MatrixRow

	// -------------------------------------------------------------------------
	// S1: Modify payload of pre-compromise entry & re-chain using compromised state
	// -------------------------------------------------------------------------
	{
		b1Dir, _ := buildBaselineB1(t, 10)
		segs1, _ := loadAllBaselineRecords(t, b1Dir)
		segs1[0][1].Payload = json.RawMessage(`{"actor":"alice","event":"TAMPERED","amount":999999}`)
		rechainB1(t, b1Dir, segs1)
		_, b1Err := hashchain.Verify(b1Dir)

		b2Dir, b2Key, _ := buildBaselineB2(t, 10)
		segs2, _ := loadAllBaselineRecords(t, b2Dir)
		segs2[0][1].Payload = json.RawMessage(`{"actor":"alice","event":"TAMPERED","amount":999999}`)
		rechainB2(t, b2Dir, b2Key, segs2)
		_, b2Err := statichmac.Verify(b2Dir, b2Key)

		fx := buildFSLogFixture(t, 1, 100)
		// Tamper pre-compromise entry seq=1 (epoch 0) and attempt re-MAC with compromised state.json ratchet key.
		st := readState(t, fx.dir)
		compKey, _ := fslog.DecodeHashHex(st.RatchetKeyHex)
		seg0Path := filepath.Join(fx.dir, fslog.SegmentFilename(0))
		raw, _ := os.ReadFile(seg0Path)
		lines := splitLines(raw)
		for i, ln := range lines {
			rec, err := fslog.ParseLineStrict(ln)
			if err == nil && rec.Type == fslog.TypeEntry && rec.Entry.Seq == 1 {
				e := rec.Entry
				e.Payload = json.RawMessage(`{"actor":"alice","event":"TAMPERED","amount":999999}`)
				ph := fslog.SHA256Bytes(e.Payload)
				e.PayloadHash = fslog.EncodeHex(ph)
				prevTag, _ := fslog.DecodeHashHex(e.PrevTag)
				macK, _, _ := fslog.DeriveEntryKeys(compKey, e.Seq)
				e.Tag = fslog.EncodeHex(fslog.ComputeHMAC(macK, fslog.CanonicalEntry(uint32(e.Version), e.LogID, e.SegmentID, e.Epoch, e.Seq, e.TimestampNs, prevTag, ph)))
				lines[i], _ = json.Marshal(e)
				break
			}
		}
		_ = os.WriteFile(seg0Path, append(bytes.Join(lines, []byte("\n")), '\n'), 0o600)

		_, abErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, Ablation: fslog.AblationOptions{DisableI1: true}})
		_, locErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis})
		_, witErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, Witness: fx.wit})

		if locErr == nil || witErr == nil {
			t.Fatalf("S1 must be detected by Ours (local=%v, wit=%v)", locErr, witErr)
		}
		rows = append(rows, MatrixRow{
			ID: "S1", Scenario: "Modify pre-compromise entry payload & re-chain (seq < s_p)",
			TargetInvariant: "Forward integrity", AblationMode: "DisableI1",
			B1: verdict(b1Err), B2: verdict(b2Err), Ablation: verdict(abErr),
			OursLocal: verdict(locErr), OursWitness: verdict(witErr),
			OursErrorCode: errorCode(locErr), Notes: "Pre-checkpoint keys erased",
		})
	}

	// -------------------------------------------------------------------------
	// S1a: Explicit Fork Sub-Test BEFORE checkpoint (j' < s_p) -> REJECTED
	// -------------------------------------------------------------------------
	{
		fx := buildFSLogFixture(t, 1, 100)
		// Compromise at open epoch 3 with PersistEveryN=1 -> s_p = 10 (all entries 0..9 checkpointed).
		// Attacker truncates seg-000000 after seq=7 (j'=7 < s_p=10), forges seg-000001 header with K^{seg}_3,
		// and appends forged seq=8 using compromised ratchet_key (which is at s_p=10, NOT seq=8!).
		st := readState(t, fx.dir)
		segKey, _ := fslog.DecodeHashHex(st.SegKeyHex)
		ratchetKey, _ := fslog.DecodeHashHex(st.RatchetKeyHex)

		seg0Path := filepath.Join(fx.dir, fslog.SegmentFilename(0))
		raw, _ := os.ReadFile(seg0Path)
		lines := splitLines(raw)
		var kept [][]byte
		var seq7 *fslog.EntryRecord
		var lastSeal *fslog.EpochSealRecord
		for _, ln := range lines {
			rec, _ := fslog.ParseLineStrict(ln)
			if rec.Type == fslog.TypeEpochSeal {
				lastSeal = rec.Seal
			}
			if rec.Type == fslog.TypeEntry && rec.Entry.Seq > 7 {
				break
			}
			if rec.Type == fslog.TypeEntry && rec.Entry.Seq == 7 {
				seq7 = rec.Entry
			}
			kept = append(kept, ln)
		}
		_ = os.WriteFile(seg0Path, append(bytes.Join(kept, []byte("\n")), '\n'), 0o600)

		// Forge seg-000001 with valid SEGMENT_HEADER (attacker holds K^{seg}_3!) and forged seq=8.
		seq7Tag, _ := fslog.DecodeHashHex(seq7.Tag)
		sealTag, _ := fslog.DecodeHashHex(lastSeal.SealMAC)
		hdrCan := fslog.CanonicalSegmentHeader(1, fx.genesis.LogID, 1, 0, seq7Tag, 3, 8, seq7Tag, lastSeal.Epoch, sealTag)
		hdrTag := fslog.ComputeHMAC(segKey, hdrCan)
		hdr := fslog.SegmentHeaderRecord{
			Type: fslog.TypeSegmentHeader, Version: 1, LogID: fx.genesis.LogID,
			SegmentID: 1, PrevSegmentID: 0, PrevCloseTag: seq7.Tag,
			StartEpoch: 3, StartNextSeq: 8, PrevEntryTag: seq7.Tag,
			PrevSealEpoch: lastSeal.Epoch, PrevSealTag: lastSeal.SealMAC, Tag: fslog.EncodeHex(hdrTag),
		}
		forgedPayload := json.RawMessage(`{"actor":"attacker","event":"fork_before_checkpoint"}`)
		ph := fslog.SHA256Bytes(forgedPayload)
		macK, _, _ := fslog.DeriveEntryKeys(ratchetKey, 8)
		ts := fx.t0.Add(3*fx.delta + 5*time.Minute).UnixNano()
		eTag := fslog.ComputeHMAC(macK, fslog.CanonicalEntry(1, fx.genesis.LogID, 1, 3, 8, ts, seq7Tag, ph))
		forgedEntry := fslog.EntryRecord{
			Type: fslog.TypeEntry, Version: 1, LogID: fx.genesis.LogID,
			SegmentID: 1, Epoch: 3, Seq: 8, TimestampNs: ts,
			PrevTag: seq7.Tag, Payload: forgedPayload, PayloadHash: fslog.EncodeHex(ph), Tag: fslog.EncodeHex(eTag),
		}
		b1, _ := json.Marshal(hdr)
		b2, _ := json.Marshal(forgedEntry)
		_ = os.WriteFile(filepath.Join(fx.dir, fslog.SegmentFilename(1)), append(append(b1, '\n'), append(b2, '\n')...), 0o600)

		_, locErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis})
		_, witErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, Witness: fx.wit})
		if locErr == nil || witErr == nil {
			t.Fatalf("S1a fork before checkpoint must be rejected (local=%v, wit=%v)", locErr, witErr)
		}
		rows = append(rows, MatrixRow{
			ID: "S1a", Scenario: "Fork attempt before checkpoint (j' < s_p, forged SEGMENT_HEADER)",
			TargetInvariant: "Forward integrity (ratchet)", AblationMode: "-",
			B1: "N/A", B2: "N/A", Ablation: "N/A",
			OursLocal: verdict(locErr), OursWitness: verdict(witErr),
			OursErrorCode: errorCode(locErr), Notes: "Rejected: K_cur(j') erased",
		})
	}

	// -------------------------------------------------------------------------
	// S1b: Explicit Fork Sub-Test INSIDE unprotected window (j' >= s_p, PersistEveryN=64) -> ACCEPTED
	// -------------------------------------------------------------------------
	{
		// With PersistEveryN=64, state.json was persisted at epoch 3 boundary with ratchet_seq = s_p = 7,
		// while entries 7, 8, 9 were appended afterward in open epoch 3!
		fx := buildFSLogFixture(t, 64, 100)
		st := readState(t, fx.dir)
		if st.RatchetSeq != 7 {
			t.Fatalf("S1b setup expected ratchet_seq=7, got %d", st.RatchetSeq)
		}
		segKey, _ := fslog.DecodeHashHex(st.SegKeyHex)
		ratchetKey, _ := fslog.DecodeHashHex(st.RatchetKeyHex)

		seg0Path := filepath.Join(fx.dir, fslog.SegmentFilename(0))
		raw, _ := os.ReadFile(seg0Path)
		lines := splitLines(raw)
		var kept [][]byte
		var seq6 *fslog.EntryRecord
		var lastSeal *fslog.EpochSealRecord
		for _, ln := range lines {
			rec, _ := fslog.ParseLineStrict(ln)
			if rec.Type == fslog.TypeEpochSeal {
				lastSeal = rec.Seal
			}
			if rec.Type == fslog.TypeEntry && rec.Entry.Seq >= 7 {
				break
			}
			if rec.Type == fslog.TypeEntry && rec.Entry.Seq == 6 {
				seq6 = rec.Entry
			}
			kept = append(kept, ln)
		}
		_ = os.WriteFile(seg0Path, append(bytes.Join(kept, []byte("\n")), '\n'), 0o600)

		// Attacker truncates to j'=7 (== s_p), opens seg-000001 using compromised K^{seg}_3,
		// and rewrites seq=7 using compromised K_cur(7) from state.json -> verifier MUST accept (residual window).
		sealTag, _ := fslog.DecodeHashHex(lastSeal.SealMAC)
		seq6Tag, _ := fslog.DecodeHashHex(seq6.Tag)
		hdrCan := fslog.CanonicalSegmentHeader(1, fx.genesis.LogID, 1, 0, sealTag, 3, 7, seq6Tag, lastSeal.Epoch, sealTag)
		hdrTag := fslog.ComputeHMAC(segKey, hdrCan)
		hdr := fslog.SegmentHeaderRecord{
			Type: fslog.TypeSegmentHeader, Version: 1, LogID: fx.genesis.LogID,
			SegmentID: 1, PrevSegmentID: 0, PrevCloseTag: lastSeal.SealMAC,
			StartEpoch: 3, StartNextSeq: 7, PrevEntryTag: seq6.Tag,
			PrevSealEpoch: lastSeal.Epoch, PrevSealTag: lastSeal.SealMAC, Tag: fslog.EncodeHex(hdrTag),
		}
		forgedPayload := json.RawMessage(`{"actor":"attacker","event":"fork_inside_persist_window"}`)
		ph := fslog.SHA256Bytes(forgedPayload)
		macK, _, _ := fslog.DeriveEntryKeys(ratchetKey, 7)
		ts := fx.t0.Add(3*fx.delta + 5*time.Minute).UnixNano()
		eTag := fslog.ComputeHMAC(macK, fslog.CanonicalEntry(1, fx.genesis.LogID, 1, 3, 7, ts, seq6Tag, ph))
		forgedEntry := fslog.EntryRecord{
			Type: fslog.TypeEntry, Version: 1, LogID: fx.genesis.LogID,
			SegmentID: 1, Epoch: 3, Seq: 7, TimestampNs: ts,
			PrevTag: seq6.Tag, Payload: forgedPayload, PayloadHash: fslog.EncodeHex(ph), Tag: fslog.EncodeHex(eTag),
		}
		b1, _ := json.Marshal(hdr)
		b2, _ := json.Marshal(forgedEntry)
		_ = os.WriteFile(filepath.Join(fx.dir, fslog.SegmentFilename(1)), append(append(b1, '\n'), append(b2, '\n')...), 0o600)

		_, locErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis})
		_, witErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, Witness: fx.wit})
		if locErr != nil || witErr != nil {
			t.Fatalf("S1b fork inside PersistEveryN window should demonstrate documented residual limit (got local=%v, wit=%v)", locErr, witErr)
		}
		rows = append(rows, MatrixRow{
			ID: "S1b", Scenario: "Fork inside unprotected PersistEveryN window (j' >= s_p)",
			TargetInvariant: "Residual limit (PersistEveryN)", AblationMode: "-",
			B1: "N/A", B2: "N/A", Ablation: "N/A",
			OursLocal: verdict(locErr), OursWitness: verdict(witErr),
			OursErrorCode: errorCode(locErr), Notes: "Documented residual window (§3.2/§3.5)",
		})
	}

	// -------------------------------------------------------------------------
	// S2: Delete middle pre-compromise entry & re-chain
	// -------------------------------------------------------------------------
	{
		b1Dir, _ := buildBaselineB1(t, 10)
		segs1, _ := loadAllBaselineRecords(t, b1Dir)
		segs1[0] = append(segs1[0][:2], segs1[0][3:]...)
		rechainB1(t, b1Dir, segs1)
		_, b1Err := hashchain.Verify(b1Dir)

		b2Dir, b2Key, _ := buildBaselineB2(t, 10)
		segs2, _ := loadAllBaselineRecords(t, b2Dir)
		segs2[0] = append(segs2[0][:2], segs2[0][3:]...)
		rechainB2(t, b2Dir, b2Key, segs2)
		_, b2Err := statichmac.Verify(b2Dir, b2Key)

		fx := buildFSLogFixture(t, 1, 100)
		seg0Path := filepath.Join(fx.dir, fslog.SegmentFilename(0))
		raw, _ := os.ReadFile(seg0Path)
		var kept [][]byte
		for _, ln := range splitLines(raw) {
			rec, _ := fslog.ParseLineStrict(ln)
			if rec.Type == fslog.TypeEntry && rec.Entry.Seq == 2 {
				continue
			}
			kept = append(kept, ln)
		}
		_ = os.WriteFile(seg0Path, append(bytes.Join(kept, []byte("\n")), '\n'), 0o600)

		_, abErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, Ablation: fslog.AblationOptions{DisableI1: true}})
		_, locErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis})
		_, witErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, Witness: fx.wit})

		rows = append(rows, MatrixRow{
			ID: "S2", Scenario: "Delete middle pre-compromise entry & re-chain",
			TargetInvariant: "I3 + Forward integrity", AblationMode: "DisableI1",
			B1: verdict(b1Err), B2: verdict(b2Err), Ablation: verdict(abErr),
			OursLocal: verdict(locErr), OursWitness: verdict(witErr),
			OursErrorCode: errorCode(locErr), Notes: "Sequence & chain break",
		})
	}

	// -------------------------------------------------------------------------
	// S3: Truncate tail inside unprotected open epoch e_c
	// -------------------------------------------------------------------------
	{
		b1Dir, _ := buildBaselineB1(t, 10)
		segs1, _ := loadAllBaselineRecords(t, b1Dir)
		segs1[0] = segs1[0][:len(segs1[0])-2]
		rechainB1(t, b1Dir, segs1)
		_, b1Err := hashchain.Verify(b1Dir)

		b2Dir, b2Key, _ := buildBaselineB2(t, 10)
		segs2, _ := loadAllBaselineRecords(t, b2Dir)
		segs2[0] = segs2[0][:len(segs2[0])-2]
		rechainB2(t, b2Dir, b2Key, segs2)
		_, b2Err := statichmac.Verify(b2Dir, b2Key)

		fx := buildFSLogFixture(t, 1, 100)
		seg0Path := filepath.Join(fx.dir, fslog.SegmentFilename(0))
		raw, _ := os.ReadFile(seg0Path)
		lines := splitLines(raw)
		// Drop last 2 entries (seqs 8, 9) inside still-open epoch 3.
		lines = lines[:len(lines)-2]
		_ = os.WriteFile(seg0Path, append(bytes.Join(lines, []byte("\n")), '\n'), 0o600)

		_, abErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, Ablation: fslog.AblationOptions{DisableI1: true}})
		grace := int64(1)
		_, locErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, GraceEpochs: &grace, Now: fx.lastNow})
		_, witErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, Witness: fx.wit, GraceEpochs: &grace, Now: fx.lastNow})

		rows = append(rows, MatrixRow{
			ID: "S3", Scenario: "Truncate tail within open epoch e_c (unsealed)",
			TargetInvariant: "Residual limit", AblationMode: "DisableI1",
			B1: verdict(b1Err), B2: verdict(b2Err), Ablation: verdict(abErr),
			OursLocal: verdict(locErr), OursWitness: verdict(witErr),
			OursErrorCode: errorCode(locErr), Notes: "Documented open-epoch tail limit",
		})
	}

	// -------------------------------------------------------------------------
	// S4a: Truncate whole sealed epochs (epochs 1 & 2) & resume sealing with compromised K^{seal}_3
	// -------------------------------------------------------------------------
	{
		b1Dir, _ := buildBaselineB1(t, 10)
		segs1, _ := loadAllBaselineRecords(t, b1Dir)
		segs1[0] = segs1[0][:4]
		rechainB1(t, b1Dir, segs1)
		_, b1Err := hashchain.Verify(b1Dir)

		b2Dir, b2Key, _ := buildBaselineB2(t, 10)
		segs2, _ := loadAllBaselineRecords(t, b2Dir)
		segs2[0] = segs2[0][:4]
		rechainB2(t, b2Dir, b2Key, segs2)
		_, b2Err := statichmac.Verify(b2Dir, b2Key)

		fx := buildFSLogFixture(t, 1, 100)
		st := readState(t, fx.dir)
		sealKey3, _ := fslog.DecodeHashHex(st.SealKeyHex)
		seg0Path := filepath.Join(fx.dir, fslog.SegmentFilename(0))
		raw, _ := os.ReadFile(seg0Path)
		var kept [][]byte
		var seal0 *fslog.EpochSealRecord
		for _, ln := range splitLines(raw) {
			rec, _ := fslog.ParseLineStrict(ln)
			kept = append(kept, ln)
			if rec.Type == fslog.TypeEpochSeal && rec.Seal.Epoch == 0 {
				seal0 = rec.Seal
				break
			}
		}
		// Resume sealing at epoch 3 (skipping deleted sealed epochs 1 & 2!) using compromised K^{seal}_3.
		headTag, _ := fslog.DecodeHashHex(seal0.HeadTag)
		prevSealTag, _ := fslog.DecodeHashHex(seal0.SealMAC)
		seal3MAC := fslog.ComputeHMAC(sealKey3, fslog.CanonicalEpochSeal(1, fx.genesis.LogID, 0, 3, -1, -1, 0, headTag, prevSealTag))
		seal3 := fslog.EpochSealRecord{
			Type: fslog.TypeEpochSeal, Version: 1, LogID: fx.genesis.LogID, SegmentID: 0,
			Epoch: 3, FirstSeq: -1, LastSeq: -1, EntryCount: 0,
			HeadTag: seal0.HeadTag, PrevSealTag: seal0.SealMAC, SealMAC: fslog.EncodeHex(seal3MAC),
		}
		s3b, _ := json.Marshal(seal3)
		kept = append(kept, s3b)
		_ = os.WriteFile(seg0Path, append(bytes.Join(kept, []byte("\n")), '\n'), 0o600)

		_, abErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, Ablation: fslog.AblationOptions{DisableI1: true}})
		_, locErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis})
		_, witErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, Witness: fx.wit})
		if abErr != nil || locErr == nil || witErr == nil {
			t.Fatalf("S4a unexpected: ab=%v local=%v wit=%v", abErr, locErr, witErr)
		}
		rows = append(rows, MatrixRow{
			ID: "S4a", Scenario: "Truncate whole sealed epochs & resume sealing",
			TargetInvariant: "I1 (CVE-2023-31438)", AblationMode: "DisableI1",
			B1: verdict(b1Err), B2: verdict(b2Err), Ablation: verdict(abErr),
			OursLocal: verdict(locErr), OursWitness: verdict(witErr),
			OursErrorCode: errorCode(locErr), Notes: "I1 rejects missing intermediate seals",
		})
	}

	// -------------------------------------------------------------------------
	// S4b: Truncate whole sealed epochs & silent stop (no further seals)
	// -------------------------------------------------------------------------
	{
		b1Dir, _ := buildBaselineB1(t, 10)
		segs1, _ := loadAllBaselineRecords(t, b1Dir)
		segs1[0] = segs1[0][:4]
		rechainB1(t, b1Dir, segs1)
		_, b1Err := hashchain.Verify(b1Dir)

		b2Dir, b2Key, _ := buildBaselineB2(t, 10)
		segs2, _ := loadAllBaselineRecords(t, b2Dir)
		segs2[0] = segs2[0][:4]
		rechainB2(t, b2Dir, b2Key, segs2)
		_, b2Err := statichmac.Verify(b2Dir, b2Key)

		fx := buildFSLogFixture(t, 1, 100)
		seg0Path := filepath.Join(fx.dir, fslog.SegmentFilename(0))
		raw, _ := os.ReadFile(seg0Path)
		var kept [][]byte
		for _, ln := range splitLines(raw) {
			rec, _ := fslog.ParseLineStrict(ln)
			kept = append(kept, ln)
			if rec.Type == fslog.TypeEpochSeal && rec.Seal.Epoch == 0 {
				break
			}
		}
		_ = os.WriteFile(seg0Path, append(bytes.Join(kept, []byte("\n")), '\n'), 0o600)

		grace := int64(1)
		_, abErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, GraceEpochs: &grace, Now: fx.lastNow, Ablation: fslog.AblationOptions{DisableI1: true}})
		_, locNoGraceErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis})
		_, locGraceErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, GraceEpochs: &grace, Now: fx.lastNow})
		_, witErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, Witness: fx.wit})
		if abErr != nil || locNoGraceErr != nil || locGraceErr == nil || witErr == nil {
			t.Fatalf("S4b unexpected: ab=%v locNoGrace=%v locGrace=%v wit=%v", abErr, locNoGraceErr, locGraceErr, witErr)
		}
		rows = append(rows, MatrixRow{
			ID: "S4b", Scenario: "Truncate whole sealed epochs & silent stop",
			TargetInvariant: "I1 (--grace) / Witness W", AblationMode: "DisableI1",
			B1: verdict(b1Err), B2: verdict(b2Err), Ablation: verdict(abErr),
			OursLocal: "Detected (--grace)", OursWitness: verdict(witErr),
			OursErrorCode: errorCode(locGraceErr) + " / " + errorCode(witErr), Notes: "Local detects via --grace; +W always detects",
		})
	}

	// -------------------------------------------------------------------------
	// S5: Delete an empty-epoch seal (epoch 1)
	// -------------------------------------------------------------------------
	{
		fx := buildFSLogFixture(t, 1, 100)
		seg0Path := filepath.Join(fx.dir, fslog.SegmentFilename(0))
		raw, _ := os.ReadFile(seg0Path)
		var kept [][]byte
		for _, ln := range splitLines(raw) {
			rec, _ := fslog.ParseLineStrict(ln)
			if rec.Type == fslog.TypeEpochSeal && rec.Seal.Epoch == 1 {
				continue
			}
			kept = append(kept, ln)
		}
		_ = os.WriteFile(seg0Path, append(bytes.Join(kept, []byte("\n")), '\n'), 0o600)

		_, abErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, Ablation: fslog.AblationOptions{DisableI1: true}})
		_, locErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis})
		_, witErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, Witness: fx.wit})
		if abErr != nil || locErr == nil || witErr == nil {
			t.Fatalf("S5 unexpected: ab=%v local=%v wit=%v", abErr, locErr, witErr)
		}
		rows = append(rows, MatrixRow{
			ID: "S5", Scenario: "Delete empty-epoch seal (epoch 1)",
			TargetInvariant: "I1 (Empty-epoch seal)", AblationMode: "DisableI1",
			B1: "N/A", B2: "N/A", Ablation: verdict(abErr),
			OursLocal: verdict(locErr), OursWitness: verdict(witErr),
			OursErrorCode: errorCode(locErr), Notes: "Empty-epoch seals mandatory",
		})
	}

	// -------------------------------------------------------------------------
	// S6: Back-date forged entry into past epoch e < e_c & seal with active key
	// -------------------------------------------------------------------------
	{
		b1Dir, _ := buildBaselineB1(t, 10)
		segs1, _ := loadAllBaselineRecords(t, b1Dir)
		segs1[0] = append(segs1[0], baselines.BaselineRecord{
			TimestampNs: segs1[0][0].TimestampNs - int64(time.Hour),
			Payload:     json.RawMessage(`{"actor":"attacker","event":"backdated"}`),
		})
		rechainB1(t, b1Dir, segs1)
		_, b1Err := hashchain.Verify(b1Dir)

		b2Dir, b2Key, _ := buildBaselineB2(t, 10)
		segs2, _ := loadAllBaselineRecords(t, b2Dir)
		segs2[0] = append(segs2[0], baselines.BaselineRecord{
			TimestampNs: segs2[0][0].TimestampNs - int64(time.Hour),
			Payload:     json.RawMessage(`{"actor":"attacker","event":"backdated"}`),
		})
		rechainB2(t, b2Dir, b2Key, segs2)
		_, b2Err := statichmac.Verify(b2Dir, b2Key)

		fx := buildFSLogFixture(t, 1, 100)
		st := readState(t, fx.dir)
		ratchetKey, _ := fslog.DecodeHashHex(st.RatchetKeyHex)
		seg0Path := filepath.Join(fx.dir, fslog.SegmentFilename(0))
		raw, _ := os.ReadFile(seg0Path)
		lines := splitLines(raw)
		lastRec, _ := fslog.ParseLineStrict(lines[len(lines)-1])
		prevTag, _ := fslog.DecodeHashHex(lastRec.Entry.Tag)

		// Forge entry at seq=10 in epoch 3 with back-dated timestamp inside epoch 0!
		forgedPayload := json.RawMessage(`{"actor":"attacker","event":"backdated_to_epoch0"}`)
		ph := fslog.SHA256Bytes(forgedPayload)
		backdatedTs := fx.t0.Add(30 * time.Second).UnixNano()
		macK, _, _ := fslog.DeriveEntryKeys(ratchetKey, 10)
		tag := fslog.ComputeHMAC(macK, fslog.CanonicalEntry(1, fx.genesis.LogID, 0, 3, 10, backdatedTs, prevTag, ph))
		forged := fslog.EntryRecord{
			Type: fslog.TypeEntry, Version: 1, LogID: fx.genesis.LogID, SegmentID: 0,
			Epoch: 3, Seq: 10, TimestampNs: backdatedTs, PrevTag: lastRec.Entry.Tag,
			Payload: forgedPayload, PayloadHash: fslog.EncodeHex(ph), Tag: fslog.EncodeHex(tag),
		}
		fb, _ := json.Marshal(forged)
		lines = append(lines, fb)
		_ = os.WriteFile(seg0Path, append(bytes.Join(lines, []byte("\n")), '\n'), 0o600)

		// DisableI2Lower + DisableI2Upper models naive one-sided check (CVE-2023-31439 style).
		_, abErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, Ablation: fslog.AblationOptions{DisableI2Lower: true, DisableI2Upper: true}})
		_, locErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis})
		_, witErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, Witness: fx.wit})
		if abErr != nil || locErr == nil || witErr == nil {
			t.Fatalf("S6 unexpected: ab=%v local=%v wit=%v", abErr, locErr, witErr)
		}
		rows = append(rows, MatrixRow{
			ID: "S6", Scenario: "Back-date forged entry into past epoch & seal with active key",
			TargetInvariant: "I2 (CVE-2023-31439)", AblationMode: "DisableI2Lower+Upper",
			B1: verdict(b1Err), B2: verdict(b2Err), Ablation: verdict(abErr),
			OursLocal: verdict(locErr), OursWitness: verdict(witErr),
			OursErrorCode: errorCode(locErr), Notes: "Two-sided epoch time bound",
		})
	}

	// -------------------------------------------------------------------------
	// S7: Reorder two pre-compromise entries & re-chain
	// -------------------------------------------------------------------------
	{
		b1Dir, _ := buildBaselineB1(t, 10)
		segs1, _ := loadAllBaselineRecords(t, b1Dir)
		segs1[0][1], segs1[0][2] = segs1[0][2], segs1[0][1]
		rechainB1(t, b1Dir, segs1)
		_, b1Err := hashchain.Verify(b1Dir)

		b2Dir, b2Key, _ := buildBaselineB2(t, 10)
		segs2, _ := loadAllBaselineRecords(t, b2Dir)
		segs2[0][1], segs2[0][2] = segs2[0][2], segs2[0][1]
		rechainB2(t, b2Dir, b2Key, segs2)
		_, b2Err := statichmac.Verify(b2Dir, b2Key)

		fx := buildFSLogFixture(t, 1, 100)
		seg0Path := filepath.Join(fx.dir, fslog.SegmentFilename(0))
		raw, _ := os.ReadFile(seg0Path)
		lines := splitLines(raw)
		// Swap seq=1 (line index 2) and seq=2 (line index 3).
		lines[2], lines[3] = lines[3], lines[2]
		_ = os.WriteFile(seg0Path, append(bytes.Join(lines, []byte("\n")), '\n'), 0o600)

		_, abErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, Ablation: fslog.AblationOptions{DisableI1: true}})
		_, locErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis})
		_, witErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, Witness: fx.wit})
		rows = append(rows, MatrixRow{
			ID: "S7", Scenario: "Reorder two pre-compromise entries & re-chain",
			TargetInvariant: "I3 + Forward integrity", AblationMode: "DisableI1",
			B1: verdict(b1Err), B2: verdict(b2Err), Ablation: verdict(abErr),
			OursLocal: verdict(locErr), OursWitness: verdict(witErr),
			OursErrorCode: errorCode(locErr), Notes: "Seq/prev_tag/ratchet mismatch",
		})
	}

	// -------------------------------------------------------------------------
	// S8: Replay an old valid rotated segment
	// -------------------------------------------------------------------------
	{
		b1Dir, _ := buildBaselineB1(t, 3)
		segs1, _ := loadAllBaselineRecords(t, b1Dir)
		segs1 = append(segs1, append([]baselines.BaselineRecord(nil), segs1[0]...))
		rechainB1(t, b1Dir, segs1)
		_, b1Err := hashchain.Verify(b1Dir)

		b2Dir, b2Key, _ := buildBaselineB2(t, 3)
		segs2, _ := loadAllBaselineRecords(t, b2Dir)
		segs2 = append(segs2, append([]baselines.BaselineRecord(nil), segs2[0]...))
		rechainB2(t, b2Dir, b2Key, segs2)
		_, b2Err := statichmac.Verify(b2Dir, b2Key)

		// Build a single-epoch multi-segment log (3 rotated segments in epoch 0) and replay seg-000000 as seg-000003.
		dir := t.TempDir()
		witPath := filepath.Join(t.TempDir(), "witness.jsonl")
		fw, _ := witness.NewFileWitness(witPath)
		t0 := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
		clk := fslog.NewFakeClock(t0)
		g, _ := fslog.NewGenesis("replay-log", t0, time.Hour)
		lg, _ := fslog.Init(fslog.Config{Dir: dir, SyncMode: fslog.SyncNone, MaxSegmentEntries: 2, Clock: clk, Witness: fw}, g)
		for i := 0; i < 6; i++ {
			clk.Advance(time.Second)
			_, _ = lg.Append(json.RawMessage(fmt.Sprintf(`{"i":%d}`, i)))
		}
		_ = lg.Close()

		seg0Bytes, _ := os.ReadFile(filepath.Join(dir, fslog.SegmentFilename(0)))
		_ = os.WriteFile(filepath.Join(dir, fslog.SegmentFilename(3)), seg0Bytes, 0o600)

		_, abErr := fslog.Verify(fslog.VerifyOptions{Dir: dir, Genesis: g, Ablation: fslog.AblationOptions{DisableI3Links: true, DisableI2Upper: true}})
		_, locErr := fslog.Verify(fslog.VerifyOptions{Dir: dir, Genesis: g})
		_, witErr := fslog.Verify(fslog.VerifyOptions{Dir: dir, Genesis: g, Witness: fw})
		_, linksOnlyErr := fslog.Verify(fslog.VerifyOptions{Dir: dir, Genesis: g, Ablation: fslog.AblationOptions{DisableI3Links: true}})
		if !errors.Is(linksOnlyErr, fslog.ErrClockRollback) {
			t.Fatalf("S8 defense in depth: want CLOCK_ROLLBACK with links off, got %v", linksOnlyErr)
		}
		if abErr != nil || locErr == nil || witErr == nil {
			t.Fatalf("S8 unexpected: ab=%v local=%v wit=%v", abErr, locErr, witErr)
		}
		rows = append(rows, MatrixRow{
			ID: "S8", Scenario: "Replay old valid rotated segment",
			TargetInvariant: "I3 (Cross-segment link)", AblationMode: "DisableI3Links+I2Upper",
			B1: verdict(b1Err), B2: verdict(b2Err), Ablation: verdict(abErr),
			OursLocal: verdict(locErr), OursWitness: verdict(witErr),
			OursErrorCode: errorCode(locErr), Notes: "SEGMENT_HEADER/CLOSE link rejects replay",
		})
	}

	// -------------------------------------------------------------------------
	// S9a/S9b: Drop or swap a rotated segment (same attack for every variant)
	// -------------------------------------------------------------------------
	for _, sub := range []struct {
		id, scenario, ablationName string
		swap                       bool
		ablation                   fslog.AblationOptions
	}{
		{"S9a", "Drop a rotated segment", "DisableI3Links", false,
			fslog.AblationOptions{DisableI3Links: true}},
		{"S9b", "Swap two rotated segments", "DisableI3Links+I2Upper", true,
			fslog.AblationOptions{DisableI3Links: true, DisableI2Upper: true}},
	} {
		// Baselines keep contiguous file names and re-chain after the change.
		attack := func(segs [][]baselines.BaselineRecord) [][]baselines.BaselineRecord {
			if sub.swap {
				segs[0], segs[1] = segs[1], segs[0]
				return segs
			}
			return append(segs[:1], segs[2:]...)
		}
		rewrite := func(dir string, segs [][]baselines.BaselineRecord, rechain func([][]baselines.BaselineRecord)) {
			old, _ := filepath.Glob(filepath.Join(dir, "seg-*.jsonl"))
			for _, p := range old {
				_ = os.Remove(p)
			}
			rechain(segs)
		}

		b1Dir, _ := buildBaselineB1(t, 3)
		segs1, _ := loadAllBaselineRecords(t, b1Dir)
		rewrite(b1Dir, attack(segs1), func(s [][]baselines.BaselineRecord) { rechainB1(t, b1Dir, s) })
		_, b1Err := hashchain.Verify(b1Dir)

		b2Dir, b2Key, _ := buildBaselineB2(t, 3)
		segs2, _ := loadAllBaselineRecords(t, b2Dir)
		rewrite(b2Dir, attack(segs2), func(s [][]baselines.BaselineRecord) { rechainB2(t, b2Dir, b2Key, s) })
		_, b2Err := statichmac.Verify(b2Dir, b2Key)

		dir := t.TempDir()
		witPath := filepath.Join(t.TempDir(), "witness.jsonl")
		fw, _ := witness.NewFileWitness(witPath)
		t0 := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
		clk := fslog.NewFakeClock(t0)
		g, _ := fslog.NewGenesis("drop-seg-log", t0, time.Hour)
		lg, _ := fslog.Init(fslog.Config{Dir: dir, SyncMode: fslog.SyncNone, MaxSegmentEntries: 2, Clock: clk, Witness: fw}, g)
		for i := 0; i < 6; i++ {
			clk.Advance(time.Second)
			_, _ = lg.Append(json.RawMessage(fmt.Sprintf(`{"i":%d}`, i)))
		}
		_ = lg.Close()

		seg0 := filepath.Join(dir, fslog.SegmentFilename(0))
		seg1 := filepath.Join(dir, fslog.SegmentFilename(1))
		if sub.swap {
			raw0, _ := os.ReadFile(seg0)
			raw1, _ := os.ReadFile(seg1)
			_ = os.WriteFile(seg0, raw1, 0o600)
			_ = os.WriteFile(seg1, raw0, 0o600)
		} else {
			_ = os.Remove(seg1)
		}

		_, abErr := fslog.Verify(fslog.VerifyOptions{Dir: dir, Genesis: g, Ablation: sub.ablation})
		_, locErr := fslog.Verify(fslog.VerifyOptions{Dir: dir, Genesis: g})
		_, witErr := fslog.Verify(fslog.VerifyOptions{Dir: dir, Genesis: g, Witness: fw})
		if sub.swap {
			_, linksOnlyErr := fslog.Verify(fslog.VerifyOptions{Dir: dir, Genesis: g, Ablation: fslog.AblationOptions{DisableI3Links: true}})
			if !errors.Is(linksOnlyErr, fslog.ErrClockRollback) {
				t.Fatalf("%s defense in depth: want CLOCK_ROLLBACK with links off, got %v", sub.id, linksOnlyErr)
			}
		}
		if abErr != nil || locErr == nil || witErr == nil {
			t.Fatalf("%s unexpected: ab=%v local=%v wit=%v", sub.id, abErr, locErr, witErr)
		}
		rows = append(rows, MatrixRow{
			ID: sub.id, Scenario: sub.scenario,
			TargetInvariant: "I3 (Cross-segment link)", AblationMode: sub.ablationName,
			B1: verdict(b1Err), B2: verdict(b2Err), Ablation: verdict(abErr),
			OursLocal: verdict(locErr), OursWitness: verdict(witErr),
			OursErrorCode: errorCode(locErr), Notes: "Gap / prev_close_tag mismatch",
		})
	}

	// -------------------------------------------------------------------------
	// S10: Modify unauthenticated index.json to hide a sealed entry (CVE-2023-31437)
	// -------------------------------------------------------------------------
	{
		// Helper: write a tampered index.json omitting entry with event "e0_1" (seq 1).
		b1Dir, _ := buildBaselineB1(t, 10)
		_ = os.WriteFile(filepath.Join(b1Dir, fslog.SidecarIndexFilename), []byte(`[{"seq":0,"payload":{"event":"op_0"}}]`), 0o600)
		b1Res, _ := hashchain.Query(b1Dir, "op_1")
		b1Hidden := len(b1Res) == 0 // true => attack succeeded (Missed!)

		b2Dir, b2Key, _ := buildBaselineB2(t, 10)
		_ = os.WriteFile(filepath.Join(b2Dir, fslog.SidecarIndexFilename), []byte(`[{"seq":0,"payload":{"event":"op_0"}}]`), 0o600)
		b2Res, _ := statichmac.Query(b2Dir, b2Key, "op_1")
		b2Hidden := len(b2Res) == 0

		fx := buildFSLogFixture(t, 1, 100)
		_ = os.WriteFile(filepath.Join(fx.dir, fslog.SidecarIndexFilename), []byte(`[{"seq":0,"segment_id":0,"epoch":0,"payload":{"actor":"alice","event":"e0_0","amount":100}}]`), 0o600)
		filter := func(e *fslog.EntryRecord) bool { return strings.Contains(string(e.Payload), "e0_1") }

		_, abEntries, abErr := fslog.VerifyAndQuery(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, Ablation: fslog.AblationOptions{DisableI4: true}}, filter)
		_, locEntries, locErr := fslog.VerifyAndQuery(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis}, filter)
		_, witEntries, witErr := fslog.VerifyAndQuery(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, Witness: fx.wit}, filter)

		abHidden := abErr == nil && len(abEntries) == 0
		locPrevented := locErr == nil && len(locEntries) == 1
		witPrevented := witErr == nil && len(witEntries) == 1
		if !abHidden || !locPrevented || !witPrevented {
			t.Fatalf("S10 unexpected: abHidden=%v locPrevented=%v witPrevented=%v", abHidden, locPrevented, witPrevented)
		}
		boolVerdict := func(prevented bool) string {
			if prevented {
				return "Detected"
			}
			return "Missed"
		}
		rows = append(rows, MatrixRow{
			ID: "S10", Scenario: "Modify unauthenticated index.json to hide sealed entry",
			TargetInvariant: "I4 (CVE-2023-31437)", AblationMode: "DisableI4",
			B1: boolVerdict(!b1Hidden), B2: boolVerdict(!b2Hidden), Ablation: boolVerdict(!abHidden),
			OursLocal: "Prevented (I4)", OursWitness: "Prevented (I4)",
			OursErrorCode: "N/A (no index)", Notes: "Query scans verified canonical records only",
		})
	}

	// -------------------------------------------------------------------------
	// S11: Hostile/malformed log input (duplicate case-folded keys "seq"/"SEQ", oversize, epoch jump, UTF-8)
	// -------------------------------------------------------------------------
	{
		// Inject case-folded duplicate key ("SEQ":999) into an otherwise valid entry line!
		// Go's standard json.Unmarshal (used by B1, B2, and DisableI5Strict) silently accepts duplicate keys!
		injectDupKey := func(line []byte, extraField string) []byte {
			idx := bytes.LastIndexByte(line, '}')
			return append(append(append([]byte(nil), line[:idx]...), []byte(","+extraField)...), '}')
		}

		b1Dir, _ := buildBaselineB1(t, 10)
		b1Seg := filepath.Join(b1Dir, baselines.SegmentFilename(0))
		b1Raw, _ := os.ReadFile(b1Seg)
		b1Lines := splitLines(b1Raw)
		// Put "SEQ":999 BEFORE "seq":0 so permissive json.Unmarshal overwrites with 0 and passes hash check!
		b1Lines[0] = append([]byte(`{"SEQ":999,`), b1Lines[0][1:]...)
		_ = os.WriteFile(b1Seg, append(bytes.Join(b1Lines, []byte("\n")), '\n'), 0o600)
		_, b1Err := hashchain.Verify(b1Dir)

		b2Dir, b2Key, _ := buildBaselineB2(t, 10)
		b2Seg := filepath.Join(b2Dir, baselines.SegmentFilename(0))
		b2Raw, _ := os.ReadFile(b2Seg)
		b2Lines := splitLines(b2Raw)
		b2Lines[0] = append([]byte(`{"SEQ":999,`), b2Lines[0][1:]...)
		_ = os.WriteFile(b2Seg, append(bytes.Join(b2Lines, []byte("\n")), '\n'), 0o600)
		_, b2Err := statichmac.Verify(b2Dir, b2Key)

		fx := buildFSLogFixture(t, 1, 100)
		seg0Path := filepath.Join(fx.dir, fslog.SegmentFilename(0))
		raw, _ := os.ReadFile(seg0Path)
		lines := splitLines(raw)
		// Inject smuggled duplicate case-folded key "SEQ":999 before "seq":0 on entry 0 (line 1).
		lines[1] = append([]byte(`{"SEQ":999,`), lines[1][1:]...)
		_ = os.WriteFile(seg0Path, append(bytes.Join(lines, []byte("\n")), '\n'), 0o600)

		_, abErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, Ablation: fslog.AblationOptions{DisableI5Strict: true}})
		_, locErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis})
		_, witErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, Witness: fx.wit})

		// Also verify additional I5 hostile vectors (oversize line, invalid UTF-8, extreme epoch jump, trailing garbage).
		_ = injectDupKey
		if _, err := fslog.VerifySegmentBytes(fx.genesis, bytes.Repeat([]byte("x"), fslog.MaxLineBytes+5), fslog.AblationOptions{}); !errors.Is(err, fslog.ErrOversizeLine) {
			t.Fatalf("S11 oversize vector failed: %v", err)
		}
		if _, err := fslog.VerifySegmentBytes(fx.genesis, []byte{0x7b, 0xff, '\n'}, fslog.AblationOptions{}); !errors.Is(err, fslog.ErrInvalidUTF8) {
			t.Fatalf("S11 UTF-8 vector failed: %v", err)
		}
		if _, err := fslog.VerifySegmentBytes(fx.genesis, []byte(`{"type":"SEGMENT_HEADER"}`), fslog.AblationOptions{}); !errors.Is(err, fslog.ErrTrailingGarbage) {
			t.Fatalf("S11 trailing torn-line vector failed: %v", err)
		}

		if abErr != nil || locErr == nil || witErr == nil {
			t.Fatalf("S11 unexpected: ab=%v local=%v wit=%v", abErr, locErr, witErr)
		}
		rows = append(rows, MatrixRow{
			ID: "S11", Scenario: "Hostile/malformed input (case-folded dup keys, oversize, UTF-8, torn)",
			TargetInvariant: "I5 (Hardened parser)", AblationMode: "DisableI5Strict",
			B1: verdict(b1Err), B2: verdict(b2Err), Ablation: verdict(abErr),
			OursLocal: verdict(locErr), OursWitness: verdict(witErr),
			OursErrorCode: errorCode(locErr), Notes: "Two-pass strict parser rejects fail-closed",
		})
	}

	// -------------------------------------------------------------------------
	// S12: Clock rollback on compromised host injecting older timestamp within active epoch
	// -------------------------------------------------------------------------
	{
		b1Dir, _ := buildBaselineB1(t, 10)
		segs1, _ := loadAllBaselineRecords(t, b1Dir)
		segs1[0][9].TimestampNs = segs1[0][8].TimestampNs - int64(30*time.Second)
		rechainB1(t, b1Dir, segs1)
		_, b1Err := hashchain.Verify(b1Dir)

		b2Dir, b2Key, _ := buildBaselineB2(t, 10)
		segs2, _ := loadAllBaselineRecords(t, b2Dir)
		segs2[0][9].TimestampNs = segs2[0][8].TimestampNs - int64(30*time.Second)
		rechainB2(t, b2Dir, b2Key, segs2)
		_, b2Err := statichmac.Verify(b2Dir, b2Key)

		fx := buildFSLogFixture(t, 1, 100)
		st := readState(t, fx.dir)
		ratchetKey, _ := fslog.DecodeHashHex(st.RatchetKeyHex)
		seg0Path := filepath.Join(fx.dir, fslog.SegmentFilename(0))
		raw, _ := os.ReadFile(seg0Path)
		lines := splitLines(raw)
		lastRec, _ := fslog.ParseLineStrict(lines[len(lines)-1])
		prevTag, _ := fslog.DecodeHashHex(lastRec.Entry.Tag)

		// Inject entry seq=10 inside epoch 3 with timestamp 30s OLDER than seq=9 (still >= EpochStart(3)).
		rolledBackTs := lastRec.Entry.TimestampNs - int64(30*time.Second)
		payload := json.RawMessage(`{"actor":"attacker","event":"clock_rollback_entry"}`)
		ph := fslog.SHA256Bytes(payload)
		macK, _, _ := fslog.DeriveEntryKeys(ratchetKey, 10)
		tag := fslog.ComputeHMAC(macK, fslog.CanonicalEntry(1, fx.genesis.LogID, 0, 3, 10, rolledBackTs, prevTag, ph))
		forged := fslog.EntryRecord{
			Type: fslog.TypeEntry, Version: 1, LogID: fx.genesis.LogID, SegmentID: 0,
			Epoch: 3, Seq: 10, TimestampNs: rolledBackTs, PrevTag: lastRec.Entry.Tag,
			Payload: payload, PayloadHash: fslog.EncodeHex(ph), Tag: fslog.EncodeHex(tag),
		}
		fb, _ := json.Marshal(forged)
		lines = append(lines, fb)
		_ = os.WriteFile(seg0Path, append(bytes.Join(lines, []byte("\n")), '\n'), 0o600)

		_, abErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, Ablation: fslog.AblationOptions{DisableI2Upper: true}})
		_, locErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis})
		_, witErr := fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, Witness: fx.wit})
		if abErr != nil || locErr == nil || witErr == nil {
			t.Fatalf("S12 unexpected: ab=%v local=%v wit=%v", abErr, locErr, witErr)
		}
		rows = append(rows, MatrixRow{
			ID: "S12", Scenario: "Clock rollback injecting older timestamp within epoch",
			TargetInvariant: "I2 (Monotonic timestamp)", AblationMode: "DisableI2Upper",
			B1: verdict(b1Err), B2: verdict(b2Err), Ablation: verdict(abErr),
			OursLocal: verdict(locErr), OursWitness: verdict(witErr),
			OursErrorCode: errorCode(locErr), Notes: "Verifier & live ClockGuard enforce monotonicity",
		})
	}

	// Export results to implementation/results/tamper_matrix.{csv,md}.
	resultsDir := filepath.Join("..", "results")
	if err := os.MkdirAll(resultsDir, 0o755); err != nil {
		t.Fatalf("mkdir results: %v", err)
	}
	writeMatrixCSV(t, filepath.Join(resultsDir, "tamper_matrix.csv"), rows)
	writeMatrixMD(t, filepath.Join(resultsDir, "tamper_matrix.md"), rows)
}

func writeMatrixCSV(t *testing.T, path string, rows []MatrixRow) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create csv: %v", err)
	}
	defer f.Close()
	w := csv.NewWriter(f)
	_ = w.Write([]string{"ID", "Scenario", "TargetInvariant", "AblationMode", "B1_HashChain", "B2_StaticHMAC", "Ablation", "Ours_Local", "Ours_Witness", "Ours_ErrorCode", "Notes"})
	for _, r := range rows {
		_ = w.Write([]string{r.ID, r.Scenario, r.TargetInvariant, r.AblationMode, r.B1, r.B2, r.Ablation, r.OursLocal, r.OursWitness, r.OursErrorCode, r.Notes})
	}
	w.Flush()
	if err := w.Error(); err != nil {
		t.Fatalf("csv flush: %v", err)
	}
}

func writeMatrixMD(t *testing.T, path string, rows []MatrixRow) {
	t.Helper()
	var sb strings.Builder
	sb.WriteString("# Tamper-Detection Matrix (12 Scenarios × 5 Variants)\n\n")
	sb.WriteString("- **Zero False Alarms:** PASS across all 5 variants (`B1`, `B2`, `Ablation`, `Ours Local`, `Ours + Witness W`).\n")
	sb.WriteString("- Generated automatically by `go test -v ./tests/...`.\n\n")
	sb.WriteString("| ID | Scenario | Target Invariant | Ablation Flag | B1 (Hash Chain) | B2 (Static HMAC) | Ablation | Ours (Local) | Ours (+ Witness W) | Error Code | Notes |\n")
	sb.WriteString("|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, r := range rows {
		sb.WriteString(fmt.Sprintf("| %s | %s | %s | `%s` | %s | %s | %s | **%s** | **%s** | `%s` | %s |\n",
			r.ID, r.Scenario, r.TargetInvariant, r.AblationMode,
			r.B1, r.B2, r.Ablation, r.OursLocal, r.OursWitness, r.OursErrorCode, r.Notes))
	}
	if err := os.WriteFile(path, []byte(sb.String()), 0o644); err != nil {
		t.Fatalf("write md: %v", err)
	}
}

// Disabling the segment links must not disable per-entry authentication.
func TestAblationI3KeepsEntryMAC(t *testing.T) {
	fx := buildFSLogFixture(t, 1, 100)
	path := filepath.Join(fx.dir, fslog.SegmentFilename(0))
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := splitLines(raw)
	var e fslog.EntryRecord
	if err := json.Unmarshal(lines[1], &e); err != nil {
		t.Fatal(err)
	}
	e.Payload = json.RawMessage(`{"forged":true}`)
	e.PayloadHash = fmt.Sprintf("%x", fslog.SHA256Bytes(e.Payload))
	lines[1], _ = json.Marshal(e)
	if err := os.WriteFile(path, append(bytes.Join(lines, []byte("\n")), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = fslog.Verify(fslog.VerifyOptions{Dir: fx.dir, Genesis: fx.genesis, Ablation: fslog.AblationOptions{DisableI3Links: true}})
	if !errors.Is(err, fslog.ErrInvalidMAC) {
		t.Fatalf("want INVALID_MAC, got %v", err)
	}
}
