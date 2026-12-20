package fslog

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestHKDFVectorsAndKeySeparation(t *testing.T) {
	e0 := bytes.Repeat([]byte{0x42}, KeySize)
	e0Copy := append([]byte(nil), e0...)

	keys, err := DeriveAndEraseEpochKeys(e0Copy, 0)
	if err != nil {
		t.Fatalf("DeriveAndEraseEpochKeys: %v", err)
	}
	// Verify E_0 input slice was immediately zeroed.
	for i, b := range e0Copy {
		if b != 0 {
			t.Fatalf("expected E_0 byte %d to be zeroed, got 0x%02x", i, b)
		}
	}

	// Independently verify RFC 5869 HKDF-Expand vectors.
	checkVec := func(name string, got []byte, label string, idx int64) {
		t.Helper()
		var info []byte
		info = append(info, label...)
		var be [8]byte
		binary.BigEndian.PutUint64(be[:], uint64(idx))
		info = append(info, be[:]...)
		want, err := hkdf.Expand(sha256.New, e0, string(info), KeySize)
		if err != nil {
			t.Fatalf("hkdf.Expand(%s): %v", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s mismatch:\n got: %x\nwant: %x", name, got, want)
		}
	}

	checkVec("E_1", keys.NextEpochKey, "fslog-epoch-v1\x00", 1)
	checkVec("K_seal_0", keys.SealKey, "fslog-seal-v1\x00", 0)
	checkVec("K_seg_0", keys.SegKey, "fslog-seg-v1\x00", 0)
	checkVec("K_0_0", keys.EntryInitKey, "fslog-entry-init-v1\x00", 0)

	// Verify all four epoch keys are pairwise distinct (domain separation).
	all := [][]byte{keys.NextEpochKey, keys.SealKey, keys.SegKey, keys.EntryInitKey}
	for i := 0; i < len(all); i++ {
		for j := i + 1; j < len(all); j++ {
			if bytes.Equal(all[i], all[j]) {
				t.Fatalf("epoch keys %d and %d collided", i, j)
			}
		}
	}

	// Verify per-entry key separation (K^{mac} != K_next) and immediate K_cur erasure.
	kCur := append([]byte(nil), keys.EntryInitKey...)
	kCurOrig := append([]byte(nil), keys.EntryInitKey...)
	kMac, kNext, err := DeriveAndEraseEntryKeys(kCur, 0)
	if err != nil {
		t.Fatalf("DeriveAndEraseEntryKeys: %v", err)
	}
	for i, b := range kCur {
		if b != 0 {
			t.Fatalf("expected K_cur byte %d to be zeroed, got 0x%02x", i, b)
		}
	}
	if bytes.Equal(kMac, kNext) {
		t.Fatal("K_mac and K_next must be distinct")
	}

	// Verify FastForwardRatchetKey matches step-by-step DeriveEntryKeys.
	ff, err := FastForwardRatchetKey(append([]byte(nil), kCurOrig...), 0, 4)
	if err != nil {
		t.Fatalf("FastForwardRatchetKey: %v", err)
	}
	step := append([]byte(nil), kCurOrig...)
	for s := int64(0); s <= 4; s++ {
		_, next, err := DeriveAndEraseEntryKeys(step, s)
		if err != nil {
			t.Fatalf("step %d: %v", s, err)
		}
		step = next
	}
	if !bytes.Equal(ff, step) {
		t.Fatalf("FastForwardRatchetKey mismatch: got %x, want %x", ff, step)
	}
}

func TestCanonicalEncodingDeterminismAndDomainSeparation(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC).UnixNano()
	delta := (15 * time.Minute).Nanoseconds()
	a1, a2, a3 := DeriveGenesisAnchors("app-audit", t0, delta)
	if bytes.Equal(a1, a2) || bytes.Equal(a1, a3) || bytes.Equal(a2, a3) {
		t.Fatal("genesis anchors must be distinct")
	}

	key := bytes.Repeat([]byte{0x11}, KeySize)
	msg1 := CanonicalEntry(1, "app-audit", 0, 0, 0, t0, a1, a2)
	msg2 := CanonicalEntry(1, "app-audit", 0, 0, 1, t0, a1, a2)
	if bytes.Equal(msg1, msg2) {
		t.Fatal("distinct seq values must produce distinct canonical encodings")
	}
	mac := ComputeHMAC(key, msg1)
	if !VerifyHMAC(key, msg1, mac) {
		t.Fatal("VerifyHMAC failed on valid MAC")
	}
	mac[0] ^= 0xff
	if VerifyHMAC(key, msg1, mac) {
		t.Fatal("VerifyHMAC accepted tampered MAC")
	}
}

func TestStrictParserI5EdgeCases(t *testing.T) {
	hash64 := strings.Repeat("a", 64)
	validEntry := EntryRecord{
		Type:        TypeEntry,
		Version:     SchemaVersion,
		LogID:       "audit-1",
		SegmentID:   0,
		Epoch:       0,
		Seq:         0,
		TimestampNs: 1700000000000000000,
		PrevTag:     hash64,
		Payload:     json.RawMessage(`{"actor":"alice","action":"login"}`),
		PayloadHash: hash64,
		Tag:         hash64,
	}
	validBytes, err := json.Marshal(validEntry)
	if err != nil {
		t.Fatalf("marshal valid entry: %v", err)
	}
	parsed, err := ParseLineStrict(validBytes)
	if err != nil {
		t.Fatalf("ParseLineStrict rejected valid entry: %v", err)
	}
	if parsed.Type != TypeEntry || parsed.Entry.Seq != 0 {
		t.Fatalf("unexpected parsed entry: %+v", parsed)
	}

	cases := []struct {
		name    string
		line    []byte
		wantErr error
	}{
		{
			name:    "exact duplicate key",
			line:    []byte(`{"type":"ENTRY","version":1,"log_id":"a","segment_id":0,"epoch":0,"seq":0,"seq":1,"timestamp_ns":1,"prev_tag":"` + hash64 + `","payload":{},"payload_hash":"` + hash64 + `","tag":"` + hash64 + `"}`),
			wantErr: ErrDuplicateKey,
		},
		{
			name:    "case-folded duplicate key seq vs SEQ",
			line:    []byte(`{"type":"ENTRY","version":1,"log_id":"a","segment_id":0,"epoch":0,"seq":0,"SEQ":1,"timestamp_ns":1,"prev_tag":"` + hash64 + `","payload":{},"payload_hash":"` + hash64 + `","tag":"` + hash64 + `"}`),
			wantErr: ErrDuplicateKey,
		},
		{
			name:    "case-folded duplicate inside payload",
			line:    []byte(`{"type":"ENTRY","version":1,"log_id":"a","segment_id":0,"epoch":0,"seq":0,"timestamp_ns":1,"prev_tag":"` + hash64 + `","payload":{"user":"a","USER":"b"},"payload_hash":"` + hash64 + `","tag":"` + hash64 + `"}`),
			wantErr: ErrDuplicateKey,
		},
		{
			name:    "wrong-case top-level key SEQ",
			line:    []byte(`{"type":"ENTRY","version":1,"log_id":"a","segment_id":0,"epoch":0,"SEQ":0,"timestamp_ns":1,"prev_tag":"` + hash64 + `","payload":{},"payload_hash":"` + hash64 + `","tag":"` + hash64 + `"}`),
			wantErr: ErrUnknownField,
		},
		{
			name:    "unknown top-level key",
			line:    []byte(`{"type":"ENTRY","version":1,"log_id":"a","segment_id":0,"epoch":0,"seq":0,"timestamp_ns":1,"prev_tag":"` + hash64 + `","payload":{},"payload_hash":"` + hash64 + `","tag":"` + hash64 + `","extra":1}`),
			wantErr: ErrUnknownField,
		},
		{
			name:    "float for int64 field",
			line:    []byte(`{"type":"ENTRY","version":1,"log_id":"a","segment_id":0,"epoch":0,"seq":1.5,"timestamp_ns":1,"prev_tag":"` + hash64 + `","payload":{},"payload_hash":"` + hash64 + `","tag":"` + hash64 + `"}`),
			wantErr: ErrMalformedJSON,
		},
		{
			name:    "int64 overflow",
			line:    []byte(`{"type":"ENTRY","version":1,"log_id":"a","segment_id":0,"epoch":0,"seq":999999999999999999999999,"timestamp_ns":1,"prev_tag":"` + hash64 + `","payload":{},"payload_hash":"` + hash64 + `","tag":"` + hash64 + `"}`),
			wantErr: ErrMalformedJSON,
		},
		{
			name:    "invalid UTF-8",
			line:    []byte{0x7b, 0xff, 0xfe, 0x7d},
			wantErr: ErrInvalidUTF8,
		},
		{
			name:    "trailing garbage",
			line:    append(append([]byte(nil), validBytes...), []byte(` {"extra":true}`)...),
			wantErr: ErrTrailingGarbage,
		},
		{
			name:    "oversize line",
			line:    bytes.Repeat([]byte("a"), MaxLineBytes+1),
			wantErr: ErrOversizeLine,
		},
		{
			name:    "excessive nesting depth",
			line:    []byte(`{"type":"ENTRY","version":1,"log_id":"a","segment_id":0,"epoch":0,"seq":0,"timestamp_ns":1,"prev_tag":"` + hash64 + `","payload":{"a":{"b":{"c":{"d":{"e":{"f":{"g":{"h":1}}}}}}}},"payload_hash":"` + hash64 + `","tag":"` + hash64 + `"}`),
			wantErr: ErrMalformedJSON,
		},
		{
			name:    "non-object payload",
			line:    []byte(`{"type":"ENTRY","version":1,"log_id":"a","segment_id":0,"epoch":0,"seq":0,"timestamp_ns":1,"prev_tag":"` + hash64 + `","payload":[1,2,3],"payload_hash":"` + hash64 + `","tag":"` + hash64 + `"}`),
			wantErr: ErrMalformedJSON,
		},
		{
			name:    "top-level null smuggling for seq",
			line:    []byte(`{"type":"ENTRY","version":1,"log_id":"a","segment_id":0,"epoch":0,"seq":null,"timestamp_ns":1,"prev_tag":"` + hash64 + `","payload":{},"payload_hash":"` + hash64 + `","tag":"` + hash64 + `"}`),
			wantErr: ErrMalformedJSON,
		},
		{
			name:    "top-level null smuggling for payload",
			line:    []byte(`{"type":"ENTRY","version":1,"log_id":"a","segment_id":0,"epoch":0,"seq":0,"timestamp_ns":1,"prev_tag":"` + hash64 + `","payload":null,"payload_hash":"` + hash64 + `","tag":"` + hash64 + `"}`),
			wantErr: ErrMalformedJSON,
		},
		{
			name:    "negative zero for seq",
			line:    []byte(`{"type":"ENTRY","version":1,"log_id":"a","segment_id":0,"epoch":0,"seq":-0,"timestamp_ns":1,"prev_tag":"` + hash64 + `","payload":{},"payload_hash":"` + hash64 + `","tag":"` + hash64 + `"}`),
			wantErr: ErrMalformedJSON,
		},
	}

	// Verify null values INSIDE payload remain allowed.
	validWithNullPayload, err := json.Marshal(EntryRecord{
		Type:        TypeEntry,
		Version:     SchemaVersion,
		LogID:       "audit-1",
		SegmentID:   0,
		Epoch:       0,
		Seq:         0,
		TimestampNs: 1700000000000000000,
		PrevTag:     hash64,
		Payload:     json.RawMessage(`{"actor":"alice","reason":null}`),
		PayloadHash: hash64,
		Tag:         hash64,
	})
	if err != nil {
		t.Fatalf("marshal validWithNullPayload: %v", err)
	}
	if _, err := ParseLineStrict(validWithNullPayload); err != nil {
		t.Fatalf("ParseLineStrict rejected valid nested null in payload: %v", err)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseLineStrict(tc.line)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ParseLineStrict(%s): got err=%v, want %v", tc.name, err, tc.wantErr)
			}
		})
	}
}

func TestAppendWriteErrorPreservesRatchetKey(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	clk := NewFakeClock(t0)
	g, err := NewGenesis("write-err-log", t0, 15*time.Minute)
	if err != nil {
		t.Fatalf("NewGenesis: %v", err)
	}
	lg, err := Init(Config{Dir: dir, SyncMode: SyncNone, Clock: clk}, g)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer lg.SimulateCrash()

	origKey := append([]byte(nil), lg.ratchetKey...)

	// Force a disk write failure by closing the underlying segment file handle.
	_ = lg.segFile.Close()
	clk.Advance(time.Second)
	if _, err := lg.Append(json.RawMessage(`{"event":"fail_write"}`)); err == nil {
		t.Fatal("expected Append to fail on closed segment file")
	}

	// Ratchet key MUST remain intact (NOT zeroed) and nextSeq MUST remain 0.
	if !bytes.Equal(lg.ratchetKey, origKey) {
		t.Fatalf("ratchetKey was corrupted/zeroed on write failure: got %x, want %x", lg.ratchetKey, origKey)
	}
	if lg.nextSeq != 0 {
		t.Fatalf("expected nextSeq=0 after failed write, got %d", lg.nextSeq)
	}
}
