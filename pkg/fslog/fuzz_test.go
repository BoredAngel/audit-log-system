package fslog_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fslog/pkg/fslog"
)

func FuzzParseLine(f *testing.F) {
	hash64 := strings.Repeat("a", 64)
	validEntry, _ := json.Marshal(fslog.EntryRecord{
		Type:        fslog.TypeEntry,
		Version:     fslog.SchemaVersion,
		LogID:       "fuzz-log",
		SegmentID:   0,
		Epoch:       0,
		Seq:         0,
		TimestampNs: 1700000000000000000,
		PrevTag:     hash64,
		Payload:     json.RawMessage(`{"k":"v"}`),
		PayloadHash: hash64,
		Tag:         hash64,
	})
	f.Add(validEntry)
	f.Add([]byte(`{"type":"ENTRY","seq":1,"SEQ":2}`))
	f.Add([]byte(`{"type":"EPOCH_SEAL","epoch":99999999999999999999999}`))
	f.Add([]byte{0x7b, 0xff, 0xfe, 0x7d})
	f.Add([]byte(`{"a":{"b":{"c":{"d":{"e":{"f":{"g":{"h":{"i":1}}}}}}}}}`))
	f.Add([]byte(``))

	f.Fuzz(func(t *testing.T, data []byte) {
		// Must never panic, hang, or OOM on arbitrary adversarial bytes.
		_, _ = fslog.ParseLineStrict(data)
	})
}

func FuzzVerifySegmentBytes(f *testing.F) {
	t0 := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	g, err := fslog.NewGenesis("fuzz-seg", t0, 15*time.Minute)
	if err != nil {
		f.Fatalf("NewGenesis: %v", err)
	}

	// Seed with a valid single-segment byte stream plus hostile seeds.
	dir := f.TempDir()
	clk := fslog.NewFakeClock(t0)
	lg, err := fslog.Init(fslog.Config{Dir: dir, SyncMode: fslog.SyncNone, Clock: clk}, g)
	if err == nil {
		clk.Advance(time.Second)
		_, _ = lg.Append(json.RawMessage(`{"actor":"fuzz"}`))
		clk.Advance(15 * time.Minute)
		_, _ = lg.Append(json.RawMessage(`{"actor":"fuzz2"}`))
		_ = lg.Close()
		if raw, rErr := os.ReadFile(filepath.Join(dir, fslog.SegmentFilename(0))); rErr == nil {
			f.Add(raw)
		}
	}

	f.Add([]byte(`{"type":"SEGMENT_HEADER"}` + "\n"))
	f.Add([]byte(`not json at all` + "\n"))
	f.Add([]byte(`{"type":"ENTRY","epoch":100000000}` + "\n"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		// Must fail closed cleanly with zero panics or unbounded allocations.
		_, _ = fslog.VerifySegmentBytes(g, data, fslog.AblationOptions{})
	})
}
