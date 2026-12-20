package statichmac

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"fslog/baselines"
	"fslog/pkg/fslog"
)

// GenesisDigest is the initial chain anchor for B2.
var GenesisDigest = strings.Repeat("0", 64)

// KeyFilename persists the static HMAC key on host H (compromised at t_c).
const KeyFilename = "static_key.hex"

// Logger implements Baseline B2: static-key HMAC-SHA256 chain without key evolution.
type Logger struct {
	mu                sync.Mutex
	dir               string
	key               []byte
	syncMode          fslog.SyncMode
	maxSegmentEntries int64
	clock             fslog.Clock

	segID      int64
	segFile    *os.File
	segEntries int64
	nextSeq    int64
	prevDigest string
	closed     bool
}

// New initializes a B2 static-HMAC logger with key (or generates a random 32-byte key if nil).
func New(cfg baselines.Config, key []byte) (*Logger, []byte, error) {
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, nil, err
	}
	if len(key) == 0 {
		var err error
		key, err = fslog.GenerateRandomKey()
		if err != nil {
			return nil, nil, err
		}
	}
	if err := os.WriteFile(filepath.Join(cfg.Dir, KeyFilename), []byte(hex.EncodeToString(key)), 0o600); err != nil {
		return nil, nil, err
	}
	clk := cfg.Clock
	if clk == nil {
		clk = fslog.NewSystemClock()
	}
	l := &Logger{
		dir:               cfg.Dir,
		key:               append([]byte(nil), key...),
		syncMode:          cfg.SyncMode,
		maxSegmentEntries: cfg.MaxSegmentEntries,
		clock:             clk,
		segID:             0,
		nextSeq:           0,
		prevDigest:        GenesisDigest,
	}
	if err := l.openSegmentLocked(0); err != nil {
		return nil, nil, err
	}
	return l, append([]byte(nil), key...), nil
}

// ComputeMAC computes HMAC-SHA256(key, seq || timestamp_ns || prev_digest || payload).
func ComputeMAC(key []byte, seq, tsNs int64, prevDigest string, payload []byte) string {
	m := hmac.New(sha256.New, key)
	var be [8]byte
	binary.BigEndian.PutUint64(be[:], uint64(seq))
	m.Write(be[:])
	binary.BigEndian.PutUint64(be[:], uint64(tsNs))
	m.Write(be[:])
	m.Write([]byte(prevDigest))
	m.Write(payload)
	return hex.EncodeToString(m.Sum(nil))
}

func (l *Logger) Append(payload json.RawMessage) (*baselines.BaselineRecord, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil, fslog.ErrClosed
	}
	if l.maxSegmentEntries > 0 && l.segEntries >= l.maxSegmentEntries {
		if err := l.rotateLocked(); err != nil {
			return nil, err
		}
	}

	tsNs := l.clock.Now().UnixNano()
	seq := l.nextSeq
	tag := ComputeMAC(l.key, seq, tsNs, l.prevDigest, payload)
	rec := baselines.BaselineRecord{
		Seq:         seq,
		TimestampNs: tsNs,
		PrevDigest:  l.prevDigest,
		Payload:     payload,
		Digest:      tag,
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	if _, err := l.segFile.Write(raw); err != nil {
		return nil, err
	}
	if l.syncMode == fslog.SyncEveryEntry {
		if err := l.segFile.Sync(); err != nil {
			return nil, err
		}
	}
	l.nextSeq++
	l.segEntries++
	l.prevDigest = tag
	return &rec, nil
}

func (l *Logger) Rotate() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return fslog.ErrClosed
	}
	return l.rotateLocked()
}

func (l *Logger) rotateLocked() error {
	if l.segFile != nil {
		if l.syncMode != fslog.SyncNone {
			_ = l.segFile.Sync()
		}
		if err := l.segFile.Close(); err != nil {
			return err
		}
		l.segFile = nil
	}
	return l.openSegmentLocked(l.segID + 1)
}

func (l *Logger) openSegmentLocked(id int64) error {
	path := filepath.Join(l.dir, baselines.SegmentFilename(id))
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	l.segID = id
	l.segFile = f
	l.segEntries = 0
	return nil
}

func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	if l.segFile != nil {
		if l.syncMode != fslog.SyncNone {
			_ = l.segFile.Sync()
		}
		err := l.segFile.Close()
		l.segFile = nil
		return err
	}
	return nil
}

// Verify checks the B2 static-HMAC chain permissively across segments in dir.
func Verify(dir string, key []byte) (int64, error) {
	ids, err := baselines.ListSegmentIDs(dir)
	if err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, errors.New("empty log")
	}

	prevDigest := GenesisDigest
	var count int64
	for _, id := range ids {
		f, err := os.Open(filepath.Join(dir, baselines.SegmentFilename(id)))
		if err != nil {
			return 0, err
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 16<<20)
		for sc.Scan() {
			line := sc.Bytes()
			if len(line) == 0 {
				continue
			}
			var rec baselines.BaselineRecord
			if err := json.Unmarshal(line, &rec); err != nil {
				_ = f.Close()
				return 0, err
			}
			if rec.PrevDigest != prevDigest {
				_ = f.Close()
				return 0, fmt.Errorf("HMAC chain broken at seq %d", rec.Seq)
			}
			want := ComputeMAC(key, rec.Seq, rec.TimestampNs, rec.PrevDigest, rec.Payload)
			gotBytes, err1 := hex.DecodeString(rec.Digest)
			wantBytes, err2 := hex.DecodeString(want)
			if err1 != nil || err2 != nil || !hmac.Equal(gotBytes, wantBytes) {
				_ = f.Close()
				return 0, fmt.Errorf("HMAC mismatch at seq %d", rec.Seq)
			}
			prevDigest = rec.Digest
			count++
		}
		if err := sc.Err(); err != nil {
			_ = f.Close()
			return 0, err
		}
		_ = f.Close()
	}
	return count, nil
}

// Query verifies the log and trusts index.json if present (vulnerable to I4).
func Query(dir string, key []byte, contains string) ([]baselines.BaselineRecord, error) {
	if _, err := Verify(dir, key); err != nil {
		return nil, err
	}
	idxPath := filepath.Join(dir, fslog.SidecarIndexFilename)
	if raw, err := os.ReadFile(idxPath); err == nil {
		var idx []baselines.SidecarIndexEntry
		if jErr := json.Unmarshal(raw, &idx); jErr == nil {
			var out []baselines.BaselineRecord
			for _, ie := range idx {
				if contains == "" || strings.Contains(string(ie.Payload), contains) {
					out = append(out, baselines.BaselineRecord{Seq: ie.Seq, Payload: ie.Payload})
				}
			}
			return out, nil
		}
	}
	ids, err := baselines.ListSegmentIDs(dir)
	if err != nil {
		return nil, err
	}
	var out []baselines.BaselineRecord
	for _, id := range ids {
		f, err := os.Open(filepath.Join(dir, baselines.SegmentFilename(id)))
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 16<<20)
		for sc.Scan() {
			var rec baselines.BaselineRecord
			if err := json.Unmarshal(sc.Bytes(), &rec); err == nil {
				if contains == "" || strings.Contains(string(rec.Payload), contains) {
					out = append(out, rec)
				}
			}
		}
		_ = f.Close()
	}
	return out, nil
}
