package fslog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"time"

	"fslog/pkg/witness"
)

// SyncMode configures fsync durability behavior for segment writes.
type SyncMode int

const (
	// SyncNone relies on OS page cache for entries and seals (highest throughput; crash loss window exists).
	SyncNone SyncMode = iota
	// SyncEpoch fsyncs segment files on every EPOCH_SEAL, SEGMENT_HEADER, and SEGMENT_CLOSE.
	SyncEpoch
	// SyncEveryEntry fsyncs the segment file on every ENTRY as well as epoch/segment boundaries.
	SyncEveryEntry
)

func (m SyncMode) String() string {
	switch m {
	case SyncNone:
		return "SyncNone"
	case SyncEpoch:
		return "SyncEpoch"
	case SyncEveryEntry:
		return "SyncEveryEntry"
	default:
		return fmt.Sprintf("SyncMode(%d)", int(m))
	}
}

// Config controls Logger behavior.
type Config struct {
	Dir               string
	SyncMode          SyncMode
	PersistEveryN     int           // 0 uses defaults: 1 for SyncEveryEntry, 64 for SyncNone/SyncEpoch
	MaxSegmentBytes   int64         // 0 disables byte-based auto-rotation
	MaxSegmentEntries int64         // 0 disables entry-count auto-rotation
	MaxCatchupEpochs  int64         // 0 defaults to MaxCatchupEpochs (1,000,000)
	MaxBackwardDrift  time.Duration // 0 defaults to DefaultMaxBackwardDrift (500ms)
	Clock             Clock         // nil defaults to SystemClock
	Witness           witness.Witness
	WitnessRetryWait  time.Duration
}

// Logger is a thread-safe, synchronous forward-secure audit logger implementing I1–I5.
type Logger struct {
	mu sync.Mutex

	dir               string
	logID             string
	t0Ns              int64
	epochDurationNs   int64
	syncMode          SyncMode
	persistEveryN     int
	maxSegmentBytes   int64
	maxSegmentEntries int64
	maxCatchupEpochs  int64
	clock             Clock
	clockGuard        *ClockGuard

	// Active forward-secure cryptographic state (E_e is NEVER stored here).
	currentEpoch int64
	nextEpochKey []byte // E_{e+1}
	sealKey      []byte // K^{seal}_e
	segKey       []byte // K^{seg}_e
	ratchetKey   []byte // K_cur (for nextSeq)
	ratchetSeq   int64  // persisted checkpoint seq (s_p)

	// Running chain & segment state.
	segID           int64
	segFile         *os.File
	segBytes        int64
	segEntries      int64
	nextSeq         int64
	lastEntryTag    []byte
	lastRecordTag   []byte
	lastSealEpoch   int64
	lastSealTag     []byte
	epochFirstSeq   int64
	epochLastSeq    int64
	epochEntryCount int64

	// Recovery metrics & witness queue.
	tornLinesTruncated int64
	witnessQueue       *witness.AsyncAnchorQueue
	closed             bool
}

// Init creates a brand-new forward-secure log directory from Genesis.
// E_0 is decoded, used to derive epoch 0 subkeys, and immediately erased via ZeroBytes.
// Host H does NOT write genesis.json to disk.
func Init(cfg Config, g Genesis) (*Logger, error) {
	if err := g.Validate(); err != nil {
		return nil, err
	}
	if cfg.Dir == "" {
		return nil, fmt.Errorf("%w: Dir is required", ErrInvalidConfig)
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, err
	}
	statePath := filepath.Join(cfg.Dir, StateFilename)
	if _, err := os.Stat(statePath); err == nil {
		return nil, fmt.Errorf("%w: state.json already exists in %s; use Open instead", ErrInvalidState, cfg.Dir)
	}

	e0, err := DecodeHashHex(g.E0Hex)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidGenesis, err)
	}
	// Derive epoch 0 keys and immediately erase E_0 before any record is written (§3.2).
	ek, err := DeriveAndEraseEpochKeys(e0, 0)
	if err != nil {
		return nil, err
	}

	entryAnchor, sealAnchor, segAnchor := DeriveGenesisAnchors(g.LogID, g.T0Ns, g.EpochDurationNs)

	l := newBaseLogger(cfg, g.LogID, g.T0Ns, g.EpochDurationNs, g.T0Ns)
	l.currentEpoch = 0
	l.nextEpochKey = ek.NextEpochKey
	l.sealKey = ek.SealKey
	l.segKey = ek.SegKey
	l.ratchetKey = ek.EntryInitKey
	l.ratchetSeq = 0

	l.segID = 0
	l.nextSeq = 0
	l.lastEntryTag = entryAnchor
	l.lastRecordTag = segAnchor
	l.lastSealEpoch = -1
	l.lastSealTag = sealAnchor
	l.epochFirstSeq = -1
	l.epochLastSeq = -1
	l.epochEntryCount = 0

	if err := l.openSegmentWithHeaderLocked(0, -1, segAnchor); err != nil {
		l.zeroSecretsLocked()
		return nil, err
	}
	if err := l.persistStateLocked(); err != nil {
		_ = l.segFile.Close()
		l.zeroSecretsLocked()
		return nil, err
	}

	// If current wall clock is already past epoch 0, validate clock & catch up epochs cleanly.
	wallNs, hasMono, monoNs := ReadClock(l.clock)
	if wallNs < g.T0Ns {
		_ = l.segFile.Close()
		l.zeroSecretsLocked()
		return nil, ErrClockRollback
	}
	if err := l.clockGuard.ValidateAndAdvance(wallNs, hasMono, monoNs, g.T0Ns); err != nil {
		_ = l.segFile.Close()
		l.zeroSecretsLocked()
		return nil, err
	}
	targetEpoch := EpochForTimestamp(l.t0Ns, l.epochDurationNs, wallNs)
	if targetEpoch > 0 {
		if err := l.advanceEpochsLocked(targetEpoch); err != nil {
			_ = l.segFile.Close()
			l.zeroSecretsLocked()
			return nil, err
		}
	}

	return l, nil
}

// Open restarts an existing logger from state.json (without requiring genesis.json / E_0).
// It truncates any torn trailing line on the last segment, fast-forwards K_cur to last_seq+1,
// opens a linked successor segment, and emits catch-up epoch seals if downtime spanned epochs.
func Open(cfg Config) (*Logger, error) {
	if cfg.Dir == "" {
		return nil, fmt.Errorf("%w: Dir is required", ErrInvalidConfig)
	}
	statePath := filepath.Join(cfg.Dir, StateFilename)
	rawState, err := os.ReadFile(statePath)
	if err != nil {
		return nil, fmt.Errorf("%w: read state.json: %v", ErrInvalidState, err)
	}
	var st State
	dec := json.NewDecoder(bytes.NewReader(rawState))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return nil, fmt.Errorf("%w: parse state.json: %v", ErrInvalidState, err)
	}
	if err := st.Validate(); err != nil {
		return nil, err
	}

	// Check clock before modifying any file on disk (fail-stop on rollback without state damage).
	clk := cfg.Clock
	if clk == nil {
		clk = NewSystemClock()
	}
	minEpochStart, err := EpochStartNs(st.T0Ns, st.EpochDurationNs, st.CurrentEpoch)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidState, err)
	}
	guard := NewClockGuard(st.HighWaterTsNs, cfg.MaxBackwardDrift)
	wallNs, hasMono, monoNs := ReadClock(clk)
	if err := guard.ValidateAndAdvance(wallNs, hasMono, monoNs, minEpochStart); err != nil {
		return nil, err
	}

	maxCatchup := cfg.MaxCatchupEpochs
	if maxCatchup <= 0 {
		maxCatchup = MaxCatchupEpochs
	}
	targetEpoch := EpochForTimestamp(st.T0Ns, st.EpochDurationNs, wallNs)
	if targetEpoch-st.CurrentEpoch > maxCatchup {
		return nil, fmt.Errorf("%w: downtime jump %d epochs exceeds limit %d", ErrDowntimeExceeded, targetEpoch-st.CurrentEpoch, maxCatchup)
	}

	// Enumerate existing segments.
	segIDs, err := listSegmentIDs(cfg.Dir)
	if err != nil {
		return nil, err
	}
	if len(segIDs) == 0 {
		return nil, fmt.Errorf("%w: state.json present but no segments found", ErrEmptyLog)
	}
	for i, id := range segIDs {
		if int64(i) != id {
			return nil, fmt.Errorf("%w: missing segment %d before %d", ErrSegmentLinkBroken, i, id)
		}
	}
	lastSegID := segIDs[len(segIDs)-1]
	lastSegPath := filepath.Join(cfg.Dir, SegmentFilename(lastSegID))

	// Truncate torn trailing line on the last segment if crash occurred mid-write (§3.5).
	tornCount, err := truncateTornTail(lastSegPath)
	if err != nil {
		return nil, err
	}
	// If a crash occurred before or mid-write of line 1 (SEGMENT_HEADER) on a rotated
	// trailing segment (>0), discard the empty file and recover from the prior segment.
	if len(segIDs) > 1 {
		if fi, statErr := os.Stat(lastSegPath); statErr == nil && fi.Size() == 0 {
			if remErr := os.Remove(lastSegPath); remErr != nil {
				return nil, remErr
			}
			segIDs = segIDs[:len(segIDs)-1]
			lastSegID = segIDs[len(segIDs)-1]
		}
	}

	// Reconstruct exact chain & open-epoch stats from existing segments back to the last EPOCH_SEAL.
	scan, err := scanSegmentsForRecovery(cfg.Dir, segIDs, st.LogID)
	if err != nil {
		return nil, err
	}

	// Check high-water timestamp against last on-disk entry timestamp as well.
	if scan.lastEntryTsNs > guard.HighWaterWallNs() {
		guard = NewClockGuard(scan.lastEntryTsNs, cfg.MaxBackwardDrift)
		if err := guard.ValidateAndAdvance(wallNs, hasMono, monoNs, minEpochStart); err != nil {
			return nil, err
		}
	}

	// Decode keys from state.json.
	nextE, err := DecodeHashHex(st.NextEpochKeyHex)
	if err != nil {
		return nil, err
	}
	sealK, err := DecodeHashHex(st.SealKeyHex)
	if err != nil {
		ZeroBytes(nextE)
		return nil, err
	}
	segK, err := DecodeHashHex(st.SegKeyHex)
	if err != nil {
		ZeroBytes(nextE)
		ZeroBytes(sealK)
		return nil, err
	}
	ratchetK, err := DecodeHashHex(st.RatchetKeyHex)
	if err != nil {
		ZeroBytes(nextE)
		ZeroBytes(sealK)
		ZeroBytes(segK)
		return nil, err
	}

	zeroAll := func() {
		ZeroBytes(nextE)
		ZeroBytes(sealK)
		ZeroBytes(segK)
		ZeroBytes(ratchetK)
	}

	effectiveEpoch := st.CurrentEpoch
	switch {
	case scan.lastSealEpoch > st.CurrentEpoch:
		zeroAll()
		return nil, fmt.Errorf("%w: on-disk last_seal_epoch %d > state current_epoch %d", ErrInvalidState, scan.lastSealEpoch, st.CurrentEpoch)

	case scan.lastSealEpoch == st.CurrentEpoch:
		// Crash occurred AFTER EPOCH_SEAL(e) reached disk but BEFORE state.json was updated to e+1.
		// Recover cleanly by advancing to epoch e+1 using st.NextEpochKeyHex (E_{e+1}).
		if scan.epochEntryCount != 0 {
			zeroAll()
			return nil, fmt.Errorf("%w: unexpected open entries (%d) after EPOCH_SEAL(%d) with stale state.json", ErrInvalidState, scan.epochEntryCount, scan.lastSealEpoch)
		}
		effectiveEpoch = st.CurrentEpoch + 1
		newMinEpochStart, err := EpochStartNs(st.T0Ns, st.EpochDurationNs, effectiveEpoch)
		if err != nil {
			zeroAll()
			return nil, fmt.Errorf("%w: %v", ErrInvalidState, err)
		}
		if wallNs < newMinEpochStart {
			zeroAll()
			return nil, ErrClockRollback
		}
		ek, err := DeriveAndEraseEpochKeys(nextE, effectiveEpoch)
		if err != nil {
			zeroAll()
			return nil, err
		}
		ZeroBytes(sealK)
		ZeroBytes(segK)
		ZeroBytes(ratchetK)
		nextE = ek.NextEpochKey
		sealK = ek.SealKey
		segK = ek.SegKey
		ratchetK = ek.EntryInitKey

	default:
		// Normal recovery within st.CurrentEpoch: fast-forward K_cur if entries were written after s_p.
		if st.RatchetSeq > scan.nextSeq {
			zeroAll()
			return nil, fmt.Errorf("%w: state ratchet_seq %d ahead of on-disk next_seq %d", ErrInvalidState, st.RatchetSeq, scan.nextSeq)
		}
		if st.RatchetSeq < scan.nextSeq {
			ff, err := FastForwardRatchetKey(ratchetK, st.RatchetSeq, scan.nextSeq-1)
			if err != nil {
				ZeroBytes(nextE)
				ZeroBytes(sealK)
				ZeroBytes(segK)
				return nil, err
			}
			ratchetK = ff
		}
	}

	cfg.Clock = clk
	l := newBaseLogger(cfg, st.LogID, st.T0Ns, st.EpochDurationNs, guard.HighWaterWallNs())
	l.clockGuard = guard
	l.currentEpoch = effectiveEpoch
	l.nextEpochKey = nextE
	l.sealKey = sealK
	l.segKey = segK
	l.ratchetKey = ratchetK
	l.ratchetSeq = scan.nextSeq

	l.segID = lastSegID + 1
	l.nextSeq = scan.nextSeq
	l.lastEntryTag = scan.lastEntryTag
	l.lastRecordTag = scan.lastRecordTag
	l.lastSealEpoch = scan.lastSealEpoch
	l.lastSealTag = scan.lastSealTag
	l.epochFirstSeq = scan.epochFirstSeq
	l.epochLastSeq = scan.epochLastSeq
	l.epochEntryCount = scan.epochEntryCount
	l.tornLinesTruncated = tornCount

	// Open successor segment linking prev_close_tag to the last valid record tag of lastSegID.
	if err := l.openSegmentWithHeaderLocked(l.segID, lastSegID, scan.lastRecordTag); err != nil {
		l.zeroSecretsLocked()
		return nil, err
	}

	// Persist aligned ratchet checkpoint if fast-forward occurred.
	if err := l.persistStateLocked(); err != nil {
		_ = l.segFile.Close()
		l.zeroSecretsLocked()
		return nil, err
	}

	// Emit catch-up EPOCH_SEALs if host woke up in a later epoch (e.g. crash at 5 -> restart at 8).
	if targetEpoch > l.currentEpoch {
		if err := l.advanceEpochsLocked(targetEpoch); err != nil {
			_ = l.segFile.Close()
			l.zeroSecretsLocked()
			return nil, err
		}
	}

	return l, nil
}

func newBaseLogger(cfg Config, logID string, t0Ns, deltaNs, highWaterNs int64) *Logger {
	persistN := cfg.PersistEveryN
	if persistN <= 0 {
		if cfg.SyncMode == SyncEveryEntry {
			persistN = 1
		} else {
			persistN = 64
		}
	}
	maxCatchup := cfg.MaxCatchupEpochs
	if maxCatchup <= 0 {
		maxCatchup = MaxCatchupEpochs
	}
	clk := cfg.Clock
	if clk == nil {
		clk = NewSystemClock()
	}
	var wq *witness.AsyncAnchorQueue
	if cfg.Witness != nil {
		wq = witness.NewAsyncAnchorQueue(cfg.Witness, 256, cfg.WitnessRetryWait)
	}
	return &Logger{
		dir:               cfg.Dir,
		logID:             logID,
		t0Ns:              t0Ns,
		epochDurationNs:   deltaNs,
		syncMode:          cfg.SyncMode,
		persistEveryN:     persistN,
		maxSegmentBytes:   cfg.MaxSegmentBytes,
		maxSegmentEntries: cfg.MaxSegmentEntries,
		maxCatchupEpochs:  maxCatchup,
		clock:             clk,
		clockGuard:        NewClockGuard(highWaterNs, cfg.MaxBackwardDrift),
		witnessQueue:      wq,
	}
}

// Append synchronously ratchets the entry key, MACs the canonical entry, writes it to the
// active segment, zeroes K_cur and K^{mac}, and checkpoints state.json every PersistEveryN entries.
func (l *Logger) Append(rawPayload json.RawMessage) (*EntryRecord, error) {
	compacted, err := ValidateAndCompactPayload(rawPayload)
	if err != nil {
		return nil, err
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return nil, ErrClosed
	}

	minEpochStart, err := EpochStartNs(l.t0Ns, l.epochDurationNs, l.currentEpoch)
	if err != nil {
		return nil, err
	}
	wallNs, hasMono, monoNs := ReadClock(l.clock)
	if err := l.clockGuard.ValidateAndAdvance(wallNs, hasMono, monoNs, minEpochStart); err != nil {
		return nil, err
	}

	targetEpoch := EpochForTimestamp(l.t0Ns, l.epochDurationNs, wallNs)
	if targetEpoch > l.currentEpoch {
		if err := l.advanceEpochsLocked(targetEpoch); err != nil {
			return nil, err
		}
	}

	// Check auto-rotation AFTER epoch advancement so epoch-boundary rotations use K^{seg}_{targetEpoch} (§3.3).
	if (l.maxSegmentBytes > 0 && l.segBytes >= l.maxSegmentBytes) ||
		(l.maxSegmentEntries > 0 && l.segEntries >= l.maxSegmentEntries) {
		if err := l.rotateLocked(); err != nil {
			return nil, err
		}
	}

	seq := l.nextSeq
	payloadHash := SHA256Bytes(compacted)

	// Per-entry ratchet with key separation; erase old l.ratchetKey ONLY after disk write succeeds (§3.2).
	macKey, nextRatchetKey, err := DeriveEntryKeys(l.ratchetKey, seq)
	if err != nil {
		return nil, err
	}
	canonical := CanonicalEntry(
		SchemaVersion,
		l.logID,
		l.segID,
		l.currentEpoch,
		seq,
		wallNs,
		l.lastEntryTag,
		payloadHash,
	)
	tag := ComputeHMAC(macKey, canonical)
	ZeroBytes(macKey)

	rec := EntryRecord{
		Type:        TypeEntry,
		Version:     SchemaVersion,
		LogID:       l.logID,
		SegmentID:   l.segID,
		Epoch:       l.currentEpoch,
		Seq:         seq,
		TimestampNs: wallNs,
		PrevTag:     EncodeHex(l.lastEntryTag),
		Payload:     json.RawMessage(compacted),
		PayloadHash: EncodeHex(payloadHash),
		Tag:         EncodeHex(tag),
	}

	// Write entry BEFORE erasing old ratchetKey and persisting advanced ratchet state (§3.5).
	if err := l.writeRecordLocked(rec, l.syncMode == SyncEveryEntry); err != nil {
		ZeroBytes(nextRatchetKey)
		return nil, err
	}

	ZeroBytes(l.ratchetKey)
	l.ratchetKey = nextRatchetKey
	l.nextSeq++
	l.lastEntryTag = tag
	l.lastRecordTag = tag
	l.segEntries++
	if l.epochEntryCount == 0 {
		l.epochFirstSeq = seq
	}
	l.epochLastSeq = seq
	l.epochEntryCount++

	if l.nextSeq%int64(l.persistEveryN) == 0 {
		if err := l.persistStateLocked(); err != nil {
			return &rec, err
		}
	}

	return &rec, nil
}

// AdvanceToNow seals any completed epochs up to the current clock time (including empty epochs).
func (l *Logger) AdvanceToNow() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return ErrClosed
	}
	minEpochStart, err := EpochStartNs(l.t0Ns, l.epochDurationNs, l.currentEpoch)
	if err != nil {
		return err
	}
	wallNs, hasMono, monoNs := ReadClock(l.clock)
	if err := l.clockGuard.ValidateAndAdvance(wallNs, hasMono, monoNs, minEpochStart); err != nil {
		return err
	}
	targetEpoch := EpochForTimestamp(l.t0Ns, l.epochDurationNs, wallNs)
	if targetEpoch > l.currentEpoch {
		return l.advanceEpochsLocked(targetEpoch)
	}
	return nil
}

// Rotate explicitly closes the active segment with close_reason="ROTATE" and opens the next segment.
// If the clock has crossed an epoch boundary, pending EPOCH_SEALs are written first (§3.3).
func (l *Logger) Rotate() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return ErrClosed
	}
	minEpochStart, err := EpochStartNs(l.t0Ns, l.epochDurationNs, l.currentEpoch)
	if err != nil {
		return err
	}
	wallNs, hasMono, monoNs := ReadClock(l.clock)
	if err := l.clockGuard.ValidateAndAdvance(wallNs, hasMono, monoNs, minEpochStart); err != nil {
		return err
	}
	targetEpoch := EpochForTimestamp(l.t0Ns, l.epochDurationNs, wallNs)
	if targetEpoch > l.currentEpoch {
		if err := l.advanceEpochsLocked(targetEpoch); err != nil {
			return err
		}
	}
	return l.rotateLocked()
}

// Close cleanly shuts down the logger: writes SEGMENT_CLOSE("SHUTDOWN"), syncs, persists state.json,
// flushes the witness queue, and zeroes all in-memory keys.
func (l *Logger) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true

	var firstErr error
	if l.segFile != nil {
		if err := l.writeSegmentCloseLocked(CloseReasonShutdown); err != nil {
			firstErr = err
		}
		if err := l.segFile.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		l.segFile = nil
	}
	if err := l.persistStateLocked(); err != nil && firstErr == nil {
		firstErr = err
	}
	l.zeroSecretsLocked()
	wq := l.witnessQueue
	l.mu.Unlock()

	if wq != nil {
		wq.Flush(2 * time.Second)
	}
	return firstErr
}

// SimulateCrash closes the active OS file handle immediately WITHOUT writing SEGMENT_CLOSE,
// WITHOUT persisting state.json, and zeroes in-memory keys. Used in tests to simulate kill -9
// cleanly (including on Windows where open file handles block directory cleanup).
func (l *Logger) SimulateCrash() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	var err error
	if l.segFile != nil {
		err = l.segFile.Close()
		l.segFile = nil
	}
	l.zeroSecretsLocked()
	wq := l.witnessQueue
	l.mu.Unlock()

	if wq != nil {
		wq.Flush(200 * time.Millisecond)
	}
	return err
}

// TornLinesTruncated returns the number of incomplete trailing lines truncated during Open.
func (l *Logger) TornLinesTruncated() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.tornLinesTruncated
}

// WitnessBacklog returns the number of epoch anchors still awaiting witness acknowledgment.
func (l *Logger) WitnessBacklog() int64 {
	if l.witnessQueue == nil {
		return 0
	}
	return l.witnessQueue.Backlog()
}

// CurrentEpoch returns the active epoch index.
func (l *Logger) CurrentEpoch() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.currentEpoch
}

// NextSeq returns the next sequence number to be assigned.
func (l *Logger) NextSeq() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.nextSeq
}

// ActiveSegmentID returns the currently open segment ID.
func (l *Logger) ActiveSegmentID() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.segID
}

func (l *Logger) advanceEpochsLocked(targetEpoch int64) error {
	if targetEpoch-l.currentEpoch > l.maxCatchupEpochs {
		return fmt.Errorf("%w: epoch jump %d exceeds limit %d", ErrDowntimeExceeded, targetEpoch-l.currentEpoch, l.maxCatchupEpochs)
	}
	for l.currentEpoch < targetEpoch {
		e := l.currentEpoch

		// 1. Emit EPOCH_SEAL(e) using K^{seal}_e (even when entry_count == 0 — I1).
		firstSeq := l.epochFirstSeq
		lastSeq := l.epochLastSeq
		if l.epochEntryCount == 0 {
			firstSeq = -1
			lastSeq = -1
		}
		canonical := CanonicalEpochSeal(
			SchemaVersion,
			l.logID,
			l.segID,
			e,
			firstSeq,
			lastSeq,
			l.epochEntryCount,
			l.lastEntryTag,
			l.lastSealTag,
		)
		sealMAC := ComputeHMAC(l.sealKey, canonical)
		sealRec := EpochSealRecord{
			Type:        TypeEpochSeal,
			Version:     SchemaVersion,
			LogID:       l.logID,
			SegmentID:   l.segID,
			Epoch:       e,
			FirstSeq:    firstSeq,
			LastSeq:     lastSeq,
			EntryCount:  l.epochEntryCount,
			HeadTag:     EncodeHex(l.lastEntryTag),
			PrevSealTag: EncodeHex(l.lastSealTag),
			SealMAC:     EncodeHex(sealMAC),
		}

		syncSeal := l.syncMode == SyncEpoch || l.syncMode == SyncEveryEntry
		if err := l.writeRecordLocked(sealRec, syncSeal); err != nil {
			return err
		}

		l.lastSealEpoch = e
		l.lastSealTag = sealMAC
		l.lastRecordTag = sealMAC

		// 2. Non-blocking anchor delivery to optional external witness W.
		if l.witnessQueue != nil {
			l.witnessQueue.Enqueue(witness.Anchor{
				LogID:      l.logID,
				Epoch:      e,
				LastSeq:    lastSeq,
				HeadTagHex: sealRec.HeadTag,
				SealMACHex: sealRec.SealMAC,
			})
		}

		// 3. Derive epoch e+1 subkeys from E_{e+1}, immediately erasing E_{e+1}, K^{seal}_e, K^{seg}_e, and K_cur (§3.2).
		ek, err := DeriveAndEraseEpochKeys(l.nextEpochKey, e+1)
		if err != nil {
			return err
		}
		ZeroBytes(l.sealKey)
		ZeroBytes(l.segKey)
		ZeroBytes(l.ratchetKey)

		l.currentEpoch = e + 1
		l.nextEpochKey = ek.NextEpochKey
		l.sealKey = ek.SealKey
		l.segKey = ek.SegKey
		l.ratchetKey = ek.EntryInitKey
		l.ratchetSeq = l.nextSeq
		l.epochFirstSeq = -1
		l.epochLastSeq = -1
		l.epochEntryCount = 0

		// 4. Atomically persist state.json at every epoch boundary.
		if err := l.persistStateLocked(); err != nil {
			return err
		}
	}
	return nil
}

func (l *Logger) rotateLocked() error {
	prevSegID := l.segID
	if err := l.writeSegmentCloseLocked(CloseReasonRotate); err != nil {
		return err
	}
	if err := l.segFile.Close(); err != nil {
		return err
	}
	l.segFile = nil

	nextSegID := prevSegID + 1
	if err := l.openSegmentWithHeaderLocked(nextSegID, prevSegID, l.lastRecordTag); err != nil {
		return err
	}
	return nil
}

func (l *Logger) openSegmentWithHeaderLocked(segID, prevSegID int64, prevCloseTag []byte) error {
	path := filepath.Join(l.dir, SegmentFilename(segID))
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	l.segFile = f
	l.segID = segID
	l.segBytes = 0
	l.segEntries = 0

	canonical := CanonicalSegmentHeader(
		SchemaVersion,
		l.logID,
		segID,
		prevSegID,
		prevCloseTag,
		l.currentEpoch,
		l.nextSeq,
		l.lastEntryTag,
		l.lastSealEpoch,
		l.lastSealTag,
	)
	tag := ComputeHMAC(l.segKey, canonical)
	hdr := SegmentHeaderRecord{
		Type:          TypeSegmentHeader,
		Version:       SchemaVersion,
		LogID:         l.logID,
		SegmentID:     segID,
		PrevSegmentID: prevSegID,
		PrevCloseTag:  EncodeHex(prevCloseTag),
		StartEpoch:    l.currentEpoch,
		StartNextSeq:  l.nextSeq,
		PrevEntryTag:  EncodeHex(l.lastEntryTag),
		PrevSealEpoch: l.lastSealEpoch,
		PrevSealTag:   EncodeHex(l.lastSealTag),
		Tag:           EncodeHex(tag),
	}
	syncHdr := l.syncMode == SyncEpoch || l.syncMode == SyncEveryEntry
	if err := l.writeRecordLocked(hdr, syncHdr); err != nil {
		_ = f.Close()
		l.segFile = nil
		return err
	}
	l.lastRecordTag = tag
	return nil
}

func (l *Logger) writeSegmentCloseLocked(reason string) error {
	canonical := CanonicalSegmentClose(
		SchemaVersion,
		l.logID,
		l.segID,
		l.currentEpoch,
		reason,
		l.segEntries,
		l.nextSeq,
		l.lastEntryTag,
		l.lastSealEpoch,
		l.lastSealTag,
	)
	tag := ComputeHMAC(l.segKey, canonical)
	rec := SegmentCloseRecord{
		Type:          TypeSegmentClose,
		Version:       SchemaVersion,
		LogID:         l.logID,
		SegmentID:     l.segID,
		Epoch:         l.currentEpoch,
		CloseReason:   reason,
		EntryCount:    l.segEntries,
		FinalNextSeq:  l.nextSeq,
		FinalEntryTag: EncodeHex(l.lastEntryTag),
		LastSealEpoch: l.lastSealEpoch,
		LastSealTag:   EncodeHex(l.lastSealTag),
		Tag:           EncodeHex(tag),
	}
	syncClose := l.syncMode == SyncEpoch || l.syncMode == SyncEveryEntry
	if err := l.writeRecordLocked(rec, syncClose); err != nil {
		return err
	}
	l.lastRecordTag = tag
	return nil
}

func (l *Logger) writeRecordLocked(rec any, syncFile bool) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	// Disable HTML escaping so json.RawMessage payloads containing '<', '>', '&', U+2028, or U+2029
	// are written byte-for-byte identically to json.Compact output used for payload_hash.
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rec); err != nil {
		return err
	}
	n, err := l.segFile.Write(buf.Bytes())
	if err != nil {
		return err
	}
	l.segBytes += int64(n)
	if syncFile {
		if err := l.segFile.Sync(); err != nil {
			return err
		}
	}
	return nil
}

func (l *Logger) persistStateLocked() error {
	st := State{
		SchemaVersion:   SchemaVersion,
		LogID:           l.logID,
		T0Ns:            l.t0Ns,
		EpochDurationNs: l.epochDurationNs,
		CurrentEpoch:    l.currentEpoch,
		NextEpochKeyHex: EncodeHex(l.nextEpochKey),
		SealKeyHex:      EncodeHex(l.sealKey),
		SegKeyHex:       EncodeHex(l.segKey),
		RatchetKeyHex:   EncodeHex(l.ratchetKey),
		RatchetSeq:      l.nextSeq,
		HighWaterTsNs:   l.clockGuard.HighWaterWallNs(),
	}
	l.ratchetSeq = l.nextSeq

	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')

	dst := filepath.Join(l.dir, StateFilename)
	tmp := dst + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	syncDirBestEffort(l.dir)
	return nil
}

func (l *Logger) zeroSecretsLocked() {
	ZeroBytes(l.nextEpochKey)
	ZeroBytes(l.sealKey)
	ZeroBytes(l.segKey)
	ZeroBytes(l.ratchetKey)
}

func syncDirBestEffort(dir string) {
	if runtime.GOOS == "windows" {
		return
	}
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

func listSegmentIDs(dir string) ([]int64, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if id, ok := ParseSegmentFilename(e.Name()); ok {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids, nil
}

// truncateTornTail checks whether path ends without a '\n'; if so, truncates back to
// the byte immediately following the last complete '\n' (§3.5).
func truncateTornTail(path string) (int64, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	size := info.Size()
	if size == 0 {
		return 0, nil
	}

	var lastByte [1]byte
	if _, err := f.ReadAt(lastByte[:], size-1); err != nil {
		return 0, err
	}
	if lastByte[0] == '\n' {
		return 0, nil
	}

	// Scan backwards to find the last newline.
	const chunkSize = 4096
	pos := size
	var truncPos int64 = 0
	buf := make([]byte, chunkSize)
	for pos > 0 {
		readLen := int64(chunkSize)
		if pos < readLen {
			readLen = pos
		}
		pos -= readLen
		if _, err := f.ReadAt(buf[:readLen], pos); err != nil && err != io.EOF {
			return 0, err
		}
		if idx := bytes.LastIndexByte(buf[:readLen], '\n'); idx >= 0 {
			truncPos = pos + int64(idx) + 1
			break
		}
	}

	if err := f.Truncate(truncPos); err != nil {
		return 0, err
	}
	if err := f.Sync(); err != nil {
		return 0, err
	}
	return 1, nil
}

type recoveryScan struct {
	nextSeq         int64
	lastEntryTag    []byte
	lastRecordTag   []byte
	lastSealEpoch   int64
	lastSealTag     []byte
	lastEntryTsNs   int64
	epochFirstSeq   int64
	epochLastSeq    int64
	epochEntryCount int64
}

func scanSegmentsForRecovery(dir string, segIDs []int64, expectedLogID string) (recoveryScan, error) {
	// Parse the last segment first to find the latest state; if the current open epoch began
	// in an earlier segment (mid-epoch rotation before crash), walk backwards until we find
	// the last EPOCH_SEAL or segment 0 so epochFirstSeq/epochEntryCount are exact.
	var lastSegRecords []ParsedRecord
	var openEpochSegs [][]ParsedRecord

	for idx := len(segIDs) - 1; idx >= 0; idx-- {
		segPath := filepath.Join(dir, SegmentFilename(segIDs[idx]))
		recs, err := readAllStrictRecords(segPath)
		if err != nil {
			return recoveryScan{}, err
		}
		if len(recs) == 0 {
			return recoveryScan{}, fmt.Errorf("%w: segment %s is empty", ErrMissingSegmentHeader, filepath.Base(segPath))
		}
		if recs[0].Type != TypeSegmentHeader {
			return recoveryScan{}, fmt.Errorf("%w: %s line 1 is %s", ErrMissingSegmentHeader, filepath.Base(segPath), recs[0].Type)
		}
		if recs[0].Header.LogID != expectedLogID {
			return recoveryScan{}, fmt.Errorf("%w: segment log_id mismatch", ErrInvalidLogID)
		}
		if idx == len(segIDs)-1 {
			lastSegRecords = recs
		}
		openEpochSegs = append(openEpochSegs, recs)
		hasSeal := false
		for _, r := range recs {
			if r.Type == TypeEpochSeal {
				hasSeal = true
				break
			}
		}
		if hasSeal {
			break
		}
	}

	// Reverse openEpochSegs to chronological order and replay state tracking.
	for i, j := 0, len(openEpochSegs)-1; i < j; i, j = i+1, j-1 {
		openEpochSegs[i], openEpochSegs[j] = openEpochSegs[j], openEpochSegs[i]
	}

	firstHdr := openEpochSegs[0][0].Header
	lastEntryTag, err := DecodeHashHex(firstHdr.PrevEntryTag)
	if err != nil {
		return recoveryScan{}, err
	}
	lastSealTag, err := DecodeHashHex(firstHdr.PrevSealTag)
	if err != nil {
		return recoveryScan{}, err
	}

	res := recoveryScan{
		nextSeq:         firstHdr.StartNextSeq,
		lastEntryTag:    lastEntryTag,
		lastSealEpoch:   firstHdr.PrevSealEpoch,
		lastSealTag:     lastSealTag,
		epochFirstSeq:   -1,
		epochLastSeq:    -1,
		epochEntryCount: 0,
	}

	for _, recs := range openEpochSegs {
		for _, r := range recs {
			switch r.Type {
			case TypeEntry:
				tag, err := DecodeHashHex(r.Entry.Tag)
				if err != nil {
					return recoveryScan{}, err
				}
				res.nextSeq = r.Entry.Seq + 1
				res.lastEntryTag = tag
				res.lastEntryTsNs = r.Entry.TimestampNs
				if res.epochEntryCount == 0 {
					res.epochFirstSeq = r.Entry.Seq
				}
				res.epochLastSeq = r.Entry.Seq
				res.epochEntryCount++
			case TypeEpochSeal:
				smac, err := DecodeHashHex(r.Seal.SealMAC)
				if err != nil {
					return recoveryScan{}, err
				}
				res.lastSealEpoch = r.Seal.Epoch
				res.lastSealTag = smac
				res.epochFirstSeq = -1
				res.epochLastSeq = -1
				res.epochEntryCount = 0
			}
		}
	}

	lastRec := lastSegRecords[len(lastSegRecords)-1]
	linkTag, err := DecodeHashHex(lastRec.LinkTagHex())
	if err != nil {
		return recoveryScan{}, err
	}
	res.lastRecordTag = linkTag
	return res, nil
}

func readAllStrictRecords(path string) ([]ParsedRecord, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var recs []ParsedRecord
	err = ReadBoundedLines(f, MaxLineBytes, func(lineNum int, line []byte) error {
		rec, pErr := ParseLineStrict(line)
		if pErr != nil {
			var ve *VerifyError
			if errors.As(pErr, &ve) {
				ve.File = filepath.Base(path)
				ve.Line = lineNum
				return ve
			}
			return pErr
		}
		recs = append(recs, rec)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return recs, nil
}
