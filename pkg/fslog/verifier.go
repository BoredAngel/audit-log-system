package fslog

import (
	"bytes"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"fslog/pkg/witness"
)

// AblationOptions selectively disables individual invariants (I1–I5) to measure
// each invariant's contribution in the ablation study (replacing a separate B3 codebase).
type AblationOptions struct {
	DisableI1       bool // Skip mandatory empty-epoch seals, epoch continuity, and staleness
	DisableI2Lower  bool // Skip ts >= EpochStart(e) (allows back-dating, CVE-2023-31439 style)
	DisableI2Upper  bool // Skip ts < EpochStart(e+1) and ts >= prevEntryTs
	DisableI3Links  bool // Skip cross-segment SEGMENT_HEADER/SEGMENT_CLOSE linking & segment ordering
	DisableI4       bool // Trust unauthenticated sidecar index.json in VerifyAndQuery (CVE-2023-31437 style)
	DisableI5Strict bool // Use permissive JSON parser and disable line/depth/epoch-jump bounds
}

// VerifyOptions configures offline verification of a forward-secure log directory.
type VerifyOptions struct {
	Dir         string
	Genesis     Genesis
	Witness     witness.Witness
	GraceEpochs *int64    // Non-nil activates explicit staleness check (ErrLogStale)
	Now         time.Time // Reference time when GraceEpochs != nil (defaults to time.Now())
	Ablation    AblationOptions
}

// VerifyReport summarizes a successful verification run.
type VerifyReport struct {
	LogID           string `json:"log_id"`
	Segments        int    `json:"segments"`
	Entries         int64  `json:"entries"`
	EpochSeals      int64  `json:"epoch_seals"`
	LastSealedEpoch int64  `json:"last_sealed_epoch"`
	LastSeq         int64  `json:"last_seq"`
	WitnessAnchors  int    `json:"witness_anchors"`
}

// SidecarIndexEntry is used ONLY when Ablation.DisableI4 simulates an unauthenticated index.json.
type SidecarIndexEntry struct {
	Seq       int64           `json:"seq"`
	SegmentID int64           `json:"segment_id"`
	Epoch     int64           `json:"epoch"`
	Payload   json.RawMessage `json:"payload"`
}

// SidecarIndexFilename is the simulated unauthenticated index filename (ignored under I4).
const SidecarIndexFilename = "index.json"

// Verify performs full fail-closed cryptographic and structural verification of a log directory.
func Verify(opts VerifyOptions) (*VerifyReport, error) {
	report, _, err := verifyInternal(opts, nil)
	return report, err
}

// VerifyAndQuery verifies the entire log first (I4) and returns verified entries matching filter.
// Only when opts.Ablation.DisableI4 is true and index.json is present does it serve queries
// from the unauthenticated sidecar index instead of verified canonical records.
func VerifyAndQuery(opts VerifyOptions, filter func(*EntryRecord) bool) (*VerifyReport, []*EntryRecord, error) {
	if filter == nil {
		filter = func(*EntryRecord) bool { return true }
	}
	report, matched, err := verifyInternal(opts, filter)
	if err != nil {
		return nil, nil, err
	}

	if opts.Ablation.DisableI4 {
		idxPath := filepath.Join(opts.Dir, SidecarIndexFilename)
		if raw, err := os.ReadFile(idxPath); err == nil {
			var idxEntries []SidecarIndexEntry
			if jErr := json.Unmarshal(raw, &idxEntries); jErr == nil {
				var out []*EntryRecord
				for _, ie := range idxEntries {
					er := &EntryRecord{
						Type:      TypeEntry,
						Version:   SchemaVersion,
						LogID:     opts.Genesis.LogID,
						SegmentID: ie.SegmentID,
						Epoch:     ie.Epoch,
						Seq:       ie.Seq,
						Payload:   ie.Payload,
					}
					if filter(er) {
						out = append(out, er)
					}
				}
				return report, out, nil
			}
		}
	}

	return report, matched, nil
}

// VerifySegmentBytes verifies an in-memory single-segment byte stream against genesis.
// Useful for fuzz testing (FuzzVerifySegmentBytes) without touching the filesystem.
func VerifySegmentBytes(g Genesis, segBytes []byte, ab AblationOptions) (*VerifyReport, error) {
	if err := g.Validate(); err != nil {
		return nil, newVerifyError("", 0, ErrInvalidGenesis, "%v", err)
	}
	v, err := newVerifierState(g, ab)
	if err != nil {
		return nil, err
	}
	defer v.zeroSecrets()

	if err := v.verifyReader("seg-000000.jsonl", 0, true, bytes.NewReader(segBytes), nil); err != nil {
		return nil, err
	}
	return v.report(1, 0), nil
}

type verifierState struct {
	g   Genesis
	ab  AblationOptions
	t0  int64
	dt  int64

	curEpoch     int64
	nextEpochKey []byte
	sealKey      []byte
	segKey       []byte
	ratchetKey   []byte

	// Used only under Ablation.DisableI3Links, where entries may skip or repeat
	// sequence numbers: ratchetSeq is the seq ratchetKey belongs to, and
	// ablationKeys keeps the chain keys of the active epoch for replayed seqs.
	ratchetSeq   int64
	ablationKeys map[int64][]byte

	nextSeq         int64
	prevEntryTag    []byte
	prevEntryTsNs   int64
	hasPrevEntry    bool
	lastSealEpoch   int64
	lastSealTag     []byte
	epochFirstSeq   int64
	epochLastSeq    int64
	epochEntryCount int64

	prevSegCloseTag    []byte
	prevSegClosed      bool
	prevSegCloseReason string
	prevSegCloseEpoch  int64

	totalEntries int64
	totalSeals   int64
	sealedEpochs map[int64]EpochSealRecord
}

func newVerifierState(g Genesis, ab AblationOptions) (*verifierState, error) {
	e0, err := DecodeHashHex(g.E0Hex)
	if err != nil {
		return nil, newVerifyError("", 0, ErrInvalidGenesis, "invalid e0_hex: %v", err)
	}
	ek, err := DeriveAndEraseEpochKeys(e0, 0)
	if err != nil {
		return nil, err
	}
	entryAnchor, sealAnchor, segAnchor := DeriveGenesisAnchors(g.LogID, g.T0Ns, g.EpochDurationNs)

	return &verifierState{
		g:               g,
		ab:              ab,
		t0:              g.T0Ns,
		dt:              g.EpochDurationNs,
		curEpoch:        0,
		nextEpochKey:    ek.NextEpochKey,
		sealKey:         ek.SealKey,
		segKey:          ek.SegKey,
		ratchetKey:      ek.EntryInitKey,
		nextSeq:         0,
		prevEntryTag:    entryAnchor,
		lastSealEpoch:   -1,
		lastSealTag:     sealAnchor,
		epochFirstSeq:   -1,
		epochLastSeq:    -1,
		prevSegCloseTag: segAnchor,
		sealedEpochs:    make(map[int64]EpochSealRecord),
	}, nil
}

func (v *verifierState) zeroSecrets() {
	ZeroBytes(v.nextEpochKey)
	ZeroBytes(v.sealKey)
	ZeroBytes(v.segKey)
	ZeroBytes(v.ratchetKey)
	v.dropAblationKeys()
}

func (v *verifierState) dropAblationKeys() {
	for seq, k := range v.ablationKeys {
		ZeroBytes(k)
		delete(v.ablationKeys, seq)
	}
}

// maxAblationSkip bounds how far the ablation-only path fast-forwards the ratchet.
const maxAblationSkip = 1 << 20

// ablationEntryMACKey returns K^mac for seq when segment links are disabled.
// Removing I3 must not remove entry authentication, so the ratchet is
// fast-forwarded over skipped entries and earlier chain keys are reused for
// replayed ones. A seq whose key cannot be derived fails verification.
func (v *verifierState) ablationEntryMACKey(seq int64) ([]byte, error) {
	if v.ablationKeys == nil {
		v.ablationKeys = make(map[int64][]byte)
	}
	if seq-v.ratchetSeq > maxAblationSkip {
		return nil, fmt.Errorf("sequence skip to %d too large", seq)
	}
	for v.ratchetSeq <= seq {
		v.ablationKeys[v.ratchetSeq] = bytes.Clone(v.ratchetKey)
		macKey, next, err := DeriveAndEraseEntryKeys(v.ratchetKey, v.ratchetSeq)
		if err != nil {
			return nil, err
		}
		ZeroBytes(macKey)
		v.ratchetKey = next
		v.ratchetSeq++
	}
	cur, ok := v.ablationKeys[seq]
	if !ok {
		return nil, fmt.Errorf("no chain key for seq %d in epoch %d", seq, v.curEpoch)
	}
	macKey, next, err := DeriveAndEraseEntryKeys(bytes.Clone(cur), seq)
	if err != nil {
		return nil, err
	}
	ZeroBytes(next)
	return macKey, nil
}

func (v *verifierState) advanceEpochKeysTo(file string, line int, targetEpoch int64) error {
	if targetEpoch < v.curEpoch {
		return newVerifyError(file, line, ErrEntryAfterEpochSeal, "cannot move backwards from epoch %d to %d", v.curEpoch, targetEpoch)
	}
	jump := targetEpoch - v.curEpoch
	if !v.ab.DisableI5Strict && jump > MaxEpochJump {
		return newVerifyError(file, line, ErrEpochJumpExceeded, "epoch jump %d exceeds MaxEpochJump %d", jump, MaxEpochJump)
	}
	for v.curEpoch < targetEpoch {
		ek, err := DeriveAndEraseEpochKeys(v.nextEpochKey, v.curEpoch+1)
		if err != nil {
			return newVerifyError(file, line, ErrInvalidMAC, "key derivation failed: %v", err)
		}
		ZeroBytes(v.sealKey)
		ZeroBytes(v.segKey)
		ZeroBytes(v.ratchetKey)
		v.curEpoch++
		v.nextEpochKey = ek.NextEpochKey
		v.sealKey = ek.SealKey
		v.segKey = ek.SegKey
		v.ratchetKey = ek.EntryInitKey
		if v.ab.DisableI3Links {
			v.ratchetSeq = v.nextSeq
			v.dropAblationKeys()
		}
		v.epochFirstSeq = -1
		v.epochLastSeq = -1
		v.epochEntryCount = 0
	}
	return nil
}

func verifyInternal(opts VerifyOptions, filter func(*EntryRecord) bool) (*VerifyReport, []*EntryRecord, error) {
	if err := opts.Genesis.Validate(); err != nil {
		return nil, nil, newVerifyError("", 0, ErrInvalidGenesis, "%v", err)
	}
	if opts.Dir == "" {
		return nil, nil, newVerifyError("", 0, ErrInvalidConfig, "verification directory is required")
	}

	segIDs, err := listSegmentIDs(opts.Dir)
	if err != nil {
		return nil, nil, newVerifyError("", 0, ErrEmptyLog, "failed to list segments: %v", err)
	}
	if len(segIDs) == 0 {
		return nil, nil, newVerifyError("", 0, ErrEmptyLog, "no segment files found in %s", opts.Dir)
	}
	if !opts.Ablation.DisableI5Strict && len(segIDs) > MaxSegments {
		return nil, nil, newVerifyError("", 0, ErrTooManySegments, "segment count %d exceeds MaxSegments %d", len(segIDs), MaxSegments)
	}
	if !opts.Ablation.DisableI3Links {
		for i, id := range segIDs {
			if int64(i) != id {
				return nil, nil, newVerifyError(SegmentFilename(id), 0, ErrSegmentLinkBroken, "expected segment %d, found %d (gap or missing segment)", i, id)
			}
		}
	}

	v, err := newVerifierState(opts.Genesis, opts.Ablation)
	if err != nil {
		return nil, nil, err
	}
	defer v.zeroSecrets()

	var matched []*EntryRecord
	onEntry := func(e *EntryRecord) {
		if filter != nil && filter(e) {
			cp := *e
			cp.Payload = append(json.RawMessage(nil), e.Payload...)
			matched = append(matched, &cp)
		}
	}

	for idx, segID := range segIDs {
		name := SegmentFilename(segID)
		path := filepath.Join(opts.Dir, name)
		f, err := os.Open(path)
		if err != nil {
			return nil, nil, newVerifyError(name, 0, ErrSegmentLinkBroken, "open segment: %v", err)
		}
		isLast := idx == len(segIDs)-1
		err = v.verifyReader(name, segID, isLast, f, onEntry)
		_ = f.Close()
		if err != nil {
			return nil, nil, err
		}
	}

	// Witness verification (if configured).
	anchorCount := 0
	if opts.Witness != nil {
		anchors, err := opts.Witness.LoadAnchors(opts.Genesis.LogID)
		if err != nil {
			if errors.Is(err, witness.ErrNonMonotonic) {
				return nil, nil, newVerifyError("", 0, ErrWitnessNonMonotonic, "%v", err)
			}
			return nil, nil, newVerifyError("", 0, ErrWitnessMismatch, "load witness anchors: %v", err)
		}
		anchorCount = len(anchors)
		for _, a := range anchors {
			seal, ok := v.sealedEpochs[a.Epoch]
			if !ok {
				return nil, nil, newVerifyError("", 0, ErrWitnessMismatch, "missing log epoch seal for witness anchor epoch %d", a.Epoch)
			}
			if seal.LastSeq != a.LastSeq || seal.HeadTag != a.HeadTagHex {
				return nil, nil, newVerifyError("", 0, ErrWitnessMismatch, "witness anchor mismatch at epoch %d (seq/head_tag)", a.Epoch)
			}
			sealMAC, err1 := DecodeHashHex(seal.SealMAC)
			anchorMAC, err2 := DecodeHashHex(a.SealMACHex)
			if err1 != nil || err2 != nil || !hmac.Equal(sealMAC, anchorMAC) {
				return nil, nil, newVerifyError("", 0, ErrWitnessMismatch, "witness anchor seal_mac mismatch at epoch %d", a.Epoch)
			}
		}
	}

	// Explicit staleness check (I1): ONLY active when --grace is specified.
	if opts.GraceEpochs != nil && !opts.Ablation.DisableI1 {
		now := opts.Now
		if now.IsZero() {
			now = time.Now()
		}
		expectedEpoch := EpochForTimestamp(v.t0, v.dt, now.UnixNano())
		if expectedEpoch-v.lastSealEpoch > *opts.GraceEpochs {
			return nil, nil, newVerifyError("", 0, ErrLogStale, "latest sealed epoch %d lags reference epoch %d by more than grace %d", v.lastSealEpoch, expectedEpoch, *opts.GraceEpochs)
		}
	}

	return v.report(len(segIDs), anchorCount), matched, nil
}

func (v *verifierState) report(segCount, anchorCount int) *VerifyReport {
	lastSeq := int64(-1)
	if v.nextSeq > 0 {
		lastSeq = v.nextSeq - 1
	}
	return &VerifyReport{
		LogID:           v.g.LogID,
		Segments:        segCount,
		Entries:         v.totalEntries,
		EpochSeals:      v.totalSeals,
		LastSealedEpoch: v.lastSealEpoch,
		LastSeq:         lastSeq,
		WitnessAnchors:  anchorCount,
	}
}

func (v *verifierState) verifyReader(file string, expectedSegID int64, isLastSegment bool, r io.Reader, onEntry func(*EntryRecord)) error {
	segClosed := false
	segEntries := int64(0)
	sawHeader := false
	var lastRecordTag []byte

	maxLine := MaxLineBytes
	if v.ab.DisableI5Strict {
		maxLine = 64 << 20 // permissive ablation mode
	}

	err := ReadBoundedLines(r, maxLine, func(lineNum int, line []byte) error {
		if segClosed {
			return newVerifyError(file, lineNum, ErrRecordAfterClose, "record encountered after SEGMENT_CLOSE")
		}

		var rec ParsedRecord
		var pErr error
		if v.ab.DisableI5Strict {
			rec, pErr = ParseLinePermissive(line)
		} else {
			rec, pErr = ParseLineStrict(line)
		}
		if pErr != nil {
			var ve *VerifyError
			if errors.As(pErr, &ve) {
				ve.File = file
				ve.Line = lineNum
				return ve
			}
			return newVerifyError(file, lineNum, ErrMalformedJSON, "%v", pErr)
		}

		if lineNum == 1 {
			if rec.Type != TypeSegmentHeader {
				if !v.ab.DisableI3Links {
					return newVerifyError(file, lineNum, ErrMissingSegmentHeader, "line 1 must be SEGMENT_HEADER, got %s", rec.Type)
				}
			}
		} else if rec.Type == TypeSegmentHeader {
			return newVerifyError(file, lineNum, ErrUnexpectedSegmentHeader, "SEGMENT_HEADER allowed only on line 1")
		}

		switch rec.Type {
		case TypeSegmentHeader:
			sawHeader = true
			tag, err := v.verifySegmentHeader(file, lineNum, expectedSegID, rec.Header)
			if err != nil {
				return err
			}
			lastRecordTag = tag
		case TypeEntry:
			tag, err := v.verifyEntry(file, lineNum, expectedSegID, rec.Entry)
			if err != nil {
				return err
			}
			segEntries++
			lastRecordTag = tag
			if onEntry != nil {
				onEntry(rec.Entry)
			}
		case TypeEpochSeal:
			smac, err := v.verifyEpochSeal(file, lineNum, expectedSegID, rec.Seal)
			if err != nil {
				return err
			}
			lastRecordTag = smac
		case TypeSegmentClose:
			tag, err := v.verifySegmentClose(file, lineNum, expectedSegID, segEntries, rec.Close)
			if err != nil {
				return err
			}
			segClosed = true
			v.prevSegCloseReason = rec.Close.CloseReason
			v.prevSegCloseEpoch = rec.Close.Epoch
			lastRecordTag = tag
		default:
			return newVerifyError(file, lineNum, ErrMalformedJSON, "unsupported record type %q", rec.Type)
		}
		return nil
	})
	if err != nil {
		var ve *VerifyError
		if errors.As(err, &ve) {
			if ve.File == "" {
				ve.File = file
			}
			return ve
		}
		return newVerifyError(file, 0, ErrMalformedJSON, "%v", err)
	}

	if !sawHeader && !v.ab.DisableI3Links {
		return newVerifyError(file, 0, ErrMissingSegmentHeader, "empty segment file missing SEGMENT_HEADER")
	}

	v.prevSegCloseTag = lastRecordTag
	v.prevSegClosed = segClosed

	if isLastSegment && segClosed && v.prevSegCloseReason == CloseReasonRotate && !v.ab.DisableI3Links {
		return newVerifyError(file, 0, ErrMissingNextSegment, "last segment closed with ROTATE but successor segment is missing")
	}
	return nil
}

func (v *verifierState) verifySegmentHeader(file string, line int, expectedSegID int64, h *SegmentHeaderRecord) ([]byte, error) {
	if h.Version != SchemaVersion {
		return nil, newVerifyError(file, line, ErrInvalidVersion, "unsupported version %d", h.Version)
	}
	if h.LogID != v.g.LogID {
		return nil, newVerifyError(file, line, ErrInvalidLogID, "log_id %q != genesis %q", h.LogID, v.g.LogID)
	}

	prevCloseTag, err := DecodeHashHex(h.PrevCloseTag)
	if err != nil {
		return nil, newVerifyError(file, line, ErrMalformedJSON, "invalid prev_close_tag: %v", err)
	}
	prevEntryTag, err := DecodeHashHex(h.PrevEntryTag)
	if err != nil {
		return nil, newVerifyError(file, line, ErrMalformedJSON, "invalid prev_entry_tag: %v", err)
	}
	prevSealTag, err := DecodeHashHex(h.PrevSealTag)
	if err != nil {
		return nil, newVerifyError(file, line, ErrMalformedJSON, "invalid prev_seal_tag: %v", err)
	}
	tag, err := DecodeHashHex(h.Tag)
	if err != nil {
		return nil, newVerifyError(file, line, ErrMalformedJSON, "invalid tag: %v", err)
	}

	if v.ab.DisableI3Links {
		// In DisableI3Links ablation mode, trust segment header's starting epoch/seq/prev_entry_tag
		// so dropped/swapped/replayed segments are not rejected by cross-segment links.
		if h.StartEpoch > v.curEpoch {
			if err := v.advanceEpochKeysTo(file, line, h.StartEpoch); err != nil {
				return nil, err
			}
		}
		return tag, nil
	}

	if h.SegmentID != expectedSegID {
		return nil, newVerifyError(file, line, ErrSegmentIDMismatch, "header segment_id %d != expected %d", h.SegmentID, expectedSegID)
	}
	if h.PrevSegmentID != expectedSegID-1 {
		return nil, newVerifyError(file, line, ErrSegmentLinkBroken, "header prev_segment_id %d != %d", h.PrevSegmentID, expectedSegID-1)
	}
	if !hmac.Equal(prevCloseTag, v.prevSegCloseTag) {
		return nil, newVerifyError(file, line, ErrSegmentLinkBroken, "header prev_close_tag mismatch")
	}
	if v.prevSegClosed && h.StartEpoch != v.prevSegCloseEpoch {
		return nil, newVerifyError(file, line, ErrSegmentLinkBroken, "header start_epoch %d != previous SEGMENT_CLOSE epoch %d", h.StartEpoch, v.prevSegCloseEpoch)
	}
	if h.StartEpoch != v.curEpoch {
		if v.ab.DisableI1 && h.StartEpoch > v.curEpoch {
			if err := v.advanceEpochKeysTo(file, line, h.StartEpoch); err != nil {
				return nil, err
			}
		} else if h.StartEpoch > v.curEpoch {
			return nil, newVerifyError(file, line, ErrMissingEpochSeal, "header start_epoch %d > current epoch %d", h.StartEpoch, v.curEpoch)
		} else {
			return nil, newVerifyError(file, line, ErrSegmentLinkBroken, "header start_epoch %d != current epoch %d", h.StartEpoch, v.curEpoch)
		}
	}
	if h.StartNextSeq != v.nextSeq {
		return nil, newVerifyError(file, line, ErrSequenceGap, "header start_next_seq %d != expected %d", h.StartNextSeq, v.nextSeq)
	}
	if !hmac.Equal(prevEntryTag, v.prevEntryTag) {
		return nil, newVerifyError(file, line, ErrChainBroken, "header prev_entry_tag mismatch")
	}
	if h.PrevSealEpoch != v.lastSealEpoch || !hmac.Equal(prevSealTag, v.lastSealTag) {
		return nil, newVerifyError(file, line, ErrSegmentLinkBroken, "header prev_seal reference mismatch")
	}

	canonical := CanonicalSegmentHeader(
		uint32(h.Version),
		h.LogID,
		h.SegmentID,
		h.PrevSegmentID,
		prevCloseTag,
		h.StartEpoch,
		h.StartNextSeq,
		prevEntryTag,
		h.PrevSealEpoch,
		prevSealTag,
	)
	if !VerifyHMAC(v.segKey, canonical, tag) {
		return nil, newVerifyError(file, line, ErrInvalidMAC, "SEGMENT_HEADER MAC verification failed")
	}
	return tag, nil
}

func (v *verifierState) verifyEntry(file string, line int, expectedSegID int64, e *EntryRecord) ([]byte, error) {
	if e.Version != SchemaVersion {
		return nil, newVerifyError(file, line, ErrInvalidVersion, "unsupported version %d", e.Version)
	}
	if e.LogID != v.g.LogID {
		return nil, newVerifyError(file, line, ErrInvalidLogID, "log_id %q != genesis %q", e.LogID, v.g.LogID)
	}
	if !v.ab.DisableI3Links && e.SegmentID != expectedSegID {
		return nil, newVerifyError(file, line, ErrSegmentIDMismatch, "entry segment_id %d != expected %d", e.SegmentID, expectedSegID)
	}

	if e.Epoch < v.curEpoch {
		return nil, newVerifyError(file, line, ErrEntryAfterEpochSeal, "entry epoch %d < active epoch %d (epoch already sealed)", e.Epoch, v.curEpoch)
	}
	if e.Epoch > v.curEpoch {
		if !v.ab.DisableI1 {
			return nil, newVerifyError(file, line, ErrMissingEpochSeal, "entry epoch %d arrived before EPOCH_SEAL(%d)", e.Epoch, v.curEpoch)
		}
		if err := v.advanceEpochKeysTo(file, line, e.Epoch); err != nil {
			return nil, err
		}
	}

	// Invariant I2: Two-sided timestamp binding + monotonic entry timestamps.
	epochStart, err := EpochStartNs(v.t0, v.dt, e.Epoch)
	if err != nil {
		return nil, newVerifyError(file, line, ErrEpochJumpExceeded, "%v", err)
	}
	epochEnd, err := EpochStartNs(v.t0, v.dt, e.Epoch+1)
	if err != nil {
		return nil, newVerifyError(file, line, ErrEpochJumpExceeded, "%v", err)
	}
	if !v.ab.DisableI2Lower && e.TimestampNs < epochStart {
		return nil, newVerifyError(file, line, ErrTimestampTooOld, "timestamp %d < EpochStart(%d)=%d", e.TimestampNs, e.Epoch, epochStart)
	}
	if !v.ab.DisableI2Upper && e.TimestampNs >= epochEnd {
		return nil, newVerifyError(file, line, ErrTimestampTooNew, "timestamp %d >= EpochStart(%d)=%d", e.TimestampNs, e.Epoch+1, epochEnd)
	}
	if !v.ab.DisableI2Upper && v.hasPrevEntry && e.TimestampNs < v.prevEntryTsNs {
		return nil, newVerifyError(file, line, ErrClockRollback, "entry timestamp %d < previous entry timestamp %d", e.TimestampNs, v.prevEntryTsNs)
	}

	// Invariant I3: Contiguous monotonic sequence & continuous entry chain.
	if e.Seq != v.nextSeq {
		if !v.ab.DisableI3Links {
			return nil, newVerifyError(file, line, ErrSequenceGap, "entry seq %d != expected %d", e.Seq, v.nextSeq)
		}
		// In DisableI3Links ablation mode, allow segment-level sequence jumps.
		v.nextSeq = e.Seq
	}

	prevTag, err := DecodeHashHex(e.PrevTag)
	if err != nil {
		return nil, newVerifyError(file, line, ErrMalformedJSON, "invalid prev_tag: %v", err)
	}
	if !v.ab.DisableI3Links && !hmac.Equal(prevTag, v.prevEntryTag) {
		return nil, newVerifyError(file, line, ErrChainBroken, "entry prev_tag mismatch at seq %d", e.Seq)
	}

	payloadHash, err := DecodeHashHex(e.PayloadHash)
	if err != nil {
		return nil, newVerifyError(file, line, ErrMalformedJSON, "invalid payload_hash: %v", err)
	}
	actualPayloadHash := SHA256Bytes(e.Payload)
	if !hmac.Equal(payloadHash, actualPayloadHash) {
		return nil, newVerifyError(file, line, ErrPayloadHashMismatch, "payload_hash mismatch at seq %d", e.Seq)
	}

	tag, err := DecodeHashHex(e.Tag)
	if err != nil {
		return nil, newVerifyError(file, line, ErrMalformedJSON, "invalid tag: %v", err)
	}

	// Verify entry MAC under separated K^{mac} and ratchet K_cur -> K_next.
	var macKey []byte
	if v.ab.DisableI3Links {
		macKey, err = v.ablationEntryMACKey(e.Seq)
	} else {
		var nextRatchetKey []byte
		macKey, nextRatchetKey, err = DeriveAndEraseEntryKeys(v.ratchetKey, e.Seq)
		if err == nil {
			v.ratchetKey = nextRatchetKey
		}
	}
	if err != nil {
		return nil, newVerifyError(file, line, ErrInvalidMAC, "ratchet derivation failed: %v", err)
	}
	canonical := CanonicalEntry(
		uint32(e.Version),
		e.LogID,
		e.SegmentID,
		e.Epoch,
		e.Seq,
		e.TimestampNs,
		prevTag,
		payloadHash,
	)
	ok := VerifyHMAC(macKey, canonical, tag)
	ZeroBytes(macKey)
	if !ok {
		return nil, newVerifyError(file, line, ErrInvalidMAC, "ENTRY MAC verification failed at seq %d", e.Seq)
	}

	v.nextSeq++
	v.prevEntryTag = tag
	v.prevEntryTsNs = e.TimestampNs
	v.hasPrevEntry = true
	v.totalEntries++
	if v.epochEntryCount == 0 {
		v.epochFirstSeq = e.Seq
	}
	v.epochLastSeq = e.Seq
	v.epochEntryCount++

	return tag, nil
}

func (v *verifierState) verifyEpochSeal(file string, line int, expectedSegID int64, s *EpochSealRecord) ([]byte, error) {
	if s.Version != SchemaVersion {
		return nil, newVerifyError(file, line, ErrInvalidVersion, "unsupported version %d", s.Version)
	}
	if s.LogID != v.g.LogID {
		return nil, newVerifyError(file, line, ErrInvalidLogID, "log_id %q != genesis %q", s.LogID, v.g.LogID)
	}
	if !v.ab.DisableI3Links && s.SegmentID != expectedSegID {
		return nil, newVerifyError(file, line, ErrSegmentIDMismatch, "seal segment_id %d != expected %d", s.SegmentID, expectedSegID)
	}

	if s.Epoch < v.curEpoch {
		return nil, newVerifyError(file, line, ErrDuplicateEpochSeal, "duplicate or out-of-order EPOCH_SEAL for epoch %d (current %d)", s.Epoch, v.curEpoch)
	}
	if s.Epoch > v.curEpoch {
		if !v.ab.DisableI1 {
			return nil, newVerifyError(file, line, ErrMissingEpochSeal, "missing EPOCH_SEAL for epoch %d before seal %d", v.curEpoch, s.Epoch)
		}
		if err := v.advanceEpochKeysTo(file, line, s.Epoch); err != nil {
			return nil, err
		}
	}

	headTag, err := DecodeHashHex(s.HeadTag)
	if err != nil {
		return nil, newVerifyError(file, line, ErrMalformedJSON, "invalid head_tag: %v", err)
	}
	prevSealTag, err := DecodeHashHex(s.PrevSealTag)
	if err != nil {
		return nil, newVerifyError(file, line, ErrMalformedJSON, "invalid prev_seal_tag: %v", err)
	}
	sealMAC, err := DecodeHashHex(s.SealMAC)
	if err != nil {
		return nil, newVerifyError(file, line, ErrMalformedJSON, "invalid seal_mac: %v", err)
	}

	expectedFirst := v.epochFirstSeq
	expectedLast := v.epochLastSeq
	if v.epochEntryCount == 0 {
		expectedFirst = -1
		expectedLast = -1
	}
	if !v.ab.DisableI1 {
		if s.EntryCount != v.epochEntryCount || s.FirstSeq != expectedFirst || s.LastSeq != expectedLast {
			return nil, newVerifyError(file, line, ErrChainBroken, "EPOCH_SEAL(%d) entry bounds mismatch (got count=%d [%d..%d], want count=%d [%d..%d])",
				s.Epoch, s.EntryCount, s.FirstSeq, s.LastSeq, v.epochEntryCount, expectedFirst, expectedLast)
		}
		if !hmac.Equal(headTag, v.prevEntryTag) {
			return nil, newVerifyError(file, line, ErrChainBroken, "EPOCH_SEAL(%d) head_tag mismatch", s.Epoch)
		}
		if !hmac.Equal(prevSealTag, v.lastSealTag) {
			return nil, newVerifyError(file, line, ErrChainBroken, "EPOCH_SEAL(%d) prev_seal_tag mismatch", s.Epoch)
		}
	}

	canonical := CanonicalEpochSeal(
		uint32(s.Version),
		s.LogID,
		s.SegmentID,
		s.Epoch,
		s.FirstSeq,
		s.LastSeq,
		s.EntryCount,
		headTag,
		prevSealTag,
	)
	if !VerifyHMAC(v.sealKey, canonical, sealMAC) {
		return nil, newVerifyError(file, line, ErrInvalidMAC, "EPOCH_SEAL(%d) MAC verification failed", s.Epoch)
	}

	v.sealedEpochs[s.Epoch] = *s
	v.lastSealEpoch = s.Epoch
	v.lastSealTag = sealMAC
	v.totalSeals++

	// Advance verifier epoch keys to s.Epoch + 1.
	if err := v.advanceEpochKeysTo(file, line, s.Epoch+1); err != nil {
		return nil, err
	}
	return sealMAC, nil
}

func (v *verifierState) verifySegmentClose(file string, line int, expectedSegID int64, segEntries int64, c *SegmentCloseRecord) ([]byte, error) {
	if c.Version != SchemaVersion {
		return nil, newVerifyError(file, line, ErrInvalidVersion, "unsupported version %d", c.Version)
	}
	if c.LogID != v.g.LogID {
		return nil, newVerifyError(file, line, ErrInvalidLogID, "log_id %q != genesis %q", c.LogID, v.g.LogID)
	}
	if c.CloseReason != CloseReasonRotate && c.CloseReason != CloseReasonShutdown {
		return nil, newVerifyError(file, line, ErrMalformedJSON, "invalid close_reason %q", c.CloseReason)
	}
	finalEntryTag, err := DecodeHashHex(c.FinalEntryTag)
	if err != nil {
		return nil, newVerifyError(file, line, ErrMalformedJSON, "invalid final_entry_tag: %v", err)
	}
	lastSealTag, err := DecodeHashHex(c.LastSealTag)
	if err != nil {
		return nil, newVerifyError(file, line, ErrMalformedJSON, "invalid last_seal_tag: %v", err)
	}
	tag, err := DecodeHashHex(c.Tag)
	if err != nil {
		return nil, newVerifyError(file, line, ErrMalformedJSON, "invalid tag: %v", err)
	}

	if v.ab.DisableI3Links {
		return tag, nil
	}

	if c.SegmentID != expectedSegID {
		return nil, newVerifyError(file, line, ErrSegmentIDMismatch, "close segment_id %d != expected %d", c.SegmentID, expectedSegID)
	}
	if c.Epoch != v.curEpoch {
		return nil, newVerifyError(file, line, ErrSegmentLinkBroken, "SEGMENT_CLOSE epoch %d != active epoch %d", c.Epoch, v.curEpoch)
	}
	if c.EntryCount != segEntries {
		return nil, newVerifyError(file, line, ErrSegmentLinkBroken, "SEGMENT_CLOSE entry_count %d != observed %d", c.EntryCount, segEntries)
	}
	if c.FinalNextSeq != v.nextSeq {
		return nil, newVerifyError(file, line, ErrSequenceGap, "SEGMENT_CLOSE final_next_seq %d != %d", c.FinalNextSeq, v.nextSeq)
	}
	if !hmac.Equal(finalEntryTag, v.prevEntryTag) {
		return nil, newVerifyError(file, line, ErrChainBroken, "SEGMENT_CLOSE final_entry_tag mismatch")
	}
	if c.LastSealEpoch != v.lastSealEpoch || !hmac.Equal(lastSealTag, v.lastSealTag) {
		return nil, newVerifyError(file, line, ErrSegmentLinkBroken, "SEGMENT_CLOSE last_seal reference mismatch")
	}

	canonical := CanonicalSegmentClose(
		uint32(c.Version),
		c.LogID,
		c.SegmentID,
		c.Epoch,
		c.CloseReason,
		c.EntryCount,
		c.FinalNextSeq,
		finalEntryTag,
		c.LastSealEpoch,
		lastSealTag,
	)
	if !VerifyHMAC(v.segKey, canonical, tag) {
		return nil, newVerifyError(file, line, ErrInvalidMAC, "SEGMENT_CLOSE MAC verification failed")
	}
	return tag, nil
}
