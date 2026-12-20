package fslog

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// SchemaVersion is the locked protocol version for all records, genesis, and state files.
	SchemaVersion = 1

	TypeSegmentHeader = "SEGMENT_HEADER"
	TypeEntry         = "ENTRY"
	TypeEpochSeal     = "EPOCH_SEAL"
	TypeSegmentClose  = "SEGMENT_CLOSE"

	CloseReasonRotate   = "ROTATE"
	CloseReasonShutdown = "SHUTDOWN"

	// Hardened I5 limits.
	MaxLineBytes     = 1 << 20   // 1 MiB
	MaxPayloadBytes  = 256 << 10 // 256 KiB
	MaxJSONDepth     = 8
	MaxEpochJump     = 1_000_000
	MaxCatchupEpochs = 1_000_000
	MaxSegments      = 100_000
	MaxLogIDBytes    = 128

	DefaultEpochDuration = 15 * time.Minute
	StateFilename        = "state.json"
	GenesisFilename      = "genesis.json"
)

// Genesis holds the trusted verifier's root verification material (SECRET: contains E_0).
// Host H must erase E_0 immediately after initialization and must not persist genesis.json on disk.
type Genesis struct {
	SchemaVersion   int    `json:"schema_version"`
	LogID           string `json:"log_id"`
	E0Hex           string `json:"e0_hex"`
	T0Ns            int64  `json:"t0_ns"`
	EpochDurationNs int64  `json:"epoch_duration_ns"`
}

// NewGenesis creates a fresh Genesis configuration with a random 32-byte E_0.
func NewGenesis(logID string, t0 time.Time, epochDuration time.Duration) (Genesis, error) {
	if epochDuration <= 0 {
		epochDuration = DefaultEpochDuration
	}
	e0, err := GenerateRandomKey()
	if err != nil {
		return Genesis{}, err
	}
	defer ZeroBytes(e0)
	g := Genesis{
		SchemaVersion:   SchemaVersion,
		LogID:           logID,
		E0Hex:           EncodeHex(e0),
		T0Ns:            t0.UnixNano(),
		EpochDurationNs: epochDuration.Nanoseconds(),
	}
	if err := g.Validate(); err != nil {
		return Genesis{}, err
	}
	return g, nil
}

// Validate checks all genesis invariants.
func (g Genesis) Validate() error {
	if g.SchemaVersion != SchemaVersion {
		return fmt.Errorf("%w: unsupported schema_version %d", ErrInvalidGenesis, g.SchemaVersion)
	}
	if err := ValidateLogID(g.LogID); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidGenesis, err)
	}
	if _, err := DecodeHashHex(g.E0Hex); err != nil {
		return fmt.Errorf("%w: invalid e0_hex: %v", ErrInvalidGenesis, err)
	}
	if g.T0Ns <= 0 {
		return fmt.Errorf("%w: t0_ns must be > 0", ErrInvalidGenesis)
	}
	if g.EpochDurationNs <= 0 {
		return fmt.Errorf("%w: epoch_duration_ns must be > 0", ErrInvalidGenesis)
	}
	return nil
}

// EpochStart returns t0 + epoch * Delta, checking for int64 overflow.
func (g Genesis) EpochStart(epoch int64) (int64, error) {
	return EpochStartNs(g.T0Ns, g.EpochDurationNs, epoch)
}

// EpochForTimestamp computes floor((tsNs - t0Ns) / deltaNs).
func EpochForTimestamp(t0Ns, deltaNs, tsNs int64) int64 {
	diff := tsNs - t0Ns
	if diff >= 0 {
		return diff / deltaNs
	}
	// Floor division for negative difference.
	return -(((-diff) + deltaNs - 1) / deltaNs)
}

// EpochStartNs computes t0Ns + epoch * deltaNs with overflow protection.
func EpochStartNs(t0Ns, deltaNs, epoch int64) (int64, error) {
	if epoch < 0 {
		return 0, fmt.Errorf("negative epoch %d", epoch)
	}
	if epoch > 0 && deltaNs > (math.MaxInt64-t0Ns)/epoch {
		return 0, fmt.Errorf("epoch timestamp overflow at epoch %d", epoch)
	}
	return t0Ns + epoch*deltaNs, nil
}

// SaveGenesis writes genesis.json with mode 0600 (intended for the trusted offline Verifier V).
func SaveGenesis(path string, g Genesis) error {
	if err := g.Validate(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(path, b, 0o600)
}

// LoadGenesis reads and validates genesis.json.
func LoadGenesis(path string) (Genesis, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Genesis{}, err
	}
	var g Genesis
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&g); err != nil {
		return Genesis{}, fmt.Errorf("%w: %v", ErrInvalidGenesis, err)
	}
	if err := g.Validate(); err != nil {
		return Genesis{}, err
	}
	return g, nil
}

// ValidateLogID verifies log_id is non-empty printable ASCII within 1..128 bytes.
func ValidateLogID(id string) error {
	if len(id) == 0 || len(id) > MaxLogIDBytes {
		return fmt.Errorf("%w: length %d outside 1..%d", ErrInvalidLogID, len(id), MaxLogIDBytes)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if c < 0x20 || c > 0x7e {
			return fmt.Errorf("%w: non-ASCII byte 0x%02x at offset %d", ErrInvalidLogID, c, i)
		}
	}
	return nil
}

// State is persisted atomically to state.json (0600) on the logging host H.
// It NEVER contains E_0 or E_e; it holds only forward keys and the latest ratchet checkpoint.
type State struct {
	SchemaVersion   int    `json:"schema_version"`
	LogID           string `json:"log_id"`
	T0Ns            int64  `json:"t0_ns"`
	EpochDurationNs int64  `json:"epoch_duration_ns"`
	CurrentEpoch    int64  `json:"current_epoch"`
	NextEpochKeyHex string `json:"next_epoch_key_hex"` // E_{e+1}
	SealKeyHex      string `json:"seal_key_hex"`       // K^{seal}_e
	SegKeyHex       string `json:"seg_key_hex"`        // K^{seg}_e
	RatchetKeyHex   string `json:"ratchet_key_hex"`    // K_cur
	RatchetSeq      int64  `json:"ratchet_seq"`        // s_p (next seq to be MAC'd by K_cur)
	HighWaterTsNs   int64  `json:"high_water_ts_ns"`
}

func (s State) Validate() error {
	if s.SchemaVersion != SchemaVersion {
		return fmt.Errorf("%w: unsupported schema_version %d", ErrInvalidState, s.SchemaVersion)
	}
	if err := ValidateLogID(s.LogID); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidState, err)
	}
	if s.T0Ns <= 0 || s.EpochDurationNs <= 0 {
		return fmt.Errorf("%w: invalid genesis timing parameters", ErrInvalidState)
	}
	if s.CurrentEpoch < 0 || s.RatchetSeq < 0 {
		return fmt.Errorf("%w: negative epoch or ratchet_seq", ErrInvalidState)
	}
	for name, h := range map[string]string{
		"next_epoch_key_hex": s.NextEpochKeyHex,
		"seal_key_hex":       s.SealKeyHex,
		"seg_key_hex":        s.SegKeyHex,
		"ratchet_key_hex":    s.RatchetKeyHex,
	} {
		if _, err := DecodeHashHex(h); err != nil {
			return fmt.Errorf("%w: invalid %s: %v", ErrInvalidState, name, err)
		}
	}
	return nil
}

// SegmentHeaderRecord is the mandatory line 1 of every segment file.
type SegmentHeaderRecord struct {
	Type          string `json:"type"`
	Version       int    `json:"version"`
	LogID         string `json:"log_id"`
	SegmentID     int64  `json:"segment_id"`
	PrevSegmentID int64  `json:"prev_segment_id"`
	PrevCloseTag  string `json:"prev_close_tag"`
	StartEpoch    int64  `json:"start_epoch"`
	StartNextSeq  int64  `json:"start_next_seq"`
	PrevEntryTag  string `json:"prev_entry_tag"`
	PrevSealEpoch int64  `json:"prev_seal_epoch"`
	PrevSealTag   string `json:"prev_seal_tag"`
	Tag           string `json:"tag"`
}

// EntryRecord represents a single forward-secure audit log entry.
type EntryRecord struct {
	Type        string          `json:"type"`
	Version     int             `json:"version"`
	LogID       string          `json:"log_id"`
	SegmentID   int64           `json:"segment_id"`
	Epoch       int64           `json:"epoch"`
	Seq         int64           `json:"seq"`
	TimestampNs int64           `json:"timestamp_ns"`
	PrevTag     string          `json:"prev_tag"`
	Payload     json.RawMessage `json:"payload"`
	PayloadHash string          `json:"payload_hash"`
	Tag         string          `json:"tag"`
}

// EpochSealRecord is emitted at every epoch boundary, including empty epochs (I1).
// Every EPOCH_SEAL is final by construction; no redundant is_final boolean is emitted.
type EpochSealRecord struct {
	Type        string `json:"type"`
	Version     int    `json:"version"`
	LogID       string `json:"log_id"`
	SegmentID   int64  `json:"segment_id"`
	Epoch       int64  `json:"epoch"`
	FirstSeq    int64  `json:"first_seq"`
	LastSeq     int64  `json:"last_seq"`
	EntryCount  int64  `json:"entry_count"`
	HeadTag     string `json:"head_tag"`
	PrevSealTag string `json:"prev_seal_tag"`
	SealMAC     string `json:"seal_mac"`
}

// SegmentCloseRecord is the mandatory final line of every normally rotated/closed segment.
type SegmentCloseRecord struct {
	Type          string `json:"type"`
	Version       int    `json:"version"`
	LogID         string `json:"log_id"`
	SegmentID     int64  `json:"segment_id"`
	Epoch         int64  `json:"epoch"`
	CloseReason   string `json:"close_reason"`
	EntryCount    int64  `json:"entry_count"`
	FinalNextSeq  int64  `json:"final_next_seq"`
	FinalEntryTag string `json:"final_entry_tag"`
	LastSealEpoch int64  `json:"last_seal_epoch"`
	LastSealTag   string `json:"last_seal_tag"`
	Tag           string `json:"tag"`
}

// ParsedRecord is the discriminated union returned by the strict two-pass parser.
type ParsedRecord struct {
	Type   string
	Header *SegmentHeaderRecord
	Entry  *EntryRecord
	Seal   *EpochSealRecord
	Close  *SegmentCloseRecord
}

// LinkTagHex returns the MAC tag used to chain a successor segment's prev_close_tag.
func (r ParsedRecord) LinkTagHex() string {
	switch r.Type {
	case TypeSegmentHeader:
		return r.Header.Tag
	case TypeEntry:
		return r.Entry.Tag
	case TypeEpochSeal:
		return r.Seal.SealMAC
	case TypeSegmentClose:
		return r.Close.Tag
	default:
		return ""
	}
}

// SegmentFilename formats the strict segment filename (e.g. seg-000000.jsonl).
func SegmentFilename(id int64) string {
	return fmt.Sprintf("seg-%06d.jsonl", id)
}

// ParseSegmentFilename strictly parses a segment filename and returns its non-negative ID.
func ParseSegmentFilename(name string) (int64, bool) {
	if !strings.HasPrefix(name, "seg-") || !strings.HasSuffix(name, ".jsonl") {
		return 0, false
	}
	mid := name[len("seg-") : len(name)-len(".jsonl")]
	if len(mid) != 6 {
		return 0, false
	}
	for i := 0; i < len(mid); i++ {
		if mid[i] < '0' || mid[i] > '9' {
			return 0, false
		}
	}
	id, err := strconv.ParseInt(mid, 10, 64)
	if err != nil || id < 0 {
		return 0, false
	}
	return id, true
}
