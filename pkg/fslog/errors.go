package fslog

import (
	"errors"
	"fmt"

	"fslog/pkg/witness"
)

// Sentinel error codes covering Invariants I1–I5 and operational failures.
var (
	// I1: Epoch sealing, staleness, downtime, and witness errors.
	ErrMissingEpochSeal    = errors.New("MISSING_EPOCH_SEAL")
	ErrDuplicateEpochSeal  = errors.New("DUPLICATE_EPOCH_SEAL")
	ErrEntryAfterEpochSeal = errors.New("ENTRY_AFTER_EPOCH_SEAL")
	ErrLogStale            = errors.New("LOG_STALE")
	ErrDowntimeExceeded    = errors.New("DOWNTIME_EXCEEDED")
	ErrWitnessMismatch     = errors.New("WITNESS_MISMATCH")
	ErrWitnessNonMonotonic = witness.ErrNonMonotonic

	// I2: Two-sided timestamp binding and clock rollback errors.
	ErrTimestampTooOld = errors.New("TIMESTAMP_TOO_OLD")
	ErrTimestampTooNew = errors.New("TIMESTAMP_TOO_NEW")
	ErrClockRollback   = errors.New("CLOCK_ROLLBACK")

	// I3: Sequencing, hash/MAC chain, and cross-segment linking errors.
	ErrSequenceGap        = errors.New("SEQUENCE_GAP")
	ErrChainBroken        = errors.New("CHAIN_BROKEN")
	ErrSegmentLinkBroken  = errors.New("SEGMENT_LINK_BROKEN")
	ErrMissingNextSegment = errors.New("MISSING_NEXT_SEGMENT")
	ErrRecordAfterClose   = errors.New("RECORD_AFTER_CLOSE")

	// I5: Hardened adversarial-input parser errors.
	ErrOversizeLine      = errors.New("OVERSIZE_LINE")
	ErrOversizePayload   = errors.New("OVERSIZE_PAYLOAD")
	ErrDuplicateKey      = errors.New("DUPLICATE_KEY")
	ErrUnknownField      = errors.New("UNKNOWN_FIELD")
	ErrMalformedJSON     = errors.New("MALFORMED_JSON")
	ErrInvalidUTF8       = errors.New("INVALID_UTF8")
	ErrTrailingGarbage   = errors.New("TRAILING_GARBAGE")
	ErrEpochJumpExceeded = errors.New("EPOCH_JUMP_EXCEEDED")

	// Cryptographic, structural, and lifecycle errors.
	ErrInvalidMAC              = errors.New("INVALID_MAC")
	ErrPayloadHashMismatch     = errors.New("PAYLOAD_HASH_MISMATCH")
	ErrInvalidConfig           = errors.New("INVALID_CONFIG")
	ErrInvalidGenesis          = errors.New("INVALID_GENESIS")
	ErrInvalidState            = errors.New("INVALID_STATE")
	ErrInvalidLogID            = errors.New("INVALID_LOG_ID")
	ErrInvalidVersion          = errors.New("INVALID_VERSION")
	ErrMissingSegmentHeader    = errors.New("MISSING_SEGMENT_HEADER")
	ErrUnexpectedSegmentHeader = errors.New("UNEXPECTED_SEGMENT_HEADER")
	ErrSegmentIDMismatch       = errors.New("SEGMENT_ID_MISMATCH")
	ErrTooManySegments         = errors.New("TOO_MANY_SEGMENTS")
	ErrEmptyLog                = errors.New("EMPTY_LOG")
	ErrClosed                  = errors.New("LOGGER_CLOSED")
)

// VerifyError provides structured, fail-closed error diagnostics for audit verification.
type VerifyError struct {
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
	Code     error  `json:"-"`
	CodeName string `json:"code"`
	Msg      string `json:"msg"`
}

func (e *VerifyError) Error() string {
	loc := ""
	if e.File != "" {
		if e.Line > 0 {
			loc = fmt.Sprintf("%s:%d: ", e.File, e.Line)
		} else {
			loc = fmt.Sprintf("%s: ", e.File)
		}
	}
	return fmt.Sprintf("%s[%s] %s", loc, e.CodeName, e.Msg)
}

func (e *VerifyError) Unwrap() error {
	return e.Code
}

func newVerifyError(file string, line int, code error, format string, args ...any) *VerifyError {
	codeName := "UNKNOWN"
	if code != nil {
		codeName = code.Error()
	}
	return &VerifyError{
		File:     file,
		Line:     line,
		Code:     code,
		CodeName: codeName,
		Msg:      fmt.Sprintf(format, args...),
	}
}
