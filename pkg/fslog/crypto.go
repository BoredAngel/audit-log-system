package fslog

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"runtime"
)

const (
	// KeySize is the byte length of all HKDF-derived keys and HMAC-SHA256 / SHA-256 digests.
	KeySize = 32

	labelGenesisEntry = "fslog-genesis-entry-v1\x00"
	labelGenesisSeal  = "fslog-genesis-seal-v1\x00"
	labelGenesisSeg   = "fslog-genesis-seg-v1\x00"

	labelEpochNext = "fslog-epoch-v1\x00"
	labelEpochSeal = "fslog-seal-v1\x00"
	labelEpochSeg  = "fslog-seg-v1\x00"
	labelEntryInit = "fslog-entry-init-v1\x00"
	labelEntryMAC  = "fslog-entry-mac-v1\x00"
	labelEntryNext = "fslog-entry-next-v1\x00"
)

// ZeroBytes performs best-effort logical erasure of sensitive byte slices.
// See key_erasure_notes.md for documented runtime/hardware caveats in Go.
func ZeroBytes(b []byte) {
	if len(b) == 0 {
		return
	}
	clear(b)
	runtime.KeepAlive(b)
}

// GenerateRandomKey generates a cryptographically secure 32-byte random key.
func GenerateRandomKey() ([]byte, error) {
	k := make([]byte, KeySize)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, nil
}

// EncodeHex encodes a 32-byte hash or MAC as lowercase hex.
func EncodeHex(b []byte) string {
	return hex.EncodeToString(b)
}

// DecodeHashHex strictly decodes a 64-character lowercase hexadecimal 32-byte value.
func DecodeHashHex(s string) ([]byte, error) {
	if len(s) != KeySize*2 {
		return nil, fmt.Errorf("expected %d hex chars, got %d", KeySize*2, len(s))
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return nil, fmt.Errorf("invalid lowercase hex character at offset %d", i)
		}
	}
	out, err := hex.DecodeString(s)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// SHA256Bytes returns the 32-byte SHA-256 digest of data.
func SHA256Bytes(data []byte) []byte {
	sum := sha256.Sum256(data)
	out := make([]byte, KeySize)
	copy(out, sum[:])
	return out
}

// DeriveGenesisAnchors computes the three domain-separated genesis anchors:
//   - genesis_entry_anchor
//   - genesis_seal_anchor
//   - genesis_seg_anchor
func DeriveGenesisAnchors(logID string, t0Ns, deltaNs int64) (entryAnchor, sealAnchor, segAnchor []byte) {
	entryAnchor = deriveGenesisAnchor(labelGenesisEntry, logID, t0Ns, deltaNs)
	sealAnchor = deriveGenesisAnchor(labelGenesisSeal, logID, t0Ns, deltaNs)
	segAnchor = deriveGenesisAnchor(labelGenesisSeg, logID, t0Ns, deltaNs)
	return
}

func deriveGenesisAnchor(label, logID string, t0Ns, deltaNs int64) []byte {
	buf := make([]byte, 0, len(label)+4+len(logID)+16)
	buf = append(buf, label...)
	buf = appendLenPrefixedString(buf, logID)
	buf = appendBE64(buf, t0Ns)
	buf = appendBE64(buf, deltaNs)
	return SHA256Bytes(buf)
}

func hkdfExpandWithInt64(secret []byte, label string, idx int64) ([]byte, error) {
	if len(secret) != KeySize {
		return nil, fmt.Errorf("invalid HKDF secret length: %d", len(secret))
	}
	var infoBuf [64]byte
	info := infoBuf[:0]
	info = append(info, label...)
	info = appendBE64(info, idx)
	return hkdf.Expand(sha256.New, secret, string(info), KeySize)
}

// EpochKeys holds the subkeys derived at the start of epoch e from E_e.
type EpochKeys struct {
	NextEpochKey []byte // E_{e+1}
	SealKey      []byte // K^{seal}_e
	SegKey       []byte // K^{seg}_e
	EntryInitKey []byte // K_{e,0}
}

// Zero clears all subkeys inside EpochKeys.
func (k *EpochKeys) Zero() {
	ZeroBytes(k.NextEpochKey)
	ZeroBytes(k.SealKey)
	ZeroBytes(k.SegKey)
	ZeroBytes(k.EntryInitKey)
}

// DeriveEpochKeys derives (E_{e+1}, K^{seal}_e, K^{seg}_e, K_{e,0}) from E_e using HKDF-SHA256.
// Callers must immediately zero epochKey after calling this function (or use DeriveAndEraseEpochKeys).
func DeriveEpochKeys(epochKey []byte, epoch int64) (EpochKeys, error) {
	nextE, err := hkdfExpandWithInt64(epochKey, labelEpochNext, epoch+1)
	if err != nil {
		return EpochKeys{}, err
	}
	sealK, err := hkdfExpandWithInt64(epochKey, labelEpochSeal, epoch)
	if err != nil {
		ZeroBytes(nextE)
		return EpochKeys{}, err
	}
	segK, err := hkdfExpandWithInt64(epochKey, labelEpochSeg, epoch)
	if err != nil {
		ZeroBytes(nextE)
		ZeroBytes(sealK)
		return EpochKeys{}, err
	}
	entryInitK, err := hkdfExpandWithInt64(epochKey, labelEntryInit, epoch)
	if err != nil {
		ZeroBytes(nextE)
		ZeroBytes(sealK)
		ZeroBytes(segK)
		return EpochKeys{}, err
	}
	return EpochKeys{
		NextEpochKey: nextE,
		SealKey:      sealK,
		SegKey:       segK,
		EntryInitKey: entryInitK,
	}, nil
}

// DeriveAndEraseEpochKeys derives all start-of-epoch subkeys and immediately zeroes epochKey (E_e).
func DeriveAndEraseEpochKeys(epochKey []byte, epoch int64) (EpochKeys, error) {
	defer ZeroBytes(epochKey)
	return DeriveEpochKeys(epochKey, epoch)
}

// DeriveNextEpochKey derives only E_{e+1} from E_e (used for epoch-chain replay benchmarks).
func DeriveNextEpochKey(epochKey []byte, nextEpoch int64) ([]byte, error) {
	return hkdfExpandWithInt64(epochKey, labelEpochNext, nextEpoch)
}

// DeriveEntryKeys enforces key separation between per-entry MAC key K^{mac} and next ratchet key K_next.
func DeriveEntryKeys(ratchetKey []byte, seq int64) (macKey, nextRatchetKey []byte, err error) {
	macKey, err = hkdfExpandWithInt64(ratchetKey, labelEntryMAC, seq)
	if err != nil {
		return nil, nil, err
	}
	nextRatchetKey, err = hkdfExpandWithInt64(ratchetKey, labelEntryNext, seq)
	if err != nil {
		ZeroBytes(macKey)
		return nil, nil, err
	}
	return macKey, nextRatchetKey, nil
}

// DeriveAndEraseEntryKeys derives (K^{mac}, K_next) and immediately zeroes ratchetKey (K_cur).
func DeriveAndEraseEntryKeys(ratchetKey []byte, seq int64) (macKey, nextRatchetKey []byte, err error) {
	defer ZeroBytes(ratchetKey)
	return DeriveEntryKeys(ratchetKey, seq)
}

// FastForwardRatchetKey advances K_cur from fromSeq through toSeqInclusive (inclusive)
// without computing MACs, erasing intermediate keys at each step.
func FastForwardRatchetKey(ratchetKey []byte, fromSeq, toSeqInclusive int64) ([]byte, error) {
	cur := make([]byte, len(ratchetKey))
	copy(cur, ratchetKey)
	ZeroBytes(ratchetKey)
	for s := fromSeq; s <= toSeqInclusive; s++ {
		next, err := hkdfExpandWithInt64(cur, labelEntryNext, s)
		ZeroBytes(cur)
		if err != nil {
			return nil, err
		}
		cur = next
	}
	return cur, nil
}

// ComputeHMAC computes HMAC-SHA256(key, msg).
func ComputeHMAC(key, msg []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	return mac.Sum(nil)
}

// VerifyHMAC checks expectedMAC == HMAC-SHA256(key, msg) in constant time.
func VerifyHMAC(key, msg, expectedMAC []byte) bool {
	actual := ComputeHMAC(key, msg)
	return hmac.Equal(actual, expectedMAC)
}

func appendU32(dst []byte, v uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return append(dst, b[:]...)
}

func appendBE64(dst []byte, v int64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(v))
	return append(dst, b[:]...)
}

func appendLenPrefixedString(dst []byte, s string) []byte {
	dst = appendU32(dst, uint32(len(s)))
	return append(dst, s...)
}

// CanonicalSegmentHeader encodes SEGMENT_HEADER fields for MAC calculation (§3.3).
func CanonicalSegmentHeader(
	version uint32,
	logID string,
	segmentID int64,
	prevSegmentID int64,
	prevCloseTag []byte,
	startEpoch int64,
	startNextSeq int64,
	prevEntryTag []byte,
	prevSealEpoch int64,
	prevSealTag []byte,
) []byte {
	buf := make([]byte, 0, 256)
	buf = append(buf, TypeSegmentHeader+"\x00"...)
	buf = appendU32(buf, version)
	buf = appendLenPrefixedString(buf, logID)
	buf = appendBE64(buf, segmentID)
	buf = appendBE64(buf, prevSegmentID)
	buf = append(buf, prevCloseTag...)
	buf = appendBE64(buf, startEpoch)
	buf = appendBE64(buf, startNextSeq)
	buf = append(buf, prevEntryTag...)
	buf = appendBE64(buf, prevSealEpoch)
	buf = append(buf, prevSealTag...)
	return buf
}

// CanonicalEntry encodes ENTRY fields for MAC calculation (§3.3).
func CanonicalEntry(
	version uint32,
	logID string,
	segmentID int64,
	epoch int64,
	seq int64,
	timestampNs int64,
	prevTag []byte,
	payloadHash []byte,
) []byte {
	buf := make([]byte, 0, 192)
	buf = append(buf, TypeEntry+"\x00"...)
	buf = appendU32(buf, version)
	buf = appendLenPrefixedString(buf, logID)
	buf = appendBE64(buf, segmentID)
	buf = appendBE64(buf, epoch)
	buf = appendBE64(buf, seq)
	buf = appendBE64(buf, timestampNs)
	buf = append(buf, prevTag...)
	buf = append(buf, payloadHash...)
	return buf
}

// CanonicalEpochSeal encodes EPOCH_SEAL fields for MAC calculation (§3.3).
func CanonicalEpochSeal(
	version uint32,
	logID string,
	segmentID int64,
	epoch int64,
	firstSeq int64,
	lastSeq int64,
	entryCount int64,
	headTag []byte,
	prevSealTag []byte,
) []byte {
	buf := make([]byte, 0, 192)
	buf = append(buf, TypeEpochSeal+"\x00"...)
	buf = appendU32(buf, version)
	buf = appendLenPrefixedString(buf, logID)
	buf = appendBE64(buf, segmentID)
	buf = appendBE64(buf, epoch)
	buf = appendBE64(buf, firstSeq)
	buf = appendBE64(buf, lastSeq)
	buf = appendBE64(buf, entryCount)
	buf = append(buf, headTag...)
	buf = append(buf, prevSealTag...)
	return buf
}

// CanonicalSegmentClose encodes SEGMENT_CLOSE fields for MAC calculation (§3.3).
func CanonicalSegmentClose(
	version uint32,
	logID string,
	segmentID int64,
	epoch int64,
	closeReason string,
	entryCount int64,
	finalNextSeq int64,
	finalEntryTag []byte,
	lastSealEpoch int64,
	lastSealTag []byte,
) []byte {
	buf := make([]byte, 0, 256)
	buf = append(buf, TypeSegmentClose+"\x00"...)
	buf = appendU32(buf, version)
	buf = appendLenPrefixedString(buf, logID)
	buf = appendBE64(buf, segmentID)
	buf = appendBE64(buf, epoch)
	buf = appendLenPrefixedString(buf, closeReason)
	buf = appendBE64(buf, entryCount)
	buf = appendBE64(buf, finalNextSeq)
	buf = append(buf, finalEntryTag...)
	buf = appendBE64(buf, lastSealEpoch)
	buf = append(buf, lastSealTag...)
	return buf
}
