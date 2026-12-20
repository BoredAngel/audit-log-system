package baselines

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"fslog/pkg/fslog"
)

// BaselineRecord is the common JSONL record format for B1 (hashchain) and B2 (statichmac).
type BaselineRecord struct {
	Seq         int64           `json:"seq"`
	TimestampNs int64           `json:"timestamp_ns"`
	PrevDigest  string          `json:"prev_digest"`
	Payload     json.RawMessage `json:"payload"`
	Digest      string          `json:"digest"`
}

// SidecarIndexEntry models an unauthenticated reader index used by B1/B2 (vulnerable to I4).
type SidecarIndexEntry struct {
	Seq     int64           `json:"seq"`
	Payload json.RawMessage `json:"payload"`
}

// Logger is the uniform write interface shared across baselines and benchmarks.
type Logger interface {
	Append(payload json.RawMessage) (*BaselineRecord, error)
	Rotate() error
	Close() error
}

// Config controls baseline logger durability and rotation.
type Config struct {
	Dir               string
	SyncMode          fslog.SyncMode
	MaxSegmentEntries int64
	Clock             fslog.Clock
}

// ListSegmentIDs lists seg-XXXXXX.jsonl files sorted ascending.
func ListSegmentIDs(dir string) ([]int64, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if id, ok := parseSegName(e.Name()); ok {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids, nil
}

// SegmentFilename returns seg-XXXXXX.jsonl.
func SegmentFilename(id int64) string {
	return fmt.Sprintf("seg-%06d.jsonl", id)
}

func parseSegName(name string) (int64, bool) {
	if !strings.HasPrefix(name, "seg-") || !strings.HasSuffix(name, ".jsonl") {
		return 0, false
	}
	mid := name[len("seg-") : len(name)-len(".jsonl")]
	id, err := strconv.ParseInt(mid, 10, 64)
	if err != nil || id < 0 {
		return 0, false
	}
	return id, true
}
