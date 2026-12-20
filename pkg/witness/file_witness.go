package witness

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
)

// FileWitness is an append-only local file witness simulating an external trust domain.
// As documented in the threat model and limitations, placing a witness on the same host
// is strictly an experimental simulation; production deployments require an independent host,
// WORM storage, or external transparency log.
type FileWitness struct {
	mu          sync.Mutex
	path        string
	lastEpochs  map[string]int64
	unavailable atomic.Bool
}

// NewFileWitness opens or creates an append-only witness file and loads existing anchors
// to enforce strict epoch monotonicity across restarts.
func NewFileWitness(path string) (*FileWitness, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	fw := &FileWitness{
		path:       path,
		lastEpochs: make(map[string]int64),
	}
	if _, err := os.Stat(path); err == nil {
		if err := fw.loadIndexLocked(); err != nil {
			return nil, err
		}
	}
	return fw, nil
}

// OpenFileWitnessReadOnly opens an EXISTING witness file for fail-closed verification.
// Unlike NewFileWitness, it fails if path does not exist or is a directory.
func OpenFileWitnessReadOnly(path string) (*FileWitness, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("open witness %s: %w", path, err)
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("witness path %s is a directory", path)
	}
	fw := &FileWitness{
		path:       path,
		lastEpochs: make(map[string]int64),
	}
	if err := fw.loadIndexLocked(); err != nil {
		return nil, err
	}
	return fw, nil
}

// SetUnavailable toggles simulated witness outages for testing the non-blocking backlog queue.
func (w *FileWitness) SetUnavailable(down bool) {
	w.unavailable.Store(down)
}

func (w *FileWitness) loadIndexLocked() error {
	f, err := os.Open(w.path)
	if err != nil {
		return err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	lineNum := 0
	for sc.Scan() {
		lineNum++
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var a Anchor
		if err := json.Unmarshal(line, &a); err != nil {
			return fmt.Errorf("witness line %d malformed: %w", lineNum, err)
		}
		if prev, ok := w.lastEpochs[a.LogID]; ok && a.Epoch <= prev {
			return fmt.Errorf("%w: log %q epoch %d <= previous %d (line %d)", ErrNonMonotonic, a.LogID, a.Epoch, prev, lineNum)
		}
		w.lastEpochs[a.LogID] = a.Epoch
	}
	return sc.Err()
}

// RecordAnchor appends an epoch anchor if its epoch is strictly greater than any previous
// anchor recorded for the same log_id.
func (w *FileWitness) RecordAnchor(anchor Anchor) error {
	if w.unavailable.Load() {
		return errors.New("witness temporarily unavailable")
	}
	if anchor.LogID == "" || anchor.Epoch < 0 {
		return errors.New("invalid anchor")
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	if prev, ok := w.lastEpochs[anchor.LogID]; ok && anchor.Epoch <= prev {
		return fmt.Errorf("%w: log %q epoch %d <= previous %d", ErrNonMonotonic, anchor.LogID, anchor.Epoch, prev)
	}

	raw, err := json.Marshal(anchor)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')

	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	w.lastEpochs[anchor.LogID] = anchor.Epoch
	return nil
}

// LoadAnchors reads and validates all anchors for logID from the witness file.
func (w *FileWitness) LoadAnchors(logID string) ([]Anchor, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	f, err := os.Open(w.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	var anchors []Anchor
	lastEpoch := int64(-1)
	hasPrev := false

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	lineNum := 0
	for sc.Scan() {
		lineNum++
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var a Anchor
		if err := json.Unmarshal(line, &a); err != nil {
			return nil, fmt.Errorf("witness line %d malformed: %w", lineNum, err)
		}
		if a.LogID != logID {
			continue
		}
		if hasPrev && a.Epoch <= lastEpoch {
			return nil, fmt.Errorf("%w: log %q epoch %d <= previous %d", ErrNonMonotonic, logID, a.Epoch, lastEpoch)
		}
		hasPrev = true
		lastEpoch = a.Epoch
		anchors = append(anchors, a)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return anchors, nil
}
