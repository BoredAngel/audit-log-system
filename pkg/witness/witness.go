package witness

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

// ErrNonMonotonic is returned when a witness receives or reads an epoch
// anchor that is not strictly greater than the previously accepted epoch.
var ErrNonMonotonic = errors.New("WITNESS_NON_MONOTONIC")

// Anchor represents an epoch-seal commitment delivered to an external witness.
type Anchor struct {
	LogID      string `json:"log_id"`
	Epoch      int64  `json:"epoch"`
	LastSeq    int64  `json:"last_seq"`
	HeadTagHex string `json:"head_tag"`
	SealMACHex string `json:"seal_mac"`
}

// Witness records and retrieves epoch-seal anchors outside the host's trust domain.
type Witness interface {
	RecordAnchor(anchor Anchor) error
	LoadAnchors(logID string) ([]Anchor, error)
}

// AsyncAnchorQueue delivers anchors to a Witness without blocking Logger.Append.
// Failed deliveries remain queued and retried in the background while tracking backlog depth.
type AsyncAnchorQueue struct {
	witness   Witness
	ch        chan Anchor
	stopCh    chan struct{}
	doneCh    chan struct{}
	retryWait time.Duration

	mu       sync.Mutex
	pending  []Anchor
	backlog  atomic.Int64
	failures atomic.Int64
	closed   bool
}

// NewAsyncAnchorQueue creates a non-blocking witness delivery queue.
func NewAsyncAnchorQueue(w Witness, bufferSize int, retryWait time.Duration) *AsyncAnchorQueue {
	if bufferSize <= 0 {
		bufferSize = 256
	}
	if retryWait <= 0 {
		retryWait = 25 * time.Millisecond
	}
	q := &AsyncAnchorQueue{
		witness:   w,
		ch:        make(chan Anchor, bufferSize),
		stopCh:    make(chan struct{}),
		doneCh:    make(chan struct{}),
		retryWait: retryWait,
	}
	go q.loop()
	return q
}

// Enqueue schedules an anchor for asynchronous delivery without blocking.
// Returns false if the queue is closed.
func (q *AsyncAnchorQueue) Enqueue(a Anchor) bool {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return false
	}
	q.backlog.Add(1)
	select {
	case q.ch <- a:
		q.mu.Unlock()
		return true
	default:
		// Channel full: spill into slice so Append never blocks.
		q.pending = append(q.pending, a)
		q.mu.Unlock()
		return true
	}
}

// Backlog returns the number of anchors not yet acknowledged by the witness.
func (q *AsyncAnchorQueue) Backlog() int64 {
	return q.backlog.Load()
}

// FailureCount returns the cumulative number of failed delivery attempts.
func (q *AsyncAnchorQueue) FailureCount() int64 {
	return q.failures.Load()
}

// Flush attempts to drain queued anchors up to the timeout and stops the worker.
func (q *AsyncAnchorQueue) Flush(timeout time.Duration) {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		<-q.doneCh
		return
	}
	q.closed = true
	close(q.stopCh)
	q.mu.Unlock()

	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	select {
	case <-q.doneCh:
	case <-time.After(timeout):
	}
}

func (q *AsyncAnchorQueue) nextAnchor() (Anchor, bool) {
	q.mu.Lock()
	if len(q.pending) > 0 {
		a := q.pending[0]
		q.pending = q.pending[1:]
		q.mu.Unlock()
		return a, true
	}
	q.mu.Unlock()

	select {
	case a := <-q.ch:
		return a, true
	default:
		return Anchor{}, false
	}
}

func (q *AsyncAnchorQueue) requeueFront(a Anchor) {
	q.mu.Lock()
	q.pending = append([]Anchor{a}, q.pending...)
	q.mu.Unlock()
}

func (q *AsyncAnchorQueue) deliver(a Anchor) bool {
	if err := q.witness.RecordAnchor(a); err != nil {
		// Non-monotonic errors are permanent protocol errors; drop rather than spin forever.
		if errors.Is(err, ErrNonMonotonic) {
			q.failures.Add(1)
			q.backlog.Add(-1)
			return true
		}
		q.failures.Add(1)
		q.requeueFront(a)
		return false
	}
	q.backlog.Add(-1)
	return true
}

func (q *AsyncAnchorQueue) loop() {
	defer close(q.doneCh)
	for {
		if a, ok := q.nextAnchor(); ok {
			if !q.deliver(a) {
				select {
				case <-q.stopCh:
					// Best-effort final attempt on shutdown.
					q.drainOnce()
					return
				case <-time.After(q.retryWait):
				}
			}
			continue
		}

		select {
		case a := <-q.ch:
			if !q.deliver(a) {
				select {
				case <-q.stopCh:
					q.drainOnce()
					return
				case <-time.After(q.retryWait):
				}
			}
		case <-q.stopCh:
			q.drainOnce()
			return
		}
	}
}

func (q *AsyncAnchorQueue) drainOnce() {
	for {
		a, ok := q.nextAnchor()
		if !ok {
			return
		}
		if !q.deliver(a) {
			return
		}
	}
}
