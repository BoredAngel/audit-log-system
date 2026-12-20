package fslog

import (
	"sync"
	"time"
)

// Clock supplies wall-clock timestamps for log entries and epoch advancement.
type Clock interface {
	Now() time.Time
}

// MonotonicClock is an optional extension of Clock providing monotonic nanoseconds
// to detect backward wall-clock steps within a running process (Invariant I2).
type MonotonicClock interface {
	Clock
	MonoNow() int64
}

// SystemClock uses the host's wall clock and Go's monotonic clock.
type SystemClock struct {
	origin time.Time
}

// NewSystemClock creates a SystemClock anchored to the current monotonic instant.
func NewSystemClock() *SystemClock {
	return &SystemClock{origin: time.Now()}
}

func (c *SystemClock) Now() time.Time {
	return time.Now()
}

func (c *SystemClock) MonoNow() int64 {
	return time.Since(c.origin).Nanoseconds()
}

// FakeClock is a deterministic, thread-safe clock for unit tests and benchmarks.
type FakeClock struct {
	mu     sync.Mutex
	wall   time.Time
	monoNs int64
}

// NewFakeClock creates a FakeClock initialized at start.
func NewFakeClock(start time.Time) *FakeClock {
	return &FakeClock{
		wall:   start.UTC(),
		monoNs: 0,
	}
}

func (c *FakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wall
}

func (c *FakeClock) MonoNow() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.monoNs
}

// Advance moves both the wall clock and monotonic clock forward by d.
func (c *FakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wall = c.wall.Add(d)
	if d > 0 {
		c.monoNs += d.Nanoseconds()
	}
}

// Set replaces the wall clock without changing the monotonic reading.
func (c *FakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wall = t.UTC()
}

// SetWallAndAdvanceMono simulates a wall-clock step/freeze while monotonic time advances.
func (c *FakeClock) SetWallAndAdvanceMono(t time.Time, monoDelta time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wall = t.UTC()
	if monoDelta > 0 {
		c.monoNs += monoDelta.Nanoseconds()
	}
}

// DefaultMaxBackwardDrift is the maximum tolerated difference between monotonic elapsed time
// and wall-clock elapsed time (allows minor NTP slew while flagging backward clock steps).
const DefaultMaxBackwardDrift = 500 * time.Millisecond

// ClockGuard enforces Invariant I2's monotonic high-water mark and backward-step detection.
type ClockGuard struct {
	highWaterWallNs    int64
	hasMonoRef         bool
	lastWallNs         int64
	lastMonoNs         int64
	maxBackwardDriftNs int64
}

// NewClockGuard initializes a ClockGuard with a persisted high-water timestamp.
func NewClockGuard(highWaterWallNs int64, maxBackwardDrift time.Duration) *ClockGuard {
	if maxBackwardDrift <= 0 {
		maxBackwardDrift = DefaultMaxBackwardDrift
	}
	return &ClockGuard{
		highWaterWallNs:    highWaterWallNs,
		maxBackwardDriftNs: maxBackwardDrift.Nanoseconds(),
	}
}

// HighWaterWallNs returns the highest validated wall-clock timestamp seen so far.
func (g *ClockGuard) HighWaterWallNs() int64 {
	return g.highWaterWallNs
}

// ValidateAndAdvance checks wallNs (and optional monoNs) against high-water mark,
// epoch lower bound, and monotonic step divergence. On failure, internal state is untouched.
func (g *ClockGuard) ValidateAndAdvance(wallNs int64, hasMono bool, monoNs int64, minEpochStartNs int64) error {
	if wallNs <= 0 {
		return ErrClockRollback
	}
	if wallNs < minEpochStartNs {
		return ErrClockRollback
	}
	if g.highWaterWallNs > 0 && wallNs < g.highWaterWallNs {
		return ErrClockRollback
	}
	if hasMono && g.hasMonoRef {
		monoDelta := monoNs - g.lastMonoNs
		wallDelta := wallNs - g.lastWallNs
		if monoDelta > 0 && (monoDelta-wallDelta) > g.maxBackwardDriftNs {
			return ErrClockRollback
		}
	}

	if wallNs > g.highWaterWallNs {
		g.highWaterWallNs = wallNs
	}
	if hasMono {
		g.hasMonoRef = true
		g.lastWallNs = wallNs
		g.lastMonoNs = monoNs
	}
	return nil
}

// ReadClock extracts wall-clock Unix nanoseconds and optional monotonic nanoseconds.
func ReadClock(c Clock) (wallNs int64, hasMono bool, monoNs int64) {
	now := c.Now()
	wallNs = now.UnixNano()
	if mc, ok := c.(MonotonicClock); ok {
		return wallNs, true, mc.MonoNow()
	}
	return wallNs, false, 0
}
