// Package hss implements the local subscriber store that backs the ARKHE-LCS
// pipeline when no real UDM is reachable, plus a transactions-per-second meter
// (fix R5).
package hss

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// Subscriber is the minimal S6a subscriber profile needed by the DRA/AMF leg.
type Subscriber struct {
	IMSI   string
	MSISDN string
	Slice  SliceInfo
}

// SliceInfo is a 5G network slice selection descriptor.
type SliceInfo struct {
	SST string // slice/service type, e.g. "1"
	SD  string // slice differentiator, e.g. "010203"
}

// Store is an in-memory HSS subscriber store.
type Store struct {
	mu     sync.RWMutex
	byIMSI map[string]Subscriber
}

// NewStore returns an empty subscriber store.
func NewStore() *Store {
	return &Store{byIMSI: make(map[string]Subscriber)}
}

// Put upserts a subscriber.
func (s *Store) Put(sub Subscriber) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byIMSI[sub.IMSI] = sub
}

// Get returns a subscriber by IMSI.
func (s *Store) Get(imsi string) (Subscriber, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sub, ok := s.byIMSI[imsi]
	return sub, ok
}

// Count returns the number of stored subscribers.
func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.byIMSI)
}

// Seed populates the store with the sample subscribers used by the local DRA.
func (s *Store) Seed(subs ...Subscriber) {
	for _, sub := range subs {
		s.Put(sub)
	}
}

const (
	defaultTimeRingCap    = 64
	maxInitialTimeRingCap = 4096
)

// timeWindowBuffer defines the internal circular buffer contract used by
// HSSStateDaemon and TPSMeter to track sliding-window timestamps in amortized
// O(1) time without retaining expired backing-array prefixes.
type timeWindowBuffer interface {
	Push(t time.Time)
	TrimBefore(cutoff time.Time)
	Len() int
}

// timeRing is a power-of-two circular ring buffer of timestamps.
type timeRing struct {
	buf   []time.Time
	head  int
	count int
}

var _ timeWindowBuffer = (*timeRing)(nil)

func nextTimeRingCap(n int) int {
	if n <= defaultTimeRingCap {
		return defaultTimeRingCap
	}
	c := defaultTimeRingCap
	for c < n && c < maxInitialTimeRingCap {
		c <<= 1
	}
	return c
}

func newTimeRing(initialCap int) timeRing {
	return timeRing{
		buf: make([]time.Time, nextTimeRingCap(initialCap)),
	}
}

func (r *timeRing) Push(t time.Time) {
	if r.count == len(r.buf) {
		r.grow()
	}
	tail := (r.head + r.count) & (len(r.buf) - 1)
	r.buf[tail] = t
	r.count++
}

func (r *timeRing) TrimBefore(cutoff time.Time) {
	if r.count == 0 {
		return
	}
	mask := len(r.buf) - 1
	for r.count > 0 && r.buf[r.head].Before(cutoff) {
		r.buf[r.head] = time.Time{}
		r.head = (r.head + 1) & mask
		r.count--
	}
	if r.count == 0 {
		r.head = 0
	}
}

func (r *timeRing) Len() int { return r.count }

func (r *timeRing) Cap() int { return len(r.buf) }

func (r *timeRing) grow() {
	newCap := len(r.buf) * 2
	if newCap == 0 {
		newCap = defaultTimeRingCap
	}
	next := make([]time.Time, newCap)
	if r.count > 0 {
		first := len(r.buf) - r.head
		if first > r.count {
			first = r.count
		}
		copy(next, r.buf[r.head:r.head+first])
		if first < r.count {
			copy(next[first:], r.buf[:r.count-first])
		}
	}
	r.buf = next
	r.head = 0
}

// HSSStateDaemon is the load-aware admission gate for the LCS pipeline.
// AllowRequest returns false (and therefore sheds load) when the sustained
// transaction rate crosses the throttle ratio of the configured capacity.
type HSSStateDaemon struct {
	maxTPS        float64
	throttleRatio float64
	window        time.Duration
	events        timeRing
	mu            sync.Mutex
	admitted      atomic.Uint64
	rejected      atomic.Uint64
}

// NewHSSStateDaemon returns a daemon that admits up to maxTPS transactions,
// rejecting requests once the sustained rate exceeds throttleRatio*maxTPS.
func NewHSSStateDaemon(maxTPS, throttleRatio float64) *HSSStateDaemon {
	if maxTPS <= 0 {
		maxTPS = 1
	}
	if throttleRatio <= 0 || throttleRatio > 1 {
		throttleRatio = 0.8
	}
	initialCap := int(maxTPS*throttleRatio) + 16
	return &HSSStateDaemon{
		maxTPS:        maxTPS,
		throttleRatio: throttleRatio,
		window:        time.Second,
		events:        newTimeRing(initialCap),
	}
}

// AllowRequest admits or sheds a request based on the current windowed rate.
func (d *HSSStateDaemon) AllowRequest() bool {
	now := time.Now()
	d.mu.Lock()
	d.events.TrimBefore(now.Add(-d.window))
	d.events.Push(now)
	rate := float64(d.events.Len()) / d.window.Seconds()
	d.mu.Unlock()

	if rate > d.maxTPS*d.throttleRatio {
		d.rejected.Add(1)
		return false
	}
	d.admitted.Add(1)
	return true
}

// Admitted returns the total number of admitted requests.
func (d *HSSStateDaemon) Admitted() uint64 { return d.admitted.Load() }

// Rejected returns the total number of rejected (shed) requests.
func (d *HSSStateDaemon) Rejected() uint64 { return d.rejected.Load() }

// MaxTPS returns the configured capacity.
func (d *HSSStateDaemon) MaxTPS() float64 { return d.maxTPS }

// ThrottleRatio returns the configured admission ratio.
func (d *HSSStateDaemon) ThrottleRatio() float64 { return d.throttleRatio }

// CurrentLoad returns the current windowed transaction rate.
func (d *HSSStateDaemon) CurrentLoad() float64 {
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.events.TrimBefore(now.Add(-d.window))
	return float64(d.events.Len()) / d.window.Seconds()
}

// CurrentIntegrity returns a [0,1] health score: 1.0 while nothing is being
// shed, decaying toward 0 as rejection dominates.
func (d *HSSStateDaemon) CurrentIntegrity() float64 {
	adm := d.admitted.Load()
	rej := d.rejected.Load()
	total := adm + rej
	if total == 0 {
		return 1
	}
	return float64(adm) / float64(total)
}

// TPSMeter measures transactions per second over a sliding window.
//
// Fix R5: the meter uses a monotonic sliding window instead of a cumulative
// counter, so the rate is correct after idle periods and across window wraps.
type TPSMeter struct {
	mu     sync.Mutex
	daemon *HSSStateDaemon
	window time.Duration
	events timeRing
}

// NewTPSMeter returns a meter over the given window, driven by the daemon's
// transaction counter.
func NewTPSMeter(daemon *HSSStateDaemon, window time.Duration) *TPSMeter {
	if window <= 0 {
		window = time.Second
	}
	initialCap := defaultTimeRingCap
	if daemon != nil {
		initialCap = int(daemon.maxTPS*window.Seconds()) + 16
	}
	return &TPSMeter{
		daemon: daemon,
		window: window,
		events: newTimeRing(initialCap),
	}
}

// Tick records one transaction at the current time.
func (m *TPSMeter) Tick() {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events.TrimBefore(now.Add(-m.window))
	m.events.Push(now)
}

// Run periodically trims the sliding window while ctx is active.
func (m *TPSMeter) Run(ctx context.Context) {
	interval := m.window / 4
	if interval <= 0 {
		interval = time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			m.mu.Lock()
			m.events.TrimBefore(now.Add(-m.window))
			m.mu.Unlock()
		}
	}
}

// Rate returns transactions per second measured at time now.
func (m *TPSMeter) Rate(now time.Time) float64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events.TrimBefore(now.Add(-m.window))
	return float64(m.events.Len()) / m.window.Seconds()
}

// Inc records one transaction at time now.
func (m *TPSMeter) Inc(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events.TrimBefore(now.Add(-m.window))
	m.events.Push(now)
}
