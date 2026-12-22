package hss

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestStoreCRUD(t *testing.T) {
	s := NewStore()
	s.Seed(Subscriber{IMSI: "001010000000001", MSISDN: "5511999990001", Slice: SliceInfo{SST: "1", SD: "010203"}})
	if s.Count() != 1 {
		t.Fatalf("count: %d", s.Count())
	}
	sub, ok := s.Get("001010000000001")
	if !ok {
		t.Fatal("expected subscriber")
	}
	if sub.MSISDN != "5511999990001" {
		t.Errorf("msisdn: %q", sub.MSISDN)
	}
	if _, ok := s.Get("nope"); ok {
		t.Error("unexpected subscriber")
	}
}

func TestTPSMeterWindowed(t *testing.T) {
	d := NewHSSStateDaemon(1000, 0.8)
	m := NewTPSMeter(d, time.Second)
	now := time.Now()
	for i := 0; i < 100; i++ {
		m.Inc(now.Add(time.Duration(i) * time.Millisecond))
	}
	// 100 events spread over ~100ms, window 1s -> ~100 TPS.
	if rate := m.Rate(now.Add(500 * time.Millisecond)); rate < 90 || rate > 120 {
		t.Errorf("rate: %v (want ~100 within window)", rate)
	}
	// Events all fall outside the window after 2s -> 0.
	if rate := m.Rate(now.Add(2 * time.Second)); rate != 0 {
		t.Errorf("rate after expiry: %v", rate)
	}
}

func TestDaemonThrottle(t *testing.T) {
	d := NewHSSStateDaemon(100, 0.5)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := NewTPSMeter(d, time.Second)
	go m.Run(ctx)

	// 200 requests at 100/s capacity * 0.5 ratio -> heavy rejection expected.
	var admitted, rejected int
	for i := 0; i < 200; i++ {
		if d.AllowRequest() {
			admitted++
		} else {
			rejected++
		}
		time.Sleep(5 * time.Millisecond)
	}
	if rejected == 0 {
		t.Fatalf("expected some rejections (admitted=%d rejected=%d)", admitted, rejected)
	}
	if d.CurrentIntegrity() < 0 || d.CurrentIntegrity() > 1 {
		t.Errorf("integrity out of range: %v", d.CurrentIntegrity())
	}
}

func TestTimeRingWrapAndBoundedCapacity(t *testing.T) {
	r := newTimeRing(64)
	base := time.Now()
	const window = time.Second

	// Push 10,000 events spaced 20ms apart (at most ~51 live per 1s window).
	// A re-sliced []time.Time would repeatedly reallocate; the circular buffer
	// must stay at its initial 64-slot capacity across hundreds of wraps.
	for i := 0; i < 10000; i++ {
		ts := base.Add(time.Duration(i) * 20 * time.Millisecond)
		r.TrimBefore(ts.Add(-window))
		r.Push(ts)
	}
	if got := r.Cap(); got != 64 {
		t.Fatalf("expected steady ring capacity 64 across 10k wraps, got %d", got)
	}
	if got := r.Len(); got != 51 {
		t.Fatalf("expected 51 live events in 1s window at 20ms spacing, got %d", got)
	}

	// Expire everything and ensure head/count reset cleanly.
	r.TrimBefore(base.Add(10000*20*time.Millisecond + 2*window))
	if r.Len() != 0 {
		t.Fatalf("expected 0 events after full expiry, got %d", r.Len())
	}
}

func TestTimeRingGrowPreservesOrderWhenWrapped(t *testing.T) {
	r := newTimeRing(64)
	base := time.Now()

	// Advance head past 0 so the ring is wrapped before growing.
	for i := 0; i < 40; i++ {
		r.Push(base.Add(time.Duration(i) * time.Millisecond))
	}
	r.TrimBefore(base.Add(30 * time.Millisecond)) // head=30, count=10

	// Push 100 more events to trigger growth while wrapped.
	for i := 40; i < 140; i++ {
		r.Push(base.Add(time.Duration(i) * time.Millisecond))
	}
	if r.Len() != 110 {
		t.Fatalf("expected 110 events after wrapped grow, got %d", r.Len())
	}
	if r.Cap() != 128 {
		t.Fatalf("expected capacity 128 after grow, got %d", r.Cap())
	}

	// Trimming at +100ms should keep timestamps [100..139] -> 40 events.
	r.TrimBefore(base.Add(100 * time.Millisecond))
	if r.Len() != 40 {
		t.Fatalf("expected 40 events after post-grow trim, got %d", r.Len())
	}
}

func TestHSSStateDaemonAndTPSMeterConcurrentRace(t *testing.T) {
	d := NewHSSStateDaemon(500, 0.8)
	m := NewTPSMeter(d, 50*time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	var runWG sync.WaitGroup
	runWG.Add(1)
	go func() {
		defer runWG.Done()
		m.Run(ctx)
	}()

	const workers = 8
	const iters = 100
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				_ = d.AllowRequest()
				_ = d.CurrentLoad()
				m.Tick()
				now := time.Now()
				m.Inc(now)
				_ = m.Rate(now)
			}
		}()
	}
	wg.Wait()
	cancel()
	runWG.Wait()

	if total := d.Admitted() + d.Rejected(); total != workers*iters {
		t.Errorf("admitted+rejected = %d, want %d", total, workers*iters)
	}
}

func BenchmarkTPSMeterSlidingWindow(b *testing.B) {
	d := NewHSSStateDaemon(2000, 0.8)
	m := NewTPSMeter(d, time.Second)
	now := time.Now()

	// Warm up one full 1s window (1000 events at 1ms spacing).
	for i := 0; i < 1000; i++ {
		now = now.Add(time.Millisecond)
		m.Inc(now)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		now = now.Add(time.Millisecond)
		m.Inc(now)
	}
}

func BenchmarkHSSStateDaemonAllowRequest(b *testing.B) {
	d := NewHSSStateDaemon(10000, 0.8)

	// Warm up buffer.
	for i := 0; i < 64; i++ {
		d.AllowRequest()
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		d.AllowRequest()
	}
}
