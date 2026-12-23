package ring

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestRingFIFO(t *testing.T) {
	r, err := New(3)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for _, v := range []int{1, 2, 3} {
		if err := r.Push(v); err != nil {
			t.Fatalf("Push %d: %v", v, err)
		}
	}
	if err := r.Push(4); err != ErrFull {
		t.Fatalf("expected ErrFull, got %v", err)
	}
	for i, want := range []int{1, 2, 3} {
		v, err := r.Pop()
		if err != nil {
			t.Fatalf("Pop %d: %v", i, err)
		}
		if v != want {
			t.Fatalf("Pop %d: got %v want %v", i, v, want)
		}
	}
	if _, err := r.Pop(); err != ErrEmpty {
		t.Fatalf("expected ErrEmpty, got %v", err)
	}
}

// Fix R2: wrapping past capacity must not corrupt indices.
func TestRingWrapBounds(t *testing.T) {
	r, _ := New(2)
	for i := 0; i < 100; i++ {
		if err := r.Push(i); err != nil {
			t.Fatalf("Push %d: %v", i, err)
		}
		v, err := r.Pop()
		if err != nil {
			t.Fatalf("Pop %d: %v", i, err)
		}
		if v != i {
			t.Fatalf("cycle %d: got %v", i, v)
		}
	}
}

func TestShmRingProducerConsumer(t *testing.T) {
	r, err := OpenShmRing("test-lcs", true)
	if err != nil {
		t.Fatalf("OpenShmRing: %v", err)
	}
	defer r.Close()

	if err := r.ProducerWrite([]byte("imsi-001010000000001")); err != nil {
		t.Fatalf("ProducerWrite: %v", err)
	}
	slot, release := r.Acquire()
	if slot == nil {
		t.Fatalf("expected a slot")
	}
	if got := string(r.SlotPayload(slot)); got != "imsi-001010000000001" {
		t.Fatalf("payload: got %q", got)
	}
	release()
	if slot, _ := r.Acquire(); slot != nil {
		t.Fatalf("expected empty ring after release")
	}
}

func TestShmRingWaitAcquireWakesOnWriteAndCancels(t *testing.T) {
	r, err := OpenShmRing("test-lcs-wait-"+t.Name(), true)
	if err != nil {
		t.Fatalf("OpenShmRing: %v", err)
	}
	defer r.Close()

	type result struct {
		payload string
		release func()
		err     error
	}

	gotCh := make(chan result, 1)
	go func() {
		slot, release, err := r.WaitAcquire(context.Background())
		var payload string
		if slot != nil {
			payload = string(r.SlotPayload(slot))
		}
		gotCh <- result{payload: payload, release: release, err: err}
	}()

	// Garante que WaitAcquire bloqueia enquanto o ring estiver vazio.
	select {
	case res := <-gotCh:
		t.Fatalf("WaitAcquire retornou prematuramente em ring vazio: %+v", res)
	case <-time.After(15 * time.Millisecond):
	}

	const want = "imsi-001010000000099"
	if err := r.ProducerWrite([]byte(want)); err != nil {
		t.Fatalf("ProducerWrite: %v", err)
	}

	select {
	case res := <-gotCh:
		if res.err != nil {
			t.Fatalf("WaitAcquire retornou erro inesperado: %v", res.err)
		}
		if res.payload != want {
			t.Fatalf("payload: got %q, want %q", res.payload, want)
		}
		res.release()
	case <-time.After(time.Second):
		t.Fatalf("WaitAcquire não acordou após ProducerWrite")
	}

	// Verifica cancelamento limpo em ctx.Done().
	ctx, cancel := context.WithCancel(context.Background())
	cancelCh := make(chan error, 1)
	go func() {
		_, _, err := r.WaitAcquire(ctx)
		cancelCh <- err
	}()

	time.Sleep(10 * time.Millisecond)
	cancel()

	select {
	case err := <-cancelCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("erro de cancelamento: got %v, want %v", err, context.Canceled)
		}
	case <-time.After(time.Second):
		t.Fatalf("WaitAcquire não retornou após cancelamento do contexto")
	}
}
