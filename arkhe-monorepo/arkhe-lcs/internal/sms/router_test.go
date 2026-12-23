package sms

import (
	"context"
	"fmt"
	"sync"
	"testing"
)

func TestSMSRouterBoundedCapacityAndConcurrentAccess(t *testing.T) {
	const capacity = 32
	router := NewSMSRouterWithCapacity("127.0.0.1:6379", "127.0.0.1:9092", capacity)
	defer router.Close()

	// Verifica limite de capacidade em escritas sequenciais.
	for i := 0; i < capacity*4; i++ {
		key := fmt.Sprintf("imsi-00101000000%04d", i)
		router.Put(key, "DELIVERED")
		if got := router.Len(); got > capacity {
			t.Fatalf("cache excedeu maxEntries=%d: len=%d", capacity, got)
		}
	}
	if got := router.Len(); got != capacity {
		t.Fatalf("esperava cache cheio com %d entradas, obteve %d", capacity, got)
	}

	// Atualiza chave já existente sem violar o teto.
	router.Put("imsi-existing", "PENDING")
	router.Put("imsi-existing", "DELIVERED")
	if status, ok := router.Get("imsi-existing"); !ok || status != "DELIVERED" {
		t.Fatalf("esperava imsi-existing=DELIVERED, obteve ok=%v status=%q", ok, status)
	}
	if got := router.Len(); got > capacity {
		t.Fatalf("cache excedeu maxEntries=%d após atualização: len=%d", capacity, got)
	}

	// Exercita leitores (RLock), escritores (Lock) e invalidate() concorrentemente sob -race.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	router.StartCacheInvalidator(ctx)

	var wg sync.WaitGroup
	const workers = 8
	const opsPerWorker = 250

	for w := 0; w < workers; w++ {
		workerID := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < opsPerWorker; i++ {
				key := fmt.Sprintf("imsi-w%d-%d", workerID, i%64)
				router.Put(key, "DELIVERED")
				_, _ = router.Get(key)
				if got := router.Len(); got > capacity {
					t.Errorf("limite excedido concorrentemente: len=%d > maxEntries=%d", got, capacity)
				}
				if i%50 == 0 {
					router.invalidate(ctx)
				}
			}
		}()
	}

	wg.Wait()

	// Invalidação final limpa o cache e Close() é idempotente.
	router.invalidate(ctx)
	if got := router.Len(); got != 0 {
		t.Fatalf("esperava cache vazio após invalidate, obteve %d", got)
	}
	if err := router.Close(); err != nil {
		t.Fatalf("primeiro Close retornou erro: %v", err)
	}
	if err := router.Close(); err != nil {
		t.Fatalf("segundo Close retornou erro: %v", err)
	}
}
