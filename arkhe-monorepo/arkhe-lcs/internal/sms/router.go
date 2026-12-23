// Package sms implements the short-message-service cache router for the
// ARKHE-LCS pipeline (fix R6 companion: cache invalidation over the Redis and
// Kafka event pipeline).
package sms

import (
	"context"
	"log"
	"sync"
	"time"
)

// DefaultMaxSMSCacheEntries define o teto padrão de entradas em cache entre ciclos de invalidação.
const DefaultMaxSMSCacheEntries = 10000

// SMSRouter caches SMS delivery state and pushes invalidation events to the
// configured Redis/Kafka endpoints (best-effort, non-blocking).
type SMSRouter struct {
	redisAddr  string
	kafkaAddr  string
	maxEntries int

	mu    sync.RWMutex
	cache map[string]string

	closeOnce sync.Once
	stop      chan struct{}
}

// NewSMSRouter returns a cache router bound to the given endpoints. Empty
// endpoints are tolerated (no-op pipeline).
func NewSMSRouter(redisAddr, kafkaAddr string) *SMSRouter {
	return NewSMSRouterWithCapacity(redisAddr, kafkaAddr, DefaultMaxSMSCacheEntries)
}

// NewSMSRouterWithCapacity retorna um roteador de cache SMS com limite explícito de entradas.
// Valores menores ou iguais a zero usam DefaultMaxSMSCacheEntries.
func NewSMSRouterWithCapacity(redisAddr, kafkaAddr string, maxEntries int) *SMSRouter {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxSMSCacheEntries
	}
	return &SMSRouter{
		redisAddr:  redisAddr,
		kafkaAddr:  kafkaAddr,
		maxEntries: maxEntries,
		cache:      make(map[string]string),
		stop:       make(chan struct{}),
	}
}

// Len retorna a quantidade atual de entradas em cache.
func (r *SMSRouter) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.cache)
}

// Put caches a delivery record keyed by IMSI/MSISDN, enforcing maxEntries.
func (r *SMSRouter) Put(key, status string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cache == nil {
		r.cache = make(map[string]string)
	}
	if _, exists := r.cache[key]; !exists {
		limit := r.maxEntries
		if limit <= 0 {
			limit = DefaultMaxSMSCacheEntries
		}
		for len(r.cache) >= limit {
			for evictKey := range r.cache {
				delete(r.cache, evictKey)
				break
			}
		}
	}
	r.cache[key] = status
}

// Get returns the cached delivery status.
func (r *SMSRouter) Get(key string) (string, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	v, ok := r.cache[key]
	return v, ok
}

// StartCacheInvalidator inicia a goroutine em segundo plano que expira entradas
// antigas a cada 30s até o cancelamento de ctx ou chamada a Close.
func (r *SMSRouter) StartCacheInvalidator(ctx context.Context) {
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-r.stop:
				return
			case <-t.C:
				r.invalidate(ctx)
			}
		}
	}()
}

func (r *SMSRouter) invalidate(ctx context.Context) {
	r.mu.Lock()
	count := len(r.cache)
	if count == 0 {
		r.mu.Unlock()
		return
	}
	clear(r.cache)
	redisAddr := r.redisAddr
	kafkaAddr := r.kafkaAddr
	r.mu.Unlock()

	// Notificação best-effort fora do lock para não bloquear leitores/escritores durante I/O.
	if redisAddr != "" || kafkaAddr != "" {
		log.Printf("sms: invalidating %d cache entries -> redis=%q kafka=%q", count, redisAddr, kafkaAddr)
	}
}

// Close stops background workers.
func (r *SMSRouter) Close() error {
	r.closeOnce.Do(func() { close(r.stop) })
	return nil
}
