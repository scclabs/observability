/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package gateway

import (
	"container/list"
	"sync"
	"time"
)

const numLimiterShards = 256

func shardIndex(key string) uint8 {
	var h uint64 = 14695981039346656037
	for i := range len(key) {
		h ^= uint64(key[i])
		h *= 1099511628211
	}
	return uint8(h ^ (h >> 32))
}

type tokenBucket struct {
	key        string
	tokens     float64
	lastRefill time.Time
	elem       *list.Element
}

type rateShard struct {
	mu      sync.Mutex
	maxKeys int
	buckets map[string]*tokenBucket
	lru     *list.List
}

// rateLimiter enforces 256-sharded bounded-memory per-tenant/view QPS token buckets using stdlib only.
type rateLimiter struct {
	shards [numLimiterShards]rateShard
}

func newRateLimiter(maxKeys int) *rateLimiter {
	if maxKeys <= 0 {
		maxKeys = maxTrackedNamespaces
	}
	perShard := max(maxKeys/numLimiterShards, 16)
	rl := &rateLimiter{}
	for i := range numLimiterShards {
		rl.shards[i] = rateShard{
			maxKeys: perShard,
			buckets: make(map[string]*tokenBucket, 4),
			lru:     list.New(),
		}
	}
	return rl
}

// Allow consumes one token for key at the given qps/burst limit.
// When qps <= 0, rate limiting is disabled and Allow returns true.
func (rl *rateLimiter) Allow(key string, qps, burst int, now time.Time) bool {
	if rl == nil || qps <= 0 {
		return true
	}
	if burst < qps {
		burst = qps
	}
	if burst < 1 {
		burst = 1
	}

	sh := &rl.shards[shardIndex(key)]
	sh.mu.Lock()
	defer sh.mu.Unlock()

	tb, ok := sh.buckets[key]
	if !ok {
		for len(sh.buckets) >= sh.maxKeys {
			back := sh.lru.Back()
			if back == nil {
				break
			}
			old := back.Value.(*tokenBucket)
			delete(sh.buckets, old.key)
			sh.lru.Remove(back)
		}
		tb = &tokenBucket{
			key:        key,
			tokens:     float64(burst),
			lastRefill: now,
		}
		tb.elem = sh.lru.PushFront(tb)
		sh.buckets[key] = tb
	} else {
		sh.lru.MoveToFront(tb.elem)
		elapsed := now.Sub(tb.lastRefill).Seconds()
		if elapsed > 0 {
			tb.tokens += elapsed * float64(qps)
			if tb.tokens > float64(burst) {
				tb.tokens = float64(burst)
			}
			tb.lastRefill = now
		}
	}

	if tb.tokens < 1.0 {
		return false
	}
	tb.tokens -= 1.0
	return true
}

type concShard struct {
	mu     sync.Mutex
	inFlgt map[string]int
}

// concurrencyLimiter enforces 256-sharded per-tenant/view concurrent in-flight query limits.
type concurrencyLimiter struct {
	shards [numLimiterShards]concShard
}

func newConcurrencyLimiter() *concurrencyLimiter {
	cl := &concurrencyLimiter{}
	for i := range numLimiterShards {
		cl.shards[i].inFlgt = make(map[string]int, 4)
	}
	return cl
}

func (c *concurrencyLimiter) Acquire(key string, limit int) bool {
	sh := &c.shards[shardIndex(key)]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if sh.inFlgt[key] >= limit {
		return false
	}
	sh.inFlgt[key]++
	return true
}

func (c *concurrencyLimiter) Release(key string) {
	sh := &c.shards[shardIndex(key)]
	sh.mu.Lock()
	sh.inFlgt[key]--
	if sh.inFlgt[key] <= 0 {
		delete(sh.inFlgt, key)
	}
	sh.mu.Unlock()
}
