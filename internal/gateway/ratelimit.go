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

type tokenBucket struct {
	key        string
	tokens     float64
	lastRefill time.Time
	elem       *list.Element
}

// rateLimiter enforces bounded-memory per-tenant/view QPS token buckets using stdlib only.
type rateLimiter struct {
	mu      sync.Mutex
	maxKeys int
	buckets map[string]*tokenBucket
	lru     *list.List
}

func newRateLimiter(maxKeys int) *rateLimiter {
	if maxKeys <= 0 {
		maxKeys = maxTrackedNamespaces
	}
	return &rateLimiter{
		maxKeys: maxKeys,
		buckets: make(map[string]*tokenBucket, 64),
		lru:     list.New(),
	}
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

	rl.mu.Lock()
	defer rl.mu.Unlock()

	tb, ok := rl.buckets[key]
	if !ok {
		for len(rl.buckets) >= rl.maxKeys {
			back := rl.lru.Back()
			if back == nil {
				break
			}
			old := back.Value.(*tokenBucket)
			delete(rl.buckets, old.key)
			rl.lru.Remove(back)
		}
		tb = &tokenBucket{
			key:        key,
			tokens:     float64(burst),
			lastRefill: now,
		}
		tb.elem = rl.lru.PushFront(tb)
		rl.buckets[key] = tb
	} else {
		rl.lru.MoveToFront(tb.elem)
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
