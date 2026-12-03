package main

import (
	"container/list"
	"context"
	"math"
	"sync"
	"time"
)

const (
	maxCacheEntries       = 4096
	cacheJanitorInterval  = 1 * time.Minute
	scanRateLimitMax      = 20
	scanRateLimitWindow   = 1 * time.Minute
	freshRescanCooldown   = 60 * time.Second
	maxLimiterBuckets     = 8192
)

// SingleflightGroup coalesces concurrent calls for the same key into a single
// upstream execution while allowing individual callers to cancel via ctx.
type SingleflightGroup[T any] struct {
	mu    sync.Mutex
	calls map[string]*flightCall[T]
}

type flightCall[T any] struct {
	done chan struct{}
	val  T
	err  error
}

func NewSingleflightGroup[T any]() *SingleflightGroup[T] {
	return &SingleflightGroup[T]{
		calls: make(map[string]*flightCall[T]),
	}
}

func (g *SingleflightGroup[T]) Do(ctx context.Context, key string, fn func() (T, error)) (val T, shared bool, err error) {
	g.mu.Lock()
	if existing, ok := g.calls[key]; ok {
		g.mu.Unlock()
		select {
		case <-existing.done:
			return existing.val, true, existing.err
		case <-ctx.Done():
			var zero T
			return zero, true, ctx.Err()
		}
	}

	c := &flightCall[T]{done: make(chan struct{})}
	g.calls[key] = c
	g.mu.Unlock()

	go func() {
		defer func() {
			g.mu.Lock()
			delete(g.calls, key)
			g.mu.Unlock()
			close(c.done)
		}()
		c.val, c.err = fn()
	}()

	select {
	case <-c.done:
		return c.val, false, c.err
	case <-ctx.Done():
		var zero T
		return zero, false, ctx.Err()
	}
}

// BoundedScanCache is an O(1) concurrency-safe LRU + TTL cache capped at maxEntries.
type BoundedScanCache struct {
	mu         sync.Mutex
	maxEntries int
	ttl        time.Duration
	nowFunc    func() time.Time
	ll         *list.List
	items      map[string]*list.Element
}

type lruCacheNode struct {
	key       string
	result    PqcEndpointResult
	expiresAt time.Time
}

func NewBoundedScanCache(maxEntries int, ttl time.Duration) *BoundedScanCache {
	if maxEntries <= 0 {
		maxEntries = maxCacheEntries
	}
	if ttl <= 0 {
		ttl = cacheTTL
	}
	return &BoundedScanCache{
		maxEntries: maxEntries,
		ttl:        ttl,
		nowFunc:    time.Now,
		ll:         list.New(),
		items:      make(map[string]*list.Element, min(maxEntries, 256)),
	}
}

func (c *BoundedScanCache) Get(key string) (PqcEndpointResult, bool) {
	now := c.nowFunc()
	c.mu.Lock()
	defer c.mu.Unlock()

	el, ok := c.items[key]
	if !ok {
		return PqcEndpointResult{}, false
	}
	node := el.Value.(*lruCacheNode)
	if !now.Before(node.expiresAt) {
		c.ll.Remove(el)
		delete(c.items, key)
		return PqcEndpointResult{}, false
	}
	c.ll.MoveToFront(el)
	return node.result, true
}

func (c *BoundedScanCache) Set(key string, res PqcEndpointResult) {
	now := c.nowFunc()
	exp := now.Add(c.ttl)

	c.mu.Lock()
	defer c.mu.Unlock()

	if el, ok := c.items[key]; ok {
		node := el.Value.(*lruCacheNode)
		node.result = res
		node.expiresAt = exp
		c.ll.MoveToFront(el)
		return
	}

	el := c.ll.PushFront(&lruCacheNode{
		key:       key,
		result:    res,
		expiresAt: exp,
	})
	c.items[key] = el

	for c.ll.Len() > c.maxEntries {
		oldest := c.ll.Back()
		if oldest == nil {
			break
		}
		oldNode := oldest.Value.(*lruCacheNode)
		c.ll.Remove(oldest)
		delete(c.items, oldNode.key)
	}
}

func (c *BoundedScanCache) EvictExpired() int {
	now := c.nowFunc()
	c.mu.Lock()
	defer c.mu.Unlock()

	evicted := 0
	for el := c.ll.Back(); el != nil; {
		prev := el.Prev()
		node := el.Value.(*lruCacheNode)
		if !now.Before(node.expiresAt) {
			c.ll.Remove(el)
			delete(c.items, node.key)
			evicted++
		}
		el = prev
	}
	return evicted
}

func (c *BoundedScanCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len()
}

func (c *BoundedScanCache) StartJanitor(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = cacheJanitorInterval
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				c.EvictExpired()
			}
		}
	}()
}

// SlidingWindowLimiter enforces bounded per-IP request limits without external deps.
type SlidingWindowLimiter struct {
	mu      sync.Mutex
	maxHits int
	window  time.Duration
	nowFunc func() time.Time
	buckets map[string][]time.Time
}

func NewSlidingWindowLimiter(maxHits int, window time.Duration) *SlidingWindowLimiter {
	return &SlidingWindowLimiter{
		maxHits: maxHits,
		window:  window,
		nowFunc: time.Now,
		buckets: make(map[string][]time.Time),
	}
}

func (l *SlidingWindowLimiter) Allow(key string) (allowed bool, retryAfterSec int) {
	now := l.nowFunc()
	cutoff := now.Add(-l.window)

	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.buckets) > maxLimiterBuckets {
		for k, times := range l.buckets {
			kept := times[:0]
			for _, t := range times {
				if t.After(cutoff) {
					kept = append(kept, t)
				}
			}
			if len(kept) == 0 {
				delete(l.buckets, k)
			} else {
				l.buckets[k] = kept
			}
		}
		// Hard safety cap if under extreme distributed flood
		if len(l.buckets) > maxLimiterBuckets {
			for k := range l.buckets {
				delete(l.buckets, k)
				if len(l.buckets) <= maxLimiterBuckets/2 {
					break
				}
			}
		}
	}

	existing := l.buckets[key]
	kept := make([]time.Time, 0, len(existing)+1)
	for _, t := range existing {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= l.maxHits {
		l.buckets[key] = kept
		wait := kept[0].Add(l.window).Sub(now)
		sec := int(math.Ceil(wait.Seconds()))
		if sec < 1 {
			sec = 1
		}
		return false, sec
	}
	kept = append(kept, now)
	l.buckets[key] = kept
	return true, 0
}

// FreshCooldownTracker prevents repeated ?fresh=1 rescans against the same domain
// within the cooldown window.
type FreshCooldownTracker struct {
	mu       sync.Mutex
	cooldown time.Duration
	nowFunc  func() time.Time
	lastSeen map[string]time.Time
}

func NewFreshCooldownTracker(cooldown time.Duration) *FreshCooldownTracker {
	return &FreshCooldownTracker{
		cooldown: cooldown,
		nowFunc:  time.Now,
		lastSeen: make(map[string]time.Time),
	}
}

func (f *FreshCooldownTracker) CheckAndMark(domain string) (allowed bool, retryAfterSec int) {
	now := f.nowFunc()
	f.mu.Lock()
	defer f.mu.Unlock()

	if len(f.lastSeen) > maxCacheEntries {
		cutoff := now.Add(-f.cooldown)
		for k, ts := range f.lastSeen {
			if ts.Before(cutoff) {
				delete(f.lastSeen, k)
			}
		}
	}

	if prev, ok := f.lastSeen[domain]; ok {
		elapsed := now.Sub(prev)
		if elapsed < f.cooldown {
			sec := int(math.Ceil((f.cooldown - elapsed).Seconds()))
			if sec < 1 {
				sec = 1
			}
			return false, sec
		}
	}
	f.lastSeen[domain] = now
	return true, 0
}
