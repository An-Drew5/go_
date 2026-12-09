package cache

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/An-Drew5/go_/internal/vuln"
)

type entry struct {
	result    vuln.Result
	expiresAt time.Time
}

// Clock returns the current time. It is injectable for deterministic tests.
type Clock func() time.Time

// Source caches successful results from another vulnerability source.
//
// RWMutex allows concurrent reads while keeping eviction and TTL writes atomic.
// singleflight ensures callers for the same key share one upstream execution.
type Source struct {
	next       vuln.Source
	ttl        time.Duration
	maxEntries int
	clock      Clock
	group      singleflight.Group

	mu      sync.RWMutex
	entries map[string]entry
	order   []string
}

// NewSource creates a cache around next. A maxEntries value below one is set to one.
func NewSource(next vuln.Source, ttl time.Duration, maxEntries int, clock Clock) *Source {
	if ttl <= 0 {
		ttl = time.Minute
	}
	if maxEntries < 1 {
		maxEntries = 1
	}
	if clock == nil {
		clock = time.Now
	}
	return &Source{
		next:       next,
		ttl:        ttl,
		maxEntries: maxEntries,
		clock:      clock,
		entries:    make(map[string]entry),
		order:      make([]string, 0, maxEntries),
	}
}

// Query returns a cached result or performs one upstream lookup for all
// concurrent callers with an identical key.
func (source *Source) Query(ctx context.Context, request vuln.Request) (vuln.Result, error) {
	key := requestKey(request)
	if result, ok := source.get(key); ok {
		result.Cached = true
		return cloneResult(result), nil
	}

	value, err, _ := source.group.Do(key, func() (interface{}, error) {
		// Another caller may have populated the cache while this call waited.
		if result, ok := source.get(key); ok {
			result.Cached = true
			return cloneResult(result), nil
		}

		result, err := source.next.Query(ctx, request)
		if err != nil {
			return nil, err
		}
		result.Cached = false
		source.set(key, result)
		return cloneResult(result), nil
	})
	if err != nil {
		return vuln.Result{}, err
	}
	result, ok := value.(vuln.Result)
	if !ok {
		return vuln.Result{}, fmt.Errorf("cache returned unexpected result type")
	}
	return cloneResult(result), nil
}

func requestKey(request vuln.Request) string {
	name := request.Name
	ecosystem := strings.TrimSpace(request.Ecosystem)
	switch ecosystem {
	case "PyPI", "npm", "crates.io":
		name = strings.ToLower(name)
	}
	return ecosystem + "\x00" + name + "\x00" + strings.TrimSpace(request.Version)
}

func (source *Source) get(key string) (vuln.Result, bool) {
	source.mu.RLock()
	cached, ok := source.entries[key]
	source.mu.RUnlock()
	if !ok {
		return vuln.Result{}, false
	}
	if source.clock().After(cached.expiresAt) {
		source.mu.Lock()
		delete(source.entries, key)
		source.removeOrder(key)
		source.mu.Unlock()
		return vuln.Result{}, false
	}
	return cloneResult(cached.result), true
}

func (source *Source) set(key string, result vuln.Result) {
	source.mu.Lock()
	defer source.mu.Unlock()

	if _, exists := source.entries[key]; !exists {
		source.order = append(source.order, key)
	}
	source.entries[key] = entry{
		result:    cloneResult(result),
		expiresAt: source.clock().Add(source.ttl),
	}

	// FIFO is intentionally simple: when full, evict the oldest inserted key.
	for len(source.entries) > source.maxEntries {
		oldest := source.order[0]
		source.order = source.order[1:]
		delete(source.entries, oldest)
	}
}

func (source *Source) removeOrder(key string) {
	for i, candidate := range source.order {
		if candidate == key {
			source.order = append(source.order[:i], source.order[i+1:]...)
			return
		}
	}
}

func cloneResult(result vuln.Result) vuln.Result {
	cloned := result
	cloned.Vulnerabilities = append([]vuln.Vulnerability(nil), result.Vulnerabilities...)
	for i := range cloned.Vulnerabilities {
		vulnerability := cloned.Vulnerabilities[i]
		vulnerability.Aliases = append([]string(nil), vulnerability.Aliases...)
		vulnerability.FixedIn = append([]string(nil), vulnerability.FixedIn...)
		cloned.Vulnerabilities[i] = vulnerability
	}
	return cloned
}
