package cache

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/An-Drew5/go_/internal/vuln"
)

type fakeSource struct {
	mu     sync.Mutex
	calls  int
	result vuln.Result
	err    error
	wait   chan struct{}
}

func (source *fakeSource) Query(context.Context, vuln.Request) (vuln.Result, error) {
	source.mu.Lock()
	source.calls++
	source.mu.Unlock()
	if source.wait != nil {
		<-source.wait
	}
	return source.result, source.err
}

func (source *fakeSource) callCount() int {
	source.mu.Lock()
	defer source.mu.Unlock()
	return source.calls
}

func TestCacheHitAndMiss(t *testing.T) {
	t.Parallel()

	now := time.Unix(100, 0)
	next := &fakeSource{result: vuln.Result{Vulnerabilities: []vuln.Vulnerability{{ID: "OSV-1"}}}}
	source := NewSource(next, time.Minute, 10, func() time.Time { return now })
	request := vuln.Request{Ecosystem: "npm", Name: "LODASH", Version: "1"}

	first, err := source.Query(context.Background(), request)
	if err != nil {
		t.Fatalf("first Query() error = %v", err)
	}
	if first.Cached {
		t.Fatal("first result was unexpectedly cached")
	}
	second, err := source.Query(context.Background(), vuln.Request{Ecosystem: "npm", Name: "lodash", Version: "1"})
	if err != nil {
		t.Fatalf("second Query() error = %v", err)
	}
	if !second.Cached {
		t.Fatal("second result was not marked as cached")
	}
	if next.callCount() != 1 {
		t.Fatalf("upstream calls = %d, want 1", next.callCount())
	}
}

func TestCacheMiss(t *testing.T) {
	t.Parallel()

	next := &fakeSource{result: vuln.Result{Vulnerabilities: []vuln.Vulnerability{{ID: "ONE"}}}}
	source := NewSource(next, time.Minute, 10, nil)
	_, err := source.Query(context.Background(), vuln.Request{Ecosystem: "Go", Name: "example.com/a", Version: "1"})
	if err != nil {
		t.Fatalf("Query() error = %v", err)
	}
	if next.callCount() != 1 {
		t.Fatalf("upstream calls = %d, want 1", next.callCount())
	}
}

func TestCacheExpiry(t *testing.T) {
	t.Parallel()

	now := time.Unix(100, 0)
	next := &fakeSource{result: vuln.Result{Vulnerabilities: []vuln.Vulnerability{{ID: "ONE"}}}}
	source := NewSource(next, time.Minute, 10, func() time.Time { return now })
	request := vuln.Request{Ecosystem: "Go", Name: "example.com/a", Version: "1"}

	_, err := source.Query(context.Background(), request)
	if err != nil {
		t.Fatalf("first Query() error = %v", err)
	}
	now = now.Add(time.Minute + time.Second)
	_, err = source.Query(context.Background(), request)
	if err != nil {
		t.Fatalf("second Query() error = %v", err)
	}
	if next.callCount() != 2 {
		t.Fatalf("upstream calls = %d, want 2", next.callCount())
	}
}

func TestCacheFIFOEviction(t *testing.T) {
	t.Parallel()

	next := &fakeSource{}
	source := NewSource(next, time.Hour, 2, nil)
	first := vuln.Request{Ecosystem: "npm", Name: "one", Version: "1"}
	second := vuln.Request{Ecosystem: "npm", Name: "two", Version: "1"}
	third := vuln.Request{Ecosystem: "npm", Name: "three", Version: "1"}

	for _, request := range []vuln.Request{first, second, third} {
		if _, err := source.Query(context.Background(), request); err != nil {
			t.Fatalf("Query() error = %v", err)
		}
	}
	if _, err := source.Query(context.Background(), first); err != nil {
		t.Fatalf("Query() error = %v", err)
	}
	if next.callCount() != 4 {
		t.Fatalf("upstream calls = %d, want 4", next.callCount())
	}
}

func TestCacheDoesNotStoreErrors(t *testing.T) {
	t.Parallel()

	wantErr := errors.New("upstream failed")
	next := &fakeSource{err: wantErr}
	source := NewSource(next, time.Hour, 10, nil)
	request := vuln.Request{Ecosystem: "npm", Name: "lodash", Version: "1"}

	for i := 0; i < 2; i++ {
		_, err := source.Query(context.Background(), request)
		if !errors.Is(err, wantErr) {
			t.Fatalf("Query() error = %v, want %v", err, wantErr)
		}
	}
	if next.callCount() != 2 {
		t.Fatalf("upstream calls = %d, want 2", next.callCount())
	}
}

func TestCacheConcurrentRequestsUseOneUpstreamCall(t *testing.T) {
	t.Parallel()

	wait := make(chan struct{})
	next := &fakeSource{
		wait:   wait,
		result: vuln.Result{Vulnerabilities: []vuln.Vulnerability{{ID: "ONE"}}},
	}
	source := NewSource(next, time.Hour, 10, nil)
	request := vuln.Request{Ecosystem: "npm", Name: "lodash", Version: "1"}

	var callers atomic.Int32
	var wg sync.WaitGroup
	errorsSeen := make(chan error, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			callers.Add(1)
			_, err := source.Query(context.Background(), request)
			errorsSeen <- err
		}()
	}

	// Give goroutines time to enter singleflight before releasing upstream.
	time.Sleep(20 * time.Millisecond)
	close(wait)
	wg.Wait()
	close(errorsSeen)

	for err := range errorsSeen {
		if err != nil {
			t.Fatalf("concurrent Query() error = %v", err)
		}
	}
	if callers.Load() != 20 {
		t.Fatalf("callers = %d, want 20", callers.Load())
	}
	if next.callCount() != 1 {
		t.Fatalf("upstream calls = %d, want 1", next.callCount())
	}
}
