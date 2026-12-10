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
	mu       sync.Mutex
	calls    int
	result   vuln.Result
	err      error
	wait     chan struct{}
	started  chan struct{}
	deadline chan time.Time
	start    sync.Once
}

func (source *fakeSource) Query(ctx context.Context, _ vuln.Request) (vuln.Result, error) {
	source.mu.Lock()
	source.calls++
	source.mu.Unlock()
	if source.deadline != nil {
		if deadline, ok := ctx.Deadline(); ok {
			source.deadline <- deadline
		}
	}
	if source.started != nil {
		source.start.Do(func() { close(source.started) })
	}
	if source.wait != nil {
		select {
		case <-source.wait:
		case <-ctx.Done():
			return vuln.Result{}, ctx.Err()
		}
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
	source := NewSource(next, time.Minute, 10, 0, func() time.Time { return now })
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
	source := NewSource(next, time.Minute, 10, 0, nil)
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
	source := NewSource(next, time.Minute, 10, 0, func() time.Time { return now })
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

func TestCacheExpiryDoesNotDeleteReplacedEntry(t *testing.T) {
	t.Parallel()

	expiredAt := time.Unix(100, 0)
	firstCheckStarted := make(chan struct{})
	continueFirstCheck := make(chan struct{})
	var clockCalls atomic.Int32
	clock := func() time.Time {
		if clockCalls.Add(1) == 1 {
			close(firstCheckStarted)
			<-continueFirstCheck
			return expiredAt.Add(time.Second)
		}
		return expiredAt.Add(time.Hour)
	}
	source := NewSource(&fakeSource{}, time.Minute, 10, 0, clock)
	key := "npm\x00lodash\x001"
	source.mu.Lock()
	source.entries[key] = entry{
		result:    vuln.Result{Vulnerabilities: []vuln.Vulnerability{{ID: "OLD"}}},
		expiresAt: expiredAt,
	}
	source.order = append(source.order, key)
	source.mu.Unlock()

	checked := make(chan struct{})
	go func() {
		source.get(key)
		close(checked)
	}()
	select {
	case <-firstCheckStarted:
	case <-time.After(time.Second):
		t.Fatal("expired entry check did not start")
	}

	source.set(key, vuln.Result{Vulnerabilities: []vuln.Vulnerability{{ID: "FRESH"}}})
	close(continueFirstCheck)
	select {
	case <-checked:
	case <-time.After(time.Second):
		t.Fatal("expired entry check did not finish")
	}

	result, ok := source.get(key)
	if !ok {
		t.Fatal("fresh replacement was deleted with the expired entry")
	}
	if got := result.Vulnerabilities[0].ID; got != "FRESH" {
		t.Fatalf("cached vulnerability ID = %q, want FRESH", got)
	}
}

func TestCacheFIFOEviction(t *testing.T) {
	t.Parallel()

	next := &fakeSource{}
	source := NewSource(next, time.Hour, 2, 0, nil)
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
	source := NewSource(next, time.Hour, 10, 0, nil)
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

func TestCacheReturnedResultDoesNotMutateCachedCopy(t *testing.T) {
	t.Parallel()

	original := vuln.Result{Vulnerabilities: []vuln.Vulnerability{{
		ID:       "ONE",
		Aliases:  []string{"CVE-1"},
		FixedIn:  []string{"2.0.0"},
		Summary:  "summary",
		Severity: "high",
	}}}
	next := &fakeSource{result: original}
	source := NewSource(next, time.Hour, 10, 0, nil)
	request := vuln.Request{Ecosystem: "npm", Name: "lodash", Version: "1"}

	first, err := source.Query(context.Background(), request)
	if err != nil {
		t.Fatalf("first Query() error = %v", err)
	}
	first.Vulnerabilities[0].ID = "CHANGED"
	first.Vulnerabilities[0].Aliases[0] = "CVE-CHANGED"
	first.Vulnerabilities[0].FixedIn[0] = "9.9.9"

	second, err := source.Query(context.Background(), request)
	if err != nil {
		t.Fatalf("second Query() error = %v", err)
	}
	got := second.Vulnerabilities[0]
	if got.ID != "ONE" || got.Aliases[0] != "CVE-1" || got.FixedIn[0] != "2.0.0" {
		t.Fatalf("cached vulnerability was mutated: %#v", got)
	}
	if !second.Cached {
		t.Fatal("second result was not marked as cached")
	}
	if next.callCount() != 1 {
		t.Fatalf("upstream calls = %d, want 1", next.callCount())
	}
}

func TestCacheConcurrentRequestsUseOneUpstreamCall(t *testing.T) {
	t.Parallel()

	wait := make(chan struct{})
	next := &fakeSource{
		wait:   wait,
		result: vuln.Result{Vulnerabilities: []vuln.Vulnerability{{ID: "ONE"}}},
	}
	source := NewSource(next, time.Hour, 10, 0, nil)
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

func TestCacheCancelledCallerDoesNotCancelSharedFetch(t *testing.T) {
	t.Parallel()

	wait := make(chan struct{})
	next := &fakeSource{
		wait:     wait,
		started:  make(chan struct{}),
		deadline: make(chan time.Time, 1),
		result:   vuln.Result{Vulnerabilities: []vuln.Vulnerability{{ID: "ONE"}}},
	}
	source := NewSource(next, time.Hour, 10, 0, nil)
	request := vuln.Request{Ecosystem: "npm", Name: "lodash", Version: "1"}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	firstResult := make(chan error, 1)
	go func() {
		_, err := source.Query(ctx, request)
		firstResult <- err
	}()

	select {
	case <-next.started:
	case <-time.After(time.Second):
		t.Fatal("upstream query did not start")
	}
	select {
	case <-next.deadline:
	case <-time.After(time.Second):
		t.Fatal("shared upstream query did not have its own deadline")
	}

	type queryResponse struct {
		result vuln.Result
		err    error
	}
	secondResult := make(chan queryResponse, 1)
	secondStarted := make(chan struct{})
	go func() {
		close(secondStarted)
		result, err := source.Query(context.Background(), request)
		secondResult <- queryResponse{result: result, err: err}
	}()
	<-secondStarted
	cancel()

	select {
	case err := <-firstResult:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("first Query() error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled caller did not return promptly")
	}

	close(wait)
	select {
	case response := <-secondResult:
		if response.err != nil {
			t.Fatalf("second Query() error = %v, want nil", response.err)
		}
		if len(response.result.Vulnerabilities) != 1 || response.result.Vulnerabilities[0].ID != "ONE" {
			t.Fatalf("second Query() result = %#v, want vulnerability ONE", response.result)
		}
	case <-time.After(time.Second):
		t.Fatal("healthy caller did not receive the shared result")
	}
	if next.callCount() != 1 {
		t.Fatalf("upstream calls = %d, want 1", next.callCount())
	}
}
